// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/observer/run_monitor.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <iterator>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "runtime/observer/event_bus.hpp"
#include "runtime/svc/flag_tables.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/vfs_flags.hpp"

namespace duckemu::runtime::observer
{
namespace
{
struct PreserveErrno
{
	int saved = errno;
	~PreserveErrno() { errno = saved; }
};

// A single O_APPEND write orders producers. Never retry a partial line across
// another producer's write, or let a diagnostic error change a guest result.
int append(int fd, const char *data, size_t size) noexcept
{
	ssize_t written;
	do
	{
		written = ::write(fd, data, size);
	} while (written < 0 && errno == EINTR);
	if (written < 0) return errno;
	return static_cast<size_t>(written) == size ? 0 : EIO;
}

// Classify the supplied path, without inferring ownership or a resolved inode.
std::string_view missingArea(std::string_view path) noexcept
{
	if (!path.starts_with('/')) return "relative";
	if (path.starts_with("/data/app/")) return "app_install";
	if (path.starts_with("/data/user/") || path.starts_with("/data/data/") ||
		path.starts_with("/data/user_de/")) return "app_data";
	if (path.starts_with("/system/") || path.starts_with("/vendor/") ||
		path.starts_with("/apex/") || path.starts_with("/product/")) return "system";
	if (path.starts_with("/proc/") || path.starts_with("/sys/") || path.starts_with("/dev/")) return "kernel";
	return "other";
}

std::string_view appFileName(AppFile file) noexcept
{
	switch (file)
	{
	case AppFile::BaseApk: return "base_apk";
	case AppFile::Apk: return "apk";
	case AppFile::SharedObject: return "so";
	case AppFile::Dex: return "dex";
	case AppFile::Install: return "app_install";
	case AppFile::Data: return "app_data";
	case AppFile::None: break;
	}
	return {};
}

std::string_view missName(PathMiss reason) noexcept
{
	switch (reason)
	{
	case PathMiss::Parent: return "missing_parent";
	case PathMiss::Leaf: return "missing_leaf";
	case PathMiss::LinkTarget: return "link_target_missing";
	case PathMiss::Unknown: break;
	}
	return "unknown";
}

std::string_view libraryName(std::string_view name)
{
	if (name.empty()) return "main";
	const auto file = name.substr(name.find_last_of("/\\") + 1);
	return file.ends_with(".so") ? file : "other";
}

std::string_view requestForm(std::string_view name)
{
	if (name.empty()) return "main";
	if (name.front() == '/') return "absolute";
	return name.find('/') == name.npos ? "name" : "relative";
}

// Export only known ABI classes. Never format a raw argument or dereference
// a guest pointer in the observer, including for unsupported syscalls.
std::string_view prctlOption(uint32_t option) noexcept
{
	switch (option)
	{
#define OPTION(label, value) case value: return #label;
	DUCKEMU_PRCTL_TABLE(OPTION)
#undef OPTION
	default: return "other";
	}
}

std::string_view memoryAdvice(uint32_t advice) noexcept
{
	switch (advice)
	{
#define OPTION(label, value) case value: return #label;
	DUCKEMU_MADVISE_TABLE(OPTION)
	case UINT32_MAX: return "invalid_minus_one";
#undef OPTION
	default: return "other";
	}
}

std::string_view socketFamily(uint32_t domain) noexcept
{
	switch (domain)
	{
	case AF_UNIX: return "AF_UNIX";
	case AF_INET: return "AF_INET";
	case AF_INET6: return "AF_INET6";
	case AF_NETLINK: return "AF_NETLINK";
	default: return "other";
	}
}

// Classify only well-known system paths. Keep arbitrary endpoint names out
// of the trace, even when one shares a prefix with a system service.
std::string_view missingUnixPeer(std::string_view path) noexcept
{
	if (path == "/dev/socket/logdw") return "log_writer";
	if (path == "/dev/socket/logdr") return "log_reader";
	if (path == "/dev/socket/logd") return "log_control";
	if (path == "/dev/socket/dnsproxyd") return "resolver";
	if (path == "/dev/socket/zygote" || path == "/dev/socket/zygote_secondary") return "zygote";
	return path.starts_with("/dev/socket/") ? "dev_socket" : "other";
}

uint32_t socketType(uint32_t flags) noexcept
{
	const auto type = flags & ~static_cast<uint32_t>(vfs::kONonblock | vfs::kOCloExec);
	return type == SOCK_STREAM || type == SOCK_DGRAM || type == SOCK_RAW || type == SOCK_SEQPACKET ? type : 0;
}

void recordGap(RunSummary &summary, uint32_t number, SvcSupport support) noexcept
{
	if (support == SvcSupport::Unsupported) ++summary.unsupported;
	else ++summary.degraded;

	const auto status = static_cast<uint64_t>(support);
	for (auto &gap : summary.syscall_gaps)
	{
		if (!gap.count) gap = { number, status, 1, summary.rows, summary.rows };
		else if (gap.number == number && gap.support == status)
		{
			++gap.count;
			gap.last_row = summary.rows;
		}
		else continue;
		return;
	}
	++summary.omitted_calls;
}

struct Token
{
	char text[97]{};
	explicit Token(std::string_view value)
	{
		if (value.empty()) value = "-";
		for (size_t i = 0; i < std::min(value.size(), sizeof(text) - 1); ++i)
		{
			const char c = value[i];
			text[i] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '-' || c == '#' || c == '+' ? c : '_';
		}
	}
};
} // namespace

RunMonitor::RunMonitor(int fd, std::string file, const char *source)
	: fd_(fd), file_(std::move(file)), source_(source) {}
RunMonitor::~RunMonitor() { ::close(fd_); }

std::shared_ptr<RunMonitor> RunMonitor::create(const std::string &directory, Owner owner)
{
	if (directory.empty()) return {};
	std::string path = directory + "/art-XXXXXX.tsv";
	int fd = ::mkostemps(path.data(), 4, O_APPEND | O_CLOEXEC);
	if (fd < 0) return {};
	if (fd <= STDERR_FILENO)
	{
		const int moved = ::fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
		::close(fd);
		fd = moved;
	}
	if (fd < 0 || append(fd, header.data(), header.size()))
	{
		if (fd >= 0) ::close(fd);
		::unlink(path.c_str());
		return {};
	}
	return std::shared_ptr<RunMonitor>(new RunMonitor(fd, path.substr(path.rfind('/') + 1),
		owner == Owner::Init ? "init" : "mcp"));
}

std::shared_ptr<RunMonitor> RunMonitor::adopt(int fd)
{
	struct stat info{};
	const int flags = ::fcntl(fd, F_GETFL);
	if (fd <= STDERR_FILENO || flags < 0 || !(flags & O_APPEND) || (flags & O_ACCMODE) == O_RDONLY ||
		::fstat(fd, &info) || !S_ISREG(info.st_mode) || ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return {};
	return std::shared_ptr<RunMonitor>(new RunMonitor(fd, {}, "worker"));
}

RunSummary RunMonitor::summary() const noexcept
{
	std::lock_guard lock(mutex_);
	// An issued call may never complete. Count names that actually reached
	// the timeline, and report only the latest unresolved miss per path.
	auto result = summary_;
	auto &totals = result.app_paths;
	for (const auto &path : path_states_)
	{
		totals.unique_paths += path.published;
		totals.paths_with_misses += path.missed;
		if (!path.pending_row) continue;
		++totals.pending_paths;
		switch (path.reason)
		{
		case PathMiss::Leaf: ++totals.pending_leaf; break;
		case PathMiss::Parent: ++totals.pending_parent; break;
		case PathMiss::LinkTarget: ++totals.pending_link; break;
		case PathMiss::Unknown: ++totals.pending_unknown; break;
		}
		if (!totals.first_pending_row || path.pending_row < totals.first_pending_row)
			totals.first_pending_row = path.pending_row;
	}
	return result;
}

uint32_t RunMonitor::appPathId(std::string_view path) noexcept
{
	PreserveErrno guard;
	std::lock_guard lock(mutex_);
	const auto found = app_paths_.find(path);
	if (found != app_paths_.end()) return found->second;
	// A failed allocation must not change a guest syscall or alias an old name.
	if (app_paths_.size() >= UINT32_MAX) return 0;
	const auto id = static_cast<uint32_t>(app_paths_.size() + 1);
	try
	{
		path_states_.emplace_back();
		app_paths_.emplace(path, id);
		return id;
	}
	catch (const std::bad_alloc &)
	{
		if (path_states_.size() > app_paths_.size()) path_states_.pop_back();
		return 0;
	}
}

void RunMonitor::writeRow(uint64_t image, uint32_t pid, uint32_t tid, std::string_view category,
	std::string_view operation, std::string_view status, int64_t value, uint64_t related) noexcept
{
	++summary_.rows;
	if (summary_.write_errno) return;
	using namespace std::chrono;
	const int64_t now = duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count();
	char line[512];
	const auto n = std::snprintf(line, sizeof(line),
		"%s\t%" PRIu64 "\t%" PRId64 "\t%" PRIu64 "\t%u\t%u\t%s\t%s\t%s\t%" PRId64 "\t%" PRIu64 "\n",
		source_, summary_.rows, now, image, pid, tid, Token(category).text,
		Token(operation).text, Token(status).text, value, related);
	summary_.write_errno = n <= 0 || static_cast<size_t>(n) >= sizeof(line) ?
		EOVERFLOW : append(fd_, line, static_cast<size_t>(n));
}

void RunMonitor::record(uint64_t image, uint32_t pid, uint32_t tid, std::string_view category,
	std::string_view operation, std::string_view status, int64_t value, uint64_t related) noexcept
{
	PreserveErrno guard;
	std::lock_guard lock(mutex_);
	writeRow(image, pid, tid, category, operation, status, value, related);
}

std::string_view loadStageName(uint64_t stage) noexcept
{
	static constexpr std::string_view names[] = {
		"", "request", "lookup", "namespace_access", "read", "parse", "map", "tls",
		"dependency", "relocate", "phdr", "ifunc", "constructor"
	};
	static_assert(std::size(names) == static_cast<uint64_t>(LoadStage::Constructor) + 1);
	return stage < std::size(names) ? names[stage] : std::string_view{};
}

LoadTrace::LoadTrace(RunMonitor *monitor, uint64_t image, uint32_t pid, std::string_view name) noexcept
	: monitor_(monitor), image_(image), pid_(pid)
{
	if (!monitor_) return;
	PreserveErrno guard;
	library_ = libraryName(name);
	std::lock_guard lock(monitor_->mutex_);
	++monitor_->summary_.load_requests;
	monitor_->writeRow(image_, pid_, 0, "dlopen_request", library_, requestForm(name), 0, 0);
	request_ = monitor_->summary_.rows;
}

void LoadTrace::enter(LoadStage stage) noexcept
{
	if (!monitor_) return;
	// Only a namespace denial can extend a lookup. Never attribute a later
	// dependency, parse or constructor failure to the preceding search.
	if (stage != LoadStage::NamespaceAccess) lookup_ = {};
	stage_ = stage;
	monitor_->record(image_, pid_, 0, "dlopen_stage", loadStageName(static_cast<uint64_t>(stage)),
		"entered", depth_, request_);
}

void LoadTrace::candidate(std::string_view source, std::string_view status) const noexcept
{
	if (monitor_) monitor_->record(image_, pid_, 0, "dlopen_candidate", source, status, depth_, request_);
}

void LoadTrace::scope(std::string_view origin, std::string_view policy, uint32_t id) noexcept
{
	if (!monitor_) return;
	PreserveErrno guard;
	std::lock_guard lock(monitor_->mutex_);
	monitor_->writeRow(image_, pid_, 0, "dlopen_scope", origin, policy, id, request_);
	lookup_ = { monitor_->summary_.rows, id };
}

void LoadTrace::owner(bool soname, bool local, bool visible, uint32_t id) noexcept
{
	if (!monitor_) return;
	lookup_.hidden_candidates += !visible;
	monitor_->record(image_, pid_, 0, "dlopen_owner", soname ? "soname" : "registered_file",
		local ? "local" : visible ? "inherited" : "not_visible", id, request_);
}

void LoadTrace::link(bool allow_all, bool searched, uint32_t id) noexcept
{
	if (!monitor_) return;
	++lookup_.links_checked;
	lookup_.links_searched += searched;
	monitor_->record(image_, pid_, 0, "dlopen_link", allow_all ? "all" : searched ? "listed" : "unlisted",
		searched ? "searched" : "skipped", id, request_);
}

uint32_t LoadTrace::mappedPathId(std::string_view guest_path) const noexcept
{
	if (!monitor_ || classifyAppFile(guest_path) != AppFile::SharedObject) return 0;
	return monitor_->appPathId(guest_path);
}

void LoadTrace::beginDependency(std::string_view name) noexcept
{
	++depth_;
	enter(LoadStage::Dependency);
	if (monitor_) monitor_->record(image_, pid_, 0, "dlopen_needed", libraryName(name),
		requestForm(name), depth_, request_);
}

void LoadTrace::finish(ErrorCode code) const noexcept
{
	if (!monitor_) return;
	PreserveErrno guard;
	std::lock_guard lock(monitor_->mutex_);
	auto &s = monitor_->summary_;
	if (code != ErrorCode::Ok)
	{
		if (s.load_failures == 0) s.first_load_request = request_;
		++s.load_failures;
		s.last_load_request = request_;
		s.last_load_stage = static_cast<uint64_t>(stage_);
		s.last_load_depth = depth_;
		s.last_lookup = lookup_;
		monitor_->writeRow(image_, pid_, 0, "dlopen_stage", loadStageName(s.last_load_stage),
			to_string(code), depth_, request_);
	}
	monitor_->writeRow(image_, pid_, 0, "dlopen", library_, to_string(code), depth_, request_);
}

// Called under the same lock as the matching svc and vfs rows. Presence is
// established by a later name lookup, never by reading an already-open fd.
void RunMonitor::recordAppPath(uint64_t image, uint32_t pid, const SvcEvent &e, int64_t error,
	bool destination) noexcept
{
	const auto kind = destination ? e.rename_target : e.app_file;
	const auto id = destination ? e.rename_target_id : e.app_path_id;
	const bool missing = !e.missing_path.empty() && destination == e.rename_destination_missing;
	std::string_view action = e.name;
	constexpr auto exclusive = vfs::kOCreate | vfs::kOExclusive;
	if (action == "openat" && !error && (e.args[2] & exclusive) == exclusive)
		action = "create_exclusive";
	else if (action == "renameat" || action == "renameat2")
	{
		if (destination) action = missing ? "rename_to_missing" : "rename_to";
		else action = missing ? "rename_from_missing" : "rename_from";
	}
	else if (e.empty_path_fd)
		action = action == "newfstatat" ? "stat_fd" : "access_fd";

	auto &counts = summary_.app_paths;
	++counts.records;
	const bool numbered = id && id <= path_states_.size();
	writeRow(image, pid, e.tid, "app_path", appFileName(kind), action, numbered ? id : 0, e.seq);
	if (!numbered)
	{
		++counts.unnumbered;
		return;
	}
	auto &path = path_states_[id - 1];
	path.published = true;
	if (missing)
	{
		++counts.misses;
		path.missed = true;
		path.pending_row = summary_.rows;
		path.reason = e.path_miss;
		writeRow(image, pid, e.tid, "app_lookup", appFileName(kind), missName(path.reason), id, e.seq);
		return;
	}
	const bool named = action == "openat" || action == "mkdirat" || action == "newfstatat" ||
		action == "faccessat" || action == "faccessat2" || action == "readlinkat" || action == "fchmodat";
	if (!error && (named || action == "create_exclusive" || action == "rename_to"))
		path.pending_row = 0;
	// A failed rename has two operands. Do not ascribe an unlocalized
	// access error to either name, or an fd failure to a previous name.
	if (!error || (!named && action != "unlinkat" && action != "statfs")) return;
	std::string_view reason;
	if (error == svc::kErofs) reason = "read_only";
	else if (error == svc::kEacces) reason = "access_denied";
	else if (error == svc::kEnotdir) reason = "not_directory";
	else if (error == svc::kEloop) reason = "symlink_loop";
	else return;
	writeRow(image, pid, e.tid, "app_lookup", appFileName(kind), reason, id, e.seq);
}

// A request and its outcome share the syscall issue sequence. Keep
// offsets, mapping lengths and transferred bytes in distinct statuses.
void RunMonitor::recordAppFile(uint64_t image, uint32_t pid, const SvcEvent &e, int64_t error) noexcept
{
	enum class Value { Zero, Result, Length, Write };
	struct Operation
	{
		std::string_view call, success, failure;
		Value value;
	};
	static constexpr Operation operations[] = {
		{ "openat", "opened", "open_failed", Value::Zero },
		{ "read", "read", "read_failed", Value::Result },
		{ "pread64", "pread", "pread_failed", Value::Result },
		{ "write", "write", "write_failed", Value::Write },
		{ "pwrite64", "pwrite", "pwrite_failed", Value::Write },
		{ "writev", "writev", "writev_failed", Value::Write },
		{ "lseek", "seek", "seek_failed", Value::Result },
		{ "mmap", "mapped", "map_failed", Value::Length },
		{ "ftruncate", "truncated", "truncate_failed", Value::Length },
		{ "fsync", "synced", "sync_failed", Value::Zero },
		{ "fdatasync", "synced", "sync_failed", Value::Zero },
		{ "close", "closed", "close_failed", Value::Zero },
	};
	for (const auto &op : operations)
	{
		if (op.call != e.name) continue;
		const auto kind = appFileName(e.app_file);
		int64_t value = error;
		if (!error && op.value != Value::Zero)
			value = static_cast<int64_t>(op.value == Value::Length ? e.args[1] : e.result);
		writeRow(image, pid, e.tid, "app_file", kind, error ? op.failure : op.success, value, e.seq);

		const bool known = e.transfer_limit != UINT32_MAX;
		const bool partial = !error && known && e.result < e.transfer_limit;
		if (op.value == Value::Write)
		{
			auto &writes = summary_.app_writes;
			++writes.calls;
			writes.failed += error != 0;
			writes.short_writes += partial;
			if (!error) writes.written_bytes += e.result;
			if (!writes.first_incomplete_row && (error || partial))
				writes.first_incomplete_row = summary_.rows;
		}
		if (known)
			writeRow(image, pid, e.tid, "app_transfer", kind, error ? "failed" : partial ? "short" : "complete",
				e.transfer_limit, e.seq);
		return;
	}
}

uint64_t RunMonitor::observe(EventBus &bus, uint32_t pid, uint32_t parent_pid)
{
	uint64_t image;
	{
		PreserveErrno guard;
		std::lock_guard lock(mutex_);
		image = ++summary_.images;
		writeRow(image, pid, 0, "process", "image", "created", parent_pid, 0);
	}
	const auto self = shared_from_this();
	bus.addThreadListener([self, image, pid](const ThreadEvent &e) {
		self->record(image, pid, e.tid, "thread", threadEventKindName(e.kind), "observed", e.parent_tid, e.id);
	});
	bus.addMemoryListener([self, image, pid](const MemoryEvent &e) {
		self->record(image, pid, 0, "memory", memoryOpName(e.op), e.replaced ? "replaced" : "observed",
			static_cast<int64_t>(e.size));
	});
	bus.addModuleListener([self, image, pid](const ModuleEvent &e) {
		const auto kind = moduleEventKindName(e.kind);
		self->record(image, pid, 0, "module", kind, e.ok ? "ok" : "failed", 0, e.id);
		if (e.kind != ModuleEventKind::Load) return;
		const auto basename = [](std::string_view path) {
			return path.substr(path.find_last_of("/\\") + 1);
		};
		// DT_SONAME and the mapped filename can differ. The load event
		// precedes relocation, constructors and any Application callback.
		const auto name = basename(e.soname);
		const auto file = basename(e.detail);
		if (!name.empty())
			self->record(image, pid, 0, "library", name, e.detail == "virtual" ? "virtual" : "soname", 0, e.id);
		if (file.ends_with(".so"))
			self->record(image, pid, 0, "library", file, e.ok ? "mapped" : "failed", e.app_path_id, e.id);
	});
	bus.addJniListener([self, image, pid](const JniEvent &e) {
		self->record(image, pid, e.tid, "jni", jniEventKindName(e.kind), "failed", 0, e.id);
	});
	bus.addSvcListener([self, image, pid](const SvcEvent &e) {
		PreserveErrno guard;
		std::lock_guard lock(self->mutex_);
		auto &s = self->summary_;
		const bool syscall = e.kind == SvcKind::Syscall;
		const int64_t result = static_cast<int64_t>(e.result);
		const int64_t error = syscall && result < 0 && result >= -4095 ? -result : 0;
		s.syscalls += syscall;
		s.errors += error != 0;
		self->writeRow(image, pid, e.tid, "svc", syscall ? std::string_view(e.name) : svcKindName(e.kind),
			svcSupportName(e.support), error, e.seq);
		if (syscall && e.support != SvcSupport::Supported)
		{
			// Gap row references must continue to point to the svc completion.
			recordGap(s, e.number, e.support);
			if (e.number == svc::kSysPrctl)
				self->writeRow(image, pid, e.tid, "svc_option", "prctl",
					prctlOption(static_cast<uint32_t>(e.args[0])), 0, e.seq);
		}
		if (syscall && e.number == svc::kSysRtSigaction)
		{
			constexpr std::string_view kinds[]{ "none", "query", "default", "ignore", "handler" };
			static_assert(std::size(kinds) == static_cast<size_t>(SignalDisposition::Handler) + 1);
			const auto index = static_cast<size_t>(e.signal_disposition);
			if (index && index < std::size(kinds))
				self->writeRow(image, pid, e.tid, "svc_option", "rt_sigaction", kinds[index],
					static_cast<uint32_t>(e.args[0]), e.seq);
		}
		if (syscall && e.number == svc::kSysSocket)
			self->writeRow(image, pid, e.tid, "svc_option", "socket",
				socketFamily(static_cast<uint32_t>(e.args[0])), socketType(static_cast<uint32_t>(e.args[1])), e.seq);
		if (syscall && e.number == svc::kSysClockGettime && (error || static_cast<int32_t>(e.args[0]) < 0))
			self->writeRow(image, pid, e.tid, "svc_option", "clock_gettime", "clock_id",
				static_cast<int32_t>(e.args[0]), e.seq);
		if (syscall && e.number == svc::kSysMadvise &&
			(error || static_cast<uint32_t>(e.args[2]) == 8 ||
			 static_cast<uint32_t>(e.args[2]) == 18 || static_cast<uint32_t>(e.args[2]) == 19))
			self->writeRow(image, pid, e.tid, "svc_option", "madvise",
				memoryAdvice(static_cast<uint32_t>(e.args[2])), 0, e.seq);
		if (syscall && e.log_writer_connected)
			self->writeRow(image, pid, e.tid, "svc_option", "connect", "log_writer", 0, e.seq);
		if (syscall && e.log_datagram)
		{
			constexpr std::string_view buffers[]{ "main", "radio", "events", "system", "crash", "stats" };
			constexpr std::string_view priorities[]{ "unknown", "default", "verbose", "debug", "info", "warn", "error", "fatal", "silent" };
			const auto buffer = e.log_buffer < std::size(buffers) ? buffers[e.log_buffer] : "discarded";
			const auto priority = e.log_priority < std::size(priorities) ? priorities[e.log_priority] : "unknown";
			self->writeRow(image, pid, e.tid, "android_log", buffer,
				buffer == "events" || buffer == "stats" ? "binary" : priority, e.log_payload_size, e.seq);
		}
		if (syscall && !e.missing_path.empty())
		{
			self->writeRow(image, pid, e.tid, "vfs", missingArea(e.missing_path), "missing", error, e.seq);
			if (e.number == svc::kSysConnect)
				self->writeRow(image, pid, e.tid, "svc_option", "connect", missingUnixPeer(e.missing_path), 0, e.seq);
		}
		// svc.value is errno. Preserve the actual result even for a null wait
		// status pointer and for reads outside the classified app directories.
		if (syscall && e.pipe_inode)
		{
			self->writeRow(image, pid, e.tid, "pipe", e.name, "complete", e.pipe_inode, e.seq);
			if (e.number == svc::kSysWrite || e.number == svc::kSysWritev)
				self->writeRow(image, pid, e.tid, "write_result", e.name, "pipe", result, e.seq);
		}
		if (syscall && e.number == svc::kSysWait4)
		{
			const auto requested = static_cast<int32_t>(e.args[0]);
			self->writeRow(image, pid, e.tid, "wait_result", "wait4",
				e.args[2] & 1 ? "poll" : "blocking", result, requested > 0 ? requested : 0);
		}
		if (syscall && e.app_file == AppFile::None &&
			(e.number == svc::kSysRead || e.number == svc::kSysPread64))
		{
			constexpr std::string_view sources[]{ "unclassified", "file", "system", "proc", "sys", "device",
				"pipe", "socket", "event", "timer", "stdio", "directory",
				"proc_maps", "proc_status", "proc_stat", "proc_cmdline", "proc_comm", "proc_auxv",
				"proc_mem", "proc_version", "proc_cpuinfo" };
			static_assert(std::size(sources) == static_cast<size_t>(ReadSource::ProcCpuinfo) + 1);
			self->writeRow(image, pid, e.tid, "read_result", e.name,
				sources[static_cast<size_t>(e.read_source)], result, e.seq);
		}
		if (syscall && e.app_file != AppFile::None)
		{
			self->recordAppPath(image, pid, e, error, false);
			self->recordAppFile(image, pid, e, error);
		}
		if (syscall && e.rename_target != AppFile::None)
			self->recordAppPath(image, pid, e, error, true);
		if (!syscall || e.result || e.support != SvcSupport::Supported) return;
		const uint64_t kind = e.name == "kill" ? 1 : e.name == "tkill" ? 2 : e.name == "tgkill" ? 3 : 0;
		if (!kind || (kind != 2 && static_cast<uint32_t>(e.args[0]) != pid)) return;
		const auto number = static_cast<uint32_t>(e.args[kind == 3 ? 2 : 1]);
		const auto target = static_cast<uint32_t>(e.args[kind == 3 ? 1 : 0]);
		if (!number || number > 64 || !target || target > INT32_MAX) return;
		self->writeRow(image, pid, e.tid, "signal", e.name, "accepted", number, target);
		if (image != 1) return;
		s.signal_row = s.rows;
		s.signal_number = number;
		s.signal_tid = e.tid;
		s.signal_target = target;
		s.signal_kind = kind;
	});
	return image;
}
} // namespace duckemu::runtime::observer
