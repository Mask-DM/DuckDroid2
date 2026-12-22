// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/virtual_file_system.hpp"

#include <algorithm>
#include <filesystem>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unordered_map>
#include <utility>
#include <vector>

#include "runtime/vfs/dir_file.hpp"
#include "runtime/vfs/event_file.hpp"

#include "runtime/clock/runtime_clock.hpp"
#include "runtime/device/device_profile.hpp"
#include "runtime/vfs/backends/host_ro_fs.hpp"
#include "runtime/vfs/backends/host_paths.hpp"
#include "runtime/vfs/backends/overlay_fs.hpp"
#include "runtime/vfs/backends/proc_fs.hpp"
#include "runtime/vfs/backends/sandbox_fs.hpp"
#include "runtime/vfs/backends/synthetic_mount_fs.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

constexpr int64_t kAtFdcwd = -100;
constexpr uint32_t kRootMountId = 1;
constexpr uint32_t kProcMountId = 2;
constexpr uint32_t kFirstSyntheticMountId = 3;

Result<void> checkAccessMode(const VfsConfig &config, const FileStat &node, uint64_t mode)
{
	if (config.uid == 0)
	{
		if (!(mode & kAccessExecute) || S_ISDIR(node.mode) || (node.mode & 0111)) return {};
	}
	else
	{
		const int shift = node.uid == config.uid ? 6 : (node.gid == config.gid ? 3 : 0);
		if (((node.mode >> shift) & mode) == mode) return {};
	}
	return Error{ ErrorCode::PermissionDenied, "file permissions deny access" };
}

} // namespace

VirtualFileSystem::VirtualFileSystem(RuntimeMemory &memory, VfsConfig config)
	: memory_(memory)
	, config_(std::move(config))
	, android_log_(std::make_shared<AndroidLogBuffer>())
	, binder_([this] { notifyActivity(); })
{
	std::vector<HostRoFs *> lowers;
	host_roots_.reserve(config_.host_roots.size());
	for (const std::string &root : config_.host_roots)
	{
		if (root.empty())
		{
			continue;
		}
		host_roots_.push_back(std::make_unique<HostRoFs>(root));
		lowers.push_back(host_roots_.back().get());
	}
	if (!config_.write_root.empty())
	{
		sandbox_ = std::make_unique<SandboxFs>(config_.write_root, config_.uid);
	}
	overlay_ = std::make_unique<OverlayFs>(sandbox_.get(), std::move(lowers));
	proc_ = std::make_shared<ProcFs>(overlay_.get(), [this] { return procContext(); });

	mounts_ = std::make_unique<MountTable>();
	mounts_->add(Mount{ "", overlay_.get(), sandbox_ == nullptr, kRootMountId, false });
	mounts_->add(Mount{ "/proc", proc_.get(), true, kProcMountId, true });

	uint32_t next_mount_id = kFirstSyntheticMountId;
	synthetic_.reserve(config_.synthetic_mounts.size());
	for (const SyntheticMountConfig &entry : config_.synthetic_mounts)
	{
		if (entry.files == nullptr)
		{
			continue;
		}
		auto backend =
			std::make_unique<SyntheticMountFs>(entry.prefix, entry.files, next_mount_id++);
		mounts_->add(Mount{ entry.prefix, backend.get(), true,
			static_cast<uint32_t>(next_mount_id - 1), true });
		synthetic_.push_back(std::move(backend));
	}

	// 0/1/2 are real entries in the descriptor table; only the runtime's
	// host-side stdio objects are permanent.
	for (uint64_t fd = 0; fd < 3; ++fd)
	{
		auto file = std::make_shared<StdioFile>(static_cast<int>(fd));
		file->setOpenFlags(fd == 0 ? 0 : 1);
		file->setCloseable(false);
		(void)fds_.install(fd, std::move(file));
	}
}

VirtualFileSystem::~VirtualFileSystem()
{
	releaseDescriptors();
}

void VirtualFileSystem::releaseDescriptors()
{
	if (!fds_.size()) return;
	// Exit or a committed exec may drop the last pipe endpoint. A sibling
	// must see EOF/HUP or ERR even if no explicit close syscall ran.
	fds_ = FdTable{};
	notifyActivity();
}

Result<std::string> VirtualFileSystem::normalizePath(std::string_view path) const
{
	std::string result;
	size_t begin = 0;
	while (begin <= path.size())
	{
		const size_t slash = path.find('/', begin);
		const auto part = path.substr(begin, slash == path.npos ? path.npos : slash - begin);
		const bool parent = part == "..";
		if (!part.empty() && part != "." && !parent)
		{
			result += '/';
			result += part;
		}
		else if (!result.empty() && (parent || part == "." || slash == path.npos))
		{
			// A dot, parent component or trailing slash requires a real directory.
			// For an overlay link the parent belongs to its target, not the spelling.
			auto mounted = resolveMount(result);
			if (!mounted.ok()) return mounted.error();
			const auto &point = mounted.value();
			if (point.mount->backend == overlay_.get())
			{
				// Keep the guest spelling for /./ and trailing separators, so a
				// miss and a later create use the same monitored path. If these
				// components end the path, a link before them is still nonfinal.
				const bool terminal = !parent && slash == path.npos;
				auto node = overlay_->resolveRead(point.relative, !terminal);
				if (!node.ok()) return node.error();
				const bool terminal_link = terminal && node.value().symlink;
				if (terminal_link)
				{
					node = overlay_->resolveRead(point.relative);
					if (!node.ok()) return node.error();
				}
				const auto &entry = node.value();
				if (!entry.directory) return Error{ ErrorCode::NotDirectory, result };
				if (parent || terminal_link)
				{
					const auto &root = entry.upper ? sandbox_->canonicalRootPath() :
						static_cast<const HostRoFs *>(entry.backend)->canonicalRootPath();
					const auto relative = std::filesystem::path(entry.path).lexically_relative(root);
					if (relative.empty() || *relative.begin() == "..")
						return Error{ ErrorCode::NotFound, result };
					result = relative == "." ? "" : "/" + relative.string();
				}
			}
			else
			{
				std::string directory = result;
				bindProcPath(directory, true);
				auto actual = resolveMount(directory);
				if (!actual.ok()) return actual.error();
				auto metadata = actual.value().mount->backend->stat(directory, actual.value().relative);
				if (!metadata.ok()) return metadata.error();
				if (!S_ISDIR(metadata.value().mode)) return Error{ ErrorCode::NotDirectory, result };
			}
			if (parent && !result.empty()) result.resize(result.rfind('/'));
		}
		if (slash == path.npos) break;
		begin = slash + 1;
	}
	return result.empty() ? std::string("/") : result;
}

Result<std::string> VirtualFileSystem::resolvePath(uint64_t dirfd, std::string_view path) const
{
	if (path.empty())
	{
		return Error{ ErrorCode::NotFound, "empty path" };
	}
	if (path.front() == '/')
	{
		return normalizePath(path);
	}
	std::string combined;
	if (static_cast<int64_t>(dirfd) != kAtFdcwd)
	{
		File *directory = fds_.find(dirfd);
		if (directory == nullptr)
		{
			return Error{ ErrorCode::BadFileDescriptor, "dirfd is not open" };
		}
		if (directory->kind() != FileKind::Directory)
		{
			return Error{ ErrorCode::NotDirectory, "dirfd is not a directory" };
		}
		auto status = directory->stat();
		if (!status.ok()) return status.error();
		if (status.value().link_count == 0)
			return Error{ ErrorCode::NotFound, "directory no longer linked" };
		auto current = directory->currentPath();
		if (!current.ok()) return current.error();
		combined = std::move(current).value();
	}
	else
	{
		combined = "/";
	}
	combined += '/';
	combined.append(path);
	// ".." is clamped at the namespace root by normalizePath.
	return normalizePath(combined);
}

Result<MountPoint> VirtualFileSystem::resolveMount(const std::string &guest_path) const
{
	return mounts_->resolve(guest_path);
}

void VirtualFileSystem::applyOwner(FileStat &stat) const
{
	stat.uid = config_.uid;
	stat.gid = config_.gid;
	// An injected wall clock makes every timestamp replay-identical; host mode
	// keeps the real file times.
	if (config_.clock != nullptr && config_.clock->wallTimeInjected())
	{
		const uint64_t ns = config_.clock->wallTimeNs();
		const int64_t seconds = static_cast<int64_t>(ns / 1000000000ULL);
		const int64_t nanoseconds = static_cast<int64_t>(ns % 1000000000ULL);
		stat.atime_seconds = seconds;
		stat.atime_nanoseconds = nanoseconds;
		stat.mtime_seconds = seconds;
		stat.mtime_nanoseconds = nanoseconds;
		stat.ctime_seconds = seconds;
		stat.ctime_nanoseconds = nanoseconds;
	}
}

ProcContext VirtualFileSystem::procContext() const
{
	ProcContext context;
	context.pid = config_.pid;
	context.tid = config_.tid;
	context.parent_pid = config_.parent_pid;
	context.initial_stack_pointer = config_.initial_stack_pointer;
	context.umask = config_.umask;
	context.tracer_pid = config_.tracer_pid ? config_.tracer_pid() : 0;
	context.trace_stopped = config_.trace_stopped && config_.trace_stopped();
	context.progname = config_.progname;
	context.comm = context.leader_comm = config_.progname.substr(0, 15);
	context.memory = &memory_;
	context.resolve_region_name = region_names_;
	if (thread_info_)
	{
		auto thread = thread_info_();
		context.tid = thread.tid;
		context.comm = thread.comm;
		context.leader_comm = thread.leader_comm;
		context.nice_value = thread.nice_value;
		context.leader_nice_value = thread.leader_nice_value;
		context.thread_count = thread.thread_count;
		context.tasks = std::move(thread.tasks);
	}
	else
	{
		context.tasks.push_back({ context.tid, context.comm, context.nice_value });
	}
	context.descriptors = &fds_;
	context.fd_info = [this](uint32_t fd) { return fdInfo(fd); };
	context.auxv = auxv_;
	context.device = config_.device;
	return context;
}

Result<std::string> VirtualFileSystem::fdInfo(uint32_t fd) const
{
	auto *file = fds_.find(fd);
	if (!file) return Error{ ErrorCode::NotFound, "descriptor closed" };
	const auto status = statFd(fd);
	if (!status.ok()) return status.error();
	const auto cloexec = fds_.closeOnExec(fd);
	if (!cloexec.ok()) return cloexec.error();
	uint64_t position = 0;
	switch (file->kind())
	{
	case FileKind::Host:
	{
		const auto offset = file->seek(0, SEEK_CUR);
		if (!offset.ok()) return offset.error();
		position = offset.value();
		break;
	}
	case FileKind::Memory:
		position = static_cast<MemoryFile *>(file)->position();
		break;
	case FileKind::Static:
		position = static_cast<StaticFile *>(file)->position();
		break;
	case FileKind::Directory:
		position = static_cast<DirFile *>(file)->position();
		break;
	default:
		break;
	}
	std::ostringstream out;
	out << "pos:\t" << position << "\nflags:\t0" << std::oct
	    << (file->openFlags() | (cloexec.value() ? kOCloExec : 0)) << std::dec << '\n';
	if (file->path().starts_with('/'))
	{
		const auto mount = resolveMount(std::string(file->path()));
		if (!mount.ok()) return mount.error();
		out << "mnt_id:\t" << mount.value().mount->id << '\n';
	}
	out << "ino:\t" << status.value().inode << '\n';
	return out.str();
}

void VirtualFileSystem::bindProcPath(std::string &path, bool follow_final) const
{
	if (path.starts_with("/proc/self/") || (follow_final && path == "/proc/self"))
		path.replace(6, 4, std::to_string(config_.pid));
	else if (path.starts_with("/proc/thread-self/") || (follow_final && path == "/proc/thread-self"))
		path.replace(6, 11, std::to_string(config_.pid) + "/task/" + std::to_string(procContext().tid));
}

std::optional<uint32_t> VirtualFileSystem::procDescriptor(std::string_view path) const
{
	if (!isProcPath(path) || path.find("/fd/") == std::string_view::npos) return std::nullopt;
	const auto context = procContext();
	const auto node = procPath(path.substr(6), context);
	if (!node || !node->name.starts_with("fd/")) return std::nullopt;
	return procNumber(node->name.substr(3));
}

Result<uint64_t> VirtualFileSystem::open(uint64_t dirfd,
	std::string_view path,
	uint64_t flags,
	uint64_t mode)
{
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	if ((flags & kONoFollow) && (resolved.value() == "/proc/self" ||
		resolved.value() == "/proc/thread-self"))
		return Error{ ErrorCode::SymlinkLoop, resolved.value() };
	bindProcPath(resolved.value(), true);
	if (const auto fd = procDescriptor(resolved.value()))
	{
		auto *target = fds_.find(*fd);
		if (!target) return Error{ ErrorCode::NotFound, resolved.value() };
		if (flags & kONoFollow) return Error{ ErrorCode::SymlinkLoop, resolved.value() };
		if (writesRequested(flags)) return Error{ ErrorCode::ReadOnly, resolved.value() };
		if (target->kind() != FileKind::Host)
			return Error{ ErrorCode::NoDeviceAddress, "reopen requires a regular file" };
		if (flags & kODirectory) return Error{ ErrorCode::NotDirectory, resolved.value() };
		if ((target->openFlags() & kAccessModeMask) == 1)
			return Error{ ErrorCode::PermissionDenied, "write-only file" };
		auto access = accessFd(*fd, kAccessRead);
		if (!access.ok()) return access.error();
		auto copy = static_cast<HostFile *>(target)->reopenReadOnly();
		if (!copy.ok()) return copy.error();
		copy.value()->setOpenFlags(flags);
		return fds_.insertShared(std::move(copy.value()), FdTable::kFirstGuestFd, flags & kOCloExec);
	}
	const std::string &guest_path = resolved.value();
	auto mount = resolveMount(guest_path);
	if (!mount.ok())
	{
		return mount.error();
	}
	if ((flags & kOCreate) != 0)
	{
		mode &= ~config_.umask;
	}
	auto file = mount.value().mount->backend->open(guest_path, mount.value().relative, flags, mode);
	if (!file.ok())
	{
		// The backends answer EISDIR for a directory; a read-only open turns
		// that into a snapshot descriptor. A write intent keeps the error.
		if (file.error().code == ErrorCode::IsDirectory && !writesRequested(flags))
		{
			return openDirectory(guest_path, mount.value(), flags);
		}
		return file.error();
	}
	file.value()->setOpenFlags(flags);
	if (mount.value().mount->synthetic_identity)
	{
		file.value()->setIdentity(
			syntheticIdentity(mount.value().mount->id, guest_path));
	}
	return fds_.insertShared(std::shared_ptr<File>(std::move(file.value())),
		FdTable::kFirstGuestFd, (flags & kOCloExec) != 0);
}

Result<uint64_t> VirtualFileSystem::openDirectory(const std::string &guest_path,
	const MountPoint &mount_point,
	uint64_t flags)
{
	const Mount &mount = *mount_point.mount;
	auto status = mount.backend->stat(guest_path, mount_point.relative);
	if (!status.ok())
	{
		return status.error();
	}
	auto entries = mount.backend->readdir(guest_path, mount_point.relative);
	if (!entries.ok())
	{
		return entries.error();
	}

	FileStat metadata = status.value();
	VnodeIdentity self{ metadata.device, metadata.inode };
	if (mount.synthetic_identity)
	{
		self = syntheticIdentity(mount.id, guest_path);
		metadata.device = self.device;
		metadata.inode = self.inode;
	}

	// Child mounts are visible in their parent's listing. The name belongs to
	// the parent mount, but its identity belongs to the child mount.
	for (const Mount &child_mount : mounts_->mounts())
	{
		if (child_mount.prefix.empty())
		{
			continue;
		}
		const size_t slash = child_mount.prefix.find_last_of('/');
		const std::string parent = slash == 0 ? "/" : child_mount.prefix.substr(0, slash);
		if (parent != guest_path)
		{
			continue;
		}
		const std::string name = child_mount.prefix.substr(slash + 1);
		auto existing = std::find_if(entries.value().begin(), entries.value().end(),
			[&name](const DirEntry &entry) { return entry.name == name; });
		if (existing != entries.value().end())
		{
			existing->type = kDirTypeDirectory;
			continue;
		}
		DirEntry entry;
		entry.name = name;
		entry.type = kDirTypeDirectory;
		entries.value().push_back(std::move(entry));
	}

	// Every entry's inode comes from the mount that would answer a stat of
	// that path, so getdents64 and fstatat always agree.
	for (DirEntry &entry : entries.value())
	{
		const std::string child_relative = mount_point.relative.empty() ?
							 entry.name :
							 mount_point.relative + "/" + entry.name;
		const std::string child_guest = MountTable::join(mount.prefix, child_relative);
		auto child = mounts_->resolve(child_guest);
		if (child.ok() && child.value().mount->synthetic_identity)
		{
			entry.ino = syntheticIdentity(child.value().mount->id, child_guest).inode;
		}
	}

	std::string parent_guest = "/";
	if (guest_path != "/")
	{
		const size_t slash = guest_path.find_last_of('/');
		parent_guest = slash == 0 ? "/" : guest_path.substr(0, slash);
	}
	uint64_t parent_inode = self.inode;
	if (parent_guest != guest_path)
	{
		auto parent = stat(static_cast<uint64_t>(kAtFdcwd), parent_guest);
		if (parent.ok())
		{
			parent_inode = parent.value().inode;
		}
	}

	std::vector<DirEntry> snapshot;
	snapshot.reserve(entries.value().size() + 2);
	snapshot.push_back(DirEntry{ ".", kDirTypeDirectory, self.inode });
	snapshot.push_back(DirEntry{ "..", kDirTypeDirectory, parent_inode });
	for (DirEntry &entry : entries.value())
	{
		snapshot.push_back(std::move(entry));
	}

	auto file = std::make_unique<DirFile>(guest_path, metadata, std::move(snapshot));
	if (mount.backend == proc_.get() && proc_->isDynamicDirectory(mount_point.relative))
	{
		// The first scan must see the newly installed directory descriptor too.
		file->setEntryProvider([weak = std::weak_ptr(proc_), guest_path, relative = mount_point.relative,
					       self, parent_inode]() -> Result<std::vector<DirEntry>> {
			const auto proc = weak.lock();
			if (!proc) return Error{ ErrorCode::NotFound, "proc instance released" };
			auto current = proc->readdir(guest_path, relative);
			if (!current.ok()) return current.error();
			std::vector<DirEntry> result{ { ".", kDirTypeDirectory, self.inode },
				{ "..", kDirTypeDirectory, parent_inode } };
			for (auto &entry : current.value())
			{
				entry.ino = syntheticIdentity(kProcMountId, guest_path + "/" + entry.name).inode;
				result.push_back(std::move(entry));
			}
			return result;
		});
	}
	// Ordinary directory entries are a snapshot. The permissions of a writable
	// directory can still change after open, rename or dup.
	if (sandbox_ && mount.backend == overlay_.get())
	{
		const auto upper = sandbox_->resolveExisting(mount_point.relative);
		if (upper.ok() && upper.value().directory)
		{
			auto attached = file->trackMetadata(upper.value().path, sandbox_->canonicalRootPath());
			if (!attached.ok()) return attached.error();
		}
	}
	file->setOpenFlags(flags);
	if (mount.synthetic_identity)
	{
		file->setIdentity(self);
	}
	return fds_.insertShared(std::shared_ptr<File>(std::move(file)),
		FdTable::kFirstGuestFd, (flags & kOCloExec) != 0);
}

Result<void> VirtualFileSystem::close(uint64_t fd)
{
	std::shared_ptr<File> file = fds_.shared(fd);
	if (!file)
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	if (fd < FdTable::kFirstGuestFd && !file->closeable())
	{
		return {};
	}
	auto removed = fds_.remove(fd);
	// The local pin must be released before observers inspect pipe EOF.
	file.reset();
	if (removed.ok())
	{
		notifyActivity();
	}
	return removed;
}

Result<void> VirtualFileSystem::changeMode(uint64_t dirfd, std::string_view path, uint64_t mode)
{
	const auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok()) return resolved.error();
	const auto mount = resolveMount(resolved.value());
	if (!mount.ok()) return mount.error();
	if (mount.value().mount->backend != overlay_.get())
		return Error{ ErrorCode::ReadOnly, "cannot change permissions on a synthetic mount" };

	const auto entry = overlay_->resolveRead(mount.value().relative);
	if (!entry.ok()) return entry.error();
	if (!entry.value().upper)
		return Error{ ErrorCode::ReadOnly, "cannot change permissions on a lower layer" };
	if (!entry.value().directory && path.ends_with('/'))
		return Error{ ErrorCode::NotDirectory, "fchmodat requires a directory" };
	return sandbox_->changeMode(entry.value().path, mode);
}

Result<void> VirtualFileSystem::mkdir(uint64_t dirfd, std::string_view path, uint64_t mode)
{
	// mkdir is allowed to create the trailing directory component itself.
	while (path.size() > 1 && path.back() == '/') path.remove_suffix(1);
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	auto mount = resolveMount(resolved.value());
	if (!mount.ok())
	{
		return mount.error();
	}
	return mount.value().mount->backend->mkdir(resolved.value(), mount.value().relative, mode & ~config_.umask);
}

Result<void> VirtualFileSystem::unlink(uint64_t dirfd,
	std::string_view path,
	bool remove_directory)
{
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	auto mount = resolveMount(resolved.value());
	if (!mount.ok())
	{
		return mount.error();
	}
	return mount.value().mount->backend->unlink(resolved.value(), mount.value().relative,
		remove_directory);
}

Result<void> VirtualFileSystem::rename(uint64_t old_dirfd,
	std::string_view old_path,
	uint64_t new_dirfd,
	std::string_view new_path)
{
	auto old_resolved = resolvePath(old_dirfd, old_path);
	if (!old_resolved.ok())
	{
		return old_resolved.error();
	}
	auto new_resolved = resolvePath(new_dirfd, new_path);
	if (!new_resolved.ok())
	{
		return new_resolved.error();
	}
	auto old_mount = resolveMount(old_resolved.value());
	if (!old_mount.ok())
	{
		return old_mount.error();
	}
	auto new_mount = resolveMount(new_resolved.value());
	if (!new_mount.ok())
	{
		return new_mount.error();
	}
	if (old_mount.value().mount != new_mount.value().mount)
	{
		return Error{ ErrorCode::CrossDevice,
			old_resolved.value() + " and " + new_resolved.value() + " are on different mounts" };
	}
	return old_mount.value().mount->backend->rename(old_resolved.value(),
		old_mount.value().relative, new_resolved.value(), new_mount.value().relative);
}

Result<void> VirtualFileSystem::truncateFd(uint64_t fd, uint64_t size)
{
	std::shared_ptr<File> file = fds_.shared(fd);
	if (!file)
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	return file->truncate(size);
}

Result<void> VirtualFileSystem::syncFd(uint64_t fd)
{
	std::shared_ptr<File> file = fds_.shared(fd);
	if (!file)
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	return file->sync();
}

Result<std::string> VirtualFileSystem::readLink(uint64_t dirfd, std::string_view path)
{
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	const std::string &guest_path = resolved.value();

	if (guest_path == "/proc/self") return std::to_string(config_.pid);
	if (guest_path == "/proc/thread-self")
		return std::to_string(config_.pid) + "/task/" + std::to_string(procContext().tid);

	std::string_view rest;
	if (isProcPath(guest_path))
	{
		const auto context = procContext();
		const auto node = procPath(std::string_view(guest_path).substr(6), context);
		if (node) rest = node->name;
	}

	if (rest == "exe")
	{
		return config_.device != nullptr ? config_.device->executable_path :
						   std::string("/system/bin/app_process64");
	}
	if (rest == "cwd" || rest == "root")
	{
		return std::string("/");
	}
	if (rest.rfind("fd/", 0) == 0)
	{
		const auto fd = procNumber(rest.substr(3));
		File *file = fd ? fds_.find(*fd) : nullptr;
		if (file == nullptr)
		{
			return Error{ ErrorCode::NotFound, guest_path };
		}
		return fileLink(*file);
	}

	const auto mount = resolveMount(guest_path);
	if (!mount.ok()) return mount.error();
	if (mount.value().mount->backend == overlay_.get())
	{
		// Never return the host pathname used to reach the link. Read the
		// stored text without resolving or requiring the target.
		const auto leaf = overlay_->resolveRead(mount.value().relative, false);
		if (!leaf.ok()) return leaf.error();
		if (!leaf.value().symlink)
			return Error{ ErrorCode::InvalidArgument, guest_path + " is not a symlink" };
		std::error_code error;
		const auto target = std::filesystem::read_symlink(leaf.value().path, error);
		if (error) return errnoToError(error.value(), "cannot read " + guest_path);
		return target.string();
	}

	auto status = stat(dirfd, path);
	if (status.ok())
	{
		return Error{ ErrorCode::InvalidArgument, guest_path + " is not a symlink" };
	}
	return status.error();
}

Result<std::string> VirtualFileSystem::fileLink(File &file)
{
	switch (file.kind())
	{
	case FileKind::Pipe:
	{
		const auto status = file.stat();
		if (!status.ok()) return status.error();
		return "pipe:[" + std::to_string(status.value().inode) + "]";
	}
	case FileKind::Event:
		return std::string("anon_inode:[eventfd]");
	case FileKind::Timer:
		return std::string("anon_inode:[timerfd]");
	case FileKind::Epoll:
		return std::string("anon_inode:[eventpoll]");
	default:
		return file.currentPath();
	}
}

FileSystemStats VirtualFileSystem::fileSystemForPath(const std::string &guest_path) const
{
	// Kernel magic numbers (linux/magic.h).
	constexpr uint64_t kF2fsMagic = 0xF2F52010;
	constexpr uint64_t kErofsMagic = 0xE0F5E1E2;
	constexpr uint64_t kTmpfsMagic = 0x01021994;
	constexpr uint64_t kProcMagic = 0x9fa0;
	constexpr uint64_t kBlockSize = 4096;

	FileSystemStats stats;
	stats.block_size = kBlockSize;
	stats.fragment_size = kBlockSize;

	const auto under = [](const std::string &path, std::string_view prefix) {
		return path == prefix || path.rfind(std::string(prefix) + "/", 0) == 0;
	};

	if (under(guest_path, "/proc"))
	{
		stats.type = kProcMagic;
		return stats;
	}
	if (under(guest_path, "/dev"))
	{
		stats.type = kTmpfsMagic;
		stats.blocks = (256ull << 20) / kBlockSize;
		stats.blocks_free = stats.blocks_available = stats.blocks;
		stats.files = stats.blocks / 2;
		stats.files_free = stats.files;
		return stats;
	}
	if (under(guest_path, "/data"))
	{
		const uint64_t total = config_.device != nullptr ? config_.device->data_total_bytes :
								   (64ull << 30);
		const uint64_t available = config_.device != nullptr ? config_.device->data_free_bytes :
								       (32ull << 30);
		stats.type = config_.device != nullptr ? config_.device->data_file_system_type :
							 kF2fsMagic;
		stats.blocks = total / kBlockSize;
		stats.blocks_free = std::min(available / kBlockSize, stats.blocks);
		stats.blocks_available = stats.blocks_free;
		stats.files = stats.blocks / 4;
		stats.files_free = stats.files / 2;
		return stats;
	}

	// The system images and anything else the host roots stand in for are
	// read-only (erofs on Android 13+).
	stats.type = kErofsMagic;
	stats.blocks = (2ull << 30) / kBlockSize;
	stats.flags = kMountReadOnly;
	return stats;
}

Result<FileSystemStats> VirtualFileSystem::statfs(uint64_t dirfd, std::string_view path)
{
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	return fileSystemForPath(resolved.value());
}

Result<FileSystemStats> VirtualFileSystem::statfsFd(uint64_t fd)
{
	File *file = fds_.find(fd);
	if (file == nullptr)
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}

	constexpr uint64_t kPipefsMagic = 0x50495045;
	constexpr uint64_t kAnonInodeMagic = 0x09041934;
	switch (file->kind())
	{
	case FileKind::UnixSocket:
	{
		FileSystemStats stats;
		stats.type = 0x534f434b; // SOCKFS_MAGIC
		return stats;
	}
	case FileKind::Pipe:
	case FileKind::Event:
	case FileKind::Timer:
	case FileKind::Epoll:
	{
		FileSystemStats stats;
		stats.type = file->kind() == FileKind::Pipe ? kPipefsMagic : kAnonInodeMagic;
		return stats;
	}
	default:
		return fileSystemForPath(std::string(file->path()));
	}
}

void VirtualFileSystem::copyProcessStateFrom(const VirtualFileSystem &source)
{
	config_.initial_stack_pointer = source.config_.initial_stack_pointer;
	config_.main_stack_size = source.config_.main_stack_size;
	config_.progname = source.config_.progname;
	config_.umask = source.config_.umask;
}

void VirtualFileSystem::inheritDescriptors(const VirtualFileSystem &source, bool exec)
{
	fds_ = exec ? source.fds_.cloneForExec() : source.fds_;
	// Fork shares the cursor. Exec has already snapshotted dynamic entries
	// into the candidate table without modifying this image's callbacks.
	if (!exec)
	{
		for (const auto fd : fds_.numbers())
		{
			auto *file = fds_.find(fd);
			if (file->kind() == FileKind::Memory) static_cast<MemoryFile *>(file)->freeze();
			if (file->kind() == FileKind::Directory) static_cast<DirFile *>(file)->freeze();
		}
	}
	next_anonymous_inode_ = source.next_anonymous_inode_;
	activity_ = source.activity_;
	android_log_ = source.android_log_;
	file_locks_ = source.file_locks_;
}

Result<std::string> VirtualFileSystem::resolveHostExecutable(std::string_view path,
	std::string *canonical_guest_path) const
{
	auto resolved = resolvePath(kAtFdcwd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	auto mount = resolveMount(resolved.value());
	if (!mount.ok())
	{
		return mount.error();
	}
	if (!mount.value().mount->prefix.empty())
	{
		return Error{ ErrorCode::Unsupported, "executable is not in a host file system" };
	}
	auto host_file = [canonical_guest_path](std::string host_path, const std::string &root) {
		if (canonical_guest_path != nullptr)
		{
			const auto relative = std::filesystem::path(host_path).lexically_relative(root);
			*canonical_guest_path = (std::filesystem::path("/") / relative).string();
		}
		return host_path;
	};
	if (sandbox_)
	{
		auto entry = sandbox_->resolveExisting(mount.value().relative);
		if (entry.ok() && !entry.value().directory)
		{
			return host_file(std::move(entry).value().path, sandbox_->canonicalRootPath());
		}
	}
	for (const auto &root : host_roots_)
	{
		auto entry = root->resolve(mount.value().relative);
		if (entry.ok() && !entry.value().directory)
		{
			return host_file(std::move(entry).value().path, root->canonicalRootPath());
		}
	}
	return Error{ ErrorCode::NotFound, resolved.value() };
}

std::optional<std::string> VirtualFileSystem::guestPathForHostExecutable(std::string_view path) const
{
	std::error_code error;
	const auto canonical = std::filesystem::canonical(std::filesystem::path(path), error);
	if (error)
	{
		return std::nullopt;
	}
	const auto in_root = [&](const std::string &root) -> std::optional<std::string> {
		if (root.empty() || !isWithin(canonical, root))
		{
			return std::nullopt;
		}
		const auto candidate = std::filesystem::path("/") / canonical.lexically_relative(root);
		std::string guest_path;
		const auto resolved = resolveHostExecutable(candidate.string(), &guest_path);
		if (!resolved.ok() || resolved.value() != canonical.string())
		{
			return std::nullopt;
		}
		return guest_path;
	};
	if (sandbox_)
	{
		if (auto guest_path = in_root(sandbox_->canonicalRootPath()))
		{
			return guest_path;
		}
	}
	for (const auto &root : host_roots_)
	{
		if (auto guest_path = in_root(root->canonicalRootPath()))
		{
			return guest_path;
		}
	}
	return std::nullopt;
}

Result<FileStat> VirtualFileSystem::stat(uint64_t dirfd, std::string_view path, bool follow_final)
{
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	bindProcPath(resolved.value(), follow_final);
	const std::string &guest_path = resolved.value();
	auto mount = resolveMount(guest_path);
	if (!mount.ok())
	{
		return mount.error();
	}
	const auto *backend = mount.value().mount->backend;
	if (backend == proc_.get())
	{
		const auto descriptor = procDescriptor(guest_path);
		if (descriptor || guest_path == "/proc/self" || guest_path == "/proc/thread-self")
		{
			uint32_t permissions = 0777;
			if (descriptor)
			{
				auto *target = fds_.find(*descriptor);
				if (!target) return Error{ ErrorCode::NotFound, guest_path };
				if (follow_final) return statFd(*descriptor);
				const auto access = target->openFlags() & kAccessModeMask;
				permissions = access == 0 ? 0500 : (access == 1 ? 0300 : 0700);
			}
			FileStat link;
			const auto identity = syntheticIdentity(kProcMountId, guest_path);
			link.inode = identity.inode;
			link.device = identity.device;
			link.mode = S_IFLNK | permissions;
			link.size = descriptor ? 64 : 0;
			link.uid = config_.uid;
			link.gid = config_.gid;
			return link;
		}
		follow_final = true;
	}
	if (!follow_final && backend != overlay_.get())
		return Error{ ErrorCode::Unsupported, "this mount lacks symbolic link metadata" };
	auto stat = follow_final ? backend->stat(guest_path, mount.value().relative) :
		overlay_->statLeaf(guest_path, mount.value().relative);
	if (stat.ok())
	{
		if (mount.value().mount->synthetic_identity)
		{
			const VnodeIdentity identity =
				syntheticIdentity(mount.value().mount->id, guest_path);
			stat.value().device = identity.device;
			stat.value().inode = identity.inode;
		}
		if (!mount.value().mount->backend->systemOwned())
		{
			applyOwner(stat.value());
		}
	}
	return stat;
}

Result<uint64_t> VirtualFileSystem::createUnixSocket(uint32_t type, uint32_t flags)
{
	auto file = std::make_unique<UnixSocketFile>(allocateAnonymousInode(), type);
	file->setOpenFlags(2 | (flags & kONonblock)); // O_RDWR
	return add(std::move(file), (flags & kOCloExec) != 0);
}

Result<FileStat> VirtualFileSystem::statFd(uint64_t fd) const
{
	File *file = fds_.find(fd);
	if (file == nullptr)
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	auto stat = file->stat();
	if (stat.ok())
	{
		if (file->hasIdentity())
		{
			const VnodeIdentity identity = file->identity();
			stat.value().device = identity.device;
			stat.value().inode = identity.inode;
		}
		if (!file->systemOwned())
		{
			applyOwner(stat.value());
		}
	}
	return stat;
}

Result<std::shared_ptr<File> > VirtualFileSystem::describe(uint64_t fd)
{
	std::shared_ptr<File> file = fds_.shared(fd);
	if (!file)
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	return file;
}

uint64_t VirtualFileSystem::addActivityWaiter(std::function<void()> callback)
{
	std::lock_guard lock(activity_->mutex);
	const uint64_t id = activity_->next_id++;
	activity_->waiters.emplace(id, std::move(callback));
	return id;
}

void VirtualFileSystem::removeActivityWaiter(uint64_t id)
{
	std::lock_guard lock(activity_->mutex);
	activity_->waiters.erase(id);
}

void VirtualFileSystem::notifyActivity()
{
	// Never take a thread wake mutex under the shared subscription lock.
	// Copied callbacks have weak tokens and can safely race cancellation.
	std::vector<std::function<void()> > callbacks;
	{
		std::lock_guard lock(activity_->mutex);
		callbacks.reserve(activity_->waiters.size());
		for (const auto &entry : activity_->waiters)
		{
			callbacks.push_back(entry.second);
		}
	}
	for (const auto &callback : callbacks)
	{
		if (callback)
		{
			callback();
		}
	}
}

Result<uint64_t> VirtualFileSystem::duplicate(uint64_t fd, uint64_t minimum)
{
	auto file = describe(fd);
	if (!file.ok())
	{
		return file.error();
	}
	return fds_.insertShared(file.value(), minimum);
}

Result<void> VirtualFileSystem::duplicateTo(uint64_t fd, uint64_t target, bool close_on_exec)
{
	if (fd == target)
	{
		// dup2 on an open descriptor is a successful no-op; validate the
		// source so a closed fd still reports EBADF.
		auto source = describe(fd);
		if (!source.ok())
		{
			return source.error();
		}
		return {};
	}
	auto file = describe(fd);
	if (!file.ok())
	{
		return file.error();
	}
	auto assigned = fds_.assign(target, file.value(), close_on_exec);
	if (assigned.ok())
	{
		notifyActivity();
	}
	return assigned;
}

Result<void> VirtualFileSystem::accessFd(uint64_t fd, uint64_t mode)
{
	if (fd == static_cast<uint64_t>(kAtFdcwd)) return access(fd, ".", mode);
	const auto *file = fds_.find(fd);
	if (!file) return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	if (mode == 0) return {};
	const auto status = statFd(fd);
	if (!status.ok()) return status.error();
	const auto &node = status.value();
	if (mode & kAccessWrite)
	{
		const bool read_only = file->kind() == FileKind::Directory
			? !static_cast<const DirFile *>(file)->onWritableLayer()
			: file->rootFile().has_value();
		if (read_only) return Error{ ErrorCode::PermissionDenied, "read-only mount" };
	}
	return checkAccessMode(config_, node, mode);
}

Result<void> VirtualFileSystem::access(uint64_t dirfd, std::string_view path, uint64_t mode, bool follow_final)
{
	auto resolved = resolvePath(dirfd, path);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	auto mount = resolveMount(resolved.value());
	if (!mount.ok())
	{
		return mount.error();
	}
	if (mount.value().mount->backend == proc_.get())
	{
		if (follow_final)
		{
			const auto fd = procDescriptor(resolved.value());
			if (fd)
			{
				if (!fds_.find(*fd)) return Error{ ErrorCode::NotFound, resolved.value() };
				return accessFd(*fd, mode);
			}
		}
		else
		{
			const auto node = stat(dirfd, path, false);
			if (!node.ok()) return node.error();
			if (S_ISLNK(node.value().mode)) return checkAccessMode(config_, node.value(), mode);
		}
		bindProcPath(resolved.value(), true);
		mount = resolveMount(resolved.value());
		if (!mount.ok()) return mount.error();
		follow_final = true;
	}
	if (!follow_final)
	{
		if (mount.value().mount->backend != overlay_.get())
			return Error{ ErrorCode::Unsupported, "this mount lacks symbolic link metadata" };
		const auto leaf = overlay_->resolveRead(mount.value().relative, false);
		if (!leaf.ok()) return leaf.error();
		if (leaf.value().symlink)
		{
			if ((mode & kAccessWrite) && !leaf.value().upper)
				return Error{ ErrorCode::PermissionDenied, "read-only mount" };
			auto status = statHostEntry(leaf.value().path, resolved.value());
			if (!status.ok()) return status.error();
			applyOwner(status.value());
			return checkAccessMode(config_, status.value(), mode);
		}
	}
	if ((mode & kAccessExecute) != 0)
	{
		auto status = stat(dirfd, path);
		if (!status.ok())
		{
			return status.error();
		}
		const auto allowed = checkAccessMode(config_, status.value(), kAccessExecute);
		if (!allowed.ok()) return allowed.error();
	}
	return mount.value().mount->backend->access(resolved.value(), mount.value().relative, mode & ~kAccessExecute);
}

} // namespace duckemu::runtime::vfs
