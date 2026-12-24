// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/world/art_process.hpp"

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <initializer_list>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <span>
#include <sys/socket.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <unistd.h>

#include "common/log/logger.hpp"
#include "common/uds/socket.hpp"
#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/world/managed_code.hpp"
#include "runtime/observer/semantic/svc_event.hpp"
#include "runtime/svc/syscall_numbers.hpp"

extern char **environ;

namespace duckemu::runtime::jni
{
namespace
{

using common::uds::Socket;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// Only applies to live calls outside preparation, after the cold start.
constexpr auto kLiveRequestTimeout = 15s;
// An active ARM64 VM releases its boot mappings after EOF. A failed
// connection gets only the short grace period for transport cleanup.
constexpr auto kGracefulExitTimeout = 15s;
constexpr auto kTransportExitTimeout = 5s;
constexpr auto kTerminationTimeout = 3s;
constexpr std::size_t kMaxLine = 8192;

Error systemError(std::string_view action, int error)
{
	return Error{ ErrorCode::Internal,
		"ART worker " + std::string(action) + ": " + std::generic_category().message(error) };
}

bool validField(std::string_view field)
{
	return !field.empty() && field.size() <= kMaxLine &&
		field.find_first_of(std::string_view("\t\r\n\0", 4)) == field.npos;
}

bool validObjectName(std::string_view name)
{
	return validField(name) && validInternalClassName(name);
}

bool validClassDescriptor(std::string_view type, uint64_t loader)
{
	const auto dimensions = type.find_first_not_of('[');
	if (dimensions > 255) return false;
	type.remove_prefix(dimensions);
	if (type.size() == 1)
		return !loader && (managedElementWidth(type.front()) || (!dimensions && type == "V"));
	return type.starts_with('L') && type.ends_with(';') && validObjectName(type.substr(1, type.size() - 2));
}

bool validReferenceArray(std::string_view type, uint64_t loader)
{
	return (type.starts_with("[L") || type.starts_with("[[")) && validClassDescriptor(type, loader);
}

std::optional<uint64_t> parseHex(std::string_view digits)
{
	uint64_t bits = 0;
	const auto end = digits.data() + digits.size();
	const auto parsed = std::from_chars(digits.data(), end, bits, 16);
	if (parsed.ec != std::errc{} || parsed.ptr != end)
	{
		return std::nullopt;
	}
	return bits;
}

std::string encodeHex(uint64_t bits)
{
	std::array<char, 16> hex{};
	const auto encoded = std::to_chars(hex.data(), hex.data() + hex.size(), bits, 16);
	return { hex.data(), encoded.ptr };
}

std::string encodeValue(const ManagedValue &value)
{
	if (const auto *bits = std::get_if<uint64_t>(&value))
	{
		return encodeHex(*bits);
	}
	if (const auto *object = std::get_if<ManagedObject>(&value))
	{
		return "object:" + encodeHex(object->id);
	}
	if (const auto *mirror = std::get_if<ManagedClass>(&value))
	{
		return "class:" + managedName(mirror->descriptor, mirror->loader_id);
	}
	if (const auto *text = std::get_if<std::u16string>(&value))
	{
		constexpr std::string_view digits = "0123456789abcdef";
		std::string encoded = "string:";
		encoded.reserve(encoded.size() + text->size() * 4);
		for (char16_t unit : *text)
		{
			encoded.push_back(digits[unit >> 12]);
			encoded.push_back(digits[(unit >> 8) & 0xf]);
			encoded.push_back(digits[(unit >> 4) & 0xf]);
			encoded.push_back(digits[unit & 0xf]);
		}
		return encoded;
	}
	return "null";
}

bool appendField(std::string &line, std::string_view field)
{
	if (line.size() + field.size() + 1 > kMaxLine)
	{
		return false;
	}
	line.append(field);
	line.push_back('\t');
	return true;
}

Result<void> waitReady(int fd, short event, Clock::time_point deadline)
{
	pollfd descriptor{ fd, event, 0 };
	for (;;)
	{
		const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
		if (remaining <= 0ms)
		{
			return Error{ ErrorCode::Timeout, "ART worker request timed out" };
		}
		// poll takes a signed millisecond count. Slice large waits without
		// changing the absolute deadline or overflowing into an infinite wait.
		const int wait_ms = static_cast<int>(std::min<int64_t>(remaining.count(), INT_MAX));
		const int result = ::poll(&descriptor, 1, wait_ms);
		if (result > 0)
		{
			return {}; // send/recv reports the socket error if the peer hung up.
		}
		if (result < 0 && errno != EINTR)
		{
			return systemError("poll", errno);
		}
	}
}

bool reapUntil(pid_t pid, Clock::time_point deadline, int &status) noexcept
{
	for (;;)
	{
		const auto result = ::waitpid(pid, &status, WNOHANG);
		if (result == pid || (result < 0 && errno == ECHILD))
		{
			return true;
		}
		if (Clock::now() >= deadline)
		{
			return false;
		}
		std::this_thread::sleep_for(5ms);
	}
}

// Same-host, versioned, one-packet protocol. No pointers, native struct
// padding, guest bytes or variable-size allocations cross the socket.
// V2 appends a guest signal to V1. V11 and V12 append a source to the
// V2 and V10 layouts respectively, only for a known terminal syscall.
using Packet = std::array<uint64_t, 12>;
constexpr size_t kReportV1Bytes = 11 * sizeof(uint64_t);
constexpr uint64_t kReportV1 = 0x44444601;
constexpr uint64_t kReportV2 = 0x44444602;
// A pre-execution input failure has no guest fault or guest signal.
constexpr uint64_t kInputReport = 0x44444603;
using InputPacket = std::array<uint64_t, 3>;
// Monitored runs append counters to the same terminal report. The guest
// termination signal in the header is independent of observed signal requests.
constexpr uint64_t kMonitorReportV4 = 0x44444604;
constexpr uint64_t kMonitorReportV5 = 0x44444605;
constexpr uint64_t kMonitorReportV6 = 0x44444606;
constexpr uint64_t kMonitorReportV7 = 0x44444607;
constexpr uint64_t kMonitorReportV8 = 0x44444608;
constexpr uint64_t kMonitorReportV9 = 0x44444609;
constexpr uint64_t kMonitorReportV10 = 0x4444460a;
constexpr uint64_t kSignalReportV11 = 0x4444460b;
constexpr uint64_t kMonitorReportV12 = 0x4444460c;
constexpr size_t kMonitorV4Bytes = 24 * sizeof(uint64_t);
constexpr size_t kMonitorV5Bytes = 30 * sizeof(uint64_t);
constexpr size_t kMonitorV6Bytes = 111 * sizeof(uint64_t);
constexpr size_t kMonitorV7Bytes = 118 * sizeof(uint64_t);
constexpr size_t kMonitorV8Bytes = 122 * sizeof(uint64_t);
constexpr size_t kMonitorV9Bytes = 127 * sizeof(uint64_t);
struct MonitorPacket
{
	Packet header;
	observer::RunSummary summary;
};
static_assert(std::is_trivially_copyable_v<MonitorPacket> && sizeof(MonitorPacket) == 132 * sizeof(uint64_t));
static_assert(offsetof(MonitorPacket, summary) + offsetof(observer::RunSummary, last_lookup) == kMonitorV9Bytes);
static_assert(offsetof(MonitorPacket, summary) + offsetof(observer::RunSummary, app_writes) == kMonitorV8Bytes);
static_assert(offsetof(MonitorPacket, summary) + offsetof(observer::RunSummary, app_paths) +
	offsetof(observer::AppPathSummary, pending_leaf) == kMonitorV7Bytes);
static_assert(offsetof(MonitorPacket, summary) + offsetof(observer::RunSummary, app_paths) == kMonitorV6Bytes);
static_assert(offsetof(MonitorPacket, summary) + offsetof(observer::RunSummary, omitted_calls) == kMonitorV5Bytes);
static_assert(offsetof(MonitorPacket, summary) + offsetof(observer::RunSummary, load_requests) == kMonitorV4Bytes);
constexpr uint64_t kMaxGuestSignal = 64; // Linux arm64
constexpr uint64_t kAbsent = UINT64_MAX;

using SourceFields = std::array<uint64_t, 6>;
template <class Prefix>
struct SignalReport
{
	Prefix prefix;
	SourceFields source;
};
using PlainSignalReport = SignalReport<Packet>;
using MonitoredSignalReport = SignalReport<MonitorPacket>;
static_assert(sizeof(PlainSignalReport) == 18 * sizeof(uint64_t));
static_assert(sizeof(MonitoredSignalReport) == 138 * sizeof(uint64_t));

std::optional<GuestSignalSource> decodeSource(const SourceFields &fields) noexcept
{
	using Syscall = GuestSignalSource::Syscall;
	const auto &[kind, pid, tid, target_pid, target_tid, via_exec] = fields;
	const auto validId = [](uint64_t id) { return id && id <= INT32_MAX; };
	if (!validId(pid) || !validId(tid) || via_exec > 1 || kind > UINT32_MAX) return std::nullopt;
	const auto syscall = static_cast<Syscall>(kind);
	switch (syscall)
	{
	case Syscall::Kill:
		if ((target_pid && target_pid != pid) || target_tid != kAbsent) return std::nullopt;
		break;
	case Syscall::Tkill:
		if (target_pid != kAbsent || !validId(target_tid)) return std::nullopt;
		break;
	case Syscall::Tgkill:
		if (target_pid != pid || !validId(target_tid)) return std::nullopt;
		break;
	default:
		return std::nullopt;
	}
	GuestSignalSource source{ syscall, static_cast<uint32_t>(pid), static_cast<uint32_t>(tid),
		std::nullopt, std::nullopt, via_exec != 0 };
	if (target_pid != kAbsent) source.target_pid = static_cast<uint32_t>(target_pid);
	if (target_tid != kAbsent) source.target_tid = static_cast<uint32_t>(target_tid);
	return source;
}

std::optional<ArtInputError> decodeInputError(uint64_t issue, uint64_t number) noexcept
{
	// Linux errno values are positive. Zero means the operation supplied no errno.
	if (number > 4095) return std::nullopt;
	const auto kind = static_cast<ArtInputIssue>(issue);
	if (number && kind != ArtInputIssue::InstallOpen && kind != ArtInputIssue::BootPathOpen)
		return std::nullopt;
	switch (kind)
	{
	case ArtInputIssue::InstallOpen:
		return ArtInputError{ "--apk-install", "open_failed", static_cast<int>(number) };
	case ArtInputIssue::InstallRead:
		return ArtInputError{ "--apk-install", "read_failed", 0 };
	case ArtInputIssue::InstallInvalid:
		return ArtInputError{ "--apk-install", "invalid_record", 0 };
	case ArtInputIssue::BootPathOpen:
		return ArtInputError{ "--installed-art", "open_failed", static_cast<int>(number) };
	case ArtInputIssue::BootPathRead:
		return ArtInputError{ "--installed-art", "read_failed", 0 };
	case ArtInputIssue::BootPathInvalid:
		return ArtInputError{ "--installed-art", "invalid_boot_class_path", 0 };
	case ArtInputIssue::PropertiesRead:
		return ArtInputError{ "--property-file", "read_failed", 0 };
	case ArtInputIssue::PropertiesInvalid:
		return ArtInputError{ "--property-file", "invalid_properties", 0 };
	case ArtInputIssue::LinkerConfigRead:
		return ArtInputError{ "--linker-config", "read_failed", 0 };
	case ArtInputIssue::LinkerConfigDirectory:
		return ArtInputError{ "--linker-config", "no_matching_directory", 0 };
	case ArtInputIssue::LinkerConfigInvalid:
		return ArtInputError{ "--linker-config", "invalid_configuration", 0 };
	case ArtInputIssue::LinkerConfigUnsupported:
		return ArtInputError{ "--linker-config", "unsupported_variable", 0 };
	case ArtInputIssue::ExecutableResolve:
		return ArtInputError{ "--filesystem-root", "dalvikvm64_unresolved", 0 };
	}
	return std::nullopt;
}

bool validLoadSummary(const observer::RunSummary &s) noexcept
{
	if (s.load_requests > s.rows || s.load_failures > s.load_requests) return false;
	if (!s.load_failures)
		return !(s.first_load_request || s.last_load_request || s.last_load_stage || s.last_load_depth);
	// Nested requests can finish in reverse order. Their starting rows are
	// identical only if there was a single failure.
	return s.first_load_request && s.first_load_request <= s.rows &&
		s.last_load_request && s.last_load_request <= s.rows &&
		((s.first_load_request == s.last_load_request) == (s.load_failures == 1)) &&
		!observer::loadStageName(s.last_load_stage).empty() && s.last_load_depth <= s.rows;
}

bool validSyscallGaps(const observer::RunSummary &s) noexcept
{
	// Entries are packed in first-observation order. Deduct from validated
	// totals to reject impossible counts without wrapping on malformed input.
	uint64_t degraded = s.degraded, unsupported = s.unsupported;
	uint64_t previous = 0;
	bool empty = false;
	for (const auto &gap : s.syscall_gaps)
	{
		if (!gap.count)
		{
			if (gap.number || gap.support || gap.first_row || gap.last_row) return false;
			empty = true;
			continue;
		}
		if (empty || gap.number > UINT32_MAX || gap.first_row <= previous ||
			gap.last_row < gap.first_row || gap.last_row > s.rows ||
			gap.count - 1 > gap.last_row - gap.first_row ||
			(gap.count == 1 && gap.first_row != gap.last_row)) return false;
		previous = gap.first_row;
		for (const auto &prior : s.syscall_gaps)
		{
			if (&prior == &gap) break;
			if ((prior.number == gap.number && prior.support == gap.support) ||
				prior.last_row == gap.first_row || prior.last_row == gap.last_row) return false;
		}
		const bool missing = gap.support == static_cast<uint64_t>(observer::SvcSupport::Unsupported);
		if (!missing && gap.support != static_cast<uint64_t>(observer::SvcSupport::Degraded)) return false;
		auto &remaining = missing ? unsupported : degraded;
		if (gap.count > remaining) return false;
		remaining -= gap.count;
	}
	return (!empty || !s.omitted_calls) && s.omitted_calls == degraded + unsupported;
}

bool validSummary(const observer::RunSummary &summary) noexcept
{
	// Rows count attempted writes, including any after a write failure.
	// Degraded and unsupported are disjoint subsets of all syscalls.
	if (summary.write_errno > 4095 || summary.images > summary.rows ||
		summary.syscalls > summary.rows - summary.images || summary.errors > summary.syscalls ||
		summary.degraded > summary.syscalls || summary.unsupported > summary.syscalls - summary.degraded)
		return false;
	if (!summary.signal_kind)
		return !(summary.signal_row || summary.signal_number || summary.signal_tid || summary.signal_target);
	return summary.signal_kind <= 3 && summary.images && summary.syscalls && summary.signal_row &&
		summary.signal_row <= summary.rows && summary.signal_number && summary.signal_number <= kMaxGuestSignal &&
		summary.signal_tid && summary.signal_tid <= UINT32_MAX &&
		summary.signal_target && summary.signal_target <= INT32_MAX;
}

bool validAppPaths(const observer::RunSummary &s) noexcept
{
	// validSummary checked both subtractions. A rename can report two
	// names for one syscall. Count attempted rows even on a write error.
	const auto &p = s.app_paths;
	if (p.records > s.rows - s.images - s.syscalls || (p.records && !s.images) ||
		(p.records > s.syscalls && p.records - s.syscalls > s.syscalls) ||
		p.unnumbered > p.records) return false;
	const uint64_t numbered = p.records - p.unnumbered;
	if (p.unique_paths > UINT32_MAX || p.unique_paths > numbered || (!p.unique_paths && numbered) ||
		p.misses > s.errors || p.misses > numbered || p.paths_with_misses > p.misses ||
		p.paths_with_misses > p.unique_paths || (p.misses && !p.paths_with_misses) ||
		p.pending_paths > p.paths_with_misses) return false;
	// Each name with no pending miss needs at least one non-miss record.
	if (p.unique_paths - p.pending_paths > numbered - p.misses) return false;
	if (!p.pending_paths) return p.first_pending_row == 0;
	return p.first_pending_row && p.first_pending_row <= s.rows &&
		p.pending_paths - 1 <= s.rows - p.first_pending_row;
}

bool validPendingReasons(const observer::AppPathSummary &paths) noexcept
{
	// Consume the validated total so oversized wire counters cannot wrap a sum.
	uint64_t remaining = paths.pending_paths;
	for (const auto count : { paths.pending_leaf, paths.pending_parent, paths.pending_link, paths.pending_unknown })
	{
		if (count > remaining) return false;
		remaining -= count;
	}
	return remaining == 0;
}

bool validAppWrites(const observer::RunSummary &s) noexcept
{
	// Each completed write has its own syscall, app_path and app_file
	// rows. Descriptor writes cannot also be missing-name lookups.
	const auto &w = s.app_writes;
	const auto &p = s.app_paths;
	if (w.calls > s.syscalls || w.calls > p.records - p.misses ||
		w.calls > s.rows - s.images - s.syscalls - p.records ||
		w.failed > w.calls || w.failed > s.errors - p.misses) return false;
	const auto successful = w.calls - w.failed;
	if (successful > s.syscalls - s.errors || w.short_writes > successful) return false;
	// Bound the byte count without overflowing the product on large reports.
	if (successful <= UINT64_MAX / svc::kMaxTransferBytes &&
		w.written_bytes > successful * svc::kMaxTransferBytes) return false;
	const auto incomplete = w.failed + w.short_writes;
	if (!incomplete) return w.first_incomplete_row == 0;
	// At least one image, syscall and path precede the first result.
	return w.first_incomplete_row >= 4 && w.first_incomplete_row <= s.rows &&
		incomplete - 1 <= (s.rows - w.first_incomplete_row) / 3;
}

bool validLastLookup(const observer::RunSummary &s) noexcept
{
	const auto &q = s.last_lookup;
	if (!q.scope_row)
		return !(q.namespace_id || q.hidden_candidates || q.links_checked || q.links_searched);
	const auto stage = static_cast<observer::LoadStage>(s.last_load_stage);
	if ((stage != observer::LoadStage::Lookup && stage != observer::LoadStage::NamespaceAccess) ||
		!q.namespace_id || q.namespace_id > UINT32_MAX || q.scope_row <= s.last_load_request ||
		q.scope_row > s.rows || q.links_searched > q.links_checked) return false;
	// Each hidden owner and checked link has its own row. Reserve both
	// terminal rows before deducting counts to avoid wrapping a wire sum.
	const uint64_t remaining = s.rows - q.scope_row;
	return remaining >= 2 && q.hidden_candidates <= remaining - 2 &&
		q.links_checked <= remaining - 2 - q.hidden_candidates;
}

void receiveReport(int fd, ArtDiagnostics &out) noexcept
{
	out.report = "unavailable";
	out.fault.reset();
	out.input_error.reset();
	out.monitor_summary.reset();
	out.has_load_summary = false;
	out.has_syscall_gaps = false;
	out.has_app_paths = false;
	out.has_pending_reasons = false;
	out.has_app_writes = false;
	out.guest_signal = 0;
	out.guest_signal_source.reset();
	if (fd < 0) return;
	MonitoredSignalReport frame{};
	const auto &message = frame.prefix;
	const auto &packet = message.header;
	ssize_t count;
	do
	{
		count = ::recv(fd, &frame, sizeof(frame), MSG_DONTWAIT | MSG_TRUNC);
	} while (count < 0 && errno == EINTR);
	if (count <= 0)
	{
		out.report = "missing";
		return;
	}
	out.report = "invalid";
	const auto &[version, error, tid, pc, address, size, checked, runtime, backend, mapping, mirror, signal] = packet;
	const bool monitored = (version >= kMonitorReportV4 && version <= kMonitorReportV10) ||
		version == kMonitorReportV12;
	std::optional<GuestSignalSource> source;
	if (version == kSignalReportV11 || version == kMonitorReportV12)
	{
		const size_t bytes = monitored ? sizeof(frame) : sizeof(PlainSignalReport);
		if (static_cast<size_t>(count) != bytes || signal != SIGKILL) return;
		// V11 has no counters. Its suffix starts immediately after the header.
		if (!monitored) std::memcpy(&frame.source, &message.summary, sizeof(frame.source));
		source = decodeSource(frame.source);
		if (!source) return;
	}
	if (version == kInputReport)
	{
		if (count != sizeof(InputPacket)) return;
	}
	else if (monitored)
	{
		constexpr size_t sizes[] = {
			kMonitorV4Bytes, kMonitorV5Bytes, kMonitorV6Bytes, kMonitorV7Bytes, kMonitorV8Bytes,
			kMonitorV9Bytes, sizeof(MonitorPacket)
		};
		if (!out.monitor || (version != kMonitorReportV12 &&
			static_cast<size_t>(count) != sizes[version - kMonitorReportV4]) ||
			signal > kMaxGuestSignal || !validSummary(message.summary) ||
			(version >= kMonitorReportV5 && !validLoadSummary(message.summary)) ||
			(version >= kMonitorReportV6 && !validSyscallGaps(message.summary)) ||
			(version >= kMonitorReportV7 && !validAppPaths(message.summary)) ||
			(version >= kMonitorReportV8 && !validPendingReasons(message.summary.app_paths)) ||
			(version >= kMonitorReportV9 && !validAppWrites(message.summary)) ||
			(version >= kMonitorReportV10 && !validLastLookup(message.summary)))
			return;
	}
	else if (version == kReportV1)
	{
		if (count != kReportV1Bytes) return;
	}
	else if (version != kSignalReportV11 &&
		(version != kReportV2 || count != sizeof(packet) || !signal || signal > kMaxGuestSignal)) return;
	char extra;
	do
	{
		count = ::recv(fd, &extra, 1, MSG_DONTWAIT);
	} while (count < 0 && errno == EINTR);
	if (count > 0 || (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) return;
	if (version == kInputReport)
	{
		out.input_error = decodeInputError(packet[1], packet[2]);
		if (out.input_error) out.report = "none";
		return;
	}
	const auto acceptReport = [&] {
		out.guest_signal = static_cast<uint32_t>(signal);
		out.guest_signal_source = source;
		if (!monitored) return;
		out.monitor_summary = message.summary;
		out.has_load_summary = version >= kMonitorReportV5;
		out.has_syscall_gaps = version >= kMonitorReportV6;
		out.has_app_paths = version >= kMonitorReportV7;
		out.has_pending_reasons = version >= kMonitorReportV8;
		out.has_app_writes = version >= kMonitorReportV9;
	};
	if (!error)
	{
		Packet empty{ version };
		empty.back() = signal;
		if (packet != empty) return;
		acceptReport();
		out.report = "none";
		return;
	}
	if (error > UINT32_MAX || !memoryErrorInfo(static_cast<uint32_t>(error)).code ||
		!tid || tid > UINT32_MAX || size > UINT32_MAX ||
		(checked != address && (checked < address || checked - address >= size)) ||
		(runtime != kAbsent && runtime > 7) || (backend != kAbsent && backend > 7) ||
		mapping > static_cast<uint64_t>(MappingStatus::Consistent) ||
		mirror > static_cast<uint64_t>(MirrorCheck::Unavailable)) return;
	ExecutionFault fault;
	fault.error = static_cast<uint32_t>(error);
	fault.tid = static_cast<uint32_t>(tid);
	fault.pc = pc;
	fault.address = address;
	fault.size = static_cast<uint32_t>(size);
	fault.checked_address = checked;
	if (runtime != kAbsent) fault.runtime_perms = static_cast<uint32_t>(runtime);
	if (backend != kAbsent) fault.backend_perms = static_cast<uint32_t>(backend);
	fault.mapping = static_cast<MappingStatus>(mapping);
	fault.mirror = static_cast<MirrorCheck>(mirror);
	acceptReport();
	out.fault = fault;
	out.report = "received";
}

// Only class names may leave the Java startup boundary. Do not forward
// arbitrary guest messages, stack frames or incomplete records to callers.
bool validDiagnosticClass(std::string_view name)
{
	return !name.empty() && name.size() <= 192 && std::ranges::all_of(name, [](char c) {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '$';
	});
}

bool recordComponentFactory(std::string_view frame, ArtDiagnostics &out)
{
	const auto first = frame.find('\t');
	if (first == frame.npos) return false;
	const auto second = frame.find('\t', first + 1);
	if (second == frame.npos) return false;
	const auto declared = frame.substr(0, first);
	const auto selected = frame.substr(first + 1, second - first - 1);
	const auto loader = frame.substr(second + 1);
	if ((!declared.empty() && !validDiagnosticClass(declared)) ||
		!validDiagnosticClass(selected) || !validDiagnosticClass(loader)) return false;
	std::lock_guard guard(out.mutex);
	if (out.component_factory) return false;
	out.component_factory = ArtComponentFactory{ std::string(declared), std::string(selected), std::string(loader) };
	return true;
}

bool recordJavaFailure(std::string_view record, ArtDiagnostics &out)
{
	const auto tab = record.find('\t');
	const auto outer = record.substr(0, tab);
	if (!validDiagnosticClass(outer)) return false;
	std::string_view cause;
	if (tab != record.npos)
	{
		cause = record.substr(tab + 1);
		if (outer != "java.lang.reflect.InvocationTargetException" || !validDiagnosticClass(cause)) return false;
	}
	std::lock_guard guard(out.mutex);
	out.java_exception = outer;
	out.java_cause = cause;
	return true;
}

class ArtProcess final : public ManagedCodeBackend
{
    public:
	ArtProcess(const std::vector<std::string> &argv, std::shared_ptr<Initialization> init,
		std::shared_ptr<ArtStartupProfile> profile, uint64_t first_request_timeout_us,
		std::shared_ptr<ArtDiagnostics> diagnostics)
		: native_bridge_(std::find(argv.begin(), argv.end(), "--native-bridge") != argv.end()),
		  context_dex_(std::find(argv.begin(), argv.end(), "--context-dex") != argv.end()),
		  runtime_loaders_(std::find(argv.begin(), argv.end(), "--runtime-loaders") != argv.end()),
		  pending_(argv), initialization_(std::move(init)), profile_(std::move(profile)),
		  first_request_timeout_us_(first_request_timeout_us), diagnostics_(std::move(diagnostics)) {}
	~ArtProcess() override
	{
		stop(first_request_ ? kTransportExitTimeout : kGracefulExitTimeout);
	}

	std::optional<ArtProcessUsage> artProcessUsage() const override
	{
		std::lock_guard lock(mutex_);
		return ArtProcessUsage{ !pending_.empty() ? "deferred" : socket_.valid() ? "open" : "closed",
			starts_, requests_, pid_ > 0 ? std::optional<int>(pid_) : std::nullopt };
	}

	Result<void> connect(bool verify)
	{
		if (initialization_ && initialization_->expired())
		{
			return initialization_->timeout();
		}
		// Consume the command before attempting to launch. Remote IDs are
		// session-local, so retrying on another process would corrupt identity.
		std::vector<std::string> argv;
		argv.swap(pending_);
		if (diagnostics_ && diagnostics_->package_cache)
		{
			const auto &cache = *diagnostics_->package_cache;
			if (!verify || cache.received || cache.restored || cache.parcel.size() > ArtPackageCache::max_bytes)
				return Error{ ErrorCode::InvalidArgument, "invalid ART package cache input" };
			argv.insert(argv.end(), { "--art-package-cache", cache.parcel.empty() ? "write" : "read" });
		}
		if (diagnostics_)
		{
			std::lock_guard guard(diagnostics_->mutex);
			diagnostics_->report = "unavailable";
		}
		Socket host, worker;
		std::string error;
		if (!common::uds::make_pair(&host, &worker, &error) || !host.set_nonblocking(true, &error))
		{
			recordParent("socket", "failed");
			return Error{ ErrorCode::Internal, "ART worker socket: " + error };
		}
		if (profile_) profile_->started = Clock::now();
		recordParent("spawn", "starting");
		auto spawned = spawn(argv, worker.fd());
		if (!spawned.ok())
		{
			recordParent("spawn", "failed");
			return spawned.error();
		}
		recordParent("spawn", "started");
		++starts_;
		worker.close();
		socket_ = std::move(host);
		if (verify)
		{
			auto root = checkReply(exchangeLine("class\tjava/lang/Object\n"));
			if (!root.ok() || root.value() != "ok\t")
			{
				if (root.ok()) recordParent("handshake", "invalid");
				if (initialization_ && initialization_->active())
				{
					initialization_->enter("art-handshake");
					initialization_->beginCleanup(false);
					stop(0s);
				}
				else
				{
					stop();
				}
				if (!root.ok())
				{
					return root.error();
				}
				if (root.value() == "missing")
				{
					return Error{ ErrorCode::Internal, "ART worker reported java/lang/Object missing" };
				}
				if (root.value().starts_with("ok\t") && validField(std::string_view(root.value()).substr(3)))
				{
					return Error{ ErrorCode::Internal, "ART worker reported a parent for java/lang/Object" };
				}
				// Do not echo application output or accept a later line as the reply.
				return Error{ ErrorCode::Internal, "unexpected ART handshake reply (" +
					std::to_string(root.value().size()) + " bytes)" };
			}
			if (diagnostics_ && diagnostics_->package_cache)
			{
				const auto &cache = *diagnostics_->package_cache;
				if (!cache.parcel.empty() && !cache.received && !cache.restored)
				{
					stop();
					return Error{ ErrorCode::Internal, "missing ART package acknowledgement" };
				}
			}
			if (profile_) profile_->verified = Clock::now();
			recordStage(ArtStartupProfile::names[ArtStartupProfile::markers.size()]);
		}
		return {};
	}

	Result<void> spawn(const std::vector<std::string> &argv, int child_socket)
	{
		// Preserve the source across both dup2 calls even if the host started
		// with one of its standard descriptors closed.
		Socket child_stdio(::fcntl(child_socket, F_DUPFD_CLOEXEC, STDERR_FILENO + 1));
		if (!child_stdio.valid())
		{
			return systemError("duplicate stdio", errno);
		}
		Socket reader, writer;
		int pair[2];
		if (diagnostics_ && ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair) == 0)
		{
			reader = Socket(pair[0]);
			writer = Socket(pair[1]);
			if (writer.fd() <= STDERR_FILENO)
				writer = Socket(::fcntl(writer.fd(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1));
			if (!writer.valid()) reader.close();
		}
		const auto *monitor = diagnostics_ ? diagnostics_->monitor.get() : nullptr;
		if (monitor && monitor->fd() <= STDERR_FILENO)
			return Error{ ErrorCode::InvalidArgument, "invalid ART monitor descriptor" };
		std::string report_fd, monitor_fd;
		std::vector<char *> arguments;
		arguments.reserve(argv.size() + 5);
		arguments.push_back(const_cast<char *>(argv.front().c_str()));
		if (writer.valid())
		{
			report_fd = std::to_string(child_stdio.fd());
			arguments.push_back(const_cast<char *>("--art-report-fd"));
			arguments.push_back(report_fd.data());
		}
		if (monitor)
		{
			monitor_fd = std::to_string(monitor->fd());
			arguments.push_back(const_cast<char *>("--art-monitor-fd"));
			arguments.push_back(monitor_fd.data());
		}
		for (const auto &arg : std::span(argv).subspan(1))
		{
			arguments.push_back(const_cast<char *>(arg.c_str()));
		}
		arguments.push_back(nullptr);

		posix_spawn_file_actions_t actions;
		int error = ::posix_spawn_file_actions_init(&actions);
		if (error != 0)
		{
			return systemError("initialize spawn actions", error);
		}
		error = ::posix_spawn_file_actions_adddup2(&actions, child_stdio.fd(), STDIN_FILENO);
		if (!error)
		{
			error = ::posix_spawn_file_actions_adddup2(&actions, child_stdio.fd(), STDOUT_FILENO);
		}
		// After both stdio actions the temporary duplicate is free in
		// the child. The parent's copy remains CLOEXEC throughout.
		if (!error && writer.valid())
			error = ::posix_spawn_file_actions_adddup2(&actions, writer.fd(), child_stdio.fd());
		// A same-fd spawn action clears CLOEXEC only in this worker.
		if (!error && monitor)
			error = ::posix_spawn_file_actions_adddup2(&actions, monitor->fd(), monitor->fd());
		pid_t pid = -1;
		if (!error)
		{
			error = ::posix_spawnp(&pid, arguments.front(), &actions, nullptr, arguments.data(), environ);
		}
		::posix_spawn_file_actions_destroy(&actions);
		if (error != 0)
		{
			return systemError("start", error);
		}
		pid_ = pid;
		if (reader.valid())
		{
			std::lock_guard guard(diagnostics_->mutex);
			report_socket_ = std::move(reader);
			diagnostics_->report = "pending";
		}
		return {};
	}

	Result<std::optional<std::string>> lookupClass(std::string_view descriptor) override
	{
		std::lock_guard lock(mutex_);
		auto reply = request({ "class", descriptor });
		if (!reply.ok())
		{
			return reply.error();
		}
		if (reply.value() == "missing")
		{
			return std::optional<std::string>{};
		}
		if (reply.value().starts_with("ok\t"))
		{
			auto parent = reply.value().substr(3);
			if (parent.empty() || validObjectName(parent))
			{
				return std::optional<std::string>{ std::move(parent) };
			}
		}
		return malformedReply();
	}

	Result<bool> hasMethod(std::string_view descriptor, std::string_view name,
		std::string_view signature, bool is_static) override
	{
		return lookupMember({ is_static ? "method" : "instance-method", descriptor, name, signature });
	}

	Result<std::optional<bool>> lookupNativeMethod(std::string_view descriptor,
		std::string_view name, std::string_view signature) override
	{
		std::lock_guard lock(mutex_);
		auto reply = request({ "native", descriptor, name, signature });
		if (!reply.ok())
		{
			return reply.error();
		}
		if (reply.value() == "missing")
		{
			return std::optional<bool>{};
		}
		if (reply.value() == "ok\tstatic" || reply.value() == "ok\tinstance")
		{
			return std::optional<bool>{ reply.value() == "ok\tstatic" };
		}
		return malformedReply();
	}

	bool contextDexEnabled() const override { return context_dex_; }
	bool runtimeLoadersEnabled() const override { return runtime_loaders_; }

	Result<ManagedLoader> loaderInfo(uint64_t id) override
	{
		if (!runtime_loaders_) return Error{ ErrorCode::Unsupported, "ART runtime loaders disabled" };
		if (id < kFirstDynamicLoader || !validQualifier(id))
			return Error{ ErrorCode::InvalidArgument, "invalid ART runtime loader ID" };
		std::lock_guard lock(mutex_);
		auto reply = request({ "loader-info", std::to_string(id) });
		if (!reply.ok()) return reply.error();
		std::string_view payload = reply.value();
		if (payload == "missing") return Error{ ErrorCode::NotFound, "ART runtime loader missing" };
		if (!payload.starts_with("ok\t")) return malformedReply();
		payload.remove_prefix(3);
		const auto separator = payload.find('\t');
		if (separator == payload.npos) return malformedReply();
		const auto parent = parseLoaderId(payload.substr(0, separator));
		const auto type = payload.substr(separator + 1);
		// Parents are published first. A forward or self edge is never valid.
		if (!parent || *parent >= id || !validLoaderType(type)) return malformedReply();
		return ManagedLoader{ *parent, std::string(type) };
	}

	bool nativeBridgeEnabled() const override { return native_bridge_; }

	NativeCallback swapNativeCallback(NativeCallback handler) override
	{
		std::lock_guard lock(mutex_);
		callback_thread_ = std::this_thread::get_id();
		return std::exchange(callback_, std::move(handler));
	}

	Result<void> bindNative(std::string_view descriptor, std::string_view name,
		std::string_view signature, uint64_t method_id, bool is_static) override
	{
		std::lock_guard lock(mutex_);
		if (!native_bridge_) return Error{ ErrorCode::Unsupported, "ART native bridge disabled" };
		if (!method_id) return Error{ ErrorCode::InvalidArgument, "invalid native callback method ID" };
		MethodSignature parsed;
		if (!parseMethodSignature(signature, &parsed) || parsed.args.size() > kManagedNativeArgumentLimit)
			return Error{ ErrorCode::Unsupported, "unsupported native callback signature" };
		for (const auto &binding : bindings_)
		{
			if (binding.method_id == method_id) return {};
		}
		if (bound_count_ == bindings_.size())
			return Error{ ErrorCode::Unsupported, "ART native callback table full" };
		auto reply = request({ "bind", descriptor, name, signature, encodeHex(bound_count_) });
		if (!reply.ok()) return reply.error();
		if (reply.value() == "missing") return Error{ ErrorCode::NotFound, "ART native declaration missing" };
		if (reply.value() != "ok") return malformedReply();
		bindings_[bound_count_++] = { method_id, std::move(parsed), is_static };
		return {};
	}

	Result<ManagedValue> call(std::string_view descriptor, std::string_view name,
		std::string_view signature, std::optional<uint64_t> receiver, std::span<const ManagedValue> args) override
	{
		std::lock_guard lock(mutex_);
		return decodeValue(request({ receiver ? "instance-call" : "call", descriptor, name, signature },
			args, receiver), true);
	}

	Result<ManagedValue> callClassMethod(const ManagedClass &receiver, std::string_view name,
		std::string_view signature, std::span<const ManagedValue> args) override
	{
		if (!validMirror(receiver))
			return Error{ ErrorCode::InvalidArgument, "invalid ART Class receiver" };
		std::lock_guard lock(mutex_);
		return decodeValue(request({ "instance-call", "java/lang/Class", name, signature,
			encodeValue(receiver) }, args), true);
	}

	Result<ManagedValue> construct(std::string_view descriptor, std::string_view signature,
		std::span<const ManagedValue> args) override
	{
		std::lock_guard lock(mutex_);
		return decodeValue(request({ "construct", descriptor, signature }, args), true);
	}

	Result<void> releaseObjects(std::span<const uint64_t> ids) override
	{
		if (ids.empty() || ids.size() > kManagedReleaseBatch)
			return Error{ ErrorCode::InvalidArgument, "invalid ART release batch" };
		std::vector<ManagedValue> arguments;
		arguments.reserve(ids.size());
		for (const auto id : ids) arguments.emplace_back(id);
		std::lock_guard lock(mutex_);
		auto reply = request({ "release" }, arguments);
		if (!reply.ok()) return reply.error();
		if (reply.value() != "ok") return malformedReply();
		return {};
	}

	Result<ManagedObject> newPrimitiveArray(char tag, uint64_t length) override
	{
		const auto width = managedElementWidth(tag);
		if (!width || length > kManagedArrayBytes / width)
			return Error{ ErrorCode::InvalidArgument, "invalid primitive array type or length" };
		std::lock_guard lock(mutex_);
		const std::string type(1, tag);
		auto reply = decodeValue(request({ "array-new", type, encodeHex(length) }));
		if (!reply.ok()) return reply.error();
		const auto *array = std::get_if<ManagedObject>(&reply.value());
		if (!array || array->descriptor != "[" + type || array->array_length != length)
			return malformedReply();
		return *array;
	}

	Result<void> readPrimitiveArray(uint64_t id, uint64_t offset, std::span<uint8_t> bytes) override
	{
		if (!id || bytes.empty() || bytes.size() > kManagedArrayChunk || offset > kManagedArrayBytes - bytes.size())
			return Error{ ErrorCode::InvalidArgument, "invalid primitive array read range" };
		std::lock_guard lock(mutex_);
		auto reply = request({ "array-read", encodeHex(id), encodeHex(offset), encodeHex(bytes.size()) });
		if (!reply.ok()) return reply.error();
		std::string_view payload = reply.value();
		if (!payload.starts_with("ok\t") || payload.size() != 3 + bytes.size() * 2) return malformedReply();
		payload.remove_prefix(3);
		for (auto &byte : bytes)
		{
			const auto bits = parseHex(payload.substr(0, 2));
			if (!bits) return malformedReply();
			byte = static_cast<uint8_t>(*bits);
			payload.remove_prefix(2);
		}
		return {};
	}

	Result<void> writePrimitiveArray(uint64_t id, uint64_t offset, std::span<const uint8_t> bytes) override
	{
		if (!id || bytes.empty() || bytes.size() > kManagedArrayChunk || offset > kManagedArrayBytes - bytes.size())
			return Error{ ErrorCode::InvalidArgument, "invalid primitive array write range" };
		constexpr std::string_view digits = "0123456789abcdef";
		std::string hex;
		hex.reserve(bytes.size() * 2);
		for (const auto byte : bytes)
		{
			hex.push_back(digits[byte >> 4]);
			hex.push_back(digits[byte & 15]);
		}
		std::lock_guard lock(mutex_);
		auto reply = request({ "array-write", encodeHex(id), encodeHex(offset), hex });
		if (!reply.ok()) return reply.error();
		if (reply.value() != "ok") return malformedReply();
		return {};
	}

	Result<ManagedObject> newReferenceArray(std::string_view descriptor, uint64_t length) override
	{
		auto plain = descriptor;
		const auto loader = takeQualifier(plain);
		if (!loader || !validReferenceArray(plain, *loader) || length > kManagedReferenceLimit)
			return Error{ ErrorCode::InvalidArgument, "invalid reference array type or length" };
		std::lock_guard lock(mutex_);
		auto reply = decodeValue(request({ "refs-new", descriptor, encodeHex(length) }));
		if (!reply.ok()) return reply.error();
		const auto *array = std::get_if<ManagedObject>(&reply.value());
		if (!array || array->descriptor != plain || array->loader_id != *loader || array->array_length != length)
			return malformedReply();
		return *array;
	}

	Result<ManagedValue> readReferenceElement(uint64_t id, uint64_t index) override
	{
		if (!id || index >= kManagedReferenceLimit)
			return Error{ ErrorCode::InvalidArgument, "invalid reference array read" };
		std::lock_guard lock(mutex_);
		auto reply = decodeValue(request({ "refs-read", encodeHex(id), encodeHex(index) }));
		if (reply.ok() && std::holds_alternative<uint64_t>(reply.value())) return malformedReply();
		return reply;
	}

	Result<void> writeReferenceElement(uint64_t id, uint64_t index, const ManagedValue &value) override
	{
		if (!id || index >= kManagedReferenceLimit || std::holds_alternative<uint64_t>(value))
			return Error{ ErrorCode::InvalidArgument, "invalid reference array write" };
		std::lock_guard lock(mutex_);
		auto reply = request({ "refs-write", encodeHex(id), encodeHex(index) }, std::span(&value, 1));
		if (!reply.ok()) return reply.error();
		if (reply.value() != "ok") return malformedReply();
		return {};
	}

	Result<bool> hasField(std::string_view descriptor, std::string_view name,
		std::string_view signature, bool is_static) override
	{
		auto field = lookupMember({ is_static ? "field" : "instance-field", descriptor, name, signature });
		if (!field.ok() && field.error().code == ErrorCode::Unsupported) return false;
		return field;
	}

	Result<ManagedValue> readField(std::string_view descriptor, std::string_view name,
		std::string_view signature, std::optional<uint64_t> receiver) override
	{
		std::lock_guard lock(mutex_);
		return decodeValue(request({ receiver ? "read-instance-field" : "read-field", descriptor, name, signature },
			{}, receiver));
	}

	Result<ManagedValue> applicationContext() override
	{
		std::lock_guard lock(mutex_);
		return decodeValue(request({ "context" }));
	}

	Result<void> bindLibraryInputs(std::string_view owner, std::string_view context,
		std::string_view path, std::string_view directory, std::string_view file) override
	{
		std::lock_guard lock(mutex_);
		auto reply = request({ "library-inputs", owner, context, path, directory, file });
		if (!reply.ok()) return reply.error();
		if (reply.value() == "missing") return Error{ ErrorCode::NotFound, "library input class not found" };
		if (reply.value() != "ok") return malformedReply();
		return {};
	}

	Result<ManagedValue> packageContext() override
	{
		std::lock_guard lock(mutex_);
		return decodeValue(request({ "package-context" }));
	}

    private:
	// Only non-default defining loaders qualify a descriptor. The two
	// reserved IDs 0 and 1 can still appear in the loader hierarchy.
	bool validQualifier(uint64_t id) const
	{
		if (id == 2) return context_dex_;
		return runtime_loaders_ && id >= kFirstDynamicLoader && id < kFirstDynamicLoader + kManagedLoaderLimit;
	}

	std::optional<uint64_t> parseLoaderId(std::string_view digits) const
	{
		if (digits.empty() || (digits.size() > 1 && digits.front() == '0')) return std::nullopt;
		uint64_t id = 0;
		const auto end = digits.data() + digits.size();
		const auto parsed = std::from_chars(digits.data(), end, id);
		if (parsed.ec != std::errc{} || parsed.ptr != end || (id > 1 && !validQualifier(id)))
			return std::nullopt;
		return id;
	}

	std::optional<uint64_t> takeQualifier(std::string_view &name) const
	{
		const auto separator = name.find(':');
		if (separator == name.npos) return uint64_t{ 0 };
		const auto id = parseLoaderId(name.substr(0, separator));
		if (!id || *id < 2) return std::nullopt;
		name.remove_prefix(separator + 1);
		return id;
	}

	bool validMirror(const ManagedClass &mirror) const
	{
		return (!mirror.loader_id || validQualifier(mirror.loader_id)) &&
			validClassDescriptor(mirror.descriptor, mirror.loader_id);
	}

	Result<void> appendValue(std::string &line, const ManagedValue &value) const
	{
		if (std::holds_alternative<ManagedThrow>(value))
			return Error{ ErrorCode::InvalidArgument, "cannot send a thrown outcome as an argument" };
		if (const auto *mirror = std::get_if<ManagedClass>(&value); mirror && !validMirror(*mirror))
			return Error{ ErrorCode::InvalidArgument, "invalid ART class descriptor" };
		if (const auto *object = std::get_if<ManagedObject>(&value); object && !object->id)
			return Error{ ErrorCode::InvalidArgument, "invalid ART object ID" };
		const auto *text = std::get_if<std::u16string>(&value);
		if ((text && text->size() > (kMaxLine - line.size()) / 4) || !appendField(line, encodeValue(value)))
			return Error{ ErrorCode::InvalidArgument, "ART worker request exceeds 8 KiB" };
		return {};
	}

	// Parent observations use image zero. Only protocol constants reach the log.
	void recordParent(std::string_view operation, std::string_view status, int64_t value = 0) const noexcept
	{
		if (diagnostics_ && diagnostics_->monitor)
			diagnostics_->monitor->record(0, 0, 0, "art", operation, status, value);
	}

	void recordStage(const char *stage) const noexcept
	{
		if (stage && diagnostics_ && diagnostics_->monitor)
			diagnostics_->monitor->record(0, 0, 0, "startup", stage, "observed");
	}

	Result<bool> lookupMember(std::initializer_list<std::string_view> fields)
	{
		std::lock_guard lock(mutex_);
		auto reply = request(fields);
		if (!reply.ok()) return reply.error();
		if (reply.value() == "ok" || reply.value() == "missing")
		{
			return reply.value() == "ok";
		}
		return malformedReply();
	}

	Result<ManagedValue> decodeValue(Result<std::string> reply, bool invocation = false)
	{
		if (!reply.ok())
		{
			return reply.error();
		}
		std::string_view payload = reply.value();
		const bool thrown = invocation && payload.starts_with("thrown\tobject:");
		if (thrown)
		{
			payload.remove_prefix(7);
		}
		else if (payload.starts_with("ok\t"))
		{
			payload.remove_prefix(3);
		}
		else return malformedReply();
		return decodePayload(payload, thrown);
	}

	Result<ManagedValue> decodePayload(std::string_view payload, bool thrown = false)
	{
		if (payload == "null")
		{
			return ManagedValue{};
		}
		if (payload.starts_with("string:"))
		{
			payload.remove_prefix(7);
			if (payload.size() % 4 != 0)
			{
				return malformedReply();
			}
			std::u16string decoded;
			decoded.reserve(payload.size() / 4);
			while (!payload.empty())
			{
				auto unit = parseHex(payload.substr(0, 4));
				if (!unit)
				{
					return malformedReply();
				}
				decoded.push_back(static_cast<char16_t>(*unit));
				payload.remove_prefix(4);
			}
			return ManagedValue{ std::move(decoded) };
		}
		if (payload.starts_with("class:"))
		{
			payload.remove_prefix(6);
			const auto loader = takeQualifier(payload);
			if (!loader || !validClassDescriptor(payload, *loader)) return malformedReply();
			return ManagedValue{ ManagedClass{ std::string(payload), *loader } };
		}
		if (payload.starts_with("refs:"))
		{
			payload.remove_prefix(5);
			const auto split = payload.find(':');
			if (split > 16) return malformedReply();
			const auto id = parseHex(payload.substr(0, split));
			payload.remove_prefix(split + 1);
			const auto separator = payload.rfind(':');
			if (separator == payload.npos) return malformedReply();
			auto descriptor = payload.substr(0, separator);
			const auto loader = takeQualifier(descriptor);
			payload.remove_prefix(separator + 1);
			const auto length = parseHex(payload);
			if (!id || !*id || !loader || !validReferenceArray(descriptor, *loader) ||
				payload.size() > 16 || !length || *length > kManagedReferenceLimit)
				return malformedReply();
			return ManagedValue{ ManagedObject{ *id, std::string(descriptor), *length, *loader } };
		}
		if (payload.starts_with("array:"))
		{
			payload.remove_prefix(6);
			const auto split = payload.find(':');
			if (split > 16 || payload.size() < split + 4 || payload[split + 2] != ':')
				return malformedReply();
			const auto id = parseHex(payload.substr(0, split));
			const char tag = payload[split + 1];
			const auto width = managedElementWidth(tag);
			payload.remove_prefix(split + 3);
			const auto length = parseHex(payload);
			if (!id || !*id || !width || payload.size() > 16 || !length || *length > kManagedArrayBytes / width)
				return malformedReply();
			return ManagedValue{ ManagedObject{ *id, std::string("[") + tag, *length } };
		}
		if (payload.starts_with("loader:") || payload.starts_with("object:"))
		{
			const bool is_loader = payload.starts_with("loader:");
			payload.remove_prefix(7);
			std::optional<uint64_t> represented;
			if (is_loader)
			{
				const auto split = payload.find(':');
				if (!runtime_loaders_ || split == payload.npos) return malformedReply();
				represented = parseLoaderId(payload.substr(0, split));
				if (!represented || !*represented) return malformedReply();
				payload.remove_prefix(split + 1);
			}
			const auto separator = payload.find(':');
			if (separator > 16) return malformedReply();
			const auto id = parseHex(payload.substr(0, separator));
			auto descriptor = payload.substr(separator + 1);
			const auto loader = takeQualifier(descriptor);
			if (!id || !*id || !loader || !validObjectName(descriptor) ||
				(represented && (*loader || !validLoaderType(descriptor)))) return malformedReply();
			ManagedObject object{ *id, std::string(descriptor), std::nullopt, *loader, represented };
			if (thrown) return ManagedValue{ ManagedThrow{ std::move(object) } };
			return ManagedValue{ std::move(object) };
		}
		if (payload.starts_with("0x") || payload.starts_with("0X"))
		{
			payload.remove_prefix(2);
		}
		if (auto bits = parseHex(payload))
		{
			return ManagedValue{ *bits };
		}
		return malformedReply();
	}

	// Restrict the preview to known class-bearing operations. In particular,
	// the second field can also be an object ID, array tag or loader number.
	std::string demandClass(std::initializer_list<std::string_view> fields) const
	{
		static constexpr std::array<std::string_view, 13> class_operations{
			"class", "native", "method", "instance-method", "field", "instance-field", "read-field",
			"read-instance-field", "construct", "call", "instance-call", "bind", "refs-new"
		};
		if (fields.size() < 2 || std::ranges::find(class_operations, *fields.begin()) == class_operations.end())
			return {};
		auto name = fields.begin()[1];
		const auto loader = takeQualifier(name);
		if (!loader || name.size() > 192 ||
			!(name.starts_with('[') ? validClassDescriptor(name, *loader) : validObjectName(name))) return {};
		if (!std::ranges::all_of(name, [](char c) {
			return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
				c == '/' || c == '_' || c == '$' || c == '[' || c == ';';
		})) return {};
		return std::string(name);
	}

	// Wire outcomes precede operation-specific payload validation. In particular,
	// an ok tag does not establish that a Java value was imported.
	struct WireOutcome
	{
		const char *name;
		uint64_t ArtDemand::*counter;
	};

	static WireOutcome classifyReply(const Result<std::string> &reply)
	{
		if (!reply.ok()) return { "transport_failure", &ArtDemand::transport_failures };
		const auto &value = reply.value();
		if (value == "ok" || value.starts_with("ok\t")) return { "ok", &ArtDemand::ok };
		if (value == "missing") return { "missing", &ArtDemand::missing };
		if (value == "unsupported") return { "unsupported", &ArtDemand::unsupported };
		if (value.starts_with("thrown\tobject:")) return { "thrown", &ArtDemand::thrown };
		if (value.starts_with("error\t")) return { "error", &ArtDemand::errors };
		return { "invalid_reply", &ArtDemand::invalid_replies };
	}

	// Use only protocol constants, bounded Java symbols and numeric IDs in
	// diagnostics. Never copy a wire argument, error message or raw payload.
	static std::string eventSymbol(std::string_view text)
	{
		constexpr std::string_view allowed =
			"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$()/;[]<>";
		if (text.size() > 192 || text.find_first_not_of(allowed) != text.npos) return {};
		return std::string(text);
	}

	static std::string wireValue(std::string_view payload, std::string_view signature)
	{
		if (payload == "null") return R"(,"value":null)";
		if (payload.starts_with("string:")) return R"(,"type":"string","redacted":true)";
		if (payload.starts_with("object:"))
		{
			payload.remove_prefix(7);
			const auto split = payload.find(':');
			if (split <= 16)
			{
				auto id = parseHex(payload.substr(0, split));
				if (id && *id) return R"(,"object_id":)" + std::to_string(*id);
			}
		}
		if ((signature == "Z" || signature.ends_with(")Z")) && (payload == "0" || payload == "1"))
			return payload == "1" ? R"(,"value":true)" : R"(,"value":false)";
		if (signature.ends_with(")V") && payload == "0") return R"(,"type":"void")";
		return {};
	}

	void recordExchange(uint64_t id, std::initializer_list<std::string_view> fields,
		size_t argument_count, std::optional<uint64_t> receiver, const Result<std::string> *reply = nullptr)
	{
		const auto op = std::string(*fields.begin());
		auto method = demandClass(fields);
		std::string signature;
		if (!method.empty() && fields.size() >= 4)
		{
			const auto member = eventSymbol(fields.begin()[2]);
			if (!member.empty()) method += "." + member;
			signature = eventSymbol(fields.begin()[3]);
		}
		else if (op == "construct" && fields.size() == 3 && !method.empty())
		{
			method += ".<init>";
			signature = eventSymbol(fields.begin()[2]);
		}
		if (method.empty()) method = op;
		std::string event = R"({"phase":"jni","tid":0,"call_id":)" + std::to_string(id) +
			R"(,"method":")" + method + R"(",)";
		if (!reply)
		{
			event += R"("event":"call","args":{"operation":")" + op +
				R"(","count":)" + std::to_string(argument_count);
			if (!signature.empty()) event += R"(,"signature":")" + signature + '"';
			if (receiver) event += R"(,"receiver_id":)" + std::to_string(*receiver);
			event += "}}";
		}
		else
		{
			const auto [status, counter] = classifyReply(*reply);
			const bool thrown = counter == &ArtDemand::thrown;
			const bool ok = counter == &ArtDemand::ok;
			const auto payload = thrown ? std::string_view(reply->value()).substr(7) :
				ok && reply->value().starts_with("ok\t") ? std::string_view(reply->value()).substr(3) :
				std::string_view{};
			if (thrown)
			{
				const auto type = eventSymbol(payload.substr(payload.rfind(':') + 1));
				if (!type.empty()) event += R"("exception":")" + type + R"(",)";
			}
			event += R"("event":")";
			event += thrown ? "throw" : (ok || counter == &ArtDemand::missing ? "return" : "error");
			event += R"(","result":{"status":")";
			event += status;
			event += '"';
			event += wireValue(payload, signature);
			event += "}}";
		}
		diagnostics_->java_event(event);
	}

	void recordReply(uint64_t sequence, std::initializer_list<std::string_view> fields,
		const Result<std::string> &reply)
	{
		std::lock_guard guard(diagnostics_->mutex);
		auto &d = *diagnostics_->demand;
		const auto [tag, counter] = classifyReply(reply);
		++(d.*counter);
		const auto *outcome = counter == &ArtDemand::ok ? nullptr : tag;
		if (!outcome)
		{
			const auto op = *fields.begin();
			if (op != "call" && op != "instance-call" && op != "read-field" &&
				op != "read-instance-field" && op != "construct") return;
			if (++d.data_total > 16) return;
		}

		// Never copy arguments, receivers, response data or object IDs.
		const auto identifier = [](std::string_view text) {
			if (text.size() > 192 || !std::ranges::all_of(text, [](unsigned char c) {
				return c >= 0x21 && c <= 0x7e;
			})) return std::string{};
			return std::string(text);
		};
		ArtDemand::Request issue{ sequence, std::string(*fields.begin()), demandClass(fields), {}, {},
			outcome ? outcome : "ok", !outcome && reply.value() == "ok\tnull" };
		if (!issue.owner.empty() && fields.size() >= 4)
		{
			issue.member = identifier(fields.begin()[2]);
			issue.signature = identifier(fields.begin()[3]);
		}
		else if (issue.operation == "construct" && fields.size() == 3)
		{
			issue.member = "<init>";
			issue.signature = identifier(fields.begin()[2]);
		}
		if (!outcome) d.data_requests.push_back(std::move(issue));
		else if (d.issues.size() == 8) d.issues.back() = std::move(issue);
		else d.issues.push_back(std::move(issue));
	}

	Result<std::string> request(std::initializer_list<std::string_view> fields,
		std::span<const ManagedValue> args = {}, std::optional<uint64_t> receiver = std::nullopt)
	{
		std::string line;
		for (const auto field : fields)
		{
			if (!validField(field) || !appendField(line, field))
			{
				return Error{ ErrorCode::InvalidArgument, "invalid ART worker request field" };
			}
		}
		const Error too_long{ ErrorCode::InvalidArgument, "ART worker request exceeds 8 KiB" };
		if (receiver && !appendField(line, encodeHex(*receiver)))
		{
			return too_long;
		}
		for (const auto &value : args)
		{
			auto appended = appendValue(line, value);
			if (!appended.ok()) return appended.error();
		}
		line.back() = '\n';

		// Record the trigger before connect, even if startup fails. Do not
		// hold the diagnostics lock across transport I/O or nested callbacks.
		uint64_t sequence = 0;
		if (diagnostics_ && diagnostics_->demand)
		{
			std::lock_guard guard(diagnostics_->mutex);
			auto &d = *diagnostics_->demand;
			const std::string operation(*fields.begin());
			if (!d.total)
			{
				d.first_operation = operation;
				d.first_class = demandClass(fields);
			}
			sequence = ++d.total;
			++d.operations[operation];
		}
		const auto event_id = diagnostics_ && diagnostics_->java_event ? ++java_event_id_ : 0;
		if (event_id) recordExchange(event_id, fields, args.size(), receiver);
		auto reply = sendRequest(line);
		if (event_id) recordExchange(event_id, fields, args.size(), receiver, &reply);
		if (sequence) recordReply(sequence, fields, reply);
		return checkReply(std::move(reply));
	}

	Result<std::string> sendRequest(std::string_view line)
	{
		if (!pending_.empty())
		{
			auto ready = connect(true);
			if (!ready.ok())
			{
				return ready.error();
			}
		}
		return exchangeLine(line);
	}

	Result<void> serviceCallback(std::string_view payload, Clock::time_point deadline)
	{
		if (!native_bridge_ || !callback_ || callback_thread_ != std::this_thread::get_id())
			return Error{ ErrorCode::Unsupported, "ART callback outside native invocation" };
		if (callback_depth_ >= 8)
			return Error{ ErrorCode::Unsupported, "ART native callback depth exceeded" };
		const Error invalid{ ErrorCode::Internal, "invalid ART native callback" };
		const auto separator = payload.find('\t');
		const auto id = payload.substr(0, separator);
		auto slot = parseHex(id);
		if (id.size() != 1 || !slot || *slot >= bound_count_) return invalid;
		const auto &binding = bindings_[*slot];
		payload.remove_prefix(id.size());
		const size_t first = binding.is_static ? 0 : 1;
		const size_t count = binding.signature.args.size() + first;
		std::array<ManagedValue, kManagedNativeArgumentLimit + 1> arguments{};
		for (size_t i = 0; i < count; ++i)
		{
			if (!payload.starts_with('\t')) return invalid;
			payload.remove_prefix(1);
			const auto word = payload.substr(0, payload.find('\t'));
			if (i < first || binding.signature.args[i - first] == ValueKind::Object)
			{
				auto value = decodePayload(word);
				if (!value.ok()) return value.error();
				if (std::holds_alternative<uint64_t>(value.value())) return invalid;
				if (i < first)
				{
					// Only an instance of an input class can own a bound method.
					const auto *receiver = std::get_if<ManagedObject>(&value.value());
					if (!receiver || receiver->array_length) return invalid;
				}
				arguments[i] = std::move(value).value();
			}
			else
			{
				if (word.empty() || word.size() > 16) return invalid;
				auto bits = parseHex(word);
				if (!bits) return invalid;
				arguments[i] = *bits;
			}
			payload.remove_prefix(word.size());
		}
		if (!payload.empty()) return invalid;
		if (Clock::now() >= deadline) return Error{ ErrorCode::Timeout, "ART native callback timed out" };

		// Guest JNI may re-enter this transport and temporarily replace its
		// dispatch handler. Keep the active call and its deadline on this stack.
		auto handler = callback_;
		auto previous = std::exchange(callback_deadline_, deadline);
		++callback_depth_;
		auto result = handler(binding.method_id, std::span(arguments).first(count));
		--callback_depth_;
		callback_deadline_ = previous;
		if (!result.ok()) return result.error();
		if (!socket_.valid()) return Error{ ErrorCode::Internal, "ART callback lost its session" };

		std::string response = "resume\t" + std::string(id);
		if (const auto *thrown = std::get_if<ManagedThrow>(&result.value()))
		{
			if (!thrown->exception.id) return invalid;
			return sendLine(response + "\tthrown\t" + encodeHex(thrown->exception.id) + "\n", deadline);
		}
		const auto *bits = std::get_if<uint64_t>(&result.value());
		const auto kind = binding.signature.result;
		if ((kind == ValueKind::Object) != (bits == nullptr) || (bits && kind == ValueKind::Void && *bits != 0))
			return Error{ ErrorCode::InvalidArgument, "invalid native callback return type" };
		response += "\tok\t";
		auto appended = appendValue(response, result.value());
		if (!appended.ok()) return appended.error();
		response.back() = '\n';
		return sendLine(response, deadline);
	}

	Result<std::string> exchangeLine(std::string_view line)
	{
		if (!socket_.valid())
		{
			return Error{ ErrorCode::Internal, "ART worker connection is closed" };
		}
		const bool preparing = initialization_ && initialization_->active();
		const auto request_deadline = preparing ? initialization_->deadline() :
			first_request_ ? Initialization::after(Clock::now(), first_request_timeout_us_) :
			                 Clock::now() + kLiveRequestTimeout;
		const auto deadline = std::min(request_deadline, callback_deadline_);
		std::string previous;
		if (preparing)
		{
			previous = initialization_->enter(first_request_ ? "art-handshake" : "art-request");
			if (first_request_)
			{
				std::fprintf(stderr, "art-worker: first_request caller=%s\n", previous.c_str());
			}
		}
		auto failed = [&](const Error &error) -> Result<std::string> {
			recordParent("request", error.code == ErrorCode::Timeout ? "timeout" : "failed", static_cast<int>(error.code));
			if (preparing) initialization_->beginCleanup(error.code == ErrorCode::Timeout);
			stop(preparing || error.code == ErrorCode::Timeout ? 0s : kTransportExitTimeout);
			if (!diagnostics_ || error.code == ErrorCode::Timeout) return error;
			std::lock_guard guard(diagnostics_->mutex);
			const auto &status = *diagnostics_;
			if (status.input_error)
			{
				const auto &input = *status.input_error;
				std::string message = std::string("ART input ") + input.option + ": " + input.reason;
				if (input.os_error) message += " (errno " + std::to_string(input.os_error) + ")";
				return Error{ error.code, message + " [" + error.message + "]" };
			}
			std::string cause;
			if (status.guest_signal)
				cause = "ART guest terminated by signal " + std::to_string(status.guest_signal);
			else if (!status.java_exception.empty())
			{
				cause = "ART startup threw " + status.java_exception;
				if (!status.java_cause.empty()) cause += " caused by " + status.java_cause;
			}
			if (cause.empty()) return error;
			if (status.pending_stage) cause += std::string(" during ") + status.pending_stage;
			return Error{ ErrorCode::EmulationFault, std::move(cause) };
		};
		first_request_ = false;
		if (!requests_ && diagnostics_ && diagnostics_->package_cache)
		{
			const auto &data = diagnostics_->package_cache->parcel;
			if (!data.empty())
			{
				const uint32_t size = htonl(static_cast<uint32_t>(data.size()));
				auto header = sendLine({ reinterpret_cast<const char *>(&size), sizeof(size) }, deadline);
				if (!header.ok()) return failed(header.error());
				auto payload = sendLine(data, deadline);
				if (!payload.ok()) return failed(payload.error());
			}
		}
		auto sent = sendLine(line, deadline);
		if (!sent.ok())
		{
			return failed(sent.error());
		}
		++requests_;
		recordParent("request", "sent");
		auto reply = readLine(deadline);
		constexpr std::string_view callback_prefix = "callback\t";
		while (reply.ok() && reply.value().starts_with(callback_prefix))
		{
			if (!(line.starts_with("call\t") || line.starts_with("instance-call\t") ||
				line.starts_with("construct\t") || line.starts_with("read-field\t") ||
				line.starts_with("read-instance-field\t")))
				return failed(Error{ ErrorCode::Internal, "unexpected ART native callback" });
			auto resumed = serviceCallback(std::string_view(reply.value()).substr(callback_prefix.size()), deadline);
			if (!resumed.ok()) return failed(resumed.error());
			reply = readLine(deadline);
		}
		if (!reply.ok())
		{
			return failed(reply.error());
		}
		if (Clock::now() >= deadline)
		{
			return failed(Error{ ErrorCode::Timeout, "ART worker request timed out" });
		}
		if (requests_ == 1 && diagnostics_ && profile_ && profile_->count &&
			profile_->count < ArtStartupProfile::markers.size() && reply.value().starts_with('!'))
		{
			if (!recordJavaFailure(std::string_view(reply.value()).substr(1), *diagnostics_))
				return failed(Error{ ErrorCode::Internal, "invalid ART startup exception record" });
			recordParent("startup", "exception");
			return failed(Error{ ErrorCode::EmulationFault, "ART Application startup failed" });
		}
		if (preparing) initialization_->enter(std::move(previous));
		return reply;
	}

	Result<std::string> checkReply(Result<std::string> reply)
	{
		if (!reply.ok()) return reply;
		if (reply.value() == "unsupported")
		{
			recordParent("request", "unsupported");
			return Error{ ErrorCode::Unsupported, "ART worker does not support the requested operation" };
		}
		if (reply.value().starts_with("error\t"))
		{
			recordParent("request", "error");
			return Error{ ErrorCode::EmulationFault, "ART worker: " + reply.value().substr(6) };
		}
		recordParent("request", "replied");
		return reply;
	}

	Result<void> sendLine(std::string_view line, Clock::time_point deadline)
	{
		while (!line.empty())
		{
			auto ready = waitReady(socket_.fd(), POLLOUT, deadline);
			if (!ready.ok())
			{
				return ready;
			}
			const auto count = ::send(socket_.fd(), line.data(), line.size(), MSG_NOSIGNAL);
			if (count > 0)
			{
				line.remove_prefix(static_cast<std::size_t>(count));
			}
			else if (count == 0)
			{
				return Error{ ErrorCode::Internal, "ART worker closed while writing a request" };
			}
			else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
			{
				return systemError("write request", errno);
			}
		}
		return {};
	}

	// Length-prefixed frames can share a socket read with adjacent checkpoints.
	// Consume exactly the declared bytes under the original handshake deadline.
	Result<void> readStartupFrame(std::string_view &chunk, Clock::time_point deadline,
		size_t limit, std::string &payload)
	{
		auto receive = [&](std::span<char> dst) -> Result<void> {
			const size_t buffered = std::min(dst.size(), chunk.size());
			std::copy_n(chunk.begin(), buffered, dst.begin());
			chunk.remove_prefix(buffered);
			dst = dst.subspan(buffered);
			while (!dst.empty())
			{
				auto ready = waitReady(socket_.fd(), POLLIN, deadline);
				if (!ready.ok()) return ready;
				const auto n = ::recv(socket_.fd(), dst.data(), dst.size(), 0);
				if (n > 0) dst = dst.subspan(static_cast<size_t>(n));
				else if (!n) return Error{ ErrorCode::Internal, "truncated ART startup frame" };
				else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
					return systemError("read ART startup frame", errno);
			}
			return {};
		};
		uint32_t length = 0;
		auto header = receive({ reinterpret_cast<char *>(&length), sizeof(length) });
		if (!header.ok()) return header;
		const auto size = ntohl(length);
		if (!size || size > limit)
			return Error{ ErrorCode::Internal, "invalid ART startup frame size" };
		std::string bytes(size, '\0');
		auto received = receive(bytes);
		if (received.ok()) payload = std::move(bytes);
		return received;
	}

	Result<std::string> readLine(Clock::time_point deadline)
	{
		std::string line;
		std::array<char, 1024> bytes{};
		for (;;)
		{
			auto ready = waitReady(socket_.fd(), POLLIN, deadline);
			if (!ready.ok())
			{
				return ready.error();
			}
			const auto count = ::recv(socket_.fd(), bytes.data(), bytes.size(), 0);
			if (count == 0)
			{
				return Error{ ErrorCode::Internal, "ART worker closed before replying" };
			}
			if (count < 0)
			{
				if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
				{
					continue;
				}
				return systemError("read reply", errno);
			}

			std::string_view chunk(bytes.data(), static_cast<std::size_t>(count));
			// Socket reads can split the prefix or include the root-class reply.
			// All checkpoints share the original handshake deadline.
			// Untimed built-in workers announce progress with E. Older helpers
			// reply directly with the ordinary handshake. Never consume reply
			// fragments as checkpoints after an exception record has begun.
			if (requests_ == 1 && line.empty() && diagnostics_ && !profile_ &&
				chunk.front() == ArtStartupProfile::markers.front())
				profile_ = std::make_shared<ArtStartupProfile>();
			if (profile_ && requests_ == 1 && line.empty())
			{
				while (!chunk.empty() && profile_->count < ArtStartupProfile::markers.size())
				{
					if (diagnostics_ && profile_->count && chunk.front() == '!') break;
					const auto index = profile_->count;
					if (index && diagnostics_ && diagnostics_->java_event && chunk.front() == 'I')
					{
						chunk.remove_prefix(1);
						std::string event;
						auto frame = readStartupFrame(chunk, deadline, 4096, event);
						if (!frame.ok()) return frame.error();
						if (event.find_first_of(std::string_view("\r\n\0", 3)) != event.npos)
							return Error{ ErrorCode::Internal, "invalid ART event framing" };
						// The sink validates the JSON before retaining it.
						diagnostics_->java_event(event);
						continue;
					}
					if (ArtStartupProfile::markers[index] == 'C' && chunk.front() == 'G')
					{
						chunk.remove_prefix(1);
						std::string record;
						auto frame = readStartupFrame(chunk, deadline, 192, record);
						if (!frame.ok()) return frame.error();
						if (!profile_->application_class.empty() || !validDiagnosticClass(record))
							return Error{ ErrorCode::Internal, "invalid ART Application class" };
						profile_->application_class = std::move(record);
						continue;
					}
					// Before P, Q belongs to the package cache protocol below.
					if ((ArtStartupProfile::markers[index] == 'C' && chunk.front() == 'K') ||
						(ArtStartupProfile::markers[index] == 'A' && chunk.front() == 'Q'))
					{
						const char marker = chunk.front();
						chunk.remove_prefix(1);
						std::string record;
						auto frame = readStartupFrame(chunk, deadline, marker == 'K' ? 136 : 10, record);
						if (!frame.ok()) return frame.error();
						if (!profile_->acceptSigning(marker, record))
							return Error{ ErrorCode::Internal, "invalid ART package signing record" };
						if (marker == 'Q')
							recordParent("package_signing", "reply", profile_->signing_queries.back().flags);
						continue;
					}
					if (diagnostics_ && ArtStartupProfile::markers[index] == 'C' && chunk.front() == 'F')
					{
						chunk.remove_prefix(1);
						std::string record;
						auto frame = readStartupFrame(chunk, deadline, 3 * 192 + 2, record);
						if (!frame.ok()) return frame.error();
						if (!recordComponentFactory(record, *diagnostics_))
							return Error{ ErrorCode::Internal, "invalid ART component factory record" };
						continue;
					}
					if (diagnostics_ && diagnostics_->package_cache && ArtStartupProfile::markers[index] == 'P')
					{
						auto &cache = *diagnostics_->package_cache;
						if (!cache.received && !cache.restored)
						{
							if (chunk.front() == 'Q' && cache.parcel.empty())
							{
								chunk.remove_prefix(1);
								auto frame = readStartupFrame(chunk, deadline,
									ArtPackageCache::max_bytes, cache.parcel);
								if (!frame.ok()) return frame.error();
								cache.received = true;
								continue;
							}
							if (!cache.parcel.empty())
							{
								if (chunk.front() != 'H')
									return Error{ ErrorCode::Internal, "missing ART package acknowledgement" };
								cache.restored = true;
								chunk.remove_prefix(1);
								continue;
							}
						}
					}
					if (!profile_->accept(chunk.front(), Clock::now()))
					{
						return Error{ ErrorCode::Internal, "invalid ART startup checkpoint" };
					}
					if (chunk.front() >= '0' && chunk.front() <= '7')
						recordParent("java_stack", "sample", chunk.front() - '0');
					else
						recordStage(profile_->count == index ? profile_->applicationProgress() :
							profile_->stage(index));
					chunk.remove_prefix(1);
				}
				if (chunk.empty()) continue;
			}
			const auto newline = chunk.find('\n');
			const auto contents = chunk.substr(0, newline);
			if (line.size() + contents.size() > kMaxLine)
			{
				return Error{ ErrorCode::Internal, "ART worker reply exceeds 8 KiB" };
			}
			line.append(contents);
			if (newline != chunk.npos)
			{
				if (newline + 1 != chunk.size() || line.find('\0') != line.npos)
				{
					return Error{ ErrorCode::Internal, "invalid ART worker reply framing" };
				}
				if (line.ends_with('\r'))
				{
					line.pop_back();
				}
				return line;
			}
		}
	}

	Error malformedReply()
	{
		recordParent("reply", "invalid");
		stop();
		return Error{ ErrorCode::Internal, "invalid ART worker reply" };
	}

	void stop(std::chrono::seconds grace = kTransportExitTimeout) noexcept
	{
		socket_.close();
		if (pid_ < 0)
		{
			return;
		}
		// Expired requests must not start another full transport/EOF wait.
		const bool urgent = grace == 0s || (initialization_ && initialization_->timedOut());
		const auto start = Clock::now();
		int status = -1;
		const char *action = "eof";
		recordParent("stop", action);
		if (!reapUntil(pid_, start + (urgent ? 0s : grace), status))
		{
			action = "sigterm";
			DUCKEMU_WARN("ART worker still running after EOF, sending SIGTERM");
			recordParent("stop", action);
			::kill(pid_, SIGTERM);
			if (!reapUntil(pid_, Clock::now() + (urgent ? 100ms : kTerminationTimeout), status))
			{
				action = "sigkill";
				DUCKEMU_WARN("ART worker did not terminate, sending SIGKILL");
				recordParent("stop", action);
				::kill(pid_, SIGKILL);
				while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR)
				{
				}
			}
		}
		const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start);
		const int exit_code = status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
		const int signal = status >= 0 && WIFSIGNALED(status) ? WTERMSIG(status) : 0;
		recordParent("wait", signal ? "signaled" : exit_code >= 0 ? "exited" : "unknown",
			signal ? signal : exit_code);
		if (diagnostics_)
		{
			std::lock_guard guard(diagnostics_->mutex);
			diagnostics_->action = action;
			diagnostics_->exit_code = exit_code;
			diagnostics_->signal = signal;
			diagnostics_->wait_us = static_cast<uint64_t>(elapsed.count());
			if (profile_ && profile_->count && profile_->verified == ArtStartupProfile::Time{})
			{
				diagnostics_->pending_stage = profile_->stage(profile_->count);
				diagnostics_->application_progress = profile_->applicationProgress();
			}
			receiveReport(report_socket_.fd(), *diagnostics_);
			report_socket_.close();
			recordParent("fault_report", diagnostics_->report);
			if (diagnostics_->input_error)
				recordParent("input", diagnostics_->input_error->reason, diagnostics_->input_error->os_error);
			if (diagnostics_->guest_signal)
				recordParent("guest_signal", "reported", diagnostics_->guest_signal);
		}
		if (initialization_)
		{
			std::fprintf(stderr, "art-worker: shutdown=%s exit_code=%d signal=%d wait_us=%lld\n",
				action, exit_code, signal, static_cast<long long>(elapsed.count()));
		}
		pid_ = -1;
	}

	Socket socket_;
	// Only synchronous JNI on this thread may nest exchanges. All other
	// users remain serialized for the entire request/reply sequence.
	mutable std::recursive_mutex mutex_;
	const bool native_bridge_;
	const bool context_dex_;
	const bool runtime_loaders_;
	struct Binding
	{
		uint64_t method_id;
		MethodSignature signature;
		bool is_static;
	};
	std::array<Binding, 16> bindings_{};
	size_t bound_count_ = 0;
	NativeCallback callback_;
	std::thread::id callback_thread_;
	unsigned callback_depth_ = 0;
	Clock::time_point callback_deadline_ = Clock::time_point::max();
	std::vector<std::string> pending_;
	std::shared_ptr<Initialization> initialization_;
	std::shared_ptr<ArtStartupProfile> profile_;
	const uint64_t first_request_timeout_us_;
	std::shared_ptr<ArtDiagnostics> diagnostics_;
	Socket report_socket_;
	uint64_t starts_ = 0;
	uint64_t requests_ = 0;
	uint64_t java_event_id_ = 0;
	pid_t pid_ = -1;
	bool first_request_ = true;
};

} // namespace

const char *ArtStartupProfile::applicationProgress() const
{
	return checkpoint_count_ ? applicationCheckpoints().back().name() : nullptr;
}

const char *ArtStartupProfile::ApplicationCheckpoint::name() const
{
	switch (state)
	{
	case Application::Started: return "make_application_started";
	case Application::Creating: return "new_application_observed";
	case Application::Attaching: return "attach_observed";
	case Application::Loading: return "library_load_observed";
	case Application::Returned: return "make_application_returned";
	case Application::Installed: return "initial_application_set";
	case Application::None: return nullptr;
	}
	return nullptr;
}

bool ArtStartupProfile::acceptSigning(char marker, std::string_view record)
{
	// Untimed peers can announce a prefix with E but never start a timing clock.
	if (started == Time{} || count >= markers.size()) return false;
	auto word = [&](size_t offset) {
		uint32_t value;
		std::memcpy(&value, record.data() + offset, sizeof(value));
		return ntohl(value);
	};
	if (marker == 'K')
	{
		if (markers[count] != 'C' || application_class.empty() || legacy_count || record.size() != 136 ||
			record.find_first_not_of("0123456789abcdef", 8) != record.npos) return false;
		const auto legacy = word(0);
		const auto current = word(4);
		if (!legacy || legacy > INT_MAX || !current || current > INT_MAX) return false;
		legacy_count = legacy;
		current_count = current;
		legacy_sha256 = record.substr(8, 64);
		current_sha256 = record.substr(72, 64);
		return true;
	}
	if (marker != 'Q' || markers[count] != 'A' || !legacy_count || !checkpoint_count_ ||
		applicationCheckpoints().back().state >= Application::Returned ||
		signing_queries.size() >= max_signing_queries || record.size() != 10 || record[9] != 1) return false;
	const SigningQuery query{ word(0), word(4), static_cast<uint8_t>(record[8]) };
	constexpr uint32_t signingFlags = 0x40u | 0x08000000u; // GET_SIGNATURES | GET_SIGNING_CERTIFICATES
	if (!(query.flags & signingFlags) || query.signature_count > INT_MAX || (query.bits & 0xc0u) ||
		((query.bits & 2u) && query.signature_count != legacy_count)) return false;
	signing_queries.push_back(query);
	return true;
}

bool ArtStartupProfile::accept(char marker, Time now)
{
	if (count >= markers.size()) return false;
	if (markers[count] == 'A')
	{
		const auto application = checkpoint_count_ ? applicationCheckpoints().back().state : Application::None;
		if (marker >= '0' && marker <= '7')
		{
			const auto flags = static_cast<uint8_t>(marker - '0');
			if (application_class.empty() || sample_count >= max_samples ||
				application < Application::Started || application >= Application::Returned ||
				(flags && (!(flags & 1) || application < Application::Attaching)) ||
				((flags & 4) && application != Application::Loading)) return false;
			samples[sample_count++] = flags;
			return true;
		}
		auto record = [&](Application next) {
			checkpoints_[checkpoint_count_++] = { next, now };
			return true;
		};
		if (marker == 'B' && application == Application::None) return record(Application::Started);
		if (marker == 'N' && application == Application::Started) return record(Application::Creating);
		if (marker == 'T' && (application == Application::Started || application == Application::Creating))
			return record(Application::Attaching);
		if (marker == 'L' && application == Application::Attaching) return record(Application::Loading);
		if (marker == 'M' && application >= Application::Started && application <= Application::Loading)
			return record(Application::Returned);
		// Only legacy full-lifecycle peers may omit the B/M pair.
		if (application != Application::Returned && (attach_only || application != Application::None)) return false;
		if (marker == 'A' && application == Application::Returned) record(Application::Installed);
	}
	// The last checkpoint identifies the lifecycle boundary of the peer.
	const char expected = attach_only && count == markers.size() - 1 ? 'D' : markers[count];
	if (marker != expected) return false;
	observed[count++] = now;
	return true;
}

void sendArtInputError(int fd, ArtInputIssue issue, int os_error) noexcept
{
	if (fd < 0) return;
	const InputPacket packet{ kInputReport, static_cast<uint64_t>(issue), static_cast<uint64_t>(os_error) };
	while (::send(fd, packet.data(), sizeof(packet), MSG_DONTWAIT | MSG_NOSIGNAL) < 0 && errno == EINTR) {}
}

void sendArtReport(int fd, const std::optional<ExecutionFault> &fault, uint32_t guest_signal,
	const observer::RunSummary *summary, const GuestSignalSource *source) noexcept
{
	MonitoredSignalReport frame{};
	auto &message = frame.prefix;
	auto &packet = message.header;
	packet.front() = kReportV1;
	if (fault)
	{
		const auto &f = *fault;
		packet = { kReportV1, f.error, f.tid, f.pc, f.address, f.size, f.checked_address,
			f.runtime_perms ? *f.runtime_perms : kAbsent, f.backend_perms ? *f.backend_perms : kAbsent,
			static_cast<uint64_t>(f.mapping), static_cast<uint64_t>(f.mirror) };
	}
	if (guest_signal)
	{
		packet.front() = kReportV2;
		packet.back() = guest_signal;
	}
	size_t bytes = guest_signal ? sizeof(packet) : kReportV1Bytes;
	if (summary)
	{
		packet.front() = kMonitorReportV10;
		message.summary = *summary;
		bytes = sizeof(message);
	}
	// A closed or congested diagnostic socket must never stop the worker.
	const auto publish = [fd](const void *data, size_t size) {
		while (::send(fd, data, size, MSG_DONTWAIT | MSG_NOSIGNAL) < 0 && errno == EINTR) {}
	};
	if (source && guest_signal == SIGKILL)
	{
		packet.front() = summary ? kMonitorReportV12 : kSignalReportV11;
		frame.source = { static_cast<uint64_t>(source->syscall), source->sender_pid, source->sender_tid,
			source->target_pid ? *source->target_pid : kAbsent,
			source->target_tid ? *source->target_tid : kAbsent, source->via_exec };
		if (!summary)
		{
			const PlainSignalReport plain{ packet, frame.source };
			publish(&plain, sizeof(plain));
			return;
		}
		bytes = sizeof(frame);
	}
	publish(&frame, bytes);
}

Result<std::shared_ptr<ManagedCodeBackend>> startArtProcess(const std::vector<std::string> &argv,
	ArtStartup startup, std::shared_ptr<Initialization> initialization, std::shared_ptr<ArtStartupProfile> profile,
	uint64_t first_request_timeout_us, std::shared_ptr<ArtDiagnostics> diagnostics)
{
	if (first_request_timeout_us == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "ART first request timeout must be positive" };
	}
	if (argv.empty() || argv.front().empty() ||
		std::ranges::any_of(argv, [](const std::string &arg) { return arg.find('\0') != arg.npos; }))
	{
		return Error{ ErrorCode::InvalidArgument, "ART worker command needs an executable and valid argv" };
	}

	if (profile && (startup == ArtStartup::Immediate || profile->count != 0))
	{
		return Error{ ErrorCode::InvalidArgument, "ART startup timing requires a fresh profile and a handshake" };
	}
	auto process = std::make_shared<ArtProcess>(argv, std::move(initialization), std::move(profile),
		first_request_timeout_us, std::move(diagnostics));
	if (startup != ArtStartup::OnDemand)
	{
		auto ready = process->connect(startup == ArtStartup::Verified);
		if (!ready.ok())
		{
			return ready.error();
		}
	}
	return std::shared_ptr<ManagedCodeBackend>(std::move(process));
}

} // namespace duckemu::runtime::jni
