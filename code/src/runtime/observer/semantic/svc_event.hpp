// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/error_code.hpp"

namespace duckemu::runtime::observer
{

enum class SignalDisposition : uint8_t { None, Query, Default, Ignore, Handler };

enum class SvcKind : uint8_t
{
	Syscall = 0,
	HostStub,
	UnknownTrap,
};

constexpr std::string_view svcKindName(SvcKind kind) noexcept
{
	switch (kind)
	{
	case SvcKind::Syscall:
		return "sys";
	case SvcKind::HostStub:
		return "host";
	case SvcKind::UnknownTrap:
		return "trap";
	}
	return "?";
}

// How faithfully one dispatch was answered.
//
// Supported:   the syscall's observable semantics were carried out.
// Degraded:    the call returned a plausible value, but a defined part of its
//              effect was skipped (signal delivery, clone flags, futex masks,
//              file locks, prctl options). The result alone cannot tell.
// Unsupported: no handler claimed the call; errno is ENOSYS.
//
// The distinction exists because "handled" and "correct" are different
// questions: a degraded call is the place where a target's fallback path
// silently becomes part of the signature.
enum class SvcSupport : uint8_t
{
	Supported = 0,
	Degraded,
	Unsupported,
};

constexpr std::string_view svcSupportName(SvcSupport support) noexcept
{
	switch (support)
	{
	case SvcSupport::Supported:
		return "supported";
	case SvcSupport::Degraded:
		return "degraded";
	case SvcSupport::Unsupported:
		return "unsupported";
	}
	return "?";
}

enum class ReadSource : uint8_t
{
	Unknown, File, System, Proc, Sys, Device, Pipe, Socket, Event, Timer, Stdio, Directory,
	ProcMaps, ProcStatus, ProcStat, ProcCmdline, ProcComm, ProcAuxv, ProcMem, ProcVersion, ProcCpuinfo
};

// Guest path classes for application I/O. These describe the name used at
// open, not file identity or which module issued the request.
enum class AppFile : uint8_t
{
	None, BaseApk, Apk, SharedObject, Dex, Install, Data
};

constexpr AppFile classifyAppFile(std::string_view path) noexcept
{
	const bool install = path.starts_with("/data/app/");
	if (!install && !path.starts_with("/data/user/") && !path.starts_with("/data/data/") &&
		!path.starts_with("/data/user_de/")) return AppFile::None;
	if (install && path.ends_with("/base.apk")) return AppFile::BaseApk;
	if (path.ends_with(".apk")) return AppFile::Apk;
	if (path.ends_with(".so")) return AppFile::SharedObject;
	if (path.ends_with(".dex")) return AppFile::Dex;
	return install ? AppFile::Install : AppFile::Data;
}

// One frame of a guest call stack. `name` is "<region>!0x<offset>" when the
// address falls inside a known region, otherwise the bare "0x<address>".
struct GuestFrame
{
	uint64_t pc = 0;
	std::string name;
};

// One completed guest -> kernel dispatch.
//
// `seq` is assigned when the SVC is entered and the event is published when
// the dispatch completes; `id` is assigned at publication. A syscall is
// dispatched exactly once, so it is recorded exactly once (decision
// 2026-10-27-02 §3.1: no replay, no duplicate trace).
struct SvcEvent
{
	// Emission order: assigned right before the event is published. This is
	// the first column of svc.log and stays monotonic and gap-free even when
	// completions arrive out of call order.
	uint64_t id = 0;
	// Call order: assigned when the SVC is entered. Identical to `id` in M2;
	// the two diverge only once M3 lets a syscall complete asynchronously.
	uint64_t seq = 0;
	uint32_t tid = 0;
	// Address of the trapping `svc` instruction (PC - 4 inside the hook).
	uint64_t svc_address = 0;
	SvcKind kind = SvcKind::Syscall;
	// Syscall number, host stub index, or the raw SVC immediate for kind=trap.
	uint32_t number = 0;
	std::string name;
	std::array<uint64_t, 6> args{};
	// Value written back to x0.
	uint64_t result = 0;
	SvcSupport support = SvcSupport::Supported;
	AppFile app_file = AppFile::None;
	// Bound when the description is looked up, before a read can block.
	ReadSource read_source = ReadSource::Unknown;
	// Shared across fork, dup and exec. Zero when not observing a pipe.
	uint64_t pipe_inode = 0;
	// Run-local name ordinals. Never retain a guest path in this metadata.
	uint32_t app_path_id = 0;
	AppFile rename_target = AppFile::None;
	uint32_t rename_target_id = 0;
	bool empty_path_fd = false;
	bool rename_destination_missing = false;
	PathMiss path_miss = PathMiss::Unknown;
	// Never include the guest handler address in the bounded monitor.
	SignalDisposition signal_disposition = SignalDisposition::None;
	// Log writer observations carry no tag, message, or guest address.
	bool log_writer_connected = false;
	bool log_datagram = false;
	uint8_t log_buffer = UINT8_MAX;
	uint8_t log_priority = UINT8_MAX;
	uint16_t log_payload_size = 0;
	// Validated transfer limit after clamping the entire request.
	// UINT32_MAX means no byte count was available, including an invalid iovec.
	uint32_t transfer_limit = UINT32_MAX;
	// Why the dispatch is degraded; empty for supported and unsupported calls.
	// Kept short and stable: it is written to svc.log and read by the trace
	// viewer, not shown to the guest.
	std::string degraded_reason;
	// A path the call looked up and the file system does not hold; empty when
	// it looked up none or found what it looked for. A file the runtime lacks
	// is the environment's gap, said with the call that met it, so that it is
	// read from the result of a run and not found in a trace.
	std::string missing_path;
	// The call as the guest issued it (runtime/svc/syscall_decode.hpp):
	// "openat(dirfd=AT_FDCWD, path='/proc/self/status', flags=O_RDONLY) = 0x3".
	// Filled for syscalls right before publication, while the caller is still
	// stopped at its SVC, so the strings and buffers are the ones that call
	// used. Empty for host stubs and traps.
	std::string detail;
	// Filled only for unsupported dispatches (and when a stack could be read).
	std::vector<GuestFrame> stack;
	// Why the frame walk ended; empty for a clean walk or when it never ran.
	std::string stack_stop;
};

} // namespace duckemu::runtime::observer
