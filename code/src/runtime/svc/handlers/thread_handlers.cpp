// SPDX-License-Identifier: GPL-2.0-only
#include <algorithm>
#include <cstdint>

#include "common/log/logger.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "runtime/svc/handler.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/clone/clone_flags.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/signal_state.hpp"
#include "runtime/threads/thread_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

Result<std::string> readExecString(SyscallContext &ctx, uint64_t address, uint64_t limit)
{
	if (address == 0)
	{
		return Error{ ErrorCode::Unmapped, "null exec string" };
	}
	std::string result;
	constexpr size_t kChunk = 256;
	char bytes[kChunk];
	while (result.size() < limit)
	{
		if (address > ~uint64_t{ 0 } - result.size())
		{
			return Error{ ErrorCode::Unmapped, "exec string address overflows" };
		}
		const uint64_t cursor = untagAddress(address + result.size());
		auto region = ctx.memory.regionAt(GuestVA{ cursor });
		if (!region || (region->perms & PermRead) == 0 || cursor >= region->backedEnd())
		{
			return Error{ ErrorCode::Unmapped, "cannot read exec string" };
		}
		const size_t take = static_cast<size_t>(std::min({ uint64_t{ kChunk }, limit - result.size(),
			region->backedEnd() - cursor }));
		if (take == 0 || !ctx.memory.read(GuestVA{ cursor }, bytes, take).ok())
		{
			return Error{ ErrorCode::Unmapped, "cannot read exec string" };
		}
		for (size_t i = 0; i < take; ++i)
		{
			if (bytes[i] == '\0')
			{
				return result;
			}
			result.push_back(bytes[i]);
		}
	}
	return Error{ ErrorCode::OutOfMemory, "exec string is too long" };
}

int64_t readExecError(const Error &error)
{
	return error.code == ErrorCode::OutOfMemory ? kError(kE2big) : kError(kEfault);
}

Result<std::vector<std::string> > readExecVector(SyscallContext &ctx, uint64_t address)
{
	constexpr uint64_t kMaxVectorEntries = 4096;
	constexpr uint64_t kMaxStringBytes = 131072;
	constexpr uint64_t kMaxTotalBytes = 16 * 1024 * 1024;
	std::vector<std::string> result;
	if (address == 0) return result;
	uint64_t total = 0;
	for (uint64_t i = 0; i < kMaxVectorEntries; ++i)
	{
		if (i > (~uint64_t{ 0 } - address) / sizeof(uint64_t))
		{
			return Error{ ErrorCode::Unmapped, "exec vector address overflows" };
		}
		uint64_t pointer = 0;
		const GuestVA slot{ address + i * sizeof(pointer) };
		if (!threads::signalMemoryAccessible(ctx.memory, slot, sizeof(pointer), PermRead) ||
		    !ctx.memory.read(slot, &pointer, sizeof(pointer)).ok())
		{
			return Error{ ErrorCode::Unmapped, "cannot read exec vector" };
		}
		if (pointer == 0)
		{
			return result;
		}
		auto value = readExecString(ctx, pointer, kMaxStringBytes);
		if (!value.ok())
		{
			return value.error();
		}
		total += value.value().size() + 1;
		if (total > kMaxTotalBytes)
		{
			return Error{ ErrorCode::OutOfMemory, "exec arguments are too large" };
		}
		result.push_back(std::move(value).value());
	}
	return Error{ ErrorCode::OutOfMemory, "exec vector is too long" };
}

// futex(2) operation encoding. The private/realtime bits are modifiers, not
// operations. WAIT/WAKE cover the plain mutex path; WAIT_BITSET/WAKE_BITSET
// are what bionic's condition variables use.
constexpr uint32_t kFutexWait = 0;
constexpr uint32_t kFutexWake = 1;
constexpr uint32_t kFutexRequeue = 3;
constexpr uint32_t kFutexCmpRequeue = 4;
constexpr uint32_t kFutexWaitBitset = 9;
constexpr uint32_t kFutexWakeBitset = 10;
constexpr uint32_t kFutexPrivateFlag = 128;
constexpr uint32_t kFutexClockRealtime = 256;
constexpr uint32_t kFutexCmdMask = ~(kFutexPrivateFlag | kFutexClockRealtime);

// A struct timespec in guest memory: tv_sec at +0, tv_nsec at +8.
bool readTimespec(RuntimeMemory &memory, uint64_t address, int64_t *seconds, int64_t *nanoseconds)
{
	return memory.read(GuestVA{ address }, seconds, sizeof(*seconds)).ok() &&
	       memory.read(GuestVA{ address + 8 }, nanoseconds, sizeof(*nanoseconds)).ok();
}

// Converts a futex timeout argument to relative microseconds. FUTEX_WAIT
// carries a relative timespec; FUTEX_WAIT_BITSET an absolute one on the
// monotonic clock, or on the realtime clock when FUTEX_CLOCK_REALTIME is set.
// A deadline already in the past yields 1 us rather than "no deadline".
std::optional<uint64_t> futexTimeoutUs(SyscallContext &ctx,
	uint32_t raw_operation,
	uint64_t timeout_address,
	int64_t *error)
{
	if (timeout_address == 0)
	{
		return uint64_t{ 0 };
	}
	int64_t seconds = 0;
	int64_t nanoseconds = 0;
	if (!readTimespec(ctx.memory, timeout_address, &seconds, &nanoseconds))
	{
		*error = kError(kEfault);
		return std::nullopt;
	}
	if (seconds < 0 || nanoseconds < 0 || nanoseconds >= 1000000000LL)
	{
		*error = kError(kEinval);
		return std::nullopt;
	}
	const uint64_t as_ns = static_cast<uint64_t>(seconds) * 1000000000ULL +
			       static_cast<uint64_t>(nanoseconds);
	uint64_t wait_ns = as_ns;
	if ((raw_operation & kFutexCmdMask) == kFutexWaitBitset)
	{
		const bool realtime = (raw_operation & kFutexClockRealtime) != 0;
		const uint64_t now_ns =
			realtime ? ctx.clock.nextRealtimeNs() : ctx.clock.nextMonotonicNs();
		wait_ns = as_ns > now_ns ? as_ns - now_ns : 0;
	}
	// Rounded up: a sub-microsecond wait still expires.
	uint64_t timeout_us = (wait_ns + 999) / 1000;
	if (timeout_us == 0)
	{
		timeout_us = 1;
	}
	return timeout_us;
}

int64_t sysClone(SyscallContext &ctx)
{
	threads::CloneRequest request;
	request.flags = ctx.args[0];
	request.stack_top = GuestVA{ ctx.args[1] };
	request.parent_tid = GuestVA{ ctx.args[2] };
	// CONFIG_CLONE_BACKWARDS: tls precedes child_tid on arm64.
	request.tls = GuestVA{ ctx.args[3] };
	request.child_tid = GuestVA{ ctx.args[4] };

	using namespace threads::clone_flags;
	constexpr uint64_t kProcessFlags = 0xff | kCloneParentSetTid | kCloneChildSetTid | kCloneChildClearTid;
	if ((request.flags & (kCloneVm | kCloneThread)) == 0 && (request.flags & ~kProcessFlags) == 0)
	{
		return ctx.threads.cloneProcess(ctx.thread, request);
	}
	if ((request.flags & (kCloneVm | kCloneThread)) != (kCloneVm | kCloneThread))
	{
		ctx.degrade("clone flags are not implemented for this process model");
	}
	return ctx.threads.cloneThread(ctx.thread, request);
}

std::optional<int64_t> sysFutex(SyscallContext &ctx)
{
	const GuestVA uaddr{ ctx.args[0] };
	const uint32_t raw_operation = static_cast<uint32_t>(ctx.args[1]);
	const uint32_t operation = raw_operation & kFutexCmdMask;
	const uint32_t value = static_cast<uint32_t>(ctx.args[2]);

	switch (operation)
	{
	case kFutexWait:
	case kFutexWaitBitset:
	{
		// WAIT_BITSET's val3 is the bit mask. There is one wait queue per
		// address and every waiter matches every bit, so only the zero-mask
		// error case needs the argument; a non-full mask is a real semantic
		// difference (a waker may wake a waiter whose bit is not set).
		const uint32_t bitset = static_cast<uint32_t>(ctx.args[5]);
		if (operation == kFutexWaitBitset)
		{
			if (bitset == 0)
			{
				return kError(kEinval);
			}
			if (bitset != 0xFFFFFFFFu)
			{
				ctx.degrade("futex bitset mask is ignored");
			}
		}
		int64_t error = 0;
		auto timeout_us = futexTimeoutUs(ctx, raw_operation, ctx.args[3], &error);
		if (!timeout_us.has_value())
		{
			return error;
		}
		if (uaddr.value() % sizeof(uint32_t)) return kError(kEinval);
		return ctx.threads.futexWait(ctx.thread, uaddr, value, timeout_us.value());
	}
	case kFutexWake:
	case kFutexWakeBitset:
		if (operation == kFutexWakeBitset)
		{
			const uint32_t bitset = static_cast<uint32_t>(ctx.args[5]);
			if (bitset == 0)
			{
				return kError(kEinval);
			}
			if (bitset != 0xFFFFFFFFu)
			{
				ctx.degrade("futex bitset mask is ignored");
			}
		}
		if (uaddr.value() % sizeof(uint32_t)) return kError(kEinval);
		return ctx.threads.futexWake(uaddr, static_cast<int32_t>(value));
	case kFutexRequeue:
	case kFutexCmpRequeue:
	{
		if ((raw_operation & kFutexClockRealtime) != 0)
		{
			return kError(kEnosys);
		}
		const int32_t wake_count = static_cast<int32_t>(value);
		const int32_t move_count = static_cast<int32_t>(ctx.args[3]);
		const GuestVA source{ untagAddress(uaddr.value()) };
		const GuestVA destination{ untagAddress(ctx.args[4]) };
		if (wake_count < 0 || move_count < 0 || source.value() % sizeof(uint32_t) != 0 ||
		    destination.value() % sizeof(uint32_t) != 0)
		{
			return kError(kEinval);
		}
		constexpr uint64_t kGuestUserAddressEnd = 1ULL << 48;
		if (source.value() >= kGuestUserAddressEnd || destination.value() >= kGuestUserAddressEnd)
		{
			return kError(kEfault);
		}
		// A private futex only needs a user-space key. Shared futexes still
		// have per-instance keys here, but cannot address unmapped memory.
		if ((raw_operation & kFutexPrivateFlag) == 0 &&
		    ((ctx.memory.permissionsAt(source) & PermRead) == 0 ||
		     (ctx.memory.permissionsAt(destination) & PermRead) == 0))
		{
			return kError(kEfault);
		}
		if (operation == kFutexCmpRequeue)
		{
			if ((ctx.memory.permissionsAt(source) & PermRead) == 0)
			{
				return kError(kEfault);
			}
			const auto word = ctx.memory.readU32(source);
			if (!word.ok())
			{
				return kError(kEfault);
			}
			if (word.value() != static_cast<uint32_t>(ctx.args[5]))
			{
				return kError(kEagain);
			}
		}
		return ctx.threads.futexRequeue(source, destination, wake_count, move_count);
	}
	default:
		// PI and the *_OP variants are not implemented.
		return std::nullopt;
	}
}

int64_t sysSetTidAddress(SyscallContext &ctx)
{
	ctx.threads.setClearChildTid(ctx.thread, GuestVA{ ctx.args[0] });
	return static_cast<int64_t>(ctx.tid);
}

int64_t sysExecve(SyscallContext &ctx)
{
	threads::ExecRequest request;
	auto path = readExecString(ctx, ctx.args[0], 4096);
	if (!path.ok())
	{
		return readExecError(path.error());
	}
	auto arguments = readExecVector(ctx, ctx.args[1]);
	if (!arguments.ok())
	{
		return readExecError(arguments.error());
	}
	auto environment = readExecVector(ctx, ctx.args[2]);
	if (!environment.ok())
	{
		return readExecError(environment.error());
	}
	request.path = std::move(path).value();
	request.arguments = std::move(arguments).value();
	// Linux supplies an empty argv[0] when the caller passed no arguments.
	if (request.arguments.empty()) request.arguments.emplace_back();
	request.environment = std::move(environment).value();
	return ctx.threads.execProcess(ctx.thread, request, ctx.vfs);
}

int64_t sysPtrace(SyscallContext &ctx)
{
	threads::PtraceRequest request;
	request.request = ctx.args[0];
	request.pid = static_cast<uint32_t>(ctx.args[1]);
	request.address = ctx.args[2];
	request.data = ctx.args[3];
	return ctx.threads.ptraceProcess(ctx.thread, request);
}

int64_t sysWait4(SyscallContext &ctx)
{
	threads::WaitRequest request;
	request.pid = static_cast<int32_t>(ctx.args[0]);
	request.status_address = GuestVA{ ctx.args[1] };
	request.options = ctx.args[2];
	request.rusage_address = GuestVA{ ctx.args[3] };
	if ((request.options & 0xa) != 0)
	{
		ctx.degrade("wait4 accepts WUNTRACED/WCONTINUED; only ptrace stops currently generate non-exit status");
	}
	return ctx.threads.waitProcess(ctx.thread, request);
}

int64_t sysExit(SyscallContext &ctx)
{
	// The binder driver answers the callers this thread was serving.
	ctx.vfs.binder().threadExited(ctx.tid, device::BinderState::Work{ device::kBrDeadReply, {} });
	ctx.threads.exitThread(ctx.thread, static_cast<int32_t>(ctx.args[0]));
	return 0;
}

int64_t sysExitGroup(SyscallContext &ctx)
{
	// A target that exits during a host-driven call is usually a failed
	// self-check, not normal shutdown. Log the trap site so the caller can
	// map it back to the library without a trace run.
	DUCKEMU_WARN("exit_group(%d) from pc=0x%llx tid=%u", static_cast<int32_t>(ctx.args[0]),
		static_cast<unsigned long long>(ctx.thread.next_pc.value()), ctx.tid);
	ctx.vfs.binder().threadExited(ctx.tid, device::BinderState::Work{ device::kBrDeadReply, {} });
	ctx.threads.exitGroup(ctx.thread, static_cast<int32_t>(ctx.args[0]));
	return 0;
}

} // namespace

std::optional<int64_t> handleThreadSyscall(SyscallContext &ctx, uint32_t number)
{
	switch (number)
	{
	case kSysClone:
		return sysClone(ctx);
	case kSysPtrace:
		return sysPtrace(ctx);
	case kSysExecve:
		return sysExecve(ctx);
	case kSysWait4:
		return sysWait4(ctx);
	case kSysFutex:
		return sysFutex(ctx);
	case kSysSetTidAddress:
		return sysSetTidAddress(ctx);
	case kSysExit:
		return sysExit(ctx);
	case kSysExitGroup:
		return sysExitGroup(ctx);
	default:
		return std::nullopt;
	}
}

} // namespace duckemu::runtime::svc
