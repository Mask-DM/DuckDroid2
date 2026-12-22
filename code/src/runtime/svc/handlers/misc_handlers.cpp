// SPDX-License-Identifier: GPL-2.0-only
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string_view>

#include "runtime/clock/runtime_clock.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/random/random_source.hpp"
#include "runtime/svc/handler.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/thread_system.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

constexpr uint64_t kMaxRandomBytes = 1ULL << 20;

int64_t sysGetpid(SyscallContext &ctx)
{
	return static_cast<int64_t>(ctx.pid);
}

int64_t sysGettid(SyscallContext &ctx)
{
	return static_cast<int64_t>(ctx.tid);
}

int64_t sysGetppid(SyscallContext &ctx)
{
	const uint32_t parent = ctx.threads.parentProcessId();
	if (parent == 0)
	{
		ctx.degrade("there is no parent process: answered 0");
	}
	return parent;
}

int64_t sysGetpgid(SyscallContext &ctx)
{
	if (ctx.args[0] != 0 && ctx.args[0] != ctx.pid)
	{
		return -kEsrch;
	}
	return ctx.threads.processGroupId();
}

std::optional<int64_t> sysPriority(SyscallContext &ctx, bool update)
{
	// The syscall arguments are int even when passed in 64-bit registers.
	const auto which = static_cast<int32_t>(ctx.args[0]);
	if (which < 0 || which > 2) return -kEinval;
	if (which != 0) return std::nullopt; // PRIO_PGRP and PRIO_USER span processes.
	const auto who = static_cast<int32_t>(ctx.args[1]);
	if (who < 0) return -kEsrch;
	const uint32_t tid = who == 0 ? ctx.tid : static_cast<uint32_t>(who);
	std::optional<int32_t> requested;
	if (update) requested = static_cast<int32_t>(ctx.args[2]);
	const int64_t result = ctx.threads.threadPriority(tid, requested);
	if (update && result == 0)
	{
		ctx.degrade("nice adjusts guest block budgets without Linux fair scheduling");
	}
	return result;
}

int64_t sysGetUid(SyscallContext &ctx)
{
	return static_cast<int64_t>(ctx.device.uid);
}

int64_t sysGetGid(SyscallContext &ctx)
{
	return static_cast<int64_t>(ctx.device.gid);
}

int64_t writeArray(SyscallContext &ctx, uint64_t address, const uint64_t *values, size_t count)
{
	if (address == 0)
	{
		return 0;
	}
	auto written = ctx.memory.write(GuestVA{ address }, values, count * sizeof(uint64_t));
	return written.ok() ? 0 : -kEfault;
}

// Both prctl names stop at NUL. The caller decides whether exhausting
// the supplied buffer is truncation (thread name) or an error (VMA).
bool readPrctlName(const RuntimeMemory &memory, uint64_t pointer, std::span<char> output)
{
	uint64_t address = untagAddress(pointer);
	for (char &byte : output)
	{
		const GuestVA cursor{ address++ };
		if ((memory.permissionsAt(cursor) & PermRead) == 0 || !memory.read(cursor, &byte, 1).ok())
		{
			return false;
		}
		if (byte == '\0')
		{
			break;
		}
	}
	return true;
}

int64_t sysPrctl(SyscallContext &ctx)
{
	constexpr uint64_t kPrSetVma = 0x53564d41;
	constexpr uint64_t kPrSetVmaAnonName = 0;
	constexpr uint64_t kPrSetName = 15;
	constexpr uint64_t kPrGetName = 16;
	constexpr uint64_t kPrSetSeccomp = 22;
	constexpr uint64_t kPrSetTaggedAddrCtrl = 55;
	constexpr uint64_t kPrGetTaggedAddrCtrl = 56;

	// Only the option is an int. PR_SET_VMA takes its operation as an unsigned long.
	const uint32_t option = static_cast<uint32_t>(ctx.args[0]);
	if (option == kPrSetVma)
	{
		if (ctx.args[1] != kPrSetVmaAnonName)
		{
			return -kEinval;
		}
		const GuestVA address{ ctx.args[2] };
		const uint64_t size = ctx.args[3];
		std::array<char, 80> buffer{};
		std::optional<std::string_view> name;
		if (ctx.args[4] != 0)
		{
			if (!readPrctlName(ctx.memory, ctx.args[4], buffer))
			{
				return -kEfault;
			}
			if (buffer.back() != '\0')
			{
				return -kEinval;
			}
			name = buffer.data();
			constexpr std::string_view excluded = "$[]\\`";
			for (const unsigned char byte : *name)
			{
				if (byte < 0x20 || byte > 0x7e || excluded.find(byte) != std::string_view::npos)
				{
					return -kEinval;
				}
			}
		}
		auto named = ctx.memory.nameRegion(address, size, name);
		if (!named.ok())
		{
			if (named.error().code == ErrorCode::Unmapped) return -kEnomem;
			if (named.error().code == ErrorCode::BadFileDescriptor) return -kEbadf;
			return -kEinval;
		}
		return 0;
	}
	if (option == kPrSetName)
	{
		std::array<char, 16> name{};
		if (!readPrctlName(ctx.memory, ctx.args[1], std::span(name).first(name.size() - 1)))
		{
			return -kEfault;
		}
		ctx.thread.comm = name;
		return 0;
	}
	if (option == kPrSetTaggedAddrCtrl || option == kPrGetTaggedAddrCtrl)
	{
		// The guest has no MTE; bionic checks for ENOTSUP via EINVAL.
		return -kEinval;
	}
	if (option == kPrGetName)
	{
		const uint64_t address = untagAddress(ctx.args[1]);
		for (size_t i = 0; i < ctx.thread.comm.size(); ++i)
		{
			if ((ctx.memory.permissionsAt(GuestVA{ address + i }) & PermWrite) == 0)
			{
				return -kEfault;
			}
		}
		auto written = ctx.memory.write(GuestVA{ address }, ctx.thread.comm.data(), ctx.thread.comm.size());
		return written.ok() ? 0 : -kEfault;
	}
	if (option == kPrSetSeccomp)
	{
		// Success promises syscall filtering. Reject the request until that
		// enforcement exists instead of accepting an ineffective policy.
		ctx.degrade("seccomp enforcement is not implemented");
		return -kEinval;
	}
	// Every other option is accepted and forgotten (DUMPABLE,
	// NO_NEW_PRIVS, ...). Returning 0 is what the targets expect, but the
	// effect did not happen, so the trace marks the call degraded.
	ctx.degrade("prctl option is accepted but not modelled");
	return 0;
}

int64_t sysSchedSetaffinity(SyscallContext &ctx)
{
	const uint64_t pid = ctx.args[0];
	if (pid != 0 && pid != ctx.pid)
	{
		return -kEsrch;
	}
	// Nothing of the runtime runs on a CPU of the device, so the mask is not
	// kept: sched_getaffinity goes on answering the device's CPUs.
	ctx.degrade("the mask is accepted and not kept: sched_getaffinity answers the device's CPUs");
	return 0;
}

// The CPUs of the device, as its profile counts them: /proc/cpuinfo prints a
// processor line for each. bionic's sysconf(_SC_NPROCESSORS_ONLN) counts the
// bits of this mask, so the two must agree, as they do on a device.
int64_t sysSchedGetaffinity(SyscallContext &ctx)
{
	const uint64_t pid = ctx.args[0];
	const uint64_t size = ctx.args[1];
	const uint64_t mask_address = ctx.args[2];
	if (pid != 0 && pid != ctx.pid)
	{
		return -kEsrch;
	}
	if (size < sizeof(uint64_t))
	{
		return -kEinval;
	}
	const uint64_t cpus = ctx.device.cpu_count;
	// As many 64-bit words as the CPUs take, one at least. The rest of the
	// caller's buffer is left as it was, as the kernel leaves it.
	const uint64_t words = cpus == 0 ? 1 : (cpus + 63) / 64;
	uint64_t written = 0;
	for (uint64_t word = 0; word < words && written + sizeof(uint64_t) <= size; ++word)
	{
		const uint64_t left = cpus > 64 * word ? cpus - 64 * word : 0;
		const uint64_t mask = left >= 64 ? ~0ULL : (1ULL << left) - 1;
		auto stored = ctx.memory.write(GuestVA{ mask_address + written }, &mask, sizeof(mask));
		if (!stored.ok())
		{
			return -kEfault;
		}
		written += sizeof(mask);
	}
	return static_cast<int64_t>(written);
}

int64_t sysSigaltstack(SyscallContext &ctx)
{
	const GuestVA input{ ctx.args[0] };
	const GuestVA output{ ctx.args[1] };
	threads::SignalStack next;
	if (!input.is_null() && (!threads::signalMemoryAccessible(ctx.memory, input, sizeof(next), PermRead) ||
		!ctx.memory.read(input, &next, sizeof(next)).ok()))
	{
		return -kEfault;
	}
	auto &stack = ctx.thread.signal_stack;
	uint64_t sp = 0;
	if (stack.size != 0)
	{
		auto current = ctx.thread.engine->readRegister(UC_ARM64_REG_SP);
		if (!current.ok())
		{
			return -kEio;
		}
		sp = current.value();
	}
	auto previous = stack;
	// SS_ONSTACK is derived from the interrupted SP, not the original input flags.
	previous.flags = stack.size == 0 ? threads::kSignalStackDisable :
		(stack.contains(sp) ? threads::kSignalStackOnStack : 0);
	if (stack.autoDisarm())
	{
		previous.flags = static_cast<int32_t>(previous.flags | threads::kSignalStackAutoDisarm);
	}
	if (!input.is_null())
	{
		if (const int64_t result = stack.install(next, sp); result != 0)
		{
			return result;
		}
	}
	if (!output.is_null() && (!threads::signalMemoryAccessible(ctx.memory, output, sizeof(previous), PermWrite) ||
		!ctx.memory.write(output, &previous, sizeof(previous)).ok()))
	{
		return -kEfault;
	}
	return 0;
}

int64_t sysRtSigaction(SyscallContext &ctx)
{
	using observer::SignalDisposition;
	if (ctx.args[3] != sizeof(uint64_t)) return -kEinval;
	const auto signal = static_cast<uint32_t>(ctx.args[0]);
	const GuestVA input{ ctx.args[1] }, output{ ctx.args[2] };
	threads::SignalAction next, previous;
	// Linux rt_sigaction copies the input before do_sigaction checks the
	// signal number. A failed copyout does not undo the disposition change.
	if (!input.is_null())
	{
		if (!threads::signalMemoryAccessible(ctx.memory, input, sizeof(next), PermRead) ||
			!ctx.memory.read(input, &next, sizeof(next)).ok()) return -kEfault;
		next.flags &= threads::kUapiActionFlags;
		next.mask &= ~threads::kUnblockableSignals;
	}
	const auto result = ctx.threads.signalAction(signal, input.is_null() ? nullptr : &next, previous);
	if (result == -kEinval) return result;
	ctx.event.signal_disposition = input.is_null() ? SignalDisposition::Query :
		next.handler == 0 ? SignalDisposition::Default :
		next.handler == 1 ? SignalDisposition::Ignore : SignalDisposition::Handler;
	if (result != 0)
	{
		if (result == -kEnosys) ctx.degrade("signal handler frame is not supported");
		return result;
	}
	// Keep the delivery limitations visible even on successful registrations.
	if (!input.is_null() && signal != threads::kSegvSignalNumber)
	{
		if (signal == threads::kChildSignalNumber)
			ctx.degrade("SIGCHLD handlers require rt_sigsuspend and must return without blocking");
		else if (signal == threads::kBusSignalNumber)
			ctx.degrade("SIGBUS delivery is limited to ARM64 alignment faults and whole file pages beyond the mapped EOF");
		else
			ctx.degrade("signal disposition is stored without general asynchronous delivery");
	}
	if (!output.is_null() && (!threads::signalMemoryAccessible(ctx.memory, output, sizeof(previous), PermWrite) ||
		!ctx.memory.write(output, &previous, sizeof(previous)).ok())) return -kEfault;
	return 0;
}

int64_t sysRtSigSuspend(SyscallContext &ctx)
{
	if (ctx.args[1] != sizeof(uint64_t))
	{
		return -kEinval;
	}
	uint64_t mask = 0;
	if (!threads::signalMemoryAccessible(ctx.memory, GuestVA{ ctx.args[0] }, sizeof(mask), PermRead) ||
		!ctx.memory.read(GuestVA{ ctx.args[0] }, &mask, sizeof(mask)).ok())
	{
		return -kEfault;
	}
	ctx.degrade("only SIGCHLD interrupts rt_sigsuspend");
	return ctx.threads.suspendProcess(ctx.thread, mask & ~threads::kUnblockableSignals);
}

int64_t sysRtSigprocmask(SyscallContext &ctx)
{
	if (ctx.args[3] != sizeof(uint64_t))
	{
		return -kEinval;
	}
	const GuestVA set{ ctx.args[1] };
	const uint64_t old = ctx.thread.blocked_signals;
	uint64_t next = old;
	if (!set.is_null())
	{
		uint64_t mask = 0;
		if (!threads::signalMemoryAccessible(ctx.memory, set, sizeof(mask), PermRead) ||
			!ctx.memory.read(set, &mask, sizeof(mask)).ok())
		{
			return -kEfault;
		}
		switch (static_cast<int32_t>(ctx.args[0]))
		{
		case 0: // SIG_BLOCK
			next |= mask;
			break;
		case 1: // SIG_UNBLOCK
			next &= ~mask;
			break;
		case 2: // SIG_SETMASK
			next = mask;
			break;
		default:
			return -kEinval;
		}
	}
	// As with rt_sigaction, an invalid output does not undo a completed update.
	ctx.thread.blocked_signals = next & ~threads::kUnblockableSignals;
	const GuestVA output{ ctx.args[2] };
	if (!output.is_null() && !threads::signalMemoryAccessible(ctx.memory, output, sizeof(old), PermWrite))
	{
		return -kEfault;
	}
	return writeArray(ctx, output.value(), &old, 1);
}

constexpr uint64_t kRlimitStack = 3;
constexpr uint32_t kRlimitNice = 13;
constexpr uint32_t kRlimitCount = 16; // ARM64 RLIM_NLIMITS

int64_t niceLimit(SyscallContext &ctx, uint64_t input, uint64_t output)
{
	const uint64_t limits[2] = { threads::kNiceLimit, threads::kNiceLimit };
	if (input != 0)
	{
		uint64_t proposed[2] = {};
		if (!threads::signalMemoryAccessible(ctx.memory, GuestVA{ input }, sizeof(proposed), PermRead) ||
			!ctx.memory.read(GuestVA{ input }, proposed, sizeof(proposed)).ok()) return -kEfault;
		if (proposed[0] > proposed[1]) return -kEinval;
		if (proposed[1] > limits[1]) return -kEperm;
	}
	if (output != 0 && !threads::signalMemoryAccessible(ctx.memory, GuestVA{ output }, sizeof(limits), PermWrite))
		return -kEfault;
	return writeArray(ctx, output, limits, 2);
}

int64_t reportResourceLimit(SyscallContext &ctx, uint64_t resource, uint64_t output, bool update)
{
	// The guest can use the mapped stack, and it does not grow on demand.
	const uint64_t stack = resource == kRlimitStack ? ctx.vfs.mainStackSize() : 0;
	const uint64_t limit = stack == 0 ? std::numeric_limits<uint64_t>::max() : stack;
	const uint64_t limits[2] = { limit, limit };
	if (stack == 0 || update)
	{
		ctx.degrade("only fixed stack and nice limits are modelled; other updates are not kept");
	}
	return output == 0 ? 0 : writeArray(ctx, output, limits, 2);
}

int64_t sysGetrlimit(SyscallContext &ctx)
{
	if (static_cast<uint32_t>(ctx.args[0]) >= kRlimitCount) return -kEinval;
	if (ctx.args[1] == 0) return -kEfault;
	if (static_cast<uint32_t>(ctx.args[0]) == kRlimitNice) return niceLimit(ctx, 0, ctx.args[1]);
	return reportResourceLimit(ctx, ctx.args[0], ctx.args[1], false);
}

int64_t sysPrlimit64(SyscallContext &ctx)
{
	const uint64_t pid = ctx.args[0];
	if (pid != 0 && pid != ctx.pid)
	{
		return -kEsrch;
	}
	if (static_cast<uint32_t>(ctx.args[1]) >= kRlimitCount) return -kEinval;
	if (static_cast<uint32_t>(ctx.args[1]) == kRlimitNice)
		return niceLimit(ctx, ctx.args[2], ctx.args[3]);
	return reportResourceLimit(ctx, ctx.args[1], ctx.args[3], ctx.args[2] != 0);
}

int64_t sysGetrandom(SyscallContext &ctx)
{
	constexpr uint32_t nonblock = 1, random = 2, insecure = 4;
	const auto flags = static_cast<uint32_t>(ctx.args[2]);
	if ((flags & ~(nonblock | random | insecure)) ||
	    (flags & (random | insecure)) == (random | insecure))
		return -kEinval;
	uint64_t address = ctx.args[0];
	const uint64_t count = ctx.args[1];
	if (count > kMaxRandomBytes)
	{
		return -kEinval;
	}
	if (count == 0)
	{
		return 0;
	}

	// One stream per instance, shared with /dev/{u,}random so both surfaces
	// agree; a replay can pin it when RandomSource takes a seed.
	std::array<uint8_t, 256> chunk{};
	uint64_t remaining = count;
	while (remaining > 0)
	{
		const uint64_t take = remaining < chunk.size() ? remaining : chunk.size();
		ctx.random.fill(chunk.data(), take);
		auto written = ctx.memory.write(GuestVA{ address }, chunk.data(), take);
		if (!written.ok())
		{
			return -kEfault;
		}
		address += take;
		remaining -= take;
	}
	return static_cast<int64_t>(count);
}

std::optional<int64_t> sysClockQuery(SyscallContext &ctx, uint32_t number)
{
	auto clock_id = static_cast<uint32_t>(ctx.args[0]);
	const uint64_t timespec = ctx.args[1];

	constexpr uint32_t kClockRealtime = 0;
	constexpr uint32_t kClockMonotonic = 1;
	constexpr uint32_t kClockProcessCputime = 2;
	constexpr uint32_t kClockThreadCputime = 3;
	constexpr uint32_t kClockMonotonicRaw = 4;
	constexpr uint32_t kClockRealtimeCoarse = 5;
	constexpr uint32_t kClockMonotonicCoarse = 6;
	constexpr uint32_t kClockBoottime = 7;

	const bool resolution = number == kSysClockGetres;
	// Bionic's CPUCLOCK_SCHED IDs encode the complemented task ID above
	// the low three bits. Decode as unsigned so no signed shift is needed.
	if (static_cast<int32_t>(clock_id) < 0 && (clock_id & 7U) == 7U) return -kEinval;
	if (static_cast<int32_t>(clock_id) < 0 && (clock_id & 3U) == 2U)
	{
		const uint32_t task = (~clock_id) >> 3;
		const bool per_thread = (clock_id & 4U) != 0;
		if (per_thread)
		{
			if (task && task != ctx.tid) return -kEinval;
			clock_id = kClockThreadCputime;
		}
		else
		{
			// pid_for_clock accepts the caller's TID for gettime only.
			if (task && task != ctx.pid && (resolution || task != ctx.tid)) return -kEinval;
			clock_id = kClockProcessCputime;
		}
	}
	if (resolution && clock_id != kClockProcessCputime && clock_id != kClockThreadCputime)
		return std::nullopt;

	uint64_t ns = 0;
	switch (clock_id)
	{
	case kClockRealtime:
	case kClockRealtimeCoarse:
		ns = ctx.clock.nextRealtimeNs();
		break;
	case kClockMonotonic:
	case kClockMonotonicRaw:
	case kClockMonotonicCoarse:
	case kClockBoottime:
		ns = ctx.clock.nextMonotonicNs();
		break;
	case kClockProcessCputime:
	case kClockThreadCputime:
	{
		if (resolution)
		{
			// posix_cpu_clock_getres reports 1 ns for scheduler clocks.
			if (!timespec) return 0;
			ns = 1;
			break;
		}
		const auto scope = clock_id == kClockProcessCputime ? ThreadCpuClock::Scope::Process
								  : ThreadCpuClock::Scope::Thread;
		const auto elapsed = ctx.thread.cpu_clock.currentNs(scope);
		if (!elapsed) return -kEio;
		ns = *elapsed;
		break;
	}
	default:
		return -kEinval;
	}

	const int64_t values[2] = { static_cast<int64_t>(ns / 1000000000ULL),
		static_cast<int64_t>(ns % 1000000000ULL) };
	if (!threads::signalMemoryAccessible(ctx.memory, GuestVA{ timespec }, sizeof(values), PermWrite))
		return -kEfault;
	auto written = ctx.memory.write(GuestVA{ timespec }, values, sizeof(values));
	return written.ok() ? 0 : -kEfault;
}

// Host writes bypass guest page protection. Validate each ABI field before
// writing it, so a later fault leaves previously stored fields visible.
template <typename T>
bool putGuest(SyscallContext &ctx, uint64_t address, const T &value)
{
	const GuestVA output{ address };
	return threads::signalMemoryAccessible(ctx.memory, output, sizeof(value), PermWrite) &&
		ctx.memory.write(output, &value, sizeof(value)).ok();
}

int64_t sysGettimeofday(SyscallContext &ctx)
{
	const uint64_t timeval = ctx.args[0];
	const uint64_t timezone = ctx.args[1];
	if (timeval != 0)
	{
		const uint64_t ns = ctx.clock.nextRealtimeNs();
		const int64_t seconds = ns / 1000000000ULL;
		const int64_t micros = ns % 1000000000ULL / 1000;
		if (!putGuest(ctx, timeval, seconds) || !putGuest(ctx, timeval + sizeof(seconds), micros))
			return -kEfault;
	}
	// linux/time.h: two 32-bit ints, independent of the 64-bit timeval ABI.
	const int32_t utc[2] = {};
	return timezone == 0 || putGuest(ctx, timezone, utc) ? 0 : -kEfault;
}

// A struct timespec in guest memory: tv_sec at +0, tv_nsec at +8.
bool readTimespec(SyscallContext &ctx, uint64_t address, int64_t *seconds, int64_t *nanoseconds)
{
	return ctx.memory.read(GuestVA{ address }, seconds, sizeof(*seconds)).ok() &&
	       ctx.memory.read(GuestVA{ address + 8 }, nanoseconds, sizeof(*nanoseconds)).ok();
}

// Negative or out-of-range fields are EINVAL, and the seconds-to-nanoseconds
// multiply must not wrap (same parsing as DuckDroid's nanosleep).
std::optional<uint64_t> timespecToNanoseconds(int64_t seconds, int64_t nanoseconds,
	bool saturate_to_ktime = false)
{
	constexpr uint64_t kNanosecondsPerSecond = 1000000000ULL;
	if (seconds < 0 || nanoseconds < 0 || nanoseconds >= static_cast<int64_t>(kNanosecondsPerSecond))
	{
		return std::nullopt;
	}
	const uint64_t whole_seconds = static_cast<uint64_t>(seconds);
	// do_sigtimedwait validates both fields before ktime_set clamps large
	// durations. A pending signal can still satisfy such a wait immediately.
	constexpr uint64_t kKtimeMax = std::numeric_limits<int64_t>::max();
	if (saturate_to_ktime && whole_seconds >= kKtimeMax / kNanosecondsPerSecond)
	{
		return kKtimeMax;
	}
	if (whole_seconds > std::numeric_limits<uint64_t>::max() / kNanosecondsPerSecond)
	{
		return std::nullopt;
	}
	const uint64_t seconds_ns = whole_seconds * kNanosecondsPerSecond;
	const uint64_t total = seconds_ns + static_cast<uint64_t>(nanoseconds);
	if (total < seconds_ns)
	{
		return std::nullopt;
	}
	return total;
}

int64_t clearRemainder(SyscallContext &ctx, uint64_t address)
{
	if (address == 0)
	{
		return 0;
	}
	const int64_t zero[2] = { 0, 0 };
	auto written = ctx.memory.write(GuestVA{ address }, zero, sizeof(zero));
	return written.ok() ? 0 : -kEfault;
}

int64_t sleepFor(SyscallContext &ctx, uint64_t requested, uint64_t remainder,
	std::optional<uint64_t> current_time = std::nullopt)
{
	int64_t seconds = 0;
	int64_t nanoseconds = 0;
	if (!readTimespec(ctx, requested, &seconds, &nanoseconds))
	{
		return -kEfault;
	}
	const auto time = timespecToNanoseconds(seconds, nanoseconds);
	if (!time)
	{
		return -kEinval;
	}
	if (current_time)
	{
		// TIMER_ABSTIME leaves the remainder untouched.
		const uint64_t duration = *time > *current_time ? *time - *current_time : 0;
		return ctx.threads.sleepThread(ctx.thread, duration);
	}
	const int64_t cleared = clearRemainder(ctx, remainder);
	return cleared == 0 ? ctx.threads.sleepThread(ctx.thread, *time) : cleared;
}

int64_t sysNanosleep(SyscallContext &ctx)
{
	return sleepFor(ctx, ctx.args[0], ctx.args[1]);
}

int64_t sysClockNanosleep(SyscallContext &ctx)
{
	constexpr uint64_t kClockRealtime = 0;
	constexpr uint64_t kClockMonotonic = 1;
	constexpr uint64_t kClockBoottime = 7;
	constexpr uint64_t kTimerAbstime = 1;
	const uint64_t clock_id = ctx.args[0];
	if ((clock_id != kClockRealtime && clock_id != kClockMonotonic && clock_id != kClockBoottime) ||
		(ctx.args[1] & ~kTimerAbstime) != 0)
	{
		return -kEinval;
	}
	std::optional<uint64_t> current_time;
	if (ctx.args[1] == kTimerAbstime)
	{
		current_time = clock_id == kClockRealtime ? ctx.clock.currentRealtimeNs()
			: ctx.clock.currentMonotonicNs();
	}
	return sleepFor(ctx, ctx.args[2], ctx.args[3], current_time);
}

int64_t sysRtSigpending(SyscallContext &ctx)
{
	// Unlike rt_sigprocmask, Linux accepts a prefix of the kernel sigset.
	const uint64_t size = ctx.args[1];
	if (size > sizeof(uint64_t)) return -kEinval;
	if (size == 0) return 0;
	const GuestVA output{ ctx.args[0] };
	if (!threads::signalMemoryAccessible(ctx.memory, output, size, PermWrite)) return -kEfault;
	const uint64_t pending = ctx.threads.pendingSignalMask(ctx.thread);
	return ctx.memory.write(output, &pending, size).ok() ? 0 : -kEfault;
}

int64_t sysRtSigtimedwait(SyscallContext &ctx)
{
	if (ctx.args[3] != sizeof(uint64_t))
	{
		return -kEinval;
	}
	uint64_t mask = 0;
	if (!threads::signalMemoryAccessible(ctx.memory, GuestVA{ ctx.args[0] }, sizeof(mask), PermRead) ||
		!ctx.memory.read(GuestVA{ ctx.args[0] }, &mask, sizeof(mask)).ok())
	{
		return -kEfault;
	}
	std::optional<uint64_t> timeout_us;
	if (ctx.args[2] != 0)
	{
		std::array<int64_t, 2> timeout{};
		if (!threads::signalMemoryAccessible(ctx.memory, GuestVA{ ctx.args[2] }, sizeof(timeout), PermRead) ||
			!ctx.memory.read(GuestVA{ ctx.args[2] }, timeout.data(), sizeof(timeout)).ok())
		{
			return -kEfault;
		}
		const auto nanoseconds = timespecToNanoseconds(timeout[0], timeout[1], /*saturate_to_ktime=*/true);
		if (!nanoseconds)
		{
			return -kEinval;
		}
		timeout_us = *nanoseconds / 1000 + (*nanoseconds % 1000 != 0);
	}
	return ctx.threads.waitSignal(ctx.thread, mask & ~threads::kUnblockableSignals,
		GuestVA{ ctx.args[1] }, timeout_us);
}

int64_t sysRaiseSignal(SyscallContext &ctx, uint32_t syscall)
{
	const int32_t signal = static_cast<int32_t>(ctx.args[syscall == kSysTgkill ? 2 : 1]);
	if (signal < 0 || signal > static_cast<int32_t>(threads::kSignalCount))
	{
		return -kEinval;
	}
	const int32_t first = static_cast<int32_t>(ctx.args[0]);
	std::optional<uint32_t> tid;
	if (syscall != kSysKill)
	{
		const int32_t target = syscall == kSysTkill ? first : static_cast<int32_t>(ctx.args[1]);
		if (target <= 0 || (syscall == kSysTgkill && first <= 0))
		{
			return -kEinval;
		}
		tid = static_cast<uint32_t>(target);
	}
	const bool local = syscall == kSysTkill || first == static_cast<int32_t>(ctx.pid) ||
		(syscall == kSysKill && first == 0);
	if (local)
	{
		if (syscall == kSysKill && first == 0 && signal == threads::kKillSignalNumber)
		{
			ctx.degrade("SIGKILL for process group zero reaches only the current guest process");
		}
		using Syscall = GuestSignalSource::Syscall;
		const auto kind = syscall == kSysKill ? Syscall::Kill :
			(syscall == kSysTkill ? Syscall::Tkill : Syscall::Tgkill);
		const GuestSignalSource source{ kind, ctx.pid, ctx.tid,
			syscall == kSysTkill ? std::nullopt : std::optional{ static_cast<uint32_t>(first) }, tid };
		if (auto result = ctx.threads.raiseSignal(source, static_cast<uint32_t>(signal)))
		{
			return *result;
		}
	}
	// Asynchronous dispatch to unblocked threads is currently limited to child state changes.
	ctx.degrade("general asynchronous or cross-process signals are not delivered");
	return 0;
}

int64_t sysUname(SyscallContext &ctx)
{
	constexpr uint64_t kFieldSize = 65;
	constexpr uint64_t kFieldCount = 6;
	const std::string_view fields[kFieldCount] = {
		ctx.device.sysname,
		ctx.device.nodename,
		ctx.device.kernel_release,
		ctx.device.kernel_version,
		ctx.device.machine,
		"",
	};
	std::array<char, kFieldSize * kFieldCount> buffer{};
	for (uint64_t i = 0; i < kFieldCount; ++i)
	{
		const uint64_t copy = fields[i].size() < kFieldSize - 1 ? fields[i].size() : kFieldSize - 1;
		std::memcpy(buffer.data() + i * kFieldSize, fields[i].data(), copy);
	}
	auto written = ctx.memory.write(GuestVA{ ctx.args[0] }, buffer.data(), buffer.size());
	return written.ok() ? 0 : -kEfault;
}

int64_t sysGetcwd(SyscallContext &ctx)
{
	// The guest working directory is fixed at root. The raw syscall returns
	// the length including NUL. Bionic converts this to the caller's pointer.
	constexpr char root[] = "/";
	if (ctx.args[1] < sizeof(root)) return -kErange;
	return putGuest(ctx, ctx.args[0], root) ? static_cast<int64_t>(sizeof(root)) : -kEfault;
}

} // namespace

// exit/exit_group moved to thread_handlers.cpp: they act on the calling
// RuntimeThread and, for exit_group, on the whole instance.
std::optional<int64_t> handleMiscSyscall(SyscallContext &ctx, uint32_t number)
{
	switch (number)
	{
	case kSysGetpid:
		return sysGetpid(ctx);
	case kSysGettid:
		return sysGettid(ctx);
	case kSysGetppid:
		return sysGetppid(ctx);
	case kSysGetpgid:
		return sysGetpgid(ctx);
	case kSysGetpriority:
	case kSysSetpriority:
		return sysPriority(ctx, number == kSysSetpriority);
	case kSysGetuid:
	case kSysGeteuid:
		return sysGetUid(ctx);
	case kSysGetgid:
	case kSysGetegid:
		return sysGetGid(ctx);
	case kSysSetuid:
	case kSysSetgid:
	{
		// Real, effective and saved IDs share one unprivileged guest profile.
		// Android's ExecuteBinary restores the real IDs before exec.
		const auto id = static_cast<uint32_t>(ctx.args[0]);
		if (id == UINT32_MAX) return -kEinval;
		const auto current = number == kSysSetuid ? ctx.device.uid : ctx.device.gid;
		return id == current ? 0 : -kEperm;
	}
	case kSysPrctl:
		return sysPrctl(ctx);
	case kSysSchedSetaffinity:
		return sysSchedSetaffinity(ctx);
	case kSysSchedGetaffinity:
		return sysSchedGetaffinity(ctx);
	case kSysSchedYield:
		// The guest asked to give up the CPU. The scheduler drops the
		// execution lock after this SVC and lets another runnable thread in;
		// returning 0 without yielding used to make yield loops spin forever.
		ctx.threads.yieldThread(ctx.thread);
		return 0;
	case kSysSigaltstack:
		return sysSigaltstack(ctx);
	case kSysRtSigaction:
		return sysRtSigaction(ctx);
	case kSysRtSigprocmask:
		return sysRtSigprocmask(ctx);
	case kSysRtSigpending:
		return sysRtSigpending(ctx);
	case kSysRtSigtimedwait:
		return sysRtSigtimedwait(ctx);
	case kSysRtSigsuspend:
		return sysRtSigSuspend(ctx);
	case kSysGetrlimit:
		return sysGetrlimit(ctx);
	case kSysSetrlimit:
		if (static_cast<uint32_t>(ctx.args[0]) != kRlimitNice) return std::nullopt;
		return ctx.args[1] == 0 ? -kEfault : niceLimit(ctx, ctx.args[1], 0);
	case kSysPrlimit64:
		return sysPrlimit64(ctx);
	case kSysSetRobustList:
		// Robust futexes need the kernel's per-thread robust list and the
		// exit-time wakeups; a single-CPU runtime accepts the registration but
		// does not maintain it.
		ctx.degrade("robust futex list is not modelled");
		return 0;
	case kSysMembarrier:
		// Guest threads are serialized, so a memory barrier request is already
		// satisfied by the execution lock.
		return 0;
	case kSysGetrandom:
		return sysGetrandom(ctx);
	case kSysClockGettime:
	case kSysClockGetres:
		return sysClockQuery(ctx, number);
	case kSysNanosleep:
		return sysNanosleep(ctx);
	case kSysClockNanosleep:
		return sysClockNanosleep(ctx);
	case kSysKill:
	case kSysTkill:
	case kSysTgkill:
		return sysRaiseSignal(ctx, number);
	case kSysGettimeofday:
		return sysGettimeofday(ctx);
	case kSysUname:
		return sysUname(ctx);
	case kSysGetcwd:
		return sysGetcwd(ctx);
	default:
		return std::nullopt;
	}
}

} // namespace duckemu::runtime::svc
