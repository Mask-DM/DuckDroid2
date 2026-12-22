// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "common/id/ids.hpp"
#include "runtime/guest_signal_source.hpp"

namespace duckemu::runtime::vfs
{
class VirtualFileSystem;
}

namespace duckemu::runtime::threads
{

class RuntimeThread;
struct SignalAction;
class PendingSyscall;
class DeferredWakeRegistration;
enum class WakeReason : uint8_t;

// clone(2) arguments after the dispatcher has read x0..x4. arm64 selects
// CONFIG_CLONE_BACKWARDS, so the kernel order is
// (flags, stack, parent_tid, tls, child_tid) -- tls is x3, child_tid is x4.
// bionic's __bionic_clone.S issues the syscall with exactly this order.
struct CloneRequest
{
	uint64_t flags = 0;
	GuestVA stack_top;
	GuestVA parent_tid;
	GuestVA child_tid;
	GuestVA tls;
};

struct ExecRequest
{
	std::string path;
	std::vector<std::string> arguments;
	std::vector<std::string> environment;
};

struct PtraceRequest
{
	uint64_t request = 0;
	uint32_t pid = 0;
	uint64_t address = 0;
	uint64_t data = 0;
};

// No guest capability grants a priority boost. Both RLIMIT_NICE values
// are fixed at zero, including for a process with a different numeric uid.
inline constexpr int32_t kNiceLimit = 0;

struct WaitRequest
{
	int64_t pid = -1;
	GuestVA status_address;
	uint64_t options = 0;
	GuestVA rusage_address;
};

// The part of the scheduler the SVC handlers are allowed to see. Handlers run
// inside the dispatcher, under the instance execution lock.
class ThreadSystem
{
    public:
	virtual ~ThreadSystem() = default;

	// Returns the new tid in the parent, or a negative errno.
	virtual int64_t cloneThread(RuntimeThread &parent, const CloneRequest &request) = 0;
	virtual int64_t cloneProcess(RuntimeThread &parent, const CloneRequest &request) = 0;
	virtual int64_t execProcess(RuntimeThread &thread, const ExecRequest &request, vfs::VirtualFileSystem &files) = 0;
	virtual int64_t waitProcess(RuntimeThread &thread, const WaitRequest &request) = 0;
	// Only SIGCHLD interrupts this wait. Its one-argument handler must return
	// without blocking. The temporary and action masks apply during delivery,
	// with SIGCHLD added unless SA_NODEFER is set. Restore the original mask
	// before returning EINTR.
	virtual int64_t suspendProcess(RuntimeThread &thread, uint64_t signal_mask) = 0;
	// The ARM64 kernel sigaction ABI: handler, flags, restorer, mask at 0, 8, 16, 24.
	virtual int64_t signalAction(uint32_t signal, const SignalAction *action, SignalAction &previous) = 0;
	// Install the mask and discard newly unblocked ignored signals.
	virtual void setSignalMask(RuntimeThread &thread, uint64_t mask) = 0;
	// Snapshot of the caller's blocked pending signals, without consuming either queue.
	[[nodiscard]] virtual uint64_t pendingSignalMask(const RuntimeThread &thread) const = 0;
	virtual int64_t waitSignal(RuntimeThread &thread, uint64_t signal_mask, GuestVA info,
		std::optional<uint64_t> timeout_us) = 0;
	// An empty result means the requested asynchronous delivery is not modelled.
	virtual std::optional<int64_t> raiseSignal(const GuestSignalSource &source, uint32_t signal) = 0;
	virtual int64_t ptraceProcess(RuntimeThread &thread, const PtraceRequest &request) = 0;
	// PRIO_PROCESS. A query returns the Linux syscall encoding (20 - nice).
	virtual int64_t threadPriority(uint32_t tid, std::optional<int32_t> requested) = 0;
	virtual uint32_t parentProcessId() const = 0;
	virtual uint32_t processGroupId() const = 0;

	// Suspends this guest thread until a relative monotonic duration has elapsed.
	virtual int64_t sleepThread(RuntimeThread &thread, uint64_t duration_ns) = 0;

	// Parks the thread on the futex word until woken or, when timeout_us is
	// non-zero, until the relative deadline. The syscall layer owns the
	// timespec semantics: FUTEX_WAIT carries a relative one, FUTEX_WAIT_BITSET
	// an absolute one on the instance clock.
	// Returns -EDEADLK if a nested frame would block. On success, parks by
	// setting its state and letting the dispatcher stop the engine.
	virtual int64_t futexWait(RuntimeThread &thread, GuestVA uaddr, uint32_t expected, uint64_t timeout_us) = 0;
	virtual int64_t futexWake(GuestVA uaddr, int32_t count) = 0;
	// Wake from source, then move pending waiters to destination with their
	// original deadlines. Returns the number of woken and moved waiters.
	virtual int64_t futexRequeue(GuestVA source, GuestVA destination,
		int32_t wake_count, int32_t move_count) = 0;

	// Parks `thread` on `pending` (state Blocked) until wakeThread() or, when
	// `timeout_us` is non-zero, the deadline. Returns 0 when parked, or a
	// negative errno. A pending operation or nested frame gives -EDEADLK.
	virtual int64_t parkThread(RuntimeThread &thread,
		std::unique_ptr<PendingSyscall> pending,
		uint64_t timeout_us) = 0;

	// Tries to complete the thread's pending syscall with `reason`. Returns
	// true when the thread actually woke; false for a spurious wake that left
	// it blocked, or when there is nothing pending.
	virtual bool wakeThread(RuntimeThread &thread, WakeReason reason) = 0;

	// Safe from another instance or a host producer. The callback only queues
	// a wake; the owning execution loop evaluates PendingSyscall::complete.
	virtual std::shared_ptr<DeferredWakeRegistration> makeWakeCallback(RuntimeThread &thread, WakeReason reason) = 0;

	virtual void exitThread(RuntimeThread &thread, int32_t code) = 0;
	virtual void exitGroup(RuntimeThread &thread, int32_t code) = 0;
	virtual void setClearChildTid(RuntimeThread &thread, GuestVA address) = 0;

	// sched_yield(2). Called inside the SVC hook on the executing thread:
	// marks it Runnable so the dispatcher stops the engine and the owning host
	// loop releases the execution lock. Returns immediately; the syscall still
	// reports 0 to the guest.
	virtual void yieldThread(RuntimeThread &thread) = 0;

	[[nodiscard]] virtual bool stopping() const = 0;

	// Guest address that ends a host-initiated guest call (callFunction and the
	// nested calls a host stub makes, e.g. pthread_once).
	[[nodiscard]] virtual GuestVA returnTrap() const = 0;
};

} // namespace duckemu::runtime::threads
