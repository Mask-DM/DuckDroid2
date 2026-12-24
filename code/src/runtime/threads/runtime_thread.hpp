// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <forward_list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/backend/arm64_call.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/guest_signal_source.hpp"
#include "runtime/observer/diagnostic/diagnostic_event.hpp"
#include "runtime/observer/diagnostic/ring_buffer.hpp"
#include "runtime/observer/semantic/svc_event.hpp"
#include "runtime/threads/signal_state.hpp"

namespace duckemu::runtime
{

class UnicornEngine;

namespace svc
{
class SvcDispatcher;
}

namespace threads
{

class PendingSyscall;
struct DeferredWakeToken;

enum class ThreadState : uint8_t
{
	Created = 0,
	// Main thread between callFunction calls.
	Idle,
	Runnable,
	Executing,
	Blocked,
	Exited,
};

constexpr const char *threadStateName(ThreadState state) noexcept
{
	switch (state)
	{
	case ThreadState::Created:
		return "created";
	case ThreadState::Idle:
		return "idle";
	case ThreadState::Runnable:
		return "runnable";
	case ThreadState::Executing:
		return "executing";
	case ThreadState::Blocked:
		return "blocked";
	case ThreadState::Exited:
		return "exited";
	}
	return "?";
}

struct CallResult
{
	uint64_t return_value = 0;
	std::optional<int32_t> exit_code;
	uint32_t termination_signal = 0;
	std::optional<GuestSignalSource> guest_signal_source;

	// A signal also supplies a shell-style exit code. It does not imply exit_group.
	[[nodiscard]] std::string terminationDescription() const;
};

struct CallRequest
{
	bool requested = false;
	GuestVA entry;
	GuestVA stack_pointer;
	std::shared_ptr<UnicornEngine::SavedContext> resume_context;
	Arm64Call frame;
};

// A signal return belongs to the current thread and its live fault frame.
struct ActiveFaultSignal
{
	uint64_t frame_address = 0;
	ExecutionFault fault;
	std::optional<observer::SvcEvent> returning;
};

struct PendingSignal
{
	uint32_t number = 0;
	int32_t code = 0;
	uint32_t sender_pid = 0;
	uint32_t sender_uid = 0;
	int32_t status = 0;
};

inline constexpr uint32_t kKillSignalNumber = 9;
inline constexpr uint32_t kChildSignalNumber = 17;

constexpr uint64_t signalBit(uint32_t number)
{
	return uint64_t{ 1 } << (number - 1);
}

inline constexpr uint64_t kUnblockableSignals = signalBit(kKillSignalNumber) | signalBit(19); // SIGKILL, SIGSTOP

// A notification can outlive a thread without retaining its engine, memory
// or scheduler. Existing thread synchronization uses this same mutex and CV.
struct ThreadWakeState
{
	std::mutex mutex;
	std::condition_variable cv;
	uint32_t reasons = 0;
	std::weak_ptr<DeferredWakeToken> operation;
	bool alive = true;
};

// One guest thread of an instance: a host thread plus its own engine, TLS
// pointer and pending blocking syscall. The address space and everything else
// process-wide lives in RuntimeInstance.
struct RuntimeThread
{
	RuntimeThread();
	RuntimeThread(const RuntimeThread &) = delete;
	RuntimeThread &operator=(const RuntimeThread &) = delete;
	~RuntimeThread();

	uint32_t tid = 0;
	uint32_t parent_tid = 0;
	int32_t nice_value = 0; // Guest scheduling state under the execution lock.
	// Linux task comm: fifteen bytes followed by NUL, independent of argv.
	std::array<char, 16> comm{};
	void setComm(std::string_view name)
	{
		comm.fill('\0');
		for (size_t i = 0; i + 1 < comm.size() && i < name.size() && name[i] != '\0'; ++i)
		{
			comm[i] = name[i];
		}
	}
	// Only recorded; the guest's libc owns the TLS block (M3 decision: adopt).
	uint64_t tls_tp = 0;
	// Every TPIDR_EL0 value this thread has run with, so that JNI state created
	// under any of them is released when the thread exits.
	std::vector<uint64_t> tls_keys;
	uint64_t clear_child_tid = 0;
	bool is_main = false;
	ThreadState state = ThreadState::Created;
	// Guarded by the scheduler's instance_mutex_. Exited alone does not
	// imply that JNI cleanup and CHILD_CLEARTID have finished.
	bool finalized = false;

	std::shared_ptr<ThreadWakeState> wake_state = std::make_shared<ThreadWakeState>();
	std::thread host;
	std::mutex &mutex = wake_state->mutex;
	std::condition_variable &cv = wake_state->cv;

	std::unique_ptr<UnicornEngine> engine;
	std::unique_ptr<svc::SvcDispatcher> dispatcher;
	GuestVA next_pc;
	ThreadCpuClock cpu_clock;

	// One blocking syscall at a time (decision 02 §3.4). The event travels with
	// the pending op so it is published when the syscall actually completes.
	std::unique_ptr<PendingSyscall> pending;
	std::optional<observer::SvcEvent> pending_event;
	// Accessed under the scheduler execution lock.
	SignalStack signal_stack;
	uint64_t blocked_signals = 0;
	uint64_t waiting_signals = 0;
	std::vector<PendingSignal> pending_signals;
	// A real guest handler to invoke before completing the interrupted call.
	GuestVA pending_signal_handler;
	// The mask before rt_sigsuspend, restored after its interrupted handler.
	uint64_t saved_suspend_mask = 0;
	// Innermost first. Keep only metadata here, not copies of guest CPU
	// frames. Unwinding releases each node even on a long-lived thread.
	std::forward_list<ActiveFaultSignal> fault_signals;
	bool returningFromFaultSignal() const
	{
		return !fault_signals.empty() && fault_signals.front().returning.has_value();
	}
	int64_t pending_result = 0;
	bool pending_completed = false;

	// Timed blocking syscalls (futex with a timeout, poll/epoll waits). The
	// deadline is host steady time; `deadline_expired` is set by the wait loop
	// and consumed once the thread holds the execution lock again, so the
	// completion callback never touches guest memory concurrently.
	bool has_deadline = false;
	bool deadline_expired = false;
	std::chrono::steady_clock::time_point deadline;
	// The relative timeout that armed the deadline. On expiry an injected
	// clock moves forward by exactly this much, so the guest observes the
	// timeout it asked for instead of a frozen clock.
	uint64_t pending_timeout_us = 0;
	// The futex wait queue that owns this thread, including a zero private key.
	std::optional<uint64_t> futex_key;

	// Set by sched_yield(2) or a scheduling quantum; the host loop consumes it
	// after releasing the execution lock.
	bool yield_requested = false;
	// Accessed only by the owning host thread under the execution lock.
	// The block hook stops before the next block once this budget is spent.
	size_t remaining_blocks = 0;
	bool quantum_expired = false;
	// Zero forces a fresh CPU turn, e.g. on signal entry or context restore.
	uint64_t last_cpu_turn = 0;
	// >0 while a host stub runs a nested guest call on this thread. A yield
	// cannot leave the engine there: the nested uc_emu_start is owned by the
	// host stub, not by the scheduler loop.
	int nested_call_depth = 0;
	// SIGCHLD execution still keeps its interrupted context on the host stack.
	// This marker does not disable handler scheduling quanta.
	bool host_signal_continuation = false;

	bool exit_requested = false;
	int32_t exit_code = 0;

	// Main-thread call machinery. The request is posted by callFunction and
	// consumed by the main host thread; call_done guards the reply.
	CallRequest request;
	bool call_active = false;
	bool call_done = false;
	CallResult call_result;
	std::optional<Error> call_error;

	// One SPSC ring per thread: the producer is this thread's memory hooks.
	std::unique_ptr<observer::RingBuffer<observer::DiagnosticEvent> > diagnostics;
};

} // namespace threads
} // namespace duckemu::runtime
