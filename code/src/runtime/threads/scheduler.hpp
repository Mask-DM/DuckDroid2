// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/instance/initialization.hpp"
#include "runtime/backend/unicorn/unicorn_engine.hpp"
#include "runtime/debug/debug_target.hpp"
#include "runtime/observer/semantic/thread_event.hpp"
#include "runtime/device/device_profile.hpp"
#include "runtime/observer/trace/trace_clock.hpp"
#include "runtime/threads/execution_mutex.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/thread_system.hpp"

namespace duckemu::runtime
{

class RandomSource;
class RuntimeMemory;
class UnicornBackend;
class ThunkTable;
class RuntimeClock;

namespace observer
{
class EventBus;
class RunMonitor;
}

namespace debug
{
class DebugServer;
}
namespace process
{
class ProcessManager;
}

namespace vfs
{
class VirtualFileSystem;
struct ProcThreadInfo;
}

namespace threads
{

inline constexpr uint64_t kSignalRestorerOffset = 8;

struct SchedulerConfig
{
	uint32_t pid = 0;
	uint32_t tid = 0;
	uint32_t parent_pid = 0;
	uint32_t process_group_id = 0;
	uint64_t stack_top = 0;
	GuestVA return_trap;
	GuestVA main_tls_tp;
	uint64_t default_timeout_us = 5000000;
	// Shared only while the owning request is preparing this instance.
	std::shared_ptr<Initialization> initialization;
	bool record_memory_access = false;
	size_t diagnostic_capacity = 1u << 14;
	// Process-wide file table; every dispatcher gets the same instance.
	vfs::VirtualFileSystem *vfs = nullptr;
	// Device identity for uname/getuid/prctl and /proc; owned by the facade.
	const device::DeviceProfile *device = nullptr;
	// Instance entropy stream (getrandom and /dev/{u,}random); owned by the
	// facade.
	RandomSource *random = nullptr;
	// Instance-wide wall/monotonic clock (injectable for replays).
	RuntimeClock *clock = nullptr;
	// Called with a guest thread's final TPIDR_EL0 when it exits, so the JNI
	// layer can release the thread's local references and JNIEnv slot.
	std::function<void(uint64_t)> thread_exit;
	// Owned by the runtime config, shared across fork and exec images.
	observer::RunMonitor *monitor = nullptr;
	uint64_t monitor_image = 0;
	// Group result selected, before stop requests reach individual threads.
	std::function<void(int32_t, uint32_t)> group_stop;
};

// Owns the guest threads of one RuntimeInstance. One host thread per guest
// thread; a recursive execution lock plays the role of "the single CPU" (M3
// design §3, modelled on the kernel's mmap_lock vs. CPU ownership split).
class ThreadScheduler final : public ThreadSystem
{
    public:
	ThreadScheduler(RuntimeMemory &memory,
		UnicornBackend &backend,
		ThunkTable &thunks,
		observer::EventBus &events,
		const SchedulerConfig &config);
	~ThreadScheduler() override;

	ThreadScheduler(const ThreadScheduler &) = delete;
	ThreadScheduler &operator=(const ThreadScheduler &) = delete;
	ThreadScheduler(ThreadScheduler &&) = delete;
	ThreadScheduler &operator=(ThreadScheduler &&) = delete;

	// Starts the dedicated host thread that owns the main guest engine.
	Result<void> start();
	void setInitialStackTop(GuestVA stack_pointer)
	{
		config_.stack_top = stack_pointer.value();
	}
	// SETTID is best-effort once the task has been created.
	void storeTid(GuestVA address, uint32_t tid);
	void setMainClearChildTid(GuestVA address)
	{
		if (main_ != nullptr)
		{
			main_->clear_child_tid = address.value();
		}
	}
	// A fresh exec image has no alternate stack or active handler.
	void inheritExecState(const RuntimeThread &caller)
	{
		auto execution = lockExecution();
		main_->nice_value = caller.nice_value;
		main_->blocked_signals = caller.blocked_signals;
		main_->cpu_clock.inheritOnExec(caller.cpu_clock, process_cpu_ns_);
	}
	// A process clone resumes on the copied user stack. If the caller
	// was in a synchronous handler each live return frame belongs to both.
	void inheritMainSignals(const RuntimeThread &caller)
	{
		if (main_ != nullptr)
		{
			main_->blocked_signals = caller.blocked_signals;
			main_->signal_stack = caller.signal_stack;
			main_->fault_signals = caller.fault_signals;
		}
	}
	// Stops every engine, wakes every waiter and joins every host thread.
	void stop();
	void requestStop();
	// The first unhandled execution error is terminal, including when no host
	// call is active. Inspection does not consume it or change normal exit state.
	[[nodiscard]] bool hasExecutionError() const;
	[[nodiscard]] std::optional<Error> executionError() const;
	[[nodiscard]] std::optional<ExecutionFault> executionFault() const;

	// Posts (entry, args) to the main guest thread and waits for the call to
	// return, exit or fault. Refused while another call is active. A
	// non-zero default_timeout_us bounds the wait: on expiry every engine is
	// stopped and the instance is left stopping (a timed-out call cannot be
	// resumed safely).
	Result<CallResult> callFunction(GuestVA entry, const std::array<uint64_t, 8> &args,
		GuestVA stack_pointer = {}, std::shared_ptr<UnicornEngine::SavedContext> resume_context = nullptr);
	// On a normal return, commit under the guest CPU lock. A next entry
	// reuses the same argument frame and the remaining block budget.
	using Continuation = std::function<Result<std::optional<GuestVA>>(uint64_t)>;
	Result<CallResult> callFrame(GuestVA entry, const Arm64Call &frame,
		GuestVA stack_pointer = {}, std::shared_ptr<UnicornEngine::SavedContext> resume_context = nullptr,
		Continuation continuation = {});
	// The caller holds the instance execution lock; only an owned engine is saved.
	Result<std::unique_ptr<UnicornEngine::SavedContext> > saveThreadContext(RuntimeThread &thread);

	// Serializes a host API call with guest execution: while a guest thread is
	// running, the caller waits until its turn ends, it blocks or returns. Recursive, so an
	// SVC handler on the running thread may call back into the runtime.
	[[nodiscard]] std::unique_lock<ExecutionMutex> lockExecution();
	// The parent holds the execution lock. The new image has not run yet.
	void inheritExecution(ThreadScheduler &parent);

	size_t drainDiagnostics(std::vector<observer::DiagnosticEvent> &out);
	[[nodiscard]] uint64_t droppedDiagnostics() const;
	[[nodiscard]] size_t liveThreadCount(const RuntimeThread *exclude = nullptr) const;
	[[nodiscard]] vfs::ProcThreadInfo procThreadInfo();
	void setMainComm(std::string_view name);
	void inheritMainPriority(const RuntimeThread &caller);

	// TPIDR_EL0 of the guest main thread. Host-initiated native calls run on
	// that thread, so their JNI handles belong to this key.
	[[nodiscard]] uint64_t mainThreadPointer() const;

	// Debug face (M9). Null unless RuntimeInstance::startDebugServer ran.
	void setDebugServer(debug::DebugServer *server);
	[[nodiscard]] std::vector<debug::ThreadInfo> snapshotThreads() const;

	// ThreadSystem
	int64_t cloneThread(RuntimeThread &parent, const CloneRequest &request) override;
	int64_t cloneProcess(RuntimeThread &parent, const CloneRequest &request) override;
	int64_t execProcess(RuntimeThread &thread, const ExecRequest &request, vfs::VirtualFileSystem &files) override;
	int64_t waitProcess(RuntimeThread &thread, const WaitRequest &request) override;
	int64_t suspendProcess(RuntimeThread &thread, uint64_t signal_mask) override;
	int64_t signalAction(uint32_t signal, const SignalAction *action, SignalAction &previous) override;
	void setSignalMask(RuntimeThread &thread, uint64_t mask) override;
	[[nodiscard]] uint64_t pendingSignalMask(const RuntimeThread &thread) const override;
	int64_t waitSignal(RuntimeThread &thread, uint64_t signal_mask, GuestVA info,
		std::optional<uint64_t> timeout_us) override;
	std::optional<int64_t> raiseSignal(const GuestSignalSource &source, uint32_t signal) override;
	bool queueChildSignal(const PendingSignal &signal);
	bool takePendingChildSignal();
	void discardPendingSignal(uint32_t signal);
	int64_t ptraceProcess(RuntimeThread &thread, const PtraceRequest &request) override;
	int64_t threadPriority(uint32_t tid, std::optional<int32_t> requested) override;
	[[nodiscard]] uint32_t parentProcessId() const override
	{
		return config_.parent_pid;
	}
	[[nodiscard]] uint32_t processGroupId() const override
	{
		return config_.process_group_id == 0 ? config_.pid : config_.process_group_id;
	}
	// A process worker publishes its own handle as its final action while
	// holding the execution lock. A later owner can then join it safely.
	void retireProcessWorker(std::thread worker)
	{
		completed_process_workers_.push_back(std::move(worker));
	}
	void setProcessManager(process::ProcessManager *manager)
	{
		process_manager_ = manager;
	}
	int64_t sleepThread(RuntimeThread &thread, uint64_t duration_ns) override;
	int64_t futexWait(RuntimeThread &thread, GuestVA uaddr, uint32_t expected, uint64_t timeout_us) override;
	int64_t futexWake(GuestVA uaddr, int32_t count) override;
	int64_t futexRequeue(GuestVA source, GuestVA destination,
		int32_t wake_count, int32_t move_count) override;
	int64_t parkThread(RuntimeThread &thread,
		std::unique_ptr<PendingSyscall> pending,
		uint64_t timeout_us) override;
	bool wakeThread(RuntimeThread &thread, WakeReason reason) override;
	std::shared_ptr<DeferredWakeRegistration> makeWakeCallback(RuntimeThread &thread, WakeReason reason) override;
	void exitThread(RuntimeThread &thread, int32_t code) override;
	void exitGroup(RuntimeThread &thread, int32_t code) override;
	void terminateBySignal(uint32_t signal, const std::optional<GuestSignalSource> &source);
	// Transfer queues only when exec commits, without holding both execution locks.
	struct ExecSignals
	{
		std::vector<PendingSignal> caller;
		std::vector<PendingSignal> shared;
	};
	[[nodiscard]] ExecSignals completeExec(RuntimeThread &thread);
	void inheritExecSignals(ExecSignals signals);
	void setClearChildTid(RuntimeThread &thread, GuestVA address) override;
	void yieldThread(RuntimeThread &thread) override;
	[[nodiscard]] bool stopping() const override
	{
		return stopping_.load(std::memory_order_acquire);
	}
	[[nodiscard]] GuestVA returnTrap() const override
	{
		return config_.return_trap;
	}

    private:
	std::unique_lock<ExecutionMutex> acquireExecution(const RuntimeThread *turn, bool first);
	void hostThreadLoop(RuntimeThread &thread);
	Result<RunOutcome> runSlice(RuntimeThread &thread, GuestVA until, size_t count);
	void initializeMainCall(RuntimeThread &thread);
	Result<void> runPendingSignal(RuntimeThread &thread);
	bool deliverFaultSignal(RuntimeThread &thread, const ExecutionFault &fault);
	Result<void> returnFromFaultSignal(RuntimeThread &thread);
	bool applyPendingCompletion(RuntimeThread &thread, bool resume_guest = true);
	Initialization::Time callDeadline(Initialization::Time now) const;
	// True only for a continuation of this same host request.
	bool handleRunOutcome(RuntimeThread &thread, const Result<RunOutcome> &outcome);
	// Called under the execution lock, without a thread or metadata lock held.
	void failExecution(RuntimeThread &thread, Error error, const RunOutcome *outcome = nullptr);
	void finalizeThread(RuntimeThread &thread);
	// Runs a timed-out blocking syscall's completion under the execution lock.
	void expireDeadline(RuntimeThread &thread);
	void consumeDeferredWakes(RuntimeThread &thread);
	void reapExited();
	void stopGroup(int32_t code, uint32_t signal, const std::optional<GuestSignalSource> &source);
	void retainDiagnostics(RuntimeThread &thread);
	void removeFromWaitQueue(RuntimeThread &thread);
	int64_t parkWithTimeout(RuntimeThread &thread, std::unique_ptr<PendingSyscall> pending,
		uint64_t timeout_us, bool advance_injected_clock);
	std::optional<int64_t> queueSignal(std::optional<uint32_t> target_tid, const PendingSignal &signal);

	Result<std::unique_ptr<RuntimeThread> > createThreadObject(uint32_t tid, uint32_t parent_tid, bool is_main);
	Result<std::unique_ptr<UnicornEngine> > createEngineFor(RuntimeThread &thread);
	void publishThreadEvent(observer::ThreadEventKind kind, const RuntimeThread &thread);

	RuntimeMemory &memory_;
	UnicornBackend &backend_;
	ThunkTable &thunks_;
	observer::EventBus &events_;
	SchedulerConfig config_;

	// "The single CPU". Held across uc_emu_start by the thread that is running
	// guest code; released when that thread blocks or exits. Recursive because
	// an SVC handler may call back into the runtime (mmap) on the same thread.
	// One guest CPU per process family. Blocking waits release the same
	// ticket lock that protects each member's VMAs and backend engines.
	std::shared_ptr<ExecutionMutex> execution_mutex_ = std::make_shared<ExecutionMutex>();
	// Only accessed under execution_mutex_. The thread table retains
	// ownership until a different host thread takes the next turn.
	bool exec_replaced_ = false;
	std::vector<uint32_t> completed_children_;
	std::vector<std::thread> completed_process_workers_;
	// Address-space and thread-table metadata (the mmap_lock analogue).
	mutable std::mutex instance_mutex_;
	std::map<uint32_t, std::unique_ptr<RuntimeThread> > threads_;
	// Unread child events share at most one diagnostic ring's capacity.
	std::vector<observer::DiagnosticEvent> retired_diagnostics_;
	uint64_t retired_dropped_ = 0;
	std::unordered_map<uint64_t, std::vector<RuntimeThread *> > wait_queue_;
	std::vector<PendingSignal> pending_signals_;
	RuntimeThread *main_ = nullptr;
	observer::TraceClock clock_;
	ThreadCpuClock::Counter process_cpu_ns_{0};
	std::atomic<bool> stopping_{ false };
	// Never held across requestStop(), a thread lock, or a host-thread join.
	mutable std::mutex execution_error_mutex_;
	std::optional<Error> execution_error_;
	std::optional<ExecutionFault> execution_fault_;
	// Protected by main_->mutex. The caller waits through completion of
	// the last callback, including when the watchdog stops the instance.
	Continuation continuation_;
	Initialization::Time call_deadline_{};
	CallResult group_result_;
	debug::DebugServer *debug_ = nullptr;
	process::ProcessManager *process_manager_ = nullptr;
	// Unregister before destroying any state used by requestStop().
	std::stop_source descendants_;
	std::optional<std::stop_callback<std::function<void()>>> parent_stop_;
};

} // namespace threads
} // namespace duckemu::runtime
