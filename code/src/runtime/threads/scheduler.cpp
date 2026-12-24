// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/threads/scheduler.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <functional>
#include <new>
#include <thread>
#include <utility>

#include "common/arm64_store.hpp"
#include "common/log/logger.hpp"
#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/debug/debug_server.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/process/process_manager.hpp"
#include "runtime/svc/dispatcher.hpp"
#include "runtime/svc/syscall_decode.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/clone/clone_flags.hpp"
#include "runtime/threads/pending_syscall.hpp"
#include "runtime/vfs/proc_fs.hpp"

namespace duckemu::runtime::threads
{

RuntimeThread::RuntimeThread() = default;

RuntimeThread::~RuntimeThread()
{
	std::lock_guard<std::mutex> lock(wake_state->mutex);
	wake_state->alive = false;
	wake_state->reasons = 0;
}

namespace
{

struct CurrentGuestThread
{
	ThreadScheduler *owner = nullptr;
	RuntimeThread *thread = nullptr;
};
thread_local CurrentGuestThread current_guest_thread;

// A block hook bounds a CPU-only turn without adding a callback to every
// guest instruction. Stopping before a block preserves its entry PC.
// Approximate the relative weights of normal guest threads with block
// budgets. One nice step reduces the next turn by a factor of about 1.25.
constexpr size_t blocksPerTurn(int32_t nice_value)
{
	size_t blocks = 4096;
	for (int32_t step = 0; step < nice_value; ++step) blocks = (blocks * 4 + 2) / 5;
	return blocks;
}
static_assert(blocksPerTurn(0) == 4096 && blocksPerTurn(1) < blocksPerTurn(0) &&
	blocksPerTurn(19) > 0 && blocksPerTurn(19) < blocksPerTurn(18));

void onSchedulingBlock(uc_engine *uc, uint64_t, uint32_t, void *user_data)
{
	auto &thread = *static_cast<RuntimeThread *>(user_data);
	// A host stub owns nested runs and must finish its save/run/restore frame.
	if (thread.nested_call_depth != 0)
	{
		// A nested uc_emu_start can reset an earlier stop request.
		if (current_guest_thread.owner && current_guest_thread.owner->stopping()) (void)uc_emu_stop(uc);
		return;
	}
	if (thread.remaining_blocks != 0)
	{
		--thread.remaining_blocks;
		return;
	}
	thread.quantum_expired = true;
	(void)uc_emu_stop(uc);
}

// Called under the main thread mutex. A parent stop can reach a replacement
// image before its next request runs. Only stopGroup supplies an exit status.
void completeStoppedCall(RuntimeThread &thread, const CallResult &group)
{
	if (thread.call_done) return;
	if (group.exit_code.has_value())
		thread.call_result = group;
	else
		thread.call_error = Error{ ErrorCode::InvalidArgument, "the instance is stopping" };
	thread.call_done = true;
}

// A commit runs on the guest's host thread, so an exception must be
// reported to the waiting caller instead of escaping the thread entry.
Result<std::optional<GuestVA>> invokeContinuation(const ThreadScheduler::Continuation &commit, uint64_t value)
{
	try
	{
		return commit(value);
	}
	catch (const std::bad_alloc &)
	{
		return Error{ ErrorCode::OutOfMemory, "out of memory" };
	}
	catch (...)
	{
		return Error{ ErrorCode::Internal, "call continuation threw an exception" };
	}
}

void beginQuantum(RuntimeThread &thread)
{
	thread.remaining_blocks = blocksPerTurn(thread.nice_value);
	thread.quantum_expired = false;
}

// Remembers a TPIDR_EL0 value the thread has run with. The guest's libc can
// rewrite it, and JNI state is keyed by it.
void noteTlsKey(RuntimeThread &thread, uint64_t key)
{
	if (key == 0)
	{
		return;
	}
	if (std::find(thread.tls_keys.begin(), thread.tls_keys.end(), key) == thread.tls_keys.end())
	{
		thread.tls_keys.push_back(key);
	}
}

// M3's only blocking syscall. FUTEX_WAIT has already checked *uaddr == val
// before this object exists, so a wake completes with 0 (the kernel does not
// re-check after a wake either).
class FutexWaitOp final : public PendingSyscall
{
    public:
	std::optional<int64_t> complete(WakeReason reason) override
	{
		switch (reason)
		{
		case WakeReason::FutexWoke:
			return 0;
		case WakeReason::TimerExpired:
			return svc::kError(svc::kEtimedout);
		case WakeReason::Signal:
			return svc::kError(svc::kEintr);
		case WakeReason::ThreadExited:
		case WakeReason::PollWoke: // futex waiters are not registered as such
		case WakeReason::ProcessStateChanged:
		case WakeReason::PipeReadable:
		case WakeReason::FileLockChanged:
			return std::nullopt;
		}
		return std::nullopt;
	}
};

class SleepWaitOp final : public PendingSyscall
{
    public:
	SleepWaitOp(RuntimeClock *clock, uint64_t duration_ns)
		: clock_(clock), duration_ns_(duration_ns)
		, wall_start_(clock ? clock->wallTimeNs() : 0)
		, monotonic_start_(clock ? clock->monotonicTimeNs() : 0)
	{
	}

	std::optional<int64_t> complete(WakeReason reason) override
	{
		if (reason != WakeReason::TimerExpired)
		{
			return std::nullopt;
		}
		if (clock_)
		{
			clock_->advanceInjectedForSleep(wall_start_, monotonic_start_, duration_ns_);
		}
		return 0;
	}

    private:
	RuntimeClock *clock_;
	uint64_t duration_ns_;
	uint64_t wall_start_;
	uint64_t monotonic_start_;
};

// Standard signals coalesce within a single queue. Real-time signals keep FIFO order.
bool needsSignalEntry(const std::vector<PendingSignal> &queue, uint32_t number)
{
	return number >= 32 || std::none_of(queue.begin(), queue.end(),
		[number](const PendingSignal &pending) { return pending.number == number; });
}

class SignalWaitOp final : public PendingSyscall
{
    public:
	SignalWaitOp(RuntimeMemory &memory, RuntimeThread &thread, std::vector<PendingSignal> &process_signals,
		uint64_t mask, GuestVA info)
		: memory_(memory), thread_(thread), process_signals_(process_signals), mask_(mask), info_(info)
	{
	}

	std::optional<int64_t> complete(WakeReason reason) override
	{
		if (reason == WakeReason::TimerExpired)
		{
			thread_.waiting_signals = 0;
			return svc::kError(svc::kEagain);
		}
		if (reason != WakeReason::Signal)
		{
			return std::nullopt;
		}
		auto signal = take(thread_.pending_signals);
		if (!signal)
		{
			signal = take(process_signals_);
		}
		if (!signal)
		{
			return std::nullopt;
		}
		thread_.waiting_signals = 0;
		if (!info_.is_null())
		{
			// LP64 Linux siginfo_t has a four-byte pad before its union.
			struct
			{
				int32_t signum;
				int32_t error;
				int32_t code;
				uint32_t pad;
				uint32_t sender_pid;
				uint32_t sender_uid;
				int32_t status;
				std::array<uint8_t, 100> rest;
			} info{ static_cast<int32_t>(signal->number), 0, signal->code, 0, signal->sender_pid,
				signal->sender_uid, signal->status, {} };
			static_assert(sizeof(info) == 128);
			// do_sigtimedwait has already consumed the signal before copyout.
			if (!signalMemoryAccessible(memory_, info_, sizeof(info), PermWrite) ||
				!memory_.write(info_, &info, sizeof(info)).ok())
			{
				return svc::kError(svc::kEfault);
			}
		}
		return signal->number;
	}

    private:
	std::optional<PendingSignal> take(std::vector<PendingSignal> &queue) const
	{
		// Linux next_signal prioritizes SYNCHRONOUS_MASK within each queue.
		// Equal numbers retain the oldest entry, including real-time signals.
		const auto priority = [](uint32_t number) {
			constexpr uint64_t synchronous = signalBit(4) | signalBit(5) | signalBit(kBusSignalNumber) |
				signalBit(8) | signalBit(kSegvSignalNumber) | signalBit(31);
			return std::pair{ (synchronous & signalBit(number)) == 0, number };
		};
		auto chosen = queue.end();
		for (auto it = queue.begin(); it != queue.end(); ++it)
		{
			if (!(mask_ & signalBit(it->number))) continue;
			if (chosen == queue.end() || priority(it->number) < priority(chosen->number))
			{
				chosen = it;
			}
		}
		if (chosen == queue.end())
		{
			return std::nullopt;
		}
		const PendingSignal signal = *chosen;
		queue.erase(chosen);
		return signal;
	}

	RuntimeMemory &memory_;
	RuntimeThread &thread_;
	std::vector<PendingSignal> &process_signals_;
	uint64_t mask_;
	GuestVA info_;
};

} // namespace

ThreadScheduler::ThreadScheduler(RuntimeMemory &memory,
	UnicornBackend &backend,
	ThunkTable &thunks,
	observer::EventBus &events,
	const SchedulerConfig &config)
	: memory_(memory)
	, backend_(backend)
	, thunks_(thunks)
	, events_(events)
	, config_(config)
{
}

ThreadScheduler::~ThreadScheduler()
{
	stop();
}

Result<void> ThreadScheduler::start()
{
	if (config_.vfs == nullptr)
	{
		return Error{ ErrorCode::Internal, "the scheduler requires a file system" };
	}
	if (config_.clock == nullptr)
	{
		return Error{ ErrorCode::Internal, "the scheduler requires a clock" };
	}
	if (config_.random == nullptr)
	{
		return Error{ ErrorCode::Internal, "the scheduler requires an entropy source" };
	}

	auto created = createThreadObject(config_.tid, 0, true);
	if (!created.ok())
	{
		return created.error();
	}
	std::unique_ptr<RuntimeThread> thread = std::move(created).value();
	thread->setComm(config_.device != nullptr ? config_.device->process_name : "duckemu");
	thread->tls_tp = config_.main_tls_tp.value();
	noteTlsKey(*thread, thread->tls_tp);
	thread->state = ThreadState::Idle;
	main_ = thread.get();
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		threads_[config_.tid] = std::move(thread);
	}
	main_->host = std::thread(&ThreadScheduler::hostThreadLoop, this, std::ref(*main_));
	publishThreadEvent(observer::ThreadEventKind::Created, *main_);
	return {};
}

void ThreadScheduler::stop()
{
	requestStop();
	std::vector<RuntimeThread *> all;
	{
		auto execution = lockExecution();
		std::lock_guard<std::mutex> lock(instance_mutex_);
		for (auto &entry : threads_)
		{
			all.push_back(entry.second.get());
		}
	}

	// Join outside the instance lock: an exiting host thread finalizes itself
	// and takes instance_mutex_ (wait-queue cleanup), so joining under the lock
	// would deadlock.
	for (RuntimeThread *thread : all)
	{
		if (thread->host.joinable())
		{
			thread->host.join();
		}
	}
	auto execution = lockExecution();
	memory_.leaveFileMappings();
	decltype(threads_) remaining;
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		remaining.swap(threads_);
		wait_queue_.clear();
		main_ = nullptr;
	}
	completed_children_.clear();
	for (auto &entry : remaining)
	{
		backend_.destroyEngine(entry.second->engine.get());
	}
}

Result<std::unique_ptr<RuntimeThread> > ThreadScheduler::createThreadObject(
	uint32_t tid, uint32_t parent_tid, bool is_main)
{
	auto thread = std::make_unique<RuntimeThread>();
	thread->tid = tid;
	thread->parent_tid = parent_tid;
	thread->is_main = is_main;
	if (config_.record_memory_access)
	{
		thread->diagnostics = std::make_unique<observer::RingBuffer<observer::DiagnosticEvent> >(
			config_.diagnostic_capacity);
	}
	thread->dispatcher = std::make_unique<svc::SvcDispatcher>(memory_,
		thunks_,
		events_,
		clock_,
		config_.pid,
		*thread,
		*this,
		*config_.vfs,
		*config_.clock,
		config_.device,
		*config_.random, config_.monitor);

	auto engine = createEngineFor(*thread);
	if (!engine.ok())
	{
		return engine.error();
	}
	thread->engine = std::move(engine).value();
	return thread;
}

Result<std::unique_ptr<UnicornEngine> > ThreadScheduler::createEngineFor(RuntimeThread &thread)
{
	UnicornEngine::DiagnosticSink sink;
	if (thread.diagnostics)
	{
		sink = [&thread](const observer::DiagnosticEvent &source) {
			observer::DiagnosticEvent event = source;
			event.tid = thread.tid;
			(void)thread.diagnostics->tryPush(event);
		};
	}
	auto created = backend_.createEngine(
		[&thread](uc_engine *uc, uint32_t intno) {
			thread.dispatcher->onTrap(uc, intno);
		},
		std::move(sink),
		thread.tid,
		config_.device ? config_.device->store_commit_block_bytes : kDefaultStoreCommitBlockBytes,
		config_.device ? config_.device->exclusive_monitor : kDefaultExclusiveMonitor);
	if (!created.ok())
	{
		return created.error();
	}
	auto engine = std::move(created).value();
	auto hook = engine->addBlockHook(&onSchedulingBlock, &thread);
	if (!hook.ok())
	{
		backend_.destroyEngine(engine.get());
		return hook.error();
	}
	return engine;
}

void ThreadScheduler::publishThreadEvent(observer::ThreadEventKind kind, const RuntimeThread &thread)
{
	observer::ThreadEvent event;
	event.kind = kind;
	event.tid = thread.tid;
	event.parent_tid = thread.parent_tid;
	events_.publishThread(event);
}

void ThreadScheduler::inheritExecution(ThreadScheduler &parent)
{
	memory_.joinFileMappings(parent.memory_);
	execution_mutex_ = parent.execution_mutex_;
	parent_stop_.emplace(parent.descendants_.get_token(), [this] { requestStop(); });
}

std::unique_lock<ExecutionMutex> ThreadScheduler::lockExecution()
{
	return acquireExecution(nullptr, false);
}

std::unique_lock<ExecutionMutex> ThreadScheduler::acquireExecution(const RuntimeThread *turn, bool first)
{
	// Measure host contention only. Do not include a guest sleep, child cleanup
	// or execution of the turn, and do not advance the guest clock.
	using Clock = std::chrono::steady_clock;
	const bool observe = turn && config_.monitor;
	const auto start = observe ? Clock::now() : Clock::time_point{};
	std::unique_lock<ExecutionMutex> execution(*execution_mutex_);
	if (observe)
	{
		const auto waited = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start);
		if (first || waited >= std::chrono::milliseconds(100))
		{
			config_.monitor->record(config_.monitor_image, config_.pid, turn->tid, "scheduler",
				"execution_wait_us", first ? "first" : "slow", waited.count());
		}
	}
	// These workers no longer use the scheduler once they release the lock.
	// Also drain on stop(), which may be the instance's last acquisition.
	for (auto &worker : completed_process_workers_) worker.join();
	completed_process_workers_.clear();
	// stop() takes its join snapshot under this lock after setting stopping_.
	// Once that happens it owns all remaining children, including late exits.
	if (!completed_children_.empty() && !stopping_.load(std::memory_order_acquire))
	{
		reapExited();
	}
	return execution;
}

Result<std::unique_ptr<UnicornEngine::SavedContext> > ThreadScheduler::saveThreadContext(RuntimeThread &thread)
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	const auto found = threads_.find(thread.tid);
	if (found == threads_.end() || found->second.get() != &thread || thread.engine == nullptr)
	{
		return Error{ ErrorCode::InvalidArgument, "fork caller is not owned by this scheduler" };
	}
	return thread.engine->saveContext();
}

std::string CallResult::terminationDescription() const
{
	if (!termination_signal)
		return exit_code ? "guest exited with status " + std::to_string(*exit_code) : "guest returned";
	std::string reason = "guest terminated by signal " + std::to_string(termination_signal);
	if (guest_signal_source)
	{
		const auto &source = *guest_signal_source;
		reason += " via " + std::string(source.syscallName()) + " from pid=" +
			std::to_string(source.sender_pid) + " tid=" + std::to_string(source.sender_tid);
	}
	return reason;
}

Result<CallResult> ThreadScheduler::callFunction(GuestVA entry, const std::array<uint64_t, 8> &args,
	GuestVA stack_pointer, std::shared_ptr<UnicornEngine::SavedContext> resume_context)
{
	Arm64Call frame;
	frame.x = args;
	return callFrame(entry, frame, stack_pointer, std::move(resume_context));
}

Initialization::Time ThreadScheduler::callDeadline(Initialization::Time now) const
{
	const auto limit = config_.default_timeout_us == 0 ? Initialization::Time::max() :
		Initialization::after(now, config_.default_timeout_us);
	return config_.initialization ? std::min(limit, config_.initialization->deadline()) : limit;
}

Result<CallResult> ThreadScheduler::callFrame(GuestVA entry, const Arm64Call &frame,
	GuestVA stack_pointer, std::shared_ptr<UnicornEngine::SavedContext> resume_context,
	Continuation continuation)
{
	if (continuation && resume_context)
		return Error{ ErrorCode::InvalidArgument, "cannot chain a resumed context" };
	// Listeners run inside the Unicorn hook of whichever guest thread is
	// executing. Starting a guest call from one would corrupt that engine's
	// state (M0 probe 6). delivering() is thread-local, so a listener on the
	// main thread is refused here just like in M2.
	if (events_.delivering())
	{
		return Error{ ErrorCode::InvalidArgument,
			"callFunction from an event listener would re-enter the emulator" };
	}
	if (backend_.inHookCallback())
	{
		return Error{ ErrorCode::InvalidArgument,
			"callFunction from an address hook would re-enter the emulator" };
	}
	if (main_ == nullptr)
	{
		return Error{ ErrorCode::Internal, "scheduler is not started" };
	}

	std::unique_lock<std::mutex> lock(main_->mutex);
	if (main_->call_active)
	{
		return Error{ ErrorCode::InvalidArgument, "a call is already in progress" };
	}
	if (auto error = executionError())
	{
		return *error;
	}
	if (stopping_.load(std::memory_order_acquire))
	{
		// The parent can signal a fork child before its first guest turn.
		if (resume_context && group_result_.termination_signal) return group_result_;
		return Error{ ErrorCode::InvalidArgument, "the instance is stopping" };
	}
	if (main_->state == ThreadState::Exited)
	{
		return Error{ ErrorCode::InvalidArgument, "the main thread has exited" };
	}

	// Model A: stop at the entry so a client can attach before the target
	// runs. The guest thread is idle here, so the hook is installed safely.
	if (debug_ != nullptr && resume_context == nullptr)
	{
		debug_->armEntry(entry.value());
	}

	const auto &init = config_.initialization;
	const auto now = Initialization::Clock::now();
	call_deadline_ = callDeadline(now);
	if (init && now >= call_deadline_) return init->timeout();

	continuation_ = std::move(continuation);
	main_->call_active = true;
	main_->call_done = false;
	main_->call_error.reset();
	main_->request.requested = true;
	main_->request.entry = entry;
	main_->request.stack_pointer = stack_pointer;
	main_->request.resume_context = std::move(resume_context);
	main_->request.frame = frame;
	main_->cv.notify_all();

	// Each new entry has its own call budget. No renewal can extend the
	// absolute initialization deadline. A wake at a former deadline is benign.
	while (!main_->call_done)
	{
		const auto deadline = call_deadline_;
		if (deadline == Initialization::Time::max())
			main_->cv.wait(lock);
		else if (main_->cv.wait_until(lock, deadline) == std::cv_status::timeout && deadline == call_deadline_)
			break;
	}

	if (!main_->call_done)
	{
		// The call outlived its budget. A guest stopped mid-instruction cannot
		// be resumed safely, so a timeout is terminal for the instance, like
		// exit_group: stop every engine and let the host loops tear down.
		if (init && init->active())
		{
			init->beginCleanup(true);
		}
		lock.unlock();
		// Cleanup can publish thread exits before the outer initialization log.
		if (config_.monitor)
			config_.monitor->record(config_.monitor_image, config_.pid, main_->tid, "scheduler",
				"call_timeout", "stop_requested");
		requestStop();
		{
			auto execution = lockExecution();
			auto stopped_pc = main_->engine->readRegister(UC_ARM64_REG_PC);
			DUCKEMU_ERROR("guest call timeout pc=0x%llx tid=%u",
				stopped_pc.ok() ? static_cast<unsigned long long>(stopped_pc.value()) : 0ULL, main_->tid);
		}
		lock.lock();
		main_->cv.wait(lock, [this] { return main_->call_done; });
		continuation_ = {};
		main_->call_active = false;
		if (auto error = executionError())
		{
			return *error;
		}
		if (init && init->expired())
		{
			return init->timeout();
		}
		return Error{ ErrorCode::Timeout, "guest call exceeded default_timeout_us" };
	}

	continuation_ = {};
	main_->call_active = false;

	// A notification racing the wait deadline must not turn a late return
	// into a successful initialization.
	if (init && init->expired())
	{
		return init->timeout();
	}
	if (auto error = executionError())
	{
		return *error;
	}
	if (main_->call_error.has_value())
	{
		return main_->call_error.value();
	}
	return main_->call_result;
}

bool ThreadScheduler::hasExecutionError() const
{
	std::lock_guard<std::mutex> lock(execution_error_mutex_);
	return execution_error_.has_value();
}

std::optional<Error> ThreadScheduler::executionError() const
{
	std::lock_guard<std::mutex> lock(execution_error_mutex_);
	return execution_error_;
}

std::optional<ExecutionFault> ThreadScheduler::executionFault() const
{
	std::lock_guard<std::mutex> lock(execution_error_mutex_);
	return execution_fault_;
}

void ThreadScheduler::failExecution(RuntimeThread &thread, Error error, const RunOutcome *outcome)
{
	std::optional<uint64_t> pc;
	if (outcome)
	{
		pc = outcome->pc;
	}
	else
	{
		if (auto current = thread.engine->readRegister(UC_ARM64_REG_PC); current.ok())
		{
			pc = current.value();
		}
	}
	char source[112];
	if (pc.has_value())
	{
		std::snprintf(source, sizeof(source), "guest execution failed tid=%u pc=0x%llx: ",
			thread.tid, static_cast<unsigned long long>(*pc));
	}
	else
	{
		std::snprintf(source, sizeof(source), "guest execution failed tid=%u pc=<unavailable>: ", thread.tid);
	}
	error.message.insert(0, source);
	{
		std::lock_guard<std::mutex> lock(execution_error_mutex_);
		if (!execution_error_.has_value())
		{
			execution_error_ = std::move(error);
			if (outcome && outcome->fault)
			{
				execution_fault_ = outcome->fault;
				execution_fault_->tid = thread.tid;
			}
		}
	}
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		thread.exit_requested = true;
		thread.state = ThreadState::Exited;
	}
	// requestStop takes instance_mutex_ then every thread mutex. Neither the
	// error latch nor the faulting thread's mutex may be held here.
	requestStop();
}

void ThreadScheduler::requestStop()
{
	stopping_.store(true, std::memory_order_release);
	// A child may hold the family lock inside a nested host callback.
	// Interrupt descendants before teardown waits for that lock.
	descendants_.request_stop();
	std::lock_guard<std::mutex> lock(instance_mutex_);
	for (auto &entry : threads_)
	{
		RuntimeThread &thread = *entry.second;
		std::lock_guard<std::mutex> thread_lock(thread.mutex);
		if (thread.engine)
		{
			thread.engine->stop();
		}
		thread.cv.notify_all();
	}
}

void ThreadScheduler::initializeMainCall(RuntimeThread &thread)
{
	// A top-level call is the unit the address-hook hit counter resets on.
	// Called under the execution lock, so no engine is running.
	backend_.resetHookHitCounts();

	CallRequest request;
	std::unique_ptr<PendingSyscall> cancelled;
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		request = thread.request;
		thread.request.requested = false;
		thread.call_done = false;
		thread.call_error.reset();
		thread.exit_requested = false;
		thread.exit_code = 0;
		cancelled = std::move(thread.pending);
		thread.pending_event.reset();
		thread.pending_completed = false;
		thread.pending_timeout_us = 0;
		thread.yield_requested = false;
	}

	// A pending operation may release the last open file description and
	// enqueue a wake on another thread. Never destroy it under thread.mutex.
	cancelled.reset();
	thread.dispatcher->resetRunState();
	auto write = [&thread](int reg, uint64_t value) {
		return thread.engine->writeRegister(reg, value);
	};
	if (request.resume_context != nullptr)
	{
		if (auto restored = thread.engine->restoreContext(*request.resume_context); !restored.ok())
		{
			failExecution(thread, restored.error());
			return;
		}
		if (auto result = write(UC_ARM64_REG_X0, 0); !result.ok())
		{
			failExecution(thread, result.error());
			return;
		}
		auto pc = thread.engine->readRegister(UC_ARM64_REG_PC);
		if (!pc.ok())
		{
			failExecution(thread, pc.error());
			return;
		}
		// A fork may resume a worker in the child's sole scheduler thread.
		// Keep the restored TP, and synchronize host bookkeeping with it.
		auto tp = thread.engine->readRegister(UC_ARM64_REG_TPIDR_EL0);
		if (!tp.ok())
		{
			failExecution(thread, tp.error());
			return;
		}
		thread.tls_tp = tp.value();
		thread.tls_keys.clear();
		noteTlsKey(thread, thread.tls_tp);
		thread.next_pc = GuestVA{ pc.value() };
	}
	else
	{
		const uint64_t initial_sp = request.stack_pointer.value() == 0 ? config_.stack_top : request.stack_pointer.value();
		if (auto result = request.frame.prepare(*thread.engine, memory_, initial_sp); !result.ok())
		{
			failExecution(thread, result.error());
			return;
		}
		if (auto result = write(UC_ARM64_REG_X30, config_.return_trap.value()); !result.ok())
		{
			failExecution(thread, result.error());
			return;
		}
		if (auto result = write(UC_ARM64_REG_X29, 0); !result.ok())
		{
			failExecution(thread, result.error());
			return;
		}
		if (auto result = write(UC_ARM64_REG_TPIDR_EL0, thread.tls_tp); !result.ok())
		{
			failExecution(thread, result.error());
			return;
		}
		thread.next_pc = request.entry;
	}
	std::lock_guard<std::mutex> lock(thread.mutex);
	thread.state = ThreadState::Runnable;
}

Result<RunOutcome> ThreadScheduler::runSlice(RuntimeThread &thread, GuestVA until, size_t count)
{
	// Each thread owns an engine, but the family shares one guest CPU.
	// A saved engine can still hold a reservation from its previous turn.
	if (execution_mutex_->beginGuestSlice(thread.last_cpu_turn))
	{
		auto cleared = thread.engine->clearExclusive();
		if (!cleared.ok())
		{
			thread.last_cpu_turn = 0;
			return cleared.error();
		}
	}
	// Nested calls run synchronously inside this same slice. End it before
	// parking, yielding the execution lock or serving a debugger request.
	ThreadCpuClock::Slice slice(thread.cpu_clock, process_cpu_ns_);
	return thread.engine->run(thread.next_pc, until, 0, count);
}

Result<void> ThreadScheduler::runPendingSignal(RuntimeThread &thread)
{
	if (thread.pending_signal_handler.is_null())
	{
		return {};
	}
	struct SignalContinuationScope
	{
		ThreadScheduler &scheduler;
		RuntimeThread &owner;
		bool previous;
		~SignalContinuationScope()
		{
			scheduler.setSignalMask(owner, owner.saved_suspend_mask);
			owner.host_signal_continuation = previous;
		}
	} continuation{*this, thread, std::exchange(thread.host_signal_continuation, true)};
	const GuestVA handler = thread.pending_signal_handler;
	thread.pending_signal_handler = {};
	auto saved = thread.engine->saveContext();
	if (!saved.ok())
	{
		return saved.error();
	}
	auto restore_context = [&]() -> Result<void> {
		auto restored = thread.engine->restoreContext(*saved.value());
		thread.last_cpu_turn = 0;
		if (!restored.ok())
		{
			return restored.error();
		}
		auto pc = thread.engine->readRegister(UC_ARM64_REG_PC);
		if (!pc.ok())
		{
			return pc.error();
		}
		thread.next_pc = GuestVA{ pc.value() };
		return {};
	};
	const std::pair<int, uint64_t> registers[] = {
		{ UC_ARM64_REG_X0, 17 },
		{ UC_ARM64_REG_X30, config_.return_trap.value() },
	};
	for (const auto &[reg, value] : registers)
	{
		if (auto written = thread.engine->writeRegister(reg, value); !written.ok())
		{
			failExecution(thread, written.error());
			return written.error();
		}
	}
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		thread.state = ThreadState::Executing;
	}
	thread.next_pc = handler;
	thread.last_cpu_turn = 0;
	for (;;)
	{
		// uc_emu_start clears a previous stop request. A stop arriving while
		// the execution lock was released must not restart the handler.
		if (stopping_.load(std::memory_order_acquire))
		{
			auto restored = restore_context();
			std::lock_guard<std::mutex> lock(thread.mutex);
			thread.state = ThreadState::Runnable;
			return restored;
		}
		beginQuantum(thread);
		auto outcome = runSlice(thread, config_.return_trap, 0);
		if (outcome.ok() && outcome.value().err == UC_ERR_OK)
		{
			std::lock_guard<std::mutex> lock(thread.mutex);
			if (stopping_.load(std::memory_order_acquire) || thread.exit_requested ||
				thread.state == ThreadState::Exited)
			{
				return {};
			}
		}
		bool yielded = false;
		{
			std::lock_guard<std::mutex> lock(thread.mutex);
			const bool quantum = thread.quantum_expired && thread.state == ThreadState::Executing;
			const bool requested = thread.yield_requested && thread.state == ThreadState::Runnable;
			if (outcome.ok() && outcome.value().err == UC_ERR_OK &&
				outcome.value().pc != config_.return_trap.value() && (quantum || requested))
			{
				thread.yield_requested = false;
				thread.next_pc = GuestVA{ outcome.value().pc };
				thread.state = ThreadState::Executing;
				yielded = true;
			}
		}
		if (yielded)
		{
			// The caller owns this lock. Release it so another guest thread
			// can run, then resume the handler on this thread.
			execution_mutex_->unlock();
			std::this_thread::yield();
			execution_mutex_->lock();
			if (exec_replaced_) return {};
			continue;
		}
		std::optional<Error> run_error;
		if (!outcome.ok())
		{
			run_error = outcome.error();
		}
		else if (outcome.value().err != UC_ERR_OK)
		{
			run_error = Error{ ErrorCode::EmulationFault,
				std::string("SIGCHLD handler: ") + uc_strerror(outcome.value().err) };
		}
		else if (outcome.value().pc != config_.return_trap.value())
		{
			run_error = Error{ ErrorCode::Unsupported, "SIGCHLD handler did not return without blocking" };
		}
		if (run_error.has_value())
		{
			// Keep the faulting handler frame available for diagnosis.
			failExecution(thread, *run_error, outcome.ok() ? &outcome.value() : nullptr);
			return *run_error;
		}
		auto restored = restore_context();
		if (!restored.ok())
		{
			return restored.error();
		}
		{
			std::lock_guard<std::mutex> lock(thread.mutex);
			thread.state = ThreadState::Runnable;
		}
		return {};
	}
}

bool ThreadScheduler::applyPendingCompletion(RuntimeThread &thread, bool resume_guest)
{
	std::optional<observer::SvcEvent> event;
	std::unique_ptr<PendingSyscall> completed;
	int64_t result = 0;
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		if (!thread.pending_completed)
		{
			// A descriptor wake may have rearmed an outstanding syscall.
			return !thread.pending;
		}
		result = thread.pending_result;
		event = std::move(thread.pending_event);
		thread.pending_event.reset();
		completed = std::move(thread.pending);
		thread.pending_completed = false;
	}
	completed.reset(); // Last-close callbacks may take another thread mutex.

	if (resume_guest)
	{
		if (auto delivered = runPendingSignal(thread); !delivered.ok())
		{
			if (!hasExecutionError())
			{
				failExecution(thread, delivered.error());
			}
			return false;
		}
		{
			std::lock_guard<std::mutex> lock(thread.mutex);
			if (stopping_.load(std::memory_order_acquire) || thread.exit_requested ||
				thread.state == ThreadState::Exited)
			{
				return false;
			}
		}
		if (exec_replaced_) return false;
		if (auto written = thread.engine->writeRegister(UC_ARM64_REG_X0, static_cast<uint64_t>(result)); !written.ok())
		{
			failExecution(thread, written.error());
			return false;
		}
	}
	if (event.has_value())
	{
		event->result = static_cast<uint64_t>(result);
		// Completion runs under the execution lock before the guest can
		// change its syscall buffers.
		if (event->kind == observer::SvcKind::Syscall)
		{
			event->detail = svc::decodeSyscallArgs(event->name,
				event->args,
				event->result,
				memory_,
				config_.vfs);
		}
		event->id = clock_.next_id++;
		events_.publishSvc(event.value());
	}
	return true;
}

void ThreadScheduler::hostThreadLoop(RuntimeThread &thread)
{
	current_guest_thread = { this, &thread };
	std::unique_lock<ExecutionMutex> execution;
	bool first = true;
	for (;;)
	{
		bool has_request = false;
		bool exit_requested = false;
		ThreadState state = ThreadState::Created;
		{
			std::unique_lock<std::mutex> lock(thread.mutex);
			auto ready = [this, &thread] {
				return stopping_.load(std::memory_order_acquire) || thread.exit_requested ||
				       thread.state == ThreadState::Exited ||
				       (thread.is_main && thread.request.requested) ||
				       thread.state == ThreadState::Runnable || thread.wake_state->reasons != 0;
			};
			if (thread.state == ThreadState::Blocked && thread.has_deadline)
			{
				// Sleep until woken or the syscall's deadline. Expiry only
				// flags the thread; the completion callback runs once this
				// thread holds the execution lock again.
				if (!thread.cv.wait_until(lock, thread.deadline, ready) && !ready())
				{
					thread.deadline_expired = true;
					thread.state = ThreadState::Runnable;
				}
			}
			else
			{
				thread.cv.wait(lock, ready);
			}
			has_request = thread.is_main && thread.request.requested;
			exit_requested = thread.exit_requested;
			state = thread.state;
		}

		if (stopping_.load(std::memory_order_acquire) || exit_requested || state == ThreadState::Exited)
		{
			break;
		}

		const bool same_turn = execution.owns_lock();
		if (!same_turn) execution = acquireExecution(&thread, first);
		first = false;
		if (stopping_.load(std::memory_order_acquire))
		{
			execution.unlock();
			break;
		}
		if (exec_replaced_)
		{
			// Keep the host call alive to collect the new image's status,
			// but never resume old guest threads after a successful exec.
			execution.unlock();
			std::unique_lock lock(thread.mutex);
			thread.cv.wait(lock, [this] { return stopping(); });
			break;
		}
		if (has_request)
		{
			initializeMainCall(thread);
		}
		consumeDeferredWakes(thread);
		{
			std::lock_guard<std::mutex> lock(thread.mutex);
			state = thread.state;
		}
		if (state != ThreadState::Runnable)
		{
			execution.unlock();
			continue;
		}

		expireDeadline(thread);
		if (!applyPendingCompletion(thread))
		{
			execution.unlock();
			continue;
		}
		if (stopping_.load(std::memory_order_acquire))
		{
			break;
		}
		{
			std::lock_guard<std::mutex> lock(thread.mutex);
			thread.state = ThreadState::Executing;
		}

		const uint64_t until = thread.is_main ? config_.return_trap.value() : 0;
		// The host-call watchdog owns the wall-time deadline. A block budget
		// releases the single guest CPU even when no syscall is executed.
		bool continued = false;
		if (!same_turn) beginQuantum(thread);
		for (;;)
		{
			if (stopping_.load(std::memory_order_acquire))
			{
				break;
			}
			const size_t count = debug_ != nullptr ? debug_->nextRunCount() : 0;
			auto outcome = runSlice(thread, GuestVA{ until }, count);

			bool debug_stop = false;
			// A failed step must reach handleRunOutcome before the debugger can resume it.
			if (debug_ != nullptr && outcome.ok() && outcome.value().err == UC_ERR_OK)
			{
				std::lock_guard<std::mutex> lock(thread.mutex);
				debug_stop = thread.state == ThreadState::Executing && debug_->consumeStop(thread.tid);
			}
			if (!debug_stop)
			{
				continued = handleRunOutcome(thread, outcome);
				break;
			}

			// A step over rt_sigreturn must stop in the restored context.
			// The PC just beyond the restorer's SVC is never a resume point.
			if (thread.returningFromFaultSignal())
			{
				handleRunOutcome(thread, outcome);
				std::lock_guard<std::mutex> lock(thread.mutex);
				if (stopping() || thread.state != ThreadState::Runnable) break;
				thread.state = ThreadState::Executing;
			}
			else
			{
				std::lock_guard<std::mutex> lock(thread.mutex);
				thread.next_pc = GuestVA{ outcome.value().pc };
			}
			if (auto tp = thread.engine->readRegister(UC_ARM64_REG_TPIDR_EL0); tp.ok())
			{
				thread.tls_tp = tp.value();
				noteTlsKey(thread, thread.tls_tp);
			}
			debug_->serve(thread);
			beginQuantum(thread);
		}
		// A continuation already posted its request, so ready() cannot
		// sleep with the CPU held. Unrelated calls always rejoin the FIFO.
		if (continued && !debug_ && !thread.yield_requested &&
			!thread.quantum_expired && thread.remaining_blocks != 0) continue;
		execution.unlock();
		if (thread.yield_requested)
		{
			// Queued turns already have priority. Also yield to host threads
			// that have just been started or woken and have yet to enqueue.
			thread.yield_requested = false;
			std::this_thread::yield();
		}
	}

	if (execution.owns_lock()) execution.unlock();
	finalizeThread(thread);
}

bool ThreadScheduler::handleRunOutcome(RuntimeThread &thread, const Result<RunOutcome> &outcome)
{
	std::unique_lock<std::mutex> lock(thread.mutex);

	auto fail = [this, &thread, &outcome, &lock](Error error) {
		lock.unlock();
		failExecution(thread, std::move(error), outcome.ok() ? &outcome.value() : nullptr);
	};


	if (!outcome.ok())
	{
		fail(outcome.error());
		return false;
	}

	const RunOutcome &value = outcome.value();
	thread.next_pc = GuestVA{ value.pc };

	// Track the actual TPIDR_EL0 so a later host-initiated call never restores
	// the initial thread pointer after guest code has changed it.
	if (auto tp = thread.engine->readRegister(UC_ARM64_REG_TPIDR_EL0); tp.ok())
	{
		thread.tls_tp = tp.value();
		noteTlsKey(thread, thread.tls_tp);
	}

	if (value.err != UC_ERR_OK)
	{
		if (!value.propagated && value.fault && thread.state == ThreadState::Executing &&
			!stopping() && deliverFaultSignal(thread, *value.fault))
		{
			return false;
		}
		const auto region = memory_.regionAt(GuestVA{ value.pc });
		if (region.has_value())
		{
			DUCKEMU_ERROR("guest execution fault tid=%u pc=0x%llx region=%s base=0x%llx offset=0x%llx: %s",
				thread.tid, static_cast<unsigned long long>(value.pc), region->name.c_str(),
				static_cast<unsigned long long>(region->base.value()),
				static_cast<unsigned long long>(value.pc - region->base.value()), uc_strerror(value.err));
		}
		else
		{
			DUCKEMU_ERROR("guest execution fault tid=%u pc=0x%llx region=<unmapped>: %s",
				thread.tid, static_cast<unsigned long long>(value.pc), uc_strerror(value.err));
		}
		fail(Error{ ErrorCode::EmulationFault, std::string("uc_emu_start: ") + uc_strerror(value.err) });
		return false;
	}

	if (stopping_.load(std::memory_order_acquire))
	{
		if (thread.is_main)
		{
			completeStoppedCall(thread, group_result_);
		}
		else
		{
			thread.exit_requested = true;
			thread.state = ThreadState::Exited;
		}
		thread.cv.notify_all();
		return false;
	}

	if (thread.returningFromFaultSignal())
	{
		auto restored = returnFromFaultSignal(thread);
		if (!restored.ok())
		{
			RunOutcome original;
			original.fault = thread.fault_signals.front().fault;
			original.pc = original.fault->pc;
			original.err = static_cast<uc_err>(original.fault->error);
			lock.unlock();
			failExecution(thread, restored.error(), &original);
			return false;
		}
		auto event = std::move(*thread.fault_signals.front().returning);
		thread.fault_signals.pop_front();
		lock.unlock();
		event.id = clock_.next_id++;
		events_.publishSvc(event);
		return false;
	}

	// A handler may have blocked or exited the thread from inside the hook.
	if (thread.state != ThreadState::Executing)
	{
		if (config_.monitor && thread.pending_event)
		{
			// A parked syscall may never publish a completion. Correlate it
			// by the dispatch sequence, without recording argument data.
			const auto &event = *thread.pending_event;
			config_.monitor->record(config_.monitor_image, config_.pid, thread.tid, "svc_pending",
				event.kind == observer::SvcKind::Syscall ? std::string_view(event.name) : svcKindName(event.kind),
				thread.has_deadline ? "timed" : "untimed", 0, event.seq);
			if (event.pipe_inode)
				config_.monitor->record(config_.monitor_image, config_.pid, thread.tid, "pipe",
					event.name, "pending", event.pipe_inode, event.seq);
		}
		if (thread.state == ThreadState::Exited && thread.is_main)
		{
			thread.call_result.exit_code = thread.exit_code;
			thread.call_done = true;
		}
		thread.cv.notify_all();
		return false;
	}


	if (thread.quantum_expired && (!thread.is_main || value.pc != config_.return_trap.value()))
	{
		thread.state = ThreadState::Runnable;
		thread.yield_requested = true;
		return false;
	}

	if (thread.is_main)
	{
		if (value.pc != config_.return_trap.value())
		{
			char message[128];
			std::snprintf(message,
				sizeof(message),
				"guest stopped outside the return trap: pc=0x%llx err=%s tid=%u",
				static_cast<unsigned long long>(value.pc),
				uc_strerror(value.err),
				thread.tid);
			fail(Error{ ErrorCode::EmulationFault, message });
			return false;
		}
		auto returned = thread.engine->readRegister(thread.request.frame.resultRegister());
		if (!returned.ok())
		{
			fail(returned.error());
			return false;
		}
		// A nonlocal exit from a handler can reach the call sentinel
		// without rt_sigreturn. None of the abandoned frames are live.
		thread.fault_signals.clear();
		thread.state = ThreadState::Idle;
		if (continuation_)
		{
			// Leave the call pending for the watchdog if its budget expired.
			// Never commit an entry after its deadline or before a real return.
			if (Initialization::Clock::now() >= call_deadline_) return false;
			lock.unlock();
			auto next = invokeContinuation(continuation_, returned.value());
			lock.lock();
			const auto now = Initialization::Clock::now();
			if (now >= call_deadline_) return false;
			if (!next.ok())
			{
				thread.call_error = next.error();
			}
			else if (stopping())
			{
				completeStoppedCall(thread, group_result_);
				thread.cv.notify_all();
				return false;
			}
			else if (next.value())
			{
				thread.request.entry = *next.value();
				if (debug_) debug_->armEntry(thread.request.entry.value());
				thread.request.requested = true;
				call_deadline_ = callDeadline(now);
				return true;
			}
		}
		thread.call_result.return_value = returned.value();
		thread.call_done = true;
		thread.cv.notify_all();
		return false;
	}

	// A child has no return trap. An unexplained stop is an execution fault,
	// retained for the active host call or the next one.
	fail(Error{ ErrorCode::EmulationFault, "guest stopped outside an exit or blocking syscall" });
	return false;
}

void ThreadScheduler::finalizeThread(RuntimeThread &thread)
{
	removeFromWaitQueue(thread);

	if (thread.is_main)
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		if (stopping_.load(std::memory_order_acquire))
		{
			completeStoppedCall(thread, group_result_);
		}
		thread.cv.notify_all();
	}
	else
	{
		publishThreadEvent(observer::ThreadEventKind::Exited, thread);
	}

	// Publish completion before releasing the same execution lock that
	// protects JNI cleanup and CLEARTID. A woken joiner cannot resume
	// before its child has been queued. Exit listeners run outside the lock.
	auto execution = lockExecution();
	if (config_.thread_exit)
	{
		if (thread.tls_keys.empty())
		{
			config_.thread_exit(thread.tls_tp);
		}
		for (const uint64_t key : thread.tls_keys)
		{
			config_.thread_exit(key);
		}
	}

	// Only a remaining user of this address space can be a joiner.
	// A last-thread store would corrupt a shared file on process exit.
	if (thread.clear_child_tid && !exec_replaced_ && liveThreadCount(&thread))
	{
		storeTid(GuestVA{ thread.clear_child_tid }, 0);
		(void)futexWake(GuestVA{ thread.clear_child_tid }, 1);
		thread.clear_child_tid = 0;
	}

	// No code after publication may reacquire execution_mutex_: the next
	// owner joins this host thread while holding it.
	std::lock_guard<std::mutex> lock(instance_mutex_);
	thread.finalized = true;
	if (!thread.is_main && !stopping_.load(std::memory_order_acquire))
	{
		completed_children_.push_back(thread.tid);
	}
}

void ThreadScheduler::removeFromWaitQueue(RuntimeThread &thread)
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	for (auto it = wait_queue_.begin(); it != wait_queue_.end();)
	{
		auto &waiters = it->second;
		waiters.erase(std::remove(waiters.begin(), waiters.end(), &thread), waiters.end());
		if (waiters.empty())
		{
			it = wait_queue_.erase(it);
		}
		else
		{
			++it;
		}
	}
}

void ThreadScheduler::retainDiagnostics(RuntimeThread &thread)
{
	if (!thread.diagnostics)
	{
		return;
	}
	// The producer has finished. Transfer only as much as one ring can
	// hold across all exited children and count every unretained event.
	auto &ring = *thread.diagnostics;
	observer::DiagnosticEvent event;
	while (retired_diagnostics_.size() < ring.capacity() && ring.tryPop(event))
	{
		retired_diagnostics_.push_back(event);
	}
	retired_dropped_ += ring.dropped() + ring.size();
}

void ThreadScheduler::reapExited()
{
	for (uint32_t tid : completed_children_)
	{
		std::unique_ptr<RuntimeThread> thread;
		{
			std::lock_guard<std::mutex> lock(instance_mutex_);
			auto node = threads_.extract(tid);
			thread = std::move(node.mapped());
			retainDiagnostics(*thread);
		}
		// Unregister under the execution lock, outside the thread table
		// lock, before the next guest run or host mapping operation.
		thread->host.join();
		backend_.destroyEngine(thread->engine.get());
	}
	completed_children_.clear();
}

int64_t ThreadScheduler::cloneProcess(RuntimeThread &parent, const CloneRequest &request)
{
	if (process_manager_ == nullptr)
	{
		return svc::kError(svc::kEnosys);
	}
	return process_manager_->clone(parent, request);
}

int64_t ThreadScheduler::execProcess(RuntimeThread &thread, const ExecRequest &request, vfs::VirtualFileSystem &files)
{
	if (process_manager_ == nullptr)
	{
		return svc::kError(svc::kEnosys);
	}
	return process_manager_->exec(thread, request, files);
}

int64_t ThreadScheduler::ptraceProcess(RuntimeThread &thread, const PtraceRequest &request)
{
	if (process_manager_ == nullptr)
	{
		return svc::kError(svc::kEnosys);
	}
	return process_manager_->ptrace(thread, request);
}

int64_t ThreadScheduler::waitProcess(RuntimeThread &thread, const WaitRequest &request)
{
	if (process_manager_ == nullptr)
	{
		return svc::kError(svc::kEnosys);
	}
	return process_manager_->wait(thread, request);
}

int64_t ThreadScheduler::suspendProcess(RuntimeThread &thread, uint64_t signal_mask)
{
	if (process_manager_ == nullptr)
	{
		return svc::kError(svc::kEnosys);
	}
	return process_manager_->suspend(thread, signal_mask);
}

int64_t ThreadScheduler::signalAction(uint32_t signal, const SignalAction *action, SignalAction &previous)
{
	if (process_manager_ == nullptr)
	{
		return svc::kError(svc::kEnosys);
	}
	return process_manager_->signalAction(signal, action, previous);
}

void ThreadScheduler::setSignalMask(RuntimeThread &thread, uint64_t mask)
{
	const uint64_t old = std::exchange(thread.blocked_signals, mask & ~kUnblockableSignals);
	const uint64_t unblocked = old & ~thread.blocked_signals;
	if (!unblocked || !process_manager_) return;

	// At return to userspace Linux dequeues ignored signals that can now
	// reach this thread. Other threads may still be blocking the same signal.
	const auto discard = [&](const PendingSignal &item) {
		return (unblocked & signalBit(item.number)) && process_manager_->ignoresSignal(item.number);
	};
	std::erase_if(thread.pending_signals, discard);
	std::erase_if(pending_signals_, discard);
}

uint64_t ThreadScheduler::pendingSignalMask(const RuntimeThread &thread) const
{
	// The SVC execution lock also serializes queueing and dequeueing.
	uint64_t mask = 0;
	for (const auto &signal : thread.pending_signals)
		mask |= signalBit(signal.number);
	for (const auto &signal : pending_signals_)
		mask |= signalBit(signal.number);
	return mask & thread.blocked_signals;
}

int64_t ThreadScheduler::waitSignal(RuntimeThread &thread, uint64_t signal_mask, GuestVA info,
	std::optional<uint64_t> timeout_us)
{
	auto wait = std::make_unique<SignalWaitOp>(memory_, thread, pending_signals_, signal_mask, info);
	if (auto delivered = wait->complete(WakeReason::Signal))
	{
		return *delivered;
	}
	if (timeout_us && *timeout_us == 0)
	{
		return svc::kError(svc::kEagain);
	}
	const int64_t result = parkThread(thread, std::move(wait), timeout_us.value_or(0));
	if (result == 0)
	{
		thread.waiting_signals = signal_mask;
	}
	return result;
}

std::optional<int64_t> ThreadScheduler::raiseSignal(const GuestSignalSource &source, uint32_t signal)
{
	if (source.syscall == GuestSignalSource::Syscall::Kill && source.target_pid.value_or(0) != 0 &&
		*source.target_pid != config_.pid)
	{
		if (!process_manager_) return std::nullopt;
		return process_manager_->signalChild(source, signal);
	}
	constexpr int32_t kSiUser = 0;
	constexpr int32_t kSiTkill = -6;
	const auto target_tid = source.target_tid;
	if (signal == kKillSignalNumber)
	{
		// A directed SIGKILL also terminates the entire guest thread group.
		// Signal zero checks target existence without queuing anything. Stop
		// only after releasing the queue and thread locks.
		const auto target = queueSignal(target_tid, {});
		if (target == 0) terminateBySignal(signal, source);
		return target;
	}
	return queueSignal(target_tid, { signal, target_tid ? kSiTkill : kSiUser, config_.pid,
		config_.device ? config_.device->uid : 0, 0 });
}

bool ThreadScheduler::queueChildSignal(const PendingSignal &signal)
{
	return queueSignal(std::nullopt, signal) == 0;
}

void ThreadScheduler::discardPendingSignal(uint32_t signal)
{
	// Called under the execution lock, which serializes queueing and waits.
	auto matches = [signal](const PendingSignal &item) { return item.number == signal; };
	std::erase_if(pending_signals_, matches);
	std::lock_guard lock(instance_mutex_);
	for (auto &[_, thread] : threads_)
		std::erase_if(thread->pending_signals, matches);
}

bool ThreadScheduler::takePendingChildSignal()
{
	auto child_signal = std::find_if(pending_signals_.begin(), pending_signals_.end(),
		[](const PendingSignal &pending) { return pending.number == kChildSignalNumber; });
	if (child_signal == pending_signals_.end())
	{
		return false;
	}
	pending_signals_.erase(child_signal);
	return true;
}

std::optional<int64_t> ThreadScheduler::queueSignal(std::optional<uint32_t> target_tid, const PendingSignal &signal)
{
	RuntimeThread *waiter = nullptr;
	auto *queue = &pending_signals_;
	bool all_blocked = true;
	bool target_found = false;
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		for (const auto &[tid, thread] : threads_)
		{
			if (target_tid && tid != *target_tid)
			{
				continue;
			}
			std::lock_guard<std::mutex> thread_lock(thread->mutex);
			if (thread->state == ThreadState::Exited)
			{
				continue;
			}
			target_found = true;
			if (signal.number == 0)
			{
				return 0;
			}
			const uint64_t mask = signalBit(signal.number);
			if ((thread->waiting_signals & mask) != 0 && waiter == nullptr)
			{
				waiter = thread.get();
			}
			all_blocked = all_blocked && (thread->blocked_signals & mask) != 0;
			if (target_tid)
			{
				queue = &thread->pending_signals;
				break;
			}
		}
	}
	if (!target_found)
	{
		return svc::kError(svc::kEsrch);
	}
	if (waiter == nullptr && !all_blocked)
	{
		return std::nullopt;
	}

	if (needsSignalEntry(*queue, signal.number))
	{
		constexpr std::size_t kMaxPending = 1024;
		if (queue->size() >= kMaxPending)
		{
			return svc::kError(svc::kEagain);
		}
		queue->push_back(signal);
	}
	if (waiter != nullptr)
	{
		(void)wakeThread(*waiter, WakeReason::Signal);
	}
	return 0;
}

void ThreadScheduler::storeTid(GuestVA address, uint32_t tid)
{
	// RuntimeMemory::write also serves the loader and does not itself
	// enforce guest permissions. A failed user store leaves the task live.
	if (!address.is_null() && signalMemoryAccessible(memory_, address, sizeof(tid), PermWrite))
	{
		(void)memory_.write(address, &tid, sizeof(tid));
	}
}

int64_t ThreadScheduler::cloneThread(RuntimeThread &parent, const CloneRequest &request)
{
	using namespace clone_flags;

	if ((request.flags & (kCloneVm | kCloneThread)) != (kCloneVm | kCloneThread))
	{
		DUCKEMU_DEBUG("clone(flags=0x%llx) without CLONE_VM|CLONE_THREAD is not supported",
			static_cast<unsigned long long>(request.flags));
		return svc::kError(svc::kEinval);
	}

	auto saved = parent.engine->saveContext();
	if (!saved.ok())
	{
		return svc::kError(svc::kEnomem);
	}

	if (process_manager_ == nullptr) return svc::kError(svc::kEnosys);
	const uint32_t tid = process_manager_->allocateThreadId();
	if (tid == 0) return svc::kError(svc::kEagain);
	auto created = createThreadObject(tid, parent.tid, false);
	if (!created.ok())
	{
		return svc::kError(svc::kEnomem);
	}
	std::unique_ptr<RuntimeThread> child = std::move(created).value();
	child->comm = parent.comm;
	child->nice_value = parent.nice_value;
	child->blocked_signals = parent.blocked_signals;

	if (auto restored = child->engine->restoreContext(*saved.value()); !restored.ok())
	{
		DUCKEMU_WARN("clone: cannot restore child context: %s", restored.error().message.c_str());
		return svc::kError(svc::kEnomem);
	}
	if (auto written = child->engine->writeRegister(UC_ARM64_REG_SP, request.stack_top.value()); !written.ok())
	{
		return svc::kError(svc::kEfault);
	}
	if ((request.flags & kCloneSetTls) != 0)
	{
		if (auto written = child->engine->writeRegister(UC_ARM64_REG_TPIDR_EL0, request.tls.value());
			!written.ok())
		{
			return svc::kError(svc::kEfault);
		}
		child->tls_tp = request.tls.value();
		noteTlsKey(*child, child->tls_tp);
	}
	if (auto written = child->engine->writeRegister(UC_ARM64_REG_X0, 0); !written.ok())
	{
		return svc::kError(svc::kEfault);
	}

	auto pc = child->engine->readRegister(UC_ARM64_REG_PC);
	if (!pc.ok())
	{
		return svc::kError(svc::kEfault);
	}
	child->next_pc = GuestVA{ pc.value() };

	if (request.flags & kCloneParentSetTid) storeTid(request.parent_tid, tid);
	if (request.flags & kCloneChildSetTid) storeTid(request.child_tid, tid);
	if ((request.flags & kCloneChildClearTid) != 0 && !request.child_tid.is_null())
	{
		child->clear_child_tid = request.child_tid.value();
	}

	child->state = ThreadState::Runnable;
	RuntimeThread *raw = child.get();
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		threads_[tid] = std::move(child);
	}
	raw->host = std::thread(&ThreadScheduler::hostThreadLoop, this, std::ref(*raw));
	publishThreadEvent(observer::ThreadEventKind::Created, *raw);
	return static_cast<int64_t>(tid);
}

int64_t ThreadScheduler::futexWait(RuntimeThread &thread,
	GuestVA uaddr,
	uint32_t expected,
	uint64_t timeout_us)
{
	uaddr = GuestVA{ untagAddress(uaddr.value()) };
	auto value = memory_.readU32(uaddr);
	if (!value.ok())
	{
		return svc::kError(svc::kEfault);
	}
	if (value.value() != expected)
	{
		return svc::kError(svc::kEagain);
	}
	if (thread.pending || thread.nested_call_depth != 0)
	{
		return svc::kError(svc::kEdeadlk);
	}

	thread.pending = std::make_unique<FutexWaitOp>();
	uint32_t clear_tid = 0;
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		wait_queue_[uaddr.value()].push_back(&thread);
		// A TID alone can also be a lock word. Require the same address
		// registered for clearing at thread exit, under guest execution ownership.
		if (config_.monitor && expected && expected != thread.tid)
		{
			const auto peer = threads_.find(expected);
			if (peer != threads_.end() && peer->second->clear_child_tid &&
				untagAddress(peer->second->clear_child_tid) == uaddr.value()) clear_tid = expected;
		}
	}
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		thread.state = ThreadState::Blocked;
		thread.futex_key = uaddr.value();
		thread.has_deadline = timeout_us != 0;
		thread.deadline_expired = false;
		thread.pending_timeout_us = timeout_us;
		if (timeout_us != 0)
		{
			thread.deadline =
				std::chrono::steady_clock::now() + std::chrono::microseconds(timeout_us);
		}
	}
	if (config_.monitor)
		config_.monitor->record(config_.monitor_image, config_.pid, thread.tid, "scheduler",
			"futex_wait", clear_tid ? "clear_tid" : "unmatched", clear_tid);
	publishThreadEvent(observer::ThreadEventKind::Blocked, thread);
	return 0;
}

int64_t ThreadScheduler::sleepThread(RuntimeThread &thread, uint64_t duration_ns)
{
	if (duration_ns == 0)
	{
		return 0;
	}
	if (config_.clock && config_.clock->wallTimeInjected() && config_.clock->monotonicTimeInjected() &&
		liveThreadCount() == 1)
	{
		// No peer can run while a single-threaded replay sleeps.
		config_.clock->advanceInjected(duration_ns);
		return 0;
	}
	const uint64_t timeout_us = duration_ns / 1000 + (duration_ns % 1000 != 0);
	return parkWithTimeout(thread, std::make_unique<SleepWaitOp>(config_.clock, duration_ns),
		timeout_us, /* advance_injected_clock= */ false);
}

int64_t ThreadScheduler::parkThread(RuntimeThread &thread,
	std::unique_ptr<PendingSyscall> pending,
	uint64_t timeout_us)
{
	return parkWithTimeout(thread, std::move(pending), timeout_us, /* advance_injected_clock= */ true);
}

// Called only while holding the target thread mutex.
static void setDeadline(RuntimeThread &thread, uint64_t timeout_us)
{
	thread.has_deadline = timeout_us != 0;
	thread.deadline_expired = false;
	thread.pending_timeout_us = timeout_us;
	if (timeout_us != 0)
	{
		const auto now = std::chrono::steady_clock::now();
		const auto remaining = std::chrono::steady_clock::time_point::max() - now;
		const auto capacity = std::chrono::duration_cast<std::chrono::microseconds>(remaining);
		thread.deadline = timeout_us >= static_cast<uint64_t>(capacity.count())
			? std::chrono::steady_clock::time_point::max()
			: now + std::chrono::microseconds(timeout_us);
	}
}

int64_t ThreadScheduler::parkWithTimeout(RuntimeThread &thread, std::unique_ptr<PendingSyscall> pending,
	uint64_t timeout_us, bool advance_injected_clock)
{
	// A synchronous host callback owns the nested CPU context. The outer
	// scheduler can only resume its caller, never this inner syscall.
	if (thread.pending || thread.nested_call_depth != 0)
	{
		return svc::kError(svc::kEdeadlk);
	}
	if (!pending)
	{
		return svc::kError(svc::kEinval);
	}
	thread.pending = std::move(pending);
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		thread.state = ThreadState::Blocked;
		setDeadline(thread, timeout_us);
		if (!advance_injected_clock) thread.pending_timeout_us = 0;
	}
	publishThreadEvent(observer::ThreadEventKind::Blocked, thread);
	return 0;
}

std::shared_ptr<DeferredWakeRegistration> ThreadScheduler::makeWakeCallback(RuntimeThread &thread, WakeReason reason)
{
	const std::weak_ptr<ThreadWakeState> target = thread.wake_state;
	auto operation = std::make_shared<DeferredWakeToken>();
	const std::weak_ptr<DeferredWakeToken> weak_operation = operation;
	const uint32_t bit = uint32_t{1} << static_cast<uint32_t>(reason);
	auto callback = [target, weak_operation, bit] {
		const auto token = weak_operation.lock();
		const auto state = target.lock();
		if (token && state)
		{
			std::lock_guard<std::mutex> lock(state->mutex);
			// Check cancellation after taking the queue mutex: a copied-out
			// callback may have been delayed until its read was already over.
			if (state->alive && token->active.load(std::memory_order_acquire))
			{
				state->operation = token;
				state->reasons |= bit;
				state->cv.notify_all();
			}
		}
	};
	return std::make_shared<DeferredWakeRegistration>(std::move(operation), std::move(callback));
}

void ThreadScheduler::consumeDeferredWakes(RuntimeThread &thread)
{
	uint32_t reasons = 0;
	std::shared_ptr<DeferredWakeToken> operation;
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		reasons = thread.wake_state->reasons;
		operation = thread.wake_state->operation.lock();
		thread.wake_state->reasons = 0;
		thread.wake_state->operation.reset();
	}
	// Only this instance's execution lock can destroy/replace its pending
	// operation. A cancelled old token must never wake a new futex or sleep.
	if (!operation || !operation->active.load(std::memory_order_acquire))
	{
		return;
	}
	// A new notification during complete() remains queued for the next turn.
	for (uint32_t index = 0; reasons != 0; ++index, reasons >>= 1)
	{
		if ((reasons & 1U) != 0 && !thread.pending_completed)
		{
			(void)wakeThread(thread, static_cast<WakeReason>(index));
		}
	}
}

bool ThreadScheduler::wakeThread(RuntimeThread &thread, WakeReason reason)
{
	if (!thread.pending)
	{
		return false;
	}
	auto result = thread.pending->complete(reason);
	if (!result.has_value())
	{
		if (const auto retry = thread.pending->retryTimeoutUs())
		{
			std::lock_guard lock(thread.mutex);
			if (!thread.deadline_expired) setDeadline(thread, *retry);
		}
		return false;
	}
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		thread.pending_result = result.value();
		thread.pending_completed = true;
		thread.has_deadline = false;
		thread.deadline_expired = false;
		thread.pending_timeout_us = 0;
		thread.futex_key.reset();
		thread.state = ThreadState::Runnable;
	}
	publishThreadEvent(observer::ThreadEventKind::Runnable, thread);
	thread.cv.notify_all();
	return true;
}

void ThreadScheduler::expireDeadline(RuntimeThread &thread)
{
	std::optional<uint64_t> futex_key;
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		if (!thread.deadline_expired) return;
		thread.deadline_expired = false;
		thread.has_deadline = false;
		if (!thread.pending) return;
		// A timerfd samples the guest clock in complete(). Account for the
		// elapsed interval before checking readiness, including a retry.
		if (thread.pending_timeout_us && config_.clock)
		{
			const auto us = thread.pending_timeout_us;
			config_.clock->advanceInjected(us > UINT64_MAX / 1000 ? UINT64_MAX : us * 1000);
		}
		thread.pending_timeout_us = 0;
		auto result = thread.pending->complete(WakeReason::TimerExpired);
		if (!result.has_value())
		{
			if (const auto retry = thread.pending->retryTimeoutUs()) setDeadline(thread, *retry);
			thread.state = ThreadState::Blocked;
			return;
		}
		thread.pending_result = result.value();
		thread.pending_completed = true;
		futex_key = thread.futex_key;
		thread.futex_key.reset();
	}
	if (futex_key)
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		auto it = wait_queue_.find(*futex_key);
		if (it != wait_queue_.end())
		{
			auto &waiters = it->second;
			waiters.erase(std::remove(waiters.begin(), waiters.end(), &thread), waiters.end());
			if (waiters.empty())
			{
				wait_queue_.erase(it);
			}
		}
	}
	// As with a normal wake, report readiness before the deferred SVC result.
	publishThreadEvent(observer::ThreadEventKind::Runnable, thread);
}

int64_t ThreadScheduler::futexWake(GuestVA uaddr, int32_t count)
{
	if (count <= 0)
	{
		return 0;
	}
	uaddr = GuestVA{ untagAddress(uaddr.value()) };

	std::vector<RuntimeThread *> woken;
	{
		std::lock_guard<std::mutex> lock(instance_mutex_);
		auto it = wait_queue_.find(uaddr.value());
		if (it == wait_queue_.end())
		{
			return 0;
		}
		auto &waiters = it->second;
		const size_t take = std::min<size_t>(static_cast<size_t>(count), waiters.size());
		woken.assign(waiters.begin(), waiters.begin() + static_cast<std::ptrdiff_t>(take));
		waiters.erase(waiters.begin(), waiters.begin() + static_cast<std::ptrdiff_t>(take));
		if (waiters.empty())
		{
			wait_queue_.erase(it);
		}
	}

	int64_t woken_count = 0;
	for (RuntimeThread *thread : woken)
	{
		if (wakeThread(*thread, WakeReason::FutexWoke))
		{
			++woken_count;
		}
		else if (thread->pending)
		{
			std::lock_guard<std::mutex> lock(instance_mutex_);
			wait_queue_[uaddr.value()].push_back(thread);
		}
	}
	return woken_count;
}

int64_t ThreadScheduler::futexRequeue(GuestVA source, GuestVA destination,
	int32_t wake_count, int32_t move_count)
{
	// Both phases execute under the guest execution lock, so no waiter can
	// complete a wake or timeout between them.
	const int64_t woken = futexWake(source, wake_count);
	std::lock_guard<std::mutex> lock(instance_mutex_);
	auto found = wait_queue_.find(source.value());
	if (found == wait_queue_.end() || move_count == 0)
	{
		return woken;
	}
	auto &waiters = found->second;
	const auto count = std::min<size_t>(static_cast<size_t>(move_count), waiters.size());
	// Linux permits identical keys for non-PI requeue. The selected waiters
	// still count, but stay in their existing order.
	if (source.value() == destination.value())
	{
		return woken + static_cast<int64_t>(count);
	}
	const auto end = waiters.begin() + static_cast<std::ptrdiff_t>(count);
	auto &moved = wait_queue_[destination.value()];
	moved.insert(moved.end(), waiters.begin(), end);
	for (auto it = waiters.begin(); it != end; ++it)
	{
		std::lock_guard<std::mutex> thread_lock((*it)->mutex);
		(*it)->futex_key = destination.value();
	}
	waiters.erase(waiters.begin(), end);
	if (waiters.empty())
	{
		wait_queue_.erase(source.value());
	}
	return woken + static_cast<int64_t>(count);
}

void ThreadScheduler::exitThread(RuntimeThread &thread, int32_t code)
{
	std::lock_guard<std::mutex> lock(thread.mutex);
	thread.exit_requested = true;
	thread.exit_code = code;
	thread.state = ThreadState::Exited;
	if (thread.is_main)
	{
		thread.call_result.exit_code = code;
		thread.call_done = true;
		thread.cv.notify_all();
	}
}

void ThreadScheduler::exitGroup(RuntimeThread &, int32_t code)
{
	stopGroup(code, 0, std::nullopt);
}

void ThreadScheduler::terminateBySignal(uint32_t signal, const std::optional<GuestSignalSource> &source)
{
	stopGroup(128 + static_cast<int32_t>(signal), signal, source);
}

void ThreadScheduler::stopGroup(int32_t code, uint32_t signal, const std::optional<GuestSignalSource> &source)
{
	{
		std::lock_guard<std::mutex> lock(main_->mutex);
		group_result_.exit_code = code;
		group_result_.termination_signal = signal;
		group_result_.guest_signal_source = source;
	}
	if (config_.group_stop) config_.group_stop(code, signal);
	requestStop();
}

ThreadScheduler::ExecSignals ThreadScheduler::completeExec(RuntimeThread &thread)
{
	{
		std::lock_guard<std::mutex> lock(thread.mutex);
		thread.pending_result = 0;
		thread.pending_completed = true;
	}
	(void)applyPendingCompletion(thread, false);
	exec_replaced_ = true;
	memory_.leaveFileMappings();
	return { std::move(thread.pending_signals), std::move(pending_signals_) };
}

void ThreadScheduler::inheritExecSignals(ExecSignals signals)
{
	auto execution = lockExecution();
	// Initializers may have queued signals before the ELF entry. Preserve
	// previously accepted entries even when the combined queue is full.
	auto merge = [](std::vector<PendingSignal> &pending, std::vector<PendingSignal> &inherited) {
		if (inherited.empty()) return;
		for (const auto &signal : pending)
		{
			if (needsSignalEntry(inherited, signal.number)) inherited.push_back(signal);
		}
		pending = std::move(inherited);
	};
	merge(main_->pending_signals, signals.caller);
	merge(pending_signals_, signals.shared);
}

void ThreadScheduler::yieldThread(RuntimeThread &thread)
{
	if (thread.nested_call_depth != 0)
	{
		// A host stub owns a nested uc_emu_start on this engine. There is no
		// scheduler loop to hand control to, so keep the old "return 0 and
		// continue" behavior instead of stopping the nested run mid-frame.
		return;
	}
	// Inside the SVC hook the caller is Executing. Runnable tells the
	// dispatcher to stop the engine; the owning host loop then releases the
	// execution lock and yields the host thread so another guest thread can
	// take it. No other state changes: the syscall still returns 0 and the
	// guest resumes at the instruction after svc.
	std::lock_guard<std::mutex> lock(thread.mutex);
	thread.state = ThreadState::Runnable;
	thread.yield_requested = true;
}

void ThreadScheduler::setClearChildTid(RuntimeThread &thread, GuestVA address)
{
	std::lock_guard<std::mutex> lock(thread.mutex);
	thread.clear_child_tid = address.value();
}

size_t ThreadScheduler::drainDiagnostics(std::vector<observer::DiagnosticEvent> &out)
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	size_t drained = retired_diagnostics_.size();
	out.insert(out.end(), retired_diagnostics_.begin(), retired_diagnostics_.end());
	retired_diagnostics_.clear();
	observer::DiagnosticEvent event;
	for (auto &entry : threads_)
	{
		if (!entry.second->diagnostics)
		{
			continue;
		}
		while (entry.second->diagnostics->tryPop(event))
		{
			out.push_back(event);
			++drained;
		}
	}
	return drained;
}

uint64_t ThreadScheduler::droppedDiagnostics() const
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	uint64_t dropped = retired_dropped_;
	for (const auto &entry : threads_)
	{
		if (entry.second->diagnostics)
		{
			dropped += entry.second->diagnostics->dropped();
		}
	}
	return dropped;
}

size_t ThreadScheduler::liveThreadCount(const RuntimeThread *exclude) const
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	size_t live = 0;
	for (const auto &entry : threads_)
	{
		const auto &thread = *entry.second;
		if (&thread == exclude) continue;
		std::lock_guard<std::mutex> thread_lock(thread.mutex);
		if (!thread.finalized && thread.state != ThreadState::Exited)
		{
			++live;
		}
	}
	return live;
}

vfs::ProcThreadInfo ThreadScheduler::procThreadInfo()
{
	auto execution = lockExecution();
	const RuntimeThread &caller = current_guest_thread.owner == this ?
		*current_guest_thread.thread : *main_;
	vfs::ProcThreadInfo info;
	info.tid = caller.tid;
	info.comm = caller.comm.data();
	info.leader_comm = main_->comm.data();
	info.nice_value = caller.nice_value;
	info.leader_nice_value = main_->nice_value;
	std::lock_guard lock(instance_mutex_);
	for (const auto &entry : threads_)
	{
		const auto &thread = *entry.second;
		std::lock_guard thread_lock(thread.mutex);
		if (!thread.finalized && thread.state != ThreadState::Exited)
			info.tasks.push_back({ thread.tid, thread.comm.data(), thread.nice_value });
	}
	info.thread_count = info.tasks.size();
	return info;
}

int64_t ThreadScheduler::threadPriority(uint32_t tid, std::optional<int32_t> requested)
{
	std::lock_guard lock(instance_mutex_);
	const auto found = threads_.find(tid);
	if (found == threads_.end()) return -svc::kEsrch;
	auto &thread = *found->second;
	std::lock_guard thread_lock(thread.mutex);
	if (thread.finalized || thread.state == ThreadState::Exited) return -svc::kEsrch;

	if (!requested) return 20 - thread.nice_value;
	const int32_t next = std::clamp(*requested, -20, 19);
	if (next < thread.nice_value && 20 - next > kNiceLimit) return -svc::kEacces;
	thread.nice_value = next;
	return 0;
}

void ThreadScheduler::inheritMainPriority(const RuntimeThread &caller)
{
	auto execution = lockExecution();
	main_->nice_value = caller.nice_value;
}

void ThreadScheduler::setMainComm(std::string_view name)
{
	auto execution = lockExecution();
	main_->setComm(name);
}

uint64_t ThreadScheduler::mainThreadPointer() const
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	if (main_ != nullptr)
	{
		return main_->tls_tp;
	}
	return config_.main_tls_tp.value();
}

void ThreadScheduler::setDebugServer(debug::DebugServer *server)
{
	debug_ = server;
}

std::vector<debug::ThreadInfo> ThreadScheduler::snapshotThreads() const
{
	std::lock_guard<std::mutex> lock(instance_mutex_);
	std::vector<debug::ThreadInfo> out;
	out.reserve(threads_.size());
	for (const auto &entry : threads_)
	{
		debug::ThreadInfo info;
		info.tid = entry.first;
		info.state = threadStateName(entry.second->state);
		info.pc = entry.second->next_pc.value();
		out.push_back(std::move(info));
	}
	return out;
}

} // namespace duckemu::runtime::threads
