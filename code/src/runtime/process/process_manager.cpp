// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/process/process_manager.hpp"
#include "runtime/instance/runtime_instance_impl.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <utility>

#include "common/log/logger.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/clone/clone_flags.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/scheduler.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::process
{
namespace
{

constexpr int32_t kPtraceEventExec = 4;
constexpr uint64_t kPtraceOptionTraceExec = uint64_t{ 1 } << kPtraceEventExec;
constexpr int32_t kTrapStop = (5 << 8) | 0x7f; // SIGTRAP in Linux wait status

int32_t exitStatus(int32_t code, uint32_t signal = 0)
{
	return signal ? static_cast<int32_t>(signal & 0x7f) : (code & 0xff) << 8;
}

std::string childTracePath(const RuntimeConfig &config, const std::string &base,
	std::string_view operation, uint32_t pid, uint64_t sequence = 1)
{
	if (!base.empty())
	{
		return base + "." + std::string(operation) + "-" + std::to_string(pid) +
			(sequence > 1 ? "." + std::to_string(sequence) : "");
	}
	// Metadata monitoring alone must not enable an implicit raw syscall log.
	if (config.monitor) return {};
	static std::atomic<uint64_t> next_trace = 0;
	return "/tmp/duckemu_process_" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count()) +
		"-" + std::to_string(++next_trace) + "." + std::string(operation) + "-" + std::to_string(pid) + ".log";
}

int64_t fileError(const Error &error)
{
	if (error.code == ErrorCode::NotFound)
	{
		return svc::kError(svc::kEnoent);
	}
	if (error.code == ErrorCode::PermissionDenied)
	{
		return svc::kError(svc::kEacces);
	}
	return svc::kError(svc::kEinval);
}

} // namespace

constexpr uint64_t kSigchldMask = threads::signalBit(threads::kChildSignalNumber);

void joinExecWorkers(Child &child)
{
	std::vector<std::thread> workers;
	{
		std::lock_guard lock(child.mutex);
		workers.swap(child.exec_workers);
	}
	for (auto &worker : workers) worker.join();
}

void joinChild(Child &child)
{
	if (child.worker.joinable())
	{
		child.worker.join();
	}
	joinExecWorkers(child);
}

Child::~Child()
{
	joinChild(*this);
}

class SignalSuspendOp final : public threads::PendingSyscall
{
    public:
	SignalSuspendOp(ProcessManager *manager, threads::RuntimeThread *thread, uint64_t signal_mask)
		: manager_(manager)
		, thread_(thread)
		, mask_(signal_mask)
	{
	}

	std::optional<int64_t> complete(threads::WakeReason reason) override
	{
		if (reason != threads::WakeReason::ProcessStateChanged)
		{
			return std::nullopt;
		}
		return manager_->interruptForChild(*thread_, mask_);
	}

    private:
	ProcessManager *manager_;
	threads::RuntimeThread *thread_;
	uint64_t mask_;
};

struct ExecOperation
{
	threads::RuntimeThread *thread;
	RuntimeInstance *image;
	std::string host_path;
	std::vector<std::string> arguments;
	std::vector<std::string> environment;
	std::optional<int64_t> failure;
	bool entry_started = false;
};

class ExecWait final : public threads::PendingSyscall
{
    public:
	explicit ExecWait(std::shared_ptr<ExecOperation> operation)
		: operation_(std::move(operation))
	{
	}

	std::optional<int64_t> complete(threads::WakeReason reason) override
	{
		return reason == threads::WakeReason::ProcessStateChanged ? operation_->failure : std::nullopt;
	}

    private:
	std::shared_ptr<ExecOperation> operation_;
};

class ChildWait final : public threads::PendingSyscall
{
    public:
	ChildWait(ProcessManager *manager, uint32_t tid, int64_t requested_pid, GuestVA status_address)
		: manager_(manager)
		, tid_(tid)
		, requested_pid_(requested_pid)
		, status_address_(status_address)
	{
	}

	std::optional<int64_t> complete(threads::WakeReason reason) override
	{
		if (reason != threads::WakeReason::ProcessStateChanged)
		{
			return std::nullopt;
		}
		return manager_->completeWait(tid_, requested_pid_, status_address_);
	}

    private:
	ProcessManager *manager_;
	uint32_t tid_;
	int64_t requested_pid_;
	GuestVA status_address_;
};

// A process leader is also a thread. All schedulers in a process tree
// must therefore allocate from disjoint ranges, even after an exec.
// Do not recycle IDs while the tree can still expose their exit records.
struct ProcessManager::TaskIds
{
	static constexpr uint64_t kProcessBase = 10000;
	explicit TaskIds(const RuntimeConfig &config)
		: reserved{ config.pid, config.tid, config.parent_pid, config.process_group_id }
		, next_thread(uint64_t{ config.tid } + 1)
		, next_process(std::max(kProcessBase, uint64_t{ config.pid } + 1))
	{
	}

	uint32_t allocate(bool thread)
	{
		std::lock_guard lock(mutex);
		for (;;)
		{
			auto &next = thread && next_thread < kProcessBase ? next_thread : next_process;
			if (next > INT32_MAX) return 0;
			const auto id = static_cast<uint32_t>(next++);
			if (std::find(reserved.begin(), reserved.end(), id) == reserved.end()) return id;
		}
	}

	std::mutex mutex;
	const std::array<uint32_t, 4> reserved;
	uint64_t next_thread;
	uint64_t next_process;
};

uint32_t ProcessManager::allocateThreadId()
{
	return task_ids_->allocate(true);
}

ProcessManager::ProcessManager(RuntimeInstance &owner)
	: owner_(owner)
	, task_ids_(std::make_shared<TaskIds>(owner.impl_->config))
{
}

ProcessManager::~ProcessManager()
{
	owner_.impl_->scheduler->requestStop();
	{
		auto execution = owner_.impl_->scheduler->lockExecution();
		suspend_waiters_.clear();
		waiters_.clear();
	}
	for (const auto &[pid, child] : children_)
	{
		(void)pid;
		stopChild(child);
	}
	if (exec_child_ != nullptr)
	{
		stopChild(exec_child_);
	}
	for (const auto &[pid, child] : children_)
	{
		(void)pid;
		joinChild(*child);
	}
	if (exec_child_ != nullptr)
	{
		joinChild(*exec_child_);
	}
	owner_.impl_->scheduler->stop();
}

std::optional<int64_t> ProcessManager::signalChild(const GuestSignalSource &source, uint32_t signal)
{
	if (!source.target_pid || (signal != 0 && signal != threads::kKillSignalNumber)) return std::nullopt;
	const auto it = children_.find(*source.target_pid);
	if (it == children_.end()) return std::nullopt;
	auto &child = *it->second;
	std::lock_guard lock(child.mutex);
	if (child.reaped) return svc::kError(svc::kEsrch);
	// An unreaped zombie still has a PID. Its exit status is final.
	if (signal == 0 || child.finished || child.stopping) return 0;

	auto &scheduler = *child.instance->impl_->scheduler;
	if (scheduler.stopping() || (child.exec_image && child.exec_image->impl_->scheduler->stopping())) return 0;
	// Fork and exec images share the execution lock. Stop the original
	// scheduler, which cancels its replacement images, and release a
	// possible exec stop. Only finishClone publishes the wait status.
	child.stopping = true;
	child.stopped = false;
	// A kill returning zero can also be a probe or refer to a zombie.
	// Record the transition only when stopping a live child.
	const auto &parent = *owner_.impl_;
	if (parent.config.monitor)
		parent.config.monitor->record(parent.monitor_image, source.sender_pid, source.sender_tid,
			"process", "child_signal", "stopping", signal, *source.target_pid);
	scheduler.terminateBySignal(signal, source);
	child.resume_cv.notify_all();
	return 0;
}

void ProcessManager::stopChild(const std::shared_ptr<Child> &child)
{
	std::lock_guard<std::mutex> lock(child->mutex);
	if (child->stopping)
	{
		return;
	}
	child->stopping = true;
	if (child->instance != nullptr)
	{
		child->instance->impl_->scheduler->requestStop();
	}
	for (const auto &image : child->exec_images)
	{
		image->impl_->scheduler->requestStop();
	}
	child->resume_cv.notify_all();
}

void ProcessManager::releaseChildImages(const std::shared_ptr<Child> &child)
{
	stopChild(child);
	joinExecWorkers(*child);
	std::unique_ptr<RuntimeInstance> original_image;
	std::vector<std::unique_ptr<RuntimeInstance> > exec_images;
	{
		std::lock_guard<std::mutex> lock(child->mutex);
		child->exec_image = nullptr;
		child->context.reset();
		original_image = std::move(child->instance);
		exec_images = std::move(child->exec_images);
	}
}

std::vector<RuntimeInstance::ProcessInfo> ProcessManager::snapshot() const
{
	auto execution = owner_.impl_->scheduler->lockExecution();
	std::vector<RuntimeInstance::ProcessInfo> result;
	for (const auto &[pid, child] : children_)
	{
		std::lock_guard<std::mutex> lock(child->mutex);
		RuntimeInstance::ProcessInfo info;
		info.pid = pid;
		info.state = child->finished ? "exited" : child->stopped ? "stopped" : "running";
		info.status = child->status;
		info.reaped = child->reaped;
		info.error = child->error.has_value() ? child->error->message : std::string();
		info.trace_paths = child->trace_paths;
		info.retained_images = (child->instance ? 1u : 0u) + child->exec_images.size();
		info.joinable_workers = (child->worker.joinable() ? 1u : 0u) + child->exec_workers.size();
		result.push_back(std::move(info));
	}
	if (exec_child_ != nullptr)
	{
		std::lock_guard<std::mutex> lock(exec_child_->mutex);
		RuntimeInstance::ProcessInfo info;
		info.pid = exec_child_->pid;
		info.state = exec_child_->finished ? "exited" : exec_child_->stopped ? "stopped" : "running";
		info.status = exec_child_->status;
		info.error = exec_child_->error.has_value() ? exec_child_->error->message : std::string();
		info.trace_paths = exec_child_->trace_paths;
		info.retained_images = exec_child_->exec_images.size();
		info.joinable_workers = exec_child_->exec_workers.size();
		result.push_back(std::move(info));
	}
	return result;
}

int64_t ProcessManager::clone(threads::RuntimeThread &parent, const threads::CloneRequest &request)
{
	if ((request.flags & 0xff) != 17)
	{
		DUCKEMU_ERROR("clone unsupported: only SIGCHLD process exit notification is implemented");
		return svc::kError(svc::kEnosys);
	}
	if (!request.stack_top.is_null())
	{
		DUCKEMU_ERROR("clone unsupported: a separate process stack is not implemented");
		return svc::kError(svc::kEnosys);
	}
	if (parent.nested_call_depth != 0 || parent.host_signal_continuation)
	{
		DUCKEMU_ERROR("clone unsupported: the caller has a host-owned continuation");
		return svc::kError(svc::kEnosys);
	}
	const uint32_t pid = task_ids_->allocate(false);
	if (pid == 0) return svc::kError(svc::kEagain);
	using namespace threads::clone_flags;
	const auto &config = owner_.impl_->config;
	auto trace_path = childTracePath(config, config.trace_path, "fork", pid);
	auto cloned = owner_.createProcessClone(parent, pid, trace_path);
	if (!cloned.ok())
	{
		const Error &error = cloned.error();
		const std::string_view category = to_string(error.code);
		DUCKEMU_ERROR("clone pid=%u failed (%.*s): %s", pid,
			static_cast<int>(category.size()), category.data(), error.message.c_str());
		if (error.code == ErrorCode::Unsupported)
		{
			return svc::kError(svc::kEnosys);
		}
		return svc::kError(error.code == ErrorCode::OutOfMemory ? svc::kEnomem : svc::kEio);
	}
	auto child = std::make_shared<Child>();
	child->parent = this;
	child->pid = pid;
	child->forked = true;
	child->instance = std::move(cloned).value().instance;
	child->context = std::move(cloned).value().context;
	child->instance->impl_->process_identity = child;
	children_.emplace(pid, child);
	child->instance->impl_->scheduler->inheritExecution(*owner_.impl_->scheduler);
	if (request.flags & kCloneParentSetTid)
	{
		owner_.impl_->scheduler->storeTid(request.parent_tid, pid);
	}
	if (request.flags & kCloneChildSetTid)
	{
		child->instance->impl_->scheduler->storeTid(request.child_tid, pid);
	}
	if ((request.flags & kCloneChildClearTid) != 0)
	{
		child->instance->impl_->scheduler->setMainClearChildTid(request.child_tid);
	}
	child->trace_base_path = trace_path;
	if (!trace_path.empty()) child->trace_paths.push_back(std::move(trace_path));
	if (config.monitor)
	{
		config.monitor->record(owner_.impl_->monitor_image, config.pid, parent.tid, "process", "fork",
			"created", pid, child->instance->impl_->monitor_image);
	}
	child->worker = std::thread([this, child] {
		finishClone(child, child->instance->resumeProcessClone(child->context));
	});
	return pid;
}

int64_t ProcessManager::exec(threads::RuntimeThread &thread, const threads::ExecRequest &request,
	vfs::VirtualFileSystem &files)
{
	if (request.path.empty() || request.arguments.empty())
	{
		return svc::kError(svc::kEinval);
	}
	if (auto allowed = files.access(-100, request.path, vfs::kAccessExecute); !allowed.ok())
	{
		return fileError(allowed.error());
	}
	std::string canonical_guest_path;
	auto host_path = files.resolveHostExecutable(request.path, &canonical_guest_path);
	if (!host_path.ok())
	{
		return fileError(host_path.error());
	}

	auto child = owner_.impl_->process_identity.lock();
	const bool new_identity = child == nullptr;
	if (new_identity)
	{
		child = std::make_shared<Child>();
		child->parent = this;
		child->pid = owner_.impl_->config.pid;
		child->tracer_pid = owner_.impl_->tracer_pid.load();
		child->trace_base_path = owner_.impl_->config.trace_path;
	}
	RuntimeConfig config = owner_.impl_->config;
	config.pid = child->pid;
	config.tid = child->pid;
	config.process_group_id = config.process_group_id == 0 ? child->pid : config.process_group_id;
	config.device.process_name = request.arguments[0];
	config.device.executable_path = std::move(canonical_guest_path);
	if (!config.exec_linker_config.empty()) config.linker_config = config.exec_linker_config;
	config.run_module_initializers = true;
	config.record_initial_svc_events = false;
	{
		std::lock_guard<std::mutex> lock(child->mutex);
		if (child->finished || child->stopping)
		{
			return svc::kError(svc::kEchild);
		}
		const uint64_t sequence = ++child->exec_sequence;
		config.trace_path = childTracePath(config, child->trace_base_path, "exec", child->pid, sequence);
	}
	auto created = RuntimeInstance::create(config);
	if (!created.ok())
	{
		const Error &error = created.error();
		const std::string_view category = to_string(error.code);
		DUCKEMU_ERROR("execve %s failed (%.*s): %s", request.path.c_str(),
			static_cast<int>(category.size()), category.data(), error.message.c_str());
		if (error.code == ErrorCode::Unsupported)
		{
			return svc::kError(svc::kEnosys);
		}
		return svc::kError(error.code == ErrorCode::OutOfMemory ? svc::kEnomem : svc::kEio);
	}
	auto image = std::move(created).value();
	image->impl_->process_manager->task_ids_ = task_ids_;
	image->impl_->exec_filename = request.path;
	const size_t basename = request.path.find_last_of('/');
	image->impl_->scheduler->setMainComm(std::string_view(request.path).substr(
		basename == std::string::npos ? 0 : basename + 1));
	image->impl_->clock = owner_.impl_->clock;
	image->impl_->scheduler->inheritExecState(thread);
	// Only SIG_IGN survives exec. Handler addresses, flags and action masks
	// belong to the old image, even for a signal that stays ignored.
	auto &actions = image->impl_->process_manager->signal_actions_;
	for (size_t i = 0; i < actions.size(); ++i)
	{
		if (signal_actions_[i].handler == 1) actions[i].handler = 1;
	}
	image->impl_->process_identity = child;
	image->impl_->files->inheritDescriptors(files, true);
	auto operation = std::make_shared<ExecOperation>(ExecOperation{
		&thread, image.get(), std::move(host_path).value(), request.arguments, request.environment, std::nullopt });
	if (auto parked = owner_.impl_->scheduler->parkThread(thread,
		std::make_unique<ExecWait>(operation), 0); parked != 0)
	{
		return parked;
	}
	if (new_identity)
	{
		exec_child_ = child;
		owner_.impl_->process_identity = child;
	}
	std::lock_guard<std::mutex> lock(child->mutex);
	if (child->stopping)
	{
		return 0;
	}
	image->impl_->scheduler->inheritExecution(*owner_.impl_->scheduler);
	image->impl_->tracer_pid.store(child->tracer_pid);
	if (!config.trace_path.empty()) child->trace_paths.push_back(config.trace_path);
	child->exec_images.push_back(std::move(image));
	if (config.monitor)
		config.monitor->record(owner_.impl_->monitor_image, config.pid, thread.tid, "process", "exec",
			"preparing", child->pid, operation->image->impl_->monitor_image);
	child->exec_workers.emplace_back([this, child, operation] {
		finishExec(child, operation, operation->image->startExecutable(operation->host_path,
			operation->arguments, operation->environment, [this, child, operation] {
				threads::ThreadScheduler::ExecSignals signals;
				{
					auto &scheduler = *owner_.impl_->scheduler;
					auto execution = scheduler.lockExecution();
					if (scheduler.stopping())
					{
						operation->image->impl_->scheduler->requestStop();
						return;
					}
					// The old image remains allocated for joining. Only after
					// successful exec may its descriptor references be dropped.
					owner_.impl_->files->releaseDescriptors();
					signals = scheduler.completeExec(*operation->thread);
					operation->entry_started = true;
					const auto &source = *owner_.impl_;
					if (source.config.monitor)
					{
						source.config.monitor->record(source.monitor_image, source.config.pid, operation->thread->tid,
							"process", "exec", "ready", child->pid, operation->image->impl_->monitor_image);
					}
				}
				operation->image->impl_->scheduler->inheritExecSignals(std::move(signals));
				pauseAtExec(child, *operation->image);
			}));
	});
	return 0;
}

void ProcessManager::pauseAtExec(const std::shared_ptr<Child> &child, RuntimeInstance &image)
{
	std::unique_lock<std::mutex> lock(child->mutex);
	child->exec_image = &image;
	image.impl_->tracer_pid.store(child->tracer_pid);
	if (child->tracer_pid == 0 || child->stopping)
	{
		return;
	}
	child->stopped = true;
	child->stop_reported = false;
	// The event tag belongs to wait status. SIGCHLD still carries SIGTRAP.
	child->status = kTrapStop | (child->trace_exec ? kPtraceEventExec << 16 : 0);
	image.impl_->ptrace_stopped.store(true);
	lock.unlock();
	notify(child);
	lock.lock();
	child->resume_cv.wait(lock, [&child] {
		return child->stopping || !child->stopped || child->tracer_pid == 0;
	});
	image.impl_->ptrace_stopped.store(false);
}

void ProcessManager::notify(const std::shared_ptr<Child> &child)
{
	// A nested exec keeps the parent's Child record. Its completion belongs
	// to the parent's wait queue, not to the short-lived exec instance.
	if (child->parent != this)
	{
		child->parent->notify(child);
		return;
	}
	auto execution = owner_.impl_->scheduler->lockExecution();
	if (owner_.impl_->scheduler->stopping())
	{
		return;
	}
	const auto &action = signal_actions_[threads::kChildSignalNumber - 1];
	bool send = action.handler != 1;
	{
		std::lock_guard lock(child->mutex);
		// pauseAtExec released the child lock to acquire the family lock.
		// A concurrent kill or continue may have cancelled the stop.
		if (!child->finished && !child->stopped) return;
		if (!child->finished && (action.flags & threads::kSaNoChildStop)) send = false;
	}
	if (send) child_signal_pending_ = true;
	for (auto it = waiters_.begin(); it != waiters_.end();)
	{
		if (owner_.impl_->scheduler->wakeThread(**it, threads::WakeReason::ProcessStateChanged))
		{
			it = waiters_.erase(it);
		}
		else
		{
			++it;
		}
	}
	// wait4 must also wake when an ignored exit leaves no waitable child.
	if (!send) return;
	for (auto it = suspend_waiters_.begin(); it != suspend_waiters_.end();)
	{
		if (owner_.impl_->scheduler->wakeThread(**it, threads::WakeReason::ProcessStateChanged))
		{
			it = suspend_waiters_.erase(it);
		}
		else
		{
			++it;
		}
	}
	if (child_signal_pending_)
	{
		threads::PendingSignal signal;
		signal.number = threads::kChildSignalNumber;
		signal.sender_pid = child->pid;
		signal.sender_uid = owner_.impl_->config.device.uid;
		{
			std::lock_guard lock(child->mutex);
			const int32_t fatal = child->finished ? child->status & 0x7f : 0;
			signal.code = fatal ? 2 : (child->finished ? 1 : 4); // CLD_KILLED, CLD_EXITED, CLD_TRAPPED
			signal.status = fatal ? fatal : (child->status >> 8) & 0xff;
		}
		child_signal_pending_ = !owner_.impl_->scheduler->queueChildSignal(signal) && action.handler > 1;
	}
}

int64_t ProcessManager::ptrace(threads::RuntimeThread &, const threads::PtraceRequest &request)
{
	constexpr uint64_t kTraceMe = 0;
	constexpr uint64_t kCont = 7;
	constexpr uint64_t kDetach = 17;
	constexpr uint64_t kSetOptions = 0x4200;
	if (request.request == kTraceMe)
	{
		if (request.pid != 0 || owner_.impl_->tracer_pid.load() != 0)
		{
			return svc::kError(svc::kEperm);
		}
		const uint32_t parent = owner_.impl_->config.parent_pid;
		if (parent == 0)
		{
			return svc::kError(svc::kEperm);
		}
		owner_.impl_->tracer_pid.store(parent);
		if (auto identity = owner_.impl_->process_identity.lock(); identity != nullptr)
		{
			std::lock_guard<std::mutex> lock(identity->mutex);
			identity->tracer_pid = parent;
		}
		return 0;
	}
	auto found = children_.find(request.pid);
	if (found == children_.end())
	{
		return svc::kError(svc::kEsrch);
	}
	const std::shared_ptr<Child> &child = found->second;
	std::lock_guard<std::mutex> lock(child->mutex);
	if (child->tracer_pid != owner_.impl_->config.pid || child->finished)
	{
		return svc::kError(svc::kEsrch);
	}
	switch (request.request)
	{
	case kSetOptions:
		if (!child->stopped) return svc::kError(svc::kEsrch);
		if ((request.data & ~kPtraceOptionTraceExec) != 0)
		{
			return svc::kError(svc::kEinval);
		}
		// Options replace the previous set and survive image replacement.
		child->trace_exec = (request.data & kPtraceOptionTraceExec) != 0;
		return 0;
	case kCont:
	case kDetach:
		child->stopped = false;
		child->stop_reported = false;
		if (request.request == kDetach)
		{
			child->tracer_pid = 0;
			child->trace_exec = false;
			if (child->instance != nullptr)
			{
				child->instance->impl_->tracer_pid.store(0);
			}
			if (child->exec_image != nullptr)
			{
				child->exec_image->impl_->tracer_pid.store(0);
				child->exec_image->impl_->ptrace_stopped.store(false);
			}
		}
		child->resume_cv.notify_all();
		return 0;
	default:
		return svc::kError(svc::kEnosys);
	}
}

void ProcessManager::finishClone(const std::shared_ptr<Child> &child,
	const Result<RuntimeInstance::CallResult> &result)
{
	releaseChildImages(child);
	if (!result.ok())
	{
		complete(child, exitStatus(127), result.error());
		return;
	}
	if (!result.value().exit_code.has_value())
	{
		complete(child, exitStatus(127), Error{ ErrorCode::Unsupported, "fork child returned without an exit status" });
		return;
	}
	complete(child, exitStatus(*result.value().exit_code, result.value().termination_signal), std::nullopt);
}

void ProcessManager::finishExec(const std::shared_ptr<Child> &child,
	const std::shared_ptr<ExecOperation> &operation, const Result<RuntimeInstance::CallResult> &result)
{
	// Drop inherited descriptors before notifying the previous image.
	// Release the execution lock before destroying a rejected candidate.
	{
		auto &image = *operation->image->impl_;
		image.scheduler->requestStop();
		auto retiring = image.scheduler->lockExecution();
		image.files->releaseDescriptors();
	}
	const bool rejected = !result.ok() && !operation->entry_started;
	if (rejected)
	{
		const auto &source = *owner_.impl_;
		if (source.config.monitor)
			source.config.monitor->record(source.monitor_image, source.config.pid, operation->thread->tid,
				"process", "exec", "rejected", child->pid, operation->image->impl_->monitor_image);
		// The candidate never became the active image. Destroy it outside
		// both locks before the caller can retry, keeping only trace history.
		std::unique_ptr<RuntimeInstance> retired;
		{
			std::lock_guard lock(child->mutex);
			auto &images = child->exec_images;
			auto candidate = std::find_if(images.begin(), images.end(),
				[&](const auto &item) { return item.get() == operation->image; });
			if (candidate != images.end())
			{
				retired = std::move(*candidate);
				images.erase(candidate);
				operation->image = nullptr;
			}
		}
	}
	auto &scheduler = *owner_.impl_->scheduler;
	auto execution = scheduler.lockExecution();
	if (scheduler.stopping())
	{
		return;
	}
	if (rejected)
	{
		switch (result.error().code)
		{
		case ErrorCode::OutOfMemory:
			operation->failure = svc::kError(svc::kEnomem);
			break;
		case ErrorCode::NotFound:
			operation->failure = svc::kError(svc::kEnoent);
			break;
		case ErrorCode::InvalidArgument:
		case ErrorCode::Unsupported:
			operation->failure = svc::kError(svc::kEnoexec);
			break;
		default:
			operation->failure = svc::kError(svc::kEio);
			break;
		}
		(void)scheduler.wakeThread(*operation->thread, threads::WakeReason::ProcessStateChanged);
		std::lock_guard lock(child->mutex);
		// The owner may already have claimed the workers during shutdown.
		auto &workers = child->exec_workers;
		auto self = std::find_if(workers.begin(), workers.end(),
			[](const auto &worker) { return worker.get_id() == std::this_thread::get_id(); });
		if (self != workers.end())
		{
			scheduler.retireProcessWorker(std::move(*self));
			workers.erase(self);
		}
		return;
	}
	int32_t exit_code = 127;
	std::optional<Error> error;
	if (!result.ok())
	{
		error = result.error();
	}
	else if (result.value().exit_code.has_value())
	{
		exit_code = result.value().exit_code.value();
	}
	else
	{
		error = Error{ ErrorCode::Unsupported, "executable returned without an exit status" };
	}
	if (error.has_value())
	{
		DUCKEMU_ERROR("exec image %s failed before exit: %s", operation->host_path.c_str(), error->message.c_str());
		std::lock_guard<std::mutex> lock(child->mutex);
		child->error = std::move(error);
	}
	const auto signal = result.ok() ? result.value().termination_signal : 0;
	if (!child->forked && child->parent == this)
	{
		complete(child, exitStatus(exit_code, signal), std::nullopt);
	}
	if (signal)
	{
		auto source = result.value().guest_signal_source;
		if (source) source->via_exec = true;
		scheduler.terminateBySignal(signal, source);
	}
	else scheduler.exitGroup(*operation->thread, exit_code);
}

void ProcessManager::complete(const std::shared_ptr<Child> &child, int32_t status, std::optional<Error> error)
{
	// Publish exit and the parent's disposition decision together. A wait4
	// racing the notification must not observe an auto-reaped zombie.
	auto execution = owner_.impl_->scheduler->lockExecution();
	{
		std::lock_guard<std::mutex> lock(child->mutex);
		if (child->finished)
		{
			return;
		}
		child->status = status;
		if (error.has_value())
		{
			child->error = std::move(error);
		}
		child->finished = true;
		child->stopped = false;
		const auto &action = signal_actions_[threads::kChildSignalNumber - 1];
		if (child->forked && !child->tracer_pid &&
			(action.handler == 1 || (action.flags & threads::kSaNoChildWait)))
			child->reaped = true;
		const auto &source = *owner_.impl_;
		if (child->forked && source.config.monitor)
		{
			// A runtime failure can synthesize wait status 127. Keep it distinct
			// from a guest that actually exited with that code.
			const auto signal = status & 0x7f;
			const auto result = child->error ? static_cast<int>(child->error->code) :
				signal ? signal : (status >> 8) & 0xff;
			source.config.monitor->record(source.monitor_image, source.config.pid, 0, "process", "child",
				child->error ? "failed" : signal ? "signaled" : "exited", result, child->pid);
		}
	}
	if (child->forked)
	{
		notify(child);
		auto &scheduler = *owner_.impl_->scheduler;
		// Keep the wait status independently of the host thread's lifetime.
		if (!scheduler.stopping()) scheduler.retireProcessWorker(std::move(child->worker));
	}
}

Result<void> ProcessManager::writeStatus(const std::shared_ptr<Child> &child, GuestVA address)
{
	if (address.value() == 0)
	{
		return {};
	}
	return owner_.impl_->memory.write(address, &child->status, sizeof(child->status));
}

threads::SignalAction *ProcessManager::findSignalAction(uint32_t signal)
{
	return signal > 0 && signal <= signal_actions_.size() ? &signal_actions_[signal - 1] : nullptr;
}

bool ProcessManager::ignoresSignal(uint32_t signal) const
{
	// SIG_KERNEL_IGNORE_MASK on arm64. Query without consuming SA_RESETHAND.
	const auto handler = signal_actions_[signal - 1].handler;
	return handler == 1 || (!handler &&
		(signal == threads::kChildSignalNumber || signal == 18 || signal == 23 || signal == 28));
}

threads::SignalAction ProcessManager::signalActionForDelivery(uint32_t signal)
{
	auto *action = findSignalAction(signal);
	if (action == nullptr)
	{
		return {};
	}
	const auto saved = *action;
	if (saved.handler > 1 && (saved.flags & threads::kSaResetHand) != 0)
	{
		action->handler = 0;
	}
	return saved;
}

int64_t ProcessManager::signalAction(uint32_t signal, const threads::SignalAction *next,
	threads::SignalAction &previous)
{
	auto *action = findSignalAction(signal);
	if (!action || (next && (threads::signalBit(signal) & threads::kUnblockableSignals)))
		return svc::kError(svc::kEinval);
	previous = *action;
	if (!next) return 0;

	// The child notification continuation is a one-argument handler. Do
	// not claim to provide a ucontext, restorer or alternate signal frame.
	if (signal == threads::kChildSignalNumber && next->handler > 1 &&
		(next->flags & (threads::kSaSigInfo | threads::kSaRestorer | threads::kSaOnStack)))
		return svc::kError(svc::kEnosys);
	*action = *next;
	// do_sigaction flushes already pending signals even if they are blocked.
	if (ignoresSignal(signal))
	{
		owner_.impl_->scheduler->discardPendingSignal(signal);
		if (signal == threads::kChildSignalNumber) child_signal_pending_ = false;
	}
	return 0;
}

std::optional<int64_t> ProcessManager::interruptForChild(threads::RuntimeThread &thread, uint64_t signal_mask)
{
	const auto handler = signal_actions_[threads::kChildSignalNumber - 1].handler;
	if ((signal_mask & kSigchldMask) != 0 || handler <= 1)
	{
		return std::nullopt;
	}
	const bool queued = owner_.impl_->scheduler->takePendingChildSignal();
	if (!queued && !child_signal_pending_)
	{
		return std::nullopt;
	}
	child_signal_pending_ = false;
	const auto action = signalActionForDelivery(threads::kChildSignalNumber);
	thread.pending_signal_handler = GuestVA{ action.handler };
	thread.blocked_signals = signal_mask | action.mask;
	if (!(action.flags & threads::kSaNoDefer)) thread.blocked_signals |= kSigchldMask;
	return svc::kError(svc::kEintr);
}

int64_t ProcessManager::suspend(threads::RuntimeThread &thread, uint64_t signal_mask)
{
	suspend_waiters_.push_back(&thread);
	const int64_t parked = owner_.impl_->scheduler->parkThread(thread,
		std::make_unique<SignalSuspendOp>(this, &thread, signal_mask), 0);
	if (parked != 0)
	{
		suspend_waiters_.erase(std::remove(suspend_waiters_.begin(), suspend_waiters_.end(), &thread),
			suspend_waiters_.end());
		return parked;
	}
	thread.saved_suspend_mask = thread.blocked_signals;
	owner_.impl_->scheduler->setSignalMask(thread, signal_mask);
	if (owner_.impl_->scheduler->wakeThread(thread, threads::WakeReason::ProcessStateChanged))
	{
		suspend_waiters_.erase(std::remove(suspend_waiters_.begin(), suspend_waiters_.end(), &thread),
			suspend_waiters_.end());
	}
	return 0;
}

std::optional<int64_t> ProcessManager::completeWait(uint32_t tid, int64_t requested_pid, GuestVA status_address)
{
	bool matched = false;
	for (const auto &[pid, child] : children_)
	{
		if (requested_pid > 0 && static_cast<int64_t>(pid) != requested_pid)
		{
			continue;
		}
		std::lock_guard<std::mutex> lock(child->mutex);
		if (child->reaped)
		{
			continue;
		}
		matched = true;
		if (!child->finished && (!child->stopped || child->stop_reported))
		{
			continue;
		}
		if (auto written = writeStatus(child, status_address); !written.ok())
		{
			return svc::kError(svc::kEfault);
		}
		const auto &source = *owner_.impl_;
		if (!status_address.is_null() && source.config.monitor)
		{
			source.config.monitor->record(source.monitor_image, source.config.pid, tid, "process", "wait4",
				child->finished ? "reaped" : "stopped", child->status, pid);
		}
		if (child->finished)
		{
			child->reaped = true;
		}
		else
		{
			child->stop_reported = true;
		}
		return pid;
	}
	if (!matched)
	{
		return svc::kError(svc::kEchild);
	}
	return std::nullopt;
}

int64_t ProcessManager::wait(threads::RuntimeThread &thread, const threads::WaitRequest &request)
{
	if (request.rusage_address.value() != 0 || (request.options & ~uint64_t{ 0xb }) != 0 || request.pid < -1)
	{
		return svc::kError(svc::kEinval);
	}
	if (auto completed = completeWait(thread.tid, request.pid, request.status_address); completed.has_value())
	{
		return completed.value();
	}
	if ((request.options & 1) != 0)
	{
		return 0;
	}
	if (std::find(waiters_.begin(), waiters_.end(), &thread) != waiters_.end())
	{
		return svc::kError(svc::kEagain);
	}
	waiters_.push_back(&thread);
	const int64_t parked = owner_.impl_->scheduler->parkThread(thread,
		std::make_unique<ChildWait>(this, thread.tid, request.pid, request.status_address), 0);
	if (parked != 0)
	{
		waiters_.erase(std::remove(waiters_.begin(), waiters_.end(), &thread), waiters_.end());
	}
	return parked;
}

} // namespace duckemu::runtime::process
