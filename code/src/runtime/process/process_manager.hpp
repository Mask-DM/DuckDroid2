// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/observer/semantic/svc_event.hpp"
#include "runtime/threads/pending_syscall.hpp"
#include "runtime/threads/signal_state.hpp"
#include "runtime/threads/thread_system.hpp"

namespace duckemu::runtime::threads
{
class ThreadScheduler;
}

namespace duckemu::runtime::process
{

struct ExecOperation;

struct Child
{
	ProcessManager *parent = nullptr;
	uint32_t pid = 0;
	bool forked = false;
	bool finished = false;
	bool stopping = false;
	bool reaped = false;
	bool stopped = false;
	bool stop_reported = false;
	bool trace_exec = false;
	uint32_t tracer_pid = 0;
	int32_t status = 0;
	std::condition_variable resume_cv;
	std::optional<Error> error;
	std::mutex mutex;

	std::unique_ptr<RuntimeInstance> instance;
	std::shared_ptr<process::Context> context;
	RuntimeInstance *exec_image = nullptr;
	std::vector<std::unique_ptr<RuntimeInstance> > exec_images;
	std::thread worker;
	std::vector<std::thread> exec_workers;
	std::string trace_base_path;
	std::vector<std::string> trace_paths;
	uint64_t exec_sequence = 0;

	~Child();
};

class ChildWait;
class SignalSuspendOp;

class ProcessManager
{
    public:
	explicit ProcessManager(RuntimeInstance &owner);
	~ProcessManager();

	int64_t clone(threads::RuntimeThread &parent, const threads::CloneRequest &request);
	int64_t exec(threads::RuntimeThread &thread, const threads::ExecRequest &request, vfs::VirtualFileSystem &files);
	int64_t wait(threads::RuntimeThread &thread, const threads::WaitRequest &request);
	std::optional<int64_t> signalChild(const GuestSignalSource &source, uint32_t signal);
	int64_t suspend(threads::RuntimeThread &thread, uint64_t signal_mask);
	int64_t signalAction(uint32_t signal, const threads::SignalAction *action, threads::SignalAction &previous);
	[[nodiscard]] bool ignoresSignal(uint32_t signal) const;
	[[nodiscard]] threads::SignalAction signalActionForDelivery(uint32_t signal);
	int64_t ptrace(threads::RuntimeThread &thread, const threads::PtraceRequest &request);
	[[nodiscard]] std::vector<RuntimeInstance::ProcessInfo> snapshot() const;
	[[nodiscard]] uint32_t allocateThreadId();
	// Share the task ID namespace, copy dispositions and leave pending
	// signals, children and waiters in the parent.
	void inheritForkState(const ProcessManager &source)
	{
		task_ids_ = source.task_ids_;
		signal_actions_ = source.signal_actions_;
	}

    private:
	friend class ChildWait;
	friend class SignalSuspendOp;
	threads::SignalAction *findSignalAction(uint32_t signal);
	std::optional<int64_t> completeWait(uint32_t tid, int64_t requested_pid, GuestVA status_address);
	std::optional<int64_t> interruptForChild(threads::RuntimeThread &thread, uint64_t signal_mask);
	void finishClone(const std::shared_ptr<Child> &child, const Result<RuntimeInstance::CallResult> &result);
	void finishExec(const std::shared_ptr<Child> &child, const std::shared_ptr<ExecOperation> &operation,
		const Result<RuntimeInstance::CallResult> &result);
	void complete(const std::shared_ptr<Child> &child, int32_t status, std::optional<Error> error);
	void pauseAtExec(const std::shared_ptr<Child> &child, RuntimeInstance &image);
	void notify(const std::shared_ptr<Child> &child);
	void stopChild(const std::shared_ptr<Child> &child);
	void releaseChildImages(const std::shared_ptr<Child> &child);
	Result<void> writeStatus(const std::shared_ptr<Child> &child, GuestVA address);

	RuntimeInstance &owner_;
	std::map<uint32_t, std::shared_ptr<Child> > children_;
	std::shared_ptr<Child> exec_child_;
	// Access is serialized by the owning scheduler execution lock.
	std::vector<threads::RuntimeThread *> suspend_waiters_;
	std::vector<threads::RuntimeThread *> waiters_;
	struct TaskIds;
	std::shared_ptr<TaskIds> task_ids_;
	std::array<threads::SignalAction, threads::kSignalCount> signal_actions_{};
	bool child_signal_pending_ = false;
};

} // namespace duckemu::runtime::process
