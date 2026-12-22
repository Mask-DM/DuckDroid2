// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <utility>

namespace duckemu::runtime::threads
{

enum class WakeReason : uint8_t
{
	FutexWoke = 0,
	TimerExpired,
	Signal,
	ThreadExited,
	// Some descriptor changed through a guest read/write; the waiter
	// re-evaluates readiness and reports a spurious wake by returning nullopt.
	PollWoke,
	// A child has a new wait status: an exit or a ptrace stop.
	ProcessStateChanged,
	// A shared pipe may have data or no remaining writers. Completion runs
	// only on the waiting scheduler, under its own execution lock.
	PipeReadable,
	FileLockChanged,
};

struct DeferredWakeToken
{
	std::atomic<bool> active{true};
};

// One pending operation owns this lease. Cancellation never waits for an
// in-flight notifier or takes the thread mutex (pending may be reset there).
class DeferredWakeRegistration
{
    public:
	DeferredWakeRegistration(std::shared_ptr<DeferredWakeToken> token, std::function<void()> callback)
		: token_(std::move(token)), callback_(std::move(callback))
	{
	}
	~DeferredWakeRegistration()
	{
		token_->active.store(false, std::memory_order_release);
	}
	DeferredWakeRegistration(const DeferredWakeRegistration &) = delete;
	DeferredWakeRegistration &operator=(const DeferredWakeRegistration &) = delete;
	[[nodiscard]] const std::function<void()> &callback() const { return callback_; }

    private:
	std::shared_ptr<DeferredWakeToken> token_;
	std::function<void()> callback_;
};

// A blocking syscall, created when the handler decides to sleep and attached
// to the RuntimeThread. The handler runs exactly once (decision 02 §3.1: no
// replay); completion produces the value written to x0 and, for some
// operations, the side effects of the syscall.
//
// complete() returns nullopt when the reason does not actually satisfy the
// operation (spurious wakeup); the thread keeps sleeping.
class PendingSyscall
{
    public:
	virtual ~PendingSyscall() = default;
	virtual std::optional<int64_t> complete(WakeReason reason) = 0;
	// A descriptor wake may change the nearest timer without satisfying the
	// wait. nullopt preserves the existing deadline, zero cancels it.
	[[nodiscard]] virtual std::optional<uint64_t> retryTimeoutUs() const { return std::nullopt; }
};

} // namespace duckemu::runtime::threads
