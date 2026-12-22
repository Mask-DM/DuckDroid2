// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cassert>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>

namespace duckemu::runtime::threads
{

// One guest CPU per fork/exec family. Every non-recursive acquisition, including
// a returning owner, joins the back of the queue. No ticket exists while a
// thread is asleep in a guest syscall or before its host thread starts.
class ExecutionMutex final
{
    public:
	void lock()
	{
		const auto self = std::this_thread::get_id();
		std::unique_lock lock(mutex_);
		if (owner_ == self)
		{
			++depth_;
			return;
		}
		const auto ticket = next_++;
		ready_.wait(lock, [this, ticket] { return serving_ == ticket; });
		owner_ = self;
		depth_ = 1;
	}

	void unlock()
	{
		std::unique_lock lock(mutex_);
		assert(owner_ == std::this_thread::get_id() && depth_ != 0);
		if (--depth_ != 0) return;
		owner_ = {};
		if (++serving_ == next_) return;

		// A shared condition variable may choose a later ticket on notify_one.
		lock.unlock();
		ready_.notify_all();
	}

	// Called only by the execution lock owner immediately before guest
	// execution. Lock acquisitions for host bookkeeping are not CPU turns.
	// Thread IDs may overlap across forked processes and may be reused.
	bool beginGuestSlice(uint64_t &last_turn)
	{
		assert(owner_ == std::this_thread::get_id() && depth_ != 0);
		if (last_turn && last_turn == guest_turn_) return false;
		last_turn = ++guest_turn_;
		return true;
	}

	uint64_t waiting() const
	{
		std::lock_guard lock(mutex_);
		return next_ - serving_ - (depth_ != 0);
	}

    private:
	mutable std::mutex mutex_;
	std::condition_variable ready_;
	std::thread::id owner_;
	uint64_t next_ = 0;
	uint64_t serving_ = 0;
	uint64_t depth_ = 0;
	uint64_t guest_turn_ = 0;
};

} // namespace duckemu::runtime::threads
