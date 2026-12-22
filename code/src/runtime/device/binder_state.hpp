// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace duckemu::runtime::device
{

// The driver's protocol numbers (linux/android/binder.h): _IOC(dir, size, type, nr).
constexpr uint64_t binderIoc(uint64_t direction, uint64_t size, char type, uint64_t number)
{
	return (direction << 30) | (size << 16) | (static_cast<uint64_t>(type) << 8) | number;
}

// Return protocol. The two transaction commands carry a binder_transaction_data
// (_IOR); the others are bare opcodes (_IO).
constexpr uint32_t kBrTransaction = static_cast<uint32_t>(binderIoc(2, 64, 'r', 2));
constexpr uint32_t kBrReply = static_cast<uint32_t>(binderIoc(2, 64, 'r', 3));
constexpr uint32_t kBrDeadReply = static_cast<uint32_t>(binderIoc(0, 0, 'r', 5));
constexpr uint32_t kBrTransactionComplete = static_cast<uint32_t>(binderIoc(0, 0, 'r', 6));
constexpr uint32_t kBrFailedReply = static_cast<uint32_t>(binderIoc(0, 0, 'r', 17));

// One binder entity per address space: the context manager, the work queued for
// each thread, the transactions a thread serves and the buffers in the driver's
// mmap region. It holds no memory or thread access of its own; the syscall
// handler copies the bytes and wakes threads through the callback a thread
// record carries.
//
// The world runs a single guest process that hosts the service manager and the
// services it asks for, so this driver departs from the kernel in three places:
//   * a process may transact with its own nodes and may call the context
//     manager it owns (upstream: "self transactions not allowed");
//   * a binder object a thread sends reaches a thread of the same process as a
//     local reference (BINDER_TYPE_BINDER, unchanged) instead of a handle with
//     BR_INCREFS/BR_ACQUIRE, so handle 0 is the only handle and the
//     reference-count commands have nothing to do;
//   * file descriptors in transaction data are passed through unchanged.
class BinderState
{
    public:
	explicit BinderState(std::function<void()> notify = {})
		: notify_(std::move(notify))
	{
	}

	// A return command queued for a thread: the BR_* opcode and its payload.
	struct Work
	{
		uint32_t command = 0;
		std::vector<uint8_t> payload;
	};

	// A transaction on its way to the thread that serves it.
	struct Delivery
	{
		Work work;             // the BR_TRANSACTION command that thread reads
		uint32_t from_tid = 0; // the thread waiting for the reply, 0 for a one-way call
	};

	struct Thread
	{
		bool entered = false;
		bool registered = false;
		bool waiting = false; // parked in a read
		std::deque<Work> todo;
		uint64_t generation = 0;
		// The threads whose synchronous transactions this one serves, innermost last.
		std::vector<uint32_t> serving;
		std::function<void()> wake;
	};

	// BINDER_SET_CONTEXT_MGR: the first caller becomes the context manager.
	bool becomeContextManager()
	{
		if (context_manager_)
		{
			return false;
		}
		context_manager_ = true;
		return true;
	}
	[[nodiscard]] bool hasContextManager() const { return context_manager_; }

	// The driver's buffer region, the mmap of /dev/binder. A second mapping is
	// refused while one is in place.
	bool mapBufferRegion(uint64_t base, uint64_t size)
	{
		if (region_size_ != 0)
		{
			return false;
		}
		region_size_ = size;
		free_.emplace(base, size);
		return true;
	}
	[[nodiscard]] bool hasBufferRegion() const { return region_size_ != 0; }

	// A buffer of `size` bytes inside the region, 8-byte aligned.
	std::optional<uint64_t> allocate(uint64_t size);
	// Gives a buffer back; false when the address is not one this driver handed out.
	bool release(uint64_t address);

	Thread &thread(uint32_t tid, std::function<void()> wake);
	// The looper that serves a transaction: one with nothing else to do, else
	// any looper, else none (the transaction waits for the next one).
	[[nodiscard]] std::optional<uint32_t> idleLooper() const;
	void deliver(std::optional<uint32_t> target, Delivery delivery);
	// Queues a return command; false when the thread is gone. A thread parked
	// in a read is woken.
	bool post(uint32_t tid, Work work);
	// Polling must not create a looper or take a command. A generation
	// identifies a new enqueue, including re-use of a thread after exit.
	struct Pending
	{
		const Work *work;
		uint64_t generation;
	};
	// Valid until the next queue mutation under the instance execution lock.
	[[nodiscard]] std::optional<Pending> pending(uint32_t tid) const;
	// The next return command of a thread: its own queue, then the transactions
	// waiting for a looper.
	std::optional<Work> take(uint32_t tid);
	void setWaiting(uint32_t tid, bool waiting);
	// The thread whose synchronous transaction a BC_REPLY answers.
	std::optional<uint32_t> popServed(uint32_t tid);
	// A thread is gone: every caller it was serving gets `failure`.
	void threadExited(uint32_t tid, const Work &failure);

    private:
	void wake(Thread &thread);
	[[nodiscard]] bool canTakeProcessWork(const Thread &thread) const
	{
		return (thread.entered || thread.registered) && thread.serving.empty() && !waiting_.empty();
	}

	std::function<void()> notify_;
	uint64_t next_generation_ = 0;
	uint64_t waiting_generation_ = 0;

	bool context_manager_ = false;
	uint64_t region_size_ = 0;
	std::map<uint64_t, uint64_t> free_;      // address -> size, by address
	std::map<uint64_t, uint64_t> allocated_; // address -> size
	std::map<uint32_t, Thread> threads_;
	std::deque<Delivery> waiting_; // transactions no looper has taken
};

inline std::optional<uint64_t> BinderState::allocate(uint64_t size)
{
	// An empty transaction still gets an address: libbinder frees the buffer it
	// was handed and refuses to free a null one.
	const uint64_t aligned = std::max<uint64_t>(sizeof(uint64_t), (size + 7) & ~uint64_t{ 7 });
	for (auto it = free_.begin(); it != free_.end(); ++it)
	{
		if (it->second < aligned)
		{
			continue;
		}
		const uint64_t address = it->first;
		const uint64_t rest = it->second - aligned;
		free_.erase(it);
		if (rest != 0)
		{
			free_.emplace(address + aligned, rest);
		}
		allocated_.emplace(address, aligned);
		return address;
	}
	return std::nullopt;
}

inline bool BinderState::release(uint64_t address)
{
	const auto found = allocated_.find(address);
	if (found == allocated_.end())
	{
		return false;
	}
	uint64_t begin = address;
	uint64_t length = found->second;
	allocated_.erase(found);
	auto next = free_.lower_bound(begin);
	if (next != free_.end() && next->first == begin + length)
	{
		length += next->second;
		next = free_.erase(next);
	}
	if (next != free_.begin())
	{
		const auto previous = std::prev(next);
		if (previous->first + previous->second == begin)
		{
			begin = previous->first;
			length += previous->second;
			free_.erase(previous);
		}
	}
	free_.emplace(begin, length);
	return true;
}

inline BinderState::Thread &BinderState::thread(uint32_t tid, std::function<void()> wake)
{
	auto [it, inserted] = threads_.try_emplace(tid);
	if (inserted || !it->second.wake)
	{
		it->second.wake = std::move(wake);
	}
	return it->second;
}

inline std::optional<uint32_t> BinderState::idleLooper() const
{
	std::optional<uint32_t> any;
	for (const auto &[tid, thread] : threads_)
	{
		if (!thread.entered && !thread.registered)
		{
			continue;
		}
		if (thread.todo.empty() && thread.serving.empty())
		{
			return tid;
		}
		if (!any)
		{
			any = tid;
		}
	}
	return any;
}

inline void BinderState::deliver(std::optional<uint32_t> target, Delivery delivery)
{
	if (!target)
	{
		waiting_.push_back(std::move(delivery));
		waiting_generation_ = ++next_generation_;
		if (notify_) notify_();
		return;
	}
	Thread &thread = threads_.at(*target);
	if (delivery.from_tid != 0)
	{
		thread.serving.push_back(delivery.from_tid);
	}
	thread.todo.push_back(std::move(delivery.work));
	wake(thread);
}

inline bool BinderState::post(uint32_t tid, Work work)
{
	const auto found = threads_.find(tid);
	if (found == threads_.end())
	{
		return false;
	}
	found->second.todo.push_back(std::move(work));
	wake(found->second);
	return true;
}

inline std::optional<BinderState::Pending> BinderState::pending(uint32_t tid) const
{
	const auto found = threads_.find(tid);
	if (found == threads_.end()) return std::nullopt;
	const auto &thread = found->second;
	if (!thread.todo.empty()) return Pending{ &thread.todo.front(), thread.generation };
	if (canTakeProcessWork(thread)) return Pending{ &waiting_.front().work, waiting_generation_ };
	return std::nullopt;
}

inline std::optional<BinderState::Work> BinderState::take(uint32_t tid)
{
	const auto found = threads_.find(tid);
	if (found == threads_.end())
	{
		return std::nullopt;
	}
	Thread &thread = found->second;
	if (!thread.todo.empty())
	{
		Work work = std::move(thread.todo.front());
		thread.todo.pop_front();
		return work;
	}
	if (!canTakeProcessWork(thread))
	{
		return std::nullopt;
	}
	Delivery delivery = std::move(waiting_.front());
	waiting_.pop_front();
	if (delivery.from_tid != 0)
	{
		thread.serving.push_back(delivery.from_tid);
	}
	return std::move(delivery.work);
}

inline void BinderState::setWaiting(uint32_t tid, bool waiting)
{
	const auto found = threads_.find(tid);
	if (found != threads_.end())
	{
		found->second.waiting = waiting;
	}
}

inline std::optional<uint32_t> BinderState::popServed(uint32_t tid)
{
	const auto found = threads_.find(tid);
	if (found == threads_.end() || found->second.serving.empty())
	{
		return std::nullopt;
	}
	const uint32_t from = found->second.serving.back();
	found->second.serving.pop_back();
	return from;
}

inline void BinderState::threadExited(uint32_t tid, const Work &failure)
{
	const auto found = threads_.find(tid);
	if (found == threads_.end())
	{
		return;
	}
	std::vector<uint32_t> callers = std::move(found->second.serving);
	threads_.erase(found);
	for (uint32_t caller : callers)
	{
		post(caller, failure);
	}
}

inline void BinderState::wake(Thread &thread)
{
	thread.generation = ++next_generation_;
	if (thread.waiting && thread.wake)
	{
		thread.wake();
	}
	if (notify_) notify_();
}

} // namespace duckemu::runtime::device
