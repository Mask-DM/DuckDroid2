// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

#include "common/error/result.hpp"

namespace duckemu::runtime
{

// One host deadline per preparation, independent of the guest's injectable
// clock. The caller finishes it before handing a live instance to its user.
class Initialization
{
    public:
	using Clock = std::chrono::steady_clock;
	using Time = Clock::time_point;
	static constexpr uint64_t defaultTimeoutUs = 120'000'000;

	struct Report
	{
		std::string phase;
		uint64_t elapsed_us;
		uint64_t remaining_us;
		bool timed_out;
		Time end;

		uint64_t cleanupUs() const { return micros(Clock::now() - end); }
	};

	// Called under the phase lock, so the sink must not re-enter initialization.
	using PhaseSink = std::function<void(std::string_view)>;
	explicit Initialization(uint64_t timeout_us, PhaseSink sink = {})
		: start_(Clock::now()), deadline_(after(start_, timeout_us)), sink_(std::move(sink)) {}

	static Time after(Time now, uint64_t us)
	{
		return us >= micros(Time::max() - now) ? Time::max() : now + std::chrono::microseconds(us);
	}

	bool active() const { return active_.load(); }
	Time deadline() const { return active() ? deadline_ : Time::max(); }
	bool expired() const { return Clock::now() >= deadline(); }

	// Keep the outcome after finish() disarms the deadline. Destruction
	// following a timeout must not wait for a normal ART shutdown.
	bool timedOut() const
	{
		std::lock_guard lock(mutex_);
		return ending_ ? timed_out_ : Clock::now() >= deadline_;
	}

	// ART temporarily takes over the stage while the guest is in a JNI call.
	// Preserve the stage that actually exhausted the budget.
	std::string enter(std::string phase)
	{
		std::lock_guard lock(mutex_);
		if (active_.load() && !ending_ && Clock::now() < deadline_)
		{
			if (sink_) sink_(phase);
			return std::exchange(phase_, std::move(phase));
		}
		return phase_;
	}

	std::string phase() const
	{
		std::lock_guard lock(mutex_);
		return phase_;
	}

	Error timeout() const
	{
		std::lock_guard lock(mutex_);
		return Error{ ErrorCode::Timeout, "initialization timed out during " + phase_ };
	}

	// A timeout may require closing an ART transport or stopping CPUs
	// before the error reaches the owner. Count this unwind as cleanup.
	void beginCleanup(bool timed_out)
	{
		std::lock_guard lock(mutex_);
		if (!ending_)
		{
			end_ = Clock::now();
			ending_ = true;
			timed_out_ = timed_out || end_ >= deadline_;
		}
	}

	Report progress() const
	{
		std::lock_guard lock(mutex_);
		const auto end = ending_ ? end_ : Clock::now();
		return { phase_, micros(end - start_), end < deadline_ ? micros(deadline_ - end) : 0,
			timed_out_ || end >= deadline_, end };
	}

	Report finish()
	{
		beginCleanup(false);
		active_.store(false);
		return progress();
	}

    private:
	static uint64_t micros(Clock::duration duration)
	{
		return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(duration).count());
	}

	const Time start_;
	const Time deadline_;
	const PhaseSink sink_;
	std::atomic<bool> active_{ true };
	mutable std::mutex mutex_;
	std::string phase_ = "runtime";
	Time end_{};
	bool ending_ = false;
	bool timed_out_ = false;
};

} // namespace duckemu::runtime
