// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/clock/runtime_clock.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <time.h>

namespace duckemu::runtime
{
namespace
{

uint64_t saturatingAdd(uint64_t value, uint64_t increment)
{
	return value > std::numeric_limits<uint64_t>::max() - increment
		       ? std::numeric_limits<uint64_t>::max()
		       : value + increment;
}

ThreadCpuClock::Counter accrue(ThreadCpuClock::Counter total, ThreadCpuClock::Counter delta)
{
	if (!total || !delta) return std::nullopt;
	return saturatingAdd(*total, *delta);
}

std::optional<uint64_t> hostThreadCpuNs()
{
	timespec value{};
	if (::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value) != 0 || value.tv_sec < 0 ||
		value.tv_nsec < 0 || value.tv_nsec >= 1000000000) return std::nullopt;
	const auto seconds = static_cast<uint64_t>(value.tv_sec);
	const auto fraction = static_cast<uint64_t>(value.tv_nsec);
	if (seconds > (UINT64_MAX - fraction) / 1000000000ULL) return std::nullopt;
	return seconds * 1000000000ULL + fraction;
}

} // namespace

ThreadCpuClock::Slice::Slice(ThreadCpuClock &clock, Counter &process_ns)
{
	if (clock.process_ns_) return; // Only the outermost run owns the interval.
	clock_ = &clock;
	clock_->process_ns_ = &process_ns;
	clock_->start_ns_ = hostThreadCpuNs();
}

ThreadCpuClock::Slice::~Slice()
{
	if (!clock_) return;
	// An unmeasured slice would permanently undercount both totals.
	const auto delta = clock_->runningNs();
	clock_->thread_ns_ = accrue(clock_->thread_ns_, delta);
	*clock_->process_ns_ = accrue(*clock_->process_ns_, delta);
	clock_->process_ns_ = nullptr;
	clock_->start_ns_.reset();
}

ThreadCpuClock::Counter ThreadCpuClock::runningNs() const
{
	if (!start_ns_) return std::nullopt;
	const auto now = hostThreadCpuNs();
	if (!now || *now < *start_ns_) return std::nullopt;
	return *now - *start_ns_;
}

ThreadCpuClock::Counter ThreadCpuClock::currentNs(Scope scope) const
{
	if (!process_ns_) return std::nullopt;
	const auto &total = scope == Scope::Process ? *process_ns_ : thread_ns_;
	return accrue(total, runningNs());
}

void ThreadCpuClock::inheritOnExec(const ThreadCpuClock &caller, Counter &process_ns)
{
	// Snapshot both clocks at the same point during the exec syscall.
	// The retiring image finishes its own slice against its original totals.
	const auto delta = caller.runningNs();
	thread_ns_ = accrue(caller.thread_ns_, delta);
	process_ns = caller.process_ns_ ? accrue(*caller.process_ns_, delta) : std::nullopt;
}

uint64_t RuntimeClock::hostRealtimeNs() const
{
	return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
					     std::chrono::system_clock::now().time_since_epoch())
					 .count());
}

uint64_t RuntimeClock::hostMonotonicNs() const
{
	return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
					     std::chrono::steady_clock::now().time_since_epoch())
					 .count());
}

uint64_t RuntimeClock::currentRealtimeNs() const
{
	return wall_injected_ ? wall_ns_ : saturatingAdd(hostRealtimeNs(), wall_sleep_offset_ns_);
}

uint64_t RuntimeClock::currentMonotonicNs() const
{
	return monotonic_injected_ ? monotonic_ns_ : saturatingAdd(hostMonotonicNs(), monotonic_sleep_offset_ns_);
}

uint64_t RuntimeClock::nextRealtimeNs()
{
	const uint64_t value = currentRealtimeNs();
	if (wall_injected_)
	{
		wall_ns_ = saturatingAdd(wall_ns_, kAdvanceNs);
	}
	return value;
}

uint64_t RuntimeClock::nextMonotonicNs()
{
	const uint64_t value = currentMonotonicNs();
	if (monotonic_injected_)
	{
		monotonic_ns_ = saturatingAdd(monotonic_ns_, kAdvanceNs);
	}
	return value;
}

void RuntimeClock::advanceSleep(uint64_t ns)
{
	if (wall_injected_)
	{
		wall_ns_ = saturatingAdd(wall_ns_, ns);
	}
	else
	{
		wall_sleep_offset_ns_ = saturatingAdd(wall_sleep_offset_ns_, ns);
	}
	if (monotonic_injected_)
	{
		monotonic_ns_ = saturatingAdd(monotonic_ns_, ns);
	}
	else
	{
		monotonic_sleep_offset_ns_ = saturatingAdd(monotonic_sleep_offset_ns_, ns);
	}
}

void RuntimeClock::advanceInjected(uint64_t ns)
{
	if (wall_injected_)
	{
		wall_ns_ = saturatingAdd(wall_ns_, ns);
	}
	if (monotonic_injected_)
	{
		monotonic_ns_ = saturatingAdd(monotonic_ns_, ns);
	}
}

void RuntimeClock::advanceInjectedForSleep(uint64_t wall_start, uint64_t monotonic_start, uint64_t duration_ns)
{
	if (wall_injected_)
	{
		wall_ns_ = std::max(wall_ns_, saturatingAdd(wall_start, duration_ns));
	}
	if (monotonic_injected_)
	{
		monotonic_ns_ = std::max(monotonic_ns_, saturatingAdd(monotonic_start, duration_ns));
	}
}

void RuntimeClock::setWallTimeNs(uint64_t ns)
{
	wall_ns_ = ns;
	wall_injected_ = true;
	wall_sleep_offset_ns_ = 0;
}

void RuntimeClock::setMonotonicTimeNs(uint64_t ns)
{
	monotonic_ns_ = ns;
	monotonic_injected_ = true;
	monotonic_sleep_offset_ns_ = 0;
}

void RuntimeClock::useHostWallClock()
{
	wall_injected_ = false;
	wall_ns_ = 0;
	wall_sleep_offset_ns_ = 0;
}

void RuntimeClock::useHostMonotonicClock()
{
	monotonic_injected_ = false;
	monotonic_ns_ = 0;
	monotonic_sleep_offset_ns_ = 0;
}

} // namespace duckemu::runtime
