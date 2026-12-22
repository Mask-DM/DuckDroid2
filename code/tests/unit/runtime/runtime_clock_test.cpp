// SPDX-License-Identifier: GPL-2.0-only
// Deterministic clock (DuckDroid parity): injected values start at the base
// and advance exactly 1 ms per read; host mode still returns real time.

#include <cstdint>
#include <thread>

#include "runtime/clock/runtime_clock.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

int main()
{
	RuntimeClock clock;

	// Host mode: plausible epoch nanoseconds, and it is not stuck.
	CHECK(!clock.wallTimeInjected());
	const uint64_t host_now = clock.nextRealtimeNs();
	CHECK(host_now > 1500000000000000000ULL);
	CHECK(!clock.monotonicTimeInjected());
	const uint64_t host_mono = clock.nextMonotonicNs();
	CHECK(host_mono > 0);

	// Injected wall clock: base, base+1ms, base+2ms.
	constexpr uint64_t kBase = 1792886400000000000ULL;
	clock.setWallTimeNs(kBase);
	CHECK(clock.wallTimeInjected());
	CHECK_EQ(clock.nextRealtimeNs(), kBase);
	CHECK_EQ(clock.nextRealtimeNs(), kBase + 1000000ULL);
	CHECK_EQ(clock.nextRealtimeNs(), kBase + 2000000ULL);

	// Injected monotonic clock is independent.
	CHECK(!clock.monotonicTimeInjected());
	clock.setMonotonicTimeNs(123000000ULL);
	CHECK_EQ(clock.nextMonotonicNs(), 123000000ULL);
	CHECK_EQ(clock.nextMonotonicNs(), 124000000ULL);
	CHECK_EQ(clock.nextRealtimeNs(), kBase + 3000000ULL);

	// Zero is a valid injected base (epoch), not "host".
	clock.setWallTimeNs(0);
	CHECK(clock.wallTimeInjected());
	CHECK_EQ(clock.nextRealtimeNs(), 0);
	CHECK_EQ(clock.nextRealtimeNs(), 1000000ULL);

	// Restoring host time stops the deterministic sequence.
	clock.useHostWallClock();
	CHECK(!clock.wallTimeInjected());
	CHECK(clock.nextRealtimeNs() > 1500000000000000000ULL);
	clock.useHostMonotonicClock();
	CHECK(!clock.monotonicTimeInjected());

	// advanceSleep on injected clocks: the duration is added to the stored
	// value, so the next read sees base + sleep (+ the usual 1 ms per read).
	constexpr uint64_t kSleepNs = 5000000ULL;
	clock.setWallTimeNs(kBase);
	clock.setMonotonicTimeNs(9000000000ULL);
	CHECK_EQ(clock.nextRealtimeNs(), kBase);
	CHECK_EQ(clock.nextMonotonicNs(), 9000000000ULL);
	clock.advanceSleep(kSleepNs);
	CHECK_EQ(clock.nextRealtimeNs(), kBase + kSleepNs + 1000000ULL);
	CHECK_EQ(clock.nextMonotonicNs(), 9000000000ULL + kSleepNs + 1000000ULL);

	// In host mode the sleep is an offset: no real wait happens, but the
	// clock the guest reads never runs behind the requested duration.
	clock.useHostMonotonicClock();
	const uint64_t host_before_sleep = clock.nextMonotonicNs();
	clock.advanceSleep(kSleepNs);
	const uint64_t host_after_sleep = clock.nextMonotonicNs();
	CHECK(host_after_sleep >= host_before_sleep + kSleepNs);

	// Saturating advance: never wraps below the base.
	clock.setWallTimeNs(UINT64_MAX - 1);
	const uint64_t near_max = clock.nextRealtimeNs();
	CHECK_EQ(near_max, UINT64_MAX - 1);
	CHECK_EQ(clock.nextRealtimeNs(), UINT64_MAX);
	CHECK_EQ(clock.nextRealtimeNs(), UINT64_MAX);

	// Each host thread measures its own slices. An exited guest thread leaves
	// its charged CPU time on the process, without inheriting other totals.
	using Scope = ThreadCpuClock::Scope;
	ThreadCpuClock::Counter process{0};
	ThreadCpuClock main_thread;
	CHECK(!main_thread.currentNs(Scope::Thread));
	{
		ThreadCpuClock::Slice run(main_thread, process);
		{
			ThreadCpuClock::Slice nested(main_thread, process);
			CHECK(main_thread.currentNs(Scope::Thread).has_value());
		}
		CHECK(process && *process == 0);
		CHECK(main_thread.currentNs(Scope::Process).has_value());
	}
	CHECK(process && *process > 0);
	const auto first = process;
	std::thread child([&] {
		ThreadCpuClock worker;
		ThreadCpuClock::Slice run(worker, process);
	});
	child.join();
	CHECK(first && process && *process > *first);
	{
		ThreadCpuClock::Slice run(main_thread, process);
		const auto thread_ns = main_thread.currentNs(Scope::Thread);
		const auto process_ns = main_thread.currentNs(Scope::Process);
		CHECK(thread_ns && process_ns && first && process && *thread_ns >= *first &&
			*process_ns >= *thread_ns && *process_ns - *thread_ns >= *process - *first);
	}
	CHECK(!main_thread.currentNs(Scope::Process));
	// The new image carries the caller and process totals without sharing
	// the old image's in-progress slice.
	ThreadCpuClock next_image;
	ThreadCpuClock::Counter next_process{0};
	{
		ThreadCpuClock::Slice run(main_thread, process);
		const auto before = main_thread.currentNs(Scope::Process);
		next_image.inheritOnExec(main_thread, next_process);
		const auto after = main_thread.currentNs(Scope::Process);
		CHECK(before && next_process && after && *before <= *next_process && *next_process <= *after);
	}
	const auto retired = process;
	{
		ThreadCpuClock::Slice run(next_image, next_process);
		const auto inherited = next_image.currentNs(Scope::Thread);
		CHECK(inherited && first && *inherited >= *first);
	}
	CHECK(process == retired);
	// A missing process total must not silently become zero or poison a
	// different thread's own valid counter.
	process.reset();
	{
		ThreadCpuClock::Slice run(main_thread, process);
		CHECK(!main_thread.currentNs(Scope::Process));
		CHECK(main_thread.currentNs(Scope::Thread).has_value());
	}
	CHECK(!process);

	return test::finish("runtime_clock_test");
}
