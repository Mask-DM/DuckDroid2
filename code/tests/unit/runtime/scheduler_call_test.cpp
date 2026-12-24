// SPDX-License-Identifier: GPL-2.0-only
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <string_view>
#include <unistd.h>
#include <optional>
#include <thread>

#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/memory/thunk/thunk_table.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/random/random_source.hpp"
#include "runtime/threads/scheduler.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

// A queued cancellation must complete without entering the engine, even if
// the scheduler regresses. No guest code or executable fixture is supplied.
extern "C" uc_err __wrap_uc_emu_start(uc_engine *, uint64_t, uint64_t, uint64_t, size_t)
{
	std::fputs("unexpected guest execution in scheduler_call_test\n", stderr);
	std::abort();
}

namespace
{

enum class Stop { Cancel, ExitZero, Signal, Timeout };

void checkQueuedCall(Stop stop, bool chained)
{
	RuntimeMemory memory;
	auto backend = UnicornBackend::create(memory);
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(backend);
	CHECK_RESULT(thunks);
	if (!backend.ok() || !thunks.ok()) return;

	observer::EventBus events;
	vfs::VirtualFileSystem files(memory, {});
	RuntimeClock clock;
	RandomSource random;
	std::atomic<bool> continued{false};
	// Run both the ordinary and the monitored path without leaving a trace file.
	std::shared_ptr<observer::RunMonitor> monitor;
	if (chained)
	{
		const auto directory = std::filesystem::temp_directory_path();
		monitor = observer::RunMonitor::create(directory.string());
		CHECK(monitor != nullptr);
		if (!monitor) return;
		CHECK(std::filesystem::remove(directory / monitor->file()));
	}
	threads::SchedulerConfig config;
	config.monitor = monitor.get();
	config.pid = config.tid = 1000;
	config.vfs = &files;
	config.clock = &clock;
	config.random = &random;
	if (stop == Stop::Timeout) config.default_timeout_us = 200'000;
	threads::ThreadScheduler scheduler(memory, *backend.value(), *thunks.value(), events, config);
	auto started = scheduler.start();
	CHECK_RESULT(started);
	if (!started.ok()) return;

	// Hold the CPU until the main thread has accepted the request and
	// queued for its first turn. Merely starting a caller would race stop.
	auto owner = scheduler.lockExecution();
	auto request = std::async(std::launch::async, [&] {
		if (!chained) return scheduler.callFunction(GuestVA{}, {});
		return scheduler.callFrame(GuestVA{}, {}, {}, nullptr, [&](uint64_t) {
			continued = true;
			return std::optional<GuestVA>{};
		});
	});
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
	while (!owner.mutex()->waiting() && std::chrono::steady_clock::now() < deadline)
		std::this_thread::yield();
	CHECK_EQ(owner.mutex()->waiting(), 1);

	if (stop == Stop::Timeout)
	{
		// The watchdog requests a stop before taking the CPU for cleanup.
		// Releasing it any earlier would let the pending call reach the engine.
		while (!scheduler.stopping() && std::chrono::steady_clock::now() < deadline)
			std::this_thread::yield();
		CHECK(scheduler.stopping());
		if (!scheduler.stopping()) scheduler.requestStop();
	}
	else if (stop == Stop::Cancel)
		scheduler.requestStop();
	else if (stop == Stop::ExitZero)
	{
		threads::RuntimeThread caller;
		scheduler.exitGroup(caller, 0);
	}
	else
	{
		std::optional<GuestSignalSource> source;
		if (chained) source = GuestSignalSource{ GuestSignalSource::Syscall::Tgkill, 1000, 4, 1000, 4 };
		scheduler.terminateBySignal(threads::kKillSignalNumber, source);
	}
	owner.unlock();

	const auto result = request.get();
	CHECK(!continued);
	if (monitor)
	{
		char buffer[2048];
		const auto count = ::pread(monitor->fd(), buffer, sizeof(buffer), 0);
		CHECK(count > 0);
		if (count > 0)
		{
			const std::string_view rows(buffer, static_cast<size_t>(count));
			const auto match = rows.find("\tscheduler\tcall_timeout\tstop_requested\t");
			CHECK_EQ(match != rows.npos, stop == Stop::Timeout);
		}
	}
	if (stop == Stop::Timeout)
	{
		CHECK(!result.ok() && result.error().code == ErrorCode::Timeout);
		return;
	}
	if (stop == Stop::Cancel)
	{
		CHECK(!result.ok());
		if (result.ok()) return;
		CHECK(result.error().code == ErrorCode::InvalidArgument);
		CHECK_TEXT(result.error().message, "the instance is stopping");
		return;
	}
	CHECK_RESULT(result);
	if (!result.ok()) return;
	const uint32_t signal = stop == Stop::Signal ? threads::kKillSignalNumber : 0;
	CHECK(result.value().exit_code == (signal ? 128 + static_cast<int32_t>(signal) : 0));
	CHECK_EQ(result.value().termination_signal, signal);
	const auto description = result.value().terminationDescription();
	if (!signal) CHECK_TEXT(description, "guest exited with status 0");
	else if (chained) CHECK_TEXT(description, "guest terminated by signal 9 via tgkill from pid=1000 tid=4");
	else CHECK_TEXT(description, "guest terminated by signal 9");
}

} // namespace

int main()
{
	for (bool chained : { false, true })
	{
		checkQueuedCall(Stop::Cancel, chained);
		checkQueuedCall(Stop::ExitZero, chained);
		checkQueuedCall(Stop::Signal, chained);
		checkQueuedCall(Stop::Timeout, chained);
	}
	return test::finish("scheduler_call_test");
}
