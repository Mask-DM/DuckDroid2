// SPDX-License-Identifier: GPL-2.0-only
// Event loop: eventfd, poll/ppoll, epoll and timerfd. The fixture blocks the
// guest thread in ppoll/epoll_pwait, so this also covers parking with a
// deadline and the timerfd-driven wake.

#include <chrono>
#include <cstdio>
#include <future>
#include <memory>
#include <string>
#include <string_view>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/test_harness.hpp"
#include "support/trace_path.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{

std::string soPath(std::string_view name)
{
	return std::string(DUCKEMU_SO_DIR) + "/" + std::string(name);
}

void checkInheritedWaits()
{
	RuntimeConfig config;
	config.trace_path = test::tracePath("04g_inherited_events.log");
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &parent = *created.value();
	auto library = parent.loadLibrary(soPath("libev.so"));
	CHECK_RESULT(library);
	if (!library.ok()) return;
	auto entry = parent.lookupSymbol(library.value(), "inherited_event_checks");
	CHECK_RESULT(entry);
	if (!entry.ok()) return;
	auto gate = std::make_shared<vfs::PipeBuffer>(parent.vfs().allocateAnonymousInode());
	vfs::PipeFile writer(gate, false);
	auto fd = parent.vfs().add(std::make_unique<vfs::PipeFile>(gate, true));
	CHECK_RESULT(fd);
	if (!fd.ok()) return;
	uint8_t step = 0;
	const auto listener = parent.addThreadListener([&](const observer::ThreadEvent &event) {
		if (event.tid == config.tid && event.kind == observer::ThreadEventKind::Blocked && step < 6)
		{
			++step;
			CHECK_RESULT(writer.write(&step, sizeof(step)));
		}
	});
	auto result = parent.callFunction(entry.value(), { fd.value() });
	parent.removeThreadListener(listener);
	CHECK_RESULT(result);
	if (result.ok()) CHECK_EQ(static_cast<int64_t>(result.value().return_value), 0);
	CHECK_EQ(step, 6u);
	const auto children = parent.processes();
	CHECK_EQ(children.size(), 1u);
	if (children.size() == 1) CHECK(children[0].reaped && children[0].status == 0);
}

// Change readiness only after the guest has parked. The timer has no
// deadline at park time, so this also checks rearming an infinite wait.
void checkBlockedCounter(RuntimeInstance &instance, GuestVA entry, bool timer, bool inherited = false)
{
	auto &files = instance.vfs();
	auto fd = timer ? files.add(std::make_unique<vfs::TimerFile>(false)) :
			  files.add(std::make_unique<vfs::EventFile>(0, false));
	CHECK_RESULT(fd);
	if (!fd.ok()) return;
	RuntimeMemory memory;
	vfs::VirtualFileSystem successor(memory, {});
	if (inherited) successor.inheritDescriptors(files, true);
	auto &source = inherited ? successor : files;
	auto file = source.describe(fd.value());
	CHECK_RESULT(file);
	if (!file.ok()) return;
	std::promise<void> parked;
	auto blocked = parked.get_future();
	const auto listener = instance.addThreadListener([&](const observer::ThreadEvent &event) {
		if (event.kind == observer::ThreadEventKind::Blocked) parked.set_value();
	});
	auto call = std::async(std::launch::async, [&] {
		return instance.callFunction(entry, {fd.value()});
	});
	CHECK(blocked.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
	const uint64_t data = 19;
	if (timer)
	{
		auto &description = static_cast<vfs::TimerFile &>(*file.value());
		CHECK_RESULT(description.setTimer(RuntimeClock{}, {0, 0, 0, 3000000}, false));
	}
	else
	{
		CHECK_RESULT(file.value()->write(&data, sizeof(data)));
	}
	source.notifyActivity();
	auto result = call.get();
	instance.removeThreadListener(listener);
	CHECK_RESULT(result);
	if (result.ok()) CHECK_EQ(result.value().return_value, timer ? 1u : data);
	CHECK_RESULT(files.close(fd.value()));
}

void checkSubscriptionLifetime()
{
	RuntimeMemory memory;
	vfs::VirtualFileSystem root(memory, {});
	vfs::VirtualFileSystem peer(memory, {});
	vfs::VirtualFileSystem unrelated(memory, {});
	peer.inheritDescriptors(root, false);
	unsigned calls = 0;
	const auto id = root.addActivityWaiter([&] { ++calls; });
	unrelated.notifyActivity();
	CHECK_EQ(calls, 0u);
	peer.notifyActivity();
	CHECK_EQ(calls, 1u);
	root.removeActivityWaiter(id);
	peer.releaseDescriptors();
	CHECK_EQ(calls, 1u);
}

} // namespace

int main()
{
	checkInheritedWaits();
	checkSubscriptionLifetime();
	RuntimeConfig config;
	config.pid = 1000;
	config.tid = 1;
	config.library_search_paths = { DUCKEMU_SO_DIR };

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return test::finish("04g_event_loop");
	}
	RuntimeInstance &instance = *created.value();

	auto loaded = instance.loadLibrary(soPath("libev.so"));
	CHECK_RESULT(loaded);
	if (!loaded.ok())
	{
		return test::finish("04g_event_loop");
	}
	auto entry = instance.lookupSymbol(loaded.value(), "event_checks");
	CHECK_RESULT(entry);
	if (!entry.ok())
	{
		return test::finish("04g_event_loop");
	}

	const auto start = std::chrono::steady_clock::now();
	auto result = instance.callFunction(entry.value());
	const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
		std::chrono::steady_clock::now() - start);
	CHECK_RESULT(result);
	if (result.ok())
	{
		CHECK_EQ(result.value().return_value, 0u);
		std::printf("  event_checks returned %lld after %lld ms\n",
			static_cast<long long>(result.value().return_value),
			static_cast<long long>(elapsed.count()));
		// The two timer waits are 10 ms and 5 ms; the 1 s poll deadline must
		// never be reached.
		CHECK(elapsed < std::chrono::milliseconds(900));
	}

	auto flags = instance.lookupSymbol(loaded.value(), "event_flag_checks");
	CHECK_RESULT(flags);
	if (flags.ok())
	{
		auto checked = instance.callFunction(flags.value());
		CHECK_RESULT(checked);
		if (checked.ok()) CHECK_EQ(static_cast<int64_t>(checked.value().return_value), 0);
	}

	auto timer = instance.lookupSymbol(loaded.value(), "timer_domain_checks");
	CHECK_RESULT(timer);
	if (timer.ok())
	{
		instance.setWallTimeNs(100'000'000'000);
		instance.setMonotonicTimeNs(10'000'000'000);
		auto checked = instance.callFunction(timer.value());
		CHECK_RESULT(checked);
		if (checked.ok()) CHECK_EQ(static_cast<int64_t>(checked.value().return_value), 0);
		instance.useHostWallClock();
		instance.useHostMonotonicClock();
	}

	auto counter = instance.lookupSymbol(loaded.value(), "blocking_counter_read");
	CHECK_RESULT(counter);
	if (counter.ok())
	{
		checkBlockedCounter(instance, counter.value(), false);
		checkBlockedCounter(instance, counter.value(), true);
		checkBlockedCounter(instance, counter.value(), true, true);
	}

	auto layout = instance.lookupSymbol(loaded.value(), "epoll_layout_checks");
	auto pages = instance.mapMemory(2 * kGuestPageSize, PermReadWrite, "epoll-event-boundary");
	CHECK_RESULT(layout);
	CHECK_RESULT(pages);
	if (layout.ok() && pages.ok())
	{
		const auto boundary = pages.value().value() + kGuestPageSize;
		auto checked = instance.callFunction(layout.value(), { boundary, kGuestPageSize });
		CHECK_RESULT(checked);
		if (checked.ok()) CHECK_EQ(static_cast<int64_t>(checked.value().return_value), 0);
	}

	return test::finish("04g_event_loop");
}
