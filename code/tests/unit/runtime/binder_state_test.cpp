// SPDX-License-Identifier: GPL-2.0-only
// The binder entity of one address space: the context manager, the work queued
// for each thread, the transactions a thread serves and the buffers in the
// driver's region.

#include <cstdint>
#include <vector>

#include "runtime/device/binder_state.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

int main()
{
	unsigned signals = 0;
	device::BinderState state([&] { ++signals; });
	CHECK(!state.pending(1));

	// The first caller becomes the context manager; a second one is refused.
	CHECK(!state.hasContextManager());
	CHECK(state.becomeContextManager());
	CHECK(state.hasContextManager());
	CHECK(!state.becomeContextManager());

	// Buffers are 8-byte aligned, come from the mapped region, and the region is
	// whole again once they are given back.
	CHECK(!state.hasBufferRegion());
	CHECK(state.mapBufferRegion(0x70000000, 4096));
	CHECK(!state.mapBufferRegion(0x70010000, 4096));
	const auto first = state.allocate(100);
	CHECK(first.has_value());
	CHECK_EQ(*first, 0x70000000ULL);
	const auto second = state.allocate(1);
	CHECK(second.has_value());
	CHECK_EQ(*second, 0x70000000ULL + 104);
	CHECK(!state.allocate(4096).has_value());
	CHECK(state.release(*first));
	CHECK(state.release(*second));
	CHECK(state.allocate(4096).has_value());
	CHECK(!state.release(0x70010000));

	// A thread reads its own queue first; a thread parked in a read is woken.
	int wakes = 0;
	(void)state.thread(1, [&wakes] { ++wakes; });
	const device::BinderState::Work complete{ device::kBrTransactionComplete, {} };
	CHECK(state.post(1, complete));
	CHECK_EQ(signals, 1u);
	const auto first_post = state.pending(1);
	CHECK(first_post && first_post->work->command == device::kBrTransactionComplete);
	CHECK(!state.pending(2));
	CHECK(!state.post(2, complete));
	CHECK(state.take(1).has_value());
	CHECK(!state.take(1).has_value());
	state.setWaiting(1, true);
	state.post(1, complete);
	CHECK_EQ(wakes, 1);
	const auto second_post = state.pending(1);
	CHECK(first_post && second_post && first_post->generation != second_post->generation);
	CHECK(state.take(1).has_value());
	CHECK(!state.pending(1));

	// A synchronous transaction waits until a looper takes it; the looper then
	// serves the sender.
	const device::BinderState::Work transaction{ device::kBrTransaction, std::vector<uint8_t>(64) };
	state.deliver(state.idleLooper(), { transaction, 1 });
	CHECK(!state.take(1).has_value());
	device::BinderState::Thread &server = state.thread(2, {});
	CHECK(!state.pending(2));
	server.entered = true;
	CHECK(state.pending(2) && !state.pending(1));
	CHECK(state.take(2).has_value());
	CHECK(!state.pending(2));
	const auto served = state.popServed(2);
	CHECK(served.has_value());
	CHECK_EQ(*served, 1u);
	CHECK(!state.popServed(2).has_value());

	// A thread that exits answers the callers it was serving.
	state.deliver(state.idleLooper(), { transaction, 1 });
	CHECK(state.pending(2) && !state.pending(1));
	CHECK(state.take(2).has_value());
	CHECK(!state.pending(2));
	state.threadExited(2, device::BinderState::Work{ device::kBrDeadReply, {} });
	CHECK(!state.pending(2) && state.pending(1));
	const auto failed = state.take(1);
	CHECK(failed.has_value());
	CHECK_EQ(failed->command, device::kBrDeadReply);
	CHECK(!state.take(2).has_value());
	CHECK(!state.pending(1));
	auto &registered = state.thread(2, {});
	state.deliver(std::nullopt, { transaction, 0 });
	CHECK(!state.pending(2));
	registered.registered = true;
	CHECK(state.pending(2).has_value());
	CHECK(state.take(2).has_value());
	CHECK(!state.pending(2));

	return test::finish("binder_state_test");
}
