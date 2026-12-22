// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"

namespace duckemu::runtime
{

class RuntimeMemory;
struct Arm64Call;

// Arguments as passed in x0..x7. The stub returns the value for x0.
struct HostCallArgs
{
	std::array<uint64_t, 8> x{};

	// Filled by the SVC dispatcher for stubs that must call back into guest
	// code (pthread_once). Empty when a stub is invoked outside an SVC trap.
	// Nested calls save/restore the engine context (M0 probe 6) and are capped
	// at 32 frames. M5 reuses this path for Call*Method.
	std::function<Result<int64_t>(GuestVA entry, const std::array<uint64_t, 8> &args)> call_guest;
	// TPIDR_EL0 of the thread that made the call. Lets __errno and friends find
	// the calling thread's bionic TLS, and the JNI layer find its per-thread
	// JNIEnv slot.
	uint64_t thread_pointer = 0;
	// Guest SP at the trap, before any nested call allocates stack slots.
	uint64_t sp = 0;
	uint32_t tid = 0;

	// JNI needs the independent floating-point argument bank and stack.
	// These functions, like call_guest, are valid only during this trap.
	std::function<Result<int64_t>(GuestVA entry, const Arm64Call &frame)> call_guest_frame;
	std::function<Result<uint64_t>(size_t index)> read_fp;
	bool return_fp = false;
};

using HostStub = std::function<int64_t(HostCallArgs &)>;
// Internal thunks may reject a call without fabricating an ABI return value.
// The public registration API continues to accept ordinary HostStub callbacks.
using HostThunk = std::function<Result<int64_t>(HostCallArgs &)>;

// Only known factories can bind a fresh child-owned callback after fork.
// Public callers default to Custom even when they reuse a builtin name.
enum class ThunkSource : uint8_t
{
	Custom = 0,
	Jni,
	Runtime,
	VirtualBuiltin,
};

// One read-only executable guest page. Each entry is
//   svc #(0x8000 | index)
//   ret
// The SVC trap dispatches to the registered host stub; the `ret` then returns
// to the guest caller's LR. No argument marshalling: AAPCS64 already put the
// arguments in x0..x7.
class ThunkTable
{
    public:
	static Result<std::unique_ptr<ThunkTable> > create(RuntimeMemory &memory);

	Result<GuestVA> add(std::string_view name, HostThunk stub, ThunkSource source = ThunkSource::Custom);
	Result<int64_t> invoke(uint32_t index, HostCallArgs &args) const;

	// Empty when the index was never registered.
	[[nodiscard]] std::string_view nameOf(uint32_t index) const
	{
		return index < count_ ? std::string_view(entries_[index].name) : std::string_view{};
	}

	[[nodiscard]] ThunkSource sourceOf(uint32_t index) const
	{
		return index < count_ ? entries_[index].source : ThunkSource::Custom;
	}

	[[nodiscard]] uint32_t count() const
	{
		return count_;
	}
	[[nodiscard]] GuestVA base() const
	{
		return base_;
	}

    private:
	struct Entry
	{
		std::string name;
		HostThunk stub;
		ThunkSource source = ThunkSource::Custom;
	};

	ThunkTable(RuntimeMemory &memory, GuestVA base);

	RuntimeMemory &memory_;
	GuestVA base_;
	uint32_t count_ = 0;
	std::vector<Entry> entries_;
};

} // namespace duckemu::runtime
