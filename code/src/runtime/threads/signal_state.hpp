// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>

#include "common/id/ids.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
}

namespace duckemu::runtime::threads
{

inline constexpr uint32_t kSignalCount = 64;
inline constexpr uint32_t kBusSignalNumber = 7;
inline constexpr uint32_t kSegvSignalNumber = 11;
inline constexpr int32_t kSignalStackOnStack = 1;
inline constexpr int32_t kSignalStackDisable = 2;
inline constexpr uint32_t kSignalStackAutoDisarm = 1U << 31;
inline constexpr uint64_t kSignalStackMinSize = 5120;

// Linux arm64 UAPI_SA_FLAGS. Exclude SA_UNSUPPORTED and kernel-only bits.
inline constexpr uint64_t kUapiActionFlags = 0xdc000807;
inline constexpr uint64_t kSaNoChildStop = 1;
inline constexpr uint64_t kSaNoChildWait = 2;
inline constexpr uint64_t kSaSigInfo = 4;
inline constexpr uint64_t kSaRestorer = 0x04000000;
inline constexpr uint64_t kSaOnStack = 0x08000000;
inline constexpr uint64_t kSaNoDefer = 0x40000000;
inline constexpr uint64_t kSaResetHand = 0x80000000;

// AArch64 Linux syscall layouts, independent of the host libc.
struct SignalAction
{
	uint64_t handler = 0;
	uint64_t flags = 0;
	uint64_t restorer = 0;
	uint64_t mask = 0;
};
static_assert(sizeof(SignalAction) == 32);

struct SignalStack
{
	uint64_t sp = 0;
	int32_t flags = kSignalStackDisable;
	uint32_t padding = 0;
	uint64_t size = 0;

	[[nodiscard]] bool autoDisarm() const
	{
		return (static_cast<uint32_t>(flags) & kSignalStackAutoDisarm) != 0;
	}

	[[nodiscard]] bool contains(uint64_t current_sp) const
	{
		// Linux on_sig_stack for a downward-growing stack includes its initial top.
		return !autoDisarm() && current_sp > sp && current_sp - sp <= size;
	}

	int64_t install(SignalStack next, uint64_t current_sp);
};
static_assert(sizeof(SignalStack) == 24);

// RuntimeMemory's host copies intentionally bypass guest access checks.
[[nodiscard]] bool signalMemoryAccessible(const RuntimeMemory &memory, GuestVA address,
	uint64_t size, uint32_t permissions);

} // namespace duckemu::runtime::threads
