// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>

// UAPI numbers describe the guest ABI. Dispatcher registration determines
// which calls are implemented by the runtime.
namespace duckemu::runtime::svc
{

// MAX_RW_COUNT: the kernel clamps a read or write to it (rw_verify_area), so a
// larger count is served short, not refused.
inline constexpr uint64_t kMaxTransferBytes = 0x7ffff000;

#define DUCKEMU_SYSCALL(symbol, number, name) inline constexpr uint32_t symbol = number;
#define DUCKEMU_ERRNO(symbol, number) inline constexpr int64_t symbol = number;
#include "duckemu_arm64_uapi.inc"
#undef DUCKEMU_ERRNO
#undef DUCKEMU_SYSCALL

inline constexpr int64_t kError(int64_t errno_value)
{
	return -errno_value;
}

} // namespace duckemu::runtime::svc
