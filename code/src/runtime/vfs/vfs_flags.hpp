// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>

namespace duckemu::runtime::vfs
{

// Guest-visible Linux arm64 constants. In particular, the four open flags
// below override the values in asm-generic/fcntl.h on this architecture.
inline constexpr uint64_t kAccessModeMask = 3;
inline constexpr uint64_t kODirectory = 040000;
inline constexpr uint64_t kONoFollow = 0100000;
inline constexpr uint64_t kODirect = 0200000;
inline constexpr uint64_t kOLargeFile = 0400000;
inline constexpr uint64_t kOCloExec = 0x80000;
inline constexpr uint64_t kOCreate = 0x40;
inline constexpr uint64_t kOExclusive = 0x80;
inline constexpr uint64_t kOTruncate = 0x200;
inline constexpr uint64_t kOAppend = 0x400;
inline constexpr uint64_t kONonblock = 0x800;

inline constexpr uint32_t kLockShared = 1;
inline constexpr uint32_t kLockExclusive = 2;
inline constexpr uint32_t kLockNonblock = 4;
inline constexpr uint32_t kLockUnlock = 8;

inline constexpr uint64_t kAccessExecute = 1;
inline constexpr uint64_t kAccessWrite = 2;
inline constexpr uint64_t kAccessRead = 4;

// access(2) mode bits are not the same as O_* access modes.
inline constexpr bool writesRequested(uint64_t flags)
{
	return (flags & kAccessModeMask) != 0 ||
	       (flags & (kOCreate | kOTruncate | kOAppend)) != 0;
}

} // namespace duckemu::runtime::vfs
