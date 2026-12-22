// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include "duckemu_aosp15.hpp"

namespace duckemu::runtime::tls
{
namespace abi = aosp15;

// DuckDroid2 owns the bootstrap allocation. Bionic owns the record layouts
// within it. The DTV slot points at generation, with count and next before it.
inline constexpr uint64_t kDtvOffset = 0x100;
inline constexpr uint64_t kBionicTlsOffset = 0x200;
inline constexpr uint64_t kThreadOffset = 0x3200;
inline constexpr uint64_t kModulesBase = 0x4000;
inline constexpr uint64_t kRegionSize = 0x10000;
static_assert(abi::kTcbSize + abi::kDtvGeneration <= kDtvOffset);
static_assert(kDtvOffset - abi::kDtvGeneration + abi::kDtvSize <= kBionicTlsOffset);
static_assert(kBionicTlsOffset + abi::kBionicTlsSize <= kThreadOffset);
static_assert(kThreadOffset + abi::kThreadSize <= kModulesBase);
static_assert(kModulesBase <= kRegionSize);

} // namespace duckemu::runtime::tls
