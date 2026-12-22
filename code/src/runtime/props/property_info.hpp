// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"

namespace duckemu::runtime::props
{

// Serialize the property_service routing table for a single context file.
[[nodiscard]] Result<std::vector<uint8_t>> buildPropertyInfo(std::string_view context);

} // namespace duckemu::runtime::props
