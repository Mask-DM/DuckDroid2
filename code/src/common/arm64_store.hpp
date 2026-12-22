// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <string_view>

namespace duckemu
{

inline constexpr uint32_t kDefaultStoreCommitBlockBytes = 16;

inline constexpr bool validStoreCommitBlockBytes(uint64_t bytes)
{
	return bytes == 16 || bytes == 32;
}

enum class ExclusiveMonitor { A510, A710 };
inline constexpr ExclusiveMonitor kDefaultExclusiveMonitor = ExclusiveMonitor::A510;

inline constexpr std::string_view exclusiveMonitorName(ExclusiveMonitor monitor)
{
	switch (monitor)
	{
	case ExclusiveMonitor::A510: return "a510";
	case ExclusiveMonitor::A710: return "a710";
	}
	return {};
}

} // namespace duckemu
