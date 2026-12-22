// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>

namespace duckemu
{

// android.os.Process.FIRST_APPLICATION_UID .. LAST_APPLICATION_UID, user 0.
inline constexpr uint32_t kFirstApplicationUid = 10000;

inline constexpr bool isApplicationUid(uint64_t uid)
{
	return uid >= kFirstApplicationUid && uid <= 19999;
}

inline bool validApplicationUid(const nlohmann::json &record)
{
	const auto user = record.find("user");
	const auto uid = record.find("uid");
	return user != record.end() && user->is_number_unsigned() && user->get<uint64_t>() == 0 &&
		uid != record.end() && uid->is_number_unsigned() && isApplicationUid(uid->get<uint64_t>());
}

} // namespace duckemu
