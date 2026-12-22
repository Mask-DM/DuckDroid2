// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdio>
#include <nlohmann/json.hpp>

#include "runtime/memory/execution_fault.hpp"

namespace duckemu::runtime
{

// CLI and MCP share the same bounded, metadata-only representation.
inline nlohmann::json faultJson(const ExecutionFault &fault, const char *source)
{
	using Json = nlohmann::json;
	constexpr std::array mappings{ "unavailable", "unmapped", "backend_missing", "runtime_missing",
		"permission_mismatch", "access_denied", "consistent" };
	constexpr std::array checks{ "not_run", "match", "mismatch", "unavailable" };
	auto hex = [](uint64_t value) {
		char text[19];
		std::snprintf(text, sizeof(text), "0x%llx", static_cast<unsigned long long>(value));
		return std::string(text);
	};
	auto perms = [](auto bits) -> Json { return bits ? Json(*bits) : Json(nullptr); };
	const auto info = memoryErrorInfo(fault.error);
	if (!info.code) return nullptr;
	return Json{ { "source", source }, { "uc_error", info.code }, { "tid", fault.tid }, { "pc", hex(fault.pc) },
		{ "access", info.access },
		{ "address", hex(fault.address) }, { "size", fault.size }, { "checked_address", hex(fault.checked_address) },
		{ "runtime_perms", perms(fault.runtime_perms) }, { "backend_perms", perms(fault.backend_perms) },
		{ "mapping", mappings[static_cast<size_t>(fault.mapping)] },
		{ "mirror", checks[static_cast<size_t>(fault.mirror)] } };
}

} // namespace duckemu::runtime
