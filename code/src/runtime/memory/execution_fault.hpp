// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <optional>

namespace duckemu::runtime
{

enum class MappingStatus
{
	Unavailable, Unmapped, BackendMissing, RuntimeMissing, PermissionMismatch, AccessDenied, Consistent
};

enum class MirrorCheck { NotRun, Match, Mismatch, Unavailable };

// A value snapshot, never a reference to an engine or a region. A missing
// mapping is distinct from a mapped page with PROT_NONE.
struct ExecutionFault
{
	uint32_t error = 0;
	uint32_t tid = 0;
	uint64_t pc = 0;
	uint64_t address = 0;
	uint32_t size = 0;
	uint64_t checked_address = 0;
	std::optional<uint32_t> runtime_perms;
	std::optional<uint32_t> backend_perms;
	MappingStatus mapping = MappingStatus::Unavailable;
	MirrorCheck mirror = MirrorCheck::NotRun;
	bool alignment_rmw = false; // RMW and plain stores share the same backend error.
};

struct MemoryErrorInfo
{
	const char *code;
	const char *access;
	uint32_t permission;
};

[[nodiscard]] MemoryErrorInfo memoryErrorInfo(uint32_t error);

} // namespace duckemu::runtime
