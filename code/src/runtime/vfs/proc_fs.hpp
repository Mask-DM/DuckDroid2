// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
namespace device
{
struct DeviceProfile;
}
}

namespace duckemu::runtime::vfs
{

class FdTable;

struct ProcTask
{
	uint32_t tid;
	std::string comm;
	int32_t nice_value;
};

struct ProcThreadInfo
{
	uint32_t tid = 0;
	std::string comm;
	std::string leader_comm;
	uint64_t thread_count = 1;
	std::vector<ProcTask> tasks;
	int32_t nice_value = 0;
	int32_t leader_nice_value = 0;
};

struct ProcContext
{
	uint32_t pid = 0;
	uint32_t tid = 0;
	uint32_t parent_pid = 0;
	uint64_t initial_stack_pointer = 0;
	uint32_t umask = 022;
	uint32_t tracer_pid = 0;
	bool trace_stopped = false;
	std::string progname = "duckemu";
	std::string comm = "duckemu";
	std::string leader_comm = "duckemu";
	int32_t nice_value = 0;
	int32_t leader_nice_value = 0;
	const FdTable *descriptors = nullptr;
	std::function<Result<std::string>(uint32_t)> fd_info;
	RuntimeMemory *memory = nullptr;
	std::function<std::string(GuestVA, std::string_view)> resolve_region_name;
	uint64_t thread_count = 1;
	std::vector<ProcTask> tasks;
	std::function<Result<std::pair<GuestVA, uint64_t> >()> auxv;
	// Device identity; null keeps generic defaults.
	const device::DeviceProfile *device = nullptr;
};

// Both views borrow from the lookup arguments. A null task denotes the process.
struct ProcPath
{
	std::string_view name;
	const ProcTask *task;
};

[[nodiscard]] std::optional<uint32_t> procNumber(std::string_view component);
[[nodiscard]] std::optional<ProcPath> procPath(std::string_view relative, const ProcContext &context);
[[nodiscard]] bool isProcPath(std::string_view path);

// A generator for a known /proc/self file, or nullopt when the path is under
// /proc but not emulated (the caller answers ENOENT).
[[nodiscard]] std::optional<std::function<Result<std::string>()> > makeGenerator(std::string_view path,
	const ProcContext &context);

} // namespace duckemu::runtime::vfs
