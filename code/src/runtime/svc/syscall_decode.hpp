// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace duckemu::runtime
{
class RuntimeMemory;
namespace vfs
{
class VirtualFileSystem;
}
}

namespace duckemu::runtime::svc
{

// Renders one syscall as the guest issued it, shaped like a call:
//   openat(dirfd=AT_FDCWD, path='/proc/self/status', flags=O_RDONLY) = 0x3
//   clone(flags=CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID|SIGCHLD, newsp=0x0, ...) = -EINVAL
//
// Strings and buffers are read from guest memory, so the caller invokes this
// while the calling thread is stopped in its SVC hook or right before it
// resumes there: what is printed is what that call really used. A static
// image read later cannot tell that, and is where "which string was that
// pointer" errors come from. Open descriptors are named through `vfs` when a
// table is given, because descriptor numbers are reused.
std::string decodeSyscallArgs(const std::string &name,
	const std::array<uint64_t, 6> &args,
	uint64_t result,
	const RuntimeMemory &memory,
	const vfs::VirtualFileSystem *vfs);

// The name of a positive errno value ("ENOENT" for 2); empty when the value
// is not in the table.
[[nodiscard]] std::string errnoName(uint64_t value);

// The tables explainFlags knows, by name.
[[nodiscard]] std::vector<std::string> flagTableNames();

// What a value is made of under one table: for a reader that must not
// overlook a bit. `names` are the pieces of `text` in order; `unnamed` is
// the set of bits of the value that no entry of the table names.
struct FlagParts
{
	// Empty when there is no table of that name.
	std::string text;
	std::vector<std::string> names;
	uint64_t unnamed = 0;
};

// Explains `value` with the table of that name, for readers outside the SVC
// path (the MCP tools). The names are those of flagTableNames(). Bit sets
// name every bit they know and show the rest in hex; a value that is one of
// a list prints that name alone.
[[nodiscard]] FlagParts explainFlags(const std::string &table, uint64_t value);

// The text of explainFlags; empty when there is no such table.
[[nodiscard]] std::string describeFlags(const std::string &table, uint64_t value);

} // namespace duckemu::runtime::svc
