// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/svc/syscall_names.hpp"

namespace duckemu::runtime::svc
{
namespace
{

struct Entry
{
	uint32_t number;
	const char *name;
};

// The same ordered UAPI table supplies the dispatcher constants.
constexpr Entry kSyscallNames[] = {
#define DUCKEMU_SYSCALL(symbol, number, name) { number, name },
#define DUCKEMU_ERRNO(symbol, number)
#include "duckemu_arm64_uapi.inc"
#undef DUCKEMU_ERRNO
#undef DUCKEMU_SYSCALL
};

constexpr size_t kSyscallNameCount = sizeof(kSyscallNames) / sizeof(kSyscallNames[0]);

} // namespace

std::string_view syscallName(uint32_t number) noexcept
{
	size_t low = 0;
	size_t high = kSyscallNameCount;
	while (low < high)
	{
		const size_t middle = low + (high - low) / 2;
		if (kSyscallNames[middle].number < number)
		{
			low = middle + 1;
		}
		else
		{
			high = middle;
		}
	}
	if (low < kSyscallNameCount && kSyscallNames[low].number == number)
	{
		return kSyscallNames[low].name;
	}
	return {};
}

} // namespace duckemu::runtime::svc
