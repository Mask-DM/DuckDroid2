// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/threads/signal_state.hpp"

#include "runtime/memory/address_space.hpp"
#include "runtime/svc/syscall_numbers.hpp"

namespace duckemu::runtime::threads
{

int64_t SignalStack::install(SignalStack next, uint64_t current_sp)
{
	if (contains(current_sp))
	{
		return -svc::kEperm;
	}
	const uint32_t mode = static_cast<uint32_t>(next.flags) & ~kSignalStackAutoDisarm;
	if (mode == kSignalStackDisable)
	{
		next.sp = 0;
		next.size = 0;
	}
	else if (mode != 0 && mode != kSignalStackOnStack)
	{
		return -svc::kEinval;
	}
	else if (next.size < kSignalStackMinSize)
	{
		return -svc::kEnomem;
	}
	// Like Linux, validate access to the stack itself only at delivery.
	next.padding = 0;
	*this = next;
	return 0;
}

bool signalMemoryAccessible(const RuntimeMemory &memory, GuestVA address, uint64_t size, uint32_t permissions)
{
	uint64_t cursor = untagAddress(address.value());
	if (size > (uint64_t{ 1 } << kAddressTagShift) - cursor)
	{
		return false;
	}
	const uint64_t end = cursor + size;
	while (cursor < end)
	{
		const auto region = memory.regionAt(GuestVA{ cursor });
		if (!region || (region->perms & permissions) != permissions || cursor >= region->backedEnd())
		{
			return false;
		}
		cursor = region->backedEnd();
	}
	return true;
}

} // namespace duckemu::runtime::threads
