// SPDX-License-Identifier: GPL-2.0-only
#include <unicorn/unicorn.h>
#include <type_traits>

using RegionAt = uc_err (*)(uc_engine *, uint64_t, uc_mem_region *, bool *);
static_assert(std::is_same_v<decltype(&uc_mem_region_at), RegionAt>);

using BatchMap = uc_err (*)(uc_engine *, const uc_mem_map_ptr_entry *, size_t);
static_assert(std::is_same_v<decltype(&uc_mem_map_ptr_batch), BatchMap>);
static_assert(std::is_same_v<decltype(uc_mem_map_ptr_entry::address), uint64_t>);
static_assert(std::is_same_v<decltype(uc_mem_map_ptr_entry::size), uint64_t>);
static_assert(std::is_same_v<decltype(uc_mem_map_ptr_entry::perms), uint32_t>);
static_assert(std::is_same_v<decltype(uc_mem_map_ptr_entry::ptr), void *>);

// This program is only linked. Keep a real relocation even with optimization.
int main()
{
	BatchMap volatile batch = &uc_mem_map_ptr_batch;
	RegionAt volatile query = &uc_mem_region_at;
	return batch == nullptr || query == nullptr;
}
