// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/memory/region.hpp"

namespace duckemu::runtime
{

// One serialized request. The old regions and any new backing remain
// alive until the observer returns. Map also covers MAP_FIXED replacement.
struct MappingChange
{
	enum class Kind { Map, Unmap, Protect };
	Kind kind;
	GuestVA address;
	uint64_t size;
	uint32_t perms = PermNone;
	const Region *mapping = nullptr;
};

class MapObserver
{
    public:
	virtual ~MapObserver() = default;
	virtual Result<void> onMappingChange(const MappingChange &change) = 0;
};

// Implemented by the execution backend; called when the host writes an
// executable region (SMC). Guest writes are caught by the backend's memory
// hooks directly.
class CodeWriteNotifier
{
    public:
	virtual ~CodeWriteNotifier() = default;

	virtual void onCodeWritten(GuestVA address, uint64_t size) = 0;
};

} // namespace duckemu::runtime
