// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/memory/thunk/thunk_table.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
}

namespace duckemu::runtime::loader
{

class BionicGlobals;
class DlService;

// Per-instance state behind the __loader_dl* thunks: the service pointer, the
// replaceable dlerror message, immutable module/symbol strings, and nested
// dl_phdr_info callback frames. Shared with the thunks so its lifetime is
// independent of this object.
struct DlStubState;

// Only linker callbacks and explicit private platform imports are virtual.
// Public Android entry points are resolved from guest ELF files.
class VirtualBionic
{
    public:
	VirtualBionic(RuntimeMemory &memory, ThunkTable &thunks);

	// True for the module names that are satisfied without a file.
	[[nodiscard]] bool isVirtualModule(std::string_view soname) const noexcept;

	// Public lookup, including guest dlsym. Excludes private service imports.
	[[nodiscard]] bool declares(std::string_view module_soname, std::string_view symbol) const noexcept;

	// Relocation scope also admits services requested directly via DT_NEEDED.
	[[nodiscard]] bool canImport(std::span<const std::string> needed, std::string_view symbol) const noexcept;

	// Creates (once) the thunk that implements `symbol`.
	Result<GuestVA> resolve(std::string_view symbol);

	// Lets __loader_shared_globals return the guest libc_shared_globals block.
	void setBionicGlobals(BionicGlobals *globals)
	{
		bionic_globals_ = globals;
	}

	// Dispatches guest libdl requests to the owning runtime.
	void setDlService(DlService *service);

	// Rebuilds only supported factories at the parent's thunk indices. Copies
	// guest-address state into this instance's DlStubState, never host captures.
	Result<void> inheritRuntimeStateFrom(const VirtualBionic &source);

	// Diagnostics: how many symbols were served.
	[[nodiscard]] size_t resolvedCount() const
	{
		return thunks_by_name_.size();
	}

    private:
	ThunkTable &thunks_;
	BionicGlobals *bionic_globals_ = nullptr;
	std::shared_ptr<DlStubState> dl_;
	std::vector<std::pair<std::string, GuestVA> > thunks_by_name_;

	HostThunk makeStub(std::string_view symbol);
};

} // namespace duckemu::runtime::loader
