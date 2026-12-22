// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/id/ids.hpp"
#include "runtime/loader/elf/elf_image.hpp"
#include "runtime/vfs/runtime_vfs.hpp"

namespace duckemu::runtime::loader
{

enum class ModuleState : uint8_t
{
	Loading = 0,
	Loaded,
};

// One loaded object. Virtual bionic modules have no image, no base and no
// segments; their symbols resolve to thunk-page addresses on demand.
struct Module
{
	uint64_t handle = 0;
	std::string path;
	vfs::LibraryFile backing;
	std::string directory; // of `path`, used to resolve this module's DT_NEEDED
	// Canonical guest identity established at load time; empty when the host
	// input has no verified path in the mounted guest file systems.
	std::string guest_path;
	std::string soname;
	std::string linker_namespace;
	std::optional<std::string> reservation_name;
	bool is_virtual = false;

	uint64_t base = 0;
	uint64_t entry_point = 0;
	uint64_t span = 0;
	uint64_t align = 1;

	std::vector<ElfSegment> segments;
	std::vector<ElfSymbol> symbols;
	ElfVersions versions;
	std::vector<std::string> needed;
	std::vector<uint64_t> dependencies;
	// A relocation may bind outside DT_NEEDED. Keep its owner alive without
	// extending the dlsym(handle) search scope.
	std::vector<uint64_t> providers;
	void retainProvider(const Module *owner)
	{
		if (owner && owner != this && std::ranges::find(providers, owner->handle) == providers.end())
			providers.push_back(owner->handle);
	}

	// dl_iterate_phdr and AT_PHDR borrow the loaded table when possible.
	// Only a separate fallback mapping needs its own rollback.
	GuestVA phdr;
	uint16_t phnum = 0;
	bool owns_phdr = false;

	ElfTlsTemplate tls;
	bool has_tls = false;
	int64_t tls_offset = 0;        // relative to the thread pointer (static only)
	uint32_t tls_module_id = 0;    // 1-based, for DTPMOD64 / DTV
	bool tls_static = false;       // false after linker_finalize_static_tls
	// Generation in which this module was registered. A dynamic TLSDESC
	// descriptor carries it so the resolver can detect an outdated DTV.
	uint64_t tls_first_generation = 0;
	// TLSDESC arguments belong to the requesting module, which may have
	// no PT_TLS of its own. Only the last page can have free slots.
	std::vector<GuestVA> tlsdesc_pages;
	uint64_t tlsdesc_used = 0;

	// A thread-local destructor holds its local load group. Store guest
	// DSO addresses and registry handles so a fork owns independent counts.
	uint64_t local_group_root = 0;
	std::unordered_map<uint64_t, uint64_t> tls_dtors;

	GuestVA init_function;
	GuestVA init_array;
	uint64_t init_array_size = 0;
	GuestVA fini_function;
	GuestVA fini_array;
	uint64_t fini_array_size = 0;

	uint64_t guest_opens = 0;
	bool pinned = false; // Host root, runtime service or NODELETE.

	ModuleState state = ModuleState::Loading;

	// Symbol name -> absolute guest address. Filled by the resolver; virtual
	// modules create thunks here, real modules cache lookups into themselves.
	std::unordered_map<std::string, GuestVA> resolved;

	[[nodiscard]] const ElfVersion *versionOf(const ElfSymbol &symbol) const
	{
		if (symbol.version_index <= 1) return nullptr;
		auto version = versions.find(symbol.version_index);
		return version == versions.end() ? nullptr : &version->second;
	}

	[[nodiscard]] std::string_view guestDisplayPath() const
	{
		if (!guest_path.empty())
		{
			return guest_path;
		}
		const std::string_view name(soname);
		const size_t separator = name.find_last_of('/');
		return separator == std::string_view::npos ? name : name.substr(separator + 1);
	}

	[[nodiscard]] bool contains(uint64_t address) const
	{
		return !is_virtual && address >= base && address < base + span;
	}
};

} // namespace duckemu::runtime::loader
