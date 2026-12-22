// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/instance/initialization.hpp"
#include "common/id/ids.hpp"
#include "runtime/loader/dl_service.hpp"
#include "runtime/loader/elf/elf_image.hpp"
#include "runtime/loader/linker_config.hpp"
#include "runtime/loader/module_registry.hpp"
#include "runtime/loader/reloc/reloc_applier.hpp"
#include "runtime/loader/symbol_lookup.hpp"
#include "runtime/loader/tls/tls_layout.hpp"
#include "runtime/loader/virtual_modules/virtual_modules.hpp"
#include "runtime/vfs/runtime_vfs.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
class ThunkTable;
namespace observer
{
class EventBus;
class LoadTrace;
}
} // namespace duckemu::runtime

namespace duckemu::runtime::loader
{

class BionicGlobals;

// A constructor that still has to run. Dependencies come before dependants.
struct Initializer
{
	uint64_t handle = 0;
	GuestVA function;
};

// Maps a module graph into guest memory, relocates it and collects the
// constructors. It never runs guest code itself: the facade drains
// takeInitializers() and calls them through the scheduler, outside the
// execution lock it took for loading.
class ModuleLoader
{
    public:
	ModuleLoader(RuntimeMemory &memory,
		ThunkTable &thunks,
		observer::EventBus *events,
		std::vector<std::string> search_paths,
		const std::vector<std::string> &filesystem_roots = {},
		std::shared_ptr<const vfs::ApkLibraries> apk = {}, const std::string &write_root = {});

	ModuleLoader(const ModuleLoader &) = delete;
	ModuleLoader &operator=(const ModuleLoader &) = delete;

	[[nodiscard]] Result<uint64_t> load(std::string_view path);
	// Requires an idle loader. Rebinds host callbacks and copies guest values;
	// the caller restores the matching memory snapshot before executing child.
	Result<void> inheritRuntimeStateFrom(const ModuleLoader &source);

	// Ordinary dlopen inherits the namespace of the calling module.
	[[nodiscard]] Result<uint64_t> loadByName(std::string_view name, const Module *caller,
		const DlOpenOptions &options = {}, observer::LoadTrace *trace = nullptr);
	[[nodiscard]] Module &localGroupRoot(Module &owner) const;
	// Plan against the roots remaining after the caller releases its reference.
	// Callers keep the module graph stable while running all destructors.
	[[nodiscard]] std::vector<Module *> unloadOrder(Module &closing) const;
	[[nodiscard]] Result<void> unmapModule(const Module &module);
	void retainIfuncProvider(const IfuncFixup &fixup, GuestVA implementation);
	using GuestPathResolver = std::function<Result<std::string>(std::string_view, std::string *)>;
	void setInitialization(const std::shared_ptr<Initialization> &init) { initialization_ = init; }
	void setLinkerConfig(LinkerConfig config, GuestPathResolver resolve_path);
	// Describes host inputs without enabling Android namespace routing.
	using HostPathIdentityResolver = std::function<std::optional<std::string>(std::string_view)>;
	void setHostPathIdentityResolver(HostPathIdentityResolver resolver)
	{
		host_path_identity_resolver_ = std::move(resolver);
	}
	[[nodiscard]] Result<std::string> defaultLibraryPath() const;
	[[nodiscard]] uint64_t exportedNamespace(std::string_view name) const;
	[[nodiscard]] Result<uint64_t> createNamespace(const DlNamespaceOptions &options, const Module *caller);
	[[nodiscard]] Result<void> linkNamespaces(uint64_t from, uint64_t to, std::string_view sonames);

	[[nodiscard]] Result<GuestVA> lookup(uint64_t handle, std::string_view symbol) const;
	[[nodiscard]] Result<GuestVA> lookupGlobal(std::string_view symbol) const;

	// Guest dlsym on an ordinary handle: root first, then its DT_NEEDED closure
	// breadth first, constrained by the root's primary namespace. Host lookup
	// above remains exact-module. Definition metadata belongs to the actual
	// owner so the caller can resolve TLS and invoke IFUNC correctly.
	[[nodiscard]] Result<ResolvedSymbol> lookupResolved(uint64_t handle, std::string_view symbol) const;
	// Global lookup retains load-order scope and returns the same metadata.
	[[nodiscard]] Result<ResolvedSymbol> lookupGlobalResolved(std::string_view symbol) const;

	[[nodiscard]] const ModuleRegistry &registry() const
	{
		return registry_;
	}
	[[nodiscard]] size_t moduleCount() const
	{
		return registry_.size();
	}

	// Drains the constructors discovered by load() calls since the last drain.
	[[nodiscard]] std::vector<Initializer> takeInitializers();

	// IFUNC/IRELATIVE slots whose resolver still has to run in the guest.
	// Draining is mandatory after a load attempt, successful or not.
	[[nodiscard]] std::vector<IfuncFixup> takeIfuncFixups();

	// Writes a module's PT_TLS image into the calling thread's TLS block. Set by
	// RuntimeInstance once the main TLS instance exists.
	using TlsTemplateSink =
		std::function<Result<void>(int64_t tls_offset, const void *data, uint64_t size, uint64_t memsz)>;
	void setTlsTemplateSink(TlsTemplateSink sink)
	{
		tls_sink_ = std::move(sink);
	}

	[[nodiscard]] const TlsLayout &tlsLayout() const
	{
		return tls_layout_;
	}

	void setBionicGlobals(BionicGlobals *globals)
	{
		globals_ = globals;
		virtuals_.setBionicGlobals(globals);
	}

	// Guest address of the host thunk that implements bionic's
	// tlsdesc_resolver_dynamic. The loader writes it into TLSDESC descriptors
	// of modules that are not part of the static TLS block.
	void setDynamicTlsDescResolver(GuestVA resolver)
	{
		relocations_.setDynamicTlsDescResolver(resolver);
	}

	// linker_finalize_static_tls(): the startup graph is complete. Modules
	// loaded afterwards get dynamic TLS (DTV) instead of a static slot.
	void finalizeStaticTls();

	[[nodiscard]] bool staticTlsFinalized() const
	{
		return static_tls_finished_;
	}

	[[nodiscard]] const BionicGlobals *bionicGlobals() const
	{
		return globals_;
	}

	// Backs the __loader_dl* entry points. Set once the facade exists.
	void setDlService(DlService *service)
	{
		virtuals_.setDlService(service);
	}

    private:
	enum class LookupKind { Explicit, Caller, Anonymous, Default, Dependency };
	struct NamespaceSelection
	{
		std::string_view name;
		LookupKind kind;
		uint64_t local_group_root = 0;
	};
	[[nodiscard]] NamespaceSelection namespaceForCaller(const Module *caller) const;
	enum class PathOrigin { Guest, HostPreload };
	[[nodiscard]] std::string canonicalPath(const std::string &path) const;
	[[nodiscard]] Result<uint64_t> loadResolvedPath(const std::string &path, std::string_view namespace_name,
		const DlOpenOptions &options, std::string guest_path, observer::LoadTrace *trace,
		PathOrigin origin = PathOrigin::Guest, uint64_t local_group_root = 0);
	[[nodiscard]] Result<uint64_t> loadInNamespace(std::string_view name, NamespaceSelection selection,
		const DlOpenOptions &options, observer::LoadTrace *trace);
	[[nodiscard]] Result<Module *> loadImage(const std::string &path, ElfImage image,
		vfs::LibraryFile file, const MappedFileSlice &mapping,
		std::string_view namespace_name, const DlOpenOptions &options, std::string guest_path,
		observer::LoadTrace *trace, uint64_t local_group_root);
	[[nodiscard]] Result<Module *> loadVirtual(std::string_view soname);
	[[nodiscard]] Result<void> mapSegments(Module &module, const ElfImage &image, const MappedFileSlice &mapping);
	Result<void> unmapSegments(const Module &module);
	Result<void> releaseSegment(const Module &module, uint64_t start, uint64_t size);
	[[nodiscard]] Result<uint64_t> allocateBase(uint64_t span, uint64_t align);
	void collectInitializers(Module &module);

	std::shared_ptr<Initialization> initialization_;
	RuntimeMemory &memory_;
	observer::EventBus *events_;
	vfs::RuntimeVfs vfs_;
	LinkerConfig linker_config_;
	std::vector<std::string> namespace_handles_;
	std::string anonymous_namespace_;
	GuestPathResolver guest_path_resolver_;
	HostPathIdentityResolver host_path_identity_resolver_;
	ModuleRegistry registry_;
	VirtualBionic virtuals_;
	SymbolResolver resolver_;
	std::vector<IfuncFixup> ifunc_fixups_;
	RelocApplier relocations_;
	TlsLayout tls_layout_;
	bool static_tls_finished_ = false;
	TlsTemplateSink tls_sink_;
	BionicGlobals *globals_ = nullptr;
	std::vector<Initializer> initializers_;
	uint64_t next_base_;
};

} // namespace duckemu::runtime::loader
