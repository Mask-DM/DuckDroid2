// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/loader/elf/elf_image.hpp"
#include "runtime/loader/module.hpp"
#include "runtime/loader/symbol_lookup.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
namespace observer
{
class EventBus;
}
} // namespace duckemu::runtime

namespace duckemu::runtime::loader
{

// An IFUNC (or IRELATIVE) relocation whose final value needs a guest call.
// The applier writes a placeholder so the relocation pass never runs guest
// code while the loader holds the execution lock; the facade resolves the
// fixup after releasing it.
struct IfuncFixup
{
	GuestVA place;
	GuestVA resolver;
	// ABS64 adds after calling the resolver. IRELATIVE already used its
	// addend to locate the resolver and never adds it to the result.
	uint64_t addend = 0;
};

// Eager binding only: no lazy PLT. Every relocation is
// written straight into guest memory, so code pages go through the usual
// RuntimeMemory invalidation path. IFUNC and IRELATIVE are queued instead of
// executed here (see IfuncFixup).
class RelocApplier
{
    public:
	RelocApplier(RuntimeMemory &memory,
		const SymbolResolver &resolver,
		observer::EventBus *events,
		std::vector<IfuncFixup> &ifunc_fixups);

	Result<void> apply(Module &module, const ElfImage &image);

	void copyRuntimeStateFrom(const RelocApplier &source)
	{
		tlsdesc_static_ = source.tlsdesc_static_;
		tlsdesc_weak_ = source.tlsdesc_weak_;
		tlsdesc_dynamic_ = source.tlsdesc_dynamic_;
		tlsdesc_ready_ = source.tlsdesc_ready_;
	}

	// bionic's tlsdesc_resolver_dynamic, implemented as a host thunk. The
	// descriptor is {func, arg} and arg points at a TlsDynamicResolverArg.
	void setDynamicTlsDescResolver(GuestVA resolver)
	{
		tlsdesc_dynamic_ = resolver;
	}

    private:
	struct TlsReference
	{
		const Module *owner = nullptr;
		uint64_t value = 0;
		bool weak = false;
	};

	Result<void> applyOne(Module &module, const ElfRelocation &relocation);
	Result<TlsReference> resolveTls(Module &module,
		uint32_t symbol_index,
		const ElfSymbol *symbol,
		bool weak_reference) const;
	Result<void> ensureTlsDescStubs();
	Result<GuestVA> allocateTlsDescArg(Module &requester, const Module &owner, uint64_t offset);

	RuntimeMemory &memory_;
	const SymbolResolver &resolver_;
	observer::EventBus *events_;
	std::vector<IfuncFixup> &ifunc_fixups_;

	GuestVA tlsdesc_static_{};
	GuestVA tlsdesc_weak_{};
	GuestVA tlsdesc_dynamic_{};
	bool tlsdesc_ready_ = false;
};

} // namespace duckemu::runtime::loader
