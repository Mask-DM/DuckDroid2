// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/instance/runtime_instance_impl.hpp"

#include <algorithm>
#include <cassert>
#include <elf.h>
#include <span>

#include <CFIShadow.h>

namespace duckemu::runtime
{
namespace
{
// Match libdl's reported range, including reserved-address dlopen in the
// high mmap arena. The anonymous backing commits only touched pages.
constexpr uint64_t kGuestShadowSize = (CFIShadow::kShadowSize + kGuestPageSize - 1) & ~(kGuestPageSize - 1);

class CFIShadowWriter : public CFIShadow
{
    public:
	using ShadowWrite = std::span<uint16_t>;

	Result<void> publish(RuntimeMemory &memory, GuestVA shadow,
		const loader::Module &module, const loader::ModuleLoader &modules);
	Result<void> invalidate(RuntimeMemory &memory, GuestVA shadow, const loader::Module &module);

    private:
	uint64_t first_offset_ = 0;
	std::vector<uint16_t> entries_;

	uint16_t *MemToShadow(uintptr_t address)
	{
		return entries_.data() + (MemToShadowOffset(address) - first_offset_) / sizeof(uint16_t);
	}

	Result<GuestVA> prepare(GuestVA shadow, const loader::Module &module);
	void AddConstant(uintptr_t begin, uintptr_t end, uint16_t value);
	void AddUnchecked(uintptr_t begin, uintptr_t end);
	void AddInvalid(uintptr_t begin, uintptr_t end);
	void Add(uintptr_t begin, uintptr_t end, uintptr_t cfi_check);
};

// publish() validates alignment before entering the AOSP encoder.
#define CHECK(condition) assert(condition)
#include <linker_cfi.inc>
#undef CHECK

Result<GuestVA> CFIShadowWriter::prepare(GuestVA shadow, const loader::Module &module)
{
	const uint64_t begin = module.base;
	const uint64_t end = begin + module.span;
	if (end <= begin || MemToShadowOffset(end - 1) >= kGuestShadowSize)
	{
		return Error{ ErrorCode::Unsupported, "module outside CFI shadow: " + module.soname };
	}

	first_offset_ = MemToShadowOffset(begin);
	const size_t bytes = MemToShadowOffset(end - 1) + sizeof(uint16_t) - first_offset_;
	entries_.resize(bytes / sizeof(uint16_t));
	return GuestVA{ shadow.value() + first_offset_ };
}

Result<void> CFIShadowWriter::invalidate(RuntimeMemory &memory, GuestVA shadow, const loader::Module &module)
{
	auto destination = prepare(shadow, module);
	if (!destination.ok()) return destination.error();
	AddInvalid(module.base, module.base + module.span);
	return memory.write(destination.value(), entries_.data(), entries_.size() * sizeof(uint16_t));
}

Result<void> CFIShadowWriter::publish(RuntimeMemory &memory, GuestVA shadow,
	const loader::Module &module, const loader::ModuleLoader &modules)
{
	auto destination = prepare(shadow, module);
	if (!destination.ok()) return destination.error();
	const uint64_t begin = module.base;
	const uint64_t end = begin + module.span;
	const size_t bytes = entries_.size() * sizeof(uint16_t);
	if (auto read = memory.read(destination.value(), entries_.data(), bytes); !read.ok())
	{
		return read.error();
	}
	if (std::any_of(entries_.begin(), entries_.end(), [](auto value) { return value != kInvalidShadow; }))
	{
		return Error{ ErrorCode::Unsupported, "overlapping CFI shadow: " + module.soname };
	}

	// Lookup must stay local: a dependency's check cannot validate this DSO.
	auto symbol = modules.lookup(module.handle, "__cfi_check");
	if (!symbol.ok())
	{
		if (symbol.error().code != ErrorCode::NotFound)
		{
			return symbol.error();
		}
		AddUnchecked(begin, end);
	}
	else
	{
		const uint64_t check = symbol.value().value();
		const uint64_t offset = check - begin;
		if (check % kCfiCheckAlign != 0 || !module.contains(check) ||
		    std::none_of(module.segments.begin(), module.segments.end(), [offset](const auto &segment)
		    {
			    return (segment.flags & PF_X) && offset >= segment.vaddr && offset - segment.vaddr < segment.memsz;
		    }))
		{
			return Error{ ErrorCode::InvalidArgument, "invalid __cfi_check: " + module.soname };
		}
		Add(begin, end, check);
		if (std::find(entries_.begin(), entries_.end(), kUncheckedShadow) != entries_.end())
		{
			return Error{ ErrorCode::Unsupported, "CFI check offset overflow: " + module.soname };
		}
	}
	return memory.write(destination.value(), entries_.data(), bytes);
}
} // namespace

Result<void> RuntimeInstance::Impl::removeCfiShadow(const loader::Module &module)
{
	// The cursor tracks the scanned registry prefix even before the first
	// __cfi_check. Erasing a member shifts every following entry one slot.
	const auto &loaded = modules->registry().modules();
	const auto it = std::find_if(loaded.begin(), loaded.end(),
		[&module](const auto &entry) { return entry.get() == &module; });
	if (it == loaded.end()) return Error{ ErrorCode::Internal, "unregistered CFI module" };
	if (static_cast<size_t>(it - loaded.begin()) >= cfi_module_count) return {};
	if (cfi_shadow.value() != 0 && !module.is_virtual && module.span != 0)
	{
		CFIShadowWriter writer;
		auto invalidated = writer.invalidate(memory, cfi_shadow, module);
		if (!invalidated.ok()) return invalidated.error();
	}
	--cfi_module_count;
	return {};
}

Result<void> RuntimeInstance::Impl::updateCfiShadow(const GuestCall &call_guest)
{
	const auto &registry = modules->registry();
	const auto &loaded = registry.modules();
	const auto *libdl = registry.findBySoname("libdl.so");
	if (libdl == nullptr || libdl->is_virtual || (cfi_initialized && cfi_module_count == loaded.size()))
	{
		return {};
	}
	// Match CFIShadowWriter::MaybeInit. Until a DSO exports a check, a
	// fork should have no shadow range to scan. The first check covers
	// earlier modules too, including dependencies of the new load.
	if (cfi_shadow.value() == 0)
	{
		for (; cfi_module_count < loaded.size(); ++cfi_module_count)
		{
			const auto &module = *loaded[cfi_module_count];
			if (!module.is_virtual && module.state == loader::ModuleState::Loaded &&
				modules->lookup(module.handle, "__cfi_check").ok())
			{
				break;
			}
		}
		if (cfi_module_count == loaded.size()) return {};
		cfi_module_count = 0;
	}
	auto init = modules->lookup(libdl->handle, "__cfi_init");
	if (!init.ok())
	{
		return init.error();
	}
	if (cfi_shadow.value() == 0)
	{
		auto mapping = memory.mapAnonymous(GuestVA{ kAnonymousArenaBase - kGuestShadowSize },
			kGuestShadowSize, PermRead, "cfi-shadow", false);
		if (!mapping.ok())
		{
			return mapping.error();
		}
		cfi_shadow = mapping.value();
	}
	CFIShadowWriter writer;
	for (; cfi_module_count < loaded.size(); ++cfi_module_count)
	{
		const auto &module = *loaded[cfi_module_count];
		if (!module.is_virtual && module.state == loader::ModuleState::Loaded && module.span != 0)
		{
			if (auto result = writer.publish(memory, cfi_shadow, module, *modules); !result.ok())
			{
				return result.error();
			}
		}
	}
	if (!cfi_initialized)
	{
		auto called = call_guest(init.value(), { cfi_shadow.value() });
		if (!called.ok())
		{
			return called.error();
		}
		// __cfi_init returns libdl's dedicated page containing the table
		// address. Match NotifyLibDl before running any DSO constructor.
		const GuestVA slot{ static_cast<uint64_t>(called.value()) };
		uint64_t published = 0;
		if (!libdl->contains(slot.value()) || slot.value() % kGuestPageSize != 0 ||
		    !memory.read(slot, &published, sizeof(published)).ok() || published != cfi_shadow.value())
		{
			return Error{ ErrorCode::EmulationFault, "libdl did not publish the CFI shadow" };
		}
		auto sealed = memory.protect(slot, kGuestPageSize, PermRead);
		if (!sealed.ok()) return sealed.error();
		cfi_initialized = true;
	}
	return {};
}
} // namespace duckemu::runtime
