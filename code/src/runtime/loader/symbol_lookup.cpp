// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/loader/symbol_lookup.hpp"

#include <deque>
#include <unordered_set>

namespace duckemu::runtime::loader
{
namespace
{

constexpr uint8_t kStbGlobal = 1;
constexpr uint8_t kStbWeak = 2;
constexpr uint8_t kSttTls = 6;

} // namespace

SymbolResolver::SymbolResolver(ModuleRegistry &registry, VirtualBionic &virtuals)
	: registry_(registry)
	, virtuals_(virtuals)
{
}

const ElfSymbol *SymbolResolver::findDefinition(const Module &module, std::string_view name,
	const ElfVersion *version)
{
	if (module.is_virtual)
	{
		return nullptr;
	}

	// Android's find_verdef_version_index falls back to VER_NDX_GLOBAL
	// when the provider has no such version. A request without a version
	// may bind only the non-hidden (default) definition.
	uint16_t wanted = 1;
	if (version)
	{
		for (const auto &[index, candidate] : module.versions)
		{
			if (candidate.definition && candidate.hash == version->hash && candidate.name == version->name)
			{
				wanted = index;
				break;
			}
		}
	}
	const ElfSymbol *weak = nullptr;
	for (const ElfSymbol &symbol : module.symbols)
	{
		if (symbol.name != name || symbol.undefined() || symbol.name.empty())
		{
			continue;
		}
		if (version ? symbol.version_index != wanted : symbol.version_hidden) continue;
		const uint8_t bind = symbol.bind();
		if (bind == kStbGlobal)
		{
			return &symbol;
		}
		if (bind == kStbWeak && weak == nullptr)
		{
			weak = &symbol;
		}
	}
	return weak;
}

bool SymbolResolver::findDefined(const Module &module, std::string_view name, GuestVA &address)
{
	const ElfSymbol *symbol = findDefinition(module, name);
	if (symbol == nullptr)
	{
		return false;
	}
	address = GuestVA{ module.base + symbol->value };
	return true;
}

Result<ResolvedSymbol> SymbolResolver::resolve(const Module &requester,
	std::string_view name,
	bool weak_reference, const ElfVersion *version) const
{
	if (const ElfSymbol *symbol = findDefinition(requester, name, version))
	{
		return ResolvedSymbol{ GuestVA{ requester.base + symbol->value },
			const_cast<Module *>(&requester),
			false,
			symbol->type(),
			symbol->value };
	}

	// DT_NEEDED closure, breadth first, in load order.
	std::unordered_set<uint64_t> visited;
	std::deque<const Module *> queue;
	visited.insert(requester.handle);
	for (uint64_t needed : requester.dependencies)
	{
		if (Module *dependency = registry_.findByHandle(needed))
		{
			if (visited.insert(dependency->handle).second)
			{
				queue.push_back(dependency);
			}
		}
	}
	while (!queue.empty())
	{
		const Module *module = queue.front();
		queue.pop_front();
		if (const ElfSymbol *symbol = findDefinition(*module, name, version))
		{
			return ResolvedSymbol{ GuestVA{ module->base + symbol->value },
				const_cast<Module *>(module),
				false,
				symbol->type(),
				symbol->value };
		}
		for (uint64_t needed : module->dependencies)
		{
			if (Module *dependency = registry_.findByHandle(needed))
			{
				if (visited.insert(dependency->handle).second)
				{
					queue.push_back(dependency);
				}
			}
		}
	}

	// Search the requesting namespace in load order.
	for (const auto &module : registry_.modules())
	{
		if (module->is_virtual || visited.contains(module->handle) || module->linker_namespace != requester.linker_namespace)
		{
			continue;
		}
		if (const ElfSymbol *symbol = findDefinition(*module, name, version))
		{
			return ResolvedSymbol{ GuestVA{ module->base + symbol->value },
				module.get(),
				false,
				symbol->type(),
				symbol->value };
		}
	}

	// Only linker callbacks have process-wide scope. Never satisfy an
	// unrelated DSO's missing HWUI import through a transitive dependency.
	if (virtuals_.canImport(requester.needed, name))
	{
		auto thunk = virtuals_.resolve(name);
		if (!thunk.ok())
		{
			return thunk.error();
		}
		return ResolvedSymbol{ thunk.value(), nullptr, true, 0, 0 };
	}

	if (weak_reference)
	{
		return ResolvedSymbol{ GuestVA{}, nullptr, false, 0, 0 };
	}

	std::string message = "undefined symbol '" + std::string(name) +
		(version ? "@" + version->name : "") + "' referenced by " + requester.soname;
	return Error{ ErrorCode::NotFound, std::move(message) };
}

Result<ResolvedTlsSymbol> SymbolResolver::resolveTls(const Module &requester,
	std::string_view name,
	bool weak_reference, const ElfVersion *version) const
{
	auto fromModule = [&](const Module &module, const ElfSymbol &symbol) -> Result<ResolvedTlsSymbol> {
		if (symbol.type() != kSttTls)
		{
			return Error{ ErrorCode::InvalidArgument,
				module.soname + ": TLS relocation references non-TLS symbol '" +
					std::string(name) + "'" };
		}
		if (!module.has_tls)
		{
			return Error{ ErrorCode::InvalidArgument,
				module.soname + ": TLS symbol '" + std::string(name) +
					"' is defined in a module without PT_TLS" };
		}
		return ResolvedTlsSymbol{ &module, symbol.value, false };
	};

	if (const ElfSymbol *symbol = findDefinition(requester, name, version))
	{
		return fromModule(requester, *symbol);
	}

	std::unordered_set<uint64_t> visited;
	std::deque<const Module *> queue;
	visited.insert(requester.handle);
	for (uint64_t needed : requester.dependencies)
	{
		if (Module *dependency = registry_.findByHandle(needed))
		{
			if (visited.insert(dependency->handle).second)
			{
				queue.push_back(dependency);
			}
		}
	}
	while (!queue.empty())
	{
		const Module *module = queue.front();
		queue.pop_front();
		if (const ElfSymbol *symbol = findDefinition(*module, name, version))
		{
			return fromModule(*module, *symbol);
		}
		for (uint64_t needed : module->dependencies)
		{
			if (Module *dependency = registry_.findByHandle(needed))
			{
				if (visited.insert(dependency->handle).second)
				{
					queue.push_back(dependency);
				}
			}
		}
	}

	for (const auto &module : registry_.modules())
	{
		if (module->is_virtual || visited.contains(module->handle) || module->linker_namespace != requester.linker_namespace)
		{
			continue;
		}
		if (const ElfSymbol *symbol = findDefinition(*module, name, version))
		{
			return fromModule(*module, *symbol);
		}
	}

	if (weak_reference)
	{
		return ResolvedTlsSymbol{ nullptr, 0, true };
	}

	return Error{ ErrorCode::NotFound,
		"undefined TLS symbol '" + std::string(name) + (version ? "@" + version->name : "") +
			"' referenced by " + requester.soname };
}

Result<GuestVA> SymbolResolver::lookupExported(const Module &module, std::string_view name) const
{
	if (module.is_virtual)
	{
		if (!virtuals_.declares(module.soname, name))
		{
			return Error{ ErrorCode::NotFound,
				"virtual module " + module.soname + " does not provide '" + std::string(name) + "'" };
		}
		return virtuals_.resolve(name);
	}

	GuestVA address;
	if (!findDefined(module, name, address))
	{
		return Error{ ErrorCode::NotFound,
			module.soname + " does not export '" + std::string(name) + "'" };
	}
	return address;
}

} // namespace duckemu::runtime::loader
