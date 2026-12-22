// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/loader/module_registry.hpp"

#include <utility>

namespace duckemu::runtime::loader
{

Module &ModuleRegistry::add(std::unique_ptr<Module> module)
{
	module->handle = next_handle_++;
	Module &reference = *module;
	modules_.push_back(std::move(module));
	reindex();
	return reference;
}

void ModuleRegistry::erase(uint64_t handle)
{
	for (auto it = modules_.begin(); it != modules_.end(); ++it)
	{
		if ((*it)->handle == handle)
		{
			modules_.erase(it);
			reindex();
			return;
		}
	}
}

void ModuleRegistry::copyRuntimeStateFrom(const ModuleRegistry &source)
{
	modules_.clear();
	modules_.reserve(source.modules_.size());
	for (const auto &module : source.modules_)
	{
		modules_.push_back(std::make_unique<Module>(*module));
	}
	next_handle_ = source.next_handle_;
	reindex();
}

void ModuleRegistry::reindex()
{
	by_soname_.clear();
	by_handle_.clear();
	for (size_t i = 0; i < modules_.size(); ++i)
	{
		// An explicit path may load another object with the same SONAME.
		// Bare-name lookup still selects the first module in load order.
		by_soname_.try_emplace(modules_[i]->soname, i);
		by_handle_[modules_[i]->handle] = i;
	}
}

Module *ModuleRegistry::findBySoname(std::string_view soname) const
{
	const auto it = by_soname_.find(std::string(soname));
	return it == by_soname_.end() ? nullptr : modules_[it->second].get();
}

Module *ModuleRegistry::findByHandle(uint64_t handle) const
{
	const auto it = by_handle_.find(handle);
	return it == by_handle_.end() ? nullptr : modules_[it->second].get();
}

const Module *ModuleRegistry::findHostPreload(std::string_view path, std::string_view soname) const
{
	const Module *first = nullptr;
	for (const auto &module : modules_)
	{
		if (module->is_virtual || !module->linker_namespace.empty() || module->backing.member) continue;
		// A replacement at a registered path always gets a fresh image.
		if (module->path == path) return nullptr;
		if (!first && module->soname == soname) first = module.get();
	}
	return first;
}

Module *ModuleRegistry::findContaining(uint64_t address) const
{
	for (const auto &module : modules_)
	{
		if (module->contains(address))
		{
			return module.get();
		}
	}
	return nullptr;
}

} // namespace duckemu::runtime::loader
