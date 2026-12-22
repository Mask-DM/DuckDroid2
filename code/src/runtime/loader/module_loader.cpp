// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/loader/module_loader.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <limits>
#include <memory>
#include <utility>
#include <unordered_set>

#include <elf.h>
#include <CFIShadow.h>

#include "common/log/logger.hpp"
#include "runtime/loader/bionic/shared_globals.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/memory/thunk/thunk_table.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/threads/tls/layout.hpp"

namespace duckemu::runtime::loader
{
using observer::LoadStage;
namespace
{

constexpr uint64_t kModuleAreaBase = 0x60000000;
constexpr uint64_t kModuleSlotSize = 0x1000000; // 16 MiB between module bases
constexpr uint64_t kMaxModuleAlign = 0x10000;
constexpr uint64_t kMaxSegments = 16;
constexpr uint64_t kNamespaceIsolated = 1;
constexpr uint64_t kNamespaceShared = 2;
constexpr uint64_t kNamespaceAlsoAnonymous = 0x10000000;
// libnativeloader sets this bit for the namespaces it creates for application
// class loaders. Bionic ignores unknown namespace bits; the runtime
// accepts this one and records it without changing resolution.
constexpr uint64_t kNamespaceClassLoader = 0x08000000;

std::vector<std::string> splitNamespaceList(std::string_view list)
{
	std::vector<std::string> entries;
	while (!list.empty())
	{
		const size_t split = list.find(':');
		const std::string_view entry = list.substr(0, split);
		if (!entry.empty())
		{
			entries.emplace_back(entry);
		}
		if (split == std::string_view::npos)
		{
			break;
		}
		list.remove_prefix(split + 1);
	}
	return entries;
}

void appendNamespacePaths(std::vector<std::string> &paths, std::string_view list)
{
	for (const std::string &entry : splitNamespaceList(list))
	{
		auto path = std::filesystem::path(entry).lexically_normal();
		if (path.is_absolute())
		{
			if (path.has_relative_path() && !path.has_filename())
			{
				path = path.parent_path();
			}
			paths.push_back(path.string());
		}
	}
}

std::string_view mappedFilename(const Module &module)
{
	const std::string_view path = module.guest_path.empty() ? module.path : module.guest_path;
	return path.substr(path.rfind('/') + 1);
}

bool inherited(const LinkerNamespaceConfig &policy, uint64_t handle)
{
	return std::find(policy.inherited_modules.begin(), policy.inherited_modules.end(), handle) !=
		policy.inherited_modules.end();
}

// A bare dlopen can refer back to an already mapped file whose DT_SONAME
// differs. Only consider it after normal resolution misses. Never export
// another namespace's filenames through a SONAME link.
const Module *findLoadedFile(const ModuleRegistry &registry, std::string_view name,
	std::string_view local, const LinkerNamespaceConfig *policy, observer::LoadTrace *trace)
{
	if (policy && policy->isolated && !policy->allowed_libraries.empty() &&
		std::find(policy->allowed_libraries.begin(), policy->allowed_libraries.end(), name) ==
			policy->allowed_libraries.end())
		return nullptr;

	const Module *found = nullptr;
	for (const auto &module : registry.modules())
	{
		if (module->is_virtual || module->state != ModuleState::Loaded || mappedFilename(*module) != name)
			continue;
		if (module->linker_namespace != local && !(policy && inherited(*policy, module->handle))) continue;
		if (found)
		{
			if (trace) trace->candidate("registered_file", "ambiguous");
			return nullptr;
		}
		found = module.get();
	}
	if (found && trace) trace->candidate("registered_file", "reused");
	return found;
}

uint32_t guestPermissions(uint32_t elf_flags)
{
	uint32_t perms = 0;
	if ((elf_flags & PF_R) != 0)
	{
		perms |= PermRead;
	}
	if ((elf_flags & PF_W) != 0)
	{
		perms |= PermWrite;
	}
	if ((elf_flags & PF_X) != 0)
	{
		perms |= PermExec;
	}
	return perms;
}

} // namespace

ModuleLoader::ModuleLoader(RuntimeMemory &memory,
	ThunkTable &thunks,
	observer::EventBus *events,
	std::vector<std::string> search_paths,
	const std::vector<std::string> &filesystem_roots,
	std::shared_ptr<const vfs::ApkLibraries> apk, const std::string &write_root)
	: memory_(memory)
	, events_(events)
	, vfs_(std::move(search_paths), filesystem_roots, std::move(apk), write_root)
	, virtuals_(memory, thunks)
	, resolver_(registry_, virtuals_)
	, relocations_(memory, resolver_, events, ifunc_fixups_)
	, next_base_(kModuleAreaBase)
{
}

Result<void> ModuleLoader::inheritRuntimeStateFrom(const ModuleLoader &source)
{
	if (!source.ifunc_fixups_.empty() || !source.initializers_.empty())
	{
		return Error{ ErrorCode::Unsupported, "fork while loader guest callbacks are pending" };
	}
	for (const auto &module : source.registry_.modules())
	{
		if (module->state != ModuleState::Loaded)
		{
			return Error{ ErrorCode::Unsupported, "fork while a module is loading: " + module->path };
		}
	}
	if (vfs_.searchPaths() != source.vfs_.searchPaths())
	{
		return Error{ ErrorCode::Unsupported, "fork loader search paths differ" };
	}
	if (auto inherited = virtuals_.inheritRuntimeStateFrom(source.virtuals_); !inherited.ok())
	{
		return inherited;
	}
	registry_.copyRuntimeStateFrom(source.registry_);
	linker_config_ = source.linker_config_;
	namespace_handles_ = source.namespace_handles_;
	anonymous_namespace_ = source.anonymous_namespace_;
	tls_layout_ = source.tls_layout_;
	static_tls_finished_ = source.static_tls_finished_;
	next_base_ = source.next_base_;
	relocations_.copyRuntimeStateFrom(source.relocations_);
	ifunc_fixups_.clear();
	initializers_.clear();
	return {};
}

void ModuleLoader::setLinkerConfig(LinkerConfig config, GuestPathResolver resolve_path)
{
	linker_config_ = std::move(config);
	guest_path_resolver_ = std::move(resolve_path);
	uint32_t ordinal = 0;
	for (auto &[name, policy] : linker_config_.namespaces)
	{
		policy.monitor_id = ++ordinal;
		if (policy.visible)
		{
			namespace_handles_.push_back(name);
		}
	}
	std::sort(namespace_handles_.begin(), namespace_handles_.end());
}

Result<std::string> ModuleLoader::defaultLibraryPath() const
{
	const auto policy = linker_config_.namespaces.find("default");
	if (policy == linker_config_.namespaces.end())
		return Error{ ErrorCode::Unsupported, "__loader_android_get_LD_LIBRARY_PATH: no default namespace" };
	std::string paths;
	for (const auto &path : policy->second.search_paths)
	{
		if (!paths.empty()) paths.push_back(':');
		paths += path;
	}
	return paths;
}

uint64_t ModuleLoader::exportedNamespace(std::string_view name) const
{
	const auto config = linker_config_.namespaces.find(std::string(name));
	if (config == linker_config_.namespaces.end() || !config->second.visible)
	{
		return 0;
	}
	const auto it = std::find(namespace_handles_.begin(), namespace_handles_.end(), name);
	return static_cast<uint64_t>(it - namespace_handles_.begin()) + 1;
}

ModuleLoader::NamespaceSelection ModuleLoader::namespaceForCaller(const Module *caller) const
{
	if (caller && !caller->linker_namespace.empty())
	{
		return { caller->linker_namespace, LookupKind::Caller };
	}
	if (!anonymous_namespace_.empty()) return { anonymous_namespace_, LookupKind::Anonymous };
	return { "default", LookupKind::Default };
}

Result<uint64_t> ModuleLoader::createNamespace(const DlNamespaceOptions &options, const Module *caller)
{
	if (!guest_path_resolver_)
	{
		return Error{ ErrorCode::Unsupported, "android_create_namespace: Android linker configuration is required" };
	}
	if (options.name.empty() || options.parent > namespace_handles_.size())
	{
		return Error{ ErrorCode::InvalidArgument, "android_create_namespace: missing name or invalid parent" };
	}
	if ((options.type & ~(kNamespaceIsolated | kNamespaceShared | kNamespaceAlsoAnonymous |
		kNamespaceClassLoader)) != 0)
	{
		return Error{ ErrorCode::Unsupported,
			"android_create_namespace: unsupported namespace flags " + std::to_string(options.type) };
	}
	const bool also_anonymous = (options.type & kNamespaceAlsoAnonymous) != 0;
	if (also_anonymous && !anonymous_namespace_.empty())
	{
		return Error{ ErrorCode::AlreadyExists, "android_create_namespace: an anonymous namespace already exists" };
	}

	const std::string_view parent = options.parent != 0 ?
		std::string_view(namespace_handles_[options.parent - 1]) : namespaceForCaller(caller).name;
	LinkerNamespaceConfig policy;
	policy.monitor_id = static_cast<uint32_t>(linker_config_.namespaces.size() + 1);
	policy.isolated = (options.type & kNamespaceIsolated) != 0;
	policy.class_loader = (options.type & kNamespaceClassLoader) != 0;
	appendNamespacePaths(policy.ld_library_paths, options.ld_library_path);
	appendNamespacePaths(policy.search_paths, options.default_library_path);
	appendNamespacePaths(policy.permitted_paths, options.permitted_path);
	if ((options.type & kNamespaceShared) != 0)
	{
		// AOSP linker.cpp create_namespace appends each parent path and snapshots the
		// parent's loaded modules and namespace links.
		const auto &parent_policy = linker_config_.namespaces.at(std::string(parent));
		policy.ld_library_paths.insert(policy.ld_library_paths.end(),
			parent_policy.ld_library_paths.begin(), parent_policy.ld_library_paths.end());
		policy.search_paths.insert(policy.search_paths.end(),
			parent_policy.search_paths.begin(), parent_policy.search_paths.end());
		policy.permitted_paths.insert(policy.permitted_paths.end(),
			parent_policy.permitted_paths.begin(), parent_policy.permitted_paths.end());
		policy.links = parent_policy.links;
		policy.inherited_modules = parent_policy.inherited_modules;
		for (const auto &module : registry_.modules())
		{
			if (module->linker_namespace == parent)
			{
				policy.inherited_modules.push_back(module->handle);
			}
		}
	}

	// Distinct class loaders can create private namespaces with the same name.
	const uint64_t handle = namespace_handles_.size() + 1;
	std::string key = std::string(options.name) + "@" + std::to_string(handle);
	while (linker_config_.namespaces.contains(key))
	{
		key += '@';
	}
	linker_config_.namespaces.emplace(key, std::move(policy));
	namespace_handles_.push_back(key);
	if (also_anonymous)
	{
		anonymous_namespace_ = std::move(key);
	}
	return handle;
}

Result<void> ModuleLoader::linkNamespaces(uint64_t from, uint64_t to, std::string_view sonames)
{
	if (from == 0 || from > namespace_handles_.size() || to > namespace_handles_.size())
	{
		return Error{ ErrorCode::InvalidArgument, "android_link_namespaces: invalid linker namespace" };
	}
	auto shared_libraries = splitNamespaceList(sonames);
	if (shared_libraries.empty() || std::any_of(shared_libraries.begin(), shared_libraries.end(),
		[](const std::string &name) { return name.find('/') != std::string::npos; }))
	{
		return Error{ ErrorCode::InvalidArgument, "android_link_namespaces: expected a list of SONAMEs" };
	}
	auto &source = linker_config_.namespaces.at(namespace_handles_[from - 1]);
	source.links.push_back({ to == 0 ? "default" : namespace_handles_[to - 1], std::move(shared_libraries) });
	return {};
}

Result<uint64_t> ModuleLoader::load(std::string_view path)
{
	auto loaded = loadResolvedPath(canonicalPath(std::string(path)), guest_path_resolver_ ? "default" : "",
		{}, {}, nullptr, PathOrigin::HostPreload);
	if (loaded.ok()) registry_.findByHandle(loaded.value())->pinned = true;
	return loaded;
}

Result<uint64_t> ModuleLoader::loadByName(std::string_view name, const Module *caller,
	const DlOpenOptions &options, observer::LoadTrace *trace)
{
	if (trace) trace->enter(LoadStage::Lookup);
	if (name.empty())
	{
		return Error{ ErrorCode::InvalidArgument, "empty library name" };
	}
	if (options.namespace_handle)
	{
		if (*options.namespace_handle == 0 || *options.namespace_handle > namespace_handles_.size())
		{
			return Error{ ErrorCode::InvalidArgument, "android_dlopen_ext: invalid linker namespace" };
		}
		return loadInNamespace(name, { namespace_handles_[*options.namespace_handle - 1], LookupKind::Explicit },
			options, trace);
	}
	if (guest_path_resolver_)
	{
		return loadInNamespace(name, namespaceForCaller(caller), options, trace);
	}
	if (name.find('/') != std::string_view::npos)
	{
		return loadResolvedPath(canonicalPath(std::string(name)), {}, options, {}, trace);
	}
	if (Module *existing = registry_.findBySoname(name); existing && !options.force_load)
	{
		if (trace) trace->candidate("soname", "reused");
		return existing->handle;
	}
	const std::string_view directory = caller ? std::string_view(caller->directory) : std::string_view{};
	auto resolved = vfs_.resolveModule(name, directory);
	if (trace) trace->candidate("module", resolved.ok() ? "resolved" : to_string(resolved.error().code));
	if (!resolved.ok())
	{
		if (!options.force_load && resolved.error().code == ErrorCode::NotFound)
		{
			if (auto *file = findLoadedFile(registry_, name, {}, nullptr, trace)) return file->handle;
		}
		return resolved.error();
	}
	return loadResolvedPath(canonicalPath(resolved.value()), {}, options, {}, trace);
}

Result<uint64_t> ModuleLoader::loadInNamespace(std::string_view name, NamespaceSelection selection,
	const DlOpenOptions &options, observer::LoadTrace *trace)
{
	const auto namespace_name = selection.name;
	const auto &namespaces = linker_config_.namespaces;
	const auto &initial = namespaces.at(std::string(namespace_name));
	if (trace)
	{
		static constexpr std::string_view origins[] = { "explicit", "caller", "anonymous", "default", "dependency" };
		static_assert(std::size(origins) == static_cast<size_t>(LookupKind::Dependency) + 1);
		const auto type = namespace_name == "default" ? (initial.isolated ? "isolated_default" : "default") :
			initial.class_loader ? (initial.isolated ? "isolated_class_loader" : "class_loader") :
			initial.isolated ? "isolated" : "regular";
		trace->scope(origins[static_cast<size_t>(selection.kind)], type, initial.monitor_id);
	}
	auto monitor_id = [&](const std::string &key) {
		const auto found = namespaces.find(key);
		return found == namespaces.end() ? 0u : found->second.monitor_id;
	};
	bool rejected = false;
	bool only_missing = true;
	const bool explicit_path = name.find('/') != std::string_view::npos;
	const std::filesystem::path path(name);
	const std::string soname = path.filename().string();
	// Keep the same direct-link policy and order for both passes. Record a
	// link only on the first pass, even if it also needs a filesystem lookup.
	auto search_namespaces = [&](const auto &lookup, bool record_links) {
		auto candidate = lookup(namespace_name, initial);
		if (candidate && (!options.no_load || candidate->ok())) return candidate;
		for (const auto &link : initial.links)
		{
			const bool search = link.allow_all_shared_libraries ||
				std::find(link.shared_libraries.begin(), link.shared_libraries.end(), soname) != link.shared_libraries.end();
			if (trace && record_links) trace->link(link.allow_all_shared_libraries, search, monitor_id(link.target));
			if (!search) continue;
			if (auto loaded = lookup(link.target, namespaces.at(link.target)))
			{
				if (!options.no_load || loaded->ok()) return loaded;
				candidate = std::move(loaded);
			}
		}
		return candidate;
	};

	// Bionic's find_library_internal checks every visible loaded SONAME
	// before opening any file. A name containing '/' skips this pass.
	auto find_loaded = [&](std::string_view local_name,
		const LinkerNamespaceConfig &policy) -> std::optional<Result<uint64_t>> {
		for (const auto &module : registry_.modules())
		{
			const bool same_name = module->soname == name;
			if (!same_name && (!trace || mappedFilename(*module) != name)) continue;
			const bool local = module->linker_namespace == local_name;
			const bool visible = local || inherited(policy, module->handle);
			if (trace) trace->owner(same_name, local, visible, monitor_id(module->linker_namespace));
			if (same_name && visible)
			{
				if (trace) trace->candidate("soname", "reused");
				return module->handle;
			}
			if (trace)
			{
				if (same_name) trace->candidate("soname", "not_visible");
				else trace->candidate("registered_file", visible ? "different_soname" : "different_soname_not_visible");
			}
		}
		return std::nullopt;
	};
	if (!explicit_path)
	{
		if (auto loaded = search_namespaces(find_loaded, true)) return std::move(*loaded);
	}

	auto load_local = [&](std::string_view local_name,
		const LinkerNamespaceConfig &policy) -> std::optional<Result<uint64_t>> {
		const std::array search_paths{ &policy.ld_library_paths, &policy.search_paths };
		auto load_path = [&](const std::filesystem::path &candidate,
			std::string_view source) -> std::optional<Result<uint64_t>> {
			std::string canonical_guest_path;
			auto host_path = guest_path_resolver_(candidate.string(), &canonical_guest_path);
			if (!host_path.ok())
			{
				if (host_path.error().code != ErrorCode::NotFound) only_missing = false;
				if (trace) trace->candidate(source, to_string(host_path.error().code));
				return std::nullopt;
			}
			if (policy.isolated)
			{
				const std::filesystem::path canonical(canonical_guest_path);
				const auto parent = canonical.parent_path();
				const auto is_parent = [&](const std::string &entry) { return parent == entry; };
				const bool accessible =
					std::any_of(search_paths.begin(), search_paths.end(), [&](const auto *paths) {
						return std::any_of(paths->begin(), paths->end(), is_parent);
					}) ||
					std::any_of(policy.permitted_paths.begin(), policy.permitted_paths.end(),
						[&](const std::string &entry) {
							const auto relative = canonical.lexically_relative(entry);
							return !relative.empty() && *relative.begin() != "..";
						});
				if (!accessible || (!policy.allowed_libraries.empty() &&
					std::find(policy.allowed_libraries.begin(), policy.allowed_libraries.end(), canonical.filename().string()) ==
						policy.allowed_libraries.end()))
				{
					rejected = true;
					if (trace) trace->candidate(source, "denied");
					return std::nullopt;
				}
			}
			if (trace) trace->candidate(source, "resolved");
			// A dependency first loaded across a namespace boundary starts its own group.
			const auto root = local_name == namespace_name ? selection.local_group_root : 0;
			return loadResolvedPath(host_path.value(), local_name, options, std::move(canonical_guest_path),
				trace, PathOrigin::Guest, root);
		};

		if (explicit_path)
		{
			if (path.is_absolute()) return load_path(path, "absolute");
			if (trace) trace->candidate("relative", "not_searched");
			return std::nullopt;
		}
		for (const auto *paths : search_paths)
		{
			for (const auto &directory : *paths)
			{
				const auto source = paths == &policy.ld_library_paths ? "ld_library_path" : "search_path";
				if (auto loaded = load_path(std::filesystem::path(directory) / path, source))
				{
					return std::move(*loaded);
				}
			}
		}
		return std::nullopt;
	};

	if (auto loaded = search_namespaces(load_local, explicit_path)) return std::move(*loaded);
	if (selection.kind != LookupKind::Dependency && !explicit_path && !options.force_load && !rejected && only_missing)
	{
		if (auto *file = findLoadedFile(registry_, name, namespace_name, &initial, trace)) return file->handle;
	}
	// A single denied candidate is not a failure if a later namespace succeeds.
	if (trace && rejected) trace->enter(LoadStage::NamespaceAccess);
	return Error{ ErrorCode::NotFound, std::string(name) + ": not accessible or missing in linker namespace " +
		std::string(namespace_name) };
}

std::string ModuleLoader::canonicalPath(const std::string &path) const
{
	if (vfs_.isApkLibrary(path)) return path;
	std::error_code error;
	const auto canonical = std::filesystem::weakly_canonical(path, error);
	return error ? path : canonical.string();
}

Result<uint64_t> ModuleLoader::loadResolvedPath(const std::string &path, std::string_view namespace_name,
	const DlOpenOptions &options, std::string guest_path, observer::LoadTrace *trace, PathOrigin origin,
	uint64_t local_group_root)
{
	if (initialization_ && initialization_->expired()) return initialization_->timeout();
	if (guest_path.empty() && vfs_.isApkLibrary(path))
	{
		guest_path = path;
	}
	else if (guest_path.empty() && host_path_identity_resolver_)
	{
		guest_path = host_path_identity_resolver_(path).value_or(std::string{});
	}
	// Path spelling cannot distinguish hard links from a replacement at the
	// same name. Check visibility before reusing an object in this namespace.
	auto opened = vfs_.openLibrary(path, guest_path);
	if (!opened.ok())
	{
		if (trace && !options.no_load) trace->enter(LoadStage::Read);
		return opened.error();
	}
	if (!options.force_load)
	{
		const auto *policy = namespace_name.empty() ? nullptr :
			&linker_config_.namespaces.at(std::string(namespace_name));
		for (const auto &module : registry_.modules())
		{
			if (module->is_virtual || !module->backing.sameObject(opened.value())) continue;
			const bool local = module->linker_namespace == namespace_name;
			if (!local && !(policy && inherited(*policy, module->handle))) continue;
			if (trace) trace->candidate(local ? "path" : "inherited", "reused");
			return module->handle;
		}
	}
	// NOLOAD can inspect the open file but must not read or parse a new image.
	if (options.no_load)
	{
		return Error{ ErrorCode::NotFound, "library was not loaded and RTLD_NOLOAD prevented it" };
	}

	if (trace) trace->enter(LoadStage::Read);
	auto input = opened.value().read(path);
	if (!input.ok()) return input.error();

	if (trace) trace->enter(LoadStage::Parse);
	auto image = ElfImage::parse(std::move(input.value().bytes), path);
	if (!image.ok())
	{
		return image.error();
	}

	// Preserve SONAME coalescing for host preloads of ordinary files in
	// different locations. Explicit guest requests and APK members are distinct.
	if (namespace_name.empty() && origin == PathOrigin::HostPreload && !opened.value().member)
	{
		const std::string soname = image.value().soname().empty() ?
			std::filesystem::path(path).filename().string() : std::string(image.value().soname());
		if (const auto *existing = registry_.findHostPreload(path, soname))
		{
			if (trace) trace->candidate("soname", "reused");
			return existing->handle;
		}
	}

	// loadImage can register a whole dependency graph. These entries must be
	// visible during relocation (including cycles), but none of them has run
	// guest initializers yet. Only the newly appended suffix belongs to us.
	const size_t first_module = registry_.size();
	const size_t first_initializer = initializers_.size();
	const size_t first_fixup = ifunc_fixups_.size();
	const auto tls_layout = tls_layout_;
	const auto tls_mark = globals_ ? globals_->tlsCheckpoint() : BionicGlobals::TlsCheckpoint{};
	const auto next_base = next_base_;

	auto module = loadImage(path, std::move(image).value(), std::move(opened).value(), input.value().mapping,
		namespace_name, options, std::move(guest_path), trace, local_group_root);
	if (module.ok()) return module.value()->handle;

	initializers_.resize(first_initializer);
	ifunc_fixups_.resize(first_fixup);
	Result<void> rollback;
	auto check = [&](Result<void> result) {
		if (!result.ok() && rollback.ok()) rollback = result.error();
	};
	if (globals_) check(globals_->rollbackTlsModules(tls_mark));
	while (registry_.size() > first_module)
	{
		const Module &added = *registry_.modules().back();
		if (added.tls_static && added.tls_module_id && tls_sink_ && added.tls.filesz)
		{
			// This suffix of the bootstrap block was initially zero. A retry
			// may reuse it for a shorter image with a larger .tbss section.
			static constexpr std::array<uint8_t, kGuestPageSize> zeros{};
			for (uint64_t off = 0; off < added.tls.filesz; off += zeros.size())
			{
				const auto n = std::min<uint64_t>(zeros.size(), added.tls.filesz - off);
				check(tls_sink_(added.tls_offset + static_cast<int64_t>(off), zeros.data(), n, n));
			}
		}
		if (added.owns_phdr)
			check(memory_.unmap(added.phdr, pageUp(added.phnum * sizeof(Elf64_Phdr))));
		check(unmapSegments(added));
		registry_.erase(added.handle);
	}
	tls_layout_ = tls_layout;
	next_base_ = next_base;
	if (!rollback.ok())
		return Error{ rollback.error().code, module.error().message + " (load rollback: " +
			rollback.error().message + ")" };
	return module.error();
}

Result<Module *> ModuleLoader::loadImage(const std::string &path, ElfImage parsed,
	vfs::LibraryFile file, const MappedFileSlice &mapping, std::string_view namespace_name, const DlOpenOptions &options,
	std::string guest_path, observer::LoadTrace *trace, uint64_t local_group_root)
{
	if (trace) trace->enter(LoadStage::Map);
	const ElfImage &elf = parsed;

	Module module;
	module.path = path;
	module.backing = std::move(file);
	module.directory = std::filesystem::path(path).parent_path().string();
	module.guest_path = std::move(guest_path);
	module.soname = elf.soname().empty() ? std::filesystem::path(path).filename().string() :
					       std::string(elf.soname());
	module.linker_namespace = namespace_name;

	uint64_t lowest_page = std::numeric_limits<uint64_t>::max();
	for (const ElfSegment &segment : elf.segments())
	{
		if (segment.memsz == 0)
		{
			continue;
		}
		if (segment.vaddr + segment.memsz > pageDown(std::numeric_limits<uint64_t>::max()))
		{
			return Error{ ErrorCode::InvalidArgument, module.soname + ": PT_LOAD page range overflows" };
		}
		lowest_page = std::min(lowest_page, pageDown(segment.vaddr));
		module.align = std::max(module.align, std::min(segment.align, kMaxModuleAlign));
		module.span = std::max(module.span, alignUp(segment.vaddr + segment.memsz, kGuestPageSize));
	}
	module.align = std::max(module.align, kGuestPageSize);

	if (module.span == 0)
	{
		return Error{ ErrorCode::InvalidArgument, module.soname + ": empty PT_LOAD range" };
	}
	if (options.reserved_size != 0)
	{
		const uint64_t start = options.reserved_address.value();
		const uint64_t size = options.reserved_size;
		const auto invalid = [&]() {
			return Error{ ErrorCode::InvalidArgument, module.soname + ": invalid or too small reserved mapping" };
		};
		if (start < lowest_page || start % kGuestPageSize != 0 || size % kGuestPageSize != 0 ||
			(start - lowest_page) % module.align != 0 || module.span - lowest_page > size ||
			start > UINT64_MAX - size) return invalid();
		// dlclose restores each PT_LOAD separately. Validate every region,
		// including gaps between segments, before replacing any page.
		for (uint64_t cursor = start; cursor < start + size; )
		{
			const auto region = memory_.regionAt(GuestVA{ cursor });
			if (!region || !region->guest_anonymous || region->perms != PermNone ||
				(module.reservation_name && *module.reservation_name != region->name)) return invalid();
			if (!module.reservation_name) module.reservation_name = region->name;
			cursor = region->end();
		}
		module.base = start - lowest_page;
	}
	else
	{
		auto base = allocateBase(module.span, std::max<uint64_t>(module.align, kLibraryAlignment));
		if (!base.ok())
		{
			return base.error();
		}
		module.base = base.value();
	}
	module.entry_point = module.base + parsed.entryPoint();
	module.segments = elf.segments();
	module.needed = elf.needed();
	module.symbols = elf.symbols();
	module.versions = elf.versions();
	module.tls = elf.tls();
	module.has_tls = elf.tls().present;

	if (auto mapped = mapSegments(module, elf, mapping); !mapped.ok())
	{
		return mapped.error();
	}

	Module &registered = registry_.add(std::make_unique<Module>(std::move(module)));
	registered.local_group_root = local_group_root ? local_group_root : registered.handle;

	// DUCKEMU_LOAD_TRACE=1: address-space layout, one line per module.
	if (std::getenv("DUCKEMU_LOAD_TRACE") != nullptr)
	{
		std::fprintf(stderr, "module %s base=0x%llx span=0x%llx path=%s namespace=%s\n",
			registered.soname.c_str(),
			static_cast<unsigned long long>(registered.base),
			static_cast<unsigned long long>(registered.span),
			registered.path.c_str(), registered.linker_namespace.c_str());
	}

	if (events_ != nullptr)
	{
		observer::ModuleEvent event;
		event.kind = observer::ModuleEventKind::Load;
		event.soname = registered.soname;
		event.base = registered.base;
		event.detail = registered.path;
		if (trace) event.app_path_id = trace->mappedPathId(registered.guest_path);
		events_->publishModule(std::move(event));
	}

	// A PT_TLS module joins the guest-visible TlsModules table before any
	// relocation (TLSDESC descriptors carry its module id and generation).
	// Modules loaded before linker_finalize_static_tls get a static slot;
	// later ones are dynamic and are allocated lazily in each thread's DTV by
	// libc's __tls_get_addr.
	if (registered.has_tls)
	{
		if (trace) trace->enter(LoadStage::Tls);
		if (globals_ == nullptr)
		{
			const std::string message = registered.soname + ": PT_TLS module without shared globals";
			return Error{ ErrorCode::Internal, message };
		}

		registered.tls_static = !static_tls_finished_;
		// Validate before computing the segment skew or publishing the alignment.
		uint64_t tls_alignment = registered.tls.align == 0 ? 1 : registered.tls.align;
		if ((tls_alignment & (tls_alignment - 1)) != 0)
		{
			const auto message = registered.soname + ": invalid TLS segment alignment";
			return Error{ ErrorCode::InvalidArgument, message };
		}
		TlsModuleSpec spec;
		spec.segment_skew = registered.tls.vaddr % tls_alignment;

		if (registered.tls_static)
		{
			auto offset = tls_layout_.reserve(registered.tls.memsz, tls_alignment, spec.segment_skew);
			if (!offset.ok())
			{
				return offset.error();
			}
			registered.tls_offset = offset.value();
		}
		else
		{
			registered.tls_offset = 0;
		}

		spec.segment_size = registered.tls.memsz;
		spec.segment_alignment = tls_alignment;
		spec.init_ptr = GuestVA{ registered.base + registered.tls.vaddr };
		spec.init_size = registered.tls.filesz;
		spec.static_offset = registered.tls_static ?
					     static_cast<uint64_t>(registered.tls_offset +
								   tls::abi::kThreadPointerOffset) :
					     ~uint64_t{ 0 };
		spec.soinfo = registered.base;

		auto registration = globals_->addTlsModule(spec, registered.tls_static);
		if (!registration.ok()) return registration.error();
		registered.tls_module_id = registration.value().id;
		registered.tls_first_generation = registration.value().generation;

		// The bootstrap main-thread block predates libc's thread machinery.
		// Static images go into it now; libc's final mapping and every later
		// thread copy from the table instead. Dynamic modules are materialized
		// by the DTV slow path on first access.
		if (registered.tls_static && tls_sink_ && registered.tls.filesz != 0)
		{
			const ElfTlsTemplate &tls = registered.tls;
			if (tls.offset > elf.bytes().size() || tls.filesz > elf.bytes().size() - tls.offset)
			{
				return Error{ ErrorCode::InvalidArgument, registered.soname + ": PT_TLS image is out of bounds" };
			}
			auto materialized = tls_sink_(registered.tls_offset,
				elf.bytes().data() + tls.offset,
				tls.filesz,
				tls.memsz);
			if (!materialized.ok())
			{
				return materialized.error();
			}
		}
	}

	for (const std::string &needed : registered.needed)
	{
		if (trace) trace->beginDependency(needed);
		auto load_dependency = [&]() -> Result<uint64_t> {
			if (initialization_ && initialization_->expired())
			{
				return initialization_->timeout();
			}
			if (virtuals_.isVirtualModule(needed))
			{
				auto virtual_module = loadVirtual(needed);
				if (!virtual_module.ok())
				{
					return virtual_module.error();
				}
				return virtual_module.value()->handle;
			}
			if (trace) trace->enter(LoadStage::Lookup);
			if (!registered.linker_namespace.empty())
			{
				return loadInNamespace(needed,
					{ registered.linker_namespace, LookupKind::Dependency, registered.local_group_root }, {}, trace);
			}
			// A bare DT_NEEDED uses the same SONAME lookup as dlopen. In
			// particular, do not parse a second copy of an already loaded
			// bootstrap library through its APEX path.
			if (needed.find('/') == std::string::npos)
			{
				if (Module *existing = registry_.findBySoname(needed); existing && existing->linker_namespace.empty())
				{
					if (trace) trace->candidate("soname", "reused");
					return existing->handle;
				}
			}
			auto resolved_path = vfs_.resolveModule(needed, registered.directory);
			if (trace) trace->candidate("module", resolved_path.ok() ? "resolved" : to_string(resolved_path.error().code));
			if (!resolved_path.ok())
			{
				return resolved_path.error();
			}
			return loadResolvedPath(resolved_path.value(), {}, {}, {}, trace, PathOrigin::Guest,
				registered.local_group_root);
		};
		const auto dependency = load_dependency();
		const bool ok = dependency.ok();

		if (events_ != nullptr)
		{
			observer::ModuleEvent event;
			event.kind = observer::ModuleEventKind::Needed;
			event.soname = registered.soname;
			event.base = registered.base;
			event.ok = ok;
			event.detail = ok ? needed : needed + " (" + dependency.error().message + ")";
			events_->publishModule(std::move(event));
		}

		if (!ok)
		{
			const std::string message =
				registered.soname + ": cannot load dependency " + needed + ": " + dependency.error().message;
			if (std::getenv("DUCKEMU_LOAD_TRACE") != nullptr)
			{
				std::fprintf(stderr, "%s\n", message.c_str());
			}
			return Error{ dependency.error().code, message };
		}
		// On failure the caller needs the innermost stage, before rollback.
		if (trace) trace->endDependency();
		registered.dependencies.push_back(dependency.value());
	}

	if (trace) trace->enter(LoadStage::Relocate);
	if (auto applied = relocations_.apply(registered, elf); !applied.ok())
	{
		return applied.error();
	}

	if (trace) trace->enter(LoadStage::Phdr);
	if (const auto address = elf.phdrVaddr())
	{
		registered.phdr = GuestVA{ registered.base + *address };
	}
	else
	{
		// Some input images do not cover the entire table in a readable LOAD.
		const auto table = elf.phdrBytes();
		const uint64_t phdr_size = pageUp(table.size());
		auto phdr = memory_.map(phdr_size, PermRead, "phdr:" + registered.soname);
		if (!phdr.ok()) return phdr.error();
		if (auto written = memory_.write(phdr.value(), table.data(), table.size()); !written.ok())
		{
			memory_.unmap(phdr.value(), phdr_size);
			return written.error();
		}
		registered.phdr = phdr.value();
		registered.owns_phdr = true;
	}
	registered.phnum = elf.phnum();

	registered.init_function = GuestVA{ elf.initFunction().has_value() ?
						    registered.base + *elf.initFunction() :
						    0 };
	registered.init_array = GuestVA{ elf.initArray().has_value() ? registered.base + *elf.initArray() : 0 };
	registered.init_array_size = elf.initArraySize();
	if (const auto address = elf.finiFunction()) registered.fini_function = GuestVA{ registered.base + *address };
	if (const auto address = elf.finiArray()) registered.fini_array = GuestVA{ registered.base + *address };
	registered.fini_array_size = elf.finiArraySize();
	// libc owns the live thread state and libdl publishes the process CFI table.
	registered.pinned = elf.nodelete() || registered.soname == "libc.so" || registered.soname == "libdl.so";
	registered.state = ModuleState::Loaded;

	collectInitializers(registered);
	return &registered;
}

Result<Module *> ModuleLoader::loadVirtual(std::string_view soname)
{
	if (Module *existing = registry_.findBySoname(soname))
	{
		return existing;
	}

	auto module = std::make_unique<Module>();
	module->soname = std::string(soname);
	module->is_virtual = true;
	module->state = ModuleState::Loaded;
	Module &registered = registry_.add(std::move(module));

	if (events_ != nullptr)
	{
		observer::ModuleEvent event;
		event.kind = observer::ModuleEventKind::Load;
		event.soname = registered.soname;
		event.detail = "virtual";
		events_->publishModule(std::move(event));
	}
	return &registered;
}

Result<uint64_t> ModuleLoader::allocateBase(uint64_t span, uint64_t align)
{
	if (align == 0)
	{
		align = kGuestPageSize;
	}

	uint64_t base = alignUp(next_base_, align);
	for (int attempt = 0; attempt < 4096; ++attempt)
	{
		bool free = true;
		for (uint64_t address = base; address < base + span; address += kGuestPageSize)
		{
			if (memory_.isMapped(GuestVA{ address }))
			{
				free = false;
				break;
			}
		}
		if (free)
		{
			next_base_ = base + span;
			return base;
		}
		base = alignUp(base + kModuleSlotSize, align);
	}
	return Error{ ErrorCode::OutOfMemory, "no free guest range for a module" };
}

Result<void> ModuleLoader::mapSegments(Module &module, const ElfImage &image, const MappedFileSlice &mapping)
{
	std::vector<std::pair<uint64_t, uint64_t> > mapped;
	auto rollback = [&]() {
		for (const auto &[start, end] : mapped)
		{
			releaseSegment(module, start, end - start);
		}
	};

	if (module.segments.size() > kMaxSegments)
	{
		return Error{ ErrorCode::InvalidArgument, module.soname + ": too many PT_LOAD segments" };
	}

	for (const ElfSegment &segment : module.segments)
	{
		if (segment.memsz == 0)
		{
			continue;
		}

		const uint64_t start = module.base + pageDown(segment.vaddr);
		const uint64_t end = module.base + pageUp(segment.vaddr + segment.memsz);
		if (end <= start)
		{
			rollback();
			return Error{ ErrorCode::InvalidArgument, module.soname + ": segment range is empty" };
		}
		for (const auto &[other_start, other_end] : mapped)
		{
			if (start < other_end && other_start < end)
			{
				rollback();
				return Error{ ErrorCode::InvalidArgument,
					module.soname + ": PT_LOAD segments overlap after page rounding" };
			}
		}

		// Keep the partially zeroed last file page with the file. Only whole
		// pages beyond it are anonymous. Supply the already validated image.
		const uint64_t file_end = module.base + pageUp(segment.vaddr + segment.filesz);
		auto map_range = [&](uint64_t from, uint64_t to, std::string_view name, AnonNameState state,
			MappedFileSlice slice, std::span<const uint8_t> content = {}) -> Result<void> {
			auto result = memory_.mapFixed(GuestVA{ from }, to - from, guestPermissions(segment.flags), name,
				module.reservation_name.has_value(), false, std::nullopt, state, {}, std::move(slice),
				RuntimeMemory::InitialData::Image, content);
			if (!result.ok())
			{
				if (module.reservation_name) releaseSegment(module, from, to - from);
				rollback();
				return result.error();
			}
			mapped.emplace_back(from, to);
			return {};
		};
		const bool congruent = segment.offset % kGuestPageSize == segment.vaddr % kGuestPageSize;
		if (file_end > start)
		{
			MappedFileSlice slice;
			if (mapping.source && congruent)
			{
				slice = { mapping.source, mapping.offset + pageDown(segment.offset) };
			}
			// Include the prefix even for a zero-size file segment. Never
			// read a following ZIP entry into the last page.
			std::span<const uint8_t> content;
			if (congruent)
			{
				const uint64_t offset = pageDown(segment.offset);
				uint64_t length = segment.offset - offset + segment.filesz;
				if (!(segment.flags & PF_W) && segment.memsz == segment.filesz)
					length = std::min<uint64_t>(file_end - start, image.bytes().size() - offset);
				content = std::span<const uint8_t>(image.bytes()).subspan(offset, length);
			}
			const auto state = slice.source ? AnonNameState::File : AnonNameState::Unset;
			auto mapped_file = map_range(start, file_end, "module:" + module.soname, state, std::move(slice), content);
			if (!mapped_file.ok()) return mapped_file.error();
		}
		if (file_end < end)
		{
			auto bss = map_range(file_end, end, ".bss", AnonNameState::Named, {});
			if (!bss.ok()) return bss.error();
		}
		if (!congruent && segment.filesz)
		{
			// No single file page corresponds to this unaligned guest page.
			auto written = memory_.write(GuestVA{ module.base + segment.vaddr },
				image.bytes().data() + segment.offset, segment.filesz);
			if (!written.ok())
			{
				rollback();
				return written.error();
			}
		}
	}
	return {};
}

void ModuleLoader::retainIfuncProvider(const IfuncFixup &fixup, GuestVA implementation)
{
	// A resolver can select code in a different DSO from the resolver itself.
	if (auto *requester = registry_.findContaining(fixup.place.value()))
		requester->retainProvider(registry_.findContaining(implementation.value()));
}

Module &ModuleLoader::localGroupRoot(Module &owner) const
{
	// An independently retained dependency can outlive its original root.
	// Registry handles are monotonic, even if another DSO reuses the address.
	if (auto *root = registry_.findByHandle(owner.local_group_root)) return *root;
	return owner;
}

std::vector<Module *> ModuleLoader::unloadOrder(Module &closing) const
{
	// Mark live roots, then visit the remaining closure in reverse postorder
	// to handle shared edges and cycles.
	std::unordered_set<uint64_t> visited;
	std::vector<Module *> order;
	const auto visit = [&](auto &self, Module *module, bool collect) -> void {
		if (!module || !visited.insert(module->handle).second) return;
		for (const auto child : module->dependencies) self(self, registry_.findByHandle(child), collect);
		for (const auto owner : module->providers) self(self, registry_.findByHandle(owner), collect);
		if (collect) order.push_back(module);
	};
	for (const auto &root : registry_.modules())
	{
		if (root->pinned || root->is_virtual || root->guest_opens || !root->tls_dtors.empty())
			visit(visit, root.get(), false);
	}
	visit(visit, &closing, true);
	std::reverse(order.begin(), order.end());
	return order;
}

Result<void> ModuleLoader::unmapModule(const Module &module)
{
	if (module.has_tls)
	{
		if (!globals_) return Error{ ErrorCode::Internal, "PT_TLS module without shared globals" };
		auto removed = globals_->removeDynamicTls(module.tls_module_id, module.tls_first_generation);
		if (!removed.ok()) return removed.error();
	}
	if (auto released = unmapSegments(module); !released.ok()) return released.error();
	if (module.owns_phdr)
	{
		auto released = memory_.unmap(module.phdr, pageUp(module.phnum * sizeof(Elf64_Phdr)));
		if (!released.ok()) return released.error();
	}
	registry_.erase(module.handle);
	return {};
}

Result<void> ModuleLoader::releaseSegment(const Module &module, uint64_t start, uint64_t size)
{
	if (module.reservation_name)
	{
		auto restored = memory_.mapFixed(GuestVA{ start }, size, PermNone, *module.reservation_name, true, true);
		if (!restored.ok()) return restored.error();
		return {};
	}
	return memory_.unmap(GuestVA{ start }, size);
}

Result<void> ModuleLoader::unmapSegments(const Module &module)
{
	Result<void> result;
	for (const auto page : module.tlsdesc_pages)
	{
		auto released = memory_.unmap(page, kGuestPageSize);
		if (!released.ok() && result.ok()) result = released.error();
	}
	for (const ElfSegment &segment : module.segments)
	{
		if (segment.memsz == 0)
		{
			continue;
		}
		const uint64_t start = module.base + pageDown(segment.vaddr);
		const uint64_t end = module.base + pageUp(segment.vaddr + segment.memsz);
		if (end > start)
		{
			auto released = releaseSegment(module, start, end - start);
			if (!released.ok() && result.ok()) result = released.error();
		}
	}
	return result;
}

void ModuleLoader::collectInitializers(Module &module)
{
	if (module.init_function.value() != 0)
	{
		initializers_.push_back(Initializer{ module.handle, module.init_function });
	}

	if (module.init_array.value() == 0 || module.init_array_size == 0)
	{
		return;
	}

	const uint64_t count = module.init_array_size / sizeof(uint64_t);
	for (uint64_t i = 0; i < count; ++i)
	{
		uint64_t entry = 0;
		const GuestVA slot = GuestVA{ module.init_array.value() + i * sizeof(uint64_t) };
		if (!memory_.read(slot, &entry, sizeof(entry)).ok() || entry == 0 || entry == ~uint64_t{ 0 })
		{
			continue;
		}
		initializers_.push_back(Initializer{ module.handle, GuestVA{ entry } });
	}
}

void ModuleLoader::finalizeStaticTls()
{
	if (static_tls_finished_)
	{
		return;
	}
	static_tls_finished_ = true;
	if (globals_ != nullptr)
	{
		globals_->finalizeStaticTls();
	}
}

std::vector<Initializer> ModuleLoader::takeInitializers()
{
	std::vector<Initializer> drained;
	drained.swap(initializers_);
	return drained;
}

std::vector<IfuncFixup> ModuleLoader::takeIfuncFixups()
{
	std::vector<IfuncFixup> drained;
	drained.swap(ifunc_fixups_);
	return drained;
}

Result<GuestVA> ModuleLoader::lookup(uint64_t handle, std::string_view symbol) const
{
	const Module *module = registry_.findByHandle(handle);
	if (module == nullptr)
	{
		return Error{ ErrorCode::NotFound, "unknown module handle" };
	}
	return resolver_.lookupExported(*module, symbol);
}

Result<GuestVA> ModuleLoader::lookupGlobal(std::string_view symbol) const
{
	GuestVA address;
	for (const auto &module : registry_.modules())
	{
		if (!module->is_virtual && SymbolResolver::findDefined(*module, symbol, address))
		{
			return address;
		}
	}
	return Error{ ErrorCode::NotFound, "no loaded module exports '" + std::string(symbol) + "'" };
}

Result<ResolvedSymbol> ModuleLoader::lookupResolved(uint64_t handle, std::string_view symbol) const
{
	const Module *root = registry_.findByHandle(handle);
	if (root == nullptr)
	{
		return Error{ ErrorCode::NotFound, "unknown module handle" };
	}
	if (root->is_virtual)
	{
		auto address = resolver_.lookupExported(*root, symbol);
		if (!address.ok())
		{
			return address.error();
		}
		return ResolvedSymbol{ address.value(), nullptr, true, 0, 0 };
	}

	// Android handle lookup uses the root's primary namespace. Besides its
	// members, that namespace can see the immediate dependencies of any of
	// its primary members; crossing that edge does not expose the next level.
	std::unordered_set<uint64_t> accessible;
	if (!root->linker_namespace.empty())
	{
		const auto policy = linker_config_.namespaces.find(root->linker_namespace);
		if (policy == linker_config_.namespaces.end())
		{
			return Error{ ErrorCode::InvalidArgument, "handle has an unknown linker namespace" };
		}
		accessible.insert(policy->second.inherited_modules.begin(), policy->second.inherited_modules.end());
		for (const auto &module : registry_.modules())
		{
			if (module->linker_namespace == root->linker_namespace)
			{
				accessible.insert(module->handle);
				accessible.insert(module->dependencies.begin(), module->dependencies.end());
			}
		}
	}

	std::deque<const Module *> queue{ root };
	std::unordered_set<uint64_t> visited{ root->handle };
	while (!queue.empty())
	{
		const Module *module = queue.front();
		queue.pop_front();
		if (!root->linker_namespace.empty() && !accessible.contains(module->handle))
		{
			continue;
		}
		if (module->is_virtual)
		{
			if (virtuals_.declares(module->soname, symbol))
			{
				auto address = resolver_.lookupExported(*module, symbol);
				if (!address.ok())
				{
					return address.error();
				}
				return ResolvedSymbol{ address.value(), nullptr, true, 0, 0 };
			}
		}
		else if (const ElfSymbol *definition = SymbolResolver::findDefinition(*module, symbol))
		{
			return ResolvedSymbol{ GuestVA{ module->base + definition->value },
				const_cast<Module *>(module), false, definition->type(), definition->value };
		}
		for (const uint64_t dependency : module->dependencies)
		{
			if (const Module *child = registry_.findByHandle(dependency);
				child != nullptr && visited.insert(dependency).second)
			{
				queue.push_back(child);
			}
		}
	}
	return Error{ ErrorCode::NotFound,
		root->soname + " and its accessible dependencies do not export '" + std::string(symbol) + "'" };
}

Result<ResolvedSymbol> ModuleLoader::lookupGlobalResolved(std::string_view symbol) const
{
	for (const auto &module : registry_.modules())
	{
		if (module->is_virtual)
		{
			continue;
		}
		if (const ElfSymbol *definition = SymbolResolver::findDefinition(*module, symbol))
		{
			return ResolvedSymbol{ GuestVA{ module->base + definition->value },
				module.get(),
				false,
				definition->type(),
				definition->value };
		}
	}
	return Error{ ErrorCode::NotFound, "no loaded module exports '" + std::string(symbol) + "'" };
}

} // namespace duckemu::runtime::loader
