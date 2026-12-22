// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/error/result.hpp"

namespace duckemu::runtime::loader
{

struct LinkerNamespaceLink
{
	std::string target;
	std::vector<std::string> shared_libraries;
	bool allow_all_shared_libraries = false;
};

struct LinkerNamespaceConfig
{
	bool isolated = false;
	bool visible = false;
	// Android marks the namespaces it creates for application class loaders
	// with this flag. The runtime records it; it does not change resolution.
	bool class_loader = false;
	std::vector<std::string> ld_library_paths;
	std::vector<std::string> search_paths;
	std::vector<std::string> permitted_paths;
	std::vector<std::string> allowed_libraries;
	std::vector<LinkerNamespaceLink> links;
	std::vector<uint64_t> inherited_modules;
	// Assigned by the loader, including for private namespaces with no
	// exported handle. Never used to select or authorize a search.
	uint32_t monitor_id = 0;
};

struct LinkerConfig
{
	std::string section;
	std::unordered_map<std::string, LinkerNamespaceConfig> namespaces;
};

struct LinkerConfigOptions
{
	uint32_t sdk_version = 0;
	std::optional<std::string_view> vndk_version;
	// Consult the guest namespace only if the selected section opts in.
	std::function<Result<std::string>(std::string_view)> read_version_file;
};

// The executable path and expanded policy paths belong to the Android guest.
Result<LinkerConfig> readLinkerConfig(const std::filesystem::path &path, std::string_view guest_executable,
	LinkerConfigOptions options = {});

} // namespace duckemu::runtime::loader
