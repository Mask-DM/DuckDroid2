// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/runtime_vfs.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "android_libraries.pb.h"
#include "runtime/vfs/backends/host_paths.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

template <typename Message>
Result<Message> readMetadata(const std::string &root, const std::string &relative)
{
	auto entry = resolveGuestPath(root, relative);
	if (!entry.ok())
	{
		// A partial guest root need not contain metadata. It provides no grants.
		return Message{};
	}
	const auto &path = entry.value().path;
	std::error_code error;
	if (!std::filesystem::is_regular_file(path, error))
	{
		return Error{ ErrorCode::InvalidArgument, "invalid Android library metadata: " + path };
	}
	std::ifstream input(path, std::ios::binary);
	Message result;
	if (!input || !result.ParseFromIstream(&input))
	{
		return Error{ ErrorCode::InvalidArgument, "cannot parse Android library metadata: " + path };
	}
	return result;
}

// An explicit load is permitted for nopreload entries. Do not infer ABI
// compatibility from the filename or use a 32-bit declaration on ARM64.
Result<bool> isPublicArm64Library(const std::string &root, std::string_view name)
{
	const auto table = resolveGuestPath(root, "system/etc/public.libraries.txt");
	if (!table.ok())
	{
		return false;
	}
	std::error_code error;
	if (!std::filesystem::is_regular_file(table.value().path, error))
	{
		return Error{ ErrorCode::InvalidArgument, "invalid public library list: " + table.value().path };
	}
	std::ifstream input(table.value().path);
	std::string line;
	while (std::getline(input, line))
	{
		std::istringstream fields(line.substr(0, line.find('#')));
		std::string token;
		if (!(fields >> token) || token != name)
		{
			continue;
		}
		bool arm64 = true;
		while (fields >> token)
		{
			if (token == "32")
			{
				arm64 = false;
			}
			else if (token != "64" && token != "nopreload")
			{
				return Error{ ErrorCode::InvalidArgument, "unknown public library qualifier for " +
					std::string(name) + ": " + token };
			}
		}
		if (arm64)
		{
			return true;
		}
	}
	if (!input.eof())
	{
		return Error{ ErrorCode::Internal, "cannot read " + table.value().path };
	}
	return false;
}

// The public list authorizes a SONAME in this mount, not a new search
// directory. Resolve absolute guest symlinks against the same root.
std::optional<std::string> publicSystemLibrary(const std::string &root, std::string_view name)
{
	namespace fs = std::filesystem;
	auto entry = resolveGuestPath(root, "system/lib64/" + std::string(name));
	if (!entry.ok()) return std::nullopt;
	const fs::path path(entry.value().path);
	std::error_code error;
	if (path.filename() != name || !fs::is_regular_file(path, error)) return std::nullopt;
	if (path.parent_path() != fs::path(root) / "system/lib64")
	{
		// Bionic's public links in /system/lib64 point into the active
		// runtime APEX. Other APEX providers still require a manifest.
		auto bionic = resolveGuestPath(root, "apex/com.android.runtime/lib64/bionic");
		if (!bionic.ok() || path.parent_path() != bionic.value().path) return std::nullopt;
	}
	return entry.value().path;
}

Result<bool> systemRequiresApexLibrary(const std::string &root, std::string_view name,
	std::string_view requesting_directory)
{
	// System requirements do not grant the same access to an application.
	// Only a caller in this mount's system library directory qualifies.
	if (requesting_directory != (std::filesystem::path(root) / "system/lib64").string())
	{
		return false;
	}
	auto config = readMetadata<metadata::SystemLinkerConfig>(root, "system/etc/linker.config.pb");
	if (!config.ok())
	{
		return config.error();
	}
	const auto &required = config.value().require_libs();
	return std::find(required.begin(), required.end(), name) != required.end();
}

} // namespace

Result<std::string> RuntimeVfs::resolveAndroidLibrary(std::string_view name,
	std::string_view requesting_directory) const
{
	namespace fs = std::filesystem;
	std::optional<std::string> match;
	for (const auto &root : roots_)
	{
		auto exported = isPublicArm64Library(root.canonical, name);
		if (!exported.ok()) return exported.error();
		if (exported.value())
		{
			if (auto path = publicSystemLibrary(root.canonical, name)) return *path;
		}
		else
		{
			auto required = systemRequiresApexLibrary(root.canonical, name, requesting_directory);
			if (!required.ok()) return required.error();
			if (!required.value()) continue;
		}
		auto apex = resolveGuestPath(root.canonical, "apex");
		if (!apex.ok() || !apex.value().directory)
		{
			continue;
		}
		auto entries = listHostDirectory(apex.value().path, "/apex");
		if (!entries.ok())
		{
			return entries.error();
		}
		for (const auto &entry : entries.value())
		{
			// Only unversioned mount names select active modules. An active
			// name can itself be a guest symlink to module@version.
			if (entry.name.find('@') != std::string::npos ||
				(entry.type != kDirTypeDirectory && entry.type != kDirTypeSymlink))
			{
				continue;
			}
			const auto relative = fs::path("apex") / entry.name / "lib64" / name;
			auto resolved = resolveGuestPath(root.canonical, relative.string());
			if (!resolved.ok())
			{
				continue;
			}
			const fs::path path(resolved.value().path);
			const auto directory = path.parent_path();
			std::error_code error;
			if (path.filename() != name || directory.filename() != "lib64" ||
				directory.parent_path().parent_path() != apex.value().path || !fs::is_regular_file(path, error))
			{
				continue;
			}
			auto manifest = readMetadata<metadata::ApexManifest>(root.canonical,
				"apex/" + entry.name + "/apex_manifest.pb");
			if (!manifest.ok())
			{
				return manifest.error();
			}
			const auto &provided = manifest.value().provide_native_libs();
			if (manifest.value().name() != entry.name ||
				std::find(provided.begin(), provided.end(), name) == provided.end())
			{
				continue;
			}
			if (match && *match != resolved.value().path)
			{
				return Error{ ErrorCode::InvalidArgument, "multiple APEX providers for " + std::string(name) +
					": " + *match + " and " + resolved.value().path };
			}
			match = std::move(resolved).value().path;
		}
	}
	if (match)
	{
		return *match;
	}
	return Error{ ErrorCode::NotFound, "cannot find " + std::string(name) };
}

} // namespace duckemu::runtime::vfs
