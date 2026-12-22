// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <filesystem>
#include <limits>
#include <nlohmann/json.hpp>

#include "runtime/vfs/runtime_vfs.hpp"

namespace duckemu::runtime::vfs
{

// Both the worker and the deployed MCP session use the installation's code
// mount as their only source of APK libraries. The JSON reader handles missing
// fields and type errors at the caller's installation boundary.
inline bool matchesExtractedLibrary(const nlohmann::json &entry, const std::filesystem::path &root,
	const std::string &directory, const std::string &name)
{
	const auto guest = directory + "/" + name;
	const auto host = root / std::filesystem::path(guest).relative_path();
	return entry.at("guest_path") == guest && entry.at("host_path") == host.string();
}

inline bool isArm64Member(const nlohmann::json &entry)
{
	const auto &name = entry.at("name").get_ref<const std::string &>();
	return name.starts_with("lib") && name.ends_with(".so") && name.find_first_of("/\\") == std::string::npos &&
		name.find('\0') == std::string::npos && entry.at("apk_member") == "lib/arm64-v8a/" + name;
}

inline std::shared_ptr<ApkLibraries> embeddedLibraries(
	const nlohmann::json &install, const std::filesystem::path &root, const std::string &source)
{
	namespace fs = std::filesystem;
	if (!source.starts_with("/data/app/") || !source.ends_with("/base.apk") ||
		source.find('\0') != std::string::npos || fs::path(source).lexically_normal().string() != source)
	{
		return {};
	}
	std::error_code error;
	const auto base = fs::canonical(root, error);
	if (error) return {};
	const auto staged = base / fs::path(source).relative_path();
	const auto path = fs::canonical(staged, error);
	if (error || path != staged || !fs::is_regular_file(path, error)) return {};

	auto apk = std::make_shared<ApkLibraries>();
	apk->host_apk = path.string();
	apk->directory = source + "!/lib/arm64-v8a";
	for (const auto &lib : install.at("native_libraries"))
	{
		if (!isArm64Member(lib) || lib.contains("host_path")) return {};
		const auto guest = source + "!/" + lib.at("apk_member").get_ref<const std::string &>();
		if (lib.at("guest_path") != guest)
		{
			return {};
		}
		for (const auto key : { "header_offset", "size", "crc32" })
		{
			if (!lib.contains(key) || !lib.at(key).is_number_unsigned() ||
				lib.at(key).get<uint64_t>() > std::numeric_limits<uint32_t>::max()) return {};
		}
		ApkLibraries::Entry entry{ lib.at("header_offset"), lib.at("size"), lib.at("crc32") };
		if (entry.size == 0 || !apk->entries.emplace(guest, entry).second) return {};
	}
	return apk;
}

} // namespace duckemu::runtime::vfs
