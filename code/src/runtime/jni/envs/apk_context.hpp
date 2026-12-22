// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <string>

#include "common/error/result.hpp"

namespace duckemu::runtime::jni
{

class JavaWorld;

// Paths in the guest namespace from a simulated APK installation.
struct ApkInstallContext
{
	std::string package_name;
	std::string source_dir;
	std::string public_source_dir;
	std::string data_dir;
	std::string files_dir;
	std::string cache_dir;
	std::string code_cache_dir;
	std::string no_backup_dir;
	std::string device_protected_data_dir;
	std::string native_library_dir;
};

namespace envs
{

// Returns the guest object address of the explicitly bound APK Context.
Result<uint64_t> installApkContext(JavaWorld &world, const ApkInstallContext &metadata);

} // namespace envs
} // namespace duckemu::runtime::jni
