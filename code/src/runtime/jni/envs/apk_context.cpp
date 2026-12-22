// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/envs/apk_context.hpp"

#include <string_view>

#include "runtime/jni/envs/envs.hpp"
#include "runtime/jni/world/java_world.hpp"

namespace duckemu::runtime::jni::envs
{
namespace
{

Result<uint64_t> bindGetter(JavaWorld &world, uint64_t klass, uint64_t context,
	std::string_view name, std::string_view signature, uint64_t value)
{
	return world.declareMethod(klass, name, signature, false,
		[context, value](JavaWorld &, InvokeContext &call) -> Result<uint64_t> {
			if (call.receiver != context)
			{
				return Error{ ErrorCode::InvalidArgument, "receiver is not the bound APK Context" };
			}
			return value;
		});
}

} // namespace

Result<uint64_t> installApkContext(JavaWorld &world, const ApkInstallContext &metadata)
{
	if (metadata.package_name.empty())
	{
		return Error{ ErrorCode::InvalidArgument, "APK installation has no package name" };
	}

	auto context_type = world.declareClass("android/content/Context", "java/lang/Object");
	if (!context_type.ok())
	{
		return context_type.error();
	}
	auto context = world.allocateObject(context_type.value());
	if (!context.ok())
	{
		return context.error();
	}

	auto item_type = world.declareClass("android/content/pm/PackageItemInfo", "java/lang/Object");
	if (!item_type.ok())
	{
		return item_type.error();
	}
	auto info_type = world.declareClass("android/content/pm/ApplicationInfo", "android/content/pm/PackageItemInfo");
	if (!info_type.ok())
	{
		return info_type.error();
	}
	auto info = world.allocateObject(info_type.value());
	if (!info.ok())
	{
		return info.error();
	}

	const struct
	{
		uint64_t owner;
		std::string_view field;
		std::string_view value;
		std::string_view getter;
	} fields[] = {
		{ item_type.value(), "packageName", metadata.package_name, "getPackageName" },
		{ info_type.value(), "sourceDir", metadata.source_dir, "getPackageCodePath" },
		{ info_type.value(), "publicSourceDir", metadata.public_source_dir, "getPackageResourcePath" },
		{ info_type.value(), "dataDir", metadata.data_dir, {} },
		{ info_type.value(), "deviceProtectedDataDir", metadata.device_protected_data_dir, {} },
		{ info_type.value(), "nativeLibraryDir", metadata.native_library_dir, {} },
	};
	for (const auto &record : fields)
	{
		if (record.owner == info_type.value() && !record.value.starts_with('/'))
		{
			return Error{ ErrorCode::InvalidArgument, "APK installation path must be absolute: " + std::string(record.field) };
		}
		auto field = world.declareField(record.owner, record.field, "Ljava/lang/String;", false);
		if (!field.ok())
		{
			return field.error();
		}
		auto value = world.newString(record.value);
		if (!value.ok())
		{
			return value.error();
		}
		if (auto written = world.writeInstanceField(info.value(), field.value(), value.value()); !written.ok())
		{
			return written.error();
		}
		if (!record.getter.empty())
		{
			auto method = bindGetter(world, context_type.value(), context.value(), record.getter,
				"()Ljava/lang/String;", value.value());
			if (!method.ok())
			{
				return method.error();
			}
		}
	}
	auto get_info = bindGetter(world, context_type.value(), context.value(), "getApplicationInfo",
		"()Landroid/content/pm/ApplicationInfo;", info.value());
	if (!get_info.ok())
	{
		return get_info.error();
	}

	const struct
	{
		std::string_view getter;
		std::string_view path;
	} directories[] = {
		{ "getDataDir", metadata.data_dir },
		{ "getFilesDir", metadata.files_dir },
		{ "getCacheDir", metadata.cache_dir },
		{ "getCodeCacheDir", metadata.code_cache_dir },
		{ "getNoBackupFilesDir", metadata.no_backup_dir },
	};
	for (const auto &directory : directories)
	{
		if (!directory.path.starts_with('/'))
		{
			return Error{ ErrorCode::InvalidArgument,
				"APK installation directory must be absolute: " + std::string(directory.getter) };
		}
		auto file = newFile(world, directory.path);
		if (!file.ok())
		{
			return file.error();
		}
		auto method = bindGetter(world, context_type.value(), context.value(), directory.getter,
			"()Ljava/io/File;", file.value());
		if (!method.ok())
		{
			return method.error();
		}
	}
	return context.value();
}

} // namespace duckemu::runtime::jni::envs
