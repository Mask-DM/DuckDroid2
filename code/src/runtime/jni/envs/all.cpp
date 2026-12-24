// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/envs/envs.hpp"

#include "runtime/jni/world/java_world.hpp"
#include "runtime/props/property_table.hpp"

namespace duckemu::runtime::jni::envs
{

Result<void> installAll(JavaWorld &world)
{
	// Platform packs only. Target packs are installed by their project runner
	// (RuntimeInstance::installJavaEnvironment) and never referenced here.
	// Order matters: Number before BigInteger, and the byte stream and
	// BigInteger classes before the certificate pack reads their fields.
	constexpr Installer installers[] = {
		installJavaLang,
		installJavaIo,
		installJavaMath,
		installJavaUtil,
		installJavaNet,
		installJavaSecurity,
	};
	for (const Installer installer : installers)
	{
		auto installed = installer(world);
		if (!installed.ok())
		{
			return installed.error();
		}
	}
	return {};
}

void installBuildProperties(JavaWorld &world, const props::PropertyTable &input)
{
	// Android 15 frameworks/base/core/java/android/os/Build.java. Partition
	// keys must already have been resolved by the provider of the input.
	constexpr struct { const char *field; const char *key; } fields[] = {
		{ "android/os/Build.PRODUCT:Ljava/lang/String;", "ro.product.name" },
		{ "android/os/Build.DEVICE:Ljava/lang/String;", "ro.product.device" },
		{ "android/os/Build.MANUFACTURER:Ljava/lang/String;", "ro.product.manufacturer" },
		{ "android/os/Build.BRAND:Ljava/lang/String;", "ro.product.brand" },
		{ "android/os/Build.MODEL:Ljava/lang/String;", "ro.product.model" },
		{ "android/os/Build$VERSION.SDK_INT:I", "ro.build.version.sdk" },
		{ "android/os/Build$VERSION.RELEASE:Ljava/lang/String;", "ro.build.version.release" },
	};
	for (const auto &field : fields)
	{
		const auto found = input.entries().find(field.key);
		if (found != input.entries().end() && !found->second.empty())
			world.provideFrameworkField(field.field, found->second);
	}
}

} // namespace duckemu::runtime::jni::envs
