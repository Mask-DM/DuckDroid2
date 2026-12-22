// SPDX-License-Identifier: GPL-2.0-only
#include "fixtures/envs/fixture_env.hpp"

#include <string>

#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/world/java_world.hpp"

namespace duckemu::test
{

Result<void> installFixtureEnvironment(runtime::jni::JavaWorld &world)
{
	auto klass = world.declareClass("env/Fixture", "java/lang/Object");
	if (!klass.ok())
	{
		return klass.error();
	}

	auto throwable = world.declareClass("java/lang/Throwable", "java/lang/Object");
	if (!throwable.ok())
	{
		return throwable.error();
	}

	auto detail = world.declareField(throwable.value(), "detailMessage", "Ljava/lang/String;", false);
	if (!detail.ok()) return detail.error();
	auto throwable_ctor = world.declareMethod(throwable.value(), "<init>", "(Ljava/lang/String;)V", false,
		[field = detail.value()](runtime::jni::JavaWorld &java,
			runtime::jni::InvokeContext &call) -> Result<uint64_t> {
			auto result = java.writeInstanceField(call.receiver, field, call.args[0]);
			if (!result.ok()) return result.error();
			return uint64_t{ 0 };
		});
	if (!throwable_ctor.ok()) return throwable_ctor.error();

	// Test configuration read by the fixture's real ARM64 JNI_OnLoad.
	auto on_load_version = world.declareField(klass.value(), "onLoadVersion", "I", true);
	if (!on_load_version.ok())
	{
		return on_load_version.error();
	}
	auto version_written = world.writeStaticField(
		klass.value(), on_load_version.value(), runtime::jni::kJniVersion1_6);
	if (!version_written.ok())
	{
		return version_written.error();
	}

	auto bits = world.declareField(klass.value(), "bits", "F", true);
	if (!bits.ok()) return bits.error();

	auto host = world.declareMethod(klass.value(), "hostValue", "()I", true,
		[](runtime::jni::JavaWorld &, runtime::jni::InvokeContext &) -> Result<uint64_t> {
			return uint64_t{ 42 };
		});
	if (!host.ok())
	{
		return host.error();
	}

	// Variadic call target: "hi" + ":" + 7.
	auto join = world.declareMethod(klass.value(), "hostJoin",
		"(Ljava/lang/String;I)Ljava/lang/String;", true,
		[](runtime::jni::JavaWorld &java,
			runtime::jni::InvokeContext &call) -> Result<uint64_t> {
			auto text = java.stringUtf8(call.args[0]);
			if (!text.ok())
			{
				return text.error();
			}
			return java.newString(text.value() + ":" + std::to_string(call.args[1]));
		});
	if (!join.ok())
	{
		return join.error();
	}

	// env/Box: the NewObjectV fixture constructs it and reads the field back.
	auto box = world.declareClass("env/Box", "java/lang/Object");
	if (!box.ok())
	{
		return box.error();
	}
	auto value = world.declareField(box.value(), "value", "I", false);
	if (!value.ok())
	{
		return value.error();
	}
	auto ctor = world.declareMethod(box.value(), "<init>", "(I)V", false,
		[value_field = value.value()](runtime::jni::JavaWorld &java,
			runtime::jni::InvokeContext &call) -> Result<uint64_t> {
			auto written = java.writeInstanceField(call.receiver, value_field, call.args[0]);
			if (!written.ok())
			{
				return written.error();
			}
			return uint64_t{ 0 };
		});
	if (!ctor.ok())
	{
		return ctor.error();
	}

	auto reader = world.declareMethod(box.value(), "readValue", "()I", false, {});
	if (!reader.ok())
	{
		return reader.error();
	}

	// Native methods must be declared by the environment (that is the Java
	// side); RegisterNatives then attaches the guest addresses.
	struct NativeDeclaration
	{
		const char *name;
		const char *signature;
	};
	static const NativeDeclaration kNatives[] = {
		{ "nativeMixed", "(ZFBDCFSDIFJDIFDFJD)D" },
		{ "nativeBits", "(F)F" },
		{ "callMixed", "()I" },
		{ "nativeAdd", "(II)I" },
		{ "nativeFault", "(J)I" },
		{ "callFault", "(IJ)I" },
		{ "nativeThrow", "()Ljava/lang/Object;" },
		{ "callThrow", "()I" },
		{ "nativeWork", "(I)I" },
		{ "callWork", "(I)I" },
		{ "rejectRegistrations", "()I" },
		{ "callHost", "()I" },
		{ "callNative", "()I" },
		{ "findMissing", "()I" },
		{ "findMissingMethod", "()I" },
		{ "checkFieldAccess", "()I" },
		{ "findDeclared", "()I" },
		{ "makeString", "()Ljava/lang/String;" },
		{ "stringLength", "()I" },
		{ "objectArrayLength", "()I" },
		{ "newObjectValue", "()I" },
		{ "callHostV", "()I" },
	};
	for (const NativeDeclaration &native : kNatives)
	{
		auto declared = world.declareMethod(klass.value(), native.name, native.signature, true, {});
		if (!declared.ok())
		{
			return declared.error();
		}
	}
	return {};
}

} // namespace duckemu::test
