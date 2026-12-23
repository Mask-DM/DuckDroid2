// SPDX-License-Identifier: GPL-2.0-only
// M5 S2: JNIEnv function table, strict class/method resolution and strings.
// The fixture .so has no DT_NEEDED; every JNI call it makes goes through the
// table that JNI_OnLoad receives, so this test isolates the JNI layer from the
// real bionic.

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "fixtures/envs/fixture_env.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/jni/jni_layout.hpp"
#include "runtime/observer/semantic/jni_event.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{

constexpr const char *kFixtureClass = "env/Fixture";

uint64_t call(RuntimeInstance &instance,
	const char *name,
	const char *signature,
	const std::array<uint64_t, 8> &args = {})
{
	auto result = instance.callRegisteredNative(kFixtureClass, name, signature, args);
	CHECK_RESULT(result);
	if (!result.ok())
	{
		std::printf("  %s%s failed: %s\n", name, signature, result.error().message.c_str());
		return 0;
	}
	return result.value();
}

void checkMemberAccess(RuntimeInstance &instance, std::vector<observer::JniEvent> &events)
{
	using enum observer::JniEventKind;
	constexpr auto integer = "java/lang/Integer";
	constexpr auto throwable = "java/lang/Throwable";
	constexpr auto mirror = "java/lang/Class";
	constexpr auto type = "Ljava/lang/Class;";
	constexpr auto text = "Ljava/lang/String;";
	struct Expected
	{
		observer::JniEventKind kind;
		const char *operation;
		const char *reason;
		const char *owner;
		const char *name;
		const char *signature;
	};
	constexpr Expected expected[] = {
		{ MissingClass, "GetStaticFieldID", "null-class", "", "TYPE", type },
		{ MissingField, "GetStaticObjectField", "null-field-id", "", "", "" },
		{ MissingClass, "GetStaticFieldID", "invalid-class", "", "TYPE", type },
		{ MissingClass, "GetStaticFieldID", "invalid-reference", "", "TYPE", type },
		{ MissingField, "GetStaticObjectField", "invalid-reference", "", "TYPE", type },
		{ MissingField, "GetStaticFieldID", "invalid-name", integer, "", type },
		{ MissingField, "GetStaticFieldID", "invalid-signature", integer, "TYPE", "" },
		{ MissingField, "GetStaticFieldID", "field-not-found", integer, "absent", "I" },
		{ MissingField, "GetStaticObjectField", "null-class", "", "TYPE", type },
		{ MissingField, "GetStaticObjectField", "null-field-id", integer, "", "" },
		{ MissingField, "GetStaticObjectField", "invalid-field-id", integer, "", "" },
		{ MissingField, "GetStaticObjectField", "static-mismatch", throwable, "detailMessage", text },
		{ MissingField, "GetStaticObjectField", "type-mismatch", kFixtureClass, "onLoadVersion", "I" },
		{ MissingField, "GetStaticObjectField", "class-mismatch", kFixtureClass, "TYPE", type },
		{ MissingField, "GetObjectField", "null-receiver", "", "detailMessage", text },
		{ MissingField, "SetStaticIntField", "type-mismatch", integer, "TYPE", type },
		{ MissingClass, "GetStaticMethodID", "null-class", "", "hostValue", "()I" },
		{ MissingMethod, "GetMethodID", "invalid-name", mirror, "", "()I" },
		{ MissingMethod, "GetStaticMethodID", "invalid-signature", kFixtureClass, "hostValue", "" },
		{ MissingMethod, "GetStaticMethodID", "invalid-signature", kFixtureClass, "hostValue", "(I" },
		{ MissingMethod, "CallStaticIntMethod", "null-method-id", kFixtureClass, "", "" },
		{ MissingMethod, "CallStaticIntMethod", "invalid-method-id", kFixtureClass, "", "" },
		{ MissingMethod, "CallIntMethod", "static-mismatch", kFixtureClass, "hostValue", "()I" },
		{ MissingMethod, "CallStaticObjectMethod", "type-mismatch", kFixtureClass, "hostValue", "()I" },
		{ MissingMethod, "NewObject", "invalid-constructor", mirror, "getClassLoader", "()Ljava/lang/ClassLoader;" },
		{ MissingMethod, "ThrowNew", "method-not-found", throwable, "<init>", "()V" },
	};
	events.clear();
	const auto refs = instance.javaUsage().local_refs;
	CHECK_EQ(call(instance, "checkFieldAccess", "()I"), 1);
	CHECK_EQ(instance.javaUsage().local_refs, refs);
	CHECK_EQ(events.size(), std::size(expected));
	for (size_t i = 0; i < events.size() && i < std::size(expected); ++i)
	{
		const auto &actual = events[i];
		CHECK_EQ(actual.kind, expected[i].kind);
		CHECK_TEXT(std::string(jni::jniSlotName(actual.slot)), expected[i].operation);
		CHECK_TEXT(actual.reason, expected[i].reason);
		CHECK_TEXT(actual.class_descriptor, expected[i].owner);
		CHECK_TEXT(actual.name, expected[i].name);
		CHECK_TEXT(actual.signature, expected[i].signature);
	}
}

} // namespace

int main()
{
	RuntimeConfig config;
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return test::finish("05_jni_env");
	}
	RuntimeInstance &instance = *created.value();

	std::vector<observer::JniEvent> events;
	instance.addJniListener([&events](const observer::JniEvent &event) {
		events.push_back(event);
	});

	auto installed = instance.installJavaEnvironment(&test::installFixtureEnvironment);
	CHECK_RESULT(installed);
	if (!installed.ok())
	{
		std::printf("  fixture environment install failed: %s\n",
			installed.error().message.c_str());
		return test::finish("05_jni_env");
	}

	auto loaded = instance.loadLibrary(DUCKEMU_JNI_FIXTURE_SO);
	CHECK_RESULT(loaded);
	if (!loaded.ok())
	{
		std::printf("  fixture load failed: %s\n", loaded.error().message.c_str());
		return test::finish("05_jni_env");
	}

	// JNI_OnLoad ran FindClass + RegisterNatives; both must be declared, so the
	// happy path publishes no strict-mode failures.
	CHECK_EQ(events.size(), 0);

	CHECK_EQ(call(instance, "findDeclared", "()I"), 1);
	CHECK_EQ(call(instance, "stringLength", "()I"), 5);

	auto text = instance.callRegisteredNative(kFixtureClass, "makeString", "()Ljava/lang/String;");
	CHECK_RESULT(text);
	if (text.ok())
	{
		CHECK(text.value() != 0);
		auto decoded = instance.jniStringUtf8(text.value());
		CHECK_RESULT(decoded);
		if (decoded.ok())
		{
			CHECK(decoded.value() == "value:42");
		}
	}

	// The fixture catches the pending exception from a nested object call.
	CHECK_EQ(call(instance, "callThrow", "()I"), 1);
	CHECK_EQ(events.size(), 0);

	// Strict misses: the JNI return is null, and the failure is observable.
	CHECK_EQ(call(instance, "findMissing", "()I"), 1);
	CHECK_EQ(call(instance, "findMissingMethod", "()I"), 1);

	bool saw_missing_class = false;
	bool saw_missing_method = false;
	for (const observer::JniEvent &event : events)
	{
		if (event.kind == observer::JniEventKind::MissingClass)
		{
			saw_missing_class = event.class_descriptor == "env/NotDeclared";
		}
		if (event.kind == observer::JniEventKind::MissingMethod)
		{
			saw_missing_method = event.name == "hostValue" && event.signature == "()J" &&
				event.class_descriptor == kFixtureClass && event.slot == jni::JniSlotGetStaticMethodID &&
				event.reason == "method-not-found";
		}
	}
	CHECK(saw_missing_class);
	CHECK(saw_missing_method);
	CHECK_EQ(events.size(), 2);

	checkMemberAccess(instance, events);

	// A repeated registration does not increase the count. Rejected entries
	// each emit one diagnostic and preserve the previous binding.
	const auto bound = instance.registeredNativeCount();
	events.clear();
	CHECK_EQ(call(instance, "rejectRegistrations", "()I"), 1);
	const char *reasons[] = { "negative-count", "null-table", "unreadable-entry", "unreadable-entry",
		"invalid-name", "invalid-signature", "null-function", "implementation-conflict", "undeclared-method" };
	CHECK_EQ(events.size(), std::size(reasons));
	for (size_t i = 0; i < events.size() && i < std::size(reasons); ++i)
	{
		CHECK_EQ(events[i].slot, jni::JniSlotRegisterNatives);
		CHECK(events[i].class_descriptor == kFixtureClass);
		CHECK(events[i].reason == reasons[i]);
		CHECK(events[i].kind == (i + 1 == std::size(reasons) ?
			observer::JniEventKind::MissingMethod : observer::JniEventKind::RegistrationFailed));
	}
	CHECK_EQ(instance.registeredNativeCount(), bound);
	CHECK_EQ(call(instance, "nativeAdd", "(II)I", { 17, 25 }), 42);

	// No call reached an unimplemented table slot.
	for (const observer::JniEvent &event : events)
	{
		CHECK(event.kind != observer::JniEventKind::UnsupportedFunction);
	}

	return test::finish("05_jni_env");
}
