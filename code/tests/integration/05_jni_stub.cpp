// SPDX-License-Identifier: GPL-2.0-only
// M5 S4 gate: both directions through the JNI table.
//   host -> guest : callRegisteredNative enters a dynamically registered native
//   guest -> host : CallStaticIntMethod reaches a host shim (hostValue)
//   guest -> guest: CallStaticIntMethod on a registered native nests
//                   uc_emu_start on the same engine

#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "fixtures/envs/fixture_env.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/jni/world/java_world.hpp"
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

template <int32_t Version>
Result<void> installVersionEnvironment(jni::JavaWorld &world)
{
	auto installed = test::installFixtureEnvironment(world);
	if (!installed.ok())
	{
		return installed.error();
	}
	const uint64_t klass = world.findClass(kFixtureClass);
	const uint64_t field = world.findField(klass, "onLoadVersion", "I", true);
	return world.writeStaticField(klass, field, static_cast<uint32_t>(Version));
}

struct VersionCase
{
	int32_t version;
	bool accepted;
	JavaEnvironmentInstaller install;
};

template <int32_t Version, bool Accepted>
constexpr VersionCase versionCase()
{
	return { Version, Accepted, &installVersionEnvironment<Version> };
}

void checkOnLoadVersions()
{
	// These are JNI_OnLoad results, not the VM GetEnv version contract.
	constexpr VersionCase cases[] = {
		versionCase<0x00010002, true>(),
		versionCase<0x00010004, true>(),
		versionCase<0x00010006, true>(),
		versionCase<0, false>(),
		versionCase<1, false>(),
		versionCase<0x00010001, false>(),
		versionCase<0x00010003, false>(),
		versionCase<0x00010005, false>(),
		versionCase<0x00010008, false>(),
		versionCase<0x00020000, false>(),
		versionCase<0x7fffffff, false>(),
		versionCase<-1, false>(),
		versionCase<(-2147483647 - 1), false>(),
	};
	for (const VersionCase &entry : cases)
	{
		auto created = RuntimeInstance::create();
		CHECK_RESULT(created);
		if (!created.ok())
		{
			continue;
		}
		RuntimeInstance &instance = *created.value();
		unsigned jni_events = 0;
		instance.addJniListener([&jni_events](const observer::JniEvent &) { ++jni_events; });
		auto installed = instance.installJavaEnvironment(entry.install);
		CHECK_RESULT(installed);
		if (!installed.ok())
		{
			continue;
		}
		// The ARM64 callback reads the configured jint through JNIEnv,
		// registers its methods, and returns normally to loadLibrary.
		const auto before = instance.javaUsage();
		auto loaded = instance.loadLibraryWithInfo(DUCKEMU_JNI_FIXTURE_SO);
		CHECK_EQ(instance.javaUsage().local_refs, before.local_refs);
		std::printf("  JNI_OnLoad version=0x%08x accepted=%d expected=%d\n",
			static_cast<unsigned int>(static_cast<uint32_t>(entry.version)),
			loaded.ok(), entry.accepted);
		if (entry.accepted)
		{
			CHECK_RESULT(loaded);
			if (loaded.ok())
			{
				CHECK(loaded.value().jni_on_load_version == entry.version);
				CHECK_EQ(call(instance, "nativeAdd", "(II)I", { 20, 22 }), 42);
			}
		}
		else
		{
			CHECK(!loaded.ok());
			if (!loaded.ok())
			{
				CHECK_EQ(loaded.error().code, ErrorCode::Unsupported);
				const char *reason = entry.version == -1 ? "JNI_ERR" : "unsupported JNI version";
				CHECK(loaded.error().message == "JNI_OnLoad returned " +
					std::to_string(entry.version) + " (" + reason + ")");
			}
		}
		CHECK_EQ(jni_events, 0);
	}
}

Result<std::unique_ptr<RuntimeInstance>> createFixture(const RuntimeConfig &config = {})
{
	auto created = RuntimeInstance::create(config);
	if (!created.ok()) return created.error();
	RuntimeInstance &instance = *created.value();
	auto installed = instance.installJavaEnvironment(&test::installFixtureEnvironment);
	if (!installed.ok()) return installed.error();
	auto loaded = instance.loadLibrary(DUCKEMU_JNI_FIXTURE_SO);
	if (!loaded.ok()) return loaded.error();
	return created;
}

// Pause one guest call after its JNI frame is live. Only the control
// thread calls the runtime again; the listener just signals and waits.
Result<uint64_t> checkConcurrentCall(RuntimeInstance &instance, bool loading)
{
	const auto refs = instance.javaUsage().local_refs;
	const auto event_name = loading ? "JNIEnv::RegisterNatives" : "JNIEnv::GetStaticMethodID";
	std::promise<void> entered, release;
	auto ready = entered.get_future();
	auto resume = release.get_future();
	bool released = false;
	const auto listener = instance.addSvcListener([&](const observer::SvcEvent &event) {
		if (event.name != event_name) return;
		entered.set_value();
		released = resume.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
	});
	auto active = std::async(std::launch::async, [&] {
		if (loading) return instance.loadLibrary(DUCKEMU_JNI_FIXTURE_SO);
		return instance.callRegisteredNative(kFixtureClass, "callNative", "()I");
	});
	const bool reached = ready.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
	CHECK(reached);
	if (reached)
	{
		auto retry = instance.callRegisteredNative(kFixtureClass, "nativeAdd", "(II)I", { 20, 22 });
		CHECK(!retry.ok());
		if (!retry.ok())
		{
			CHECK_EQ(retry.error().code, ErrorCode::InvalidArgument);
			CHECK_TEXT(retry.error().message, "a call is already in progress");
		}
	}
	release.set_value();
	auto result = active.get();
	CHECK(instance.removeSvcListener(listener));
	CHECK(released);
	CHECK_EQ(instance.javaUsage().local_refs, refs);
	std::printf("  concurrent-native during %s: reached=%d released=%d returned=%d\n",
		event_name, reached, released, result.ok());
	return result;
}

void checkNestedTimeout()
{
	RuntimeConfig config;
	config.default_timeout_us = 200'000;
	auto created = createFixture(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	RuntimeInstance &instance = *created.value();
	const auto before = instance.javaUsage();
	unsigned entered = 0;
	unsigned finished = 0;
	unsigned completed_calls = 0;
	const auto listener = instance.addSvcListener([&](const observer::SvcEvent &event) {
		if (event.name == "JNIEnv::GetVersion") ++entered;
		if (event.name == "JNIEnv::ExceptionCheck") ++finished;
		if (event.name == "JNIEnv::CallStaticIntMethod") ++completed_calls;
	});
	CHECK_EQ(call(instance, "callWork", "(I)I", { 32 }), 42);
	CHECK_EQ(entered, 1u);
	CHECK_EQ(finished, 1u);
	CHECK_EQ(completed_calls, 1u);
	const auto start = std::chrono::steady_clock::now();
	auto result = instance.callRegisteredNative(kFixtureClass, "callWork", "(I)I", { INT32_MAX });
	const auto elapsed = std::chrono::steady_clock::now() - start;
	CHECK(instance.removeSvcListener(listener));
	std::printf("  nested-work: %s elapsed=%lldus entered=%u finished=%u completed=%u\n",
		result.ok() ? "returned" : result.error().message.c_str(),
		static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count()),
		entered, finished, completed_calls);
	CHECK_EQ(entered, 2u);
	CHECK_EQ(finished, 1u);
	CHECK_EQ(completed_calls, 1u);
	CHECK(elapsed >= std::chrono::microseconds(config.default_timeout_us));
	CHECK(elapsed < std::chrono::seconds(10));
	CHECK(!result.ok());
	if (!result.ok()) CHECK_EQ(result.error().code, ErrorCode::Timeout);
	CHECK(!instance.takesCalls());
	CHECK(!instance.executionFault());
	CHECK_EQ(instance.javaUsage().local_refs, before.local_refs);
	auto again = instance.callRegisteredNative(kFixtureClass, "nativeAdd", "(II)I", { 20, 22 });
	CHECK(!again.ok());
	if (!again.ok()) CHECK_EQ(again.error().code, ErrorCode::InvalidArgument);
}

void checkRegisteredNativeFault(bool write, unsigned depth, std::optional<uint64_t> &fault_offset)
{
	auto created = createFixture();
	CHECK_RESULT(created);
	if (!created.ok()) return;
	RuntimeInstance &instance = *created.value();
	uint64_t write_address = 0;
	if (write)
	{
		auto page = instance.mapMemory(kGuestPageSize, PermRead, "jni-read-only");
		CHECK_RESULT(page);
		if (!page.ok()) return;
		write_address = page.value().value() + kGuestPageSize - sizeof(uint64_t);
		CHECK_EQ(instance.permissionsAt(GuestVA{ write_address }), PermRead);
	}
	auto registered = instance.lookupRegisteredNative(kFixtureClass, "nativeFault", "(J)I");
	CHECK_RESULT(registered);
	if (!registered.ok())
	{
		return;
	}
	std::array<uint8_t, 8> before{};
	CHECK_RESULT(instance.readMemory(registered.value(), before.data(), before.size()));
	CHECK(instance.takesCalls());
	unsigned lookups = 0;
	unsigned completed_calls = 0;
	const auto listener = instance.addSvcListener([&](const observer::SvcEvent &event) {
		if (event.name == "JNIEnv::GetStaticMethodID") ++lookups;
		if (event.name == "JNIEnv::CallStaticIntMethod") ++completed_calls;
	});
	const auto refs = instance.javaUsage().local_refs;
	auto fault = depth ?
		instance.callRegisteredNative(kFixtureClass, "callFault", "(IJ)I", { depth, write_address }) :
		instance.callRegisteredNative(kFixtureClass, "nativeFault", "(J)I", { write_address });
	CHECK_EQ(instance.javaUsage().local_refs, refs);
	CHECK(instance.removeSvcListener(listener));
	CHECK_EQ(lookups, depth);
	CHECK_EQ(completed_calls, 0u);
	const auto saved = instance.executionFault();
	std::printf("  registered-native-fault depth=%u: %s, takesCalls=%d, fault=%d\n",
		depth, fault.ok() ? "returned" : fault.error().message.c_str(), instance.takesCalls(),
		saved.has_value());
	CHECK(saved.has_value());
	if (saved)
	{
		CHECK(saved->pc >= registered.value().value());
		const auto offset = saved->pc - registered.value().value();
		if (!depth)
		{
			fault_offset = offset;
		}
		CHECK(fault_offset == offset);
		CHECK_EQ(saved->tid, RuntimeConfig{}.tid);
		CHECK_EQ(saved->address, write ? write_address : 0x18);
		CHECK_EQ(saved->checked_address, saved->address);
		CHECK_EQ(saved->size, write ? sizeof(uint64_t) : sizeof(uint32_t));
		if (write)
		{
			CHECK(saved->mapping == MappingStatus::AccessDenied);
			CHECK(saved->runtime_perms == PermRead && saved->backend_perms == PermRead);
			uint64_t data = 0;
			CHECK_RESULT(instance.readMemory(GuestVA{ write_address }, &data, sizeof(data)));
			CHECK_EQ(data, 0);
		}
		else
		{
			CHECK(saved->mapping == MappingStatus::Unmapped);
			CHECK(!saved->runtime_perms && !saved->backend_perms);
		}
		const auto code = memoryErrorInfo(saved->error).code;
		CHECK(code && std::string_view(code) == (write ? "UC_ERR_WRITE_PROT" : "UC_ERR_READ_UNMAPPED"));
		std::printf("  fault range 0x%llx size=%u pc_offset=%llu\n",
			static_cast<unsigned long long>(saved->address), saved->size,
			static_cast<unsigned long long>(offset));
	}
	CHECK(!fault.ok());
	if (!fault.ok())
	{
		CHECK_EQ(fault.error().code, ErrorCode::EmulationFault);
		CHECK(fault.error().message.find("uc_emu_start: ") != std::string::npos);
		CHECK(fault.error().message.find("tid=") != std::string::npos);
		CHECK(fault.error().message.find("pc=") != std::string::npos);
	}
	CHECK(!instance.takesCalls());
	std::array<uint8_t, 8> after{};
	CHECK_RESULT(instance.readMemory(registered.value(), after.data(), after.size()));
	CHECK(before == after);
	auto again = instance.callRegisteredNative(kFixtureClass, "nativeAdd", "(II)I", { 20, 22 });
	std::printf("  registered-native-after-fault: %s\n",
		again.ok() ? "returned" : again.error().message.c_str());
	CHECK(!again.ok());
	if (!again.ok())
	{
		CHECK_EQ(again.error().code, ErrorCode::InvalidArgument);
	}
	const auto retained = instance.executionFault();
	CHECK(retained && saved && retained->pc == saved->pc && retained->error == saved->error &&
		retained->address == saved->address && retained->size == saved->size);
}

void checkMixedArguments(RuntimeInstance &instance)
{
	const auto refs = instance.javaUsage().local_refs;
	const auto f = [](float value) { return std::bit_cast<uint32_t>(value); };
	const auto d = [](double value) { return std::bit_cast<uint64_t>(value); };
	constexpr auto signature = "(ZFBDCFSDIFJDIFDFJD)D";
	const std::array<uint64_t, 18> values = {
		1, f(1.25f), static_cast<uint8_t>(-7), d(-2.5), 0xf123, f(-0.0f),
		static_cast<uint16_t>(-3001), d(4.5), static_cast<uint32_t>(-1234), f(5.25f),
		0x1234567887654321ULL, d(-6.5), 73, f(7.25f), d(8.5), f(-9.25f), static_cast<uint64_t>(-11), d(10.5),
	};
	auto mixed = instance.callRegisteredNativeArgs(kFixtureClass, "nativeMixed", signature, values);
	CHECK_RESULT(mixed);
	if (mixed.ok()) CHECK_EQ(mixed.value(), d(-13.125));
	auto short_args = instance.callRegisteredNative(kFixtureClass, "nativeMixed", signature);
	CHECK(!short_args.ok() && short_args.error().code == ErrorCode::InvalidArgument);
	const std::array<uint64_t, 33> excess{};
	auto too_many = instance.callRegisteredNativeArgs(kFixtureClass, "nativeMixed",
		"(" + std::string(excess.size(), 'I') + ")D", excess);
	CHECK(!too_many.ok() && too_many.error().code == ErrorCode::Unsupported);
	CHECK_EQ(call(instance, "nativeBits", "(F)F", { 0x80000000 }), 0x80000000u);
	CHECK_EQ(call(instance, "callMixed", "()I"), 0x7fc12345u);
	CHECK_EQ(instance.javaUsage().local_refs, refs);
}

} // namespace

int main()
{
	RuntimeConfig config;
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return test::finish("05_jni_stub");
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
		return test::finish("05_jni_stub");
	}

	auto loaded = checkConcurrentCall(instance, true);
	CHECK_RESULT(loaded);
	if (!loaded.ok())
	{
		std::printf("  fixture load failed: %s\n", loaded.error().message.c_str());
		return test::finish("05_jni_stub");
	}

	checkMixedArguments(instance);

	// host -> guest: the registered native itself.
	CHECK_EQ(call(instance, "nativeAdd", "(II)I", { 20, 22 }), 42);

	// guest -> host: the native asks the JNI table for a host shim.
	CHECK_EQ(call(instance, "callHost", "()I"), 42);

	// guest -> guest: the native calls another registered native through the
	// JNI table; that call nests on the same engine.
	CHECK_EQ(call(instance, "callNative", "()I"), 42);

	// The outer native catches and clears the exception from the nested one.
	const auto refs = instance.javaUsage().local_refs;
	CHECK_EQ(call(instance, "callThrow", "()I"), 1);
	CHECK_EQ(instance.javaUsage().local_refs, refs);
	CHECK(instance.takesCalls());
	CHECK(!instance.executionFault());
	CHECK_EQ(call(instance, "callNative", "()I"), 42);

	auto registered = instance.lookupRegisteredNative(kFixtureClass, "nativeAdd", "(II)I");
	CHECK_RESULT(registered);
	if (registered.ok())
	{
		CHECK(registered.value().value() != 0);
	}

	auto missing = instance.lookupRegisteredNative(kFixtureClass, "noSuchNative", "()I");
	CHECK(!missing.ok());

	auto concurrent = checkConcurrentCall(instance, false);
	CHECK_RESULT(concurrent);
	if (concurrent.ok()) CHECK_EQ(concurrent.value(), 42);
	CHECK_EQ(call(instance, "nativeAdd", "(II)I", { 20, 22 }), 42);

	// The happy path must not hit an unimplemented slot or a missing member.
	CHECK_EQ(events.size(), 0);

	checkOnLoadVersions();
	checkNestedTimeout();
	for (bool write : { false, true })
	{
		std::optional<uint64_t> fault_offset;
		for (unsigned depth : { 0u, 1u, 2u }) checkRegisteredNativeFault(write, depth, fault_offset);
	}
	return test::finish("05_jni_stub");
}
