// SPDX-License-Identifier: GPL-2.0-only
// Unit tests for the strict Java world and the java.lang environment: no guest
// code, no engine. Declaration, lookup, strings, fields, native binding.

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "runtime/clock/runtime_clock.hpp"
#include "runtime/jni/env/jni_state.hpp"
#include "runtime/jni/jni_layout.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/jni/envs/apk_context.hpp"
#include "runtime/jni/envs/envs.hpp"
#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/refs/ref_table.hpp"
#include "runtime/jni/world/java_world.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/props/property_table.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;
using namespace duckemu::runtime::jni;

namespace
{

uint64_t addShim(JavaWorld &, InvokeContext &call)
{
	return call.args[0] + call.args[1];
}

// Only the field imports and release acknowledgements cross this boundary.
// Empty arrays still have distinct managed identities and require no wire data.
struct CollectionBackend : ManagedCodeBackend
{
	std::vector<uint64_t> released;

	Result<std::optional<std::string>> lookupClass(std::string_view type) override
	{
		if (type == "fixture/Collections") return std::optional<std::string>{ "java/lang/Object" };
		return std::optional<std::string>{};
	}
	Result<bool> hasField(std::string_view, std::string_view, std::string_view, bool) override { return true; }
	Result<ManagedValue> readField(std::string_view, std::string_view name, std::string_view,
		std::optional<uint64_t>) override
	{
		if (name == "map") return ManagedValue{ ManagedObject{ 3, "java/util/HashMap" } };
		return ManagedValue{ ManagedObject{ name == "key" ? 1u : 2u, "[B", 0 } };
	}
	Result<void> releaseObjects(std::span<const uint64_t> ids) override
	{
		released.insert(released.end(), ids.begin(), ids.end());
		return {};
	}
	Result<bool> hasMethod(std::string_view, std::string_view, std::string_view, bool) override { return false; }
	Result<std::optional<bool>> lookupNativeMethod(std::string_view, std::string_view, std::string_view) override
	{
		return std::optional<bool>{};
	}
	Result<ManagedValue> call(std::string_view, std::string_view, std::string_view, std::optional<uint64_t>,
		std::span<const ManagedValue>) override { return Error{ ErrorCode::Unsupported, "unexpected call" }; }
	Result<ManagedValue> applicationContext() override { return ManagedValue{}; }
	Result<ManagedValue> packageContext() override { return ManagedValue{}; }
};

void checkNativeForkBoundary()
{
	struct State
	{
		RuntimeMemory memory;
		RuntimeClock clock;
		observer::EventBus events;
		std::unique_ptr<ThunkTable> thunks;
		std::unique_ptr<JniState> jni;

		bool create()
		{
			auto table = ThunkTable::create(memory);
			if (!table.ok()) return false;
			thunks = std::move(table).value();
			auto world = std::make_unique<JavaWorld>(memory, clock);
			if (!world->initialize().ok()) return false;
			auto state = JniState::create(memory, *thunks, &events, std::move(world));
			if (!state.ok()) return false;
			jni = std::move(state).value();
			return true;
		}
	};
	State parent, child, nested, local;
	for (auto *state : { &parent, &child, &nested, &local })
	{
		CHECK(state->create());
		if (!state->jni) return;
	}
	CHECK_RESULT(parent.jni->world().installManagedCode(std::make_shared<CollectionBackend>(), {}));
	HostCallArgs args;
	const uint32_t getEnv = static_cast<uint32_t>(JniSlotCount) + JvmSlotGetEnv;
	CHECK_RESULT(parent.thunks->invoke(getEnv, args));
	CHECK_RESULT(child.jni->inheritForkState(*parent.jni));
	CHECK_RESULT(nested.jni->inheritForkState(*child.jni));
	for (auto *state : { &child, &nested })
	{
		for (uint32_t index : { static_cast<uint32_t>(JniSlotGetVersion), getEnv })
		{
			auto call = state->thunks->invoke(index, args);
			CHECK(!call.ok() && call.error().code == ErrorCode::Unsupported);
		}
		CHECK(!state->jni->world().hasManagedCode());
	}
	CHECK_RESULT(parent.thunks->invoke(getEnv, args));
	CHECK_RESULT(local.thunks->invoke(getEnv, args));
	State fresh;
	CHECK(fresh.create());
	if (fresh.jni) CHECK(!fresh.jni->inheritForkState(*local.jni).ok());
}

void checkJniLookupFailures()
{
	struct Backend final : CollectionBackend
	{
		uint64_t errors = 0;

		Result<std::optional<std::string>> lookupClass(std::string_view type) override
		{
			if (type == "fixture/Child") return std::optional<std::string>{ "fixture/AbsentBase" };
			if (type == "java/lang/NoSuchMethodError") return std::optional<std::string>{ "java/lang/IncompatibleClassChangeError" };
			if (type == "java/lang/IncompatibleClassChangeError") return std::optional<std::string>{ "java/lang/LinkageError" };
			if (type == "java/lang/LinkageError") return std::optional<std::string>{ "java/lang/Error" };
			if (type == "java/lang/Error") return std::optional<std::string>{ "java/lang/Throwable" };
			if (type == "java/lang/Throwable") return std::optional<std::string>{ "java/lang/Object" };
			return CollectionBackend::lookupClass(type);
		}
		Result<bool> hasMethod(std::string_view owner, std::string_view name, std::string_view signature,
			bool is_static) override
		{
			if (name == "unavailable") return Error{ ErrorCode::Unsupported, "unsupported method" };
			if (name == "disconnected") return Error{ ErrorCode::Internal, "worker disconnected" };
			if (owner == "java/lang/NoSuchMethodError")
				return !is_static && name == "<init>" && signature == "(Ljava/lang/String;)V";
			return owner == "fixture/Collections" && name == (is_static ? "write" : "read") && signature == "(J)V";
		}
		Result<ManagedValue> construct(std::string_view owner, std::string_view signature,
			std::span<const ManagedValue> args) override
		{
			CHECK(owner == "java/lang/NoSuchMethodError" && signature == "(Ljava/lang/String;)V");
			const auto *message = args.size() == 1 ? std::get_if<std::u16string>(&args[0]) : nullptr;
			CHECK(message && *message == (errors == 0 ? u"no non-static method \"Lfixture/Collections;.read(I)V\"" :
				u"no static method \"Lfixture/Collections;.write(I)V\""));
			return ManagedValue{ ManagedObject{ ++errors, std::string(owner) } };
		}
	};

	RuntimeMemory memory;
	RuntimeClock clock;
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(thunks);
	if (!thunks.ok()) return;
	auto world = std::make_unique<JavaWorld>(memory, clock);
	CHECK_RESULT(world->initialize());
	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world->installManagedCode(backend, {}));
	auto scratch = world->arena().allocate(64);
	CHECK_RESULT(scratch);
	if (!scratch.ok()) return;
	observer::EventBus events;
	std::vector<observer::JniEvent> failures;
	events.addJniListener([&](const auto &event) { failures.push_back(event); });
	auto state = JniState::create(memory, *thunks.value(), &events, std::move(world));
	CHECK_RESULT(state);
	if (!state.ok()) return;
	auto &jni = *state.value();
	HostCallArgs args;
	args.thread_pointer = 0x1000;
	args.x = { jni.javaVm(), scratch.value() };
	CHECK_EQ(jni.invokeVm(JvmSlotAttachCurrentThread, args), kJniOk);
	uint64_t env = 0;
	CHECK_RESULT(memory.read(GuestVA{ scratch.value() }, &env, sizeof(env)));
	for (const std::string name : { "fixture/Child", "[[Lfixture/Child;" })
	{
		CHECK_RESULT(memory.write(GuestVA{ scratch.value() }, name.c_str(), name.size() + 1));
		args.x = { env, scratch.value() };
		CHECK_EQ(jni.invokeEnv(JniSlotFindClass, args), 0);
		auto error = jni.world().takeManagedCodeError();
		CHECK(error && error->code == ErrorCode::NotFound);
		CHECK_EQ(failures.size(), 1);
		if (failures.size() != 1) return;
		CHECK(failures[0].kind == observer::JniEventKind::ClassResolutionFailed);
		CHECK(failures[0].reason == "resolution-error" && failures[0].class_descriptor == name);
		failures.clear();
	}

	constexpr char owner[] = "fixture/Collections";
	CHECK_RESULT(memory.write(GuestVA{ scratch.value() }, owner, sizeof(owner)));
	args.x = { env, scratch.value() };
	const auto klass = static_cast<uint64_t>(jni.invokeEnv(JniSlotFindClass, args));
	CHECK(klass != 0);
	const auto type = jni.world().findClass(owner);
	CHECK(type != 0);
	const auto signature = scratch.value() + sizeof(owner);
	// No negative ART result exists for invalid input, unsupported methods or transport errors.
	for (const auto &[name, descriptor] : std::initializer_list<std::pair<std::string, std::string>>{
		{ "invalid", "(I)?" }, { "invalid", "(L;)V" }, { "invalid", "()[L;" },
		{ "invalid", "(Ljava.lang.String;)V" }, { "invalid", "([La//b;)V" },
		{ "unavailable", "(I)V" }, { "disconnected", "(I)V" } })
	{
		CHECK_RESULT(memory.write(GuestVA{ scratch.value() }, name.c_str(), name.size() + 1));
		CHECK_RESULT(memory.write(GuestVA{ signature }, descriptor.c_str(), descriptor.size() + 1));
		args.x = { env, klass, scratch.value(), signature };
		CHECK_EQ(jni.invokeEnv(JniSlotGetMethodID, args), 0);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 0);
		CHECK_EQ(backend->errors, 0);
		auto error = jni.world().takeManagedCodeError();
		if (name == "disconnected") CHECK(error && error->code == ErrorCode::Internal);
		else CHECK(!error);
	}
	for (auto slot : { JniSlotGetMethodID, JniSlotGetStaticMethodID })
	{
		const bool is_static = slot == JniSlotGetStaticMethodID;
		const std::string name = is_static ? "write" : "read";
		const auto before = backend->errors;
		auto probe = jni.world().resolveMethod(type, name, "(I)V", is_static);
		CHECK(probe.ok() && !probe.value());
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 0);
		CHECK_EQ(backend->errors, before);

		CHECK_RESULT(memory.write(GuestVA{ scratch.value() }, name.c_str(), name.size() + 1));
		CHECK_RESULT(memory.write(GuestVA{ signature }, "(I)V", sizeof("(I)V")));
		args.x = { env, klass, scratch.value(), signature };
		CHECK_EQ(jni.invokeEnv(slot, args), 0);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 1);
		auto pending = jni.resolveHandle(jni.invokeEnv(JniSlotExceptionOccurred, args));
		CHECK(pending.ok() && pending.value() &&
			jni.world().descriptorOfClass(jni.world().classOf(pending.value())) == "java/lang/NoSuchMethodError");
		CHECK_EQ(jni.invokeEnv(slot, args), 0);
		auto retained = jni.resolveHandle(jni.invokeEnv(JniSlotExceptionOccurred, args));
		CHECK(retained.ok() && pending.ok() && retained.value() == pending.value());
		CHECK_EQ(backend->errors, before + 1);

		jni.invokeEnv(JniSlotExceptionClear, args);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionOccurred, args), 0);
		CHECK_RESULT(memory.write(GuestVA{ signature }, "(J)V", sizeof("(J)V")));
		CHECK(jni.invokeEnv(slot, args) != 0);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 0);
		CHECK(!jni.world().takeManagedCodeError());
	}
}

void checkCollectionReferences()
{
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaUtil(world));
	auto backend = std::make_shared<CollectionBackend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	RefTable refs(memory, world.arena());
	const auto owner = world.resolveClass("fixture/Collections").value();
	const auto read = [&](std::string_view name, std::string_view type) {
		auto field = world.resolveField(owner, name, type, true);
		CHECK_RESULT(field);
		return world.readStaticField(owner, field.value()).value();
	};
	const auto invoke = [&](uint64_t object, std::string_view name, std::string_view signature,
		std::vector<uint64_t> arguments = {}) -> uint64_t {
		const auto *method = world.method(world.findMethod(world.classOf(object), name, signature, false));
		CHECK(method && method->shim);
		if (!method || !method->shim) return 0;
		InvokeContext call;
		call.receiver = object;
		call.args = std::move(arguments);
		auto result = world.invokeShim(*method, call);
		CHECK_RESULT(result);
		return result.ok() ? result.value() : 0;
	};
	const auto key = read("key", "[B");
	const auto value = read("value", "[B");
	// Only a local map owns entries in the host tracer. Retain the imported
	// map as another key, so all three Java objects survive through each view.
	const auto remote = read("map", "Ljava/util/HashMap;");
	const auto map = world.allocateObject(world.findClass("java/util/HashMap")).value();
	CHECK_EQ(invoke(map, "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", { key, value }), 0);
	CHECK_EQ(invoke(map, "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", { remote, value }), 0);
	const auto keys = invoke(map, "keySet", "()Ljava/util/Set;");
	const auto values = invoke(map, "values", "()Ljava/util/Collection;");
	const auto iterator = invoke(values, "iterator", "()Ljava/util/Iterator;");

	// Installing another world must not reset the first world's collections.
	RuntimeMemory other_memory;
	JavaWorld other(other_memory, clock);
	CHECK_RESULT(other.initialize());
	CHECK_RESULT(envs::installJavaUtil(other));
	unsigned visits = 0;
	world.addReferenceTracer([&](uint64_t address, const JavaWorld::ReferenceVisitor &) {
		if (address == map) ++visits;
	});
	for (const auto root : { map, keys, values, iterator })
	{
		auto handle = refs.newLocal(1, root);
		CHECK_RESULT(handle);
		auto alias = refs.newLocal(1, root);
		CHECK_RESULT(alias);
		visits = 0;
		CHECK_RESULT(world.collectManaged(refs, {}));
		CHECK_EQ(visits, 1U);
		CHECK(backend->released.empty());
		CHECK(refs.deleteLocal(1, alias.value()));
		CHECK(refs.deleteLocal(1, handle.value()));
	}
	CHECK_EQ(invoke(map, "get", "(Ljava/lang/Object;)Ljava/lang/Object;", { key }), value);
	CHECK_EQ(invoke(iterator, "next", "()Ljava/lang/Object;"), value);

	CHECK_RESULT(world.collectManaged(refs, {}));
	CHECK((backend->released == std::vector<uint64_t>{ 1, 2, 3 }));
	// Reusing the released map's object record must not resurrect its entries.
	const auto replacement = world.allocateObject(world.findClass("java/util/HashMap")).value();
	CHECK_EQ(replacement, remote);
	CHECK_EQ(invoke(replacement, "size", "()I"), 0);
}

void checkApkContext(JavaWorld &world)
{
	CHECK_RESULT(envs::installJavaIo(world));
	const ApkInstallContext metadata{
		.package_name = "org.duckdroid.installprobe",
		.source_dir = "/data/app/probe/base.apk",
		.public_source_dir = "/data/app/probe/resources.apk",
		.data_dir = "/data/user/0/org.duckdroid.installprobe",
		.files_dir = "/data/user/0/org.duckdroid.installprobe/files",
		.cache_dir = "/data/user/0/org.duckdroid.installprobe/cache",
		.code_cache_dir = "/data/user/0/org.duckdroid.installprobe/code_cache",
		.no_backup_dir = "/data/user/0/org.duckdroid.installprobe/no_backup",
		.device_protected_data_dir = "/data/user_de/0/org.duckdroid.installprobe",
		.native_library_dir = "/data/app/probe/lib/arm64",
	};
	auto context = envs::installApkContext(world, metadata);
	CHECK_RESULT(context);
	if (!context.ok())
	{
		return;
	}

	const auto invoke = [&](uint64_t receiver, std::string_view name, std::string_view signature) -> Result<uint64_t> {
		const auto *method = world.method(world.findMethod(world.classOf(receiver), name, signature, false));
		if (method == nullptr || !method->shim)
		{
			return Error{ ErrorCode::NotFound, "fixture method is missing" };
		}
		InvokeContext call;
		call.receiver = receiver;
		return method->shim(world, call);
	};
	const auto check_text = [&](Result<uint64_t> value, std::string_view expected) {
		CHECK_RESULT(value);
		if (value.ok())
		{
			auto decoded = world.stringUtf8(value.value());
			CHECK_RESULT(decoded);
			if (decoded.ok())
			{
				CHECK(decoded.value() == expected);
			}
		}
	};

	check_text(invoke(context.value(), "getPackageName", "()Ljava/lang/String;"), metadata.package_name);
	check_text(invoke(context.value(), "getPackageCodePath", "()Ljava/lang/String;"), metadata.source_dir);
	check_text(invoke(context.value(), "getPackageResourcePath", "()Ljava/lang/String;"), metadata.public_source_dir);
	auto files = invoke(context.value(), "getFilesDir", "()Ljava/io/File;");
	CHECK_RESULT(files);
	if (files.ok())
	{
		check_text(invoke(files.value(), "getPath", "()Ljava/lang/String;"), metadata.files_dir);
	}

	auto info = invoke(context.value(), "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
	CHECK_RESULT(info);
	if (info.ok())
	{
		const uint64_t klass = world.classOf(info.value());
		const uint64_t native_dir = world.findField(klass, "nativeLibraryDir", "Ljava/lang/String;", false);
		check_text(world.readInstanceField(info.value(), native_dir), metadata.native_library_dir);
		const uint64_t package = world.findField(klass, "packageName", "Ljava/lang/String;", false);
		check_text(world.readInstanceField(info.value(), package), metadata.package_name);
		CHECK_EQ(world.findField(klass, "uid", "I", false), 0);
	}

	auto other = world.allocateObject(world.classOf(context.value()));
	CHECK_RESULT(other);
	if (other.ok())
	{
		CHECK(!invoke(other.value(), "getPackageName", "()Ljava/lang/String;").ok());
	}
	CHECK_EQ(world.findClass("android/app/Application"), 0);
}

void checkInterruptedImport()
{
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(world.installDexDeclarations(DUCKEMU_MULTIDEX_ZIP, {}));
	// Place the last field on a missing page, after the class, methods and
	// first field have already acquired their 16-byte guest records.
	const auto probe = world.arena().allocate(8);
	CHECK_RESULT(probe);
	if (!probe.ok()) return;
	const uint64_t next = (probe.value() & ~(kGuestPageSize - 1)) + kGuestPageSize;
	CHECK_RESULT(world.arena().allocate(next - probe.value() - 8 - 6 * 16));
	CHECK_RESULT(memory.unmap(GuestVA{ next }, kGuestPageSize));
	constexpr auto descriptor = "org/duckdroid/fixture/DexBase";
	CHECK(!world.resolveClass(descriptor).ok());
	CHECK(world.takeManagedCodeError().has_value());
	CHECK_EQ(world.findClass(descriptor), 0);
	CHECK_EQ(world.javaUsage().dex_classes, 0);
	CHECK_RESULT(memory.mapFixed(GuestVA{ next }, kGuestPageSize, PermReadWrite, "jni-arena", false));
	auto retry = world.resolveClass(descriptor);
	CHECK_RESULT(retry);
	if (!retry.ok()) return;
	CHECK_EQ(world.declaredMethods(retry.value()).size(), 4);
	CHECK_EQ(world.declaredFields(retry.value()).size(), 2);
	CHECK(world.findMethod(retry.value(), "hash", "([BI)J", true));
}

void checkDexDeclarations()
{
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	unsigned faults = 0;
	CHECK_RESULT(world.installDexDeclarations(DUCKEMU_MULTIDEX_ZIP, [&] { ++faults; }));
	CHECK(!world.installDexDeclarations(DUCKEMU_MULTIDEX_ZIP, {}).ok());
	CHECK(world.hasDexDeclarations() && !world.hasManagedCode());
	auto boot = world.resolveClass("java/lang/RuntimeException");
	CHECK_RESULT(boot);
	if (!boot.ok()) return;
	CHECK(world.descriptorOfClass(world.superclassOf(boot.value())) == "java/lang/Exception");
	CHECK(world.isAssignableFrom(world.findClass("java/lang/Throwable"), boot.value()));

	// Resolve a reference array first, then check the DEX inheritance chain.
	CHECK_RESULT(world.findArrayClass("[[Lorg/duckdroid/fixture/DexChild;"));
	const auto child = world.findClass("org/duckdroid/fixture/DexChild");
	const auto base = world.findClass("org/duckdroid/fixture/DexBase");
	CHECK(child && base && world.superclassOf(child) == base);
	if (!child || !base) return;
	auto missing = world.resolveClass("org/duckdroid/fixture/Missing");
	CHECK(missing.ok() && !missing.value());
	JavaWorld::ArrayLookup lookup;
	CHECK(!world.findArrayClass("[Lorg/duckdroid/fixture/Missing;", 0, &lookup).ok());
	CHECK(!lookup.resolution_failed && lookup.missing_component == "org/duckdroid/fixture/Missing");
	for (const char *descriptor : { "[L[B;", "[Lbad;tail;", "[L/foo;", "[Lfoo/;", "[Lfoo//Bar;", "[La.b;" })
	{
		lookup = { "previous", true };
		CHECK(!world.findArrayClass(descriptor, 0, &lookup).ok());
		CHECK(!lookup.resolution_failed && lookup.missing_component.empty());
	}
	CHECK_RESULT(world.findArrayClass("[B"));
	CHECK(!world.findArrayClass("[L[B;", 0, &lookup).ok());
	CHECK(!lookup.resolution_failed && lookup.missing_component.empty());
	CHECK(!world.findArrayClass(std::string(256, '[') + "I").ok());

	const auto hash = world.findMethod(child, "hash", "([BI)J", true);
	CHECK(hash && !world.findMethod(child, "hash", "([BI)J", false));
	CHECK(world.findMethod(child, "label", "(I)Ljava/lang/String;", false));
	CHECK(world.findMethod(child, "plus", "(I)I", false));
	CHECK(!world.registerNative(child, "plus", "(I)I", 1).ok());
	CHECK(!world.registerNative(child, "scale", "(I)I", 1).ok());
	CHECK(!world.registerNative(base, "scale", "(II)I", 1).ok());
	CHECK(!world.registerNative(child, "scale", "(II)I", 0).ok());
	CHECK_EQ(world.registeredNativeCount(), 0);
	CHECK_RESULT(world.registerNative(child, "hash", "([BI)J", 1));
	CHECK_RESULT(world.registerNative(child, "scale", "!(II)I", 2));
	CHECK_EQ(world.registeredNativeCount(), 2);
	CHECK_EQ(world.findMethod(base, "hash", "([BI)J", true), hash);
	CHECK(world.method(hash) && world.method(hash)->native_address == 1);
	CHECK_EQ(faults, 0);
	const auto usage = world.javaUsage();
	CHECK(usage.dex_files && *usage.dex_files == 2);
	CHECK_EQ(usage.dex_classes, 2);
	CHECK_EQ(usage.boot_api_classes, 3);
	CHECK_EQ(usage.imported_classes, 0);
	auto marker = world.resolveClass("org/duckdroid/fixture/Marker");
	CHECK_RESULT(marker);
	if (!marker.ok() || !boot.value()) return;
	CHECK(marker.value() && world.isAssignableFrom(marker.value(), child));
	CHECK(!world.isAssignableFrom(child, marker.value()));
	CHECK(world.isAssignableFrom(world.objectClass(), marker.value()));
	CHECK_EQ(world.superclassOf(marker.value()), 0);
	CHECK_EQ(world.superclassOf(world.findClass("org/duckdroid/fixture/SubMarker")), 0);
	CHECK(!world.directSuperclass(boot.value()).ok());
	auto unavailable = world.takeManagedCodeError();
	CHECK(unavailable && unavailable->code == ErrorCode::Unsupported);

	const auto seed = world.findField(child, "seed", "J", true);
	const auto count = world.findField(child, "count", "I", false);
	CHECK(seed && count && world.findField(child, "title", "Ljava/lang/String;", false));
	CHECK(!world.findField(child, "seed", "J", false));
	CHECK(!world.readStaticField(base, seed).ok());
	CHECK(!world.writeStaticField(base, seed, 1).ok());
	CHECK(!world.readInstanceField(base, count).ok());
	CHECK(!world.writeInstanceField(base, count, 1).ok());
	CHECK(!world.allocateObject(child).ok());
	CHECK_EQ(faults, 2);
	auto error = world.takeManagedCodeError();
	CHECK(error && error->code == ErrorCode::Unsupported);
	CHECK(!world.takeManagedCodeError());
}

uint64_t requireId(const Result<uint64_t> &id)
{
	CHECK_RESULT(id);
	if (!id.ok()) return 0;
	CHECK(id.value() != 0);
	return id.value();
}

void checkDeclaredMembers()
{
	struct Backend final : CollectionBackend
	{
		ManagedValue next;
		unsigned calls = 0;
		bool timeout = false;

		bool contextDexEnabled() const override { return true; }
		Result<std::optional<std::string>> lookupClass(std::string_view type) override
		{
			if (type == "2:fixture/Receiver") return std::optional<std::string>{ "java/lang/Object" };
			return std::optional<std::string>{};
		}
		Result<ManagedValue> callClassMethod(const ManagedClass &type, std::string_view name,
			std::string_view signature, std::span<const ManagedValue> args) override
		{
			++calls;
			if (name == "getDeclaredFields")
			{
				CHECK(type.descriptor == "Ljava/util/List;" && !type.loader_id);
				CHECK(args.empty() && signature == "()[Ljava/lang/reflect/Field;");
			}
			else
			{
				CHECK(type.descriptor == "Lfixture/Receiver;" && type.loader_id == 2);
				CHECK(name == "getDeclaredMethod" &&
					signature == "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;");
				CHECK(args.size() == 2 && std::get<std::u16string>(args[0]) == u"read" &&
					std::holds_alternative<std::monostate>(args[1]));
			}
			if (timeout) return Error{ ErrorCode::Timeout, "ART lookup timed out" };
			return next;
		}
	};

	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	CHECK_RESULT(envs::installJavaUtil(world));
	const auto local = requireId(world.declareClass("fixture/Local", "java/lang/Object"));
	const auto fields = requireId(world.resolveMethod(world.classClass(), "getDeclaredFields",
		"()[Ljava/lang/reflect/Field;", false));
	const auto method = requireId(world.resolveMethod(world.classClass(), "getDeclaredMethod",
		"(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", false));
	const auto name = requireId(world.newString("read"));
	const auto invoke = [&](uint64_t receiver, uint64_t id) {
		InvokeContext call;
		call.receiver = receiver;
		if (id == method) call.args = { name, 0 };
		return world.invokeShim(*world.method(id), call);
	};
	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	const auto owner = requireId(world.resolveClass("fixture/Receiver", 2));
	const auto list = world.findClass("java/util/List");
	CHECK(requireId(invoke(local, fields)));
	CHECK_EQ(backend->calls, 0U);
	const auto fails = [&](uint64_t type, uint64_t query, ErrorCode code) {
		auto result = invoke(type, query);
		CHECK(!result.ok() && result.error().code == code);
		const auto error = world.takeManagedCodeError();
		CHECK(error && error->code == code);
	};

	backend->timeout = true;
	fails(owner, method, ErrorCode::Timeout);
	backend->timeout = false;
	fails(owner, method, ErrorCode::EmulationFault);
	backend->next = ManagedObject{ 1, "java/lang/reflect/Field" };
	fails(owner, method, ErrorCode::EmulationFault);
	backend->next = ManagedObject{ 1, "java/lang/reflect/Method", std::nullopt, 2 };
	fails(owner, method, ErrorCode::EmulationFault);
	backend->next = ManagedObject{ 1, "[Ljava/lang/reflect/Field;" };
	fails(list, fields, ErrorCode::EmulationFault);

	backend->next = ManagedObject{ 1, "java/lang/reflect/Method" };
	const auto member = requireId(invoke(owner, method));
	CHECK_EQ(world.classOf(member), world.findClass("java/lang/reflect/Method"));
	CHECK_EQ(requireId(invoke(owner, method)), member);
	CHECK(world.declaredMethods(owner).empty());
	backend->next = ManagedObject{ 2, "[Ljava/lang/reflect/Field;", 0 };
	const auto empty = requireId(invoke(list, fields));
	auto view = world.arrayView(empty);
	CHECK(view.ok() && view.value().length == 0 &&
		view.value().element_class == world.findClass("java/lang/reflect/Field"));
	CHECK_EQ(backend->calls, 8U);
	CHECK(!world.takeManagedCodeError());
}

void checkCollectionHierarchy()
{
	struct Backend final : CollectionBackend
	{
		std::optional<std::string> parent;
		bool timeout = true, cycle = false;
		unsigned lookups = 0, methods = 0;

		bool contextDexEnabled() const override { return true; }
		Result<std::optional<std::string>> lookupClass(std::string_view type) override
		{
			++lookups;
			if (type == "0:java/util/HashMap")
			{
				if (timeout) return Error{ ErrorCode::Timeout, "class lookup timed out" };
				return parent;
			}
			if (type == "0:fixture/Cycle") return std::optional<std::string>{ "java/util/HashMap" };
			if (type == "0:fixture/Base") return std::optional<std::string>{ "java/lang/Object" };
			if (type == "0:java/util/ArrayList" && cycle)
				return std::optional<std::string>{ "java/util/HashMap" };
			if (type == "0:java/util/ArrayList" || type == "java/io/File")
				return std::optional<std::string>{ "fixture/Base" };
			return std::optional<std::string>{};
		}
		Result<bool> hasMethod(std::string_view owner, std::string_view name, std::string_view signature,
			bool is_static) override
		{
			++methods;
			CHECK(owner == "java/util/HashMap");
			return name == "isEmpty" && signature == "()Z" && !is_static;
		}
	};

	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	CHECK_RESULT(envs::installJavaIo(world));
	CHECK_RESULT(envs::installJavaUtil(world));
	const auto map = world.findClass("java/util/HashMap");
	const auto size = requireId(world.resolveMethod(map, "size", "()I", false));
	CHECK_EQ(requireId(world.directSuperclass(map)), world.objectClass());
	const auto set = world.findClass("java/util/HashSet");
	CHECK_EQ(requireId(world.directSuperclass(set)), world.findClass("java/util/Set"));

	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	CHECK_EQ(requireId(world.resolveClass("java/util/HashMap")), map);
	CHECK_EQ(requireId(world.resolveMethod(map, "size", "()I", false)), size);
	CHECK_EQ(backend->lookups, 0U);
	const auto lookup = [&] { return world.resolveMethod(map, "isEmpty", "()Z", false); };
	const auto fails = [&](ErrorCode code) {
		const auto result = lookup();
		CHECK(!result.ok() && result.error().code == code);
		const auto error = world.takeManagedCodeError();
		CHECK(error && error->code == code);
		CHECK_EQ(backend->methods, 0U);
	};
	fails(ErrorCode::Timeout);
	CHECK(!world.isAssignableFrom(world.findClass("java/io/File"), map));
	const auto timeout = world.takeManagedCodeError();
	CHECK(timeout && timeout->code == ErrorCode::Timeout);
	backend->timeout = false;
	fails(ErrorCode::NotFound);
	backend->parent = "";
	fails(ErrorCode::EmulationFault);
	backend->parent = "java/util/Map";
	fails(ErrorCode::EmulationFault);
	backend->parent = "[I";
	fails(ErrorCode::EmulationFault);
	backend->parent = "fixture/Missing";
	fails(ErrorCode::NotFound);
	backend->parent = "java/util/HashMap";
	fails(ErrorCode::EmulationFault);
	backend->parent = "fixture/Cycle";
	fails(ErrorCode::EmulationFault);
	CHECK_EQ(world.findClass("fixture/Cycle"), 0);
	// Neither local declaration may stand in for an unverified ART parent.
	backend->cycle = true;
	backend->parent = "java/util/ArrayList";
	fails(ErrorCode::EmulationFault);
	backend->cycle = false;

	// A valid retry can discover a parent which was never declared locally.
	backend->parent = "fixture/Base";
	const auto method = requireId(lookup());
	const auto base = world.findClass("fixture/Base");
	CHECK(base && world.definingLoader(base) == 0);
	const auto count = backend->lookups;
	CHECK_EQ(requireId(world.directSuperclass(map)), base);
	CHECK_EQ(requireId(lookup()), method);
	CHECK_EQ(requireId(world.resolveMethod(map, "size", "()I", false)), size);
	CHECK(world.isAssignableFrom(base, map));
	CHECK(!world.isAssignableFrom(map, base));
	CHECK_EQ(backend->lookups, count);
	CHECK_EQ(backend->methods, 1U);

	const auto list = world.findClass("java/util/ArrayList");
	CHECK(world.isAssignableFrom(base, list));
	CHECK_EQ(requireId(world.directSuperclass(list)), base);
	CHECK_EQ(backend->lookups, count + 1);
	const auto lists = requireId(world.findArrayClass("[Ljava/util/ArrayList;"));
	const auto bases = requireId(world.findArrayClass("[Lfixture/Base;"));
	CHECK(world.isAssignableFrom(bases, lists));
	CHECK(!world.isAssignableFrom(lists, bases));
	const auto item = requireId(world.allocateObject(list));
	const auto items = requireId(world.newArray(ArrayElementKind::Object, 1, base, item));
	CHECK(!world.writeArrayElement(items, 0, requireId(world.newString("wrong type"))).ok());
	CHECK_EQ(requireId(world.readArrayElement(items, 0)), item);

	// A mismatched parent still blocks unrelated local declarations.
	const auto file = world.findClass("java/io/File");
	auto mismatch = world.resolveMethod(file, "isEmpty", "()Z", false);
	CHECK(mismatch.ok() && !mismatch.value());
	CHECK_EQ(backend->methods, 1U);
	CHECK(!world.takeManagedCodeError());
}

void checkBoxing()
{
	struct Backend final : CollectionBackend
	{
		ManagedValue next = ManagedObject{ 17, "java/lang/Integer" };
		unsigned factories = 0, getters = 0, fields = 0;
		bool timeout = false;
		Result<bool> hasMethod(std::string_view owner, std::string_view name, std::string_view signature,
			bool is_static) override
		{
			return !is_static && owner == "java/lang/Integer" && name == "intValue" && signature == "()I";
		}
		Result<ManagedValue> call(std::string_view owner, std::string_view name, std::string_view signature,
			std::optional<uint64_t> receiver, std::span<const ManagedValue> args) override
		{
			CHECK(owner == "java/lang/Integer");
			if (receiver)
			{
				++getters;
				CHECK(*receiver == 17 && name == "intValue" && signature == "()I" && args.empty());
				if (timeout) return Error{ ErrorCode::Timeout, "getter timed out" };
				return ManagedValue{ uint64_t{ 21 } };
			}
			++factories;
			CHECK(name == "valueOf" && signature == "(I)Ljava/lang/Integer;");
			CHECK(args.size() == 1 && std::get<uint64_t>(args[0]) == 21);
			if (timeout) return Error{ ErrorCode::Timeout, "factory timed out" };
			return next;
		}
		Result<bool> hasField(std::string_view owner, std::string_view name, std::string_view signature,
			bool is_static) override
		{
			++fields;
			CHECK(owner == "java/lang/Boolean" && is_static && name == "TRUE" && signature == "Ljava/lang/Boolean;");
			return true;
		}
		Result<ManagedValue> readField(std::string_view, std::string_view, std::string_view,
			std::optional<uint64_t> receiver) override
		{
			CHECK(!receiver);
			return next;
		}
	};
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	const auto integer = world.findClass("java/lang/Integer");
	const auto boolean = world.findClass("java/lang/Boolean");
	const auto id = requireId(world.resolveMethod(integer, "valueOf", "(I)Ljava/lang/Integer;", true));
	const auto *factory = world.method(id);
	if (!factory) return;
	const auto box = [&]() {
		InvokeContext call;
		call.args = { 21 };
		return world.invokeShim(*factory, call);
	};
	const auto local = requireId(box());
	const auto before = world.resolveField(boolean, "TRUE", "Ljava/lang/Boolean;", true);
	CHECK(before.ok() && !before.value());
	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	CHECK_EQ(requireId(world.resolveMethod(integer, "valueOf", "(I)Ljava/lang/Integer;", true)), id);
	CHECK_EQ(backend->factories, 0U);
	const auto remote = requireId(box());
	CHECK(remote != local);
	CHECK_EQ(requireId(box()), remote);
	CHECK_EQ(backend->factories, 2U);
	for (auto object : { local, remote })
	{
		auto value = envs::integerValue(world, object);
		CHECK(value.ok() && value.value() == 21);
	}
	CHECK_EQ(backend->getters, 1U);
	CHECK(!envs::booleanValue(world, remote).ok());
	CHECK(!envs::integerValue(world, 0).ok());
	const auto error = [&](ErrorCode code) {
		const auto actual = world.takeManagedCodeError();
		CHECK(actual && actual->code == code);
	};
	backend->timeout = true;
	CHECK(!envs::integerValue(world, remote).ok());
	error(ErrorCode::Timeout);
	CHECK(!box().ok());
	error(ErrorCode::Timeout);
	backend->timeout = false;
	for (auto invalid : { ManagedValue{}, ManagedValue{ ManagedObject{ 0, "java/lang/Integer" } },
		ManagedValue{ ManagedObject{ 18, "java/lang/Long" } },
		ManagedValue{ ManagedObject{ 18, "java/lang/Integer", std::nullopt, 2 } } })
	{
		backend->next = invalid;
		CHECK(!box().ok());
		error(ErrorCode::EmulationFault);
	}
	CHECK_EQ(world.javaUsage().imported_objects, 1U);
	const auto wrong = world.resolveField(boolean, "TRUE", "Z", true);
	CHECK(wrong.ok() && !wrong.value());
	const auto mirror = requireId(world.resolveField(boolean, "TYPE", "Ljava/lang/Class;", true));
	CHECK_EQ(requireId(world.readStaticField(boolean, mirror)), world.findClass("boolean"));
	CHECK_EQ(backend->fields, 0U);
	const auto field = requireId(world.resolveField(boolean, "TRUE", "Ljava/lang/Boolean;", true));
	CHECK_EQ(backend->fields, 1U);
	CHECK(!world.readStaticField(boolean, field).ok());
	error(ErrorCode::EmulationFault);
	backend->next = ManagedObject{ 18, "java/lang/Boolean" };
	const auto constant = requireId(world.readStaticField(boolean, field));
	CHECK_EQ(world.classOf(constant), boolean);
	CHECK_EQ(requireId(world.readStaticField(boolean, field)), constant);
	CHECK(!world.writeStaticField(boolean, field, 0).ok());
	error(ErrorCode::Unsupported);
}

void checkConstructorOwnership()
{
	struct Backend final : CollectionBackend
	{
		unsigned constructions = 0, lookups = 0;
		Result<bool> hasMethod(std::string_view owner, std::string_view name, std::string_view signature,
			bool is_static) override
		{
			++lookups;
			CHECK(owner == "java/util/HashMap" && name == "<init>" && !is_static);
			return signature == "(IF)V";
		}
		Result<ManagedValue> construct(std::string_view owner, std::string_view signature,
			std::span<const ManagedValue> args) override
		{
			CHECK(owner == "java/io/File" && signature == "(Ljava/lang/String;)V");
			CHECK(args.size() == 1 && std::holds_alternative<std::u16string>(args[0]) &&
				std::get<std::u16string>(args[0]) == u"/test");
			switch (++constructions)
			{
			case 1: return Error{ ErrorCode::Timeout, "constructor timed out" };
			case 2: return ManagedValue{ ManagedObject{ 8, "java/util/HashMap" } };
			default: return ManagedValue{ ManagedObject{ 9, "java/io/File" } };
			}
		}
	};
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	CHECK_RESULT(envs::installJavaIo(world));
	CHECK_RESULT(envs::installJavaUtil(world));
	const auto file = world.findClass("java/io/File");
	const auto map = world.findClass("java/util/HashMap");
	const auto ctor = requireId(world.resolveMethod(file, "<init>", "(Ljava/lang/String;)V", false));
	if (!ctor) return;
	CHECK_RESULT(world.declareClass("java/io/File", "java/lang/Object", JavaWorld::Construction::ArtWhenConfigured));
	CHECK(!world.declareClass("java/io/File", "java/lang/Object").ok());
	const auto missing = [&](uint64_t type, std::string_view signature, bool is_static = false) {
		auto resolved = world.resolveMethod(type, "<init>", signature, is_static);
		CHECK(resolved.ok() && !resolved.value());
	};
	const auto path = requireId(world.newString("/test"));
	const auto create = [&](uint64_t value) {
		InvokeContext call;
		call.args = { value };
		return world.constructObject(*world.method(ctor), call);
	};
	const auto local = requireId(create(path));
	const auto field = world.findField(file, "path", "Ljava/lang/String;", false);
	CHECK_EQ(requireId(world.readInstanceField(local, field)), path);
	missing(map, "(IF)V");

	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	CHECK_EQ(requireId(world.resolveMethod(file, "<init>", "(Ljava/lang/String;)V", false)), ctor);
	missing(map, "(IF)I");
	missing(map, "(IF)V", true);
	missing(world.findClass("java/lang/String"), "()V");
	CHECK_EQ(backend->lookups, 0U);
	const auto overload = requireId(world.resolveMethod(map, "<init>", "(IF)V", false));
	CHECK_EQ(requireId(world.resolveMethod(map, "<init>", "(IF)V", false)), overload);
	missing(map, "(JF)V");
	CHECK_EQ(backend->lookups, 2U);

	auto unsupported = world.exportManagedArgument(local, ValueKind::Object);
	CHECK(!unsupported.ok() && unsupported.error().code == ErrorCode::Unsupported);
	const auto fails = [&](ErrorCode expected) {
		auto result = create(path);
		CHECK(!result.ok() && result.error().code == expected);
		const auto error = world.takeManagedCodeError();
		CHECK(error && error->code == expected);
	};
	CHECK_EQ(backend->constructions, 0U);
	fails(ErrorCode::Timeout);
	fails(ErrorCode::EmulationFault);
	CHECK_EQ(world.javaUsage().imported_objects, 0U);
	const auto remote = requireId(create(path));
	CHECK(remote != local && world.classOf(remote) == file);
	CHECK_EQ(requireId(world.importCallbackArgument(ManagedObject{ 9, "java/io/File" }, ValueKind::Object)), remote);
	fails(ErrorCode::EmulationFault);
	CHECK_EQ(world.javaUsage().imported_objects, 1U);
	CHECK_EQ(requireId(world.readInstanceField(local, field)), path);
}

void checkReceiverOwnership()
{
	struct Backend final : CollectionBackend
	{
		unsigned lookups = 0, calls = 0;
		bool readable = true;
		Result<bool> hasMethod(std::string_view owner, std::string_view name, std::string_view sig,
			bool is_static) override
		{
			CHECK(owner == "java/io/File" && !is_static);
			++lookups;
			if (name == "getPath") return Error{ ErrorCode::Timeout, "lookup timed out" };
			return name == "getAbsolutePath" && sig == "()Ljava/lang/String;";
		}
		Result<ManagedValue> call(std::string_view owner, std::string_view name, std::string_view signature,
			std::optional<uint64_t> receiver, std::span<const ManagedValue> args) override
		{
			CHECK(owner == "java/io/File" && name == "getAbsolutePath" && signature == "()Ljava/lang/String;");
			CHECK(receiver == 7 && args.empty());
			if (++calls == 3) return Error{ ErrorCode::Timeout, "call timed out" };
			return ManagedValue{ std::u16string(calls == 1 ? u"/first" : u"/second") };
		}
		Result<bool> hasField(std::string_view owner, std::string_view name, std::string_view sig,
			bool is_static) override
		{
			CHECK(owner == "java/io/File" && name == "path" && sig == "Ljava/lang/String;" && !is_static);
			return readable;
		}
		Result<ManagedValue> readField(std::string_view, std::string_view, std::string_view,
			std::optional<uint64_t> receiver) override
		{
			CHECK(receiver == 7 && readable);
			return ManagedValue{ std::u16string(u"/field") };
		}
	};
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	CHECK_RESULT(envs::installJavaIo(world));
	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	const auto local = requireId(envs::newFile(world, "/local"));
	const auto remote = requireId(world.importCallbackArgument(ManagedObject{ 7, "java/io/File" }, ValueKind::Object));
	CHECK_EQ(world.classOf(remote), world.classOf(local));
	const auto clazz = world.classOf(local);
	const auto id = requireId(world.resolveMethod(clazz, "getAbsolutePath", "()Ljava/lang/String;", false));
	const auto field = world.findField(clazz, "path", "Ljava/lang/String;", false);
	if (!local || !remote || !id || !field) return;
	const auto invoke = [&](uint64_t receiver, uint64_t member) {
		InvokeContext call;
		call.receiver = receiver;
		return world.invokeShim(*world.method(member), call);
	};
	const auto expect = [&](const Result<uint64_t> &result, const char *text) {
		const auto decoded = world.stringUtf8(requireId(result));
		CHECK_RESULT(decoded);
		if (decoded.ok()) CHECK_TEXT(decoded.value(), text);
	};
	const auto error = [&](ErrorCode expected) {
		auto actual = world.takeManagedCodeError();
		CHECK(actual && actual->code == expected);
	};
	expect(invoke(local, id), "/local");
	CHECK_EQ(backend->lookups, 0);
	expect(invoke(remote, id), "/first");
	expect(invoke(local, id), "/local");
	expect(invoke(remote, id), "/second");
	CHECK_EQ(backend->lookups, 1);
	CHECK_EQ(world.findMethod(clazz, "getAbsolutePath", "()Ljava/lang/String;", false), id);
	CHECK(!invoke(remote, id).ok());
	error(ErrorCode::Timeout);
	CHECK(!invoke(remote, world.findMethod(clazz, "getPath", "()Ljava/lang/String;", false)).ok());
	error(ErrorCode::Timeout);
	CHECK(!invoke(remote, world.findMethod(clazz, "exists", "()Z", false)).ok());
	error(ErrorCode::Unsupported);
	CHECK_EQ(backend->calls, 3);
	expect(world.readInstanceField(remote, field), "/field");
	CHECK(!world.writeInstanceField(remote, field, 0).ok());
	error(ErrorCode::Unsupported);
	backend->readable = false;
	CHECK(!world.readInstanceField(remote, field).ok());
	error(ErrorCode::Unsupported);
	expect(world.readInstanceField(local, field), "/local");
	expect(invoke(local, id), "/local");
}

void checkRuntimeLoaders()
{
	struct Backend final : CollectionBackend
	{
		uint64_t parent = 2;
		std::vector<uint64_t> requests;

		bool runtimeLoadersEnabled() const override { return true; }
		Result<ManagedLoader> loaderInfo(uint64_t id) override
		{
			requests.push_back(id);
			return ManagedLoader{ id == 4 ? parent : 0, "dalvik/system/DexClassLoader" };
		}
		Result<std::optional<std::string>> lookupClass(std::string_view type) override
		{
			if (type == "0:dalvik/system/DexClassLoader")
				return std::optional<std::string>{ "java/lang/ClassLoader" };
			if (type == "3:fixture/Runtime" || type == "5:fixture/Runtime")
				return std::optional<std::string>{ "java/lang/Object" };
			return std::optional<std::string>{};
		}
	};

	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	const auto receive = [&](ManagedValue value) { return world.importCallbackArgument(value, ValueKind::Object); };
	const ManagedObject loader{ 1, "dalvik/system/DexClassLoader", std::nullopt, 0, 4 };
	CHECK(!world.resolveClass("3:fixture/Runtime").ok());
	CHECK(!receive(ManagedClass{ "Lfixture/Runtime;", kFirstDynamicLoader + kManagedLoaderLimit }).ok());
	CHECK(backend->requests.empty());
	CHECK(!receive(loader).ok()); // Parent 2 is absent without --context-dex.
	CHECK_EQ(world.javaUsage().class_loaders.size(), 2U);
	CHECK(!world.resolveClass("fixture/Runtime", 3).ok());
	backend->parent = 4;
	CHECK(!receive(loader).ok());
	CHECK_EQ(world.javaUsage().class_loaders.size(), 2U);
	backend->parent = 3;
	const auto child = requireId(receive(loader));
	CHECK((backend->requests == std::vector<uint64_t>{ 3, 4, 3, 4, 3, 4 }));
	CHECK_EQ(requireId(receive(loader)), child);
	CHECK(world.loaderForObject(child) == 4);
	CHECK(!world.loaderObject(3).ok());
	CHECK(!world.resolveClass("fixture/Runtime", 2).ok());
	CHECK(!receive(ManagedObject{ 2, loader.descriptor, std::nullopt, 0, 4 }).ok());
	CHECK(!receive(ManagedObject{ 1, loader.descriptor, std::nullopt, 0, 3 }).ok());
	CHECK(!receive(ManagedObject{ 1, loader.descriptor }).ok());
	CHECK(!receive(ManagedObject{ 2, "dalvik/system/PathClassLoader", std::nullopt, 0, 3 }).ok());
	const auto parent_class = requireId(receive(ManagedClass{ "Lfixture/Runtime;", 3 }));
	CHECK_EQ(requireId(world.resolveClass("fixture/Runtime", 4)), parent_class);
	CHECK(!receive(ManagedClass{ "Lfixture/Runtime;", 4 }).ok());
	CHECK(!receive(ManagedClass{ "I", 3 }).ok());
	const auto other = requireId(receive(ManagedObject{ 2, "fixture/Runtime", std::nullopt, 5 }));
	CHECK(!receive(ManagedObject{ 2, "fixture/Runtime", std::nullopt, 3 }).ok());
	CHECK(!world.isInstanceOf(other, parent_class));
	CHECK(world.definingLoader(world.classOf(other)) == 5);
	CHECK_EQ(backend->requests.size(), 7U);
	const auto rows = world.javaUsage().class_loaders;
	CHECK_EQ(rows.size(), 5U);
	if (rows.size() != 5) return;
	CHECK(rows[0].objects == 1 && rows[1].source == "primary");
	CHECK(rows[2].id == 3 && rows[2].parent == 0 && !rows[2].object_id);
	CHECK(rows[3].id == 4 && rows[3].parent == 3 && rows[3].object_id == loader.id);
	CHECK(rows[4].id == 5 && rows[4].objects == 1 && rows[4].classes == 1);
	RefTable refs(memory, world.arena());
	CHECK_RESULT(world.collectManaged(refs, {}));
	CHECK((backend->released == std::vector<uint64_t>{ 2 }));
	CHECK_EQ(requireId(world.loaderObject(4)), child);
	CHECK_EQ(world.javaUsage().class_loaders.back().objects, 0U);
}

void checkPackageContext()
{
	struct Backend final : CollectionBackend
	{
		bool scoped = false;
		ManagedValue package;
		ManagedValue application;
		ManagedObject loader{ 2, "dalvik/system/PathClassLoader", std::nullopt, 0, 1 };

		bool runtimeLoadersEnabled() const override { return scoped; }
		Result<ManagedValue> packageContext() override { return package; }
		Result<ManagedValue> applicationContext() override { return application; }
		Result<std::optional<std::string>> lookupClass(std::string_view name) override
		{
			if (scoped)
			{
				if (!name.starts_with("0:")) return std::optional<std::string>{};
				name.remove_prefix(2);
			}
			if (name == "fixture/App") return std::optional<std::string>{ "android/app/Application" };
			if (name == "android/app/Application" || name == "android/app/ContextImpl")
				return std::optional<std::string>{ "android/content/Context" };
			if (name == "android/content/Context" || name == "dalvik/system/PathClassLoader")
				return std::optional<std::string>{ "java/lang/Object" };
			return std::optional<std::string>{};
		}
		Result<ManagedValue> call(std::string_view owner, std::string_view name, std::string_view signature,
			std::optional<uint64_t> receiver, std::span<const ManagedValue> args) override
		{
			CHECK(owner == "android/content/Context" && args.empty());
			if (name == "getApplicationContext")
			{
				CHECK(receiver == 3 && signature == "()Landroid/content/Context;");
				return application;
			}
			CHECK(scoped && (receiver == 1 || receiver == 3));
			CHECK(name == "getClassLoader" && signature == "()Ljava/lang/ClassLoader;");
			return ManagedValue{ loader };
		}
	};

	RuntimeClock clock;
	{
		RuntimeMemory memory;
		JavaWorld world(memory, clock);
		CHECK_RESULT(world.initialize());
		CHECK_EQ(world.managedPackageContext().value(), 0U);
		struct RejectingBackend final : CollectionBackend
		{
			Result<ManagedValue> packageContext() override
			{
				return Error{ ErrorCode::Unsupported, "package context request rejected" };
			}
		};
		bool stopped = false;
		CHECK_RESULT(world.installManagedCode(std::make_shared<RejectingBackend>(), [&] { stopped = true; }));
		const auto result = world.managedPackageContext();
		const auto fault = world.takeManagedCodeError();
		CHECK(!result.ok() && result.error().code == ErrorCode::Unsupported);
		CHECK(stopped && fault && fault->code == ErrorCode::Unsupported);
	}

	for (const bool scoped : { false, true })
	{
		RuntimeMemory memory;
		JavaWorld world(memory, clock);
		CHECK_RESULT(world.initialize());
		auto backend = std::make_shared<Backend>();
		backend->scoped = scoped;
		CHECK_RESULT(world.installManagedCode(backend, {}));
		CHECK_EQ(world.managedPackageContext().value(), 0U);
		CHECK(!world.takeManagedCodeError());

		const ManagedObject package{ 1, "android/app/ContextImpl" };
		const auto reject = [&](ManagedValue value) {
			backend->package = std::move(value);
			const auto result = world.managedPackageContext();
			const auto error = world.takeManagedCodeError();
			CHECK(!result.ok() && error && error->code == result.error().code);
		};
		reject(uint64_t{ 1 });
		reject(ManagedObject{ 0, package.descriptor });
		reject(ManagedObject{ 1, package.descriptor, 0 });
		reject(ManagedObject{ 1, "java/lang/Object" });
		reject(ManagedObject{ 1, "android/app/Application" });
		reject(ManagedObject{ 1, "fixture/App" });
		if (scoped)
		{
			backend->loader.represented_loader = 2;
			reject(package);
			backend->loader.represented_loader = 1;
			backend->loader.id = package.id;
			reject(package);
			backend->loader.id = 2;
		}
		CHECK_EQ(world.javaUsage().imported_objects, 0U);

		backend->package = package;
		const auto bound = requireId(world.managedPackageContext());
		CHECK(world.descriptorOfClass(world.classOf(bound)) == package.descriptor);
		CHECK_EQ(world.managedApplicationContext().value(), 0U);
		CHECK(!world.javaUsage().application);
		if (scoped) CHECK(world.javaUsage().class_loaders.at(1).object_id == backend->loader.id);

		// A package Context is a root even before the first Application lookup succeeds.
		RefTable refs(memory, world.arena());
		requireId(world.importCallbackArgument(ManagedObject{ 4, "java/lang/Object" }, ValueKind::Object));
		CHECK_RESULT(world.collectManaged(refs, {}));
		CHECK((backend->released == std::vector<uint64_t>{ 4 }));
		CHECK_EQ(requireId(world.managedPackageContext()), bound);

		backend->application = ManagedObject{ 3, "android/app/Application" };
		const auto application = requireId(world.managedApplicationContext());
		CHECK(application != bound);
		if (scoped)
		{
			const auto usage = world.javaUsage();
			CHECK(usage.application && usage.application->object_id == 3 && usage.application->context_object_id == 3);
			backend->loader.id = 5;
			reject(package);
			backend->loader.id = 2;
		}
		reject(ManagedObject{ 5, package.descriptor });
		reject(ManagedValue{});
		backend->package = package;
		CHECK_RESULT(world.collectManaged(refs, {}));
		CHECK((backend->released == std::vector<uint64_t>{ 4 }));
		CHECK_EQ(requireId(world.managedPackageContext()), bound);
		CHECK_EQ(requireId(world.managedApplicationContext()), application);
		CHECK(!world.takeManagedCodeError());
	}
}

void checkApplicationLoader()
{
	struct Backend final : CollectionBackend
	{
		ManagedObject app{ 7, "android/app/Application" };
		ManagedValue self{ app };
		ManagedObject loader{ 9, "dalvik/system/PathClassLoader", std::nullopt, 0, 1 };
		bool available = true;
		bool other_loader = false;
		uint64_t info_id = 10;
		uint64_t uid = 10001;
		bool data_dir_is_de = false;
		ManagedValue storage_result{ uint64_t{ 0 } };
		ManagedValue permission_result;
		unsigned permission_calls = 0;
		unsigned manager_calls = 0;
		ManagedObject provider() const { return { info_id + 2, "android/content/pm/ProviderInfo" }; }
		bool fail_provider_release = false;
		Result<void> releaseObjects(std::span<const uint64_t> ids) override
		{
			auto result = CollectionBackend::releaseObjects(ids);
			if (fail_provider_release && !ids.empty() && ids.front() == info_id + 1)
				return Error{ ErrorCode::EmulationFault, "provider cleanup error" };
			return result;
		}
		std::string_view fault;
		bool runtimeLoadersEnabled() const override { return true; }
		Result<std::optional<std::string>> lookupClass(std::string_view name) override
		{
			if (name == "0:android/app/Application" || name == "0:fixture/Context")
				return std::optional<std::string>{ "android/content/Context" };
			if (name == "0:android/content/Context" || name == "0:dalvik/system/PathClassLoader" ||
				name == "0:android/content/pm/ApplicationInfo" || name == "0:android/content/pm/ProviderInfo")
				return std::optional<std::string>{ "java/lang/Object" };
			return std::optional<std::string>{};
		}
		Result<ManagedValue> applicationContext() override
		{
			return available ? ManagedValue{ app } : ManagedValue{};
		}
		Result<ManagedValue> readField(std::string_view owner, std::string_view name, std::string_view signature,
			std::optional<uint64_t> receiver) override
		{
			if (owner == "android/content/pm/ProviderInfo")
			{
				CHECK(receiver == provider().id && signature == "Ljava/lang/String;");
				if (name == "packageName") return ManagedValue{ std::u16string(u"fixture") };
				if (name == "name") return ManagedValue{ std::u16string(u"fixture.ExampleProvider") };
				CHECK(name == "authority");
				if (fault == name) return ManagedValue{ provider() };
				return ManagedValue{ std::u16string(u"fixture.primary;fixture.secondary") };
			}
			CHECK(owner == "android/content/pm/ApplicationInfo" && receiver == info_id);
			if (name == "uid")
			{
				CHECK(signature == "I");
				return ManagedValue{ fault == name ? uid + 1 : uid };
			}
			CHECK(signature == "Ljava/lang/String;");
			if (name == fault && (name == "dataDir" || name == "credentialProtectedDataDir" ||
				name == "deviceProtectedDataDir")) return ManagedValue{};
			if (name == fault && name == "nativeLibraryDir")
				return Error{ ErrorCode::NotFound, "missing nativeLibraryDir" };
			constexpr auto ce = u"/data/user/0/fixture";
			constexpr auto de = u"/data/user_de/0/fixture";
			const std::pair<std::string_view, const char16_t *> fields[] = {
				{ "packageName", u"fixture" }, { "sourceDir", u"/base.apk" },
				{ "publicSourceDir", u"/public.apk" }, { "dataDir", data_dir_is_de ? de : ce },
				{ "credentialProtectedDataDir", ce }, { "deviceProtectedDataDir", de },
				{ "nativeLibraryDir", u"/lib/arm64" },
			};
			for (const auto &[field, text] : fields)
			{
				if (name == field) return ManagedValue{ std::u16string(name == fault ? u"wrong" : text) };
			}
			return Error{ ErrorCode::NotFound, "unexpected field" };
		}
		Result<ManagedValue> call(std::string_view owner, std::string_view name, std::string_view signature,
			std::optional<uint64_t> receiver, std::span<const ManagedValue> args) override
		{
			if (name == "myUid")
			{
				CHECK(owner == "android/os/Process" && signature == "()I" && !receiver && args.empty());
				return ManagedValue{ uid };
			}
			if (name == "checkSelfPermission")
			{
				++permission_calls;
				CHECK(owner == "android/content/Context" && receiver == 8 && signature == "(Ljava/lang/String;)I");
				const auto *arg = args.size() == 1 ? std::get_if<std::u16string>(&args[0]) : nullptr;
				CHECK(arg && *arg == u"android.permission.CAMERA");
				if (name == fault) return Error{ ErrorCode::NotFound, "missing checkSelfPermission" };
				return permission_result;
			}
			if (name == "resolveContentProvider")
			{
				CHECK(owner == "android/content/pm/PackageManager" && receiver == info_id + 1);
				CHECK(signature == "(Ljava/lang/String;I)Landroid/content/pm/ProviderInfo;");
				const auto *authority = args.size() == 2 ? std::get_if<std::u16string>(&args[0]) : nullptr;
				const auto *flags = authority ? std::get_if<uint64_t>(&args[1]) : nullptr;
				CHECK(flags && *flags == 0);
				if (fault == name)
					return ManagedValue{ ManagedThrow{ ManagedObject{ provider().id, "java/lang/SecurityException" } } };
				if (authority && *authority == u"fixture.missing") return ManagedValue{};
				CHECK(authority && *authority == u"fixture.secondary");
				return ManagedValue{ provider() };
			}
			CHECK(owner == "android/content/Context" && args.empty());
			if (name == "isDeviceProtectedStorage")
			{
				CHECK(receiver == 8 && signature == "()Z");
				return storage_result;
			}
			if (name == "getPackageManager")
			{
				++manager_calls;
				CHECK(receiver == 8 && signature == "()Landroid/content/pm/PackageManager;");
				if (fault == name) return ManagedValue{};
				return ManagedValue{ ManagedObject{ info_id + 1, "android/app/ApplicationPackageManager" } };
			}
			if (name == "getApplicationInfo")
			{
				CHECK(receiver == 8 && signature == "()Landroid/content/pm/ApplicationInfo;");
				if (fault == name) return ManagedValue{};
				return ManagedValue{ ManagedObject{ info_id, "android/content/pm/ApplicationInfo" } };
			}
			if (name == "getApplicationContext" && signature == "()Landroid/content/Context;")
			{
				CHECK(receiver == app.id);
				return self;
			}
			CHECK(receiver == app.id || receiver == 8);
			if (name == "getPackageName" || name == "getPackageCodePath")
			{
				CHECK(receiver == 8 && signature == "()Ljava/lang/String;");
				return ManagedValue{ std::u16string(name == "getPackageName" ? u"fixture" : u"/base.apk") };
			}
			CHECK(name == "getClassLoader" && signature == "()Ljava/lang/ClassLoader;");
			auto value = loader;
			if (other_loader && receiver == 8) ++value.id;
			return ManagedValue{ value };
		}
	};
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	auto backend = std::make_shared<Backend>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	CHECK(!world.javaUsage().application);
	CHECK(world.javaUsage().class_loaders.at(1).type.empty());
	backend->available = false;
	CHECK_EQ(world.managedApplicationContext().value(), 0U);
	backend->available = true;
	for (const auto *name : { "fixture/Missing", "java/lang/Object" })
	{
		backend->app.descriptor = name;
		backend->self = backend->app;
		CHECK(!world.managedApplicationContext().ok());
		CHECK(!world.javaUsage().application && !world.javaUsage().imported_objects);
		CHECK(!world.javaUsage().class_loaders.at(1).object_id);
	}
	backend->app.descriptor = "android/app/Application";
	backend->self = ManagedObject{ 8, "java/lang/Object" };
	CHECK(!world.managedApplicationContext().ok());
	backend->self = ManagedValue{};
	CHECK(!world.managedApplicationContext().ok());
	backend->self = ManagedObject{ 7, "fixture/Context" };
	CHECK(!world.managedApplicationContext().ok());
	backend->self = backend->app;
	backend->loader.represented_loader = 2;
	CHECK(!world.managedApplicationContext().ok());
	backend->loader.represented_loader = 1;
	backend->loader.descriptor = "java/lang/Object";
	CHECK(!world.managedApplicationContext().ok());
	CHECK(!world.javaUsage().application && !world.javaUsage().imported_objects);
	backend->loader.descriptor = "dalvik/system/PathClassLoader";
	const auto app = requireId(world.managedApplicationContext());
	RefTable refs(memory, world.arena());
	CHECK_RESULT(world.collectManaged(refs, {}));
	CHECK(backend->released.empty());
	CHECK_EQ(requireId(world.managedApplicationContext()), app);
	auto usage = world.javaUsage();
	CHECK(usage.application && usage.application->defining_loader == 0 && usage.application->object_id == 7 &&
		usage.application->context_object_id == 7 && usage.application->loader_object_id == 9 &&
		usage.application->class_name == "android/app/Application");
	CHECK(usage.class_loaders.at(1).type == backend->loader.descriptor && usage.class_loaders[1].object_id == 9);
	CHECK(usage.class_loaders[0].objects == 2 && !usage.class_loaders[1].objects);
	backend->loader.id = 10;
	CHECK(!world.managedApplicationContext().ok());
	backend->loader.id = 9;
	backend->loader.descriptor = "dalvik/system/DexClassLoader";
	CHECK(!world.managedApplicationContext().ok());
	backend->app.id = 11;
	CHECK(!world.managedApplicationContext().ok());
	backend->available = false;
	CHECK(!world.managedApplicationContext().ok());
	usage = world.javaUsage();
	CHECK(usage.imported_objects == 2 && usage.application && usage.application->object_id == 7 &&
		usage.class_loaders.at(1).object_id == 9);

	RuntimeMemory separate_memory;
	RuntimeClock separate_clock;
	JavaWorld separate(separate_memory, separate_clock);
	CHECK_RESULT(separate.initialize());
	auto dual = std::make_shared<Backend>();
	CHECK_RESULT(separate.installManagedCode(dual, {}));
	dual->self = ManagedObject{ 8, "fixture/Context" };
	dual->other_loader = true;
	CHECK(!separate.managedApplicationContext().ok());
	CHECK(!separate.javaUsage().application && !separate.javaUsage().imported_objects);
	dual->other_loader = false;
	const auto context = requireId(separate.managedApplicationContext());
	CHECK(separate.descriptorOfClass(separate.classOf(context)) == "fixture/Context");
	RefTable separate_refs(separate_memory, separate.arena());
	CHECK_RESULT(separate.collectManaged(separate_refs, {}));
	CHECK(dual->released.empty());
	CHECK_EQ(requireId(separate.managedApplicationContext()), context);
	const auto identity = separate.readApplicationIdentity(context);
	CHECK_RESULT(identity);
	CHECK(identity.value().package_name == "fixture" && identity.value().source_dir == "/base.apk");
	CHECK(identity.value().uid == dual->uid && identity.value().public_source_dir == "/public.apk");
	CHECK(!identity.value().is_device_protected_storage && identity.value().data_dir == "/data/user/0/fixture" &&
		identity.value().credential_protected_data_dir == "/data/user/0/fixture" &&
		identity.value().device_protected_data_dir == "/data/user_de/0/fixture" &&
		identity.value().native_library_dir == "/lib/arm64");
	CHECK(dual->released == std::vector<uint64_t>{ dual->info_id });
	++dual->info_id;
	dual->data_dir_is_de = true;
	dual->storage_result = uint64_t{ 1 };
	const auto device = separate.readApplicationIdentity(context);
	CHECK_RESULT(device);
	CHECK(device.ok() && device.value().is_device_protected_storage &&
		device.value().data_dir == "/data/user_de/0/fixture" &&
		device.value().credential_protected_data_dir == "/data/user/0/fixture" &&
		device.value().device_protected_data_dir == "/data/user_de/0/fixture");
	CHECK(dual->released.size() == 2 && dual->released.back() == dual->info_id);
	CHECK(!identity.value().permission_granted.has_value() && !dual->permission_calls);

	constexpr std::string_view permission = "android.permission.CAMERA";
	auto rejectStorage = [&](bool data_dir_is_de, ManagedValue response, std::string_view field) {
		++dual->info_id;
		dual->data_dir_is_de = data_dir_is_de;
		dual->storage_result = std::move(response);
		const auto count = dual->released.size();
		const auto result = separate.readApplicationIdentity(context, permission);
		CHECK(!result.ok() && result.error().code == ErrorCode::EmulationFault &&
			result.error().message.find(field) != std::string::npos);
		CHECK(dual->released.size() == count + 1 && dual->released.back() == dual->info_id);
		CHECK_EQ(dual->permission_calls, 0U);
	};
	rejectStorage(true, uint64_t{ 0 }, "dataDir");
	rejectStorage(false, uint64_t{ 1 }, "dataDir");
	rejectStorage(false, uint64_t{ 2 }, "isDeviceProtectedStorage");
	rejectStorage(true, UINT64_MAX, "isDeviceProtectedStorage");
	rejectStorage(false, std::monostate{}, "isDeviceProtectedStorage");
	dual->data_dir_is_de = false;
	dual->storage_result = uint64_t{ 0 };

	auto inspect = [&](ManagedValue response) {
		++dual->info_id;
		dual->permission_result = std::move(response);
		const auto calls = dual->permission_calls;
		const auto count = dual->released.size();
		auto result = separate.readApplicationIdentity(context, permission);
		CHECK_EQ(dual->permission_calls, calls + 1);
		CHECK(dual->released.size() > count && dual->released[count] == dual->info_id);
		CHECK_EQ(separate.javaUsage().imported_objects, 3);
		return result;
	};
	const auto granted = inspect(uint64_t{ 0 });
	CHECK(granted.ok() && granted.value().permission_granted == true);
	const auto denied = inspect(uint64_t{ UINT64_MAX });
	CHECK(denied.ok() && denied.value().permission_granted == false);
	for (const auto bits : { uint64_t{ 1 }, uint64_t{ UINT32_MAX }, uint64_t{ 1 } << 32, UINT64_MAX - 1 })
	{
		const auto invalid = inspect(bits);
		CHECK(!invalid.ok() && invalid.error().code == ErrorCode::EmulationFault);
	}
	CHECK(!inspect(std::monostate{}).ok());
	const auto exception_id = dual->info_id + 2;
	const auto exception = inspect(ManagedThrow{ ManagedObject{ exception_id, "java/lang/SecurityException" } });
	CHECK(!exception.ok() && exception.error().message.find("java/lang/SecurityException") != std::string::npos);
	CHECK_EQ(dual->released.back(), exception_id);
	dual->info_id = exception_id;
	dual->fault = "checkSelfPermission";
	const auto failure = inspect(uint64_t{ 0 });
	CHECK(!failure.ok() && failure.error().code == ErrorCode::NotFound);

	const auto permission_calls = dual->permission_calls;
	for (const auto fault : { "packageName", "sourceDir", "uid", "dataDir", "credentialProtectedDataDir",
		"deviceProtectedDataDir", "nativeLibraryDir" })
	{
		dual->fault = fault;
		++dual->info_id;
		auto result = separate.readApplicationIdentity(context, permission);
		CHECK(!result.ok() && result.error().message.find(fault) != std::string::npos);
		CHECK_EQ(dual->permission_calls, permission_calls);
		CHECK(dual->released.back() == dual->info_id);
	}
	dual->fault = "getApplicationInfo";
	CHECK(!separate.readApplicationIdentity(context).ok());
	dual->fault = {};
	usage = separate.javaUsage();
	CHECK(usage.imported_objects == 3 && usage.application && usage.application->object_id == 7 &&
		usage.application->context_object_id == 8 && usage.application->loader_object_id == 9);
	dual->self = dual->app;
	CHECK(!separate.managedApplicationContext().ok());
	dual->self = ManagedObject{ 10, "fixture/Context" };
	CHECK(!separate.managedApplicationContext().ok());
	CHECK(separate.javaUsage().imported_objects == 3 && separate.javaUsage().application->context_object_id == 8);

	// A guest may already hold this same ApplicationInfo through JNI.
	dual->self = ManagedObject{ 8, "fixture/Context" };
	ManagedObject info{ ++dual->info_id, "android/content/pm/ApplicationInfo" };
	const auto alias = requireId(separate.importCallbackArgument(info, ValueKind::Object));
	const auto released = dual->released.size();
	CHECK_RESULT(separate.readApplicationIdentity(context));
	dual->permission_result = info;
	CHECK(!separate.readApplicationIdentity(context, permission).ok());
	CHECK(dual->released.size() == released);
	CHECK_EQ(requireId(separate.importCallbackArgument(info, ValueKind::Object)), alias);
	CHECK_RESULT(separate.collectManaged(separate_refs, {}));
	CHECK(dual->released.size() == released + 1 && dual->released.back() == dual->info_id);

	CHECK(!identity.value().provider && !dual->manager_calls);
	constexpr std::string_view authority = "fixture.secondary";
	dual->permission_result = uint64_t{ 0 };
	auto lookup = [&](std::string_view target, std::string_view fault, size_t temporary_count) {
		// Each lookup reserves consecutive IDs for ApplicationInfo, manager and provider or exception.
		dual->info_id += 3;
		dual->released.clear();
		dual->fault = fault;
		auto result = separate.readApplicationIdentity(context, {}, target);
		CHECK_EQ(dual->released.size(), temporary_count);
		for (size_t i = 0; i < dual->released.size(); ++i) CHECK_EQ(dual->released[i], dual->info_id + i);
		CHECK_EQ(separate.javaUsage().imported_objects, 3);
		return result;
	};
	const auto found = lookup(authority, {}, 3);
	CHECK(found.ok() && found.value().provider && found.value().provider->package_name == "fixture" &&
		found.value().provider->name == "fixture.ExampleProvider" &&
		found.value().provider->authority == "fixture.primary;fixture.secondary" && !found.value().permission_granted);
	const auto missing = lookup("fixture.missing", {}, 2);
	CHECK(missing.ok() && !missing.value().provider);
	CHECK(!lookup(authority, "getPackageManager", 1).ok());
	const auto thrown = lookup(authority, "resolveContentProvider", 3);
	CHECK(!thrown.ok() && thrown.error().message.find("java/lang/SecurityException") != std::string::npos);
	dual->fail_provider_release = true;
	const auto cleanup = lookup(authority, {}, 3);
	CHECK(!cleanup.ok() && cleanup.error().message.find("provider cleanup error") != std::string::npos);
	const auto both_failed = lookup(authority, "resolveContentProvider", 3);
	CHECK(!both_failed.ok() && both_failed.error().message.find("java/lang/SecurityException") != std::string::npos &&
		both_failed.error().message.find("provider cleanup error") != std::string::npos);
	dual->fail_provider_release = false;
	// The malformed field aliases the provider. Retire its ID only once.
	CHECK(!lookup(authority, "authority", 3).ok());

	dual->info_id += 3;
	dual->released.clear();
	dual->fault = {};
	const auto held = requireId(separate.importCallbackArgument(dual->provider(), ValueKind::Object));
	const auto both = separate.readApplicationIdentity(context, permission, authority);
	CHECK(both.ok() && both.value().provider && both.value().permission_granted == true);
	CHECK((dual->released == std::vector<uint64_t>{ dual->info_id, dual->info_id + 1 }));
	CHECK_EQ(requireId(separate.importCallbackArgument(dual->provider(), ValueKind::Object)), held);
	CHECK_RESULT(separate.collectManaged(separate_refs, {}));
	CHECK(dual->released.size() == 3 && dual->released.back() == dual->provider().id);
}

void checkReferenceGraph()
{
	// The remote graph forms a long ring. Each array shares a Class mirror.
	// No element may be traversed recursively or copied into a second array.
	constexpr uint64_t count = 512;
	struct Ring final : CollectionBackend
	{
		uint64_t reads = 0;
		uint64_t writes = 0;
		Result<ManagedValue> readReferenceElement(uint64_t id, uint64_t index) override
		{
			++reads;
			if (index == 1) return ManagedValue{ ManagedClass{ "[[I" } };
			return ManagedValue{ ManagedObject{ id % count + 1, "[Ljava/lang/Object;", 2 } };
		}
		Result<ManagedObject> newReferenceArray(std::string_view descriptor, uint64_t length) override
		{
			CHECK(descriptor == "[Ljava/lang/Object;" && length == 1);
			return ManagedObject{ count + 1, std::string(descriptor), length };
		}
		Result<void> writeReferenceElement(uint64_t id, uint64_t index, const ManagedValue &value) override
		{
			CHECK(released.empty());
			const auto *object = std::get_if<ManagedObject>(&value);
			CHECK(object && object->id == count + 1);
			CHECK((id == 1 && index == 1) || (id == count + 1 && index == 0));
			++writes;
			return {};
		}
	};

	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	auto backend = std::make_shared<Ring>();
	CHECK_RESULT(world.installManagedCode(backend, {}));
	RefTable refs(memory, world.arena());
	const auto root = requireId(world.importCallbackArgument(ManagedObject{ 1, "[Ljava/lang/Object;", 2 },
		ValueKind::Object));
	CHECK_EQ(backend->reads, count * 2);
	const auto matrix = requireId(world.findArrayClass("[[I"));
	auto current = root;
	for (uint64_t i = 0; i < count; ++i)
	{
		CHECK_EQ(requireId(world.readArrayElement(current, 1)), matrix);
		current = requireId(world.readArrayElement(current, 0));
		if (i + 1 < count) CHECK(current != root);
	}
	CHECK_EQ(current, root);
	const auto handle = requireId(refs.newLocal(1, root));
	CHECK_RESULT(world.collectManaged(refs, {}));
	CHECK(backend->released.empty());
	CHECK_EQ(backend->writes, 0U);

	// Publish the nested self-reference before the last handle is retired.
	const auto nested = requireId(world.newArray(ArrayElementKind::Object, 1));
	CHECK_RESULT(world.writeArrayElement(nested, 0, nested));
	CHECK_RESULT(world.writeArrayElement(root, 1, nested));
	CHECK(refs.deleteLocal(1, handle));
	CHECK_RESULT(world.collectManaged(refs, {}));
	CHECK_EQ(backend->writes, 2U);
	CHECK_EQ(backend->released.size(), count + 1);
	CHECK_EQ(world.javaUsage().imported_objects, 0U);
	const auto empty = requireId(world.newArray(ArrayElementKind::Object, 1));
	const auto first = world.readArrayElement(empty, 0);
	CHECK(first.ok() && !first.value());
}

void checkLoaderMethods(JavaWorld &world, uint64_t parent, uint64_t child)
{
	// Class.forName is static. The instance lookups must instead use their
	// registered receiver, regardless of the loader that made the call.
	const auto invoke = [&](uint64_t receiver, std::string_view name, std::string_view signature,
		uint64_t argument = 0, std::optional<uint64_t> caller = std::nullopt) -> Result<uint64_t> {
		const uint64_t owner = receiver ? world.classOf(receiver) : world.classClass();
		const auto *method = world.method(world.findMethod(owner, name, signature, receiver == 0));
		if (!method || !method->shim) return Error{ ErrorCode::Internal, "missing loader method" };
		InvokeContext call;
		call.receiver = receiver;
		call.loader = caller;
		if (argument) call.args.push_back(argument);
		return method->shim(world, call);
	};
	constexpr auto get_loader = "()Ljava/lang/ClassLoader;";
	constexpr auto by_name = "(Ljava/lang/String;)Ljava/lang/Class;";
	const auto boot_object = requireId(world.loaderObject(0));
	const auto parent_object = requireId(world.loaderObject(parent));
	const auto child_object = requireId(world.loaderObject(child));
	CHECK(world.loaderForObject(boot_object) == 0);
	CHECK(world.loaderForObject(child_object) == child);
	CHECK_EQ(world.classOf(boot_object), world.findClass("java/lang/BootClassLoader"));
	CHECK_EQ(requireId(invoke(child_object, "getParent", get_loader)), parent_object);
	CHECK_EQ(requireId(invoke(parent_object, "getParent", get_loader)), boot_object);
	auto root_parent = invoke(boot_object, "getParent", get_loader);
	CHECK(root_parent.ok() && root_parent.value() == 0);
	CHECK_EQ(requireId(invoke(world.objectClass(), "getClassLoader", get_loader)), boot_object);
	auto primitive = invoke(world.findClass("int"), "getClassLoader", get_loader);
	CHECK(primitive.ok() && primitive.value() == 0);

	const auto name = requireId(world.newString("org.duckdroid.fixture.DexChild"));
	const auto delegated = requireId(invoke(child_object, "loadClass", by_name, name, world.defaultLoader()));
	CHECK_EQ(requireId(invoke(delegated, "getClassLoader", get_loader)), parent_object);
	CHECK_EQ(requireId(invoke(0, "forName", by_name, name, child)), delegated);
	const auto app_class = requireId(invoke(0, "forName", by_name, name));
	CHECK(app_class != delegated && world.definingLoader(app_class) == world.defaultLoader());
	const auto array_name = requireId(world.newString("[Lorg.duckdroid.fixture.DexChild;"));
	const auto array = requireId(invoke(0, "forName", by_name, array_name, child));
	CHECK_EQ(requireId(invoke(array, "getClassLoader", get_loader)), parent_object);
	const auto feature = requireId(world.newString("org.duckdroid.OptionalFeature"));
	const auto own = requireId(invoke(child_object, "findClass", by_name, feature, parent));
	CHECK_EQ(requireId(invoke(own, "getClassLoader", get_loader)), child_object);
	const auto system_name = requireId(world.newString("java.lang.Object"));
	CHECK_EQ(requireId(invoke(child_object, "loadClass", by_name, system_name)), world.objectClass());
	auto absent = invoke(child_object, "findClass", by_name, system_name);
	CHECK(!absent.ok() && absent.error().code == ErrorCode::NotFound);

	const auto loader_class = world.findClass("java/lang/ClassLoader");
	CHECK_EQ(world.findMethod(loader_class, "<init>", "()V", false), 0);
	const auto unregistered = requireId(world.allocateObject(loader_class));
	CHECK(!world.loaderForObject(unregistered));
	auto unsupported = invoke(unregistered, "getParent", get_loader);
	CHECK(!unsupported.ok() && unsupported.error().code == ErrorCode::Unsupported);
	for (const auto *operation : { "findClass", "loadClass" })
	{
		auto result = invoke(unregistered, operation, by_name, name);
		CHECK(!result.ok() && result.error().code == ErrorCode::Unsupported);
	}
}

void checkReflectedTypes(JavaWorld &world, uint64_t base, uint64_t child, uint64_t sibling)
{
	const auto invoke = [&](uint64_t receiver, std::string_view name, std::string_view signature,
		std::vector<uint64_t> args = {}) -> Result<uint64_t> {
		const auto *method = world.method(world.findMethod(world.classOf(receiver), name, signature, false));
		if (!method || !method->shim) return Error{ ErrorCode::Internal, "missing reflection method" };
		InvokeContext call;
		call.receiver = receiver;
		call.args = std::move(args);
		return method->shim(world, call);
	};
	constexpr auto declared = "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;";
	constexpr auto result_type = "()Ljava/lang/Class;";
	const auto bytes = requireId(world.findArrayClass("[B"));
	const auto params = requireId(world.newArray(ArrayElementKind::Object, 2, world.classClass()));
	CHECK_RESULT(world.writeArrayElement(params, 0, bytes));
	CHECK_RESULT(world.writeArrayElement(params, 1, world.findClass("int")));
	const auto hash_name = requireId(world.newString("hash"));
	const auto hash = requireId(invoke(base, "getDeclaredMethod", declared, { hash_name, params }));
	const auto types = requireId(invoke(hash, "getParameterTypes", "()[Ljava/lang/Class;"));
	CHECK_EQ(requireId(world.readArrayElement(types, 0)), bytes);
	CHECK_EQ(requireId(world.readArrayElement(types, 1)), world.findClass("int"));
	CHECK_EQ(requireId(invoke(hash, "getReturnType", result_type)), world.findClass("long"));
	CHECK_RESULT(world.writeArrayElement(params, 1, world.findClass("long")));
	auto miss = invoke(base, "getDeclaredMethod", declared, { hash_name, params });
	CHECK(!miss.ok() && miss.error().code == ErrorCode::NotFound);
	const auto fields = requireId(invoke(child, "getDeclaredFields", "()[Ljava/lang/reflect/Field;"));
	const auto title = requireId(world.readArrayElement(fields, 0));
	CHECK_EQ(requireId(invoke(title, "getType", result_type)), world.findClass("java/lang/String"));

	// Add a test-only overload to exercise reference identity across sibling loaders.
	CHECK_RESULT(world.declareMethod(base, "label",
		"(Lorg/duckdroid/fixture/DexChild;)[Lorg/duckdroid/fixture/DexChild;", false, {}));
	const auto label = requireId(world.newString("label"));
	const auto one = requireId(world.newArray(ArrayElementKind::Object, 1, world.classClass(), child));
	const auto typed = requireId(invoke(base, "getDeclaredMethod", declared, { label, one }));
	const auto array = requireId(invoke(typed, "getReturnType", result_type));
	CHECK(world.definingLoader(array) == world.definingLoader(child));
	CHECK_RESULT(world.writeArrayElement(one, 0, sibling));
	auto wrong_loader = invoke(base, "getDeclaredMethod", declared, { label, one });
	CHECK(!wrong_loader.ok() && wrong_loader.error().code == ErrorCode::NotFound);
	CHECK_RESULT(world.writeArrayElement(one, 0, world.findClass("int")));
	const auto original = requireId(invoke(base, "getDeclaredMethod", declared, { label, one }));
	CHECK_EQ(requireId(invoke(original, "getReturnType", result_type)), world.findClass("java/lang/String"));

	CHECK_RESULT(world.declareMethod(base, "unresolved", "()Lorg/duckdroid/fixture/Missing;", false, {}));
	const auto unresolved = requireId(world.newString("unresolved"));
	const auto missing = requireId(invoke(base, "getDeclaredMethod", declared, { unresolved, 0 }));
	auto absent = invoke(missing, "getReturnType", result_type);
	CHECK(!absent.ok() && absent.error().code == ErrorCode::NotFound);
	const auto loader = world.definingLoader(base);
	auto unresolved_type = world.resolveClass("org/duckdroid/fixture/Missing", loader.value_or(0));
	CHECK(loader && unresolved_type.ok() && !unresolved_type.value());
}

void checkDexString(JavaWorld &world, uint64_t klass, const char *field, const char *reader, const char *value)
{
	const auto owner = world.descriptorOfClass(klass);
	const auto id = world.findField(klass, field, "Ljava/lang/String;", true);
	const auto *method = world.method(world.findMethod(klass, reader, "()Ljava/lang/String;", true));
	CHECK(id && method && !method->shim);
	if (!id || !method) return;
	CHECK(!world.provideDexString(owner, "noSuchInputField", value).ok());
	CHECK(!world.provideDexString("android/os/Build", "MODEL", value).ok());
	CHECK_RESULT(world.provideDexString(owner, field, value));
	CHECK(!world.provideDexString(owner, field, value).ok());
	CHECK(!world.registerNative(klass, reader, "()Ljava/lang/String;", 1).ok());
	InvokeContext call;
	const auto first = requireId(world.invokeShim(*method, call));
	CHECK_EQ(first, requireId(world.readStaticField(klass, id)));
	CHECK_EQ(first, requireId(world.invokeShim(*method, call)));
	const auto text = world.stringUtf8(first);
	CHECK(text.ok() && text.value() == value);
	CHECK(!world.takeManagedCodeError());
	CHECK(!world.writeStaticField(klass, id, 0).ok());
	CHECK(world.takeManagedCodeError().has_value());
	CHECK_EQ(first, requireId(world.invokeShim(*method, call)));
}

void checkStandaloneLookup(const std::string &dex)
{
	RuntimeMemory memory;
	RuntimeClock clock;
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(thunks);
	if (!thunks.ok()) return;
	auto world = std::make_unique<JavaWorld>(memory, clock);
	CHECK_RESULT(world->initialize());
	CHECK_RESULT(envs::installJavaLang(*world));
	CHECK_RESULT(world->installSupplement(dex, {}));
	auto scratch = world->arena().allocate(128);
	CHECK_RESULT(scratch);
	if (!scratch.ok()) return;
	observer::EventBus events;
	auto state = JniState::create(memory, *thunks.value(), &events, std::move(world));
	CHECK_RESULT(state);
	if (!state.ok()) return;
	auto &jni = *state.value();
	HostCallArgs args;
	args.thread_pointer = 0x1000;
	args.x = { jni.javaVm(), scratch.value() };
	CHECK_EQ(jni.invokeVm(JvmSlotAttachCurrentThread, args), kJniOk);
	uint64_t env = 0;
	CHECK_RESULT(memory.read(GuestVA{ scratch.value() }, &env, sizeof(env)));
	auto find = [&](const std::string &name) {
		CHECK_RESULT(memory.write(GuestVA{ scratch.value() }, name.c_str(), name.size() + 1));
		args.x = { env, scratch.value() };
		return jni.invokeEnv(JniSlotFindClass, args);
	};
	CHECK(find("java/lang/Object") != 0);
	CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 0);
	for (const char *name : { "org/duckdroid/AbsentProbe", "[Lorg/duckdroid/AbsentProbe;" })
	{
		CHECK_EQ(find(name), 0);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 1);
		const auto ref = jni.invokeEnv(JniSlotExceptionOccurred, args);
		CHECK(ref != 0);
		const auto exception = requireId(jni.resolveHandle(ref));
		const auto type = jni.world().classOf(exception);
		CHECK(jni.world().descriptorOfClass(type) == "java/lang/ClassNotFoundException");
		const auto id = jni.world().findMethod(type, "getMessage", "()Ljava/lang/String;", false);
		CHECK(id != 0);
		if (!id) return;
		InvokeContext call;
		call.receiver = exception;
		auto message = jni.world().stringUtf8(requireId(jni.world().invokeShim(*jni.world().method(id), call)));
		CHECK(message.ok() && message.value() == "org.duckdroid.AbsentProbe");
		jni.invokeEnv(JniSlotExceptionClear, args);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionCheck, args), 0);
		CHECK_EQ(jni.invokeEnv(JniSlotExceptionOccurred, args), 0);
		CHECK(find("java/lang/Object") != 0);
	}
}

void checkBindSnapshot(const std::string &jar, const std::string &dex)
{
	const std::string package = "org.duckdroid.bindprobe";
	const auto thread = "DUCK_ART_ACTIVITY_THREAD_OK uid=10000 process=" + package +
		" appProcess=" + package + "\r\n";
	const std::string bound = "DUCK_ART_BOUND_APPLICATION_OK\r\n";
	const auto prefix = "DUCK_ART_CONTEXT_OK package=" + package + " dataDir=/data/user/0/" + package +
		" currentPackage=";
	const auto context = prefix + package + "\r\n";
	const std::string done = "DUCK_ART_BIND_ONLY_OK\r\n";
	const auto log = thread + bound + context + done;

	{
		RuntimeMemory memory;
		RuntimeClock clock;
		JavaWorld installed(memory, clock);
		CHECK_RESULT(installed.initialize());
		CHECK_RESULT(installed.installDexDeclarations(dex, {}));
		CHECK(!installed.provideBindSnapshot(package, log).ok());
	}

	for (bool supplied : { false, true })
	{
		RuntimeMemory memory;
		RuntimeClock clock;
		JavaWorld world(memory, clock);
		CHECK_RESULT(world.initialize());
		CHECK_RESULT(envs::installJavaLang(world));
		CHECK_RESULT(world.installSupplement(dex, {}, [&](std::string_view relative) -> Result<std::string> {
			CHECK(relative == "system/framework/framework.jar");
			return jar;
		}));
		if (supplied)
		{
			CHECK(!world.provideBindSnapshot(package + ".other", log).ok());
			CHECK(!world.provideBindSnapshot(package, thread + bound + prefix + "org.duckdroid.other\n" + done).ok());
			CHECK(!world.provideBindSnapshot(package, thread + bound + done).ok());
			CHECK(!world.provideBindSnapshot(package, thread + bound + context).ok());
			CHECK(!world.provideBindSnapshot(package, thread + context + bound + done).ok());
			CHECK(!world.provideBindSnapshot(package, thread + bound + bound + context + done).ok());
			CHECK(!world.provideBindSnapshot(package,
				log + "DUCK_ART_APPLICATION_ATTACHED=android.app.Application\n").ok());
			CHECK(!world.provideBindSnapshot(package, log + "DUCK_ART_APPLICATION_ONCREATE_OK\n").ok());
			CHECK(!world.provideBindSnapshot(package, "DUCK_ART_ACTIVITY_THREAD_OK uid=4294967295 process=" +
				package + " appProcess=" + package + "\n" + bound + context + done).ok());
			auto uid = world.provideBindSnapshot(package, log);
			CHECK(uid.ok() && uid.value() == 10000);
			CHECK(!world.provideDexContext("org/duckdroid/Example", "context").ok());
			CHECK(!world.provideBindSnapshot(package, log).ok());
		}

		const auto owner = requireId(world.resolveClass("android/app/ActivityThread"));
		const auto field = world.findField(owner, "sCurrentActivityThread", "Landroid/app/ActivityThread;", true);
		const auto *current = world.method(world.findMethod(owner, "currentActivityThread",
			"()Landroid/app/ActivityThread;", true));
		const auto *name = world.method(world.findMethod(owner, "currentPackageName", "()Ljava/lang/String;", true));
		CHECK(field && current && name);
		if (!field || !current || !name) return;
		InvokeContext call;
		auto value = world.readStaticField(owner, field);
		if (!supplied)
		{
			CHECK(!value.ok() && value.error().code == ErrorCode::Unsupported);
			CHECK(world.takeManagedCodeError().has_value());
			CHECK(!world.invokeShim(*current, call).ok());
			CHECK(!world.invokeShim(*name, call).ok());
			CHECK(!world.provideBindSnapshot(package, log).ok());
			continue;
		}

		const auto instance = requireId(value);
		CHECK_EQ(world.classOf(instance), owner);
		CHECK_EQ(requireId(world.invokeShim(*current, call)), instance);
		const auto text = requireId(world.invokeShim(*name, call));
		auto decoded = world.stringUtf8(text);
		CHECK(decoded.ok() && decoded.value() == package);
		CHECK(!world.takeManagedCodeError());

		// The bind log does not provide the main thread's handler.
		const auto handler = world.findField(owner, "mH", "Landroid/app/ActivityThread$H;", false);
		CHECK(handler != 0);
		CHECK(!world.readInstanceField(instance, handler).ok());
		CHECK(world.takeManagedCodeError().has_value());
		CHECK(!world.writeInstanceField(instance, handler, 0).ok());
		CHECK(world.takeManagedCodeError().has_value());
		CHECK(!world.writeStaticField(owner, field, 0).ok());
		CHECK(world.takeManagedCodeError().has_value());
		CHECK_EQ(requireId(world.readStaticField(owner, field)), instance);
		CHECK_EQ(requireId(world.invokeShim(*current, call)), instance);
		CHECK_EQ(requireId(world.invokeShim(*name, call)), text);
		CHECK(!world.takeManagedCodeError());
	}
}

void checkVerifiedArchive(const std::string &jar, const std::string &dex, std::string_view owner,
	std::string_view field, const std::string &package, const char *log_path, const std::string &apk,
	const std::string &facts, int32_t expected_hash)
{
	std::error_code error;
	const bool regular = std::filesystem::is_regular_file(log_path, error);
	CHECK(regular);
	if (!regular) return;
	std::ifstream input(log_path, std::ios::binary);
	std::string log(1024 * 1024 + 1, '\0');
	input.read(log.data(), static_cast<std::streamsize>(log.size()));
	CHECK(input.eof() && !input.bad() && input.gcount() > 0);
	if (!input.eof() || input.bad() || !input.gcount()) return;
	log.resize(static_cast<size_t>(input.gcount()));

	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	auto initialized = world.initialize();
	CHECK_RESULT(initialized);
	if (!initialized.ok()) return;
	auto lang = envs::installJavaLang(world);
	CHECK_RESULT(lang);
	if (!lang.ok()) return;
	auto installed = world.installSupplement(dex, {}, [&](std::string_view relative) -> Result<std::string> {
		CHECK(relative == "system/framework/framework.jar");
		return jar;
	});
	CHECK_RESULT(installed);
	if (!installed.ok()) return;
	auto binding = world.provideBindSnapshot(package, log);
	CHECK_RESULT(binding);
	if (!binding.ok()) return;
	auto provided = world.provideDexContext(owner, field);
	CHECK_RESULT(provided);
	if (!provided.ok()) return;
	const auto klass = requireId(world.resolveClass(owner));
	const auto id = world.findField(klass, field, "Landroid/content/Context;", true);
	const auto context = requireId(world.readStaticField(klass, id));
	if (!context) return;
	const auto get_manager = world.findMethod(world.classOf(context), "getPackageManager",
		"()Landroid/content/pm/PackageManager;", false);
	CHECK(world.method(get_manager));
	if (!world.method(get_manager)) return;
	InvokeContext call;
	call.receiver = context;
	auto unavailable = world.invokeShim(*world.method(get_manager), call);
	CHECK(!unavailable.ok() && unavailable.error().code == ErrorCode::Unsupported);
	auto archive = world.provideVerifiedArchive(facts, apk, dex);
	CHECK_RESULT(archive);
	if (!archive.ok()) return;
	const auto manager = requireId(world.invokeShim(*world.method(get_manager), call));
	if (!manager) return;
	const auto base = requireId(world.resolveClass("android/content/pm/PackageManager", 0));
	CHECK(world.isInstanceOf(manager, base));
	if (!base || !world.isInstanceOf(manager, base)) return;
	constexpr auto signature = "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;";
	const auto *lookup = world.method(world.findMethod(base, "getPackageInfo", signature, false));
	CHECK(lookup);
	if (!lookup) return;
	CHECK(static_cast<bool>(lookup->shim));
	auto *implementation = world.method(world.findMethod(world.classOf(manager), "getPackageInfo", signature, false));
	CHECK(implementation && implementation->shim);
	if (!lookup || !lookup->shim) return;
	const auto query = [&](uint64_t name, uint64_t flags) {
		InvokeContext request;
		request.receiver = manager;
		request.args = { name, flags };
		return world.invokeShim(*lookup, request);
	};
	const auto name = requireId(world.newString(package));
	const auto other = requireId(world.newString(package + ".absent"));
	if (!name || !other) return;
	const auto plain = requireId(query(name, 0));
	if (!plain) return;
	const auto info = requireId(world.resolveClass("android/content/pm/PackageInfo", 0));
	CHECK_EQ(world.classOf(plain), info);
	const auto package_name = world.findField(info, "packageName", "Ljava/lang/String;", false);
	const auto signatures = world.findField(info, "signatures", "[Landroid/content/pm/Signature;", false);
	const auto unknown = world.findField(info, "firstInstallTime", "J", false);
	CHECK(package_name && signatures && unknown);
	if (!package_name || !signatures || !unknown) return;
	const auto actual_name = requireId(world.readInstanceField(plain, package_name));
	auto decoded = world.stringUtf8(actual_name);
	CHECK(decoded.ok() && decoded.value() == package);
	auto none = world.readInstanceField(plain, signatures);
	CHECK(none.ok() && !none.value());

	const auto signer = requireId(world.resolveClass("android/content/pm/Signature", 0));
	const auto *hash = world.method(world.findMethod(signer, "hashCode", "()I", false));
	CHECK(hash && hash->shim);
	if (!hash || !hash->shim) return;
	uint64_t previous = 0;
	for (unsigned i = 0; i < 2; ++i)
	{
		const auto result = requireId(query(name, 64));
		if (!result) return;
		CHECK_EQ(world.classOf(result), info);
		const auto array = requireId(world.readInstanceField(result, signatures));
		if (!array) return;
		CHECK(array != previous);
		auto view = world.arrayView(array);
		CHECK(view.ok() && view.value().kind == ArrayElementKind::Object && view.value().length == 1 &&
			view.value().element_class == signer);
		if (!view.ok() || view.value().length != 1 || view.value().element_class != signer) return;
		const auto certificate = requireId(world.readArrayElement(array, 0));
		if (!certificate) return;
		CHECK_EQ(world.classOf(certificate), signer);
		if (world.classOf(certificate) != signer) return;
		InvokeContext invocation;
		invocation.receiver = certificate;
		auto actual = world.invokeShim(*hash, invocation);
		CHECK_RESULT(actual);
		if (actual.ok()) CHECK_EQ(static_cast<uint32_t>(actual.value()), static_cast<uint32_t>(expected_hash));
		if (!previous)
		{
			// Mutating the returned Java array cannot alter the verified archive.
			CHECK_RESULT(world.writeArrayElement(array, 0, 0));
			auto replaced = world.readArrayElement(array, 0);
			CHECK(replaced.ok() && !replaced.value());
			previous = array;
		}
	}
	CHECK(!world.takeManagedCodeError());
	if (implementation && implementation->shim)
	{
		InvokeContext direct;
		direct.receiver = manager;
		direct.args = { name, 0 };
		CHECK_RESULT(world.invokeShim(*implementation, direct));
		direct.receiver = context;
		CHECK(!world.invokeShim(*implementation, direct).ok());
	}
	CHECK(!query(other, 64).ok());
	CHECK(!query(name, 1).ok());
	CHECK(!world.readInstanceField(plain, unknown).ok());
	CHECK(!world.writeInstanceField(plain, package_name, other).ok());
	CHECK_EQ(requireId(world.readInstanceField(plain, package_name)), actual_name);
}

void checkProcessData(JavaWorld &world)
{
	world.provideProcessData({ { "example.key", "abc" }, { "example.empty", "" } }, 10000);
	const auto properties = requireId(world.resolveClass("android/os/SystemProperties", 0));
	const auto *get = world.method(world.findMethod(properties, "get",
		"(Ljava/lang/String;)Ljava/lang/String;", true));
	CHECK(get && get->shim);
	if (!get || !get->shim) return;
	InvokeContext call;
	CHECK(!world.invokeShim(*get, call).ok());
	call.args = { 0 };
	CHECK(!world.invokeShim(*get, call).ok());
	call.args = { requireId(world.newString("example.key")) };
	auto value = world.stringUtf8(requireId(world.invokeShim(*get, call)));
	CHECK(value.ok() && value.value() == "abc");
	call.args = { requireId(world.newString("example.missing")) };
	const auto absent = requireId(world.invokeShim(*get, call));
	value = world.stringUtf8(absent);
	CHECK(value.ok() && value.value().empty());
	call.args = { requireId(world.newString("example.empty")) };
	CHECK_EQ(requireId(world.invokeShim(*get, call)), absent);

	const auto process = requireId(world.resolveClass("android/os/Process", 0));
	const auto *isolated = world.method(world.findMethod(process, "isIsolated", "()Z", true));
	CHECK(isolated && isolated->shim);
	if (!isolated || !isolated->shim) return;
	call.args.clear();
	for (const auto uid : { 10000U, 89999U, 90000U, 98999U, 99000U, 99999U, 100000U, 190000U })
	{
		world.provideProcessData({}, uid);
		auto result = world.invokeShim(*isolated, call);
		const bool expected = (uid >= 90000 && uid <= 99999) || uid == 190000;
		CHECK(result.ok() && result.value() == expected);
	}
	const auto binder = requireId(world.resolveClass("com/android/internal/os/BinderInternal", 0));
	const auto *method = world.method(world.findMethod(binder, "getContextObject", "()Landroid/os/IBinder;", true));
	CHECK(method && !method->shim && !method->native_address);
}

void checkFrameworkJar(const std::string &jar, const std::string &dex, std::string_view name,
	const char *properties, char **snapshot)
{
	constexpr auto application = "android/app/Application";
	for (const auto &source : { std::string{}, jar + ".absent", jar })
	{
		RuntimeMemory memory;
		RuntimeClock clock;
		JavaWorld world(memory, clock);
		CHECK_RESULT(world.initialize());
		CHECK_RESULT(envs::installJavaLang(world));
		unsigned requests = 0;
		auto installed = world.installSupplement(dex, {}, [&](std::string_view relative) -> Result<std::string> {
			CHECK(relative == "system/framework/framework.jar");
			++requests;
			return source;
		});
		CHECK_RESULT(installed);
		if (!installed.ok()) return;

		// A missing framework archive must not affect ordinary boot API lookups.
		const auto boot = requireId(world.resolveClass("java/lang/RuntimeException"));
		CHECK(world.definingLoader(boot) == 0);
		CHECK_EQ(world.javaUsage().framework_classes, 0);
		CHECK_EQ(world.javaUsage().framework_dex_files, 0);
		CHECK_EQ(requests, 0U);
		auto child = world.resolveClass(name);
		CHECK_EQ(requests, 1U);
		if (source != jar)
		{
			CHECK(!child.ok());
			if (!child.ok())
			{
				if (source.empty()) CHECK(child.error().code == ErrorCode::NotFound);
				CHECK(child.error().message.find(source.empty() ? application : source) != std::string::npos);
			}
			CHECK_EQ(world.findClass(name), 0);
			CHECK_EQ(world.findClass(application), 0);
			CHECK_EQ(world.javaUsage().dex_classes, 0);
			CHECK_EQ(world.javaUsage().framework_classes, 0);
			CHECK_EQ(world.javaUsage().framework_dex_files, 0);
			continue;
		}

		const auto id = requireId(child);
		if (!id) return;
		CHECK(world.defaultLoader() != 0 && world.definingLoader(id) == world.defaultLoader());
		auto current = id;
		for (const auto *parent : { application, "android/content/ContextWrapper", "android/content/Context" })
		{
			const auto base = requireId(world.resolveClass(parent, 0));
			CHECK_EQ(requireId(world.directSuperclass(current)), base);
			CHECK(world.definingLoader(base) == 0 && world.isAssignableFrom(base, id));
			current = base;
		}
		CHECK_EQ(requireId(world.directSuperclass(current)), world.objectClass());
		CHECK(world.javaUsage().framework_dex_files > 0);
		CHECK_EQ(requireId(world.resolveClass(name)), id);
		auto missing = world.resolveClass("android/app/DuckDroidMissingClass");
		CHECK(missing.ok() && !missing.value());
		const auto usage = world.javaUsage();
		CHECK_EQ(usage.dex_classes, 1);
		CHECK_EQ(usage.framework_classes, 3);
		CHECK(usage.dex_files && *usage.dex_files == 1);
		CHECK_EQ(requests, 1U);
		CHECK(!world.takeManagedCodeError());

		const auto loader = requireId(world.loaderObject(world.defaultLoader()));
		const auto find = world.findMethod(world.classOf(loader), "findClass",
			"(Ljava/lang/String;)Ljava/lang/Class;", false);
		const auto load = world.findMethod(world.classOf(loader), "loadClass",
			"(Ljava/lang/String;)Ljava/lang/Class;", false);
		CHECK(find && load);
		if (!find || !load) return;
		InvokeContext lookup;
		lookup.receiver = loader;
		lookup.args = { requireId(world.newString(name)) };
		CHECK_EQ(requireId(world.invokeShim(*world.method(find), lookup)), id);
		if (name.find('/') != name.npos)
			CHECK(!world.invokeShim(*world.method(load), lookup).ok());
		auto dotted = std::string(name);
		std::replace(dotted.begin(), dotted.end(), '/', '.');
		lookup.args = { requireId(world.newString(dotted)) };
		CHECK_EQ(requireId(world.invokeShim(*world.method(find), lookup)), id);
		for (const auto *wrong : { "android/app/Application", "bad//name", "[Ljava/lang/String;" })
		{
			lookup.args = { requireId(world.newString(wrong)) };
			CHECK(!world.invokeShim(*world.method(find), lookup).ok());
		}

		// Context.getString is inherited through two boot classes, and is not native.
		auto registration = world.registerNative(id, "getString", "(I)Ljava/lang/String;", 1);
		CHECK(!registration.ok() && registration.error().code == ErrorCode::InvalidArgument);
		CHECK_EQ(world.registeredNativeCount(), 0);
		const auto build = requireId(world.resolveClass("android/os/Build", 0));
		const auto model = world.findField(build, "MODEL", "Ljava/lang/String;", true);
		CHECK(model != 0);
		auto value = world.readStaticField(build, model);
		CHECK(!value.ok() && value.error().code == ErrorCode::Unsupported);
		auto error = world.takeManagedCodeError();
		CHECK(error && error->message.find("android/os/Build.MODEL:Ljava/lang/String;") != std::string::npos);
		if (!properties) continue;

		props::PropertyTable input;
		CHECK_RESULT(input.applyFile(properties));
		const auto expected = input.entries().find("ro.product.model");
		CHECK(expected != input.entries().end() && !expected->second.empty());
		if (expected == input.entries().end() || expected->second.empty()) return;
		envs::installBuildProperties(world, input);
		const auto object = requireId(world.readStaticField(build, model));
		auto text = world.stringUtf8(object);
		CHECK(text.ok() && text.value() == expected->second);
		CHECK_EQ(requireId(world.readStaticField(build, model)), object);
		CHECK(!world.takeManagedCodeError());
		CHECK(!world.writeStaticField(build, model, 0).ok());
		CHECK(world.takeManagedCodeError().has_value());
		CHECK_EQ(requireId(world.readStaticField(build, model)), object);

		const auto version = requireId(world.resolveClass("android/os/Build$VERSION", 0));
		const auto sdk = world.findField(version, "SDK_INT", "I", true);
		CHECK(sdk && !world.findField(version, "SDK_INT", "Ljava/lang/String;", true));
		const auto api = input.entries().find("ro.build.version.sdk");
		auto number = world.readStaticField(version, sdk);
		CHECK(api != input.entries().end() && number.ok() && std::to_string(number.value()) == api->second);
		CHECK(!world.takeManagedCodeError());
		CHECK(!world.writeStaticField(version, sdk, 0).ok());
		CHECK(world.takeManagedCodeError().has_value());
		if (snapshot) checkDexString(world, id, snapshot[0], snapshot[1], snapshot[2]);
		checkProcessData(world);
	}
	checkBindSnapshot(jar, dex);
	checkStandaloneLookup(dex);
}

void checkBootArchives(const std::filesystem::path &root = {})
{
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	unsigned core = 0, framework = 0;
	auto installed = world.installSupplement(DUCKEMU_MULTIDEX_ZIP, {},
		[&](std::string_view relative) -> Result<std::string> {
			if (relative == "apex/com.android.art/javalib/core-libart.jar") ++core;
			else
			{
				CHECK(relative == "system/framework/framework.jar");
				++framework;
			}
			return root.empty() ? std::string{} : (root / relative).string();
		});
	CHECK_RESULT(installed);
	if (!installed.ok()) return;
	const auto child = requireId(world.resolveClass("org/duckdroid/fixture/DexChild"));
	const auto loader = requireId(world.classLoaderOf(child));
	const auto parent = requireId(world.resolveClass("java/lang/ClassLoader", 0));
	CHECK_EQ(world.classOf(loader), parent);
	CHECK(world.loaderForObject(loader) == world.defaultLoader());
	CHECK_EQ(core + framework, 0U);
	auto absent = world.resolveClass("dalvik/system/DuckDroidAbsent");
	CHECK(absent.ok() && !absent.value());
	CHECK_EQ(core, 1U);
	CHECK_EQ(framework, 0U);
	auto path = world.resolveClass("dalvik/system/PathClassLoader");
	CHECK_EQ(core, 1U);
	if (root.empty())
	{
		CHECK(path.ok() && !path.value());
		auto other = world.resolveClass("android/app/Application");
		CHECK(other.ok() && !other.value());
		CHECK_EQ(framework, 1U);
		CHECK_EQ(world.javaUsage().framework_dex_files, 0U);
		CHECK(!world.takeManagedCodeError());
		return;
	}

	const auto pcl = requireId(path);
	const auto base = requireId(world.resolveClass("dalvik/system/BaseDexClassLoader", 0));
	const auto list = requireId(world.resolveClass("dalvik/system/DexPathList"));
	if (!pcl || !base || !list) return;
	CHECK(world.definingLoader(pcl) == 0 && world.definingLoader(base) == 0 && world.definingLoader(list) == 0);
	CHECK_EQ(requireId(world.directSuperclass(pcl)), base);
	CHECK_EQ(requireId(world.directSuperclass(base)), parent);
	CHECK(world.findField(base, "pathList", "Ldalvik/system/DexPathList;", false));
	CHECK(world.findField(list, "dexElements", "[Ldalvik/system/DexPathList$Element;", false));
	CHECK(!world.findField(base, "pathList", "Ljava/lang/Object;", false));
	// Importing metadata cannot change an existing receiver's identity or concrete type.
	CHECK_EQ(requireId(world.classLoaderOf(child)), loader);
	CHECK(world.isInstanceOf(loader, parent) && !world.isInstanceOf(loader, base));
	const auto files = world.javaUsage().framework_dex_files;
	CHECK(files && world.javaUsage().framework_classes == 3);
	CHECK_EQ(framework, 0U);
	CHECK(requireId(world.resolveClass("android/os/Build", 0)));
	const auto both = world.javaUsage();
	CHECK(both.framework_dex_files > files);
	CHECK_EQ(requireId(world.resolveClass("dalvik/system/PathClassLoader", 0)), pcl);
	CHECK_EQ(world.javaUsage().framework_dex_files, both.framework_dex_files);
	CHECK(world.javaUsage().dex_files == both.dex_files);

	const auto context = requireId(world.resolveClass("android/content/Context", 0));
	const auto service = world.findField(context, "CONNECTIVITY_SERVICE", "Ljava/lang/String;", true);
	CHECK(service);
	const auto value = requireId(world.readStaticField(context, service));
	auto name = world.stringUtf8(value);
	CHECK(name.ok() && name.value() == "connectivity");
	CHECK(!world.writeStaticField(context, service, 0).ok());
	CHECK(world.takeManagedCodeError().has_value());
	CHECK_EQ(requireId(world.readStaticField(context, service)), value);
	const auto build = requireId(world.resolveClass("android/os/Build", 0));
	const auto model = world.findField(build, "MODEL", "Ljava/lang/String;", true);
	CHECK(model);
	CHECK(!world.readStaticField(build, model).ok());
	CHECK(world.takeManagedCodeError().has_value());
	CHECK_EQ(core, 1U);
	CHECK_EQ(framework, 1U);
	CHECK(!world.takeManagedCodeError());
}

void checkStandaloneStringWrites()
{
	constexpr auto type = "org/duckdroid/OptionalFeature";
	constexpr auto signature = "Ljava/lang/String;";
	DexDeclarations dex(DUCKEMU_MULTIDEX_ZIP);
	const auto literal = dex.publicStringConstant(type, "CONSTANT");
	CHECK(literal.ok() && literal.value() == "constant");
	for (const auto *field : { "message", "published", "absent" })
	{
		auto missing = dex.publicStringConstant(type, field);
		CHECK(missing.ok() && !missing.value());
	}
	for (const bool installed : { false, true })
	{
		RuntimeMemory memory;
		RuntimeClock clock;
		JavaWorld world(memory, clock);
		CHECK_RESULT(world.initialize());
		CHECK_RESULT(envs::installJavaLang(world));
		CHECK_RESULT(world.installSupplement(DUCKEMU_MULTIDEX_ZIP, {}, {}, installed));
		const auto owner = requireId(world.resolveClass(type));
		const auto message = world.findField(owner, "message", signature, true);
		CHECK(message);
		const auto first = requireId(world.newString("first"));
		CHECK(!world.readStaticField(owner, message).ok());
		CHECK(world.takeManagedCodeError().has_value());
		if (installed)
		{
			CHECK(!world.writeStaticField(owner, message, first).ok());
			CHECK(world.takeManagedCodeError().has_value());
			continue;
		}
		for (const char *name : { "CONSTANT", "published" })
		{
			const auto field = world.findField(owner, name, signature, true);
			CHECK(field);
			CHECK(!world.readStaticField(owner, field).ok());
			CHECK(world.takeManagedCodeError().has_value());
			CHECK(!world.writeStaticField(owner, field, first).ok());
			CHECK(world.takeManagedCodeError().has_value());
		}
		CHECK_RESULT(world.writeStaticField(owner, message, first));
		CHECK_EQ(requireId(world.readStaticField(owner, message)), first);
		CHECK(!world.writeStaticField(owner, message, owner).ok());
		CHECK(world.takeManagedCodeError().has_value());
		CHECK_EQ(requireId(world.readStaticField(owner, message)), first);
		const auto second = requireId(world.newString("second"));
		CHECK_RESULT(world.writeStaticField(owner, message, second));
		CHECK_EQ(requireId(world.readStaticField(owner, message)), second);
		CHECK_RESULT(world.writeStaticField(owner, message, 0));
		const auto empty = world.readStaticField(owner, message);
		CHECK(empty.ok() && !empty.value());
		CHECK(!world.provideDexString(type, "message", "late").ok());
		const auto sibling = requireId(world.addDexLoader(DUCKEMU_MULTIDEX_ZIP));
		const auto other = requireId(world.resolveClass(type, sibling));
		const auto separate = world.findField(other, "message", signature, true);
		CHECK(separate && separate != message);
		CHECK(!world.writeStaticField(other, separate, first).ok());
		CHECK(world.takeManagedCodeError().has_value());
	}

	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	CHECK_RESULT(world.installSupplement(DUCKEMU_MULTIDEX_ZIP, {}));
	CHECK_RESULT(world.provideDexString(type, "message", "snapshot"));
	const auto owner = requireId(world.resolveClass(type));
	const auto id = world.findField(owner, "message", signature, true);
	CHECK(!world.writeStaticField(owner, id, 0).ok());
	CHECK(world.takeManagedCodeError().has_value());
	const auto value = requireId(world.readStaticField(owner, id));
	auto text = world.stringUtf8(value);
	CHECK(text.ok() && text.value() == "snapshot");
	CHECK(!world.writeStaticField(owner, id, 0).ok());
	CHECK(world.takeManagedCodeError().has_value());
	CHECK_EQ(requireId(world.readStaticField(owner, id)), value);
}

void checkDexLoaders()
{
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());
	CHECK_RESULT(envs::installJavaLang(world));
	CHECK_RESULT(world.installDexDeclarations(DUCKEMU_MULTIDEX_ZIP, {}));

	// The same archive is deliberately visible to two independent loaders.
	CHECK(!world.addDexLoader(DUCKEMU_MULTIDEX_ZIP, UINT64_MAX).ok());
	CHECK(!world.addDexLoader(DUCKEMU_MULTIDEX_ZIP ".absent").ok());
	const auto first = requireId(world.addDexLoader(DUCKEMU_MULTIDEX_ZIP));
	const auto second = requireId(world.addDexLoader(DUCKEMU_MULTIDEX_ZIP));
	CHECK(first != second);
	if (!first || !second) return;
	const auto nested = requireId(world.addDexLoader(DUCKEMU_MULTIDEX_ZIP, first));
	const auto first_object = requireId(world.loaderObject(first));
	CHECK_EQ(requireId(world.loaderObject(first)), first_object);
	CHECK(first_object != requireId(world.loaderObject(second)));
	CHECK(world.isInstanceOf(first_object, world.findClass("java/lang/ClassLoader")));

	constexpr auto child_name = "org/duckdroid/fixture/DexChild";
	constexpr auto base_name = "org/duckdroid/fixture/DexBase";
	constexpr auto marker_name = "org/duckdroid/fixture/Marker";
	const auto child_a = requireId(world.resolveClass(child_name, first));
	const auto child_b = requireId(world.resolveClass(child_name, second));
	const auto base_a = requireId(world.resolveClass(base_name, first));
	const auto base_b = requireId(world.resolveClass(base_name, second));
	CHECK(child_a != child_b && base_a != base_b);
	CHECK(world.definingLoader(child_a) == first && world.definingLoader(child_b) == second);
	CHECK_EQ(world.superclassOf(child_a), base_a);
	CHECK_EQ(world.superclassOf(child_b), base_b);
	CHECK(!world.isAssignableFrom(base_b, child_a));
	const auto marker_a = requireId(world.resolveClass(marker_name, first));
	const auto marker_b = requireId(world.resolveClass(marker_name, second));
	CHECK(world.isAssignableFrom(marker_a, child_a));
	CHECK(world.isAssignableFrom(marker_b, child_b));
	CHECK(!world.isAssignableFrom(marker_a, child_b));
	CHECK(!world.isAssignableFrom(marker_b, child_a));

	// Parent delegation and local definition are distinct queries.
	CHECK_EQ(requireId(world.resolveClass(child_name, nested)), child_a);
	constexpr auto feature = "org/duckdroid/OptionalFeature";
	const auto parent_feature = requireId(world.resolveClass(feature, first));
	const auto own_feature = requireId(world.resolveClass(feature, nested, true));
	CHECK(own_feature != parent_feature && world.definingLoader(own_feature) == nested);
	const auto leaf = requireId(world.addDexLoader(DUCKEMU_MULTIDEX_ZIP, nested));
	CHECK_EQ(requireId(world.resolveClass(feature, leaf)), own_feature);
	CHECK_EQ(requireId(world.findArrayClass("[Lorg/duckdroid/OptionalFeature;", leaf)),
		requireId(world.findArrayClass("[Lorg/duckdroid/OptionalFeature;", nested)));
	const auto boot = requireId(world.resolveClass("java/lang/RuntimeException", first));
	CHECK_EQ(requireId(world.resolveClass("java/lang/RuntimeException", second)), boot);
	CHECK(world.definingLoader(boot) == 0);

	constexpr auto array_name = "[Lorg/duckdroid/fixture/DexChild;";
	const auto array_a = requireId(world.findArrayClass(array_name, first));
	const auto array_b = requireId(world.findArrayClass(array_name, second));
	CHECK(array_a != array_b && world.definingLoader(array_a) == first && world.definingLoader(array_b) == second);
	CHECK_EQ(requireId(world.findArrayClass(array_name, nested)), array_a);
	CHECK_EQ(world.classOf(requireId(world.newArray(ArrayElementKind::Object, 1, child_b))), array_b);
	CHECK_EQ(world.classOf(requireId(world.newArray(ArrayElementKind::Object, 1, array_a))),
		requireId(world.findArrayClass("[[Lorg/duckdroid/fixture/DexChild;", first)));
	CHECK_EQ(requireId(world.findArrayClass("[I", first)), requireId(world.findArrayClass("[I", second)));
	CHECK_EQ(world.superclassOf(world.classClass()), world.objectClass());
	CHECK(!world.isAssignableFrom(array_a, array_b));
	const auto bases = requireId(world.findArrayClass("[Lorg/duckdroid/fixture/DexBase;", first));
	CHECK(world.isAssignableFrom(bases, array_a));
	const auto matrix = requireId(world.newArray(ArrayElementKind::Object, 1, bases));
	const auto row_a = requireId(world.newArray(ArrayElementKind::Object, 0, child_a));
	const auto row_b = requireId(world.newArray(ArrayElementKind::Object, 0, child_b));
	CHECK_RESULT(world.writeArrayElement(matrix, 0, row_a));
	CHECK(!world.writeArrayElement(matrix, 0, row_b).ok());
	CHECK_EQ(requireId(world.readArrayElement(matrix, 0)), row_a);
	CHECK(!world.newArray(ArrayElementKind::Object, 1, bases, row_b).ok());

	const auto count_a = world.findField(child_a, "count", "I", false);
	const auto count_b = world.findField(child_b, "count", "I", false);
	CHECK(count_a && count_b && count_a != count_b);
	CHECK(world.field(count_a) && world.field(count_a)->class_object == base_a);
	CHECK(world.field(count_b) && world.field(count_b)->class_object == base_b);
	const auto hash_a = world.findMethod(child_a, "hash", "([BI)J", true);
	const auto hash_b = world.findMethod(child_b, "hash", "([BI)J", true);
	CHECK(hash_a && hash_b && hash_a != hash_b);
	CHECK_RESULT(world.registerNative(child_a, "hash", "([BI)J", 1));
	CHECK(world.method(hash_b) && world.method(hash_b)->native_address == 0);
	CHECK_RESULT(world.registerNative(child_b, "hash", "([BI)J", 2));
	CHECK(world.method(hash_a) && world.method(hash_a)->native_address == 1);
	CHECK(world.method(hash_b) && world.method(hash_b)->native_address == 2);
	CHECK_EQ(world.registeredNativeCount(), 2);
	const auto rows = world.javaUsage().class_loaders;
	CHECK(rows.size() > nested && rows[nested].parent == first && rows[nested].source == "dex");
	CHECK(rows.size() > second && rows[first].registered_natives == 1 && rows[second].registered_natives == 1);
	checkLoaderMethods(world, first, nested);
	checkReflectedTypes(world, base_a, child_a, child_b);
	CHECK(!world.takeManagedCodeError());
}

} // namespace

int main(int argc, char **argv)
{
	if (argc > 1 && std::string_view(argv[1]) == "--boot-root")
	{
		if (argc != 3 || !*argv[2])
		{
			std::fprintf(stderr, "Usage: %s --boot-root ROM_ROOT\n", argv[0]);
			return 2;
		}
		checkBootArchives(argv[2]);
		return test::finish("jni_world_test --boot-root");
	}
	if (argc > 1 && std::string_view(argv[1]) == "--verified-archive")
	{
		const std::string_view text = argc == 11 ? argv[10] : "";
		int32_t hash = 0;
		const auto end = text.data() + text.size();
		const auto parsed = std::from_chars(text.data(), end, hash, 10);
		if (argc != 11 || !*argv[2] || !*argv[3] || !validInternalClassName(argv[4]) || !*argv[5] ||
			!*argv[6] || !*argv[7] || !*argv[8] || !*argv[9] || parsed.ec != std::errc{} || parsed.ptr != end)
		{
			std::fprintf(stderr, "Usage: %s --verified-archive JAR DEX CLASS CONTEXT_FIELD PACKAGE "
				"BIND_LOG BASE_APK FACTS JAVA_HASH\n", argv[0]);
			return 2;
		}
		checkVerifiedArchive(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], argv[8], argv[9], hash);
		return test::finish("jni_world_test --verified-archive");
	}
	if (argc != 1)
	{
		const std::string_view name = argc >= 5 ? argv[4] : "";
		if ((argc != 5 && argc != 6 && argc != 9) || std::string_view(argv[1]) != "--framework-jar" ||
			!*argv[2] || !*argv[3] || !validInternalClassName(name) || (argc >= 6 && !*argv[5]) ||
			(argc == 9 && (!*argv[6] || !*argv[7])))
		{
			std::fprintf(stderr, "Usage: %s [--framework-jar JAR DEX CLASS [PROPERTIES [FIELD READER VALUE]]]\n", argv[0]);
			return 2;
		}
		checkFrameworkJar(argv[2], argv[3], name, argc >= 6 ? argv[5] : nullptr, argc == 9 ? argv + 6 : nullptr);
		return test::finish("jni_world_test --framework-jar");
	}
	checkNativeForkBoundary();
	RuntimeMemory memory;
	RuntimeClock clock;
	JavaWorld world(memory, clock);
	CHECK_RESULT(world.initialize());

	auto java_lang = envs::installJavaLang(world);
	CHECK_RESULT(java_lang);

	// Bootstrap classes exist; unknown classes do not (and are not created).
	CHECK(world.findClass("java/lang/Object") != 0);
	CHECK(world.findClass("java/lang/String") != 0);
	CHECK(world.findClass("java/lang/Class") != 0);
	CHECK_EQ(world.findClass("does/not/Exist"), 0);
	CHECK_EQ(world.findClass("does/not/Exist"), 0);

	// java.lang.System uses the instance clock: injected time advances 1 ms
	// per read, so a replay is deterministic.
	const uint64_t system_class = world.findClass("java/lang/System");
	CHECK(system_class != 0);
	const uint64_t millis_id = world.findMethod(system_class, "currentTimeMillis", "()J", true);
	const uint64_t nanotime_id = world.findMethod(system_class, "nanoTime", "()J", true);
	CHECK(millis_id != 0);
	CHECK(nanotime_id != 0);
	const MethodRecord *millis = world.method(millis_id);
	const MethodRecord *nanotime = world.method(nanotime_id);
	CHECK(millis != nullptr && millis->shim);
	CHECK(nanotime != nullptr && nanotime->shim);
	if (millis != nullptr && millis->shim && nanotime != nullptr && nanotime->shim)
	{
		InvokeContext time_call;
		time_call.receiver = system_class;

		clock.setWallTimeNs(1792886400000000000ULL);
		auto first = millis->shim(world, time_call);
		auto second = millis->shim(world, time_call);
		CHECK_RESULT(first);
		CHECK_RESULT(second);
		if (first.ok() && second.ok())
		{
			CHECK_EQ(first.value(), 1792886400000ULL);
			CHECK_EQ(second.value(), 1792886400001ULL);
		}

		clock.setMonotonicTimeNs(5000000ULL);
		auto nano_first = nanotime->shim(world, time_call);
		auto nano_second = nanotime->shim(world, time_call);
		CHECK_RESULT(nano_first);
		CHECK_RESULT(nano_second);
		if (nano_first.ok() && nano_second.ok())
		{
			CHECK_EQ(nano_first.value(), 5000000ULL);
			CHECK_EQ(nano_second.value(), 6000000ULL);
		}
	}

	// Method lookup walks the superclass chain but never creates.
	const uint64_t object = world.findClass("java/lang/Object");
	const uint64_t string = world.findClass("java/lang/String");
	CHECK(world.findMethod(string, "length", "()I", false) != 0);
	CHECK_EQ(world.findMethod(string, "noSuchMethod", "()I", false), 0);
	CHECK_EQ(world.findMethod(string, "noSuchMethod", "()I", false), 0);

	const uint64_t derived = world.declareClass("test/Derived", "java/lang/Object").value();
	const uint64_t base = world.declareClass("test/Base", "java/lang/Object").value();
	(void)derived;
	auto base_method = world.declareMethod(base, "value", "()I", true,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
			return uint64_t{ 7 };
		});
	CHECK_RESULT(base_method);
	const uint64_t derived2 = world.declareClass("test/Derived2", "test/Base").value();
	CHECK(world.findMethod(derived2, "value", "()I", true) == base_method.value());

	// Conflicting redeclaration is an error; the same declaration is idempotent.
	CHECK(!world.declareClass("test/Base", "java/lang/String").ok());
	CHECK(world.declareClass("test/Base", "java/lang/Object").ok());
	// An explicitly unknown hierarchy is allowed; nothing is invented.
	CHECK(world.declareClass("test/Lone", "").ok());

	// Methods and fields.
	auto add = world.declareMethod(object, "testAdd", "(II)I", true,
		addShim);
	CHECK_RESULT(add);
	const MethodRecord *add_record = world.method(add.value());
	CHECK(add_record != nullptr);
	if (add_record != nullptr)
	{
		CHECK(add_record->parsed.result == ValueKind::Int);
		CHECK_EQ(add_record->parsed.args.size(), 2);
		InvokeContext call;
		call.args = { 20, 22 };
		auto result = add_record->shim(world, call);
		CHECK_RESULT(result);
		if (result.ok())
		{
			CHECK_EQ(result.value(), 42);
		}
	}
	CHECK_EQ(world.findMethod(object, "testAdd", "(II)I", true), add.value());
	CHECK_EQ(world.findMethod(object, "testAdd", "(II)I", false), 0);

	auto field = world.declareField(object, "testCounter", "I", true);
	CHECK_RESULT(field);
	CHECK(world.findField(object, "testCounter", "I", true) == field.value());
	CHECK_EQ(world.findField(object, "testCounter", "I", false), 0);
	CHECK_RESULT(world.writeStaticField(object, field.value(), 11));
	auto value = world.readStaticField(object, field.value());
	CHECK_RESULT(value);
	if (value.ok())
	{
		CHECK_EQ(value.value(), 11);
	}

	// Objects and instance fields.
	auto box = world.declareClass("test/Box", "java/lang/Object").value();
	auto instance_field = world.declareField(box, "value", "I", false);
	CHECK_RESULT(instance_field);
	auto object_address = world.allocateObject(box);
	CHECK_RESULT(object_address);
	CHECK_EQ(world.classOf(object_address.value()), box);
	CHECK_RESULT(world.writeInstanceField(object_address.value(), instance_field.value(), 9));
	auto instance_value = world.readInstanceField(object_address.value(), instance_field.value());
	CHECK_RESULT(instance_value);
	if (instance_value.ok())
	{
		CHECK_EQ(instance_value.value(), 9);
	}

	// Strings: UTF-8 in, UTF-16 semantics inside, UTF-8 out.
	auto text = world.newString("h\xC3\xA9llo");
	CHECK_RESULT(text);
	if (text.ok())
	{
		auto decoded = world.stringUtf8(text.value());
		CHECK_RESULT(decoded);
		if (decoded.ok())
		{
			CHECK(decoded.value() == "h\xC3\xA9llo");
		}
		auto length = world.stringLength(text.value());
		CHECK_RESULT(length);
		if (length.ok())
		{
			CHECK_EQ(length.value(), 5);
		}
		auto character = world.stringCharAt(text.value(), 1);
		CHECK_RESULT(character);
		if (character.ok())
		{
			CHECK_EQ(character.value(), 0xE9);
		}
	}

	// RegisterNatives binds only to declared methods.
	CHECK(!world.registerNative(box, "noSuchNative", "()I", 0x1234).ok());
	auto native = world.declareMethod(box, "nativeOne", "()I", true, {});
	CHECK_RESULT(native);
	CHECK_RESULT(world.registerNative(box, "nativeOne", "()I", 0x1234));
	CHECK(world.hasNativeInRange(0x1234, 1));
	CHECK(!world.hasNativeInRange(0x1200, 0x34));
	CHECK(!world.hasNativeInRange(0x1234, 0));
	CHECK(!world.registerNative(box, "nativeOne", "()I", 0).ok());
	const MethodRecord *native_record = world.method(native.value());
	CHECK(native_record != nullptr && native_record->native_address == 0x1234);
	CHECK(!world.registerNative(box, "testAdd", "(II)I", 0x1234).ok());
	CHECK_EQ(world.findMethod(object, "nativeOne", "()I", true), 0);

	// Signature parsing.
	MethodSignature parsed;
	CHECK(parseMethodSignature("(ILjava/lang/String;[B)J", &parsed));
	CHECK(parsed.result == ValueKind::Long);
	CHECK_EQ(parsed.args.size(), 3);
	CHECK(parsed.args[0] == ValueKind::Int);
	CHECK(parsed.args[1] == ValueKind::Object);
	CHECK(parsed.args[2] == ValueKind::Object);
	CHECK(!parseMethodSignature("(I", &parsed));
	CHECK(!parseMethodSignature("I)V", &parsed));

	checkCollectionReferences();
	checkDeclaredMembers();
	checkCollectionHierarchy();
	checkBoxing();
	checkConstructorOwnership();
	checkReceiverOwnership();
	checkReferenceGraph();
	checkRuntimeLoaders();
	checkPackageContext();
	checkApplicationLoader();
	checkApkContext(world);
	checkDexDeclarations();
	checkBootArchives();
	checkStandaloneStringWrites();
	checkDexLoaders();
	checkJniLookupFailures();
	checkInterruptedImport();

	return test::finish("jni_world_test");
}
