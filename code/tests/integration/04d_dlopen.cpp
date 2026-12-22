// SPDX-License-Identifier: GPL-2.0-only
// Dynamic linking: libdl's dlopen()/dlsym()/dlerror() forward to the virtual
// ld-android.so entry points, so a module that loads a sub-library at runtime
// must work end to end. The plugin's constructor runs inside the dlopen stub,
// through the nested guest-call path (the caller already holds the engine).

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <elf.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "android_libraries.pb.h"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/loader/module_loader.hpp"
#include "runtime/vfs/runtime_vfs.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/memory/thunk/thunk_table.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/observer/semantic/module_event.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/test_harness.hpp"
#include "support/module_maps.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

std::string soPath(std::string_view name)
{
	return std::string(DUCKEMU_SO_DIR) + "/" + std::string(name);
}

size_t countLoads(const std::vector<observer::ModuleEvent> &events, std::string_view soname)
{
	size_t count = 0;
	for (const auto &event : events)
	{
		if (event.kind == observer::ModuleEventKind::Load && event.soname == soname)
		{
			++count;
		}
	}
	return count;
}

uint64_t call(RuntimeInstance &instance, GuestVA entry)
{
	auto result = instance.callFunction(entry);
	CHECK_RESULT(result);
	return result.ok() ? result.value().return_value : 0xDEAD;
}

void testApplicationTargetSdk(RuntimeInstance &instance, uint64_t libdl, GuestVA dlsym,
	GuestVA dlerror, const RuntimeConfig &config)
{
	// libc initialization may already have tried to open an optional library.
	(void)call(instance, dlerror);
	constexpr uint64_t current = DUCKEMU_ANDROID_API;
	const auto getter = instance.lookupSymbol(libdl, "android_get_application_target_sdk_version");
	const auto name = instance.mapMemory(kGuestPageSize, PermReadWrite, "linker-sdk-symbol");
	CHECK_RESULT(getter);
	CHECK_RESULT(name);
	if (!getter.ok() || !name.ok()) return;

	const auto wrapper = std::filesystem::path(DUCKEMU_ROM_BOOTSTRAP) / "libdl_android.so";
	auto loaded = instance.loadLibrary(wrapper.string());
	CHECK_RESULT(loaded);
	if (!loaded.ok()) return;
	auto private_setter = instance.lookupSymbol(loaded.value(), "android_set_application_target_sdk_version");
	CHECK_RESULT(private_setter);
	if (!private_setter.ok()) return;
	const auto setter = private_setter.value();
	CHECK(!instance.lookupSymbol(libdl, "android_set_application_target_sdk_version").ok());

	// Guest dlsym searches libdl's DT_NEEDED dependency ld-android.so.
	auto linkerSymbol = [&]<size_t N>(const char (&symbol)[N]) {
		auto written = instance.writeMemory(name.value(), symbol, N);
		CHECK_RESULT(written);
		if (!written.ok()) return GuestVA{};
		auto result = instance.callFunction(dlsym, { libdl, name.value().value() });
		CHECK_RESULT(result);
		GuestVA address{ result.ok() ? result.value().return_value : 0 };
		CHECK(!address.is_null());
		return address;
	};
	const auto linker_get = linkerSymbol("__loader_android_get_application_target_sdk_version");
	const auto linker_set = linkerSymbol("__loader_android_set_application_target_sdk_version");
	if (linker_get.is_null() || linker_set.is_null()) return;
	auto check = [&](uint64_t expected) {
		// The setter is void. A failed libc callback reports through dlerror.
		CHECK_EQ(call(instance, dlerror), 0u);
		CHECK_EQ(call(instance, linker_get), expected);
		CHECK_EQ(call(instance, getter.value()), expected);
	};
	check(current);
	CHECK_RESULT(instance.callFunction(setter, { 30 }));
	check(30);

	// A fresh instance must neither inherit nor reset the first one's value.
	auto peer = RuntimeInstance::create(config);
	CHECK_RESULT(peer);
	if (!peer.ok()) return;
	auto peer_dl = peer.value()->loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
	CHECK_RESULT(peer_dl);
	if (!peer_dl.ok()) return;
	auto peer_get = peer.value()->lookupSymbol("android_get_application_target_sdk_version");
	CHECK_RESULT(peer_get);
	if (!peer_get.ok()) return;
	CHECK_EQ(call(*peer.value(), peer_get.value()), current);
	check(30);
	CHECK_RESULT(instance.callFunction(setter, { DUCKEMU_ANDROID_API }));
	check(current);
	CHECK_EQ(call(*peer.value(), peer_get.value()), current);
	CHECK_RESULT(instance.callFunction(setter, { 0 }));
	check(current);
}

void testCfiDispatch(RuntimeInstance &instance, uint64_t libdl, uint64_t caller)
{
	// The loader owns __cfi_init. Calling it here would mask a missed registration.
	CHECK_RESULT(instance.lookupSymbol(libdl, "__cfi_init"));
	const auto size = instance.lookupSymbol(libdl, "__cfi_shadow_size");
	const auto slow = instance.lookupSymbol(libdl, "__cfi_slowpath");
	const auto diag = instance.lookupSymbol(libdl, "__cfi_slowpath_diag");
	const auto check = instance.lookupSymbol(caller, "__cfi_check");
	const auto target = instance.lookupSymbol(caller, "cfi_probe_target");
	const auto type = instance.lookupSymbol(caller, "cfi_probe_type");
	const auto record = instance.lookupSymbol(caller, "cfi_probe_record");
	CHECK_RESULT(size);
	CHECK_RESULT(slow);
	CHECK_RESULT(diag);
	CHECK_RESULT(check);
	CHECK_RESULT(target);
	CHECK_RESULT(type);
	CHECK_RESULT(record);
	if (!size.ok() || !slow.ok() || !diag.ok() || !check.ok() ||
		!target.ok() || !type.ok() || !record.ok()) return;
	const auto address = target.value().value();
	CHECK_EQ(check.value().value() % kGuestPageSize, 0u);
	CHECK(check.value().value() < address);
	const auto shadow_size = call(instance, size.value());
	CHECK(shadow_size != 0);
	if (!shadow_size) return;

	uint64_t id = 0;
	CHECK_RESULT(instance.readMemory(type.value(), &id, sizeof(id)));
	CHECK(id != 0);
	if (!id) return;
	CHECK_EQ(call(instance, target.value()), 0u);
	const auto verify = [&](uint64_t count, uint64_t diagnostics) {
		std::array<uint64_t, 4> observed{};
		CHECK_RESULT(instance.readMemory(record.value(), observed.data(), sizeof(observed)));
		CHECK_EQ(observed[0], count);
		CHECK_EQ(observed[1], id);
		CHECK_EQ(observed[2], address);
		CHECK_EQ(observed[3], diagnostics);
		CHECK_EQ(call(instance, target.value()), count);
	};
	CHECK_RESULT(instance.callFunction(slow.value(), { id, address }));
	verify(1, 0);
	const auto info = instance.mapMemory(kGuestPageSize, PermReadWrite, "cfi-probe-diagnostics");
	CHECK_RESULT(info);
	if (!info.ok()) return;
	CHECK_RESULT(instance.callFunction(diag.value(), { id, address, info.value().value() }));
	verify(2, info.value().value());
}

void checkOpenFlags(RuntimeInstance &instance, uint64_t libdl, GuestVA open, GuestVA error)
{
	const auto extended = instance.lookupSymbol(libdl, "android_dlopen_ext");
	const auto name = instance.mapMemory(kGuestPageSize, PermReadWrite, "dlopen-flags");
	CHECK_RESULT(extended);
	CHECK_RESULT(name);
	if (!extended.ok() || !name.ok()) return;
	constexpr char plugin[] = "libplug.so";
	CHECK_RESULT(instance.writeMemory(name.value(), plugin, sizeof(plugin)));
	constexpr uint64_t now = 2;
	constexpr uint64_t no_load = now | 4; // Android LP64 RTLD_NOLOAD
	auto invoke = [&](GuestVA fn, uint64_t flags) -> uint64_t {
		const auto result = instance.callFunction(fn, { name.value().value(), flags, 0 });
		CHECK_RESULT(result);
		return result.ok() ? result.value().return_value : 0;
	};
	auto reject = [&](GuestVA fn, uint64_t flags) {
		CHECK_EQ(invoke(fn, flags), 0u);
		CHECK(call(instance, error) != 0);
		CHECK_EQ(call(instance, error), 0u);
	};

	(void)call(instance, error);
	for (auto fn : { open, extended.value() })
	{
		reject(fn, no_load);
		reject(fn, now | 0x40000000);
	}
	const auto handle = invoke(open, now);
	CHECK(handle != 0);
	for (auto fn : { open, extended.value() })
	{
		CHECK_EQ(invoke(fn, no_load), handle);
		CHECK_EQ(call(instance, error), 0u);
		reject(fn, now | 0x40000000);
	}
	const auto count = instance.lookupSymbol(handle, "plugin_constructor_count");
	CHECK_RESULT(count);
	if (count.ok()) CHECK_EQ(call(instance, count.value()), 1u);
}

void testLibraryLifetime()
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_SO_DIR };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto libdl = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
	auto preload = instance.loadLibrary(soPath("libdev.so"));
	CHECK_RESULT(libdl);
	CHECK_RESULT(preload);
	if (!libdl.ok() || !preload.ok()) return;

	const auto open = instance.lookupSymbol(libdl.value(), "dlopen");
	const auto close = instance.lookupSymbol(libdl.value(), "dlclose");
	const auto symbol = instance.lookupSymbol(libdl.value(), "dlsym");
	const auto error = instance.lookupSymbol(libdl.value(), "dlerror");
	CHECK_RESULT(open);
	CHECK_RESULT(close);
	CHECK_RESULT(symbol);
	CHECK_RESULT(error);
	if (!open.ok() || !close.ok() || !symbol.ok() || !error.ok()) return;
	test::VfsProbe probe(instance);
	if (!probe.initialize()) return;
	constexpr uint64_t now = 2, no_load = now | 4, nodelete = now | 0x1000;
	const auto load = [&](const char *name, uint64_t flags) {
		return test::callGuest(instance, open.value(), { probe.writePath(name), flags });
	};
	const auto release = [&](uint64_t handle) {
		return static_cast<int32_t>(test::callGuest(instance, close.value(), { handle }));
	};
	const auto resolve = [&](uint64_t handle, const char *name) {
		return GuestVA{ test::callGuest(instance, symbol.value(), { handle, probe.writePath(name) }) };
	};
	const auto expectError = [&] {
		CHECK(call(instance, error.value()) != 0);
		CHECK_EQ(call(instance, error.value()), 0u);
	};
	const auto fini = [&] {
		uint32_t record{};
		CHECK_RESULT(instance.readMemory(GuestVA{ probe.data }, &record, sizeof(record)));
		return record;
	};

	// A matching NOLOAD acquires a reference just like a normal reopen.
	const auto handle = load("libplug.so", now);
	CHECK(handle != 0);
	if (!handle) return;
	CHECK_EQ(load("libplug.so", now), handle);
	CHECK_EQ(load("libplug.so", no_load), handle);
	const auto constructors = [&](uint64_t library) {
		const auto count = resolve(library, "plugin_constructor_count");
		CHECK(!count.is_null());
		return count.is_null() ? 0 : call(instance, count);
	};
	const auto record = resolve(handle, "plugin_record_fini");
	const auto set = resolve(handle, "plugin_set_value");
	const auto value = resolve(handle, "plugin_value");
	CHECK(!record.is_null() && !set.is_null() && !value.is_null());
	if (record.is_null() || set.is_null() || value.is_null()) return;
	const auto optional = resolve(handle, "plugin_add");
	CHECK(!optional.is_null());
	if (!optional.is_null()) CHECK(test::failed(test::callGuest(instance, optional, { 5 })));
	CHECK_RESULT(instance.callFunction(record, { probe.data }));
	CHECK_EQ(test::callGuest(instance, set, { 73 }), 73u);
	for (int i = 0; i < 2; ++i)
	{
		CHECK_EQ(release(handle), 0);
		CHECK_EQ(fini(), 0u);
		const auto live = resolve(handle, "plugin_value");
		CHECK_EQ(live.value(), value.value());
		if (!live.is_null()) CHECK_EQ(call(instance, live), 73u);
	}
	CHECK_EQ(constructors(handle), 1u);
	CHECK_EQ(release(handle), 0);
	CHECK_EQ(fini(), 213u); // reverse .fini_array, then DT_FINI
	CHECK(!instance.moduleRange(handle).ok());
	uint32_t instruction{};
	CHECK(!instance.readMemory(value, &instruction, sizeof(instruction)).ok());
	CHECK_EQ(load("libplug.so", no_load), 0u);
	expectError();
	CHECK(resolve(handle, "plugin_value").is_null());
	expectError();
	CHECK_EQ(release(handle), -1);
	expectError();

	// A new image starts with its own constructor state. NODELETE keeps it
	// resident even when its last explicit reference has been closed.
	const auto fresh = load("libplug.so", nodelete);
	CHECK(fresh && fresh != handle);
	if (!fresh) return;
	const auto reset = resolve(fresh, "plugin_value");
	const auto keep = resolve(fresh, "plugin_record_fini");
	CHECK(!reset.is_null() && !keep.is_null());
	if (reset.is_null() || keep.is_null()) return;
	CHECK_EQ(call(instance, reset), 42u);
	CHECK_EQ(constructors(fresh), 1u);
	const uint32_t zero = 0;
	CHECK_RESULT(instance.writeMemory(GuestVA{ probe.data }, &zero, sizeof(zero)));
	const auto update = resolve(fresh, "plugin_set_value");
	CHECK(!update.is_null());
	if (update.is_null()) return;
	CHECK_EQ(test::callGuest(instance, update, { 88 }), 88u);
	CHECK_RESULT(instance.callFunction(keep, { probe.data }));
	CHECK_EQ(release(fresh), 0);
	CHECK_EQ(load("libplug.so", no_load), fresh);
	CHECK_EQ(release(fresh), 0);
	CHECK_EQ(fini(), 0u);
	CHECK_EQ(constructors(fresh), 1u);
	CHECK_EQ(resolve(fresh, "plugin_value").value(), reset.value());
	CHECK_EQ(call(instance, reset), 88u);
	CHECK_EQ(release(fresh), -1);
	expectError();

	// Closing the guest's reference must not consume the host's preload.
	CHECK_EQ(load("libdev.so", no_load), preload.value());
	CHECK_EQ(release(preload.value()), 0);
	CHECK_EQ(release(preload.value()), -1);
	expectError();
	CHECK_RESULT(instance.lookupSymbol(preload.value(), "device_checks"));

	const auto main = test::callGuest(instance, open.value(), { 0, now });
	CHECK(main != 0);
	CHECK_EQ(release(main), 0);
	CHECK_EQ(release(main), -1);
	expectError();

	// Without libc the startup TLS layout is still static. A refused final
	// close must leave the original reference intact across a NOLOAD pair.
	const auto tls = load("libtls.so", now);
	CHECK(tls != 0);
	if (!tls) return;
	CHECK_EQ(release(tls), -1);
	expectError();
	CHECK_EQ(load("libtls.so", no_load), tls);
	CHECK_EQ(release(tls), 0);
	CHECK_EQ(release(tls), -1);
	expectError();
	CHECK_RESULT(instance.moduleRange(tls));
}

void testDependencyLifetime(bool relocation_only)
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_SO_DIR };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	const auto libdl = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
	CHECK_RESULT(libdl);
	if (!libdl.ok()) return;
	const auto open = instance.lookupSymbol(libdl.value(), "dlopen");
	const auto close = instance.lookupSymbol(libdl.value(), "dlclose");
	const auto symbol = instance.lookupSymbol(libdl.value(), "dlsym");
	CHECK_RESULT(open);
	CHECK_RESULT(close);
	CHECK_RESULT(symbol);
	if (!open.ok() || !close.ok() || !symbol.ok()) return;
	test::VfsProbe probe(instance);
	if (!probe.initialize()) return;
	constexpr uint64_t now = 2;
	const auto provider = test::callGuest(instance, open.value(), { probe.writePath("libb.so"), now });
	CHECK(provider != 0);
	if (!provider) return;

	// libdlcaller needs libb without a b_add relocation. libplug has only
	// the weak relocation, which must not broaden its dlsym search scope.
	const auto name = relocation_only ? "libplug.so" : "libdlcaller.so";
	const auto user = test::callGuest(instance, open.value(), { probe.writePath(name), now });
	CHECK(user != 0 && user != provider);
	if (!user) return;
	CHECK_EQ(test::callGuest(instance, close.value(), { provider }), 0u);
	const auto retained = instance.moduleRange(provider);
	CHECK_RESULT(retained);
	if (!retained.ok()) return;
	const auto resolve = [&](const char *entry) {
		return GuestVA{ test::callGuest(instance, symbol.value(), { user, probe.writePath(entry) }) };
	};
	if (relocation_only) CHECK(resolve("b_add").is_null());
	const auto add = resolve(relocation_only ? "plugin_add" : "b_add");
	CHECK(!add.is_null());
	if (!add.is_null()) CHECK_EQ(test::callGuest(instance, add, { 5 }), 12u);
	CHECK_EQ(test::callGuest(instance, close.value(), { user }), 0u);
	CHECK(!instance.moduleRange(user).ok());
	CHECK(!instance.moduleRange(provider).ok());
}

void testTlsDestructors(RuntimeInstance &instance, uint64_t caller, uint64_t liba = 0, bool liba_first = false)
{
	const auto create = instance.lookupSymbol("pthread_create");
	const auto join = instance.lookupSymbol("pthread_join");
	const auto register_dtor = instance.lookupSymbol("__cxa_thread_atexit_impl");
	const auto checks = instance.lookupSymbol(caller, "tls_destructor_checks");
	CHECK_RESULT(create);
	CHECK_RESULT(join);
	CHECK_RESULT(register_dtor);
	CHECK_RESULT(checks);
	if (!create.ok() || !join.ok() || !register_dtor.ok() || !checks.ok()) return;
	const auto result = instance.callFunction(checks.value(),
		{ create.value().value(), join.value().value(), register_dtor.value().value(), liba, liba_first });
	CHECK_RESULT(result);
	if (result.ok()) CHECK_EQ(result.value().return_value, 0u);
}

void testTlsLoadGroups(RuntimeInstance &instance, uint64_t libdl)
{
	const auto open = instance.lookupSymbol(libdl, "dlopen");
	const auto close = instance.lookupSymbol(libdl, "dlclose");
	CHECK_RESULT(open);
	CHECK_RESULT(close);
	if (!open.ok() || !close.ok()) return;
	test::VfsProbe probe(instance);
	if (!probe.initialize()) return;
	constexpr uint64_t now = 2, no_load = now | 4;
	const auto load = [&](const char *name, uint64_t flags) {
		return test::callGuest(instance, open.value(), { probe.writePath(name), flags });
	};
	// The first root to bring in libb owns its destructor reference. A
	// later root that reuses libb must remain independently unloadable.
	for (bool liba_first : { true, false })
	{
		const auto first = load(liba_first ? "liba.so" : "libdlcaller.so", now);
		const auto second = load(liba_first ? "libdlcaller.so" : "liba.so", now);
		const auto libb = load("libb.so", no_load);
		CHECK(first && second && libb);
		if (!first || !second || !libb) return;
		CHECK_EQ(test::callGuest(instance, close.value(), { libb }), 0u);
		const auto liba = liba_first ? first : second;
		const auto caller = liba_first ? second : first;
		testTlsDestructors(instance, caller, liba, liba_first);
		CHECK(!instance.moduleRange(liba).ok());
		CHECK_RESULT(instance.moduleRange(libb));
		CHECK_EQ(test::callGuest(instance, close.value(), { caller }), 0u);
		CHECK(!instance.moduleRange(caller).ok());
		CHECK(!instance.moduleRange(libb).ok());
	}
}

void testFailedCfiPublication(bool guest)
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto libc = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so");
	CHECK_RESULT(libc);
	if (!libc.ok()) return;
	auto libdl = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
	CHECK_RESULT(libdl);
	if (!libdl.ok()) return;
	constexpr char name[] = "libtls_bad_cfi.so";
	if (guest)
	{
		const auto open = instance.lookupSymbol(libdl.value(), "dlopen");
		CHECK_RESULT(open);
		test::VfsProbe probe(instance);
		if (!open.ok() || !probe.initialize()) return;
		auto result = instance.callFunction(open.value(), { probe.writePath(name), 2 });
		CHECK(!result.ok());
		if (!result.ok())
		{
			CHECK_EQ(result.error().code, ErrorCode::EmulationFault);
			CHECK(result.error().message.find("invalid __cfi_check") != std::string::npos);
		}
	}
	else
	{
		auto result = instance.loadLibrary(soPath(name));
		CHECK(!result.ok());
		if (!result.ok())
		{
			CHECK_EQ(result.error().code, ErrorCode::InvalidArgument);
			CHECK(result.error().message.find("invalid __cfi_check") != std::string::npos);
		}
	}
	CHECK(!instance.takesCalls());
	CHECK(!instance.loadLibrary(soPath("libplug.so")).ok());
}

void testHandleDependencyLookup(bool source_only)
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	RuntimeInstance &instance = *created.value();
	if (!source_only)
	{
		auto libc = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so");
		CHECK_RESULT(libc);
		if (!libc.ok()) return;
	}
	auto libdl = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
	CHECK_RESULT(libdl);
	if (!libdl.ok()) return;
	const auto initial_size = instance.lookupSymbol(libdl.value(), "__cfi_shadow_size");
	CHECK_RESULT(initial_size);
	if (initial_size.ok()) CHECK_EQ(call(instance, initial_size.value()), 0U);
	if (!source_only) testTlsLoadGroups(instance, libdl.value());
	auto caller = instance.loadLibrary(soPath("libdlcaller.so"));
	CHECK_RESULT(caller);
	if (!caller.ok())
	{
		return;
	}
	testCfiDispatch(instance, libdl.value(), caller.value());
	// Host lookup names exactly one module; guest dlsym below searches its closure.
	const auto exact = instance.lookupSymbol(caller.value(), "b_add");
	CHECK(!exact.ok());
	if (!exact.ok())
	{
		CHECK(exact.error().code == ErrorCode::NotFound);
	}
	const auto open = instance.lookupSymbol(libdl.value(), "dlopen");
	const auto symbol = instance.lookupSymbol(libdl.value(), "dlsym");
	const auto error = instance.lookupSymbol(libdl.value(), "dlerror");
	const auto checks = instance.lookupSymbol(caller.value(), "dependency_handle_checks");
	CHECK_RESULT(open);
	CHECK_RESULT(symbol);
	CHECK_RESULT(error);
	CHECK_RESULT(checks);
	if (!open.ok() || !symbol.ok() || !error.ok() || !checks.ok())
	{
		return;
	}
	testApplicationTargetSdk(instance, libdl.value(), symbol.value(), error.value(), config);
	checkOpenFlags(instance, libdl.value(), open.value(), error.value());

	// A versioned lookup must not silently return an unversioned match.
	auto versioned = instance.lookupSymbol(libdl.value(), "dlvsym");
	auto input = instance.mapMemory(kGuestPageSize, PermReadWrite, "versioned-symbol");
	CHECK_RESULT(versioned);
	CHECK_RESULT(input);
	if (!versioned.ok() || !input.ok()) return;
	constexpr char entry[] = "dlopen";
	constexpr char version[] = "MISSING_VERSION";
	const auto start = input.value().value();
	CHECK_RESULT(instance.writeMemory(input.value(), entry, sizeof(entry)));
	CHECK_RESULT(instance.writeMemory(GuestVA{ start + sizeof(entry) }, version, sizeof(version)));
	auto missing = instance.callFunction(versioned.value(), { libdl.value(), start, start + sizeof(entry) });
	CHECK_RESULT(missing);
	if (missing.ok()) CHECK_EQ(missing.value().return_value, 0u);
	CHECK(call(instance, error.value()) != 0);
	CHECK_EQ(call(instance, error.value()), 0u);

	// All three public APIs execute libdl code before reaching the loader.
	// The guest invokes b_add from the caller's dependency and rejects plugin leakage.
	const auto result = instance.callFunction(checks.value(),
		{ open.value().value(), symbol.value().value(), error.value().value() });
	CHECK_RESULT(result);
	if (result.ok())
	{
		CHECK_EQ(result.value().return_value, 0u);
	}
	if (!source_only) testTlsDestructors(instance, caller.value());
}

void testUnsupportedLinkerEntry(bool nested)
{
	auto created = RuntimeInstance::create({});
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto libdl = instance.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
	CHECK_RESULT(libdl);
	if (!libdl.ok()) return;
	auto wrapper = instance.lookupSymbol(libdl.value(), "android_get_LD_LIBRARY_PATH");
	CHECK_RESULT(wrapper);
	if (!wrapper.ok()) return;
	GuestVA target = wrapper.value();
	unsigned callbacks = 0;
	if (nested)
	{
		auto host = instance.registerHostFunction("call_unsupported_linker", [&](HostCallArgs &args) -> int64_t {
			++callbacks;
			auto inner = args.call_guest(wrapper.value(), { 0, 0 });
			CHECK(!inner.ok());
			if (!inner.ok()) CHECK_EQ(inner.error().code, ErrorCode::Unsupported);
			return 42;
		});
		CHECK_RESULT(host);
		if (!host.ok()) return;
		target = host.value();
	}
	unsigned rejected = 0;
	const auto listener = instance.addSvcListener([&](const observer::SvcEvent &event) {
		if (event.kind != observer::SvcKind::HostStub) return;
		CHECK(event.name == "__loader_android_get_LD_LIBRARY_PATH");
		CHECK(event.support == observer::SvcSupport::Unsupported);
		CHECK_EQ(event.result, static_cast<uint64_t>(svc::kError(svc::kEnosys)));
		++rejected;
	});
	auto result = instance.callFunction(target, { 0, 0 });
	CHECK(instance.removeSvcListener(listener));
	CHECK_EQ(rejected, 1u);
	CHECK_EQ(callbacks, nested ? 1u : 0u);
	CHECK(!result.ok());
	if (!result.ok())
	{
		CHECK_EQ(result.error().code, ErrorCode::Unsupported);
		CHECK(result.error().message.find("__loader_android_get_LD_LIBRARY_PATH") != std::string::npos);
	}
}

void testHandleLookupGraph()
{
	RuntimeMemory memory;
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(thunks);
	if (!thunks.ok())
	{
		return;
	}
	loader::ModuleLoader modules(memory, *thunks.value(), nullptr, { DUCKEMU_SO_DIR });
	const std::array<const char *, 5> files = {
		"libdlcaller.so", "libplug.so", "libev.so", "libb.so", "libdev.so"
	};
	std::array<loader::Module *, 5> nodes{};
	for (size_t index = 0; index < files.size(); ++index)
	{
		const auto loaded = modules.load(soPath(files[index]));
		CHECK_RESULT(loaded);
		if (!loaded.ok())
		{
			return;
		}
		nodes[index] = modules.registry().findByHandle(loaded.value());
		CHECK(nodes[index] != nullptr);
		if (nodes[index] == nullptr)
		{
			return;
		}
	}
	auto &root = *nodes[0];
	auto &first = *nodes[1];
	auto &second = *nodes[2];
	auto &shared = *nodes[3];
	auto &other = *nodes[4];
	// Synthetic graph edges/symbol names use real loaded ELF definitions and
	// addresses. No guest execution or constructors are needed for traversal.
	const auto add_definition = [](loader::Module &module, const char *exported,
		const char *name, uint8_t binding = STB_GLOBAL) {
		const auto *source = loader::SymbolResolver::findDefinition(module, exported);
		CHECK(source != nullptr);
		if (source == nullptr)
		{
			return;
		}
		auto definition = *source;
		definition.name = name;
		definition.info = static_cast<uint8_t>(ELF64_ST_INFO(binding, source->type()));
		module.symbols.push_back(std::move(definition));
	};
	add_definition(root, "dlsym_scope_value", "graph_root");
	add_definition(first, "plugin_value", "graph_root");
	add_definition(first, "plugin_value", "graph_order");
	add_definition(second, "event_checks", "graph_order");
	add_definition(second, "event_checks", "graph_breadth");
	add_definition(shared, "b_add", "graph_breadth");
	add_definition(shared, "b_add", "graph_shared");
	add_definition(first, "plugin_value", "graph_weak", STB_WEAK);
	add_definition(second, "event_checks", "graph_weak");
	add_definition(first, "plugin_value", "graph_public");
	add_definition(shared, "b_add", "graph_private");
	add_definition(other, "device_checks", "graph_unrelated");
	const auto expect_owner = [&](const char *name, const loader::Module &expected) {
		const auto found = modules.lookupResolved(root.handle, name);
		CHECK_RESULT(found);
		const auto *definition = loader::SymbolResolver::findDefinition(expected, name);
		CHECK(definition != nullptr);
		if (found.ok() && definition != nullptr)
		{
			CHECK(found.value().owner == &expected);
			CHECK(!found.value().from_virtual);
			CHECK_EQ(found.value().address.value(), expected.base + definition->value);
			CHECK_EQ(found.value().type, definition->type());
			CHECK_EQ(found.value().value, definition->value);
		}
	};
	const auto expect_missing = [&](const char *name) {
		const auto found = modules.lookupResolved(root.handle, name);
		CHECK(!found.ok());
		if (!found.ok())
		{
			CHECK(found.error().code == ErrorCode::NotFound);
		}
	};
	root.dependencies = { first.handle, second.handle };
	first.dependencies = { shared.handle };
	second.dependencies = { shared.handle };
	shared.dependencies = { root.handle };
	other.dependencies.clear();
	expect_owner("graph_root", root);
	expect_owner("graph_order", first);
	expect_owner("graph_breadth", second);
	expect_owner("graph_shared", shared);
	expect_owner("graph_weak", first);
	expect_missing("graph_unrelated");
	expect_missing("graph_missing");
	root.dependencies = { second.handle, first.handle };
	expect_owner("graph_order", second);
	CHECK(!modules.lookup(root.handle, "graph_shared").ok());
	root.dependencies = { shared.handle };
	const uint32_t thunks_before = thunks.value()->count();
	expect_owner("b_add", shared);
	expect_missing("graph_import_missing");
	CHECK_EQ(thunks.value()->count(), thunks_before);

	loader::LinkerConfig config;
	config.namespaces["alpha"] = {};
	config.namespaces["beta"] = {};
	root.linker_namespace = "alpha";
	first.linker_namespace = "beta";
	second.linker_namespace = "beta";
	shared.linker_namespace = "beta";
	other.linker_namespace = "beta";
	root.dependencies = { first.handle };
	first.dependencies = { shared.handle };
	second.dependencies.clear();
	shared.dependencies.clear();
	other.dependencies.clear();
	modules.setLinkerConfig(config, {});
	// alpha root -> beta public -> beta private: only the public dependency
	// has a primary alpha parent. A public dependency does not expose its closure.
	expect_owner("graph_public", first);
	expect_missing("graph_private");
	config.namespaces["alpha"].inherited_modules = { shared.handle };
	modules.setLinkerConfig(config, {});
	expect_owner("graph_private", shared);
	// Merely inheriting another beta member does not expose that member's child.
	config.namespaces["alpha"].inherited_modules = { other.handle };
	other.dependencies = { shared.handle };
	modules.setLinkerConfig(config, {});
	expect_missing("graph_private");
	// Any primary alpha member can make its direct dependency accessible,
	// including one outside the root's own dependency closure.
	other.linker_namespace = "alpha";
	expect_owner("graph_private", shared);
	// An inaccessible intermediate node prunes its subtree, even when a
	// descendant itself belongs to alpha.
	other.linker_namespace = "beta";
	other.dependencies.clear();
	config.namespaces["alpha"].inherited_modules.clear();
	first.dependencies = { second.handle };
	second.dependencies = { shared.handle };
	shared.linker_namespace = "alpha";
	modules.setLinkerConfig(config, {});
	expect_missing("graph_private");
	config.namespaces["alpha"].inherited_modules = { second.handle };
	modules.setLinkerConfig(config, {});
	expect_owner("graph_private", shared);
}

// Read the page padding from the original ELF, independently of the loader.
// No constructor or dynamic relocation writes to the padding of this fixture.
void checkPluginPageBytes(RuntimeInstance &instance, uint64_t base)
{
	std::ifstream input(soPath("libplug.so"), std::ios::binary);
	Elf64_Ehdr header{};
	input.read(reinterpret_cast<char *>(&header), sizeof(header));
	CHECK(input.good());
	if (!input) return;
	input.seekg(header.e_phoff);
	std::vector<Elf64_Phdr> headers(header.e_phnum);
	input.read(reinterpret_cast<char *>(headers.data()), headers.size() * sizeof(Elf64_Phdr));
	CHECK(input.good());
	if (!input) return;
	bool prefix = false, suffix = false;
	auto compare = [&](uint64_t address, uint64_t offset, size_t count) {
		std::vector<char> file(count), guest(count);
		input.seekg(offset);
		// A partial page at EOF is zero-padded.
		input.read(file.data(), count);
		CHECK(input.gcount() > 0 && !input.bad());
		input.clear();
		CHECK_RESULT(instance.readMemory(GuestVA{ base + address }, guest.data(), count));
		CHECK(guest == file);
	};
	for (const auto &segment : headers)
	{
		if (segment.p_type != PT_LOAD || !segment.p_memsz) continue;
		const auto leading = segment.p_offset % kGuestPageSize;
		if (leading && !segment.p_filesz)
		{
			compare(segment.p_vaddr - leading, segment.p_offset - leading, leading);
			prefix = true;
		}
		const auto end = segment.p_vaddr + segment.p_filesz;
		if ((segment.p_flags & PF_X) && pageUp(end) > end)
		{
			compare(end, segment.p_offset + segment.p_filesz, pageUp(end) - end);
			suffix = true;
		}
	}
	CHECK(prefix && suffix);
}

using ModulePathCase = std::pair<GuestVA, std::string>;

void checkModulePaths(RuntimeInstance &instance, uint64_t caller, uint64_t libdl,
	const std::vector<ModulePathCase> &cases)
{
	const auto address = instance.lookupSymbol(libdl, "dladdr");
	const auto iterate = instance.lookupSymbol(libdl, "dl_iterate_phdr");
	const auto check_path = instance.lookupSymbol(caller, "module_path_check");
	const auto check_lifetime = instance.lookupSymbol(caller, "module_string_lifetime_check");
	const auto read_maps = instance.lookupSymbol(caller, "module_path_read_maps");
	CHECK_RESULT(address);
	CHECK_RESULT(iterate);
	CHECK_RESULT(check_path);
	CHECK_RESULT(check_lifetime);
	CHECK_RESULT(read_maps);
	if (!address.ok() || !iterate.ok() || !check_path.ok() || !check_lifetime.ok() || !read_maps.ok())
	{
		return;
	}
	constexpr uint64_t capacity = 64 * 1024;
	const auto scratch = instance.mapMemory(capacity, PermReadWrite, "module-path-probe");
	CHECK_RESULT(scratch);
	if (!scratch.ok())
	{
		return;
	}
	for (const auto &[symbol, expected] : cases)
	{
		CHECK_RESULT(instance.writeMemory(scratch.value(), expected.c_str(), expected.size() + 1));
		const auto result = instance.callFunction(check_path.value(), { address.value().value(),
			iterate.value().value(), symbol.value(), scratch.value().value(),
			scratch.value().value() + 512 });
		CHECK_RESULT(result);
		if (result.ok())
		{
			std::printf("  guest module path %s check=%llu\n", expected.c_str(),
				static_cast<unsigned long long>(result.value().return_value));
			CHECK_EQ(result.value().return_value, 0u);
		}
		std::array<uint64_t, 2> observed{};
		CHECK_RESULT(instance.readMemory(GuestVA{ scratch.value().value() + 512 }, observed.data(), sizeof(observed)));
		CHECK(observed[0] != 0 && observed[1] != 0);
		const auto lifetime = instance.callFunction(check_lifetime.value(), { address.value().value(),
			iterate.value().value(), symbol.value(), scratch.value().value() });
		CHECK_RESULT(lifetime);
		if (lifetime.ok())
		{
			std::printf("  loader string lifetime %s errors=%llu\n", expected.c_str(),
				static_cast<unsigned long long>(lifetime.value().return_value));
			CHECK_EQ(lifetime.value().return_value, 0u);
		}
		const auto read = instance.callFunction(read_maps.value(), { scratch.value().value(), capacity });
		CHECK_RESULT(read);
		if (read.ok() && read.value().return_value < capacity)
		{
			std::string maps(static_cast<size_t>(read.value().return_value), '\0');
			CHECK_RESULT(instance.readMemory(scratch.value(), maps.data(), maps.size()));
			const std::string path = test::mappingAt(maps, symbol.value()).path;
			std::printf("  guest maps VA=0x%llx path=%s\n",
				static_cast<unsigned long long>(symbol.value()), path.c_str());
			CHECK(path == expected);
			test::checkImageMappings(instance, maps, expected, observed[0], observed[1]);
			if (expected.ends_with("/libplug.so")) checkPluginPageBytes(instance, observed[0]);
		}
		else
		{
			CHECK(read.ok() && read.value().return_value < capacity);
		}
	}
	const auto iteration_failure = instance.lookupSymbol(caller, "module_iteration_failure_check");
	CHECK_RESULT(iteration_failure);
	if (iteration_failure.ok())
	{
		const auto result = instance.callFunction(iteration_failure.value(), { iterate.value().value() });
		CHECK_RESULT(result);
		if (result.ok())
		{
			std::printf("  loader callback failure reporting check=%llu\n",
				static_cast<unsigned long long>(result.value().return_value));
			CHECK_EQ(result.value().return_value, 0u);
		}
		if (!cases.empty())
		{
			const auto &[symbol, expected] = cases.front();
			CHECK_RESULT(instance.writeMemory(scratch.value(), expected.c_str(), expected.size() + 1));
			const auto recovered = instance.callFunction(check_path.value(), { address.value().value(),
				iterate.value().value(), symbol.value(), scratch.value().value(), scratch.value().value() + 512 });
			CHECK_RESULT(recovered);
			if (recovered.ok())
			{
				CHECK_EQ(recovered.value().return_value, 0u);
			}
		}
	}
}

void checkLoadFailures(RuntimeInstance &instance, uint64_t caller, const std::filesystem::path &root,
	const observer::RunMonitor &monitor)
{
	const auto missing = instance.lookupSymbol(caller, "open_missing");
	CHECK_RESULT(missing);
	if (!missing.ok()) return;

	// Repeat the same guest request. open_missing checks NULL and consumes
	// dlerror twice, so diagnostics must preserve the one-shot error contract.
	const auto candidate = root / "system/lib64/libnope.so";
	const auto check = [&](std::string_view stage, uint64_t depth) {
		const auto before = monitor.summary();
		CHECK_EQ(call(instance, missing.value()), 1u);
		const auto after = monitor.summary();
		CHECK_EQ(after.load_requests, before.load_requests + 1);
		CHECK_EQ(after.load_failures, before.load_failures + 1);
		CHECK(after.last_load_request > before.rows && after.last_load_request <= after.rows);
		CHECK_EQ(after.first_load_request, before.load_failures ? before.first_load_request : after.last_load_request);
		CHECK(observer::loadStageName(after.last_load_stage) == stage);
		CHECK_EQ(after.last_load_depth, depth);
		const auto &lookup = after.last_lookup;
		if (stage == "lookup")
		{
			CHECK(lookup.scope_row > after.last_load_request && lookup.scope_row < after.rows);
			CHECK(lookup.namespace_id != 0);
			CHECK_EQ(lookup.links_checked, 0u);
		}
		else
		{
			CHECK_EQ(lookup.scope_row, 0u);
			CHECK_EQ(lookup.namespace_id, 0u);
		}
	};
	check("lookup", 0);
	std::ofstream(candidate) << "not an ELF";
	check("parse", 0);
	// libmissing has an unresolved data relocation. liba first needs
	// libb, then libc and liblog, which are absent from this search root.
	constexpr auto overwrite = std::filesystem::copy_options::overwrite_existing;
	std::filesystem::copy_file(soPath("libmissing.so"), candidate, overwrite);
	check("relocate", 0);
	std::filesystem::copy_file(soPath("liba.so"), candidate, overwrite);
	check("lookup", 1);
	// A bare dlopen can reopen the actual mapped file even after unlink.
	// Call the guest's libdl wrapper so a new handle would fail this check.
	std::filesystem::copy_file(soPath("libplug.so"), candidate, overwrite);
	const auto renamed = instance.loadLibrary(candidate.string());
	CHECK_RESULT(renamed);
	std::filesystem::remove(candidate);
	const auto libdl = instance.loadLibrary((root / "system/lib64/libdl.so").string());
	CHECK_RESULT(libdl);
	if (!renamed.ok() || !libdl.ok()) return;
	const auto open = instance.lookupSymbol(libdl.value(), "dlopen");
	const auto bytes = instance.mapMemory(kGuestPageSize, PermReadWrite, "dlopen-name");
	CHECK_RESULT(open);
	CHECK_RESULT(bytes);
	if (!open.ok() || !bytes.ok()) return;
	const auto before = monitor.summary();
	for (const std::string &name : { candidate.filename().string(), std::string("libplug.so") })
	{
		CHECK_RESULT(instance.writeMemory(bytes.value(), name.c_str(), name.size() + 1));
		const auto reopened = instance.callFunction(open.value(), { bytes.value().value(), 2 /* RTLD_NOW */ });
		CHECK_RESULT(reopened);
		if (reopened.ok()) CHECK_EQ(reopened.value().return_value, renamed.value());
	}
	CHECK_EQ(monitor.summary().load_requests, before.load_requests + 2);
	CHECK_EQ(monitor.summary().load_failures, before.load_failures);
	const auto count = instance.lookupSymbol(renamed.value(), "plugin_constructor_count");
	CHECK_RESULT(count);
	if (count.ok()) CHECK_EQ(call(instance, count.value()), 1u);
}

void checkLoadLog(const std::filesystem::path &root, const observer::RunMonitor &monitor)
{
	struct Request
	{
		std::string name, form, failure, error;
		bool dependency = false, needed = false;
		int64_t scope = 0, searched = 0;
		bool hidden = false, linked_owner = false;
	};
	std::map<uint64_t, Request> pending;
	uint64_t requests = 0, failures = 0;
	bool denied = false, linked = false, recovered = false, nested = false;
	bool different_soname = false, reused_file = false, not_visible = false;
	int64_t default_scope = 0, missing_scope = 0, shared_scope = 0;
	bool skipped = false, dependency_scope = false, local_file = false;
	std::ifstream input(root / monitor.file());
	std::string line;
	CHECK(input.good());
	while (std::getline(input, line))
	{
		if (line.find("\tdlopen") == std::string::npos) continue;
		CHECK(line.find('/') == std::string::npos);
		std::istringstream fields(line);
		std::string source, category, operation, status;
		uint64_t seq, micros, image, pid, tid, related;
		int64_t value;
		fields >> source >> seq >> micros >> image >> pid >> tid >> category >> operation >> status >> value >> related;
		CHECK(!fields.fail());
		if (fields.fail()) continue;
		if (category == "dlopen_request")
		{
			++requests;
			CHECK(pending.emplace(seq, Request{ operation, status, {}, {} }).second);
			continue;
		}
		if (!category.starts_with("dlopen")) continue;
		const auto entry = pending.find(related);
		CHECK(entry != pending.end());
		if (entry == pending.end()) continue;
		auto &request = entry->second;
		if (category == "dlopen_scope")
		{
			CHECK(value > 0);
			CHECK(status == "default" || status == "isolated_default" || status == "isolated" ||
				status == "regular" || status == "class_loader" || status == "isolated_class_loader");
			if (operation == "dependency")
			{
				CHECK(request.dependency && request.scope > 0);
				if (request.name == "libnope.so")
				{
					CHECK(request.needed && value == request.scope);
					dependency_scope = true;
				}
				continue;
			}
			CHECK(operation == "explicit" || operation == "caller" || operation == "anonymous" || operation == "default");
			CHECK_EQ(request.scope, 0);
			request.scope = value;
			if (request.name == "libnope.so")
			{
				CHECK(status == "default");
				if (!default_scope) default_scope = value;
				CHECK_EQ(value, default_scope);
			}
			if (request.name == "libb.so") CHECK(operation == "explicit" && status == "isolated");
			continue;
		}
		if (category == "dlopen_link")
		{
			CHECK(request.scope > 0 && value > 0 && value != request.scope);
			if (operation == "unlisted")
			{
				CHECK(status == "skipped");
				if (request.name == "libvfsraw.so" && value == shared_scope && request.hidden) skipped = true;
			}
			else
			{
				CHECK((operation == "listed" || operation == "all") && status == "searched");
				if (request.name == "libb.so") CHECK(operation == "listed");
				request.searched = value;
			}
			continue;
		}
		if (category == "dlopen_owner")
		{
			CHECK(request.scope > 0 && value >= 0);
			CHECK(operation == "soname" || operation == "registered_file");
			CHECK(status == "local" || status == "inherited" || status == "not_visible");
			const auto active = request.searched ? request.searched : request.scope;
			if (status == "local" && !request.dependency)
			{
				CHECK_EQ(value, active);
				if (operation == "registered_file" && request.name == "libnope.so") local_file = true;
				if (operation == "soname" && request.searched && request.hidden) request.linked_owner = true;
			}
			if (status == "not_visible" && !request.dependency)
			{
				CHECK(value != active);
				if (operation == "soname" && !request.searched && value > 0) request.hidden = true;
			}
			continue;
		}
		if (category == "dlopen_candidate")
		{
			if (operation == "registered_file" && status == "different_soname" && request.name == "libnope.so")
				different_soname = true;
			if (operation == "registered_file" && status == "reused" && request.name == "libnope.so")
				reused_file = true;
			if (operation == "soname" && status == "not_visible") not_visible = true;
		}
		if (category == "dlopen_needed" && request.name == "libnope.so")
		{
			CHECK(request.dependency && status == "name" && value == 1);
			CHECK(operation == "libb.so" || operation == "libc.so" || operation == "liblog.so");
			request.needed = true;
		}
		if (category == "dlopen_stage")
		{
			if (status == "entered")
			{
				if (operation == "dependency" && value == 1) request.dependency = true;
				continue;
			}
			CHECK(request.failure.empty());
			request.failure = operation;
			request.error = status;
			if (request.name == "libnope.so")
			{
				CHECK(request.form == "name");
				CHECK(status == (operation == "parse" ? "invalid-argument" : "not-found"));
				if (value == 1) nested = request.needed && operation == "lookup";
			}
			continue;
		}
		if (category != "dlopen") continue;
		CHECK(request.scope > 0);
		CHECK(operation == request.name);
		CHECK(status == (request.failure.empty() ? "ok" : request.error));
		failures += status != "ok";
		if (operation == "libvfsraw.so" && request.form == "absolute" && status == "not-found")
			denied = denied || request.failure == "namespace_access";
		if (operation == "libb.so" && request.form == "name")
		{
			// The private namespace fails first, then gains a direct link to default.
			if (request.failure == "lookup")
			{
				CHECK(request.hidden && !request.searched && request.scope != default_scope);
				missing_scope = request.scope;
			}
			else if (status == "ok" && missing_scope)
			{
				CHECK_EQ(request.scope, missing_scope);
				CHECK_EQ(request.searched, default_scope);
				recovered = request.linked_owner;
			}
			else if (status == "ok" && request.searched)
			{
				CHECK(request.searched != default_scope);
				shared_scope = request.searched;
				linked = true;
			}
		}
		pending.erase(entry);
	}
	CHECK(input.eof() && pending.empty());
	CHECK(denied);
	CHECK(linked);
	CHECK(recovered);
	CHECK(nested);
	CHECK(different_soname);
	CHECK(reused_file);
	CHECK(not_visible);
	CHECK(skipped);
	CHECK(dependency_scope);
	CHECK(local_file);
	CHECK_EQ(requests, monitor.summary().load_requests);
	CHECK_EQ(failures, monitor.summary().load_failures);
}

void checkVersionedLibraryPath(const std::filesystem::path &root)
{
	RuntimeConfig config;
	config.device.executable_path = "/system/bin/path-test";
	config.filesystem_roots = { root.string() };
	config.linker_config = (root / "ld.version.txt").string();
	config.property_file = (root / "version.prop").string();
	std::filesystem::create_directories(root / "system/bin");
	const auto version = root / "system/bin/.version";
	const auto configure = [&](bool enabled) {
		std::ofstream(config.linker_config) << "dir.case = /system/bin\n[case]\n"
			"enable.target.sdk.version = " << (enabled ? "true" : "false") << "\n"
			"namespace.default.search.paths = /system/$LIB:/sdk/${SDK_VER}:/vndk$VNDK_VER:/apex/$VNDK_APEX_VER\n";
	};
	const auto check = [&](std::string_view expected) {
		auto created = RuntimeInstance::create(config);
		CHECK_RESULT(created);
		if (!created.ok()) return;
		auto &instance = *created.value();
		auto libdl = instance.loadLibrary((root / "system/lib64/libdl.so").string());
		CHECK_RESULT(libdl);
		if (!libdl.ok()) return;
		const auto get = instance.lookupSymbol(libdl.value(), "android_get_LD_LIBRARY_PATH");
		const auto buffer = instance.mapMemory(kGuestPageSize, PermReadWrite, "versioned-path");
		CHECK_RESULT(get);
		CHECK_RESULT(buffer);
		if (!get.ok() || !buffer.ok()) return;
		std::array<char, 128> path{};
		CHECK_RESULT(instance.callFunction(get.value(), { buffer.value().value(), path.size() }));
		CHECK_RESULT(instance.readMemory(buffer.value(), path.data(), path.size()));
		CHECK(std::string_view(path.data(), expected.size()) == expected);
		CHECK(path[expected.size()] == 0);
	};

	configure(true);
	std::ofstream(config.property_file) << "ro.vndk.version=34\n";
	const auto sdk = std::to_string(DUCKEMU_ANDROID_API);
	check("/system/lib64:/sdk/" + sdk + ":/vndk-34:/apex/v34");
	std::ofstream(version) << " 31\n";
	check("/system/lib64:/sdk/31:/vndk-34:/apex/v34");
	std::ofstream(version) << "31x\n";
	auto invalid = RuntimeInstance::create(config);
	CHECK(!invalid.ok());
	if (!invalid.ok()) CHECK(invalid.error().code == ErrorCode::InvalidArgument);
	configure(false);
	std::ofstream(config.property_file) << "ro.vndk.version=current\n";
	check("/system/lib64:/sdk/" + sdk + ":/vndk:/apex/");
	std::filesystem::remove(version);
}

void checkDefaultLibraryPath(const std::filesystem::path &root, bool empty, bool read_only = false)
{
	RuntimeConfig config;
	config.device.executable_path = "/system/bin/path-test";
	config.linker_config = (root / "ld.path.txt").string();
	config.filesystem_roots = { root.string() };
	config.library_search_paths = { DUCKEMU_SO_DIR };
	{
		std::ofstream output(config.linker_config);
		output << "dir.case = /system/bin\n[case]\nadditional.namespaces = probe\n"
			"namespace.probe.search.paths = /probe/lib64\n";
		if (!empty) output << "namespace.default.search.paths = /system/${LIB}:/shared/lib64\n";
		CHECK(output.good());
	}

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto libdl = instance.loadLibrary((root / "system/lib64/libdl.so").string());
	CHECK_RESULT(libdl);
	if (!libdl.ok()) return;
	const auto get = instance.lookupSymbol(libdl.value(), "android_get_LD_LIBRARY_PATH");
	const auto buffer = instance.mapMemory(kGuestPageSize, PermReadWrite, "default-library-path");
	CHECK_RESULT(get);
	CHECK_RESULT(buffer);
	if (!get.ok() || !buffer.ok()) return;

	constexpr char expected[] = "/system/lib64:/shared/lib64";
	std::array<char, sizeof(expected) + 1> initial;
	initial.fill('#');
	auto observed = initial;
	CHECK_RESULT(instance.writeMemory(buffer.value(), initial.data(), initial.size()));
	CHECK_RESULT(instance.callFunction(get.value(), { buffer.value().value(), empty ? 0 : sizeof(expected) }));
	CHECK_RESULT(instance.readMemory(buffer.value(), observed.data(), observed.size()));
	if (empty)
	{
		CHECK(observed == initial);
		return;
	}
	CHECK(std::string_view(observed.data(), sizeof(expected)) == std::string_view(expected, sizeof(expected)));
	CHECK(observed.back() == '#');

	CHECK_RESULT(instance.writeMemory(buffer.value(), initial.data(), initial.size()));
	auto invalid = instance.callFunction(get.value(), { read_only ? get.value().value() : buffer.value().value(),
		read_only ? sizeof(expected) : sizeof(expected) - 1 });
	CHECK(!invalid.ok());
	if (!invalid.ok())
	{
		CHECK_EQ(invalid.error().code, ErrorCode::EmulationFault);
		CHECK(invalid.error().message.find(read_only ? "invalid output buffer" : "buffer too small") != std::string::npos);
	}
	CHECK(!instance.takesCalls());
	CHECK_RESULT(instance.readMemory(buffer.value(), observed.data(), observed.size()));
	CHECK(observed == initial);
}

void checkDlopenFileIdentity(const std::filesystem::path &root, RuntimeConfig config)
{
	config.filesystem_write_root = (root / "sandbox").string();
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	test::VfsProbe probe(instance);
	if (!probe.initialize() || !test::prepareRawSyscalls(probe, soPath("libvfsraw.so"))) return;
	const auto libdl = instance.loadLibrary((root / "system/lib64/libdl.so").string());
	CHECK_RESULT(libdl);
	if (!libdl.ok()) return;
	const auto open = instance.lookupSymbol(libdl.value(), "dlopen");
	const auto error = instance.lookupSymbol(libdl.value(), "dlerror");
	CHECK_RESULT(open);
	CHECK_RESULT(error);
	if (!open.ok() || !error.ok()) return;
	constexpr uint64_t now = 2, no_load = now | 4; // Android LP64 RTLD_NOW | RTLD_NOLOAD
	const auto load = [&](const char *path, uint64_t flags) {
		return test::callGuest(instance, open.value(), { probe.writePath(path), flags });
	};

	constexpr auto name = "/data/app/package/lib/slot.so";
	constexpr auto moved = "/data/app/package/lib/renamed.so";
	constexpr auto alias = "/data/app/package/lib/alias.so";
	const auto relative = std::filesystem::path(name).relative_path();
	const auto library = root / "sandbox" / relative;
	std::filesystem::create_directories(library.parent_path());
	std::filesystem::copy_file(soPath("libb.so"), root / relative);
	std::filesystem::copy_file(soPath("libplug.so"), library);
	const auto original = load(name, now);
	CHECK(original != 0);
	if (!original) return;
	const auto set = instance.lookupSymbol(original, "plugin_set_value");
	CHECK_RESULT(set);
	if (!set.ok()) return;
	CHECK_EQ(test::callGuest(instance, set.value(), { 73 }), 73u);
	std::filesystem::create_hard_link(library, library.parent_path() / "alias.so");
	CHECK_EQ(load(alias, no_load), original);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, test::kAtFdcwd, probe.writePath(alias), 0), 0);
	CHECK_EQ(probe.raw(svc::kSysRenameat, test::kAtFdcwd, probe.writePath(name),
		test::kAtFdcwd, probe.writePath2(moved)), 0);
	CHECK_EQ(load(moved, no_load), original);
	CHECK_EQ(load(moved, now), original);

	// The whiteout must hide the lower libb.so from both stat and the linker.
	const auto hidden = instance.vfs().stat(test::kAtFdcwd, name);
	CHECK(!hidden.ok() && hidden.error().code == ErrorCode::NotFound);
	CHECK(!instance.vfs().guestPathForHostExecutable((root / relative).string()));
	CHECK_EQ(load(name, now), 0u);
	CHECK(call(instance, error.value()) != 0);

	// Identical bytes and DT_SONAME, but a different inode at the original path.
	std::filesystem::copy_file(soPath("libplug.so"), library);
	const auto old_file = instance.vfs().stat(test::kAtFdcwd, moved);
	const auto new_file = instance.vfs().stat(test::kAtFdcwd, name);
	CHECK_RESULT(old_file);
	CHECK_RESULT(new_file);
	if (!old_file.ok() || !new_file.ok()) return;
	CHECK_EQ(old_file.value().device, new_file.value().device);
	CHECK(old_file.value().inode != new_file.value().inode);
	CHECK_EQ(load(name, no_load), 0u);
	CHECK(call(instance, error.value()) != 0);
	const auto replacement = load(name, now);
	CHECK(replacement != 0 && replacement != original);
	if (!replacement) return;
	CHECK_EQ(load(name, no_load), replacement);
	CHECK_EQ(load(name, now), replacement);
	CHECK_EQ(load(moved, no_load), original);
	// A bare SONAME still selects the first visible module.
	CHECK_EQ(load("libplug.so", no_load), original);
	CHECK_EQ(load("libplug.so", now), original);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, test::kAtFdcwd, probe.writePath(moved), 0), 0);

	// Both handles remain callable, each with its own constructor and data.
	for (const auto &[handle, expected] : { std::pair{ original, 73u }, std::pair{ replacement, 42u } })
	{
		const auto value = instance.lookupSymbol(handle, "plugin_value");
		const auto count = instance.lookupSymbol(handle, "plugin_constructor_count");
		CHECK_RESULT(value);
		CHECK_RESULT(count);
		if (value.ok()) CHECK_EQ(call(instance, value.value()), expected);
		if (count.ok()) CHECK_EQ(call(instance, count.value()), 1u);
	}
}

void checkNamespaceConfig(const std::filesystem::path &root)
{
	const auto config_file = root / "ld.config.txt";
	{
		std::ofstream output(config_file);
		output << R"(dir.other = /bin
dir.case = /system/bin

[other]
namespace.default.search.paths = /bin

[case]
additional.namespaces = probe,shared,hidden
namespace.default.search.paths = /system/lib64
namespace.probe.isolated = true
namespace.probe.visible = true
namespace.probe.search.paths = /probe/lib64
namespace.probe.links = shared
namespace.probe.link.shared.shared_libs = libb.so
namespace.shared.isolated = true
namespace.shared.visible = true
namespace.shared.search.paths = /shared/lib64
namespace.hidden.isolated = true
namespace.hidden.visible = false
namespace.hidden.search.paths = /shared/lib64
)";
		CHECK(output.good());
	}
	RuntimeConfig config;
	config.device.executable_path = "/system/bin/namespace-test";
	config.linker_config = config_file.string();
	config.filesystem_roots = { root.string() };
	checkDlopenFileIdentity(root, config);

	config.monitor = observer::RunMonitor::create(root.string());
	CHECK(config.monitor != nullptr);
	if (!config.monitor) return;

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	RuntimeInstance &instance = *created.value();
	auto caller = instance.loadLibrary((root / "system/lib64/libdlcaller.so").string());
	CHECK_RESULT(caller);
	if (!caller.ok())
	{
		return;
	}
	checkLoadFailures(instance, caller.value(), root, *config.monitor);
	auto checks = instance.lookupSymbol(caller.value(), "namespace_checks");
	CHECK_RESULT(checks);
	if (checks.ok())
	{
		CHECK_EQ(call(instance, checks.value()), 0u);
	}
	auto classloader = instance.lookupSymbol(caller.value(), "classloader_namespace_checks");
	CHECK_RESULT(classloader);
	if (classloader.ok())
	{
		CHECK_EQ(call(instance, classloader.value()), 0u);
	}
	auto reserved = instance.lookupSymbol(caller.value(), "reserved_address_checks");
	CHECK_RESULT(reserved);
	if (reserved.ok())
	{
		CHECK_EQ(call(instance, reserved.value()), 0u);
	}
	checkLoadLog(root, *config.monitor);
	auto binder = instance.lookupSymbol(caller.value(), "binder_device_checks");
	CHECK_RESULT(binder);
	if (binder.ok())
	{
		CHECK_EQ(call(instance, binder.value()), 0u);
	}
	const auto libdl = instance.loadLibrary((root / "system/lib64/libdl.so").string());
	CHECK_RESULT(libdl);
	if (libdl.ok())
	{
		const auto reopen = instance.lookupSymbol(caller.value(), "reopen_reserved");
		CHECK_RESULT(reopen);
		if (reopen.ok()) CHECK_EQ(call(instance, reopen.value()), 0u);
		const auto plugin = instance.lookupSymbol(caller.value(), "module_path_plugin");
		CHECK_RESULT(plugin);
		if (!plugin.ok())
		{
			return;
		}
		std::vector<ModulePathCase> cases;
		for (uint64_t index = 0; index < 4; ++index)
		{
			const auto symbol = instance.callFunction(plugin.value(), { index });
			CHECK_RESULT(symbol);
			if (symbol.ok())
			{
				CHECK(symbol.value().return_value != 0);
				cases.emplace_back(GuestVA{ symbol.value().return_value },
					index == 1 ? "/shared/lib64/libplug.so" : "/probe/lib64/libplug.so");
			}
		}
		if (cases.size() == 4)
		{
			CHECK(cases[0].first.value() != cases[1].first.value());
			CHECK_EQ(cases[0].first.value(), cases[2].first.value());
			CHECK(cases[0].first.value() != cases[3].first.value());
			checkModulePaths(instance, caller.value(), libdl.value(), cases);
		}
	}
}

void checkLibraryDiscard(const std::filesystem::path &root)
{
	RuntimeConfig config;
	config.filesystem_write_root = (root / "sandbox").string();
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	test::VfsProbe probe(instance);
	if (!probe.initialize() || !test::prepareRawSyscalls(probe, soPath("libvfsraw.so"))) return;
	// The last writable LOAD in libdev starts in the middle of a page. Its
	// partial file page and full anonymous page have different discard rules.
	constexpr auto name = "/system/lib64/libdev.so";
	const auto library = root / "sandbox/system/lib64/libdev.so";
	std::filesystem::copy_file(soPath("libdev.so"), library);
	std::array<uint8_t, kGuestPageSize> original{}, bytes{};
	std::ifstream input(library, std::ios::binary);
	input.read(reinterpret_cast<char *>(original.data()), original.size());
	const auto eof = static_cast<size_t>(input.gcount());
	CHECK(eof > 0 && eof < original.size() - 1 && input.eof());
	if (!eof || eof >= original.size() - 1) return;

	// Only a live shared mapping holds these bytes. The file itself ends at eof.
	constexpr uint64_t shared = 1, sync = 4;
	const auto fd = probe.raw(svc::kSysOpenat, test::kAtFdcwd, probe.writePath(name), test::kO_RdWr);
	CHECK(fd >= 0);
	if (fd < 0) return;
	const auto writer = probe.raw(svc::kSysMmap, 0, kGuestPageSize, PermReadWrite, shared, fd, 0);
	CHECK(writer > 0);
	if (writer <= 0) return;
	auto live = original;
	live[eof] = 0x5a;
	live.back() = 0x37;
	CHECK_RESULT(instance.writeMemory(GuestVA{ static_cast<uint64_t>(writer) + eof },
		live.data() + eof, live.size() - eof));
	CHECK_EQ(probe.raw(svc::kSysPread64, fd, probe.data, 1, eof), 0);
	CHECK_EQ(probe.raw(svc::kSysClose, fd), 0);

	const auto module = instance.loadLibrary(library.string());
	CHECK_RESULT(module);
	if (!module.ok()) return;
	const auto range = instance.moduleRange(module.value());
	CHECK_RESULT(range);
	if (!range.ok()) return;
	const auto base = range.value().base.value();
	const auto tail = base + range.value().span - 2 * kGuestPageSize;
	CHECK_RESULT(instance.readMemory(GuestVA{ base }, bytes.data(), bytes.size()));
	CHECK(bytes == live);
	CHECK_RESULT(instance.readMemory(GuestVA{ tail }, bytes.data(), bytes.size()));
	CHECK(bytes != original && bytes[eof] == 0 && bytes.back() == 0);
	CHECK_EQ(probe.raw(svc::kSysMadvise, tail, kGuestPageSize, 4), 0);
	CHECK_RESULT(instance.readMemory(GuestVA{ tail }, bytes.data(), bytes.size()));
	CHECK(bytes == live);
	CHECK_EQ(probe.raw(svc::kSysMsync, writer, kGuestPageSize, sync), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, writer, kGuestPageSize), 0);
	CHECK_EQ(std::filesystem::file_size(library), eof);
	for (const auto page : { base, tail })
	{
		CHECK_RESULT(instance.readMemory(GuestVA{ page }, bytes.data(), bytes.size()));
		CHECK(bytes == original);
	}

	const auto mapped = [&] { return test::mappingAt(test::readModuleMaps(probe), base); };
	constexpr auto moved = "/system/lib64/moved.so";
	const auto first = mapped();
	CHECK(first.path == name && first.inode);
	CHECK_EQ(probe.raw(svc::kSysRenameat, test::kAtFdcwd, probe.writePath(name),
		test::kAtFdcwd, probe.writePath2(moved)), 0);
	CHECK(mapped().path == moved);
	std::filesystem::copy_file(soPath("libb.so"), library);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, test::kAtFdcwd, probe.writePath(moved), 0), 0);
	const auto deleted = mapped();
	CHECK(deleted.path == std::string(moved) + " (deleted)");
	CHECK_EQ(deleted.inode, first.inode);
	CHECK_EQ(deleted.device, first.device);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, kGuestPageSize, 8), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMprotect, base, kGuestPageSize, PermReadWrite), 0);
	const uint32_t blank = 0;
	CHECK_RESULT(instance.writeMemory(GuestVA{ base }, &blank, sizeof(blank)));
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, 1, 4), 0);
	CHECK_EQ(probe.raw(svc::kSysMprotect, base, kGuestPageSize, PermRead), 0);
	CHECK_RESULT(instance.readMemory(GuestVA{ base }, bytes.data(), bytes.size()));
	CHECK(bytes == original);
	bytes.fill(0x5a);
	CHECK_RESULT(instance.writeMemory(GuestVA{ tail }, bytes.data(), bytes.size()));
	CHECK_RESULT(instance.writeMemory(GuestVA{ tail + kGuestPageSize }, bytes.data(), bytes.size()));
	CHECK_EQ(probe.raw(svc::kSysMadvise, tail, 2 * kGuestPageSize, 4), 0);
	CHECK_RESULT(instance.readMemory(GuestVA{ tail }, bytes.data(), bytes.size()));
	CHECK(bytes == original);
	CHECK_RESULT(instance.readMemory(GuestVA{ tail + kGuestPageSize }, bytes.data(), bytes.size()));
	CHECK(std::ranges::all_of(bytes, [](auto b) { return b == 0; }));
}

void checkHostModulePaths(const std::filesystem::path &root)
{
	RuntimeConfig config;
	config.filesystem_roots = { root.string() };
	config.filesystem_write_root = (root / "sandbox").string();
	config.library_search_paths = { (root / "probe/lib64").string() };
	const auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	RuntimeInstance &instance = *created.value();
	const auto caller = instance.loadLibrary((root / "system/lib64/libdlcaller.so").string());
	const auto libdl = instance.loadLibrary((root / "system/lib64/libdl.so").string());
	const auto hidden = instance.loadLibrary((root / "system/lib64/libev.so").string());
	const auto outside = instance.loadLibrary(soPath("libdev.so"));
	CHECK_RESULT(caller);
	CHECK_RESULT(libdl);
	CHECK_RESULT(hidden);
	CHECK_RESULT(outside);
	if (!caller.ok() || !libdl.ok() || !hidden.ok() || !outside.ok())
	{
		return;
	}
	// Installing identity resolution must retain the existing host search route.
	const auto load_plugin = instance.lookupSymbol(caller.value(), "load_plugin");
	CHECK_RESULT(load_plugin);
	if (load_plugin.ok())
	{
		CHECK_EQ(call(instance, load_plugin.value()), 1u);
	}
	const auto plugin = instance.loadLibrary((root / "probe/lib64/libplug.so").string());
	const auto same_soname = instance.loadLibrary((root / "shared/lib64/libplug.so").string());
	CHECK_RESULT(plugin);
	CHECK_RESULT(same_soname);
	if (plugin.ok() && same_soname.ok())
	{
		CHECK_EQ(plugin.value(), same_soname.value());
	}
	CHECK(!instance.lookupSymbol(caller.value(), "b_add").ok());
	CHECK(!instance.vfs().guestPathForHostExecutable((root / "system/lib64/libev.so").string()).has_value());
	CHECK(instance.vfs().guestPathForHostExecutable((root / "sandbox/system/lib64/libev.so").string()) ==
		std::optional<std::string>("/system/lib64/libev.so"));
	CHECK(!instance.vfs().guestPathForHostExecutable(soPath("libdev.so")).has_value());
	std::vector<ModulePathCase> cases;
	for (const auto &[handle, symbol, expected] : std::array{
		std::tuple{ caller.value(), "dlsym_scope_value", "/system/lib64/libdlcaller.so" },
		std::tuple{ libdl.value(), "dladdr", "/system/lib64/libdl.so" },
		std::tuple{ hidden.value(), "event_checks", "libev.so" },
		std::tuple{ outside.value(), "device_checks", "libdev.so" } })
	{
		const auto address = instance.lookupSymbol(handle, symbol);
		CHECK_RESULT(address);
		if (address.ok())
		{
			cases.emplace_back(address.value(), expected);
		}
	}
	// Split the fixture's first read-only LOAD so the second VMA must report
	// an advanced file offset even though its device and inode are unchanged.
	const auto raw = instance.loadLibrary((root / "system/lib64/libvfsraw.so").string());
	const auto range = instance.moduleRange(caller.value());
	CHECK_RESULT(raw);
	CHECK_RESULT(range);
	test::VfsProbe probe(instance);
	if (!raw.ok() || !range.ok() || !probe.lookupRaw(raw.value())) return;
	const auto page = range.value().base.value() + kGuestPageSize;
	CHECK_EQ(instance.permissionsAt(GuestVA{ page }), PermRead);
	CHECK_EQ(probe.raw(svc::kSysMprotect, page, kGuestPageSize, PermReadWrite), 0);
	CHECK_EQ(instance.permissionsAt(GuestVA{ page }), PermReadWrite);
	checkModulePaths(instance, caller.value(), libdl.value(), cases);
	std::array<uint8_t, kGuestPageSize> original{}, dirty{};
	CHECK_RESULT(instance.readMemory(GuestVA{ page }, original.data(), original.size()));
	CHECK_RESULT(instance.writeMemory(GuestVA{ page }, dirty.data(), dirty.size()));
	CHECK_EQ(probe.raw(svc::kSysMadvise, page, kGuestPageSize, 4), 0);
	CHECK_RESULT(instance.readMemory(GuestVA{ page }, dirty.data(), dirty.size()));
	CHECK(dirty == original);
	CHECK_EQ(probe.raw(svc::kSysMprotect, page, kGuestPageSize, PermRead), 0);
}

void checkGuestLibraryLinks(const std::filesystem::path &scratch)
{
	namespace fs = std::filesystem;
	const auto root = scratch / "mount";
	const auto alias = scratch / "mount-alias";
	const auto search = root / "system/links";
	const auto bionic = root / "apex/runtime/lib64";
	fs::create_directories(search);
	fs::create_directories(bionic);
	fs::create_directory_symlink(root, alias);
	fs::create_directories(root / "vendor/lib64");
	fs::copy_file(soPath("libdlcaller.so"), search / "libdlcaller.so");
	fs::copy_file(soPath("libb.so"), bionic / "libb.so");
	fs::copy_file(soPath("libplug.so"), bionic / "libplug.so");
	fs::create_symlink("/apex/runtime/lib64/libb.so", search / "libb.so");
	fs::create_symlink("/apex/runtime/lib64/libplug.so", root / "vendor/lib64/libplug.so");

	RuntimeConfig config;
	config.filesystem_roots = { alias.string() };
	config.library_search_paths = { (alias / "vendor/lib64").string() };
	const auto load = [&]() {
		auto created = RuntimeInstance::create(config);
		CHECK_RESULT(created);
		if (created.ok())
		{
			auto &instance = *created.value();
			const auto caller = instance.loadLibrary((search / "libdlcaller.so").string());
			CHECK_RESULT(caller);
			if (caller.ok())
			{
				const auto open = instance.lookupSymbol(caller.value(), "load_plugin");
				CHECK_RESULT(open);
				if (open.ok())
				{
					CHECK_EQ(call(instance, open.value()), 1u);
				}
			}
		}
	};
	load();

	// A guest absolute target must never be opened by the host kernel.
	fs::remove(search / "libb.so");
	fs::create_symlink(fs::absolute(soPath("libb.so")), search / "libb.so");
	auto isolated = RuntimeInstance::create(config);
	CHECK_RESULT(isolated);
	if (isolated.ok())
	{
		const auto failed = isolated.value()->loadLibrary((search / "libdlcaller.so").string());
		CHECK(!failed.ok());
		if (!failed.ok())
		{
			CHECK(failed.error().message.find("cannot find libb.so") != std::string::npos);
		}
	}
	// An already loaded dependency remains usable even when no candidate
	// can be opened through the caller's directory or the search path.
	auto preloaded = RuntimeInstance::create(config);
	CHECK_RESULT(preloaded);
	if (preloaded.ok())
	{
		auto &instance = *preloaded.value();
		CHECK_RESULT(instance.loadLibrary((bionic / "libb.so").string()));
		CHECK_RESULT(instance.loadLibrary((search / "libdlcaller.so").string()));
	}
	// A missing candidate must still allow the next configured directory.
	config.library_search_paths.push_back(bionic.string());
	load();
}

void checkPublicSystemLibraries(const std::filesystem::path &root)
{
	namespace fs = std::filesystem;
	const auto system = root / "system/lib64";
	const auto table = root / "system/etc/public.libraries.txt";
	const auto runtime = root / "apex/com.android.runtime/lib64/bionic";
	const auto app = root / "data/app/example/lib/arm64";
	const auto explicit_dir = root / "explicit";
	for (const auto &dir : { system, table.parent_path(), runtime, app, explicit_dir })
	{
		fs::create_directories(dir);
	}
	fs::copy_file(soPath("libdlcaller.so"), app / "libdlcaller.so");
	fs::copy_file(soPath("libb.so"), runtime / "libb.so");
	fs::create_symlink("/apex/com.android.runtime/lib64/bionic/libb.so", system / "libb.so");
	fs::copy_file(soPath("libplug.so"), system / "libplug.so");
	fs::copy_file(soPath("libplug.so"), system / "private.so");
	fs::copy_file(soPath("libplug.so"), system / "only32.so");
	fs::create_symlink("private.so", system / "alias.so");
	fs::copy_file(soPath("libplug.so"), root / "outside.so");
	fs::create_symlink("/outside.so", system / "outside.so");
	const std::vector<std::string> roots{ root.string() };
	vfs::RuntimeVfs files({}, roots);
	CHECK(!files.resolveModule("libplug.so", app.string()).ok());
	std::ofstream(table) << "libplug.so 64 nopreload\nlibb.so\nonly32.so 32\nalias.so\noutside.so\n";
	CHECK(!files.resolveModule("private.so", app.string()).ok());
	CHECK(!files.resolveModule("only32.so", app.string()).ok());
	CHECK(!files.resolveModule("alias.so", app.string()).ok());
	CHECK(!files.resolveModule("outside.so", app.string()).ok());
	auto bionic = files.resolveModule("libb.so", app.string());
	CHECK_RESULT(bionic);
	if (bionic.ok()) CHECK(bionic.value() == (runtime / "libb.so").string());

	// An app's DT_NEEDED and its dlopen must work without any host search path.
	RuntimeConfig config;
	config.filesystem_roots = roots;
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	auto loaded = instance.loadLibrary((app / "libdlcaller.so").string());
	CHECK_RESULT(loaded);
	if (!loaded.ok()) return;
	auto open = instance.lookupSymbol(loaded.value(), "load_plugin");
	auto value = instance.lookupSymbol(loaded.value(), "call_plugin_value");
	CHECK_RESULT(open);
	CHECK_RESULT(value);
	if (open.ok() && value.ok())
	{
		CHECK_EQ(call(instance, open.value()), 1u);
		CHECK_EQ(call(instance, value.value()), 42u);
	}

	fs::copy_file(soPath("libplug.so"), explicit_dir / "libplug.so");
	files.addSearchPath(explicit_dir.string());
	auto selected = files.resolveModule("libplug.so", app.string());
	CHECK_RESULT(selected);
	if (selected.ok()) CHECK(selected.value() == (explicit_dir / "libplug.so").string());
	fs::copy_file(soPath("libplug.so"), app / "libplug.so");
	auto local = files.resolveModule("libplug.so", app.string());
	CHECK_RESULT(local);
	if (local.ok()) CHECK(local.value() == (app / "libplug.so").string());
}

void checkPublicApexLibraries(const std::filesystem::path &root)
{
	namespace fs = std::filesystem;
	const auto table = root / "system/etc/public.libraries.txt";
	const auto caller = root / "system/lib64/libdlcaller.so";
	const auto active = root / "apex/org.example.media@2/lib64";
	const auto other = root / "apex/org.example.other/lib64";
	fs::create_directories(table.parent_path());
	fs::create_directories(caller.parent_path());
	fs::create_directories(active);
	fs::create_directories(other);
	fs::copy_file(soPath("libdlcaller.so"), caller);
	fs::copy_file(soPath("libb.so"), active / "libb.so");
	fs::copy_file(soPath("libplug.so"), active / "libplug.so");
	fs::copy_file(soPath("libb.so"), active / "private.so");
	fs::copy_file(soPath("libb.so"), active / "only32.so");

	const std::vector<std::string> roots{ root.string() };
	const auto system = caller.parent_path().string();
	const auto policy = table.parent_path() / "linker.config.pb";
	const auto provider = active.parent_path() / "apex_manifest.pb";
	vfs::RuntimeVfs files({}, roots);
	vfs::metadata::SystemLinkerConfig requirements;
	requirements.add_require_libs("libb.so");
	std::ofstream(policy, std::ios::binary) << requirements.SerializeAsString();
	vfs::metadata::ApexManifest manifest;
	manifest.set_name("org.example.media");
	manifest.add_provide_native_libs("libb.so");
	manifest.add_provide_native_libs("libplug.so");
	manifest.add_provide_native_libs("only32.so");
	std::ofstream(provider, std::ios::binary) << manifest.SerializeAsString();
	CHECK(!files.resolveModule("libplug.so", "").ok());
	std::ofstream(table) << "# shared libraries\nlibplug.so 64 nopreload # optional\nprivate.so\nonly32.so 32\n";

	// A versioned installation alone does not designate an active module.
	CHECK(!files.resolveModule("libb.so", system).ok());
	fs::create_directory_symlink("/apex/org.example.media@2", root / "apex/org.example.media");
	CHECK(!files.resolveModule("private.so", "").ok()); // present but not exported
	CHECK(!files.resolveModule("only32.so", "").ok());
	CHECK(!files.resolveModule("subdir/libplug.so", "").ok());
	CHECK(!files.resolveModule("libb.so", "").ok());
	CHECK(!files.resolveModule("libb.so", (root / "data/app/example/lib/arm64").string()).ok());
	CHECK_RESULT(files.resolveModule("libb.so", system));
	CHECK_RESULT(files.resolveModule("libplug.so", ""));

	RuntimeConfig config;
	config.filesystem_roots = roots;
	{
		auto created = RuntimeInstance::create(config);
		CHECK_RESULT(created);
		if (!created.ok())
		{
			return;
		}
		auto &instance = *created.value();
		auto loaded = instance.loadLibrary(caller.string());
		CHECK_RESULT(loaded);
		if (loaded.ok())
		{
			auto open = instance.lookupSymbol(loaded.value(), "load_plugin");
			auto value = instance.lookupSymbol(loaded.value(), "call_plugin_value");
			CHECK_RESULT(open);
			CHECK_RESULT(value);
			if (open.ok() && value.ok())
			{
				CHECK_EQ(call(instance, open.value()), 1u);
				CHECK_EQ(call(instance, value.value()), 42u);
			}
		}
	}

	// Namespace-aware loads must still use their own configured links.
	config.device.executable_path = "/system/bin/probe";
	config.linker_config = (root / "ld.config.txt").string();
	std::ofstream(config.linker_config) << "dir.test = /system/bin\n[test]\n"
		"namespace.default.search.paths = /system/lib64\n";
	auto scoped = RuntimeInstance::create(config);
	CHECK_RESULT(scoped);
	if (scoped.ok())
	{
		CHECK(!scoped.value()->loadLibrary(caller.string()).ok());
	}

	fs::copy_file(soPath("libb.so"), other / "libb.so");
	const auto other_manifest = other.parent_path() / "apex_manifest.pb";
	CHECK_RESULT(files.resolveModule("libb.so", system)); // no manifest
	std::ofstream(other_manifest, std::ios::binary) << manifest.SerializeAsString();
	CHECK_RESULT(files.resolveModule("libb.so", system)); // wrong module name
	manifest.set_name("org.example.other");
	std::ofstream(other_manifest, std::ios::binary) << manifest.SerializeAsString();
	auto ambiguous = files.resolveModule("libb.so", system);
	CHECK(!ambiguous.ok());
	if (!ambiguous.ok())
	{
		CHECK(ambiguous.error().message.find("multiple APEX providers for libb.so") != std::string::npos);
	}
	std::ofstream(other_manifest, std::ios::binary) << "\x3a\x08x";
	auto invalid = files.resolveModule("libb.so", system);
	CHECK(!invalid.ok());
	if (!invalid.ok())
	{
		CHECK(invalid.error().message.find("apex_manifest.pb") != std::string::npos);
	}
	files.addSearchPath(other.string());
	auto explicit_path = files.resolveModule("libb.so", system);
	CHECK_RESULT(explicit_path);
	if (explicit_path.ok())
	{
		CHECK(explicit_path.value() == (other / "libb.so").string());
	}
}

// Use the real VFS and loader with monitoring off. The mapped filename
// matches a dependency of libdlcaller, but the file declares libplug.so.
void checkMappedFilename(const std::filesystem::path &root, bool namespaced)
{
	namespace fs = std::filesystem;
	fs::create_directories(root / "first");
	fs::create_directories(root / "second");
	const auto mapped = root / "first/libb.so";
	fs::copy_file(soPath("libplug.so"), mapped);

	RuntimeMemory memory;
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(thunks);
	if (!thunks.ok()) return;
	vfs::VfsConfig mount;
	mount.host_roots = { root.string() };
	vfs::VirtualFileSystem files(memory, mount);
	loader::ModuleLoader modules(memory, *thunks.value(), nullptr, {});
	if (namespaced)
	{
		loader::LinkerConfig config;
		config.namespaces["default"].isolated = true;
		config.namespaces["default"].allowed_libraries = { "libb.so" };
		config.namespaces["default"].search_paths = { "/search" };
		auto &other = config.namespaces["other"];
		other.visible = true;
		other.search_paths = { "/second" };
		other.links.push_back({ "default", { "libb.so", "libplug.so" } });
		auto &indirect = config.namespaces["indirect"];
		indirect.visible = true;
		indirect.links.push_back({ "other", { "libplug.so" } });
		modules.setLinkerConfig(std::move(config), [&](std::string_view path, std::string *canonical) {
			return files.resolveHostExecutable(path, canonical);
		});
	}
	loader::DlOpenOptions probe;
	probe.no_load = true;
	const std::string query = namespaced ? "/search/libb.so" : mapped.string();
	if (namespaced)
	{
		fs::create_directories(root / "search");
		fs::copy_file(mapped, root / "search/libb.so");
	}
	const auto empty = modules.registry().size();
	CHECK(!modules.loadByName(query, nullptr, probe).ok());
	CHECK_EQ(modules.registry().size(), empty);
	if (namespaced) fs::remove(root / "search/libb.so");

	const auto loaded = modules.load(mapped.string());
	CHECK_RESULT(loaded);
	if (!loaded.ok()) return;
	const auto before = modules.registry().size();
	auto expect_handle = [&](std::string_view name, uint64_t expected, const loader::DlOpenOptions &options = {}) {
		auto opened = modules.loadByName(name, nullptr, options);
		CHECK_RESULT(opened);
		if (opened.ok()) CHECK_EQ(opened.value(), expected);
	};
	expect_handle("libb.so", loaded.value());
	expect_handle("libplug.so", loaded.value());
	expect_handle("libplug.so", loaded.value(), probe);
	expect_handle("libb.so", loaded.value(), probe);
	if (!namespaced) expect_handle(query, loaded.value(), probe);
	CHECK_EQ(modules.registry().size(), before);

	loader::DlOpenOptions force;
	force.force_load = true;
	CHECK(!modules.loadByName("libb.so", nullptr, force).ok());
	CHECK(!modules.loadByName("/absent/libb.so", nullptr).ok());
	if (!namespaced)
	{
		// Guest paths stay distinct even without an Android namespace configuration.
		const auto copy = root / "second/libb.so";
		fs::copy_file(mapped, copy);
		CHECK(!modules.loadByName(copy.string(), nullptr, probe).ok());
		const auto other = modules.loadByName(copy.string(), nullptr);
		CHECK_RESULT(other);
		if (!other.ok()) return;
		CHECK(other.value() != loaded.value());
		expect_handle(copy.string(), other.value(), probe);
		expect_handle("libplug.so", loaded.value());
		fs::remove(copy);
		CHECK(!modules.loadByName(copy.string(), nullptr, probe).ok());
		return;
	}

	// SONAME links do not re-export a second namespace's links.
	loader::DlOpenOptions indirect;
	indirect.namespace_handle = modules.exportedNamespace("indirect");
	CHECK(*indirect.namespace_handle != 0);
	CHECK(!modules.loadByName("libplug.so", nullptr, indirect).ok());

	// Both RTLD_NOLOAD and ordinary dlopen must find the directly exported
	// SONAME before looking at a private copy on disk.
	fs::copy_file(mapped, root / "second/libplug.so");
	loader::DlOpenOptions linked;
	linked.namespace_handle = modules.exportedNamespace("other");
	CHECK(*linked.namespace_handle != 0);
	linked.no_load = true;
	expect_handle("libplug.so", loaded.value(), linked);
	CHECK(!modules.loadByName("libb.so", nullptr, linked).ok());
	linked.no_load = false;
	expect_handle("libplug.so", loaded.value(), linked);
	CHECK_EQ(modules.registry().size(), before);

	// Host preloads can register files outside the namespace allowlist.
	// The filename lookup must still enforce the caller's library policy.
	const auto restricted = root / "first/libprivate.so";
	fs::copy_file(soPath("libplug.so"), restricted);
	const auto preload = modules.load(restricted.string());
	CHECK_RESULT(preload);
	CHECK(!modules.loadByName("libprivate.so", nullptr).ok());
	CHECK(!modules.loadByName("libprivate.so", nullptr, probe).ok());

	// A link exports SONAMEs only. A shared child sees the inherited file.
	CHECK(!modules.loadByName("libb.so", nullptr, linked).ok());
	auto monitor = observer::RunMonitor::create(root.string());
	CHECK(monitor != nullptr);
	if (!monitor) return;
	observer::LoadTrace denied(monitor.get(), 1, 1000, "libb.so");
	const auto missed = modules.loadByName("libb.so", nullptr, linked, &denied);
	CHECK(!missed.ok());
	if (missed.ok()) return;
	denied.finish(missed.error().code);
	const auto failure = monitor->summary().last_lookup;
	CHECK(failure.hidden_candidates > 0);
	CHECK_EQ(failure.links_checked, 1u);
	CHECK_EQ(failure.links_searched, 1u);
	loader::DlNamespaceOptions child;
	child.name = "child";
	child.type = 2; // ANDROID_NAMESPACE_TYPE_SHARED
	const auto created = modules.createNamespace(child, nullptr);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	loader::DlOpenOptions shared;
	shared.namespace_handle = created.value();
	expect_handle("libb.so", loaded.value(), shared);
	shared.no_load = true;
	observer::LoadTrace trace(monitor.get(), 1, 1000, "libb.so");
	const auto inherited = modules.loadByName("libb.so", nullptr, shared, &trace);
	CHECK_RESULT(inherited);
	if (inherited.ok()) CHECK_EQ(inherited.value(), loaded.value());
	trace.finish(inherited.ok() ? ErrorCode::Ok : inherited.error().code);
	CHECK_EQ(monitor->summary().last_lookup.scope_row, failure.scope_row);
	std::ifstream log(root / monitor->file());
	std::string row;
	bool inherited_file = false;
	while (std::getline(log, row))
	{
		CHECK(row.find("child") == std::string::npos);
		if (row.find("\tdlopen_owner\tregistered_file\tinherited\t") != std::string::npos)
			inherited_file = true;
	}
	CHECK(log.eof() && inherited_file);

	// Inheritance is a snapshot of modules, not of path spellings.
	const auto inherited_count = modules.registry().size();
	const auto old = root / "first/renamed.so";
	fs::rename(mapped, old);
	expect_handle("/first/renamed.so", loaded.value(), shared);
	fs::copy_file(old, mapped);
	CHECK(!modules.loadByName("/first/libb.so", nullptr, shared).ok());
	CHECK_EQ(modules.registry().size(), inherited_count);

	const auto dependent = modules.load(soPath("libdlcaller.so"));
	CHECK(!dependent.ok());
	if (!dependent.ok()) CHECK(dependent.error().message.find("dependency libb.so") != std::string::npos);

	// An invalid search candidate must report its own parse error.
	fs::create_directories(root / "search");
	std::ofstream(root / "search/libb.so") << "not an ELF";
	const auto invalid = modules.loadByName("libb.so", nullptr);
	CHECK(!invalid.ok());
	if (!invalid.ok()) CHECK(invalid.error().code == ErrorCode::InvalidArgument);
	fs::remove(root / "search/libb.so");
	// A resolved symlink outside the isolated search root is a denial,
	// even though the target file is already in the registry.
	fs::create_symlink("/first/libb.so", root / "search/libb.so");
	CHECK(!modules.loadByName("libb.so", nullptr).ok());
	CHECK(!modules.loadByName("libb.so", nullptr, probe).ok());
	fs::remove(root / "search/libb.so");

	const auto second = root / "second/libb.so";
	fs::copy_file(soPath("libplug.so"), second);
	const auto duplicate = modules.load(second.string());
	CHECK_RESULT(duplicate);
	if (!duplicate.ok()) return;
	CHECK(duplicate.value() != loaded.value());
	CHECK(!modules.loadByName("libb.so", nullptr).ok());
	expect_handle("libb.so", loaded.value(), shared); // inheritance is a snapshot
	const auto exact = modules.load(soPath("libb.so"));
	CHECK_RESULT(exact);
	if (exact.ok()) expect_handle("libb.so", exact.value());
}

void testNamespaces()
{
	namespace fs = std::filesystem;
	const auto libdl = fs::path(DUCKEMU_ROM_BOOTSTRAP) / "libdl.so";
	CHECK(fs::is_regular_file(libdl));
	if (!fs::is_regular_file(libdl)) return;
	std::string scratch = (fs::temp_directory_path() / "duckemu-dl-namespaces-XXXXXX").string();
	const char *directory = ::mkdtemp(scratch.data());
	CHECK(directory != nullptr);
	if (directory == nullptr)
	{
		return;
	}
	const fs::path root(directory);
	for (const auto &entry : { "system/lib64", "probe/lib64", "shared/lib64", "data/app/package/lib",
		"sandbox/system/lib64" })
	{
		fs::create_directories(root / entry);
	}
	fs::copy_file(soPath("libdlcaller.so"), root / "system/lib64/libdlcaller.so");
	fs::copy_file(libdl, root / "system/lib64/libdl.so");
	fs::copy_file(soPath("libb.so"), root / "system/lib64/libb.so");
	fs::copy_file(soPath("libvfsraw.so"), root / "system/lib64/libvfsraw.so");
	fs::copy_file(soPath("libvfsraw.so"), root / "data/app/package/lib/libvfsraw.so");
	fs::copy_file(soPath("libplug.so"), root / "probe/lib64/libplug.so");
	fs::create_symlink("/probe/lib64/libplug.so", root / "probe/lib64/libcanonical-alias.so");
	fs::create_symlink("/shared/lib64/libvfsraw.so", root / "probe/lib64/libalias.so");
	fs::copy_file(soPath("libplug.so"), root / "shared/lib64/libplug.so");
	fs::copy_file(soPath("libb.so"), root / "shared/lib64/libb.so");
	fs::copy_file(soPath("libvfsraw.so"), root / "shared/lib64/libvfsraw.so");
	fs::copy_file(soPath("libev.so"), root / "system/lib64/libev.so");
	fs::copy_file(soPath("libev.so"), root / "sandbox/system/lib64/libev.so");
	checkMappedFilename(root / "ordinary", false);
	checkMappedFilename(root / "namespaced", true);
	checkDefaultLibraryPath(root, false);
	checkDefaultLibraryPath(root, false, true);
	checkDefaultLibraryPath(root, true);
	checkVersionedLibraryPath(root);
	checkNamespaceConfig(root);
	checkHostModulePaths(root);
	checkLibraryDiscard(root);
	checkGuestLibraryLinks(root);
	checkPublicSystemLibraries(root / "system-public");
	checkPublicApexLibraries(root / "public");
	fs::remove_all(root);
}

} // namespace

int main(int argc, char** argv)
{
	const bool source_only = argc == 2 && std::string_view(argv[1]) == "--source-only";
	if (argc != 1 && !source_only) return 2;
	RuntimeConfig config;
	config.pid = 1000;
	config.tid = 1;
	// dlopen("libplug.so") resolves through the same search path DT_NEEDED
	// names use.
	config.library_search_paths = { DUCKEMU_SO_DIR };

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return test::finish("04d_dlopen");
	}
	RuntimeInstance &instance = *created.value();

	std::vector<observer::ModuleEvent> module_events;
	instance.addModuleListener(
		[&module_events](const observer::ModuleEvent &event) { module_events.push_back(event); });

	auto loaded = instance.loadLibrary(soPath("libdlcaller.so"));
	CHECK_RESULT(loaded);
	if (!loaded.ok())
	{
		return test::finish("04d_dlopen");
	}
	const uint64_t handle = loaded.value();
	CHECK_EQ(countLoads(module_events, "libplug.so"), 0u);

	auto load_plugin = instance.lookupSymbol(handle, "load_plugin");
	auto call_plugin_value = instance.lookupSymbol(handle, "call_plugin_value");
	auto lookup_missing = instance.lookupSymbol(handle, "lookup_missing");
	auto open_missing = instance.lookupSymbol(handle, "open_missing");
	auto reload = instance.lookupSymbol(handle, "reload_same_handle");
	CHECK_RESULT(load_plugin);
	CHECK_RESULT(call_plugin_value);
	CHECK_RESULT(lookup_missing);
	CHECK_RESULT(open_missing);
	CHECK_RESULT(reload);
	if (!load_plugin.ok() || !call_plugin_value.ok() || !lookup_missing.ok() || !open_missing.ok() ||
	    !reload.ok())
	{
		return test::finish("04d_dlopen");
	}

	// dlopen from guest code: one new module, handle non-null.
	CHECK_EQ(call(instance, load_plugin.value()), 1u);
	CHECK_EQ(countLoads(module_events, "libplug.so"), 1u);

	// The constructor ran before dlopen returned (through the nested call),
	// and the plugin's frame returned normally.
	CHECK_EQ(call(instance, call_plugin_value.value()), 42u);
	CHECK_EQ(call(instance, call_plugin_value.value()), 42u);

	// Closing the second reference must leave the first one callable.
	CHECK_EQ(call(instance, reload.value()), 1u);
	CHECK_EQ(countLoads(module_events, "libplug.so"), 1u);
	CHECK_EQ(call(instance, call_plugin_value.value()), 42u);

	// Failures report through NULL plus a one-shot dlerror message.
	CHECK_EQ(call(instance, lookup_missing.value()), 1u);
	CHECK_EQ(call(instance, open_missing.value()), 1u);

	// Nothing leaked into the module table: caller + its libb dependency + plugin
	// (plus the virtual ld-android.so module).
	size_t real_modules = 0;
	for (const auto &event : module_events)
	{
		if (event.kind == observer::ModuleEventKind::Load && event.detail != "virtual")
		{
			++real_modules;
		}
	}
	CHECK_EQ(real_modules, 3u);

	created.value().reset();
	testHandleLookupGraph();
	testUnsupportedLinkerEntry(false);
	testUnsupportedLinkerEntry(true);
	testLibraryLifetime();
	testDependencyLifetime(false);
	testDependencyLifetime(true);
	testHandleDependencyLookup(source_only);
	if (!source_only)
	{
		testFailedCfiPublication(false);
		testFailedCfiPublication(true);
	}
	if (!source_only) testNamespaces();
	return test::finish("04d_dlopen");
}
