// SPDX-License-Identifier: GPL-2.0-only
// TLS / DTV full semantics against the real ROM libc.
//
// Static half (new instance): a TLS module loaded in the startup graph, before
// linker_finalize_static_tls, gets a static slot. Bionic's pthread_create then
// copies its .tdata image from the guest TlsModules table into every new
// thread's block.
//
// Dynamic half (second instance): libc is loaded first, which finalizes static
// TLS; a TLS module loaded afterwards gets a DTV slot instead. The TLSDESC
// descriptor points at the dynamic resolver, and first access in each thread
// goes through libc's __tls_get_addr slow path. A second dynamic module loaded
// while a worker is parked bumps the generation, so the parked thread must
// grow its DTV on the next access.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <elf.h>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/loader/elf/elf_image.hpp"
#include "runtime/memory/region.hpp"
#include "support/test_harness.hpp"
#include "support/vfs_probe.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{

constexpr uint32_t kPid = 1000;
constexpr uint32_t kTid = 1;

std::string soPath(std::string_view name)
{
	return std::string(DUCKEMU_SO_DIR) + "/" + std::string(name);
}

std::string staticPath(std::string_view name)
{
	return std::string(DUCKEMU_SO_STATIC_DIR) + "/" + std::string(name);
}

std::string romLibc()
{
	return std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so";
}

uint64_t call(RuntimeInstance &instance, GuestVA entry, const std::array<uint64_t, 8> &args = {})
{
	auto result = instance.callFunction(entry, args);
	CHECK_RESULT(result);
	return result.ok() ? result.value().return_value : 0;
}

GuestVA symbol(RuntimeInstance &instance, uint64_t handle, const char *name)
{
	auto found = instance.lookupSymbol(handle, name);
	CHECK_RESULT(found);
	return found.ok() ? found.value() : GuestVA{};
}

bool waitForState(RuntimeInstance &instance, GuestVA state_fn, uint64_t expected)
{
	for (int attempt = 0; attempt < 2000; ++attempt)
	{
		if (call(instance, state_fn) == expected)
		{
			return true;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	return false;
}

void staticTlsScenario()
{
	RuntimeConfig config;
	config.pid = kPid;
	config.tid = kTid;
	// The fixture is addressed by absolute path; its DT_NEEDED libc.so has no
	// sibling in the static directory, so the ROM's real libc wins.
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64 };

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	RuntimeInstance &instance = *created.value();

	auto fixture = instance.loadLibrary(staticPath("libtlsdtv_static.so"));
	CHECK_RESULT(fixture);
	if (!fixture.ok())
	{
		std::printf("  static fixture error: %s\n", fixture.error().message.c_str());
		return;
	}
	const uint64_t handle = fixture.value();

	// libc's __init_static_tls copied the module image into the main thread's
	// final block; a bionic-created thread gets its own copy.
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 7u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_thread_probe")), 7009u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 7u);

	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_set"), { 11 }), 0u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_thread_probe")), 7009u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 11u);

	// dlsym(STT_TLS) returns the calling thread's copy.
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_dlsym_addr")), 0u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_dlsym_get")), 11u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_dlsym_set"), { 13 }), 0u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 13u);
}

void dynamicTlsScenario()
{
	RuntimeConfig config;
	config.pid = kPid;
	config.tid = kTid;
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };

	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	RuntimeInstance &instance = *created.value();

	// Loading libc finalizes static TLS before preinit runs.
	auto libc = instance.loadLibrary(romLibc());
	CHECK_RESULT(libc);
	if (!libc.ok())
	{
		std::printf("  libc error: %s\n", libc.error().message.c_str());
		return;
	}

	auto fixture = instance.loadLibrary(soPath("libtlsdtv.so"));
	CHECK_RESULT(fixture);
	if (!fixture.ok())
	{
		std::printf("  dynamic fixture error: %s\n", fixture.error().message.c_str());
		return;
	}
	const uint64_t handle = fixture.value();

	// First access in the main thread allocates its DTV block on demand.
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 7u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_set"), { 11 }), 0u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 11u);

	// A bionic-created thread starts from the module initializer and gets its
	// own dynamic block.
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_thread_probe")), 7009u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 11u);

	// dlsym(STT_TLS) resolves through this thread's DTV slot.
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_dlsym_addr")), 0u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_dlsym_get")), 11u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_dlsym_set"), { 13 }), 0u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 13u);
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_set"), { 11 }), 0u);

	// Park a worker, then load a second dynamic TLS module from the host. The
	// module registration bumps the generation; the worker's DTV is now stale.
	auto gate = instance.mapMemory(0x1000, PermReadWrite, "tls-dtv-gate");
	CHECK_RESULT(gate);
	if (!gate.ok())
	{
		return;
	}
	const uint32_t zero = 0;
	CHECK_RESULT(instance.writeMemory(gate.value(), &zero, sizeof(zero)));

	CHECK_EQ(call(instance, symbol(instance, handle, "start_gate_worker"), { gate.value().value() }), 0u);
	CHECK(waitForState(instance, symbol(instance, handle, "gate_worker_state"), 1));

	auto second = instance.loadLibrary(soPath("libtls.so"));
	CHECK_RESULT(second);
	if (!second.ok())
	{
		std::printf("  second TLS module error: %s\n", second.error().message.c_str());
		return;
	}

	CHECK_EQ(call(instance, symbol(instance, handle, "finish_gate_worker"), { gate.value().value() }), 0u);
	// The parked thread took the slow path and allocated the new module's
	// block lazily, seeing its initializer.
	CHECK(waitForState(instance, symbol(instance, handle, "gate_worker_state"), 2));
	CHECK_EQ(call(instance, symbol(instance, handle, "gate_worker_tls")), 7u);

	// Both dynamic modules are live with independent storage in the same
	// thread: libtlsdtv at 11, libtls at its initializer 7.
	CHECK_EQ(call(instance, symbol(instance, handle, "dtv_get")), 11u);
	CHECK_EQ(call(instance, symbol(instance, second.value(), "tls_get")), 7u);
}

void checkDescriptorRelease(RuntimeInstance &instance)
{
	const auto path = soPath("libtls.so");
	std::ifstream input(path, std::ios::binary);
	std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
	const auto image = loader::ElfImage::parse(std::move(bytes), path);
	CHECK_RESULT(image);
	if (!image.ok()) return;
	const auto &relocs = image.value().relocations();
	const auto descriptor = std::ranges::find(relocs, R_AARCH64_TLSDESC, &loader::ElfRelocation::type);
	CHECK(descriptor != relocs.end());
	if (descriptor == relocs.end()) return;

	const auto open = instance.lookupSymbol("dlopen");
	const auto close = instance.lookupSymbol("dlclose");
	CHECK_RESULT(open);
	CHECK_RESULT(close);
	test::VfsProbe probe(instance);
	if (!open.ok() || !close.ok() || !probe.initialize()) return;
	const auto name = probe.writePath("libtls.so");
	uint64_t previous_id = 0, previous_generation = 0;
	for (int round = 0; round < 3; ++round)
	{
		const auto handle = call(instance, open.value(), { name, 2 /* RTLD_NOW */ });
		const auto range = instance.moduleRange(handle);
		CHECK_RESULT(range);
		if (!range.ok()) return;

		// Only the live image contains the resolved descriptor. The second
		// word points outside PT_LOAD, into a loader-owned argument page.
		uint64_t argument = 0;
		const auto slot = range.value().base + descriptor->offset + sizeof(uint64_t);
		CHECK_RESULT(instance.readMemory(slot, &argument, sizeof(argument)));
		CHECK(argument != 0 && (argument < range.value().base.value() ||
			argument - range.value().base.value() >= range.value().span));
		struct { uint64_t generation, module_id, offset; } arg{};
		const auto read = instance.readMemory(GuestVA{ argument }, &arg, sizeof(arg));
		CHECK_RESULT(read);
		if (!read.ok()) return;
		CHECK(arg.module_id != 0);
		CHECK(arg.generation > previous_generation);
		if (round != 0) CHECK_EQ(arg.module_id, previous_id);
		if (round == 2)
		{
			// A stale argument must terminate the call before the guest can
			// interpret an error number as an offset from its thread pointer.
			const auto get = symbol(instance, handle, "tls_get");
			CHECK_EQ(call(instance, get), 7u);
			CHECK_RESULT(instance.writeMemory(GuestVA{ argument }, &previous_generation,
				sizeof(previous_generation)));
			const auto bad = instance.callFunction(get, {});
			CHECK(!bad.ok() && bad.error().code == ErrorCode::EmulationFault);
			CHECK(!instance.takesCalls());
			return;
		}
		previous_generation = arg.generation;
		previous_id = arg.module_id;
		CHECK_EQ(call(instance, close.value(), { handle }), 0u);
		CHECK(!instance.readMemory(GuestVA{ argument }, &arg, sizeof(arg)).ok());
	}
}

void reloadTlsScenario()
{
	RuntimeConfig config;
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	const auto libc = instance.loadLibrary(romLibc());
	CHECK_RESULT(libc);
	if (!libc.ok()) return;
	const auto fixture = instance.loadLibrary(soPath("libtlsdtv.so"));
	CHECK_RESULT(fixture);
	if (!fixture.ok()) return;

	// More rounds than the module table has slots. Only the fixture stays
	// resident; libtls.so must be opened and closed by the guest each time.
	constexpr uint32_t rounds = 96;
	const auto probe = symbol(instance, fixture.value(), "dtv_reload_probe");
	const auto result = static_cast<int32_t>(call(instance, probe, { rounds }));
	if (result > 0)
	{
		std::printf("  TLS reload failure in round %d, check %d\n", result / 100, result % 100);
	}
	CHECK_EQ(result, 0);
	if (result != 0) return;
	CHECK_EQ(call(instance, symbol(instance, fixture.value(), "dtv_get")), 11u);
	checkDescriptorRelease(instance);
}

} // namespace

int main()
{
	staticTlsScenario();
	dynamicTlsScenario();
	reloadTlsScenario();
	return test::finish("04n_tls_dtv");
}
