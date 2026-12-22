// SPDX-License-Identifier: GPL-2.0-only
// Link-time faults only. Every successful operation uses the real ARM64 CPU.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>

#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/vfs/file.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{
constexpr uint64_t page = kGuestPageSize;
constexpr GuestVA base{ kAnonymousArenaBase };
constexpr uint32_t absent = UINT32_MAX;

struct Fault
{
	unsigned at = 0;
	bool fail_undo = false;
	unsigned calls = 0;

	uc_err next()
	{
		if (++calls == at)
		{
			return UC_ERR_NOMEM;
		}
		return fail_undo && calls == at + 1 ? UC_ERR_ARG : UC_ERR_OK;
	}
};

Fault fault;
// The FlatView renderer may also request one pointer per mapped region.
// Only a capacity reservation requests more than the new region count.
size_t fail_reserve_above = 0;
}

extern "C"
{
uc_err __real_uc_mem_map_ptr(uc_engine *, uint64_t, uint64_t, uint32_t, void *);
uc_err __real_uc_mem_protect(uc_engine *, uint64_t, uint64_t, uint32_t);
uc_err __real_uc_mem_unmap(uc_engine *, uint64_t, uint64_t);
void *__real_g_try_malloc_n(size_t, size_t);

uc_err __wrap_uc_mem_map_ptr(uc_engine *uc, uint64_t a, uint64_t n, uint32_t perms, void *host)
{
	const auto err = fault.next();
	return err == UC_ERR_OK ? __real_uc_mem_map_ptr(uc, a, n, perms, host) : err;
}

uc_err __wrap_uc_mem_protect(uc_engine *uc, uint64_t a, uint64_t n, uint32_t perms)
{
	const auto err = fault.next();
	return err == UC_ERR_OK ? __real_uc_mem_protect(uc, a, n, perms) : err;
}

uc_err __wrap_uc_mem_unmap(uc_engine *uc, uint64_t a, uint64_t n)
{
	const auto err = fault.next();
	return err == UC_ERR_OK ? __real_uc_mem_unmap(uc, a, n) : err;
}

void *__wrap_g_try_malloc_n(size_t count, size_t size)
{
	if (fail_reserve_above && count > fail_reserve_above)
	{
		fail_reserve_above = 0;
		return nullptr;
	}
	return __real_g_try_malloc_n(count, size);
}
}

namespace
{
struct World
{
	RuntimeMemory memory;
	observer::EventBus bus;
	std::unique_ptr<UnicornBackend> backend;
	std::array<std::unique_ptr<UnicornEngine>, 2> engines;
	unsigned events = 0;

	World()
	{
		auto created = UnicornBackend::create(memory);
		CHECK_RESULT(created);
		if (!created.ok()) std::exit(1);
		backend = std::move(created).value();
		uint32_t tid = 0;
		for (auto &engine : engines)
		{
			auto cpu = backend->createEngine({}, {}, ++tid);
			CHECK_RESULT(cpu);
			if (!cpu.ok()) std::exit(1);
			engine = std::move(cpu).value();
		}
		memory.setMapObserver(backend.get());
		bus.addMemoryListener([this](const auto &) { ++events; });
		memory.setEventBus(&bus);
	}

	~World()
	{
		fault = {};
		memory.setMapObserver(nullptr);
		memory.setEventBus(nullptr);
		for (auto &engine : engines)
		{
			backend->destroyEngine(engine.get());
		}
		CHECK_EQ(backend->engineCount(), 0);
	}

	void checkPage(GuestVA va, uint32_t perms, uint32_t value)
	{
		CHECK(memory.isMapped(va) == (perms != absent));
		if (perms != absent)
		{
			CHECK_EQ(memory.permissionsAt(va), perms);
			auto got = memory.readU32(va);
			CHECK_RESULT(got);
			if (got.ok()) CHECK_EQ(got.value(), value);
		}
		for (auto &engine : engines)
		{
			uc_mem_region *regions = nullptr;
			uint32_t count = 0;
			CHECK_EQ(uc_mem_regions(engine->handle(), &regions, &count), UC_ERR_OK);
			for (uint64_t tag : { 0u, 1u, 2u })
			{
				const uint64_t address = taggedAlias(va.value(), tag);
				const bool mapped = perms != absent && (tag == 0 || inAnonymousArena(va.value()));
				unsigned found = 0;
				for (uint32_t i = 0; i < count; ++i)
				{
					if (address < regions[i].begin || address > regions[i].end) continue;
					++found;
					CHECK(regions[i].end >= address + page - 1);
					CHECK_EQ(regions[i].perms, perms);
					if (mapped)
					{
						uint32_t actual = 0;
						CHECK_EQ(uc_mem_read(engine->handle(), address, &actual, sizeof(actual)), UC_ERR_OK);
						CHECK_EQ(actual, value);
					}
				}
				CHECK_EQ(found, mapped ? 1 : 0);
			}
			if (regions) uc_free(regions);
		}
	}
};

enum class Op { Map, Protect, Unmap, Replace };

bool request(RuntimeMemory &memory, Op op, GuestVA start, uint64_t size)
{
	switch (op)
	{
	case Op::Map:
	case Op::Replace:
		return memory.mapFixed(start, size, PermReadWrite, "new", op == Op::Replace).ok();
	case Op::Protect:
		return memory.protect(start, size, PermRead).ok();
	case Op::Unmap:
		return memory.unmap(start, size).ok();
	}
	return false;
}

void singlePage(Op op, unsigned at)
{
	World world;
	const uint32_t marker = 0x12345678;
	if (op != Op::Map)
	{
		CHECK_RESULT(world.memory.mapFixed(base, page, PermReadWrite, "old", false));
		CHECK_RESULT(world.memory.write(base, &marker, sizeof(marker)));
	}
	world.events = 0;
	fault = { at };
	const bool ok = request(world.memory, op, base, page);
	CHECK(ok == (at == 0));
	CHECK_EQ(world.events, at == 0 ? 1 : 0);
	CHECK(!world.memory.mappingFailure());
	if (at != 0)
	{
		CHECK_EQ(fault.calls, 2 * at - 1);
		world.checkPage(base, op == Op::Map ? absent : PermReadWrite, marker);
		fault = {};
		CHECK(request(world.memory, op, base, page));
		CHECK_EQ(world.events, 1);
	}
	world.checkPage(base, op == Op::Unmap ? absent : op == Op::Protect ? PermRead : PermReadWrite,
		op == Op::Map ? 0 : marker);
}

void partialRange(Op op, unsigned at)
{
	World world;
	auto &memory = world.memory;
	CHECK_RESULT(memory.mapFixed(base, 2 * page, PermReadWrite, "left", false));
	CHECK_RESULT(memory.mapFixed(base + 2 * page, 2 * page, PermNone, "right", false));
	for (uint32_t i = 0; i < 4; ++i)
	{
		const uint32_t marker = i + 1;
		CHECK_RESULT(memory.write(base + i * page, &marker, sizeof(marker)));
	}
	world.events = 0;
	fault = { at };
	const bool ok = request(memory, op, base + page, 2 * page);
	CHECK(ok == (at == 0));
	CHECK_EQ(world.events, at == 0 ? 1 : 0);
	CHECK(!memory.mappingFailure());
	if (at != 0)
	{
		CHECK_EQ(fault.calls, 2 * at - 1);
		auto usage = memory.memoryUsage();
		CHECK_RESULT(usage);
		if (usage.ok()) CHECK_EQ(usage.value().region_count, 2);
	}
	for (uint32_t i = 0; i < 4; ++i)
	{
		const GuestVA va = base + i * page;
		const bool changed = at == 0 && (i == 1 || i == 2);
		const uint32_t old = i < 2 ? PermReadWrite : PermNone;
		const uint32_t updated = op == Op::Unmap ? absent : op == Op::Protect ? PermRead : PermReadWrite;
		const uint32_t perms = changed ? updated : old;
		world.checkPage(va, perms, changed && op == Op::Replace ? 0 : i + 1);
		if (perms != absent)
		{
			// Restoring identical bytes in an independent buffer would be wrong.
			const uint32_t next = i + 11;
			CHECK_RESULT(memory.write(va, &next, sizeof(next)));
			world.checkPage(va, perms, next);
		}
	}
}

void boundaryCases()
{
	World world;
	auto &memory = world.memory;
	const GuestVA left{ base.value() - page };
	CHECK_RESULT(memory.mapFixed(left, 2 * page, PermReadWrite, "edge", false));
	world.checkPage(left, PermReadWrite, 0);
	world.checkPage(base, PermReadWrite, 0);
	CHECK_RESULT(memory.mapFixed(base + 2 * page, page, PermRead, "end", false));
	world.events = 0;
	fault = {};
	CHECK(!memory.protect(base, 3 * page, PermNone).ok());
	CHECK(!memory.protect(base, UINT64_MAX, PermNone).ok());
	CHECK(!memory.unmap(base, UINT64_MAX).ok());
	CHECK(!memory.map(UINT64_MAX, PermRead, "overflow").ok());
	CHECK(!memory.mapFixed(base, page, PermRead, "bad-fd", true, false, PrivateFileMapping{ -1, 0 }).ok());
	CHECK_EQ(fault.calls, 0);
	CHECK_EQ(world.events, 0);
	fault = { 12 };
	CHECK(!memory.unmap(base, 3 * page).ok());
	CHECK(!memory.mappingFailure());
	world.checkPage(left, PermReadWrite, 0);
	world.checkPage(base, PermReadWrite, 0);
	world.checkPage(base + page, absent, 0);
	world.checkPage(base + 2 * page, PermRead, 0);
	CHECK_RESULT(memory.unmap(base, 3 * page));
	CHECK_EQ(world.events, 1);
	world.checkPage(left, PermReadWrite, 0);
	world.checkPage(base, absent, 0);
	world.checkPage(base + 2 * page, absent, 0);
}

void reserveFailures()
{
	World world;
	// Exhaust the actual address-index allocation, not an API wrapper.
	fail_reserve_above = 1;
	CHECK(!world.memory.mapFixed(base, page, PermRead, "reserve", false).ok());
	CHECK_EQ(fail_reserve_above, 0);
	CHECK(!world.memory.mappingFailure());
	world.checkPage(base, absent, 0);
	const GuestVA low{ 0x100000 };
	CHECK_RESULT(world.memory.mapFixed(low, 3 * page, PermReadWrite, "three", false));
	// split_region has now unmapped the parent when reserving for its
	// first slice fails. Checking only successful API calls misses this.
	fail_reserve_above = 1;
	CHECK(!world.memory.protect(low + page, page, PermRead).ok());
	CHECK_EQ(fail_reserve_above, 0);
	CHECK(world.memory.mappingFailure().has_value());
	CHECK_EQ(world.memory.permissionsAt(low + page), PermReadWrite);
	CHECK(!world.engines[0]->run(low, low + 4, 100000).ok());
}

void indexGrowth()
{
	World world;
	const GuestVA start{ 0x200000 };
	const uint32_t marker = 0xabcddcba;
	CHECK_RESULT(world.memory.mapFixed(start, page, PermReadWrite, "first", false));
	CHECK_RESULT(world.memory.write(start, &marker, sizeof(marker)));
	// Let the implementation choose its growth boundary. The old index
	// must remain usable when allocating the larger table fails.
	for (unsigned i = 1; i <= 128; ++i)
	{
		fail_reserve_above = i + 1;
		const auto next = start + i * page;
		auto mapped = world.memory.mapFixed(next, page, PermReadWrite, "growth", false);
		if (!mapped.ok())
		{
			CHECK_EQ(fail_reserve_above, 0);
			CHECK(!world.memory.mappingFailure());
			world.checkPage(start, PermReadWrite, marker);
			world.checkPage(next, absent, 0);
			CHECK_RESULT(world.memory.mapFixed(next, page, PermReadWrite, "retry", false));
			world.checkPage(next, PermReadWrite, 0);
			return;
		}
	}
	fail_reserve_above = 0;
	CHECK(false);
}

void savedFpState()
{
	World world;
	auto &source = *world.engines.front();
	auto &target = *world.engines.back();
	// llvm-mc -triple=aarch64 -mattr=+fullfp16. A half with bits 1 is
	// the smallest subnormal. Adding two of them distinguishes FZ16
	// from the ordinary FP flush flag without relying on host rounding.
	const uint32_t code[] = {
		0xd53b440a, 0xd53b442b, 0xd53b420c, // mrs x10,FPCR; x11,FPSR; x12,NZCV
		0xd53bd04d, 0xd53bd06e, 0x4e183fef, // mrs x13,TPIDR_EL0; x14,TPIDRRO_EL0; mov x15,v31.d[1]
		0x1ee12822, 0x0e023c49,             // fadd h2,h1,h1; umov w9,v2.h[0]
	};
	CHECK_RESULT(world.memory.mapFixed(base, page, PermReadExec, "fp-context", false));
	CHECK_RESULT(world.memory.write(base, code, sizeof(code)));
	constexpr uint32_t fz16 = 1u << 19, control = 0x01400000u, status = 0x08000015u;
	constexpr uint64_t tls = 0x1234567887654321ull;
	const uint64_t vector[] = { tls + 2, tls + 3 };
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_TPIDR_EL0, tls));
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_TPIDRRO_EL0, tls + 1));
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_NZCV, 0xb0000000u));
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_H1, 1));
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_FPCR, control | fz16));
	CHECK_EQ(uc_reg_write(source.handle(), UC_ARM64_REG_Q31, vector), UC_ERR_OK);
	// The scalar wrapper has room for eight bytes. Reject vector transfers
	// and verify through the subsequent context restore that Q31 is intact.
	CHECK(!source.readRegister(UC_ARM64_REG_Q31).ok());
	CHECK(!source.writeRegister(UC_ARM64_REG_Q31, 0).ok());
	uc_context *ctx = nullptr;
	CHECK_EQ(uc_context_alloc(source.handle(), &ctx), UC_ERR_OK);
	if (!ctx) return;
	CHECK_EQ(uc_context_save(source.handle(), ctx), UC_ERR_OK);
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_TPIDR_EL0, 0));
	CHECK_RESULT(source.writeRegister(UC_ARM64_REG_FPCR, control));
	auto run = [&](uint32_t expected_control) {
		CHECK_EQ(uc_context_restore(target.handle(), ctx), UC_ERR_OK);
		auto result = target.run(base, base + sizeof(code), 100000);
		CHECK_RESULT(result);
		if (!result.ok()) return;
		CHECK_EQ(result.value().err, UC_ERR_OK);
		const uint64_t expected[] = {
			expected_control & fz16 ? 0u : 2u, expected_control, status, 0xb0000000u, tls, tls + 1, vector[1]
		};
		for (int i = 0; i < 7; ++i)
		{
			auto reg = target.readRegister(UC_ARM64_REG_X9 + i);
			CHECK_RESULT(reg);
			if (reg.ok()) CHECK_EQ(reg.value(), expected[i]);
		}
	};
	// Editing the saved status must leave the saved control unchanged.
	CHECK_EQ(uc_context_reg_write(ctx, UC_ARM64_REG_FPSR, &status), UC_ERR_OK);
	run(control | fz16);
	for (uint32_t fpcr : { control, control | fz16 })
	{
		CHECK_EQ(uc_context_reg_write(ctx, UC_ARM64_REG_FPCR, &fpcr), UC_ERR_OK);
		run(fpcr);
	}
	CHECK_EQ(uc_context_free(ctx), UC_ERR_OK);
}

void faultSnapshots()
{
	World world;
	auto &cpu = *world.engines.front();
	auto &peer = *world.engines.back();
	const uint64_t address = base.value();
	CHECK_RESULT(world.memory.mapFixed(base, page, PermReadWrite, "data", false));
	CHECK_RESULT(world.memory.mapFixed(base + 2 * page, page, PermNone, "guard", false));
	uc_mem_region region{};
	bool mapped = true;
	for (uint64_t at : { address - 1, address, address + page - 1, address + page,
		address + 2 * page, address + 3 * page, UINT64_MAX })
	{
		CHECK_EQ(uc_mem_region_at(cpu.handle(), at, &region, &mapped), UC_ERR_OK);
		CHECK(mapped == world.memory.isMapped(GuestVA{ at }));
		if (mapped)
		{
			CHECK(region.begin <= at && region.end >= at);
			CHECK_EQ(region.perms, world.memory.permissionsAt(GuestVA{ at }));
		}
		else CHECK(!region.begin && !region.end && !region.perms);
	}
	CHECK_EQ(uc_mem_region_at(cpu.handle(), address, nullptr, &mapped), UC_ERR_ARG);
	CHECK_EQ(uc_mem_region_at(cpu.handle(), address, &region, nullptr), UC_ERR_ARG);

	const auto cross = cpu.inspectFault(UC_ERR_READ_UNMAPPED, address + page - 2, 4);
	CHECK(cross.mapping == MappingStatus::Unmapped);
	CHECK_EQ(cross.checked_address, address + page);
	CHECK(!cross.runtime_perms && !cross.backend_perms);
	CHECK(cpu.inspectFault(UC_ERR_READ_UNMAPPED, UINT64_MAX, 2).mapping == MappingStatus::Unavailable);
	CHECK(cpu.inspectFault(UC_ERR_READ_UNMAPPED, address, 0).mapping == MappingStatus::Unavailable);
	CHECK(cpu.inspectFault(UC_ERR_READ_UNMAPPED, taggedAlias(address, 3), 4).mapping == MappingStatus::Unavailable);
	const auto guard = cpu.inspectFault(UC_ERR_READ_PROT, address + page * 2, 8);
	CHECK(guard.mapping == MappingStatus::AccessDenied && guard.runtime_perms == 0 && guard.backend_perms == 0);
	for (uint64_t tag : { 0u, 1u, 2u })
	{
		const auto valid = cpu.inspectFault(UC_ERR_READ_UNMAPPED, taggedAlias(address, tag), 8);
		CHECK(valid.mapping == MappingStatus::Consistent && valid.mirror == MirrorCheck::Match);
	}

	// Deliberately diverge one engine and one alias only. Diagnostics must
	// leave both CPUs unchanged, including the unrelated discrepancy.
	const auto alias = taggedAlias(address, 2);
	CHECK_EQ(uc_mem_protect(cpu.handle(), alias, page, UC_PROT_READ), UC_ERR_OK);
	auto mismatch = cpu.inspectFault(UC_ERR_WRITE_PROT, alias, 8);
	CHECK(mismatch.mapping == MappingStatus::PermissionMismatch);
	CHECK(mismatch.runtime_perms == PermReadWrite && mismatch.backend_perms == PermRead);
	CHECK(cpu.inspectFault(UC_ERR_READ_UNMAPPED, address, 4).mirror == MirrorCheck::Mismatch);
	CHECK(peer.inspectFault(UC_ERR_READ_UNMAPPED, alias, 4).mirror == MirrorCheck::Match);
	CHECK_EQ(uc_mem_unmap(cpu.handle(), alias, page), UC_ERR_OK);
	CHECK(cpu.inspectFault(UC_ERR_READ_UNMAPPED, alias, 4).mapping == MappingStatus::BackendMissing);
	CHECK_EQ(uc_mem_map(cpu.handle(), address + page, page, UC_PROT_READ), UC_ERR_OK);
	CHECK(cpu.inspectFault(UC_ERR_WRITE_PROT, address + page, 4).mapping == MappingStatus::RuntimeMissing);
	CHECK(!world.memory.isMapped(base + page));
	CHECK(!cpu.verifyAddressSpace(world.memory).ok());
	CHECK_RESULT(peer.verifyAddressSpace(world.memory));
}

void terminalAccess()
{
	World world;
	auto &cpu = *world.engines.front();
	const GuestVA entry = base + 2 * page;
	const uint32_t code[] = { 0xf9400020, 0xf9000020, 0xd503201f }; // ldr x0,[x1]; str x0,[x1]; nop
	CHECK_RESULT(world.memory.mapFixed(entry, page, PermReadExec, "code", false));
	CHECK_RESULT(world.memory.write(entry, code, sizeof(code)));
	CHECK_RESULT(cpu.writeRegister(UC_ARM64_REG_X1, base.value()));
	auto check = [&](GuestVA pc, uc_err expected, MappingStatus mapping, uint64_t address = base.value()) {
		auto run = cpu.run(pc, pc + 4, 100000);
		CHECK_RESULT(run);
		if (!run.ok()) return;
		CHECK_EQ(run.value().err, expected);
		const auto &access = run.value().fault;
		CHECK(access.has_value());
		if (!access) return;
		CHECK_EQ(access->address, address);
		CHECK_EQ(access->checked_address, address);
		CHECK_EQ(access->pc, pc.value());
		CHECK_EQ(access->error, static_cast<uint32_t>(expected));
		CHECK(access->mapping == mapping);
		CHECK(access->mirror == MirrorCheck::NotRun);
	};
	check(entry, UC_ERR_READ_UNMAPPED, MappingStatus::Unmapped);
	check(entry + 4, UC_ERR_WRITE_UNMAPPED, MappingStatus::Unmapped);
	check(base, UC_ERR_FETCH_UNMAPPED, MappingStatus::Unmapped);
	CHECK_RESULT(world.memory.mapFixed(base, page, PermNone, "protected", false));
	check(entry, UC_ERR_READ_PROT, MappingStatus::AccessDenied);
	check(entry + 4, UC_ERR_WRITE_PROT, MappingStatus::AccessDenied);
	check(base, UC_ERR_FETCH_PROT, MappingStatus::AccessDenied);
	// An unaligned 64-bit operand can result in several backend accesses.
	// Preserve the first failing subaccess, including when the store splits.
	CHECK_RESULT(world.memory.protect(base, page, PermReadWrite));
	const uint64_t edge = base.value() + page;
	CHECK_RESULT(cpu.writeRegister(UC_ARM64_REG_X1, edge - 4));
	check(entry, UC_ERR_READ_UNMAPPED, MappingStatus::Unmapped, edge);
	check(entry + 4, UC_ERR_WRITE_UNMAPPED, MappingStatus::Unmapped, edge);
	CHECK_RESULT(world.memory.mapFixed(base + page, page, PermNone, "guard", false));
	check(entry, UC_ERR_READ_PROT, MappingStatus::AccessDenied, edge);
	check(entry + 4, UC_ERR_WRITE_PROT, MappingStatus::AccessDenied, edge);
	auto clean = cpu.run(entry + 8, entry + 12, 100000);
	CHECK_RESULT(clean);
	if (clean.ok()) CHECK(clean.value().err == UC_ERR_OK && !clean.value().fault);
}

void repeatedReadPermissions()
{
	World world;
	auto &memory = world.memory;
	auto &cpu = *world.engines.front();
	// Keep the code fetch and operand in different TLB slots, so a stale
	// read translation cannot be hidden behind instruction-fetch eviction.
	const GuestVA entry = base + 3 * page;
	const uint32_t load = 0xf9400020; // ldr x0,[x1]
	CHECK_RESULT(memory.mapFixed(entry, page, PermReadExec, "code", false));
	CHECK_RESULT(memory.write(entry, &load, sizeof(load)));
	CHECK_RESULT(memory.mapFixed(base, page, PermRead, "target", false));
	CHECK_RESULT(cpu.writeRegister(UC_ARM64_REG_X1, base.value()));
	const auto repeat = [&](uc_err expected) {
		for (int attempt = 0; attempt < 5; ++attempt)
		{
			auto run = cpu.run(entry, entry + 4, 100000);
			CHECK_RESULT(run);
			if (run.ok()) CHECK_EQ(run.value().err, expected);
		}
	};
	repeat(UC_ERR_OK);
	CHECK_RESULT(memory.protect(base, page, PermNone));
	repeat(UC_ERR_READ_PROT);
	CHECK_RESULT(memory.protect(base, page, PermWrite));
	repeat(UC_ERR_READ_PROT);
	CHECK_RESULT(memory.protect(base, page, PermReadWrite));
	repeat(UC_ERR_OK);
}

void filePageGuards()
{
	World world;
	auto &memory = world.memory;
	const auto edge = base + page;
	auto bytes = std::make_shared<std::vector<uint8_t>>(page + 1, 42);
	auto file = std::make_shared<vfs::StaticFile>("/short", bytes);
	auto source = std::make_shared<MappedFile>("/short", 1, 2, file, bytes->size());
	CHECK_RESULT(memory.mapFixed(base, 2 * page, PermReadExec, "file", false, false,
		std::nullopt, AnonNameState::File, {}, {source, page}));
	const auto verify = [&] {
		CHECK(memory.isMapped(edge));
		CHECK_EQ(memory.permissionsAt(edge), PermReadExec);
		CHECK(!memory.readU32(edge).ok());
		for (const auto &engine : world.engines)
		{
			CHECK_RESULT(engine->verifyAddressSpace(memory));
			for (unsigned tag : {0u, 1u, 2u})
			{
				const auto at = taggedAlias(edge.value(), tag);
				auto crossed = engine->inspectFault(UC_ERR_READ_PROT, at - 4, 8);
				CHECK(crossed.mapping == MappingStatus::AccessDenied);
				CHECK_EQ(crossed.checked_address, at);
				CHECK(crossed.runtime_perms == PermReadExec && crossed.backend_perms == PermNone);
				auto fetch = engine->run(GuestVA{at}, GuestVA{at + 4}, 100000);
				CHECK_RESULT(fetch);
				if (fetch.ok()) CHECK_EQ(fetch.value().err, UC_ERR_FETCH_PROT);
			}
		}
	};
	verify();
	// A change that fails after replacing the original slices must restore
	// both the valid page and the guard, including the two tag aliases.
	fault = { 7 };
	CHECK(!memory.mapFixed(base, 2 * page, PermReadWrite, "replacement", true).ok());
	fault = {};
	CHECK(!memory.mappingFailure());
	verify();
	CHECK_RESULT(memory.protect(base, page, PermRead));
	auto part = memory.regionAt(edge);
	CHECK(part && part->mapped_file.offset == 2 * page);
	RuntimeMemory child;
	CHECK_RESULT(child.copyFrom(memory, RuntimeMemory::CopyMode::Fork));
	CHECK_RESULT(memory.restoreSnapshot(child.snapshot()));
	verify();
	CHECK_RESULT(memory.mapFixed(edge, page, PermReadWrite, "replacement", true));
	world.checkPage(edge, PermReadWrite, 0);
}

void executableRollback()
{
	World world;
	const uint32_t mov = 0xd2800540; // MOV X0,#42
	CHECK_RESULT(world.memory.mapFixed(base, page, PermReadExec, "code", false));
	CHECK_RESULT(world.memory.write(base, &mov, sizeof(mov)));
	fault = { 6 };
	CHECK(!world.memory.protect(base, page, PermReadWrite).ok());
	CHECK(!world.memory.mappingFailure());
	for (auto &engine : world.engines)
	{
		for (unsigned tag : { 0u, 1u, 2u })
		{
			const GuestVA entry{ taggedAlias(base.value(), tag) };
			CHECK_RESULT(engine->writeRegister(UC_ARM64_REG_X0, 0));
			auto run = engine->run(entry, entry + sizeof(mov), 100000);
			CHECK_RESULT(run);
			if (run.ok()) CHECK_EQ(run.value().err, UC_ERR_OK);
			auto reg = engine->readRegister(UC_ARM64_REG_X0);
			CHECK_RESULT(reg);
			if (reg.ok()) CHECK_EQ(reg.value(), 42);
		}
	}
}

void rollbackFailure()
{
	World world;
	// SVC #0 followed by MOV X0,#42. A stop must prevent that second
	// instruction even if the syscall handler itself ignores the error.
	const GuestVA code{ 0x100000 };
	const uint32_t program[] = { 0xd4000001, 0xd2800540 };
	CHECK_RESULT(world.memory.mapFixed(code, page, PermReadExec, "code", false));
	CHECK_RESULT(world.memory.write(code, program, sizeof(program)));
	world.events = 0;
	auto &cpu = *world.engines[0];
	CHECK_RESULT(cpu.writeRegister(UC_ARM64_REG_X0, 7));
	cpu.setSvcTrapHandler([&](uc_engine *, uint32_t) {
		fault = { 5, true };
		auto result = world.memory.mapFixed(base, page, PermReadWrite, "failed", false);
		CHECK(!result.ok());
	});
	auto outcome = cpu.run(code, code + sizeof(program), 100000);
	CHECK(!outcome.ok());
	auto reg = cpu.readRegister(UC_ARM64_REG_X0);
	CHECK_RESULT(reg);
	if (reg.ok()) CHECK_EQ(reg.value(), 7);
	const auto &failure = world.memory.mappingFailure();
	CHECK(failure.has_value());
	if (!failure) return;
	CHECK(failure->message.find("uc_mem_map_ptr") != std::string::npos);
	CHECK(failure->message.find(uc_strerror(UC_ERR_NOMEM)) != std::string::npos);
	CHECK(failure->message.find("rollback failed: uc_mem_unmap") != std::string::npos);
	CHECK(failure->message.find(uc_strerror(UC_ERR_ARG)) != std::string::npos);
	if (!outcome.ok()) CHECK_TEXT(outcome.error().message, failure->message);
	CHECK(!world.memory.isMapped(base));
	CHECK(!world.memory.protect(code, page, PermRead).ok());
	CHECK(!world.memory.unmap(code, page).ok());
	CHECK(!world.memory.map(page, PermReadWrite, "blocked").ok());
	CHECK(!world.backend->createEngine({}, {}, 3).ok());
	for (auto &engine : world.engines)
	{
		auto blocked = engine->run(code + 4, code + sizeof(program), 100000);
		CHECK(!blocked.ok());
		if (!blocked.ok()) CHECK_TEXT(blocked.error().message, failure->message);
	}
	CHECK_EQ(world.events, 0);
}
} // namespace

int main()
{
	for (Op op : { Op::Map, Op::Protect, Op::Unmap })
	{
		for (unsigned at = 0; at <= 6; ++at) singlePage(op, at);
	}
	for (Op op : { Op::Protect, Op::Unmap, Op::Replace })
	{
		const unsigned calls = op == Op::Replace ? 18 : 12;
		for (unsigned at = 0; at <= calls; ++at) partialRange(op, at);
	}
	savedFpState();
	faultSnapshots();
	terminalAccess();
	repeatedReadPermissions();
	filePageGuards();
	boundaryCases();
	reserveFailures();
	indexGrowth();
	executableRollback();
	rollbackFailure();
	return test::finish("mapping_transaction_test");
}
