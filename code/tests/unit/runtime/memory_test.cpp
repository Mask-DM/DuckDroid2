// SPDX-License-Identifier: GPL-2.0-only
// Unit tests for the M1 MemoryManager: region table, split/merge behaviour,
// MAP_FIXED replacement, cross-region access and brk.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <memory>
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>

#include <unicorn/unicorn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "common/log/logger.hpp"
#include <cstring>

#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/vfs/file.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

constexpr uint32_t kMovX0_42 = 0xd2800540;
constexpr uint32_t kNop = 0xd503201f;
// Same SVC #0 encoding as integration/04c_bionic.cpp.
constexpr uint32_t kSvc0 = 0xd4000001;

void runMemoryTests() {
    RuntimeMemory memory;

    // --- mapFixed + host access ---
    auto three = memory.mapFixed(GuestVA{0x100000}, 3 * kGuestPageSize,
                                 PermReadWrite, "three", false);
    CHECK_RESULT(three);
    if (!three.ok()) {
        return;
    }
    CHECK_EQ(three.value().value(), 0x100000);

    const uint64_t value = 0x1122334455667788ULL;
    CHECK_RESULT(memory.write(GuestVA{0x100000}, &value, sizeof(value)));
    uint64_t readback = 0;
    CHECK_RESULT(memory.read(GuestVA{0x100000}, &readback, sizeof(readback)));
    CHECK_EQ(readback, value);

    // --- protect splits the region, perms are per subrange ---
    CHECK_RESULT(memory.protect(GuestVA{0x101000}, kGuestPageSize, PermRead));
    CHECK_EQ(memory.permissionsAt(GuestVA{0x100800}), PermReadWrite);
    CHECK_EQ(memory.permissionsAt(GuestVA{0x101000}), PermRead);
    CHECK_EQ(memory.permissionsAt(GuestVA{0x102000}), PermReadWrite);

    // Host writes bypass guest permissions (the host is trusted).
    CHECK_RESULT(memory.write(GuestVA{0x101000}, &value, sizeof(value)));

    // --- unmap a middle page ---
    CHECK_RESULT(memory.unmap(GuestVA{0x101000}, kGuestPageSize));
    CHECK(!memory.isMapped(GuestVA{0x101000}));
    uint64_t scratch = 0;
    CHECK(!memory.read(GuestVA{0x101000}, &scratch, sizeof(scratch)).ok());
    CHECK_EQ(memory.permissionsAt(GuestVA{0x100000}), PermReadWrite);
    CHECK_EQ(memory.permissionsAt(GuestVA{0x102000}), PermReadWrite);

    // --- MAP_FIXED replacement of [0x100000, 0x102000) ---
    auto replaced = memory.mapFixed(GuestVA{0x100000}, 2 * kGuestPageSize,
                                    PermRead, "replaced", true);
    CHECK_RESULT(replaced);
    CHECK_EQ(memory.permissionsAt(GuestVA{0x100000}), PermRead);
    CHECK_EQ(memory.permissionsAt(GuestVA{0x101000}), PermRead);
    CHECK_EQ(memory.permissionsAt(GuestVA{0x102000}), PermReadWrite);

    // Fresh anonymous backing: old contents are gone.
    readback = 0;
    CHECK_RESULT(memory.read(GuestVA{0x100000}, &readback, sizeof(readback)));
    CHECK_EQ(readback, 0);

    // --- one access spanning two adjacent regions ---
    CHECK_RESULT(memory.mapFixed(GuestVA{0x200000}, kGuestPageSize,
                                 PermReadWrite, "left", false));
    CHECK_RESULT(memory.mapFixed(GuestVA{0x201000}, kGuestPageSize,
                                 PermReadWrite, "right", false));

    uint8_t span[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    CHECK_RESULT(memory.write(GuestVA{0x200FF8}, span, sizeof(span)));
    uint8_t span_read[16] = {};
    CHECK_RESULT(memory.read(GuestVA{0x200FF8}, span_read, sizeof(span_read)));
    CHECK_EQ(std::memcmp(span, span_read, sizeof(span)), 0);

    // --- MAP_FIXED without replace must refuse an occupied range ---
    auto conflict = memory.mapFixed(GuestVA{0x200000}, kGuestPageSize,
                                    PermReadWrite, "conflict", false);
    CHECK(!conflict.ok());

    // --- unmap of a whole region frees it ---
    CHECK_RESULT(memory.unmap(GuestVA{0x200000}, kGuestPageSize));
    CHECK(!memory.isMapped(GuestVA{0x200000}));
    CHECK(memory.isMapped(GuestVA{0x201000}));

    // --- brk ---
    auto brk_start = memory.brk(GuestVA{0});
    CHECK_RESULT(brk_start);
    CHECK_EQ(brk_start.value().value(), 0x30000000);
    CHECK(!memory.isMapped(brk_start.value()));
    auto brk_new = memory.brk(GuestVA{0x30000100});
    CHECK_RESULT(brk_new);
    CHECK_EQ(brk_new.value().value(), 0x30000100);
    // Out-of-range brk returns the old break.
    auto brk_bad = memory.brk(GuestVA{0x90000000});
    CHECK_RESULT(brk_bad);
    CHECK_EQ(brk_bad.value().value(), 0x30000100);

    const auto heap = memory.regionAt(brk_start.value());
    CHECK(heap.has_value());
    if (!heap) return;
    CHECK_EQ(heap->size, kGuestPageSize);
    auto expectBreak = [&](uint64_t requested, uint64_t expected) {
        const auto result = memory.brk(GuestVA{requested});
        CHECK_RESULT(result);
        if (result.ok()) CHECK_EQ(result.value().value(), expected);
    };
    const auto start = brk_start.value();
    const auto second = start + kGuestPageSize;
    const uint64_t limit = start.value() + (1u << 20);
    // A sub-page move retains the partial page. A released full page
    // disappears and is zero-filled when the heap grows over it again.
    expectBreak(second.value() + 16, second.value() + 16);
    CHECK_RESULT(memory.write(start + 32, &value, sizeof(value)));
    CHECK_RESULT(memory.write(second, &value, sizeof(value)));
    expectBreak(start.value() + 1, start.value() + 1);
    CHECK(!memory.isMapped(second));
    expectBreak(second.value() + 16, second.value() + 16);
    CHECK_RESULT(memory.read(start + 32, &readback, sizeof(readback)));
    CHECK_EQ(readback, value);
    CHECK_RESULT(memory.read(second, &readback, sizeof(readback)));
    CHECK_EQ(readback, 0);
    expectBreak(start.value(), start.value());
    CHECK(!memory.isMapped(start));
    // Overlapping guest mappings must survive an unsuccessful growth.
    CHECK_RESULT(memory.mapFixed(second, kGuestPageSize, PermRead, "collision", false));
    expectBreak(second.value() + 1, start.value());
    CHECK(!memory.isMapped(start));
    CHECK_EQ(memory.permissionsAt(second), PermRead);
    CHECK_RESULT(memory.unmap(second, kGuestPageSize));
    expectBreak(limit, limit);
    expectBreak(limit + 1, limit);
    expectBreak(start.value() - 1, limit);
    expectBreak(start.value(), start.value());
    expectBreak(0, start.value());

    auto oversized = memory.mapAnonymous(GuestVA{0}, kAnonymousArenaSize + 1,
                                         PermReadWrite, "oversized", true);
    CHECK(!oversized.ok() && oversized.error().code == ErrorCode::OutOfMemory);
    CHECK(!memory.isMapped(GuestVA{kAnonymousArenaBase}));
}

// Observe actual fault logs, including self-generated instructions absent from
// any ELF file. A page-edge case must retain the available preceding bytes.
void runFaultCodeSnapshots() {
    RuntimeMemory memory;
    unsigned device_reads = 0;
    auto created = UnicornEngine::create();
    CHECK_RESULT(created);
    if (!created.ok()) { return; }
    auto& engine = *created.value();
    constexpr uint64_t base = 0x180000;
    CHECK_RESULT(memory.mapFixed(GuestVA{base}, 2 * kGuestPageSize, PermAll, "fault-ram", false));
    CHECK_RESULT(engine.mapAddressSpace(memory));
    const uint64_t device = base + 2 * kGuestPageSize;
    CHECK_EQ(uc_mmio_map(engine.handle(), device, kGuestPageSize,
        [](uc_engine*, uint64_t, unsigned, void* context) -> uint64_t {
            ++*static_cast<unsigned*>(context);
            return 0;
        }, &device_reads, nullptr, nullptr), UC_ERR_OK);
    // NOP, NOP, LDR x9,[x8,#24]; x8=0 reproduces a read-unmapped at0x18.
    const uint32_t code[] = { kNop, kNop, 0xf9400d09 };
    CHECK_EQ(uc_mem_write(engine.handle(), base, code, sizeof(code)), UC_ERR_OK);
    constexpr uint64_t data_base = base + kGuestPageSize;
    constexpr uint64_t page_tail = data_base + kGuestPageSize - 16;
    const uint8_t marker[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    CHECK_EQ(uc_mem_write(engine.handle(), page_tail, marker, sizeof(marker)), UC_ERR_OK);
    CHECK_EQ(uc_mem_write(engine.handle(), data_base, marker, sizeof(marker)), UC_ERR_OK);
    const uint64_t high_register = 0xfedcba9876543210ULL;
    for (int index = 0; index <= 28; ++index) {
        CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_X0 + index, high_register));
    }
    CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_X0, page_tail));
    CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_X21, data_base));
    CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_X22, device));
    CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_X8, 0));
    CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_LR, base + 8));
    CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_SP, page_tail));
    FILE* capture = std::tmpfile();
    CHECK(capture != nullptr);
    if (capture == nullptr) { return; }
    std::fflush(stderr);
    const int saved_stderr = dup(fileno(stderr));
    CHECK(saved_stderr >= 0);
    if (saved_stderr < 0) { std::fclose(capture); return; }
    const auto prior_level = log::level();
    log::set_level(log::Level::Error);
    const int redirected = dup2(fileno(capture), fileno(stderr));
    CHECK(redirected >= 0);
    if (redirected >= 0) {
        auto run = engine.run(GuestVA{base}, {}, 1000000);
        CHECK_RESULT(run);
        if (run.ok()) { CHECK_EQ(run.value().err, UC_ERR_READ_UNMAPPED); }
        // Diagnostics must not modify the original bytes or registers.
        uint8_t observed[16] = {};
        CHECK_EQ(uc_mem_read(engine.handle(), page_tail, observed, sizeof(observed)), UC_ERR_OK);
        CHECK_EQ(std::memcmp(observed, marker, sizeof(marker)), 0);
        auto x0 = engine.readRegister(UC_ARM64_REG_X0);
        CHECK_RESULT(x0);
        if (x0.ok()) { CHECK_EQ(x0.value(), page_tail); }
        CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_SP, data_base));
        CHECK_RESULT(engine.writeRegister(UC_ARM64_REG_LR, device + 8));
        // Fetching unmapped code must report unavailable bytes, not reuse the
        // successful snapshot of the previous fault or underflow an address.
        auto fetch = engine.run(GuestVA{0x18}, {}, 1000000);
        CHECK_RESULT(fetch);
        if (fetch.ok()) { CHECK_EQ(fetch.value().err, UC_ERR_FETCH_UNMAPPED); }
    }
    std::fflush(stderr);
    CHECK(dup2(saved_stderr, fileno(stderr)) >= 0);
    close(saved_stderr);
    log::set_level(prior_level);
    std::rewind(capture);
    std::string output;
    char chunk[1024];
    while (const size_t count = std::fread(chunk, 1, sizeof(chunk), capture)) {
        output.append(chunk, count);
    }
    std::fclose(capture);
    CHECK_EQ(device_reads, 0);
    CHECK(output.find("data_at_x22: address=0x182000 size=32 bytes=<unavailable:") != std::string::npos);
    CHECK(output.find("address=0x18 size=8 pc=0x180008") != std::string::npos);
    CHECK(output.find("x28=0xfedcba9876543210") != std::string::npos);
    CHECK(output.find("code_before_pc: address=0x180000 size=8 bytes=1f2003d51f2003d5") != std::string::npos);
    CHECK(output.find("code_before_lr: address=0x180000 size=8 bytes=1f2003d51f2003d5") != std::string::npos);
    CHECK(output.find("code_before_pc: address=0x0 size=24 bytes=<unavailable:") != std::string::npos);
    CHECK(output.find("data_at_x0: address=0x181ff0 size=16 bytes=0123456789abcdeffedcba9876543210") != std::string::npos);
    CHECK(output.find("data_at_x21: address=0x181000 size=32 bytes=0123456789abcdeffedcba987654321000000000000000000000000000000000") != std::string::npos);
    CHECK(output.find("data_at_x8: address=0x0 size=32 bytes=<unavailable:") != std::string::npos);
    CHECK(output.find("data_at_x28: address=0xfedcba9876543210 size=32 bytes=<unavailable:") != std::string::npos);
    CHECK(output.find("data_at_sp: address=0x181ff0 size=16 bytes=0123456789abcdeffedcba9876543210") != std::string::npos);
    CHECK(output.find("data_at_sp: address=0x181000 size=256 bytes=0123456789abcdeffedcba9876543210") != std::string::npos);
}

// Traverse enough independent basic blocks to recycle a bounded TCG cache.
// Known ARM64 arithmetic checks both the first translation and a second pass.
void runTranslationCacheBudget() {
    auto created = UnicornEngine::create();
    CHECK_RESULT(created);
    if (!created.ok()) {
        return;
    }
    auto engine = std::move(created).value();
    uint32_t cache_bytes = 0;
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
    CHECK_EQ(uc_ctl_get_tcg_buffer_size(engine->handle(), &cache_bytes), UC_ERR_OK);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    CHECK_EQ(cache_bytes, 32u * 1024u * 1024u);
    constexpr uint64_t base = 0x100000;
    constexpr size_t blocks = 524288;
    constexpr size_t bytes = blocks * 2 * sizeof(uint32_t);
    std::vector<uint32_t> program(blocks * 2);
    for (size_t index = 0; index < blocks; ++index) {
        program[index * 2] = 0x91000400;     // add x0, x0, #1
        program[index * 2 + 1] = 0x14000001; // b next
    }
    const uc_err mapped = uc_mem_map(engine->handle(), base, bytes, UC_PROT_ALL);
    CHECK_EQ(mapped, UC_ERR_OK);
    if (mapped != UC_ERR_OK) {
        return;
    }
    CHECK_EQ(uc_mem_write(engine->handle(), base, program.data(), bytes), UC_ERR_OK);
    for (unsigned pass = 0; pass < 2; ++pass) {
        CHECK_RESULT(engine->writeRegister(UC_ARM64_REG_X0, 0));
        // This finite translation-cache check measures correctness, not throughput.
        // CTest bounds the entire process even on an instrumented host.
        auto outcome = engine->run(GuestVA{base}, GuestVA{base + bytes}, 0);
        CHECK_RESULT(outcome);
        if (!outcome.ok()) {
            return;
        }
        CHECK_EQ(outcome.value().err, UC_ERR_OK);
        CHECK_EQ(outcome.value().pc, base + bytes);
        auto value = engine->readRegister(UC_ARM64_REG_X0);
        CHECK_RESULT(value);
        if (value.ok()) {
            CHECK_EQ(value.value(), blocks);
            std::printf("  translation cache %u bytes, pass %u: x0=%llu\n",
                        cache_bytes, pass + 1, static_cast<unsigned long long>(value.value()));
        }
    }
}

void runDiscardPages() {
    constexpr uint64_t base = 0x100000;
    constexpr size_t page_count = 4096;
    constexpr size_t bytes = page_count * kGuestPageSize;
    RuntimeMemory memory;
    auto mapped = memory.mapFixed(GuestVA{base}, bytes, PermReadWrite, "discard", false, true);
    CHECK_RESULT(mapped);
    if (!mapped.ok()) {
        return;
    }
    auto region = memory.regionAt(GuestVA{base});
    CHECK(region.has_value());
    if (!region) {
        return;
    }
    std::vector<unsigned char> resident(page_count);
    const uint32_t marker = 0x12345678;
    for (size_t index = 0; index < page_count; ++index) {
        CHECK_RESULT(memory.write(GuestVA{base + index * kGuestPageSize}, &marker, sizeof(marker)));
    }
    CHECK_EQ(::mincore(region->hostPtr(), bytes, resident.data()), 0);
    size_t before = 0;
    for (auto state : resident) {
        before += state & 1;
    }
    CHECK_EQ(before, page_count);
    CHECK_RESULT(memory.protect(GuestVA{base + kGuestPageSize}, kGuestPageSize, PermRead));
    CHECK_RESULT(memory.discardPages(GuestVA{base}, bytes));
    CHECK_EQ(::mincore(region->hostPtr(), bytes, resident.data()), 0);
    size_t after = 0;
    for (auto state : resident) {
        after += state & 1;
    }
    CHECK_EQ(after, 0);
    uint32_t value = ~0u;
    for (size_t index : {size_t{0}, page_count / 2, page_count - 1}) {
        CHECK_RESULT(memory.read(GuestVA{base + index * kGuestPageSize}, &value, sizeof(value)));
        CHECK_EQ(value, 0);
    }
    CHECK_RESULT(memory.write(GuestVA{base}, &marker, sizeof(marker)));
    CHECK(!memory.discardPages(GuestVA{base + 1}, kGuestPageSize).ok());
    CHECK(!memory.discardPages(GuestVA{base}, bytes + kGuestPageSize).ok());
    CHECK_RESULT(memory.read(GuestVA{base}, &value, sizeof(value)));
    CHECK_EQ(value, marker);
    std::printf("  discard 16 MiB backing resident pages: %zu -> %zu\n", before, after);
}

void runMemoryUsage() {
    RuntimeMemory memory;
    auto empty = memory.memoryUsage();
    CHECK_RESULT(empty);
    if (!empty.ok()) { return; }
    CHECK_EQ(empty.value().region_count, 0);
    CHECK_EQ(empty.value().backing_count, 0);
    CHECK_EQ(empty.value().host_resident_bytes, 0);
    CHECK_EQ(empty.value().host_page_bytes, ::sysconf(_SC_PAGESIZE));
    if (empty.value().host_page_bytes != kGuestPageSize) { return; }

    // Force more than one mincore window. The same backing survives a
    // permission split, a hole and a new allocation inside that hole.
    constexpr GuestVA base{kAnonymousArenaBase};
    constexpr size_t count = 4096 + 3;
    constexpr uint64_t bytes = count * kGuestPageSize;
    const uint32_t marker = 0x12345678;
    CHECK_RESULT(memory.mapFixed(base, bytes, PermReadWrite, "usage", false, true));
    CHECK_RESULT(memory.write(base, &marker, sizeof(marker)));
    CHECK_RESULT(memory.write(base + bytes - kGuestPageSize, &marker, sizeof(marker)));
    CHECK_RESULT(memory.protect(base + kGuestPageSize, kGuestPageSize, PermNone));
    const auto check = [&](uint64_t regions, uint64_t backings, uint64_t mapped,
                           uint64_t reserved, uint64_t resident) {
        auto measured = memory.memoryUsage();
        CHECK_RESULT(measured);
        if (!measured.ok()) { return; }
        const auto& usage = measured.value();
        CHECK_EQ(usage.region_count, regions);
        CHECK_EQ(usage.backing_count, backings);
        CHECK_EQ(usage.guest_mapped_bytes, mapped);
        CHECK_EQ(usage.host_backing_bytes, reserved);
        CHECK_EQ(usage.host_resident_bytes, resident);
    };
    check(3, 1, bytes, bytes, 2 * kGuestPageSize);
    const auto region = memory.regionAt(base);
    CHECK(region.has_value());
    if (!region) { return; }
    std::vector<unsigned char> flags(count);
    CHECK_EQ(::mincore(region->hostPtr(), bytes, flags.data()), 0);
    CHECK_EQ(std::count_if(flags.begin(), flags.end(), [](auto state) { return state & 1; }), 2);
    CHECK_RESULT(memory.unmap(base + kGuestPageSize, bytes - 2 * kGuestPageSize));
    check(2, 1, 2 * kGuestPageSize, bytes, 2 * kGuestPageSize);
    CHECK_RESULT(memory.mapFixed(base + kGuestPageSize, kGuestPageSize, PermReadWrite, "middle", false, true));
    check(3, 2, 3 * kGuestPageSize, bytes + kGuestPageSize, 2 * kGuestPageSize);
    CHECK_RESULT(memory.discardPages(base, kGuestPageSize));
    check(3, 2, 3 * kGuestPageSize, bytes + kGuestPageSize, kGuestPageSize);
    CHECK_RESULT(memory.unmap(base, bytes));
    check(0, 0, 0, 0, 0);
}

void runPartialUnmap() {
    constexpr GuestVA base{0x100000};
    constexpr size_t pages = 4096;
    constexpr uint64_t bytes = pages * kGuestPageSize;
    RuntimeMemory memory;
    CHECK_RESULT(memory.mapFixed(base, bytes, PermReadWrite, "partial", false, true));
    auto region = memory.regionAt(base);
    CHECK(region.has_value());
    if (!region) { return; }
    auto* host = region->hostPtr();
    region.reset();
    std::memset(host, 0xab, bytes);
    std::vector<unsigned char> resident(pages);
    const auto count = [&]() {
        CHECK_EQ(::mincore(host, bytes, resident.data()), 0);
        return std::count_if(resident.begin(), resident.end(), [](auto state) { return state & 1; });
    };
    CHECK_EQ(count(), pages);
    // Include an entire split region as well as partial first and last regions.
    CHECK_RESULT(memory.protect(base + 2 * kGuestPageSize, kGuestPageSize, PermNone));
    CHECK_RESULT(memory.unmap(base + kGuestPageSize, bytes - 2 * kGuestPageSize));
    CHECK(!memory.isMapped(base + kGuestPageSize));
    const auto remaining = count();
    CHECK_EQ(remaining, 2);
    CHECK_EQ(host[0], 0xab);
    CHECK_EQ(host[bytes - 1], 0xab);
    std::printf("  partial unmap: %zu -> %td resident pages\n", pages, remaining);
}

void runProtectedSnapshot() {
    constexpr GuestVA base{0x200000};
    constexpr uint64_t bytes = 16 * kGuestPageSize;
    constexpr uint32_t value = 0x12345678;
    RuntimeMemory memory;
    CHECK_RESULT(memory.mapFixed(base, bytes, PermReadWrite, "protected", false, true));
    CHECK_RESULT(memory.write(base + kGuestPageSize, &value, sizeof(value)));
    CHECK_RESULT(memory.protect(base, bytes, PermNone));
    auto saved = memory.snapshot();
    CHECK_EQ(saved.regions.size(), 1);
    if (saved.regions.empty()) { return; }
    auto& pages = saved.regions.front().pages;
    CHECK_EQ(pages.size(), 1);
    if (pages.empty()) { return; }
    pages.front().offset = bytes;
    CHECK(!memory.restoreSnapshot(saved).ok());
    CHECK(memory.isMapped(base));
    pages.front().offset = kGuestPageSize;
    CHECK_RESULT(memory.discardPages(base, bytes));
    CHECK_RESULT(memory.restoreSnapshot(saved));
    CHECK_EQ(memory.permissionsAt(base), PermNone);
    auto region = memory.regionAt(base);
    CHECK(region.has_value());
    if (!region) { return; }
    unsigned char resident[16]{};
    CHECK_EQ(::mincore(region->hostPtr(), bytes, resident), 0);
    CHECK_EQ(std::count_if(std::begin(resident), std::end(resident),
                           [](auto state) { return state & 1; }), 1);
    CHECK_RESULT(memory.protect(base, bytes, PermReadWrite));
    uint32_t restored = 0;
    CHECK_RESULT(memory.read(base + kGuestPageSize, &restored, sizeof(restored)));
    CHECK_EQ(restored, value);
    CHECK_RESULT(memory.read(base, &restored, sizeof(restored)));
    CHECK_EQ(restored, 0);
}

void runSparseBackingGranularity() {
    // Fully cover the 2 MiB THP windows used by the supported 4 KiB host.
    // Markers at an allocation edge alone may miss promotion under ASLR.
    constexpr uint64_t huge_page = 2 * 1024 * 1024;
    constexpr uint64_t bytes = 4 * huge_page;
    constexpr uint64_t base = 0x100000;
    RuntimeMemory memory;
    CHECK_RESULT(memory.mapFixed(GuestVA{base}, bytes, PermReadWrite, "sparse-granularity", false, true));
    const auto region = memory.regionAt(GuestVA{base});
    CHECK(region.has_value());
    if (!region) { return; }
    const uint64_t host_base = reinterpret_cast<uintptr_t>(region->hostPtr());
    const uint64_t first_window = alignUp(host_base, huge_page) - host_base;
    const uint64_t marker = 0x1122334455667788ULL;
    for (uint64_t index = 0; index < 3; ++index) {
        const uint64_t offset = first_window + index * huge_page + kGuestPageSize;
        CHECK_RESULT(memory.write(GuestVA{base + offset}, &marker, sizeof(marker)));
    }
    std::vector<unsigned char> resident(bytes / kGuestPageSize);
    CHECK_EQ(::mincore(region->hostPtr(), bytes, resident.data()), 0);
    size_t resident_pages = 0;
    for (auto value : resident) { resident_pages += value & 1; }
    std::printf("  sparse aligned 2 MiB windows: 3 marker pages, resident=%zu\n", resident_pages);
    CHECK_EQ(resident_pages, 3);
    for (uint64_t index = 0; index < 3; ++index) {
        const uint64_t offset = first_window + index * huge_page + kGuestPageSize;
        uint64_t value = 0;
        CHECK_RESULT(memory.read(GuestVA{base + offset}, &value, sizeof(value)));
        CHECK_EQ(value, marker);
    }
}

void runAnonymousNames() {
    RuntimeMemory source, child, restored;
    constexpr uint64_t page = kGuestPageSize;
    auto mapped = source.mapAnonymous(GuestVA{}, 3 * page, PermReadWrite, "original", true);
    CHECK_RESULT(mapped);
    if (!mapped.ok()) { return; }
    const GuestVA base = mapped.value();
    CHECK_RESULT(source.nameRegion(base + page, 1, "module:label"));
    CHECK_RESULT(source.nameRegion(base + 2 * page, page, ""));
    CHECK_RESULT(child.copyFrom(source));
    CHECK_RESULT(restored.restoreSnapshot(source.snapshot()));
    CHECK_RESULT(source.nameRegion(base, 3 * page, std::nullopt));
    for (const RuntimeMemory *copy : {&child, &restored}) {
        auto left = copy->regionAt(base);
        auto middle = copy->regionAt(base + page);
        auto right = copy->regionAt(base + 2 * page);
        CHECK(left && left->name == "original" && left->anon_name == AnonNameState::Unset);
        CHECK(middle && middle->name == "module:label" && middle->anon_name == AnonNameState::Named);
        CHECK(right && right->name.empty() && right->anon_name == AnonNameState::Named);
    }
    auto cleared = source.regionAt(base + 2 * page);
    CHECK(cleared && cleared->name.empty() && cleared->anon_name == AnonNameState::Unset);
}

void runFileSlices() {
    constexpr uint64_t page = kGuestPageSize;
    constexpr GuestVA base{kAnonymousArenaBase};
    RuntimeMemory parent, child, restored;
    auto file = std::make_shared<const MappedFile>("/data/pages", 2, 31);
    CHECK_RESULT(parent.mapFixed(base, 4 * page, PermRead, "file-mmap", false, false,
        std::nullopt, AnonNameState::File, {.shared = true}, {file, 7 * page}));
    CHECK_RESULT(parent.protect(base + page, page, PermNone));
    CHECK_RESULT(parent.unmap(base + 2 * page, page));
    CHECK_RESULT(child.copyFrom(parent, RuntimeMemory::CopyMode::Fork));
    CHECK_RESULT(restored.restoreSnapshot(child.snapshot()));
    CHECK_RESULT(parent.unmap(base, 4 * page));
    for (const auto *image : {&child, &restored}) {
        CHECK(!image->isMapped(base + 2 * page));
        for (uint64_t delta : {uint64_t{0}, page, 3 * page}) {
            const auto region = image->regionAt(base + delta);
            CHECK(region && region->flags.shared && region->mapped_file.source == file);
            if (region) CHECK_EQ(region->mapped_file.offset, 7 * page + delta);
        }
    }
}

void runFileDiscard() {
    constexpr uint64_t page = kGuestPageSize;
    constexpr GuestVA base{kAnonymousArenaBase};
    RuntimeMemory parent, child, restored;
    auto bytes = std::make_shared<std::vector<uint8_t>>(3 * page, 'A');
    (*bytes)[2 * page] = 'B';
    auto reader = std::make_shared<vfs::StaticFile>("/pages", bytes);
    auto source = std::make_shared<MappedFile>("/pages", 1, 2, reader);
    CHECK_RESULT(parent.mapFixed(base, 2 * page, PermReadWrite, "file-mmap", false, false,
        std::nullopt, AnonNameState::File, {}, {source, page}));
    uint8_t value = 0;
    CHECK_RESULT(parent.read(base + page, &value, 1));
    CHECK_EQ(value, 'B');
    std::array<uint8_t, page> zero{};
    CHECK_RESULT(parent.write(base + page, zero.data(), zero.size()));
    CHECK_RESULT(parent.protect(base, page, PermRead));
    CHECK_RESULT(child.copyFrom(parent, RuntimeMemory::CopyMode::Fork));
    CHECK_RESULT(restored.restoreSnapshot(parent.snapshot()));
    CHECK_RESULT(parent.unmap(base, 2 * page));
    source.reset();
    reader.reset();
    for (auto *image : {&child, &restored}) {
        CHECK_RESULT(image->read(base + page, &value, 1));
        CHECK_EQ(value, 0);
        CHECK_RESULT(image->discardPages(base + page, page));
        CHECK_RESULT(image->read(base + page, &value, 1));
        CHECK_EQ(value, 'B');
    }
}

void runPrivatePageMarkers() {
    constexpr uint64_t page = kGuestPageSize;
    constexpr GuestVA base{kAnonymousArenaBase};
    char path[] = "/tmp/duckemu-private-pages-XXXXXX";
    const int fd = ::mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0) return;
    CHECK_EQ(::ftruncate(fd, 2 * page), 0);
    CHECK_EQ(::pwrite(fd, "A", 1, 0), 1);
    auto opened = vfs::HostFile::openWritable("/pages", path, O_RDWR, 2, 0600, "/tmp");
    CHECK_EQ(::unlink(path), 0);
    CHECK_EQ(::close(fd), 0);
    CHECK_RESULT(opened);
    if (!opened.ok()) return;
    std::shared_ptr<vfs::HostFile> reader = std::move(opened).value();
    auto source = std::make_shared<MappedFile>("/pages", 1, 2, reader, 2 * page);
    RuntimeMemory parent, copy, restored;
    CHECK_RESULT(parent.mapFixed(base, 2 * page, PermReadWrite, "file-mmap", false, false,
        std::nullopt, AnonNameState::File, {}, {source, 0}));
    CHECK_RESULT(parent.protect(base, page, PermRead));
    const uint8_t zero = 0;
    CHECK_RESULT(parent.write(GuestVA{taggedAlias(base.value() + page, 2)}, &zero, 1));
    CHECK_RESULT(copy.copyFrom(parent, RuntimeMemory::CopyMode::Fork));
    CHECK_RESULT(restored.restoreSnapshot(parent.snapshot()));
    // Page zero is clean but nonzero. The second is private but all zero.
    // Neither sparse image copying nor aliasing should invert ownership.
    for (auto *memory : {&parent, &copy, &restored}) {
        auto *first = memory->privateWriteMarker(base.value());
        auto *second = memory->privateWriteMarker(taggedAlias(base.value() + page, 1));
        CHECK(first && !*first);
        CHECK(second && *second);
        CHECK_RESULT(memory->discardPages(base + page, page));
        CHECK(second && !*second);
    }
}

void runSharedFileImages() {
    constexpr uint64_t page = kGuestPageSize;
    constexpr GuestVA base{kAnonymousArenaBase};
    char path[] = "/tmp/duckemu-shared-images-XXXXXX";
    const int fd = ::mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0) return;
    CHECK_EQ(::pwrite(fd, "ABC", 3, page), 3);
    auto opened = vfs::HostFile::openWritable("/pages", path, O_RDWR, 2, 0600, "/tmp");
    auto read_only = vfs::HostFile::open("/pages", path);
    CHECK_EQ(::unlink(path), 0);
    CHECK_EQ(::close(fd), 0);
    CHECK_RESULT(opened);
    CHECK_RESULT(read_only);
    if (!opened.ok() || !read_only.ok()) return;
    auto &file = *opened.value();
    auto info = file.stat();
    auto pin = file.pinForMapping(true);
    auto read_pin = read_only.value()->pinForMapping();
    CHECK_RESULT(info);
    CHECK_RESULT(pin);
    CHECK_RESULT(read_pin);
    if (!info.ok() || !pin.ok() || !read_pin.ok()) return;
    const auto &node = info.value();
    auto map = [&](RuntimeMemory &memory, const std::shared_ptr<vfs::HostFile> &backing) {
        auto source = std::make_shared<MappedFile>("/pages", node.device, node.inode,
                                                   backing, node.size, true);
        return memory.mapFixed(base, 2 * page, PermReadWrite, "file-mmap", false, false,
            std::nullopt, AnonNameState::File, {.shared = true}, {source, page});
    };
    auto checkFile = [&](const char *expected) {
        char bytes[4] = {};
        auto read = file.readAt(page, bytes, sizeof(bytes));
        CHECK_RESULT(read);
        if (read.ok()) CHECK_EQ(read.value(), 3);
        CHECK_EQ(std::memcmp(bytes, expected, 3), 0);
        auto status = file.stat();
        CHECK_RESULT(status);
        if (status.ok()) CHECK_EQ(status.value().size, page + 3);
    };

    auto checkBytes = [](const RuntimeMemory &memory, GuestVA address, const char (&expected)[6]) {
        char bytes[5] = {};
        CHECK_RESULT(memory.read(address, bytes, sizeof(bytes)));
        CHECK_EQ(std::memcmp(bytes, expected, sizeof(bytes)), 0);
    };
    RuntimeMemory parent, child, exact, restored;
    CHECK_RESULT(map(parent, pin.value()));
    // The last two bytes land in the page padding and must not extend the inode.
    CHECK_RESULT(parent.write(base + 1, "DEFG", 4));
    CHECK(!parent.write(base + page, "X", 1).ok());
    checkFile("ADE");
    const auto snapshot = parent.snapshot();
    // A later independent file write makes unintended image writeback observable.
    auto replaced = file.writeAt(page, "XYZ", 3);
    CHECK_RESULT(replaced);
    if (replaced.ok()) CHECK_EQ(replaced.value(), 3);
    CHECK_RESULT(child.copyFrom(parent, RuntimeMemory::CopyMode::Fork));
    child.joinFileMappings(parent);
    checkFile("XYZ");
    CHECK_RESULT(exact.copyFrom(parent, RuntimeMemory::CopyMode::Exact));
    CHECK_RESULT(restored.restoreSnapshot(snapshot));
    checkFile("XYZ");
    for (const auto *image : {&parent, &child, &exact, &restored})
        checkBytes(*image, base, "ADEFG");

    // Only subsequent explicit stores publish bytes from the copied images.
    CHECK_RESULT(child.write(base + 1, "P", 1));
    checkFile("XPZ");
    checkBytes(parent, base, "APEFG");
    checkBytes(restored, base, "ADEFG");
    CHECK_RESULT(restored.write(base + 2, "Q", 1));
    checkFile("XPQ");
    checkBytes(child, base, "APEFG");

    // Model a writeback failure with a real O_RDONLY pin behind writable metadata.
    RuntimeMemory rejected;
    CHECK_RESULT(map(rejected, read_pin.value()));
    CHECK(!rejected.write(base + 1, "abcd", 4).ok());
    checkBytes(rejected, base, "XPQ\0\0");
    checkFile("XPQ");

    // Joining must invalidate the parent's pre-fork alias cache.
    CHECK_RESULT(parent.write(base + 3, "H", 1));
    checkBytes(child, base, "APEHG");
    checkFile("XPQ");

    // A second child mapping uses a different file offset. Splitting it
    // moves the last page to a new VMA while the parent's cache is warm.
    const auto other = base + 2 * page;
    auto source = std::make_shared<MappedFile>("/pages", node.device, node.inode, pin.value(), node.size, true);
    CHECK_RESULT(child.mapFixed(other, 2 * page, PermReadWrite, "child-alias", false, false,
        std::nullopt, AnonNameState::File, {.shared = true}, {source, 0}));
    CHECK_RESULT(parent.write(base, "JKLMN", 5));
    checkBytes(child, base, "JKLMN");
    checkBytes(child, other + page, "JKLMN");
    checkFile("JKL");
    CHECK_RESULT(child.protect(other + page, page, PermRead));
    CHECK(!child.write(other + page, "Z", 1).ok());
    CHECK_RESULT(parent.write(base + 1, "R", 1));
    checkBytes(child, other + page, "JRLMN");
    CHECK_EQ(child.permissionsAt(other + page), PermRead);
    checkFile("JRL");

    CHECK_RESULT(child.mapFixed(other + page, page, PermReadWrite, "replacement", true));
    CHECK_RESULT(parent.write(base, "T", 1));
    checkBytes(child, other + page, "\0\0\0\0\0");
    checkBytes(child, base, "TRLMN");
    child.leaveFileMappings();
    CHECK_RESULT(parent.write(base, "U", 1));
    checkFile("URL");
    checkBytes(child, base, "TRLMN");
    checkBytes(exact, base, "ADEFG");
    checkBytes(restored, base, "ADQFG");
}

void runForkAdvice() {
    constexpr uint64_t page = kGuestPageSize;
    constexpr GuestVA base{kAnonymousArenaBase};
    RuntimeMemory parent, copy, restored, child;
    CHECK_RESULT(parent.mapFixed(base, 4 * page, PermReadWrite, "pages", false, true));
    constexpr uint32_t value = 0x10203040;
    for (uint64_t offset : {page, 3 * page})
        CHECK_RESULT(parent.write(base + offset, &value, sizeof(value)));
    CHECK_RESULT(parent.unmap(base + 2 * page, page));
    // A hole reports ENOMEM after updating both mapped pieces.
    auto result = parent.setWipeOnFork(base + page, 2 * page + 1, true);
    CHECK(!result.ok() && result.error().code == ErrorCode::Unmapped);
    CHECK_RESULT(parent.protect(base + page, page, PermNone));
    CHECK_RESULT(parent.nameRegion(base + page, page, "protected"));
    CHECK_RESULT(copy.copyFrom(parent));
    CHECK_RESULT(restored.restoreSnapshot(copy.snapshot()));
    CHECK_RESULT(child.copyFrom(restored, RuntimeMemory::CopyMode::Fork));
    for (uint64_t offset : {page, 3 * page}) {
        const auto location = base + offset;
        for (const auto *image : {&parent, &copy, &restored, &child}) {
            const auto region = image->regionAt(location);
            CHECK(region && region->flags.wipe_on_fork);
            const auto word = image->readU32(location);
            CHECK_RESULT(word);
            if (word.ok()) CHECK_EQ(word.value(), image == &child ? 0 : value);
        }
    }
    CHECK_EQ(child.permissionsAt(base + page), PermNone);
    CHECK(!child.isMapped(base + 2 * page));
    const auto first = child.regionAt(base);
    CHECK(first && !first->flags.wipe_on_fork);
    CHECK_RESULT(parent.mapFixed(base + page, page, PermRead, "replacement", true, true));
    const auto replacement = parent.regionAt(base + page);
    CHECK(replacement && !replacement->flags.wipe_on_fork);
}

void runAddressSpaceCopy() {
    constexpr uint64_t base = kAnonymousArenaBase;
    constexpr uint64_t bytes = 64 * 1024 * 1024;
    constexpr uint64_t guard = base + bytes / 2;
    RuntimeMemory source;
    RuntimeMemory child;
    CHECK_RESULT(source.mapFixed(GuestVA{base}, bytes, PermReadWrite, "sparse-parent", false, true));
    CHECK_RESULT(child.mapFixed(GuestVA{0x100000}, kGuestPageSize, PermReadWrite, "replaced", false));
    constexpr uint64_t marker = 0x1122334455667788ULL;
    for (uint64_t address : {base, base + bytes - kGuestPageSize}) {
        CHECK_RESULT(source.write(GuestVA{address}, &marker, sizeof(marker)));
    }
    // The only nonzero byte in a protected page is its very last byte.
    constexpr GuestVA last{guard + kGuestPageSize - 1};
    constexpr uint8_t tail = 0x80;
    CHECK_RESULT(source.write(last, &tail, sizeof(tail)));
    CHECK_RESULT(source.protect(GuestVA{guard}, kGuestPageSize, PermNone));
    CHECK_RESULT(source.brk(GuestVA{0x30000100}));
    CHECK_RESULT(child.copyFrom(source));
    CHECK(!child.isMapped(GuestVA{0x100000}));
    CHECK_EQ(child.permissionsAt(GuestVA{guard}), PermNone);
    CHECK_EQ(source.permissionsAt(GuestVA{guard}), PermNone);
    size_t resident_pages = 0;
    for (uint64_t address : {base, guard, guard + kGuestPageSize}) {
        auto region = child.regionAt(GuestVA{address});
        CHECK(region.has_value());
        if (!region) { continue; }
        std::vector<unsigned char> resident(region->size / kGuestPageSize);
        CHECK_EQ(::mincore(region->hostPtr(), region->size, resident.data()), 0);
        for (auto state : resident) { resident_pages += state & 1; }
    }
    std::printf("  copy sparse 64 MiB: destination resident pages before reads=%zu\n", resident_pages);
    CHECK_EQ(resident_pages, 3);
    RuntimeMemory restored;
    CHECK_RESULT(restored.restoreSnapshot(source.snapshot()));
    for (auto *image : {&child, &restored}) {
        CHECK_EQ(image->permissionsAt(GuestVA{guard}), PermNone);
        CHECK_RESULT(image->protect(GuestVA{guard}, kGuestPageSize, PermReadWrite));
        uint8_t result = 0;
        CHECK_RESULT(image->read(last, &result, sizeof(result)));
        CHECK_EQ(result, tail);
    }
    uint64_t observed = 0;
    for (uint64_t address : {base + kGuestPageSize, guard - kGuestPageSize,
                             guard + kGuestPageSize, base + bytes - 2 * kGuestPageSize}) {
        observed = UINT64_MAX;
        CHECK_RESULT(child.read(GuestVA{address}, &observed, sizeof(observed)));
        CHECK_EQ(observed, 0);
    }
    constexpr uint64_t child_marker = 0xaabbccdd;
    CHECK_RESULT(child.write(GuestVA{base}, &child_marker, sizeof(child_marker)));
    CHECK_RESULT(source.read(GuestVA{base}, &observed, sizeof(observed)));
    CHECK_EQ(observed, marker);
    CHECK_RESULT(source.write(GuestVA{base + bytes - kGuestPageSize}, &child_marker, sizeof(child_marker)));
    CHECK_RESULT(child.read(GuestVA{base + bytes - kGuestPageSize}, &observed, sizeof(observed)));
    CHECK_EQ(observed, marker);
    auto parent_break = source.brk(GuestVA{0});
    auto child_break = child.brk(GuestVA{0});
    CHECK_RESULT(parent_break); CHECK_RESULT(child_break);
    if (parent_break.ok() && child_break.ok()) { CHECK_EQ(child_break.value().value(), parent_break.value().value()); }
    auto parent_next = source.map(kGuestPageSize, PermReadWrite, "next-parent");
    auto child_next = child.map(kGuestPageSize, PermReadWrite, "next-child");
    CHECK_RESULT(parent_next); CHECK_RESULT(child_next);
    if (parent_next.ok() && child_next.ok()) { CHECK_EQ(child_next.value().value(), parent_next.value().value()); }
    auto self = child.copyFrom(child);
    CHECK(!self.ok());
    if (!self.ok()) { CHECK(self.error().code == ErrorCode::InvalidArgument); }
    CHECK_RESULT(child.read(GuestVA{base}, &observed, sizeof(observed)));
    CHECK_EQ(observed, child_marker);
}

void runDiscardCodeCache() {
    RuntimeMemory memory;
    auto backend = UnicornBackend::create(memory);
    CHECK_RESULT(backend);
    if (!backend.ok()) {
        return;
    }
    memory.setMapObserver(backend.value().get());
    memory.setCodeNotifier(backend.value().get());
    auto mapped = memory.mapFixed(GuestVA{kAnonymousArenaBase}, kGuestPageSize,
                                   PermReadExec, "discard-code-cache", false, true);
    CHECK_RESULT(mapped);
    if (!mapped.ok()) {
        memory.setCodeNotifier(nullptr);
        memory.setMapObserver(nullptr);
        return;
    }
    const uint32_t instructions[] = { kMovX0_42, kNop, kSvc0 };
    CHECK_RESULT(memory.write(mapped.value(), instructions, sizeof(instructions)));
    unsigned interrupts = 0;
    uint32_t last_interrupt = 0;
    auto engine = backend.value()->createEngine(
        [&](uc_engine* cpu, uint32_t intno) {
            ++interrupts;
            last_interrupt = intno;
            CHECK_EQ(uc_emu_stop(cpu), UC_ERR_OK);
        }, {}, 1);
    CHECK_RESULT(engine);
    if (!engine.ok()) {
        memory.setCodeNotifier(nullptr);
        memory.setMapObserver(nullptr);
        return;
    }

    const auto runAt = [&](const char* phase, uint64_t tag,
                           uint32_t expected_interrupt, uint64_t expected) {
        const GuestVA entry{taggedAlias(mapped.value().value(), tag)};
        interrupts = 0;
        last_interrupt = 0;
        CHECK_RESULT(engine.value()->writeRegister(UC_ARM64_REG_X0, 99));
        // until=0 avoids Unicorn's automatic invalidation at until-1.
        // count=0 avoids the entry-page invalidation of a counted run.
        auto run = engine.value()->run(entry, GuestVA{}, 100000, 0);
        CHECK_RESULT(run);
        if (!run.ok()) {
            return;
        }
        // The real INTR hook stops on SVC after the finite program, or on
        // the undefined instruction raised by the discarded zero bytes.
        CHECK_EQ(run.value().err, UC_ERR_OK);
        CHECK_EQ(interrupts, 1);
        // qemu/target/arm/cpu.h defines EXCP_UDEF=1 and EXCP_SWI=2.
        CHECK_EQ(last_interrupt, expected_interrupt);
        CHECK_EQ(run.value().pc, entry.value() +
                 (expected_interrupt == 1 ? 0 : sizeof(instructions)));
        auto value = engine.value()->readRegister(UC_ARM64_REG_X0);
        CHECK_RESULT(value);
        if (value.ok()) {
            CHECK_EQ(value.value(), expected);
            std::printf("  code-cache %s tag=%llu: x0=%llu intno=%u pc=0x%llx\n",
                        phase,
                        static_cast<unsigned long long>(tag),
                        static_cast<unsigned long long>(value.value()), last_interrupt,
                        static_cast<unsigned long long>(run.value().pc));
        }
    };

    for (uint64_t tag : {0u, 1u, 2u}) {
        runAt("warm", tag, 2, 42);
    }
    // With notification disabled, changing the real bytes must retain the
    // cached MOV on every alias. This control proves that the TBs are warm.
    memory.setCodeNotifier(nullptr);
    CHECK_RESULT(memory.write(mapped.value(), &kNop, sizeof(kNop)));
    uint32_t changed = 0;
    CHECK_RESULT(memory.read(mapped.value(), &changed, sizeof(changed)));
    CHECK_EQ(changed, kNop);
    for (uint64_t tag : {0u, 1u, 2u}) {
        runAt("without-notifier", tag, 2, 42);
    }
    memory.setCodeNotifier(backend.value().get());
    // Writing the same NOP again must now invalidate every alias. With the
    // old MOV gone, the program preserves the preloaded x0=99.
    CHECK_RESULT(memory.write(mapped.value(), &kNop, sizeof(kNop)));
    for (uint64_t tag : {0u, 1u, 2u}) {
        runAt("host-write", tag, 2, 99);
    }
    CHECK_RESULT(memory.discardPages(mapped.value(), kGuestPageSize));
    uint64_t bytes = ~0ULL;
    CHECK_RESULT(memory.read(mapped.value(), &bytes, sizeof(bytes)));
    CHECK_EQ(bytes, 0);
    for (uint64_t tag : {0u, 1u, 2u}) {
        runAt("discard", tag, 1, 99);
    }

    backend.value()->destroyEngine(engine.value().get());
    engine.value().reset();
    memory.setCodeNotifier(nullptr);
    memory.setMapObserver(nullptr);
}

// llvm-mc -triple=aarch64 -show-encoding verified these ordinary guest
// instructions. No host write is used to perform the measured code change.
constexpr uint32_t kStrW1X0 = 0xb9000001;
constexpr uint32_t kAddX0X0X2 = 0x8b020000;
constexpr uint32_t kBlrX8 = 0xd63f0100;
constexpr uint32_t kRet = 0xd65f03c0;

class GuestSmcFixture {
public:
    static constexpr uint64_t writer_address = 0x100000;
    static constexpr uint64_t stop_address = 0x200000;
    static constexpr uint64_t outer_address = 0x300000;

    ~GuestSmcFixture() {
        while (!engines.empty()) {
            removeLastEngine();
        }
        memory.setCodeNotifier(nullptr);
        memory.setMapObserver(nullptr);
    }

    bool initialize(size_t count, size_t stores, size_t pages = 1, uint32_t target_perms = PermAll) {
        auto created = UnicornBackend::create(memory);
        CHECK_RESULT(created);
        if (!created.ok()) {
            return false;
        }
        backend = std::move(created).value();
        memory.setMapObserver(backend.get());
        memory.setCodeNotifier(backend.get());
        page_count = pages;
        const uint64_t capacity = std::max((stores + 2) * sizeof(uint32_t),
                                          (2 * pages + 1) * sizeof(uint32_t));
        const std::array<std::pair<uint64_t, uint64_t>, 4> mappings{{
            { kAnonymousArenaBase, pages * kGuestPageSize },
            { writer_address, pageUp(capacity) },
            { stop_address, kGuestPageSize },
            { outer_address, kGuestPageSize },
        }};
        for (const auto& [address, bytes] : mappings) {
            const bool target = address == kAnonymousArenaBase;
            auto mapped = memory.mapFixed(GuestVA{address}, bytes,
                                           target ? target_perms : PermReadExec,
                                           target ? "guest-smc-target" : "guest-smc-driver",
                                           false, target);
            CHECK_RESULT(mapped);
            if (!mapped.ok()) {
                return false;
            }
        }
        const uint32_t target[] = { kMovX0_42, kRet };
        for (size_t page = 0; page < pages; ++page) {
            CHECK_RESULT(memory.write(GuestVA{kAnonymousArenaBase + page * kGuestPageSize},
                                       target, sizeof(target)));
        }
        CHECK_RESULT(memory.write(GuestVA{stop_address}, &kSvc0, sizeof(kSvc0)));
        CHECK_RESULT(memory.write(GuestVA{outer_address}, &kSvc0, sizeof(kSvc0)));
        writeSinglePageProgram(stores);
        for (size_t index = 0; index < count; ++index) {
            if (!addEngine()) {
                return false;
            }
        }
        return true;
    }

    bool addEngine() {
        auto engine = backend->createEngine([this](uc_engine* cpu, uint32_t intno) {
            ++interrupts;
            last_interrupt = intno;
            if (on_interrupt) {
                on_interrupt(cpu, intno);
            } else {
                CHECK_EQ(uc_emu_stop(cpu), UC_ERR_OK);
            }
        }, {}, static_cast<uint32_t>(engines.size() + 1));
        CHECK_RESULT(engine);
        if (!engine.ok()) {
            return false;
        }
        engines.push_back(std::move(engine).value());
        return true;
    }

    void removeLastEngine() {
        backend->destroyEngine(engines.back().get());
        engines.pop_back();
    }

    void writeSinglePageProgram(size_t stores) {
        std::vector<uint32_t> program(stores, kStrW1X0);
        program.push_back(kBlrX8);
        program.push_back(kSvc0);
        writeProgram(program);
    }

    void writeSweepProgram() {
        std::vector<uint32_t> program;
        for (size_t page = 0; page < page_count; ++page) {
            program.push_back(kStrW1X0);
            program.push_back(kAddX0X0X2);
        }
        program.push_back(kSvc0);
        writeProgram(program);
    }

    uint64_t runEngine(size_t index, GuestVA entry, uint64_t expected_pc) {
        interrupts = 0;
        last_interrupt = 0;
        // until=0 and count=0 retain real hot TBs between calls.
        auto outcome = engines[index]->run(entry, {}, 5000000, 0);
        CHECK_RESULT(outcome);
        if (!outcome.ok()) {
            return 0;
        }
        CHECK_EQ(outcome.value().err, UC_ERR_OK);
        CHECK(interrupts != 0);
        CHECK_EQ(last_interrupt, 2);
        CHECK_EQ(outcome.value().pc, expected_pc);
        auto value = engines[index]->readRegister(UC_ARM64_REG_X0);
        CHECK_RESULT(value);
        return value.ok() ? value.value() : 0;
    }

    void runTarget(size_t index, uint64_t tag, uint64_t expected, size_t page = 0) {
        CHECK_RESULT(engines[index]->writeRegister(UC_ARM64_REG_X0, 99));
        CHECK_RESULT(engines[index]->writeRegister(UC_ARM64_REG_X30, stop_address));
        const GuestVA entry{taggedAlias(kAnonymousArenaBase + page * kGuestPageSize, tag)};
        CHECK_EQ(runEngine(index, entry, stop_address + sizeof(kSvc0)), expected);
    }

    uint64_t runWriter(uint64_t tag = 0) {
        const uint64_t target = taggedAlias(kAnonymousArenaBase, tag);
        CHECK_RESULT(engines[0]->writeRegister(UC_ARM64_REG_X0, target));
        CHECK_RESULT(engines[0]->writeRegister(UC_ARM64_REG_X1, kNop));
        CHECK_RESULT(engines[0]->writeRegister(UC_ARM64_REG_X2, kGuestPageSize));
        CHECK_RESULT(engines[0]->writeRegister(UC_ARM64_REG_X8, target));
        return runEngine(0, GuestVA{writer_address}, writer_end);
    }

    uint64_t writerEnd() const {
        return writer_end;
    }

    void resetTargets() {
        const uint32_t target[] = { kMovX0_42, kRet };
        for (size_t page = 0; page < page_count; ++page) {
            CHECK_RESULT(memory.write(GuestVA{kAnonymousArenaBase + page * kGuestPageSize},
                                       target, sizeof(target)));
        }
    }

    void runUndefinedTarget(size_t index, uint64_t tag) {
        interrupts = 0;
        last_interrupt = 0;
        const GuestVA entry{taggedAlias(kAnonymousArenaBase, tag)};
        CHECK_RESULT(engines[index]->writeRegister(UC_ARM64_REG_X0, 99));
        auto outcome = engines[index]->run(entry, {}, 5000000, 0);
        CHECK_RESULT(outcome);
        if (!outcome.ok()) {
            return;
        }
        CHECK_EQ(outcome.value().err, UC_ERR_OK);
        CHECK_EQ(interrupts, 1);
        CHECK_EQ(last_interrupt, 1);
        CHECK_EQ(outcome.value().pc, entry.value());
        auto value = engines[index]->readRegister(UC_ARM64_REG_X0);
        CHECK_RESULT(value);
        if (value.ok()) {
            CHECK_EQ(value.value(), 99);
        }
    }

    void warmAll() {
        for (size_t index = 0; index < engines.size(); ++index) {
            for (uint64_t tag : {0u, 1u, 2u}) {
                runTarget(index, tag, 42);
            }
        }
    }

    RuntimeMemory memory;
    std::unique_ptr<UnicornBackend> backend;
    std::vector<std::unique_ptr<UnicornEngine>> engines;
    std::function<void(uc_engine*, uint32_t)> on_interrupt;

private:
    void writeProgram(const std::vector<uint32_t>& program) {
        CHECK_RESULT(memory.write(GuestVA{writer_address}, program.data(),
                                   program.size() * sizeof(uint32_t)));
        writer_end = writer_address + program.size() * sizeof(uint32_t);
    }

    size_t page_count = 0;
    uint64_t writer_end = 0;
    unsigned interrupts = 0;
    uint32_t last_interrupt = 0;
};

void runCodePermissionChanges() {
    constexpr GuestVA target{kAnonymousArenaBase};
    constexpr uint32_t mov_seven = 0xd28000e0; // mov x0, #7
    for (const auto writable : {PermReadWrite, PermAll}) {
        GuestSmcFixture world;
        if (!world.initialize(2, 1, 1, PermReadExec)) { return; }
        // Store only. No call into the target or host instruction write
        // between the permission change and the peer's first execution.
        const uint32_t store[] = {kStrW1X0, kSvc0};
        const GuestVA writer{world.writer_address};
        CHECK_RESULT(world.memory.write(writer, store, sizeof(store)));
        const auto publish = [&](uint32_t instruction, uint64_t expected) {
            CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X0, target.value()));
            CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X1, instruction));
            world.runEngine(0, writer, writer.value() + sizeof(store));
            auto bytes = world.memory.readU32(target);
            CHECK_RESULT(bytes);
            if (bytes.ok()) { CHECK_EQ(bytes.value(), instruction); }
            if (writable == PermReadWrite) {
                CHECK_RESULT(world.memory.protect(target, kGuestPageSize, PermReadExec));
            }
            for (uint64_t tag : {0u, 1u, 2u}) {
                world.runTarget(1, tag, expected);
                world.runTarget(0, tag, expected);
            }
        };
        world.warmAll();
        CHECK_RESULT(world.memory.protect(target, kGuestPageSize, writable));
        publish(mov_seven, 7);
        // Reuse the already translated writer after the first W+X run.
        if (writable == PermAll) { publish(kMovX0_42, 42); }
    }
}

void runGuestCodeCache() {
    // A real guest store with notification disabled leaves the peer's TB
    // stale. This control must fail if the test accidentally flushes it.
    {
        GuestSmcFixture control;
        if (!control.initialize(2, 32)) {
            return;
        }
        control.warmAll();
        control.engines[0]->setCodeWriteSink({});
        const uint64_t source_value = control.runWriter();
        auto bytes = control.memory.readU32(GuestVA{kAnonymousArenaBase});
        CHECK_RESULT(bytes);
        if (bytes.ok()) {
            CHECK_EQ(bytes.value(), kNop);
        }
        for (uint64_t tag : {0u, 1u, 2u}) {
            control.runTarget(1, tag, 42);
        }
        std::printf("  guest-smc without-notification: source x0=0x%llx, peer retained 42\n",
                    static_cast<unsigned long long>(source_value));
    }

    GuestSmcFixture world;
    if (!world.initialize(2, 32, 70)) {
        return;
    }
    for (uint64_t writer_tag : {0u, 1u, 2u}) {
        world.resetTargets();
        world.warmAll();
        CHECK_EQ(world.runWriter(writer_tag), taggedAlias(kAnonymousArenaBase, writer_tag));
        for (size_t index = 0; index < world.engines.size(); ++index) {
            for (uint64_t tag : {0u, 1u, 2u}) {
                world.runTarget(index, tag, 99);
            }
        }
    }

    // Host-side writes must retain their immediate all-engine semantics.
    world.resetTargets();
    world.warmAll();

    // A nested uc_emu_start writes code while the outer run is in its SVC
    // callback. Preserve the outer CPU context and existing run-end sink.
    bool nested = false;
    bool nested_completed = false;
    world.on_interrupt = [&](uc_engine* cpu, uint32_t intno) {
        CHECK_EQ(intno, 2);
        if (!nested) {
            nested = true;
            auto saved = world.engines[0]->saveContext();
            CHECK_RESULT(saved);
            if (saved.ok()) {
                const uint64_t target = taggedAlias(kAnonymousArenaBase, 1);
                CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X0, target));
                CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X1, kNop));
                CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X2, kGuestPageSize));
                CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X8, target));
                // Raw nested calls must also propagate writes to peers at
                // the outer run-end boundary.
                // The outer run owns the timeout; nested runs share uc->timer.
                CHECK_EQ(uc_emu_start(cpu, GuestSmcFixture::writer_address, 0, 0, 0), UC_ERR_OK);
                auto value = world.engines[0]->readRegister(UC_ARM64_REG_X0);
                CHECK_RESULT(value);
                if (value.ok()) {
                    CHECK_EQ(value.value(), target);
                }
                auto pc = world.engines[0]->readRegister(UC_ARM64_REG_PC);
                CHECK_RESULT(pc);
                if (pc.ok()) {
                    CHECK_EQ(pc.value(), world.writerEnd());
                }
                CHECK_RESULT(world.engines[0]->restoreContext(*saved.value()));
                nested_completed = true;
            }
            nested = false;
        }
        CHECK_EQ(uc_emu_stop(cpu), UC_ERR_OK);
    };
    CHECK_RESULT(world.engines[0]->writeRegister(UC_ARM64_REG_X20, 0x12345678));
    (void)world.runEngine(0, GuestVA{GuestSmcFixture::outer_address},
                          GuestSmcFixture::outer_address + sizeof(kSvc0));
    world.on_interrupt = {};
    CHECK(nested_completed);
    auto preserved = world.engines[0]->readRegister(UC_ARM64_REG_X20);
    CHECK_RESULT(preserved);
    if (preserved.ok()) {
        CHECK_EQ(preserved.value(), 0x12345678);
    }
    for (uint64_t tag : {0u, 1u, 2u}) {
        world.runTarget(1, tag, 99);
    }

    // Mapping changes inside SVC occur before run-end. Pending writes must
    // reach peers while the old executable mapping still identifies its TBs.
    world.resetTargets();
    world.warmAll();
    world.on_interrupt = [&](uc_engine* cpu, uint32_t intno) {
        CHECK_EQ(intno, 2);
        CHECK_RESULT(world.memory.protect(GuestVA{kAnonymousArenaBase},
                                           70 * kGuestPageSize, PermReadWrite));
        CHECK_EQ(uc_emu_stop(cpu), UC_ERR_OK);
    };
    CHECK_EQ(world.runWriter(), kAnonymousArenaBase);
    world.on_interrupt = {};
    CHECK_RESULT(world.memory.protect(GuestVA{kAnonymousArenaBase},
                                       70 * kGuestPageSize, PermAll));
    for (size_t index = 0; index < world.engines.size(); ++index) {
        for (uint64_t tag : {0u, 1u, 2u}) {
            world.runTarget(index, tag, 99);
        }
    }

    world.resetTargets();
    world.warmAll();
    world.on_interrupt = [&](uc_engine* cpu, uint32_t intno) {
        CHECK_EQ(intno, 2);
        CHECK_RESULT(world.memory.unmap(GuestVA{kAnonymousArenaBase}, 70 * kGuestPageSize));
        auto mapped = world.memory.mapFixed(GuestVA{kAnonymousArenaBase},
                                             70 * kGuestPageSize, PermAll,
                                             "guest-smc-target", false, true);
        CHECK_RESULT(mapped);
        CHECK_EQ(uc_emu_stop(cpu), UC_ERR_OK);
    };
    CHECK_EQ(world.runWriter(), kAnonymousArenaBase);
    world.on_interrupt = {};
    for (size_t index = 0; index < world.engines.size(); ++index) {
        for (uint64_t tag : {0u, 1u, 2u}) {
            world.runUndefinedTarget(index, tag);
        }
    }

    // More unique pages than the bounded queue can hold must all propagate.
    world.resetTargets();
    for (size_t index = 0; index < world.engines.size(); ++index) {
        for (size_t page = 0; page < 70; ++page) {
            world.runTarget(index, 0, 42, page);
        }
    }
    world.writeSweepProgram();
    CHECK_EQ(world.runWriter(), kAnonymousArenaBase + 70 * kGuestPageSize);
    for (size_t index = 0; index < world.engines.size(); ++index) {
        for (size_t page = 0; page < 70; ++page) {
            world.runTarget(index, 0, 99, page);
        }
    }

    // A retired engine must leave no target pointer, and a newly joined
    // engine starts from current bytes before participating in later writes.
    world.removeLastEngine();
    world.writeSinglePageProgram(32);
    world.resetTargets();
    world.runTarget(0, 0, 42);
    CHECK_EQ(world.runWriter(), kAnonymousArenaBase);
    if (world.addEngine()) {
        world.runTarget(1, 0, 99);
        world.resetTargets();
        world.warmAll();
        CHECK_EQ(world.runWriter(), kAnonymousArenaBase);
        world.runTarget(1, 0, 99);
    }
    std::puts("  guest-smc source, peers, aliases, nested run, mapping changes, queue overflow and engine lifecycle checks completed");
}

void runGuestCodeCacheBenchmark() {
    constexpr size_t stores = 4096;
    for (size_t count : {size_t{1}, size_t{8}, size_t{32}}) {
        GuestSmcFixture world;
        if (!world.initialize(count, stores)) {
            return;
        }
        std::array<double, 3> elapsed{};
        for (double& milliseconds : elapsed) {
            world.resetTargets();
            for (size_t index = 0; index < count; ++index) {
                world.runTarget(index, 0, 42);
            }
            const auto start = std::chrono::steady_clock::now();
            CHECK_EQ(world.runWriter(), kAnonymousArenaBase);
            milliseconds = std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - start).count();
            for (size_t index = 0; index < count; ++index) {
                world.runTarget(index, 0, 99);
            }
        }
        std::sort(elapsed.begin(), elapsed.end());
        std::printf("  guest-smc %zu engines, %zu same-page stores: %.3f / %.3f / %.3f ms (median %.3f)\n",
                    count, stores, elapsed[0], elapsed[1], elapsed[2], elapsed[1]);
    }
}

uint64_t readMmio(uc_engine*, uint64_t offset, unsigned size, void* user_data) {
    // Unicorn may split an eight-byte read into smaller device accesses.
    CHECK(offset < sizeof(uint64_t) && size <= sizeof(uint64_t) - offset);
    if (offset >= sizeof(uint64_t) || size > sizeof(uint64_t) - offset) {
        return 0;
    }
    return *static_cast<uint64_t*>(user_data) >> (offset * 8);
}

void runCleanupLifecycle() {
    constexpr uint64_t code = 0x100000;
    constexpr uint64_t mmio = 0x200000;
    // Assembled for AArch64: mov x0,#42; nop; ldr x0,[x1].
    constexpr uint32_t instructions[] = { kMovX0_42, kNop, 0xf9400020 };
    for (bool fault : {false, true}) {
        uc_engine* engine = nullptr;
        CHECK_EQ(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &engine), UC_ERR_OK);
        if (engine == nullptr) {
            return;
        }
        CHECK_EQ(uc_mem_map(engine, code, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
        CHECK_EQ(uc_mem_write(engine, code, instructions, sizeof(instructions)), UC_ERR_OK);
        const uint64_t begin = fault ? code + 8 : code;
        CHECK_EQ(uc_emu_start(engine, begin, code + sizeof(instructions), 0, fault ? 0 : 2),
                 fault ? UC_ERR_READ_UNMAPPED : UC_ERR_OK);
        CHECK_EQ(uc_close(engine), UC_ERR_OK);
    }

    uc_engine* engine = nullptr;
    CHECK_EQ(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &engine), UC_ERR_OK);
    if (engine == nullptr) {
        return;
    }
    uint64_t device_value = 0x55;
    CHECK_EQ(uc_mmio_map(engine, mmio, kGuestPageSize, readMmio, &device_value,
                         nullptr, nullptr), UC_ERR_OK);
    uint64_t readback = 0;
    CHECK_EQ(uc_mem_read(engine, mmio, &readback, sizeof(readback)), UC_ERR_OK);
    CHECK_EQ(readback, device_value);
    CHECK_EQ(uc_close(engine), UC_ERR_OK);
    CHECK_EQ(device_value, 0x55);

    CHECK_EQ(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &engine), UC_ERR_OK);
    if (engine == nullptr) {
        return;
    }
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
    CHECK_EQ(uc_ctl_context_mode(engine, UC_CTL_CONTEXT_MEMORY | UC_CTL_CONTEXT_CPU), UC_ERR_OK);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    CHECK_EQ(uc_mem_map(engine, code, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
    uc_context* saved = nullptr;
    CHECK_EQ(uc_context_alloc(engine, &saved), UC_ERR_OK);
    if (saved != nullptr) {
        CHECK_EQ(uc_context_save(engine, saved), UC_ERR_OK);
        CHECK_EQ(uc_mem_write(engine, code, &device_value, sizeof(device_value)), UC_ERR_OK);
        CHECK_EQ(uc_context_restore(engine, saved), UC_ERR_OK);
        readback = ~0ULL;
        CHECK_EQ(uc_mem_read(engine, code, &readback, sizeof(readback)), UC_ERR_OK);
        CHECK_EQ(readback, 0);
        // Leave a new CoW generation to exercise nested region destruction.
        CHECK_EQ(uc_mem_write(engine, code, &device_value, sizeof(device_value)), UC_ERR_OK);
        CHECK_EQ(uc_context_free(saved), UC_ERR_OK);
    }
    CHECK_EQ(uc_close(engine), UC_ERR_OK);
}

// Compare the public batch API against scalar Unicorn mappings, then execute
// ARM64 loads/stores to check permissions rather than trusting metadata alone.
void runInitialMapBatch() {
    auto scalar = UnicornEngine::create();
    auto batch = UnicornEngine::create();
    CHECK_RESULT(scalar); CHECK_RESULT(batch);
    if (!scalar.ok() || !batch.ok()) { return; }
    uc_engine* cpu = batch.value()->handle();
    std::vector<uint8_t> backing(8 * kGuestPageSize, 0);
    constexpr uint64_t base = 0x200000;
    const auto regionCount = [](uc_engine* engine) {
        uc_mem_region* regions = nullptr;
        uint32_t count = 0;
        CHECK_EQ(uc_mem_regions(engine, &regions, &count), UC_ERR_OK);
        CHECK_EQ(uc_free(regions), UC_ERR_OK);
        return count;
    };
    const uc_mem_map_ptr_entry first{base, kGuestPageSize, UC_PROT_ALL, backing.data()};
    const uc_mem_map_ptr_entry next{base + 2 * kGuestPageSize, kGuestPageSize,
                                    UC_PROT_ALL, backing.data()};
    CHECK_EQ(uc_mem_map_ptr_batch(cpu, nullptr, 0), UC_ERR_OK);
    CHECK_EQ(uc_mem_map_ptr_batch(cpu, nullptr, 1), UC_ERR_ARG);
    CHECK_EQ(uc_mem_map_ptr_batch(cpu, &first, static_cast<size_t>(INT32_MAX)), UC_ERR_ARG);
    std::vector<std::pair<uc_mem_map_ptr_entry, uc_err>> invalid = {
        {{next.address, 0, UC_PROT_ALL, backing.data()}, UC_ERR_ARG},
        {{next.address + 1, next.size, UC_PROT_ALL, backing.data()}, UC_ERR_ARG},
        {{next.address, next.size - 1, UC_PROT_ALL, backing.data()}, UC_ERR_ARG},
        {{next.address, next.size, 8, backing.data()}, UC_ERR_ARG},
        {{next.address, next.size, UC_PROT_ALL, nullptr}, UC_ERR_ARG},
        {{UINT64_MAX - kGuestPageSize + 1, 2 * kGuestPageSize, UC_PROT_ALL, backing.data()}, UC_ERR_ARG},
        {{first.address, next.size, UC_PROT_ALL, backing.data()}, UC_ERR_MAP},
        {{first.address - kGuestPageSize, next.size, UC_PROT_ALL, backing.data()}, UC_ERR_MAP}
    };
    for (const auto& item : invalid) {
        const uc_mem_map_ptr_entry entries[] = {first, item.first};
        CHECK_EQ(uc_mem_map_ptr_batch(cpu, entries, 2), item.second);
        CHECK_EQ(regionCount(cpu), 0);
        // A rejected request must not leave topology deferral enabled.
        CHECK_EQ(uc_mem_map_ptr(cpu, first.address, first.size, first.perms, first.ptr), UC_ERR_OK);
        uint64_t value = 1;
        CHECK_EQ(uc_mem_read(cpu, first.address, &value, sizeof(value)), UC_ERR_OK);
        CHECK_EQ(value, 0);
        CHECK_EQ(uc_mem_unmap(cpu, first.address, first.size), UC_ERR_OK);
    }
    CHECK_EQ(uc_mem_map_ptr(cpu, next.address, next.size, next.perms, next.ptr), UC_ERR_OK);
    const uc_mem_map_ptr_entry collision[] = {first, next};
    CHECK_EQ(uc_mem_map_ptr_batch(cpu, collision, 2), UC_ERR_MAP);
    CHECK_EQ(regionCount(cpu), 1);
    uint64_t missing = 0;
    CHECK_EQ(uc_mem_read(cpu, first.address, &missing, sizeof(missing)), UC_ERR_READ_UNMAPPED);
    CHECK_EQ(uc_mem_unmap(cpu, next.address, next.size), UC_ERR_OK);

    std::vector<uc_mem_map_ptr_entry> entries;
    constexpr uint64_t code_address = 0x180000;
    // LDR x0,[x1]; STR x2,[x1]; SVC #0.
    std::array<uint32_t, kGuestPageSize / sizeof(uint32_t)> code{};
    code[0] = 0xf9400020; code[1] = 0xf9000022; code[2] = kSvc0;
    entries.push_back({code_address, kGuestPageSize, UC_PROT_READ | UC_PROT_EXEC, code.data()});
    for (uint64_t tag : {0u, 1u, 2u}) {
        for (uint32_t perms = 0; perms < 8; ++perms) {
            const uint64_t address = kAnonymousArenaBase + perms * 2 * kGuestPageSize;
            entries.push_back({taggedAlias(address, tag), kGuestPageSize,
                perms, backing.data() + perms * kGuestPageSize});
        }
    }
    for (const auto& entry : entries) {
        CHECK_EQ(uc_mem_map_ptr(scalar.value()->handle(), entry.address, entry.size,
                                entry.perms, entry.ptr), UC_ERR_OK);
    }
    CHECK_EQ(uc_mem_map_ptr_batch(cpu, entries.data(), entries.size()), UC_ERR_OK);
    CHECK_EQ(regionCount(cpu), entries.size());
    for (uc_engine* engine : {scalar.value()->handle(), cpu}) {
        uc_mem_region* regions = nullptr;
        uint32_t count = 0;
        CHECK_EQ(uc_mem_regions(engine, &regions, &count), UC_ERR_OK);
        CHECK_EQ(count, entries.size());
        for (uint32_t index = 0; index < count && index < entries.size(); ++index) {
            CHECK_EQ(regions[index].begin, entries[index].address);
            CHECK_EQ(regions[index].end, entries[index].address + entries[index].size - 1);
            CHECK_EQ(regions[index].perms, entries[index].perms);
        }
        CHECK_EQ(uc_free(regions), UC_ERR_OK);
        for (uint64_t tag : {0u, 1u, 2u}) {
            for (uint32_t perms = 0; perms < 8; ++perms) {
                const uint64_t marker = 0x1122334455660000ULL + perms;
                const uint64_t written = 0xaabbccddeeff0000ULL + perms;
                std::memcpy(backing.data() + perms * kGuestPageSize, &marker, sizeof(marker));
                uint64_t address = taggedAlias(kAnonymousArenaBase + perms * 2 * kGuestPageSize, tag);
                CHECK_EQ(uc_reg_write(engine, UC_ARM64_REG_X1, &address), UC_ERR_OK);
                CHECK_EQ(uc_reg_write(engine, UC_ARM64_REG_X2, &written), UC_ERR_OK);
                CHECK_EQ(uc_emu_start(engine, code_address, code_address + 4, 100000, 0),
                    (perms & UC_PROT_READ) ? UC_ERR_OK : UC_ERR_READ_PROT);
                if (perms & UC_PROT_READ) {
                    uint64_t value = 0;
                    CHECK_EQ(uc_reg_read(engine, UC_ARM64_REG_X0, &value), UC_ERR_OK);
                    CHECK_EQ(value, marker);
                }
                CHECK_EQ(uc_emu_start(engine, code_address + 4, code_address + 8, 100000, 0),
                    (perms & UC_PROT_WRITE) ? UC_ERR_OK : UC_ERR_WRITE_PROT);
                uint64_t value = 0;
                std::memcpy(&value, backing.data() + perms * kGuestPageSize, sizeof(value));
                CHECK_EQ(value, (perms & UC_PROT_WRITE) ? written : marker);
                // All aliases must still observe the same caller-owned bytes.
                CHECK_EQ(uc_mem_read(engine, untagAddress(address),
                                    &value, sizeof(value)), UC_ERR_OK);
                CHECK_EQ(value, (perms & UC_PROT_WRITE) ? written : marker);
                std::memcpy(backing.data() + perms * kGuestPageSize, &kNop, sizeof(kNop));
                CHECK_EQ(uc_emu_start(engine, address, address + 4, 100000, 0),
                    (perms & UC_PROT_EXEC) ? UC_ERR_OK : UC_ERR_FETCH_PROT);
            }
        }
    }
    batch.value()->setSvcTrapHandler([&](uc_engine* running, uint32_t) {
        CHECK_EQ(uc_mem_map_ptr_batch(running, &first, 1), UC_ERR_ARG);
        CHECK_EQ(uc_emu_stop(running), UC_ERR_OK);
    });
    auto run = batch.value()->run(GuestVA{code_address + 8}, {}, 100000);
    CHECK_RESULT(run);
    if (run.ok()) { CHECK_EQ(run.value().err, UC_ERR_OK); }
    CHECK_EQ(regionCount(cpu), entries.size());
    CHECK_EQ(uc_mem_map_ptr_batch(cpu, collision, 2), UC_ERR_OK);
    CHECK_EQ(regionCount(cpu), entries.size() + 2);
    uint64_t appended = 0, expected = 0;
    std::memcpy(&expected, backing.data(), sizeof(expected));
    CHECK_EQ(uc_mem_read(cpu, first.address, &appended, sizeof(appended)), UC_ERR_OK);
    CHECK_EQ(appended, expected);
    CHECK_EQ(uc_mem_unmap(cpu, first.address, first.size), UC_ERR_OK);
    CHECK_EQ(uc_mem_unmap(cpu, next.address, next.size), UC_ERR_OK);
    // Ordinary mutations must use the committed topology after a batch.
    const uint64_t rw = kAnonymousArenaBase + UC_PROT_ALL * 2 * kGuestPageSize;
    CHECK_EQ(uc_mem_protect(cpu, rw, kGuestPageSize, UC_PROT_NONE), UC_ERR_OK);
    CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X1, &rw), UC_ERR_OK);
    CHECK_EQ(uc_emu_start(cpu, code_address, code_address + 4, 100000, 0), UC_ERR_READ_PROT);
    CHECK_EQ(uc_mem_unmap(cpu, rw, kGuestPageSize), UC_ERR_OK);
    CHECK_EQ(uc_mem_read(cpu, rw, &missing, sizeof(missing)), UC_ERR_READ_UNMAPPED);
}

// Use actual observers across four guest CPUs. Partial MAP_FIXED replacement
// must retain both neighbouring pages, permissions and all three aliases.
void runRuntimeMapReplay(size_t count, unsigned rounds) {
    RuntimeMemory memory;
    for (size_t index = 0; index < count; ++index) {
        const GuestVA base{kAnonymousArenaBase + index * 8 * kGuestPageSize};
        CHECK_RESULT(memory.mapFixed(base, 3 * kGuestPageSize, PermReadWrite, "runtime-map", false));
        const uint64_t marker = 0x1122334455660000ULL + index;
        CHECK_RESULT(memory.write(base, &marker, sizeof(marker)));
        CHECK_RESULT(memory.write(GuestVA{base.value() + 2 * kGuestPageSize}, &marker, sizeof(marker)));
    }
    auto backend = UnicornBackend::create(memory);
    CHECK_RESULT(backend);
    if (!backend.ok()) { return; }
    std::vector<std::unique_ptr<UnicornEngine>> engines;
    for (uint32_t tid = 1; tid <= 4; ++tid) {
        auto engine = backend.value()->createEngine({}, {}, tid);
        CHECK_RESULT(engine);
        if (!engine.ok()) {
            for (const auto& prior : engines) { backend.value()->destroyEngine(prior.get()); }
            return;
        }
        engines.push_back(std::move(engine).value());
    }
    memory.setMapObserver(backend.value().get());
    for (unsigned round = 0; round < rounds; ++round) {
        const auto started = std::chrono::steady_clock::now();
        for (size_t operation = 0; operation < 8; ++operation) {
            const size_t index = (operation * 127) % count;
            const uint64_t base = kAnonymousArenaBase + index * 8 * kGuestPageSize;
            const GuestVA middle{base + kGuestPageSize};
            CHECK_RESULT(memory.protect(middle, kGuestPageSize, PermRead));
            CHECK_RESULT(memory.mapFixed(middle, kGuestPageSize, PermReadWrite, "replacement", true));
            CHECK_RESULT(memory.unmap(middle, kGuestPageSize));
            for (const auto& engine : engines) {
                for (uint64_t tag : {0u, 1u, 2u}) {
                    uint64_t value = 0;
                    CHECK_EQ(uc_mem_read(engine->handle(), taggedAlias(middle.value(), tag),
                                        &value, sizeof(value)), UC_ERR_READ_UNMAPPED);
                    for (uint64_t offset : {uint64_t{0}, 2 * kGuestPageSize}) {
                        CHECK_EQ(uc_mem_read(engine->handle(), taggedAlias(base + offset, tag),
                                            &value, sizeof(value)), UC_ERR_OK);
                        CHECK_EQ(value, 0x1122334455660000ULL + index);
                    }
                }
            }
            CHECK_RESULT(memory.mapFixed(middle, kGuestPageSize, PermReadWrite, "restored", false));
            const uint64_t marker = 0xaabbccdd00000000ULL + operation + round;
            CHECK_RESULT(memory.write(middle, &marker, sizeof(marker)));
            for (const auto& engine : engines) {
                for (uint64_t tag : {0u, 1u, 2u}) {
                    uint64_t value = 0;
                    CHECK_EQ(uc_mem_read(engine->handle(), taggedAlias(middle.value(), tag),
                                        &value, sizeof(value)), UC_ERR_OK);
                    CHECK_EQ(value, marker);
                }
            }
        }
        std::printf("  runtime-map-replay: regions=%zu engines=4 operations=8 round=%u seconds=%.6f\n",
            count, round, std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count());
    }
    memory.setMapObserver(nullptr);
    for (const auto& engine : engines) { backend.value()->destroyEngine(engine.get()); }
}

enum class MmioLayout { Shuffled, BeforeBoundary, AtBoundary };

void runRendererMmio(MmioLayout layout) {
    std::array<uint8_t, kGuestPageSize> storage{};
    auto created = UnicornEngine::create();
    CHECK_RESULT(created);
    if (!created.ok()) { return; }
    uc_engine* cpu = created.value()->handle();
    struct MmioState {
        uint64_t offset = 0, written = 0;
        unsigned reads = 0, writes = 0, read_bytes = 0, written_bytes = 0;
    } state;
    constexpr uint64_t marker = 0x1122334455660000ULL;
    const auto read = [](uc_engine*, uint64_t offset, unsigned size, void* opaque) -> uint64_t {
        auto& current = *static_cast<MmioState*>(opaque);
        ++current.reads; current.read_bytes += size; current.offset = offset;
        // One 64-bit register, also accessible through 32-bit bus operations.
        CHECK(size == 4 || size == 8);
        CHECK(offset >= 8 && offset + size <= 16);
        if ((size != 4 && size != 8) || offset < 8 || offset + size > 16) { return 0; }
        const uint64_t mask = size == 8 ? UINT64_MAX : 0xffffffffULL;
        return (0x1122334455660008ULL >> ((offset - 8) * 8)) & mask;
    };
    const auto write = [](uc_engine*, uint64_t offset, unsigned size, uint64_t value, void* opaque) {
        auto& current = *static_cast<MmioState*>(opaque);
        ++current.writes; current.written_bytes += size; current.offset = offset;
        CHECK(size == 4 || size == 8);
        CHECK(offset >= 8 && offset + size <= 16);
        if ((size != 4 && size != 8) || offset < 8 || offset + size > 16) { return; }
        const uint64_t mask = size == 8 ? UINT64_MAX : 0xffffffffULL;
        const unsigned shift = static_cast<unsigned>((offset - 8) * 8);
        current.written = (current.written & ~(mask << shift)) | ((value & mask) << shift);
    };
    constexpr uint64_t code_address = 0x150000;
    uint64_t io_address = 0x220000;
    if (layout == MmioLayout::Shuffled) {
        // Deliberately shuffled, disjoint RAM and MMIO children.
        CHECK_EQ(uc_mem_map(cpu, 0x230000, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
        CHECK_EQ(uc_mmio_map(cpu, io_address, 3 * kGuestPageSize, read, &state, write, &state), UC_ERR_OK);
        CHECK_EQ(uc_mem_map(cpu, code_address, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
        CHECK_EQ(uc_mem_map(cpu, 0x210000, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
    } else {
        // Section 0 is unassigned and section 1 is code. Disjoint read-only
        // aliases put MMIO immediately below or at the old page-offset limit.
        size_t page_size = 0;
        CHECK_EQ(uc_query(cpu, UC_QUERY_PAGE_SIZE, &page_size), UC_ERR_OK);
        CHECK(page_size >= 3);
        if (page_size < 3) { return; }
        const size_t count = page_size - (layout == MmioLayout::BeforeBoundary ? 3 : 2);
        constexpr uint64_t base = 0x300000;
        std::vector<uc_mem_map_ptr_entry> pages;
        pages.reserve(count);
        for (size_t index = 0; index < count; ++index) {
            pages.push_back({base + 2 * index * kGuestPageSize, kGuestPageSize, UC_PROT_READ, storage.data()});
        }
        io_address = base + 2 * count * kGuestPageSize;
        CHECK_EQ(uc_mem_map(cpu, code_address, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
        CHECK_EQ(uc_mem_map_ptr_batch(cpu, pages.data(), pages.size()), UC_ERR_OK);
        CHECK_EQ(uc_mmio_map(cpu, io_address, 3 * kGuestPageSize, read, &state, write, &state), UC_ERR_OK);
    }
    const uint32_t code[] = {0xf9400020, 0xf9000022};
    CHECK_EQ(uc_mem_write(cpu, code_address, code, sizeof(code)), UC_ERR_OK);
    const auto load = [&] {
        uint64_t address = io_address + 8;
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X1, &address), UC_ERR_OK);
        CHECK_EQ(uc_emu_start(cpu, code_address, code_address + 4, 100000, 0), UC_ERR_OK);
        uint64_t value = 0;
        CHECK_EQ(uc_reg_read(cpu, UC_ARM64_REG_X0, &value), UC_ERR_OK);
        CHECK_EQ(value, marker + 8);
        CHECK(state.offset >= 8 && state.offset < 16);
    };
    load(); CHECK(state.reads > 0); CHECK_EQ(state.read_bytes, 8);
    const uint64_t written = 0xaabbccddeeff0011ULL;
    CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X2, &written), UC_ERR_OK);
    CHECK_EQ(uc_emu_start(cpu, code_address + 4, code_address + 8, 100000, 0), UC_ERR_OK);
    CHECK(state.writes > 0); CHECK_EQ(state.written_bytes, 8);
    CHECK_EQ(state.written, written); CHECK(state.offset >= 8 && state.offset < 16);
    CHECK_EQ(uc_mem_unmap(cpu, io_address + kGuestPageSize, kGuestPageSize), UC_ERR_OK);
    uint64_t missing = 0;
    CHECK_EQ(uc_mem_read(cpu, io_address + kGuestPageSize, &missing, sizeof(missing)), UC_ERR_READ_UNMAPPED);
    load(); CHECK_EQ(state.read_bytes, 16);
}

// Warm the guest TLB and translated code before detaching the mapping.
// Host uc_mem_read alone would bypass the guest load's cached translation.
void runUnmapTranslations() {
    constexpr uint64_t code = 0x150000, base = 0x200000;
    constexpr size_t bytes = 3 * kGuestPageSize;
    constexpr uint64_t last = base + bytes - kGuestPageSize;
    constexpr uint32_t load = 0xf9400020; // ldr x0, [x1]
    std::vector<uint32_t> backing(bytes / sizeof(uint32_t));
    auto engine = UnicornEngine::create();
    CHECK_RESULT(engine);
    if (!engine.ok()) { return; }
    uc_engine* cpu = engine.value()->handle();
    CHECK_EQ(uc_mem_map(cpu, code, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
    CHECK_EQ(uc_mem_write(cpu, code, &load, sizeof(load)), UC_ERR_OK);
    CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X1, &last), UC_ERR_OK);
    const auto execute = [&](uint64_t pc) {
        return uc_emu_start(cpu, pc, pc + sizeof(uint32_t), 0, 0);
    };
    const auto checkValue = [&](uint64_t pc, uint64_t expected) {
        CHECK_EQ(execute(pc), UC_ERR_OK);
        uint64_t observed = 0;
        CHECK_EQ(uc_reg_read(cpu, UC_ARM64_REG_X0, &observed), UC_ERR_OK);
        CHECK_EQ(observed, expected);
    };
    const auto attach = [&](uint32_t instruction, uint32_t value) {
        backing.front() = instruction;
        backing[(last - base) / sizeof(uint32_t)] = value;
        CHECK_EQ(uc_mem_map_ptr(cpu, base, bytes, UC_PROT_ALL, backing.data()), UC_ERR_OK);
    };
    attach(kMovX0_42, 123);
    checkValue(base, 42);
    checkValue(code, 123);
    CHECK_EQ(uc_mem_unmap(cpu, base, bytes), UC_ERR_OK);
    CHECK_EQ(execute(code), UC_ERR_READ_UNMAPPED);
    CHECK_EQ(execute(base), UC_ERR_FETCH_UNMAPPED);
    // Reuse the same host pointer. No uc_mem_write can mask a stale block.
    attach(0xd28009a0, 456); // mov x0, #77
    checkValue(base, 77);
    checkValue(code, 456);
}

void runUnmapBenchmark() {
    constexpr uint64_t base = 0x400000;
    constexpr size_t bytes = 128u * 1024u * 1024u;
    auto engine = UnicornEngine::create();
    CHECK_RESULT(engine);
    if (!engine.ok()) { return; }
    uc_engine* cpu = engine.value()->handle();
    for (unsigned round = 0; round < 5; ++round) {
        CHECK_EQ(uc_mem_map(cpu, base, bytes, UC_PROT_READ), UC_ERR_OK);
        const auto start = std::chrono::steady_clock::now();
        const uc_err result = uc_mem_unmap(cpu, base, bytes);
        const auto elapsed = std::chrono::steady_clock::now() - start;
        CHECK_EQ(result, UC_ERR_OK);
        uint8_t byte = 0;
        CHECK_EQ(uc_mem_read(cpu, base + bytes - 1, &byte, 1), UC_ERR_READ_UNMAPPED);
        std::printf("  unmap: bytes=%zu round=%u ns=%lld\n", bytes, round,
            static_cast<long long>(std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count()));
    }
}

// Unicorn's own memory snapshots create overlapping priority layers. They are
// distinct from DuckDroid's address-space copy implementation and exercise the
// renderer's required priority order at several pages and snapshot depths.
void runRendererSnapshots(bool detach) {
    std::vector<uint8_t> temporary(kGuestPageSize);
    auto engine = UnicornEngine::create();
    CHECK_RESULT(engine);
    if (!engine.ok()) { return; }
    uc_engine* cpu = engine.value()->handle();
    constexpr uint64_t code_address = 0x150000, data_address = 0x200000;
    const uint32_t code[] = {0xf9400020, 0x91000400, 0xf9000020};
    CHECK_EQ(uc_mem_map(cpu, code_address, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
    CHECK_EQ(uc_mem_write(cpu, code_address, code, sizeof(code)), UC_ERR_OK);
    CHECK_EQ(uc_mem_map(cpu, data_address, 3 * kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
    constexpr uint64_t original = 0x1122334455667788ULL;
    for (uint64_t page = 0; page < 3; ++page) {
        const uint64_t value = original + page;
        CHECK_EQ(uc_mem_write(cpu, data_address + page * kGuestPageSize, &value, sizeof(value)), UC_ERR_OK);
    }
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
    CHECK_EQ(uc_ctl_context_mode(cpu, UC_CTL_CONTEXT_MEMORY | UC_CTL_CONTEXT_CPU), UC_ERR_OK);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    uc_context* initial = nullptr;
    uc_context* changed = nullptr;
    CHECK_EQ(uc_context_alloc(cpu, &initial), UC_ERR_OK);
    CHECK_EQ(uc_context_alloc(cpu, &changed), UC_ERR_OK);
    if (initial == nullptr || changed == nullptr) {
        if (initial != nullptr) { CHECK_EQ(uc_context_free(initial), UC_ERR_OK); }
        if (changed != nullptr) { CHECK_EQ(uc_context_free(changed), UC_ERR_OK); }
        return;
    }
    CHECK_EQ(uc_context_save(cpu, initial), UC_ERR_OK);
    const auto increment = [&](uint64_t page) {
        const uint64_t address = data_address + page * kGuestPageSize;
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X1, &address), UC_ERR_OK);
        CHECK_EQ(uc_emu_start(cpu, code_address, code_address + sizeof(code), 100000, 0), UC_ERR_OK);
    };
    const auto check = [&](uint64_t page, uint64_t expected) {
        uint64_t observed = 0;
        CHECK_EQ(uc_mem_read(cpu, data_address + page * kGuestPageSize, &observed, sizeof(observed)), UC_ERR_OK);
        CHECK_EQ(observed, expected);
    };
    const auto checkMappings = [&]() {
        uc_mem_region* regions = nullptr;
        uint32_t count = 0;
        CHECK_EQ(uc_mem_regions(cpu, &regions, &count), UC_ERR_OK);
        CHECK_EQ(count, 2);
        if (count == 2) {
            CHECK_EQ(regions[0].begin, code_address);
            CHECK_EQ(regions[1].begin, data_address);
            CHECK_EQ(regions[1].end, data_address + 3 * kGuestPageSize - 1);
            CHECK_EQ(regions[1].perms, UC_PROT_ALL);
        }
        CHECK_EQ(uc_free(regions), UC_ERR_OK);
    };
    increment(1); increment(2);
    checkMappings();
    check(0, original); check(1, original + 2); check(2, original + 3);
    CHECK_EQ(uc_context_save(cpu, changed), UC_ERR_OK);
    increment(0); increment(1); increment(2);
    check(0, original + 1); check(1, original + 3); check(2, original + 4);
    if (detach) {
        CHECK_EQ(uc_mem_unmap(cpu, data_address, kGuestPageSize), UC_ERR_ARG);
        CHECK_EQ(uc_mem_unmap(cpu, data_address, 3 * kGuestPageSize), UC_ERR_OK);
        uint64_t unmapped = 0;
        CHECK_EQ(uc_mem_read(cpu, data_address, &unmapped, sizeof(unmapped)), UC_ERR_READ_UNMAPPED);
        // Neither a detached replacement nor a live MMIO mapping belongs
        // to the saved context. Both reuse the original guest address.
        CHECK_EQ(uc_mem_map_ptr(cpu, data_address, kGuestPageSize, UC_PROT_READ,
                                temporary.data()), UC_ERR_OK);
        CHECK_EQ(uc_mem_unmap(cpu, data_address, kGuestPageSize), UC_ERR_OK);
        const auto read = [](uc_engine*, uint64_t, unsigned, void*) -> uint64_t { return 0x55; };
        CHECK_EQ(uc_mmio_map(cpu, data_address, kGuestPageSize, read, nullptr,
                             nullptr, nullptr), UC_ERR_OK);
    }
    CHECK_EQ(uc_context_restore(cpu, changed), UC_ERR_OK);
    checkMappings();
    check(0, original); check(1, original + 2); check(2, original + 3);
    CHECK_EQ(uc_context_restore(cpu, initial), UC_ERR_OK);
    checkMappings();
    for (uint64_t page = 0; page < 3; ++page) { check(page, original + page); }
    CHECK_EQ(uc_context_free(changed), UC_ERR_OK);
    CHECK_EQ(uc_context_free(initial), UC_ERR_OK);
}

// Opt-in measurement of the actual backend thread-engine creation path.
// Keep mapping count, backing, aliases and read checks identical across builds.
void runInitialMapReplayBenchmark() {
    for (size_t count : {1024u, 2048u}) {
        RuntimeMemory memory;
        for (size_t index = 0; index < count; ++index) {
            const GuestVA address{kAnonymousArenaBase + index * 2 * kGuestPageSize};
            CHECK_RESULT(memory.mapFixed(address, kGuestPageSize,
                static_cast<uint32_t>(index % 8), "map-replay", false));
            const uint64_t marker = index + 0x1122334455660000ULL;
            CHECK_RESULT(memory.write(address, &marker, sizeof(marker)));
        }
        auto backend = UnicornBackend::create(memory);
        CHECK_RESULT(backend);
        if (!backend.ok()) { return; }
        for (unsigned round = 0; round < 3; ++round) {
            const auto started = std::chrono::steady_clock::now();
            auto engine = backend.value()->createEngine({}, {}, round + 1);
            const double seconds = std::chrono::duration<double>(
                std::chrono::steady_clock::now() - started).count();
            CHECK_RESULT(engine);
            if (!engine.ok()) { return; }
            for (size_t index : {size_t{0}, count / 2, count - 1}) {
                for (uint64_t tag : {0u, 1u, 2u}) {
                    uint64_t value = 0;
                    CHECK_EQ(uc_mem_read(engine.value()->handle(), taggedAlias(
                        kAnonymousArenaBase + index * 2 * kGuestPageSize, tag),
                        &value, sizeof(value)), UC_ERR_OK);
                    CHECK_EQ(value, index + 0x1122334455660000ULL);
                }
            }
            uc_mem_region* regions = nullptr;
            uint32_t mapped_count = 0;
            CHECK_EQ(uc_mem_regions(engine.value()->handle(), &regions, &mapped_count), UC_ERR_OK);
            CHECK_EQ(mapped_count, 3 * count);
            CHECK_EQ(uc_free(regions), UC_ERR_OK);
            std::printf("  initial-map-replay: regions=%zu aliases=%zu round=%u seconds=%.6f\n",
                count, 3 * count, round, seconds);
            backend.value()->destroyEngine(engine.value().get());
        }
    }
}

void runDelegatedRamStore() {
    constexpr uint64_t code = 0x10000, data = 0x20000, target = data + 0x24;
    constexpr uint32_t store = 0xb9000022; // str w2, [x1]
    uc_engine *cpu = nullptr;
    CHECK_EQ(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &cpu), UC_ERR_OK);
    if (!cpu) return;
    CHECK_EQ(uc_mem_map(cpu, code, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
    CHECK_EQ(uc_mem_map(cpu, data, kGuestPageSize, UC_PROT_READ | UC_PROT_WRITE), UC_ERR_OK);
    CHECK_EQ(uc_mem_write(cpu, code, &store, sizeof(store)), UC_ERR_OK);
    CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X1, &target), UC_ERR_OK);
    auto step = [&](uint64_t value, uc_err result, uint32_t expected) {
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X2, &value), UC_ERR_OK);
        CHECK_EQ(uc_emu_start(cpu, code, code + 4, 0, 0), result);
        uint32_t word = 0;
        CHECK_EQ(uc_mem_read(cpu, target, &word, sizeof(word)), UC_ERR_OK);
        CHECK_EQ(word, expected);
    };
    struct State {
        unsigned calls = 0;
        bool reject = true;
        std::array<uint8_t, 4> sink{};
    } state;
    const auto delegate = +[](void *opaque, uint64_t address, const void *bytes, size_t size) {
        auto &owner = *static_cast<State *>(opaque);
        ++owner.calls;
        CHECK_EQ(address, target);
        CHECK_EQ(size, owner.sink.size());
        if (owner.reject || size != owner.sink.size()) return UC_ERR_RESOURCE;
        std::memcpy(owner.sink.data(), bytes, size);
        return UC_ERR_OK;
    };
    constexpr uint32_t sentinel = 0xaabbccdd, payload = 0x11223344;
    step(sentinel, UC_ERR_OK, sentinel); // Warm the direct RAM path.
    uint8_t token = 0;
    uint8_t *marker = &token;
    CHECK_EQ(uc_set_ram_write_marker(cpu, [](const void *opaque, uint64_t page) {
        return page == data ? *static_cast<uint8_t *const *>(opaque) : nullptr;
    }, &marker), UC_ERR_OK);
    CHECK_EQ(uc_set_ram_store_handler(cpu, &token, nullptr, &state), UC_ERR_ARG);
    CHECK_EQ(uc_set_ram_store_handler(cpu, &token, delegate, &state), UC_ERR_OK);
    step(payload, UC_ERR_RESOURCE, sentinel);
    CHECK_EQ(state.calls, 1);
    state.reject = false;
    // The delegate owns the transfer. A second RAM write would alter the sentinel.
    step(payload, UC_ERR_OK, sentinel);
    const std::array<uint8_t, 4> little_endian{0x44, 0x33, 0x22, 0x11};
    CHECK(state.sink == little_endian);
    CHECK_EQ(uc_mem_protect(cpu, data, kGuestPageSize, UC_PROT_READ), UC_ERR_OK);
    step(payload, UC_ERR_WRITE_PROT, sentinel);
    CHECK_EQ(state.calls, 2);
    CHECK_EQ(token, 0);
    CHECK_EQ(uc_mem_protect(cpu, data, kGuestPageSize, UC_PROT_READ | UC_PROT_WRITE), UC_ERR_OK);
    CHECK_EQ(uc_set_ram_store_handler(cpu, nullptr, nullptr, nullptr), UC_ERR_OK);
    step(payload, UC_ERR_OK, payload);
    CHECK_EQ(state.calls, 2);
    CHECK_EQ(token, 1);
    CHECK_EQ(uc_close(cpu), UC_ERR_OK);
}

// A failed exclusive has no store side effects, even when the original
// and competing writes target an already mapped, writable RAM page.
void runExclusiveCommit() {
    constexpr uint64_t code = 0x10000, data = 0x20000;
    struct Transfer { uint32_t load, store; unsigned size; bool pair; };
    // llvm-mc -triple=aarch64. Load from [X1] to register 2 (pair 2/5),
    // attempt to store register 4 (pair 4/6), return the status in W3.
    constexpr Transfer transfers[] = {
        {0x085ffc22, 0x0803fc24, 1, false}, {0x485ffc22, 0x4803fc24, 2, false},
        {0x885ffc22, 0x8803fc24, 4, false}, {0xc85ffc22, 0xc803fc24, 8, false},
        {0x887f9422, 0x88239824, 4, true},  {0xc87f9422, 0xc8239824, 8, true},
    };
    for (const auto &op : transfers) {
        uc_engine *cpu = nullptr;
        CHECK_EQ(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &cpu), UC_ERR_OK);
        if (!cpu) return;
        CHECK_EQ(uc_mem_map(cpu, code, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
        CHECK_EQ(uc_mem_map(cpu, data, kGuestPageSize, UC_PROT_READ | UC_PROT_WRITE), UC_ERR_OK);
        const uint32_t insns[] = {op.load, op.store, 0xd5033f5f}; // CLREX
        CHECK_EQ(uc_mem_write(cpu, code, insns, sizeof(insns)), UC_ERR_OK);
        uint8_t marked = 0;
        uint8_t *flag = &marked;
        CHECK_EQ(uc_set_ram_write_marker(cpu, [](const void *opaque, uint64_t page) {
            return page == data ? *static_cast<uint8_t *const *>(opaque) : nullptr;
        }, &flag), UC_ERR_OK);
        unsigned writes = 0;
        uc_hook hook;
        auto onWrite = +[](uc_engine *, uc_mem_type, uint64_t, int, int64_t, void *opaque) {
            ++*static_cast<unsigned *>(opaque);
        };
        CHECK_EQ(uc_hook_add(cpu, &hook, UC_HOOK_MEM_WRITE, reinterpret_cast<void *>(onWrite),
                             &writes, 1, 0), UC_ERR_OK);
        const uint64_t first = 0x9988776655443322ULL, second = 0xabcdef013456789aULL;
        const uint64_t sentinel = 0xffffabcd12345678ULL;
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X1, &data), UC_ERR_OK);
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X4, &first), UC_ERR_OK);
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X6, &second), UC_ERR_OK);
        auto step = [&](unsigned index, uc_err result = UC_ERR_OK) {
            auto pc = code + 4 * index;
            CHECK_EQ(uc_emu_start(cpu, pc, pc + 4, 0, 0), result);
        };
        auto checkReg = [&](int reg, uint64_t expected) {
            uint64_t got = 0;
            CHECK_EQ(uc_reg_read(cpu, reg, &got), UC_ERR_OK);
            CHECK_EQ(got, expected);
        };
        std::array<uint8_t, 16> expected{};
        auto checkStore = [&](uint64_t status, unsigned count, bool committed) {
            checkReg(UC_ARM64_REG_X3, status);
            CHECK_EQ(writes, count);
            CHECK_EQ(marked, committed);
            std::array<uint8_t, 16> bytes{};
            CHECK_EQ(uc_mem_read(cpu, data, bytes.data(), bytes.size()), UC_ERR_OK);
            CHECK(bytes == expected);
        };
        expected.fill(0x33);
        CHECK_EQ(uc_mem_write(cpu, data, expected.data(), expected.size()), UC_ERR_OK);
        step(1); // no reservation
        checkStore(1, 0, false);
        step(0);
        step(2);
        step(1);
        checkStore(1, 0, false);
        step(0);
        // Change the last byte, including the upper half of each pair.
        expected[op.size * (op.pair ? 2 : 1) - 1] = 0x34;
        CHECK_EQ(uc_mem_write(cpu, data, expected.data(), expected.size()), UC_ERR_OK);
        step(1);
        checkStore(1, 0, false);

        writes = marked = 0;
        CHECK_EQ(uc_mem_protect(cpu, data, kGuestPageSize, UC_PROT_WRITE), UC_ERR_OK);
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X2, &sentinel), UC_ERR_OK);
        step(0, UC_ERR_READ_PROT);
        checkReg(UC_ARM64_REG_PC, code);
        checkReg(UC_ARM64_REG_X2, sentinel);
        CHECK_EQ(uc_mem_protect(cpu, data, kGuestPageSize, UC_PROT_READ), UC_ERR_OK);
        step(0);
        CHECK_EQ(uc_reg_write(cpu, UC_ARM64_REG_X3, &sentinel), UC_ERR_OK);
        step(1, UC_ERR_WRITE_PROT);
        checkReg(UC_ARM64_REG_PC, code + 4);
        checkStore(sentinel, 1, false); // write attempted, no bytes committed
        CHECK_EQ(uc_mem_protect(cpu, data, kGuestPageSize, UC_PROT_ALL), UC_ERR_OK);
        step(1);
        std::memcpy(expected.data(), &first, op.size);
        if (op.pair) std::memcpy(expected.data() + op.size, &second, op.size);
        checkStore(0, op.pair && op.size == 8 ? 3 : 2, true);
        CHECK_EQ(uc_close(cpu), UC_ERR_OK);
    }
}

// Mix emulator-owned and caller-owned backing, fragmented protections and
// holes. Closing must release its own regions while preserving host buffers.
void runEngineCleanup(size_t count) {
    uc_engine* engine = nullptr;
    CHECK_EQ(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &engine), UC_ERR_OK);
    if (engine == nullptr) {
        return;
    }
    constexpr uint64_t base = 0x100000;
    constexpr size_t bytes = 2 * kGuestPageSize;
    std::vector<uint8_t> external(bytes, 0);
    constexpr uint64_t marker = 0x1122334455667788ULL;
    std::memcpy(external.data(), &marker, sizeof(marker));
    for (size_t index = 0; index < count; ++index) {
        const uint64_t address = base + index * 4 * kGuestPageSize;
        const uc_err mapped = index % 2 == 0
            ? uc_mem_map(engine, address, bytes, UC_PROT_ALL)
            : uc_mem_map_ptr(engine, address, bytes, UC_PROT_ALL, external.data());
        CHECK_EQ(mapped, UC_ERR_OK);
        if (mapped != UC_ERR_OK) {
            break;
        }
        CHECK_EQ(uc_mem_write(engine, address, &marker, sizeof(marker)), UC_ERR_OK);
        CHECK_EQ(uc_mem_protect(engine, address + kGuestPageSize,
                                kGuestPageSize, UC_PROT_READ), UC_ERR_OK);
        if (index % 64 == 0) {
            CHECK_EQ(uc_mem_unmap(engine, address + kGuestPageSize, kGuestPageSize), UC_ERR_OK);
        }
        uint64_t value = 0;
        CHECK_EQ(uc_mem_read(engine, address, &value, sizeof(value)), UC_ERR_OK);
        CHECK_EQ(value, marker);
    }
    if (count == 0) {
        uint64_t unmapped = 0;
        CHECK_EQ(uc_mem_read(engine, base, &unmapped, sizeof(unmapped)), UC_ERR_READ_UNMAPPED);
    }
    const auto started = std::chrono::steady_clock::now();
    CHECK_EQ(uc_close(engine), UC_ERR_OK);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    std::printf("  close %zu fragmented mappings: %.3f ms\n", count,
                std::chrono::duration<double, std::milli>(elapsed).count());
    uint64_t value = 0;
    std::memcpy(&value, external.data(), sizeof(value));
    CHECK_EQ(value, marker);
    external.back() = 0x5a;
    CHECK_EQ(external.back(), 0x5a);
}

} // namespace

int main() {
    if (std::getenv("DUCKEMU_MAP_BENCH") != nullptr) {
        runUnmapBenchmark();
        runInitialMapReplayBenchmark();
        runRuntimeMapReplay(256, 3);
        runRuntimeMapReplay(1024, 3);
        return test::finish("memory_map_replay_benchmark");
    }
    runMemoryTests();
    runInitialMapBatch();
    runRuntimeMapReplay(24, 1);
    runUnmapTranslations();
    runRendererSnapshots(false);
    runRendererSnapshots(true);
    runRendererMmio(MmioLayout::Shuffled);
    runRendererMmio(MmioLayout::BeforeBoundary);
    runRendererMmio(MmioLayout::AtBoundary);
    runFaultCodeSnapshots();
    runTranslationCacheBudget();
    runDiscardPages();
    runMemoryUsage();
    runPartialUnmap();
    runProtectedSnapshot();
    runSparseBackingGranularity();
    runAnonymousNames();
    runFileSlices();
    runFileDiscard();
    runPrivatePageMarkers();
    runSharedFileImages();
    runForkAdvice();
    runAddressSpaceCopy();
    runDiscardCodeCache();
    runCodePermissionChanges();
    runGuestCodeCache();
    if (std::getenv("DUCKEMU_SMC_BENCH") != nullptr) {
        runGuestCodeCacheBenchmark();
    }
    runCleanupLifecycle();
    runDelegatedRamStore();
    runExclusiveCommit();
    runEngineCleanup(0);
    runEngineCleanup(1024);
    runEngineCleanup(2048);
    return test::finish("memory_test");
}
