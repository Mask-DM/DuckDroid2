// SPDX-License-Identifier: GPL-2.0-only
// M8 gate: instruction-level trace over one region.
//
// trace_main calls trace_ext (mapped in its own region). The trace range is
// trace_main only, so:
//   - code.log has one line per trace_main instruction, no trace_ext lines;
//   - bl.log has the blr target;
//   - rw.log is empty (the fixture touches no data memory);
//   - threads.tsv records the main tid.

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/loader/module_registry.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/memory/region.hpp"
#include "support/blob_loader.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

std::string readFile(const std::string& path) {
    std::ifstream input(path);
    if (!input) {
        CHECK(false);
        return {};
    }
    std::ostringstream text;
    text << input.rdbuf();
    return text.str();
}

std::vector<std::string> splitLines(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        lines.push_back(line);
    }
    return lines;
}

std::vector<std::string> splitTabs(const std::string& line) {
    std::vector<std::string> fields;
    size_t start = 0;
    while (true) {
        const size_t tab = line.find('\t', start);
        if (tab == std::string::npos) {
            fields.push_back(line.substr(start));
            return fields;
        }
        fields.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }
}

uint64_t parseHex(std::string_view text) {
    const std::string value(text);
    return std::strtoull(value.c_str(), nullptr, 16);
}

bool contains(std::string_view haystack, std::string_view needle) {
    return haystack.find(needle) != std::string_view::npos;
}

Result<GuestVA> loadBlob(RuntimeInstance& guest, std::string_view name,
                         std::string_view region_name, std::vector<uint8_t>& bytes) {
    auto blob = test::loadBlob(name);
    if (!blob.ok()) {
        return blob.error();
    }
    bytes = std::move(blob).value();
    auto region = guest.mapMemory(bytes.size(), PermRead | PermExec, region_name);
    if (!region.ok()) {
        return region.error();
    }
    auto written = guest.writeMemory(region.value(), bytes.data(), bytes.size());
    if (!written.ok()) {
        return written.error();
    }
    return region.value();
}

void checkMemoryEvents(RuntimeInstance& guest) {
    // Each interleaved vector operation generates 64 byte accesses. A later
    // call writes one more byte, which the caller reads after returning.
    constexpr uint32_t code[] = {
        0x4cdf0000, 0x4c9f0000, // ld4, st4 {v0.16b-v3.16b}, [x0], #64
        0xaa1e03ef, 0x94000003, // mov x15, x30; bl outside
        0x39400000, 0xd65f01e0, // ldrb w0, [x0]; ret x15
        0x528000e1, 0x39000001, 0xd65f03c0, // outside: mov w1, #7; strb w1, [x0]; ret
    };
    auto entry = guest.mapMemory(kGuestPageSize, PermReadExec, "interleaved-code");
    auto data = guest.mapMemory(kGuestPageSize, PermReadWrite, "interleaved-data");
    CHECK_RESULT(entry);
    CHECK_RESULT(data);
    if (!entry.ok() || !data.ok()) return;
    CHECK_RESULT(guest.writeMemory(entry.value(), code, sizeof(code)));
    const GuestVA base = data.value() + 0x100;
    std::array<uint8_t, 129> input{};
    for (size_t i = 0; i < 64; ++i) input[i] = static_cast<uint8_t>(i + 1);

    auto capture = [&](const char* name, size_t size, uint64_t limit) {
        CHECK_RESULT(guest.writeMemory(base, input.data(), input.size()));
        observer::InsnTraceOptions options;
        options.directory = std::string(DUCKEMU_TRACE_DIR) + name;
        options.begin = entry.value();
        options.size = size;
        options.max_instructions = limit;
        CHECK_RESULT(guest.startInsnTrace(options));
        std::array<uint64_t, 8> args{base.value()};
        auto call = guest.callFunction(entry.value(), args);
        guest.stopInsnTrace();
        CHECK_RESULT(call);
        if (call.ok()) CHECK_EQ(call.value().return_value, 7);
        std::array<uint8_t, 64> copied{};
        CHECK_RESULT(guest.readMemory(base + 64, copied.data(), copied.size()));
        CHECK(std::memcmp(input.data(), copied.data(), copied.size()) == 0);

        const bool full = size == sizeof(code);
        const auto lines = splitLines(readFile(options.directory + "/code.log"));
        CHECK_EQ(lines.size(), limit ? limit : size / 4);
        std::vector<std::vector<std::string>> events;
        for (const auto& line : splitLines(readFile(options.directory + "/rw.log"))) {
            const auto fields = splitTabs(line);
            if (fields.size() == 3 && (fields[1] == "r" || fields[1] == "w")) events.push_back(fields);
        }
        const size_t expected = limit ? 128 : (full ? 130 : 129);
        CHECK_EQ(events.size(), expected);
        if (events.size() != expected) return;
        auto check = [&](size_t i, uint64_t index, const char* kind, size_t offset) {
            CHECK_EQ(parseHex(events[i][0]), index);
            CHECK(events[i][1] == kind);
            CHECK_EQ(parseHex(events[i][2]), base.value() + offset);
        };
        for (size_t i = 0; i < 64; ++i) {
            check(i, 0, "r", i);
            check(i + 64, 1, "w", i + 64);
        }
        if (!limit) {
            if (full) check(128, 5, "w", 128);
            check(expected - 1, full ? 7 : 4, "r", 128);
        }
    };
    capture("/08_insn_events_full", sizeof(code), 0);
    capture("/08_insn_events_caller", 6 * sizeof(uint32_t), 0);
    capture("/08_insn_events_limit", sizeof(code), 2);
}

void checkStoppedTrace(const std::string& directory) {
    constexpr GuestVA pc{0x10000};
    const uint32_t code[] = {0x91000400, 0x91000400}; // twice add x0,x0,#1
    RuntimeMemory memory;
    loader::ModuleRegistry modules;
    CHECK_RESULT(memory.mapFixed(pc, kGuestPageSize, PermReadExec, "step", false));
    CHECK_RESULT(memory.write(pc, code, sizeof(code)));
    auto backend = UnicornBackend::create(memory);
    CHECK_RESULT(backend);
    if (!backend.ok()) return;
    auto& world = *backend.value();
    auto cpu = world.createEngine({}, {}, 41);
    CHECK_RESULT(cpu);
    if (!cpu.ok()) return;
    observer::InsnTraceOptions options;
    options.directory = directory;
    options.begin = pc;
    options.size = sizeof(code);
    options.max_instructions = 2;
    unsigned stops = 0;
    auto id = world.addAddressHook(pc + 4, [&](observer::HookContext& context) {
        if (++stops == 1) context.requestStop();
    });
    CHECK_RESULT(id);
    CHECK_RESULT(world.startInsnTrace(options, memory, modules, nullptr));
    CHECK_RESULT(cpu.value()->writeRegister(UC_ARM64_REG_X0, 0));
    for (unsigned i = 0; i < 2; ++i) {
        auto result = cpu.value()->run(pc + 4 * i, pc + sizeof(code), 100000);
        CHECK_RESULT(result);
        if (result.ok()) CHECK_EQ(result.value().err, UC_ERR_OK);
        auto x0 = cpu.value()->readRegister(UC_ARM64_REG_X0);
        CHECK_RESULT(x0);
        if (x0.ok()) CHECK_EQ(x0.value(), i + 1);
    }
    // A capped capture must be visible before the rest of the workload
    // finishes. An outer timeout can otherwise lose the entire trace.
    CHECK_EQ(splitLines(readFile(directory + "/code.log")).size(), 2);
    CHECK_EQ(splitLines(readFile(directory + "/threads.tsv")).size(), 1);
    CHECK(world.stopInsnTrace());
    CHECK_EQ(stops, 2);
    const auto lines = splitLines(readFile(directory + "/code.log"));
    CHECK_EQ(lines.size(), 2);
    if (lines.size() == 2) {
        const auto fields = splitTabs(lines[1]);
        CHECK_EQ(fields.size(), 7);
        if (fields.size() == 7) {
            CHECK_EQ(parseHex(fields[1]), pc.value() + 4);
            CHECK(contains(fields[5], "\"X0\":\"0x2\""));
        }
    }
    // Stop tracing while the address subscription stays active.
    CHECK_RESULT(cpu.value()->run(pc, pc + sizeof(code), 100000));
    CHECK_EQ(stops, 3);
    if (id.ok()) CHECK(world.removeAddressHook(id.value()));
    world.destroyEngine(cpu.value().get());
}

} // namespace

int main() {
    checkStoppedTrace(std::string(DUCKEMU_TRACE_DIR) + "/08_insn_trace_stop");
    RuntimeConfig config;
    config.tid = 1;
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) {
        return test::finish("08_insn_trace");
    }
    RuntimeInstance& guest = *created.value();
    checkMemoryEvents(guest);

    std::vector<uint8_t> main_bytes;
    std::vector<uint8_t> ext_bytes;
    auto main_region = loadBlob(guest, "08_trace_main.bin", "trace-main", main_bytes);
    auto ext_region = loadBlob(guest, "08_trace_ext.bin", "trace-ext", ext_bytes);
    CHECK_RESULT(main_region);
    CHECK_RESULT(ext_region);
    if (!main_region.ok() || !ext_region.ok()) {
        return test::finish("08_insn_trace");
    }

    const std::string directory = std::string(DUCKEMU_TRACE_DIR) + "/08_insn_trace";
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    CHECK(!error);

    observer::InsnTraceOptions options;
    options.directory = directory;
    options.begin = main_region.value();
    options.size = main_bytes.size();
    CHECK_RESULT(guest.startInsnTrace(options));
    CHECK(guest.insnTraceActive());

    std::array<uint64_t, 8> args{};
    args[0] = ext_region.value().value();
    auto call = guest.callFunction(main_region.value(), args);
    CHECK_RESULT(call);
    if (call.ok()) {
        CHECK_EQ(call.value().return_value, 8);
    }
    guest.stopInsnTrace();
    CHECK(!guest.insnTraceActive());

    const std::vector<std::string> code = splitLines(readFile(directory + "/code.log"));
    const std::vector<std::string> bl = splitLines(readFile(directory + "/bl.log"));
    const std::string rw = readFile(directory + "/rw.log");
    const std::vector<std::string> threads = splitLines(readFile(directory + "/threads.tsv"));

    CHECK_EQ(code.size(), 7);
    if (code.size() == 7) {
        for (size_t i = 0; i < code.size(); ++i) {
            const auto fields = splitTabs(code[i]);
            CHECK_EQ(fields.size(), 7);
            if (fields.size() != 7) {
                continue;
            }
            CHECK_EQ(parseHex(fields[0]), i);
            CHECK_EQ(parseHex(fields[1]), main_region.value().value() + i * 4);
            CHECK_EQ(parseHex(fields[2]), i * 4);
            // No trace_ext instruction may leak into code.log.
            CHECK(parseHex(fields[1]) != ext_region.value().value());
        }
    }

    // blr x8: reads X8, writes LR, and leaves the traced range.
    if (code.size() == 7) {
        const auto blr = splitTabs(code[3]);
        CHECK_EQ(parseHex(blr[1]), main_region.value().value() + 12);
        CHECK(contains(blr[3], "blr"));
        CHECK(contains(blr[4], "\"X8\""));
        CHECK(contains(blr[5], "\"LR\""));
    }

    // add x0, x0, #1 after trace_ext returned: PRE X0 is the callee's 7.
    if (code.size() == 7) {
        const auto add = splitTabs(code[4]);
        CHECK_EQ(parseHex(add[1]), main_region.value().value() + 16);
        CHECK(contains(add[3], "add"));
        CHECK(contains(add[4], "\"X0\":\"0x7\""));
        CHECK(contains(add[5], "\"X0\":\"0x8\""));
    }

    // bl.log: one index line for the out-of-range call, then its hexdump.
    CHECK(!bl.empty());
    if (!bl.empty()) {
        const auto fields = splitTabs(bl[0]);
        CHECK_EQ(fields.size(), 3);
        if (fields.size() == 3) {
            CHECK_EQ(parseHex(fields[0]), 3);
            CHECK_EQ(parseHex(fields[1]), ext_region.value().value());
            CHECK(fields[2].rfind("0x", 0) == 0);
        }
    }

    CHECK(rw.empty());
    CHECK_EQ(threads.size(), 1);
    if (threads.size() == 1) {
        const auto fields = splitTabs(threads[0]);
        CHECK_EQ(fields.size(), 2);
        if (fields.size() == 2) {
            CHECK_EQ(parseHex(fields[0]), 0);
            CHECK(contains(fields[1], "0x1"));
        }
    }

    // ------------------------------------------------------------------
    // A hook inside the traced range runs before the PRE sample, so the
    // injected value must appear in code.log's reads column.
    // ------------------------------------------------------------------
    const std::string hooked_directory = std::string(DUCKEMU_TRACE_DIR) + "/08_insn_trace_hooked";
    std::filesystem::create_directories(hooked_directory, error);
    options.directory = hooked_directory;
    options.begin = main_region.value();
    options.size = main_bytes.size();
    CHECK_RESULT(guest.startInsnTrace(options));

    int hook_hits = 0;
    auto hook = guest.addAddressHook(GuestVA{main_region.value().value() + 16},
                                     [&](observer::HookContext& ctx) {
        ++hook_hits;
        CHECK_EQ(ctx.hitCount(), 1);
        ctx.writeX(0, 0x20);
    });
    CHECK_RESULT(hook);
    if (hook.ok()) {
        auto hooked_call = guest.callFunction(main_region.value(), args);
        CHECK_RESULT(hooked_call);
        if (hooked_call.ok()) {
            CHECK_EQ(hooked_call.value().return_value, 0x21);
        }
        CHECK(guest.removeAddressHook(hook.value()));
    }
    guest.stopInsnTrace();
    CHECK_EQ(hook_hits, 1);

    const std::vector<std::string> hooked_code =
        splitLines(readFile(hooked_directory + "/code.log"));
    CHECK_EQ(hooked_code.size(), 7);
    if (hooked_code.size() == 7) {
        const auto add = splitTabs(hooked_code[4]);
        CHECK(contains(add[4], "\"X0\":\"0x20\""));
        CHECK(contains(add[5], "\"X0\":\"0x21\""));
    }

    // ------------------------------------------------------------------
    // rw.log: the hook fixture stores and loads 8 bytes at the data pointer.
    // ------------------------------------------------------------------
    std::vector<uint8_t> rw_bytes;
    auto rw_blob = loadBlob(guest, "08_hook.bin", "hook-blob", rw_bytes);
    auto data_region = guest.mapMemory(0x1000, PermReadWrite, "hook-data");
    CHECK_RESULT(rw_blob);
    CHECK_RESULT(data_region);
    if (rw_blob.ok() && data_region.ok()) {
        const std::string rw_directory = std::string(DUCKEMU_TRACE_DIR) + "/08_insn_trace_rw";
        std::filesystem::create_directories(rw_directory, error);
        options.directory = rw_directory;
        options.begin = rw_blob.value();
        options.size = rw_bytes.size();
        CHECK_RESULT(guest.startInsnTrace(options));

        const uint64_t data_address = data_region.value().value() + 0x100;
        std::array<uint64_t, 8> rw_args{};
        rw_args[0] = data_address;
        rw_args[1] = 2;
        auto rw_call = guest.callFunction(rw_blob.value(), rw_args);
        CHECK_RESULT(rw_call);
        if (rw_call.ok()) {
            CHECK_EQ(rw_call.value().return_value, 3);
        }
        guest.stopInsnTrace();

        const std::vector<std::string> rw_lines = splitLines(readFile(rw_directory + "/rw.log"));
        std::vector<std::vector<std::string>> indexes;
        for (const auto& line : rw_lines) {
            const auto fields = splitTabs(line);
            if (fields.size() == 3 && (fields[1] == "r" || fields[1] == "w")) {
                indexes.push_back(fields);
            }
        }
        CHECK_EQ(indexes.size(), 2);
        if (indexes.size() == 2) {
            // str is instruction 2, ldr is instruction 3.
            CHECK_EQ(parseHex(indexes[0][0]), 2);
            CHECK(indexes[0][1] == "w");
            CHECK_EQ(parseHex(indexes[0][2]), data_address);
            CHECK_EQ(parseHex(indexes[1][0]), 3);
            CHECK(indexes[1][1] == "r");
            CHECK_EQ(parseHex(indexes[1][2]), data_address);
        }
        // Two index lines + three hexdump lines each.
        CHECK_EQ(rw_lines.size(), 8);
    }

    return test::finish("08_insn_trace");
}
