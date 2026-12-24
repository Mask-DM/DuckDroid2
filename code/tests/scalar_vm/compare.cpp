// SPDX-License-Identifier: GPL-2.0-only
// Compare the C model on two architectures, direct arithmetic and independent ARM64 code.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "examples.h"
#include "runtime/instance/runtime_instance.hpp"

using namespace duckemu;
using namespace duckemu::runtime;
namespace fs = std::filesystem;

namespace {
using Image = std::array<uint8_t, 32>;
static_assert(std::is_trivially_copyable_v<ExampleRun> && sizeof(ExampleRun) <= 4096);

template<class T> T checked(Result<T> result) {
    if (!result.ok()) throw std::runtime_error(result.error().message);
    if constexpr (!std::is_void_v<T>) return std::move(result).value();
}

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

struct Fixture {
    RuntimeInstance& guest;
    uint64_t arithmetic;
    uint64_t model;
    GuestVA runExample;
    GuestVA record;
    GuestVA data;

    uint64_t call(GuestVA entry, const std::array<uint64_t, 8>& args,
                  uint64_t module, const fs::path& traceDir = {}) const {
        if (!traceDir.empty()) {
            const auto range = checked(guest.moduleRange(module));
            observer::InsnTraceOptions trace;
            trace.begin = range.base;
            trace.size = range.span;
            trace.directory = traceDir.string();
            trace.exclusive_files = true;
            checked(guest.startInsnTrace(trace));
        }
        auto result = guest.callFunction(entry, args);
        if (!traceDir.empty()) guest.stopInsnTrace();
        auto outcome = checked(std::move(result));
        require(!outcome.exit_code && !outcome.termination_signal, "guest terminated before returning");
        return outcome.return_value;
    }

    // Both executions receive the same initial bytes, including unused slots.
    void compare(Program program, ExampleRun& host, const std::string& name,
                 const fs::path& traceDir = {}) const {
        checked(guest.writeMemory(record, &host, sizeof host));
        auto status = run_example(program, &host);
        const auto& out = host.result;
        require(status == VM_OK && out.tag, name + " C status " + std::to_string(status) +
                " at word " + std::to_string(out.pc));
        auto rc = call(runExample, {static_cast<uint64_t>(program), record.value()}, model, traceDir);
        ExampleRun arm{};
        checked(guest.readMemory(record, &arm, sizeof arm));
        require(rc == VM_OK && arm.result.tag == out.tag && arm.result.value == out.value &&
                arm.result.pc == out.pc && arm.result.steps == out.steps &&
                out.steps <= std::size(host.positions), name + " ARM64 model output");
        require(!std::memcmp(host.slots, arm.slots, sizeof host.slots) &&
                !std::memcmp(host.bytes, arm.bytes, sizeof host.bytes), name + " ARM64 model state");
        for (size_t i = 0; i < out.steps; ++i)
            require(host.positions[i] == arm.positions[i], name + " model step " + std::to_string(i));
        if (!traceDir.empty()) {
            std::ofstream log(traceDir / "steps.tsv");
            log << "step\tarm_word\thost_word\n";
            for (size_t i = 0; i < out.steps; ++i)
                log << i << '\t' << arm.positions[i] << '\t' << host.positions[i] << '\n';
            log.close();
            require(bool(log), name + " could not save model steps");
        }
    }
};

void checkSum(const Fixture& f) {
    const auto entry = checked(f.guest.lookupSymbol(f.arithmetic, "sum_to"));
    for (unsigned n = 0; n <= 24; ++n) {
        ExampleRun run{};
        run.slots[0].value = n;
        run.slots[4].value = 1;
        const auto name = "sum n=" + std::to_string(n);
        f.compare(SUM_TO, run, name);
        const auto expected = plain_sum(n);
        const auto actual = f.call(entry, {n}, f.arithmetic);
        const auto& out = run.result;
        require(out.tag == 13 && out.value == expected && actual == expected &&
                out.steps == 6 + 7 * n && out.pc == 43, name);
    }
    std::cout << "sum_to: 25 passed\n";
}

void checkDecisions(const Fixture& f) {
    const auto entry = checked(f.guest.lookupSymbol(f.arithmetic, "decisions"));
    constexpr int64_t pairs[][2] = {{9, 4}, {4, 9}, {0, 0}, {-1, 0},
                                    {INT64_MIN, INT64_MAX}, {INT64_MAX, INT64_MIN}};
    constexpr uint64_t seeds[] = {0, UINT32_MAX, UINT64_C(1) << 32, UINT64_MAX};
    for (auto [a, b] : pairs) {
        for (uint64_t seed : seeds) {
            ExampleRun run{};
            run.slots[0].value = a;
            run.slots[1].value = b;
            run.slots[2].value = seed;
            run.slots[4].value = 1;
            const auto name = "decisions a=" + std::to_string(a) + " b=" + std::to_string(b) +
                              " seed=" + std::to_string(seed);
            auto actual = f.call(entry, {run.slots[0].value, run.slots[1].value, seed}, f.arithmetic);
            f.compare(DECISIONS, run, name);
            const uint64_t condition = ((seed >> 32) << 32) | (a < b);
            const auto expected = plain_decisions(a, b, seed);
            const auto& out = run.result;
            require(run.slots[2].value == condition && out.tag == 13 && out.value == expected &&
                    actual == expected && out.steps == (a < b ? 5u : 4u) &&
                    run.positions[3] == (a < b ? 18u : 24u), name);
        }
    }
    std::cout << "decisions: " << std::size(pairs) * std::size(seeds) << " passed\n";
}

Image makeInput(unsigned pattern, unsigned offset, unsigned n) {
    constexpr int16_t values[] = {0, 1, -1, 32767, -32768, 257, -256, 3};
    Image image;
    image.fill(0xa5);
    for (unsigned i = 0; i < n; ++i) {
        const uint16_t x = values[pattern < 5 ? pattern : (pattern + i) % std::size(values)];
        image[offset + i * 2] = x & 255;
        image[offset + i * 2 + 1] = x >> 8;
    }
    return image;
}

void checkSuffix(const Fixture& f, GuestVA entry, const Image& input, unsigned offset,
                 unsigned n, const std::string& name, const fs::path& traces = {}) {
    Image expected = input, actual{};
    const auto total = static_cast<uint64_t>(suffix_sums(expected.data() + offset, n));
    ExampleRun run{};
    std::copy(input.begin(), input.end(), run.bytes);
    run.base = f.data.value();
    run.slots[0].value = run.base + offset;
    run.slots[1].value = n;
    run.slots[2].value = 1;
    run.slots[5].value = UPPER;
    f.compare(SUFFIX16, run, name, traces.empty() ? fs::path{} : traces / ("model-" + name));
    constexpr size_t loop[] = {0, 5, 11, 18, 22, 28, 32};
    const auto& out = run.result;
    require(out.steps == std::size(loop) * n + 2 && run.positions[out.steps - 2] == 0 &&
            run.positions[out.steps - 1] == 35, name + " loop exit");
    for (size_t i = 0; i < out.steps - 2; ++i)
        require(run.positions[i] == loop[i % std::size(loop)], name + " step " + std::to_string(i));

    checked(f.guest.writeMemory(f.data, input.data(), input.size()));
    const auto returned = f.call(entry, {run.base + offset, n}, f.arithmetic,
                                 traces.empty() ? fs::path{} : traces / name);
    checked(f.guest.readMemory(f.data, actual.data(), actual.size()));
    require(out.tag == 12 && out.value == total && returned == total, name + " return value");
    for (size_t i = 0; i < expected.size(); ++i)
        require(run.bytes[i] == expected[i] && actual[i] == expected[i],
                name + " buffer byte " + std::to_string(i));
}

void checkArrays(const Fixture& f, const fs::path& traces) {
    const auto entry = checked(f.guest.lookupSymbol(f.arithmetic, "suffix16"));
    unsigned count = 0;
    for (unsigned pattern = 0; pattern < 8; ++pattern)
        for (unsigned offset : {0u, 1u})
            for (unsigned n = 0; offset + 2 * n <= Image{}.size(); ++n) {
                checkSuffix(f, entry, makeInput(pattern, offset, n), offset, n,
                            "suffix16 pattern=" + std::to_string(pattern) +
                            " offset=" + std::to_string(offset) + " n=" + std::to_string(n));
                ++count;
            }
    std::cout << "suffix16: " << count << " passed\n";
    if (!traces.empty()) {
        auto input = makeInput(7, 1, 6);
        checkSuffix(f, entry, input, 1, 6, "mixed", traces);
        input[1 + 2 * 5] = 1;  // Change only the last element's low byte (-32768 -> -32767).
        checkSuffix(f, entry, input, 1, 6, "changed", traces);
        std::cout << "traces: " << traces << '\n';
    }
}
}  // namespace

int main(int argc, char** argv) try {
    fs::path traces;
    if (argc != 1) {
        if (argc != 3 || std::string_view(argv[1]) != "--trace-dir" || !fs::path(argv[2]).is_absolute()) {
            std::cerr << "usage: scalar_vm_compare [--trace-dir NEW_ABSOLUTE_DIRECTORY]\n";
            return 2;
        }
        require(SCALAR_TRACE, "rebuild with DUCKEMU_ENABLE_TRACE=ON to record instructions");
        traces = argv[2];
        require(fs::create_directory(traces), "trace directory exists: " + traces.string());
    }
    RuntimeConfig config;
    config.library_search_paths = {SCALAR_PLATFORM "/bootstrap", SCALAR_PLATFORM};
    auto guest = checked(RuntimeInstance::create(config));
    const auto arithmetic = checked(guest->loadLibrary(SCALAR_FIXTURE));
    const auto model = checked(guest->loadLibrary(SCALAR_MODEL));
    const Fixture f{*guest, arithmetic, model, checked(guest->lookupSymbol(model, "run_example")),
                    checked(guest->mapMemory(4096, PermReadWrite, "C model state")),
                    checked(guest->mapMemory(4096, PermReadWrite, "suffix array"))};
    checkSum(f);
    checkDecisions(f);
    checkArrays(f, traces);
    return 0;
} catch (const std::exception& error) {
    std::cerr << "scalar_vm_compare: " << error.what() << '\n';
    return 1;
}
