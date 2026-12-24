// SPDX-License-Identifier: GPL-2.0-only
// The live-instance side of the MCP: a running instance's memory read through
// the book, a module that names the world holding its symbol table, and the
// dd_case_* tools through cases made for the test. Every number is the test's
// own input or was printed by a tool; none was worked out by hand.

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "mcp/address_book.hpp"
#include "mcp/android_deployment.hpp"
#include "mcp/arguments.hpp"
#include "mcp/art_method_trace.hpp"
#include "mcp/buffer_source.hpp"
#include "mcp/demo_case.hpp"
#include "mcp/java_history.hpp"
#include "mcp/live.hpp"
#include "mcp/record_file.hpp"
#include "mcp/server.hpp"
#include "mcp/tools.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/jni/world/art_process.hpp"
#include "runtime/jni/world/java_world.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using duckemu::mcp::AddressBook;
using duckemu::mcp::BufferSource;
using duckemu::mcp::Json;
using duckemu::mcp::Outcome;
using duckemu::mcp::Tool;
using duckemu::mcp::ToolError;
using duckemu::mcp::Value;
using duckemu::mcp::hexOf;
using duckemu::mcp::tools;

namespace {

int g_checks = 0;

void note(bool ok, const std::string& what, const std::string& actual, const std::string& expected) {
    ++g_checks;
    if (!ok) {
        std::fprintf(stderr, "FAIL %s\n    actual:   %s\n    expected: %s\n", what.c_str(),
                     actual.c_str(), expected.c_str());
        ++test::g_failures;
    }
}

// A result's JSON; a failure fails the test and names it.
Json result(const Outcome<Json>& outcome, const std::string& what) {
    if (!outcome.ok()) {
        note(false, what,
             outcome.error().code + ": " + outcome.error().message + " " + outcome.error().detail.dump(),
             "a result");
        return Json();
    }
    return outcome.value();
}

// The value at a path of "/"-separated object keys and array indexes, as
// text: a string unquoted, anything else as JSON.
std::string at(const Json& json, const char* path) {
    const Json* node = &json;
    std::string rest(path);
    while (!rest.empty()) {
        const size_t slash = rest.find('/');
        const std::string part = slash == std::string::npos ? rest : rest.substr(0, slash);
        rest = slash == std::string::npos ? std::string() : rest.substr(slash + 1);
        if (node->is_array()) {
            const auto index = static_cast<std::size_t>(std::stoul(part));
            if (index >= node->size()) {
                return "<no index " + part + ">";
            }
            node = &(*node)[index];
        } else if (node->is_object() && node->contains(part)) {
            node = &(*node)[part];
        } else {
            return "<missing " + part + ">";
        }
    }
    return node->is_string() ? node->get<std::string>() : node->dump();
}

void checkAt(const Json& json, const char* path, const std::string& expected) {
    note(at(json, path) == expected, std::string("result at ") + path, at(json, path), expected);
}

// The tool of that name in the table as it is for the cases set. The table is
// made per call (dd_case_prepare's schema follows the cases), so the tool is
// handed back and not pointed into.
std::optional<Tool> toolNamed(const char* name) {
    for (const Tool& tool : tools()) {
        if (tool.name == name) {
            return tool;
        }
    }
    return std::nullopt;
}

Outcome<Json> run(AddressBook& book, const char* name, const Json& arguments) {
    const std::optional<Tool> tool = toolNamed(name);
    if (!tool) {
        note(false, std::string("tool ") + name, "not in the table", "in the table");
        return ToolError{"NO_TOOL", std::string(name) + " is not in the table"};
    }
    return mcp::runTool(*tool, book, arguments);
}

Json call(AddressBook& book, const char* name, const Json& arguments) {
    return result(run(book, name, arguments), std::string(name) + "(arguments)");
}

// The code a call was refused with; "answered" when it was not.
std::string refusedBy(AddressBook& book, const char* name, const Json& arguments) {
    Outcome<Json> out = run(book, name, arguments);
    return out.ok() ? "answered" : out.error().code;
}

void checkRefused(AddressBook& book, const char* name, const Json& arguments, const char* code) {
    const std::string what = std::string(name) + " " + arguments.dump();
    note(refusedBy(book, name, arguments) == code, what, refusedBy(book, name, arguments), code);
}

// An expression's value; one that does not evaluate fails the test.
Value evalOrDie(const AddressBook& book, const std::string& expression) {
    Outcome<Value> value = book.eval(expression);
    if (!value.ok()) {
        note(false, "eval(" + expression + ")",
             value.error().code + ": " + value.error().message + " " + value.error().detail.dump(), "a value");
        return Value{};
    }
    return value.value();
}

Json describeOrDie(const AddressBook& book, const std::string& expression) {
    return result(book.describe(evalOrDie(book, expression)), "describe(" + expression + ")");
}

Json readOrDie(const AddressBook& book, const std::string& expression, const char* as, std::uint64_t count) {
    return result(book.read(evalOrDie(book, expression), as, count), "read(" + expression + ", " + as + ")");
}

void checkIsAddress(const AddressBook& book, const char* expression, const std::string& module,
                    std::uint64_t offset, const std::string& world = "") {
    const Value value = evalOrDie(book, expression);
    note(value.is_address && value.module == module && value.number == offset && value.world == world,
         std::string("eval(") + expression + ")",
         std::string(value.is_address ? "address " : "number ") + value.module + "+" + hexOf(value.number) +
             " world '" + value.world + "'",
         "address " + module + "+" + hexOf(offset) + " world '" + world + "'");
}

// The test's page in an instance, and where its string lies.
constexpr std::uint64_t kPage = 0x50000000;
constexpr std::uint64_t kPageSize = 0x1000;
constexpr std::uint64_t kText = 0x10;
const char* const kString = "cat /proc/self/status";

// "<module>+<offset>" for the test's expressions.
std::string place(const char* spelling, std::uint64_t offset) {
    return std::string(spelling) + "+" + hexOf(offset);
}

// An instance with one readable page holding kString at kText, then a page
// with no access and nothing after it; null, with a failed check, when the
// runtime does not make it.
std::unique_ptr<runtime::RuntimeInstance> pageInstance() {
    runtime::RuntimeConfig config;
    config.record_initial_svc_events = true;
    auto created = runtime::RuntimeInstance::create(config);;
    if (!created.ok()) {
        note(false, "create an instance", created.error().message, "an instance");
        return nullptr;
    }
    std::unique_ptr<runtime::RuntimeInstance> instance = std::move(created).value();
    auto mapped = instance->mapMemoryAt(GuestVA{kPage}, kPageSize, runtime::PermReadWrite, "live test page");
    if (!mapped.ok()) {
        note(false, "map the test page", mapped.error().message, "mapped");
        return nullptr;
    }
    auto written = instance->writeMemory(GuestVA{kPage + kText}, kString, std::string(kString).size());
    if (!written.ok()) {
        note(false, "write the test string", written.error().message, "written");
        return nullptr;
    }
    // Mapped, and nothing may read it: what a linker leaves between segments.
    auto sealed = instance->mapMemoryAt(GuestVA{kPage + kPageSize}, kPageSize, runtime::PermNone, "no access");
    if (!sealed.ok()) {
        note(false, "map the page with no access", sealed.error().message, "mapped");
        return nullptr;
    }
    return instance;
}

// A binary Parcel may contain checkpoint bytes and exceed the ordinary reply limit.
std::string packagePayload() {
    return std::string("\0\nQH!", 5) + std::string(0x4000, 'P');
}

int packagePeer(std::string_view mode, std::string_view direction) {
    const std::string packet = std::string("\0\0\x40\x05", 4) + packagePayload();
    if (mode == "split" && direction != "write") return 2;
    if (direction == "read") {
        std::string input(packet.size(), '\0');
        if (std::fread(input.data(), 1, input.size(), stdin) != input.size() || input != packet) return 2;
    }
    char request[64];
    if (!std::fgets(request, sizeof(request), stdin) ||
        std::string_view(request) != "class\tjava/lang/Object\n") return 2;
    const std::string frame = "Q" + packet;
    std::string payload;
    if (mode == "joined") payload = std::string("Q\0\0\0\5", 5) + packet.substr(4, 5);
    else if (mode == "split") payload = frame;
    else if (mode == "hit") payload = "H";
    else if (mode == "double-hit") payload = "HH";
    else if (mode == "zero") payload = std::string("Q\0\0\0\0", 5);
    else if (mode == "large") payload = std::string("Q\0\x40\0\x01", 5);
    else if (mode == "duplicate") payload = frame + frame;
    else if (mode == "late") payload = "P" + frame;
    else if (mode != "legacy" && mode != "truncated") return 2;
    std::string reply = "EJS" + payload + (mode == "late" ? "VCAOok\t\n" : "PVCAOok\t\n");
    if (mode == "truncated") reply = "EJS" + frame.substr(0, frame.size() - 1);
    if (mode == "split") {
        // Break both the length and the contents across separate writes.
        for (size_t bytes : {6U, 4U}) {
            if (::write(STDOUT_FILENO, reply.data(), bytes) != static_cast<ssize_t>(bytes)) return 2;
            reply.erase(0, bytes);
            ::usleep(20'000);
        }
    }
    return ::write(STDOUT_FILENO, reply.data(), reply.size()) == static_cast<ssize_t>(reply.size()) ? 0 : 2;
}

// A private peer of this test binary, with no Java protocol response.
// Keep the diagnostic packet and the observed exit status independent.
int reportPeer(int fd, std::string_view mode, int monitor_fd = -1) {
    char request[256];
    if (!std::fgets(request, sizeof(request), stdin)) return 2;
    if (mode.starts_with("demand-")) {
        if (std::string_view(request) != "class\tjava/lang/Object\n") return 2;
        if (mode == "demand-disconnect") return 1;
        auto send = [](const char* response) {
            return std::puts(response) >= 0 && std::fflush(stdout) == 0;
        };
        if (!send("ok\t")) return 2;
        if (mode == "demand-disabled")
            return std::fgets(request, sizeof(request), stdin) && send("ok\tnull") ? 0 : 2;
        for (const auto* reply : {"missing", "unsupported", "thrown\tobject:1:java/lang/Exception",
                                  "error\tjava.lang.IllegalArgumentException", "ok\t", "ok\tnull", "unexpected"}) {
            if (!std::fgets(request, sizeof(request), stdin) || !send(reply)) return 2;
        }
        return 0;
    }
    if (mode.starts_with("source-")) {
        using Source = runtime::GuestSignalSource;
        const bool monitored = mode.starts_with("source-v12");
        if (mode.ends_with("-encode")) {
            const Source source{Source::Syscall::Tkill, 1000, 7, std::nullopt, 13, false};
            runtime::observer::RunSummary summary{};
            runtime::jni::sendArtReport(fd, std::nullopt, 9, monitored ? &summary : nullptr, &source);
            return 137;
        }
        // Independent V11/V12 packets. The monitor saw a different earlier
        // request; neither its number nor its sender identifies the exit.
        std::array<uint64_t, 139> packet{};
        packet[0] = monitored ? 0x4444460c : 0x4444460b;
        packet[11] = 9;
        if (monitored) {
            packet[12] = 3;
            packet[13] = packet[14] = 1;
            packet[19] = 1;
            packet[20] = 15;
            packet[21] = 10;
            packet[22] = 1000;
            packet[23] = 3;
        }
        const size_t tail = monitored ? 132 : 12;
        size_t bytes = (tail + 6) * sizeof(uint64_t);
        packet[tail] = monitored ? 3 : 1;
        packet[tail + 1] = 1000;
        packet[tail + 2] = 7;
        packet[tail + 3] = monitored ? 1000 : 0;
        packet[tail + 4] = monitored ? 13 : UINT64_MAX;
        packet[tail + 5] = monitored ? 1 : 0;
        if (mode.ends_with("-short")) --bytes;
        if (mode.ends_with("-long")) ++bytes;
        if (mode.ends_with("-version")) packet[0] = monitored ? 0x4444460a : 0x44444602;
        if (mode.ends_with("-signal")) packet[11] = 15;
        if (mode.ends_with("-reserved")) packet[10] = 1;
        if (mode.ends_with("-kind")) packet[tail] = 4;
        if (mode.ends_with("-pid")) packet[tail + 1] = 0;
        if (mode.ends_with("-tid")) packet[tail + 2] = uint64_t{1} << 31;
        if (mode.ends_with("-other")) packet[tail + 3] = 1001;
        if (mode.ends_with("-target")) packet[tail + 4] = monitored ? 0 : 13;
        if (mode.ends_with("-tkill")) packet[tail] = 2;
        if (mode.ends_with("-exec")) packet[tail + 5] = 2;
        if (mode.ends_with("-summary")) packet[13] = 0;
        if (::send(fd, packet.data(), bytes, MSG_NOSIGNAL) != static_cast<ssize_t>(bytes)) return 2;
        return 137;
    }
    if (mode.starts_with("monitor-")) {
        if (mode == "monitor-missing") return 1;
        if (mode == "monitor-send" || mode == "monitor-gaps") {
            auto monitor = runtime::observer::RunMonitor::adopt(monitor_fd);
            if (!monitor) return 2;
            runtime::observer::EventBus bus;
            monitor->observe(bus, 1000, 0);
            if (mode == "monitor-gaps") {
                runtime::observer::SvcEvent event;
                event.support = runtime::observer::SvcSupport::Unsupported;
                for (event.number = 0; event.number < 17; ++event.number) bus.publishSvc(event);
                // The two omitted calls are different observations of the same key.
                event.number = 16;
                bus.publishSvc(event);
                event.number = 0;
                event.missing_path = "/private-sentinel";
                bus.publishSvc(event);
            }
            const auto summary = monitor->summary();
            runtime::jni::sendArtReport(fd, std::nullopt, 0, &summary);
            return 1;
        }
        // Fixed wire examples test validation independently of the encoder.
        const bool v5 = mode.starts_with("monitor-v5");
        std::array<uint64_t, 133> packet{}; // one spare word for an oversized packet
        packet[0] = v5 ? 0x44444605 : 0x44444604;
        packet[11] = 9;  // guest signal
        packet[12] = 3;  // one image, one syscall and one signal
        packet[13] = packet[14] = 1;
        packet[19] = 3;
        packet[20] = 9;
        packet[21] = packet[22] = 1000;
        packet[23] = 3;
        if (mode == "monitor-errors") packet[15] = 2;
        if (mode == "monitor-row") packet[19] = 0;
        if (mode == "monitor-errno") packet[18] = 4096;
        size_t bytes = 24 * sizeof(uint64_t);
        if (mode == "monitor-short") --bytes;
        if (mode == "monitor-long") ++bytes;
        if (v5) {
            bytes = 30 * sizeof(uint64_t);
            packet[12] = 15;
            // An inner request can finish before the outer request that started it.
            packet[24] = 3;
            packet[25] = 2;
            packet[26] = 8;
            packet[27] = 5;
            packet[28] = 1;
            packet[29] = 1;
            if (mode == "monitor-v5-short") --bytes;
            if (mode == "monitor-v5-long") ++bytes;
            if (mode == "monitor-v5-wrong-version") packet[0] = 0x44444604;
            if (mode == "monitor-v5-requests") packet[24] = 16;
            if (mode == "monitor-v5-failures") packet[25] = 4;
            if (mode == "monitor-v5-stale") packet[25] = 0;
            if (mode == "monitor-v5-first") packet[26] = 0;
            if (mode == "monitor-v5-last") packet[27] = 16;
            if (mode == "monitor-v5-same") packet[27] = packet[26];
            if (mode == "monitor-v5-stage") packet[28] = 0;
            if (mode == "monitor-v5-wide") packet[28] |= uint64_t{1} << 32;
            if (mode == "monitor-v5-depth") packet[29] = 16;
            if (mode == "monitor-v5-invalid-fault") packet[1] = UINT64_MAX;
        }
        if (mode.starts_with("monitor-v6")) {
            packet[0] = 0x44444606;
            bytes = 111 * sizeof(uint64_t);
            packet[12] = 7;
            packet[14] = 4;
            packet[16] = 1;
            packet[17] = 2;
            // One number, two support classes. The unsupported calls bracket the degraded one.
            packet[31] = packet[36] = 140;
            packet[32] = packet[33] = 2;
            packet[34] = 4;
            packet[35] = 7;
            packet[37] = packet[38] = 1;
            packet[39] = packet[40] = 5;
            if (mode == "monitor-v6-short") --bytes;
            if (mode == "monitor-v6-long") ++bytes;
            if (mode == "monitor-v6-wide") packet[31] = uint64_t{1} << 32;
            if (mode == "monitor-v6-status") packet[32] |= uint64_t{1} << 32;
            if (mode == "monitor-v6-range") packet[35] = 8;
            if (mode == "monitor-v6-order") packet[39] = packet[40] = 4;
            if (mode == "monitor-v6-count") packet[33] = UINT64_MAX;
            if (mode == "monitor-v6-total") packet[16] = 0;
            if (mode == "monitor-v6-empty") packet[41] = 1;
            if (mode == "monitor-v6-omitted") {
                packet[30] = 1;
                packet[17] = 3;
            }
            if (mode == "monitor-v6-duplicate") {
                packet[37] = 2;
                packet[16] = 0;
                packet[17] = 3;
            }
        }
        if (mode.starts_with("monitor-v7")) {
            packet[0] = 0x44444607;
            bytes = 118 * sizeof(uint64_t);
            packet[12] = 16;
            packet[14] = 5;
            packet[15] = 2;
            // Two names missed, one seen successfully later. The fifth
            // path row has no ordinal and cannot resolve a previous miss.
            packet[111] = 5;
            packet[112] = 1;
            packet[113] = 3;
            packet[114] = 2;
            packet[115] = 2;
            packet[116] = 1;
            packet[117] = 8;
            if (mode == "monitor-v7-short") --bytes;
            if (mode == "monitor-v7-long") ++bytes;
            if (mode == "monitor-v7-version") packet[0] = 0x44444606;
            if (mode == "monitor-v7-gaps") packet[16] = 1;
            if (mode == "monitor-v7-rows") packet[111] = UINT64_MAX;
            if (mode == "monitor-v7-unnumbered") packet[112] = 6;
            if (mode == "monitor-v7-unique") packet[113] = 5;
            if (mode == "monitor-v7-misses") packet[114] = 3;
            if (mode == "monitor-v7-names") packet[115] = 3;
            if (mode == "monitor-v7-pending") packet[116] = 3;
            if (mode == "monitor-v7-retries") packet[113] = 4;
            if (mode == "monitor-v7-zero") packet[117] = 0;
            if (mode == "monitor-v7-range") packet[117] = 17;
            if (mode == "monitor-v7-stale") {
                packet[113] = 2;
                packet[116] = 0;
            }
        }
        if (mode.starts_with("monitor-v8")) {
            packet[0] = 0x44444608;
            bytes = 122 * sizeof(uint64_t);
            packet[12] = 36;
            packet[14] = 11;
            packet[15] = 10;
            // Ten pending names across all four reasons, each with one miss.
            packet[111] = packet[113] = packet[114] = packet[115] = packet[116] = 10;
            packet[117] = 8;
            packet[118] = 1;
            packet[119] = 2;
            packet[120] = 3;
            packet[121] = 4;
            if (mode == "monitor-v8-short") --bytes;
            if (mode == "monitor-v8-long") ++bytes;
            if (mode == "monitor-v8-version") packet[0] = 0x44444607;
            if (mode == "monitor-v8-paths") packet[114] = 9;
            if (mode == "monitor-v8-under") --packet[120];
            if (mode == "monitor-v8-over") ++packet[121];
            if (mode == "monitor-v8-wrap") {
                // A naive uint64_t sum wraps to the expected total of ten.
                packet[118] = UINT64_MAX;
                packet[119] = 4;
            }
        }
        if (mode.starts_with("monitor-v9")) {
            packet[0] = 0x44444609;
            bytes = 127 * sizeof(uint64_t);
            // One signal, then a full write, a short write and a failed write.
            packet[12] = 15;
            packet[14] = 4;
            packet[15] = 1;
            packet[111] = packet[122] = 3;
            packet[113] = 1;
            packet[123] = packet[124] = 1;
            packet[125] = 17;
            packet[126] = 11;
            if (mode == "monitor-v9-large") {
                // The maximum possible byte count exceeds uint64_t. The
                // actual byte count can still fit in one wire word.
                packet[111] = packet[122] = uint64_t{1} << 34;
                packet[12] = 4 * packet[122] + 3;
                packet[14] = packet[122] + 1;
                packet[15] = packet[123] = packet[124] = packet[126] = 0;
                packet[125] = UINT64_MAX;
            }
            if (mode == "monitor-v9-short") --bytes;
            if (mode == "monitor-v9-long") ++bytes;
            if (mode == "monitor-v9-version") packet[0] = 0x44444608;
            if (mode == "monitor-v9-reasons") packet[118] = 1;
            if (mode == "monitor-v9-records") packet[111] = 2;
            if (mode == "monitor-v9-rows") packet[12] = 10;
            if (mode == "monitor-v9-errors") packet[15] = 0;
            if (mode == "monitor-v9-failed") packet[15] = packet[123] = 4;
            if (mode == "monitor-v9-success") packet[15] = 3;
            if (mode == "monitor-v9-wrap") packet[124] = UINT64_MAX;
            if (mode == "monitor-v9-bytes") packet[125] = 2 * uint64_t{0x7ffff000} + 1;
            if (mode == "monitor-v9-zero") packet[126] = 0;
            if (mode == "monitor-v9-early") packet[126] = 3;
            if (mode == "monitor-v9-late") packet[126] = 14;
            if (mode == "monitor-v9-range") packet[126] = UINT64_MAX;
            if (mode == "monitor-v9-stale") packet[123] = packet[124] = 0;
        }
        if (mode.starts_with("monitor-v10")) {
            packet[0] = 0x4444460a;
            bytes = 132 * sizeof(uint64_t);
            packet[12] = 13;
            packet[24] = packet[25] = 1;
            packet[26] = packet[27] = 4;
            packet[28] = mode == "monitor-v10-denied" ? 3 : 2;
            // Scope 6 starts a lookup with a hidden owner and two links, only one searched.
            if (mode != "monitor-v10-unscoped") {
                packet[127] = 6;
                packet[128] = UINT32_MAX;
                packet[129] = packet[131] = 1;
                packet[130] = 2;
            }
            if (mode == "monitor-v10-short") --bytes;
            if (mode == "monitor-v10-long") ++bytes;
            if (mode == "monitor-v10-version") packet[0] = 0x44444609;
            if (mode == "monitor-v10-write") packet[125] = 1;
            if (mode == "monitor-v10-success") packet[25] = packet[26] = packet[27] = packet[28] = 0;
            if (mode == "monitor-v10-stage") packet[28] = 4;
            if (mode == "monitor-v10-stale") packet[127] = 0;
            if (mode == "monitor-v10-early") packet[127] = packet[27];
            if (mode == "monitor-v10-late") packet[127] = UINT64_MAX;
            if (mode == "monitor-v10-zero") packet[128] = 0;
            if (mode == "monitor-v10-wide") ++packet[128];
            if (mode == "monitor-v10-searched") packet[131] = 3;
            if (mode == "monitor-v10-rows") packet[12] = 10;
            if (mode == "monitor-v10-end") packet[12] = 7;
            if (mode == "monitor-v10-hidden") packet[129] = UINT64_MAX;
            if (mode == "monitor-v10-links") packet[130] = UINT64_MAX;
        }
        if (::send(fd, packet.data(), bytes, MSG_NOSIGNAL) != static_cast<ssize_t>(bytes)) return 2;
        return 1;
    }
    if (mode.starts_with("startup:")) {
        mode.remove_prefix(8);
        // argv cannot carry the embedded zeros in a binary frame length.
        std::string wire(mode);
        std::replace(wire.begin(), wire.end(), '~', '\0');
        for (auto at = wire.find('#'); at != wire.npos; at = wire.find('#', at + 5)) {
            auto end = wire.find('#', at + 1);
            if (end == wire.npos) return 2;
            const auto split = wire.find('|', at + 1);
            auto length = htonl(static_cast<uint32_t>(end - at - 1 - (split < end)));
            wire.erase(end, 1);
            wire.replace(at, 1, reinterpret_cast<const char*>(&length), sizeof(length));
            wire.insert(at, "F");
        }
        mode = wire;
        // The separator forces two writes, even when an exception name is split.
        auto sep = mode.find('|');
        if (sep != mode.npos) {
            if (::write(STDOUT_FILENO, mode.data(), sep) != static_cast<ssize_t>(sep)) return 2;
            ::usleep(20'000);
            mode.remove_prefix(sep + 1);
        }
        if (::write(STDOUT_FILENO, mode.data(), mode.size()) != static_cast<ssize_t>(mode.size())) return 2;
        runtime::jni::sendArtReport(fd, std::nullopt);
        return 1;
    }
    if (mode == "short") {
        if (::send(fd, request, 1, MSG_NOSIGNAL) != 1) return 2;
    } else if (mode == "oversized") {
        const std::array<char, 1024> bytes{};
        if (::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) != sizeof(bytes)) return 2;
    } else if (mode == "host-signal") {
        // Only this private peer exits by signal, without a guest report.
        ::execl("/bin/sh", "sh", "-c", "kill -KILL $$", static_cast<char*>(nullptr));
        return 2;
    } else if (mode == "exit137" || mode == "signal") {
        if (mode == "signal" && std::fputs("EJSPVC", stdout) < 0) return 2;
        if (std::fflush(stdout)) return 2;
        runtime::jni::sendArtReport(fd, std::nullopt, mode == "signal" ? 9 : 0);
        return 137;
    } else if (mode == "wire-v1" || mode == "wire-v2" || mode == "wire-input" || mode.starts_with("bad-")) {
        // Fixed wire examples exercise the reader independently of sendArtReport.
        std::array<uint64_t, 12> packet{0x44444602};
        packet.back() = 9;
        size_t bytes = sizeof(packet);
        if (mode == "wire-v1") {
            packet[0] = 0x44444601;
            bytes -= sizeof(uint64_t);
        }
        if (mode == "wire-v2") packet.back() = 64;
        if (mode == "bad-zero") packet.back() = 0;
        if (mode == "bad-range") packet.back() = 65;
        if (mode == "bad-wide") packet.back() |= uint64_t{1} << 32;
        if (mode == "bad-reserved") packet[10] = 1;
        if (mode == "bad-fault") packet[1] = UINT64_MAX;
        if (mode == "bad-v1-size") packet[0] = 0x44444601;
        if (mode == "bad-v2-size") bytes -= sizeof(uint64_t);
        if (mode == "bad-version") packet[0] = 0x444446ff;
        if (mode == "wire-input" || mode.starts_with("bad-input-")) {
            packet = {0x44444603, 1, 2};
            bytes = 3 * sizeof(uint64_t);
            if (mode == "bad-input-short") --bytes;
            if (mode == "bad-input-long") ++bytes;
            if (mode == "bad-input-issue") packet[1] = 0;
            if (mode == "bad-input-wide") packet[1] |= uint64_t{1} << 32;
            if (mode == "bad-input-reserved") packet[1] = 2;
            if (mode == "bad-input-errno") packet[2] = 4096;
            if (mode == "bad-input-duplicate" &&
                ::send(fd, packet.data(), bytes, MSG_NOSIGNAL) != static_cast<ssize_t>(bytes)) return 2;
        }
        if (::send(fd, packet.data(), bytes, MSG_NOSIGNAL) != static_cast<ssize_t>(bytes)) return 2;
    } else if (mode == "guest" || mode == "guest-signal") {
        auto instance = runtime::RuntimeInstance::create({});
        if (!instance.ok()) return 2;
        const uint32_t load = 0xf9400c00; // ldr x0,[x0,#24], with argument x0=0
        auto entry = instance.value()->mapMemory(sizeof(load), runtime::PermReadExec, "report-load");
        if (!entry.ok() || !instance.value()->writeMemory(entry.value(), &load, sizeof(load)).ok()) return 2;
        if (instance.value()->callFunction(entry.value()).ok()) return 2;
        runtime::jni::sendArtReport(fd, instance.value()->executionFault(), mode == "guest-signal" ? 9 : 0);
    } else {
        if (mode == "duplicate-signal") runtime::jni::sendArtReport(fd, std::nullopt, 9);
        runtime::jni::sendArtReport(fd, std::nullopt);
        if (mode == "duplicate") runtime::jni::sendArtReport(fd, std::nullopt);
    }
    return 1;
}

void testGuestSignalSources(const std::filesystem::path& directory) {
    using namespace runtime::jni;
    constexpr std::string_view cases[] = {
        "source-v11", "source-v11-encode", "source-v11-short", "source-v11-long", "source-v11-version",
        "source-v11-signal", "source-v11-reserved", "source-v11-kind", "source-v11-pid", "source-v11-tid",
        "source-v11-other", "source-v11-target", "source-v11-exec",
        "source-v12", "source-v12-encode", "source-v12-short", "source-v12-long", "source-v12-version",
        "source-v12-signal", "source-v12-other", "source-v12-target", "source-v12-tkill", "source-v12-summary",
        "source-v12-without",
    };
    for (auto mode : cases) {
        auto diagnostics = std::make_shared<ArtDiagnostics>();
        const bool monitored = mode.starts_with("source-v12");
        if (monitored && !mode.ends_with("-without")) {
            diagnostics->monitor = runtime::observer::RunMonitor::create(directory.string());
            CHECK(diagnostics->monitor != nullptr);
        }
        auto result = startArtProcess({"/proc/self/exe", std::string(mode)}, ArtStartup::Verified, {}, {},
                                      runtime::Initialization::defaultTimeoutUs, diagnostics);
        CHECK(!result.ok() && diagnostics->exit_code == 137 && diagnostics->signal == 0);
        const bool encoded = mode.ends_with("-encode");
        const bool valid = encoded || mode == "source-v11" || mode == "source-v12";
        const auto& source = diagnostics->guest_signal_source;
        const char* expected = valid ? "none" : "invalid";
        note(std::string_view(diagnostics->report) == expected, std::string(mode), diagnostics->report, expected);
        CHECK_EQ(diagnostics->guest_signal, valid ? 9 : 0);
        CHECK(source.has_value() == valid);
        CHECK(diagnostics->monitor_summary.has_value() == (monitored && valid));
        if (!source) continue;
        CHECK_EQ(source->sender_pid, 1000);
        CHECK_EQ(source->sender_tid, 7);
        CHECK(source->via_exec == (monitored && !encoded));
        if (encoded) {
            CHECK(std::string_view(source->syscallName()) == "tkill");
            CHECK(!source->target_pid && source->target_tid == 13);
        } else if (monitored) {
            CHECK(std::string_view(source->syscallName()) == "tgkill");
            CHECK(source->target_pid == 1000 && source->target_tid == 13);
            CHECK(diagnostics->monitor_summary && diagnostics->monitor_summary->signal_number == 15);
        } else {
            CHECK(std::string_view(source->syscallName()) == "kill");
            CHECK(source->target_pid == 0 && !source->target_tid);
        }
    }
}

void testMonitorReports(const std::filesystem::path& directory) {
    using namespace runtime::jni;
    constexpr std::string_view cases[] = {
        "monitor-send", "monitor-wire", "monitor-without", "monitor-short", "monitor-long",
        "monitor-errors", "monitor-row", "monitor-errno", "monitor-missing", "none",
        "monitor-v5", "monitor-v5-short", "monitor-v5-long", "monitor-v5-without", "monitor-v5-wrong-version",
        "monitor-v5-requests", "monitor-v5-failures", "monitor-v5-stale", "monitor-v5-first", "monitor-v5-last",
        "monitor-v5-same", "monitor-v5-stage", "monitor-v5-wide", "monitor-v5-depth", "monitor-v5-invalid-fault",
        "monitor-gaps", "monitor-v6", "monitor-v6-short", "monitor-v6-long", "monitor-v6-without",
        "monitor-v6-wide", "monitor-v6-status", "monitor-v6-range", "monitor-v6-order", "monitor-v6-count",
        "monitor-v6-total", "monitor-v6-empty", "monitor-v6-omitted", "monitor-v6-duplicate",
        "monitor-v7", "monitor-v7-short", "monitor-v7-long", "monitor-v7-without", "monitor-v7-version",
        "monitor-v7-gaps", "monitor-v7-rows", "monitor-v7-unnumbered", "monitor-v7-unique",
        "monitor-v7-misses", "monitor-v7-names", "monitor-v7-pending", "monitor-v7-retries",
        "monitor-v7-zero", "monitor-v7-range", "monitor-v7-stale",
        "monitor-v8", "monitor-v8-short", "monitor-v8-long", "monitor-v8-without", "monitor-v8-version",
        "monitor-v8-paths", "monitor-v8-under", "monitor-v8-over", "monitor-v8-wrap",
        "monitor-v9", "monitor-v9-large", "monitor-v9-short", "monitor-v9-long", "monitor-v9-without",
        "monitor-v9-version", "monitor-v9-reasons", "monitor-v9-records", "monitor-v9-rows",
        "monitor-v9-errors", "monitor-v9-failed", "monitor-v9-success", "monitor-v9-wrap",
        "monitor-v9-bytes", "monitor-v9-zero", "monitor-v9-early", "monitor-v9-late",
        "monitor-v9-range", "monitor-v9-stale",
        "monitor-v10", "monitor-v10-denied", "monitor-v10-unscoped", "monitor-v10-without",
        "monitor-v10-short", "monitor-v10-long", "monitor-v10-version", "monitor-v10-write",
        "monitor-v10-success", "monitor-v10-stage", "monitor-v10-stale", "monitor-v10-early",
        "monitor-v10-late", "monitor-v10-zero", "monitor-v10-wide", "monitor-v10-searched",
        "monitor-v10-rows", "monitor-v10-end", "monitor-v10-hidden", "monitor-v10-links",
    };
    for (const auto mode : cases) {
        auto diagnostics = std::make_shared<ArtDiagnostics>();
        if (!mode.ends_with("-without")) {
            diagnostics->monitor = runtime::observer::RunMonitor::create(directory.string());
            CHECK(diagnostics->monitor != nullptr);
        }
        auto result = startArtProcess({"/proc/self/exe", std::string(mode)}, ArtStartup::Verified, {}, {},
                                      runtime::Initialization::defaultTimeoutUs, diagnostics);
        CHECK(!result.ok() && diagnostics->exit_code == 1);
        const bool v9 = mode == "monitor-v9" || mode == "monitor-v9-large";
        const bool scoped = mode == "monitor-v10" || mode == "monitor-v10-denied";
        const bool v10 = scoped || mode == "monitor-v10-unscoped";
        const bool signal = mode == "monitor-wire" || mode == "monitor-v5" || mode == "monitor-v6" ||
                            mode == "monitor-v7" || mode == "monitor-v8" || v9 || v10;
        const bool writes = mode == "monitor-send" || mode == "monitor-gaps" || v9 || v10;
        const bool reasons = writes || mode == "monitor-v8";
        const bool paths = reasons || mode == "monitor-v7";
        const bool gaps = paths || mode == "monitor-v6";
        const bool valid = gaps || signal;
        const auto expected = mode == "monitor-missing" ? "missing" : (valid || mode == "none" ? "none" : "invalid");
        CHECK(std::string_view(diagnostics->report) == expected);
        CHECK_EQ(diagnostics->guest_signal, signal ? 9 : 0);
        CHECK(!diagnostics->guest_signal_source);
        CHECK(diagnostics->monitor_summary.has_value() == valid);
        CHECK(diagnostics->has_load_summary == (gaps || mode == "monitor-v5"));
        CHECK(diagnostics->has_syscall_gaps == gaps);
        CHECK(diagnostics->has_app_paths == paths);
        CHECK(diagnostics->has_pending_reasons == reasons);
        CHECK(diagnostics->has_app_writes == writes);
        if (diagnostics->monitor_summary) {
            const auto& summary = *diagnostics->monitor_summary;
            CHECK_EQ(summary.images, 1);
            CHECK_EQ(summary.signal_row, signal ? 3 : 0);
            CHECK_EQ(summary.load_requests, mode == "monitor-v5" ? 3 : (v10 ? 1 : 0));
            CHECK_EQ(summary.load_failures, mode == "monitor-v5" ? 2 : (v10 ? 1 : 0));
            CHECK_EQ(summary.last_lookup.scope_row, scoped ? 6 : 0);
            CHECK_EQ(summary.last_lookup.namespace_id, scoped ? UINT32_MAX : 0);
            CHECK_EQ(summary.last_lookup.hidden_candidates, scoped ? 1 : 0);
            CHECK_EQ(summary.last_lookup.links_checked, scoped ? 2 : 0);
            CHECK_EQ(summary.last_lookup.links_searched, scoped ? 1 : 0);
            if (mode == "monitor-v5") {
                CHECK_EQ(summary.first_load_request, 8);
                CHECK_EQ(summary.last_load_request, 5);
                CHECK_EQ(summary.last_load_stage, 1);
                CHECK_EQ(summary.last_load_depth, 1);
            }
            const bool large = mode == "monitor-v9-large";
            CHECK_EQ(summary.app_writes.calls, large ? uint64_t{1} << 34 : (v9 ? 3 : 0));
            CHECK_EQ(summary.app_writes.failed, mode == "monitor-v9" ? 1 : 0);
            CHECK_EQ(summary.app_writes.short_writes, mode == "monitor-v9" ? 1 : 0);
            CHECK_EQ(summary.app_writes.written_bytes, large ? UINT64_MAX : (v9 ? 17 : 0));
            CHECK_EQ(summary.app_writes.first_incomplete_row, mode == "monitor-v9" ? 11 : 0);
            if (v9) {
                CHECK_EQ(summary.app_paths.records, summary.app_writes.calls);
            } else if (mode == "monitor-v8") {
                CHECK_EQ(summary.app_paths.records, 10);
                CHECK_EQ(summary.app_paths.pending_paths, 10);
                CHECK_EQ(summary.app_paths.pending_leaf, 1);
                CHECK_EQ(summary.app_paths.pending_parent, 2);
                CHECK_EQ(summary.app_paths.pending_link, 3);
                CHECK_EQ(summary.app_paths.pending_unknown, 4);
            } else {
                CHECK_EQ(summary.app_paths.records, mode == "monitor-v7" ? 5 : 0);
                CHECK_EQ(summary.app_paths.pending_leaf, 0);
                CHECK_EQ(summary.app_paths.pending_parent, 0);
                CHECK_EQ(summary.app_paths.pending_link, 0);
                CHECK_EQ(summary.app_paths.pending_unknown, 0);
            }
            if (mode == "monitor-v7") {
                CHECK_EQ(summary.app_paths.unnumbered, 1);
                CHECK_EQ(summary.app_paths.unique_paths, 3);
                CHECK_EQ(summary.app_paths.misses, 2);
                CHECK_EQ(summary.app_paths.paths_with_misses, 2);
                CHECK_EQ(summary.app_paths.pending_paths, 1);
                CHECK_EQ(summary.app_paths.first_pending_row, 8);
            }
            if (mode == "monitor-v6") {
                CHECK_EQ(summary.syscall_gaps[0].count, 2);
                CHECK_EQ(summary.syscall_gaps[1].support, 1);
                CHECK_EQ(summary.omitted_calls, 0);
            }
            if (mode == "monitor-gaps") {
                CHECK_EQ(summary.unsupported, 19);
                CHECK_EQ(summary.omitted_calls, 2);
                CHECK_EQ(summary.syscall_gaps.back().number, 15);
                const auto& gap = summary.syscall_gaps.front();
                CHECK_EQ(gap.number, 0);
                CHECK_EQ(gap.count, 2);
                CHECK_EQ(gap.first_row, 2);
                CHECK_EQ(gap.last_row, summary.rows - 1); // SVC before its VFS row
            }
        }
    }
}

void testGapOptions(const std::filesystem::path& directory) {
    using namespace runtime::observer;
    auto monitor = RunMonitor::create(directory.string());
    CHECK(monitor != nullptr);
    if (!monitor) return;
    EventBus bus;
    monitor->observe(bus, 1000, 0);
    SvcEvent event;
    event.tid = 1000;
    event.detail = "private-sentinel";
    event.number = runtime::svc::kSysPrctl;
    event.name = "prctl";
    event.support = SvcSupport::Degraded;
    event.args = {(1ULL << 32) | 22, 0xdeadbeef};
    event.result = static_cast<uint64_t>(-EINVAL);
    const auto issue = [&] { ++event.seq; bus.publishSvc(event); };
    issue();
    event.args[0] = 0xdeadbeef;
    issue();
    event.number = runtime::svc::kSysSocket;
    event.name = "socket";
    event.support = SvcSupport::Unsupported;
    event.result = static_cast<uint64_t>(-ENOSYS);
    event.args = {AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0xdeadbeef};
    issue();
    event.args = {0xdeadbeef, 0xdeadbeef};
    issue();
    event.support = SvcSupport::Supported;
    event.result = 0;
    event.args = {AF_UNIX, SOCK_STREAM};
    issue();
    event.kind = SvcKind::HostStub;
    event.support = SvcSupport::Unsupported;
    issue();
    event.kind = SvcKind::Syscall;
    event.support = SvcSupport::Supported;
    event.name = "connect";
    event.number = runtime::svc::kSysConnect;
    event.result = static_cast<uint64_t>(-ENOENT);
    event.missing_path = "/dev/socket/logdw";
    issue();
    event.missing_path = "/dev/socket/logdw-private-sentinel";
    issue();
    event.missing_path = "/data/user/0/private-sentinel";
    issue();
    event.missing_path.clear();
    event.result = 0;
    event.log_writer_connected = true;
    issue();
    event.log_writer_connected = false;
    event.name = "writev";
    event.number = runtime::svc::kSysWritev;
    event.result = 31;
    event.log_datagram = true;
    event.log_buffer = 3;
    event.log_priority = 5;
    event.log_payload_size = 20;
    issue();
    event.log_datagram = false;
    event.name = "madvise";
    event.number = runtime::svc::kSysMadvise;
    event.args[2] = (1ULL << 32) | 15;
    event.result = static_cast<uint64_t>(-EINVAL);
    issue();
    event.args[2] = UINT64_MAX;
    issue();
    event.result = 0;
    event.args[2] = 18;
    issue();
    event.name = "rt_sigaction";
    event.number = runtime::svc::kSysRtSigaction;
    event.args = {(1ULL << 32) | 17, 0xdeadbeef};
    event.signal_disposition = SignalDisposition::Handler;
    issue();
    event.args[1] = 0;
    event.signal_disposition = SignalDisposition::Query;
    issue();
    event.name = "madvise";
    event.number = runtime::svc::kSysMadvise;
    event.args = {0, 4096, (1ULL << 32) | 8};
    issue();
    event.name = "clock_gettime";
    event.number = runtime::svc::kSysClockGettime;
    event.args = {1, 0xdeadbeef};
    issue();
    event.args[0] = (~event.tid << 3) | 6U;
    issue();
    event.args[0] = (1ULL << 32) | 0xfffffff0U;
    event.result = static_cast<uint64_t>(-EINVAL);
    issue();
    const auto summary = monitor->summary();
    CHECK_EQ(summary.syscalls, 19);
    CHECK_EQ(summary.errors, 10);
    CHECK_EQ(summary.degraded, 2);
    CHECK_EQ(summary.unsupported, 2);
    std::ifstream input(directory / monitor->file());
    std::string line;
    std::vector<std::string> options;
    bool saw_log = false;
    unsigned gap_endpoints = 0;
    while (std::getline(input, line)) {
        if (line.ends_with("\tandroid_log\tsystem\twarn\t20\t11")) saw_log = true;
        CHECK(line.find("private-sentinel") == line.npos && line.find("3735928559") == line.npos);
        if (auto pos = line.find("\tsvc_option\t"); pos != line.npos) options.emplace_back(line.substr(pos + 12));
        if (!line.starts_with("mcp\t")) continue;
        const auto seq = std::stoull(line.substr(4));
        for (const auto& gap : summary.syscall_gaps) {
            if (seq == gap.first_row || seq == gap.last_row) {
                CHECK(line.find("\tsvc\t") != line.npos);
                ++gap_endpoints;
            }
        }
    }
    const std::vector<std::string> expected{
        "prctl\tPR_SET_SECCOMP\t0\t1", "prctl\tother\t0\t2",
        "socket\tAF_UNIX\t2\t3", "socket\tother\t0\t4", "socket\tAF_UNIX\t1\t5",
        "connect\tlog_writer\t0\t7", "connect\tdev_socket\t0\t8", "connect\tother\t0\t9",
        "connect\tlog_writer\t0\t10", "madvise\tMADV_NOHUGEPAGE\t0\t12",
        "madvise\tinvalid_minus_one\t0\t13", "madvise\tMADV_WIPEONFORK\t0\t14",
        "rt_sigaction\thandler\t17\t15", "rt_sigaction\tquery\t17\t16", "madvise\tMADV_FREE\t0\t17",
        "clock_gettime\tclock_id\t-8002\t19", "clock_gettime\tclock_id\t-16\t20"};
    CHECK_EQ(gap_endpoints, 4); // Two prctl and two socket rows.
    CHECK(saw_log);
    CHECK(options == expected);
}

void testArtMethodTraceFile(const std::filesystem::path& root) {
    namespace fs = std::filesystem;
    const auto cache = root / "state/data/data/org.example/cache";
    fs::create_directories(cache);
    auto install = [&] {
        auto app = std::make_unique<mcp::AndroidInstallation>();
        app->lease = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        CHECK(app->lease >= 0);
        app->receipt = {{"user", 0u}, {"uid", 10000u}, {"package", "org.example"}};
        return app;
    };
    auto withTrace = [&](auto exercise) {
        auto app = install();
        auto name = app->beginMethodTrace();
        CHECK_RESULT(name);
        if (!name.ok()) return;
        const fs::path leaf(name.value());
        CHECK(!leaf.has_parent_path());
        if (leaf.has_parent_path()) return;
        const auto file = cache / leaf;
        CHECK(fs::is_regular_file(file));
        if (!fs::is_regular_file(file)) return;
        CHECK(!app->beginMethodTrace().ok());
        exercise(*app, file);
    };

    // The helper opens the named file, unlinks it, then writes through its FD.
    fs::path replacement;
    withTrace([&](auto& app, const auto& file) {
        std::ofstream stream(file, std::ios::binary);
        CHECK(fs::remove(file));
        stream.write("A\0B", 3);
        stream.close();
        replacement = file;
        std::ofstream(file) << "replacement";
        bool truncated = false;
        const auto bytes = app.consumeMethodTrace(truncated);
        CHECK(bytes.ok() && !truncated && bytes.value() == std::string("A\0B", 3));
        CHECK(!app.consumeMethodTrace(truncated).ok());
    });
    std::string text;
    CHECK(std::ifstream(replacement) >> text && text == "replacement");
    fs::remove(replacement);
    withTrace([](auto& app, const auto& file) {
        fs::resize_file(file, 16 * 1024 * 1024 + 1);
        bool truncated = false;
        const auto bytes = app.consumeMethodTrace(truncated);
        CHECK(bytes.ok() && truncated && bytes.value().size() == 16 * 1024 * 1024);
        CHECK(!fs::exists(file));
    });
    withTrace([](auto& app, const auto&) {
        bool truncated = false;
        const auto bytes = app.consumeMethodTrace(truncated);
        CHECK(bytes.ok() && bytes.value().empty());
    });
    withTrace([](auto&, const auto&) {});  // Prepared but never run.
    CHECK(fs::is_empty(cache));

    // Keep the original inode linked elsewhere so the cleanup must compare identities.
    withTrace([&](auto& app, const auto& file) {
        fs::rename(file, root / "moved");
        std::ofstream(file) << "keep";
        bool truncated = false;
        CHECK(!app.consumeMethodTrace(truncated).ok());
        CHECK(std::ifstream(file) >> text && text == "keep");
    });

    // Even an existing cache directory must not be reached through a symlink.
    fs::create_directory(root / "elsewhere");
    fs::rename(cache, root / "old-cache");
    fs::create_directory_symlink(root / "elsewhere", cache);
    CHECK(!install()->beginMethodTrace().ok());
    CHECK(fs::is_empty(root / "elsewhere"));
}

void testExceptionHistory(const std::filesystem::path& root) {
    auto created = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto h = std::move(created).value();
    const Json entry{{"phase","dex"},{"event","call"},{"tid",7},{"call_id",27},
                     {"args",Json::array()},{"method","a.Test.exec"},{"receive_seq",80}};
    h->record(entry.dump());
    Json thrown{{"phase","vm"},{"event","exception"},{"tid",7},{"parent_call_id",27},
                {"exception","java.lang.IllegalStateException"},{"method","a.Test.exec"},
                {"signature","()V"},{"predicted_catch",true},{"dex_pc",0},{"receive_seq",90}};
    h->record(thrown.dump());
    // An observed handler has its own frame and may run in a caller after unwinding.
    h->record(R"({"phase":"dex","event":"throw","tid":7,"call_id":27,"method":"a.Test.exec","exception":{}})");
    auto caught = thrown;
    caught.erase("predicted_catch");
    caught.update(Json{{"event","exception_catch"},{"parent_call_id",0},{"method","a.Test.run"},{"dex_pc",31}});
    h->record(caught.dump());
    // A catch with no corresponding throw still describes observed execution.
    caught.erase("dex_pc");
    h->record(caught.dump());
    const auto snapshot = h->summary();
    checkAt(snapshot, "vm/rows", "3");
    checkAt(snapshot, "vm/exception", "1");
    checkAt(snapshot, "vm/exception_catch", "2");
    checkAt(snapshot, "vm/unmatched_count", "0");
    checkAt(snapshot, "vm/pairing_incomplete", "false");
    checkAt(snapshot, "calls/pairing/dex/unmatched_count", "0");
    checkAt(snapshot, "invalid_packets", "0");
    const auto vm = result(h->page("vm", 0, 3), "exception and handler locations");
    const auto calls = result(h->page("calls", 0, 2), "interleaved DEX stream");
    checkAt(calls, "rows/0/receive_seq", "1");
    checkAt(vm, "rows/0/receive_seq", "2");
    checkAt(vm, "rows/0/dex_pc", "0");
    checkAt(calls, "rows/1/receive_seq", "3");
    checkAt(vm, "rows/1/seq", "2");
    checkAt(vm, "rows/1/receive_seq", "4");
    checkAt(vm, "rows/1/dex_pc", "31");
    checkAt(vm, "rows/2/receive_seq", "5");
    const Json bad = Json::array({
        {{"dex_pc",-1}}, {{"dex_pc",4294967295ULL}}, {{"dex_pc",4294967296ULL}},
        {{"dex_pc","1"}}, {{"exception",false}}, {{"predicted_catch",false}},
        {{"event","class_prepare"},{"class","a.Test"},{"loader_hash",0},{"dex_pc",7}}
    });
    for (const auto& fields : bad) {
        auto row = caught;
        row.update(fields);
        h->record(row.dump());
    }
    auto invalid_call = entry;
    invalid_call["dex_pc"] = 0;
    h->record(invalid_call.dump());
    checkAt(h->summary(), "invalid_packets", std::to_string(bad.size() + 1));
    h->record(entry.dump());
    checkAt(h->summary(), "calls/pairing/dex/unmatched/0/receive_seq", "6");
}

void testVmHistory(const std::filesystem::path& root) {
    namespace fs = std::filesystem;
    using mcp::JavaHistory;
    const std::string prepared = R"({"phase":"vm","event":"class_prepare","tid":7,"parent_call_id":0,"class":"a.B","loader_hash":-1})";
    auto plain = JavaHistory::create(root, false);
    CHECK_RESULT(plain);
    if (!plain.ok()) return;
    plain.value()->record(prepared);
    const auto hidden = plain.value()->page("vm", 0, 1);
    CHECK(!hidden.ok() && hidden.error().code == "NOT_EXPOSED");
    CHECK(!plain.value()->summary().contains("vm"));
    checkAt(plain.value()->summary(), "invalid_packets", "1");
    checkAt(plain.value()->summary(), "calls/rows", "0");

    auto created = JavaHistory::create(root, true);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto history = std::move(created).value();
    const auto initial = history->summary();
    const auto path = root / "analysis" / at(initial, "vm/file");
    CHECK(path.parent_path() == root / "analysis" && path.filename().string().starts_with("vm-"));
    CHECK(path.extension() == ".jsonl" && path.filename() != at(initial, "calls/file"));
    struct stat info{};
    CHECK(::lstat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode) && (info.st_mode & 0777) == 0600);
    checkAt(initial, "vm/limit_bytes", std::to_string(16 << 20));
    checkAt(result(history->page("vm", 0, 1), "empty VM history"), "rows", "[]");

    history->record(prepared);
    const auto cursor = fs::file_size(path);
    history->record(R"({"phase":"vm","event":"exception","tid":7,"parent_call_id":3,"method":"a.B.m","signature":"()V","exception":"java.lang.ClassNotFoundException","lookup_class":"org.example.Missing","predicted_catch":false})");
    Json open{{"phase","vm"},{"event","dex_open"},{"tid",7},{"parent_call_id",3},
              {"method","a.D.load"},{"signature","()V"},{"open_id",9}};
    history->record(open.dump());
    auto exit = open;
    exit.update(Json{{"event","dex_exit"},{"outcome","returned"}});
    history->record(exit.dump());
    auto load = open;
    load.update(Json{{"event","native_load"},{"method","a.L.load"},{"open_id",10}});
    history->record(load.dump());
    load.update(Json{{"event","native_exit"},{"outcome","null"}});
    history->record(load.dump());
    // Retain an exit even if no corresponding open has been observed.
    exit.update(Json{{"open_id",47},{"outcome","throw"}});
    history->record(exit.dump());

    const auto snapshot = history->summary();
    checkAt(snapshot, "calls/rows", "0");
    checkAt(snapshot, "dex/entered", "0");
    checkAt(snapshot, "vm/rows", "7");
    checkAt(snapshot, "vm/bytes", std::to_string(fs::file_size(path)));
    for (auto name : {"class_prepare", "exception", "dex_open", "native_load", "native_exit"})
        CHECK(snapshot.at("vm").at(name) == 1);
    checkAt(snapshot, "vm/dex_exit", "2");
    checkAt(snapshot, "vm/unmatched_count", "0");
    checkAt(snapshot, "vm/unmatched_exits", "1");
    checkAt(snapshot, "vm/pairing_incomplete", "true");
    checkAt(snapshot, "invalid_packets", "0");
    const auto first = result(history->page("vm", 0, 1), "first VM event");
    CHECK(!first.contains("header") && first.at("source") == snapshot.at("vm"));
    checkAt(first, "rows/0/seq", "1");
    checkAt(first, "rows/0/loader_hash", "-1");
    checkAt(first, "next_offset", std::to_string(cursor));
    const auto next = result(history->page("vm", cursor, 256), "VM continuation");
    checkAt(next, "rows/0/seq", "2");
    checkAt(next, "rows/0/parent_call_id", "3");
    checkAt(next, "rows/0/predicted_catch", "false");
    CHECK(at(next, "rows/0/lookup_class") == "org.example.Missing");
    checkAt(next, "rows/4/outcome", "null");
    checkAt(next, "rows/5/open_id", "47");
    checkAt(next, "next_offset", "null");
    for (const auto& row : next.at("rows"))
        CHECK(row.contains("mono_us") && row.contains("elapsed_us") && !row.contains("call_id"));
    CHECK(!history->page("vm", cursor - 1, 1).ok());
    CHECK(!history->page("vm", 0, 0).ok());
    checkAt(result(history->page("vm", fs::file_size(path), 1), "VM EOF"), "rows", "[]");

    const Json bad = Json::array({
        {{"event","unexpected"}}, {{"event","call"},{"args",Json::array()},{"call_id",1}},
        {{"event","class_prepare"},{"class","a.B"},{"loader_hash",4294967296ULL}},
        {{"event","exception"},{"exception","E"},{"predicted_catch",1}},
        {{"event","native_exit"}}, {{"event","dex_exit"},{"outcome","ok"}},
        {{"tid",-1}}, {{"parent_call_id",nullptr}}, {{"signature",false}}, {{"open_id",0}},
        {{"enclosing_open_id","7"}}, {{"parent_dex_pc",-1}}, {{"parent_dex_pc",4294967296ULL}},
        {{"parent_call_id",0},{"parent_dex_pc",1}},
        {{"event","dex_exit"},{"outcome","null"},{"parent_dex_pc",1}}
    });
    for (const auto& fields : bad) {
        auto packet = open;
        packet.update(fields);
        history->record(packet.dump());
    }
    checkAt(history->summary(), "invalid_packets", std::to_string(bad.size()));
    CHECK(history->summary().at("vm") == snapshot.at("vm"));

    // Allow only a prefix of one row. The failed write must leave all published rows readable.
    const auto size = fs::file_size(path);
    plain.value()->record(R"({"phase":"attach","event":"call","tid":7,"method":"m","call_id":1,"args":[]})");
    const auto before = plain.value()->summary();
    checkAt(before, "calls/pairing/pairing_incomplete", "false");
    const auto reply = Json{{"phase","attach"},{"event","return"},{"tid",7},{"method","m"},
                            {"call_id",1},{"result",std::string(3000, 'x')}}.dump();
    CHECK(size + 1 < reply.size() && reply.size() <= 4096);
    struct rlimit previous{};
    if (::getrlimit(RLIMIT_FSIZE, &previous) != 0) {
        note(false, "read file size limit", "failed", "read");
        return;
    }
    const auto handler = std::signal(SIGXFSZ, SIG_IGN);
    CHECK(handler != SIG_ERR);
    if (handler == SIG_ERR) return;
    const struct rlimit cut{size + 1, previous.rlim_max};
    const bool limited = ::setrlimit(RLIMIT_FSIZE, &cut) == 0;
    if (limited) {
        history->record(prepared);
        plain.value()->record(reply);
    }
    const bool restored = ::setrlimit(RLIMIT_FSIZE, &previous) == 0;
    const bool reset = std::signal(SIGXFSZ, handler) != SIG_ERR;
    CHECK(limited && restored && reset);
    const auto partial = result(plain.value()->page("calls", 0, 2), "retained calls after error");
    checkAt(partial, "source/write_errno", std::to_string(EFBIG));
    checkAt(partial, "source/rows", "1");
    checkAt(partial, "source/dropped", "1");
    checkAt(partial, "source/pairing/service/unmatched_count", "1");
    checkAt(partial, "source/pairing/service/returned", "0");
    checkAt(partial, "source/pairing/pairing_incomplete", "true");
    checkAt(partial, "source/pairing/service/pairing_incomplete", "true");
    checkAt(partial, "source/pairing/jni/pairing_incomplete", "false");
    plain.value()->record(R"({"phase":"jni","event":"call","tid":0,"method":"m","call_id":1,"args":[]})");
    const auto dropped = plain.value()->summary();
    checkAt(dropped, "calls/dropped", "2");
    checkAt(dropped, "calls/pairing/jni/pairing_incomplete", "true");
    checkAt(dropped, "calls/pairing/jni/entered", "0");
    checkAt(dropped, "calls/pairing/dex/pairing_incomplete", "false");
    checkAt(before, "calls/bytes", std::to_string(fs::file_size(root / "analysis" / at(before, "calls/file"))));
    history->record(prepared);
    history->record(R"({"phase":"dex","event":"call","tid":7,"call_id":3,"method":"a.B.m","args":[]})");
    const auto failed = history->summary();
    checkAt(failed, "vm/write_errno", std::to_string(EFBIG));
    checkAt(failed, "vm/class_prepare", "1");
    checkAt(failed, "vm/rows", "7");
    checkAt(failed, "vm/dropped", "2");
    checkAt(failed, "calls/rows", "1");
    checkAt(failed, "calls/dropped", "0");
    checkAt(result(history->page("vm", 0, 1), "VM retained after error"), "rows/0/seq", "1");
    history.reset();
    CHECK(fs::file_size(path) == size);
}

void testVmLoadPairs(const std::filesystem::path& root) {
    auto created = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto history = std::move(created).value();
    const Json outer{{"phase","vm"},{"event","native_load"},{"tid",7},{"parent_call_id",3},
                     {"method","a.L.load"},{"signature","()V"},{"open_id",12},{"enclosing_open_id",0}};
    auto record = [&](const Json& base, const Json& fields) {
        auto row = base;
        row.update(fields);
        history->record(row.dump());
    };
    record(outer, {{"parent_dex_pc", UINT32_MAX}});
    auto inner = outer;
    inner.update(Json{{"event","dex_open"},{"open_id",9},{"enclosing_open_id",12},{"method","a.D.open"}});
    record(inner, {{"parent_dex_pc",0}});
    const auto nested = result(history->page("vm", 0, 1), "nested VM loads");
    CHECK(nested.at("source") == history->summary().at("vm"));
    checkAt(nested, "source/unmatched_count", "2");
    checkAt(nested, "source/unmatched/0/seq", "2");
    checkAt(nested, "source/unmatched/0/event", "dex_open");
    checkAt(nested, "source/unmatched/0/open_id", "9");
    checkAt(nested, "source/unmatched/0/enclosing_open_id", "12");
    checkAt(nested, "source/unmatched/0/parent_dex_pc", "0");
    checkAt(nested, "source/unmatched/1/parent_dex_pc", std::to_string(UINT32_MAX));
    checkAt(nested, "source/pairing_incomplete", "false");
    record(inner, {{"event","dex_exit"},{"outcome","throw"}});
    const auto active = history->summary();
    checkAt(active, "vm/unmatched_count", "1");
    checkAt(active, "vm/unmatched/0/tid", "7");
    checkAt(active, "vm/unmatched/0/parent_call_id", "3");
    checkAt(active, "vm/unmatched/0/open_id", "12");
    checkAt(active, "vm/unmatched/0/enclosing_open_id", "0");

    // A service call without an explicit boundary must not inherit one from the receiver.
    const Json callback{{"phase","attach"},{"tid",7},{"event","call"},{"call_id",2},
                        {"method","a.S.m"},{"args",Json::array()}};
    history->record(callback.dump());
    record(callback, {{"phase","dex"},{"enclosing_open_id",12}});

    // An unrelated exit cannot close the pending load, even on the same thread.
    auto exit = outer;
    exit.update(Json{{"event","native_exit"},{"outcome","null"}});
    record(outer, {{"open_id",13},{"tid",8}});
    record(outer, {{"open_id",14},{"tid",9}});
    record(exit, {{"open_id",13},{"tid",8}});
    checkAt(history->summary(), "vm/unmatched/0/open_id", "14");
    record(exit, {{"open_id",14},{"tid",9}});
    checkAt(history->summary(), "vm/pairing_incomplete", "false");
    const Json conflicts = Json::array({
        {{"event","dex_exit"}}, {{"tid",8}}, {{"open_id",14}}, {{"parent_call_id",4}},
        {{"signature","(I)V"}}, {{"method","a.M.load"}}, {{"enclosing_open_id",42}}
    });
    for (const auto& fields : conflicts) record(exit, fields);
    const auto mismatches = history->summary();
    checkAt(mismatches, "vm/unmatched_exits", std::to_string(conflicts.size()));
    CHECK(mismatches.at("vm").at("unmatched") == active.at("vm").at("unmatched"));
    checkAt(mismatches, "vm/pairing_incomplete", "true");
    history->record(exit.dump());
    checkAt(history->summary(), "vm/unmatched_count", "0");
    checkAt(history->summary(), "vm/unmatched", "[]");
    checkAt(history->summary(), "vm/pairing_incomplete", "true");

    record(callback, {{"enclosing_open_id",-1}});
    record(callback, {{"parent_dex_pc",0}});
    const auto calls = result(history->page("calls", 0, 4), "load callback context");
    checkAt(calls, "source/rows", "2");
    checkAt(calls, "invalid_packets", "2");
    CHECK(!calls.at("rows").at(0).contains("enclosing_open_id"));
    checkAt(calls, "rows/1/enclosing_open_id", "12");

    auto repeated = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(repeated);
    if (!repeated.ok()) return;
    history = std::move(repeated).value();
    history->record(outer.dump());
    history->record(outer.dump());
    checkAt(history->summary(), "vm/unmatched_count", "2");
    checkAt(history->summary(), "vm/pairing_incomplete", "true");
    history->record(exit.dump());
    checkAt(history->summary(), "vm/unmatched_count", "1");
    checkAt(history->summary(), "vm/unmatched/0/seq", "1");

    auto many = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(many);
    if (!many.ok()) return;
    history = std::move(many).value();
    for (unsigned id = 1; id <= 512; ++id) record(outer, {{"open_id",id}});
    const auto bounded = history->summary();
    checkAt(bounded, "vm/unmatched_count", "512");
    checkAt(bounded, "vm/pairing_incomplete", "false");
    CHECK(bounded.at("vm").at("unmatched").size() == 8);
    checkAt(bounded, "vm/unmatched/7/seq", "505");
    record(outer, {{"open_id",513}});
    checkAt(history->summary(), "vm/pairing_incomplete", "true");
    checkAt(history->summary(), "vm/unmatched_count", "513");
    checkAt(history->summary(), "vm/unmatched/0/seq", "513");
    for (unsigned id = 2; id <= 513; ++id) record(exit, {{"open_id",id}});
    const auto drained = history->summary();
    checkAt(drained, "vm/unmatched_count", "1");
    checkAt(drained, "vm/evicted", "1");
    checkAt(drained, "vm/unmatched", "[]");

    auto invalid = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(invalid);
    if (!invalid.ok()) return;
    history = std::move(invalid).value();
    record(outer, {{"parent_dex_pc",false}});
    checkAt(history->summary(), "vm/pairing_incomplete", "true");
    checkAt(history->summary(), "vm/unmatched_count", "0");
}

void testCallPairs(const std::filesystem::path& root) {
    auto created = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto history = std::move(created).value();
    auto record = [&](const char* phase, const char* event, const Json& fields) {
        Json row{{"phase",phase},{"tid",7},{"call_id",1},{"method","a.B.m"},{"event",event}};
        row[row["event"] == "call" ? "args" : "result"] = "private-sentinel";
        row.update(fields);
        history->record(row.dump());
    };

    // Separate emitters allocate independent ids. An open call is a valid live snapshot.
    record("self_check", "call", {{"enclosing_open_id",12}});
    record("dex", "call", {{"parent_call_id",0},{"signature","()V"}});
    record("jni", "call", {{"tid",0}});
    record("dex", "call", {{"call_id",2},{"parent_call_id",1}});
    record("jni", "error", {{"tid",0}});
    record("dex", "throw", {{"call_id",2},{"parent_call_id",1}});
    const auto page = result(history->page("calls", 0, 1), "interleaved calls");
    CHECK(page.at("source") == history->summary().at("calls"));
    CHECK(page.at("source").dump().find("private-sentinel") == std::string::npos);
    checkAt(page, "source/pairing/service/scope", "host_app_service_call");
    checkAt(page, "source/pairing/service/unmatched/0/phase", "self_check");
    checkAt(page, "source/pairing/service/unmatched/0/method", "a.B.m");
    checkAt(page, "source/pairing/service/unmatched/0/enclosing_open_id", "12");
    checkAt(page, "source/pairing/dex/unmatched/0/seq", "2");
    checkAt(page, "source/pairing/dex/thrown", "1");
    checkAt(page, "source/pairing/jni/errors", "1");
    checkAt(page, "source/pairing/jni/unmatched_count", "0");
    checkAt(page, "source/pairing/pairing_incomplete", "false");
    record("self_check", "return", {{"result",nullptr}});
    checkAt(history->summary(), "calls/pairing/service/unmatched_count", "0");
    checkAt(history->summary(), "calls/pairing/pairing_incomplete", "false");

    const Json conflicts = Json::array({{{"tid",8}}, {{"call_id",2}}, {{"method","a.B.n"}},
                                        {{"signature","(I)V"}}, {{"parent_call_id",4}}});
    for (const auto& fields : conflicts) record("dex", "return", fields);
    checkAt(history->summary(), "calls/pairing/dex/unmatched_exits", std::to_string(conflicts.size()));
    checkAt(history->summary(), "calls/pairing/dex/unmatched_count", "1");
    record("dex", "return", {{"signature","()V"}});
    checkAt(history->summary(), "calls/pairing/dex/unmatched_count", "0");
    checkAt(history->summary(), "calls/pairing/pairing_incomplete", "true");
    record("attach", "call", {{"enclosing_open_id",12}});
    record("attach", "call", {{"enclosing_open_id",12}});
    checkAt(history->summary(), "calls/pairing/service/pairing_incomplete", "true");
    record("attach", "return", {{"enclosing_open_id",13}});
    record("session", "return", {{"enclosing_open_id",12}});
    checkAt(history->summary(), "calls/pairing/service/unmatched_exits", "2");
    record("dex", "call", {{"parent_call_id",-1}});
    record("dex", "call", {{"signature",false}});
    checkAt(history->summary(), "invalid_packets", "2");
    checkAt(history->summary(), "calls/pairing/dex/entered", "2");

    // Two live DEX entries with the same ID are ambiguous across threads.
    // The thread still decides which entry an observed exit closes.
    auto threaded = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(threaded);
    if (!threaded.ok()) return;
    history = std::move(threaded).value();
    record("dex", "call", {{"tid",7}});
    record("dex", "call", {{"tid",8}});
    checkAt(history->summary(), "calls/pairing/dex/pairing_incomplete", "true");
    record("dex", "return", {{"tid",7}});
    checkAt(history->summary(), "calls/pairing/dex/unmatched/0/tid", "8");
    record("dex", "return", {{"tid",8}});
    checkAt(history->summary(), "calls/pairing/dex/unmatched_count", "0");
    checkAt(history->summary(), "calls/pairing/dex/unmatched_exits", "0");
    checkAt(history->summary(), "calls/pairing/pairing_incomplete", "true");

    auto rejected = mcp::JavaHistory::create(root, true);
    CHECK_RESULT(rejected);
    if (!rejected.ok()) return;
    history = std::move(rejected).value();
    record("dex", "call", {{"parent_call_id",-1}});
    const auto invalid = history->summary();
    checkAt(invalid, "calls/pairing/pairing_incomplete", "true");
    checkAt(invalid, "calls/pairing/dex/pairing_incomplete", "true");
    checkAt(invalid, "calls/pairing/service/pairing_incomplete", "false");
    checkAt(invalid, "calls/pairing/jni/pairing_incomplete", "false");
    checkAt(invalid, "vm/pairing_incomplete", "false");
    record("framework", "call", {{"tid",-1}});
    checkAt(history->summary(), "calls/pairing/service/pairing_incomplete", "true");
    checkAt(history->summary(), "calls/rows", "0");

    auto many = mcp::JavaHistory::create(root, false);
    CHECK_RESULT(many);
    if (!many.ok()) return;
    history = std::move(many).value();
    for (unsigned id = 1; id <= 512; ++id) record("attach", "call", {{"call_id",id}});
    checkAt(history->summary(), "calls/pairing/pairing_incomplete", "false");
    record("attach", "call", {{"call_id",513},{"method",std::string(3500, 'x')}});
    record("attach", "return", {{"call_id",1}});
    const auto bounded = history->summary();
    checkAt(bounded, "calls/pairing/service/unmatched_count", "513");
    checkAt(bounded, "calls/pairing/service/unmatched/0/seq", "513");
    checkAt(bounded, "calls/pairing/service/unmatched/7/seq", "506");
    checkAt(bounded, "calls/pairing/service/evicted", "1");
    checkAt(bounded, "calls/pairing/service/unmatched_exits", "1");
    checkAt(bounded, "calls/pairing/pairing_incomplete", "true");
    CHECK(bounded.dump().size() < 3000);
    for (unsigned id = 2; id <= 512; ++id) record("attach", "return", {{"call_id",id}});
    record("attach", "return", {{"call_id",513},{"method",std::string(3500, 'x')}});
    const auto drained = history->summary();
    checkAt(drained, "calls/pairing/service/unmatched_count", "1");
    checkAt(drained, "calls/pairing/service/unmatched", "[]");
    checkAt(drained, "calls/pairing/service/unmatched_exits", "1");
}

void testHistoryTail(const std::filesystem::path& root) {
    using mcp::HistoryPage;
    using mcp::JavaHistory;
    auto created = JavaHistory::create(root, true);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto history = std::move(created).value();
    auto tail = [&](const char* stream, uint64_t count) {
        return result(history->page(stream, 0, count, HistoryPage::Tail), "history tail");
    };
    auto before = [&](const char* stream, uint64_t end, uint64_t count) {
        return history->page(stream, end, count, HistoryPage::Before);
    };
    for (auto stream : {"calls", "vm", "methods"}) {
        const auto empty = tail(stream, 1);
        checkAt(empty, "rows", "[]");
        checkAt(empty, "previous_before", "null");
        checkAt(empty, "next_offset", "null");
    }
    history->record(R"({"phase":"attach","event":"call","tid":7,"call_id":3,"method":"a.B.m","args":[]})");
    const auto cursor = history->summary().at("calls").at("bytes").get<uint64_t>();
    history->record(R"({"phase":"vm","event":"class_prepare","tid":7,"parent_call_id":0,"class":"a.B","loader_hash":1})");
    history->record(R"({"phase":"attach","event":"return","tid":7,"call_id":3,"method":"a.B.m","result":null})");
    const auto last = tail("calls", 1);
    checkAt(last, "rows/0/seq", "2");
    checkAt(last, "previous_before", std::to_string(cursor));
    checkAt(last, "next_offset", "null");
    const auto previous = result(before("calls", cursor, 1), "previous Java call");
    checkAt(previous, "rows/0/seq", "1");
    checkAt(previous, "previous_before", "null");
    checkAt(previous, "next_offset", std::to_string(cursor));
    CHECK(result(history->page("calls", cursor, 1), "forward Java resume") == last);
    checkAt(tail("vm", 1), "rows/0/class", "a.B");
    checkAt(result(before("calls", 0, 1), "before start"), "rows", "[]");
    for (auto end : {cursor - 1, cursor + 1, UINT64_MAX}) {
        const auto bad = before("calls", end, 1);
        CHECK(!bad.ok() && bad.error().code == "BAD_ARGUMENT");
    }
    CHECK(!before("calls", cursor, 0).ok());
    CHECK(!history->page("vm", 0, 257, HistoryPage::Tail).ok());

    history->methodLine(mcp::artMethodHeader);
    const auto header = mcp::artMethodHeader.size();
    const auto methods = tail("methods", 1);
    checkAt(methods, "header", std::string(mcp::artMethodHeader.substr(0, header - 1)));
    checkAt(methods, "rows", "[]");
    CHECK(!before("methods", header - 1, 1).ok());
    // The read window cuts through a row. That row belongs to the preceding page.
    constexpr size_t length = 3072, total = 90, fit = (256 * 1024) / length;
    auto row = [](size_t n) {
        auto line = std::to_string(n) + "\t2\tenter\t0\t\t0\ta.B\t";
        line.resize(length - 5, 'x');
        return line + "\t()V";
    };
    for (size_t n = 1; n <= total; ++n) history->methodLine(row(n) + "\n");
    history->finishMethods();
    const auto events = tail("methods", 256);
    const auto split = header + (total - fit) * length;
    checkAt(events, "previous_before", std::to_string(split));
    CHECK(events.at("rows").size() == fit);
    CHECK(events.at("rows").front() == row(total - fit + 1));
    CHECK(events.at("rows").back() == row(total));
    const auto head = result(before("methods", split, 256), "oldest methods");
    checkAt(head, "previous_before", "null");
    checkAt(head, "next_offset", std::to_string(split));
    CHECK(head.at("rows").size() == total - fit && head.at("rows").back() == row(total - fit));
    checkAt(result(before("methods", header, 1), "before first method"), "rows", "[]");

    auto monitor = runtime::observer::RunMonitor::create(root.string());
    CHECK(monitor != nullptr);
    if (!monitor) return;
    auto runtimeTail = [&] { return JavaHistory::runtimePage(*monitor, 0, 2, HistoryPage::Tail); };
    checkAt(result(runtimeTail(), "runtime header"), "rows", "[]");
    monitor->record(1, 1000, 1001, "session", "prepare", "ready");
    auto initial = result(runtimeTail(), "first runtime row");
    auto boundary = initial.at("source").at("bytes").get<uint64_t>();
    monitor->record(1, 1000, 1001, "session", "run", "started");
    CHECK(::write(monitor->fd(), "worker", 6) == 6);
    const auto snapshot = result(runtimeTail(), "interrupted runtime");
    checkAt(snapshot, "trailing_bytes", "6");
    checkAt(snapshot, "next_offset", "null");
    CHECK(snapshot.at("rows").size() == 2 && snapshot.at("rows").front() == initial.at("rows").front());
    CHECK(at(snapshot, "rows/1").find("started") != std::string::npos);
    const auto older = JavaHistory::runtimePage(*monitor, boundary, 1, HistoryPage::Before);
    CHECK(result(older, "earlier runtime").at("rows") == initial.at("rows"));
    const auto bytes = snapshot.at("source").at("bytes").get<uint64_t>();
    CHECK(!JavaHistory::runtimePage(*monitor, bytes, 1, HistoryPage::Before).ok());
    CHECK(::ftruncate(monitor->fd(), monitor->header.size()) == 0);
    CHECK(::write(monitor->fd(), "x", 1) == 1);
    checkAt(result(runtimeTail(), "only a partial row"), "rows", "[]");
    CHECK(::ftruncate(monitor->fd(), monitor->header.size() + 256 * 1024 + 1) == 0);
    const auto incomplete = runtimeTail();
    CHECK(!incomplete.ok() && incomplete.error().code == "CASE_FAILED");
}

void testJavaHistory(const std::filesystem::path& root) {
    namespace fs = std::filesystem;
    using mcp::JavaHistory;
    const auto dir = root / "analysis";
    auto created = JavaHistory::create(root, true);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto history = std::move(created).value();
    const auto initial = history->summary();
    checkAt(initial, "directory", "analysis");
    const auto calls = dir / at(initial, "calls/file");
    const auto methods = dir / at(initial, "methods/file");
    CHECK(calls.parent_path() == dir && methods.parent_path() == dir && calls.stem() == methods.stem());
    struct stat info{};
    CHECK(::lstat(dir.c_str(), &info) == 0 && S_ISDIR(info.st_mode) && (info.st_mode & 0777) == 0700);
    for (const auto& file : {calls, methods})
        CHECK(::lstat(file.c_str(), &info) == 0 && S_ISREG(info.st_mode) && (info.st_mode & 0777) == 0600);

    checkAt(result(history->page("calls", 0, 256), "empty call log"), "rows", "[]");
    CHECK(!history->page("other", 0, 1).ok());
    CHECK(!history->page("calls", 0, 0).ok());
    CHECK(!history->page("calls", 0, 257).ok());
    CHECK(!history->page("calls", UINT64_MAX, 1).ok());
    for (auto bad : {"{", "[]", "{}", R"({"method":"m","phase":"attach","event":"call","call_id":0,"tid":1,"args":[]})",
                     R"({"method":"m","phase":"attach","event":"return","call_id":1,"tid":1})"})
        history->record(bad);
    checkAt(history->summary(), "calls/pairing/pairing_incomplete", "true");
    history->record(std::string(4097, 'x'));
    checkAt(history->summary(), "invalid_packets", "5");
    checkAt(history->summary(), "calls/dropped", "1");
    checkAt(history->summary(), "calls/rows", "0");
    history->record(R"({"method":"m","phase":"attach","tid":1,"event":"call","call_id":7,"args":[4],"seq":88})");
    const auto cursor = fs::file_size(calls);
    history->record(R"({"method":"m","phase":"attach","tid":1,"event":"return","call_id":7,"result":null})");
    const auto first = result(history->page("calls", 0, 1), "first Java call");
    checkAt(first, "rows/0/seq", "1");
    checkAt(first, "rows/0/args/0", "4");
    checkAt(first, "next_offset", std::to_string(cursor));
    const auto second = result(history->page("calls", cursor, 1), "resume Java call");
    checkAt(second, "rows/0/seq", "2");
    checkAt(second, "rows/0/result", "null");
    checkAt(second, "next_offset", "null");
    CHECK(!history->page("calls", 1, 1).ok());
    checkAt(result(history->page("calls", fs::file_size(calls), 1), "call EOF"), "rows", "[]");

    const std::string entry = "1\t2\tenter\t0\t\t0\ta.B\tm\t()V";
    const std::string returned = "2\t2\treturn\t5\t\t0\ta.B\tm\t()V";
    history->methodLine(mcp::artMethodHeader);
    checkAt(result(history->page("methods", 0, 1), "header only"), "rows", "[]");
    history->methodLine(entry + "\n");
    history->methodLine(returned + "\n");
    history->finishMethods();
    const auto next = mcp::artMethodHeader.size() + entry.size() + 1;
    const auto page = result(history->page("methods", 0, 1), "first method event");
    checkAt(page, "header", std::string(mcp::artMethodHeader.substr(0, mcp::artMethodHeader.size() - 1)));
    checkAt(page, "rows/0", entry);
    checkAt(page, "source/rows", "2");
    checkAt(page, "next_offset", std::to_string(next));
    CHECK(!history->page("methods", next - 1, 1).ok());
    checkAt(result(history->page("methods", next, 1), "second method event"), "rows/0", returned);
    history.reset();
    CHECK(fs::is_regular_file(calls) && fs::file_size(methods) == next + returned.size() + 1);

    auto plain = JavaHistory::create(root, false);
    CHECK_RESULT(plain);
    if (plain.ok()) {
        CHECK(!plain.value()->summary().contains("methods"));
        CHECK(!plain.value()->page("methods", 0, 1).ok());
        CHECK(at(plain.value()->summary(), "calls/file") != calls.filename().string());
    }
    history = JavaHistory::create(root, true).value();
    history->record(R"({"method":"org.duckdroid.art.HostAppProcess.nativeStartDexEvents","phase":"framework","tid":1,"call_id":1,"event":"return","result":0})");
    history->record(R"({"method":"a.b","phase":"dex","tid":1,"call_id":1,"event":"call","args":[]})");
    history->record(R"({"method":"a.b","phase":"dex","tid":1,"call_id":1,"event":"return","result":false})");
    history->record(R"({"method":"a.c","phase":"dex","tid":1,"call_id":2,"event":"call","args":[]})");
    history->record(R"({"method":"a.c","phase":"dex","tid":1,"call_id":2,"event":"throw","exception":{"unavailable":"unwind"}})");
    history->record(R"({"method":"a.d","phase":"dex","tid":1,"call_id":3,"event":"call","args":[]})");
    history->record(R"({"method":"a.d","phase":"dex","tid":1,"call_id":3,"event":"return","result":{"unavailable":"value"}})");
    const auto dex = history->summary();
    checkAt(dex, "dex/observer", "enabled");
    checkAt(dex, "dex/entered", "3");
    checkAt(dex, "dex/returned", "2");
    checkAt(dex, "dex/unwound", "1");
    checkAt(dex, "dex/unavailable_results", "1");
    checkAt(result(history->page("calls", 0, 3), "DEX false"), "rows/2/result", "false");
    const auto unsafe = root / "unsafe";
    fs::create_directory(unsafe);
    fs::create_directory_symlink(dir, unsafe / "analysis");
    CHECK(!JavaHistory::create(unsafe, true).ok());
    fs::remove(unsafe / "analysis");
    fs::create_directory(unsafe / "analysis");
    CHECK(::chmod((unsafe / "analysis").c_str(), 0755) == 0);
    CHECK(!JavaHistory::create(unsafe, false).ok());
}

void testRunMonitor() {
    namespace fs = std::filesystem;
    using namespace runtime::observer;
    std::string name = (fs::temp_directory_path() / "duckemu-monitor-XXXXXX").string();
    const auto created = ::mkdtemp(name.data());
    CHECK(created != nullptr);
    if (!created) return;
    struct Directory {
        fs::path path;
        ~Directory() { fs::remove_all(path); }
    } directory{created};

    {
        auto file = RunMonitor::create(directory.path.string());
        CHECK(file != nullptr);
        if (!file) return;
        auto read = [&](uint64_t offset) { return mcp::JavaHistory::runtimePage(*file, offset, 1); };
        checkAt(result(read(0), "empty runtime"), "rows", "[]");
        file->record(1, 1000, 1001, "session", "prepare", "ready");
        file->record(1, 1000, 1001, "session", "run", "started");
        auto first = result(read(0), "runtime page");
        CHECK(first["rows"].size() == 1 && first["rows"][0].get<std::string>().find("prepare") != std::string::npos);
        const auto cursor = std::stoull(first.at("next_offset").get<std::string>());
        CHECK(!read(cursor - 1).ok());
        auto second = result(read(cursor), "runtime resume");
        CHECK(second["next_offset"].is_null() && second["rows"][0].get<std::string>().find("started") != std::string::npos);
        checkAt(result(read(fs::file_size(directory.path / file->file())), "runtime EOF"), "rows", "[]");
    }
    testJavaHistory(directory.path);
    testExceptionHistory(directory.path);
    testCallPairs(directory.path);
    testVmHistory(directory.path);
    testHistoryTail(directory.path);
    testVmLoadPairs(directory.path);
    testArtMethodTraceFile(directory.path);
    testMonitorReports(directory.path);
    testGuestSignalSources(directory.path);
    testGapOptions(directory.path);
    CHECK(!RunMonitor::create((directory.path / "missing").string()));
    auto owner = RunMonitor::create(directory.path.string());
    CHECK(owner != nullptr);
    if (!owner) return;
    const auto file = directory.path / owner->file();
    CHECK(!owner->file().empty() && file.filename() == owner->file());
    CHECK(!RunMonitor::create(file.string()));
    struct stat metadata{};
    CHECK(owner->fd() >= 3 && ::fstat(owner->fd(), &metadata) == 0);
    CHECK(S_ISREG(metadata.st_mode) && (metadata.st_mode & 0777) == 0600);
    const int flags = ::fcntl(owner->fd(), F_GETFL);
    const int descriptor = ::fcntl(owner->fd(), F_GETFD);
    CHECK(flags >= 0 && (flags & O_APPEND));
    CHECK(descriptor >= 0 && (descriptor & FD_CLOEXEC));

    const int readonly = ::open(file.c_str(), O_RDONLY | O_APPEND | O_CLOEXEC);
    CHECK(readonly >= 0);
    if (readonly >= 0) {
        auto rejected = RunMonitor::adopt(readonly);
        CHECK(!rejected);
        if (!rejected) ::close(readonly);
    }
    auto worker = RunMonitor::adopt(::dup(owner->fd()));
    CHECK(worker != nullptr);
    if (!worker) return;
    CHECK(::fcntl(worker->fd(), F_GETFD) == FD_CLOEXEC);
    EventBus mainBus, childBus;
    constexpr uint32_t pid = 1000, child = 1001;
    CHECK_EQ(worker->observe(mainBus, pid, 0), 1);
    CHECK_EQ(worker->observe(childBus, child, pid), 2);

    ModuleEvent library;
    library.soname = "private-sentinel/lib name.so";
    library.detail = "/data/user/0/private-sentinel/mapped.so";
    LoadTrace trace(worker.get(), 1, pid, library.detail);
    library.app_path_id = trace.mappedPathId(library.detail);
    CHECK(library.app_path_id != 0 && library.app_path_id == worker->appPathId(library.detail));
    const auto other = trace.mappedPathId("/data/user/0/other/mapped.so");
    CHECK(other != 0 && other != library.app_path_id);
    CHECK_EQ(trace.mappedPathId("/system/lib64/mapped.so"), 0);
    CHECK_EQ(trace.mappedPathId("/data/user/0/private-sentinel/index.dex"), 0);
    mainBus.publishModule(library);
    JniEvent jni;
    jni.name = jni.class_descriptor = jni.signature = "private-sentinel";
    mainBus.publishJni(jni);
    MemoryEvent memory;
    memory.name = "private-sentinel";
    memory.address = 0xdeadbeef;
    mainBus.publishMemory(memory);
    ThreadEvent thread;
    thread.tid = child;
    childBus.publishThread(thread);

    SvcEvent event;
    event.seq = 41;
    event.tid = pid;
    event.name = "openat";
    event.args[0] = 0xdeadbeef;
    event.missing_path = "/data/user/0/private-sentinel/file";
    event.detail = "private-sentinel\tpayload\n";
    event.result = static_cast<uint64_t>(-ENOENT);
    mainBus.publishSvc(event);
    event.missing_path.clear();
    event.kind = SvcKind::HostStub;
    event.support = SvcSupport::Unsupported;
    event.name = "private-sentinel";
    mainBus.publishSvc(event);
    event.kind = SvcKind::Syscall;
    event.name = "tgkill";
    event.args = {pid, pid, 9};
    event.support = SvcSupport::Degraded;
    event.degraded_reason = "private-sentinel";
    event.result = 0;
    ++event.seq;
    mainBus.publishSvc(event);

    // A rejected request and a child's own signal cannot explain a main-image exit.
    ++event.seq;
    event.support = SvcSupport::Unsupported;
    event.result = static_cast<uint64_t>(-ENOSYS);
    mainBus.publishSvc(event);
    ++event.seq;
    event.support = SvcSupport::Supported;
    event.result = static_cast<uint64_t>(-ESRCH);
    mainBus.publishSvc(event);
    event.result = 0;
    ++event.seq;
    event.tid = child;
    event.args = {child, child, 9};
    childBus.publishSvc(event);
    CHECK_EQ(worker->summary().signal_row, 0);
    ++event.seq;
    event.tid = pid;
    event.args = {pid, pid, 9};
    mainBus.publishSvc(event);
    const auto summary = worker->summary();
    CHECK_EQ(owner->summary().rows, 0);
    CHECK_EQ(summary.images, 2);
    CHECK_EQ(summary.syscalls, 6);
    CHECK_EQ(summary.errors, 3);
    CHECK_EQ(summary.degraded, 1);
    CHECK_EQ(summary.unsupported, 1);
    CHECK_EQ(summary.syscall_gaps[0].support, static_cast<uint64_t>(SvcSupport::Degraded));
    CHECK_EQ(summary.syscall_gaps[1].support, static_cast<uint64_t>(SvcSupport::Unsupported));
    CHECK_EQ(summary.syscall_gaps[2].count, 0); // ignore host stubs and supported syscalls
    CHECK_EQ(summary.write_errno, 0);
    CHECK_EQ(summary.signal_kind, 3);
    CHECK_EQ(summary.signal_number, 9);
    CHECK_EQ(summary.signal_tid, pid);
    CHECK_EQ(summary.signal_target, pid);
    CHECK(summary.signal_row > 0 && summary.signal_row <= summary.rows);

    std::ifstream input(file);
    std::string line;
    CHECK(std::getline(input, line) &&
          line == "source\tseq\tmono_us\timage\tpid\ttid\tcategory\toperation\tstatus\tvalue\trelated");
    uint64_t rows = 0, last = 0;
    std::set<std::string> categories;
    bool sawOpen = false, sawChild = false, sawMapped = false, sawName = false;
    while (std::getline(input, line)) {
        CHECK(line.find("private-sentinel") == std::string::npos);
        CHECK(line.find("deadbeef") == std::string::npos && line.find("\t3735928559\t") == std::string::npos);
        CHECK_EQ(std::count(line.begin(), line.end(), '\t'), 10);
        std::istringstream fields(line);
        std::string source, category, operation, status;
        uint64_t seq, micros, image, process, tid, related;
        int64_t value;
        fields >> source >> seq >> micros >> image >> process >> tid >> category >> operation >> status >> value >> related;
        CHECK(!fields.fail());
        if (fields.fail()) continue;
        CHECK(source == "worker");
        ++rows;
        CHECK_EQ(seq, rows);
        categories.insert(category);
        if (category == "library") {
            if (status == "mapped") sawMapped = operation == "mapped.so" && value == library.app_path_id;
            if (status == "soname") sawName = operation == "lib_name.so";
        }
        CHECK(micros >= last);
        last = micros;
        if (category == "vfs") {
            CHECK(operation == "app_data" && status == "missing" && value == ENOENT && related == 41);
        }
        if (operation == "openat") {
            sawOpen = true;
            CHECK(image == 1 && process == pid && tid == pid && related == 41);
            CHECK_EQ(value, ENOENT);
        }
        if (operation == "tgkill" && image == 2 && process == child && tid == child) sawChild = true;
        if (seq == summary.signal_row) CHECK(category == "signal" && process == pid && image == 1);
    }
    CHECK(input.eof() && sawOpen && sawChild && sawMapped && sawName);
    for (const char* kind : {"process", "thread", "module", "library", "memory", "jni", "svc", "signal", "vfs"})
        CHECK(categories.contains(kind));
    CHECK_EQ(rows, summary.rows);

    // Inject a failed write without depending on a full filesystem or process-wide limits.
    const int reader = ::open(file.c_str(), O_RDONLY | O_CLOEXEC);
    CHECK(reader >= 0);
    if (reader >= 0) {
        CHECK_EQ(::dup2(reader, worker->fd()), worker->fd());
        ::close(reader);
        errno = EAGAIN;
        worker->record(1, pid, pid, "worker", "execute", "exited");
        CHECK_EQ(errno, EAGAIN);
        CHECK_EQ(worker->summary().write_errno, EBADF);
        worker->record(1, pid, pid, "worker", "execute", "exited");
        CHECK_EQ(worker->summary().rows, rows + 2);
        CHECK_EQ(worker->summary().write_errno, EBADF);
    }
}

void testArtReports() {
    using namespace runtime::jni;
    struct ReportCase {
        const char* mode;
        std::string_view report = "invalid";
        int exit_code = 1;
        int host_signal = 0;
        uint32_t guest_signal = 0;
    };
    constexpr ReportCase cases[] = {
        {"guest", "received"}, {"none", "none"}, {"guest-signal", "received", 1, 0, 9},
        {"exit137", "none", 137}, {"signal", "none", 137, 0, 9}, {"host-signal", "missing", -1, 9},
        {"wire-v1", "none"}, {"wire-v2", "none", 1, 0, 64},
        {"short"}, {"oversized"}, {"duplicate"}, {"duplicate-signal"},
        {"bad-zero"}, {"bad-range"}, {"bad-wide"}, {"bad-reserved"}, {"bad-fault"},
        {"bad-v1-size"}, {"bad-v2-size"}, {"bad-version"},
        {"wire-input", "none"}, {"bad-input-short"}, {"bad-input-long"}, {"bad-input-issue"},
        {"bad-input-wide"}, {"bad-input-reserved"}, {"bad-input-errno"}, {"bad-input-duplicate"},
    };
    for (const auto& expected : cases) {
        auto diagnostics = std::make_shared<ArtDiagnostics>();
        auto result = startArtProcess({"/proc/self/exe", expected.mode}, ArtStartup::Verified, {}, {},
                                      runtime::Initialization::defaultTimeoutUs, diagnostics);
        CHECK(!result.ok());
        CHECK(diagnostics->exit_code == expected.exit_code && diagnostics->signal == expected.host_signal);
        CHECK(diagnostics->guest_signal == expected.guest_signal);
        CHECK(!diagnostics->guest_signal_source);
        if (!result.ok()) {
            CHECK((result.error().message.find("guest terminated by signal") != std::string::npos)
                  == (expected.guest_signal != 0));
            if (std::string_view(expected.mode) == "signal") {
                CHECK(result.error().message.find("signal 9 during application_attach") != std::string::npos);
                CHECK(diagnostics->pending_stage && std::string_view(diagnostics->pending_stage) == "application_attach");
            }
        }
        CHECK(diagnostics->report == expected.report);
        CHECK(diagnostics->input_error.has_value() == (std::string_view(expected.mode) == "wire-input"));
        if (diagnostics->input_error) {
            const auto& input = *diagnostics->input_error;
            CHECK(std::string_view(input.option) == "--apk-install");
            CHECK(std::string_view(input.reason) == "open_failed");
            CHECK(input.os_error == 2);
        }
        CHECK(diagnostics->fault.has_value() == (expected.report == "received"));
        if (diagnostics->fault) {
            const auto& fault = *diagnostics->fault;
            CHECK(fault.address == 24 && fault.size == 8 && fault.mapping == runtime::MappingStatus::Unmapped);
            CHECK(fault.pc != 0 && fault.tid != 0 && !fault.backend_perms && !fault.runtime_perms);
        }
    }
}

void testArtPackageCache() {
    using namespace runtime::jni;
    auto start = [](std::string mode, std::shared_ptr<ArtPackageCache> cache, bool timed = false) {
        auto status = std::make_shared<ArtDiagnostics>();
        status->package_cache = std::move(cache);
        return startArtProcess({"/proc/self/exe", "cache:" + mode}, ArtStartup::Verified, {},
                               timed ? std::make_shared<ArtStartupProfile>() : nullptr, 2'000'000, status);
    };
    for (std::string mode : {"joined", "split"}) {
        auto cache = std::make_shared<ArtPackageCache>();
        auto result = start(mode, cache, mode == "split");
        const auto expected = mode == "joined" ? packagePayload().substr(0, 5) : packagePayload();
        note(result.ok() && cache->received && !cache->restored && cache->parcel == expected,
             "receive package frame " + mode, result.ok() ? "wrong payload" : result.error().message,
             "complete parcel and valid root reply");
    }
    auto hit = std::make_shared<ArtPackageCache>();
    hit->parcel = packagePayload();
    CHECK(start("hit", hit).ok() && hit->restored && !hit->received);
    auto legacy = std::make_shared<ArtPackageCache>();
    CHECK(start("legacy", legacy).ok() && !legacy->received && !legacy->restored);
    for (std::string mode : {"zero", "large", "truncated", "duplicate", "late", "hit"}) {
        auto result = start(mode, std::make_shared<ArtPackageCache>());
        note(!result.ok() && result.error().code != ErrorCode::Timeout, "reject package frame " + mode,
             result.ok() ? "accepted" : result.error().message, "protocol error");
    }
    for (std::string mode : {"legacy", "joined", "double-hit"}) {
        auto cache = std::make_shared<ArtPackageCache>();
        cache->parcel = packagePayload();
        CHECK(!start(mode, cache).ok());
    }
    CHECK(!start("joined", nullptr).ok());
    CHECK(!start("hit", nullptr).ok());
    auto oversized = std::make_shared<ArtPackageCache>();
    oversized->parcel.resize(ArtPackageCache::max_bytes + 1);
    auto invalid = start("hit", oversized);
    CHECK(!invalid.ok() && invalid.error().code == ErrorCode::InvalidArgument);
}

void testArtStartupFailures() {
    using namespace runtime::jni;
    for (bool timed : {false, true}) {
        auto start = [timed](const std::string& input, std::shared_ptr<ArtDiagnostics> status) {
            return startArtProcess({"/proc/self/exe", "startup:" + input}, ArtStartup::Verified, {},
                                   timed ? std::make_shared<ArtStartupProfile>() : nullptr,
                                   runtime::Initialization::defaultTimeoutUs, status);
        };
        auto status = std::make_shared<ArtDiagnostics>();
        auto failure = start("EJ!java.lang.Illegal|StateException\n", status);
        CHECK(!failure.ok() && failure.error().code == ErrorCode::EmulationFault);
        CHECK(status->java_exception == "java.lang.IllegalStateException" && status->java_cause.empty());
        CHECK(status->pending_stage && std::string_view(status->pending_stage) == "framework_services");
        CHECK(status->guest_signal == 0 && !status->guest_signal_source && !status->fault);
        status = std::make_shared<ArtDiagnostics>();
        auto wrapped = start(std::string(timed ? "EJSPVCBT" : "EJSPVC") +
                         "|!java.lang.reflect.InvocationTargetException\tjava.io.IOException\n", status);
        CHECK(!wrapped.ok() && wrapped.error().message.find("java.io.IOException") != std::string::npos);
        CHECK(status->java_cause == "java.io.IOException");
        CHECK(status->pending_stage && std::string_view(status->pending_stage) == "application_attach");
        CHECK(timed ? status->application_progress && std::string_view(status->application_progress) == "attach_observed"
                    : !status->application_progress);
        for (const auto& [prefix, progress] : std::vector<std::pair<std::string, std::string>>{
                 {"B", "make_application_started"}, {"BM", "make_application_returned"},
                 {"BT|L", "library_load_observed"}}) {
            status = std::make_shared<ArtDiagnostics>();
            auto interrupted = start("EJSPVC" + prefix + "!java.lang.Error\n", status);
            CHECK(!interrupted.ok() && status->java_exception == "java.lang.Error");
            CHECK(status->pending_stage && std::string_view(status->pending_stage) == "application_attach");
            CHECK(status->application_progress && status->application_progress == progress);
        }
        for (const auto& invalid : std::vector<std::string>{
                 "EJ!\n", "EJ!java.lang.Error\tunexpected\n", "EJ!java.lang.Error: private\n",
                 "EJ!java.lang.Error", "EJ!" + std::string(193, 'A') + "\n",
                 "EJ!java.lang.reflect.InvocationTargetException\tFailure\tprivate\n",
                 "EJSPVCAO!java.lang.Error\n", "!java.lang.Error\n", "EJX!java.lang.Error\n"}) {
            status = std::make_shared<ArtDiagnostics>();
            auto rejected = start(invalid, status);
            CHECK(!rejected.ok() && status->java_exception.empty() && status->java_cause.empty());
            CHECK(!rejected.ok() && rejected.error().message.find("private") == std::string::npos);
        }
        status = std::make_shared<ArtDiagnostics>();
        CHECK(start("EJSPV#demo.Factory\tdemo.Fac|tory\tdalvik.system.PathClassLoader#CAOok\t\n", status).ok());
        CHECK(status->component_factory && status->component_factory->declared == "demo.Factory"
              && status->component_factory->selected == "demo.Factory"
              && status->component_factory->class_loader == "dalvik.system.PathClassLoader");
        status = std::make_shared<ArtDiagnostics>();
        CHECK(!start("EJSPV#\tandroid.app.AppComponentFactory\tL#C!java.lang.Error\n", status).ok());
        CHECK(status->component_factory && status->component_factory->declared.empty());
        CHECK(status->java_exception == "java.lang.Error");
        for (const auto& bad : std::vector<std::string>{
                "EJSPV##", "EJSPV#Factory#", "EJSPV#a\tb\tc\td#", "EJSPV#a\tb\tbad name#",
                "EJSPV#a\t\tc#", "EJSPV#x\ty\tz##x\ty\tz#", "EJSPVC#x\ty\tz#", "EJSPVF",
                "EJSPV#" + std::string(579, 'x') + "#"}) {
            status = std::make_shared<ArtDiagnostics>();
            CHECK(!start(bad + "CAOok\t\n", status).ok());
            CHECK(!status->component_factory || bad == "EJSPV#x\ty\tz##x\ty\tz#");
        }
        status = std::make_shared<ArtDiagnostics>();
        CHECK(start("EJS|PVCAOok\t\n", status).ok());
        CHECK(!status->component_factory);
        CHECK(status->pending_stage == nullptr && status->java_exception.empty());
        if (!timed) CHECK(start("ok\t\n", std::make_shared<ArtDiagnostics>()).ok());
    }
}

void testArtDemand() {
    using namespace runtime::jni;
    auto start = [](std::shared_ptr<ArtDiagnostics> status, const std::string& mode) {
        return startArtProcess({"/proc/self/exe", mode}, ArtStartup::OnDemand, {}, {},
                               2'000'000, std::move(status));
    };
    auto status = std::make_shared<ArtDiagnostics>();
    status->demand.emplace();
    auto events = Json::array();
    status->java_event = [&](std::string_view packet) { events.push_back(Json::parse(packet, nullptr, false)); };
    auto backend = start(status, "demand-responses");
    CHECK_RESULT(backend);
    if (!backend.ok()) return;
    auto& art = *backend.value();
    CHECK(!art.lookupClass("bad\nfield").ok());
    CHECK(status->demand->total == 0 && status->demand->operations.empty() && !art.artProcessUsage()->starts);
    CHECK(events.empty());
    auto missing = art.hasMethod("fixture/Owner$Nested", "first", "()V", false);
    auto unsupported = art.hasMethod("fixture/Other", "second", "()V", false);
    CHECK(missing.ok() && !missing.value());
    CHECK(!unsupported.ok() && unsupported.error().code == ErrorCode::Unsupported);
    auto thrown = art.call("fixture/Owner", "test", "()V", {}, {});
    CHECK(thrown.ok() && std::holds_alternative<ManagedThrow>(thrown.value()));
    CHECK(!art.applicationContext().ok());
    CHECK(art.lookupClass("java/lang/Object").ok());
    CHECK(art.call("fixture/Owner", "value", "()Ljava/lang/Object;", {}, {}).ok());
    CHECK(!art.lookupClass("fixture/Bad").ok());
    CHECK(events.size() == 14);
    for (size_t i = 0; i < events.size(); ++i) {
        checkAt(events.at(i), "phase", "jni");
        checkAt(events.at(i), "call_id", std::to_string(i / 2 + 1));
        if (i % 2 == 0) checkAt(events.at(i), "event", "call");
        else checkAt(events.at(i), "method", at(events.at(i - 1), "method"));
    }
    checkAt(events, "0/method", "fixture/Owner$Nested.first");
    checkAt(events, "0/args/operation", "instance-method");
    checkAt(events, "1/result/status", "missing");
    checkAt(events, "3/result/status", "unsupported");
    checkAt(events, "5/event", "throw");
    checkAt(events, "5/exception", "java/lang/Exception");
    checkAt(events, "7/event", "error");
    checkAt(events, "10/args/signature", "()Ljava/lang/Object;");
    checkAt(events, "11/event", "return");
    checkAt(events, "11/result/value", "null");
    checkAt(events, "13/result/status", "invalid_reply");
    CHECK(events.dump().find("IllegalArgumentException") == std::string::npos);
    const auto& d = *status->demand;
    CHECK(d.first_operation == "instance-method" && d.first_class == "fixture/Owner$Nested");
    CHECK(d.total == 7 && art.artProcessUsage()->requests == d.total + 1);
    CHECK(d.operations.size() == 4 && d.operations.at("class") == 2 && d.operations.at("instance-method") == 2);
    CHECK(d.ok == 2 && d.missing == 1 && d.unsupported == 1 && d.thrown == 1 && d.errors == 1);
    CHECK(d.transport_failures == 0 && d.invalid_replies == 1);
    CHECK(d.data_total == 1 && d.data_requests.size() == 1);
    if (!d.data_requests.empty()) {
        CHECK(d.data_requests[0].sequence == 6 && d.data_requests[0].member == "value");
        CHECK(d.data_requests[0].owner == "fixture/Owner" && d.data_requests[0].signature == "()Ljava/lang/Object;");
        CHECK(d.data_requests[0].returned_null);
    }
    CHECK(d.issues.size() == 5);
    if (d.issues.size() == 5) {
        CHECK(d.issues[0].sequence == 1 && d.issues[0].owner == d.first_class);
        CHECK(d.issues[0].member == "first" && d.issues[0].signature == "()V");
        CHECK(d.issues[2].sequence == 3 && d.issues[2].member == "test");
        CHECK(d.issues[3].member.empty() && d.issues[3].owner.empty());
        CHECK(d.issues[4].sequence == 7 && d.issues[4].owner == "fixture/Bad");
    }

    // No object ID, argument or partial class name can appear in the preview.
    for (const std::string& name : {std::string{}, std::string("bad.name"), std::string(193, 'a')}) {
        auto failed = std::make_shared<ArtDiagnostics>();
        failed->demand.emplace();
        events.clear();
        failed->java_event = status->java_event;
        auto process = start(failed, "demand-disconnect");
        CHECK_RESULT(process);
        if (!process.ok()) continue;
        if (name.empty()) {
            const std::array<uint64_t, 1> ids{15};
            CHECK(!process.value()->releaseObjects(ids).ok());
        } else {
            CHECK(!process.value()->lookupClass(name).ok());
        }
        CHECK(failed->demand->total == 1 && failed->demand->transport_failures == 1);
        CHECK(failed->demand->first_operation == (name.empty() ? "release" : "class"));
        CHECK(failed->demand->first_class.empty());
        CHECK(events.size() == 2);
        checkAt(events, "1/event", "error");
        checkAt(events, "1/result/status", "transport_failure");
        if (!name.empty()) CHECK(events.dump().find(name) == std::string::npos);
    }
    auto disabled = std::make_shared<ArtDiagnostics>();
    auto plain = start(disabled, "demand-disabled");
    CHECK(plain.ok() && plain.value()->applicationContext().ok() && !disabled->demand);
}

// Protocol fixtures for Android 15 SLOW streaming packets, including a prefix
// cut at any byte. Only the selected method names can leave MCP.
void testArtMethodTrace() {
    using mcp::summarizeArtMethods;
    auto le = [](uint32_t n, size_t width) {
        std::string bytes;
        for (size_t i = 0; i < width; ++i) {
            bytes.push_back(static_cast<char>(n & 255));
            n >>= 8;
        }
        return bytes;
    };
    auto method = [&](const std::string& fields) {
        const auto line = fields + "\tPrivateSource.java\n";
        return le(0, 2) + "\1" + le(line.size(), 2) + line;
    };
    const std::string app = "org.example.App";
    for (bool dual : {false, true}) {
        const unsigned width = dual ? 14 : 10;
        std::string header = "SLOW" + le(dual ? 0xf3 : 0xf2, 2) + le(32, 2) + le(0, 8) + le(width, 2) + le(0, 14);
        const std::string name = "PrivateThread";
        const auto thread = le(0, 2) + "\2" + le(321, 2) + le(name.size(), 2) + name;
        auto event = [&](uint32_t packed) { return le(321, 2) + le(packed, 4) + le(1, width - 6); };
        auto summary = [&](const std::string& overflow) {
            const auto line = std::string("*version\n") + (dual ? "3" : "2") +
                "\ndata-file-overflow=" + overflow + "\n*threads\n*methods\n*end\n";
            return le(0, 2) + "\3" + le(line.size(), 4) + line;
        };
        const auto definitions = header + thread +
            method("0\tandroid.app.Application\tattach\t(Landroid/content/Context;)V") +
            method("0x4\t" + app + "\tattachBaseContext\t(Landroid/content/Context;)V") +
            method("0x8\torg.example.PrivateActivity\tonCreate\t()V") +
            method("0xc\tandroid.app.Instrumentation\tnewApplication\t(Ljava/lang/Class;"
                   "Landroid/content/Context;)Landroid/app/Application;") +
            method("0x10\tjava.lang.System\tload\t(Ljava/lang/String;)V") +
            method("0x14\t" + app + "\tonCreate\t()V");
        const auto partial = definitions + event(0) + event(4) + event(16) + event(17) +
                             event(5) + event(1) + event(8) + event(12) + event(20) + event(22);
        const auto full = partial + summary("false");
        const auto parsed = summarizeArtMethods(full, "org/example/App");
        checkAt(parsed, "state", "complete");
        checkAt(parsed, "records", "10");
        CHECK(parsed.at("methods").size() == 4);
        checkAt(parsed, "methods/0/method", "android.app.Application.attach");
        checkAt(parsed, "methods/0/returned", "1");
        checkAt(parsed, "methods/1/method", app + ".attachBaseContext");
        checkAt(parsed, "methods/2/method", "java.lang.System.load");
        checkAt(parsed, "methods/3/method", app + ".onCreate");
        checkAt(parsed, "methods/3/entered", "1");
        checkAt(parsed, "methods/3/returned", "0");
        checkAt(parsed, "methods/3/unwound", "1");
        CHECK(parsed.dump().find("Private") == std::string::npos);
        CHECK(summarizeArtMethods(full).dump().find("org.example") == std::string::npos);
        // TSV is an ordered stream of all valid method events, including
        // unlisted classes, but not source paths, thread names or values.
        std::vector<std::string> lines;
        auto save = [&](std::string_view line) { lines.emplace_back(line); };
        CHECK(summarizeArtMethods(full, app, save) == parsed);
        CHECK(lines.size() == 11);
        if (lines.size() == 11) {
            CHECK(lines.front() == "seq\tthread_id\tevent\tclock_us\tthread_cpu_us\tmethod_id\tclass\tmethod\tsignature\n");
            CHECK(lines[4].starts_with("4\t321\treturn\t"));
            CHECK(lines[7].ends_with("\t2\torg.example.PrivateActivity\tonCreate\t()V\n"));
            CHECK(lines[10].starts_with("10\t321\tunwind\t"));
            for (const auto& line : lines) {
                CHECK(line.find("PrivateSource") == std::string::npos && line.find("PrivateThread") == std::string::npos);
                CHECK(std::count(line.begin(), line.end(), '\t') == 8);
                CHECK(std::count(line.begin(), line.end(), '\n') == 1 && line.ends_with('\n'));
            }
        }
        const auto other = le(0, 2) + "\2" + le(65535, 2) + le(name.size(), 2) + name;
        const auto timed = le(65535, 2) + le(4, 4) + (dual ? le(1234, 4) : "") + le(UINT32_MAX, 4);
        lines.clear();
        const auto cut = definitions + other + event(0) + timed + event(1).substr(0, width - 1);
        const auto prefix = summarizeArtMethods(cut, app, save);
        checkAt(prefix, "state", "incomplete");
        checkAt(prefix, "records", "2");
        checkAt(prefix, "stream_end/reason", "partial_event");
        checkAt(prefix, "stream_end/offset", std::to_string(cut.size() - width + 1));
        checkAt(prefix, "stream_end/trailing_bytes", std::to_string(width - 1));
        checkAt(prefix, "stream_end/last_thread_id", "65535");
        checkAt(prefix, "stream_end/last_clock_us", "4294967295");
        CHECK(!parsed.contains("stream_end"));
        const auto boundary = summarizeArtMethods(partial, app);
        checkAt(boundary, "stream_end/reason", "missing_summary");
        checkAt(boundary, "stream_end/offset", std::to_string(partial.size()));
        checkAt(boundary, "stream_end/trailing_bytes", "0");
        checkAt(boundary, "stream_end/last_thread_id", "321");
        // event() encodes one in its first clock field. In F3 that is CPU time.
        checkAt(boundary, "stream_end/last_clock_us", dual ? "0" : "1");
        const auto just_header = summarizeArtMethods(header);
        checkAt(just_header, "stream_end/reason", "missing_summary");
        CHECK(just_header.contains("stream_end") && !just_header.at("stream_end").contains("last_clock_us"));
        checkAt(summarizeArtMethods(header.substr(0, 31)), "stream_end/reason", "partial_header");
        checkAt(summarizeArtMethods(header + thread.substr(0, 1)), "stream_end/reason", "partial_packet");
        checkAt(summarizeArtMethods(header + thread.substr(0, 2)), "stream_end/reason", "partial_packet");
        checkAt(summarizeArtMethods(header + thread.substr(0, 5)), "stream_end/reason", "partial_thread");
        checkAt(summarizeArtMethods(definitions.substr(0, definitions.size() - 1)),
                "stream_end/reason", "partial_method");
        checkAt(summarizeArtMethods(full.substr(0, full.size() - 1)), "stream_end/reason", "partial_summary");
        CHECK(!summarizeArtMethods(full + "x").contains("stream_end"));
        CHECK(lines.size() == 3 && lines[1].starts_with("1\t321\tenter\t"));
        CHECK(lines.size() == 3 && lines[2] == std::string("2\t65535\tenter\t4294967295\t") +
              (dual ? "1234" : "") + "\t1\torg.example.App\tattachBaseContext\t(Landroid/content/Context;)V\n");
        lines.clear();
        const auto noisy = header + thread + method("0\t=owner\r\n%\t@name\"\\\t(I)\xffV") + event(0);
        checkAt(summarizeArtMethods(noisy + event(3), {}, save), "state", "invalid");
        CHECK(lines.size() == 2 && lines[1].ends_with("\t0\t%3Downer%0D%0A%25\t%40name%22%5C\t(I)%FFV\n"));
        for (size_t end = 0; end < full.size(); ++end) {
            CHECK(summarizeArtMethods(std::string_view(full).substr(0, end), app).at("state") == "incomplete");
        }
        checkAt(summarizeArtMethods(partial, app), "methods/3/unwound", "1");
        checkAt(summarizeArtMethods(partial + summary("true")), "state", "overflow");
        checkAt(summarizeArtMethods(partial + summary("not-a-flag")), "state", "invalid");
        checkAt(summarizeArtMethods(partial + le(0, 2) + "\3" + le(UINT32_MAX, 4)), "state", "incomplete");
        for (const auto& invalid : {full + "x", header + event(0), definitions + event(3),
                                    definitions + event(24), header + method("invalid"), header + le(0, 2) + "\4",
                                    header + method("0x1\tC\tf\t()V"), header + thread + method("0x4\tC\tf\t()V")}) {
            checkAt(summarizeArtMethods(invalid), "state", "invalid");
        }
        // A lookup through int flags delegates to PackageInfoFlags. A second
        // direct call should make two lookup events, regardless of signer reads.
        const auto signing = header + thread +
            method("0\tandroid.app.ApplicationPackageManager\tgetPackageInfo\t"
                   "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;") +
            method("0x4\tandroid.app.ApplicationPackageManager\tgetPackageInfo\t"
                   "(Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;") +
            method("0x8\tandroid.content.pm.Signature\ttoByteArray\t()[B") +
            method("0xc\tandroid.content.pm.Signature\ttoCharsString\t()Ljava/lang/String;") +
            method("0x10\tandroid.content.pm.SigningInfo\tgetApkContentsSigners\t()[Landroid/content/pm/Signature;") +
            method("0x14\tandroid.content.pm.SigningInfo\tgetSigningCertificateHistory\t()[Landroid/content/pm/Signature;") +
            method("0x18\tjava.io.ByteArrayOutputStream\ttoByteArray\t()[B") +
            method("0x1c\tandroid.content.pm.Signature\ttoByteArray\t(I)[B");
        const auto lookup = signing + event(0) + event(4) + event(5) + event(1) + event(4) + event(6);
        const auto query = summarizeArtMethods(lookup + summary("false"));
        CHECK(query.at("methods").size() == 1);
        checkAt(query, "methods/0/method", "android.app.ApplicationPackageManager.getPackageInfo");
        checkAt(query, "methods/0/entered", "2");
        checkAt(query, "methods/0/returned", "1");
        checkAt(query, "methods/0/unwound", "1");
        const auto reads = lookup + event(8) + event(9) + event(12) + event(13) + event(16) + event(17) +
                           event(20) + event(22) + event(24) + event(25) + event(28) + event(29);
        const auto signers = summarizeArtMethods(reads + summary("false"));
        checkAt(signers, "state", "complete");
        CHECK(signers.at("methods").size() == 5);
        checkAt(signers, "methods/1/method", "android.content.pm.Signature.toByteArray");
        checkAt(signers, "methods/1/returned", "1");
        checkAt(signers, "methods/2/method", "android.content.pm.Signature.toCharsString");
        checkAt(signers, "methods/3/method", "android.content.pm.SigningInfo.getApkContentsSigners");
        checkAt(signers, "methods/4/method", "android.content.pm.SigningInfo.getSigningCertificateHistory");
        checkAt(signers, "methods/4/unwound", "1");
        CHECK(signers.dump().find("Private") == std::string::npos);
        header[4] = static_cast<char>(0xf4);
        checkAt(summarizeArtMethods(header), "state", "unsupported");
    }
}

// Transport-only peers exercise the first reply without an Android image.
void testArtCheckpoints() {
    using runtime::jni::ArtStartup;
    using runtime::jni::ArtStartupProfile;
    using runtime::jni::startArtProcess;
    auto peer = [](std::string script) {
        return std::vector<std::string>{"/bin/sh", "-c", "read -r request; " + script};
    };
    // Equal reception times are valid when a socket read contains several
    // markers. A rejected marker must not change the last accepted prefix.
    using State = ArtStartupProfile::Application;
    for (const std::string detail : {"", "BM", "BNM", "BTM", "BNTM", "BTLM", "BNTLM"}) {
        ArtStartupProfile profile;
        const auto start = ArtStartupProfile::Time{} + std::chrono::seconds(1);
        for (char marker : std::string_view("EJSPVC")) CHECK(profile.accept(marker, start));
        size_t seen = 0;
        for (char marker : detail) {
            const auto at = start + std::chrono::microseconds(seen / 2);
            CHECK(profile.accept(marker, at));
            CHECK(!profile.accept(marker, at + std::chrono::seconds(1)));
            const auto entries = profile.applicationCheckpoints();
            ++seen;
            CHECK(entries.size() == seen);
            CHECK(entries.back().received == at);
            CHECK(entries.back().sampled() == (marker == 'N' || marker == 'T' || marker == 'L'));
        }
        CHECK(profile.accept('A', start + std::chrono::microseconds(7)));
        CHECK(profile.accept('O', start + std::chrono::microseconds(8)));
        std::string markers;
        for (const auto& event : profile.applicationCheckpoints()) {
            constexpr std::string_view states = "-BNTLMA";
            markers.push_back(states.at(static_cast<size_t>(event.state)));
            if (event.state == State::Installed)
                CHECK(event.received == start + std::chrono::microseconds(7) && !event.sampled());
        }
        CHECK(markers == (detail.empty() ? "" : detail + "A"));
    }
    const auto delayed = peer("sleep 0.03; printf 'ok\\t\\n'");
    auto zero = startArtProcess(delayed, ArtStartup::Verified, {}, {}, 0);
    note(!zero.ok() && zero.error().code == ErrorCode::InvalidArgument, "reject a zero first request budget",
         zero.ok() ? "accepted" : zero.error().message, "invalid argument");
    auto init = std::make_shared<runtime::Initialization>(2'000'000);
    auto preparing = startArtProcess(delayed, ArtStartup::Verified, init, {}, 1);
    note(preparing.ok() && !init->expired(), "active preparation owns the ART deadline",
         preparing.ok() ? "ok" : preparing.error().message, "ok");
    init->finish();
    auto deferred = startArtProcess(peer("exec sleep 2"), ArtStartup::Verified, init, {}, 20'000);
    note(!deferred.ok() && deferred.error().code == ErrorCode::Timeout,
         "a finished preparation leaves the cold request budget in effect",
         deferred.ok() ? "ok" : deferred.error().message, "timeout");
    auto large = startArtProcess(delayed, ArtStartup::Verified, {}, {}, UINT64_MAX);
    note(large.ok(), "a saturated deadline still polls for replies", large.ok() ? "ok" : large.error().message, "ok");
    for (const std::string script : {"printf 'EJSPVCAOok\\t\\n'",
                                     "printf EJ; sleep 0.02; printf 'SPVCAOok\\t\\n'"}) {
        auto profile = std::make_shared<ArtStartupProfile>();
        auto ready = startArtProcess(peer(script), ArtStartup::Verified, {}, profile);
        note(ready.ok() && profile->count == profile->markers.size() &&
                 profile->verified >= profile->observed.back() &&
                 std::is_sorted(profile->observed.begin(), profile->observed.end()),
             "read startup checkpoints and root response in order",
             ready.ok() ? std::to_string(profile->count) : ready.error().message, "all checkpoints");
        if (ready.ok()) {
            int64_t sum = 0;
            size_t count = 0;
            const auto end = profile->verified + std::chrono::microseconds(7);
            const auto next = profile->intervals(profile->started, end, [&](const char *, int64_t us) {
                sum += us;
                ++count;
            });
            note(!next && count == 10 &&
                     sum == std::chrono::duration_cast<std::chrono::microseconds>(end - profile->started).count(),
                 "completed intervals include Context import exactly once", std::to_string(count), "10");
        }
    }
    for (const std::string script : {"printf EJX", "printf EJ"}) {
        auto profile = std::make_shared<ArtStartupProfile>();
        auto broken = startArtProcess(peer(script), ArtStartup::Verified, {}, profile);
        note(!broken.ok() && profile->count == 2 && profile->verified == ArtStartupProfile::Time{},
             "invalid or truncated startup stops at the last completed checkpoint",
             std::to_string(profile->count), "2");
    }
    auto partial = std::make_shared<ArtStartupProfile>();
    auto incomplete = startArtProcess(peer("printf EJSPVC"), ArtStartup::Verified, {}, partial);
    std::vector<std::string> completed;
    auto pending = partial->intervals(partial->started, {}, [&](const char *name, int64_t) {
        completed.emplace_back(name);
    });
    note(!incomplete.ok() && completed.size() == 6 && completed.back() == "context_setup" &&
             pending && std::string_view(pending) == "application_attach",
         "partial profile reports only completed stages and the next checkpoint",
         pending ? pending : "complete", "application_attach");
    // The detailed interval does not advance the timed prefix. A fast
    // Application can complete without any asynchronous observation.
    for (const std::string script : {"printf 'EJSPVCBMAOok\\t\\n'",
                                     "printf EJSPVCBN; sleep 0.02; printf 'TMAOok\\t\\n'",
                                     "printf EJSPVCBNT; sleep 0.02; printf 'LMAOok\\t\\n'",
                                     "printf 'EJSPVCBTLMAOok\\t\\n'",
                                     "printf 'EJSPVCBTMAOok\\t\\n'", "printf 'EJSPVCBNMAOok\\t\\n'"}) {
        auto profile = std::make_shared<ArtStartupProfile>();
        auto ready = startArtProcess(peer(script), ArtStartup::Verified, {}, profile);
        const auto *event = profile->applicationProgress();
        note(ready.ok() && profile->count == profile->markers.size() && event &&
                 std::string_view(event) == "initial_application_set",
             "application checkpoints preserve startup timings", event ? event : "absent", "initial_application_set");
    }
    // G is big-endian length-prefixed and consumes no timing slot. Keep raw
    // samples in arrival order, including repeats and the loss of a stack frame.
    const std::string frame = "G\\000\\000\\000\\003a.B";
    const auto lifecycle = "EJSPV" + frame;
    auto samplePeer = [&](const std::string& packet, bool expected) {
        auto profile = std::make_shared<ArtStartupProfile>();
        auto result = startArtProcess(peer("printf '" + packet + "ok\\t\\n'"), ArtStartup::Verified, {}, profile);
        note(result.ok() == expected && (profile->verified != ArtStartupProfile::Time{}) == expected,
             "validate Application sampling handshake", result.ok() ? "ready" : result.error().message,
             expected ? "ready" : "rejected");
        return profile;
    };
    auto sampled = samplePeer(lifecycle + "CBTL7710MAO", true);
    CHECK(sampled->application_class == "a.B" && sampled->sample_count == 4);
    CHECK(sampled->samples[0] == 7 && sampled->samples[1] == 7 &&
          sampled->samples[2] == 1 && sampled->samples[3] == 0);
    CHECK(sampled->applicationCheckpoints().size() == 5);
    CHECK(sampled->count == sampled->markers.size());
    auto split = samplePeer("EJSPVG\\000\\000'; sleep 0.02; printf '\\000\\003a.BCB0N0T13L57MAO", true);
    CHECK(split->application_class == "a.B" && split->sample_count == 6);
    CHECK(split->samples[0] == 0 && split->samples[3] == 3 && split->samples[4] == 5);
    const std::string limit(ArtStartupProfile::max_samples, '0');
    CHECK(samplePeer(lifecycle + "CB" + limit + "MAO", true)->sample_count == limit.size());
    CHECK(samplePeer(lifecycle + "CB" + limit + "0MAO", false)->sample_count == limit.size());
    CHECK(samplePeer("EJSPVG\\000\\000\\000\\300" + std::string(192, 'A') + "CBMAO", true)
              ->application_class.size() == 192);
    samplePeer("EJSPVG\\000\\000\\000\\301" + std::string(193, 'A') + "CBMAO", false);
    samplePeer("EJSPVG\\000\\000\\000\\000CBMAO", false);
    samplePeer("EJSPVG\\000\\000\\000\\003a/bCBMAO", false);
    samplePeer("EJSP" + frame + "VCBMAO", false);
    samplePeer(lifecycle + frame + "CBMAO", false);
    samplePeer("EJSPVC" + frame + "BMAO", false);
    samplePeer("EJSPVCBTL7MAO", false);
    samplePeer("EJSPVCB0MAO", false);
    for (const auto* tail : {"C0BMAO", "CB1MAO", "CBN3MAO", "CBT5MAO", "CBT7MAO",
                             "CBTL2MAO", "CBTL4MAO", "CBTL6MAO", "CBTL8MAO", "CBM0AO"}) {
        samplePeer(lifecycle + tail, false);
    }
    auto cut = std::make_shared<ArtStartupProfile>();
    auto eof = startArtProcess(peer("printf '" + lifecycle + "CBTL73'"), ArtStartup::Verified, {}, cut);
    CHECK(!eof.ok() && cut->count == 6 && cut->sample_count == 2);
    CHECK(cut->samples[0] == 7 && cut->samples[1] == 3 && cut->application_class == "a.B");
    // Synthetic G/K/Q packets. Flags alone do not guarantee a signature
    // object in the reply. A full set of queries also spans a socket read boundary.
    const std::string one = "\\000\\000\\000\\001", two = "\\000\\000\\000\\002";
    const std::string legacyHash(64, 'a'), currentHash(64, 'b');
    const std::string baseline = "K\\000\\000\\000\\210" + one + two + legacyHash + currentHash;
    const std::string queryHeader = "Q\\000\\000\\000\\012";
    const std::string legacyQuery = queryHeader + "\\000\\000\\000\\100" + one + "\\056\\001";
    const std::string currentQuery = queryHeader + "\\010\\000\\000\\000\\000\\000\\000\\000\\051\\001";
    const auto signingPrefix = lifecycle + baseline + "CBT";
    auto signing = samplePeer(signingPrefix + legacyQuery + "3" + currentQuery + "MAO", true);
    CHECK(signing->legacy_count == 1 && signing->current_count == 2);
    CHECK(signing->legacy_sha256 == legacyHash && signing->current_sha256 == currentHash);
    CHECK(signing->sample_count == 1 && signing->signing_queries.size() == 2);
    if (signing->signing_queries.size() == 2) {
        const auto& first = signing->signing_queries[0];
        const auto& second = signing->signing_queries[1];
        CHECK(first.flags == 0x40 && first.signature_count == 1 && first.bits == 0x2e);
        CHECK(second.flags == 0x08000000 && second.signature_count == 0 && second.bits == 0x29);
    }
    CHECK(samplePeer(lifecycle + baseline + "CBMAO", true)->signing_queries.empty());
    std::string queries;
    for (int i = 0; i < 64; ++i) queries += legacyQuery;
    CHECK(samplePeer(signingPrefix + queries + "MAO", true)->signing_queries.size() == 64);
    CHECK(samplePeer(signingPrefix + queries + legacyQuery + "MAO", false)->signing_queries.size() == 64);
    samplePeer("EJSPV" + baseline + frame + "CBMAO", false);
    samplePeer(lifecycle + baseline + baseline + "CBMAO", false);
    samplePeer(lifecycle + baseline.substr(0, baseline.size() - 1) + "ZCBMAO", false);
    samplePeer(lifecycle + "K\\000\\000\\000\\210\\000\\000\\000\\000" + two + legacyHash + currentHash + "CBMAO", false);
    samplePeer(lifecycle + "K\\000\\000\\000\\207" + one + two + legacyHash + currentHash.substr(1) + "CBMAO", false);
    samplePeer(signingPrefix + "Q\\000\\000\\000\\011\\000\\000\\000\\100" + one + "\\000MAO", false);
    samplePeer(lifecycle + "CBT" + legacyQuery + "MAO", false);
    samplePeer(lifecycle + baseline + "C" + legacyQuery + "BMAO", false);
    samplePeer(signingPrefix + "M" + legacyQuery + "AO", false);
    samplePeer(signingPrefix + queryHeader + one + one + "\\000\\001MAO", false);
    samplePeer(signingPrefix + queryHeader + "\\000\\000\\000\\100" + two + "\\002\\001MAO", false);
    samplePeer(signingPrefix + queryHeader + "\\000\\000\\000\\100" + one + "\\100\\001MAO", false);
    samplePeer(signingPrefix + queryHeader + "\\000\\000\\000\\100" + one + "\\000\\002MAO", false);
    // Event frames are allowed after E and before the last startup marker,
    // without advancing the timing prefix or swallowing a Java failure.
    std::vector<std::string> events;
    auto eventPeer = [&](const std::string& packet, bool attach, bool expected) {
        events.clear();
        auto profile = std::make_shared<ArtStartupProfile>(attach);
        auto status = std::make_shared<runtime::jni::ArtDiagnostics>();
        status->java_event = [&](std::string_view event) {
            // Check only the synthetic I packets, excluding JNI transport records.
            if (event.find(R"("phase":"jni")") == std::string_view::npos) events.emplace_back(event);
        };
        auto result = startArtProcess({"/proc/self/exe", "startup:" + packet}, ArtStartup::Verified, {}, profile,
                                      2'000'000, status);
        CHECK(result.ok() == expected && (profile->verified != ArtStartupProfile::Time{}) == expected);
        return status->java_exception;
    };
    const std::string firstEvent = "I~~~\010{\"id\":1}";
    const std::string lastEvent = "I~~~\010{\"id\":2}";
    for (bool attach : {false, true}) {
        const std::string end = attach ? "D" : "O";
        eventPeer("E" + firstEvent + "JSPVCBMA" + lastEvent + end + "ok\t\n", attach, true);
        CHECK(events == std::vector<std::string>({"{\"id\":1}", "{\"id\":2}"}));
        eventPeer("EJSPVCBMA" + end + firstEvent + "ok\t\n", attach, false);
        CHECK(events.empty());
        CHECK(eventPeer("EJSPVCBT" + firstEvent + "!java.lang.Error\n", attach, false) == "java.lang.Error");
        CHECK(events.size() == 1 && events.front() == "{\"id\":1}");
    }
    const auto largest = "{\"x\":\"" + std::string(4088, 'a') + "\"}";
    eventPeer("EI~~|\020~" + largest + "JSPVCBMAOok\t\n", false, true);
    CHECK(events.size() == 1 && events.front() == largest);
    eventPeer("EI~~\020\001" + largest + " JSPVCBMAOok\t\n", false, false);
    CHECK(events.empty());
    eventPeer(firstEvent + "EJSPVCBMAOok\t\n", false, false);
    CHECK(events.empty());
    samplePeer("EI\\000\\000\\000\\010{\"id\":1}JSPVCBMAO", false); // No receiver.
    for (const auto* invalid : {"I~~~~", "I~~\020\001", "I~~",
                                "I~~~\003{}", "I~~~\003{~}",
                                "I~~~\003{\n}", "I~~~\003{\r}"}) {
        eventPeer("E" + firstEvent + invalid, false, false);
        CHECK(events.size() == 1 && events.front() == "{\"id\":1}");
    }
    // Attach-only peers stop before onCreate. A session-ready marker may
    // arrive with the root reply or in a later read than the final A.
    for (const std::string script : {"printf 'EJSPVCBMADok\\t\\n'",
                                     "printf EJSPVCBNTLMA; sleep 0.02; printf 'Dok\\t\\n'"}) {
        auto profile = std::make_shared<ArtStartupProfile>(true);
        auto ready = startArtProcess(peer(script), ArtStartup::Verified, {}, profile);
        CHECK_RESULT(ready);
        if (!ready.ok()) continue;
        CHECK(profile->count == profile->markers.size());
        CHECK(profile->verified >= profile->observed.back());
        const auto* progress = profile->applicationProgress();
        CHECK(progress && std::string_view(progress) == "initial_application_set");
        std::vector<std::string> stages;
        int64_t total = 0;
        const auto end = profile->verified + std::chrono::microseconds(7);
        const auto* next = profile->intervals(profile->started, end, [&](const char* name, int64_t us) {
            CHECK(us >= 0);
            stages.emplace_back(name);
            total += us;
        });
        CHECK(!next && stages.size() == 10);
        CHECK(total == std::chrono::duration_cast<std::chrono::microseconds>(end - profile->started).count());
        CHECK(std::find(stages.begin(), stages.end(), "application_on_create") == stages.end());
        if (stages.size() == 10) {
            CHECK(stages[6] == "application_attach" && stages[7] == "attach_session_ready");
            CHECK(stages[8] == "art_handshake" && stages[9] == "context_import");
        }
    }
    auto rejectBoundary = [&](bool attach, const std::string& prefix, const std::string& expected) {
        auto profile = std::make_shared<ArtStartupProfile>(attach);
        auto bad = startArtProcess(peer("printf '" + prefix + "ok\\t\\n'"), ArtStartup::Verified, {}, profile);
        CHECK(!bad.ok() && profile->verified == ArtStartupProfile::Time{});
        const auto* next = profile->intervals(profile->started, {}, [](const char*, int64_t) {});
        note(next && next == expected, "wrong lifecycle boundary preserves pending stage for " + prefix,
             next ? next : "complete", expected);
    };
    rejectBoundary(true, "EJSPVCBMAO", "attach_session_ready");
    rejectBoundary(false, "EJSPVCBMAD", "application_on_create");
    rejectBoundary(true, "EJSPVCBMA", "attach_session_ready");
    rejectBoundary(true, "EJSPVCAD", "application_attach");
    rejectBoundary(true, "EJSPVCBAD", "application_attach");
    rejectBoundary(true, "EJSPVCBNTLAD", "application_attach");
    auto checkPartial = [&](const std::string &prefix, const std::string &expected) {
        auto profile = std::make_shared<ArtStartupProfile>();
        auto result = startArtProcess(peer("printf EJSPVC" + prefix), ArtStartup::Verified, {}, profile);
        const auto *event = profile->applicationProgress();
        note(!result.ok() && profile->count == 6 && event && event == expected &&
                 profile->verified == ArtStartupProfile::Time{},
             "EOF retains the last observed Application boundary", event ? event : "absent", expected);
    };
    checkPartial("B", "make_application_started");
    checkPartial("BN", "new_application_observed");
    checkPartial("BT", "attach_observed");
    checkPartial("BNTL", "library_load_observed");
    checkPartial("BTLM", "make_application_returned");
    checkPartial("BNTM", "make_application_returned");
    for (const std::string prefix : {"EJSPVB", "EJSPVCN", "EJSPVCT", "EJSPVCM", "EJSPVCBB", "EJSPVCBNN",
                                     "EJSPVCBTT", "EJSPVCBTN", "EJSPVCBMM", "EJSPVCBMT", "EJSPVCBA",
                                     "EJSPVCBLMAO", "EJSPVCBNLMAO", "EJSPVCBTLLMAO", "EJSPVCBTMLAO",
                                     "EJSPVCBTLAO", "EJSPVCBTLTMAO", "EJSPVCBMAOZ"}) {
        auto profile = std::make_shared<ArtStartupProfile>();
        auto bad = startArtProcess(peer("printf '" + prefix + "ok\\t\\n'"), ArtStartup::Verified, {}, profile);
        note(!bad.ok() && profile->verified == ArtStartupProfile::Time{},
             "out-of-order checkpoints cannot complete startup", prefix, "rejected");
    }
    auto rejected = std::make_shared<ArtStartupProfile>();
    auto wrongRoot = startArtProcess(peer("printf 'EJSPVCAOmissing\\n'"), ArtStartup::Verified, {}, rejected);
    note(!wrongRoot.ok() && rejected->count == rejected->markers.size() &&
             rejected->verified == ArtStartupProfile::Time{},
         "completed startup cannot replace root verification", "wrong root", "rejected");
    auto rejectReply = [&](std::string script, std::string expected) {
        auto result = startArtProcess(peer(script), ArtStartup::Verified);
        note(!result.ok() && result.error().message == expected, "classify the first reply without logging its body",
             result.ok() ? "accepted" : result.error().message, expected);
    };
    rejectReply("printf 'missing\\n'", "ART worker reported java/lang/Object missing");
    rejectReply("printf 'ok\\tjava/lang/String\\n'", "ART worker reported a parent for java/lang/Object");
    rejectReply("printf 'unrelated output\\r\\n'", "unexpected ART handshake reply (16 bytes)");
    rejectReply("printf '\\n'", "unexpected ART handshake reply (0 bytes)");
    rejectReply("printf 'ok\\tx\\ty\\n'", "unexpected ART handshake reply (6 bytes)");
    const auto profiled = peer("printf 'EJSPVCAOok\\t\\n'");
    note(!startArtProcess(profiled, ArtStartup::Verified).ok(),
         "ordinary handshake rejects startup bytes", "prefixed reply", "rejected");
    note(!startArtProcess(profiled, ArtStartup::Immediate, {}, std::make_shared<ArtStartupProfile>()).ok(),
         "startup timing requires a handshake", "immediate", "rejected");
}

// --- a running instance's memory through the book

void testInstanceSource() {
    std::unique_ptr<runtime::RuntimeInstance> instance = pageInstance();
    if (!instance) {
        return;
    }
    const mcp::InstanceSource source(*instance, "test");
    note(source.describe() == "live test", "an instance's source says what it is", source.describe(), "live test");

    const std::vector<std::uint8_t> whole = source.read(kPage + kText, std::string(kString).size());
    note(whole.size() == std::string(kString).size() &&
             std::string(whole.begin(), whole.end()) == kString,
         "a read inside the page", std::string(whole.begin(), whole.end()), kString);

    // A read that runs off the page ends where the memory does.
    const std::vector<std::uint8_t> off = source.read(kPage + kText, 2 * kPageSize);
    note(off.size() == kPageSize - kText, "a read past the page ends where memory does",
         hexOf(off.size()), hexOf(kPageSize - kText));
    note(off.size() == kPageSize - kText && off.back() == 0, "and the last byte is the page's last",
         hexOf(off.empty() ? 0x100 : off.back()), "0x0");
    note(source.read(kPage + kPageSize, 0x10).empty(), "a read in the page with no access holds nothing",
         hexOf(source.read(kPage + kPageSize, 0x10).size()), "0x0");
    note(source.read(kPage + 2 * kPageSize, 0x10).empty(), "a read where nothing is mapped holds nothing",
         hexOf(source.read(kPage + 2 * kPageSize, 0x10).size()), "0x0");
    // The permissions say which: the page, the one with no access, nothing.
    note(instance->permissionsAt(GuestVA{kPage}) == runtime::PermReadWrite, "the page's permissions",
         hexOf(instance->permissionsAt(GuestVA{kPage})), hexOf(runtime::PermReadWrite));
    note(instance->permissionsAt(GuestVA{kPage + kPageSize}) == runtime::PermNone, "the sealed page's permissions",
         hexOf(instance->permissionsAt(GuestVA{kPage + kPageSize})), hexOf(runtime::PermNone));
    note(instance->permissionsAt(GuestVA{kPage + 2 * kPageSize}) == runtime::PermNone,
         "where nothing is mapped the permissions are none",
         hexOf(instance->permissionsAt(GuestVA{kPage + 2 * kPageSize})), hexOf(runtime::PermNone));
    // The runtime's own read answers the sealed page as zeros: that is why
    // the source asks the permissions.
    uint8_t zero = 0xa5;
    const bool host_reads = instance->readMemory(GuestVA{kPage + kPageSize}, &zero, 1).ok();
    note(host_reads && zero == 0, "readMemory itself answers a page the guest may not read",
         host_reads ? "answers " + hexOf(zero) : "refused", "answers 0x0");
}

void testLiveModule() {
    std::unique_ptr<runtime::RuntimeInstance> instance = pageInstance();
    if (!instance) {
        return;
    }
    AddressBook book;
    const std::shared_ptr<mcp::InstanceSource> source = std::make_shared<mcp::InstanceSource>(*instance, "emu");
    const Json added = result(book.addLiveModule("emu", "page", kPage, kPageSize,
                                                 "test: one page of a live instance", source),
                              "addLiveModule");
    checkAt(added, "live", "true");
    checkAt(added, "base", hexOf(kPage));
    note(book.modulesIn("emu") == 1, "the world holds one module", std::to_string(book.modulesIn("emu")), "1");

    // The same name in the same world is not replaced.
    Outcome<Json> again = book.addLiveModule("emu", "page", kPage + kPageSize, kPageSize, "test: another", source);
    note(!again.ok() && again.error().code == "MODULE_EXISTS", "a second module of the name is refused",
         again.ok() ? "added" : again.error().code, "MODULE_EXISTS");
    note(book.modulesIn("emu") == 1, "and nothing was added", std::to_string(book.modulesIn("emu")), "1");

    // Read through the book: the bytes are the instance's.
    const Json text = readOrDie(book, place("@emu:page", kText), "cstring", 1);
    checkAt(text, "value", kString);
    checkAt(text, "bytes/source", "live emu");
    checkAt(text, "bytes/world", "emu");
    // The byte before the string is a NUL (the page was zeroed), so the
    // string starts here and is not inside a longer one.
    checkAt(text, "enclosing", "<missing enclosing>");

    // u64 of the first eight bytes of the string as the instance holds it:
    // printf 'cat /pro' | od -t x8 printed 6f72702f20746163.
    const Json word = readOrDie(book, place("@emu:page", kText), "u64", 1);
    checkAt(word, "values/0/hex", "0x6f72702f20746163");
    checkAt(word, "values/0/offset", hexOf(kText));
    // A u64 that would leave the page is not pieced together from nothing.
    Outcome<Json> leaving = book.read(evalOrDie(book, place("@emu:page", kPageSize - 8)), "u64", 2);
    note(leaving.ok() && leaving.value().at("values").size() == 1 && leaving.value().at("truncated") == true,
         "values are given only as many as the memory holds",
         leaving.ok() ? leaving.value().dump() : leaving.error().code, "one value, truncated");

    // What the instance writes after the book knew it is what is read: the
    // six bytes at +4 become "status".
    const std::string later = "status";
    auto written = instance->writeMemory(GuestVA{kPage + kText + 4}, later.data(), later.size());
    CHECK_RESULT(written);
    const Json changed = readOrDie(book, place("@emu:page", kText), "cstring", 1);
    checkAt(changed, "value", "cat statusself/status");
    // printf 'cat stat' | od -t x8 printed 7461747320746163.
    checkAt(readOrDie(book, place("@emu:page", kText), "u64", 1), "values/0/hex", "0x7461747320746163");

    // Past the page there is nothing, and it says so.
    Outcome<Json> past = book.read(evalOrDie(book, place("@emu:page", kPageSize - 1)), "u64", 1);
    note(!past.ok() && past.error().code == "UNREADABLE", "a value that leaves the page is not read",
         past.ok() ? "read" : past.error().code, "UNREADABLE");

    // A live world is not written to a file; listed, it says it is live.
    const Json listed = book.listFacts();
    checkAt(listed, "modules/0/live", "true");
    note(book.saveFile().at("modules").empty(), "a live module is not in a saved file",
         std::to_string(book.saveFile().at("modules").size()), "0");
    const std::vector<std::string> live = book.liveWorlds();
    note(live.size() == 1 && live.front() == "emu", "the live worlds are named",
         live.empty() ? std::string() : live.front(), "emu");

    // Let go: the world is empty.
    const size_t forgotten = book.removeWorld("emu");
    note(forgotten == 1, "the module is forgotten", std::to_string(forgotten), "1");
    note(book.modulesIn("emu") == 0, "and the world holds nothing", std::to_string(book.modulesIn("emu")), "0");
    note(book.liveWorlds().empty(), "and is live no more", std::to_string(book.liveWorlds().size()), "0");
    note(refusedBy(book, "dd_addr", Json{{"ref", "@emu:page+0x0"}}) == "MODULE_UNKNOWN",
         "its addresses are unknown afterwards", refusedBy(book, "dd_addr", Json{{"ref", "@emu:page+0x0"}}),
         "MODULE_UNKNOWN");
}

// --- which symbol table answers

using Symbols = std::map<std::string, std::pair<std::uint64_t, std::uint64_t> >;

void testSymbolTables() {
    AddressBook book;
    const std::shared_ptr<BufferSource> bytes = std::make_shared<BufferSource>(0, 0x100);
    // Four copies of a library "lib" that are one library: a and d hold its
    // table (foo at 0x10), c holds none, and e holds none but says that a's
    // table is its own.
    book.addInMemoryModule("a", "lib", 0x1000, 0x100, "test", bytes, Symbols{{"foo", {0x10, 0}}});
    book.addInMemoryModule("c", "lib", 0x3000, 0x100, "test", bytes);
    book.addInMemoryModule("d", "lib", 0x4000, 0x100, "test", bytes, Symbols{{"foo", {0x10, 0}}});
    const Json e = result(book.addModule(Json{{"world", "e"},
                                             {"name", "lib"},
                                             {"base", hexOf(0x5000)},
                                             {"span", "0x100"},
                                             {"source", "test"},
                                             {"symbols_from", "a"}}),
                               "addModule with symbols_from");
    checkAt(e, "symbols_from", "a");
    // One library: a place without a world is that place in every world.
    checkIsAddress(book, "lib!foo", "lib", 0x10);
    checkIsAddress(book, "lib+0x10", "lib", 0x10);
    const Json one_library = describeOrDie(book, "lib+0x10");
    checkAt(one_library, "worlds/a/absolute", "0x1010");
    checkAt(one_library, "worlds/c/absolute", "0x3010");
    checkAt(one_library, "worlds/c/symbol", "foo");
    checkAt(one_library, "worlds/c/symbol_from", "a");
    checkAt(one_library, "worlds/d/symbol", "foo");
    checkAt(one_library, "worlds/e/absolute", "0x5010");
    note(book.oneLibrary("lib"), "lib is one library", "not one", "one");
    // A fact of that time, without a world.
    result(book.setFact(Json{{"name", "old"}, {"value", "lib+0x10"}, {"source", "test"}}), "setFact old");

    // A second library under the same name: b's table has foo at 0x20.
    book.addInMemoryModule("b", "lib", 0x2000, 0x100, "test", bytes, Symbols{{"foo", {0x20, 0}}});
    note(!book.oneLibrary("lib"), "lib is two libraries now", "one", "not one");

    // No world named: nothing is picked, be it a symbol or an offset.
    checkRefused(book, "dd_calc", Json{{"expr", "lib!foo"}}, "AMBIGUOUS_SYMBOL");
    Outcome<Value> refused = book.eval("lib!foo");
    // The tables in the book's order, until the one that disagrees: a, then
    // d's own copy of the same table, then e's (a's, by "symbols_from").
    checkAt(refused.error().detail, "tables/0/world", "a");
    checkAt(refused.error().detail, "tables/0/value", "0x10");
    checkAt(refused.error().detail, "tables/1/world", "d");
    checkAt(refused.error().detail, "tables/1/value", "0x10");
    checkAt(refused.error().detail, "tables/2/world", "e");
    checkAt(refused.error().detail, "tables/2/value", "0x10");
    // and the one that disagrees, b, is the last.
    checkAt(refused.error().detail, "tables/3/world", "b");
    checkAt(refused.error().detail, "tables/3/value", "0x20");
    checkAt(refused.error().detail, "tables/4", "<no index 4>");
    checkRefused(book, "dd_calc", Json{{"expr", "lib+0x10"}}, "AMBIGUOUS_MODULE");
    checkRefused(book, "dd_read", Json{{"addr", "lib+0x10"}, {"as", "bytes"}}, "AMBIGUOUS_MODULE");
    Outcome<Value> ambiguous = book.eval("lib+0x10");
    // Which world holds which library: worlds whose tables say the same are
    // one, whichever world's module carries the table.
    checkAt(ambiguous.error().detail, "libraries/0/table", "a");
    checkAt(ambiguous.error().detail, "libraries/0/worlds", "[\"a\",\"d\",\"e\"]");
    checkAt(ambiguous.error().detail, "libraries/1/table", "null");
    checkAt(ambiguous.error().detail, "libraries/1/worlds", "[\"c\"]");
    checkAt(ambiguous.error().detail, "libraries/2/table", "b");
    checkAt(ambiguous.error().detail, "libraries/2/worlds", "[\"b\"]");
    // The fact of before is of no one place now, and no new one can be made.
    checkRefused(book, "dd_addr", Json{{"ref", "$old"}}, "AMBIGUOUS_MODULE");
    checkRefused(book, "dd_read", Json{{"addr", "$old"}, {"as", "bytes"}}, "AMBIGUOUS_MODULE");
    checkRefused(book, "dd_fact_check", Json{{"expr", "$old"}, {"value", "@a:lib+0x10"}}, "AMBIGUOUS_MODULE");
    // A side that does not evaluate is said so, with what kept it from it.
    Outcome<Json> unevaluated = run(book, "dd_fact_check", Json{{"expr", "@b:lib+0x10"}, {"value", "lib+0x10"}});
    note(!unevaluated.ok() && unevaluated.error().code == "BAD_VALUE" &&
             unevaluated.error().message.find("not one library") != std::string::npos,
         "a value that is no place is not evaluated",
         unevaluated.ok() ? "checked" : unevaluated.error().code + " " + unevaluated.error().message,
         "BAD_VALUE: …not one library…");
    Outcome<Json> stale = book.setFact(Json{{"name", "new"}, {"value", "lib+0x10"}, {"source", "test"}});
    note(!stale.ok() && stale.error().code == "BAD_VALUE", "a fact of an offset without a world is not made",
         stale.ok() ? "made" : stale.error().code, "BAD_VALUE");

    // A world with a table of its own is answered from it, whatever the others say.
    checkIsAddress(book, "@a:lib!foo", "lib", 0x10, "a");
    checkIsAddress(book, "@b:lib!foo", "lib", 0x20, "b");
    // A world without one is not shown through tables that disagree.
    checkRefused(book, "dd_calc", Json{{"expr", "@c:lib!foo"}}, "AMBIGUOUS_SYMBOL");
    // e said which table is its own.
    checkIsAddress(book, "@e:lib!foo", "lib", 0x10, "e");
    // A symbol no table has.
    checkRefused(book, "dd_calc", Json{{"expr", "@a:lib!bar"}}, "SYMBOL_UNKNOWN");
    // Two worlds are two worlds, one library or not: a place of one is not
    // checked against the other's.
    checkRefused(book, "dd_fact_check", Json{{"expr", "@e:lib!foo"}, {"value", "@d:lib+0x10"}}, "MISMATCH");

    // A library with one table everywhere is answered without a world.
    book.addInMemoryModule("a", "one", 0x1000, 0x100, "test", bytes, Symbols{{"bar", {0x30, 0}}});
    book.addInMemoryModule("c", "one", 0x3000, 0x100, "test", bytes);
    checkIsAddress(book, "one!bar", "one", 0x30);
    checkIsAddress(book, "one+0x30", "one", 0x30);
    checkIsAddress(book, "@c:one!bar", "one", 0x30, "c");
    checkRefused(book, "dd_calc", Json{{"expr", "one!foo"}}, "SYMBOL_UNKNOWN");
    // With one of them naming no world it is, where the module is one library.
    const Json same = call(book, "dd_fact_check", Json{{"expr", "@c:one+0x30"}, {"value", "one!bar"}});
    checkAt(same, "equal", "true");

    // "symbols_from" must name a world that holds the table; nothing is added.
    Outcome<Json> nowhere = book.addModule(Json{{"world", "g"},
                                               {"name", "lib"},
                                               {"base", "0x6000"},
                                               {"span", "0x100"},
                                               {"source", "test"},
                                               {"symbols_from", "nowhere"}});
    note(!nowhere.ok() && nowhere.error().code == "TABLE_UNKNOWN", "a world without the table is refused",
         nowhere.ok() ? "added" : nowhere.error().code, "TABLE_UNKNOWN");
    Outcome<Json> tableless = book.addModule(Json{{"world", "g"},
                                                 {"name", "lib"},
                                                 {"base", "0x6000"},
                                                 {"span", "0x100"},
                                                 {"source", "test"},
                                                 {"symbols_from", "c"}});
    note(!tableless.ok() && tableless.error().code == "TABLE_UNKNOWN",
         "a world whose module has no table is refused",
         tableless.ok() ? "added" : tableless.error().code, "TABLE_UNKNOWN");
    note(book.modulesIn("g") == 0, "and nothing was added", std::to_string(book.modulesIn("g")), "0");
    // A module with a file has its table already.
    Outcome<Json> both = book.addModule(Json{{"world", "g"},
                                            {"name", "lib"},
                                            {"base", "0x6000"},
                                            {"span", "0x100"},
                                            {"source", "test"},
                                            {"file", "none.so"},
                                            {"symbols_from", "a"}});
    note(!both.ok() && both.error().code == "BAD_ARGUMENT", "a file and 'symbols_from' together is refused",
         both.ok() ? "added" : both.error().code, "BAD_ARGUMENT");

    // describe says which table answered, that tables disagree where they do,
    // and gives no address of another library for the place.
    const Json from_e = describeOrDie(book, "@e:lib+0x10");
    checkAt(from_e, "worlds/e/symbol", "foo");
    checkAt(from_e, "worlds/e/symbol_from", "a");
    const Json from_a = describeOrDie(book, "@a:lib+0x10");
    checkAt(from_a, "worlds/a/symbol", "foo");
    checkAt(from_a, "worlds/a/symbol_from", "a");
    checkAt(from_a, "worlds/a/absolute", "0x1010");
    checkAt(from_a, "worlds/b/symbol", "<missing symbol>");
    // b holds another library: its address at this offset is not this place.
    checkAt(from_a, "worlds/b/absolute", "<missing absolute>");
    note(at(from_a, "worlds/b/another_library").find("another library") != std::string::npos,
         "a world with another library says so", at(from_a, "worlds/b/another_library"), "…another library…");
    checkAt(from_a, "worlds/d/absolute", "0x4010");
    checkAt(from_a, "worlds/e/absolute", "0x5010");
    const Json from_b = describeOrDie(book, "@b:lib+0x20");
    checkAt(from_b, "worlds/b/symbol", "foo");
    checkAt(from_b, "worlds/b/absolute", "0x2020");
    checkAt(from_b, "worlds/a/absolute", "<missing absolute>");
    checkAt(from_b, "worlds/e/absolute", "<missing absolute>");
    note(at(from_b, "worlds/a/another_library").find("another library") != std::string::npos,
         "and the other way round", at(from_b, "worlds/a/another_library"), "…another library…");
    const Json from_c = describeOrDie(book, "@c:lib+0x10");
    note(at(from_c, "worlds/c/symbol_tables").find("disagree") != std::string::npos,
         "a world without a table is told the tables disagree", at(from_c, "worlds/c/symbol_tables"),
         "…disagree…");
    checkAt(from_c, "worlds/c/absolute", "0x3010");
    const Json one = describeOrDie(book, "@c:one+0x30");
    checkAt(one, "worlds/c/symbol", "bar");
    checkAt(one, "worlds/c/symbol_from", "a");

    // A saved file keeps the reference; listing shows it too.
    Json saved = book.saveFile();
    size_t seen = 0;
    for (const Json& module : saved.at("modules")) {
        if (module.at("world") == "e") {
            ++seen;
            checkAt(module, "symbols_from", "a");
        }
    }
    note(seen == 1, "the saved file says where e's table is", std::to_string(seen), "1");
}

// --- the dd_case_* tools through cases made for the test

constexpr std::uint64_t kRecords = 4097;

// A case set up: one page of one instance, with records once run.
class FakeSession final : public mcp::CaseSession {
   public:
    FakeSession(std::unique_ptr<runtime::RuntimeInstance> instance, std::string world)
        : instance_(std::move(instance))
        , world_(std::move(world)) {
    }

    Outcome<Json> run(const Json&) override {
        if (ran_) {
            return mcp::fail("ALREADY_RUN", "the fake case was run already",
                             Json{{"world", world_}, {"dispatches", kRecords}});
        }
        ran_ = true;
        return Json{{"outcome", "the fake case ran"}, {"dispatches", kRecords}};
    }

    Outcome<Json> dispatches(std::uint64_t from, std::uint64_t count) const override {
        if (!ran_) {
            return mcp::fail("NOT_RUN", "the fake case has not run", Json{{"world", world_}});
        }
        if (from >= kRecords) {
            return mcp::fail("OUT_OF_RANGE", "the fake case has no record at that index", Json{{"recorded", kRecords}});
        }
        const std::uint64_t end = mcp::recordEnd(from, count, kRecords);
        Json list = Json::array();
        for (std::uint64_t index = from; index < end; ++index) {
            list.push_back(Json{{"index", hexOf(index)}, {"value", hexOf(kPage + 8 * index)}});
        }
        return Json{{"recorded", kRecords}, {"dispatches", std::move(list)}};
    }

   private:
    std::unique_ptr<runtime::RuntimeInstance> instance_;
    std::string world_;
    bool ran_ = false;
};

// What the fake case's one argument is for: its description as the case gives
// it, which the tool's schema repeats behind the case's name.
const char* const kLabelDescription = "a name the answer repeats as \"label\"; \"none\" when not given";

class FakeCase final : public mcp::Case {
   public:
    // "prepare" is what dd_case_prepare takes for this case beyond "case" and
    // "world": the tool's schema lists it.
    Json describe() const override {
        return Json{{"name", "fake"},
                    {"description", "one page of one instance, and dispatch records once run"},
                    {"prepare", Json{{"label", kLabelDescription}}}};
    }

    Outcome<std::unique_ptr<mcp::CaseSession> > prepare(AddressBook& book, const Json& arguments,
                                                        Json& answer) override {
        std::unique_ptr<runtime::RuntimeInstance> instance = pageInstance();
        if (!instance) {
            return mcp::fail("CASE_FAILED", "the instance was not made", Json{{"step", "create"}});
        }
        const std::string world = arguments.at("world").get<std::string>();
        const std::shared_ptr<mcp::InstanceSource> source = std::make_shared<mcp::InstanceSource>(*instance, world);
        Outcome<Json> added = book.addLiveModule(world, "page", kPage, kPageSize,
                                                 "test: one page of a live instance", source);
        if (!added.ok()) {
            return added.error();
        }
        answer = Json{{"module", added.value()},
                      {"label", mcp::givenTextOr(arguments, "label", "none")}};
        return Outcome<std::unique_ptr<mcp::CaseSession> >(
            std::unique_ptr<mcp::CaseSession>(new FakeSession(std::move(instance), world)));
    }
};

// A case that adds its module and then fails: what it added must not stay.
class FailingCase final : public mcp::Case {
   public:
    Json describe() const override {
        return Json{{"name", "failing"}, {"description", "adds a module, then fails"}, {"prepare", Json::object()}};
    }

    Outcome<std::unique_ptr<mcp::CaseSession> > prepare(AddressBook& book, const Json& arguments,
                                                        Json&) override {
        std::unique_ptr<runtime::RuntimeInstance> instance = pageInstance();
        if (!instance) {
            return mcp::fail("CASE_FAILED", "the instance was not made", Json{{"step", "create"}});
        }
        const std::string world = arguments.at("world").get<std::string>();
        const std::shared_ptr<mcp::InstanceSource> source = std::make_shared<mcp::InstanceSource>(*instance, world);
        Outcome<Json> added = book.addLiveModule(world, "page", kPage, kPageSize,
                                                 "test: one page of a live instance", source);
        if (!added.ok()) {
            return added.error();
        }
        return mcp::fail("CASE_FAILED", "the case fails after adding its module, as some do",
                         Json{{"step", "map"}, {"error", Json{{"code", "internal"}, {"message", "on purpose"}}}});
    }
};

FakeCase g_fake;
FailingCase g_failing;

// A case that takes an argument another case takes too: the schema has one
// property of that name, and it says both uses. Never prepared.
class AlsoCase final : public mcp::Case {
   public:
    mutable size_t descriptions = 0;
    Json describe() const override {
        ++descriptions;
        return Json{{"name", "also"},
                    {"description", "takes the same argument as the fake case"},
                    {"prepare", Json{{"label", "for its own ends"}}}};
    }

    Outcome<std::unique_ptr<mcp::CaseSession> > prepare(AddressBook&, const Json&, Json&) override {
        return mcp::fail("CASE_FAILED", "the also case is not prepared in this test");
    }
};

AlsoCase g_also;

// A case that misdescribes itself: it does not say its name. Making the tool
// table throws then, which is the server's to survive. Never prepared.
class BrokenCase final : public mcp::Case {
   public:
    Json describe() const override {
        return Json{{"description", "a case that does not say its name"}};
    }

    Outcome<std::unique_ptr<mcp::CaseSession> > prepare(AddressBook&, const Json&, Json&) override {
        return mcp::fail("CASE_FAILED", "the broken case is not prepared in this test");
    }
};

BrokenCase g_broken;

// Lets every live instance go, so that none outlives the book it was in.
void forgetLive() {
    for (const std::string& world : mcp::live().worlds()) {
        std::unique_ptr<mcp::CaseSession> gone = mcp::live().take(world);
        gone.reset();
    }
}

void testCaseTools() {
    mcp::setCases({&g_fake, &g_failing});
    AddressBook book;
    forgetLive();
    book.addInMemoryModule("device", "page", kPage, kPageSize, "test", std::make_shared<BufferSource>(kPage, kPageSize));

    // Which cases, and that none is live.
    const Json list = call(book, "dd_case_list", Json::object());
    checkAt(list, "cases/0/name", "fake");
    checkAt(list, "cases/1/name", "failing");
    checkAt(list, "cases/0/prepare/label", kLabelDescription);
    checkAt(list, "live", "[]");

    // The tool's schema lists what the cases take, beyond "case" and "world":
    // an MCP client sends what the schema lists, so an argument left out of it
    // cannot be given at all. (dd_case_prepare took the case's own arguments
    // without listing them.)
    // dd_case_prepare's schema as it is for the cases set.
    const auto prepareSchema = [] {
        const std::optional<Tool> tool = toolNamed("dd_case_prepare");
        note(tool.has_value(), "dd_case_prepare is a tool", "missing", "present");
        return tool ? tool->inputSchema : Json();
    };
    const Json schema = prepareSchema();
    checkAt(schema, "additionalProperties", "false");
    checkAt(schema, "required", R"(["case"])");
    note(schema.at("properties").size() == 5, "common fields and the case argument",
         at(schema, "properties"), "5 properties");
    checkAt(schema, "properties/init_timeout_us/type", "string");
    checkAt(schema, "properties/history_memory_bytes/type", "string");
    checkAt(schema, "properties/label/type", "string");
    checkAt(schema, "properties/label/description", std::string("fake: ") + kLabelDescription);
    // A second case taking an argument of the same name: both said.
    mcp::setCases({&g_fake, &g_failing, &g_also});
    checkAt(prepareSchema(), "properties/label/description",
            std::string("fake: ") + kLabelDescription + "; also: for its own ends");
    // A case that takes nothing of its own adds nothing.
    mcp::setCases({&g_failing});
    const Json bare = prepareSchema();
    note(bare.at("properties").size() == 4, "only the common fields",
         at(bare, "properties"), "4 properties");
    mcp::setCases({&g_fake, &g_failing});

    // Nothing is live: the run and the records are refused.
    checkRefused(book, "dd_case_run", Json::object(), "NO_INSTANCE");
    checkRefused(book, "dd_dispatches", Json{{"from", "0"}, {"count", "4"}}, "NO_INSTANCE");
    checkRefused(book, "dd_case_destroy", Json::object(), "NO_INSTANCE");

    // A case that is not there.
    Outcome<Json> unknown = run(book, "dd_case_prepare", Json{{"case", "nope"}});
    note(!unknown.ok() && unknown.error().code == "CASE_UNKNOWN" &&
             unknown.error().detail.at("known").size() == list.at("cases").size(),
         "an unknown case is refused and the known ones listed",
         unknown.ok() ? "prepared" : unknown.error().code + " " + unknown.error().detail.dump(),
         "CASE_UNKNOWN with both cases");

    // A world that holds modules is not taken.
    Outcome<Json> taken = run(book, "dd_case_prepare", Json{{"case", "fake"}, {"world", "device"}});
    note(!taken.ok() && taken.error().code == "WORLD_TAKEN" && taken.error().detail.at("modules") == 1,
         "a world with modules is not taken",
         taken.ok() ? "prepared" : taken.error().code + " " + taken.error().detail.dump(), "WORLD_TAKEN, 1 module");

    // A case that fails after adding its module leaves nothing behind.
    Outcome<Json> failed = run(book, "dd_case_prepare", Json{{"case", "failing"}});
    note(!failed.ok() && failed.error().code == "CASE_FAILED" && at(failed.error().detail, "step") == "map",
         "the case's own failure comes through with its step",
         failed.ok() ? "prepared" : failed.error().code + " " + failed.error().detail.dump(), "CASE_FAILED at map");
    note(book.modulesIn("emu") == 0, "what it added before failing is not left",
         std::to_string(book.modulesIn("emu")), "0");
    checkAt(call(book, "dd_case_list", Json::object()), "live", "[]");

    // A bad argument is refused before anything is set up.
    checkRefused(book, "dd_case_prepare", Json::object(), "BAD_ARGUMENT");

    // A field no case takes is the dispatch's refusal, before anything is set
    // up (it does not reach the case, which would ignore it): the field given
    // and what the tool takes. mcp_address_book_test has the same refusal for
    // every tool; here that nothing was set up for it.
    Outcome<Json> misspelt = run(book, "dd_case_prepare", Json{{"case", "fake"}, {"lable", "x"}});
    note(!misspelt.ok() && misspelt.error().code == "BAD_ARGUMENT" &&
             at(misspelt.error().detail, "tool") == "dd_case_prepare" &&
             at(misspelt.error().detail, "field") == "lable" &&
             at(misspelt.error().detail, "takes") == R"(["case","history_memory_bytes","init_timeout_us","label","world"])",
         "a field no case takes is refused, with what the tool takes",
         misspelt.ok() ? "prepared" : misspelt.error().code + " " + misspelt.error().detail.dump(),
         "BAD_ARGUMENT, tool dd_case_prepare, field lable, takes case, history_memory_bytes, init_timeout_us, label, world");
    note(book.modulesIn("emu") == 0 && mcp::live().find("emu") == nullptr,
         "nothing is set up for a field no case takes",
         std::to_string(book.modulesIn("emu")) + (mcp::live().find("emu") == nullptr ? " not live" : " live"),
         "0 not live");
    // An argument another case takes is not this case's: said with the case,
    // and also before anything is set up.
    Outcome<Json> others = run(book, "dd_case_prepare", Json{{"case", "failing"}, {"label", "x"}});
    note(!others.ok() && others.error().code == "BAD_ARGUMENT" && at(others.error().detail, "case") == "failing" &&
             at(others.error().detail, "takes") == R"(["case","world","history_memory_bytes","init_timeout_us"])",
         "one case is not given another case's argument",
         others.ok() ? "prepared" : others.error().code + " " + others.error().detail.dump(),
         "BAD_ARGUMENT for failing, takes case, world, history_memory_bytes, init_timeout_us");

    // Prepared under a world of its own, with the argument it takes.
    const Json one = call(book, "dd_case_prepare", Json{{"case", "fake"}, {"world", "one"}, {"label", "abc"}});
    checkAt(one, "case", "fake");
    checkAt(one, "world", "one");
    checkAt(one, "label", "abc");
    checkAt(one, "modules_in_world", "1");
    checkAt(one, "module/live", "true");
    note(book.modulesIn("one") == 1, "the world holds the case's module", std::to_string(book.modulesIn("one")), "1");
    checkAt(readOrDie(book, place("@one:page", kText), "cstring", 1), "value", kString);

    // The same world again: it holds a live instance.
    Outcome<Json> twice = run(book, "dd_case_prepare", Json{{"case", "fake"}, {"world", "one"}});
    note(!twice.ok() && twice.error().code == "WORLD_TAKEN" &&
             at(twice.error().detail, "live/0") == "one",
         "a world with a live instance is not taken",
         twice.ok() ? "prepared" : twice.error().code + " " + twice.error().detail.dump(), "WORLD_TAKEN, live one");

    // The default world is "emu", free since the failing case was undone.
    const Json emu = call(book, "dd_case_prepare", Json{{"case", "fake"}});
    checkAt(emu, "world", "emu");
    checkAt(emu, "label", "none");
    checkAt(call(book, "dd_case_list", Json::object()), "live/1", "one");
    checkAt(call(book, "dd_case_list", Json::object()), "live/0", "emu");

    // Not run yet.
    checkRefused(book, "dd_dispatches", Json{{"world", "one"}}, "NOT_RUN");

    // Run once; the answer says the world.
    const Json ran = call(book, "dd_case_run", Json{{"world", "one"}});
    checkAt(ran, "outcome", "the fake case ran");
    // An optional field left in as null is not "not given": said so, with what
    // it was, so that the client can set it right.
    const Outcome<Json> nulled = run(book, "dd_dispatches", Json{{"world", "one"}, {"from", nullptr}});
    note(!nulled.ok() && nulled.error().code == "BAD_ARGUMENT" &&
             nulled.error().message.find("field 'from' must be a non-empty string; it was given as null") != std::string::npos,
         "dd_dispatches with from as null", nulled.ok() ? "answered" : nulled.error().message,
         "BAD_ARGUMENT saying it was given as null");
    checkAt(ran, "world", "one");
    checkAt(ran, "dispatches", std::to_string(kRecords));

    // Not twice.
    Outcome<Json> again = run(book, "dd_case_run", Json{{"world", "one"}});
    note(!again.ok() && again.error().code == "ALREADY_RUN" && again.error().detail.at("dispatches") == kRecords,
         "a second run is refused",
         again.ok() ? "ran" : again.error().code + " " + again.error().detail.dump(), "ALREADY_RUN with the count");

    // The records: an explicit page, all records by default, and not past the end.
    const Json records = call(book, "dd_dispatches", Json{{"world", "one"}, {"from", "0x1"}, {"count", "64"}});
    checkAt(records, "world", "one");
    checkAt(records, "recorded", std::to_string(kRecords));
    checkAt(records, "from", "0x1");
    checkAt(records, "count", "64");
    checkAt(records, "dispatches/0/index", "0x1");
    checkAt(records, "dispatches/0/value", hexOf(kPage + 8));
    checkAt(records, "dispatches/3/index", "0x4");
    checkRefused(book, "dd_dispatches", Json{{"world", "one"}, {"from", hexOf(kRecords)}}, "OUT_OF_RANGE");
    const Outcome<Json> zero = run(book, "dd_dispatches", Json{{"world", "one"}, {"count", "0"}});
    note(zero.ok() && zero.value().at("dispatches").size() == kRecords && zero.value().at("count") == kRecords,
         "count zero returns every remaining dispatch",
         zero.ok() ? std::to_string(zero.value().at("count").get<uint64_t>()) : zero.error().code, std::to_string(kRecords));
    const Outcome<Json> omitted = run(book, "dd_dispatches", Json{{"world", "one"}});
    note(omitted.ok() && omitted.value().at("dispatches").size() == kRecords,
         "omitted count returns every remaining dispatch",
         omitted.ok() ? std::to_string(omitted.value().at("count").get<uint64_t>()) : omitted.error().code, std::to_string(kRecords));
    const Outcome<Json> large = run(book, "dd_dispatches", Json{{"world", "one"}, {"count", "0x1001"}});
    note(large.ok() && large.value().at("dispatches").size() == kRecords,
         "a caller count above 4096 is accepted",
         large.ok() ? std::to_string(large.value().at("count").get<uint64_t>()) : large.error().code, std::to_string(kRecords));
    note(mcp::recordEnd(UINT64_MAX - 1, UINT64_MAX, UINT64_MAX) == UINT64_MAX,
         "recordEnd does not overflow from + count", "computed", "UINT64_MAX");
    note(mcp::recordEnd(2, 0, 5) == 5, "recordEnd count zero reaches the total", "computed", "5");
    checkRefused(book, "dd_dispatches", Json{{"world", "one"}, {"from", "later"}}, "BAD_ARGUMENT");
    const Json last = call(book, "dd_dispatches", Json{{"world", "one"}, {"from", hexOf(kRecords - 1)}});
    checkAt(last, "count", "1");
    checkAt(last, "dispatches/0/value", hexOf(kPage + 8 * (kRecords - 1)));

    // The other instance is not run by a run of this one.
    checkRefused(book, "dd_dispatches", Json{{"world", "emu"}}, "NOT_RUN");

    // Let one go: its module goes with it, the other stays.
    const Json gone = call(book, "dd_case_destroy", Json{{"world", "one"}});
    checkAt(gone, "world", "one");
    checkAt(gone, "forgotten", "1");
    checkAt(gone, "live", "[\"emu\"]");
    note(book.modulesIn("one") == 0, "the world holds nothing", std::to_string(book.modulesIn("one")), "0");
    checkRefused(book, "dd_addr", Json{{"ref", "@one:page+0x0"}}, "MODULE_UNKNOWN");
    checkRefused(book, "dd_case_destroy", Json{{"world", "one"}}, "NO_INSTANCE");
    checkRefused(book, "dd_case_run", Json{{"world", "one"}}, "NO_INSTANCE");
    note(book.modulesIn("emu") == 1, "the other instance is where it was", std::to_string(book.modulesIn("emu")), "1");

    // The default world is the one let go when none is named.
    const Json rest = call(book, "dd_case_destroy", Json::object());
    checkAt(rest, "world", "emu");
    checkAt(rest, "live", "[]");
    checkAt(call(book, "dd_case_list", Json::object()), "live", "[]");
}

// --- what is kept beside a live instance: syscalls, hooks, writes, calls

// A guest's code page, a data page and a page it may not touch, one page each.
constexpr std::uint64_t kCode = 0x51000000;
constexpr std::uint64_t kData = kCode + kPageSize;
constexpr std::uint64_t kGap = kData + kPageSize;

// Where the guest functions lie in the code page: the sum is 2 instructions,
// the syscall one 5, so the next begins at 0x30.
constexpr std::uint64_t kSum = 0x0;   // x0 + x1
constexpr std::uint64_t kSvc = 0x10;  // gettid() + x0; its svc is at kSvc + 8
constexpr std::uint64_t kLoad = 0x30; // *(u64*)x0 + x1
constexpr std::uint64_t kSpin = 0x40; // x0 + 1, forever

// One instruction, little endian.
void putWord(runtime::RuntimeInstance& instance, std::uint64_t offset, std::uint32_t word) {
    const std::uint8_t bytes[4] = {static_cast<std::uint8_t>(word), static_cast<std::uint8_t>(word >> 8),
                                   static_cast<std::uint8_t>(word >> 16), static_cast<std::uint8_t>(word >> 24)};
    auto written = instance.writeMemory(GuestVA{kCode + offset}, bytes, sizeof(bytes));
    note(written.ok(), "write an instruction", written.ok() ? "written" : written.error().message, "written");
}

// An instance with a code page of four functions, a data page of zeros and a
// page with no access. The instructions are as runidbg's emu_asm assembled
// them and its bad64 read them back; gettid is __NR_gettid (178) of
// asm-generic/unistd.h.
//   8b010000 add x0, x0, x1   d65f03c0 ret
//   aa0003e9 mov x9, x0       d2801648 mov x8, #0xb2   d4000001 svc #0
//   8b090000 add x0, x0, x9   d65f03c0 ret
//   f9400002 ldr x2, [x0]     8b010040 add x0, x2, x1   d65f03c0 ret
//   91000400 add x0, x0, #1   17ffffff b (back to the add)
std::unique_ptr<runtime::RuntimeInstance> guestInstance() {
    runtime::RuntimeConfig config;
    config.record_initial_svc_events = true;
    auto created = runtime::RuntimeInstance::create(config);;
    if (!created.ok()) {
        note(false, "create an instance", created.error().message, "an instance");
        return nullptr;
    }
    std::unique_ptr<runtime::RuntimeInstance> instance = std::move(created).value();
    const std::pair<const char*, std::uint32_t> code[] = {
        {"map the code page", runtime::PermReadExec}, {"map the data page", runtime::PermReadWrite},
        {"map the page with no access", runtime::PermNone}};
    const std::uint64_t bases[] = {kCode, kData, kGap};
    for (size_t index = 0; index < 3; ++index) {
        auto mapped = instance->mapMemoryAt(GuestVA{bases[index]}, kPageSize, code[index].second, "guest test page");
        if (!mapped.ok()) {
            note(false, code[index].first, mapped.error().message, "mapped");
            return nullptr;
        }
    }
    putWord(*instance, kSum, 0x8b010000);
    putWord(*instance, kSum + 4, 0xd65f03c0);
    putWord(*instance, kSvc, 0xaa0003e9);
    putWord(*instance, kSvc + 4, 0xd2801648);
    putWord(*instance, kSvc + 8, 0xd4000001);
    putWord(*instance, kSvc + 12, 0x8b090000);
    putWord(*instance, kSvc + 16, 0xd65f03c0);
    putWord(*instance, kLoad, 0xf9400002);
    putWord(*instance, kLoad + 4, 0x8b010040);
    putWord(*instance, kLoad + 8, 0xd65f03c0);
    putWord(*instance, kSpin, 0x91000400);
    putWord(*instance, kSpin + 4, 0x17ffffff);
    return instance;
}

void testSvcHandoff() {
    auto instance = guestInstance();
    if (!instance) { return; }
    const auto invoke = [&] {
        const auto result = instance->callFunction(GuestVA{kCode + kSvc});
        note(result.ok(), "gettid for the event handoff", result.ok() ? "ok" : result.error().message, "ok");
    };
    size_t observed = 0;
    const auto id = instance->addSvcListener([&](const auto&) { ++observed; });
    invoke();
    note(instance->initialSvcEventsEnabled(), "initial buffer active", "inactive", "active");
    {
        mcp::InstanceTools tools(*instance, "handoff");
        note(!instance->initialSvcEventsEnabled(), "initial buffer detached", "active", "inactive");
        for (int i = 0; i < 8; ++i) { invoke(); }
        const auto duplicate = instance->takeInitialSvcEvents();
        note(duplicate.empty(), "no second copy of run events", std::to_string(duplicate.size()), "0");
        invoke();
        const Json summary = tools.syscallSummary(0, tools.syscallCount());
        CHECK(summary.at("scope") == "mcp_instance_only");
        checkAt(summary, "by_phase/prepare", "1");
        checkAt(summary, "by_phase/run", "9");

        size_t resolved = 0;
        const mcp::Where where = [&](uint64_t) { ++resolved; return Json(); };
        const auto page = tools.syscalls("gettid", "supported", "run", 2, 1, where);
        note(page.ok() && resolved == 1, "only the selected record is resolved", std::to_string(resolved), "1");
        if (page.ok()) {
            checkAt(page.value(), "recorded", "10");
            checkAt(page.value(), "by_name/gettid", "10");
            checkAt(page.value(), "by_support/supported", "10");
            checkAt(page.value(), "total", "9");
            checkAt(page.value(), "count", "1");
            checkAt(page.value(), "syscalls/0/id", "3");
        }
        const auto tail = tools.syscalls("", "", "run", 7, 0, where);
        const auto wide = tools.syscalls("", "", "run", 7, UINT64_MAX, where);
        note(tail.ok() && wide.ok() && tail.value() == wide.value() && resolved == 5,
             "zero and oversized counts return just the tail", std::to_string(resolved), "5");
        const auto past = tools.syscalls("", "", "run", UINT64_MAX, 1, where);
        const auto export_past = tools.syscallTotal("", "", "run", UINT64_MAX);
        note(!past.ok() && !export_past.ok() && past.error().code == "OUT_OF_RANGE" &&
                 past.error().detail == export_past.error().detail && resolved == 5,
             "out-of-range page and export agree without resolving records", std::to_string(resolved), "5");
    }
    invoke();
    note(instance->takeInitialSvcEvents().empty(), "initial buffer stays detached after teardown", "active", "inactive");
    note(observed == 11, "independent observer survives the handoff", std::to_string(observed), "11");
    note(instance->removeSvcListener(id), "remove the independent observer", "missing", "removed");
}

std::vector<Json> exportLines(const std::string& path);

// Exhaust only this test process's descriptor allowance during the handoff.
// Existing descriptors remain valid and the old limit is restored before queries.
void testHistoryStorageFailure(AddressBook& book) {
    // First prove this exact handoff succeeds with descriptors available.
    // UBSan also needs descriptors on its first check of GuestSession's vptr.
    const Json prepare{{"case", "guest"}, {"world", "one"}, {"history_memory_bytes", "0"}};
    call(book, "dd_case_prepare", prepare);
    call(book, "dd_case_destroy", Json{{"world", "one"}});
    auto instance = guestInstance();
    if (!instance || !instance->callFunction(GuestVA{kCode + kSvc}).ok()) {
        note(false, "prepare storage failure fixture", "failed", "gettid");
        return;
    }
    struct rlimit previous{};
    if (::getrlimit(RLIMIT_NOFILE, &previous) != 0) {
        note(false, "read descriptor limit", "failed", "read");
        return;
    }
    const struct rlimit limit{0, previous.rlim_max};
    if (::setrlimit(RLIMIT_NOFILE, &limit) != 0) {
        note(false, "limit descriptors", "failed", "limited");
        return;
    }
    mcp::InstanceTools history(*instance, "full", 0);
    const auto failed = run(book, "dd_case_prepare", prepare);
    note(::setrlimit(RLIMIT_NOFILE, &previous) == 0, "restore descriptor limit", "failed", "restored");
    note(!failed.ok() && failed.error().code == "CASE_FAILED" &&
             at(failed.error().detail, "step") == "syscall_history" &&
             book.modulesIn("one") == 0 && !mcp::live().find("one") && !mcp::live().tools("one"),
         "failed preparation releases the world", failed.ok() ? "prepared" : failed.error().detail.dump(),
         "syscall_history, no instance or modules");
    const auto initial = history.syscallSummary(0, 0);
    checkAt(initial, "history_dropped", "1");
    checkAt(initial, "clean", "false");
    note(initial.contains("history_storage_error"), "file error visible", initial.dump(), "reason");
    note(instance->callFunction(GuestVA{kCode + kSvc}).ok(), "continue after history error", "failed", "gettid");
    checkAt(history.syscallSummary(0, 0), "history_dropped", "2");
    auto page = history.syscalls("", "", "", 0, 1, [](uint64_t) { return Json(); });
    const auto total = history.syscallTotal("", "", "", 0);
    note(!page.ok() && !total.ok() && page.error().code == "CASE_FAILED" &&
             total.error().detail.at("step") == "syscall_history" && history.syscallCount() == 0,
         "incomplete page and export refused", "incomplete result", "CASE_FAILED");
}

void testPreparationHistory() {
    const auto invoke = [](runtime::RuntimeInstance& guest, size_t i) {
        return guest.callFunction(GuestVA{kCode + kSvc}, {i}).ok();
    };
    // The compatibility API still returns one ordered vector across blocks.
    auto legacy = guestInstance();
    if (!legacy) { return; }
    for (size_t i = 0; i < 257; ++i) {
        if (!invoke(*legacy, i)) {
            note(false, "initial event fixture", std::to_string(i), "257 events");
            return;
        }
    }
    const auto events = legacy->takeInitialSvcEvents();
    bool ordered = events.size() == 257;
    for (size_t i = 0; i < events.size(); ++i) {
        ordered &= events[i].id == i && events[i].args[0] == i;
    }
    note(ordered && legacy->takeInitialSvcEvents().empty(), "initial blocks taken once in order",
         std::to_string(events.size()), "257 events");

    Json reference;
    for (const size_t attach : {385u, 129u, 0u}) {
        auto guest = guestInstance();
        if (!guest) { return; }
        mcp::CasePreparation start(0);
        size_t observed = 0;
        const auto observer = guest->addSvcListener([&](const auto&) { ++observed; });
        for (size_t i = 0; i < 385; ++i) {
            if (i == attach) {
                note(start.begin(*guest) && !start.begin(*guest) && start.matches(guest.get()) &&
                         !start.matches(legacy.get()) && !guest->initialSvcEventsEnabled(),
                     "only the prepared instance owns the recorder", "wrong", "one recorder");
            }
            if (!invoke(*guest, i)) {
                note(false, "preparation calls", std::to_string(i), "385 events");
                return;
            }
        }
        {
            mcp::InstanceTools history(*guest, "handoff", std::move(start));
            const auto usage = history.syscallStorage().value();
            checkAt(usage, "preparation_mode", attach == 385 ? "buffered" : "streamed");
            checkAt(usage, "resident_records", "0");
            checkAt(usage, "spilled_records", "385");
            const size_t page = usage.at("spill_index_bytes").get<size_t>();
            note(page > 0 && usage.at("spill_index_file_bytes") == 3 * page,
                 "three saved pages and one resident index page", usage.dump(), "3 + 1");
            const auto where = [](uint64_t) { return Json(); };
            const auto rows = history.syscalls("", "", "", 0, 0, where);
            if (!rows.ok()) {
                note(false, "preparation records readable", rows.error().detail.dump(), "all");
                return;
            }
            if (attach == 385) { reference = rows.value(); }
            note(rows.value() == reference, "all preparation fields survive an early handoff", "changed", "identical");
            note(invoke(*guest, 385), "call after attachment", "failed", "gettid");
            const auto slice = history.syscallSummary(127, 259);
            checkAt(slice, "by_phase/prepare", "258");
            checkAt(slice, "by_phase/run", "1");
            checkAt(history.syscallSummary(0, 386), "by_phase/prepare", "385");
            const auto tail = history.syscalls("", "", "run", 0, 1, where);
            note(tail.ok() && tail.value().at("syscalls").at(0).at("id") == 385,
                 "filter across saved index pages", "wrong id", "385");
        }
        note(invoke(*guest, 386) && observed == 387 && guest->removeSvcListener(observer),
             "independent listener survives handoff and teardown", std::to_string(observed), "387");
    }
}

void testIndexOpenFailure() {
    auto instance = guestInstance();
    if (!instance) { return; }
    mcp::InstanceTools history(*instance, "index", 0);
    for (size_t i = 0; i < 128; ++i) {
        if (!instance->callFunction(GuestVA{kCode + kSvc}).ok()) {
            note(false, "fill first index page", std::to_string(i), "128");
            return;
        }
    }
    const auto before = history.syscallStorage().value();
    checkAt(before, "spill_index_file_bytes", "0");
    struct rlimit previous{};
    if (::getrlimit(RLIMIT_NOFILE, &previous) != 0) {
        note(false, "read index descriptor limit", "failed", "read");
        return;
    }
    const struct rlimit limit{0, previous.rlim_max};
    if (::setrlimit(RLIMIT_NOFILE, &limit) != 0) {
        note(false, "limit index descriptors", "failed", "limited");
        return;
    }
    const auto result = instance->callFunction(GuestVA{kCode + kSvc});
    note(::setrlimit(RLIMIT_NOFILE, &previous) == 0, "restore index descriptor limit", "failed", "restored");
    const auto summary = history.syscallSummary(0, history.syscallCount());
    checkAt(summary, "history_dropped", "1");
    checkAt(summary, "clean", "false");
    checkAt(summary, "by_phase/run", "128");
    note(result.ok() && history.syscallStorage().value() == before && summary.contains("history_storage_error") &&
             !history.syscallTotal("", "", "", 0).ok(),
         "failed index rotation publishes no row or byte count", summary.dump(), "128 recorded, 1 missing");
}

void testSyscallHistory(std::optional<uint64_t> budget, Json& reference) {
    auto instance = guestInstance();
    if (!instance) { return; }
    // llvm-mc -triple=aarch64: mov x8, #56 (openat), svc #0, ret.
    putWord(*instance, kSpin, 0xd2800708);
    putWord(*instance, kSpin + 4, 0xd4000001);
    putWord(*instance, kSpin + 8, 0xd65f03c0);
    const std::string first = "/data/history-z/absent";
    const std::string second = "/data/history-a/absent";
    const auto invoke = [&](size_t i) {
        if (i % 4 != 0) {
            return instance->callFunction(GuestVA{kCode + kSvc}, {i}).ok();
        }
        const auto& path = i % 8 == 0 ? first : second;
        return instance->writeMemory(GuestVA{kData}, path.c_str(), path.size() + 1).ok() &&
               instance->callFunction(GuestVA{kCode + kSpin}, {static_cast<uint64_t>(-100), kData}).ok();
    };
    if (!invoke(0)) {
        note(false, "prepare history fixture", "failed", "openat");
        return;
    }
    mcp::InstanceTools tools(*instance, "history", budget);
    const mcp::Where where = [](uint64_t) { return Json(); };
    const Json initial = tools.syscallSummary(0, 1);
    for (size_t i = 1; i <= 384; ++i) {
        if (i == 256) { tools.setSyscallPhase("call"); }
        if (!invoke(i)) {
            note(false, "append to history", std::to_string(i), "all calls");
            return;
        }
    }
    note(tools.syscallSummary(0, 1) == initial, "earlier range unchanged by later appends", "changed", "same");
    const Json all = tools.syscallSummary(0, UINT64_MAX);
    checkAt(all, "by_phase/prepare", "1");
    checkAt(all, "by_phase/run", "255");
    checkAt(all, "by_phase/call", "129");
    checkAt(all, "missing_paths", "2");
    checkAt(all, "missing/0/path", first);
    checkAt(all, "missing/0/count", "49");
    checkAt(all, "missing/1/path", second);
    checkAt(all, "missing/1/count", "48");
    checkAt(tools.syscallSummary(386, UINT64_MAX), "missing_paths", "0");
    const Json middle = tools.syscallSummary(252, 9);
    checkAt(middle, "missing/0/path", second);
    checkAt(middle, "missing/0/count", "2");
    checkAt(middle, "missing/1/path", first);
    checkAt(middle, "by_phase/run", "4");
    checkAt(middle, "by_phase/call", "5");

    const auto page = tools.syscalls("", "", "", 0, 0, where);
    note(page.ok(), "entire history available", "failed", "available");
    if (!page.ok()) { return; }
    const auto& rows = page.value().at("syscalls");
    const auto storage = tools.syscallStorage();
    if (!budget) {
        reference = rows;
        note(!storage.has_value(), "no implicit spill", "configured", "absent");
    } else {
        note(rows == reference, "every field matches memory-only history", "different", "identical");
        note(storage.has_value(), "budget accounting", "absent", "present");
        if (!storage) { return; }
        const auto resident = storage->at("resident_records").get<size_t>();
        note(storage->at("memory_budget_bytes") == *budget && storage->at("resident_bytes") <= *budget &&
                 storage->at("spilled_records") == rows.size() - resident && storage->at("file_bytes") > 0 &&
                 storage->at("spill_index_bytes") > 0 &&
                 resident < rows.size() && (*budget == 0 ? resident == 0 : resident > 0),
             "storage split respects budget", storage->dump(), std::to_string(*budget));
    }
    bool ordered = rows.size() == 385;
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& row = rows.at(i);
        ordered &= row.at("id") == i && row.at("seq") == i &&
                   row.at("phase") == (i == 0 ? "prepare" : i < 256 ? "run" : "call");
        if (i % 4 == 0) {
            ordered &= row.at("name") == "openat" && row.value("missing_path", "") == (i % 8 == 0 ? first : second);
        } else {
            ordered &= row.at("name") == "gettid" && row.at("args").at(0) == hexOf(i);
        }
    }
    note(ordered, "history retains per-event data and order", "changed", "all 385 events");
    const auto path = std::filesystem::temp_directory_path() /
                      ("duckemu-history-" + std::to_string(::getpid()) + ".jsonl");
    mcp::RecordFile file;
    const auto opened = file.open(path.string(), false);
    note(opened.ok(), "open history output", opened.ok() ? "opened" : opened.error().code, "opened");
    if (opened.ok()) {
        const auto output = tools.exportSyscalls("", "", "", 0, 0, file, where);
        const bool published = output.ok() && file.finish().ok();
        note(published, "publish history", "failed", "published");
        if (published) {
            const auto exported = exportLines(path.string());
            std::filesystem::remove(path);
            note(Json(exported) == rows, "every JSONL row matches the complete page",
                 std::to_string(exported.size()), "385 identical rows");
        }
    }
    const auto slice = tools.syscalls("openat", "", "run", 30, 4, where);
    const auto total = tools.syscallTotal("openat", "", "run", 30);
    note(slice.ok() && total.ok() && total.value() == 63, "filtered total for export", "wrong", "63");
    if (slice.ok()) {
        checkAt(slice.value(), "recorded", "385");
        checkAt(slice.value(), "by_name/gettid", "288");
        checkAt(slice.value(), "total", "63");
        checkAt(slice.value(), "count", "4");
        for (size_t i = 0; i < 4; ++i) {
            note(slice.value().at("syscalls").at(i) == rows.at(124 + i * 4),
                 "filtered page matches full history", "different", "identical");
        }
    }
}

// The guest case set up: its functions can be called once it ran.
class GuestSession final : public mcp::CaseSession {
   public:
    GuestSession(std::unique_ptr<runtime::RuntimeInstance> instance, std::string world)
        : instance_(std::move(instance))
        , world_(std::move(world)) {
    }

    Outcome<Json> run(const Json&) override {
        if (ran_) {
            return mcp::fail("ALREADY_RUN", "the guest case was run already", Json{{"world", world_}});
        }
        ran_ = true;
        return Json{{"outcome", "the guest case ran"}, {"dispatches", kRecords}};
    }

    Outcome<Json> dispatches(std::uint64_t from, std::uint64_t count) const override {
        if (!ran_) {
            return mcp::fail("NOT_RUN", "the guest case has not run", Json{{"world", world_}});
        }
        if (from >= kRecords) {
            return mcp::fail("OUT_OF_RANGE", "the guest case has no record at that index", Json{{"recorded", kRecords}});
        }
        const std::uint64_t end = mcp::recordEnd(from, count, kRecords);
        Json list = Json::array();
        for (std::uint64_t index = from; index < end; ++index) {
            list.push_back(Json{{"index", hexOf(index)}, {"value", hexOf(kCode + 8 * index)}});
        }
        return Json{{"recorded", kRecords}, {"dispatches", std::move(list)}};
    }

    // Shows its instance: the tools beside a live instance work on it.
    runtime::RuntimeInstance* instance() override {
        return instance_.get();
    }

    bool calls() const override {
        return true;
    }

    // As a replaying case does it: not before the run, not after a stop.
    Outcome<Json> call(std::uint64_t entry, const std::array<std::uint64_t, 8>& arguments, const Json&) override {
        if (!ran_) {
            return mcp::fail("NOT_RUN", "the guest case has not run", Json{{"world", world_}});
        }
        if (!instance_->takesCalls()) {
            return mcp::fail("INSTANCE_STOPPED", "the instance takes no more calls; its last one: " + last_,
                             Json{{"world", world_}, {"outcome", last_}});
        }
        auto called = instance_->callFunction(GuestVA{entry}, arguments);
        if (!called.ok()) {
            last_ = called.error().message;
            return mcp::fail("CALL_FAILED", "the guest call failed: " + last_, Json{{"world", world_}});
        }
        last_ = "returned " + hexOf(called.value().return_value);
        return Json{{"outcome", last_}, {"return_value", hexOf(called.value().return_value)}};
    }

   private:
    std::unique_ptr<runtime::RuntimeInstance> instance_;
    std::string world_;
    bool ran_ = false;
    std::string last_;
};

class GuestCase final : public mcp::Case {
   public:
    Json describe() const override {
        return Json{{"name", "guest"},
                    {"description", "four guest functions, a data page and a page with no access"},
                    {"prepare", Json::object()}};
    }

    Outcome<std::unique_ptr<mcp::CaseSession> > prepare(AddressBook& book, const Json& arguments,
                                                        Json& answer) override {
        std::unique_ptr<runtime::RuntimeInstance> instance = guestInstance();
        if (!instance) {
            return mcp::fail("CASE_FAILED", "the instance was not made", Json{{"step", "create"}});
        }
        const std::string world = arguments.at("world").get<std::string>();
        const std::shared_ptr<mcp::InstanceSource> source = std::make_shared<mcp::InstanceSource>(*instance, world);
        const char* const names[] = {"code", "data", "gap"};
        const std::uint64_t bases[] = {kCode, kData, kGap};
        Json modules = Json::array();
        for (size_t index = 0; index < 3; ++index) {
            Outcome<Json> added = book.addLiveModule(world, names[index], bases[index], kPageSize,
                                                     "test: one page of a live instance", source);
            if (!added.ok()) {
                return added.error();
            }
            modules.push_back(added.value());
        }
        auto prepared_call = instance->callFunction(GuestVA{kCode + kSvc});
        if (!prepared_call.ok()) {
            return mcp::fail("CASE_FAILED", "the prepare syscall failed", Json{{"step", prepared_call.error().message}});
        }
        answer = Json{{"modules", std::move(modules)}};
        return Outcome<std::unique_ptr<mcp::CaseSession> >(
            std::unique_ptr<mcp::CaseSession>(new GuestSession(std::move(instance), world)));
    }
};

GuestCase g_guest;

// The refusal of a call; a failure to refuse fails the test.
ToolError refusalOf(AddressBook& book, const char* name, const Json& arguments) {
    Outcome<Json> out = run(book, name, arguments);
    if (out.ok()) {
        note(false, std::string(name) + " " + arguments.dump(), "answered " + out.value().dump(), "refused");
        return ToolError{"ANSWERED", "answered"};
    }
    return out.error();
}

// A "0x…" of an answer as a number, for sums between two of the tool's own.
std::uint64_t numberOf(const Json& json, const char* path) {
    return std::stoull(at(json, path), nullptr, 16);
}

void testInstanceTools() {
    mcp::setCases({&g_fake, &g_guest});
    AddressBook book;
    forgetLive();
    book.addInMemoryModule("device", "page", kPage, kPageSize, "test", std::make_shared<BufferSource>(kPage, kPageSize));

    // What the tools take at the least.
    const Json writeBytes = Json{{"addr", "@emu:data+0x0"},
                                 {"as", "u64"},
                                 {"expect", Json::array({"0x0"})},
                                 {"values", Json::array({"0x1"})}};
    const char* const beside[] = {"dd_syscalls", "dd_hook_add", "dd_hook_records", "dd_hook_remove", "dd_write",
                                  "dd_writes", "dd_call"};
    const Json least[] = {Json::object(),
                          Json{{"addr", "@emu:code+0x0"}},
                          Json::object(),
                          Json{{"id", "0x1"}},
                          writeBytes,
                          Json::object(),
                          Json{{"entry", "@emu:code+0x0"}}};
    // No instance: nothing to work on.
    for (size_t index = 0; index < 7; ++index) {
        checkRefused(book, beside[index], least[index], "NO_INSTANCE");
    }

    // A case that shows no instance: the tools beside one have nothing to work
    // on (NOT_EXPOSED), and dd_call has nothing to call (NO_CALLS). The
    // arguments are whole otherwise: a required field left out is refused
    // before any state is looked at.
    checkRefused(book, "dd_case_prepare", Json{{"case", "fake"}, {"world", "none"}, {"history_memory_bytes", "0"}},
                 "NOT_EXPOSED");
    call(book, "dd_case_prepare", Json{{"case", "fake"}, {"world", "none"}});
    checkRefused(book, "dd_case_overview", Json{{"world", "none"}, {"include_memory", true}}, "NOT_EXPOSED");
    checkRefused(book, "dd_case_overview", Json{{"world", "none"}, {"include_java", true}}, "NOT_EXPOSED");
    checkRefused(book, "dd_case_overview", Json{{"world", "none"}, {"include_host_memory", true}}, "NOT_EXPOSED");
    checkRefused(book, "dd_case_overview", Json{{"world", "none"}, {"include_fault", true}}, "NOT_EXPOSED");
    for (size_t index = 0; index < 6; ++index) {
        Json whole = least[index];
        whole["world"] = "none";
        checkRefused(book, beside[index], whole, "NOT_EXPOSED");
    }
    checkRefused(book, "dd_call", Json{{"world", "none"}, {"entry", "@none:code+0x0"}}, "NO_CALLS");

    // Failure during handoff releases "one" for the next preparation.
    testHistoryStorageFailure(book);

    // Looking at a deferred backend must neither spawn it nor retry a failed launch.
    call(book, "dd_case_prepare", Json{{"case", "guest"}, {"world", "java"}});
    auto diagnostics = std::make_shared<runtime::jni::ArtDiagnostics>();
    auto backend = runtime::jni::startArtProcess({"/dev/null/art-worker"}, runtime::jni::ArtStartup::OnDemand,
                                                {}, {}, runtime::Initialization::defaultTimeoutUs, diagnostics);
    CHECK_RESULT(backend);
    if (backend.ok()) {
        auto installed = mcp::live().find("java")->instance()->installManagedCode(backend.value());
        CHECK_RESULT(installed);
        const Json query{{"world", "java"}, {"include_java", true}, {"include_host_memory", true}};
        const Json deferred = call(book, "dd_case_overview", query);
        checkAt(deferred, "java/backend", "art");
        checkAt(deferred, "java/art_state", "deferred");
        checkAt(deferred, "java/class_loaders", "[]");
        checkAt(deferred, "host_memory/art_state", "deferred");
        CHECK(deferred.at("host_memory").at("art_worker").is_null());
        checkAt(deferred, "java/art_starts", "0");
        checkAt(deferred, "java/art_requests", "0");
        auto countDescriptors = [] {
            return std::distance(std::filesystem::directory_iterator("/proc/self/fd"),
                                 std::filesystem::directory_iterator{});
        };
        const auto descriptors = countDescriptors();
        auto* instance = mcp::live().find("java")->instance();
        auto first = instance->resolveApplicationContext();
        CHECK(!instance->takesCalls());
        auto second = instance->resolveApplicationContext();
        CHECK(!second.ok() && second.error().code == ErrorCode::InvalidArgument);
        CHECK(countDescriptors() == descriptors);
        CHECK(std::string_view(diagnostics->report) == "unavailable");
        CHECK(!diagnostics->action && !diagnostics->fault);
        CHECK(!first.ok() && first.error().message.find("ART worker start") != std::string::npos);
        auto retry = backend.value()->lookupClass("java/lang/Object");
        CHECK(!retry.ok() && retry.error().message.find("connection is closed") != std::string::npos);
        const Json closed = call(book, "dd_case_overview", query);
        checkAt(closed, "java/art_state", "closed");
        checkAt(closed, "host_memory/art_state", "closed");
        CHECK(closed.at("host_memory").at("art_worker").is_null());
        checkAt(closed, "java/art_starts", "0");
        checkAt(closed, "java/art_requests", "0");
    }
    call(book, "dd_case_destroy", Json{{"world", "java"}});

    // The guest case, under a world of its own.
    checkRefused(book, "dd_case_prepare", Json{{"case", "guest"}, {"world", "one"}, {"history_memory_bytes", "-1"}},
                 "BAD_ARGUMENT");
    const Json one = call(book, "dd_case_prepare",
                          Json{{"case", "guest"}, {"world", "one"}, {"history_memory_bytes", "0x0"}});
    const auto overview = call(book, "dd_case_overview", Json{{"world", "one"}});
    note(!overview.contains("fault"), "the default overview omits faults", overview.dump(), "no fault");
    checkAt(call(book, "dd_case_overview", Json{{"world", "one"}, {"include_fault", true}}), "fault", "null");
    checkRefused(book, "dd_case_overview", Json{{"world", "one"}, {"include_fault", "true"}}, "BAD_ARGUMENT");
    checkAt(call(book, "dd_case_overview", Json{{"world", "one"}, {"include_acceptance", true}}), "acceptance", "null");
    checkRefused(book, "dd_case_overview", Json{{"world", "one"}, {"include_acceptance", "true"}}, "BAD_ARGUMENT");
    checkAt(overview, "syscall_storage/preparation_mode", "buffered");
    checkAt(overview, "syscall_storage/resident_records", "0");
    checkAt(overview, "syscall_storage/spilled_records", "1");
    checkAt(one, "world", "one");
    checkAt(one, "modules_in_world", "3");
    const std::string code = "@one:code";
    const std::string data = "@one:data";

    // The prepare call is part of the instance history; the run has not started yet.
    const Json initial = call(book, "dd_syscalls", Json{{"world", "one"}});
    checkAt(initial, "recorded", "1");
    checkAt(initial, "total", "1");
    checkAt(initial, "count", "1");
    checkAt(initial, "syscalls/0/name", "gettid");
    checkAt(initial, "syscalls/0/phase", "prepare");
    checkAt(one, "syscalls/count", "1");
    checkAt(one, "syscalls/by_phase/prepare", "1");
    checkRefused(book, "dd_syscalls", Json{{"world", "one"}, {"phase", "run"}}, "OUT_OF_RANGE");
    checkRefused(book, "dd_syscalls", Json{{"world", "one"}, {"support", "maybe"}}, "BAD_ARGUMENT");

    // A hook goes where the guest can execute, in the live world, while the
    // instance still runs.
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", data + "+0x0"}}, "NOT_EXECUTABLE");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", "@one:gap+0x0"}}, "NOT_EXECUTABLE");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", "@device:page+0x0"}}, "NOT_LIVE");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", "code+0x0"}}, "NOT_LIVE");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", "@one:0x60000000"}}, "NOT_IN_MODULE");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", "5"}}, "NOT_LIVE");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", code + "+0x0"}, {"count", "0"}, {"stop", true}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", code + "+0x0"}, {"stop", "yes"}},
                 "BAD_ARGUMENT");
    const Json first = call(book, "dd_hook_add", Json{{"world", "one"}, {"addr", code + "+0x0"}});
    checkAt(first, "id", "0x1");
    checkAt(first, "address", hexOf(kCode + kSum));
    checkAt(first, "count", "0");
    checkAt(first, "stop", "false");
    checkAt(first, "place/module", "code");
    checkAt(first, "place/offset", hexOf(kSum));
    const Json second =
        call(book, "dd_hook_add", Json{{"world", "one"}, {"addr", code + "+0x4"}, {"count", "2"}, {"stop", true}});
    checkAt(second, "id", "0x2");
    checkAt(second, "count", "2");
    checkAt(second, "stop", "true");

    // The hooks, and a hook that is not there.
    const Json hooks = call(book, "dd_hook_records", Json{{"world", "one"}});
    checkAt(hooks, "hooks/0/id", "0x1");
    checkAt(hooks, "hooks/0/address_in", "code+" + hexOf(kSum));
    checkAt(hooks, "hooks/0/hits", "0");
    checkAt(hooks, "hooks/0/recorded", "0");
    checkAt(hooks, "hooks/1/id", "0x2");
    checkAt(hooks, "hooks/1/address_in", "code+" + hexOf(kSum + 4));
    checkRefused(book, "dd_hook_records", Json{{"world", "one"}, {"id", "0x9"}}, "HOOK_UNKNOWN");
    checkRefused(book, "dd_hook_records", Json{{"world", "one"}, {"id", "0x1"}}, "OUT_OF_RANGE");
    checkRefused(book, "dd_hook_remove", Json{{"world", "one"}, {"id", "0x9"}}, "HOOK_UNKNOWN");

    // A write says what must be there first.
    Json replaced = writeBytes;
    replaced["world"] = "one";
    replaced["addr"] = data + "+0x0";
    const Json wrote = call(book, "dd_write", replaced);
    checkAt(wrote, "address", hexOf(kData));
    checkAt(wrote, "size", "0x8");
    checkAt(wrote, "before", "00 00 00 00 00 00 00 00");
    checkAt(wrote, "after", "01 00 00 00 00 00 00 00");
    checkAt(wrote, "page_permissions/0", "rw");
    checkAt(wrote, "writes", "1");
    checkAt(wrote, "place/module", "data");
    checkAt(wrote, "place/offset", "0x0");
    checkAt(wrote, "expect/0/there", "00 00 00 00 00 00 00 00");
    checkAt(readOrDie(book, data + "+0x0", "u64", 1), "values/0/hex", "0x1");

    // What is not there is not replaced: nothing is written.
    replaced["expect"] = Json::array({"0x2"});
    replaced["values"] = Json::array({"0x3"});
    replaced["note"] = "the test's second write";
    ToolError mismatch = refusalOf(book, "dd_write", replaced);
    note(mismatch.code == "MISMATCH" && at(mismatch.detail, "place/there") == "01 00 00 00 00 00 00 00" &&
             at(mismatch.detail, "place/expected") == "02 00 00 00 00 00 00 00",
         "a write onto other bytes than said is refused", mismatch.code + " " + mismatch.detail.dump(), "MISMATCH");
    checkAt(readOrDie(book, data + "+0x0", "u64", 1), "values/0/hex", "0x1");
    checkAt(call(book, "dd_writes", Json{{"world", "one"}}), "count", "1");

    // Bad writes.
    replaced["expect"] = Json::array({"0x1", "0x1"});
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");
    replaced["expect"] = Json::array({"0x1"});
    replaced["as"] = "u8";
    replaced["values"] = Json::array({"0x100"});
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");
    replaced["values"] = Json::array({"later"});
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");
    replaced["values"] = Json::array();
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");
    replaced["as"] = "u128";
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");
    replaced["addr"] = "@one:gap+0x0";
    replaced["as"] = "u64";
    replaced["values"] = Json::array({"0x5"});
    replaced["expect"] = Json::array({"0x0"});
    ToolError sealed = refusalOf(book, "dd_write", replaced);
    note(sealed.code == "NOT_WRITABLE" && at(sealed.detail, "page_permissions/0") == "none",
         "a page the guest may not write is not written behind its back", sealed.code + " " + sealed.detail.dump(),
         "NOT_WRITABLE");
    replaced["addr"] = "@device:page+0x0";
    checkRefused(book, "dd_write", replaced, "NOT_LIVE");
    checkRefused(book, "dd_write", Json{{"world", "one"}, {"addr", data + "+0x0"}, {"as", "u64"}, {"values", Json::array({"0x1"})}},
                 "BAD_ARGUMENT");

    // Bytes as dd_read prints them: rows of hex bytes, each one string of the
    // list, as the schema says (a bare string is not taken).
    replaced["addr"] = data + "+0x0";
    replaced["as"] = "bytes";
    replaced["expect"] = Json::array({"01 00 00 00 00 00 00 00"});
    replaced["values"] = Json::array({"2a 00 00 00 00 00 00 00"});
    const Json asBytes = call(book, "dd_write", replaced);
    checkAt(asBytes, "before", "01 00 00 00 00 00 00 00");
    checkAt(asBytes, "after", "2a 00 00 00 00 00 00 00");
    checkAt(asBytes, "writes", "2");
    checkAt(readOrDie(book, data + "+0x0", "u64", 1), "values/0/hex", "0x2a");
    replaced["values"] = Json::array({"zz 00 00 00 00 00 00 00"});
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");
    replaced["expect"] = "01 00 00 00 00 00 00 00";
    checkRefused(book, "dd_write", replaced, "BAD_ARGUMENT");

    // Every write, with what was there.
    const Json log = call(book, "dd_writes", Json{{"world", "one"}});
    checkAt(log, "count", "2");
    checkAt(log, "writes/0/index", "0x0");
    checkAt(log, "writes/0/address_in", "data+0x0");
    checkAt(log, "writes/0/before", "00 00 00 00 00 00 00 00");
    checkAt(log, "writes/0/after", "01 00 00 00 00 00 00 00");
    checkAt(log, "writes/0/note", "");
    checkAt(log, "writes/1/before", "01 00 00 00 00 00 00 00");
    checkAt(log, "writes/1/after", "2a 00 00 00 00 00 00 00");
    checkAt(log, "writes/1/note", "the test's second write");

    // A call wants the run behind it.
    checkRefused(book, "dd_call", Json{{"world", "one"}, {"entry", code + "+0x0"}}, "NOT_RUN");

    // Then the run; it made no syscall.
    const Json ran = call(book, "dd_case_run", Json{{"world", "one"}});
    checkAt(ran, "outcome", "the guest case ran");
    checkAt(ran, "syscalls/from", "1");
    checkAt(ran, "preparation/count", "1");
    checkAt(ran, "syscalls/count", "0");

    // Bad calls, each before anything runs.
    Json sumCall = Json{{"world", "one"}, {"entry", code + "+0x0"}, {"args", Json::array({"5", "7"})}};
    Json bad = sumCall;
    bad["entry"] = data + "+0x0";
    checkRefused(book, "dd_call", bad, "NOT_EXECUTABLE");
    bad = sumCall;
    bad["entry"] = "@device:page+0x0";
    checkRefused(book, "dd_call", bad, "NOT_LIVE");
    bad = sumCall;
    bad["args"] = Json::array({"@device:page+0x0"});
    checkRefused(book, "dd_call", bad, "NOT_LIVE");
    bad = sumCall;
    bad["args"] = Json::array({"1", "2", "3", "4", "5", "6", "7", "8", "9"});
    checkRefused(book, "dd_call", bad, "BAD_ARGUMENT");
    bad = sumCall;
    bad["args"] = Json::array({"later"});
    checkRefused(book, "dd_call", bad, "MODULE_UNKNOWN");
    bad = sumCall;
    bad["expect"] = Json::array({Json{{"addr", data + "+0x0"}, {"as", "u64"}, {"values", Json::array({"0x1"})}}});
    checkRefused(book, "dd_call", bad, "MISMATCH");
    bad["expect"] = Json::array({Json{{"addr", "@one:gap+0x0"}, {"as", "u64"}, {"values", Json::array({"0x0"})}}});
    checkRefused(book, "dd_call", bad, "UNREADABLE");
    // A list that names no place is not a condition that holds: it is refused.
    bad["expect"] = Json::array();
    checkRefused(book, "dd_call", bad, "BAD_ARGUMENT");
    checkAt(call(book, "dd_syscalls", Json{{"world", "one"}}), "recorded", "1");

    // The sum: both hooks saw it, and the answer says what was passed.
    const Json summed = call(book, "dd_call", sumCall);
    checkAt(summed, "outcome", "returned 0xc");
    checkAt(summed, "return_value", "0xc");
    checkAt(summed, "entry", hexOf(kCode + kSum));
    checkAt(summed, "entry_place/module", "code");
    checkAt(summed, "entry_place/offset", hexOf(kSum));
    checkAt(summed, "args/0/value", "0x5");
    checkAt(summed, "args/1/value", "0x7");
    checkAt(summed, "args/0/place", "<missing place>");
    checkAt(summed, "syscalls/from", "1");
    checkAt(summed, "syscalls/count", "0");
    checkAt(summed, "syscalls/by_support/supported", "0");
    checkAt(summed, "syscalls/by_support/degraded", "0");
    checkAt(summed, "syscalls/by_support/unsupported", "0");
    checkAt(summed, "syscalls/degraded", "[]");
    checkAt(summed, "syscalls/unsupported", "[]");
    checkAt(summed, "clean", "true");
    checkAt(summed, "takes_calls", "true");
    const Json hits = call(book, "dd_hook_records", Json{{"world", "one"}, {"id", "0x1"}});
    checkAt(hits, "hits", "1");
    checkAt(hits, "count", "1");
    checkAt(hits, "recorded", "1");
    checkAt(hits, "records/0/index", "0x0");
    checkAt(hits, "records/0/registers/0", "0x5");
    checkAt(hits, "records/0/registers/1", "0x7");
    checkAt(hits, "records/0/registers_in/0", "null");
    checkAt(hits, "records/0/sp_in", "null");
    checkAt(hits, "records/0/lr_in", "null");
    const Json atRet = call(book, "dd_hook_records", Json{{"world", "one"}, {"id", "0x2"}});
    checkAt(atRet, "hits", "1");
    checkAt(atRet, "records/0/registers/0", "0xc");
    checkAt(atRet, "records/0/lr_in", "null");
    // The runtime's return trap is where lr points, the same in both records.
    note(at(hits, "records/0/lr") == at(atRet, "records/0/lr") && at(hits, "records/0/lr") != "<missing lr>",
         "lr at both hooks is the return trap", at(hits, "records/0/lr") + " / " + at(atRet, "records/0/lr"), "same");

    // A function that makes a syscall: the record says which, and the answer
    // says the call made one.
    const Json tid = call(book, "dd_call", Json{{"world", "one"}, {"entry", code + "+" + hexOf(kSvc)}, {"args", Json::array({"1000"})}});
    const Json syscalls = call(book, "dd_syscalls", Json{{"world", "one"}});
    checkAt(syscalls, "recorded", "2");
    checkAt(syscalls, "total", "2");
    checkAt(syscalls, "count", "2");
    checkAt(syscalls, "by_name/gettid", "2");
    checkAt(syscalls, "by_support/supported", "2");
    checkAt(syscalls, "syscalls/0/name", "gettid");
    checkAt(syscalls, "syscalls/0/number", "178");
    checkAt(syscalls, "syscalls/0/support", "supported");
    checkAt(syscalls, "syscalls/0/svc_in", "code+" + hexOf(kSvc + 8));
    checkAt(syscalls, "syscalls/0/phase", "prepare");
    checkAt(syscalls, "syscalls/1/phase", "call");
    checkAt(tid, "syscalls/from", "1");
    checkAt(tid, "syscalls/count", "1");
    checkAt(tid, "syscalls/by_support/supported", "1");
    checkAt(tid, "syscalls/by_support/degraded", "0");
    checkAt(tid, "syscalls/by_support/unsupported", "0");
    checkAt(tid, "syscalls/degraded", "[]");
    checkAt(tid, "syscalls/unsupported", "[]");
    checkAt(tid, "clean", "true");
    note(numberOf(tid, "return_value") == numberOf(syscalls, "syscalls/0/result") + 1000,
         "the function returned gettid() + its argument",
         at(tid, "return_value") + " vs " + at(syscalls, "syscalls/0/result") + " + 1000", "equal");
    // Filters: what passes them, and the counts of all.
    checkRefused(book, "dd_syscalls", Json{{"world", "one"}, {"name", "getpid"}}, "OUT_OF_RANGE");
    checkRefused(book, "dd_syscalls", Json{{"world", "one"}, {"support", "unsupported"}}, "OUT_OF_RANGE");
    const Json filtered =
        call(book, "dd_syscalls", Json{{"world", "one"}, {"name", "gettid"}, {"support", "supported"}});
    checkAt(filtered, "total", "2");
    checkAt(filtered, "syscalls/0/name", "gettid");

    // What was written is what the guest reads: 0x2a there, plus 1.
    Json loadCall = Json{{"world", "one"},
                         {"entry", code + "+" + hexOf(kLoad)},
                         {"args", Json::array({data + "+0x0", "1"})},
                         {"expect", Json::array({Json{{"addr", data + "+0x0"}, {"as", "u64"}, {"values", Json::array({"0x2a"})}}})}};
    const Json loaded = call(book, "dd_call", loadCall);
    checkAt(loaded, "return_value", "0x2b");
    checkAt(loaded, "args/0/value", hexOf(kData));
    checkAt(loaded, "args/0/place/module", "data");
    checkAt(loaded, "args/0/place/offset", "0x0");
    checkAt(loaded, "expect/0/there", "2a 00 00 00 00 00 00 00");
    checkAt(loaded, "expect/0/expected", "2a 00 00 00 00 00 00 00");
    checkAt(loaded, "syscalls/count", "0");

    // A hook that stops: the third hit ends the run, and with it the calls.
    const Json third = call(book, "dd_hook_add", Json{{"world", "one"}, {"addr", code + "+" + hexOf(kSpin)}, {"count", "3"}, {"stop", true}});
    checkAt(third, "id", "0x3");
    ToolError stopped = refusalOf(book, "dd_call", Json{{"world", "one"}, {"entry", code + "+" + hexOf(kSpin)}});
    note(stopped.code == "CALL_FAILED" && stopped.message.find("outside the return trap") != std::string::npos,
         "a hook's stop ends the call where the guest is", stopped.code + ": " + stopped.message,
         "CALL_FAILED, stopped outside the return trap");
    const Json spun = call(book, "dd_hook_records", Json{{"world", "one"}, {"id", "0x3"}});
    checkAt(spun, "hits", "3");
    checkAt(spun, "count", "3");
    checkAt(spun, "records/0/registers/0", "0x0");
    checkAt(spun, "records/1/registers/0", "0x1");
    checkAt(spun, "records/2/registers/0", "0x2");
    // From there the instance takes no call and no hook; its memory stays.
    checkRefused(book, "dd_call", sumCall, "INSTANCE_STOPPED");
    checkRefused(book, "dd_hook_add", Json{{"world", "one"}, {"addr", code + "+0x8"}}, "INSTANCE_STOPPED");
    checkAt(readOrDie(book, data + "+0x0", "u64", 1), "values/0/hex", "0x2a");
    checkAt(call(book, "dd_syscalls", Json{{"world", "one"}}), "recorded", "2");

    // A removed hook is gone, with its records.
    const Json removed = call(book, "dd_hook_remove", Json{{"world", "one"}, {"id", "0x2"}});
    checkAt(removed, "id", "0x2");
    checkAt(removed, "hits", "1");
    checkAt(removed, "removed_from_runtime", "true");
    checkRefused(book, "dd_hook_records", Json{{"world", "one"}, {"id", "0x2"}}, "HOOK_UNKNOWN");
    checkRefused(book, "dd_hook_remove", Json{{"world", "one"}, {"id", "0x2"}}, "HOOK_UNKNOWN");
    checkAt(call(book, "dd_hook_records", Json{{"world", "one"}}), "hooks/0/id", "0x1");
    checkAt(call(book, "dd_hook_records", Json{{"world", "one"}}), "hooks/1/id", "0x3");

    // Let go: what was kept beside it goes with it.
    checkAt(call(book, "dd_case_destroy", Json{{"world", "none"}}), "forgotten", "1");
    checkAt(call(book, "dd_case_destroy", Json{{"world", "one"}}), "live", "[]");
    checkRefused(book, "dd_writes", Json::object(), "NO_INSTANCE");
    forgetLive();
    mcp::setCases({});
}

void testUnlimitedHooks() {
    mcp::setCases({&g_guest});
    AddressBook book;
    forgetLive();
    call(book, "dd_case_prepare", Json{{"case", "guest"}, {"world", "many"}});
    call(book, "dd_case_run", Json{{"world", "many"}});
    const std::string code = "@many:code";

    const Json unlimited = call(book, "dd_hook_add", Json{{"world", "many"}, {"addr", code + "+0x0"}});
    checkAt(unlimited, "id", "0x1");
    checkAt(unlimited, "count", "0");
    const Outcome<Json> large =
        run(book, "dd_hook_add", Json{{"world", "many"}, {"addr", code + "+0x4"}, {"count", "0x1001"}});
    note(large.ok() && large.value().at("id") == "0x2" && large.value().at("count") == 4097,
         "a hook may keep more than 4096 hits", large.ok() ? large.value().at("id").get<std::string>() : large.error().code,
         "0x2, count 4097");
    checkRefused(book, "dd_hook_add",
                 Json{{"world", "many"}, {"addr", code + "+0x0"}, {"count", "0"}, {"stop", true}},
                 "BAD_ARGUMENT");

    for (size_t index = 0; index < 20; ++index) {
        call(book, "dd_call",
             Json{{"world", "many"}, {"entry", code + "+0x0"}, {"args", Json::array({"5", "7"})}});
    }
    const Json hits = call(book, "dd_hook_records", Json{{"world", "many"}, {"id", "0x1"}});
    checkAt(hits, "hits", "20");
    checkAt(hits, "recorded", "20");
    checkAt(hits, "count", "20");
    note(hits.at("records").size() == 20, "the default hook keeps hits beyond sixteen",
         std::to_string(hits.at("records").size()), "20");
    const Outcome<Json> zero =
        run(book, "dd_hook_records", Json{{"world", "many"}, {"id", "0x1"}, {"count", "0"}});
    note(zero.ok() && zero.value().at("records").size() == 20,
         "count zero returns every hook record", zero.ok() ? std::to_string(zero.value().at("count").get<uint64_t>()) : zero.error().code,
         "20");
    const Outcome<Json> wide =
        run(book, "dd_hook_records", Json{{"world", "many"}, {"id", "0x1"}, {"count", "0x1001"}});
    note(wide.ok() && wide.value().at("records").size() == 20,
         "a hook record request above 4096 is accepted",
         wide.ok() ? std::to_string(wide.value().at("count").get<uint64_t>()) : wide.error().code, "20");
    const Json hooks = call(book, "dd_hook_records", Json{{"world", "many"}});
    checkAt(hooks, "hooks/0/count", "0");
    checkAt(hooks, "hooks/0/recorded", "20");
    checkAt(hooks, "hooks/1/count", "4097");
    checkAt(hooks, "hooks/1/recorded", "20");

    call(book, "dd_case_destroy", Json{{"world", "many"}});
    forgetLive();
    mcp::setCases({});
}

// The offset of a place a case names as "module+offset".
std::string offsetOf(const std::string& place) {
    return place.substr(place.find('+') + 1);
}

// The place ("module+offset") of the function `name` as a case lists it under
// "functions"; a text that fails every comparison when there is no such one.
std::string functionPlace(const Json& described, const char* name) {
    for (const Json& function : described.at("functions")) {
        if (function.at("name") == name) {
            return function.at("place");
        }
    }
    return std::string("<no function ") + name + ">";
}

// The test fixture, through the tools as a client has
// them. The places are taken from what the case says of itself (dd_case_list)
// and then held against what the instance does: a place it names wrongly
// fails here. What a run left behind is read back from the instance.
std::vector<Json> exportLines(const std::string& path) {
    std::ifstream input(path);
    std::vector<Json> lines;
    std::string line;
    while (std::getline(input, line)) {
        lines.push_back(Json::parse(line));
    }
    return lines;
}

void testRecordExport() {
    namespace fs = std::filesystem;
    mcp::setCases({&mcp::demoCase()});
    AddressBook book;
    forgetLive();
    call(book, "dd_case_prepare", Json{{"case", "demo_vm"}, {"world", "export"}});
    call(book, "dd_hook_add", Json{{"world", "export"}, {"addr", "@export:demo!dispatch"}});
    call(book, "dd_case_run", Json{{"world", "export"}});
    const std::string dispatch_path = "/tmp/duckemu_export_dispatches.jsonl";
    const std::string syscall_path = "/tmp/duckemu_export_syscalls.jsonl";
    const std::string hook_path = "/tmp/duckemu_export_hooks.jsonl";
    const std::string missing_dir = "/tmp/duckemu_export_missing";
    for (const std::string& path : {dispatch_path, syscall_path, hook_path}) {
        fs::remove(path);
        fs::remove(path + ".partial");
    }
    fs::remove_all(missing_dir);

    const Outcome<Json> dispatches = run(book, "dd_dispatches",
        Json{{"world", "export"}, {"path", dispatch_path}, {"overwrite", true}});
    note(dispatches.ok() && dispatches.value().at("count") == 4 && dispatches.value().at("total") == 4 &&
             dispatches.value().at("complete") && !dispatches.value().contains("dispatches"),
         "dispatch export answers metadata, not a giant array",
         dispatches.ok() ? dispatches.value().dump() : dispatches.error().code, "4 complete records");
    if (dispatches.ok()) {
        const std::vector<Json> lines = exportLines(dispatch_path);
        note(lines.size() == 6, "dispatch JSONL has a header, four records and a trailer", std::to_string(lines.size()), "6");
        if (lines.size() == 6) {
            checkAt(lines[0], "format", "duckemu-records-v1");
            checkAt(lines[0], "kind", "dispatches");
            checkAt(lines[0], "world", "export");
            checkAt(lines[0], "total", "4");
            checkAt(lines[1], "index", "0x0");
            checkAt(lines[4], "index", "0x3");
            checkAt(lines[5], "end", "true");
            checkAt(lines[5], "count", "4");
        }
        note(fs::file_size(dispatch_path) == dispatches.value().at("bytes").get<uint64_t>(),
             "dispatch export reports the exact file bytes", std::to_string(fs::file_size(dispatch_path)),
             dispatches.value().at("bytes").dump());
    }
    const std::string existing_partial = dispatch_path + ".partial";
    {
        std::ofstream output(existing_partial);
        output << "other writer";
    }
    checkRefused(book, "dd_dispatches", Json{{"world", "export"}, {"path", dispatch_path}}, "FILE_EXISTS");
    {
        std::ifstream input(existing_partial);
        std::string line;
        std::getline(input, line);
        note(line == "other writer", "a rejected export leaves another partial file alone", line, "other writer");
    }

    const std::string contested = dispatch_path + ".contested";
    fs::remove(contested);
    {
        mcp::RecordFile first;
        mcp::RecordFile second;
        auto one = first.open(contested, false);
        auto two = second.open(contested, false);
        note(one.ok() && two.ok(), "two exports stage independently", two.ok() ? "staged" : two.error().code, "staged");
        if (one.ok() && two.ok()) {
            auto first_record = first.write(Json{{"writer", 1}});
            auto second_record = second.write(Json{{"writer", 2}});
            auto published = first.finish();
            auto refused = second.finish();
            note(first_record.ok() && second_record.ok() && published.ok(), "the first export publishes its record",
                 published.ok() ? "published" : published.error().code, "published");
            note(!refused.ok() && refused.error().code == "FILE_EXISTS", "a late publisher cannot replace a completed export",
                 refused.ok() ? "published" : refused.error().code, "FILE_EXISTS");
            if (published.ok()) {
                const auto lines = exportLines(contested);
                note(lines.size() == 1 && lines.front().at("writer") == 1,
                     "the published file belongs to the first writer", lines.empty() ? "empty" : lines.front().dump(), "writer 1");
            }
        }
    }
    fs::remove(contested);

    const Json query{{"world", "export"}, {"phase", "run"}, {"support", "supported"}, {"name", "gettid"}};
    const Json direct = call(book, "dd_syscalls", query);
    Json export_query = query;
    export_query["path"] = syscall_path;
    export_query["overwrite"] = true;
    const Outcome<Json> syscalls = run(book, "dd_syscalls", export_query);
    note(syscalls.ok() && syscalls.value().at("count") == 1 && !syscalls.value().contains("syscalls"),
         "syscall export streams the records", syscalls.ok() ? syscalls.value().dump() : syscalls.error().code, "one record");
    if (syscalls.ok()) {
        const std::vector<Json> lines = exportLines(syscall_path);
        note(lines.size() == 3 && lines[0].at("total") == direct.at("total") &&
                 lines[1] == direct.at("syscalls").at(0) && lines[2].at("count") == 1 &&
                 syscalls.value().at("by_name") == direct.at("by_name") &&
                 syscalls.value().at("by_support") == direct.at("by_support"),
             "filtered syscall JSONL agrees with the page", std::to_string(lines.size()), "header, record, trailer");
        export_query["from"] = "1";
        checkRefused(book, "dd_syscalls", export_query, "OUT_OF_RANGE");
        note(exportLines(syscall_path) == lines, "invalid page preserves the previous export", "changed", "unchanged");
    }

    const Outcome<Json> hooks = run(book, "dd_hook_records",
        Json{{"world", "export"}, {"id", "0x1"}, {"from", "1"}, {"count", "2"}, {"path", hook_path}, {"overwrite", true}});
    note(hooks.ok() && hooks.value().at("count") == 2 && hooks.value().at("total") == 4 &&
             hooks.value().at("recorded") == 4 && !hooks.value().contains("records"),
         "hook export honors an explicit slice", hooks.ok() ? hooks.value().dump() : hooks.error().code, "two of four");
    if (hooks.ok()) {
        const std::vector<Json> lines = exportLines(hook_path);
        note(lines.size() == 4 && lines[1].at("index") == "0x1" && lines[2].at("index") == "0x2" &&
                 lines[3].at("count") == 2,
             "hook JSONL has exactly the requested records", lines.empty() ? "empty" : std::to_string(lines.size()), "indices 1 and 2");
    }
    checkRefused(book, "dd_hook_records", Json{{"world", "export"}, {"path", hook_path}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_dispatches",
        Json{{"world", "export"}, {"path", missing_dir + "/records.jsonl"}}, "FILE_UNWRITABLE");
    note(!fs::exists(missing_dir + "/records.jsonl.partial"), "a failed export leaves no partial file", "absent", "absent");

    call(book, "dd_case_destroy", Json{{"world", "export"}});
    for (const std::string& path : {dispatch_path, syscall_path, hook_path}) {
        fs::remove(path);
        fs::remove(path + ".partial");
    }
    fs::remove_all(missing_dir);
    forgetLive();
    mcp::setCases({});
}

void testDemoCase() {
    mcp::setCases({&mcp::demoCase()});
    AddressBook book;
    forgetLive();

    // What it says of itself. It takes no argument of its own: the tool's
    // schema contains only the common fields.
    const Json listed = call(book, "dd_case_list", Json::object());
    checkAt(listed, "cases/0/name", "demo_vm");
    checkAt(listed, "cases/0/prepare", "{}");
    checkAt(listed, "live", "[]");
    const Json prepareProperties = toolNamed("dd_case_prepare")->inputSchema.at("properties");
    note(prepareProperties.size() == 4 && prepareProperties.contains("case") && prepareProperties.contains("world") &&
             prepareProperties.contains("history_memory_bytes") && prepareProperties.contains("init_timeout_us"),
         "dd_case_prepare exposes the common arguments", prepareProperties.dump(), "case, world, history_memory_bytes, init_timeout_us");
    const Json& described = listed.at("cases").at(0);
    const std::string entryPlace = functionPlace(described, "entry");
    const std::string addPlace = functionPlace(described, "add");
    const std::string dispatchPlace = at(listed, "cases/0/dispatch/place");
    const std::string programPlace = at(listed, "cases/0/data/program/place");
    const std::string cellPlace = at(listed, "cases/0/data/cell/place");
    const std::string scratchPlace = at(listed, "cases/0/data/scratch/place");
    const std::string cellAtPrepare = at(listed, "cases/0/data/cell/at_prepare");
    // What the run returns: the accumulator's start, and the program's one add.
    const std::string kept = hexOf(numberOf(listed, "cases/0/run/x3") + 1);

    // Nothing to work on, and an argument of a sample's is not this case's:
    // refused before anything is set up.
    checkRefused(book, "dd_case_run", Json{{"world", "demo"}}, "NO_INSTANCE");
    checkRefused(book, "dd_case_prepare", Json{{"case", "demo_vm"}, {"world", "demo"}, {"function", "A"}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_case_prepare", Json{{"case", "demo_vm"}, {"world", "demo"}, {"max_dispatch", "0x4"}},
                 "BAD_ARGUMENT");

    const Json prepared = call(book, "dd_case_prepare", Json{{"case", "demo_vm"}, {"world", "demo"}});
    checkAt(prepared, "case", "demo_vm");
    checkAt(prepared, "world", "demo");
    checkAt(prepared, "modules_in_world", "2");
    checkAt(prepared, "modules/0/name", "demo");
    checkAt(prepared, "modules/0/live", "true");
    // entry, dispatch, fetched, add and syscall: the code page's symbols.
    checkAt(prepared, "modules/0/symbols", "5");
    checkAt(prepared, "modules/1/name", "demo_data");
    checkAt(prepared, "cell/there", cellAtPrepare);

    // The run is what records and what makes the instance callable.
    checkRefused(book, "dd_dispatches", Json{{"world", "demo"}}, "NOT_RUN");
    checkRefused(book, "dd_call", Json{{"world", "demo"}, {"entry", "@demo:" + addPlace}}, "NOT_RUN");
    checkRefused(book, "dd_syscalls", Json{{"world", "demo"}}, "OUT_OF_RANGE");

    // As prepared: the program's words are the opcodes it lists, in order, the
    // cell holds what it says, and the scratch word is zero.
    const Json program = readOrDie(book, "@demo:" + programPlace, "u32", 4);
    for (size_t index = 0; index < 4; ++index) {
        const std::string path = "values/" + std::to_string(index) + "/hex";
        note(numberOf(program, path.c_str()) == numberOf(listed, ("cases/0/opcodes/" + std::to_string(index) + "/opcode").c_str()),
             "program word " + std::to_string(index) + " is the opcode it lists", at(program, path.c_str()),
             at(listed, ("cases/0/opcodes/" + std::to_string(index) + "/opcode").c_str()));
    }
    checkAt(readOrDie(book, "@demo:" + cellPlace, "u64", 1), "values/0/hex", cellAtPrepare);
    checkAt(readOrDie(book, "@demo:" + scratchPlace, "u64", 1), "values/0/hex", "0x0");

    // A hook of the caller's where the guest can execute, at the opcode load;
    // the cell is data, and takes none.
    const Json hook = call(book, "dd_hook_add", Json{{"world", "demo"}, {"addr", "@demo:" + dispatchPlace}});
    checkAt(hook, "id", "0x1");
    checkAt(hook, "place/module", "demo");
    checkAt(hook, "place/offset", offsetOf(dispatchPlace));
    checkRefused(book, "dd_hook_add", Json{{"world", "demo"}, {"addr", "@demo:" + cellPlace}}, "NOT_EXECUTABLE");

    // A limit of 0 is no limit: refused, and the instance is not used up by it.
    checkRefused(book, "dd_case_run", Json{{"world", "demo"}, {"max_dispatch", "0x0"}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_case_run", Json{{"world", "demo"}, {"max_dispatch", "later"}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_case_run", Json{{"world", "demo"}, {"include_acceptance", "true"}}, "BAD_ARGUMENT");
    checkRefused(book, "dd_dispatches", Json{{"world", "demo"}}, "NOT_RUN");

    // The run: the program to its return, one syscall, the case's own limit.
    const Json ran = call(book, "dd_case_run", Json{{"world", "demo"}, {"include_acceptance", true}});
    checkAt(ran, "acceptance", "null");
    checkAt(ran, "outcome", "returned " + kept);
    checkAt(ran, "return_value", kept);
    checkAt(ran, "dispatches", "4");
    note(numberOf(ran, "dispatches") == numberOf(listed, "cases/0/data/program/words"),
         "one dispatch per word of the program", at(ran, "dispatches"), at(listed, "cases/0/data/program/words"));
    checkAt(ran, "limit_reached", "false");
    checkAt(ran, "max_dispatch", "0x400");
    checkAt(ran, "syscalls/from", "0");
    checkAt(ran, "syscalls/count", "1");
    checkAt(ran, "syscalls/by_support/supported", "1");
    checkAt(ran, "syscalls/by_support/degraded", "0");
    checkAt(ran, "syscalls/by_support/unsupported", "0");
    checkAt(ran, "syscalls/degraded", "[]");
    checkAt(ran, "syscalls/unsupported", "[]");
    checkAt(ran, "clean", "true");
    checkAt(ran, "takes_calls", "true");
    const Json overview = call(book, "dd_case_overview", Json{{"world", "demo"}});
    checkAt(overview, "dispatch_count", "4");
    checkAt(overview, "hooks/count", "1");
    checkAt(overview, "hooks/hits", "4");
    checkAt(overview, "hooks/recorded", "4");
    checkAt(overview, "processes", "[]");
    checkAt(overview, "next", "[]");
    note(!overview.contains("memory"), "memory accounting is opt-in", overview.dump(), "no memory field");
    checkRefused(book, "dd_case_overview", Json{{"world", "demo"}, {"include_memory", "true"}}, "BAD_ARGUMENT");
    note(!overview.contains("java"), "Java accounting is opt-in", overview.dump(), "no java field");
    checkRefused(book, "dd_case_overview", Json{{"world", "demo"}, {"include_java", "true"}}, "BAD_ARGUMENT");
    const Json measured = call(book, "dd_case_overview",
                               Json{{"world", "demo"}, {"include_memory", true}, {"include_java", true}});
    checkAt(measured, "java/backend", "none");
    checkAt(measured, "java/imported_classes", "0");
    checkAt(measured, "java/imported_objects", "0");
    checkAt(measured, "java/peak_imported_objects", "0");
    checkAt(measured, "java/released_objects", "0");
    checkAt(measured, "java/class_loaders", "[]");
    checkAt(measured, "java/registered_natives", "0");
    checkAt(measured, "java/local_refs", "0");
    checkAt(measured, "java/global_refs", "0");
    checkAt(measured, "java/weak_global_refs", "0");
    note(measured.at("java").at("local_classes") > 0, "JavaWorld includes local classes",
         measured.dump(), "positive local_classes");
    checkAt(measured, "dispatch_count", "4");
    const auto& memory = measured.at("memory");
    checkAt(measured, "memory/engine_count", "1");
    checkAt(measured, "memory/host_file_backing_bytes", "0");
    note(memory.at("host_resident_bytes") > 0 &&
         memory.at("host_resident_bytes") <= memory.at("host_backing_bytes") &&
         memory.at("guest_mapped_bytes") <= memory.at("host_backing_bytes") &&
         memory.at("backing_count") <= memory.at("region_count") && memory.at("host_page_bytes") > 0,
         "current instance memory accounting", memory.dump(), "consistent byte counts");
    checkRefused(book, "dd_case_run", Json{{"world", "demo"}}, "ALREADY_RUN");

    // The records: each word at its own index, the accumulator as it was
    // before the instruction ran.
    const Json all = call(book, "dd_dispatches", Json{{"world", "demo"}});
    checkAt(all, "recorded", "4");
    checkAt(all, "count", "4");
    checkAt(all, "from", "0x0");
    checkAt(all, "dispatches/0/index", "0x0");
    checkAt(all, "dispatches/3/index", "0x3");
    for (size_t index = 0; index < 4; ++index) {
        const std::string record = "dispatches/" + std::to_string(index);
        note(at(all, (record + "/pc").c_str()) == hexOf(index) &&
                 numberOf(all, (record + "/opcode").c_str()) == numberOf(program, ("values/" + std::to_string(index) + "/hex").c_str()),
             "record " + std::to_string(index) + " is word " + std::to_string(index),
             at(all, (record + "/pc").c_str()) + " " + at(all, (record + "/opcode").c_str()), hexOf(index));
    }
    // The accumulator before the first two words is the start; the add is the
    // second word, so from the store on it is what the run returns.
    checkAt(all, "dispatches/1/accumulator", at(listed, "cases/0/run/x3"));
    checkAt(all, "dispatches/2/accumulator", kept);
    checkAt(all, "dispatches/3/accumulator", kept);
    const Json page = call(book, "dd_dispatches", Json{{"world", "demo"}, {"from", "0x1"}, {"count", "0x2"}});
    checkAt(page, "from", "0x1");
    checkAt(page, "count", "2");
    checkAt(page, "dispatches/0/pc", "0x1");
    checkAt(page, "dispatches/1/pc", "0x2");
    checkRefused(book, "dd_dispatches", Json{{"world", "demo"}, {"from", "0x4"}}, "OUT_OF_RANGE");

    // The caller's hook: one arrival per dispatch, although the case's own
    // recording hook is at the next instruction.
    checkAt(call(book, "dd_hook_records", Json{{"world", "demo"}, {"id", "0x1"}}), "hits", "4");

    // The syscall the program made.
    const Json syscalls = call(book, "dd_syscalls", Json{{"world", "demo"}});
    checkAt(syscalls, "recorded", "1");
    checkAt(syscalls, "by_support/supported", "1");
    checkAt(syscalls, "syscalls/0/name", "gettid");
    checkAt(syscalls, "syscalls/0/number", "178");
    checkAt(syscalls, "syscalls/0/support", "supported");
    checkAt(syscalls, "syscalls/0/svc_in", "demo+0x54"); // the svc of op_gettid, as emu_asm listed it

    // What the run left: the cell, read from the instance.
    checkAt(readOrDie(book, "@demo:" + cellPlace, "u64", 1), "values/0/hex", kept);

    // A function with no dispatch.
    const Json summed = call(book, "dd_call",
                             Json{{"world", "demo"}, {"entry", "@demo:" + addPlace}, {"args", Json::array({"5", "7"})}});
    checkAt(summed, "outcome", "returned 0xc");
    checkAt(summed, "return_value", "0xc");
    checkAt(summed, "entry_place/module", "demo");
    checkAt(summed, "entry_place/offset", offsetOf(addPlace));
    checkAt(summed, "dispatches", "0");
    checkAt(summed, "recorded", "4");
    checkAt(summed, "first_dispatch", "0x4");
    checkAt(summed, "syscalls/count", "0");
    checkAt(summed, "takes_calls", "true");
    checkRefused(book, "dd_call", Json{{"world", "demo"}, {"entry", "@demo:" + addPlace}, {"max_dispatch", "0x0"}},
                 "BAD_ARGUMENT");
    checkRefused(book, "dd_call", Json{{"world", "demo"}, {"entry", "@demo:" + cellPlace}}, "NOT_EXECUTABLE");

    // The entry again, by dd_call, on the same program with the scratch word
    // as the cell: as many dispatches as the run, recorded after them.
    const Json again = call(book, "dd_call",
                            Json{{"world", "demo"},
                                 {"entry", "@demo:" + entryPlace},
                                 {"args", Json::array({"@demo:" + programPlace, at(listed, "cases/0/run/x1"),
                                                       "@demo:" + scratchPlace, cellAtPrepare})}});
    checkAt(again, "return_value", hexOf(numberOf(listed, "cases/0/data/cell/at_prepare") + 1));
    checkAt(again, "dispatches", "4");
    checkAt(again, "recorded", "8");
    checkAt(again, "first_dispatch", "0x4");
    checkAt(again, "args/0/place/module", "demo_data");
    checkAt(again, "args/0/place/offset", offsetOf(programPlace));
    checkAt(again, "syscalls/count", "1");
    checkAt(readOrDie(book, "@demo:" + scratchPlace, "u64", 1), "values/0/hex", at(again, "return_value"));
    const Json later = call(book, "dd_dispatches",
                            Json{{"world", "demo"}, {"from", at(again, "first_dispatch")}, {"count", "0x4"}});
    checkAt(later, "count", "4");
    checkAt(later, "dispatches/0/index", "0x4");
    checkAt(later, "dispatches/0/pc", "0x0");
    checkAt(later, "dispatches/3/accumulator", at(again, "return_value"));
    checkAt(call(book, "dd_syscalls", Json{{"world", "demo"}}), "recorded", "2");
    checkAt(call(book, "dd_hook_records", Json{{"world", "demo"}, {"id", "0x1"}}), "hits", "8");
    const Json removed = call(book, "dd_hook_remove", Json{{"world", "demo"}, {"id", "0x1"}});
    checkAt(removed, "hits", "8");
    checkAt(removed, "removed_from_runtime", "true");
    checkAt(call(book, "dd_hook_records", Json{{"world", "demo"}}), "hooks", "[]");

    // A write says what must be there first, keeps what was, and the refused
    // one is not in the log.
    Json write = Json{{"world", "demo"},
                      {"addr", "@demo:" + scratchPlace},
                      {"as", "u64"},
                      {"expect", Json::array({at(again, "return_value")})},
                      {"values", Json::array({"0x55667788"})},
                      {"note", "the test's write"}};
    const Json wrote = call(book, "dd_write", write);
    checkAt(wrote, "after", "88 77 66 55 00 00 00 00");
    checkAt(wrote, "expect/0/there", at(wrote, "before"));
    checkAt(wrote, "page_permissions/0", "rw");
    checkAt(wrote, "writes", "1");
    checkAt(readOrDie(book, "@demo:" + scratchPlace, "u64", 1), "values/0/hex", "0x55667788");
    write["expect"] = Json::array({"0x0"});
    write["values"] = Json::array({"0x1"});
    const ToolError mismatch = refusalOf(book, "dd_write", write);
    note(mismatch.code == "MISMATCH" && at(mismatch.detail, "place/there") == "88 77 66 55 00 00 00 00",
         "a write onto other bytes than said is refused", mismatch.code + " " + mismatch.detail.dump(), "MISMATCH");
    checkAt(readOrDie(book, "@demo:" + scratchPlace, "u64", 1), "values/0/hex", "0x55667788");
    const Json log = call(book, "dd_writes", Json{{"world", "demo"}});
    checkAt(log, "count", "1");
    checkAt(log, "writes/0/address_in", scratchPlace);
    checkAt(log, "writes/0/before", at(wrote, "before"));
    checkAt(log, "writes/0/after", at(wrote, "after"));
    checkAt(log, "writes/0/note", "the test's write");

    // Let go: the two modules go with the instance.
    const Json destroyed = call(book, "dd_case_destroy", Json{{"world", "demo"}});
    checkAt(destroyed, "forgotten", "2");
    checkAt(destroyed, "live", "[]");
    checkRefused(book, "dd_syscalls", Json{{"world", "demo"}}, "NO_INSTANCE");
    checkRefused(book, "dd_writes", Json{{"world", "demo"}}, "NO_INSTANCE");

    // Another instance, stopped at the dispatch limit: the limit-th dispatch
    // is recorded and none of it executed, so the store (the third word) never
    // ran and the cell holds what it held. From there: memory to read, no
    // call and no hook.
    call(book, "dd_case_prepare", Json{{"case", "demo_vm"}, {"world", "short"}});
    const Json stopped = call(book, "dd_case_run", Json{{"world", "short"}, {"max_dispatch", "0x2"}});
    checkAt(stopped, "outcome", "stopped at the dispatch limit");
    checkAt(stopped, "dispatches", "2");
    checkAt(stopped, "max_dispatch", "0x2");
    checkAt(stopped, "limit_reached", "true");
    checkAt(stopped, "takes_calls", "false");
    checkAt(stopped, "error/code", "emulation-fault"); // the runtime fault a stop comes as
    checkAt(stopped, "syscalls/count", "1"); // gettid ran; add and store did not
    checkAt(readOrDie(book, "@short:" + cellPlace, "u64", 1), "values/0/hex", cellAtPrepare);
    const Json firstTwo = call(book, "dd_dispatches", Json{{"world", "short"}});
    checkAt(firstTwo, "recorded", "2");
    checkAt(firstTwo, "count", "2");
    checkAt(firstTwo, "dispatches/0/pc", "0x0");
    checkAt(firstTwo, "dispatches/1/pc", "0x1");
    note(numberOf(firstTwo, "dispatches/0/opcode") == numberOf(program, "values/0/hex") &&
             numberOf(firstTwo, "dispatches/1/opcode") == numberOf(program, "values/1/hex"),
         "the first two words, and no more", at(firstTwo, "dispatches/0/opcode") + " " + at(firstTwo, "dispatches/1/opcode"),
         at(program, "values/0/hex") + " " + at(program, "values/1/hex"));
    checkAt(firstTwo, "limit_reached", "true");
    checkRefused(book, "dd_case_run", Json{{"world", "short"}, {"max_dispatch", "0x4"}}, "ALREADY_RUN");
    checkRefused(book, "dd_call", Json{{"world", "short"}, {"entry", "@short:" + addPlace}}, "INSTANCE_STOPPED");
    checkRefused(book, "dd_hook_add", Json{{"world", "short"}, {"addr", "@short:" + dispatchPlace}}, "INSTANCE_STOPPED");
    checkRefused(book, "dd_dispatches", Json{{"world", "short"}, {"from", "0x2"}}, "OUT_OF_RANGE");
    call(book, "dd_case_destroy", Json{{"world", "short"}});
    forgetLive();
    mcp::setCases({});
}

// The server on a stream, as any MCP client has it: one JSON-RPC message a
// line in, one answer a line out, and only what the protocol says.
void testServerStream() {
    mcp::setCases({&g_fake, &g_failing});
    forgetLive();
    AddressBook book;
    // What the server answers to these lines, one Json per answer line.
    const mcp::Server server(book);
    const auto speak = [&server](const char* lines) {
        std::istringstream input(lines);
        std::ostringstream output;
        server.run(input, output);
        std::vector<Json> answers;
        std::istringstream back(output.str());
        std::string line;
        while (std::getline(back, line)) {
            if (!line.empty()) {
                answers.push_back(Json::parse(line));
            }
        }
        return answers;
    };

    // Keep ART transport inputs fixed while exercising the actual overview
    // request and both MCP reply encodings. Reading a snapshot must never
    // start the peer or make another request to it.
    mcp::setCases({&g_guest});
    call(book, "dd_case_prepare", Json{{"case", "guest"}, {"world", "loaders"}});
    const auto peer = R"SH(
        while read -r op name rest; do
            case "$op:$name" in
                class:java/lang/Object) printf 'ok\t\n' ;;
                context:) printf 'ok\tobject:1:3:fixture/App\n' ;;
                instance-call:android/content/Context)
                    case "$rest" in
                        getApplicationContext*) printf 'ok\tobject:1:3:fixture/App\n' ;;
                        getClassLoader*) printf 'ok\tloader:1:b:dalvik/system/PathClassLoader\n' ;;
                        *) exit 1 ;;
                    esac ;;
                loader-info:3) printf 'ok\t1\tdalvik/system/DexClassLoader\n' ;;
                class:0:fixture/App|class:1:fixture/App) printf 'missing\n' ;;
                class:3:fixture/App) printf 'ok\tandroid/app/Application\n' ;;
                class:0:android/app/Application|class:0:java/lang/ClassLoader) printf 'ok\tjava/lang/Object\n' ;;
                instance-call:java/lang/Class) printf 'ok\tloader:3:1a:dalvik/system/DexClassLoader\n' ;;
                class:0:dalvik/system/DexClassLoader|class:0:dalvik/system/PathClassLoader) printf 'ok\tdalvik/system/BaseDexClassLoader\n' ;;
                class:0:dalvik/system/BaseDexClassLoader) printf 'ok\tjava/lang/ClassLoader\n' ;;
                quit:) exit 0 ;;
                *) exit 1 ;;
            esac
        done
    )SH";
    auto backend = runtime::jni::startArtProcess({"/bin/sh", "-c", peer, "peer", "--runtime-loaders", "--context-dex"},
                                                runtime::jni::ArtStartup::OnDemand);
    CHECK_RESULT(backend);
    if (backend.ok()) {
        auto* instance = mcp::live().find("loaders")->instance();
        CHECK_RESULT(instance->installManagedCode(backend.value()));
        const auto inspect = [&] {
            const auto answers = speak(R"({"jsonrpc":"2.0","id":"loaders","method":"tools/call","params":)"
                                       R"({"name":"dd_case_overview","arguments":{"world":"loaders","include_java":true}}})");
            CHECK_EQ(answers.size(), 1U);
            const auto& result = answers.at(0).at("result");
            CHECK(!result.at("isError").get<bool>());
            CHECK(Json::parse(result.at("content").at(0).at("text").get<std::string>()) == result.at("structuredContent"));
            return result.at("structuredContent").at("java");
        };
        const auto before = inspect();
        checkAt(before, "art_starts", "0");
        checkAt(before, "art_requests", "0");
        CHECK_EQ(before.at("class_loaders").size(), 3U);
        checkAt(before, "class_loaders/0/source", "boot");
        checkAt(before, "class_loaders/0/parent", "null");
        checkAt(before, "class_loaders/0/classes", at(before, "local_classes"));
        CHECK(!before.contains("application"));
        CHECK(before.at("class_loaders").at(1).at("type") == "");
        checkAt(before, "class_loaders/1/source", "primary");
        checkAt(before, "class_loaders/1/parent", "0");
        checkAt(before, "class_loaders/2/source", "context");
        checkAt(before, "class_loaders/2/object_id", "null");
        CHECK_RESULT(instance->installJavaEnvironment([](runtime::jni::JavaWorld& world) -> Result<void> {
            auto app = world.managedApplicationContext();
            if (!app.ok()) return app.error();
            auto loader = world.classLoaderOf(world.classOf(app.value()));
            if (!loader.ok()) return loader.error();
            return {};
        }));
        const auto after = inspect();
        checkAt(after, "art_starts", "1");
        checkAt(after, "imported_objects", "3");
        checkAt(after, "peak_imported_objects", "3");
        checkAt(after, "released_objects", "0");
        checkAt(after, "class_loaders/0/objects", "2");
        checkAt(after, "class_loaders/1/type", "dalvik/system/PathClassLoader");
        checkAt(after, "class_loaders/1/object_id", "11");
        const Json application{{"object_id", 1}, {"class_name", "fixture/App"}, {"defining_loader", 3},
                               {"loader_object_id", 11}, {"context_object_id", 1}};
        CHECK(after.at("application") == application);
        const Json dynamic{{"id", 3}, {"parent", 1}, {"source", "dynamic"}, {"type", "dalvik/system/DexClassLoader"},
                           {"classes", 1}, {"objects", 1}, {"registered_natives", 0}, {"object_id", 0x1a}};
        CHECK_EQ(after.at("class_loaders").size(), 4U);
        if (after.at("class_loaders").size() == 4) CHECK(after.at("class_loaders").at(3) == dynamic);
        CHECK(inspect() == after);
    }
    call(book, "dd_case_destroy", Json{{"world", "loaders"}});

    // Listing and calling share the same schema until the registry changes.
    const auto listsLabel = [&] {
        const auto response = speak(R"({"jsonrpc":"2.0","id":1,"method":"tools/list"})");
        for (const auto& tool : response.at(0).at("result").at("tools")) {
            if (tool.at("name") == "dd_case_prepare") {
                return tool.at("inputSchema").at("properties").contains("label");
            }
        }
        note(false, "prepare tool present", "missing", "present");
        return false;
    };
    mcp::setCases({&g_also});
    const size_t before = g_also.descriptions;
    note(listsLabel(), "registered argument in schema", "missing", "present");
    const auto facts = speak(R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dd_fact_list"}})");
    checkAt(facts.at(0), "result/isError", "false");
    note(g_also.descriptions == before + 1, "one schema build for list and call",
         std::to_string(g_also.descriptions - before), "1");
    const auto prepared = speak(R"({"jsonrpc":"2.0","id":3,"method":"tools/call","params":)"
                                R"({"name":"dd_case_prepare","arguments":{"case":"also","label":"valid"}}})");
    checkAt(prepared.at(0), "result/structuredContent/error/code", "CASE_FAILED");
    note(g_also.descriptions == before + 2, "one case description for the preparation lookup",
         std::to_string(g_also.descriptions - before), "2");
    mcp::setCases({&g_failing});
    note(!listsLabel(), "old argument removed on case change", "present", "absent");
    const auto stale = speak(R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":)"
                             R"({"name":"dd_case_prepare","arguments":{"case":"also","label":"stale"}}})");
    checkAt(stale.at(0), "result/structuredContent/error/code", "BAD_ARGUMENT");
    mcp::setCases({&g_fake, &g_failing});

    // A notification has no id and gets no answer, whatever it names.
    const std::vector<Json> quiet = speak(
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
        "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"dd_fact_list\"}}\n"
        "\n");
    note(quiet.empty(), "a notification gets no answer", std::to_string(quiet.size()), "no answer");

    // Ids are the client's and come back as given, a string or a number.
    const std::vector<Json> ids = speak(
        "{\"jsonrpc\":\"2.0\",\"id\":\"ping-1\",\"method\":\"ping\"}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
    note(ids.size() == 2, "a request gets one answer each", std::to_string(ids.size()), "2");
    checkAt(ids.at(0), "id", "ping-1");
    checkAt(ids.at(0), "result", "null");
    checkAt(ids.at(1), "id", "7");

    // What a client may send once: a line that is not JSON; a JSON array (the
    // protocol dropped batching, and this server takes one message a line); an
    // unknown method; an unknown tool. Each is one protocol error and not a
    // tool's answer, and the server goes on after it.
    const std::vector<Json> odd = speak(
        "not json\n"
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]\n"
        "{\"jsonrpc\":\"2.0\",\"id\":\"m\",\"method\":\"no/such/method\"}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":\"t\",\"method\":\"tools/call\",\"params\":{\"name\":\"dd_no_such_tool\"}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":\"after\",\"method\":\"ping\"}\n");
    note(odd.size() == 5, "each line is answered once", std::to_string(odd.size()), "5");
    checkAt(odd.at(0), "error/code", "-32700");
    checkAt(odd.at(0), "id", "null");
    checkAt(odd.at(1), "error/code", "-32600");
    checkAt(odd.at(2), "id", "m");
    checkAt(odd.at(2), "error/code", "-32601");
    checkAt(odd.at(3), "id", "t");
    checkAt(odd.at(3), "error/code", "-32602");
    checkAt(odd.at(4), "id", "after");
    checkAt(odd.at(4), "result", "null");

    // A tool that throws is a protocol error carrying the request's own id
    // (the client can tell which of its calls it was), and the server goes on.
    mcp::setCases({&g_broken});
    const std::vector<Json> thrown = speak(
        "{\"jsonrpc\":\"2.0\",\"id\":\"boom\",\"method\":\"tools/call\",\"params\":{\"name\":\"dd_calc\",\"arguments\":{\"expr\":\"1\"}}}\n");
    mcp::setCases({&g_fake, &g_failing});
    note(thrown.size() == 1, "a call that throws is answered", std::to_string(thrown.size()), "1");
    checkAt(thrown.at(0), "id", "boom");
    checkAt(thrown.at(0), "error/code", "-32603");
    const std::vector<Json> after = speak("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}\n");
    checkAt(after.at(0), "id", "9");
    note(listsLabel(), "rebuild after a broken case", "missing", "present");
    mcp::setCases({});
}

// A value that fits the schema of a property and says nothing more: what a
// required field is filled with while another field is the one under test.
Json filler(const Json& property) {
    if (property.contains("enum")) {
        return property.at("enum").at(0);
    }
    const std::string type = property.at("type").get<std::string>();
    if (type == "boolean") {
        return true;
    }
    if (type != "array") {
        return std::string("x");
    }
    const Json& items = property.at("items");
    if (items.at("type") != "object") {
        return Json::array();
    }
    Json element = Json::object();
    for (const auto& sub : items.at("properties").items()) {
        element[sub.key()] = filler(sub.value());
    }
    return Json::array({ element });
}

// Values a property does not take: null, an empty string, each other kind, a
// spelling outside its enum, and for a list an element that does not fit.
std::vector<Json> wrongValues(const Json& property) {
    std::vector<Json> out{ nullptr };
    if (property.contains("enum")) {
        out.push_back("");
        out.push_back("__no_such_choice__");
        out.push_back(5);
        out.push_back(true);
        out.push_back(Json::array());
        out.push_back(Json::object());
        return out;
    }
    const std::string type = property.at("type").get<std::string>();
    if (type == "boolean") {
        out.push_back("true");
        out.push_back(1);
        out.push_back(Json::array());
        return out;
    }
    if (type != "array") {
        out.push_back("");
        out.push_back(5);
        out.push_back(true);
        out.push_back(Json::array());
        out.push_back(Json::object());
        return out;
    }
    const Json& items = property.at("items");
    out.push_back("x");
    out.push_back(5);
    out.push_back(Json::object());
    if (items.at("type") != "object") {
        out.push_back(Json::array({ 5 }));
        out.push_back(Json::array({ "" }));
        out.push_back(Json::array({ nullptr }));
        return out;
    }
    // A list of objects: an element that is none, one without its fields, and
    // one with a field given each way wrong.
    out.push_back(Json::array({ 5 }));
    out.push_back(Json::array({ Json::object() }));
    for (const auto& sub : items.at("properties").items()) {
        for (const Json& wrong : wrongValues(sub.value())) {
            Json element = filler(property);
            element.at(0)[sub.key()] = wrong;
            out.push_back(element);
        }
    }
    return out;
}

// Every tool keeps to the schema it publishes, before its handler runs and
// whatever the state: on a book with nothing prepared, a field given as
// anything but what its schema says is refused, and so is a required field
// left out. The cases come from the schemas themselves, so a tool added later
// is covered without being listed here.
void testSchemaEnforced() {
    AddressBook book;
    size_t toolsSeen = 0, fields = 0, refusals = 0;
    for (const Tool& tool : tools()) {
        ++toolsSeen;
        const Json& properties = tool.inputSchema.at("properties");
        Json base = Json::object();
        for (const Json& name : tool.inputSchema.at("required")) {
            base[name.get<std::string>()] = filler(properties.at(name.get<std::string>()));
        }
        const auto refuses = [&](const Json& arguments, const std::string& field, const std::string& given) {
            Outcome<Json> out = run(book, tool.name.c_str(), arguments);
            ++refusals;
            const std::string what = tool.name + ", '" + field + "' given " + given;
            note(!out.ok() && out.error().code == "BAD_ARGUMENT" &&
                     out.error().message.find("'" + field + "'") != std::string::npos,
                 what, out.ok() ? "answered" : out.error().code + " " + out.error().message,
                 "BAD_ARGUMENT naming the field");
        };
        for (const auto& property : properties.items()) {
            const std::string field = property.key();
            ++fields;
            if (base.contains(field)) {
                Json without = base;
                without.erase(field);
                refuses(without, field, "nothing, and it is required");
            }
            for (const Json& wrong : wrongValues(property.value())) {
                Json arguments = base;
                arguments[field] = wrong;
                refuses(arguments, field, wrong.dump());
            }
        }
    }
    std::printf("schema enforced: %zu tools, %zu fields, %zu refusals checked\n", toolsSeen, fields, refusals);
}

// The codes come from one list: every code on the wire has its place in it and
// its meaning, the names are spelled the one way and are each there once, and a
// refusal with one of them says that name.
void testSyscallSummary() {
    // What a run or a call made of its syscalls, from the records alone: the
    // three counts, the degraded ones by name and reason, the unsupported by name.
    std::vector<mcp::SyscallRecord> records;
    const auto made = [&](const char* name, int support, const char* reason) {
        mcp::SyscallRecord record;
        record.name = name;
        record.support = support;
        record.degraded_reason = reason;
        records.push_back(record);
    };
    made("gettid", 0, "");
    made("ptrace", 2, "");
    made("getcwd", 1, "the working directory is not kept");
    made("gettid", 0, "");
    made("fork", 2, "");
    made("ptrace", 2, "");
    made("getcwd", 1, "the working directory is not kept");
    made("getcwd", 1, "no directory was opened");
    const Json summary = mcp::summarizeSyscalls(records.data(), records.size());
    checkAt(summary, "by_support/supported", "2");
    checkAt(summary, "by_support/degraded", "3");
    checkAt(summary, "by_support/unsupported", "3");
    checkAt(summary, "clean", "false");
    checkAt(summary, "unsupported/0/name", "fork");
    checkAt(summary, "unsupported/0/count", "1");
    checkAt(summary, "unsupported/1/name", "ptrace");
    checkAt(summary, "unsupported/1/count", "2");
    note(summary.at("unsupported").size() == 2, "the unsupported are named once each",
         std::to_string(summary.at("unsupported").size()), "2");
    // In the order of the names, and of the reasons under one name.
    checkAt(summary, "degraded/0/name", "getcwd");
    checkAt(summary, "degraded/0/count", "1");
    checkAt(summary, "degraded/0/reason", "no directory was opened");
    checkAt(summary, "degraded/1/count", "2");
    checkAt(summary, "degraded/1/reason", "the working directory is not kept");
    note(summary.at("degraded").size() == 2, "a degraded syscall is listed once per reason",
         std::to_string(summary.at("degraded").size()), "2");
    // A range of the records: only what lies in it is counted.
    const Json range = mcp::summarizeSyscalls(records.data() + 1, 2);
    checkAt(range, "by_support/supported", "0");
    checkAt(range, "by_support/degraded", "1");
    checkAt(range, "by_support/unsupported", "1");
    checkAt(range, "clean", "false");
    // None made: said so, with none of each, and clean.
    const Json none = mcp::summarizeSyscalls(records.data(), 0);
    checkAt(none, "by_support/supported", "0");
    checkAt(none, "by_support/degraded", "0");
    checkAt(none, "by_support/unsupported", "0");
    checkAt(none, "degraded", "[]");
    checkAt(none, "unsupported", "[]");
    checkAt(none, "clean", "true");
    // Only what the runtime does in full: clean.
    const Json full = mcp::summarizeSyscalls(records.data() + 3, 1);
    checkAt(full, "by_support/supported", "1");
    checkAt(full, "clean", "true");
    checkAt(full, "missing", "[]");
    checkAt(full, "missing_paths", "0");

    // Paths looked for and not there: each with its count and the calls that
    // asked, in the order first asked; the run is not clean on them, whatever
    // the support of the calls was.
    std::vector<mcp::SyscallRecord> lookups;
    const auto looked = [&](const char* name, const char* path) {
        mcp::SyscallRecord record;
        record.name = name;
        record.missing_path = path;
        lookups.push_back(record);
    };
    looked("stat", "/a");
    looked("openat", "/b");
    looked("gettid", "");
    looked("openat", "/a");
    const Json asked = mcp::summarizeSyscalls(lookups.data(), lookups.size());
    checkAt(asked, "by_support/supported", "4");
    checkAt(asked, "by_support/unsupported", "0");
    checkAt(asked, "missing_paths", "2");
    checkAt(asked, "missing/0/path", "/a");
    checkAt(asked, "missing/0/count", "2");
    checkAt(asked, "missing/0/calls", R"(["openat","stat"])");
    checkAt(asked, "missing/1/path", "/b");
    checkAt(asked, "missing/1/count", "1");
    checkAt(asked, "missing/1/calls", R"(["openat"])");
    checkAt(asked, "clean", "false");
    // Every path is named, in first-asked order, without a summary maximum.
    std::vector<mcp::SyscallRecord> many;
    for (size_t index = 0; index < 40; ++index) {
        mcp::SyscallRecord record;
        record.name = "stat";
        record.missing_path = "/p/" + std::to_string(index);
        many.push_back(record);
    }
    const Json complete = mcp::summarizeSyscalls(many.data(), many.size());
    checkAt(complete, "missing_paths", std::to_string(many.size()));
    checkAt(complete, "missing/0/path", "/p/0");
    checkAt(complete, "missing/39/path", "/p/39");
    note(complete.at("missing").size() == many.size() && complete.at("missing_paths") == many.size(),
         "every missing path is named", std::to_string(complete.at("missing").size()), std::to_string(many.size()));
    checkAt(complete, "clean", "false");
}

void testCodes() {
    std::set<std::string> names;
    bool inOrder = true, spelled = true, unique = true, explained = true;
    for (size_t place = 0; place < mcp::codeCount(); ++place) {
        const mcp::CodeInfo& info = mcp::codeAt(place);
        inOrder = inOrder && static_cast<size_t>(info.code) == place;
        explained = explained && !info.meaning.empty();
        const std::string name(info.name);
        bool caps = !name.empty() && name.front() >= 'A' && name.front() <= 'Z';
        for (const char letter : name) {
            caps = caps && ((letter >= 'A' && letter <= 'Z') || (letter >= '0' && letter <= '9') || letter == '_');
        }
        spelled = spelled && caps;
        unique = unique && names.insert(name).second;
    }
    note(inOrder, "every code is at its place in the list", inOrder ? "in order" : "out of order", "in order");
    note(spelled, "every code is spelled in capitals, digits and underscores", spelled ? "spelled" : "misspelled",
         "spelled");
    note(unique, "no two codes have one name", unique ? "unique" : "a name twice", "unique");
    note(explained, "every code has its meaning", explained ? "explained" : "one without", "explained");
    note(mcp::codeName(mcp::Code::BadArgument) == "BAD_ARGUMENT" &&
             mcp::codeName(mcp::Code::NotElf64) == "NOT_ELF64",
         "the enumerators are named after their codes", std::string(mcp::codeName(mcp::Code::NotElf64)), "NOT_ELF64");
    const ToolError refusal = mcp::fail(mcp::Code::NoBytes, "nothing to read");
    note(refusal.code == "NO_BYTES" && refusal.message == "nothing to read",
         "a refusal with a code says that name on the wire", refusal.code, "NO_BYTES");
    std::printf("codes: %zu listed\n", mcp::codeCount());
}

} // namespace

int main(int argc, char** argv) {
    if ((argc == 4 || argc == 6) && std::string_view(argv[1]) == "--art-report-fd" &&
        std::string_view(argv[3]).starts_with("cache:")) {
        if (argc == 6 && std::string_view(argv[4]) != "--art-package-cache") return 2;
        return packagePeer(std::string_view(argv[3]).substr(6), argc == 6 ? argv[5] : "");
    }
    if (argc == 6 && std::string_view(argv[1]) == "--art-report-fd" && std::string_view(argv[3]) == "--art-monitor-fd") {
        return reportPeer(std::stoi(argv[2]), argv[5], std::stoi(argv[4]));
    }
    if (argc == 4 && std::string_view(argv[1]) == "--art-report-fd") {
        return reportPeer(std::stoi(argv[2]), argv[3]);
    }
    if (argc == 2 && std::string_view(argv[1]) == "--demo") {
        testRecordExport();
        testDemoCase();
        return test::finish("mcp_demo");
    }
    testRunMonitor();
    testArtReports();
    testArtPackageCache();
    testArtStartupFailures();
    testArtDemand();
    testArtMethodTrace();
    testArtCheckpoints();
    testInstanceSource();
    testLiveModule();
    testSymbolTables();
    testCaseTools();
    testSvcHandoff();
    testPreparationHistory();
    testIndexOpenFailure();
    Json reference;
    testSyscallHistory(std::nullopt, reference);
    testSyscallHistory(16384, reference);
    testSyscallHistory(0, reference);
    testInstanceTools();
    testUnlimitedHooks();
    testSchemaEnforced();
    testCodes();
    testSyscallSummary();
    testServerStream();
    forgetLive();
    mcp::setCases({});
    std::printf("mcp_live_test: %d checks\n", g_checks);
    return test::finish("mcp_live_test");
}
