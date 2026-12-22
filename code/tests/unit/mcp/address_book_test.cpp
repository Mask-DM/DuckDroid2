// SPDX-License-Identifier: GPL-2.0-only
// The address engine, its tools and the MCP server against the misreadings
// that made them necessary. Every expected number in here was printed by a
// tool when the test was written (printf '%x' / '%d' in bash, od for byte
// orders, python for what does not fit a double), not worked out by hand.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

#include "mcp/address_book.hpp"
#include "mcp/buffer_source.hpp"
#include "mcp/format.hpp"
#include "mcp/maps.hpp"
#include "mcp/server.hpp"
#include "mcp/tools.hpp"
#include "runtime/svc/syscall_decode.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using duckemu::mcp::AddressBook;
using duckemu::mcp::BufferSource;
using duckemu::mcp::Json;
using duckemu::mcp::Outcome;
using duckemu::mcp::Server;
using duckemu::mcp::Tool;
using duckemu::mcp::ToolError;
using duckemu::mcp::Value;
using duckemu::mcp::decimalOf;
using duckemu::mcp::hexOf;
using duckemu::mcp::hostPath;
using duckemu::mcp::parseUnsigned;
using duckemu::mcp::printable;
using duckemu::mcp::tools;
using duckemu::mcp::utf8Length;

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
std::vector<std::string> g_temp_files;

void note(bool ok, const std::string& what, const std::string& actual, const std::string& expected) {
    ++g_checks;
    if (!ok) {
        std::fprintf(stderr, "FAIL %s\n    actual:   %s\n    expected: %s\n", what.c_str(),
                     actual.c_str(), expected.c_str());
        ++test::g_failures;
    }
}

// Writes `text` to a new file in the temporary directory; main removes them.
std::string writeTemp(const std::string& text, const char* extension) {
    const fs::path path = fs::temp_directory_path() /
                          ("duckemu_mcp_test_" + std::to_string(g_temp_files.size()) + extension);
    g_temp_files.push_back(path.string());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    return path.string();
}

// An expression's value; one that does not evaluate fails the test.
Value evalOrDie(const AddressBook& book, const char* expression) {
    Outcome<Value> value = book.eval(expression);
    if (!value.ok()) {
        note(false, std::string("eval(") + expression + ")",
             value.error().code + ": " + value.error().message + " " + value.error().detail.dump(), "a value");
        return Value{};
    }
    return value.value();
}

std::uint64_t number(const AddressBook& book, const char* expression) {
    const Value value = evalOrDie(book, expression);
    note(!value.is_address, std::string("eval(") + expression + ") is a number", "an address", "a number");
    return value.number;
}

void checkNumber(const AddressBook& book, const char* expression, std::uint64_t expected) {
    note(number(book, expression) == expected, std::string("eval(") + expression + ")",
         hexOf(number(book, expression)), hexOf(expected));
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

// The code an expression is refused with, or what it was answered with.
std::string refusedAs(const AddressBook& book, const char* expression) {
    Outcome<Value> value = book.eval(expression);
    return value.ok() ? "answered " + hexOf(value.value().number) : value.error().code;
}

void checkRefused(const AddressBook& book, const char* expression, const char* code) {
    note(refusedAs(book, expression) == code, std::string("eval(") + expression + ")",
         refusedAs(book, expression), code);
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
// text: a string unquoted, anything else as JSON. A missing key says so
// instead of reading past the document.
std::string at(const Json& json, const char* path) {
    const Json* node = &json;
    std::istringstream parts(path);
    std::string part;
    while (std::getline(parts, part, '/')) {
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

Json readOrDie(const AddressBook& book, const char* expression, const char* as, std::uint64_t count) {
    return result(book.read(evalOrDie(book, expression), as, count),
                  std::string("read(") + expression + ", " + as + ")");
}

Json describeOrDie(const AddressBook& book, const char* expression) {
    return result(book.describe(evalOrDie(book, expression)), std::string("describe(") + expression + ")");
}

// The tool of that name in the table as it is when asked. The table is made
// per call (dd_case_prepare's schema follows the cases), so the tool is handed
// back and not pointed into.
std::optional<Tool> toolNamed(const char* name) {
    for (const Tool& tool : duckemu::mcp::tools()) {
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
    return duckemu::mcp::runTool(*tool, book, arguments);
}

Json call(AddressBook& book, const char* name, const Json& arguments) {
    return result(run(book, name, arguments), std::string(name) + "(arguments)");
}

// "cat /proc/self/status" at offset 0x10 of module m (device, base 0x1000,
// span 0x2000); the rest zero.
struct StringBook {
    std::shared_ptr<BufferSource> bytes = std::make_shared<BufferSource>(0x1000, 0x2000);
    AddressBook book;

    StringBook() {
        bytes->put(0x10, "cat /proc/self/status");
        book.addInMemoryModule("device", "m", 0x1000, 0x2000, "test", bytes);
    }
};

// --- numbers

void testFormat() {
    note(parseUnsigned("0x1f") == 31, "parseUnsigned(0x1f)", decimalOf(parseUnsigned("0x1f").value_or(0)), "31");
    note(parseUnsigned("31") == 31, "parseUnsigned(31)", decimalOf(parseUnsigned("31").value_or(0)), "31");
    // A leading zero is octal, as in C.
    note(parseUnsigned("010") == 8, "parseUnsigned(010)", decimalOf(parseUnsigned("010").value_or(0)), "8");
    note(parseUnsigned("0X10") == 16, "parseUnsigned(0X10)", decimalOf(parseUnsigned("0X10").value_or(0)), "16");
    note(parseUnsigned("18446744073709551615") == UINT64_MAX, "parseUnsigned(2^64-1)",
         decimalOf(parseUnsigned("18446744073709551615").value_or(0)), decimalOf(UINT64_MAX));
    note(parseUnsigned("0xffffffffffffffff") == UINT64_MAX, "parseUnsigned(0xffffffffffffffff)",
         decimalOf(parseUnsigned("0xffffffffffffffff").value_or(0)), decimalOf(UINT64_MAX));
    // Anything else is refused, not truncated.
    for (const char* text : {"", "0x", "1g", "123abc", "-1", " 1", "1 ", "+1", "0x_1",
                             "18446744073709551616", "0x10000000000000000", "99999999999999999999"}) {
        note(!parseUnsigned(text).has_value(), std::string("parseUnsigned('") + text + "') is refused",
             parseUnsigned(text).has_value() ? "accepted" : "refused", "refused");
    }
    // decimalOf and hexOf round-trip through parseUnsigned, including a
    // value that does not fit a double.
    const std::uint64_t values[] = {0, 1, 0x75164d6aec, 0xb4000076088bf340, UINT64_MAX};
    for (const std::uint64_t value : values) {
        note(parseUnsigned(decimalOf(value)) == value, "decimalOf/parseUnsigned " + hexOf(value),
             parseUnsigned(decimalOf(value)) == value ? "same" : "different", "same");
        note(parseUnsigned(hexOf(value)) == value, "hexOf/parseUnsigned " + hexOf(value),
             parseUnsigned(hexOf(value)) == value ? "same" : "different", "same");
    }
    // printf '%d' 0x75164d6aec printed this; python printed the other.
    note(decimalOf(0x75164d6aec) == "502885346028", "decimalOf(0x75164d6aec)", decimalOf(0x75164d6aec),
         "502885346028");
    note(decimalOf(0xb4000076088bf340ull) == "12970367433776558912", "decimalOf(0xb4000076088bf340)",
         decimalOf(0xb4000076088bf340ull), "12970367433776558912");
    note(hexOf(0x75164d6aec) == "0x75164d6aec", "hexOf", hexOf(0x75164d6aec), "0x75164d6aec");

    note(hostPath("E:\\a\\b") == "/mnt/e/a/b", "hostPath(E:\\a\\b)", hostPath("E:\\a\\b"), "/mnt/e/a/b");
    note(hostPath("e:/x/y.txt") == "/mnt/e/x/y.txt", "hostPath(e:/x/y.txt)", hostPath("e:/x/y.txt"),
         "/mnt/e/x/y.txt");
    note(hostPath("/mnt/e/x") == "/mnt/e/x", "hostPath(/mnt/e/x)", hostPath("/mnt/e/x"), "/mnt/e/x");
    note(hostPath("relative.txt") == "relative.txt", "hostPath(relative)", hostPath("relative.txt"),
         "relative.txt");
    note(hostPath("E:nothing") == "E:nothing", "hostPath(E:nothing)", hostPath("E:nothing"), "E:nothing");

    note(printable("a\x01\xffz") == "a\\x01\\xffz", "printable", printable("a\x01\xffz"), "a\\x01\\xffz");
    note(printable("cat /proc") == "cat /proc", "printable printable", printable("cat /proc"), "cat /proc");
    // A character of the text stays as it is, Chinese read from memory too;
    // a byte that belongs to no character is escaped.
    note(printable("中文 ok") == "中文 ok", "printable keeps UTF-8", printable("中文 ok"), "中文 ok");
    note(printable("中\xe4\xb8") == "中\\xe4\\xb8", "printable escapes a cut character", printable("中\xe4\xb8"),
         "中\\xe4\\xb8");
    note(printable("\xc3\xa9\x01") == "é\\x01", "printable escapes a control byte after a character",
         printable("\xc3\xa9\x01"), "é\\x01");

    // The length of a character, by the rows of RFC 3629 table 3.
    note(utf8Length("a", 0) == 1, "utf8Length(a)", decimalOf(utf8Length("a", 0)), "1");
    note(utf8Length("中", 0) == 3, "utf8Length(中)", decimalOf(utf8Length("中", 0)), "3");
    note(utf8Length("\xf0\x9f\x98\x80", 0) == 4, "utf8Length(U+1F600)", decimalOf(utf8Length("\xf0\x9f\x98\x80", 0)), "4");
    note(utf8Length("ab", 1) == 1, "utf8Length(ab, 1)", decimalOf(utf8Length("ab", 1)), "1");
    note(utf8Length("a", 1) == 0, "utf8Length past the end", decimalOf(utf8Length("a", 1)), "0");
    // What is no character: 0 each.
    for (const char* sample : {"\x80", "\xbf", "\xc0\xaf", "\xc1\xbf", "\xe4\xb8", "\xe0\x80\x80", "\xe0\x9f\xbf",
                               "\xed\xa0\x80", "\xed\xbf\xbf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff"}) {
        note(utf8Length(sample, 0) == 0, std::string("utf8Length(") + printable(sample) + ") is 0",
             decimalOf(utf8Length(sample, 0)), "0");
    }
    // What is one: its size.
    for (const char* sample : {"\xc2\x80", "\xdf\xbf", "\xe0\xa0\x80", "\xed\x9f\xbf", "\xee\x80\x80", "\xef\xbf\xbf",
                               "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf"}) {
        note(utf8Length(sample, 0) == std::string(sample).size(), std::string("utf8Length(") + printable(sample) + ")",
             decimalOf(utf8Length(sample, 0)), decimalOf(std::string(sample).size()));
    }
    // The library is the one that refuses: over every lead byte and the
    // bytes on either side of each edge of the table, a string is whole
    // characters end to end exactly when nlohmann::json writes it without
    // throwing.
    {
        const unsigned char edges[] = {0x00, 0x01, 0x7e, 0x7f, 0x80, 0x81, 0x8e, 0x8f, 0x90, 0x91,
                                       0x9e, 0x9f, 0xa0, 0xa1, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xef, 0xf0,
                                       0xf4, 0xf5, 0xfe, 0xff};
        // A continuation byte is 0x80..0xbf: these four are its two edges.
        const unsigned char inner[] = {0x7f, 0x80, 0xbf, 0xc0};
        size_t compared = 0;
        size_t disagree = 0;
        std::string first;
        // Whole characters end to end, by utf8Length.
        const auto wholeText = [](const std::string& sample) {
            size_t at = 0;
            while (at < sample.size()) {
                const size_t width = utf8Length(sample, at);
                if (width == 0) {
                    return false;
                }
                at += width;
            }
            return true;
        };
        const auto compare = [&](const std::string& sample) {
            bool written = true;
            try {
                (void)Json(sample).dump();
            } catch (const Json::exception&) {
                written = false;
            }
            const bool whole = wholeText(sample);
            ++compared;
            if (written != whole && disagree == 0) {
                ++disagree;
                std::string hex;
                for (const char byte : sample) {
                    char two[4];
                    std::snprintf(two, sizeof(two), "%02x", static_cast<unsigned char>(byte));
                    hex += two;
                }
                first = hex + (written ? ": written, not whole characters" : ": not written, whole characters");
            } else if (written != whole) {
                ++disagree;
            }
        };
        for (unsigned lead = 0; lead < 0x100; ++lead) {
            std::string one(1, static_cast<char>(lead));
            compare(one);
            for (const unsigned char second : edges) {
                std::string two = one + static_cast<char>(second);
                compare(two);
                for (const unsigned char third : inner) {
                    std::string three = two + static_cast<char>(third);
                    compare(three);
                    for (const unsigned char fourth : inner) {
                        compare(three + static_cast<char>(fourth));
                    }
                }
            }
        }
        note(disagree == 0, "utf8Length agrees with nlohmann::json", std::to_string(disagree) + " of " +
             std::to_string(compared) + " strings" + (first.empty() ? std::string() : "; first " + first), "0");
    }
}

void testArithmetic() {
    AddressBook book;
    // bash: printf '%x' $((0xdcdc + 510*4)) printed e4d4.
    checkNumber(book, "0xdcdc + 510 * 4", 0xe4d4);
    checkNumber(book, "index(0xdcdc, 510, 4)", 0xe4d4);
    checkNumber(book, "2 + 3 * 4", 14);
    checkNumber(book, "(2 + 3) * 4", 20);
    checkNumber(book, "1 << 40 | 0xff", 0x100000000ffull);
    checkNumber(book, "0x10 >> 2", 4);
    checkNumber(book, "7 % 4", 3);
    checkNumber(book, "0xf0 & 0x3c", 0x30);
    checkNumber(book, "0xf0 ^ 0xff", 0x0f);
    checkNumber(book, "1 | 2", 3);
    checkNumber(book, "~0", UINT64_MAX);
    checkNumber(book, "-1", UINT64_MAX);
    checkNumber(book, "1 << 63", 0x8000000000000000ull);
    checkNumber(book, "0xFFFFFFFFFFFFFFFF", UINT64_MAX);
    checkNumber(book, "0x75164D6AEC", 0x75164d6aec);
    checkNumber(book, "0x10+4", 0x14);
    checkNumber(book, " 0x10 + 4 ", 0x14);
    checkNumber(book, "502885346028", 0x75164d6aec);
    checkNumber(book, "010", 8);

    // --- refusals: no number is made up where the arithmetic has no answer.
    checkRefused(book, "0xffffffffffffffff + 1", "OVERFLOW");
    checkRefused(book, "0xffffffffffffffff * 2", "OVERFLOW");
    checkRefused(book, "1 << 64", "OVERFLOW");
    checkRefused(book, "3 << 63", "OVERFLOW");
    checkRefused(book, "5 - 7", "NEGATIVE");
    checkRefused(book, "1 / 0", "DIVIDE_BY_ZERO");
    checkRefused(book, "1 % 0", "DIVIDE_BY_ZERO");
    checkRefused(book, "0x75164d6aeg", "BAD_NUMBER");
    checkRefused(book, "0x", "BAD_NUMBER");
    checkRefused(book, "123abc", "BAD_NUMBER");
    checkRefused(book, "1 < 2", "BAD_EXPRESSION");
    checkRefused(book, "1 > 2", "BAD_EXPRESSION");
    checkRefused(book, "1 +", "BAD_EXPRESSION");
    checkRefused(book, "(1", "BAD_EXPRESSION");
    checkRefused(book, "1)", "BAD_EXPRESSION");
    checkRefused(book, "()", "BAD_EXPRESSION");
    checkRefused(book, "1 2", "BAD_EXPRESSION");
    checkRefused(book, "index(1, 2)", "BAD_EXPRESSION");
    checkRefused(book, "index(1, 2, 3, 4)", "BAD_EXPRESSION");
    checkRefused(book, "@", "BAD_EXPRESSION");
    checkRefused(book, "@:1", "BAD_EXPRESSION");
    checkRefused(book, "@device", "BAD_EXPRESSION");
    checkRefused(book, "$", "BAD_EXPRESSION");
    checkRefused(book, "lib!", "BAD_EXPRESSION");
    checkRefused(book, "+", "BAD_EXPRESSION");
    checkRefused(book, "0x10 + $nope", "FACT_UNKNOWN");
    checkRefused(book, "nope+0x10", "MODULE_UNKNOWN");
    checkRefused(book, "@nowhere:0x10", "NOT_IN_MODULE");
    checkRefused(book, "0x10 - @device:0x1014", "NOT_IN_MODULE");
    checkRefused(book, "bias(0x10, 0x20)", "MIXED_UNITS");
    checkRefused(book, "bias(1, 2, 3)", "BAD_EXPRESSION");
}

void testAddressArithmetic() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    checkIsAddress(book, "@device:0x1014", "m", 0x14, "device");
    checkIsAddress(book, "m+0x14", "m", 0x14);
    checkIsAddress(book, "m + 0x14", "m", 0x14);
    checkIsAddress(book, "@device:m+0x14", "m", 0x14, "device");
    // An address moves by a number.
    checkIsAddress(book, "m+0x10 + 4", "m", 0x14);
    checkIsAddress(book, "m+0x14 - 4", "m", 0x10);
    checkIsAddress(book, "4 + m+0x10", "m", 0x14);
    // Two addresses of one module are a distance.
    checkNumber(book, "@device:m+0x14 - @device:m+0x10", 4);
    checkNumber(book, "m+0x14 - m+0x10", 4);
    // bash: printf '%x' $((0x20+3*8)) printed 38.
    // bash: printf '%x' $((0x20+3*8)) printed 38, for a number as for an address.
    checkIsAddress(book, "index(m+0x20, 3, 8)", "m", 0x38);
    checkNumber(book, "index(0x20, 3, 8)", 0x38);
    checkIsAddress(book, "index(m+0x20, 2 + 1, 4 + 4)", "m", 0x38);

    checkRefused(book, "0x10 - m+0x10", "MIXED_UNITS");
    checkRefused(book, "m+0x10 + m+0x14", "MIXED_UNITS");
    checkRefused(book, "m+0x10 * 2", "MIXED_UNITS");
    checkRefused(book, "m+0x10 / 2", "MIXED_UNITS");
    checkRefused(book, "m+0x10 & 0xff", "MIXED_UNITS");
    checkRefused(book, "m+0x10 << 2", "MIXED_UNITS");
    checkRefused(book, "-m+0x10", "MIXED_UNITS");
    checkRefused(book, "~m+0x10", "MIXED_UNITS");
    checkRefused(book, "index(m+0x20, m+0x4, 8)", "MIXED_UNITS");
    checkRefused(book, "index(m+0x20, 3, m+0x8)", "MIXED_UNITS");
    // Before the start of the module.
    checkRefused(book, "m+0x10 - 0x11", "BEFORE_MODULE");
    checkRefused(book, "@device:0x1010 - 0x11", "BEFORE_MODULE");
    // The other way round the distance is negative.
    checkRefused(book, "m+0x10 - m+0x14", "NEGATIVE_DISTANCE");
    checkRefused(book, "index(m+0x10, 1, 0xffffffffffffffff)", "OVERFLOW");
    // An offset past the span is still an address of the module; describe
    // says that a world has nothing there.
    checkIsAddress(book, "m+0x5000", "m", 0x5000);

    // Two modules: a distance across them means nothing.
    book.addModule(Json{{"world", "device"},
                        {"name", "libdemo_64.so"},
                        {"base", "0x7516275000"},
                        {"span", "0x2ab000"},
                        {"source", "test"}});
    checkRefused(book, "libdemo_64.so+0x10 - m+0x10", "MIXED_UNITS");
    book.addModule(Json{{"world", "file"},
                        {"name", "libdemo_64.so"},
                        {"base", "0x0"},
                        {"span", "0xf7000"},
                        {"source", "test"}});
    // The same module in two worlds: with both worlds named they are two
    // places; with one or none named they are one place.
    checkRefused(book, "@device:libdemo_64.so+0x10 - @file:libdemo_64.so+0x4", "MIXED_UNITS");
    // bash: printf '%x' $((0x10-0x4)) printed c.
    checkNumber(book, "@device:libdemo_64.so+0x10 - libdemo_64.so+0x4", 0xc);
    checkNumber(book, "libdemo_64.so+0x10 - libdemo_64.so+0x4", 0xc);
}

// --- the misreading of 2026-12-09: "/proc/self/status" recorded as "cat
// /proc/self/status".

void testAnchoredString() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    // The pointer the register held, four bytes into the longer string.
    const Json inside = readOrDie(book, "@device:0x1014", "cstring", 1);
    checkAt(inside, "value", "/proc/self/status");
    checkAt(inside, "length", "17");
    checkAt(inside, "cut", "false");
    checkAt(inside, "enclosing/value", "cat /proc/self/status");
    checkAt(inside, "enclosing/inside_offset", "0x4");
    checkAt(inside, "enclosing/start_found", "true");
    checkAt(inside, "enclosing/start/offset", "0x10");
    checkAt(inside, "enclosing/start/worlds/device/absolute", "0x1010");
    checkAt(inside, "address/offset", "0x14");
    checkAt(inside, "address/worlds/device/absolute", "0x1014");
    checkAt(inside, "bytes/world", "device");

    // At the start of the string nothing encloses it.
    const Json whole = readOrDie(book, "@device:0x1010", "cstring", 1);
    checkAt(whole, "value", "cat /proc/self/status");
    checkAt(whole, "length", "21");
    note(!whole.contains("enclosing"), "the string's start has no enclosing", whole.dump(), "no enclosing");
    // One byte in, the enclosing string is found.
    const Json one_in = readOrDie(book, "m+0x11", "cstring", 1);
    checkAt(one_in, "value", "at /proc/self/status");
    checkAt(one_in, "enclosing/inside_offset", "0x1");
    // At the NUL (0x10 + 21 bytes) the string is empty; the enclosing one
    // is still reported.
    const Json at_nul = readOrDie(book, "m+0x25", "cstring", 1);
    checkAt(at_nul, "value", "");
    checkAt(at_nul, "length", "0");
    checkAt(at_nul, "enclosing/value", "cat /proc/self/status");
    checkAt(at_nul, "enclosing/inside_offset", "0x15");
    // Past it all is zero: an empty string with nothing enclosing.
    const Json zero = readOrDie(book, "m+0x30", "cstring", 1);
    checkAt(zero, "value", "");
    note(!zero.contains("enclosing"), "zero bytes have no enclosing", zero.dump(), "no enclosing");

    // A string with no NUL before the bytes end is cut and said to be.
    auto long_bytes = std::make_shared<BufferSource>(0x5000, 0x100);
    std::fill_n(long_bytes->raw(), 0x100, static_cast<std::uint8_t>('A'));
    book.addInMemoryModule("device", "n", 0x5000, 0x100, "test", std::move(long_bytes));
    const Json cut = readOrDie(book, "@device:n+0", "cstring", 1);
    checkAt(cut, "cut", "true");
    checkAt(cut, "length", "256");

    // Where there are no bytes the read says so.
    note(book.read(evalOrDie(book, "m+0x5000"), "cstring", 1).error().code == "UNREADABLE",
         "a string past the module's bytes", "read", "UNREADABLE");
    note(book.read(evalOrDie(book, "m+0x1000"), "floats", 1).error().code == "BAD_ARGUMENT",
         "an unknown way of reading", "read", "BAD_ARGUMENT");
    note(book.read(Value{0x10, false, "", ""}, "u8", 1).error().code == "NOT_AN_ADDRESS",
         "a number is not read", "read", "NOT_AN_ADDRESS");
}

// --- what lies at an address

void testReads() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    BufferSource& bytes = *fixture.bytes;
    // Past the string (0x10 to 0x25), so that the two do not overlap.
    bytes.put(0x40, 0x12345678, 4);
    bytes.put(0x44, 0xdeadbeef, 4);
    bytes.put(0x48, 0x8877665544332211ull, 8);

    // printf of the bytes of 0x12345678: 78 56 34 12; printf '%d': 305419896.
    const Json u32 = readOrDie(book, "m+0x40", "u32", 2);
    checkAt(u32, "count", "2");
    checkAt(u32, "values/0/hex", "0x12345678");
    checkAt(u32, "values/0/offset", "0x40");
    checkAt(u32, "values/0/decimal", "305419896");
    checkAt(u32, "values/1/hex", "0xdeadbeef");
    checkAt(u32, "values/1/offset", "0x44");
    checkAt(u32, "truncated", "false");
    const Json u64 = readOrDie(book, "m+0x48", "u64", 1);
    checkAt(u64, "values/0/hex", "0x8877665544332211");
    const Json u16 = readOrDie(book, "m+0x40", "u16", 1);
    checkAt(u16, "values/0/hex", "0x5678");
    const Json u8 = readOrDie(book, "m+0x40", "u8", 3);
    checkAt(u8, "values/0/hex", "0x78");
    checkAt(u8, "values/1/hex", "0x56");
    checkAt(u8, "values/2/hex", "0x34");

    // Rows start at the offset asked for, not at an aligned one before it:
    // 20 bytes from +0x43 make a full row and four more (od printed the
    // rows of those very bytes).
    const Json rows = readOrDie(book, "m+0x43", "bytes", 20);
    checkAt(rows, "size", "20");
    checkAt(rows, "truncated", "false");
    note(rows.at("rows").size() == 2, "20 bytes from +0x43 are two rows", rows.at("rows").dump(), "2 rows");
    checkAt(rows, "rows/0/offset", "0x43");
    checkAt(rows, "rows/0/hex", "12 ef be ad de 11 22 33 44 55 66 77 88 00 00 00");
    checkAt(rows, "rows/1/offset", "0x53");
    checkAt(rows, "rows/1/hex", "00 00 00 00");
    // Fewer bytes than a row are shown as they are.
    const Json four = readOrDie(book, "m+0x40", "bytes", 4);
    checkAt(four, "rows/0/hex", "78 56 34 12");
    checkAt(four, "rows/0/ascii", "xV4\\x12");

    // Past the end of the bytes: what is there, and that it is less.
    // bash: printf '%x' $((0x3000-0x2ff0)) printed 10.
    const Json tail = readOrDie(book, "@device:0x2ff0", "bytes", 64);
    checkAt(tail, "size", "16");
    checkAt(tail, "truncated", "true");
    const Json past = readOrDie(book, "@device:0x2ff8", "u64", 4);
    checkAt(past, "count", "1");
    checkAt(past, "truncated", "true");
    // The end of the module is not inside it any more: an address there is
    // not one of the module's, and is refused as such.
    note(book.eval("@device:0x3000").error().code == "NOT_IN_MODULE", "0x3000 is past the module's span",
         "resolved", "NOT_IN_MODULE");
    checkRefused(book, "0x10 - m+0x10", "MIXED_UNITS");

    // Through the tool.
    const Json tool_default = call(book, "dd_read", Json{{"addr", "m+0x40"}, {"as", "u32"}});
    checkAt(tool_default, "count", "1");
    checkAt(call(book, "dd_read", Json{{"addr", "m+0x40"}, {"as", "bytes"}}), "size", "64");
    checkAt(call(book, "dd_read", Json{{"addr", "@device:0x1014"}, {"as", "cstring"}}), "value",
            "/proc/self/status");
    // A count that is not a number, a JSON number where the spelling is a
    // string, a missing "as": refused, each naming the field.
    const Outcome<Json> words = run(book, "dd_read", Json{{"addr", "m+0x40"}, {"as", "u8"}, {"count", "four"}});
    note(!words.ok() && words.error().code == "BAD_ARGUMENT", "dd_read count \"four\"",
         words.ok() ? "accepted" : words.error().message, "BAD_ARGUMENT");
    const Outcome<Json> json_number = run(book, "dd_read",
                                          Json{{"addr", "m+0x40"}, {"as", "u8"}, {"count", 4}});
    note(!json_number.ok() && json_number.error().code == "BAD_ARGUMENT", "dd_read count as a JSON number",
         json_number.ok() ? "accepted" : json_number.error().code, "BAD_ARGUMENT");
    const Outcome<Json> missing = run(book, "dd_read", Json{{"addr", "m+0x40"}});
    note(!missing.ok() && missing.error().code == "BAD_ARGUMENT" &&
             missing.error().message.find("'as'") != std::string::npos,
         "dd_read without as", missing.ok() ? "accepted" : missing.error().message, "BAD_ARGUMENT naming 'as'");
    const Outcome<Json> number_addr = run(book, "dd_read", Json{{"addr", "0x20"}, {"as", "u8"}});
    note(!number_addr.ok() && number_addr.error().code == "NOT_AN_ADDRESS", "dd_read of a number",
         number_addr.ok() ? "accepted" : number_addr.error().code, "NOT_AN_ADDRESS");
}

void testPointers() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    BufferSource& bytes = *fixture.bytes;
    bytes.put(0x40, 0x1010, 8);
    bytes.put(0x48, 0xb4000076088bf340ull, 8);
    // printf '%d' 0x1010 printed 4112.
    const Json into = readOrDie(book, "m+0x40", "pointer", 1);
    checkAt(into, "value", "0x1010");
    checkAt(into, "decimal", "4112");
    checkAt(into, "pointer_world", "device");
    checkAt(into, "points_to/module", "m");
    checkAt(into, "points_to/offset", "0x10");
    // A tagged heap pointer: reported as what it is, not resolved. python
    // printed the decimal.
    const Json heap = readOrDie(book, "m+0x48", "pointer", 1);
    checkAt(heap, "value", "0xb4000076088bf340");
    checkAt(heap, "decimal", "12970367433776558912");
    note(at(heap, "points_to").find("not inside any module") != std::string::npos,
         "a heap pointer is said to be outside every module", at(heap, "points_to"), "not inside any module");

    // A dump holds the pointers of the run it was taken in: the module says
    // which world those are addresses of.
    auto dump_bytes = std::make_shared<BufferSource>(0, 0x100);
    dump_bytes->put(0, 0x1010, 8);
    dump_bytes->put(8, 0x4098, 8);
    book.addInMemoryModule("image", "d", 0, 0x100, "test", std::move(dump_bytes), {}, "device", "");
    const Json dumped = readOrDie(book, "@image:d+0", "pointer", 1);
    checkAt(dumped, "pointer_world", "device");
    checkAt(dumped, "points_to/offset", "0x10");
    checkAt(dumped, "points_to/module", "m");
    // The device world reads the same dump through "reads".
    book.addModule(Json{{"world", "device"},
                        {"name", "d"},
                        {"base", "0x7516000000"},
                        {"span", "0x100"},
                        {"source", "test"},
                        {"reads", "image"}});
    const Json through = readOrDie(book, "@device:d+8", "pointer", 1);
    checkAt(through, "value", "0x4098");
    checkAt(through, "bytes/world", "image");
    checkAt(through, "pointer_world", "device");
    // Fewer than 8 bytes is not a pointer.
    note(book.read(evalOrDie(book, "@device:0x2ffc"), "pointer", 1).error().code == "UNREADABLE",
         "4 bytes are not a pointer", "read", "UNREADABLE");
}

// --- one place in every notation

void testWorlds() {
    AddressBook book;
    const Json added =
        result(book.addModule(Json{{"world", "device"},
                                  {"name", "libdemo_64.so"},
                                  {"base", "0x7516275000"},
                                  {"span", "0x2ab000"},
                                  {"source", "image.bin dump base (README)"}}),
               "addModule device");
    checkAt(added, "base", "0x7516275000");
    checkAt(added, "span", "0x2ab000");
    book.addModule(Json{{"world", "file"},
                        {"name", "libdemo_64.so"},
                        {"base", "0x0"},
                        {"span", "0xf7000"},
                        {"source", "maps_now.txt file bytes"}});
    book.addModule(Json{{"world", "image"},
                        {"name", "libdemo_64.so"},
                        {"base", "0x0"},
                        {"span", "0x2ab000"},
                        {"source", "image.bin"},
                        {"pointers", "device"}});

    // An absolute address of the run: which module, which offset.
    checkIsAddress(book, "@device:0x75164d6aec", "libdemo_64.so", 0x261aec, "device");
    // bash printed 261aec for the difference, 2497260 for the decimal of the
    // offset; printf '%d' 0x75164d6aec printed 502885346028.
    const Json place = describeOrDie(book, "@device:0x75164d6aec");
    checkAt(place, "module", "libdemo_64.so");
    checkAt(place, "offset", "0x261aec");
    checkAt(place, "offset_decimal", "2497260");
    checkAt(place, "world", "device");
    checkAt(place, "absolute", "0x75164d6aec");
    checkAt(place, "decimal", "502885346028");
    checkAt(place, "worlds/device/absolute", "0x75164d6aec");
    checkAt(place, "worlds/device/source", "image.bin dump base (README)");
    checkAt(place, "worlds/image/absolute", "0x261aec");
    // The file ends before it.
    note(place.at("worlds").at("file").contains("outside"), "the file does not reach 0x261aec",
         place.at("worlds").at("file").dump(), "outside");

    // The same offset in every world at once, with no world named.
    // bash: printf '%x' $((0x7516275000 + 0x165e8)) printed 751628b5e8.
    const Json every = describeOrDie(book, "libdemo_64.so+0x165e8");
    checkAt(every, "offset", "0x165e8");
    checkAt(every, "worlds/device/absolute", "0x751628b5e8");
    checkAt(every, "worlds/file/absolute", "0x165e8");
    note(!every.contains("world") && !every.contains("absolute"),
         "with no world named there is no single absolute", every.dump(), "no absolute");

    // Ranges name what a place is. bash: printf '%x' $((0x261c04+0x2a4)).
    const Json range = result(book.addRange(Json{{"name", "blob_A"},
                                                {"module", "libdemo_64.so"},
                                                {"start", "0x261c04"},
                                                {"size", "0x2a4"},
                                                {"source", "README: blob A"}}),
                                "addRange");
    checkAt(range, "end", "0x261ea8");
    // bash: printf '%x' $((0x261c04+0x2a4-1)) printed 261ea7.
    checkAt(describeOrDie(book, "libdemo_64.so+0x261c04"), "ranges/0", "blob_A");
    checkAt(describeOrDie(book, "libdemo_64.so+0x261ea7"), "ranges/0", "blob_A");
    note(describeOrDie(book, "libdemo_64.so+0x261ea8").at("ranges").empty(), "the end of a range is outside it",
         "inside", "outside");
    // A range of one world only.
    result(book.addRange(Json{{"name", "unpacked"},
                              {"module", "libdemo_64.so"},
                              {"start", "0xf7000"},
                              {"size", "0x18d000"},
                              {"source", "README"},
                              {"world", "device"}}),
           "addRange world");
    checkAt(describeOrDie(book, "@device:libdemo_64.so+0x100000"), "ranges/0", "unpacked");
    checkAt(describeOrDie(book, "@image:libdemo_64.so+0x100000"), "ranges", "[]");
    checkAt(describeOrDie(book, "libdemo_64.so+0x100000"), "ranges/0", "unpacked");

    // A source is repeated with every address, as its first clause cut to
    // 72 bytes. The full stop "。" is the three bytes e3 80 82, and other
    // characters contain those bytes too (一 is e4 b8 80, 节 is e8 8a 82):
    // looked for byte by byte, it is found inside them, and the clause ends
    // half way through a character, which cannot be written as JSON.
    {
        const auto shownOf = [](const std::string& source) {
            AddressBook own;
            result(own.addModule(Json{{"world", "w"},
                                      {"name", "n"},
                                      {"base", "0x0"},
                                      {"span", "0x10"},
                                      {"source", source}}),
                   "addModule");
            return describeOrDie(own, "n+0").at("worlds").at("w").at("source").get<std::string>();
        };
        // dump() refuses text that is not UTF-8 by throwing.
        const auto writable = [](const std::string& shown) {
            try {
                (void)Json(shown).dump();
                return true;
            } catch (const Json::exception&) {
                return false;
            }
        };
        // python printed each character's bytes: the comma "，" has index
        // 28 and lies at bytes 70..72, across the cut.
        const std::string across = shownOf(
            "映像加壳后解出来的代码区，真机 trace 不覆盖这一段，所以里面的原生函数只看得到入参和返回值。后半句不应出现在简写里。");
        note(across == "映像加壳后解出来的代码区，真机 trace 不覆盖这一段…", "a long source is cut at a character boundary",
             across, "映像加壳后解出来的代码区，真机 trace 不覆盖这一段…");
        note(writable(across), "the cut source is UTF-8", across, "valid UTF-8");
        // One byte further on, the cut falls right after the first byte of
        // a character: that byte must not stay behind on its own.
        const std::string after_lead = shownOf(
            "映像加壳后解出来的代码区，真机 trace 不覆盖这一段x所以里面的原生函数只看得到入参和返回值。后半句不应出现在简写里。");
        note(after_lead == "映像加壳后解出来的代码区，真机 trace 不覆盖这一段x…", "no character starts and is cut",
             after_lead, "映像加壳后解出来的代码区，真机 trace 不覆盖这一段x…");
        note(writable(after_lead), "that source is UTF-8", after_lead, "valid UTF-8");
        // 节 is e8 8a 82 and 《 is e3 80 8a: neither is the full stop.
        const std::string stops = shownOf("出自《README》第 3 节，hooks.txt 第 5 行。后半句");
        note(stops == "出自《README》第 3 节，hooks.txt 第 5 行…", "the full stop is the character, not one of its bytes",
             stops, "出自《README》第 3 节，hooks.txt 第 5 行…");
        const std::string whole = shownOf("hooks.txt:5");
        note(whole == "hooks.txt:5", "a source with no full stop is whole", whole, "hooks.txt:5");
        const std::string line = shownOf("第一行\n第二行");
        note(line == "第一行…", "a newline ends the clause", line, "第一行…");
    }
    // A name with two pluses in it (libstdc++.so): they belong to the name,
    // one plus before a number is the offset. 2026-12-09: the libstdc++.so
    // lines of fixups.txt were "no module named 'libstdc'".
    {
        AddressBook plus;
        plus.addInMemoryModule("device", "libstdc++.so", 0x75819cf000, 0x6000, "test",
                               std::make_shared<BufferSource>(0x75819cf000, 0x6000),
                               {{"_Znwm", {0x21f0, 4}}, {"__cxa_pure_virtual", {0x21d4, 4}}});
        checkIsAddress(plus, "@device:libstdc++.so+0x21d4", "libstdc++.so", 0x21d4, "device");
        checkIsAddress(plus, "@device:libstdc++.so!_Znwm", "libstdc++.so", 0x21f0, "device");
        // bash: printf '%x' $((0x21d4+4)) printed 21d8.
        checkIsAddress(plus, "@device:libstdc++.so+0x21d4+4", "libstdc++.so", 0x21d8, "device");
        // maps_now.txt line 2876 starts at 75819d1000: the second segment,
        // at file offset 00002000. printf '%x' $((0x75819cf000+0x2000)) printed 75819d1000.
        checkAt(describeOrDie(plus, "@device:libstdc++.so+0x2000"), "absolute", "0x75819d1000");
        checkRefused(plus, "libstdc.so+0x21d4", "MODULE_UNKNOWN");
        // A name and a number with no plus between them are one unknown name,
        // not a module and an offset.
        checkRefused(plus, "libstdc++0x21d4", "MODULE_UNKNOWN");
    }
    // Refusals carry what there is to choose from.
    const Outcome<Value> unknown = book.eval("libdemo+0x10");
    note(!unknown.ok() && unknown.error().code == "MODULE_UNKNOWN", "an unknown module", "answered",
         "MODULE_UNKNOWN");
    if (!unknown.ok()) {
        note(unknown.error().detail.at("similar").dump() == "[\"libdemo_64.so\"]", "similar names for libdemo_x",
             unknown.error().detail.at("similar").dump(), "[\"libdemo_64.so\"]");
        note(unknown.error().detail.at("known").at("modules").size() == 3, "the known modules are listed",
             unknown.error().detail.at("known").dump(), "3 modules");
    }
    const Outcome<Value> heap = book.eval("@device:0xb4000076088bf340");
    note(!heap.ok() && heap.error().code == "NOT_IN_MODULE", "a heap pointer", "answered", "NOT_IN_MODULE");
    if (!heap.ok()) {
        checkAt(heap.error().detail, "known/modules/0/name", "libdemo_64.so");
        note(heap.error().detail.at("meaning").get<std::string>().find("static image") != std::string::npos,
             "NOT_IN_MODULE says why reading a static image there would be a guess", heap.error().detail.dump(),
             "meaning");
    }
    checkRefused(book, "@emu:libdemo_64.so+0x10", "MODULE_UNKNOWN");
    // A number is not described as an address.
    note(book.describe(Value{0x10, false, "", ""}).error().code == "NOT_AN_ADDRESS", "describe a number",
         "described", "NOT_AN_ADDRESS");
    // The absolute address comes from the book as a number; describe() writes
    // it for reading. The last byte of the span is inside, the first beyond it
    // is in no module of the world: the file ends before 0x261aec.
    const Outcome<std::uint64_t> at = book.absolute(evalOrDie(book, "@device:0x75164d6aec"));
    note(at.ok() && at.value() == 0x75164d6aec, "absolute of a place of a world",
         at.ok() ? hexOf(at.value()) : at.error().code, "0x75164d6aec");
    const Outcome<std::uint64_t> last = book.absolute(evalOrDie(book, "@device:libdemo_64.so+0x2aafff"));
    note(last.ok() && last.value() == 0x7516275000 + 0x2aafff, "absolute of the last byte of the module",
         last.ok() ? hexOf(last.value()) : last.error().code, "0x7516520000 - 1");
    const Outcome<std::uint64_t> first_past = book.absolute(evalOrDie(book, "@device:libdemo_64.so+0x2ab000"));
    note(!first_past.ok() && first_past.error().code == "NOT_IN_MODULE", "absolute of the first byte beyond the module",
         first_past.ok() ? hexOf(first_past.value()) : first_past.error().code, "NOT_IN_MODULE");
    const Outcome<std::uint64_t> outside = book.absolute(evalOrDie(book, "@file:libdemo_64.so+0x261aec"));
    note(!outside.ok() && outside.error().code == "NOT_IN_MODULE",
         "absolute of a place beyond the span the module has in that world",
         outside.ok() ? hexOf(outside.value()) : outside.error().code, "NOT_IN_MODULE");
    if (!outside.ok()) {
        checkAt(outside.error().detail, "span", "0xf7000");
        checkAt(outside.error().detail, "world", "file");
    }
    note(book.absolute(Value{0x10, false, "", ""}).error().code == "NOT_AN_ADDRESS", "absolute of a number",
         "answered", "NOT_AN_ADDRESS");
    const Outcome<std::uint64_t> each = book.absolute(evalOrDie(book, "libdemo_64.so+0x165e8"));
    note(!each.ok() && each.error().code == "BAD_ARGUMENT", "absolute of an offset with no world named",
         each.ok() ? hexOf(each.value()) : each.error().code, "BAD_ARGUMENT");
    note(!describeOrDie(book, "@file:libdemo_64.so+0x261aec").contains("absolute"),
         "a place beyond the span is described without an absolute, as before", "an absolute", "none");
    // A module needs a base, a span and a source.
    note(book.addModule(Json{{"world", "x"}, {"name", "y"}, {"base", "0x1000"}, {"source", "t"}}).error().code ==
             "BAD_ARGUMENT",
         "a module without span or file", "added", "BAD_ARGUMENT");
    note(book.addModule(Json{{"world", "x"}, {"name", "y"}, {"base", "0x1000"}, {"span", "0x10"}}).error().code ==
             "BAD_ARGUMENT",
         "a module without source", "added", "BAD_ARGUMENT");
    note(book.addModule(Json{{"world", "x"},
                             {"name", "y"},
                             {"base", "0x1000"},
                             {"span", "0x10"},
                             {"source", "t"},
                             {"file_kind", "elf"}})
             .error()
             .code == "BAD_ARGUMENT",
         "a module whose bytes are of an unknown kind (no file)", "added", "BAD_ARGUMENT");
    note(book.addModule(Json{{"world", "x"},
                             {"name", "y"},
                             {"base", "0x1000"},
                             {"span", "0x10"},
                             {"source", "t"},
                             {"file", "/nonexistent/dir/lib.so"}})
             .error()
             .code == "FILE_UNREADABLE",
         "a module whose file is not there", "added", "FILE_UNREADABLE");
    note(book.addRange(Json{{"name", "r"}, {"module", "nope"}, {"start", "0"}, {"size", "0x10"}, {"source", "t"}})
             .error()
             .code == "MODULE_UNKNOWN",
         "a range in an unknown module", "added", "MODULE_UNKNOWN");
    note(book.addRange(Json{{"name", "r"},
                            {"module", "libdemo_64.so"},
                            {"start", "0"},
                            {"size", "0"},
                            {"source", "t"}})
             .error()
             .code == "BAD_ARGUMENT",
         "a range of size 0", "added", "BAD_ARGUMENT");
    // A field that may be left out is a string when it is given, "" being
    // left out too (the saved facts write it that way). Given as any other
    // kind, it is refused and named, not taken for one not given.
    const Json optional_module{{"world", "kinds"}, {"name", "m"}, {"base", "0x1000"}, {"span", "0x10"}, {"source", "t"}};
    const Json other_kinds = Json::array({
        Json{{"field", "file"}, {"given", Json()}},
        Json{{"field", "file_kind"}, {"given", Json::array()}},
        Json{{"field", "symbols_from"}, {"given", 5}},
        Json{{"field", "span"}, {"given", true}},
        Json{{"field", "reads"}, {"given", Json()}},
        Json{{"field", "pointers"}, {"given", Json::object()}},
    });
    for (const Json &wrong : other_kinds)
    {
        const std::string field = wrong.at("field").get<std::string>();
        Json fields = optional_module;
        fields[field] = wrong.at("given");
        const Outcome<Json> refused = book.addModule(fields);
        note(!refused.ok() && refused.error().code == "BAD_ARGUMENT" &&
                 refused.error().message.find("'" + field + "'") != std::string::npos &&
                 refused.error().message.find("it was given as") != std::string::npos,
             "a module whose '" + field + "' is given as another kind is refused",
             refused.ok() ? "added" : refused.error().code + " " + refused.error().message,
             "BAD_ARGUMENT naming the field and what it was given as");
    }
    note(book.modulesIn("kinds") == 0, "and none of them was stored", std::to_string(book.modulesIn("kinds")), "0");
    const size_t ranges_before = book.listFacts().at("ranges").size();
    const Outcome<Json> bad_world = book.addRange(Json{{"name", "r"},
                                                      {"module", "libdemo_64.so"},
                                                      {"start", "0"},
                                                      {"size", "0x10"},
                                                      {"source", "t"},
                                                      {"world", true}});
    note(!bad_world.ok() && bad_world.error().code == "BAD_ARGUMENT" &&
             bad_world.error().message.find("'world'") != std::string::npos,
         "a range whose 'world' is given as another kind is refused",
         bad_world.ok() ? "added" : bad_world.error().code + " " + bad_world.error().message,
         "BAD_ARGUMENT naming the field");
    note(book.listFacts().at("ranges").size() == ranges_before, "and it was not stored",
         std::to_string(book.listFacts().at("ranges").size()), std::to_string(ranges_before));
    const Outcome<Json> bad_fact_world = book.setFact(Json{{"name", "k"},
                                                           {"value", "0x10"},
                                                           {"source", "t"},
                                                           {"world", Json::array()}});
    note(!bad_fact_world.ok() && bad_fact_world.error().code == "BAD_ARGUMENT" &&
             bad_fact_world.error().message.find("'world'") != std::string::npos,
         "a fact whose 'world' is given as another kind is refused",
         bad_fact_world.ok() ? "added" : bad_fact_world.error().code + " " + bad_fact_world.error().message,
         "BAD_ARGUMENT naming the field");
    bool fact_stored = false;
    for (const Json &fact : book.listFacts().at("facts"))
    {
        fact_stored = fact_stored || fact.at("name") == "k";
    }
    note(!fact_stored, "and it was not stored", fact_stored ? "stored" : "not stored", "not stored");
    // "" is left out too: a range without a world is saved with "" there.
    AddressBook blank;
    (void)blank.addModule(Json{{"world", "w"}, {"name", "m"}, {"base", "0x1000"}, {"span", "0x10"}, {"source", "t"}});
    checkAt(result(blank.addRange(Json{{"name", "r"},
                                      {"module", "m"},
                                      {"start", "0"},
                                      {"size", "0x10"},
                                      {"source", "t"},
                                      {"world", ""}}),
                         "addRange with an empty world"),
            "name", "r");
    // A module of a kind the loader knows but that cannot be read is
    // refused with the loader's reason; a kind it does not know is refused
    // as such.
    const std::string text_file = writeTemp("not an elf at all", ".bin");
    note(book.addModule(Json{{"world", "x"},
                             {"name", "y"},
                             {"base", "0x1000"},
                             {"source", "t"},
                             {"file", text_file},
                             {"file_kind", "elf"}})
             .error()
             .code == "BAD_ARGUMENT",
         "a module whose bytes are of an unknown kind", "added", "BAD_ARGUMENT");
    note(book.addModule(Json{{"world", "x"},
                             {"name", "y"},
                             {"base", "0x1000"},
                             {"source", "t"},
                             {"file", text_file}})
             .error()
             .code == "NOT_ELF",
         "a module whose file is not an ELF", "added", "NOT_ELF");
    // A flat dump is its whole file.
    const std::string raw_file = writeTemp("\x11\x22\x33\x44text in a dump", ".bin");
    const Json raw = result(book.addModule(Json{{"world", "dump"},
                                               {"name", "d"},
                                               {"base", "0x0"},
                                               {"source", "t"},
                                               {"file", raw_file},
                                               {"file_kind", "raw"}}),
                             "addModule raw");
    checkAt(raw, "span", "0x12");
    checkAt(raw, "bytes", "raw " + raw_file);
    checkAt(readOrDie(book, "@dump:d+0x4", "cstring", 1), "value", "text in a dump");
    checkAt(readOrDie(book, "@dump:d+0", "u32", 1), "values/0/hex", "0x44332211");
    // The file is the module at address 0, and nowhere else: with a base other
    // than 0 the module's span would name addresses where no byte of the file
    // lies. Such a module is refused, and nothing is stored.
    const Outcome<Json> shifted = book.addModule(Json{{"world", "dump"},
                                                     {"name", "shifted"},
                                                     {"base", "0x1000"},
                                                     {"source", "t"},
                                                     {"file", raw_file},
                                                     {"file_kind", "raw"}});
    note(!shifted.ok() && shifted.error().code == "BAD_ARGUMENT" &&
             shifted.error().message.find("'base'") != std::string::npos,
         "a raw file with a base other than 0 is refused",
         shifted.ok() ? "added" : shifted.error().code + " " + shifted.error().message, "BAD_ARGUMENT naming 'base'");
    note(book.modulesIn("dump") == 1, "and nothing was stored", std::to_string(book.modulesIn("dump")), "1");
    // The same module of the same world with other numbers is not replaced
    // unless it is said so; said so, the answer says what it replaced.
    const Json again{{"world", "image"},
                     {"name", "libdemo_64.so"},
                     {"base", "0x0"},
                     {"span", "0x300000"},
                     {"source", "again"}};
    note(book.addModule(again).error().code == "MODULE_EXISTS", "the same module with another span is not replaced",
         "replaced", "MODULE_EXISTS");
    note(describeOrDie(book, "@image:libdemo_64.so+0x2fffff").at("worlds").at("image").contains("outside"),
         "and the module is the one it was", "0x2fffff is inside", "outside");
    Json saying = again;
    saying["replace"] = true;
    const Json replaced = result(book.addModule(saying), "replace");
    checkAt(replaced, "replaced/source", "image.bin");
    checkAt(replaced, "replaced/span", "0x2ab000");
    checkAt(describeOrDie(book, "@image:libdemo_64.so+0x2fffff"), "worlds/image/absolute", "0x2fffff");
    note(book.listFacts().at("modules").size() == 4, "replacing adds no module",
         std::to_string(book.listFacts().at("modules").size()), "4 modules");
}

// --- a file and a dump both hold the module

void testTwoSources() {
    // The file holds [0, 0x380), the dump [0, 0x400); they differ at 0x300.
    auto file_bytes = std::make_shared<BufferSource>(0, 0x380);
    auto dump_bytes = std::make_shared<BufferSource>(0, 0x400);
    file_bytes->put(0x300, "file");
    dump_bytes->put(0x300, "dump");
    AddressBook book;
    book.addInMemoryModule("file", "libx", 0, 0x380, "the file", std::move(file_bytes));
    book.addInMemoryModule("image", "libx", 0, 0x400, "the dump", std::move(dump_bytes));

    // Where they hold the same bytes the read answers and names both.
    const Json same = readOrDie(book, "libx+0x10", "bytes", 4);
    checkAt(same, "bytes/world", "file");
    checkAt(same, "bytes/also_holds/0/world", "image");
    // Where they differ nothing is picked. od: "file" is 66 69 6c 65,
    // "dump" is 64 75 6d 70.
    const Outcome<Json> differ = book.read(evalOrDie(book, "libx+0x300"), "bytes", 8);
    note(!differ.ok() && differ.error().code == "AMBIGUOUS_SOURCE", "a place that differs", "answered",
         "AMBIGUOUS_SOURCE");
    if (!differ.ok()) {
        checkAt(differ.error().detail, "worlds/file/bytes", "66 69 6c 65 00 00 00 00");
        checkAt(differ.error().detail, "worlds/image/bytes", "64 75 6d 70 00 00 00 00");
        note(differ.error().message.find("name the world") != std::string::npos, "the refusal says what to do",
             differ.error().message, "name the world");
    }
    // Naming the world reads that one. "dump" as a little-endian u32 is
    // 0x706d7564 (awk over od's bytes).
    const Json dump = readOrDie(book, "@image:libx+0x300", "u32", 1);
    checkAt(dump, "values/0/hex", "0x706d7564");
    checkAt(dump, "bytes/world", "image");
    const Json file = readOrDie(book, "@file:libx+0x300", "cstring", 1);
    checkAt(file, "value", "file");
    checkAt(file, "bytes/world", "file");
    // A string is compared up to its NUL: what follows is other data.
    auto tail_a = std::make_shared<BufferSource>(0, 0x40);
    auto tail_b = std::make_shared<BufferSource>(0, 0x40);
    tail_a->put(0x20, "same");
    tail_b->put(0x20, "same");
    tail_b->put(0x26, "Z");
    AddressBook strings;
    strings.addInMemoryModule("file", "liby", 0, 0x40, "a", std::move(tail_a));
    strings.addInMemoryModule("image", "liby", 0, 0x40, "b", std::move(tail_b));
    checkAt(readOrDie(strings, "liby+0x20", "cstring", 1), "value", "same");
    note(strings.read(evalOrDie(strings, "liby+0x20"), "bytes", 8).error().code == "AMBIGUOUS_SOURCE",
         "bytes past the NUL differ", "agreed", "AMBIGUOUS_SOURCE");
    // A pointer is an address of one world.
    const Outcome<Json> pointer = book.read(evalOrDie(book, "libx+0x10"), "pointer", 1);
    note(!pointer.ok() && pointer.error().code == "AMBIGUOUS_SOURCE", "a pointer without a world", "answered",
         "AMBIGUOUS_SOURCE");
    if (!pointer.ok()) {
        note(pointer.error().detail.at("worlds").size() == 2, "both worlds are named",
             pointer.error().detail.dump(), "2 worlds");
    }
    checkAt(readOrDie(book, "@file:libx+0x10", "pointer", 1), "pointer_world", "file");

    // describe shows both versions instead of one.
    const Json two = describeOrDie(book, "libx+0x300");
    checkAt(two, "hint/same", "false");
    note(two.at("hint").at("worlds").at("file").at("first_bytes") !=
             two.at("hint").at("worlds").at("image").at("first_bytes"),
         "the two versions are shown", two.at("hint").dump(), "different first_bytes");
    checkAt(describeOrDie(book, "libx+0x10"), "hint/same", "true");
    checkAt(describeOrDie(book, "@file:libx+0x10"), "hint/source", "memory 0x0+0x380");
    checkAt(describeOrDie(book, "@file:libx+0x20"), "hint/first_bytes", "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00");
    checkAt(describeOrDie(book, "@file:libx+0x300"), "hint/cstring", "file");

    // Where the file ends and the dump goes on, the dump answers and is
    // named as the one that did.
    const Json beyond = readOrDie(book, "libx+0x3c0", "u8", 1);
    checkAt(beyond, "values/0/hex", "0x0");
    checkAt(beyond, "bytes/world", "image");
    checkAt(beyond, "bytes/also_holds", "<missing also_holds>");
    const Outcome<Json> past = book.read(evalOrDie(book, "libx+0x500"), "u8", 1);
    note(!past.ok() && past.error().code == "UNREADABLE", "past both", past.ok() ? "read" : past.error().code,
         "UNREADABLE");

    // No world holds bytes for the module.
    AddressBook bare;
    bare.addModule(Json{{"world", "device"}, {"name", "x"}, {"base", "0x1000"}, {"span", "0x10"}, {"source", "t"}});
    const Outcome<Json> none = bare.read(evalOrDie(bare, "x+0"), "u8", 1);
    note(!none.ok() && none.error().code == "NO_BYTES", "a module without bytes", "answered", "NO_BYTES");
    if (!none.ok()) {
        checkAt(none.error().detail, "modules/0/bytes", "");
    }
    // A module reads the world its "reads" names.
    bare.addModule(Json{{"world", "device"},
                        {"name", "liby"},
                        {"base", "0x2000"},
                        {"span", "0x40"},
                        {"source", "t"},
                        {"reads", "file"}});
    bare.addInMemoryModule("file", "liby", 0, 0x40, "f", std::make_shared<BufferSource>(0, 0x40));
    checkAt(readOrDie(bare, "@device:liby+0x10", "u8", 1), "bytes/world", "file");
    checkAt(describeOrDie(bare, "@device:liby+0x10"), "hint/source", "memory 0x0+0x40");
    note(bare.read(evalOrDie(bare, "liby+0x10"), "u8", 1).ok(), "with no world named the one source is used",
         "refused", "read");
}

// --- facts

void testFacts() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    // A fact without a source is not stored.
    const Outcome<Json> unsourced = book.setFact(Json{{"name", "bridge"}, {"value", "m+0x10"}});
    note(!unsourced.ok() && unsourced.error().code == "BAD_ARGUMENT", "a fact without a source", "stored",
         "BAD_ARGUMENT");
    const Json stored = result(book.setFact(Json{{"name", "bridge"},
                                                {"value", "@device:m+0x10"},
                                                {"source", "README: entry"}}),
                                "setFact");
    checkAt(stored, "name", "bridge");
    checkAt(stored, "source", "README: entry");
    checkAt(stored, "offset", "0x10");
    checkAt(stored, "world", "device");
    checkIsAddress(book, "$bridge", "m", 0x10, "device");
    checkIsAddress(book, "$bridge + 4", "m", 0x14, "device");
    checkNumber(book, "$bridge - m+0xc", 4);
    checkNumber(book, "index($bridge, 2, 8) - $bridge", 16);
    // A fact with no world named stays that way.
    result(book.setFact(Json{{"name", "string"}, {"value", "m+0x10"}, {"source", "README"}}), "setFact no world");
    checkIsAddress(book, "$string", "m", 0x10);
    checkIsAddress(book, "@device:$string", "m", 0x10, "device");

    // printf '%x' 10000 printed 2710.
    const Json count = result(book.setFact(Json{{"name", "dispatch_limit"}, {"value", "10000"}, {"source", "trace"}}),
                               "setFact number");
    checkAt(count, "value", "0x2710");
    checkAt(count, "decimal", "10000");
    checkNumber(book, "$dispatch_limit", 10000);
    checkAt(result(book.describeFact("dispatch_limit"), "describeFact"), "value", "0x2710");
    checkAt(result(book.describeFact("bridge"), "describeFact bridge"), "source", "README: entry");
    // A fact is replaced by one of the same name.
    result(book.setFact(Json{{"name", "dispatch_limit"}, {"value", "0x14"}, {"source", "trace hit2"}}), "replace");
    checkNumber(book, "$dispatch_limit", 0x14);

    // An unknown fact is refused with the ones there are.
    const Outcome<Json> no_fact = book.describeFact("bridg");
    note(!no_fact.ok() && no_fact.error().code == "FACT_UNKNOWN", "an unknown fact", "answered", "FACT_UNKNOWN");
    const Outcome<Value> no_fact_value = book.eval("$bridg");
    note(!no_fact_value.ok() && no_fact_value.error().code == "FACT_UNKNOWN" &&
             no_fact_value.error().detail.at("similar").dump() == "[\"bridge\"]",
         "an unknown fact names the similar ones", "answered", "FACT_UNKNOWN with bridge");
    // A fact whose value does not evaluate is not stored.
    const Outcome<Json> bad = book.setFact(Json{{"name", "bad"}, {"value", "m+0x10 + 1 + nope"}, {"source", "t"}});
    note(!bad.ok() && bad.error().code == "BAD_VALUE" && book.listFacts().at("facts").size() == 3,
         "a fact with a value that does not evaluate",
         bad.ok() ? "stored" : bad.error().code + ", facts " + std::to_string(book.listFacts().at("facts").size()),
         "BAD_VALUE, 3 facts");

    // Saved and loaded back into another book.
    const Json saved = book.listFacts();
    checkAt(saved, "modules/0/name", "m");
    note(!saved.at("modules").at(0).contains("file_kind"), "an in-memory module has no file kind",
         saved.at("modules").at(0).dump(), "no file_kind");
    checkAt(saved, "facts/0/name", "bridge");
    checkAt(saved, "facts/0/value", "@device:m+0x10");
    checkAt(saved, "facts/1/value", "0x14");
    checkAt(saved, "facts/2/value", "m+0x10");
    AddressBook loaded;
    const Json round = result(loaded.loadFile(writeTemp(saved.dump(), ".json")), "loadFile");
    checkAt(round, "modules", "1");
    checkAt(round, "facts", "3");
    checkIsAddress(loaded, "$bridge", "m", 0x10, "device");
    checkIsAddress(loaded, "$string", "m", 0x10);
    // But the loaded module has no bytes: those were in memory.
    note(loaded.read(evalOrDie(loaded, "$bridge"), "u8", 1).error().code == "NO_BYTES",
         "an in-memory module does not carry its bytes through a file", "read", "NO_BYTES");

    // A file with a wrong entry names the entry and loads nothing.
    const std::string broken = R"({"modules":[{"world":"w","name":"n","base":"0x0","span":"0x10","source":"t"}],
        "facts":[{"name":"a","value":"0x1","source":"t"},{"name":"b","value":"0x2"}]})";
    AddressBook half;
    const Outcome<Json> refused = half.loadFile(writeTemp(broken, ".json"));
    note(!refused.ok() && refused.error().code == "BAD_ARGUMENT" &&
             refused.error().message.find("'facts'[1]") != std::string::npos,
         "a wrong entry is named", refused.ok() ? "loaded" : refused.error().message, "'facts'[1]");
    note(half.listFacts().at("modules").empty() && half.listFacts().at("facts").empty(),
         "a refused file loads nothing", half.listFacts().dump(), "nothing");
    // A file whose later entry names an earlier wrong one is refused as a whole.
    const std::string dangling = R"({"facts":[{"name":"a","value":"$missing","source":"t"}]})";
    const Outcome<Json> no_dangling = half.loadFile(writeTemp(dangling, ".json"));
    note(!no_dangling.ok() && no_dangling.error().code == "BAD_VALUE" && half.listFacts().at("facts").empty(),
         "a fact naming one that is not there", "loaded", "BAD_VALUE, nothing loaded");
    const Outcome<Json> not_json = half.loadFile(writeTemp("{nope", ".json"));
    note(!not_json.ok() && not_json.error().code == "BAD_JSON", "not JSON", "loaded", "BAD_JSON");
    const Outcome<Json> not_object = half.loadFile(writeTemp("[1]", ".json"));
    note(!not_object.ok() && not_object.error().code == "BAD_JSON", "not an object", "loaded", "BAD_JSON");
    const Outcome<Json> not_sections = half.loadFile(writeTemp(R"({"modules":{}})", ".json"));
    note(!not_sections.ok() && not_sections.error().code == "BAD_JSON", "a section that is not an array", "loaded",
         "BAD_JSON");
    const Outcome<Json> missing_file = half.loadFile("/nonexistent/facts.json");
    note(!missing_file.ok() && missing_file.error().code == "FILE_UNREADABLE", "no file", "loaded",
         "FILE_UNREADABLE");

    // One module of a name in a world. There with the same numbers: it stays
    // as it is, and the answer says so. There with other numbers: it is not
    // replaced behind the caller's back. 2026-12-09: a maps of another run
    // would have moved every pointer that was checked against it, silently.
    {
        const Json first = result(book.addModule(Json{{"world", "run1"},
                                                    {"name", "libc.so"},
                                                    {"base", "0x7847641000"},
                                                    {"span", "0xf8000"},
                                                    {"source", "maps_now.txt:4810"}}),
                                   "first");
        note(!first.contains("already_there") && !first.contains("replaced"), "a module is added the first time",
             first.dump(), "added");
        const Json again = result(book.addModule(Json{{"world", "run1"},
                                                     {"name", "libc.so"},
                                                     {"base", "0x7847641000"},
                                                     {"span", "0xf8000"},
                                                     {"source", "the same maps again"}}),
                                  "the same numbers again");
        checkAt(again, "already_there", "true");
        checkAt(again, "source", "maps_now.txt:4810");
        const Json other{{"world", "run1"},
                         {"name", "libc.so"},
                         {"base", "0x7123400000"},
                         {"span", "0xf8000"},
                         {"source", "maps of another run"}};
        const Outcome<Json> moved = book.addModule(other);
        note(!moved.ok() && moved.error().code == "MODULE_EXISTS", "other numbers for a module the world has",
             moved.ok() ? "replaced" : moved.error().code, "MODULE_EXISTS");
        if (!moved.ok()) {
            checkAt(moved.error().detail, "there/base", "0x7847641000");
            checkAt(moved.error().detail, "there/source", "maps_now.txt:4810");
            checkAt(moved.error().detail, "given/base", "0x7123400000");
        }
        checkIsAddress(book, "@run1:libc.so", "libc.so", 0, "run1");
        // bash: printf '%x' $((0x7847641000+0x1000)) printed 7847642000.
        checkAt(describeOrDie(book, "@run1:libc.so+0x1000"), "absolute", "0x7847642000");
        Json replacing = other;
        replacing["replace"] = true;
        const Json replaced = result(book.addModule(replacing), "replace");
        checkAt(replaced, "base", "0x7123400000");
        checkAt(replaced, "replaced/base", "0x7847641000");
        checkAt(replaced, "replaced/source", "maps_now.txt:4810");
        // bash: printf '%x' $((0x7123400000+0x1000)) printed 7123401000.
        checkAt(describeOrDie(book, "@run1:libc.so+0x1000"), "absolute", "0x7123401000");
        // "replace" is true or false, nothing else.
        Json spelled = other;
        spelled["replace"] = "yes";
        const Outcome<Json> neither = book.addModule(spelled);
        note(!neither.ok() && neither.error().code == "BAD_ARGUMENT", "\"replace\" is true or false",
             neither.ok() ? "replaced" : neither.error().code, "BAD_ARGUMENT");
        size_t libcs = 0;
        const Json after_all = book.listFacts();
        for (const Json& module : after_all.at("modules")) {
            libcs += module.at("name") == "libc.so" ? 1 : 0;
        }
        note(libcs == 1, "one module of a name in a world after all that", std::to_string(libcs), "1");
        // A facts file that maps one module twice, at two bases, is not loaded.
        AddressBook two;
        const Outcome<Json> conflicting = two.loadFile(writeTemp(
            R"({"modules":[{"world":"w","name":"n","base":"0x1000","span":"0x10","source":"a"},)"
            R"({"world":"w","name":"n","base":"0x2000","span":"0x10","source":"b"}]})",
            ".json"));
        note(!conflicting.ok() && conflicting.error().code == "MODULE_EXISTS" && two.listFacts().at("modules").empty(),
             "a facts file that maps one module twice", "loaded", "MODULE_EXISTS, nothing loaded");
    }
}

// --- a library's base from a pointer it printed

void testBias() {
    AddressBook book;
    book.addInMemoryModule("file", "libc.so", 0, 0x100000, "test", std::make_shared<BufferSource>(0, 0x100000),
                           {{"strcpy", {0x59180, 0}}, {"fputs", {0x58a40, 0x40}}, {"puts", {0x59380, 0x20}}});
    // A symbol's value is the same in every world the file is mapped in:
    // with no world named, the place is in all of them.
    checkIsAddress(book, "libc.so!strcpy", "libc.so", 0x59180);
    checkIsAddress(book, "@file:libc.so!fputs", "libc.so", 0x58a40, "file");
    // A world that has not the module says so, for a symbol as for an offset.
    checkRefused(book, "@device:libc.so!fputs", "MODULE_UNKNOWN");
    // bash: printf '%x' $((0x58a40+0x10)) printed 58a50.
    checkIsAddress(book, "libc.so!fputs+0x10", "libc.so", 0x58a50);
    // fixups.txt: 0x784769a180 is libc.so+0x59180 strcpy; bash printed
    // 7847641000 for the difference, which is maps_now.txt:4810.
    checkNumber(book, "bias(0x784769a180, libc.so!strcpy)", 0x7847641000);
    checkNumber(book, "bias(0x784769a180, @file:libc.so!strcpy)", 0x7847641000);
    // A module's base is its offset 0.
    checkNumber(book, "bias(0x784769a180, libc.so)", 0x784769a180);
    checkRefused(book, "bias(0x1000, libc.so!strcpy)", "NEGATIVE");
    checkRefused(book, "bias(libc.so!strcpy, 0x10)", "MIXED_UNITS");
    // An unknown symbol is refused with the similar ones.
    const Outcome<Value> no_symbol = book.eval("libc.so!str");
    note(!no_symbol.ok() && no_symbol.error().code == "SYMBOL_UNKNOWN" &&
             no_symbol.error().detail.at("similar").dump() == "[\"strcpy\"]",
         "an unknown symbol", "answered", "SYMBOL_UNKNOWN with strcpy");
    checkRefused(book, "nope!strcpy", "MODULE_UNKNOWN");

    // describe names the symbol holding the place, and where the table is.
    const Json inside = describeOrDie(book, "libc.so!fputs+0x10");
    checkAt(inside, "worlds/file/symbol", "fputs");
    checkAt(inside, "worlds/file/symbol_offset", "0x10");
    checkAt(inside, "worlds/file/symbol_from", "file");
    // bash: printf '%x' $((0x58a40+0x40)) printed 58a80: past the end.
    note(!describeOrDie(book, "libc.so!fputs+0x40").at("worlds").at("file").contains("symbol"),
         "past a symbol's size no symbol is named", "in a symbol", "in none");
    // A symbol without a size holds its address alone: one past it is in no symbol.
    note(!describeOrDie(book, "libc.so!strcpy+1").at("worlds").at("file").contains("symbol"),
         "one past a symbol of no size is not said to be in a symbol", "in a symbol", "in none");
    // The symbol table of one module of a name serves the others.
    book.addModule(Json{{"world", "device"},
                        {"name", "libc.so"},
                        {"base", "0x7847641000"},
                        {"span", "0x100000"},
                        {"source", "fixups.txt"},
                        {"reads", "file"}});
    // bash: printf '%x' $((0x7847641000+0x58a50)) printed 7847699a50.
    checkAt(describeOrDie(book, "@device:libc.so!fputs+0x10"), "absolute", "0x7847699a50");
    checkIsAddress(book, "@device:libc.so!fputs", "libc.so", 0x58a40, "device");
    checkAt(describeOrDie(book, "@device:libc.so!fputs+0x10"), "worlds/device/symbol", "fputs");
    checkAt(describeOrDie(book, "@device:libc.so!fputs+0x10"), "worlds/device/symbol_from", "file");
    checkAt(readOrDie(book, "@device:libc.so!fputs+0x10", "u8", 1), "bytes/world", "file");

    // An IFUNC's value is the resolver's address; a pointer to it at run
    // time is one of its implementations, and no base comes out of the two.
    // __strcpy_chk is another function whose name holds "strcpy".
    book.addInMemoryModule("file", "libif.so", 0, 0x1000, "test", std::make_shared<BufferSource>(0, 0x1000),
                           {{"strcpy", {0x500, 0}}, {"__strcpy_aarch64", {0x900, 0x20}}, {"memset", {0x600, 0}},
                            {"__strcpy_chk", {0xa00, 0x30}}},
                           "", "", {"strcpy"});
    checkRefused(book, "bias(0x10900, libif.so!strcpy)", "BIAS_IFUNC");
    const Outcome<Value> ifunc = book.eval("bias(0x10900, libif.so!strcpy)");
    if (!ifunc.ok()) {
        checkAt(ifunc.error().detail, "symbol", "strcpy");
        // The resolver's address is the symbol's value.
        checkAt(ifunc.error().detail, "resolver", "0x500");
        checkAt(ifunc.error().detail, "pointer", "0x10900");
        // Nothing is guessed about which implementation the pointer is:
        // symbols whose names hold the IFUNC's name are not that.
        note(!ifunc.error().detail.contains("implementations"), "no implementation is guessed from names",
             ifunc.error().detail.dump(), "no implementations");
    }
    // The implementation is named by an address whose source says where
    // the name is from (the resolver's code); the base comes out of it.
    checkNumber(book, "bias(0x10900, libif.so!__strcpy_aarch64)", 0x10000);
    // A symbol that is no IFUNC gives the base as before.
    checkNumber(book, "bias(0x10600, libif.so!memset)", 0x10000);
    // describe says of an IFUNC that its value is the resolver's address.
    note(describeOrDie(book, "libif.so!strcpy").at("worlds").at("file").contains("ifunc"), "an IFUNC is marked as one",
         "unmarked", "marked");
    note(!describeOrDie(book, "libif.so!__strcpy_aarch64").at("worlds").at("file").contains("ifunc"),
         "an ordinary function is not marked as an IFUNC", "marked", "unmarked");
}

// --- modules out of a maps

const char* const kMaps =
    "111000-112000 r-xp 00000000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n"
    "112000-113000 ---p 00000000 00:00 0 \n"
    "113000-114000 rw-p 00001000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n"
    "114000-118000 r-xp 00000000 00:00 0   [anon:.bss]\n"
    "118000-119000 r--p 00000000 fe:37 2   /apex/com.android.runtime/lib64/bionic/libc.so\n"
    "119000-11a000 r--p 00000000 fe:37 3   /system/lib64/libx.so\n"
    "11a000-11b000 r--p 00000000 fe:37 3   /system/lib64/libx.so\n"
    "\n"
    "222000-223000 r--p 00000000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n";

Json worlds(const char* maps, const Json& only) {
    return Json{{"world", "device"}, {"maps", maps}, {"only", only}, {"instance", "test run"}, {"source", "pasted"}};
}

void testMaps() {
    // Without the last two lines: one libdemo, one libx.
    const std::string single(kMaps, std::string(kMaps).find("222000"));
    AddressBook book;
    const Json added = result(duckemu::mcp::importMaps(book, worlds(single.c_str(), Json::array({"libdemo_64.so", "libx.so"}))),
                              "importMaps");
    checkAt(added, "modules/0/name", "libdemo_64.so");
    checkAt(added, "modules/0/path", "/data/app/x/lib/arm64/libdemo_64.so");
    // bash: 0x111000, 0x118000-0x111000, 0x114000-0x111000, 0x118000-0x114000.
    checkAt(added, "modules/0/base", "0x111000");
    checkAt(added, "modules/0/span", "0x7000");
    checkAt(added, "modules/0/file_bytes", "0x3000");
    checkAt(added, "modules/0/bss_bytes", "0x4000");
    checkAt(added, "modules/0/lines", "3");
    checkAt(added, "modules/0/source", "pasted:1-4 (3 lines; instance test run)");
    checkAt(added, "modules/1/name", "libx.so");
    checkAt(added, "modules/1/base", "0x119000");
    checkAt(added, "modules/1/span", "0x2000");
    checkAt(added, "modules/1/bss_bytes", "0x0");
    // The gap and the module not asked for: two other lines.
    checkAt(added, "other_lines", "2");
    checkAt(added, "instance", "test run");
    checkIsAddress(book, "@device:0x111000", "libdemo_64.so", 0, "device");
    checkIsAddress(book, "@device:0x117fff", "libdemo_64.so", 0x6fff, "device");
    checkRefused(book, "@device:0x118000", "NOT_IN_MODULE");
    checkAt(describeOrDie(book, "libdemo_64.so+0x4000"), "worlds/device/absolute", "0x115000");

    // The same library mapped a second time, and a name that is not there
    // ("libx" is not a module's name; libx.so is): refused together, and
    // nothing added.
    AddressBook twice;
    const Outcome<Json> clash =
        duckemu::mcp::importMaps(twice, worlds(kMaps, Json::array({"libdemo_64.so", "libx"})));
    note(!clash.ok() && clash.error().code == "NOT_IN_MAPS", "a library mapped twice and one that is not there",
         clash.ok() ? "added" : clash.error().code, "NOT_IN_MAPS");
    if (!clash.ok()) {
        checkAt(clash.error().detail, "ambiguous/0/name", "libdemo_64.so");
        checkAt(clash.error().detail, "ambiguous/0/paths/1/base", "0x222000");
        checkAt(clash.error().detail, "missing/0/name", "libx");
        checkAt(clash.error().detail, "missing/0/similar/0", "libx.so");
    }
    note(twice.listFacts().at("modules").empty(), "a refused import adds nothing", "added", "nothing");
    // The lines after a gap belong to the mapping they follow: libx is two
    // lines of one module.
    AddressBook libx;
    const Json second = result(duckemu::mcp::importMaps(libx, worlds(kMaps, Json::array({"libx.so"}))), "libx");
    checkAt(second, "modules/0/lines", "2");

    // Two libraries with one name (the device's maps holds
    // /apex/com.android.vndk.v31/lib64/libz.so and /system/lib64/libz.so):
    // by name neither is added, by the end of the path one is. 0x11c000 and
    // 0x1000 = 0x11d000 - 0x11c000 are the lines' own numbers.
    const std::string twice_named =
        "11b000-11c000 r--p 00000000 fe:37 4   /apex/com.android.vndk.v31/lib64/libz.so\n"
        "11c000-11d000 r--p 00000000 fe:37 5   /system/lib64/libz.so\n"
        "11d000-11e000 r-xp 00000000 fe:37 6   /system/lib64/libx.so\n";
    AddressBook two_z;
    const Outcome<Json> by_name =
        duckemu::mcp::importMaps(two_z, worlds(twice_named.c_str(), Json::array({"libz.so", "libx.so"})));
    note(!by_name.ok() && by_name.error().code == "NOT_IN_MAPS", "two libraries with one name are not one module",
         by_name.ok() ? "added" : by_name.error().code, "NOT_IN_MAPS");
    if (!by_name.ok()) {
        checkAt(by_name.error().detail, "ambiguous/0/name", "libz.so");
        checkAt(by_name.error().detail, "ambiguous/0/paths/0/path", "/apex/com.android.vndk.v31/lib64/libz.so");
        checkAt(by_name.error().detail, "ambiguous/0/paths/1/base", "0x11c000");
        note(by_name.error().detail.at("missing").empty(), "the library that is there once is not missing",
             by_name.error().detail.at("missing").dump(), "[]");
        // What to write in 'only' for each of the two.
        checkAt(by_name.error().detail, "ambiguous/0/only/0", "/apex/com.android.vndk.v31/lib64/libz.so");
        checkAt(by_name.error().detail, "ambiguous/0/only/1", "/system/lib64/libz.so");
        note(by_name.error().detail.at("hint").get<std::string>().find("\"only\"") != std::string::npos,
             "the hint points at the spellings", by_name.error().detail.at("hint").dump(), "...\"only\"...");
    }
    note(two_z.listFacts().at("modules").empty(), "the refused import adds nothing", "added", "nothing");
    AddressBook one_z;
    const Json by_path = result(duckemu::mcp::importMaps(one_z,
                                     worlds(twice_named.c_str(), Json::array({"/system/lib64/libz.so", "libx.so"}))),
                                 "libz by path");
    checkAt(by_path, "modules/0/name", "libz.so");
    checkAt(by_path, "modules/0/base", "0x11c000");
    checkAt(by_path, "modules/0/span", "0x1000");
    checkAt(by_path, "modules/0/path", "/system/lib64/libz.so");
    checkAt(by_path, "modules/1/name", "libx.so");
    // The other libz is nobody's module here.
    checkAt(by_path, "other_lines", "1");
    checkIsAddress(one_z, "@device:0x11c010", "libz.so", 0x10, "device");
    checkRefused(one_z, "@device:0x11b000", "NOT_IN_MODULE");
    // An end of the path that both share names neither of them alone.
    AddressBook neither;
    const Outcome<Json> shared =
        duckemu::mcp::importMaps(neither, worlds(twice_named.c_str(), Json::array({"/lib64/libz.so"})));
    note(!shared.ok() && shared.error().code == "NOT_IN_MAPS" &&
             shared.error().detail.at("ambiguous").at(0).at("paths").size() == 2,
         "an end of the path both share is still two", shared.ok() ? "added" : shared.error().detail.at("ambiguous").dump(),
         "two paths");

    // The same maps again: what is there stays (the answer says so), and the
    // same names at other numbers — a maps of another run — add nothing.
    {
        const Json repeated = result(duckemu::mcp::importMaps(book, worlds(single.c_str(),
                                                  Json::array({"libdemo_64.so", "libx.so"}))),
                                     "the same maps again");
        checkAt(repeated, "modules/0/already_there", "true");
        checkAt(repeated, "modules/1/already_there", "true");
        checkAt(repeated, "modules/0/base", "0x111000");
        checkAt(book.listFacts(), "modules/1/base", "0x119000");
        const std::string another_run =
            "511000-512000 r-xp 00000000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n"
            "512000-513000 r--p 00000000 fe:37 3   /system/lib64/libx.so\n";
        const Outcome<Json> moved = duckemu::mcp::importMaps(book, worlds(another_run.c_str(),
                                                    Json::array({"libdemo_64.so", "libx.so"})));
        note(!moved.ok() && moved.error().code == "MODULE_EXISTS", "the same names at other numbers add nothing",
             moved.ok() ? "added" : moved.error().code, "MODULE_EXISTS");
        if (!moved.ok()) {
            checkAt(moved.error().detail, "taken/0/name", "libdemo_64.so");
            checkAt(moved.error().detail, "taken/0/there/base", "0x111000");
            checkAt(moved.error().detail, "taken/1/name", "libx.so");
        }
        checkAt(book.listFacts(), "modules/0/base", "0x111000");
        checkAt(book.listFacts(), "modules/1/base", "0x119000");
        note(book.listFacts().at("modules").size() == 2, "nothing was moved or added",
             std::to_string(book.listFacts().at("modules").size()), "2");
        checkIsAddress(book, "@device:0x111000", "libdemo_64.so", 0, "device");
    }

    // "only" is required, and the instance.
    const Outcome<Json> unnamed = duckemu::mcp::importMaps(twice, Json{{"world", "device"}, {"maps", single}});
    note(!unnamed.ok() && unnamed.error().code == "BAD_ARGUMENT", "an import without only", "added", "BAD_ARGUMENT");
    const Outcome<Json> no_instance =
        duckemu::mcp::importMaps(twice, Json{{"world", "device"}, {"maps", single}, {"only", Json::array({"libx.so"})}});
    note(!no_instance.ok() && no_instance.error().code == "BAD_ARGUMENT" &&
             no_instance.error().message.find("'instance'") != std::string::npos,
         "an import without instance", "added", "BAD_ARGUMENT naming 'instance'");
    const Outcome<Json> bad_table = duckemu::mcp::importMaps(
        twice, Json{{"world", "device"}, {"maps", single}, {"only", Json::array({"libx.so"})}, {"instance", "x"},
                    {"source", "pasted"}, {"symbols_from", Json()}});
    note(!bad_table.ok() && bad_table.error().code == "BAD_ARGUMENT" &&
             bad_table.error().message.find("'symbols_from'") != std::string::npos,
         "an import whose 'symbols_from' is given as another kind",
         bad_table.ok() ? "added" : bad_table.error().code + " " + bad_table.error().message,
         "BAD_ARGUMENT naming 'symbols_from'");
    const Outcome<Json> bad_line = duckemu::mcp::importMaps(
        twice, Json{{"world", "device"}, {"maps", "not a maps line"}, {"only", Json::array({"libx.so"})}, {"instance", "x"}});
    // Not a file, and not one line of maps either: refused as the file it was taken for.
    note(!bad_line.ok() && bad_line.error().code == "FILE_UNREADABLE", "a string that is no file and no maps line",
         bad_line.ok() ? "added" : bad_line.error().code, "FILE_UNREADABLE");
    const Outcome<Json> bad_text = duckemu::mcp::importMaps(twice,
        Json{{"world", "device"},
             {"maps", "111000-112000 r-xp 00000000 fe:37 1   /a/libx.so\nnot a maps line\n"},
             {"only", Json::array({"libx.so"})},
             {"instance", "x"},
             {"source", "pasted"}});
    note(!bad_text.ok() && bad_text.error().code == "BAD_MAPS" &&
             bad_text.error().message.find(":2 ") != std::string::npos,
         "a line that is not a maps line names the line", bad_text.ok() ? "added" : bad_text.error().message,
         "BAD_MAPS at line 2");
    note(twice.listFacts().at("modules").empty(), "a refused import adds nothing (bad lines)", "added", "nothing");

    // From a file: the source is its name and the line, and a Windows path
    // finds the file.
    const std::string file = writeTemp(single, ".txt");
    AddressBook from_file;
    const Json imported = result(duckemu::mcp::importMaps(from_file, Json{{"world", "device"},
                                                                          {"maps", file},
                                                                          {"only", Json::array({"libdemo_64.so"})},
                                                                          {"instance", "pid 1"}}),
                                 "importMaps file");
    checkAt(imported, "maps", fs::path(file).filename().string());
    checkAt(imported, "modules/0/source", fs::path(file).filename().string() + ":1-4 (3 lines; instance pid 1)");
    note(!duckemu::mcp::importMaps(from_file, Json{{"world", "device"},
                                                   {"maps", "/nonexistent/maps.txt"},
                                                   {"only", Json::array({"libx.so"})},
                                                   {"instance", "x"}})
              .ok(),
         "a maps file that is not there", "added", "refused");
    // A single line pasted is text too.
    AddressBook one;
    const Json line = result(duckemu::mcp::importMaps(one, Json{{"world", "device"},
                                                                {"maps", "333000-334000 r-xp 00000000 fe:37 4   /a/libone.so"},
                                                                {"only", Json::array({"libone.so"})},
                                                                {"instance", "x"},
                                                                {"source", "adb shell cat"}}),
                             "one line");
    checkAt(line, "modules/0/base", "0x333000");
    checkAt(line, "modules/0/source", "adb shell cat:1 (1 line; instance x)");

    // Through the tool.
    AddressBook via_tool;
    checkAt(call(via_tool, "dd_world_add", Json{{"world", "device"},
                                                {"maps", single},
                                                {"only", Json::array({"libc.so"})},
                                                {"instance", "x"},
                                                {"source", "pasted"}}),
            "modules/0/lines", "1");
}

// --- the tools and the server

void testTools() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    note(tools().size() == 25, "twenty-five tools", std::to_string(tools().size()), "25");
    std::vector<std::string> names;
    for (const Tool& tool : tools()) {
        names.push_back(tool.name);
        note(at(tool.inputSchema, "type") == "object", tool.name + " schema is an object", at(tool.inputSchema, "type"),
             "object");
        note(tool.inputSchema.at("properties").size() >= tool.inputSchema.at("required").size(),
             tool.name + " schema shape", tool.inputSchema.dump(), "properties cover the required");
        for (const Json& required : tool.inputSchema.at("required")) {
            note(tool.inputSchema.at("properties").contains(required.get<std::string>()),
                 tool.name + " requires a field it documents", required.dump(), "documented");
        }
        // Every tool describes what it is for: an agent chooses by it.
        note(tool.description.size() > 40, tool.name + " has a description", std::to_string(tool.description.size()),
             "more than 40 characters");
        // Every field is typed: a client that goes by the schema builds its
        // call from these, and an untyped field leaves it guessing.
        bool typed = true;
        std::string untyped;
        for (const auto& property : tool.inputSchema.at("properties").items()) {
            if (!property.value().contains("type")) {
                typed = false;
                untyped += " " + property.key();
            }
        }
        note(typed, tool.name + " types every field", untyped, "every field with a type");
        // Every schema says additionalProperties false, and the dispatch makes
        // it so: a field outside the properties is refused before the handler,
        // for any tool and whatever else the call holds. (dd_case_prepare took
        // the case's own arguments without listing them.)
        const Outcome<Json> strange = run(book, tool.name.c_str(), Json{{"no_such_field", "1"}});
        // The schema's own keys, read here and not by the engine's helper.
        Json properties = Json::array();
        for (const auto& property : tool.inputSchema.at("properties").items()) {
            properties.push_back(property.key());
        }
        note(!strange.ok() && strange.error().code == "BAD_ARGUMENT" &&
                 at(strange.error().detail, "tool") == tool.name &&
                 at(strange.error().detail, "field") == "no_such_field" &&
                 at(strange.error().detail, "takes") == properties.dump(),
             tool.name + " refuses a field it does not list, and lists what it takes",
             strange.ok() ? "answered" : strange.error().code + " " + strange.error().detail.dump(),
             "BAD_ARGUMENT, field no_such_field, takes its properties");
    }
    // No two tools of one name.
    std::sort(names.begin(), names.end());
    note(std::adjacent_find(names.begin(), names.end()) == names.end(), "tool names are unique", "duplicate", "unique");

    // dd_calc / dd_addr
    const Json calc = call(book, "dd_calc", Json{{"expr", "0xdcdc + 510 * 4"}});
    checkAt(calc, "expr", "0xdcdc + 510 * 4");
    checkAt(calc, "result/kind", "number");
    checkAt(calc, "result/value", "0xe4d4");
    // printf '%d' 0xe4d4 printed 58580.
    checkAt(calc, "result/decimal", "58580");
    const Json address = call(book, "dd_calc", Json{{"expr", "m+0x14"}});
    checkAt(address, "result/kind", "address");
    checkAt(address, "result/offset", "0x14");
    checkAt(call(book, "dd_addr", Json{{"ref", "@device:0x1014"}}), "worlds/device/absolute", "0x1014");
    checkAt(call(book, "dd_addr", Json{{"ref", "m+0x14"}}), "hint/cstring", "/proc/self/status");
    const Outcome<Json> mixed = run(book, "dd_calc", Json{{"expr", "0x10 - m+0x10"}});
    note(!mixed.ok() && mixed.error().code == "MIXED_UNITS", "dd_calc of a mixed expression", "answered",
         "MIXED_UNITS");
    // A name misspelt is the dispatch's refusal: the field given, and what the tool takes.
    const Outcome<Json> no_expr = run(book, "dd_calc", Json{{"expression", "1"}});
    note(!no_expr.ok() && no_expr.error().code == "BAD_ARGUMENT" &&
             at(no_expr.error().detail, "tool") == "dd_calc" &&
             at(no_expr.error().detail, "field") == "expression" &&
             at(no_expr.error().detail, "takes") == R"(["expr"])" &&
             no_expr.error().message.find("dd_calc takes no 'expression'; it takes: expr") != std::string::npos,
         "dd_calc with expr misspelt", no_expr.ok() ? "answered" : no_expr.error().message + " " + no_expr.error().detail.dump(),
         "BAD_ARGUMENT naming the field given and expr");
    // A required field not given at all is the handler's refusal.
    const Outcome<Json> nothing = run(book, "dd_calc", Json::object());
    note(!nothing.ok() && nothing.error().code == "BAD_ARGUMENT" &&
             nothing.error().message.find("'expr'") != std::string::npos,
         "dd_calc without expr", "answered", "BAD_ARGUMENT naming 'expr'");
    const Outcome<Json> number_expr = run(book, "dd_calc", Json{{"expr", 1}});
    note(!number_expr.ok() && number_expr.error().code == "BAD_ARGUMENT" &&
             at(number_expr.error().detail, "field") == "expr" && at(number_expr.error().detail, "given") == "1" &&
             number_expr.error().message.find("it was given as the JSON number 1 (write it as text") != std::string::npos,
         "dd_calc expr as a JSON number", number_expr.ok() ? "answered" : number_expr.error().message,
         "BAD_ARGUMENT saying it was given as the JSON number 1");

    // dd_decode
    const Json flags = call(book, "dd_decode", Json{{"table", "clone_flags"}, {"value", "0x1200011"}});
    checkAt(flags, "text", "CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD");
    checkAt(flags, "names/0", "CLONE_CHILD_CLEARTID");
    checkAt(flags, "names/2", "SIGCHLD");
    checkAt(flags, "unnamed", "0x0");
    // printf '%d' 0x1200011 printed 18874385.
    checkAt(flags, "decimal", "18874385");
    checkAt(call(book, "dd_decode", Json{{"table", "errno"}, {"value", "2"}}), "text", "ENOENT");
    checkAt(call(book, "dd_decode", Json{{"table", "signal"}, {"value", "39"}}), "text", "39 (real-time signal)");
    // A value that is not a signal has no name: every bit is unnamed.
    const Json not_signal = call(book, "dd_decode", Json{{"table", "signal"}, {"value", "100"}});
    checkAt(not_signal, "text", "0x64");
    checkAt(not_signal, "unnamed", "0x64");
    checkAt(call(book, "dd_decode", Json{{"table", "open_flags"}, {"value", "0x88000"}}), "text",
            "O_RDONLY|O_NOFOLLOW|O_CLOEXEC");
    checkAt(call(book, "dd_decode", Json{{"table", "open_flags"}, {"value", "0xa0000"}}), "text",
            "O_RDONLY|O_LARGEFILE|O_CLOEXEC");
    // The description names the tables the runtime has, and no other.
    const std::optional<Tool> decode = toolNamed("dd_decode");
    note(decode.has_value(), "dd_decode is a tool", "missing", "present");
    if (decode) {
        bool all = true;
        for (const std::string& table : duckemu::runtime::svc::flagTableNames()) {
            all = all && decode->description.find(table) != std::string::npos;
        }
        note(all, "dd_decode names every table", decode->description, "every table");
    }
    // A field that is one of a few spellings says them, and says just the ones
    // its handler reads; a boolean is a boolean. The schema is what any client
    // goes by: dd_fact_set's "replace" was typed as text while its handler
    // took a boolean only, so a client following the schema was refused.
    if (decode) {
        checkAt(decode->inputSchema, "properties/table/enum",
                Json(duckemu::runtime::svc::flagTableNames()).dump());
    }
    std::optional<Tool> read_tool = toolNamed("dd_read");
    note(read_tool.has_value(), "dd_read is a tool", "missing", "present");
    if (read_tool) {
        checkAt(read_tool->inputSchema, "properties/as/enum", R"(["cstring","pointer","bytes","u8","u16","u32","u64"])");
    }
    std::optional<Tool> set_tool = toolNamed("dd_fact_set");
    note(set_tool.has_value(), "dd_fact_set is a tool", "missing", "present");
    if (set_tool) {
        checkAt(set_tool->inputSchema, "properties/replace/type", "boolean");
        checkAt(set_tool->inputSchema, "properties/kind/enum", R"(["module","range","value"])");
        checkAt(set_tool->inputSchema, "properties/file_kind/enum", R"(["file","dump","raw"])");
    }
    std::optional<Tool> write_tool = toolNamed("dd_write");
    note(write_tool.has_value(), "dd_write is a tool", "missing", "present");
    if (write_tool) {
        checkAt(write_tool->inputSchema, "properties/as/enum", R"(["u8","u16","u32","u64","bytes"])");
        checkAt(write_tool->inputSchema, "properties/values/type", "array");
        checkAt(write_tool->inputSchema, "properties/values/items/type", "string");
        checkAt(write_tool->inputSchema, "properties/expect/type", "array");
    }
    std::optional<Tool> call_tool = toolNamed("dd_call");
    note(call_tool.has_value(), "dd_call is a tool", "missing", "present");
    if (call_tool) {
        checkAt(call_tool->inputSchema, "properties/expect/items/required", R"(["addr","as","values"])");
    }
    std::optional<Tool> syscalls_tool = toolNamed("dd_syscalls");
    note(syscalls_tool.has_value(), "dd_syscalls is a tool", "missing", "present");
    if (syscalls_tool) {
        checkAt(syscalls_tool->inputSchema, "properties/support/enum", R"(["supported","degraded","unsupported"])");
    }
    // And the handler takes what the schema says: a text "true" is not a boolean.
    const Outcome<Json> text_replace = run(book, "dd_fact_set",
                                          Json{{"kind", "module"}, {"world", "probe"}, {"name", "m"}, {"base", "0x1000"},
                                               {"span", "0x2000"}, {"source", "test"}, {"replace", "true"}});
    note(!text_replace.ok() && text_replace.error().code == "BAD_ARGUMENT" &&
             at(text_replace.error().detail, "field") == "replace" &&
             at(text_replace.error().detail, "given") == "true" && book.modulesIn("probe") == 0,
         "dd_fact_set replace as text is refused, nothing stored",
         text_replace.ok() ? "stored" : text_replace.error().code + " " + text_replace.error().detail.dump(),
         "BAD_ARGUMENT with the text given");
    // A table outside the enum is a type error: refused before the handler,
    // with the spellings there are.
    const Outcome<Json> unknown_table = run(book, "dd_decode", Json{{"table", "clone_flag"}, {"value", "1"}});
    note(!unknown_table.ok() && unknown_table.error().code == "BAD_ARGUMENT" &&
             unknown_table.error().message.find("'table'") != std::string::npos &&
             unknown_table.error().message.find("clone_flags") != std::string::npos,
         "dd_decode of an unknown table", "answered", "BAD_ARGUMENT naming 'table' and listing clone_flags");
    const Outcome<Json> bad_value = run(book, "dd_decode", Json{{"table", "errno"}, {"value", "0xzz"}});
    note(!bad_value.ok() && bad_value.error().code == "BAD_ARGUMENT", "dd_decode of a malformed value", "answered",
         "BAD_ARGUMENT");

    // dd_fact_check
    checkAt(call(book, "dd_fact_check", Json{{"expr", "0xdcdc + 510 * 4"}, {"value", "0xe4d4"}}), "equal", "true");
    checkAt(call(book, "dd_fact_check",
                 Json{{"expr", "m+0x14"}, {"value", "@device:0x1014"}, {"note", "the pointer of hit1"}}),
            "note", "the pointer of hit1");
    checkAt(call(book, "dd_fact_check", Json{{"expr", "m+0x14"}, {"value", "@device:0x1014"}}), "result/offset",
            "0x14");
    const Outcome<Json> off_by = run(book, "dd_fact_check", Json{{"expr", "m+0x14"}, {"value", "@device:0x1018"}});
    note(!off_by.ok() && off_by.error().code == "MISMATCH" &&
             off_by.error().message.find("differ by 0x4") != std::string::npos,
         "dd_fact_check of two places", off_by.ok() ? "equal" : off_by.error().message, "MISMATCH, differ by 0x4");
    if (!off_by.ok()) {
        checkAt(off_by.error().detail, "expr/offset", "0x14");
        checkAt(off_by.error().detail, "value/offset", "0x18");
    }
    const Outcome<Json> units = run(book, "dd_fact_check", Json{{"expr", "m+0x14"}, {"value", "0x1014"}});
    note(!units.ok() && units.error().code == "MISMATCH" &&
             units.error().message.find("one is a module address and the other a number") != std::string::npos,
         "dd_fact_check of an address against a number", units.ok() ? "equal" : units.error().message,
         "MISMATCH, mixed kinds");
    const Outcome<Json> not_there = run(book, "dd_fact_check", Json{{"expr", "m+0x14"}, {"value", "nope+0x14"}});
    note(!not_there.ok() && not_there.error().code == "BAD_VALUE", "dd_fact_check with a value that does not evaluate",
         not_there.ok() ? "equal" : not_there.error().code, "BAD_VALUE");
    // An address of a world is checked against the number a run printed:
    // the number is looked up in that world.
    checkAt(call(book, "dd_fact_check", Json{{"expr", "@device:m+0x14"}, {"value", "0x1014"}}), "equal", "true");
    checkAt(call(book, "dd_fact_check", Json{{"expr", "@device:0x1014"}, {"value", "@device:m+0x14"}}), "equal",
            "true");
    const Outcome<Json> other_place = run(book, "dd_fact_check", Json{{"expr", "@device:m+0x14"}, {"value", "0x1018"}});
    note(!other_place.ok() && other_place.error().code == "MISMATCH" &&
             other_place.error().message.find("differ by 0x4") != std::string::npos,
         "dd_fact_check of a world address against another pointer", other_place.ok() ? "equal" : other_place.error().message,
         "MISMATCH, differ by 0x4");
    const Outcome<Json> heap_pointer = run(book, "dd_fact_check", Json{{"expr", "@device:m+0x14"}, {"value", "0xb4000076088bf340"}});
    note(!heap_pointer.ok() && heap_pointer.error().code == "MISMATCH" &&
             heap_pointer.error().message.find("not an address inside a module of world 'device'") != std::string::npos,
         "dd_fact_check of a world address against a heap pointer",
         heap_pointer.ok() ? "equal" : heap_pointer.error().message, "MISMATCH, not inside a module");
    const Outcome<Json> number_fact = run(book, "dd_fact_check", Json{{"expr", "0x14"}, {"value", "@device:0x1014"}});
    note(!number_fact.ok() && number_fact.error().code == "MISMATCH", "a number against an address of a world",
         number_fact.ok() ? "equal" : number_fact.error().code, "MISMATCH");

    // dd_fact_set / get / list / save / load
    const Json set = call(book, "dd_fact_set", Json{{"kind", "value"},
                                                    {"name", "entry"},
                                                    {"value", "m+0x14"},
                                                    {"source", "hit1 x3"}});
    checkAt(set, "name", "entry");
    checkAt(set, "offset", "0x14");
    checkAt(call(book, "dd_fact_get", Json{{"name", "entry"}}), "source", "hit1 x3");
    const Outcome<Json> no_fact = run(book, "dd_fact_get", Json{{"name", "entr"}});
    note(!no_fact.ok() && no_fact.error().code == "FACT_UNKNOWN", "dd_fact_get of an unknown fact", "answered",
         "FACT_UNKNOWN");
    const Json range = call(book, "dd_fact_set", Json{{"kind", "range"},
                                                      {"name", "text"},
                                                      {"module", "m"},
                                                      {"start", "0x10"},
                                                      {"size", "0x10"},
                                                      {"source", "README"}});
    checkAt(range, "end", "0x20");
    checkAt(call(book, "dd_fact_set", Json{{"kind", "module"},
                                           {"world", "emu"},
                                           {"name", "m"},
                                           {"base", "0x7000000000"},
                                           {"span", "0x2000"},
                                           {"source", "live instance"}}),
            "base", "0x7000000000");
    checkIsAddress(book, "@emu:0x7000000014", "m", 0x14, "emu");
    checkAt(call(book, "dd_addr", Json{{"ref", "m+0x14"}}), "worlds/emu/absolute", "0x7000000014");
    const Outcome<Json> bad_kind = run(book, "dd_fact_set", Json{{"kind", "guess"}, {"name", "x"}, {"source", "t"}});
    note(!bad_kind.ok() && bad_kind.error().code == "BAD_ARGUMENT", "dd_fact_set of an unknown kind", "added",
         "BAD_ARGUMENT");
    const Json listed = call(book, "dd_fact_list", Json::object());
    checkAt(listed, "modules/1/world", "emu");
    checkAt(listed, "ranges/0/name", "text");
    checkAt(listed, "facts/0/name", "entry");
    // dd_fact_save does not replace a file that exists unless told to;
    // dd_fact_load reads it into a book of its own.
    const std::string path = writeTemp("", ".json");
    fs::remove(path);
    checkAt(call(book, "dd_fact_save", Json{{"path", path}}), "path", path);
    const Outcome<Json> exists = run(book, "dd_fact_save", Json{{"path", path}});
    note(!exists.ok() && exists.error().code == "FILE_EXISTS", "dd_fact_save over a file that exists", "replaced",
         "FILE_EXISTS");
    note(call(book, "dd_fact_save", Json{{"path", path}, {"overwrite", true}}).is_object(), "dd_fact_save overwrite",
         "refused", "written");
    const Outcome<Json> not_bool = run(book, "dd_fact_save", Json{{"path", path}, {"overwrite", "yes"}});
    note(!not_bool.ok() && not_bool.error().code == "BAD_ARGUMENT", "dd_fact_save overwrite \"yes\"", "written",
         "BAD_ARGUMENT");
    AddressBook other;
    checkAt(call(other, "dd_fact_load", Json{{"path", path}}), "facts", "1");
    checkAt(call(other, "dd_fact_load", Json{{"path", path}}), "modules", "2");
    checkIsAddress(other, "$entry", "m", 0x14);
    const Outcome<Json> no_file = run(other, "dd_fact_load", Json{{"path", "/nonexistent/x.json"}});
    note(!no_file.ok() && no_file.error().code == "FILE_UNREADABLE", "dd_fact_load of a file that is not there",
         "loaded", "FILE_UNREADABLE");
}

void testServer() {
    StringBook fixture;
    AddressBook& book = fixture.book;
    Server server(book);
    const auto ask = [&server](const char* request) {
        const std::optional<Json> answer = server.handle(Json::parse(request));
        note(answer.has_value(), std::string("answered: ") + request, "no answer", "an answer");
        return answer.has_value() ? *answer : Json();
    };

    // initialize answers the revision asked for, or its own.
    checkAt(ask(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})"),
            "result/protocolVersion", "2024-11-05");
    checkAt(ask(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}})"),
            "result/protocolVersion", "2025-06-18");
    const Json hello = ask(R"({"jsonrpc":"2.0","id":"a","method":"initialize"})");
    checkAt(hello, "id", "a");
    checkAt(hello, "result/serverInfo/name", "duckemu_mcp");
    checkAt(hello, "result/capabilities/tools/listChanged", "false");
    note(at(hello, "result/instructions").find("dd_selfcheck") != std::string::npos, "the instructions name the selfcheck",
         at(hello, "result/instructions"), "dd_selfcheck");
    checkAt(ask(R"({"jsonrpc":"2.0","id":2,"method":"ping"})"), "result", "null");
    checkAt(ask(R"({"jsonrpc":"2.0","id":2,"method":"resources/list"})"), "result/resources", "[]");
    checkAt(ask(R"({"jsonrpc":"2.0","id":2,"method":"prompts/list"})"), "result/prompts", "[]");
    checkAt(ask(R"({"jsonrpc":"2.0","id":2,"method":"logging/setLevel"})"), "result", "null");

    // The list is the table.
    const Json list = ask(R"({"jsonrpc":"2.0","id":3,"method":"tools/list"})");
    checkAt(list, "result/tools/0/name", "dd_selfcheck");
    note(list.at("result").at("tools").size() == tools().size(), "every tool is listed",
         at(list, "result/tools").substr(0, 120), "all " + std::to_string(tools().size()));
    note(at(list, "result/tools/0/inputSchema/type") == "object", "a tool's schema is listed", list.dump(), "object");

    // A call comes back as text and as structure, both the same.
    const Json called = ask(R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dd_calc","arguments":{"expr":"0xdcdc + 510 * 4"}}})");
    checkAt(called, "result/isError", "false");
    checkAt(called, "result/content/0/type", "text");
    checkAt(called, "result/structuredContent/result/value", "0xe4d4");
    const Json text = Json::parse(at(called, "result/content/0/text"));
    checkAt(text, "result/value", "0xe4d4");
    // A tool's refusal is its answer, with the code and the detail.
    const Json refused = ask(R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dd_addr","arguments":{"ref":"libdemo_x+0x10"}}})");
    checkAt(refused, "result/isError", "true");
    checkAt(refused, "result/structuredContent/error/code", "MODULE_UNKNOWN");
    const Json error_text = Json::parse(at(refused, "result/content/0/text"));
    checkAt(error_text, "error/code", "MODULE_UNKNOWN");
    note(at(error_text, "error/detail").find("\"known\"") != std::string::npos, "the refusal carries what is known",
         at(error_text, "error/detail"), "known");
    // A field the tool does not list never reaches its handler: refused
    // through the server as the tool's answer.
    const Json strange = ask(R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dd_calc","arguments":{"no_such_field":"1"}}})");
    checkAt(strange, "result/isError", "true");
    checkAt(strange, "result/structuredContent/error/code", "BAD_ARGUMENT");
    checkAt(strange, "result/structuredContent/error/detail/field", "no_such_field");
    checkAt(ask(R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dd_no_such_tool"}})"), "error/code",
            "-32602");
    checkAt(ask(R"({"jsonrpc":"2.0","id":5,"method":"tools/call"})"), "error/code", "-32602");
    checkAt(ask(R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dd_calc","arguments":[]}})"),
            "error/code", "-32602");
    checkAt(ask(R"({"jsonrpc":"2.0","id":6,"method":"no/such/method"})"), "error/code", "-32601");
    checkAt(ask(R"({"jsonrpc":"1.0","id":7,"method":"ping"})"), "error/code", "-32600");
    checkAt(ask(R"({"id":8,"method":"ping"})"), "error/code", "-32600");
    checkAt(ask(R"({"jsonrpc":"2.0","id":[1],"method":"ping"})"), "error/code", "-32600");
    checkAt(ask(R"({"jsonrpc":"2.0","id":9})"), "error/code", "-32600");
    // A notification gets no answer.
    note(!server.handle(Json::parse(R"({"jsonrpc":"2.0","method":"notifications/initialized"})")).has_value(),
         "a notification", "answered", "no answer");
    // An id of null is answered, with null.
    checkAt(ask(R"({"jsonrpc":"2.0","id":null,"method":"ping"})"), "result", "null");

    // The selfcheck runs through the server and passes.
    const Json self = ask(R"({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"dd_selfcheck"}})");
    checkAt(self, "result/isError", "false");
    const Json checks = Json::parse(at(self, "result/content/0/text"));
    checkAt(checks, "count", "12");
    checkAt(checks, "failed", "[]");

    // Over a stream: one answer line per request, none for a notification,
    // a parse error for what is not JSON.
    std::istringstream input("not json\n"
                             "\n"
                             R"({"jsonrpc":"2.0","id":"a","method":"ping"})"
                             "\n"
                             R"({"jsonrpc":"2.0","method":"notifications/initialized"})"
                             "\n"
                             R"({"jsonrpc":"2.0","id":{"o":1},"method":"ping"})"
                             "\n");
    std::ostringstream output;
    server.run(input, output);
    std::istringstream lines(output.str());
    std::string line;
    std::vector<Json> answers;
    while (std::getline(lines, line)) {
        if (!line.empty()) {
            answers.push_back(Json::parse(line));
        }
    }
    note(answers.size() == 3, "three answers for five lines", std::to_string(answers.size()), "3");
    if (answers.size() == 3) {
        checkAt(answers[0], "error/code", "-32700");
        checkAt(answers[1], "id", "a");
        checkAt(answers[1], "result", "null");
        checkAt(answers[2], "error/code", "-32600");
    }
}

void testSelfcheck() {
    const Outcome<Json> outcome = duckemu::mcp::selfcheck();
    note(outcome.ok(), "selfcheck", outcome.ok() ? "passed" : outcome.error().detail.dump(1), "passed");
    if (outcome.ok()) {
        checkAt(outcome.value(), "count", "12");
        checkAt(outcome.value(), "failed", "[]");
        bool all = true;
        std::string names;
        for (const Json& check : outcome.value().at("checks")) {
            all = all && check.at("passed") == true && !check.at("guards").get<std::string>().empty();
            names += check.at("name").get<std::string>() + " ";
        }
        note(all, "every check passed and says what it guards", names, "all passed");
    }
}

} // namespace

int main() {
    testFormat();
    testArithmetic();
    testAddressArithmetic();
    testAnchoredString();
    testReads();
    testPointers();
    testWorlds();
    testTwoSources();
    testFacts();
    testBias();
    testMaps();
    testTools();
    testServer();
    testSelfcheck();
    for (const std::string& path : g_temp_files) {
        fs::remove(path);
    }
    std::printf("mcp_address_book_test: %d checks\n", g_checks);
    return test::finish("mcp_address_book_test");
}
