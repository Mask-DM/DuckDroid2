// SPDX-License-Identifier: GPL-2.0-only
// Index the common kernel UAPI headers on the host and apply the Android
// arm64 overrides before evaluating definitions, including composite flags.
//
// glibc's headers are not the reference: they differ from the kernel for
// some constants (O_LARGEFILE is 0 there on 64-bit, __O_TMPFILE carries an
// extra bit). Which kernel header holds a constant moves between versions
// (PROT_* went from mman.h to mman-common.h), so nothing here assumes a
// file. The four tables no kernel header defines (clockids, seek whence,
// access mode, epoll ops) are compared with the libc macros.
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <time.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "runtime/svc/flag_tables.hpp"
#include "runtime/svc/syscall_decode.hpp"
#include "runtime/vfs/vfs_flags.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;

namespace {

using duckemu::runtime::svc::describeFlags;
using duckemu::runtime::svc::errnoName;

void skipSpaces(const std::string& text, size_t& at) {
    while (at < text.size() && (text[at] == ' ' || text[at] == '\t')) {
        ++at;
    }
}

// An integer literal in the notation the kernel headers use: 0x hex, a
// leading 0 for octal, decimal otherwise, with an optional u/l suffix.
// Reads it starting at `at` and leaves `at` past it.
std::optional<uint64_t> parseNumber(const std::string& text, size_t& at) {
    if (at >= text.size() || !std::isdigit(static_cast<unsigned char>(text[at]))) {
        return std::nullopt;
    }
    const bool hex = text.compare(at, 2, "0x") == 0 || text.compare(at, 2, "0X") == 0;
    const bool octal = !hex && text[at] == '0';
    if (hex) {
        at += 2;
    }
    const size_t start = at;
    uint64_t value = 0;
    while (at < text.size()) {
        const char ch = text[at];
        const bool decimalDigit = ch >= '0' && ch <= '9';
        const bool letter = (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
        // Octal stops at 7; decimal and hex take all ten digits.
        if (decimalDigit ? (octal && ch > '7') : !(hex && letter)) {
            break;
        }
        const uint64_t digit = decimalDigit ? static_cast<uint64_t>(ch - '0') :
            static_cast<uint64_t>((ch >= 'a' ? ch - 'a' : ch - 'A') + 10);
        value = value * (hex ? 16 : octal ? 8 : 10) + digit;
        ++at;
    }
    if (at == start) {
        return std::nullopt;
    }
    while (at < text.size() &&
           (text[at] == 'u' || text[at] == 'U' || text[at] == 'l' || text[at] == 'L')) {
        ++at;
    }
    return value;
}

// One definition site.
struct Definition {
    std::string file;  // Linux UAPI or Android NDK header
    std::string text;  // the value as written, without the trailing comment
};

// Every `#define` of the kernel UAPI headers under /usr/include/asm-generic
// and /usr/include/linux, by name. A value is an integer literal, another
// macro of these headers, or `|`, `+`, `<<` and parentheses: everything the
// UAPI headers use for the constants in the tables.
class Uapi {
  public:
    Uapi() {
        for (const char* directory : { "asm-generic", "linux" }) {
            std::error_code error;
            std::filesystem::directory_iterator it(std::string("/usr/include/") + directory,
                                                   error);
            if (error) {
                continue;
            }
            for (const auto& entry : it) {
                if (entry.is_regular_file() && entry.path().extension() == ".h") {
                    index(entry.path());
                }
            }
        }
        if (defines_.empty()) {
            return;
        }
        // NDK 29.0.14206865, clang -target aarch64-linux-android35 -E <fcntl.h>.
        // Keep the four preprocessor results here so the test also runs on
        // Linux hosts without an installed NDK or arm64 cross headers.
        constexpr auto arm64 = "aarch64-linux-android/asm/fcntl.h";
        defines_["O_DIRECTORY"] = {{arm64, "040000"}};
        defines_["O_NOFOLLOW"] = {{arm64, "0100000"}};
        defines_["O_DIRECT"] = {{arm64, "0200000"}};
        defines_["O_LARGEFILE"] = {{arm64, "0400000"}};
    }

    // False when neither directory is installed.
    bool readable() const { return !defines_.empty(); }

    using Value = std::pair<std::string, std::optional<uint64_t> >;

    // What the headers give `name`: one entry per definition site, each with
    // its file. The value is nullopt for a definition that is not an
    // expression this understands.
    std::vector<Value> values(const std::string& name, int depth = 0) const {
        std::vector<Value> out;
        const auto found = defines_.find(name);
        if (found == defines_.end()) {
            return out;
        }
        for (const Definition& definition : found->second) {
            out.emplace_back(definition.file, evaluate(definition, depth));
        }
        return out;
    }

  private:
    void index(const std::filesystem::path& path) {
        std::ifstream in(path);
        std::string file = path.string();
        constexpr std::string_view kRoot = "/usr/include/";
        if (file.compare(0, kRoot.size(), kRoot) == 0) {
            file.erase(0, kRoot.size());
        }
        std::string line;
        while (std::getline(in, line)) {
            size_t at = 0;
            skipSpaces(line, at);
            // The kernel writes nested directives as "# define".
            if (at >= line.size() || line[at] != '#') {
                continue;
            }
            ++at;
            skipSpaces(line, at);
            if (line.compare(at, 6, "define") != 0) {
                continue;
            }
            at += 6;
            skipSpaces(line, at);
            const size_t name_start = at;
            while (at < line.size() && (std::isalnum(static_cast<unsigned char>(line[at])) ||
                                        line[at] == '_')) {
                ++at;
            }
            if (at == name_start || at >= line.size() || line[at] == '(') {
                continue;  // no name, or a function-like macro
            }
            const std::string name = line.substr(name_start, at - name_start);
            skipSpaces(line, at);
            if (at >= line.size()) {
                continue;  // defined to nothing
            }
            std::string value = line.substr(at);
            const size_t comment = value.find('/');
            if (comment != std::string::npos) {
                value.resize(comment);
            }
            const size_t last = value.find_last_not_of(" \t\r");
            defines_[name].push_back(Definition{ file, value.substr(0, last == std::string::npos ? 0 : last + 1) });
        }
    }

    std::optional<uint64_t> evaluate(const Definition& definition, int depth) const {
        if (definition.text.empty() || depth > 16) {
            return std::nullopt;
        }
        size_t at = 0;
        const auto result = parseOr(definition.text, at, depth);
        skipSpaces(definition.text, at);
        if (!result.has_value() || at != definition.text.size()) {
            return std::nullopt;
        }
        return result;
    }

    // primary := literal | macro | '(' or ')'
    std::optional<uint64_t> parsePrimary(const std::string& text, size_t& at, int depth) const {
        skipSpaces(text, at);
        if (at >= text.size()) {
            return std::nullopt;
        }
        if (text[at] == '(') {
            ++at;
            const auto inner = parseOr(text, at, depth);
            skipSpaces(text, at);
            if (!inner.has_value() || at >= text.size() || text[at] != ')') {
                return std::nullopt;
            }
            ++at;
            return inner;
        }
        if (std::isdigit(static_cast<unsigned char>(text[at]))) {
            return parseNumber(text, at);
        }
        if (std::isalpha(static_cast<unsigned char>(text[at])) || text[at] == '_') {
            const size_t start = at;
            while (at < text.size() && (std::isalnum(static_cast<unsigned char>(text[at])) ||
                                        text[at] == '_')) {
                ++at;
            }
            // Another macro, whichever header defines it; definitions that
            // disagree make the name unusable.
            std::optional<uint64_t> value;
            for (const Value& candidate : values(text.substr(start, at - start), depth + 1)) {
                if (!candidate.second.has_value()) {
                    continue;
                }
                if (value.has_value() && value.value() != candidate.second.value()) {
                    return std::nullopt;
                }
                value = candidate.second;
            }
            return value;
        }
        return std::nullopt;
    }

    // shift := primary { '<<' primary }
    std::optional<uint64_t> parseShift(const std::string& text, size_t& at, int depth) const {
        auto left = parsePrimary(text, at, depth);
        while (left.has_value()) {
            const size_t save = at;
            skipSpaces(text, at);
            if (text.compare(at, 2, "<<") != 0) {
                at = save;
                return left;
            }
            at += 2;
            const auto right = parsePrimary(text, at, depth);
            if (!right.has_value()) {
                return std::nullopt;
            }
            left = left.value() << right.value();
        }
        return left;
    }

    // sum := shift { '+' shift }
    std::optional<uint64_t> parseSum(const std::string& text, size_t& at, int depth) const {
        auto left = parseShift(text, at, depth);
        while (left.has_value()) {
            const size_t save = at;
            skipSpaces(text, at);
            if (at >= text.size() || text[at] != '+') {
                at = save;
                return left;
            }
            ++at;
            const auto right = parseShift(text, at, depth);
            if (!right.has_value()) {
                return std::nullopt;
            }
            left = left.value() + right.value();
        }
        return left;
    }

    // or := sum { '|' sum }
    std::optional<uint64_t> parseOr(const std::string& text, size_t& at, int depth) const {
        auto left = parseSum(text, at, depth);
        while (left.has_value()) {
            const size_t save = at;
            skipSpaces(text, at);
            if (at >= text.size() || text[at] != '|') {
                at = save;
                return left;
            }
            ++at;
            const auto right = parseSum(text, at, depth);
            if (!right.has_value()) {
                return std::nullopt;
            }
            left = left.value() | right.value();
        }
        return left;
    }

    std::map<std::string, std::vector<Definition> > defines_;
};

const Uapi& uapi() {
    static const Uapi headers;
    return headers;
}

// The kernel headers give `name` the table's `value`. A name defined in more
// than one header passes when one definition matches and none disagrees; a
// failure lists what each header says.
void checkUapi(const char* name, uint64_t value, const char* file, int line) {
    const std::vector<Uapi::Value> found = uapi().values(name);
    bool matches = false;
    bool disagrees = false;
    std::string report;
    for (const Uapi::Value& definition : found) {
        if (!report.empty()) {
            report += "; ";
        }
        report += definition.first + ":";
        if (!definition.second.has_value()) {
            report += "<not an expression>";
            continue;
        }
        if (definition.second.value() == value) {
            matches = true;
        } else {
            disagrees = true;
        }
        char shown[32];
        std::snprintf(shown, sizeof(shown), "0x%llx",
                      static_cast<unsigned long long>(definition.second.value()));
        report += shown;
    }
    if (matches && !disagrees) {
        return;
    }
    std::fprintf(stderr, "FAIL %s:%d: %s: table says 0x%llx, headers say %s\n", file, line, name,
                 static_cast<unsigned long long>(value),
                 report.empty() ? "<no define>" : report.c_str());
    ++::duckemu::test::g_failures;
}

#define CHECK_UAPI(name, value) \
    checkUapi(#name, static_cast<uint64_t>(value), __FILE__, __LINE__);

// A libc macro equals the table entry.
#define CHECK_LIBC(name, value) \
    CHECK_EQ(static_cast<uint64_t>(name), static_cast<uint64_t>(value));

void testKernelTables() {
    DUCKEMU_SIGNAL_TABLE(CHECK_UAPI)
    DUCKEMU_SIGMASK_HOW_TABLE(CHECK_UAPI)
    DUCKEMU_OPEN_FLAG_TABLE(CHECK_UAPI)
    CHECK_UAPI(O_DIRECTORY, runtime::vfs::kODirectory)
    CHECK_UAPI(O_NOFOLLOW, runtime::vfs::kONoFollow)
    CHECK_UAPI(O_DIRECT, runtime::vfs::kODirect)
    CHECK_UAPI(O_LARGEFILE, runtime::vfs::kOLargeFile)
    CHECK_UAPI(O_TMPFILE, 0x404000)
    DUCKEMU_AT_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_FCNTL_CMD_TABLE(CHECK_UAPI)
    DUCKEMU_CLONE_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_MMAP_PROT_TABLE(CHECK_UAPI)
    DUCKEMU_MMAP_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_MADVISE_TABLE(CHECK_UAPI)
    DUCKEMU_PTRACE_TABLE(CHECK_UAPI)
    DUCKEMU_PRCTL_TABLE(CHECK_UAPI)
    DUCKEMU_PRCTL_VMA_OP_TABLE(CHECK_UAPI)
    DUCKEMU_FUTEX_OP_TABLE(CHECK_UAPI)
    DUCKEMU_FUTEX_OP_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_RENAME_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_GETRANDOM_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_TIMER_FLAG_TABLE(CHECK_UAPI)
    DUCKEMU_ERRNO_TABLE(CHECK_UAPI)
}

// The four tables no kernel header defines.
void testLibcTables() {
    DUCKEMU_CLOCKID_TABLE(CHECK_LIBC)
    DUCKEMU_SEEK_WHENCE_TABLE(CHECK_LIBC)
    DUCKEMU_ACCESS_TABLE(CHECK_LIBC)
    DUCKEMU_EPOLL_OP_TABLE(CHECK_LIBC)
}

// The calls that were misread by hand before this decoder existed.
void testDecodedFlags() {
    // bionic fork(): no CLONE_VM and no CLONE_THREAD.
    CHECK_TEXT(describeFlags("clone_flags", 0x1200011),
               "CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD");
    // Distinguish the four arm64 bits and exercise both parts of O_TMPFILE.
    CHECK_TEXT(describeFlags("open_flags", 0x4000), "O_RDONLY|O_DIRECTORY");
    CHECK_TEXT(describeFlags("open_flags", 0x88000), "O_RDONLY|O_NOFOLLOW|O_CLOEXEC");
    CHECK_TEXT(describeFlags("open_flags", 0x10000), "O_RDONLY|O_DIRECT");
    CHECK_TEXT(describeFlags("open_flags", 0xa0000), "O_RDONLY|O_LARGEFILE|O_CLOEXEC");
    CHECK_TEXT(describeFlags("open_flags", 0x404002), "O_RDWR|O_DIRECTORY|__O_TMPFILE");
    CHECK_TEXT(describeFlags("futex_op", 9 | 128), "FUTEX_WAIT_BITSET|FUTEX_PRIVATE_FLAG");
    // Bits the table does not know stay visible.
    CHECK_TEXT(describeFlags("open_flags", 0x80000 | 0x1000000000ull),
               "O_RDONLY|O_CLOEXEC|0x1000000000");
    CHECK_TEXT(describeFlags("mmap_flags", 0x22), "MAP_PRIVATE|MAP_ANONYMOUS");
    CHECK_TEXT(describeFlags("madvise", 4), "MADV_DONTNEED");
    CHECK_TEXT(describeFlags("prctl_option", 0x53564d41), "PR_SET_VMA");
    CHECK_TEXT(describeFlags("rename_flags", 0x6), "RENAME_EXCHANGE|RENAME_WHITEOUT");
    CHECK_TEXT(describeFlags("ptrace_request", 0), "PTRACE_TRACEME");
    CHECK_TEXT(describeFlags("signal", 9), "SIGKILL");
    CHECK(describeFlags("no_such_table", 1).empty());
    CHECK_TEXT(errnoName(2), "ENOENT");
    CHECK(errnoName(4095).empty());
}

} // namespace

int main() {
    if (!uapi().readable()) {
        std::fprintf(stderr, "kernel UAPI headers are not installed (package linux-libc-dev)\n");
        return test::finish("flag_tables_test");
    }
    testKernelTables();
    testLibcTables();
    testDecodedFlags();
    return test::finish("flag_tables_test");
}
