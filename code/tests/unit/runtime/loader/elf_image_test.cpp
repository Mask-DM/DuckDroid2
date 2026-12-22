// SPDX-License-Identifier: GPL-2.0-only
// Unit: the ELF reader accepts a real fixture and rejects malformed input.
// The fixtures are the same ones the 04 gate loads (so-runtime view).

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "runtime/loader/elf/elf_image.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime::loader;

namespace {

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(input),
                                std::istreambuf_iterator<char>());
}

bool hasSymbol(const ElfImage& image, std::string_view name) {
    for (const ElfSymbol& symbol : image.symbols()) {
        if (symbol.name == name && !symbol.undefined()) {
            return true;
        }
    }
    return false;
}

void checkAndroidPacked(std::vector<uint8_t> bytes) {
    auto image = ElfImage::parse(bytes, "init-budget-aps2.so");
    CHECK_RESULT(image);
    if (!image.ok()) return;
    const auto& parsed = image.value();
    CHECK(parsed.initArray().has_value());
    CHECK_EQ(parsed.initArraySize(), 3 * sizeof(uint64_t));
    CHECK_EQ(parsed.relocations().size(), 3);
    if (!parsed.initArray()) return;
    uint64_t slot = *parsed.initArray();
    for (const auto& relocation : parsed.relocations()) {
        CHECK_EQ(relocation.offset, slot);
        CHECK_EQ(relocation.type, R_AARCH64_RELATIVE);
        CHECK_EQ(relocation.symbol, 0);
        const auto target = static_cast<uint64_t>(relocation.addend);
        CHECK(std::any_of(parsed.segments().begin(), parsed.segments().end(), [target](const auto& segment) {
            return (segment.flags & PF_X) && target >= segment.vaddr && target - segment.vaddr < segment.filesz;
        }));
        slot += sizeof(uint64_t);
    }

    // Use the fixture's real APS2 table to exercise signed addend deltas
    // independently of the linker's choice of grouping for constructors.
    constexpr std::string_view magic = "APS2";
    auto table = std::search(bytes.begin(), bytes.end(), magic.begin(), magic.end());
    CHECK(table != bytes.end());
    if (table == bytes.end()) return;
    auto payload = table + magic.size();
    constexpr uint8_t grouped[] = {2, 0, 2, 11, 8, 0x83, 8, 5, 0x7e};
    CHECK(bytes.end() - payload >= 11);
    if (bytes.end() - payload < 11) return;
    std::copy_n(grouped, sizeof(grouped), payload);
    auto signed_delta = ElfImage::parse(bytes, "signed-addends.so");
    CHECK_RESULT(signed_delta);
    if (signed_delta.ok()) {
        const auto& relocs = signed_delta.value().relocations();
        CHECK_EQ(relocs.size(), 2);
        if (relocs.size() == 2) {
            CHECK_EQ(relocs[0].offset, 8);
            CHECK_EQ(relocs[1].offset, 16);
            CHECK_EQ(relocs[0].addend, 5);
            CHECK_EQ(relocs[1].addend, 3);
        }
    }
    const auto reject = [&](std::string_view detail) {
        auto result = ElfImage::parse(bytes, "bad-aps2.so");
        CHECK(!result.ok());
        if (result.ok()) return;
        CHECK(result.error().code == ErrorCode::InvalidArgument);
        CHECK(result.error().message.ends_with(detail));
    };
    payload[2] = 3;
    reject("group is invalid");
    payload[0] = 0x7f; // negative count
    reject("count is invalid");
    payload[0] = 2;
    // No terminating byte for the initial offset. The parser must report
    // the input error and remain usable for the following fixtures.
    std::fill_n(payload + 1, 10, 0x80);
    reject("relocations are truncated");
}

void useAndroidRelrTags(std::vector<uint8_t>& bytes) {
    Elf64_Ehdr header{};
    std::memcpy(&header, bytes.data(), sizeof(header));
    for (uint16_t index = 0; index < header.e_phnum; ++index) {
        Elf64_Phdr program{};
        std::memcpy(&program, bytes.data() + header.e_phoff + index * sizeof(program), sizeof(program));
        if (program.p_type != PT_DYNAMIC) {
            continue;
        }
        for (uint64_t offset = 0; offset + sizeof(Elf64_Dyn) <= program.p_filesz;
             offset += sizeof(Elf64_Dyn)) {
            auto* entry = reinterpret_cast<Elf64_Dyn*>(bytes.data() + program.p_offset + offset);
            if (entry->d_tag == DT_RELR) {
                entry->d_tag = 0x6fffe000;
            } else if (entry->d_tag == DT_RELRSZ) {
                entry->d_tag = 0x6fffe001;
            } else if (entry->d_tag == DT_RELRENT) {
                entry->d_tag = 0x6fffe003;
            }
        }
    }
}

std::optional<uint64_t> fileValue(const ElfImage& image, uint64_t address) {
    for (const ElfSegment& segment : image.segments()) {
        if (address < segment.vaddr || address - segment.vaddr > segment.filesz ||
            segment.filesz - (address - segment.vaddr) < sizeof(uint64_t)) {
            continue;
        }
        uint64_t value = 0;
        std::memcpy(&value, image.bytes().data() + segment.offset + address - segment.vaddr, sizeof(value));
        return value;
    }
    return std::nullopt;
}

void checkFinalizers(const ElfImage& fixture) {
    CHECK(!fixture.finiFunction() && !fixture.finiArray() && !fixture.nodelete());
    CHECK_EQ(fixture.finiArraySize(), 0);
    const auto slots = *fixture.initArray();
    const auto size = fixture.initArraySize();
    const auto target = fileValue(fixture, slots);
    CHECK(target.has_value());
    if (!target) return;

    // Reuse the RELR fixture's actual code and array addresses. A minimal
    // dynamic table isolates these tags from other metadata and their order.
    auto bytes = fixture.bytes();
    Elf64_Dyn tags[5]{};
    Elf64_Phdr dynamic{};
    for (uint16_t i = 0; i < fixture.phnum(); ++i) {
        std::memcpy(&dynamic, fixture.phdrBytes().data() + i * sizeof(dynamic), sizeof(dynamic));
        if (dynamic.p_type == PT_DYNAMIC) break;
    }
    CHECK(dynamic.p_type == PT_DYNAMIC && dynamic.p_filesz >= sizeof(tags));
    if (dynamic.p_type != PT_DYNAMIC || dynamic.p_filesz < sizeof(tags)) return;
    tags[0].d_tag = DT_FLAGS_1;
    tags[0].d_un.d_val = DF_1_NOW | DF_1_NODELETE;
    tags[1].d_tag = DT_FINI;
    tags[1].d_un.d_ptr = *target;
    tags[2].d_tag = DT_FINI_ARRAYSZ;
    tags[2].d_un.d_val = size;
    tags[3].d_tag = DT_FINI_ARRAY;
    tags[3].d_un.d_ptr = slots;
    const auto parse = [&] {
        std::memcpy(bytes.data() + dynamic.p_offset, tags, sizeof(tags));
        return ElfImage::parse(bytes, "fini.so");
    };
    const auto image = parse();
    CHECK_RESULT(image);
    if (image.ok()) {
        CHECK(image.value().nodelete());
        CHECK(image.value().finiFunction() == target);
        CHECK(image.value().finiArray() == slots);
        CHECK_EQ(image.value().finiArraySize(), size);
    }
    const auto reject = [&](size_t index, int64_t tag, uint64_t value) {
        const auto original = tags[index];
        tags[index].d_tag = tag;
        tags[index].d_un.d_val = value;
        const auto bad = parse();
        CHECK(!bad.ok() && bad.error().code == ErrorCode::InvalidArgument);
        tags[index] = original;
    };
    reject(1, DT_FINI, slots); // readable data, not code
    reject(1, DT_FINI, *target + 1);
    reject(2, DT_FLAGS, 0); // missing size
    reject(3, DT_NULL, 0); // missing address
    reject(2, DT_FINI_ARRAYSZ, size - 1);
    reject(2, DT_FINI_ARRAYSZ, UINT64_MAX - sizeof(Elf64_Addr) + 1);
    reject(3, DT_FINI_ARRAY, slots + 1);
    reject(3, DT_FINI_ARRAY, UINT64_MAX - sizeof(Elf64_Addr) + 1);
    tags[0].d_un.d_val = DF_1_NOW;
    tags[2].d_un.d_val = 0;
    const auto empty = parse();
    CHECK_RESULT(empty);
    if (empty.ok()) {
        CHECK(!empty.value().nodelete());
        CHECK_EQ(empty.value().finiArraySize(), 0);
    }
}

} // namespace

int main() {
    const std::string dir = DUCKEMU_SO_DIR;
    const std::vector<uint8_t> bytes = readFile(dir + "/liba.so");
    CHECK(!bytes.empty());

    auto image = ElfImage::parse(bytes, "liba.so");
    CHECK_RESULT(image);
    if (image.ok()) {
        const ElfImage& parsed = image.value();
        CHECK(parsed.soname() == "liba.so");
        CHECK(parsed.segments().size() >= 3);
        CHECK_EQ(parsed.needed().size(), 3u);
        CHECK(hasSymbol(parsed, "a_entry"));
        CHECK(hasSymbol(parsed, "g_ctor_ran"));
        CHECK(parsed.initArray().has_value());
        CHECK(!parsed.relocations().empty());
        CHECK(!parsed.pltRelocations().empty());

        // Moving the same table outside the image requires private storage.
        Elf64_Ehdr header{};
        std::memcpy(&header, bytes.data(), sizeof(header));
        CHECK(parsed.phdrVaddr() == header.e_phoff);
        auto relocated = bytes;
        header.e_phoff = (relocated.size() + 7) & ~uint64_t{7};
        relocated.resize(header.e_phoff);
        const auto table = parsed.phdrBytes();
        std::memcpy(relocated.data(), &header, sizeof(header));
        relocated.insert(relocated.end(), table.begin(), table.end());
        auto outside = ElfImage::parse(std::move(relocated), "outside.so");
        CHECK_RESULT(outside);
        if (outside.ok()) {
            CHECK(!outside.value().phdrVaddr());
            CHECK(std::ranges::equal(outside.value().phdrBytes(), table));
        }

        // Every PT_LOAD keeps its file image inside the buffer.
        for (const ElfSegment& segment : parsed.segments()) {
            CHECK(segment.memsz >= segment.filesz);
            CHECK(segment.offset + segment.filesz <= bytes.size());
        }
    }

    checkAndroidPacked(readFile(dir + "/libinit_budget_aps2.so"));
    auto android_relr_bytes = readFile(dir + "/libinit_budget.so");
    constexpr size_t constructors = 3;
    CHECK(android_relr_bytes.size() >= sizeof(Elf64_Ehdr));
    if (android_relr_bytes.size() < sizeof(Elf64_Ehdr)) return test::finish("elf_image_test");
    useAndroidRelrTags(android_relr_bytes);
    auto android_relr = ElfImage::parse(std::move(android_relr_bytes), "android-relr.so");
    CHECK_RESULT(android_relr);
    if (android_relr.ok()) CHECK(android_relr.value().initArray().has_value());
    if (android_relr.ok() && android_relr.value().initArray().has_value()) {
        const ElfImage& parsed = android_relr.value();
        checkFinalizers(parsed);
        CHECK_EQ(parsed.initArraySize(), constructors * sizeof(uint64_t));
        for (uint64_t index = 0; index < parsed.initArraySize() / sizeof(uint64_t); ++index) {
            const uint64_t slot = *parsed.initArray() + index * sizeof(uint64_t);
            const auto expected = fileValue(parsed, slot);
            CHECK(expected.has_value());
            const auto relocation = std::find_if(parsed.relocations().begin(), parsed.relocations().end(),
                [slot](const ElfRelocation& candidate) { return candidate.offset == slot; });
            CHECK(relocation != parsed.relocations().end());
            if (expected.has_value() && relocation != parsed.relocations().end()) {
                CHECK_EQ(relocation->type, 1027u);
                CHECK_EQ(relocation->addend, *expected);
            }
        }
    }

    // Relocation and symbol lookup use program headers even if the optional
    // section table starts past EOF. Keep this independent of private samples.
    if (bytes.size() >= sizeof(Elf64_Ehdr)) {
        auto damaged = bytes;
        Elf64_Ehdr header{};
        std::memcpy(&header, damaged.data(), sizeof(header));
        header.e_shoff = damaged.size() + 1;
        std::memcpy(damaged.data(), &header, sizeof(header));
        auto no_sections = ElfImage::parse(std::move(damaged), "damaged-sections.so");
        CHECK_RESULT(no_sections);
        if (no_sections.ok()) {
            CHECK(hasSymbol(no_sections.value(), "a_entry"));
            CHECK_EQ(no_sections.value().needed().size(), 3u);
            CHECK(!no_sections.value().relocations().empty());
        }
    }

    // Not an ELF file at all.
    auto garbage = ElfImage::parse(std::vector<uint8_t>{ 1, 2, 3, 4 }, "garbage");
    CHECK(!garbage.ok());

    // A real header with the rest cut off.
    std::vector<uint8_t> truncated(bytes.begin(), bytes.begin() + 64);
    auto cut = ElfImage::parse(std::move(truncated), "truncated");
    CHECK(!cut.ok());

    auto log = readFile(std::string(DUCKEMU_ROM_LIB64) + "/liblog.so");
    auto logger = ElfImage::parse(log, "liblog.so");
    CHECK_RESULT(logger);
    if (logger.ok()) {
        CHECK(logger.value().soname() == "liblog.so");
        CHECK(hasSymbol(logger.value(), "__android_log_write"));
        log[EI_MAG0] = 0;
        CHECK(!ElfImage::parse(std::move(log), "corrupt-liblog.so").ok());
    }

    return test::finish("elf_image_test");
}
