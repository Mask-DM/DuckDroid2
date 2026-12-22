// SPDX-License-Identifier: GPL-2.0-only
#include <cerrno>
#include <cstdint>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/loader/bionic/shared_globals.hpp"
#include "runtime/loader/tls/tls_layout.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

void checkSharedGlobals(RuntimeInstance& instance, uint64_t library) {
    using namespace runtime::tls::abi;
    loader::TlsLayout layout;
    CHECK(!layout.reserve(1, 16, 16).ok());
    CHECK(!layout.reserve(1, kGuestPageSize * 2).ok());
    CHECK(!layout.reserve(1, 5).ok());
    auto first = layout.reserve(16, 16, 7);
    CHECK_RESULT(first);
    if (!first.ok()) return;
    const uint64_t offset = first.value() + kThreadPointerOffset;
    CHECK_EQ(offset, loader::TlsLayout::kModulesBase + 7);
    auto next = layout.reserve(1, 16, 1);
    CHECK_RESULT(next);
    if (next.ok()) CHECK_EQ(next.value() + kThreadPointerOffset, loader::TlsLayout::kModulesBase + 33);

    RuntimeMemory memory;
    loader::BionicGlobals globals(memory, {});
    auto initialized = globals.initialize();
    CHECK_RESULT(initialized);
    if (!initialized.ok()) return;
    globals.setStaticTlsLayout(layout.paddedSize(), layout.alignment(), 0, tls::kBionicTlsOffset);
    loader::TlsModuleSpec spec;
    spec.segment_size = 16;
    spec.segment_alignment = 16;
    spec.segment_skew = 7;
    spec.init_ptr = GuestVA{0x10207};
    spec.init_size = 8;
    spec.static_offset = offset;
    spec.soinfo = 0x10000;
    auto startup = globals.addTlsModule(spec, true);
    CHECK_RESULT(startup);
    if (!startup.ok()) return;
    CHECK_EQ(startup.value().id, 1);
    CHECK_EQ(startup.value().generation, kInitialTlsGeneration + 1);
    globals.finalizeStaticTls();

    // During preinit libc supplies a second generation word to the linker.
    auto mirror = memory.map(kGuestPageSize, PermReadWrite, "libc-tls-generation");
    CHECK_RESULT(mirror);
    if (!mirror.ok()) return;
    const auto mirror_address = mirror.value().value();
    CHECK_RESULT(memory.write(mirror.value(), &startup.value().generation, sizeof(uint64_t)));
    CHECK_RESULT(memory.write(globals.address() + kTlsGenerationLibcOffset, &mirror_address, sizeof(mirror_address)));
    spec.segment_size = 32;
    auto dynamic = globals.addTlsModule(spec, false);
    CHECK_RESULT(dynamic);
    if (!dynamic.ok()) return;
    CHECK_EQ(dynamic.value().id, 2);
    CHECK_EQ(dynamic.value().generation, kInitialTlsGeneration + 2);
    auto check = instance.lookupSymbol(library, "check_bionic_globals");
    auto data = instance.mapMemory(2 * kGuestPageSize, PermReadWrite, "bionic-records");
    CHECK_RESULT(check);
    CHECK_RESULT(data);
    if (!check.ok() || !data.ok()) return;
    const auto copy = [&](GuestVA src, GuestVA dest, size_t bytes) {
        std::vector<uint8_t> buffer(bytes);
        CHECK_RESULT(memory.read(src, buffer.data(), bytes));
        CHECK_RESULT(instance.writeMemory(dest, buffer.data(), bytes));
    };
    uint64_t table = 0;
    CHECK_RESULT(memory.read(globals.address() + kTlsModuleTableOffset, &table, sizeof(table)));
    const auto records = data.value() + kGuestPageSize;
    const auto verify = [&](uint64_t generation, uint64_t second, uint64_t third = 0, bool rolled_back = false) {
        uint64_t libc_generation = 0;
        CHECK_RESULT(memory.read(mirror.value(), &libc_generation, sizeof(libc_generation)));
        CHECK_EQ(libc_generation, generation);
        CHECK_EQ(globals.tlsCheckpoint().generation, generation);
        CHECK_EQ(globals.tlsStaticModuleCount(), 1);
        CHECK_EQ(globals.tlsModuleCount(), third ? 3 : 2);
        CHECK(globals.matchesTlsModule(1, startup.value().generation));
        copy(globals.address(), data.value(), kSharedGlobalsSize);
        copy(GuestVA{table}, records, (third || rolled_back ? 3 : 2) * kTlsModuleSize);
        auto checked = instance.callFunction(check.value(), {data.value().value(), records.value(), offset,
                                                            generation, second, third, rolled_back});
        CHECK_RESULT(checked);
        if (checked.ok()) {
            CHECK(!checked.value().exit_code.has_value());
            CHECK_EQ(checked.value().return_value, 0);
        }
    };
    const auto original = dynamic.value();
    verify(original.generation, original.generation);
    const auto fixed = globals.removeDynamicTls(startup.value().id, startup.value().generation);
    CHECK(!fixed.ok() && fixed.error().code == ErrorCode::InvalidArgument);

    // Android 15 pthread_rwlock.cpp encodes one reader at bit 2 and the
    // writer flag at bit 31. Neither case may publish a partial change.
    for (uint32_t state : {1u << 2, 1u << 31}) {
        CHECK_RESULT(memory.write(globals.address() + kTlsRwlockOffset, &state, sizeof(state)));
        const auto add = globals.addTlsModule(spec, false);
        const auto remove = globals.removeDynamicTls(original.id, original.generation);
        CHECK(!add.ok() && add.error().code == ErrorCode::Unsupported);
        CHECK(!remove.ok() && remove.error().code == ErrorCode::Unsupported);
        verify(original.generation, original.generation);
    }
    const uint32_t unlocked = 0;
    CHECK_RESULT(memory.write(globals.address() + kTlsRwlockOffset, &unlocked, sizeof(unlocked)));
    CHECK_RESULT(globals.removeDynamicTls(original.id, original.generation));
    CHECK(!globals.matchesTlsModule(original.id, original.generation));
    verify(original.generation, 0);

    // A failed write to libc's mirror must not publish a generation.
    auto stale_mirror = memory.map(kGuestPageSize, PermReadWrite, "expired-generation");
    CHECK_RESULT(stale_mirror);
    if (!stale_mirror.ok()) return;
    const auto expired = stale_mirror.value().value();
    CHECK_RESULT(memory.unmap(stale_mirror.value(), kGuestPageSize));
    CHECK_RESULT(memory.write(globals.address() + kTlsGenerationLibcOffset, &expired, sizeof(expired)));
    CHECK(!globals.addTlsModule(spec, false).ok());
    CHECK_RESULT(memory.write(globals.address() + kTlsGenerationLibcOffset, &mirror_address, sizeof(mirror_address)));
    verify(original.generation, 0);

    // A failed graph can fill a pre-existing hole and append another slot.
    // Roll back both allocations without rewinding the published generation.
    const auto mark = globals.tlsCheckpoint();
    auto reused = globals.addTlsModule(spec, false);
    CHECK_RESULT(reused);
    if (!reused.ok()) return;
    CHECK_EQ(reused.value().id, original.id);
    CHECK_EQ(reused.value().generation, original.generation + 1);
    const auto stale = globals.removeDynamicTls(original.id, original.generation);
    CHECK(!stale.ok() && stale.error().code == ErrorCode::InvalidArgument);
    verify(reused.value().generation, reused.value().generation);
    auto appended = globals.addTlsModule(spec, false);
    CHECK_RESULT(appended);
    if (!appended.ok()) return;
    CHECK_EQ(appended.value().id, 3);
    CHECK_EQ(appended.value().generation, reused.value().generation + 1);
    verify(appended.value().generation, reused.value().generation, appended.value().generation);
    CHECK_RESULT(globals.rollbackTlsModules(mark));
    CHECK(!globals.matchesTlsModule(reused.value().id, reused.value().generation));
    CHECK(!globals.matchesTlsModule(appended.value().id, appended.value().generation));
    verify(appended.value().generation, 0, 0, true);

    auto replacement = globals.addTlsModule(spec, false);
    CHECK_RESULT(replacement);
    if (!replacement.ok()) return;
    CHECK_EQ(replacement.value().id, original.id);
    CHECK_EQ(replacement.value().generation, appended.value().generation + 1);
    CHECK(!globals.removeDynamicTls(reused.value().id, reused.value().generation).ok());
    verify(replacement.value().generation, replacement.value().generation);
}

void checkSourceBuiltBionic() {
    RuntimeConfig config;
    // Distinguish the two identity fields and avoid the runtime defaults.
    config.library_search_paths = {DUCKEMU_AOSP15_LOG_DIR};
    config.pid = 3101;
    config.tid = 3102;
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& instance = *created.value();
    auto library = instance.loadLibrary(DUCKEMU_AOSP15_TEST_SO);
    CHECK_RESULT(library);
    if (!library.ok()) return;
    auto verify = instance.lookupSymbol(library.value(), "check_bionic_thread");
    auto errno_entry = instance.lookupSymbol(library.value(), "__errno");
    CHECK_RESULT(verify);
    CHECK_RESULT(errno_entry);
    if (!verify.ok() || !errno_entry.ok()) return;
    auto checked = instance.callFunction(verify.value(),
                                        {config.pid, config.tid, config.stack_size, kGuestPageSize});
    CHECK_RESULT(checked);
    if (!checked.ok()) return;
    CHECK(!checked.value().exit_code.has_value());
    CHECK_EQ(checked.value().return_value, 0);
    if (checked.value().return_value != 0) return;

    // Read back the error through the exported bionic accessor in a separate call.
    auto address = instance.callFunction(errno_entry.value());
    CHECK_RESULT(address);
    if (!address.ok()) return;
    CHECK(!address.value().exit_code.has_value());
    int32_t saved = 0;
    CHECK_RESULT(instance.readMemory(GuestVA{address.value().return_value}, &saved, sizeof(saved)));
    CHECK_EQ(saved, EBADF);
    checkSharedGlobals(instance, library.value());
}

} // namespace

int main() {
    checkSourceBuiltBionic();
    return test::finish("aosp15_bionic");
}
