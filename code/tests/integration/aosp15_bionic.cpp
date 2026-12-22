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
    CHECK_RESULT(globals.addTlsModule(1, spec, true));
    globals.finalizeStaticTls();
    spec.segment_size = 32;
    CHECK_RESULT(globals.addTlsModule(2, spec, false));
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
    copy(globals.address(), data.value(), kSharedGlobalsSize);
    const auto records = data.value() + kGuestPageSize;
    for (const bool abandoned : {false, true}) {
        if (abandoned) globals.abandonTlsModule(1);
        copy(GuestVA{table}, records, 2 * kTlsModuleSize);
        auto checked = instance.callFunction(check.value(), {data.value().value(), records.value(), offset, abandoned});
        CHECK_RESULT(checked);
        if (checked.ok()) CHECK_EQ(checked.value().return_value, 0);
    }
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
