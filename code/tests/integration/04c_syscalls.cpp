// SPDX-License-Identifier: GPL-2.0-only
// M4.6 S2 gate: the light syscall surface preinit needs, driven through the
// ROM libc wrappers. Each call asserts both the success path and the errno
// the kernel would report, so a handler that silently zeroes is caught.
//
// Covered: getpid/gettid/getuid/getgid/getppid, uname, getcwd, gettimeofday,
// clock_gettime, clock_getres, clock_getcpuclockid, pthread_getcpuclockid,
// getrandom, prctl, sched_getaffinity, sched_yield, getpriority/setpriority,
// sigaltstack, getrlimit, anonymous mmap/madvise. exit/exit_group and
// clone/futex have their own gates.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

constexpr uint32_t kPid = 1000;
constexpr uint32_t kTid = 1;
constexpr uint32_t kUid = 1000;

constexpr uint64_t kScratchSize = 0x4000;
constexpr uint64_t kUnameSize = 65 * 6;
constexpr uint64_t kAffinitySize = 128; // bionic's cpu_set_t: 1024 bits
constexpr uint64_t kCpuinfoRoom = 0x3800;
constexpr uint64_t kRandomBytes = 32;
constexpr uint64_t kNameSize = 16;
constexpr uint64_t kPathSize = 0x100;

constexpr uint64_t kClockRealtime = 0;
constexpr uint64_t kClockMonotonic = 1;
constexpr uint64_t kClockProcessCputime = 2;
constexpr uint64_t kClockThreadCputime = 3;
constexpr uint32_t kClockGettimeNr = 113;
constexpr uint32_t kClockGetresNr = 114;
constexpr uint64_t kClockRealtimeCoarse = 5;
constexpr uint64_t kClockMonotonicCoarse = 6;
constexpr uint64_t kClockInvalid = 99;
constexpr uint64_t kRlimitStack = 3;
constexpr uint64_t kRlimitNoFile = 7;
constexpr uint64_t kPrGetName = 16;
constexpr uint64_t kPrSetTaggedAddrCtrl = 55;
constexpr uint64_t kTcgets = 0x5401;
constexpr uint64_t kAtFdcwd = static_cast<uint64_t>(-100);
constexpr uint64_t kSleepNs = 5000000ULL;
constexpr int kSigrtmax = 64;
constexpr uint32_t kRtSigactionNr = 134;
constexpr uint32_t kRtSigprocmaskNr = 135;
constexpr uint32_t kExecveNr = 221;
constexpr uint32_t kMunmapNr = 215;
constexpr uint32_t kMsyncNr = 227;
constexpr uint32_t kMremapNr = 216;
constexpr uint32_t kMmapNr = 222;
constexpr uint32_t kMprotectNr = 226;
constexpr uint32_t kMadviseNr = 233;
constexpr uint64_t kMadvDontNeed = 4;
constexpr uint64_t kMadvRemove = 9;
constexpr uint64_t kMapPrivateAnonymous = 0x22;
constexpr uint32_t kRtSigsuspendNr = 133;

constexpr int kEsrch = 3;
constexpr int kEnoent = 2;
constexpr int kEnosys = 38;
constexpr int kEbadf = 9;
constexpr int kEnomem = 12;
constexpr int kEfault = 14;
constexpr int kEinval = 22;
constexpr int kEnotty = 25;

struct Functions {
    GuestVA getpid;
    GuestVA gettid;
    GuestVA getuid;
    GuestVA getgid;
    GuestVA getppid;
    GuestVA uname;
    GuestVA getcwd;
    GuestVA gettimeofday;
    GuestVA clock_gettime;
    GuestVA clock_getres;
    GuestVA clock_getcpuclockid;
    GuestVA pthread_self;
    GuestVA pthread_getcpuclockid;
    GuestVA nanosleep;
    GuestVA syscall;
    GuestVA clock_nanosleep;
    GuestVA getrandom;
    GuestVA prctl;
    GuestVA sched_getaffinity;
    GuestVA sched_yield;
    GuestVA sigaltstack;
    GuestVA sigaction;
    GuestVA mprotect;
    GuestVA getpriority;
    GuestVA setpriority;
    GuestVA getrlimit;
    GuestVA isatty;
    GuestVA ioctl;
    GuestVA kill;
    GuestVA raise;
    GuestVA openat;
    GuestVA read;
    GuestVA close;
    GuestVA errno_fn;
};

std::string romLibc() {
    return std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so";
}

uint64_t callGuest(RuntimeInstance& instance, GuestVA entry,
                   const std::array<uint64_t, 8>& args) {
    auto call = instance.callFunction(entry, args);
    CHECK_RESULT(call);
    return call.ok() ? call.value().return_value : 0;
}

bool readGuest(RuntimeInstance& instance, uint64_t address, void* buffer, uint64_t size) {
    auto read = instance.readMemory(GuestVA{ address }, buffer, size);
    CHECK_RESULT(read);
    return read.ok();
}

bool writeGuest(RuntimeInstance& instance, uint64_t address, const void* buffer, uint64_t size) {
    auto written = instance.writeMemory(GuestVA{ address }, buffer, size);
    CHECK_RESULT(written);
    return written.ok();
}

// int-returning libc wrappers only define w0 on failure (-1 arrives as
// 0x00000000ffffffff); ssize_t-returning ones sign-extend.
bool failed(uint64_t value) {
    return static_cast<int32_t>(value) == -1;
}

// Android LP64 Bionic translates this public layout to the kernel action
// tested below. The handler and the faulting store are ordinary guest C.
struct BionicAction {
    int32_t flags;
    uint64_t handler, mask, restorer;
    bool operator==(const BionicAction&) const = default;
};

struct BionicStack {
    uint64_t base;
    int32_t flags;
    uint64_t size;
    bool operator==(const BionicStack&) const = default;
};

static_assert(sizeof(BionicAction) == 32 && sizeof(BionicStack) == 24);

// A profile can advertise arm64 features the executor does not enforce.
// In that case preserve the requested RWX bits and report the limitation.
void checkOptionalProtection(RuntimeConfig config) {
    config.device.hwcap2 = (1ULL << 17) | (1ULL << 18); // HWCAP2_BTI | HWCAP2_MTE
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& guest = *created.value();
    auto libc = guest.loadLibrary(romLibc());
    CHECK_RESULT(libc);
    if (!libc.ok()) return;
    auto entry = guest.lookupSymbol(libc.value(), "syscall");
    CHECK_RESULT(entry);
    if (!entry.ok()) return;
    const auto page = callGuest(guest, entry.value(),
                                { kMmapNr, 0, kGuestPageSize, PermReadWrite, kMapPrivateAnonymous, UINT64_MAX, 0 });
    CHECK(!failed(page));
    if (failed(page)) return;
    int observed = 0;
    const auto listener = guest.addSvcListener([&](const observer::SvcEvent& event) {
        if (event.name != "mprotect") return;
        CHECK(event.support == observer::SvcSupport::Degraded);
        ++observed;
    });
    for (const auto bit : { 0x10u, 0x20u }) {
        CHECK_EQ(callGuest(guest, entry.value(), { kMprotectNr, page, kGuestPageSize, bit | PermRead }), 0);
        CHECK_EQ(guest.permissionsAt(GuestVA{ page }), PermRead);
    }
    CHECK(guest.removeSvcListener(listener));
    CHECK_EQ(observed, 2);
    CHECK_EQ(callGuest(guest, entry.value(), { kMunmapNr, page, kGuestPageSize }), 0);
}

// Each case targets only threads in its own guest. The ROM syscall wrapper
// exercises the same dispatcher as a guest executable.
void checkLocalSigkill(const RuntimeConfig& config, uint64_t number, uint32_t pid = kPid) {
    constexpr uint64_t kill_nr = 129, tgkill_nr = 131, sigkill = 9;
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& guest = *created.value();
    auto libc = guest.loadLibrary(romLibc());
    CHECK_RESULT(libc);
    if (!libc.ok()) return;
    auto entry = guest.lookupSymbol(libc.value(), "syscall");
    auto error_fn = guest.lookupSymbol(libc.value(), "__errno");
    CHECK_RESULT(entry);
    CHECK_RESULT(error_fn);
    if (!entry.ok() || !error_fn.ok()) return;
    auto args = [&](uint64_t tid, uint64_t signal) -> std::array<uint64_t, 8> {
        if (number == tgkill_nr) return { number, pid, tid, signal };
        return { number, number == kill_nr ? pid : tid, signal };
    };
    auto probe = guest.callFunction(entry.value(), args(kTid, 0));
    CHECK_RESULT(probe);
    if (!probe.ok()) return;
    CHECK_EQ(probe.value().return_value, 0);
    CHECK(!probe.value().guest_signal_source && !probe.value().exit_code);
    if (number != kill_nr) {
        const auto slot = callGuest(guest, error_fn.value(), {});
        auto rejected = guest.callFunction(entry.value(), args(kTid + 1, sigkill));
        CHECK_RESULT(rejected);
        if (!rejected.ok()) return;
        CHECK(failed(rejected.value().return_value));
        CHECK(!rejected.value().guest_signal_source && !rejected.value().exit_code);
        int32_t error = 0;
        readGuest(guest, slot, &error, sizeof(error));
        CHECK_EQ(error, kEsrch);
    }
    CHECK(guest.takesCalls());
    auto call = guest.callFunction(entry.value(), args(kTid, sigkill));
    CHECK_RESULT(call);
    if (!call.ok()) return;
    std::printf("  guest syscall %llu: exit=%d callable=%d\n",
        static_cast<unsigned long long>(number), call.value().exit_code.value_or(-1),
        int(guest.takesCalls()));
    CHECK_EQ(call.value().exit_code.value_or(-1), 137);
    CHECK_EQ(call.value().termination_signal, sigkill);
    const auto& source = call.value().guest_signal_source;
    CHECK(source.has_value());
    if (source) {
        CHECK(std::string_view(source->syscallName()) ==
              (number == kill_nr ? "kill" : number == tgkill_nr ? "tgkill" : "tkill"));
        CHECK_EQ(source->sender_pid, kPid);
        CHECK_EQ(source->sender_tid, kTid);
        if (number == kill_nr || number == tgkill_nr) CHECK(source->target_pid == pid);
        else CHECK(!source->target_pid);
        if (number == kill_nr) CHECK(!source->target_tid);
        else CHECK(source->target_tid == kTid);
        CHECK(!source->via_exec);
    }
    CHECK(!guest.callFunction(entry.value(), args(kTid, 0)).ok());
    CHECK(!guest.takesCalls() && !guest.executionFault());
}

void checkSynchronousSegv(RuntimeInstance& instance, const Functions& libc,
                          uint64_t scratch, uint64_t errno_address) {
    constexpr uint64_t segv = 11;
    constexpr int32_t on_stack = 0x08000000, sig_info = 4, disabled = 2;
    constexpr uint64_t stack_size = 16384; // arm64 SIGSTKSZ
    constexpr uint64_t usr1 = 1ULL << (10 - 1), usr2 = 1ULL << (12 - 1);
    constexpr uint64_t set_mask = 2;
    auto fixture = instance.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
    CHECK_RESULT(fixture);
    if (!fixture.ok()) return;
    auto handler = instance.lookupSymbol(fixture.value(), "page_fault_handler");
    auto store = instance.lookupSymbol(fixture.value(), "page_fault_store");
    auto stack = instance.mapMemory(stack_size, PermReadWrite, "signal-alt-stack");
    auto page = instance.mapMemory(kGuestPageSize, PermRead, "signal-data");
    CHECK_RESULT(handler);
    CHECK_RESULT(store);
    CHECK_RESULT(stack);
    CHECK_RESULT(page);
    if (!handler.ok() || !store.ok() || !stack.ok() || !page.ok()) return;

    const uint64_t input = scratch, output = scratch + 64;
    auto change = [&]<typename T>(GuestVA function, uint64_t first, T& old, const T* update = nullptr) {
        if (update) writeGuest(instance, input, update, sizeof(*update));
        const uint64_t arg = update ? input : 0;
        if (function == libc.sigaltstack) {
            CHECK_EQ(callGuest(instance, function, { arg, output }), 0);
        } else {
            CHECK_EQ(callGuest(instance, function, { first, arg, output }), 0);
        }
        readGuest(instance, output, &old, sizeof(old));
    };
    // Bionic sigprocmask filters reserved signals. Set and restore the exact
    // kernel mask through the ROM syscall wrapper for comparison with ucontext.
    auto changeMask = [&](uint64_t& previous, const uint64_t* update = nullptr) {
        if (update) writeGuest(instance, input, update, sizeof(*update));
        CHECK_EQ(callGuest(instance, libc.syscall, {
            kRtSigprocmaskNr, set_mask, update ? input : 0, output, sizeof(previous) }), 0);
        readGuest(instance, output, &previous, sizeof(previous));
    };
    const BionicStack alternate{ stack.value().value(), 0, stack_size };
    const BionicStack off{ 0, disabled, 0 };
    BionicStack original{}, current{};
    change(libc.sigaltstack, 0, current);
    change(libc.sigaltstack, 0, original, &alternate);
    CHECK(original == current);
    for (const BionicStack invalid : { BionicStack{ alternate.base, 4, stack_size },
                                       BionicStack{ alternate.base, 0, 1 } }) {
        writeGuest(instance, input, &invalid, sizeof(invalid));
        CHECK(failed(callGuest(instance, libc.sigaltstack, { input, 0 })));
        int32_t error = 0;
        readGuest(instance, errno_address, &error, sizeof(error));
        CHECK_EQ(error, invalid.flags ? kEinval : kEnomem);
    }
    CHECK(failed(callGuest(instance, libc.sigaltstack, { 1, 0 })));
    int32_t error = 0;
    readGuest(instance, errno_address, &error, sizeof(error));
    CHECK_EQ(error, kEfault);

    const BionicAction action{ sig_info | on_stack, handler.value().value(), usr2, 0 };
    BionicAction old_action{}, registered{};
    uint64_t old_mask = 0, mask = 0;
    change(libc.sigaction, segv, old_action, &action);
    changeMask(old_mask, &usr1);
    const uint64_t data = page.value().value();
    for (uint64_t index = 0; index < 3; ++index) {
        // Two deliveries on the same alternate stack, then SA_ONSTACK
        // falls back to the interrupted main stack when it is disabled.
        if (index == 2) {
            change(libc.sigaltstack, 0, current, &off);
            CHECK(current == alternate);
        }
        const auto& expected = index == 2 ? off : alternate;
        change(libc.sigaltstack, 0, current);
        CHECK(current == expected);
        change(libc.sigaction, segv, registered);
        CHECK(registered == action);
        if (index) CHECK_EQ(callGuest(instance, libc.mprotect, { data, kGuestPageSize, PermRead }), 0);
        CHECK_EQ(instance.permissionsAt(page.value()), PermRead);
        const uint64_t target = data + (index + 1) * sizeof(uint64_t);
        const uint64_t marker = 0x123456789abcdef0ULL + index;
        auto result = instance.callFunction(store.value(), { data, kGuestPageSize, target, marker,
            expected.base, expected.size, usr1, usr1 | usr2 | (1ULL << (segv - 1)) });
        CHECK_RESULT(result);
        if (!result.ok()) return;
        std::printf("  SIGSEGV delivery %llu: stack=%s libvfsraw.c check line=%llu\n",
            static_cast<unsigned long long>(index + 1), index == 2 ? "main" : "alternate",
            static_cast<unsigned long long>(result.value().return_value));
        CHECK_EQ(result.value().return_value, 0);
        uint64_t observed = 0;
        readGuest(instance, target, &observed, sizeof(observed));
        CHECK_EQ(observed, marker);
        CHECK_EQ(instance.permissionsAt(page.value()), PermReadWrite);
        changeMask(mask);
        CHECK_EQ(mask, usr1);
    }
    change(libc.sigaction, segv, registered, &old_action);
    CHECK(registered == action);
    change(libc.sigaltstack, 0, current, &original);
    CHECK(current == off);
    changeMask(mask, &old_mask);
    CHECK_EQ(mask, usr1);
    change(libc.sigaction, segv, registered);
    CHECK(registered == old_action);
    change(libc.sigaltstack, 0, current);
    CHECK(current == original);
    changeMask(mask);
    CHECK_EQ(mask, old_mask);
    CHECK(instance.takesCalls() && !instance.executionFault());

    // A registered but blocked synchronous fault is still terminal. This
    // must be last because the runtime rejects calls after an unhandled fault.
    change(libc.sigaction, segv, registered, &action);
    const uint64_t blocked = usr1 | (1ULL << (segv - 1));
    changeMask(mask, &blocked);
    CHECK_EQ(callGuest(instance, libc.mprotect, { data, kGuestPageSize, PermRead }), 0);
    auto failure = instance.callFunction(store.value(), { data, kGuestPageSize, data, 1 });
    CHECK(!failure.ok() && failure.error().code == ErrorCode::EmulationFault);
    const auto fault = instance.executionFault();
    CHECK(!instance.takesCalls() && fault.has_value());
    if (fault) {
        CHECK(fault->mapping == MappingStatus::AccessDenied);
        CHECK_EQ(fault->address, data);
        CHECK_EQ(fault->size, sizeof(uint64_t));
    }
}

void checkNestedFaults(const RuntimeConfig& config) {
    constexpr uint64_t no_defer = 0x40000000, reset_hand = 0x80000000;
    constexpr uint64_t segv_mask = 1ULL << (11 - 1), bus_mask = 1ULL << (7 - 1);
    constexpr uint64_t alt = 16384;
    struct Case {
        bool bus;
        uint64_t stack_size, flags, mask;
        unsigned frame_edit;
        bool resumes;
    };
    // A read-only store raises SIGSEGV. Its handler either performs another
    // protected store or an LDAR crossing a 16-byte boundary (SIGBUS).
    for (const Case test : {
             Case{true, 0, 0, 0, 0, true},
             Case{true, alt, 0, 0, 0, true},
             Case{false, alt, no_defer, 0, 0, true},
             Case{false, alt, 0, 0, 0, false},
             Case{false, alt, no_defer, segv_mask, 0, false},
             Case{true, alt, 0, bus_mask, 0, false},
             Case{false, alt, no_defer | reset_hand, 0, 0, false},
             Case{true, 6144, 0, 0, 0, false}, // only one signal frame fits
             Case{true, alt, 0, 0, 1, false}, // unaligned return PC
             Case{true, alt, 0, 0, 2, false}, // short ESR record
             Case{true, alt, 0, 0, 3, false}, // unsupported trailing record
             Case{true, alt, 0, 0, 4, true},  // FPSIMD only
         }) {
        auto created = RuntimeInstance::create(config);
        CHECK_RESULT(created);
        if (!created.ok()) return;
        auto& guest = *created.value();
        auto fixture = guest.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
        CHECK_RESULT(fixture);
        if (!fixture.ok()) return;
        auto entry = guest.lookupSymbol(fixture.value(), "nested_faults");
        auto page = guest.mapMemory(kGuestPageSize, PermRead, "nested-read-only");
        auto stack = guest.mapMemory(alt + kGuestPageSize, PermReadWrite, "nested-stack");
        CHECK_RESULT(entry);
        CHECK_RESULT(page);
        CHECK_RESULT(stack);
        if (!entry.ok() || !page.ok() || !stack.ok()) return;
        const auto outer = page.value().value();
        const auto inner = test.bus ? stack.value().value() + 12 : outer + 8;
        std::array<uint64_t, 2> returns{};
        size_t count = 0;
        const auto listener = guest.addSvcListener([&](const observer::SvcEvent& event) {
            if (event.number != 139) return; // arm64 rt_sigreturn
            if (count < returns.size()) returns[count] = event.result;
            ++count;
        });
        const auto call = guest.callFunction(entry.value(), {
            outer, inner, stack.value().value() + kGuestPageSize, test.stack_size,
            test.flags, test.mask, test.bus, test.frame_edit });
        CHECK(guest.removeSvcListener(listener));
        if (test.resumes) {
            CHECK_RESULT(call);
            if (call.ok()) CHECK_EQ(call.value().return_value, 0u);
            CHECK_EQ(count, 2u);
            CHECK_EQ(returns[0], 81u);
            CHECK_EQ(returns[1], 80u);
            CHECK(guest.takesCalls() && !guest.executionFault());
        } else {
            CHECK(!call.ok() && call.error().code == ErrorCode::EmulationFault);
            CHECK_EQ(count, 0u);
            const auto fault = guest.executionFault();
            CHECK(!guest.takesCalls() && fault.has_value());
            if (fault) CHECK_EQ(fault->address, inner);
            if (test.frame_edit && !call.ok()) {
                CHECK(call.error().message.find("invalid or unsupported signal context") != std::string::npos);
            }
        }
    }
}

struct StpPairResult {
    uint64_t signo, error, code, address, fault_address;
    uint64_t store_pc, pc, base, q0[2], q1[2];
    uint64_t base_after, q0_after[2], q1_after[2];
    uint64_t calls;
};
static_assert(sizeof(StpPairResult) == 18 * 8);

// ARM64 STP Q whose second Q reaches a page that denies writes (SEGV_ACCERR).
// The profile's store commit block alone decides whether the first Q stays
// written; si_addr, si_code, the interrupted registers and the skipped
// write-back are the same either way.
void checkStpQPairCommit(RuntimeConfig config, unsigned block) {
    const bool pair = block == 32;
    constexpr uint64_t segv = 11, accerr = 2, sig_info = 4;
    const uint64_t q0[] = {0x5555555555555555ULL, 0x5555555555555555ULL};
    const uint64_t q1[] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    const uint8_t second_q[16] = {0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01,
                                  0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe};
    config.device.store_commit_block_bytes = block;
    struct Probe {
        GuestVA sigaction, mprotect, store, handler;
        uint64_t base, edge, result;
    };
    // Loads the fixture, maps two pages and denies every access to the second.
    auto prepare = [&](RuntimeInstance& instance, Probe& probe) {
        auto libc = instance.loadLibrary(romLibc());
        auto fixture = instance.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
        CHECK_RESULT(libc);
        CHECK_RESULT(fixture);
        if (!libc.ok() || !fixture.ok()) return false;
        auto sigaction = instance.lookupSymbol(libc.value(), "sigaction");
        auto mprotect = instance.lookupSymbol(libc.value(), "mprotect");
        auto store = instance.lookupSymbol(fixture.value(), "stp_pair_store");
        auto handler = instance.lookupSymbol(fixture.value(), "stp_pair_handler");
        auto pages = instance.mapMemory(2 * kGuestPageSize, PermReadWrite, "stp-q-pages");
        auto scratch = instance.mapMemory(kGuestPageSize, PermReadWrite, "stp-q-scratch");
        CHECK_RESULT(sigaction);
        CHECK_RESULT(mprotect);
        CHECK_RESULT(store);
        CHECK_RESULT(handler);
        CHECK_RESULT(pages);
        CHECK_RESULT(scratch);
        if (!sigaction.ok() || !mprotect.ok() || !store.ok() || !handler.ok() ||
            !pages.ok() || !scratch.ok()) return false;
        probe = {sigaction.value(), mprotect.value(), store.value(), handler.value(),
                 pages.value().value(), pages.value().value() + kGuestPageSize,
                 scratch.value().value()};
        CHECK_EQ(callGuest(instance, probe.mprotect, {probe.edge, kGuestPageSize, PermNone}), 0);
        CHECK_EQ(instance.permissionsAt(GuestVA{probe.edge}), PermNone);
        return true;
    };
    // Untouched bytes stay 0x33; a committed first Q is 0x55 and a complete
    // pair continues with q1.
    auto expected_bytes = [&](uint8_t* out, unsigned committed, bool complete) {
        memset(out, 0x33, 32);
        if (complete) memcpy(out + 16, second_q, sizeof(second_q));
        memset(out, 0x55, complete ? 16u : committed);
    };

    // With a handler the guest resumes past the store; the host then reads how
    // many bytes the STP committed before the fault.
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& guest = *created.value();
    Probe probe{};
    if (!prepare(guest, probe)) return;
    const uint64_t action_address = probe.result + sizeof(StpPairResult);
    const uint64_t previous_address = action_address + sizeof(BionicAction);
    const BionicAction action{sig_info, probe.handler.value(), 0, 0};
    writeGuest(guest, action_address, &action, sizeof(action));
    CHECK_EQ(callGuest(guest, probe.sigaction, {segv, action_address, previous_address}), 0);
    const struct {
        unsigned left, committed;
    } cases[] = {
        {0, 0},         {5, 0},           {16, pair ? 0u : 16u}, {21, pair ? 0u : 16u},
        {24, pair ? 0u : 16u}, {31, pair ? 0u : 16u}, {32, 32},
    };
    for (const auto& item : cases) {
        const uint64_t address = probe.edge - item.left;
        const bool faults = item.left < 32;
        uint8_t observed[2 * kGuestPageSize], expected[32];
        memset(observed, 0x33, sizeof(observed));
        writeGuest(guest, probe.base, observed, sizeof(observed));
        StpPairResult result{};
        writeGuest(guest, probe.result, &result, sizeof(result));
        CHECK_EQ(callGuest(guest, probe.store,
                           {address, q0[0], q0[1], q1[0], q1[1], probe.result}), 0);
        readGuest(guest, probe.result, &result, sizeof(result));
        std::printf("  STP Q pair=%d left=%u: calls=%llu signo=%llu code=%llu "
                    "si_addr=edge:%d committed=%u\n",
                    int(pair), item.left, static_cast<unsigned long long>(result.calls),
                    static_cast<unsigned long long>(result.signo),
                    static_cast<unsigned long long>(result.code),
                    int(result.address == probe.edge), item.committed);
        CHECK_EQ(result.calls, faults ? 1u : 0u);
        if (faults) {
            CHECK_EQ(result.signo, segv);
            CHECK_EQ(result.code, accerr);
            CHECK_EQ(result.address, probe.edge); // si_addr: the first forbidden byte
            CHECK_EQ(result.fault_address, probe.edge);
            CHECK_EQ(result.pc, result.store_pc);
            CHECK_EQ(result.base, address);
        }
        CHECK_EQ(result.base_after, address + (faults ? 0u : 32u)); // write-back needs success
        // The frame only exists for a fault; the registers after sigreturn
        // (or after a successful store) always carry the original values.
        if (faults) {
            CHECK(memcmp(result.q0, q0, sizeof(q0)) == 0 && memcmp(result.q1, q1, sizeof(q1)) == 0);
        }
        CHECK(memcmp(result.q0_after, q0, sizeof(q0)) == 0 &&
              memcmp(result.q1_after, q1, sizeof(q1)) == 0);
        expected_bytes(expected, item.committed, !faults);
        readGuest(guest, probe.base, observed, sizeof(observed));
        CHECK(memcmp(observed + (address - probe.base), expected, sizeof(expected)) == 0);
    }
    CHECK(guest.takesCalls() && !guest.executionFault());

    // Without a handler the fault reaches the host with the size the backend
    // reported: a whole Q on the tail page counts 8 bytes, a split Q reports
    // its first forbidden byte.
    for (const unsigned left : {16u, 24u}) {
        auto bare_created = RuntimeInstance::create(config);
        CHECK_RESULT(bare_created);
        if (!bare_created.ok()) return;
        auto& bare = *bare_created.value();
        Probe bare_probe{};
        if (!prepare(bare, bare_probe)) return;
        const uint64_t address = bare_probe.edge - left;
        uint8_t observed[2 * kGuestPageSize], expected[32];
        memset(observed, 0x33, sizeof(observed));
        writeGuest(bare, bare_probe.base, observed, sizeof(observed));
        StpPairResult result{};
        writeGuest(bare, bare_probe.result, &result, sizeof(result));
        auto failure = bare.callFunction(bare_probe.store,
                                         {address, q0[0], q0[1], q1[0], q1[1], bare_probe.result});
        CHECK(!failure.ok() && failure.error().code == ErrorCode::EmulationFault);
        const auto fault = bare.executionFault();
        CHECK(!bare.takesCalls() && fault.has_value());
        std::printf("  STP Q pair=%d left=%u unhandled: size=%llu\n", int(pair), left,
                    fault ? static_cast<unsigned long long>(fault->size) : 0ull);
        if (fault) {
            CHECK(fault->mapping == MappingStatus::AccessDenied);
            CHECK_EQ(fault->address, bare_probe.edge);
            CHECK_EQ(fault->size, left == 16 ? 8u : pair ? 1u : 8u);
        }
        expected_bytes(expected, pair ? 0 : 16, false);
        readGuest(bare, bare_probe.base, observed, sizeof(observed));
        CHECK(memcmp(observed + (address - bare_probe.base), expected, sizeof(expected)) == 0);
    }
}

struct NeonStructResult {
    uint64_t signo, error, code, address, fault_address;
    uint64_t insn_pc, pc, base, v[4][2];
    uint64_t base_after, v_after[4][2];
    uint64_t calls;
};
static_assert(sizeof(NeonStructResult) == 26 * 8);

// ARM64 AdvSIMD load/store multiple structures (st4 / ld4 {v0.16b-v3.16b})
// reaching a page that denies access (SEGV_ACCERR). A store commits whole
// blocks of the profile's size before the fault; a load leaves every
// destination register as it was. si_addr, si_code, fault_address, the
// interrupted registers and the skipped write-back are the same for both and
// for every block size.
void checkNeonStructCommit(RuntimeConfig config, unsigned block) {
    constexpr uint64_t segv = 11, accerr = 2, sig_info = 4, bytes = 64;
    uint64_t v[4][2];
    for (unsigned r = 0; r < 4; ++r) {
        v[r][0] = v[r][1] = 0x0101010101010101ULL * (0xd1 + r);
    }
    // st4 .16b interleaves one byte of each register in turn; untouched bytes
    // stay 0x33.
    auto expected_bytes = [&](uint8_t* out, unsigned committed) {
        memset(out, 0x33, bytes);
        for (unsigned n = 0; n < committed; ++n) out[n] = static_cast<uint8_t>(0xd1 + n % 4);
    };
    // Registers a successful ld4 .16b produces from `source`.
    auto expected_registers = [&](uint64_t out[4][2], const uint8_t* source) {
        for (unsigned r = 0; r < 4; ++r) {
            uint8_t lanes[16];
            for (unsigned e = 0; e < 16; ++e) lanes[e] = source[4 * e + r];
            memcpy(out[r], lanes, sizeof(lanes));
        }
    };
    config.device.store_commit_block_bytes = block;
    struct Probe {
        GuestVA sigaction, mprotect, store, load, handler;
        uint64_t base, edge, result, regs;
    };
    // Loads the fixture, maps two pages and denies every access to the second.
    auto prepare = [&](RuntimeInstance& instance, Probe& probe) {
        auto libc = instance.loadLibrary(romLibc());
        auto fixture = instance.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
        CHECK_RESULT(libc);
        CHECK_RESULT(fixture);
        if (!libc.ok() || !fixture.ok()) return false;
        auto sigaction = instance.lookupSymbol(libc.value(), "sigaction");
        auto mprotect = instance.lookupSymbol(libc.value(), "mprotect");
        auto store = instance.lookupSymbol(fixture.value(), "neon_struct_st4");
        auto load = instance.lookupSymbol(fixture.value(), "neon_struct_ld4");
        auto handler = instance.lookupSymbol(fixture.value(), "neon_struct_handler");
        auto pages = instance.mapMemory(2 * kGuestPageSize, PermReadWrite, "neon-struct-pages");
        auto scratch = instance.mapMemory(kGuestPageSize, PermReadWrite, "neon-struct-scratch");
        CHECK_RESULT(sigaction);
        CHECK_RESULT(mprotect);
        CHECK_RESULT(store);
        CHECK_RESULT(load);
        CHECK_RESULT(handler);
        CHECK_RESULT(pages);
        CHECK_RESULT(scratch);
        if (!sigaction.ok() || !mprotect.ok() || !store.ok() || !load.ok() ||
            !handler.ok() || !pages.ok() || !scratch.ok()) return false;
        // The sigaction records written after this struct reach scratch + 0x110.
        probe = {sigaction.value(), mprotect.value(), store.value(), load.value(), handler.value(),
                 pages.value().value(), pages.value().value() + kGuestPageSize,
                 scratch.value().value(), scratch.value().value() + 0x200};
        CHECK_EQ(callGuest(instance, probe.mprotect, {probe.edge, kGuestPageSize, PermNone}), 0);
        CHECK_EQ(instance.permissionsAt(GuestVA{probe.edge}), PermNone);
        writeGuest(instance, probe.regs, v, sizeof(v));
        return true;
    };
    // Faulting cases: bytes left in the writable page before the instruction
    // starts; a store keeps block * (left / block) of them.
    const struct {
        unsigned left;
    } cases[] = {{16}, {24}, {48}};

    // With a handler the guest resumes past the instruction; the host then
    // reads the record the handler wrote and counts the committed bytes.
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& guest = *created.value();
    Probe probe{};
    if (!prepare(guest, probe)) return;
    const uint64_t action_address = probe.result + sizeof(NeonStructResult);
    const uint64_t previous_address = action_address + sizeof(BionicAction);
    const BionicAction action{sig_info, probe.handler.value(), 0, 0};
    writeGuest(guest, action_address, &action, sizeof(action));
    CHECK_EQ(callGuest(guest, probe.sigaction, {segv, action_address, previous_address}), 0);
    auto check_fault = [&](const NeonStructResult& result, uint64_t address) {
        CHECK_EQ(result.calls, 1u);
        CHECK_EQ(result.signo, segv);
        CHECK_EQ(result.code, accerr);
        CHECK_EQ(result.address, probe.edge); // si_addr: the first forbidden byte
        CHECK_EQ(result.fault_address, probe.edge);
        CHECK_EQ(result.pc, result.insn_pc);
        CHECK_EQ(result.base, address);
        CHECK(memcmp(result.v, v, sizeof(v)) == 0); // interrupted registers
        CHECK_EQ(result.base_after, address);      // write-back needs success
        CHECK(memcmp(result.v_after, v, sizeof(v)) == 0);
    };
    for (const auto& item : cases) {
        const uint64_t address = probe.edge - item.left;
        const unsigned committed = block * (item.left / block);
        uint8_t observed[2 * kGuestPageSize], expected[bytes];
        NeonStructResult result{};
        memset(observed, 0x33, sizeof(observed));
        writeGuest(guest, probe.base, observed, sizeof(observed));
        writeGuest(guest, probe.result, &result, sizeof(result));
        CHECK_EQ(callGuest(guest, probe.store, {address, probe.regs, probe.result}), 0);
        readGuest(guest, probe.result, &result, sizeof(result));
        std::printf("  st4 block=%u left=%u: calls=%llu si_addr=edge:%d committed=%u\n", block,
                    item.left, static_cast<unsigned long long>(result.calls),
                    int(result.address == probe.edge), committed);
        check_fault(result, address);
        expected_bytes(expected, committed);
        readGuest(guest, probe.base, observed, sizeof(observed));
        CHECK(memcmp(observed + (address - probe.base), expected, sizeof(expected)) == 0);
    }
    for (const auto& item : cases) {
        const uint64_t address = probe.edge - item.left;
        uint8_t observed[2 * kGuestPageSize];
        NeonStructResult result{};
        memset(observed, 0x33, sizeof(observed));
        writeGuest(guest, probe.base, observed, sizeof(observed));
        writeGuest(guest, probe.result, &result, sizeof(result));
        CHECK_EQ(callGuest(guest, probe.load, {address, probe.regs, probe.result}), 0);
        readGuest(guest, probe.result, &result, sizeof(result));
        std::printf("  ld4 block=%u left=%u: calls=%llu si_addr=edge:%d registers unchanged\n",
                    block, item.left, static_cast<unsigned long long>(result.calls),
                    int(result.address == probe.edge));
        check_fault(result, address);
    }
    // A load that fits in the page deinterleaves the bytes and writes back.
    {
        const uint64_t address = probe.edge - bytes;
        uint8_t source[bytes], observed[2 * kGuestPageSize];
        uint64_t expected[4][2];
        NeonStructResult result{};
        for (unsigned n = 0; n < bytes; ++n) source[n] = static_cast<uint8_t>(n * 13 + 5);
        expected_registers(expected, source);
        memset(observed, 0x33, sizeof(observed));
        memcpy(observed + (address - probe.base), source, bytes);
        writeGuest(guest, probe.base, observed, sizeof(observed));
        writeGuest(guest, probe.result, &result, sizeof(result));
        CHECK_EQ(callGuest(guest, probe.load, {address, probe.regs, probe.result}), 0);
        readGuest(guest, probe.result, &result, sizeof(result));
        CHECK_EQ(result.calls, 0u);
        CHECK_EQ(result.base_after, address + bytes);
        CHECK(memcmp(result.v_after, expected, sizeof(expected)) == 0);
    }
    CHECK(guest.takesCalls() && !guest.executionFault());

    // Without a handler the fault reaches the host at the first forbidden
    // byte, reported as one byte.
    for (const auto& item : cases) {
        auto bare_created = RuntimeInstance::create(config);
        CHECK_RESULT(bare_created);
        if (!bare_created.ok()) return;
        auto& bare = *bare_created.value();
        Probe bare_probe{};
        if (!prepare(bare, bare_probe)) return;
        const uint64_t address = bare_probe.edge - item.left;
        const unsigned committed = block * (item.left / block);
        uint8_t observed[2 * kGuestPageSize], expected[bytes];
        NeonStructResult result{};
        memset(observed, 0x33, sizeof(observed));
        writeGuest(bare, bare_probe.base, observed, sizeof(observed));
        writeGuest(bare, bare_probe.result, &result, sizeof(result));
        auto failure = bare.callFunction(bare_probe.store, {address, bare_probe.regs, bare_probe.result});
        CHECK(!failure.ok() && failure.error().code == ErrorCode::EmulationFault);
        const auto fault = bare.executionFault();
        CHECK(!bare.takesCalls() && fault.has_value());
        std::printf("  st4 block=%u left=%u unhandled: size=%llu\n", block, item.left,
                    fault ? static_cast<unsigned long long>(fault->size) : 0ull);
        if (fault) {
            CHECK(fault->mapping == MappingStatus::AccessDenied);
            CHECK_EQ(fault->address, bare_probe.edge);
            CHECK_EQ(fault->size, 1u);
        }
        expected_bytes(expected, committed);
        readGuest(bare, bare_probe.base, observed, sizeof(observed));
        CHECK(memcmp(observed + (address - bare_probe.base), expected, sizeof(expected)) == 0);
    }
}

} // namespace

int main() {
    RuntimeConfig config;
    config.pid = kPid;
    config.tid = kTid;
    config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64 };
    for (const auto number : { 129u, 130u, 131u }) checkLocalSigkill(config, number);
    checkLocalSigkill(config, 129, 0); // kill(0, SIGKILL) retains its explicit zero target.
    checkOptionalProtection(config);
    checkNestedFaults(config);
    for (const unsigned block : {16u, 32u}) {
        checkStpQPairCommit(config, block);
        checkNeonStructCommit(config, block);
    }
    config.filesystem_roots = { DUCKEMU_ROM_BOOTSTRAP };

    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) {
        return test::finish("04c_syscalls");
    }
    RuntimeInstance& instance = *created.value();

    auto libc = instance.loadLibrary(romLibc());
    CHECK_RESULT(libc);
    if (!libc.ok()) {
        std::printf("  libc error: %s\n", libc.error().message.c_str());
        return test::finish("04c_syscalls");
    }
    const uint64_t handle = libc.value();

    Functions functions{};
    const struct {
        const char* symbol;
        GuestVA* slot;
    } lookups[] = {
        { "getpid", &functions.getpid },
        { "gettid", &functions.gettid },
        { "getuid", &functions.getuid },
        { "getgid", &functions.getgid },
        { "getppid", &functions.getppid },
        { "uname", &functions.uname },
        { "getcwd", &functions.getcwd },
        { "gettimeofday", &functions.gettimeofday },
        { "clock_gettime", &functions.clock_gettime },
        { "clock_getres", &functions.clock_getres },
        { "clock_getcpuclockid", &functions.clock_getcpuclockid },
        { "pthread_self", &functions.pthread_self },
        { "pthread_getcpuclockid", &functions.pthread_getcpuclockid },
        { "nanosleep", &functions.nanosleep },
        { "syscall", &functions.syscall },
        { "clock_nanosleep", &functions.clock_nanosleep },
        { "getrandom", &functions.getrandom },
        { "prctl", &functions.prctl },
        { "sched_getaffinity", &functions.sched_getaffinity },
        { "sched_yield", &functions.sched_yield },
        { "sigaltstack", &functions.sigaltstack },
        { "sigaction", &functions.sigaction },
        { "mprotect", &functions.mprotect },
        { "getpriority", &functions.getpriority },
        { "setpriority", &functions.setpriority },
        { "getrlimit", &functions.getrlimit },
        { "isatty", &functions.isatty },
        { "ioctl", &functions.ioctl },
        { "kill", &functions.kill },
        { "raise", &functions.raise },
        { "openat", &functions.openat },
        { "read", &functions.read },
        { "close", &functions.close },
        { "__errno", &functions.errno_fn },
    };
    for (const auto& lookup : lookups) {
        auto found = instance.lookupSymbol(handle, lookup.symbol);
        CHECK_RESULT(found);
        if (!found.ok()) {
            return test::finish("04c_syscalls");
        }
        *lookup.slot = found.value();
    }

    auto scratch_page = instance.mapMemory(kScratchSize, PermReadWrite, "syscall-scratch");
    CHECK_RESULT(scratch_page);
    if (!scratch_page.ok()) {
        return test::finish("04c_syscalls");
    }
    const uint64_t scratch = scratch_page.value().value();
    const uint64_t uname_buffer = scratch;
    const uint64_t timeval_buffer = scratch + 0x100;
    const uint64_t timespec_buffer = scratch + 0x120;
    const uint64_t rlimit_buffer = scratch + 0x140;
    const uint64_t stack_buffer = scratch + 0x160;
    const uint64_t random_buffer = scratch + 0x1A0;
    const uint64_t name_buffer = scratch + 0x1C0;
    const uint64_t path_buffer = scratch + 0x200;
    const uint64_t sleep_request = scratch + 0x400;
    const uint64_t sleep_remainder = scratch + 0x420;
    const uint64_t ioctl_buffer = scratch + 0x440;
    const uint64_t dev_null_path = scratch + 0x460;
    const uint64_t affinity_buffer = scratch + 0x480; // kAffinitySize bytes
    const uint64_t action_buffer = scratch + 0x580;
    const uint64_t old_action_buffer = scratch + 0x5c0;
    const uint64_t cpuinfo_path = scratch + 0x500;
    const uint64_t cpuinfo_text = scratch + 0x800; // kCpuinfoRoom bytes, to the end of the page block

    // __errno() is the libc accessor; its value is the guest errno slot.
    const uint64_t errno_address = callGuest(instance, functions.errno_fn, {});
    CHECK(errno_address != 0);
    const auto guestErrno = [&]() -> int32_t {
        int32_t value = 0;
        readGuest(instance, errno_address, &value, sizeof(value));
        return value;
    };

    // Identity.
    CHECK_EQ(callGuest(instance, functions.getpid, {}), kPid);
    CHECK_EQ(callGuest(instance, functions.gettid, {}), kTid);
    CHECK_EQ(callGuest(instance, functions.getuid, {}), kUid);
    CHECK_EQ(callGuest(instance, functions.getgid, {}), kUid);
    CHECK_EQ(callGuest(instance, functions.getppid, {}), 0);

    // uname: six 65-byte fields, Linux/aarch64.
    CHECK_EQ(callGuest(instance, functions.uname, { uname_buffer }), 0);
    {
        std::array<char, kUnameSize> fields{};
        readGuest(instance, uname_buffer, fields.data(), fields.size());
        CHECK_EQ(std::strcmp(fields.data(), "Linux"), 0);
        CHECK_EQ(std::strcmp(fields.data() + 4 * 65, "aarch64"), 0);
    }

    // getcwd(2) reports the guest root.
    CHECK_EQ(callGuest(instance, functions.getcwd, { path_buffer, kPathSize }), path_buffer);
    {
        std::array<char, kPathSize> path{};
        readGuest(instance, path_buffer, path.data(), path.size());
        CHECK_EQ(std::strcmp(path.data(), "/"), 0);
    }

    // Time. Values must be plausible; the only hard errno is an invalid clock.
    CHECK_EQ(callGuest(instance, functions.gettimeofday, { timeval_buffer, 0 }), 0);
    {
        int64_t values[2] = {};
        readGuest(instance, timeval_buffer, values, sizeof(values));
        CHECK(values[0] > 0);
        CHECK(values[1] >= 0 && values[1] < 1000000);
    }
    CHECK_EQ(callGuest(instance, functions.clock_gettime,
                       { kClockMonotonic, timespec_buffer }),
             0);
    {
        int64_t values[2] = {};
        readGuest(instance, timespec_buffer, values, sizeof(values));
        CHECK(values[0] >= 0);
        CHECK(values[1] >= 0 && values[1] < 1000000000);
    }
    // COARSE clocks used to return EINVAL; libc++/pthread probe them.
    CHECK_EQ(callGuest(instance, functions.clock_gettime,
                       { kClockRealtimeCoarse, timespec_buffer }),
             0);
    {
        int64_t values[2] = {};
        readGuest(instance, timespec_buffer, values, sizeof(values));
        CHECK(values[0] > 0);
    }
    CHECK_EQ(callGuest(instance, functions.clock_gettime,
                       { kClockMonotonicCoarse, timespec_buffer }),
             0);
    CHECK(failed(callGuest(instance, functions.clock_gettime,
                           { kClockInvalid, timespec_buffer })));
    CHECK_EQ(guestErrno(), kEinval);

    const auto writeTimespec = [&](uint64_t address, int64_t seconds, int64_t nanoseconds) {
        const int64_t values[2] = { seconds, nanoseconds };
        return writeGuest(instance, address, values, sizeof(values));
    };

    // Before injecting both clocks, a positive sleep must actually park.
    // The timeout makes the thread runnable before its syscall completes.
    {
        std::string events;
        const auto thread = instance.addThreadListener([&events](const observer::ThreadEvent& event) {
            if (event.tid != kTid) return;
            events += observer::threadEventKindName(event.kind);
            events += ' ';
        });
        const auto svc = instance.addSvcListener([&events](const observer::SvcEvent& event) {
            if (event.tid == kTid && (event.name == "nanosleep" || event.name == "clock_nanosleep"))
                events += "completed";
        });
        CHECK(writeTimespec(sleep_request, 0, kSleepNs));
        CHECK_EQ(callGuest(instance, functions.nanosleep, { sleep_request, 0 }), 0);
        CHECK_TEXT(events, "blocked runnable completed");
        events.clear();
        CHECK(writeTimespec(sleep_request, 0, 0));
        CHECK_EQ(callGuest(instance, functions.nanosleep, { sleep_request, 0 }), 0);
        CHECK_TEXT(events, "completed");
        events.clear();
        CHECK(writeTimespec(sleep_request, 0, 1000000000));
        CHECK(failed(callGuest(instance, functions.nanosleep, { sleep_request, 0 })));
        CHECK_EQ(guestErrno(), kEinval);
        CHECK_TEXT(events, "completed");
        CHECK(instance.removeSvcListener(svc));
        CHECK(instance.removeThreadListener(thread));
    }

    // With both clocks injected the single guest thread advances time without parking.
    instance.setWallTimeNs(1792886400000000000ULL);
    instance.setMonotonicTimeNs(9000000000ULL);
    const auto clockNs = [&](uint64_t clock_id) -> uint64_t {
        CHECK_EQ(callGuest(instance, functions.clock_gettime, { clock_id, timespec_buffer }), 0);
        int64_t values[2] = {};
        readGuest(instance, timespec_buffer, values, sizeof(values));
        return static_cast<uint64_t>(values[0]) * 1000000000ULL +
               static_cast<uint64_t>(values[1]);
    };

    // CPU time is independent of the 1 ms injected read ticks and virtual sleeps.
    {
        size_t cpu_reads = 0;
        const auto listener = instance.addSvcListener([&](const observer::SvcEvent& event) {
            if (event.name != "clock_gettime") return;
            const uint32_t id = static_cast<uint32_t>(event.args[0]);
            if (id != kClockProcessCputime && id != kClockThreadCputime) return;
            CHECK(event.support == observer::SvcSupport::Supported);
            ++cpu_reads;
        });
        const auto mono = clockNs(kClockMonotonic);
        const auto thread = clockNs(kClockThreadCputime);
        const auto process = clockNs(kClockProcessCputime);
        CHECK(thread > 0 && process >= thread);
        constexpr uint64_t virtual_seconds = 60;
        CHECK(writeTimespec(sleep_request, virtual_seconds, 0));
        CHECK_EQ(callGuest(instance, functions.nanosleep, { sleep_request, 0 }), 0);
        const auto thread_after = clockNs(kClockThreadCputime);
        const auto process_after = clockNs(kClockProcessCputime);
        CHECK(thread_after > thread && process_after >= thread_after);
        CHECK(process_after > process && process_after - process < virtual_seconds * 1000000000ULL);
        CHECK_EQ(clockNs(kClockMonotonic) - mono, virtual_seconds * 1000000000ULL + 1000000ULL);
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kClockGettimeNr, (1ULL << 32) | kClockThreadCputime, timespec_buffer }), 0);
        CHECK(failed(callGuest(instance, functions.syscall, { kClockGettimeNr, kClockProcessCputime, 0 })));
        CHECK_EQ(guestErrno(), kEfault);
        auto readonly = instance.mapMemory(kGuestPageSize, PermRead, "clock-readonly");
        CHECK_RESULT(readonly);
        if (readonly.ok()) {
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kClockGettimeNr, kClockThreadCputime, readonly.value().value() })));
            CHECK_EQ(guestErrno(), kEfault);
        }
        CHECK(instance.removeSvcListener(listener));
        CHECK_EQ(cpu_reads, 7);

        // Bionic encodes CPUCLOCK_SCHED with the guest TID or TGID. Keep
        // these distinct so a process lookup cannot pass as a thread lookup.
        constexpr auto schedClock = [](uint32_t target, bool per_thread) {
            return (~target << 3) | (per_thread ? 6u : 2u);
        };
        const auto self = callGuest(instance, functions.pthread_self, {});
        CHECK(self != 0);
        uint32_t thread_clock = 0, process_clock = 0;
        CHECK_EQ(callGuest(instance, functions.pthread_getcpuclockid, { self, timespec_buffer }), 0);
        readGuest(instance, timespec_buffer, &thread_clock, sizeof(thread_clock));
        CHECK_EQ(thread_clock, schedClock(kTid, true));
        CHECK_EQ(callGuest(instance, functions.clock_getcpuclockid, { kPid, timespec_buffer }), 0);
        readGuest(instance, timespec_buffer, &process_clock, sizeof(process_clock));
        CHECK_EQ(process_clock, schedClock(kPid, false));

        const auto checkSample = [&](uint64_t fixed, uint32_t encoded) {
            const auto before = clockNs(fixed);
            CHECK(writeTimespec(timespec_buffer, -1, -1));
            const auto sample = clockNs(encoded);
            const auto after = clockNs(fixed);
            CHECK(before <= sample && sample <= after);
        };
        checkSample(kClockThreadCputime, thread_clock);
        checkSample(kClockThreadCputime, schedClock(0, true));
        checkSample(kClockProcessCputime, process_clock);
        checkSample(kClockProcessCputime, schedClock(0, false));
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kClockGettimeNr, (1ULL << 32) | thread_clock, timespec_buffer }), 0);
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kClockGetresNr, (1ULL << 32) | thread_clock, 0 }), 0);
        CHECK(failed(callGuest(instance, functions.clock_gettime, { thread_clock, 0 })));
        CHECK_EQ(guestErrno(), kEfault);

        for (uint64_t id : std::array<uint64_t, 6>{ kClockThreadCputime, kClockProcessCputime,
                thread_clock, process_clock, schedClock(0, true), schedClock(0, false) }) {
            CHECK_EQ(callGuest(instance, functions.clock_getres, { id, 0 }), 0);
            CHECK(writeTimespec(timespec_buffer, -1, -1));
            CHECK_EQ(callGuest(instance, functions.clock_getres, { id, timespec_buffer }), 0);
            int64_t values[2] = {};
            readGuest(instance, timespec_buffer, values, sizeof(values));
            CHECK_EQ(values[0], 0);
            CHECK_EQ(values[1], 1);
        }
        if (readonly.ok()) {
            CHECK(failed(callGuest(instance, functions.clock_getres, { thread_clock, readonly.value().value() })));
            CHECK_EQ(guestErrno(), kEfault);
        }

        // Only gettime allows the calling non-leader TID as a process target.
        const auto by_tid = schedClock(kTid, false);
        checkSample(kClockProcessCputime, by_tid);
        CHECK(failed(callGuest(instance, functions.clock_getres, { by_tid, 0 })));
        CHECK_EQ(guestErrno(), kEinval);
        CHECK_EQ(callGuest(instance, functions.clock_getcpuclockid, { kTid, timespec_buffer }), kEsrch);
        for (uint32_t id : { schedClock(kTid + 1, true), schedClock(kPid + 1, false), UINT32_MAX }) {
            CHECK(failed(callGuest(instance, functions.clock_gettime, { id, 0 })));
            CHECK_EQ(guestErrno(), kEinval);
            CHECK(failed(callGuest(instance, functions.clock_getres, { id, timespec_buffer })));
            CHECK_EQ(guestErrno(), kEinval);
        }
    }

    // nanosleep: the remainder is cleared, and the monotonic clock advances by
    // the duration. The clock read itself advances the injected clock 1 ms, so
    // the observed difference is duration + 1 ms.
    {
        const uint64_t before = clockNs(kClockMonotonic);
        CHECK(writeTimespec(sleep_request, 0, static_cast<int64_t>(kSleepNs)));
        const int64_t stale[2] = { -1, -1 };
        writeGuest(instance, sleep_remainder, stale, sizeof(stale));
        CHECK_EQ(callGuest(instance, functions.nanosleep, { sleep_request, sleep_remainder }), 0);
        CHECK_EQ(clockNs(kClockMonotonic) - before, kSleepNs + 1000000ULL);
        int64_t remainder[2] = { 1, 1 };
        readGuest(instance, sleep_remainder, remainder, sizeof(remainder));
        CHECK_EQ(remainder[0], 0);
        CHECK_EQ(remainder[1], 0);
    }

    // The wall clock absorbs the same duration.
    {
        const uint64_t before = clockNs(kClockRealtime);
        CHECK(writeTimespec(sleep_request, 0, static_cast<int64_t>(kSleepNs)));
        CHECK_EQ(callGuest(instance, functions.nanosleep, { sleep_request, 0 }), 0);
        CHECK_EQ(clockNs(kClockRealtime) - before, kSleepNs + 1000000ULL);
    }

    // Relative clock_nanosleep shares the same sleep mechanism.
    {
        const uint64_t before = clockNs(kClockMonotonic);
        CHECK(writeTimespec(sleep_request, 0, static_cast<int64_t>(kSleepNs)));
        CHECK_EQ(callGuest(instance, functions.clock_nanosleep,
                           { kClockMonotonic, 0, sleep_request, sleep_remainder }),
                 0);
        CHECK_EQ(clockNs(kClockMonotonic) - before, kSleepNs + 1000000ULL);
    }

    // Out-of-range tv_nsec is EINVAL; an unmapped request is EFAULT.
    CHECK(writeTimespec(sleep_request, 0, 1000000000));
    CHECK(failed(callGuest(instance, functions.nanosleep, { sleep_request, 0 })));
    CHECK_EQ(guestErrno(), kEinval);
    CHECK(failed(callGuest(instance, functions.nanosleep, { 0, 0 })));
    CHECK_EQ(guestErrno(), kEfault);

    // getrandom: full fill, not all zero.
    CHECK_EQ(callGuest(instance, functions.getrandom, { random_buffer, kRandomBytes, 0 }),
             kRandomBytes);
    {
        std::array<uint8_t, kRandomBytes> bytes{};
        readGuest(instance, random_buffer, bytes.data(), bytes.size());
        bool any = false;
        for (uint8_t byte : bytes) {
            any = any || byte != 0;
        }
        CHECK(any);
    }
    // The handler caps a single request at 1 MiB upstream; a zero-length call
    // is a valid no-op.
    CHECK_EQ(callGuest(instance, functions.getrandom, { random_buffer, 0, 0 }), 0);

    // prctl: PR_GET_NAME fills "duckemu"; the tagged-address control is
    // rejected with EINVAL (no MTE in the guest CPU).
    CHECK_EQ(callGuest(instance, functions.prctl, { kPrGetName, name_buffer }), 0);
    {
        std::array<char, kNameSize> name{};
        readGuest(instance, name_buffer, name.data(), name.size());
        CHECK_EQ(std::strcmp(name.data(), "duckemu"), 0);
    }
    CHECK(failed(callGuest(instance, functions.prctl, { kPrSetTaggedAddrCtrl, 0, 0, 0 })));
    CHECK_EQ(guestErrno(), kEinval);

    // A valid ALLOW-only classic BPF program still cannot be installed until
    // the runtime enforces seccomp. Reporting success would grant a security
    // property that subsequent syscalls do not have.
    {
        constexpr uint64_t set_seccomp = 22;
        constexpr uint64_t get_seccomp = 21;
        const uint64_t filter_address = scratch + 0x600;
        const uint64_t program_address = scratch + 0x620;
        const uint64_t allow_filter = (uint64_t{0x7fff0000} << 32) | 0x06;
        const uint64_t program[2] = {1, filter_address}; // ARM64 sock_fprog
        writeGuest(instance, filter_address, &allow_filter, sizeof(allow_filter));
        writeGuest(instance, program_address, program, sizeof(program));
        size_t rejected = 0;
        const uint32_t listener = instance.addSvcListener([&](const observer::SvcEvent &event) {
            if (event.name == "prctl" && event.args[0] == set_seccomp) {
                CHECK(event.support == observer::SvcSupport::Degraded);
                CHECK_EQ(event.result, static_cast<uint64_t>(-kEinval));
                CHECK(event.degraded_reason == "seccomp enforcement is not implemented");
                ++rejected;
            }
        });
        CHECK_EQ(callGuest(instance, functions.prctl, {get_seccomp, 0, 0, 0, 0}), 0);
        for (const std::array<uint64_t, 8> &args : {
                 std::array<uint64_t, 8>{set_seccomp, 1, 0, 0, 0},
                 std::array<uint64_t, 8>{set_seccomp, 2, program_address, 0, 0},
                 std::array<uint64_t, 8>{set_seccomp, 2, 0, 0, 0},
                 std::array<uint64_t, 8>{set_seccomp, 99, 0, 0, 0}}) {
            CHECK(failed(callGuest(instance, functions.prctl, args)));
            CHECK_EQ(guestErrno(), kEinval);
        }
        CHECK(instance.removeSvcListener(listener));
        CHECK_EQ(rejected, 4);
        CHECK_EQ(callGuest(instance, functions.prctl, {get_seccomp, 0, 0, 0, 0}), 0);
        CHECK_EQ(callGuest(instance, functions.getuid, {}), kUid);
    }

    // sched_getaffinity answers the CPUs of the device: a bit for every line
    // /proc/cpuinfo prints a processor on, as on a device (bionic's
    // sysconf(_SC_NPROCESSORS_ONLN) counts the bits, and a target may hold the
    // two against each other). An unknown pid is ESRCH.
    const char cpuinfo_name[] = "/proc/cpuinfo";
    writeGuest(instance, cpuinfo_path, cpuinfo_name, sizeof(cpuinfo_name));
    const uint64_t cpuinfo_fd =
        callGuest(instance, functions.openat, { kAtFdcwd, cpuinfo_path, 0, 0 });
    CHECK(cpuinfo_fd >= 3);
    uint64_t cpuinfo_bytes = 0;
    for (;;) {
        const uint64_t room = kCpuinfoRoom - cpuinfo_bytes;
        const uint64_t got = callGuest(instance, functions.read,
                                       { cpuinfo_fd, cpuinfo_text + cpuinfo_bytes, room });
        CHECK(got <= room);
        if (got == 0 || got >= room) {
            break; // the end of the file, or no room for more
        }
        cpuinfo_bytes += got;
    }
    CHECK_EQ(callGuest(instance, functions.close, { cpuinfo_fd }), 0);
    uint64_t processors = 0;
    std::array<char, kCpuinfoRoom> cpuinfo{};
    readGuest(instance, cpuinfo_text, cpuinfo.data(), cpuinfo.size());
    const std::string_view text(cpuinfo.data(), cpuinfo_bytes);
    for (size_t at = text.find("processor\t:"); at != std::string_view::npos;
         at = text.find("processor\t:", at + 1)) {
        ++processors;
    }
    std::array<uint8_t, kAffinitySize> affinity{}; // what the call does not write stays as it was
    writeGuest(instance, affinity_buffer, affinity.data(), affinity.size());
    CHECK_EQ(callGuest(instance, functions.sched_getaffinity, { 0, kAffinitySize, affinity_buffer }),
             0);
    uint64_t cpus = 0;
    readGuest(instance, affinity_buffer, affinity.data(), affinity.size());
    for (uint8_t byte : affinity) {
        for (int bit = 0; bit < 8; ++bit) {
            cpus += (byte >> bit) & 1U;
        }
    }
    CHECK(cpus > 0);
    CHECK_EQ(cpus, processors);
    CHECK(failed(callGuest(instance, functions.sched_getaffinity,
                           { 999999, kAffinitySize, affinity_buffer })));
    CHECK_EQ(guestErrno(), kEsrch);
    CHECK_EQ(callGuest(instance, functions.sched_yield, {}), 0);

    // Unsupported resource limits remain degraded. The main stack has a known mapped size.
    CHECK_EQ(callGuest(instance, functions.sigaltstack, { 0, stack_buffer }), 0);
    CHECK_EQ(callGuest(instance, functions.getrlimit, { kRlimitNoFile, rlimit_buffer }), 0);
    {
        uint64_t limits[2] = {};
        readGuest(instance, rlimit_buffer, limits, sizeof(limits));
        CHECK(limits[0] > 0);
        CHECK(limits[1] >= limits[0]);
    }

    CHECK_EQ(callGuest(instance, functions.getrlimit, { kRlimitStack, rlimit_buffer }), 0);
    {
        uint64_t limits[2] = {};
        readGuest(instance, rlimit_buffer, limits, sizeof(limits));
        CHECK_EQ(limits[0], RuntimeConfig{}.stack_size);
        CHECK_EQ(limits[1], RuntimeConfig{}.stack_size);
    }

    CHECK(failed(callGuest(instance, functions.syscall,
                           { kRtSigactionNr, 17, 0, 0, 0 })));
    CHECK_EQ(guestErrno(), kEinval);
    CHECK(failed(callGuest(instance, functions.syscall,
                           { kRtSigactionNr, 17, 1, 0, sizeof(uint64_t) })));
    CHECK_EQ(guestErrno(), kEfault);
    CHECK(failed(callGuest(instance, functions.syscall,
                           { kRtSigsuspendNr, stack_buffer, 0 })));
    CHECK_EQ(guestErrno(), kEinval);
    CHECK(failed(callGuest(instance, functions.syscall,
                           { kRtSigsuspendNr, 0, sizeof(uint64_t) })));
    CHECK_EQ(guestErrno(), kEfault);

    // Check the return status of the asynchronous kill and raise wrappers.
    CHECK_EQ(callGuest(instance, functions.kill, { kPid, kSigrtmax }), 0);
    CHECK_EQ(callGuest(instance, functions.raise, { kSigrtmax }), 0);

    // ioctl: host stdio and open guest descriptors answer ENOTTY (no tty
    // model); an unopened descriptor answers EBADF. isatty() needs exactly
    // this to report "not a terminal".
    CHECK(failed(callGuest(instance, functions.ioctl, { 0, kTcgets, ioctl_buffer })));
    CHECK_EQ(guestErrno(), kEnotty);
    CHECK(failed(callGuest(instance, functions.ioctl, { 9999, kTcgets, ioctl_buffer })));
    CHECK_EQ(guestErrno(), kEbadf);
    CHECK_EQ(callGuest(instance, functions.isatty, { 0 }), 0);

    const char dev_null[] = "/dev/null";
    writeGuest(instance, dev_null_path, dev_null, sizeof(dev_null));
    const uint64_t null_fd = callGuest(instance, functions.openat,
                                       { kAtFdcwd, dev_null_path, 0, 0 });
    CHECK(null_fd >= 3);
    CHECK(failed(callGuest(instance, functions.ioctl, { null_fd, kTcgets, ioctl_buffer })));
    CHECK_EQ(guestErrno(), kEnotty);
    CHECK_EQ(callGuest(instance, functions.isatty, { null_fd }), 0);
    CHECK_EQ(callGuest(instance, functions.close, { null_fd }), 0);

    // The ARM64 kernel action includes a restorer slot before the mask.
    {
        const uint64_t action[4] = { 0, 0x400, 0, 1 | (1u << 8) | (1u << 18) };
        writeGuest(instance, action_buffer, action, sizeof(action));
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kRtSigactionNr, 17, action_buffer, 0, sizeof(uint64_t) }), 0);
    }

    // Reading the new action must precede writing the old one for aliased buffers.
    {
        const uint64_t action[4] = { action_buffer, 0, 0, 0 };
        writeGuest(instance, action_buffer, action, sizeof(action));
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kRtSigactionNr, 17, action_buffer, action_buffer, sizeof(uint64_t) }), 0);
        uint64_t aliased[4] = {};
        readGuest(instance, action_buffer, aliased, sizeof(aliased));
        CHECK_EQ(aliased[0], 0);
        CHECK_EQ(aliased[1], 0);
        CHECK_EQ(aliased[2], 0);
        CHECK_EQ(aliased[3], 1); // SIGKILL and SIGSTOP were stripped.
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kRtSigactionNr, 17, 0, old_action_buffer, sizeof(uint64_t) }), 0);
        uint64_t previous[4] = {};
        readGuest(instance, old_action_buffer, previous, sizeof(previous));
        CHECK_EQ(previous[0], action_buffer);
        CHECK_EQ(previous[1], 0);
        CHECK_EQ(previous[2], 0);
        CHECK_EQ(previous[3], 0);
    }

    // A valid string ending at a page boundary must not require a read into the next page.
    auto edge = instance.mapMemory(2 * kGuestPageSize, PermReadWrite, "exec-string-edge");
    CHECK_RESULT(edge);
    if (edge.ok()) {
        const char path[] = "/no/such/file";
        const uint64_t address = edge.value().value() + kGuestPageSize - sizeof(path);
        writeGuest(instance, address, path, sizeof(path));
        const uint64_t arguments[3] = { address, 0, 0 };
        writeGuest(instance, action_buffer, arguments, sizeof(arguments));
        CHECK_EQ(callGuest(instance, functions.syscall,
                           { kMunmapNr, edge.value().value() + kGuestPageSize, kGuestPageSize }), 0);
        CHECK(failed(callGuest(instance, functions.syscall,
                               { kExecveNr, address, action_buffer, action_buffer + 16 })));
        CHECK_EQ(guestErrno(), kEnoent);
    }

    // The LP64 syscall validates the byte offset before even consulting
    // the descriptor. fget then uses only the low unsigned word of fd.
    {
        constexpr uint64_t private_map = 2;
        const auto map = [&](uint64_t flags, uint64_t fd, uint64_t offset) {
            return callGuest(instance, functions.syscall,
                             { kMmapNr, 0, kGuestPageSize, PermRead, flags, fd, offset });
        };
        for (uint64_t flags : { private_map, kMapPrivateAnonymous }) {
            const auto result = map(flags, UINT64_MAX, 1);
            CHECK(failed(result));
            if (failed(result)) CHECK_EQ(guestErrno(), kEinval);
            else CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, result, kGuestPageSize }), 0);
        }
        CHECK(failed(map(private_map, UINT64_MAX, 0)));
        CHECK_EQ(guestErrno(), kEbadf);
        CHECK(failed(callGuest(instance, functions.syscall,
                               { kMmapNr, 0, 0, PermRead, private_map, UINT64_MAX, 0 })));
        CHECK_EQ(guestErrno(), kEbadf);
        CHECK(failed(callGuest(instance, functions.syscall,
                               { kMmapNr, 0, 0, PermRead, kMapPrivateAnonymous, UINT64_MAX, 0 })));
        CHECK_EQ(guestErrno(), kEinval);
        CHECK(failed(callGuest(instance, functions.syscall,
                               { kMmapNr, 0, UINT64_MAX, PermRead, kMapPrivateAnonymous, UINT64_MAX, 0 })));
        CHECK_EQ(guestErrno(), kEnomem);
        const auto checkNonPrivate = [&](uint64_t mapping) {
            CHECK(!failed(mapping));
            if (failed(mapping)) return;
            CHECK(failed(callGuest(instance, functions.syscall, { kMadviseNr, mapping, 1, 18 })));
            CHECK_EQ(guestErrno(), kEinval);
            CHECK_EQ(callGuest(instance, functions.syscall, { kMadviseNr, mapping, 1, 19 }), 0);
        };
        const auto shared = map(0x21 /* MAP_ANONYMOUS | MAP_SHARED */, UINT64_MAX, 0);
        checkNonPrivate(shared);
        if (!failed(shared))
            CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, shared, kGuestPageSize }), 0);
        const char path[] = "/libc.so";
        writeGuest(instance, path_buffer, path, sizeof(path));
        const auto fd = callGuest(instance, functions.openat, { kAtFdcwd, path_buffer, 0, 0 });
        CHECK(!failed(fd));
        if (!failed(fd)) {
            for (uint64_t word : { fd, fd | (uint64_t{1} << 32) }) {
                const auto file = map(private_map, word, 0);
                CHECK(!failed(file));
                if (failed(file)) {
                    std::printf("  mmap(fd=%#llx) errno=%d\n",
                                static_cast<unsigned long long>(word), guestErrno());
                    continue;
                }
                char magic[4]{};
                checkNonPrivate(file);
                readGuest(instance, file, magic, sizeof(magic));
                CHECK(std::memcmp(magic, "\x7f" "ELF", sizeof(magic)) == 0);
                CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, file, kGuestPageSize }), 0);
            }
            CHECK_EQ(callGuest(instance, functions.close, { fd }), 0);
        }
    }

    {
        constexpr uint64_t hint = 0x20000000;
        const std::array<uint64_t, 8> mmap_args = {
            kMmapNr, hint + 3, kGuestPageSize, PermReadWrite, kMapPrivateAnonymous,
            static_cast<uint64_t>(-1), 0
        };
        const uint64_t mapped = callGuest(instance, functions.syscall, mmap_args);
        CHECK_EQ(mapped, hint);
        if (mapped != 0 && !failed(mapped)) {
            const uint32_t marker = 0x12345678;
            writeGuest(instance, mapped, &marker, sizeof(marker));
            const uint64_t other = callGuest(instance, functions.syscall, mmap_args);
            CHECK(other != 0 && !failed(other) && other != mapped);
            CHECK(other < (1ULL << 32));
            uint32_t observed = 0;
            readGuest(instance, mapped, &observed, sizeof(observed));
            CHECK_EQ(observed, marker);
            if (other != 0 && !failed(other) && other != mapped) {
                CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, other, kGuestPageSize }), 0);
            }
            CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, mapped, kGuestPageSize }), 0);
        }
    }

    // PR_SET_VMA must name all pieces left by a protection change. A
    // terminating NUL at the end of the last mapped page is sufficient.
    {
        constexpr uint64_t span = 3 * kGuestPageSize;
        constexpr uint64_t set_vma = 0x53564d41;
        const auto addr = callGuest(instance, functions.syscall,
            { kMmapNr, 0, span + kGuestPageSize, PermReadWrite, kMapPrivateAnonymous, UINT64_MAX, 0 });
        CHECK(addr != 0 && !failed(addr));
        if (addr != 0 && !failed(addr)) {
            CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, addr + span, kGuestPageSize }), 0);
            const auto rename = [&](uint64_t name) {
                return callGuest(instance, functions.prctl, { set_vma, 0, addr, span, name });
            };
            char long_name[80];
            std::memset(long_name, 'n', sizeof(long_name));
            writeGuest(instance, addr + span - sizeof(long_name), long_name, sizeof(long_name));
            CHECK(failed(rename(addr + span - sizeof(long_name))));
            CHECK(failed(rename(addr + span - 1)));
            const char name[] = "three-pages";
            const auto tail = addr + span - sizeof(name);
            writeGuest(instance, tail, name, sizeof(name));
            CHECK_EQ(rename(tail), 0);
            for (const auto prot : {PermRead, PermReadWrite}) {
                CHECK_EQ(callGuest(instance, functions.syscall,
                    { kMprotectNr, addr + kGuestPageSize, kGuestPageSize, prot }), 0);
            }
            const char replacement[] = "renamed";
            writeGuest(instance, addr, replacement, sizeof(replacement));
            CHECK_EQ(rename(addr), 0);
            CHECK_EQ(callGuest(instance, functions.syscall,
                { kMremapNr, addr, span, span - kGuestPageSize, 0 }), addr);
            CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, addr, span }), 0);
        }
    }

    // Discard anonymous pages through libc's real syscall wrapper. A
    // read-only middle page splits the guest regions without changing the
    // anonymous backing; tagged addresses must discard the same bytes.
    {
        constexpr uint64_t mapped_bytes = 7 * kGuestPageSize;
        constexpr uint64_t middle_offset = 3 * kGuestPageSize;
        constexpr uint64_t last_offset = 6 * kGuestPageSize;
        constexpr uint64_t tag = 0xabULL << 56;
        const uint64_t mapped = callGuest(instance, functions.syscall,
            { kMmapNr, 0, mapped_bytes + kGuestPageSize, PermReadWrite,
              kMapPrivateAnonymous, UINT64_MAX, 0 });
        CHECK(mapped != 0 && !failed(mapped));
        if (mapped != 0 && !failed(mapped)) {
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMunmapNr, mapped + mapped_bytes, kGuestPageSize }), 0);
            std::array<uint8_t, kGuestPageSize> page{};
            const auto fillPages = [&]() {
                page.fill(0xa5);
                for (uint64_t offset : { uint64_t{0}, middle_offset, last_offset }) {
                    writeGuest(instance, mapped + offset, page.data(), page.size());
                }
            };
            const auto checkPage = [&](uint64_t offset, uint8_t expected) {
                readGuest(instance, mapped + offset, page.data(), page.size());
                CHECK(std::all_of(page.begin(), page.end(),
                                  [expected](uint8_t value) { return value == expected; }));
            };
            fillPages();
            // Zero-length mprotect checks flags/alignment but neither needs
            // a mapping nor changes the permissions or bytes of an existing one.
            const uint64_t hole = mapped + mapped_bytes;
            for (uint64_t address : { uint64_t{0}, mapped, hole, mapped | tag }) {
                CHECK_EQ(callGuest(instance, functions.syscall,
                                   { kMprotectNr, address, 0, PermExec }), 0);
            }
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, mapped, 0, PermNone }), 0);
            CHECK_EQ(instance.permissionsAt(GuestVA{ mapped }), PermReadWrite);
            CHECK_EQ(instance.permissionsAt(GuestVA{ hole }), PermNone);
            checkPage(0, 0xa5);
            checkPage(last_offset, 0xa5);
            // Ordinary invalid prot bits are not examined after Linux's
            // zero-length return; mutually exclusive growth flags are.
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, mapped, 0, 0x40000000 }), 0);
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, mapped, 0, 0x100000004 }), 0);
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, mapped, 0, 0x0300000000000000 }), 0);
            for (uint64_t address : { mapped + 1, hole + 1 }) {
                CHECK(failed(callGuest(instance, functions.syscall,
                                       { kMprotectNr, address, 0, PermExec })));
                CHECK_EQ(guestErrno(), kEinval);
            }
            for (uint64_t prot : { uint64_t{0x03000000}, uint64_t{0x103000000} }) {
                CHECK(failed(callGuest(instance, functions.syscall,
                                       { kMprotectNr, mapped, 0, prot })));
                CHECK_EQ(guestErrno(), kEinval);
            }
            // Non-empty mprotect validates the entire unsigned long. Neither
            // an invalid bit nor a rejected growth request may change access.
            constexpr uint64_t invalid = 1ULL << 32;
            constexpr uint64_t sem = 0x08, bti = 0x10, mte = 0x20;
            const auto reject = [&](uint64_t address, uint64_t length, uint64_t prot, int error) {
                CHECK(failed(callGuest(instance, functions.syscall,
                                       { kMprotectNr, address, length, prot })));
                CHECK_EQ(guestErrno(), error);
                CHECK_EQ(instance.permissionsAt(GuestVA{ mapped }), PermReadWrite);
            };
            for (uint64_t bit : { invalid, uint64_t{0x40000000}, uint64_t{0x01000000},
                                  uint64_t{0x02000000}, bti, mte }) {
                reject(mapped, 1, bit | PermRead, kEinval);
            }
            reject(mapped, UINT64_MAX, invalid, kEnomem);
            reject(mapped + 1, UINT64_MAX, invalid, kEinval);
            reject(mapped, pageDown(UINT64_MAX), PermRead, kEnomem);
            reject(hole, 1, invalid, kEinval);
            reject(hole, 1, 0x01000000, kEnomem);
            // A trailing hole only stops mprotect at that page, even when
            // the request extends just one byte beyond the valid mapping.
            const uint64_t last = mapped + last_offset;
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMprotectNr, last | tag, kGuestPageSize + 1, PermRead })));
            CHECK_EQ(guestErrno(), kEnomem);
            CHECK_EQ(instance.permissionsAt(GuestVA{ last - kGuestPageSize }), PermReadWrite);
            CHECK_EQ(instance.permissionsAt(GuestVA{ last }), PermRead);
            CHECK_EQ(instance.permissionsAt(GuestVA{ hole }), PermNone);
            checkPage(last_offset, 0xa5);
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, last, kGuestPageSize, PermReadWrite }), 0);
            CHECK_EQ(callGuest(instance, functions.syscall, { kMprotectNr, mapped, 1, sem | PermRead }), 0);
            CHECK_EQ(instance.permissionsAt(GuestVA{ mapped }), PermRead);
            CHECK_EQ(callGuest(instance, functions.syscall, { kMprotectNr, mapped, 1, PermReadWrite }), 0);
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMprotectNr, hole, kGuestPageSize, PermExec })));
            CHECK_EQ(guestErrno(), kEnomem);
            CHECK_EQ(instance.permissionsAt(GuestVA{ mapped }), PermReadWrite);
            checkPage(0, 0xa5);
            checkPage(last_offset, 0xa5);

            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, mapped + middle_offset, kGuestPageSize, PermRead }), 0);
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMadviseNr, mapped | tag, mapped_bytes, kMadvDontNeed }), 0);
            for (uint64_t offset = 0; offset < mapped_bytes; offset += kGuestPageSize) {
                checkPage(offset, 0);
            }

            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMprotectNr, mapped + middle_offset, kGuestPageSize, PermReadWrite }), 0);
            fillPages();
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMadviseNr, (mapped + kGuestPageSize) | tag,
                                 5 * kGuestPageSize, kMadvDontNeed }), 0);
            checkPage(0, 0xa5);
            checkPage(middle_offset, 0);
            checkPage(last_offset, 0xa5);

            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped + mapped_bytes, kGuestPageSize, kMadvDontNeed })));
            CHECK_EQ(guestErrno(), kEnomem);
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped + last_offset, 2 * kGuestPageSize, kMadvDontNeed })));
            CHECK_EQ(guestErrno(), kEnomem);
            // ENOMEM for the trailing hole does not undo the mapped prefix.
            checkPage(last_offset, 0);
            page.fill(0xa5);
            writeGuest(instance, mapped + last_offset, page.data(), page.size());
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped + 1, kGuestPageSize, kMadvDontNeed })));
            CHECK_EQ(guestErrno(), kEinval);
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped, UINT64_MAX, kMadvDontNeed })));
            CHECK_EQ(guestErrno(), kEinval);
            // Invalid or unsupported behavior must not silently succeed,
            // even with a zero length. Kernel int arguments use low 32 bits.
            for (uint64_t advice : { uint64_t{0}, uint64_t{1}, uint64_t{2}, uint64_t{3},
                                     uint64_t{0x100000000} }) {
                CHECK_EQ(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped, kGuestPageSize, advice }), 0);
            }
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMadviseNr, mapped, 0, kMadvDontNeed }), 0);
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMadviseNr, mapped, 0, kMadvRemove }), 0);
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped + 1, 0, kMadvDontNeed })));
            CHECK_EQ(guestErrno(), kEinval);
            for (uint64_t advice : { uint64_t{0xffffffff}, uint64_t{10}, uint64_t{0x1ffffffff} }) {
                for (uint64_t length : { uint64_t{0}, kGuestPageSize }) {
                    CHECK(failed(callGuest(instance, functions.syscall,
                                           { kMadviseNr, mapped, length, advice })));
                    CHECK_EQ(guestErrno(), kEinval);
                }
            }
            // REMOVE requires shared writable file backing, which this
            // private anonymous mapping does not have. It must keep data.
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped, mapped_bytes, kMadvRemove })));
            CHECK_EQ(guestErrno(), kEinval);
            CHECK(failed(callGuest(instance, functions.syscall,
                                   { kMadviseNr, mapped, pageDown(UINT64_MAX), kMadvDontNeed })));
            CHECK_EQ(guestErrno(), kEinval);
            checkPage(0, 0xa5);
            checkPage(last_offset, 0xa5);
            CHECK_EQ(callGuest(instance, functions.syscall,
                               { kMadviseNr, mapped, kGuestPageSize, 0x100000004 }), 0);
            checkPage(0, 0);
            checkPage(last_offset, 0xa5);
            CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, mapped, mapped_bytes }), 0);
        }
    }

    // Keep the next page occupied so MAYMOVE must provide a new address and
    // preserve the original page data.
    constexpr uint64_t old_mapping = 0x5b000000;
    constexpr uint64_t adjacent = old_mapping + kGuestPageSize;
    constexpr uint64_t map_fixed = 0x10;
    constexpr uint64_t may_move = 1;
    for (const uint64_t address : { old_mapping, adjacent }) {
        CHECK_EQ(callGuest(instance, functions.syscall, { kMmapNr, address, kGuestPageSize,
                     PermReadWrite, kMapPrivateAnonymous | map_fixed, UINT64_MAX }), address);
    }
    constexpr uint64_t pattern = 0xdecebeef1234abcdULL;
    writeGuest(instance, old_mapping, &pattern, sizeof(pattern));
    writeGuest(instance, adjacent, &pattern, sizeof(pattern));
    CHECK_EQ(callGuest(instance, functions.syscall, { kMsyncNr, old_mapping, 2 * kGuestPageSize, 0 }), 0u);
    CHECK_EQ(callGuest(instance, functions.syscall, { kMsyncNr, old_mapping + 1, kGuestPageSize, 0 }),
             UINT64_MAX);
    CHECK_EQ(guestErrno(), kEinval);
    CHECK_EQ(callGuest(instance, functions.syscall, { kMsyncNr, old_mapping, kGuestPageSize, 5 }),
             UINT64_MAX);
    CHECK_EQ(guestErrno(), kEinval);
    CHECK(failed(callGuest(instance, functions.syscall, { kMremapNr, old_mapping, kGuestPageSize,
                      2 * kGuestPageSize, 0 })));
    const auto moved = callGuest(instance, functions.syscall, { kMremapNr, old_mapping, kGuestPageSize,
                                                                2 * kGuestPageSize, may_move });
    CHECK(!failed(moved) && moved != old_mapping && moved != adjacent);
    if (!failed(moved)) {
        uint64_t value = 0;
        readGuest(instance, moved, &value, sizeof(value));
        CHECK_EQ(value, pattern);
        readGuest(instance, moved + kGuestPageSize, &value, sizeof(value));
        CHECK_EQ(value, 0u);
        readGuest(instance, adjacent, &value, sizeof(value));
        CHECK_EQ(value, pattern);
        CHECK(!instance.readMemory(GuestVA{ old_mapping }, &value, sizeof(value)).ok());
        CHECK_EQ(callGuest(instance, functions.syscall, { kMsyncNr, old_mapping, 2 * kGuestPageSize, 0 }),
                 UINT64_MAX);
        CHECK_EQ(guestErrno(), kEnomem);
        CHECK_EQ(callGuest(instance, functions.syscall, { kMremapNr, moved, 2 * kGuestPageSize,
                                                         kGuestPageSize, 0 }), moved);
        CHECK(!instance.readMemory(GuestVA{ moved + kGuestPageSize }, &value, sizeof(value)).ok());
        CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, moved, kGuestPageSize }), 0u);
    }
    CHECK_EQ(callGuest(instance, functions.syscall, { kMunmapNr, adjacent, kGuestPageSize }), 0u);

    // The kernel returns 20 - nice. The Bionic wrapper converts that ABI
    // back to the signed nice value the caller requested.
    constexpr uint64_t getpriority_nr = 141, getrlimit_nr = 163, setrlimit_nr = 164;
    constexpr uint64_t prlimit_nr = 261, nice_limit = 13;
    CHECK_EQ(callGuest(instance, functions.getpriority, { 0, 0 }), 0);
    CHECK_EQ(callGuest(instance, functions.syscall, { getpriority_nr, 0, kTid }), 20);
    CHECK(failed(callGuest(instance, functions.getpriority, { 3, 0 })));
    CHECK_EQ(guestErrno(), kEinval);
    CHECK(failed(callGuest(instance, functions.setpriority, { UINT32_MAX, 0, 1 })));
    CHECK_EQ(guestErrno(), kEinval);
    CHECK(failed(callGuest(instance, functions.getpriority, { 1, 0 })));
    CHECK_EQ(guestErrno(), kEnosys);
    CHECK(failed(callGuest(instance, functions.setpriority, { 2, 0, 1 })));
    CHECK_EQ(guestErrno(), kEnosys);
    CHECK(failed(callGuest(instance, functions.getpriority, { 0, UINT32_MAX })));
    CHECK_EQ(guestErrno(), kEsrch);
    CHECK(failed(callGuest(instance, functions.setpriority, { 0, kTid + 1, 1 })));
    CHECK_EQ(guestErrno(), kEsrch);

    // Unprivileged guest tasks cannot raise the hard limit, or increase
    // their priority even after giving up part of their original CPU share.
    uint64_t nice_limits[2] = { 1, 0 };
    writeGuest(instance, rlimit_buffer, nice_limits, sizeof(nice_limits));
    CHECK(failed(callGuest(instance, functions.syscall, { setrlimit_nr, nice_limit, rlimit_buffer })));
    CHECK_EQ(guestErrno(), kEinval);
    nice_limits[1] = 1;
    writeGuest(instance, rlimit_buffer, nice_limits, sizeof(nice_limits));
    CHECK(failed(callGuest(instance, functions.syscall,
                          { prlimit_nr, 0, nice_limit, rlimit_buffer, rlimit_buffer })));
    CHECK_EQ(guestErrno(), 1); // EPERM
    readGuest(instance, rlimit_buffer, nice_limits, sizeof(nice_limits));
    CHECK_EQ(nice_limits[0], 1u);
    CHECK_EQ(nice_limits[1], 1u);
    CHECK_EQ(callGuest(instance, functions.syscall, { getrlimit_nr, nice_limit, rlimit_buffer }), 0);
    readGuest(instance, rlimit_buffer, nice_limits, sizeof(nice_limits));
    CHECK_EQ(nice_limits[0], 0u);
    CHECK_EQ(nice_limits[1], 0u);
    CHECK_EQ(callGuest(instance, functions.syscall, { setrlimit_nr, nice_limit, rlimit_buffer }), 0);
    CHECK_EQ(callGuest(instance, functions.syscall,
                       { prlimit_nr, kPid, nice_limit, rlimit_buffer, rlimit_buffer }), 0);
    CHECK(failed(callGuest(instance, functions.syscall, { setrlimit_nr, nice_limit, 0 })));
    CHECK_EQ(guestErrno(), kEfault);
    CHECK(failed(callGuest(instance, functions.syscall, { prlimit_nr, 0, nice_limit, 1, 0 })));
    CHECK_EQ(guestErrno(), kEfault);
    CHECK(failed(callGuest(instance, functions.syscall, { prlimit_nr, 0, nice_limit, 0, 1 })));
    CHECK_EQ(guestErrno(), kEfault);
    CHECK(failed(callGuest(instance, functions.setpriority, { 0, 0, UINT32_MAX })));
    CHECK_EQ(guestErrno(), 13); // EACCES
    CHECK_EQ(callGuest(instance, functions.getpriority, { 0, 0 }), 0);
    constexpr uint64_t high = 1ULL << 32;
    CHECK_EQ(callGuest(instance, functions.setpriority, { high, high | kTid, high | 5 }), 0);
    CHECK_EQ(callGuest(instance, functions.syscall, { getpriority_nr, 0, 0 }), 15);
    CHECK_EQ(callGuest(instance, functions.getpriority, { 0, kTid }), 5);
    CHECK(failed(callGuest(instance, functions.setpriority, { 0, 0, 0 })));
    CHECK_EQ(guestErrno(), 13);
    CHECK_EQ(callGuest(instance, functions.getpriority, { 0, 0 }), 5);
    CHECK_EQ(callGuest(instance, functions.setpriority, { 0, 0, 100 }), 0);
    CHECK_EQ(callGuest(instance, functions.getpriority, { 0, 0 }), 19);
    CHECK_EQ(callGuest(instance, functions.syscall, { getpriority_nr, 0, kTid }), 1);

    checkSynchronousSegv(instance, functions, scratch, errno_address);
    return test::finish("04c_syscalls");
}
