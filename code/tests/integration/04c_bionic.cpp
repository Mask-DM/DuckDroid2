// SPDX-License-Identifier: GPL-2.0-only
// M4.6 S5 (main gate): real bionic pthreads. The ROM libc allocates its own
// thread stacks/TLS through the StaticTlsLayout we publish, then enters
// clone(2) exactly like a real pthread_create. This gate drives the libc
// entry points directly:
//   - N create/join cycles with the worker function incrementing a counter
//   - pthread_join's return_value comes from pthread_exit
//   - errno lives in each thread's pthread_internal_t, so the addresses differ
// --allocator exercises the ROM allocator without loading an application SO.

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

constexpr uint32_t kPid = 1000;
constexpr uint32_t kTid = 1;

constexpr uint32_t kThreadCount = 10;

constexpr uint64_t kCodePageSize = 0x1000;
constexpr uint64_t kDataPageSize = 0x1000;
constexpr uint64_t kCounterOffset = 0;
constexpr uint64_t kErrnoSlotOffset = 8;
constexpr uint64_t kPthreadSlotOffset = 16;
constexpr uint64_t kReturnValueOffset = 24;
constexpr uint64_t kErrnoSlot2Offset = 32;
constexpr uint64_t kPthreadSlot2Offset = 40;
constexpr uint64_t kPair1Offset = 0x40; // { errno_out, gate }
constexpr uint64_t kPair2Offset = 0x50;
constexpr uint64_t kGateOffset = 0x100;
constexpr uint64_t kStatusPathOffset = 0x200;
constexpr uint64_t kStatusTextOffset = 0x300;
constexpr uint64_t kStatusTextSize = 0x800;
constexpr uint64_t kO_RdOnly = 0;
constexpr uint64_t kSysFutex = 98;
constexpr uint64_t kFutexWakePrivate = 1 | 128;
constexpr uint64_t kFutexRequeuePrivate = 3 | 128;
constexpr uint64_t kFutexCmpRequeuePrivate = 4 | 128;
constexpr uint64_t kAllWaiters = 0x7FFFFFFF;

// worker_increment(void* arg):
//   ldr w1,[x0]; add w1,w1,#1; str w1,[x0]; mov w0,#42; ret
constexpr uint32_t kWorkerIncrement[] = {
    0xB9400001, // ldr w1, [x0]
    0x11000421, // add w1, w1, #1
    0xB9000001, // str w1, [x0]
    0x52800540, // mov w0, #42
    0xD65F03C0, // ret
};

// worker_errno(void* arg), arg = { uint64_t* errno_out; uint32_t gate; }:
// records __errno() (thread + 768) and parks in futex(gate, WAIT_PRIVATE, 0) until the
// parent releases it, so both workers are alive while /proc/self/status is read.
constexpr uint32_t kWorkerErrno[] = {
    0xD53BD041, // mrs x1, tpidr_el0
    0xF9400421, // ldr x1, [x1, #8]
    0x910C0021, // add x1, x1, #768
    0xF9400002, // ldr x2, [x0]        ; x2 = errno_out
    0xF9000041, // str x1, [x2]        ; *errno_out = __errno()
    0xF9400402, // ldr x2, [x0, #8]    ; x2 = gate
    0xAA0203E0, // mov x0, x2
    0xD2801001, // mov x1, #128        ; FUTEX_WAIT_PRIVATE
    0x52800002, // mov w2, #0          ; expected 0
    0xD2800003, // mov x3, #0          ; no timeout
    0xD2800C48, // mov x8, #98         ; futex
    0xD4000001, // svc #0
    0x52800000, // mov w0, #0
    0xD65F03C0, // ret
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

std::vector<uint8_t> pattern(size_t size, uint8_t seed) {
    std::vector<uint8_t> bytes(size);
    for (size_t i = 0; i < size; ++i) {
        bytes[i] = static_cast<uint8_t>(seed + 37 * i + (i >> 8));
    }
    return bytes;
}

void checkBytes(RuntimeInstance& instance, uint64_t address, const std::vector<uint8_t>& expected) {
    std::vector<uint8_t> actual(expected.size());
    if (!readGuest(instance, address, actual.data(), actual.size())) { return; }
    const auto diff = std::mismatch(actual.begin(), actual.end(), expected.begin());
    if (diff.first != actual.end()) {
        std::fprintf(stderr, "  allocation %zu bytes, first mismatch at offset %td\n",
                     expected.size(), diff.first - actual.begin());
        CHECK_EQ(*diff.first, *diff.second);
    }
}

void checkAllocator(RuntimeInstance& instance, const auto& lookup) {
    const GuestVA allocate = lookup("malloc");
    const GuestVA zeroed = lookup("calloc");
    const GuestVA resize = lookup("realloc");
    const GuestVA aligned = lookup("aligned_alloc");
    const GuestVA release = lookup("free");
    const GuestVA create = lookup("pthread_create");
    const GuestVA join = lookup("pthread_join");
    if (test::g_failures) { return; }

    constexpr auto page = kGuestPageSize;
    constexpr uint64_t sizes[] = {1, 15, 16, 17, 63, 64, 65, page - 1, page, page + 1, 64 * page + 1};
    for (uint64_t size : sizes) {
        // Keep both neighbours live without assuming contiguity or inspecting allocator metadata.
        const uint64_t first = callGuest(instance, allocate, { size });
        uint64_t block = callGuest(instance, allocate, { size });
        const uint64_t last = callGuest(instance, zeroed, { 2, size });
        CHECK(first && block && last);
        if (!first || !block || !last) { return; }
        CHECK_EQ((first | block | last) % 16, 0);
        checkBytes(instance, last, std::vector<uint8_t>(2 * size));
        const auto left = pattern(size, 17);
        const auto right = pattern(2 * size, 53);
        auto bytes = pattern(size, 89);
        CHECK_RESULT(instance.writeMemory(GuestVA{first}, left.data(), left.size()));
        CHECK_RESULT(instance.writeMemory(GuestVA{last}, right.data(), right.size()));
        CHECK_RESULT(instance.writeMemory(GuestVA{block}, bytes.data(), bytes.size()));
        checkBytes(instance, block, bytes);
        for (uint64_t next : {size + page, size}) {
            const uint64_t resized = callGuest(instance, resize, { block, next });
            if (test::g_failures) { return; }
            CHECK(resized != 0);
            if (!resized) { break; } // On failure the original allocation still belongs to us.
            block = resized;
            CHECK_EQ(block % 16, 0);
            bytes.resize(std::min<uint64_t>(bytes.size(), next));
            checkBytes(instance, block, bytes);
            bytes = pattern(next, 131);
            CHECK_RESULT(instance.writeMemory(GuestVA{block}, bytes.data(), bytes.size()));
            checkBytes(instance, block, bytes);
            checkBytes(instance, first, left);
            checkBytes(instance, last, right);
        }
        (void)callGuest(instance, release, { block });
        checkBytes(instance, first, left);
        checkBytes(instance, last, right);
        (void)callGuest(instance, release, { first });
        (void)callGuest(instance, release, { last });
    }

    constexpr uint64_t alignments[] = {16, 64, page};
    for (uint64_t alignment : alignments) {
        const uint64_t block = callGuest(instance, aligned, { alignment, 2 * page });
        CHECK(block != 0);
        if (!block) { return; }
        CHECK_EQ(block % alignment, 0);
        const auto bytes = pattern(2 * page, 197);
        CHECK_RESULT(instance.writeMemory(GuestVA{block}, bytes.data(), bytes.size()));
        checkBytes(instance, block, bytes);
        (void)callGuest(instance, release, { block });
    }

    // The parent hands ownership to two real bionic pthreads and only touches
    // the returned blocks after join. One shrinks across a page boundary, the other grows.
    struct Job { uint64_t entry, block, size, thread, result; };
    static_assert(offsetof(Job, block) == 8 && offsetof(Job, size) == 16);
    constexpr uint32_t worker[] = { // Assembled with llvm-mc for AArch64.
        0xf9400009, // ldr x9, [x0]
        0xa9408400, // ldp x0, x1, [x0, #8]
        0xd61f0120, // br x9  (tail call realloc)
    };
    auto code = instance.mapMemory(page, PermReadExec, "allocator-worker");
    auto data = instance.mapMemory(page, PermReadWrite, "allocator-jobs");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) { return; }
    CHECK_RESULT(instance.writeMemory(code.value(), worker, sizeof(worker)));
    constexpr uint64_t from = page + 1;
    constexpr uint64_t to[] = {page - 1, 2 * page + 1};
    for (size_t i = 0; i < std::size(to); ++i) {
        const uint64_t slot = data.value().value() + i * sizeof(Job);
        const uint64_t block = callGuest(instance, allocate, { from });
        CHECK(block != 0);
        if (!block) { return; }
        const auto bytes = pattern(from, static_cast<uint8_t>(i));
        CHECK_RESULT(instance.writeMemory(GuestVA{block}, bytes.data(), bytes.size()));
        const Job job{resize.value(), block, to[i], 0, 0};
        CHECK_RESULT(instance.writeMemory(GuestVA{slot}, &job, sizeof(job)));
        CHECK_EQ(callGuest(instance, create, { slot + offsetof(Job, thread), 0, code.value().value(), slot }), 0);
        if (test::g_failures) { return; }
    }
    for (size_t i = 0; i < std::size(to); ++i) {
        const uint64_t slot = data.value().value() + i * sizeof(Job);
        uint64_t thread = 0;
        if (!readGuest(instance, slot + offsetof(Job, thread), &thread, sizeof(thread))) { return; }
        CHECK_EQ(callGuest(instance, join, { thread, slot + offsetof(Job, result) }), 0);
        if (test::g_failures) { return; }
        Job job{};
        if (!readGuest(instance, slot, &job, sizeof(job))) { return; }
        CHECK(job.result != 0);
        const uint64_t owned = job.result ? job.result : job.block;
        checkBytes(instance, owned, pattern(std::min(from, to[i]), static_cast<uint8_t>(i)));
        (void)callGuest(instance, release, { owned });
    }
    if (!test::g_failures) {
        std::printf("  allocator: %zu sizes, %zu alignments, %zu pthread reallocations\n",
                    std::size(sizes), std::size(alignments), std::size(to));
    }
}

void checkBinderPolling(RuntimeInstance& guest, GuestVA syscall, uint64_t fd, uint64_t page, uint64_t err) {
    using namespace runtime::svc;
    constexpr uint64_t write_read = 0xc0306201, version = 0xc0046209, thread_exit = 0x40046208;
    const auto invoke = [&](std::array<uint64_t, 8> args) { return callGuest(guest, syscall, args); };
    const auto put = [&](uint64_t offset, const auto& data) {
        CHECK_RESULT(guest.writeMemory(GuestVA{page + offset}, &data, sizeof(data)));
    };
    const auto check_errno = [&](int expected) {
        int actual = 0;
        readGuest(guest, err, &actual, sizeof(actual));
        CHECK_EQ(actual, expected);
    };
    CHECK_EQ(invoke({kSysIoctl, fd, version, page}), 0u);
    const auto ep = invoke({kSysEpollCreate1, 0});
    CHECK(ep < 1024);
    constexpr uint64_t event[] = { (1u << 31) | 5, 42 };
    put(0, event);
    CHECK_EQ(invoke({kSysEpollCtl, ep, 1, fd, page}), 0u);
    const auto poll = [&](bool ready, bool edge) {
        struct PollFd { int32_t fd; uint16_t events; uint16_t revents; };
        PollFd entry{ static_cast<int32_t>(fd), 5, 0 };
        constexpr uint64_t zero[2]{};
        put(16, zero);
        put(32, entry);
        CHECK_EQ(invoke({kSysPpoll, page + 32, 1, page + 16, 0, 8}), ready ? 1u : 0u);
        readGuest(guest, page + 32, &entry, sizeof(entry));
        CHECK_EQ(entry.revents, ready ? 1u : 0u);
        if (fd < 64) {
            uint64_t sets[2] = { 1ULL << fd, 1ULL << fd };
            put(48, sets);
            CHECK_EQ(invoke({kSysPselect6, fd + 1, page + 48, page + 56, 0, page + 16, 0}), ready ? 1u : 0u);
            readGuest(guest, page + 48, sets, sizeof(sets));
            CHECK_EQ(sets[0], ready ? 1ULL << fd : 0u);
            CHECK_EQ(sets[1], 0u);
        }
        CHECK_EQ(invoke({kSysEpollPwait, ep, page + 64, 1, 0, 0, 8}), edge ? 1u : 0u);
        if (edge) {
            uint64_t seen[2]{};
            readGuest(guest, page + 64, seen, sizeof(seen));
            CHECK_EQ(seen[0], 1u);
            CHECK_EQ(seen[1], 42u);
        }
    };
    const auto transfer = [&](uint64_t write_size, uint64_t read_size, uint64_t out) {
        uint64_t request[] = {write_size, 0, page + 160, read_size, 0, out};
        put(96, request);
        return invoke({kSysIoctl, fd, write_read, page + 96});
    };
    poll(false, false);
    const auto flags = invoke({kSysFcntl, fd, 3});
    CHECK_EQ(invoke({kSysFcntl, fd, 4, flags | vfs::kONonblock}), 0u);
    const auto current = invoke({kSysFcntl, fd, 3});
    CHECK((current & vfs::kONonblock) != 0);
    if (current & vfs::kONonblock) {
        CHECK_EQ(transfer(0, 128, page + 256), UINT64_MAX);
        check_errno(EAGAIN);
    }

    // An invalid handle queues a BR_FAILED_REPLY exclusively for the issuer.
    const uint32_t message[17] = {0x40406300, 1};
    put(160, message);
    CHECK_EQ(transfer(sizeof(message), 0, 0), 0u);
    poll(true, true);
    poll(true, false);
    CHECK_EQ(transfer(0, 128, 0), UINT64_MAX);
    check_errno(EFAULT);
    poll(true, false);
    if (current & vfs::kONonblock) {
        CHECK_EQ(transfer(0, 128, page + 256), 0u);
        uint32_t reply = 0;
        readGuest(guest, page + 256, &reply, sizeof(reply));
        CHECK_EQ(reply, device::kBrFailedReply);
        poll(false, false);
    }
    CHECK_EQ(transfer(sizeof(message), 0, 0), 0u);
    poll(true, true);
    CHECK_EQ(invoke({kSysIoctl, fd, thread_exit, 0}), 0u);
    CHECK_EQ(invoke({kSysIoctl, fd, version, page}), 0u);
    poll(false, false);
    CHECK_EQ(invoke({kSysFcntl, fd, 4, flags}), 0u);
    CHECK_EQ(invoke({kSysClose, ep}), 0u);
}

} // namespace

int main(int argc, char** argv) {
    const bool allocator_only = argc == 2 && std::string_view(argv[1]) == "--allocator";
    if (argc != 1 && !allocator_only) {
        std::fprintf(stderr, "usage: 04c_bionic [--allocator]\n");
        return 2;
    }
    RuntimeConfig config;
    config.pid = kPid;
    config.tid = kTid;
    config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64 };

    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) {
        return test::finish("04c_bionic");
    }
    RuntimeInstance& instance = *created.value();

    auto libc = instance.loadLibrary(romLibc());
    CHECK_RESULT(libc);
    if (!libc.ok()) {
        std::printf("  libc error: %s\n", libc.error().message.c_str());
        return test::finish("04c_bionic");
    }
    const uint64_t handle = libc.value();

    auto lookup = [&](const char* name) -> GuestVA {
        auto found = instance.lookupSymbol(handle, name);
        CHECK_RESULT(found);
        return found.ok() ? found.value() : GuestVA{};
    };
    if (allocator_only) {
        checkAllocator(instance, lookup);
        auto abi = instance.loadLibrary(std::string(DUCKEMU_ROM_LIB64) + "/libstdc++.so");
        CHECK_RESULT(abi);
        if (abi.ok()) {
            const auto alloc = instance.lookupSymbol(abi.value(), "_Znwm");
            const auto release = instance.lookupSymbol(abi.value(), "_ZdlPv");
            CHECK_RESULT(alloc);
            CHECK_RESULT(release);
            if (alloc.ok() && release.ok()) {
                const auto cell = callGuest(instance, alloc.value(), { sizeof(uint64_t) });
                CHECK(cell != 0);
                if (cell) {
                    constexpr uint64_t value = 123456789;
                    CHECK_RESULT(instance.writeMemory(GuestVA{cell}, &value, sizeof(value)));
                    CHECK_RESULT(instance.callFunction(release.value(), {cell}));
                }
            }
        }
        return test::finish("04c_bionic allocator");
    }
    const GuestVA pthread_create = lookup("pthread_create");
    const GuestVA pthread_join = lookup("pthread_join");
    const GuestVA errno_fn = lookup("__errno");
    const GuestVA open_fn = lookup("open");
    const GuestVA read_fn = lookup("read");
    const GuestVA close_fn = lookup("close");
    const GuestVA syscall_fn = lookup("syscall");

    auto code_page = instance.mapMemory(kCodePageSize, PermRead | PermExec, "worker-code");
    auto data_page = instance.mapMemory(kDataPageSize, PermReadWrite, "worker-data");
    CHECK_RESULT(code_page);
    CHECK_RESULT(data_page);
    if (!code_page.ok() || !data_page.ok()) {
        return test::finish("04c_bionic");
    }
    const uint64_t code = code_page.value().value();
    const uint64_t data = data_page.value().value();
    const uint64_t increment_worker = code;
    const uint64_t errno_worker = code + 0x100;

    CHECK_RESULT(instance.writeMemory(GuestVA{ increment_worker }, kWorkerIncrement,
                                      sizeof(kWorkerIncrement)));
    CHECK_RESULT(instance.writeMemory(GuestVA{ errno_worker }, kWorkerErrno,
                                      sizeof(kWorkerErrno)));

    const uint64_t counter_address = data + kCounterOffset;
    const uint64_t errno_slot = data + kErrnoSlotOffset;
    const uint64_t pthread_slot = data + kPthreadSlotOffset;
    const uint64_t return_value = data + kReturnValueOffset;

    uint64_t failed_creates = 0;
    for (uint32_t i = 0; i < kThreadCount; ++i) {
        const uint64_t create_result =
            callGuest(instance, pthread_create, { pthread_slot, 0, increment_worker, counter_address });
        uint64_t thread_id = 0;
        readGuest(instance, pthread_slot, &thread_id, sizeof(thread_id));
        if (create_result != 0) {
            ++failed_creates;
            std::printf("  pthread_create failed: %lld\n", static_cast<long long>(create_result));
            break;
        }
        const uint64_t join_result = callGuest(instance, pthread_join, { thread_id, return_value });
        if (join_result != 0) {
            std::printf("  pthread_join failed: %lld\n", static_cast<long long>(join_result));
            ++failed_creates;
            break;
        }
    }
    CHECK_EQ(failed_creates, 0);

    uint64_t counter = 0;
    uint64_t joined_return = 0;
    readGuest(instance, counter_address, &counter, sizeof(counter));
    readGuest(instance, return_value, &joined_return, sizeof(joined_return));
    std::printf("  counter=%llu return_value=%llu\n",
                static_cast<unsigned long long>(counter),
                static_cast<unsigned long long>(joined_return));
    CHECK_EQ(counter, kThreadCount);
    CHECK_EQ(joined_return, 42);

    // errno is per-thread: __errno() points into pthread_internal_t. Two
    // workers are created before either is joined, so they are both alive
    // while the parent reads /proc/self/status: Threads must be 3 (main + 2).
    const uint64_t errno_slot2 = data + kErrnoSlot2Offset;
    const uint64_t pthread_slot2 = data + kPthreadSlot2Offset;
    const uint64_t gate = data + kGateOffset;
    const uint64_t pair1 = data + kPair1Offset;
    const uint64_t pair2 = data + kPair2Offset;
    // Invalid timeouts must fail in libc, even before checking the futex word.
    // Reuse the worker argument storage before handing it to pthread_create.
    constexpr uint64_t wait_private = 128;
    const int64_t invalid_time[2] = {0, 1000000000};
    CHECK_RESULT(instance.writeMemory(GuestVA{pair1}, invalid_time, sizeof(invalid_time)));
    const auto invalidWait = [&](uint64_t timeout, int expected) {
        CHECK_EQ(callGuest(instance, syscall_fn, {kSysFutex, gate, wait_private, 1, timeout}), ~0ULL);
        int error = 0;
        readGuest(instance, callGuest(instance, errno_fn, {}), &error, sizeof(error));
        CHECK_EQ(error, expected);
    };
    invalidWait(pair1, EINVAL);
    invalidWait(1, EFAULT);

    const uint64_t pair_values1[2] = { errno_slot, gate };
    const uint64_t pair_values2[2] = { errno_slot2, gate };
    CHECK_RESULT(instance.writeMemory(GuestVA{ pair1 }, pair_values1, sizeof(pair_values1)));
    CHECK_RESULT(instance.writeMemory(GuestVA{ pair2 }, pair_values2, sizeof(pair_values2)));

    const uint64_t first_create =
        callGuest(instance, pthread_create, { pthread_slot, 0, errno_worker, pair1 });
    const uint64_t second_create =
        callGuest(instance, pthread_create, { pthread_slot2, 0, errno_worker, pair2 });
    CHECK_EQ(first_create, 0);
    CHECK_EQ(second_create, 0);
    if (first_create == 0 && second_create == 0) {
        uint64_t first_thread = 0;
        uint64_t second_thread = 0;
        readGuest(instance, pthread_slot, &first_thread, sizeof(first_thread));
        readGuest(instance, pthread_slot2, &second_thread, sizeof(second_thread));

        const uint64_t status_path = data + kStatusPathOffset;
        const uint64_t status_text = data + kStatusTextOffset;
        const char path_text[] = "/proc/self/status";
        CHECK_RESULT(instance.writeMemory(GuestVA{ status_path }, path_text, sizeof(path_text)));
        const uint64_t status_fd =
            callGuest(instance, open_fn, { status_path, kO_RdOnly, 0 });
        CHECK(status_fd >= 3);
        if (status_fd >= 3) {
            const uint64_t bytes = callGuest(instance, read_fn,
                                             { status_fd, status_text, kStatusTextSize - 1 });
            CHECK(bytes > 0);
            std::array<char, kStatusTextSize> text{};
            if (bytes > 0 && bytes < text.size()) {
                readGuest(instance, status_text, text.data(), bytes);
                const std::string status(text.data(), bytes);
                const size_t threads_at = status.find("Threads:");
                std::printf("  %s", threads_at == std::string::npos ? "Threads: <missing>\n" :
                            status.c_str() + threads_at);
                CHECK(threads_at != std::string::npos);
                if (threads_at != std::string::npos) {
                    const size_t value_at = status.find_first_of("0123456789", threads_at);
                    CHECK(value_at != std::string::npos);
                    if (value_at != std::string::npos) {
                        CHECK_EQ(std::strtoul(status.c_str() + value_at, nullptr, 10), 3);
                    }
                }
            }
            CHECK_EQ(callGuest(instance, close_fn, { status_fd }), 0);
        }

        // A host read obtains the execution lock, so seeing the worker's
        // errno pointer also means its subsequent FUTEX_WAIT has parked.
        uint64_t first_errno = 0;
        uint64_t second_errno = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        do {
            readGuest(instance, errno_slot, &first_errno, sizeof(first_errno));
            readGuest(instance, errno_slot2, &second_errno, sizeof(second_errno));
            if (first_errno != 0 && second_errno != 0) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        } while (std::chrono::steady_clock::now() < deadline);
        const bool parked = first_errno != 0 && second_errno != 0;
        CHECK(parked);

        const uint64_t next_gate = gate + sizeof(uint32_t);
        const auto wake = [&](uint64_t address) {
            return callGuest(instance, syscall_fn, { kSysFutex, address, kFutexWakePrivate, kAllWaiters });
        };
        if (parked) {
            CHECK_EQ(callGuest(instance, syscall_fn,
                { kSysFutex, gate, kFutexCmpRequeuePrivate, 1, kAllWaiters, next_gate, 1 }), ~0ULL);
            const uint64_t address = callGuest(instance, errno_fn, {});
            int error = 0;
            readGuest(instance, address, &error, sizeof(error));
            CHECK_EQ(error, EAGAIN);

            // Wake one waiter and move the other. A successful compare
            // requeue then moves that same waiter back without waking it.
            CHECK_EQ(callGuest(instance, syscall_fn,
                { kSysFutex, gate, kFutexRequeuePrivate, 1, kAllWaiters, next_gate }), 2);
            CHECK_EQ(wake(gate), 0);
            CHECK_EQ(callGuest(instance, syscall_fn,
                { kSysFutex, next_gate, kFutexCmpRequeuePrivate, 0, kAllWaiters, gate, 0 }), 1);
            CHECK_EQ(wake(next_gate), 0);
            CHECK_EQ(wake(gate), 1);
        }

        // Release any remaining waiters after a failed assertion, and reap.
        const uint32_t released = 1;
        CHECK_RESULT(instance.writeMemory(GuestVA{ gate }, &released, sizeof(released)));
        CHECK_RESULT(instance.writeMemory(GuestVA{ next_gate }, &released, sizeof(released)));
        wake(gate);
        wake(next_gate);
        CHECK_EQ(callGuest(instance, pthread_join, { first_thread, 0 }), 0);
        CHECK_EQ(callGuest(instance, pthread_join, { second_thread, 0 }), 0);

        const uint64_t main_errno = callGuest(instance, errno_fn, {});
        std::printf("  worker errno=0x%llx/0x%llx main errno=0x%llx\n",
                    static_cast<unsigned long long>(first_errno),
                    static_cast<unsigned long long>(second_errno),
                    static_cast<unsigned long long>(main_errno));
        CHECK(first_errno != 0);
        CHECK(second_errno != 0);
        CHECK(first_errno != second_errno);
        CHECK(first_errno != main_errno);
        CHECK(second_errno != main_errno);
    }

    // A Binder read must remain valid after its syscall context has returned.
    // The child enters the looper and parks. Main performs other syscalls
    // before delivering a one-way transaction, then joins the woken reader.
    auto binder_page = instance.mapMemory(kDataPageSize, PermReadWrite, "binder-read-data");
    CHECK_RESULT(binder_page);
    if (binder_page.ok()) {
        constexpr uint64_t ioctl_number = 29;
        constexpr uint64_t binder_write_read = 0xc0306201;
        constexpr uint32_t enter_looper = 0x630c;
        constexpr uint32_t transaction_command = 0x40406300;
        constexpr uint32_t transaction_reply = 0x80407202;
        constexpr uint32_t transaction_complete = 0x7206;
        constexpr uint32_t reader_code[] = {
            0xAA0003E2, // mov x2, x0
            0x52800023, // mov w3, #1
            0xB9003843, // str w3, [x2, #56] (ready)
            0xF9401840, // ldr x0, [x2, #48] (fd)
            0xD28C4021, // movz x1, #0x6201
            0xF2B80601, // movk x1, #0xc030, lsl #16
            0xD28003A8, // mov x8, #29
            0xD4000001, // svc #0
            0xD65F03C0, // ret
        };
        const uint64_t base = binder_page.value().value();
        const uint64_t reader = code + 0x200;
        const char path[] = "/dev/binder";
        CHECK_RESULT(instance.writeMemory(GuestVA{ base + 0x80 }, path, sizeof(path)));
        CHECK_RESULT(instance.writeMemory(GuestVA{ reader }, reader_code, sizeof(reader_code)));
        const uint64_t fd = callGuest(instance, open_fn, { base + 0x80, 2, 0 });
        CHECK(fd >= 3 && fd < 1024);
        if (fd >= 3 && fd < 1024) {
            CHECK_EQ(callGuest(instance, syscall_fn, { ioctl_number, fd, 0x40046207, 0 }), 0);
            const uint64_t driver_buffer = callGuest(instance, syscall_fn, { 222, 0, 4096, 1, 2, fd, 0 });
            CHECK(driver_buffer != 0 && driver_buffer != UINT64_MAX);
            const uint64_t request[] = {
                sizeof(enter_looper), 0, base + 0xc0, 128, 0, base + 0x100, fd, 0
            };
            CHECK_RESULT(instance.writeMemory(GuestVA{ base }, request, sizeof(request)));
            CHECK_RESULT(instance.writeMemory(GuestVA{ base + 0xc0 }, &enter_looper, sizeof(enter_looper)));
            CHECK_EQ(callGuest(instance, pthread_create, { pthread_slot, 0, reader, base }), 0);
            uint64_t child = 0;
            readGuest(instance, pthread_slot, &child, sizeof(child));
            uint32_t ready = 0;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            do {
                readGuest(instance, base + 56, &ready, sizeof(ready));
                if (ready != 0) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            } while (std::chrono::steady_clock::now() < deadline);
            CHECK_EQ(ready, 1u);
            // Exercise unrelated dispatches while the reader stays parked.
            for (unsigned i = 0; i != 8; ++i) {
                CHECK_EQ(callGuest(instance, syscall_fn, { 172 }), kPid);
            }
            const uint64_t transaction[] = {
                0, 0, (uint64_t{1} << 32) | 0x1234, 0, 0, 0, 0, 0
            };
            CHECK_RESULT(instance.writeMemory(GuestVA{ base + 0x200 },
                                              &transaction_command, sizeof(transaction_command)));
            CHECK_RESULT(instance.writeMemory(GuestVA{ base + 0x204 }, transaction, sizeof(transaction)));
            const uint64_t send[] = { 68, 0, base + 0x200, 16, 0, base + 0x300 };
            CHECK_RESULT(instance.writeMemory(GuestVA{ base + 0x280 }, send, sizeof(send)));
            CHECK_EQ(callGuest(instance, syscall_fn,
                               { ioctl_number, fd, binder_write_read, base + 0x280 }), 0);
            CHECK_EQ(callGuest(instance, pthread_join, { child, return_value }), 0);
            readGuest(instance, return_value, &joined_return, sizeof(joined_return));
            CHECK_EQ(joined_return, 0u);
            uint64_t consumed = 0;
            readGuest(instance, base + 32, &consumed, sizeof(consumed));
            CHECK_EQ(consumed, 68u);
            uint32_t received = 0;
            readGuest(instance, base + 0x100, &received, sizeof(received));
            CHECK_EQ(received, transaction_reply);
            readGuest(instance, base + 0x300, &received, sizeof(received));
            CHECK_EQ(received, transaction_complete);
            uint32_t code_value = 0;
            readGuest(instance, base + 0x114, &code_value, sizeof(code_value));
            CHECK_EQ(code_value, 0x1234u);
            checkBinderPolling(instance, syscall_fn, fd, base + 0x500, callGuest(instance, errno_fn, {}));

            // A second looper issues BC_ENTER_LOOPER without consuming work,
            // then ppolls this descriptor. Its caller stays on a different TID.
            constexpr uint32_t poll_looper[] = {
                0xaa0003e9, 0xaa0003e2, 0xf9401920, // x9 = request, x2 = request, x0 = fd
                0xd28c4021, 0xf2b80601, 0xd28003a8, 0xd4000001, // BINDER_WRITE_READ
                0xb5000100, // cbnz x0, ret
                0x91010120, 0xd2800021, 0x91012122, // pollfd, 1, timespec
                0xd2800003, 0xd2800004, 0xd2800928, 0xd4000001, // ppoll
                0xd65f03c0
            }; // Encodings checked with llvm-mc for AArch64.
            const uint64_t poll_entry = code + 0x280;
            const uint64_t args[] = {sizeof(enter_looper), 0, base + 0xc0, 0, 0, 0, fd, 0,
                                     fd | (uint64_t{5} << 32), 2, 0};
            CHECK_RESULT(instance.writeMemory(GuestVA{poll_entry}, poll_looper, sizeof(poll_looper)));
            CHECK_RESULT(instance.writeMemory(GuestVA{base}, args, sizeof(args)));
            std::atomic<bool> polling{false}, blocked{false};
            auto poll_hook = instance.addAddressHook(GuestVA{poll_entry + 14 * sizeof(uint32_t)},
                [&](observer::HookContext &) { polling.store(true); });
            CHECK_RESULT(poll_hook);
            const auto subscription = instance.addThreadListener([&](const observer::ThreadEvent& event) {
                if (polling.load() && event.kind == observer::ThreadEventKind::Blocked && event.tid != kTid)
                    blocked.store(true);
            });
            CHECK_EQ(callGuest(instance, pthread_create, {pthread_slot, 0, poll_entry, base}), 0u);
            readGuest(instance, pthread_slot, &child, sizeof(child));
            const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (!blocked.load() && std::chrono::steady_clock::now() < limit)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            CHECK(blocked.load());
            CHECK_RESULT(instance.writeMemory(GuestVA{base + 0x280}, send, sizeof(send)));
            CHECK_EQ(callGuest(instance, syscall_fn, {ioctl_number, fd, binder_write_read, base + 0x280}), 0u);
            CHECK_EQ(callGuest(instance, pthread_join, {child, return_value}), 0u);
            readGuest(instance, return_value, &joined_return, sizeof(joined_return));
            CHECK_EQ(joined_return, 1u);
            uint16_t events = 0;
            readGuest(instance, base + 70, &events, sizeof(events));
            CHECK_EQ(events, 1u);
            instance.removeThreadListener(subscription);
            if (poll_hook.ok()) instance.removeAddressHook(poll_hook.value());
            CHECK_EQ(callGuest(instance, close_fn, { fd }), 0);
        }
    }

    // Observe an actual parked ppoll before closing its last writer.
    // A two-second deadline is only a guard; successful close/dup3 wakes
    // must complete well before it, including registration ownership.
    auto pipe_page = instance.mapMemory(kDataPageSize, PermReadWrite, "pipe-wait-data");
    CHECK_RESULT(pipe_page);
    if (pipe_page.ok()) {
        constexpr uint32_t poll_worker[] = {
            0xAA0003E2, // mov x2, x0
            0xD2800021, // mov x1, #1
            0x91002042, // add x2, x2, #8 (timespec follows pollfd)
            0xAA1F03E3, // mov x3, xzr
            0xAA1F03E4, // mov x4, xzr
            0xD2800928, // mov x8, #73 (ppoll)
            0xD4000001, // svc #0
            0xD65F03C0, // ret
        }; // Encodings checked with llvm-mc for AArch64.
        struct PollFd { int32_t fd; uint16_t events; uint16_t revents; };
        static_assert(sizeof(PollFd) == 8);
        const uint64_t base = pipe_page.value().value();
        const uint64_t worker = code + 0x300;
        CHECK_RESULT(instance.writeMemory(GuestVA{ worker }, poll_worker, sizeof(poll_worker)));
        const GuestVA dup3_fn = lookup("dup3");
        const char null_path[] = "/dev/null";
        CHECK_RESULT(instance.writeMemory(GuestVA{ base + 0x100 }, null_path, sizeof(null_path)));
        for (bool replace_writer : { false, true }) {
            CHECK_EQ(callGuest(instance, syscall_fn, { 59, base + 0x80, 0 }), 0u);
            int32_t fds[2] = { -1, -1 };
            readGuest(instance, base + 0x80, fds, sizeof(fds));
            CHECK(fds[0] >= 3 && fds[1] >= 3);
            if (fds[0] < 3 || fds[1] < 3) { continue; }
            const uint64_t read_fd = static_cast<uint64_t>(fds[0]);
            const uint64_t write_fd = static_cast<uint64_t>(fds[1]);
            const PollFd poll_fd{ fds[0], 1, 0 };
            const int64_t timeout[2] = { 2, 0 };
            CHECK_RESULT(instance.writeMemory(GuestVA{ base }, &poll_fd, sizeof(poll_fd)));
            CHECK_RESULT(instance.writeMemory(GuestVA{ base + 8 }, timeout, sizeof(timeout)));
            std::atomic<bool> entered{false};
            std::atomic<bool> parked{false};
            std::atomic<uint32_t> waiter_tid{0};
            std::atomic<bool> activity_woke{false};
            std::atomic<bool> poll_returned{false};
            auto hook = instance.addAddressHook(GuestVA{ worker + 6 * sizeof(uint32_t) },
                [&](observer::HookContext &) { entered.store(true); });
            CHECK_RESULT(hook);
            auto returned_hook = instance.addAddressHook(GuestVA{ worker + 7 * sizeof(uint32_t) },
                [&](observer::HookContext &) { poll_returned.store(true); });
            CHECK_RESULT(returned_hook);
            const uint32_t listener = instance.addThreadListener([&](const observer::ThreadEvent &event) {
                if (event.kind == observer::ThreadEventKind::Blocked && event.tid != kTid && entered.load()) {
                    uint32_t unset = 0;
                    if (waiter_tid.compare_exchange_strong(unset, event.tid)) {
                        parked.store(true);
                    }
                }
                // wakeThread publishes Runnable; deadline completion does
                // not. Ignore later pthread cleanup after ppoll returns.
                if (event.kind == observer::ThreadEventKind::Runnable &&
                    event.tid == waiter_tid.load() && !poll_returned.load()) {
                    activity_woke.store(true);
                }
            });
            const uint64_t zero = 0;
            CHECK_RESULT(instance.writeMemory(GuestVA{ pthread_slot }, &zero, sizeof(zero)));
            CHECK_EQ(callGuest(instance, pthread_create, { pthread_slot, 0, worker, base }), 0u);
            uint64_t child = 0;
            readGuest(instance, pthread_slot, &child, sizeof(child));
            CHECK(child != 0);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (!parked.load() && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            CHECK(parked.load());
            CHECK(waiter_tid.load() != 0);
            CHECK(!activity_woke.load());
            const auto closed_at = std::chrono::steady_clock::now();
            uint64_t replacement = 0;
            if (replace_writer) {
                replacement = callGuest(instance, open_fn, { base + 0x100, 2, 0 });
                CHECK(replacement >= 3 && replacement != UINT64_MAX);
                CHECK_EQ(callGuest(instance, dup3_fn, { replacement, write_fd, 0 }), write_fd);
            } else {
                CHECK_EQ(callGuest(instance, close_fn, { write_fd }), 0u);
            }
            if (child != 0) {
                CHECK_EQ(callGuest(instance, pthread_join, { child, return_value }), 0u);
                readGuest(instance, return_value, &joined_return, sizeof(joined_return));
                CHECK_EQ(joined_return, 1u);
            }
            const auto elapsed = std::chrono::steady_clock::now() - closed_at;
            CHECK(activity_woke.load());
            CHECK(poll_returned.load());
            CHECK(elapsed < std::chrono::milliseconds(800));
            PollFd observed{};
            readGuest(instance, base, &observed, sizeof(observed));
            CHECK_EQ(observed.revents, 0x10u);
            CHECK_EQ(callGuest(instance, read_fn, { read_fd, base + 0x40, 1 }), 0u);
            instance.removeThreadListener(listener);
            if (hook.ok()) { instance.removeAddressHook(hook.value()); }
            if (returned_hook.ok()) { instance.removeAddressHook(returned_hook.value()); }
            CHECK_EQ(callGuest(instance, close_fn, { read_fd }), 0u);
            if (replace_writer) {
                CHECK_EQ(callGuest(instance, close_fn, { write_fd }), 0u);
                if (replacement >= 3 && replacement != UINT64_MAX) {
                    CHECK_EQ(callGuest(instance, close_fn, { replacement }), 0u);
                }
            }
            std::printf("  pipe ppoll %s wake after %lld ms\n", replace_writer ? "dup3" : "close",
                static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()));
        }
    }

    // Load the Android logging library including its constructors.
    const auto log = instance.loadLibrary(std::string(DUCKEMU_ROM_LIB64) + "/liblog.so");
    CHECK_RESULT(log);
    if (log.ok()) {
        const auto write = instance.lookupSymbol(log.value(), "__android_log_write");
        CHECK_RESULT(write);
        if (write.ok()) { CHECK(write.value().value() != 0); }
        if (write.ok() && write.value().value() != 0) {
            // AOSP __android_log_buf_write returns 1 even if LogdWrite fails.
            // Verify the actual datagram emitted by the guest library.
            constexpr uint8_t warning = 5; // ANDROID_LOG_WARN
            constexpr char tag[] = "DuckDroid";
            constexpr char message[] = "guest write";
            const auto body = data + sizeof(tag);
            CHECK_RESULT(instance.writeMemory(GuestVA{ data }, tag, sizeof(tag)));
            CHECK_RESULT(instance.writeMemory(GuestVA{ body }, message, sizeof(message)));
            CHECK_EQ(callGuest(instance, write.value(), { warning, data, body }), 1);
            const auto record = instance.vfs().androidLog().latest();
            CHECK(record.has_value());
            if (record) {
                CHECK_EQ(record->pid, kPid);
                CHECK_EQ(record->uid, config.device.uid);
                CHECK_EQ(record->tid, kTid);
                CHECK_EQ(record->id, 0); // LOG_ID_MAIN
                std::vector<uint8_t> expected(1 + sizeof(tag) + sizeof(message));
                expected[0] = warning;
                auto next = std::copy_n(tag, sizeof(tag), expected.begin() + 1);
                std::copy_n(message, sizeof(message), next);
                CHECK(record->payload == expected);
            }
        }
    }

    const auto dlsym = instance.lookupSymbol("dlsym");
    const GuestVA strlen_resolver = lookup("strlen");
    CHECK_RESULT(dlsym);
    if (dlsym.ok() && strlen_resolver.value() != 0) {
        const char name[] = "strlen";
        CHECK_RESULT(instance.writeMemory(GuestVA{ data }, name, sizeof(name)));
        const uint64_t strlen_address = callGuest(instance, dlsym.value(), { handle, data });
        CHECK(strlen_address != 0);
        CHECK(strlen_address != strlen_resolver.value());
        CHECK_EQ(callGuest(instance, dlsym.value(), { 0, data }), strlen_address);
        if (strlen_address != 0 && strlen_address != strlen_resolver.value()) {
            CHECK_EQ(callGuest(instance, GuestVA{ strlen_address }, { data }), sizeof(name) - 1);
        }
    }

    return test::finish("04c_bionic");
}
