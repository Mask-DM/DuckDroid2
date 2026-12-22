// SPDX-License-Identifier: GPL-2.0-only
// The single guest CPU must progress through cooperative and atomic waits.
// Each call has a 2 s budget and returns through the normal return trap.
// Threaded calls join their child before reusing the same memory and entry.

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/threads/execution_mutex.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/blob_loader.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

constexpr uint64_t kNestedLoopIterations = 16384;

struct SharedWords {
    uint32_t ready;
    uint32_t release;
    uint32_t payload;
    uint32_t done;
    uint32_t child_tid;
};
static_assert(sizeof(SharedWords) == 20);

struct FaultWords {
    SharedWords shared;
    uint32_t padding;
    uint64_t fault_pc;
    uint64_t fault_tid;
};
static_assert(offsetof(FaultWords, fault_pc) == 24);
static_assert(offsetof(FaultWords, fault_tid) == 32);

// Wait until each contender is actually queued. Starting a host thread
// alone does not establish its position relative to the current owner.
void checkExecutionOrder() {
    threads::ExecutionMutex cpu;
    std::vector<int> order;
    auto takeTurn = [&](int id) {
        std::lock_guard lock(cpu);
        order.push_back(id);
    };
    auto awaitQueue = [&](uint64_t count) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (cpu.waiting() < count && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
        }
        CHECK_EQ(cpu.waiting(), count);
    };

    std::unique_lock owner(cpu);
    std::thread first(takeTurn, 1);
    awaitQueue(1);
    std::thread second(takeTurn, 2);
    awaitQueue(2);
    // A nested host callback must never queue behind its own contenders.
    takeTurn(0);
    CHECK_EQ(cpu.waiting(), 2u);
    owner.unlock();
    takeTurn(3);
    first.join();
    second.join();
    CHECK((order == std::vector<int>{0, 1, 2, 3}));
    CHECK_EQ(cpu.waiting(), 0u);
}

void runWorkerFault(bool idle) {
    RuntimeConfig config;
    config.default_timeout_us = 500 * 1000;
    auto instance = RuntimeInstance::create(config);
    auto blob = test::loadBlob("09_yield.bin");
    CHECK_RESULT(instance); CHECK_RESULT(blob);
    if (!instance.ok() || !blob.ok()) { return; }
    auto code = instance.value()->mapMemory(blob.value().size(), PermRead | PermExec, "worker-fault-code");
    auto data = instance.value()->mapMemory(0x1000, PermReadWrite, "worker-fault-data");
    auto stack = instance.value()->mapMemory(0x4000, PermReadWrite, "worker-fault-stack");
    CHECK_RESULT(code); CHECK_RESULT(data); CHECK_RESULT(stack);
    if (!code.ok() || !data.ok() || !stack.ok()) { return; }
    CHECK_RESULT(instance.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));

    std::atomic<bool> main_blocked{false};
    std::atomic<bool> worker_exited{false};
    instance.value()->addThreadListener([&](const observer::ThreadEvent& event) {
        if (event.kind == observer::ThreadEventKind::Blocked && event.tid == config.tid && !idle) {
            main_blocked.store(true, std::memory_order_release);
            const uint32_t release = 1;
            CHECK_RESULT(instance.value()->writeMemory(data.value() + 4, &release, sizeof(release)));
        }
        if (event.kind == observer::ThreadEventKind::Exited && event.tid != config.tid) {
            worker_exited.store(true, std::memory_order_release);
        }
    });

    const auto started = std::chrono::steady_clock::now();
    auto call = instance.value()->callFunction(code.value(),
        {data.value().value(), (stack.value() + 0x4000).value(), idle ? 6ULL : 5ULL});
    if (idle) {
        CHECK_RESULT(call);
        if (call.ok()) { CHECK_EQ(call.value().return_value, 0x1234); }
        const uint32_t release = 1;
        CHECK_RESULT(instance.value()->writeMemory(data.value() + 4, &release, sizeof(release)));
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!worker_exited.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
        }
        CHECK(worker_exited.load(std::memory_order_acquire));
        CHECK(!instance.value()->takesCalls());
        call = instance.value()->callFunction(code.value(), {data.value().value(), 0, 7});
    } else {
        CHECK(main_blocked.load(std::memory_order_acquire));
    }

    const auto fault = instance.value()->executionFault();
    CHECK(fault.has_value());
    FaultWords words{};
    CHECK_RESULT(instance.value()->readMemory(data.value(), &words, sizeof(words)));
    std::printf("  worker-fault-%s: %s, %.3f ms, tid=%llu pc=0x%llx post_fault=%u\n",
        idle ? "idle" : "blocked", call.ok() ? "returned" : call.error().message.c_str(),
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count(),
        static_cast<unsigned long long>(words.fault_tid), static_cast<unsigned long long>(words.fault_pc),
        words.shared.done);
    CHECK(!call.ok());
    if (!call.ok()) {
        CHECK(call.error().code == ErrorCode::EmulationFault);
        CHECK(call.error().message.find("tid=" + std::to_string(words.fault_tid)) != std::string::npos);
        char pc[40];
        std::snprintf(pc, sizeof(pc), "pc=0x%llx", static_cast<unsigned long long>(words.fault_pc));
        CHECK(call.error().message.find(pc) != std::string::npos);
    }
    if (fault) {
        CHECK_EQ(fault->tid, words.fault_tid);
        CHECK_EQ(fault->pc, words.fault_pc);
        CHECK_EQ(fault->address, 0x18);
        CHECK_EQ(fault->size, 8);
        CHECK(fault->mapping == MappingStatus::Unmapped);
        CHECK(!fault->runtime_perms && !fault->backend_perms);
    }
    CHECK_EQ(words.shared.done, 0);
    CHECK(words.fault_tid != config.tid); CHECK(words.fault_pc >= code.value().value());
    CHECK(!instance.value()->takesCalls());
    auto again = instance.value()->callFunction(code.value(), {data.value().value(), 0, 7});
    CHECK(!again.ok());
    if (!again.ok()) { CHECK(again.error().code == ErrorCode::InvalidArgument); }
    const auto saved = instance.value()->executionFault();
    CHECK(saved && fault && saved->tid == fault->tid && saved->pc == fault->pc);
    // Join every host thread while the listener's captured state is still alive.
    instance.value().reset();
}

void checkEngines(RuntimeInstance& guest, uint64_t expected) {
    const auto usage = guest.memoryUsage();
    CHECK_RESULT(usage);
    if (usage.ok()) { CHECK_EQ(usage.value().engine_count, expected); }
}

void checkSingleThread(RuntimeInstance& guest) {
    checkEngines(guest, 1);
    auto& files = guest.vfs();
    auto fd = files.open(0, "/proc/self/status", 0);
    CHECK_RESULT(fd);
    if (!fd.ok()) { return; }
    char buffer[2048]{};
    auto count = files.find(fd.value())->read(buffer, sizeof(buffer) - 1);
    CHECK_RESULT(count);
    CHECK_RESULT(files.close(fd.value()));
    CHECK(std::string_view(buffer).find("Threads:\t1\n") != std::string_view::npos);
}

// The parent is waiting for CHILD_CLEARTID. Hold its child in the exit
// listener until the watchdog stops the instance, then let destruction
// finish the outstanding join. No callback may outlive the captured state.
void stopDuringExit(std::unique_ptr<RuntimeInstance>& instance, GuestVA code,
                    GuestVA data, GuestVA stack) {
    std::atomic<bool> entered{false};
    std::atomic<bool> release{false};
    std::atomic<bool> finished{false};
    instance->addThreadListener([&](const observer::ThreadEvent& event) {
        if (event.kind != observer::ThreadEventKind::Exited) { return; }
        entered = true;
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!release && std::chrono::steady_clock::now() < limit) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        finished = true;
    });
    auto call = instance->callFunction(code, {data.value(), (stack + 0x4000).value(), 0});
    CHECK(!call.ok() && call.error().code == ErrorCode::Timeout);
    CHECK(entered && !finished);
    release = true;
    instance.reset();
    CHECK(finished);
}

void runCase(const char* name, uint64_t mode, unsigned repetitions, bool stop_on_exit = false) {
    std::atomic<bool> exiting{false};
    std::atomic<unsigned> created{0};
    std::atomic<bool> overlapped{false};
    RuntimeConfig config;
    config.default_timeout_us = stop_on_exit ? 250'000 : 2'000'000;
    if (mode == 0 && !stop_on_exit) {
        config.record_memory_access = true;
        config.diagnostic_capacity = 2;
    }

    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) {
        return;
    }
    auto blob = test::loadBlob("09_yield.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) {
        return;
    }

    auto code = instance.value()->mapMemory(blob.value().size(),
                                            PermRead | PermExec, "yield-blob");
    auto data = instance.value()->mapMemory(0x1000, PermRead | PermWrite, "yield-data");
    auto stack = instance.value()->mapMemory(mode == 8 ? 0x8000 : 0x4000, PermReadWrite, "yield-stack");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    CHECK_RESULT(stack);
    if (!code.ok() || !data.ok() || !stack.ok()) {
        return;
    }
    auto written = instance.value()->writeMemory(code.value(), blob.value().data(),
                                                 blob.value().size());
    CHECK_RESULT(written);
    if (!written.ok()) {
        return;
    }

    if (stop_on_exit) {
        stopDuringExit(instance.value(), code.value(), data.value(), stack.value());
        return;
    }

    if (mode >= 10 && mode <= 12) {
        const char* op = mode == 10 ? "futex" : "ppoll";
        std::vector<observer::SvcEvent> events;
        auto& guest = *instance.value();
        auto id = guest.addSvcListener([&](const observer::SvcEvent& event) { events.push_back(event); });
        auto stub = guest.registerHostFunction("nested_wait", [&](HostCallArgs& args) -> int64_t {
            auto nested = args.call_guest(GuestVA{args.x[0]}, {args.x[1], args.x[2]});
            if (mode == 12) {
                CHECK(!nested.ok());
                if (!nested.ok()) CHECK(nested.error().code == ErrorCode::Unsupported);
                return 0x1357;
            }
            CHECK_RESULT(nested);
            if (!nested.ok()) return -1;
            CHECK_EQ(nested.value(), 0x2468);
            return nested.value() + 1;
        });
        CHECK_RESULT(stub);
        if (!stub.ok()) return;
        auto call = guest.callFunction(code.value(), {data.value().value(), stub.value().value(), mode});
        guest.removeSvcListener(id);
        CHECK_RESULT(call);
        if (!call.ok()) return;
        SharedWords words{};
        CHECK_RESULT(guest.readMemory(data.value(), &words, sizeof(words)));
        std::printf("  %s: outer=0x%llx inner=0x%x syscall=%d events=%zu\n", name,
                    static_cast<unsigned long long>(call.value().return_value),
                    words.done, static_cast<int32_t>(words.payload), events.size());
        CHECK_EQ(call.value().return_value, mode == 12 ? 0x1357 : 0x2469);
        CHECK_EQ(words.done, mode == 12 ? 0 : 0x2468);
        CHECK_EQ(events.size(), mode == 10 ? 3 : 2);
        if (!events.empty()) CHECK(events.back().name == "nested_wait");
        if (mode != 12) {
            CHECK_EQ(static_cast<int32_t>(words.payload), -35); // EDEADLK
            if (mode == 10) CHECK_EQ(static_cast<int32_t>(words.release), -11); // EAGAIN
            if (events.size() >= 2) {
                const auto& blocked = events[events.size() - 2];
                CHECK(blocked.name == op);
                CHECK(blocked.support == observer::SvcSupport::Degraded);
                CHECK_EQ(static_cast<int64_t>(blocked.result), -35);
            }
        }
        CHECK(guest.takesCalls());
        return;
    }

    if (mode == 8) {
        // Hold the first Exited event until the next clone has registered.
        // Bounded waits keep the listener independent of the execution lock.
        auto& guest = *instance.value();
        guest.addThreadListener([&](const observer::ThreadEvent& event) {
            if (event.tid == config.tid) { return; }
            if (event.kind == observer::ThreadEventKind::Created) { ++created; }
            if (event.kind == observer::ThreadEventKind::Exited && !exiting.exchange(true)) {
                const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (created < 2 && std::chrono::steady_clock::now() < limit) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                overlapped = created == 2;
            }
        });
        const uint64_t base = data.value().value();
        const uint64_t top = stack.value().value() + 0x4000;
        constexpr size_t slot = (sizeof(SharedWords) + 7) & ~size_t{7};
        auto first = guest.callFunction(code.value(), {base, top, 8});
        CHECK_RESULT(first);
        if (!first.ok()) { return; }
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!exiting && std::chrono::steady_clock::now() < limit) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(exiting);
        checkEngines(guest, 2); // Exited is visible, cleanup is still in progress.
        auto second = guest.callFunction(code.value(), {base + slot, top + 0x4000, 0});
        CHECK_RESULT(second);
        auto joined = guest.callFunction(code.value(), {base, top, 9});
        CHECK_RESULT(joined);
        if (joined.ok()) { CHECK_EQ(joined.value().return_value, 0x1234); }
        CHECK(overlapped);
        checkSingleThread(guest);
        return;
    }

    unsigned nested_calls = 0;
    uint64_t thunk_address = 0;
    if (mode == 4) {
        auto thunk = instance.value()->registerHostFunction(
            "nested_yield_loop", [&](HostCallArgs& args) -> int64_t {
                ++nested_calls;
                CHECK(static_cast<bool>(args.call_guest));
                if (!args.call_guest) {
                    return -1;
                }
                // This custom host callback handles a failed write to the
                // read-only code page and retries with the actual data page.
                auto denied = args.call_guest(GuestVA{ args.x[0] }, { code.value().value(), 1 });
                CHECK(!denied.ok());
                if (!denied.ok()) CHECK_EQ(denied.error().code, ErrorCode::EmulationFault);
                auto nested = args.call_guest(GuestVA{ args.x[0] },
                                               { args.x[1], args.x[2] });
                CHECK_RESULT(nested);
                if (!nested.ok()) {
                    return -1;
                }
                CHECK_EQ(nested.value(), 2 * kNestedLoopIterations);
                return static_cast<int64_t>(nested.value() + 1);
            });
        CHECK_RESULT(thunk);
        if (!thunk.ok()) {
            return;
        }
        thunk_address = thunk.value().value();
    }

    for (unsigned iteration = 0; iteration < repetitions; ++iteration) {
        const std::array<uint64_t, 8> args = {
            data.value().value(),
            mode == 4 ? thunk_address : (stack.value() + 0x4000).value(),
            mode,
            kNestedLoopIterations,
        };
        const auto started = std::chrono::steady_clock::now();
        auto call = instance.value()->callFunction(code.value(), args);
        const auto elapsed = std::chrono::steady_clock::now() - started;
        SharedWords words{};
        auto read = instance.value()->readMemory(data.value(), &words, sizeof(words));
        CHECK_RESULT(read);
        std::printf("  %s[%u]: %s, %.3f ms, ready=%u release=%u "
                    "payload=0x%x done=%u child_tid=%u\n",
                    name, iteration, call.ok() ? "returned" : call.error().message.c_str(),
                    std::chrono::duration<double, std::milli>(elapsed).count(),
                    words.ready, words.release, words.payload, words.done, words.child_tid);
        CHECK_RESULT(call);
        if (!call.ok()) {
            return;
        }
        CHECK(!call.value().exit_code.has_value());
        if (mode >= 13 && mode <= 16) {
            const bool switched = mode != 16;
            uint32_t state[2] = {}, word = 0;
            CHECK_RESULT(instance.value()->readMemory(data.value() + 24, state, sizeof(state)));
            CHECK_RESULT(instance.value()->readMemory(data.value() + 128, &word, sizeof(word)));
            CHECK_EQ(state[0], 5u);
            CHECK_EQ(state[1], switched ? 1u : 0u);
            CHECK_EQ(word, switched ? 5u : 9u);
            if (!switched) {
                CHECK_EQ(call.value().return_value, 0u);
                checkSingleThread(*instance.value());
                continue;
            }
        }
        if (mode == 4) {
            CHECK_EQ(call.value().return_value, 2 * kNestedLoopIterations + 1);
            CHECK_EQ(words.payload, kNestedLoopIterations);
            CHECK_EQ(words.done, 2 * kNestedLoopIterations);
            CHECK_EQ(nested_calls, iteration + 1);
            uint32_t status[2] = {}, word = 0;
            CHECK_RESULT(instance.value()->readMemory(data.value() + 24, status, sizeof(status)));
            CHECK_RESULT(instance.value()->readMemory(data.value() + 128, &word, sizeof(word)));
            CHECK_EQ(status[0], 1u); // Restoring the caller must not revive the reservation.
            CHECK_EQ(status[1], 1u); // The nested guest cannot inherit the reservation.
            CHECK_EQ(word, 5u);
            CHECK(!instance.value()->executionFault());
        } else {
            CHECK_EQ(call.value().return_value, 0x1234);
            CHECK_EQ(words.payload, 0x1234);
            CHECK_EQ(words.done, 1);
        }
        CHECK_EQ(words.child_tid, 0);
        CHECK_EQ(words.ready, mode >= 2 ? 1 : 0);
        CHECK_EQ(words.release, mode >= 2 ? 1 : 0);
        CHECK(instance.value()->takesCalls());
        checkSingleThread(*instance.value());
    }
    if (config.record_memory_access) {
        // Each child writes the payload and completion flag. One retired
        // ring survives across joins. Overflow is counted, including that
        // of the producer rings, and draining does not reset the count.
        auto& guest = *instance.value();
        const auto dropped = guest.droppedDiagnostics();
        CHECK(dropped >= (repetitions - 1) * config.diagnostic_capacity);
        std::vector<observer::DiagnosticEvent> events;
        const auto drained = guest.drainDiagnostics(events);
        CHECK_EQ(drained, events.size());
        size_t child_events = 0;
        for (const auto& event : events) {
            if (event.tid == config.tid) { continue; }
            CHECK_EQ(event.tid, config.tid + 1);
            CHECK(event.kind == observer::DiagnosticKind::MemoryWrite);
            CHECK_EQ(event.address, data.value().value() + (child_events == 0 ? 8 : 12));
            CHECK_EQ(event.value, child_events == 0 ? 0x1234 : 1);
            ++child_events;
        }
        CHECK_EQ(child_events, config.diagnostic_capacity);
        CHECK_EQ(guest.drainDiagnostics(events), 0);
        CHECK_EQ(guest.droppedDiagnostics(), dropped);
    }
}

} // namespace

int main() {
    checkExecutionOrder();
    runCase("sched-yield", 0, 3);
    runCase("stop-during-exit", 0, 1, true);
    runCase("parent-atomic-spin", 1, 1);
    runCase("child-atomic-spin", 2, 1);
    // The first call warms the translated code; later calls must retain the
    // same completion semantics when every handshake wait is a pure spin.
    runCase("two-way-atomic-spin-warm", 3, 3);
    runCase("exclusive-switch", 13, 3);
    runCase("exclusive-same-value", 14, 3);
    runCase("exclusive-restore-value", 15, 3);
    runCase("exclusive-same-thread", 16, 3);
    // Both nested loops exceed 4096 blocks, with sched_yield between them.
    runCase("nested-host-yield-loop", 4, 3);
    runCase("nested-futex", 10, 1);
    runCase("nested-ppoll", 11, 1);
    runCase("nested-unknown", 12, 1);
    runCase("overlapping-exit", 8, 1);
    runWorkerFault(false);
    runWorkerFault(true);
    return test::finish("09_sched_yield");
}
