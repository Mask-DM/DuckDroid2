// SPDX-License-Identifier: GPL-2.0-only
// Real process-directed SIGCHLD delivery, including its failure boundaries.
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/observer/semantic/module_event.hpp"
#include "runtime/observer/trace/svc_trace.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/blob_loader.hpp"
#include "support/test_harness.hpp"
#include "support/trace_path.hpp"
#include "fixtures/so/thread_fork_fixture.h"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

struct SignalOutput {
    uint64_t handler_iterations;
    uint64_t context_restored;
    uint64_t handler_entered;
};
static_assert(sizeof(SignalOutput) == 24);

Result<std::vector<observer::SvcEvent>> readTrace(const std::string& path) {
    std::ifstream input(path);
    if (!input) {
        return Error{ ErrorCode::NotFound, "cannot read " + path };
    }
    std::vector<observer::SvcEvent> records;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty()) {
            auto record = observer::parseSvcTraceLine(line);
            if (!record.has_value()) {
                return Error{ ErrorCode::Internal, "unparseable trace line: " + line };
            }
            records.push_back(std::move(record).value());
        }
    }
    return records;
}

void checkSignals(uint64_t mode) {
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) {
        return;
    }
    RuntimeConfig config;
    config.parent_pid = 1;
    config.default_timeout_us = mode == 7 ? 250000 : 5000000;
    const bool double_exec = mode >= 19 && mode <= 21;
    const bool traced_exec = mode == 4 || mode == 5 || double_exec;
    if (traced_exec) {
        config.filesystem_roots = { DUCKEMU_BLOB_DIR };
    }
    config.trace_path = test::tracePath("10f_process_signals_" + std::to_string(mode) + ".log");
    std::remove(config.trace_path.c_str());
    if (double_exec) {
        config.monitor = observer::RunMonitor::create(DUCKEMU_TRACE_DIR);
        CHECK(config.monitor != nullptr);
    }
    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) {
        return;
    }
    auto code = instance.value()->mapMemory(blob.value().size(), PermRead | PermExec, "process-signals");
    CHECK_RESULT(code);
    if (!code.ok()) {
        return;
    }
    CHECK_RESULT(instance.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    GuestVA output;
    if (mode >= 6 && !traced_exec) {
        auto mapped = instance.value()->mapMemory(0x1000, PermRead | PermWrite, "signal-output");
        CHECK_RESULT(mapped);
        if (!mapped.ok()) {
            return;
        }
        output = mapped.value();
    }
    const auto started = std::chrono::steady_clock::now();
    auto call = instance.value()->callFunction(code.value(), { mode, output.value() });
    const auto elapsed = std::chrono::steady_clock::now() - started;
    if (mode >= 6 && !traced_exec) {
        SignalOutput result{};
        auto read = instance.value()->readMemory(output, &result, sizeof(result));
        CHECK_RESULT(read);
        CHECK_EQ(result.handler_entered, 1);
        std::printf("  signal-handler[%llu]: iterations=%llu context_restored=%llu %.3f ms\n",
                    static_cast<unsigned long long>(mode),
                    static_cast<unsigned long long>(result.handler_iterations),
                    static_cast<unsigned long long>(result.context_restored),
                    std::chrono::duration<double, std::milli>(elapsed).count());
        if (mode == 7) {
            CHECK(!call.ok());
            if (!call.ok()) {
                CHECK(call.error().code == ErrorCode::Timeout);
            }
            CHECK_EQ(result.handler_iterations, 0);
            CHECK_EQ(result.context_restored, 0);
            CHECK(elapsed < std::chrono::seconds(3));
            CHECK(!instance.value()->takesCalls());
            auto again = instance.value()->callFunction(code.value(), { mode, output.value() });
            CHECK(!again.ok());
            if (!again.ok()) {
                CHECK(again.error().code == ErrorCode::InvalidArgument);
            }
            return;
        }
        CHECK_EQ(result.handler_iterations, 16384);
        CHECK_EQ(result.context_restored, 1);
        if (mode == 16) {
            int64_t rejected = 0;
            CHECK_RESULT(instance.value()->readMemory(GuestVA{output.value() + 24}, &rejected, sizeof(rejected)));
            CHECK_EQ(rejected, -38);
        }
        if (mode == 17 || mode == 18) {
            std::array<uint64_t, 6> delivery{}; // active mask, restored mask, kernel sigaction
            CHECK_RESULT(instance.value()->readMemory(output + 32, delivery.data(), sizeof(delivery)));
            constexpr uint64_t hup = 1, usr1 = 1U << 9, usr2 = 1U << 11, child = 1U << 16;
            CHECK_EQ(delivery[0], hup | usr2 | (mode == 17 ? child : 0));
            CHECK_EQ(delivery[1], usr1 | child);
            CHECK(mode == 17 ? delivery[2] > 1 : delivery[2] == 0);
            CHECK_EQ(delivery[3], mode == 17 ? 0 : 0xc0000000U);
            CHECK_EQ(delivery[5], usr2);
        }
    }
    if (mode == 1) {
        CHECK(!call.ok());
        if (!call.ok()) {
            CHECK(call.error().code == ErrorCode::EmulationFault);
        }
    } else {
        CHECK_RESULT(call);
        if (call.ok()) {
            CHECK(call.value().exit_code.has_value() && call.value().exit_code.value() == 0);
        }
    }

    auto processes = instance.value()->processes();
    if (traced_exec) {
        CHECK_EQ(processes.size(), 1);
        if (processes.size() != 1) {
            return;
        }
        const auto& process = processes.front();
        const bool continued = mode != 4;
        CHECK(process.state == (continued ? "exited" : "stopped"));
        CHECK_EQ(process.status, continued ? 0x700 : 0x57f);
        CHECK(process.reaped == continued);
        const size_t image_count = double_exec ? 3 : 2;
        CHECK_EQ(process.trace_paths.size(), image_count);
        if (process.trace_paths.size() == image_count) {
            for (size_t i = 0; i + 1 < image_count; ++i) {
                auto image = readTrace(process.trace_paths[i]);
                CHECK_RESULT(image);
                if (image.ok()) {
                    CHECK_EQ(std::count_if(image.value().begin(), image.value().end(), [](const auto& event) {
                        return event.name == "execve" && event.result == 0;
                    }), 1);
                }
            }
            auto exec_trace = readTrace(process.trace_paths.back());
            CHECK_RESULT(exec_trace);
            if (exec_trace.ok()) {
                CHECK_EQ(std::count_if(exec_trace.value().begin(), exec_trace.value().end(), [](const auto& event) {
                    return event.name == "exit_group" && event.args[0] == 7;
                }), continued ? 1 : 0);
            }
        }
        if (config.monitor) {
            const auto path = test::tracePath(config.monitor->file());
            std::ifstream input(path);
            CHECK(input.is_open());
            std::vector<std::string> waits;
            std::string row;
            const auto parent = "\t" + std::to_string(config.pid) + "\t" + std::to_string(config.tid);
            const auto pid = "\t" + std::to_string(process.pid);
            const auto prefix = parent + "\tprocess\twait4\t";
            size_t leaders = 0, forks = 0, first_turns = 0;
            while (std::getline(input, row)) {
                // Each image starts with a main thread. The caller TID belongs to the fork row.
                if (row.find("\tthread\tcreated\t") != row.npos) {
                    ++leaders;
                    const auto identity = leaders == 1 ? parent : pid + pid;
                    CHECK(row.find("\t" + std::to_string(leaders) + identity +
                                   "\tthread\tcreated\tobserved\t0\t") != row.npos);
                }
                if (row.find("\tscheduler\texecution_wait_us\tfirst\t") != row.npos) {
                    // A PID can survive exec. Each new image starts a fresh host loop.
                    ++first_turns;
                    const auto identity = first_turns == 1 ? parent : pid + pid;
                    CHECK(row.find("\t" + std::to_string(first_turns) + identity +
                                   "\tscheduler\texecution_wait_us\tfirst\t") != row.npos);
                }
                if (row.find("\tprocess\tfork\t") != row.npos) {
                    ++forks;
                    CHECK(row.ends_with("\t1" + parent + "\tprocess\tfork\tcreated" + pid + "\t2"));
                }
                if (row.find("\tprocess\twait4\t") == row.npos) continue;
                const auto at = row.find(prefix);
                CHECK(at != row.npos);
                if (at != row.npos) waits.emplace_back(row.substr(at + prefix.size()));
            }
            CHECK_EQ(leaders, 1 + image_count);
            CHECK_EQ(first_turns, leaders);
            CHECK_EQ(forks, 1);
            const std::vector<std::string> expected{
                "stopped\t" + std::to_string(0x57f) + pid,
                "stopped\t" + std::to_string(mode == 20 ? 0x57f : 0x4057f) + pid,
                "reaped\t" + std::to_string(7 << 8) + pid,
            };
            CHECK(waits == expected);
            CHECK_EQ(std::remove(path.c_str()), 0);
        }
        return;
    }
    CHECK_EQ(processes.size(), mode == 3 ? 2 : 1);
    for (const auto& process : processes) {
        if (mode == 3 && process.pid == 10000) {
            CHECK(process.state == "running");
            continue;
        }
        CHECK(process.state == "exited");
        CHECK_EQ(process.status, 0);
        CHECK(!process.trace_paths.empty());
        if (!process.trace_paths.empty()) {
            auto child = readTrace(process.trace_paths[0]);
            CHECK_RESULT(child);
            if (child.ok()) {
                CHECK_EQ(std::count_if(child.value().begin(), child.value().end(), [](const auto& event) {
                    return event.name == "exit_group" && event.result == 0;
                }), 1);
            }
        }
    }

    auto trace = readTrace(config.trace_path);
    CHECK_RESULT(trace);
    if (!trace.ok()) {
        return;
    }
    size_t suspends = 0;
    size_t waits = 0;
    size_t yields = 0;
    size_t clones = 0;
    for (const auto& event : trace.value()) {
        if (event.name == "rt_sigsuspend") {
            ++suspends;
            CHECK_EQ(static_cast<int64_t>(event.result), -4);
        }
        waits += event.name == "wait4" ? 1 : 0;
        yields += event.name == "sched_yield" ? 1 : 0;
        clones += event.name == "clone" ? 1 : 0;
    }
    CHECK_EQ(suspends, mode == 1 || mode == 3 ? 0 : 1);
    CHECK_EQ(waits, mode == 2 ? 0 : 1);
    CHECK_EQ(yields, mode == 0 || mode == 2 ? 1 : 0);
    CHECK_EQ(clones, mode == 3 || mode == 16 ? 2 : 1);
}

void checkNestedExit() {
    RuntimeConfig config;
    config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };
    config.default_timeout_us = 5000000;
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) { return; }
    auto& guest = *created.value();
    auto dl = guest.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
    auto ev = guest.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libev.so");
    CHECK_RESULT(dl); CHECK_RESULT(ev);
    if (!dl.ok() || !ev.ok()) { return; }
    auto iterate = guest.lookupSymbol(dl.value(), "dl_iterate_phdr");
    auto callback = guest.lookupSymbol(ev.value(), "terminate_in_phdr");
    auto counter = guest.mapMemory(kGuestPageSize, PermReadWrite, "nested-exit-counter");
    CHECK_RESULT(iterate); CHECK_RESULT(callback); CHECK_RESULT(counter);
    if (!iterate.ok() || !callback.ok() || !counter.ok()) { return; }
    auto call = guest.callFunction(iterate.value(), {callback.value().value(), counter.value().value()});
    CHECK_RESULT(call);
    if (!call.ok()) { return; }
    CHECK_EQ(call.value().exit_code.value_or(-1), 137);
    CHECK_EQ(call.value().termination_signal, 9u);
    const auto& source = call.value().guest_signal_source;
    CHECK(source && source->syscall == GuestSignalSource::Syscall::Kill && !source->via_exec);
    CHECK(source && source->sender_tid == config.tid && source->target_pid == config.pid);
    uint32_t visits = 0;
    CHECK_RESULT(guest.readMemory(counter.value(), &visits, sizeof(visits)));
    CHECK_EQ(visits, 1u);
}

void checkAutoReap(bool ignore) {
    RuntimeConfig config;
    config.default_timeout_us = 5000000;
    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) return;
    auto& parent = *instance.value();
    auto lib = parent.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libev.so");
    CHECK_RESULT(lib);
    if (!lib.ok()) return;
    auto entry = parent.lookupSymbol(lib.value(), "child_autoreap_checks");
    CHECK_RESULT(entry);
    if (!entry.ok()) return;
    auto call = parent.callFunction(entry.value(), {ignore});
    CHECK_RESULT(call);
    if (!call.ok()) return;
    auto children = parent.processes();
    CHECK_EQ(children.size(), 1);
    if (children.size() == 1) {
        CHECK(children[0].reaped);
        CHECK_EQ(children[0].retained_images, 0u);
        CHECK_EQ(children[0].joinable_workers, 0u);
        CHECK_EQ(children[0].status, 17 << 8);
        CHECK_EQ(call.value().return_value, children[0].pid);
    }
}

enum class ChildExit : uint64_t { Normal, SelfKill, ParentKill, EarlyKill, ExecKill };

void checkChildExit(ChildExit mode) {
    const bool by_signal = mode != ChildExit::Normal;
    RuntimeConfig config;
    config.parent_pid = 1;
    config.default_timeout_us = 5000000;
    config.library_search_paths = { DUCKEMU_SO_DIR };
    config.filesystem_roots = { DUCKEMU_BLOB_DIR };
    constexpr const char* traces[] = {"10f_child_exit137.log", "10f_child_sigkill.log",
                                      "10f_parent_kill.log", "10f_early_kill.log", "10f_exec_kill.log"};
    config.trace_path = test::tracePath(traces[static_cast<size_t>(mode)]);
    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) { return; }
    auto library = instance.value()->loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libev.so");
    CHECK_RESULT(library);
    if (!library.ok()) { return; }
    auto entry = instance.value()->lookupSymbol(library.value(), "child_exit_checks");
    auto data = instance.value()->mapMemory(kGuestPageSize, PermReadWrite, "child-exit-report");
    CHECK_RESULT(entry); CHECK_RESULT(data);
    if (!entry.ok() || !data.ok()) { return; }
    auto call = instance.value()->callFunction(entry.value(), {static_cast<uint64_t>(mode), data.value().value()});
    CHECK_RESULT(call);
    if (!call.ok()) { return; }
    CHECK(!call.value().exit_code.has_value());
    CHECK(!call.value().termination_signal && !call.value().guest_signal_source);
    auto children = instance.value()->processes();
    CHECK_EQ(children.size(), 1);
    if (children.size() != 1) { return; }
    CHECK_EQ(call.value().return_value, children[0].pid);
    CHECK(children[0].state == "exited" && children[0].error.empty());
    CHECK(children[0].reaped);
    CHECK_EQ(children[0].retained_images, 0u);
    CHECK_EQ(children[0].joinable_workers, 0u);
    std::array<int32_t, 3> report{};
    CHECK_RESULT(instance.value()->readMemory(data.value(), report.data(), sizeof(report)));
    const auto [wait_status, code, status] = report;
    CHECK_EQ(wait_status, by_signal ? 9 : (137 << 8));
    CHECK_EQ(children[0].status, wait_status);
    CHECK_EQ(code, by_signal ? 2 : 1); // CLD_KILLED or CLD_EXITED
    CHECK_EQ(status, by_signal ? 9 : 137);
}

void checkForkSharedFile() {
    RuntimeConfig config;
    config.default_timeout_us = 5000000;
    config.trace_path = test::tracePath("10f_fork_shared_file.log");
    config.filesystem_roots = { DUCKEMU_BLOB_DIR };
    config.filesystem_write_root = DUCKEMU_TRACE_DIR;
    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) return;
    auto& parent = *instance.value();
    auto lib = parent.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
    CHECK_RESULT(lib);
    if (!lib.ok()) return;
    auto entry = parent.lookupSymbol(lib.value(), "shared_file_fork");
    CHECK_RESULT(entry);
    if (!entry.ok()) return;
    auto call = parent.callFunction(entry.value(), {kGuestPageSize});
    CHECK_RESULT(call);
    if (!call.ok()) return;
    CHECK(!call.value().exit_code.has_value());
    CHECK(!call.value().termination_signal && !call.value().guest_signal_source);
    CHECK_EQ(call.value().return_value, 0u);
    const auto children = parent.processes();
    CHECK_EQ(children.size(), 2u);
    size_t replacements = 0;
    for (const auto& child : children) {
        CHECK(child.reaped && child.error.empty());
        CHECK_EQ(child.status, 0);
        CHECK_EQ(child.retained_images, 0u);
        CHECK_EQ(child.joinable_workers, 0u);
        if (child.trace_paths.size() == 1) continue;
        CHECK_EQ(child.trace_paths.size(), 2u);
        if (child.trace_paths.size() != 2) continue;
        ++replacements;
        auto image = readTrace(child.trace_paths.back());
        CHECK_RESULT(image);
        if (image.ok()) {
            CHECK_EQ(std::count_if(image.value().begin(), image.value().end(), [](const auto& event) {
                return event.name == "write" && event.args[0] == 1 && event.result > 0;
            }), 2);
        }
    }
    CHECK_EQ(replacements, 1u);
}

void checkExecLinkerConfig() {
    namespace fs = std::filesystem;
    auto scratch = test::tracePath("10f-linker-XXXXXX");
    const char* directory = ::mkdtemp(scratch.data());
    CHECK(directory);
    if (!directory) return;
    const fs::path root(directory);
    const fs::path fixture(DUCKEMU_CTOR_DIR);
    fs::create_directories(root / "probe/bin");
    fs::create_directories(root / "probe/lib64");
    fs::copy_file(fixture / "entry", root / "probe/bin/entry");
    fs::create_symlink("probe/bin/entry", root / "entry");
    for (auto name : {"libctor_early.so", "libctor_late.so"})
        fs::copy_file(fixture / name, root / "probe/lib64" / name);
    fs::copy_file(fs::path(DUCKEMU_ROM_BOOTSTRAP) / "libdl.so", root / "probe/lib64/libdl.so");
    // Only the canonical exec path matches. The initial app_process64 must
    // keep its own search paths. Both DT_NEEDED and dlopen need this section.
    const auto policy = root / "ld.config.txt";
    std::ofstream(policy) << "dir.probe = /probe/bin\n[probe]\nnamespace.default.search.paths = /probe/lib64\n";
    for (bool configured : {false, true}) {
        RuntimeConfig config;
        config.filesystem_roots = {root.string()};
        if (configured) config.exec_linker_config = policy.string();
        auto created = RuntimeInstance::create(config);
        CHECK_RESULT(created);
        if (!created.ok()) break;
        auto& guest = *created.value();
        auto lib = guest.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
        CHECK_RESULT(lib);
        if (!lib.ok()) break;
        auto raw = guest.lookupSymbol(lib.value(), "vfs_syscall");
        auto page = guest.mapMemory(kGuestPageSize, PermReadWrite, "exec-linker-argv");
        CHECK_RESULT(raw);
        CHECK_RESULT(page);
        if (!raw.ok() || !page.ok()) break;
        const auto base = page.value();
        constexpr char path[] = "/entry";
        constexpr char env[] = "CTOR=present";
        const auto file = base + 6 * sizeof(uint64_t);
        const uint64_t vectors[] = {file.value(), file.value(), file.value(), 0, file.value() + sizeof(path), 0};
        CHECK_RESULT(guest.writeMemory(base, vectors, sizeof(vectors)));
        CHECK_RESULT(guest.writeMemory(file, path, sizeof(path)));
        CHECK_RESULT(guest.writeMemory(file + sizeof(path), env, sizeof(env)));
        auto call = guest.callFunction(raw.value(), {svc::kSysExecve, file.value(), base.value(),
            base.value() + 4 * sizeof(uint64_t)});
        CHECK_RESULT(call);
        if (!call.ok()) break;
        if (configured) {
            CHECK_EQ(call.value().exit_code.value_or(-1), 0);
        } else {
            CHECK(!call.value().exit_code);
            CHECK_EQ(static_cast<int64_t>(call.value().return_value), -svc::kEnoent);
            CHECK(guest.takesCalls());
        }
    }
    fs::remove_all(root);
}

void checkFailedExecRetirement() {
    RuntimeConfig config;
    config.filesystem_roots = { DUCKEMU_TRACE_DIR };
    config.default_timeout_us = 5000000;
    config.trace_path = test::tracePath("10f_failed_exec.log");
    constexpr char path[] = "/invalid-image";
    const auto fixture = test::tracePath(path + 1);
    std::ofstream(fixture) << "not an ELF image\n";
    std::filesystem::permissions(fixture, std::filesystem::perms::owner_all);
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& guest = *created.value();
    auto lib = guest.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
    CHECK_RESULT(lib);
    if (!lib.ok()) return;
    auto raw = guest.lookupSymbol(lib.value(), "vfs_syscall");
    auto page = guest.mapMemory(kGuestPageSize, PermReadWrite, "failed-exec-argv");
    CHECK_RESULT(raw);
    CHECK_RESULT(page);
    if (!raw.ok() || !page.ok()) return;
    const auto file = page.value() + 2 * sizeof(uint64_t);
    const uint64_t argv[] = {file.value(), 0};
    CHECK_RESULT(guest.writeMemory(page.value(), argv, sizeof(argv)));
    CHECK_RESULT(guest.writeMemory(file, path, sizeof(path)));
    for (size_t attempt = 1; attempt <= 16; ++attempt) {
        auto call = guest.callFunction(raw.value(), {svc::kSysExecve, file.value(), page.value().value(),
            page.value().value() + sizeof(uint64_t)});
        CHECK_RESULT(call);
        if (!call.ok()) break;
        CHECK_EQ(static_cast<int64_t>(call.value().return_value), -svc::kEnoexec);
        auto history = guest.processes();
        CHECK_EQ(history.size(), 1u);
        if (history.size() != 1) break;
        CHECK_EQ(history[0].trace_paths.size(), attempt);
        CHECK_EQ(history[0].retained_images, 0u);
        CHECK_EQ(history[0].joinable_workers, 0u);
        CHECK(guest.takesCalls());
    }
    std::filesystem::remove(fixture);
}

// The old and replacement images have different main TIDs. Preserve the
// issuer in the new image, even though both cases return the same exit code.
void checkExit137(bool replace) {
    RuntimeConfig config;
    config.filesystem_roots = { DUCKEMU_BLOB_DIR };
    config.default_timeout_us = 5000000;
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& guest = *created.value();
    auto lib = guest.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
    CHECK_RESULT(lib);
    if (!lib.ok()) return;
    auto raw = guest.lookupSymbol(lib.value(), "vfs_syscall");
    CHECK_RESULT(raw);
    if (!raw.ok()) return;
    // An unrelated PID must not terminate the sender.
    auto ignored = guest.callFunction(raw.value(), {129, config.pid + 1, 9});
    CHECK_RESULT(ignored);
    if (!ignored.ok()) return;
    CHECK(!ignored.value().guest_signal_source && !ignored.value().exit_code);
    std::array<uint64_t, 8> args{94, 137}; // exit_group(137)
    if (replace) {
        auto page = guest.mapMemory(kGuestPageSize, PermReadWrite, "exec-arguments");
        CHECK_RESULT(page);
        if (!page.ok()) return;
        constexpr char path[] = "/02_exit_group.elf";
        constexpr char signal[] = "9";
        const auto base = page.value();
        const auto file = base + 3 * sizeof(uint64_t);
        const uint64_t argv[] = {file.value(), file.value() + sizeof(path), 0};
        CHECK_RESULT(guest.writeMemory(base, argv, sizeof(argv)));
        CHECK_RESULT(guest.writeMemory(file, path, sizeof(path)));
        CHECK_RESULT(guest.writeMemory(file + sizeof(path), signal, sizeof(signal)));
        args = {221, file.value(), base.value(), base.value() + 2 * sizeof(uint64_t)}; // execve
    }
    auto call = guest.callFunction(raw.value(), args);
    CHECK_RESULT(call);
    if (!call.ok()) return;
    CHECK_EQ(call.value().exit_code.value_or(-1), 137);
    CHECK_EQ(call.value().termination_signal, replace ? 9 : 0);
    const auto& source = call.value().guest_signal_source;
    CHECK(source.has_value() == replace);
    if (source) {
        CHECK(source->via_exec && source->syscall == GuestSignalSource::Syscall::Kill);
        CHECK_EQ(source->sender_pid, config.pid);
        CHECK_EQ(source->sender_tid, config.pid);
        CHECK(source->target_pid == config.pid && !source->target_tid);
    }
}

void checkTaskTree(std::string_view mode, bool reserved = false) {
    RuntimeConfig config;
    config.filesystem_roots = {DUCKEMU_BLOB_DIR};
    if (reserved) {
        config.pid = 9999;
        config.parent_pid = 10000;
        config.process_group_id = 10001;
    }
    config.tid = config.pid;
    auto guest = RuntimeInstance::create(config);
    CHECK_RESULT(guest);
    if (!guest.ok()) return;
    std::vector<std::string> argv{"/10_task_tree.elf"};
    if (!mode.empty()) argv.emplace_back(mode);
    auto call = guest.value()->startExecutable(std::string(DUCKEMU_BLOB_DIR) + argv.front(), argv);
    CHECK_RESULT(call);
    if (!call.ok()) return;
    CHECK_EQ(call.value().exit_code.value_or(-1), 0);
    const auto children = guest.value()->processes();
    if (mode == "bad" || mode == "guard") {
        CHECK(children.empty());
        return;
    }
    if (mode == "null" || mode == "vector") {
        CHECK_EQ(children.size(), 1u);
        if (!children.empty()) CHECK_EQ(children.front().pid, config.pid);
        return;
    }
    CHECK_EQ(children.size(), mode == "tid" ? 5u : 2u);
    for (const auto& child : children) {
        CHECK(child.reaped && child.status == 0 && child.error.empty());
        CHECK(child.pid != config.pid && child.pid != config.parent_pid &&
              child.pid != config.process_group_id);
        CHECK_EQ(child.retained_images, 0u);
        CHECK_EQ(child.joinable_workers, 0u);
    }
}

void checkWipeOnFork() {
    // AArch64 words checked with llvm-mc. The raw syscall entry takes the
    // number in x6. The clone entry takes {SIGCHLD,0,0,0,0,fd,base,size}.
    // Each descendant sends its entire mapping before changing any bytes.
    constexpr uint32_t code[] = {
        0xaa0603e8, 0xd4000001, 0xd65f03c0, // mov x8,x6; svc #0; parent: ret
        0xd2801b88, 0xd4000001, 0xb5ffffa0, // clone; cbnz x0,parent
        0xaa1f03e9,                         // mov x9,xzr (child)
        0xaa0503e0, 0xaa0603e1, 0xaa0703e2, // report: x0..2 = fd,base,size
        0xd2800808, 0xd4000001,             // write
        0xeb07001f, 0x54000221,             // cmp x0,x7; b.ne fail
        0xb50001a9,                         // cbnz x9,success (grandchild)
        0xd2800029, 0xf90800c9,             // mov x9,#1; str x9,[x6,#4096]
        0xd2800220, 0xaa1f03e1, 0xaa1f03e2, // x0..2 = SIGCHLD,0,0
        0xd2801b88, 0xd4000001,             // clone
        0xb4fffe20, 0xb7f800e0,             // cbz x0,report; tbnz x0,#63,fail
        0xd2802088, 0xd4000001, 0xb7f80080, // wait4; tbnz x0,#63,fail
        0xaa1f03e0,                         // success: mov x0,xzr
        0xd2800bc8, 0xd4000001,             // finish: exit_group
        0xd2800020, 0x17fffffd,             // fail: mov x0,#1; b finish
    };
    constexpr uint64_t page = kGuestPageSize, size = 4 * page;
    static_assert(page == 4096 && 2 * size <= vfs::PipeBuffer::kCapacity);
    auto instance = RuntimeInstance::create();
    CHECK_RESULT(instance);
    if (!instance.ok()) { return; }
    auto& parent = *instance.value();
    auto entry = parent.mapMemory(sizeof(code), PermReadExec, "wipe-on-fork");
    CHECK_RESULT(entry);
    if (!entry.ok()) { return; }
    CHECK_RESULT(parent.writeMemory(entry.value(), code, sizeof(code)));
    const auto raw = [&](const std::array<uint64_t, 8>& args) {
        auto call = parent.callFunction(entry.value(), args);
        CHECK_RESULT(call);
        return call.ok() ? call.value().return_value : UINT64_MAX;
    };
    // mmap(NULL, size, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    const auto base = raw({0, size, 3, 0x22, UINT64_MAX, 0, 222});
    CHECK(static_cast<int64_t>(base) > 0);
    if (static_cast<int64_t>(base) <= 0) { return; }
    std::vector<uint8_t> original(size);
    for (size_t i = 0; i < size; ++i) { original[i] = 1 + i / page; }
    CHECK_RESULT(parent.writeMemory(GuestVA{base}, original.data(), size));
    // Mark the middle pair, then cancel just the second half of that range.
    CHECK_EQ(raw({base + page, 2 * page, 18, 0, 0, 0, 233}), 0); // MADV_WIPEONFORK
    CHECK_EQ(raw({base + 2 * page, page, 19, 0, 0, 0, 233}), 0); // MADV_KEEPONFORK

    auto pipe = std::make_shared<vfs::PipeBuffer>(parent.vfs().allocateAnonymousInode());
    vfs::PipeFile reader(pipe, true);
    auto fd = parent.vfs().add(std::make_unique<vfs::PipeFile>(pipe, false));
    CHECK_RESULT(fd);
    if (!fd.ok()) { return; }
    const GuestVA clone{entry.value().value() + 3 * sizeof(uint32_t)};
    auto forked = parent.callFunction(clone, {17, 0, 0, 0, 0, fd.value(), base, size});
    CHECK_RESULT(forked);
    if (!forked.ok()) { return; }
    const auto pid = forked.value().return_value;
    CHECK(static_cast<int64_t>(pid) > 0);
    if (static_cast<int64_t>(pid) <= 0) { return; }
    CHECK_EQ(raw({pid, 0, 0, 0, 0, 0, 260}), pid); // wait4
    const auto children = parent.processes();
    CHECK(children.size() == 1 && children[0].reaped && children[0].status == 0);
    std::vector<uint8_t> observed(size);
    CHECK_RESULT(parent.readMemory(GuestVA{base}, observed.data(), size));
    CHECK(observed == original);
    auto expected = original;
    std::fill_n(expected.begin() + page, page, 0);
    for (unsigned generation = 1; generation <= 2; ++generation) {
        auto received = reader.read(observed.data(), size);
        CHECK_RESULT(received);
        if (!received.ok()) { return; }
        CHECK_EQ(received.value(), size);
        const auto diff = std::mismatch(observed.begin(), observed.end(), expected.begin());
        if (diff.first != observed.end()) {
            std::fprintf(stderr, "  fork generation %u first mismatch at byte %td\n",
                         generation, diff.first - observed.begin());
            CHECK_EQ(*diff.first, *diff.second);
        }
    }
}

void checkForkModuleLayout() {
    const std::string library = std::string(DUCKEMU_SO_DIR) + "/libplug.so";
    RuntimeConfig config;
    config.parent_pid = 1;
    config.library_search_paths = { DUCKEMU_SO_DIR };
    uint64_t preferred_base = 0;
    {
        auto probe = RuntimeInstance::create(config);
        CHECK_RESULT(probe);
        if (!probe.ok()) { return; }
        auto loaded = probe.value()->loadLibrary(library);
        CHECK_RESULT(loaded);
        if (!loaded.ok()) { return; }
        auto range = probe.value()->moduleRange(loaded.value());
        CHECK_RESULT(range);
        if (!range.ok()) { return; }
        preferred_base = range.value().base.value();
    }

    config.trace_path = test::tracePath("10f_fork_module_layout.log");
    std::remove(config.trace_path.c_str());
    auto parent = RuntimeInstance::create(config);
    CHECK_RESULT(parent);
    if (!parent.ok()) { return; }
    auto occupied = parent.value()->mapMemoryAt(GuestVA{ preferred_base }, kGuestPageSize,
        PermReadWrite, "fork-module-base-collision");
    CHECK_RESULT(occupied);
    if (!occupied.ok()) { return; }
    auto loaded = parent.value()->loadLibrary(library);
    CHECK_RESULT(loaded);
    if (!loaded.ok()) { return; }
    auto range = parent.value()->moduleRange(loaded.value());
    CHECK_RESULT(range);
    if (!range.ok()) { return; }
    CHECK(range.value().base.value() != preferred_base);
    std::printf("  fork module layout: preferred=0x%llx parent=0x%llx\n",
        static_cast<unsigned long long>(preferred_base),
        static_cast<unsigned long long>(range.value().base.value()));

    const char* names[] = { "plugin_value", "plugin_set_value", "plugin_constructor_count", "plugin_base" };
    std::array<uint64_t, 6> state{};
    for (size_t index = 0; index < 4; ++index) {
        auto symbol = parent.value()->lookupSymbol(names[index]);
        CHECK_RESULT(symbol);
        if (!symbol.ok()) { return; }
        state[index] = symbol.value().value();
    }
    state[4] = range.value().base.value();
    const std::array<std::array<uint64_t, 2>, 3> initial{{ {0, 42}, {2, 1}, {3, state[4]} }};
    for (const auto& [index, expected] : initial) {
        auto call = parent.value()->callFunction(GuestVA{ state[index] });
        CHECK_RESULT(call);
        if (call.ok()) { CHECK_EQ(call.value().return_value, expected); }
    }
    auto changed = parent.value()->callFunction(GuestVA{ state[1] }, { 23 });
    CHECK_RESULT(changed);
    if (changed.ok()) { CHECK_EQ(changed.value().return_value, 23); }

    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    auto code = parent.value()->mapMemory(blob.value().size(), PermReadExec, "fork-module-check");
    auto data = parent.value()->mapMemory(kGuestPageSize, PermReadWrite, "fork-module-state");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) { return; }
    CHECK_RESULT(parent.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    CHECK_RESULT(parent.value()->writeMemory(data.value(), state.data(), sizeof(state)));
    auto call = parent.value()->callFunction(code.value(), { 8, data.value().value() });
    CHECK_RESULT(call);
    if (call.ok()) {
        CHECK(call.value().exit_code.has_value() && call.value().exit_code.value() == 0);
    }
    CHECK_RESULT(parent.value()->readMemory(data.value(), state.data(), sizeof(state)));
    CHECK_EQ(state[5], 1);

    const auto children = parent.value()->processes();
    CHECK_EQ(children.size(), 1);
    if (children.size() != 1) { return; }
    const auto& child = children.front();
    if (!child.error.empty()) { std::printf("  fork child error: %s\n", child.error.c_str()); }
    CHECK(child.state == "exited");
    CHECK_EQ(child.status, 0);
    CHECK(child.reaped);
    CHECK_EQ(child.trace_paths.size(), 1);
    if (child.trace_paths.size() != 1) { return; }
    auto parent_trace = readTrace(config.trace_path);
    auto child_trace = readTrace(child.trace_paths[0]);
    CHECK_RESULT(parent_trace);
    CHECK_RESULT(child_trace);
    if (!parent_trace.ok() || !child_trace.ok()) { return; }
    const auto addresses = [](const std::vector<observer::SvcEvent>& events) {
        std::vector<uint64_t> queries;
        for (const auto& event : events) {
            if (event.kind == observer::SvcKind::HostStub && event.name == "__loader_dladdr") {
                CHECK_EQ(event.result, 1);
                queries.push_back(event.args[0]);
            }
        }
        return queries;
    };
    const auto parent_queries = addresses(parent_trace.value());
    const auto child_queries = addresses(child_trace.value());
    CHECK_EQ(parent_queries.size(), 2);
    CHECK_EQ(child_queries.size(), 1);
    if (parent_queries.size() == 2 && child_queries.size() == 1) {
        CHECK_EQ(parent_queries[0], parent_queries[1]);
        CHECK_EQ(parent_queries[0], child_queries[0]);
        CHECK_EQ(parent_queries[0], state[0]);
    }
}

RuntimeConfig romForkConfig() {
    RuntimeConfig config;
    config.parent_pid = 1;
    config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };
#ifndef NDEBUG
    // These tests clone a ROM-backed address space. Debug builds
    // can spend more than the normal host-call budget copying its mappings.
    config.default_timeout_us = 240'000'000;
#endif
    return config;
}

void checkForkWithTlsDestructors() {
    auto config = romForkConfig();
    config.tid = config.pid;
    config.trace_path = test::tracePath("10f_fork_tls_dtors.log");
    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) return;
    auto& parent = *created.value();
    auto libc = parent.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so");
    CHECK_RESULT(libc);
    if (!libc.ok()) return;
    auto library = parent.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libev.so");
    CHECK_RESULT(library);
    if (!library.ok()) return;
    auto entry = parent.lookupSymbol(library.value(), "tls_fork_checks");
    CHECK_RESULT(entry);
    if (!entry.ok()) return;
    const char* names[] = {"pthread_create", "pthread_join", "fork", "dlopen", "dlsym", "dlclose",
                           "__cxa_thread_atexit_impl"};
    std::array<uint64_t, 8> args{};
    for (size_t i = 0; i < std::size(names); ++i) {
        auto function = parent.lookupSymbol(names[i]);
        CHECK_RESULT(function);
        if (!function.ok()) return;
        args[i] = function.value().value();
    }
    auto call = parent.callFunction(entry.value(), args);
    CHECK_RESULT(call);
    if (!call.ok()) return;
    CHECK(!call.value().exit_code.has_value());
    // The inner thread appends 5. The outer thread's two pending dtors
    // retain the DSO until they append 2, 1, followed by the ELF fini (3).
    CHECK_EQ(call.value().return_value >> 32, 5);
    CHECK_EQ(static_cast<uint32_t>(call.value().return_value), 5213);
    CHECK(!parent.lookupSymbol("tls_get").ok());

    const auto children = parent.processes();
    CHECK_EQ(children.size(), 1u);
    if (children.size() != 1) return;
    const auto& child = children.front();
    CHECK(child.reaped && child.error.empty() && child.state == "exited");
    CHECK_EQ(child.status, 47 << 8);
    CHECK_EQ(child.retained_images, 0u);
    CHECK_EQ(child.joinable_workers, 0u);
    CHECK_EQ(child.trace_paths.size(), 1u);
    if (child.trace_paths.size() != 1) return;
    auto trace = readTrace(config.trace_path);
    auto child_trace = readTrace(child.trace_paths.front());
    CHECK_RESULT(trace);
    CHECK_RESULT(child_trace);
    if (!trace.ok() || !child_trace.ok()) return;
    std::vector<uint32_t> added, removed;
    uint64_t dso = 0;
    uint32_t caller = 0;
    for (const auto& event : trace.value()) {
        if (event.name == "clone" && !(event.args[0] & 0x10100) && event.result == child.pid) {
            CHECK_EQ(added.size(), 3u);
            CHECK(removed.empty());
            caller = event.tid;
        }
        if (event.name != "__loader_add_thread_local_dtor" && event.name != "__loader_remove_thread_local_dtor")
            continue;
        if (!dso) dso = event.args[0];
        CHECK(dso != 0 && dso == event.args[0]);
        (event.name == "__loader_add_thread_local_dtor" ? added : removed).push_back(event.tid);
    }
    CHECK_EQ(added.size(), 3u);
    if (added.size() == 3) {
        CHECK(added[0] == added[1] && added[0] != added[2]);
        CHECK_EQ(caller, added[2]);
        CHECK(std::vector<uint32_t>(added.rbegin(), added.rend()) == removed);
    }
    CHECK_EQ(std::count_if(child_trace.value().begin(), child_trace.value().end(), [](const auto& event) {
        return event.name == "exit_group" && event.args[0] == 47;
    }), 1);
    CHECK(std::none_of(child_trace.value().begin(), child_trace.value().end(), [](const auto& event) {
        return event.name == "__loader_remove_thread_local_dtor" || event.name == "__loader_dlclose";
    }));
}

void checkForkChildTls() {
    auto config = romForkConfig();
    config.trace_path = test::tracePath("10f_fork_child_tls.log");
    std::remove(config.trace_path.c_str());
    std::vector<observer::ModuleEvent> modules;
    auto parent = RuntimeInstance::create(config);
    CHECK_RESULT(parent);
    if (!parent.ok()) { return; }
    parent.value()->addModuleListener([&](const observer::ModuleEvent& event) { modules.push_back(event); });
    auto libc = parent.value()->loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so");
    CHECK_RESULT(libc);
    if (!libc.ok()) { return; }
    auto dlopen = parent.value()->lookupSymbol("dlopen");
    auto dlsym = parent.value()->lookupSymbol("dlsym");
    CHECK_RESULT(dlopen);
    CHECK_RESULT(dlsym);
    if (!dlopen.ok() || !dlsym.ok()) { return; }
    CHECK(!parent.value()->lookupSymbol("dtv_get").ok());
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    auto code = parent.value()->mapMemory(blob.value().size(), PermReadExec, "fork-tls-check");
    auto data = parent.value()->mapMemory(kGuestPageSize, PermReadWrite, "fork-tls-state");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) { return; }
    CHECK_RESULT(parent.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    const uint64_t base = data.value().value();
    const char library[] = "libtlsdtv.so";
    const char getter[] = "dtv_get";
    const char setter[] = "dtv_set";
    const std::array<uint64_t, 6> state{ dlopen.value().value(), dlsym.value().value(),
        base + 0x80, base + 0xa0, base + 0xc0, 0 };
    CHECK_RESULT(parent.value()->writeMemory(data.value(), state.data(), sizeof(state)));
    CHECK_RESULT(parent.value()->writeMemory(GuestVA{base + 0x80}, library, sizeof(library)));
    CHECK_RESULT(parent.value()->writeMemory(GuestVA{base + 0xa0}, getter, sizeof(getter)));
    CHECK_RESULT(parent.value()->writeMemory(GuestVA{base + 0xc0}, setter, sizeof(setter)));
    auto call = parent.value()->callFunction(code.value(), { 9, base });
    CHECK_RESULT(call);
    if (call.ok()) {
        CHECK(call.value().exit_code.has_value() && call.value().exit_code.value() == 0);
    }
    uint64_t completed = 0;
    CHECK_RESULT(parent.value()->readMemory(GuestVA{base + 40}, &completed, sizeof(completed)));
    CHECK_EQ(completed, 1);
    CHECK(!parent.value()->lookupSymbol("dtv_get").ok());
    CHECK_EQ(std::count_if(modules.begin(), modules.end(), [](const auto& event) {
        return event.kind == observer::ModuleEventKind::Load && event.soname == "libtlsdtv.so";
    }), 0);
    const auto children = parent.value()->processes();
    CHECK_EQ(children.size(), 1);
    if (children.size() == 1) {
        CHECK(children[0].state == "exited");
        CHECK_EQ(children[0].status, 0);
        CHECK(children[0].reaped);
    }
}

Result<void> installEmptyEnvironment(jni::JavaWorld&) {
    return {};
}

void checkForkRejectedState() {
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    for (unsigned mode = 1; mode < 4; ++mode) {
        RuntimeConfig config;
        config.library_search_paths = { DUCKEMU_SO_DIR };
        config.trace_path = test::tracePath("10f_fork_rejected_" + std::to_string(mode) + ".log");
        std::remove(config.trace_path.c_str());
        auto instance = RuntimeInstance::create(config);
        CHECK_RESULT(instance);
        if (!instance.ok()) { continue; }
        if (mode == 1) {
            auto custom = instance.value()->registerHostFunction("__loader_dlopen",
                HostStub{ [](HostCallArgs&) -> int64_t { return 0; } });
            CHECK_RESULT(custom);
            if (!custom.ok()) { continue; }
        } else if (mode == 2) {
            CHECK_RESULT(instance.value()->installJavaEnvironment(&installEmptyEnvironment));
        } else {
            // This fixture reaches the VM/JNI tables before its undeclared
            // Java class causes an explicit load failure.
            auto loaded = instance.value()->loadLibrary(DUCKEMU_JNI_FIXTURE_SO);
            CHECK(!loaded.ok());
            if (!loaded.ok()) {
                CHECK(loaded.error().code == ErrorCode::Unsupported);
                CHECK(loaded.error().message.find("JNI_OnLoad returned -2") != std::string::npos);
            }
        }
        auto code = instance.value()->mapMemory(blob.value().size(), PermReadExec, "fork-rejection");
        CHECK_RESULT(code);
        if (!code.ok()) { continue; }
        CHECK_RESULT(instance.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
        auto call = instance.value()->callFunction(code.value(), { 10 });
        CHECK_RESULT(call);
        if (call.ok()) {
            CHECK(call.value().exit_code.has_value() && call.value().exit_code.value() == 0);
        }
        CHECK(instance.value()->processes().empty());
        auto trace = readTrace(config.trace_path);
        CHECK_RESULT(trace);
        if (trace.ok()) {
            CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
                return event.name == "clone" && static_cast<int64_t>(event.result) == -38;
            }), 1);
            if (mode == 3) {
                CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
                    return event.kind == observer::SvcKind::HostStub && event.name == "JavaVM::GetEnv";
                }), 1);
                CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
                    return event.kind == observer::SvcKind::HostStub && event.name == "JNIEnv::FindClass";
                }), 1);
            }
        }
    }
}

// The assembly publishes its own observation points at the end of .text.
// Hooks identify the read being parked; ThreadEvent proves actual suspension
// and activity completion instead of relying on scheduling delays.
Result<std::array<uint64_t, 8>> pipeObservationPoints(const std::vector<uint8_t>& blob) {
    std::array<uint64_t, 8> points{};
    if (blob.size() < sizeof(points)) {
        return Error{ ErrorCode::InvalidArgument, "pipe observation table is missing" };
    }
    std::memcpy(points.data(), blob.data() + blob.size() - sizeof(points), sizeof(points));
    for (uint64_t offset : points) {
        if (offset >= blob.size() - sizeof(points) || offset % sizeof(uint32_t) != 0) {
            return Error{ ErrorCode::InvalidArgument, "invalid pipe observation point" };
        }
    }
    return points;
}

template<typename Predicate>
bool waitForGuestState(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    while (!predicate() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return predicate();
}

void checkNestedChildShutdown() {
    RuntimeConfig config;
    config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64, DUCKEMU_SO_DIR };
    config.filesystem_write_root = DUCKEMU_TRACE_DIR;
    config.default_timeout_us = 0;
    const auto ready = test::tracePath("10f-nested-ready");
    CHECK(!std::filesystem::exists(ready));
    if (std::filesystem::exists(ready)) return;
    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) return;
    auto& guest = *instance.value();
    auto dl = guest.loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libdl.so");
    auto raw = guest.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
    CHECK_RESULT(dl); CHECK_RESULT(raw);
    if (!dl.ok() || !raw.ok()) return;
    auto iterate = guest.lookupSymbol(dl.value(), "dl_iterate_phdr");
    auto entry = guest.lookupSymbol(raw.value(), "fork_in_phdr");
    CHECK_RESULT(iterate); CHECK_RESULT(entry);
    if (!iterate.ok() || !entry.ok()) return;
    auto call = guest.callFunction(entry.value(), {iterate.value().value()});
    CHECK_RESULT(call);
    if (!call.ok()) return;
    CHECK(static_cast<int64_t>(call.value().return_value) > 0);
    CHECK(waitForGuestState([&] { return std::filesystem::exists(ready); }));
    // A nested callback cannot yield a turn. Shutdown must interrupt the
    // descendant before waiting for it to drop the execution lock.
    instance.value().reset();
    CHECK(std::filesystem::remove(ready));
}

void checkForkBlockingPipe() {
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    auto points = pipeObservationPoints(blob.value());
    CHECK_RESULT(points);
    if (!points.ok()) { return; }
    struct {
        std::atomic<unsigned> phase{0};
        std::atomic<unsigned> data_blocked{0};
        std::atomic<unsigned> data_runnable{0};
        std::atomic<unsigned> eof_blocked{0};
        std::atomic<unsigned> eof_runnable{0};
        std::atomic<bool> data_returned{false};
        std::atomic<bool> eof_returned{false};
    } observed;
    RuntimeConfig config;
    config.trace_path = test::tracePath("10f_fork_blocking_pipe.log");
    config.monitor = observer::RunMonitor::create(DUCKEMU_TRACE_DIR);
    CHECK(config.monitor != nullptr);
    auto parent = RuntimeInstance::create(config);
    CHECK_RESULT(parent);
    if (!parent.ok()) { return; }
    auto code = parent.value()->mapMemory(blob.value().size(), PermReadExec, "fork-pipe-check");
    auto data = parent.value()->mapMemory(kGuestPageSize, PermReadWrite, "fork-pipe-state");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) { return; }
    CHECK_RESULT(parent.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    auto controls = std::make_shared<vfs::PipeBuffer>(parent.value()->vfs().allocateAnonymousInode());
    auto acknowledgements = std::make_shared<vfs::PipeBuffer>(parent.value()->vfs().allocateAnonymousInode());
    vfs::PipeFile control_writer(controls, false);
    vfs::PipeFile acknowledgement_reader(acknowledgements, true);
    auto gate_fd = parent.value()->vfs().add(std::make_unique<vfs::PipeFile>(controls, true));
    auto ack_fd = parent.value()->vfs().add(std::make_unique<vfs::PipeFile>(acknowledgements, false));
    CHECK_RESULT(gate_fd);
    CHECK_RESULT(ack_fd);
    if (!gate_fd.ok() || !ack_fd.ok()) { return; }
    std::array<uint64_t, 12> state{};
    state[0] = gate_fd.value();
    state[1] = ack_fd.value();
    CHECK_RESULT(parent.value()->writeMemory(data.value(), state.data(), sizeof(state)));
    std::vector<uint32_t> hooks;
    const auto add_hook = [&](size_t point, observer::AddressHook hook) {
        auto added = parent.value()->addAddressHook(GuestVA{code.value().value() + points.value()[point]}, std::move(hook));
        CHECK_RESULT(added);
        if (added.ok()) { hooks.push_back(added.value()); }
    };
    // Sample the actual reader before the guest closes both descriptors.
    uint64_t inode = 0;
    add_hook(0, [&](observer::HookContext& context) {
        if (auto* reader = parent.value()->vfs().find(context.x(0))) {
            auto stat = reader->stat();
            if (stat.ok()) { inode = stat.value().inode; }
        }
        observed.phase.store(1);
    });
    add_hook(1, [&](observer::HookContext&) {
        observed.data_returned.store(true);
        observed.phase.store(0);
    });
    add_hook(2, [&](observer::HookContext&) { observed.phase.store(2); });
    add_hook(3, [&](observer::HookContext&) {
        observed.eof_returned.store(true);
        observed.phase.store(0);
    });
    const uint32_t listener = parent.value()->addThreadListener([&](const observer::ThreadEvent& event) {
        if (event.tid != config.tid) { return; }
        const unsigned phase = observed.phase.load();
        if (event.kind == observer::ThreadEventKind::Blocked) {
            if (phase == 1) { ++observed.data_blocked; }
            if (phase == 2) { ++observed.eof_blocked; }
        }
        if (event.kind == observer::ThreadEventKind::Runnable) {
            if (phase == 1) { ++observed.data_runnable; }
            if (phase == 2) { ++observed.eof_runnable; }
        }
    });
    auto executing = std::async(std::launch::async, [&] {
        return parent.value()->callFunction(code.value(), {11, data.value().value()});
    });
    CHECK(waitForGuestState([&] { return observed.data_blocked.load() == 1; }));
    CHECK(!observed.data_returned.load());
    CHECK_EQ(observed.data_runnable.load(), 0);
    const uint8_t token = 1;
    auto released = control_writer.write(&token, sizeof(token));
    CHECK_RESULT(released);
    if (released.ok()) { CHECK_EQ(released.value(), 1); }
    uint8_t ack = 0;
    bool acknowledged = false;
    CHECK(waitForGuestState([&] {
        if (!acknowledged) {
            auto received = acknowledgement_reader.read(&ack, sizeof(ack));
            if (received.ok()) { acknowledged = received.value() == 1; }
        }
        return acknowledged && observed.eof_blocked.load() == 1;
    }));
    CHECK_EQ(ack, 0x4b);
    CHECK(observed.data_returned.load());
    CHECK_EQ(observed.data_runnable.load(), 1);
    CHECK(!observed.eof_returned.load());
    CHECK_EQ(observed.eof_runnable.load(), 0);
    released = control_writer.write(&token, sizeof(token));
    CHECK_RESULT(released);
    if (released.ok()) { CHECK_EQ(released.value(), 1); }
    auto call = executing.get();
    CHECK_RESULT(call);
    if (call.ok()) {
        CHECK(call.value().exit_code.has_value() && call.value().exit_code.value() == 0);
    }
    CHECK(observed.eof_returned.load());
    CHECK_EQ(observed.eof_runnable.load(), 1);
    parent.value()->removeThreadListener(listener);
    for (uint32_t hook : hooks) { parent.value()->removeAddressHook(hook); }
    CHECK_RESULT(parent.value()->readMemory(data.value(), state.data(), sizeof(state)));
    CHECK_EQ(state[7], 1);
    CHECK_EQ(state[8], 0);
    CHECK_EQ(state[9], 1);
    uint8_t payload[9]{};
    CHECK_RESULT(parent.value()->readMemory(GuestVA{data.value().value() + 256}, payload, sizeof(payload)));
    CHECK_EQ(payload[0], 0x4b);
    CHECK_EQ(payload[8], 0);
    const auto children = parent.value()->processes();
    CHECK_EQ(children.size(), 1);
    if (children.size() == 1) {
        if (!children[0].error.empty()) { std::printf("  pipe child error: %s\n", children[0].error.c_str()); }
        CHECK(children[0].state == "exited");
        CHECK_EQ(children[0].status, 0);
        CHECK(children[0].reaped);
    }
    auto trace = readTrace(config.trace_path);
    CHECK_RESULT(trace);
    if (trace.ok()) {
        std::vector<uint64_t> reads;
        for (const auto& event : trace.value()) {
            if (event.name == "read") { reads.push_back(event.result); }
        }
        CHECK_EQ(reads.size(), 2);
        if (reads.size() == 2) {
            CHECK_EQ(reads[0], 1);
            CHECK_EQ(reads[1], 0);
        }
    }
    if (!config.monitor) { return; }
    const auto path = test::tracePath(config.monitor->file());
    std::ifstream input(path);
    CHECK(input.is_open());
    std::vector<std::string> rows;
    std::string row;
    while (std::getline(input, row)) { rows.push_back(row); }
    CHECK_EQ(std::remove(path.c_str()), 0);
    if (!trace.ok() || children.size() != 1) { return; }
    const auto& child = children.front();
    CHECK_EQ(child.trace_paths.size(), 1);
    if (child.trace_paths.size() != 1) { return; }
    auto child_trace = readTrace(child.trace_paths.front());
    CHECK_RESULT(child_trace);
    if (!child_trace.ok()) { return; }

    // Match each image's original SVC sequence, independent of parent/child completion order.
    CHECK(inode != 0 && inode != controls->inode && inode != acknowledgements->inode);
    const auto once = [&](const std::string& identity, const std::string& fields, uint64_t value, uint64_t related) {
        const auto suffix = identity + fields + "\t" + std::to_string(value) + "\t" + std::to_string(related);
        return std::count_if(rows.begin(), rows.end(), [&](const auto& line) { return line.ends_with(suffix); }) == 1;
    };
    const auto leader = "\t1\t" + std::to_string(config.pid) + "\t" + std::to_string(config.tid) + "\t";
    const auto writer = "\t2\t" + std::to_string(child.pid) + "\t" + std::to_string(child.pid) + "\t";
    size_t created = 0, writes = 0;
    for (const auto& event : trace.value()) {
        if (event.name == "pipe2" && event.result == 0) {
            ++created;
            CHECK(once(leader, "pipe\tpipe2\tcomplete", inode, event.seq));
        } else if (event.name == "read") {
            CHECK(once(leader, "pipe\tread\tpending", inode, event.seq));
            CHECK(once(leader, "pipe\tread\tcomplete", inode, event.seq));
            CHECK(once(leader, "read_result\tread\tpipe", event.result, event.seq));
        }
    }
    // pipe2 stored the two 32-bit fds in state[4]. Exclude the child's separate acknowledgement.
    for (const auto& event : child_trace.value()) {
        if (event.name != "write" || event.args[0] != (state[4] >> 32)) { continue; }
        ++writes;
        CHECK_EQ(event.result, 1);
        CHECK(once(writer, "pipe\twrite\tcomplete", inode, event.seq));
        CHECK(once(writer, "write_result\twrite\tpipe", event.result, event.seq));
    }
    CHECK_EQ(created, 1);
    CHECK_EQ(writes, 1);
    CHECK(once(leader, "process\twait4\treaped", 0, child.pid));
    CHECK(once(leader, "wait_result\twait4\tblocking", child.pid, child.pid));
}

void checkNonblockingPipe(bool direct_pipe2) {
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    auto points = pipeObservationPoints(blob.value());
    CHECK_RESULT(points);
    if (!points.ok()) { return; }
    std::atomic<bool> read_phase{false};
    std::atomic<unsigned> read_blocks{0};
    RuntimeConfig config;
    config.trace_path = test::tracePath(direct_pipe2 ? "10f_pipe2_nonblocking.log" : "10f_fork_nonblocking_pipe.log");
    auto parent = RuntimeInstance::create(config);
    CHECK_RESULT(parent);
    if (!parent.ok()) { return; }
    auto code = parent.value()->mapMemory(blob.value().size(), PermReadExec, "fork-nonblock-check");
    auto data = parent.value()->mapMemory(kGuestPageSize, PermReadWrite, "fork-nonblock-state");
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) { return; }
    CHECK_RESULT(parent.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    auto begin = parent.value()->addAddressHook(GuestVA{code.value().value() + points.value()[6]},
        [&](observer::HookContext&) { read_phase.store(true); });
    auto end = parent.value()->addAddressHook(GuestVA{code.value().value() + points.value()[7]},
        [&](observer::HookContext&) { read_phase.store(false); });
    CHECK_RESULT(begin);
    CHECK_RESULT(end);
    const uint32_t listener = parent.value()->addThreadListener([&](const observer::ThreadEvent& event) {
        if (event.tid == config.tid && event.kind == observer::ThreadEventKind::Blocked && read_phase.load()) {
            ++read_blocks;
        }
    });
    auto call = parent.value()->callFunction(code.value(), {direct_pipe2 ? 14u : 12u, data.value().value()});
    CHECK_RESULT(call);
    if (call.ok()) {
        CHECK(call.value().exit_code.has_value() && call.value().exit_code.value() == 0);
    }
    CHECK(!read_phase.load());
    CHECK_EQ(read_blocks.load(), 0);
    parent.value()->removeThreadListener(listener);
    if (begin.ok()) { parent.value()->removeAddressHook(begin.value()); }
    if (end.ok()) { parent.value()->removeAddressHook(end.value()); }
    std::array<uint64_t, 16> state{};
    CHECK_RESULT(parent.value()->readMemory(data.value(), state.data(), sizeof(state)));
    CHECK_EQ(static_cast<int64_t>(state[7]), -11);
    CHECK_EQ(static_cast<int64_t>(state[8]), -11);
    CHECK_EQ(state[9], 1);
    CHECK((state[10] & 0x800) != 0);
    CHECK((state[11] & 0x800) != 0);
    if (direct_pipe2) {
        CHECK_EQ(state[12], 1);
        CHECK_EQ(state[13], 1);
        CHECK_EQ(static_cast<int64_t>(state[14]), -22);
        CHECK_EQ(state[15], state[10]);
    }
    auto trace = readTrace(config.trace_path);
    CHECK_RESULT(trace);
    if (trace.ok()) {
        if (direct_pipe2) {
            CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
                return event.name == "pipe2" && event.args[1] == 0x80800 && event.result == 0;
            }), 1);
            // This verifies the current supported flag set; Linux may support
            // this flag. Unsupported effects must be visible in the trace.
            CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
                return event.name == "fcntl" && event.args[1] == 4 && event.args[2] == 0x4000 &&
                    static_cast<int64_t>(event.result) == -22 &&
                    event.support == observer::SvcSupport::Degraded && !event.degraded_reason.empty();
            }), 1);
        }
        CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
            return event.name == "read" && static_cast<int64_t>(event.result) == -11;
        }), 2);
        CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [](const auto& event) {
            return event.name == "read" && event.args[2] == 0 && event.result == 0;
        }), 2);
    }
}

void checkCancelledPipeSubscription() {
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    std::atomic<unsigned> blocked{0};
    std::atomic<unsigned> resumed{0};
    RuntimeConfig config;
    config.default_timeout_us = 200000;
    auto retired = RuntimeInstance::create(config);
    CHECK_RESULT(retired);
    if (!retired.ok()) { return; }
    auto code = retired.value()->mapMemory(blob.value().size(), PermReadExec, "cancel-pipe-check");
    auto data = retired.value()->mapMemory(kGuestPageSize, PermReadWrite, "cancel-pipe-state");
    auto buffer = std::make_shared<vfs::PipeBuffer>(retired.value()->vfs().allocateAnonymousInode());
    auto writer = std::make_unique<vfs::PipeFile>(buffer, false);
    auto reader = retired.value()->vfs().add(std::make_unique<vfs::PipeFile>(buffer, true));
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    CHECK_RESULT(reader);
    if (!code.ok() || !data.ok() || !reader.ok()) { return; }
    CHECK_RESULT(retired.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    CHECK_RESULT(retired.value()->writeMemory(data.value(), &reader.value(), sizeof(uint64_t)));
    const uint32_t listener = retired.value()->addThreadListener([&](const observer::ThreadEvent& event) {
        if (event.kind == observer::ThreadEventKind::Blocked) { ++blocked; }
        if (event.kind == observer::ThreadEventKind::Runnable) { ++resumed; }
    });
    auto executing = std::async(std::launch::async, [&] {
        return retired.value()->callFunction(code.value(), {13, data.value().value()});
    });
    CHECK(waitForGuestState([&] { return blocked.load() == 1; }));
    auto call = executing.get();
    CHECK(!call.ok());
    if (!call.ok()) { CHECK(call.error().code == ErrorCode::Timeout); }
    CHECK_EQ(resumed.load(), 0);
    retired.value()->removeThreadListener(listener);
    retired.value().reset();
    const uint8_t sent = 0x6d;
    auto broken = writer->write(&sent, sizeof(sent));
    CHECK(!broken.ok() && broken.error().code == ErrorCode::BrokenPipe);

    // Keep a live reader while checking for callbacks to the retired instance.
    auto surviving_reader = std::make_unique<vfs::PipeFile>(buffer, true);
    auto written = writer->write(&sent, sizeof(sent));
    CHECK_RESULT(written);
    if (written.ok()) { CHECK_EQ(written.value(), 1); }
    writer.reset(); // A second notification must not touch the retired pending read.
    CHECK_EQ(resumed.load(), 0);

    // The payload must survive cancelled completion and instance destruction.
    auto survivor = RuntimeInstance::create();
    CHECK_RESULT(survivor);
    if (!survivor.ok()) { return; }
    code = survivor.value()->mapMemory(blob.value().size(), PermReadExec, "surviving-pipe-check");
    data = survivor.value()->mapMemory(kGuestPageSize, PermReadWrite, "surviving-pipe-state");
    reader = survivor.value()->vfs().add(std::move(surviving_reader));
    CHECK_RESULT(code);
    CHECK_RESULT(data);
    CHECK_RESULT(reader);
    if (!code.ok() || !data.ok() || !reader.ok()) { return; }
    CHECK_RESULT(survivor.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    CHECK_RESULT(survivor.value()->writeMemory(data.value(), &reader.value(), sizeof(uint64_t)));
    // A wholly unmapped destination must fail before removing the byte.
    CHECK_EQ(survivor.value()->permissionsAt(GuestVA{0}), PermNone);
    uint8_t unmapped_byte = 0;
    CHECK(!survivor.value()->readMemory(GuestVA{0}, &unmapped_byte, sizeof(unmapped_byte)).ok());
    call = survivor.value()->callFunction(code.value(), {13, data.value().value(), 0, 1});
    CHECK_RESULT(call);
    uint64_t result = 0;
    CHECK_RESULT(survivor.value()->readMemory(GuestVA{data.value().value() + 8}, &result, sizeof(result)));
    CHECK_EQ(static_cast<int64_t>(result), -14);
    call = survivor.value()->callFunction(code.value(), {13, data.value().value()});
    CHECK_RESULT(call);
    CHECK_RESULT(survivor.value()->readMemory(GuestVA{data.value().value() + 8}, &result, sizeof(result)));
    CHECK_EQ(result, 1);
    uint8_t received = 0;
    CHECK_RESULT(survivor.value()->readMemory(GuestVA{data.value().value() + 256}, &received, sizeof(received)));
    CHECK_EQ(received, sent);
    call = survivor.value()->callFunction(code.value(), {13, data.value().value()});
    CHECK_RESULT(call);
    CHECK_RESULT(survivor.value()->readMemory(GuestVA{data.value().value() + 8}, &result, sizeof(result)));
    CHECK_EQ(result, 0);
}

void checkUnsupportedCloneArguments() {
    auto blob = test::loadBlob("10_process_signals.bin");
    CHECK_RESULT(blob);
    if (!blob.ok()) { return; }
    auto instance = RuntimeInstance::create();
    CHECK_RESULT(instance);
    if (!instance.ok()) { return; }
    auto code = instance.value()->mapMemory(blob.value().size(), PermReadExec, "clone-unsupported-check");
    auto data = instance.value()->mapMemory(kGuestPageSize, PermReadWrite, "clone-unsupported-state");
    CHECK_RESULT(code); CHECK_RESULT(data);
    if (!code.ok() || !data.ok()) { return; }
    CHECK_RESULT(instance.value()->writeMemory(code.value(), blob.value().data(), blob.value().size()));
    auto call = instance.value()->callFunction(code.value(), {15, data.value().value()});
    CHECK_RESULT(call);
    if (call.ok()) { CHECK(!call.value().exit_code.has_value()); CHECK_EQ(call.value().return_value, 0); }
    std::array<int64_t, 2> results{};
    CHECK_RESULT(instance.value()->readMemory(data.value(), results.data(), sizeof(results)));
    CHECK_EQ(results[0], -38); CHECK_EQ(results[1], -38);
    CHECK(instance.value()->processes().empty()); CHECK(instance.value()->takesCalls());
}

void checkThreadName(const unsigned long long name[2], const char* expected) {
    const char* bytes = reinterpret_cast<const char*>(name);
    size_t size = 0;
    while (size < 16 && bytes[size] != '\0') { ++size; }
    const std::string actual(bytes, size);
    CHECK_TEXT(actual, expected);
    CHECK_EQ(bytes[15], 0);
}

void checkThreadCommView(const ThreadCommView& view, const char* name, uint64_t pid, uint64_t tgid,
                         int64_t nice_value) {
    CHECK(view.status_result > 0); CHECK(view.stat_result > 0); CHECK(view.comm_result > 0);
    checkThreadName(view.status_name, name);
    checkThreadName(view.stat_name, name);
    checkThreadName(view.comm_name, name);
    CHECK_EQ(view.status_pid, pid); CHECK_EQ(view.status_tgid, tgid); CHECK_EQ(view.stat_pid, pid);
    CHECK_EQ(view.stat_priority, 20 + nice_value); CHECK_EQ(view.stat_nice, nice_value);
}

// Raw kernel ABI. All signals issued here remain blocked until dequeued or discarded.
void checkDispositions(RuntimeInstance& instance, GuestVA raw, GuestVA data) {
    using Action = std::array<uint64_t, 4>;
    const auto slot = data.value();
    auto change = [&](uint64_t number, uint64_t input, uint64_t output, uint64_t bytes = 8) -> int64_t {
        auto result = instance.callFunction(raw, {134, number, input, output, bytes, 0, 0});
        CHECK_RESULT(result);
        return result.ok() ? static_cast<int64_t>(result.value().return_value) : -1;
    };
    auto read = [&](unsigned number) {
        const Action sentinel{99, 99, 99, 99};
        CHECK_RESULT(instance.writeMemory(data, sentinel.data(), sizeof(sentinel)));
        CHECK_EQ(change(number, 0, slot), 0);
        Action value{};
        CHECK_RESULT(instance.readMemory(data, value.data(), sizeof(value)));
        return value;
    };
    const Action empty{};
    for (auto number : {9u, 19u}) {
        CHECK(read(number) == empty);
        CHECK_EQ(change(number, slot, 0), -22);
    }
    CHECK_EQ(change(0, 0, slot), -22);
    CHECK_EQ(change(65, 0, slot), -22);
    CHECK_EQ(change(64, slot, 0, 16), -22);
    const uint64_t end = slot + kGuestPageSize;
    CHECK_EQ(instance.permissionsAt(GuestVA{end}), PermNone);
    CHECK_EQ(change(64, end - 8, 0), -14);
    // Size validation precedes copy-in, which itself precedes signal validation.
    for (auto number : {0u, 9u, 19u, 65u}) {
        CHECK_EQ(change(number, end - 8, 0), -14);
        CHECK_EQ(change(number, end - 8, 0, 16), -22);
    }
    CHECK_EQ(change(64, 0, raw.value()), -14);
    const Action ignore{1, 0x10000000, 0, 0x200};
    Action requested = ignore;
    requested[1] |= 0x400; // SA_UNSUPPORTED
    requested[3] |= (1ULL << 8) | (1ULL << 18); // SIGKILL and SIGSTOP
    CHECK_RESULT(instance.writeMemory(data, requested.data(), sizeof(requested)));
    CHECK_EQ(change(64, slot, 1), -14);
    CHECK(read(64) == ignore); // copy-out failure follows the update
    CHECK_EQ(change(64, 1, 0), -14);
    CHECK(read(64) == ignore);
    CHECK_RESULT(instance.writeMemory(data, empty.data(), sizeof(empty)));
    CHECK_EQ(change(64, slot, slot), 0);
    Action previous{};
    CHECK_RESULT(instance.readMemory(data, previous.data(), sizeof(previous)));
    CHECK(previous == ignore);
    CHECK(read(64) == empty);

    auto mask = [&](uint64_t input, uint64_t output) -> int64_t {
        auto result = instance.callFunction(raw, {135, 2, input, output, 8, 0, 0});
        CHECK_RESULT(result);
        return result.ok() ? static_cast<int64_t>(result.value().return_value) : -1;
    };
    uint64_t original = 0;
    CHECK_EQ(mask(0, slot), 0);
    CHECK_RESULT(instance.readMemory(data, &original, sizeof(original)));
    CHECK_RESULT(instance.writeMemory(data, &requested[3], sizeof(requested[3])));
    CHECK_EQ(mask(slot, 1), -14);
    CHECK_EQ(mask(0, slot), 0);
    uint64_t blocked = 0;
    CHECK_RESULT(instance.readMemory(data, &blocked, sizeof(blocked)));
    CHECK_EQ(blocked, 0x200);
    const auto syscall = [&](const std::array<uint64_t, 8>& args) -> int64_t {
        auto result = instance.callFunction(raw, args);
        CHECK_RESULT(result);
        return result.ok() ? static_cast<int64_t>(result.value().return_value) : -1;
    };
    const auto pid = static_cast<uint64_t>(syscall({172})); // getpid
    const auto tid = static_cast<uint64_t>(syscall({178})); // gettid
    const auto saved_win = read(28);
    constexpr uint64_t signals = (1U << 9) | (1U << 11) | (1U << 27); // USR1, USR2, WINCH
    constexpr uint64_t rtmax = uint64_t{1} << 63; // ARM64 SIGRTMAX
    constexpr uint64_t sigsys = 1U << 30;
    const uint64_t wait_args[] = {signals | rtmax | sigsys, 0, 0}; // mask and zero timespec
    CHECK_RESULT(instance.writeMemory(data + 64, wait_args, sizeof(wait_args)));
    CHECK_EQ(mask(slot + 64, 0), 0);
    const auto poll = [&](uint64_t info = 0) {
        return syscall({137, slot + 64, info, slot + 72, 8}); // rt_sigtimedwait
    };
    const auto checkPending = [&](uint64_t expected, uint64_t bytes = 8) {
        const uint64_t sentinel = UINT64_MAX;
        CHECK_RESULT(instance.writeMemory(data + 96, &sentinel, sizeof(sentinel)));
        CHECK_EQ(syscall({136, slot + 96, bytes}), 0); // rt_sigpending
        uint64_t value = 0;
        CHECK_RESULT(instance.readMemory(data + 96, &value, sizeof(value)));
        CHECK_EQ(value, expected);
    };
    checkPending(0);
    // Two queued real-time signals occupy one bit until the last dequeue.
    CHECK_EQ(syscall({130, tid, 64}), 0);
    CHECK_EQ(syscall({130, tid, 64}), 0);
    checkPending(rtmax);
    checkPending(uint64_t{0xff} << 56, 7); // leave the sentinel's high byte intact
    CHECK_EQ(poll(), 64);
    checkPending(rtmax);
    CHECK_EQ(poll(), 64);
    checkPending(0);
    CHECK_EQ(poll(), -11);
    CHECK_EQ(mask(0, slot), 0);
    CHECK_RESULT(instance.readMemory(data, &blocked, sizeof(blocked)));
    CHECK_EQ(blocked, wait_args[0]);

    // Linux prioritizes synchronous signal numbers within each queue even
    // for user-generated signals. The private queue still precedes the shared one.
    for (auto number : {10u, 31u}) CHECK_EQ(syscall({129, pid, number}), 0);
    for (auto number : {12u, 10u, 31u}) CHECK_EQ(syscall({130, tid, number}), 0);
    CHECK_EQ(poll(), 31);
    CHECK_EQ(poll(), 10);
    CHECK_EQ(poll(), 12);
    checkPending(sigsys | (1U << 9));
    CHECK_EQ(poll(), 31);
    CHECK_EQ(poll(), 10);
    CHECK_EQ(poll(), -11);

    CHECK_EQ(syscall({130, tid, 12}), 0); // thread-only
    checkPending(1U << 11);
    // An invalid timeout must leave the signal pending. A valid timespec
    // larger than ktime_t saturates and still allows an immediate dequeue.
    const int64_t invalid_timeout[] = {0, 1000000000};
    const int64_t large_timeout[] = {INT64_MAX, 0};
    CHECK_RESULT(instance.writeMemory(data + 112, invalid_timeout, sizeof(invalid_timeout)));
    CHECK_EQ(syscall({137, slot + 64, 0, slot + 112, 8}), -22);
    checkPending(1U << 11);
    CHECK_RESULT(instance.writeMemory(data + 112, large_timeout, sizeof(large_timeout)));
    CHECK_EQ(syscall({137, slot + 64, 0, slot + 112, 8}), 12);
    checkPending(0);

    CHECK_EQ(syscall({130, tid, 12}), 0);
    CHECK_EQ(poll(), 12);
    checkPending(0);
    // Queue each standard signal both process-wide and on the calling thread.
    for (auto number : {10u, 12u, 28u}) {
        CHECK_EQ(syscall({129, pid, number}), 0); // kill
        if (number == 10) { checkPending(1U << 9); } // process-only
        CHECK_EQ(syscall({130, tid, number}), 0); // tkill
    }
    checkPending(signals);
    checkPending((UINT64_MAX & ~uint64_t{0xffff}) | (signals & 0xffff), 2);
    CHECK_EQ(syscall({136, 0, 0}), 0);
    CHECK_EQ(syscall({136, 0, 9}), -22); // size before address
    CHECK_EQ(syscall({136, 0, 8}), -14);
    CHECK_EQ(syscall({136, end - 1, 2}), -14);
    checkPending(signals);
    CHECK_RESULT(instance.writeMemory(data, ignore.data(), sizeof(ignore)));
    CHECK_EQ(change(10, slot, 0), 0); // SIG_IGN discards both USR1 entries.
    CHECK_RESULT(instance.writeMemory(data, empty.data(), sizeof(empty)));
    CHECK_EQ(change(28, slot, 0), 0); // SIG_DFL ignores WINCH.
    CHECK_EQ(change(12, slot, 0), 0); // SIG_DFL does not ignore USR2.
    checkPending(1U << 11);

    // Blocked signals queue even under SIG_IGN (USR1) or a default-ignore
    // disposition (WINCH). Reblocking must not resurrect either queue.
    for (auto number : {10u, 28u}) {
        CHECK_EQ(syscall({129, pid, number}), 0);
        CHECK_EQ(syscall({130, tid, number}), 0);
    }
    checkPending(signals);
    constexpr uint64_t winch = 1U << 27;
    CHECK_RESULT(instance.writeMemory(data, &winch, sizeof(winch)));
    CHECK_EQ(syscall({135, 1, slot, 0, 8}), 0); // SIG_UNBLOCK
    CHECK_EQ(syscall({135, 0, slot, 0, 8}), 0); // SIG_BLOCK
    checkPending(signals & ~winch); // USR1 is still blocked and pending.

    // SIG_SETMASK takes effect even if copying the old mask out fails.
    const uint64_t without_usr1 = wait_args[0] & ~(uint64_t{1} << 9);
    CHECK_RESULT(instance.writeMemory(data, &without_usr1, sizeof(without_usr1)));
    CHECK_EQ(mask(slot, 1), -14);
    CHECK_EQ(mask(slot + 64, slot), 0);
    CHECK_RESULT(instance.readMemory(data, &blocked, sizeof(blocked)));
    CHECK_EQ(blocked, without_usr1);
    checkPending(1U << 11); // Both USR2 entries must remain available below.

    auto unreadable = instance.mapMemory(kGuestPageSize, PermWrite, "signal-input-write-only");
    CHECK_RESULT(unreadable);
    if (unreadable.ok()) {
        const auto bad = unreadable.value().value();
        CHECK_EQ(syscall({137, bad, 0, slot + 72, 8}), -14);
        CHECK_EQ(syscall({137, slot + 64, 0, bad, 8}), -14);
        CHECK_EQ(syscall({133, bad, 8}), -14); // rt_sigsuspend
    }
    // Input faults precede dequeue.
    CHECK_EQ(poll(), 12);
    checkPending(1U << 11); // one USR2 still pending
    CHECK_EQ(poll(), 12);
    CHECK_EQ(poll(), -11);
    checkPending(0);
    auto page = instance.mapMemory(kGuestPageSize, PermRead, "mask-readonly");
    CHECK_RESULT(page);
    if (page.ok()) {
        CHECK_EQ(mask(0, page.value().value()), -14);
        CHECK_EQ(syscall({129, pid, 12}), 0);
        CHECK_EQ(syscall({136, page.value().value(), 8}), -14);
        checkPending(1U << 11);
        CHECK_EQ(poll(page.value().value()), -14); // copy-out fails after dequeue
        CHECK_EQ(poll(), -11);
    }
    CHECK_RESULT(instance.writeMemory(data, saved_win.data(), sizeof(saved_win)));
    CHECK_EQ(change(28, slot, 0), 0);
    CHECK_RESULT(instance.writeMemory(data, &original, sizeof(original)));
    CHECK_EQ(mask(slot, 0), 0);

    // The worker forks with both dispositions. Only SIG_IGN survives exec.
    CHECK_RESULT(instance.writeMemory(data, ignore.data(), sizeof(ignore)));
    CHECK_EQ(change(10, slot, 0), 0);
    const Action caught{raw.value(), 0x10000000, 0, 0x200};
    CHECK_RESULT(instance.writeMemory(data, caught.data(), sizeof(caught)));
    CHECK_EQ(change(12, slot, 0), 0);
    CHECK(read(10) == ignore);
    CHECK(read(12) == caught);
}

void checkPrctlNameBoundaries(RuntimeInstance& instance, GuestVA prctl, GuestVA errno_fn) {
    auto page = instance.mapMemory(kGuestPageSize, PermReadWrite, "prctl-name-boundary");
    CHECK_RESULT(page);
    if (!page.ok()) { return; }
    const uint64_t end = page.value().value() + kGuestPageSize;
    CHECK_EQ(instance.permissionsAt(GuestVA{end}), PermNone);
    if (instance.permissionsAt(GuestVA{end}) != PermNone) { return; }
    auto invoke = [&](uint64_t option, GuestVA address, int32_t expected) -> bool {
        auto called = instance.callFunction(prctl, {option, address.value(), 0, 0, 0});
        CHECK_RESULT(called);
        if (!called.ok()) { return false; }
        CHECK_EQ(static_cast<int32_t>(called.value().return_value), expected);
        return true;
    };
    auto check_errno = [&] {
        auto called = instance.callFunction(errno_fn);
        CHECK_RESULT(called);
        if (!called.ok()) { return; }
        int32_t value = 0;
        CHECK_RESULT(instance.readMemory(GuestVA{called.value().return_value}, &value, sizeof(value)));
        CHECK_EQ(value, 14);
    };
    auto check_name = [&](const std::array<char, 16>& expected) {
        if (!invoke(16, GuestVA{end - 16}, 0)) { return; }
        std::array<char, 16> actual{};
        CHECK_RESULT(instance.readMemory(GuestVA{end - 16}, actual.data(), actual.size()));
        CHECK(actual == expected);
        CHECK_EQ(actual[15], 0);
    };
    const char terminator = '\0';
    CHECK_RESULT(instance.writeMemory(GuestVA{end - 1}, &terminator, sizeof(terminator)));
    if (!invoke(15, GuestVA{end - 1}, 0)) { return; }
    check_name({});
    std::array<char, 16> expected{};
    std::memcpy(expected.data(), "123456789abcdef", 15);
    CHECK_RESULT(instance.writeMemory(GuestVA{end - 15}, expected.data(), 15));
    if (!invoke(15, GuestVA{end - 15}, 0)) { return; }
    check_name(expected);
    // These fourteen non-NUL bytes are followed by an unmapped page. A failed
    // SET must leave the previous complete name intact.
    CHECK_RESULT(instance.writeMemory(GuestVA{end - 14}, expected.data(), 14));
    if (!invoke(15, GuestVA{end - 14}, -1)) { return; }
    check_errno();
    check_name(expected);
    if (!invoke(16, GuestVA{end - 15}, -1)) { return; }
    check_errno();
}

Result<GuestVA> prepareDispositions(RuntimeInstance& instance) {
    auto raw = instance.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
    if (!raw.ok()) return raw.error();
    auto syscall = instance.lookupSymbol(raw.value(), "vfs_syscall");
    if (!syscall.ok()) return syscall.error();
    auto data = instance.mapMemory(kGuestPageSize, PermReadWrite, "worker-fork-state");
    if (!data.ok()) return data.error();
    checkDispositions(instance, syscall.value(), data.value());
    return data;
}

void checkRawDispositions() {
    auto instance = RuntimeInstance::create();
    CHECK_RESULT(instance);
    if (instance.ok()) CHECK_RESULT(prepareDispositions(*instance.value()));
}

void checkWorkerFork() {
    static_assert(sizeof(unsigned long long) == 8);
    static_assert(sizeof(ThreadCommView) == 112);
    static_assert(sizeof(ThreadForkReport) == 408);
    static_assert(sizeof(ThreadForkFixture) == 1320);
    const std::filesystem::path alias_path = std::filesystem::path(DUCKEMU_BLOB_DIR) / "comm-exec-alias";
    std::error_code alias_error;
    const auto alias_status = std::filesystem::symlink_status(alias_path, alias_error);
    CHECK(!alias_error || alias_error == std::errc::no_such_file_or_directory);
    CHECK(!std::filesystem::exists(alias_status));
    if ((alias_error && alias_error != std::errc::no_such_file_or_directory) ||
        std::filesystem::exists(alias_status)) { return; }
    std::filesystem::create_symlink("02_exit_group.elf", alias_path, alias_error);
    CHECK(!alias_error);
    if (alias_error) { return; }
    struct ScopedExecAlias {
        std::filesystem::path path;
        ~ScopedExecAlias() {
            std::error_code error;
            const bool removed = std::filesystem::remove(path, error);
            CHECK(!error); CHECK(removed);
        }
    } scoped_alias{alias_path};
    auto config = romForkConfig();
    config.tid = config.pid;
    config.filesystem_roots = { DUCKEMU_BLOB_DIR };
    config.trace_path = test::tracePath("10f_worker_fork.log");
    auto instance = RuntimeInstance::create(config);
    CHECK_RESULT(instance);
    if (!instance.ok()) { return; }
    auto libc = instance.value()->loadLibrary(std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so");
    CHECK_RESULT(libc);
    if (!libc.ok()) { return; }
    auto tls = instance.value()->loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libtlsdtv.so");
    auto library = instance.value()->loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libev.so");
    CHECK_RESULT(tls); CHECK_RESULT(library);
    if (!tls.ok() || !library.ok()) { return; }
    auto lookup = [&](const char* name) -> uint64_t {
        auto symbol = instance.value()->lookupSymbol(name);
        CHECK_RESULT(symbol);
        return symbol.ok() ? symbol.value().value() : 0;
    };
    ThreadForkFixture state{};
    state.pthread_create_fn = lookup("pthread_create");
    state.pthread_join_fn = lookup("pthread_join");
    state.fork_fn = lookup("fork");
    state.pthread_self_fn = lookup("pthread_self");
    state.pthread_gettid_fn = lookup("pthread_gettid_np");
    state.errno_fn = lookup("__errno");
    state.tls_get_fn = lookup("dtv_get");
    state.tls_set_fn = lookup("dtv_set");
    state.prctl_fn = lookup("prctl");
    state.execve_fn = lookup("execve");
    const uint64_t entry = lookup("thread_fork_checks");
    if (entry == 0 || state.pthread_create_fn == 0 || state.pthread_join_fn == 0 ||
        state.fork_fn == 0 || state.pthread_self_fn == 0 || state.pthread_gettid_fn == 0 ||
        state.errno_fn == 0 || state.tls_get_fn == 0 || state.tls_set_fn == 0 ||
        state.prctl_fn == 0 || state.execve_fn == 0) { return; }
    auto data = prepareDispositions(*instance.value());
    CHECK_RESULT(data);
    if (!data.ok()) return;
    uint64_t string_at = data.value().value() + sizeof(state);
    auto store_string = [&](const char* text) -> uint64_t {
        const uint64_t address = string_at;
        const size_t size = std::strlen(text) + 1;
        CHECK(string_at + size <= data.value().value() + kGuestPageSize);
        auto written = instance.value()->writeMemory(GuestVA{address}, text, size);
        CHECK_RESULT(written);
        string_at += size;
        return written.ok() ? address : 0;
    };
    state.exec_path = store_string("/comm-exec-alias");
    state.exec_argv0 = store_string("distinct-argv0");
    state.exec_expected_comm = store_string("comm-exec-alias");
    state.exec_expected_exe = store_string("/02_exit_group.elf");
    if (state.exec_path == 0 || state.exec_argv0 == 0 || state.exec_expected_comm == 0 ||
        state.exec_expected_exe == 0) { return; }
    CHECK_RESULT(instance.value()->writeMemory(data.value(), &state, sizeof(state)));
    auto called = instance.value()->callFunction(GuestVA{entry}, {data.value().value()});
    CHECK_RESULT(called);
    if (called.ok()) { CHECK_EQ(static_cast<int64_t>(called.value().return_value), 0); }
    CHECK_RESULT(instance.value()->readMemory(data.value(), &state, sizeof(state)));
    std::printf("  worker fork: main TP=0x%llx caller TP=0x%llx child TP=0x%llx, fork=%lld bad-tid-pid=%lld wait=%lld status=%lld bytes=%lld worker=%lld\n",
        state.main_tp, state.worker_tp, state.child.tp, state.fork_pid, state.bad_tid_pid,
        state.wait_pid, state.wait_status, state.report_bytes, state.worker_result);
    CHECK_EQ(state.create_result, 0); CHECK_EQ(state.join_result, 0); CHECK_EQ(state.worker_result, 0);
    CHECK(state.bad_tid_pid > 0 && state.bad_tid_pid != state.fork_pid);
    CHECK(state.fork_pid > 0);
    CHECK_EQ(state.wait_pid, state.fork_pid); CHECK_EQ(state.wait_status, 0);
    CHECK_EQ(state.report_bytes, sizeof(ThreadForkReport));
    CHECK(state.main_tp != state.worker_tp); CHECK(state.main_sp != state.worker_sp);
    CHECK_EQ(state.child.tp, state.worker_tp); CHECK_EQ(state.child.sp, state.worker_sp);
    CHECK_EQ(state.child.local_address, state.worker_local_address);
    CHECK_EQ(state.child.pid, state.fork_pid); CHECK_EQ(state.child.tid, state.fork_pid);
    CHECK_EQ(state.child.pthread_tid, state.fork_pid); CHECK_EQ(state.child.thread_count, 1);
    CHECK_EQ(state.child.signal_mask, state.worker_mask);
    CHECK((state.worker_mask & 0x200) != 0); CHECK_EQ(state.main_mask & 0x200, 0);
    CHECK_EQ(state.main_mask_after, state.main_mask);
    CHECK_EQ(state.worker_tls_before, 29); CHECK_EQ(state.worker_tls_after, 29);
    CHECK_EQ(state.child.tls_before, 29); CHECK_EQ(state.child.tls_after, 47);
    CHECK_EQ(state.worker_errno_before, 73); CHECK_EQ(state.worker_errno_after, 73);
    CHECK_EQ(state.child.errno_before, 73); CHECK_EQ(state.child.errno_after, 91);
    CHECK_EQ(state.worker_local_after, 123);
    CHECK_EQ(state.child.local_before, 123); CHECK_EQ(state.child.local_after, 456);
    CHECK_EQ(state.main_tls_after, 13); CHECK_EQ(state.main_errno_after, 41);
    CHECK_EQ(state.main_name_set_result, 0); CHECK_EQ(state.main_name_after_result, 0);
    CHECK_EQ(state.worker_name_initial_result, 0); CHECK_EQ(state.worker_name_set_result, 0);
    CHECK_EQ(state.worker_name_before_result, 0); CHECK_EQ(state.worker_name_after_result, 0);
    checkThreadName(state.main_name_after, "comm-main");
    checkThreadName(state.worker_name_initial, "comm-main");
    checkThreadName(state.worker_name_before, "comm-worker");
    checkThreadName(state.worker_name_after, "comm-worker");
    CHECK(state.worker_tid != config.tid);
    CHECK_EQ(state.main_priority_set, 0);
    CHECK_EQ(state.worker_priority_initial, 18);
    CHECK_EQ(state.worker_priority_set, 0);
    CHECK_EQ(state.leader_priority_set, 0);
    CHECK_EQ(state.child.inherited_priority, 15);
    CHECK_EQ(state.child.setpriority_result, 0);
    CHECK_EQ(state.worker_priority_after, 15);
    CHECK_EQ(state.retired_priority, -3); // ESRCH after pthread_join
    checkThreadCommView(state.main_process_comm, "comm-main", config.pid, config.pid, 3);
    checkThreadCommView(state.main_thread_comm, "comm-main", config.tid, config.pid, 3);
    checkThreadCommView(state.worker_process_comm, "comm-main", config.pid, config.pid, 3);
    checkThreadCommView(state.worker_thread_comm, "comm-worker", state.worker_tid, config.pid, 5);
    CHECK_EQ(state.child.name_before_result, 0); CHECK_EQ(state.child.name_set_result, 0);
    CHECK_EQ(state.child.name_after_result, 0);
    checkThreadName(state.child.name_before, "comm-worker");
    checkThreadName(state.child.name_after, "comm-child");
    checkThreadCommView(state.child.process_comm, "comm-child", state.child.pid, state.child.pid, 7);
    checkThreadCommView(state.child.thread_comm, "comm-child", state.child.pid, state.child.pid, 7);
    const auto children = instance.value()->processes();
    CHECK_EQ(children.size(), 2u);
    for (const auto& child : children) {
        CHECK(child.state == "exited" && child.reaped && child.error.empty());
        CHECK(child.pid == state.bad_tid_pid || child.pid == state.fork_pid);
        CHECK_EQ(child.status, child.pid == state.bad_tid_pid ? 101 << 8 : 0);
    }
    checkPrctlNameBoundaries(*instance.value(), GuestVA{state.prctl_fn}, GuestVA{state.errno_fn});
    auto trace = readTrace(config.trace_path);
    CHECK_RESULT(trace);
    if (trace.ok()) {
        CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [&](const auto& event) {
            return event.name == "clone" && (event.args[0] & 0x10100) == 0 &&
                static_cast<int64_t>(event.result) == state.fork_pid && event.tid == state.worker_tid;
        }), 1);
        CHECK_EQ(std::count_if(trace.value().begin(), trace.value().end(), [&](const auto& event) {
            return event.name == "clone" && event.args[0] == 0x100011 && event.args[2] == 1 &&
                static_cast<int64_t>(event.result) == state.bad_tid_pid && event.tid == state.worker_tid;
        }), 1);
    }
}

} // namespace

int main(int argc, char** argv) {
    const bool source_only = argc == 2 && std::string_view(argv[1]) == "--source-only";
    if (argc != 1 && !source_only) return 2;
    checkSignals(0);
    checkSignals(1);
    checkSignals(2);
    checkSignals(3);
    checkSignals(4);
    checkSignals(5);
    checkSignals(6);
    checkSignals(7);
    checkSignals(16);
    checkSignals(17);
    checkSignals(18);
    checkSignals(19);
    checkSignals(20);
    checkSignals(21);
    if (!source_only) {
        checkNestedExit();
        checkNestedChildShutdown();
    }
    checkAutoReap(false);
    checkAutoReap(true);
    checkChildExit(ChildExit::SelfKill);
    checkChildExit(ChildExit::Normal);
    checkChildExit(ChildExit::ParentKill);
    checkChildExit(ChildExit::EarlyKill);
    checkChildExit(ChildExit::ExecKill);
    checkExecLinkerConfig();
    checkFailedExecRetirement();
    checkExit137(false);
    checkExit137(true);
    checkTaskTree("");
    checkTaskTree("exec");
    checkTaskTree("exec", true);
    checkTaskTree("null");
    checkTaskTree("vector");
    checkTaskTree("bad");
    checkTaskTree("guard");
    checkTaskTree("tid");
    checkWipeOnFork();
    checkForkSharedFile();
    checkForkModuleLayout();
    if (!source_only) {
        checkForkChildTls();
        checkForkWithTlsDestructors();
    }
    checkForkRejectedState();
    checkForkBlockingPipe();
    checkNonblockingPipe(false);
    checkNonblockingPipe(true);
    checkCancelledPipeSubscription();
    checkUnsupportedCloneArguments();
    if (source_only) checkRawDispositions();
    else checkWorkerFork();
    return test::finish("10f_process_signals");
}
