// SPDX-License-Identifier: GPL-2.0-only
// M4.6 S3: VFS + /proc. The ROM libc runs its preinit through the VFS (the
// last three unsupported syscalls were openat/faccessat/newfstatat); this gate
// then drives the same syscalls from guest libc wrappers:
//   - open/read/close of generated /proc/self/{maps,status,auxv}
//   - stat/access, including the errno paths
//   - read-only file mmap from a mounted host root

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <string>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace {

constexpr uint32_t kPid = 1000;
constexpr uint32_t kTid = 1;

constexpr uint64_t kO_RdOnly = 0;
constexpr uint64_t kO_WrOnly = 1;
constexpr uint64_t kProtRead = 1;
constexpr uint64_t kMapPrivate = 2;
constexpr uint64_t kF_OK = 0;
constexpr uint64_t kR_OK = 4;
constexpr uint64_t kInvalidResult = static_cast<uint64_t>(-1);

constexpr uint64_t kPathSlot = 0x100;
constexpr uint64_t kReadBufferSize = 0x2000;
constexpr uint64_t kStatSize = 128;
constexpr uint64_t kStatModeOffset = 16;
constexpr uint64_t kStatSizeOffset = 48;
constexpr uint32_t kModeTypeMask = 0170000;
constexpr uint32_t kModeRegular = 0100000;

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

// int-returning libc wrappers leave only w0 meaningful (-1 arrives as
// 0x00000000ffffffff); ssize_t-returning ones sign-extend. Both fail here.
bool failed(uint64_t value) {
    return static_cast<int32_t>(value) == -1;
}

} // namespace

int main() {
    RuntimeConfig config;
    config.pid = kPid;
    config.tid = kTid;
    config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64 };
    config.filesystem_roots = { DUCKEMU_ROM_SYMBOLS };

    auto created = RuntimeInstance::create(config);
    CHECK_RESULT(created);
    if (!created.ok()) {
        return test::finish("04c_vfs");
    }
    RuntimeInstance& instance = *created.value();

    auto libc = instance.loadLibrary(romLibc());
    CHECK_RESULT(libc);
    if (!libc.ok()) {
        std::printf("  libc error: %s\n", libc.error().message.c_str());
        return test::finish("04c_vfs");
    }
    const uint64_t handle = libc.value();

    struct Functions {
        GuestVA open;
        GuestVA read;
        GuestVA close;
        GuestVA lseek;
        GuestVA prctl;
        GuestVA syscall;
        GuestVA errno_fn;
        GuestVA stat;
        GuestVA access;
        GuestVA mmap;
        GuestVA munmap;
    } functions{};

    const struct {
        const char* symbol;
        GuestVA* slot;
    } lookups[] = {
        { "open", &functions.open },
        { "read", &functions.read },
        { "close", &functions.close },
        { "lseek", &functions.lseek },
        { "prctl", &functions.prctl },
        { "syscall", &functions.syscall },
        { "__errno", &functions.errno_fn },
        { "stat", &functions.stat },
        { "access", &functions.access },
        { "mmap", &functions.mmap },
        { "munmap", &functions.munmap },
    };
    for (const auto& lookup : lookups) {
        auto found = instance.lookupSymbol(handle, lookup.symbol);
        CHECK_RESULT(found);
        if (!found.ok()) {
            return test::finish("04c_vfs");
        }
        *lookup.slot = found.value();
    }

    auto path_page = instance.mapMemory(kGuestPageSize, PermReadWrite, "vfs-paths");
    auto buffer_page = instance.mapMemory(kReadBufferSize, PermReadWrite, "vfs-buffer");
    auto stat_page = instance.mapMemory(kStatSize, PermReadWrite, "vfs-stat");
    CHECK_RESULT(path_page);
    CHECK_RESULT(buffer_page);
    CHECK_RESULT(stat_page);
    if (!path_page.ok() || !buffer_page.ok() || !stat_page.ok()) {
        return test::finish("04c_vfs");
    }

    const uint64_t paths = path_page.value().value();
    const uint64_t buffer = buffer_page.value().value();
    const uint64_t stat_buffer = stat_page.value().value();

    uint64_t next_path = 0;
    const auto writePath = [&](const std::string& path) {
        const uint64_t address = paths + next_path;
        next_path += kPathSlot;
        CHECK_RESULT(instance.writeMemory(GuestVA{ address }, path.c_str(),
                                          path.size() + 1));
        return address;
    };

    const uint64_t maps_path = writePath("/proc/self/maps");
    const uint64_t status_path = writePath("/proc/self/status");
    const uint64_t auxv_path = writePath("/proc/self/auxv");
    const uint64_t missing_path = writePath("/proc/self/does-not-exist");
    const uint64_t libc_path = writePath("/system/lib64/bootstrap/libc.so");

    const auto errnoAddress = callGuest(instance, functions.errno_fn, {});
    CHECK(errnoAddress != 0);
    const auto guestErrno = [&]() {
        int32_t value = 0;
        readGuest(instance, errnoAddress, &value, sizeof(value));
        return value;
    };
    const auto readText = [&](uint64_t fd) {
        std::array<char, kReadBufferSize> chunk{};
        std::string text;
        for (;;) {
            const auto n = callGuest(instance, functions.read, { fd, buffer, chunk.size() });
            CHECK(n <= chunk.size());
            if (n == 0 || n > chunk.size()) break;
            if (!readGuest(instance, buffer, chunk.data(), n)) break;
            text.append(chunk.data(), n);
        }
        return text;
    };

    // 1. Zero inode size does not imply EOF. A bad destination must not
    // advance the cursor when the first record is still available.
    const auto maps_fd = callGuest(instance, functions.open, { maps_path, kO_RdOnly, 0 });
    CHECK(!failed(maps_fd) && maps_fd >= 3);
    if (!failed(maps_fd) && maps_fd >= 3) {
        CHECK_EQ(callGuest(instance, functions.read, { maps_fd, 0, 0 }), 0);
        CHECK(failed(callGuest(instance, functions.read, { maps_fd, 0, 1 })));
        CHECK_EQ(guestErrno(), EFAULT);
        CHECK_EQ(callGuest(instance, functions.lseek, { maps_fd, 0, SEEK_CUR }), 0);
        const auto maps = readText(maps_fd);
        CHECK(maps.find("libc.so") != std::string::npos);
        CHECK(maps.find("rw-p") != std::string::npos);
        CHECK(maps.find("vfs-refresh") == std::string::npos);
        CHECK_EQ(callGuest(instance, functions.read, { maps_fd, 0, 1 }), 0);

        auto extra = instance.mapMemory(kGuestPageSize, PermReadWrite, "vfs-refresh");
        CHECK_RESULT(extra);
        CHECK_EQ(callGuest(instance, functions.lseek, { maps_fd, 0, SEEK_SET }), 0);
        CHECK(readText(maps_fd).find("vfs-refresh") != std::string::npos);
        CHECK_EQ(callGuest(instance, functions.close, { maps_fd }), 0);
        CHECK(failed(callGuest(instance, functions.read, { maps_fd, buffer, 16 })));
        CHECK_EQ(guestErrno(), EBADF);
    }

    // 2. stat / access.
    for (const auto path : { maps_path, status_path }) {
        CHECK_EQ(callGuest(instance, functions.stat, { path, stat_buffer }), 0);
        uint32_t mode = 0;
        uint64_t size = 0;
        readGuest(instance, stat_buffer + kStatModeOffset, &mode, sizeof(mode));
        readGuest(instance, stat_buffer + kStatSizeOffset, &size, sizeof(size));
        CHECK_EQ(mode & kModeTypeMask, kModeRegular);
        CHECK_EQ(size, 0);
    }
    CHECK_EQ(callGuest(instance, functions.access, { maps_path, kR_OK }), 0);
    CHECK(failed(callGuest(instance, functions.access, { missing_path, kF_OK })));
    CHECK(failed(callGuest(instance, functions.stat, { missing_path, stat_buffer })));

    // The fixture deliberately assigns different process and thread IDs.
    const auto tasks = writePath("/proc/self/task");
    const auto tid = std::to_string(kTid);
    const auto task = "/proc/self/task/" + tid;
    const auto directory = callGuest(instance, functions.open, { tasks, kO_RdOnly, 0 });
    CHECK(!failed(directory) && directory >= 3);
    if (!failed(directory) && directory >= 3) {
        // A 24-byte ARM64 linux_dirent64 fits one of these short names.
        for (const auto& name : { std::string("."), std::string(".."), tid }) {
            constexpr uint64_t getdents64 = 61;
            std::array<char, 24> entry{};
            CHECK_EQ(callGuest(instance, functions.syscall, { getdents64, directory, buffer, entry.size() }),
                     entry.size());
            readGuest(instance, buffer, entry.data(), entry.size());
            CHECK_EQ(entry[18], 4 /* DT_DIR */);
            CHECK_TEXT(std::string(entry.data() + 19, name.size()), name);
            CHECK_EQ(entry[19 + name.size()], 0);
        }
        CHECK_EQ(callGuest(instance, functions.close, { directory }), 0);
    }
    CHECK_EQ(callGuest(instance, functions.stat, { writePath(task), stat_buffer }), 0);
    uint32_t mode = 0;
    readGuest(instance, stat_buffer + kStatModeOffset, &mode, sizeof(mode));
    CHECK_EQ(mode & kModeTypeMask, 0040000 /* S_IFDIR */);
    const auto invalid = writePath("/proc/self/task/" + std::to_string(kTid + 1) + "/status");
    CHECK(failed(callGuest(instance, functions.open, { invalid, kO_RdOnly, 0 })));
    CHECK_EQ(guestErrno(), ENOENT);
    const auto task_fd = callGuest(instance, functions.open, { writePath(task + "/status"), kO_RdOnly, 0 });
    CHECK(!failed(task_fd) && task_fd >= 3);
    if (!failed(task_fd) && task_fd >= 3) {
        const auto status = readText(task_fd);
        CHECK(status.find("\nTgid:\t" + std::to_string(kPid) + "\n") != std::string::npos);
        CHECK(status.find("\nPid:\t" + tid + "\n") != std::string::npos);
        CHECK_EQ(callGuest(instance, functions.close, { task_fd }), 0);
    }

    const auto comm_path = writePath("/proc/thread-self/comm");
    const auto comm = callGuest(instance, functions.open, { comm_path, kO_RdOnly, 0 });
    CHECK(!failed(comm) && comm >= 3);
    if (!failed(comm) && comm >= 3) {
        const auto original = readText(comm);
        CHECK(!original.empty() && original != "vfs-renamed\n");
        constexpr uint64_t setName = 15; // PR_SET_NAME
        CHECK_EQ(callGuest(instance, functions.prctl, { setName, writePath("vfs-renamed") }), 0);
        CHECK_EQ(callGuest(instance, functions.lseek, { comm, 0, SEEK_SET }), 0);
        CHECK_TEXT(readText(comm), "vfs-renamed\n");
        CHECK_EQ(callGuest(instance, functions.close, { comm }), 0);
    }

    // 3. /proc/self/auxv: AT_PAGESZ must carry 0x1000.
    const uint64_t auxv_fd = callGuest(instance, functions.open,
                                       { auxv_path, kO_RdOnly, 0 });
    CHECK(auxv_fd >= 3);
    if (auxv_fd >= 3) {
        const uint64_t bytes = callGuest(instance, functions.read,
                                         { auxv_fd, buffer, 512 });
        CHECK(bytes >= 16);
        if (bytes >= 16) {
            uint64_t words[64] = {};
            const uint64_t count = bytes < sizeof(words) ? bytes : sizeof(words);
            readGuest(instance, buffer, words, count);
            bool pagesz_ok = false;
            for (uint64_t i = 0; i + 1 < count / 8; i += 2) {
                if (words[i] == 0) {
                    break;
                }
                if (words[i] == 6 /* AT_PAGESZ */) {
                    pagesz_ok = words[i + 1] == kGuestPageSize;
                }
            }
            CHECK(pagesz_ok);
        }
        CHECK_EQ(callGuest(instance, functions.close, { auxv_fd }), 0);
    }

    // 4. Read-only open + file mmap from the mounted root.
    const uint64_t libc_fd = callGuest(instance, functions.open,
                                       { libc_path, kO_RdOnly, 0 });
    std::printf("  open(/system/lib64/bootstrap/libc.so)=%lld\n",
                static_cast<long long>(libc_fd));
    CHECK(libc_fd >= 3);
    if (libc_fd >= 3) {
        const uint64_t mapped = callGuest(instance, functions.mmap,
                                          { 0, 0x1000, kProtRead, kMapPrivate, libc_fd, 0 });
        std::printf("  mmap(libc.so, 0x1000)=0x%llx\n",
                    static_cast<unsigned long long>(mapped));
        CHECK(mapped != 0 && mapped != kInvalidResult);
        if (mapped != 0 && mapped != kInvalidResult) {
            uint32_t magic = 0;
            readGuest(instance, mapped, &magic, sizeof(magic));
            CHECK_EQ(magic, 0x464c457fU); // "\x7fELF"
            CHECK_EQ(callGuest(instance, functions.munmap, { mapped, 0x1000 }), 0);
        }
        CHECK_EQ(callGuest(instance, functions.close, { libc_fd }), 0);
    }

    // 5. Write access is refused: the roots are read-only.
    CHECK(failed(callGuest(instance, functions.open, { maps_path, kO_WrOnly, 0 })));

    return test::finish("04c_vfs");
}
