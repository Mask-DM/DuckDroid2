// SPDX-License-Identifier: GPL-2.0-only
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <string>
#include <sys/socket.h>

#include "runtime/memory/address_space.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/svc/syscall_decode.hpp"
#include "runtime/svc/syscall_names.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using GuestVA = duckemu::GuestVA;
using duckemu::runtime::PermReadWrite;
using duckemu::runtime::RuntimeMemory;
using duckemu::runtime::svc::decodeSyscallArgs;

namespace {

void testArm64Uapi() {
    using namespace duckemu::runtime::svc;
    CHECK_EQ(kSysRead, 63);
    CHECK_EQ(kSysNewfstatat, 79);
    CHECK_EQ(kSysMmap, 222);
    CHECK_EQ(kEbadf, 9);
    CHECK_EQ(kEwouldblock, kEagain);
    CHECK(syscallName(0) == "io_setup");
    CHECK(syscallName(kSysNewfstatat) == "newfstatat");
    CHECK(syscallName(kSysMmap) == "mmap");
    CHECK(syscallName(kSysRtSigaction) == "rt_sigaction");
    CHECK(syscallName(244).empty());  // __NR_arch_specific_syscall
    CHECK(syscallName(300).empty());  // gap in the ARM64 table
    CHECK(syscallName(461) == "lsm_list_modules");
    CHECK_EQ(kSysMseal, 462);
    CHECK(syscallName(kSysMseal) == "mseal");
    CHECK(syscallName(463).empty());
    CHECK(syscallName(UINT32_MAX).empty());
}

constexpr uint64_t kNegative(int64_t value) {
    return static_cast<uint64_t>(value);
}

// Two pages: the second one holds the strings and buffers the calls point at,
// so a pointer just past its end is unmapped.
struct Guest {
    RuntimeMemory memory;
    uint64_t base = 0;

    Guest() {
        const auto mapped = memory.map(0x2000, PermReadWrite, "decode-test");
        CHECK_RESULT(mapped);
        if (mapped.ok()) {
            base = mapped.value().value() + 0x1000;
        }
    }

    uint64_t put(uint64_t offset, const std::string& bytes) {
        CHECK_RESULT(memory.write(GuestVA{ base + offset }, bytes.data(), bytes.size()));
        return base + offset;
    }
};

std::string hexOf(uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
    return buffer;
}

std::string decode(const Guest& guest, const char* name, std::array<uint64_t, 6> args, int64_t result) {
    return decodeSyscallArgs(name, args, static_cast<uint64_t>(result), guest.memory, nullptr);
}

// The pointer that was read by hand as "cat /proc/self/status": it is four
// bytes into that string, and the string at the pointer starts there.
void testStringStartsAtThePointer() {
    Guest guest;
    // 20 characters and the NUL.
    const uint64_t status = guest.put(0x10, std::string("cat /proc/self/status", 21));
    // Bits are named in the order the kernel header lists them.
    CHECK_TEXT(decode(guest, "openat", { kNegative(-100), status + 4, 0x88000, 0666, 0, 0 }, 3),
               "dirfd=AT_FDCWD, path='/proc/self/status', "
               "flags=O_RDONLY|O_NOFOLLOW|O_CLOEXEC, mode=0666 = 0x3");

    CHECK_TEXT(decode(guest, "fchmodat", { kNegative(-100), status + 4, 0640, 0, 0, 0 }, -30),
               "dirfd=AT_FDCWD, path='/proc/self/status', mode=0640 = -EROFS");

    CHECK_TEXT(decode(guest, "getsockopt", { 3, 1, 3, 0, 0, 0 }, -88),
               "fd=3, level=1, optname=3, optval=0x0, optlen=0x0 = -ENOTSOCK");

    // The same buffer read from its first byte.
    CHECK_TEXT(decode(guest, "popen-probe", { status, 0, 0, 0, 0, 0 }, 0),
               "arg0=" + hexOf(status) + ", arg1=0x0, arg2=0x0, arg3=0x0, arg4=0x0, arg5=0x0 = 0x0");
}

void testUnreadablePointers() {
    Guest guest;
    CHECK_TEXT(decode(guest, "openat", { kNegative(-100), 0, 0, 0, 0, 0 }, -2),
               "dirfd=AT_FDCWD, path=NULL, flags=O_RDONLY, mode=0 = -ENOENT");
    CHECK_TEXT(decode(guest, "openat", { kNegative(-100), guest.base + 0x2000, 0, 0, 0, 0 }, -14),
               "dirfd=AT_FDCWD, path=<unreadable>, flags=O_RDONLY, mode=0 = -EFAULT");
    // No NUL within the limit: the string is cut, with the cut marked.
    guest.put(0x800, std::string(300, 'A'));
    CHECK_TEXT(decode(guest, "openat", { kNegative(-100), guest.base + 0x800, 0, 0, 0, 0 }, -2),
               "dirfd=AT_FDCWD, path='" + std::string(256, 'A') + "'..., flags=O_RDONLY, mode=0 = -ENOENT");
}

// What a call read is bounded by the result; what it wrote is bounded by the
// count. Bytes with no printable form are escaped, so the text can never
// break a svc.log line.
void testBufferPreviews() {
    Guest guest;
    const uint64_t buffer = guest.put(0x40, std::string("P'\n\x01\x7f", 5));
    CHECK_TEXT(decode(guest, "read", { 3, buffer, 1, 0, 0, 0 }, 1),
               "fd=3, buf=" + hexOf(buffer) + ", count=1, data='P' = 0x1");
    // Nothing was read: there is nothing to show.
    CHECK_TEXT(decode(guest, "read", { 3, buffer, 5, 0, 0, 0 }, 0),
               "fd=3, buf=" + hexOf(buffer) + ", count=5 = 0x0");
    CHECK_TEXT(decode(guest, "write", { 2, buffer, 5, 0, 0, 0 }, 5),
               "fd=2, buf=" + hexOf(buffer) + ", count=5, data='P\\'\\n\\x01\\x7f' = 0x5");

    // Longer than the preview: the cut is marked after the closing quote.
    // Fresh guest memory is zero.
    std::string zeros;
    for (int i = 0; i < 64; ++i) {
        zeros += "\\x00";
    }
    CHECK_TEXT(decode(guest, "write", { 2, guest.base + 0x400, 100, 0, 0, 0 }, 100),
               "fd=2, buf=" + hexOf(guest.base + 0x400) + ", count=100, data='" + zeros +
                   "'... = 0x64");
}

void testLogWriterPreview() {
    using namespace duckemu::runtime::vfs;
    Guest guest;
    VirtualFileSystem files(guest.memory, {});
    auto fd = files.createUnixSocket(SOCK_DGRAM, 0);
    CHECK_RESULT(fd);
    if (!fd.ok()) return;
    auto copy = files.duplicate(fd.value());
    CHECK_RESULT(copy);
    if (!copy.ok()) return;
    auto* socket = static_cast<UnixSocketFile*>(files.find(fd.value()));
    CHECK(socket != nullptr);
    if (!socket) return;
    socket->setLogWriter(true);
    const auto buffer = guest.put(0, "LogBody");
    const auto describe = [&](uint64_t descriptor, int64_t result) {
        return decodeSyscallArgs("write", {descriptor, buffer, 7, 0, 0, 0},
                                 static_cast<uint64_t>(result), guest.memory, &files);
    };
    const auto fields = [&](uint64_t descriptor) {
        return "fd=" + std::to_string(descriptor) + "'" + std::string(socket->path()) +
               "', buf=" + hexOf(buffer) + ", count=7";
    };
    CHECK_TEXT(describe(fd.value(), 7), fields(fd.value()) + " = 0x7");
    // dup shares the peer and the kernel consumes only the low word of fd.
    CHECK_TEXT(describe(copy.value() | (1ULL << 32), -EFAULT), fields(copy.value()) + " = -EFAULT");
    socket->setLogWriter(false);
    CHECK_TEXT(describe(copy.value(), -ENOTCONN), fields(copy.value()) + ", data='LogBody' = -ENOTCONN");
}

void testProcessCalls() {
    Guest guest;
    CHECK_TEXT(decode(guest, "clone", { 0x1200011, 0, 0, 0, 0x40419210, 0x40419210 }, -22),
               "flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, newsp=0x0, "
               "parent_tid=0x0, tls=0x0, child_tid=0x40419210 = -EINVAL");
    CHECK_TEXT(decode(guest, "ptrace", { 0, 0, 0, 0, 0, 0 }, -38),
               "request=PTRACE_TRACEME, pid=0, addr=0x0, data=0x0 = -ENOSYS");
    CHECK_TEXT(decode(guest, "tgkill", { 1000, 1, 9, 0, 0, 0 }, 0),
               "tgid=1000, tid=1, sig=SIGKILL = 0x0");
    CHECK_TEXT(decode(guest, "mmap", { 0, 0x1000, 1, 0x2, 3, 0 }, 0x700210145000),
               "addr=0x0, length=4096, prot=PROT_READ, flags=MAP_PRIVATE, fd=3, offset=0 "
               "= 0x700210145000");
    CHECK_TEXT(decode(guest, "mmap", { 0, 0x1000, 3, 0x22, kNegative(-1), 0 }, 0x700210145000),
               "addr=0x0, length=4096, prot=PROT_READ|PROT_WRITE, "
               "flags=MAP_PRIVATE|MAP_ANONYMOUS, fd=-1, offset=0 = 0x700210145000");
    CHECK_TEXT(decode(guest, "mincore", { 0x7000, 0x1001, 0x9800, 0, 0, 0 }, -EFAULT),
               "addr=0x7000, length=4097, vec=0x9800 = -EFAULT");
    CHECK_TEXT(decode(guest, "futex", { 0x7000, 9 | 128, 2, 0, 0, 0 }, -110),
               "uaddr=0x7000, op=FUTEX_WAIT_BITSET|FUTEX_PRIVATE_FLAG, val=2, timeout=0x0, "
               "uaddr2=0x0, val3=0x0 = -ETIMEDOUT");
    CHECK_TEXT(decode(guest, "exit_group", { 0, 0, 0, 0, 0, 0 }, 0), "status=0 = 0x0");
    CHECK_TEXT(decode(guest, "gettid", { 0, 0, 0, 0, 0, 0 }, 1), " = 0x1");
}

void testExecveArguments() {
    Guest guest;
    const uint64_t path = guest.put(0x10, std::string("/bin/sh", sizeof("/bin/sh")));
    const uint64_t shell = guest.put(0x20, std::string("sh", sizeof("sh")));
    const uint64_t option = guest.put(0x30, std::string("-c", sizeof("-c")));
    const uint64_t command = guest.put(0x40, std::string("echo ready", sizeof("echo ready")));
    const uint64_t argv[] = { shell, option, command, 0 };
    const uint64_t arguments = guest.base + 0x100;
    CHECK_RESULT(guest.memory.write(GuestVA{ arguments }, argv, sizeof(argv)));
    CHECK_TEXT(decode(guest, "execve", { path, arguments, 0, 0, 0, 0 }, -2),
               "path='/bin/sh', argv=['sh', '-c', 'echo ready'] = -ENOENT");
    CHECK_TEXT(decode(guest, "execve", { path, 0, 0, 0, 0, 0 }, -2),
               "path='/bin/sh', argv=NULL = -ENOENT");
}

void testExecveUnreadableArgumentSlot() {
    Guest guest;
    const uint64_t path = guest.put(0x10, std::string("/bin/sh", sizeof("/bin/sh")));
    const uint64_t shell = guest.put(0x20, std::string("sh", sizeof("sh")));
    // Only the first pointer fits in the mapping. The missing terminator must
    // produce one unreadable marker and stop, without losing the first arg.
    const uint64_t arguments = guest.base + 0x1000 - sizeof(shell);
    CHECK_RESULT(guest.memory.write(GuestVA{ arguments }, &shell, sizeof(shell)));
    CHECK_TEXT(decode(guest, "execve", { path, arguments, 0, 0, 0, 0 }, -14),
               "path='/bin/sh', argv=['sh', <unreadable>] = -EFAULT");
}

void testExecveArgumentPreviewLimit() {
    Guest guest;
    const uint64_t path = guest.put(0x10, std::string("/bin/sh", sizeof("/bin/sh")));
    const uint64_t long_argument = guest.put(0x200, std::string(300, 'A') + '\0');
    const uint64_t hidden_argument = guest.put(0x400, std::string("ninth", sizeof("ninth")));
    const uint64_t argv[] = {
        long_argument, long_argument, long_argument, long_argument,
        long_argument, long_argument, long_argument, long_argument, hidden_argument, 0
    };
    const uint64_t arguments = guest.base + 0x100;
    CHECK_RESULT(guest.memory.write(GuestVA{ arguments }, argv, sizeof(argv)));
    std::string expected = "path='/bin/sh', argv=[";
    for (int index = 0; index < 8; ++index) {
        if (index != 0) {
            expected += ", ";
        }
        expected += "'" + std::string(256, 'A') + "'...";
    }
    expected += ", ...] = -ENOENT";
    const std::string decoded = decode(guest, "execve", { path, arguments, 0, 0, 0, 0 }, -2);
    CHECK_TEXT(decoded, expected);
    CHECK(decoded.size() < 2200);

    // At the cap, even looking for a ninth pointer would cross the mapping.
    // The preview must end with the same limit marker, not an unreadable one.
    const uint64_t boundary_arguments = guest.base + 0x1000 - 8 * sizeof(long_argument);
    CHECK_RESULT(guest.memory.write(GuestVA{ boundary_arguments }, argv, 8 * sizeof(long_argument)));
    CHECK_TEXT(decode(guest, "execve", { path, boundary_arguments, 0, 0, 0, 0 }, -2), expected);
}

// An `int` argument is the low 32 bits of the register. The guest does not
// always sign-extend: AT_FDCWD and -1 reach the kernel as 0xffffff9c and
// 0xffffffff, with zero above.
void testIntArgumentsAre32Bit() {
    Guest guest;
    CHECK_TEXT(decode(guest, "flock", { 3, 0x100000006ULL, 0, 0, 0, 0 }, 0),
               "fd=3, operation=LOCK_EX|LOCK_NB = 0x0");
    CHECK_TEXT(decode(guest, "getpriority", { 0, 0x100000021ULL, 7, 0, 0, 0 }, 20),
               "which=0, who=33 = 0x14");
    CHECK_TEXT(decode(guest, "setpriority", { 0, 0, 0xfffffffb, 0, 0, 0 }, -13),
               "which=0, who=0, nice=-5 = -EACCES");
    constexpr uint64_t kAtFdcwd32 = 0xffffff9c;
    constexpr uint64_t kMinusOne32 = 0xffffffff;
    CHECK_TEXT(decode(guest, "openat", { kAtFdcwd32, 0, 0, 0, 0, 0 }, -2),
               "dirfd=AT_FDCWD, path=NULL, flags=O_RDONLY, mode=0 = -ENOENT");
    CHECK_TEXT(decode(guest, "mmap", { 0, 0x1000, 3, 0x22, kMinusOne32, 0 }, 0x700000000000),
               "addr=0x0, length=4096, prot=PROT_READ|PROT_WRITE, "
               "flags=MAP_PRIVATE|MAP_ANONYMOUS, fd=-1, offset=0 = 0x700000000000");
    CHECK_TEXT(decode(guest, "close", { kMinusOne32, 0, 0, 0, 0, 0 }, -9),
               "fd=-1 = -EBADF");
    // A real-time signal has no name; its number is not left as hex.
    CHECK_TEXT(decode(guest, "rt_sigaction", { 39, 0x403fff30, 0x403fff10, 8, 0, 0 }, 0),
               "sig=39 (real-time signal), act=0x403fff30, oldact=0x403fff10, sigsetsize=8, act_memory=<unreadable>, oldact_memory=<unreadable> = 0x0");
    // No arguments: the registers' leftovers are not printed as if they were.
    CHECK_TEXT(decode(guest, "getuid", { 0, 1, 0, 0x10, 0x2007000900048a80, 0x200040000aaaa }, 1000),
               " = 0x3e8");
}

// Snapshots are guest memory after the syscall handler, not proof that the
// runtime installed or delivered the requested action. Keep the ABI's four
// 64-bit fields intact, including bits unknown to this runtime.
void testSignalActionSnapshots() {
    Guest guest;
    const uint64_t action = guest.base + 0x100;
    const uint64_t previous = guest.base + 0x180;
    const uint64_t fields[] = { 0x123456789abcdef0ULL, 0x88000004, 0xabcdef0123456789ULL, 0x8000000000000200ULL };
    const uint64_t old_fields[] = { 1, 0, 0, 0x400 };
    CHECK_RESULT(guest.memory.write(GuestVA{action}, fields, sizeof(fields)));
    CHECK_RESULT(guest.memory.write(GuestVA{previous}, old_fields, sizeof(old_fields)));
    const std::string pointers = "sig=SIGSEGV, act=" + hexOf(action) + ", oldact=" + hexOf(previous) + ", sigsetsize=8";
    CHECK_TEXT(decode(guest, "rt_sigaction", { 11, action, previous, 8, 0, 0 }, 0),
               pointers + ", act_memory={handler=0x123456789abcdef0, flags=0x88000004, restorer=0xabcdef0123456789, mask=0x8000000000000200}"
               ", oldact_memory={handler=0x1, flags=0x0, restorer=0x0, mask=0x400} = 0x0");
    // Failed calls have no returned old action. The input remains diagnostic.
    const std::string failed_call = decode(guest, "rt_sigaction", { 11, action, previous, 8, 0, 0 }, -14);
    CHECK(failed_call.find("act_memory={handler=0x123456789abcdef0") != std::string::npos);
    CHECK(failed_call.find("oldact_memory=") == std::string::npos);
    // A partial ABI structure must never become a zero-filled action.
    const uint64_t partial = guest.base + 0xff0;
    CHECK_TEXT(decode(guest, "rt_sigaction", { 7, partial, 0, 8, 0, 0 }, -14),
               "sig=SIGBUS, act=" + hexOf(partial) + ", oldact=0x0, sigsetsize=8, act_memory=<unreadable> = -EFAULT");
    CHECK_TEXT(decode(guest, "rt_sigaction", { 11, 0, 0, 8, 0, 0 }, 0),
               "sig=SIGSEGV, act=0x0, oldact=0x0, sigsetsize=8 = 0x0");
    // An incompatible sigset size does not describe a supported ABI layout.
    CHECK_TEXT(decode(guest, "rt_sigaction", { 11, action, 0, 16, 0, 0 }, -22),
               "sig=SIGSEGV, act=" + hexOf(action) + ", oldact=0x0, sigsetsize=16 = -EINVAL");
}

void testPrctlName() {
    Guest guest;
    const uint64_t name = guest.put(0x80, std::string("duckemu", 8));
    CHECK_TEXT(decode(guest, "prctl", { 15, name, 0, 0, 0, 0 }, 0),
               "option=PR_SET_NAME, name='duckemu' = 0x0");
    CHECK_TEXT(decode(guest, "prctl", { 0x53564d41, 0, 0x7000, 0x1000, name, 0 }, 0),
               "option=PR_SET_VMA, operation=PR_SET_VMA_ANON_NAME, addr=0x7000, len=4096, "
               "name='duckemu' = 0x0");
    CHECK_TEXT(decode(guest, "prctl", { 0x153564d41ULL, 1ULL << 32, 0x7000, 0x1000, name, 0 }, -22),
               "option=PR_SET_VMA, operation=0x100000000, addr=0x7000, len=4096 = -EINVAL");
}

void testTimespec() {
    Guest guest;
    const int64_t request[2] = { 1, 500000000 };
    CHECK_RESULT(guest.memory.write(GuestVA{ guest.base + 0xc0 }, request, sizeof(request)));
    // `rem` is only written by the call, so it stays a pointer.
    CHECK_TEXT(decode(guest, "nanosleep", { guest.base + 0xc0, 0, 0, 0, 0, 0 }, 0),
               "req={1s+500000000ns}, rem=0x0 = 0x0");
}

} // namespace

int main() {
    testArm64Uapi();
    testStringStartsAtThePointer();
    testUnreadablePointers();
    testBufferPreviews();
    testLogWriterPreview();
    testProcessCalls();
    testExecveArguments();
    testExecveUnreadableArgumentSlot();
    testExecveArgumentPreviewLimit();
    testIntArgumentsAre32Bit();
    testSignalActionSnapshots();
    testPrctlName();
    testTimespec();
    return test::finish("syscall_decode_test");
}
