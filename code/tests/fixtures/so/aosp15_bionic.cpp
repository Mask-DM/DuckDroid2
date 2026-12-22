// SPDX-License-Identifier: GPL-2.0-only
// Compiled for the guest with the same source headers as bionic's accessors.
#include <async_safe/log.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "bionic/pthread_internal.h"
#include "private/bionic_globals.h"

// A nonzero result identifies the failing guest assertion by its source line.
extern "C" int check_bionic_thread(pid_t pid, pid_t tid, size_t stack_size, size_t page_size) {
    bionic_tcb* tcb = __get_bionic_tcb();
    // DuckDroid2 places the TCB at the beginning of the main TLS mapping.
    // A wrong MIN_TLS_SLOT can leave all positive TP-relative accesses working.
    if (reinterpret_cast<uintptr_t>(tcb) % page_size != 0) return __LINE__;
    auto* thread = tcb->thread();
    if (!thread || thread->bionic_tcb != tcb || pthread_self() != reinterpret_cast<pthread_t>(thread)) return __LINE__;
    if (!thread->bionic_tls || thread->bionic_tls != &__get_bionic_tls()) return __LINE__;
    if (!tcb->tls_slot(TLS_SLOT_STACK_GUARD)) return __LINE__;
    if (!tcb->tls_slot(TLS_SLOT_DTV)) return __LINE__;
    auto* dtv = __get_tcb_dtv(tcb);
    if (dtv->generation != kTlsGenerationNone || dtv->count || dtv->next) return __LINE__;

    pid_t cached = 0;
    if (!thread->get_cached_pid(&cached) || cached != pid || thread->is_vforked()) return __LINE__;
    if (thread->tid != tid || gettid() != tid || getpid() != pid) return __LINE__;
    const auto local = reinterpret_cast<uintptr_t>(&cached);
    if (local >= thread->stack_top || thread->stack_top - local > stack_size) return __LINE__;

    if (__errno() != &thread->errno_value || errno != 0) return __LINE__;
    errno = EAGAIN;
    if (syscall(SYS_getpid) != pid || syscall(SYS_gettid) != tid) return __LINE__;
    if (errno != EAGAIN) return __LINE__;
    int fds[2];
    if (syscall(SYS_pipe2, fds, 0) != 0) return __LINE__;
    const unsigned char value = 0x5b;
    unsigned char result = 0;
    if (write(fds[1], &value, 1) != 1 || read(fds[0], &result, 1) != 1 || result != value)
        return __LINE__;
    if (syscall(SYS_close, fds[0]) != 0 || syscall(SYS_close, fds[1]) != 0) return __LINE__;
    if (read(fds[0], &result, 1) != -1 || errno != EBADF) return __LINE__;
    errno = 0;
    // The assembly syscall wrapper sends a negative result to __set_errno_internal.
    if (syscall(SYS_close, -1L) != -1 || errno != EBADF) return __LINE__;
    return 0;
}

// Interpret the host-produced records through the original bionic types and
// compare with the AOSP segment reader, independent of the generated header.
extern "C" int check_bionic_globals(const libc_shared_globals* shared, const TlsModule* modules,
                                    size_t offset, size_t generation, size_t second_generation,
                                    size_t third_generation, bool rolled_back) {
    const auto& layout = shared->static_tls_layout;
    if (layout.offset_thread_pointer() != -MIN_TLS_SLOT * sizeof(void*)) return __LINE__;
    if (layout.offset_bionic_tcb() || layout.offset_bionic_tls() != 0x200) return __LINE__;
    if (layout.offset_exe() != SIZE_MAX || layout.size() < offset + 16) return __LINE__;
    const auto& table = shared->tls_modules;
    if (!shared->auxv || !table.module_table || !shared->init_progname || !shared->init_environ)
        return __LINE__;
    if (table.generation != generation || !table.generation_libc_so) return __LINE__;
    if (table.static_module_count != 1 || table.module_count != (third_generation ? 3u : 2u)) return __LINE__;
    if (modules[0].static_offset != offset) return __LINE__;
    // Also inspect the cleared tail immediately after a failed load. It is
    // outside module_count but still present in the copied backing storage.
    const size_t slots = rolled_back ? 3 : table.module_count;
    for (size_t index = 1; index < slots; ++index) {
        const auto& module = modules[index];
        const size_t first = index == 1 ? second_generation : third_generation;
        if (module.static_offset != SIZE_MAX || module.first_generation != first) return __LINE__;
        if (!module.segment.init_ptr) return __LINE__;
        if (first == kTlsGenerationNone) {
            if (module.soinfo_ptr || module.segment.aligned_size.size || module.segment.init_size)
                return __LINE__;
        } else if (!module.soinfo_ptr || module.segment.aligned_size.size != 32 || module.segment.init_size != 8) {
            return __LINE__;
        }
    }

    ElfW(Phdr) phdr{};
    phdr.p_type = PT_TLS;
    phdr.p_memsz = 16;
    phdr.p_filesz = 8;
    phdr.p_vaddr = 0x207;
    phdr.p_align = 16;
    TlsSegment expected;
    if (!__bionic_get_tls_segment(&phdr, 1, 0x10000, &expected)) return __LINE__;
    const auto& segment = modules[0].segment;
    if (segment.aligned_size.size != expected.aligned_size.size ||
        segment.aligned_size.align.value != expected.aligned_size.align.value ||
        segment.aligned_size.align.skew != expected.aligned_size.align.skew ||
        segment.init_size != expected.init_size || segment.init_ptr != expected.init_ptr ||
        modules[0].first_generation != kTlsGenerationFirst + 1 || !modules[0].soinfo_ptr) return __LINE__;
    return 0;
}

// Standalone worker entry. Validate the target-generated read and memory
// wrappers on both sides of a real guest protection boundary.
static int check_device_read() {
    constexpr size_t page = 4096;
    long fd = syscall(SYS_openat, AT_FDCWD, "/dev/zero", O_RDONLY, 0);
    if (fd < 0) return __LINE__;
    // Read the backend's records using the target's own declarations.
    struct stat st;
    if (syscall(SYS_fstat, fd, &st) != 0) return __LINE__;
    if (st.st_mode != (S_IFCHR | 0666) || st.st_rdev != makedev(1, 5) || st.st_nlink != 1 ||
        st.st_uid || st.st_gid || st.st_size || st.st_blocks || st.st_blksize != page ||
        st.st_atim.tv_sec || st.st_atim.tv_nsec || st.st_mtim.tv_sec || st.st_mtim.tv_nsec ||
        st.st_ctim.tv_sec || st.st_ctim.tv_nsec) return __LINE__;
    struct statfs fs;
    if (syscall(SYS_fstatfs, fd, &fs) != 0) return __LINE__;
    if (fs.f_type != TMPFS_MAGIC || fs.f_bsize != page || fs.f_frsize != page ||
        fs.f_blocks != (256u << 20) / page || fs.f_bfree != fs.f_blocks ||
        fs.f_bavail != fs.f_blocks || fs.f_files != fs.f_blocks / 2 || fs.f_ffree != fs.f_files ||
        fs.f_fsid.__val[0] || fs.f_fsid.__val[1] || fs.f_namelen != 255 || fs.f_flags) return __LINE__;
    if (syscall(SYS_fstat, -1L, &st) != -1 || errno != EBADF || st.st_rdev != makedev(1, 5))
        return __LINE__;
    if (syscall(SYS_fstatfs, -1L, &fs) != -1 || errno != EBADF || fs.f_type != TMPFS_MAGIC)
        return __LINE__;
    if (syscall(SYS_fstat, fd, nullptr) != -1 || errno != EFAULT) return __LINE__;
    if (syscall(SYS_fstatfs, fd, nullptr) != -1 || errno != EFAULT) return __LINE__;

    long memory = syscall(SYS_mmap, nullptr, 2 * page, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == -1) return __LINE__;
    auto* edge = reinterpret_cast<volatile unsigned char*>(memory + page);
    edge[-1] = 0xff;
    edge[0] = 0xab;
    auto* boundary = const_cast<unsigned char*>(edge);
    if (mprotect(boundary, page, PROT_READ)) return __LINE__;
    if (read(fd, boundary - 4, 8) != 4 || edge[-1] != 0 || edge[0] != 0xab) return __LINE__;
    if (read(fd, boundary, 1) != -1 || errno != EFAULT || edge[0] != 0xab) return __LINE__;
    if (mprotect(boundary, page, PROT_READ | PROT_WRITE)) return __LINE__;
    if (read(fd, boundary, 1) != 1 || edge[0] != 0) return __LINE__;
    if (munmap(boundary - page, 2 * page) || syscall(SYS_close, fd)) return __LINE__;
    return 0;
}

extern "C" [[noreturn]] void check_bionic_exec() {
    int status = check_device_read();
    if (!status) {
        // Resolve a real DT_NEEDED dependency and validate the complete logdw datagram.
        const char tag[] = "AOSP15";
        const char message[] = "native";
        constexpr int size = 11 + 1 + sizeof(tag) + sizeof(message);
        if (async_safe_write_log(ANDROID_LOG_INFO, tag, message) != size) status = __LINE__;
    }
    syscall(SYS_exit_group, status);
    __builtin_unreachable();
}
