// SPDX-License-Identifier: GPL-2.0-only
#pragma once

// Linux UAPI constants as the guest sees them: the kernel ABI, which is what
// bionic passes through. Every value is copied from the kernel header named
// in the comment, in that header's own notation: octal stays octal, hex stays
// hex. Nothing is converted by hand here.
//
// tests/unit/svc/flag_tables_test.cpp checks the common values against the
// host's Linux UAPI headers and the arm64 overrides against Android NDK
// values. The host libc may use different values for the same flag names.
//
// A table expands through an X-macro:
//   DUCKEMU_SIGNAL_TABLE(DUCKEMU_NAME_VALUE)  ->  { "SIGHUP", 1 }, { "SIGINT", 2 }, ...
// Tables whose header is a libc header rather than a kernel one are marked so.

#define DUCKEMU_NAME_VALUE(name, value) { #name, value },

// include/uapi/asm-generic/signal.h
#define DUCKEMU_SIGNAL_TABLE(X)     \
	X(SIGHUP, 1)                \
	X(SIGINT, 2)                \
	X(SIGQUIT, 3)               \
	X(SIGILL, 4)                \
	X(SIGTRAP, 5)               \
	X(SIGABRT, 6)               \
	X(SIGBUS, 7)                \
	X(SIGFPE, 8)                \
	X(SIGKILL, 9)               \
	X(SIGUSR1, 10)              \
	X(SIGSEGV, 11)              \
	X(SIGUSR2, 12)              \
	X(SIGPIPE, 13)              \
	X(SIGALRM, 14)              \
	X(SIGTERM, 15)              \
	X(SIGSTKFLT, 16)            \
	X(SIGCHLD, 17)              \
	X(SIGCONT, 18)              \
	X(SIGSTOP, 19)              \
	X(SIGTSTP, 20)              \
	X(SIGTTIN, 21)              \
	X(SIGTTOU, 22)              \
	X(SIGURG, 23)               \
	X(SIGXCPU, 24)              \
	X(SIGXFSZ, 25)              \
	X(SIGVTALRM, 26)            \
	X(SIGPROF, 27)              \
	X(SIGWINCH, 28)             \
	X(SIGIO, 29)                \
	X(SIGPWR, 30)               \
	X(SIGSYS, 31)

// include/uapi/asm-generic/signal-defs.h: the `how` argument of
// rt_sigprocmask.
#define DUCKEMU_SIGMASK_HOW_TABLE(X) \
	X(SIG_BLOCK, 0)               \
	X(SIG_UNBLOCK, 1)             \
	X(SIG_SETMASK, 2)

// arch/arm64/include/uapi/asm/fcntl.h overrides four values before including
// asm-generic/fcntl.h. O_TMPFILE combines __O_TMPFILE with the arm64
// O_DIRECTORY bit. The decoder supplies O_RDONLY for access mode zero.
#define DUCKEMU_OPEN_FLAG_TABLE(X)   \
	X(O_WRONLY, 00000001)        \
	X(O_RDWR, 00000002)          \
	X(O_CREAT, 00000100)         \
	X(O_EXCL, 00000200)          \
	X(O_NOCTTY, 00000400)        \
	X(O_TRUNC, 00001000)         \
	X(O_APPEND, 00002000)        \
	X(O_NONBLOCK, 00004000)      \
	X(O_DSYNC, 00010000)         \
	X(FASYNC, 00020000)          \
	X(O_DIRECTORY, 040000)       \
	X(O_NOFOLLOW, 0100000)       \
	X(O_DIRECT, 0200000)         \
	X(O_LARGEFILE, 0400000)      \
	X(O_NOATIME, 01000000)       \
	X(O_CLOEXEC, 02000000)       \
	X(__O_SYNC, 04000000)        \
	X(O_PATH, 010000000)         \
	X(__O_TMPFILE, 020000000)

// include/uapi/linux/fcntl.h
#define DUCKEMU_AT_FLAG_TABLE(X)    \
	X(AT_SYMLINK_NOFOLLOW, 0x100) \
	X(AT_REMOVEDIR, 0x200)        \
	X(AT_SYMLINK_FOLLOW, 0x400)   \
	X(AT_NO_AUTOMOUNT, 0x800)     \
	X(AT_EMPTY_PATH, 0x1000)      \
	X(AT_RECURSIVE, 0x8000)

// <unistd.h> (libc): the `mode` of faccessat. F_OK is 0.
#define DUCKEMU_ACCESS_TABLE(X)     \
	X(R_OK, 4)                   \
	X(W_OK, 2)                   \
	X(X_OK, 1)

// The `cmd` argument of fcntl. include/uapi/asm-generic/fcntl.h has the first
// twelve; include/uapi/linux/fcntl.h has the three above 1024
// (F_DUPFD_CLOEXEC is F_LINUX_SPECIFIC_BASE + 6 there).
#define DUCKEMU_FCNTL_CMD_TABLE(X)     \
	X(F_DUPFD, 0)                  \
	X(F_GETFD, 1)                  \
	X(F_SETFD, 2)                  \
	X(F_GETFL, 3)                  \
	X(F_SETFL, 4)                  \
	X(F_GETLK, 5)                  \
	X(F_SETLK, 6)                  \
	X(F_SETLKW, 7)                 \
	X(F_SETOWN, 8)                 \
	X(F_GETOWN, 9)                 \
	X(F_SETSIG, 10)                \
	X(F_GETSIG, 11)                \
	X(F_DUPFD_CLOEXEC, 1030)       \
	X(F_SETPIPE_SZ, 1031)          \
	X(F_GETPIPE_SZ, 1032)

// include/uapi/linux/sched.h: the `flags` argument of clone.
#define DUCKEMU_CLONE_FLAG_TABLE(X)   \
	X(CLONE_VM, 0x00000100)        \
	X(CLONE_FS, 0x00000200)        \
	X(CLONE_FILES, 0x00000400)     \
	X(CLONE_SIGHAND, 0x00000800)   \
	X(CLONE_PTRACE, 0x00002000)    \
	X(CLONE_VFORK, 0x00004000)     \
	X(CLONE_PARENT, 0x00008000)    \
	X(CLONE_THREAD, 0x00010000)    \
	X(CLONE_NEWNS, 0x00020000)     \
	X(CLONE_SYSVSEM, 0x00040000)   \
	X(CLONE_SETTLS, 0x00080000)    \
	X(CLONE_PARENT_SETTID, 0x00100000) \
	X(CLONE_CHILD_CLEARTID, 0x00200000) \
	X(CLONE_DETACHED, 0x00400000)  \
	X(CLONE_UNTRACED, 0x00800000)  \
	X(CLONE_CHILD_SETTID, 0x01000000) \
	X(CLONE_NEWCGROUP, 0x02000000) \
	X(CLONE_NEWUTS, 0x04000000)    \
	X(CLONE_NEWIPC, 0x08000000)    \
	X(CLONE_NEWUSER, 0x10000000)   \
	X(CLONE_NEWPID, 0x20000000)    \
	X(CLONE_NEWNET, 0x40000000)    \
	X(CLONE_IO, 0x80000000)

// include/uapi/asm-generic/mman-common.h
#define DUCKEMU_MMAP_PROT_TABLE(X)     \
	X(PROT_READ, 0x1)               \
	X(PROT_WRITE, 0x2)              \
	X(PROT_EXEC, 0x4)               \
	X(PROT_SEM, 0x8)                \
	X(PROT_GROWSDOWN, 0x01000000)   \
	X(PROT_GROWSUP, 0x02000000)

// include/uapi/asm-generic/mman-common.h. MAP_SHARED, MAP_PRIVATE and
// MAP_SHARED_VALIDATE make up MAP_TYPE (the low nibble), which the decoder
// prints first; MAP_FIXED_NOREPLACE is too new for some host headers and
// falls back to hex when the table has it.
#define DUCKEMU_MMAP_FLAG_TABLE(X)     \
	X(MAP_FIXED, 0x10)              \
	X(MAP_ANONYMOUS, 0x20)          \
	X(MAP_GROWSDOWN, 0x0100)        \
	X(MAP_DENYWRITE, 0x0800)        \
	X(MAP_EXECUTABLE, 0x1000)       \
	X(MAP_LOCKED, 0x2000)           \
	X(MAP_NORESERVE, 0x4000)        \
	X(MAP_POPULATE, 0x8000)         \
	X(MAP_NONBLOCK, 0x10000)        \
	X(MAP_STACK, 0x20000)           \
	X(MAP_HUGETLB, 0x40000)         \
	X(MAP_SYNC, 0x80000)            \
	X(MAP_FIXED_NOREPLACE, 0x100000)

// include/uapi/asm-generic/mman-common.h: the `advice` of madvise (one
// value, not a bit set).
#define DUCKEMU_MADVISE_TABLE(X)    \
	X(MADV_NORMAL, 0)            \
	X(MADV_RANDOM, 1)            \
	X(MADV_SEQUENTIAL, 2)        \
	X(MADV_WILLNEED, 3)          \
	X(MADV_DONTNEED, 4)          \
	X(MADV_FREE, 8)              \
	X(MADV_REMOVE, 9)            \
	X(MADV_DONTFORK, 10)         \
	X(MADV_DOFORK, 11)           \
	X(MADV_MERGEABLE, 12)        \
	X(MADV_UNMERGEABLE, 13)      \
	X(MADV_HUGEPAGE, 14)         \
	X(MADV_NOHUGEPAGE, 15)       \
	X(MADV_DONTDUMP, 16)         \
	X(MADV_DODUMP, 17)           \
	X(MADV_WIPEONFORK, 18)       \
	X(MADV_KEEPONFORK, 19)       \
	X(MADV_COLD, 20)             \
	X(MADV_PAGEOUT, 21)          \
	X(MADV_POPULATE_READ, 22)    \
	X(MADV_POPULATE_WRITE, 23)   \
	X(MADV_DONTNEED_LOCKED, 24)  \
	X(MADV_COLLAPSE, 25)         \
	X(MADV_HWPOISON, 100)        \
	X(MADV_SOFT_OFFLINE, 101)

// include/uapi/linux/ptrace.h. Requests 12..15 (GETREGS and friends) are
// not in it: they belong to the architectures that define them, arm64 not
// among them.
#define DUCKEMU_PTRACE_TABLE(X)         \
	X(PTRACE_TRACEME, 0)             \
	X(PTRACE_PEEKTEXT, 1)            \
	X(PTRACE_PEEKDATA, 2)            \
	X(PTRACE_PEEKUSR, 3)             \
	X(PTRACE_POKETEXT, 4)            \
	X(PTRACE_POKEDATA, 5)            \
	X(PTRACE_POKEUSR, 6)             \
	X(PTRACE_CONT, 7)                \
	X(PTRACE_KILL, 8)                \
	X(PTRACE_SINGLESTEP, 9)          \
	X(PTRACE_ATTACH, 16)             \
	X(PTRACE_DETACH, 17)             \
	X(PTRACE_SYSCALL, 24)            \
	X(PTRACE_SETOPTIONS, 0x4200)     \
	X(PTRACE_GETEVENTMSG, 0x4201)    \
	X(PTRACE_GETSIGINFO, 0x4202)     \
	X(PTRACE_SETSIGINFO, 0x4203)     \
	X(PTRACE_GETREGSET, 0x4204)      \
	X(PTRACE_SETREGSET, 0x4205)      \
	X(PTRACE_SEIZE, 0x4206)          \
	X(PTRACE_INTERRUPT, 0x4207)      \
	X(PTRACE_LISTEN, 0x4208)         \
	X(PTRACE_PEEKSIGINFO, 0x4209)    \
	X(PTRACE_GETSIGMASK, 0x420a)     \
	X(PTRACE_SETSIGMASK, 0x420b)     \
	X(PTRACE_SECCOMP_GET_FILTER, 0x420c) \
	X(PTRACE_SECCOMP_GET_METADATA, 0x420d) \
	X(PTRACE_GET_SYSCALL_INFO, 0x420e)

// include/uapi/linux/prctl.h
#define DUCKEMU_PRCTL_TABLE(X)          \
	X(PR_SET_PDEATHSIG, 1)           \
	X(PR_GET_PDEATHSIG, 2)           \
	X(PR_GET_DUMPABLE, 3)            \
	X(PR_SET_DUMPABLE, 4)            \
	X(PR_SET_NAME, 15)               \
	X(PR_GET_NAME, 16)               \
	X(PR_GET_SECCOMP, 21)            \
	X(PR_SET_SECCOMP, 22)            \
	X(PR_SET_NO_NEW_PRIVS, 38)       \
	X(PR_GET_NO_NEW_PRIVS, 39)       \
	X(PR_SET_TAGGED_ADDR_CTRL, 55)   \
	X(PR_GET_TAGGED_ADDR_CTRL, 56)   \
	X(PR_SET_VMA, 0x53564d41)

// include/uapi/linux/prctl.h: the `operation` argument of PR_SET_VMA.
#define DUCKEMU_PRCTL_VMA_OP_TABLE(X)   \
	X(PR_SET_VMA_ANON_NAME, 0)

// <time.h> (libc)
#define DUCKEMU_CLOCKID_TABLE(X)        \
	X(CLOCK_REALTIME, 0)          \
	X(CLOCK_MONOTONIC, 1)         \
	X(CLOCK_PROCESS_CPUTIME_ID, 2) \
	X(CLOCK_THREAD_CPUTIME_ID, 3) \
	X(CLOCK_MONOTONIC_RAW, 4)     \
	X(CLOCK_REALTIME_COARSE, 5)   \
	X(CLOCK_MONOTONIC_COARSE, 6)  \
	X(CLOCK_BOOTTIME, 7)          \
	X(CLOCK_REALTIME_ALARM, 8)    \
	X(CLOCK_BOOTTIME_ALARM, 9)

// <unistd.h> (libc): the `whence` argument of lseek.
#define DUCKEMU_SEEK_WHENCE_TABLE(X)    \
	X(SEEK_SET, 0)                \
	X(SEEK_CUR, 1)                \
	X(SEEK_END, 2)

// include/uapi/linux/futex.h. FUTEX_PRIVATE_FLAG (128) and
// FUTEX_CLOCK_REALTIME (256) are modifier bits; the rest is one operation.
#define DUCKEMU_FUTEX_OP_TABLE(X)       \
	X(FUTEX_WAIT, 0)              \
	X(FUTEX_WAKE, 1)              \
	X(FUTEX_FD, 2)                \
	X(FUTEX_REQUEUE, 3)           \
	X(FUTEX_CMP_REQUEUE, 4)       \
	X(FUTEX_WAKE_OP, 5)           \
	X(FUTEX_LOCK_PI, 6)           \
	X(FUTEX_UNLOCK_PI, 7)         \
	X(FUTEX_TRYLOCK_PI, 8)        \
	X(FUTEX_WAIT_BITSET, 9)       \
	X(FUTEX_WAKE_BITSET, 10)

#define DUCKEMU_FUTEX_OP_FLAG_TABLE(X)  \
	X(FUTEX_PRIVATE_FLAG, 128)    \
	X(FUTEX_CLOCK_REALTIME, 256)

// <sys/epoll.h> (libc): the `op` argument of epoll_ctl.
#define DUCKEMU_EPOLL_OP_TABLE(X)   \
	X(EPOLL_CTL_ADD, 1)          \
	X(EPOLL_CTL_DEL, 2)          \
	X(EPOLL_CTL_MOD, 3)

// include/uapi/linux/fs.h: the `flags` argument of renameat2.
#define DUCKEMU_RENAME_FLAG_TABLE(X)    \
	X(RENAME_NOREPLACE, 0x1)       \
	X(RENAME_EXCHANGE, 0x2)        \
	X(RENAME_WHITEOUT, 0x4)

// include/uapi/linux/random.h: the `flags` argument of getrandom.
#define DUCKEMU_GETRANDOM_FLAG_TABLE(X) \
	X(GRND_NONBLOCK, 0x0001)       \
	X(GRND_RANDOM, 0x0002)

// include/uapi/linux/time.h: the `flags` argument of clock_nanosleep.
#define DUCKEMU_TIMER_FLAG_TABLE(X)     \
	X(TIMER_ABSTIME, 0x01)

// include/uapi/asm-generic/errno-base.h (1..34) and errno.h: the positive
// errno value, as it appears in a negative syscall result. The ones a reader
// of an emulator log meets; everything else stays a number.
#define DUCKEMU_ERRNO_TABLE(X)          \
	X(EPERM, 1)                    \
	X(ENOENT, 2)                   \
	X(ESRCH, 3)                    \
	X(EINTR, 4)                    \
	X(EIO, 5)                      \
	X(ENXIO, 6)                    \
	X(E2BIG, 7)                    \
	X(ENOEXEC, 8)                  \
	X(EBADF, 9)                    \
	X(ECHILD, 10)                  \
	X(EAGAIN, 11)                  \
	X(ENOMEM, 12)                  \
	X(EACCES, 13)                  \
	X(EFAULT, 14)                  \
	X(ENOTBLK, 15)                 \
	X(EBUSY, 16)                   \
	X(EEXIST, 17)                  \
	X(EXDEV, 18)                   \
	X(ENODEV, 19)                  \
	X(ENOTDIR, 20)                 \
	X(EISDIR, 21)                  \
	X(EINVAL, 22)                  \
	X(ENFILE, 23)                  \
	X(EMFILE, 24)                  \
	X(ENOTTY, 25)                  \
	X(ETXTBSY, 26)                 \
	X(EFBIG, 27)                   \
	X(ENOSPC, 28)                  \
	X(ESPIPE, 29)                  \
	X(EROFS, 30)                   \
	X(EMLINK, 31)                  \
	X(EPIPE, 32)                   \
	X(EDOM, 33)                    \
	X(ERANGE, 34)                  \
	X(EDEADLK, 35)                 \
	X(ENAMETOOLONG, 36)            \
	X(ENOLCK, 37)                  \
	X(ENOSYS, 38)                  \
	X(ENOTEMPTY, 39)               \
	X(ELOOP, 40)                   \
	X(ENOMSG, 42)                  \
	X(EIDRM, 43)                   \
	X(ENODATA, 61)                 \
	X(ETIME, 62)                   \
	X(ENOSR, 63)                   \
	X(ENOTSOCK, 88)                \
	X(EOPNOTSUPP, 95)              \
	X(EADDRINUSE, 98)              \
	X(EADDRNOTAVAIL, 99)           \
	X(ENETDOWN, 100)               \
	X(ENETUNREACH, 101)            \
	X(ENETRESET, 102)              \
	X(ECONNABORTED, 103)           \
	X(ECONNRESET, 104)             \
	X(ENOBUFS, 105)                \
	X(EISCONN, 106)                \
	X(ENOTCONN, 107)               \
	X(ESHUTDOWN, 108)              \
	X(ETOOMANYREFS, 109)           \
	X(ETIMEDOUT, 110)              \
	X(ECONNREFUSED, 111)           \
	X(EHOSTDOWN, 112)              \
	X(EHOSTUNREACH, 113)           \
	X(EALREADY, 114)               \
	X(EINPROGRESS, 115)            \
	X(ESTALE, 116)                 \
	X(EDQUOT, 122)                 \
	X(ECANCELED, 125)              \
	X(EOWNERDEAD, 130)             \
	X(ENOTRECOVERABLE, 131)
