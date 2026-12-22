    .text
    .globl _start
_start:
    ldr x9, [sp]
    cmp x9, #2
    b.eq check_signal_argument
    cmp x9, #4
    b.ne default_exit

    // Only the original eventfd has FD_CLOEXEC. Its dup must retain the
    // shared O_NONBLOCK status and be usable in the replacement image.
    ldr x21, [sp, #32]
    ldrb w0, [x21]
    mov x1, #1                 // F_GETFD
    mov x2, xzr
    mov x8, #25                // fcntl
    svc #0
    cmn x0, #9                 // -EBADF
    b.ne descriptors_failed
    ldrb w0, [x21, #1]
    mov x1, #3                 // F_GETFL
    mov x2, xzr
    mov x8, #25
    svc #0
    cmp x0, #0x802             // O_RDWR | O_NONBLOCK
    b.ne descriptors_failed
    ldrb w0, [x21, #1]
    sub sp, sp, #16
    mov x1, sp
    mov x2, #8
    mov x8, #63                // read the inherited event counter
    svc #0
    ldr x9, [sp], #16
    cmp x0, #8
    b.ne descriptors_failed
    cmp x9, #1
    b.ne descriptors_failed

    // The worker fork regression sets nice=7 before exec. The raw getter
    // must still return 20 - 7 in the new image.
    mov x0, xzr
    mov x1, xzr
    mov x8, #141
    svc #0
    cmp x0, #13
    b.ne priority_failed

    // An exec regression supplies the expected comm and canonical guest exe.
    ldr x19, [sp, #16]
    ldr x20, [sp, #24]
    sub sp, sp, #272
    // exec keeps SIG_IGN and the calling thread's mask, clearing caught
    // dispositions, action flags and the per-handler block mask.
    mov x0, #10               // SIGUSR1
    mov x1, xzr
    mov x2, sp
    mov x3, #8
    mov x8, #134              // rt_sigaction
    svc #0
    cbnz x0, signals_failed
    ldp x9, x10, [sp]
    cmp x9, #1
    b.ne signals_failed
    cbnz x10, signals_failed
    ldr x10, [sp, #24]
    cbnz x10, signals_failed
    mov x0, #12               // SIGUSR2
    mov x1, xzr
    mov x2, sp
    mov x3, #8
    mov x8, #134
    svc #0
    cbnz x0, signals_failed
    ldr x9, [sp]
    cbnz x9, signals_failed
    mov x0, xzr
    mov x1, xzr
    mov x2, sp
    mov x3, #8
    mov x8, #135              // rt_sigprocmask
    svc #0
    cbnz x0, signals_failed
    ldr x9, [sp]
    tbz x9, #9, signals_failed

    mov x0, #16               // PR_GET_NAME
    mov x1, sp
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #167              // prctl
    svc #0
    cbnz x0, name_failed
    mov x10, xzr
compare_name:
    ldrb w11, [sp, x10]
    ldrb w12, [x19, x10]
    cmp w11, w12
    b.ne name_mismatch
    cbz w11, check_executable
    add x10, x10, #1
    cmp x10, #16
    b.lo compare_name
    b name_mismatch

check_executable:
    mov x0, #-100             // AT_FDCWD
    adr x1, executable_link
    add x2, sp, #16
    mov x3, #256
    mov x8, #78               // readlinkat
    svc #0
    cmp x0, #0
    b.le executable_failed
    mov x21, x0
    add x22, sp, #16
    mov x10, xzr
compare_executable:
    ldrb w11, [x22, x10]
    ldrb w12, [x20, x10]
    cmp w11, w12
    b.ne executable_mismatch
    add x10, x10, #1
    cmp x10, x21
    b.lo compare_executable
    ldrb w12, [x20, x10]
    cbnz w12, executable_mismatch
    mov x0, xzr
    b exit_status

name_failed:
    mov x0, #21
    b exit_status
name_mismatch:
    mov x0, #22
    b exit_status
executable_failed:
    mov x0, #23
    b exit_status
executable_mismatch:
    mov x0, #24
    b exit_status
signals_failed:
    mov x0, #26
    b exit_status
descriptors_failed:
    mov x0, #33
    b exit_status
priority_failed:
    mov x0, #25
    b exit_status
check_signal_argument:
    // The exec attribution check requests SIGKILL with argv[1] == "9".
    ldr x10, [sp, #16]
    ldrb w11, [x10]
    cmp w11, #'p'
    b.eq check_pending
    cmp w11, #'x'
    b.eq exec_again
    cmp w11, #'9'
    b.ne default_exit
    ldrb w11, [x10, #1]
    cbnz w11, default_exit
    mov x8, #172               // getpid
    svc #0
    mov x1, #9
    mov x8, #129               // kill(self, SIGKILL)
    svc #0
    b default_exit
check_pending:
    // Mode 5 expects both the private SIGUSR2 and the shared SIGUSR1.
    ldrb w11, [x10, #1]
    cbnz w11, default_exit
    sub sp, sp, #16
    mov x0, sp
    mov x1, #8
    mov x8, #136               // rt_sigpending
    svc #0
    cbnz x0, signals_failed
    ldr x9, [sp]
    cmp x9, #0xa00
    b.eq default_exit
    // 28 = both missing, 29 = private missing, 32 = shared missing.
    lsr x0, x9, #9
    add x0, x0, #28
    b exit_status
exec_again:
    // The exec-stop regression supplies "x" for one additional image.
    ldrb w11, [x10, #1]
    cbnz w11, default_exit
    ldr x0, [sp, #8]
    add x1, sp, #8
    add x2, sp, #16
    str xzr, [x2]              // argv = {same image, nullptr}, envp = {nullptr}
    mov x8, #221
    svc #0
    mov x0, #27
    b exit_status
default_exit:
    mov x0, #7
exit_status:
    mov x8, #94                // exit_group
    svc #0
    b .

executable_link:
    .asciz "/proc/self/exe"
    .balign 4
