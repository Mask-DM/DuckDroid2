// SPDX-License-Identifier: GPL-2.0-only
// Raw ARM64 process and signal checks. Modes 0–2 cover SIGCHLD, mode 3
// waits across multiple children, and modes 4–5 cover a traced exec. Modes
// 6–7 exercise finite and infinite SIGCHLD handlers; x1 is their output page
// of uint64_t {handler_iterations, context_restored, handler_entered}.
// Mode 8 checks inherited module addresses and state across a raw clone.
// Mode 9 loads dynamic TLS only in the child; mode 10 checks rejected state.
// Modes 11-14 cover blocking reads, shared/nonblocking pipe flags and cancellation.
// Mode15 rejects unsupported clone arguments; mode16 rejects fork in a host signal frame.
// Modes 17-18 inspect the handler and restored masks, with and without
// SA_NODEFER. Mode 18 also checks SA_RESETHAND during delivery.
// Modes 19-21 check TRACEEXEC on a second exec, reset, and rejected replacement.
// The final eight uint64_t values identify observation points for the host.
.text
.global _start
_start:
    mov x19, x0
    mov x23, x1
    sub sp, sp, #80
    cmp x19, #8
    b.eq fork_module_layout
    cmp x19, #9
    b.eq fork_child_tls
    cmp x19, #10
    b.eq fork_rejected
    cmp x19, #11
    b.eq fork_pipe_read
    cmp x19, #12
    b.eq fork_pipe_nonblock
    cmp x19, #13
    b.eq pipe_single_read
    cmp x19, #14
    b.eq pipe_direct_nonblock
    cmp x19, #15
    b.eq clone_unsupported_arguments
    cmp x19, #3
    b.eq multi_children
    cmp x19, #4
    b.eq traced_exec
    cmp x19, #5
    b.eq traced_exec
    cmp x19, #19
    b.hs traced_exec
    adr x1, signal_handler
    str x1, [sp]
    stp xzr, xzr, [sp, #8]
    str xzr, [sp, #24]
    cmp x19, #17
    b.lo install_child_action
    mov x9, #0x800           // sa_mask = SIGUSR2
    str x9, [sp, #24]
    b.eq block_child_signal
    mov w9, #0xc0000000      // SA_NODEFER | SA_RESETHAND
    str x9, [sp, #8]
block_child_signal:
    mov x9, #0x200
    movk x9, #1, lsl #16     // block SIGUSR1 and SIGCHLD before clone
    str x9, [sp, #40]
    mov x0, #2
    add x1, sp, #40
    mov x2, xzr
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, failure
install_child_action:
    mov x0, #17
    mov x1, sp
    mov x2, xzr
    mov x3, #8
    mov x8, #134
    svc #0
    cbnz x0, failure

    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    cbz x0, child_exit
    mov x20, x0
    cmp x19, #2
    b.eq suspend

    mov x0, x20
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w1, [sp, #32]
    cbnz w1, failure

suspend:
    stp x23, x19, [sp, #64]
    cmp x19, #6
    b.lo suspend_ready
    mov x9, #0x1111
    mov x10, #0x2222
    mov x11, #0x3333
    mov x22, #0x3456
    mov x24, #0x5678
    mov x25, sp
    mov x30, #0x789a
suspend_ready:
    cmp x19, #17
    cset x0, hs              // temporary set = SIGHUP in the mask tests
    str x0, [sp, #48]
    add x0, sp, #48
    mov x1, #8
    mov x8, #133
    svc #0
    cmn x0, #4
    b.ne failure
    ldr x0, [sp, #72]
    cmp x0, #6
    b.lo child_exit
    cmp x19, x0
    b.ne failure
    cmp x0, #6
    b.eq signal_context_check
    cmp x0, #16
    b.lo failure
    b.eq signal_context_check
    mov x0, xzr
    mov x1, xzr
    add x2, x23, #40         // original blocked set after handler return
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, failure
signal_context_check:
    mov x0, #0x1111
    cmp x9, x0
    b.ne failure
    mov x0, #0x2222
    cmp x10, x0
    b.ne failure
    mov x0, #0x3333
    cmp x11, x0
    b.ne failure
    mov x0, #0x3456
    cmp x22, x0
    b.ne failure
    ldr x0, [sp, #64]
    cmp x23, x0
    b.ne failure
    mov x0, #0x5678
    cmp x24, x0
    b.ne failure
    mov x0, sp
    cmp x25, x0
    b.ne failure
    mov x0, #0x789a
    cmp x30, x0
    b.ne failure
    mov x0, #1
    str x0, [x23, #8]         // original context resumed after the handler
    b child_exit

// Process clone currently supports inherited SP and SIGCHLD only.
clone_unsupported_arguments:
    mov x0, #17
    add x1, x23, #4080
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    str x0, [x23]
    cmn x0, #38
    b.ne failure
    mov x0, xzr
    mov x1, xzr
    mov x8, #220
    svc #0
    str x0, [x23, #8]
    cmn x0, #38
    b.ne failure
    add sp, sp, #80
    mov x0, xzr
    ret

// x23: {plugin_value, plugin_set_value, plugin_constructor_count,
//       plugin_base, expected_base, parent_completed}.
// Both processes call the parent's exact addresses and query their own
// loader metadata. Child writes must leave the parent's value unchanged.
fork_module_layout:
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    tbnz x0, #63, failure
    cbz x0, module_child
    mov x20, x0
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w1, [sp, #32]
    cbnz w1, failure
    mov x21, #1
    b module_check

module_child:
    mov x21, xzr

module_check:
    ldr x9, [x23, #24]
    blr x9
    ldr x9, [x23, #32]
    cmp x0, x9
    b.ne failure
    ldr x9, [x23, #16]
    blr x9
    cmp w0, #1
    b.ne failure
    ldr x9, [x23]
    blr x9
    cmp w0, #23
    b.ne failure

    lsl x0, x21, #4
    add x0, x0, #31
    ldr x9, [x23, #8]
    blr x9
    lsl w9, w21, #4
    add w9, w9, #31
    cmp w0, w9
    b.ne failure
    ldr x9, [x23]
    blr x9
    lsl w9, w21, #4
    add w9, w9, #31
    cmp w0, w9
    b.ne failure
    ldr x9, [x23, #16]
    blr x9
    cmp w0, #1
    b.ne failure
    cbz x21, child_exit
    mov x0, #1
    str x0, [x23, #40]
    b child_exit

// x23: {dlopen, dlsym, filename, getter_name, setter_name, parent_completed}.
fork_child_tls:
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    tbnz x0, #63, failure
    cbz x0, child_load_tls
    mov x20, x0
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w1, [sp, #32]
    cbnz w1, failure
    mov x0, #1
    str x0, [x23, #40]
    b child_exit

child_load_tls:
    ldr x9, [x23]
    ldr x0, [x23, #16]
    mov x1, #0x102           // RTLD_NOW | RTLD_GLOBAL
    blr x9
    cbz x0, failure
    mov x20, x0
    ldr x1, [x23, #24]
    ldr x9, [x23, #8]
    blr x9
    cbz x0, failure
    mov x21, x0
    mov x0, x20
    ldr x1, [x23, #32]
    ldr x9, [x23, #8]
    blr x9
    cbz x0, failure
    mov x22, x0
    blr x21
    cmp w0, #7
    b.ne failure
    mov x0, #29
    blr x22
    cbnz w0, failure
    blr x21
    cmp w0, #29
    b.ne failure
    b child_exit

// Rejected host-owned callback/JNI state must report ENOSYS, not create a child.
fork_rejected:
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    cmn x0, #38
    b.ne failure
    b child_exit

// x23: control reader, acknowledgement writer, reserved[2], pipefd[2],
// duplicated reader/writer, data result, EOF result, completion flag.
// The host supplies control tokens only after the parent's corresponding
// read is observed Blocked. Both data descriptors use actual pipe2/dup.
fork_pipe_read:
    add x0, x23, #32
    mov x1, xzr
    mov x8, #59
    svc #0
    cbnz x0, failure
    ldr w24, [x23, #32]
    ldr w25, [x23, #36]
    mov x0, x24
    mov x8, #23
    svc #0
    tbnz x0, #63, failure
    mov x27, x0
    str x0, [x23, #40]
    mov x0, x25
    mov x8, #23
    svc #0
    tbnz x0, #63, failure
    mov x26, x0
    str x0, [x23, #48]
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    tbnz x0, #63, failure
    cbz x0, pipe_writer_child
    mov x20, x0
    mov x0, x25
    mov x8, #57
    svc #0
    cbnz x0, failure
    mov x0, x26
    mov x8, #57
    svc #0
    cbnz x0, failure
    mov x0, x24
    add x1, x23, #256
    mov x2, #8
    mov x8, #63
pipe_parent_data_read:
    svc #0
pipe_parent_data_return:
    str x0, [x23, #56]
    cmp x0, #1
    b.ne failure
    ldrb w9, [x23, #256]
    cmp w9, #0x4b
    b.ne failure
    mov x0, x27
    add x1, x23, #264
    mov x2, #8
    mov x8, #63
pipe_parent_eof_read:
    svc #0
pipe_parent_eof_return:
    str x0, [x23, #64]
    cbnz x0, failure
    mov x0, x20
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w9, [sp, #32]
    cbnz w9, failure
    mov x0, x24
    mov x8, #57
    svc #0
    cbnz x0, failure
    mov x0, x27
    mov x8, #57
    svc #0
    cbnz x0, failure
    mov x0, #1
    str x0, [x23, #72]
    b child_exit

pipe_writer_child:
    mov x0, x24
    mov x8, #57
    svc #0
    cbnz x0, failure
    mov x0, x27
    mov x8, #57
    svc #0
    cbnz x0, failure
    ldr x0, [x23]
    add x1, x23, #272
    mov x2, #1
    mov x8, #63
    svc #0
    cmp x0, #1
    b.ne failure
    mov w9, #0x4b
    strb w9, [x23, #256]
    mov x0, x25
    add x1, x23, #256
    mov x2, #1
    mov x8, #64
    svc #0
    cmp x0, #1
    b.ne failure
    mov x0, x25
    mov x8, #57
    svc #0
    cbnz x0, failure
    ldr x0, [x23, #8]
    add x1, x23, #256
    mov x2, #1
    mov x8, #64
    svc #0
    cmp x0, #1
    b.ne failure
    ldr x0, [x23]
    add x1, x23, #272
    mov x2, #1
    mov x8, #63
    svc #0
    cmp x0, #1
    b.ne failure
    mov x0, x26
    mov x8, #57
    svc #0
    cbnz x0, failure
    b child_exit

// pipe2 must retain both status flags and descriptor flags at creation.
pipe_direct_nonblock:
    add x0, x23, #32
    mov x1, #0x800
    movk x1, #8, lsl #16    // O_NONBLOCK | O_CLOEXEC = 0x80800
    mov x8, #59
    svc #0
    cbnz x0, failure
    ldr w24, [x23, #32]
    ldr w25, [x23, #36]
    mov x27, x24
    mov x0, x24
    mov x1, #3
    mov x8, #25
    svc #0
    str x0, [x23, #80]
    tbz x0, #11, failure
    mov x0, x25
    mov x1, #3
    mov x8, #25
    svc #0
    str x0, [x23, #88]
    tbz x0, #11, failure
    mov x0, x24
    mov x1, #1
    mov x8, #25
    svc #0
    str x0, [x23, #96]
    cmp x0, #1
    b.ne failure
    mov x0, x25
    mov x1, #1
    mov x8, #25
    svc #0
    str x0, [x23, #104]
    cmp x0, #1
    b.ne failure
    // Current runtime supports APPEND/NONBLOCK only. This rejection checks
    // that explicit implementation boundary, not Linux's O_DIRECT contract.
    mov x0, x24
    mov x1, #4
    mov x2, #0x4000
    mov x8, #25
    svc #0
    str x0, [x23, #112]
    cmn x0, #22
    b.ne failure
    mov x0, x24
    mov x1, #3
    mov x8, #25
    svc #0
    str x0, [x23, #120]
    ldr x9, [x23, #80]
    cmp x0, x9
    b.ne failure
    b pipe_nonblock_begin

// Child F_SETFL updates the shared open description through its inherited
// duplicate. Parent reads both aliases without blocking while a writer lives.
fork_pipe_nonblock:
    add x0, x23, #32
    mov x1, xzr
    mov x8, #59
    svc #0
    cbnz x0, failure
    ldr w24, [x23, #32]
    ldr w25, [x23, #36]
    mov x0, x24
    mov x8, #23
    svc #0
    tbnz x0, #63, failure
    mov x27, x0
    str x0, [x23, #40]
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    tbnz x0, #63, failure
    cbz x0, pipe_set_nonblock_child
    mov x20, x0
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w9, [sp, #32]
    cbnz w9, failure
    mov x0, x24
    mov x1, #3
    mov x8, #25
    svc #0
    str x0, [x23, #80]
    tbz x0, #11, failure
    mov x0, x27
    mov x1, #3
    mov x8, #25
    svc #0
    str x0, [x23, #88]
    tbz x0, #11, failure
pipe_nonblock_begin:
    mov x0, x24
    add x1, x23, #256
    mov x2, #1
    mov x8, #63
    svc #0
    str x0, [x23, #56]
    cmn x0, #11
    b.ne failure
    mov x0, x27
    add x1, x23, #256
    mov x2, #1
    mov x8, #63
    svc #0
    str x0, [x23, #64]
    cmn x0, #11
    b.ne failure
    mov x0, x27
    add x1, x23, #256
    mov x2, xzr
    mov x8, #63
    svc #0
    cbnz x0, failure
    mov x0, x24
    mov x1, #4
    mov x2, xzr
    mov x8, #25
    svc #0
    cbnz x0, failure
    mov x0, x27
    add x1, x23, #256
    mov x2, xzr
    mov x8, #63
    svc #0
    cbnz x0, failure
pipe_nonblock_end:
    mov x0, #1
    str x0, [x23, #72]
    b child_exit

pipe_set_nonblock_child:
    mov x0, x27
    mov x1, #4
    mov x2, #0x800
    mov x8, #25
    svc #0
    cbnz x0, failure
    b child_exit

// One direct ARM read for the cross-instance cancellation/lifetime check.
// x23 points to {read_fd, result}; the payload is at offset 256.
// A nonzero x3 explicitly selects x2 as the destination, including address 0.
pipe_single_read:
    ldr x0, [x23]
    mov x1, x2
    cbnz x3, pipe_single_buffer_ready
    add x1, x23, #256
pipe_single_buffer_ready:
    mov x2, #1
    mov x8, #63
pipe_single_read_svc:
    svc #0
pipe_single_read_return:
    str x0, [x23, #8]
    add sp, sp, #80
    ret

multi_children:
    str xzr, [sp, #56]
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    cbz x0, older_wait
    mov x20, x0
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    cbz x0, child_exit
    mov x21, x0
    mov x0, #-1
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x21
    b.ne failure
    b child_exit

traced_exec:
    mov x9, #0xa00              // SIGUSR1 | SIGUSR2
    cmp x19, #5
    b.eq block_before_clone
    cmp x19, #19
    b.lo traced_clone
    mov x9, #0x10000            // block SIGCHLD before the first stop
block_before_clone:
    str x9, [sp, #48]
    mov x0, xzr
    add x1, sp, #48
    mov x2, xzr
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, failure
    cmp x19, #5
    b.ne traced_clone
    // Queue both kinds before fork. The child inherits the mask only.
    bl queue_pending
traced_clone:
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    cbz x0, tracee
    mov x20, x0
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w1, [sp, #32]
    cmp w1, #0x57f
    b.ne failure
    cmp x19, #4
    b.eq child_exit
    cmp x19, #5
    b.eq continue_to_exit

    bl check_stop_signal
    mov x3, #16                // PTRACE_O_TRACEEXEC
    bl set_options
    cbnz x0, failure
    cmp x19, #20
    b.ne check_replacement
    mov x3, xzr
    bl set_options
    cbnz x0, failure
    b second_exec
check_replacement:
    cmp x19, #21
    b.ne second_exec
    mov x3, #0x80000000        // invalid bits must leave TRACEEXEC set
    bl set_options
    cmn x0, #22
    b.ne failure
second_exec:
    bl continue_and_wait
    mov w2, #0x57f
    cmp x19, #20
    b.eq verify_stop
    movk w2, #4, lsl #16       // PTRACE_EVENT_EXEC
verify_stop:
    cmp w1, w2
    b.ne failure
    bl check_stop_signal
continue_to_exit:
    bl continue_and_wait
    cmp w1, #0x700
    b.ne failure
    b child_exit

check_stop_signal:
    // This stop was already consumed. A poll must leave the sentinel alone.
    mov x0, x20
    add x1, sp, #40
    mov w9, #42
    str w9, [x1]
    mov x2, #1                 // WNOHANG
    mov x3, xzr
    mov x8, #260
    svc #0
    cbnz x0, failure
    ldr w9, [sp, #40]
    cmp w9, #42
    b.ne failure
    add x0, sp, #48
    sub sp, sp, #128
    mov x1, sp
    mov x2, xzr
    mov x3, #8
    mov x8, #137               // rt_sigtimedwait
    svc #0
    cmp x0, #17
    b.ne failure
    ldr w9, [sp, #8]
    cmp w9, #4                 // CLD_TRAPPED
    b.ne failure
    ldr w9, [sp, #24]
    cmp w9, #5                 // SIGTRAP without the wait status event tag
    b.ne failure
    add sp, sp, #128
    ret

set_options:
    mov x0, #0x4200
    mov x1, x20
    mov x2, xzr
    mov x8, #117
    svc #0
    ret

continue_and_wait:
    mov x0, #7
    mov x1, x20
    mov x2, xzr
    mov x3, xzr
    mov x8, #117
    svc #0
    cbnz x0, failure
    mov x0, x20
    add x1, sp, #32
    mov x2, xzr
    mov x3, xzr
    mov x8, #260
    svc #0
    cmp x0, x20
    b.ne failure
    ldr w1, [sp, #32]
    ret

queue_pending:
    mov x8, #172               // getpid
    svc #0
    mov x1, #10
    mov x8, #129               // process-directed SIGUSR1
    svc #0
    cbnz x0, failure
    mov x8, #178               // gettid
    svc #0
    mov x1, #12
    mov x8, #130               // thread-directed SIGUSR2
    svc #0
    cbnz x0, failure
    mov x12, #0xa00
check_pending:
    add x0, sp, #56
    mov x1, #8
    mov x8, #136               // rt_sigpending
    svc #0
    cbnz x0, failure
    ldr x9, [sp, #56]
    cmp x9, x12
    b.ne failure
    ret

tracee:
    cmp x19, #5
    b.ne trace_start
    mov x12, xzr
    bl check_pending
    bl queue_pending
    // A failed exec must leave both pending signals available in this image.
    adr x0, missing_image
    stp x0, xzr, [sp]
    mov x1, sp
    add x2, sp, #8
    mov x8, #221
    svc #0
    cmn x0, #2                 // ENOENT
    b.ne failure
    mov x12, #0xa00
    bl check_pending
trace_start:
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x8, #117
    svc #0
    cbnz x0, failure
    adr x0, tracee_image
    adr x9, exec_argument
    cmp x19, #19
    csel x9, x9, xzr, hs
    adr x10, pending_argument
    cmp x19, #5
    csel x9, x10, x9, eq
    stp x0, x9, [sp]
    str xzr, [sp, #16]
    mov x1, sp
    add x2, sp, #16
    mov x8, #221
    svc #0
    b failure

tracee_image:
    .asciz "/02_exit_group.elf"
exec_argument:
    .asciz "x"
pending_argument:
    .asciz "p"
missing_image:
    .asciz "/missing-exec-image"
    .balign 4

older_wait:
    str xzr, [sp, #48]
    add x0, sp, #48
    mov x1, #8
    mov x8, #133
    svc #0
    b failure

child_exit:
    mov x0, xzr
    mov x8, #94
    svc #0

failure:
    mov x0, #2
    mov x8, #94
    svc #0

signal_handler:
    cmp x19, #17
    b.hs signal_masks
    cmp x19, #16
    b.eq signal_quantum
    cmp x19, #6
    b.eq signal_quantum
    cmp x19, #7
    b.eq signal_spin
    cmp x19, #1
    b.eq signal_fault
    mov x8, #124
    svc #0
    ret

signal_fault:
    ldr x0, [x0]
    ret

signal_masks:
    cmp x0, #17
    b.ne failure
    mov x1, xzr
    add x2, x23, #48         // disposition already reset in mode 18
    mov x3, #8
    mov x8, #134
    svc #0
    cbnz x0, failure
    mov x0, #2
    add x1, x23, #40         // set empty mask to test restoration
    add x2, x23, #32         // return mask active during delivery
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, failure
signal_quantum:
    mov x9, x23
    mov x10, #16384
    mov x11, #0
    mov x0, #1
    str x0, [x9, #16]         // handler entered
signal_quantum_loop:
    add x11, x11, #1
    subs x10, x10, #1
    b.ne signal_quantum_loop
    str x11, [x9]             // complete across several 4096-block quanta
    cmp x19, #16
    b.ne signal_restore_registers
    // The interrupted CPU context is still held by the host signal runner.
    mov x0, #17
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220
    svc #0
    str x0, [x23, #24]
    cmn x0, #38
    b.ne failure
signal_restore_registers:
    // Signal return restores the interrupted context, including callee-saved
    // registers; these changes must not reach the rt_sigsuspend continuation.
    mov x19, xzr
    mov x22, xzr
    mov x23, xzr
    mov x24, xzr
    mov x25, xzr
    ret

signal_spin:
    mov x0, #1
    str x0, [x23, #16]
signal_infinite_loop:
    b signal_infinite_loop

.balign 8
// Relative addresses keep host observation independent of instruction counts.
.quad pipe_parent_data_read - _start
.quad pipe_parent_data_return - _start
.quad pipe_parent_eof_read - _start
.quad pipe_parent_eof_return - _start
.quad pipe_single_read_svc - _start
.quad pipe_single_read_return - _start
.quad pipe_nonblock_begin - _start
.quad pipe_nonblock_end - _start
