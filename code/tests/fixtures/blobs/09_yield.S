// SPDX-License-Identifier: GPL-2.0-only
// Single-CPU scheduling with cooperative waits and pure atomic spin loops.
// x0 = shared words {ready, release, payload, done, child_tid},
// x1 = child stack top, x2 = mode:
//   0: parent calls sched_yield while waiting for the child (original case).
//   1: parent spins without a syscall while the child publishes its payload.
//   2: child spins until the parent resumes from sched_yield and releases it.
//   3: both threads spin during a two-way handshake without waiting syscalls.
//   4: x1 is a host thunk; re-enter a finite guest loop through call_guest.
//      x3 supplies iterations per loop, with sched_yield between two loops.
//   5: main blocks in futex; a thread-event listener releases the faulting child.
//   6: main returns with a waiting child; the host releases it after the call.
//   7: retry marker; it must not execute after an unhandled child fault.
//   8: return from clone without joining, so another clone can overlap exit.
//   9: join the child previously started in mode 8.
//   10-12: nested futex wait, ppoll and a trap with no return.
//   13-15: switch after LDXR. The peer does not touch the reserved word,
//          writes its current value, or changes and restores it.
//   16: single-threaded LDXR/STXR spanning several scheduling quanta.
// Modes 0-3 and 13-15 share clone, exit and the final futex join. Each returns
// normally so the host can call this entry again after warmup.

	.text
	.globl _start
_start:
	cmp	x2, #7
	b.eq	fault_retry
	mov	x19, x0
	mov	x20, x1
	mov	x21, x2
	mov	x22, x30
	add	x24, x19, #4		// release
	add	x25, x19, #16		// child_tid
	cmp	x21, #9
	b.eq	parent_join
	stp	xzr, xzr, [x19]
	str	wzr, [x25]
	cmp	x21, #4
	b.eq	nested_host
	cmp	x21, #10
	b.lo	start_clone
	cmp	x21, #13
	b.lo	nested_wait_host
	add	x23, x19, #128		// separate the reserved word from handshake data
	mov	w26, #5
	str	w26, [x23]
	mov	w27, #9
	cmp	x21, #16
	b.eq	single_exclusive
start_clone:

	// clone(CLONE_VM|FS|FILES|SIGHAND|THREAD|PARENT_SETTID|CHILD_CLEARTID,
	//       stack_top, &child_tid, 0, &child_tid) = flags 0x310f00.
	movz	x0, #0x0f00
	movk	x0, #0x31, lsl #16
	mov	x1, x20
	mov	x2, x25
	mov	x3, #0
	mov	x4, x25
	mov	x8, #220
	svc	#0
	cbnz	x0, parent

child:
	cmp	x21, #13
	b.hs	child_ready
	cmp	x21, #8
	b.eq	child_publish
	cmp	x21, #5
	b.ge	fault_child
	cmp	x21, #2
	b.lt	child_publish
child_ready:
	mov	w1, #1
	stlr	w1, [x19]		// ready before entering the pure spin loop
child_spin:
	ldar	w1, [x24]
	cbz	w1, child_spin
	cmp	x21, #14
	b.lo	child_publish
	b.eq	child_same
	str	w27, [x23]
child_same:
	str	w26, [x23]
child_publish:
	mov	w1, #0x1234
	str	w1, [x19, #8]
	add	x9, x19, #12
	mov	w1, #1
	stlr	w1, [x9]		// publish payload before done
	mov	x0, #0
	mov	x8, #93			// exit (this thread)
	svc	#0
	b	.

parent:
	cmp	x21, #8
	b.eq	done_clone
	cmp	x21, #5
	b.eq	fault_parent_wait
	cmp	x21, #6
	b.eq	fault_parent_return
	cmp	x21, #2
	b.lt	parent_wait_done
parent_wait_ready:
	ldar	w1, [x19]
	cbnz	w1, parent_release
	cmp	x21, #2
	b.ne	parent_wait_ready	// mode 3 has no syscall in this wait
	mov	x8, #124
	svc	#0
	b	parent_wait_ready
parent_release:
	cmp	x21, #13
	b.lo	publish_release
	ldxr	w26, [x23]
publish_release:
	mov	w1, #1
	stlr	w1, [x24]
parent_wait_done:
	add	x9, x19, #12
	ldar	w1, [x9]
	cbnz	w1, parent_acquired
	cbnz	x21, parent_wait_done	// modes 1-3 are pure atomic waits
	mov	x8, #124		// original sched_yield path
	svc	#0
	b	parent_wait_done

parent_acquired:
	cmp	x21, #13
	b.lo	parent_join
	stxr	w28, w27, [x23]
	stp	w26, w28, [x19, #24]
parent_join:
	// Wait for exit's CHILD_CLEARTID before reusing the shared page/stack.
	ldar	w2, [x25]
	cbz	w2, done
	mov	x0, x25
	mov	x1, #0			// FUTEX_WAIT
	mov	x3, #0
	mov	x8, #98
	svc	#0
	b	parent_join
done:
	ldr	w0, [x19, #8]
done_clone:
	mov	x30, x22
	ret

single_exclusive:
	ldxr	w26, [x23]
single_spin:
	subs	x3, x3, #1
	b.ne	single_spin
	stxr	w28, w27, [x23]
	stp	w26, w28, [x19, #24]
	mov	w0, w28
	b	done_clone

fault_child:
	adr	x9, fault_load
	str	x9, [x19, #24]
	mov	x8, #178			// gettid
	svc	#0
	str	x0, [x19, #32]
	mov	w1, #1
	stlr	w1, [x19]
fault_child_wait:
	ldar	w1, [x24]
	cbz	w1, fault_child_wait
	mov	x9, #0
fault_load:
	ldr	x0, [x9, #0x18]
	b	.

fault_parent_wait:
	mov	x0, x24
	mov	x1, #0			// FUTEX_WAIT, no timeout and no guest wake
	mov	x2, #0
	mov	x3, #0
	mov	x8, #98
	svc	#0
	mov	w1, #1
	str	w1, [x19, #12]		// must remain zero after the worker fault
	mov	x30, x22
	ret

fault_parent_return:
	ldar	w1, [x19]
	cbz	w1, fault_parent_return
	mov	x0, #0x1234
	mov	x30, x22
	ret

fault_retry:
	mov	w1, #1
	str	w1, [x0, #12]
	ret

nested_host:
	// ADR resolves the nested entry from this blob; no host-side offset.
	mov	x9, x20
	mov	x1, x19
	adr	x0, nested_guest
	mov	x2, x3
	// The host SVC must isolate the nested call from this reservation.
	add	x23, x19, #128
	mov	w27, #5
	str	w27, [x23]
	ldxr	wzr, [x23]
	blr	x9
	stxr	w26, wzr, [x23]
	str	w26, [x19, #24]
	mov	x30, x22
	ret

nested_guest:
	mov	x9, x0
	add	x15, x9, #128
	stxr	w14, wzr, [x15]
	str	w14, [x9, #28]
	mov	x10, x1
	mov	x11, #0
nested_first_loop:
	add	x11, x11, #1
	subs	x10, x10, #1
	b.ne	nested_first_loop
	str	w11, [x9, #8]
	mov	w12, #1
	stlr	w12, [x9]
	mov	x8, #124
	svc	#0
	add	x13, x9, #4
	mov	w12, #1
	stlr	w12, [x13]
	mov	x10, x1
nested_second_loop:
	add	x11, x11, #1
	subs	x10, x10, #1
	b.ne	nested_second_loop
	str	w11, [x9, #12]
	mov	x0, x11
	ret

nested_wait_host:
	adr	x0, nested_wait
	mov	x1, x19
	mov	x2, x21
	blr	x20
	mov	x30, x22
	ret

nested_wait:
	mov	x9, x0
	cmp	x1, #12
	b.eq	nested_unknown
	// A bounded timeout keeps this a finite regression on broken runtimes.
	mov	x10, #10000
	stp	xzr, x10, [x9, #32]
	cmp	x1, #11
	b.eq	nested_poll
	mov	x1, #0
	mov	x2, #1			// mismatch completes immediately
	mov	x3, #0
	mov	x8, #98
	svc	#0
	str	w0, [x9, #4]
	mov	x0, x9
	mov	x2, #0
	add	x3, x9, #32
	svc	#0
	b	nested_marker
nested_poll:
	mov	x0, #0
	mov	x1, #0
	add	x2, x9, #32
	mov	x3, #0
	mov	x4, #0
	mov	x8, #73
	svc	#0
nested_marker:
	str	w0, [x9, #8]
	mov	w0, #0x2468
	str	w0, [x9, #12]
	ret
nested_unknown:
	svc	#1
	b	nested_marker
