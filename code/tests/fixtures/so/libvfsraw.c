// SPDX-License-Identifier: GPL-2.0-only
// One raw SVC trampoline. bionic does not export some numbers as functions
// (getdents64 is the reason this file exists), so the M10 gates issue them
// directly from the host while still crossing the guest syscall boundary.

long vfs_syscall(long number, long a0, long a1, long a2, long a3, long a4, long a5)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	register long x4 __asm__("x4") = a4;
	register long x5 __asm__("x5") = a5;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "memory");
	return x0;
}

// A shared mapping must expose the store to another guest address before
// control returns to the runtime for the first syscall.
long shared_file_store(volatile unsigned char *target, const volatile unsigned char *alias,
		       long fd, long offset, unsigned char value)
{
	unsigned char byte = 0;
	*target = value;
	if (*alias != value) return __LINE__;
	if (vfs_syscall(67, fd, (long)&byte, 1, offset, 0, 0) != 1) return __LINE__; // pread64
	return byte == value ? 0 : __LINE__;
}

// Prefixes of Android LP64 siginfo_t and ucontext_t (asm-generic/siginfo.h,
// sys/ucontext.h and arm64 asm/sigcontext.h). The fixture has no libc headers.
struct signal_info
{
	int signo, error, code;
	unsigned long address;
};

struct signal_stack
{
	unsigned long base;
	int flags;
	unsigned long size;
};

// The FPSIMD record the runtime stores first in uc_mcontext.__reserved.
struct signal_fpsimd
{
	unsigned magic, size, fpsr, fpcr;
	unsigned long v[32][2];
};

struct signal_context
{
	unsigned long flags, link;
	struct signal_stack stack;
	unsigned long mask;
	char padding[128 - sizeof(unsigned long)];
	_Alignas(16) unsigned long fault_address;
	unsigned long regs[31], sp, pc, pstate;
	_Alignas(16) struct signal_fpsimd fp;
	struct {
		unsigned magic, size;
		unsigned long value;
	} esr;
	unsigned long terminator;
};

_Static_assert(__builtin_offsetof(struct signal_info, address) == 16, "si_addr");
_Static_assert(__builtin_offsetof(struct signal_context, mask) == 40, "uc_sigmask");
_Static_assert(__builtin_offsetof(struct signal_context, fault_address) == 176, "uc_mcontext");
_Static_assert(__builtin_offsetof(struct signal_context, pc) == 440, "uc_mcontext.pc");
_Static_assert(__builtin_offsetof(struct signal_context, fp) == 464, "uc_mcontext.__reserved");
_Static_assert(__builtin_offsetof(struct signal_context, esr) == 992, "esr_context");

static volatile struct
{
	unsigned long page, size;
	unsigned long address, fault_address, handler_local, interrupted_sp;
	unsigned long saved_mask, active_mask, esr;
	unsigned long saved_stack, saved_size;
	int saved_flags, active_flags;
	int calls, signo, info_signo, error, code;
	long mask_result, stack_result, replace_result, protect_result;
} observation;

void page_fault_handler(int signal, struct signal_info *info, void *frame)
{
	const struct signal_context *context = frame;
	struct signal_stack stack = {0};
	unsigned long blocked = 0;
	++observation.calls;
	observation.signo = signal;
	observation.handler_local = (unsigned long)&stack;
	if (info)
	{
		observation.info_signo = info->signo;
		observation.error = info->error;
		observation.code = info->code;
		observation.address = info->address;
	}
	if (context)
	{
		observation.fault_address = context->fault_address;
		observation.interrupted_sp = context->sp;
		observation.saved_mask = context->mask;
		observation.saved_stack = context->stack.base;
		observation.saved_size = context->stack.size;
		observation.saved_flags = context->stack.flags;
	}
	// Query the live mask and stack while the handler is running.
	observation.mask_result = vfs_syscall(135, 0, 0, (long)&blocked, sizeof(blocked), 0, 0);
	observation.active_mask = blocked;
	observation.stack_result = vfs_syscall(132, 0, (long)&stack, 0, 0, 0, 0);
	observation.active_flags = stack.flags;
	if (stack.flags == 1)
		observation.replace_result = vfs_syscall(132, (long)&stack, 0, 0, 0, 0, 0);
	// Restore write access to the preallocated page only. Returning normally
	// must retry the interrupted store without modifying the signal frame.
	observation.protect_result = vfs_syscall(226, observation.page, observation.size, 3, 0, 0, 0);
	__asm__ volatile("movi v16.2d, #0\n"
			 "cmp %w0, #0" : : "r"(signal) : "v16", "cc");
}

// Report the failed guest check by source line, or zero on a successful retry.
long page_fault_store(unsigned long page, unsigned long size, volatile unsigned long *target,
		      unsigned long value, unsigned long alt, unsigned long alt_size,
		      unsigned long saved_mask, unsigned long active_mask)
{
	volatile unsigned long local = 0;
	observation.page = page;
	observation.size = size;
	observation.calls = 0;
	observation.address = observation.fault_address = 0;
	// Keep a caller-saved vector and NZCV live across the interrupted store.
	// The handler deliberately uses this vector, as an ordinary C call may.
	unsigned long low, high, equal;
	__asm__ volatile("dup v16.2d, %3\n"
			 "cmp %3, %3\n"
			 "str %3, [%4]\n"
			 "cset %2, eq\n"
			 "umov %0, v16.d[0]\n"
			 "umov %1, v16.d[1]"
			 : "=&r"(low), "=&r"(high), "=&r"(equal)
			 : "r"(value), "r"(target) : "v16", "cc", "memory");
	if (low != value || high != value || !equal)
		return __LINE__;
	if (observation.calls != 1 || observation.protect_result || *target != value)
		return __LINE__;
	if (observation.signo != 11 || observation.info_signo != 11 ||
	    observation.error != 0 || observation.code != 2) // SIGSEGV, SEGV_ACCERR
		return __LINE__;
	if (observation.address != (unsigned long)target || observation.fault_address != (unsigned long)target)
		return __LINE__;
	if (observation.mask_result || observation.active_mask != active_mask || observation.saved_mask != saved_mask)
		return __LINE__;
	if (observation.stack_result || observation.saved_stack != alt || observation.saved_size != alt_size)
		return __LINE__;
	if (observation.saved_flags != (alt ? 0 : 2) || observation.active_flags != (alt ? 1 : 2))
		return __LINE__;
	if ((unsigned long)&local - observation.interrupted_sp >= size)
		return __LINE__;
	if (alt)
	{
		if (observation.replace_result != -1 || observation.handler_local - alt >= alt_size)
			return __LINE__;
	}
	else if (observation.interrupted_sp - observation.handler_local >= 16384)
	{
		return __LINE__;
	}
	return 0;
}

// STP Q across a page boundary. The synchronous handler records the signal and
// the interrupted registers, then skips the store so the host can count the
// bytes committed before the fault. The host zeroes the record first.
struct stp_pair_result
{
	unsigned long signo, error, code, address, fault_address;
	unsigned long store_pc, pc, base, q0[2], q1[2];
	unsigned long base_after, q0_after[2], q1_after[2];
	unsigned long calls;
};

static volatile struct stp_pair_result *stp_pair_output;

void stp_pair_handler(int signal, struct signal_info *info, struct signal_context *context)
{
	volatile struct stp_pair_result *out = stp_pair_output;
	out->calls = out->calls + 1;
	out->signo = signal;
	out->error = info->error;
	out->code = info->code;
	out->address = info->address;
	out->fault_address = context->fault_address;
	out->pc = context->pc;
	out->base = context->regs[9];
	out->q0[0] = context->fp.v[0][0];
	out->q0[1] = context->fp.v[0][1];
	out->q1[0] = context->fp.v[1][0];
	out->q1[1] = context->fp.v[1][1];
	context->pc += 4;
}

// stp q0, q1, [x9], #32 at `address` with q0 = (lo0, hi0) and q1 = (lo1, hi1).
long stp_pair_store(unsigned long address, unsigned long lo0, unsigned long hi0,
		    unsigned long lo1, unsigned long hi1, struct stp_pair_result *result)
{
	register unsigned long x9 __asm__("x9") = address;
	unsigned long q0[2], q1[2], store_pc;
	stp_pair_output = result;
	__asm__ volatile("mov v0.d[0], %[lo0]\n"
			 "mov v0.d[1], %[hi0]\n"
			 "mov v1.d[0], %[lo1]\n"
			 "mov v1.d[1], %[hi1]\n"
			 "adr %[store_pc], 1f\n"
			 "1: stp q0, q1, [%[base]], #32\n"
			 "umov %[a0], v0.d[0]\n"
			 "umov %[a1], v0.d[1]\n"
			 "umov %[b0], v1.d[0]\n"
			 "umov %[b1], v1.d[1]"
			 : [base] "+r"(x9), [store_pc] "=r"(store_pc), [a0] "=r"(q0[0]),
			   [a1] "=r"(q0[1]), [b0] "=r"(q1[0]), [b1] "=r"(q1[1])
			 : [lo0] "r"(lo0), [hi0] "r"(hi0), [lo1] "r"(lo1), [hi1] "r"(hi1)
			 : "v0", "v1", "memory");
	result->store_pc = store_pc;
	result->base_after = x9;
	result->q0_after[0] = q0[0];
	result->q0_after[1] = q0[1];
	result->q1_after[0] = q1[0];
	result->q1_after[1] = q1[1];
	return 0;
}

// AdvSIMD load/store multiple structures across a page boundary. The handler
// records the signal and the interrupted registers, then skips the instruction
// so the host can count what the store committed. The host zeroes the record.
struct neon_struct_result
{
	unsigned long signo, error, code, address, fault_address;
	unsigned long insn_pc, pc, base, v[4][2];
	unsigned long base_after, v_after[4][2];
	unsigned long calls;
};

static volatile struct neon_struct_result *neon_struct_output;

void neon_struct_handler(int signal, struct signal_info *info, struct signal_context *context)
{
	volatile struct neon_struct_result *out = neon_struct_output;
	int i;
	out->calls = out->calls + 1;
	out->signo = signal;
	out->error = info->error;
	out->code = info->code;
	out->address = info->address;
	out->fault_address = context->fault_address;
	out->pc = context->pc;
	out->base = context->regs[9];
	for (i = 0; i < 4; i++)
	{
		out->v[i][0] = context->fp.v[i][0];
		out->v[i][1] = context->fp.v[i][1];
	}
	context->pc += 4;
}

#define NEON_STRUCT_BODY(insn)                                                   \
	__asm__ volatile("ldr q0, [%[q0]]\n"                                     \
			 "ldr q1, [%[q1]]\n"                                     \
			 "ldr q2, [%[q2]]\n"                                     \
			 "ldr q3, [%[q3]]\n"                                     \
			 "adr %[insn_pc], 1f\n"                                  \
			 "1: " insn ", [%[base]], #64\n"                          \
			 "str q0, [%[q0]]\n"                                     \
			 "str q1, [%[q1]]\n"                                     \
			 "str q2, [%[q2]]\n"                                     \
			 "str q3, [%[q3]]\n"                                     \
			 : [base] "+r"(x9), [insn_pc] "=&r"(insn_pc)              \
			 : [q0] "r"(q[0]), [q1] "r"(q[1]), [q2] "r"(q[2]),       \
			   [q3] "r"(q[3])                                        \
			 : "v0", "v1", "v2", "v3", "memory");                    \
	result->insn_pc = insn_pc;                                               \
	result->base_after = x9;                                                 \
	for (i = 0; i < 4; i++)                                                  \
	{                                                                       \
		result->v_after[i][0] = q[i][0];                                 \
		result->v_after[i][1] = q[i][1];                                 \
	}                                                                       \
	return 0;

// st4 {v0.16b-v3.16b}, [x9], #64 at `address` with v0-v3 loaded from the
// eight words at `v` first and stored back into the record afterwards.
long neon_struct_st4(unsigned long address, const unsigned long *v,
		     struct neon_struct_result *result)
{
	register unsigned long x9 __asm__("x9") = address;
	unsigned long q[4][2], insn_pc;
	int i;
	neon_struct_output = result;
	for (i = 0; i < 4; i++)
	{
		q[i][0] = v[2 * i];
		q[i][1] = v[2 * i + 1];
	}
	NEON_STRUCT_BODY("st4 {v0.16b, v1.16b, v2.16b, v3.16b}")
}

// ld4 {v0.16b-v3.16b}, [x9], #64 at `address`, same register traffic.
long neon_struct_ld4(unsigned long address, const unsigned long *v,
		     struct neon_struct_result *result)
{
	register unsigned long x9 __asm__("x9") = address;
	unsigned long q[4][2], insn_pc;
	int i;
	neon_struct_output = result;
	for (i = 0; i < 4; i++)
	{
		q[i][0] = v[2 * i];
		q[i][1] = v[2 * i + 1];
	}
	NEON_STRUCT_BODY("ld4 {v0.16b, v1.16b, v2.16b, v3.16b}")
}

// Interrupt a reservation, then create another one inside the handler.
// Neither may cross the corresponding signal boundary.
static volatile unsigned long exclusive_word, handler_status;

static inline unsigned long try_exclusive_store(void)
{
	unsigned long status;
	__asm__ volatile("stxr %w0, %2, [%1]" : "=&r"(status)
			 : "r"(&exclusive_word), "r"(9UL) : "memory");
	return status;
}

// Observe exactly one AArch64 memory access. The synchronous handler advances
// past that single instruction so the test can inspect its signal and address.
static void file_fault_handler(int signal, struct signal_info *info, struct signal_context *context)
{
	handler_status = try_exclusive_store();
	++observation.calls;
	observation.signo = signal;
	observation.info_signo = info->signo;
	observation.error = info->error;
	observation.code = info->code;
	observation.address = info->address;
	observation.fault_address = context->fault_address;
	observation.interrupted_sp = context->sp;
	observation.esr = context->esr.value;
	context->pc += 4;
	__asm__ volatile("ldxr xzr, [%0]" : : "r"(&exclusive_word) : "memory");
}

enum access_kind { ordinary_access, ordered_access, sp_access, cas_access, casp_access, ldadd_access, stadd_access };

static long check_page_access(unsigned long address, int store, int expected_signal,
                              unsigned long fault_address, enum access_kind kind)
{
	struct action { unsigned long handler, flags, restorer, mask; };
	const struct action action = { (unsigned long)file_fault_handler, 4, 0, 0 }; // SA_SIGINFO
	struct action bus, segv;
	if (vfs_syscall(134, 7, (long)&action, (long)&bus, 8, 0, 0)) return __LINE__;
	if (vfs_syscall(134, 11, (long)&action, (long)&segv, 8, 0, 0))
	{
		vfs_syscall(134, 7, (long)&bus, 0, 8, 0, 0);
		return __LINE__;
	}
	observation.calls = 0;
	if (expected_signal)
	{
		exclusive_word = 5;
		handler_status = 0;
		__asm__ volatile("ldxr xzr, [%0]" : : "r"(&exclusive_word) : "memory");
	}
	if (kind == sp_access)
		__asm__ volatile("sub sp, sp, #8\n"
		                 "mov %0, sp\n"
		                 "ldr xzr, [sp, #8]\n"
		                 "add sp, sp, #8" : "=r"(fault_address) : : "memory");
	else if (kind == ordered_access && store)
		__asm__ volatile("stlr xzr, [%0]" : : "r"(address) : "memory");
	else if (kind == ordered_access)
		__asm__ volatile("ldar xzr, [%0]" : : "r"(address) : "memory");
	else if (kind == cas_access)
		__asm__ volatile(".arch_extension lse\nmov x10, xzr\ncas x10, xzr, [%0]"
		                 : : "r"(address) : "x10", "memory");
	else if (kind == casp_access)
		__asm__ volatile(".arch_extension lse\nmov x10, xzr\nmov x11, xzr\n"
		                 "mov x12, xzr\nmov x13, xzr\ncasp x10, x11, x12, x13, [%0]"
		                 : : "r"(address) : "x10", "x11", "x12", "x13", "memory");
	else if (kind == ldadd_access)
		__asm__ volatile(".arch_extension lse\nldadd %1, x10, [%0]"
		                 : : "r"(address), "r"(1UL) : "x10", "memory");
	else if (kind == stadd_access)
		__asm__ volatile(".arch_extension lse\nstadd %1, [%0]"
		                 : : "r"(address), "r"(1UL) : "memory");
	else if (store)
		__asm__ volatile("str xzr, [%0]" : : "r"(address) : "memory");
	else
		__asm__ volatile("ldr xzr, [%0]" : : "r"(address) : "memory");
	const unsigned long resumed_status = expected_signal ? try_exclusive_store() : 0;
	const long restored = vfs_syscall(134, 11, (long)&segv, 0, 8, 0, 0);
	if (vfs_syscall(134, 7, (long)&bus, 0, 8, 0, 0) || restored) return __LINE__;
	if (!expected_signal) return observation.calls ? __LINE__ : 0;
	if (handler_status != 1 || resumed_status != 1 || exclusive_word != 5) return __LINE__;
	if (observation.calls != 1 || observation.signo != expected_signal ||
	    observation.info_signo != expected_signal || observation.error ||
	    observation.code != (kind == ordinary_access ? 2 : 1)) return __LINE__; // BUS_ADRALN or BUS_ADRERR/SEGV_ACCERR
	if (observation.address != fault_address) return __LINE__;
	if (kind == sp_access) {
		if (observation.interrupted_sp != fault_address || observation.fault_address ||
		    observation.esr != 0xffffffff9a000000UL) return __LINE__;
	} else {
		if (observation.fault_address != (fault_address & 0x00ffffffffffffffUL)) return __LINE__;
		// On the measured cores, even STADD has WnR clear on an alignment fault.
		if (kind != ordinary_access && observation.esr != (store ? 0x92000061UL : 0x92000021UL)) return __LINE__;
	}
	return 0;
}

long file_page_access(unsigned long address, int store, int expected_signal, unsigned long fault_address)
{
	return check_page_access(address, store, expected_signal, fault_address, ordinary_access);
}

long sp_alignment_fault(void)
{
	// Effective address is aligned. Only the original SP violates the constraint.
	return check_page_access(0, 0, 7, 0, sp_access);
}

long ordered_alignment_fault(unsigned long address, int store)
{
	return check_page_access(address, store, 7, address, ordered_access);
}

long lse_alignment_faults(unsigned long address)
{
	const enum access_kind cases[] = { cas_access, casp_access, ldadd_access, stadd_access };
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
	{
		const long error = check_page_access(address, 0, 7, address, cases[i]);
		if (error) return error;
	}
	return 0;
}

static const char fork_path[] = "/10f-fork-shared.bin";

static int fork_file_child(long fd, long page, volatile unsigned char *shared,
			   volatile unsigned char *alias, volatile unsigned char *dirty)
{
	if (dirty[0] != 'P' || dirty[page] != 'Y' || alias[page] != 'Q') return 1;
	dirty[0] = 'C';
	if (shared_file_store(shared, alias, fd, 0, 'M')) return 2;

	// A mapping opened after fork must join the same file, too.
	long reopened = vfs_syscall(56, -100, (long)fork_path, 2, 0, 0, 0); // openat
	if (reopened < 0) return 3;
	long fresh = vfs_syscall(222, 0, page, 3, 1, reopened, 0);
	if (fresh <= 0) return 4;
	if (shared_file_store((volatile unsigned char *)fresh + 1, shared + 1, reopened, 1, 'N')) return 5;
	if (dirty[0] != 'C' || dirty[1]) return 6;
	if (vfs_syscall(46, reopened, page, 0, 0, 0, 0)) return 7; // ftruncate
	if (vfs_syscall(215, fresh, page, 0, 0, 0, 0)) return 8;
	if (vfs_syscall(215, (long)shared, 2 * page, 0, 0, 0, 0)) return 9;
	return 0;
}

static int exec_file_child(long fd, volatile unsigned *clear_tid)
{
	long tid = vfs_syscall(96, (long)clear_tid, 0, 0, 0, 0, 0); // set_tid_address
	if (tid <= 0 || tid != vfs_syscall(178, 0, 0, 0, 0, 0, 0)) return 10;
	if (vfs_syscall(62, fd, 2, 0, 0, 0, 0) != 2) return 11; // lseek past MN
	if (vfs_syscall(24, fd, 1, 0, 0, 0, 0) != 1) return 12; // dup3 to stdout
	// Empty argv[0] selects the existing argc and AT_EXECFN reports.
	const char *argv[] = { "", 0 };
	vfs_syscall(221, (long)"./10_task_tree.elf", (long)argv, 0, 0, 0, 0);
	return 13;
}

static long check_fork_file(long fd, long page)
{
	if (vfs_syscall(46, fd, 2 * page, 0, 0, 0, 0)) return __LINE__;
	volatile unsigned char *shared = (void *)vfs_syscall(222, 0, 2 * page, 3, 1, fd, 0);
	volatile unsigned char *alias = (void *)vfs_syscall(222, 0, 2 * page, 1, 1, fd, 0);
	volatile unsigned char *clean = (void *)vfs_syscall(222, 0, 2 * page, 1, 2, fd, 0);
	volatile unsigned char *dirty = (void *)vfs_syscall(222, 0, 2 * page, 3, 2, fd, 0);
	const long maps[] = { (long)shared, (long)alias, (long)clean, (long)dirty };
	for (unsigned i = 0; i < sizeof(maps) / sizeof(*maps); ++i)
		if (maps[i] <= 0) return __LINE__;
	shared[0] = 'A';
	shared[page] = 'Q';
	dirty[0] = 'P';
	dirty[page] = 'Y';
	if (clean[0] != 'A' || clean[page] != 'Q') return __LINE__;

	long pid = vfs_syscall(220, 17, 0, 0, 0, 0, 0); // clone(SIGCHLD)
	if (pid < 0) return __LINE__;
	if (!pid)
	{
		int code = fork_file_child(fd, page, shared, alias, dirty);
		vfs_syscall(94, code, 0, 0, 0, 0, 0); // exit_group
		__builtin_unreachable();
	}
	int status = -1;
	if (vfs_syscall(260, pid, (long)&status, 0, 0, 0, 0) != pid || status) return __LINE__; // wait4
	if (shared[0] != 'M' || shared[1] != 'N' || alias[0] != 'M' || alias[1] != 'N') return __LINE__;
	if (clean[0] != 'M' || clean[1] != 'N') return __LINE__;
	if (dirty[0] != 'P' || dirty[1]) return __LINE__;

	// Truncation discards the entire second page, including private copies.
	if (file_page_access((long)shared + page, 0, 7, (long)shared + page)) return __LINE__;
	if (file_page_access((long)dirty + page, 0, 7, (long)dirty + page)) return __LINE__;
	if (vfs_syscall(46, fd, 2 * page, 0, 0, 0, 0)) return __LINE__;
	if (shared[page] || alias[page] || clean[page] || dirty[page]) return __LINE__;

	// Replacing the image must not clear the old address space's TID word.
	const unsigned marker = 0x11223344;
	volatile unsigned *clear_tid = (volatile unsigned *)(shared + 128);
	*clear_tid = marker;
	pid = vfs_syscall(220, 17, 0, 0, 0, 0, 0);
	if (pid < 0) return __LINE__;
	if (!pid)
	{
		int code = exec_file_child(fd, clear_tid);
		vfs_syscall(94, code, 0, 0, 0, 0, 0);
		__builtin_unreachable();
	}
	status = -1;
	if (vfs_syscall(260, pid, (long)&status, 0, 0, 0, 0) != pid || status) return __LINE__;
	if (*clear_tid != marker) return __LINE__;
	unsigned saved = 0;
	if (vfs_syscall(67, fd, (long)&saved, sizeof(saved), 128, 0, 0) != sizeof(saved) || saved != marker)
		return __LINE__;
	static const char expected[] = "MNargc\t1\nexecfn_match\t1\n";
	for (unsigned i = 0; i < sizeof(expected) - 1; ++i)
	{
		if (shared[i] != expected[i] || alias[i] != expected[i] || clean[i] != expected[i]) return __LINE__;
		if (dirty[i] != (i ? 0 : 'P')) return __LINE__;
	}
	for (unsigned i = 0; i < sizeof(maps) / sizeof(*maps); ++i)
		if (vfs_syscall(215, maps[i], 2 * page, 0, 0, 0, 0)) return __LINE__;
	unsigned char bytes[sizeof(expected) - 1];
	if (vfs_syscall(67, fd, (long)bytes, sizeof(bytes), 0, 0, 0) != sizeof(bytes)) return __LINE__;
	for (unsigned i = 0; i < sizeof(bytes); ++i)
		if (bytes[i] != expected[i]) return __LINE__;
	return 0;
}

long shared_file_fork(long page)
{
	long fd = vfs_syscall(56, -100, (long)fork_path, 2 | 64 | 128, 0600, 0, 0); // O_RDWR|O_CREAT|O_EXCL
	if (fd < 0) return __LINE__;
	long result = check_fork_file(fd, page);
	if (vfs_syscall(35, -100, (long)fork_path, 0, 0, 0, 0)) return __LINE__; // unlinkat
	if (vfs_syscall(57, fd, 0, 0, 0, 0, 0)) return __LINE__;
	return result;
}

// The host observes entry independently of the guest's execution lock.
static int wait_in_phdr(void *info, unsigned long size, void *arg)
{
	(void)info;
	(void)size;
	(void)arg;
	long fd = vfs_syscall(56, -100, (long)"/10f-nested-ready", 1 | 64 | 128, 0600, 0, 0);
	if (fd < 0) return 1;
	for (;;) __asm__ volatile("yield");
}

long fork_in_phdr(int (*iterate)(int (*)(void *, unsigned long, void *), void *))
{
	long pid = vfs_syscall(220, 17, 0, 0, 0, 0, 0);
	if (pid) return pid;
	iterate(wait_in_phdr, 0);
	vfs_syscall(94, 1, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}

// Each level changes its own saved X0 and Q31, then resumes past one
// instruction. The inner handler must never consume the outer context.
static volatile struct
{
	unsigned long second, stack, size, mask;
	unsigned calls, error, bus, frame_edit;
} nested;

static unsigned long nested_access(unsigned long address, int bus)
{
	register unsigned long value __asm__("x0") = 40;
	unsigned long lo, hi;
	__asm__ volatile("dup v31.2d, %0\n"
	                 "cbz %w4, 1f\n"
	                 "ldar xzr, [%3]\n"
	                 "b 2f\n"
	                 "1: str xzr, [%3]\n"
	                 "2: umov %1, v31.d[0]\n"
	                 "umov %2, v31.d[1]"
	                 : "+r"(value), "=r"(lo), "=r"(hi)
	                 : "r"(address), "r"(bus) : "v31", "memory");
	if (lo != value + 1 || hi != value + 2) nested.error = __LINE__;
	return value;
}

static void nested_handler(int sig, struct signal_info *info, struct signal_context *ctx)
{
	const unsigned index = nested.calls++;
	if (ctx->esr.magic != 0x45535201 || ctx->esr.size != 16 || ctx->terminator ||
	    ctx->esr.value != (index && nested.bus ? 0x92000021UL : 0x9200004fUL))
		nested.error = __LINE__;
	unsigned long mask = 0;
	if (index > 1 || info->signo != sig || ctx->regs[0] != 40 ||
	    ctx->fp.v[31][0] != 40 || ctx->fp.v[31][1] != 40) nested.error = __LINE__;
	if (nested.size && (unsigned long)&mask - nested.stack >= nested.size) nested.error = __LINE__;
	if (index)
	{
		if (info->address != nested.second || ctx->mask != nested.mask ||
		    (unsigned long)ctx >= ctx->sp) nested.error = __LINE__;
	}
	else
	{
		if (vfs_syscall(135, 0, 0, (long)&mask, 8, 0, 0)) nested.error = __LINE__;
		nested.mask = mask;
		if (nested_access(nested.second, nested.bus) != 81) nested.error = __LINE__;
		if (vfs_syscall(135, 0, 0, (long)&mask, 8, 0, 0) || mask != nested.mask)
			nested.error = __LINE__;
	}
	ctx->regs[0] = 80 + index;
	ctx->fp.v[31][0] = 81 + index;
	ctx->fp.v[31][1] = 82 + index;
	ctx->pc += index && nested.frame_edit == 1 ? 1 : 4;
	if (index && nested.frame_edit == 2) ctx->esr.size = 8;
	if (index && nested.frame_edit == 3) ctx->terminator = 1;
	if (index && nested.frame_edit == 4) ctx->esr.magic = ctx->esr.size = 0;
}

long nested_faults(unsigned long page, unsigned long second, unsigned long stack,
                   unsigned long size, unsigned long flags, unsigned long mask,
                   unsigned bus, unsigned frame_edit)
{
	struct action { unsigned long handler, flags, restorer, mask; };
	const struct action action = { (unsigned long)nested_handler, 4 | 0x08000000 | flags, 0, mask };
	struct signal_stack alt = { stack, 0, size };
	if (size && vfs_syscall(132, (long)&alt, 0, 0, 0, 0, 0)) return __LINE__;
	if (vfs_syscall(134, 7, (long)&action, 0, 8, 0, 0) ||
	    vfs_syscall(134, 11, (long)&action, 0, 8, 0, 0)) return __LINE__;
	nested.second = second;
	nested.stack = stack;
	nested.size = size;
	nested.bus = bus;
	nested.frame_edit = frame_edit;
	nested.calls = nested.error = 0;
	if (nested_access(page, 0) != 80 || nested.calls != 2) return __LINE__;
	unsigned long after = 0;
	if (vfs_syscall(135, 0, 0, (long)&after, 8, 0, 0) || after) return __LINE__;
	return nested.error;
}
