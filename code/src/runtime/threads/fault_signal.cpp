// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/threads/scheduler.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "runtime/memory/address_space.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/process/process_manager.hpp"
#include "runtime/threads/signal_state.hpp"

namespace duckemu::runtime::threads
{
namespace
{
constexpr uint64_t kExposeTagBits = 0x800;
constexpr uint32_t kFpSimdMagic = 0x46508001;
constexpr uint32_t kEsrMagic = 0x45535201;
constexpr uint64_t kUserFlags = 0xf0000000; // NZCV without the engine's exception level.

// Android NDK arm64 sys/ucontext.h and asm/sigcontext.h. The host libc has
// different signal set and floating point register layouts.
struct alignas(16) FpSimd
{
	uint32_t magic;
	uint32_t size;
	uint32_t fpsr;
	uint32_t fpcr;
	uint64_t q[32][2];
};

struct alignas(16) EsrContext
{
	uint32_t magic;
	uint32_t size;
	uint64_t value;
};

struct alignas(16) MachineContext
{
	uint64_t address;
	uint64_t x[31];
	uint64_t sp;
	uint64_t pc;
	uint64_t pstate;
	FpSimd fp;
	EsrContext esr;
	uint8_t reserved[4096 - sizeof(FpSimd) - sizeof(EsrContext)];
};

struct SignalFrame
{
	int32_t number;
	int32_t error;
	int32_t code;
	uint32_t pad;
	uint64_t address;
	uint8_t info_padding[104];

	uint64_t flags;
	uint64_t link;
	SignalStack stack;
	uint64_t mask;
	uint8_t mask_padding[120];
	MachineContext cpu;

	// Linux places a separate frame record directly above rt_sigframe.
	uint64_t fp;
	uint64_t lr;
};
static_assert(sizeof(FpSimd) == 0x210);
static_assert(sizeof(EsrContext) == 16);
static_assert(offsetof(MachineContext, esr) == 0x330);
static_assert(offsetof(SignalFrame, flags) == 0x80);
static_assert(offsetof(SignalFrame, mask) == 0xa8);
static_assert(offsetof(SignalFrame, cpu) == 0x130);
static_assert(offsetof(MachineContext, fp) == 0x120);
static_assert(offsetof(SignalFrame, fp) == 0x1250);
static_assert(sizeof(SignalFrame) == 0x1260);

// EL0 AArch64 aborts, without an instruction-specific syndrome. The
// user-mode backend models a final-level page, not a hardware page walk.
uint64_t signalSyndrome(const ExecutionFault &fault)
{
	constexpr uint64_t instructionLength = 1ULL << 25;
	constexpr uint64_t dataAbort = (0x24ULL << 26) | instructionLength;
	constexpr uint64_t instructionAbort = (0x20ULL << 26) | instructionLength;
	constexpr uint64_t write = 1ULL << 6;
	constexpr uint64_t translation = 0x07, permission = 0x0f, alignment = 0x21;
	if (fault.error == UC_ERR_SP_UNALIGNED)
	{
		// Android 15 on the measured 5.10 kernel sign-extends this ESR.
		constexpr uint64_t spAlignment = (0x26ULL << 26) | instructionLength;
		return 0xffffffff00000000ULL | spAlignment;
	}
	if (fault.error == UC_ERR_READ_UNALIGNED) return dataAbort | alignment;
	if (fault.error == UC_ERR_WRITE_UNALIGNED)
	{
		// On the measured A510/A710, LSE alignment aborts report WnR=0.
		return dataAbort | alignment | (fault.alignment_rmw ? 0 : write);
	}

	// PROT_NONE and guards beyond EOF have no accessible backing page.
	const auto status = fault.backend_perms.value_or(PermNone) == PermNone ? translation : permission;
	const auto access = memoryErrorInfo(fault.error).permission;
	if (access == PermExec) return instructionAbort | status;
	return dataAbort | (access == PermWrite ? write : 0) | status;
}

int regX(int n)
{
	if (n == 29) return UC_ARM64_REG_X29;
	if (n == 30) return UC_ARM64_REG_X30;
	return UC_ARM64_REG_X0 + n;
}

// The scalar engine API cannot transfer the 128-bit Q registers.
template <bool Save>
bool transferFp(uc_engine *engine, FpSimd &fp)
{
	auto transfer = [engine](int reg, auto &value) {
		size_t size = sizeof(value);
		uc_err result = Save ? uc_reg_read2(engine, reg, &value, &size) :
			uc_reg_write2(engine, reg, &value, &size);
		return result == UC_ERR_OK && size == sizeof(value);
	};
	for (int n = 0; n < 32; ++n)
	{
		if (!transfer(UC_ARM64_REG_Q0 + n, fp.q[n])) return false;
	}
	return transfer(UC_ARM64_REG_FPCR, fp.fpcr) && transfer(UC_ARM64_REG_FPSR, fp.fpsr);
}

bool saveCpu(UnicornEngine &engine, MachineContext &cpu)
{
	for (int n = 0; n < 31; ++n)
	{
		auto x = engine.readRegister(regX(n));
		if (!x.ok()) return false;
		cpu.x[n] = x.value();
	}
	auto flags = engine.readRegister(UC_ARM64_REG_NZCV);
	auto sp = engine.readRegister(UC_ARM64_REG_SP);
	if (!flags.ok() || !sp.ok()) return false;
	cpu.pstate = flags.value() & kUserFlags;
	cpu.sp = sp.value();
	cpu.fp.magic = kFpSimdMagic;
	cpu.fp.size = sizeof(FpSimd);
	return transferFp<true>(engine.handle(), cpu.fp);
}
} // namespace

bool ThreadScheduler::deliverFaultSignal(RuntimeThread &thread, const ExecutionFault &fault)
{
	// An EOF guard denies access in the engine even when the VMA allows
	// it. A genuine VMA permission failure takes precedence over EOF.
	const bool spAlignment = fault.error == UC_ERR_SP_UNALIGNED;
	const bool alignment = spAlignment || fault.error == UC_ERR_READ_UNALIGNED || fault.error == UC_ERR_WRITE_UNALIGNED;
	const bool bus = alignment || (fault.mapping == MappingStatus::AccessDenied &&
		(fault.runtime_perms.value_or(PermNone) & memoryErrorInfo(fault.error).permission));
	const auto signal = bus ? kBusSignalNumber : kSegvSignalNumber;
	// The live mask includes the handler's action mask and, unless
	// SA_NODEFER was requested, the signal currently being handled.
	if (!process_manager_ || (thread.blocked_signals & signalBit(signal)))
	{
		return false;
	}
	// A broken engine mirror must remain a runtime error even if the app
	// has a signal handler. Only deliver a guest-visible access violation.
	SignalFrame frame{};
	if (alignment) frame.code = 1; // BUS_ADRALN
	else if (fault.mapping == MappingStatus::Unmapped) frame.code = 1; // SEGV_MAPERR
	else if (fault.mapping == MappingStatus::AccessDenied) frame.code = 2; // BUS_ADRERR or SEGV_ACCERR
	else return false;

	const auto action = process_manager_->signalActionForDelivery(signal);
	if (action.handler <= 1 || !memory_.isExecutable(GuestVA{ action.handler })) return false;
	auto &engine = *thread.engine;
	if (!saveCpu(engine, frame.cpu)) return false;
	frame.number = signal;
	// SA_EXPOSE_TAGBITS affects siginfo, not the address in sigcontext.
	// An SP alignment fault has a signal address but no data abort address.
	frame.cpu.address = spAlignment ? 0 : untagAddress(fault.checked_address);
	frame.address = (action.flags & kExposeTagBits) ? fault.checked_address : untagAddress(fault.checked_address);
	frame.cpu.esr = { kEsrMagic, sizeof(EsrContext), signalSyndrome(fault) };
	frame.cpu.pc = fault.pc;
	frame.fp = frame.cpu.x[29];
	frame.lr = frame.cpu.x[30];
	frame.stack = thread.signal_stack;
	frame.mask = thread.blocked_signals;

	uint64_t top = frame.cpu.sp;
	const bool on_stack = frame.stack.contains(top);
	const bool switch_stack = (action.flags & kSaOnStack) && !on_stack && frame.stack.size;
	if (switch_stack)
	{
		if (frame.stack.sp > UINT64_MAX - frame.stack.size) return false;
		top = frame.stack.sp + frame.stack.size;
	}
	if (top < sizeof(frame)) return false;
	const uint64_t base = (top - sizeof(frame)) & ~uint64_t{ 15 };
	if ((switch_stack || on_stack) && base < frame.stack.sp) return false;
	if (!signalMemoryAccessible(memory_, GuestVA{ base }, sizeof(frame), PermWrite) ||
		!memory_.write(GuestVA{ base }, &frame, sizeof(frame)).ok()) return false;

	const auto lr = (action.flags & kSaRestorer) ? action.restorer :
		config_.return_trap.value() + kSignalRestorerOffset;
	auto put = [&engine](int reg, uint64_t value) { return engine.writeRegister(reg, value).ok(); };
	if (!put(UC_ARM64_REG_X0, signal) ||
		((action.flags & kSaSigInfo) && (!put(UC_ARM64_REG_X1, base) ||
			!put(UC_ARM64_REG_X2, base + offsetof(SignalFrame, flags)))) ||
		!put(UC_ARM64_REG_X29, base + offsetof(SignalFrame, fp)) ||
		!put(UC_ARM64_REG_X30, lr) || !put(UC_ARM64_REG_SP, base)) return false;

	auto &active = thread.fault_signals.emplace_front();
	active.frame_address = base;
	active.fault = fault;
	thread.blocked_signals |= action.mask & ~kUnblockableSignals;
	if (!(action.flags & kSaNoDefer)) thread.blocked_signals |= signalBit(signal);
	if (frame.stack.autoDisarm()) thread.signal_stack = {};
	thread.last_cpu_turn = 0;
	thread.next_pc = GuestVA{ action.handler };
	thread.state = ThreadState::Runnable;
	return true;
}

Result<void> ThreadScheduler::returnFromFaultSignal(RuntimeThread &thread)
{
	auto &engine = *thread.engine;
	auto sp = engine.readRegister(UC_ARM64_REG_SP);
	auto &active = thread.fault_signals.front();
	const auto base = active.frame_address;
	SignalFrame frame{};
	if (!sp.ok() || sp.value() != base ||
		!signalMemoryAccessible(memory_, GuestVA{ base }, sizeof(frame), PermRead) ||
		!memory_.read(GuestVA{ base }, &frame, sizeof(frame)).ok())
	{
		return Error{ ErrorCode::EmulationFault, "rt_sigreturn: inaccessible or misplaced signal frame" };
	}

	auto &cpu = frame.cpu;
	// ESR is informational. A handler may leave only FPSIMD and the
	// terminator. Never use the supplied ESR to restore processor state.
	uint64_t terminator = 0;
	std::memcpy(&terminator, cpu.reserved, sizeof(terminator));
	const bool endAfterFp = cpu.esr.magic == 0 && cpu.esr.size == 0;
	const bool endAfterEsr = cpu.esr.magic == kEsrMagic && cpu.esr.size == sizeof(EsrContext) && terminator == 0;
	if ((cpu.pstate & ~kUserFlags) || cpu.fp.magic != kFpSimdMagic ||
		cpu.fp.size != sizeof(FpSimd) || (!endAfterFp && !endAfterEsr) || (cpu.pc & 3))
	{
		return Error{ ErrorCode::EmulationFault, "rt_sigreturn: invalid or unsupported signal context" };
	}
	for (int n = 0; n < 31; ++n)
	{
		auto restored = engine.writeRegister(regX(n), cpu.x[n]);
		if (!restored.ok()) return restored.error();
	}
	if (!transferFp<false>(engine.handle(), cpu.fp) ||
		!engine.writeRegister(UC_ARM64_REG_NZCV, cpu.pstate).ok() ||
		!engine.writeRegister(UC_ARM64_REG_SP, cpu.sp).ok() ||
		!engine.writeRegister(UC_ARM64_REG_PC, cpu.pc).ok())
	{
		return Error{ ErrorCode::EmulationFault, "rt_sigreturn: CPU state restore failed" };
	}
	thread.blocked_signals = frame.mask & ~kUnblockableSignals;
	// Linux restore_altstack leaves the existing stack intact on invalid settings.
	(void)thread.signal_stack.install(frame.stack, cpu.sp);
	thread.next_pc = GuestVA{ cpu.pc };
	thread.state = ThreadState::Runnable;
	active.returning->result = cpu.x[0];
	return {};
}

} // namespace duckemu::runtime::threads
