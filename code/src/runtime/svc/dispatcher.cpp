// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/svc/dispatcher.hpp"

#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "common/log/logger.hpp"
#include "runtime/backend/arm64_call.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/diagnostic/guest_stack.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/random/random_source.hpp"
#include "runtime/svc/handler.hpp"
#include "runtime/svc/syscall_decode.hpp"
#include "runtime/svc/syscall_names.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/thread_system.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

constexpr uint32_t kSvcInstructionMask = 0xFFE0001Fu;
constexpr uint32_t kSvcInstruction = 0xD4000001u;
constexpr uint32_t kHostStubBase = 0x8000u;
constexpr uint32_t kHostStubIndexMask = 0x7FFFu;
constexpr uint32_t kIntrSwi = 2;
constexpr size_t kSyscallArgCount = 6;
constexpr size_t kHostArgCount = 8;

// Used when a caller builds a dispatcher without a device profile (tests of
// the dispatcher alone); the facade always supplies one.
const device::DeviceProfile kDefaultDevice{};

constexpr int kArgRegs[kHostArgCount] = {
	UC_ARM64_REG_X0,
	UC_ARM64_REG_X1,
	UC_ARM64_REG_X2,
	UC_ARM64_REG_X3,
	UC_ARM64_REG_X4,
	UC_ARM64_REG_X5,
	UC_ARM64_REG_X6,
	UC_ARM64_REG_X7,
};

Result<uint64_t> readRegister(uc_engine *uc, int reg)
{
	uint64_t value = 0;
	const uc_err err = uc_reg_read(uc, reg, &value);
	if (err != UC_ERR_OK)
	{
		return Error{ ErrorCode::EmulationFault, uc_strerror(err) };
	}
	return value;
}

Result<void> writeRegister(uc_engine *uc, int reg, uint64_t value)
{
	const uc_err err = uc_reg_write(uc, reg, &value);
	if (err != UC_ERR_OK)
	{
		return Error{ ErrorCode::EmulationFault, uc_strerror(err) };
	}
	return {};
}

std::string hexString(uint64_t value)
{
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
	return buffer;
}

bool readArgRegisters(uc_engine *uc, size_t count, std::array<uint64_t, kHostArgCount> &values)
{
	for (size_t i = 0; i < count; ++i)
	{
		auto value = readRegister(uc, kArgRegs[i]);
		if (!value.ok())
		{
			return false;
		}
		values[i] = value.value();
	}
	return true;
}

// Host stub -> guest call. Runs the same engine nested, with a full context
// save/restore around it (M0 probe 6: without the restore, only the innermost
// frame continues correctly). The total nesting is capped at 32 (M0 result
// §6.2: Unicorn's own limit of 64 corrupts nested_level).
constexpr int kMaxNestedGuestCalls = 32;

Result<int64_t> callGuestNested(UnicornEngine &engine, RuntimeMemory &memory, ThunkSource source,
	GuestVA entry,
	GuestVA return_trap,
	const Arm64Call &frame, uint64_t sp)
{
	auto *uc = engine.handle();
	uc_context *context = nullptr;
	if (uc_context_alloc(uc, &context) != UC_ERR_OK || context == nullptr)
	{
		return Error{ ErrorCode::Internal, "uc_context_alloc failed" };
	}
	struct ContextReleaser
	{
		uc_context *context;
		~ContextReleaser()
		{
			uc_context_free(context);
		}
	} releaser{ context };

	if (uc_context_save(uc, context) != UC_ERR_OK)
	{
		return Error{ ErrorCode::Internal, "uc_context_save failed" };
	}

	if (auto prepared = frame.prepare(engine, memory, sp); !prepared.ok())
	{
		uc_context_restore(uc, context);
		return prepared.error();
	}
	if (auto written = writeRegister(uc, UC_ARM64_REG_X30, return_trap.value()); !written.ok())
	{
		uc_context_restore(uc, context);
		return written.error();
	}

	auto run = engine.run(entry, return_trap, 0);

	// Restoring the outer context also restores x0 and d0.
	auto result = readRegister(uc, frame.resultRegister());

	// Restore before looking at anything else: the outer guest's registers
	// (including PC == svc + 4) live in the saved block.
	uc_context_restore(uc, context);

	if (!run.ok())
	{
		return run.error();
	}
	const auto &outcome = run.value();
	if (outcome.err != UC_ERR_OK)
	{
		// A custom host callback can handle this Result. JNI cannot encode an
		// execution fault as a Java return value, including a null reference.
		if (source == ThunkSource::Jni)
		{
			engine.stopWithNestedFailure(outcome);
		}
		return Error{ ErrorCode::EmulationFault,
			std::string("nested guest call failed: ") + uc_strerror(outcome.err) };
	}

	// uc_emu_stop also returns UC_ERR_OK. The interrupted syscall's X0
	// is not the callback's result unless the guest returned to our trap.
	if (outcome.pc != return_trap.value())
	{
		return Error{ ErrorCode::Unsupported, "nested guest call stopped before its return trap" };
	}
	if (!result.ok())
	{
		return result.error();
	}
	return static_cast<int64_t>(result.value());
}

} // namespace

SvcDispatcher::SvcDispatcher(RuntimeMemory &memory,
	ThunkTable &thunks,
	observer::EventBus &events,
	observer::TraceClock &clock,
	uint32_t pid,
	threads::RuntimeThread &thread,
	threads::ThreadSystem &threads,
	vfs::VirtualFileSystem &vfs,
	RuntimeClock &wall_clock,
	const device::DeviceProfile *device,
	RandomSource &random,
	observer::RunMonitor *monitor)
	: memory_(memory)
	, thunks_(thunks)
	, events_(events)
	, clock_(clock)
	, pid_(pid)
	, thread_(thread)
	, threads_(threads)
	, vfs_(vfs)
	, wall_clock_(wall_clock)
	, device_(device != nullptr ? *device : kDefaultDevice)
	, random_(random)
	, monitor_(monitor)
{
}

void SvcDispatcher::resetRunState()
{
	stats_ = {};
}

void SvcDispatcher::onTrap(uc_engine *uc, uint32_t intno)
{
	if (intno != kIntrSwi)
	{
		DUCKEMU_ERROR("unexpected UC_HOOK_INTR intno=%u (only SVC is handled)", intno);
		uc_emu_stop(uc);
		return;
	}

	auto pc = readRegister(uc, UC_ARM64_REG_PC);
	if (!pc.ok() || pc.value() < 4)
	{
		DUCKEMU_ERROR("cannot read PC in the SVC hook");
		uc_emu_stop(uc);
		return;
	}

	const uint64_t svc_address = pc.value() - 4;
	auto instruction = memory_.readU32(GuestVA{ svc_address });
	if (!instruction.ok() || (instruction.value() & kSvcInstructionMask) != kSvcInstruction)
	{
		DUCKEMU_ERROR("UC_HOOK_INTR at 0x%llx but PC-4 is not an SVC",
			static_cast<unsigned long long>(pc.value()));
		uc_emu_stop(uc);
		return;
	}

	const uint32_t imm = (instruction.value() >> 5) & 0xFFFFu;

	observer::SvcEvent event;
	event.seq = clock_.next_seq++;
	event.tid = thread_.tid;
	event.svc_address = svc_address;

	int64_t result = 0;
	bool stop_after_publish = false;

	if (imm == 0)
	{
		event.kind = observer::SvcKind::Syscall;

		auto number = readRegister(uc, UC_ARM64_REG_X8);
		std::array<uint64_t, kHostArgCount> raw_args{};
		if (!number.ok() || !readArgRegisters(uc, kSyscallArgCount, raw_args))
		{
			uc_emu_stop(uc);
			return;
		}
		for (size_t i = 0; i < kSyscallArgCount; ++i)
		{
			event.args[i] = raw_args[i];
		}

		event.number = static_cast<uint32_t>(number.value());
		const std::string_view name = syscallName(event.number);
		event.name = name.empty() ? "sys#" + std::to_string(event.number) : std::string(name);
		if (event.number == kSysRtSigreturn && !thread_.fault_signals.empty() && !thread_.nested_call_depth)
		{
			// The signal return restores X0 and PC itself. Normal syscall
			// writeback would clobber the interrupted calculation.
			++stats_.svc_calls;
			stats_.last_syscall = event.number;
			thread_.fault_signals.front().returning = std::move(event);
			uc_emu_stop(uc);
			return;
		}
		result = dispatchSyscall(event.number, event.args, event);
	}
	else if ((imm & kHostStubBase) != 0)
	{
		event.kind = observer::SvcKind::HostStub;
		event.number = imm & kHostStubIndexMask;

		const std::string_view name = thunks_.nameOf(event.number);
		event.name = name.empty() ? "host#" + std::to_string(event.number) : std::string(name);

		std::array<uint64_t, kHostArgCount> raw_args{};
		if (!readArgRegisters(uc, kHostArgCount, raw_args))
		{
			uc_emu_stop(uc);
			return;
		}
		for (size_t i = 0; i < kSyscallArgCount; ++i)
		{
			event.args[i] = raw_args[i];
		}
		auto returned = invokeHostStub(uc, event.number, raw_args, event);
		if (!returned)
		{
			thread_.engine->stop();
			return; // No successful SVC result to write to x0 or publish.
		}
		result = *returned;
	}
	else
	{
		event.kind = observer::SvcKind::UnknownTrap;
		event.number = imm;
		event.name = "trap#" + hexString(imm);
		event.support = observer::SvcSupport::Unsupported;
		result = kError(kEnosys);
		stop_after_publish = true;
	}

	// A blocking handler has parked the thread: the syscall is not done, so it
	// gets no x0 write and no event yet. The owner publishes on resume.
	if (thread_.state == threads::ThreadState::Blocked || thread_.pending_completed)
	{
		thread_.pending_event = std::move(event);
		uc_emu_stop(uc);
		return;
	}

	event.result = static_cast<uint64_t>(result);

	if (auto written = writeRegister(uc, UC_ARM64_REG_X0, event.result); !written.ok())
	{
		uc_emu_stop(uc);
		return;
	}

	if (event.support == observer::SvcSupport::Unsupported)
	{
		captureStack(uc, event);
		logUnsupported(event);
	}

	// Still inside the SVC hook: the caller has not resumed, so a string or
	// buffer read now is what this call used, not what a later reader finds.
	if (event.kind == observer::SvcKind::Syscall)
	{
		event.detail = decodeSyscallArgs(event.name, event.args, event.result, memory_, &vfs_);
	}

	event.id = clock_.next_id++;
	events_.publishSvc(event);

	// A yield leaves the thread Runnable (not Executing) so the owning host
	// loop releases the execution lock and another guest thread can run.
	if (thread_.exit_requested || threads_.stopping() || stop_after_publish ||
	    thread_.state != threads::ThreadState::Executing)
	{
		uc_emu_stop(uc);
	}
}

void SyscallContext::observePath(std::string_view path, bool destination)
{
	const auto kind = observer::classifyAppFile(path);
	if (kind == observer::AppFile::None) return;
	const uint32_t id = monitor ? monitor->appPathId(path) : 0;
	if (destination)
	{
		event.rename_target = kind;
		event.rename_target_id = id;
	}
	else
	{
		event.app_file = kind;
		event.app_path_id = id;
	}
}

void SyscallContext::observeFd(uint64_t fd)
{
	if (!monitor) return;
	if (const auto *file = vfs.find(fd)) observePath(file->path());
}

int64_t SvcDispatcher::dispatchSyscall(uint32_t number,
	const std::array<uint64_t, 6> &args,
	observer::SvcEvent &event)
{
	++stats_.svc_calls;
	stats_.last_syscall = number;

	SyscallContext ctx{ {}, memory_, pid_, thread_.tid, thread_, threads_, vfs_, wall_clock_, device_,
		random_, monitor_, event, events_ };
	for (size_t i = 0; i < kSyscallArgCount; ++i)
	{
		ctx.args[i] = args[i];
	}

	std::optional<int64_t> result = handleMemorySyscall(ctx, number);
	if (!result.has_value())
	{
		result = handleFsSyscall(ctx, number);
	}
	if (!result.has_value())
	{
		result = handleMiscSyscall(ctx, number);
	}
	if (!result.has_value())
	{
		result = handleThreadSyscall(ctx, number);
	}
	if (!result.has_value())
	{
		result = handleEventSyscall(ctx, number);
	}

	int64_t value = 0;
	if (result.has_value())
	{
		if (thread_.nested_call_depth != 0 && *result == kError(kEdeadlk) && !ctx.degraded())
		{
			ctx.degrade("blocking syscall in a host-owned nested guest call is not supported");
		}
		event.support = ctx.degraded() ? observer::SvcSupport::Degraded :
						 observer::SvcSupport::Supported;
		if (ctx.degraded())
		{
			event.degraded_reason.assign(ctx.degradedReason());
		}
		if (!ctx.missing_path.empty())
		{
			event.missing_path.assign(ctx.missing_path);
		}
		value = result.value();
	}
	else
	{
		event.support = observer::SvcSupport::Unsupported;
		++stats_.unknown;
		value = kError(kEnosys);
	}
	return value;
}

std::optional<int64_t> SvcDispatcher::invokeHostStub(uc_engine *uc,
	uint32_t index,
	const std::array<uint64_t, 8> &args,
	observer::SvcEvent &event)
{
	HostCallArgs call;
	call.x = args;
	// Read the live TPIDR_EL0 rather than the scheduler's cached value: the
	// register is what the guest is running with, and a JNI call can follow
	// in the same run, before the scheduler gets a chance to copy it back.
	if (auto tp = readRegister(uc, UC_ARM64_REG_TPIDR_EL0); tp.ok())
	{
		call.thread_pointer = tp.value();
	}
	else
	{
		call.thread_pointer = thread_.tls_tp;
	}
	auto sp = readRegister(uc, UC_ARM64_REG_SP);
	if (!sp.ok())
	{
		thread_.engine->stopWithHostFailure(sp.error());
		return std::nullopt;
	}
	call.sp = sp.value();
	call.tid = thread_.tid;
	// dlopen constructors and dl_iterate_phdr callbacks re-enter the guest.
	// Save the enclosing CPU state before starting the nested call.
	bool interrupted = false;
	call.call_guest_frame = [this, index, &interrupted, stack = call.sp](GuestVA entry, const Arm64Call &frame) -> Result<int64_t> {
		// A host thunk may iterate over several callbacks. A group exit or
		// timeout cannot be undone by starting a fresh nested engine run.
		if (threads_.stopping() || thread_.exit_requested)
		{
			interrupted = true;
			return Error{ ErrorCode::InvalidArgument, "the instance is stopping" };
		}
		if (memory_.mappingFailure())
		{
			return *memory_.mappingFailure();
		}
		if (thread_.engine->hasPendingFailure())
		{
			return Error{ ErrorCode::InvalidArgument, "guest execution already failed in this callback" };
		}
		if (thread_.nested_call_depth >= kMaxNestedGuestCalls)
		{
			return Error{ ErrorCode::Unsupported, "nested guest call limit (32) reached" };
		}
		// The nested run belongs to the host stub's call stack. Mark it so
		// sched_yield(2) inside it does not try to hand the engine back to the
		// scheduler, which cannot resume a nested frame.
		++thread_.nested_call_depth;
		auto nested = callGuestNested(*thread_.engine, memory_, thunks_.sourceOf(index), entry,
			threads_.returnTrap(), frame, stack);
		--thread_.nested_call_depth;
		// Stopping can produce UC_ERR_OK with an intermediate x0. Never
		// publish it as a completed callback, regardless of the thunk type.
		if (threads_.stopping() || thread_.exit_requested)
		{
			interrupted = true;
			return Error{ ErrorCode::InvalidArgument, "the instance is stopping" };
		}
		if (memory_.mappingFailure())
		{
			// Reassert the stop for the enclosing run after context restore.
			thread_.engine->stop();
			return *memory_.mappingFailure();
		}
		if (!nested.ok() && nested.error().code == ErrorCode::Unsupported &&
			thunks_.sourceOf(index) == ThunkSource::Jni)
		{
			thread_.engine->stopWithHostFailure(nested.error());
		}
		return nested;
	};

	call.call_guest = [&call](GuestVA entry, const std::array<uint64_t, 8> &guest_args) {
		Arm64Call frame;
		frame.x = guest_args;
		return call.call_guest_frame(entry, frame);
	};
	if (thunks_.sourceOf(index) == ThunkSource::Jni)
	{
		call.read_fp = [uc](size_t i) -> Result<uint64_t> {
			if (i >= 8) return Error{ ErrorCode::InvalidArgument, "invalid floating-point argument index" };
			return readRegister(uc, UC_ARM64_REG_D0 + static_cast<int>(i));
		};
	}

	++stats_.host_calls;
	auto result = thunks_.invoke(index, call);
	if (interrupted || thread_.engine->hasPendingFailure()) return std::nullopt;
	if (!result.ok())
	{
		event.support = observer::SvcSupport::Unsupported;
		const auto source = thunks_.sourceOf(index);
		if (source == ThunkSource::Runtime || result.error().code == ErrorCode::Unsupported ||
			(source == ThunkSource::VirtualBuiltin && (result.error().code == ErrorCode::EmulationFault ||
				result.error().code == ErrorCode::Timeout)))
		{
			// A void or pointer-returning platform entry has no general errno
			// convention. Record the rejection and stop before the guest RET.
			auto failure = result.error();
			failure.message.append(" at ").append(hexString(event.svc_address));
			thread_.engine->stopWithHostFailure(std::move(failure));
		}
		return kError(kEnosys);
	}
	if (call.return_fp)
	{
		auto written = writeRegister(uc, UC_ARM64_REG_D0, static_cast<uint64_t>(result.value()));
		if (!written.ok())
		{
			thread_.engine->stopWithHostFailure(written.error());
			return std::nullopt;
		}
	}
	event.support = observer::SvcSupport::Supported;
	return result.value();
}

void SvcDispatcher::captureStack(uc_engine *uc, observer::SvcEvent &event) const
{
	auto sp = readRegister(uc, UC_ARM64_REG_SP);
	auto fp = readRegister(uc, UC_ARM64_REG_X29);
	if (!sp.ok() || !fp.ok())
	{
		event.stack_stop = "cannot read sp/fp";
		return;
	}

	auto stack = observer::unwindGuestStack(memory_, event.svc_address, fp.value(), sp.value());
	event.stack = std::move(stack.frames);
	event.stack_stop = std::move(stack.stop);
}

void SvcDispatcher::logUnsupported(const observer::SvcEvent &event) const
{
	std::string message = "unsupported ";
	switch (event.kind)
	{
	case observer::SvcKind::Syscall:
		message += "syscall ";
		break;
	case observer::SvcKind::HostStub:
		message += "host stub ";
		break;
	case observer::SvcKind::UnknownTrap:
		message += "svc immediate ";
		break;
	}
	message += event.name;
	if (event.kind == observer::SvcKind::Syscall)
	{
		// The arguments are what make an unsupported syscall diagnosable
		// (which futex op, which flag word); frame addresses are not enough.
		const char *separator = "(";
		for (uint64_t argument : event.args)
		{
			message += separator;
			message += hexString(argument);
			separator = ", ";
		}
		message += ")";
	}
	message += " at ";
	message += hexString(event.svc_address);
	if (!event.stack.empty())
	{
		message += "\n    guest stack:";
		for (const auto &frame : event.stack)
		{
			message += "\n    ";
			message += frame.name;
		}
		if (!event.stack_stop.empty())
		{
			message += "\n    (walk stopped: " + event.stack_stop + ")";
		}
	}
	DUCKEMU_WARN("%s", message.c_str());
}

} // namespace duckemu::runtime::svc
