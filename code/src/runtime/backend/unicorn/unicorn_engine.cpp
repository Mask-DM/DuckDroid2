// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/backend/unicorn/unicorn_engine.hpp"

#include <algorithm>
#include <cstdio>
#include <vector>
#include <utility>

#include "common/arm64_store.hpp"
#include "common/log/logger.hpp"
#include "runtime/memory/address_space.hpp"

namespace duckemu::runtime
{
namespace
{

static_assert(kDefaultStoreCommitBlockBytes == UC_ARM64_STORE_COMMIT_BLOCK_DEFAULT);

// Each guest thread owns an engine; keep its translated-code cache bounded
// instead of multiplying Unicorn's 1 GiB default across ART threads and forks.
constexpr uint32_t kTranslationCacheBytes = 32u * 1024u * 1024u;

Error unicornError(uc_err err, const char *what)
{
	return Error{ ErrorCode::EmulationFault, std::string(what) + ": " + uc_strerror(err) };
}

std::vector<uc_mem_map_ptr_entry> addressSpaceMappings(const RuntimeMemory &memory)
{
	std::vector<uc_mem_map_ptr_entry> mappings;
	memory.forEachRegion([&](const Region &region) {
		UnicornEngine::appendMappings(mappings, region, region.base.value(), region.end());
	});
	std::sort(mappings.begin(), mappings.end(), [](const auto &left, const auto &right) {
		return left.address < right.address;
	});
	return mappings;
}

// uc_mem_read can invoke MMIO device callbacks. Only consult ordinary
// RAM from the mirrored address space, including its two actual aliases.
// Standalone engines with no mirror still report registers and fault PCs.
bool readFaultMemory(const RuntimeMemory *memory, uint64_t address, void *data, size_t size)
{
	const uint64_t tag = address >> kAddressTagShift;
	if (memory == nullptr || (tag != 0 && (tag > 2 || !inAnonymousArena(address))))
	{
		return false;
	}
	return memory->read(GuestVA{ address }, data, size).ok();
}

// Generated code has no reliable disk image. Keep each fault-only snapshot
// inside its page so a missing neighbour cannot hide available instructions.
void logCodeBefore(const RuntimeMemory *memory, const char *label, uint64_t end)
{
	uint8_t instructions[64];
	const size_t available = static_cast<size_t>(end % kGuestPageSize);
	const size_t size = available < sizeof(instructions) ? available : sizeof(instructions);
	const uint64_t start = end - size;
	if (size == 0)
	{
		DUCKEMU_ERROR("code_before_%s: address=0x%llx size=0 bytes=<none in this page>",
			label, static_cast<unsigned long long>(start));
		return;
	}
	if (!readFaultMemory(memory, start, instructions, size))
	{
		DUCKEMU_ERROR("code_before_%s: address=0x%llx size=%zu bytes=<unavailable: no mirrored RAM>",
			label, static_cast<unsigned long long>(start), size);
		return;
	}
	constexpr char hex[] = "0123456789abcdef";
	char bytes[sizeof(instructions) * 2 + 1];
	for (size_t index = 0; index < size; ++index)
	{
		bytes[index * 2] = hex[instructions[index] >> 4];
		bytes[index * 2 + 1] = hex[instructions[index] & 15];
	}
	bytes[size * 2] = '\0';
	DUCKEMU_ERROR("code_before_%s: address=0x%llx size=%zu bytes=%s",
		label, static_cast<unsigned long long>(start), size, bytes);
}

// Only capture the first indirection. Values may be scalars rather than
// pointers, so an unreadable window is data, not another guest fault.
template <size_t Capacity>
void logDataAt(const RuntimeMemory *memory, const char *label, uint64_t address)
{
	uint8_t data[Capacity];
	const size_t remaining = static_cast<size_t>(kGuestPageSize - address % kGuestPageSize);
	const size_t size = std::min(remaining, sizeof(data));
	if (!readFaultMemory(memory, address, data, size))
	{
		DUCKEMU_ERROR("data_at_%s: address=0x%llx size=%zu bytes=<unavailable: no mirrored RAM>",
			label, static_cast<unsigned long long>(address), size);
		return;
	}
	constexpr char hex[] = "0123456789abcdef";
	char bytes[Capacity * 2 + 1];
	for (size_t index = 0; index < size; ++index)
	{
		bytes[index * 2] = hex[data[index] >> 4];
		bytes[index * 2 + 1] = hex[data[index] & 15];
	}
	bytes[size * 2] = '\0';
	DUCKEMU_ERROR("data_at_%s: address=0x%llx size=%zu bytes=%s",
		label, static_cast<unsigned long long>(address), size, bytes);
}

} // namespace

UnicornEngine::UnicornEngine(uc_engine *engine)
	: engine_(engine)
{
}

UnicornEngine::~UnicornEngine()
{
	if (engine_ != nullptr)
	{
		uc_close(engine_);
	}
}

Result<std::unique_ptr<UnicornEngine> > UnicornEngine::create(uint32_t store_commit_block_bytes,
	ExclusiveMonitor exclusive_monitor)
{
	int monitor;
	switch (exclusive_monitor)
	{
	case ExclusiveMonitor::A510: monitor = UC_ARM64_EXCLUSIVE_A510; break;
	case ExclusiveMonitor::A710: monitor = UC_ARM64_EXCLUSIVE_A710; break;
	default: return Error{ ErrorCode::InvalidArgument, "invalid ARM64 exclusive monitor" };
	}

	uc_engine *engine = nullptr;
	const uc_err open_err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &engine);
	if (open_err != UC_ERR_OK)
	{
		return unicornError(open_err, "uc_open");
	}

	// Unicorn's default AArch64 model (cortex-a72) does not advertise FEAT_LSE,
	// so the ROM's libc dies on its first `ldaprb` with an undefined-instruction
	// trap. `max` advertises ATOMIC (LSE) in ID_AA64ISAR0; guest-visible HWCAP
	// still comes from our IFUNC/auxv values, which stay 0.
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
	const uc_err model_err = uc_ctl_set_cpu_model(engine, UC_CPU_ARM64_MAX);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
	if (model_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(model_err, "uc_ctl_set_cpu_model");
	}

	// The store commit block size is read while translating. Like the CPU
	// model it has to be fixed before the first hook or map initializes the
	// engine; Unicorn rejects any value other than 16 and 32.
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
	const uc_err commit_err = uc_ctl_set_arm64_store_commit_block(
		engine, static_cast<int>(store_commit_block_bytes));
	const uc_err atomic_err = uc_ctl_set_arm64_android_atomics(engine, 1);
	const uc_err monitor_err = uc_ctl_set_arm64_exclusive_monitor(engine, monitor);
	const uc_err sp_err = uc_ctl_set_arm64_sp_alignment(engine, 1);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
	if (commit_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(commit_err, "uc_ctl_set_arm64_store_commit_block");
	}

	if (atomic_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(atomic_err, "uc_ctl_set_arm64_android_atomics");
	}

	if (monitor_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(monitor_err, "uc_ctl_set_arm64_exclusive_monitor");
	}

	if (sp_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(sp_err, "uc_ctl_set_arm64_sp_alignment");
	}

	// Set the TCG budget before hook registration initializes the engine.
	// Cache eviction retranslates guest instructions without changing guest memory.
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
	const uc_err cache_err = uc_ctl_set_tcg_buffer_size(engine, kTranslationCacheBytes);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
	if (cache_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(cache_err, "uc_ctl_set_tcg_buffer_size");
	}

	// M0 measured Unicorn's default ARM64 page size as 0x400 (TARGET_PAGE_BITS_MIN
	// = 10). Android's guest pages are 4 KiB; align the emulator with that
	// before the engine is initialized by the first map/run.
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
	const uc_err page_err = uc_ctl_set_page_size(engine, static_cast<uint32_t>(kGuestPageSize));
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
	if (page_err != UC_ERR_OK)
	{
		uc_close(engine);
		return unicornError(page_err, "uc_ctl_set_page_size");
	}

	std::unique_ptr<UnicornEngine> self(new UnicornEngine(engine));

	const uc_err intr_err = uc_hook_add(engine,
		&self->intr_hook_,
		UC_HOOK_INTR,
		reinterpret_cast<void *>(&UnicornEngine::onIntr),
		self.get(),
		1,
		0);
	if (intr_err != UC_ERR_OK)
	{
		return unicornError(intr_err, "uc_hook_add(UC_HOOK_INTR)");
	}

	const uc_err invalid_err = uc_hook_add(engine, &self->invalid_hook_, UC_HOOK_MEM_INVALID,
		reinterpret_cast<void *>(&UnicornEngine::onInvalidAccess), self.get(), 1, 0);
	if (invalid_err != UC_ERR_OK)
	{
		return unicornError(invalid_err, "uc_hook_add(UC_HOOK_MEM_INVALID)");
	}

	return self;
}

bool UnicornEngine::onInvalidAccess(uc_engine *uc,
	uc_mem_type type,
	uint64_t address,
	int size,
	int64_t value,
	void *user_data)
{
	(void)value;
	auto &self = *static_cast<UnicornEngine *>(user_data);
	uc_err error;
	switch (type)
	{
	case UC_MEM_READ_UNMAPPED: error = UC_ERR_READ_UNMAPPED; break;
	case UC_MEM_WRITE_UNMAPPED: error = UC_ERR_WRITE_UNMAPPED; break;
	case UC_MEM_FETCH_UNMAPPED: error = UC_ERR_FETCH_UNMAPPED; break;
	case UC_MEM_READ_PROT: error = UC_ERR_READ_PROT; break;
	case UC_MEM_WRITE_PROT: error = UC_ERR_WRITE_PROT; break;
	case UC_MEM_FETCH_PROT: error = UC_ERR_FETCH_PROT; break;
	default: return false;
	}
	if (self.active_frame_)
	{
		self.active_frame_->access = { error, address, size > 0 ? static_cast<uint32_t>(size) : 0 };
	}
	// Preserve the existing unmapped diagnostic. Do not dump protected pages.
	if (type == UC_MEM_READ_PROT || type == UC_MEM_WRITE_PROT || type == UC_MEM_FETCH_PROT) return false;
	const auto *memory = self.mirrored_memory_;
	uint64_t pc = 0;
	(void)uc_reg_read(uc, UC_ARM64_REG_PC, &pc);
	const char *kind = type == UC_MEM_WRITE_UNMAPPED ? "write" :
				  type == UC_MEM_READ_UNMAPPED  ? "read" :
								  "fetch";
	char registers[29 * 32] = {};
	size_t used = 0;
	for (int index = 0; index <= 28 && used < sizeof(registers); ++index)
	{
		uint64_t register_value = 0;
		if (uc_reg_read(uc, static_cast<uc_arm64_reg>(UC_ARM64_REG_X0 + index),
			    &register_value) != UC_ERR_OK)
		{
			break;
		}
		const int written = std::snprintf(registers + used, sizeof(registers) - used,
			"%s x%d=0x%llx", index == 0 ? "" : ",", index,
			static_cast<unsigned long long>(register_value));
		if (written <= 0)
		{
			break;
		}
		used += static_cast<size_t>(written);
	}
	DUCKEMU_ERROR("guest %s unmapped: address=0x%llx size=%d pc=0x%llx%s%s",
		kind,
		static_cast<unsigned long long>(address),
		size,
		static_cast<unsigned long long>(pc),
		used != 0 ? "\n  " : "",
		registers);

	// Faulting code can have been generated after loading a zero-fill ELF
	// segment. Read the executing image rather than inferring bytes from disk.
	const int context_registers[] = { UC_ARM64_REG_SP, UC_ARM64_REG_FP, UC_ARM64_REG_LR };
	char context[3][32];
	for (size_t index = 0; index < 3; ++index)
	{
		uint64_t register_value = 0;
		if (uc_reg_read(uc, context_registers[index], &register_value) == UC_ERR_OK)
		{
			std::snprintf(context[index], sizeof(context[index]), "0x%llx",
				static_cast<unsigned long long>(register_value));
		}
		else
		{
			std::snprintf(context[index], sizeof(context[index]), "<unavailable>");
		}
	}
	uint8_t instructions[32];
	const size_t page_remaining = static_cast<size_t>(kGuestPageSize - pc % kGuestPageSize);
	const size_t code_size = page_remaining < sizeof(instructions) ? page_remaining : sizeof(instructions);
	const bool have_code = readFaultMemory(memory, pc, instructions, code_size);
	char code[sizeof(instructions) * 2 + 1];
	if (have_code)
	{
		constexpr char hex[] = "0123456789abcdef";
		for (size_t index = 0; index < code_size; ++index)
		{
			code[index * 2] = hex[instructions[index] >> 4];
			code[index * 2 + 1] = hex[instructions[index] & 15];
		}
		code[code_size * 2] = '\0';
	}
	DUCKEMU_ERROR("guest fault context: sp=%s, fp=%s, lr=%s, code_at_pc[%zu]=%s",
		context[0], context[1], context[2], code_size,
		have_code ? code : "<unavailable: no mirrored RAM>");
	logCodeBefore(memory, "pc", pc);
	uint64_t lr = 0;
	if (uc_reg_read(uc, UC_ARM64_REG_LR, &lr) == UC_ERR_OK)
	{
		logCodeBefore(memory, "lr", lr);
	}
	for (int index = 0; index <= 28; ++index)
	{
		uint64_t register_value = 0;
		if (uc_reg_read(uc, UC_ARM64_REG_X0 + index, &register_value) == UC_ERR_OK)
		{
			char label[8];
			std::snprintf(label, sizeof(label), "x%d", index);
			logDataAt<32>(memory, label, register_value);
		}
	}
	uint64_t sp = 0;
	if (uc_reg_read(uc, UC_ARM64_REG_SP, &sp) == UC_ERR_OK)
	{
		logDataAt<256>(memory, "sp", sp);
	}
	return false;
}

void UnicornEngine::setSvcTrapHandler(SvcTrapHandler handler)
{
	svc_handler_ = std::move(handler);
}

void UnicornEngine::setDiagnosticSink(DiagnosticSink sink)
{
	diagnostic_sink_ = std::move(sink);
	if (!diagnostic_sink_ || diagnostic_hook_ != 0)
	{
		return;
	}

	const uc_err err = uc_hook_add(engine_,
		&diagnostic_hook_,
		UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
		reinterpret_cast<void *>(&UnicornEngine::onDiagnosticAccess),
		this,
		1,
		0);
	if (err != UC_ERR_OK)
	{
		DUCKEMU_WARN("uc_hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE) failed: %s", uc_strerror(err));
	}
}

void UnicornEngine::setCodeWriteSink(CodeWriteSink sink)
{
	code_write_sink_ = std::move(sink);
}

Result<void> UnicornEngine::installMemWriteHook()
{
	// Every guest store pays a host callback, so this hook is installed only
	// while the address space has W+X memory (the only case where a store can
	// rewrite translated code). See RuntimeMemory::hasWritableExecutable.
	if (mem_write_hook_ != 0)
	{
		return {};
	}
	const uc_err err = uc_hook_add(engine_,
		&mem_write_hook_,
		UC_HOOK_MEM_WRITE,
		reinterpret_cast<void *>(&UnicornEngine::onMemWrite),
		this,
		1,
		0);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_hook_add(UC_HOOK_MEM_WRITE)");
	}
	return {};
}

void UnicornEngine::setRunEndSink(RunEndSink sink)
{
	run_end_sink_ = std::move(sink);
}

Result<uc_hook> UnicornEngine::addCodeHook(uint64_t begin,
	uint64_t end,
	CodeHookCallback callback,
	void *user_data)
{
	uc_hook hook = 0;
	const uc_err err = uc_hook_add(engine_,
		&hook,
		UC_HOOK_CODE,
		reinterpret_cast<void *>(callback),
		user_data,
		begin,
		end);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_hook_add(UC_HOOK_CODE)");
	}
	return hook;
}

Result<uc_hook> UnicornEngine::addBlockHook(CodeHookCallback callback, void *user_data)
{
	uc_hook hook = 0;
	const uc_err err = uc_hook_add(engine_, &hook, UC_HOOK_BLOCK,
		reinterpret_cast<void *>(callback), user_data, 1, 0);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_hook_add(UC_HOOK_BLOCK)");
	}
	return hook;
}

Result<uc_hook> UnicornEngine::addMemoryHook(uint32_t type, MemoryHookCallback callback, void *user_data)
{
	uc_hook hook = 0;
	const uc_err err = uc_hook_add(engine_,
		&hook,
		static_cast<int>(type),
		reinterpret_cast<void *>(callback),
		user_data,
		1,
		0);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_hook_add(memory)");
	}
	return hook;
}

Result<void> UnicornEngine::removeHook(uc_hook hook)
{
	if (hook == 0)
	{
		return {};
	}
	const uc_err err = uc_hook_del(engine_, hook);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_hook_del");
	}
	return {};
}

Result<RunOutcome> UnicornEngine::run(GuestVA begin, GuestVA until, uint64_t timeout_us, size_t count)
{
	if (mirrored_memory_ && mirrored_memory_->mappingFailure())
	{
		return *mirrored_memory_->mappingFailure();
	}
	RunFrame frame;
	auto *outer = std::exchange(active_frame_, &frame);
	RunOutcome outcome;
	outcome.err = uc_emu_start(engine_, begin.value(), until.value(), timeout_us, count);
	active_frame_ = outer;
	const auto &access = frame.access;
	if (outcome.err == UC_ERR_SP_UNALIGNED)
	{
		// The processor checked the base before issuing a memory access.
		auto sp = readRegister(UC_ARM64_REG_SP);
		if (!sp.ok()) return sp.error();
		outcome.fault = inspectFault(outcome.err, sp.value(), 0);
	}
	else if (outcome.err == UC_ERR_READ_UNALIGNED || outcome.err == UC_ERR_WRITE_UNALIGNED)
	{
		uint64_t address = 0;
		uint32_t size = 0;
		int rmw = 0;
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
		const uc_err detail = uc_ctl_get_arm64_alignment_fault_ex(engine_, &address, &size, &rmw);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
		if (detail != UC_ERR_OK) return unicornError(detail, "uc_ctl_get_arm64_alignment_fault_ex");
		outcome.fault = inspectFault(outcome.err, address, size);
		outcome.fault->alignment_rmw = rmw != 0;
	}
	else if (outcome.err != UC_ERR_OK && outcome.err == access.error)
	{
		outcome.fault = inspectFault(access.error, access.address, access.size);
	}
	// The outer run owns the trace and cross-CPU code invalidation boundary.
	if (!outer && run_end_sink_)
	{
		try
		{
			run_end_sink_(engine_);
		}
		catch (...)
		{
			DUCKEMU_ERROR("run-end sink threw; ignored");
		}
	}
	if (frame.host_failure)
	{
		// callGuestNested restores the surrounding CPU context. The error
		// remains on its owning run frame until the outermost run returns.
		if (outer && !hasPendingFailure()) outer->host_failure = *frame.host_failure;
		return std::move(*frame.host_failure);
	}
	if (frame.nested_failure.err != UC_ERR_OK)
	{
		frame.nested_failure.propagated = true;
		return frame.nested_failure;
	}
	// A syscall may have stopped this run during a failed rollback.
	if (mirrored_memory_ && mirrored_memory_->mappingFailure())
	{
		return *mirrored_memory_->mappingFailure();
	}
	auto pc = readRegister(UC_ARM64_REG_PC);
	if (!pc.ok())
	{
		return pc.error();
	}
	outcome.pc = pc.value();
	if (outcome.fault) outcome.fault->pc = outcome.pc;
	return outcome;
}

bool UnicornEngine::hasPendingFailure() const
{
	return active_frame_ && (active_frame_->nested_failure.err != UC_ERR_OK || active_frame_->host_failure);
}

void UnicornEngine::stopWithHostFailure(Error error)
{
	if (active_frame_ && !hasPendingFailure())
	{
		active_frame_->host_failure = std::move(error);
	}
	stop();
}

void UnicornEngine::stopWithNestedFailure(const RunOutcome &failure)
{
	if (active_frame_ && !hasPendingFailure())
	{
		active_frame_->nested_failure = failure;
	}
	stop();
}

void UnicornEngine::stop()
{
	uc_emu_stop(engine_);
}

Result<void> UnicornEngine::clearExclusive()
{
	const uc_err err = uc_ctl(engine_, UC_CTL_ARM64_CLEAR_EXCLUSIVE);
	if (err != UC_ERR_OK) return unicornError(err, "UC_CTL_ARM64_CLEAR_EXCLUSIVE");
	return {};
}

Result<uint64_t> UnicornEngine::readRegister(int reg) const
{
	uint64_t value = 0;
	size_t size = sizeof(value);
	const uc_err err = uc_reg_read2(engine_, reg, &value, &size);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_reg_read2");
	}
	return value;
}

Result<void> UnicornEngine::writeRegister(int reg, uint64_t value)
{
	size_t size = sizeof(value);
	const uc_err err = uc_reg_write2(engine_, reg, &value, &size);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_reg_write2");
	}
	return {};
}

void UnicornEngine::invalidateCode(GuestVA address, uint64_t size)
{
	if (size == 0)
	{
		return;
	}
	const uint64_t start = pageDown(address.value());
	const uint64_t end = pageUp(address.value() + size);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif
	const uc_err err = uc_ctl_remove_cache(engine_, start, end);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
	if (err != UC_ERR_OK)
	{
		DUCKEMU_WARN("uc_ctl_remove_cache(0x%llx, 0x%llx) failed: %s",
			static_cast<unsigned long long>(start),
			static_cast<unsigned long long>(end),
			uc_strerror(err));
	}
}

Result<void> UnicornEngine::mapAddressSpace(RuntimeMemory &memory)
{
	if (memory.mappingFailure())
	{
		return *memory.mappingFailure();
	}
	const auto mappings = addressSpaceMappings(memory);
	const uc_err error = uc_mem_map_ptr_batch(engine_, mappings.data(), mappings.size());
	if (error != UC_ERR_OK)
	{
		return unicornError(error, "uc_mem_map_ptr_batch");
	}
	mirrored_memory_ = &memory;
	const auto handler = uc_set_ram_store_handler(engine_, &shared_store_token_,
		[](void *data, uint64_t address, const void *bytes, size_t size) {
			auto &self = *static_cast<UnicornEngine *>(data);
			try
			{
				auto written = self.mirrored_memory_->write(GuestVA{ address }, bytes, size);
				if (written.ok()) return UC_ERR_OK;
				self.stopWithHostFailure(written.error());
			}
			catch (...)
			{
				self.stopWithHostFailure({ ErrorCode::Internal, "shared RAM store failed" });
			}
			return UC_ERR_EXCEPTION;
		}, this);
	if (handler != UC_ERR_OK) return unicornError(handler, "uc_set_ram_store_handler");
	const auto status = uc_set_ram_write_marker(engine_, [](const void *data, uint64_t page) {
		const auto &self = *static_cast<const UnicornEngine *>(data);
		return self.mirrored_memory_->writeMarker(page, &self.shared_store_token_);
	}, this);
	if (status != UC_ERR_OK) return unicornError(status, "uc_set_ram_write_marker");
	return {};
}

void UnicornEngine::appendMappings(std::vector<uc_mem_map_ptr_entry> &out, const Region &region,
	uint64_t start, uint64_t end)
{
	const auto backed_end = region.backedEnd();
	auto append = [&](uint64_t base, uint64_t limit, uint64_t tag) {
		const auto split = std::clamp(backed_end, base, limit);
		if (base < split)
			out.push_back({ taggedAlias(base, tag), split - base, region.perms,
				region.hostPtr() + (base - region.base.value()) });
		if (split < limit)
			out.push_back({ taggedAlias(split, tag), limit - split, PermNone,
				region.hostPtr() + (split - region.base.value()) });
	};
	append(start, end, 0);
	// MAP_FIXED may straddle an arena edge. Only alias the intersection,
	// even when later protection or naming splits the original region.
	start = std::max(start, kAnonymousArenaBase);
	end = std::min(end, kAnonymousArenaBase + kAnonymousArenaSize);
	if (start < end)
	{
		append(start, end, 1);
		append(start, end, 2);
	}
}

MemoryErrorInfo memoryErrorInfo(uint32_t error)
{
	switch (error)
	{
	case UC_ERR_SP_UNALIGNED: return { "UC_ERR_SP_UNALIGNED", "sp", PermNone };
	case UC_ERR_READ_UNALIGNED: return { "UC_ERR_READ_UNALIGNED", "read", PermNone };
	case UC_ERR_WRITE_UNALIGNED: return { "UC_ERR_WRITE_UNALIGNED", "write", PermNone };
	case UC_ERR_READ_UNMAPPED: return { "UC_ERR_READ_UNMAPPED", "read", PermRead };
	case UC_ERR_WRITE_UNMAPPED: return { "UC_ERR_WRITE_UNMAPPED", "write", PermWrite };
	case UC_ERR_FETCH_UNMAPPED: return { "UC_ERR_FETCH_UNMAPPED", "fetch", PermExec };
	case UC_ERR_READ_PROT: return { "UC_ERR_READ_PROT", "read", PermRead };
	case UC_ERR_WRITE_PROT: return { "UC_ERR_WRITE_PROT", "write", PermWrite };
	case UC_ERR_FETCH_PROT: return { "UC_ERR_FETCH_PROT", "fetch", PermExec };
	default: return {};
	}
}

ExecutionFault UnicornEngine::inspectFault(uc_err error, uint64_t address, uint32_t size) const
{
	ExecutionFault fault;
	fault.error = error;
	fault.address = fault.checked_address = address;
	fault.size = size;
	const auto required = memoryErrorInfo(error).permission;
	if (!mirrored_memory_ || !required || !size || address > UINT64_MAX - (size - 1)) return fault;

	// RuntimeMemory strips the top byte for lookups. Only the two aliases
	// actually installed by appendMappings can be compared that way.
	const uint64_t last = address + size - 1;
	for (auto at = address;; at = pageDown(at) + kGuestPageSize)
	{
		fault.checked_address = at;
		fault.runtime_perms.reset();
		fault.backend_perms.reset();
		const uint64_t tag = at >> kAddressTagShift;
		if (tag && (tag > 2 || !inAnonymousArena(at))) return fault;
		uc_mem_region region{};
		bool mapped = false;
		if (uc_mem_region_at(engine_, at, &region, &mapped) != UC_ERR_OK) return fault;
		if (mapped) fault.backend_perms = region.perms;
		const auto runtime = mirrored_memory_->regionAt(GuestVA{ at });
		if (runtime) fault.runtime_perms = runtime->perms;
		const auto effective = runtime && untagAddress(at) < runtime->backedEnd() ?
			runtime->perms : PermNone;
		if (!fault.runtime_perms)
			fault.mapping = mapped ? MappingStatus::RuntimeMissing : MappingStatus::Unmapped;
		else if (!mapped)
			fault.mapping = MappingStatus::BackendMissing;
		else if (effective != region.perms)
			fault.mapping = MappingStatus::PermissionMismatch;
		else if (!(region.perms & required))
			fault.mapping = MappingStatus::AccessDenied;
		else if (pageDown(at) != pageDown(last))
			continue;
		else
			fault.mapping = MappingStatus::Consistent;
		break;
	}

	// Only an unexplained failure justifies allocating the complete maps.
	if (fault.mapping == MappingStatus::Consistent)
	{
		fault.mirror = MirrorCheck::Unavailable;
		try
		{
			bool compared = false;
			const auto check = verifyAddressSpace(*mirrored_memory_, &compared);
			if (compared) fault.mirror = check.ok() ? MirrorCheck::Match : MirrorCheck::Mismatch;
		}
		catch (const std::bad_alloc &) {} // Diagnostics must not replace the execution error.
	}
	return fault;
}

Result<void> UnicornEngine::verifyAddressSpace(const RuntimeMemory &memory, bool *compared) const
{
	if (compared) *compared = false;
	// A failed split_region can already have removed neighbouring pages.
	// Check the whole mirror on failure only. Region boundaries may differ
	// after successful splits, so compare coverage and permissions by range.
	const auto expected = addressSpaceMappings(memory);
	uc_mem_region *raw = nullptr;
	uint32_t count = 0;
	const uc_err err = uc_mem_regions(engine_, &raw, &count);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_mem_regions");
	}
	std::unique_ptr<uc_mem_region, decltype(&uc_free)> actual(raw, uc_free);
	if (compared) *compared = true;
	uint32_t i = 0;
	uint64_t offset = 0;
	for (const auto &view : expected)
	{
		uint64_t cursor = view.address;
		const uint64_t end = cursor + view.size;
		while (cursor < end)
		{
			if (i >= count || raw[i].begin + offset != cursor || raw[i].perms != view.perms)
			{
				return Error{ ErrorCode::EmulationFault, "mapping coverage or permissions differ after rollback" };
			}
			if (raw[i].end < end)
			{
				cursor = raw[i].end + 1;
				++i;
				offset = 0;
			}
			else
			{
				offset = end - raw[i].begin;
				cursor = end;
			}
		}
	}
	if (i != count)
	{
		return Error{ ErrorCode::EmulationFault, "unexpected mapping after rollback" };
	}
	return {};
}

UnicornEngine::SavedContext::SavedContext(uc_context *context)
	: context_(context)
{
}

UnicornEngine::SavedContext::~SavedContext()
{
	if (context_ != nullptr)
	{
		uc_free(context_);
	}
}

Result<std::unique_ptr<UnicornEngine::SavedContext> > UnicornEngine::saveContext()
{
	uc_context *context = nullptr;
	const uc_err alloc_err = uc_context_alloc(engine_, &context);
	if (alloc_err != UC_ERR_OK)
	{
		return unicornError(alloc_err, "uc_context_alloc");
	}

	std::unique_ptr<SavedContext> saved(new SavedContext(context));
	const uc_err save_err = uc_context_save(engine_, context);
	if (save_err != UC_ERR_OK)
	{
		return unicornError(save_err, "uc_context_save");
	}
	return saved;
}

Result<void> UnicornEngine::restoreContext(const SavedContext &context)
{
	const uc_err err = uc_context_restore(engine_, context.context_);
	if (err != UC_ERR_OK)
	{
		return unicornError(err, "uc_context_restore");
	}
	return {};
}

} // namespace duckemu::runtime
