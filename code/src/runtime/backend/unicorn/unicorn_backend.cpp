// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/backend/unicorn/unicorn_backend.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <string>
#include <utility>

#include "common/log/logger.hpp"
#include "runtime/memory/address_space.hpp"

namespace duckemu::runtime
{
namespace
{

thread_local bool g_in_hook_callback = false;

// Keep peer-page bookkeeping allocation-free even when a run touches many pages.
constexpr size_t kPendingCodePages = 64;

} // namespace

struct UnicornBackend::EngineState
{
	UnicornBackend *backend = nullptr;
	UnicornEngine *engine = nullptr;
	uint32_t tid = 0;
	uint64_t id = 0;
	uc_hook trace_code_hook = 0;
	uc_hook trace_mem_hook = 0;
	std::unordered_map<uint64_t, uc_hook> address_hooks;
	std::array<uint64_t, kPendingCodePages> pending_code_pages{};
	size_t pending_code_count = 0;
};

UnicornBackend::UnicornBackend(RuntimeMemory &memory)
	: memory_(memory)
{
}

UnicornBackend::~UnicornBackend() = default;

Result<std::unique_ptr<UnicornBackend> > UnicornBackend::create(RuntimeMemory &memory)
{
	return std::unique_ptr<UnicornBackend>(new UnicornBackend(memory));
}

Result<std::unique_ptr<UnicornEngine> > UnicornBackend::createEngine(UnicornEngine::SvcTrapHandler handler,
	UnicornEngine::DiagnosticSink sink,
	uint32_t tid,
	uint32_t store_commit_block_bytes,
	ExclusiveMonitor exclusive_monitor)
{
	if (memory_.mappingFailure())
	{
		return *memory_.mappingFailure();
	}
	auto created = UnicornEngine::create(store_commit_block_bytes, exclusive_monitor);
	if (!created.ok())
	{
		return created.error();
	}
	std::unique_ptr<UnicornEngine> engine = std::move(created).value();
	engine->setSvcTrapHandler(std::move(handler));
	engine->setDiagnosticSink(std::move(sink));
	auto state = std::make_unique<EngineState>();
	state->backend = this;
	state->engine = engine.get();
	state->tid = tid;
	state->id = next_engine_id_++;
	EngineState *state_pointer = state.get();
	engine->setCodeWriteSink([this, state_pointer](GuestVA address, uint64_t size) {
		onGuestCodeWrite(*state_pointer, address, size);
	});
	{
		std::lock_guard<std::mutex> lock(mutex_);
		engine_states_[engine.get()] = std::move(state);
	}
	engine->setRunEndSink([this, state_pointer](uc_engine *uc) {
		dispatchRunEnd(*state_pointer, uc);
	});

	auto installed = installEngineHooks(*state_pointer);
	if (!installed.ok())
	{
		engine->setCodeWriteSink({});
		engine->setRunEndSink({});
		std::lock_guard<std::mutex> lock(mutex_);
		engine_states_.erase(engine.get());
		return installed.error();
	}

	// Replay the current address space, then register the engine while still
	// holding the lock so a concurrent map cannot slip in between.
	std::lock_guard<std::mutex> lock(mutex_);
	auto mapped = engine->mapAddressSpace(memory_);
	if (!mapped.ok())
	{
		engine->setCodeWriteSink({});
		engine->setRunEndSink({});
		engine_states_.erase(engine.get());
		return mapped.error();
	}
	engines_.push_back(engine.get());
	return engine;
}

void UnicornBackend::destroyEngine(UnicornEngine *engine)
{
	std::lock_guard<std::mutex> lock(mutex_);
	engine->setRunEndSink({});
	const auto state = engine_states_.find(engine);
	if (state != engine_states_.end())
	{
		flushGuestCodeWritesLocked(*state->second);
		engine->setCodeWriteSink({});
		removeEngineHooks(*state->second);
		engine_states_.erase(state);
	}
	for (auto it = engines_.begin(); it != engines_.end(); ++it)
	{
		if (*it == engine)
		{
			engines_.erase(it);
			return;
		}
	}
}

Result<void> UnicornBackend::onMappingChange(const MappingChange &change)
{
	std::lock_guard<std::mutex> lock(mutex_);
	const uint64_t start = change.address.value();
	const uint64_t end = start + change.size;
	const bool protect = change.kind == MappingChange::Kind::Protect;

	// One list shared by all engines. The prefix describes the old slices,
	// the suffix the new mapping. No guest bytes are copied or faulted in.
	std::vector<uc_mem_map_ptr_entry> views;
	views.reserve(3);
	memory_.forEachOverlap(start, end, [&](const Region &region) {
		// VMA permissions can change past EOF, but those pages must retain
		// their backend guard even after a whole-range mprotect.
		const auto begin = std::max(start, region.base.value());
		const auto limit = std::min(end, protect ? region.backedEnd() : region.end());
		if (begin < limit) UnicornEngine::appendMappings(views, region, begin, limit);
	});
	const size_t old_count = views.size();
	if (old_count != 0)
	{
		for (auto &entry : engine_states_)
		{
			flushGuestCodeWritesLocked(*entry.second);
		}
	}
	if (change.mapping)
	{
		UnicornEngine::appendMappings(views, *change.mapping, start, end);
	}

	auto apply = [&](size_t cpu, size_t index, bool undo) -> Result<void> {
		auto *uc = engines_[cpu]->handle();
		const auto &view = views[index];
		const bool remove = index < old_count;
		const char *op;
		uc_err err;
		if (protect)
		{
			op = "uc_mem_protect";
			err = uc_mem_protect(uc, view.address, view.size, undo ? view.perms : change.perms);
		}
		else if (undo ? remove : !remove)
		{
			op = "uc_mem_map_ptr";
			err = uc_mem_map_ptr(uc, view.address, view.size, view.perms, view.ptr);
		}
		else
		{
			op = "uc_mem_unmap";
			err = uc_mem_unmap(uc, view.address, view.size);
		}
		if (err != UC_ERR_OK)
		{
			return Error{ ErrorCode::EmulationFault, std::string(op) + " engine=" + std::to_string(cpu) +
				" address=" + std::to_string(view.address) + ": " + uc_strerror(err) };
		}
		return {};
	};

	// The completed prefix is the undo log. Reverse both view and engine
	// order, including the successful prefix of the engine that failed.
	auto rollback = [&](size_t cpu, size_t completed) -> Result<void> {
		for (;;)
		{
			while (completed != 0)
			{
				auto restored = apply(cpu, --completed, true);
				if (!restored.ok())
				{
					return restored.error();
				}
			}
			auto verified = engines_[cpu]->verifyAddressSpace(memory_);
			if (!verified.ok() || cpu == 0)
			{
				return verified;
			}
			--cpu;
			completed = views.size();
		}
	};

	for (size_t cpu = 0; cpu < engines_.size(); ++cpu)
	{
		for (size_t index = 0; index < views.size(); ++index)
		{
			auto result = apply(cpu, index, false);
			if (result.ok())
			{
				continue;
			}
			auto restored = rollback(cpu, index);
			if (restored.ok())
			{
				return result.error();
			}
			Error fatal{ ErrorCode::EmulationFault,
				result.error().message + " | rollback failed: " + restored.error().message };
			memory_.failMapping(fatal, change.mapping);
			for (auto *engine : engines_)
			{
				engine->stop();
			}
			return fatal;
		}
	}

	if ((change.perms & PermWrite) != 0 && (change.perms & PermExec) != 0)
	{
		write_hook_pending_.store(true, std::memory_order_relaxed);
	}
	if (protect && (change.perms & PermExec) != 0)
	{
		// Writes while RW were unobserved. Invalidate per backing, never
		// spanning two independently backed regions in one cache removal.
		memory_.forEachOverlap(start, end, [&](const Region &region) {
			const uint64_t from = std::max(start, region.base.value());
			for (auto *engine : engines_)
			{
				engine->invalidateCode(GuestVA{ from }, std::min(end, region.end()) - from);
			}
		});
	}
	return {};
}

void UnicornBackend::onCodeWritten(GuestVA address, uint64_t size)
{
	broadcastInvalidate(address, size);
}

size_t UnicornBackend::engineCount() const
{
	std::lock_guard<std::mutex> lock(mutex_);
	return engines_.size();
}

void UnicornBackend::onGuestCodeWrite(EngineState &source, GuestVA address, uint64_t size)
{
	if (size == 0)
	{
		return;
	}
	const uint64_t first_page = pageDown(address.value());
	const uint64_t last_page = pageDown(address.value() + size - 1);
	for (uint64_t page = first_page;; page += kGuestPageSize)
	{
		if (memory_.isExecutable(GuestVA{ page }))
		{
			// Preserve current-engine behavior, including code reached again
			// in this run or in a host-owned nested uc_emu_start.
			source.engine->invalidateCode(GuestVA{ page }, kGuestPageSize);
			// The instance execution lock also serializes engine creation and
			// destruction. A newly created peer has no stale translated code.
			if (engines_.size() > 1 &&
				(source.pending_code_count == 0 ||
					source.pending_code_pages[source.pending_code_count - 1] != page))
			{
				const auto begin = source.pending_code_pages.begin();
				const auto end = begin + static_cast<std::ptrdiff_t>(source.pending_code_count);
				if (std::find(begin, end, page) == end)
				{
					if (source.pending_code_count == source.pending_code_pages.size())
					{
						std::lock_guard<std::mutex> lock(mutex_);
						flushGuestCodeWritesLocked(source);
					}
					source.pending_code_pages[source.pending_code_count++] = page;
				}
			}
		}
		if (page >= last_page)
		{
			break;
		}
	}
}

void UnicornBackend::flushGuestCodeWritesLocked(EngineState &source)
{
	if (source.pending_code_count == 0)
	{
		return;
	}
	for (UnicornEngine *engine : engines_)
	{
		if (engine == source.engine)
		{
			continue;
		}
		for (size_t index = 0; index < source.pending_code_count; ++index)
		{
			engine->invalidateCode(GuestVA{ source.pending_code_pages[index] }, kGuestPageSize);
		}
	}
	source.pending_code_count = 0;
}

void UnicornBackend::broadcastInvalidate(GuestVA address, uint64_t size)
{
	if (size == 0)
	{
		return;
	}
	std::lock_guard<std::mutex> lock(mutex_);
	for (UnicornEngine *engine : engines_)
	{
		engine->invalidateCode(address, size);
	}
}

// ---------------------------------------------------------------------------
// Address hooks and instruction trace
// ---------------------------------------------------------------------------

Result<void> UnicornBackend::installAddress(EngineState &state, uint64_t address)
{
	if (state.address_hooks.contains(address)) return {};
	auto hook = state.engine->addCodeHook(address, address, &UnicornBackend::onCodeHook, &state);
	if (!hook.ok()) return hook.error();
	state.address_hooks.emplace(address, hook.value());
	return {};
}

void UnicornBackend::removeAddress(EngineState &state, uint64_t address)
{
	const auto it = state.address_hooks.find(address);
	if (it == state.address_hooks.end()) return;
	auto removed = state.engine->removeHook(it->second);
	if (!removed.ok())
	{
		// Retain the handle for reuse or cleanup. With no logical
		// subscribers dispatchCode ignores this PC.
		DUCKEMU_ERROR("cannot remove address hook: %s", removed.error().message.c_str());
		return;
	}
	state.address_hooks.erase(it);
}

Result<void> UnicornBackend::installTrace(EngineState &state)
{
	// Address hooks live independently of the trace. Starting or stopping
	// a session never risks losing existing subscriptions.
	const uint64_t begin = trace_options_.begin.value();
	auto code = state.engine->addCodeHook(begin, begin + trace_options_.size - 1,
		&UnicornBackend::onTraceCode, &state);
	if (!code.ok()) return code.error();
	state.trace_code_hook = code.value();
	auto memory = state.engine->addMemoryHook(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
		&UnicornBackend::onMemoryHook, &state);
	if (!memory.ok())
	{
		removeTrace(state);
		return memory.error();
	}
	state.trace_mem_hook = memory.value();
	return {};
}

void UnicornBackend::removeTrace(EngineState &state)
{
	if (state.trace_code_hook != 0)
	{
		(void)state.engine->removeHook(state.trace_code_hook);
		state.trace_code_hook = 0;
	}
	if (state.trace_mem_hook != 0)
	{
		(void)state.engine->removeHook(state.trace_mem_hook);
		state.trace_mem_hook = 0;
	}
}

Result<void> UnicornBackend::installEngineHooks(EngineState &state)
{
	for (const auto &entry : subscribers_)
	{
		auto installed = installAddress(state, entry.first);
		if (!installed.ok()) return installed.error();
	}
	if (trace_active_)
	{
		auto installed = installTrace(state);
		if (!installed.ok()) return installed.error();
	}
	if (memory_.hasWritableExecutable()) return state.engine->installMemWriteHook();
	return {};
}

void UnicornBackend::removeEngineHooks(EngineState &state)
{
	removeTrace(state);
	for (const auto &entry : state.address_hooks)
	{
		(void)state.engine->removeHook(entry.second);
	}
	state.address_hooks.clear();
}

Result<uint32_t> UnicornBackend::addAddressHook(GuestVA address, observer::AddressHook hook)
{
	if (inHookCallback())
	{
		return Error{ ErrorCode::InvalidArgument, "cannot add an address hook from inside a hook callback" };
	}
	if (!hook)
	{
		return Error{ ErrorCode::InvalidArgument, "address hook needs a callback" };
	}
	if (untagAddress(address.value()) % 4 != 0)
	{
		return Error{ ErrorCode::InvalidArgument, "address hook must be 4-byte aligned" };
	}
	if (!memory_.isExecutable(GuestVA{ untagAddress(address.value()) }))
	{
		return Error{ ErrorCode::InvalidArgument, "address hook must point into an executable region" };
	}

	const uint64_t clean = untagAddress(address.value());
	if (!subscribers_.contains(clean))
	{
		std::lock_guard<std::mutex> lock(mutex_);
		for (auto &entry : engine_states_)
		{
			auto installed = installAddress(*entry.second, clean);
			if (!installed.ok())
			{
				// Roll back only this PC. Nothing else was removed, so
				// recovery requires no further hook allocations.
				for (auto &peer : engine_states_) removeAddress(*peer.second, clean);
				return installed.error();
			}
		}
	}
	while (!next_hook_id_ || address_hooks_.contains(next_hook_id_)) ++next_hook_id_;
	const uint32_t id = next_hook_id_++;
	address_hooks_.emplace(id, AddressHookEntry{ clean, std::move(hook), 0 });
	subscribers_[clean].push_back(id);
	return id;
}

bool UnicornBackend::removeAddressHook(uint32_t id)
{
	if (inHookCallback())
	{
		DUCKEMU_ERROR("cannot remove an address hook from inside a hook callback");
		return false;
	}
	const auto found = address_hooks_.find(id);
	if (found == address_hooks_.end())
	{
		return false;
	}
	const uint64_t address = found->second.address;
	auto &ids = subscribers_.at(address);
	std::erase(ids, id);
	if (ids.empty())
	{
		subscribers_.erase(address);
		std::lock_guard<std::mutex> lock(mutex_);
		for (auto &entry : engine_states_) removeAddress(*entry.second, address);
	}
	address_hooks_.erase(found);
	return true;
}

void UnicornBackend::resetHookHitCounts()
{
	for (auto &entry : address_hooks_)
	{
		entry.second.hit_count = 0;
	}
}

bool UnicornBackend::inHookCallback() const noexcept
{
	return g_in_hook_callback;
}

Result<void> UnicornBackend::startInsnTrace(const observer::InsnTraceOptions &options,
	RuntimeMemory &memory,
	const loader::ModuleRegistry &modules,
	const ThunkTable *thunks)
{
	if (inHookCallback())
	{
		return Error{ ErrorCode::InvalidArgument,
			"cannot start an instruction trace from inside a hook callback" };
	}
	if (trace_active_ || trace_sink_)
	{
		return Error{ ErrorCode::AlreadyExists, "an instruction trace is already active" };
	}
	observer::InsnTraceOptions normalized = options;
	normalized.begin = GuestVA{ untagAddress(normalized.begin.value()) };
	auto sink = observer::createInsnTrace(normalized, memory, modules, thunks);
	if (!sink.ok())
	{
		return sink.error();
	}

	trace_options_ = normalized;
	std::lock_guard<std::mutex> lock(mutex_);
	for (auto &entry : engine_states_)
	{
		auto installed = installTrace(*entry.second);
		if (!installed.ok())
		{
			for (auto &peer : engine_states_) removeTrace(*peer.second);
			return installed.error();
		}
	}
	trace_sink_ = std::move(sink).value();
	trace_active_ = true;
	return {};
}

bool UnicornBackend::stopInsnTrace()
{
	if (inHookCallback())
	{
		DUCKEMU_ERROR("cannot stop an instruction trace from inside a hook callback");
		return false;
	}
	if (!trace_active_ && !trace_sink_)
	{
		return true;
	}
	trace_active_ = false;
	{
		std::lock_guard<std::mutex> lock(mutex_);
		for (auto &entry : engine_states_) removeTrace(*entry.second);
	}
	const bool ok = !trace_sink_ || trace_sink_->finish();
	trace_sink_.reset();
	return ok;
}

bool UnicornBackend::insnTraceActive() const noexcept
{
	return trace_active_ && trace_sink_ != nullptr;
}

void UnicornBackend::dispatchCode(EngineState &state, uc_engine *uc, uint64_t address)
{
	const auto found = subscribers_.find(address);
	if (found == subscribers_.end()) return;
	bool stopped = false;
	for (const uint32_t id : found->second)
	{
		AddressHookEntry &entry = address_hooks_.at(id);
		++entry.hit_count;

		std::array<uint64_t, 8> arguments{};
		for (size_t i = 0; i < arguments.size(); ++i)
		{
			(void)uc_reg_read(uc,
				UC_ARM64_REG_X0 + static_cast<int>(i),
				&arguments[i]);
		}
		uint64_t lr = 0;
		uint64_t sp = 0;
		(void)uc_reg_read(uc, UC_ARM64_REG_LR, &lr);
		(void)uc_reg_read(uc, UC_ARM64_REG_SP, &sp);

		observer::HookContext context(uc,
			&memory_,
			state.tid,
			address,
			entry.hit_count,
			arguments,
			lr,
			sp);
		const bool previous = g_in_hook_callback;
		g_in_hook_callback = true;
		try
		{
			entry.callback(context);
		}
		catch (const std::exception &error)
		{
			DUCKEMU_ERROR("address hook at 0x%llx threw: %s",
				static_cast<unsigned long long>(address),
				error.what());
		}
		catch (...)
		{
			DUCKEMU_ERROR("address hook at 0x%llx threw an unknown exception",
				static_cast<unsigned long long>(address));
		}
		g_in_hook_callback = previous;
		stopped |= context.stop_requested_;
	}

	// A breakpoint can leave PC unchanged. Its instruction did not
	// execute, so it must not consume the trace budget on both runs.
	if (!stopped) traceInstruction(state, uc, address);
}

void UnicornBackend::traceInstruction(EngineState &state, uc_engine *uc, uint64_t address)
{
	if (!trace_active_ || !trace_sink_)
	{
		return;
	}
	const uint64_t begin = trace_options_.begin.value();
	const uint64_t end = begin + trace_options_.size;
	if (address < begin || address >= end)
	{
		return;
	}
	uint64_t pc = 0;
	if (uc_reg_read(uc, UC_ARM64_REG_PC, &pc) != UC_ERR_OK || pc != address)
	{
		// A user hook redirected execution; this instruction will not run.
		return;
	}
	trace_sink_->onInstruction(uc, state.id, state.tid, address);
}

void UnicornBackend::dispatchMemory(EngineState &state,
	uc_engine *uc,
	uc_mem_type type,
	uint64_t address,
	int size,
	int64_t value)
{
	if (!trace_active_ || !trace_sink_)
	{
		return;
	}
	if (type != UC_MEM_READ && type != UC_MEM_WRITE)
	{
		return;
	}
	trace_sink_->onMemoryAccess(uc,
		state.id,
		state.tid,
		type == UC_MEM_WRITE,
		address,
		static_cast<uint64_t>(size),
		static_cast<uint64_t>(value));
}

void UnicornBackend::dispatchRunEnd(EngineState &state, uc_engine *uc)
{
	// Run-end is reached under the instance execution lock, before another
	// engine can run. Drain first so a trace-sink exception cannot skip it.
	if (state.pending_code_count != 0)
	{
		std::lock_guard<std::mutex> lock(mutex_);
		flushGuestCodeWritesLocked(state);
	}
	if (trace_sink_ && state.trace_code_hook && !trace_sink_->onRunEnd(uc, state.id))
	{
		// Stop the global memory callbacks on this CPU at a safe boundary.
		// Keep the sink open for pending records on the other CPUs.
		removeTrace(state);
	}
	// A guest syscall may have created W+X memory; install the SMC write hook
	// now that uc_emu_start has returned (adding hooks mid-run is not safe).
	if (write_hook_pending_.exchange(false, std::memory_order_relaxed) &&
		memory_.hasWritableExecutable())
	{
		std::lock_guard<std::mutex> lock(mutex_);
		for (auto *engine : engines_)
		{
			auto installed = engine->installMemWriteHook();
			if (!installed.ok())
			{
				write_hook_pending_.store(true, std::memory_order_relaxed);
				DUCKEMU_WARN("cannot install the SMC write hook: %s",
					installed.error().message.c_str());
			}
		}
	}
}

void UnicornBackend::onCodeHook(uc_engine *uc, uint64_t address, uint32_t size, void *user_data)
{
	(void)size;
	auto *state = static_cast<EngineState *>(user_data);
	state->backend->dispatchCode(*state, uc, address);
}

void UnicornBackend::onTraceCode(uc_engine *uc, uint64_t address, uint32_t size, void *user_data)
{
	(void)size;
	auto &state = *static_cast<EngineState *>(user_data);
	auto &backend = *state.backend;
	// At a subscribed PC dispatchCode samples after the callbacks, even
	// when tracing began before the first subscription was installed.
	if (!backend.subscribers_.contains(address))
	{
		backend.traceInstruction(state, uc, address);
	}
}

void UnicornBackend::onMemoryHook(uc_engine *uc,
	uc_mem_type type,
	uint64_t address,
	int size,
	int64_t value,
	void *user_data)
{
	auto *state = static_cast<EngineState *>(user_data);
	state->backend->dispatchMemory(*state, uc, type, address, size, value);
}

} // namespace duckemu::runtime
