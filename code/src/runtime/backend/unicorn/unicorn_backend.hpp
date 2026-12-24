// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "common/arm64_store.hpp"
#include "common/error/result.hpp"
#include "runtime/backend/unicorn/unicorn_engine.hpp"
#include "runtime/memory/code_notifier.hpp"
#include "runtime/observer/hook/hook_context.hpp"
#include "runtime/observer/trace/insn_trace.hpp"

namespace duckemu::runtime
{

class RuntimeMemory;
class ThunkTable;
namespace loader
{
class ModuleRegistry;
}

// Owns every engine of one RuntimeInstance and keeps their address-space view
// and translated-code caches in sync. Engines themselves are owned by their
// RuntimeThread; the backend only keeps non-owning pointers and is told when
// one is destroyed.
class UnicornBackend final : public MapObserver, public CodeWriteNotifier
{
    public:
	static Result<std::unique_ptr<UnicornBackend> > create(RuntimeMemory &memory);
	~UnicornBackend();

	UnicornBackend(const UnicornBackend &) = delete;
	UnicornBackend &operator=(const UnicornBackend &) = delete;
	UnicornBackend(UnicornBackend &&) = delete;
	UnicornBackend &operator=(UnicornBackend &&) = delete;

	// Creates an engine, mirrors every existing region into it, installs the
	// instance's address hooks / trace hooks, and registers it for future
	// broadcasts. The caller must hold the instance execution lock (or
	// otherwise guarantee no engine is running).
	Result<std::unique_ptr<UnicornEngine> > createEngine(UnicornEngine::SvcTrapHandler handler,
		UnicornEngine::DiagnosticSink sink,
		uint32_t tid,
		uint32_t store_commit_block_bytes = UC_ARM64_STORE_COMMIT_BLOCK_DEFAULT,
		ExclusiveMonitor exclusive_monitor = kDefaultExclusiveMonitor);

	// Address hooks. The callback runs on the emulating thread before the
	// instruction at `address`; all engines (including later ones) get it.
	Result<uint32_t> addAddressHook(GuestVA address, observer::AddressHook hook);
	bool removeAddressHook(uint32_t id);
	void resetHookHitCounts();
	// True while a user address-hook callback is executing on this thread.
	[[nodiscard]] bool inHookCallback() const noexcept;

	// Instruction trace. The range must be inside one module; see
	// observer::InsnTraceOptions. One session at a time.
	Result<void> startInsnTrace(const observer::InsnTraceOptions &options,
		RuntimeMemory &memory,
		const loader::ModuleRegistry &modules,
		const ThunkTable *thunks);
	bool stopInsnTrace();
	[[nodiscard]] bool insnTraceActive() const noexcept;

	// Must be called before the engine is destroyed, while holding the instance
	// execution lock (or otherwise guaranteeing no engine is running).
	void destroyEngine(UnicornEngine *engine);

	// Called with the original address space intact and the execution lock held.
	Result<void> onMappingChange(const MappingChange &change) override;

	// CodeWriteNotifier: invalidate translated code in every engine.
	void onCodeWritten(GuestVA address, uint64_t size) override;

	[[nodiscard]] size_t engineCount() const;

    private:
	struct AddressHookEntry
	{
		uint64_t address = 0;
		observer::AddressHook callback;
		uint64_t hit_count = 0;
	};

	struct EngineState;

	explicit UnicornBackend(RuntimeMemory &memory);

	void broadcastInvalidate(GuestVA address, uint64_t size);
	// Guest-side SMC keeps the executing engine current immediately. Peers
	// receive bounded, deduplicated pages before the next execution handoff.
	void onGuestCodeWrite(EngineState &source, GuestVA address, uint64_t size);
	// Caller holds mutex_; mapping changes drain before removing old code.
	void flushGuestCodeWritesLocked(EngineState &source);

	Result<void> installEngineHooks(EngineState &state);
	void removeEngineHooks(EngineState &state);
	Result<void> installAddress(EngineState &state, uint64_t address);
	void removeAddress(EngineState &state, uint64_t address);
	Result<void> installTrace(EngineState &state);
	void removeTrace(EngineState &state);

	void dispatchCode(EngineState &state, uc_engine *uc, uint64_t address);
	void traceInstruction(EngineState &state, uc_engine *uc, uint64_t address);
	void dispatchMemory(EngineState &state,
		uc_engine *uc,
		uc_mem_type type,
		uint64_t address,
		int size,
		int64_t value);
	void dispatchRunEnd(EngineState &state, uc_engine *uc);

	static void onCodeHook(uc_engine *uc, uint64_t address, uint32_t size, void *user_data);
	static void onTraceCode(uc_engine *uc, uint64_t address, uint32_t size, void *user_data);
	static void onMemoryHook(uc_engine *uc,
		uc_mem_type type,
		uint64_t address,
		int size,
		int64_t value,
		void *user_data);

	RuntimeMemory &memory_;
	mutable std::mutex mutex_;
	std::vector<UnicornEngine *> engines_;
	std::unordered_map<UnicornEngine *, std::unique_ptr<EngineState> > engine_states_;
	std::unordered_map<uint32_t, AddressHookEntry> address_hooks_;
	// One physical hook per PC on each CPU. Registration order only
	// matters among observers of the same instruction.
	std::unordered_map<uint64_t, std::vector<uint32_t>> subscribers_;
	std::unique_ptr<observer::InsnTraceSink> trace_sink_;
	observer::InsnTraceOptions trace_options_;
	bool trace_active_ = false;
	uint32_t next_hook_id_ = 1;
	uint64_t next_engine_id_ = 1;
	// Set when a mapping/protection makes W+X memory appear; the SMC write
	// hook is installed at the next uc_emu_start return, where it is safe to
	// add hooks (onMappingChange runs inside a guest syscall).
	std::atomic<bool> write_hook_pending_{ false };
};

} // namespace duckemu::runtime
