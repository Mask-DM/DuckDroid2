// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <atomic>
#include <mutex>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/debug/debug_server.hpp"
#include "runtime/debug/debug_target.hpp"
#include "runtime/jni/env/jni_state.hpp"
#include "runtime/loader/bionic/shared_globals.hpp"
#include "runtime/loader/dl_service.hpp"
#include "runtime/loader/module_loader.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/trace/svc_trace.hpp"
#include "runtime/props/property_files.hpp"
#include "runtime/random/random_source.hpp"
#include "runtime/threads/scheduler.hpp"
#include "runtime/threads/tls/tls_manager.hpp"
#include "runtime/vfs/dev_file_system.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime
{

struct RuntimeInstance::Impl : loader::DlService
{
	enum class State
	{
		Created,
		Ready,
		Faulted
	};

	RuntimeConfig config;
	RuntimeClock clock;
	RuntimeMemory memory;
	std::unique_ptr<observer::EventBus> events;
	uint64_t monitor_image = 0;
	// Keep event objects in fixed blocks. Growing the outer array moves only
	// vector handles, and the handoff can release consumed blocks immediately.
	using InitialSvcBlocks = std::vector<std::vector<observer::SvcEvent>>;
	InitialSvcBlocks initial_svc_events;
	size_t initial_svc_dropped = 0;
	InitialSvcBlocks detachInitialSvcEvents();
	uint32_t initial_svc_listener = 0;
	std::unique_ptr<UnicornBackend> backend;
	std::unique_ptr<ThunkTable> thunks;
	// A main-thread JNI entry owns its local frame across setup, guest
	// execution and cleanup. The scheduler only serializes guest execution.
	std::mutex jni_entry;
	std::unique_ptr<jni::JniState> jni;
	uint64_t apk_context_object = 0;
	bool external_java_world = false;
	std::unique_ptr<loader::BionicGlobals> bionic_globals;
	std::unique_ptr<loader::ModuleLoader> modules;
	std::unique_ptr<RandomSource> random;
	std::unique_ptr<props::PropertyFiles> properties;
	std::unique_ptr<vfs::DevFileSystem> dev;
	std::unique_ptr<vfs::VirtualFileSystem> files;
	std::unique_ptr<tls::TlsManager> tls;
	std::shared_ptr<observer::SvcTraceFile> trace;

	// Bionic passes the original process vectors to DT_INIT and DT_INIT_ARRAY,
	// including libraries opened after main. No process vectors exist in library-only mode.
	std::array<uint64_t, 8> constructor_args{};
	// Original guest path passed to execve, independent of argv[0] and
	// the canonical name exposed by /proc/self/exe.
	std::string exec_filename;
	GuestVA stack_base;
	uint64_t stack_top = 0;
	GuestVA return_trap;
	GuestVA ifunc_arg;
	GuestVA tls_index_scratch;
	GuestVA cfi_shadow;
	size_t cfi_module_count = 0;
	bool cfi_initialized = false;
	uint64_t main_program_opens = 0;
	State state = State::Created;
	std::atomic<uint32_t> tracer_pid{ 0 };
	std::atomic<bool> ptrace_stopped{ false };

	std::optional<Error> synchronizeExecutionError(const Error *call_error = nullptr);
	std::optional<Error> executionReadinessError();

	Result<void> ensureIfuncArg()
	{
		if (ifunc_arg.value() != 0) {
			return {};
		}
		auto page = memory.map(kGuestPageSize, PermReadWrite, "ifunc-arg");
		if (!page.ok()) {
			return page.error();
		}
		const uint64_t arg[3] = { 3 * sizeof(uint64_t), 0, 0 };
		auto written = memory.write(page.value(), arg, sizeof(arg));
		if (!written.ok()) {
			return written.error();
		}
		ifunc_arg = page.value();
		return {};
	}

	Result<uint64_t> open(std::string_view name, uint64_t caller_address,
		const loader::DlOpenOptions &options, const GuestCall &call_guest) override;
	Result<std::string> defaultLibraryPath() const override;
	uint64_t exportedNamespace(std::string_view name) const override;
	Result<uint64_t> createNamespace(const loader::DlNamespaceOptions &options) override;
	Result<void> linkNamespaces(uint64_t from, uint64_t to, std::string_view sonames) override;
	Result<GuestVA> resolveIfunc(GuestVA resolver, const GuestCall &call_guest);
	Result<int64_t> resolveDynamicTls(HostCallArgs &args);
	Result<GuestVA> dynamicTlsAddress(uint64_t id, uint64_t generation, uint64_t offset,
		uint64_t thread_pointer, GuestVA index, const GuestCall &call_guest);
	Result<GuestVA> symbol(uint64_t handle,
		std::string_view name,
		uint64_t thread_pointer,
		const GuestCall &call_guest) override;
	Result<GuestVA> resolveTlsAddress(const loader::Module &owner,
		uint64_t value,
		uint64_t thread_pointer,
		const GuestCall &call_guest);
	Result<GuestVA> ensureTlsIndexScratch();
	Result<void> updateCfiShadow(const GuestCall &call_guest);
	Result<void> removeCfiShadow(const loader::Module &module);
	void finalizeStaticTlsIfReady();
	bool address(uint64_t address,
		loader::DlModuleInfo &module,
		std::string &symbol_name,
		uint64_t &symbol_address) override;
	std::vector<loader::DlModuleInfo> moduleList() override;
	Result<void> close(uint64_t handle, bool allow_unload, const GuestCall &call_guest) override;
	Result<void> threadLocalDtor(uint64_t dso, bool add, bool allow_unload,
		const GuestCall &call_guest) override;
	Result<void> unloadIfUnused(loader::Module &module, bool allow_unload, const GuestCall &call_guest);
	Result<void> runDestructors(const loader::Module &module, const GuestCall &call_guest);

	struct DebugTargetAdapter final : debug::Target
	{
		explicit DebugTargetAdapter(Impl &owner)
			: impl(owner)
		{
		}

		Result<void> readMemory(uint64_t address, void *out, uint64_t size) override
		{
			return impl.memory.read(GuestVA{ address }, out, size);
		}

		Result<void> writeMemory(uint64_t address, const void *in, uint64_t size) override
		{
			return impl.memory.write(GuestVA{ address }, in, size);
		}

		std::vector<debug::ModuleInfo> modules() const override
		{
			std::vector<debug::ModuleInfo> out;
			if (!impl.modules)
			{
				return out;
			}
			for (const auto &module : impl.modules->registry().modules())
			{
				debug::ModuleInfo info;
				info.path = module->path;
				info.soname = module->soname;
				info.base = module->base;
				info.span = module->span;
				info.is_virtual = module->is_virtual;
				out.push_back(std::move(info));
			}
			return out;
		}

		std::vector<debug::ThreadInfo> threads() override
		{
			if (!impl.scheduler)
			{
				return {};
			}
			return impl.scheduler->snapshotThreads();
		}

		Result<uint32_t> addStopHook(uint64_t address,
			std::function<bool(uint32_t)> on_hit) override
		{
			auto hook = impl.backend->addAddressHook(GuestVA{ address },
				[on_hit = std::move(on_hit)](observer::HookContext &context) {
					if (on_hit(context.tid()))
					{
						context.requestStop();
					}
				});
			if (hook.ok())
			{
				impl.backend->onCodeWritten(GuestVA{ address }, 4);
			}
			return hook;
		}

		void removeStopHook(uint32_t id) override
		{
			impl.backend->removeAddressHook(id);
		}

		Impl &impl;
	};

	std::unique_ptr<DebugTargetAdapter> debug_target;
	std::unique_ptr<debug::DebugServer> debug;

	std::unique_ptr<threads::ThreadScheduler> scheduler;
	std::weak_ptr<process::Child> process_identity;
	std::unique_ptr<process::ProcessManager> process_manager;
};

} // namespace duckemu::runtime
