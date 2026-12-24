// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/instance/runtime_instance_impl.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <utility>

#include "common/log/logger.hpp"
#include "runtime/backend/unicorn/unicorn_backend.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/debug/debug_server.hpp"
#include "runtime/debug/debug_target.hpp"
#include "runtime/jni/env/jni_state.hpp"
#include "runtime/jni/envs/envs.hpp"
#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/world/java_world.hpp"
#include "runtime/loader/bionic/shared_globals.hpp"
#include "runtime/loader/dl_service.hpp"
#include "runtime/loader/module_loader.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/observer/trace/svc_trace.hpp"
#include "runtime/props/property_files.hpp"
#include "runtime/process/process_manager.hpp"
#include "runtime/props/property_table.hpp"
#include "runtime/random/random_source.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/scheduler.hpp"
#include "runtime/threads/tls/tls_manager.hpp"
#include "runtime/vfs/backends/host_paths.hpp"
#include "runtime/vfs/backends/host_ro_fs.hpp"
#include "runtime/vfs/dev_file_system.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime
{
namespace
{

// No vDSO is mounted. Keep the call sentinel at offset zero and the
// AArch64 signal restorer in the same read-only executable page.
constexpr uint32_t kTrapPage[] = {
	0x14000000u, // b .
	0xd503201fu, // nop before the signal restorer
	0xd2800008u | (svc::kSysRtSigreturn << 5), // mov x8, __NR_rt_sigreturn
	0xd4000001u, // svc #0
};
static_assert(threads::kSignalRestorerOffset == 2 * sizeof(uint32_t));
// bionic_call_ifunc_resolver.cpp passes (HWCAP | _IFUNC_ARG_HWCAP, &arg).
constexpr uint64_t kIfuncHwcap = 1ULL << 62;

Result<std::string> readOnlyInput(const std::vector<std::string> &roots, std::string_view relative)
{
	for (const auto &root : roots)
	{
		auto file = vfs::HostRoFs(root).resolve(relative);
		if (file.ok()) return std::move(file).value().path;
		if (file.error().code != ErrorCode::NotFound || file.error().path_miss == PathMiss::LinkTarget)
			return file.error();
	}
	return std::string{};
}

Result<std::string> readBindSnapshot(const std::string &path)
{
	constexpr size_t limit = 1024 * 1024;
	if (path.empty() || path.find('\0') != path.npos)
		return Error{ ErrorCode::InvalidArgument, "invalid bind snapshot path" };
	std::error_code error;
	if (!std::filesystem::is_regular_file(path, error))
		return Error{ ErrorCode::InvalidArgument, "bind snapshot must be a readable regular file" };
	std::ifstream input(path, std::ios::binary);
	if (!input) return Error{ ErrorCode::InvalidArgument, "cannot open bind snapshot" };

	// Read one extra byte so a growing log cannot be accepted as a truncated snapshot.
	std::string log(limit + 1, '\0');
	input.read(log.data(), static_cast<std::streamsize>(log.size()));
	if (input.bad() || (input.fail() && !input.eof()))
		return Error{ ErrorCode::Internal, "cannot read bind snapshot" };
	log.resize(static_cast<size_t>(input.gcount()));
	if (log.empty()) return Error{ ErrorCode::InvalidArgument, "empty bind snapshot" };
	if (log.size() > limit) return Error{ ErrorCode::InvalidArgument, "bind snapshot exceeds 1 MiB" };
	if (log.find('\0') != log.npos) return Error{ ErrorCode::InvalidArgument, "bind snapshot contains NUL" };
	return log;
}

// A fault or a timed-out host call leaves the guest mid-instruction; the
// instance cannot accept another call after either.
bool isTerminalError(const Error &error)
{
	return error.code == ErrorCode::EmulationFault || error.code == ErrorCode::Timeout;
}

} // namespace


std::optional<Error> RuntimeInstance::Impl::synchronizeExecutionError(const Error *call_error)
{
	auto error = scheduler->executionError();
	if (error.has_value() || (call_error != nullptr && isTerminalError(*call_error)))
	{
		state = State::Faulted;
	}
	return error;
}

std::optional<Error> RuntimeInstance::Impl::executionReadinessError()
{
	if (state != State::Ready)
	{
		return Error{ ErrorCode::InvalidArgument, "RuntimeInstance is not ready to execute" };
	}
	return synchronizeExecutionError();
}

Result<std::string> RuntimeInstance::Impl::defaultLibraryPath() const
{
	return modules->defaultLibraryPath();
}

uint64_t RuntimeInstance::Impl::exportedNamespace(std::string_view name) const
{
	return modules->exportedNamespace(name);
}

Result<uint64_t> RuntimeInstance::Impl::createNamespace(const loader::DlNamespaceOptions &options)
{
	return modules->createNamespace(options, modules->registry().findContaining(options.caller_address));
}

Result<void> RuntimeInstance::Impl::linkNamespaces(uint64_t from, uint64_t to, std::string_view sonames)
{
	return modules->linkNamespaces(from, to, sonames);
}

Result<uint64_t> RuntimeInstance::Impl::open(std::string_view name, uint64_t caller_address,
	const loader::DlOpenOptions &options, const GuestCall &call_guest)
{
	observer::LoadTrace load_trace(config.monitor.get(), monitor_image, config.pid, name);
	// dlopen(NULL) is the main-program handle; dlsym on it means the global
	// scope, which symbol() maps back to lookupGlobal.
	if (name.empty())
	{
		++main_program_opens;
		load_trace.finish(ErrorCode::Ok);
		return loader::kMainProgramHandle;
	}
	auto failed = [&load_trace](const Error &error) -> Result<uint64_t> {
		load_trace.finish(error.code);
		return error;
	};
	if (state != State::Ready)
	{
		return failed(Error{ ErrorCode::InvalidArgument, "instance is not ready to load modules" });
	}
	if (!call_guest)
	{
		return failed(Error{ ErrorCode::Unsupported, "dlopen needs a guest call path" });
	}

	const loader::Module *caller = modules->registry().findContaining(caller_address);
	auto loaded = modules->loadByName(name, caller, options, config.monitor ? &load_trace : nullptr);
	if (!loaded.ok())
	{
		// Same rule as loadLibrary: a half-loaded graph never runs
		// constructors.
		(void)modules->takeInitializers();
		(void)modules->takeIfuncFixups();
		return failed(loaded.error());
	}

	// Mapping is committed. Keep this graph's constructors out of nested
	// loads, and never resume a guest with a partially initialized module.
	const auto initializers = modules->takeInitializers();
	auto aborted = [&](const Error &error) -> Result<uint64_t> {
		state = State::Faulted;
		return failed(Error{ error.code == ErrorCode::Timeout ? ErrorCode::Timeout : ErrorCode::EmulationFault,
			"dlopen: " + error.message });
	};

	// The rest mirrors loadLibrary, but through the nested engine frame: this
	// thread is already inside uc_emu_start, so scheduler->callFunction (which
	// posts to the main thread) would deadlock or be refused.
	for (const loader::IfuncFixup &fixup : modules->takeIfuncFixups())
	{
		load_trace.enter(observer::LoadStage::Ifunc);
		auto implementation = resolveIfunc(fixup.resolver, call_guest);
		if (!implementation.ok())
		{
			return aborted(implementation.error());
		}
		modules->retainIfuncProvider(fixup, implementation.value());
		const uint64_t value = implementation.value().value() + fixup.addend;
		if (auto written = memory.write(fixup.place, &value, sizeof(value)); !written.ok())
		{
			return aborted(written.error());
		}
	}

	if (auto updated = updateCfiShadow(call_guest); !updated.ok())
	{
		return aborted(updated.error());
	}

	// A guest dlopen can be the first thing that brings in the real libc. Its
	// preinit allocates the thread TLS from StaticTlsLayout, so publish the
	// finalized layout before any constructor of this graph runs.
	finalizeStaticTlsIfReady();

	for (const loader::Initializer &initializer : initializers)
	{
		load_trace.enter(observer::LoadStage::Constructor);
		auto called = call_guest(initializer.function, constructor_args);
		if (!called.ok())
		{
			return aborted(called.error());
		}
	}

	// Count only completed opens, including successful NOLOAD and reuse.
	auto *module = modules->registry().findByHandle(loaded.value());
	++module->guest_opens;
	module->pinned |= options.nodelete;
	// JNI_OnLoad is not called: only System.loadLibrary invokes it.
	load_trace.finish(ErrorCode::Ok);
	return loaded.value();
}

Result<void> RuntimeInstance::Impl::runDestructors(const loader::Module &module, const GuestCall &call_guest)
{
	auto invoke = [&](uint64_t address) -> Result<void> {
		if (!address || address == UINT64_MAX) return {};
		auto called = call_guest(GuestVA{ address }, {});
		if (!called.ok()) return called.error();
		return {};
	};
	for (size_t remaining = module.fini_array_size; remaining; remaining -= sizeof(uint64_t))
	{
		uint64_t address = 0;
		const GuestVA slot{ module.fini_array.value() + remaining - sizeof(address) };
		if (auto read = memory.read(slot, &address, sizeof(address)); !read.ok()) return read.error();
		if (auto result = invoke(address); !result.ok()) return result.error();
	}
	return invoke(module.fini_function.value());
}

Result<void> RuntimeInstance::Impl::close(uint64_t handle, bool allow_unload, const GuestCall &call_guest)
{
	if (state != State::Ready)
		return Error{ ErrorCode::InvalidArgument, "dlclose: instance is not ready" };
	if (handle == loader::kMainProgramHandle && main_program_opens)
	{
		--main_program_opens;
		return {};
	}

	auto *module = modules->registry().findByHandle(handle);
	if (!module || !module->guest_opens)
		return Error{ ErrorCode::InvalidArgument, "dlclose: invalid or already closed handle" };
	--module->guest_opens;
	auto result = unloadIfUnused(*module, allow_unload, call_guest);
	// Before the first finalizer a refusal leaves the caller's handle valid.
	if (!result.ok() && state != State::Faulted) ++module->guest_opens;
	return result;
}

Result<void> RuntimeInstance::Impl::threadLocalDtor(uint64_t dso, bool add, bool allow_unload,
	const GuestCall &call_guest)
{
	if (!dso) return {};
	auto *owner = modules->registry().findContaining(dso);
	if (!owner) return Error{ ErrorCode::EmulationFault, "TLS destructor has an unknown DSO handle" };

	// __cxa_thread_atexit_impl owns the per-thread list. Android's linker
	// holds one reference to the loading group per distinct DSO handle.
	auto &root = modules->localGroupRoot(*owner);
	if (add)
	{
		auto &count = root.tls_dtors[dso];
		if (count == UINT64_MAX)
			return Error{ ErrorCode::EmulationFault, "TLS destructor reference count overflow" };
		++count;
		return {};
	}

	const auto ref = root.tls_dtors.find(dso);
	if (ref == root.tls_dtors.end())
		return Error{ ErrorCode::EmulationFault, "unbalanced TLS destructor removal" };
	if (--ref->second) return {};
	root.tls_dtors.erase(ref);
	return unloadIfUnused(root, allow_unload, call_guest);
}

Result<void> RuntimeInstance::Impl::unloadIfUnused(loader::Module &module, bool allow_unload,
	const GuestCall &call_guest)
{
	if (module.guest_opens || module.pinned || module.is_virtual || !module.tls_dtors.empty()) return {};
	const auto order = modules->unloadOrder(module);
	if (!allow_unload && !order.empty())
		return Error{ ErrorCode::Unsupported, "dlclose: unloading inside a loader callback is unsupported" };
	// Check the entire closure before calling any fini.
	for (const auto *entry : order)
	{
		if (entry->has_tls)
		{
			if (entry->tls_static)
				return Error{ ErrorCode::Unsupported, "dlclose: static PT_TLS unload is unsupported: " + entry->soname };
			if (!bionic_globals->matchesTlsModule(entry->tls_module_id, entry->tls_first_generation))
				return Error{ ErrorCode::Internal, "dlclose: stale TLS module: " + entry->soname };
			if (auto idle = bionic_globals->checkTlsTableIdle(); !idle.ok()) return idle.error();
		}
		if (jni && jni->world().hasNativeInRange(entry->base, entry->span))
			return Error{ ErrorCode::Unsupported, "dlclose: JNI methods still registered: " + entry->soname };
		if (!call_guest && (entry->fini_function.value() || entry->fini_array_size))
			return Error{ ErrorCode::Unsupported, "dlclose: missing guest call path" };
	}
	// Guest destructors have irreversible side effects. A partial teardown
	// must not leave an instance that can re-run them or reuse stale code.
	auto failed = [this](const Error &error) -> Result<void> {
		state = State::Faulted;
		return Error{ error.code == ErrorCode::Timeout ? ErrorCode::Timeout : ErrorCode::EmulationFault,
			"dlclose: " + error.message };
	};
	for (const auto *entry : order)
	{
		if (auto done = runDestructors(*entry, call_guest); !done.ok()) return failed(done.error());
	}
	// A finalizer may itself register a native entry point.
	for (const auto *entry : order)
	{
		if (jni && jni->world().hasNativeInRange(entry->base, entry->span))
			return failed(Error{ ErrorCode::EmulationFault, "JNI method registered during teardown: " + entry->soname });
	}
	for (const auto *entry : order)
	{
		if (auto cleared = removeCfiShadow(*entry); !cleared.ok()) return failed(cleared.error());
		if (auto released = modules->unmapModule(*entry); !released.ok()) return failed(released.error());
	}
	return {};
}

Result<GuestVA> RuntimeInstance::Impl::resolveIfunc(GuestVA resolver, const GuestCall &call_guest)
{
	if (!call_guest)
	{
		return Error{ ErrorCode::Unsupported, "IFUNC resolution needs a guest call path" };
	}
	if (auto ensured = ensureIfuncArg(); !ensured.ok())
	{
		return ensured.error();
	}
	auto called = call_guest(resolver, { kIfuncHwcap, ifunc_arg.value() });
	if (!called.ok())
	{
		return called.error();
	}
	return GuestVA{ static_cast<uint64_t>(called.value()) };
}

Result<int64_t> RuntimeInstance::Impl::resolveDynamicTls(HostCallArgs &args)
{
	// x0 points to { resolver, &{ generation, TlsIndex } }.
	const uint64_t descriptor = args.x[0];
	uint64_t arg = 0;
	if (!descriptor || descriptor > UINT64_MAX - 15 ||
	    !memory.read(GuestVA{ descriptor + 8 }, &arg, sizeof(arg)).ok() || !arg)
		return Error{ ErrorCode::EmulationFault, "dynamic TLSDESC: unreadable descriptor" };
	uint64_t words[3];
	if (arg > UINT64_MAX - (sizeof(words) - 1) || !memory.read(GuestVA{ arg }, words, sizeof(words)).ok())
		return Error{ ErrorCode::EmulationFault, "dynamic TLSDESC: unreadable argument" };

	auto address = dynamicTlsAddress(words[1], words[0], words[2], args.thread_pointer,
		GuestVA{ arg + 8 }, args.call_guest);
	if (!address.ok()) return address.error();
	return static_cast<int64_t>(address.value().value() - args.thread_pointer);
}

void RuntimeInstance::Impl::finalizeStaticTlsIfReady()
{
	if (modules->staticTlsFinalized() || !modules->lookupGlobal("__tls_get_addr").ok())
	{
		return;
	}
	modules->finalizeStaticTls();
	bionic_globals->setStaticTlsLayout(modules->tlsLayout().paddedSize(),
		modules->tlsLayout().alignment(),
		tls->tcbOffset(),
		tls->bionicTlsOffset());
}

Result<GuestVA> RuntimeInstance::Impl::symbol(uint64_t handle,
	std::string_view name,
	uint64_t thread_pointer,
	const GuestCall &call_guest)
{
	auto resolved = (handle == 0 || handle == loader::kMainProgramHandle) ?
				modules->lookupGlobalResolved(name) :
				modules->lookupResolved(handle, name);
	if (!resolved.ok())
	{
		return resolved.error();
	}
	const loader::ResolvedSymbol &symbol = resolved.value();
	constexpr uint8_t kSttTls = 6;
	if (symbol.type == kSttTls && symbol.owner != nullptr)
	{
		// dlsym returns the calling thread's copy, not module.base + st_value.
		return resolveTlsAddress(*symbol.owner, symbol.value, thread_pointer, call_guest);
	}
	if (symbol.type == loader::kSttGnuIfunc)
	{
		return resolveIfunc(symbol.address, call_guest);
	}
	return symbol.address;
}

Result<GuestVA> RuntimeInstance::Impl::ensureTlsIndexScratch()
{
	if (tls_index_scratch.value() != 0)
	{
		return tls_index_scratch;
	}
	auto page = memory.map(kGuestPageSize, PermReadWrite, "tls-index");
	if (!page.ok())
	{
		return page.error();
	}
	tls_index_scratch = page.value();
	return tls_index_scratch;
}

Result<GuestVA> RuntimeInstance::Impl::resolveTlsAddress(const loader::Module &owner,
	uint64_t value,
	uint64_t thread_pointer,
	const GuestCall &call_guest)
{
	if (owner.tls_static)
	{
		return GuestVA{ thread_pointer + static_cast<uint64_t>(owner.tls_offset) + value };
	}

	return dynamicTlsAddress(owner.tls_module_id, owner.tls_first_generation, value,
		thread_pointer, GuestVA{}, call_guest);
}

Result<GuestVA> RuntimeInstance::Impl::dynamicTlsAddress(uint64_t id, uint64_t generation, uint64_t offset,
	uint64_t thread_pointer, GuestVA index, const GuestCall &call_guest)
{
	// A DTV may still contain a block from an earlier use of the same ID.
	if (!thread_pointer || !bionic_globals->matchesTlsModule(id, generation))
		return Error{ ErrorCode::EmulationFault, "dynamic TLS: missing thread or stale module" };
	uint64_t dtv = 0, current_generation = 0, block = 0;
	if (memory.read(GuestVA{ thread_pointer }, &dtv, sizeof(dtv)).ok() && dtv &&
	    memory.read(GuestVA{ dtv }, &current_generation, sizeof(current_generation)).ok() &&
	    current_generation >= generation &&
	    memory.read(GuestVA{ dtv + id * sizeof(uint64_t) }, &block, sizeof(block)).ok() && block)
		return GuestVA{ block + offset };

	// libc owns DTV growth and old-block reclamation. TLSDESC already has
	// a guest TlsIndex, whereas a dlsym lookup must supply its own.
	if (!call_guest)
		return Error{ ErrorCode::Unsupported, "dynamic TLS lookup needs a guest call path" };
	if (index.is_null())
	{
		auto scratch = ensureTlsIndexScratch();
		if (!scratch.ok()) return scratch.error();
		index = scratch.value();
		const uint64_t words[2] = { id, offset };
		if (auto written = memory.write(index, words, sizeof(words)); !written.ok()) return written.error();
	}
	auto tls_get_addr = modules->lookupGlobal("__tls_get_addr");
	if (!tls_get_addr.ok()) return tls_get_addr.error();
	auto called = call_guest(tls_get_addr.value(), { index.value() });
	if (!called.ok()) return called.error();
	return GuestVA{ static_cast<uint64_t>(called.value()) };
}

bool RuntimeInstance::Impl::address(uint64_t address,
	loader::DlModuleInfo &module,
	std::string &symbol_name,
	uint64_t &symbol_address)
{
	const loader::Module *found = modules->registry().findContaining(address);
	if (found == nullptr)
	{
		return false;
	}
	module.path = found->guestDisplayPath();
	module.base = found->base;
	module.phdr = found->phdr;
	module.phnum = found->phnum;

	// Nearest preceding definition that still encloses the address. STT_TLS
	// values are offsets into the TLS block, not module addresses.
	constexpr uint8_t kSttTls = 6;
	uint64_t best = 0;
	symbol_name.clear();
	for (const loader::ElfSymbol &symbol : found->symbols)
	{
		if (symbol.undefined() || symbol.name.empty() || symbol.type() == kSttTls)
		{
			continue;
		}
		const uint64_t value = found->base + symbol.value;
		if (value > address || value < best)
		{
			continue;
		}
		const bool encloses = symbol.size != 0 ? address < value + symbol.size : value == address;
		if (!encloses)
		{
			continue;
		}
		best = value;
		symbol_name = symbol.name;
	}
	symbol_address = best;
	return true;
}

std::vector<loader::DlModuleInfo> RuntimeInstance::Impl::moduleList()
{
	std::vector<loader::DlModuleInfo> modules_out;
	for (const auto &module : modules->registry().modules())
	{
		if (module->is_virtual)
		{
			continue;
		}
		loader::DlModuleInfo info;
		info.path = module->guestDisplayPath();
		info.base = module->base;
		info.phdr = module->phdr;
		info.phnum = module->phnum;
		modules_out.push_back(std::move(info));
	}
	return modules_out;
}

RuntimeInstance::RuntimeInstance(std::unique_ptr<Impl> impl)
	: impl_(std::move(impl))
{
}

RuntimeInstance::~RuntimeInstance() = default;

Result<std::unique_ptr<RuntimeInstance> > RuntimeInstance::create(const RuntimeConfig &config)
{
	Input ignored;
	return create(config, ignored);
}

Result<std::unique_ptr<RuntimeInstance> > RuntimeInstance::create(const RuntimeConfig &requested, Input &failed_input)
{
	failed_input = Input::None;
	if (requested.verified_archive_path && !requested.dex_context)
		return Error{ ErrorCode::InvalidArgument, "verified archive requires a DEX context" };
	if (requested.dex_context && !requested.bind_snapshot_path)
		return Error{ ErrorCode::InvalidArgument, "DEX context requires a binding snapshot" };
	if (requested.bind_snapshot_path && (requested.dex_loader_path.empty() || requested.apk_install_context))
		return Error{ ErrorCode::InvalidArgument, "bind snapshot requires a standalone DEX loader" };
	if (requested.initialization && requested.initialization->expired())
	{
		return requested.initialization->timeout();
	}
	auto impl = std::make_unique<Impl>();
	auto &config = impl->config;
	config = requested;

	impl->events = std::make_unique<observer::EventBus>();
	if (config.monitor)
	{
		impl->monitor_image = config.monitor->observe(*impl->events, config.pid, config.parent_pid);
	}
	if (config.record_initial_svc_events)
	{
		impl->initial_svc_listener = impl->events->addSvcListener(
			[state = impl.get()](const observer::SvcEvent &event) {
				try
				{
					auto &blocks = state->initial_svc_events;
					if (blocks.empty() || blocks.back().size() == 128)
					{
						blocks.emplace_back();
					}
					auto &block = blocks.back();
					if (block.size() == block.capacity())
					{
						block.reserve(blocks.size() == 1 ? std::max<size_t>(4, block.size() * 2) : 128);
					}
					block.push_back(event);
				}
				catch (...)
				{
					++state->initial_svc_dropped;
					throw;
				}
			});
	}
	impl->memory.setEventBus(impl->events.get());

	auto backend = UnicornBackend::create(impl->memory);
	if (!backend.ok()) {
		return backend.error();
	}
	impl->backend = std::move(backend).value();
	impl->memory.setMapObserver(impl->backend.get());
	impl->memory.setCodeNotifier(impl->backend.get());

	const uint64_t stack_size = config.stack_size < kGuestPageSize ? kGuestPageSize :
										 alignUp(config.stack_size, kGuestPageSize);
	auto stack = impl->memory.map(stack_size, PermReadWrite, "stack");
	if (!stack.ok()) {
		return stack.error();
	}
	impl->stack_base = stack.value();
	impl->stack_top = stack.value().value() + stack_size - 16;

	auto thunks = ThunkTable::create(impl->memory);
	if (!thunks.ok()) {
		return thunks.error();
	}
	impl->thunks = std::move(thunks).value();

	auto java_world = std::make_unique<jni::JavaWorld>(impl->memory, impl->clock);
	if (auto initialized = java_world->initialize(); !initialized.ok())
	{
		return initialized.error();
	}
	if (auto installed = jni::envs::installAll(*java_world); !installed.ok())
	{
		return installed.error();
	}
	if (config.apk_install_context)
	{
		auto context = jni::envs::installApkContext(*java_world, *config.apk_install_context);
		if (!context.ok())
		{
			return context.error();
		}
		impl->apk_context_object = context.value();
		if (!config.filesystem_roots.empty())
		{
			const auto &source = config.apk_install_context->source_dir;
			const auto root = vfs::canonicalRoot(config.filesystem_roots.front());
			auto apk = vfs::resolveGuestPath(root, std::filesystem::path(source).relative_path().string());
			if (!apk.ok()) return apk.error();
			if (apk.value().directory) return Error{ ErrorCode::InvalidArgument, "APK path is a directory" };
			auto installed = java_world->installDexDeclarations(apk.value().path, [state = impl.get()] {
				state->scheduler->requestStop();
			});
			if (!installed.ok()) return installed.error();
		}
	}
	if (!config.dex_strings.empty() && (config.dex_loader_path.empty() || config.apk_install_context))
		return Error{ ErrorCode::InvalidArgument, "DEX string inputs require a standalone DEX loader" };
	if (!config.dex_loader_path.empty())
	{
		jni::JavaWorld::BootResolver boot;
		if (!config.apk_install_context && !config.filesystem_roots.empty())
		{
			// Resolve only on demand, and never use the writable layer for boot declarations.
			boot = [roots = config.filesystem_roots](std::string_view relative) {
				return readOnlyInput(roots, relative);
			};
		}
		auto installed = java_world->installSupplement(config.dex_loader_path, [state = impl.get()] {
			if (state->scheduler) state->scheduler->requestStop();
		}, std::move(boot), config.apk_install_context.has_value());
		if (!installed.ok()) return installed.error();
		if (config.bind_snapshot_path)
		{
			auto log = readBindSnapshot(*config.bind_snapshot_path);
			if (!log.ok()) return log.error();
			auto bound = java_world->provideBindSnapshot(config.device.process_name, log.value());
			if (!bound.ok()) return bound.error();
			// Match the installed worker's application identity in bionic, the VFS,
			// scheduler and JNI. The host process credentials do not change.
			config.device.uid = bound.value();
			config.device.gid = bound.value();
			if (config.dex_context)
			{
				const auto &[owner, field] = *config.dex_context;
				auto context = java_world->provideDexContext(owner, field);
				if (!context.ok()) return context.error();
			}
		}
		for (const auto &[key, value] : config.dex_strings)
		{
			auto input = java_world->provideDexString(key.first, key.second, value);
			if (!input.ok()) return input.error();
		}
	}
	auto jni_state = jni::JniState::create(impl->memory,
		*impl->thunks,
		impl->events.get(),
		std::move(java_world));
	if (!jni_state.ok())
	{
		return jni_state.error();
	}
	impl->jni = std::move(jni_state).value();

	// One stream feeds getrandom(2), /dev/{u,}random and AT_RANDOM. A seed
	// pins all three, which is what a byte-reproducible replay needs.
	impl->random = config.random_seed.has_value() ?
		std::make_unique<RandomSource>(config.random_seed.value()) :
		std::make_unique<RandomSource>();

	loader::BionicGlobalsConfig globals_config;
	globals_config.pid = config.pid;
	globals_config.uid = config.device.uid;
	globals_config.gid = config.device.gid;
	globals_config.progname = config.device.process_name;
	globals_config.hwcap = config.device.hwcap;
	globals_config.hwcap2 = config.device.hwcap2;
	globals_config.environment = { "ANDROID_ROOT=/system", "ANDROID_DATA=/data" };
	globals_config.random = impl->random.get();
	impl->bionic_globals =
		std::make_unique<loader::BionicGlobals>(impl->memory, std::move(globals_config));
	if (auto initialized = impl->bionic_globals->initialize(); !initialized.ok()) {
		return initialized.error();
	}

	impl->modules = std::make_unique<loader::ModuleLoader>(impl->memory,
		*impl->thunks,
		impl->events.get(),
		config.library_search_paths,
		config.filesystem_roots, config.apk_libraries, config.filesystem_write_root);
	impl->modules->setInitialization(config.initialization);
	impl->modules->setBionicGlobals(impl->bionic_globals.get());
	impl->modules->setDlService(impl.get());

	// bionic's tlsdesc_resolver_dynamic is linker code; the virtual linker
	// implements it as a host thunk so a dynamic TLSDESC can fall back to the
	// real libc __tls_get_addr without emitting resolver assembly.
	auto dynamic_tlsdesc = impl->thunks->add("tlsdesc-dynamic",
		[state = impl.get()](HostCallArgs &args) { return state->resolveDynamicTls(args); }, ThunkSource::Runtime);
	if (!dynamic_tlsdesc.ok())
	{
		return dynamic_tlsdesc.error();
	}
	impl->modules->setDynamicTlsDescResolver(dynamic_tlsdesc.value());

	// Properties are data files under /dev/__properties__; bionic's own
	// preinit reads them when the module graph loads, so no guest entry point
	// has to be called here. The identity entries come from the same profile
	// that feeds uname(2), getuid(2) and /proc synthesis.
	auto property_table = props::PropertyTable::forDevice(config.device);
	if (!config.property_file.empty())
	{
		// Keep explicit inputs distinct from device profile defaults, while
		// using the same parsed property bytes for JNI and bionic.
		props::PropertyTable input;
		auto applied = input.applyFile(config.property_file);
		if (!applied.ok())
		{
			failed_input = Input::PropertyFile;
			return applied.error();
		}
		for (const auto &[key, value] : input.entries()) property_table.set(key, value);
		if (!config.dex_loader_path.empty() && !config.apk_install_context)
		{
			auto &world = impl->jni->world();
			jni::envs::installBuildProperties(world, input);
			const auto &entries = property_table.entries();
			world.provideProcessData({ entries.begin(), entries.end() }, config.device.uid);
		}
	}
	auto property_files = props::PropertyFiles::build(property_table);
	if (!property_files.ok())
	{
		return property_files.error();
	}
	impl->properties = std::move(property_files).value();
	impl->dev = std::make_unique<vfs::DevFileSystem>(*impl->random);

	vfs::VfsConfig vfs_config;
	vfs_config.pid = config.pid;
	vfs_config.tid = config.tid;
	vfs_config.parent_pid = config.parent_pid;
	vfs_config.initial_stack_pointer = impl->stack_top;
	vfs_config.main_stack_size = stack_size;
	vfs_config.tracer_pid = [state = impl.get()] { return state->tracer_pid.load(); };
	vfs_config.trace_stopped = [state = impl.get()] { return state->ptrace_stopped.load(); };
	vfs_config.progname = config.device.process_name;
	vfs_config.host_roots = config.filesystem_roots;
	vfs_config.mmap_immutable_roots = config.mmap_immutable_roots;
	vfs_config.write_root = config.filesystem_write_root;
	vfs_config.uid = config.device.uid;
	vfs_config.gid = config.device.gid;
	// The profile is read for as long as the instance lives (the /proc
	// generators, statfs), from the copy the instance keeps: the caller's
	// config is a temporary or a local of the function that made the instance,
	// and is gone by the time the guest reads /proc/self/status.
	vfs_config.device = &impl->config.device;
	vfs_config.synthetic_mounts = {
		{ "/dev", impl->dev.get() },
		{ "/dev/__properties__", impl->properties.get() },
	};
	// Injected wall time also stamps file metadata, so a replay sees the same
	// stat(2) results.
	vfs_config.clock = &impl->clock;
	impl->files =
		std::make_unique<vfs::VirtualFileSystem>(impl->memory, std::move(vfs_config));
	if (config.verified_archive_path)
	{
		auto &world = impl->jni->world();
		auto source = world.boundArchivePath();
		if (!source.starts_with('/')) return Error{ ErrorCode::InvalidArgument, "missing bound APK path" };
		auto apk = readOnlyInput(config.filesystem_roots, source.substr(1));
		if (!apk.ok()) return apk.error();
		if (apk.value().empty()) return Error{ ErrorCode::NotFound, "bound base APK missing from read-only roots" };
		// Check the actual guest view too. A writable overlay can shadow a valid lower archive.
		auto visible = impl->files->resolveHostExecutable(source);
		if (!visible.ok()) return visible.error();
		if (visible.value() != apk.value())
			return Error{ ErrorCode::InvalidArgument, "guest APK shadows the verified read-only input" };
		auto provided = world.provideVerifiedArchive(*config.verified_archive_path, apk.value(), config.dex_loader_path);
		if (!provided.ok()) return provided.error();
	}
	impl->modules->setHostPathIdentityResolver([files = impl->files.get()](std::string_view path) {
		return files->guestPathForHostExecutable(path);
	});
	if (!config.linker_config.empty())
	{
		loader::LinkerConfigOptions options;
		options.sdk_version = DUCKEMU_ANDROID_API;
		const auto &properties = property_table.entries();
		auto vndk = properties.find("ro.vndk.version");
		options.vndk_version = vndk == properties.end() ? std::string_view{} : std::string_view(vndk->second);
		options.read_version_file = [files = impl->files.get()](std::string_view path) -> Result<std::string> {
			auto fd = files->open(-100, path, 0);
			if (!fd.ok()) return fd.error();
			auto file = files->describe(fd.value());
			auto closed = files->close(fd.value());
			if (!file.ok()) return file.error();
			if (!closed.ok()) return closed.error();
			// An SDK version is a decimal integer, bound the guest metadata read.
			std::array<char, kGuestPageSize + 1> buffer;
			size_t used = 0;
			while (used < buffer.size())
			{
				auto read = file.value()->readAt(used, buffer.data() + used, buffer.size() - used);
				if (!read.ok()) return read.error();
				if (!read.value()) return std::string(buffer.data(), used);
				used += read.value();
			}
			return Error{ ErrorCode::InvalidArgument, "Android linker version file exceeds one page" };
		};
		auto linker_config = loader::readLinkerConfig(config.linker_config,
			config.device.executable_path, std::move(options));
		if (!linker_config.ok())
		{
			failed_input = Input::LinkerConfig;
			return linker_config.error();
		}
		impl->modules->setLinkerConfig(std::move(linker_config).value(),
			[files = impl->files.get()](std::string_view path, std::string *canonical_path) {
				return files->resolveHostExecutable(path, canonical_path);
			});
	}
	impl->files->setAuxvProvider([globals = impl->bionic_globals.get()] {
		return Result<std::pair<GuestVA, uint64_t> >(
			std::make_pair(globals->auxvAddress(), globals->auxvSize()));
	});
	impl->files->setRegionNameResolver([registry = &impl->modules->registry()](GuestVA base, std::string_view name) {
		constexpr std::string_view prefix = "module:";
		if (name.rfind(prefix, 0) == 0)
		{
			const loader::Module *module = registry->findContaining(base.value());
			if (module != nullptr && module->soname == name.substr(prefix.size()))
			{
				return std::string(module->guestDisplayPath());
			}
		}
		return std::string(name);
	});

	impl->tls = std::make_unique<tls::TlsManager>(impl->memory);
	auto tls_instance = impl->tls->create(config.tid, config.pid, impl->stack_top);
	if (!tls_instance.ok()) {
		return tls_instance.error();
	}

	tls::TlsManager *tls_manager = impl->tls.get();
	impl->modules->setTlsTemplateSink(
		[tls_manager](int64_t tls_offset, const void *data, uint64_t size, uint64_t memsz) {
			return tls_manager->materialize(tls_offset, data, size, memsz);
		});

	auto trap = impl->memory.map(kGuestPageSize, PermRead | PermExec, "return-trap");
	if (!trap.ok()) {
		return trap.error();
	}
	impl->return_trap = trap.value();
	if (auto written = impl->memory.write(impl->return_trap, kTrapPage, sizeof(kTrapPage));
		!written.ok()) {
		return written.error();
	}

	threads::SchedulerConfig scheduler_config;
	scheduler_config.pid = config.pid;
	scheduler_config.tid = config.tid;
	scheduler_config.parent_pid = config.parent_pid;
	scheduler_config.process_group_id = config.process_group_id;
	scheduler_config.stack_top = impl->stack_top;
	scheduler_config.return_trap = impl->return_trap;
	scheduler_config.main_tls_tp = impl->tls->threadPointer();
	scheduler_config.default_timeout_us = config.default_timeout_us;
	scheduler_config.initialization = config.initialization;
	scheduler_config.record_memory_access = config.record_memory_access;
	scheduler_config.diagnostic_capacity = config.diagnostic_capacity;
	scheduler_config.vfs = impl->files.get();
	scheduler_config.clock = &impl->clock;
	scheduler_config.device = &impl->config.device;
	scheduler_config.random = impl->random.get();
	if (config.monitor)
	{
		scheduler_config.monitor = config.monitor.get();
		scheduler_config.monitor_image = impl->monitor_image;
		scheduler_config.group_stop = [monitor = config.monitor, image = impl->monitor_image,
			pid = config.pid](int32_t code, uint32_t signal) {
			monitor->record(image, pid, 0, "process", "group_stop", signal ? "signaled" : "exited",
				signal ? static_cast<int64_t>(signal) : code);
		};
	}
	// Thread-scoped JNI state (local references, JNIEnv slot) is released when
	// the scheduler reaps the guest thread. The scheduler is destroyed before
	// the JNI layer, so the raw pointer stays valid for every hook call.
	jni::JniState *jni_for_threads = impl->jni.get();
	scheduler_config.thread_exit = [jni_for_threads](uint64_t thread_key) {
		jni_for_threads->releaseThread(thread_key);
	};

	impl->scheduler = std::make_unique<threads::ThreadScheduler>(
		impl->memory, *impl->backend, *impl->thunks, *impl->events, scheduler_config);
	if (auto started = impl->scheduler->start(); !started.ok()) {
		return started.error();
	}
	impl->files->setThreadInfoProvider([scheduler = impl->scheduler.get()] {
		return scheduler->procThreadInfo();
	});

	if (!config.trace_path.empty()) {
		auto trace = observer::SvcTraceFile::open(config.trace_path, config.trace_status);
		if (!trace.ok()) {
			return trace.error();
		}
		impl->trace = std::shared_ptr<observer::SvcTraceFile>(std::move(trace).value());
		impl->events->addSvcListener([writer = impl->trace](const observer::SvcEvent &event) {
			writer->write(event);
		});
	}

	impl->state = Impl::State::Ready;
	auto instance = std::unique_ptr<RuntimeInstance>(new RuntimeInstance(std::move(impl)));
	instance->impl_->process_manager = std::make_unique<process::ProcessManager>(*instance);
	instance->impl_->scheduler->setProcessManager(instance->impl_->process_manager.get());
	if (config.initialization && config.initialization->expired())
	{
		config.initialization->beginCleanup(true);
		return config.initialization->timeout();
	}
	return instance;
}

Result<GuestVA> RuntimeInstance::mapMemory(uint64_t size, uint32_t perms, std::string_view name)
{
	// Host API vs. guest execution: the backend must not touch an engine while
	// it is running. Recursive, so a listener on the emulating thread re-enters.
	auto execution = impl_->scheduler->lockExecution();
	return impl_->memory.map(size, perms, name);
}

Result<GuestVA> RuntimeInstance::mapMemoryAt(GuestVA address, uint64_t size, uint32_t perms, std::string_view name)
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->memory.mapFixed(address, size, perms, name, false);
}

Result<void> RuntimeInstance::writeMemory(GuestVA address, const void *data, uint64_t size)
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->memory.write(address, data, size);
}

Result<void> RuntimeInstance::readMemory(GuestVA address, void *data, uint64_t size) const
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->memory.read(address, data, size);
}

Result<MemoryUsage> RuntimeInstance::memoryUsage() const
{
	auto execution = impl_->scheduler->lockExecution();
	auto usage = impl_->memory.memoryUsage();
	if (usage.ok())
	{
		usage.value().engine_count = impl_->backend->engineCount();
	}
	return usage;
}

uint32_t RuntimeInstance::permissionsAt(GuestVA address) const
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->memory.permissionsAt(address);
}

Result<void> RuntimeInstance::installJavaEnvironment(JavaEnvironmentInstaller installer)
{
	if (impl_->state != Impl::State::Ready)
	{
		return Error{ ErrorCode::InvalidArgument, "RuntimeInstance is not ready to install environments" };
	}
	if (installer == nullptr)
	{
		return Error{ ErrorCode::InvalidArgument, "null Java environment installer" };
	}
	// Declarations allocate guest metadata; serialize with any running guest.
	auto execution = impl_->scheduler->lockExecution();
	// JNI_OnLoad runs inside loadLibrary, so every declaration must be in place
	// before the first module load. Refusing afterwards is deliberate: a late
	// install would look successful while the target already failed FindClass.
	if (impl_->modules->moduleCount() != 0)
	{
		return Error{ ErrorCode::InvalidArgument,
			"install Java environments before loading any module" };
	}
	impl_->custom_java_world = true;
	return installer(impl_->jni->world());
}

Result<void> RuntimeInstance::installManagedCode(std::shared_ptr<jni::ManagedCodeBackend> backend)
{
	auto execution = impl_->scheduler->lockExecution();
	if (impl_->state != Impl::State::Ready || impl_->modules->moduleCount() != 0)
	{
		return Error{ ErrorCode::InvalidArgument, "install the ART backend before loading any module" };
	}
	return impl_->jni->world().installManagedCode(std::move(backend), [scheduler = impl_->scheduler.get()] {
		scheduler->requestStop();
	});
}

std::optional<Error> RuntimeInstance::takeManagedCodeError()
{
	auto error = impl_->jni->world().takeManagedCodeError();
	if (error.has_value())
	{
		impl_->state = Impl::State::Faulted;
	}
	return error;
}

Result<RuntimeInstance::ProcessClone> RuntimeInstance::createProcessClone(threads::RuntimeThread &caller, uint32_t pid, std::string trace_path)
{
	// Hold one coherent caller context, module state and address space while
	// peer guest threads are paused. SVC callers already own this recursive lock.
	auto execution = impl_->scheduler->lockExecution();
	if (impl_->custom_java_world)
	{
		return Error{ ErrorCode::Unsupported, "fork after a custom Java environment installation" };
	}
	auto context = impl_->scheduler->saveThreadContext(caller);
	if (!context.ok())
	{
		return context.error();
	}
	auto thread_pointer = caller.engine->readRegister(UC_ARM64_REG_TPIDR_EL0);
	if (!thread_pointer.ok())
	{
		return thread_pointer.error();
	}
	if (thread_pointer.value() != impl_->tls->threadPointer().value() &&
		!impl_->modules->staticTlsFinalized())
	{
		return Error{ ErrorCode::Unsupported, "fork from alternate TLS before static TLS finalization" };
	}
	RuntimeConfig config = impl_->config;
	config.pid = pid;
	config.tid = pid;
	config.parent_pid = impl_->config.pid;
	config.process_group_id = impl_->config.process_group_id == 0 ? impl_->config.pid : impl_->config.process_group_id;
	config.record_initial_svc_events = false;
	config.trace_path = std::move(trace_path);
	auto child = create(config);
	if (!child.ok())
	{
		return child.error();
	}
	std::unique_ptr<RuntimeInstance> instance = std::move(child).value();
	if (auto supported = instance->impl_->jni->inheritForkState(*impl_->jni); !supported.ok())
	{
		return supported.error();
	}
	// These bootstrap addresses are stored in the new scheduler as well as
	// Impl. Module mappings need not match a fresh allocation layout.
	if (instance->impl_->stack_base != impl_->stack_base || instance->impl_->stack_top != impl_->stack_top ||
		instance->impl_->return_trap != impl_->return_trap ||
		instance->impl_->tls->threadPointer() != impl_->tls->threadPointer())
	{
		return Error{ ErrorCode::Unsupported, "fork scheduler bootstrap addresses differ" };
	}
	if (auto inherited = instance->impl_->modules->inheritRuntimeStateFrom(*impl_->modules); !inherited.ok())
	{
		return inherited.error();
	}
	instance->impl_->bionic_globals->copyRuntimeStateFrom(*impl_->bionic_globals);
	instance->impl_->tls->copyRuntimeStateFrom(*impl_->tls);
	instance->impl_->clock = impl_->clock;
	instance->impl_->random->copyRuntimeStateFrom(*impl_->random);
	instance->impl_->apk_context_object = impl_->apk_context_object;
	instance->impl_->constructor_args = impl_->constructor_args;
	instance->impl_->stack_base = impl_->stack_base;
	instance->impl_->stack_top = impl_->stack_top;
	instance->impl_->return_trap = impl_->return_trap;
	instance->impl_->ifunc_arg = impl_->ifunc_arg;
	instance->impl_->tls_index_scratch = impl_->tls_index_scratch;
	instance->impl_->cfi_shadow = impl_->cfi_shadow;
	instance->impl_->cfi_module_count = impl_->cfi_module_count;
	instance->impl_->cfi_initialized = impl_->cfi_initialized;
	instance->impl_->main_program_opens = impl_->main_program_opens;
	instance->impl_->files->copyProcessStateFrom(*impl_->files);
	instance->impl_->process_manager->inheritForkState(*impl_->process_manager);
	if (auto restored = instance->impl_->memory.copyFrom(impl_->memory, RuntimeMemory::CopyMode::Fork);
		!restored.ok())
	{
		return restored.error();
	}
	// Detaching dynamic file generators is a commit step, after fallible memory copy.
	instance->impl_->files->inheritDescriptors(*impl_->files, false);
	// Linux preserves TLS bytes on raw clone. CLONE_CHILD_SETTID writes its
	// explicit address, and Bionic fork repairs its own pthread caches.
	instance->impl_->scheduler->inheritMainSignals(caller);
	instance->impl_->scheduler->inheritMainPriority(caller);
	instance->impl_->scheduler->setMainComm(caller.comm.data());
	auto shared_context = std::make_shared<process::Context>(std::move(context).value());
	return ProcessClone{ std::move(instance), std::move(shared_context) };
}

Result<RuntimeInstance::CallResult> RuntimeInstance::resumeProcessClone(
	const std::shared_ptr<process::Context> &context)
{
	return executeFunction({}, {}, {}, context);
}

Result<GuestVA> RuntimeInstance::prepareInitialStack(const loader::Module &module,
	const std::vector<std::string> &arguments, const std::vector<std::string> &environment)
{
	if (module.entry_point == 0 || module.phdr.value() == 0 || module.phnum == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "module has no PIE entry and program headers" };
	}
	const loader::BionicGlobals &globals = *impl_->bionic_globals;
	if (globals.auxvAddress().value() == 0 || globals.auxvSize() == 0 || globals.auxvSize() % 16 != 0)
	{
		return Error{ ErrorCode::Internal, "invalid initial auxiliary vector" };
	}
	std::vector<uint64_t> auxv(globals.auxvSize() / sizeof(uint64_t));
	if (auto read = impl_->memory.read(globals.auxvAddress(), auxv.data(), globals.auxvSize()); !read.ok())
	{
		return read.error();
	}

	const uint64_t stack_capacity = impl_->stack_top - impl_->stack_base.value();
	if (arguments.size() > stack_capacity / 16 || environment.size() > stack_capacity / 16)
	{
		return Error{ ErrorCode::OutOfMemory, "process arguments exceed the initial stack" };
	}
	const uint64_t word_count = 3 + arguments.size() + environment.size() + auxv.size();
	if (word_count > stack_capacity / sizeof(uint64_t))
	{
		return Error{ ErrorCode::OutOfMemory, "process argument table exceeds the initial stack" };
	}
	const uint64_t table_size = word_count * sizeof(uint64_t);
	uint64_t string_size = 0;
	std::vector<std::string> strings = arguments;
	strings.insert(strings.end(), environment.begin(), environment.end());
	// Linux stores a separate AT_EXECFN string outside argv and envp.
	strings.push_back(impl_->exec_filename.empty() ? arguments.front() : impl_->exec_filename);
	for (const std::string &word : strings)
	{
		if (word.size() >= stack_capacity || string_size > stack_capacity - word.size() - 1)
		{
			return Error{ ErrorCode::OutOfMemory, "process argument strings exceed the initial stack" };
		}
		string_size += word.size() + 1;
	}
	if (table_size > stack_capacity || string_size > stack_capacity - table_size)
	{
		return Error{ ErrorCode::OutOfMemory, "initial process stack is too large" };
	}
	const uint64_t reserved = (table_size + string_size + 15) & ~uint64_t{ 15 };
	const uint64_t initial_sp = impl_->stack_top - reserved;

	std::vector<uint64_t> addresses;
	addresses.reserve(strings.size());
	uint64_t cursor = initial_sp + table_size;
	for (const std::string &word : strings)
	{
		addresses.push_back(cursor);
		cursor += word.size() + 1;
	}
	for (size_t i = 0; i < auxv.size(); i += 2)
	{
		switch (auxv[i])
		{
		case 3:
			auxv[i + 1] = module.phdr.value();
			break;
		case 5:
			auxv[i + 1] = module.phnum;
			break;
		case 9:
			auxv[i + 1] = module.entry_point;
			break;
		case 31:
			auxv[i + 1] = addresses.back();
			break;
		default:
			break;
		}
	}

	std::vector<uint64_t> words;
	words.reserve(word_count);
	words.push_back(arguments.size());
	words.insert(words.end(), addresses.begin(), addresses.begin() + arguments.size());
	words.push_back(0);
	const uint64_t environment_index = words.size();
	words.insert(words.end(), addresses.begin() + arguments.size(), addresses.end() - 1);
	words.push_back(0);
	const uint64_t auxv_index = words.size();
	words.insert(words.end(), auxv.begin(), auxv.end());

	std::vector<uint8_t> payload(reserved, 0);
	std::memcpy(payload.data(), words.data(), table_size);
	cursor = table_size;
	for (const std::string &word : strings)
	{
		std::memcpy(payload.data() + cursor, word.data(), word.size());
		cursor += word.size() + 1;
	}
	const GuestVA initial = GuestVA{ initial_sp };
	if (auto written = impl_->memory.write(initial, payload.data(), payload.size()); !written.ok())
	{
		return written.error();
	}
	if (auto published = impl_->bionic_globals->setInitialStack(GuestVA{ addresses[0] },
		GuestVA{ initial_sp + environment_index * sizeof(uint64_t) },
		GuestVA{ initial_sp + auxv_index * sizeof(uint64_t) }, auxv.size() * sizeof(uint64_t));
		!published.ok())
	{
		return published.error();
	}
	impl_->constructor_args = { arguments.size(), initial_sp + sizeof(uint64_t),
		initial_sp + environment_index * sizeof(uint64_t) };
	impl_->scheduler->setInitialStackTop(initial);
	impl_->files->setInitialStackPointer(initial);
	if (auto updated = impl_->tls->setStackTop(initial_sp); !updated.ok())
	{
		return updated.error();
	}
	return initial;
}

Result<RuntimeInstance::CallResult> RuntimeInstance::startExecutable(std::string_view path,
	const std::vector<std::string> &arguments, std::optional<std::vector<std::string> > environment,
	std::function<void()> before_entry)
{
	if (auto error = impl_->executionReadinessError())
	{
		return *error;
	}
	if (arguments.empty())
	{
		return Error{ ErrorCode::InvalidArgument, "an executable requires an argv[0] entry" };
	}
	if (impl_->modules->moduleCount() != 0)
	{
		return Error{ ErrorCode::InvalidArgument, "startExecutable requires a fresh instance" };
	}
	GuestVA initial_stack;
	GuestVA entry;
	auto loaded = loadModule(path, [this, &arguments, &environment, &initial_stack, &entry](uint64_t handle) -> Result<void> {
		const loader::Module *module = impl_->modules->registry().findByHandle(handle);
		if (module == nullptr)
		{
			return Error{ ErrorCode::NotFound, "executable module handle not found" };
		}
		auto stack = prepareInitialStack(*module, arguments,
			environment.has_value() ? *environment : impl_->bionic_globals->environment());
		if (!stack.ok())
		{
			return stack.error();
		}
		initial_stack = stack.value();
		entry = GuestVA{ module->entry_point };
		return {};
	});
	if (!loaded.ok())
	{
		return loaded.error();
	}
	if (before_entry)
	{
		before_entry();
	}
	return executeFunction(entry, {}, initial_stack);
}

Result<uint64_t> RuntimeInstance::loadLibrary(std::string_view path)
{
	auto loaded = loadLibraryWithInfo(path);
	if (!loaded.ok())
	{
		return loaded.error();
	}
	return loaded.value().handle;
}

Result<RuntimeInstance::LibraryLoadInfo> RuntimeInstance::loadLibraryWithInfo(std::string_view path)
{
	return loadModule(path, {});
}

Result<RuntimeInstance::LibraryLoadInfo> RuntimeInstance::loadLibraryWithInfo(std::string_view path,
	LibraryLoadProgress &progress)
{
	progress = {};
	return loadModule(path, {}, &progress);
}

Result<RuntimeInstance::LibraryLoadInfo> RuntimeInstance::loadLibraryWithTrace(std::string_view path,
	const observer::ModuleInsnTrace &trace)
{
	if (trace.directory.empty() || trace.offset % 4 || trace.size % 4 ||
		(!trace.size && trace.offset))
		return Error{ ErrorCode::InvalidArgument, "invalid module instruction trace options" };

	bool started = false;
	auto loaded = loadModule(path, [&](uint64_t handle) -> Result<void> {
		auto range = moduleRange(handle);
		if (!range.ok()) return range.error();
		const auto [base, span] = range.value();
		if (trace.offset >= span || trace.size > span - trace.offset ||
			base.value() > UINT64_MAX - trace.offset)
			return Error{ ErrorCode::InvalidArgument, "instruction trace range exceeds target module" };
		observer::InsnTraceOptions options;
		options.begin = base + trace.offset;
		options.size = trace.size ? trace.size : span;
		options.directory = trace.directory;
		options.max_instructions = trace.limit;
		options.gzip = trace.gzip;
		options.exclusive_files = true;
		// loadModule owns the scheduler execution lock here. startInsnTrace()
		// on RuntimeInstance would acquire the same lock a second time.
		auto result = impl_->backend->startInsnTrace(options, impl_->memory,
			impl_->modules->registry(), impl_->thunks.get());
		started = result.ok();
		return result;
	});
	if (started)
	{
		auto execution = impl_->scheduler->lockExecution();
		if (!impl_->backend->stopInsnTrace())
		{
			std::string message = "instruction trace output incomplete";
			if (!loaded.ok()) message += ": " + loaded.error().message;
			return Error{ ErrorCode::Internal, std::move(message) };
		}
	}
	return loaded;
}

Result<RuntimeInstance::LibraryLoadInfo> RuntimeInstance::loadModule(std::string_view path,
	const ModuleLoadHook &before_initializers, LibraryLoadProgress *progress)
{
	std::unique_lock entry(impl_->jni_entry, std::try_to_lock);
	if (!entry.owns_lock())
	{
		return Error{ ErrorCode::InvalidArgument, "a call is already in progress" };
	}
	if (auto error = impl_->executionReadinessError())
	{
		return *error;
	}

	const auto &init = impl_->config.initialization;
	const bool preparing = init && init->active();
	const auto phase = preparing ? init->phase() : std::string{};
	if (preparing && init->expired())
	{
		return init->timeout();
	}
	uint64_t handle = 0;
	// After mapping has committed, initialization errors are terminal.
	// Retain the original host error even when the instance is unusable.
	auto aborted = [this](Error error) {
		impl_->state = Impl::State::Faulted;
		return error;
	};
	std::vector<loader::Initializer> initializers;
	std::vector<loader::IfuncFixup> ifunc_fixups;
	{
		// Mapping and relocation must not race a running engine; constructors
		// must not run while this thread holds the execution lock (the main
		// guest thread needs it to make progress), so the lock is released
		// before the initializer loop below.
		auto execution = impl_->scheduler->lockExecution();
		if (auto error = impl_->executionReadinessError())
		{
			return *error;
		}
		if (preparing) init->enter(phase + ".dependencies");
		auto loaded = impl_->modules->load(path);

		if (!loaded.ok())
		{
			// The loader has unwound this graph. Never run pending callbacks
			// on the failed facade path.
			(void)impl_->modules->takeInitializers();
			(void)impl_->modules->takeIfuncFixups();
			if (preparing && init->expired()) return init->timeout();
			return loaded.error();
		}
		handle = loaded.value();
		initializers = impl_->modules->takeInitializers();
		ifunc_fixups = impl_->modules->takeIfuncFixups();
		if (preparing && init->expired()) return aborted(init->timeout());
		if (preparing) init->enter(phase + ".relocation");
		if (!ifunc_fixups.empty())
		{
			if (auto ensured = impl_->ensureIfuncArg(); !ensured.ok())
			{
				return aborted(ensured.error());
			}
		}
	}

	// Commit each result before the next resolver sees the image. Both
	// actions run on the guest thread under the same execution lock.
	if (!ifunc_fixups.empty())
	{
		const auto &monitor = impl_->config.monitor;
		size_t committed = 0;
		size_t verified = 0;
		auto record = [&](const char *status) {
			if (monitor) monitor->record(impl_->monitor_image, impl_->config.pid, impl_->config.tid,
				"loader", "ifunc", status, committed, ifunc_fixups.size());
		};
		auto commit = [&](uint64_t result) -> Result<std::optional<GuestVA>> {
			if (impl_->scheduler->stopping())
				return Error{ ErrorCode::InvalidArgument, "the instance is stopping" };
			const auto &fixup = ifunc_fixups[committed];
			const uint64_t value = result + fixup.addend;
			impl_->modules->retainIfuncProvider(fixup, GuestVA{ result });
			auto written = impl_->memory.write(fixup.place, &value, sizeof(value));
			if (!written.ok()) return written.error();
			if (monitor)
			{
				uint64_t stored = 0;
				if (impl_->memory.read(fixup.place, &stored, sizeof(stored)).ok() && stored == value)
					++verified;
			}
			if (++committed == ifunc_fixups.size()) return std::optional<GuestVA>{};
			return std::optional<GuestVA>{ ifunc_fixups[committed].resolver };
		};

		Arm64Call frame;
		frame.x = { kIfuncHwcap, impl_->ifunc_arg.value() };
		record("started");
		auto call = impl_->scheduler->callFrame(ifunc_fixups.front().resolver, frame, {}, nullptr, commit);
		if (monitor && committed != 0)
			monitor->record(impl_->monitor_image, impl_->config.pid, impl_->config.tid, "loader",
				"ifunc_readback", verified == ifunc_fixups.size() ? "matched" : "incomplete", verified, committed);
		if (auto error = impl_->synchronizeExecutionError(call.ok() ? nullptr : &call.error()))
		{
			record("failed");
			return *error;
		}
		if (!call.ok())
		{
			record(impl_->scheduler->stopping() ? "stopped" : "failed");
			return aborted(call.error());
		}
		if (call.value().exit_code.has_value())
		{
			record("exited");
			return aborted(Error{ ErrorCode::Unsupported, "an IFUNC resolver called exit_group" });
		}
		record("completed");
	}

	// Updating the CFI shadow may change the VMA table while another
	// image is mirroring a file write. Guest calls acquire their own turn.
	auto layout = impl_->scheduler->lockExecution();
	auto updated = impl_->updateCfiShadow(
		[&](GuestVA function, const std::array<uint64_t, 8> &args) -> Result<int64_t>
		{
			layout.unlock();
			auto called = impl_->scheduler->callFunction(function, args);
			layout.lock();
			if (auto error = impl_->synchronizeExecutionError(called.ok() ? nullptr : &called.error()))
			{
				return *error;
			}
			if (!called.ok())
			{
				return called.error();
			}
			return called.value().return_value;
		});
	if (!updated.ok())
	{
		return aborted(updated.error());
	}

	// The layout is published once the startup graph is complete and closed:
	// linker_finalize_static_tls() makes every later dlopen module dynamic,
	// and a module that joined before then has its place in the static block.
	impl_->finalizeStaticTlsIfReady();
	impl_->bionic_globals->setStaticTlsLayout(impl_->modules->tlsLayout().paddedSize(),
		impl_->modules->tlsLayout().alignment(),
		impl_->tls->tcbOffset(),
		impl_->tls->bionicTlsOffset());

	if (before_initializers)
	{
		if (auto prepared = before_initializers(handle); !prepared.ok())
		{
			return aborted(prepared.error());
		}
	}

	layout.unlock();
	if (!impl_->config.run_module_initializers)
	{
		return LibraryLoadInfo{ handle, std::nullopt };
	}
	if (progress)
	{
		progress->constructors_planned = std::count_if(initializers.begin(), initializers.end(),
			[handle](const auto &initializer) { return initializer.handle == handle; });
	}
	if (preparing) init->enter(phase + ".constructor");
	for (const loader::Initializer &initializer : initializers)
	{
		auto call = impl_->scheduler->callFunction(initializer.function, impl_->constructor_args);
		if (auto error = impl_->synchronizeExecutionError(call.ok() ? nullptr : &call.error()))
		{
			return *error;
		}
		if (auto error = takeManagedCodeError())
		{
			return aborted(std::move(*error));
		}
		if (!call.ok())
		{
			return aborted(call.error());
		}
		if (call.value().exit_code.has_value())
		{
			return aborted(Error{ ErrorCode::Unsupported, call.value().terminationDescription() + " during a module constructor" });
		}
		if (progress && initializer.handle == handle) ++progress->constructors_completed;
	}

	// JNI_OnLoad, when exported by the module being loaded, runs after its
	// constructors and before loadLibrary returns (the System.loadLibrary
	// analogue). Dependencies are not asked: dlopen only calls the entry point
	// of the library that was opened.
	std::optional<GuestVA> jni_on_load;
	{
		auto execution = impl_->scheduler->lockExecution();
		auto found = impl_->modules->lookup(handle, "JNI_OnLoad");
		if (found.ok())
		{
			jni_on_load = found.value();
		}
	}
	if (jni_on_load.has_value())
	{
		if (preparing) init->enter(phase + ".JNI_OnLoad");
		if (progress) progress->on_load = LibraryLoadProgress::OnLoad::Requested;
		auto call = impl_->jni->callOnLoad(*impl_->scheduler, jni_on_load.value());
		if (auto error = impl_->synchronizeExecutionError(call.ok() ? nullptr : &call.error()))
		{
			return *error;
		}
		if (auto error = takeManagedCodeError())
		{
			return std::move(*error);
		}
		if (!call.ok())
		{
			return call.error();
		}
		if (call.value().exit_code.has_value())
		{
			return Error{ ErrorCode::Unsupported, call.value().terminationDescription() + " during JNI_OnLoad" };
		}
		const int32_t version = static_cast<int32_t>(call.value().return_value);
		if (progress)
		{
			progress->on_load = LibraryLoadProgress::OnLoad::Returned;
			progress->on_load_result = version;
		}
		if (version == jni::kJniErr)
		{
			return Error{ ErrorCode::Unsupported, "JNI_OnLoad returned -1 (JNI_ERR)" };
		}
		// Android accepts these JNI_OnLoad versions. GetEnv has a separate
		// compatibility contract and also accepts JNI 1.1.
		if (version != jni::kJniVersion1_2 && version != jni::kJniVersion1_4 &&
			version != jni::kJniVersion1_6)
		{
			return Error{ ErrorCode::Unsupported,
				"JNI_OnLoad returned " + std::to_string(version) + " (unsupported JNI version)" };
		}
		return LibraryLoadInfo{ handle, version };
	}
	if (progress) progress->on_load = LibraryLoadProgress::OnLoad::NotFound;
	return LibraryLoadInfo{ handle, std::nullopt };
}

Result<GuestVA> RuntimeInstance::lookupSymbol(uint64_t handle, std::string_view name) const
{
	// Resolving a virtual symbol materializes a thunk (writes guest memory), so
	// this needs the same guard as every other host API.
	auto execution = impl_->scheduler->lockExecution();
	return impl_->modules->lookup(handle, name);
}

Result<GuestVA> RuntimeInstance::moduleEntryPoint(uint64_t handle) const
{
	const loader::Module *module = impl_->modules->registry().findByHandle(handle);
	if (module == nullptr)
	{
		return Error{ ErrorCode::NotFound, "module handle not found" };
	}
	return GuestVA{ module->entry_point };
}

vfs::VirtualFileSystem &RuntimeInstance::vfs()
{
	return *impl_->files;
}

std::vector<RuntimeInstance::ProcessInfo> RuntimeInstance::processes() const
{
	return impl_->process_manager->snapshot();
}

Result<RuntimeInstance::ModuleRange> RuntimeInstance::moduleRange(uint64_t handle) const
{
	const loader::Module *module = impl_->modules->registry().findByHandle(handle);
	if (module == nullptr)
	{
		return Error{ ErrorCode::NotFound, "unknown module handle" };
	}
	if (module->is_virtual || module->span == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "module has no address range" };
	}
	return ModuleRange{ GuestVA{ module->base }, module->span };
}

Result<GuestVA> RuntimeInstance::lookupSymbol(std::string_view name) const
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->modules->lookupGlobal(name);
}

Result<GuestVA> RuntimeInstance::registerHostFunction(std::string_view name, HostStub stub)
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->thunks->add(name, std::move(stub));
}

Result<RuntimeInstance::CallResult> RuntimeInstance::callFunction(GuestVA entry, const std::array<uint64_t, 8> &args)
{
	return executeFunction(entry, args, {});
}

Result<RuntimeInstance::CallResult> RuntimeInstance::executeFunction(GuestVA entry,
	const std::array<uint64_t, 8> &args, GuestVA stack_pointer,
	std::shared_ptr<process::Context> resume_context)
{
	if (auto error = impl_->executionReadinessError())
	{
		return *error;
	}

	auto call = impl_->scheduler->callFunction(entry, args, stack_pointer,
		resume_context != nullptr ? std::static_pointer_cast<UnicornEngine::SavedContext>(resume_context->get()) : nullptr);
	if (auto error = impl_->synchronizeExecutionError(call.ok() ? nullptr : &call.error()))
	{
		return *error;
	}
	if (auto error = takeManagedCodeError()) {
		return std::move(*error);
	}
	if (!call.ok()) {
		return call.error();
	}

	CallResult result;
	result.return_value = call.value().return_value;
	result.exit_code = call.value().exit_code;
	result.termination_signal = call.value().termination_signal;
	result.guest_signal_source = call.value().guest_signal_source;
	return result;
}

std::optional<ExecutionFault> RuntimeInstance::executionFault() const
{
	return impl_->scheduler->executionFault();
}

bool RuntimeInstance::takesCalls() const
{
	return impl_->state == Impl::State::Ready && !impl_->scheduler->stopping() &&
		!impl_->scheduler->hasExecutionError();
}

jni::JavaUsage RuntimeInstance::javaUsage() const
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->jni->javaUsage();
}

uint64_t RuntimeInstance::registeredNativeCount() const
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->jni->world().registeredNativeCount();
}

Result<uint64_t> RuntimeInstance::callRegisteredNative(std::string_view class_descriptor,
	std::string_view name,
	std::string_view signature,
	const std::array<uint64_t, 8> &args)
{
	return callRegisteredNativeArgs(class_descriptor, name, signature, args);
}

Result<uint64_t> RuntimeInstance::callRegisteredNativeArgs(std::string_view class_descriptor,
	std::string_view name,
	std::string_view signature,
	std::span<const uint64_t> args)
{
	std::unique_lock entry(impl_->jni_entry, std::try_to_lock);
	if (!entry.owns_lock())
	{
		return Error{ ErrorCode::InvalidArgument, "a call is already in progress" };
	}
	if (auto error = impl_->executionReadinessError())
	{
		return *error;
	}
	const auto &init = impl_->config.initialization;
	if (init && init->active())
	{
		if (init->expired()) return init->timeout();
		init->enter("jni-call");
	}
	auto called = impl_->jni->callRegisteredNative(*impl_->scheduler,
		class_descriptor,
		name,
		signature,
		args);
	if (auto error = impl_->synchronizeExecutionError(called.ok() ? nullptr : &called.error()))
	{
		return *error;
	}
	if (auto error = takeManagedCodeError())
	{
		return std::move(*error);
	}
	return called;
}

Result<GuestVA> RuntimeInstance::lookupRegisteredNative(std::string_view class_descriptor,
	std::string_view name,
	std::string_view signature) const
{
	return impl_->jni->lookupRegisteredNative(class_descriptor, name, signature);
}

Result<std::string> RuntimeInstance::jniStringUtf8(uint64_t handle) const
{
	return impl_->jni->stringUtf8(handle);
}

Result<uint64_t> RuntimeInstance::jniResolveHandle(uint64_t handle) const
{
	return impl_->jni->resolveHandle(handle);
}

uint64_t RuntimeInstance::apkInstallContextObject() const
{
	return impl_->apk_context_object;
}

Result<uint64_t> RuntimeInstance::resolveApplicationContext()
{
	auto execution = impl_->scheduler->lockExecution();
	if (!takesCalls())
	{
		return Error{ ErrorCode::InvalidArgument, "application context requires a ready instance" };
	}
	auto &world = impl_->jni->world();
	if (!world.hasManagedCode())
	{
		if (impl_->apk_context_object != 0) return impl_->apk_context_object;
		return Error{ ErrorCode::NotFound, "no installed APK context" };
	}
	// Only the managed object ID can round-trip to the selected ART session.
	auto context = world.managedApplicationContext();
	if (auto error = takeManagedCodeError()) return std::move(*error);
	if (!context.ok()) return context.error();
	if (context.value() == 0)
	{
		return Error{ ErrorCode::NotFound, "ART session has no application context" };
	}
	return context;
}

Result<uint64_t> RuntimeInstance::resolvePackageContext()
{
	auto execution = impl_->scheduler->lockExecution();
	if (!takesCalls())
		return Error{ ErrorCode::InvalidArgument, "package context requires a ready instance" };
	auto context = impl_->jni->world().managedPackageContext();
	if (auto error = takeManagedCodeError()) return std::move(*error);
	if (!context.ok()) return context.error();
	if (context.value() == 0)
		return Error{ ErrorCode::NotFound, "no bound ART package context" };
	return context;
}

Result<jni::ApplicationIdentity> RuntimeInstance::readApplicationIdentity(uint64_t expected_context,
	std::string_view permission, std::string_view provider_authority)
{
	auto execution = impl_->scheduler->lockExecution();
	if (!takesCalls() || !expected_context)
	{
		return Error{ ErrorCode::InvalidArgument, "application identity requires a ready instance and context" };
	}
	auto identity = impl_->jni->world().readApplicationIdentity(expected_context, permission, provider_authority);
	if (auto error = takeManagedCodeError()) return std::move(*error);
	return identity;
}

void RuntimeInstance::setWallTimeNs(uint64_t ns)
{
	auto execution = impl_->scheduler->lockExecution();
	impl_->clock.setWallTimeNs(ns);
}

void RuntimeInstance::setMonotonicTimeNs(uint64_t ns)
{
	auto execution = impl_->scheduler->lockExecution();
	impl_->clock.setMonotonicTimeNs(ns);
}

void RuntimeInstance::useHostWallClock()
{
	auto execution = impl_->scheduler->lockExecution();
	impl_->clock.useHostWallClock();
}

void RuntimeInstance::useHostMonotonicClock()
{
	auto execution = impl_->scheduler->lockExecution();
	impl_->clock.useHostMonotonicClock();
}

uint32_t RuntimeInstance::addJniListener(observer::EventBus::JniListener listener)
{
	return impl_->events->addJniListener(std::move(listener));
}

bool RuntimeInstance::removeJniListener(uint32_t id)
{
	return impl_->events->removeJniListener(id);
}

uint32_t RuntimeInstance::addAndroidLogListener(observer::EventBus::AndroidLogListener listener)
{
	return impl_->events->addAndroidLogListener(std::move(listener));
}

bool RuntimeInstance::removeAndroidLogListener(uint32_t id)
{
	return impl_->events->removeAndroidLogListener(id);
}

uint32_t RuntimeInstance::addSvcListener(observer::EventBus::SvcListener listener)
{
	return impl_->events->addSvcListener(std::move(listener));
}

uint32_t RuntimeInstance::addModuleListener(observer::EventBus::ModuleListener listener)
{
	return impl_->events->addModuleListener(std::move(listener));
}

bool RuntimeInstance::initialSvcEventsEnabled() const
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->initial_svc_listener != 0;
}

RuntimeInstance::Impl::InitialSvcBlocks RuntimeInstance::Impl::detachInitialSvcEvents()
{
	if (initial_svc_listener != 0)
	{
		events->removeSvcListener(initial_svc_listener);
		initial_svc_listener = 0;
	}
	return std::exchange(initial_svc_events, {});
}

std::vector<observer::SvcEvent> RuntimeInstance::takeInitialSvcEvents()
{
	auto execution = impl_->scheduler->lockExecution();
	auto blocks = impl_->detachInitialSvcEvents();
	if (std::exchange(impl_->initial_svc_dropped, 0) != 0)
	{
		throw std::runtime_error("initial SVC recording is incomplete");
	}
	if (blocks.size() == 1)
	{
		return std::move(blocks.front());
	}
	size_t count = 0;
	for (const auto &block : blocks)
	{
		count += block.size();
	}
	std::vector<observer::SvcEvent> result;
	result.reserve(count);
	for (auto &block : blocks)
	{
		for (auto &event : block)
		{
			result.push_back(std::move(event));
		}
		std::vector<observer::SvcEvent>().swap(block);
	}
	return result;
}

uint32_t RuntimeInstance::handoffInitialSvcEvents(observer::EventBus::SvcListener listener, size_t &dropped)
{
	auto execution = impl_->scheduler->lockExecution();
	auto blocks = impl_->detachInitialSvcEvents();
	dropped = std::exchange(impl_->initial_svc_dropped, 0);
	for (auto &block : blocks)
	{
		for (const auto &event : block)
		{
			listener(event);
		}
		std::vector<observer::SvcEvent>().swap(block);
	}
	return impl_->events->addSvcListener(std::move(listener));
}

uint32_t RuntimeInstance::addMemoryListener(observer::EventBus::MemoryListener listener)
{
	return impl_->events->addMemoryListener(std::move(listener));
}

uint32_t RuntimeInstance::addThreadListener(observer::EventBus::ThreadListener listener)
{
	return impl_->events->addThreadListener(std::move(listener));
}

bool RuntimeInstance::removeSvcListener(uint32_t id)
{
	return impl_->events->removeSvcListener(id);
}

bool RuntimeInstance::removeMemoryListener(uint32_t id)
{
	return impl_->events->removeMemoryListener(id);
}

bool RuntimeInstance::removeThreadListener(uint32_t id)
{
	return impl_->events->removeThreadListener(id);
}

bool RuntimeInstance::removeModuleListener(uint32_t id)
{
	return impl_->events->removeModuleListener(id);
}

size_t RuntimeInstance::drainDiagnostics(std::vector<observer::DiagnosticEvent> &out)
{
	return impl_->scheduler->drainDiagnostics(out);
}

uint64_t RuntimeInstance::droppedDiagnostics() const
{
	return impl_->scheduler->droppedDiagnostics();
}

Result<uint32_t> RuntimeInstance::addAddressHook(GuestVA address, observer::AddressHook hook)
{
	if (impl_->state != Impl::State::Ready)
	{
		return Error{ ErrorCode::InvalidArgument, "RuntimeInstance is not ready to add hooks" };
	}
	auto execution = impl_->scheduler->lockExecution();
	return impl_->backend->addAddressHook(address, std::move(hook));
}

bool RuntimeInstance::removeAddressHook(uint32_t id)
{
	auto execution = impl_->scheduler->lockExecution();
	return impl_->backend->removeAddressHook(id);
}

Result<void> RuntimeInstance::startInsnTrace(observer::InsnTraceOptions options)
{
	if (impl_->state != Impl::State::Ready)
	{
		return Error{ ErrorCode::InvalidArgument, "RuntimeInstance is not ready to trace" };
	}
	if (options.directory.empty())
	{
		options.directory = impl_->config.insn_trace_directory;
	}
	if (options.directory.empty())
	{
		return Error{ ErrorCode::InvalidArgument, "instruction trace directory is empty" };
	}
	auto execution = impl_->scheduler->lockExecution();
	return impl_->backend->startInsnTrace(options,
		impl_->memory,
		impl_->modules->registry(),
		impl_->thunks.get());
}

void RuntimeInstance::stopInsnTrace()
{
	auto execution = impl_->scheduler->lockExecution();
	impl_->backend->stopInsnTrace();
}

bool RuntimeInstance::insnTraceActive() const
{
	return impl_->backend->insnTraceActive();
}

Result<void> RuntimeInstance::startDebugServer(const debug::Options &options)
{
	if (impl_->debug)
	{
		return Error{ ErrorCode::AlreadyExists, "a debug server is already running" };
	}
	if (!impl_->scheduler)
	{
		return Error{ ErrorCode::InvalidArgument, "the instance is not initialized" };
	}
	impl_->debug_target = std::make_unique<Impl::DebugTargetAdapter>(*impl_);
	auto server = debug::DebugServer::create(*impl_->debug_target, options);
	if (!server.ok())
	{
		impl_->debug_target.reset();
		return server.error();
	}
	impl_->debug = std::move(server).value();
	impl_->scheduler->setDebugServer(impl_->debug.get());
	return {};
}

} // namespace duckemu::runtime
