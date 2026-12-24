// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/instance/initialization.hpp"
#include "common/id/ids.hpp"
#include "runtime/device/device_profile.hpp"
#include "runtime/guest_signal_source.hpp"
#include "runtime/jni/envs/apk_context.hpp"
#include "runtime/jni/world/managed_code.hpp"
#include "runtime/process/process_context.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/memory/execution_fault.hpp"
#include "runtime/memory/thunk/thunk_table.hpp"
#include "runtime/observer/diagnostic/diagnostic_event.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/hook/hook_context.hpp"
#include "runtime/observer/trace/insn_trace.hpp"

namespace duckemu::runtime
{

namespace observer
{
class RunMonitor;
class SvcTraceStatus;
}

namespace vfs
{
class VirtualFileSystem;
struct ApkLibraries;
}

namespace jni
{
class JavaWorld;
}

namespace debug
{
struct Options;
class DebugServer;
}

namespace loader
{
struct Module;
}

class UnicornEngine;
namespace threads
{
struct RuntimeThread;
}
namespace process
{
class ProcessManager;
struct Child;
}

// A project's Java environment pack (one function that declares its classes,
// methods, fields and shims). Target packs live in external projects and are
// installed explicitly by their runner; the runtime never names a target.
using JavaEnvironmentInstaller = Result<void> (*)(jni::JavaWorld &world);

struct RuntimeConfig
{
	uint32_t pid = 1000;
	uint32_t tid = 1;
	uint32_t parent_pid = 0;
	uint32_t process_group_id = 0;
	// Real targets build deep frames: metasec's v5 signer alone uses more than
	// 64 KiB below the entry SP, which used to run off a 64 KiB stack. The
	// DuckDroid reference engine raised the same limit to 4 MiB.
	uint64_t stack_size = 4 * 1024 * 1024;
	uint64_t default_timeout_us = 5000000;
	// Shared only while the owning request is preparing this instance.
	std::shared_ptr<Initialization> initialization;

	// Observation. An empty trace_path disables svc.log; record_memory_access
	// enables the (lossy) diagnostic memory-access feed. The initial SVC buffer
	// is for an MCP case: it is drained when InstanceTools takes the instance,
	// so preparation is recorded without a listener-lifetime gap.
	bool record_initial_svc_events = false;
	std::string trace_path;
	std::shared_ptr<observer::SvcTraceStatus> trace_status;
	bool record_memory_access = false;
	size_t diagnostic_capacity = 1u << 14;

	// Default directory for instruction-level trace files. A runner still has
	// to call startInsnTrace() with the range; an empty InsnTraceOptions
	// directory falls back to this. Requires a DUCKEMU_ENABLE_TRACE build.
	std::string insn_trace_directory;

	// Loader search path for DT_NEEDED names that are not virtual modules. The
	// directory of the requesting module is always searched first.
	std::vector<std::string> library_search_paths;
	std::shared_ptr<const vfs::ApkLibraries> apk_libraries;

	// Host path to the Android linker configuration for the guest executable.
	std::string linker_config;
	// A library can keep its own search paths until execve selects a new image.
	// Empty preserves the caller's linker_config across exec.
	std::string exec_linker_config;

	// Host directories exposed to guest file syscalls, read-only. Each root
	// represents guest "/" (so a root holding `system/lib64/libc.so` answers
	// /system/lib64/libc.so). Empty means only /proc is readable.
	std::vector<std::string> filesystem_roots;
	// The caller guarantees that lower-layer files will not change or be
	// truncated during this run. Never enable this for mutable input trees.
	bool mmap_immutable_roots = false;

	// Per-instance writable sandbox. One host directory that overlays the
	// read-only roots for guest "/": a file created through open(O_CREAT) or
	// written lives here, and reads/stat see it before the read-only roots.
	// Empty keeps the whole namespace read-only (EROFS).
	std::string filesystem_write_root;

	// Installed Context. With a mounted code root, JNI also resolves declarations
	// from source_dir in the first root. No Java code runs in this mode.
	std::optional<jni::ApkInstallContext> apk_install_context;
	std::string dex_loader_path;
	// Offline HostAppProcess binding log for the standalone DEX and device.process_name.
	std::optional<std::string> bind_snapshot_path;
	std::optional<std::pair<std::string, std::string>> dex_context;
	// Offline Android SDK verification record for the bound package's APK.
	std::optional<std::string> verified_archive_path;
	// Read-only static String inputs keyed by the declaring class and field in the standalone DEX.
	std::map<std::pair<std::string, std::string>, std::string> dex_strings;

	// Device identity: uname, /proc synthesis, stat owner, auxv hwcap and the
	// process name. Target packs override the fields they need.
	device::DeviceProfile device;

	// Guest-visible system properties. Identity entries (ro.product.*,
	// ro.build.*) are derived from `device`; this build.prop-format file
	// layers over them, in file order. Empty keeps the derived set only.
	std::string property_file;

	// Pins the instance entropy stream (getrandom, /dev/{u,}random and
	// AT_RANDOM), making a replay byte-reproducible. Null keeps host entropy.
	std::optional<uint64_t> random_seed;

	// Run DT_INIT/DT_INIT_ARRAY after loadLibrary. A mapping-only instance
	// discards pending initializers without running them.
	bool run_module_initializers = true;

	// Shared by fork and exec. Each runtime image registers its own event bus.
	std::shared_ptr<observer::RunMonitor> monitor;
};

// The single facade over one guest world. M1 owns one host thread and one
// Unicorn engine; the guest memory, TLS, thunk page and SVC dispatcher are
// private implementation details.
class RuntimeInstance
{
    public:
	static Result<std::unique_ptr<RuntimeInstance> > create(const RuntimeConfig &config = {});
	// Identify a failure while loading a configuration file. Other outcomes
	// leave failed_input at None. No reference is retained by the instance.
	enum class Input { None, PropertyFile, LinkerConfig };
	static Result<std::unique_ptr<RuntimeInstance> > create(const RuntimeConfig &config, Input &failed_input);

	~RuntimeInstance();
	RuntimeInstance(const RuntimeInstance &) = delete;
	RuntimeInstance &operator=(const RuntimeInstance &) = delete;
	RuntimeInstance(RuntimeInstance &&) = delete;
	RuntimeInstance &operator=(RuntimeInstance &&) = delete;

	Result<GuestVA> mapMemory(uint64_t size, uint32_t perms, std::string_view name);
	// Maps at an exact guest address. An occupied range is an error (no
	// MAP_FIXED replacement); `size` is rounded up to the page size. For
	// runners that restore a captured process image at its device addresses.
	Result<GuestVA> mapMemoryAt(GuestVA address, uint64_t size, uint32_t perms, std::string_view name);
	[[nodiscard]] vfs::VirtualFileSystem &vfs();
	struct ProcessInfo
	{
		uint32_t pid = 0;
		std::string state;
		int32_t status = 0;
		bool reaped = false;
		std::string error;
		std::vector<std::string> trace_paths;
		// Live resources, independent of retained exit and trace history.
		size_t retained_images = 0;
		size_t joinable_workers = 0;
	};
	[[nodiscard]] std::vector<ProcessInfo> processes() const;
	Result<void> writeMemory(GuestVA address, const void *data, uint64_t size);
	// The host's view of the memory: the bytes are answered whatever the
	// mapping allows the guest, a page with no access among them.
	Result<void> readMemory(GuestVA address, void *data, uint64_t size) const;
	// Permissions of the mapping at `address` (PermRead | PermWrite |
	// PermExec), PermNone where nothing is mapped. Says which pages readMemory
	// answers although the guest itself may not read them.
	uint32_t permissionsAt(GuestVA address) const;
	// Samples only this instance's guest RAM under the execution lock.
	// Returns an error if the host cannot report page residency.
	[[nodiscard]] Result<MemoryUsage> memoryUsage() const;

	// Installs a project's Java environment. Must be called before the first
	// loadLibrary; this is the only wiring point for target packs. Platform
	// packs are installed automatically at create.
	Result<void> installJavaEnvironment(JavaEnvironmentInstaller installer);
	// Bind one managed class loader before the first module's JNI_OnLoad.
	Result<void> installManagedCode(std::shared_ptr<jni::ManagedCodeBackend> backend);

	// Loads a shared object and its DT_NEEDED graph, applies relocations and
	// runs the constructors. Returns a handle for lookupSymbol. Must be called
	// before the first callFunction (static TLS is not installed afterwards).
	Result<uint64_t> loadLibrary(std::string_view path);

	struct LibraryLoadInfo
	{
		uint64_t handle;
		// Empty when this load did not invoke JNI_OnLoad (including disabled initializers).
		std::optional<int32_t> jni_on_load_version;
	};
	// For this load only. Count callbacks collected for this handle, not ELF
	// slots, dependency constructors or constructors from an earlier load.
	struct LibraryLoadProgress
	{
		uint64_t constructors_planned = 0;
		uint64_t constructors_completed = 0;
		enum class OnLoad { NotReached, NotFound, Requested, Returned };
		OnLoad on_load = OnLoad::NotReached;
		std::optional<int32_t> on_load_result;
	};
	Result<LibraryLoadInfo> loadLibraryWithInfo(std::string_view path);
	// Trace only this load. Stops and checks all output streams on success or failure.
	Result<LibraryLoadInfo> loadLibraryWithTrace(std::string_view path, const observer::ModuleInsnTrace &trace);
	// Caller-owned output is reset on entry and also valid on error.
	Result<LibraryLoadInfo> loadLibraryWithInfo(std::string_view path, LibraryLoadProgress &progress);

	struct ModuleRange
	{
		GuestVA base;
		uint64_t span = 0;
	};

	// Address range of a loaded module (analysis callers that need to cover a
	// whole obfuscated target; the range is chosen in target code, not by CLI).
	Result<ModuleRange> moduleRange(uint64_t handle) const;
	// Link-time entry of a PIE executable, relocated to its loaded base.
	Result<GuestVA> moduleEntryPoint(uint64_t handle) const;

	// Address of a symbol exported by the module behind `handle`, or the first
	// module in load order that exports it.
	Result<GuestVA> lookupSymbol(uint64_t handle, std::string_view name) const;
	Result<GuestVA> lookupSymbol(std::string_view name) const;

	// Registers a host implementation and returns the guest thunk address.
	// Calling it from the guest goes SVC -> dispatcher -> stub, then `ret`.
	Result<GuestVA> registerHostFunction(std::string_view name, HostStub stub);

	struct CallResult
	{
		uint64_t return_value = 0;
		// Present for guest exit and termination. For signal N the worker
		// reports 128 + N. Keep the signal separate for wait4 and SIGCHLD.
		std::optional<int32_t> exit_code;
		uint32_t termination_signal = 0;
		// Present only when a local guest syscall caused the terminal signal.
		std::optional<GuestSignalSource> guest_signal_source;
	};

	// Loads a PIE on a fresh instance, publishes argc/argv/envp/auxv before any
	// constructors run, then enters the ELF entry with the initial process SP.
	Result<CallResult> startExecutable(std::string_view path, const std::vector<std::string> &arguments,
		std::optional<std::vector<std::string> > environment = std::nullopt,
		std::function<void()> before_entry = {});

	// Calls a guest function with x0..x7, SP set to the instance stack and
	// LR pointing at an internal return trap.
	Result<CallResult> callFunction(GuestVA entry, const std::array<uint64_t, 8> &args = {});
	// Whether an execution API can start guest code. An unhandled execution
	// error on any guest thread makes this false, including while main is idle.
	// The active or next execution call receives the first original error;
	// later calls are refused. Timeouts and address-hook stops outside the
	// return trap are terminal too. Memory remains available for diagnosis.
	[[nodiscard]] bool takesCalls() const;
	// Immutable first terminal memory fault. Safe to query after execution stops.
	[[nodiscard]] std::optional<ExecutionFault> executionFault() const;

	// Snapshot of distinct bound methods in this instance, including dependencies.
	[[nodiscard]] uint64_t registeredNativeCount() const;
	// Reads current class and binding counts without starting a managed worker.
	[[nodiscard]] jni::JavaUsage javaUsage() const;
	// Invokes a static method registered through RegisterNatives. Values are in
	// declaration order, including raw IEEE bits for F/D and object addresses
	// for references. The fixed-size entry supplies up to eight arguments.
	Result<uint64_t> callRegisteredNative(std::string_view class_descriptor,
		std::string_view name,
		std::string_view signature,
		const std::array<uint64_t, 8> &args = {});
	// Accepts up to kManagedNativeArgumentLimit declared arguments, including
	// stack spills. The array must cover the signature. Extra slots are ignored.
	Result<uint64_t> callRegisteredNativeArgs(std::string_view class_descriptor,
		std::string_view name,
		std::string_view signature,
		std::span<const uint64_t> args);
	// Address behind a registered native method, or NotFound.
	Result<GuestVA> lookupRegisteredNative(std::string_view class_descriptor,
		std::string_view name,
		std::string_view signature) const;
	// UTF-8 contents of a jstring handle returned by guest code.
	Result<std::string> jniStringUtf8(uint64_t handle) const;

	// Object address behind a live JNI reference. Host runners use it to
	// inspect an object returned by callRegisteredNative; the environment pack
	// then reads the object through JavaWorld.
	Result<uint64_t> jniResolveHandle(uint64_t handle) const;

	// Guest object address for a registered native's Context argument.
	[[nodiscard]] uint64_t apkInstallContextObject() const;
	// Resolve this instance's Context for a registered native argument. A
	// managed lookup may start deferred ART. Missing context returns NotFound.
	[[nodiscard]] Result<uint64_t> resolveApplicationContext();
	// Original ART package Context, also available at bind-only. May start
	// deferred ART. NotFound without a bound package; no local APK fallback.
	[[nodiscard]] Result<uint64_t> resolvePackageContext();
	// Requires the same live ART object returned by resolveApplicationContext().
	// Optional checks use this Context's checkSelfPermission and PackageManager.
	// A null provider result is a successful lookup with no provider identity.
	[[nodiscard]] Result<jni::ApplicationIdentity> readApplicationIdentity(uint64_t expected_context,
		std::string_view permission = {}, std::string_view provider_authority = {});

	// Deterministic time (DuckDroid parity). Default: the host clock. After
	// setWallTimeNs/setMonotonicTimeNs every read returns the current value and
	// advances exactly 1 ms, so a replay is byte-identical. Setting the value
	// to 0 is a valid injected base; useHost*Clock restores host time.
	void setWallTimeNs(uint64_t ns);
	void setMonotonicTimeNs(uint64_t ns);
	void useHostWallClock();
	void useHostMonotonicClock();

	// Strict-mode failures (missing class/method/field, unsupported JNI slot).
	uint32_t addJniListener(observer::EventBus::JniListener listener);
	bool removeJniListener(uint32_t id);

	// Semantic observation. Listeners run synchronously on the emulating
	// thread, in guest order, and must not call back into the emulator.
	// Log payloads are opt-in and only valid for the duration of the callback.
	// No replay. The ordinary SVC monitor continues to receive metadata only.
	uint32_t addAndroidLogListener(observer::EventBus::AndroidLogListener listener);
	bool removeAndroidLogListener(uint32_t id);

	uint32_t addSvcListener(observer::EventBus::SvcListener listener);
	// Whether the initial SVC buffer is still waiting to be taken. MCP rejects
	// a case that exposes an instance without it, rather than losing preparation.
	[[nodiscard]] bool initialSvcEventsEnabled() const;
	// Detach the initial buffer. The compatibility API returns one vector
	// and throws std::runtime_error if the recorder missed any dispatch.
	std::vector<observer::SvcEvent> takeInitialSvcEvents();
	// Under the execution lock, replay and release initial blocks in order,
	// then register the same callback for future events. The callback may
	// not reenter the runtime. Returns its listener ID, or propagates an
	// exception from replay without leaving a live callback behind.
	uint32_t handoffInitialSvcEvents(observer::EventBus::SvcListener listener, size_t &dropped);
	uint32_t addMemoryListener(observer::EventBus::MemoryListener listener);
	uint32_t addThreadListener(observer::EventBus::ThreadListener listener);
	uint32_t addModuleListener(observer::EventBus::ModuleListener listener);
	bool removeSvcListener(uint32_t id);
	bool removeMemoryListener(uint32_t id);
	bool removeThreadListener(uint32_t id);
	bool removeModuleListener(uint32_t id);

	// Diagnostic channel. Returns the number of events moved into `out`;
	// droppedDiagnostics() counts events lost because the ring was full.
	size_t drainDiagnostics(std::vector<observer::DiagnosticEvent> &out);
	[[nodiscard]] uint64_t droppedDiagnostics() const;

	// Address hook: the callback runs before the instruction at `address`.
	// All engines, including threads created later, receive it. Must be called
	// from host code, not from inside a hook or event listener.
	Result<uint32_t> addAddressHook(GuestVA address, observer::AddressHook hook);
	bool removeAddressHook(uint32_t id);

	// Instruction-level trace over [begin, begin + size). The range must stay
	// inside one loaded module. One session at a time; the files live in
	// options.directory (or config.insn_trace_directory when empty).
	Result<void> startInsnTrace(observer::InsnTraceOptions options);
	void stopInsnTrace();
	[[nodiscard]] bool insnTraceActive() const;

	// M9 debug face (model A). Requires -DDUCKEMU_ENABLE_DEBUG=ON; a build
	// without it returns Unsupported. The server only listens on 127.0.0.1
	// and only exists while this instance does. The first callFunction arms an
	// entry stop so a client can attach before the target runs.
	Result<void> startDebugServer(const debug::Options &options);

    private:
	friend class process::ProcessManager;
	struct ProcessClone
	{
		std::unique_ptr<RuntimeInstance> instance;
		std::shared_ptr<process::Context> context;
	};
	Result<ProcessClone> createProcessClone(threads::RuntimeThread &caller, uint32_t pid, std::string trace_path);
	Result<CallResult> resumeProcessClone(const std::shared_ptr<process::Context> &context);

	using ModuleLoadHook = std::function<Result<void>(uint64_t)>;
	Result<LibraryLoadInfo> loadModule(std::string_view path, const ModuleLoadHook &before_initializers,
		LibraryLoadProgress *progress = nullptr);
	std::optional<Error> takeManagedCodeError();
	Result<GuestVA> prepareInitialStack(const loader::Module &module, const std::vector<std::string> &arguments,
		const std::vector<std::string> &environment);
	Result<CallResult> executeFunction(GuestVA entry, const std::array<uint64_t, 8> &args, GuestVA stack_pointer,
		std::shared_ptr<process::Context> resume_context = nullptr);

	struct Impl;
	explicit RuntimeInstance(std::unique_ptr<Impl> impl);

	std::unique_ptr<Impl> impl_;
};

} // namespace duckemu::runtime
