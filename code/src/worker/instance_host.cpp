// SPDX-License-Identifier: GPL-2.0-only
#include "worker/instance_host.hpp"

#include <array>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <string>
#include <sys/prctl.h>

#include <nlohmann/json.hpp>

#include "common/log/logger.hpp"
#include "common/uds/socket.hpp"
#include "protocol/frame.hpp"
#include "protocol/instance_messages.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/jni/jni_layout.hpp"
#include "runtime/jni/world/art_process.hpp"
#include "runtime/jni/world/managed_code.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "runtime/observer/diagnostic/fault_json.hpp"
#include "runtime/observer/diagnostic/jni_requests.hpp"

namespace duckemu::worker
{
namespace
{

uint64_t NowUs()
{
	using Clock = std::chrono::steady_clock;
	return static_cast<uint64_t>(
		std::chrono::duration_cast<std::chrono::microseconds>(Clock::now().time_since_epoch()).count());
}

void SetProcessName(std::string_view app)
{
	// TASK_COMM_LEN is 16; prctl truncates silently, which is what we want.
	const std::string name = "duckemu-inst:" + std::string(app);
	::prctl(PR_SET_NAME, name.c_str(), 0, 0, 0);
}

bool Send(const common::uds::Socket &channel, const protocol::instance::Message &message)
{
	std::string frame;
	std::string error;
	if (!protocol::instance::serialize(message, &frame, &error))
	{
		DUCKEMU_ERROR("instance: serialize failed: %s", error.c_str());
		return false;
	}
	if (!protocol::write_frame(channel, frame, &error))
	{
		DUCKEMU_ERROR("instance: write failed: %s", error.c_str());
		return false;
	}
	return true;
}

void SendFailed(const common::uds::Socket &channel, std::string_view code, std::string_view message)
{
	protocol::instance::Message failed;
	failed.type = protocol::instance::Type::kFailed;
	failed.error.code = std::string(code);
	failed.error.message = std::string(message);
	Send(channel, failed);
}

void ReportStartup(const runtime::jni::ArtStartupProfile &profile)
{
	using Profile = runtime::jni::ArtStartupProfile;
	if (profile.started == Profile::Time{}) return;
	const auto *pending = profile.intervals(profile.started, {}, [](const char *name, int64_t us) {
		std::fprintf(stderr, "art-worker: stage=%s duration_us=%" PRId64 "\n", name, us);
	});
	if (const char *progress = profile.applicationProgress())
	{
		std::fprintf(stderr, "art-worker: application_progress=%s\n", progress);
	}
	if (profile.verified == Profile::Time{})
	{
		std::fprintf(stderr, "art-worker: pending_stage=%s\n", pending);
	}
}

Result<void> InstallArtWorker(runtime::RuntimeInstance &instance,
	const std::vector<std::string> &argv, runtime::jni::ArtStartup startup = runtime::jni::ArtStartup::Verified,
	std::shared_ptr<runtime::Initialization> init = {},
	std::shared_ptr<runtime::jni::ArtStartupProfile> profile = {},
	std::shared_ptr<runtime::jni::ArtDiagnostics> diagnostics = {})
{
	auto worker = runtime::jni::startArtProcess(argv, startup, std::move(init), std::move(profile),
		runtime::Initialization::defaultTimeoutUs, std::move(diagnostics));
	if (!worker.ok())
	{
		return worker.error();
	}
	return instance.installManagedCode(std::move(worker.value()));
}

Result<std::unique_ptr<runtime::RuntimeInstance>> CreateRuntime(
	const InstanceHostConfig &config, std::string_view process_name = {},
	std::string_view executable = {}, std::optional<uint64_t> timeout_us = std::nullopt,
	std::shared_ptr<runtime::Initialization> init = {})
{
	if (config.verified_archive_path)
	{
		if (config.verified_archive_path->empty() || config.verified_archive_path->find('\0') != std::string::npos)
			return Error{ ErrorCode::InvalidArgument, "invalid verified archive metadata path" };
		if (!config.dex_context || !config.bind_snapshot_path || config.dex_loader_path.empty() ||
			config.apk_install_context)
			return Error{ ErrorCode::InvalidArgument,
				"verified archive requires a standalone DEX context and bind snapshot" };
	}
	if (config.bind_snapshot_path && (!init || !executable.empty() || process_name.empty() ||
		config.installed_art || !config.art_worker_argv.empty()))
		return Error{ ErrorCode::InvalidArgument, "bind snapshot requires standalone library initialization without ART" };
	runtime::RuntimeConfig runtime_config;
	runtime_config.initialization = std::move(init);
	runtime_config.library_search_paths = config.app.library_search_paths;
	runtime_config.apk_libraries = config.apk_libraries;
	runtime_config.linker_config = config.linker_config;
	runtime_config.filesystem_roots = config.app.filesystem_roots;
	runtime_config.mmap_immutable_roots = config.mmap_immutable_roots;
	runtime_config.device.store_commit_block_bytes = config.store_commit_block_bytes;
	runtime_config.device.exclusive_monitor = config.exclusive_monitor;
	runtime_config.filesystem_write_root = config.app.filesystem_write_root;
	runtime_config.property_file = config.app.property_file;
	runtime_config.random_seed = config.app.random_seed;
	runtime_config.trace_path = config.trace_path;
	runtime_config.trace_status = config.trace_status;
	runtime_config.monitor = config.monitor;
	if (config.app_uid)
	{
		runtime_config.device.uid = *config.app_uid;
		runtime_config.device.gid = *config.app_uid;
	}
	runtime_config.apk_install_context = config.apk_install_context;
	runtime_config.dex_loader_path = config.dex_loader_path;
	runtime_config.bind_snapshot_path = config.bind_snapshot_path;
	runtime_config.dex_strings = config.dex_strings;
	runtime_config.dex_context = config.dex_context;
	runtime_config.verified_archive_path = config.verified_archive_path;
	if (!process_name.empty())
	{
		runtime_config.device.process_name = process_name;
	}

	if (!executable.empty())
	{
		runtime_config.device.executable_path = executable;
		// The initial thread of a Linux process is its thread-group leader.
		runtime_config.tid = runtime_config.pid;
	}
	if (timeout_us.has_value())
	{
		runtime_config.default_timeout_us = *timeout_us;
	}

	using Input = runtime::RuntimeInstance::Input;
	Input failed_input;
	auto created = runtime::RuntimeInstance::create(runtime_config, failed_input);
	if (!created.ok())
	{
		if (config.installed_art && config.art_report_fd >= 0 && failed_input != Input::None)
		{
			using runtime::jni::ArtInputIssue;
			const auto code = created.error().code;
			ArtInputIssue issue;
			if (failed_input == Input::PropertyFile)
				issue = runtime::jni::propertyInputIssue(code);
			else if (code == ErrorCode::InvalidArgument)
				issue = ArtInputIssue::LinkerConfigInvalid;
			else if (code == ErrorCode::Unsupported)
				issue = ArtInputIssue::LinkerConfigUnsupported;
			else if (code == ErrorCode::NoMatchingDirectory)
				issue = ArtInputIssue::LinkerConfigDirectory;
			else
				issue = ArtInputIssue::LinkerConfigRead;
			runtime::jni::sendArtInputError(config.art_report_fd, issue);
		}
		return created;
	}
	runtime::RuntimeInstance &instance = *created.value();

	if (config.has_wall_time)
	{
		instance.setWallTimeNs(config.wall_time_ns);
	}
	if (config.has_monotonic_time)
	{
		instance.setMonotonicTimeNs(config.monotonic_time_ns);
	}
	return created;
}

} // namespace

static void reportFault(const char *prefix, const char *source, const runtime::ExecutionFault &fault)
{
	try
	{
		const auto text = runtime::faultJson(fault, source).dump();
		std::fprintf(stderr, "%s: fault=%s\n", prefix, text.c_str());
	}
	catch (const std::bad_alloc &)
	{
		std::fprintf(stderr, "%s: fault_report=unavailable\n", prefix);
	}
}

int run_library_init(const InstanceHostConfig &config, bool strict_jni)
{
	runtime::Initialization::PhaseSink sink;
	if (config.monitor)
	{
		sink = [monitor = config.monitor](std::string_view phase) {
			monitor->record(0, 0, 0, "init", phase, "enter");
		};
	}
	auto init = std::make_shared<runtime::Initialization>(config.init_timeout_us, std::move(sink));
	auto art_diagnostics = config.installed_art ? std::make_shared<runtime::jni::ArtDiagnostics>() : nullptr;
	if (art_diagnostics) art_diagnostics->monitor = config.monitor;
	auto profile = config.art_startup_timing ? std::make_shared<runtime::jni::ArtStartupProfile>() : nullptr;
	runtime::JniRequests diagnostics;
	auto progress = [&](const char *phase, const char *key, const char *value) {
		init->enter(phase);
		const auto report = init->progress();
		std::fprintf(stderr, "init-so: phase=%s %s=%s elapsed_us=%" PRIu64 " remaining_us=%" PRIu64 "\n",
			report.phase.c_str(), key, value, report.elapsed_us, report.remaining_us);
	};
	progress("runtime", "app", config.app.app.c_str());
	if (config.bind_snapshot_path)
		std::fprintf(stderr, "init-so: bind_snapshot=%s\n", config.bind_snapshot_path->c_str());
	if (config.verified_archive_path)
		std::fprintf(stderr, "init-so: verified_archive=%s\n", config.verified_archive_path->c_str());
	// Single-library initialization owns the deadline. A constructor or
	// JNI_OnLoad may need more than the normal invocation timeout.
	auto created = CreateRuntime(config, config.app.app, {}, config.init_timeout_us, init);
	auto finish = [&](const Error *error) {
		const auto report = init->finish();
		if (profile) ReportStartup(*profile);
		const bool timed_out = report.timed_out || (error && error->code == ErrorCode::Timeout);
		const bool failed = error || timed_out;
		if (created.ok())
		{
			if (config.monitor) config.monitor->record(0, 0, 0, "init", "cleanup", "start");
			std::fprintf(stderr, "init-so: phase=cleanup after=%s elapsed_us=%" PRIu64 " remaining_us=%" PRIu64 "\n",
				report.phase.c_str(), report.elapsed_us, report.remaining_us);
			if (auto fault = created.value()->executionFault()) reportFault("init-so", "runtime", *fault);
			if (!config.dex_loader_path.empty() && !config.apk_install_context)
			{
				const auto usage = created.value()->javaUsage();
				if (usage.framework_dex_files)
					std::fprintf(stderr, "init-so: framework_dex_files=%" PRIu64 " framework_classes=%" PRIu64
						" dex_classes=%" PRIu64 " jni_registered=%" PRIu64 "\n",
						usage.framework_dex_files, usage.framework_classes, usage.dex_classes, usage.registered_natives);
			}
			created.value().reset();
		}
		if (art_diagnostics && failed)
		{
			std::lock_guard guard(art_diagnostics->mutex);
			const auto &status = *art_diagnostics;
			if (!profile && status.pending_stage)
			{
				if (status.application_progress)
					std::fprintf(stderr, "art-worker: application_progress=%s\n", status.application_progress);
				std::fprintf(stderr, "art-worker: pending_stage=%s\n", status.pending_stage);
			}
			if (status.guest_signal) std::fprintf(stderr, "art-worker: guest_signal=%u\n", status.guest_signal);
			if (!status.java_exception.empty())
				std::fprintf(stderr, "art-worker: java_exception=%s\n", status.java_exception.c_str());
			if (!status.java_cause.empty())
				std::fprintf(stderr, "art-worker: java_cause=%s\n", status.java_cause.c_str());
			if (art_diagnostics->fault) reportFault("art-worker", "art_worker", *art_diagnostics->fault);
			else if (art_diagnostics->action) std::fprintf(stderr, "art-worker: fault_report=%s\n", art_diagnostics->report);
		}
		if (created.ok())
		{
			try
			{
				const auto summary = diagnostics.snapshot().dump(-1, ' ', true);
				std::fprintf(stderr, "init-so: jni_requests=%s\n", summary.c_str());
			}
			catch (const std::bad_alloc &)
			{
				std::fprintf(stderr, "init-so: jni_requests=unavailable\n");
			}
		}
		const char *status = timed_out ? "timeout" : failed ? "failed" : "ok";
		uint64_t monitor_error = 0;
		if (config.monitor)
		{
			config.monitor->record(0, 0, 0, "init", "finish", status);
			monitor_error = config.monitor->summary().write_errno;
			if (!monitor_error && art_diagnostics && art_diagnostics->monitor_summary)
				monitor_error = art_diagnostics->monitor_summary->write_errno;
			if (monitor_error)
				std::fprintf(stderr, "worker: --init-monitor incomplete errno=%" PRIu64 "\n", monitor_error);
		}
		std::fprintf(stderr, "init-so: phase=%s error=%s status=%s elapsed_us=%" PRIu64
			" remaining_us=%" PRIu64 " cleanup_us=%" PRIu64 "\n",
			report.phase.c_str(), error ? error->message.c_str() : timed_out ? "deadline exceeded" : "none",
			status, report.elapsed_us, report.remaining_us, report.cleanupUs());
		return failed || monitor_error ? 1 : 0;
	};
	if (!created.ok())
	{
		return finish(&created.error());
	}
	auto &instance = *created.value();
	instance.addJniListener([&diagnostics](const runtime::observer::JniEvent &event) {
		diagnostics.record(event);
		const auto kind = runtime::observer::jniEventKindName(event.kind);
		const std::string detail = event.reason.empty() ? std::string{} :
			std::string(" operation=") + runtime::jni::jniSlotName(event.slot) + " reason=" + event.reason;
		std::fprintf(stderr, "jni: %.*s class=%s name=%s signature=%s slot=%u tid=%u%s\n",
			static_cast<int>(kind.size()), kind.data(), event.class_descriptor.c_str(),
			event.name.c_str(), event.signature.c_str(), event.slot, event.tid, detail.c_str());
	});

	if (!config.art_worker_argv.empty())
	{
		const bool deferred = config.art_on_demand;
		progress("art", "startup", deferred ? "on-demand" : "immediate");
		auto installed = InstallArtWorker(instance, config.art_worker_argv,
			deferred ? runtime::jni::ArtStartup::OnDemand : runtime::jni::ArtStartup::Verified, init, profile, art_diagnostics);
		if (!installed.ok())
		{
			return finish(&installed.error());
		}
	}

	progress("libc", "path", config.app.rom_libc.c_str());
	auto libc = instance.loadLibrary(config.app.rom_libc);
	if (!libc.ok())
	{
		return finish(&libc.error());
	}

	progress("target", "path", config.app.library.c_str());
	auto target = config.insn_trace
		? instance.loadLibraryWithTrace(config.app.library, *config.insn_trace)
		: instance.loadLibraryWithInfo(config.app.library);
	if (!target.ok())
	{
		return finish(&target.error());
	}
	if (init->expired()) return finish(nullptr);
	init->enter("module-range");
	auto range = instance.moduleRange(target.value().handle);
	if (!range.ok())
	{
		return finish(&range.error());
	}
	char version[16] = "absent";
	if (target.value().jni_on_load_version)
	{
		std::snprintf(version, sizeof(version), "0x%08" PRIx32,
			static_cast<uint32_t>(*target.value().jni_on_load_version));
	}
	const auto count = diagnostics.count();
	const auto usage = instance.javaUsage();
	std::string metadata;
	if (usage.art)
	{
		metadata = " art_state=" + usage.art->state + " art_starts=" + std::to_string(usage.art->starts) +
			" art_requests=" + std::to_string(usage.art->requests);
	}
	else if (usage.dex_files)
	{
		metadata = " dex_files=" + std::to_string(*usage.dex_files) +
			" dex_classes=" + std::to_string(usage.dex_classes) +
			" boot_api_classes=" + std::to_string(usage.boot_api_classes);
	}
	init->enter("validate");
	if (strict_jni && count != 0)
	{
		std::fprintf(stderr, "init-so: phase=target error=strict-jni jni_on_load=%s jni_diagnostics=%" PRIu64
			" jni_registered=%" PRIu64 "%s\n", version, count, usage.registered_natives, metadata.c_str());
		const Error failure{ ErrorCode::Unsupported, "strict-jni" };
		return finish(&failure);
	}
	if (finish(nullptr) != 0) return 1;
	std::printf("initialized base=0x%" PRIx64 " span=0x%" PRIx64 " jni_on_load=%s jni_diagnostics=%" PRIu64
		" jni_registered=%" PRIu64 "%s\n", range.value().base.value(), range.value().span,
		version, count, usage.registered_natives, metadata.c_str());
	return 0;
}

int run_executable(const InstanceHostConfig &config, std::string_view guest_path,
	const std::vector<std::string> &program_args, const std::vector<std::string> &environment,
	uint64_t timeout_us)
{
	common::uds::Socket report(config.art_report_fd);
	const std::string_view basename = guest_path.substr(guest_path.rfind('/') + 1);
	const std::string_view process_name = config.app.app.empty() ? basename : std::string_view(config.app.app);
	auto created = CreateRuntime(config, process_name, guest_path, timeout_us);
	if (!created.ok())
	{
		if (config.monitor) config.monitor->record(0, 0, 0, "worker", "runtime", to_string(created.error().code));
		std::fprintf(stderr, "exec: create runtime: %s\n", created.error().message.c_str());
		return 1;
	}
	auto &instance = *created.value();
	auto executable = instance.vfs().resolveHostExecutable(guest_path);
	if (!executable.ok())
	{
		if (config.monitor) config.monitor->record(0, 0, 0, "worker", "executable", to_string(executable.error().code));
		if (config.installed_art && report.valid())
			runtime::jni::sendArtInputError(report.fd(), runtime::jni::ArtInputIssue::ExecutableResolve);
		std::fprintf(stderr, "exec: %.*s: %s\n", static_cast<int>(guest_path.size()), guest_path.data(),
			executable.error().message.c_str());
		return 1;
	}
	std::vector<std::string> argv{ std::string(guest_path) };
	argv.insert(argv.end(), program_args.begin(), program_args.end());
	if (config.monitor) config.monitor->record(0, 0, 0, "worker", "execute", "started");
	auto run = instance.startExecutable(executable.value(), argv,
		environment.empty() ? std::nullopt : std::optional(environment));
	const auto signal = run.ok() ? run.value().termination_signal : 0;
	const auto *source = run.ok() && run.value().guest_signal_source ? &*run.value().guest_signal_source : nullptr;
	const auto fault = report.valid() ? instance.executionFault() : std::nullopt;
	runtime::observer::RunSummary summary;
	if (config.monitor)
	{
		// Destruction joins guest threads and child workers, which may still
		// publish exits after startExecutable returned. Snapshot only then.
		created.value().reset();
		if (run.ok())
			config.monitor->record(0, 0, 0, "worker", "execute", signal ? "signaled" : "exited",
				signal ? signal : run.value().exit_code.value_or(0));
		else
			config.monitor->record(0, 0, 0, "worker", "execute", to_string(run.error().code));
		summary = config.monitor->summary();
	}
	if (report.valid())
	{
		runtime::jni::sendArtReport(report.fd(), fault, signal, config.monitor ? &summary : nullptr, source);
		report.close();
	}
	if (!run.ok())
	{
		std::fprintf(stderr, "exec: %s\n", run.error().message.c_str());
		return 1;
	}
	if (run.value().termination_signal)
	{
		std::fprintf(stderr, "exec: guest terminated by signal %u\n", run.value().termination_signal);
		if (source)
		{
			std::fprintf(stderr, "exec: guest_signal_source syscall=%s sender_pid=%u sender_tid=%u via_exec=%u",
				source->syscallName(), source->sender_pid, source->sender_tid, unsigned(source->via_exec));
			if (source->target_pid) std::fprintf(stderr, " target_pid=%u", *source->target_pid);
			if (source->target_tid) std::fprintf(stderr, " target_tid=%u", *source->target_tid);
			std::fputc('\n', stderr);
		}
	}
	return run.value().exit_code.value_or(0);
}

int run_instance_host(const InstanceHostConfig &config)
{
	if (config.ipc_fd < 0)
	{
		DUCKEMU_ERROR("instance: ipc fd is missing");
		return 2;
	}
	SetProcessName(config.app.app);

	common::uds::Socket channel(config.ipc_fd);

	// Everything below creates host threads (the scheduler starts one per guest
	// thread), which is exactly why the supervisor forks and execs first.
	const uint64_t start_us = NowUs();
	auto created = CreateRuntime(config);
	if (!created.ok())
	{
		SendFailed(channel, protocol::error_code::kInitFailed, created.error().message);
		return 1;
	}
	auto &instance = *created.value();

	auto plugin_result = make_app_plugin(config.app);
	if (!plugin_result.ok())
	{
		SendFailed(channel, protocol::error_code::kInitFailed, plugin_result.error().message);
		return 1;
	}
	std::unique_ptr<AppPlugin> plugin = std::move(plugin_result.value());

	if (!config.art_worker_argv.empty())
	{
		std::string error;
		if (!channel.set_cloexec(true, &error))
		{
			SendFailed(channel, protocol::error_code::kInitFailed, error);
			return 1;
		}
		auto installed = InstallArtWorker(instance, config.art_worker_argv);
		if (!installed.ok())
		{
			SendFailed(channel, protocol::error_code::kInitFailed, installed.error().message);
			return 1;
		}
	}

	std::string init_error;
	if (!plugin->init(instance, &init_error))
	{
		SendFailed(channel, protocol::error_code::kInitFailed, init_error);
		return 1;
	}

	protocol::instance::Message ready;
	ready.type = protocol::instance::Type::kReady;
	ready.instance = config.instance_id;
	ready.init_us = NowUs() - start_us;
	if (!Send(channel, ready))
	{
		return 1;
	}

	uint64_t requests = 0;
	while (true)
	{
		std::string frame;
		std::string error;
		if (!protocol::read_frame(channel, &frame, &error))
		{
			// The supervisor closed the channel; nothing left to do.
			DUCKEMU_DEBUG("instance: channel closed: %s", error.c_str());
			return 0;
		}
		protocol::instance::Message message;
		if (!protocol::instance::parse(frame, &message, &error))
		{
			DUCKEMU_ERROR("instance: malformed message: %s", error.c_str());
			return 1;
		}
		if (message.type == protocol::instance::Type::kShutdown)
		{
			return 0;
		}
		if (message.type != protocol::instance::Type::kInvoke)
		{
			DUCKEMU_ERROR("instance: unexpected message type");
			return 1;
		}

		AppRequest request;
		request.op = message.op;
		request.params = message.params;

		AppResult result;
		AppError app_error;
		const uint64_t invoke_start_us = NowUs();
		const bool ok = plugin->invoke(instance, request, &result, &app_error);
		const uint64_t invoke_us = NowUs() - invoke_start_us;
		++requests;

		protocol::instance::Message response;
		response.type = protocol::instance::Type::kResult;
		response.id = message.id;
		response.ok = ok;
		response.invoke_us = invoke_us;
		response.requests = requests;
		if (ok)
		{
			response.result = std::move(result.values);
		}
		else
		{
			response.error.code = app_error.code;
			response.error.message = app_error.message;
		}
		if (!Send(channel, response))
		{
			return 1;
		}
	}
}

} // namespace duckemu::worker
