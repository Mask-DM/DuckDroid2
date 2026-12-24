// SPDX-License-Identifier: GPL-2.0-only
// duckemu_worker modes:
//
//   --instance      the RuntimeInstance host. Spawned by the supervisor; it
//                   creates the only engine in its process.
//   --supervisor    the pool/scheduler. It owns N instance processes and a
//                   frame channel to the System (fd inherited from the parent).
//   --init-so       initialize a library in one runtime without a target plugin.
//   --dex-field-flow  inspect a direct instance getter without starting ART.
//   --export-art-properties  serialize the same bionic property areas for host ART.
//   --exec          start a guest executable from the mounted filesystem.
//   --installed-art run the Application on Android 15 and serve ART requests,
//                   standalone or as the managed backend of --init-so.
//
// The same binary serves both so a target plugin is linked exactly once and
// its world is identical no matter which process loads it.

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <nlohmann/json.hpp>

#include "common/application_uid.hpp"
#include "common/arm64_store.hpp"
#include "common/log/logger.hpp"
#include "runtime/jni/dex/dex_declarations.hpp"
#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/world/art_process.hpp"
#include "runtime/observer/trace/svc_trace.hpp"
#include "runtime/props/property_image.hpp"
#include "runtime/props/property_table.hpp"
#include "runtime/vfs/backends/host_paths.hpp"
#include "runtime/vfs/installed_libraries.hpp"
#include "worker/instance_host.hpp"
#include "worker/worker_process.hpp"

namespace
{

constexpr char kDalvikVm[] = "/apex/com.android.art/bin/dalvikvm64";

void Usage()
{
	std::fprintf(stderr,
		"usage: duckemu_worker --instance --ipc-fd FD --instance-id ID\n"
		"                      --app ID --library PATH [--rom-libc PATH]\n"
		"                      [--library-path DIR]... [--filesystem-root DIR]...\n"
		"                      [--filesystem-write-root DIR] [--property-file PATH]\n"
		"                      [--art-worker EXEC [--art-worker-arg ARG]...]\n"
		"                      [--trace DIR] [--wall-time-ns N] [--monotonic-time-ns N]\n"
		"                      [--store-commit-block N] [--exclusive-monitor a510|a710]\n"
		"   or: duckemu_worker --supervisor --ipc-fd FD\n"
		"                      --app ID --library PATH [--rom-libc PATH]\n"
		"                      [--instances N] [--instance-exec PATH]\n"
		"                      [--library-path DIR]... [--filesystem-root DIR]...\n"
		"                      [--filesystem-write-root DIR] [--property-file PATH]\n"
		"                      [--art-worker EXEC [--art-worker-arg ARG]...]\n"
		"                      [--trace DIR] [--worker-id ID] [--init-timeout-us N]\n"
		"                      [--invoke-timeout-us N] [--backoff-ms N]\n"
		"                      [--max-requests-per-instance N]\n"
		"                      [--store-commit-block N] [--exclusive-monitor a510|a710]\n"
		"                      [--wall-time-ns N] [--monotonic-time-ns N]\n"
		"   or: duckemu_worker --init-so [--app PACKAGE | --apk-install INSTALL_JSON] [--dex-loader PATH]\n"
		"                      [--bind-snapshot LOG [--dex-context CLASS FIELD [--verified-archive FILE]]]\n"
		"                      [--dex-string CLASS FIELD VALUE]...\n"
		"                      (standalone --app with --dex-loader only, FILE is an Android SDK APK verification record)\n"
		"                      --library PATH_OR_NAME [--rom-libc PATH] [--strict-jni]\n"
		"                      [--art-on-demand] [--init-timeout-us N] [--mmap-immutable-roots] [--low-memory]\n"
		"                      [--store-commit-block N] [--exclusive-monitor a510|a710]\n"
		"                      [--library-path DIR]... [--filesystem-root DIR]...\n"
		"                      [--filesystem-write-root DIR] [--property-file PATH]\n"
		"                      [--art-worker EXEC [--art-worker-arg ARG]...]\n"
		"                      [--trace FILE] [--init-monitor DIR] [--wall-time-ns N] [--monotonic-time-ns N]\n"
		"                      [--insn-trace EMPTY_DIR [--insn-gzip] [--insn-limit N] [--insn-offset N --insn-size N]]\n"
		"                      (no instruction count limit when N is zero or --insn-limit is omitted)\n"
		"   or: duckemu_worker --installed-art BOOTCLASSPATH_FILE --apk-install FILE\n"
		"                      --filesystem-root DIR ... --linker-config FILE --property-file FILE\n"
		"                      [--init-so --library PATH_OR_NAME --rom-libc PATH [--art-on-demand] [--art-dex-only]]\n"
		"                      [--art-bind-only] (stop before Application creation)\n"
		"                      [--art-dex-application attach|create] (standalone DEX session)\n"
		"                      [--art-startup-timing] [--runtime-loaders] (Application mode only)\n"
		"                      [--low-memory] [--mmap-immutable-roots] [--init-timeout-us N]\n"
		"                      [--store-commit-block N] [--exclusive-monitor a510|a710]\n"
		"   or: duckemu_worker --export-art-properties FILE DIR\n"
		"   or: duckemu_worker --export-platform-permissions BOOTCLASSPATH_FILE --filesystem-root DIR\n"
		"                      --filesystem-write-root DIR --linker-config FILE --property-file FILE\n"
		"   or: duckemu_worker --exec GUEST_PATH --filesystem-root DIR [--mmap-immutable-roots] [--low-memory]\n"
		"                      [--store-commit-block N] [--exclusive-monitor a510|a710]\n"
		"                      [--filesystem-write-root DIR] [--library-path DIR]...\n"
		"                      [--linker-config FILE] [--exec-env KEY=VALUE]...\n"
		"                      [--apk-install FILE]\n"
		"                      [--init-timeout-us N] [--trace FILE]\n"
		"                      [-- PROGRAM_ARG ...]\n");
}

int InspectField(const char *path, const char *owner, const char *name, const char *signature)
{
	duckemu::runtime::jni::DexDeclarations dex(path);
	auto result = dex.fieldFlow(owner, name, signature);
	if (!result)
	{
		std::fprintf(stderr, "worker: %s\n", result.error().message.c_str());
		return 1;
	}
	const auto &flow = result.value();
	auto writers = nlohmann::json::array();
	for (const auto &site : flow.writes)
	{
		writers.push_back({ { "name", site.name }, { "signature", site.signature },
			{ "pc", site.pc }, { "source", site.source }, { "rejected", site.rejected } });
	}
	const nlohmann::json report = { { "dex_index", flow.dex_index }, { "field_index", flow.field_index },
		{ "field", flow.field }, { "type", flow.type }, { "writes", std::move(writers) } };
	try
	{
		std::puts(report.dump().c_str());
	}
	catch (const nlohmann::json::type_error &)
	{
		std::fprintf(stderr, "worker: field metadata requires UTF-8 names\n");
		return 1;
	}
	return 0;
}

// This command prepares host ART without starting an engine or loading any guest code.
int ExportArtProperties(const std::string &source, std::filesystem::path destination)
{
	namespace fs = std::filesystem;
	namespace props = duckemu::runtime::props;
	auto table = props::PropertyTable::forDevice({});
	if (auto loaded = table.applyFile(source); !loaded.ok())
	{
		std::fprintf(stderr, "worker: %s\n", loaded.error().message.c_str());
		return 1;
	}
	if (table.entries().at("ro.build.version.sdk") != std::to_string(DUCKEMU_ANDROID_API))
	{
		std::fprintf(stderr, "worker: --export-art-properties requires ro.build.version.sdk=%d\n",
			DUCKEMU_ANDROID_API);
		return 1;
	}
	auto images = props::buildImages(table);
	if (!images.ok())
	{
		std::fprintf(stderr, "worker: %s\n", images.error().message.c_str());
		return 1;
	}

	// Publish all three areas together and never replace an existing directory.
	if (!destination.has_filename()) destination = destination.parent_path();
	auto staging = (destination.parent_path() / ".properties-XXXXXX").string();
	if (!::mkdtemp(staging.data()))
	{
		std::fprintf(stderr, "worker: cannot stage properties for %s: %s\n",
			destination.c_str(), std::strerror(errno));
		return 1;
	}
	auto write = [&](const std::string &name, const std::vector<uint8_t> &data) {
		const auto path = fs::path(staging) / name;
		std::ofstream file(path, std::ios::binary);
		file.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
		file.close();
		return file && ::chmod(path.c_str(), 0444) == 0;
	};
	const auto &areas = images.value();
	if (write("property_info", areas.property_info) && write("properties_serial", areas.serial_area) &&
		write(areas.context, areas.context_area) && ::chmod(staging.c_str(), 0755) == 0 &&
		::syscall(SYS_renameat2, AT_FDCWD, staging.c_str(), AT_FDCWD, destination.c_str(), RENAME_NOREPLACE) == 0)
		return 0;

	std::fprintf(stderr, "worker: cannot export properties to %s: %s\n", destination.c_str(), std::strerror(errno));
	std::error_code error;
	fs::remove_all(staging, error);
	if (error) std::fprintf(stderr, "worker: cannot clean %s: %s\n", staging.c_str(), error.message().c_str());
	return 1;
}

bool TakeValue(int argc, char **argv, int *index, const char *name, std::string *out)
{
	if (*index + 1 >= argc)
	{
		std::fprintf(stderr, "worker: %s needs a value\n", name);
		return false;
	}
	*out = argv[++(*index)];
	return true;
}

bool ValidDexFieldTarget(std::string_view owner, std::string_view field)
{
	// DEX 040 permits spaces in simple names. The verified DEX determines
	// whether the named field exists and has the required type.
	const auto simple = [](unsigned char c) {
		return std::isalnum(c) || c == '_' || c == '$' || c == '-' || c == ' ' || c >= 0x80;
	};
	return duckemu::runtime::jni::validInternalClassName(owner) &&
		std::all_of(owner.begin(), owner.end(), [simple](unsigned char c) { return c == '/' || simple(c); }) &&
		!field.empty() && std::all_of(field.begin(), field.end(), simple);
}

bool ParseU64(const std::string &text, uint64_t *out)
{
	// Unsigned decimal options must not wrap negative arguments into range.
	uint64_t value;
	const auto *end = text.data() + text.size();
	const auto parsed = std::from_chars(text.data(), end, value);
	if (parsed.ec != std::errc{} || parsed.ptr != end)
	{
		return false;
	}
	*out = static_cast<uint64_t>(value);
	return true;
}

struct Arguments
{
	bool instance_mode = false;
	bool supervisor_mode = false;
	bool init_so_mode = false;
	bool strict_jni = false;
	bool art_on_demand = false;
	bool has_ipc_fd = false;
	int ipc_fd = -1;
	int art_report_fd = -1;
	int art_monitor_fd = -1;
	std::shared_ptr<duckemu::runtime::observer::RunMonitor> monitor;

	std::string instance_id;
	std::string worker_id;
	std::string app;
	std::string executable;
	std::vector<std::string> executable_args;
	std::vector<std::string> executable_env;
	std::string library;
	std::string rom_libc;
	std::vector<std::string> library_paths;
	std::vector<std::string> filesystem_roots;
	bool mmap_immutable_roots = false;
	bool low_memory = false;
	uint32_t store_commit_block_bytes = duckemu::kDefaultStoreCommitBlockBytes;
	duckemu::ExclusiveMonitor exclusive_monitor = duckemu::kDefaultExclusiveMonitor;
	std::string filesystem_write_root;
	std::string property_file;
	std::string linker_config;
	std::string apk_install;
	std::optional<uint32_t> app_uid;
	std::string dex_loader_path;
	std::optional<std::string> bind_snapshot_path;
	std::optional<std::pair<std::string, std::string>> dex_context;
	std::optional<std::string> verified_archive_path;
	std::map<std::pair<std::string, std::string>, std::string> dex_strings;
	std::string installed_art;
	std::string permission_export;
	std::string package_cache;
	bool art_startup_timing = false;
	bool art_attach_only = false;
	bool art_bind_only = false;
	std::string art_dex_application;
	std::string art_method_trace;
	bool runtime_loaders = false;
	bool art_dex_only = false;
	std::optional<duckemu::runtime::jni::ApkInstallContext> apk_context;
	std::shared_ptr<const duckemu::runtime::vfs::ApkLibraries> apk_libraries;
	std::string art_worker_executable;
	std::vector<std::string> art_worker_arguments;
	bool has_random_seed = false;
	uint64_t random_seed = 0;
	std::string trace;
	std::string init_monitor;
	std::string insn_directory;
	bool insn_gzip = false;
	std::optional<uint64_t> insn_limit, insn_offset, insn_size;
	std::string instance_exec;
	uint32_t instances = 1;
	uint64_t init_timeout_us = duckemu::runtime::Initialization::defaultTimeoutUs;
	uint64_t invoke_timeout_us = 5ull * 1000 * 1000;
	uint64_t backoff_ms = 100;
	uint32_t max_requests_per_instance = 0;
	bool has_wall_time = false;
	uint64_t wall_time_ns = 0;
	bool has_monotonic_time = false;
	uint64_t monotonic_time_ns = 0;

	std::vector<std::string> artWorkerCommand() const
	{
		if (art_worker_executable.empty())
		{
			return {};
		}
		std::vector<std::string> command{ art_worker_executable };
		command.insert(command.end(), art_worker_arguments.begin(), art_worker_arguments.end());
		return command;
	}
};

bool ParseArguments(int argc, char **argv, Arguments *arguments)
{
	for (int index = 1; index < argc; ++index)
	{
		const std::string argument = argv[index];
		std::string value;
		uint64_t number = 0;

		if (argument == "--instance")
		{
			arguments->instance_mode = true;
		}
		else if (argument == "--supervisor")
		{
			arguments->supervisor_mode = true;
		}
		else if (argument == "--art-on-demand")
		{
			arguments->art_on_demand = true;
		}
		else if (argument == "--strict-jni")
		{
			arguments->strict_jni = true;
		}
		else if (argument == "--init-so")
		{
			arguments->init_so_mode = true;
		}
		else if (argument == "--art-app-uid")
		{
			if (arguments->app_uid || !TakeValue(argc, argv, &index, "--art-app-uid", &value) ||
				!ParseU64(value, &number) || !duckemu::isApplicationUid(number))
			{
				std::fprintf(stderr, "worker: invalid ART application UID\n");
				return false;
			}
			arguments->app_uid = static_cast<uint32_t>(number);
		}
		else if (argument == "--art-report-fd" || argument == "--art-monitor-fd")
		{
			const bool report = argument == "--art-report-fd";
			auto &fd = report ? arguments->art_report_fd : arguments->art_monitor_fd;
			if (fd >= 0 || !TakeValue(argc, argv, &index, argument.c_str(), &value) ||
				!ParseU64(value, &number) || number <= STDERR_FILENO || number > std::numeric_limits<int>::max())
			{
				std::fprintf(stderr, "worker: invalid ART %s descriptor\n", report ? "report" : "monitor");
				return false;
			}
			fd = static_cast<int>(number);
		}
		else if (argument == "--ipc-fd")
		{
			if (!TakeValue(argc, argv, &index, "--ipc-fd", &value) || !ParseU64(value, &number) ||
				number > 1u << 20)
			{
				std::fprintf(stderr, "worker: --ipc-fd needs a file descriptor number\n");
				return false;
			}
			arguments->ipc_fd = static_cast<int>(number);
			arguments->has_ipc_fd = true;
		}
		else if (argument == "--instance-id")
		{
			if (!TakeValue(argc, argv, &index, "--instance-id", &arguments->instance_id))
			{
				return false;
			}
		}
		else if (argument == "--worker-id")
		{
			if (!TakeValue(argc, argv, &index, "--worker-id", &arguments->worker_id))
			{
				return false;
			}
		}
		else if (argument == "--app")
		{
			if (!TakeValue(argc, argv, &index, "--app", &arguments->app))
			{
				return false;
			}
		}
		else if (argument == "--library")
		{
			if (!TakeValue(argc, argv, &index, "--library", &arguments->library))
			{
				return false;
			}
		}
		else if (argument == "--rom-libc")
		{
			if (!TakeValue(argc, argv, &index, "--rom-libc", &arguments->rom_libc) || arguments->rom_libc.empty())
			{
				return false;
			}
		}
		else if (argument == "--instance-exec")
		{
			if (!TakeValue(argc, argv, &index, "--instance-exec", &arguments->instance_exec))
			{
				return false;
			}
		}
		else if (argument == "--library-path")
		{
			if (!TakeValue(argc, argv, &index, "--library-path", &value))
			{
				return false;
			}
			arguments->library_paths.push_back(value);
		}
		else if (argument == "--low-memory")
		{
			arguments->low_memory = true;
		}
		else if (argument == "--mmap-immutable-roots")
		{
			arguments->mmap_immutable_roots = true;
		}
		else if (argument == "--store-commit-block")
		{
			if (!TakeValue(argc, argv, &index, "--store-commit-block", &value) ||
				!ParseU64(value, &number) || !duckemu::validStoreCommitBlockBytes(number))
			{
				std::fprintf(stderr, "worker: --store-commit-block needs 16 or 32\n");
				return false;
			}
			arguments->store_commit_block_bytes = static_cast<uint32_t>(number);
		}
		else if (argument == "--exclusive-monitor")
		{
			using duckemu::ExclusiveMonitor;
			if (!TakeValue(argc, argv, &index, "--exclusive-monitor", &value)) return false;
			if (value == exclusiveMonitorName(ExclusiveMonitor::A510))
				arguments->exclusive_monitor = ExclusiveMonitor::A510;
			else if (value == exclusiveMonitorName(ExclusiveMonitor::A710))
				arguments->exclusive_monitor = ExclusiveMonitor::A710;
			else
			{
				std::fprintf(stderr, "worker: --exclusive-monitor needs a510 or a710\n");
				return false;
			}
		}
		else if (argument == "--filesystem-root")
		{
			if (!TakeValue(argc, argv, &index, "--filesystem-root", &value))
			{
				return false;
			}
			arguments->filesystem_roots.push_back(value);
		}
		else if (argument == "--filesystem-write-root")
		{
			if (!TakeValue(argc, argv, &index, "--filesystem-write-root", &value))
			{
				return false;
			}
			arguments->filesystem_write_root = value;
		}
		else if (argument == "--property-file")
		{
			if (!TakeValue(argc, argv, &index, "--property-file", &arguments->property_file))
			{
				return false;
			}
		}
		else if (argument == "--linker-config")
		{
			if (!TakeValue(argc, argv, &index, "--linker-config", &arguments->linker_config))
			{
				return false;
			}
		}
		else if (argument == "--exec")
		{
			if (!TakeValue(argc, argv, &index, "--exec", &arguments->executable) ||
				!arguments->executable.starts_with('/'))
			{
				std::fprintf(stderr, "worker: --exec requires an absolute guest path\n");
				return false;
			}
		}
		else if (argument == "--exec-env")
		{
			if (!TakeValue(argc, argv, &index, "--exec-env", &value) ||
				value.find('=') == std::string::npos || value.starts_with('='))
			{
				std::fprintf(stderr, "worker: --exec-env requires KEY=VALUE\n");
				return false;
			}
			arguments->executable_env.push_back(value);
		}
		else if (argument == "--")
		{
			if (arguments->executable.empty())
			{
				std::fprintf(stderr, "worker: program arguments require --exec\n");
				return false;
			}
			arguments->executable_args.assign(argv + index + 1, argv + argc);
			break;
		}
		else if (argument == "--apk-install")
		{
			if (!TakeValue(argc, argv, &index, "--apk-install", &arguments->apk_install) ||
				arguments->apk_install.empty())
			{
				return false;
			}
		}
		else if (argument == "--dex-loader")
		{
			if (!arguments->dex_loader_path.empty() ||
				!TakeValue(argc, argv, &index, "--dex-loader", &arguments->dex_loader_path) ||
				arguments->dex_loader_path.empty())
			{
				std::fprintf(stderr, "worker: specify --dex-loader once with a nonempty path\n");
				return false;
			}
		}
		else if (argument == "--bind-snapshot" || argument == "--verified-archive")
		{
			const bool archive = argument == "--verified-archive";
			auto &path = archive ? arguments->verified_archive_path : arguments->bind_snapshot_path;
			if (path || !TakeValue(argc, argv, &index, argument.c_str(), &value) || value.empty())
			{
				std::fprintf(stderr, "worker: specify %s once with a nonempty %s path\n",
					argument.c_str(), archive ? "metadata file" : "log");
				return false;
			}
			path = std::move(value);
		}
		else if (argument == "--dex-string" || argument == "--dex-context")
		{
			const bool context = argument == "--dex-context";
			const char *option = context ? "--dex-context" : "--dex-string";
			std::pair<std::string, std::string> target;
			if (!TakeValue(argc, argv, &index, option, &target.first) ||
				!TakeValue(argc, argv, &index, option, &target.second) ||
				(!context && !TakeValue(argc, argv, &index, option, &value)))
				return false;
			if (!ValidDexFieldTarget(target.first, target.second))
			{
				std::fprintf(stderr, "worker: %s needs an internal class name and field name\n", option);
				return false;
			}
			if (context)
			{
				if (arguments->dex_context)
				{
					std::fprintf(stderr, "worker: specify --dex-context once\n");
					return false;
				}
				arguments->dex_context = std::move(target);
			}
			else if (!arguments->dex_strings.emplace(std::move(target), std::move(value)).second)
			{
				std::fprintf(stderr, "worker: duplicate --dex-string for the same class and field\n");
				return false;
			}
		}
		else if (argument == "--art-dex-application")
		{
			if (!arguments->art_dex_application.empty() ||
				!TakeValue(argc, argv, &index, "--art-dex-application", &arguments->art_dex_application) ||
				(arguments->art_dex_application != "attach" && arguments->art_dex_application != "create"))
			{
				std::fprintf(stderr, "worker: --art-dex-application requires one stage (attach or create)\n");
				return false;
			}
		}
		else if (argument == "--art-bind-only")
		{
			if (arguments->art_bind_only)
			{
				std::fprintf(stderr, "worker: repeated --art-bind-only\n");
				return false;
			}
			arguments->art_bind_only = true;
		}
		else if (argument == "--art-dex-only")
		{
			arguments->art_dex_only = true;
		}
		else if (argument == "--art-package-cache")
		{
			if (!arguments->package_cache.empty() ||
				!TakeValue(argc, argv, &index, "--art-package-cache", &arguments->package_cache) ||
				(arguments->package_cache != "read" && arguments->package_cache != "write"))
			{
				std::fprintf(stderr, "worker: expected one ART package cache direction\n");
				return false;
			}
		}
		else if (argument == "--art-method-trace-file")
		{
			auto &name = arguments->art_method_trace;
			if (!name.empty() || !TakeValue(argc, argv, &index, "--art-method-trace-file", &name) ||
				name.size() != 21 || !name.starts_with("duck-art-") || !name.ends_with(".trace") ||
				name.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 9) != 15)
			{
				std::fprintf(stderr, "worker: invalid --art-method-trace-file\n");
				return false;
			}
		}
		else if (argument == "--art-attach-only")
		{
			if (arguments->art_attach_only)
			{
				std::fprintf(stderr, "worker: repeated --art-attach-only\n");
				return false;
			}
			arguments->art_attach_only = true;
		}
		else if (argument == "--art-startup-timing")
		{
			arguments->art_startup_timing = true;
		}
		else if (argument == "--runtime-loaders")
		{
			if (arguments->runtime_loaders)
			{
				std::fprintf(stderr, "worker: repeated --runtime-loaders\n");
				return false;
			}
			arguments->runtime_loaders = true;
		}
		else if (argument == "--installed-art" || argument == "--export-platform-permissions")
		{
			auto &path = argument == "--installed-art" ? arguments->installed_art : arguments->permission_export;
			if (!path.empty() || !TakeValue(argc, argv, &index, argument.c_str(), &path) || path.empty())
			{
				std::fprintf(stderr, "worker: %s needs one boot class path file\n", argument.c_str());
				return false;
			}
		}
		else if (argument == "--art-worker")
		{
			if (!TakeValue(argc, argv, &index, "--art-worker", &arguments->art_worker_executable))
			{
				return false;
			}
			if (arguments->art_worker_executable.empty())
			{
				std::fprintf(stderr, "worker: --art-worker needs a nonempty executable\n");
				return false;
			}
		}
		else if (argument == "--art-worker-arg")
		{
			if (!TakeValue(argc, argv, &index, "--art-worker-arg", &value))
			{
				return false;
			}
			arguments->art_worker_arguments.push_back(value);
		}
		else if (argument == "--random-seed")
		{
			if (!TakeValue(argc, argv, &index, "--random-seed", &value) ||
				!ParseU64(value, &arguments->random_seed))
			{
				std::fprintf(stderr, "worker: --random-seed needs a number\n");
				return false;
			}
			arguments->has_random_seed = true;
		}
		else if (argument == "--init-monitor" || argument == "--insn-trace")
		{
			auto &dir = argument == "--init-monitor" ? arguments->init_monitor : arguments->insn_directory;
			if (!dir.empty() || index + 1 >= argc || !*argv[index + 1] ||
				std::string_view(argv[index + 1]).starts_with("--"))
			{
				std::fprintf(stderr, "worker: %s requires one directory and may only be given once\n",
					argument.c_str());
				return false;
			}
			dir = argv[++index];
		}
		else if (argument == "--insn-gzip")
		{
			if (arguments->insn_gzip)
			{
				std::fprintf(stderr, "worker: --insn-gzip may only be given once\n");
				return false;
			}
			arguments->insn_gzip = true;
		}
		else if (argument == "--insn-limit" || argument == "--insn-offset" || argument == "--insn-size")
		{
			auto &field = argument == "--insn-limit" ? arguments->insn_limit :
				argument == "--insn-offset" ? arguments->insn_offset : arguments->insn_size;
			if (field || !TakeValue(argc, argv, &index, argument.c_str(), &value) || !ParseU64(value, &number))
			{
				std::fprintf(stderr, "worker: %s needs one unsigned decimal integer\n", argument.c_str());
				return false;
			}
			field = number;
		}
		else if (argument == "--trace")
		{
			if (!TakeValue(argc, argv, &index, "--trace", &arguments->trace))
			{
				return false;
			}
		}
		else if (argument == "--instances")
		{
			if (!TakeValue(argc, argv, &index, "--instances", &value) || !ParseU64(value, &number) ||
				number == 0 || number > 1024)
			{
				std::fprintf(stderr, "worker: --instances needs a number in 1..1024\n");
				return false;
			}
			arguments->instances = static_cast<uint32_t>(number);
		}
		else if (argument == "--init-timeout-us")
		{
			if (!TakeValue(argc, argv, &index, "--init-timeout-us", &value) ||
				!ParseU64(value, &arguments->init_timeout_us))
			{
				std::fprintf(stderr, "worker: --init-timeout-us needs a number\n");
				return false;
			}
		}
		else if (argument == "--invoke-timeout-us")
		{
			if (!TakeValue(argc, argv, &index, "--invoke-timeout-us", &value) ||
				!ParseU64(value, &arguments->invoke_timeout_us))
			{
				std::fprintf(stderr, "worker: --invoke-timeout-us needs a number\n");
				return false;
			}
		}
		else if (argument == "--backoff-ms")
		{
			if (!TakeValue(argc, argv, &index, "--backoff-ms", &value) ||
				!ParseU64(value, &arguments->backoff_ms))
			{
				std::fprintf(stderr, "worker: --backoff-ms needs a number\n");
				return false;
			}
		}
		else if (argument == "--max-requests-per-instance")
		{
			if (!TakeValue(argc, argv, &index, "--max-requests-per-instance", &value) ||
				!ParseU64(value, &number) || number > 0xFFFFFFFFULL)
			{
				std::fprintf(stderr, "worker: --max-requests-per-instance needs a number\n");
				return false;
			}
			arguments->max_requests_per_instance = static_cast<uint32_t>(number);
		}
		else if (argument == "--wall-time-ns")
		{
			if (!TakeValue(argc, argv, &index, "--wall-time-ns", &value) ||
				!ParseU64(value, &arguments->wall_time_ns))
			{
				std::fprintf(stderr, "worker: --wall-time-ns needs a number\n");
				return false;
			}
			arguments->has_wall_time = true;
		}
		else if (argument == "--monotonic-time-ns")
		{
			if (!TakeValue(argc, argv, &index, "--monotonic-time-ns", &value) ||
				!ParseU64(value, &arguments->monotonic_time_ns))
			{
				std::fprintf(stderr, "worker: --monotonic-time-ns needs a number\n");
				return false;
			}
			arguments->has_monotonic_time = true;
		}
		else
		{
			std::fprintf(stderr, "worker: unknown argument %s\n", argument.c_str());
			return false;
		}
	}
	return true;
}

bool Validate(const Arguments &arguments)
{
	if (!arguments.init_monitor.empty() && !arguments.init_so_mode)
	{
		std::fprintf(stderr, "worker: --init-monitor requires --init-so\n");
		return false;
	}
	if (!arguments.insn_directory.empty() || arguments.insn_gzip || arguments.insn_limit || arguments.insn_offset || arguments.insn_size)
	{
		if (arguments.insn_directory.empty() || !arguments.init_so_mode)
		{
			std::fprintf(stderr, "worker: instruction recording requires --init-so --insn-trace DIR\n");
			return false;
		}
		if (arguments.insn_offset.has_value() != arguments.insn_size.has_value() ||
			(arguments.insn_size && (!*arguments.insn_size || *arguments.insn_size % 4 ||
				*arguments.insn_offset % 4 || *arguments.insn_offset > UINT64_MAX - *arguments.insn_size)))
		{
			std::fprintf(stderr, "worker: provide --insn-offset and --insn-size together as a nonempty aligned range\n");
			return false;
		}
	}
	const bool installed = !arguments.installed_art.empty();
	const bool exporting = !arguments.permission_export.empty();
	if (!arguments.package_cache.empty() && (!installed || arguments.art_dex_only || arguments.init_so_mode ||
		arguments.art_report_fd < 0))
	{
		std::fprintf(stderr, "worker: ART package cache requires the internal installed Application channel\n");
		return false;
	}
	if (exporting && (installed || arguments.init_so_mode || !arguments.apk_install.empty() ||
		!arguments.executable.empty() || !arguments.executable_args.empty() || !arguments.executable_env.empty() ||
		arguments.filesystem_write_root.empty() || arguments.property_file.empty() || arguments.linker_config.empty() ||
		!arguments.app.empty() || arguments.art_report_fd >= 0 || arguments.art_monitor_fd >= 0))
	{
		std::fprintf(stderr, "worker: --export-platform-permissions requires a separate write root, linker "
			"config and property file, without an APK or another ART command\n");
		return false;
	}
	if (!arguments.dex_loader_path.empty() &&
		(!arguments.init_so_mode || installed || !arguments.art_worker_executable.empty()))
	{
		std::fprintf(stderr, "worker: --dex-loader requires --init-so without ART\n");
		return false;
	}
	if (arguments.verified_archive_path && !arguments.dex_context)
	{
		std::fprintf(stderr, "worker: --verified-archive requires --dex-context\n");
		return false;
	}
	if (arguments.dex_context && !arguments.bind_snapshot_path)
	{
		std::fprintf(stderr, "worker: --dex-context requires --bind-snapshot\n");
		return false;
	}
	if ((arguments.bind_snapshot_path || !arguments.dex_strings.empty()) &&
		(arguments.dex_loader_path.empty() || arguments.app.empty() || !arguments.apk_install.empty()))
	{
		std::fprintf(stderr, "worker: %s requires --init-so --app --dex-loader without --apk-install\n",
			arguments.bind_snapshot_path ? "--bind-snapshot" : "--dex-string");
		return false;
	}
	// The MCP parent can own the native SO and launch only the DEX backend.
	// Its private report socket is validated below like the Application worker's.
	if (arguments.art_dex_only && (!installed || (!arguments.init_so_mode && arguments.art_report_fd < 0)))
	{
		std::fprintf(stderr, "worker: --art-dex-only requires --installed-art and --init-so or the internal ART channel\n");
		return false;
	}
	if (!arguments.art_dex_application.empty() && (!installed || arguments.init_so_mode ||
		arguments.art_dex_only || arguments.art_bind_only || arguments.art_attach_only ||
		arguments.art_startup_timing || arguments.runtime_loaders || arguments.art_report_fd >= 0 ||
		!arguments.package_cache.empty()))
	{
		std::fprintf(stderr, "worker: --art-dex-application requires standalone --installed-art without other ART modes\n");
		return false;
	}
	// The on-demand library peer uses the ordinary handshake even with an error-report FD.
	if (arguments.art_bind_only && (!installed || arguments.art_dex_only || arguments.art_attach_only ||
		arguments.art_startup_timing || arguments.runtime_loaders || !arguments.package_cache.empty()))
	{
		std::fprintf(stderr, "worker: --art-bind-only requires --installed-art without DEX-only, Application "
			"options or package cache\n");
		return false;
	}
	if (arguments.runtime_loaders && (!installed || arguments.art_dex_only))
	{
		std::fprintf(stderr, "worker: --runtime-loaders requires --installed-art in Application mode\n");
		return false;
	}
	if (!arguments.art_method_trace.empty() && (!arguments.art_startup_timing ||
		arguments.init_so_mode || arguments.art_report_fd < 0))
	{
		std::fprintf(stderr, "worker: --art-method-trace-file requires a timed internal Application worker\n");
		return false;
	}
	if (arguments.art_attach_only && (!arguments.art_startup_timing || arguments.init_so_mode ||
		arguments.art_report_fd < 0 || !arguments.package_cache.empty()))
	{
		std::fprintf(stderr, "worker: --art-attach-only requires a timed internal Application worker without package cache\n");
		return false;
	}
	if (arguments.art_startup_timing && (!installed || arguments.art_dex_only))
	{
		std::fprintf(stderr, "worker: --art-startup-timing requires --installed-art in Application mode\n");
		return false;
	}
	if (installed && (arguments.apk_install.empty() || arguments.filesystem_roots.empty() ||
		arguments.property_file.empty() || arguments.linker_config.empty() ||
		!arguments.executable.empty() || !arguments.executable_env.empty() ||
		!arguments.art_worker_executable.empty() || !arguments.art_worker_arguments.empty()))
	{
		std::fprintf(stderr, "worker: --installed-art requires --apk-install, --filesystem-root, "
			"--linker-config and --property-file and supplies its own executable and ART command\n");
		return false;
	}
	const bool exec_mode = exporting || !arguments.executable.empty() || (installed && !arguments.init_so_mode);
	// Only the nested ART process inherits an already validated installation.
	// A caller supplying --apk-install must always use the record's own UID.
	const bool nested_monitor = !installed && arguments.art_monitor_fd >= 0;
	if (arguments.app_uid || nested_monitor)
	{
		int type = 0;
		socklen_t size = sizeof(type);
		if ((nested_monitor && arguments.art_report_fd < 0) || arguments.executable != kDalvikVm ||
			arguments.app.empty() || !arguments.apk_install.empty() ||
			::getsockopt(STDIN_FILENO, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM)
		{
			std::fprintf(stderr, "worker: expected an internal ART child for --art-app-uid or --art-monitor-fd\n");
			return false;
		}
	}
	if (arguments.art_report_fd >= 0)
	{
		int type = 0;
		socklen_t size = sizeof(type);
		if (!exec_mode || ::getsockopt(arguments.art_report_fd, SOL_SOCKET, SO_TYPE, &type, &size) ||
			type != SOCK_SEQPACKET || ::fcntl(arguments.art_report_fd, F_SETFD, FD_CLOEXEC) < 0)
		{
			std::fprintf(stderr, "worker: expected a private ART report socket in executable mode\n");
			return false;
		}
	}
	const int modes = arguments.instance_mode + arguments.supervisor_mode + arguments.init_so_mode + exec_mode;
	if (modes != 1)
	{
		std::fprintf(stderr, "worker: choose exactly one of --instance / --supervisor / --init-so / --exec\n");
		return false;
	}
	if (arguments.low_memory && !exec_mode && !arguments.init_so_mode)
	{
		std::fprintf(stderr, "worker: --low-memory requires --exec or --init-so\n");
		return false;
	}
	if (arguments.mmap_immutable_roots && ((!exec_mode && !arguments.init_so_mode) ||
		(arguments.filesystem_roots.empty() && arguments.apk_install.empty())))
	{
		std::fprintf(stderr, "worker: --mmap-immutable-roots requires --exec or --init-so with read-only roots\n");
		return false;
	}
	if (arguments.art_on_demand &&
		(!arguments.init_so_mode || (!installed && arguments.art_worker_executable.empty())))
	{
		std::fprintf(stderr, "worker: --art-on-demand requires --init-so and --art-worker or --installed-art\n");
		return false;
	}
	if (arguments.init_so_mode && arguments.init_timeout_us == 0)
	{
		std::fprintf(stderr, "worker: --init-so requires a positive --init-timeout-us\n");
		return false;
	}
	if (arguments.strict_jni && !arguments.init_so_mode)
	{
		std::fprintf(stderr, "worker: --strict-jni requires --init-so\n");
		return false;
	}
	if (exec_mode)
	{
		if (arguments.filesystem_roots.empty() || arguments.has_ipc_fd ||
			!arguments.library.empty() || !arguments.rom_libc.empty() || !arguments.art_worker_executable.empty() ||
			!arguments.art_worker_arguments.empty())
		{
			std::fprintf(stderr, "worker: --exec requires a mounted filesystem and standalone program options\n");
			return false;
		}
		return true;
	}
	if (!installed && (!arguments.executable_env.empty() || !arguments.linker_config.empty()))
	{
		std::fprintf(stderr, "worker: --exec-env and --linker-config require --exec\n");
		return false;
	}
	if (arguments.init_so_mode && arguments.has_ipc_fd)
	{
		std::fprintf(stderr, "worker: --init-so does not use --ipc-fd\n");
		return false;
	}
	if ((!arguments.init_so_mode && !arguments.has_ipc_fd) ||
		(arguments.app.empty() && arguments.apk_install.empty()) || arguments.library.empty() ||
		(installed && arguments.rom_libc.empty()))
	{
		Usage();
		return false;
	}
	if (!arguments.apk_install.empty() && !arguments.init_so_mode)
	{
		std::fprintf(stderr, "worker: --apk-install requires --init-so or --exec\n");
		return false;
	}
	if (arguments.instance_mode && arguments.instance_id.empty())
	{
		std::fprintf(stderr, "worker: --instance needs --instance-id\n");
		return false;
	}
	if (!arguments.art_worker_arguments.empty() && arguments.art_worker_executable.empty())
	{
		std::fprintf(stderr, "worker: --art-worker-arg needs --art-worker\n");
		return false;
	}
	return true;
}

using duckemu::runtime::jni::ArtInputIssue;

// Called only on a failed read or validation. Standalone commands keep their
// stderr explanation. The managed child additionally returns a bounded receipt.
bool InputFailure(const Arguments &args, ArtInputIssue issue, int os_error = 0)
{
	if (args.monitor) args.monitor->record(0, 0, 0, "worker", "input", "failed", static_cast<int>(issue), os_error);
	duckemu::runtime::jni::sendArtInputError(args.art_report_fd, issue, os_error);
	return false;
}

bool ValidateInstalledPaths(const Arguments &args, const duckemu::runtime::jni::ApkInstallContext &app)
{
	// ContextImpl derives these directories from ApplicationInfo. Reject
	// records that would give local JavaWorld and the framework different paths.
	if (app.package_name == "." || app.package_name == ".." ||
		app.package_name.find_first_of("/:\r\n") != std::string::npos ||
		app.package_name.find('\0') != std::string::npos ||
		app.source_dir.find('\0') != std::string::npos ||
		!app.source_dir.starts_with("/data/app/") || !app.source_dir.ends_with("/base.apk") ||
		std::filesystem::path(app.source_dir).lexically_normal().string() != app.source_dir ||
		app.public_source_dir != app.source_dir ||
		app.native_library_dir != app.source_dir.substr(0, app.source_dir.rfind('/')) + "/lib/arm64" ||
		app.data_dir != "/data/user/0/" + app.package_name ||
		app.device_protected_data_dir != "/data/user_de/0/" + app.package_name ||
		app.files_dir != app.data_dir + "/files" || app.cache_dir != app.data_dir + "/cache" ||
		app.code_cache_dir != app.data_dir + "/code_cache" || app.no_backup_dir != app.data_dir + "/no_backup")
	{
		std::fprintf(stderr, "worker: inconsistent Android user 0 installation paths for --installed-art\n");
		return InputFailure(args, ArtInputIssue::InstallInvalid);
	}
	return true;
}

// Deployment and application startup must see the same boot class path, VM
// options and properties. A deployment has no APK or application data paths.
bool ConfigureFrameworkArt(Arguments &args, const duckemu::runtime::jni::ApkInstallContext *app,
	std::string_view primary_abi = {})
{
	const auto &boot = app ? args.installed_art : args.permission_export;
	errno = 0;
	std::ifstream input(boot);
	if (!input)
	{
		const int number = errno;
		std::fprintf(stderr, "worker: cannot open boot class path file %s\n", boot.c_str());
		return InputFailure(args, ArtInputIssue::BootPathOpen, number);
	}
	std::string bcp;
	const bool single_line = std::getline(input, bcp) && input.peek() == std::char_traits<char>::eof();
	if (input.bad())
	{
		std::fprintf(stderr, "worker: cannot read boot class path file %s\n", boot.c_str());
		return InputFailure(args, ArtInputIssue::BootPathRead);
	}
	if (!single_line)
	{
		std::fprintf(stderr, "worker: expected one boot class path line in %s\n", boot.c_str());
		return InputFailure(args, ArtInputIssue::BootPathInvalid);
	}
	if (bcp.ends_with('\r')) bcp.pop_back();
	constexpr char jar[] = "/system/framework/duck-host.jar";
	for (size_t pos = 0;;)
	{
		const size_t end = bcp.find(':', pos);
		const auto path = std::string_view(bcp).substr(pos, end - pos);
		if (!path.starts_with('/') || path == jar || path.find('\0') != path.npos)
		{
			std::fprintf(stderr, "worker: expected absolute boot entries without %s\n", jar);
			return InputFailure(args, ArtInputIssue::BootPathInvalid);
		}
		if (end == bcp.npos) break;
		pos = end + 1;
	}
	bcp += std::string(":") + jar;
	if (app && !ValidateInstalledPaths(args, *app)) return false;

	std::vector<std::string> env{ "BOOTCLASSPATH=" + bcp, "ANDROID_ROOT=/system",
		"ANDROID_ART_ROOT=/apex/com.android.art", "ANDROID_DATA=/data",
		"ANDROID_I18N_ROOT=/apex/com.android.i18n", "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata" };
	// The guest ABI and the bootstrap VM use the build target. HostAppProcess
	// binds the APK's own target SDK separately after parsing the manifest.
	const std::string platform_sdk = std::to_string(DUCKEMU_ANDROID_API);
	duckemu::runtime::props::PropertyTable properties;
	if (auto loaded = properties.applyFile(args.property_file); !loaded.ok())
	{
		std::fprintf(stderr, "worker: %s\n", loaded.error().message.c_str());
		return InputFailure(args, duckemu::runtime::jni::propertyInputIssue(loaded.error().code));
	}
	if (auto sdk = properties.entries().find("ro.build.version.sdk");
		sdk != properties.entries().end() && sdk->second != platform_sdk)
	{
		std::fprintf(stderr, "worker: --installed-art requires ro.build.version.sdk=%s when specified\n",
			platform_sdk.c_str());
		return InputFailure(args, ArtInputIssue::PropertiesInvalid);
	}
	struct HeapOption
	{
		const char *property;
		const char *option;
		const char *fallback;
	};
	static constexpr HeapOption heap_options[] = {
		{ "dalvik.vm.heapstartsize", "-Xms", "4m" },
		{ "dalvik.vm.heapsize", "-Xmx", "64m" },
		{ "dalvik.vm.heapgrowthlimit", "-XX:HeapGrowthLimit=", "" },
		{ "dalvik.vm.heapminfree", "-XX:HeapMinFree=", "" },
		{ "dalvik.vm.heapmaxfree", "-XX:HeapMaxFree=", "" },
		{ "dalvik.vm.heaptargetutilization", "-XX:HeapTargetUtilization=", "" },
	};
	std::vector<std::string> program{ "-Xint" };
	// Only the built-in parent understands startup records. Keep the standalone
	// worker's stdout and the DEX-only protocol unchanged.
	// The bind-only peer has no attach or onCreate checkpoints. Its first
	// response is the ordinary class handshake.
	if (!args.art_dex_only && !args.art_bind_only && (args.init_so_mode || args.art_report_fd >= 0))
	{
		program.emplace_back("-Dduckdroid.art.report=true");
		program.emplace_back("-Dduckdroid.art.factory=true");
		if (args.art_startup_timing && !args.init_so_mode)
			program.emplace_back("-Dduckdroid.art.lifecycle=true");
		if (!args.art_method_trace.empty())
		{
			program.emplace_back("-Xplugin:libopenjdkjvmti.so");
			program.emplace_back("-Dduckdroid.art.methodTrace=" + args.art_method_trace);
		}
	}
	if (!primary_abi.empty())
		program.emplace_back("-Dduckdroid.art.primaryCpuAbi=" + std::string(primary_abi));
	if (!args.package_cache.empty())
		program.emplace_back("-Dduckdroid.art.packageCache=" + args.package_cache);
	for (const auto &entry : heap_options)
	{
		const auto value = properties.entries().find(entry.property);
		// Both package binding and the Application lifecycle apply the manifest heap policy.
		const std::string_view setting = args.art_dex_only || value == properties.entries().end() || value->second.empty()
			? std::string_view(entry.fallback) : std::string_view(value->second);
		// Each property is one argument. ART parses its units, range and alignment.
		if (!setting.empty()) program.push_back(std::string(entry.option).append(setting));
	}
	program.insert(program.end(), { "-Xtarget-sdk-version:" + platform_sdk, "-XX:ParallelGCThreads=1",
		"-XX:ConcGCThreads=1", "-Xnoimage-dex2oat", "-Xbootclasspath:" + bcp,
		"-Ximage:/system/framework/boot.art", "-cp", jar });
	if (!app)
	{
		// AconfigFlags gives the system UID additional configuration sources.
		// No APK is installed for this one-shot, ordinary-user parser process.
		args.app_uid = duckemu::kFirstApplicationUid;
		program.insert(program.end(), { "org.duckdroid.art.HostAppProcess", "--export-platform-permissions" });
	}
	else if (args.art_dex_only && args.art_report_fd >= 0 && !args.init_so_mode)
	{
		// The MCP owns the native target. Install AndroidRuntime's JNI table
		// in the lazy Java peer without entering the Application lifecycle.
		program.insert(program.end(), { "org.duckdroid.art.HostAppProcess", "--serve-library", app->source_dir });
		std::fprintf(stderr, "worker: installed ART mode=library application_context=unavailable\n");
	}
	else if (args.art_dex_only)
	{
		// The installed APK is the only DEX input. ArtWorker has no Application
		// and a Context request must retain its normal null result.
		program.insert(program.end(), { "org.duckdroid.art.ArtWorker", app->source_dir });
		std::fprintf(stderr, "worker: installed ART mode=dex-only application_context=unavailable\n");
	}
	else
	{
		program.insert(program.end(), { "org.duckdroid.art.HostAppProcess", app->source_dir,
			app->package_name, app->data_dir, app->device_protected_data_dir, app->native_library_dir,
			"android.app.Application", "/system/lib64/libduckframeworkjni.so" });
		if (!args.art_dex_application.empty())
		{
			program.emplace_back("--serve-dex-" + args.art_dex_application);
		}
		else if (args.art_bind_only)
		{
			program.emplace_back("--serve-bind");
			std::fprintf(stderr, "worker: installed ART mode=bind-only application_context=unavailable\n");
		}
		else
		{
			program.emplace_back(args.art_attach_only ? "--serve-attach" :
				args.art_startup_timing ? "--serve-profile" : "--serve");
		}
		if (args.runtime_loaders) program.emplace_back("--runtime-loaders");
	}
	if (!args.init_so_mode)
	{
		args.executable = kDalvikVm;
		args.executable_env = std::move(env);
		args.executable_args = std::move(program);
		return true;
	}

	args.art_worker_executable = "/proc/self/exe";
	auto &child = args.art_worker_arguments;
	child = { "--exec", kDalvikVm, "--app", args.app, "--filesystem-write-root",
		args.filesystem_write_root, "--property-file", args.property_file, "--linker-config",
		args.linker_config, "--init-timeout-us", std::to_string(args.init_timeout_us) };
	args.linker_config.clear(); // This linker configuration belongs to dalvikvm64.
	if (args.app_uid) child.insert(child.end(), { "--art-app-uid", std::to_string(*args.app_uid) });
	if (args.low_memory) child.emplace_back("--low-memory");
	if (args.mmap_immutable_roots) child.emplace_back("--mmap-immutable-roots");
	child.emplace_back("--store-commit-block");
	child.emplace_back(std::to_string(args.store_commit_block_bytes));
	child.emplace_back("--exclusive-monitor");
	child.emplace_back(duckemu::exclusiveMonitorName(args.exclusive_monitor));
	for (const auto &root : args.filesystem_roots) child.insert(child.end(), { "--filesystem-root", root });
	for (const auto &entry : env) child.insert(child.end(), { "--exec-env", entry });
	child.emplace_back("--");
	child.insert(child.end(), program.begin(), program.end());
	return true;
}

bool ApplyApkInstall(Arguments &arguments)
{
	using nlohmann::json;
	errno = 0;
	std::ifstream input(arguments.apk_install);
	if (!input)
	{
		const int number = errno;
		std::fprintf(stderr, "worker: cannot open install record %s\n", arguments.apk_install.c_str());
		return InputFailure(arguments, ArtInputIssue::InstallOpen, number);
	}

	try
	{
		const json install = json::parse(input);
		if (install.at("abi") != "arm64-v8a")
		{
			std::fprintf(stderr, "worker: install record must describe an ARM64 APK\n");
			return InputFailure(arguments, ArtInputIssue::InstallInvalid);
		}

		if (!arguments.installed_art.empty() || install.contains("uid"))
		{
			if (!duckemu::validApplicationUid(install))
			{
				std::fprintf(stderr, "worker: expected an Android user 0 application UID in the install record\n");
				return InputFailure(arguments, ArtInputIssue::InstallInvalid);
			}
			arguments.app_uid = install.at("uid").get<uint32_t>();
		}

		duckemu::runtime::jni::ApkInstallContext context;
		context.package_name = install.at("package").get<std::string>();
		context.source_dir = install.at("source_dir").get<std::string>();
		context.public_source_dir = install.value("public_source_dir", context.source_dir);
		context.data_dir = install.at("data_dir").get<std::string>();
		context.files_dir = install.value("files_dir", context.data_dir + "/files");
		context.cache_dir = install.value("cache_dir", context.data_dir + "/cache");
		context.code_cache_dir = install.value("code_cache_dir", context.data_dir + "/code_cache");
		context.no_backup_dir = install.value("no_backup_dir", context.data_dir + "/no_backup");
		context.device_protected_data_dir = install.at("device_protected_data_dir").get<std::string>();
		context.native_library_dir = install.at("native_library_dir").get<std::string>();

		if (!arguments.app.empty() && arguments.app != context.package_name)
		{
			std::fprintf(stderr, "worker: --app does not match the installed package %s\n",
				context.package_name.c_str());
			return InputFailure(arguments, ArtInputIssue::InstallInvalid);
		}

		const auto roots = install.at("filesystem_roots").get<std::vector<std::string>>();
		const auto library_paths = install.at("library_search_paths").get<std::vector<std::string>>();
		const auto state = install.at("filesystem_write_root").get<std::string>();
		if (roots.empty() || state.empty() || context.package_name.empty() ||
			!context.source_dir.starts_with('/') || !context.data_dir.starts_with('/'))
		{
			std::fprintf(stderr, "worker: install record is missing package paths or VFS roots\n");
			return InputFailure(arguments, ArtInputIssue::InstallInvalid);
		}
		if (!arguments.filesystem_write_root.empty() && arguments.filesystem_write_root != state)
		{
			std::fprintf(stderr, "worker: --filesystem-write-root does not match the staged data root\n");
			return InputFailure(arguments, ArtInputIssue::InstallInvalid);
		}

		const bool embedded = arguments.init_so_mode && !install.value("extract_native_libs", true);
		if (!arguments.installed_art.empty() || embedded)
		{
			const auto staged = std::filesystem::path(roots.front()) /
				std::filesystem::path(context.source_dir).relative_path();
			if (install.at("host_apk") != staged.string())
			{
				std::fprintf(stderr, "worker: host_apk does not match the mounted source_dir\n");
				return InputFailure(arguments, ArtInputIssue::InstallInvalid);
			}
		}
		const bool member_path = embedded && arguments.library.starts_with(context.source_dir + "!/");
		if (arguments.init_so_mode && (member_path || !std::filesystem::path(arguments.library).has_parent_path()))
		{
			const auto &libraries = install.at("native_libraries");
			const auto found = std::find_if(libraries.begin(), libraries.end(), [&](const json &library) {
				return library.at(member_path ? "guest_path" : "name") == arguments.library;
			});
			if (found == libraries.end() || (!embedded && !found->contains("host_path")))
			{
				std::fprintf(stderr, "worker: no ARM64 library named %s in this APK\n", arguments.library.c_str());
				return false;
			}
			if (embedded)
			{
				arguments.apk_libraries = duckemu::runtime::vfs::embeddedLibraries(
					install, roots.front(), context.source_dir);
				if (!arguments.apk_libraries)
				{
					std::fprintf(stderr, "worker: invalid embedded library index (extractNativeLibs=false), "
						"regenerate install.json with apk_install.py\n");
					return false;
				}
				arguments.library = found->at("guest_path").get<std::string>();
			}
			else
			{
				if (!arguments.installed_art.empty() && !duckemu::runtime::vfs::matchesExtractedLibrary(
						*found, roots.front(), context.native_library_dir, arguments.library))
				{
					std::fprintf(stderr, "worker: extracted library does not match native_library_dir\n");
					return false;
				}
				arguments.library = found->at("host_path").get<std::string>();
			}
		}

		arguments.app = context.package_name;
		arguments.filesystem_roots.insert(arguments.filesystem_roots.begin(), roots.begin(), roots.end());
		arguments.library_paths.insert(arguments.library_paths.begin(), library_paths.begin(), library_paths.end());
		arguments.filesystem_write_root = state;
		if (!arguments.installed_art.empty())
		{
			// The runtime ABI alone says nothing about a Java-only APK. The
			// installer indexes standard libraries independently of asset targets.
			std::string_view primary_abi;
			if (!arguments.art_dex_only && install.contains("native_libraries"))
			{
				const auto &libraries = install.at("native_libraries");
				if (!libraries.is_array() || !std::all_of(libraries.begin(), libraries.end(),
						duckemu::runtime::vfs::isArm64Member))
				{
					std::fprintf(stderr, "worker: invalid installed ARM64 library index\n");
					return InputFailure(arguments, ArtInputIssue::InstallInvalid);
				}
				if (!libraries.empty()) primary_abi = install.at("abi").get_ref<const std::string &>();
			}
			return ConfigureFrameworkArt(arguments, &context, primary_abi);
		}
		// Installed metadata and ART references belong to different Java worlds.
		// The selected Java worker owns its own Context when one is supplied.
		if (arguments.init_so_mode && arguments.art_worker_executable.empty())
		{
			arguments.apk_context = std::move(context);
		}
		return true;
	}
	catch (const std::ios_base::failure &error)
	{
		std::fprintf(stderr, "worker: cannot read install record %s: %s\n", arguments.apk_install.c_str(), error.what());
		return InputFailure(arguments, ArtInputIssue::InstallRead);
	}
	catch (const json::exception &error)
	{
		std::fprintf(stderr, "worker: invalid install record %s: %s\n", arguments.apk_install.c_str(), error.what());
		return InputFailure(arguments, ArtInputIssue::InstallInvalid);
	}
}

bool ResolveOutputDirectory(const Arguments &args, const char *option, std::string &path)
{
	namespace fs = std::filesystem;
	std::error_code ec;
	const auto directory = fs::canonical(path, ec);
	if (ec || !fs::is_directory(directory, ec))
	{
		std::fprintf(stderr, "worker: %s needs an existing directory\n", option);
		return false;
	}
	auto outside = [&](const std::string &root) {
		const auto resolved = fs::canonical(root, ec);
		return !ec && !duckemu::runtime::vfs::isWithin(directory, resolved);
	};
	if ((!args.filesystem_write_root.empty() && !outside(args.filesystem_write_root)) ||
		!std::all_of(args.filesystem_roots.begin(), args.filesystem_roots.end(), outside))
	{
		std::fprintf(stderr, "worker: %s must be outside all resolved guest filesystem roots\n", option);
		return false;
	}
	path = directory.string();
	return true;
}

bool OpenInitMonitor(Arguments &args)
{
	using duckemu::runtime::observer::RunMonitor;
	if (!ResolveOutputDirectory(args, "--init-monitor", args.init_monitor)) return false;
	args.monitor = RunMonitor::create(args.init_monitor, RunMonitor::Owner::Init);
	if (!args.monitor)
	{
		std::fprintf(stderr, "worker: cannot create --init-monitor file\n");
		return false;
	}
	std::fprintf(stderr, "init-so: monitor=%s\n", args.monitor->file().c_str());
	return true;
}

// Select the matching platform beside this worker. An explicit userland or
// an ART/linker configuration retains sole control over its search paths.
bool SelectBundledPlatform(Arguments &arguments)
{
	if (!arguments.rom_libc.empty() || !arguments.executable.empty() || !arguments.installed_art.empty())
	{
		return true;
	}
	namespace fs = std::filesystem;
	std::error_code error;
	const auto worker = fs::read_symlink("/proc/self/exe", error);
	if (error)
	{
		std::fprintf(stderr, "worker: cannot locate executable: %s\\n", error.message().c_str());
		return false;
	}
	const auto platform = worker.parent_path() / "aosp15/userland/system/lib64";
	const auto bootstrap = platform / "bootstrap";
	const auto libc = bootstrap / "libc.so";
	if (!fs::is_regular_file(libc, error))
	{
		std::fprintf(stderr, "worker: missing bundled AOSP 15 libc: %s (or specify --rom-libc)\\n", libc.c_str());
		return false;
	}
	arguments.rom_libc = libc.string();
	arguments.library_paths.insert(arguments.library_paths.begin(), { bootstrap.string(), platform.string() });
	return true;
}

int RunInstance(const Arguments &arguments)
{
	duckemu::worker::InstanceHostConfig config;
	config.ipc_fd = arguments.ipc_fd;
	config.art_report_fd = arguments.art_report_fd;
	config.monitor = arguments.monitor;
	config.installed_art = !arguments.installed_art.empty();
	config.art_on_demand = arguments.art_on_demand;
	config.art_startup_timing = arguments.art_startup_timing;
	config.init_timeout_us = arguments.init_timeout_us;
	config.instance_id = arguments.instance_id;
	config.app_uid = arguments.app_uid;
	config.apk_install_context = arguments.apk_context;
	config.dex_loader_path = arguments.dex_loader_path;
	config.bind_snapshot_path = arguments.bind_snapshot_path;
	config.dex_strings = arguments.dex_strings;
	config.dex_context = arguments.dex_context;
	config.verified_archive_path = arguments.verified_archive_path;
	config.apk_libraries = arguments.apk_libraries;
	config.linker_config = arguments.linker_config;
	config.mmap_immutable_roots = arguments.mmap_immutable_roots;
	config.store_commit_block_bytes = arguments.store_commit_block_bytes;
	config.exclusive_monitor = arguments.exclusive_monitor;
	config.app.app = arguments.app;
	config.app.library = arguments.library;
	config.app.rom_libc = arguments.rom_libc;
	config.app.library_search_paths = arguments.library_paths;
	config.app.filesystem_roots = arguments.filesystem_roots;
	config.app.filesystem_write_root = arguments.filesystem_write_root;
	config.app.property_file = arguments.property_file;
	config.art_worker_argv = arguments.artWorkerCommand();
	if (arguments.has_random_seed)
	{
		config.app.random_seed = arguments.random_seed;
	}
	if (!arguments.insn_directory.empty())
	{
		auto &trace = config.insn_trace.emplace();
		trace.directory = arguments.insn_directory;
		trace.gzip = arguments.insn_gzip;
		trace.offset = arguments.insn_offset.value_or(0);
		trace.size = arguments.insn_size.value_or(0);
		if (arguments.insn_limit) trace.limit = *arguments.insn_limit;
	}
	config.trace_path = arguments.trace;
	config.has_wall_time = arguments.has_wall_time;
	config.wall_time_ns = arguments.wall_time_ns;
	config.has_monotonic_time = arguments.has_monotonic_time;
	config.monotonic_time_ns = arguments.monotonic_time_ns;
	if (!config.trace_path.empty())
		config.trace_status = std::make_shared<duckemu::runtime::observer::SvcTraceStatus>();

	int result;
	if (!arguments.executable.empty())
	{
		result = duckemu::worker::run_executable(config, arguments.executable, arguments.executable_args,
			arguments.executable_env, arguments.init_timeout_us);
	}
	else
	{
		result = arguments.init_so_mode ? duckemu::worker::run_library_init(config, arguments.strict_jni)
									   : duckemu::worker::run_instance_host(config);
	}

	// Trace writers are closed only after the last guest and child exits.
	// Keep any original failure, including a nonzero guest exit code.
	if (config.trace_status)
	{
		if (auto failure = config.trace_status->failure())
		{
			std::fprintf(stderr, "worker: svc_trace=incomplete operation=%s path=%s errno=%d (%s) "
				"records_flushed=%llu execution_status=%d\n",
				failure->operation, failure->path.c_str(), failure->error, std::strerror(failure->error),
				static_cast<unsigned long long>(failure->records), result);
			if (result == 0) return 1;
		}
	}
	return result;
}

int RunSupervisor(const Arguments &arguments)
{
	duckemu::worker::WorkerConfig config;
	config.worker_id = arguments.worker_id;
	if (config.worker_id.empty())
	{
		config.worker_id = "w" + std::to_string(::getpid());
	}
	config.app.app = arguments.app;
	config.app.library = arguments.library;
	config.app.rom_libc = arguments.rom_libc;
	config.app.library_search_paths = arguments.library_paths;
	config.app.filesystem_roots = arguments.filesystem_roots;
	config.app.filesystem_write_root = arguments.filesystem_write_root;
	config.app.property_file = arguments.property_file;
	config.art_worker_argv = arguments.artWorkerCommand();
	if (arguments.has_random_seed)
	{
		config.app.random_seed = arguments.random_seed;
	}
	config.store_commit_block_bytes = arguments.store_commit_block_bytes;
	config.exclusive_monitor = arguments.exclusive_monitor;
	config.instance_executable = arguments.instance_exec;
	config.instances = arguments.instances;
	config.init_timeout_us = arguments.init_timeout_us;
	config.invoke_timeout_us = arguments.invoke_timeout_us;
	config.respawn_backoff_ms = arguments.backoff_ms;
	config.max_requests_per_instance = arguments.max_requests_per_instance;
	config.trace_path = arguments.trace;
	config.has_wall_time = arguments.has_wall_time;
	config.wall_time_ns = arguments.wall_time_ns;
	config.has_monotonic_time = arguments.has_monotonic_time;
	config.monotonic_time_ns = arguments.monotonic_time_ns;

	std::string error;
	auto worker = duckemu::worker::WorkerProcess::create(config, &error);
	if (!worker)
	{
		std::fprintf(stderr, "worker: create failed: %s\n", error.c_str());
		return 1;
	}
	if (!worker->run(arguments.ipc_fd, &error))
	{
		std::fprintf(stderr, "worker: run failed: %s\n", error.c_str());
		return 1;
	}
	return 0;
}

} // namespace

int main(int argc, char **argv)
{
	duckemu::log::set_level(duckemu::log::Level::Error);

	if (argc > 1 && std::strcmp(argv[1], "--dex-field-flow") == 0)
	{
		if (argc != 6 || !*argv[2] || !*argv[3] || !*argv[4] || !*argv[5])
		{
			std::fprintf(stderr, "usage: duckemu_worker --dex-field-flow FILE OWNER NAME DESCRIPTOR\n");
			return 2;
		}
		return InspectField(argv[2], argv[3], argv[4], argv[5]);
	}

	if (argc > 1 && std::strcmp(argv[1], "--export-art-properties") == 0)
	{
		if (argc != 4 || !*argv[2] || !*argv[3] ||
			std::strncmp(argv[2], "--", 2) == 0 || std::strncmp(argv[3], "--", 2) == 0)
		{
			std::fprintf(stderr, "usage: duckemu_worker --export-art-properties FILE DIR\n");
			return 2;
		}
		return ExportArtProperties(argv[2], argv[3]);
	}

	Arguments arguments;
	if (!ParseArguments(argc, argv, &arguments) || !Validate(arguments))
	{
		return 2;
	}
	if (arguments.art_monitor_fd >= 0)
	{
		if (arguments.init_so_mode ||
			!(arguments.monitor = duckemu::runtime::observer::RunMonitor::adopt(arguments.art_monitor_fd)))
		{
			std::fprintf(stderr, "worker: expected an append-only ART monitor file in installed executable mode\n");
			return 2;
		}
		arguments.monitor->record(0, 0, 0, "worker", "start", "observed");
	}
	// The guest CPUs run serially. Let their host threads reuse one arena
	// for Unicorn allocations before any worker threads are started.
	// This is process-wide, so keep it out of the embeddable runtime.
	if (arguments.low_memory)
	{
#if defined(__GLIBC__) && defined(M_ARENA_MAX)
		if (::mallopt(M_ARENA_MAX, 1) == 0)
		{
			std::fprintf(stderr, "worker: --low-memory failed to set M_ARENA_MAX\n");
			return 1;
		}
#else
		std::fprintf(stderr, "worker: --low-memory requires glibc with M_ARENA_MAX\n");
		return 1;
#endif
	}
	if (!arguments.apk_install.empty() && !ApplyApkInstall(arguments))
	{
		return 1;
	}
	if (!arguments.permission_export.empty() && !ConfigureFrameworkArt(arguments, nullptr)) return 1;
	if (!SelectBundledPlatform(arguments)) return 1;
	if (!arguments.init_monitor.empty() && !OpenInitMonitor(arguments)) return 1;
	if (!arguments.insn_directory.empty())
	{
		if (!ResolveOutputDirectory(arguments, "--insn-trace", arguments.insn_directory)) return 1;
		std::error_code ec;
		if (!std::filesystem::is_empty(arguments.insn_directory, ec) || ec)
		{
			std::fprintf(stderr, "worker: --insn-trace needs an empty directory\n");
			return 1;
		}
	}
	if (!arguments.supervisor_mode)
	{
		return RunInstance(arguments);
	}
	return RunSupervisor(arguments);
}
