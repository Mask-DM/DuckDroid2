// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/arm64_store.hpp"
#include "runtime/instance/initialization.hpp"
#include "runtime/jni/envs/apk_context.hpp"
#include "runtime/observer/run_monitor.hpp"
#include "runtime/observer/trace/insn_trace.hpp"
#include "runtime/vfs/runtime_vfs.hpp"
#include "worker/app/app_plugin.hpp"

namespace duckemu::runtime::observer { class SvcTraceStatus; }

namespace duckemu::worker
{

struct InstanceHostConfig
{
	int ipc_fd = -1;
	int art_report_fd = -1;
	std::shared_ptr<runtime::observer::RunMonitor> monitor;
	bool installed_art = false;
	std::string instance_id;
	AppContext app;
	std::optional<uint32_t> app_uid;
	std::shared_ptr<const runtime::vfs::ApkLibraries> apk_libraries;
	std::optional<runtime::jni::ApkInstallContext> apk_install_context;
	std::string dex_loader_path;
	std::optional<std::string> bind_snapshot_path;
	std::optional<std::pair<std::string, std::string>> dex_context;
	std::optional<std::string> verified_archive_path;
	std::map<std::pair<std::string, std::string>, std::string> dex_strings;
	std::string trace_path;
	std::optional<runtime::observer::ModuleInsnTrace> insn_trace;
	std::shared_ptr<runtime::observer::SvcTraceStatus> trace_status;
	std::string linker_config;
	bool mmap_immutable_roots = false;
	uint32_t store_commit_block_bytes = kDefaultStoreCommitBlockBytes;
	ExclusiveMonitor exclusive_monitor = kDefaultExclusiveMonitor;
	bool has_wall_time = false;
	uint64_t wall_time_ns = 0;
	bool has_monotonic_time = false;
	uint64_t monotonic_time_ns = 0;
	std::vector<std::string> art_worker_argv;
	// One-shot mode. The launch policy is independent of the total budget.
	bool art_on_demand = false;
	bool art_startup_timing = false;
	uint64_t init_timeout_us = runtime::Initialization::defaultTimeoutUs;
};

// The `--instance` process. Creates its own RuntimeInstance (after exec, so no
// engine or host thread can survive from the parent), reports ready and then
// serves invoke/shutdown until the supervisor closes the channel.
//
// Returns the process exit code; 0 means the supervisor closed the channel.
int run_instance_host(const InstanceHostConfig &config);

// One-shot library initialization without an AppPlugin or an IPC connection.
int run_library_init(const InstanceHostConfig &config, bool strict_jni);

int run_executable(const InstanceHostConfig &config, std::string_view guest_path,
	const std::vector<std::string> &program_args, const std::vector<std::string> &environment,
	uint64_t timeout_us);

} // namespace duckemu::worker
