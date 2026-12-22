// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <memory>
#include <mutex>
#include <span>

#include "runtime/guest_signal_source.hpp"
#include "runtime/memory/execution_fault.hpp"
#include <string_view>
#include <string>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/instance/initialization.hpp"
#include "runtime/observer/run_monitor.hpp"

namespace duckemu::runtime::jni
{

class ManagedCodeBackend;

enum class ArtStartup
{
	Immediate, // Start the command directly, without a protocol handshake.
	Verified,  // Also verify java/lang/Object before returning.
	OnDemand,  // Start and verify once, on the first valid protocol request.
};

// Installed Application startup prefix. Explicit timing also enables the
// optional Application stack observations. Legacy helpers can omit the prefix.
// The caller can inspect the completed prefix after a synchronous request.
struct ArtStartupProfile
{
	using Time = std::chrono::steady_clock::time_point;
	static constexpr std::string_view markers = "EJSPVCAO";
	std::array<Time, markers.size()> observed{};
	std::string application_class;
	// K snapshots verified signer lists before C. Q observes package replies
	// inside makeApplication only. No certificate bytes cross this channel.
	uint32_t legacy_count = 0;
	uint32_t current_count = 0;
	std::string legacy_sha256;
	std::string current_sha256;
	struct SigningQuery
	{
		uint32_t flags;
		uint32_t signature_count;
		uint8_t bits;
	};
	static constexpr size_t max_signing_queries = 64;
	std::vector<SigningQuery> signing_queries;
	static constexpr size_t max_samples = 768;
	std::array<uint8_t, max_samples> samples{};
	size_t sample_count = 0;
	static constexpr std::array names{ "worker_to_java", "framework_jni", "framework_services", "apk_parse",
		"collect_certificates", "context_setup", "application_attach", "application_on_create",
		"art_handshake", "context_import" };
	static_assert(names.size() == markers.size() + 2);
	explicit ArtStartupProfile(bool attach = false) : attach_only(attach) {}
	const bool attach_only;
	const char *stage(size_t index) const
	{
		return attach_only && index == markers.size() - 1 ? "attach_session_ready" : names[index];
	}
	Time started{};
	size_t count = 0;
	Time verified{};

	// The original C -> A interval is preserved for timing and older helpers.
	// B starts a detailed interval. N, T and L are positive observations, never
	// inferred completions. M is required before A once B has been received.
	enum class Application { None, Started, Creating, Attaching, Loading, Returned, Installed };
	struct ApplicationCheckpoint
	{
		Application state;
		Time received;
		const char *name() const;
		bool sampled() const
		{
			return state == Application::Creating || state == Application::Attaching || state == Application::Loading;
		}
	};
	std::span<const ApplicationCheckpoint> applicationCheckpoints() const
	{
		return { checkpoints_.data(), checkpoint_count_ };
	}

	const char *applicationProgress() const;
	bool accept(char marker, Time now);
	bool acceptSigning(char marker, std::string_view record);

	// Subtract rounded offsets so intervals sum to the observed elapsed
	// time. Only the Application client measures the final Context import.
	template <typename Emit>
	const char *intervals(Time start, Time imported, Emit emit) const
	{
		size_t index = 0;
		std::chrono::microseconds last{};
		auto mark = [&](Time at) {
			const auto offset = std::chrono::duration_cast<std::chrono::microseconds>(at - start);
			emit(stage(index++), (offset - last).count());
			last = offset;
		};
		for (size_t i = 0; i < count; ++i) mark(observed[i]);
		if (verified != Time{}) mark(verified);
		if (imported == Time{}) return stage(index);
		mark(imported);
		return nullptr;
	}

    private:
	// Every accepted transition advances to a strictly later state. Skipped
	// observations take no slot and must never be inferred from a later one.
	std::array<ApplicationCheckpoint, static_cast<size_t>(Application::Installed)> checkpoints_{};
	size_t checkpoint_count_ = 0;
};

// Stable numeric identifiers for failures before the guest starts. Never send
// arbitrary host paths, file contents or the child's stderr to an MCP client.
enum class ArtInputIssue : uint64_t
{
	InstallOpen = 1,
	InstallInvalid = 2,
	BootPathOpen = 3,
	BootPathInvalid = 4,
	PropertiesRead = 5,
	PropertiesInvalid = 6,
	ExecutableResolve = 7,
	InstallRead = 8,
	BootPathRead = 9,
	LinkerConfigRead = 10,
	LinkerConfigInvalid = 11,
	LinkerConfigUnsupported = 12,
	LinkerConfigDirectory = 13,
};

constexpr ArtInputIssue propertyInputIssue(ErrorCode code) noexcept
{
	return code == ErrorCode::InvalidArgument ? ArtInputIssue::PropertiesInvalid : ArtInputIssue::PropertiesRead;
}

struct ArtInputError
{
	const char *option;
	const char *reason;
	int os_error;
};

void sendArtInputError(int fd, ArtInputIssue issue, int os_error = 0) noexcept;

// Owned by one deployed installation until its first Application request completes.
// The package is sent before any application code runs, never via the guest write root.
struct ArtPackageCache
{
	static constexpr size_t max_bytes = 4 * 1024 * 1024;
	std::string parcel;
	bool received = false;
	bool restored = false;
};

// Snapshot after ContextImpl initializes LoadedApk and before Application creation.
struct ArtComponentFactory
{
	std::string declared; // Empty if the manifest omits android:appComponentFactory.
	std::string selected;
	std::string class_loader;
};

// One entry per locally valid backend request, excluding the transport's
// internal root-class handshake. Reply counts reflect wire tags, before
// operation-specific payload decoding. No arguments or payloads are retained.
struct ArtDemand
{
	struct Request
	{
		uint64_t sequence;
		std::string operation;
		std::string owner;
		std::string member;
		std::string signature;
		const char *outcome;
		bool returned_null = false;
	};
	// The first seven replies and the latest one when the preview fills.
	std::vector<Request> issues;
	std::vector<Request> data_requests;
	uint64_t data_total = 0;
	std::string first_operation;
	std::string first_class;
	std::map<std::string, uint64_t> operations;
	uint64_t total = 0;
	uint64_t ok = 0;
	uint64_t missing = 0;
	uint64_t unsupported = 0;
	uint64_t thrown = 0;
	uint64_t errors = 0;
	uint64_t transport_failures = 0;
	uint64_t invalid_replies = 0;
};

// Optional, private to a single built-in ART process. The parent owns
// the wait status, independently of whether the child sent a valid packet.
struct ArtDiagnostics
{
	// Set before launch. Consume one borrowed JSON object synchronously,
	// outside the diagnostics lock. The sink must not throw or reenter ART.
	std::function<void(std::string_view)> java_event;
	std::shared_ptr<ArtPackageCache> package_cache;
	mutable std::mutex mutex;
	// Opt in before startArtProcess. Read the counters under mutex.
	std::optional<ArtDemand> demand;
	const char *action = nullptr;
	int exit_code = -1;
	int signal = 0;
	uint64_t wait_us = 0;
	const char *report = "pending";
	std::optional<ExecutionFault> fault;
	std::optional<ArtInputError> input_error;
	// The monitor is bound before launch. A missing summary does not imply zero activity.
	std::shared_ptr<observer::RunMonitor> monitor;
	std::optional<observer::RunSummary> monitor_summary;
	bool has_load_summary = false; // V4 lacks the V5 counters, including an explicit zero.
	bool has_syscall_gaps = false; // V6 can explicitly report an empty set.
	bool has_app_paths = false; // V7 distinguishes no path activity from missing counters.
	bool has_pending_reasons = false; // V7 has a total but no reason breakdown.
	bool has_app_writes = false; // V9 distinguishes zero writes from unavailable counters.
	uint32_t guest_signal = 0; // Only from a validated worker report, never the host wait status.
	std::optional<GuestSignalSource> guest_signal_source;
	const char *pending_stage = nullptr;
	const char *application_progress = nullptr;
	std::optional<ArtComponentFactory> component_factory;
	std::string java_exception;
	std::string java_cause;
};

void sendArtReport(int fd, const std::optional<ExecutionFault> &fault, uint32_t guest_signal = 0,
	const observer::RunSummary *summary = nullptr, const GuestSignalSource *source = nullptr) noexcept;

// Exchanges one tab-separated request/reply per line over stdin/stdout.
// The backend owns the process until destruction. A failed session never respawns.
// Active initialization supplies the absolute deadline for every exchange.
// Otherwise the first request uses first_request_timeout_us (positive) and
// subsequent live requests have a separate, bounded response time.
Result<std::shared_ptr<ManagedCodeBackend>> startArtProcess(const std::vector<std::string> &argv,
	ArtStartup startup = ArtStartup::Immediate, std::shared_ptr<Initialization> initialization = {},
	std::shared_ptr<ArtStartupProfile> profile = {}, uint64_t first_request_timeout_us = Initialization::defaultTimeoutUs,
	std::shared_ptr<ArtDiagnostics> diagnostics = {});

} // namespace duckemu::runtime::jni
