// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/installed_art_case.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <set>
#include <unistd.h>

#include "mcp/android_deployment.hpp"
#include "mcp/art_method_trace.hpp"
#include "mcp/java_history.hpp"
#include "runtime/jni/world/art_process.hpp"
#include "runtime/jni/world/managed_code.hpp"
#include "runtime/observer/diagnostic/fault_json.hpp"
#include "runtime/observer/diagnostic/jni_requests.hpp"
#include "runtime/observer/semantic/svc_event.hpp"
#include "runtime/svc/syscall_names.hpp"

namespace duckemu::mcp
{
namespace
{

ToolError failed(const char *step, const Error &error)
{
	return fail(Code::CaseFailed, error.message, Json{ { "step", step } });
}

using StartupProfile = runtime::jni::ArtStartupProfile;
using Micros = std::chrono::microseconds;

// Freeze the first lookup boundary. Re-reading a retained case must not
// include later queries or idle time in its startup measurements.
struct FirstLookup
{
	StartupProfile::Time start;
	StartupProfile::Time end;
	bool imported;
};

void reportStartup(Json &out, const StartupProfile &profile, const FirstLookup &lookup)
{
	auto &timing = out["startup_us"] = Json::object();
	const auto *pending = profile.intervals(lookup.start, lookup.imported ? lookup.end : StartupProfile::Time{},
		[&](const char *name, int64_t us) { timing[name] = us; });
	if (pending) out["pending_stage"] = pending;
	auto offset = [&](auto at) { return std::chrono::duration_cast<Micros>(at - lookup.start).count(); };
	out["startup_elapsed_us"] = offset(lookup.end);
	if (!profile.application_class.empty())
	{
		size_t attached = 0, declared = 0, loads = 0;
		std::string flags;
		flags.reserve(profile.sample_count);
		for (const auto sample : std::span(profile.samples).first(profile.sample_count))
		{
			flags.push_back(static_cast<char>('0' + sample));
			attached += (sample & 1) != 0;
			declared += (sample & 2) != 0;
			loads += (sample & 4) != 0;
		}
		out["java_stack"] = Json{ { "application_class", profile.application_class },
			{ "samples", profile.sample_count }, { "flags", flags }, { "attach_samples", attached },
			{ "declared_attach_samples", declared }, { "load_samples", loads },
			{ "limit_reached", profile.sample_count == profile.max_samples } };
	}
	if (profile.legacy_count)
	{
		auto queries = Json::array();
		for (const auto &query : profile.signing_queries)
		{
			Json item = { { "method", query.bits & 16 ? "getPackageInfoVersioned" : "getPackageInfo" },
				{ "flags", query.flags }, { "signature_count", query.signature_count },
				{ "has_signing_info", bool(query.bits & 1) }, { "declared_attach_frame", bool(query.bits & 4) },
				{ "package_manager_frame", bool(query.bits & 8) }, { "attach_frame", bool(query.bits & 32) } };
			if (query.flags & 0x40) item["legacy_matches_client"] = bool(query.bits & 2);
			queries.push_back(std::move(item));
		}
		out["package_signing"] = {
			{ "client_check", { { "legacy_count", profile.legacy_count }, { "current_count", profile.current_count },
				{ "first_legacy_sha256", profile.legacy_sha256 }, { "first_current_sha256", profile.current_sha256 } } },
			{ "attach_replies", std::move(queries) },
			{ "limit_reached", profile.signing_queries.size() == profile.max_signing_queries } };
	}
	if (const auto *progress = profile.applicationProgress())
	{
		out["application_progress"] = progress;
		auto &history = out["application_checkpoints"] = Json::array();
		for (const auto &entry : profile.applicationCheckpoints())
		{
			history.push_back(Json{ { "progress", entry.name() }, { "offset_us", offset(entry.received) },
				{ "source", entry.sampled() ? "stack_sample" : "checkpoint" } });
		}
	}
}

// Access diagnostics under its mutex after the worker has been published.
void appendMonitor(Json &out, const runtime::jni::ArtDiagnostics &status, bool started, bool in_analysis)
{
	if (!status.monitor) return;
	const auto parent = status.monitor->summary();
	const auto &summary = status.monitor_summary;
	const char *state = "incomplete";
	if (!parent.write_errno && !(summary && summary->write_errno))
	{
		if (!started) state = "deferred";
		else if (summary) state = "reported";
		else if (!status.action && std::string_view(status.report) == "pending") state = "active";
	}
	auto &monitor = out["monitor"] = Json{ { "file", status.monitor->file() }, { "scope", "framework_events" },
		{ "state", state }, { "mcp_rows", parent.rows } };
	if (in_analysis) monitor["directory"] = "analysis";
	if (parent.images)
	{
		monitor["mcp_images"] = parent.images;
		monitor["mcp_syscalls"] = parent.syscalls;
	}
	if (parent.write_errno) monitor["mcp_write_errno"] = parent.write_errno;
	if (!summary) return;
	const auto &s = *summary;
	monitor["worker"] = Json{ { "rows", s.rows }, { "images", s.images }, { "syscalls", s.syscalls },
		{ "errors", s.errors }, { "degraded", s.degraded }, { "unsupported", s.unsupported } };
	if (s.write_errno) monitor["worker_write_errno"] = s.write_errno;
	if (status.has_app_paths)
	{
		const auto &p = s.app_paths;
		auto &paths = monitor["app_paths"] = Json{ { "records", p.records }, { "unnumbered", p.unnumbered },
			{ "unique_paths", p.unique_paths }, { "misses", p.misses },
			{ "paths_with_misses", p.paths_with_misses }, { "pending_paths", p.pending_paths } };
		if (p.first_pending_row) paths["first_pending_worker_seq"] = p.first_pending_row;
		if (status.has_pending_reasons)
		{
			paths["pending_by_reason"] = Json{ { "missing_leaf", p.pending_leaf },
				{ "missing_parent", p.pending_parent }, { "link_target_missing", p.pending_link },
				{ "unknown", p.pending_unknown } };
		}
	}
	if (status.has_app_writes)
	{
		const auto &w = s.app_writes;
		auto &writes = monitor["app_writes"] = Json{ { "calls", w.calls }, { "failed", w.failed },
			{ "short_writes", w.short_writes }, { "written_bytes", w.written_bytes } };
		if (w.first_incomplete_row) writes["first_incomplete_worker_seq"] = w.first_incomplete_row;
	}
	if (status.has_syscall_gaps)
	{
		auto &gaps = monitor["syscall_gaps"] = Json{ { "omitted_calls", s.omitted_calls }, { "entries", Json::array() } };
		for (const auto &gap : s.syscall_gaps)
		{
			if (!gap.count) break;
			const auto name = runtime::svc::syscallName(static_cast<uint32_t>(gap.number));
			const auto support = static_cast<runtime::observer::SvcSupport>(gap.support);
			gaps["entries"].push_back(Json{ { "number", gap.number },
				{ "name", name.empty() ? "sys#" + std::to_string(gap.number) : std::string(name) },
				{ "status", runtime::observer::svcSupportName(support) }, { "count", gap.count },
				{ "first_worker_seq", gap.first_row }, { "last_worker_seq", gap.last_row } });
		}
	}
	if (status.has_load_summary)
	{
		auto &loads = monitor["dlopen"] = Json{ { "requests", s.load_requests }, { "failures", s.load_failures } };
		if (s.load_failures)
		{
			loads["first_failed_request_seq"] = s.first_load_request;
			loads["last_failed_request_seq"] = s.last_load_request;
			loads["last_failed_stage"] = runtime::observer::loadStageName(s.last_load_stage);
			loads["last_failed_depth"] = s.last_load_depth;
			const auto &q = s.last_lookup;
			if (q.scope_row)
			{
				loads["last_failed_lookup"] = Json{ { "scope_worker_seq", q.scope_row },
					{ "namespace_id", q.namespace_id }, { "hidden_candidates", q.hidden_candidates },
					{ "links_checked", q.links_checked }, { "links_searched", q.links_searched } };
			}
		}
	}
	if (s.signal_kind)
	{
		const char *operation = s.signal_kind == 1 ? "kill" : s.signal_kind == 2 ? "tkill" : "tgkill";
		monitor["last_local_signal_request"] = Json{ { "image", 1 }, { "worker_seq", s.signal_row },
			{ "operation", operation }, { "signal", s.signal_number }, { "sender_tid", s.signal_tid },
			{ s.signal_kind == 1 ? "target_pid" : "target_tid", s.signal_target } };
	}
}

void appendComponentFactory(Json &out, const runtime::jni::ArtDiagnostics &status)
{
	if (!status.component_factory) return;
	const auto &factory = *status.component_factory;
	const char *selection = "other";
	if (factory.declared == "unknown" || factory.selected == "unknown") selection = "unknown";
	else if (factory.selected == factory.declared) selection = "declared";
	else if (factory.selected == "android.app.AppComponentFactory")
		selection = factory.declared.empty() ? "default" : "fallback";
	out["component_factory"] = Json{ { "declared", factory.declared.empty() ? Json(nullptr) : Json(factory.declared) },
		{ "selected", factory.selected }, { "class_loader", factory.class_loader }, { "selection", selection } };
}

// The native entry owns the same VM, VFS and JNI tables as subsequent
// instance operations. A lookup must never substitute a fresh Application.
struct LibraryEntry
{
	std::string libc;
	std::string target;
	std::string context;
	Json inputs;
	std::shared_ptr<runtime::jni::ManagedCodeBackend> provider;
	Json result;
	bool initialized = false;
};

Json libraryInputSchema()
{
	Json properties = Json::object();
	for (const auto name : { "class", "context", "path", "directory", "asset_copy" })
		properties[name] = Json{ { "type", "string" }, { "minLength", 1 } };
	return Json{ { "type", "object" }, { "properties", std::move(properties) },
		{ "required", Json::array({ "class" }) }, { "additionalProperties", false },
		{ "description", "Bind empty static fields of one APK class. context, path and directory name the "
			"fields for the package Context, library file and parent. asset_copy selects DIR/libNAME.so "
			"under private data for an assets/ member. Requires library_context=bind." } };
}

bool validLibraryInputs(const Json &inputs)
{
	const auto &owner = inputs.at("class").get_ref<const std::string &>();
	if (owner.empty() || owner.front() == '.' || owner.back() == '.' || owner.find("..") != owner.npos)
		return false;
	std::set<std::string> fields;
	for (const auto &[key, item] : inputs.items())
	{
		if (!item.is_string()) return false;
		const auto &value = item.get_ref<const std::string &>();
		if (value.empty() || value.size() > 512 || value.find_first_of("\t\r\n\0", 0, 4) != value.npos)
			return false;
		if (key == "asset_copy") continue;
		constexpr std::string_view names = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$";
		if (key == "class")
		{
			if (value.find_first_not_of(std::string(names) + ".") != value.npos) return false;
		}
		else if ((key != "context" && key != "path" && key != "directory") ||
			value.find_first_not_of(names) != value.npos || !fields.insert(value).second) return false;
	}
	return !fields.empty() && (!inputs.contains("asset_copy") || inputs.contains("path") || inputs.contains("directory"));
}

Json demandSummary(const runtime::jni::ArtDemand &d)
{
	const auto preview = [](const auto &requests) {
		Json items = Json::array();
		for (const auto &item : requests)
		{
			items.push_back({ { "sequence", item.sequence }, { "operation", item.operation }, { "class", item.owner },
				{ "member", item.member }, { "signature", item.signature }, { "outcome", item.outcome } });
			if (item.returned_null) items.back()["returned_null"] = true;
		}
		return items;
	};
	return Json{ { "total", d.total }, { "operations", d.operations }, { "issues", preview(d.issues) },
		{ "omitted_issues", d.total - d.ok - d.issues.size() },
		{ "data_requests", preview(d.data_requests) }, { "omitted_data_requests", d.data_total - d.data_requests.size() },
		{ "first_operation", d.first_operation.empty() ? Json(nullptr) : Json(d.first_operation) },
		{ "first_class", d.first_class.empty() ? Json(nullptr) : Json(d.first_class) },
		{ "ok", d.ok }, { "missing", d.missing }, { "unsupported", d.unsupported },
		{ "thrown", d.thrown }, { "errors", d.errors }, { "transport_failures", d.transport_failures },
		{ "invalid_replies", d.invalid_replies } };
}

class InstalledSession final : public CaseSession
{
    public:
	InstalledSession(std::unique_ptr<runtime::RuntimeInstance> instance, std::shared_ptr<StartupProfile> profile,
		std::shared_ptr<runtime::jni::ArtDiagnostics> diagnostics, std::unique_ptr<AndroidInstallation> installation,
		std::optional<LibraryEntry> library, bool trace_enabled, std::shared_ptr<JavaHistory> history,
		bool monitor_in_analysis)
		: installation_(std::move(installation)), instance_(std::move(instance)), profile_(std::move(profile)),
		  diagnostics_(std::move(diagnostics)), library_(std::move(library)), history_(std::move(history)),
		  monitor_in_analysis_(monitor_in_analysis)
	{
		if (trace_enabled) method_trace_ = Json{ { "state", "deferred" } };
	}

	void appendHistory(Json &out) const
	{
		if (history_) out["java_history"] = history_->summary();
	}

	void appendOverview(Json &out) const
	{
		// Fixed-installation servers continue to expose the optional monitor only with fault details.
		if (!history_) return;
		appendHistory(out);
		std::lock_guard guard(diagnostics_->mutex);
		appendSessionMonitor(out);
	}

	void appendDiagnostics(Json &out) const
	{
		appendHistory(out);
		if (!method_trace_.is_null()) out["art_method_trace"] = method_trace_;
		const auto fault = library_ ? instance_->executionFault() : std::nullopt;
		if (attachOnly()) out["entry"] = "attach";
		if (library_)
		{
			out["entry"] = "library";
			out["library_context"] = library_->context;
			if (ran_ && !out.contains("library_initialized")) out["library_result"] = library_->result;
		}
		std::lock_guard guard(diagnostics_->mutex);
		const auto &status = *diagnostics_;
		if (lookup_ && !out.contains("startup_us")) reportStartup(out, *profile_, *lookup_);
		appendSessionMonitor(out);
		appendComponentFactory(out, status);
		out["fault"] = status.fault ? runtime::faultJson(*status.fault, "art_worker") : Json(nullptr);
		if (fault)
		{
			if (status.fault) out["art_fault"] = out["fault"];
			out["fault"] = runtime::faultJson(*fault, "runtime");
		}
		out["fault_report"] = status.report;
		if (status.input_error)
		{
			const auto &input = *status.input_error;
			out["input_error"] = Json{ { "option", input.option }, { "reason", input.reason } };
			if (input.os_error) out["input_error"]["errno"] = input.os_error;
		}
		if (status.guest_signal) out["guest_signal"] = status.guest_signal;
		if (status.guest_signal_source)
		{
			const auto &source = *status.guest_signal_source;
			auto &detail = out["guest_signal_source"];
			detail = Json{ { "syscall", source.syscallName() }, { "sender_pid", source.sender_pid },
				{ "sender_tid", source.sender_tid }, { "via_exec", source.via_exec } };
			if (source.target_pid) detail["target_pid"] = *source.target_pid;
			if (source.target_tid) detail["target_tid"] = *source.target_tid;
		}
		if (status.pending_stage) out["pending_stage"] = status.pending_stage;
		if (status.application_progress) out["application_progress"] = status.application_progress;
		if (!status.java_exception.empty()) out["java_exception"] = status.java_exception;
		if (!status.java_cause.empty()) out["java_cause"] = status.java_cause;
		if (status.action)
		{
			out["art_shutdown"] = Json{ { "action", status.action }, { "exit_code", status.exit_code },
				{ "signal", status.signal }, { "wait_us", status.wait_us } };
		}
	}

	runtime::RuntimeInstance *instance() override { return instance_.get(); }

	Outcome<Json> run(const Json &arguments) override
	{
		if (arguments.contains("max_dispatch"))
		{
			return fail(Code::BadArgument, "installed_art has no dispatch limit");
		}
		if (ran_) return fail(Code::AlreadyRun, "destroy the installed_art session before another run");
		ran_ = true;
		if (library_) return runLibrary();
		record("application_context", "requested");

		using Clock = std::chrono::steady_clock;
		// A failed session may be retained for inspection. Keep its diagnostics,
		// but release the potentially large handshake buffer on every return.
		struct ReleaseParcel
		{
			runtime::jni::ArtPackageCache *cache;
			~ReleaseParcel() { if (cache) std::string{}.swap(cache->parcel); }
		} release{ diagnostics_->package_cache.get() };
		const auto start = Clock::now();
		auto first = instance_->resolveApplicationContext();
		record("application_context", first.ok() ? "returned" : "failed");
		const auto ready = Clock::now();
		if (profile_) lookup_ = FirstLookup{ start, ready, first.ok() };
		if (!method_trace_.is_null())
		{
			bool truncated = false;
			auto trace = installation_->consumeMethodTrace(truncated);
			if (!trace.ok()) method_trace_ = Json{ { "state", "read_failed" } };
			else if (trace.value().empty()) method_trace_ = Json{ { "state", "unavailable" } };
			else
			{
				method_trace_ = summarizeArtMethods(trace.value(), profile_->application_class,
					[this](std::string_view line) { history_->methodLine(line); });
				history_->finishMethods();
				if (truncated)
				{
					method_trace_["input_truncated"] = true;
					if (method_trace_.at("state") == "complete") method_trace_["state"] = "incomplete";
				}
			}
		}
		if (!first.ok())
		{
			auto error = failed("application_context", first.error());
			if (lookup_) reportStartup(error.detail, *profile_, *lookup_);
			return error;
		}
		const auto repeat_start = Clock::now();
		auto again = instance_->resolveApplicationContext();
		record("repeat_context", !again.ok() ? "failed" : first.value() == again.value() ? "same" : "changed");
		if (!again.ok()) return failed("repeat_context", again.error());
		const auto end = Clock::now();
		if (first.value() != again.value())
		{
			return fail(Code::CaseFailed, "Application identity changed", Json{ { "step", "repeat_context" } });
		}
		context_ = first.value();
		Json result{ { "application_ready", !attachOnly() }, { "same_context", true },
			{ "first_context_us", std::chrono::duration_cast<Micros>(ready - start).count() },
			{ "repeat_context_us", std::chrono::duration_cast<Micros>(end - repeat_start).count() } };
		if (attachOnly())
		{
			result["entry"] = "attach";
			result["application_attached"] = true;
		}
		if (installation_)
		{
			auto verified = query();
			if (!verified.ok()) return verified.error();
			result["installed_context"] = std::move(verified).value();
			if (auto &cache = installation_->package_cache)
			{
				// Only publish a parcel after signature verification, Application
				// startup and the independent check against the installation.
				const auto initial = installation_->cache_status;
				installation_->finishPackageCache();
				result["package_cache"] = { { "initial", initial }, { "status", installation_->cache_status },
					{ "bytes", cache->parcel.size() } };
			}
		}
		if (lookup_) reportStartup(result, *profile_, *lookup_);
		appendHistory(result);
		if (!method_trace_.is_null()) result["art_method_trace"] = method_trace_;
		std::lock_guard guard(diagnostics_->mutex);
		appendSessionMonitor(result);
		appendComponentFactory(result, *diagnostics_);
		return result;
	}

	// The host CPU can remain ready after the one-shot ART session fails.
	[[nodiscard]] bool stopped() const { return ran_ && (library_ ? !library_->initialized : !context_); }

	Json acceptance() const
	{
		if (library_)
		{
			return Json{ { "scope", "library" }, { "library_initialization",
				!ran_ ? "not_run" : library_->initialized ? "passed" : "failed" },
				{ "context_identity", "not_run" } };
		}
		const char *identity = !ran_ ? "not_run" : context_ ? "passed" : "failed";
		// Context identity is a prerequisite, not a complete environment check.
		const char *environment = !ran_ ? "not_run" : context_ ? "insufficient" : "failed";
		return Json{ { "scope", attachOnly() ? "application_attach" : "application_context" }, { "context_identity", identity },
			{ "levels", { { "L1", "not_run" }, { "L2", "not_run" }, { "L3", "not_run" },
				{ "L4", "not_run" }, { "L5", "not_run" }, { "L6", "not_run" },
				{ "L7", environment }, { "L8", "not_run" } } } };
	}

	Outcome<Json> history(std::string_view stream, uint64_t offset, uint64_t count, HistoryPage mode) const
	{
		if (!history_) return fail(Code::NotExposed, "no Java history for this entry");
		if (stream == "runtime" && diagnostics_->monitor)
			return JavaHistory::runtimePage(*diagnostics_->monitor, offset, count, mode);
		return history_->page(stream, offset, count, mode);
	}

	Outcome<Json> query(std::string_view permission = {}, std::string_view provider_authority = {})
	{
		if (library_) return fail(Code::NotExposed, "the library entry does not create an Application Context");
		if (!ran_) return fail(Code::NotRun, "run installed_art before reading its Application");
		if (stopped() || !instance_->takesCalls())
		{
			record("query", "stopped");
			return fail(Code::InstanceStopped, "destroy the failed installed_art world before preparing another");
		}
		const auto start = std::chrono::steady_clock::now();
		auto identity = instance_->readApplicationIdentity(context_, permission, provider_authority);
		record("query", identity.ok() ? "returned" : "failed");
		if (!identity.ok())
		{
			context_ = 0;
			auto error = failed("read_application_context", identity.error());
			appendDiagnostics(error.detail);
			return error;
		}
		const auto &app = identity.value();
		Json result{ { "package_name", app.package_name }, { "uid", app.uid },
			{ "source_dir", app.source_dir }, { "public_source_dir", app.public_source_dir },
			{ "data_dir", app.data_dir }, { "is_device_protected_storage", app.is_device_protected_storage },
			{ "credential_protected_data_dir", app.credential_protected_data_dir },
			{ "device_protected_data_dir", app.device_protected_data_dir },
			{ "native_library_dir", app.native_library_dir } };
		if (installation_)
		{
			const auto &receipt = installation_->receipt;
			// The receipt always stores CE as data_dir. JavaWorld has already
			// checked the active dataDir against the live Context's storage mode.
			const std::pair<const char *, const char *> fields[] = {
				{ "package_name", "package" }, { "uid", "uid" }, { "source_dir", "source_dir" },
				{ "public_source_dir", "public_source_dir" }, { "credential_protected_data_dir", "data_dir" },
				{ "device_protected_data_dir", "device_protected_data_dir" }, { "native_library_dir", "native_library_dir" }
			};
			for (const auto &[field, key] : fields)
			{
				const auto &expected = receipt.at(key);
				if (expected == result.at(field)) continue;
				context_ = 0;
				return fail(Code::CaseFailed, "ART Application differs from the installation",
					Json{ { "step", "verify_installation" }, { "field", field },
						{ "expected", expected }, { "actual", result.at(field) },
						{ "package_name", app.package_name }, { "source_dir", app.source_dir } });
			}
		}
		if (app.permission_granted.has_value())
		{
			result["permission_check"] = Json{ { "name", permission }, { "granted", *app.permission_granted } };
		}
		if (!provider_authority.empty())
		{
			result["provider_info"] = app.provider
				? Json{ { "package_name", app.provider->package_name }, { "name", app.provider->name },
					{ "authority", app.provider->authority } }
				: Json(nullptr);
		}
		const auto elapsed = std::chrono::steady_clock::now() - start;
		result["same_context"] = true;
		result["lookup_us"] = std::chrono::duration_cast<Micros>(elapsed).count();
		return result;
	}

	Outcome<Json> dispatches(uint64_t, uint64_t) const override
	{
		return fail(Code::NotExposed, "installed_art does not record interpreter dispatches");
	}

    private:
	bool attachOnly() const { return profile_ && profile_->attach_only; }

	Outcome<Json> runLibrary()
	{
		auto &entry = *library_;
		auto diagnostics = std::make_shared<runtime::JniRequests<12>>();
		const auto listener = instance_->addJniListener([diagnostics](const auto &event) {
			diagnostics->record(event);
		});
		const auto start = std::chrono::steady_clock::now();
		auto libc = instance_->loadLibrary(entry.libc);
		runtime::RuntimeInstance::LibraryLoadProgress progress;
		Result<void> inputs;
		if (libc.ok() && entry.provider)
		{
			const auto &target = installation_->receipt.at("target");
			const auto file = target.value("private_copy", givenText(target, "guest_path"));
			const auto &spec = entry.inputs;
			inputs = entry.provider->bindLibraryInputs(givenText(spec, "class"), spec.value("context", "-"),
				spec.value("path", "-"), spec.value("directory", "-"), file);
		}
		auto target = libc.ok() && inputs.ok() ? instance_->loadLibraryWithInfo(entry.target, progress) :
			Result<runtime::RuntimeInstance::LibraryLoadInfo>(libc.ok() ? inputs.error() : libc.error());
		instance_->removeJniListener(listener);
		const auto elapsed = std::chrono::steady_clock::now() - start;
		const auto usage = instance_->javaUsage();
		const auto requests = diagnostics->snapshot();
		const auto count = requests.at("total").get<uint64_t>();
		const bool available = usage.art && usage.art->state != "closed";
		entry.initialized = target.ok() && !count && available && instance_->takesCalls();
		auto &out = entry.result;
		out = Json{ { "entry", "library" }, { "library", installation_->receipt.at("target").at("name") },
			{ "library_context", entry.context }, { "library_initialized", entry.initialized }, { "application_ready", false },
			{ "load_us", std::chrono::duration_cast<Micros>(elapsed).count() },
			{ "jni_registered", usage.registered_natives }, { "jni_diagnostics", count }, { "jni_requests", requests } };
		if (entry.provider) out["library_inputs_bound"] = libc.ok() && inputs.ok();
		out["native_load_succeeded"] = target.ok();
		out["jni_on_load_result"] = progress.on_load_result ? Json(*progress.on_load_result) : Json(nullptr);
		out["target_constructors"] = Json{ { "planned", progress.constructors_planned },
			{ "completed", progress.constructors_completed } };
		using OnLoad = runtime::RuntimeInstance::LibraryLoadProgress::OnLoad;
		switch (progress.on_load)
		{
		case OnLoad::NotReached: out["jni_on_load"] = "not_reached"; break;
		case OnLoad::NotFound: out["jni_on_load"] = "not_found"; break;
		case OnLoad::Requested: out["jni_on_load"] = "requested"; break;
		case OnLoad::Returned: out["jni_on_load"] = "returned"; break;
		}
		if (target.ok())
		{
			const auto version = target.value().jni_on_load_version;
			out["jni_on_load_version"] = version ? Json(*version) : Json(nullptr);
		}
		if (usage.art)
		{
			out["art_state"] = usage.art->state;
			out["art_starts"] = usage.art->starts;
			out["art_requests"] = usage.art->requests;
		}
		{
			std::lock_guard guard(diagnostics_->mutex);
			out["java_demand"] = demandSummary(*diagnostics_->demand);
			appendSessionMonitor(out);
		}
		appendHistory(out);
		if (!entry.initialized)
		{
			out["step"] = !libc.ok() ? "libc" : !inputs.ok() ? "library_inputs" :
				!target.ok() ? "target" : "validate";
			// Host paths in loader errors are private, including the installation directory.
			std::string reason = !target.ok() ? target.error().message :
				count ? "strict JNI validation failed" : !available ? "ART backend closed" :
				"the library stopped the runtime";
			if (reason.find("/apps/") != std::string::npos || reason.find("/root/") != std::string::npos ||
				reason.find("/host-app/") != std::string::npos) reason = "installed library load failed";
			return fail(Code::CaseFailed, reason, out);
		}
		return out;
	}

	// Caller holds diagnostics_->mutex. A library may finish without starting ART.
	void appendSessionMonitor(Json &out) const
	{
		const bool started = ran_ && (!library_ || library_->result.value("art_starts", 0u) != 0);
		appendMonitor(out, *diagnostics_, started, monitor_in_analysis_);
	}

	void record(std::string_view operation, std::string_view status) const
	{
		if (diagnostics_->monitor) diagnostics_->monitor->record(0, 0, 0, "session", operation, status);
	}
	// Member destruction is reversed. Release the directory lock after the ART backend.
	std::unique_ptr<AndroidInstallation> installation_;
	std::unique_ptr<runtime::RuntimeInstance> instance_;
	std::shared_ptr<StartupProfile> profile_;
	std::optional<FirstLookup> lookup_;
	std::shared_ptr<runtime::jni::ArtDiagnostics> diagnostics_;
	std::optional<LibraryEntry> library_;
	std::shared_ptr<JavaHistory> history_;
	const bool monitor_in_analysis_;
	Json method_trace_;
	uint64_t context_ = 0;
	bool ran_ = false;
};

class InstalledArtCase final : public Case
{
    public:
	InstalledArtCase(std::vector<std::string> command, uint64_t first_request_timeout_us,
		std::string monitor_dir, std::filesystem::path environment = {}, Json system = nullptr,
		bool method_trace = false)
		: command_(std::move(command)), first_request_timeout_us_(first_request_timeout_us),
		  monitor_dir_(std::move(monitor_dir)), environment_(std::move(environment)), system_(std::move(system)),
		  method_trace_(method_trace) {}

	const std::filesystem::path &environment() const { return environment_; }

	Json describe() const override
	{
		if (!environment_.empty())
		{
			return Json{ { "name", "installed_art" }, { "functions", Json::array() }, { "environment", system_ },
				{ "prepare", { { "apk", "Host path to the base APK, mutually exclusive with installation_id" },
					{ "installation_id", "Existing ID from dd_installation_list, instead of apk" },
					{ "library", "ARM64 library name or exact lib/arm64-v8a/ member. Required only for entry=library. "
						"entry=library and entry=attach also accept an exact assets/libNAME.so member." },
					{ "library_inputs", libraryInputSchema() },
					{ "library_monitor", { { "type", "boolean" }, { "description",
						"Only for entry=library. Record native process and syscall metadata in the shared "
						"monitor instead of implicit child trace files (default false)." } } },
					{ "library_context", "Only for entry=library. none (default) uses APK DEX. "
						"bind prepares ActivityThread and package Context before Application creation." },
					{ "entry", "library (default) loads the target with on-demand ART and APK DEX. "
						"attach creates the declared Application and verifies its Context before onCreate. "
						"application also calls onCreate." } } },
				{ "description", "Supply apk or installation_id. The default entry initializes "
					"the selected library with strict JNI checks. With attach or application the APK controls loading. "
					"Omit library there for installation.target=null. "
					"Destroy releases the session and preserves application data." } };
		}
		return Json{ { "name", "installed_art" }, { "functions", Json::array() }, { "prepare", Json::object() },
			{ "description", "One live session for the server's configured APK. Prepare defers ART. "
			                 "Run verifies its Application. Read it again with dd_application_context. Inspect the service "
			                 "and worker with dd_case_overview, then release both references with dd_case_destroy." } };
	}

	Outcome<std::unique_ptr<CaseSession>> prepare(AddressBook &book, const Json &args, Json &answer) override
	{
		return prepareWithHistory(book, args, answer, nullptr);
	}

	Outcome<std::unique_ptr<CaseSession>> prepareWithHistory(AddressBook &, const Json &arguments, Json &answer,
		CasePreparation *recording) override
	{
		// The configured APK has one writable data root. Keep the lease until
		// the instance is destroyed, including after a failed first request.
		if (!active_.expired())
		{
			return fail(Code::CaseFailed, "destroy the active installed_art world before reusing its data root",
				Json{ { "step", "installation_busy" } });
		}
		runtime::RuntimeConfig config;
		config.record_initial_svc_events = true;
		if (recording) config.initialization = recording->initialization();
		auto command = command_;
		std::unique_ptr<AndroidInstallation> installation;
		std::optional<LibraryEntry> library;
		bool attach_only = false;
		bool trace_enabled = false;
		if (!environment_.empty())
		{
			const auto entry = givenTextOr(arguments, "entry", "library");
			if (entry != "library" && entry != "attach" && entry != "application")
				return fail(Code::BadArgument, "entry must be library, attach or application");
			if (entry != "library" && arguments.contains("library_context"))
				return fail(Code::BadArgument, "library_context requires entry=library");
			if (const auto it = arguments.find("library_monitor"); it != arguments.end() &&
				(entry != "library" || !it->is_boolean()))
				return fail(Code::BadArgument, "library_monitor requires entry=library and a boolean");
			const auto context = givenTextOr(arguments, "library_context", "none");
			if (context != "none" && context != "bind")
				return fail(Code::BadArgument, "library_context must be none or bind");
			const auto inputs = arguments.find("library_inputs");
			if (inputs != arguments.end() &&
				(entry != "library" || context != "bind" || !validLibraryInputs(*inputs)))
				return fail(Code::BadArgument, "library_inputs requires library_context=bind and distinct named input fields");
			auto staged = prepareInstallation(environment_, arguments, config.initialization.get());
			if (!staged.ok()) return staged.error();
			installation = std::move(staged).value();
			config.device.uid = installation->receipt.at("uid").get<uint32_t>();
			config.device.gid = config.device.uid;
			answer["entry"] = entry;
			const auto properties = (environment_ / (system_.contains("art_property_sources") ?
				"art-runtime.prop" : "root/system/build.prop")).string();
			command.insert(command.end(), { "--property-file", properties });
			if (entry == "library")
			{
				config.property_file = properties;
				auto path = configureInstalledLibrary(*installation, environment_, config);
				if (!path.ok()) return path.error();
				library.emplace();
				library->target = std::move(path).value();
				library->libc = (environment_ / "root/apex/com.android.runtime/lib64/bionic/libc.so").string();
				// Preparation has its own deadline. A later JNI_OnLoad can spend
				// the first ART request budget waiting for the worker.
				config.default_timeout_us = first_request_timeout_us_ + 60'000'000;
				std::erase(command, "--runtime-loaders");
				std::erase(command, "--art-startup-timing");
				library->context = context;
				if (inputs != arguments.end())
				{
					const auto &target = installation->receipt.at("target");
					if (inputs->contains("asset_copy") && target.value("private_copy", "") !=
						"/data/data/" + givenText(installation->receipt, "package") + "/" + givenText(*inputs, "asset_copy"))
						return fail(Code::CaseFailed, "verified asset copy missing from installation");
					library->inputs = *inputs;
				}
				answer["library_context"] = context;
				command.emplace_back(context == "bind" ? "--art-bind-only" : "--art-dex-only");
			}
			else if (entry == "attach")
			{
				attach_only = true;
				command.emplace_back("--art-attach-only");
			}
			if (method_trace_ && !library)
			{
				auto name = installation->beginMethodTrace();
				if (!name.ok()) return name.error();
				command.insert(command.end(), { "--art-method-trace-file", name.value() });
				answer["art_method_trace"] = true;
				trace_enabled = true;
			}
			command.insert(command.end(), { "--apk-install", installation->record });
			answer["installation"] = installation->receipt;
			answer["environment"] = system_;
		}
		if (config.initialization) config.initialization->enter("runtime");
		std::shared_ptr<StartupProfile> profile;
		if (std::ranges::find(command, "--art-startup-timing") != command.end())
		{
			profile = std::make_shared<StartupProfile>(attach_only);
		}
		auto diagnostics = std::make_shared<runtime::jni::ArtDiagnostics>();
		if (library) diagnostics->demand.emplace();
		else if (installation) diagnostics->package_cache = installation->package_cache;
		std::shared_ptr<JavaHistory> history;
		if (installation)
		{
			auto files = JavaHistory::create(environment_, trace_enabled);
			if (!files.ok()) return files.error();
			history = std::move(files).value();
			diagnostics->java_event = [history](std::string_view packet) { history->record(packet); };
			answer["java_history"] = history->summary();
		}
		// JavaHistory has established the private analysis directory before worker startup.
		const bool monitor_in_analysis = installation && monitor_dir_.empty();
		if (monitor_in_analysis || !monitor_dir_.empty())
		{
			const auto path = monitor_in_analysis ? (environment_ / "analysis").string() : monitor_dir_;
			diagnostics->monitor = runtime::observer::RunMonitor::create(path);
			if (!diagnostics->monitor)
				return fail(Code::CaseFailed, "cannot create ART monitor file", Json{ { "step", "art_monitor" } });
			diagnostics->monitor->record(0, 0, 0, "session", "prepare", "deferred");
			// Observe the native instance from creation. Fork and exec inherit
			// this producer, while the ART worker owns a separate sequence.
			if (library && arguments.value("library_monitor", false)) config.monitor = diagnostics->monitor;
		}
		auto instance = runtime::RuntimeInstance::create(config);
		if (!instance.ok()) return failed("runtime", instance.error());
		if (recording && !recording->begin(*instance.value()))
		{
			return fail(Code::CaseFailed, "cannot start syscall history", Json{ { "step", "history" } });
		}

		appendMonitor(answer, *diagnostics, false, monitor_in_analysis);
		auto backend = runtime::jni::startArtProcess(command, runtime::jni::ArtStartup::OnDemand,
			config.initialization, profile, first_request_timeout_us_, diagnostics);
		if (!backend.ok()) return failed("art", backend.error());
		auto installed = instance.value()->installManagedCode(backend.value());
		if (!installed.ok()) return failed("install_managed_code", installed.error());
		if (library && !library->inputs.is_null()) library->provider = backend.value();
		active_ = backend.value();
		answer["art_state"] = instance.value()->javaUsage().art->state;
		answer["art_first_request_timeout_us"] = first_request_timeout_us_;
		answer["art_startup_timing"] = static_cast<bool>(profile);
		answer["fault_report"] = diagnostics->report;
		std::unique_ptr<CaseSession> session = std::make_unique<InstalledSession>(
			std::move(instance.value()), std::move(profile), std::move(diagnostics), std::move(installation),
			std::move(library), trace_enabled, std::move(history), monitor_in_analysis);
		return session;
	}

    private:
	const std::vector<std::string> command_;
	const uint64_t first_request_timeout_us_;
	const std::string monitor_dir_;
	const std::filesystem::path environment_;
	const Json system_;
	const bool method_trace_;
	std::weak_ptr<runtime::jni::ManagedCodeBackend> active_;
};

const InstalledArtCase *installedCase()
{
	for (const Case *entry : cases())
	{
		if (const auto *app = dynamic_cast<const InstalledArtCase *>(entry)) return app;
	}
	return nullptr;
}

} // namespace

bool hasInstalledArtCase()
{
	return installedCase() != nullptr;
}

std::filesystem::path deployedAndroidEnvironment()
{
	const auto *app = installedCase();
	return app ? app->environment() : std::filesystem::path{};
}

bool installedArtStopped(const CaseSession *session)
{
	const auto *app = dynamic_cast<const InstalledSession *>(session);
	return app && app->stopped();
}

Json installedArtAcceptance(const CaseSession &session)
{
	const auto *app = dynamic_cast<const InstalledSession *>(&session);
	return app ? app->acceptance() : Json(nullptr);
}

bool appendArtDiagnostics(CaseSession &session, Json &out)
{
	auto *app = dynamic_cast<InstalledSession *>(&session);
	if (!app) return false;
	app->appendDiagnostics(out);
	return true;
}

void appendJavaHistory(const CaseSession &session, Json &out)
{
	if (const auto *app = dynamic_cast<const InstalledSession *>(&session)) app->appendOverview(out);
}

Outcome<Json> readJavaHistory(CaseSession &session, std::string_view stream, uint64_t offset, uint64_t count, HistoryPage mode)
{
	auto *app = dynamic_cast<InstalledSession *>(&session);
	if (!app) return fail(Code::NotExposed, "only installed_art exposes Java history");
	return app->history(stream, offset, count, mode);
}

Outcome<Json> readApplicationContext(CaseSession &session, std::string_view permission,
	std::string_view provider_authority)
{
	auto *app = dynamic_cast<InstalledSession *>(&session);
	if (!app) return fail(Code::NotExposed, "only installed_art exposes a live ART Application");
	return app->query(permission, provider_authority);
}

Outcome<std::unique_ptr<Case>> deployedArtCase(const std::string &directory, std::string monitor_dir, bool method_trace)
{
	namespace fs = std::filesystem;
	std::error_code error;
	const auto env = fs::canonical(hostPath(directory), error);
	if (error) return fail(Code::CaseFailed, "cannot open Android deployment: " + error.message());
	const auto program = fs::read_symlink("/proc/self/exe", error);
	if (error) return fail(Code::CaseFailed, "cannot locate MCP executable");
	const auto worker = program.parent_path() / "duckemu_worker";
	if (!fs::is_regular_file(worker, error))
		return fail(Code::CaseFailed, "missing duckemu_worker beside duckemu_mcp");
	if (::access(worker.c_str(), X_OK) != 0)
		return fail(Code::CaseFailed, "duckemu_worker is not executable");
	auto system = deploymentRequest({ "check", "--environment", env.string() });
	if (!system.ok()) return system.error();
	constexpr uint64_t timeout_us = 360'000'000;
	std::vector<std::string> command{ worker.string(), "--installed-art", (env / "bootclasspath.txt").string(),
		"--filesystem-root", (env / "host-app").string(), "--filesystem-root", (env / "root").string(),
		"--linker-config", (env / "ld.config.txt").string(),
		"--low-memory", "--mmap-immutable-roots", "--runtime-loaders", "--art-startup-timing",
		"--init-timeout-us", std::to_string(timeout_us) };
	std::unique_ptr<Case> result = std::make_unique<InstalledArtCase>(std::move(command), timeout_us,
		std::move(monitor_dir), env, std::move(system).value(), method_trace);
	return result;
}

std::unique_ptr<Case> installedArtCase(std::vector<std::string> args)
{
	// Accept only the standalone installed-ART configuration. The worker
	// validates file contents when the first Application request starts it.
	std::set<std::string> required{ "--installed-art", "--apk-install", "--filesystem-root",
		"--property-file", "--linker-config" };
	std::string monitor_dir;
	uint64_t first_request_timeout_us = runtime::Initialization::defaultTimeoutUs;
	std::vector<std::string> command;
	command.reserve(args.size() + 1);
	command.emplace_back(); // Worker path, resolved after validating the options.
	for (size_t i = 0; i < args.size(); ++i)
	{
		const auto &key = args[i];
		if (key == "--low-memory" || key == "--mmap-immutable-roots" || key == "--art-startup-timing" ||
			key == "--runtime-loaders")
		{
			if (key == "--runtime-loaders" && std::ranges::find(command, key) != command.end()) return nullptr;
			command.push_back(key);
			continue;
		}
		if (++i == args.size() || args[i].empty() || args[i].starts_with("--")) return nullptr;
		if (key == "--art-monitor")
		{
			if (!monitor_dir.empty()) return nullptr;
			monitor_dir = std::move(args[i]);
			continue;
		}
		if (!required.erase(key) && key != "--filesystem-root" && key != "--init-timeout-us") return nullptr;
		command.push_back(key);
		command.push_back(args[i]);
		if (key == "--init-timeout-us")
		{
			// Worker CLI arguments are decimal, including values with leading zeroes.
			const auto &value = args[i];
			const auto *end = value.data() + value.size();
			const auto parsed = std::from_chars(value.data(), end, first_request_timeout_us, 10);
			if (parsed.ec != std::errc{} || parsed.ptr != end || !first_request_timeout_us) return nullptr;
		}
	}
	if (!required.empty()) return nullptr;

	std::error_code error;
	auto exe = std::filesystem::read_symlink("/proc/self/exe", error);
	if (error) return nullptr;
	command.front() = (exe.parent_path() / "duckemu_worker").string();
	return std::make_unique<InstalledArtCase>(std::move(command), first_request_timeout_us, std::move(monitor_dir));
}

} // namespace duckemu::mcp
