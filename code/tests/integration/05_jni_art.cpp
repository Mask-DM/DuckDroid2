// SPDX-License-Identifier: GPL-2.0-only

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/application_uid.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/world/art_process.hpp"
#include "runtime/jni/world/managed_code.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{

constexpr std::string_view kProbe = "org/duckdroid/art/Probe";

Result<void> checkInstalledContext(jni::ManagedCodeBackend &worker, std::string_view package, bool bind_only = false)
{
	auto context = bind_only ? worker.packageContext() : worker.applicationContext();
	if (!context.ok())
	{
		return context.error();
	}
	const auto *receiver = std::get_if<jni::ManagedObject>(&context.value());
	if (receiver == nullptr)
	{
		return Error{ ErrorCode::NotFound, "installed Context is missing" };
	}
	auto name = worker.call("android/content/Context", "getPackageName", "()Ljava/lang/String;",
		receiver->id, {});
	if (!name.ok())
	{
		return name.error();
	}
	const auto *text = std::get_if<std::u16string>(&name.value());
	if (text == nullptr || *text != std::u16string(package.begin(), package.end()))
	{
		return Error{ ErrorCode::InvalidArgument, "installed Context package does not match" };
	}

	auto info = worker.call("android/content/Context", "getApplicationInfo",
		"()Landroid/content/pm/ApplicationInfo;", receiver->id, {});
	if (!info.ok())
	{
		return info.error();
	}
	const auto *metadata = std::get_if<jni::ManagedObject>(&info.value());
	if (metadata == nullptr)
	{
		return Error{ ErrorCode::NotFound, "installed ApplicationInfo is missing" };
	}
	auto uid = worker.readField("android/content/pm/ApplicationInfo", "uid", "I", metadata->id);
	auto process_uid = worker.call("android/os/Process", "myUid", "()I", std::nullopt, {});
	auto source = worker.readField("android/content/pm/ApplicationInfo", "sourceDir",
		"Ljava/lang/String;", metadata->id);
	if (!uid.ok())
	{
		return uid.error();
	}
	if (!process_uid.ok())
	{
		return process_uid.error();
	}
	if (!source.ok())
	{
		return source.error();
	}
	const auto *value = std::get_if<uint64_t>(&uid.value());
	const auto *actual_uid = std::get_if<uint64_t>(&process_uid.value());
	const auto *path = std::get_if<std::u16string>(&source.value());
	if (value == nullptr || actual_uid == nullptr || !isApplicationUid(*value) || *value != *actual_uid ||
	    path == nullptr || !path->starts_with(u"/") || !path->ends_with(u".apk"))
	{
		return Error{ ErrorCode::InvalidArgument, "installed UID or APK path does not match the target process" };
	}
	return {};
}

} // namespace

int main(int argc, char **argv)
{
	std::string_view installed_package;
	std::string fixture;
	bool context_so = false;
	int first = 1;
	if (argc >= 3 && std::string_view(argv[1]) == "--installed-package")
	{
		installed_package = argv[2];
		first = 3;
		if (!installed_package.empty() && argc >= 5 && std::string_view(argv[3]) == "--context-so")
		{
			fixture = argv[4];
			context_so = true;
			first = 5;
		}
	}
	else if (argc >= 3 && std::string_view(argv[1]) == "--fixture")
	{
		fixture = argv[2];
		first = 3;
	}
	const bool deferred = first < argc && std::string_view(argv[first]) == "--art-on-demand";
	if (deferred)
	{
		++first;
	}
	const bool after_load = first < argc && std::string_view(argv[first]) == "--context-after-load";
	if (after_load) ++first;
	const bool stress = first < argc && std::string_view(argv[first]) == "--stress-objects";
	if (stress) ++first;
	const bool core_only = first < argc && std::string_view(argv[first]) == "--core-only";
	if (core_only) ++first;
	const bool framework_jni = first < argc && std::string_view(argv[first]) == "--framework-jni";
	if (framework_jni) ++first;
	if ((core_only && framework_jni) || ((core_only || framework_jni) && !installed_package.empty()) ||
	    (stress && context_so) ||
	    (after_load && (!deferred || !context_so)) ||
	    argc < first + 2 || std::string_view(argv[first]) != "--")
	{
		std::fprintf(stderr, "usage: %s [--fixture FILE | --installed-package PACKAGE [--context-so FILE]] [--art-on-demand [--context-after-load]] [--stress-objects] [--core-only | --framework-jni] -- ART_WORKER [ARG ...]\n", argv[0]);
		return 2;
	}

	if (fixture.empty())
	{
		std::error_code error;
		auto executable = std::filesystem::read_symlink("/proc/self/exe", error);
		if (error)
		{
			std::fprintf(stderr, "cannot locate fixture directory, specify --fixture FILE\n");
			return 1;
		}
		fixture = (executable.parent_path() / "so-runtime/libjni_art_fixture.so").string();
	}
	const std::vector<std::string> command(argv + first + 1, argv + argc);
	const bool bind_only = std::ranges::find(command, "--art-bind-only") != command.end();
	const bool attach_only = std::ranges::find(command, "--art-attach-only") != command.end();
	if (bind_only && (installed_package.empty() || context_so || stress))
	{
		std::fprintf(stderr, "--art-bind-only checks the installed package without loading a fixture\n");
		return 2;
	}
	const uint64_t initialization_us = installed_package.empty() ? 90'000'000 : 240'000'000;
	auto init = std::make_shared<Initialization>(initialization_us);
	init->enter("art");
	std::shared_ptr<jni::ArtStartupProfile> profile;
	if (std::ranges::find(command, "--art-startup-timing") != command.end())
	{
		profile = std::make_shared<jni::ArtStartupProfile>(attach_only);
	}
	if (attach_only && (!profile || installed_package.empty() || bind_only))
	{
		std::fprintf(stderr, "--art-attach-only requires a timed installed Application session\n");
		return 2;
	}
	// The internal attach entry requires the parent's diagnostic channel.
	auto diagnostics_channel = attach_only ? std::make_shared<jni::ArtDiagnostics>() : nullptr;
	auto worker = jni::startArtProcess(command,
		deferred ? jni::ArtStartup::OnDemand : jni::ArtStartup::Verified, init, profile,
		Initialization::defaultTimeoutUs, diagnostics_channel);
	CHECK_RESULT(worker);
	if (!worker.ok())
	{
		return test::finish("05_jni_art");
	}
	if (!installed_package.empty() && !after_load && !bind_only)
	{
		auto checked = checkInstalledContext(*worker.value(), installed_package);
		CHECK_RESULT(checked);
		if (!checked.ok())
		{
			return test::finish("05_jni_art");
		}
	}

	init->enter("runtime");
	RuntimeConfig config;
	config.initialization = init;
	// Both startup modes run the entire JNI fixture inside one guest call.
	// The initialization deadline still caps this call at the remaining budget.
	config.default_timeout_us = initialization_us;
	std::atomic_uint64_t diagnostics{0};
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return test::finish("05_jni_art");
	}
	auto &instance = *created.value();
	instance.addJniListener([&diagnostics](const auto &) { ++diagnostics; });

	auto absent = instance.resolveApplicationContext();
	CHECK(!absent.ok() && absent.error().code == ErrorCode::NotFound);
	auto no_package = instance.resolvePackageContext();
	CHECK(!no_package.ok() && no_package.error().code == ErrorCode::NotFound);
	auto backend = instance.installManagedCode(worker.value());
	CHECK_RESULT(backend);
	if (!backend.ok())
	{
		return test::finish("05_jni_art");
	}

	if (deferred && (installed_package.empty() || after_load || bind_only))
	{
		const auto usage = instance.javaUsage();
		CHECK(usage.art && usage.art->state == "deferred" && usage.art->starts == 0 && usage.art->requests == 0);
	}

	const bool installed_loaders = !installed_package.empty() && worker.value()->runtimeLoadersEnabled();
	uint64_t package_loader = 0;
	auto check_package_loader = [&](const jni::JavaUsage &usage) {
		const auto &rows = usage.class_loaders;
		CHECK(rows.size() >= 2);
		if (rows.size() < 2) return;
		const auto &primary = rows[1];
		CHECK(primary.id == 1 && primary.source == "primary" && primary.parent == 0);
		CHECK(jni::validLoaderType(primary.type));
		CHECK(primary.object_id && *primary.object_id != 0);
		if (!package_loader) package_loader = primary.object_id.value_or(0);
		CHECK(primary.object_id == package_loader);
		CHECK_EQ(primary.registered_natives, usage.registered_natives);
	};
	auto verify_context = [&] {
		auto package = instance.resolvePackageContext();
		auto again = instance.resolvePackageContext();
		CHECK_RESULT(package);
		CHECK_RESULT(again);
		CHECK(package.ok() && again.ok() && package.value() != 0 && package.value() == again.value());
		auto first_context = instance.resolveApplicationContext();
		if (bind_only)
		{
			CHECK(!first_context.ok() && first_context.error().code == ErrorCode::NotFound);
			const auto usage = instance.javaUsage();
			CHECK(!usage.application);
			CHECK(usage.art && usage.art->starts == 1 && usage.art->requests > 0);
			return;
		}
		if (installed_loaders) check_package_loader(instance.javaUsage());
		auto second_context = instance.resolveApplicationContext();
		if (installed_loaders) check_package_loader(instance.javaUsage());
		CHECK_RESULT(first_context);
		CHECK_RESULT(second_context);
		CHECK(first_context.ok() && second_context.ok() && first_context.value() != 0 &&
			first_context.value() == second_context.value() && package.ok() && package.value() != first_context.value());
	};
	if (!installed_package.empty() && !after_load) verify_context();

	if (bind_only)
	{
		CHECK_RESULT(checkInstalledContext(*worker.value(), installed_package, true));
		CHECK(!init->finish().timed_out);
		CHECK_EQ(diagnostics.load(), 0U);
		return test::finish("05_jni_art");
	}

	const auto pre_load = instance.javaUsage();
	init->enter("target");
	auto library = instance.loadLibraryWithInfo(fixture);
	CHECK_RESULT(library);
	if (!library.ok())
	{
		return test::finish("05_jni_art");
	}

	CHECK(library.value().jni_on_load_version == jni::kJniVersion1_6);
	const auto post_load = instance.javaUsage();
	if (installed_loaders) check_package_loader(post_load);
	CHECK_EQ(post_load.local_refs, pre_load.local_refs);
	if (after_load)
	{
		// A Context query before the usage check would start a deferred backend.
		const auto usage = instance.javaUsage();
		CHECK(usage.art && usage.art->starts == 1 && usage.art->requests > 0);
		CHECK_RESULT(checkInstalledContext(*worker.value(), installed_package));
		verify_context();
	}
	auto application = worker.value()->lookupClass("android/app/Application");
	CHECK_RESULT(application);
	if (core_only)
	{
		CHECK(application.ok() && !application.value().has_value());
		constexpr auto owner = "org/duckdroid/art/Probe$Declarations";
		auto check_native = [&](std::string_view signature, std::optional<bool> expected) {
			auto found = worker.value()->lookupNativeMethod(owner, "choose", signature);
			CHECK_RESULT(found);
			CHECK(found.ok() && found.value() == expected);
		};
		check_native("(I)I", true);
		check_native("([[Lorg/duckdroid/art/Probe;[[I)I", false);
		check_native("(I)J", std::nullopt);
		check_native("([Lorg/duckdroid/art/Probe;[[I)I", std::nullopt);
		check_native("(Landroid/location/LocationManager;)I", std::nullopt);
		auto ordinary = worker.value()->lookupNativeMethod(kProbe, "evaluate", "(I)I");
		CHECK(ordinary.ok() && !ordinary.value());
	}
	else
	{
		CHECK(application.ok() && application.value() == "android/content/ContextWrapper");
	}
	if (framework_jni)
	{
		const std::array<jni::ManagedValue, 1> args{std::u16string(u"ro.build.version.sdk")};
		auto property = worker.value()->call("android/os/SystemProperties", "get",
			"(Ljava/lang/String;)Ljava/lang/String;", std::nullopt, args);
		CHECK_RESULT(property);
		const auto *sdk = property.ok() ? std::get_if<std::u16string>(&property.value()) : nullptr;
		CHECK(sdk && *sdk == u"35");
		auto field = worker.value()->readField("android/os/Build$VERSION", "SDK_INT", "I", std::nullopt);
		CHECK_RESULT(field);
		const auto *version = field.ok() ? std::get_if<uint64_t>(&field.value()) : nullptr;
		CHECK(version && *version == DUCKEMU_ANDROID_API);
		auto context = worker.value()->applicationContext();
		CHECK_RESULT(context);
		CHECK(context.ok() && std::holds_alternative<std::monostate>(context.value()));
	}
	if (installed_package.empty())
	{
		auto package = instance.resolvePackageContext();
		CHECK(!package.ok() && package.error().code == ErrorCode::NotFound);
	}
	const auto registered = instance.registeredNativeCount();
	CHECK_EQ(registered, context_so ? 1U : 15U);
	auto result = instance.callRegisteredNative(kProbe, "exercise", "(I)I", {21});
	const auto report = init->finish();
	CHECK(!report.timed_out && !init->active());
	CHECK(report.phase == "jni-call");
	if (profile)
	{
		// Include only the worker checkpoints. Context resolution can happen
		// inside JNI_OnLoad and has no independent import timestamp here.
		std::printf("  startup_us");
		const auto *next = profile->intervals(profile->started, {}, [](const char *stage, int64_t us) {
			CHECK(us >= 0);
			std::printf(" %s=%lld", stage, static_cast<long long>(us));
		});
		std::printf("\n");
		CHECK(next && std::string_view(next) == "context_import");
		if (attach_only) CHECK(profile->count == jni::ArtStartupProfile::markers.size());
	}
	CHECK_RESULT(result);
	if (result.ok() && library.value().jni_on_load_version)
	{
		CHECK_EQ(result.value(), 70U);
		std::printf("  JNI_OnLoad=0x%08x registered=%llu exercise(21)=%llu\n",
			static_cast<unsigned>(*library.value().jni_on_load_version),
			static_cast<unsigned long long>(registered), static_cast<unsigned long long>(result.value()));
	}

	const auto before = instance.javaUsage();
	CHECK_EQ(before.local_refs, post_load.local_refs);
	CHECK(before.art && before.art->state == "open" && before.art->starts == 1);
	CHECK(before.imported_classes > 0 && before.registered_natives == registered);
	constexpr uint64_t calls = 5;
	const auto start = std::chrono::steady_clock::now();
	for (uint64_t i = 0; i < calls; ++i)
	{
		auto value = instance.callRegisteredNative(kProbe, "exercise", "(I)I", {i});
		CHECK_RESULT(value);
		CHECK(value.ok() && value.value() == 3 * i + 7);
	}
	const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
		std::chrono::steady_clock::now() - start);
	const auto after = instance.javaUsage();
	CHECK(before.imported_classes == after.imported_classes && before.imported_objects == after.imported_objects);
	CHECK(after.registered_natives == registered);
	CHECK_EQ(after.local_refs, before.local_refs);
	CHECK_EQ(after.global_refs, before.global_refs);
	CHECK_EQ(after.weak_global_refs, before.weak_global_refs);
	CHECK(before.art && after.art && after.art->starts == 1 && after.art->requests == before.art->requests + calls);
	if (after.art)
	{
		std::printf("  calls=%llu elapsed_us=%lld art_starts=%llu art_requests=%llu imported_classes=%llu imported_objects=%llu\n",
			static_cast<unsigned long long>(calls), static_cast<long long>(elapsed.count()),
			static_cast<unsigned long long>(after.art->starts), static_cast<unsigned long long>(after.art->requests),
			static_cast<unsigned long long>(after.imported_classes), static_cast<unsigned long long>(after.imported_objects));
	}

	// The standalone fixture deliberately misses two classes and rejects three registrations.
	CHECK_EQ(diagnostics.load(), context_so ? 0U : 5U);
	if (!context_so && worker.value()->nativeBridgeEnabled())
	{
		// Rejected ABIs must not consume the last slot needed by the sibling.
		for (const auto *name : { "fastOnly", "criticalOnly" })
		{
			auto declared = worker.value()->lookupNativeMethod(kProbe, name, "(I)I");
			CHECK(declared.ok() && declared.value() == true);
			auto rejected = worker.value()->bindNative(kProbe, name, "(I)I", UINT64_MAX, true);
			CHECK(!rejected.ok() && rejected.error().code == ErrorCode::Unsupported);
		}
		auto callbacks = instance.callRegisteredNative(kProbe, "runCallbacks", "()I", {});
		CHECK_RESULT(callbacks);
		CHECK(callbacks.ok() && callbacks.value() == 112);
		const auto returned = instance.javaUsage();
		CHECK_EQ(returned.local_refs, before.local_refs);
		CHECK_EQ(returned.global_refs, before.global_refs);
		CHECK_EQ(returned.weak_global_refs, before.weak_global_refs);
		if (callbacks.ok()) std::printf("  native_callbacks=%llu\n",
			static_cast<unsigned long long>(callbacks.value()));
		if (callbacks.ok() && callbacks.value() == 112) std::printf("  mixed_callback_args=32\n");
	}
	const bool context_dex = !context_so && worker.value()->contextDexEnabled();
	const bool dynamic = installed_package.empty() && worker.value()->runtimeLoadersEnabled();
	const uint64_t bridge = worker.value()->nativeBridgeEnabled() ? 1 : 0;
	auto check_loaders = [&](uint64_t flags, uint64_t expected) {
		auto loaders = instance.callRegisteredNative(kProbe, "runLoaders", "(I)I", {flags});
		CHECK_RESULT(loaders);
		CHECK(loaders.ok() && loaders.value() == expected);
		const auto scoped = instance.javaUsage();
		CHECK_EQ(scoped.registered_natives, registered + bridge);
		CHECK_EQ(scoped.local_refs, before.local_refs);
		CHECK_EQ(scoped.global_refs, before.global_refs);
		CHECK_EQ(scoped.weak_global_refs, before.weak_global_refs);
		const auto &rows = scoped.class_loaders;
		const size_t dynamic_begin = context_dex ? 3 : 2;
		const size_t expected_rows = dynamic_begin + ((flags & 2) ? 3 : 0);
		CHECK_EQ(rows.size(), expected_rows);
		if (rows.size() != expected_rows) return;
		CHECK(rows[0].source == "boot" && !rows[0].parent);
		CHECK(rows[1].source == "primary" && rows[1].registered_natives == registered);
		if (context_dex)
			CHECK(rows[2].source == "context" && rows[2].object_id && rows[2].registered_natives == bridge);
		uint64_t objects = 0;
		for (const auto &row : rows) objects += row.objects;
		CHECK_EQ(objects, scoped.imported_objects);
		if (flags & 2)
		{
			constexpr std::array<std::string_view, 3> types{ "dalvik/system/DexClassLoader",
				"dalvik/system/PathClassLoader", "dalvik/system/InMemoryDexClassLoader" };
			for (size_t i = 0; i < types.size(); ++i)
			{
				const auto &row = rows[dynamic_begin + i];
				CHECK(row.id == 3 + i && row.parent == (i == 1 ? 3 : 0));
				CHECK(row.source == "dynamic" && row.type == types[i]);
				CHECK(row.object_id && (i == 1 ? row.classes == 0 : row.classes >= 2));
				CHECK_EQ(row.registered_natives, (i == 2 && !context_dex) ? bridge : 0);
				for (size_t j = 0; j < i; ++j) CHECK(rows[dynamic_begin + j].object_id != row.object_id);
				std::printf("  loader=%llu parent=%llu object_id=%llu classes=%llu objects=%llu natives=%llu type=%s\n",
					static_cast<unsigned long long>(row.id), static_cast<unsigned long long>(row.parent.value_or(0)),
					static_cast<unsigned long long>(row.object_id.value_or(0)), static_cast<unsigned long long>(row.classes),
					static_cast<unsigned long long>(row.objects), static_cast<unsigned long long>(row.registered_natives), row.type.c_str());
			}
		}
		if (loaders.ok()) std::printf((flags & 2) ? "  dynamic_loaders=%lld dynamic_registered=%llu\n" :
			"  loader_scopes=%lld scoped_registered=%llu\n",
			static_cast<long long>(loaders.value()), static_cast<unsigned long long>(scoped.registered_natives));
	};
	if (context_dex) check_loaders(bridge, 2);
	if (dynamic)
	{
		// The fixture, not ArtWorker, creates additional loaders from its
		// own test DEX. The standalone worker takes the primary input last.
		const std::array<jni::ManagedValue, 1> args{std::filesystem::path(command.back()).u16string()};
		auto setup = worker.value()->call(kProbe, "setup", "(Ljava/lang/String;)V", std::nullopt, args);
		CHECK_RESULT(setup);
		if (!setup.ok()) return test::finish("05_jni_art");
		const auto *returned = std::get_if<uint64_t>(&setup.value());
		CHECK(returned && *returned == 0);
		if (!returned || *returned != 0) return test::finish("05_jni_art");
		// Only one bridge slot remains. The context test uses it when present.
		check_loaders(2 | (context_dex ? 0 : bridge), 3);
	}
	if (stress)
	{
		constexpr uint64_t count = jni::kManagedObjectLimit + 1;
		auto loop = instance.callRegisteredNative(kProbe, "stressObjects", "(I)I", {count});
		CHECK_RESULT(loop);
		CHECK(loop.ok() && loop.value() == count);
		const auto retained = instance.javaUsage();
		// Collection retains the three probe roots and a pending exception.
		// The context test retains both inputs. The runtime test retains
		// two defining loaders and the child that delegated to the first.
		const uint64_t loader_roots = (context_dex ? 2 : 0) + (dynamic ? 3 : 0);
		// Installed sessions retain both Contexts and, when exported, their loader.
		const uint64_t app_roots = installed_package.empty() ? 0 : installed_loaders ? 3 : 2;
		const auto limit = jni::kManagedReleaseBatch + 4 + loader_roots + app_roots;
		CHECK(retained.imported_objects <= limit);
		CHECK(retained.released_objects >= count);
		CHECK(retained.peak_imported_objects <= limit);
		CHECK_EQ(retained.local_refs, before.local_refs);
		CHECK_EQ(retained.global_refs, before.global_refs);
		CHECK_EQ(retained.weak_global_refs, before.weak_global_refs);
		if (loop.ok()) std::printf("  stress_result=%lld retained_objects=%llu peak_objects=%llu released=%llu\n",
			static_cast<long long>(loop.value()), static_cast<unsigned long long>(retained.imported_objects),
			static_cast<unsigned long long>(retained.peak_imported_objects),
			static_cast<unsigned long long>(retained.released_objects));
	}
	CHECK_EQ(diagnostics.load(), context_so ? 0U : 5U);
	if (installed_loaders)
	{
		const auto usage = instance.javaUsage();
		check_package_loader(usage);
		if (usage.class_loaders.size() >= 2)
			std::printf("  package_loader=%s object_id=%llu registered=%llu\n", usage.class_loaders[1].type.c_str(),
				static_cast<unsigned long long>(package_loader), static_cast<unsigned long long>(usage.registered_natives));
	}
	if (!installed_package.empty())
	{
		std::printf("  context=%s jni_diagnostics=%llu first_call_us=%llu local_refs=%llu "
			"global_refs=%llu weak_global_refs=%llu\n", after_load ? "after-load" : "before-load",
			static_cast<unsigned long long>(diagnostics.load()),
			static_cast<unsigned long long>(report.elapsed_us),
			static_cast<unsigned long long>(after.local_refs),
			static_cast<unsigned long long>(after.global_refs),
			static_cast<unsigned long long>(after.weak_global_refs));
	}

	// An exception that escapes the native frame faults the session.
	const auto negative = static_cast<uint64_t>(static_cast<int64_t>(-1));
	auto thrown = instance.callRegisteredNative(kProbe, "exercise", "(I)I", {negative});
	CHECK(!thrown.ok());
	if (!thrown.ok())
	{
		CHECK(thrown.error().message == "uncaught Java exception: java.lang.IllegalArgumentException");
	}

	CHECK(!instance.takesCalls());
	auto faulted = instance.resolveApplicationContext();
	CHECK(!faulted.ok() && faulted.error().code == ErrorCode::InvalidArgument);
	auto faulted_package = instance.resolvePackageContext();
	CHECK(!faulted_package.ok() && faulted_package.error().code == ErrorCode::InvalidArgument);
	CHECK(!instance.callRegisteredNative(kProbe, "exercise", "(I)I", {2}).ok());
	return test::finish("05_jni_art");
}
