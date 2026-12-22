// SPDX-License-Identifier: GPL-2.0-only
// Regression: a module whose DT_NEEDED cannot be resolved must return an
// error. The failure path used to erase the Module from the registry and then
// build the message from `registered.soname` / `needed` (a reference into the
// destroyed module), which ASan reports as heap-use-after-free.
//
// Patch a private copy of a real DT_NEEDED entry. Missing framework
// libraries must follow the same error path as any other dependency.

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>

#include "runtime/instance/runtime_instance.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;

namespace
{

std::string ReadFile(const std::string &path)
{
	std::ifstream input(path, std::ios::binary);
	std::ostringstream bytes;
	bytes << input.rdbuf();
	return bytes.str();
}

bool WriteFile(const std::string &path, const std::string &bytes)
{
	std::ofstream output(path, std::ios::binary | std::ios::trunc);
	output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
	return output.good();
}

void CheckMissing(const std::string &directory, const std::string &source, const std::string &soname,
	const std::string &original, const std::string &missing)
{
	std::string bytes = ReadFile(source);
	const std::string entry = original + '\0';
	const auto pos = bytes.find(entry);
	CHECK(pos != std::string::npos);
	CHECK(missing.size() <= original.size());
	if (pos == std::string::npos || missing.size() > original.size())
	{
		return;
	}
	CHECK(bytes.find(entry, pos + entry.size()) == std::string::npos);
	// Preserve .dynstr offsets and the ELF size when the new name is shorter.
	std::string padded = missing;
	padded.resize(original.size(), '\0');
	bytes.replace(pos, original.size(), padded);

	std::string failed_dependency;
	RuntimeConfig config;
	config.library_search_paths = { directory };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	RuntimeInstance &instance = *created.value();
	instance.addModuleListener([&](const observer::ModuleEvent &event) {
		if (event.kind == observer::ModuleEventKind::Needed && !event.ok && event.soname == soname)
		{
			failed_dependency = event.detail;
		}
	});

	const std::string broken = directory + "/" + soname;
	CHECK(WriteFile(broken, bytes));
	auto loaded = instance.loadLibrary(broken);
	CHECK(!loaded.ok());
	if (!loaded.ok())
	{
		CHECK(loaded.error().code == ErrorCode::NotFound);
		CHECK_TEXT(loaded.error().message, soname + ": cannot load dependency " + missing + ": cannot find " + missing);
		CHECK_TEXT(failed_dependency, missing + " (cannot find " + missing + ")");
	}
	CHECK(::unlink(broken.c_str()) == 0);
}

void CheckCall(RuntimeInstance &instance, uint64_t handle, const char *name, uint64_t expected)
{
	auto symbol = instance.lookupSymbol(handle, name);
	CHECK_RESULT(symbol);
	if (!symbol.ok()) return;
	auto called = instance.callFunction(symbol.value());
	CHECK_RESULT(called);
	if (called.ok()) CHECK_EQ(called.value().return_value, expected);
}

void CheckGraphRollback(const std::string &directory)
{
	RuntimeConfig config;
	config.library_search_paths = { directory };
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();

	const std::string provider = directory + "/libversion_provider.so";
	const std::string user = directory + "/libversion_user.so";
	const std::string missing = directory + "/libb.so";
	const auto original = ReadFile(std::string(DUCKEMU_VERSION_DIR) + "/libversion_user.so");
	CHECK(WriteFile(provider, ReadFile(std::string(DUCKEMU_VERSION_DIR) + "/libversion_provider.so")));
	CHECK(WriteFile(user, original));

	// More failures than the TLS table can hold. Every attempt must reach
	// the missing dependency, leaving the provider absent and retryable.
	for (int attempt = 0; attempt < 65; ++attempt)
	{
		auto failed = instance.loadLibrary(user);
		CHECK(!failed.ok() && failed.error().code == ErrorCode::NotFound &&
			failed.error().message.find("libb.so") != std::string::npos);
		CHECK(!instance.lookupSymbol("version_constructor_calls").ok());
		if (failed.ok() || failed.error().code != ErrorCode::NotFound) break;
	}
	auto loaded = instance.loadLibrary(provider);
	CHECK_RESULT(loaded);
	if (loaded.ok())
	{
		CheckCall(instance, loaded.value(), "version_constructor_calls", 1);
		CheckCall(instance, loaded.value(), "version_answer", 22);
		// A failed parent must leave an already committed dependency alone.
		CHECK(!instance.loadLibrary(user).ok());
		CHECK(WriteFile(missing, ReadFile(std::string(DUCKEMU_SO_DIR) + "/libb.so")));
		auto invalid = original;
		const auto name = invalid.find(std::string("ABI_2", 6));
		CHECK(name != std::string::npos);
		if (name != std::string::npos)
		{
			invalid[name + 4] = '9';
			CHECK(WriteFile(user, invalid));
			auto wrong_version = instance.loadLibrary(user);
			CHECK(!wrong_version.ok() && wrong_version.error().code == ErrorCode::NotFound);
			CHECK(!instance.lookupSymbol("b_calls_made").ok());
			CHECK(WriteFile(user, original));
		}
		auto graph = instance.loadLibrary(user);
		CHECK_RESULT(graph);
		if (graph.ok())
		{
			CheckCall(instance, graph.value(), "read_previous", 11);
			CheckCall(instance, graph.value(), "read_current", 22);
			CheckCall(instance, graph.value(), "read_previous_state", 31);
			CheckCall(instance, graph.value(), "read_current_state", 37);
			CheckCall(instance, graph.value(), "read_user_state", 41);
			CheckCall(instance, graph.value(), "read_indirect_delta", 4);
		}
		CheckCall(instance, loaded.value(), "version_constructor_calls", 1);
		CHECK(::unlink(missing.c_str()) == 0);
	}
	CHECK(::unlink(user.c_str()) == 0);
	CHECK(::unlink(provider.c_str()) == 0);
}

} // namespace

int main()
{
	char directory[] = "/tmp/duckemu-missing-dep-XXXXXX";
	const bool created = ::mkdtemp(directory) != nullptr;
	CHECK(created);
	if (created)
	{
		CheckMissing(directory, std::string(DUCKEMU_SO_DIR) + "/liba.so", "liba.so", "libb.so", "libx.so");
		for (const char *name : { "libandroid.so", "libmediandk.so" })
		{
			CheckMissing(directory, DUCKEMU_AOSP15_TEST_SO, "libaosp15_bionic_test.so",
				"libduckemu_async_safe.so", name);
		}
		CheckGraphRollback(directory);
		CHECK(::rmdir(directory) == 0);
	}
	return test::finish("module_missing_dep_test");
}
