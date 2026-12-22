// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "common/error/result.hpp"

namespace duckemu::runtime
{
class RuntimeInstance;
}

namespace duckemu::worker
{

// Everything a target needs to build its guest world. Assembled by the worker
// from configuration; the plugin never reads process-global paths.
struct AppContext
{
	std::string app;    // application plugin id
	std::string library; // the target .so
	std::string rom_libc; // the ROM's libc.so
	std::vector<std::string> library_search_paths;
	// Host directories the guest sees as "/", read-only. Targets that read
	// their own APK or bundled data need one root holding that tree.
	std::vector<std::string> filesystem_roots;
	// Host directory backing guest writes (per-instance sandbox). Empty keeps
	// the guest namespace read-only.
	std::string filesystem_write_root;
	// build.prop-format property overrides, layered over the identity entries
	// derived from the app's device picture.
	std::string property_file;
	// Pins getrandom / /dev/{u,}random / AT_RANDOM for a reproducible replay.
	std::optional<uint64_t> random_seed;
};

// One request as the plugin sees it. Deliberately not protocol::Request: the
// wire format may change without touching target code.
struct AppRequest
{
	std::string op;
	std::map<std::string, std::string> params;
};

struct AppResult
{
	std::map<std::string, std::string> values;
};

struct AppError
{
	std::string code = "APP_ERROR";
	std::string message;
};

// Target-specific work belongs to external projects registered at build time.
class AppPlugin
{
    public:
	virtual ~AppPlugin() = default;

	// Runs once per instance process, after RuntimeInstance::create and before
	// the instance reports ready. Loads modules and installs the Java world.
	virtual bool init(runtime::RuntimeInstance &instance, std::string *error) = 0;

	// Runs once per request. Must leave the instance usable for the next call,
	// even when it returns false.
	virtual bool invoke(runtime::RuntimeInstance &instance,
		const AppRequest &request,
		AppResult *result,
		AppError *error) = 0;
};

// Supplied by duckemu_user_registry or the default empty registry.
// An unregistered application returns NotFound.
Result<std::unique_ptr<AppPlugin> > make_app_plugin(const AppContext &context);

} // namespace duckemu::worker
