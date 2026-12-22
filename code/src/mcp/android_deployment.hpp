// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <filesystem>
#include "mcp/address_book.hpp"

namespace duckemu::runtime
{
class Initialization;
struct RuntimeConfig;
namespace jni
{
struct ArtPackageCache;
}
}

namespace duckemu::mcp
{

// Invoke the packaged installer with server-constructed arguments and a bounded JSON reply.
[[nodiscard]] Outcome<Json> deploymentRequest(const std::vector<std::string> &args,
	runtime::Initialization *init = nullptr);

Outcome<Json> listInstallations(const std::filesystem::path &environment, const Json &arguments);

// Keep the data root leased until the worker and the Java world have stopped.
struct AndroidInstallation
{
	AndroidInstallation() = default;
	AndroidInstallation(const AndroidInstallation &) = delete;
	AndroidInstallation &operator=(const AndroidInstallation &) = delete;
	~AndroidInstallation();

	int lease = -1;
	std::string record;
	Json receipt;

	// The host owns this data, separately from the app's writable VFS.
	std::shared_ptr<runtime::jni::ArtPackageCache> package_cache;
	std::string cache_key;
	std::string cache_status = "disabled";

	// Call once after the live Context has passed its installation checks.
	void finishPackageCache();

	// One startup trace per deployment session. Pass only the basename to the guest.
	[[nodiscard]] Outcome<std::string> beginMethodTrace();
	[[nodiscard]] Outcome<std::string> consumeMethodTrace(bool &truncated);

    private:
	int trace_dir_ = -1;
	int trace_fd_ = -1;
	std::string trace_name_;
	bool closeMethodTrace() noexcept;
};

Outcome<std::unique_ptr<AndroidInstallation>> prepareInstallation(const std::filesystem::path &environment,
	const Json &arguments, runtime::Initialization *init);

// Configure the native runtime from the leased installation. The returned
// load path is internal (an extracted host file or an APK member guest path).
Outcome<std::string> configureInstalledLibrary(const AndroidInstallation &installation,
	const std::filesystem::path &environment, runtime::RuntimeConfig &config);
} // namespace duckemu::mcp
