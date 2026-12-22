// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <filesystem>
#include <string_view>
#include "mcp/live.hpp"

namespace duckemu::mcp
{

// The server owner selects the installed APK and filesystem at startup.
// Tool requests cannot supply a host command or change the worker arguments.
std::unique_ptr<Case> installedArtCase(std::vector<std::string> args);
// Validate a pre-deployed Android tree before publishing tools for APK staging.
Outcome<std::unique_ptr<Case>> deployedArtCase(const std::string &directory, std::string monitor_dir = {},
	bool method_trace = true);
bool hasInstalledArtCase();
std::filesystem::path deployedAndroidEnvironment();
enum class HistoryPage;
void appendJavaHistory(const CaseSession &session, Json &out);
Outcome<Json> readJavaHistory(CaseSession &session, std::string_view stream, uint64_t offset, uint64_t count, HistoryPage mode);
Outcome<Json> readApplicationContext(CaseSession &session, std::string_view permission = {},
	std::string_view provider_authority = {});
// Returns false for cases which do not own a built-in ART worker.
bool appendArtDiagnostics(CaseSession &session, Json &out);
bool installedArtStopped(const CaseSession *session);
// A Context-only session cannot attest to the target SO or its JNI calls.
Json installedArtAcceptance(const CaseSession &session);

} // namespace duckemu::mcp
