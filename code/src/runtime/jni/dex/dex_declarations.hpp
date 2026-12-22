// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"

namespace duckemu::runtime::jni
{
struct DexMethod
{
	std::string name, signature;
	bool is_static, is_native;
};

struct DexField
{
	std::string name, signature;
	bool is_static;
};

struct DexClass
{
	std::string parent;
	std::vector<DexMethod> methods;
	std::vector<DexField> fields;
	std::vector<std::string> interfaces;
	bool boot_api = false;
	bool is_interface = false;
};

class DexDeclarations final
{
    public:
	explicit DexDeclarations(std::string apk_path);
	~DexDeclarations();

	// Explicit supplementary loaders require a verified primary DEX, either
	// standalone or in an archive. The ordinary base APK remains lazy.
	[[nodiscard]] Result<void> prepareSupplement();

	// Names use JNI internal form (java/lang/String). An empty result means
	// no definition in that source. Archive and DEX errors propagate.
	[[nodiscard]] static std::optional<DexClass> lookupBoot(std::string_view name);
	[[nodiscard]] Result<std::optional<DexClass>> lookup(std::string_view name);
	[[nodiscard]] std::size_t verifiedFileCount() const;

    private:
	struct Impl;
	std::unique_ptr<Impl> impl_;
};
} // namespace duckemu::runtime::jni
