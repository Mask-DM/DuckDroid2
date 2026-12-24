// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace art
{
class DexFile;
}

namespace duckemu::runtime::jni
{
// Only direct writes in the declaring class. A rejected site still counts
// towards ambiguity. PCs are DEX code units from the start of the writer.
struct DexFieldFlow
{
	struct Write
	{
		std::string name, signature;
		uint32_t pc;
		std::string source, rejected;
	};

	std::string field, type;
	uint32_t field_index = 0, dex_index = 0;
	std::vector<Write> writes;
};

// One verified standard DEX. The caller keeps its aligned, immutable bytes
// alive until destruction. ART types stay out of the runtime's public headers.
class AospDex final
{
    public:
	using ClassVisitor = std::function<void(std::string_view parent, bool is_interface)>;
	using InterfaceVisitor = std::function<void(std::string_view descriptor)>;
	using MethodVisitor = std::function<void(std::string_view name, std::string_view signature,
		bool is_static, bool is_native)>;
	using FieldVisitor = std::function<void(std::string_view name, std::string_view type,
		bool is_static, bool is_final, bool is_volatile)>;

	static std::unique_ptr<AospDex> open(std::span<const uint8_t> bytes, const std::string &location,
		std::string *error);
	~AospDex();

	// Enumerates definitions only, in class_def order. The descriptor is
	// borrowed for the duration of the callback.
	void forEachClass(const std::function<void(std::string_view descriptor)> &visitor) const;

	// Exact L...; descriptors in DEX modified UTF-8. Only class definitions
	// count. Views passed to visitors are valid for the call only.
	[[nodiscard]] bool visit(std::string_view descriptor, const ClassVisitor &onClass,
		const InterfaceVisitor &onInterface, const MethodVisitor &onMethod, const FieldVisitor &onField) const;

	[[nodiscard]] std::optional<DexFieldFlow> fieldFlow(std::string_view descriptor,
		std::string_view name, std::string_view signature, std::string &error) const;

	[[nodiscard]] std::optional<std::string> publicStringConstant(std::string_view descriptor,
		std::string_view name) const;

	[[nodiscard]] std::optional<std::vector<std::string>> staticObjectReaders(std::string_view descriptor,
		std::string_view field, std::string_view type_name, std::string &error) const;

    private:
	explicit AospDex(std::unique_ptr<const art::DexFile> file);
	std::unique_ptr<const art::DexFile> file_;
};
} // namespace duckemu::runtime::jni
