// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace art
{
class DexFile;
}

namespace duckemu::runtime::jni
{
// One verified standard DEX. The caller keeps its aligned, immutable bytes
// alive until destruction. ART types stay out of the runtime's public headers.
class AospDex final
{
    public:
	using ClassVisitor = std::function<void(std::string_view parent, bool is_interface)>;
	using InterfaceVisitor = std::function<void(std::string_view descriptor)>;
	using MethodVisitor = std::function<void(std::string_view name, std::string_view signature,
		bool is_static, bool is_native)>;
	using FieldVisitor = std::function<void(std::string_view name, std::string_view type, bool is_static)>;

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

    private:
	explicit AospDex(std::unique_ptr<const art::DexFile> file);
	std::unique_ptr<const art::DexFile> file_;
};
} // namespace duckemu::runtime::jni
