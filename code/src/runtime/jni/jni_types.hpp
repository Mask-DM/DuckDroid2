// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace duckemu::runtime::jni
{

// Values that cross the JNI boundary are guest addresses or plain integers;
// host pointers never enter guest memory. A null reference is 0.
using JniHandle = uint64_t;
using JniMethodId = uint64_t;
using JniFieldId = uint64_t;

inline constexpr int32_t kJniOk = 0;
inline constexpr int32_t kJniErr = -1;
inline constexpr int32_t kJniEDetached = -2;
inline constexpr int32_t kJniEVersion = -3;
inline constexpr int32_t kJniENoMem = -4;
inline constexpr int32_t kJniEEXist = -5;
inline constexpr int32_t kJniEInval = -6;

inline constexpr int32_t kJniVersion1_1 = 0x00010001;
inline constexpr int32_t kJniVersion1_2 = 0x00010002;
inline constexpr int32_t kJniVersion1_4 = 0x00010004;
inline constexpr int32_t kJniVersion1_6 = 0x00010006;

enum class ValueKind : uint8_t
{
	Void = 0,
	Boolean,
	Byte,
	Char,
	Short,
	Int,
	Long,
	Float,
	Double,
	Object,
};

// Reflection and ART type tokens share one primitive-to-Class mapping.
struct PrimitiveClass
{
	char tag;
	const char *wrapper;
	const char *descriptor;

	std::string factorySignature() const { return std::string("(") + tag + ")L" + wrapper + ";"; }
	std::string getterName() const { return std::string(descriptor) + "Value"; }
	std::string getterSignature() const { return std::string("()") + tag; }
};

inline constexpr PrimitiveClass kPrimitiveClasses[] = {
	{ 'Z', "java/lang/Boolean", "boolean" },
	{ 'B', "java/lang/Byte", "byte" },
	{ 'C', "java/lang/Character", "char" },
	{ 'S', "java/lang/Short", "short" },
	{ 'I', "java/lang/Integer", "int" },
	{ 'J', "java/lang/Long", "long" },
	{ 'F', "java/lang/Float", "float" },
	{ 'D', "java/lang/Double", "double" },
	{ 'V', "java/lang/Void", "void" },
};

// Object descriptors (L...;) and arrays both use a JNI reference.
ValueKind valueKindOf(char descriptor, bool *ok);

struct MethodSignature
{
	ValueKind result = ValueKind::Void;
	std::vector<ValueKind> args;
};

// Internal class name without the enclosing L and semicolon.
bool validInternalClassName(std::string_view name);

// Parses "(...)<ret>". Returns false on a malformed descriptor.
bool parseMethodSignature(std::string_view signature, MethodSignature *out);

// Abstract JVM descriptor -> dotted class name (java/lang/String -> java.lang.String).
std::string descriptorToClassName(std::string_view descriptor);

} // namespace duckemu::runtime::jni
