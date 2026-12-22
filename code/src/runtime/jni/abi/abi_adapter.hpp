// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/jni/jni_types.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
struct HostCallArgs;
}

namespace duckemu::runtime::jni
{

enum class CallVariant : uint8_t
{
	Plain,  // x3..x7 and d0..d7 followed by shared overflow slots.
	VaList, // x3 points to the AAPCS64 va_list.
	Array,  // x3 points to an array of jvalue.
};

constexpr bool isFloating(ValueKind kind)
{
	return kind == ValueKind::Float || kind == ValueKind::Double;
}

// Ignore unspecified padding in registers, stack slots and jvalue unions.
constexpr uint64_t valueBits(ValueKind kind, uint64_t raw)
{
	switch (kind)
	{
	case ValueKind::Void: return 0;
	case ValueKind::Boolean: case ValueKind::Byte: return static_cast<uint8_t>(raw);
	case ValueKind::Char: case ValueKind::Short: return static_cast<uint16_t>(raw);
	case ValueKind::Int: case ValueKind::Float: return static_cast<uint32_t>(raw);
	default: return raw;
	}
}

// Returns raw values in declaration order. A variadic jfloat is passed as a
// double. Object arguments stay JNI handles until the caller resolves them.
Result<std::vector<uint64_t> > readCallArguments(const MethodSignature &signature,
	const HostCallArgs &call, CallVariant variant, RuntimeMemory &memory);

} // namespace duckemu::runtime::jni
