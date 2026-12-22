// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstddef>
#include <iterator>
#include <string_view>

namespace duckemu::mcp
{

// The codes the tools refuse with: the one place they are named (codes.def).
// The name is what goes on the wire as error.code; the meaning is one line for
// the reference. A case refuses with a code of its own when its step fails
// (CASE_FAILED); a case implementation may have more, which are not listed here.
#define DUCKEMU_CODE(enumerator, name, meaning) enumerator,

enum class Code
{
#include "mcp/codes.def"
};

#undef DUCKEMU_CODE

struct CodeInfo
{
	Code code;
	std::string_view name;
	std::string_view meaning;
};

// Every code, in the order of the list.
inline constexpr CodeInfo kCodes[] = {
#define DUCKEMU_CODE(enumerator, name, meaning) { Code::enumerator, name, meaning },
#include "mcp/codes.def"
#undef DUCKEMU_CODE
};

// The name as it goes on the wire.
[[nodiscard]] constexpr std::string_view codeName(Code code)
{
	return kCodes[static_cast<std::size_t>(code)].name;
}

// The meaning, one line.
[[nodiscard]] constexpr std::string_view codeMeaning(Code code)
{
	return kCodes[static_cast<std::size_t>(code)].meaning;
}

[[nodiscard]] constexpr std::size_t codeCount()
{
	return std::size(kCodes);
}

// The code at `place` in the list: place 0 is Code(0).
[[nodiscard]] constexpr const CodeInfo &codeAt(std::size_t place)
{
	return kCodes[place];
}

} // namespace duckemu::mcp
