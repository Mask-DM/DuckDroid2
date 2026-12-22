// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace duckemu::mcp
{

// Addresses and guest values cross the tool boundary as text: a device address
// with an MTE tag is above 2^53 and does not survive a JSON number. Counts,
// syscall numbers and thread ids use JSON numbers.
[[nodiscard]] std::string hexOf(uint64_t value);
[[nodiscard]] std::string decimalOf(uint64_t value);

// "0x…" or decimal: no sign, no other characters, no overflow. Nullopt for
// anything else, so a mistyped number is refused instead of truncated.
[[nodiscard]] std::optional<uint64_t> parseUnsigned(const std::string &text);

// A path as the caller sees it on Windows ("E:\a\b", "E:/a/b") becomes the
// path of the same file for a server under WSL ("/mnt/e/a/b"). Anything else
// is returned unchanged.
[[nodiscard]] std::string hostPath(const std::string &path);

// A whole file as it is on disk, or nothing when it cannot be read.
[[nodiscard]] std::optional<std::vector<uint8_t> > readFile(const std::string &path);

// The length in bytes of the UTF-8 character that starts at text[at], 1 to 4;
// 0 when the bytes there do not form one (a stray continuation byte, a cut
// character, an overlong form, a surrogate, anything above U+10FFFF). What
// nlohmann::json accepts when it writes a string.
[[nodiscard]] size_t utf8Length(const std::string &text, size_t at);

// Bytes for a JSON string, which must be UTF-8: a character of the text
// stays as it is (0x20..0x7e, or a UTF-8 sequence, so Chinese read from
// memory stays readable); each other byte becomes the four characters \xNN.
[[nodiscard]] std::string printable(const std::string &bytes);

} // namespace duckemu::mcp
