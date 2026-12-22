// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/format.hpp"

#include <cctype>
#include <cstdio>

namespace duckemu::mcp
{

std::string hexOf(uint64_t value)
{
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
	return buffer;
}

std::string decimalOf(uint64_t value)
{
	return std::to_string(value);
}

std::optional<uint64_t> parseUnsigned(const std::string &text)
{
	if (text.empty())
	{
		return std::nullopt;
	}
	size_t at = 0;
	uint8_t base = 10;
	if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
	{
		base = 16;
		at = 2;
	}
	else if (text.size() > 1 && text[0] == '0')
	{
		base = 8;
		at = 1;
	}
	uint64_t value = 0;
	for (; at < text.size(); ++at)
	{
		const unsigned char ch = static_cast<unsigned char>(text[at]);
		uint8_t digit = 0;
		if (ch >= '0' && ch <= '9')
		{
			digit = static_cast<uint8_t>(ch - '0');
		}
		else if (base == 16 && ch >= 'a' && ch <= 'f')
		{
			digit = static_cast<uint8_t>(ch - 'a' + 10);
		}
		else if (base == 16 && ch >= 'A' && ch <= 'F')
		{
			digit = static_cast<uint8_t>(ch - 'A' + 10);
		}
		else
		{
			return std::nullopt;
		}
		if (digit >= base || value > (UINT64_MAX - digit) / base)
		{
			return std::nullopt;
		}
		value = value * base + digit;
	}
	return value;
}

std::optional<std::vector<uint8_t> > readFile(const std::string &path)
{
	std::FILE *file = std::fopen(path.c_str(), "rb");
	if (file == nullptr)
	{
		return std::nullopt;
	}
	std::vector<uint8_t> bytes;
	uint8_t buffer[65536];
	size_t got = 0;
	while ((got = std::fread(buffer, 1, sizeof(buffer), file)) > 0)
	{
		bytes.insert(bytes.end(), buffer, buffer + got);
	}
	const bool whole = std::ferror(file) == 0;
	std::fclose(file);
	if (!whole)
	{
		return std::nullopt;
	}
	return bytes;
}

std::string hostPath(const std::string &path)
{
	// A drive letter and a separator: "E:\" or "e:/".
	if (path.size() < 3 || !std::isalpha(static_cast<unsigned char>(path[0])) || path[1] != ':' ||
	    (path[2] != '\\' && path[2] != '/'))
	{
		return path;
	}
	std::string out = "/mnt/";
	out += static_cast<char>(std::tolower(static_cast<unsigned char>(path[0])));
	for (size_t i = 2; i < path.size(); ++i)
	{
		out += path[i] == '\\' ? '/' : path[i];
	}
	return out;
}

size_t utf8Length(const std::string &text, size_t at)
{
	const size_t size = text.size();
	if (at >= size)
	{
		return 0;
	}
	const auto lead = static_cast<unsigned char>(text[at]);
	const auto second = static_cast<unsigned char>(at + 1 < size ? text[at + 1] : '\0');
	const auto continuation = [size](const std::string &whole, size_t i) {
		return i < size && (static_cast<unsigned char>(whole[i]) & 0xc0) == 0x80;
	};
	const bool cont2 = at + 1 < size && (second & 0xc0) == 0x80;
	const bool cont3 = continuation(text, at + 2);
	const bool cont4 = continuation(text, at + 3);
	// The byte after the lead lies in [low, high].
	const auto secondWithin = [&second, cont2](uint8_t low, uint8_t high) {
		return cont2 && second >= low && second <= high;
	};
	if (lead < 0x80)
	{
		return 1;
	}
	// Table 3 of RFC 3629, one line a row; the leads that are in no row
	// (C0, C1, F5..FF) start no character.
	if (lead >= 0xc2 && lead <= 0xdf && cont2)
	{
		return 2;
	}
	if (lead == 0xe0 && secondWithin(0xa0, 0xbf) && cont3)
	{
		return 3;
	}
	if (lead >= 0xe1 && lead <= 0xec && cont2 && cont3)
	{
		return 3;
	}
	if (lead == 0xed && secondWithin(0x80, 0x9f) && cont3)
	{
		return 3;
	}
	if (lead >= 0xee && lead <= 0xef && cont2 && cont3)
	{
		return 3;
	}
	if (lead == 0xf0 && secondWithin(0x90, 0xbf) && cont3 && cont4)
	{
		return 4;
	}
	if (lead >= 0xf1 && lead <= 0xf3 && cont2 && cont3 && cont4)
	{
		return 4;
	}
	if (lead == 0xf4 && secondWithin(0x80, 0x8f) && cont3 && cont4)
	{
		return 4;
	}
	return 0;
}

std::string printable(const std::string &bytes)
{
	std::string out;
	out.reserve(bytes.size());
	for (size_t at = 0; at < bytes.size();)
	{
		const auto byte = static_cast<unsigned char>(bytes[at]);
		// Only from 0x80 on can a byte start a character of more than one.
		const size_t width = byte >= 0x80 ? utf8Length(bytes, at) : 0;
		if (byte >= 0x20 && byte < 0x7f)
		{
			out += bytes[at];
			++at;
		}
		else if (width > 0)
		{
			out.append(bytes, at, width);
			at += width;
		}
		else
		{
			char escape[8];
			std::snprintf(escape, sizeof(escape), "\\x%02x", byte);
			out += escape;
			++at;
		}
	}
	return out;
}

} // namespace duckemu::mcp
