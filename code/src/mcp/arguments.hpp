// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "mcp/address_book.hpp"
#include "mcp/codes.hpp"
#include "mcp/format.hpp"

namespace duckemu::mcp
{

// Reading the arguments of a tool call. A missing or malformed field is an
// error that names the field; nothing is defaulted that the caller meant to
// say.
//
// Two ways in, by what was checked already. requireText, optionalText and
// numberField are for JSON no schema checked: the book's own API, which a
// facts file reaches as well as a tool. The given* functions are for the
// arguments of a tool runTool checked against its schema (tools.hpp): there,
// of the kind the schema says, never null or an empty string; a handler using
// them judges what a value means, not what it is.

// A refusal. A case implementation that refuses with a code of its own names
// it as text; the framework's codes are Code (codes.hpp), and a tool refuses
// with fail(Code, ...).
inline ToolError fail(std::string code, std::string message, Json detail = Json::object())
{
	return ToolError{ std::move(code), std::move(message), std::move(detail) };
}

inline ToolError fail(Code code, std::string message, Json detail = Json::object())
{
	return fail(std::string(codeName(code)), std::move(message), std::move(detail));
}

// What a JSON value was given as, for a refusal that says so.
inline std::string givenAs(const Json &value)
{
	if (value.is_null())
	{
		return "null";
	}
	if (value.is_boolean())
	{
		return value.get<bool>() ? "true" : "false";
	}
	if (value.is_number())
	{
		return "the JSON number " + value.dump();
	}
	if (value.is_string())
	{
		const std::string text = value.get<std::string>();
		return text.empty() ? "an empty string" : "the string \"" + text + "\"";
	}
	return value.is_array() ? "an array" : "an object";
}

inline Outcome<std::string> requireText(const Json &fields, const char *key)
{
	const auto found = fields.find(key);
	if (found == fields.end())
	{
		return fail(Code::BadArgument,
			std::string("field '") + key + "' is required and must be a non-empty string");
	}
	if (found->is_string() && !found->get<std::string>().empty())
	{
		return found->get<std::string>();
	}
	// Given, but not as a non-empty string. Said so with what it was: a client
	// whose model writes a number as a JSON number, or leaves an optional field
	// in as null, can set it right from this alone.
	return fail(Code::BadArgument,
		std::string("field '") + key + "' must be a non-empty string; it was given as " + givenAs(*found) +
			(found->is_number() ? " (write it as text: \"0x10\" or \"16\")" : ""),
		Json{ { key, *found } });
}

// A field that may be left out. "" is left out too: the saved facts write an
// optional field that has no value that way. Given as anything but a string,
// it is an error that names the field: a value of another kind is not taken
// for one not given.
inline Outcome<std::optional<std::string>> optionalText(const Json &fields, const char *key)
{
	const auto found = fields.find(key);
	if (found == fields.end() || (found->is_string() && found->get<std::string>().empty()))
	{
		return std::optional<std::string>();
	}
	if (found->is_string())
	{
		return std::optional<std::string>(found->get<std::string>());
	}
	return fail(Code::BadArgument,
		std::string("field '") + key + "' must be a non-empty string; it was given as " + givenAs(*found),
		Json{ { key, *found } });
}

// A string that is not the number a field must hold.
inline ToolError notANumber(const char *key, const std::string &text)
{
	return fail(Code::BadArgument,
		std::string("field '") + key + "' must be an unsigned 64-bit integer written as \"0x…\" or decimal",
		Json{ { key, text } });
}

// An unsigned 64-bit integer written as text: "0x…" or decimal.
inline Outcome<uint64_t> numberField(const Json &fields, const char *key)
{
	const Outcome<std::string> text = requireText(fields, key);
	if (!text.ok())
	{
		return text.error();
	}
	const auto value = parseUnsigned(text.value());
	if (!value.has_value())
	{
		return notANumber(key, text.value());
	}
	return value.value();
}

// A field runTool checked: there, and a non-empty string.
inline std::string givenText(const Json &arguments, const char *key)
{
	return arguments.at(key).get<std::string>();
}

// The same for a field the schema says may be left out: `fallback` then.
inline std::string givenTextOr(const Json &arguments, const char *key, std::string fallback)
{
	const auto found = arguments.find(key);
	return found == arguments.end() ? std::move(fallback) : found->get<std::string>();
}

// A boolean field that may be left out.
inline bool givenFlag(const Json &arguments, const char *key, bool fallback)
{
	const auto found = arguments.find(key);
	return found == arguments.end() ? fallback : found->get<bool>();
}

// A number field runTool checked to be a string: whether it is the number is
// what is judged here.
inline Outcome<uint64_t> givenNumber(const Json &arguments, const char *key)
{
	const std::string text = givenText(arguments, key);
	const auto value = parseUnsigned(text);
	if (!value.has_value())
	{
		return notANumber(key, text);
	}
	return value.value();
}

// The same for one that may be left out: `fallback` then.
inline Outcome<uint64_t> givenNumberOr(const Json &arguments, const char *key, uint64_t fallback)
{
	return arguments.contains(key) ? givenNumber(arguments, key) : Outcome<uint64_t>(fallback);
}

} // namespace duckemu::mcp
