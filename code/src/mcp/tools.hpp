// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "mcp/address_book.hpp"

namespace duckemu::mcp
{

// Server startup policy. Zero disables each limit. RSS is sampled on
// admission, independently of each world's syscall history limit.
struct ServiceLimits
{
	uint64_t max_host_rss_bytes = 0;
	uint64_t art_reserve_bytes = 0;
	int idle_timeout_ms = 0;
};

struct Tool
{
	std::string name;
	std::string description;
	// JSON Schema for the arguments object.
	Json inputSchema;
	Outcome<Json> (*run)(AddressBook &book, const Json &arguments);
};

// Build a fresh table in listing order. Server reuses it until setCases()
// changes the registry that supplies dd_case_prepare's schema.
[[nodiscard]] std::vector<Tool> tools();

// Calls `tool` with `arguments`, after checking the arguments against the
// schema the tool is listed with, and before the handler runs: a field it does
// not list, a required one left out, and one given as anything but what its
// schema says (the wrong kind, null, an empty string, a spelling outside its
// enum) are BAD_ARGUMENT whatever the state. What a string means (a number, an
// address, an expression) is the handler's to judge.
Outcome<Json> runTool(const Tool &tool, AddressBook &book, const Json &arguments,
	const ServiceLimits &limits = {});

// The calls that were misread by hand before this server existed, each run
// against a throwaway book. Every check says what it guards; one that fails
// turns the whole result into an error that lists them.
Outcome<Json> selfcheck();

} // namespace duckemu::mcp
