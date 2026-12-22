// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <iosfwd>
#include <optional>
#include <vector>

#include "mcp/tools.hpp"

namespace duckemu::mcp
{

// Serves the tools over the stdio transport of MCP: JSON-RPC 2.0 messages,
// one per line on stdin, one line on stdout for each request. Nothing else
// is written to stdout; a server that logged there would break the stream.
class Server
{
    public:
	explicit Server(AddressBook &book, ServiceLimits limits = {})
		: book_(book), limits_(limits)
	{
	}

	// The answer to one message; none for a notification, which has no id.
	[[nodiscard]] std::optional<Json> handle(const Json &message) const;
	// Answers every line of `input` until it ends.
	void run(std::istream &input, std::ostream &output) const;

	// Called by the stdio event loop and between requests. Returns a poll
	// timeout in milliseconds, or -1 when no world needs a timer.
	int expireIdle() const;

    private:
	[[nodiscard]] const std::vector<Tool> &toolTable() const;
	[[nodiscard]] Json toolCall(const Json &id, const Json &params) const;

	using Clock = std::chrono::steady_clock;
	AddressBook &book_;
	ServiceLimits limits_;
	mutable std::map<std::string, Clock::time_point> deadlines_;
	mutable std::vector<Tool> table_;
	mutable uint64_t table_revision_ = 0;
};

} // namespace duckemu::mcp
