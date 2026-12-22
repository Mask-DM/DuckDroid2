// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/server.hpp"

#include <algorithm>
#include <cstdio>
#include <istream>
#include <ostream>
#include <string>
#include <utility>

#include "mcp/live.hpp"

namespace duckemu::mcp
{
namespace
{

// The protocol revisions this server speaks; the first is what it answers
// when the client names none of them.
constexpr const char *const kProtocolVersions[] = { "2025-06-18", "2025-03-26", "2024-11-05" };
constexpr const char *const kServerName = "duckemu_mcp";
constexpr const char *const kServerVersion = "0.1.0";

// JSON-RPC error codes (jsonrpc.org/specification, section 5.1).
constexpr int kParseError = -32700;
constexpr int kInvalidRequest = -32600;
constexpr int kMethodNotFound = -32601;
constexpr int kInvalidParams = -32602;
constexpr int kInternalError = -32603;

constexpr const char *const kInstructions =
	"Addresses, offsets, decimals and flag bits are worked out here, never by hand. Addresses "
	"and guest values are strings; counts, syscall numbers and thread ids are JSON numbers. "
	"Resolve a place with dd_addr before using "
	"it; read bytes with dd_read, which says when an address lies inside a longer string. "
	"Before a derived number is written down or relied on, dd_fact_check it. A refusal "
	"(NOT_IN_MODULE, MODULE_UNKNOWN, AMBIGUOUS_SOURCE, MISMATCH, ...) carries what is known: "
	"read it, do not work around it. Run dd_selfcheck before trusting any answer.";

Json reply(const Json &id, Json result)
{
	Json response{ { "jsonrpc", "2.0" }, { "id", id } };
	response["result"] = std::move(result);
	return response;
}

Json failure(const Json &id, int code, std::string message, Json data = Json())
{
	Json error = Json{ { "code", code }, { "message", std::move(message) } };
	if (!data.is_null())
	{
		error["data"] = std::move(data);
	}
	return Json{ { "jsonrpc", "2.0" }, { "id", id }, { "error", std::move(error) } };
}

Json methodList()
{
	Json methods = Json::array();
	for (const char *name : { "initialize", "ping", "tools/list", "tools/call", "resources/list",
		     "resources/templates/list", "prompts/list", "logging/setLevel" })
	{
		methods.push_back(name);
	}
	return methods;
}

Json initialize(const Json &params)
{
	Json result = Json{ { "protocolVersion", kProtocolVersions[0] },
		{ "capabilities", Json{ { "tools", Json{ { "listChanged", false } } } } },
		{ "serverInfo", Json{ { "name", kServerName }, { "version", kServerVersion } } },
		{ "instructions", kInstructions } };
	// The revision the client asked for, when this server speaks it.
	if (params.is_object())
	{
		const auto requested = params.find("protocolVersion");
		if (requested != params.end() && requested->is_string())
		{
			const std::string version = requested->get<std::string>();
			if (std::find(std::begin(kProtocolVersions), std::end(kProtocolVersions), version) !=
			    std::end(kProtocolVersions))
			{
				result["protocolVersion"] = version;
			}
		}
	}
	return result;
}

Json toolList(const std::vector<Tool> &table)
{
	Json list = Json::array();
	for (const Tool &tool : table)
	{
		list.push_back(Json{ { "name", tool.name },
			{ "description", tool.description },
			{ "inputSchema", tool.inputSchema } });
	}
	Json result;
	result["tools"] = std::move(list);
	return result;
}

// A tool's answer as a tools/call result. A failure of the tool is its
// answer and not a failure of the protocol: it goes back as isError, with
// the code and the detail the caller has to read.
Json toolResult(Outcome<Json> outcome)
{
	Json payload;
	const bool is_error = !outcome.ok();
	if (!is_error)
	{
		payload = std::move(outcome).value();
	}
	else
	{
		const ToolError &error = outcome.error();
		payload["error"] = Json{ { "code", error.code }, { "message", error.message }, { "detail", error.detail } };
	}
	// Both representations are part of the wire contract. Move the payload
	// after serialization so a large page is not copied into each envelope.
	Json content;
	content["type"] = "text";
	content["text"] = payload.dump(1);
	Json result;
	result["content"].push_back(std::move(content));
	result["isError"] = is_error;
	result["structuredContent"] = std::move(payload);
	return result;
}

} // namespace

Json Server::toolCall(const Json &id, const Json &params) const
{
	if (!params.is_object())
	{
		return failure(id, kInvalidParams, "tools/call takes params: an object with \"name\" and \"arguments\"");
	}
	const auto name = params.find("name");
	if (name == params.end() || !name->is_string())
	{
		return failure(id, kInvalidParams, "tools/call params must name the tool in \"name\"");
	}
	const auto &requested = name->get_ref<const std::string &>();
	const auto &table = toolTable();
	const auto tool = std::find_if(table.begin(), table.end(), [&](const Tool &entry) {
		return entry.name == requested;
	});
	if (tool == table.end())
	{
		Json known = Json::array();
		for (const Tool &entry : table)
		{
			known.push_back(entry.name);
		}
		return failure(id, kInvalidParams, "no tool named '" + requested + "'", Json{ { "tools", known } });
	}
	const auto given = params.find("arguments");
	const Json empty = Json::object();
	const auto &args = given == params.end() || given->is_null() ? empty : *given;
	if (!args.is_object())
	{
		return failure(id, kInvalidParams, "tools/call params \"arguments\" must be an object");
	}
	auto outcome = runTool(*tool, book_, args, limits_);
	if (limits_.idle_timeout_ms && outcome.ok() && tool->inputSchema.at("properties").contains("world"))
	{
		// Activity is explicit and per world. Polling the server or the list of
		// instances must not keep an abandoned ART child alive.
		const auto world = args.value("world", "emu");
		if (live().find(world))
		{
			deadlines_[world] = Clock::now() + std::chrono::milliseconds(limits_.idle_timeout_ms);
		}
		else
		{
			deadlines_.erase(world);
		}
	}
	return reply(id, toolResult(std::move(outcome)));
}

const std::vector<Tool> &Server::toolTable() const
{
	// Build on demand, inside the per-request exception boundary. A broken
	// registry must not stop ping or leave a stale schema marked current.
	const uint64_t revision = caseRevision();
	if (table_.empty() || revision != table_revision_)
	{
		table_ = tools();
		table_revision_ = revision;
	}
	return table_;
}

int Server::expireIdle() const
{
	using namespace std::chrono;
	if (deadlines_.empty()) return -1;
	// A synchronous ART teardown can itself take seconds. Recompute time
	// before sleeping so that no second deadline is postponed by that wait.
	auto next = Clock::time_point::max();
	for (auto it = deadlines_.begin(); it != deadlines_.end();)
	{
		if (it->second > Clock::now())
		{
			next = std::min(next, it->second);
			++it;
			continue;
		}
		if (destroyWorld(book_, it->first))
		{
			std::fprintf(stderr, "duckemu_mcp: idle timeout, released world=%s\n", Json(it->first).dump().c_str());
		}
		it = deadlines_.erase(it);
	}
	if (deadlines_.empty()) return -1;
	return static_cast<int>(std::max<int64_t>(0, ceil<milliseconds>(next - Clock::now()).count()));
}

std::optional<Json> Server::handle(const Json &message) const
{
	while (expireIdle() == 0) {}
	if (!message.is_object())
	{
		return failure(Json(), kInvalidRequest, "Invalid Request: a message is a JSON object");
	}
	const auto version = message.find("jsonrpc");
	if (version == message.end() || !version->is_string() || version->get<std::string>() != "2.0")
	{
		return failure(Json(), kInvalidRequest, "Invalid Request: \"jsonrpc\" must be \"2.0\"");
	}
	const auto method = message.find("method");
	if (method == message.end() || !method->is_string())
	{
		return failure(Json(), kInvalidRequest, "Invalid Request: a message names its \"method\"");
	}
	const auto id = message.find("id");
	// A message without an id is a notification and gets no answer.
	if (id == message.end())
	{
		return std::nullopt;
	}
	if (!id->is_string() && !id->is_number() && !id->is_null())
	{
		return failure(Json(), kInvalidRequest, "Invalid Request: \"id\" is a string, a number or null");
	}
	const auto params = message.find("params");
	const Json none = Json::object();
	const Json &arguments = params != message.end() && params->is_object() ? *params : none;

	const std::string name = method->get<std::string>();
	if (name == "initialize")
	{
		return reply(*id, initialize(arguments));
	}
	if (name == "ping")
	{
		return reply(*id, Json());
	}
	if (name == "tools/list")
	{
		return reply(*id, toolList(toolTable()));
	}
	if (name == "tools/call")
	{
		return toolCall(*id, params != message.end() ? *params : none);
	}
	if (name == "resources/list")
	{
		return reply(*id, Json{ { "resources", Json::array() } });
	}
	if (name == "resources/templates/list")
	{
		return reply(*id, Json{ { "resourceTemplates", Json::array() } });
	}
	if (name == "prompts/list")
	{
		return reply(*id, Json{ { "prompts", Json::array() } });
	}
	if (name == "logging/setLevel")
	{
		return reply(*id, Json());
	}
	return failure(*id, kMethodNotFound, "Method not found: " + name, Json{ { "methods", methodList() } });
}

void Server::run(std::istream &input, std::ostream &output) const
{
	std::string line;
	while (std::getline(input, line))
	{
		if (line.find_first_not_of(" \t\r") == std::string::npos)
		{
			continue;
		}
		const Json message = Json::parse(line, nullptr, false);
		Json answer;
		if (message.is_discarded())
		{
			answer = failure(Json(), kParseError, "Parse error: the line is not JSON: " + line.substr(0, 120));
		}
			else
			{
				// A tool that throws (a field missing where its code expects one)
				// is reported with the request's own id, so that the client can
				// tell which of its calls it was, and the server goes on.
				try
				{
					std::optional<Json> handled = handle(message);
					if (!handled.has_value())
					{
						continue;
					}
					answer = std::move(handled).value();
				}
				catch (const Json::exception &error)
				{
					const auto id = message.find("id");
					answer = failure(id != message.end() ? *id : Json(), kInternalError,
						std::string("Internal error: ") + error.what());
				}
			}
		output << answer.dump() << '\n';
		output.flush();
	}
}

} // namespace duckemu::mcp
