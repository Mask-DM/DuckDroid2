// SPDX-License-Identifier: GPL-2.0-only
// DuckDroid2 MCP server: the tools of src/mcp over stdio.
//
// Usage:
//   duckemu_mcp [--facts <file>]
//       Serves over stdio.
//   duckemu_mcp [--facts <file>] --calls <file>
//       Runs the calls listed in the file and exits: one JSON object per
//       line, in the form of tools/call params ({"name": …, "arguments": …});
//       a line starting with '#' is a comment. Each answer is printed as one
//       line of JSON, and the exit code is 1 when any of them is an error.
//       A line with "expect_error": "<code>" passes only when the tool
//       refuses with that code: the refusals are checked like the answers.
//       This is how a whole file of derived numbers is checked by a script.
//   duckemu_mcp --android-env DIR [--art-monitor DIR] [--no-art-method-trace]
//       Prepare installed_art with a base APK and ARM64 library in a deployed system.
//   duckemu_mcp --installed-art BOOTCLASSPATH_FILE ...
//       Register the installed_art case with local standalone worker options.
//   duckemu_mcp --codes
//       Prints the codes the tools refuse with, one JSON object a line
//       ({"name": …, "meaning": …}), and exits: the tool reference is made
//       from it.
//
// The facts file holds {"modules": […], "ranges": […], "facts": […]} as
// dd_fact_list shows them. A file that cannot be loaded stops the server
// before it answers anything: a half-loaded table would answer with the
// half.

#include <cerrno>
#include <charconv>
#include <climits>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <streambuf>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <poll.h>
#include <unistd.h>

#include "mcp/codes.hpp"
#include "mcp/format.hpp"
#include "mcp/live.hpp"
#include "mcp/installed_art_case.hpp"
#include "mcp/server.hpp"

namespace
{

using duckemu::mcp::AddressBook;
using duckemu::mcp::Json;
using duckemu::mcp::Server;
using duckemu::mcp::ServiceLimits;

int usage()
{
	std::fprintf(stderr, "usage: duckemu_mcp [--max-host-rss-bytes N [--art-reserve-bytes N]] [--idle-timeout-ms N]\n"
	                     "       [--facts <file>] [--calls <file>]\n"
#ifndef DUCKEMU_MCP_STATIC_ONLY
	                     "       duckemu_mcp --android-env DIR [--art-monitor DIR] [--no-art-method-trace] (prepare installed_art with apk and library)\n"
	                     "       duckemu_mcp --installed-art BOOTCLASSPATH_FILE --apk-install FILE\n"
	                     "         --filesystem-root DIR ... --property-file FILE --linker-config FILE\n"
	                     "         [--low-memory] [--mmap-immutable-roots] [--init-timeout-us N] [--art-startup-timing] [--runtime-loaders] [--art-monitor DIR]\n"
#endif
	                     "       duckemu_mcp --codes\n");
	return 2;
}

int listCodes()
{
	for (const duckemu::mcp::CodeInfo &code : duckemu::mcp::kCodes)
	{
		std::cout << Json{ { "name", std::string(code.name) }, { "meaning", std::string(code.meaning) } }.dump()
		          << '\n';
	}
	return 0;
}

// Let getline keep its normal line buffering. Poll only when the buffer is
// empty, including when the client has sent just part of a JSON line.
class TimedInput final : public std::streambuf
{
    public:
	explicit TimedInput(Server &server) : server_(server) {}

    private:
	int_type underflow() override
	{
		for (;;)
		{
			pollfd input{ STDIN_FILENO, POLLIN, 0 };
			const int ready = ::poll(&input, 1, server_.expireIdle());
			if (!ready || (ready < 0 && errno == EINTR)) continue;
			if (ready < 0) throw std::system_error(errno, std::generic_category(), "poll stdin");
			const auto n = ::read(STDIN_FILENO, bytes_, sizeof(bytes_));
			if (n < 0 && errno == EINTR) continue;
			if (n < 0) throw std::system_error(errno, std::generic_category(), "read stdin");
			if (!n) return traits_type::eof();
			setg(bytes_, bytes_, bytes_ + n);
			return traits_type::to_int_type(*gptr());
		}
	}

	Server &server_;
	char bytes_[8192];
};

int runCalls(AddressBook &book, const std::string &path, ServiceLimits limits)
{
	std::ifstream in(path);
	if (!in.is_open())
	{
		std::fprintf(stderr, "duckemu_mcp: cannot open %s\n", path.c_str());
		return 2;
	}
    Server server(book, limits);
    std::string line;
    size_t number = 0;
    size_t calls = 0;
    size_t failed = 0;
    while (std::getline(in, line))
    {
        ++number;
        if (line.find_first_not_of(" \t\r") == std::string::npos || line.front() == '#')
        {
            continue;
        }
        ++calls;
        Json request = Json::parse(line, nullptr, false);
		Json out = Json{ { "line", number } };
		if (request.is_discarded() || !request.is_object())
		{
			out["isError"] = true;
			out["error"] = "the line is not a JSON object";
			++failed;
		}
		else
		{
			out["name"] = request.value("name", Json());
			// A refusal the line expects, by code.
			const std::string expect_error = request.value("expect_error", std::string());
			Json arguments = request.value("arguments", Json::object());
			// The line is the params of a tools/call; with an id the message
			// is a request, and a request is answered.
			const Json message = Json{ { "jsonrpc", "2.0" },
				{ "id", number },
				{ "method", "tools/call" },
				{ "params", Json{ { "name", out.at("name") }, { "arguments", std::move(arguments) } } } };
			Json answer;
			try
			{
				answer = server.handle(message).value();
			}
			catch (const Json::exception &error)
			{
				// The call is reported as failed and the file goes on.
				answer = Json{ { "error", Json{ { "code", -32603 }, { "message", std::string("Internal error: ") + error.what() } } } };
			}
			if (answer.contains("error"))
			{
				out["isError"] = true;
				out["error"] = answer.at("error");
				++failed;
			}
			else
			{
				const Json &result = answer.at("result");
				out["isError"] = result.at("isError");
				out["result"] = result.at("structuredContent");
				const std::string code = out.at("isError").get<bool>() ?
					out.at("result").at("error").at("code").get<std::string>() :
					std::string();
				// An expected refusal is a pass when its code is the one.
				const bool unexpected = !expect_error.empty() ? code != expect_error : !code.empty();
				if (unexpected)
				{
					++failed;
				}
				if (!expect_error.empty())
				{
					out["expect_error"] = expect_error;
				}
			}
		}
		std::cout << out.dump() << '\n';
	}
	std::cout.flush();
    std::fprintf(stderr, "duckemu_mcp: %zu calls, %zu failed\n", calls, failed);
	return failed == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char **argv)
{
#ifdef DUCKEMU_MCP_STATIC_ONLY
	std::vector<duckemu::mcp::Case *> cases;
#else
	auto cases = duckemu::mcp::userCases();
	// Keep the optional Application case alive through all requests.
	std::unique_ptr<duckemu::mcp::Case> installed;
#endif
	AddressBook book;
	std::string calls;
	ServiceLimits limits;
	for (int i = 1; i < argc; ++i)
	{
		const std::string option(argv[i]);
		if (option == "--max-host-rss-bytes" || option == "--art-reserve-bytes" || option == "--idle-timeout-ms")
		{
			if (++i == argc) return usage();
			const std::string arg(argv[i]);
			uint64_t value = 0;
			const auto end = arg.data() + arg.size();
			const auto parsed = std::from_chars(arg.data(), end, value);
			if (parsed.ec != std::errc{} || parsed.ptr != end || !value) return usage();
			if (option == "--idle-timeout-ms" && !limits.idle_timeout_ms && value <= INT_MAX)
				limits.idle_timeout_ms = static_cast<int>(value);
			else if (option == "--max-host-rss-bytes" && !limits.max_host_rss_bytes)
				limits.max_host_rss_bytes = value;
			else if (option == "--art-reserve-bytes" && !limits.art_reserve_bytes)
				limits.art_reserve_bytes = value;
			else
				return usage();
			continue;
		}
		if (option == "--facts" && i + 1 < argc)
		{
			const std::string path = duckemu::mcp::hostPath(argv[i + 1]);
			const duckemu::mcp::Outcome<Json> loaded = book.loadFile(path);
			if (!loaded.ok())
			{
				const duckemu::mcp::ToolError &error = loaded.error();
				std::fprintf(stderr, "duckemu_mcp: %s: %s [%s]\n%s",
					path.c_str(), error.message.c_str(), error.code.c_str(), error.detail.dump(1).c_str());
				return 2;
			}
			++i;
			continue;
		}
#ifndef DUCKEMU_MCP_STATIC_ONLY
		if (option == "--installed-art" || option == "--android-env")
		{
			if (option == "--android-env")
			{
				const std::string_view last = i + 2 < argc ? argv[argc - 1] : "";
				const bool trace = last != "--no-art-method-trace";
				const int end = argc - static_cast<int>(!trace || last == "--art-method-trace");
				const bool monitor = i + 4 == end && std::string_view(argv[i + 2]) == "--art-monitor" &&
					argv[i + 3][0] && !std::string_view(argv[i + 3]).starts_with("--");
				if ((!monitor && i + 2 != end) || !argv[i + 1][0]) return usage();
				auto ready = duckemu::mcp::deployedArtCase(argv[i + 1], monitor ? argv[i + 3] : "", trace);
				if (!ready.ok())
				{
					std::fprintf(stderr, "duckemu_mcp: %s\n", ready.error().message.c_str());
					return 1;
				}
				installed = std::move(ready).value();
			}
			else
			{
				installed = duckemu::mcp::installedArtCase({ argv + i, argv + argc });
				if (!installed) return usage();
			}
			for (const auto *entry : cases)
			{
				if (entry->describe().at("name") == "installed_art")
				{
					std::fprintf(stderr, "duckemu_mcp: installed_art is already registered\n");
					return 2;
				}
			}
			cases.push_back(installed.get());
			break;
		}
#endif
		if (option == "--codes")
		{
			return listCodes();
		}
		if (option == "--calls" && i + 1 < argc)
		{
			calls = argv[i + 1];
			++i;
			continue;
		}
		return usage();
	}
	if (limits.art_reserve_bytes > limits.max_host_rss_bytes) return usage();
	duckemu::mcp::setCases(std::move(cases));
	if (!calls.empty())
	{
		return runCalls(book, duckemu::mcp::hostPath(calls), limits);
	}
	Server server(book, limits);
	if (limits.idle_timeout_ms)
	{
		TimedInput buffer(server);
		std::istream input(&buffer);
		input.exceptions(std::ios::badbit);
		try
		{
			server.run(input, std::cout);
		}
		catch (const std::system_error &error)
		{
			std::fprintf(stderr, "duckemu_mcp: %s\n", error.what());
			return 1;
		}
	}
	else
	{
		server.run(std::cin, std::cout);
	}
	return 0;
}
