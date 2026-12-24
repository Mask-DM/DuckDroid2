// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/tools.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <utility>

#include <unistd.h>

#include "mcp/android_deployment.hpp"
#include "mcp/arguments.hpp"
#include "mcp/buffer_source.hpp"
#include "mcp/format.hpp"
#include "mcp/installed_art_case.hpp"
#include "mcp/java_history.hpp"
#include "mcp/live.hpp"
#include "mcp/record_file.hpp"
#include "mcp/maps.hpp"
#include "runtime/svc/syscall_decode.hpp"
#include "runtime/observer/diagnostic/fault_json.hpp"

namespace duckemu::mcp
{
namespace
{

// How a value, an address or a number, is shown in every notation. A place
// without a world whose module is not one library across the worlds is
// refused (AMBIGUOUS_MODULE): it has no one address to show.
Outcome<Json> show(const AddressBook &book, const Value &value)
{
	if (!value.is_address)
	{
		return Json{ { "kind", "number" }, { "value", hexOf(value.number) }, { "decimal", decimalOf(value.number) } };
	}
	Outcome<Json> identity = book.describe(value);
	if (!identity.ok())
	{
		return identity.error();
	}
	Json out = std::move(identity).value();
	out["kind"] = "address";
	return out;
}

// The same where the value is a detail beside the main answer: a refusal is
// shown as the refusal it is, not as a bare module and offset.
Json shownBeside(const AddressBook &book, const Value &value)
{
	Outcome<Json> shown = show(book, value);
	if (shown.ok())
	{
		return std::move(shown).value();
	}
	Json out = Json{ { "kind", "address" }, { "module", value.module }, { "offset", hexOf(value.number) },
		{ "refused", shown.error().code + ": " + shown.error().message } };
	if (!shown.error().detail.empty())
	{
		out["detail"] = shown.error().detail;
	}
	return out;
}

Json text(std::string description)
{
	return Json{ { "type", "string" }, { "description", std::move(description) } };
}

Json names(std::string description)
{
	return Json{ { "type", "array" },
		{ "items", Json{ { "type", "string" } } },
		{ "description", std::move(description) } };
}

// A field that is one of a fixed set of spellings, and no other: the spellings
// its handler reads. A client that goes by the schema offers these and no
// others, and one that sends another is refused by the handler.
Json choice(std::string description, std::vector<std::string> values)
{
	Json list = Json::array();
	for (std::string &value : values)
	{
		list.push_back(std::move(value));
	}
	return Json{ { "type", "string" }, { "enum", std::move(list) }, { "description", std::move(description) } };
}

// A list of values written as text: what dd_write and dd_call take as "values"
// and "expect".
Json textList(std::string description)
{
	return Json{ { "type", "array" },
		{ "items", Json{ { "type", "string" } } },
		{ "description", std::move(description) } };
}

// How bytes are written by dd_write and read by dd_call's "expect": by width
// as integers, or as raw bytes.
std::vector<std::string> byteWays()
{
	return { "u8", "u16", "u32", "u64", "bytes" };
}

Json schema(Json properties, Json required)
{
	return Json{ { "type", "object" },
		{ "properties", std::move(properties) },
		{ "required", std::move(required) },
		{ "additionalProperties", false } };
}

// The keys of an object: as a list, and comma-separated as a refusal's
// message says what a tool takes.
Json keyNames(const Json &object)
{
	Json out = Json::array();
	for (const auto &field : object.items())
	{
		out.push_back(field.key());
	}
	return out;
}

std::string keyList(const Json &object)
{
	std::string out;
	for (const auto &name : keyNames(object))
	{
		out += out.empty() ? "" : ", ";
		out += name.get<std::string>();
	}
	return out;
}

const char *const kRef =
	"An address or a number, in any spelling: 0x165e8; libdemo_64.so+0x165e8 (the offset inside a "
	"module, meaning that place in every world that has the module); @device:libdemo_64.so+0x165e8 "
	"or @device:0x7f12345678 (of one world); libdemo_64.so!fork (a symbol the module's file "
	"defines); $bridge or $bridge+0x10 (a named fact). Arithmetic over those: + - * / % << >> & | ^ "
	"~ ( ); index(base, i, size) for the i-th entry of a table; bias(pointer, lib!symbol) for the "
	"base a module has when that pointer is that symbol. A name and a number with no space "
	"between them (libdemo_64.so+0x165e8) are one address; with spaces it is arithmetic that "
	"goes left to right, so write (a+0x10) - (b+0x4) for a distance. Names come from dd_fact_list.";

// --- the tools

Outcome<Json> calc(AddressBook &book, const Json &arguments)
{
	const std::string expression = givenText(arguments, "expr");
	Outcome<Value> value = book.eval(expression);
	if (!value.ok())
	{
		return value.error();
	}
	Outcome<Json> shown = show(book, value.value());
	if (!shown.ok())
	{
		return shown.error();
	}
	Json out = Json{ { "expr", expression } };
	out["result"] = std::move(shown).value();
	return out;
}

Outcome<Json> address(AddressBook &book, const Json &arguments)
{
	Outcome<Value> value = book.eval(givenText(arguments, "ref"));
	if (!value.ok())
	{
		return value.error();
	}
	return book.describe(value.value());
}

// The table is one the schema lists, which is the runtime's own list: the
// flags are explained, never looked for.
Outcome<Json> decode(AddressBook &, const Json &arguments)
{
	const std::string table = givenText(arguments, "table");
	const Outcome<uint64_t> value = givenNumber(arguments, "value");
	if (!value.ok())
	{
		return value.error();
	}
	const runtime::svc::FlagParts parts = runtime::svc::explainFlags(table, value.value());
	Json list = Json::array();
	for (const std::string &name : parts.names)
	{
		list.push_back(name);
	}
	return Json{ { "table", table },
		{ "value", hexOf(value.value()) },
		{ "decimal", decimalOf(value.value()) },
		{ "text", parts.text },
		{ "names", std::move(list) },
		{ "unnamed", hexOf(parts.unnamed) } };
}

Outcome<Json> read(AddressBook &book, const Json &arguments)
{
	const std::string reference = givenText(arguments, "addr");
	const std::string as = givenText(arguments, "as");
	Outcome<Value> value = book.eval(reference);
	if (!value.ok())
	{
		return value.error();
	}
	uint64_t count = as == "bytes" ? 64 : 1;
	if (arguments.contains("count"))
	{
		const Outcome<uint64_t> given = givenNumber(arguments, "count");
		if (!given.ok())
		{
			return given.error();
		}
		count = given.value();
	}
	return book.read(value.value(), as, count);
}

Outcome<Json> worldAdd(AddressBook &book, const Json &arguments)
{
	return importMaps(book, arguments);
}

// What "kind" says is one of the three by the schema; the kind's own fields
// are the book's to check, as they are when a facts file gives them.
Outcome<Json> factSet(AddressBook &book, const Json &arguments)
{
	const std::string kind = givenText(arguments, "kind");
	if (kind == "module")
	{
		return book.addModule(arguments);
	}
	if (kind == "range")
	{
		return book.addRange(arguments);
	}
	return book.setFact(arguments);
}

Outcome<Json> factGet(AddressBook &book, const Json &arguments)
{
	return book.describeFact(givenText(arguments, "name"));
}

Outcome<Json> factList(AddressBook &book, const Json &)
{
	return book.listFacts();
}

// A statement the caller is about to rely on, checked before it is: that
// `expr` and `value` are the same number or the same place.
Outcome<Json> factCheck(AddressBook &book, const Json &arguments)
{
	const std::string expression = givenText(arguments, "expr");
	const std::string expected = givenText(arguments, "value");
	Outcome<Value> left = book.eval(expression);
	if (!left.ok())
	{
		return fail(Code::BadValue, "'" + expression + "' does not evaluate: " + left.error().message,
			left.error().detail);
	}
	Outcome<Value> right = book.eval(expected);
	if (!right.ok())
	{
		return fail(Code::BadValue, "'" + expected + "' does not evaluate: " + right.error().message,
			right.error().detail);
	}
	Value a = left.value();
	Value b = right.value();
	const std::string note = givenTextOr(arguments, "note", std::string());
	Json out = Json{ { "expr", expression }, { "value", expected } };
	if (!note.empty())
	{
		out["note"] = note;
	}
	// A place without a world, of a module that is not one library across
	// the worlds, is no one place: nothing can be checked of it.
	for (const Value &side : { a, b })
	{
		if (side.is_address && side.world.empty() && !book.oneLibrary(side.module))
		{
			return book.ambiguousModule(side.module);
		}
	}
	std::string why;
	if (a.is_address != b.is_address)
	{
		Value &address = a.is_address ? a : b;
		Value &number = a.is_address ? b : a;
		if (address.world.empty())
		{
			why = "one is a module address and the other a number";
		}
		else
		{
			// The number is taken for what it is, an address of that world:
			// "@device:libc.so!strcpy" is checked against the pointer a run
			// printed. Not inside any module, it is not that place.
			Outcome<Value> located = book.eval("@" + address.world + ":" + hexOf(number.number));
			if (located.ok())
			{
				number = located.value();
			}
			else
			{
				why = hexOf(number.number) + " is not an address inside a module of world '" + address.world + "'";
			}
		}
	}
	// Two addresses are the same place when they are the same spot of the
	// same module in the same world, or when one of them names no world.
	const bool worlds_compatible = a.world.empty() || b.world.empty() || a.world == b.world;
	const bool same_module = !a.is_address || (a.module == b.module && worlds_compatible);
	if (!why.empty() || a.is_address != b.is_address || !same_module || a.number != b.number)
	{
		if (why.empty())
		{
			if (a.is_address != b.is_address)
			{
				why = std::string("one is a ") + (a.is_address ? "module address" : "number") +
					" and the other a " + (b.is_address ? "module address" : "number");
			}
			else if (!same_module)
			{
				why = a.module != b.module ?
					"they are in different modules, '" + a.module + "' and '" + b.module + "'" :
					"they are of different worlds, '" + a.world + "' and '" + b.world + "'";
			}
			else
			{
				why = "they differ by " + hexOf(a.number > b.number ? a.number - b.number : b.number - a.number);
			}
		}
		return fail(Code::Mismatch, "'" + expression + "' and '" + expected + "' are not the same: " + why,
			Json{ { "expr", shownBeside(book, a) }, { "value", shownBeside(book, b) }, { "note", note } });
	}
	out["equal"] = true;
	out["result"] = shownBeside(book, a);
	return out;
}

Outcome<Json> factLoad(AddressBook &book, const Json &arguments)
{
	return book.loadFile(hostPath(givenText(arguments, "path")));
}

Outcome<Json> factSave(AddressBook &book, const Json &arguments)
{
	const std::string target = hostPath(givenText(arguments, "path"));
	// What is there now is not replaced unless the caller says so.
	if (!givenFlag(arguments, "overwrite", false))
	{
		std::ifstream existing(target, std::ios::binary);
		if (existing.is_open())
		{
			return fail(Code::FileExists, target + " exists; pass \"overwrite\": true to replace it",
				Json{ { "path", target } });
		}
	}
	const std::string text = book.saveFile().dump(1) + "\n";
	std::ofstream out(target, std::ios::binary | std::ios::trunc);
	if (!out.is_open())
	{
		return fail(Code::FileUnwritable, "cannot write " + target, Json{ { "path", target } });
	}
	out << text;
	out.close();
	if (out.fail())
	{
		return fail(Code::FileUnwritable, "writing " + target + " failed", Json{ { "path", target } });
	}
	Json out_answer = Json{ { "path", target }, { "bytes", text.size() } };
	// What a live world holds is an instance's; it is not in the file.
	const std::vector<std::string> live = book.liveWorlds();
	if (!live.empty())
	{
		Json worlds = Json::array();
		for (const std::string &world : live)
		{
			worlds.push_back(world);
		}
		out_answer["not_written"] = Json{ { "worlds", std::move(worlds) },
			{ "why", "the modules, ranges and facts of a live world are a running instance's; they go with "
				 "it (dd_case_destroy) and are not written to a file" } };
	}
	return out_answer;
}

Outcome<Json> selfcheckTool(AddressBook &, const Json &)
{
	return selfcheck();
}

// --- live instances

// The world a live-instance tool works on: the one named, else "emu".
std::string liveWorld(const Json &arguments)
{
	return givenTextOr(arguments, "world", "emu");
}

// The live instance of a world.
Outcome<CaseSession *> liveSession(const std::string &world)
{
	CaseSession *session = live().find(world);
	if (session == nullptr)
	{
		return fail(Code::NoInstance, "no live instance in world '" + world + "'",
			Json{ { "world", world }, { "live", live().worlds() },
				{ "hint", "dd_case_prepare sets one up under a world of its own" } });
	}
	return session;
}

Outcome<Json> caseList(AddressBook &, const Json &)
{
	Json list = Json::array();
	for (const Case *one : cases())
	{
		list.push_back(one->describe());
	}
	return Json{ { "cases", std::move(list) }, { "live", live().worlds() } };
}

Outcome<Json> casePrepare(AddressBook &book, const Json &arguments)
{
	const std::string name = givenText(arguments, "case");
	// The one case of that name among the cases.
	Case *found = nullptr;
	Json own;
	Json known = Json::array();
	for (Case *one : cases())
	{
		const Json description = one->describe();
		const auto &case_name = description.at("name");
		if (case_name == name)
		{
			found = one;
			own = description.value("prepare", Json::object());
		}
		known.push_back(case_name);
	}
	if (found == nullptr)
	{
		return fail(Code::CaseUnknown, "no case named '" + name + "'", Json{ { "case", name }, { "known", known } });
	}
	// What the case takes beyond the common fields is what it says under
	// "prepare". A field that is none of these is refused here, before anything
	// is set up: left to the case it would be ignored, and the instance set up
	// as if it had not been given.
	for (const auto &field : arguments.items())
	{
		if (field.key() != "case" && field.key() != "world" &&
			field.key() != "history_memory_bytes" && field.key() != "init_timeout_us" && !own.contains(field.key()))
		{
			Json taken = Json::array({ "case", "world", "history_memory_bytes", "init_timeout_us" });
			for (const Json &argument : keyNames(own))
			{
				taken.push_back(argument);
			}
			return fail(Code::BadArgument,
				"case '" + name + "' takes no '" + field.key() + "'; it takes: " + keyList(taken),
				Json{ { "case", name }, { "field", field.key() }, { "takes", std::move(taken) } });
		}
	}
	// The world is settled before anything is set up: one that holds modules
	// or another live instance is not taken, and nothing half-made is left.
	const std::string world = liveWorld(arguments);
	const bool instance_there = live().find(world) != nullptr;
	if (instance_there || book.modulesIn(world) != 0)
	{
		return fail(Code::WorldTaken,
			"world '" + world + "' holds " + std::to_string(book.modulesIn(world)) + " module(s)" +
			(instance_there ? " and a live instance" : "") +
			": a live instance gets a world of its own. Name another \"world\", or let this one go "
			"(dd_case_destroy)",
			Json{ { "world", world }, { "modules", book.modulesIn(world) }, { "live", live().worlds() } });
	}
	// The case sees the world named, never a default of its own.
	Json given = arguments;
	given["world"] = world;
	std::optional<uint64_t> history_budget;
	if (given.contains("history_memory_bytes"))
	{
		const auto bytes = givenNumber(given, "history_memory_bytes");
		if (!bytes.ok())
		{
			return bytes.error();
		}
		history_budget = bytes.value();
		given.erase("history_memory_bytes");
	}
	auto timeout = givenNumberOr(given, "init_timeout_us", runtime::Initialization::defaultTimeoutUs);
	if (!timeout.ok()) return timeout.error();
	if (timeout.value() == 0) return fail(Code::BadArgument, "init_timeout_us must be positive");
	given.erase("init_timeout_us");
	auto init = std::make_shared<runtime::Initialization>(timeout.value());
	init->enter("prepare");
	Json answer = Json::object();
	CasePreparation recording(history_budget, init);
	std::unique_ptr<CaseSession> session;
	bool published = false;
	auto timing = [budget = timeout.value()](const runtime::Initialization::Report &report, const char *status, uint64_t cleanup) {
		return Json{ { "phase", report.phase }, { "status", status }, { "timeout_us", budget },
			{ "elapsed_us", report.elapsed_us },
			{ "remaining_us", report.remaining_us }, { "cleanup_us", cleanup } };
	};
	auto finish = [&](std::optional<ToolError> error) -> Outcome<Json> {
		const auto report = init->finish();
		if (!error && !report.timed_out)
		{
			answer["initialization"] = timing(report, "ok", 0);
			return std::move(answer);
		}
		if (published) session = live().take(world);
		book.removeWorld(world);
		session.reset();
		if (report.timed_out)
		{
			error = fail(Code::InitTimeout, init->timeout().message,
				Json{ { "case", name }, { "world", world } });
		}
		error->detail["initialization"] = timing(report, report.timed_out ? "timeout" : "failed", report.cleanupUs());
		return std::move(*error);
	};
	Outcome<std::unique_ptr<CaseSession> > prepared = found->prepareWithHistory(book, given, answer, &recording);
	if (!prepared.ok())
	{
		return finish(prepared.error());
	}
	session = std::move(prepared).value();
	if (history_budget && session->instance() == nullptr)
	{
		return finish(fail(Code::NotExposed, "history_memory_bytes requires a runtime instance",
			Json{ { "case", name }, { "world", world } }));
	}
	if (!recording.matches(session->instance()))
	{
		return finish(fail(Code::NotExposed, "the returned instance has no matching initial SVC recording",
			Json{ { "case", name }, { "world", world } }));
	}
	init->enter("register");
	if (!live().add(world, std::move(session), std::move(recording)))
	{
		return finish(fail(Code::WorldTaken, "world '" + world + "' got a live instance meanwhile",
			Json{ { "world", world }, { "live", live().worlds() } }));
	}
	published = true;
	if (InstanceTools *tools = live().tools(world))
	{
		if (auto error = tools->syscallHistoryError())
		{
			return finish(*error);
		}
		if (tools->syscallCount() != 0)
		{
			Json summary = tools->syscallSummary(0, tools->syscallCount());
			summary["from"] = 0;
			summary["count"] = tools->syscallCount();
			answer["syscalls"] = std::move(summary);
		}
	}
	answer["case"] = name;
	answer["world"] = world;
	answer["modules_in_world"] = book.modulesIn(world);
	return finish(std::nullopt);
}

// The syscalls a run or a call made, the records [from, from + count), written
// into its result: "syscalls" says how many of each support and which were
// degraded or unsupported, by name; "clean" says whether the guest ran on
// nothing but what the runtime does in full. It is in the result, so that a
// run on something less is read there and not found by asking dd_syscalls.
void saySyscalls(Json &result, InstanceTools &tools, size_t from)
{
	Json summary = tools.syscallSummary(from, tools.syscallCount() - from);
	result["clean"] = summary.at("clean");
	summary.erase("clean");
	summary["from"] = from;
	summary["count"] = tools.syscallCount() - from;
	result["syscalls"] = std::move(summary);
}

void appendFault(CaseSession &session, Json &out)
{
	if (appendArtDiagnostics(session, out)) return;
	if (auto *instance = session.instance())
	{
		const auto fault = instance->executionFault();
		out["fault"] = fault ? runtime::faultJson(*fault, "runtime") : Json(nullptr);
	}
}

Outcome<Json> caseRun(AddressBook &, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<CaseSession *> session = liveSession(world);
	if (!session.ok())
	{
		return session.error();
	}
	const size_t syscalls_before = live().tools(world) != nullptr ? live().tools(world)->syscallCount() : 0;
	if (live().tools(world) != nullptr)
	{
		live().tools(world)->setSyscallPhase("run");
	}
	Outcome<Json> ran = session.value()->run(arguments);
	if (!ran.ok())
	{
		auto error = ran.error();
		if (error.code == codeName(Code::CaseFailed))
		{
			appendFault(*session.value(), error.detail);
			if (givenFlag(arguments, "include_acceptance", false))
				error.detail["acceptance"] = installedArtAcceptance(*session.value());
		}
		return error;
	}
	Json out = std::move(ran).value();
	out["world"] = world;
	if (givenFlag(arguments, "include_acceptance", false))
		out["acceptance"] = installedArtAcceptance(*session.value());
	if (InstanceTools *tools = live().tools(world))
	{
		if (syscalls_before != 0)
		{
			Json preparation = tools->syscallSummary(0, syscalls_before);
			preparation["from"] = 0;
			preparation["count"] = syscalls_before;
			out["preparation"] = std::move(preparation);
		}
		saySyscalls(out, *tools, syscalls_before);
	}
	return out;
}

// The service hosts every world in one process. Read the two proc files
// on explicit queries. Admission needs only status, never smaps_rollup.
Json hostProcessMemory(int pid, bool detailed)
{
	const std::string root = "/proc/" + std::to_string(pid) + "/";
	Json sample{ { "pid", pid }, { "rss_bytes", nullptr }, { "peak_rss_bytes", nullptr },
		{ "pss_bytes", nullptr } };
	auto read = [&](const char *file, std::initializer_list<std::pair<const char *, const char *>> fields) {
		std::ifstream input(root + file);
		std::string line;
		size_t remaining = fields.size();
		while (remaining && std::getline(input, line))
		{
			for (const auto &[label, target] : fields)
			{
				if (!line.starts_with(label)) continue;
				std::istringstream value(line.substr(std::strlen(label)));
				uint64_t count = 0;
				std::string unit;
				if (value >> count >> unit && unit == "kB" && count <= UINT64_MAX / 1024)
				{
					sample[target] = count * 1024;
					--remaining;
				}
			}
		}
		if (remaining) sample["unavailable"].push_back(file);
	};
	read("status", { { "VmRSS:", "rss_bytes" }, { "VmHWM:", "peak_rss_bytes" } });
	if (detailed) read("smaps_rollup", { { "Pss:", "pss_bytes" } });
	return sample;
}

// An ART transport may be shared. Each Linux process counts once, even if
// several worlds refer to it. Do not add guest backing pages to process RSS.
Json serviceMemory(bool detailed)
{
	const int self = ::getpid();
	std::set<int> pids;
	for (const auto &world : live().worlds())
	{
		auto *instance = live().find(world)->instance();
		if (!instance) continue;
		const auto art = instance->javaUsage().art;
		if (art && art->host_pid && *art->host_pid != self) pids.insert(*art->host_pid);
	}
	Json service{ { "mcp", hostProcessMemory(self, detailed) }, { "art_workers", Json::array() },
		{ "process_count", pids.size() + 1 } };
	for (int pid : pids) service["art_workers"].push_back(hostProcessMemory(pid, detailed));

	auto total = [&](const char *key) -> Json {
		const auto &first = service.at("mcp").at(key);
		if (first.is_null()) return nullptr;
		uint64_t bytes = first.get<uint64_t>();
		for (const auto &worker : service.at("art_workers"))
		{
			const auto &value = worker.at(key);
			if (value.is_null() || value.get<uint64_t>() > UINT64_MAX - bytes) return nullptr;
			bytes += value.get<uint64_t>();
		}
		return bytes;
	};
	service["total_rss_bytes"] = total("rss_bytes");
	if (detailed) service["total_pss_bytes"] = total("pss_bytes");
	return service;
}

Outcome<Json> javaHistory(AddressBook &, const Json &arguments)
{
	HistoryPage mode = HistoryPage::Forward;
	uint64_t offset = 0;
	if (arguments.contains("before"))
	{
		if (arguments.contains("offset")) return fail(Code::BadArgument, "use either before or offset");
		const auto cursor = givenText(arguments, "before");
		if (cursor == "end") mode = HistoryPage::Tail;
		else
		{
			const auto end = cursor.data() + cursor.size();
			const auto parsed = std::from_chars(cursor.data(), end, offset);
			if (parsed.ec != std::errc{} || parsed.ptr != end)
				return fail(Code::BadArgument, "before must be 'end' or an unsigned decimal byte cursor");
			mode = HistoryPage::Before;
		}
	}
	else
	{
		const auto from = givenNumberOr(arguments, "offset", 0);
		if (!from.ok()) return from.error();
		offset = from.value();
	}
	const auto count = givenNumberOr(arguments, "count", 64);
	if (!count.ok()) return count.error();
	const auto world = liveWorld(arguments);
	auto session = liveSession(world);
	if (!session.ok()) return session.error();
	auto result = readJavaHistory(*session.value(), givenTextOr(arguments, "stream", "calls"), offset, count.value(), mode);
	if (!result.ok()) return result.error();
	Json out = std::move(result).value();
	out["world"] = world;
	return out;
}

Outcome<Json> applicationContext(AddressBook &, const Json &arguments)
{
	const auto permission = givenTextOr(arguments, "permission", {});
	// Reserve space for the method signature and hex-encoded UTF-16 on the ART line.
	if (permission.size() > 1024 || std::any_of(permission.begin(), permission.end(),
			[](unsigned char c) { return c <= 0x20 || c == 0x7f; }))
		return fail(Code::BadArgument, "permission must be at most 1024 UTF-8 bytes without spaces or controls");
	const auto authority = givenTextOr(arguments, "provider_authority", {});
	if (arguments.contains("provider_authority") && (authority.empty() || authority.size() > 1024 ||
		authority.find_first_of(";@:/?#") != std::string::npos ||
		std::any_of(authority.begin(), authority.end(), [](unsigned char c) { return c <= 0x20 || c == 0x7f; })))
		return fail(Code::BadArgument, "provider_authority must be one bare authority of at most 1024 UTF-8 bytes");
	const std::string world = liveWorld(arguments);
	auto session = liveSession(world);
	if (!session.ok()) return session.error();
	auto result = readApplicationContext(*session.value(), permission, authority);
	if (!result.ok()) return result.error();
	Json out = std::move(result).value();
	out["world"] = world;
	return out;
}

Outcome<Json> caseOverview(AddressBook &, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<CaseSession *> session = liveSession(world);
	if (!session.ok())
	{
		return session.error();
	}
	Json result{ { "world", world } };
	const auto dispatch_count = session.value()->dispatchCount();
	if (dispatch_count.has_value())
	{
		result["dispatch_count"] = dispatch_count.value();
	}
	Json next = Json::array();
	if (InstanceTools *tools = live().tools(world))
	{
		result["takes_calls"] = tools->takesCalls() && !installedArtStopped(session.value());
		result["syscalls"] = tools->syscallSummary(0, tools->syscallCount());
		result["hooks"] = tools->hookSummary();
		if (auto storage = tools->syscallStorage())
		{
			result["syscall_storage"] = std::move(*storage);
		}
		const auto &summary = result.at("syscalls");
		if (summary.at("by_support").at("degraded").get<uint64_t>() != 0)
		{
			next.push_back(Json{ { "tool", "dd_syscalls" },
				{ "arguments", Json{ { "world", world }, { "support", "degraded" } } } });
		}
		if (summary.at("by_support").at("unsupported").get<uint64_t>() != 0)
		{
			next.push_back(Json{ { "tool", "dd_syscalls" },
				{ "arguments", Json{ { "world", world }, { "support", "unsupported" } } } });
		}
		if (summary.at("missing_paths").get<uint64_t>() != 0)
		{
			next.push_back(Json{ { "tool", "dd_syscalls" }, { "arguments", Json{ { "world", world } } } });
		}
	}
	if (dispatch_count.value_or(0) > 256)
	{
		next.push_back(Json{ { "tool", "dd_dispatches" },
			{ "arguments", Json{ { "world", world }, { "from", "0x0" }, { "count", "0x100" } } } });
	}
	auto *instance = session.value()->instance();
	if (givenFlag(arguments, "include_acceptance", false))
		result["acceptance"] = installedArtAcceptance(*session.value());
	if (givenFlag(arguments, "include_fault", false))
	{
		if (!instance)
			return fail(Code::NotExposed, "the case does not expose a runtime instance for fault diagnostics",
				Json{ { "world", world } });
		appendFault(*session.value(), result);
	}
	else appendJavaHistory(*session.value(), result);
	const bool include_java = givenFlag(arguments, "include_java", false);
	const bool include_host = givenFlag(arguments, "include_host_memory", false);
	if (include_java || include_host)
	{
		if (instance == nullptr)
		{
			return fail(Code::NotExposed, include_java
				? "the case does not expose a runtime instance for Java accounting"
				: "the case does not expose a runtime instance for process accounting",
				Json{ { "world", world } });
		}
		const auto usage = instance->javaUsage();
		if (include_host)
		{
			Json host = serviceMemory(true);
			host["art_worker"] = nullptr;
			if (usage.art)
			{
				host["art_state"] = usage.art->state;
				if (usage.art->host_pid)
				{
					for (const auto &worker : host.at("art_workers"))
					{
						if (worker.at("pid") == *usage.art->host_pid) host["art_worker"] = worker;
					}
				}
			}
			result["host_memory"] = std::move(host);
		}
		if (include_java)
		{
			Json java{
				{ "backend", usage.art ? "art" : usage.has_backend ? "managed" : "none" },
				{ "local_classes", usage.local_classes },
				{ "imported_classes", usage.imported_classes },
				{ "imported_objects", usage.imported_objects },
				{ "peak_imported_objects", usage.peak_imported_objects },
				{ "released_objects", usage.released_objects },
				{ "registered_natives", usage.registered_natives },
				{ "local_refs", usage.local_refs }, { "global_refs", usage.global_refs },
				{ "weak_global_refs", usage.weak_global_refs }
			};
			if (usage.application)
			{
				const auto &app = *usage.application;
				java["application"] = Json{ { "object_id", app.object_id }, { "class_name", app.class_name },
					{ "defining_loader", app.defining_loader }, { "loader_object_id", app.loader_object_id },
					{ "context_object_id", app.context_object_id } };
			}
			auto &loaders = java["class_loaders"] = Json::array();
			for (const auto &loader : usage.class_loaders)
			{
				loaders.push_back(Json{
					{ "id", loader.id },
					{ "parent", loader.parent ? Json(*loader.parent) : Json(nullptr) },
					{ "source", loader.source }, { "type", loader.type },
					{ "classes", loader.classes }, { "objects", loader.objects },
					{ "registered_natives", loader.registered_natives },
					{ "object_id", loader.object_id ? Json(*loader.object_id) : Json(nullptr) }
				});
			}
			if (usage.art)
			{
				java["art_state"] = usage.art->state;
				java["art_starts"] = usage.art->starts;
				java["art_requests"] = usage.art->requests;
			}
			if (usage.dex_files)
			{
				java["dex_files"] = *usage.dex_files;
				java["dex_classes"] = usage.dex_classes;
				java["boot_api_classes"] = usage.boot_api_classes;
			}
			result["java"] = std::move(java);
		}
	}
	if (givenFlag(arguments, "include_memory", false))
	{
		if (instance == nullptr)
		{
			return fail(Code::NotExposed, "the case does not expose a runtime instance for memory accounting",
				Json{ { "world", world } });
		}
		auto sampled = instance->memoryUsage();
		if (!sampled.ok())
		{
			return fail(Code::CaseFailed, sampled.error().message,
				Json{ { "world", world }, { "step", "memory_usage" } });
		}
		const auto &usage = sampled.value();
		result["memory"] = Json{
			{ "engine_count", usage.engine_count },
			{ "region_count", usage.region_count },
			{ "backing_count", usage.backing_count },
			{ "guest_mapped_bytes", usage.guest_mapped_bytes },
			{ "host_backing_bytes", usage.host_backing_bytes },
			{ "host_file_backing_bytes", usage.host_file_backing_bytes },
			{ "host_resident_bytes", usage.host_resident_bytes },
			{ "host_page_bytes", usage.host_page_bytes }
		};
	}
	if (instance != nullptr)
	{
		Json processes = Json::array();
		for (const runtime::RuntimeInstance::ProcessInfo &process : instance->processes())
		{
			Json item{ { "pid", process.pid }, { "state", process.state }, { "status", process.status },
				{ "reaped", process.reaped }, { "trace_paths", process.trace_paths } };
			if (!process.error.empty())
			{
				item["error"] = process.error;
			}
			processes.push_back(std::move(item));
		}
		result["processes"] = std::move(processes);
	}
	result["next"] = std::move(next);
	return result;
}

// A range of records: from 0, all remaining by default or with count 0.
// A positive count is a slice chosen by the caller, without a server maximum.
Outcome<std::pair<uint64_t, uint64_t> > paging(const Json &arguments)
{
	const Outcome<uint64_t> from = givenNumberOr(arguments, "from", 0);
	if (!from.ok())
	{
		return from.error();
	}
	const Outcome<uint64_t> count = givenNumberOr(arguments, "count", 0);
	if (!count.ok())
	{
		return count.error();
	}
	return std::make_pair(from.value(), count.value());
}

Json exportHeader(const std::string &kind, const std::string &world, uint64_t from, uint64_t total)
{
	return Json{ { "format", "duckemu-records-v1" }, { "kind", kind }, { "world", world },
		{ "total", total }, { "from", hexOf(from) } };
}

Json exportResponse(const RecordFile &file, const std::string &kind, const std::string &world,
	uint64_t from, uint64_t total, uint64_t count)
{
	return Json{ { "exported", true }, { "path", file.path() }, { "kind", kind }, { "world", world },
		{ "total", total }, { "from", hexOf(from) }, { "count", count }, { "bytes", file.bytes() },
		{ "complete", true } };
}

Outcome<std::monostate> exportTrailer(RecordFile &file, uint64_t count)
{
	return file.write(Json{ { "end", true }, { "count", count } });
}

Outcome<Json> dispatches(AddressBook &, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<CaseSession *> session = liveSession(world);
	if (!session.ok())
	{
		return session.error();
	}
	Outcome<std::pair<uint64_t, uint64_t> > page = paging(arguments);
	if (!page.ok())
	{
		return page.error();
	}
	const uint64_t from = page.value().first;
	const uint64_t count = page.value().second;
	const std::string target = givenTextOr(arguments, "path", std::string());
	if (target.empty())
	{
		Outcome<Json> out = session.value()->dispatches(from, count);
		if (!out.ok())
		{
			return out.error();
		}
		Json answer = std::move(out).value();
		answer["world"] = world;
		answer["from"] = hexOf(from);
		answer["count"] = answer.at("dispatches").size();
		return answer;
	}

	Outcome<Json> first = session.value()->dispatches(from, 1);
	if (!first.ok())
	{
		return first.error();
	}
	const uint64_t total = first.value().at("recorded").get<uint64_t>();
	const uint64_t end = recordEnd(from, count, total);
	RecordFile file;
	Outcome<std::monostate> opened = file.open(hostPath(target), givenFlag(arguments, "overwrite", false));
	if (!opened.ok())
	{
		return opened.error();
	}
	Outcome<std::monostate> written = file.write(exportHeader("dispatches", world, from, total));
	for (uint64_t index = from; written.ok() && index < end; ++index)
	{
		Outcome<Json> record = session.value()->dispatches(index, 1);
		if (!record.ok())
		{
			return record.error();
		}
		written = file.write(record.value().at("dispatches").at(0));
	}
	if (!written.ok())
	{
		return written.error();
	}
	written = exportTrailer(file, end - from);
	if (!written.ok())
	{
		return written.error();
	}
	Outcome<std::monostate> finished = file.finish();
	if (!finished.ok())
	{
		return finished.error();
	}
	Json answer = exportResponse(file, "dispatches", world, from, total, end - from);
	answer["recorded"] = total;
	return answer;
}

Outcome<Json> caseDestroy(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	const auto forgotten = destroyWorld(book, world);
	if (!forgotten)
	{
		return fail(Code::NoInstance, "no live instance in world '" + world + "'",
			Json{ { "world", world }, { "live", live().worlds() } });
	}
	return Json{ { "world", world }, { "forgotten", *forgotten }, { "live", live().worlds() } };
}

// --- what is kept beside a live instance: syscalls, hooks, writes, calls

// What is kept beside the world's instance.
Outcome<InstanceTools *> liveTools(const std::string &world)
{
	Outcome<CaseSession *> session = liveSession(world);
	if (!session.ok())
	{
		return session.error();
	}
	InstanceTools *tools = live().tools(world);
	if (tools == nullptr)
	{
		return fail(Code::NotExposed, "the live instance in world '" + world + "' shows no instance to work on: its case gives none",
			Json{ { "world", world } });
	}
	return tools;
}

// An address of the live world: where it is in the instance, and what it is
// (as dd_addr would say). Hooks, writes and calls go into the instance, so the
// place is written as one, "@emu:…": an offset without a world might be
// another library's in another world.
struct Placed
{
	uint64_t absolute = 0;
	Json identity = Json::object();
};

Outcome<Placed> liveAddress(AddressBook &book, const std::string &world, const Value &value, const std::string &reference)
{
	if (!value.is_address || value.world != world)
	{
		return fail(Code::NotLive,
			"'" + reference + "' is not an address of the live world '" + world + "': write it as @" + world +
				":…",
			Json{ { "world", world }, { "given", reference } });
	}
	// The number comes from the book. Reading it out of the text describe()
	// writes would take a place beyond the module's span, which has none there,
	// for a failure of the tool.
	const Outcome<uint64_t> absolute = book.absolute(value);
	if (!absolute.ok())
	{
		const ToolError &error = absolute.error();
		return fail(error.code, "'" + reference + "': " + error.message, error.detail);
	}
	Outcome<Json> identity = book.describe(value);
	if (!identity.ok())
	{
		return identity.error();
	}
	return Placed{ absolute.value(), std::move(identity).value() };
}

// The field `key` as an address of the live world.
Outcome<Placed> liveAddress(AddressBook &book, const std::string &world, const Json &arguments, const char *key)
{
	const std::string reference = givenText(arguments, key);
	Outcome<Value> value = book.eval(reference);
	if (!value.ok())
	{
		// The book's own refusal, with its code: NOT_IN_MODULE for an address
		// in no module of the world (a heap pointer), AMBIGUOUS_MODULE for an
		// offset two libraries share.
		return fail(value.error().code, "field '" + std::string(key) + "': '" + reference + "' does not evaluate: " +
			value.error().message,
			value.error().detail);
	}
	return liveAddress(book, world, value.value(), reference);
}

// Where a value lies in the live world when inside a module of it, as
// "module+offset"; null otherwise (the instance's heap or stack, a small
// number). What was looked up once is not looked up again.
Json placedIn(AddressBook &book, const std::string &world, uint64_t value, std::map<uint64_t, Json> &cache)
{
	const auto found = cache.find(value);
	if (found != cache.end())
	{
		return found->second;
	}
	Json in = nullptr;
	Outcome<Value> at = book.eval("@" + world + ":" + hexOf(value));
	if (at.ok() && at.value().is_address)
	{
		in = at.value().module + "+" + hexOf(at.value().number);
	}
	cache.emplace(value, in);
	return in;
}

// where() for one world: what was looked up once is not looked up again.
Where inWorld(AddressBook &book, const std::string &world, std::map<uint64_t, Json> &cache)
{
	return [&book, &world, &cache](uint64_t value) { return placedIn(book, world, value, cache); };
}

// The page must let the guest execute: a hook or a call where nothing runs
// would record nothing, and that would read as "it never happened".
Outcome<std::monostate> mustExecute(InstanceTools &tools, uint64_t address)
{
	for (const std::string &page : tools.pagePermissions(address, 1))
	{
		if (page.find('x') == std::string::npos)
		{
			return fail(Code::NotExecutable, hexOf(address) + " is in a page that is '" + page + "': nothing runs there",
				Json{ { "address", hexOf(address) }, { "page_permissions", page } });
		}
	}
	return Outcome<std::monostate>(std::monostate{});
}

// The bytes a "values" or "expect" field names: for u8..u64 a list of values
// written as strings, little endian; for "bytes" the bytes as dd_read prints a
// row ("de ad be ef"), one row of the list or several. The list and its strings
// are as the schema says (runTool checked); whether they are bytes, or numbers
// of the width, is judged here.
Outcome<std::vector<uint8_t> > bytesOf(const Json &fields, const char *key, const std::string &as)
{
	const Json &field = fields.at(key);
	std::vector<uint8_t> out;
	if (as == "bytes")
	{
		for (const Json &row : field)
		{
			std::istringstream bytes(row.get<std::string>());
			std::string digit;
			while (bytes >> digit)
			{
				const auto value = parseUnsigned("0x" + digit);
				if (digit.size() != 2 || !value.has_value() || value.value() > 0xff)
				{
					return fail(Code::BadArgument,
						std::string("field '") + key + "' has '" + digit + "': a byte is two hex digits",
						Json{ { "field", key }, { "given", row } });
				}
				out.push_back(static_cast<uint8_t>(value.value()));
			}
		}
	}
	else
	{
		const size_t width = as == "u8" ? 1 : as == "u16" ? 2 : as == "u32" ? 4 : 8;
		for (const Json &text : field)
		{
			const auto value = parseUnsigned(text.get<std::string>());
			if (!value.has_value() || (width < 8 && value.value() >= (1ULL << (8 * width))))
			{
				return fail(Code::BadArgument,
					std::string("field '") + key + "' has '" + text.get<std::string>() + "': not a " + as,
					Json{ { "field", key }, { "given", text }, { "as", as } });
			}
			for (size_t index = 0; index < width; ++index)
			{
				out.push_back(static_cast<uint8_t>(value.value() >> (8 * index)));
			}
		}
	}
	if (out.empty())
	{
		return fail(Code::BadArgument, std::string("field '") + key + "' names no byte", Json{ { "field", key } });
	}
	return out;
}

bool sameBytes(const std::vector<uint8_t> &a, const std::vector<uint8_t> &b)
{
	return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

std::string spaced(const std::vector<uint8_t> &bytes)
{
	std::string out;
	for (const uint8_t byte : bytes)
	{
		char digits[4] = {};
		std::snprintf(digits, sizeof(digits), "%02x", byte);
		out += out.empty() ? "" : " ";
		out += digits;
	}
	return out;
}

// What "expect" says must be there now. For a write it is one place (addr,
// as, values); for a call, a list of places. Every place is read and must be
// as said, or nothing happens: a write or a call made on a wrong idea of the
// memory changes the instance in a way nothing shows.
Outcome<Json> expectHolds(AddressBook &book, const std::string &world, InstanceTools &tools, const Json &expected)
{
	Json checked = Json::array();
	for (const Json &place : expected)
	{
		// Each place is {addr, as, values}, as the schema says.
		const std::string as = givenText(place, "as");
		Outcome<Placed> address = liveAddress(book, world, place, "addr");
		if (!address.ok())
		{
			return address.error();
		}
		Outcome<std::vector<uint8_t> > wanted = bytesOf(place, "values", as);
		if (!wanted.ok())
		{
			return wanted.error();
		}
		Outcome<std::vector<uint8_t> > there = tools.readMapped(address.value().absolute, wanted.value().size());
		if (!there.ok())
		{
			return there.error();
		}
		Json entry = Json{ { "address", address.value().identity },
			{ "as", as },
			{ "expected", spaced(wanted.value()) },
			{ "there", spaced(there.value()) } };
		if (!sameBytes(there.value(), wanted.value()))
		{
			return fail(Code::Mismatch, "the bytes at '" + place.at("addr").get<std::string>() + "' are not what 'expect' says; nothing was done",
				Json{ { "world", world }, { "place", std::move(entry) }, { "checked", std::move(checked) } });
		}
		checked.push_back(std::move(entry));
	}
	if (checked.empty())
	{
		return fail(Code::BadArgument, "'expect' names at least one place", Json::object());
	}
	return checked;
}

Outcome<Json> syscalls(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	Outcome<std::pair<uint64_t, uint64_t> > page = paging(arguments);
	if (!page.ok())
	{
		return page.error();
	}
	const std::string name = givenTextOr(arguments, "name", std::string());
	const std::string support = givenTextOr(arguments, "support", std::string());
	const std::string phase = givenTextOr(arguments, "phase", std::string());
	const uint64_t from = page.value().first;
	const uint64_t count = page.value().second;
	std::map<uint64_t, Json> cache;
	Where where = inWorld(book, world, cache);
	const std::string target = givenTextOr(arguments, "path", std::string());
	if (target.empty())
	{
		return tools.value()->syscalls(name, support, phase, from, count, where);
	}

	auto matches = tools.value()->syscallTotal(name, support, phase, from);
	if (!matches.ok())
	{
		return matches.error();
	}
	const uint64_t total = matches.value();
	RecordFile file;
	Outcome<std::monostate> opened = file.open(hostPath(target), givenFlag(arguments, "overwrite", false));
	if (!opened.ok())
	{
		return opened.error();
	}
	Outcome<std::monostate> written = file.write(exportHeader("syscalls", world, from, total));
	if (!written.ok())
	{
		return written.error();
	}
	Outcome<Json> records = tools.value()->exportSyscalls(name, support, phase, from, count, file, where);
	if (!records.ok())
	{
		return records.error();
	}
	const uint64_t written_count = records.value().at("count").get<uint64_t>();
	written = exportTrailer(file, written_count);
	if (!written.ok())
	{
		return written.error();
	}
	Outcome<std::monostate> finished = file.finish();
	if (!finished.ok())
	{
		return finished.error();
	}
	Json answer = std::move(records).value();
	answer.update(exportResponse(file, "syscalls", world, from, total, written_count));
	return answer;
}

Outcome<Json> hookAdd(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	Outcome<Placed> address = liveAddress(book, world, arguments, "addr");
	if (!address.ok())
	{
		return address.error();
	}
	Outcome<std::monostate> runs = mustExecute(*tools.value(), address.value().absolute);
	if (!runs.ok())
	{
		return runs.error();
	}
	// An instance that takes no more guest calls never reaches the hook: a
	// hook that records nothing would read as "it never happened".
	if (!tools.value()->takesCalls() || installedArtStopped(live().find(world)))
	{
		return fail(Code::InstanceStopped,
			"the instance in world '" + world + "' takes no more guest calls (its last one ended in a fault or in a "
				"stop: the dispatch limit, a hook's \"stop\"), so a hook here would record nothing. Its memory is "
				"still there to read; a hook wants another instance: dd_case_destroy, then dd_case_prepare",
			Json{ { "world", world }, { "live", live().worlds() } });
	}
	const Outcome<uint64_t> count = givenNumberOr(arguments, "count", 0);
	if (!count.ok())
	{
		return count.error();
	}
	const bool stop = givenFlag(arguments, "stop", false);
	Outcome<Json> out = tools.value()->addHook(address.value().absolute, count.value(), stop);
	if (!out.ok())
	{
		return out.error();
	}
	Json answer = std::move(out).value();
	answer["place"] = std::move(address).value().identity;
	return answer;
}

Outcome<Json> hookRecords(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	const Outcome<uint64_t> id = givenNumberOr(arguments, "id", 0);
	if (!id.ok())
	{
		return id.error();
	}
	Outcome<std::pair<uint64_t, uint64_t> > page = paging(arguments);
	if (!page.ok())
	{
		return page.error();
	}
	const std::string target = givenTextOr(arguments, "path", std::string());
	if (target.empty())
	{
		std::map<uint64_t, Json> cache;
		return tools.value()->hooks(id.value(), page.value().first, page.value().second, inWorld(book, world, cache));
	}
	if (id.value() == 0)
	{
		return fail(Code::BadArgument, "field 'path' requires a hook 'id': export one hook's records, not the hook list",
			Json{ { "field", "id" } });
	}

	const uint64_t from = page.value().first;
	const uint64_t count = page.value().second;
	std::map<uint64_t, Json> cache;
	Where where = inWorld(book, world, cache);
	Outcome<Json> first = tools.value()->hooks(id.value(), from, 1, where);
	if (!first.ok())
	{
		return first.error();
	}
	const uint64_t total = first.value().at("recorded").get<uint64_t>();
	const uint64_t hits = first.value().at("hits").get<uint64_t>();
	const uint64_t end = recordEnd(from, count, total);
	RecordFile file;
	Outcome<std::monostate> opened = file.open(hostPath(target), givenFlag(arguments, "overwrite", false));
	if (!opened.ok())
	{
		return opened.error();
	}
	Json header = exportHeader("hook_records", world, from, total);
	header["id"] = hexOf(id.value());
	Outcome<std::monostate> written = file.write(header);
	for (uint64_t index = from; written.ok() && index < end; ++index)
	{
		Outcome<Json> record = tools.value()->hooks(id.value(), index, 1, where);
		if (!record.ok())
		{
			return record.error();
		}
		written = file.write(record.value().at("records").at(0));
	}
	if (!written.ok())
	{
		return written.error();
	}
	written = exportTrailer(file, end - from);
	if (!written.ok())
	{
		return written.error();
	}
	Outcome<std::monostate> finished = file.finish();
	if (!finished.ok())
	{
		return finished.error();
	}
	Json answer = exportResponse(file, "hook_records", world, from, total, end - from);
	answer["id"] = hexOf(id.value());
	answer["hits"] = hits;
	answer["recorded"] = total;
	return answer;
}

Outcome<Json> hookRemove(AddressBook &, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	const Outcome<uint64_t> id = givenNumber(arguments, "id");
	if (!id.ok())
	{
		return id.error();
	}
	return tools.value()->removeHook(id.value());
}

Outcome<Json> write(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	const std::string as = givenText(arguments, "as");
	const std::string reference = givenText(arguments, "addr");
	// What must be there now, and what goes there instead: as many bytes.
	Outcome<std::vector<uint8_t> > expected = bytesOf(arguments, "expect", as);
	if (!expected.ok())
	{
		return expected.error();
	}
	Outcome<std::vector<uint8_t> > replacement = bytesOf(arguments, "values", as);
	if (!replacement.ok())
	{
		return replacement.error();
	}
	if (expected.value().size() != replacement.value().size())
	{
		return fail(Code::BadArgument,
			"'expect' names " + hexOf(expected.value().size()) + " byte(s) and 'values' " + hexOf(replacement.value().size()) +
				": a write replaces bytes, it does not insert or cut",
			Json{ { "expect", spaced(expected.value()) }, { "values", spaced(replacement.value()) } });
	}
	Outcome<Placed> address = liveAddress(book, world, arguments, "addr");
	if (!address.ok())
	{
		return address.error();
	}
	// A page the caller may not write is said so before its bytes are asked
	// about: there the write ends, whatever "expect" would find.
	Outcome<std::monostate> may = tools.value()->writable(address.value().absolute, replacement.value().size());
	if (!may.ok())
	{
		return may.error();
	}
	Json place = Json{ { "addr", reference }, { "as", as }, { "values", arguments.at("expect") } };
	Outcome<Json> checked = expectHolds(book, world, *tools.value(), Json::array({ place }));
	if (!checked.ok())
	{
		return checked.error();
	}
	Outcome<Json> out = tools.value()->write(address.value().absolute, replacement.value(),
		givenTextOr(arguments, "note", std::string()));
	if (!out.ok())
	{
		return out.error();
	}
	Json answer = std::move(out).value();
	answer["place"] = std::move(address).value().identity;
	answer["expect"] = std::move(checked).value();
	return answer;
}

Outcome<Json> writes(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	std::map<uint64_t, Json> cache;
	return tools.value()->writes(inWorld(book, world, cache));
}

Outcome<Json> call(AddressBook &book, const Json &arguments)
{
	const std::string world = liveWorld(arguments);
	Outcome<CaseSession *> session = liveSession(world);
	if (!session.ok())
	{
		return session.error();
	}
	if (!session.value()->calls())
	{
		return fail(Code::NoCalls, "the case of world '" + world + "' takes no call from dd_call",
			Json{ { "world", world } });
	}
	Outcome<InstanceTools *> tools = liveTools(world);
	if (!tools.ok())
	{
		return tools.error();
	}
	Outcome<Placed> entry = liveAddress(book, world, arguments, "entry");
	if (!entry.ok())
	{
		return entry.error();
	}
	Outcome<std::monostate> runs = mustExecute(*tools.value(), entry.value().absolute);
	if (!runs.ok())
	{
		return runs.error();
	}
	// What "expect" says must be there now.
	Json checked = Json::array();
	if (arguments.contains("expect"))
	{
		Outcome<Json> holds = expectHolds(book, world, *tools.value(), arguments.at("expect"));
		if (!holds.ok())
		{
			return holds.error();
		}
		checked = std::move(holds).value();
	}
	// x0..x7: numbers, or places of this instance written as @emu:….
	std::array<uint64_t, 8> registers{};
	Json given = Json::array();
	if (arguments.contains("args"))
	{
		const Json &args = arguments.at("args");
		if (args.size() > registers.size())
		{
			return fail(Code::BadArgument, "field 'args' is an array of at most 8 values (x0..x7) written as strings",
				Json{ { "args", args } });
		}
		for (const Json &arg : args)
		{
			Outcome<Value> value = book.eval(arg.get<std::string>());
			if (!value.ok())
			{
				return fail(value.error().code, "field 'args': '" + arg.get<std::string>() + "' does not evaluate: " +
					value.error().message,
					value.error().detail);
			}
			uint64_t number = value.value().number;
			Json one = Json{ { "given", arg }, { "value", hexOf(number) } };
			if (value.value().is_address)
			{
				// The place of another world is no value of this instance.
				Outcome<Placed> placed = liveAddress(book, world, value.value(), arg.get<std::string>());
				if (!placed.ok())
				{
					return placed.error();
				}
				number = placed.value().absolute;
				one["value"] = hexOf(number);
				one["place"] = std::move(placed).value().identity;
			}
			registers[given.size()] = number;
			given.push_back(std::move(one));
		}
	}
	// Which syscalls the call made: [syscalls.from, + syscalls.count).
	const uint64_t entry_address = entry.value().absolute;
	const size_t syscalls_before = tools.value()->syscallCount();
	tools.value()->setSyscallPhase("call");
	Outcome<Json> called = session.value()->call(entry_address, registers, arguments);
	if (!called.ok())
	{
		return called.error();
	}
	Json answer = std::move(called).value();
	answer["world"] = world;
	answer["entry_place"] = std::move(entry).value().identity;
	answer["entry"] = hexOf(entry_address);
	answer["args"] = std::move(given);
	answer["expect"] = std::move(checked);
	saySyscalls(answer, *tools.value(), syscalls_before);
	// Whether the instance still runs a guest call after this one.
	answer["takes_calls"] = tools.value()->takesCalls();
	return answer;
}

} // namespace

// --- the selfcheck

namespace
{

// A check against a throwaway book. Passes by returning; fails by the error
// a tool would return.
struct Check
{
	const char *name;
	// The misreading this check guards against.
	const char *guards;
	Outcome<std::monostate> (*run)();
};

Outcome<std::monostate> passed()
{
	return Outcome<std::monostate>(std::monostate{});
}

// Evaluates an expression the check holds to be valid. When it is not, the
// error leaves the check as a thrown ToolError and selfcheck() reports the
// check as failed with it.
Value mustEval(const AddressBook &book, const char *expression)
{
	Outcome<Value> value = book.eval(expression);
	if (!value.ok())
	{
		throw value.error();
	}
	return value.value();
}

// Reads at an expression the check holds to be readable, the same way.
Json mustRead(const AddressBook &book, const char *expression, const char *as, uint64_t count)
{
	Outcome<Json> read = book.read(mustEval(book, expression), as, count);
	if (!read.ok())
	{
		throw read.error();
	}
	return read.value();
}

Json mustDescribe(const AddressBook &book, const char *expression)
{
	Outcome<Json> described = book.describe(mustEval(book, expression));
	if (!described.ok())
	{
		throw described.error();
	}
	return described.value();
}

// The string "cat /proc/self/status" at offset 0x10 of module m, in a world
// where m is the only module.
AddressBook stringBook()
{
	auto bytes = std::make_shared<BufferSource>(0x1000, 0x2000);
	bytes->put(0x10, "cat /proc/self/status");
	AddressBook book;
	book.addInMemoryModule("device", "m", 0x1000, 0x2000, "selfcheck", std::move(bytes));
	return book;
}

// 2026-12-09: "/proc/self/status" was recorded as "cat /proc/self/status"
// after a pointer four bytes into the longer string was looked up by hand.
Outcome<std::monostate> checkPointerInsideString()
{
	AddressBook book = stringBook();
	// 0x1000 + 0x14, in the spelling of the register that held the pointer.
	const Json out = mustRead(book, "@device:0x1014", "cstring", 1);
	if (out.at("value") != "/proc/self/status")
	{
		return fail(Code::Selfcheck, "the string at the pointer is " + out.at("value").dump(), out);
	}
	const auto enclosing = out.find("enclosing");
	if (enclosing == out.end() || enclosing->at("value") != "cat /proc/self/status" ||
	    enclosing->at("inside_offset") != "0x4" || !enclosing->at("start_found").get<bool>())
	{
		return fail(Code::Selfcheck, "the pointer lies inside a longer string and the read does not say so", out);
	}
	// At the start of the string there is nothing enclosing to report.
	const Json whole = mustRead(book, "@device:0x1010", "cstring", 1);
	if (whole.find("enclosing") != whole.end() || whole.at("value") != "cat /proc/self/status")
	{
		return fail(Code::Selfcheck, "the whole string is not read as starting where it does", whole);
	}
	return passed();
}

// 2026-12-09: clone(0x1200011) was recorded as CLONE_VM|CLONE_VFORK from
// memory; it is a fork().
Outcome<std::monostate> checkFlagsByTable()
{
	const runtime::svc::FlagParts parts = runtime::svc::explainFlags("clone_flags", 0x1200011);
	if (parts.text != "CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD" || parts.unnamed != 0)
	{
		return fail(Code::Selfcheck, "clone_flags 0x1200011 decodes to " + parts.text,
			Json{ { "unnamed", hexOf(parts.unnamed) } });
	}
	if (std::find(parts.names.begin(), parts.names.end(), "CLONE_VM") != parts.names.end() ||
	    std::find(parts.names.begin(), parts.names.end(), "CLONE_VFORK") != parts.names.end())
	{
		return fail(Code::Selfcheck, "0x1200011 names CLONE_VM or CLONE_VFORK", Json(parts.names));
	}
	if (runtime::svc::explainFlags("clone_flag", 0x1200011).text.empty() == false)
	{
		return fail(Code::Selfcheck, "a mistyped table name is answered", Json());
	}
	return passed();
}

// A decimal is converted by a tool or not at all: a 64-bit address with a
// tag does not fit a JSON number.
Outcome<std::monostate> checkDecimalAsText()
{
	AddressBook book;
	const uint64_t tagged = 0xb4000076088bf340ull;
	const auto back = parseUnsigned(decimalOf(tagged));
	if (!back.has_value() || back.value() != tagged)
	{
		return fail(Code::Selfcheck, "the decimal of " + hexOf(tagged) + " does not read back as the same number");
	}
	if (static_cast<uint64_t>(static_cast<double>(tagged)) == tagged)
	{
		return fail(Code::Selfcheck,
			hexOf(tagged) + " would survive a JSON number, and this check says otherwise");
	}
	// The value of 0x75164d6aec in decimal, as printf printed it.
	Outcome<Value> decimal = book.eval("502885346028");
	if (!decimal.ok() || decimal.value().is_address || decimal.value().number != 0x75164d6aec)
	{
		return fail(Code::Selfcheck, "502885346028 is not 0x75164d6aec");
	}
	if (decimalOf(0x75164d6aec) != "502885346028")
	{
		return fail(Code::Selfcheck, "0x75164d6aec in decimal is " + decimalOf(0x75164d6aec));
	}
	return passed();
}

// 2026-12-09: a jump table entry 0xdcdc + 510 * 4 was worked out by hand
// and came out wrong.
Outcome<std::monostate> checkTableEntry()
{
	AddressBook book;
	// 0xe4d4, as bash printed it for the same expression.
	for (const char *expression : { "0xdcdc + 510 * 4", "index(0xdcdc, 510, 4)" })
	{
		Outcome<Value> entry = book.eval(expression);
		if (!entry.ok() || entry.value().is_address || entry.value().number != 0xe4d4)
		{
			return fail(Code::Selfcheck, std::string(expression) + " is not 0xe4d4",
				entry.ok() ? Json{ { "got", hexOf(entry.value().number) } } : entry.error().detail);
		}
	}
	return passed();
}

// An address no module holds, a module nobody registered, a number taken
// for an address: each is refused with what the caller needs, not guessed.
Outcome<std::monostate> checkRefusals()
{
	AddressBook book = stringBook();
	book.addModule(Json{ { "world", "device" },
		{ "name", "libdemo_64.so" },
		{ "base", "0x7516275000" },
		{ "span", "0x2ab000" },
		{ "source", "selfcheck" } });
	// `lists_known`: the refusal names the modules there are, because the
	// caller's trouble is which module the address is of.
	const auto refused = [&](const char *expression, Code expected, bool lists_known) -> Outcome<std::monostate> {
		const std::string code(codeName(expected));
		Outcome<Value> value = book.eval(expression);
		if (value.ok())
		{
			return fail(Code::Selfcheck, std::string(expression) + " is answered " + hexOf(value.value().number) +
					" instead of being refused as " + code);
		}
		if (value.error().code != code)
		{
			return fail(Code::Selfcheck, std::string(expression) + " is refused as " + value.error().code +
					" instead of " + code,
				Json{ { "message", value.error().message } });
		}
		if (lists_known && value.error().detail.find("known") == value.error().detail.end())
		{
			return fail(Code::Selfcheck, std::string(expression) + " is refused without listing what is known",
				value.error().detail);
		}
		return passed();
	};
	Outcome<std::monostate> heap = refused("@device:0xb4000076088bf340", Code::NotInModule, true);
	if (!heap.ok())
	{
		return heap;
	}
	Outcome<std::monostate> unknown = refused("libdemo_x+0x10", Code::ModuleUnknown, true);
	if (!unknown.ok())
	{
		return unknown;
	}
	// A module offset resolves in the world that has the module.
	if (mustEval(book, "@device:libdemo_64.so+0x261aec").number != 0x261aec)
	{
		return fail(Code::Selfcheck, "@device:libdemo_64.so+0x261aec does not resolve to offset 0x261aec");
	}
	const Value same = mustEval(book, "@device:0x75164d6aec");
	if (same.module != "libdemo_64.so" || same.number != 0x261aec)
	{
		return fail(Code::Selfcheck, "@device:0x75164d6aec is not libdemo_64.so+0x261aec",
			Json{ { "module", same.module }, { "offset", hexOf(same.number) } });
	}
	for (const char *expression : { "0x10 - @device:0x1014", "@device:0x1014 + @device:0x1018", "index(@device:0x1014, @device:0x1018, 4)" })
	{
		Outcome<std::monostate> mixed = refused(expression, Code::MixedUnits, false);
		if (!mixed.ok())
		{
			return mixed;
		}
	}
	for (const char *expression : { "0xffffffffffffffff + 1", "1 << 64", "0xffffffffffffffff * 2" })
	{
		Outcome<std::monostate> overflow = refused(expression, Code::Overflow, false);
		if (!overflow.ok())
		{
			return overflow;
		}
	}
	Outcome<std::monostate> negative = refused("5 - 7", Code::Negative, false);
	if (!negative.ok())
	{
		return negative;
	}
	Outcome<std::monostate> before = refused("@device:0x1010 - 0x11", Code::BeforeModule, false);
	if (!before.ok())
	{
		return before;
	}
	// The refusals below carry no list: they are about the expression itself.
	for (const char *expression : { "0x75164d6aeg", "0x", "123abc", "1 < 2", "1 +", "(1", "@", "@:1", "$", "0x10 + $nope" })
	{
		Outcome<Value> value = book.eval(expression);
		if (value.ok())
		{
			return fail(Code::Selfcheck, std::string(expression) + " is answered instead of refused");
		}
		const bool typo = value.error().code == codeName(Code::BadNumber) ||
			value.error().code == codeName(Code::BadExpression) || value.error().code == codeName(Code::FactUnknown);
		if (!typo)
		{
			return fail(Code::Selfcheck, std::string(expression) + " is refused as " + value.error().code +
					", which is not the reason",
				Json{ { "message", value.error().message } });
		}
	}
	return passed();
}

// The base of a library is taken from a pointer it printed, not from the
// maps of another run of the app.
Outcome<std::monostate> checkBias()
{
	AddressBook book;
	book.addInMemoryModule("file", "libc.so", 0, 0x100000, "selfcheck", std::make_shared<BufferSource>(0, 0x100000),
		{ { "strcpy", { 0x59180, 0 } }, { "fputs", { 0x58a40, 0x40 } } });
	// fixups.txt: 0x784769a180 is libc.so+0x59180 strcpy; bash printed the difference.
	const Value base = mustEval(book, "bias(0x784769a180, libc.so!strcpy)");
	if (base.is_address || base.number != 0x7847641000)
	{
		return fail(Code::Selfcheck, "bias(0x784769a180, libc.so!strcpy) is not 0x7847641000",
			Json{ { "got", hexOf(base.number) } });
	}
	// A symbol with a size is reported inside itself, past its end it is not.
	const Json inside = mustDescribe(book, "libc.so!fputs+0x10");
	if (inside.at("worlds").at("file").at("symbol") != "fputs" ||
	    inside.at("worlds").at("file").at("symbol_offset") != "0x10")
	{
		return fail(Code::Selfcheck, "libc.so!fputs+0x10 is not inside fputs", inside);
	}
	const Json outside = mustDescribe(book, "libc.so!fputs+0x40");
	if (outside.at("worlds").at("file").contains("symbol"))
	{
		return fail(Code::Selfcheck, "libc.so!fputs+0x40 is past the end of fputs and is said to be in a symbol", outside);
	}
	Outcome<Value> wrong = book.eval("bias(0x1000, libc.so!strcpy)");
	if (wrong.ok() || wrong.error().code != codeName(Code::Negative))
	{
		return fail(Code::Selfcheck, "bias(0x1000, libc.so!strcpy) is not refused as NEGATIVE");
	}
	// 2026-12-09, on the real data: the device libc's strcpy is an IFUNC,
	// and bias(0x784769a180, libc.so!strcpy) came out 0x78475ccccc, which
	// is no base. The symbol's value is the resolver's address; the pointer
	// is the implementation.
	book.addInMemoryModule("file", "libif.so", 0, 0x1000, "selfcheck", std::make_shared<BufferSource>(0, 0x1000),
		{ { "strcpy", { 0x500, 0 } }, { "__strcpy_aarch64", { 0x900, 0x20 } } }, "", "", { "strcpy" });
	Outcome<Value> ifunc = book.eval("bias(0x10900, libif.so!strcpy)");
	if (ifunc.ok() || ifunc.error().code != codeName(Code::BiasIfunc))
	{
		return fail(Code::Selfcheck, "a base is taken from a pointer to an IFUNC",
			ifunc.ok() ? Json{ { "got", hexOf(ifunc.value().number) } } : Json{ { "code", ifunc.error().code } });
	}
	// The implementation's symbol gives the base: 0x10900 - 0x900.
	Outcome<Value> implementation = book.eval("bias(0x10900, libif.so!__strcpy_aarch64)");
	if (!implementation.ok() || implementation.value().number != 0x10000)
	{
		return fail(Code::Selfcheck, "bias(0x10900, libif.so!__strcpy_aarch64) is not 0x10000");
	}
	return passed();
}

// A file and a dump hold different bytes at one place: the read says so
// instead of picking one.
Outcome<std::monostate> checkTwoSources()
{
	auto file = std::make_shared<BufferSource>(0, 0x40);
	auto dump = std::make_shared<BufferSource>(0, 0x40);
	file->put(0x30, "file");
	dump->put(0x30, "dump");
	AddressBook book;
	book.addInMemoryModule("file", "libx", 0, 0x40, "selfcheck", std::move(file));
	book.addInMemoryModule("image", "libx", 0, 0x40, "selfcheck", std::move(dump));
	// Where both hold the same bytes the read goes through and names both.
	const Json same = mustRead(book, "libx+0x10", "bytes", 8);
	if (same.at("bytes").at("also_holds").size() != 1)
	{
		return fail(Code::Selfcheck, "a read answered from two worlds does not say that both hold it", same);
	}
	Outcome<Json> differ = book.read(mustEval(book, "libx+0x30"), "bytes", 8);
	if (differ.ok() || differ.error().code != codeName(Code::AmbiguousSource))
	{
		return fail(Code::Selfcheck, "a place where the file and the dump differ is read without a world",
			differ.ok() ? differ.value() : Json{ { "code", differ.error().code } });
	}
	// "dump" as the four bytes 64 75 6d 70, read little-endian (od printed the bytes).
	const Json named = mustRead(book, "@image:libx+0x30", "u32", 1);
	if (named.at("values").at(0).at("hex") != "0x706d7564")
	{
		return fail(Code::Selfcheck, "@image:libx+0x30 does not read the dump's bytes", named);
	}
	// A pointer is an address of one world: with two worlds it is not read.
	Outcome<Json> pointer = book.read(mustEval(book, "libx+0x10"), "pointer", 1);
	if (pointer.ok() || pointer.error().code != codeName(Code::AmbiguousSource))
	{
		return fail(Code::Selfcheck, "a pointer is read from two worlds at once");
	}
	return passed();
}

// A module out of a maps file: its lines with the gap between its segments
// and the .bss after them, and nothing of any other module.
Outcome<std::monostate> checkMaps()
{
	const std::string maps =
		"111000-112000 r-xp 00000000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n"
		"112000-113000 ---p 00000000 00:00 0 \n"
		"113000-114000 rw-p 00001000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n"
		"114000-118000 r-xp 00000000 00:00 0   [anon:.bss]\n"
		"118000-119000 r--p 00000000 fe:37 2   /apex/com.android.runtime/lib64/bionic/libc.so\n"
		"119000-11a000 r--p 00000000 fe:37 3   /system/lib64/libx.so\n";
	AddressBook book;
	Outcome<Json> added = importMaps(book, Json{ { "world", "device" },
		{ "maps", maps },
		{ "only", Json::array({ "libdemo_64.so", "libx.so" }) },
		{ "instance", "selfcheck" },
		{ "source", "pasted" } });
	if (!added.ok())
	{
		return added.error();
	}
	const Json &modules = added.value().at("modules");
	// 0x118000 - 0x111000, 0x114000 - 0x111000 and 0x118000 - 0x114000, as bash printed them.
	if (modules.size() != 2 || modules.at(0).at("base") != "0x111000" || modules.at(0).at("span") != "0x7000" ||
	    modules.at(0).at("file_bytes") != "0x3000" || modules.at(0).at("bss_bytes") != "0x4000" ||
	    modules.at(0).at("lines") != 3)
	{
		return fail(Code::Selfcheck, "libdemo_64.so is not [0x111000, 0x118000) with 0x3000 file bytes and 0x4000 bss",
			added.value());
	}
	// The .bss of libdemo does not extend other modules.
	if (modules.at(1).at("base") != "0x119000" || modules.at(1).at("span") != "0x1000")
	{
		return fail(Code::Selfcheck, "libx.so is not [0x119000, 0x11a000)", added.value());
	}
	// The same library mapped a second time, and a name that is not there.
	AddressBook twice;
	const Outcome<Json> clash = importMaps(twice, Json{ { "world", "device" },
		{ "maps", maps + "222000-223000 r--p 00000000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n" },
		{ "only", Json::array({ "libdemo_64.so", "libnope.so" }) },
		{ "instance", "selfcheck" },
		{ "source", "pasted" } });
	if (!clash.ok() && clash.error().code != codeName(Code::NotInMaps))
	{
		return clash.error();
	}
	if (clash.ok() || clash.error().detail.at("ambiguous").size() != 1 || clash.error().detail.at("missing").size() != 1)
	{
		return fail(Code::Selfcheck, "a library mapped twice and one that is not there are not both refused",
			clash.ok() ? clash.value() : clash.error().detail);
	}
	// Nothing was added by the refused call.
	if (!twice.listFacts().at("modules").empty())
	{
		return fail(Code::Selfcheck, "a refused import added modules");
	}
	const Outcome<Json> unnamed = importMaps(twice, Json{ { "world", "device" }, { "maps", maps }, { "instance", "x" } });
	if (unnamed.ok() || unnamed.error().code != codeName(Code::BadArgument))
	{
		return fail(Code::Selfcheck, "an import without 'only' is not refused");
	}
	// The same maps a second time changes nothing and says so; the same
	// names at other numbers (a maps of another run) do not take their place.
	AddressBook rerun;
	const Json again_fields = Json{ { "world", "device" },
		{ "maps", maps },
		{ "only", Json::array({ "libdemo_64.so" }) },
		{ "instance", "selfcheck" },
		{ "source", "pasted" } };
	Outcome<Json> first = importMaps(rerun, again_fields);
	if (!first.ok())
	{
		return first.error();
	}
	Outcome<Json> again = importMaps(rerun, again_fields);
	if (!again.ok() || again.value().at("modules").at(0).at("already_there") != true)
	{
		return fail(Code::Selfcheck, "the same maps a second time does not say that the module is there already",
			again.ok() ? again.value() : again.error().detail);
	}
	// libdemo_64.so is at 0x111000 here and at 0x211000 in the other run's maps.
	Outcome<Json> other_run = importMaps(rerun, Json{ { "world", "device" },
		{ "maps", "211000-212000 r-xp 00000000 fe:37 1   /data/app/x/lib/arm64/libdemo_64.so\n" },
		{ "only", Json::array({ "libdemo_64.so" }) },
		{ "instance", "another run" },
		{ "source", "pasted" } });
	if (!other_run.ok() && other_run.error().code != codeName(Code::ModuleExists))
	{
		return other_run.error();
	}
	if (other_run.ok() || rerun.listFacts().at("modules").at(0).at("base") != "0x111000")
	{
		return fail(Code::Selfcheck, "a module is moved to another run's base, or the refusal does not keep it",
			other_run.ok() ? other_run.value() : rerun.listFacts().at("modules"));
	}
	// Two libraries with one name (the device's maps: /apex/com.android.vndk.v31/lib64/libz.so
	// and /system/lib64/libz.so): by name it would be a guess, so nothing is
	// added; by its path one is.
	AddressBook shared;
	const std::string two =
		"331000-332000 r--p 00000000 fe:37 4   /apex/com.android.vndk.v31/lib64/libz.so\n"
		"332000-333000 r--p 00000000 fe:37 5   /system/lib64/libz.so\n";
	const Json two_fields = Json{ { "world", "device" }, { "maps", two }, { "instance", "selfcheck" }, { "source", "pasted" } };
	Json by_name_fields = two_fields;
	by_name_fields["only"] = Json::array({ "libz.so" });
	const Outcome<Json> guessed = importMaps(shared, by_name_fields);
	if (!guessed.ok() && guessed.error().code != codeName(Code::NotInMaps))
	{
		return guessed.error();
	}
	if (guessed.ok() || guessed.error().detail.at("ambiguous").size() != 1 ||
	    !shared.listFacts().at("modules").empty())
	{
		return fail(Code::Selfcheck, "one of two libraries with one name is added by its name",
			guessed.ok() ? guessed.value() : guessed.error().detail);
	}
	Json by_path_fields = two_fields;
	by_path_fields["only"] = Json::array({ "/system/lib64/libz.so" });
	Outcome<Json> named = importMaps(shared, by_path_fields);
	if (!named.ok())
	{
		return named.error();
	}
	if (named.value().at("modules").size() != 1 || named.value().at("modules").at(0).at("base") != "0x332000")
	{
		return fail(Code::Selfcheck, "/system/lib64/libz.so is not the one at 0x332000", named.value());
	}
	return passed();
}

// A fact says where it came from; one that does not is not stored.
Outcome<std::monostate> checkFacts()
{
	AddressBook book = stringBook();
	Outcome<Json> unsourced = book.setFact(Json{ { "name", "bridge" }, { "value", "@device:0x1010" } });
	if (unsourced.ok() || unsourced.error().code != codeName(Code::BadArgument))
	{
		return fail(Code::Selfcheck, "a fact without a source is stored");
	}
	Outcome<Json> stored = book.setFact(Json{ { "name", "bridge" },
		{ "value", "@device:m+0x10" },
		{ "source", "selfcheck" } });
	if (!stored.ok() || stored.value().at("offset") != "0x10")
	{
		return fail(Code::Selfcheck, "$bridge is not m+0x10", stored.ok() ? stored.value() : stored.error().detail);
	}
	const Value moved = mustEval(book, "$bridge+0x4");
	if (moved.number != 0x14 || moved.module != "m")
	{
		return fail(Code::Selfcheck, "$bridge+0x4 is not m+0x14");
	}
	return passed();
}

// 2026-12-09: a Chinese source was searched byte by byte for the full stop
// "。" (e3 80 82). 一 is e4 b8 80: the clause ended inside a character, and
// the answer could not be written as JSON.
Outcome<std::monostate> checkTextStaysText()
{
	AddressBook book;
	Outcome<Json> added = book.addModule(Json{ { "world", "w" },
		{ "name", "n" },
		{ "base", "0x0" },
		{ "span", "0x10" },
		{ "source", "映像加壳后解出来的代码区，真机 trace 不覆盖这一段，所以里面的原生函数只看得到入参和返回值。后半句。" } });
	if (!added.ok())
	{
		return added.error();
	}
	const std::string shown = mustDescribe(book, "n+0").at("worlds").at("w").at("source");
	// python printed each character's bytes: the comma "，" lies at 70..72,
	// across the cut at 72.
	if (shown != "映像加壳后解出来的代码区，真机 trace 不覆盖这一段…")
	{
		return fail(Code::Selfcheck, "the first clause of a source is not cut at a character's end",
			Json{ { "shown", printable(shown) } });
	}
	// Chinese read from memory comes back as the characters, not as bytes.
	auto bytes = std::make_shared<BufferSource>(0x1000, 0x1000);
	bytes->put(0x10, "路径 /data/app/demo/lib/arm64");
	AddressBook memory;
	memory.addInMemoryModule("device", "m", 0x1000, 0x1000, "selfcheck", std::move(bytes));
	const Json text = mustRead(memory, "@device:m+0x10", "cstring", 1);
	if (text.at("value") != "路径 /data/app/demo/lib/arm64")
	{
		return fail(Code::Selfcheck, "Chinese read from memory does not come back as text", text);
	}
	return passed();
}

// 2026-12-09: "@device:libstdc++.so+0x21d4" was read as the module "libstdc":
// the two pluses of the name ended it.
Outcome<std::monostate> checkPlusInName()
{
	AddressBook book;
	book.addInMemoryModule("device", "libstdc++.so", 0x1000000, 0x6000, "selfcheck",
		std::make_shared<BufferSource>(0x1000000, 0x6000), { { "_Znwm", { 0x21f0, 4 } } });
	const Value offset = mustEval(book, "@device:libstdc++.so+0x21d4");
	if (!offset.is_address || offset.module != "libstdc++.so" || offset.number != 0x21d4 || offset.world != "device")
	{
		return fail(Code::Selfcheck, "libstdc++.so+0x21d4 is not the module libstdc++.so at 0x21d4",
			Json{ { "module", offset.module }, { "offset", hexOf(offset.number) } });
	}
	const Value symbol = mustEval(book, "libstdc++.so!_Znwm");
	if (!symbol.is_address || symbol.module != "libstdc++.so" || symbol.number != 0x21f0)
	{
		return fail(Code::Selfcheck, "libstdc++.so!_Znwm is not libstdc++.so at 0x21f0");
	}
	// bash: printf '%x' $((0x21d4+4)) printed 21d8.
	const Value moved = mustEval(book, "libstdc++.so+0x21d4+4");
	if (!moved.is_address || moved.module != "libstdc++.so" || moved.number != 0x21d8)
	{
		return fail(Code::Selfcheck, "libstdc++.so+0x21d4+4 is not libstdc++.so at 0x21d8");
	}
	return passed();
}

// Two libraries under one name (the device's libc and a ROM's): a place
// written without a world is one offset in each, and an address of one is no
// address of the place in the other. The offsets are ones measured for strcpy
// in a ROM libc and in a device libc.
Outcome<std::monostate> checkOneLibrary()
{
	AddressBook book;
	const std::shared_ptr<BufferSource> bytes = std::make_shared<BufferSource>(0, 0x1000);
	book.addInMemoryModule("file", "libc.so", 0, 0x1000, "selfcheck", bytes,
		{ { "strcpy", { 0x59180, 0 } } }, "", "", { "strcpy" });
	const Outcome<Json> device = book.addModule(Json{ { "world", "device" },
		{ "name", "libc.so" },
		{ "base", "0x7847641000" },
		{ "span", "0xf8000" },
		{ "source", "selfcheck" },
		{ "symbols_from", "file" } });
	if (!device.ok())
	{
		return fail(Code::Selfcheck, "the device's libc, whose table is the file world's, is not added",
			device.error().detail);
	}
	book.addInMemoryModule("emu", "libc.so", 0x60000000, 0x1000, "selfcheck", bytes,
		{ { "strcpy", { 0xcf32c, 0 } } });
	const auto refused = [&](const char *expression, Code expected) -> Outcome<std::monostate> {
		const std::string code(codeName(expected));
		Outcome<Value> value = book.eval(expression);
		if (value.ok())
		{
			return fail(Code::Selfcheck, std::string(expression) + " is answered " + hexOf(value.value().number) +
					" instead of being refused as " + code);
		}
		if (value.error().code != code)
		{
			return fail(Code::Selfcheck, std::string(expression) + " is refused as " + value.error().code +
					" instead of " + code,
				Json{ { "message", value.error().message } });
		}
		if (value.error().code == codeName(Code::AmbiguousModule) &&
			value.error().detail.find("libraries") == value.error().detail.end())
		{
			return fail(Code::Selfcheck, std::string(expression) + " is refused without saying which world holds which library",
				value.error().detail);
		}
		return passed();
	};
	Outcome<std::monostate> symbol = refused("libc.so!strcpy", Code::AmbiguousSymbol);
	if (!symbol.ok())
	{
		return symbol;
	}
	Outcome<std::monostate> offset = refused("libc.so+0x59180", Code::AmbiguousModule);
	if (!offset.ok())
	{
		return offset;
	}
	// Each world is answered from its own table.
	const Value device_strcpy = mustEval(book, "@device:libc.so!strcpy");
	const Value rom_strcpy = mustEval(book, "@emu:libc.so!strcpy");
	if (!device_strcpy.is_address || device_strcpy.number != 0x59180 || device_strcpy.world != "device" ||
		!rom_strcpy.is_address || rom_strcpy.number != 0xcf32c || rom_strcpy.world != "emu")
	{
		return fail(Code::Selfcheck, "strcpy of each world is not taken from that world's own table",
			Json{ { "device", hexOf(device_strcpy.number) }, { "emu", hexOf(rom_strcpy.number) } });
	}
	// The device's strcpy: the ROM's libc is another library, and no address
	// of it is given for that offset.
	const Json place = mustDescribe(book, "@device:libc.so!strcpy");
	const Json &rom = place.at("worlds").at("emu");
	if (rom.contains("absolute") || !rom.contains("another_library"))
	{
		return fail(Code::Selfcheck, "an address of the ROM's libc is given for a place of the device's, or not said to be another library",
			rom);
	}
	// The device's own strcpy is 0x7847641000 + 0x59180: bash printed
	// 784769a180 for $((0x7847641000+0x59180)).
	if (place.at("worlds").at("device").at("absolute") != "0x784769a180")
	{
		return fail(Code::Selfcheck, "the device's own strcpy is not at 0x784769a180 in the device world",
			place.at("worlds").at("device"));
	}
	return passed();
}

constexpr Check kChecks[] = {
	{ "pointer_inside_string",
	  "a pointer into the middle of a string read as if it were the string's start",
	  checkPointerInsideString },
	{ "flags_by_table",
	  "flag bits explained from memory instead of the table",
	  checkFlagsByTable },
	{ "decimal_as_text",
	  "a 64-bit address converted by hand or carried as a JSON number",
	  checkDecimalAsText },
	{ "table_entry",
	  "a jump table entry added up by hand",
	  checkTableEntry },
	{ "refusals",
	  "a heap pointer, an unregistered module, an address taken for a number, an overflow or a typo answered with a number",
	  checkRefusals },
	{ "bias_from_evidence",
	  "a library's base taken from another run's maps, or from a pointer to an IFUNC (whose symbol value is the resolver's address)",
	  checkBias },
	{ "two_sources",
	  "one of two versions of a place (file, dump) picked without saying so",
	  checkTwoSources },
	{ "maps_import",
	  "a module's base or span read off a maps by hand; a library told from another that shares its name (two libz.so) by a guess; or one moved to another run's addresses without a word",
	  checkMaps },
	{ "fact_needs_source",
	  "a fact stored without saying where it came from",
	  checkFacts },
	{ "text_stays_text",
	  "text cut inside a character (the full stop looked for byte by byte), or Chinese read from memory turned into bytes",
	  checkTextStaysText },
	{ "plus_in_name",
	  "a module whose name holds two pluses (libstdc++.so) cut at them: name+offset read as another module",
	  checkPlusInName },
	{ "one_library",
	  "two libraries under one name (the device's libc and a ROM's): a place without a world taken as one place, or an address of one given for a place in the other",
	  checkOneLibrary },
};

} // namespace

Outcome<Json> selfcheck()
{
	Json checks = Json::array();
	Json failed = Json::array();
	for (const Check &check : kChecks)
	{
		// A check that could not run to its end (an expression it holds valid
		// is not) failed as surely as one that ran and disagreed.
		Outcome<std::monostate> result = [&]() -> Outcome<std::monostate> {
			try
			{
				return check.run();
			}
			catch (const ToolError &error)
			{
				return error;
			}
			catch (const Json::exception &error)
			{
				return fail(Code::Selfcheck, std::string("a field the check reads is missing: ") + error.what());
			}
		}();
		Json entry = Json{ { "name", check.name }, { "guards", check.guards }, { "passed", result.ok() } };
		if (!result.ok())
		{
			entry["message"] = result.error().message;
			entry["detail"] = result.error().detail;
			failed.push_back(check.name);
		}
		checks.push_back(std::move(entry));
	}
	Json out = Json{ { "checks", std::move(checks) },
		{ "count", std::size(kChecks) },
		{ "failed", std::move(failed) } };
	if (!out.at("failed").empty())
	{
		return fail(Code::SelfcheckFailed, "the address engine fails its own checks; its answers cannot be trusted until this is fixed",
			out);
	}
	return out;
}

// --- the table

namespace
{

// The tables dd_decode names, from the runtime's list, so that the two
// cannot drift apart.
std::string tableList()
{
	std::string out;
	for (const std::string &name : runtime::svc::flagTableNames())
	{
		out += out.empty() ? "" : ", ";
		out += name;
	}
	return out;
}

// The schema of dd_case_prepare includes the common fields and every argument the
// cases take beyond those, which is what Case::describe() says under
// "prepare" (live.hpp), each description behind the name of the case that
// takes it. A client sends what the schema lists, so an argument left out here
// cannot be given at all.
Json prepareSchema()
{
	Json properties = Json{ { "case", text("The case's name, as dd_case_list shows it") },
		{ "init_timeout_us", text("Positive total preparation budget in microseconds, as a decimal or hex string. "
			"Default 120000000. Expiry discards the world and returns INIT_TIMEOUT.") },
		{ "history_memory_bytes", text("Syscall record block and detail budget in bytes (decimal or hex string). "
			"Omit for memory only. Zero spills all records to an anonymous temporary file. "
			"The index and query results remain in memory. Requires a runtime instance.") },
		{ "world", text("The world the instance's addresses are of (default \"emu\")") } };
	for (const Case *one : cases())
	{
		const Json described = one->describe();
		const std::string name = described.at("name").get<std::string>();
		const auto own = described.find("prepare");
		if (own == described.end())
		{
			continue;
		}
		for (const auto &argument : own->items())
		{
			if (argument.value().is_object())
			{
				properties[argument.key()] = argument.value();
				continue;
			}
			std::string description = name + ": " + argument.value().get<std::string>();
			const auto earlier = properties.find(argument.key());
			if (earlier != properties.end())
			{
				description = earlier->at("description").get<std::string>() + "; " + description;
			}
			properties[argument.key()] = text(std::move(description));
		}
	}
	return schema(std::move(properties), Json::array({ "case" }));
}

} // namespace

Json withExportFields(Json properties)
{
	properties.update(Json{ { "path", text("Write the selected records as JSONL to this host file instead of returning an array") },
		{ "overwrite", Json{ { "type", "boolean" },
			{ "description", "True to replace the file; without it an existing file is refused (FILE_EXISTS)" } } } });
	return properties;
}

std::vector<Tool> tools()
{
	Json prepare = prepareSchema();
	const Json acceptance{ { "type", "boolean" },
		{ "description", "Include installed_art library or Application evidence, or null for other cases. "
		                 "Reports only the selected entry (default false)." } };
	std::vector<Tool> table = {
		Tool{ "dd_selfcheck",
		  "Runs the misreadings that made this server necessary against a throwaway book: a "
		  "pointer into a string, flags from memory, a decimal by hand, a jump table entry by "
		  "hand, and every refusal. Run it first; if it fails, no other answer can be trusted.",
		  schema(Json::object(), Json::array()),
		  selfcheckTool },
		Tool{ "dd_fact_list",
		  "The modules of every world with their source, the labelled ranges and the named "
		  "facts. Names for every other tool come from here.",
		  schema(Json::object(), Json::array()),
		  factList },
		Tool{ "dd_addr",
		  "One address in every notation: module, offset, decimal, where it is in each world "
		  "(or why a world has nothing there), the ranges and the defined symbol holding it, and "
		  "what lies there when a world holds the bytes.",
		  schema(Json{ { "ref", text(kRef) } }, Json::array({ "ref" })),
		  address },
		Tool{ "dd_calc",
		  "Works out an expression of numbers, addresses and facts without a hand doing the "
		  "arithmetic. Refuses overflow, a negative result, division by zero and mixing a "
		  "number with an address (an address takes a number through + and -, or an address of "
		  "the same module through -).",
		  schema(Json{ { "expr", text(kRef) } }, Json::array({ "expr" })),
		  calc },
		Tool{ "dd_decode",
		  "Explains a flag value with the runtime's own tables (the ones the svc.log args "
		  "column is written with): the names in order, and the bits no entry names. The value "
		  "is a string, \"0x…\" or decimal. Tables: " + tableList() + ".",
		  schema(Json{ { "table", choice("One of the tables the runtime has (the same names its svc.log decodes with)", runtime::svc::flagTableNames()) },
			    { "value", text("The value as a string: \"0x…\" or decimal") } },
			  Json::array({ "table", "value" })),
		  decode },
		Tool{ "dd_read",
		  "Reads at an address from the world that holds the bytes (a module's file, or the "
		  "world its 'reads' names). cstring: the string from the address to its NUL, and when "
		  "the address lies inside a longer string, 'enclosing' says so with the whole string. "
		  "pointer: the 8 bytes as an address of the world the bytes are from, and where it "
		  "points. bytes: rows by module offset, the first starting at the address. u8, u16, "
		  "u32, u64: `count` values from the address. When a file and a dump hold different "
		  "bytes there, the read is refused until the world is named.",
		  schema(Json{ { "addr", text(kRef) },
			    { "as", choice("How to read", { "cstring", "pointer", "bytes", "u8", "u16", "u32", "u64" }) },
			    { "count", text("How many values (u8..u64) or bytes (bytes, default 64), as a "
					    "string: \"0x…\" or decimal") } },
			  Json::array({ "addr", "as" })),
		  read },
		Tool{ "dd_world_add",
		  "Adds modules to a world from the text of /proc/<pid>/maps: a file path or the text "
		  "itself, and 'only' the modules named by the last part of their path, or by the end "
		  "of the path when two libraries share that name. The lines of one "
		  "path are one module, with the gap between its segments and the [anon:.bss] after it. "
		  "'instance' says which process run the addresses are from: libraries mapped in the "
		  "zygote before the fork are at the same addresses in each process of it (the run's own "
		  "pointers say whether that holds for another run), the app's own "
		  "libraries differ per run. 'symbols_from' names the world that holds these libraries' "
		  "files as modules (under the same names): their symbol tables then answer for the "
		  "imported modules as their own, so that a symbol is not looked up through another "
		  "world's library of the same name.",
		  schema(Json{ { "world", text("The world these addresses are of, e.g. \"device\"") },
			    { "maps", text("A file holding the maps text, or the text itself") },
			    { "only", names("The modules to add: the last part of their path, or the end of "
					    "the path when two libraries share that name (\"/system/lib64/libz.so\")") },
			    { "instance", text("Which process run: app, pid, when, how taken") },
			    { "source", text("Where the text came from, when 'maps' is the text itself") },
			    { "symbols_from", text("The world that holds these libraries' files as modules with "
						    "a \"file\", under the same names") } },
			  Json::array({ "world", "maps", "only", "instance" })),
		  worldAdd },
		Tool{ "dd_fact_set",
		  "Stores one fact and shows it in every notation. kind \"module\": world, name, base, "
		  "source, and span or file (\"file_kind\" file, dump or raw; the span then comes from the "
		  "file; optional \"reads\", the world holding its bytes, and \"pointers\", the world "
		  "whose addresses the pointers in its bytes are). A module mapped without a file may name "
		  "\"symbols_from\", the world that holds its file as a module under the same name: that "
		  "table answers for it as its own. "
		  "A module that the world has with the "
		  "same base and span stays as it is (\"already_there\"); one it has with other numbers is "
		  "not replaced (MODULE_EXISTS) unless \"replace\" is true, and the answer then says what "
		  "it replaced. kind \"range\": name, module, start, "
		  "size, source. kind \"value\": name, value (any address or number spelling), source.",
		  schema(Json{ { "kind", choice("What is stored", { "module", "range", "value" }) },
			    { "world", text("The world of a module") },
			    { "name", text("The name of the fact") },
			    { "base", text("A module's base address in its world, as a string") },
			    { "span", text("A module's size in bytes, as a string") },
			    { "file", text("The file holding a module's bytes (E:\\\\… or /mnt/…)") },
			    { "file_kind", choice("How the file holds a module's bytes; a raw file is its whole file "
                                    "at address 0, so \"base\" is \"0x0\"",
                          { "file", "dump", "raw" }) },
			    { "reads", text("The world holding this module's bytes when this one holds none") },
			    { "pointers", text("The world whose addresses the pointers in these bytes are") },
			    { "symbols_from", text("For a module without a file: the world that holds its file "
						    "as a module under the same name") },
			    { "replace", Json{ { "type", "boolean" },
				      { "description", "True to let a module replace what the world has under that "
							"name with other numbers" } } },
			    { "module", text("The module a range is in") },
			    { "start", text("Where a range starts inside its module, as a string") },
			    { "size", text("A range's size in bytes, as a string") },
			    { "value", text(kRef) },
			    { "source", text("Where it came from, so that it can be corrected: file and "
					    "line, trace and hit, who measured it") } },
			  Json::array({ "kind", "name", "source" })),
		  factSet },
		Tool{ "dd_fact_get",
		  "One fact by name, in every notation, with its source.",
		  schema(Json{ { "name", text("The fact's name, as dd_fact_list shows it") } }, Json::array({ "name" })),
		  factGet },
		Tool{ "dd_fact_check",
		  "Checks a statement before it is written down or relied on: that expr "
		  "and value are the same number; the same place of the same module; or "
		  "an address of a world and the number a run printed for it (the "
		  "number is then looked up in that world). Returns equal true, or "
		  "MISMATCH with both in every notation and what differs. Use it for "
		  "every derived number: a base, an offset, a decimal, an entry of a table.",
		  schema(Json{ { "expr", text(kRef) },
			    { "value", text("What it is believed to be, in the same spellings") },
			    { "note", text("What the statement is about, returned with it") } },
			  Json::array({ "expr", "value" })),
		  factCheck },
		Tool{ "dd_fact_load",
		  "Loads a file of {\"modules\": […], \"ranges\": […], \"facts\": […]} in the same "
		  "form dd_fact_list shows. Modules, then ranges, then facts, each may name the ones "
		  "before it. Nothing is loaded when an entry is wrong.",
		  schema(Json{ { "path", text("The file (E:\\\\… or /mnt/…)") } }, Json::array({ "path" })),
		  factLoad },
		Tool{ "dd_fact_save",
		  "Writes everything added in this session as a file dd_fact_load reads. Does not "
		  "replace a file that exists unless overwrite is true.",
			  schema(Json{ { "path", text("The file to write (E:\\\\… or /mnt/…)") },
				    { "overwrite",
			      Json{ { "type", "boolean" },
				        { "description", "True to replace a file that is there; without it an existing file is "
				                  "refused (FILE_EXISTS)" } } } },
				  Json::array({ "path" })),
		  factSave },
		Tool{ "dd_case_list",
		  "Configured cases with their functions and preparation arguments, and the "
		  "worlds that hold a live instance already. Include host memory to see service limits and totals.",
		  schema(Json{ { "include_host_memory", Json{ { "type", "boolean" },
			    { "description", "Read service RSS and PSS once per PID, including all active ART workers. "
			                     "Does not start ART or renew any idle timeout (default false)." } } } }, Json::array()),
		  caseList },
		Tool{ "dd_case_prepare",
		  "Creates a live instance ready for dd_case_run. For installed_art, ART stays deferred. "
		  "For a deployed system, supply exactly one of apk or installation_id "
		  "from dd_installation_list. Preparation returns installation.uid. Only entry=library (default) requires "
		  "library. The other entries optionally validate a library and return installation.target=null if omitted. "
		  "Use an exact assets/libNAME.so path with entry=library or entry=attach. "
		  "entry=attach stops after Application attachment. entry=application also calls onCreate. "
		  "For cases that map modules, dd_addr, dd_calc and dd_read use the world's memory. "
		  "A world with modules or another live instance is refused (WORLD_TAKEN). "
		  "The answer includes syscall counts and initialization timing. Set history_memory_bytes "
		  "to spill excess syscall records until dd_case_destroy. The other arguments are "
		  "the case's own, listed here with the case's name behind each (dd_case_list says the same); "
		  "one the case does not take is refused "
		  "(BAD_ARGUMENT) and nothing is set up.",
		  std::move(prepare),
		  casePrepare },
		Tool{ "dd_case_run",
		  "For deployed installed_art, loads the selected SO with strict JNI checks by default. "
		  "ART starts on demand for Java and APK DEX requests, without an Application. "
		  "entry=attach checks the Application Context before onCreate. entry=application checks it after "
		  "onCreate. Both leave library loading to the APK. "
		  "Timed Application startup reports startup_elapsed_us and any received "
		  "application_checkpoints in order, with stack samples identified separately. Other cases call the live instance's entry once. Reports the outcome, how "
		  "many dispatches were recorded, whether the dispatch limit stopped it, and the return "
		  "value or the error. The prepare phase is summarized in \"preparation\"; the syscalls it made are counted in \"syscalls\" by "
		  "support, the degraded and the unsupported ones named with their counts, the "
		  "paths looked for and not found named as \"missing\", and \"clean\" says whether "
		  "all recorded calls were supported in full and nothing was missing. "
		  "Scope mcp_instance_only excludes ART worker activity. The dispatches "
		  "are kept for dd_dispatches. A second run of the "
		  "same instance is refused (ALREADY_RUN): memory was written by the first; "
		  "dd_case_destroy, then dd_case_prepare, for another run.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "include_acceptance", acceptance },
			    { "max_dispatch", text("How many dispatches this run stops after, as a "
						    "string: \"0x…\" or decimal; without it the case's own limit") } },
			  Json::array()),
		  caseRun },
		Tool{ "dd_case_overview",
		  "A small, current summary of a live instance for navigation before reading records: "
		  "dispatch count, syscall support and missing paths, hook counts, child-process states "
		  "and their trace files. Syscall summaries cover only the local MCP instance, excluding ART workers. "
		  "The next field contains focused follow-up queries. "
		  "With history_memory_bytes set, syscall_storage reports resident and file usage. "
		  "Set include_fault for the first terminal memory fault, ART input errors, shutdown status and configured event monitor, "
		  "including any reported guest signal, startup timings, Application checkpoints and Java exception type. "
		  "A deployed installed_art world includes java_history even without include_fault. "
		  "Set include_java to inspect JavaWorld and the managed backend without starting it. "
		  "Set include_memory to sample registered engines and the mapped, backing and resident byte counts. "
		  "Set include_host_memory for process-wide MCP and local ART worker memory.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "include_acceptance", acceptance },
			    { "include_fault", Json{ { "type", "boolean" },
				    { "description", "Read saved startup, fault, ART input error and shutdown details without starting or resuming execution "
				                     "(default false)." } } },
			    { "include_java", Json{ { "type", "boolean" },
				    { "description", "Report class counts, live, peak and released object mappings, native "
				                     "bindings, JNI handles, known class loaders and ART transport statistics "
				                     "for this world (default false)." } } },
			    { "include_host_memory", Json{ { "type", "boolean" },
				    { "description", "Sample Linux RSS, peak RSS and PSS in bytes for the whole MCP service "
				                     "and each active ART worker. Totals count each PID once. Does not start ART. "
				                     "Missing metrics are null (default false)." } } },
			    { "include_memory", Json{ { "type", "boolean" },
				    { "description", "Count registered engines and sample RAM backing with mincore (default false). "
				                     "Excludes child processes, engine caches and other host allocations." } } } },
			  Json::array()),
		  caseOverview },
		Tool{ "dd_dispatches",
		  "Dispatch records of a live instance that ran, from `from`, each with the "
		  "opcode, the code pointer, the registers it was called with and the stack pointer, "
		  "and what lies at the code pointer. Heap addresses differ from run to run; compare "
		  "two runs by structure (which addresses are equal, in which order they first appear), "
		  "not by number. With path, the selected records are streamed as JSONL and the response is metadata only.",
		  schema(withExportFields(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "from", text("The first record, counting from 0 (default 0), as a string: "
					    "\"0x…\" or decimal") },
			    { "count", text("How many records from `from`: omitted or 0 means all remaining; a positive value is the caller's slice, as a string: \"0x…\" or "
					    "decimal") } }),
			  Json::array()),
		  dispatches },
		Tool{ "dd_case_destroy",
		  "Lets a world's live instance go, with the modules, ranges and facts that name that "
		  "world. An address of that world is MODULE_UNKNOWN afterwards; one without a world "
		  "still holds where another world has the module.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") } },
			  Json::array()),
		  caseDestroy },
		Tool{ "dd_syscalls",
		  "Every syscall a live instance made since it was prepared, in call order, as the runtime "
		  "dispatched it: the name, the six arguments, the result, whether the dispatch was supported, "
		  "degraded or unsupported, and the call as the guest issued it (its strings and buffers read "
		  "while the caller was stopped). Filters by name, support and phase (prepare, run or call); the counts are of all. With path, "
		  "the selected records are streamed as JSONL and the response is metadata only.",
		  schema(withExportFields(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "from", text("The first record among those that pass the filters (default 0), as a string") },
			    { "count", text("How many records from `from`: omitted or 0 means all remaining; a positive value is the caller's slice, as a string") },
			    { "name", text("Only this syscall, by its name (\"ptrace\")") },
			    { "support", choice("Only the dispatches of this kind", { "supported", "degraded", "unsupported" }) },
			    { "phase", choice("Only dispatches of this phase", { "prepare", "run", "call" }) } }),
			  Json::array()),
		  syscalls },
		Tool{ "dd_hook_add",
		  "Records the registers whenever the live instance reaches an address: x0..x8, sp and lr at "
		  "every hit when `count` is omitted or 0, or the first `count` hits when positive, for dd_hook_records. Add it before dd_case_run. "
		  "With \"stop\": true and a positive count the run stops at that hit and the memory can be read there; "
		  "after a stop the instance takes no more calls (dd_call says so). An address in a page the "
		  "guest cannot execute is refused (NOT_EXECUTABLE): nothing would reach it.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "addr", text("Where to hook, a place of the live instance: @emu:libdemo_64.so+0x…") },
			    { "count", text("How many hits to keep: omitted or 0 means every hit; a positive value is the caller's limit and is required with stop, as a string") },
			    { "stop", Json{ { "type", "boolean" }, { "description", "True: the run stops at the count-th hit; count must be positive" } } } },
			  Json::array({ "addr" })),
		  hookAdd },
		Tool{ "dd_hook_records",
		  "The hooks of a live instance; with \"id\", that hook's records from `from`: the registers at "
		  "each hit, and where each value lies in the instance (module+offset; null for its heap, its "
		  "stack or a plain number). With id and path, the selected records are streamed as JSONL and the response "
		  "is metadata only; path requires id.",
		  schema(withExportFields(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "id", text("A hook's id as dd_hook_add gave it") },
			    { "from", text("The first record (default 0), as a string") },
			    { "count", text("How many records from `from`: omitted or 0 means all remaining; a positive value is the caller's slice, as a string") } }),
			  Json::array()),
		  hookRecords },
		Tool{ "dd_hook_remove",
		  "Removes a hook of a live instance: it records nothing from here on, and what it recorded goes "
		  "with it (its id is HOOK_UNKNOWN afterwards). The guest's code is not touched: a hook watches "
		  "where the guest arrives, it changes nothing there.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "id", text("The hook's id as dd_hook_add gave it") } },
			  Json::array({ "id" })),
		  hookRemove },
		Tool{ "dd_write",
		  "Writes bytes into the live instance's memory, into pages the guest could write or execute. "
		  "\"expect\" says what must be there now: it is read first and must be as said, or nothing is "
		  "written (MISMATCH). Every write is kept (dd_writes), so what the guest did and what the "
		  "caller did stay apart. For u8..u64 the values are arrays of strings, written little endian; "
		  "for \"bytes\" they are hex bytes as dd_read prints a row (\"de ad be ef\").",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "addr", text("Where to write, a place of the live instance: @emu:…") },
			    { "as", choice("How the values are written", byteWays()) },
			    { "expect", textList("What must be there now: for u8..u64 the values as strings "
						 "(\"0x…\" or decimal), written little endian; for bytes the hex bytes "
						 "as dd_read prints a row (\"de ad be ef\"), one string in the list or "
						 "several rows") },
			    { "values", textList("The values to write, in the form of 'expect'") },
			    { "note", text("What this write is for, kept with it") } },
			  Json::array({ "addr", "as", "expect", "values" })),
		  write },
		Tool{ "dd_writes",
		  "Every write the caller made into the live instance, oldest first: what was there and what "
		  "is there now, and where.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") } },
			  Json::array()),
		  writes },
		Tool{ "dd_call",
		  "Calls a function of the live instance with x0..x7, once the case's own run is behind it "
		  "(NOT_RUN before: a call first would change what that run sees). Returns the outcome, how "
		  "many dispatches the call added (they follow the run's own in dd_dispatches) and which "
		  "syscalls it made, counted by support with the degraded and the unsupported ones "
		  "named, as dd_case_run says of a run; \"clean\" says whether all were supported in full. "
		  "An instance whose last guest call stopped (the dispatch limit, a hook's "
		  "\"stop\") or faulted takes no more calls: INSTANCE_STOPPED, with how it ended; its memory "
		  "is still there to read. \"args\" are numbers or places of the instance (@emu:…). \"expect\" is "
		  "a list of {addr, as, values} that must hold now, or the call is not made (MISMATCH). "
		  "\"max_dispatch\" stops the call after that many dispatches.",
		  schema(Json{ { "world", text("The world of a live instance (default \"emu\")") },
			    { "entry", text("The function to call, a place of the live instance: @emu:…") },
			    { "args", names("x0..x7, up to 8 values: numbers or places of the instance (@emu:…)") },
			    { "expect", Json{ { "type", "array" },
				      { "items", Json{ { "type", "object" },
					      { "properties", Json{ { "addr", text("Where, a place of the live instance: @emu:…") },
						      { "as", choice("How the values are read", byteWays()) },
						      { "values", textList("What must be there, as dd_write takes its 'values'") } } },
					      { "required", Json::array({ "addr", "as", "values" }) } } },
				      { "description", "Places that must be as said before the call: [{addr, as, values}]" } } },
			    { "max_dispatch", text("How many dispatches this call may add, as a string") } },
			  Json::array({ "entry" })),
		  call },
	};
	if (!deployedAndroidEnvironment().empty())
	{
		table.push_back(Tool{ "dd_java_history",
			"Read recorded calls (phase=dex has method arguments and exit values), VM events (class preparation, "
			"exceptions, DEX opens and native loads), or tab-separated ART methods and runtime operations. "
			"Calls source.pairing separates service, dex and jni entries and exits. A Binder reply alone cannot establish client success. "
			"Join enclosing_open_id to a VM open_id on the same thread. VM source lists unmatched loads "
			"and optional parent_dex_pc in DEX code units. Use before destroy. No guest execution. "
			"Use next_offset for newer rows or previous_before for older rows. Null means no further rows "
			"in that direction. Rows stay in file order. A tail page reports trailing_bytes for an incomplete final row.",
			schema(Json{ { "world", text("The installed_art world (default emu)") },
				{ "stream", text("calls (default), methods, runtime or vm") },
				{ "offset", text("Byte cursor from next_offset, as a string (default 0)") },
				{ "before", text("'end' for the tail or previous_before as a decimal byte cursor. Excludes the cursor row. Omit offset.") },
				{ "count", text("Maximum rows, 1..256 as a string (default 64)") } }, Json::array()),
			javaHistory });
		table.push_back(Tool{ "dd_installation_list",
			"List saved Android installations, UIDs and ARM64 libraries without starting ART. "
			"Metadata only. A null UID is assigned at the next successful prepare. Pass next_after as "
			"after_id for another page. Invalid records are reported separately.",
			schema(Json{ { "after_id", text("Exclusive lowercase SHA-256 cursor from next_after") } }, Json::array()),
			[](AddressBook &, const Json &args) { return listInstallations(deployedAndroidEnvironment(), args); } });
	}
	if (hasInstalledArtCase())
	{
		table.push_back(Tool{ "dd_application_context",
			"Requires the attach or application entry. Verify the live Context and ApplicationInfo against the process UID and "
			"deployment. Returns package_name, uid, source_dir, public_source_dir, data_dir, "
			"is_device_protected_storage, credential_protected_data_dir, device_protected_data_dir, "
			"native_library_dir, same_context and lookup_us. "
			"With permission, also returns permission_check {name, granted} from Context.checkSelfPermission. "
			"With provider_authority, also returns provider_info {package_name, name, authority} "
			"or null for no match. This lookup does not start a provider.",
			schema(Json{ { "world", text("The installed_art world (default emu)") },
				{ "permission", text("Optional Android permission name, up to 1024 UTF-8 bytes, "
					"without ASCII spaces or control characters") },
				{ "provider_authority", text("Optional single bare provider authority, up to 1024 UTF-8 bytes, "
					"without ASCII spaces, controls or ;@:/?#") } }, Json::array()),
			applicationContext });
	}
	return table;
}

namespace
{

// What a field must be, as its schema says, for a refusal that says so.
std::string mustBe(const Json &property)
{
	const auto choices = property.find("enum");
	if (choices != property.end())
	{
		std::string listed;
		for (const Json &choice : *choices)
		{
			listed += listed.empty() ? "" : ", ";
			listed += choice.get<std::string>();
		}
		return "one of: " + listed;
	}
	const std::string type = property.at("type").get<std::string>();
	if (type == "array")
	{
		return property.at("items").at("type") == "object" ? "a list of objects" : "a list of non-empty strings";
	}
	return type == "boolean" ? "true or false" : "a non-empty string";
}

// A value refused for being something else than its schema says. `where` names
// the place ("field 'world'", "item 2 of 'expect'"); the detail keeps the top
// level field, the index when there is one, and what was given.
ToolError givenWrongly(const std::string &where, const std::string &must, const Json &given, bool asText,
    Json detail)
{
	detail["given"] = given;
	std::string message = where + " must be " + must + "; it was given as " + givenAs(given);
	if (asText && given.is_number())
	{
		message += " (write it as text: \"0x10\" or \"16\")";
	}
	return fail(Code::BadArgument, std::move(message), std::move(detail));
}

// Whether `value` is what the schema of a field says, for all a schema can
// say: a non-empty string, one of an enum, a boolean, or a list of strings or
// of objects each checked against its own properties. What a string means (a
// number, an address, an expression) is the handler's to judge.
std::optional<ToolError> checkValue(const Json &property, const Json &value, const std::string &where, Json detail)
{
	const std::string type = property.at("type").get<std::string>();
	if (type == "array")
	{
		if (!value.is_array())
		{
			return givenWrongly(where, mustBe(property), value, false, std::move(detail));
		}
		const Json &items = property.at("items");
		size_t index = 0;
		for (const Json &element : value)
		{
			detail["index"] = index;
			std::optional<ToolError> wrong =
			    checkValue(items, element, "item " + std::to_string(index) + " of " + where, detail);
			if (wrong.has_value())
			{
				return wrong;
			}
			++index;
		}
		return std::nullopt;
	}
	if (type == "object")
	{
		if (!value.is_object())
		{
			return givenWrongly(where, "an object", value, false, std::move(detail));
		}
		for (const Json &name : property.at("required"))
		{
			if (!value.contains(name.get<std::string>()))
			{
				return fail(Code::BadArgument, where + " lacks '" + name.get<std::string>() + "', which is required",
				    std::move(detail));
			}
		}
		for (const auto &sub : property.at("properties").items())
		{
			const auto given = value.find(sub.key());
			if (given != value.end())
			{
				std::optional<ToolError> wrong =
				    checkValue(sub.value(), *given, "field '" + sub.key() + "' of " + where, detail);
				if (wrong.has_value())
				{
					return wrong;
				}
			}
		}
		return std::nullopt;
	}
	const auto choices = property.find("enum");
	if (choices != property.end())
	{
		if (value.is_string() && std::find(choices->begin(), choices->end(), value) != choices->end())
		{
			return std::nullopt;
		}
		return givenWrongly(where, mustBe(property), value, true, std::move(detail));
	}
	if (type == "boolean")
	{
		if (value.is_boolean())
		{
			return std::nullopt;
		}
		return givenWrongly(where, mustBe(property), value, false, std::move(detail));
	}
	if (value.is_string() && !value.get<std::string>().empty())
	{
		return std::nullopt;
	}
	return givenWrongly(where, mustBe(property), value, true, std::move(detail));
}

std::optional<ToolError> checkAdmission(const ServiceLimits &limits, const std::string &world,
	const char *phase, uint64_t reserve)
{
	Json sample = serviceMemory(false);
	const auto &rss = sample.at("total_rss_bytes");
	const bool missing = rss.is_null();
	if (!missing)
	{
		const uint64_t used = rss.get<uint64_t>();
		if (used <= limits.max_host_rss_bytes && reserve <= limits.max_host_rss_bytes - used)
		{
			return std::nullopt;
		}
	}
	Json detail{ { "world", world }, { "phase", phase }, { "reserve_bytes", reserve },
		{ "max_host_rss_bytes", limits.max_host_rss_bytes }, { "host_memory", std::move(sample) } };
	if (missing) return fail(Code::HostMemoryUnavailable, "cannot measure service RSS", std::move(detail));
	return fail(Code::HostMemoryLimit, "service RSS budget exceeded", std::move(detail));
}

} // namespace

Outcome<Json> runTool(const Tool &tool, AddressBook &book, const Json &arguments,
	const ServiceLimits &limits)
{
	const Json &properties = tool.inputSchema.at("properties");
	const Json &required = tool.inputSchema.at("required");
	// Every schema here says additionalProperties false. A field outside the
	// properties is one the handler does not read: the caller meant something
	// by it, and the tool would answer as if it had not been given.
	for (const auto &field : arguments.items())
	{
		if (!properties.contains(field.key()))
		{
			return fail(Code::BadArgument,
				tool.name + " takes no '" + field.key() + "'; it takes: " + keyList(properties),
				Json{ { "tool", tool.name }, { "field", field.key() }, { "takes", keyNames(properties) } });
		}
	}
	// What a tool says it takes is what it takes: each field is checked against
	// the schema the tool was listed with, before the handler runs. A type
	// error is thus always BAD_ARGUMENT, whichever state the handler would
	// have looked at first, and a field given as the wrong kind, as null or as
	// an empty string is never taken for one that was not given.
	for (const auto &property : properties.items())
	{
		const std::string name = property.key();
		const auto given = arguments.find(name);
		if (given == arguments.end())
		{
			if (std::find(required.begin(), required.end(), Json(name)) != required.end())
			{
				return fail(Code::BadArgument, "field '" + name + "' is required and must be " + mustBe(property.value()));
			}
			continue;
		}
		std::optional<ToolError> wrong = checkValue(property.value(), *given, "field '" + name + "'", Json{ { "field", name } });
		if (wrong.has_value())
		{
			return std::move(wrong).value();
		}
	}
	const bool prepare = tool.run == casePrepare;
	const bool execute = tool.run == caseRun || tool.run == call;
	const bool budgeted = limits.max_host_rss_bytes && (prepare || execute);
	if (budgeted)
	{
		const auto world = liveWorld(arguments);
		auto *session = live().find(world);
		// Preserve WORLD_TAKEN and NO_INSTANCE without probing unrelated workers.
		if ((prepare && !session && !book.modulesIn(world)) || (execute && session))
		{
			uint64_t reserve = 0;
			if (execute && limits.art_reserve_bytes && session->instance())
			{
				const auto art = session->instance()->javaUsage().art;
				if (art && art->state == "deferred") reserve = limits.art_reserve_bytes;
			}
			if (auto error = checkAdmission(limits, world, prepare ? "before_prepare" : "before_run", reserve))
			{
				return std::move(*error);
			}
		}
	}

	auto outcome = tool.run(book, arguments);
	if (!outcome.ok()) return outcome;
	// Only an unpublished preparation can be rolled back. Never discard an
	// existing world's state or imply that a completed guest call did not run.
	if (budgeted && prepare)
	{
		const auto world = liveWorld(arguments);
		if (auto error = checkAdmission(limits, world, "after_prepare", 0))
		{
			error->detail["rolled_back"] = destroyWorld(book, world).has_value();
			return std::move(*error);
		}
	}
	if ((tool.run == caseList || tool.run == caseOverview) && givenFlag(arguments, "include_host_memory", false))
	{
		Json result = std::move(outcome).value();
		if (tool.run == caseList) result["host_memory"] = serviceMemory(true);
		result["host_memory"]["limits"] = Json{ { "max_host_rss_bytes", limits.max_host_rss_bytes },
			{ "art_reserve_bytes", limits.art_reserve_bytes }, { "idle_timeout_ms", limits.idle_timeout_ms } };
		return result;
	}
	return outcome;
}

} // namespace duckemu::mcp
