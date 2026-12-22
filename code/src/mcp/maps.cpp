// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/maps.hpp"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <utility>

#include "mcp/arguments.hpp"
#include "mcp/format.hpp"

namespace duckemu::mcp
{
namespace
{

struct Mapping
{
	uint64_t start = 0;
	uint64_t end = 0;
	std::string perms;
	std::string path;   // empty for an anonymous mapping
	size_t line = 0;    // 1-based
};

// The lines of one mapping of one path.
struct Group
{
	std::string path;
	std::string name;
	uint64_t start = 0;
	uint64_t end = 0;
	uint64_t file_end = 0;   // where the file-backed lines end
	uint64_t bss_bytes = 0;  // what "[anon:.bss]" lines added
	size_t first_line = 0;
	size_t last_line = 0;
	size_t lines = 0;
};

// A hex number the way /proc prints it: digits only, no "0x".
std::optional<uint64_t> bareHex(const std::string &text)
{
	if (text.empty())
	{
		return std::nullopt;
	}
	uint64_t value = 0;
	for (const char ch : text)
	{
		const auto byte = static_cast<unsigned char>(ch);
		uint8_t digit = 0;
		if (byte >= '0' && byte <= '9')
		{
			digit = static_cast<uint8_t>(byte - '0');
		}
		else if (byte >= 'a' && byte <= 'f')
		{
			digit = static_cast<uint8_t>(byte - 'a' + 10);
		}
		else if (byte >= 'A' && byte <= 'F')
		{
			digit = static_cast<uint8_t>(byte - 'A' + 10);
		}
		else
		{
			return std::nullopt;
		}
		if (value > (UINT64_MAX - digit) / 16)
		{
			return std::nullopt;
		}
		value = value * 16 + digit;
	}
	return value;
}

// "7516275000-7516520000 r--p 00000000 fd:05 1234   /system/lib64/libc.so"
// A line that is not a maps line is repeated escaped: the bytes of a file
// are not necessarily UTF-8, and an answer is JSON.
Outcome<Mapping> parseMapping(const std::string &text, size_t line, const std::string &origin)
{
	std::istringstream in(text);
	std::string range;
	std::string perms;
	std::string offset;
	std::string device;
	std::string inode;
	if (!(in >> range >> perms >> offset >> device >> inode))
	{
		return fail(Code::BadMaps, origin + ":" + std::to_string(line) + " is not a maps line: " + printable(text),
			Json{ { "line", line }, { "text", printable(text) } });
	}
	Mapping mapping;
	mapping.line = line;
	const size_t dash = range.find('-');
	const auto start = dash == std::string::npos ? std::nullopt : bareHex(range.substr(0, dash));
	const auto end = dash == std::string::npos ? std::nullopt : bareHex(range.substr(dash + 1));
	if (!start.has_value() || !end.has_value() || end.value() <= start.value())
	{
		return fail(Code::BadMaps, origin + ":" + std::to_string(line) + " has no address range: " + printable(text),
			Json{ { "line", line }, { "text", printable(text) } });
	}
	mapping.start = start.value();
	mapping.end = end.value();
	mapping.perms = perms;
	// The path is the rest of the line; the kernel pads the fields, and a
	// path may hold spaces itself.
	std::string rest;
	std::getline(in, rest);
	const size_t first = rest.find_first_not_of(" \t\r");
	if (first != std::string::npos)
	{
		mapping.path = rest.substr(first, rest.find_last_not_of(" \t\r") - first + 1);
	}
	return mapping;
}

std::string baseName(const std::string &path)
{
	const size_t slash = path.rfind('/');
	return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string trimEnd(std::string line)
{
	while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
	{
		line.pop_back();
	}
	return line;
}

// Whether one of 'only' names that path: by the last part of the path, or
// by the end of the path, when two libraries share that part
// (/apex/com.android.vndk.v31/lib64/libz.so and /system/lib64/libz.so).
bool selects(const std::set<std::string> &only, const std::string &path, const std::string &name)
{
	if (only.count(name) != 0)
	{
		return true;
	}
	for (const std::string &entry : only)
	{
		if (entry.front() == '/' && path.size() >= entry.size() &&
		    path.compare(path.size() - entry.size(), entry.size(), entry) == 0)
		{
			return true;
		}
	}
	return false;
}

// A maps text from a file, or the field itself when no file has that name.
Outcome<std::string> readText(const std::string &maps, const Json &fields, std::string &origin)
{
	if (maps.find('\n') != std::string::npos)
	{
		const Outcome<std::string> source = requireText(fields, "source");
		if (!source.ok())
		{
			return source.error();
		}
		origin = source.value();
		return maps;
	}
	std::ifstream in(hostPath(maps), std::ios::binary);
	if (in.is_open())
	{
		in.close();
		origin = baseName(maps);
		const auto contents = readFile(hostPath(maps));
		if (!contents.has_value())
		{
			// It opened a moment ago: a read that fails now is reported as
			// the file that is not there.
			return fail(Code::FileUnreadable, "cannot read " + maps, Json{ { "maps", maps } });
		}
		return std::string(contents->begin(), contents->end());
	}
	std::istringstream probe(maps);
	std::string range;
	std::string perms;
	const bool one_line = probe >> range >> perms && bareHex(range.substr(0, 1)).has_value() &&
		range.find('-') != std::string::npos && perms.size() == 4 &&
		perms.find_first_not_of("-rwxps") == std::string::npos;
	if (one_line)
	{
		const Outcome<std::string> source = requireText(fields, "source");
		if (!source.ok())
		{
			return source.error();
		}
		origin = source.value();
		return maps;
	}
	return fail(Code::FileUnreadable, "cannot open " + maps, Json{ { "maps", maps } });
}

} // namespace

Outcome<Json> importMaps(AddressBook &book, const Json &fields)
{
	const Outcome<std::string> world = requireText(fields, "world");
	if (!world.ok())
	{
		return world.error();
	}
	const Outcome<std::string> maps = requireText(fields, "maps");
	if (!maps.ok())
	{
		return maps.error();
	}
	const Outcome<std::string> instance = requireText(fields, "instance");
	if (!instance.ok())
	{
		return instance.error();
	}
	std::set<std::string> only;
	const auto wanted = fields.find("only");
	if (wanted == fields.end() || !wanted->is_array() || wanted->empty())
	{
		return fail(Code::BadArgument,
			"field 'only' is required and must be the list of modules to add, by the last "
			"part of their path or, when two libraries share that part, by the end of the "
			"path (\"/system/lib64/libz.so\"): a maps holds hundreds of modules, and the "
			"addresses of the app's own libraries differ between runs",
			Json{ { "only", wanted == fields.end() ? Json() : *wanted } });
	}
	for (const Json &name : *wanted)
	{
		if (!name.is_string() || name.get<std::string>().empty())
		{
			return fail(Code::BadArgument, "field 'only' must hold non-empty strings", Json{ { "only", *wanted } });
		}
		only.insert(name.get<std::string>());
	}
	std::string origin;
	Outcome<std::string> text = readText(maps.value(), fields, origin);
	if (!text.ok())
	{
		return text.error();
	}

	std::vector<Group> groups;
	// For each path, the groups of its mappings in order.
	std::map<std::string, std::vector<size_t> > by_path;
	std::set<std::string> names;
	// The group the previous line belongs to, or -1: an "[anon:.bss]" line
	// that starts where it ends extends it.
	std::ptrdiff_t previous = -1;
	// PROT_NONE lines with no owner since the last other line: the gap the
	// linker leaves between a library's segments.
	size_t gaps = 0;
	size_t other_lines = 0;
	std::istringstream lines(text.value());
	std::string raw;
	size_t number = 0;
	while (std::getline(lines, raw))
	{
		++number;
		const std::string line = trimEnd(raw);
		if (line.find_first_not_of(" \t") == std::string::npos)
		{
			continue;
		}
		Outcome<Mapping> parsed = parseMapping(line, number, origin);
		if (!parsed.ok())
		{
			return parsed.error();
		}
		const Mapping &mapping = parsed.value();
		const bool named = !mapping.path.empty() && mapping.path.front() != '[';
		if (named)
		{
			const size_t separated = gaps;
			gaps = 0;
			const std::string name = baseName(mapping.path);
			names.insert(name);
			if (!selects(only, mapping.path, name))
			{
				previous = -1;
				++other_lines;
				continue;
			}
			// The same path again, with other mappings in between, is a
			// second mapping of that file and not the same module; the lines
			// after a gap belong to the mapping they follow.
			std::vector<size_t> &of_path = by_path[mapping.path];
			size_t index = of_path.size();
			for (size_t i = of_path.size(); i-- > 0;)
			{
				if (mapping.start <= groups[of_path[i]].end ||
				    (separated > 0 && i + 1 == of_path.size()))
				{
					index = i;
					break;
				}
			}
			if (index < of_path.size())
			{
				previous = static_cast<std::ptrdiff_t>(of_path[index]);
				// Where the file-backed lines end: the ".bss" after them is not the file.
				groups[of_path[index]].file_end = mapping.end;
			}
			else
			{
				Group group;
				group.path = mapping.path;
				group.name = name;
				group.start = mapping.start;
				group.end = mapping.end;
				group.file_end = mapping.end;
				group.first_line = mapping.line;
				group.last_line = mapping.line;
				group.lines = 1;
				previous = static_cast<std::ptrdiff_t>(groups.size());
				of_path.push_back(groups.size());
				groups.push_back(std::move(group));
				continue;
			}
		}
		else
		{
			const bool gap = mapping.path.empty() && mapping.perms == "---p";
			if (mapping.path != "[anon:.bss]" || previous < 0 ||
			    mapping.start != groups[static_cast<size_t>(previous)].end)
			{
				previous = -1;
				++other_lines;
				gaps = gap ? gaps + 1 : 0;
				continue;
			}
			groups[static_cast<size_t>(previous)].bss_bytes += mapping.end - mapping.start;
		}
		Group &group = groups[static_cast<size_t>(previous)];
		group.start = std::min(group.start, mapping.start);
		group.end = std::max(group.end, mapping.end);
		group.last_line = mapping.line;
		++group.lines;
	}

	// Every entry of 'only' must be one module here, or nothing is added.
	Json missing = Json::array();
	Json clashes = Json::array();
	std::vector<const Group *> chosen;
	for (const std::string &entry : only)
	{
		const bool is_path = entry.front() == '/';
		const std::string name = is_path ? baseName(entry) : entry;
		std::vector<const Group *> matches;
		Json similar = Json::array();
		for (const Group &group : groups)
		{
			// By the last part of the path, or by the end of it.
			if (group.name == entry ||
			    (is_path && group.path.size() >= entry.size() &&
			     group.path.compare(group.path.size() - entry.size(), entry.size(), entry) == 0))
			{
				matches.push_back(&group);
			}
		}
		for (const std::string &candidate : names)
		{
			if (candidate.find(name) != std::string::npos && similar.size() < 12)
			{
				similar.push_back(candidate);
			}
		}
		if (matches.empty())
		{
			missing.push_back(Json{ { "name", entry }, { "similar", similar } });
			continue;
		}
		if (matches.size() > 1)
		{
			Json paths = Json::array();
			// What to write in 'only' for each of them.
			Json spellings = Json::array();
			for (const Group *group : matches)
			{
				paths.push_back(Json{ { "path", group->path }, { "base", hexOf(group->start) } });
				spellings.push_back(group->path);
			}
			clashes.push_back(Json{ { "name", entry }, { "paths", paths }, { "only", std::move(spellings) } });
			continue;
		}
		chosen.push_back(matches.front());
	}
	if (!missing.empty() || !clashes.empty())
	{
		return fail(Code::NotInMaps, "not every entry of 'only' is one module of these maps; nothing was added",
			Json{ { "missing", missing },
				{ "ambiguous", clashes },
				{ "hint", "a name that two libraries have is named in 'only' by its path, as "
					  "listed under \"only\"; which of them the process used is read from its own "
					  "pointers: dd_calc bias(pointer, name!symbol), with a symbol that is no IFUNC, "
					  "gives the base, and the base names the path" } });
	}

	// Nothing is added unless each module can be: one that the world has
	// already, with other numbers, stops the whole import (the addresses of
	// another run are another world's).
	Json taken = Json::array();
	for (const Group *group : chosen)
	{
		const std::optional<Json> there = book.moduleIn(world.value(), group->name);
		if (there.has_value() &&
		    (parseUnsigned(there->at("base").get<std::string>()) != group->start ||
		     parseUnsigned(there->at("span").get<std::string>()) != group->end - group->start))
		{
			taken.push_back(Json{ { "name", group->name }, { "there", *there } });
		}
	}
	if (!taken.empty())
	{
		return fail(Code::ModuleExists,
			"a module of 'only' is in that world already, with other numbers; nothing was added: "
			"the addresses of another run are another world (\"world\")",
			Json{ { "world", world.value() }, { "taken", taken } });
	}
	// "symbols_from": the libraries of 'only' are the files that world holds
	// as modules, so its tables are theirs. Each must be there, or nothing is
	// added: without its table a module would be shown through whatever other
	// world has a library of that name, which may be another library.
	const Outcome<std::optional<std::string>> symbols_from_given = optionalText(fields, "symbols_from");
	if (!symbols_from_given.ok())
	{
		return symbols_from_given.error();
	}
	const std::optional<std::string> symbols_from = symbols_from_given.value();
	if (symbols_from.has_value())
	{
		Json without = Json::array();
		for (const Group *group : chosen)
		{
			if (!book.hasTable(symbols_from.value(), group->name))
			{
				without.push_back(group->name);
			}
		}
		if (!without.empty())
		{
			return fail(Code::TableUnknown,
				"world '" + symbols_from.value() + "' holds no symbol table for every module of 'only'; "
				"nothing was added",
				Json{ { "world", symbols_from.value() }, { "without", std::move(without) },
					{ "hint", "'symbols_from' names the world that holds these libraries' files as modules "
						  "with a 'file', under the same names: give those first" } });
		}
	}

	Json added = Json::array();
	for (const Group *group : chosen)
	{
		const std::string where = origin + ":" + std::to_string(group->first_line) +
			(group->last_line == group->first_line ?
					std::string() :
					"-" + std::to_string(group->last_line));
		Json module_fields = Json{ { "world", world.value() },
			{ "name", group->name },
			{ "base", hexOf(group->start) },
			{ "span", hexOf(group->end - group->start) },
			{ "source",
				where + " (" + std::to_string(group->lines) + (group->lines == 1 ? " line; instance " : " lines; instance ") +
					instance.value() + ")" } };
		if (symbols_from.has_value())
		{
			module_fields["symbols_from"] = symbols_from.value();
		}
		Outcome<Json> result = book.addModule(module_fields);
		if (!result.ok())
		{
			return result.error();
		}
		Json entry = result.value();
		entry["path"] = group->path;
		entry["file_bytes"] = hexOf(group->file_end - group->start);
		entry["bss_bytes"] = hexOf(group->bss_bytes);
		entry["lines"] = group->lines;
		added.push_back(std::move(entry));
	}
	return Json{ { "world", world.value() },
		{ "instance", instance.value() },
		{ "maps", origin },
		{ "modules", std::move(added) },
		{ "other_lines", other_lines },
		{ "warning",
			"these are the addresses of one process run. Libraries the linker mapped before the app "
			"was forked keep them in every process of that zygote; the app's own libraries are mapped "
			"after the fork and differ per run, so their base in another run comes from that run's "
			"evidence: dd_calc bias(pointer, lib!symbol)" } };
}

} // namespace duckemu::mcp
