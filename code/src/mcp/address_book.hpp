// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>

namespace duckemu::mcp
{

// Where the bytes of one world come from.
class ByteSource
{
    public:
	virtual ~ByteSource() = default;
	// The bytes at `address`, fewer than `size` where the source ends.
	[[nodiscard]] virtual std::vector<uint8_t> read(uint64_t address, size_t size) const = 0;
	// What these bytes are and when they were taken, for the reader.
	[[nodiscard]] virtual std::string describe() const = 0;
};

using Json = nlohmann::json;

// A tool failure. The code is stable so a caller can branch on it; the detail
// carries what the caller needs to see instead of a guess (the candidates,
// the modules that were searched).
struct ToolError
{
	std::string code;
	std::string message;
	Json detail = Json::object();
};

template <typename T>
class Outcome
{
    public:
	Outcome(T value)
		: storage_(std::move(value))
	{
	}
	Outcome(ToolError error)
		: storage_(std::move(error))
	{
	}
	[[nodiscard]] bool ok() const
	{
		return std::holds_alternative<T>(storage_);
	}
	[[nodiscard]] const T &value() const &
		{
			return std::get<T>(storage_);
		}
		// The value, taken out of an outcome that is not used again.
		[[nodiscard]] T &&value() &&
		{
			return std::get<T>(std::move(storage_));
		}
		[[nodiscard]] const ToolError &error() const
		{
			return std::get<ToolError>(storage_);
		}

    private:
	std::variant<T, ToolError> storage_;
};

// A number, or an address. An address is module-relative: `number` is the
// offset inside `module`. An empty `world` means "that place in every world
// which has the module", so a fact outlives a rebase and a caller that types
// `libdemo_64.so+0x165e8` gets the device, emulated and file spellings at once.
struct Value
{
	uint64_t number = 0;
	bool is_address = false;
	std::string world;
	std::string module;
};

struct Module
{
	std::string world;
	std::string name;
	uint64_t base = 0;
	uint64_t span = 0;
	// Where the fact came from; shown with every use.
	std::string source;
	// The world holding this module's bytes when this one holds none: the
	// device's memory as dumped, say.
	std::string reads;
	// The world whose addresses the pointers in these bytes are. A dump of
	// device memory holds device pointers although it is read in the image
	// world. Empty: the module's own world.
	std::string pointers;
	// The file behind `bytes` as it was given ("E:\\a\\b.so"): written back
	// the same way, so a saved facts file keeps the caller's paths.
	std::string file;
	std::shared_ptr<ByteSource> bytes;
	// Defined symbols by name: (value, size).
	std::map<std::string, std::pair<uint64_t, uint64_t> > symbols;
	// The IFUNC symbols among them: their value is the resolver's address.
	std::set<std::string> ifuncs;
	// Not empty when this module has no table of its own but is the file
	// another world holds under the same name (a library pulled from the
	// device, mapped at the addresses of a maps): that world's table answers
	// for this module, looked up whenever it is asked for, so that it follows
	// a table that is replaced.
	std::string symbols_from;
	// A running instance's memory: nothing of it is written to a facts file,
	// it goes with the instance.
	bool live = false;
};

struct Range
{
	std::string name;
	// Empty world: the range holds in every world that has the module.
	std::string world;
	std::string module;
	uint64_t start = 0;
	uint64_t size = 0;
	std::string source;
};

struct Fact
{
	std::string name;
	Value value;
	std::string source;
	// The world a fact belongs to when it is a live instance's: it goes with
	// that world (AddressBook::removeWorld), value or number alike.
	std::string world;
};

// The worlds, their modules, labelled ranges and named facts, and the reader
// that turns any accepted spelling of an address into all the others.
//
// Spelling accepted wherever an address is wanted:
//   0x165e8                        a number
//   libdemo_64.so+0x165e8          the offset inside a module, in every world
//   libdemo_64.so!fork             a defined symbol of the module's file
//   @device:0x7f12345678           an absolute address of one world
//   @device:libdemo_64.so+0x165e8
//   $bridge, $blob_A+0x10          a named fact, plus or minus
// and arithmetic over those: + - * / % << >> & | ^ ~ ( ) and
//   index(base, i, size)           the i-th entry of a table that starts at base
//   bias(pointer, lib!symbol)      the base a module has when `pointer` is that symbol
// A name and a number with no space between them ("libdemo_64.so+0x165e8")
// are one address; with spaces ("libdemo_64.so + 0x165e8") it is arithmetic
// like any other and goes left to right.
// A module is named exactly as it was registered ("libdemo_64.so"); there is no
// shorter spelling of a name.
// Without a world, a module's place is the same offset in every world that
// has the module. That holds while those modules are one library. When their
// symbol tables disagree (the device's libc and a ROM's libc are two files)
// a place without a world is refused (AMBIGUOUS_MODULE) until the world is
// named, and no address of one is given for a place of the other.
class AddressBook
{
    public:
	// A module and the bytes that serve it.
	using Source = std::pair<const Module *, std::shared_ptr<ByteSource> >;

	// --- facts. Every one names where it came from; one without a source
	// is refused, because a fact that cannot be traced cannot be corrected.

	// {"world","name","base","span"?, "source", "file"?, "file_kind"?, "reads"?, "pointers"?,
	//  "symbols_from"?, "replace"?}
	// A module with a "file" gets its bytes from the file's PT_LOAD segments
	// and its span from them when "span" is not given. "file_kind" is "file",
	// "dump" or "raw" and only says what the bytes are. "symbols_from" names
	// the world that holds this module's file under the same name: that
	// module's symbol table is this module's own (TABLE_UNKNOWN when the world
	// has no such table; nothing is added).
	// One module of a name in a world. One that is there with the same base
	// and span stays as it is and the answer says "already_there": a second
	// import of the same maps changes nothing. One that is there with other
	// numbers is not replaced behind the caller's back (MODULE_EXISTS): the
	// addresses of another run are another world's. With "replace": true they
	// are, and the answer says what it replaced ("replaced").
	Outcome<Json> addModule(const Json &fields);
	// The module `name` of world `world` as {base, span, source}, when the
	// world has it.
	[[nodiscard]] std::optional<Json> moduleIn(const std::string &world, const std::string &name) const;
	// Whether world `table` holds a symbol table for a module named `name`.
	[[nodiscard]] bool hasTable(const std::string &table, const std::string &name) const;
	// {"name","module","start","size","source","world"?}
	Outcome<Json> addRange(const Json &fields);
	// {"name","value","source","world"?}: value in any spelling above. "world"
	// says the fact is a live instance's, so that it goes with that instance.
	Outcome<Json> setFact(const Json &fields);
	// A file holding {"modules":[…],"ranges":[…],"facts":[…]}.
	Outcome<Json> loadFile(const std::string &path);
	// A module whose bytes are already in memory: a live instance, a test.
	// `symbols` are its defined symbols by name: (value, size); `ifuncs` the
	// IFUNCs among them. `pointers` and `reads` are as for a module loaded
	// from a facts file.
	void addInMemoryModule(const std::string &world, const std::string &name, uint64_t base,
		uint64_t span, const std::string &source, std::shared_ptr<ByteSource> bytes,
		std::map<std::string, std::pair<uint64_t, uint64_t> > symbols = {},
		std::string pointers = "", std::string reads = "", std::set<std::string> ifuncs = {});
	// A module whose bytes are a running instance's memory. One module of a
	// name in a world: a world holds one live instance, and one that is there
	// already is not replaced (MODULE_EXISTS; nothing is added).
	Outcome<Json> addLiveModule(const std::string &world, const std::string &name, uint64_t base,
		uint64_t span, const std::string &source, std::shared_ptr<ByteSource> bytes,
		std::map<std::string, std::pair<uint64_t, uint64_t> > symbols = {},
		std::set<std::string> ifuncs = {});
	// How many modules the world has.
	[[nodiscard]] size_t modulesIn(const std::string &world) const;
	// Forgets the modules, and the ranges and facts that name `world`: how a
	// live instance is let go. A range or a fact without a world stays, it
	// holds in every world. Returns how many were forgotten.
	size_t removeWorld(const std::string &world);
	// The worlds that hold a live instance.
	[[nodiscard]] std::vector<std::string> liveWorlds() const;
	// A fact by name: where the value is in every notation, with its source.
	[[nodiscard]] Outcome<Json> describeFact(const std::string &name) const;
	// Everything the book holds, a live module with "live": true.
	[[nodiscard]] Json listFacts() const;
	// The book as a file dd_fact_load reads: a live module is not written, nor
	// a range or a fact that names a live world; those are an instance's and
	// go with it.
	[[nodiscard]] Json saveFile() const;

	// --- resolving

	// Evaluates an expression in the spelling above.
	[[nodiscard]] Outcome<Value> eval(const std::string &expression) const;
	// The address of `value` in every notation, with what lies there.
	[[nodiscard]] Outcome<Json> describe(const Value &value) const;
	// The absolute address of `value` in its world, as a number: the module's
	// base there and the offset. Refused when `value` is no address (NOT_AN_ADDRESS),
	// names no world (BAD_ARGUMENT: an offset without a world is a place in each
	// world that has the module, and so no one address), or lies beyond the
	// module's span there (NOT_IN_MODULE: that place is in no module of the world).
	[[nodiscard]] Outcome<uint64_t> absolute(const Value &value) const;
	// The IFUNC symbol `place` is the value of, if it is one: its name, else
	// empty. An IFUNC's value is the resolver's address, and a pointer to it
	// at run time is one of its implementations, so no base is taken from
	// such a pointer.
	[[nodiscard]] std::string ifuncAt(const Value &place) const;
	// Whether the modules named `name`, in every world that has one, are one
	// library: no two of their symbol tables disagree. False means a place
	// written without a world is one offset in each of two libraries.
	[[nodiscard]] bool oneLibrary(const std::string &name) const;
	// The AMBIGUOUS_MODULE refusal for a module that is not one library,
	// with which worlds hold which.
	[[nodiscard]] ToolError ambiguousModule(const std::string &name) const;

	// --- bytes

	// Reads at `value` as `as`: cstring, pointer, bytes, u8, u16, u32, u64.
	// `count` is the number of bytes for "bytes" and of values otherwise.
	[[nodiscard]] Outcome<Json> read(const Value &value, const std::string &as, uint64_t count) const;

    private:
	friend class Evaluator;

	[[nodiscard]] std::vector<const Module *> findModules(const std::string &world,
		const std::string &name) const;
	[[nodiscard]] Outcome<Value> locate(const std::string &world, uint64_t absolute) const;
	[[nodiscard]] Outcome<Value> moduleAddress(const std::string &world, const std::string &name,
		uint64_t offset) const;
	[[nodiscard]] Outcome<Value> symbolAddress(const std::string &world, const std::string &name,
		const std::string &symbol) const;
	[[nodiscard]] Outcome<Value> fact(const std::string &name) const;
	// The bytes that serve `name` in `world` (in every world when empty):
	// a module's own, or those of the world it reads. More than one when a
	// file and a dump both hold the module.
	[[nodiscard]] std::vector<Source> sourcesFor(const std::string &name, const std::string &world) const;
	// The table that answers for `module` as its own: its own symbols, or
	// those of the module "symbols_from" names. Null when it has none.
	[[nodiscard]] const Module *ownTable(const Module &module) const;
	// The book as a document, with or without what belongs to a live instance.
	[[nodiscard]] Json document(bool with_live) const;

	std::vector<Module> modules_;
	std::vector<Range> ranges_;
	std::map<std::string, Fact> facts_;
};

} // namespace duckemu::mcp
