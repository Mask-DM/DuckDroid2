// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/demo_case.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "mcp/arguments.hpp"
#include "mcp/format.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/observer/hook/hook_context.hpp"

namespace duckemu::mcp
{

namespace
{

// --- the code page

// The interpreter as runidbg's emu_asm assembled it and its bad64 read it
// back: one word each, as the disassembler prints an instruction. A
// register-based machine of 32-bit words: x28 is the program, w22 the index
// of the word about to run, w20 how many to run, x21 the accumulator and x29
// the cell the store writes.
//   entry    x0 = program, x1 = count, x2 = cell, x3 = the accumulator's start
//     aa0003fc mov x28, x0       aa0103f4 mov x20, x1    aa0203fd mov x29, x2
//     aa0303f5 mov x21, x3       2a1f03f6 mov w22, wzr
//   dispatch
//     b8765b89 ldr w9, [x28, w22, uxtw #2]
//   fetched  the word is in w9, and no part of the instruction has run
//     7100053f cmp w9, #1        540001a0 b.eq op_gettid
//     7100093f cmp w9, #2        540001c0 b.eq op_add
//     71000d3f cmp w9, #3        540001c0 b.eq op_store
//     7100113f cmp w9, #4        540001c0 b.eq op_return
//     1400000f b fail
//   advance
//     110006d6 add w22, w22, #1  6b1402df cmp w22, w20   54fffe81 b.ne dispatch
//     d2800000 mov x0, #0        d65f03c0 ret
//   op_gettid  __NR_gettid (178) of asm-generic/unistd.h; x0 is not kept
//     d2801648 mov x8, #0xb2     d4000001 svc #0        17fffff9 b advance
//   op_add
//     910006b5 add x21, x21, #1  17fffff7 b advance
//   op_store
//     f90003b5 str x21, [x29]    17fffff5 b advance
//   op_return
//     aa1503e0 mov x0, x21       d65f03c0 ret
//   fail     a word that is no opcode
//     92800000 mov x0, #0xffffffffffffffff   d65f03c0 ret
//   add      x0 + x1 and no dispatch: a function for dd_call
//     8b010000 add x0, x0, x1    d65f03c0 ret
//   syscall  x0 = where the number of the syscall is, x1..x6 = its six arguments:
//     any syscall of the runtime, with its answer in x0
//     f9400008 ldr x8, [x0]     aa0103e0 mov x0, x1    aa0203e1 mov x1, x2
//     aa0303e2 mov x2, x3       aa0403e3 mov x3, x4    aa0503e4 mov x4, x5
//     aa0603e5 mov x5, x6       d4000001 svc #0        d65f03c0 ret
constexpr std::array<std::uint32_t, 42> kCodeWords{
	0xaa0003fc, 0xaa0103f4, 0xaa0203fd, 0xaa0303f5, 0x2a1f03f6, 0xb8765b89, 0x7100053f, 0x540001a0,
	0x7100093f, 0x540001c0, 0x71000d3f, 0x540001c0, 0x7100113f, 0x540001c0, 0x1400000f, 0x110006d6,
	0x6b1402df, 0x54fffe81, 0xd2800000, 0xd65f03c0, 0xd2801648, 0xd4000001, 0x17fffff9, 0x910006b5,
	0x17fffff7, 0xf90003b5, 0x17fffff5, 0xaa1503e0, 0xd65f03c0, 0x92800000, 0xd65f03c0, 0x8b010000,
	0xd65f03c0, 0xf9400008, 0xaa0103e0, 0xaa0203e1, 0xaa0303e2, 0xaa0403e3, 0xaa0503e4, 0xaa0603e5,
	0xd4000001, 0xd65f03c0};

// Where each is in the page, as the listing gives it.
constexpr std::uint64_t kEntry = 0x00;
constexpr std::uint64_t kDispatch = 0x14; // the opcode load: reached once per dispatch
constexpr std::uint64_t kFetched = 0x18;  // the word is in w9: where the case records
constexpr std::uint64_t kAdvance = 0x3c;
constexpr std::uint64_t kAdd = 0x7c;
constexpr std::uint64_t kSyscall = kAdd + sizeof(std::uint32_t) * 2;

// The places of the code page a caller names, demo!<name>: (offset, size).
std::map<std::string, std::pair<uint64_t, uint64_t> > codeSymbols()
{
	return std::map<std::string, std::pair<uint64_t, uint64_t> >{
		{ "entry", { kEntry, kDispatch - kEntry } },
		{ "dispatch", { kDispatch, kFetched - kDispatch } },
		{ "fetched", { kFetched, kAdvance - kFetched } },
		{ "add", { kAdd, sizeof(std::uint32_t) * 2 } },
		{ "syscall", { kSyscall, sizeof(std::uint32_t) * 9 } }
	};
}

// --- the data page

constexpr std::array<std::uint32_t, 4> kProgramWords{ 1, 2, 3, 4 }; // gettid, add, store, return
constexpr std::uint64_t kProgram = 0x000;
constexpr std::uint64_t kCell = 0x100; // the 8 bytes op_store writes
constexpr std::uint64_t kScratch = 0x200; // 8 bytes for the caller to write
constexpr std::uint64_t kSyscallNumber = 0x300; // 8 bytes: the number demo!syscall calls with
constexpr std::uint64_t kLookedFor = 0x310; // zeros: a path the caller writes, for demo!syscall to look for
constexpr std::uint64_t kSecondPath = 0x320; // zeros: the second path a rename or a link names
constexpr std::uint64_t kBuffer = 0x400; // zeros: 128 bytes, the arm64 struct stat a stat fills
constexpr std::uint64_t kText = 0x480; // zeros: to the end of the page, for a read to fill
constexpr std::uint64_t kCellAtPrepare = 0x11223344;
constexpr std::uint64_t kAccumulatorStart = 0;

// How many dispatches a guest call stops after when "max_dispatch" is not
// given. The program has kProgramWords.size(); a longer one may loop.
constexpr std::uint64_t kDefaultMaxDispatch = 1024;

// `value` into `bytes` at `offset`, the least significant byte first.
void putBytes(std::vector<uint8_t> &bytes, uint64_t offset, uint64_t value, size_t size)
{
	for (size_t index = 0; index < size; ++index)
	{
		bytes[static_cast<size_t>(offset) + index] = static_cast<uint8_t>(value >> (8 * index));
	}
}

std::vector<uint8_t> codeBytes()
{
	std::vector<uint8_t> out(kCodeWords.size() * sizeof(std::uint32_t), std::uint8_t{ 0 });
	for (size_t index = 0; index < kCodeWords.size(); ++index)
	{
		putBytes(out, index * sizeof(std::uint32_t), kCodeWords[index], sizeof(std::uint32_t));
	}
	return out;
}

// The program, the cell, and zeros elsewhere.
std::vector<uint8_t> dataBytes()
{
	std::vector<uint8_t> out(static_cast<size_t>(runtime::kGuestPageSize), std::uint8_t{ 0 });
	for (size_t index = 0; index < kProgramWords.size(); ++index)
	{
		putBytes(out, kProgram + index * sizeof(std::uint32_t), kProgramWords[index], sizeof(std::uint32_t));
	}
	putBytes(out, kCell, kCellAtPrepare, sizeof(std::uint64_t));
	return out;
}

std::string dataPlace(uint64_t offset)
{
	return "demo_data+" + hexOf(offset);
}

// How many dispatches a guest call stops after: "max_dispatch" as given, else
// the case's own. 0 is refused: it would stop the call at the first dispatch.
Outcome<uint64_t> dispatchLimit(const Json &fields)
{
	if (!fields.contains("max_dispatch"))
	{
		return kDefaultMaxDispatch;
	}
	const Outcome<uint64_t> given = numberField(fields, "max_dispatch");
	if (!given.ok())
	{
		return given.error();
	}
	if (given.value() == 0)
	{
		return fail(Code::BadArgument, "field 'max_dispatch' is how many dispatches the call stops after: 1 or more",
			Json{ { "max_dispatch", "0x0" } });
	}
	return given.value();
}

// A failure of one of the steps that set the instance up, the step named.
ToolError stepFailed(const char *step, const Error &error)
{
	return fail(Code::CaseFailed, std::string(step) + "() failed: " + error.message,
		Json{ { "step", step },
			{ "error", Json{ { "code", std::string(to_string(error.code)) }, { "message", error.message } } } });
}

// How a guest call ended.
std::string outcomeText(const Result<runtime::RuntimeInstance::CallResult> &called, bool limit_reached)
{
	if (called.ok())
	{
		return "returned " + hexOf(called.value().return_value);
	}
	if (limit_reached)
	{
		return "stopped at the dispatch limit";
	}
	return called.error().message;
}

// One dispatch as the interpreter reached it.
struct DispatchRecord
{
	uint32_t pc = 0; // w22
	uint32_t opcode = 0; // w9
	uint64_t accumulator = 0; // x21
};

// One prepared instance: its two pages, and the hook that records each
// dispatch. Let go of, the instance goes with it.
class DemoSession final : public CaseSession
{
   public:
	DemoSession(std::unique_ptr<runtime::RuntimeInstance> instance, std::string world, uint64_t code, uint64_t data)
		: instance_(std::move(instance))
		, world_(std::move(world))
		, code_(code)
		, program_(data + kProgram)
		, cell_(data + kCell)
	{
	}

	~DemoSession() override
	{
		instance_->removeAddressHook(record_hook_);
	}

	// The hook that records. The limit stops the guest there, at the limit-th
	// dispatch: that one is recorded, and none of it executed.
	Outcome<std::monostate> arm()
	{
		auto hooked = instance_->addAddressHook(GuestVA{ code_ + kFetched },
		    [this](runtime::observer::HookContext &context) {
			    DispatchRecord record;
			    record.pc = context.readW(22);
			    record.opcode = context.readW(9);
			    record.accumulator = context.readX(21);
			    records_.push_back(record);
			    if (records_.size() - first_ >= limit_)
			    {
				    limit_reached_ = true;
				    context.requestStop();
			    }
		    });
		if (!hooked.ok())
		{
			return stepFailed("addAddressHook", hooked.error());
		}
		record_hook_ = hooked.value();
		return Outcome<std::monostate>(std::monostate{});
	}

	Outcome<Json> run(const Json &arguments) override
	{
		if (ran_)
		{
			return fail(Code::AlreadyRun,
				"the instance in world '" + world_ + "' was run already: the program wrote the cell, and "
				"the records are that run's. Another run is another instance: dd_case_destroy, then "
				"dd_case_prepare",
				Json{ { "world", world_ }, { "dispatches", records_.size() } });
		}
		Outcome<uint64_t> limit = dispatchLimit(arguments);
		if (!limit.ok())
		{
			return limit.error();
		}
		ran_ = true;
		const Result<runtime::RuntimeInstance::CallResult> called =
			guestCall(code_ + kEntry, { program_, kProgramWords.size(), cell_, kAccumulatorStart }, limit.value());
		return callAnswer(called, limit.value());
	}

	[[nodiscard]] std::optional<uint64_t> dispatchCount() const override
	{
		return records_.size();
	}

	Outcome<Json> dispatches(uint64_t from, uint64_t count) const override
	{
		if (!ran_)
		{
			return fail(Code::NotRun, "the instance in world '" + world_ + "' has not run: dd_case_run calls the "
									   "entry, and records its dispatches",
				Json{ { "world", world_ } });
		}
		if (from >= records_.size())
		{
			return fail(Code::OutOfRange,
				"the instance recorded " + std::to_string(records_.size()) + " dispatches; 'from' is " + hexOf(from),
				Json{ { "recorded", records_.size() }, { "from", hexOf(from) } });
		}
		const uint64_t end = recordEnd(from, count, static_cast<uint64_t>(records_.size()));
		Json list = Json::array();
		for (uint64_t index = from; index < end; ++index)
		{
			const DispatchRecord &record = records_[static_cast<size_t>(index)];
			list.push_back(Json{ { "index", hexOf(index) },
				{ "pc", hexOf(record.pc) },
				{ "opcode", hexOf(record.opcode) },
				{ "accumulator", hexOf(record.accumulator) } });
		}
		return Json{ { "recorded", records_.size() },
			{ "limit_reached", limit_reached_ },
			{ "in", "pc is the index of the word in the program, opcode that word as the interpreter loaded "
				"it, the accumulator (x21) as it was before the instruction ran. A call's records follow the "
				"run's" },
			{ "dispatches", std::move(list) } };
	}

	// The tools beside a live instance work on it.
	[[nodiscard]] runtime::RuntimeInstance *instance() override
	{
		return instance_.get();
	}

	// dd_call may call its functions, once the run is behind it.
	[[nodiscard]] bool calls() const override
	{
		return true;
	}

	// The recording hook of arm() is still in place: what a call dispatches
	// follows the run's records.
	Outcome<Json> call(uint64_t entry, const std::array<uint64_t, 8> &arguments, const Json &options) override
	{
		if (!ran_)
		{
			return fail(Code::NotRun,
				"the instance in world '" + world_ + "' has not run: dd_case_run calls the entry first, and "
				"the records are the run's from the first",
				Json{ { "world", world_ } });
		}
		// The runtime runs nothing again once a guest call ended in a fault or
		// in a stop: said here, with what ended it, and not as the runtime's
		// "not ready to execute".
		if (!instance_->takesCalls())
		{
			return fail(Code::InstanceStopped,
				"the instance in world '" + world_ + "' takes no more calls: its last guest call ended as \"" +
					last_outcome_ +
					"\". The runtime runs nothing again after a guest call ends in a fault or in a stop (the "
					"dispatch limit is a stop, and so is a hook's \"stop\"). Its memory is still there to read "
					"(dd_read with @" + world_ + ":…); a call wants another instance: dd_case_destroy, then "
					"dd_case_prepare",
				Json{ { "world", world_ },
					{ "outcome", last_outcome_ },
					{ "dispatches", records_.size() },
					{ "live", live().worlds() } });
		}
		Outcome<uint64_t> limit = dispatchLimit(options);
		if (!limit.ok())
		{
			return limit.error();
		}
		const Result<runtime::RuntimeInstance::CallResult> called = guestCall(entry, arguments, limit.value());
		return callAnswer(called, limit.value());
	}

   private:
	// Calls `entry` with `arguments`: its dispatches are recorded from `first_`
	// on, until `limit`.
	Result<runtime::RuntimeInstance::CallResult> guestCall(uint64_t entry, const std::array<uint64_t, 8> &arguments,
		uint64_t limit)
	{
		limit_ = limit;
		limit_reached_ = false;
		first_ = records_.size();
		return instance_->callFunction(GuestVA{ entry }, arguments);
	}

	// The call that just ended: how, how many it dispatched, and where its
	// records begin among all.
	Json callAnswer(const Result<runtime::RuntimeInstance::CallResult> &called, uint64_t limit)
	{
		last_outcome_ = outcomeText(called, limit_reached_);
		Json out = Json{ { "outcome", last_outcome_ },
			{ "max_dispatch", hexOf(limit) },
			{ "dispatches", records_.size() - first_ }, // this call's
			{ "first_dispatch", hexOf(first_) }, // its first record's index in dd_dispatches
			{ "recorded", records_.size() }, // the run's and every call's
			{ "limit_reached", limit_reached_ },
			{ "takes_calls", instance_->takesCalls() } };
		if (called.ok())
		{
			out["return_value"] = hexOf(called.value().return_value);
			if (called.value().exit_code.has_value())
			{
				out["exit_code"] = called.value().exit_code.value();
			}
		}
		else
		{
			out["error"] = Json{ { "code", std::string(to_string(called.error().code)) },
				{ "message", called.error().message } };
		}
		return out;
	}

	std::unique_ptr<runtime::RuntimeInstance> instance_;
	std::string world_;
	uint64_t code_ = 0;
	uint64_t program_ = 0;
	uint64_t cell_ = 0;
	uint32_t record_hook_ = 0;
	std::vector<DispatchRecord> records_;
	bool ran_ = false;
	uint64_t limit_ = 0;
	size_t first_ = 0;
	bool limit_reached_ = false;
	std::string last_outcome_; // how the last guest call ended (outcomeText's wording)
};

class DemoCase final : public Case
{
   public:
	Json describe() const override
	{
		Json functions = Json::array();
		functions.push_back(Json{ { "name", "entry" },
			{ "place", "demo+" + hexOf(kEntry) },
			{ "x0", "the program: 32-bit words, one opcode each" },
			{ "x1", "how many words to dispatch" },
			{ "x2", "the cell the store writes (8 bytes)" },
			{ "x3", "the accumulator's start" },
			{ "returns", "the accumulator at a return (0x4); -1 at a word that is no opcode; 0 once x1 words "
				"were dispatched" } });
		functions.push_back(Json{ { "name", "add" },
			{ "place", "demo+" + hexOf(kAdd) },
			{ "returns", "x0 + x1; it dispatches nothing" } });
		functions.push_back(Json{ { "name", "syscall" },
			{ "place", "demo+" + hexOf(kSyscall) },
			{ "x0", "where the number of the syscall is: 8 bytes in the instance" },
			{ "x1..x6", "the syscall's six arguments, each a number or a place of the instance" },
			{ "returns", "the syscall's answer in x0: what the runtime answered. For a path nothing holds "
				     "it is -2 (ENOENT), and the call's result then names the path as looked for and not found. "
				     "A call the runtime answers without doing what it asked says so in its result: not clean, "
				     "and why under syscalls" } });
		Json opcodes = Json::array();
		opcodes.push_back(Json{ { "opcode", hexOf(kProgramWords[0]) }, { "name", "gettid" },
			{ "does", "the gettid syscall; the result is not kept" } });
		opcodes.push_back(Json{ { "opcode", hexOf(kProgramWords[1]) }, { "name", "add" },
			{ "does", "the accumulator, one more" } });
		opcodes.push_back(Json{ { "opcode", hexOf(kProgramWords[2]) }, { "name", "store" },
			{ "does", "the accumulator into the cell" } });
		opcodes.push_back(Json{ { "opcode", hexOf(kProgramWords[3]) }, { "name", "return" },
			{ "does", "returns the accumulator" } });
		return Json{ { "name", "demo_vm" },
			{ "description",
			  "An interpreter of four opcodes written for this framework: it needs no sample and no ROM. "
			  "dd_case_run calls demo!entry on the program at " +
				  dataPlace(kProgram) + " (gettid, add, store, return): one syscall, the accumulator at " +
				  hexOf(kAccumulatorStart + 1) + ", that stored into the cell at " + dataPlace(kCell) +
				  ", and returned. Each dispatch is recorded as its word reaches w9, by a hook of the "
				  "case's own at demo!fetched; demo!dispatch is reached once per dispatch and is left for a "
				  "hook of the caller's. The two pages are where the runtime mapped them, other addresses in "
				  "every instance: name them @<world>:demo!dispatch, @<world>:" +
				  dataPlace(kCell) +
				  ". A guest call stops after \"max_dispatch\" dispatches (" + hexOf(kDefaultMaxDispatch) +
				  " without it), and the instance takes no call after a stop." },
			{ "functions", std::move(functions) },
			{ "dispatch",
			  Json{ { "place", "demo+" + hexOf(kDispatch) },
				  { "at", "the opcode load: reached once per dispatch, and left for a hook of the caller's" },
				  { "recorded_at", "demo+" + hexOf(kFetched) },
				  { "records", "pc, opcode and accumulator: each as it was before the instruction ran" } } },
			{ "opcodes", std::move(opcodes) },
			{ "data", Json{ { "program", Json{ { "place", dataPlace(kProgram) }, { "words", hexOf(kProgramWords.size()) } } },
				{ "cell", Json{ { "place", dataPlace(kCell) }, { "at_prepare", hexOf(kCellAtPrepare) } } },
				{ "scratch", Json{ { "place", dataPlace(kScratch) }, { "at_prepare", "0x0" } } },
				{ "syscall_number", Json{ { "place", dataPlace(kSyscallNumber) },
					{ "at_prepare", "0x0: the number demo!syscall calls with" } } },
				{ "path", Json{ { "place", dataPlace(kLookedFor) },
					{ "at_prepare", "zeros, with room for a path the caller writes for demo!syscall to look for" } } },
				{ "path2", Json{ { "place", dataPlace(kSecondPath) },
					{ "at_prepare", "zeros: the second path a rename or a link names" } } },
				{ "buffer", Json{ { "place", dataPlace(kBuffer) }, { "at_prepare", "zeros: 128 bytes for a struct stat" } } },
				{ "text", Json{ { "place", dataPlace(kText) },
					{ "at_prepare", "zeros: from there to the end of the page, for a read to fill" } } } } },
			{ "run", Json{ { "entry", "demo+" + hexOf(kEntry) },
				{ "x0", "the program" },
				{ "x1", hexOf(kProgramWords.size()) },
				{ "x2", "the cell" },
				{ "x3", hexOf(kAccumulatorStart) } } },
			{ "prepare", Json::object() } };
	}

	Outcome<std::unique_ptr<CaseSession> > prepare(AddressBook &book, const Json &arguments,
		Json &answer) override
	{
		return prepareWithHistory(book, arguments, answer, nullptr);
	}

	Outcome<std::unique_ptr<CaseSession> > prepareWithHistory(AddressBook &book, const Json &arguments,
		Json &answer, CasePreparation *recording) override
	{
		const std::string world = arguments.at("world").get<std::string>();
		runtime::RuntimeConfig config;
		config.record_initial_svc_events = true;
		if (recording)
		{
			config.initialization = recording->initialization();
			if (config.initialization) config.initialization->enter("runtime");
		}
		auto created = runtime::RuntimeInstance::create(config);
		if (!created.ok())
		{
			return stepFailed("RuntimeInstance::create", created.error());
		}
		std::unique_ptr<runtime::RuntimeInstance> instance = std::move(created).value();
		if (recording && !recording->begin(*instance))
		{
			return fail(Code::CaseFailed, "cannot start syscall history", Json{ { "world", world } });
		}
		if (config.initialization) config.initialization->enter("prepare");
		// Two pages where the runtime puts them: their addresses are others' in
		// every instance, which is why the book names them.
		auto code_page = instance->mapMemory(runtime::kGuestPageSize, runtime::PermReadExec, "demo code");
		if (!code_page.ok())
		{
			return stepFailed("mapMemory", code_page.error());
		}
		const std::vector<uint8_t> code = codeBytes();
		auto code_written = instance->writeMemory(code_page.value(), code.data(), code.size());
		if (!code_written.ok())
		{
			return stepFailed("writeMemory", code_written.error());
		}
		auto data_page = instance->mapMemory(runtime::kGuestPageSize, runtime::PermReadWrite, "demo data");
		if (!data_page.ok())
		{
			return stepFailed("mapMemory", data_page.error());
		}
		const std::vector<uint8_t> data = dataBytes();
		auto data_written = instance->writeMemory(data_page.value(), data.data(), data.size());
		if (!data_written.ok())
		{
			return stepFailed("writeMemory", data_written.error());
		}
		const uint64_t code_base = code_page.value().value();
		const uint64_t data_base = data_page.value().value();

		std::unique_ptr<DemoSession> session(new DemoSession(std::move(instance), world, code_base, data_base));
		Outcome<std::monostate> armed = session->arm();
		if (!armed.ok())
		{
			return armed.error();
		}

		// What the instance maps goes into the book: from here on its bytes are
		// the instance's own.
		const std::shared_ptr<InstanceSource> memory = std::make_shared<InstanceSource>(*session->instance(), world);
		Outcome<Json> code_module = book.addLiveModule(world, "demo", code_base, runtime::kGuestPageSize,
			"live instance: the demo case's interpreter, one page it mapped and filled", memory, codeSymbols());
		if (!code_module.ok())
		{
			return code_module.error();
		}
		Outcome<Json> data_module = book.addLiveModule(world, "demo_data", data_base, runtime::kGuestPageSize,
			"live instance: the demo case's data, one page it mapped: the program, the cell, and zeros elsewhere",
			memory);
		if (!data_module.ok())
		{
			return data_module.error();
		}
		answer = Json{ { "modules", Json::array({ code_module.value(), data_module.value() }) },
			{ "program", Json{ { "place", dataPlace(kProgram) }, { "words", hexOf(kProgramWords.size()) } } },
			{ "cell", Json{ { "place", dataPlace(kCell) }, { "there", hexOf(kCellAtPrepare) } } },
			{ "scratch", Json{ { "place", dataPlace(kScratch) }, { "there", "0x0" } } } };
		return Outcome<std::unique_ptr<CaseSession> >(std::move(session));
	}
};

} // namespace

Case &demoCase()
{
	static DemoCase the_case;
	return the_case;
}

} // namespace duckemu::mcp
