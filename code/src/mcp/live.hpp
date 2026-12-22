// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "mcp/address_book.hpp"
#include "mcp/arguments.hpp"
#include "runtime/instance/runtime_instance.hpp"

namespace duckemu::mcp
{

// The bytes of a running instance. What comes back is what the guest could
// read from the address on: the read stops where the instance's memory does,
// and at a page it maps with no access (the runtime's readMemory is the
// host's view and would answer zeros there).
class InstanceSource final : public ByteSource
{
    public:
	// `name` says which instance in every answer's source.
	InstanceSource(runtime::RuntimeInstance &instance, std::string name);
	[[nodiscard]] std::vector<uint8_t> read(uint64_t address, size_t size) const override;
	[[nodiscard]] std::string describe() const override;

    private:
	runtime::RuntimeInstance &instance_;
	std::string name_;
};

// The end of a record range. The caller checked from < total. Zero asks for
// every remaining record; a positive count selects a slice.
[[nodiscard]] inline uint64_t recordEnd(uint64_t from, uint64_t count, uint64_t total)
{
	const uint64_t available = total - from;
	return from + (count == 0 || count > available ? available : count);
}

// A case set up as a live instance: ready for its entry to be called. Let go
// of, the instance goes with it.
class CaseSession
{
    public:
	virtual ~CaseSession() = default;
	// Calls the entry, stopping at the dispatch limit. `arguments` is what
	// dd_case_run was given.
	virtual Outcome<Json> run(const Json &arguments) = 0;
	// The dispatch records from `from` as {"dispatches": […], …}: zero count
	// means all remaining, a positive one is the caller's slice. OUT_OF_RANGE
	// when `from` is past the last.
	virtual Outcome<Json> dispatches(uint64_t from, uint64_t count) const = 0;
	[[nodiscard]] virtual std::optional<uint64_t> dispatchCount() const
	{
		return std::nullopt;
	}
	// The instance behind the session, for the tools that work on any live
	// instance (its syscalls, hooks, memory). Null when the case has none.
	[[nodiscard]] virtual runtime::RuntimeInstance *instance()
	{
		return nullptr;
	}
	// Whether dd_call may call a function of this instance (after its run).
	[[nodiscard]] virtual bool calls() const
	{
		return false;
	}
	// Calls `entry` with x0..x7 once the case's own run is behind it: NOT_RUN
	// when it is not. `arguments` is what dd_call was given (a "max_dispatch"
	// among it). What the call recorded is the case's to say.
	virtual Outcome<Json> call(uint64_t entry, const std::array<uint64_t, 8> &arguments, const Json &options)
	{
		(void) entry;
		(void) arguments;
		(void) options;
		return fail(Code::NoCalls, "this case's instance takes no call from dd_call", Json::object());
	}
};

struct SyscallHistory;

// Owned by one prepare request. A case can start recording as soon as it
// creates the instance, before any potentially long preparation work.
class CasePreparation
{
    public:
	explicit CasePreparation(std::optional<uint64_t> budget,
		std::shared_ptr<runtime::Initialization> init = {})
		: budget_(budget), initialization_(std::move(init)) {}
	// Pass the same deadline to the runtime and any ART process before
	// creating them. It is disarmed when dd_case_prepare returns.
	const auto &initialization() const { return initialization_; }
	CasePreparation(const CasePreparation &) = delete;
	CasePreparation &operator=(const CasePreparation &) = delete;
	[[nodiscard]] bool begin(runtime::RuntimeInstance &instance);
	[[nodiscard]] bool matches(runtime::RuntimeInstance *instance) const;

    private:
	friend class InstanceTools;
	std::optional<uint64_t> budget_;
	std::shared_ptr<runtime::Initialization> initialization_;
	runtime::RuntimeInstance *source_ = nullptr;
	std::shared_ptr<SyscallHistory> history_;
};

// A Case supplies a running instance to the tools. External projects
// register cases at build time. The installed Application uses the same
// interface and is configured when the service starts.
class Case
{
    public:
	virtual ~Case() = default;
	// {"name", "description", "functions": […], "prepare": {…}}: what
	// dd_case_list shows. "prepare" is the arguments dd_case_prepare takes for
	// this case beyond the common fields case, world and history_memory_bytes.
	// The history budget belongs to the server and is removed before prepare().
	// The tool schema lists each case argument with its description.
	// Unknown fields are refused before the case is asked.
	[[nodiscard]] virtual Json describe() const = 0;
	// Sets the instance up to where its entry can be called, registering what
	// it mapped in the book under arguments' "world", and says what it did in
	// `answer` (what dd_case_prepare returns). A session that exposes an instance
	// must create it with record_initial_svc_events, so the initial buffer can be
	// taken here without losing preparation. The world holds no module and no live
	// instance when this is called; what was added is the caller's to undo on failure.
	virtual Outcome<std::unique_ptr<CaseSession> > prepare(AddressBook &book, const Json &arguments,
		Json &answer) = 0;
	// For early recording, call recording->begin(*instance) once before
	// running the guest. Existing cases hand off their buffered blocks at
	// the end of prepare. The recorder is scoped to this call.
	virtual Outcome<std::unique_ptr<CaseSession> > prepareWithHistory(AddressBook &book, const Json &arguments,
		Json &answer, CasePreparation * /*recording*/)
	{
		return prepare(book, arguments, answer);
	}
};

// The cases the tools can prepare. The server's main sets them once, from
// userCases(); a test sets its own. Register again if a case's schema
// changes. Registration and tool calls are serialized by the caller.
void setCases(std::vector<Case *> cases);
[[nodiscard]] const std::vector<Case *> &cases();
[[nodiscard]] uint64_t caseRevision();
// CMake generates this registry from external cases. The server registers
// installed_art separately when the caller supplies its configuration.
[[nodiscard]] const std::vector<Case *> &userCases();

// One syscall of a live instance, as the runtime dispatched it.
struct SyscallRecord
{
	uint64_t id = 0;
	uint64_t seq = 0;
	std::string phase = "run";
	uint32_t tid = 0;
	uint64_t svc_address = 0;
	uint32_t number = 0;
	std::string name;
	std::array<uint64_t, 6> args{};
	uint64_t result = 0;
	int support = 0; // 0 supported, 1 degraded, 2 unsupported
	std::string degraded_reason;
	// A path the call looked up and the file system does not hold; empty when
	// it looked up none or found what it looked for.
	std::string missing_path;
	std::string detail; // the call as the guest issued it
};

// What the first `count` of `records` were: "by_support", how many of each
// support with all three written (0 too); "degraded" and "unsupported", those
// by name and count, a degraded one with its reason; "missing", the paths
// looked for and not there in the order first asked, each with its count and
// the calls that asked, all of them ("missing_paths" is how many there are,
// and dd_syscalls has every call); and "clean",
// whether all was supported in full and nothing was missing. The result of a
// run or of a call carries it, so that a guest having run on what the runtime
// does not do in full is read from the result and not found by asking for it.
[[nodiscard]] Json summarizeSyscalls(const SyscallRecord *records, size_t count);

// One hit of a hook the caller added: the registers as the instruction was
// reached.
struct HookHit
{
	uint32_t tid = 0;
	std::array<uint64_t, 9> registers{}; // x0 .. x8
	uint64_t sp = 0;
	uint64_t lr = 0;
};

// Says where an address of a world lies, for the "…_in" note a record carries
// beside an address: "module+offset" inside a module, null elsewhere. The
// tools give it to InstanceTools, which has the numbers; the book, which
// knows the modules, is the tool's.
using Where = std::function<Json(uint64_t address)>;

// One JSONL record file. Defined in record_file.hpp.
class RecordFile;

// What the tools keep beside one live instance: every syscall it made, the
// hooks the caller added, the writes the caller made. The instance's own;
// gone with it.
class InstanceTools
{
    public:
	InstanceTools(runtime::RuntimeInstance &instance, std::string world,
		std::optional<uint64_t> history_memory_bytes = std::nullopt);
	InstanceTools(runtime::RuntimeInstance &instance, std::string world, CasePreparation &&recording);
	~InstanceTools();
	InstanceTools(const InstanceTools &) = delete;
	InstanceTools &operator=(const InstanceTools &) = delete;

	// Every dispatch is kept until teardown. After a listener failure the
	// summary exposes history_dropped and pages/exports return CASE_FAILED.
	void setSyscallPhase(std::string phase);
	[[nodiscard]] size_t syscallCount() const;
	// Omitted budget keeps records in memory. Zero spills all payloads.
	// The filter index, diagnostic keys and query results are outside the budget.
	[[nodiscard]] std::optional<Json> syscallStorage() const;
	[[nodiscard]] std::optional<ToolError> syscallHistoryError() const;
	// The records from `from` of those that pass `name` (exact) and `support`
	// ("supported", "degraded", "unsupported"), empty for any. Zero count
	// returns all remaining. Each record's "svc_in" is where(svc).
	Outcome<Json> syscalls(const std::string &name, const std::string &support, const std::string &phase,
		uint64_t from, uint64_t count, const Where &where) const;
	// Validate an export before opening its destination. The JSONL header
	// needs the filtered total even when only one record is requested.
	Outcome<uint64_t> syscallTotal(const std::string &name, const std::string &support, const std::string &phase,
		uint64_t from) const;
	// The same selection, written one record at a time to an open JSONL file.
	Outcome<Json> exportSyscalls(const std::string &name, const std::string &support, const std::string &phase,
		uint64_t from, uint64_t count, RecordFile &file, const Where &where) const;
	// The summary (summarizeSyscalls) of the records [from, from + count).
	[[nodiscard]] Json syscallSummary(size_t from, size_t count) const;
	[[nodiscard]] Json hookSummary() const;

	// --- hooks
	// A hook at `address`: zero limit records every hit, a positive one only
	// that many. With `stop`, a positive limit says which hit stops the run.
	Outcome<Json> addHook(uint64_t address, uint64_t limit, bool stop);
	// The hooks, or with `id` that one's records from `from`; zero count returns
	// all remaining. Every address comes with where(it): "address_in", and in a record
	// "registers_in", "sp_in" and "lr_in".
	Outcome<Json> hooks(uint64_t id, uint64_t from, uint64_t count, const Where &where) const;
	Outcome<Json> removeHook(uint64_t id);

	// --- memory
	// Whether the runtime will still start a guest call in the instance:
	// false once one ended in a fault or in a stop. A hook added then records
	// nothing, and dd_call is refused.
	[[nodiscard]] bool takesCalls() const
	{
		return instance_.takesCalls();
	}
	// Reads [address, address + size): every page must be one the guest may
	// read (UNREADABLE), and the runtime must answer it (UNMAPPED).
	Outcome<std::vector<uint8_t> > readMapped(uint64_t address, size_t size) const;
	// The permissions of every page of [address, address + size), as
	// "rwx" text, one entry per page.
	std::vector<std::string> pagePermissions(uint64_t address, size_t size) const;
	// Whether the caller may write [address, address + size): every page one
	// the guest could write or execute, else NOT_WRITABLE.
	Outcome<std::monostate> writable(uint64_t address, size_t size) const;
	// Writes `bytes` at `address`, into pages the guest could write or
	// execute (NOT_WRITABLE), and keeps what was there.
	Outcome<Json> write(uint64_t address, const std::vector<uint8_t> &bytes, const std::string &note);
	// Every write the caller made, oldest first, each with where(address) as
	// "address_in".
	[[nodiscard]] Json writes(const Where &where) const;

    private:
	struct Hook
	{
		uint64_t id = 0; // ours
		uint32_t runtime_id = 0;
		uint64_t address = 0;
		uint64_t limit = 0;
		bool stop = false;
		uint64_t hits = 0;
		std::vector<HookHit> records;
	};
	struct Write
	{
		uint64_t address = 0;
		std::vector<uint8_t> before;
		std::vector<uint8_t> after;
		std::string note;
	};

	Outcome<Json> collectSyscalls(const std::string &name, const std::string &support, const std::string &phase,
		uint64_t from, uint64_t count, const Where &where, RecordFile *file) const;

	runtime::RuntimeInstance &instance_;
	std::string world_;
	std::shared_ptr<SyscallHistory> history_;
	std::vector<std::unique_ptr<Hook> > hooks_;
	uint64_t next_hook_id_ = 1;
	std::vector<Write> writes_;
};

// The live instances, one to a world, with what is kept beside them.
class LiveInstances
{
    public:
	// Takes the session under its world, and when the session has an
	// instance, starts keeping its syscalls. False when the world has one
	// already, and the session stays the caller's.
	bool add(std::string world, std::unique_ptr<CaseSession> session,
		std::optional<uint64_t> history_memory_bytes = std::nullopt);
	bool add(std::string world, std::unique_ptr<CaseSession> session, CasePreparation &&recording);
	[[nodiscard]] CaseSession *find(const std::string &world);
	[[nodiscard]] const CaseSession *find(const std::string &world) const;
	// What is kept beside the world's instance; null when the case has none.
	[[nodiscard]] InstanceTools *tools(const std::string &world);
	// Gives the world's session back, to be let go of; what was kept beside
	// it is dropped first, while the instance is still there.
	[[nodiscard]] std::unique_ptr<CaseSession> take(const std::string &world);
	[[nodiscard]] std::vector<std::string> worlds() const;

    private:
	std::map<std::string, std::unique_ptr<CaseSession> > by_world_;
	std::map<std::string, std::unique_ptr<InstanceTools> > tools_;
};

// The live instances of this process: the server is one process with one
// book, and tools are called one at a time.
[[nodiscard]] LiveInstances &live();

// Drop the book's non-owning module references before destroying the session.
[[nodiscard]] std::optional<size_t> destroyWorld(AddressBook &book, const std::string &world);

} // namespace duckemu::mcp
