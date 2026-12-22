// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/live.hpp"

#include <algorithm>
#include <cerrno>
#include <compare>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <string_view>
#include <utility>

#include <fcntl.h>
#include <sys/uio.h>
#include <unistd.h>

#include "mcp/arguments.hpp"
#include "mcp/format.hpp"
#include "mcp/record_file.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/observer/hook/hook_context.hpp"

namespace duckemu::mcp
{

namespace
{

// "de ad be ef": bytes the way dd_read prints a row.
std::string spacedHex(const std::vector<uint8_t> &bytes)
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

const char *supportName(int support)
{
	return support == 0 ? "supported" : support == 1 ? "degraded" : "unsupported";
}

struct SupportCounts
{
	uint64_t supported = 0;
	uint64_t degraded = 0;
	uint64_t unsupported = 0;

	void count(int support, uint64_t weight = 1)
	{
		if (support == 0)
		{
			supported += weight;
		}
		else if (support == 1)
		{
			degraded += weight;
		}
		else
		{
			unsupported += weight;
		}
	}

	[[nodiscard]] Json json() const
	{
		return Json{ { "supported", supported }, { "degraded", degraded }, { "unsupported", unsupported } };
	}
};

ToolError syscallRangeError(const std::string &world, uint64_t from, uint64_t total, size_t recorded)
{
	return fail(Code::OutOfRange,
		"the instance made " + std::to_string(total) + " such syscalls; 'from' is " + hexOf(from),
		Json{ { "world", world }, { "total", total }, { "recorded", recorded }, { "from", hexOf(from) } });
}

// Filters use a small set of categories even if every call reports a
// different missing path. Keep the per-category total independent of paths.
struct SyscallCategory
{
	std::string name;
	std::string phase;
	int support;

	auto operator<=>(const SyscallCategory &) const = default;
};

struct SyscallDiagnostic
{
	std::string degraded_reason;
	std::string missing_path;

	auto operator<=>(const SyscallDiagnostic &) const = default;
};

struct DiagnosticCount
{
	uint64_t times = 0;
	size_t group = 0;
};

using DiagnosticCounts = std::map<SyscallDiagnostic, DiagnosticCount>;

struct CategoryCounts
{
	uint64_t total = 0;
	DiagnosticCounts diagnostics;
};

struct SyscallKey
{
	const SyscallCategory *category;
	const DiagnosticCounts::value_type *diagnostic;
};

// Only these numeric fields and the bytes of detail go to the temporary
// data file. Index pages use numeric group IDs, never host pointers.
struct SyscallFields
{
	uint64_t id;
	uint64_t seq;
	uint64_t svc_address;
	std::array<uint64_t, 6> args;
	uint64_t result;
	uint32_t tid;
	uint32_t number;
};

struct StoredSyscall
{
	SyscallKey key;
	SyscallFields fields;
	std::string detail;
};

struct SyscallSpill
{
	static constexpr size_t kPageRows = 128;
	struct Entry
	{
		uint64_t group;
		off_t end;
	};
	struct Page
	{
		off_t start;
		std::array<Entry, kPageRows> rows;
	};

	// The writer owns only the last page. A query can scan older pages
	// sequentially or jump to one directly, using one scratch page.
	struct Cursor
	{
		size_t number = SIZE_MAX;
		Page page;
	};
	struct Location
	{
		off_t offset;
		size_t length;
	};

	using File = std::unique_ptr<std::FILE, int (*)(std::FILE *)>;
	File data{ nullptr, &std::fclose };
	File index{ nullptr, &std::fclose };
	Page tail{};
	size_t tail_rows = 0;
	size_t saved_pages = 0;
	off_t bytes = 0;

	static int open(File &file)
	{
		file.reset(std::tmpfile());
		if (!file || ::fcntl(::fileno(file.get()), F_SETFD, FD_CLOEXEC) < 0)
		{
			return errno;
		}
		return 0;
	}

	// A short transfer is an incomplete record. Never publish its index.
	static int transfer(const File &file, off_t offset, iovec (&parts)[2], bool writing)
	{
		const int fd = ::fileno(file.get());
		ssize_t size;
		do
		{
			size = writing ? ::pwritev(fd, parts, 2, offset) : ::preadv(fd, parts, 2, offset);
		} while (size < 0 && errno == EINTR);
		if (size < 0)
		{
			return errno;
		}
		return static_cast<size_t>(size) == parts[0].iov_len + parts[1].iov_len ? 0 : EIO;
	}

	int pageTransfer(Page &page, size_t number, bool writing) const
	{
		// Each page covers at least kPageRows * sizeof(SyscallFields) data
		// bytes, so its index offset always fits when the data offset fits.
		static_assert(sizeof(Page) <= kPageRows * sizeof(SyscallFields));
		iovec parts[]{ { &page, sizeof(page) }, {} };
		return transfer(index, static_cast<off_t>(number * sizeof(Page)), parts, writing);
	}

	int append(size_t group, SyscallFields fields, const std::string &detail)
	{
		if (!data)
		{
			if (const int error = open(data))
			{
				return error;
			}
		}
		if (tail_rows == kPageRows)
		{
			if (!index)
			{
				if (const int error = open(index))
				{
					return error;
				}
			}
			if (const int error = pageTransfer(tail, saved_pages, true))
			{
				return error;
			}
			++saved_pages;
			tail_rows = 0;
			tail.start = bytes;
		}
		const auto remaining = static_cast<uint64_t>(std::numeric_limits<off_t>::max() - bytes);
		if (remaining < sizeof(fields) || detail.size() > remaining - sizeof(fields))
		{
			return EFBIG;
		}
		iovec parts[]{ { &fields, sizeof(fields) }, { const_cast<char *>(detail.data()), detail.size() } };
		if (const int error = transfer(data, bytes, parts, true))
		{
			return error;
		}
		bytes += static_cast<off_t>(sizeof(fields) + detail.size());
		tail.rows[tail_rows++] = { group, bytes };
		return 0;
	}

	[[nodiscard]] int locate(size_t row, Cursor &cursor, const std::vector<SyscallKey> &groups,
		SyscallKey &key, Location &location) const
	{
		const size_t number = row / kPageRows;
		const Page *page = &tail;
		if (number < saved_pages)
		{
			if (cursor.number != number)
			{
				if (const int error = pageTransfer(cursor.page, number, false))
				{
					return error;
				}
				cursor.number = number;
			}
			page = &cursor.page;
		}
		const size_t slot = row % kPageRows;
		const off_t begin = slot == 0 ? page->start : page->rows[slot - 1].end;
		const auto &entry = page->rows[slot];
		if (entry.group >= groups.size() || begin < 0 || entry.end > bytes ||
			entry.end < begin || static_cast<uint64_t>(entry.end - begin) < sizeof(SyscallFields))
		{
			return EIO;
		}
		key = groups[entry.group];
		location = { begin, static_cast<size_t>(entry.end - begin) - sizeof(SyscallFields) };
		return 0;
	}

	[[nodiscard]] int read(Location location, StoredSyscall &out) const
	{
		out.detail.resize(location.length);
		iovec parts[]{ { &out.fields, sizeof(out.fields) }, { out.detail.data(), out.detail.size() } };
		return transfer(data, location.offset, parts, false);
	}
};

bool selectedSyscall(const SyscallCategory &record, const std::string &name, const std::string &support,
	const std::string &phase)
{
	return (name.empty() || record.name == name) && (support.empty() || support == supportName(record.support)) &&
		(phase.empty() || record.phase == phase);
}

// "rwx" of a page's permissions, "none" when it has none.
std::string permissionText(uint32_t perms)
{
	std::string out;
	if ((perms & runtime::PermRead) != 0)
	{
		out += 'r';
	}
	if ((perms & runtime::PermWrite) != 0)
	{
		out += 'w';
	}
	if ((perms & runtime::PermExec) != 0)
	{
		out += 'x';
	}
	return out.empty() ? "none" : out;
}

Json syscallJson(const StoredSyscall &record)
{
	const auto &group = *record.key.category;
	const auto &diagnostic = record.key.diagnostic->first;
	const auto &fields = record.fields;
	Json arguments = Json::array();
	for (const uint64_t argument : fields.args)
	{
		arguments.push_back(hexOf(argument));
	}
	Json out = Json{ { "id", fields.id },
		{ "seq", fields.seq },
		{ "phase", group.phase },
		{ "tid", fields.tid },
		{ "svc", hexOf(fields.svc_address) },
		{ "name", group.name },
		{ "number", fields.number },
		{ "args", std::move(arguments) },
		{ "result", hexOf(fields.result) },
		{ "support", supportName(group.support) },
		{ "detail", record.detail } };
	if (!diagnostic.degraded_reason.empty())
	{
		out["degraded_reason"] = diagnostic.degraded_reason;
	}
	if (!diagnostic.missing_path.empty())
	{
		out["missing_path"] = diagnostic.missing_path;
	}
	return out;
}

struct SyscallSummary
{
	SupportCounts by_support;
	std::map<std::string, uint64_t> by_phase{ { "prepare", 0 }, { "run", 0 }, { "call", 0 } };
	// By name, a degraded one by name and reason: one syscall can be degraded
	// for more than one reason, and the reason is what is looked into.
	std::map<std::string, uint64_t> unsupported;
	std::map<std::pair<std::string, std::string>, uint64_t> degraded;
	// The paths looked for and not there, in the order first asked: where a
	// run began to miss files is read from the first of them.
	// Path storage belongs to the input records and outlives this summary.
	struct MissingPath
	{
		std::string_view path;
		uint64_t count = 0;
		std::set<std::string> calls;
	};
	std::vector<MissingPath> missing;
	std::map<std::string_view, size_t> place_of;

	// A group contributes the same counts as its individual records.
	void add(const auto &record, const std::string &reason, const std::string &path, uint64_t weight = 1)
	{
		by_support.count(record.support, weight);
		by_phase[record.phase] += weight;
		if (record.support == 1)
		{
			degraded[{ record.name, reason }] += weight;
		}
		else if (record.support == 2)
		{
			unsupported[record.name] += weight;
		}
		if (!path.empty())
		{
			auto found = place_of.find(path);
			if (found == place_of.end())
			{
				found = place_of.emplace(path, missing.size()).first;
				missing.push_back(MissingPath{ path, 0, {} });
			}
			MissingPath &asked_for = missing[found->second];
			asked_for.count += weight;
			asked_for.calls.insert(record.name);
		}
	}

	[[nodiscard]] Json json() const
	{
		Json not_in_full = Json::array();
		for (const auto &[name, times] : unsupported)
		{
			not_in_full.push_back(Json{ { "name", name }, { "count", times } });
		}
		Json partly = Json::array();
		for (const auto &[name_and_reason, times] : degraded)
		{
			partly.push_back(Json{ { "name", name_and_reason.first },
				{ "count", times },
				{ "reason", name_and_reason.second } });
		}
		// Every path is named, in the order first asked.
		Json absent = Json::array();
		for (size_t place = 0; place < missing.size(); ++place)
		{
			Json calls = Json::array();
			for (const std::string &call : missing[place].calls)
			{
				calls.push_back(call);
			}
			absent.push_back(Json{ { "path", missing[place].path }, { "count", missing[place].count }, { "calls", std::move(calls) } });
		}
		Json result{ { "by_support", by_support.json() }, { "by_phase", by_phase },
			{ "missing_paths", missing.size() },
			{ "clean", unsupported.empty() && degraded.empty() && missing.empty() } };
		result["degraded"] = std::move(partly);
		result["unsupported"] = std::move(not_in_full);
		result["missing"] = std::move(absent);
		return result;
	}
};

} // namespace

Json summarizeSyscalls(const SyscallRecord *records, const size_t count)
{
	SyscallSummary summary;
	for (size_t index = 0; index < count; ++index)
	{
		const auto &record = records[index];
		summary.add(record, record.degraded_reason, record.missing_path);
	}
	return summary.json();
}

InstanceSource::InstanceSource(runtime::RuntimeInstance &instance, std::string name)
	: instance_(instance)
	, name_(std::move(name))
{
}

std::vector<uint8_t> InstanceSource::read(uint64_t address, size_t size) const
{
	// readMemory is the host's view: it answers the bytes of a page the guest
	// may not read (the gap with no access that a linker leaves between a
	// library's segments). The read ends at the first page without read
	// permission, as it ends where the memory does.
	const uint64_t wanted = size > UINT64_MAX - address ? UINT64_MAX : address + size;
	uint64_t end = wanted;
	for (uint64_t page = address & ~(runtime::kGuestPageSize - 1); page < end; page += runtime::kGuestPageSize)
	{
		if ((instance_.permissionsAt(GuestVA{ page }) & runtime::PermRead) == 0)
		{
			end = page;
			break;
		}
	}
	if (end <= address)
	{
		return {};
	}
	size = static_cast<size_t>(end - address);
	std::vector<uint8_t> out(size);
	if (instance_.readMemory(GuestVA{ address }, out.data(), size).ok())
	{
		return out;
	}
	// An instance's read fails as a whole when one byte of the range is not
	// mapped, so where the memory ends is looked for by halving: `low` bytes
	// are readable, `high` are not.
	size_t low = 0;
	size_t high = size;
	while (high - low > 1)
	{
		const size_t middle = low + (high - low) / 2;
		if (instance_.readMemory(GuestVA{ address }, out.data(), middle).ok())
		{
			low = middle;
		}
		else
		{
			high = middle;
		}
	}
	out.resize(low);
	return out;
}

std::string InstanceSource::describe() const
{
	return "live " + name_;
}

namespace
{

struct CaseTable
{
	std::vector<Case *> entries;
	uint64_t revision = 0;
};

CaseTable &caseTable()
{
	static CaseTable table;
	return table;
}

} // namespace

void setCases(std::vector<Case *> cases)
{
	auto &table = caseTable();
	table.entries = std::move(cases);
	++table.revision;
}

const std::vector<Case *> &cases()
{
	return caseTable().entries;
}

uint64_t caseRevision()
{
	return caseTable().revision;
}

// --- InstanceTools

struct SyscallHistory
{
	static constexpr size_t kBlockSize = 128;

	explicit SyscallHistory(std::optional<uint64_t> budget) : memory_budget(budget) {}

	// The group table points to stable map nodes in first-seen order.
	// Full summaries stay independent of both temporary files.
	std::map<SyscallCategory, CategoryCounts> categories;
	std::vector<SyscallKey> groups;
	std::vector<std::vector<StoredSyscall>> blocks;
	std::unique_ptr<SyscallSpill> spill;
	std::optional<uint64_t> memory_budget;
	uint64_t resident_bytes = 0;
	size_t resident = 0;
	size_t size = 0;
	size_t dropped = 0;
	int storage_error = 0;
	std::string phase = "prepare";
	uint32_t listener = 0;
	bool early = false;

	bool store(SyscallKey key, const runtime::observer::SvcEvent &event)
	{
		const SyscallFields fields{ event.id, event.seq, event.svc_address, event.args, event.result,
			event.tid, event.number };
		// Charge reserved slots, including unused ones, and logical detail
		// bytes. Once the next allocation exceeds the budget, keep a file
		// suffix so each row has a single, stable location.
		const bool new_block = blocks.empty() || blocks.back().size() == kBlockSize;
		const size_t used = new_block ? 0 : blocks.back().size();
		const size_t capacity = new_block ? 0 : blocks.back().capacity();
		const size_t growth = resident < kBlockSize ? std::max<size_t>(4, used * 2) : kBlockSize;
		const size_t next = used < capacity ? capacity : growth;
		const size_t slots = (next - capacity) * sizeof(StoredSyscall);
		const uint64_t left = memory_budget.value_or(UINT64_MAX) - resident_bytes;
		if (spill || slots > left || event.detail.size() > left - slots)
		{
			if (!spill)
			{
				spill = std::make_unique<SyscallSpill>();
			}
			storage_error = spill->append(key.diagnostic->second.group, fields, event.detail);
			return storage_error == 0;
		}

		StoredSyscall row{ key, fields, event.detail };
		if (new_block)
		{
			blocks.emplace_back();
		}
		auto &block = blocks.back();
		block.reserve(next);
		block.push_back(std::move(row));
		resident_bytes += slots + event.detail.size();
		++resident;
		return true;
	}

	void append(const runtime::observer::SvcEvent &event)
	{
		if (storage_error != 0)
		{
			++dropped;
			return;
		}
		const int support = event.support == runtime::observer::SvcSupport::Supported ? 0 :
			event.support == runtime::observer::SvcSupport::Degraded ? 1 : 2;
		auto category = categories.try_emplace(SyscallCategory{ event.name, phase, support }).first;
		auto &counts = category->second;
		auto diagnostic = counts.diagnostics.try_emplace(
			SyscallDiagnostic{ event.degraded_reason, event.missing_path }).first;
		auto &counter = diagnostic->second;
		const SyscallKey key{ &category->first, &*diagnostic };
		if (counter.times == 0)
		{
			// Reserve before storing so publishing the group cannot throw.
			if (groups.size() == groups.capacity())
			{
				groups.reserve(std::max<size_t>(4, groups.size() * 2));
			}
			counter.group = groups.size();
		}
		if (!store(key, event))
		{
			++dropped;
			return;
		}
		if (counter.times == 0)
		{
			groups.push_back(key);
		}
		++counter.times;
		++counts.total;
		++size;
	}

	[[nodiscard]] const StoredSyscall &row(size_t index) const
	{
		return blocks[index / kBlockSize][index % kBlockSize];
	}

	[[nodiscard]] int locate(size_t index, SyscallSpill::Cursor &cursor, SyscallKey &key,
		SyscallSpill::Location &location) const
	{
		if (index < resident)
		{
			key = row(index).key;
			return 0;
		}
		return spill->locate(index - resident, cursor, groups, key, location);
	}
};

namespace
{

std::shared_ptr<SyscallHistory> startHistory(runtime::RuntimeInstance &instance, std::optional<uint64_t> budget)
{
	auto history = std::make_shared<SyscallHistory>(budget);
	// The runtime may be destroyed before a failed prepare returns. The
	// listener owns just the history, never the case, instance or request.
	history->listener = instance.handoffInitialSvcEvents([history](const runtime::observer::SvcEvent &event) {
		try
		{
			history->append(event);
		}
		catch (...)
		{
			++history->dropped;
			throw;
		}
	}, history->dropped);
	return history;
}

} // namespace

bool CasePreparation::begin(runtime::RuntimeInstance &instance)
{
	if (source_ != nullptr || !instance.initialSvcEventsEnabled())
	{
		return false;
	}
	history_ = startHistory(instance, budget_);
	history_->early = true;
	source_ = &instance;
	return true;
}

bool CasePreparation::matches(runtime::RuntimeInstance *instance) const
{
	return source_ ? source_ == instance : !instance || instance->initialSvcEventsEnabled();
}

InstanceTools::InstanceTools(runtime::RuntimeInstance &instance, std::string world,
	std::optional<uint64_t> history_memory_bytes)
	: InstanceTools(instance, std::move(world), CasePreparation(history_memory_bytes))
{
}

InstanceTools::InstanceTools(runtime::RuntimeInstance &instance, std::string world, CasePreparation &&recording)
	: instance_(instance)
	, world_(std::move(world))
	, history_(recording.history_ ? std::move(recording.history_) : startHistory(instance, recording.budget_))
{
	setSyscallPhase("run");
}

InstanceTools::~InstanceTools()
{
	// Hooks go first: their callbacks refer to what is kept here.
	for (const std::unique_ptr<Hook> &hook : hooks_)
	{
		instance_.removeAddressHook(hook->runtime_id);
	}
	instance_.removeSvcListener(history_->listener);
}

void InstanceTools::setSyscallPhase(std::string phase)
{
	history_->phase = std::move(phase);
}

size_t InstanceTools::syscallCount() const
{
	return history_->size;
}

std::optional<Json> InstanceTools::syscallStorage() const
{
	if (!history_->memory_budget)
	{
		return std::nullopt;
	}
	return Json{ { "preparation_mode", history_->early ? "streamed" : "buffered" },
		{ "memory_budget_bytes", *history_->memory_budget }, { "resident_bytes", history_->resident_bytes },
		{ "resident_records", history_->resident }, { "spilled_records", history_->size - history_->resident },
		{ "spill_index_bytes", history_->spill ? sizeof(SyscallSpill::Page) : 0 },
		{ "spill_index_file_bytes", history_->spill ? history_->spill->saved_pages * sizeof(SyscallSpill::Page) : 0 },
		{ "file_bytes", history_->spill ? history_->spill->bytes : 0 } };
}

std::optional<ToolError> InstanceTools::syscallHistoryError() const
{
	if (history_->dropped == 0)
	{
		return std::nullopt;
	}
	Json detail{ { "world", world_ }, { "step", "syscall_history" },
		{ "recorded", syscallCount() }, { "history_dropped", history_->dropped } };
	if (history_->storage_error != 0)
	{
		detail["history_storage_error"] = std::strerror(history_->storage_error);
	}
	return fail(Code::CaseFailed, "syscall history is incomplete", std::move(detail));
}

Outcome<uint64_t> InstanceTools::syscallTotal(const std::string &name, const std::string &support,
	const std::string &phase, uint64_t from) const
{
	if (auto error = syscallHistoryError())
	{
		return *error;
	}
	uint64_t total = syscallCount();
	if (!name.empty() || !support.empty() || !phase.empty())
	{
		total = 0;
		for (const auto &[category, counts] : history_->categories)
		{
			if (selectedSyscall(category, name, support, phase))
			{
				total += counts.total;
			}
		}
	}
	if (from >= total)
	{
		return syscallRangeError(world_, from, total, syscallCount());
	}
	return total;
}

Outcome<Json> InstanceTools::syscalls(const std::string &name, const std::string &support, const std::string &phase,
	uint64_t from, uint64_t count, const Where &where) const
{
	return collectSyscalls(name, support, phase, from, count, where, nullptr);
}

Outcome<Json> InstanceTools::exportSyscalls(const std::string &name, const std::string &support, const std::string &phase,
	uint64_t from, uint64_t count, RecordFile &file, const Where &where) const
{
	return collectSyscalls(name, support, phase, from, count, where, &file);
}

Outcome<Json> InstanceTools::collectSyscalls(const std::string &name, const std::string &support, const std::string &phase,
	uint64_t from, uint64_t count, const Where &where, RecordFile *file) const
{
	if (auto error = syscallHistoryError())
	{
		return *error;
	}
	std::map<std::string, uint64_t> by_name;
	SupportCounts by_support;
	uint64_t total = 0;
	for (const auto &[category, counts] : history_->categories)
	{
		by_name[category.name] += counts.total;
		by_support.count(category.support, counts.total);
		if (selectedSyscall(category, name, support, phase))
		{
			total += counts.total;
		}
	}
	if (from >= total)
	{
		return syscallRangeError(world_, from, total, syscallCount());
	}

	const bool all = total == syscallCount();
	const uint64_t length = recordEnd(from, count, total) - from;
	uint64_t skip = all ? 0 : from;
	uint64_t emitted = 0;
	Json list = Json::array();
	StoredSyscall scratch;
	SyscallSpill::Cursor cursor;
	for (size_t index = all ? from : 0; index < syscallCount() && emitted < length; ++index)
	{
		SyscallSpill::Location location{};
		if (const int error = history_->locate(index, cursor, scratch.key, location))
		{
			return fail(Code::CaseFailed, "cannot read syscall history index",
				Json{ { "world", world_ }, { "step", "syscall_history" }, { "index", index },
					{ "history_storage_error", std::strerror(error) } });
		}
		if (!all && !selectedSyscall(*scratch.key.category, name, support, phase))
		{
			continue;
		}
		if (skip != 0)
		{
			--skip;
			continue;
		}
		if (index >= history_->resident)
		{
			const int error = history_->spill->read(location, scratch);
			if (error != 0)
			{
				return fail(Code::CaseFailed, "cannot read syscall history",
					Json{ { "world", world_ }, { "step", "syscall_history" }, { "index", index },
						{ "history_storage_error", std::strerror(error) } });
			}
		}
		const auto &record = index < history_->resident ? history_->row(index) : scratch;
		Json out = syscallJson(record);
		out["svc_in"] = where(record.fields.svc_address);
		if (file != nullptr)
		{
			auto written = file->write(out);
			if (!written.ok())
			{
				return written.error();
			}
		}
		else
		{
			list.push_back(std::move(out));
		}
		++emitted;
	}
	Json result{ { "world", world_ }, { "recorded", syscallCount() }, { "total", total },
		{ "from", hexOf(from) }, { "count", emitted }, { "by_name", by_name }, { "by_support", by_support.json() } };
	if (file == nullptr)
	{
		result["syscalls"] = std::move(list);
	}
	return result;
}

Json InstanceTools::syscallSummary(const size_t from, const size_t count) const
{
	// The built-in ART child owns a separate runtime and does not feed this history.
	constexpr auto scope = "mcp_instance_only";
	SyscallSummary summary;
	if (from == 0 && count >= syscallCount())
	{
		for (const auto &row : history_->groups)
		{
			const auto &[diagnostic, counter] = *row.diagnostic;
			summary.add(*row.category, diagnostic.degraded_reason, diagnostic.missing_path, counter.times);
		}
	}
	else
	{
		// A slice may have a different first-path order from the whole run.
		const size_t begin = std::min(from, syscallCount());
		const size_t end = begin + std::min(count, syscallCount() - begin);
		SyscallSpill::Cursor cursor;
		for (size_t index = begin; index < end; ++index)
		{
			SyscallKey row{};
			SyscallSpill::Location location{};
			if (const int error = history_->locate(index, cursor, row, location))
			{
				// The guest operation already ran. Report the summary failure
				// without returning partial counts or suggesting a retry.
				return Json{ { "scope", scope }, { "clean", false }, { "history_error_index", index },
					{ "history_storage_error", std::strerror(error) } };
			}
			const auto &diagnostic = row.diagnostic->first;
			summary.add(*row.category, diagnostic.degraded_reason, diagnostic.missing_path);
		}
	}
	Json result = summary.json();
	result["scope"] = scope;
	if (history_->dropped != 0)
	{
		result["history_dropped"] = history_->dropped;
		if (history_->storage_error != 0)
		{
			result["history_storage_error"] = std::strerror(history_->storage_error);
		}
		result["clean"] = false;
	}
	return result;
}

Json InstanceTools::hookSummary() const
{
	uint64_t hits = 0;
	uint64_t recorded = 0;
	for (const std::unique_ptr<Hook> &hook : hooks_)
	{
		hits += hook->hits;
		recorded += hook->records.size();
	}
	return Json{ { "count", hooks_.size() }, { "hits", hits }, { "recorded", recorded } };
}

Outcome<Json> InstanceTools::addHook(uint64_t address, uint64_t limit, bool stop)
{
	if (stop && limit == 0)
	{
		return fail(Code::BadArgument, "field 'count' must be positive when 'stop' is true: an unlimited hook has no stop hit",
			Json{ { "world", world_ }, { "count", hexOf(limit) }, { "stop", stop } });
	}
	std::unique_ptr<Hook> hook(new Hook);
	hook->id = next_hook_id_++;
	hook->address = address;
	hook->limit = limit;
	hook->stop = stop;
	// The callback refers to the hook by its place, which does not move:
	// the hooks are kept by pointer.
	Hook *slot = hook.get();
	auto hooked = instance_.addAddressHook(GuestVA{ address }, [slot](runtime::observer::HookContext &context) {
		++slot->hits;
		if (slot->limit == 0 || slot->records.size() < slot->limit)
		{
			HookHit hit;
			hit.tid = context.tid();
			for (size_t index = 0; index < hit.registers.size(); ++index)
			{
				hit.registers[index] = context.readX(static_cast<int>(index));
			}
			hit.sp = context.readSp();
			hit.lr = context.lr();
			slot->records.push_back(hit);
		}
		if (slot->stop && slot->hits >= slot->limit)
		{
			context.requestStop();
		}
	});
	if (!hooked.ok())
	{
		return fail(Code::HookFailed, "the runtime did not take the hook: " + hooked.error().message,
			Json{ { "world", world_ }, { "address", hexOf(address) } });
	}
	hook->runtime_id = hooked.value();
	Json out = Json{ { "world", world_ },
		{ "id", hexOf(hook->id) },
		{ "address", hexOf(address) },
		{ "count", limit },
		{ "stop", stop } };
	hooks_.push_back(std::move(hook));
	return out;
}

Outcome<Json> InstanceTools::hooks(uint64_t id, uint64_t from, uint64_t count, const Where &where) const
{
	Json list = Json::array();
	if (id == 0)
	{
		for (const std::unique_ptr<Hook> &hook : hooks_)
		{
			list.push_back(Json{ { "id", hexOf(hook->id) },
				{ "address", hexOf(hook->address) },
				{ "address_in", where(hook->address) },
				{ "hits", hook->hits },
				{ "count", hook->limit },
				{ "recorded", hook->records.size() },
				{ "stop", hook->stop } });
		}
		return Json{ { "world", world_ }, { "hooks", std::move(list) } };
	}
	for (const std::unique_ptr<Hook> &hook : hooks_)
	{
		if (hook->id != id)
		{
			continue;
		}
		if (from >= hook->records.size())
		{
			return fail(Code::OutOfRange,
				"hook " + hexOf(id) + " recorded " + std::to_string(hook->records.size()) + " hits; 'from' is " + hexOf(from),
				Json{ { "world", world_ }, { "id", hexOf(id) }, { "hits", hook->hits }, { "from", hexOf(from) } });
		}
		const uint64_t end = recordEnd(from, count, static_cast<uint64_t>(hook->records.size()));
		Json records = Json::array();
		for (uint64_t index = from; index < end; ++index)
		{
			const HookHit &hit = hook->records[static_cast<size_t>(index)];
			Json registers = Json::array();
			Json registers_in = Json::array();
			for (const uint64_t value : hit.registers)
			{
				registers.push_back(hexOf(value));
				registers_in.push_back(where(value));
			}
			records.push_back(Json{ { "index", hexOf(index) },
				{ "tid", hit.tid },
				{ "registers", std::move(registers) }, // x0 .. x8
				{ "registers_in", std::move(registers_in) },
				{ "sp", hexOf(hit.sp) },
				{ "sp_in", where(hit.sp) },
				{ "lr", hexOf(hit.lr) },
				{ "lr_in", where(hit.lr) } });
		}
		return Json{ { "world", world_ },
			{ "id", hexOf(id) },
			{ "address", hexOf(hook->address) },
			{ "hits", hook->hits },
			{ "recorded", hook->records.size() },
			{ "from", hexOf(from) },
			{ "count", end - from },
			{ "records", std::move(records) } };
	}
	return fail(Code::HookUnknown, "no hook " + hexOf(id) + " in world '" + world_ + "'",
		Json{ { "world", world_ }, { "id", hexOf(id) } });
}

Outcome<Json> InstanceTools::removeHook(uint64_t id)
{
	for (auto hook = hooks_.begin(); hook != hooks_.end(); ++hook)
	{
		if ((*hook)->id != id)
		{
			continue;
		}
		const bool removed = instance_.removeAddressHook((*hook)->runtime_id);
		Json out = Json{ { "world", world_ },
			{ "id", hexOf(id) },
			{ "address", hexOf((*hook)->address) },
			{ "hits", (*hook)->hits },
			{ "removed_from_runtime", removed } };
		hooks_.erase(hook);
		return out;
	}
	return fail(Code::HookUnknown, "no hook " + hexOf(id) + " in world '" + world_ + "'",
		Json{ { "world", world_ }, { "id", hexOf(id) } });
}

Outcome<std::vector<uint8_t> > InstanceTools::readMapped(uint64_t address, size_t size) const
{
	// A page the guest may not read has no bytes to compare with or to keep
	// as "before": readMemory would answer zeros there, the host's view.
	const std::vector<std::string> pages = pagePermissions(address, size);
	for (const std::string &page : pages)
	{
		if (page.find('r') == std::string::npos)
		{
			return fail(Code::Unreadable,
				"a page of " + hexOf(address) + " +" + hexOf(size) + " is '" + page +
					"' in the instance: the guest could not read it, and there are no bytes there to go by",
				Json{ { "world", world_ }, { "address", hexOf(address) }, { "size", hexOf(size) },
					{ "page_permissions", pages } });
		}
	}
	std::vector<uint8_t> out(size);
	auto read = instance_.readMemory(GuestVA{ address }, out.data(), size);
	if (!read.ok())
	{
		return fail(Code::Unmapped,
			hexOf(address) + " +" + hexOf(size) + " was not read from world '" + world_ + "': " + read.error().message,
			Json{ { "world", world_ }, { "address", hexOf(address) }, { "size", hexOf(size) },
				{ "page_permissions", pages } });
	}
	return out;
}

std::vector<std::string> InstanceTools::pagePermissions(uint64_t address, size_t size) const
{
	std::vector<std::string> out;
	const uint64_t first = address & ~(runtime::kGuestPageSize - 1);
	const uint64_t last = (size == 0 ? address : address + size - 1) & ~(runtime::kGuestPageSize - 1);
	for (uint64_t page = first; page <= last; page += runtime::kGuestPageSize)
	{
		out.push_back(permissionText(instance_.permissionsAt(GuestVA{ page })));
	}
	return out;
}

Outcome<std::monostate> InstanceTools::writable(uint64_t address, size_t size) const
{
	// Every page must be one the guest could write or execute. A page it may
	// only read, or may not touch, is not written behind its back.
	const std::vector<std::string> pages = pagePermissions(address, size);
	for (const std::string &page : pages)
	{
		if (page.find('w') == std::string::npos && page.find('x') == std::string::npos)
		{
			return fail(Code::NotWritable,
				"a page of " + hexOf(address) + " +" + hexOf(size) + " is '" + page +
					"' in the instance: the guest could not write it, and neither does this",
				Json{ { "world", world_ }, { "address", hexOf(address) }, { "size", hexOf(size) },
					{ "page_permissions", pages } });
		}
	}
	return Outcome<std::monostate>(std::monostate{});
}

Outcome<Json> InstanceTools::write(uint64_t address, const std::vector<uint8_t> &bytes, const std::string &note)
{
	Outcome<std::monostate> may = writable(address, bytes.size());
	if (!may.ok())
	{
		return may.error();
	}
	Outcome<std::vector<uint8_t> > before = readMapped(address, bytes.size());
	if (!before.ok())
	{
		return before.error();
	}
	auto written = instance_.writeMemory(GuestVA{ address }, bytes.data(), bytes.size());
	if (!written.ok())
	{
		return fail(Code::WriteFailed, "writing " + hexOf(address) + " failed: " + written.error().message,
			Json{ { "world", world_ }, { "address", hexOf(address) }, { "size", hexOf(bytes.size()) } });
	}
	// Read back: a write that did not take is said so, not assumed.
	Outcome<std::vector<uint8_t> > after = readMapped(address, bytes.size());
	if (!after.ok() || after.value() != bytes)
	{
		return fail(Code::WriteFailed, "the bytes at " + hexOf(address) + " are not what was written",
			Json{ { "world", world_ }, { "address", hexOf(address) },
				{ "written", spacedHex(bytes) },
				{ "there", after.ok() ? spacedHex(after.value()) : after.error().message } });
	}
	Json pages_json = Json::array();
	for (const std::string &page : pagePermissions(address, bytes.size()))
	{
		pages_json.push_back(page);
	}
	writes_.push_back(Write{ address, std::move(before).value(), bytes, note });
	return Json{ { "world", world_ },
		{ "address", hexOf(address) },
		{ "size", hexOf(bytes.size()) },
		{ "before", spacedHex(writes_.back().before) },
		{ "after", spacedHex(bytes) },
		{ "page_permissions", std::move(pages_json) },
		{ "writes", writes_.size() } };
}

Json InstanceTools::writes(const Where &where) const
{
	Json list = Json::array();
	for (size_t index = 0; index < writes_.size(); ++index)
	{
		const Write &write = writes_[index];
		list.push_back(Json{ { "index", hexOf(index) },
			{ "address", hexOf(write.address) },
			{ "address_in", where(write.address) },
			{ "size", hexOf(write.after.size()) },
			{ "before", spacedHex(write.before) },
			{ "after", spacedHex(write.after) },
			{ "note", write.note } });
	}
	return Json{ { "world", world_ }, { "count", writes_.size() }, { "writes", std::move(list) } };
}

// --- LiveInstances

bool LiveInstances::add(std::string world, std::unique_ptr<CaseSession> session,
	std::optional<uint64_t> history_memory_bytes)
{
	return add(std::move(world), std::move(session), CasePreparation(history_memory_bytes));
}

bool LiveInstances::add(std::string world, std::unique_ptr<CaseSession> session, CasePreparation &&recording)
{
	if (by_world_.count(world) != 0)
	{
		return false;
	}
	if (session->instance() != nullptr)
	{
		tools_.emplace(world, std::make_unique<InstanceTools>(*session->instance(), world, std::move(recording)));
	}
	by_world_.emplace(std::move(world), std::move(session));
	return true;
}

CaseSession *LiveInstances::find(const std::string &world)
{
	const auto found = by_world_.find(world);
	return found == by_world_.end() ? nullptr : found->second.get();
}

const CaseSession *LiveInstances::find(const std::string &world) const
{
	const auto found = by_world_.find(world);
	return found == by_world_.end() ? nullptr : found->second.get();
}

InstanceTools *LiveInstances::tools(const std::string &world)
{
	const auto found = tools_.find(world);
	return found == tools_.end() ? nullptr : found->second.get();
}

std::unique_ptr<CaseSession> LiveInstances::take(const std::string &world)
{
	// What is kept beside the instance goes while the instance is still
	// there: it holds hooks and a listener that must be removed from it.
	tools_.erase(world);
	const auto found = by_world_.find(world);
	if (found == by_world_.end())
	{
		return nullptr;
	}
	std::unique_ptr<CaseSession> session = std::move(found->second);
	by_world_.erase(found);
	return session;
}

std::vector<std::string> LiveInstances::worlds() const
{
	std::vector<std::string> out;
	for (const auto &[world, session] : by_world_)
	{
		out.push_back(world);
	}
	return out;
}

std::optional<size_t> destroyWorld(AddressBook &book, const std::string &world)
{
	auto session = live().take(world);
	if (!session) return std::nullopt;
	return book.removeWorld(world);
}

LiveInstances &live()
{
	static LiveInstances instances;
	return instances;
}

} // namespace duckemu::mcp
