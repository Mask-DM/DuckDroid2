// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/java_history.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <iterator>
#include <sys/stat.h>
#include <unistd.h>

#include "mcp/art_method_trace.hpp"
#include "runtime/observer/run_monitor.hpp"

namespace duckemu::mcp
{

JavaHistory::File::~File()
{
	if (fd >= 0) close(fd);
}

Outcome<std::shared_ptr<JavaHistory>> JavaHistory::create(const std::filesystem::path &env, bool methods)
{
	auto failed = [] {
		return fail(Code::CaseFailed, "cannot create private Java history under analysis/",
			Json{ { "step", "java_history" } });
	};
	const auto dir = env / "analysis";
	if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) return failed();
	const int parent = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (parent < 0) return failed();
	struct Close { int fd; ~Close() { close(fd); } } cleanup{ parent };
	struct stat info{};
	if (fstat(parent, &info) || info.st_uid != geteuid() || (info.st_mode & 0077)) return failed();

	auto history = std::shared_ptr<JavaHistory>(new JavaHistory);
	auto &calls = history->calls_;
	auto &trace = history->methods_;
	std::string path = "/proc/self/fd/" + std::to_string(parent) + "/java-XXXXXX.jsonl";
	calls.fd = mkostemps(path.data(), 6, O_CLOEXEC);
	if (calls.fd < 0) return failed();
	calls.name = std::filesystem::path(path).filename().string();
	if (methods)
	{
		trace.name = calls.name.substr(0, calls.name.size() - 6) + ".tsv";
		auto &vm = history->vm_;
		vm.name = "vm-" + calls.name.substr(std::string_view("java-").size());
		constexpr int flags = O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
		trace.fd = openat(parent, trace.name.c_str(), flags, 0600);
		if (trace.fd >= 0) vm.fd = openat(parent, vm.name.c_str(), flags, 0600);
		if (vm.fd < 0)
		{
			if (trace.fd >= 0) unlinkat(parent, trace.name.c_str(), 0);
			unlinkat(parent, calls.name.c_str(), 0);
			return failed();
		}
	}
	return history;
}

bool JavaHistory::File::append(std::string_view chunk, size_t added)
{
	if (chunk.size() > limit - bytes) capped = true;
	if (capped || error)
	{
		dropped += added;
		return false;
	}
	const size_t length = chunk.size();
	while (!chunk.empty())
	{
		const auto n = write(fd, chunk.data(), chunk.size());
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0)
		{
			error = n < 0 ? errno : EIO;
			dropped += added;
			// Only complete records are addressable via MCP.
			if (chunk.size() != length && ftruncate(fd, bytes) != 0) error = errno;
			return false;
		}
		chunk.remove_prefix(n);
	}
	bytes += length;
	rows += added;
	return true;
}

Json JavaHistory::File::summary() const
{
	return Json{ { "file", name }, { "bytes", bytes }, { "rows", rows }, { "limit_bytes", limit },
		{ "dropped", dropped }, { "capped", capped }, { "write_errno", error } };
}

// Track only archived rows. A call with no observed exit can still be in flight.
void JavaHistory::CallPairs::record(const Json &row)
{
	const auto id = row.at("call_id").get<uint64_t>();
	// IDs are allocated across threads. A repeated live ID in this phase
	// is ambiguous even if the two exits can be distinguished by tid.
	auto sameId = [&](const Entry &entry) {
		return entry.id == id && entry.identity.at("phase") == row.at("phase");
	};
	const auto &event = row.at("event");
	if (event == "call")
	{
		++entered;
		if (std::any_of(pending.begin(), pending.end(), sameId)) duplicate = true;
		if (pending.size() == 512)
		{
			pending.pop_front();
			++evicted;
		}
		Json identity;
		for (auto key : { "seq", "receive_seq", "tid", "phase", "method", "signature", "parent_call_id", "enclosing_open_id" })
			if (row.contains(key)) identity[key] = row.at(key);
		pending.push_back({ id, std::move(identity) });
		return;
	}

	if (event == "return") ++returned;
	else if (event == "throw") ++thrown;
	else ++errors;
	const auto it = std::find_if(pending.rbegin(), pending.rend(), [&](const Entry &entry) {
		const auto &in = entry.identity;
		if (!sameId(entry) || in.at("tid") != row.at("tid") || in.at("method") != row.at("method")) return false;
		for (auto key : { "signature", "parent_call_id", "enclosing_open_id" })
			if (in.contains(key) && row.contains(key) && in.at(key) != row.at(key)) return false;
		return true;
	});
	if (it == pending.rend()) ++unmatched_exits;
	else pending.erase(std::next(it).base());
}

Json JavaHistory::CallPairs::summary(const char *scope) const
{
	Json recent = Json::array();
	for (auto it = pending.rbegin(); it != pending.rend() && recent.size() < 8; ++it)
	{
		// Limit each escaped name to 128 bytes plus quotes. The full name is in the row at seq.
		Json brief{ { "call_id", it->id } };
		for (auto key : { "seq", "receive_seq", "tid", "parent_call_id", "enclosing_open_id" })
			if (it->identity.contains(key)) brief[key] = it->identity.at(key);
		for (auto key : { "phase", "method" })
			if (it->identity.at(key).dump().size() <= 128 + 2) brief[key] = it->identity.at(key);
		recent.push_back(std::move(brief));
	}
	return Json{ { "scope", scope }, { "entered", entered }, { "returned", returned }, { "thrown", thrown },
		{ "errors", errors }, { "unmatched_count", pending.size() + evicted }, { "unmatched_exits", unmatched_exits },
		{ "evicted", evicted }, { "pairing_incomplete", incomplete() }, { "unmatched", std::move(recent) } };
}

Json JavaHistory::callsSummary() const
{
	auto out = calls_.summary();
	const bool incomplete = unclassified_ || calls_.dropped || service_.incomplete() ||
		dex_.incomplete() || jni_.incomplete();
	out["pairing"] = { { "pairing_incomplete", incomplete }, { "service", service_.summary("host_app_service_call") },
		{ "dex", dex_.summary("jvmti_method_events") }, { "jni", jni_.summary("art_exchange") } };
	return out;
}

Json JavaHistory::vmSummary() const
{
	auto out = vm_.summary();
	for (const auto &[event, count] : vm_counts_) out[event] = count;
	out["unmatched_count"] = loads_.size() + evicted_loads_;
	out["unmatched_exits"] = unmatched_exits_;
	out["evicted"] = evicted_loads_;
	out["pairing_incomplete"] = unclassified_ || pairing_incomplete_ || unmatched_exits_ || evicted_loads_ || vm_.dropped;
	auto &recent = out["unmatched"] = Json::array();
	for (auto it = loads_.rbegin(); it != loads_.rend() && recent.size() < 8; ++it)
		recent.push_back(it->brief);
	return out;
}

// Pair only rows committed to the VM file. Missing exits are expected in a
// live snapshot or an interrupted process and do not establish an error.
void JavaHistory::trackLoad(const Json &row, bool opening)
{
	const auto id = row.at("open_id").get<uint64_t>();
	const auto &method = row.at("method").get_ref<const std::string &>();
	const auto &signature = row.at("signature").get_ref<const std::string &>();
	if (opening)
	{
		if (std::any_of(loads_.begin(), loads_.end(), [id](const Load &load) { return load.id == id; }))
			pairing_incomplete_ = true;
		// Bound retained strings even when repeated opens never receive exits.
		if (loads_.size() == 512)
		{
			loads_.pop_front();
			++evicted_loads_;
		}
		Json brief;
		for (auto key : { "seq", "receive_seq", "tid", "open_id", "event", "parent_call_id", "enclosing_open_id", "parent_dex_pc" })
			if (row.contains(key)) brief[key] = row.at(key);
		loads_.push_back({ id, method, signature, std::move(brief) });
		return;
	}

	const auto expected = row.at("event") == "dex_exit" ? "dex_open" : "native_load";
	const auto it = std::find_if(loads_.rbegin(), loads_.rend(), [&](const Load &load) {
		return load.id == id && load.brief.at("event") == expected &&
			load.brief.at("tid") == row.at("tid") && load.brief.at("parent_call_id") == row.at("parent_call_id") &&
			(!load.brief.contains("enclosing_open_id") || !row.contains("enclosing_open_id") ||
				load.brief.at("enclosing_open_id") == row.at("enclosing_open_id")) &&
			load.method == method && load.signature == signature;
	});
	if (it == loads_.rend()) ++unmatched_exits_;
	else loads_.erase(std::next(it).base());
}

Json JavaHistory::summary() const
{
	std::lock_guard lock(mutex_);
	Json out{ { "directory", "analysis" }, { "calls", callsSummary() }, { "invalid_packets", invalid_ } };
	if (methods_.fd >= 0)
	{
		out["methods"] = methods_.summary();
		out["vm"] = vmSummary();
		out["dex"] = { { "observer", dex_status_ }, { "entered", dex_.entered }, { "returned", dex_.returned },
			{ "unwound", dex_.thrown }, { "unavailable_results", unknown_ } };
	}
	return out;
}

void JavaHistory::record(std::string_view packet)
{
	std::lock_guard lock(mutex_);
	if (packet.size() > 4096)
	{
		++calls_.dropped;
		unclassified_ = true;
		return;
	}
	auto data = Json::parse(packet, nullptr, false);
	auto text = [&](const char *key) { return data.contains(key) && data.at(key).is_string(); };
	auto number = [&](const char *key) { return data.contains(key) && data.at(key).is_number_unsigned(); };
	if (!text("phase"))
	{
		unclassified_ = true;
		++invalid_;
		return;
	}
	// ServiceCall labels events by startup phase, including framework and self_check.
	const auto &phase = data.at("phase");
	const bool vm = phase == "vm";
	auto &file = vm ? vm_ : calls_;
	auto *pairs = vm ? nullptr : phase == "dex" ? &dex_ : phase == "jni" ? &jni_ : &service_;
	bool &lost = vm ? pairing_incomplete_ : pairs->lost;
	if (!text("event") || !number("tid") ||
		(data.contains("enclosing_open_id") && !number("enclosing_open_id")) ||
		((data.contains("parent_dex_pc") || data.contains("dex_pc")) && !vm))
	{
		lost = true;
		++invalid_;
		return;
	}
	if (file.capped || file.error)
	{
		lost = true;
		++file.dropped;
		return;
	}
	const auto &event = data.at("event").get_ref<const std::string &>();
	const bool opening = event == "dex_open" || event == "native_load";
	auto counter = vm_counts_.end();
	if (vm)
	{
		// VM observations have their own sequence. An unmatched exit is still evidence.
		counter = vm_counts_.find(event);
		const auto valid = [&] {
			if (vm_.fd < 0 || counter == vm_counts_.end() || !number("parent_call_id")) return false;
			if (data.contains("dex_pc") && ((event != "exception" && event != "exception_catch") ||
				!number("dex_pc") || data.at("dex_pc").get<uint64_t>() >= UINT32_MAX)) return false;
			if (data.contains("parent_dex_pc") && (!opening || data.at("parent_call_id") == 0 ||
				!number("parent_dex_pc") || data.at("parent_dex_pc").get<uint64_t>() > UINT32_MAX)) return false;
			if (event == "class_prepare")
			{
				if (!text("class") || !data.contains("loader_hash")) return false;
				const auto &hash = data.at("loader_hash");
				return hash.is_number_unsigned() ? hash.get<uint64_t>() <= INT32_MAX :
					hash.is_number_integer() && hash.get<int64_t>() >= INT32_MIN;
			}
			if (!text("method") || !text("signature")) return false;
			if (event == "exception_catch")
				return text("exception") && !data.contains("predicted_catch") && !data.contains("lookup_class");
			if (event == "exception")
				return text("exception") && data.contains("predicted_catch") && data.at("predicted_catch").is_boolean();
			if (!number("open_id") || data.at("open_id") == 0) return false;
			if (opening) return true;
			if (!text("outcome")) return false;
			const auto &outcome = data.at("outcome");
			return outcome == "returned" || outcome == "null" || outcome == "throw";
		};
		if (!valid())
		{
			lost = true;
			++invalid_;
			return;
		}
	}
	else if (!text("method") || !number("call_id") || data.at("call_id") == 0 ||
		(data.contains("parent_call_id") && !number("parent_call_id")) ||
		(data.contains("signature") && !text("signature")) ||
		!((event == "call" && data.contains("args")) ||
		  (event == "throw" && (data.contains("exception") || data.contains("result"))) ||
		  ((event == "return" || event == "error") && data.contains("result"))))
	{
		lost = true;
		++invalid_;
		return;
	}
	data["seq"] = file.rows + 1;
	// Serialize both streams at the receiver. Only successful appends consume a number.
	data["receive_seq"] = calls_.rows + vm_.rows + 1;
	const auto received = Clock::now();
	data["elapsed_us"] = std::chrono::duration_cast<std::chrono::microseconds>(received - start_).count();
	data["mono_us"] = std::chrono::duration_cast<std::chrono::microseconds>(received.time_since_epoch()).count();
	if (!file.append(data.dump() + '\n', 1))
	{
		lost = true;
		return;
	}
	if (vm)
	{
		++counter->second;
		if (opening || event == "dex_exit" || event == "native_exit") trackLoad(data, opening);
		return;
	}
	pairs->record(data);
	if (phase == "dex")
	{
		if (event == "return" && data.at("result").contains("unavailable")) ++unknown_;
	}
	else if (data.at("method") == "org.duckdroid.art.HostAppProcess.nativeStartDexEvents")
	{
		if (event == "call") dex_status_ = "requested";
		else dex_status_ = event == "return" && data.at("result") == 0 ? "enabled" : "unavailable";
	}
}

// One synchronous decoder writes the method stream after the first request.
// Flush chunks, keeping the last complete line as the end of each chunk.
void JavaHistory::methodLine(std::string_view line)
{
	std::lock_guard lock(mutex_);
	if (line == artMethodHeader)
	{
		methods_.append(line, 0);
		return;
	}
	if (methods_.error || methods_.capped)
	{
		++methods_.dropped;
		return;
	}
	pending_.append(line);
	++pending_rows_;
	if (pending_.size() >= 65536)
	{
		methods_.append(pending_, pending_rows_);
		pending_.clear();
		pending_rows_ = 0;
	}
}

void JavaHistory::finishMethods()
{
	std::lock_guard lock(mutex_);
	methods_.append(pending_, pending_rows_);
	pending_.clear();
	pending_rows_ = 0;
}

static Outcome<Json> readPage(int fd, size_t bytes, std::string_view stream, std::string_view header,
	uint64_t offset, uint64_t count, HistoryPage mode, Json source, size_t invalid = 0)
{
	if (count == 0 || count > 256) return fail(Code::BadArgument, "count must be 1..256");
	auto bad = [] { return fail(Code::BadArgument, "cursor must be a row boundary within the selected stream"); };
	auto incomplete = [] { return fail(Code::CaseFailed, "no complete row in Java history page"); };
	const bool reverse = mode != HistoryPage::Forward;
	const size_t first = bytes ? header.size() : 0;
	if (mode == HistoryPage::Tail) offset = bytes;
	if (!offset) offset = first;
	if (offset < first || offset > bytes) return bad();

	// Resolve both directions against a single bounded snapshot on the open descriptor.
	constexpr size_t window = 256 * 1024;
	const size_t cursor = offset;
	const size_t begin = cursor - std::min<size_t>(cursor, reverse ? window : 1);
	std::string buf(reverse ? cursor - begin : std::min(bytes - begin, window), '\0');
	size_t done = 0;
	while (done < buf.size())
	{
		const auto n = pread(fd, buf.data() + done, buf.size() - done, begin + done);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return fail(Code::CaseFailed, "cannot read Java history");
		done += n;
	}

	size_t pos = cursor - begin;
	size_t trailing = 0;
	if (reverse)
	{
		if (begin < first && buf[first - begin - 1] != '\n') return bad();
		if (pos && buf.back() != '\n')
		{
			// Only a live end can fall inside an unfinished record.
			if (mode != HistoryPage::Tail) return bad();
			const auto last = buf.rfind('\n');
			if (last == std::string::npos && begin > first) return incomplete();
			pos = last == std::string::npos ? 0 : last + 1;
			trailing = buf.size() - pos;
			buf.resize(pos);
		}
		// The first bytes of the window may be a row fragment. Stop at
		// the following boundary and leave that row for the preceding page.
		for (size_t n = 0; n < count && begin + pos > first; ++n)
		{
			const auto sep = pos > 1 ? buf.rfind('\n', pos - 2) : std::string::npos;
			if (sep == std::string::npos && begin > first) break;
			pos = sep == std::string::npos ? 0 : sep + 1;
		}
	}
	else if (cursor && buf.front() != '\n') return bad();

	const size_t start = begin + pos;
	Json rows = Json::array();
	while (rows.size() < count)
	{
		const auto end = buf.find('\n', pos);
		if (end == std::string::npos) break;
		auto line = buf.substr(pos, end - pos);
		auto row = !header.empty() ? Json(std::move(line)) : Json::parse(line, nullptr, false);
		if (row.is_discarded()) return fail(Code::CaseFailed, "invalid Java history row");
		rows.push_back(std::move(row));
		pos = end + 1;
	}
	const auto next = begin + pos;
	if (rows.empty() && (reverse ? start > first : next < bytes)) return incomplete();
	Json result{ { "stream", stream }, { "rows", std::move(rows) }, { "source", std::move(source) },
		{ "previous_before", start > first ? Json(std::to_string(start)) : Json(nullptr) },
		{ "next_offset", next < bytes - trailing ? Json(std::to_string(next)) : Json(nullptr) } };
	if (trailing) result["trailing_bytes"] = trailing;
	if (!header.empty()) result["header"] = header.substr(0, header.size() - 1);
	else result["invalid_packets"] = invalid;
	return result;
}

Outcome<Json> JavaHistory::runtimePage(const runtime::observer::RunMonitor &monitor, uint64_t offset, uint64_t count,
	HistoryPage mode)
{
	struct stat info{};
	if (fstat(monitor.fd(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0)
		return fail(Code::CaseFailed, "cannot inspect runtime history");
	return readPage(monitor.fd(), info.st_size, "runtime", monitor.header, offset, count, mode,
		Json{ { "file", monitor.file() }, { "bytes", info.st_size } });
}

Outcome<Json> JavaHistory::page(std::string_view stream, uint64_t offset, uint64_t count, HistoryPage mode) const
{
	std::lock_guard lock(mutex_);
	if (stream == "vm")
	{
		if (vm_.fd < 0) return fail(Code::NotExposed, "this entry has no VM event stream");
		return readPage(vm_.fd, vm_.bytes, stream, {}, offset, count, mode, vmSummary(), invalid_);
	}
	if (stream != "methods" && stream != "calls")
		return fail(Code::BadArgument, "stream must be calls, methods, runtime or vm");
	const bool methods = stream == "methods";
	const auto &file = methods ? methods_ : calls_;
	if (file.fd < 0) return fail(Code::NotExposed, "this entry has no ART method stream");
	return readPage(file.fd, file.bytes, stream, methods ? artMethodHeader : std::string_view{},
		offset, count, mode, methods ? file.summary() : callsSummary(), invalid_);
}

} // namespace duckemu::mcp
