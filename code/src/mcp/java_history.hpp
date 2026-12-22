// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <chrono>
#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>

#include "mcp/arguments.hpp"

namespace duckemu::runtime::observer { class RunMonitor; }

namespace duckemu::mcp
{

// Forward includes the cursor row, Before excludes it, Tail uses the current end.
enum class HistoryPage { Forward, Before, Tail };

// The MCP parent owns the streams. None depends on the guest reaching
// readiness or the caller requesting fault details. Files survive destroy.
class JavaHistory final
{
    public:
	static Outcome<std::shared_ptr<JavaHistory>> create(const std::filesystem::path &environment, bool methods);
	static Outcome<Json> runtimePage(const runtime::observer::RunMonitor &monitor, uint64_t offset, uint64_t count,
		HistoryPage mode = HistoryPage::Forward);
	void record(std::string_view packet);
	void methodLine(std::string_view line);
	void finishMethods();
	[[nodiscard]] Json summary() const;
	[[nodiscard]] Outcome<Json> page(std::string_view stream, uint64_t offset, uint64_t count,
		HistoryPage mode = HistoryPage::Forward) const;

    private:
	struct File
	{
		explicit File(size_t capacity) : limit(capacity) {}
		~File();
		bool append(std::string_view chunk, size_t added);
		Json summary() const;

		const size_t limit;
		std::string name;
		int fd = -1;
		size_t bytes = 0, rows = 0, dropped = 0;
		int error = 0;
		bool capped = false;
	};

	struct CallPairs
	{
		struct Entry { uint64_t id; Json identity; };
		std::deque<Entry> pending;
		size_t entered = 0, returned = 0, thrown = 0, errors = 0;
		size_t unmatched_exits = 0, evicted = 0;
		bool duplicate = false, lost = false;

		void record(const Json &row);
		[[nodiscard]] bool incomplete() const { return duplicate || lost || unmatched_exits || evicted; }
		[[nodiscard]] Json summary(const char *scope) const;
	};

	struct Load
	{
		uint64_t id;
		std::string method, signature;
		Json brief;
	};

	JavaHistory() = default;
	using Clock = std::chrono::steady_clock;
	const Clock::time_point start_ = Clock::now();
	mutable std::mutex mutex_;
	[[nodiscard]] Json callsSummary() const;
	[[nodiscard]] Json vmSummary() const;
	void trackLoad(const Json &row, bool opening);
	File calls_{ 16 << 20 }, methods_{ 128 << 20 }, vm_{ 16 << 20 };
	std::map<std::string, size_t> vm_counts_{
		{ "class_prepare", 0 }, { "exception", 0 }, { "exception_catch", 0 }, { "dex_open", 0 }, { "dex_exit", 0 },
		{ "native_load", 0 }, { "native_exit", 0 }
	};
	std::deque<Load> loads_;
	size_t evicted_loads_ = 0, unmatched_exits_ = 0;
	bool pairing_incomplete_ = false;
	std::string pending_;
	size_t pending_rows_ = 0;
	size_t invalid_ = 0;
	std::string dex_status_ = "not_observed";
	CallPairs service_, dex_, jni_;
	bool unclassified_ = false;
	size_t unknown_ = 0;
};

} // namespace duckemu::mcp
