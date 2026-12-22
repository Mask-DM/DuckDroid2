// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/error_code.hpp"

namespace duckemu::runtime::observer
{
class EventBus;
struct SvcEvent;

// Stable numeric values on the private ART report wire. Zero is absent.
enum class LoadStage : uint64_t
{
	Request = 1, Lookup, NamespaceAccess, Read, Parse, Map, Tls, Dependency,
	Relocate, Phdr, Ifunc, Constructor
};

[[nodiscard]] std::string_view loadStageName(uint64_t stage) noexcept;

// Each entry holds a single (syscall number, SvcSupport) pair. Empty slots
// have count zero, since syscall number zero is a real arm64 syscall.
struct SyscallGap
{
	uint64_t number = 0;
	uint64_t support = 0;
	uint64_t count = 0;
	uint64_t first_row = 0;
	uint64_t last_row = 0;
};

struct AppPathSummary
{
	uint64_t records = 0;
	uint64_t unnumbered = 0;
	uint64_t unique_paths = 0;
	uint64_t misses = 0;
	uint64_t paths_with_misses = 0;
	uint64_t pending_paths = 0;
	uint64_t first_pending_row = 0;
	uint64_t pending_leaf = 0;
	uint64_t pending_parent = 0;
	uint64_t pending_link = 0;
	uint64_t pending_unknown = 0;
};

struct AppWriteSummary
{
	uint64_t calls = 0;
	uint64_t failed = 0;
	uint64_t short_writes = 0;
	uint64_t written_bytes = 0;
	uint64_t first_incomplete_row = 0;
};

// One failed namespace lookup, without any guest-provided names.
struct LookupSummary
{
	uint64_t scope_row = 0;
	uint64_t namespace_id = 0;
	uint64_t hidden_candidates = 0;
	uint64_t links_checked = 0;
	uint64_t links_searched = 0;
};

// Only fixed-size counters cross the private ART report socket.
struct RunSummary
{
	uint64_t rows = 0;
	uint64_t images = 0;
	uint64_t syscalls = 0;
	uint64_t errors = 0;
	uint64_t degraded = 0;
	uint64_t unsupported = 0;
	uint64_t write_errno = 0;
	uint64_t signal_row = 0;
	uint64_t signal_number = 0;
	uint64_t signal_tid = 0;
	uint64_t signal_target = 0;
	uint64_t signal_kind = 0;
	uint64_t load_requests = 0;
	uint64_t load_failures = 0;
	uint64_t first_load_request = 0;
	uint64_t last_load_request = 0;
	uint64_t last_load_stage = 0;
	uint64_t last_load_depth = 0;
	uint64_t omitted_calls = 0;
	std::array<SyscallGap, 16> syscall_gaps{};
	AppPathSummary app_paths{};
	AppWriteSummary app_writes{};
	LookupSummary last_lookup{};
};

// Each producer owns a descriptor for the same append-only run file.
// Observations never call into the runtime or retain guest buffers.
class RunMonitor final : public std::enable_shared_from_this<RunMonitor>
{
    public:
	static constexpr std::string_view header =
		"source\tseq\tmono_us\timage\tpid\ttid\tcategory\toperation\tstatus\tvalue\trelated\n";
	enum class Owner { Mcp, Init };
	static std::shared_ptr<RunMonitor> create(const std::string &directory, Owner owner = Owner::Mcp);
	static std::shared_ptr<RunMonitor> adopt(int fd);
	~RunMonitor();
	int fd() const noexcept { return fd_; }
	const std::string &file() const noexcept { return file_; }
	RunSummary summary() const noexcept;
	// The same monitor spans images. Only the ordinal reaches the event log.
	uint32_t appPathId(std::string_view normalized_path) noexcept;
	uint64_t observe(EventBus &bus, uint32_t pid, uint32_t parent_pid);
	void record(uint64_t image, uint32_t pid, uint32_t tid, std::string_view category,
		std::string_view operation, std::string_view status, int64_t value = 0, uint64_t related = 0) noexcept;

    private:
	friend class LoadTrace;
	RunMonitor(int fd, std::string file, const char *source);
	void writeRow(uint64_t image, uint32_t pid, uint32_t tid, std::string_view category,
		std::string_view operation, std::string_view status, int64_t value, uint64_t related) noexcept;
	void recordAppFile(uint64_t image, uint32_t pid, const SvcEvent &event, int64_t error) noexcept;
	void recordAppPath(uint64_t image, uint32_t pid, const SvcEvent &event, int64_t error,
		bool destination) noexcept;
	struct PathState
	{
		uint64_t pending_row = 0;
		PathMiss reason = PathMiss::Unknown;
		bool published = false;
		bool missed = false;
	};
	const int fd_;
	const std::string file_;
	const char *const source_;
	mutable std::mutex mutex_;
	RunSummary summary_;
	std::map<std::string, uint32_t, std::less<>> app_paths_;
	std::vector<PathState> path_states_;
};

// One stack-local request. A nested guest dlopen has its own trace, while
// DT_NEEDED recursion shares the request and tracks the current depth.
class LoadTrace
{
    public:
	LoadTrace(RunMonitor *monitor, uint64_t image, uint32_t pid, std::string_view name) noexcept;
	void enter(LoadStage stage) noexcept;
	void candidate(std::string_view source, std::string_view status) const noexcept;
	void scope(std::string_view origin, std::string_view policy, uint32_t id) noexcept;
	void owner(bool soname, bool local, bool visible, uint32_t id) noexcept;
	void link(bool allow_all, bool searched, uint32_t id) noexcept;
	[[nodiscard]] uint32_t mappedPathId(std::string_view guest_path) const noexcept;
	void beginDependency(std::string_view name) noexcept;
	void endDependency() noexcept { --depth_; }
	void finish(ErrorCode code) const noexcept;

    private:
	RunMonitor *monitor_;
	uint64_t image_;
	uint32_t pid_;
	std::string_view library_;
	uint64_t request_ = 0;
	uint64_t depth_ = 0;
	LoadStage stage_ = LoadStage::Request;
	LookupSummary lookup_{};
};
} // namespace duckemu::runtime::observer
