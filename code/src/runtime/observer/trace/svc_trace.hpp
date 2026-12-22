// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "common/error/result.hpp"
#include "runtime/observer/semantic/svc_event.hpp"

namespace duckemu::runtime::observer
{

// One line of svc.log. Format (tab separated, 9 columns):
//   id  seq  tid  svc  kind  name  args  ret  note
// `id` is the emission order (monotonic, gap-free), `seq` the call order.
[[nodiscard]] std::string formatSvcTraceLine(const SvcEvent &event);

// Returns nullopt when the line does not match the format. The writer and the
// trace viewer share this parser; there is no second definition of the format.
[[nodiscard]] std::optional<SvcEvent> parseSvcTraceLine(std::string_view line);

// One launch may create separate trace files for fork and exec. The caller
// retains this status past teardown so even a final close error is visible.
class SvcTraceStatus
{
    public:
	struct Failure
	{
		std::string path;
		const char *operation;
		int error;
		uint64_t records;
	};

	[[nodiscard]] std::optional<Failure> failure() const;

    private:
	friend class SvcTraceFile;
	mutable std::mutex mutex_;
	std::optional<Failure> failure_;
};

// Append-only svc.log writer. Flushes and closes on destruction.
class SvcTraceFile
{
    public:
	static Result<std::unique_ptr<SvcTraceFile> > open(std::string_view path,
		std::shared_ptr<SvcTraceStatus> status = {});
	~SvcTraceFile();

	SvcTraceFile(const SvcTraceFile &) = delete;
	SvcTraceFile &operator=(const SvcTraceFile &) = delete;
	SvcTraceFile(SvcTraceFile &&) = delete;
	SvcTraceFile &operator=(SvcTraceFile &&) = delete;

	void write(const SvcEvent &event);

    private:
	SvcTraceFile(std::FILE *file, std::string path, std::shared_ptr<SvcTraceStatus> status)
		: file_(file), path_(std::move(path)), status_(std::move(status))
	{
	}

	void fail(const char *operation, int error);

	std::FILE *file_ = nullptr;
	std::string path_;
	std::shared_ptr<SvcTraceStatus> status_;
	std::mutex mutex_;
	uint64_t records_ = 0;
	bool failed_ = false;
	std::string buffer_;
};

} // namespace duckemu::runtime::observer
