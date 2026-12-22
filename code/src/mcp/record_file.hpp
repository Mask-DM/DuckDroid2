// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

#include "mcp/tools.hpp"

namespace duckemu::mcp
{

// Each export stages its records in the destination directory before publication.
class RecordFile
{
    public:
	RecordFile() = default;
	~RecordFile();
	RecordFile(const RecordFile &) = delete;
	RecordFile &operator=(const RecordFile &) = delete;

	Outcome<std::monostate> open(std::string path, bool overwrite);
	Outcome<std::monostate> write(const Json &value);
	Outcome<std::monostate> finish();

	[[nodiscard]] const std::string &path() const
	{
		return path_;
	}
	[[nodiscard]] uint64_t bytes() const
	{
		return bytes_;
	}

    private:
	std::string path_;
	std::string partial_;
	std::FILE *out_ = nullptr;
	uint64_t bytes_ = 0;
	bool overwrite_ = false;
};

} // namespace duckemu::mcp
