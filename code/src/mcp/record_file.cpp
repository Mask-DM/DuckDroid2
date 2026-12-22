// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/record_file.hpp"

#include "mcp/arguments.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <utility>

#include <fcntl.h>
#include <unistd.h>

namespace duckemu::mcp
{

RecordFile::~RecordFile()
{
	if (out_ != nullptr)
	{
		std::fclose(out_);
	}
	if (!partial_.empty())
	{
		std::error_code ignored;
		std::filesystem::remove(partial_, ignored);
	}
}

Outcome<std::monostate> RecordFile::open(std::string path, bool overwrite)
{
	path_ = std::move(path);
	overwrite_ = overwrite;
	std::error_code error;
	if (!overwrite_ && std::filesystem::exists(std::filesystem::symlink_status(path_, error)))
	{
		return fail(Code::FileExists, path_ + " exists. Pass overwrite=true to replace it", Json{ { "path", path_ } });
	}
	const auto parent = std::filesystem::path(path_).parent_path();
	std::string staging = (parent / ".duckemu-records-XXXXXX").string();
	const int fd = ::mkstemp(staging.data());
	if (fd < 0)
	{
		return fail(Code::FileUnwritable, "cannot stage " + path_ + ": " + std::strerror(errno), Json{ { "path", path_ } });
	}
	partial_ = std::move(staging);
	out_ = ::fdopen(fd, "wb");
	if (out_ == nullptr)
	{
		const int saved = errno;
		::close(fd);
		return fail(Code::FileUnwritable, "cannot open " + partial_ + ": " + std::strerror(saved), Json{ { "path", path_ } });
	}
	return std::monostate{};
}

Outcome<std::monostate> RecordFile::write(const Json &value)
{
	if (out_ == nullptr)
	{
		return fail(Code::FileUnwritable, "the record file is not open", Json{ { "path", path_ } });
	}
	const std::string line = value.dump() + '\n';
	if (std::fwrite(line.data(), 1, line.size(), out_) != line.size())
	{
		return fail(Code::FileUnwritable, "cannot write " + partial_, Json{ { "path", path_ } });
	}
	bytes_ += line.size();
	return std::monostate{};
}

Outcome<std::monostate> RecordFile::finish()
{
	if (out_ == nullptr || std::fflush(out_) != 0)
	{
		return fail(Code::FileUnwritable, "cannot flush " + partial_, Json{ { "path", path_ } });
	}
	const int fd = ::fileno(out_);
	if (::fsync(fd) != 0)
	{
		return fail(Code::FileUnwritable, "cannot sync " + partial_ + ": " + std::strerror(errno), Json{ { "path", path_ } });
	}
	(void)::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	if (std::fclose(std::exchange(out_, nullptr)) != 0)
	{
		return fail(Code::FileUnwritable, "cannot close " + partial_, Json{ { "path", path_ } });
	}

	std::error_code error;
	if (overwrite_)
	{
		std::filesystem::rename(partial_, path_, error);
	}
	else
	{
		std::filesystem::create_hard_link(partial_, path_, error);
		if (error == std::errc::file_exists)
		{
			return fail(Code::FileExists, path_ + " exists. Pass overwrite=true to replace it", Json{ { "path", path_ } });
		}
	}
	if (error)
	{
		return fail(Code::FileUnwritable, "cannot publish " + path_ + ": " + error.message(), Json{ { "path", path_ } });
	}
	if (!overwrite_)
	{
		std::filesystem::remove(partial_, error);
		if (error)
		{
			return fail(Code::FileUnwritable, "cannot remove " + partial_ + ": " + error.message(), Json{ { "path", path_ } });
		}
	}
	partial_.clear();
	const auto parent = std::filesystem::path(path_).parent_path();
	const std::string directory = parent.empty() ? "." : parent.string();
	const int directory_fd = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (directory_fd < 0)
	{
		return fail(Code::FileUnwritable, std::string("cannot open the export directory for sync: ") + std::strerror(errno),
			Json{ { "path", directory } });
	}
	if (::fsync(directory_fd) != 0)
	{
		const int saved = errno;
		::close(directory_fd);
		return fail(Code::FileUnwritable, std::string("cannot sync the export directory: ") + std::strerror(saved),
			Json{ { "path", directory } });
	}
	if (::close(directory_fd) != 0)
	{
		return fail(Code::FileUnwritable, std::string("cannot close the export directory: ") + std::strerror(errno),
			Json{ { "path", directory } });
	}
	return std::monostate{};
}

} // namespace duckemu::mcp
