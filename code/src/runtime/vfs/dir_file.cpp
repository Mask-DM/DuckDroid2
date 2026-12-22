// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/dir_file.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#include "runtime/vfs/vfs_error.hpp"

namespace duckemu::runtime::vfs
{

DirFile::DirFile(std::string guest_path, FileStat stat, std::vector<DirEntry> entries)
	: path_(std::move(guest_path))
	, stat_(stat)
	, cursor_(std::move(entries))
{
}

DirFile::~DirFile()
{
	if (metadata_fd_ >= 0) ::close(metadata_fd_);
}

Result<void> DirFile::trackMetadata(const std::string &host_path, const std::string &root)
{
	if (metadata_fd_ >= 0) return Error{ ErrorCode::AlreadyExists, "directory metadata already bound" };
	metadata_fd_ = ::open(host_path.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (metadata_fd_ < 0) return errnoToError(errno, "cannot pin directory metadata");
	sandbox_root_ = root;
	const auto current = stat();
	if (!current.ok()) return current.error();
	return {};
}

Result<std::string> DirFile::currentPath() const
{
	if (metadata_fd_ < 0) return path_;
	return pinnedGuestPath(metadata_fd_, sandbox_root_);
}

Result<FileStat> DirFile::stat()
{
	auto result = stat_;
	if (metadata_fd_ < 0) return result;

	struct stat info = {};
	if (::fstat(metadata_fd_, &info) != 0) return errnoToError(errno, "cannot stat open directory");
	if (info.st_dev != result.device || info.st_ino != result.inode)
		return Error{ ErrorCode::NotFound, "directory changed during open" };
	result.mode = info.st_mode;
	result.link_count = info.st_nlink;
	result.ctime_seconds = info.st_ctim.tv_sec;
	result.ctime_nanoseconds = info.st_ctim.tv_nsec;
	return result;
}

Result<uint64_t> DirFile::read(void *, uint64_t)
{
	return Error{ ErrorCode::IsDirectory, path_ + " is a directory" };
}

Result<uint64_t> DirFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::IsDirectory, path_ + " is a directory" };
}

Result<uint64_t> DirFile::write(const void *, uint64_t)
{
	return Error{ ErrorCode::IsDirectory, path_ + " is a directory" };
}

Result<uint64_t> DirFile::writeAt(uint64_t, const void *, uint64_t)
{
	return Error{ ErrorCode::IsDirectory, path_ + " is a directory" };
}

void DirFile::setEntryProvider(EntryProvider provider)
{
	std::lock_guard lock(mutex_);
	provider_ = std::move(provider);
	frozen_error_.reset();
}

Result<void> DirFile::refreshAtStart()
{
	if (frozen_error_) return *frozen_error_;
	if (!provider_ || cursor_.position() != 0) return {};
	auto entries = provider_();
	if (!entries.ok()) return entries.error();
	cursor_ = DirCursor(std::move(entries).value());
	return {};
}

std::shared_ptr<DirFile> DirFile::execSnapshot()
{
	std::lock_guard lock(mutex_);
	if (!provider_) return {};
	auto copy = std::make_shared<DirFile>(path_, stat_, std::vector<DirEntry>{});
	copyDescriptionTo(*copy);
	if (cursor_.position() != 0) copy->cursor_ = cursor_;
	else
	{
		auto entries = provider_();
		if (!entries.ok()) copy->frozen_error_ = entries.error();
		else copy->cursor_ = DirCursor(std::move(entries).value());
	}
	return copy;
}

void DirFile::freeze()
{
	std::lock_guard lock(mutex_);
	if (!provider_) return;
	auto result = refreshAtStart();
	if (!result.ok()) frozen_error_ = result.error();
	provider_ = {};
}

Result<uint64_t> DirFile::readEntries(void *buffer, uint64_t count, uint64_t writable_bytes)
{
	std::lock_guard lock(mutex_);
	auto result = refreshAtStart();
	if (!result.ok()) return result.error();
	return cursor_.read(buffer, count, writable_bytes);
}

Result<uint64_t> DirFile::seek(int64_t offset, int whence)
{
	std::lock_guard lock(mutex_);
	if (whence == SEEK_SET && offset > 0)
	{
		// Validate a saved directory cookie against the listing this scan uses.
		auto result = refreshAtStart();
		if (!result.ok()) return result.error();
	}
	return cursor_.seek(offset, whence);
}

uint64_t DirFile::position() const
{
	std::lock_guard lock(mutex_);
	return cursor_.position();
}

size_t DirFile::entryCount() const
{
	std::lock_guard lock(mutex_);
	return cursor_.size();
}

} // namespace duckemu::runtime::vfs
