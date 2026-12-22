// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/fd_table.hpp"
#include "runtime/vfs/dir_file.hpp"

#include <bit>
#include <climits>
#include <utility>

namespace duckemu::runtime::vfs
{

Result<uint64_t> FdTable::insert(std::unique_ptr<File> file)
{
	return insertShared(std::shared_ptr<File>(std::move(file)));
}

Result<uint64_t> FdTable::insertShared(std::shared_ptr<File> file, uint64_t minimum, bool close_on_exec)
{
	if (!file)
	{
		return Error{ ErrorCode::InvalidArgument, "no file description" };
	}
	uint64_t fd = minimum < kFirstGuestFd ? kFirstGuestFd : minimum;
	while (files_.count(fd) != 0)
	{
		++fd;
	}
	auto result = assign(fd, std::move(file), close_on_exec);
	if (!result.ok()) return result.error();
	return fd;
}

Result<void> FdTable::assign(uint64_t fd, std::shared_ptr<File> file, bool close_on_exec)
{
	if (!file)
	{
		return Error{ ErrorCode::InvalidArgument, "no file description" };
	}
	if (fd > INT_MAX) return Error{ ErrorCode::InvalidArgument, "fd outside signed int range" };
	if (fd >= capacity_) capacity_ = std::bit_ceil(fd + 1);
	files_[fd] = Entry{ std::move(file), close_on_exec };
	return {};
}

Result<void> FdTable::install(uint64_t fd, std::shared_ptr<File> file)
{
	return assign(fd, std::move(file));
}

File *FdTable::find(uint64_t fd) const
{
	auto it = files_.find(fd);
	return it == files_.end() ? nullptr : it->second.file.get();
}

std::shared_ptr<File> FdTable::shared(uint64_t fd) const
{
	auto it = files_.find(fd);
	return it == files_.end() ? nullptr : it->second.file;
}

Result<void> FdTable::remove(uint64_t fd)
{
	auto it = files_.find(fd);
	if (it == files_.end())
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	files_.erase(it);
	return {};
}

Result<void> FdTable::setCloseOnExec(uint64_t fd, bool enabled)
{
	auto it = files_.find(fd);
	if (it == files_.end())
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	it->second.close_on_exec = enabled;
	return {};
}

Result<bool> FdTable::closeOnExec(uint64_t fd) const
{
	auto it = files_.find(fd);
	if (it == files_.end())
	{
		return Error{ ErrorCode::BadFileDescriptor, "fd is not open" };
	}
	return it->second.close_on_exec;
}

FdTable FdTable::cloneForExec() const
{
	FdTable result;
	// A candidate image may run initializers before exec commits. Never detach
	// live callbacks from the old image on this fallible path. One snapshot
	// per dynamic open description preserves offsets shared by dup aliases.
	std::map<File *, std::shared_ptr<File>> snapshots;
	result.capacity_ = capacity_;
	for (const auto &[fd, entry] : files_)
	{
		if (!entry.close_on_exec)
		{
			auto *source = entry.file.get();
			auto file = entry.file;
			if (source->kind() == FileKind::Memory || source->kind() == FileKind::Directory)
			{
				auto [it, inserted] = snapshots.try_emplace(source);
				if (inserted)
				{
					if (source->kind() == FileKind::Memory)
						it->second = static_cast<MemoryFile *>(source)->execSnapshot();
					else
						it->second = static_cast<DirFile *>(source)->execSnapshot();
				}
				if (it->second) file = it->second;
			}
			result.files_.emplace(fd, Entry{ std::move(file), false });
		}
	}
	return result;
}

std::vector<uint64_t> FdTable::numbers() const
{
	std::vector<uint64_t> result;
	result.reserve(files_.size());
	for (const auto &entry : files_) result.push_back(entry.first);
	return result;
}

} // namespace duckemu::runtime::vfs
