// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/backends/proc_fs.hpp"

#include <map>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "runtime/vfs/backends/overlay_fs.hpp"
#include "runtime/vfs/vfs_flags.hpp"
#include "runtime/vfs/fd_table.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

FileStat directoryStat(std::string_view guest_path)
{
	FileStat result;
	result.inode = std::hash<std::string>{}(std::string(guest_path));
	result.mode = S_IFDIR | 0555;
	result.link_count = 2;
	result.uid = 0;
	result.gid = 0;
	return result;
}

} // namespace

ProcFs::ProcFs(OverlayFs *snapshot, ContextProvider context)
	: snapshot_(snapshot)
	, context_(std::move(context))
	, pid_(context_().pid)
{
}

std::string ProcFs::mapProcessComponent(std::string_view relative, uint32_t pid)
{
	const size_t slash = relative.find('/');
	const std::string_view first = relative.substr(0, slash);
	if (first == std::to_string(pid) || first == "thread-self")
	{
		std::string mapped = "self";
		if (slash != std::string_view::npos)
		{
			mapped.append(relative.substr(slash));
		}
		return mapped;
	}
	return std::string(relative);
}

Result<std::string> ProcFs::snapshotPath(std::string_view relative) const
{
	// Mappings, descriptor numbers and task IDs belong to the current
	// instance. A captured filesystem root cannot supply these identities.
	const auto slash = relative.find('/');
	const auto process = relative.substr(0, slash);
	if (slash != std::string_view::npos &&
		(process == "self" || process == "thread-self" || procNumber(process) == pid_))
	{
		const auto tail = relative.substr(slash + 1);
		const auto branch = tail.substr(0, tail.find('/'));
		if (branch == "maps" || branch == "fd" || branch == "fdinfo" || branch == "task")
			return Error{ ErrorCode::NotFound, "runtime proc entry" };
	}
	// The snapshot lives under the host roots at /proc/<snapshot-relative>.
	// A process-relative file is stored under self/.
	const std::string mapped = mapProcessComponent(relative, pid_);
	const std::string root_relative = mapped.empty() ? "proc" : "proc/" + mapped;
	auto entry = snapshot_->resolveRead(root_relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	return entry.value().path;
}

bool ProcFs::isDynamicDirectory(std::string_view relative) const
{
	const auto context = context_();
	const auto node = procPath(relative, context);
	return node && (node->name == "fd" || node->name == "fdinfo" ||
			(!node->task && node->name == "task"));
}

bool ProcFs::isSyntheticDirectory(std::string_view relative) const
{
	if (relative.empty()) return true;
	const auto context = context_();
	const auto node = procPath(relative, context);
	return node && (node->name.empty() || node->name == "fd" || node->name == "fdinfo" ||
			(!node->task && node->name == "task"));
}

Result<FileStat> ProcFs::stat(const std::string &guest_path, const std::string &relative) const
{
	auto snapshot = snapshotPath(relative);
	if (snapshot.ok())
	{
		struct stat info = {};
		if (::stat(snapshot.value().c_str(), &info) != 0)
		{
			return Error{ ErrorCode::NotFound, "cannot stat " + guest_path };
		}
		FileStat result;
		result.device = static_cast<uint64_t>(info.st_dev);
		result.inode = static_cast<uint64_t>(info.st_ino);
		result.mode = static_cast<uint32_t>(info.st_mode);
		result.link_count = static_cast<uint32_t>(info.st_nlink);
		result.uid = static_cast<uint32_t>(info.st_uid);
		result.gid = static_cast<uint32_t>(info.st_gid);
		result.size = static_cast<uint64_t>(info.st_size);
		result.blocks = static_cast<uint64_t>(info.st_blocks);
		result.block_size = static_cast<uint32_t>(info.st_blksize);
		result.atime_seconds = info.st_atim.tv_sec;
		result.atime_nanoseconds = info.st_atim.tv_nsec;
		result.mtime_seconds = info.st_mtim.tv_sec;
		result.mtime_nanoseconds = info.st_mtim.tv_nsec;
		result.ctime_seconds = info.st_ctim.tv_sec;
		result.ctime_nanoseconds = info.st_ctim.tv_nsec;
		return result;
	}

	if (isSyntheticDirectory(relative))
	{
		auto result = directoryStat(guest_path);
		if (relative.ends_with("/fd") || relative.ends_with("/fdinfo"))
			result.mode = S_IFDIR | 0500;
		return result;
	}

	auto generator = makeGenerator(guest_path, context_());
	if (!generator.has_value())
	{
		return Error{ ErrorCode::NotFound, "no such proc file: " + guest_path };
	}
	MemoryFile file(guest_path, std::move(generator.value()));
	return file.stat();
}

Result<std::unique_ptr<File> > ProcFs::open(const std::string &guest_path,
	const std::string &relative,
	uint64_t flags,
	uint64_t) const
{
	if (writesRequested(flags))
	{
		return Error{ ErrorCode::ReadOnly, guest_path + " is read-only" };
	}
	auto snapshot = snapshotPath(relative);
	if (snapshot.ok())
	{
		struct stat info = {};
		const bool directory = ::stat(snapshot.value().c_str(), &info) == 0 && S_ISDIR(info.st_mode);
		if (directory)
		{
			return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
		}
		if ((flags & kODirectory) != 0)
		{
			return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
		}
		auto opened = HostFile::open(guest_path, snapshot.value());
		if (!opened.ok())
		{
			return opened.error();
		}
		// Backing a proc entry with a capture does not give it mmap support.
		opened.value()->setProcSnapshot(true);
		return std::unique_ptr<File>(std::move(opened.value()));
	}

	if (isSyntheticDirectory(relative))
	{
		return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
	}

	auto generator = makeGenerator(guest_path, context_());
	if (!generator.has_value())
	{
		return Error{ ErrorCode::NotFound, "no such proc file: " + guest_path };
	}
	if ((flags & kODirectory) != 0)
	{
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
	}
	// The path is bound to a numeric task at open. Sample its state once per
	// read sequence, without keeping the process alive through its own fd table.
	auto refresh = [weak = weak_from_this(), guest_path]() -> Result<std::string> {
		auto owner = weak.lock();
		if (!owner) return Error{ ErrorCode::NotFound, "proc instance released" };
		auto current = makeGenerator(guest_path, owner->context_());
		if (!current) return Error{ ErrorCode::NotFound, guest_path };
		return (*current)();
	};
	return std::unique_ptr<File>(new MemoryFile(guest_path, std::move(refresh)));
}

Result<std::vector<DirEntry> > ProcFs::readdir(const std::string &guest_path,
	const std::string &relative) const
{
	const auto context = context_();
	const auto node = procPath(relative, context);
	if (node && (node->name == "fd" || node->name == "fdinfo"))
	{
		if (!context.descriptors) return Error{ ErrorCode::NotFound, guest_path };
		std::vector<DirEntry> entries;
		const auto type = node->name == "fd" ? kDirTypeSymlink : kDirTypeRegular;
		for (auto fd : context.descriptors->numbers())
			entries.push_back({ std::to_string(fd), type, 0 });
		return entries;
	}
	if (node && !node->task && node->name == "task")
	{
		std::vector<DirEntry> entries;
		for (const auto &task : context.tasks)
			entries.push_back({ std::to_string(task.tid), kDirTypeDirectory, 0 });
		return entries;
	}
	std::map<std::string, DirEntry> merged;

	bool snapshot_directory = false;
	auto snapshot = snapshotPath(relative);
	if (snapshot.ok())
	{
		struct stat info = {};
		if (::stat(snapshot.value().c_str(), &info) != 0)
		{
			return Error{ ErrorCode::NotFound, "cannot stat " + guest_path };
		}
		snapshot_directory = S_ISDIR(info.st_mode);
		if (!snapshot_directory && !isSyntheticDirectory(relative))
		{
			return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
		}
		if (snapshot_directory)
		{
			const std::string mapped = mapProcessComponent(relative, pid_);
			const std::string root_relative =
				mapped.empty() ? "proc" : "proc/" + mapped;
			auto entries = snapshot_->readdir(guest_path, root_relative);
			if (entries.ok())
			{
				for (DirEntry &entry : entries.value())
				{
					merged.emplace(entry.name, std::move(entry));
				}
			}
		}
	}

	if (!snapshot_directory && !isSyntheticDirectory(relative))
	{
		return Error{ ErrorCode::NotFound, "no such proc directory: " + guest_path };
	}

	const auto add = [&merged](std::string name, uint8_t type) {
		DirEntry entry;
		entry.name = std::move(name);
		entry.type = type;
		merged.insert_or_assign(entry.name, std::move(entry));
	};
	if (relative.empty())
	{
		add("version", kDirTypeRegular);
		add("cpuinfo", kDirTypeRegular);
		add("self", kDirTypeSymlink);
		add(std::to_string(pid_), kDirTypeDirectory);
		add("thread-self", kDirTypeSymlink);
	}
	else if (node && node->name.empty())
	{
		if (!node->task) add("task", kDirTypeDirectory);
		add("fd", kDirTypeDirectory);
		add("fdinfo", kDirTypeDirectory);
		add("maps", kDirTypeRegular);
		add("mem", kDirTypeRegular);
		add("status", kDirTypeRegular);
		add("stat", kDirTypeRegular);
		add("auxv", kDirTypeRegular);
		add("cmdline", kDirTypeRegular);
		add("comm", kDirTypeRegular);
		add("version", kDirTypeRegular);
		add("cpuinfo", kDirTypeRegular);
	}

	std::vector<DirEntry> result;
	result.reserve(merged.size());
	for (auto &entry : merged)
	{
		result.push_back(std::move(entry.second));
	}
	return result;
}

Result<void> ProcFs::access(const std::string &guest_path,
	const std::string &relative,
	uint64_t mode) const
{
	if ((mode & kAccessWrite) != 0)
	{
		return Error{ ErrorCode::PermissionDenied, guest_path + " is read-only" };
	}
	auto snapshot = snapshotPath(relative);
	if (snapshot.ok())
	{
		if ((mode & kAccessRead) != 0 && ::access(snapshot.value().c_str(), R_OK) != 0)
		{
			return Error{ ErrorCode::PermissionDenied, "cannot read " + guest_path };
		}
		return {};
	}
	if (isSyntheticDirectory(relative))
	{
		return {};
	}
	if (!makeGenerator(guest_path, context_()).has_value())
	{
		return Error{ ErrorCode::NotFound, "no such proc file: " + guest_path };
	}
	return {};
}

} // namespace duckemu::runtime::vfs
