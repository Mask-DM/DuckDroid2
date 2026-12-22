// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <algorithm>
#include <filesystem>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/vfs/dir_entry.hpp"
#include "runtime/vfs/file.hpp"
#include "runtime/vfs/vfs_error.hpp"

namespace duckemu::runtime::vfs
{

inline bool isWithin(const std::filesystem::path &path, const std::filesystem::path &root)
{
	const std::string candidate = path.string();
	const std::string parent = root.string();
	if (candidate == parent)
	{
		return true;
	}
	if (candidate.size() <= parent.size() || candidate.compare(0, parent.size(), parent) != 0)
	{
		return false;
	}
	return candidate[parent.size()] == '/' || parent.back() == '/';
}

// Canonical root; empty on failure.
inline std::string canonicalRoot(const std::string &root)
{
	std::error_code error;
	const std::filesystem::path canonical =
		std::filesystem::weakly_canonical(std::filesystem::path(root), error);
	return error ? std::string() : canonical.string();
}

struct MountedPath
{
	std::string path;
	bool directory = false;
	bool symlink = false;
};

struct PathLookup
{
	bool follow_final = true;
	bool enforce_owner = false;
	bool create_parents = false;
};

// Resolve links one component at a time. Absolute targets start at the guest
// root and every traversed sandbox directory must allow guest lookup, even
// when the host process has permission to skip its own access checks.
inline Result<MountedPath> resolveGuestPath(const std::string &canonical_root,
	std::string_view relative, PathLookup options = {})
{
	namespace fs = std::filesystem;
	const fs::path root(canonical_root);
	const fs::path components(relative);
	if (components.is_absolute() || root.empty())
		return Error{ ErrorCode::NotFound, std::string(relative) };
	std::vector<fs::path> pending;
	const auto prepend = [&pending](const fs::path &path) {
		for (auto it = path.end(); it != path.begin();) pending.push_back(*--it);
	};
	prepend(components);
	fs::path current = root;
	std::error_code error;
	auto status = fs::status(current, error);
	if (error) return errnoToError(error.value(), "cannot stat mount root");
	unsigned links = 0;
	// Only components added by link expansion belong to its target. The
	// original tail can still fail after a directory link resolves.
	size_t original_tail = pending.size();
	while (!pending.empty())
	{
		if (!fs::is_directory(status))
			return Error{ ErrorCode::NotDirectory, std::string(relative) };
		if (options.enforce_owner && (status.permissions() & fs::perms::owner_exec) == fs::perms::none)
			return Error{ ErrorCode::PermissionDenied, "sandbox directory denies search" };
		const bool in_target = pending.size() > original_tail;
		auto name = std::move(pending.back());
		pending.pop_back();
		if (name.empty() || name == ".") continue;
		if (name == "..")
		{
			if (current == root) return Error{ ErrorCode::NotFound, std::string(relative) };
			current = current.parent_path();
			status = fs::status(current, error);
			if (error) return errnoToError(error.value(), "cannot stat parent directory");
			continue;
		}
		const auto child = current / name;
		auto next = fs::symlink_status(child, error);
		if (options.create_parents && next.type() == fs::file_type::not_found)
		{
			if (options.enforce_owner && (status.permissions() & fs::perms::owner_write) == fs::perms::none)
				return Error{ ErrorCode::PermissionDenied, "sandbox directory denies creation" };
			fs::create_directory(child, error);
			if (error) return errnoToError(error.value(), "cannot create sandbox parent");
			next = fs::symlink_status(child, error);
		}
		if (error == std::errc::no_such_file_or_directory)
		{
			const auto part = in_target ? PathMiss::LinkTarget :
				(pending.empty() ? PathMiss::Leaf : PathMiss::Parent);
			return Error{ ErrorCode::NotFound, std::string(relative), part };
		}
		if (error) return errnoToError(error.value(), std::string(relative));
		if (fs::is_symlink(next) && (options.follow_final || !pending.empty()))
		{
			if (++links > 40) return Error{ ErrorCode::SymlinkLoop, "too many symbolic links" };
			const fs::path target = fs::read_symlink(child, error);
			if (error) return errnoToError(error.value(), std::string(relative));
			if (target.is_absolute())
			{
				current = root;
				status = fs::status(root, error);
				if (error) return errnoToError(error.value(), "cannot stat mount root");
			}
			original_tail = std::min(original_tail, pending.size());
			prepend(target.relative_path());
			continue;
		}
		current = child;
		status = next;
	}
	return MountedPath{ current.string(), fs::is_directory(status), fs::is_symlink(status) };
}

// The last component of a parent-only lookup is still an ancestor of
// the name supplied by the caller.
inline Error parentError(Error error)
{
	if (error.path_miss == PathMiss::Leaf) error.path_miss = PathMiss::Parent;
	return error;
}

// Resolution already selected the leaf. Do not follow it a second time.
inline Result<FileStat> statHostEntry(const std::string &path, const std::string &guest_path)
{
	struct stat info = {};
	if (::lstat(path.c_str(), &info) != 0)
	{
		return errnoToError(errno, "cannot stat " + guest_path);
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

// Snapshot of one host directory, sorted by name for reproducible replay.
// lstat supplies the entry's own inode and type (a symlink stays a symlink).
inline Result<std::vector<DirEntry> > listHostDirectory(const std::string &host_path,
	const std::string &guest_path)
{
	std::error_code error;
	std::filesystem::directory_iterator iterator(host_path, error);
	if (error)
	{
		return errnoToError(error.value(), "cannot enumerate " + guest_path);
	}
	std::vector<DirEntry> entries;
	for (const std::filesystem::directory_entry &child : iterator)
	{
		struct stat info = {};
		const std::string child_path = child.path().string();
		if (::lstat(child_path.c_str(), &info) != 0)
		{
			continue;
		}
		DirEntry entry;
		entry.name = child.path().filename().string();
		entry.type = dirTypeFromMode(static_cast<uint32_t>(info.st_mode));
		entry.ino = static_cast<uint64_t>(info.st_ino);
		entries.push_back(std::move(entry));
	}
	std::sort(entries.begin(), entries.end(),
		[](const DirEntry &left, const DirEntry &right) { return left.name < right.name; });
	return entries;
}

} // namespace duckemu::runtime::vfs
