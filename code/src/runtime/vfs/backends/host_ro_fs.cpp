// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/backends/host_ro_fs.hpp"

#include <cerrno>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#include "runtime/vfs/backends/host_paths.hpp"
#include "runtime/vfs/vfs_error.hpp"
#include "runtime/vfs/vfs_flags.hpp"

namespace duckemu::runtime::vfs
{

HostRoFs::HostRoFs(std::string root)
	: root_(std::move(root))
	, canonical_root_(canonicalRoot(root_))
{
}

Result<HostRoFs::HostEntry> HostRoFs::resolve(std::string_view relative, bool follow_final) const
{
	if (canonical_root_.empty())
	{
		return Error{ ErrorCode::Internal, "read-only root is unreadable: " + root_ };
	}
	return resolveGuestPath(canonical_root_, relative,
		{ .follow_final = follow_final });
}

Result<FileStat> HostRoFs::stat(const std::string &guest_path, const std::string &relative) const
{
	auto entry = resolve(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	return statHostEntry(entry.value().path, guest_path);
}

Result<std::unique_ptr<File> > HostRoFs::open(const std::string &guest_path,
	const std::string &relative,
	uint64_t flags,
	uint64_t) const
{
	if (writesRequested(flags))
	{
		return Error{ ErrorCode::ReadOnly, guest_path + " is read-only" };
	}
	auto entry = resolve(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	if (entry.value().directory)
	{
		return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
	}
	if ((flags & kODirectory) != 0)
	{
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
	}
	auto opened = HostFile::open(guest_path, entry.value().path, true);
	if (!opened.ok())
	{
		return opened.error();
	}
	return std::unique_ptr<File>(std::move(opened.value()));
}

Result<std::vector<DirEntry> > HostRoFs::readdir(const std::string &guest_path,
	const std::string &relative) const
{
	auto entry = resolve(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	if (!entry.value().directory)
	{
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
	}
	return listHostDirectory(entry.value().path, guest_path);
}

Result<void> HostRoFs::access(const std::string &guest_path,
	const std::string &relative,
	uint64_t mode) const
{
	auto entry = resolve(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	if ((mode & kAccessRead) != 0 && ::access(entry.value().path.c_str(), R_OK) != 0)
	{
		return Error{ ErrorCode::PermissionDenied, "cannot read " + guest_path };
	}
	if ((mode & kAccessWrite) != 0)
	{
		return Error{ ErrorCode::PermissionDenied, guest_path + " is read-only" };
	}
	return {};
}

} // namespace duckemu::runtime::vfs
