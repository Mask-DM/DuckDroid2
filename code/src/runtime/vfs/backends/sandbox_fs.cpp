// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/backends/sandbox_fs.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

#include "runtime/vfs/backends/host_paths.hpp"
#include "runtime/vfs/vfs_error.hpp"
#include "runtime/vfs/vfs_flags.hpp"

namespace duckemu::runtime::vfs
{

SandboxFs::SandboxFs(std::string root, uint32_t guest_uid)
	: guest_uid_(guest_uid)
	, root_(std::move(root))
	, canonical_root_(canonicalRoot(root_))
{
}

// The VFS reports sandbox nodes as owned by the guest. A privileged host
// must still enforce those owner bits before opening or truncating a file.
Result<void> SandboxFs::checkOwnerAccess(const std::string &path, uint64_t mode) const
{
	if (guest_uid_ == 0 || mode == 0) return {};
	struct stat info = {};
	if (::stat(path.c_str(), &info) != 0) return errnoToError(errno, "cannot stat sandbox node");
	if (((info.st_mode >> 6) & mode) != mode)
		return Error{ ErrorCode::PermissionDenied, "sandbox owner permissions deny access" };
	return {};
}

Result<std::string> SandboxFs::resolveWrite(std::string_view relative, bool create_parents) const
{
	namespace fs = std::filesystem;
	if (canonical_root_.empty())
	{
		return Error{ ErrorCode::ReadOnly, "no writable sandbox" };
	}
	// The sandbox root is a directory: it can be read and enumerated, never
	// renamed or unlinked as a leaf.
	if (relative.empty())
	{
		return Error{ ErrorCode::IsDirectory, "/ is a directory" };
	}
	const fs::path candidate(relative);
	const auto leaf = candidate.filename();
	if (leaf.empty() || leaf == "." || leaf == ".." || candidate.is_absolute())
		return Error{ ErrorCode::IsDirectory, "/" + std::string(relative) + " is a directory" };
	auto parent = resolveGuestPath(canonical_root_, candidate.parent_path().string(),
		{ .enforce_owner = guest_uid_ != 0, .create_parents = create_parents });
	if (!parent.ok()) return parentError(parent.error());
	if (!parent.value().directory) return Error{ ErrorCode::NotDirectory, "sandbox parent is not a directory" };
	auto allowed = checkOwnerAccess(parent.value().path, kAccessWrite | kAccessExecute);
	if (!allowed.ok()) return allowed.error();
	return (fs::path(parent.value().path) / leaf).string();
}

Result<SandboxFs::HostEntry> SandboxFs::resolveExisting(std::string_view relative, bool follow_final) const
{
	if (canonical_root_.empty())
	{
		return Error{ ErrorCode::NotFound, "no writable sandbox" };
	}
	return resolveGuestPath(canonical_root_, relative,
		{ .follow_final = follow_final, .enforce_owner = guest_uid_ != 0 });
}

Result<FileStat> SandboxFs::stat(const std::string &guest_path, const std::string &relative) const
{
	auto entry = resolveExisting(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	return statHostEntry(entry.value().path, guest_path);
}

Result<void> SandboxFs::copyUp(const std::string &lower_path, std::string_view relative,
	uint64_t flags) const
{
	struct Handle
	{
		int fd;
		const char *unpublished = nullptr;
		~Handle()
		{
			if (fd < 0) return;
			::close(fd);
			if (unpublished) ::unlink(unpublished);
		}
	};

	// O_TRUNC needs the old permissions but does not read the old contents.
	const bool truncate = (flags & kOTruncate) != 0;
	const int access = truncate ? O_PATH : O_RDONLY | O_NONBLOCK;
	const Handle source{ ::open(lower_path.c_str(), access | O_NOFOLLOW | O_CLOEXEC) };
	if (source.fd < 0) return errnoToError(errno, "cannot open lower file");
	struct stat info = {};
	if (::fstat(source.fd, &info) != 0) return errnoToError(errno, "cannot stat lower file");
	if (!S_ISREG(info.st_mode))
		return Error{ ErrorCode::ReadOnly, "only lower regular files can be copied" };
	const auto required = kAccessWrite | ((flags & kAccessModeMask) == 1 ? 0 : kAccessRead);
	if (guest_uid_ != 0 && ((info.st_mode >> 6) & required) != required)
		return Error{ ErrorCode::PermissionDenied, "lower file permissions deny access" };

	auto destination = resolveWrite(relative, true);
	if (!destination.ok()) return destination.error();
	auto staging = (std::filesystem::path(destination.value()).parent_path() / ".copy-XXXXXX").string();
	const int fd = ::mkostemp(staging.data(), O_CLOEXEC);
	if (fd < 0) return errnoToError(errno, "cannot stage sandbox file");
	Handle copy{ fd, staging.c_str() };
	for (off_t remaining = truncate ? 0 : info.st_size; remaining > 0;)
	{
		const auto chunk = static_cast<size_t>(std::min<off_t>(remaining, 1024 * 1024));
		const auto bytes = ::sendfile(copy.fd, source.fd, nullptr, chunk);
		if (bytes < 0 && errno == EINTR) continue;
		if (bytes <= 0) return errnoToError(bytes ? errno : EIO, "incomplete lower file copy");
		remaining -= bytes;
	}
	if (::fchmod(copy.fd, info.st_mode & 0777) != 0)
		return errnoToError(errno, "cannot preserve lower file permissions");

	// Another writer may have installed the upper entry while we copied.
	if (::syscall(SYS_renameat2, AT_FDCWD, staging.c_str(), AT_FDCWD,
		destination.value().c_str(), RENAME_NOREPLACE) != 0)
	{
		if (errno == EEXIST) return {};
		return errnoToError(errno, "cannot publish sandbox file");
	}
	copy.unpublished = nullptr;
	return {};
}

Result<std::unique_ptr<File> > SandboxFs::open(const std::string &guest_path,
	const std::string &relative,
	uint64_t flags,
	uint64_t mode) const
{
	// Existing absolute links refer to the guest root. Passing the unresolved
	// leaf to host open(2) would interpret them in the host namespace.
	auto entry = resolveExisting(relative, (flags & kONoFollow) == 0);
	if (!entry.ok() && (entry.error().code != ErrorCode::NotFound || !(flags & kOCreate)))
		return entry.error();
	if (entry.ok() && entry.value().symlink)
		return Error{ ErrorCode::SymlinkLoop, "final component is a symbolic link" };
	auto host_path = entry.ok() ? Result<std::string>(entry.value().path) : resolveWrite(relative, true);
	if (!host_path.ok())
	{
		return host_path.error();
	}
	if (entry.ok() && (flags & (kOCreate | kOExclusive)) == (kOCreate | kOExclusive))
		return Error{ ErrorCode::AlreadyExists, guest_path + " already exists" };
	if ((flags & kODirectory) != 0)
	{
		if (!entry.ok() || !entry.value().directory)
		{
			return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
		}
	}

	const uint64_t access = flags & kAccessModeMask;
	if (entry.ok())
	{
		if (entry.value().directory && writesRequested(flags))
			return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
		uint64_t required = access == 1 ? 0 : kAccessRead;
		if (access != 0 || (flags & kOTruncate)) required |= kAccessWrite;
		auto allowed = checkOwnerAccess(host_path.value(), required);
		if (!allowed.ok()) return allowed.error();
		if (entry.value().directory)
			return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
	}
	int host_flags = (access == 2) ? O_RDWR : (access == 1 ? O_WRONLY : O_RDONLY);
	if ((flags & kOCreate) != 0)
	{
		host_flags |= O_CREAT;
	}
	if ((flags & kOExclusive) != 0)
	{
		host_flags |= O_EXCL;
	}
	if ((flags & kOTruncate) != 0)
	{
		host_flags |= O_TRUNC;
	}
	if ((flags & kOAppend) != 0)
	{
		host_flags |= O_APPEND;
	}

	auto opened = HostFile::openWritable(guest_path,
		host_path.value(),
		host_flags,
		access,
		mode & 0777,
		canonical_root_);
	if (!opened.ok())
	{
		return opened.error();
	}
	return std::unique_ptr<File>(std::move(opened.value()));
}

Result<std::vector<DirEntry> > SandboxFs::readdir(const std::string &guest_path,
	const std::string &relative) const
{
	auto entry = resolveExisting(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	if (!entry.value().directory)
	{
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
	}
	auto allowed = checkOwnerAccess(entry.value().path, kAccessRead);
	if (!allowed.ok()) return allowed.error();
	return listHostDirectory(entry.value().path, guest_path);
}

Result<void> SandboxFs::access(const std::string &guest_path,
	const std::string &relative,
	uint64_t mode) const
{
	// The path is looked up whatever the mode asks: mode 0 (F_OK) is whether
	// it is there at all, and a path that is not there is ENOENT before any
	// access is asked about.
	auto entry = resolveExisting(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	auto allowed = checkOwnerAccess(entry.value().path, mode);
	if (!allowed.ok()) return allowed.error();
	if ((mode & kAccessRead) != 0 && ::access(entry.value().path.c_str(), R_OK) != 0)
	{
		return Error{ ErrorCode::PermissionDenied, "cannot read " + guest_path };
	}
	if ((mode & kAccessWrite) != 0)
	{
		if (::access(entry.value().path.c_str(), W_OK) != 0)
		{
			return Error{ ErrorCode::PermissionDenied, "cannot write " + guest_path };
		}
	}
	return {};
}

Result<void> SandboxFs::changeMode(const std::string &host_path, uint64_t mode) const
{
	const auto relative = std::filesystem::path(host_path).lexically_relative(canonical_root_);
	if (relative.empty() || relative == "." || *relative.begin() == ".." || (mode & 07000) != 0)
		return Error{ ErrorCode::PermissionDenied, "fchmodat only changes ordinary sandbox permissions" };

	// Guest symlinks have already been resolved. Pin the target beneath the
	// upper root without following any new links or crossing a mount.
	struct Descriptor
	{
		int fd;
		~Descriptor() { if (fd >= 0) ::close(fd); }
	};
	const Descriptor root{ ::open(canonical_root_.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) };
	if (root.fd < 0) return errnoToError(errno, "cannot open the sandbox root");
	struct open_how how = {};
	how.flags = O_PATH | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV;
	const Descriptor target{ static_cast<int>(::syscall(SYS_openat2, root.fd, relative.c_str(), &how, sizeof(how))) };
	if (target.fd < 0)
	{
		if (errno == ENOSYS) return Error{ ErrorCode::Unsupported, "openat2 unavailable" };
		if (errno == ELOOP || errno == EXDEV)
			return Error{ ErrorCode::PermissionDenied, "sandbox path changed during fchmodat" };
		return errnoToError(errno, "cannot open the fchmodat target");
	}
	struct stat info = {};
	if (::fstat(target.fd, &info) != 0) return errnoToError(errno, "cannot stat the fchmodat target");
	if (!S_ISDIR(info.st_mode) && !(S_ISREG(info.st_mode) && info.st_nlink == 1))
		return Error{ ErrorCode::PermissionDenied, "fchmodat requires a directory or unshared regular file" };

	// O_PATH also works after chmod(0000). Use the pinned descriptor on
	// Linux hosts that predate fchmodat2(AT_EMPTY_PATH).
	const std::string pinned = "/proc/self/fd/" + std::to_string(target.fd);
	if (::chmod(pinned.c_str(), static_cast<mode_t>(mode & 0777)) != 0)
	{
		if (errno == ENOENT) return Error{ ErrorCode::Unsupported, "descriptor paths unavailable" };
		return errnoToError(errno, "cannot change sandbox permissions");
	}
	return {};
}

Result<void> SandboxFs::mkdir(const std::string &guest_path,
	const std::string &relative,
	uint64_t mode)
{
	auto host = resolveWrite(relative, false);
	if (!host.ok())
	{
		return host.error();
	}
	if (::mkdir(host.value().c_str(), static_cast<mode_t>(mode & 0777)) != 0)
	{
		return errnoToError(errno, "cannot create " + guest_path);
	}
	struct stat info = {};
	if (::lstat(host.value().c_str(), &info) != 0)
		return errnoToError(errno, "cannot stat created directory");
	if ((info.st_mode & 0777) != (mode & 0777)) return changeMode(host.value(), mode & 0777);
	return {};
}

Result<void> SandboxFs::unlink(const std::string &guest_path,
	const std::string &relative,
	bool remove_directory)
{
	auto host = resolveWrite(relative, false);
	if (!host.ok())
	{
		return host.error();
	}
	std::error_code error;
	const bool directory = std::filesystem::is_directory(std::filesystem::symlink_status(host.value(), error));
	if (!error && remove_directory && !directory)
	{
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
	}
	if (!error && !remove_directory && directory)
	{
		return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
	}
	const int result =
		remove_directory ? ::rmdir(host.value().c_str()) : ::unlink(host.value().c_str());
	if (result != 0)
	{
		return errnoToError(errno, "cannot remove " + guest_path);
	}
	return {};
}

Result<void> SandboxFs::rename(const std::string &old_guest_path,
	const std::string &old_relative,
	const std::string &new_guest_path,
	const std::string &new_relative)
{
	auto old_host = resolveWrite(old_relative, false);
	if (!old_host.ok())
	{
		auto error = old_host.error();
		error.operand = Error::Operand::Source;
		return error;
	}
	auto new_host = resolveWrite(new_relative, false);
	if (!new_host.ok())
	{
		auto error = new_host.error();
		error.operand = Error::Operand::Destination;
		return error;
	}
	if (::rename(old_host.value().c_str(), new_host.value().c_str()) != 0)
	{
		return errnoToError(errno, "cannot rename " + old_guest_path + " to " + new_guest_path);
	}
	return {};
}

} // namespace duckemu::runtime::vfs
