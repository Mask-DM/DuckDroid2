// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/file.hpp"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#include "runtime/vfs/vfs_error.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

Error ioError(std::string message)
{
	return Error{ ErrorCode::Internal, std::move(message) };
}

Result<uint64_t> seekPosition(uint64_t position, int64_t offset, int whence, std::optional<uint64_t> end)
{
	uint64_t base = 0;
	if (whence == SEEK_CUR)
	{
		base = position;
	}
	else if (whence == SEEK_END && end)
	{
		base = *end;
	}
	else if (whence != SEEK_SET)
	{
		return Error{ ErrorCode::InvalidArgument, "invalid whence" };
	}
	// Both cursor and end fit in a signed off_t. Check positive overflow
	// before adding. A negative delta cannot underflow a nonnegative base.
	if (base > INT64_MAX || (offset > 0 && base > static_cast<uint64_t>(INT64_MAX - offset)))
	{
		return Error{ ErrorCode::InvalidArgument, "file offset overflow" };
	}
	const int64_t target = static_cast<int64_t>(base) + offset;
	if (target < 0)
	{
		return Error{ ErrorCode::InvalidArgument, "negative file offset" };
	}
	return static_cast<uint64_t>(target);
}

} // namespace

StdioFile::StdioFile(int host_fd)
	: host_fd_(host_fd)
	, path_(host_fd == 0 ? "/dev/stdin" : (host_fd == 1 ? "/dev/stdout" : "/dev/stderr"))
{
}

Result<FileStat> StdioFile::stat()
{
	FileStat result;
	result.inode = static_cast<uint64_t>(host_fd_) + 1;
	result.mode = S_IFCHR | 0666;
	result.link_count = 1;
	result.block_size = 4096;
	return result;
}

Result<uint64_t> StdioFile::read(void *buffer, uint64_t count)
{
	if (host_fd_ != 0)
	{
		return Error{ ErrorCode::BadFileDescriptor, "stdout is not readable" };
	}
	const ssize_t received = ::read(host_fd_, buffer, static_cast<size_t>(count));
	if (received < 0)
	{
		return ioError("host read failed");
	}
	return static_cast<uint64_t>(received);
}

Result<uint64_t> StdioFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::NotSeekable, "pread on a standard stream" };
}

Result<uint64_t> StdioFile::write(const void *buffer, uint64_t count)
{
	if (host_fd_ == 0)
	{
		return Error{ ErrorCode::BadFileDescriptor, "stdin is not writable" };
	}
	const ssize_t written = ::write(host_fd_, buffer, static_cast<size_t>(count));
	if (written < 0)
	{
		return ioError("host write failed");
	}
	return static_cast<uint64_t>(written);
}

Result<uint64_t> StdioFile::seek(int64_t, int)
{
	return Error{ ErrorCode::NotSeekable, "lseek on a standard stream" };
}

StaticFile::StaticFile(std::string path, std::shared_ptr<const std::vector<uint8_t> > content)
	: path_(std::move(path))
	, content_(std::move(content))
{
}

Result<FileStat> StaticFile::stat()
{
	FileStat result;
	result.inode = std::hash<std::string>{}(path_);
	result.mode = S_IFREG | 0444;
	result.uid = 0;
	result.gid = 0;
	result.size = content_ ? content_->size() : 0;
	result.blocks = (result.size + 511) / 512;
	return result;
}

Result<uint64_t> StaticFile::read(void *buffer, uint64_t count)
{
	std::lock_guard lock(mutex_);
	const uint64_t offset = position();
	auto result = readAt(offset, buffer, count);
	if (result.ok()) offset_.store(offset + result.value(), std::memory_order_relaxed);
	return result;
}

Result<uint64_t> StaticFile::readAt(uint64_t offset, void *buffer, uint64_t count)
{
	const uint64_t size = content_ ? content_->size() : 0;
	if (offset >= size || count == 0)
	{
		return uint64_t{ 0 };
	}
	const uint64_t take = std::min(count, size - offset);
	std::memcpy(buffer, content_->data() + offset, static_cast<size_t>(take));
	return take;
}

Result<uint64_t> StaticFile::write(const void *, uint64_t)
{
	return Error{ ErrorCode::Unsupported, path_ + " is read-only" };
}

Result<uint64_t> StaticFile::seek(int64_t offset, int whence)
{
	std::lock_guard lock(mutex_);
	auto result = seekPosition(position(), offset, whence, content_ ? content_->size() : 0);
	if (result.ok()) offset_.store(result.value(), std::memory_order_relaxed);
	return result;
}

MemoryFile::MemoryFile(std::string path, Generator generator)
	: path_(std::move(path))
	, generator_(std::move(generator))
{
}

std::shared_ptr<MemoryFile> MemoryFile::execSnapshot()
{
	std::lock_guard lock(mutex_);
	if (!generator_) return {};
	auto copy = std::make_shared<MemoryFile>(path_, Generator{});
	copyDescriptionTo(*copy);
	copy->content_ = content_ && content_->ok() ? *content_ : generator_();
	copy->offset_.store(position(), std::memory_order_relaxed);
	return copy;
}

void MemoryFile::freeze()
{
	std::lock_guard lock(mutex_);
	if (!generator_) return;
	if (!content_ || !content_->ok()) content_ = generator_();
	generator_ = {};
	positional_.reset();
}

Result<FileStat> MemoryFile::stat()
{
	// A proc file can contain data even when its inode reports size zero.
	FileStat result;
	result.inode = std::hash<std::string>{}(path_);
	result.mode = S_IFREG | 0444;
	return result;
}

Result<uint64_t> MemoryFile::read(void *buffer, uint64_t count)
{
	std::lock_guard lock(mutex_);
	const uint64_t offset = position();
	auto result = readLocked(offset, buffer, count, false);
	if (result.ok()) offset_.store(offset + result.value(), std::memory_order_relaxed);
	return result;
}

Result<uint64_t> MemoryFile::readAt(uint64_t offset, void *buffer, uint64_t count)
{
	std::lock_guard lock(mutex_);
	return readLocked(offset, buffer, count, true);
}

Result<uint64_t> MemoryFile::readLocked(uint64_t offset, void *buffer, uint64_t count, bool positional)
{
	if (count == 0) return uint64_t{ 0 };
	// pread(0) starts an independent sequence. It must not replace the
	// remaining bytes of an in-progress read through a duplicate descriptor.
	auto &snapshot = positional && generator_ ? positional_ : content_;
	if (generator_ && (!snapshot || !snapshot->ok() || (positional && offset == 0)))
	{
		snapshot = generator_();
	}
	if (!snapshot) return ioError("missing proc file generator");
	if (!snapshot->ok()) return snapshot->error();
	const auto &content = snapshot->value();
	if (offset >= content.size()) return uint64_t{ 0 };
	const uint64_t take = std::min<uint64_t>(count, content.size() - offset);
	std::memcpy(buffer, content.data() + offset, static_cast<size_t>(take));
	return take;
}

Result<uint64_t> MemoryFile::write(const void *, uint64_t)
{
	return Error{ ErrorCode::Unsupported, path_ + " is read-only" };
}

Result<uint64_t> MemoryFile::seek(int64_t offset, int whence)
{
	std::lock_guard lock(mutex_);
	// These byte-oriented proc files use the inode size. A seq_file only
	// accepts SEEK_SET and SEEK_CUR.
	std::optional<uint64_t> end;
	if (path_.ends_with("/auxv") || path_.ends_with("/cmdline")) end = 0;
	auto result = seekPosition(position(), offset, whence, end);
	if (!result.ok()) return result.error();
	if (generator_ && result.value() == 0 && (whence != SEEK_CUR || offset != 0))
	{
		content_.reset();
	}
	offset_.store(result.value(), std::memory_order_relaxed);
	return result;
}

Result<std::string> pinnedGuestPath(int fd, std::string_view root)
{
	std::error_code ec;
	const auto path = std::filesystem::read_symlink("/proc/self/fd/" + std::to_string(fd), ec);
	if (ec) return errnoToError(ec.value(), "cannot resolve open file");
	const std::string &name = path.native();
	if (root.empty() || !name.starts_with(root))
		return Error{ ErrorCode::NotFound, "file outside writable mount" };
	if (name.size() == root.size()) return std::string("/");
	if (root == "/") return name;
	if (name[root.size()] != '/')
		return Error{ ErrorCode::NotFound, "file outside writable mount" };
	return name.substr(root.size());
}

Result<std::string> HostFile::currentPath() const
{
	if (sandbox_root_.empty()) return guest_path_;
	return pinnedGuestPath(fd_, sandbox_root_);
}

Result<std::shared_ptr<HostFile>> HostFile::pinForMapping(bool shared) const
{
	// Keep the inode and positional I/O alive, without extending the VFS lock
	// owner or the lifetime of a guest descriptor. Share one pin across VMAs.
	std::lock_guard lock(state_mutex_);
	const bool writer = shared && writable_ && !from_root_ && !proc_snapshot_;
	auto &cached = writer ? shared_writer_ : mapping_pin_;
	if (auto pin = cached.lock()) return pin;
	// Linux applies O_APPEND even to pwrite. A dup would share later
	// F_SETFL changes, so isolate the mapping from descriptor status flags.
	const int copy = writer ? ::open(("/proc/self/fd/" + std::to_string(fd_)).c_str(), O_RDWR | O_CLOEXEC) :
		::fcntl(fd_, F_DUPFD_CLOEXEC, 0);
	if (copy < 0) return errnoToError(errno, "cannot pin mapped file");
	auto pin = std::shared_ptr<HostFile>(new HostFile(guest_path_, copy, initial_size_, writer));
	pin->from_root_ = from_root_;
	pin->sandbox_root_ = sandbox_root_;
	cached = pin;
	return pin;
}

Result<void> HostFile::updateStatusFlags(uint64_t flags)
{
	std::lock_guard lock(state_mutex_);
	const int previous = ::fcntl(fd_, F_GETFL);
	if (previous < 0) return errnoToError(errno, "cannot query file status");
	int next = previous & ~(O_APPEND | O_NONBLOCK);
	if (flags & kOAppend) next |= O_APPEND;
	if (flags & kONonblock) next |= O_NONBLOCK;
	if (::fcntl(fd_, F_SETFL, next) < 0) return errnoToError(errno, "cannot set file status");
	constexpr uint64_t change = kOAppend | kONonblock;
	setOpenFlags((openFlags() & ~change) | (flags & change));
	return {};
}

HostFile::~HostFile()
{
	if (fd_ >= 0)
	{
		::close(fd_);
	}
}

HostFile::HostFile(std::string guest_path, int fd, uint64_t size, bool writable)
	: guest_path_(std::move(guest_path))
	, fd_(fd)
	, initial_size_(size)
	, writable_(writable)
{
}

Result<std::unique_ptr<HostFile> > HostFile::open(std::string guest_path, std::string host_path,
	bool from_root)
{
	const int fd = ::open(host_path.c_str(), O_RDONLY | O_CLOEXEC);
	if (fd < 0)
	{
		return errnoToError(errno, "cannot open " + host_path);
	}
	struct stat info = {};
	if (::fstat(fd, &info) != 0)
	{
		const int error_number = errno;
		::close(fd);
		return errnoToError(error_number, "cannot stat " + host_path);
	}
	if (!S_ISREG(info.st_mode))
	{
		::close(fd);
		return Error{ S_ISDIR(info.st_mode) ? ErrorCode::IsDirectory : ErrorCode::Internal,
			host_path + " is not a regular file" };
	}
	auto file = std::unique_ptr<HostFile>(new HostFile(std::move(guest_path), fd,
		static_cast<uint64_t>(info.st_size), false));
	file->from_root_ = from_root;
	return file;
}

Result<std::unique_ptr<HostFile>> HostFile::reopenReadOnly() const
{
	// fd_ is owned by this description. Guest descriptor numbers and paths
	// are never interpreted in the host's /proc namespace.
	auto result = open(guest_path_, "/proc/self/fd/" + std::to_string(fd_), from_root_);
	if (result.ok())
	{
		result.value()->sandbox_root_ = sandbox_root_;
		result.value()->setProcSnapshot(proc_snapshot_);
		if (hasIdentity()) result.value()->setIdentity(identity());
	}
	return result;
}

Result<std::unique_ptr<HostFile> > HostFile::openWritable(std::string guest_path,
	std::string host_path,
	int host_flags,
	uint64_t access,
	uint64_t mode,
	const std::string &sandbox_root)
{
	// Identify a newly created file atomically. Host umask must not mask the
	// guest permissions a second time, nor may we chmod a pre-existing file.
	const int flags = host_flags | O_CLOEXEC | O_NOFOLLOW;
	const bool create = (flags & O_CREAT) != 0;
	const auto permissions = static_cast<mode_t>(mode);
	int fd = ::open(host_path.c_str(), create ? flags | O_EXCL : flags, permissions);
	const bool created = create && fd >= 0;
	if (fd < 0 && create && errno == EEXIST && !(flags & O_EXCL))
	{
		fd = ::open(host_path.c_str(), flags & ~O_CREAT);
	}
	if (fd < 0)
	{
		return errnoToError(errno, "cannot open " + host_path);
	}
	struct stat info = {};
	if (::fstat(fd, &info) != 0)
	{
		const int error_number = errno;
		::close(fd);
		return errnoToError(error_number, "cannot stat " + host_path);
	}
	if (!S_ISREG(info.st_mode))
	{
		::close(fd);
		return Error{ S_ISDIR(info.st_mode) ? ErrorCode::IsDirectory : ErrorCode::Internal,
			host_path + " is not a regular file" };
	}
	if (created && (info.st_mode & 0777) != permissions && ::fchmod(fd, permissions) != 0)
	{
		const int error_number = errno;
		::close(fd);
		return errnoToError(error_number, "cannot apply guest mode on " + host_path);
	}
	auto file = std::unique_ptr<HostFile>(new HostFile(std::move(guest_path), fd,
		static_cast<uint64_t>(info.st_size), access != 0));
	file->sandbox_root_ = sandbox_root;
	return file;
}

Result<FileStat> HostFile::stat()
{
	struct stat info = {};
	if (::fstat(fd_, &info) != 0)
	{
		return ioError("fstat failed");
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

// Each HostFile owns a separate open description. Let the same descriptor
// track sequential I/O, atomic append and seeks, including through dup.
Result<uint64_t> HostFile::read(void *buffer, uint64_t count)
{
	if (!count) return uint64_t{ 0 };
	const ssize_t received = ::read(fd_, buffer, static_cast<size_t>(count));
	if (received < 0) return errnoToError(errno, "read failed");
	return static_cast<uint64_t>(received);
}

Result<uint64_t> HostFile::readAt(uint64_t offset, void *buffer, uint64_t count)
{
	if (count == 0)
	{
		return uint64_t{ 0 };
	}
	const ssize_t received = ::pread(fd_, buffer, static_cast<size_t>(count),
		static_cast<off_t>(offset));
	if (received < 0)
	{
		return errnoToError(errno, "pread failed");
	}
	return static_cast<uint64_t>(received);
}

Result<uint64_t> HostFile::write(const void *buffer, uint64_t count)
{
	if (!writable_)
	{
		return Error{ ErrorCode::BadFileDescriptor, guest_path_ + " is not writable" };
	}
	if (count == 0)
	{
		return uint64_t{ 0 };
	}
	const ssize_t written = ::write(fd_, buffer, static_cast<size_t>(count));
	if (written < 0)
	{
		return errnoToError(errno, "write failed on " + guest_path_);
	}
	return static_cast<uint64_t>(written);
}

Result<uint64_t> HostFile::writeAt(uint64_t offset, const void *buffer, uint64_t count)
{
	if (!writable_)
	{
		return Error{ ErrorCode::BadFileDescriptor, guest_path_ + " is not writable" };
	}
	if (count == 0)
	{
		return uint64_t{ 0 };
	}
	const ssize_t written = ::pwrite(fd_, buffer, static_cast<size_t>(count),
		static_cast<off_t>(offset));
	if (written < 0)
	{
		return errnoToError(errno, "pwrite failed on " + guest_path_);
	}
	return static_cast<uint64_t>(written);
}

Result<void> HostFile::truncate(uint64_t size)
{
	if (!writable_)
	{
		return Error{ ErrorCode::Unsupported, guest_path_ + " is read-only" };
	}
	if (::ftruncate(fd_, static_cast<off_t>(size)) != 0)
	{
		return ioError("ftruncate failed on " + guest_path_);
	}
	return {};
}

Result<void> HostFile::sync()
{
	if (::fsync(fd_) != 0)
	{
		return ioError("fsync failed on " + guest_path_);
	}
	return {};
}

Result<uint64_t> HostFile::seek(int64_t offset, int whence)
{
	if (whence != SEEK_SET && whence != SEEK_CUR && whence != SEEK_END)
		return Error{ ErrorCode::InvalidArgument, "invalid whence" };
	const off_t position = ::lseek(fd_, static_cast<off_t>(offset), whence);
	if (position < 0) return errnoToError(errno, "cannot seek host file");
	return static_cast<uint64_t>(position);
}

} // namespace duckemu::runtime::vfs
