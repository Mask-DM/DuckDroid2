// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/device/binder_state.hpp"
#include "runtime/vfs/fd_table.hpp"
#include "runtime/vfs/file_lock.hpp"
#include "runtime/vfs/file.hpp"
#include "runtime/vfs/mount_table.hpp"
#include "runtime/vfs/proc_fs.hpp"
#include "runtime/vfs/synthetic_file_system.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
class RuntimeClock;
namespace device
{
struct DeviceProfile;
}
}

namespace duckemu::runtime::vfs
{

class AndroidLogBuffer;
class HostRoFs;
class OverlayFs;
class ProcFs;
class SandboxFs;
class SyntheticMountFs;

// statfs(2) view of one mount (arm64 `struct statfs`, all 64-bit words).
struct FileSystemStats
{
	uint64_t type = 0;
	uint64_t block_size = 4096;
	uint64_t blocks = 0;
	uint64_t blocks_free = 0;
	uint64_t blocks_available = 0;
	uint64_t files = 0;
	uint64_t files_free = 0;
	uint32_t fsid[2] = {};
	uint64_t name_length = 255;
	uint64_t fragment_size = 4096;
	uint64_t flags = 0;
};

// ST_RDONLY in f_flags.
inline constexpr uint64_t kMountReadOnly = 0x1;

// One fixed synthetic namespace to mount (/dev, /dev/__properties__).
struct SyntheticMountConfig
{
	std::string prefix;
	const SyntheticFileSystem *files = nullptr;
};

struct VfsConfig
{
	uint32_t pid = 1000;
	uint32_t tid = 1;
	uint32_t parent_pid = 0;
	uint64_t initial_stack_pointer = 0;
	uint64_t main_stack_size = 0;
	std::string progname = "duckemu";
	std::function<uint32_t()> tracer_pid;
	std::function<bool()> trace_stopped;
	// Each root is a host directory that represents guest "/". Files are
	// exposed read-only, after canonicalising and checking the result stays
	// inside the root (symlinks may not escape).
	std::vector<std::string> host_roots;
	bool mmap_immutable_roots = false;

	// Host directory representing guest "/" for writes. It overlays the
	// read-only roots: open/stat try it first. Empty means no writes (EROFS).
	std::string write_root;

	// Owner stamped on every stat result; the device profile supplies the
	// target's app uid.
	uint32_t uid = 1000;
	uint32_t gid = 1000;
	uint32_t umask = 022;

	// When wall time is injected, stat timestamps come from it so a replay is
	// byte-identical. Null keeps the host's file times.
	RuntimeClock *clock = nullptr;

	// Device identity for /proc synthesis. Null keeps the built-in defaults.
	const device::DeviceProfile *device = nullptr;

	// Synthetic mounts outside the host roots (/dev, /dev/__properties__).
	// The namespaces outlive the VFS. Later entries win on overlap.
	std::vector<SyntheticMountConfig> synthetic_mounts;
};

// The process-level file system seen by guest syscalls: a descriptor table
// plus the path namespace. The namespace is a fixed mount table
// ([/] OverlayFs, /proc ProcFs, /dev and /dev/__properties__ synthetic); each
// mount owns its own precedence rules. Not thread-safe by itself; every
// access happens on the single guest CPU under the scheduler's execution
// lock.
class VirtualFileSystem
{
    public:
	VirtualFileSystem(RuntimeMemory &memory, VfsConfig config);
	~VirtualFileSystem();

	void inheritDescriptors(const VirtualFileSystem &source, bool exec);
	[[nodiscard]] AndroidLogBuffer &androidLog() const { return *android_log_; }
	[[nodiscard]] uint64_t allocateAnonymousInode()
	{
		return next_anonymous_inode_->fetch_add(1, std::memory_order_relaxed);
	}
	void releaseDescriptors();
	FileLockTable &fileLocks() { return *file_locks_; }
	// Fork inherits process values while callbacks and the child's identity
	// stay bound to the freshly constructed instance. Exec uses its new stack.
	void copyProcessStateFrom(const VirtualFileSystem &source);
	void setInitialStackPointer(GuestVA pointer)
	{
		config_.initial_stack_pointer = pointer.value();
	}
	[[nodiscard]] uint64_t mainStackSize() const { return config_.main_stack_size; }
	uint32_t setUmask(uint32_t value)
	{
		const uint32_t previous = config_.umask;
		config_.umask = value;
		return previous;
	}
	Result<void> setCloseOnExec(uint64_t fd, bool enabled)
	{
		return fds_.setCloseOnExec(fd, enabled);
	}
	[[nodiscard]] Result<bool> closeOnExec(uint64_t fd) const
	{
		return fds_.closeOnExec(fd);
	}
	[[nodiscard]] Result<std::string> resolveHostExecutable(std::string_view path,
		std::string *canonical_guest_path = nullptr) const;
	// Returns an identity only if resolving it through the mounted guest view
	// selects this same canonical host file, including overlay precedence.
	[[nodiscard]] std::optional<std::string> guestPathForHostExecutable(std::string_view path) const;

	VirtualFileSystem(const VirtualFileSystem &) = delete;
	VirtualFileSystem &operator=(const VirtualFileSystem &) = delete;

	void setAuxvProvider(std::function<Result<std::pair<GuestVA, uint64_t> >()> provider)
	{
		auxv_ = std::move(provider);
	}
	void setRegionNameResolver(std::function<std::string(GuestVA, std::string_view)> resolver)
	{
		region_names_ = std::move(resolver);
	}
	void setThreadInfoProvider(std::function<ProcThreadInfo()> provider)
	{
		thread_info_ = std::move(provider);
	}

	// openat(2). Reads see the writable sandbox first, then the read-only
	// roots. Write access, O_CREAT, O_TRUNC and O_APPEND require a writable
	// sandbox; without one they answer EROFS.
	[[nodiscard]] Result<uint64_t> open(uint64_t dirfd,
		std::string_view path,
		uint64_t flags,
		uint64_t mode = 0666);

	// unlinkat(2)/renameat(2). Both only reach the writable layer; a path
	// that exists solely under a read-only root answers EROFS, and a rename
	// between mounts answers EXDEV.
	Result<void> mkdir(uint64_t dirfd, std::string_view path, uint64_t mode);
	Result<void> changeMode(uint64_t dirfd, std::string_view path, uint64_t mode);
	Result<void> unlink(uint64_t dirfd, std::string_view path, bool remove_directory);
	Result<void> rename(uint64_t old_dirfd,
		std::string_view old_path,
		uint64_t new_dirfd,
		std::string_view new_path);

	// ftruncate(2)/fsync(2) on an open description.
	Result<void> truncateFd(uint64_t fd, uint64_t size);
	Result<void> syncFd(uint64_t fd);
	// newfstatat(2) with a path. AT_EMPTY_PATH is handled by the caller.
	[[nodiscard]] Result<FileStat> stat(uint64_t dirfd, std::string_view path, bool follow_final = true);
	[[nodiscard]] Result<FileStat> statFd(uint64_t fd) const;
	// faccessat(2). W_OK only holds inside the writable layer; X_OK follows the
	// process identity and the mode bits in the guest's stat view.
	Result<void> accessFd(uint64_t fd, uint64_t mode);
	Result<void> access(uint64_t dirfd, std::string_view path, uint64_t mode, bool follow_final = true);

	// readlinkat(2) on overlay links and /proc magic links. Relative link
	// contents are returned as stored, including when the target is absent.
	[[nodiscard]] Result<std::string> readLink(uint64_t dirfd, std::string_view path);

	// statfs(2)/fstatfs(2). Paths are classified into the mounts the device
	// picture describes (/data capacity comes from DeviceProfile).
	[[nodiscard]] Result<FileSystemStats> statfs(uint64_t dirfd, std::string_view path);
	[[nodiscard]] Result<FileSystemStats> statfsFd(uint64_t fd);
	// The view a bare /proc, /dev or /data path would get; used by handlers
	// for descriptor kinds that carry no path.
	[[nodiscard]] FileSystemStats fileSystemForPath(const std::string &guest_path) const;

	[[nodiscard]] File *find(uint64_t fd) const
	{
		return fds_.find(fd);
	}
	// Requires the instance execution lock. Pins the original open file
	// description across close or dup3 replacing the descriptor number.
	[[nodiscard]] Result<std::shared_ptr<File> > describe(uint64_t fd);
	// close(2). The permanently installed standard descriptors answer success
	// without being discarded.
	Result<void> close(uint64_t fd);

	[[nodiscard]] Result<uint64_t> createUnixSocket(uint32_t type, uint32_t flags);

	// Inserts an already-built description (eventfd/timerfd/epoll instances).
	[[nodiscard]] Result<uint64_t> add(std::unique_ptr<File> file, bool close_on_exec = false)
	{
		return fds_.insertShared(std::shared_ptr<File>(std::move(file)), FdTable::kFirstGuestFd, close_on_exec);
	}

	// Descriptor activity is shared across fork and exec. Callbacks must
	// only enqueue a deferred wake: the waiting scheduler rechecks readiness
	// with its own descriptor table, memory and clock.
	uint64_t addActivityWaiter(std::function<void()> callback);
	void removeActivityWaiter(uint64_t id);
	void notifyActivity();

	// dup(2) / F_DUPFD: lowest free descriptor >= `minimum` for the same open
	// file description. The standard streams live in the table, so dup(1)
	// shares the host stdout description.
	[[nodiscard]] Result<uint64_t> duplicate(uint64_t fd,
		uint64_t minimum = FdTable::kFirstGuestFd);
	// dup2(2)/dup3(2) onto an exact descriptor, including 0/1/2.
	[[nodiscard]] Result<void> duplicateTo(uint64_t fd, uint64_t target, bool close_on_exec = false);

	[[nodiscard]] const VfsConfig &config() const
	{
		return config_;
	}
	[[nodiscard]] const MountTable &mounts() const
	{
		return *mounts_;
	}
	// The binder entity of this process: the context manager, the work queued
	// for each thread and the buffers in the /dev/binder mapping.
	[[nodiscard]] device::BinderState &binder() { return binder_; }
	// The path a lookup of `path` relative to `dirfd` is for, as this file
	// system names it: absolute and normalized. A syscall that looked a path
	// up and found nothing says that name, so that the file the guest asked
	// for is known by where it would be.
	[[nodiscard]] Result<std::string> normalizePath(std::string_view path) const;
	[[nodiscard]] Result<std::string> resolvePath(uint64_t dirfd, std::string_view path) const;

    private:
	// Stamps the configured owner and, when wall time is injected, the
	// replayed timestamps onto a stat result.
	void applyOwner(FileStat &stat) const;
	[[nodiscard]] Result<MountPoint> resolveMount(const std::string &guest_path) const;
	// Snapshot the directory and install a DirFile descriptor.
	[[nodiscard]] Result<uint64_t> openDirectory(const std::string &guest_path,
		const MountPoint &mount_point,
		uint64_t flags);
	// readlink target of an open descriptor (/proc/self/fd/N).
	[[nodiscard]] Result<std::string> fileLink(File &file);
	[[nodiscard]] ProcContext procContext() const;
	[[nodiscard]] Result<std::string> fdInfo(uint32_t fd) const;
	void bindProcPath(std::string &path, bool follow_final) const;
	[[nodiscard]] std::optional<uint32_t> procDescriptor(std::string_view path) const;

	RuntimeMemory &memory_;
	VfsConfig config_;
	FdTable fds_;
	std::shared_ptr<AndroidLogBuffer> android_log_;
	// Sockets and pipe pairs draw from one namespace shared across fork and exec.
	std::shared_ptr<std::atomic<uint64_t>> next_anonymous_inode_ = std::make_shared<std::atomic<uint64_t>>(1);
	std::shared_ptr<FileLockTable> file_locks_ = std::make_shared<FileLockTable>();
	device::BinderState binder_;

	std::vector<std::unique_ptr<HostRoFs> > host_roots_;
	std::unique_ptr<SandboxFs> sandbox_;
	std::unique_ptr<OverlayFs> overlay_;
	std::shared_ptr<ProcFs> proc_;
	std::vector<std::unique_ptr<SyntheticMountFs> > synthetic_;
	std::unique_ptr<MountTable> mounts_;

	struct Activity
	{
		std::mutex mutex;
		uint64_t next_id = 1;
		std::unordered_map<uint64_t, std::function<void()> > waiters;
	};
	std::shared_ptr<Activity> activity_ = std::make_shared<Activity>();
	std::function<std::string(GuestVA, std::string_view)> region_names_;
	std::function<ProcThreadInfo()> thread_info_;
	std::function<Result<std::pair<GuestVA, uint64_t> >()> auxv_;
};

} // namespace duckemu::runtime::vfs
