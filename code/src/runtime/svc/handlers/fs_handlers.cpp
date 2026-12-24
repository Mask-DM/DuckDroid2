// SPDX-License-Identifier: GPL-2.0-only
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <sys/socket.h>
#include <sys/stat.h>

#include "common/log/logger.hpp"
#include "duckemu_aosp15.hpp"
#include "runtime/backend/unicorn/unicorn_engine.hpp"
#include "runtime/device/binder_state.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/svc/handler.hpp"
#include "runtime/threads/pending_syscall.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/thread_system.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/dir_file.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

constexpr uint64_t kMaxIoBytes = 1ULL << 20; // getdents64: 1 MiB per call
constexpr uint64_t kIoChunkBytes = 1ULL << 20; // one step of a read or write
constexpr uint64_t kMaxPathBytes = 4096;
// These records cross the guest boundary. The host's libc layout may differ.
namespace fs_abi = aosp15;

// DUCKEMU_IO_TRACE=1: one line per openat/read/pread64/write/close/lseek with
// the guest path, so a target's real file inputs are visible without a device.
bool ioTraceEnabled()
{
	static const bool enabled = std::getenv("DUCKEMU_IO_TRACE") != nullptr;
	return enabled;
}

const char *filePathOrDash(vfs::VirtualFileSystem &vfs, uint64_t fd)
{
	vfs::File *file = vfs.find(fd);
	return file != nullptr ? file->path().data() : "-";
}

void traceIo(const char *operation,
	uint64_t fd,
	const char *path,
	uint64_t requested,
	int64_t result)
{
	if (!ioTraceEnabled()) {
		return;
	}
	std::fprintf(stderr, "io %s fd=%llu path=%s req=%llu -> %lld\n", operation,
		static_cast<unsigned long long>(fd), path,
		static_cast<unsigned long long>(requested),
		static_cast<long long>(result));
}

void traceOpen(const char *path, uint64_t flags, int64_t result)
{
	if (!ioTraceEnabled()) {
		return;
	}
	std::fprintf(stderr, "io openat path=%s flags=0x%llx -> %lld\n", path,
		static_cast<unsigned long long>(flags), static_cast<long long>(result));
}

int64_t toErrno(const Error &error)
{
	switch (error.code) {
	case ErrorCode::NotFound:
		return kError(kEnoent);
	case ErrorCode::PermissionDenied:
		return kError(kEacces);
	case ErrorCode::InvalidArgument:
		return kError(kEinval);
	case ErrorCode::AlreadyExists:
		return kError(kEexist);
	case ErrorCode::Unsupported:
	case ErrorCode::ReadOnly:
		return kError(kErofs);
	case ErrorCode::CrossDevice:
		return kError(kExdev);
	case ErrorCode::BadFileDescriptor:
		return kError(kEbadf);
	case ErrorCode::IsDirectory:
		return kError(kEisdir);
	case ErrorCode::SymlinkLoop:
		return kError(kEloop);
	case ErrorCode::NotDirectory:
		return kError(kEnotdir);
	case ErrorCode::NoDeviceAddress:
		return kError(ENXIO);
	case ErrorCode::BrokenPipe:
		return kError(kEpipe);
	case ErrorCode::NotConnected:
		return kError(ENOTCONN);
	case ErrorCode::NotSeekable:
		return kError(kEspipe);
	case ErrorCode::WouldBlock:
		return kError(kEagain);
	case ErrorCode::OutOfMemory:
		return kError(kEnomem);
	default:
		return kError(kEio);
	}
}

// File descriptors occupy the low word even for raw arm64 syscall callers.
constexpr uint32_t guestFd(uint64_t value)
{
	return static_cast<uint32_t>(value);
}

// A dirfd is a signed 32-bit syscall argument. Preserve AT_FDCWD when
// bionic writes Wn, and discard the upper word for ordinary fds too.
constexpr uint64_t guestDirfd(uint64_t value)
{
	return static_cast<uint64_t>(static_cast<int32_t>(value));
}

// The errno of a lookup of `path` (relative to `dirfd`), 0 when it found what
// it looked for. A path that is not there is said on the call: the guest asked
// for a file this file system does not hold, which is the environment's to
// give, and it is named as the guest names it absolutely. An empty path is no
// file asked for, and a dirfd that names no directory is answered as it is.
template <typename T>
int64_t lookupErrno(SyscallContext &ctx, uint64_t dirfd, const std::string &path, const Result<T> &answer)
{
	const bool missing = !answer.ok() && answer.error().code == ErrorCode::NotFound;
	if (!path.empty() && (missing || ctx.monitor))
	{
		const auto named = ctx.vfs.resolvePath(dirfd, path);
		if (named.ok())
		{
			if (missing)
			{
				ctx.miss(named.value());
				ctx.event.path_miss = answer.error().path_miss;
			}
			if (ctx.monitor) ctx.observePath(named.value());
		}
	}
	return answer.ok() ? 0 : toErrno(answer.error());
}

// Use the operand selected by the failing lookup. A later stat of the
// source would follow its final link and could observe a different name.
int64_t renameErrno(SyscallContext &ctx,
                    uint64_t old_dirfd,
                    const std::string &old_path,
                    uint64_t new_dirfd,
                    const std::string &new_path,
                    const Result<void> &renamed)
{
	const bool missing = !renamed.ok() && renamed.error().code == ErrorCode::NotFound;
	if (ctx.monitor || missing)
	{
		const auto source = ctx.vfs.resolvePath(old_dirfd, old_path);
		const auto target = ctx.vfs.resolvePath(new_dirfd, new_path);
		if (ctx.monitor)
		{
			if (source.ok()) ctx.observePath(source.value());
			if (target.ok()) ctx.observePath(target.value(), true);
		}
		if (missing && renamed.error().operand != Error::Operand::Unspecified)
		{
			ctx.event.path_miss = renamed.error().path_miss;
			ctx.event.rename_destination_missing = renamed.error().operand == Error::Operand::Destination;
			const auto &absent = ctx.event.rename_destination_missing ? target : source;
			if (absent.ok()) ctx.miss(absent.value());
		}
	}
	return renamed.ok() ? 0 : toErrno(renamed.error());
}

// Reads a NUL-terminated guest string. Returns 0 or a negative errno.
int64_t readPath(SyscallContext &ctx, uint64_t address, std::string &path)
{
	path.clear();
	for (uint64_t i = 0; i < kMaxPathBytes; ++i) {
		char byte = 0;
		if (!ctx.memory.read(GuestVA{ address + i }, &byte, 1).ok()) {
			return kError(kEfault);
		}
		if (byte == '\0') {
			return 0;
		}
		path.push_back(byte);
	}
	return kError(kEnametoolong);
}

template <size_t Offset, size_t Size, typename T>
void putField(std::array<uint8_t, Size> &bytes, T value)
{
	static_assert(Offset + sizeof(T) <= Size);
	std::memcpy(bytes.data() + Offset, &value, sizeof(value));
}

int64_t writeStat(SyscallContext &ctx, uint64_t address, const vfs::FileStat &stat)
{
	std::array<uint8_t, fs_abi::kStatSize> bytes{};
	putField<fs_abi::kStatDeviceOffset>(bytes, stat.device);
	putField<fs_abi::kStatInodeOffset>(bytes, stat.inode);
	putField<fs_abi::kStatModeOffset>(bytes, stat.mode);
	putField<fs_abi::kStatNlinkOffset>(bytes, stat.link_count);
	putField<fs_abi::kStatUidOffset>(bytes, stat.uid);
	putField<fs_abi::kStatGidOffset>(bytes, stat.gid);
	putField<fs_abi::kStatRdevOffset>(bytes, stat.rdev);
	putField<fs_abi::kStatSizeOffset>(bytes, stat.size);
	putField<fs_abi::kStatBlkSizeOffset>(bytes, stat.block_size);
	putField<fs_abi::kStatBlocksOffset>(bytes, stat.blocks);
	putField<fs_abi::kStatAtimeSecOffset>(bytes, stat.atime_seconds);
	putField<fs_abi::kStatAtimeNsecOffset>(bytes, stat.atime_nanoseconds);
	putField<fs_abi::kStatMtimeSecOffset>(bytes, stat.mtime_seconds);
	putField<fs_abi::kStatMtimeNsecOffset>(bytes, stat.mtime_nanoseconds);
	putField<fs_abi::kStatCtimeSecOffset>(bytes, stat.ctime_seconds);
	putField<fs_abi::kStatCtimeNsecOffset>(bytes, stat.ctime_nanoseconds);

	auto written = ctx.memory.write(GuestVA{ address }, bytes.data(), bytes.size());
	return written.ok() ? 0 : kError(kEfault);
}

int64_t writeStatfs(SyscallContext &ctx, uint64_t address, const vfs::FileSystemStats &stats)
{
	std::array<uint8_t, fs_abi::kStatfsSize> bytes{};
	putField<fs_abi::kStatfsTypeOffset>(bytes, stats.type);
	putField<fs_abi::kStatfsBlockSizeOffset>(bytes, stats.block_size);
	putField<fs_abi::kStatfsBlocksOffset>(bytes, stats.blocks);
	putField<fs_abi::kStatfsBlocksFreeOffset>(bytes, stats.blocks_free);
	putField<fs_abi::kStatfsBlocksAvailableOffset>(bytes, stats.blocks_available);
	putField<fs_abi::kStatfsFilesOffset>(bytes, stats.files);
	putField<fs_abi::kStatfsFilesFreeOffset>(bytes, stats.files_free);
	putField<fs_abi::kStatfsFsidFirstOffset>(bytes, stats.fsid[0]);
	putField<fs_abi::kStatfsFsidSecondOffset>(bytes, stats.fsid[1]);
	putField<fs_abi::kStatfsNameLengthOffset>(bytes, stats.name_length);
	putField<fs_abi::kStatfsFragmentSizeOffset>(bytes, stats.fragment_size);
	putField<fs_abi::kStatfsFlagsOffset>(bytes, stats.flags);

	auto written = ctx.memory.write(GuestVA{ address }, bytes.data(), bytes.size());
	return written.ok() ? 0 : kError(kEfault);
}

int64_t sysStatfs(SyscallContext &ctx)
{
	std::string path;
	const int64_t path_error = readPath(ctx, ctx.args[0], path);
	if (path_error != 0) {
		return path_error;
	}
	auto stats = ctx.vfs.statfs(fs_abi::kAtFdcwd, path);
	const int64_t failed = lookupErrno(ctx, fs_abi::kAtFdcwd, path, stats);
	if (failed != 0) {
		return failed;
	}
	return writeStatfs(ctx, ctx.args[1], stats.value());
}

int64_t sysFstatfs(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	ctx.observeFd(fd);
	auto result = ctx.vfs.statfsFd(fd);
	if (!result.ok())
	{
		return toErrno(result.error());
	}
	return writeStatfs(ctx, ctx.args[1], result.value());
}

int64_t sysReadlinkat(SyscallContext &ctx)
{
	const auto dirfd = guestDirfd(ctx.args[0]);
	std::string path;
	const int64_t path_error = readPath(ctx, ctx.args[1], path);
	if (path_error != 0) {
		return path_error;
	}
	const uint64_t buffer = ctx.args[2];
	const uint64_t size = ctx.args[3];
	if (size == 0) {
		return kError(kEinval);
	}

	auto target = ctx.vfs.readLink(dirfd, path);
	const int64_t failed = lookupErrno(ctx, dirfd, path, target);
	if (failed != 0) {
		return failed;
	}
	// readlink(2) copies without a terminator and truncates silently.
	const uint64_t take = std::min<uint64_t>(size, target.value().size());
	auto written = ctx.memory.write(GuestVA{ buffer }, target.value().data(), take);
	if (!written.ok()) {
		return kError(kEfault);
	}
	return static_cast<int64_t>(take);
}

// The result of a transfer that moved `total` bytes: the bytes moved when a later
// piece failed, the errno when nothing moved.
int64_t transferResult(uint64_t total, int64_t failure)
{
	return failure != 0 && total == 0 ? failure : static_cast<int64_t>(total);
}

// RuntimeMemory's host interface deliberately ignores guest protection
// bits. Only the accessible prefix of a guest I/O buffer may be transferred.
// The dispatcher serializes mappings until the syscall returns.
uint64_t accessiblePrefix(const RuntimeMemory &memory, uint64_t address, uint64_t length, GuestPerm access)
{
	uint64_t done = 0;
	while (done < length)
	{
		const uint64_t cursor = address + done;
		if (cursor != untagAddress(cursor)) break;
		const auto region = memory.regionAt(GuestVA{ cursor });
		if (!region || !(region->perms & access) || cursor >= region->backedEnd()) break;
		done += std::min(length - done, region->backedEnd() - cursor);
	}
	return done;
}

struct IoVec
{
	uint64_t base;
	uint64_t size;
};

// Collect affected VMA slices while their retained reader still sees the
// pre-write file. The worker execution lock spans this call and commit.
Result<RuntimeMemory::FileUpdate> prepareFileUpdate(SyscallContext &ctx, uint64_t fd,
	uint64_t offset, uint64_t length = 0, bool positional = false)
{
	auto *file = ctx.vfs.find(fd);
	if (!file || file->kind() != vfs::FileKind::Host || file->rootFile())
		return RuntimeMemory::FileUpdate{};
	const auto info = ctx.vfs.statFd(fd);
	if (!info.ok()) return info.error();
	const auto &node = info.value();
	if (length)
	{
		// On Linux O_APPEND affects pwrite as well as write.
		if (file->openFlags() & vfs::kOAppend) offset = node.size;
		else if (!positional)
		{
			const auto pos = file->seek(0, SEEK_CUR);
			if (!pos.ok()) return pos.error();
			offset = pos.value();
		}
	}
	auto update = ctx.memory.prepareFileUpdate(node.device, node.inode, node.size, offset);
	if (!update.aliases.empty() && offset > node.size && node.size % kGuestPageSize)
	{
		auto retained = ctx.vfs.describe(fd);
		if (!retained.ok()) return retained.error();
		update.growth_file = std::move(retained).value();
	}
	return update;
}

bool commitFileUpdate(SyscallContext &ctx, const RuntimeMemory::FileUpdate &update,
	std::span<const uint8_t> written = {})
{
	if (update.aliases.empty()) return true;
	if (ctx.memory.commitFileUpdate(update, written).ok()) return true;
	ctx.thread.engine->stop();
	return false;
}

int64_t writeBuffers(SyscallContext &ctx, vfs::File &file, std::span<const IoVec> vectors,
	uint64_t wanted, bool positional)
{
	std::vector<uint8_t> buffer(static_cast<size_t>(std::min(wanted, kIoChunkBytes)));
	uint64_t total = 0;
	for (const auto &vector : vectors)
	{
		const uint64_t base = untagAddress(vector.base);
		uint64_t done = 0;
		while (done < vector.size)
		{
			const auto chunk = std::min(vector.size - done, kIoChunkBytes);
			const auto piece = file.kind() == vfs::FileKind::Host ?
				accessiblePrefix(ctx.memory, base + done, chunk, PermRead) : chunk;
			if (!piece || !ctx.memory.read(GuestVA{ base + done }, buffer.data(), piece).ok())
				return transferResult(total, kError(kEfault));
			const auto update = prepareFileUpdate(ctx, guestFd(ctx.args[0]), ctx.args[3] + total, piece, positional);
			if (!update.ok()) return transferResult(total, toErrno(update.error()));
			auto written = positional ? file.writeAt(ctx.args[3] + total, buffer.data(), piece) :
				file.write(buffer.data(), piece);
			if (!written.ok()) return transferResult(total, toErrno(written.error()));
			if (written.value() && !commitFileUpdate(ctx, update.value(), { buffer.data(), written.value() }))
				return kError(kEio);
			done += written.value();
			total += written.value();
			if (written.value() < chunk) return static_cast<int64_t>(total);
		}
	}
	return static_cast<int64_t>(total);
}

int64_t sendLogDatagram(SyscallContext &ctx, std::span<const IoVec> vectors, uint64_t wanted)
{
	using Log = vfs::AndroidLogBuffer;
	// writev is one atomic send. The listener has a limited receive buffer,
	// but even the truncated tail must be readable before we publish anything.
	std::array<uint8_t, Log::kMaxPacket> bytes;
	size_t copied = 0;
	for (const auto &v : vectors)
	{
		const auto address = untagAddress(v.base);
		const auto count = std::min<uint64_t>(v.size, bytes.size() - copied);
		if (accessiblePrefix(ctx.memory, address, v.size, PermRead) != v.size ||
			(count && !ctx.memory.read(GuestVA{ address }, bytes.data() + copied, count).ok()))
			return kError(kEfault);
		copied += count;
	}
	const auto record = ctx.vfs.androidLog().receive(ctx.device.uid, ctx.pid, ctx.tid, ctx.event.seq,
		std::span<const uint8_t>(bytes.data(), copied), wanted > copied);
	ctx.event.log_datagram = true;
	if (record)
	{
		ctx.event.log_buffer = record->id;
		ctx.event.log_payload_size = static_cast<uint16_t>(record->payload.size());
		if (record->id != vfs::log_abi::kEvents && record->id != vfs::log_abi::kStats)
			ctx.event.log_priority = record->payload.front();
		ctx.events.publishAndroidLog(*record);
	}
	return static_cast<int64_t>(wanted);
}

int64_t sysWrite(SyscallContext &ctx, uint32_t number)
{
	const auto fd = guestFd(ctx.args[0]);
	const bool positional = number == kSysPwrite64;
	const bool vectored = number == kSysWritev;
	// ksys_pwrite64 rejects a negative offset even if fd is invalid.
	if (positional && ctx.args[3] > INT64_MAX)
	{
		ctx.observeFd(fd);
		ctx.event.transfer_limit = static_cast<uint32_t>(std::min(ctx.args[2], kMaxTransferBytes));
		return kError(kEinval);
	}
	auto *file = ctx.vfs.find(fd);
	if (!file) return kError(kEbadf);
	if (ctx.monitor)
	{
		ctx.observePath(file->path());
		if (!positional && file->kind() == vfs::FileKind::Pipe)
			ctx.event.pipe_inode = static_cast<const vfs::PipeFile &>(*file).inode();
	}

	IoVec single{ ctx.args[1], ctx.args[2] };
	std::vector<IoVec> segments;
	std::span<IoVec> vectors(&single, 1);
	if (vectored)
	{
		constexpr uint64_t kMaxVectors = 1024;
		if (ctx.args[2] > kMaxVectors) return kError(kEinval);
		segments.resize(static_cast<size_t>(ctx.args[2]));
		vectors = segments;
		const auto bytes = vectors.size_bytes();
		const auto address = untagAddress(ctx.args[1]);
		if (bytes && (accessiblePrefix(ctx.memory, address, bytes, PermRead) != bytes ||
			!ctx.memory.read(GuestVA{ address }, vectors.data(), bytes).ok()))
			return kError(kEfault);
	}
	// Validate all lengths before the first mutation, but copy data lazily.
	// MAX_RW_COUNT is one budget shared by the entire vector.
	uint64_t wanted = 0;
	for (auto &v : vectors)
	{
		if (v.size > INT64_MAX) return kError(kEinval);
		v.size = std::min(v.size, kMaxTransferBytes - wanted);
		wanted += v.size;
	}
	ctx.event.transfer_limit = static_cast<uint32_t>(wanted);
	if (file->kind() == vfs::FileKind::UnixSocket)
	{
		if (positional) return kError(kEspipe);
		// Import the iovec table first, but an unconnected socket rejects
		// the send before reading its payload. Empty writev skips the send.
		if (vectored && !wanted) return 0;
		if (!static_cast<const vfs::UnixSocketFile &>(*file).isLogWriter()) return kError(ENOTCONN);
		return sendLogDatagram(ctx, vectors, wanted);
	}
	if (!file->writable() && (!positional || file->kind() == vfs::FileKind::Host))
		return kError(kEbadf);
	const int64_t result = writeBuffers(ctx, *file, vectors, wanted, positional);
	traceIo(vectored ? "writev" : positional ? "pwrite" : "write", fd, file->path().data(), wanted, result);
	if (result > 0) ctx.vfs.notifyActivity();
	return result;
}

class PipeReadWait final : public threads::PendingSyscall
{
    public:
	PipeReadWait(RuntimeMemory &memory, vfs::VirtualFileSystem &vfs,
		std::shared_ptr<vfs::File> file, uint64_t fd, GuestVA buffer, uint64_t count)
		: memory_(memory), vfs_(vfs), file_(std::move(file)), fd_(fd), buffer_(buffer), count_(count)
	{
	}

	~PipeReadWait() override
	{
		// Disarm the operation before removing the buffer subscription. Old
		// copy-out callbacks may still run, but cannot queue an active wake.
		wake_.reset();
		activity_.reset();
	}

	void watch(std::shared_ptr<threads::DeferredWakeRegistration> registration)
	{
		wake_ = std::move(registration);
		activity_ = static_cast<vfs::PipeFile &>(*file_).watchActivity(wake_->callback());
	}

	std::optional<int64_t> evaluate()
	{
		auto result = static_cast<vfs::PipeFile &>(*file_).readTo(count_,
			[this](const void *bytes, uint64_t size) -> Result<uint64_t> {
				// Copy only writable guest ranges. A fault after progress is a
				// short read; an initial EFAULT leaves the pipe data untouched.
				const uint64_t base = untagAddress(buffer_.value());
				uint64_t copied = 0;
				while (copied < size)
				{
					const uint64_t address = base + copied;
					const auto region = memory_.regionAt(GuestVA{address});
					if (address < base || !region || (region->perms & PermWrite) == 0 ||
						address >= region->backedEnd())
					{
						return copied == 0 ? Result<uint64_t>{ Error{ ErrorCode::InvalidArgument,
							"pipe read buffer is not writable" } } : Result<uint64_t>{copied};
					}
					const uint64_t piece = std::min<uint64_t>(size - copied, region->backedEnd() - address);
					if (auto written = memory_.write(GuestVA{address},
						static_cast<const uint8_t *>(bytes) + copied, piece); !written.ok())
					{
						return copied == 0 ? Result<uint64_t>{written.error()} : Result<uint64_t>{copied};
					}
					copied += piece;
				}
				return copied;
			});
		if (!result.ok() && result.error().code == ErrorCode::WouldBlock)
		{
			return std::nullopt;
		}
		const int64_t answer = result.ok() ? static_cast<int64_t>(result.value()) :
			(result.error().code == ErrorCode::InvalidArgument ? kError(kEfault) : toErrno(result.error()));
		traceIo("read", fd_, file_->path().data(), count_, answer);
		if (result.ok())
		{
			vfs_.notifyActivity();
		}
		return answer;
	}

	std::optional<int64_t> complete(threads::WakeReason reason) override
	{
		if (reason == threads::WakeReason::PipeReadable)
		{
			return evaluate();
		}
		if (reason == threads::WakeReason::Signal)
		{
			return kError(kEintr);
		}
		return std::nullopt;
	}

    private:
	RuntimeMemory &memory_;
	vfs::VirtualFileSystem &vfs_;
	std::shared_ptr<vfs::File> file_;
	uint64_t fd_;
	GuestVA buffer_;
	uint64_t count_;
	std::shared_ptr<threads::DeferredWakeRegistration> wake_;
	std::shared_ptr<vfs::PipeActivityRegistration> activity_;
};

int64_t readPipe(SyscallContext &ctx, uint64_t fd, uint64_t address, uint64_t count)
{
	auto description = ctx.vfs.describe(fd);
	if (!description.ok())
	{
		return toErrno(description.error());
	}
	auto operation = std::make_unique<PipeReadWait>(ctx.memory, ctx.vfs, description.value(), fd,
		GuestVA{address}, count);
	if (auto result = operation->evaluate())
	{
		return *result;
	}
	if ((description.value()->openFlags() & vfs::kONonblock) != 0)
	{
		return kError(kEagain);
	}
	if (ctx.thread.nested_call_depth != 0)
	{
		ctx.degrade("blocking pipe read in a host-owned nested guest call is not supported");
		return kError(kEdeadlk);
	}
	operation->watch(ctx.threads.makeWakeCallback(ctx.thread, threads::WakeReason::PipeReadable));
	// A write or final close between the first read and subscription must
	// be observed here. A later notification remains queued across park.
	if (auto result = operation->evaluate())
	{
		return *result;
	}
	return ctx.threads.parkThread(ctx.thread, std::move(operation), 0);
}

// An inaccessible destination at EOF does not require copying any bytes.
// Do not issue a speculative read on the shared open description.
int64_t inaccessibleRead(vfs::File &file, bool positional, uint64_t offset)
{
	if (!positional)
	{
		const auto position = file.seek(0, SEEK_CUR);
		if (!position.ok()) return toErrno(position.error());
		offset = position.value();
	}
	if (file.kind() == vfs::FileKind::Memory)
	{
		// Generated proc files have zero st_size even when data is available.
		uint8_t byte;
		const auto peek = file.readAt(offset, &byte, 1);
		if (!peek.ok()) return toErrno(peek.error());
		return peek.value() ? kError(kEfault) : 0;
	}
	const auto status = file.stat();
	if (!status.ok()) return toErrno(status.error());
	return offset >= status.value().size ? 0 : kError(kEfault);
}

observer::ReadSource readSource(const vfs::File &file)
{
	using enum observer::ReadSource;
	switch (file.kind())
	{
	case vfs::FileKind::Pipe: return Pipe;
	case vfs::FileKind::UnixSocket: return Socket;
	case vfs::FileKind::Event: return Event;
	case vfs::FileKind::Timer: return Timer;
	case vfs::FileKind::Stdio: return Stdio;
	case vfs::FileKind::Directory: return Directory;
	case vfs::FileKind::Device:
	case vfs::FileKind::NullDevice:
	case vfs::FileKind::Binder: return Device;
	case vfs::FileKind::Epoll: return Unknown;
	default: break;
	}
	const auto path = file.path();
	if (path.starts_with("/proc/"))
	{
		// Only report a fixed leaf class. Never copy arbitrary path text,
		// task IDs or descriptor numbers to the monitor.
		const auto leaf = path.substr(path.rfind('/') + 1);
		if (leaf == "maps") return ProcMaps;
		if (leaf == "status") return ProcStatus;
		if (leaf == "stat") return ProcStat;
		if (leaf == "cmdline") return ProcCmdline;
		if (leaf == "comm") return ProcComm;
		if (leaf == "auxv") return ProcAuxv;
		if (leaf == "mem") return ProcMem;
		if (leaf == "version") return ProcVersion;
		if (leaf == "cpuinfo") return ProcCpuinfo;
		return Proc;
	}
	if (path.starts_with("/sys/")) return Sys;
	if (path.starts_with("/dev/")) return Device;
	if (path.starts_with("/system/") || path.starts_with("/vendor/") ||
		path.starts_with("/apex/") || path.starts_with("/product/")) return System;
	return File;
}

std::optional<int64_t> sysRead(SyscallContext &ctx, bool positional)
{
	const auto fd = guestFd(ctx.args[0]);
	const auto base = untagAddress(ctx.args[1]);
	const auto count = ctx.args[2];
	const auto offset = ctx.args[3];
	if (count > INT64_MAX) return kError(kEinval);
	const auto wanted = std::min(count, kMaxTransferBytes);
	ctx.event.transfer_limit = static_cast<uint32_t>(wanted);
	if (positional && offset > INT64_MAX)
	{
		ctx.observeFd(fd);
		return kError(kEinval);
	}
	auto *file = ctx.vfs.find(fd);
	if (!file) return kError(kEbadf);
	ctx.observePath(file->path());
	if (ctx.monitor && ctx.event.app_file == observer::AppFile::None)
		ctx.event.read_source = readSource(*file);
	if (file->kind() == vfs::FileKind::UnixSocket)
	{
		if (positional) return kError(kEspipe);
		if (!wanted) return 0;
		const auto &socket = static_cast<const vfs::UnixSocketFile &>(*file);
		if (socket.type() == SOCK_DGRAM && !(file->openFlags() & vfs::kONonblock))
			return std::nullopt; // A blocking receive needs a queue and a wake source.
	}
	if (!positional && file->kind() == vfs::FileKind::Pipe)
	{
		if (ctx.monitor) ctx.event.pipe_inode = static_cast<const vfs::PipeFile &>(*file).inode();
		return readPipe(ctx, fd, ctx.args[1], wanted);
	}
	if (!positional && (file->kind() == vfs::FileKind::Event || file->kind() == vfs::FileKind::Timer))
		return readEventCounter(ctx, fd, base, wanted);
	const auto kind = file->kind();
	const bool finite = kind == vfs::FileKind::Host || kind == vfs::FileKind::Memory ||
		kind == vfs::FileKind::Static;
	const bool device = kind == vfs::FileKind::Device || kind == vfs::FileKind::NullDevice;
	if ((finite || device) && (file->openFlags() & vfs::kAccessModeMask) == 1) return kError(kEbadf);
	std::vector<uint8_t> buffer(static_cast<size_t>(std::min(wanted, kIoChunkBytes)));
	uint64_t total = 0;
	int64_t failure = 0;
	while (total < wanted)
	{
		const auto chunk = std::min(wanted - total, kIoChunkBytes);
		// Check before consuming bytes from the shared offset or random stream.
		const auto piece = (finite || kind == vfs::FileKind::Device) ?
			accessiblePrefix(ctx.memory, base + total, chunk, PermWrite) : chunk;
		if (!piece)
		{
			if (!total) failure = finite ? inaccessibleRead(*file, positional, offset) : kError(kEfault);
			break;
		}
		auto read = positional ? file->readAt(offset + total, buffer.data(), piece) :
			file->read(buffer.data(), piece);
		if (!read.ok())
		{
			failure = toErrno(read.error());
			break;
		}
		if (!read.value()) break;
		if (!ctx.memory.write(GuestVA{ base + total }, buffer.data(), read.value()).ok())
		{
			failure = kError(kEfault);
			break;
		}
		total += read.value();
		if (read.value() < chunk) break;
	}
	const int64_t result = transferResult(total, failure);
	traceIo(positional ? "pread" : "read", fd, file->path().data(), wanted, result);
	if (!positional && !failure) ctx.vfs.notifyActivity();
	return result;
}

int64_t sysGetdents64(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	const uint64_t buffer_address = untagAddress(ctx.args[1]);
	const uint64_t count = ctx.args[2];
	if (count > kMaxIoBytes)
	{
		return kError(kEinval);
	}
	vfs::File *file = ctx.vfs.find(fd);
	if (file && ctx.monitor) ctx.observePath(file->path());
	if (file == nullptr)
	{
		return kError(kEbadf);
	}
	if (file->kind() != vfs::FileKind::Directory)
	{
		return kError(kEnotdir);
	}
	// Only advance over complete records that fit in writable guest memory.
	const auto capacity = accessiblePrefix(ctx.memory, buffer_address, count, PermWrite);
	std::vector<uint8_t> records(static_cast<size_t>(capacity));
	auto written = static_cast<vfs::DirFile *>(file)->readEntries(records.data(), count, capacity);
	if (!written.ok() && written.error().code == ErrorCode::Unmapped) return kError(kEfault);
	const int64_t result =
		written.ok() ? static_cast<int64_t>(written.value()) : toErrno(written.error());
	traceIo("getdents", fd, file->path().data(), count, result);
	if (!written.ok())
	{
		return result;
	}
	if (written.value() == 0)
	{
		return 0;
	}
	auto copied = ctx.memory.write(GuestVA{ buffer_address }, records.data(), written.value());
	if (!copied.ok())
	{
		return kError(kEfault);
	}
	return static_cast<int64_t>(written.value());
}

int64_t sysClose(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	// close() destroys the description, so keep the path alive for the trace.
	const std::string path = filePathOrDash(ctx.vfs, fd);
	ctx.observePath(path);
	auto closed = ctx.vfs.close(fd);
	traceIo("close", fd, path.c_str(), 0, closed.ok() ? 0 : kError(kEbadf));
	return closed.ok() ? 0 : kError(kEbadf);
}

int64_t sysLseek(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	vfs::File *file = ctx.vfs.find(fd);
	if (file && ctx.monitor) ctx.observePath(file->path());
	if (file == nullptr) {
		return kError(kEbadf);
	}
	auto result = file->seek(static_cast<int64_t>(ctx.args[1]), static_cast<int>(ctx.args[2]));
	const int64_t seek_result =
		result.ok() ? static_cast<int64_t>(result.value()) : toErrno(result.error());
	traceIo("lseek", fd, file->path().data(), ctx.args[1], seek_result);
	return seek_result;
}

int64_t sysOpenat(SyscallContext &ctx)
{
	std::string path;
	const int64_t path_error = readPath(ctx, ctx.args[1], path);
	if (path_error != 0) {
		return path_error;
	}
	const auto dirfd = guestDirfd(ctx.args[0]);
	const auto flags = static_cast<uint32_t>(ctx.args[2]);
	auto opened = ctx.vfs.open(dirfd, path, flags, ctx.args[3]);
	if (opened.ok() && (flags & vfs::kOTruncate))
	{
		// A truncating open discards all pages. Identity is known only
		// after path resolution and the overlay's copy-up have succeeded.
		const auto update = prepareFileUpdate(ctx, opened.value(), 0);
		if (!update.ok())
		{
			ctx.memory.failMapping(update.error(), nullptr);
			ctx.thread.engine->stop();
			return kError(kEio);
		}
		if (!commitFileUpdate(ctx, update.value())) return kError(kEio);
	}
	if (opened.ok() && (flags & vfs::kODirect) != 0)
	{
		ctx.degrade("O_DIRECT uses buffered guest file I/O");
	}
	const int64_t failed = opened.ok() ? 0 : lookupErrno(ctx, dirfd, path, opened);
	if (opened.ok())
		ctx.observePath(ctx.vfs.find(opened.value())->path());
	else if (!ctx.monitor)
	{
		// Non-monitor SVC subscribers also receive the existing open category.
		if (!ctx.missing_path.empty()) ctx.observePath(ctx.missing_path);
		else if (const auto named = ctx.vfs.resolvePath(dirfd, path); named.ok()) ctx.observePath(named.value());
	}
	const int64_t result = failed != 0 ? failed : static_cast<int64_t>(opened.value());
	traceOpen(path.c_str(), flags, result);
	return result;
}

int64_t sysUnlinkat(SyscallContext &ctx)
{
	std::string path;
	const int64_t path_error = readPath(ctx, ctx.args[1], path);
	if (path_error != 0)
	{
		return path_error;
	}
	// AT_REMOVEDIR selects rmdir(2); every other flag bit is refused as
	// EINVAL by the kernel.
	constexpr uint32_t kAtRemoveDir = 0x200;
	const auto flags = static_cast<uint32_t>(ctx.args[2]);
	if ((flags & ~kAtRemoveDir) != 0)
	{
		return kError(kEinval);
	}
	const auto dirfd = guestDirfd(ctx.args[0]);
	auto removed = ctx.vfs.unlink(dirfd, path, (flags & kAtRemoveDir) != 0);
	return lookupErrno(ctx, dirfd, path, removed);
}

int64_t sysRenameat(SyscallContext &ctx)
{
	std::string old_path;
	std::string new_path;
	int64_t path_error = readPath(ctx, ctx.args[1], old_path);
	if (path_error != 0)
	{
		return path_error;
	}
	path_error = readPath(ctx, ctx.args[3], new_path);
	if (path_error != 0)
	{
		return path_error;
	}
	const auto old_dirfd = guestDirfd(ctx.args[0]);
	const auto new_dirfd = guestDirfd(ctx.args[2]);
	auto renamed = ctx.vfs.rename(old_dirfd, old_path, new_dirfd, new_path);
	return renameErrno(ctx, old_dirfd, old_path, new_dirfd, new_path, renamed);
}

// renameat2(276). bionic's rename(3) goes through this on modern ROMs; only
// the flagless form is modelled (no RENAME_NOREPLACE/EXCHANGE/WHITEOUT).
int64_t sysRenameat2(SyscallContext &ctx)
{
	if (static_cast<uint32_t>(ctx.args[4]) != 0)
	{
		return kError(kEinval);
	}
	return sysRenameat(ctx);
}

int64_t sysFtruncate(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	ctx.observeFd(fd);
	const int64_t length = static_cast<int64_t>(ctx.args[1]);
	if (length < 0)
	{
		return kError(kEinval);
	}
	const auto *file = ctx.vfs.find(fd);
	if (file && file->kind() == vfs::FileKind::Host && !file->writable()) return kError(kEinval);
	const auto update = prepareFileUpdate(ctx, fd, static_cast<uint64_t>(length));
	if (!update.ok()) return toErrno(update.error());
	auto truncated = ctx.vfs.truncateFd(fd, static_cast<uint64_t>(length));
	if (!truncated.ok()) return toErrno(truncated.error());
	return commitFileUpdate(ctx, update.value()) ? 0 : kError(kEio);
}

int64_t sysFsync(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	ctx.observeFd(fd);
	auto synced = ctx.vfs.syncFd(fd);
	return synced.ok() ? 0 : toErrno(synced.error());
}

int64_t sysFchmodat(SyscallContext &ctx)
{
	std::string path;
	const int64_t error = readPath(ctx, ctx.args[1], path);
	if (error != 0) return error;

	const auto dirfd = guestDirfd(ctx.args[0]);
	const auto result = ctx.vfs.changeMode(dirfd, path, ctx.args[2]);
	if (!result.ok() && result.error().code == ErrorCode::Unsupported)
	{
		ctx.degrade("fchmodat requires a host capable of pinning a sandbox inode");
		return kError(kEnosys);
	}
	return lookupErrno(ctx, dirfd, path, result);
}

int64_t sysFaccessat(SyscallContext &ctx, uint32_t flags)
{
	const auto mode = static_cast<uint32_t>(ctx.args[2]);
	if ((mode & ~7u) || (flags & ~(fs_abi::kAtEmptyPath | fs_abi::kAtEAccess | fs_abi::kAtSymlinkNoFollow)))
		return kError(kEinval);
	std::string path;
	const int64_t path_error = readPath(ctx, ctx.args[1], path);
	if (path_error != 0) {
		return path_error;
	}
	const auto dirfd = guestDirfd(ctx.args[0]);
	if (path.empty() && (flags & fs_abi::kAtEmptyPath))
	{
		ctx.event.empty_path_fd = true;
		ctx.observeFd(dirfd);
		const auto allowed = ctx.vfs.accessFd(dirfd, mode);
		return allowed.ok() ? 0 : toErrno(allowed.error());
	}
	const bool follow = !(flags & fs_abi::kAtSymlinkNoFollow);
	auto result = ctx.vfs.access(dirfd, path, mode, follow);
	if (!follow && !result.ok() && result.error().code == ErrorCode::Unsupported)
	{
		ctx.degrade("faccessat2 follows links on synthetic mounts");
		result = ctx.vfs.access(dirfd, path, mode);
	}
	return lookupErrno(ctx, dirfd, path, result);
}

int64_t sysNewfstatat(SyscallContext &ctx)
{
	const auto dirfd = guestDirfd(ctx.args[0]);
	const uint64_t path_address = ctx.args[1];
	const uint64_t stat_address = ctx.args[2];
	const auto flags = static_cast<uint32_t>(ctx.args[3]);
	if (flags & ~(fs_abi::kAtEmptyPath | fs_abi::kAtNoAutomount | fs_abi::kAtSymlinkNoFollow)) return kError(kEinval);

	std::string path;
	if (path_address == 0) {
		if ((flags & fs_abi::kAtEmptyPath) == 0) {
			return kError(kEfault);
		}
	}
	else {
		const int64_t path_error = readPath(ctx, path_address, path);
		if (path_error != 0) {
			return path_error;
		}
	}

	vfs::FileStat stat;
	if (path.empty() && (flags & fs_abi::kAtEmptyPath) != 0) {
		ctx.event.empty_path_fd = true;
		ctx.observeFd(dirfd);
		// AT_FDCWD names the current directory, not a descriptor table slot.
		auto result = dirfd == fs_abi::kAtFdcwd ? ctx.vfs.stat(dirfd, ".") : ctx.vfs.statFd(dirfd);
		if (!result.ok()) {
			return toErrno(result.error());
		}
		stat = result.value();
	}
	else if (path.empty()) {
		return kError(kEnoent);
	}
	else {
		const bool follow = !(flags & fs_abi::kAtSymlinkNoFollow);
		auto result = ctx.vfs.stat(dirfd, path, follow);
		if (!follow && !result.ok() && result.error().code == ErrorCode::Unsupported)
		{
			ctx.degrade("newfstatat follows links on synthetic mounts");
			result = ctx.vfs.stat(dirfd, path);
		}
		const int64_t failed = lookupErrno(ctx, dirfd, path, result);
		if (failed != 0) {
			return failed;
		}
		stat = result.value();
	}
	return writeStat(ctx, stat_address, stat);
}

// Without a writable sandbox the mount is read-only and a real kernel answers
// EROFS; with one, the directory is created inside it.
int64_t sysMkdirat(SyscallContext &ctx)
{
	std::string path;
	const int64_t path_error = readPath(ctx, ctx.args[1], path);
	if (path_error != 0)
	{
		return path_error;
	}
	const auto dirfd = guestDirfd(ctx.args[0]);
	auto created = ctx.vfs.mkdir(dirfd, path, ctx.args[2]);
	return lookupErrno(ctx, dirfd, path, created);
}

int64_t sysDup(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	ctx.observeFd(fd);
	auto duplicated = ctx.vfs.duplicate(fd);
	return duplicated.ok() ? static_cast<int64_t>(duplicated.value()) : toErrno(duplicated.error());
}

int64_t sysDup3(SyscallContext &ctx)
{
	const auto old_fd = guestFd(ctx.args[0]);
	const auto new_fd = guestFd(ctx.args[1]);
	ctx.observeFd(old_fd);
	const uint64_t flags = ctx.args[2];
	if ((flags & ~vfs::kOCloExec) != 0 || old_fd == new_fd)
	{
		// dup3 only accepts O_CLOEXEC, and refuses identical descriptors
		// (dup2 accepts them as a no-op).
		return kError(kEinval);
	}
	auto moved = ctx.vfs.duplicateTo(old_fd, new_fd, (flags & vfs::kOCloExec) != 0);
	return moved.ok() ? static_cast<int64_t>(new_fd) : toErrno(moved.error());
}

bool fdIsOpen(SyscallContext &ctx, uint64_t fd)
{
	return ctx.vfs.find(fd) != nullptr;
}

// ---------------------------------------------------------------------------
// /dev/binder
// ---------------------------------------------------------------------------
// The guest has no system server: the process itself hosts the service manager
// and the services it asks for. The device answers the driver's control ioctls,
// hands a transaction to a looper thread of the same process and carries the
// reply back. The three places where this departs from the kernel are listed on
// device::BinderState.

using device::binderIoc;

constexpr uint64_t kBinderWriteRead = binderIoc(3, 48, 'b', 1);
constexpr uint64_t kBinderSetMaxThreads = binderIoc(1, 4, 'b', 5);
constexpr uint64_t kBinderSetContextMgr = binderIoc(1, 4, 'b', 7);
constexpr uint64_t kBinderThreadExit = binderIoc(1, 4, 'b', 8);
constexpr uint64_t kBinderVersion = binderIoc(3, 4, 'b', 9);
constexpr uint64_t kBinderSetContextMgrExt = binderIoc(1, 24, 'b', 13);
constexpr uint64_t kBinderOnewaySpamDetection = binderIoc(1, 4, 'b', 16);
constexpr int32_t kBinderProtocolVersion = 8;

// Command protocol (linux/android/binder.h): _IOW('c', n, payload) or _IO('c', n).
// The encoded size is the payload the kernel's binder_thread_write reads after
// the opcode, which is also what the command occupies in the write buffer.
constexpr uint32_t kBcTransaction = static_cast<uint32_t>(binderIoc(1, 64, 'c', 0));
constexpr uint32_t kBcReply = static_cast<uint32_t>(binderIoc(1, 64, 'c', 1));
constexpr uint32_t kBcFreeBuffer = static_cast<uint32_t>(binderIoc(1, 8, 'c', 3));
constexpr uint32_t kBcIncrefs = static_cast<uint32_t>(binderIoc(1, 4, 'c', 4));
constexpr uint32_t kBcAcquire = static_cast<uint32_t>(binderIoc(1, 4, 'c', 5));
constexpr uint32_t kBcRelease = static_cast<uint32_t>(binderIoc(1, 4, 'c', 6));
constexpr uint32_t kBcDecrefs = static_cast<uint32_t>(binderIoc(1, 4, 'c', 7));
constexpr uint32_t kBcIncrefsDone = static_cast<uint32_t>(binderIoc(1, 16, 'c', 8));
constexpr uint32_t kBcAcquireDone = static_cast<uint32_t>(binderIoc(1, 16, 'c', 9));
constexpr uint32_t kBcRegisterLooper = static_cast<uint32_t>(binderIoc(0, 0, 'c', 11));
constexpr uint32_t kBcEnterLooper = static_cast<uint32_t>(binderIoc(0, 0, 'c', 12));
constexpr uint32_t kBcExitLooper = static_cast<uint32_t>(binderIoc(0, 0, 'c', 13));
constexpr uint32_t kBcRequestDeathNotification = static_cast<uint32_t>(binderIoc(1, 12, 'c', 14));
constexpr uint32_t kBcClearDeathNotification = static_cast<uint32_t>(binderIoc(1, 12, 'c', 15));
constexpr uint32_t kBcDeadBinderDone = static_cast<uint32_t>(binderIoc(1, 8, 'c', 16));
constexpr uint32_t kBcTransactionSg = static_cast<uint32_t>(binderIoc(1, 72, 'c', 17));
constexpr uint32_t kBcReplySg = static_cast<uint32_t>(binderIoc(1, 72, 'c', 18));

// TF_ONE_WAY: the caller wants no reply.
constexpr uint32_t kTransactionFlagOneWay = 0x01;

// Field order as libbinder passes it: the write buffer precedes the read
// size (DUCKEMU_BINDER_TRACE on a guest process).
struct BinderWriteRead
{
	uint64_t write_size;
	uint64_t write_consumed;
	uint64_t write_buffer;
	uint64_t read_size;
	uint64_t read_consumed;
	uint64_t read_buffer;
};
static_assert(sizeof(BinderWriteRead) == 48, "arm64 struct binder_write_read");

// Bytes one BC_* command occupies in the write buffer: the opcode plus the
// payload the kernel reads after it. 0 marks a command the kernel refuses with
// EINVAL: an unknown opcode, and BC_ACQUIRE_RESULT / BC_ATTEMPT_ACQUIRE, which
// the driver does not support.
size_t binderCommandSize(uint32_t command)
{
	switch (command)
	{
	case kBcTransaction:
	case kBcReply:
		return 4 + 64; // struct binder_transaction_data
	case kBcTransactionSg:
	case kBcReplySg:
		return 4 + 72; // struct binder_transaction_data_sg
	case kBcFreeBuffer:
	case kBcDeadBinderDone:
		return 4 + 8; // binder_uintptr_t
	case kBcIncrefs:
	case kBcAcquire:
	case kBcRelease:
	case kBcDecrefs:
		return 4 + 4; // __u32
	case kBcIncrefsDone:
	case kBcAcquireDone:
		return 4 + 16; // struct binder_ptr_cookie
	case kBcRequestDeathNotification:
	case kBcClearDeathNotification:
		return 4 + 12; // struct binder_handle_cookie
	case kBcRegisterLooper:
	case kBcEnterLooper:
	case kBcExitLooper:
		return 4;
	default:
		return 0;
	}
}

struct BinderTransactionData
{
	uint64_t target; // union { __u32 handle; binder_uintptr_t ptr; }
	uint64_t cookie;
	uint32_t code;
	uint32_t flags;
	int32_t sender_pid;
	uint32_t sender_euid;
	uint64_t data_size;
	uint64_t offsets_size;
	uint64_t data_buffer;
	uint64_t data_offsets;
};
static_assert(sizeof(BinderTransactionData) == 64, "arm64 struct binder_transaction_data");

struct FlatBinderObject
{
	uint32_t type;
	uint32_t flags;
	uint64_t binder_or_handle;
	uint64_t cookie;
};
static_assert(sizeof(FlatBinderObject) == 24, "arm64 struct flat_binder_object");

// B_PACK_CHARS with B_TYPE_LARGE, as linux/android/binder.h spells the object types.
constexpr uint32_t binderObjectType(char first, char second, char third)
{
	return (static_cast<uint32_t>(first) << 24) | (static_cast<uint32_t>(second) << 16) |
	       (static_cast<uint32_t>(third) << 8) | 0x85;
}

// The object types the driver knows; the kernel refuses any other.
bool binderObjectTypeKnown(uint32_t type)
{
	switch (type)
	{
	case binderObjectType('s', 'b', '*'): // BINDER_TYPE_BINDER
	case binderObjectType('w', 'b', '*'): // BINDER_TYPE_WEAK_BINDER
	case binderObjectType('s', 'h', '*'): // BINDER_TYPE_HANDLE
	case binderObjectType('w', 'h', '*'): // BINDER_TYPE_WEAK_HANDLE
	case binderObjectType('f', 'd', '*'): // BINDER_TYPE_FD
	case binderObjectType('f', 'd', 'a'): // BINDER_TYPE_FDA
	case binderObjectType('p', 't', '*'): // BINDER_TYPE_PTR
		return true;
	default:
		return false;
	}
}

// DUCKEMU_BINDER_TRACE=1: one line per binder ioctl with the request and the
// answer, so a transaction that fails differently in a real process is visible.
bool binderTraceEnabled()
{
	static const bool enabled = std::getenv("DUCKEMU_BINDER_TRACE") != nullptr;
	return enabled;
}

// A guest memory access the binder device could not make. The caller only sees
// EFAULT, so the address travels to the log here.
int64_t binderFault(const char *operation, uint64_t address, uint64_t size)
{
	DUCKEMU_ERROR("binder: %s at 0x%llx (%llu bytes) failed", operation,
		static_cast<unsigned long long>(address), static_cast<unsigned long long>(size));
	return kError(kEfault);
}

// Moves a transaction's data and object table into a buffer of the driver's
// region. The objects are passed through: every thread of this world shares one
// address space, so a local binder and a descriptor mean the same thing to the
// thread that receives them. An empty optional means the kernel would answer
// BR_FAILED_REPLY.
std::optional<uint64_t> binderStageTransaction(SyscallContext &ctx, device::BinderState &state,
	const BinderTransactionData &data)
{
	if (data.offsets_size % sizeof(uint32_t) != 0)
	{
		return std::nullopt;
	}
	const uint64_t data_bytes = (data.data_size + 7) & ~uint64_t{ 7 };
	const uint64_t offsets_bytes = (data.offsets_size + 7) & ~uint64_t{ 7 };
	std::vector<uint8_t> bytes(static_cast<size_t>(data_bytes + offsets_bytes));
	if ((data.data_size != 0 &&
	     !ctx.memory.read(GuestVA{ data.data_buffer }, bytes.data(), data.data_size).ok()) ||
	    (data.offsets_size != 0 &&
	     !ctx.memory.read(GuestVA{ data.data_offsets }, bytes.data() + data_bytes, data.offsets_size).ok()))
	{
		return std::nullopt;
	}
	for (uint64_t index = 0; index + sizeof(uint64_t) <= data.offsets_size; index += sizeof(uint64_t))
	{
		uint64_t object = 0;
		std::memcpy(&object, bytes.data() + data_bytes + index, sizeof(object));
		if (object > data.data_size || data.data_size - object < sizeof(FlatBinderObject))
		{
			return std::nullopt;
		}
		FlatBinderObject flat{};
		std::memcpy(&flat, bytes.data() + object, sizeof(flat));
		if (!binderObjectTypeKnown(flat.type))
		{
			return std::nullopt;
		}
	}
	const auto buffer = state.allocate(bytes.size());
	if (!buffer)
	{
		return std::nullopt;
	}
	if (!bytes.empty() && !ctx.memory.write(GuestVA{ *buffer }, bytes.data(), bytes.size()).ok())
	{
		state.release(*buffer);
		return std::nullopt;
	}
	return buffer;
}

device::BinderState::Work binderReturn(uint32_t command)
{
	device::BinderState::Work work;
	work.command = command;
	return work;
}

// A BR_TRANSACTION or BR_REPLY for the thread that receives it: the data lives
// in the driver's buffer, with the object table behind it.
device::BinderState::Work binderTransactionReturn(uint32_t command, const BinderTransactionData &data,
	uint64_t buffer, uint32_t sender_pid, uint32_t sender_euid)
{
	BinderTransactionData out{};
	out.code = data.code;
	out.flags = data.flags;
	out.sender_pid = static_cast<int32_t>(sender_pid);
	out.sender_euid = sender_euid;
	out.data_size = data.data_size;
	out.offsets_size = data.offsets_size;
	out.data_buffer = buffer;
	out.data_offsets = buffer + ((data.data_size + 7) & ~uint64_t{ 7 });
	device::BinderState::Work work;
	work.command = command;
	work.payload.resize(sizeof(out));
	std::memcpy(work.payload.data(), &out, sizeof(out));
	return work;
}

// The read half of BINDER_WRITE_READ: the return commands queued for this
// thread. Returns a negative errno when guest memory is at fault.
int64_t binderReadCommands(RuntimeMemory &memory, uint32_t tid, device::BinderState &state,
	const BinderWriteRead &request, uint64_t &produced)
{
	uint64_t written = 0;
	// A write-only ioctl, short buffer or copy fault must not turn pending
	// process work into a transaction already served by this thread.
	while (written < request.read_size)
	{
		auto next = state.pending(tid);
		if (!next) break;
		const auto *work = next->work;
		const uint64_t size = sizeof(work->command) + work->payload.size();
		if (size > request.read_size - written) break;
		const uint64_t at = request.read_buffer + written;
		if (!threads::signalMemoryAccessible(memory, GuestVA{ at }, size, PermWrite) ||
		    !memory.write(GuestVA{ at }, &work->command, sizeof(work->command)).ok() ||
		    (!work->payload.empty() &&
		     !memory.write(GuestVA{ at + sizeof(work->command) }, work->payload.data(),
			       work->payload.size())
		          .ok()))
		{
			return binderFault("write read buffer", at, size);
		}
		(void)state.take(tid);
		written += size;
	}
	produced = written;
	return 0;
}

// Tells the caller what the driver consumed and produced.
int64_t binderWriteBack(RuntimeMemory &memory, uint64_t argument, uint64_t consumed, uint64_t produced)
{
	if (!memory.write(GuestVA{ argument + offsetof(BinderWriteRead, write_consumed) }, &consumed,
		                   sizeof(consumed))
	         .ok() ||
	    !memory.write(GuestVA{ argument + offsetof(BinderWriteRead, read_consumed) }, &produced,
		                   sizeof(produced))
	         .ok())
	{
		return binderFault("write binder_write_read", argument, sizeof(BinderWriteRead));
	}
	return 0;
}

// A binder thread with nothing to read sleeps until another thread queues work
// for it, as the kernel's wait for work does.
class BinderReadWait final : public threads::PendingSyscall
{
    public:
	BinderReadWait(SyscallContext &ctx, device::BinderState &state, BinderWriteRead request,
		uint64_t argument, uint64_t consumed)
		: memory_(ctx.memory)
		, tid_(ctx.tid)
		, state_(state)
		, request_(request)
		, argument_(argument)
		, consumed_(consumed)
	{
	}

	std::optional<int64_t> complete(threads::WakeReason reason) override
	{
		if (reason == threads::WakeReason::ThreadExited)
		{
			state_.setWaiting(tid_, false);
			return std::nullopt;
		}
		if (reason == threads::WakeReason::Signal)
		{
			state_.setWaiting(tid_, false);
			return kError(kEintr);
		}
		uint64_t produced = 0;
		const int64_t read = binderReadCommands(memory_, tid_, state_, request_, produced);
		if (read < 0)
		{
			state_.setWaiting(tid_, false);
			return read;
		}
		if (produced == 0 && !state_.pending(tid_))
		{
			// Woken for something this thread does not read.
			return std::nullopt;
		}
		state_.setWaiting(tid_, false);
		const int64_t written = binderWriteBack(memory_, argument_, consumed_, produced);
		return written < 0 ? written : 0;
	}

    private:
	RuntimeMemory &memory_;
	uint32_t tid_;
	device::BinderState &state_;
	BinderWriteRead request_;
	uint64_t argument_;
	uint64_t consumed_;
};

int64_t binderWriteRead(SyscallContext &ctx, uint64_t argument, bool nonblock)
{
	device::BinderState &state = ctx.vfs.binder();
	BinderWriteRead request{};
	if (!ctx.memory.read(GuestVA{ argument }, &request, sizeof(request)).ok())
	{
		return binderFault("read binder_write_read", argument, sizeof(request));
	}
	if (binderTraceEnabled())
	{
		const auto *words = reinterpret_cast<const uint64_t *>(&request);
		std::fprintf(stderr, "binder write_read words:");
		for (size_t index = 0; index < sizeof(request) / sizeof(uint64_t); ++index)
		{
			std::fprintf(stderr, " [%zu]=0x%llx", index, static_cast<unsigned long long>(words[index]));
		}
		std::fprintf(stderr, "\n");
	}
	device::BinderState::Thread &self = state.thread(ctx.tid, [threads = &ctx.threads, thread = &ctx.thread] {
		(void)threads->wakeThread(*thread, threads::WakeReason::PollWoke);
	});
	const uint32_t sender_euid = static_cast<uint32_t>(ctx.device.uid);
	uint64_t consumed = 0;
	while (consumed + 4 <= request.write_size)
	{
		uint32_t command = 0;
		if (!ctx.memory.read(GuestVA{ request.write_buffer + consumed }, &command, sizeof(command)).ok())
		{
			return binderFault("read write buffer", request.write_buffer + consumed, sizeof(command));
		}
		const size_t size = binderCommandSize(command);
		if (binderTraceEnabled())
		{
			std::fprintf(stderr, "binder command 0x%08x at +%llu (%zu bytes)\n", command,
				static_cast<unsigned long long>(consumed), size);
		}
		if (size == 0 || consumed + size > request.write_size)
		{
			// The kernel refuses a write buffer it cannot parse.
			return kError(kEinval);
		}
		const uint64_t payload = request.write_buffer + consumed + sizeof(command);
		switch (command)
		{
		case kBcTransaction:
		case kBcTransactionSg:
		{
			BinderTransactionData data{};
			if (!ctx.memory.read(GuestVA{ payload }, &data, sizeof(data)).ok())
			{
				return binderFault("read transaction", payload, sizeof(data));
			}
			// Handle 0 is the context manager, and this world hands out no other
			// handle: the kernel answers an unknown one with BR_FAILED_REPLY and a
			// missing context manager with BR_DEAD_REPLY.
			const bool context_manager = static_cast<uint32_t>(data.target) == 0;
			if (!context_manager || !state.hasContextManager())
			{
				state.post(ctx.tid,
					binderReturn(context_manager ? device::kBrDeadReply : device::kBrFailedReply));
				break;
			}
			const auto buffer = binderStageTransaction(ctx, state, data);
			if (!buffer)
			{
				state.post(ctx.tid, binderReturn(device::kBrFailedReply));
				break;
			}
			const bool one_way = (data.flags & kTransactionFlagOneWay) != 0;
			state.deliver(state.idleLooper(),
				{ binderTransactionReturn(device::kBrTransaction, data, *buffer, ctx.pid, sender_euid),
				  one_way ? 0 : ctx.tid });
			// The sender learns its transaction was accepted before the reply is
			// there; libbinder waits for the reply with a second read.
			state.post(ctx.tid, binderReturn(device::kBrTransactionComplete));
			break;
		}
		case kBcReply:
		case kBcReplySg:
		{
			// A reply answers the transaction this thread serves; with none in
			// flight the kernel answers BR_FAILED_REPLY.
			const auto from = state.popServed(ctx.tid);
			if (!from)
			{
				state.post(ctx.tid, binderReturn(device::kBrFailedReply));
				break;
			}
			BinderTransactionData data{};
			if (!ctx.memory.read(GuestVA{ payload }, &data, sizeof(data)).ok())
			{
				return binderFault("read reply", payload, sizeof(data));
			}
			const auto buffer = binderStageTransaction(ctx, state, data);
			// The replying thread learns its reply was accepted before the caller
			// gets it, the order the kernel enqueues the two in.
			state.post(ctx.tid, binderReturn(device::kBrTransactionComplete));
			state.post(*from, buffer ? binderTransactionReturn(device::kBrReply, data, *buffer, ctx.pid,
									       sender_euid)
						 : binderReturn(device::kBrFailedReply));
			break;
		}
		case kBcFreeBuffer:
		{
			uint64_t address = 0;
			if (!ctx.memory.read(GuestVA{ payload }, &address, sizeof(address)).ok())
			{
				return binderFault("read free buffer", payload, sizeof(address));
			}
			// A buffer the driver never handed out is a user error the kernel
			// logs and goes on with.
			(void)state.release(address);
			break;
		}
		case kBcEnterLooper:
			self.entered = true;
			break;
		case kBcRegisterLooper:
			self.registered = true;
			break;
		case kBcExitLooper:
			self.entered = false;
			self.registered = false;
			break;
		default:
			// The reference-count commands have nothing to count: no handle other
			// than the context manager's exists.
			break;
		}
		consumed += size;
	}
	uint64_t produced = 0;
	const int64_t read = binderReadCommands(ctx.memory, ctx.tid, state, request, produced);
	if (read < 0)
	{
		return read;
	}
	if (binderTraceEnabled())
	{
		std::fprintf(stderr, "binder write_read consumed=%llu produced=%llu\n",
			static_cast<unsigned long long>(consumed), static_cast<unsigned long long>(produced));
	}
	if (produced == 0 && request.read_size > 0 && !state.pending(ctx.tid))
	{
		if (nonblock)
		{
			const auto written = binderWriteBack(ctx.memory, argument, consumed, 0);
			return written < 0 ? written : kError(kEagain);
		}
		const auto parked = ctx.threads.parkThread(ctx.thread,
			std::make_unique<BinderReadWait>(ctx, state, request, argument, consumed), 0);
		if (parked == 0) state.setWaiting(ctx.tid, true);
		return parked;
	}
	return binderWriteBack(ctx.memory, argument, consumed, produced);
}

int64_t binderIoctl(SyscallContext &ctx, uint64_t request, uint64_t argument, bool nonblock)
{
	if (binderTraceEnabled())
	{
		std::fprintf(stderr, "binder ioctl request=0x%llx argument=0x%llx\n",
			static_cast<unsigned long long>(request), static_cast<unsigned long long>(argument));
	}
	switch (request)
	{
	case kBinderVersion:
	{
		const int32_t version = kBinderProtocolVersion;
		return ctx.memory.write(GuestVA{ argument }, &version, sizeof(version)).ok() ? 0 :
			binderFault("write binder_version", argument, sizeof(version));
	}
	case kBinderWriteRead:
		return binderWriteRead(ctx, argument, nonblock);
	case kBinderThreadExit:
		ctx.vfs.binder().threadExited(ctx.tid, device::BinderState::Work{ device::kBrDeadReply, {} });
		return 0;
	case kBinderSetMaxThreads:
	case kBinderOnewaySpamDetection:
		return 0;
	case kBinderSetContextMgr:
	case kBinderSetContextMgrExt:
	{
		if (request == kBinderSetContextMgrExt)
		{
			// The node's object is the context manager's own binder; libbinder
			// keeps that object and routes handle 0 to it.
			FlatBinderObject object{};
			if (!ctx.memory.read(GuestVA{ argument }, &object, sizeof(object)).ok())
			{
				return kError(kEinval);
			}
		}
		// There is no system server: the process itself becomes the service manager.
		return ctx.vfs.binder().becomeContextManager() ? 0 : kError(kEbusy);
	}
	default:
		return kError(kEnotty);
	}
}

// /dev/binder has its own ioctls. No other descriptor kind models ioctls
// (route item #8), so the answer is the one the kernel gives for a regular
// file or pipe: ENOTTY. This is a real result, not a gap: isatty()/tcgetattr()
// depend on it. An unknown descriptor is EBADF.
int64_t sysIoctl(SyscallContext &ctx)
{
	vfs::File *file = ctx.vfs.find(guestFd(ctx.args[0]));
	if (file == nullptr)
	{
		return kError(kEbadf);
	}
	if (file->kind() == vfs::FileKind::Binder)
	{
		return binderIoctl(ctx, ctx.args[1], ctx.args[2], (file->openFlags() & vfs::kONonblock) != 0);
	}
	return kError(kEnotty);
}

std::optional<int64_t> sysSocket(SyscallContext &ctx)
{
	if (static_cast<uint32_t>(ctx.args[0]) != AF_UNIX) return std::nullopt;
	const auto flags = static_cast<uint32_t>(ctx.args[1]);
	const auto type = flags & ~static_cast<uint32_t>(vfs::kOCloExec | vfs::kONonblock);
	if (type > 0xf) return kError(kEinval);
	if (type != SOCK_DGRAM && type != SOCK_STREAM) return std::nullopt;
	const auto protocol = static_cast<uint32_t>(ctx.args[2]);
	if (protocol != 0 && protocol != AF_UNIX) return kError(EPROTONOSUPPORT);
	auto fd = ctx.vfs.createUnixSocket(type, flags);
	return fd.ok() ? static_cast<int64_t>(fd.value()) : toErrno(fd.error());
}

// Parse only the guest sockaddr_un. Linux copies at most sockaddr_storage
// before checking the family-specific length. Never call host connect().
std::optional<int64_t> connectUnix(SyscallContext &ctx, vfs::UnixSocketFile &socket)
{
	const auto size = static_cast<uint32_t>(ctx.args[2]);
	const auto address = untagAddress(ctx.args[1]);
	std::array<char, 128> bytes{};
	if (!size || size > bytes.size()) return kError(kEinval);
	if (accessiblePrefix(ctx.memory, address, size, PermRead) != size ||
		!ctx.memory.read(GuestVA{ address }, bytes.data(), size).ok()) return kError(kEfault);
	uint16_t family;
	if (size < sizeof(family)) return kError(kEinval);
	std::memcpy(&family, bytes.data(), sizeof(family));
	if (family == AF_UNSPEC && socket.type() == SOCK_DGRAM)
	{
		socket.setLogWriter(false);
		return 0;
	}
	if (family != AF_UNIX || size <= sizeof(family) || size > sizeof(family) + 108) return kError(kEinval);

	const std::string_view name(bytes.data() + sizeof(family), size - sizeof(family));
	// There is no bind operation in this guest namespace. An abstract
	// address therefore has no listener and must never reach the host.
	if (!name.front()) return kError(ECONNREFUSED);
	const std::string path(name.substr(0, name.find('\0')));
	const auto status = ctx.vfs.stat(fs_abi::kAtFdcwd, path);
	if (const auto error = lookupErrno(ctx, fs_abi::kAtFdcwd, path, status)) return error;
	if (!S_ISSOCK(status.value().mode)) return kError(ECONNREFUSED);
	const auto resolved = ctx.vfs.resolvePath(fs_abi::kAtFdcwd, path);
	if (!resolved.ok() || resolved.value() != vfs::AndroidLogBuffer::kPath) return std::nullopt;
	if (socket.type() != SOCK_DGRAM) return kError(EPROTOTYPE);
	socket.setLogWriter(true);
	ctx.event.log_writer_connected = true;
	return 0;
}

// getsockname returns the full address length even after a short copy.
// getsockopt reports only the number of bytes copied.
int64_t socketOutput(SyscallContext &ctx, uint64_t dest, uint64_t length, const void *data,
	uint32_t size, bool address)
{
	dest = untagAddress(dest);
	length = untagAddress(length);
	uint32_t capacity;
	if (accessiblePrefix(ctx.memory, length, sizeof(capacity), PermRead) != sizeof(capacity) ||
		!ctx.memory.read(GuestVA{ length }, &capacity, sizeof(capacity)).ok()) return kError(kEfault);
	if (capacity > INT32_MAX) return kError(kEinval);
	const auto count = std::min(size, capacity);
	const auto reported = address ? size : count;
	// Data precedes the length writeback, even if the two buffers alias.
	if (count && (accessiblePrefix(ctx.memory, dest, count, PermWrite) != count ||
		!ctx.memory.write(GuestVA{ dest }, data, count).ok())) return kError(kEfault);
	if (accessiblePrefix(ctx.memory, length, sizeof(reported), PermWrite) != sizeof(reported) ||
		!ctx.memory.write(GuestVA{ length }, &reported, sizeof(reported)).ok()) return kError(kEfault);
	return 0;
}

std::optional<int64_t> socketOperation(SyscallContext &ctx, uint32_t number)
{
	// Descriptor probes must reject non-sockets before touching either pointer.
	auto *file = ctx.vfs.find(guestFd(ctx.args[0]));
	if (!file) return kError(kEbadf);
	if (file->kind() != vfs::FileKind::UnixSocket) return kError(kEnotsock);
	auto &socket = static_cast<vfs::UnixSocketFile &>(*file);
	if (number == kSysConnect) return connectUnix(ctx, socket);
	if (number == kSysGetpeername)
	{
		if (!socket.isLogWriter()) return kError(ENOTCONN);
		const uint16_t family = AF_UNIX;
		constexpr auto &path = vfs::AndroidLogBuffer::kPath;
		std::array<char, sizeof(family) + sizeof(path)> peer;
		std::memcpy(peer.data(), &family, sizeof(family));
		std::memcpy(peer.data() + sizeof(family), path, sizeof(path));
		return socketOutput(ctx, ctx.args[1], ctx.args[2], peer.data(), peer.size(), true);
	}
	if (number == kSysGetsockname)
	{
		const uint16_t family = AF_UNIX;
		return socketOutput(ctx, ctx.args[1], ctx.args[2], &family, sizeof(family), true);
	}
	if (static_cast<uint32_t>(ctx.args[1]) != SOL_SOCKET) return std::nullopt;
	uint32_t value;
	switch (static_cast<uint32_t>(ctx.args[2]))
	{
	case SO_TYPE: value = socket.type(); break;
	case SO_DOMAIN: value = AF_UNIX; break;
	case SO_PROTOCOL: value = 0; break; // Unix sockets have no selectable protocol.
	case SO_ERROR: value = 0; break; // Synchronous errors are returned directly.
	default: return std::nullopt;
	}
	return socketOutput(ctx, ctx.args[3], ctx.args[4], &value, sizeof(value), false);
}

class FileLockWait final : public threads::PendingSyscall
{
    public:
	FileLockWait(std::shared_ptr<vfs::File> file, std::shared_ptr<vfs::FileLock> lock,
		vfs::FileLockMode mode, std::shared_ptr<threads::DeferredWakeRegistration> wake)
		: file_(std::move(file)), lock_(std::move(lock)), mode_(mode),
		  watch_(std::make_shared<vfs::FileLock::Wake>(wake->callback())), wake_(std::move(wake))
	{
	}

	bool subscribe() { return lock_->change(mode_, watch_); }

	std::optional<int64_t> complete(threads::WakeReason reason) override
	{
		if (reason == threads::WakeReason::Signal) return kError(kEintr);
		if (reason == threads::WakeReason::FileLockChanged && lock_->change(mode_)) return 0;
		return std::nullopt;
	}

    private:
	// Pin the original open description even across fd replacement. Destroy
	// the wake registration first so last-close callbacks cannot wake us.
	std::shared_ptr<vfs::File> file_;
	std::shared_ptr<vfs::FileLock> lock_;
	vfs::FileLockMode mode_;
	std::shared_ptr<vfs::FileLock::Wake> watch_;
	std::shared_ptr<threads::DeferredWakeRegistration> wake_;
};

int64_t sysFlock(SyscallContext &ctx)
{
	const uint32_t fd = static_cast<uint32_t>(ctx.args[0]);
	ctx.observeFd(fd);
	const uint32_t operation = static_cast<uint32_t>(ctx.args[1]);
	vfs::FileLockMode mode;
	switch (operation & ~vfs::kLockNonblock)
	{
	case vfs::kLockShared: mode = vfs::FileLockMode::Shared; break;
	case vfs::kLockExclusive: mode = vfs::FileLockMode::Exclusive; break;
	case vfs::kLockUnlock: mode = vfs::FileLockMode::None; break;
	default: return kError(kEinval);
	}

	auto file = ctx.vfs.describe(fd);
	if (!file.ok()) return toErrno(file.error());
	const auto kind = file.value()->kind();
	if (kind != vfs::FileKind::Host && kind != vfs::FileKind::Directory && kind != vfs::FileKind::Regular)
	{
		ctx.degrade("flock is supported on regular files and directories only");
		return kError(kEnosys);
	}
	const auto stat = ctx.vfs.statFd(fd);
	if (!stat.ok()) return toErrno(stat.error());
	auto lock = ctx.vfs.fileLocks().owner(*file.value(), { stat.value().device, stat.value().inode });
	if (lock->change(mode)) return 0;
	if (operation & vfs::kLockNonblock) return kError(kEagain);
	if (ctx.thread.nested_call_depth != 0)
	{
		ctx.degrade("blocking flock in a host-owned nested guest call is not supported");
		return kError(kEdeadlk);
	}

	auto pending = std::make_unique<FileLockWait>(file.value(), std::move(lock), mode,
		ctx.threads.makeWakeCallback(ctx.thread, threads::WakeReason::FileLockChanged));
	// Retry under the same mutex as subscription to close the unlock/park race.
	if (pending->subscribe()) return 0;
	return ctx.threads.parkThread(ctx.thread, std::move(pending), 0);
}

int64_t sysFcntl(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	ctx.observeFd(fd);
	const int64_t command = static_cast<int64_t>(ctx.args[1]);

	switch (command)
	{
	case fs_abi::kFcntlDupFd:
	case fs_abi::kFcntlDupFdCloexec:
	{
		auto duplicated = ctx.vfs.duplicate(fd, ctx.args[2]);
		if (duplicated.ok() && command == fs_abi::kFcntlDupFdCloexec)
		{
			(void)ctx.vfs.setCloseOnExec(duplicated.value(), true);
		}
		return duplicated.ok() ? static_cast<int64_t>(duplicated.value()) :
					 toErrno(duplicated.error());
	}
	case fs_abi::kFcntlGetFd:
	{
		auto enabled = ctx.vfs.closeOnExec(fd);
		return enabled.ok() ? static_cast<int64_t>(enabled.value() ? 1 : 0) : kError(kEbadf);
	}
	case fs_abi::kFcntlSetFd:
		return ctx.vfs.setCloseOnExec(fd, (ctx.args[2] & 1) != 0).ok() ? 0 : kError(kEbadf);
	case fs_abi::kFcntlGetFl:
	{
		vfs::File *file = ctx.vfs.find(fd);
		if (file == nullptr)
		{
			return kError(kEbadf);
		}
		// The description remembers access mode, O_APPEND and O_NONBLOCK.
		return static_cast<int64_t>(file->openFlags());
	}
	case fs_abi::kFcntlSetFl:
	{
		vfs::File *file = ctx.vfs.find(fd);
		if (file == nullptr)
		{
			return kError(kEbadf);
		}
		if (file->kind() == vfs::FileKind::Host || file->kind() == vfs::FileKind::Event ||
		    file->kind() == vfs::FileKind::Timer || file->kind() == vfs::FileKind::Pipe ||
		    file->kind() == vfs::FileKind::UnixSocket || file->kind() == vfs::FileKind::Binder)
		{
			constexpr uint64_t mutable_flags = vfs::kOAppend | vfs::kONonblock;
			const uint64_t allowed = (file->kind() == vfs::FileKind::Host ||
				file->kind() == vfs::FileKind::Binder) ? vfs::kStatusFlagMask :
				(vfs::kAccessModeMask | mutable_flags);
			if ((ctx.args[2] & ~allowed) != 0)
			{
				ctx.degrade("F_SETFL flags other than O_APPEND and O_NONBLOCK are not supported");
				return kError(kEinval);
			}
			if (file->kind() == vfs::FileKind::Host)
			{
				auto changed = static_cast<vfs::HostFile *>(file)->updateStatusFlags(ctx.args[2]);
				return changed.ok() ? 0 : toErrno(changed.error());
			}
			// F_SETFL leaves the original access mode unchanged. This File is
			// shared by dup and fork, so both see the same atomic status flags.
			file->setOpenFlags((file->openFlags() & ~mutable_flags) |
				(ctx.args[2] & mutable_flags));
			return 0;
		}
		ctx.degrade("fcntl F_SETFL flags are not tracked for this descriptor kind");
		return 0;
	}
	case fs_abi::kFcntlGetLk:
	{
		if (!fdIsOpen(ctx, fd))
		{
			return kError(kEbadf);
		}
		// There is no lock manager, so "unlocked" is a guess rather than an
		// observation.
		ctx.degrade("file locks are not modelled");
		std::array<uint8_t, fs_abi::kFlockSize> lock{};
		putField<fs_abi::kFlockTypeOffset>(lock, static_cast<int16_t>(fs_abi::kFUnlck));
		auto written = ctx.memory.write(GuestVA{ ctx.args[2] }, lock.data(), lock.size());
		return written.ok() ? 0 : kError(kEfault);
	}
	case fs_abi::kFcntlSetLk:
	case fs_abi::kFcntlSetLkW:
		// No lock manager: report the lock as taken. A guest that depends on
		// cross-process exclusion would need a real one, but the runtime is
		// process-isolated per instance.
		ctx.degrade("file locks are not modelled");
		return fdIsOpen(ctx, fd) ? 0 : kError(kEbadf);
	default:
		return kError(kEinval);
	}
}

int64_t sysFstat(SyscallContext &ctx)
{
	const auto fd = guestFd(ctx.args[0]);
	ctx.observeFd(fd);
	auto result = ctx.vfs.statFd(fd);
	if (!result.ok())
	{
		return toErrno(result.error());
	}
	return writeStat(ctx, ctx.args[1], result.value());
}

} // namespace

std::optional<int64_t> handleFsSyscall(SyscallContext &ctx, uint32_t number)
{
	switch (number) {
	case kSysOpenat:
		return sysOpenat(ctx);
	case kSysClose:
		return sysClose(ctx);
	case kSysRead:
	case kSysPread64:
		return sysRead(ctx, number == kSysPread64);
	case kSysWrite:
	case kSysWritev:
	case kSysPwrite64:
		return sysWrite(ctx, number);
	case kSysUmask:
		return ctx.vfs.setUmask(ctx.args[0] & 0777);
	case kSysGetdents64:
		return sysGetdents64(ctx);
	case kSysLseek:
		return sysLseek(ctx);
	case kSysStatfs:
		return sysStatfs(ctx);
	case kSysFstatfs:
		return sysFstatfs(ctx);
	case kSysReadlinkat:
		return sysReadlinkat(ctx);
	case kSysFchmodat:
		return sysFchmodat(ctx);
	case kSysFaccessat:
		return sysFaccessat(ctx, 0);
	case kSysFaccessat2:
		return sysFaccessat(ctx, static_cast<uint32_t>(ctx.args[3]));
	case kSysNewfstatat:
		return sysNewfstatat(ctx);
	case kSysFstat:
		return sysFstat(ctx);
	case kSysMkdirat:
		return sysMkdirat(ctx);
	case kSysDup:
		return sysDup(ctx);
	case kSysDup3:
		return sysDup3(ctx);
	case kSysFlock:
		return sysFlock(ctx);
	case kSysFcntl:
		return sysFcntl(ctx);
	case kSysSocket:
		return sysSocket(ctx);
	case kSysConnect:
	case kSysGetsockname:
	case kSysGetpeername:
	case kSysGetsockopt:
		return socketOperation(ctx, number);
	case kSysIoctl:
		return sysIoctl(ctx);
	case kSysUnlinkat:
		return sysUnlinkat(ctx);
	case kSysRenameat:
		return sysRenameat(ctx);
	case kSysRenameat2:
		return sysRenameat2(ctx);
	case kSysFtruncate:
		return sysFtruncate(ctx);
	case kSysFsync:
	case kSysFdatasync:
		return sysFsync(ctx);
	default:
		return std::nullopt;
	}
}

} // namespace duckemu::runtime::svc
