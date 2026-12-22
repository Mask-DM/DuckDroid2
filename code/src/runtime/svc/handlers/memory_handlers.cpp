// SPDX-License-Identifier: GPL-2.0-only
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include <sys/mman.h>
#include <unistd.h>

#include "common/log/logger.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/svc/handler.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

constexpr uint64_t kMapShared = 0x01;
constexpr uint64_t kMapPrivate = 0x02;
constexpr uint64_t kMapSharedValidate = 0x03;
constexpr uint64_t kMapType = 0x0f;
constexpr uint64_t kMapFixed = 0x10;
constexpr uint64_t kMapFixedNoReplace = 0x100000;
constexpr uint64_t kMapAnonymous = 0x20;
constexpr uint64_t kMmapMinAddress = 64 * 1024;

int64_t toErrno(const Error &error)
{
	switch (error.code) {
	case ErrorCode::InvalidArgument:
		return kError(kEinval);
	case ErrorCode::OutOfMemory:
		return kError(kEnomem);
	case ErrorCode::Unmapped:
		return kError(kEfault);
	case ErrorCode::AlreadyExists:
		return kError(kEexist);
	case ErrorCode::PermissionDenied:
		return kError(kEacces);
	case ErrorCode::BadFileDescriptor:
		return kError(kEbadf);
	case ErrorCode::Internal:
		return kError(kEio);
	case ErrorCode::Unsupported:
		return kError(kEnodev);
	default:
		return kError(kEnomem);
	}
}

// bionic passes scudo pointers with a TB I tag in the top byte; the kernel
// would ignore it. Unicorn does not, so strip it at the syscall boundary.
uint64_t untagged(uint64_t address)
{
	return address & ~(0xFFULL << 56);
}

int64_t sysMmap(SyscallContext &ctx)
{
	const uint64_t address = untagged(ctx.args[0]);
	const uint64_t length = ctx.args[1];
	const uint32_t prot = static_cast<uint32_t>(ctx.args[2] & PermAll);
	const uint64_t flags = ctx.args[3];
	// arm64 sys_mmap validates the byte offset before ksys_mmap_pgoff,
	// even for anonymous mappings and before looking up a file.
	if (ctx.args[5] % kGuestPageSize != 0) {
		// Preserve file attribution for failed requests without changing errno.
		if (!(flags & kMapAnonymous)) ctx.observeFd(static_cast<uint32_t>(ctx.args[4]));
		return kError(kEinval);
	}

	vfs::File *file = nullptr;
	uint64_t file_offset = 0;
	if ((flags & kMapAnonymous) == 0) {
		// fget takes unsigned int even though arm64 sys_mmap has an
		// unsigned long register for the fd.
		file = ctx.vfs.find(static_cast<uint32_t>(ctx.args[4]));
		if (file == nullptr) {
			return kError(kEbadf);
		}
		ctx.observePath(file->path());
		file_offset = ctx.args[5];
	}
	if (length == 0) return kError(kEinval);
	if (length > pageDown(UINT64_MAX)) return kError(kEnomem);
	const auto type = flags & kMapType;
	if (type != kMapPrivate && type != kMapShared && !(file && type == kMapSharedValidate))
		return kError(kEinval);
	if (type == kMapSharedValidate && (flags & ~(kMapType | kMapFixed | kMapFixedNoReplace)))
		return kError(kEopnotsupp);

	const bool fixed = flags & (kMapFixed | kMapFixedNoReplace);
	const bool replace = !(flags & kMapFixedNoReplace);
	if (fixed)
	{
		constexpr uint64_t user_end = 1ULL << 48;
		if (address % kGuestPageSize) return kError(kEinval);
		if (address >= user_end || pageUp(length) > user_end - address) return kError(kEnomem);
	}

	const bool shared = type != kMapPrivate;
	const bool binder = file && file->kind() == vfs::FileKind::Binder;
	const bool zero = file && file->mapsAsZero();
	if (file && (file->openFlags() & vfs::kAccessModeMask) == 1)
		return kError(kEacces);
	if (file && !binder && !zero && file->kind() != vfs::FileKind::Host &&
		file->kind() != vfs::FileKind::Static)
		return kError(kEnodev);
	if (file && shared && (prot & PermWrite))
	{
		if (binder || !file->writable()) return kError(kEacces);
		if (!zero && (file->kind() != vfs::FileKind::Host || file->rootFile()))
			return kError(kEopnotsupp);
	}
	if (binder && ctx.vfs.binder().hasBufferRegion()) return kError(kEbusy);

	MappedFileSlice mapped_file;
	std::optional<PrivateFileMapping> backing;
	if (file && !(zero && !shared))
	{
		// The exclusive end of the page-rounded range must fit in loff_t.
		if (file_offset > INT64_MAX || pageUp(length) > INT64_MAX - file_offset)
			return kError(EOVERFLOW);
		const auto fd = static_cast<uint32_t>(ctx.args[4]);
		const auto info = ctx.vfs.statFd(fd);
		if (!info.ok()) return kError(kEio);
		std::shared_ptr<vfs::File> reader;
		if (file->kind() == vfs::FileKind::Host)
		{
			auto *host = static_cast<vfs::HostFile *>(file);
			if (host->procSnapshot()) return kError(kEnodev);
			auto pinned = host->pinForMapping(shared);
			if (!pinned.ok()) return toErrno(pinned.error());
			reader = std::move(pinned).value();
		}
		else if (file->kind() == vfs::FileKind::Static)
		{
			auto retained = ctx.vfs.describe(fd);
			if (!retained.ok()) return toErrno(retained.error());
			reader = std::move(retained).value();
		}
		const auto file_size = reader ? info.value().size : UINT64_MAX;
		mapped_file.source = std::make_shared<MappedFile>(std::string(file->path()),
			info.value().device, info.value().inode, std::move(reader), file_size, file->writable());
		mapped_file.offset = file_offset;
		// Never pin a host mapping that could raise a host SIGBUS. The
		// backend separately denies guest access to whole pages past EOF.
		if (const auto source = file->rootFile(); source && ctx.vfs.config().mmap_immutable_roots &&
			file_offset < source->size && pageDown(length - 1) < source->size - file_offset &&
			::sysconf(_SC_PAGESIZE) == kGuestPageSize)
		{
			backing = PrivateFileMapping{ source->fd, file_offset };
		}
	}

	const bool guest_anonymous = !mapped_file.source || binder;
	const VmaFlags vma_flags{ .shared = shared };
	const auto anon_name = mapped_file.source ? AnonNameState::File : AnonNameState::Unset;
	const std::string name = binder ? "binder-mmap" : mapped_file.source ? "file-mmap" : "guest-mmap";
	const GuestVA hint{ address == 0 ? 0 : std::max(kMmapMinAddress, pageDown(address)) };
	Result<GuestVA> mapped = fixed ?
		ctx.memory.mapFixed(GuestVA{ address }, length, prot, name, replace, guest_anonymous, backing, anon_name, vma_flags, mapped_file) :
		ctx.memory.mapAnonymous(hint, length, prot, name, guest_anonymous, backing, anon_name, vma_flags, mapped_file);
	if (!mapped.ok()) {
		return toErrno(mapped.error());
	}
	if (binder)
	{
		ctx.vfs.binder().mapBufferRegion(mapped.value().value(), length);
	}
	return static_cast<int64_t>(mapped.value().value());
}

int64_t sysMremap(SyscallContext &ctx)
{
	constexpr uint64_t kMayMove = 1;
	constexpr uint64_t kMaxPageLength = pageDown(std::numeric_limits<uint64_t>::max());
	const uint64_t address = untagged(ctx.args[0]);
	const uint64_t old_length = ctx.args[1];
	const uint64_t new_length = ctx.args[2];
	const uint64_t flags = ctx.args[3];
	if ((flags & ~kMayMove) != 0) {
		return kError(kEnosys);
	}
	if (address % kGuestPageSize != 0 || old_length == 0 || new_length == 0 ||
		old_length > kMaxPageLength || new_length > kMaxPageLength) {
		return kError(kEinval);
	}
	const uint64_t old_span = pageUp(old_length);
	const uint64_t new_span = pageUp(new_length);
	if (old_span > UINT64_MAX - address || new_span > UINT64_MAX - address) {
		return kError(kEinval);
	}

	const auto first = ctx.memory.regionAt(GuestVA{ address });
	if (!first || !first->guest_anonymous) {
		return kError(kEfault);
	}
	// A prior in-place extension can add a second backing region to the VMA.
	std::vector<Region> source;
	for (uint64_t begin = address; begin < address + old_span;) {
		auto region = ctx.memory.regionAt(GuestVA{ begin });
		if (!region || !region->guest_anonymous || region->perms != first->perms ||
			region->name != first->name || region->anon_name != first->anon_name || region->flags != first->flags) {
			return kError(kEfault);
		}
		begin = region->end();
		source.push_back(std::move(*region));
	}

	if (new_span <= old_span) {
		if (new_span != old_span) {
			auto trimmed = ctx.memory.unmap(GuestVA{ address + new_span }, old_span - new_span);
			if (!trimmed.ok()) {
				return toErrno(trimmed.error());
			}
		}
		return static_cast<int64_t>(address);
	}
	auto extended = ctx.memory.mapFixed(GuestVA{ address + old_span }, new_span - old_span,
		first->perms, first->name, false, true, std::nullopt, first->anon_name, first->flags);
	if (extended.ok()) {
		return static_cast<int64_t>(address);
	}
	if ((flags & kMayMove) == 0) {
		return kError(kEnomem);
	}
	auto moved = ctx.memory.mapAnonymous(GuestVA{}, new_span, first->perms, first->name, true,
		std::nullopt, first->anon_name, first->flags);
	if (!moved.ok()) {
		return toErrno(moved.error());
	}
	for (const Region &region : source) {
		const uint64_t start = std::max(address, region.base.value());
		const uint64_t end = std::min(address + old_span, region.end());
		auto written = ctx.memory.write(moved.value() + (start - address),
			region.hostPtr() + (start - region.base.value()), end - start);
		if (!written.ok()) {
			(void)ctx.memory.unmap(moved.value(), new_span);
			return toErrno(written.error());
		}
	}
	auto removed = ctx.memory.unmap(GuestVA{ address }, old_span);
	if (!removed.ok()) {
		(void)ctx.memory.unmap(moved.value(), new_span);
		return toErrno(removed.error());
	}
	return static_cast<int64_t>(moved.value().value());
}

int64_t sysMunmap(SyscallContext &ctx)
{
	const uint64_t address = untagged(ctx.args[0]);
	const uint64_t length = ctx.args[1];
	if (length == 0 || address % kGuestPageSize != 0) {
		return kError(kEinval);
	}
	auto result = ctx.memory.unmap(GuestVA{ address }, length);
	return result.ok() ? 0 : toErrno(result.error());
}

int64_t sysMprotect(SyscallContext &ctx)
{
	constexpr uint64_t kGrowDown = 0x01000000, kGrowUp = 0x02000000;
	constexpr uint64_t kGrowthFlags = kGrowDown | kGrowUp;
	constexpr uint64_t kProtSem = 0x08;
	constexpr uint64_t kProtBti = 0x10;
	constexpr uint64_t kProtMte = 0x20;
	constexpr uint64_t kHwcap2Bti = 1ULL << 17;
	constexpr uint64_t kHwcap2Mte = 1ULL << 18;
	const uint64_t address = untagged(ctx.args[0]);
	const uint64_t length = ctx.args[1];
	// do_mprotect_pkey receives the full unsigned long from a raw SVC.
	const uint64_t prot = ctx.args[2];
	if (address % kGuestPageSize != 0 || (prot & kGrowthFlags) == kGrowthFlags) {
		return kError(kEinval);
	}
	// Linux handles an empty range before validating ordinary prot bits or
	// looking up a VMA. RuntimeMemory::protect only handles nonempty ranges.
	if (length == 0) {
		return 0;
	}
	if (length > pageDown(UINT64_MAX - address)) return kError(kEnomem);

	// arm64 arch_validate_prot runs before the first VMA lookup.
	uint64_t allowed = PermAll | kGrowthFlags | kProtSem;
	if (ctx.device.hwcap2 & kHwcap2Bti) allowed |= kProtBti;
	if (ctx.device.hwcap2 & kHwcap2Mte) allowed |= kProtMte;
	if (prot & ~allowed) return kError(kEinval);
	// A guest mprotect can fail after changing earlier VMAs. Locate the
	// first error without mutating the region table during iteration, then
	// commit just the contiguous prefix in one backend transaction.
	const uint64_t end = address + pageUp(length);
	uint64_t cursor = address;
	int64_t failure = 0;
	ctx.memory.forEachOverlap(address, end, [&](const Region &region) {
		if (failure) return;
		// GROWSDOWN considers the first overlapping VMA even across a
		// leading gap. No guest mapping carries either growth flag.
		if (region.base.value() > cursor && !(prot & kGrowDown)) {
			failure = kError(kEnomem);
			return;
		}
		if (prot & kGrowthFlags) {
			failure = kError(kEinval);
			return;
		}
		if ((prot & PermWrite) && region.sharedFile()) {
			// The opening mode survives close, descriptor reuse and splits.
			const auto &source = region.mapped_file.source;
			if (!source->opened_writable) failure = kError(kEacces);
			else if (!source->file->writable()) failure = kError(kEopnotsupp);
		}
		if (!failure) cursor = std::min(end, region.end());
	});
	if (!failure && cursor < end) failure = kError(kEnomem);
	if (cursor == address) return failure;

	auto result = ctx.memory.protect(GuestVA{ address }, cursor - address, static_cast<uint32_t>(prot & PermAll));
	if (!result.ok()) {
		return result.error().code == ErrorCode::Unmapped ? kError(kEnomem) : toErrno(result.error());
	}
	if (prot & (kProtBti | kProtMte)) {
		ctx.degrade("mprotect changes RWX permissions without BTI or MTE enforcement");
	}
	return failure;
}

int64_t sysBrk(SyscallContext &ctx)
{
	auto result = ctx.memory.brk(GuestVA{ ctx.args[0] });
	if (!result.ok()) {
		return kError(kEnomem);
	}
	return static_cast<int64_t>(result.value().value());
}

// Shared RAM stores already reach the host page cache. MS_SYNC also
// requests persistence. ART probes page occupancy with flags == 0.
int64_t sysMsync(SyscallContext &ctx)
{
	constexpr uint64_t kMsAsync = 1;
	constexpr uint64_t kMsInvalidate = 2;
	constexpr uint64_t kMsSync = 4;
	const uint64_t address = untagged(ctx.args[0]);
	const uint64_t length = ctx.args[1];
	const uint64_t flags = ctx.args[2];
	if (address % kGuestPageSize != 0 ||
		(flags & ~(kMsAsync | kMsInvalidate | kMsSync)) != 0 ||
		(flags & (kMsAsync | kMsSync)) == (kMsAsync | kMsSync)) {
		return kError(kEinval);
	}
	if (length > pageDown(UINT64_MAX - address)) {
		return kError(kEnomem);
	}
	for (uint64_t cursor = address, end = address + pageUp(length); cursor < end;) {
		const auto region = ctx.memory.regionAt(GuestVA{ cursor });
		if (!region) {
			return kError(kEnomem);
		}
		if (flags & kMsSync)
		{
			auto synced = ctx.memory.syncShared(*region, cursor, std::min(end, region->end()));
			if (!synced.ok()) return toErrno(synced.error());
		}
		cursor = region->end();
	}
	return 0;
}

// Android common mm/mincore.c visits one VMA at a time. A later hole
// must not discard bytes already returned for the preceding range.
int64_t sysMincore(SyscallContext &ctx)
{
	constexpr uint64_t user_end = 1ULL << 48;
	uint64_t address = untagAddress(ctx.args[0]);
	const uint64_t length = ctx.args[1];
	uint64_t vector = untagAddress(ctx.args[2]);
	if (address % kGuestPageSize != 0) return kError(kEinval);
	if (address > user_end || length > user_end - address) return kError(kEnomem);
	uint64_t pages = pageUp(length) / kGuestPageSize;
	if (vector > user_end || pages > user_end - vector) return kError(kEfault);

	std::array<unsigned char, kGuestPageSize> resident;
	while (pages != 0) {
		const auto source = ctx.memory.regionAt(GuestVA{ address });
		if (!source) return kError(kEnomem);
		const auto count = std::min<uint64_t>({ pages, resident.size(), (source->end() - address) / kGuestPageSize });
		if (source->host->file_backed) {
			// Only immutable roots lend host files. Never pass through the
			// host's page cache state under the worker's credentials.
			std::fill_n(resident.begin(), count, 1);
			ctx.degrade("mincore applies the kernel's restricted-file mask to immutable root mappings");
		} else {
			if (::sysconf(_SC_PAGESIZE) != kGuestPageSize) return kError(kEnosys);
			auto *bytes = source->hostPtr() + (address - source->base.value());
			if (::mincore(bytes, count * kGuestPageSize, resident.data()) != 0) {
				return kError(errno == EAGAIN ? kEagain : kEnomem);
			}
			if (source->anon_name == AnonNameState::File) {
				ctx.degrade("mincore samples the guest's private copy of a file mapping");
			}
		}
		for (uint64_t copied = 0; copied < count;) {
			const auto output = ctx.memory.regionAt(GuestVA{ vector });
			if (!output || !(output->perms & PermWrite)) return kError(kEfault);
			const auto chunk = std::min(count - copied, output->end() - vector);
			if (!ctx.memory.write(GuestVA{ vector }, resident.data() + copied, chunk).ok()) {
				return kError(kEfault);
			}
			vector += chunk;
			copied += chunk;
		}
		address += count * kGuestPageSize;
		pages -= count;
	}
	return 0;
}

// NORMAL/RANDOM/SEQUENTIAL/WILLNEED are access-pattern hints. DONTNEED
// releases private pages without populating fresh pages.
// WIPEONFORK/KEEPONFORK only change inheritance for subsequent forks.
int64_t sysMadvise(SyscallContext &ctx)
{
	constexpr uint32_t kMadvDontNeed = 4;
	constexpr uint32_t kMadvFree = 8;
	constexpr uint64_t kMadvRemove = 9;
	constexpr uint32_t kMadvWipeOnFork = 18;
	constexpr uint32_t kMadvKeepOnFork = 19;

	const uint64_t address = untagged(ctx.args[0]);
	const uint64_t length = ctx.args[1];
	// The Linux syscall takes an int behavior, not an unsigned long.
	const uint32_t advice = static_cast<uint32_t>(ctx.args[2]);
	if (address % kGuestPageSize != 0) {
		return kError(kEinval);
	}
	switch (advice) {
	case 0: // MADV_NORMAL
	case 1: // MADV_RANDOM
	case 2: // MADV_SEQUENTIAL
	case 3: // MADV_WILLNEED
	case kMadvDontNeed:
	case kMadvFree:
	case kMadvRemove:
		break;
	case kMadvWipeOnFork:
	case kMadvKeepOnFork: {
		auto result = ctx.memory.setWipeOnFork(GuestVA{ address }, length, advice == kMadvWipeOnFork);
		if (result.ok()) return 0;
		return result.error().code == ErrorCode::Unmapped ? kError(kEnomem) : toErrno(result.error());
	}
	default:
		DUCKEMU_WARN("unsupported madvise advice=0x%x", static_cast<unsigned int>(advice));
		return kError(kEinval);
	}
	if (length == 0) {
		return 0;
	}
	if (length > pageDown(std::numeric_limits<uint64_t>::max())) {
		return kError(kEinval);
	}
	const uint64_t span = pageUp(length);
	if (address > std::numeric_limits<uint64_t>::max() - span) {
		return kError(kEinval);
	}
	if (advice == kMadvDontNeed || advice == kMadvFree) {
		const auto mode = advice == kMadvFree ? RuntimeMemory::Discard::Lazy : RuntimeMemory::Discard::Immediate;
		// madvise_walk_vmas visits mapped pieces past a hole. A rejected
		// mapping takes precedence over the deferred ENOMEM.
		const uint64_t end = address + span;
		uint64_t covered = 0;
		int64_t error = 0;
		ctx.memory.forEachOverlap(address, end, [&](const Region &region) {
			if (error) return;
			// A copied file or shared mapping can have private anonymous host backing.
			if (advice == kMadvFree && (region.flags.shared || region.anon_name == AnonNameState::File ||
				region.host->file_backed)) {
				error = kError(kEinval);
				return;
			}
			const auto from = std::max(address, region.base.value());
			const auto chunk = std::min(end, region.end()) - from;
			auto discarded = ctx.memory.discardPages(GuestVA{ from }, chunk, mode);
			if (!discarded.ok()) error = toErrno(discarded.error());
			covered += chunk;
		});
		if (error) return error;
		return covered == span ? 0 : kError(kEnomem);
	}
	// A real kernel answers ENOMEM for a range that is not fully mapped.
	for (uint64_t offset = 0; offset < span; offset += kGuestPageSize) {
		if (!ctx.memory.isMapped(GuestVA{ address + offset })) {
			return kError(kEnomem);
		}
	}
	if (advice == kMadvRemove) {
		// REMOVE needs hole punching in the file as well as alias updates.
		DUCKEMU_WARN("MADV_REMOVE file hole punching is unsupported");
		return kError(kEinval);
	}
	return 0;
}

} // namespace

std::optional<int64_t> handleMemorySyscall(SyscallContext &ctx, uint32_t number)
{
	switch (number) {
	case kSysMmap:
		return sysMmap(ctx);
	case kSysMunmap:
		return sysMunmap(ctx);
	case kSysMremap:
		return sysMremap(ctx);
	case kSysMprotect:
		return sysMprotect(ctx);
	case kSysBrk:
		return sysBrk(ctx);
	case kSysMsync:
		return sysMsync(ctx);
	case kSysMincore:
		return sysMincore(ctx);
	case kSysMadvise:
		return sysMadvise(ctx);
	default:
		return std::nullopt;
	}
}

} // namespace duckemu::runtime::svc
