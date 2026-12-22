// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/memory/address_space.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <iterator>
#include <limits>
#include <unordered_set>
#include <utility>

#include <sys/mman.h>
#include <unistd.h>

#include "common/log/logger.hpp"

#include "runtime/observer/event_bus.hpp"
#include "runtime/vfs/file.hpp"

namespace duckemu::runtime
{

HostMapping::~HostMapping()
{
	if (base != nullptr && size != 0) {
		::munmap(base, static_cast<size_t>(size));
	}
}

namespace
{

constexpr uint64_t kMmapUserAddressEnd = 1ULL << 48;

bool zeroPage(const uint8_t *page)
{
	// ROM-backed forks scan multi-GiB reservations. Compare whole pages
	// without inferring their contents from permissions or residency.
	alignas(64) static constexpr uint8_t zeros[kGuestPageSize]{};
	return std::memcmp(page, zeros, sizeof(zeros)) == 0;
}

long hostPageSize()
{
	static const long size = ::sysconf(_SC_PAGESIZE);
	return size;
}

// Keep the virtual mapping for surviving slices. Never let madvise round
// into a neighbouring slice on hosts with a different page size.
Result<void> discardHostPages(uint8_t *start, uint64_t length, RuntimeMemory::Discard mode)
{
	const long page_size = hostPageSize();
	if (page_size <= 0 || reinterpret_cast<uintptr_t>(start) % static_cast<uint64_t>(page_size) != 0 ||
		length % static_cast<uint64_t>(page_size) != 0)
	{
		return Error{ ErrorCode::Internal, "discard range is not host-page aligned" };
	}
	const int advice = mode == RuntimeMemory::Discard::Lazy ? MADV_FREE : MADV_DONTNEED;
	if (::madvise(start, static_cast<size_t>(length), advice) != 0)
	{
		const int error = errno;
		return Error{ ErrorCode::Internal, std::string("host madvise: ") + std::strerror(error) };
	}
	return {};
}

// An incomplete final page is live RAM beyond EOF. Keep that data on
// the actual backing, never in the file or a second per-inode page cache.
const uint8_t *livePadding(const Region &region, uint64_t eof)
{
	const auto &slice = region.mapped_file;
	if (!slice.source || slice.source->file_size != eof ||
		eof <= slice.offset || eof - slice.offset >= region.size) return nullptr;
	// An unmodified private page still follows the file after the last
	// writable alias is unmapped. A detached page must never seed the file.
	const auto delta = eof - slice.offset;
	const auto *mark = region.privateMarker(region.base.value() + delta);
	if (!region.sharedFile() && (!mark || *mark)) return nullptr;
	return region.hostPtr() + delta;
}

// Read directly into a new zeroed mapping or refill a private copy after
// DONTNEED. Short reads can precede EOF. Keep whole pages past EOF sparse.
Result<void> readFilePages(const MappedFile &source, uint64_t offset, uint8_t *dst, uint64_t size,
	bool refill, const uint8_t *padding)
{
	constexpr uint64_t chunk = 1ULL << 20;
	// The reader may cover a larger container than the mapped ELF member.
	const uint64_t limit = offset < source.file_size ? std::min(size, source.file_size - offset) : 0;
	uint64_t copied = 0;
	while (copied < limit)
	{
		auto read = source.file->readAt(offset + copied, dst + copied, std::min(limit - copied, chunk));
		if (!read.ok()) return read.error();
		if (!read.value()) break;
		copied += read.value();
	}
	if (copied < size)
	{
		const auto tail = pageUp(copied);
		if (padding && offset + copied == source.file_size)
			std::memmove(dst + copied, padding, tail - copied);
		else if (refill)
			std::memset(dst + copied, 0, tail - copied);
		if (refill && tail < size) return discardHostPages(dst + tail, size - tail, RuntimeMemory::Discard::Immediate);
	}
	return {};
}

void publishMemory(observer::EventBus *bus, const observer::MemoryEvent &event)
{
	if (bus != nullptr) {
		bus->publishMemory(event);
	}
}

Error invalidArgument(std::string message)
{
	return Error{ ErrorCode::InvalidArgument, std::move(message) };
}

Error unmapped(std::string message)
{
	return Error{ ErrorCode::Unmapped, std::move(message) };
}

} // namespace

RuntimeMemory::~RuntimeMemory()
{
	unlinkFileMappings();
}

void RuntimeMemory::unlinkFileMappings()
{
	std::erase(files_->members, this);
	files_->store_aliases.reset();
}

void RuntimeMemory::joinFileMappings(RuntimeMemory &parent)
{
	if (files_ == parent.files_) return;
	parent.files_->members.push_back(this);
	parent.files_->store_aliases.reset();
	unlinkFileMappings();
	files_ = parent.files_;
}

void RuntimeMemory::leaveFileMappings()
{
	if (files_->members.size() == 1) return;
	auto own = std::make_shared<FileMappings>(this);
	unlinkFileMappings();
	files_ = std::move(own);
}

const uint8_t *RuntimeMemory::filePadding(const MappedFile &source, uint64_t offset, uint64_t size) const
{
	const uint64_t eof = source.file_size;
	if (!(eof % kGuestPageSize) || eof <= offset || eof - offset >= size ||
		source.file->kind() != vfs::FileKind::Host || source.file->rootFile()) return nullptr;
	for (auto *space : files_->members)
	{
		for (const auto &[base, region] : space->regions_)
		{
			const auto &other = region.mapped_file.source;
			if (!other || other->device != source.device || other->inode != source.inode) continue;
			if (const auto *bytes = livePadding(region, eof)) return bytes;
		}
	}
	return nullptr;
}

Result<std::shared_ptr<HostMapping> > RuntimeMemory::allocateHost(uint64_t size,
	std::optional<PrivateFileMapping> file, const MappedFileSlice &mapped, bool shared, InitialData initial)
{
	void *memory = ::mmap(nullptr,
		static_cast<size_t>(size),
		PROT_READ | PROT_WRITE,
		file ? MAP_PRIVATE : MAP_PRIVATE | MAP_ANONYMOUS,
		file ? file->fd : -1,
		file ? static_cast<off_t>(file->offset) : 0);
	if (memory == MAP_FAILED) {
		const int error = errno;
		return Error{ error == ENOMEM ? ErrorCode::OutOfMemory : ErrorCode::Internal,
			std::string(file ? "host file mmap: " : "host anonymous mmap: ") + std::strerror(error) };
	}
	auto mapping = std::make_shared<HostMapping>();
	mapping->base = memory;
	mapping->size = size;
	mapping->file_backed = file.has_value();
	// Keep sparse guest writes at the guest page granularity. Transparent
	// huge pages otherwise commit up to 2 MiB for a single 4 KiB page.
	if (::madvise(memory, static_cast<size_t>(size), MADV_NOHUGEPAGE) != 0)
	{
		const int error = errno;
		return Error{ ErrorCode::Internal,
			"host madvise(MADV_NOHUGEPAGE): " + std::string(std::strerror(error)) };
	}
	// Stage copied file contents before changeRange can replace a live VMA.
	if (!file && !shared && mapped.source && mapped.source->file &&
		mapped.source->file->kind() == vfs::FileKind::Host && !mapped.source->file->rootFile())
	{
		mapping->private_pages.reset(static_cast<uint8_t *>(std::calloc(size / kGuestPageSize, 1)));
		if (!mapping->private_pages)
			return Error{ ErrorCode::OutOfMemory, "private file page markers" };
	}
	if (!file && initial == InitialData::Backing && mapped.source && mapped.source->file)
	{
		auto filled = readFilePages(*mapped.source, mapped.offset, static_cast<uint8_t *>(memory), size,
			false, filePadding(*mapped.source, mapped.offset, size));
		if (!filled.ok()) return filled.error();
	}
	return mapping;
}

RuntimeMemory::RegionMap::const_iterator RuntimeMemory::findRegion(uint64_t address) const
{
	address = untagAddress(address);
	auto it = regions_.upper_bound(address);
	if (it == regions_.begin()) {
		return regions_.end();
	}
	--it;
	return address < it->second.end() ? it : regions_.end();
}

RuntimeMemory::RegionMap::iterator RuntimeMemory::findRegion(uint64_t address)
{
	address = untagAddress(address);
	auto it = regions_.upper_bound(address);
	if (it == regions_.begin()) {
		return regions_.end();
	}
	--it;
	return address < it->second.end() ? it : regions_.end();
}

Result<void> RuntimeMemory::copyFrom(const RuntimeMemory &source, CopyMode mode)
{
	if (this == &source)
	{
		return invalidArgument("cannot replace an address space with itself");
	}
	std::vector<std::pair<GuestVA, uint64_t> > existing;
	existing.reserve(regions_.size());
	for (const auto &[address, region] : regions_)
	{
		(void)address;
		existing.emplace_back(region.base, region.size);
	}
	for (const auto &[base, size] : existing)
	{
		if (auto removed = unmap(base, size); !removed.ok())
		{
			return removed.error();
		}
	}
	for (const auto &[address, region] : source.regions_)
	{
		(void)address;
		auto mapped = mapFixed(region.base, region.size, region.perms, region.name, false,
			region.guest_anonymous, std::nullopt, region.anon_name, region.flags, region.mapped_file, InitialData::Image);
		if (!mapped.ok())
		{
			return mapped.error();
		}
		if (mode == CopyMode::Fork && region.flags.wipe_on_fork) continue;
		const uint8_t *bytes = region.hostPtr();
		const auto backed = region.backedEnd() - region.base.value();
		for (uint64_t offset = 0; offset < backed; offset += kGuestPageSize)
		{
			const uint8_t *page = bytes + offset;
			// Host backing is readable regardless of guest permissions. Read
			// real bytes, since a nonresident or PROT_NONE page can hold data.
			if (zeroPage(page))
			{
				continue;
			}
			// Restoring a RAM image must not write back to the pinned inode.
			std::memcpy(regions_.at(address).hostPtr() + offset, page, kGuestPageSize);
		}
		if (const auto *marks = region.privateMarker(address))
		{
			auto *dest = regions_.at(address).privateMarker(address);
			std::memcpy(dest, marks, backed / kGuestPageSize);
		}
	}
	next_free_ = source.next_free_;
	brk_base_ = source.brk_base_;
	brk_current_ = source.brk_current_;
	brk_initialized_ = source.brk_initialized_;
	return {};
}

Result<MemoryUsage> RuntimeMemory::memoryUsage() const
{
	const long page_size = hostPageSize();
	if (page_size <= 0)
	{
		return Error{ ErrorCode::Internal, "cannot determine host page size" };
	}
	MemoryUsage usage;
	usage.host_page_bytes = static_cast<uint64_t>(page_size);
	usage.region_count = regions_.size();
	std::unordered_set<const HostMapping *> split_backings;
	// One byte per host page. Bound scratch space independently of the
	// largest guest allocation, without touching the actual guest bytes.
	std::array<unsigned char, 4096> resident;
	for (const auto &[_, region] : regions_)
	{
		usage.guest_mapped_bytes += region.size;
		const auto *host = region.host.get();
		// Only a slice can have siblings. Whole mappings need no heap
		// allocation for deduplication, even when the region table is large.
		if (region.size != host->size && !split_backings.insert(host).second)
		{
			continue;
		}
		++usage.backing_count;
		const uint64_t span = alignUp(host->size, usage.host_page_bytes);
		usage.host_backing_bytes += span;
		if (host->file_backed)
		{
			usage.host_file_backing_bytes += span;
		}
		for (uint64_t offset = 0; offset < span;)
		{
			const uint64_t pages = std::min<uint64_t>(resident.size(), (span - offset) / usage.host_page_bytes);
			const uint64_t bytes = pages * usage.host_page_bytes;
			if (::mincore(static_cast<uint8_t *>(host->base) + offset, bytes, resident.data()) != 0)
			{
				const int error = errno;
				return Error{ ErrorCode::Internal, std::string("host mincore: ") + std::strerror(error) };
			}
			for (size_t i = 0; i < pages; ++i)
			{
				usage.host_resident_bytes += (resident[i] & 1u) * usage.host_page_bytes;
			}
			offset += bytes;
		}
	}
	return usage;
}

MemorySnapshot RuntimeMemory::snapshot() const
{
	MemorySnapshot result;
	result.next_free = next_free_;
	result.brk_base = brk_base_;
	result.brk_current = brk_current_;
	result.brk_initialized = brk_initialized_;
	for (const auto &[address, region] : regions_)
	{
		(void)address;
		MemorySnapshot::Region copy;
		copy.base = region.base;
		copy.size = region.size;
		copy.perms = region.perms;
		copy.name = region.name;
		copy.guest_anonymous = region.guest_anonymous;
		copy.anon_name = region.anon_name;
		copy.flags = region.flags;
		copy.mapped_file = region.mapped_file;
		const auto backed = region.backedEnd() - region.base.value();
		for (uint64_t offset = 0; offset < backed; offset += kGuestPageSize)
		{
			const uint8_t *bytes = region.hostPtr() + offset;
			if (const auto *mark = region.privateMarker(address + offset); mark && *mark)
				copy.private_offsets.push_back(offset);
			if (!zeroPage(bytes))
			{
				auto &page = copy.pages.emplace_back();
				page.offset = offset;
				std::memcpy(page.bytes.data(), bytes, page.bytes.size());
			}
		}
		result.regions.push_back(std::move(copy));
	}
	return result;
}

Result<void> RuntimeMemory::restoreSnapshot(const MemorySnapshot &snapshot)
{
	for (const auto &saved : snapshot.regions)
	{
		uint64_t next = 0;
		for (const auto &page : saved.pages)
		{
			if (page.offset < next || page.offset % kGuestPageSize != 0 ||
				saved.size < kGuestPageSize || page.offset > saved.size - kGuestPageSize)
			{
				return invalidArgument("invalid memory snapshot page offset");
			}
			next = page.offset + kGuestPageSize;
		}
	}
	std::vector<std::pair<GuestVA, uint64_t> > existing;
	for (const auto &[address, region] : regions_)
	{
		(void)address;
		existing.emplace_back(region.base, region.size);
	}
	for (const auto &[base, size] : existing)
	{
		if (auto removed = unmap(base, size); !removed.ok())
		{
			return removed.error();
		}
	}
	for (const MemorySnapshot::Region &saved : snapshot.regions)
	{
		auto mapped = mapFixed(saved.base, saved.size, saved.perms, saved.name, false,
			saved.guest_anonymous, std::nullopt, saved.anon_name, saved.flags, saved.mapped_file, InitialData::Image);
		if (!mapped.ok())
		{
			return mapped.error();
		}
		auto &region = regions_.at(saved.base.value());
		for (const auto &page : saved.pages)
		{
			if (page.offset >= region.backedEnd() - saved.base.value())
				return unmapped("snapshot page beyond EOF");
			std::memcpy(region.hostPtr() + page.offset, page.bytes.data(), page.bytes.size());
		}
		if (auto *marks = region.privateMarker(saved.base.value()))
		{
			// Copying nonzero image bytes is not itself a private write.
			std::memset(marks, 0, (region.backedEnd() - saved.base.value()) / kGuestPageSize);
			for (uint64_t offset : saved.private_offsets)
			{
				if (offset >= region.size || offset % kGuestPageSize)
					return invalidArgument("invalid snapshot private page");
				marks[offset / kGuestPageSize] = 1;
			}
		}
	}
	next_free_ = snapshot.next_free;
	brk_base_ = snapshot.brk_base;
	brk_current_ = snapshot.brk_current;
	brk_initialized_ = snapshot.brk_initialized;
	return {};
}

// Walk mapped pieces in address order. As in madvise_walk_vmas, a hole
// reports ENOMEM after the walk, while a rejected VMA ends it immediately.
template <typename Validate, typename Update>
Result<void> RuntimeMemory::updateVmas(GuestVA address, uint64_t size, Validate validate, Update update)
{
	const uint64_t start = untagAddress(address.value());
	if (start % kGuestPageSize != 0 || size > pageDown(UINT64_MAX - start))
	{
		return invalidArgument("VMA range is unaligned or overflows");
	}
	if (size == 0)
	{
		return {};
	}
	const uint64_t end = start + pageUp(size);
	auto it = regions_.lower_bound(start);
	if (it != regions_.begin() && std::prev(it)->second.end() > start)
	{
		--it;
	}
	uint64_t covered = 0;
	for (; it != regions_.end() && it->first < end; ++it)
	{
		const auto change = validate(it->second);
		if (!change.ok()) return change.error();
		covered += std::min(end, it->second.end()) - std::max(start, it->first);
		if (!change.value()) continue;
		if (it->first < start)
		{
			splitAt(start);
			++it;
		}
		if (it->second.end() > end)
		{
			splitAt(end);
		}
		update(it->second);
	}
	if (covered != end - start)
	{
		return unmapped("VMA range contains a hole");
	}
	return {};
}

Result<void> RuntimeMemory::nameRegion(GuestVA address, uint64_t size, std::optional<std::string_view> name)
{
	return updateVmas(address, size, [](const Region &region) -> Result<bool> {
		if (region.anon_name == AnonNameState::File)
			return Error{ ErrorCode::BadFileDescriptor, "cannot name a guest file mapping" };
		return true;
	}, [name](Region &region) {
		region.name = name.value_or(std::string_view{});
		region.anon_name = name ? AnonNameState::Named : AnonNameState::Unset;
	});
}

Result<void> RuntimeMemory::setWipeOnFork(GuestVA address, uint64_t size, bool wipe)
{
	return updateVmas(address, size, [wipe](const Region &region) -> Result<bool> {
		if (wipe && (region.flags.shared || region.anon_name == AnonNameState::File))
			return invalidArgument("MADV_WIPEONFORK requires private anonymous memory");
		return region.flags.wipe_on_fork != wipe;
	}, [wipe](Region &region) {
		region.flags.wipe_on_fork = wipe;
	});
}

Result<GuestVA> RuntimeMemory::map(uint64_t size, uint32_t perms, std::string_view name)
{
	if (size == 0 || size > pageDown(UINT64_MAX)) {
		return invalidArgument("mmap size is zero or overflows page alignment");
	}
	size = pageUp(size);
	if (size > std::numeric_limits<uint64_t>::max() - next_free_) {
		return Error{ ErrorCode::OutOfMemory, "guest address space exhausted" };
	}

	uint64_t base = pageUp(next_free_);
	bool moved = true;
	while (moved) {
		moved = false;
		for (const auto &[key, region] : regions_) {
			(void)key;
			if (base < region.end() && base + size > region.base.value()) {
				base = pageUp(region.end());
				moved = true;
			}
		}
	}
	if (base > std::numeric_limits<uint64_t>::max() - size) {
		return Error{ ErrorCode::OutOfMemory, "guest address space exhausted" };
	}

	auto host = allocateHost(size);
	if (!host.ok()) {
		return host.error();
	}

	Region region;
	region.base = GuestVA{ base };
	region.size = size;
	region.perms = perms;
	region.host = std::move(host).value();
	region.name = std::string(name);

	auto mapped = changeRange({ MappingChange::Kind::Map, region.base, size, perms, &region });
	if (!mapped.ok()) {
		return mapped.error();
	}
	next_free_ = base + size;
	publishMemory(event_bus_,
		observer::MemoryEvent{ observer::MemoryOp::Map, region.base.value(), region.size, region.perms, region.name, false });
	return region.base;
}

Result<GuestVA> RuntimeMemory::mapAnonymous(GuestVA hint, uint64_t size, uint32_t perms, std::string_view name,
	bool guest_anonymous, std::optional<PrivateFileMapping> file, AnonNameState anon_name, VmaFlags flags,
	MappedFileSlice mapped_file)
{
	if (size == 0) {
		return invalidArgument("mmap size is zero");
	}
	if (size > kAnonymousArenaSize) {
		return Error{ ErrorCode::OutOfMemory, "anonymous mmap exceeds the arena" };
	}
	size = pageUp(size);
	if (hint.value() != 0 && hint.value() <= kMmapUserAddressEnd - size) {
		auto hinted = mapFixed(hint, size, perms, name, false, guest_anonymous, file, anon_name, flags, mapped_file);
		if (hinted.ok() || hinted.error().code != ErrorCode::AlreadyExists) {
			return hinted;
		}

		// Keep a nonfixed low-address request in the low address space
		// when a nearby gap is available. ART uses these hints for its heap.
		constexpr uint64_t kLowAddressEnd = 1ULL << 32;
		uint64_t base = hint.value();
		if (guest_anonymous && size < kLowAddressEnd && base < kLowAddressEnd - size) {
			const uint64_t last = kLowAddressEnd - size;
			for (const auto &[_, region] : regions_) {
				if (base >= last || region.base.value() >= base + size) {
					break;
				}
				if (region.end() > base) {
					base = region.end();
				}
			}
			if (base < last) {
				return mapFixed(GuestVA{ base }, size, perms, name, false, guest_anonymous, file, anon_name, flags, mapped_file);
			}
		}
	}

	const uint64_t arena_end = kAnonymousArenaBase + kAnonymousArenaSize;
	uint64_t base = kAnonymousArenaBase;
	bool moved = true;
	while (moved) {
		moved = false;
		for (const auto &[key, region] : regions_) {
			(void)key;
			if (base < region.end() && base + size > region.base.value()) {
				base = pageUp(region.end());
				moved = true;
			}
		}
	}
	if (base < kAnonymousArenaBase || base > arena_end || size > arena_end - base) {
		return Error{ ErrorCode::OutOfMemory, "anonymous arena is exhausted" };
	}

	auto host = allocateHost(size, file, mapped_file, flags.shared);
	if (!host.ok()) {
		return host.error();
	}

	Region region;
	region.base = GuestVA{ base };
	region.size = size;
	region.perms = perms;
	region.host = std::move(host).value();
	region.name = std::string(name);
	region.guest_anonymous = guest_anonymous;
	region.anon_name = anon_name;
	region.flags = flags;
	region.mapped_file = std::move(mapped_file);

	auto mapped = changeRange({ MappingChange::Kind::Map, region.base, size, perms, &region });
	if (!mapped.ok()) {
		return mapped.error();
	}
	publishMemory(event_bus_,
		observer::MemoryEvent{ observer::MemoryOp::Map, region.base.value(), region.size, region.perms, region.name, false });
	return region.base;
}

Result<GuestVA>
RuntimeMemory::mapFixed(GuestVA address, uint64_t size, uint32_t perms, std::string_view name,
	bool replace, bool guest_anonymous, std::optional<PrivateFileMapping> file, AnonNameState anon_name, VmaFlags flags,
	MappedFileSlice mapped_file, InitialData initial, std::span<const uint8_t> file_image)
{
	if (size == 0 || size > pageDown(UINT64_MAX) || address.value() % kGuestPageSize != 0) {
		return invalidArgument("MAP_FIXED requires an aligned address and valid size");
	}
	size = pageUp(size);
	if (address.value() > std::numeric_limits<uint64_t>::max() - size) {
		return invalidArgument("MAP_FIXED range overflows");
	}

	const uint64_t base = address.value();
	const uint64_t end = base + size;

	if (!replace) {
		const auto next = regions_.lower_bound(base);
		if ((next != regions_.end() && next->first < end) ||
			(next != regions_.begin() && std::prev(next)->second.end() > base)) {
			return Error{ ErrorCode::AlreadyExists, "MAP_FIXED range is occupied" };
		}
	}

	if (!file_image.empty() && (initial != InitialData::Image || file_image.size() > size || file || flags.shared))
		return invalidArgument("invalid initial private file image");
	auto host = allocateHost(size, file, mapped_file, flags.shared, initial);
	if (!host.ok()) {
		return host.error();
	}

	Region region;
	region.base = address;
	region.size = size;
	region.perms = perms;
	region.host = std::move(host).value();
	region.name = std::string(name);
	region.guest_anonymous = guest_anonymous;
	region.anon_name = anon_name;
	region.flags = flags;
	region.mapped_file = std::move(mapped_file);
	if (!file_image.empty())
	{
		// Installing original bytes does not dirty private pages. Only the
		// linker's partial-page zero fill detaches a page before relocation.
		std::memcpy(region.hostPtr(), file_image.data(), file_image.size());
		if (file_image.size() < size && region.host->private_pages)
		{
			const auto &slice = region.mapped_file;
			if (perms & PermWrite)
			{
				*region.privateMarker(base + file_image.size()) = 1;
			}
			else if (const auto *padding = filePadding(*slice.source, slice.offset, size);
				padding && slice.source->file_size - slice.offset == file_image.size())
			{
				// The parsed ELF stops at EOF. A clean mapping also sees the
				// live shared tail, but never a detached linker's zero fill.
				std::memcpy(region.hostPtr() + file_image.size(), padding,
					pageUp(file_image.size()) - file_image.size());
			}
		}
	}

	auto mapped = changeRange({ MappingChange::Kind::Map, region.base, size, perms, &region });
	if (!mapped.ok()) {
		return mapped.error();
	}
	publishMemory(event_bus_,
		observer::MemoryEvent{ observer::MemoryOp::Map, region.base.value(), region.size, region.perms, region.name, replace });
	return region.base;
}

void RuntimeMemory::splitAt(uint64_t address)
{
	auto it = findRegion(address);
	if (it == regions_.end()) {
		return;
	}
	Region &left = it->second;
	if (address <= left.base.value() || address >= left.end()) {
		return;
	}

	const uint64_t left_size = address - left.base.value();
	Region right = left;
	right.base = GuestVA{ address };
	right.size = left.size - left_size;
	right.host_offset = left.host_offset + left_size;
	if (right.mapped_file.source) right.mapped_file.offset += left_size;
	left.size = left_size;
	regions_.emplace(address, std::move(right));
	files_->store_aliases.reset();
}

void RuntimeMemory::failMapping(Error error, const Region *mapping)
{
	mapping_failure_ = std::move(error);
	if (mapping != nullptr) {
		failed_backing_ = mapping->host;
	}
}

Result<void> RuntimeMemory::changeRange(const MappingChange &change)
{
	if (mapping_failure_) {
		return *mapping_failure_;
	}
	const uint64_t start = change.address.value();
	const uint64_t end = start + change.size;
	const bool protect = change.kind == MappingChange::Kind::Protect;

	// Allocate replacement nodes before touching any CPU. Slices retain the
	// original backing by reference, including both edges of a partial change.
	RegionMap staged;
	if (change.mapping != nullptr) {
		staged.emplace(start, *change.mapping);
	}
	auto first = regions_.lower_bound(start);
	if (first != regions_.begin() && std::prev(first)->second.end() > start) {
		--first;
	}
	const auto last = regions_.lower_bound(end);
	auto keepNode = [&](const Region &old) {
		return protect && old.base.value() >= start && old.end() <= end;
	};
	for (auto it = first; it != last; ++it) {
		const Region &old = it->second;
		if (keepNode(old)) {
			continue;
		}
		auto slice = [&](uint64_t from, uint64_t to, uint32_t perms) {
			Region &part = staged.emplace(from, old).first->second;
			part.base = GuestVA{ from };
			part.host_offset += from - it->first;
			if (part.mapped_file.source) part.mapped_file.offset += from - it->first;
			part.size = to - from;
			part.perms = perms;
		};
		if (it->first < start) {
			slice(it->first, start, old.perms);
		}
		if (protect) {
			slice(std::max(start, it->first), std::min(end, old.end()), change.perms);
		}
		if (old.end() > end) {
			slice(end, old.end(), old.perms);
		}
	}

	if (observer_ != nullptr) {
		auto mirrored = observer_->onMappingChange(change);
		if (!mirrored.ok()) {
			return mirrored.error();
		}
	}

	files_->store_aliases.reset();
	// Whole-region permission changes reuse their nodes. Only committed
	// holes in a surviving backing may discard physical pages.
	for (auto it = first; it != last;) {
		const Region &old = it->second;
		if (keepNode(old)) {
			it->second.perms = change.perms;
			++it;
			continue;
		}
		if (!protect) {
			const uint64_t from = std::max(start, it->first);
			const uint64_t length = std::min(end, old.end()) - from;
			if (length < old.host->size && old.host.use_count() > 1) {
				auto freed = discardHostPages(old.hostPtr() + (from - it->first), length, Discard::Immediate);
				if (!freed.ok()) {
					DUCKEMU_WARN("unmap could not release host pages: %s", freed.error().message.c_str());
				}
			}
		}
		it = regions_.erase(it);
	}
	regions_.merge(staged);
	return {};
}

Result<void> RuntimeMemory::unmap(GuestVA address, uint64_t size)
{
	if (address.value() % kGuestPageSize != 0) {
		return invalidArgument("munmap address must be page-aligned");
	}
	if (size == 0 || size > pageDown(UINT64_MAX)) {
		return invalidArgument("munmap size is zero or overflows page alignment");
	}
	size = pageUp(size);
	if (address.value() > std::numeric_limits<uint64_t>::max() - size) {
		return invalidArgument("munmap range overflows");
	}
	auto result = changeRange({ MappingChange::Kind::Unmap, address, size });
	if (result.ok()) {
		publishMemory(event_bus_, observer::MemoryEvent{ observer::MemoryOp::Unmap, address.value(), size, 0, {}, false });
	}
	return result;
}

Result<void> RuntimeMemory::verifyRangeMapped(uint64_t address, uint64_t size) const
{
	const uint64_t end = address + size;
	uint64_t cursor = address;
	auto it = regions_.upper_bound(address);
	if (it != regions_.begin()) {
		--it;
	}
	while (cursor < end) {
		if (it == regions_.end() || cursor < it->second.base.value() || cursor >= it->second.end()) {
			return unmapped("range is not fully mapped");
		}
		cursor = std::min(end, it->second.end());
		++it;
	}
	return {};
}

Result<void> RuntimeMemory::protect(GuestVA address, uint64_t size, uint32_t perms)
{
	if (address.value() % kGuestPageSize != 0) {
		return invalidArgument("mprotect address must be page-aligned");
	}
	if (size == 0 || size > pageDown(UINT64_MAX)) {
		return invalidArgument("mprotect size is zero or overflows page alignment");
	}
	size = pageUp(size);
	if (address.value() > std::numeric_limits<uint64_t>::max() - size) {
		return invalidArgument("mprotect range overflows");
	}

	auto covered = verifyRangeMapped(address.value(), size);
	if (!covered.ok()) {
		return covered.error();
	}

	auto result = changeRange({ MappingChange::Kind::Protect, address, size, perms });
	if (!result.ok()) {
		return result.error();
	}
	publishMemory(event_bus_, observer::MemoryEvent{ observer::MemoryOp::Protect, address.value(), size, perms, {}, false });
	return {};
}

uint8_t *RuntimeMemory::writeMarker(uint64_t address, uint8_t *shared_token) const
{
	address = untagAddress(address);
	const auto it = findRegion(address);
	if (it == regions_.end()) return nullptr;
	const Region &region = it->second;
	if (region.sharedFile() && region.mapped_file.source->opened_writable) return shared_token;
	return region.privateMarker(address);
}

Result<void> RuntimeMemory::writeShared(const Region &region, uint64_t address, std::span<const uint8_t> bytes)
{
	const auto &slice = region.mapped_file;
	const auto &source = *slice.source;
	if (!(region.perms & PermWrite) || !source.opened_writable || !source.file->writable() ||
		source.file->kind() != vfs::FileKind::Host || source.file->rootFile())
		return Error{ ErrorCode::PermissionDenied, "shared mapping has no writable file description" };

	const uint64_t offset = slice.offset + (address - region.base.value());
	const auto info = source.file->stat();
	if (!info.ok()) return info.error();
	// A change outside this process family can leave stale size metadata.
	if (info.value().size != source.file_size)
		return Error{ ErrorCode::Internal, "shared file length changed outside the process family" };
	auto &aliases = files_->store_aliases;
	if (!aliases || aliases->device != source.device || aliases->inode != source.inode)
	{
		aliases = StoreAliases{ source.device, source.inode,
			prepareFileUpdate(source.device, source.inode, source.file_size, offset) };
	}
	auto &update = aliases->update;
	update.offset = offset;
	update.old_size = source.file_size;
	update.mapped_store = true;
	const auto count = offset < source.file_size ? std::min<uint64_t>(bytes.size(), source.file_size - offset) : 0;
	if (count)
	{
		auto written = source.file->writeAt(offset, bytes.data(), count);
		if (!written.ok()) return written.error();
		if (written.value() != count)
		{
			if (written.value())
			{
				auto partial = commitFileUpdate(update, bytes.first(written.value()));
				if (!partial.ok()) return partial.error();
			}
			return Error{ ErrorCode::Internal, "short shared file write" };
		}
	}
	// Include the final page's padding for live aliases, never for pwrite.
	return commitFileUpdate(update, bytes);
}

Result<void> RuntimeMemory::syncShared(const Region &region, uint64_t start, uint64_t end)
{
	if (!region.sharedFile()) return {};
	const auto &slice = region.mapped_file;
	const auto &source = *slice.source;
	if (source.file->kind() != vfs::FileKind::Host || source.file->rootFile()) return {};
	auto synced = source.file->sync();
	if (!synced.ok()) return synced.error();

	// Synchronous writeback of the last page drops bytes past EOF. Leave
	// padding alone when the synced range ends on an earlier page.
	const auto eof = source.file_size;
	if (eof % kGuestPageSize == 0 || eof < slice.offset + (start - region.base.value()) ||
		eof >= slice.offset + (end - region.base.value())) return {};
	auto update = prepareFileUpdate(source.device, source.inode, eof, eof);
	update.mapped_store = true;
	static constexpr std::array<uint8_t, kGuestPageSize> zeros{};
	return commitFileUpdate(update, { zeros.data(), pageUp(eof) - eof });
}

RuntimeMemory::FileUpdate RuntimeMemory::prepareFileUpdate(uint64_t device, uint64_t inode,
	uint64_t old_size, uint64_t offset) const
{
	FileUpdate update;
	update.offset = offset;
	update.old_size = old_size;
	for (auto *space : files_->members)
	{
		for (const auto &[base, region] : space->regions_)
		{
			const auto &source = region.mapped_file.source;
			if (!source || source->device != device || source->inode != inode ||
				!source->file || source->file->kind() != vfs::FileKind::Host ||
				source->file->rootFile() || region.host->file_backed) continue;
			update.aliases.push_back({ space, base });
		}
	}
	return update;
}

Result<void> RuntimeMemory::commitFileUpdate(const FileUpdate &update, std::span<const uint8_t> written)
{
	// The host operation is committed. No affected image may resume
	// with partially updated bytes or stale engine mappings.
	const auto fail = [&](const Error &error) {
		failMapping(error, nullptr);
		for (const auto &alias : update.aliases)
		{
			if (!alias.space->mappingFailure()) alias.space->failMapping(error, nullptr);
		}
	};
	const auto offset = update.offset;
	const uint64_t size = update.mapped_store ? update.old_size :
		written.empty() ? offset : std::max(update.old_size, offset + written.size());
	// Extending the file exposes any still-dirty padding up to the first
	// byte written by the growing operation. Do not overwrite its payload.
	if (!update.mapped_store && offset > update.old_size && update.old_size % kGuestPageSize)
	{
		const auto count = std::min(offset, pageUp(update.old_size)) - update.old_size;
		for (const auto &[space, base] : update.aliases)
		{
			const auto &region = space->regions_.at(base);
			const auto *padding = livePadding(region, update.old_size);
			if (!padding) continue;
			if (std::any_of(padding, padding + count, [](uint8_t b) { return b != 0; }))
			{
				auto writer = region.mapped_file.source->file;
				if (update.growth_file && update.growth_file->kind() == vfs::FileKind::Host)
				{
					auto pinned = static_cast<vfs::HostFile &>(*update.growth_file).pinForMapping(true);
					if (!pinned.ok())
					{
						fail(pinned.error());
						return pinned.error();
					}
					writer = std::move(pinned).value();
				}
				auto result = writer->writeAt(update.old_size, padding, count);
				if (!result.ok() || result.value() != count)
				{
					Error error = result.ok() ? Error{ ErrorCode::Internal, "short file padding write" } : result.error();
					fail(error);
					return error;
				}
			}
			break;
		}
	}
	for (const auto &[space, base] : update.aliases)
	{
		auto &region = space->regions_.at(base);
		auto &slice = region.mapped_file;
		const auto old_end = region.backedEnd();
		if (!update.mapped_store && size != slice.source->file_size)
		{
			// Splits, forks and snapshots can share this const descriptor.
			// Keep every other address space's metadata and engine in sync
			// with each other by publishing a fresh local descriptor.
			auto source = std::make_shared<MappedFile>(*slice.source);
			source->file_size = size;
			Region next = region;
			next.mapped_file.source = source;
			const auto new_end = next.backedEnd();
			if (old_end != new_end && space->observer_ && region.perms)
			{
				const auto first = std::min(new_end, old_end);
				next.base = GuestVA{ first };
				next.host_offset += first - base;
				next.mapped_file.offset += first - base;
				next.size = std::max(new_end, old_end) - first;
				auto changed = space->observer_->onMappingChange({ MappingChange::Kind::Map,
					next.base, next.size, next.perms, &next });
				if (!changed.ok())
				{
					fail(changed.error());
					return changed.error();
				}
			}
			slice.source = std::move(source);
			// Pages removed by truncate lose even a private copy. Keep
			// the anonymous tail sparse and zero for any later extension.
			if (new_end < old_end)
			{
				if (auto *marks = region.privateMarker(new_end))
					std::memset(marks, 0, (old_end - new_end) / kGuestPageSize);
				auto dropped = discardHostPages(region.hostPtr() + (new_end - base),
					old_end - new_end, Discard::Immediate);
				if (!dropped.ok())
					std::memset(region.hostPtr() + (new_end - base), 0, old_end - new_end);
			}
		}

		const auto end = written.empty() ? (size < update.old_size ? pageUp(size) : size) : offset + written.size();
		const auto limit = std::min(end, slice.offset + region.backedEnd() - base);
		for (auto pos = std::max(offset, slice.offset); pos < limit;)
		{
			const auto part = std::min(limit - pos, kGuestPageSize - (pos - pageDown(pos)));
			const auto address = base + (pos - slice.offset);
			if (const auto *mark = region.privateMarker(address); !mark || !*mark)
			{
				auto *bytes = region.hostPtr() + (pos - slice.offset);
				if (written.empty()) std::memset(bytes, 0, part);
				else std::memcpy(bytes, written.data() + (pos - offset), part);
				if (region.executable() && space->notifier_) space->notifier_->onCodeWritten(GuestVA{ address }, part);
			}
			pos += part;
		}
	}
	return {};
}

Result<void> RuntimeMemory::discardPages(GuestVA address, uint64_t size, Discard mode)
{
	address = GuestVA{ untagAddress(address.value()) };
	if (address.value() % kGuestPageSize != 0 || size % kGuestPageSize != 0 ||
		address.value() > std::numeric_limits<uint64_t>::max() - size)
	{
		return invalidArgument("discard range must be page-aligned and must not overflow");
	}
	auto covered = verifyRangeMapped(address.value(), size);
	if (!covered.ok()) return covered.error();
	const uint64_t end = address.value() + size;
	for (uint64_t cursor = address.value(); cursor < end;)
	{
		const Region &region = findRegion(cursor)->second;
		const uint64_t chunk = std::min(end, region.end()) - cursor;
		const auto delta = cursor - region.base.value();
		auto *bytes = region.hostPtr() + delta;
		const auto &source = region.mapped_file.source;
		const auto file_offset = region.mapped_file.offset + delta;
		auto discarded = mode == Discard::Immediate && !region.host->file_backed && source && source->file ?
			readFilePages(*source, file_offset, bytes, chunk, true, filePadding(*source, file_offset, chunk)) :
			discardHostPages(bytes, chunk, mode);
		// A failed read can still have changed an earlier part of the range.
		if (region.executable() && notifier_ != nullptr)
		{
			notifier_->onCodeWritten(GuestVA{ cursor }, chunk);
		}
		if (!discarded.ok()) return discarded.error();
		if (mode == Discard::Immediate)
		{
			if (auto *marks = region.privateMarker(cursor))
				std::memset(marks, 0, chunk / kGuestPageSize);
		}
		cursor += chunk;
	}
	return {};
}

Result<void> RuntimeMemory::write(GuestVA address, const void *data, uint64_t size)
{
	if (size == 0) {
		return {};
	}
	address = GuestVA{ untagAddress(address.value()) };
	const uint64_t end = address.value() + size;
	if (end < address.value()) {
		return invalidArgument("write range overflows");
	}

	uint64_t cursor = address.value();
	const auto *input = static_cast<const uint8_t *>(data);
	auto it = regions_.upper_bound(cursor);
	if (it != regions_.begin()) {
		--it;
	}

	while (cursor < end) {
		if (it == regions_.end() || cursor < it->second.base.value() || cursor >= it->second.end()) {
			return unmapped("write crosses an unmapped range");
		}
		Region &region = it->second;
		const uint64_t chunk = std::min(end, region.end()) - cursor;
		if (cursor + chunk > region.backedEnd()) return unmapped("write reaches a page beyond EOF");
		if (region.sharedFile())
		{
			auto result = writeShared(region, cursor, { input, static_cast<size_t>(chunk) });
			if (!result.ok()) return result.error();
		}
		else
		{
			std::memcpy(region.hostPtr() + (cursor - region.base.value()), input, static_cast<size_t>(chunk));
			if (auto *marks = region.privateMarker(cursor))
				std::memset(marks, 1, (pageDown(cursor + chunk - 1) - pageDown(cursor)) / kGuestPageSize + 1);
			if (region.executable() && notifier_ != nullptr)
				notifier_->onCodeWritten(GuestVA{ cursor }, chunk);
		}
		input += chunk;
		cursor += chunk;
		++it;
	}
	return {};
}

Result<void> RuntimeMemory::read(GuestVA address, void *data, uint64_t size) const
{
	if (size == 0) {
		return {};
	}
	address = GuestVA{ untagAddress(address.value()) };
	const uint64_t end = address.value() + size;
	if (end < address.value()) {
		return invalidArgument("read range overflows");
	}

	uint64_t cursor = address.value();
	auto *output = static_cast<uint8_t *>(data);
	auto it = regions_.upper_bound(cursor);
	if (it != regions_.begin()) {
		--it;
	}

	while (cursor < end) {
		if (it == regions_.end() || cursor < it->second.base.value() || cursor >= it->second.end()) {
			return unmapped("read crosses an unmapped range");
		}
		const Region &region = it->second;
		const uint64_t chunk = std::min(end, region.end()) - cursor;
		if (cursor + chunk > region.backedEnd()) return unmapped("read reaches a page beyond EOF");
		std::memcpy(output, region.hostPtr() + (cursor - region.base.value()), static_cast<size_t>(chunk));
		output += chunk;
		cursor += chunk;
		++it;
	}
	return {};
}

Result<uint32_t> RuntimeMemory::readU32(GuestVA address) const
{
	uint32_t value = 0;
	auto result = read(address, &value, sizeof(value));
	if (!result.ok()) {
		return result.error();
	}
	return value;
}

bool RuntimeMemory::isMapped(GuestVA address) const
{
	return findRegion(address.value()) != regions_.end();
}

uint32_t RuntimeMemory::permissionsAt(GuestVA address) const
{
	auto it = findRegion(address.value());
	return it == regions_.end() ? PermNone : it->second.perms;
}

bool RuntimeMemory::isExecutable(GuestVA address) const
{
	return (permissionsAt(address) & PermExec) != 0;
}

bool RuntimeMemory::hasWritableExecutable() const
{
	for (const auto &entry : regions_)
	{
		const uint32_t perms = entry.second.perms;
		if ((perms & (PermWrite | PermExec)) == (PermWrite | PermExec))
		{
			return true;
		}
	}
	return false;
}

std::optional<Region> RuntimeMemory::regionAt(GuestVA address) const
{
	auto it = findRegion(address.value());
	if (it == regions_.end()) {
		return std::nullopt;
	}
	return it->second;
}

Result<GuestVA> RuntimeMemory::brk(GuestVA new_brk)
{
	if (!brk_initialized_) {
		brk_base_ = kHeapBase;
		brk_current_ = kHeapBase;
		brk_initialized_ = true;
	}

	if (new_brk.value() == 0) {
		return GuestVA{ brk_current_ };
	}
	if (new_brk.value() < brk_base_ || new_brk.value() > brk_base_ + kHeapSize) {
		// Linux returns the old break on failure; we do the same and do not
		// report ENOMEM here (the caller compares the result).
		return GuestVA{ brk_current_ };
	}
	const uint64_t old_end = pageUp(brk_current_);
	const uint64_t new_end = pageUp(new_brk.value());
	if (new_end > old_end)
	{
		auto grown = mapFixed(GuestVA{ old_end }, new_end - old_end, PermReadWrite, "heap", false);
		if (!grown.ok()) return GuestVA{ brk_current_ };
	}
	else if (new_end < old_end)
	{
		auto shrunk = unmap(GuestVA{ new_end }, old_end - new_end);
		if (!shrunk.ok()) return GuestVA{ brk_current_ };
	}
	brk_current_ = new_brk.value();
	publishMemory(event_bus_, observer::MemoryEvent{ observer::MemoryOp::Brk, brk_current_, 0, 0, {}, false });
	return GuestVA{ brk_current_ };
}

} // namespace duckemu::runtime
