// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>

#include "common/id/ids.hpp"

namespace duckemu::runtime
{

inline constexpr uint64_t kGuestPageSize = 0x1000;

// Guest anonymous mmap arena. Unicorn does not implement AArch64 TBI, while
// bionic tags scudo heap pointers in the top byte. Every anonymous mapping in
// this arena is mirrored at 1<<56 and 2<<56 aliases pointing at the same host
// memory, so tagged loads/stores land on the real bytes.
inline constexpr uint64_t kAnonymousArenaBase = 0x0000700000000000ULL;
inline constexpr uint64_t kAnonymousArenaSize = 0x0000000400000000ULL; // 16 GiB
inline constexpr uint64_t kAddressTagShift = 56;

[[nodiscard]] constexpr uint64_t untagAddress(uint64_t address) noexcept
{
	return address & ~(0xFFULL << kAddressTagShift);
}

[[nodiscard]] constexpr uint64_t tag0Address(uint64_t address) noexcept
{
	return address;
}

[[nodiscard]] constexpr uint64_t taggedAlias(uint64_t address, uint64_t tag) noexcept
{
	return address | (tag << kAddressTagShift);
}

[[nodiscard]] constexpr bool inAnonymousArena(uint64_t address) noexcept
{
	const uint64_t base = untagAddress(address);
	return base >= kAnonymousArenaBase && base < kAnonymousArenaBase + kAnonymousArenaSize;
}

// Guest permission bits. Numerically identical to Linux PROT_* and Unicorn
// UC_PROT_*; no translation table is needed.
enum GuestPerm : uint32_t
{
	PermNone = 0,
	PermRead = 1,
	PermWrite = 2,
	PermExec = 4,
	PermReadWrite = PermRead | PermWrite,
	PermReadExec = PermRead | PermExec,
	PermAll = PermRead | PermWrite | PermExec,
};

[[nodiscard]] constexpr uint64_t alignDown(uint64_t value, uint64_t alignment)
{
	return value & ~(alignment - 1);
}

[[nodiscard]] constexpr uint64_t alignUp(uint64_t value, uint64_t alignment)
{
	return alignDown(value + alignment - 1, alignment);
}

[[nodiscard]] constexpr uint64_t pageDown(uint64_t value)
{
	return alignDown(value, kGuestPageSize);
}

[[nodiscard]] constexpr uint64_t pageUp(uint64_t value)
{
	return alignUp(value, kGuestPageSize);
}

// One address space. Each HostMapping referenced by a live region counts
// once, including holes retained after a partial unmap. Excludes engine
// aliases, translation caches and allocations outside the memory manager.
struct MemoryUsage
{
	uint64_t region_count = 0;
	uint64_t backing_count = 0;
	uint64_t guest_mapped_bytes = 0;
	uint64_t host_backing_bytes = 0;
	uint64_t host_file_backing_bytes = 0;
	uint64_t host_resident_bytes = 0;
	uint64_t host_page_bytes = 0;
	// Filled by RuntimeInstance under the same execution lock as this
	// snapshot. Counts registered engines, not live guest threads.
	uint64_t engine_count = 0;
};

// Host backing for one or more guest regions. mmap'ed RW and owned by the
// MemoryManager; Unicorn never frees it (RAM_PREALLOC).
struct HostMapping
{
	void *base = nullptr;
	uint64_t size = 0;

	bool file_backed = false;
	// One zero-initialized marker per page of a mutable private file.
	// Stable backing lets split regions and all CPU aliases share ownership.
	std::unique_ptr<uint8_t, decltype(&std::free)> private_pages{ nullptr, &std::free };

	HostMapping() = default;
	HostMapping(const HostMapping &) = delete;
	HostMapping &operator=(const HostMapping &) = delete;
	~HostMapping();
};

// A guest-provided name may be empty or look like an internal module label.
// Guest files remain files even if their host backing is a private copy.
enum class AnonNameState : uint8_t { Unset, Named, File };

// Properties of the guest VMA, independent of the host mapping type.
struct VmaFlags
{
	bool shared = false;
	bool wipe_on_fork = false;
	bool operator==(const VmaFlags &) const = default;
};

namespace vfs
{
class File;
}

// File identity and the reader outlive the descriptor. Fork and in-memory
// snapshots retain the same backing even if the name or fd is reused.
struct MappedFile
{
	std::string guest_path;
	uint64_t device;
	uint64_t inode;
	std::shared_ptr<vfs::File> file{};
	// Absolute EOF, or the end of a selected APK member. Non-file devices have no boundary.
	uint64_t file_size = UINT64_MAX;
	// The pinned reader can be read-only even for an O_RDWR mapping.
	bool opened_writable = false;
};

struct MappedFileSlice
{
	std::shared_ptr<const MappedFile> source;
	uint64_t offset = 0;
};

// A contiguous guest VA range backed by [host_offset, host_offset + size) of
// HostMapping. Splitting a region only adjusts host_offset/size; the host
// mapping is shared until the last slice is gone.
struct Region
{
	GuestVA base;
	uint64_t size = 0;
	uint32_t perms = PermNone;
	std::shared_ptr<HostMapping> host;
	uint64_t host_offset = 0;
	std::string name;
	bool guest_anonymous = false;
	AnonNameState anon_name = AnonNameState::Unset;
	VmaFlags flags{};
	MappedFileSlice mapped_file{};

	[[nodiscard]] uint64_t end() const
	{
		return base.value() + size;
	}

	// The VMA (and /proc/maps) retains its full extent. Only pages that
	// intersect the backing file can service a CPU access or a kernel copy.
	[[nodiscard]] uint64_t backedEnd() const
	{
		if (!mapped_file.source) return end();
		const auto length = mapped_file.source->file_size;
		if (mapped_file.offset >= length) return base.value();
		const auto remaining = length - mapped_file.offset;
		return remaining >= size ? end() : base.value() + pageUp(remaining);
	}

	[[nodiscard]] bool contains(uint64_t address, uint64_t length) const
	{
		if (address < base.value()) {
			return false;
		}
		const uint64_t offset = address - base.value();
		return offset <= size && length <= size - offset;
	}

	[[nodiscard]] bool sharedFile() const
	{
		return flags.shared && mapped_file.source && mapped_file.source->file;
	}

	[[nodiscard]] uint8_t *privateMarker(uint64_t address) const
	{
		if (!host->private_pages) return nullptr;
		return host->private_pages.get() + (host_offset + address - base.value()) / kGuestPageSize;
	}

	[[nodiscard]] uint8_t *hostPtr() const
	{
		return static_cast<uint8_t *>(host->base) + host_offset;
	}

	[[nodiscard]] bool executable() const
	{
		return (perms & PermExec) != 0;
	}
};

} // namespace duckemu::runtime
