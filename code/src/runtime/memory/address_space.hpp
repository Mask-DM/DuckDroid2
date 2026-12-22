// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"
#include "runtime/memory/code_notifier.hpp"
#include "runtime/memory/region.hpp"

namespace duckemu::runtime
{

namespace observer
{
class EventBus;
}

// Internal, in-memory snapshot. A missing page is zero regardless of the
// guest permissions. Page offsets are relative to the original region.
struct MemorySnapshot
{
	struct Page
	{
		uint64_t offset;
		std::array<uint8_t, kGuestPageSize> bytes;
	};
	struct Region
	{
		GuestVA base;
		uint64_t size = 0;
		uint32_t perms = PermNone;
		std::string name;
		bool guest_anonymous = false;
		AnonNameState anon_name = AnonNameState::Unset;
		VmaFlags flags{};
		MappedFileSlice mapped_file{};
		std::vector<Page> pages;
		std::vector<uint64_t> private_offsets;
	};
	std::vector<Region> regions;
	uint64_t next_free = 0;
	uint64_t brk_base = 0;
	uint64_t brk_current = 0;
	bool brk_initialized = false;
};

// Borrowed only until mmap returns. The source must be immutable for the
// lifetime of the guest mapping, and every mapped page must intersect the file.
struct PrivateFileMapping
{
	int fd;
	uint64_t offset;
};

// Guest regions are non-overlapping. The caller serializes engine access.
class RuntimeMemory
{
    public:
	RuntimeMemory() = default;
	~RuntimeMemory();
	// Join only an idle, newly created image. All members run under the
	// same execution lock until detached, including during teardown.
	void joinFileMappings(RuntimeMemory &parent);
	void leaveFileMappings();
	RuntimeMemory(const RuntimeMemory &) = delete;
	RuntimeMemory &operator=(const RuntimeMemory &) = delete;
	RuntimeMemory(RuntimeMemory &&) = delete;
	RuntimeMemory &operator=(RuntimeMemory &&) = delete;

	// Allocate at an arbitrary address (mmap without MAP_FIXED).
	Result<GuestVA> map(uint64_t size, uint32_t perms, std::string_view name);

	// Guest mmap prefers a free page-aligned hint. Without a usable hint the
	// allocation uses the anonymous arena with TBI tag aliases.
	Result<GuestVA> mapAnonymous(GuestVA hint, uint64_t size, uint32_t perms, std::string_view name,
		bool guest_anonymous, std::optional<PrivateFileMapping> file = std::nullopt,
		AnonNameState anon_name = AnonNameState::Unset, VmaFlags flags = {}, MappedFileSlice mapped_file = {});

	// Copies and snapshots supply their own data, including pages whose
	// private contents are zero even when the source file is nonzero.
	enum class InitialData { Backing, Image };
	// Allocate at an exact address. With replace=true this is MAP_FIXED:
	// overlapping regions are replaced in the same operation. An initial
	// ELF file image supplies the clean bytes and omits private zero fill.
	Result<GuestVA> mapFixed(GuestVA address, uint64_t size, uint32_t perms, std::string_view name,
		bool replace, bool guest_anonymous = false, std::optional<PrivateFileMapping> file = std::nullopt,
		AnonNameState anon_name = AnonNameState::Unset, VmaFlags flags = {}, MappedFileSlice mapped_file = {},
		InitialData initial = InitialData::Backing, std::span<const uint8_t> file_image = {});

	Result<void> unmap(GuestVA address, uint64_t size);
	Result<void> protect(GuestVA address, uint64_t size, uint32_t perms);
	// For one serialized host write or truncate. A zero byte count denotes
	// truncation to offset. Never retain this across a change to the VMA table.
	struct FileUpdate
	{
		uint64_t offset = 0;
		uint64_t old_size = 0;
		struct Alias
		{
			RuntimeMemory *space;
			uint64_t base;
		};
		std::vector<Alias> aliases;
		// A shared store can touch page padding, but never grows the file.
		bool mapped_store = false;
		// Only a file operation that can expose old padding needs authority
		// to materialize it, even when all remaining aliases are read-only.
		std::shared_ptr<vfs::File> growth_file;
	};
	FileUpdate prepareFileUpdate(uint64_t device, uint64_t inode, uint64_t old_size, uint64_t offset) const;
	// Borrowed with the corresponding RAM backing. No ownership change
	// until the CPU commits a store or a kernel copy writes to the page.
	[[nodiscard]] uint8_t *writeMarker(uint64_t address, uint8_t *shared_token) const;
	[[nodiscard]] uint8_t *privateWriteMarker(uint64_t address) const { return writeMarker(address, nullptr); }
	// Called only after the host operation succeeds. A failed mirror update
	// is terminal because the external file operation cannot be undone.
	Result<void> commitFileUpdate(const FileUpdate &update, std::span<const uint8_t> written);
	// [start, end) is the intersection with this shared VMA.
	Result<void> syncShared(const Region &region, uint64_t start, uint64_t end);

	// Immediate discard restores the backing. Lazy discard leaves private
	// anonymous pages reclaimable until their next write. Reject holes before discarding.
	enum class Discard { Immediate, Lazy };
	Result<void> discardPages(GuestVA address, uint64_t size, Discard mode = Discard::Immediate);
	// A missing name clears the label. Holes return Unmapped after updating
	// the mapped pieces. A guest file stops the update at that mapping.
	Result<void> nameRegion(GuestVA address, uint64_t size, std::optional<std::string_view> name);
	// MADV_WIPEONFORK applies to private anonymous ranges only.
	Result<void> setWipeOnFork(GuestVA address, uint64_t size, bool wipe);
	enum class CopyMode { Exact, Fork };
	// Replace this address space with an independent copy. The caller holds
	// both instance execution locks. After a mapping/copy failure the caller
	// must destroy the destination. The copy spans multiple mapping transactions.
	// Exact copies retain even PROT_NONE bytes. A fork also retains permissions
	// and flags but leaves marked ranges on fresh zero-filled backing.
	Result<void> copyFrom(const RuntimeMemory &source, CopyMode mode = CopyMode::Exact);
	// Explicit sampling only. No guest pages are read or committed.
	[[nodiscard]] Result<MemoryUsage> memoryUsage() const;
	[[nodiscard]] MemorySnapshot snapshot() const;
	Result<void> restoreSnapshot(const MemorySnapshot &snapshot);

	// Host-side access. Writes to executable regions notify the backend so
	// translated code is dropped.
	Result<void> write(GuestVA address, const void *data, uint64_t size);
	Result<void> read(GuestVA address, void *data, uint64_t size) const;
	Result<uint32_t> readU32(GuestVA address) const;

	[[nodiscard]] bool isMapped(GuestVA address) const;
	[[nodiscard]] bool isExecutable(GuestVA address) const;
	// True while any region is both writable and executable. Only then can
	// guest stores rewrite live code, so the backend can keep its per-store
	// SMC hook off the common (r-x / rw-) paths.
	[[nodiscard]] bool hasWritableExecutable() const;
	[[nodiscard]] uint32_t permissionsAt(GuestVA address) const;
	[[nodiscard]] std::optional<Region> regionAt(GuestVA address) const;

	// A failed rollback is terminal. Keep even an uncommitted backing alive
	// until all engines using this address space have been destroyed.
	void failMapping(Error error, const Region *mapping);
	[[nodiscard]] const std::optional<Error> &mappingFailure() const { return mapping_failure_; }

	void setMapObserver(MapObserver *observer)
	{
		observer_ = observer;
	}
	void setCodeNotifier(CodeWriteNotifier *notifier)
	{
		notifier_ = notifier;
	}
	// Optional observation sink: every successful public map/unmap/protect/brk
	// is published as a MemoryEvent. Internal splits do not publish.
	void setEventBus(observer::EventBus *bus)
	{
		event_bus_ = bus;
	}

	// The heap grows and shrinks at page boundaries within a fixed 1 MiB limit.
	Result<GuestVA> brk(GuestVA new_brk);

	// Read-only visit of every current region. The callback must not call back
	// into RuntimeMemory (it runs while the region table is being walked).
	// Used by the backend to replay the address space into a new engine.
	template <typename Function>
	void forEachRegion(Function &&function) const
	{
		for (const auto &entry : regions_)
		{
			function(entry.second);
		}
	}

	// Visit the original regions intersecting a prevalidated half-open range.
	template <typename Function>
	void forEachOverlap(uint64_t start, uint64_t end, Function &&function) const
	{
		auto it = regions_.upper_bound(start);
		if (it != regions_.begin()) {
			--it;
		}
		for (; it != regions_.end() && it->first < end; ++it) {
			if (it->second.end() > start) {
				function(it->second);
			}
		}
	}

    private:
	using RegionMap = std::map<uint64_t, Region>;

	[[nodiscard]] RegionMap::const_iterator findRegion(uint64_t address) const;
	RegionMap::iterator findRegion(uint64_t address);

	// Split a region at `address` if it falls strictly inside one.
	void splitAt(uint64_t address);
	template <typename Validate, typename Update>
	Result<void> updateVmas(GuestVA address, uint64_t size, Validate validate, Update update);

	Result<void> writeShared(const Region &region, uint64_t address, std::span<const uint8_t> bytes);
	Result<void> changeRange(const MappingChange &change);
	Result<void> verifyRangeMapped(uint64_t address, uint64_t size) const;

	const uint8_t *filePadding(const MappedFile &source, uint64_t offset, uint64_t size) const;
	Result<std::shared_ptr<HostMapping> > allocateHost(uint64_t size,
		std::optional<PrivateFileMapping> file = std::nullopt, const MappedFileSlice &mapped = {},
		bool shared = false, InitialData initial = InitialData::Backing);

	// Keep only the most recently written inode. Repeated CPU stores then
	// visit its aliases without rescanning unrelated VMAs or allocating.
	struct StoreAliases
	{
		uint64_t device;
		uint64_t inode;
		FileUpdate update;
	};
	struct FileMappings
	{
		explicit FileMappings(RuntimeMemory *owner) : members{ owner } {}
		std::vector<RuntimeMemory *> members;
		std::optional<StoreAliases> store_aliases;
	};
	void unlinkFileMappings();
	std::shared_ptr<FileMappings> files_ = std::make_shared<FileMappings>(this);
	RegionMap regions_;
	std::optional<Error> mapping_failure_;
	std::shared_ptr<HostMapping> failed_backing_;
	uint64_t next_free_ = 0x40000000; MapObserver *observer_ = nullptr;
	CodeWriteNotifier *notifier_ = nullptr;
	observer::EventBus *event_bus_ = nullptr;

	static constexpr uint64_t kHeapBase = 0x30000000;
	static constexpr uint64_t kHeapSize = 0x100000;
	uint64_t brk_base_ = 0;
	uint64_t brk_current_ = 0;
	bool brk_initialized_ = false;
};

} // namespace duckemu::runtime
