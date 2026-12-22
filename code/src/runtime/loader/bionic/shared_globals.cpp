// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/loader/bionic/shared_globals.hpp"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <random>
#include <utility>

#include "runtime/memory/address_space.hpp"
#include "runtime/random/random_source.hpp"
#include "runtime/threads/tls/layout.hpp"

namespace duckemu::runtime::loader
{
namespace
{

constexpr uint64_t kBlockSize = kGuestPageSize;
constexpr uint64_t kStringsSize = kGuestPageSize;

using namespace tls::abi;
static_assert(kSharedGlobalsSize <= kBlockSize);

constexpr uint64_t kTlsStaticSlotNone = ~uint64_t{ 0 };

// Guest records contain LP64 words. The generated offsets are byte offsets,
// including the nested TlsSegment fields. Check every write at compile time.
template <size_t Size> struct GuestRecord
{
	static_assert(Size % sizeof(uint64_t) == 0);
	uint64_t words[Size / sizeof(uint64_t)]{};

	template <size_t Offset> void put(uint64_t value)
	{
		static_assert(Offset % sizeof(uint64_t) == 0 && Offset < Size);
		words[Offset / sizeof(uint64_t)] = value;
	}
};

GuestRecord<kTlsModuleSize> encodeTlsModule(const TlsModuleSpec &spec, uint64_t generation)
{
	GuestRecord<kTlsModuleSize> record;
	record.put<kModuleSegmentSize>(spec.segment_size);
	record.put<kModuleAlignment>(spec.segment_alignment == 0 ? 1 : spec.segment_alignment);
	record.put<kModuleSkew>(spec.segment_skew);
	record.put<kModuleInitPtr>(spec.init_ptr.value());
	record.put<kModuleInitSize>(spec.init_size);
	record.put<kTlsStaticOffset>(spec.static_offset);
	record.put<kModuleFirstGeneration>(generation);
	record.put<kModuleSoinfoPtr>(spec.soinfo);
	return record;
}

} // namespace

BionicGlobals::BionicGlobals(RuntimeMemory &memory, BionicGlobalsConfig config)
	: memory_(memory)
	, config_(std::move(config))
	, tls_size_(tls::kModulesBase)
	, tls_alignment_(16)
	, tls_tcb_offset_(0)
	, tls_bionic_tls_offset_(tls::kBionicTlsOffset)
	, tls_generation_(kInitialTlsGeneration)
{
}

Result<void> BionicGlobals::writeU64(uint64_t offset, uint64_t value)
{
	return memory_.write(GuestVA{ block_.value() + offset }, &value, sizeof(value));
}

Result<void> BionicGlobals::initialize()
{
	auto block = memory_.map(kBlockSize, PermReadWrite, "bionic-globals");
	if (!block.ok())
	{
		return block.error();
	}
	block_ = block.value();

	auto strings = memory_.map(kStringsSize, PermReadWrite, "bionic-strings");
	if (!strings.ok())
	{
		return strings.error();
	}
	const uint64_t strings_base = strings.value().value();
	uint64_t cursor = 0;
	auto reserve = [&](uint64_t size, uint64_t alignment) -> Result<uint64_t> {
		const uint64_t aligned = (cursor + alignment - 1) & ~(alignment - 1);
		if (aligned < cursor || aligned > kStringsSize || size > kStringsSize - aligned)
		{
			return Error{ ErrorCode::OutOfMemory, "bionic globals strings page overflow" };
		}
		cursor = aligned + size;
		return strings_base + aligned;
	};
	auto writeBytes = [&](uint64_t address, const void *data, uint64_t size) -> Result<void> {
		return memory_.write(GuestVA{ address }, data, size);
	};

	// AT_RANDOM is also the source of __stack_chk_guard. It reads the instance
	// entropy stream so a seeded replay gets the same canary.
	uint8_t random_bytes[16] = {};
	if (config_.random != nullptr)
	{
		config_.random->fill(random_bytes, sizeof(random_bytes));
	}
	else
	{
		std::random_device device;
		uint64_t seed = (static_cast<uint64_t>(device()) << 32) ^ device();
		std::mt19937_64 generator(seed);
		for (size_t i = 0; i < sizeof(random_bytes); i += 8)
		{
			const uint64_t word = generator();
			std::memcpy(random_bytes + i, &word, sizeof(word));
		}
	}
	if (std::all_of(std::begin(random_bytes), std::end(random_bytes), [](uint8_t b) { return b == 0; }))
	{
		random_bytes[0] = 1;
	}
	auto random_address = reserve(sizeof(random_bytes), 16);
	if (!random_address.ok())
	{
		return random_address.error();
	}
	if (auto written = writeBytes(random_address.value(), random_bytes, sizeof(random_bytes)); !written.ok())
	{
		return written.error();
	}

	auto writeString = [&](const std::string &value) -> Result<uint64_t> {
		const uint64_t size = value.size() + 1;
		auto address = reserve(size, 1);
		if (!address.ok())
		{
			return address.error();
		}
		if (auto written = writeBytes(address.value(), value.data(), value.size()); !written.ok())
		{
			return written.error();
		}
		const char nul = '\0';
		if (auto written = writeBytes(address.value() + value.size(), &nul, 1); !written.ok())
		{
			return written.error();
		}
		return address.value();
	};

	auto progname_address = writeString(config_.progname.empty() ? "duckemu" : config_.progname);
	if (!progname_address.ok())
	{
		return progname_address.error();
	}

	std::vector<uint64_t> environment;
	environment.reserve(config_.environment.size() + 1);
	for (const std::string &entry : config_.environment)
	{
		auto address = writeString(entry);
		if (!address.ok())
		{
			return address.error();
		}
		environment.push_back(address.value());
	}
	environment.push_back(0);

	auto environ_address = reserve(environment.size() * sizeof(uint64_t), 8);
	if (!environ_address.ok())
	{
		return environ_address.error();
	}
	if (auto written = writeBytes(environ_address.value(), environment.data(),
		    environment.size() * sizeof(uint64_t));
		!written.ok())
	{
		return written.error();
	}

	std::vector<uint64_t> auxv;
	auxv.reserve(20 * 2);
	auto add = [&](uint64_t type, uint64_t value) {
		auxv.push_back(type);
		auxv.push_back(value);
	};
	add(kAtSysinfoEhdr, 0);
	add(kAtHwcap, config_.hwcap);
	add(kAtPagesz, kGuestPageSize);
	add(kAtClktck, 100);
	add(kAtPhdr, 0);
	add(kAtPhent, kProgramHeaderSize);
	add(kAtPhnum, 0);
	add(kAtBase, 0);
	add(kAtEntry, 0);
	add(kAtUid, config_.uid);
	add(kAtEuid, config_.uid);
	add(kAtGid, config_.gid);
	add(kAtEgid, config_.gid);
	add(kAtSecure, 0);
	add(kAtRandom, random_address.value());
	add(kAtHwcap2, config_.hwcap2);
	add(kAtExecfn, progname_address.value());
	add(kAtNull, 0);

	auto auxv_address = reserve(auxv.size() * sizeof(uint64_t), 8);
	if (!auxv_address.ok())
	{
		return auxv_address.error();
	}
	if (auto written = writeBytes(auxv_address.value(), auxv.data(),
		    auxv.size() * sizeof(uint64_t));
		!written.ok())
	{
		return written.error();
	}

	auxv_address_ = GuestVA{ auxv_address.value() };
	auxv_size_ = auxv.size() * sizeof(uint64_t);

	if (auto written = writeU64(kAuxvOffset, auxv_address.value()); !written.ok())
	{
		return written;
	}
	// kTlsGenerationFirst, exactly like the linker's TlsModules constructor.
	// libc's own __libc_tls_generation_copy starts at SIZE_MAX and preinit
	// copies this value, so the first __tls_get_addr already takes the slow
	// path until the DTV generation matches.
	if (auto written = writeU64(kTlsGenerationOffset, tls_generation_); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kTlsGenerationLibcOffset, 0); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kTargetSdkHookOffset, 0); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kPrognameOffset, progname_address.value()); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kEnvironOffset, environ_address.value()); !written.ok())
	{
		return written;
	}

	// The TlsModule table. libc walks it in __init_static_tls (new threads)
	// and __tls_get_addr (dynamic TLS), so it must be guest-visible from the
	// moment libc's pthread code can run.
	auto module_table = memory_.map(tls_slot_generations_.size() * kTlsModuleSize, PermReadWrite, "tls-modules");
	if (!module_table.ok())
	{
		return module_table.error();
	}
	tls_module_table_ = module_table.value();
	if (auto written = writeU64(kTlsModuleTableOffset, tls_module_table_.value()); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kTlsModuleCountOffset, 0); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kTlsStaticModuleCountOffset, 0); !written.ok())
	{
		return written;
	}

	setStaticTlsLayout(tls_size_, tls_alignment_, tls_tcb_offset_, tls_bionic_tls_offset_);
	return {};
}

Result<uint64_t> BionicGlobals::targetSdkHook() const
{
	return readU64(kTargetSdkHookOffset);
}

void BionicGlobals::copyRuntimeStateFrom(const BionicGlobals &source)
{
	block_ = source.block_;
	auxv_address_ = source.auxv_address_;
	auxv_size_ = source.auxv_size_;
	tls_size_ = source.tls_size_;
	tls_alignment_ = source.tls_alignment_;
	tls_tcb_offset_ = source.tls_tcb_offset_;
	tls_bionic_tls_offset_ = source.tls_bionic_tls_offset_;
	tls_module_table_ = source.tls_module_table_;
	tls_slot_generations_ = source.tls_slot_generations_;
	tls_module_count_ = source.tls_module_count_;
	tls_static_module_count_ = source.tls_static_module_count_;
	tls_generation_ = source.tls_generation_;
	static_tls_finished_ = source.static_tls_finished_;
}

Result<void> BionicGlobals::setInitialStack(GuestVA progname, GuestVA environment, GuestVA auxv, uint64_t auxv_size)
{
	if (auto written = writeU64(kPrognameOffset, progname.value()); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kEnvironOffset, environment.value()); !written.ok())
	{
		return written;
	}
	if (auto written = writeU64(kAuxvOffset, auxv.value()); !written.ok())
	{
		return written;
	}
	auxv_address_ = auxv;
	auxv_size_ = auxv_size;
	return {};
}

void BionicGlobals::setStaticTlsLayout(uint64_t size,
	uint64_t alignment,
	uint64_t tcb_offset,
	uint64_t bionic_tls_offset)
{
	tls_size_ = size;
	tls_alignment_ = alignment == 0 ? 1 : alignment;
	tls_tcb_offset_ = tcb_offset;
	tls_bionic_tls_offset_ = bionic_tls_offset;

	if (block_.value() == 0)
	{
		return;
	}
	const uint64_t base = block_.value() + kStaticTlsLayoutOffset;
	GuestRecord<kStaticLayoutSize> layout;
	layout.put<kLayoutCursor>(tls_size_);
	layout.put<kLayoutAlignment>(tls_alignment_);
	layout.put<kLayoutTcb>(tls_tcb_offset_);
	layout.put<kLayoutBionicTls>(tls_bionic_tls_offset_);
	// The shared-object allocator does not reserve a main executable PT_TLS.
	layout.put<kLayoutExe>(kTlsStaticSlotNone);
	(void)memory_.write(GuestVA{ base }, layout.words, sizeof(layout.words));
}

Result<uint64_t> BionicGlobals::readU64(uint64_t offset) const
{
	uint64_t value = 0;
	auto read = memory_.read(GuestVA{ block_.value() + offset }, &value, sizeof(value));
	if (!read.ok())
	{
		return read.error();
	}
	return value;
}

Result<void> BionicGlobals::bumpTlsGeneration(uint64_t generation)
{
	if (auto written = writeU64(kTlsGenerationOffset, generation); !written.ok())
	{
		return written;
	}
	// preinit stores &__libc_tls_generation_copy here. The linker updates both
	// copies on every registration; without this, __tls_get_addr's fast path
	// would keep comparing against the startup generation.
	auto libc_copy = readU64(kTlsGenerationLibcOffset);
	if (!libc_copy.ok())
	{
		return libc_copy.error();
	}
	if (libc_copy.value() == 0)
	{
		return {};
	}
	return memory_.write(GuestVA{ libc_copy.value() }, &generation, sizeof(generation));
}

Result<void> BionicGlobals::checkTlsTableIdle() const
{
	// The execution lock excludes running guest CPUs. A thread can still
	// be parked inside bionic's TLS critical section. The first 32-bit word
	// is pthread_rwlock_internal_t::state in Android 15 pthread_rwlock.cpp.
	uint32_t state = 0;
	auto read = memory_.read(block_ + kTlsRwlockOffset, &state, sizeof(state));
	if (!read.ok()) return read.error();
	if (state != 0) return Error{ ErrorCode::Unsupported, "bionic TLS module table is busy" };
	return {};
}

bool BionicGlobals::matchesTlsModule(uint64_t id, uint64_t generation) const
{
	return id != 0 && id <= tls_module_count_ && generation != 0 &&
		tls_slot_generations_[id - 1] == generation;
}

Result<BionicGlobals::TlsRegistration> BionicGlobals::addTlsModule(const TlsModuleSpec &spec, bool is_static)
{
	if (block_.value() == 0 || tls_module_table_.value() == 0)
		return Error{ ErrorCode::Internal, "bionic globals are not initialized" };
	if (auto idle = checkTlsTableIdle(); !idle.ok()) return idle.error();
	if (is_static)
	{
		if (static_tls_finished_)
		{
			return Error{ ErrorCode::Internal, "static TLS is already finalized" };
		}
		if (tls_static_module_count_ != tls_module_count_ || spec.static_offset == kTlsStaticSlotNone)
		{
			return Error{ ErrorCode::InvalidArgument, "static TLS modules must precede dynamic ones" };
		}
	}
	else if (!static_tls_finished_)
	{
		return Error{ ErrorCode::Internal, "dynamic TLS module registered before finalize" };
	}

	uint32_t id = static_cast<uint32_t>(tls_static_module_count_) + 1;
	while (id <= tls_module_count_ && tls_slot_generations_[id - 1]) ++id;
	if (id > tls_slot_generations_.size())
		return Error{ ErrorCode::OutOfMemory, "TLS module table is full" };
	if (tls_generation_ == UINT64_MAX)
		return Error{ ErrorCode::Internal, "TLS generation exhausted" };

	const auto mark = tlsCheckpoint();
	const uint64_t generation = tls_generation_ + 1;
	auto record = encodeTlsModule(spec, generation);
	if (!is_static) record.put<kTlsStaticOffset>(kTlsStaticSlotNone);
	const GuestVA entry = tls_module_table_ + (id - 1) * kTlsModuleSize;
	if (auto written = memory_.write(entry, record.words, sizeof(record.words)); !written.ok())
		return written.error();

	tls_generation_ = generation;
	tls_slot_generations_[id - 1] = generation;
	tls_module_count_ = std::max<uint64_t>(tls_module_count_, id);
	if (is_static) tls_static_module_count_ = id;
	auto publish = [&]() -> Result<void> {
		if (auto r = writeU64(kTlsModuleCountOffset, tls_module_count_); !r.ok()) return r;
		if (auto r = writeU64(kTlsStaticModuleCountOffset, tls_static_module_count_); !r.ok()) return r;
		return bumpTlsGeneration(generation);
	};
	if (auto result = publish(); !result.ok())
	{
		if (auto restored = rollbackTlsModules(mark); !restored.ok()) return restored.error();
		// Unlike a later graph rollback, this registration was never
		// published to libc. Restore the shared word and host counter too.
		if (auto reset = writeU64(kTlsGenerationOffset, mark.generation); !reset.ok()) return reset.error();
		tls_generation_ = mark.generation;
		return result.error();
	}
	return TlsRegistration{ id, generation };
}

void BionicGlobals::finalizeStaticTls()
{
	if (static_tls_finished_ || block_.value() == 0 || tls_module_table_.value() == 0)
	{
		return;
	}
	static_tls_finished_ = true;
	// linker_finalize_static_tls(): all modules registered so far are static.
	tls_static_module_count_ = tls_module_count_;
	(void)writeU64(kTlsStaticModuleCountOffset, tls_static_module_count_);
}

Result<void> BionicGlobals::clearTlsSlot(uint32_t id)
{
	// A zero-filled TlsModule would look like a static block at offset 0.
	// libc releases each old dynamic block on DTV refresh or thread exit.
	TlsModuleSpec empty;
	empty.init_ptr = block_; // bionic requires non-null even with a zero-sized image.
	const auto record = encodeTlsModule(empty, 0);
	const GuestVA address = tls_module_table_ + (id - 1) * kTlsModuleSize;
	auto written = memory_.write(address, record.words, sizeof(record.words));
	if (!written.ok()) return written.error();
	tls_slot_generations_[id - 1] = 0;
	return {};
}

Result<void> BionicGlobals::removeDynamicTls(uint32_t id, uint64_t generation)
{
	if (id <= tls_static_module_count_ || !matchesTlsModule(id, generation))
		return Error{ ErrorCode::InvalidArgument, "stale or static TLS module" };
	if (auto idle = checkTlsTableIdle(); !idle.ok()) return idle.error();
	// Android 15's unregister_tls_module only vacates the slot. Registration
	// publishes the next generation before a DTV can reuse the same index.
	return clearTlsSlot(id);
}

Result<void> BionicGlobals::rollbackTlsModules(TlsCheckpoint mark)
{
	if (mark.count > tls_module_count_ || mark.generation > tls_generation_)
		return Error{ ErrorCode::Internal, "invalid TLS module checkpoint" };
	if (mark.generation == tls_generation_) return {};

	// No guest code runs during relocation. Only slots allocated since
	// this checkpoint can have changed, including holes below mark.count.
	for (uint32_t id = 1; id <= tls_module_count_; ++id)
	{
		if (tls_slot_generations_[id - 1] <= mark.generation) continue;
		if (auto cleared = clearTlsSlot(id); !cleared.ok()) return cleared.error();
	}
	tls_module_count_ = mark.count;
	tls_static_module_count_ = std::min(tls_static_module_count_, mark.count);
	if (auto r = writeU64(kTlsStaticModuleCountOffset, tls_static_module_count_); !r.ok()) return r;
	return writeU64(kTlsModuleCountOffset, tls_module_count_);
}

} // namespace duckemu::runtime::loader
