// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"

namespace duckemu::runtime
{
class RandomSource;
class RuntimeMemory;
}

namespace duckemu::runtime::loader
{

struct BionicGlobalsConfig
{
	uint32_t pid = 1000;
	uint32_t uid = 1000;
	uint32_t gid = 1000;
	// AT_HWCAP / AT_HWCAP2; zero is the baseline this backend implements.
	uint64_t hwcap = 0;
	uint64_t hwcap2 = 0;
	std::string progname = "duckemu";
	std::vector<std::string> environment;
	// AT_RANDOM (also the stack canary seed) comes from the instance stream, so
	// a seeded replay sees identical canaries. Null keeps host entropy.
	RandomSource *random = nullptr;
};

// One entry of the guest-visible TlsModules table. Field names follow
// the target bionic private/bionic_elf_tls.h used by the layout probe.
struct TlsModuleSpec
{
	uint64_t segment_size = 0;
	uint64_t segment_alignment = 1;
	uint64_t segment_skew = 0; // p_vaddr modulo p_align in Android 15's TlsAlign
	GuestVA init_ptr; // guest address of the .tdata initialization image
	uint64_t init_size = 0;
	// Block-relative offset for static TLS, SIZE_MAX for a dynamic module.
	uint64_t static_offset = ~uint64_t{ 0 };
	uint64_t soinfo = 0; // non-zero while the module is loaded
};

// The guest-side libc_shared_globals block that a real Android linker owns.
// libc's __libc_shared_globals() forwards to __loader_shared_globals(), which
// our virtual ld-android.so serves. Field offsets follow the selected bionic ABI.
class BionicGlobals
{
    public:
	BionicGlobals(RuntimeMemory &memory, BionicGlobalsConfig config);

	Result<void> initialize();
	void copyRuntimeStateFrom(const BionicGlobals &source);
	Result<void> setInitialStack(GuestVA progname, GuestVA environment, GuestVA auxv, uint64_t auxv_size);
	[[nodiscard]] const std::vector<std::string> &environment() const
	{
		return config_.environment;
	}

	[[nodiscard]] GuestVA address() const
	{
		return block_;
	}

	// Bionic installs this guest callback during libc preinit.
	[[nodiscard]] Result<uint64_t> targetSdkHook() const;

	// The auxv array written into the block; /proc/self/auxv serves these bytes.
	[[nodiscard]] GuestVA auxvAddress() const
	{
		return auxv_address_;
	}
	[[nodiscard]] uint64_t auxvSize() const
	{
		return auxv_size_;
	}

	// Published to StaticTlsLayout before preinit runs. The loader owns the
	// actual per-module layout; this method only mirrors its totals.
	void setStaticTlsLayout(uint64_t size, uint64_t alignment, uint64_t tcb_offset, uint64_t bionic_tls_offset);

	// IDs are one-based. Static modules form a fixed prefix. Dynamic IDs
	// may be reused only with a new generation, including after a rollback.
	struct TlsRegistration { uint32_t id; uint64_t generation; };
	[[nodiscard]] Result<TlsRegistration> addTlsModule(const TlsModuleSpec &spec, bool is_static);
	void finalizeStaticTls();

	struct TlsCheckpoint { uint64_t count; uint64_t generation; };
	[[nodiscard]] TlsCheckpoint tlsCheckpoint() const { return { tls_module_count_, tls_generation_ }; }
	[[nodiscard]] Result<void> rollbackTlsModules(TlsCheckpoint mark);
	[[nodiscard]] Result<void> checkTlsTableIdle() const;
	[[nodiscard]] bool matchesTlsModule(uint64_t id, uint64_t generation) const;
	[[nodiscard]] Result<void> removeDynamicTls(uint32_t id, uint64_t generation);

	[[nodiscard]] uint32_t tlsModuleCount() const
	{
		return static_cast<uint32_t>(tls_module_count_);
	}
	[[nodiscard]] uint32_t tlsStaticModuleCount() const
	{
		return static_cast<uint32_t>(tls_static_module_count_);
	}
	[[nodiscard]] bool staticTlsFinalized() const
	{
		return static_tls_finished_;
	}

    private:
	Result<void> writeU64(uint64_t offset, uint64_t value);
	Result<uint64_t> readU64(uint64_t offset) const;
	Result<void> bumpTlsGeneration(uint64_t generation);
	Result<void> clearTlsSlot(uint32_t id);

	RuntimeMemory &memory_;
	BionicGlobalsConfig config_;
	GuestVA block_;

	GuestVA auxv_address_;
	uint64_t auxv_size_ = 0;
	uint64_t tls_size_ = 0;
	uint64_t tls_alignment_ = 16;
	uint64_t tls_tcb_offset_ = 0;
	uint64_t tls_bionic_tls_offset_ = 0;

	// Guest-visible TlsModules table.
	GuestVA tls_module_table_;
	// Zero denotes an empty slot. The high-water mark never shrinks on dlclose.
	std::array<uint64_t, 64> tls_slot_generations_{};
	uint64_t tls_module_count_ = 0;
	uint64_t tls_static_module_count_ = 0;
	uint64_t tls_generation_;
	bool static_tls_finished_ = false;
};

} // namespace duckemu::runtime::loader
