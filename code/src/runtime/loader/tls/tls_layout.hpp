// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>

#include "common/error/result.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/threads/tls/layout.hpp"

namespace duckemu::runtime::loader
{

// Static TLS slot allocator shared by every module of one instance.
//
// The block starts with the selected bionic TCB. The loader publishes
// block-relative offsets to libc and TP-relative offsets to relocations.
class TlsLayout
{
    public:
	static constexpr uint64_t kBlockSize = tls::kRegionSize;
	static constexpr uint64_t kModulesBase = tls::kModulesBase;
	static constexpr uint64_t kThreadPointerOffset = tls::abi::kThreadPointerOffset;

	// The segment's block-relative address must equal skew modulo align.
	[[nodiscard]] Result<int64_t> reserve(uint64_t size, uint64_t align, uint64_t skew = 0)
	{
		if (align == 0)
		{
			align = 1;
		}
		if ((align & (align - 1)) != 0)
		{
			return Error{ ErrorCode::InvalidArgument, "invalid TLS segment alignment" };
		}
		if (align > kGuestPageSize)
		{
			// The bootstrap block is only page aligned.
			return Error{ ErrorCode::Unsupported, "static TLS alignment exceeds guest page size" };
		}
		if (skew >= align)
		{
			return Error{ ErrorCode::InvalidArgument, "invalid TLS segment skew" };
		}

		// bionic_elf_tls.cpp align_checked. cursor_ starts above any allowed skew.
		const uint64_t block_offset = alignUp(cursor_ - skew, align) + skew;
		if (block_offset < cursor_ || block_offset < kModulesBase)
		{
			return Error{ ErrorCode::InvalidArgument, "TLS layout overflow" };
		}
		if (block_offset > kBlockSize || size > kBlockSize - block_offset)
		{
			return Error{ ErrorCode::OutOfMemory, "static TLS capacity exceeded" };
		}

		cursor_ = block_offset + size;
		max_alignment_ = align > max_alignment_ ? align : max_alignment_;
		return static_cast<int64_t>(block_offset) - static_cast<int64_t>(kThreadPointerOffset);
	}

	[[nodiscard]] uint64_t size() const
	{
		return cursor_;
	}

	// What libc publishes as StaticTlsLayout::size(): bionic rounds the total
	// up to the layout alignment so that the block start stays aligned (and the
	// thread pointer with it).
	[[nodiscard]] uint64_t paddedSize() const
	{
		return alignUp(cursor_, max_alignment_);
	}

	[[nodiscard]] uint64_t alignment() const
	{
		return max_alignment_;
	}

    private:
	uint64_t cursor_ = kModulesBase;
	// Keep the bootstrap block at least 16-byte aligned.
	uint64_t max_alignment_ = 16;
};

} // namespace duckemu::runtime::loader
