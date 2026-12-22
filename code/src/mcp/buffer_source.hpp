// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "mcp/address_book.hpp"
#include "mcp/format.hpp"

namespace duckemu::mcp
{

// One range of bytes held in memory, at the addresses [base, base + size).
class BufferSource final : public ByteSource
{
    public:
	BufferSource(uint64_t base, std::vector<uint8_t> bytes)
		: base_(base)
		, bytes_(std::move(bytes))
	{
	}
	// A range of `size` zero bytes.
	BufferSource(uint64_t base, size_t size)
		: base_(base)
		, bytes_(size, 0)
	{
	}

	[[nodiscard]] std::vector<uint8_t> read(uint64_t address, size_t size) const override
	{
		if (address < base_ || address - base_ >= bytes_.size())
		{
			return {};
		}
		const size_t at = static_cast<size_t>(address - base_);
		const size_t count = std::min(size, bytes_.size() - at);
		return std::vector<uint8_t>(bytes_.begin() + static_cast<std::ptrdiff_t>(at),
			bytes_.begin() + static_cast<std::ptrdiff_t>(at + count));
	}
	[[nodiscard]] std::string describe() const override
	{
		return "memory " + hexOf(base_) + "+" + hexOf(bytes_.size());
	}

	// The bytes themselves, for a test that fills them its own way.
	[[nodiscard]] std::uint8_t *raw()
	{
		return bytes_.data();
	}

	// Writes `text`, its NUL included, at `offset` from the base.
	void put(size_t offset, const std::string &text)
	{
		std::copy(text.begin(), text.end(), bytes_.begin() + static_cast<std::ptrdiff_t>(offset));
		bytes_[offset + text.size()] = 0;
	}
	void put(size_t offset, uint64_t value, size_t width)
	{
		for (size_t i = 0; i < width; ++i)
		{
			bytes_[offset + i] = static_cast<uint8_t>(value >> (8 * i));
		}
	}

    private:
	uint64_t base_;
	std::vector<uint8_t> bytes_;
};

} // namespace duckemu::mcp
