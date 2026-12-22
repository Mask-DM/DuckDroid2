// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "runtime/backend/unicorn/unicorn_engine.hpp"
#include "runtime/memory/address_space.hpp"

namespace duckemu::runtime
{

// AAPCS64 scalar arguments. Each bank is allocated independently and spilled
// values share the stack in declaration order. The scheduler owns a copy.
struct Arm64Call
{
	std::array<uint64_t, 8> x{};
	std::array<uint64_t, 8> d{};
	size_t d_count = 0;
	std::vector<uint64_t> stack;
	bool return_fp = false;

	[[nodiscard]] int resultRegister() const
	{
		return return_fp ? UC_ARM64_REG_D0 : UC_ARM64_REG_X0;
	}

	Result<void> prepare(UnicornEngine &engine, RuntimeMemory &memory, uint64_t sp) const
	{
		if (d_count > d.size())
			return Error{ ErrorCode::InvalidArgument, "invalid floating-point register count" };
		if (!stack.empty())
		{
			const uint64_t bytes = stack.size() * sizeof(uint64_t);
			const uint64_t frame_size = (bytes + 15) & ~uint64_t{ 15 };
			if ((sp & 15) || sp < frame_size)
				return Error{ ErrorCode::InvalidArgument, "invalid guest stack pointer for arguments" };
			sp -= frame_size;
			// Host writes bypass guest permissions. Validate the complete
			// range before writing even the first slot.
			for (uint64_t offset = 0; offset < bytes; offset += sizeof(uint64_t))
			{
				if (!(memory.permissionsAt(GuestVA{ sp + offset }) & PermWrite))
					return Error{ ErrorCode::EmulationFault, "guest argument stack is not writable" };
			}
			auto written = memory.write(GuestVA{ sp }, stack.data(), bytes);
			if (!written.ok()) return written.error();
		}
		for (size_t i = 0; i < x.size(); ++i)
		{
			auto written = engine.writeRegister(UC_ARM64_REG_X0 + static_cast<int>(i), x[i]);
			if (!written.ok()) return written.error();
		}
		for (size_t i = 0; i < d_count; ++i)
		{
			auto written = engine.writeRegister(UC_ARM64_REG_D0 + static_cast<int>(i), d[i]);
			if (!written.ok()) return written.error();
		}
		return engine.writeRegister(UC_ARM64_REG_SP, sp);
	}
};

} // namespace duckemu::runtime
