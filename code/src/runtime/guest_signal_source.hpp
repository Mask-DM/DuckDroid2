// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <optional>

namespace duckemu::runtime
{

// Guest identities at the issuing syscall. A missing argument is distinct
// from the explicit process group argument of kill(0, signal).
struct GuestSignalSource
{
	enum class Syscall : uint32_t
	{
		Kill = 1,
		Tkill = 2,
		Tgkill = 3,
	};

	Syscall syscall;
	uint32_t sender_pid;
	uint32_t sender_tid;
	std::optional<uint32_t> target_pid;
	std::optional<uint32_t> target_tid;
	bool via_exec = false;

	[[nodiscard]] constexpr const char *syscallName() const noexcept
	{
		switch (syscall)
		{
		case Syscall::Kill:
			return "kill";
		case Syscall::Tkill:
			return "tkill";
		case Syscall::Tgkill:
			return "tgkill";
		}
		return "?";
	}
};

} // namespace duckemu::runtime
