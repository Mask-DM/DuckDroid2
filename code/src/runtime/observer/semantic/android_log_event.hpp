// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <vector>

namespace duckemu::runtime::observer
{

// One accepted logdw datagram. Sender credentials and the dispatch sequence
// come from the framework. The packed guest header only carries a 16-bit tid.
struct AndroidLogEvent
{
	uint64_t sequence = 0;
	uint64_t svc_seq = 0;
	uint32_t uid = 0, pid = 0, sender_tid = 0;
	uint32_t sec = 0, nsec = 0;
	uint16_t tid = 0;
	uint8_t id = 0;
	bool truncated = false;
	// The exact accepted bytes, including any terminators. May be binary.
	std::vector<uint8_t> payload;
};

} // namespace duckemu::runtime::observer
