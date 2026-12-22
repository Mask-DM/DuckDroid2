// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <elf.h>
#include <optional>
#include <sstream>
#include <string>
#include <sys/sysmacros.h>
#include <vector>

#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/vfs_probe.hpp"

namespace duckemu::test
{

struct MapRow
{
	uint64_t base = 0, end = 0, offset = 0, device = 0, inode = 0;
	std::string path;
};

inline std::string readModuleMaps(VfsProbe &probe)
{
	const auto fd = probe.raw(runtime::svc::kSysOpenat, test::kAtFdcwd, probe.writePath("/proc/self/maps"), test::kO_RdOnly);
	CHECK(fd >= 3);
	if (fd < 3) return {};
	std::string maps;
	for (;;)
	{
		const auto n = probe.raw(runtime::svc::kSysRead, fd, probe.data, test::kReadBufferSize);
		CHECK(n >= 0);
		if (n <= 0) break;
		maps += probe.dataString(static_cast<uint64_t>(n));
	}
	CHECK_EQ(probe.raw(runtime::svc::kSysClose, fd), 0);
	return maps;
}

inline MapRow mappingAt(const std::string &maps, uint64_t address)
{
	std::istringstream lines(maps);
	std::string line;
	while (std::getline(lines, line))
	{
		std::istringstream fields(line);
		MapRow row;
		char dash, colon;
		unsigned device_major, device_minor;
		std::string permissions;
		fields >> std::hex >> row.base >> dash >> row.end >> permissions >> row.offset
			>> device_major >> colon >> device_minor >> std::dec >> row.inode;
		if (fields && dash == '-' && colon == ':' && address >= row.base && address < row.end)
		{
			row.device = makedev(device_major, device_minor);
			std::getline(fields >> std::ws, row.path);
			return row;
		}
	}
	return {};
}

inline void checkImageMappings(runtime::RuntimeInstance &instance, const std::string &maps,
	const std::string &expected, uint64_t base, std::optional<uint64_t> observed_phdr, uint64_t file_offset = 0)
{
	// These fixtures include the ELF header and program header table in the first PT_LOAD.
	Elf64_Ehdr header{};
	CHECK_RESULT(instance.readMemory(GuestVA{ base }, &header, sizeof(header)));
	CHECK_EQ(header.e_phentsize, sizeof(Elf64_Phdr));
	CHECK(header.e_phnum > 0);
	const auto phdr = base + header.e_phoff;
	if (observed_phdr) CHECK_EQ(*observed_phdr, phdr);
	const auto first = mappingAt(maps, base);
	CHECK(first.path == expected);
	CHECK(mappingAt(maps, phdr).path == expected);
	if (!expected.starts_with('/'))
	{
		// The actual host file is outside the guest roots or shadowed by the overlay.
		CHECK_EQ(first.device, 0);
		CHECK_EQ(first.inode, 0);
		return;
	}

	const auto file = instance.vfs().stat(vfs::kAtFdcwd, expected);
	CHECK_RESULT(file);
	if (!file.ok()) return;
	CHECK(file.value().inode != 0);
	std::vector<Elf64_Phdr> headers(header.e_phnum);
	CHECK_RESULT(instance.readMemory(GuestVA{ phdr }, headers.data(), headers.size() * sizeof(Elf64_Phdr)));
	for (const auto &segment : headers)
	{
		if (segment.p_type != PT_LOAD || !segment.p_memsz) continue;
		const uint64_t start = base + runtime::pageDown(segment.p_vaddr);
		const uint64_t file_end = base + runtime::pageUp(segment.p_vaddr + segment.p_filesz);
		for (uint64_t at = start; at < file_end; )
		{
			const auto row = mappingAt(maps, at);
			CHECK(row.path == expected);
			CHECK_EQ(row.device, file.value().device);
			CHECK_EQ(row.inode, file.value().inode);
			CHECK_EQ(row.offset + at - row.base, file_offset + runtime::pageDown(segment.p_offset) + at - start);
			if (!row.end) break;
			at = row.end;
		}
		if (file_end < base + segment.p_vaddr + segment.p_memsz)
		{
			const auto bss = mappingAt(maps, file_end);
			CHECK(bss.path == "[anon:.bss]");
			CHECK_EQ(bss.device, 0);
			CHECK_EQ(bss.inode, 0);
			CHECK_EQ(bss.offset, 0);
		}
	}
}

} // namespace duckemu::test
