// SPDX-License-Identifier: GPL-2.0-only
// M10 S0: the VFS contract baseline. No production code changes: every
// assertion below is the behavior the refactor must preserve, driven through
// the ROM libc so the guest-visible syscall surface is what gets pinned.
//
// The cases are table-driven where the behavior is a property of a path
// (read contents, stat owner/type, statfs classification); the rest are the
// cross-cutting rules: symlink escape, /proc snapshot precedence, dup offset
// sharing, stdio, eventfd/pipe readiness, and EROFS without a sandbox.

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <linux/prctl.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "runtime/device/device_profile.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "support/test_harness.hpp"
#include "support/vfs_probe.hpp"

using namespace duckemu;
using namespace duckemu::runtime;
using namespace duckemu::test;

namespace
{

namespace fs = std::filesystem;

constexpr uint32_t kPid = 1000;
constexpr uint32_t kTid = 1;
constexpr uint32_t kAppUid = 10042;
constexpr uint32_t kAppGid = 20042;
constexpr const char *kProcessName = "contractproc";
constexpr const char *kKernelRelease = "6.6.1-contract";
constexpr uint64_t kInjectedWallNs = 1800000000123456789ULL;

constexpr short kPollIn = 0x001;
constexpr uint64_t kPrSetVma = 0x53564d41;

struct PollFd
{
	int32_t fd;
	int16_t events;
	int16_t revents;
};

static_assert(sizeof(PollFd) == 8, "arm64 pollfd is 8 bytes");

std::string romLibc()
{
	return std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so";
}

struct ReadCase
{
	const char *path;
	const char *needle;
};

struct StatCase
{
	const char *path;
	uint32_t uid;
	uint32_t gid;
	uint32_t type;
};

struct StatfsCase
{
	const char *path;
	uint64_t type;
	bool read_only;
};

struct FixtureFiles
{
	std::string root;
	std::string sandbox;
	std::string outside;
};

bool prepareDirectories(FixtureFiles &files)
{
	std::error_code error;
	files.root = (fs::temp_directory_path(error) /
			     ("duckemu-vfs-contract-root-" + std::to_string(::getpid())))
			     .string();
	files.sandbox = (fs::temp_directory_path(error) /
				("duckemu-vfs-contract-box-" + std::to_string(::getpid())))
				.string();
	files.outside = (fs::temp_directory_path(error) /
				("duckemu-vfs-contract-outside-" + std::to_string(::getpid())))
				.string();
	if (error)
	{
		return false;
	}
	fs::remove_all(files.root, error);
	fs::remove_all(files.sandbox, error);
	fs::remove_all(files.outside, error);
	fs::create_directories(fs::path(files.root) / "system" / "etc", error);
	fs::create_directories(fs::path(files.root) / "proc" / "self", error);
	fs::create_directories(fs::path(files.sandbox) / "data", error);
	fs::create_directories(files.outside, error);
	if (error)
	{
		return false;
	}

	{
		std::ofstream seed(fs::path(files.root) / "system" / "etc" / "ro.txt",
			std::ios::binary);
		seed << "ro-data";
	}
	{
		std::ofstream pages(fs::path(files.root) / "system" / "etc" / "pages.bin", std::ios::binary);
		pages << std::string(kGuestPageSize, 'A') << std::string(kGuestPageSize, 'B') << "tail";
	}
	{
		std::ofstream escaped(fs::path(files.root) / "system" / "etc" / "mapped\nfile", std::ios::binary);
		escaped << "contents";
	}
	{
		// The snapshot deliberately differs from the synthesizer's output, so
		// a read proves which one answered.
		std::ofstream snapshot(fs::path(files.root) / "proc" / "self" / "status",
			std::ios::binary);
		snapshot << "Name:\t" << kProcessName << "\nSnapshot: yes\n";
	}
	{
		std::ofstream seed(fs::path(files.sandbox) / "data" / "preloaded.txt",
			std::ios::binary);
		seed << "sandbox-data";
	}
	{
		std::ofstream secret(fs::path(files.outside) / "secret.txt", std::ios::binary);
		secret << "outside-data";
	}
	fs::create_symlink("/system/etc", fs::path(files.root) / "system" / "alias", error);
	// A symlink that resolves outside the mounted root must be invisible.
	const fs::path escape = fs::path(files.root) / "system" / "escape.txt";
	fs::create_symlink((fs::path(files.outside) / "secret.txt").string(), escape, error);
	return !error;
}

void removeDirectories(const FixtureFiles &files)
{
	std::error_code ignored;
	fs::remove_all(files.root, ignored);
	fs::remove_all(files.sandbox, ignored);
	fs::remove_all(files.outside, ignored);
}

RuntimeConfig baseConfig(const FixtureFiles &files)
{
	RuntimeConfig config;
	config.pid = kPid;
	config.tid = kTid;
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64 };
	config.filesystem_roots = { files.root };
	config.filesystem_write_root = files.sandbox;
	config.device.uid = kAppUid;
	config.device.gid = kAppGid;
	config.device.process_name = kProcessName;
	config.device.kernel_release = kKernelRelease;
	return config;
}

void checkReadCases(VfsProbe &probe)
{
	const std::vector<ReadCase> cases = {
		{ "/system/etc/ro.txt", "ro-data" },
		{ "/system/alias/ro.txt", "ro-data" },
		{ "/data/preloaded.txt", "sandbox-data" },
		{ "/proc/self/status", kProcessName },
		{ "/proc/1000/status", kProcessName },
		{ "/proc/version", kKernelRelease },
	};
	for (const ReadCase &pending : cases)
	{
		int64_t fd = -1;
		const std::string content = probe.readWhole(pending.path, fd);
		std::printf("  read(%s) fd=%lld bytes=%zu\n", pending.path,
			static_cast<long long>(fd), content.size());
		CHECK(fd >= 3);
		CHECK(contains(content, pending.needle));
	}
}

void checkProcStartStack(VfsProbe &probe)
{
	int64_t fd = -1;
	const std::string stat = probe.readWhole("/proc/self/stat", fd);
	CHECK(fd >= 3);
	const size_t comm_end = stat.rfind(") ");
	CHECK(comm_end != stat.npos);
	if (comm_end == stat.npos)
	{
		return;
	}
	std::istringstream fields(stat.substr(comm_end + 2));
	char state = '\0';
	fields >> state;
	CHECK_EQ(state, 'R');
	uint64_t start_stack = 0;
	for (int field = 4; field <= 28; ++field)
	{
		fields >> start_stack;
	}
	CHECK(static_cast<bool>(fields));

	std::istringstream maps(probe.readWhole("/proc/self/maps", fd));
	CHECK(fd >= 3);
	std::string line;
	while (std::getline(maps, line) && !line.ends_with("[anon:stack]"))
	{
	}
	CHECK(line.ends_with("[anon:stack]"));
	std::istringstream stack(line);
	uint64_t base = 0;
	uint64_t end = 0;
	char dash = '\0';
	stack >> std::hex >> base >> dash >> end;
	CHECK(static_cast<bool>(stack));
	CHECK_EQ(dash, '-');
	CHECK(base <= start_stack && start_stack < end);
}

void checkSymlinkEscape(VfsProbe &probe)
{
	const int64_t fd = probe.openPath("/system/escape.txt", kO_RdOnly);
	std::printf("  open(/system/escape.txt) = %lld\n", static_cast<long long>(fd));
	CHECK(fd < 0);
}

void checkDevNodes(VfsProbe &probe)
{
	// /dev/null: swallows writes, reads EOF, root-owned char device 1:3.
	const int64_t null_fd = probe.openPath("/dev/null", kO_RdWr);
	CHECK(null_fd >= 3);
	if (null_fd >= 3)
	{
		CHECK_EQ(probe.writeFd(null_fd, "abcdefgh", 8), 8);
		CHECK_EQ(probe.readFd(null_fd, 8), 0);
		CHECK_EQ(probe.statFd(null_fd), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfchr);
		CHECK_EQ(probe.statU64(kStatRdevOffset), 0x103u);
		CHECK_EQ(probe.statU32(kStatUidOffset), 0u);
		CHECK_EQ(probe.statU32(kStatGidOffset), 0u);
		CHECK_EQ(probe.closeFd(null_fd), 0);
	}

	// /dev/zero: reads zeros; the read-only description refuses writes.
	const int64_t zero_fd = probe.openPath("/dev/zero", kO_RdOnly);
	CHECK(zero_fd >= 3);
	if (zero_fd >= 3)
	{
		const std::vector<uint8_t> poison(16, 0xa5);
		CHECK_RESULT(
			probe.instance.writeMemory(GuestVA{ probe.data }, poison.data(), poison.size()));
		CHECK_EQ(probe.readFd(zero_fd, 16), 16);
		std::array<uint8_t, 16> bytes{};
		readGuest(probe.instance, probe.data, bytes.data(), bytes.size());
		bool all_zero = true;
		for (uint8_t byte : bytes)
		{
			all_zero = all_zero && byte == 0;
		}
		CHECK(all_zero);
		CHECK(failed(callGuest(probe.instance, probe.functions.write,
			{ static_cast<uint64_t>(zero_fd), probe.data, 4 })));
		CHECK_EQ(probe.closeFd(zero_fd), 0);
	}

	// /dev/urandom: real bytes from the instance random source.
	const int64_t random_fd = probe.openPath("/dev/urandom", kO_RdOnly);
	CHECK(random_fd >= 3);
	if (random_fd >= 3)
	{
		CHECK_EQ(probe.readFd(random_fd, 16), 16);
		CHECK_EQ(probe.closeFd(random_fd), 0);
	}
}

void checkReadProtection(VfsProbe &probe)
{
	constexpr uint64_t page = kGuestPageSize;
	auto memory = probe.instance.mapMemory(2 * page, PermReadWrite, "read-destination");
	CHECK_RESULT(memory);
	if (!memory.ok()) return;
	const uint64_t start = memory.value().value();
	const uint64_t guard = start + page;
	const std::vector<uint8_t> poison(page, 0xa5);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ guard }, poison.data(), poison.size()));
	CHECK_EQ(probe.raw(svc::kSysMprotect, guard, page, PermRead), 0);

	// Negative positional offsets take precedence even over an invalid fd.
	for (const auto nr : { svc::kSysPread64, svc::kSysPwrite64 })
		CHECK_EQ(probe.raw(nr, UINT64_MAX, guard, 1, UINT64_MAX), -EINVAL);

	// Regular, static and generated files have a finite extent. A failed copy
	// must leave the offset unchanged. The inaccessible page is irrelevant at EOF.
	for (const char *path : { "/system/etc/pages.bin", "/dev/__properties__/property_info", "/proc/version" })
	{
		const auto fd = probe.openPath(path, kO_RdOnly);
		CHECK(fd >= 3);
		if (fd < 3) continue;
		CHECK_EQ(probe.raw(svc::kSysRead, fd, guard, 1), -EFAULT);
		CHECK_EQ(probe.raw(svc::kSysLseek, fd, 0, kSeekCur), 0);
		CHECK_EQ(probe.raw(svc::kSysPread64, fd, guard - 4, 8, 0), 4);
		CHECK_EQ(probe.raw(svc::kSysLseek, fd, 0, kSeekCur), 0);
		CHECK_EQ(probe.raw(svc::kSysRead, fd, guard - 4, 8), 4);
		CHECK_EQ(probe.raw(svc::kSysLseek, fd, 0, kSeekCur), 4);
		auto end = probe.raw(svc::kSysLseek, fd, 0, kSeekEnd);
		if (std::string_view(path) == "/proc/version")
		{
			// A seq_file has no SEEK_END. Drain it before checking EOF.
			CHECK_EQ(end, -EINVAL);
			CHECK(probe.raw(svc::kSysRead, fd, start, page) > 0);
			end = probe.raw(svc::kSysLseek, fd, 0, kSeekCur);
		}
		CHECK(end >= 8);
		CHECK_EQ(probe.raw(svc::kSysRead, fd, guard, 1), 0);
		CHECK_EQ(probe.raw(svc::kSysPread64, fd, guard, 1, end), 0);
		CHECK_EQ(probe.closeFd(fd), 0);
	}

	// The zero and random devices have st_size == 0 but still produce data.
	for (const char *path : { "/dev/zero", "/dev/urandom", "/dev/null" })
	{
		const auto fd = probe.openPath(path, kO_RdOnly);
		CHECK(fd >= 3);
		if (fd < 3) continue;
		const bool eof = std::string_view(path) == "/dev/null";
		CHECK_EQ(probe.raw(svc::kSysRead, fd, guard, 1), eof ? 0 : -EFAULT);
		CHECK_EQ(probe.raw(svc::kSysPread64, fd, guard, 1, 0), eof ? 0 : -EFAULT);
		CHECK_EQ(probe.raw(svc::kSysRead, fd, start, 2 * page), eof ? 0 : page);
		CHECK_EQ(probe.raw(svc::kSysLseek, fd, 0, kSeekCur), 0);
		CHECK_EQ(probe.raw(svc::kSysLseek, fd, 23, kSeekSet), 0);
		CHECK_EQ(probe.raw(svc::kSysLseek, fd, 0, 5), -EINVAL);
		CHECK_EQ(probe.closeFd(fd), 0);
	}
	const auto write_only = probe.openPath("/dev/zero", kO_WrOnly);
	CHECK(write_only >= 3);
	if (write_only >= 3)
	{
		CHECK_EQ(probe.raw(svc::kSysPread64, write_only, guard, 1, 0), -EBADF);
		CHECK_EQ(probe.raw(svc::kSysRead, write_only, guard, 0), -EBADF);
		CHECK_EQ(probe.closeFd(write_only), 0);
	}
	std::vector<uint8_t> untouched(page);
	CHECK(readGuest(probe.instance, guard, untouched.data(), untouched.size()));
	CHECK(untouched == poison);
	CHECK_EQ(probe.raw(svc::kSysMunmap, start, 2 * page), 0);
}

void checkProperties(VfsProbe &probe)
{
	// The property images are root-owned 0444, which bionic's trie reader
	// validates before it trusts the area.
	const int64_t fd = probe.openPath("/dev/__properties__/property_info", kO_RdOnly);
	CHECK(fd >= 3);
	if (fd >= 3)
	{
		CHECK_EQ(probe.statFd(fd), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfreg);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0777, 0444u);
		CHECK_EQ(probe.statU32(kStatUidOffset), 0u);
		CHECK_EQ(probe.statU32(kStatGidOffset), 0u);
		CHECK(probe.readFd(fd, 64) > 0);
		CHECK_EQ(probe.closeFd(fd), 0);
	}
}

void checkStatCases(VfsProbe &probe)
{
	const std::vector<StatCase> cases = {
		{ "/system/etc/ro.txt", kAppUid, kAppGid, kSIfreg },
		{ "/dev/null", 0, 0, kSIfchr },
		{ "/dev/__properties__/property_info", 0, 0, kSIfreg },
	};
	for (const StatCase &pending : cases)
	{
		CHECK_EQ(probe.statPath(pending.path), 0);
		const uint32_t uid = probe.statU32(kStatUidOffset);
		const uint32_t gid = probe.statU32(kStatGidOffset);
		const uint32_t type = probe.statU32(kStatModeOffset) & kSIfmt;
		std::printf("  stat(%s) uid=%u gid=%u type=0%o\n", pending.path, uid, gid, type);
		CHECK_EQ(uid, pending.uid);
		CHECK_EQ(gid, pending.gid);
		CHECK_EQ(type, pending.type);
	}
}

void checkInjectedTimestamps(VfsProbe &probe)
{
	// Pin the wall clock immediately before the stat: applyOwner consumes
	// exactly one clock read per result, so the stamps are the injected base.
	probe.instance.setWallTimeNs(kInjectedWallNs);
	CHECK_EQ(probe.statPath("/system/etc/ro.txt"), 0);
	const uint64_t seconds = kInjectedWallNs / 1000000000ULL;
	const uint64_t nanoseconds = kInjectedWallNs % 1000000000ULL;
	CHECK_EQ(probe.statU64(kStatAtimeSecondsOffset), seconds);
	CHECK_EQ(probe.statU64(kStatAtimeNanosecondsOffset), nanoseconds);
	CHECK_EQ(probe.statU64(kStatMtimeSecondsOffset), seconds);
	CHECK_EQ(probe.statU64(kStatMtimeNanosecondsOffset), nanoseconds);
	CHECK_EQ(probe.statU64(kStatCtimeSecondsOffset), seconds);
	CHECK_EQ(probe.statU64(kStatCtimeNanosecondsOffset), nanoseconds);
	probe.instance.useHostWallClock();
}

void checkStatfsCases(VfsProbe &probe)
{
	const std::vector<StatfsCase> cases = {
		{ "/data", kF2fsMagic, false },
		{ "/system/etc/ro.txt", kErofsMagic, true },
		{ "/proc", kProcMagic, false },
		{ "/dev/null", kTmpfsMagic, false },
	};
	for (const StatfsCase &pending : cases)
	{
		CHECK_EQ(probe.statfsPath(pending.path), 0);
		const uint64_t type = probe.statfsU64(kStatfsTypeOffset);
		const uint64_t flags = probe.statfsU64(kStatfsFlagsOffset);
		std::printf("  statfs(%s) type=0x%llx flags=0x%llx\n", pending.path,
			static_cast<unsigned long long>(type),
			static_cast<unsigned long long>(flags));
		CHECK_EQ(type, pending.type);
		CHECK_EQ((flags & kMountReadOnly) != 0, pending.read_only);
	}
}

void checkDupSharing(VfsProbe &probe)
{
	const int64_t fd = probe.openPath("/system/etc/ro.txt", kO_RdOnly);
	CHECK(fd >= 3);
	if (fd < 3)
	{
		return;
	}
	const int64_t copy = static_cast<int64_t>(
		callGuest(probe.instance, probe.functions.dup, { static_cast<uint64_t>(fd) }));
	CHECK(copy >= 3);
	if (copy >= 3)
	{
		CHECK_EQ(probe.readFd(fd, 4), 4);
		const std::string first = probe.dataString(4);
		// The shared offset means the copy continues at byte 4.
		CHECK_EQ(probe.readFd(copy, 3), 3);
		const std::string second = probe.dataString(3);
		CHECK(first == "ro-d");
		CHECK(second == "ata");
		// Rewinding through the copy rewinds the original too.
		CHECK_EQ(probe.lseekFd(copy, 0, kSeekSet), 0);
		CHECK_EQ(probe.readFd(fd, 4), 4);
		CHECK(probe.dataString(4) == first);
		CHECK_EQ(probe.closeFd(copy), 0);
	}
	CHECK_EQ(probe.closeFd(fd), 0);
}

void checkStdio(VfsProbe &probe)
{
	const int64_t copy = static_cast<int64_t>(
		callGuest(probe.instance, probe.functions.dup, { 1 }));
	std::printf("  dup(1) = %lld\n", static_cast<long long>(copy));
	CHECK(copy >= 3);
	if (copy < 3)
	{
		return;
	}
	const int64_t flags = probe.fcntlFd(copy, kF_GetFl);
	CHECK_EQ(static_cast<uint64_t>(flags) & kAccessModeMask, kO_WrOnly);
	// The copy writes to the host's stdout, not into the guest.
	CHECK_EQ(probe.writeFd(copy, "c", 1), 1);
	CHECK_EQ(probe.closeFd(copy), 0);
}

void checkEventObjects(VfsProbe &probe)
{
	// eventfd: a written counter is readable and poll-ready, then drains.
	const int64_t event_fd =
		static_cast<int64_t>(callGuest(probe.instance, probe.functions.eventfd, { 0, 0 }));
	CHECK(event_fd >= 3);
	if (event_fd >= 3)
	{
		uint64_t one = 1;
		CHECK_EQ(probe.writeFd(event_fd, &one, sizeof(one)), 8);
		PollFd poll = { static_cast<int32_t>(event_fd), kPollIn, 0 };
		CHECK_RESULT(
			probe.instance.writeMemory(GuestVA{ probe.pair }, &poll, sizeof(poll)));
		CHECK_EQ(callGuest(probe.instance, probe.functions.poll, { probe.pair, 1, 0 }), 1);
		CHECK_RESULT(
			probe.instance.readMemory(GuestVA{ probe.pair }, &poll, sizeof(poll)));
		CHECK_EQ(poll.revents & kPollIn, kPollIn);
		uint64_t counter = 0;
		CHECK_EQ(probe.readFd(event_fd, 8), 8);
		CHECK_RESULT(
			probe.instance.readMemory(GuestVA{ probe.data }, &counter, sizeof(counter)));
		CHECK_EQ(counter, 1u);
		CHECK_EQ(probe.closeFd(event_fd), 0);
	}

	// pipe2: bytes written to the write end are readable from the read end.
	CHECK_EQ(callGuest(probe.instance, probe.functions.pipe2, { probe.pair, 0 }), 0);
	uint32_t read_end = 0;
	uint32_t write_end = 0;
	CHECK_RESULT(
		probe.instance.readMemory(GuestVA{ probe.pair }, &read_end, sizeof(read_end)));
	CHECK_RESULT(
		probe.instance.readMemory(GuestVA{ probe.pair + 4 }, &write_end, sizeof(write_end)));
	std::printf("  pipe2 -> read=%u write=%u\n", read_end, write_end);
	CHECK(read_end >= 3);
	CHECK(write_end >= 3);
	if (read_end >= 3 && write_end >= 3)
	{
		CHECK_EQ(probe.writeFd(static_cast<int64_t>(write_end), "pipe", 4), 4);
		PollFd poll = { static_cast<int32_t>(read_end), kPollIn, 0 };
		CHECK_RESULT(
			probe.instance.writeMemory(GuestVA{ probe.pair }, &poll, sizeof(poll)));
		CHECK_EQ(callGuest(probe.instance, probe.functions.poll, { probe.pair, 1, 0 }), 1);
		CHECK_EQ(probe.readFd(read_end, 4), 4);
		CHECK(probe.dataString(4) == "pipe");
		CHECK_EQ(probe.closeFd(read_end), 0);
		CHECK_EQ(probe.closeFd(write_end), 0);
	}
	// A closed pipe end answers EBADF, like the kernel.
	CHECK(failed(probe.readFd(read_end, 4)));
	CHECK_EQ(probe.guestErrno(), kEbadf);
}

void checkVectorIoAndUmask(VfsProbe &probe)
{
	CHECK_EQ(callGuest(probe.instance, probe.functions.pipe2, { probe.pair, 0 }), 0);
	uint32_t fds[2] = {};
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ probe.pair }, fds, sizeof(fds)));
	const uint64_t vectors[4] = { probe.data, 2, probe.data + 2, 2 };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, "pipe", 4));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, vectors, sizeof(vectors)));
	CHECK_EQ(callGuest(probe.instance, probe.functions.writev,
		{ fds[1], probe.pair, 2 }), 4);
	CHECK_EQ(probe.readFd(fds[0], 4), 4);
	CHECK(probe.dataString(4) == "pipe");
	CHECK_EQ(probe.closeFd(fds[0]), 0);
	CHECK_EQ(probe.closeFd(fds[1]), 0);

	CHECK_EQ(callGuest(probe.instance, probe.functions.umask, { 077 }), 022);
	const int64_t fd = probe.openPath("/data/masked.txt", kO_RdWr | kO_Creat, 0666);
	CHECK(fd >= 3);
	if (fd >= 3)
	{
		CHECK_EQ(probe.closeFd(fd), 0);
	}
	CHECK_EQ(probe.statPath("/data/masked.txt"), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777, 0600);
	CHECK_EQ(callGuest(probe.instance, probe.functions.umask, { 022 }), 077);
}

void checkProcessNaming(VfsProbe &probe)
{
	constexpr uint64_t kPrSetName = 15;
	constexpr uint64_t kPrGetName = 16;
	auto named = probe.instance.mapMemory(4096, PermReadWrite, "vma-name-test");
	CHECK_RESULT(named);
	if (!named.ok())
	{
		return;
	}
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, "fixture-vma", sizeof("fixture-vma")));
	CHECK_EQ(callGuest(probe.instance, probe.functions.prctl,
		{ kPrSetVma, 0, named.value().value(), 4096, probe.data }), 0);
	int64_t fd = -1;
	CHECK(contains(probe.readWhole("/proc/self/maps", fd), "fixture-vma"));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, "fixture-vma", sizeof("fixture-vma")));
	CHECK_EQ(callGuest(probe.instance, probe.functions.prctl, { kPrSetName, probe.data }), 0);
	CHECK_EQ(callGuest(probe.instance, probe.functions.prctl, { kPrGetName, probe.data }), 0);
	char name[16] = {};
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ probe.data }, name, sizeof(name)));
	CHECK(std::string(name) == "fixture-vma");

	// A raw SVC preserves the high register bits that a libc int argument can drop.
	constexpr uint64_t high = 1ULL << 32;
	CHECK_EQ(probe.raw(svc::kSysPrctl, high | kPrGetName, probe.writePath("sentinel")), 0);
	char readback[16] = {};
	readGuest(probe.instance, probe.path, readback, sizeof(readback));
	CHECK(std::memcmp(readback, name, sizeof(name)) == 0);
	CHECK_EQ(probe.raw(svc::kSysPrctl, high | kPrSetName, probe.writePath("raw-thread")), 0);
	CHECK_EQ(probe.raw(svc::kSysPrctl, kPrGetName, probe.data), 0);
	CHECK(probe.dataString(10) == "raw-thread");

	const uint64_t address = named.value().value();
	CHECK_EQ(probe.raw(svc::kSysPrctl, high | kPrSetVma, 0, address, 4096,
		probe.writePath("raw-vma")), 0);
	CHECK(contains(probe.readWhole("/proc/self/maps", fd), "raw-vma"));
	for (const uint64_t operation : { uint64_t{ 1 }, high })
	{
		CHECK_EQ(probe.raw(svc::kSysPrctl, kPrSetVma, operation, address, 4096,
			probe.writePath("rejected-vma")), -kEinval);
		CHECK(contains(probe.readWhole("/proc/self/maps", fd), "raw-vma"));
	}
	const auto setName = [&](uint64_t start, uint64_t length, uint64_t ptr) {
		return probe.raw(svc::kSysPrctl, kPrSetVma, 0, start, length, ptr);
	};
	CHECK_EQ(setName(address, 0, probe.writePath("zero-length")), 0);
	CHECK_EQ(setName(address + 1, 0, 0), -EINVAL);
	CHECK_EQ(setName(address, UINT64_MAX, 0), -EINVAL);
	CHECK_EQ(setName(address, 1, 1), -EFAULT);
	CHECK_EQ(setName(kGuestPageSize, 1, 0), -ENOMEM);
	CHECK(contains(probe.readWhole("/proc/self/maps", fd), "raw-vma"));
	CHECK_EQ(setName(address, 1, probe.writePath("ok /~")), 0);
	for (const char *invalid : {"[", "]", "\\", "$", "\x60", "\n", "\x7f", "\x80"})
	{
		CHECK_EQ(setName(address, 1, probe.writePath(invalid)), -EINVAL);
	}
	CHECK(contains(probe.readWhole("/proc/self/maps", fd), "[anon:ok /~]"));
	const std::string longest(79, 'v');
	CHECK_EQ(setName(address, 1, probe.writePath(longest)), 0);
	CHECK_EQ(setName(address, 1, probe.writePath(longest + "v")), -EINVAL);
	CHECK(contains(probe.readWhole("/proc/self/maps", fd), "[anon:" + longest + "]"));
	CHECK_EQ(setName(address, 1, probe.writePath("")), 0);
	CHECK(contains(probe.readWhole("/proc/self/maps", fd), "[anon:]"));
	CHECK_EQ(setName(address, kGuestPageSize, 0), 0);
	CHECK(!contains(probe.readWhole("/proc/self/maps", fd), "[anon:]"));
}

void checkSyscallOutputs(VfsProbe &probe)
{
	constexpr uint64_t page = kGuestPageSize;
	auto memory = probe.instance.mapMemory(2 * page, PermReadWrite, "syscall-output");
	CHECK_RESULT(memory);
	if (!memory.ok()) return;
	const auto start = memory.value().value(), guard = start + page;
	const std::array<uint64_t, 2> poison{ UINT64_MAX, UINT64_MAX };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ guard }, poison.data(), sizeof(poison)));
	CHECK_EQ(probe.raw(svc::kSysMprotect, guard, page, PermRead), 0);
	auto word = [&](uint64_t address) {
		uint64_t value = 0;
		readGuest(probe.instance, address, &value, sizeof(value));
		return value;
	};

	// This is the SVC result. The libc wrapper returns its input pointer.
	CHECK_EQ(probe.raw(svc::kSysGetcwd, 0, 0), -ERANGE);
	CHECK_EQ(probe.raw(svc::kSysGetcwd, guard, 1), -ERANGE);
	CHECK_EQ(probe.raw(svc::kSysGetcwd, 0, 2), -EFAULT);
	CHECK_EQ(probe.raw(svc::kSysGetcwd, guard, 2), -EFAULT);
	CHECK_EQ(probe.raw(svc::kSysGetcwd, guard - 1, 2), -EFAULT);
	CHECK_EQ(probe.raw(svc::kSysGetcwd, taggedAlias(guard - 2, 1), 2), 2);
	char cwd[2]{};
	readGuest(probe.instance, guard - 2, cwd, sizeof(cwd));
	CHECK(std::memcmp(cwd, "/", sizeof(cwd)) == 0);

	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ start + 16 }, poison.data(), sizeof(poison)));
	probe.instance.setWallTimeNs(kInjectedWallNs);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, start, taggedAlias(start + 16, 2)), 0);
	CHECK_EQ(word(start), kInjectedWallNs / 1000000000);
	CHECK_EQ(word(start + 8), kInjectedWallNs % 1000000000 / 1000);
	CHECK_EQ(word(start + 16), 0u);
	CHECK_EQ(word(start + 24), UINT64_MAX);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, 0, 0), 0);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, 0, guard - 8), 0);
	CHECK_EQ(word(guard - 8), 0u);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, 0, guard), -EFAULT);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, 0, guard - 4), -EFAULT);
	// Linux stores tv_sec and tv_usec separately and stops before tz on fault.
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ start }, poison.data(), sizeof(poison)));
	probe.instance.setWallTimeNs(kInjectedWallNs);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, guard - 8, start), -EFAULT);
	CHECK_EQ(word(guard - 8), kInjectedWallNs / 1000000000);
	CHECK_EQ(word(start), UINT64_MAX);
	probe.instance.setWallTimeNs(kInjectedWallNs);
	CHECK_EQ(probe.raw(svc::kSysGettimeofday, start, guard), -EFAULT);
	CHECK_EQ(word(start + 8), kInjectedWallNs % 1000000000 / 1000);
	probe.instance.useHostWallClock();
	CHECK_EQ(word(guard), UINT64_MAX);
	CHECK_EQ(word(guard + 8), UINT64_MAX);
	CHECK_EQ(probe.raw(svc::kSysMunmap, start, 2 * page), 0);
}

void checkLazyFree(VfsProbe &probe)
{
	constexpr uint64_t page = kGuestPageSize, private_anon = 0x22, shared_anon = 0x21;
	constexpr uint64_t lazy = 8, fixed = 0x10;
	const auto mapped = probe.raw(svc::kSysMmap, 0, 4 * page, PermReadWrite, private_anon, UINT64_MAX);
	CHECK(mapped > 0);
	if (mapped <= 0) return;
	const auto base = static_cast<uint64_t>(mapped);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base }, "A", 1));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base + page }, "B", 1));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base + 2 * page }, "C", 1));
	CHECK_EQ(probe.raw(svc::kSysMprotect, base + page, page, PermNone), 0);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, 0, lazy), 0);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base + 1, 0, lazy), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, UINT64_MAX, lazy), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMadvise, taggedAlias(base, 1), page + 1, (1ULL << 32) | lazy), 0);
	// Reclaim time is unspecified. A new write must cancel lazy free, and
	// the untouched page immediately after the rounded range stays intact.
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base }, "D", 1));
	char value = 0;
	readGuest(probe.instance, base, &value, 1);
	CHECK_EQ(value, 'D');
	readGuest(probe.instance, base + 2 * page, &value, 1);
	CHECK_EQ(value, 'C');
	CHECK_EQ(probe.raw(svc::kSysMunmap, base + page, page), 0);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, 3 * page, lazy), -ENOMEM);
	// For immediate discard the effect on both sides of a hole is observable.
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base }, "E", 1));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base + 2 * page }, "F", 1));
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, 3 * page, 4), -ENOMEM);
	for (const auto address : { base, base + 2 * page })
	{
		readGuest(probe.instance, address, &value, 1);
		CHECK_EQ(value, 0);
	}
	const auto shared = base + 3 * page;
	CHECK_EQ(probe.raw(svc::kSysMmap, shared, page, PermReadWrite, shared_anon | fixed, UINT64_MAX),
		static_cast<int64_t>(shared));
	CHECK_EQ(probe.raw(svc::kSysMadvise, shared, page, lazy), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, 4 * page, lazy), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, 4 * page), 0);
}

void checkMincore(VfsProbe &probe)
{
	constexpr uint64_t page = kGuestPageSize, private_anon = 0x22;
	const int64_t mapped = probe.raw(svc::kSysMmap, 0, 2 * page, PermReadWrite, private_anon, UINT64_MAX);
	CHECK(mapped > 0);
	if (mapped <= 0) return;
	const auto start = static_cast<uint64_t>(mapped);
	const auto second = start + page;
	// Dirty both pages before splitting the mapping. Querying residency needs
	// no read access to the source, but must respect the vector's protection.
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ start }, "A", 1));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ second }, "B", 1));
	CHECK_EQ(probe.raw(svc::kSysMprotect, second, page, PermNone), 0);
	CHECK_EQ(probe.raw(svc::kSysMincore, start, 0, second), 0);
	CHECK_EQ(probe.raw(svc::kSysMincore, start + 1, page, probe.data), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMincore, start, page, second), -EFAULT);
	CHECK_EQ(probe.raw(svc::kSysMincore, start, UINT64_MAX, probe.data), -ENOMEM);
	CHECK_EQ(probe.raw(svc::kSysMincore, start, 2 * page, second - 1), -EFAULT);
	CHECK_EQ(probe.raw(svc::kSysMincore, start, page, UINT64_MAX), -EFAULT);

	constexpr uint8_t sentinel = 0x5a;
	std::array<uint8_t, 3> vec{ sentinel, sentinel, sentinel };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, vec.data(), vec.size()));
	CHECK_EQ(probe.raw(svc::kSysMincore, start, page, probe.data), 0);
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ probe.data }, vec.data(), vec.size()));
	CHECK_EQ(vec[0] & 1, 1);
	CHECK_EQ(vec[1], sentinel);
	CHECK_EQ(probe.raw(svc::kSysMincore, start, page + 1, probe.data), 0);
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ probe.data }, vec.data(), vec.size()));
	CHECK_EQ(vec[1] & 1, 1);
	CHECK_EQ(vec[2], sentinel);

	// Discard one dirty page, then query the same range with tagged pointers.
	CHECK_EQ(probe.raw(svc::kSysMadvise, start, page, 4), 0);
	CHECK_EQ(probe.raw(svc::kSysMincore, taggedAlias(start, 1), 2 * page, taggedAlias(probe.data, 2)), 0);
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ probe.data }, vec.data(), vec.size()));
	CHECK_EQ(vec[0] & 1, 0);
	CHECK_EQ(vec[1] & 1, 1);
	CHECK_EQ(probe.raw(svc::kSysMunmap, second, page), 0);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, &sentinel, 1));
	CHECK_EQ(probe.raw(svc::kSysMincore, start, page + 1, probe.data), -ENOMEM);
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ probe.data }, vec.data(), 1));
	CHECK_EQ(vec[0], 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, start, page), 0);

	// One byte beyond the kernel's per-batch limit. Keep the vector in the
	// first two pages of the same mapping and dirty the final source page.
	constexpr auto span = (page + 1) * page;
	const int64_t large = probe.raw(svc::kSysMmap, 0, span, PermReadWrite, private_anon, UINT64_MAX);
	CHECK(large > 0);
	if (large <= 0) return;
	const auto base = static_cast<uint64_t>(large);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base + span - page }, "Z", 1));
	CHECK_EQ(probe.raw(svc::kSysMincore, base, span, base), 0);
	CHECK_RESULT(probe.instance.readMemory(GuestVA{ base + page }, vec.data(), 1));
	CHECK_EQ(vec[0] & 1, 1);
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, span), 0);
}

void checkRemapNames(VfsProbe &probe)
{
	constexpr uint64_t page = kGuestPageSize, private_anon = 0x22, may_move = 1;
	const int64_t mapped = probe.raw(svc::kSysMmap, 0, 3 * page, PermReadWrite, private_anon, UINT64_MAX);
	CHECK(mapped > 0);
	if (mapped <= 0) return;
	const auto start = static_cast<uint64_t>(mapped);
	CHECK_EQ(probe.raw(svc::kSysMunmap, start + page, page), 0);
	// The hole reports ENOMEM but the kernel still names both mapped pieces.
	CHECK_EQ(probe.raw(svc::kSysPrctl, kPrSetVma, 0, start, 2 * page + 1,
		probe.writePath("module:guest")), -ENOMEM);
	int64_t fd = -1;
	const std::string maps = probe.readWhole("/proc/self/maps", fd);
	constexpr std::string_view label = "[anon:module:guest]";
	CHECK(maps.find(label) != maps.npos && maps.find(label) != maps.rfind(label));

	// Extend in place, then force a move by keeping the last page occupied.
	CHECK_EQ(probe.raw(svc::kSysMremap, start, page, 2 * page, 0), mapped);
	const int64_t moved = probe.raw(svc::kSysMremap, start, 2 * page, 3 * page, may_move);
	CHECK(moved > 0 && moved != mapped);
	CHECK_EQ(probe.raw(svc::kSysMunmap, start + 2 * page, page), 0);
	if (moved > 0)
	{
		CHECK(contains(probe.readWhole("/proc/self/maps", fd), label));
		CHECK_EQ(probe.raw(svc::kSysMunmap, moved, 3 * page), 0);
	}
}

void checkAccessModes(VfsProbe &probe, const FixtureFiles &files)
{
	const auto check = [&probe](const std::string &host_path, const char *guest_path) {
		std::error_code error;
		fs::permissions(host_path, fs::perms::owner_exec, fs::perm_options::remove, error);
		CHECK(!error);
		probe.writePath(guest_path);
		CHECK(failed(callGuest(probe.instance, probe.functions.access, { probe.path, 1 })));
		CHECK_EQ(probe.guestErrno(), kEacces);
		fs::permissions(host_path, fs::perms::owner_exec, fs::perm_options::add, error);
		CHECK(!error);
		CHECK_EQ(callGuest(probe.instance, probe.functions.access, { probe.path, 1 }), 0);
		fs::permissions(host_path, fs::perms::owner_exec, fs::perm_options::remove, error);
		CHECK(!error);
	};
	check(fs::path(files.root) / "system" / "etc" / "ro.txt", "/system/etc/ro.txt");
	check(fs::path(files.sandbox) / "data" / "preloaded.txt", "/data/preloaded.txt");
}

void checkMapRow(VfsProbe &probe, uint64_t address, uint64_t size, std::string_view access,
	uint64_t offset, uint64_t device, uint64_t inode, std::string_view path)
{
	const auto fd = probe.openPath("/proc/self/maps", kO_RdOnly);
	CHECK(fd >= 0);
	if (fd < 0) return;
	std::string text;
	for (;;)
	{
		const auto count = probe.readFd(fd, kReadBufferSize);
		CHECK(count >= 0);
		if (count <= 0) break;
		text += probe.dataString(static_cast<uint64_t>(count));
	}
	CHECK_EQ(probe.closeFd(fd), 0);
	std::istringstream maps(text);
	std::string line;
	while (std::getline(maps, line))
	{
		std::istringstream row(line);
		uint64_t start, end, pos, node;
		char dash, colon;
		unsigned device_major, device_minor;
		std::string perms;
		if (!(row >> std::hex >> start) || start != address) continue;
		row >> dash >> end >> perms >> pos >> device_major >> colon >> device_minor >> std::dec >> node;
		CHECK(static_cast<bool>(row));
		if (!row) return;
		CHECK_EQ(dash, '-');
		CHECK_EQ(end, address + size);
		CHECK(perms == access);
		CHECK_EQ(pos, offset);
		CHECK_EQ(colon, ':');
		CHECK_EQ(makedev(device_major, device_minor), device);
		CHECK_EQ(node, inode);
		std::string name;
		std::getline(row >> std::ws, name);
		CHECK(name == path);
		return;
	}
	CHECK(false);
}

void checkSharedFileWrites(VfsProbe &probe, GuestVA store, const FixtureFiles &files)
{
	constexpr uint64_t page = kGuestPageSize, shared = 1, priv = 2, sync = 4;
	constexpr uint64_t pos = 11;
	constexpr const char *name = "/data/shared-mapped";
	const auto fd = probe.openPath(name, kO_RdWr | kO_Creat | kO_Trunc, 0600);
	CHECK(fd >= 0);
	if (fd < 0) return;
	CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, 2 * page), 0);
	CHECK_EQ(probe.pwriteFd(fd, "A", 1, pos), 1);
	CHECK_EQ(probe.pwriteFd(fd, "B", 1, page + pos), 1);
	const auto reader = probe.openPath(name, kO_RdOnly);
	CHECK(reader >= 0);
	if (reader < 0) return;
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, page, PermReadWrite, shared, reader, page), -kEacces);
	const auto base = probe.raw(svc::kSysMmap, 0, 2 * page, PermReadWrite, shared, fd, 0);
	const auto alias = probe.raw(svc::kSysMmap, 0, page, PermRead, shared, reader, page);
	const auto copy = probe.raw(svc::kSysMmap, 0, page, PermReadWrite, priv, reader, page);
	CHECK(base > 0 && alias > 0 && copy > 0);
	if (base <= 0 || alias <= 0 || copy <= 0) return;
	const auto target = base + page;
	const auto byteAt = [&](uint64_t at) {
		uint8_t value = 0;
		CHECK_RESULT(probe.instance.readMemory(GuestVA{ at }, &value, 1));
		return value;
	};
	const auto writeThrough = [&](uint64_t address, uint8_t value) {
		CHECK_EQ(callGuest(probe.instance, store, {address + pos, alias + pos,
			static_cast<uint64_t>(reader), page + pos, value}), 0);
		CHECK_EQ(byteAt(base + pos), 'A');
		CHECK_EQ(probe.statFd(reader), 0);
		CHECK_EQ(probe.statU64(kStatSizeOffset), 2 * page);
	};
	CHECK_EQ(byteAt(alias + pos), 'B');
	writeThrough(target, 'C');

	const auto checkFlags = [&](int64_t file, uint64_t flags) {
		CHECK_EQ(probe.fcntlFd(file, kF_GetFl) & (kAccessModeMask | kO_Append), flags);
	};
	// A mapping's writes are positional even if O_APPEND was set at open.
	const auto append = probe.openPath(name, kO_RdWr | kO_Append);
	CHECK(append >= 0);
	if (append < 0) return;
	checkFlags(append, kO_RdWr | kO_Append);
	const auto other = probe.raw(svc::kSysMmap, 0, page, PermReadWrite, shared, append, page);
	CHECK(other > 0);
	if (other > 0)
	{
		writeThrough(other, 'D');
		checkFlags(append, kO_RdWr | kO_Append);
		CHECK_EQ(probe.raw(svc::kSysMunmap, other, page), 0);
	}
	CHECK_EQ(probe.closeFd(append), 0);

	// Toggle the shared description via dup after mmap. Reuse the same guest
	// store instruction with a hot translation and no intervening remapping.
	const auto duplicate = probe.raw(svc::kSysDup, fd);
	CHECK(duplicate >= 0);
	if (duplicate < 0) return;
	CHECK_EQ(probe.raw(svc::kSysFcntl, duplicate, F_SETFL, kO_Append), 0);
	checkFlags(fd, kO_RdWr | kO_Append);
	for (const uint8_t value : {'E', 'F', 'G'}) writeThrough(target, value);
	checkFlags(fd, kO_RdWr | kO_Append);
	checkFlags(reader, kO_RdOnly);
	CHECK_EQ(probe.raw(svc::kSysFcntl, duplicate, F_SETFL, 0), 0);
	checkFlags(fd, kO_RdWr);
	CHECK_EQ(probe.closeFd(duplicate), 0);
	writeThrough(target, 'M');
	CHECK_EQ(byteAt(copy + pos), 'M');

	// The final partial page retains bytes outside the inode until a
	// synchronous writeback of that page or a truncation discards them.
	CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, page + 64), 0);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ target + 64 }, "XY", 2));
	CHECK_EQ(probe.preadFd(reader, page + 64, 1), 0);
	const auto later = probe.raw(svc::kSysMmap, 0, page, PermRead, shared, reader, page);
	CHECK(later > 0);
	if (later > 0)
	{
		CHECK_EQ(byteAt(later + 64), 'X');
		CHECK_EQ(probe.raw(svc::kSysMunmap, later, page), 0);
	}
	CHECK_EQ(probe.raw(svc::kSysMadvise, alias, page, 4), 0);
	CHECK_EQ(byteAt(alias + 65), 'Y');
	// Releasing the writer leaves the reader and clean private copy as
	// page-cache aliases. The growing fd supplies the write authority.
	constexpr uint64_t fixed = 16;
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, 2 * page), 0);
	CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, page + 65), 0);
	CHECK_EQ(probe.raw(svc::kSysMmap, base, 2 * page, PermReadWrite, shared | fixed, fd, 0), base);
	CHECK_EQ(byteAt(target + 64), 'X');
	CHECK_EQ(byteAt(target + 65), 'Y');
	CHECK_EQ(probe.preadFd(reader, page + 64, 1), 1);
	CHECK_EQ(byteAt(probe.data), 'X');
	CHECK_EQ(probe.raw(svc::kSysMsync, base, page, sync), 0);
	CHECK_EQ(byteAt(alias + 65), 'Y');
	CHECK_EQ(probe.raw(svc::kSysMsync, alias, page, sync), 0);
	CHECK_EQ(byteAt(target + 65), 0);
	CHECK_EQ(byteAt(copy + 65), 0);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ target + 68 }, "H", 1));
	CHECK_EQ(probe.pwriteFd(fd, "I", 1, page + 69), 1);
	CHECK_EQ(probe.preadFd(reader, page + 68, 2), 2);
	CHECK_EQ(byteAt(probe.data), 'H');
	CHECK_EQ(byteAt(probe.data + 1), 'I');
	CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, 2 * page), 0);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ copy + pos }, "P", 1));
	CHECK_EQ(probe.raw(svc::kSysMprotect, target, page, PermRead), 0);
	CHECK(!probe.instance.writeMemory(GuestVA{ target + pos }, "!", 1).ok());
	CHECK_EQ(byteAt(alias + pos), 'M');
	CHECK_EQ(probe.raw(svc::kSysMprotect, alias, page, PermReadWrite), -kEacces);
	CHECK_EQ(probe.statFd(fd), 0);
	checkMapRow(probe, target, page, "r--s", page, probe.statU64(0), probe.statU64(8), name);

	// Preserve the inode and the original permission ceiling across VMA
	// splitting, unlink and descriptor reuse. Keep an independent host
	// reader to verify write-back even after the guest removes the name.
	std::ifstream original(fs::path(files.sandbox) / "data" / "shared-mapped", std::ios::binary);
	CHECK(original.is_open());
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, kAtFdcwd, probe.writePath(name), 0), 0);
	CHECK_EQ(probe.closeFd(fd), 0);
	const auto replacement = probe.openPath(name, kO_RdWr | kO_Creat | kO_Excl, 0600);
	CHECK_EQ(replacement, fd);
	if (replacement < 0) return;
	CHECK_EQ(probe.pwriteFd(replacement, "Z", 1, page + pos), 1);
	CHECK_EQ(probe.raw(svc::kSysMprotect, target, page, PermReadWrite), 0);
	writeThrough(target, 'N');
	CHECK_EQ(byteAt(copy + pos), 'P');
	CHECK_EQ(probe.raw(svc::kSysMsync, target + 1, page, sync), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMsync, target, page, sync | 1), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMsync, base, 2 * page, sync), 0);
	original.seekg(page + pos);
	CHECK_EQ(original.get(), 'N');
	CHECK_EQ(probe.preadFd(replacement, page + pos, 1), 1);
	CHECK_EQ(byteAt(probe.data), 'Z');

	// Kernel copy-out through a guest pointer must update the same aliases.
	CHECK_EQ(probe.raw(svc::kSysPread64, replacement, target + pos, 1, page + pos), 1);
	CHECK_EQ(byteAt(alias + pos), 'Z');
	CHECK_EQ(byteAt(copy + pos), 'P');
	CHECK_EQ(probe.raw(svc::kSysMadvise, copy, page, 4), 0); // MADV_DONTNEED
	CHECK_EQ(byteAt(copy + pos), 'Z');
	writeThrough(target, 'T');
	CHECK_EQ(probe.raw(svc::kSysMunmap, copy, page), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, alias, page), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, 2 * page), 0);
	// The only remaining alias of the replacement is a private page.
	// Its unmodified bytes follow the file, but private writes stay local.
	const auto priv_only = probe.raw(svc::kSysMmap, 0, page, PermReadWrite, priv, replacement, page);
	const auto writer = probe.raw(svc::kSysMmap, 0, page, PermReadWrite, shared, replacement, page);
	CHECK(priv_only > 0 && writer > 0);
	if (priv_only > 0 && writer > 0)
	{
		CHECK_RESULT(probe.instance.writeMemory(GuestVA{ static_cast<uint64_t>(writer) + 64 }, "R", 1));
		CHECK_EQ(probe.raw(svc::kSysMunmap, writer, page), 0);
		CHECK_EQ(probe.raw(svc::kSysFtruncate, replacement, page + 65), 0);
		CHECK_EQ(probe.preadFd(replacement, page + 64, 1), 1);
		CHECK_EQ(byteAt(probe.data), 'R');
		CHECK_RESULT(probe.instance.writeMemory(GuestVA{ static_cast<uint64_t>(priv_only) + 65 }, "S", 1));
		CHECK_EQ(probe.raw(svc::kSysFtruncate, replacement, page + 66), 0);
		CHECK_EQ(probe.preadFd(replacement, page + 65, 1), 1);
		CHECK_EQ(byteAt(probe.data), 0);
		CHECK_EQ(byteAt(priv_only + 65), 'S');
		CHECK_EQ(probe.raw(svc::kSysMunmap, priv_only, page), 0);
	}
	CHECK_EQ(probe.preadFd(reader, page + pos, 1), 1);
	CHECK_EQ(byteAt(probe.data), 'T');
	CHECK_EQ(probe.preadFd(replacement, page + pos, 1), 1);
	CHECK_EQ(byteAt(probe.data), 'Z');
	CHECK_EQ(probe.closeFd(reader), 0);
	CHECK_EQ(probe.closeFd(replacement), 0);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, kAtFdcwd, probe.writePath(name), 0), 0);
}

void checkMprotectPrefix(VfsProbe &probe, GuestVA access)
{
	constexpr uint64_t page = kGuestPageSize, private_anon = 0x22, shared_fixed = 0x11;
	// Leave a page outside the request, split its prefix, and put a hole
	// and a read-only shared file in both orders before the untouched tail.
	for (bool hole_first : {false, true})
	{
		const auto fd = probe.openPath("/system/etc/pages.bin", kO_RdOnly);
		CHECK(fd >= 0);
		if (fd < 0) return;
		const auto mapped = probe.raw(svc::kSysMmap, 0, 6 * page, PermRead, private_anon, UINT64_MAX);
		CHECK(mapped > 0);
		if (mapped <= 0) {
			CHECK_EQ(probe.closeFd(fd), 0);
			return;
		}
		const uint64_t base = mapped, start = base + page, tail = base + 5 * page;
		const uint64_t hole = base + (hole_first ? 3 : 4) * page;
		const uint64_t file = base + (hole_first ? 4 : 3) * page;
		CHECK_EQ(probe.raw(svc::kSysMprotect, start + page, page, PermNone), 0);
		CHECK_EQ(probe.raw(svc::kSysMmap, file, page, PermRead, shared_fixed, fd), static_cast<int64_t>(file));
		CHECK_EQ(probe.closeFd(fd), 0);
		CHECK_EQ(probe.raw(svc::kSysMunmap, hole, page), 0);

		// Only GROWSDOWN considers a later mapping across a leading gap.
		CHECK_EQ(probe.raw(svc::kSysMprotect, hole, page, 0x01000001), -ENOMEM);
		CHECK_EQ(probe.raw(svc::kSysMprotect, hole, page + 1, 0x01000001), -kEinval);
		CHECK_EQ(probe.raw(svc::kSysMprotect, hole, page + 1, 0x02000001), -ENOMEM);
		CHECK_EQ(probe.raw(svc::kSysMprotect, start, 4 * page + 1, (1ULL << 32) | PermReadWrite), -kEinval);
		CHECK_EQ(probe.instance.permissionsAt(GuestVA{ start }), PermRead);
		CHECK_EQ(probe.instance.permissionsAt(GuestVA{ start + page }), PermNone);

		const int error = hole_first ? ENOMEM : kEacces;
		CHECK_EQ(probe.raw(svc::kSysMprotect, start, 4 * page + 1, PermReadWrite), -error);
		const auto checkStore = [&](uint64_t at, bool writable) {
			CHECK_EQ(probe.instance.permissionsAt(GuestVA{ at }), writable ? PermReadWrite : PermRead);
			CHECK_EQ(callGuest(probe.instance, access, { at, true, writable ? 0u : 11u, at }), 0u);
		};
		checkStore(base, false);
		checkStore(start, true);
		checkStore(start + page, true);
		checkStore(file, false);
		checkStore(tail, false);
		checkMapRow(probe, start, page, "rw-p", 0, 0, 0, "[anon:guest-mmap]");
		checkMapRow(probe, tail, page, "r--p", 0, 0, 0, "[anon:guest-mmap]");

		// Dropping access can cross the file, but still stops at the hole.
		CHECK_EQ(probe.raw(svc::kSysMprotect, start, 4 * page + 1, PermNone), -ENOMEM);
		CHECK_EQ(probe.instance.permissionsAt(GuestVA{ file }), hole_first ? PermRead : PermNone);
		CHECK_EQ(callGuest(probe.instance, access, { start, false, 11, start }), 0u);
		CHECK_EQ(callGuest(probe.instance, access, { taggedAlias(start, 2), false, 11, start }), 0u);
		CHECK_EQ(callGuest(probe.instance, access, { tail, false, 0, tail }), 0u);
		CHECK_EQ(probe.raw(svc::kSysMunmap, base, 6 * page), 0);
	}
}

void checkFileResize(VfsProbe &probe, GuestVA access)
{
	constexpr uint64_t page = kGuestPageSize, shared = 1, priv = 2, bus = 7, segv = 11;
	constexpr const char *name = "/data/resize-mapped";
	const auto fd = probe.openPath(name, kO_RdWr | kO_Creat | kO_Trunc, 0600);
	CHECK(fd >= 0);
	if (fd < 0) return;
	std::array<uint8_t, page> bytes;
	bytes.fill('A');
	CHECK_EQ(probe.writeFd(fd, bytes.data(), page), page);
	bytes.fill('B');
	CHECK_EQ(probe.writeFd(fd, bytes.data(), page), page);
	const auto map = [&](uint64_t length, uint64_t perms, uint64_t flags, uint64_t offset) {
		const auto mapped = probe.raw(svc::kSysMmap, 0, length, perms, flags, fd, offset);
		CHECK(mapped > 0);
		return mapped > 0 ? static_cast<uint64_t>(mapped) : 0u;
	};
	const auto clean = map(3 * page, PermRead, priv, 0);
	const auto dirty = map(3 * page, PermReadWrite, priv, 0);
	const auto alias = map(page, PermRead, shared, page);
	if (!clean || !dirty || !alias) return;
	const auto value = [&](uint64_t at) {
		uint8_t byte = 0;
		CHECK_RESULT(probe.instance.readMemory(GuestVA{ at }, &byte, 1));
		return byte;
	};
	const auto check = [&](uint64_t at, uint64_t signal, bool store = false) {
		CHECK_EQ(callGuest(probe.instance, access, { at, store, signal, untagAddress(at) }), 0u);
	};
	CHECK_EQ(probe.raw(svc::kSysMprotect, alias, page, PermReadWrite), 0);
	const auto copy = probe.raw(svc::kSysDup, fd);
	CHECK(copy >= 0);
	if (copy < 0) return;
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ dirty + 16 }, "X", 1));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ dirty + 200 }, "Y", 1));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ dirty + page }, "Z", 1));
	CHECK_EQ(probe.raw(svc::kSysMprotect, clean + page, page, PermNone), 0);
	CHECK_EQ(probe.raw(svc::kSysFtruncate, copy, UINT64_MAX), -EINVAL);
	const auto read_only = probe.openPath(name, kO_RdOnly);
	CHECK(read_only >= 0);
	if (read_only < 0) return;
	CHECK_EQ(probe.raw(svc::kSysFtruncate, read_only, 0), -EINVAL);
	const auto ro = probe.raw(svc::kSysMmap, 0, page, PermRead, shared, read_only, 0);
	CHECK(ro > 0);
	CHECK_EQ(probe.closeFd(read_only), 0);
	if (ro > 0)
	{
		CHECK_EQ(probe.raw(svc::kSysMprotect, ro, page, PermReadWrite), -kEacces);
		check(ro, segv, true);
		CHECK_EQ(probe.raw(svc::kSysMunmap, ro, page), 0);
	}
	CHECK_EQ(probe.raw(svc::kSysFtruncate, read_only, 0), -EBADF);
	CHECK_EQ(value(alias), 'B');
	CHECK_EQ(probe.raw(svc::kSysFtruncate, copy, 128), 0);
	CHECK_EQ(value(clean + 127), 'A');
	CHECK_EQ(value(clean + 128), 0);
	CHECK_EQ(value(dirty + 16), 'X');
	CHECK_EQ(value(dirty + 128), 'A');
	CHECK_EQ(value(dirty + 200), 'Y');
	check(dirty + page, bus);
	check(alias, bus);
	check(alias, bus, true);
	check(clean + page, segv);
	CHECK_EQ(probe.raw(svc::kSysMprotect, clean + page, page, PermRead), 0);
	check(clean + page, bus);
	CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, page * 2), 0);
	check(dirty + page, 0);
	check(alias, 0);
	check(clean + page, segv, true);
	CHECK_EQ(value(dirty + page), 0);
	CHECK_EQ(value(alias), 0);
	check(alias, 0, true);
	CHECK_EQ(probe.raw(svc::kSysMprotect, alias, page, PermRead), 0);
	check(alias, segv, true);
	CHECK_EQ(value(dirty + 200), 'Y');
	check(clean + 2 * page, bus);

	// A guest STR of the existing value and a write restored to the
	// original bytes both detach the entire private page from the file.
	const auto same = map(page, PermRead, priv, page);
	if (same)
	{
		const auto restored = dirty + page;
		CHECK_EQ(probe.raw(svc::kSysMprotect, same, page, PermReadWrite), 0);
		check(same, 0, true);
		CHECK_EQ(probe.raw(svc::kSysPread64, fd, restored, 1, 0), 1);
		CHECK_EQ(value(restored), 'A');
		check(restored, 0, true);
		CHECK_EQ(value(restored), 0);
		CHECK_EQ(probe.pwriteFd(fd, "A", 1, page + 10), 1);
		CHECK_EQ(value(alias + 10), 'A');
		CHECK_EQ(value(clean + page + 10), 'A');
		CHECK_EQ(value(same + 10), 0);
		CHECK_EQ(value(restored + 10), 0);
		for (const auto at : {same, restored})
		{
			CHECK_EQ(probe.raw(svc::kSysMadvise, at, page, 4), 0); // MADV_DONTNEED
			CHECK_EQ(value(at + 10), 'A');
		}
		CHECK_EQ(probe.pwriteFd(fd, "B", 1, page + 10), 1);
		CHECK_EQ(value(same + 10), 'B');
		CHECK_EQ(value(restored + 10), 'B');

		// A new private copy survives a partial truncate. Removing the
		// whole page clears both its old bytes and its detached state.
		check(same, 0, true);
		CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, page + 8), 0);
		CHECK_EQ(value(same + 10), 'B');
		CHECK_EQ(value(restored + 10), 0);
		CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, page), 0);
		check(same, bus);
		CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, 2 * page), 0);
		CHECK_EQ(value(same + 10), 0);
		CHECK_EQ(probe.pwriteFd(fd, "C", 1, page + 10), 1);
		CHECK_EQ(value(same + 10), 'C');
		CHECK_EQ(probe.raw(svc::kSysMunmap, same, page), 0);
	}

	// Opening a second description truncates the same inode. Subsequent
	// writes cross EOF, re-enable a guarded page and update clean aliases.
	const auto writer = probe.openPath(name, kO_WrOnly | kO_Trunc);
	CHECK(writer >= 0);
	if (writer < 0) return;
	check(clean, bus);
	check(dirty, bus);
	check(alias, bus);
	CHECK_EQ(probe.raw(svc::kSysPwrite64, writer, 1, 1, page), -EFAULT);
	check(alias, bus);
	CHECK_EQ(probe.pwriteFd(writer, "CD", 2, page - 1), 2);
	CHECK_EQ(value(clean + page - 1), 'C');
	CHECK_EQ(value(dirty + 16), 0);
	CHECK_EQ(value(dirty + page), 'D');
	CHECK_EQ(value(alias), 'D');
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ dirty + page + 2 }, "Y", 1));
	CHECK_EQ(probe.lseekFd(writer, page, kSeekSet), page);
	CHECK_EQ(probe.writeFd(writer, "E", 1), 1);
	CHECK_EQ(value(alias), 'E');
	CHECK_EQ(value(dirty + page), 'D');
	CHECK_EQ(probe.raw(svc::kSysMadvise, dirty + page, page, 4), 0);
	CHECK_EQ(value(dirty + page), 'E');
	CHECK_EQ(value(dirty + page + 2), 0);
	const uint64_t vectors[] = {probe.data, 1, probe.data + 1, 1};
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, "FG", 2));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, vectors, sizeof(vectors)));
	CHECK_EQ(probe.raw(svc::kSysWritev, writer, probe.pair, 2), 2);
	CHECK_EQ(value(alias + 1), 'F');
	CHECK_EQ(value(dirty + page + 2), 'G');
	const auto append = probe.openPath(name, kO_WrOnly | kO_Append);
	CHECK(append >= 0);
	if (append < 0) return;
	CHECK_EQ(probe.pwriteFd(append, "H", 1, 0), 1);
	CHECK_EQ(value(clean), 0);
	CHECK_EQ(value(alias + 3), 'H');
	CHECK_EQ(probe.closeFd(append), 0);
	CHECK_EQ(probe.closeFd(writer), 0);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, kAtFdcwd, probe.writePath(name), 0), 0);
	CHECK_EQ(probe.closeFd(fd), 0);
	CHECK_EQ(probe.raw(svc::kSysFtruncate, copy, 0), 0);
	check(alias, bus);
	CHECK_EQ(probe.raw(svc::kSysFtruncate, copy, 3 * page), 0);
	CHECK_EQ(value(dirty + page + 2), 0);
	CHECK_EQ(value(clean + 2 * page), 0);
	CHECK_EQ(probe.closeFd(copy), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, clean, 3 * page), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, dirty, 3 * page), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, alias, page), 0);
}

void checkFileMappings(const FixtureFiles &files, bool direct)
{
	auto config = baseConfig(files);
	config.mmap_immutable_roots = direct;
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	VfsProbe probe(*created.value());
	if (!prepareVfsProbe(probe, romLibc()) ||
		!prepareRawSyscalls(probe, std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so"))
	{
		return;
	}
	const auto fileBytes = [&]() {
		auto usage = probe.instance.memoryUsage();
		CHECK_RESULT(usage);
		return usage.ok() ? usage.value().host_file_backing_bytes : UINT64_MAX;
	};
	constexpr uint64_t page = kGuestPageSize;
	constexpr uint64_t shared = 1, priv = 2, fixed = 16, dontNeed = 4;
	const uint64_t baseline = fileBytes();
	const bool backed = direct && ::sysconf(_SC_PAGESIZE) == page;
	const int64_t fd = probe.openPath("/system/etc/pages.bin", kO_RdOnly);
	CHECK(fd >= 0);
	if (fd < 0)
	{
		return;
	}
	CHECK_EQ(probe.raw(svc::kSysFtruncate, fd, 0), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, page, PermReadWrite, shared, fd, 0), -kEacces);
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, page, PermRead, priv, fd, 1), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, 1, PermRead, priv, fd, (1ULL << 63) - page), -EOVERFLOW);
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, page, PermRead, priv, fd, 1ULL << 63), -EOVERFLOW);
	CHECK_EQ(probe.statFd(fd), 0);
	const uint64_t device = probe.statU64(0), inode = probe.statU64(8);
	CHECK(inode != 0);
	const auto checkPages = [&](uint64_t start, uint64_t size, std::string_view perms, uint64_t offset) {
		checkMapRow(probe, start, size, perms, offset, device, inode, "/system/etc/pages.bin");
	};
	const auto mapped = probe.raw(svc::kSysMmap, 0, 2 * page, PermReadWrite, priv, fd, page);
	CHECK(mapped > 0);
	if (mapped <= 0)
	{
		return;
	}
	const auto base = static_cast<uint64_t>(mapped);
	checkPages(base, 2 * page, "rw-p", page);
	CHECK_EQ(probe.raw(svc::kSysPrctl, kPrSetVma, 0, base, page, probe.writePath("file")), -kEbadf);
	CHECK_EQ(probe.raw(svc::kSysPrctl, kPrSetVma, 0, base, page, 0), -kEbadf);
	CHECK_EQ(fileBytes(), baseline + (backed ? 2 * page : 0));
	const auto byteAt = [&](uint64_t address) {
		uint8_t value = 0;
		CHECK_RESULT(probe.instance.readMemory(GuestVA{ address }, &value, 1));
		return value;
	};
	CHECK_EQ(probe.raw(svc::kSysMincore, base, page + 1, probe.data), 0);
	CHECK_EQ(byteAt(probe.data) & 1, 1);
	CHECK_EQ(byteAt(probe.data + 1) & 1, 1);
	CHECK_EQ(byteAt(base), 'B');
	CHECK_EQ(byteAt(base + page), 't');
	CHECK_EQ(byteAt(base + page + 4), 0);
	CHECK_EQ(byteAt(base + 2 * page - 1), 0);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base }, "X", 1));
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, page, 8), -EINVAL);
	CHECK_EQ(byteAt(base), 'X');
	CHECK_EQ(probe.preadFd(fd, page, 1), 1);
	CHECK_EQ(byteAt(probe.data), 'B');
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, page, dontNeed), 0);
	CHECK_EQ(byteAt(base), 'B');
	CHECK_EQ(probe.raw(svc::kSysMprotect, base, page, PermRead), 0);
	CHECK_EQ(fileBytes(), baseline + (backed ? 2 * page : 0));
	checkPages(base, page, "r--p", page);
	checkPages(base + page, page, "rw-p", 2 * page);
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, page), 0);
	CHECK_EQ(byteAt(base + page), 't');
	CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermRead, priv | fixed, fd, 0), mapped);
	checkPages(base, page, "r--p", 0);
	CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermRead, shared | fixed, fd, 0), mapped);
	CHECK_EQ(fileBytes(), baseline + (backed ? 3 * page : 0));
	CHECK_EQ(probe.closeFd(fd), 0);
	// The same fd number now names a different file. Both mappings retain
	// the original identity, including the untouched private slice.
	const auto reused = probe.openPath("/system/etc/ro.txt", kO_RdOnly);
	CHECK_EQ(reused, fd);
	CHECK_EQ(probe.raw(svc::kSysMprotect, base, page, PermReadWrite), -kEacces);
	CHECK_EQ(probe.raw(svc::kSysMprotect, base + page, page, PermRead), 0);
	CHECK_EQ(probe.raw(svc::kSysMprotect, base + page, page, PermReadWrite), 0);
	checkPages(base, page, "r--s", 0);
	checkPages(base + page, page, "rw-p", 2 * page);
	// Discard the split right slice with only the mapping keeping its
	// source alive. Its partial tail page must be zeroed beyond EOF.
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base + page }, "XXXXXX", 6));
	CHECK_EQ(probe.raw(svc::kSysMadvise, base + page, page, dontNeed), 0);
	CHECK_EQ(byteAt(base + page), 't');
	CHECK_EQ(byteAt(base + page + 3), 'l');
	CHECK_EQ(byteAt(base + page + 4), 0);
	CHECK_EQ(probe.closeFd(reused), 0);
	CHECK_EQ(byteAt(base), 'A');
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, 2 * page), 0);
	CHECK_EQ(fileBytes(), baseline);

	const auto anon = probe.raw(svc::kSysMmap, 0, page, PermReadWrite, shared | 0x20, UINT64_MAX);
	CHECK(anon > 0);
	if (anon > 0)
	{
		CHECK_EQ(probe.raw(svc::kSysMprotect, anon, page, PermRead), 0);
		CHECK_EQ(probe.raw(svc::kSysMprotect, anon, page, PermReadWrite), 0);
		checkMapRow(probe, anon, page, "rw-s", 0, 0, 0, "[anon:guest-mmap]");
		CHECK_EQ(probe.raw(svc::kSysMunmap, anon, page), 0);
	}

	const auto escaped = probe.openPath("/system/etc/mapped\nfile", kO_RdOnly);
	CHECK(escaped >= 0);
	if (escaped >= 0)
	{
		CHECK_EQ(probe.statFd(escaped), 0);
		const auto address = probe.raw(svc::kSysMmap, 0, page, PermRead, priv, escaped, 0);
		CHECK(address > 0);
		if (address > 0)
		{
			checkMapRow(probe, address, page, "r--p", 0, probe.statU64(0), probe.statU64(8),
				"/system/etc/mapped\\012file");
			CHECK_EQ(probe.raw(svc::kSysMunmap, address, page), 0);
		}
		CHECK_EQ(probe.closeFd(escaped), 0);
	}

	// The low four bits select a mapping type. NOREPLACE must not
	// relocate or overwrite an existing mapping, even with MAP_FIXED.
	constexpr uint64_t anonymous = 0x20, no_replace = 0x100000;
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, page, PermRead, anonymous, UINT64_MAX), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysMmap, 0, page, PermRead, anonymous | 3, UINT64_MAX), -kEinval);
	const auto claim = anonymous | priv | no_replace;
	CHECK_EQ(probe.raw(svc::kSysMmap, base + 1, page, PermRead, claim, UINT64_MAX), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysMmap, base + page, page, PermReadWrite, claim, UINT64_MAX),
		static_cast<int64_t>(base + page));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base + page }, "D", 1));
	for (const uint64_t flags : {claim, claim | fixed})
	{
		CHECK_EQ(probe.raw(svc::kSysMmap, base, 2 * page, PermRead, flags, UINT64_MAX), -kEexist);
		CHECK_EQ(byteAt(base + page), 'D');
	}
	CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermRead, claim, UINT64_MAX), mapped);
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, 2 * page), 0);

	// The guest must fault on the first whole page beyond EOF while the
	// last partial page remains accessible. The VMA remains one maps row.
	auto raw = probe.instance.loadLibrary(std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so");
	CHECK_RESULT(raw);
	if (!raw.ok()) return;
	auto access = probe.instance.lookupSymbol(raw.value(), "file_page_access");
	CHECK_RESULT(access);
	if (!access.ok()) return;
	auto shared_store = probe.instance.lookupSymbol(raw.value(), "shared_file_store");
	CHECK_RESULT(shared_store);
	if (shared_store.ok()) checkSharedFileWrites(probe, shared_store.value(), files);
	auto sp_fault = probe.instance.lookupSymbol(raw.value(), "sp_alignment_fault");
	CHECK_RESULT(sp_fault);
	if (sp_fault.ok()) CHECK_EQ(callGuest(probe.instance, sp_fault.value(), {}), 0u);
	checkMprotectPrefix(probe, access.value());
	checkFileResize(probe, access.value());
	const auto edge = base + page;
	const auto checkAccess = [&](uint64_t at, bool store, uint64_t signal) {
		const uint64_t fault = at < edge ? edge : untagAddress(at);
		CHECK_EQ(callGuest(probe.instance, access.value(), { at, store, signal, fault }), 0u);
	};
	const auto short_file = probe.openPath("/system/etc/ro.txt", kO_RdOnly);
	CHECK(short_file >= 0);
	if (short_file >= 0)
	{
		CHECK_EQ(probe.raw(svc::kSysMmap, base, 2 * page, PermRead, priv | no_replace, short_file), mapped);
		CHECK_EQ(probe.statFd(short_file), 0);
		checkMapRow(probe, base, 2 * page, "r--p", 0, probe.statU64(0), probe.statU64(8), "/system/etc/ro.txt");
		CHECK_EQ(fileBytes(), baseline);
		CHECK_EQ(byteAt(base), 'r');
		CHECK_EQ(byteAt(edge - 1), 0);
		constexpr uint64_t bus = 7, segv = 11;
		checkAccess(edge - 8, false, 0);
		checkAccess(edge, false, bus);
		checkAccess(edge, true, segv);
		CHECK_EQ(probe.raw(svc::kSysMprotect, base, 2 * page, PermReadWrite), 0);
		// The same unaligned address yields BUS_ADRALN at the start of
		// LDAR/STLR and BUS_ADRERR at the EOF guard for ordinary LDR/STR.
		auto ordered = probe.instance.lookupSymbol(raw.value(), "ordered_alignment_fault");
		CHECK_RESULT(ordered);
		if (ordered.ok())
		{
			CHECK_EQ(callGuest(probe.instance, ordered.value(), { edge - 4, 0 }), 0u);
			CHECK_EQ(callGuest(probe.instance, ordered.value(), { edge - 4, 1 }), 0u);
		}
		// Cross a 16-byte boundary in writable RAM, then at the EOF guard.
		// Both must report the same alignment syndrome before any page fault.
		auto lse = probe.instance.lookupSymbol(raw.value(), "lse_alignment_faults");
		CHECK_RESULT(lse);
		if (lse.ok())
		{
			CHECK_EQ(callGuest(probe.instance, lse.value(), { edge - 20 }), 0u);
			CHECK_EQ(callGuest(probe.instance, lse.value(), { edge - 4 }), 0u);
		}
		checkAccess(edge - 8, true, 0);
		checkAccess(edge - 4, false, bus);
		checkAccess(edge - 4, true, bus);
		CHECK_EQ(probe.raw(svc::kSysPread64, short_file, edge, 1, 0), -EFAULT);
		CHECK_EQ(probe.raw(svc::kSysPread64, short_file, edge - 1, 2, 0), 1);
		CHECK_EQ(probe.raw(svc::kSysMprotect, edge, page, PermNone), 0);
		checkAccess(edge, false, segv);
		CHECK_EQ(probe.raw(svc::kSysMprotect, edge, page, PermReadWrite), 0);
		CHECK_EQ(probe.raw(svc::kSysMadvise, base, 2 * page, dontNeed), 0);
		checkAccess(edge + 16, true, bus);
		CHECK_EQ(probe.raw(svc::kSysMmap, edge, page, PermReadWrite, priv | fixed | anonymous, UINT64_MAX),
			static_cast<int64_t>(edge));
		checkAccess(edge, true, 0);
		CHECK_EQ(probe.raw(svc::kSysMmap, edge, page, PermRead, shared | fixed, short_file, page),
			static_cast<int64_t>(edge));
		CHECK_EQ(probe.closeFd(short_file), 0);
		checkAccess(edge, false, bus);
		CHECK_EQ(probe.raw(svc::kSysMunmap, base, 2 * page), 0);
	}

	// Snapshot-backed and generated proc entries obey the same contract.
	for (const char *path : { "/proc/self/status", "/proc/self/maps", "/dev/urandom", "/dev/null" })
	{
		const auto current = probe.openPath(path, kO_RdOnly);
		CHECK(current >= 0);
		if (current < 0) continue;
		CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermRead, priv | no_replace, current), -ENODEV);
		CHECK_EQ(probe.closeFd(current), 0);
	}
	const auto zero = probe.openPath("/dev/zero", kO_RdOnly);
	CHECK(zero >= 0);
	if (zero >= 0)
	{
		CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermReadWrite, priv | no_replace, zero), mapped);
		CHECK_EQ(probe.closeFd(zero), 0);
		CHECK_EQ(byteAt(base), 0);
		CHECK_EQ(probe.raw(svc::kSysMunmap, base, page), 0);
	}

	// Copied file mappings retain the original file object. Reopening
	// either its path or descriptor would accidentally read the new 'Z'.
	constexpr const char *name = "/data/mapped-backing";
	const auto current = probe.openPath(name, kO_RdWr | kO_Creat | kO_Trunc, 0600);
	CHECK(current >= 0);
	if (current < 0) return;
	CHECK_EQ(probe.pwriteFd(current, "A", 1, page), 1);
	CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermReadWrite, priv | no_replace, current, page), mapped);
	CHECK_EQ(byteAt(base), 'A');
	CHECK_EQ(fileBytes(), baseline);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ base }, "X", 1));
	const auto writer = probe.openPath(name, kO_WrOnly);
	CHECK(writer >= 0);
	if (writer >= 0)
	{
		CHECK_EQ(probe.raw(svc::kSysMmap, base, page, PermRead, priv | fixed, writer), -kEacces);
		CHECK_EQ(byteAt(base), 'X');
		CHECK_EQ(probe.closeFd(writer), 0);
	}
	CHECK_EQ(probe.pwriteFd(current, "B", 1, page), 1);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, kAtFdcwd, probe.writePath(name), 0), 0);
	CHECK_EQ(probe.closeFd(current), 0);
	const auto replacement = probe.openPath(name, kO_RdWr | kO_Creat | kO_Excl, 0600);
	CHECK_EQ(replacement, current);
	CHECK_EQ(probe.pwriteFd(replacement, "Z", 1, page), 1);
	CHECK_EQ(probe.raw(svc::kSysMadvise, base, page, dontNeed), 0);
	CHECK_EQ(byteAt(base), 'B');
	CHECK_EQ(byteAt(base + 1), 0);
	CHECK_EQ(probe.closeFd(replacement), 0);
	CHECK_EQ(probe.raw(svc::kSysMunmap, base, page), 0);
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, kAtFdcwd, probe.writePath(name), 0), 0);
}

void checkNoSandbox(const FixtureFiles &files)
{
	RuntimeConfig config = baseConfig(files);
	// No filesystem_write_root: the namespace stays read-only.
	config.filesystem_write_root.clear();
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return;
	}
	VfsProbe probe(*created.value());
	if (!prepareVfsProbe(probe, romLibc()))
	{
		return;
	}

	const int64_t fd = probe.openPath("/data/x.txt", kO_RdWr | kO_Creat, 0600);
	std::printf("  no-sandbox open(/data/x.txt, O_CREAT) = %lld errno=%d\n",
		static_cast<long long>(fd), probe.guestErrno());
	CHECK_EQ(fd, -1);
	CHECK_EQ(probe.guestErrno(), kErofs);

	// Read-only roots still read normally.
	int64_t read_fd = -1;
	CHECK(probe.readWhole("/system/etc/ro.txt", read_fd) == "ro-data");
	CHECK(read_fd >= 3);

	// A missing file stays ENOENT, not EROFS.
	const int64_t missing = probe.openPath("/system/missing.txt", kO_RdOnly);
	CHECK_EQ(missing, -1);
	CHECK_EQ(probe.guestErrno(), kEnoent);
}

// The instance outlives the function that made it: a runner creates it in one
// function and runs it from the next, so everything the runtime reads from the
// config afterwards (the /proc generators, statfs, the syscalls that answer
// from the device profile) has to come from the instance's own copy.

// Where the config was and how big, kept to prove the next frame covers it.
uintptr_t g_configAddress = 0;
size_t g_configSize = 0;

__attribute__((noinline)) std::unique_ptr<RuntimeInstance> makeAndLeave(
	const FixtureFiles &files)
{
	RuntimeConfig config = baseConfig(files);
	g_configAddress = reinterpret_cast<uintptr_t>(&config);
	g_configSize = sizeof(config);
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok())
	{
		return nullptr;
	}
	return std::move(created.value());
}

// The next call at the same depth: a frame of zeros where the config was. The
// calls that then run the guest use this area again; this only makes sure the
// dead config is overwritten even where they leave it alone.
__attribute__((noinline)) void occupyTheStack(uintptr_t &low, uintptr_t &high)
{
	volatile uint8_t poison[16384];
	for (size_t i = 0; i < sizeof(poison); ++i)
	{
		poison[i] = 0;
	}
	low = reinterpret_cast<uintptr_t>(poison);
	high = low + sizeof(poison);
}

// The four numbers of a status line: "Uid:\t<uid>\t<uid>\t<uid>\t<uid>".
std::string fourTimes(uint32_t value)
{
	const std::string number = std::to_string(value);
	return number + "\t" + number + "\t" + number + "\t" + number;
}

void runWithVanishedConfig(const FixtureFiles &files)
{
	const std::unique_ptr<RuntimeInstance> instance = makeAndLeave(files);
	if (!instance)
	{
		return;
	}
	uintptr_t low = 0;
	uintptr_t high = 0;
	occupyTheStack(low, high);
	std::printf("  the config was at 0x%zx + 0x%zx, the next frame is [0x%zx, 0x%zx)\n",
		g_configAddress, g_configSize, low, high);
	std::fflush(stdout);
	CHECK(g_configAddress >= low);
	CHECK(g_configAddress + g_configSize <= high);

	VfsProbe probe(*instance);
	if (!prepareVfsProbe(probe, romLibc()) ||
		!prepareRawSyscalls(probe, std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so"))
	{
		return;
	}

	const device::DeviceProfile expected;
	const struct
	{
		const char *path;
		std::string needle;
	} reads[] = {
		{ "/proc/self/status", std::string("Name:\t") + kProcessName },
		{ "/proc/self/status", "Uid:\t" + fourTimes(kAppUid) },
		{ "/proc/1000/status", "Gid:\t" + fourTimes(kAppGid) },
		{ "/proc/version", kKernelRelease },
		{ "/proc/cpuinfo", "CPU implementer\t: " + expected.cpu_implementer },
		{ "/proc/cpuinfo", "Features\t: " + expected.cpu_features },
	};
	for (const auto &pending : reads)
	{
		int64_t fd = -1;
		const std::string content = probe.readWhole(pending.path, fd);
		const size_t line = std::min(content.find('\n'), content.size());
		std::printf("  read(%s) fd=%lld bytes=%zu first line: %.*s\n", pending.path,
			static_cast<long long>(fd), content.size(), static_cast<int>(line),
			content.data());
		std::fflush(stdout);
		CHECK(fd >= 3);
		CHECK(contains(content, pending.needle));
	}

	// The syscalls that answer from the profile read the same copy.
	const int64_t uid = probe.raw(svc::kSysGetuid);
	const int64_t gid = probe.raw(svc::kSysGetgid);
	CHECK_EQ(probe.raw(svc::kSysPrctl, PR_GET_NAME, probe.data), 0);
	std::array<char, 16> name{};
	readGuest(probe.instance, probe.data, name.data(), name.size());
	std::printf("  getuid()=%lld getgid()=%lld PR_GET_NAME=\"%s\"\n",
		static_cast<long long>(uid), static_cast<long long>(gid), name.data());
	std::fflush(stdout);
	CHECK_EQ(uid, kAppUid);
	CHECK_EQ(gid, kAppGid);
	CHECK_EQ(probe.raw(svc::kSysSetgid, kAppGid), 0);
	CHECK_EQ(probe.raw(svc::kSysSetuid, kAppUid), 0);
	CHECK_EQ(probe.raw(svc::kSysSetuid, kAppGid), -EPERM);
	CHECK_EQ(probe.raw(svc::kSysSetgid, kAppUid), -EPERM);
	CHECK_EQ(probe.raw(svc::kSysSetuid, UINT32_MAX), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysSetgid, UINT32_MAX), -EINVAL);
	CHECK_EQ(probe.raw(svc::kSysGeteuid), uid);
	CHECK_EQ(probe.raw(svc::kSysGetegid), gid);
	CHECK(std::string_view(name.data()) == kProcessName);
}

void checkVanishedConfig()
{
	// Its own root, without the status snapshot: the generator answers.
	FixtureFiles files;
	std::error_code ignored;
	if (prepareDirectories(files))
	{
		fs::remove(fs::path(files.root) / "proc" / "self" / "status", ignored);
		runWithVanishedConfig(files);
	}
	else
	{
		std::fprintf(stderr, "cannot prepare the fixture directories\n");
		++test::g_failures;
	}
	removeDirectories(files);
}

} // namespace

int main()
{
	FixtureFiles files;
	if (!prepareDirectories(files))
	{
		std::fprintf(stderr, "cannot prepare the contract fixture directories\n");
		return test::finish("10a_vfs_contract");
	}

	auto created = RuntimeInstance::create(baseConfig(files));
	CHECK_RESULT(created);
	if (!created.ok())
	{
		removeDirectories(files);
		return test::finish("10a_vfs_contract");
	}

	VfsProbe probe(*created.value());
	if (!prepareVfsProbe(probe, romLibc()))
	{
		removeDirectories(files);
		return test::finish("10a_vfs_contract");
	}

	checkReadCases(probe);
	checkProcStartStack(probe);
	checkSymlinkEscape(probe);
	checkDevNodes(probe);
	checkProperties(probe);
	checkStatCases(probe);
	checkAccessModes(probe, files);
	checkInjectedTimestamps(probe);
	checkStatfsCases(probe);
	checkDupSharing(probe);
	checkStdio(probe);
	checkEventObjects(probe);
	checkVectorIoAndUmask(probe);
	if (prepareRawSyscalls(probe, std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so"))
	{
		checkReadProtection(probe);
		checkProcessNaming(probe);
		checkSyscallOutputs(probe);
		checkLazyFree(probe);
		checkMincore(probe);
		checkRemapNames(probe);
	}
	checkFileMappings(files, false);
	checkFileMappings(files, true);
	checkNoSandbox(files);
	checkVanishedConfig();

	removeDirectories(files);
	return test::finish("10a_vfs_contract");
}
