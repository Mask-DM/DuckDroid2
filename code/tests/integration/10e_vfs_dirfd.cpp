// SPDX-License-Identifier: GPL-2.0-only
// M10 S4 gate: directory-relative paths.
//   - openat/fstatat/faccessat/mkdirat/unlinkat/renameat/readlinkat all take
//     a directory descriptor and normalize ".." without leaving the namespace
//   - a non-directory dirfd answers ENOTDIR, an unopened one EBADF
//   - a rename across mounts answers EXDEV, and a rename keeps the inode
//   - /proc/self/fd/N names a directory descriptor too

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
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
constexpr uint64_t kAtEmptyPath = 0x1000;
constexpr uint64_t kROk = 4;
constexpr int kBadFd = 99;

std::string romLibc()
{
	return std::string(DUCKEMU_ROM_BOOTSTRAP) + "/libc.so";
}

struct Tree
{
	std::string root;
	std::string sandbox;
};

bool prepare(const Tree &tree)
{
	std::error_code error;
	fs::remove_all(tree.root, error);
	fs::remove_all(tree.sandbox, error);
	fs::create_directories(fs::path(tree.root) / "system" / "etc", error);
	fs::create_directories(fs::path(tree.sandbox) / "data", error);
	if (error)
	{
		return false;
	}
	{
		std::ofstream ro(fs::path(tree.root) / "system" / "etc" / "ro.txt");
		ro << "ro-data";
		std::ofstream shared(fs::path(tree.root) / "system" / "shared.txt");
		shared << "lower-only";
		std::ofstream alpha(fs::path(tree.sandbox) / "data" / "alpha.txt");
		alpha << "alpha";
		std::ofstream beta(fs::path(tree.sandbox) / "data" / "beta.txt");
		beta << "beta";
	}
	return true;
}

RuntimeConfig baseConfig(const Tree &tree)
{
	RuntimeConfig config;
	config.pid = kPid;
	config.tid = kTid;
	config.library_search_paths = { DUCKEMU_ROM_BOOTSTRAP, DUCKEMU_ROM_LIB64 };
	config.filesystem_roots = { tree.root };
	config.filesystem_write_root = tree.sandbox;
	return config;
}

int64_t guestCall(VfsProbe &probe, GuestVA function, const std::array<uint64_t, 8> &args)
{
	return static_cast<int32_t>(callGuest(probe.instance, function, args));
}

void expectError(VfsProbe &probe, const char *what, int64_t result, int expected)
{
	const int observed = probe.guestErrno();
	std::printf("  %s = %lld errno=%d\n", what, static_cast<long long>(result), observed);
	CHECK_EQ(result, -1);
	CHECK_EQ(observed, expected);
}

void checkDirfdWidth(VfsProbe &probe)
{
	// AArch64 passes int arguments in W registers. The upper word of Xn
	// must not affect either AT_FDCWD or a valid descriptor number.
	constexpr uint64_t cwd32 = 0xffffff9cu, high = 0x5555555500000000ULL;
	CHECK_EQ(probe.statPath("/"), 0);
	const auto root_inode = probe.statU64(8);
	CHECK_EQ(probe.statPath("/data/alpha.txt"), 0);
	const auto file_inode = probe.statU64(8);
	for (const auto cwd : { kAtFdcwd, cwd32, high | cwd32 })
	{
		const auto path = probe.writePath("data/alpha.txt");
		const auto file = probe.raw(56 /* openat */, cwd, path, high | kO_RdOnly);
		CHECK(file >= 3);
		if (file >= 3) CHECK_EQ(probe.closeFd(file), 0);
		CHECK_EQ(probe.raw(48 /* faccessat */, cwd, path, kROk), 0);
		CHECK_EQ(probe.raw(439 /* faccessat2 */, cwd, path, kROk, 0), 0);
		CHECK_EQ(probe.raw(79 /* newfstatat */, cwd, path, probe.stat_buffer, 0), 0);
		CHECK_EQ(probe.statU64(8), file_inode);
		CHECK_EQ(probe.raw(78 /* readlinkat */, cwd, path, probe.data, 64), -kEinval);
		const auto empty = probe.writePath("");
		CHECK_EQ(probe.raw(79, cwd, empty, probe.stat_buffer, 0), -kEnoent);
		CHECK_EQ(probe.raw(79, cwd, empty, probe.stat_buffer, high | kAtEmptyPath), 0);
		CHECK_EQ(probe.statU64(8), root_inode);
		CHECK_EQ(probe.raw(439, cwd, empty, 0, high | kAtEmptyPath), 0);
		CHECK_EQ(probe.raw(439, cwd, empty, 0, 0), -kEnoent);
	}
	CHECK_EQ(probe.raw(79, high | kBadFd, probe.writePath(""), probe.stat_buffer, kAtEmptyPath), -kEbadf);
	CHECK_EQ(probe.raw(48, kBadFd, probe.writePath("/data/alpha.txt"), kROk), 0);
	CHECK_EQ(probe.raw(48, cwd32, probe.writePath("data/missing.txt"), kROk), -kEnoent);
	CHECK_EQ(probe.raw(48, cwd32, probe.writePath("data/alpha.txt"), 8), -kEinval);
	CHECK_EQ(probe.raw(439, cwd32, probe.writePath("data/alpha.txt"), 0, 0x80000000), -kEinval);
	CHECK_EQ(probe.raw(439, kBadFd, probe.writePath(""), 0, kAtEmptyPath), -kEbadf);
	CHECK_EQ(probe.raw(79, cwd32, probe.writePath("data/alpha.txt"), probe.stat_buffer, 0x80000000), -kEinval);

	const auto fd = probe.openPath("/data", kO_RdOnly);
	CHECK(fd >= 3);
	if (fd < 3) return;
	const auto dir = high | static_cast<uint64_t>(fd);
	CHECK_EQ(probe.raw(79, dir, probe.writePath("alpha.txt"), probe.stat_buffer, 0), 0);
	CHECK_EQ(probe.statU64(8), file_inode);
	CHECK_EQ(probe.raw(79, dir, probe.writePath(""), probe.stat_buffer, kAtEmptyPath), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfdir);
	const auto old_name = probe.writePath("data/dirfd-source");
	const auto new_name = probe.writePath2("dirfd-destination");
	CHECK_EQ(probe.raw(34 /* mkdirat */, cwd32, old_name, 0700), 0);
	CHECK_EQ(probe.raw(38 /* renameat */, cwd32, old_name, dir, new_name), 0);
	CHECK_EQ(probe.raw(276 /* renameat2 */, dir, new_name, cwd32, old_name, high | 0x80000000u), -kEinval);
	CHECK_EQ(probe.raw(276, dir, new_name, cwd32, old_name, high), 0);
	CHECK_EQ(probe.raw(35 /* unlinkat */, cwd32, old_name, high | 1), -kEinval);
	CHECK_EQ(probe.raw(35, cwd32, old_name, high | kAtRemoveDir), 0);
	CHECK_EQ(probe.closeFd(fd), 0);
}

void checkDirectoryAccessFd(VfsProbe &probe, const Tree &tree)
{
	constexpr uint64_t access2 = 439, write = 2;
	const auto check = [&](int64_t fd, uint64_t mode) {
		return probe.raw(access2, static_cast<uint64_t>(fd), probe.writePath(""), mode, kAtEmptyPath);
	};
	const auto lower = probe.openPath("/system/etc", kO_RdOnly | kO_Directory);
	CHECK(lower >= 3);
	if (lower < 3) return;
	CHECK_EQ(probe.raw(access2, kAtFdcwd, probe.writePath("/system/etc"), write, 0), -kEacces);
	CHECK_EQ(check(lower, kROk), 0);
	CHECK_EQ(check(lower, write), -kEacces);

	// A visible lower parent is read-only, not missing. Creating a directory
	// must not invent a writable copy of the parent.
	const auto make = [&](const char *name) {
		return probe.raw(34 /* mkdirat */, kAtFdcwd, probe.writePath(name), 0700);
	};
	CHECK_EQ(probe.raw(access2, kAtFdcwd, probe.writePath("/system/etc"), 0, 0), 0);
	CHECK_EQ(make("/system/etc/child"), -kErofs);
	CHECK_EQ(make("/system/etc/ro.txt"), -kEexist);
	CHECK_EQ(make("/system/etc/ro.txt/child"), -kEnotdir);
	CHECK_EQ(make("/system/etc/absent/child"), -kEnoent);
	CHECK(!fs::exists(fs::path(tree.sandbox) / "system/etc"));

	// O_CREAT may materialize a visible lower parent, but cannot invent an
	// absent guest directory or turn a file into one.
	const auto create = [&](const char *name) {
		return probe.raw(56 /* openat */, static_cast<uint64_t>(lower), probe.writePath(name),
			kO_WrOnly | kO_Creat | kO_Excl, 0600);
	};
	CHECK_EQ(create("absent/deeper/new.txt"), -kEnoent);
	CHECK_EQ(create("ro.txt/new.txt"), -kEnotdir);
	CHECK(!fs::exists(fs::path(tree.sandbox) / "system"));
	const auto file = create("new.txt");
	CHECK(file >= 3);
	if (file >= 3) CHECK_EQ(probe.closeFd(file), 0);
	CHECK(fs::is_regular_file(fs::path(tree.sandbox) / "system/etc/new.txt"));
	CHECK(!fs::exists(fs::path(tree.root) / "system/etc/new.txt"));

	// The new upper directory shadows the name, not the open lower description.
	CHECK_EQ(make("/system/etc/child"), 0);
	CHECK_EQ(make("/system/etc/child"), -kEexist);
	CHECK_EQ(probe.raw(35 /* unlinkat */, kAtFdcwd, probe.writePath("/system/etc/child"), kAtRemoveDir), 0);
	const auto upper = probe.openPath("/system/etc", kO_RdOnly | kO_Directory);
	CHECK(upper >= 3);
	if (upper >= 3)
	{
		CHECK_EQ(probe.raw(access2, kAtFdcwd, probe.writePath("/system/etc"), write, 0), 0);
		CHECK_EQ(check(upper, write), 0);
		CHECK_EQ(check(lower, write), -kEacces);
		CHECK_EQ(probe.closeFd(upper), 0);
	}
	CHECK_EQ(probe.closeFd(lower), 0);
}

void checkDirectoryRelative(VfsProbe &probe)
{
	const int64_t data_fd = probe.openPath("/data", kO_RdOnly | kO_Directory);
	CHECK(data_fd >= 3);
	if (data_fd < 3)
	{
		return;
	}

	CHECK_EQ(probe.raw(56 /* openat */, static_cast<uint64_t>(data_fd), probe.writePath("sub/new.txt"),
		kO_WrOnly | kO_Creat, 0600), -kEnoent);
	CHECK_EQ(probe.raw(48 /* faccessat */, static_cast<uint64_t>(data_fd), probe.writePath("sub"), 0), -kEnoent);

	// openat + fstatat + faccessat.
	probe.writePath("alpha.txt");
	const int64_t alpha_fd = guestCall(probe, probe.functions.openat,
		{ static_cast<uint64_t>(data_fd), probe.path, kO_RdOnly, 0 });
	CHECK(alpha_fd >= 3);
	if (alpha_fd >= 3)
	{
		CHECK_EQ(probe.readFd(alpha_fd, 5), 5);
		CHECK(probe.dataString(5) == "alpha");
		CHECK_EQ(probe.closeFd(alpha_fd), 0);
	}

	probe.writePath("alpha.txt");
	CHECK_EQ(guestCall(probe, probe.functions.fstatat,
			 { static_cast<uint64_t>(data_fd), probe.path, probe.stat_buffer, 0 }),
		0);
	const uint64_t relative_ino = probe.statU64(8);
	CHECK_EQ(probe.statPath("/data/alpha.txt"), 0);
	CHECK_EQ(relative_ino, probe.statU64(8));

	probe.writePath("alpha.txt");
	CHECK_EQ(guestCall(probe, probe.functions.faccessat,
			 { static_cast<uint64_t>(data_fd), probe.path, kROk, 0 }),
		0);
	probe.writePath("missing.txt");
	expectError(probe, "faccessat(dirfd, missing)",
		guestCall(probe, probe.functions.faccessat,
			{ static_cast<uint64_t>(data_fd), probe.path, kROk, 0 }),
		kEnoent);

	// mkdirat twice: create then EEXIST.
	probe.writePath("sub");
	CHECK_EQ(guestCall(probe, probe.functions.mkdirat,
			 { static_cast<uint64_t>(data_fd), probe.path, 0700 }),
		0);
	probe.writePath("sub");
	expectError(probe, "mkdirat(dirfd, sub) again",
		guestCall(probe, probe.functions.mkdirat,
			{ static_cast<uint64_t>(data_fd), probe.path, 0700 }),
		kEexist);
	probe.writePath("sub");
	CHECK_EQ(guestCall(probe, probe.functions.fstatat,
			 { static_cast<uint64_t>(data_fd), probe.path, probe.stat_buffer, 0 }),
		0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfdir);

	// Create, rename (inode survives), stat the destination, unlink.
	probe.writePath("sub/new.txt");
	const int64_t new_fd = guestCall(probe, probe.functions.openat,
		{ static_cast<uint64_t>(data_fd), probe.path, kO_WrOnly | kO_Creat, 0600 });
	CHECK(new_fd >= 3);
	if (new_fd >= 3)
	{
		CHECK_EQ(probe.writeFd(new_fd, "moved", 5), 5);
		CHECK_EQ(probe.closeFd(new_fd), 0);
	}
	probe.writePath("sub/new.txt");
	CHECK_EQ(probe.statPath("/data/sub/new.txt"), 0);
	const uint64_t before_rename = probe.statU64(8);
	probe.writePath("sub/new.txt");
	probe.writePath2("sub/moved.txt");
	CHECK_EQ(guestCall(probe, probe.functions.renameat,
			 { static_cast<uint64_t>(data_fd), probe.path,
				 static_cast<uint64_t>(data_fd), probe.path2 }),
		0);
	CHECK_EQ(probe.statPath("/data/sub/moved.txt"), 0);
	CHECK_EQ(probe.statU64(8), before_rename);
	probe.writePath("sub/moved.txt");
	CHECK_EQ(guestCall(probe, probe.functions.unlinkat,
			 { static_cast<uint64_t>(data_fd), probe.path, 0 }),
		0);
	CHECK_EQ(probe.statPath("/data/sub/moved.txt"), -1);
	CHECK_EQ(probe.guestErrno(), kEnoent);

	// readlinkat: an existing non-symlink is EINVAL, a missing name ENOENT.
	probe.writePath("alpha.txt");
	expectError(probe, "readlinkat(dirfd, alpha.txt)",
		guestCall(probe, probe.functions.readlinkat,
			{ static_cast<uint64_t>(data_fd), probe.path, probe.data, 64 }),
		kEinval);
	probe.writePath("none.txt");
	expectError(probe, "readlinkat(dirfd, none.txt)",
		guestCall(probe, probe.functions.readlinkat,
			{ static_cast<uint64_t>(data_fd), probe.path, probe.data, 64 }),
		kEnoent);

	// ".." is resolved against the directory descriptor and clamped at "/".
	probe.writePath("../../system/etc/ro.txt");
	const int64_t escape_fd = guestCall(probe, probe.functions.openat,
		{ static_cast<uint64_t>(data_fd), probe.path, kO_RdOnly, 0 });
	CHECK(escape_fd >= 3);
	if (escape_fd >= 3)
	{
		CHECK_EQ(probe.readFd(escape_fd, 7), 7);
		CHECK(probe.dataString(7) == "ro-data");
		CHECK_EQ(probe.closeFd(escape_fd), 0);
	}

	// A relative path may cross into a sibling mount (/data/../dev/null).
	probe.writePath("../dev/null");
	const int64_t dev_fd = guestCall(probe, probe.functions.openat,
		{ static_cast<uint64_t>(data_fd), probe.path, kO_RdOnly, 0 });
	CHECK(dev_fd >= 3);
	if (dev_fd >= 3)
	{
		CHECK_EQ(probe.readFd(dev_fd, 8), 0);
		CHECK_EQ(probe.closeFd(dev_fd), 0);
	}

	// fstatat(AT_EMPTY_PATH) resolves the descriptor itself.
	probe.writePath("");
	CHECK_EQ(guestCall(probe, probe.functions.fstatat,
			 { static_cast<uint64_t>(data_fd), probe.path, probe.stat_buffer,
				 kAtEmptyPath }),
		0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfdir);

	// /proc/self/fd/N names a directory descriptor.
	const std::string fd_path = "/proc/self/fd/" + std::to_string(data_fd);
	const int64_t length = static_cast<int64_t>(callGuest(probe.instance,
		probe.functions.readlink,
		{ probe.writePath(fd_path), probe.data, 256 }));
	CHECK_EQ(length, static_cast<int64_t>(std::string("/data").size()));
	if (length > 0)
	{
		CHECK(probe.dataString(static_cast<uint64_t>(length)) == "/data");
	}

	// Clean up the directory through the descriptor.
	probe.writePath("sub");
	CHECK_EQ(guestCall(probe, probe.functions.unlinkat,
			 { static_cast<uint64_t>(data_fd), probe.path, kAtRemoveDir }),
		0);
	CHECK_EQ(probe.closeFd(data_fd), 0);
}

void checkPermissions(VfsProbe &probe, const Tree &tree)
{
	const auto data = fs::path(tree.sandbox) / "data";
	const auto lower = fs::path(tree.root) / "system/etc/ro.txt";
	const auto original = fs::status(lower).permissions();
	fs::create_symlink("/data/alpha.txt", data / "alias");
	fs::create_symlink(fs::relative(lower, data), data / "outside");
	fs::create_hard_link(lower, data / "shared-inode");
	const auto dir = probe.openPath("/data", kO_RdOnly | kO_Directory);
	const auto file = probe.openPath("/data/alpha.txt", kO_RdOnly);
	CHECK(dir >= 3 && file >= 3);
	if (dir < 3 || file < 3) return;
	const auto change = [&](uint64_t fd, const char *name, unsigned mode) {
		return probe.raw(53 /* fchmodat */, fd, probe.writePath(name), mode);
	};

	// A chmod is not subject to umask. Verify both the open inode and
	// the host upper so returning success without updating it cannot pass.
	const auto mask = probe.raw(166 /* umask */, 0077);
	CHECK_EQ(change(dir, "alpha.txt", 0664), 0);
	CHECK_EQ(probe.statFd(file), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0664u);
	CHECK_EQ(static_cast<unsigned>(fs::status(data / "alpha.txt").permissions()) & 0777u, 0664u);
	CHECK_EQ(change(dir, "alias", 0), 0);
	CHECK_EQ(probe.statPath("/data/alpha.txt"), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0u);
	CHECK_EQ(probe.raw(439, file, probe.writePath(""), 0, kAtEmptyPath), 0);
	CHECK_EQ(probe.raw(439, file, probe.writePath(""), kROk, kAtEmptyPath), -kEacces);
	CHECK_EQ(change(kBadFd, "/data/alpha.txt", 0600), 0);
	CHECK_EQ(probe.statFd(file), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0600u);
	CHECK_EQ(change(0xffffff9cu /* 32-bit AT_FDCWD */, "data", 0750), 0);
	CHECK_EQ(probe.statFd(dir), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0750u);
	CHECK_EQ(probe.raw(166, mask), 0077);

	CHECK_EQ(change(dir, "absent", 0600), -kEnoent);
	CHECK_EQ(change(dir, "", 0600), -kEnoent);
	CHECK_EQ(change(file, "alpha.txt", 0600), -kEnotdir);
	CHECK_EQ(change(kBadFd, "alpha.txt", 0600), -kEbadf);
	CHECK_EQ(probe.raw(53, dir, 0, 0600), -14 /* EFAULT */);
	CHECK_EQ(change(dir, "/system/etc/ro.txt", 0600), -kErofs);
	CHECK_EQ(change(dir, "/dev/null", 0600), -kErofs);
	CHECK_EQ(change(dir, "/", 0600), -kEacces);
	CHECK_EQ(change(dir, "outside", 0600), -kEnoent);
	CHECK_EQ(change(dir, "shared-inode", 0600), -kEacces);
	CHECK_EQ(change(dir, "alpha.txt", 04755), -kEacces);
	CHECK_EQ(probe.statFd(file), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 07777u, 0600u);
	CHECK(!fs::exists(data / "absent"));
	CHECK(!fs::exists(fs::path(tree.sandbox) / "system/etc/ro.txt"));
	CHECK(fs::status(lower).permissions() == original);
	CHECK_EQ(probe.closeFd(file), 0);
	CHECK_EQ(probe.closeFd(dir), 0);
}

void checkProcDirectory(VfsProbe &probe, const char *path, uint8_t type)
{
	const auto dir = probe.raw(56 /* openat */, kAtFdcwd, probe.writePath(path), kO_Directory);
	CHECK(dir >= 3);
	if (dir < 3) return;

	// F_DUPFD leaves a hole. The directory must include itself, report the
	// actual descriptor numbers in numeric order and refresh on rewind.
	const auto scan = [&](int64_t other) {
		const auto count = probe.raw(61 /* getdents64 */, dir, probe.data, kReadBufferSize);
		CHECK(count > 0 && count <= static_cast<int64_t>(kReadBufferSize));
		if (count <= 0 || count > static_cast<int64_t>(kReadBufferSize)) return;
		const auto bytes = probe.dataString(count);
		std::vector<std::string> names;
		for (size_t at = 0; at < bytes.size();)
		{
			const auto left = bytes.size() - at;
			CHECK(left > kDirent64HeaderSize);
			if (left <= kDirent64HeaderSize) return;
			uint16_t size = 0;
			std::memcpy(&size, bytes.data() + at + 16, sizeof(size));
			CHECK(size > kDirent64HeaderSize && size <= left);
			if (size <= kDirent64HeaderSize || size > left) return;
			const auto start = at + kDirent64HeaderSize;
			const auto end = bytes.find('\0', start);
			CHECK(end < at + size);
			if (end >= at + size) return;
			names.emplace_back(bytes.substr(start, end - start));
			CHECK_EQ(bytes[at + 18], names.size() <= 2 ? kDtDir : type);
			at += size;
		}
		std::vector<std::string> expected{ ".", ".." };
		for (int64_t fd = 0; fd <= dir; ++fd)
		{
			if (probe.raw(25, fd, F_GETFD) >= 0) expected.push_back(std::to_string(fd));
		}
		if (other >= 0) expected.push_back(std::to_string(other));
		CHECK(names == expected);
		CHECK_EQ(probe.raw(61, dir, probe.data, kReadBufferSize), 0);
	};

	CHECK_EQ(probe.raw(61, dir, 0, 1), -EINVAL);
	CHECK_EQ(probe.raw(61, dir, 0, kReadBufferSize), -EFAULT);
	const auto copy = probe.raw(25 /* fcntl */, dir, F_DUPFD, 101);
	CHECK_EQ(copy, 101);
	scan(copy);
	int64_t status_fd = -1;
	CHECK(contains(probe.readWhole("/proc/self/status", status_fd), "FDSize:\t128\n"));
	if (copy >= 0) CHECK_EQ(probe.closeFd(copy), 0);
	CHECK_EQ(probe.lseekFd(dir, 0, kSeekSet), 0);
	scan(-1);
	CHECK_EQ(probe.closeFd(dir), 0);
}

void checkProcDescriptors(VfsProbe &probe)
{
	checkProcDirectory(probe, "/proc/self/fd", kDtLnk);
	checkProcDirectory(probe, "/proc/self/fdinfo", kDtReg);

	const auto pid = std::to_string(kPid);
	const auto thread = pid + "/task/" + std::to_string(kTid);
	const auto readlink = [&](const std::string &name) {
		return probe.raw(78 /* readlinkat */, kAtFdcwd, probe.writePath(name), probe.data, 256);
	};
	CHECK_EQ(readlink("/proc/thread-self"), thread.size());
	CHECK_TEXT(probe.dataString(thread.size()), thread);
	CHECK_EQ(readlink("/proc/" + pid), -kEinval);

	const auto fd = probe.raw(56 /* openat */, kAtFdcwd, probe.writePath("/data/alpha.txt"), kO_RdWr | O_CLOEXEC);
	CHECK(fd >= 3);
	if (fd < 3) return;
	const auto number = std::to_string(fd);
	const auto link = "/proc/self/fd/" + number;
	const auto info = "/proc/self/fdinfo/" + number;
	// 2^64 must not wrap to descriptor zero.
	for (const std::string &invalid : { "0" + number, "+" + number, std::string("18446744073709551616") })
	{
		CHECK_EQ(readlink("/proc/self/fd/" + invalid), -kEnoent);
		CHECK_EQ(probe.raw(56, kAtFdcwd, probe.writePath("/proc/self/fdinfo/" + invalid), 0), -kEnoent);
	}
	CHECK_EQ(probe.statFd(fd), 0);
	const auto ino = probe.statU64(8);
	CHECK_EQ(probe.raw(79 /* newfstatat */, kAtFdcwd, probe.writePath(link), probe.stat_buffer, 0), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfreg);
	CHECK_EQ(probe.statU64(8), ino);
	CHECK_EQ(probe.raw(79, kAtFdcwd, probe.writePath(link), probe.stat_buffer, AT_SYMLINK_NOFOLLOW), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIflnk);
	CHECK_EQ(probe.statU64(kStatSizeOffset), 64);
	CHECK_EQ(readlink("/proc/" + pid + "/fd/" + number), sizeof("/data/alpha.txt") - 1);
	CHECK_TEXT(probe.dataString(sizeof("/data/alpha.txt") - 1), "/data/alpha.txt");

	CHECK_EQ(probe.raw(56, kAtFdcwd, probe.writePath(link), runtime::vfs::kONoFollow), -ELOOP);
	CHECK_EQ(probe.raw(48, kAtFdcwd, probe.writePath(link), kROk), 0);
	const auto reopened = probe.raw(56, kAtFdcwd, probe.writePath(link), O_CLOEXEC);
	CHECK(reopened >= 3);
	if (reopened >= 3)
	{
		CHECK_EQ(probe.statFd(reopened), 0);
		CHECK_EQ(probe.statU64(8), ino);
		CHECK_EQ(probe.raw(25, reopened, F_GETFD), FD_CLOEXEC);
		CHECK_EQ(probe.readFd(reopened, 2), 2);
		CHECK_TEXT(probe.dataString(2), "al");
		CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 0);
		CHECK_EQ(probe.closeFd(reopened), 0);
	}

	const auto copy = probe.raw(23 /* dup */, fd);
	const auto stream = probe.raw(56, kAtFdcwd, probe.writePath(info), kO_RdOnly);
	CHECK(copy >= 3 && stream >= 3);
	if (copy >= 3 && stream >= 3)
	{
		CHECK_EQ(probe.statFd(stream), 0);
		CHECK_EQ(probe.statU64(kStatSizeOffset), 0);
		CHECK_EQ(probe.raw(25, fd, F_GETFD), FD_CLOEXEC);
		CHECK_EQ(probe.raw(25, copy, F_GETFD), 0);
		const auto expectInfo = [&](const std::string &text, int64_t target, int pos, bool cloexec) {
			const auto flags = probe.raw(25, target, F_GETFL);
			CHECK(flags >= 0);
			char prefix[80];
			std::snprintf(prefix, sizeof(prefix), "pos:\t%d\nflags:\t0%llo\n", pos,
				static_cast<unsigned long long>(flags | (cloexec ? O_CLOEXEC : 0)));
			CHECK(text.starts_with(prefix));
			CHECK_EQ(probe.statFd(target), 0);
			CHECK(contains(text, "\nino:\t" + std::to_string(probe.statU64(8)) + "\n"));
		};

		// A short read must not splice the cursor from a later snapshot.
		CHECK_EQ(probe.raw(63 /* read */, stream, probe.data, 4), 4);
		const auto first = probe.dataString(4);
		CHECK_EQ(probe.readFd(copy, 3), 3);
		const auto rest = probe.readFd(stream, 256);
		CHECK(rest > 0);
		if (rest > 0) expectInfo(first + probe.dataString(rest), fd, 0, true);
		CHECK_EQ(probe.readFd(stream, 256), 0);
		const auto count = probe.raw(67 /* pread64 */, stream, probe.data, 256, 0);
		CHECK(count > 0);
		if (count > 0) expectInfo(probe.dataString(count), fd, 3, true);
		CHECK_EQ(probe.lseekFd(stream, 0, kSeekCur), 4 + rest);
		int64_t alias_info;
		const auto alias = probe.readWhole("/proc/thread-self/fdinfo/" + std::to_string(copy), alias_info);
		CHECK(alias_info >= 3);
		expectInfo(alias, copy, 3, false);

		CHECK_EQ(probe.raw(25, fd, F_SETFD, 0), 0);
		CHECK_EQ(probe.lseekFd(stream, 0, kSeekSet), 0);
		const auto refreshed = probe.readFd(stream, 256);
		CHECK(refreshed > 0);
		if (refreshed > 0) expectInfo(probe.dataString(refreshed), fd, 3, false);

		// An fdinfo stream names a slot. Its target can disappear while a
		// duplicate still owns the old file description, then be replaced.
		CHECK_EQ(probe.closeFd(fd), 0);
		CHECK_EQ(readlink(link), -kEnoent);
		CHECK_EQ(probe.raw(56, kAtFdcwd, probe.writePath(info), 0), -kEnoent);
		CHECK_EQ(probe.lseekFd(stream, 0, kSeekSet), 0);
		CHECK_EQ(probe.raw(63, stream, probe.data, 256), -kEnoent);
		const auto next = probe.openPath("/data/beta.txt", kO_RdWr);
		CHECK_EQ(next, fd);
		if (next >= 3)
		{
			CHECK_EQ(probe.statFd(next), 0);
			CHECK(probe.statU64(8) != ino);
			const auto replaced = probe.readFd(stream, 256);
			CHECK(replaced > 0);
			if (replaced > 0) expectInfo(probe.dataString(replaced), next, 0, false);
			CHECK_EQ(probe.closeFd(next), 0);
		}

		// A descriptor may point to its own fdinfo. Reading the position
		// must not seek the same stream recursively or consume its data.
		CHECK_EQ(probe.raw(24 /* dup3 */, stream, fd, O_CLOEXEC), fd);
		CHECK_EQ(probe.raw(62 /* lseek */, stream, 0, kSeekEnd), -kEinval);
		CHECK_EQ(probe.lseekFd(stream, 0, kSeekSet), 0);
		const auto self = probe.readFd(stream, 256);
		CHECK(self > 0);
		if (self > 0) expectInfo(probe.dataString(self), fd, 0, true);
		CHECK_EQ(probe.closeFd(fd), 0);
	}
	else CHECK_EQ(probe.closeFd(fd), 0);
	if (stream >= 3) CHECK_EQ(probe.closeFd(stream), 0);
	if (copy >= 3) CHECK_EQ(probe.closeFd(copy), 0);
}

void checkSocketOptionProbe(VfsProbe &probe)
{
	const auto descriptor = probe.openPath("/data/alpha.txt", kO_RdOnly);
	CHECK(descriptor >= 3);
	if (descriptor < 3) return;
	const auto fd = static_cast<uint64_t>(descriptor);
	const uint32_t original[] = { 0x1234, sizeof(uint32_t) };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, original, sizeof(original)));
	// getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &length)
	CHECK_EQ(probe.raw(209, fd, 1, 3, probe.data, probe.data + sizeof(uint32_t)), -88);
	uint32_t checked[2] = {};
	CHECK(readGuest(probe.instance, probe.data, checked, sizeof(checked)));
	CHECK_EQ(checked[0], original[0]);
	CHECK_EQ(checked[1], original[1]);
	CHECK_EQ(probe.raw(209, fd, 1, 3, 0, 0), -88);
	CHECK_EQ(probe.closeFd(descriptor), 0);
	CHECK_EQ(probe.raw(209, fd, 1, 3, 0, 0), -kEbadf);
}

void checkUnixSocket(VfsProbe &probe, uint32_t type)
{
	constexpr uint64_t socketNr = 198, connectNr = 203, getOptionNr = 209, fcntlNr = 25;
	CHECK_EQ(probe.raw(socketNr, AF_INET, type, 0), -ENOSYS);
	CHECK_EQ(probe.raw(socketNr, AF_UNIX, type, 99), -EPROTONOSUPPORT);
	CHECK_EQ(probe.raw(socketNr, AF_UNIX, type | 0x20, 0), -EINVAL);
	const auto fd = probe.raw(socketNr, AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	CHECK(fd >= 3);
	if (fd < 3) return;
	const uint64_t wide = static_cast<uint64_t>(fd) | (1ULL << 32);
	CHECK_EQ(probe.raw(fcntlNr, wide, F_GETFD), FD_CLOEXEC);
	CHECK_EQ(probe.raw(63, wide, probe.data, 1), type == SOCK_DGRAM ? -EAGAIN : -EINVAL);
	CHECK_EQ(probe.raw(64, wide, probe.data, 1), -ENOTCONN);
	CHECK_EQ(probe.raw(fcntlNr, fd, F_GETFL), kO_RdWr | SOCK_NONBLOCK);
	CHECK_EQ(probe.statFd(fd), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset), S_IFSOCK | 0777);
	const auto inode = probe.statU64(8);
	CHECK(inode != 0);
	const auto link = "socket:[" + std::to_string(inode) + "]";
	const auto path = probe.writePath("/proc/self/fd/" + std::to_string(fd));
	CHECK_EQ(probe.raw(78 /* readlinkat */, kAtFdcwd, path, probe.data, 64), link.size());
	CHECK(probe.dataString(link.size()) == link);

	const auto length = probe.data + sizeof(uint32_t);
	const auto option = [&](int name, uint32_t size, uint32_t expected) {
		uint32_t words[] = { 0xaaaaaaaa, size };
		CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, words, sizeof(words)));
		CHECK_EQ(probe.raw(getOptionNr, fd, SOL_SOCKET, name, probe.data, length), 0);
		CHECK(readGuest(probe.instance, probe.data, words, sizeof(words)));
		CHECK_EQ(words[0], expected);
		CHECK_EQ(words[1], size > 4 ? 4 : size);
	};
	option(SO_TYPE, 1, 0xaaaaaa00 | type);
	option(SO_TYPE, 4, type);
	option(SO_DOMAIN, 8, AF_UNIX);
	option(SO_PROTOCOL, 4, 0);
	option(SO_ERROR, 4, 0);
	option(SO_TYPE, 0, 0xaaaaaaaa);
	uint32_t capacity = 8;
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ length }, &capacity, sizeof(capacity)));
	CHECK_EQ(probe.raw(getOptionNr, fd, SOL_SOCKET, SO_TYPE, 0, length), -EFAULT);
	CHECK(readGuest(probe.instance, length, &capacity, sizeof(capacity)));
	CHECK_EQ(capacity, 8);
	CHECK_EQ(probe.raw(getOptionNr, fd, SOL_SOCKET, SO_TYPE, length, length), 0);
	CHECK(readGuest(probe.instance, length, &capacity, sizeof(capacity)));
	CHECK_EQ(capacity, 4);
	CHECK_EQ(probe.raw(204 /* getsockname */, fd, probe.data, length), 0);
	uint16_t family = 0;
	CHECK(readGuest(probe.instance, probe.data, &family, sizeof(family)));
	CHECK(readGuest(probe.instance, length, &capacity, sizeof(capacity)));
	CHECK_EQ(capacity, sizeof(family));
	CHECK_EQ(family, AF_UNIX);
	CHECK_EQ(probe.raw(205 /* getpeername */, fd, probe.data, length), -ENOTCONN);
	CHECK_EQ(probe.raw(getOptionNr, fd, SOL_SOCKET, SO_TYPE, probe.data, 0), -EFAULT);

	// Use the same sockaddr_un bytes twice. The shorter address ends before
	// ".txt" without a terminator, so scanning past addrlen would find a file.
	constexpr char address[] = "\1\0/data/alpha.txt";
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, address, sizeof(address)));
	CHECK_EQ(probe.raw(connectNr, fd, probe.data, sizeof(address) - sizeof(".txt")), -ENOENT);
	CHECK_EQ(probe.raw(connectNr, fd, probe.data, sizeof(address)), -ECONNREFUSED);
	CHECK_EQ(probe.raw(connectNr, fd, probe.data, 2), -EINVAL);
	CHECK_EQ(probe.raw(connectNr, fd, probe.data, 129), -EINVAL);
	CHECK_EQ(probe.raw(connectNr, fd, 0, sizeof(address)), -EFAULT);
	constexpr char abstract[] = "\1\0\0no-listener";
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, abstract, sizeof(abstract)));
	CHECK_EQ(probe.raw(connectNr, fd, probe.data, sizeof(abstract) - 1), -ECONNREFUSED);
	CHECK_EQ(probe.raw(63 /* read */, fd, probe.data, 1), type == SOCK_DGRAM ? -EAGAIN : -EINVAL);
	CHECK_EQ(probe.raw(64 /* write */, fd, probe.data, 1), -ENOTCONN);

	const auto copy = probe.raw(23 /* dup */, wide);
	CHECK(copy >= 3 && copy != fd);
	if (copy >= 3)
	{
		CHECK_EQ(probe.raw(fcntlNr, copy, F_GETFD), 0);
		CHECK_EQ(probe.raw(fcntlNr, copy, F_SETFL, 0), 0);
		CHECK_EQ(probe.raw(fcntlNr, fd, F_GETFL), kO_RdWr);
		CHECK_EQ(probe.closeFd(copy), 0);
	}
	CHECK_EQ(probe.raw(64, fd, 0, 0), -ENOTCONN);
	CHECK_EQ(probe.raw(64, fd, 0, 8), -ENOTCONN);
	CHECK_EQ(probe.raw(66 /* writev */, fd, 0, 1), -EFAULT);
	const uint64_t vectors[] = { 0, 0, 0, 4 };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, vectors, sizeof(vectors)));
	CHECK_EQ(probe.raw(66, fd, probe.data, 1), 0);
	CHECK_EQ(probe.raw(66, fd, probe.data, 2), -ENOTCONN);
	CHECK_EQ(probe.raw(63, fd, probe.data, 0), 0);
	if (type == SOCK_DGRAM) CHECK_EQ(probe.raw(63, fd, probe.data, 1), -ENOSYS);
	CHECK_EQ(probe.raw(62 /* lseek */, fd, 0, 0), -ESPIPE);
	CHECK_EQ(probe.raw(44 /* fstatfs */, wide, probe.stat_buffer), 0);
	CHECK_EQ(probe.statU64(0), 0x534f434b);
	CHECK_EQ(probe.raw(57 /* close */, wide), 0);
	CHECK_EQ(probe.raw(connectNr, fd, probe.data, sizeof(abstract) - 1), -EBADF);
}

void checkLogWriter(VfsProbe &probe)
{
	constexpr uint64_t socketNr = 198, connectNr = 203, peerNr = 205, writevNr = 66;
	constexpr char address[] = "\1\0/dev/socket/logdw";
	constexpr uint32_t logd = 1036; // AID_LOGD
	CHECK_EQ(probe.statPath(address + 2), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset), S_IFSOCK | 0222);
	CHECK_EQ(probe.statU32(kStatUidOffset), logd);
	CHECK_EQ(probe.statU32(kStatGidOffset), logd);
	CHECK_EQ(probe.raw(56 /* openat */, kAtFdcwd, probe.path, kO_WrOnly), -ENXIO);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.path }, address, sizeof(address)));
	const auto stream = probe.raw(socketNr, AF_UNIX, SOCK_STREAM);
	CHECK(stream >= 3);
	if (stream >= 3)
	{
		CHECK_EQ(probe.raw(connectNr, stream, probe.path, sizeof(address)), -EPROTOTYPE);
		CHECK_EQ(probe.closeFd(stream), 0);
	}
	const auto fd = probe.raw(socketNr, AF_UNIX, SOCK_DGRAM);
	CHECK(fd >= 3);
	if (fd < 3) return;
	const auto copy = probe.raw(23 /* dup */, fd);
	CHECK(copy >= 3);
	if (copy < 3)
	{
		CHECK_EQ(probe.closeFd(fd), 0);
		return;
	}
	CHECK_EQ(probe.raw(connectNr, fd, probe.path, sizeof(address) - 1), 0);
	uint32_t length = sizeof(address);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, &length, sizeof(length)));
	CHECK_EQ(probe.raw(peerNr, copy, probe.data, probe.pair), 0);
	CHECK(readGuest(probe.instance, probe.pair, &length, sizeof(length)));
	CHECK_EQ(length, sizeof(address));
	CHECK(probe.dataString(sizeof(address)) == std::string(address, sizeof(address)));

	// AOSP LogListener accepts one packed header and up to 4068 payload
	// bytes per datagram. The sender still reports the full writev length.
	constexpr uint8_t header[] = { 2, 0x34, 0x12, 4, 3, 2, 1, 8, 7, 6, 5 }; // LOG_ID_EVENTS
	constexpr size_t payloadLimit = 4068;
	std::vector<uint8_t> payload(payloadLimit + 1, 0x51);
	payload.front() = 0;
	payload[payloadLimit - 1] = 0xe7;
	const auto sent = sizeof(header) + payload.size();
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.path }, header, sizeof(header)));
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, payload.data(), payload.size()));
	const uint64_t vectors[] = { probe.path, sizeof(header), probe.data, payload.size(), 0, 1 };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, vectors, sizeof(vectors)));
	auto &log = probe.instance.vfs().androidLog();
	CHECK_EQ(probe.raw(writevNr, copy, probe.pair, 2), sent);
	const auto record = log.latest();
	CHECK(record.has_value());
	if (record)
	{
		CHECK_EQ(record->id, 2);
		CHECK_EQ(record->tid, 0x1234);
		CHECK_EQ(record->sec, 0x01020304);
		CHECK_EQ(record->nsec, 0x05060708);
		payload.pop_back();
		CHECK(record->payload == payload);
	}
	// A bad trailing vector invalidates the entire send, even beyond the
	// receive limit. Malformed datagrams are delivered but not logged.
	CHECK_EQ(probe.raw(writevNr, fd, probe.pair, 3), -EFAULT);
	CHECK_EQ(probe.raw(64 /* write */, fd, probe.path, sizeof(header)), sizeof(header));
	const uint8_t invalidId = 0xff;
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.path }, &invalidId, sizeof(invalidId)));
	CHECK_EQ(probe.raw(writevNr, fd, probe.pair, 2), sent);
	const auto after = log.latest();
	CHECK(record && after && record->sequence == after->sequence);

	const uint8_t packet[] = { 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 't', 0, 'm', 0 };
	CHECK_EQ(probe.writeFd(fd, packet, sizeof(packet)), sizeof(packet));
	const auto second = log.latest();
	CHECK(record && second && second->sequence == record->sequence + 1);
	CHECK(second && second->payload == std::vector<uint8_t>(packet + sizeof(header), std::end(packet)));

	const uint16_t disconnect = AF_UNSPEC;
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.path }, &disconnect, sizeof(disconnect)));
	CHECK_EQ(probe.raw(connectNr, copy, probe.path, sizeof(disconnect)), 0);
	CHECK_EQ(probe.raw(peerNr, fd, probe.data, probe.pair), -ENOTCONN);
	CHECK_EQ(probe.raw(writevNr, fd, probe.pair, 2), -ENOTCONN);
	CHECK_EQ(probe.closeFd(copy), 0);
	CHECK_EQ(probe.closeFd(fd), 0);

	auto isolated = RuntimeInstance::create();
	CHECK_RESULT(isolated);
	if (isolated.ok()) CHECK(!isolated.value()->vfs().androidLog().latest());
}

void checkBadDirfds(VfsProbe &probe)
{
	// A regular descriptor is not a directory.
	const int64_t file_fd = probe.openPath("/data/alpha.txt", kO_RdOnly);
	CHECK(file_fd >= 3);
	if (file_fd >= 3)
	{
		probe.writePath("x");
		expectError(probe, "openat(regular fd)",
			guestCall(probe, probe.functions.openat,
				{ static_cast<uint64_t>(file_fd), probe.path, kO_RdOnly, 0 }),
			kEnotdir);
		probe.writePath("x");
		expectError(probe, "fstatat(regular fd)",
			guestCall(probe, probe.functions.fstatat,
				{ static_cast<uint64_t>(file_fd), probe.path, probe.stat_buffer, 0 }),
			kEnotdir);
		CHECK_EQ(probe.closeFd(file_fd), 0);
	}

	// An unopened descriptor is EBADF.
	probe.writePath("x");
	expectError(probe, "openat(closed fd)",
		guestCall(probe, probe.functions.openat,
			{ static_cast<uint64_t>(kBadFd), probe.path, kO_RdOnly, 0 }),
		kEbadf);
	probe.writePath("x");
	expectError(probe, "mkdirat(closed fd)",
		guestCall(probe, probe.functions.mkdirat,
			{ static_cast<uint64_t>(kBadFd), probe.path, 0700 }),
		kEbadf);
}

void checkCrossMountRename(VfsProbe &probe)
{
	const int64_t data_fd = probe.openPath("/data", kO_RdOnly | kO_Directory);
	CHECK(data_fd >= 3);
	if (data_fd >= 3)
	{
		probe.writePath("alpha.txt");
		probe.writePath2("/dev/alpha.txt");
		const int64_t result = probe.raw(38 /* renameat */,
			static_cast<uint64_t>(data_fd), probe.path, kAtFdcwd, probe.path2);
		std::printf("  renameat(/data, alpha.txt -> /dev/alpha.txt) = %lld\n",
			static_cast<long long>(result));
		CHECK_EQ(result, -kExdev);
		CHECK_EQ(probe.closeFd(data_fd), 0);
	}

	// A source that only exists in the lower layer answers EROFS through the
	// dirfd route too.
	const int64_t system_fd = probe.openPath("/system", kO_RdOnly | kO_Directory);
	CHECK(system_fd >= 3);
	if (system_fd >= 3)
	{
		probe.writePath("shared.txt");
		probe.writePath2("/data/moved.txt");
		const int64_t result = probe.raw(38, static_cast<uint64_t>(system_fd), probe.path,
			kAtFdcwd, probe.path2);
		CHECK_EQ(result, -kErofs);
		CHECK_EQ(probe.closeFd(system_fd), 0);
	}
}

} // namespace

int main()
{
	Tree tree;
	tree.root = (fs::temp_directory_path() /
		     ("duckemu-vfs-dirfd-root-" + std::to_string(::getpid())))
		     .string();
	tree.sandbox = (fs::temp_directory_path() /
			("duckemu-vfs-dirfd-box-" + std::to_string(::getpid())))
			.string();
	if (!prepare(tree))
	{
		std::fprintf(stderr, "cannot prepare the dirfd fixture\n");
		return test::finish("10e_vfs_dirfd");
	}

	auto created = RuntimeInstance::create(baseConfig(tree));
	CHECK_RESULT(created);
	if (created.ok())
	{
		VfsProbe probe(*created.value());
		if (prepareVfsProbe(probe, romLibc()) &&
			prepareRawSyscalls(probe, std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so"))
		{
			checkProcDescriptors(probe);
			checkDirfdWidth(probe);
			checkDirectoryRelative(probe);
			checkBadDirfds(probe);
			checkCrossMountRename(probe);
			checkPermissions(probe, tree);
			checkSocketOptionProbe(probe);
			checkUnixSocket(probe, SOCK_DGRAM);
			checkUnixSocket(probe, SOCK_STREAM);
			checkLogWriter(probe);
			checkDirectoryAccessFd(probe, tree);
		}
	}

	std::error_code ignored;
	fs::remove_all(tree.root, ignored);
	fs::remove_all(tree.sandbox, ignored);
	return test::finish("10e_vfs_dirfd");
}
