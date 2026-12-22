// SPDX-License-Identifier: GPL-2.0-only
// M10 S2 gate: identity and open description are separate.
//   - two opens of one path have independent offsets
//   - dup shares the description (and therefore the offset)
//   - pread/pwrite use their own offset and never move the description
//   - O_APPEND survives into fcntl(F_GETFL) and ignores lseek
//   - stdio are real descriptor-table entries (close keeps them, dup works)
//   - open errors keep ENOENT/EISDIR/EROFS/EEXIST instead of collapsing to
//     EACCES; O_CREAT on a lower-only path copies up

#include <chrono>
#include <cstdint>
#include <future>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#include "runtime/instance/runtime_instance.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/svc/syscall_numbers.hpp"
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
namespace runtime_vfs = duckemu::runtime::vfs;

constexpr uint32_t kPid = 1000;
constexpr uint32_t kTid = 1;
constexpr uint64_t kOAppendFlag = 0x400;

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
	fs::create_directories(fs::path(tree.sandbox) / "data/local", error);
	if (error)
	{
		return false;
	}
	{
		std::ofstream file(fs::path(tree.root) / "system" / "etc" / "ro.txt");
		file << "ro-data";
	}
	{
		std::ofstream file(fs::path(tree.sandbox) / "data" / "seed.txt");
		file << "0123456789";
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

void expectErrno(VfsProbe &probe, const char *what, int64_t result, int expected)
{
	const int observed = probe.guestErrno();
	std::printf("  %s = %lld errno=%d\n", what, static_cast<long long>(result), observed);
	CHECK_EQ(result, -1);
	CHECK_EQ(observed, expected);
}

void checkIndependentOffsets(VfsProbe &probe)
{
	const int64_t first = probe.openPath("/data/seed.txt", kO_RdOnly);
	const int64_t second = probe.openPath("/data/seed.txt", kO_RdOnly);
	CHECK(first >= 3);
	CHECK(second >= 3);
	if (first < 3 || second < 3)
	{
		return;
	}
	CHECK_EQ(probe.readFd(first, 4), 4);
	CHECK(probe.dataString(4) == "0123");
	// The second open starts at its own offset 0, not at the first's 4.
	CHECK_EQ(probe.readFd(second, 4), 4);
	CHECK(probe.dataString(4) == "0123");

	const int64_t copy = static_cast<int64_t>(
		callGuest(probe.instance, probe.functions.dup, { static_cast<uint64_t>(first) }));
	CHECK(copy >= 3);
	if (copy >= 3)
	{
		// dup shares the description: the next bytes are 4..5 and 6..7.
		CHECK_EQ(probe.readFd(first, 2), 2);
		CHECK(probe.dataString(2) == "45");
		CHECK_EQ(probe.readFd(copy, 2), 2);
		CHECK(probe.dataString(2) == "67");
		// A seek through the copy moves the original too.
		CHECK_EQ(probe.lseekFd(copy, 0, kSeekSet), 0);
		CHECK_EQ(probe.readFd(first, 1), 1);
		CHECK(probe.dataString(1) == "0");
		CHECK_EQ(probe.closeFd(copy), 0);
	}
	CHECK_EQ(probe.closeFd(first), 0);
	CHECK_EQ(probe.closeFd(second), 0);
}

void checkPositionalIo(VfsProbe &probe)
{
	const int64_t fd = probe.openPath("/data/local/io.txt", kO_RdWr | kO_Creat, 0600);
	CHECK(fd >= 3);
	if (fd < 3)
	{
		return;
	}

	CHECK_EQ(probe.pwriteFd(fd, "ABCDEFGH", 8, 4), 8);
	// pwrite leaves the description offset alone.
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 0);
	CHECK_EQ(probe.preadFd(fd, 4, 8), 8);
	CHECK(probe.dataString(8) == "ABCDEFGH");
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 0);

	CHECK_EQ(probe.statFd(fd), 0);
	CHECK_EQ(probe.statU64(kStatSizeOffset), 12u);

	// The hole before the first pwrite reads as zeroes.
	CHECK_EQ(probe.preadFd(fd, 0, 4), 4);
	CHECK(probe.dataString(4) == std::string(4, '\0'));

	// A plain write uses the description offset (still 0).
	CHECK_EQ(probe.writeFd(fd, "Z", 1), 1);
	CHECK_EQ(probe.preadFd(fd, 0, 1), 1);
	CHECK(probe.dataString(1) == "Z");

	// pwrite on a read-only description is EBADF, not a read-only mount.
	const int64_t read_only = probe.openPath("/data/seed.txt", kO_RdOnly);
	CHECK(read_only >= 3);
	if (read_only >= 3)
	{
		expectErrno(probe, "pwrite(O_RDONLY fd)", probe.pwriteFd(read_only, "x", 1, 0),
			kEbadf);
		CHECK_EQ(probe.closeFd(read_only), 0);
	}

	// pwrite on a pipe answers ESPIPE.
	CHECK_EQ(callGuest(probe.instance, probe.functions.pipe2, { probe.pair, 0 }), 0);
	uint32_t read_end = 0;
	uint32_t write_end = 0;
	CHECK_RESULT(
		probe.instance.readMemory(GuestVA{ probe.pair }, &read_end, sizeof(read_end)));
	CHECK_RESULT(
		probe.instance.readMemory(GuestVA{ probe.pair + 4 }, &write_end, sizeof(write_end)));
	if (write_end >= 3)
	{
		expectErrno(probe, "pwrite(pipe)",
			probe.pwriteFd(static_cast<int64_t>(write_end), "x", 1, 0), kEspipe);
	}
	if (read_end >= 3)
	{
		CHECK_EQ(probe.closeFd(read_end), 0);
	}
	if (write_end >= 3)
	{
		CHECK_EQ(probe.closeFd(write_end), 0);
	}

	CHECK_EQ(probe.closeFd(fd), 0);
}

void checkTransferFaults(VfsProbe &probe)
{
	constexpr auto name = "/data/transfer-faults.bin";
	const auto fd = probe.openPath(name, kO_RdWr | kO_Creat | kO_Excl, 0600);
	CHECK(fd >= 3);
	if (fd < 3) return;
	CHECK_EQ(probe.pwriteFd(fd, "0123456789", 10, 0), 10);
	const auto copy = probe.raw(svc::kSysDup, fd);
	CHECK(copy >= 3);
	if (copy >= 3)
	{
		CHECK_EQ(probe.raw(svc::kSysRead, fd, 0, 4), -svc::kEfault);
		CHECK_EQ(probe.lseekFd(copy, 0, kSeekCur), 0);
		CHECK_EQ(probe.raw(svc::kSysRead, copy, probe.data, 2), 2);
		CHECK(probe.dataString(2) == "01");
		CHECK_EQ(probe.closeFd(copy), 0);
	}

	// The first two bytes are accessible. The next page must neither
	// receive file data nor contribute bytes to writes when inaccessible.
	static_assert(kReadBufferSize >= 2 * kGuestPageSize);
	const auto boundary = probe.data + kGuestPageSize;
	const auto edge = boundary - 2;
	const auto atEdge = [&] {
		char bytes[4]{};
		CHECK_RESULT(probe.instance.readMemory(GuestVA{ edge }, bytes, sizeof(bytes)));
		return std::string(bytes, sizeof(bytes));
	};
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ edge }, "....", 4));
	CHECK_EQ(probe.raw(svc::kSysMprotect, boundary, kGuestPageSize, PermRead), 0);
	CHECK_EQ(probe.lseekFd(fd, 2, kSeekSet), 2);
	CHECK_EQ(probe.raw(svc::kSysRead, fd, edge, 4), 2);
	CHECK(atEdge() == "23..");
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 4);
	CHECK_EQ(probe.raw(svc::kSysPread64, fd, edge, 4, 6), 2);
	CHECK(atEdge() == "67..");
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 4);

	CHECK_EQ(probe.raw(svc::kSysMprotect, boundary, kGuestPageSize, PermNone), 0);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ edge }, "XY", 2));
	CHECK_EQ(probe.lseekFd(fd, 2, kSeekSet), 2);
	CHECK_EQ(probe.raw(svc::kSysWrite, fd, edge, 4), 2);
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 4);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ edge }, "UV", 2));
	CHECK_EQ(probe.raw(svc::kSysPwrite64, fd, edge, 4, 6), 2);
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 4);
	CHECK_EQ(probe.raw(svc::kSysMprotect, boundary, kGuestPageSize, PermReadWrite), 0);

	// An invalid length in a later iovec must fail before writing the first one.
	const uint64_t vectors[] = { edge, 2, probe.data, 1ULL << 63 };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, vectors, sizeof(vectors)));
	CHECK_EQ(probe.raw(svc::kSysWritev, fd, probe.pair, 2), -kEinval);
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 4);
	CHECK_EQ(probe.preadFd(fd, 0, 10), 10);
	CHECK(probe.dataString(10) == "01XY45UV89");

	CHECK_EQ(probe.raw(svc::kSysPread64, fd, 0, 0, UINT64_MAX), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysPwrite64, fd, 0, 0, UINT64_MAX), -kEinval);
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekEnd), 10);
	CHECK_EQ(probe.raw(svc::kSysRead, fd, 0, 1), 0);
	CHECK_EQ(probe.raw(svc::kSysPread64, fd, 0, 1, 10), 0);
	CHECK_EQ(probe.closeFd(fd), 0);

	const auto reader = probe.openPath(name, kO_RdOnly);
	CHECK(reader >= 3);
	if (reader >= 3)
	{
		CHECK_EQ(probe.raw(svc::kSysPwrite64, reader, 0, 0, 0), -kEbadf);
		CHECK_EQ(probe.raw(svc::kSysPwrite64, reader, 0, 1, 0), -kEbadf);
		CHECK_EQ(probe.closeFd(reader), 0);
	}
}

void checkAppendAndTruncate(VfsProbe &probe)
{
	const int64_t append = probe.openPath("/data/local/io.txt", kO_WrOnly | kO_Append);
	CHECK(append >= 3);
	if (append < 3)
	{
		return;
	}
	CHECK_EQ(probe.fcntlFd(append, kF_GetFl),
		static_cast<int64_t>(kO_WrOnly | kOAppendFlag));
	// O_APPEND ignores the seek position.
	CHECK_EQ(probe.lseekFd(append, 0, kSeekSet), 0);
	const auto peer = probe.openPath("/data/local/io.txt", kO_RdOnly);
	CHECK(peer >= 3);
	CHECK_EQ(probe.writeFd(append, "XY", 2), 2);
	CHECK_EQ(probe.lseekFd(append, 0, kSeekCur), 14);
	if (peer >= 3)
	{
		CHECK_EQ(probe.lseekFd(peer, 0, kSeekEnd), 14);
		CHECK_EQ(probe.closeFd(peer), 0);
	}
	CHECK_EQ(probe.closeFd(append), 0);

	const int64_t reader = probe.openPath("/data/local/io.txt", kO_RdOnly);
	CHECK(reader >= 3);
	if (reader >= 3)
	{
		CHECK_EQ(probe.preadFd(reader, 12, 2), 2);
		CHECK(probe.dataString(2) == "XY");
		CHECK_EQ(probe.closeFd(reader), 0);
	}

	// O_TRUNC only reaches the writable copy.
	const int64_t truncated =
		probe.openPath("/data/local/io.txt", kO_WrOnly | kO_Trunc);
	CHECK(truncated >= 3);
	if (truncated >= 3)
	{
		CHECK_EQ(probe.statFd(truncated), 0);
		CHECK_EQ(probe.statU64(kStatSizeOffset), 0u);
		CHECK_EQ(probe.closeFd(truncated), 0);
	}
}

void checkAccessFlags(VfsProbe &probe)
{
	const int64_t read_only = probe.openPath("/data/seed.txt", kO_RdOnly);
	CHECK(read_only >= 3);
	if (read_only >= 3)
	{
		CHECK_EQ(probe.fcntlFd(read_only, kF_GetFl), 0);
		CHECK_EQ(probe.closeFd(read_only), 0);
	}

	const int64_t write_only = probe.openPath("/data/local/flags.txt",
		kO_WrOnly | kO_Creat, 0600);
	CHECK(write_only >= 3);
	if (write_only >= 3)
	{
		CHECK_EQ(probe.fcntlFd(write_only, kF_GetFl), 1);
		CHECK_EQ(probe.closeFd(write_only), 0);
	}

	const int64_t read_write = probe.openPath("/data/local/flags.txt", kO_RdWr);
	CHECK(read_write >= 3);
	if (read_write >= 3)
	{
		CHECK_EQ(probe.fcntlFd(read_write, kF_GetFl), 2);
		CHECK_EQ(probe.closeFd(read_write), 0);
	}
}

void checkStdio(VfsProbe &probe)
{
	// close(1) succeeds and stdout stays usable.
	CHECK_EQ(probe.closeFd(1), 0);
	CHECK_EQ(probe.writeFd(1, "s", 1), 1);

	const int64_t copy = static_cast<int64_t>(
		callGuest(probe.instance, probe.functions.dup, { 1 }));
	CHECK(copy >= 3);
	if (copy >= 3)
	{
		CHECK_EQ(probe.fcntlFd(copy, kF_GetFl), 1);
		CHECK_EQ(probe.statFd(copy), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfchr);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0777, 0666u);
		// fstat(1) goes through fstatat(AT_EMPTY_PATH) inside bionic.
		CHECK_EQ(probe.statFd(1), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & kSIfmt, kSIfchr);
		// fsync(1) is a no-op success; lseek/read are ESPIPE/EBADF.
		CHECK_EQ(callGuest(probe.instance, probe.functions.fsync,
				 { static_cast<uint64_t>(copy) }),
			0);
		expectErrno(probe, "lseek(stdout)",
			probe.lseekFd(copy, 0, kSeekSet), kEspipe);
		CHECK(failed(probe.readFd(copy, 1)));
		CHECK_EQ(probe.guestErrno(), kEbadf);
		CHECK_EQ(probe.closeFd(copy), 0);
		constexpr uint64_t get_fd = 1;
		expectErrno(probe, "F_GETFD(closed stdout copy)", probe.fcntlFd(copy, get_fd), kEbadf);
		const auto reused = static_cast<int64_t>(callGuest(probe.instance, probe.functions.dup, { 1 }));
		CHECK_EQ(reused, copy);
		if (reused >= 3) CHECK_EQ(probe.closeFd(reused), 0);
	}

	// close(2) is likewise permanent and stderr keeps writing.
	CHECK_EQ(probe.closeFd(2), 0);
	CHECK_EQ(probe.writeFd(2, "e", 1), 1);
}

void checkErrorFidelity(VfsProbe &probe)
{
	// Missing file with a write intent.
	expectErrno(probe, "open(/data/nope.txt, O_WRONLY)",
		probe.openPath("/data/nope.txt", kO_WrOnly), kEnoent);

	// A directory opened for writing is EISDIR, not EACCES.
	expectErrno(probe, "open(/data, O_WRONLY)", probe.openPath("/data", kO_WrOnly),
		kEisdir);

	// Lower-only file: a write intent without O_CREAT is EROFS.
	expectErrno(probe, "open(ro.txt, O_WRONLY)",
		probe.openPath("/system/etc/ro.txt", kO_WrOnly), kErofs);
	expectErrno(probe, "open(ro.txt, O_WRONLY|O_TRUNC)",
		probe.openPath("/system/etc/ro.txt", kO_WrOnly | kO_Trunc), kErofs);

	// O_EXCL also consults the lower layer.
	expectErrno(probe, "open(ro.txt, O_CREAT|O_EXCL)",
		probe.openPath("/system/etc/ro.txt", kO_WrOnly | kO_Creat | kO_Excl, 0600),
		kEexist);

	// A new file in a lower-only directory goes to the writable tree.
	const int64_t copy_up = probe.openPath("/system/etc/copied.txt",
		kO_WrOnly | kO_Creat, 0600);
	CHECK(copy_up >= 3);
	if (copy_up >= 3)
	{
		CHECK_EQ(probe.writeFd(copy_up, "copy", 4), 4);
		CHECK_EQ(probe.closeFd(copy_up), 0);
	}
	int64_t read_fd = -1;
	CHECK(probe.readWhole("/system/etc/copied.txt", read_fd) == "copy");
	CHECK(probe.readWhole("/system/etc/ro.txt", read_fd) == "ro-data");
}

void checkCopyUp(VfsProbe &probe, const Tree &tree)
{
	const auto lower = fs::path(tree.root) / "system/etc";
	const auto upper = fs::path(tree.sandbox) / "system/etc";
	const auto open = [&](const char *name, uint64_t flags) {
		return probe.raw(svc::kSysOpenat, kAtFdcwd, probe.writePath(name), flags | kO_Creat, 0000);
	};
	const auto ro = open("/system/etc/ro.txt", kO_RdOnly);
	CHECK(ro >= 3);
	if (ro >= 3)
	{
		CHECK_EQ(probe.readFd(ro, 7), 7);
		CHECK(probe.dataString(7) == "ro-data");
		CHECK_EQ(probe.closeFd(ro), 0);
	}
	CHECK(!fs::exists(upper / "ro.txt"));
	CHECK_EQ(open("/system/etc", kO_WrOnly), -kEisdir);

	constexpr auto name = "/system/etc/append.txt";
	std::ofstream(lower / "append.txt") << "lower";
	fs::permissions(lower / "append.txt", fs::perms::owner_all);
	const auto append = open(name, kO_RdWr | kO_Append);
	CHECK(append >= 3);
	if (append >= 3)
	{
		CHECK_EQ(probe.statFd(append), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0700u);
		CHECK_EQ(probe.writeFd(append, "!", 1), 1);
		CHECK_EQ(probe.preadFd(append, 0, 6), 6);
		CHECK(probe.dataString(6) == "lower!");
		CHECK_EQ(probe.lseekFd(append, 0, kSeekCur), 6);
		CHECK_EQ(probe.raw(svc::kSysFtruncate, append, 2), 0);
		CHECK_EQ(probe.lseekFd(append, 0, kSeekCur), 6);
		CHECK_EQ(probe.writeFd(append, "!", 1), 1);
		CHECK_EQ(probe.lseekFd(append, 0, kSeekCur), 3);
		CHECK_EQ(probe.closeFd(append), 0);
	}
	int64_t fd = -1;
	CHECK(probe.readWhole(name, fd) == "lo!");
	CHECK_EQ(probe.raw(svc::kSysUnlinkat, kAtFdcwd, probe.writePath(name), 0), 0);
	// The removed lower name stays hidden while testing O_EXCL.
	const auto fresh = open(name, kO_WrOnly | kO_Excl);
	CHECK(fresh >= 3);
	if (fresh >= 3) CHECK_EQ(probe.closeFd(fresh), 0);
	CHECK_EQ(fs::file_size(lower / "append.txt"), 5u);

	std::ofstream(lower / "trim.txt") << "keep";
	fs::permissions(lower / "trim.txt", fs::perms::owner_read);
	CHECK_EQ(open("/system/etc/trim.txt", kO_WrOnly | kO_Trunc), -kEacces);
	CHECK(!fs::exists(upper / "trim.txt"));
	fs::permissions(lower / "trim.txt", fs::perms::owner_read | fs::perms::owner_write);
	const auto trim = open("/system/etc/trim.txt", kO_WrOnly | kO_Trunc);
	CHECK(trim >= 3);
	if (trim >= 3)
	{
		CHECK_EQ(probe.statFd(trim), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0600u);
		CHECK_EQ(probe.statU64(kStatSizeOffset), 0u);
		CHECK_EQ(probe.closeFd(trim), 0);
	}
	CHECK_EQ(fs::file_size(lower / "trim.txt"), 4u);

	fs::create_symlink("trim.txt", lower / "trim-link");
	CHECK_EQ(open("/system/etc/trim-link", kO_WrOnly), -kErofs);
	CHECK(!fs::exists(upper / "trim-link"));
	fs::create_symlink("missing.txt", lower / "missing-link");
	CHECK_EQ(open("/system/etc/missing-link", kO_WrOnly), -kErofs);
	CHECK(!fs::exists(upper / "missing-link"));
}

void checkMutableFileIdentity(VfsProbe &probe)
{
	auto &files = probe.instance.vfs();
	constexpr auto dir = "/data/dir1";
	constexpr auto path = "/data/dir1/inside";
	CHECK_RESULT(files.mkdir(kAtFdcwd, "/data/dir1/", 0700));
	const auto d = probe.openPath(dir, kO_RdOnly | kO_Directory);
	const auto fd = probe.openPath(path, kO_RdWr | kO_Creat | kO_Excl, 0600);
	const auto other = probe.openPath(path, kO_RdOnly);
	const auto alias = probe.raw(svc::kSysDup, fd);
	CHECK(d >= 3 && fd >= 3 && other >= 3 && alias >= 3);
	if (d < 3 || fd < 3 || other < 3 || alias < 3) return;
	CHECK((probe.fcntlFd(d, kF_GetFl) & kO_Directory) != 0);
	const auto lookup = [&](uint64_t base, std::string_view name) {
		return probe.raw(svc::kSysNewfstatat, base, probe.writePath(name), probe.stat_buffer);
	};
	for (const auto *name : { "inside/", "inside/.", "inside/../inside" })
		CHECK_EQ(lookup(d, name), -kEnotdir);
	CHECK_EQ(lookup(d, "absent/../inside"), -kEnoent);
	CHECK_EQ(lookup(d, "../dir1/inside"), 0);

	constexpr uint64_t set_flags = 4;
	CHECK_EQ(probe.writeFd(fd, "AB", 2), 2);
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekSet), 0);
	CHECK_EQ(probe.raw(svc::kSysFcntl, alias, set_flags, kO_Append), 0);
	CHECK((probe.fcntlFd(fd, kF_GetFl) & kO_Append) != 0);
	CHECK_EQ(probe.fcntlFd(other, kF_GetFl) & kO_Append, 0u);
	CHECK_EQ(probe.writeFd(alias, "Z", 1), 1);
	CHECK_EQ(probe.lseekFd(fd, 0, kSeekCur), 3);
	CHECK_EQ(probe.pwriteFd(fd, "Y", 1, 0), 1);
	CHECK_EQ(probe.lseekFd(alias, 0, kSeekCur), 3);
	CHECK_EQ(probe.readFd(other, 5), 4);
	CHECK(probe.dataString(4) == "ABZY");
	CHECK_EQ(probe.raw(svc::kSysFcntl, fd, set_flags, 0), 0);
	CHECK_EQ(probe.fcntlFd(alias, kF_GetFl) & kO_Append, 0u);
	CHECK_EQ(probe.lseekFd(alias, 0, kSeekSet), 0);
	CHECK_EQ(probe.writeFd(fd, "X", 1), 1);
	CHECK_EQ(probe.preadFd(other, 0, 5), 4);
	CHECK(probe.dataString(4) == "XBZY");

	const auto link = [&](int64_t number, std::string_view expected) {
		auto target = files.readLink(kAtFdcwd, "/proc/self/fd/" + std::to_string(number));
		CHECK_RESULT(target);
		if (target.ok()) CHECK(target.value() == expected);
	};
	constexpr uint64_t map_private = 2;
	const auto address = probe.raw(svc::kSysMmap, 0, kGuestPageSize, PermRead, map_private, fd, 0);
	CHECK(address > 0);
	link(fd, path);
	CHECK_RESULT(files.rename(kAtFdcwd, dir, kAtFdcwd, "/data/dir2"));
	link(d, "/data/dir2");
	link(alias, "/data/dir2/inside");
	CHECK_EQ(lookup(d, "inside"), 0);
	CHECK_EQ(lookup(kAtFdcwd, path), -kEnoent);
	CHECK_RESULT(files.rename(d, "inside", d, "moved"));
	CHECK_RESULT(files.unlink(d, "moved", false));
	constexpr auto removed = "/data/dir2/moved (deleted)";
	link(fd, removed);
	CHECK_EQ(probe.statFd(alias), 0);
	CHECK_EQ(probe.statU32(kStatNlinkOffset), 0u);
	for (const auto number : { fd, alias, other, d }) CHECK_EQ(probe.closeFd(number), 0);
	if (address > 0)
	{
		int64_t maps_fd = -1;
		const auto content = probe.readWhole("/proc/self/maps", maps_fd);
		CHECK(content.find(removed) != content.npos);
		CHECK_EQ(probe.raw(svc::kSysMunmap, address, kGuestPageSize), 0);
	}
}

void checkSyscallArguments(VfsProbe &probe)
{
	CHECK_EQ(probe.raw(svc::kSysPrlimit64, 0, 9999, 0, probe.data), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysGetrandom, probe.data, 0, 0), 0);
	for (const auto flags : { 1u << 20, 2u | 4u })
		for (const auto size : { 0, 1 })
			CHECK_EQ(probe.raw(svc::kSysGetrandom, probe.data, size, flags), -kEinval);
	constexpr uint64_t wait_private = 128, wake_private = 129;
	CHECK_EQ(probe.raw(svc::kSysFutex, probe.data + 1, wait_private, 1), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysFutex, probe.data + 1, wake_private, 1), -kEinval);
	CHECK_EQ(probe.raw(svc::kSysFutex, probe.data, wake_private, 1), 0);
}

void checkSymlinkQueries(VfsProbe &probe)
{
	constexpr uint64_t atNoFollow = 0x100;
	const auto readLink = [&](const char *path, std::string_view expected) {
		CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, "################", 16));
		const auto count = probe.raw(78 /* readlinkat */, kAtFdcwd, probe.writePath(path), probe.data, 16);
		CHECK_EQ(count, static_cast<int64_t>(expected.size()));
		CHECK(probe.dataString(expected.size() + 1) == std::string(expected) + "#");
	};
	readLink("/data/relative-link", "seed.txt");
	readLink("/data/absolute-link", "/data/seed.txt");
	readLink("/system/etc/lower-link", "ro.txt");
	readLink("/data/missing-link", "missing");
	const auto dir = probe.openPath("/data", kO_RdOnly | kO_Directory);
	CHECK(dir >= 3);
	if (dir >= 3)
	{
		CHECK_EQ(probe.raw(78, dir, probe.writePath("relative-link"), probe.data, 3), 3);
		CHECK(probe.dataString(3) == "see");
		CHECK_EQ(probe.closeFd(dir), 0);
	}
	CHECK_EQ(probe.raw(78, kAtFdcwd, probe.writePath("/data/seed.txt"), probe.data, 16), -kEinval);

	// A dangling link still exists and has its own mode bits.
	const auto missing = probe.writePath("/data/missing-link");
	CHECK_EQ(probe.raw(439 /* faccessat2 */, kAtFdcwd, missing, 0, 0), -kEnoent);
	CHECK_EQ(probe.raw(439, kAtFdcwd, missing, 0, atNoFollow), 0);
	CHECK_EQ(probe.raw(439, kAtFdcwd, missing, 7, atNoFollow), 0);
	const auto lower = probe.writePath("/system/etc/lower-link");
	CHECK_EQ(probe.raw(439, kAtFdcwd, lower, 5, atNoFollow), 0);
	CHECK_EQ(probe.raw(439, kAtFdcwd, lower, 2, atNoFollow), -kEacces);
}

void checkArm64Open(VfsProbe &probe, const Tree &tree)
{
	// Linux arm64 UAPI values from the NDK aarch64 asm/fcntl.h.
	constexpr uint64_t directory = 040000, nofollow = 0100000, largefile = 0400000;
	const auto openRaw = [&](const char *path, uint64_t flags, unsigned mode = 0) {
		return probe.raw(56, kAtFdcwd, probe.writePath(path), flags, mode);
	};
	for (const auto *path : { "/data/seed.txt", "/system/etc/ro.txt", "/dev/null" })
	{
		const auto bad = openRaw(path, directory);
		CHECK_EQ(bad, -kEnotdir);
		if (bad >= 0) CHECK_EQ(probe.closeFd(bad), 0);
		const auto good = openRaw(path, largefile);
		CHECK(good >= 3);
		if (good >= 0) CHECK_EQ(probe.closeFd(good), 0);
	}
	const auto base = fs::path(tree.sandbox) / "data";
	fs::create_symlink("/data/seed.txt", base / "absolute-link");
	fs::create_symlink("seed.txt", base / "relative-link");
	fs::create_symlink("missing", base / "missing-link");
	fs::create_symlink("ro.txt", fs::path(tree.root) / "system/etc/lower-link");
	checkSymlinkQueries(probe);
	for (const auto *path : { "/data/relative-link", "/data/absolute-link", "/system/etc/lower-link", "/data/missing-link" })
	{
		CHECK_EQ(probe.raw(79, kAtFdcwd, probe.writePath(path), probe.stat_buffer, 0x100), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0170000u, 0120000u);
		const auto fd = openRaw(path, nofollow);
		CHECK_EQ(fd, -40); // ELOOP
		if (fd >= 0) CHECK_EQ(probe.closeFd(fd), 0);
	}
	CHECK_EQ(probe.raw(79, kAtFdcwd, probe.writePath("/data/relative-link"), probe.stat_buffer, 0x100), 0);
	CHECK_EQ(probe.statU64(kStatSizeOffset), std::string("seed.txt").size());
	CHECK_EQ(probe.statPath("/data/relative-link"), 0);
	CHECK_EQ(probe.statU64(kStatSizeOffset), fs::file_size(base / "seed.txt"));
	const auto followed = openRaw("/data/absolute-link", 0);
	CHECK(followed >= 3);
	if (followed >= 3)
	{
		CHECK_EQ(probe.readFd(followed, 1), 1);
		CHECK(probe.dataString(1) == "0");
		CHECK_EQ(probe.closeFd(followed), 0);
	}
	CHECK_EQ(openRaw("/data/relative-link", kO_Creat | kO_Excl | nofollow, 0600), -kEexist);
	CHECK_EQ(openRaw("/data/relative-link", kO_WrOnly | kO_Trunc | nofollow), -40);
	CHECK_EQ(fs::file_size(base / "seed.txt"), 10u);

	const auto mask = probe.raw(166, 0);
	for (unsigned mode : { 0u, 0666u })
	{
		const auto name = mode == 0 ? "/data/zero" : "/data/unmasked";
		const auto fd = openRaw(name, kO_WrOnly | kO_Creat | kO_Excl, mode);
		CHECK(fd >= 3);
		if (fd < 3) continue;
		CHECK_EQ(probe.statFd(fd), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, mode);
		CHECK_EQ(probe.closeFd(fd), 0);
	}
	CHECK_EQ(probe.raw(48, kAtFdcwd, probe.writePath("/data/zero"), 0), 0);
	CHECK_EQ(probe.raw(48, kAtFdcwd, probe.writePath("/data/zero"), 4), -kEacces);
	CHECK_EQ(openRaw("/data/zero", kO_RdOnly), -kEacces);
	CHECK_EQ(openRaw("/data/zero", kO_WrOnly | kO_Trunc), -kEacces);
	CHECK_EQ(openRaw("/data/zero", kO_Creat | kO_Excl, 0600), -kEexist);
	const auto reopen = openRaw("/data/unmasked", kO_Creat | kO_WrOnly, 0400);
	CHECK(reopen >= 3);
	if (reopen >= 3)
	{
		CHECK_EQ(probe.statFd(reopen), 0);
		CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0666u);
		CHECK_EQ(probe.closeFd(reopen), 0);
	}
	CHECK_EQ(probe.raw(34, kAtFdcwd, probe.writePath("/data/zero-dir"), 0), 0);
	CHECK_EQ(probe.statPath("/data/zero-dir"), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0u);
	const auto denied = [&](const char *path, uint64_t flags) {
		const auto fd = openRaw(path, flags, 0600);
		CHECK_EQ(fd, -kEacces);
		if (fd >= 0) CHECK_EQ(probe.closeFd(fd), 0);
	};
	denied("/data/zero-dir", directory);
	denied("/data/zero-dir/child", kO_Creat | kO_WrOnly);
	CHECK_EQ(probe.raw(34, kAtFdcwd, probe.writePath("/data/zero-dir/sub"), 0700), -kEacces);
	fs::permissions(base / "zero-dir", fs::perms::owner_all);
	CHECK(fs::is_empty(base / "zero-dir"));

	const auto locked = base / "locked";
	fs::create_directories(locked / "inner");
	fs::copy_file(base / "seed.txt", locked / "inner/visible");
	fs::create_symlink("/data/locked/inner/visible", base / "locked-link");
	const auto chmodDir = [&](unsigned mode) {
		CHECK_EQ(probe.raw(53, kAtFdcwd, probe.writePath("/data/locked"), mode), 0);
	};
	chmodDir(0600);
	denied("/data/locked/inner/visible", kO_RdOnly);
	denied("/data/locked-link", kO_RdOnly);
	CHECK_EQ(probe.raw(79, kAtFdcwd, probe.writePath("/data/locked/inner/visible"), probe.stat_buffer, 0), -kEacces);
	denied("/data/locked/missing/deeper", kO_Creat | kO_WrOnly);
	chmodDir(0500);
	denied("/data/locked/created", kO_Creat | kO_WrOnly);
	// Search is allowed, so the missing ancestor is observed before any creation.
	CHECK_EQ(openRaw("/data/locked/missing/deeper", kO_Creat | kO_WrOnly, 0600), -kEnoent);
	CHECK(!fs::exists(locked / "missing"));
	const auto existing = openRaw("/data/locked/inner/visible", kO_RdOnly);
	CHECK(existing >= 3);
	if (existing >= 3) CHECK_EQ(probe.closeFd(existing), 0);
	chmodDir(0700);
	CHECK_EQ(probe.raw(34, kAtFdcwd, probe.writePath("/data/unmasked-dir"), 0777), 0);
	CHECK_EQ(probe.statPath("/data/unmasked-dir"), 0);
	CHECK_EQ(probe.statU32(kStatModeOffset) & 0777u, 0777u);
	CHECK_EQ(probe.raw(166, mask), 0);
}

void checkFileLocks(VfsProbe &probe, const Tree &tree)
{
	const std::string raw = std::string(DUCKEMU_SO_DIR) + "/libvfsraw.so";
	if (!prepareRawSyscalls(probe, raw)) return;
	// asm-generic syscall and flock constants, independent of the handler.
	constexpr uint64_t flock = 32, shared = 1, exclusive = 2, nonblock = 4, unlock = 8;
	constexpr int would_block = -11;
	CHECK_EQ(probe.raw(flock, 0xffffffff, shared), -kEbadf);
	for (const auto *path : { "/data/seed.txt", "/data", "/system/etc/ro.txt" })
	{
		const auto a = probe.openPath(path, kO_RdOnly);
		const auto b = probe.openPath(path, kO_RdOnly);
		CHECK(a >= 3 && b >= 3);
		if (a < 3 || b < 3) return;
		const auto first = static_cast<uint64_t>(a), second = static_cast<uint64_t>(b);
		CHECK_EQ(probe.raw(flock, first, exclusive | shared), -kEinval);
		CHECK_EQ(probe.raw(flock, first, shared), 0);
		CHECK_EQ(probe.raw(flock, second, shared), 0);
		// A failed upgrade loses the first owner's shared lock.
		CHECK_EQ(probe.raw(flock, first, exclusive | nonblock), would_block);
		CHECK_EQ(probe.raw(flock, second, exclusive | nonblock), 0);
		CHECK_EQ(probe.raw(flock, first, shared | nonblock), would_block);
		const auto copy = callGuest(probe.instance, probe.functions.dup, { second });
		CHECK_EQ(probe.raw(flock, copy, exclusive | nonblock), 0);
		CHECK_EQ(probe.closeFd(b), 0);
		CHECK_EQ(probe.raw(flock, first, shared | nonblock), would_block);
		CHECK_EQ(probe.raw(flock, copy, unlock | nonblock), 0);
		CHECK_EQ(probe.raw(flock, first, shared | nonblock), 0);
		CHECK_EQ(probe.closeFd(static_cast<int64_t>(copy)), 0);
		CHECK_EQ(probe.closeFd(a), 0);
	}

	// Different names of one inode contend. Replacing a directory entry
	// with a fresh file does not transfer the old description's lock.
	const auto alias_path = fs::path(tree.sandbox) / "data/seed-link.txt";
	fs::create_hard_link(fs::path(tree.sandbox) / "data/seed.txt", alias_path);
	const auto source = probe.openPath("/data/seed.txt", kO_RdOnly);
	const auto alias = probe.openPath("/data/seed-link.txt", kO_RdOnly);
	CHECK(source >= 3 && alias >= 3);
	CHECK_EQ(probe.raw(flock, static_cast<uint64_t>(source), exclusive), 0);
	CHECK_EQ(probe.raw(flock, static_cast<uint64_t>(alias), exclusive | nonblock), would_block);
	fs::remove(alias_path);
	const auto fresh = probe.openPath("/data/seed-link.txt", kO_Creat | kO_RdWr, 0600);
	CHECK(fresh >= 3);
	CHECK_EQ(probe.raw(flock, static_cast<uint64_t>(fresh), exclusive | nonblock), 0);
	CHECK_EQ(probe.closeFd(fresh), 0);
	CHECK_EQ(probe.closeFd(alias), 0);
	CHECK_EQ(probe.closeFd(source), 0);

	auto peer = RuntimeInstance::create(baseConfig(tree));
	CHECK_RESULT(peer);
	if (!peer.ok()) return;
	VfsProbe child(*peer.value());
	if (!prepareRawSyscalls(child, raw)) return;
	auto &parent_files = probe.instance.vfs();
	auto &child_files = child.instance.vfs();
	const auto first = parent_files.open(kAtFdcwd, "/data/seed.txt", kO_RdOnly);
	const auto second = parent_files.open(kAtFdcwd, "/data/seed.txt", kO_RdOnly);
	const auto other = child_files.open(kAtFdcwd, "/data/seed.txt", kO_RdOnly);
	CHECK_RESULT(first);
	CHECK_RESULT(second);
	CHECK_RESULT(other);
	if (!first.ok() || !second.ok() || !other.ok()) return;
	CHECK_EQ(probe.raw(flock, first.value(), exclusive), 0);
	// The same host inode in an unrelated runtime is independent.
	CHECK_EQ(child.raw(flock, other.value(), exclusive | nonblock), 0);
	CHECK_RESULT(child_files.close(other.value()));
	child_files.inheritDescriptors(parent_files, false);
	CHECK_EQ(child.raw(flock, first.value(), exclusive | nonblock), 0);
	CHECK_EQ(child.raw(flock, second.value(), shared | nonblock), would_block);
	CHECK_RESULT(parent_files.close(first.value()));

	// Park the real guest until the last duplicate in the other process
	// closes. Synchronize on the scheduler event instead of a timed sleep.
	std::promise<void> blocked;
	auto observed = blocked.get_future();
	const auto listener = probe.instance.addThreadListener([&](const observer::ThreadEvent &event) {
		if (event.kind == observer::ThreadEventKind::Blocked) blocked.set_value();
	});
	auto waiting = std::async(std::launch::async, [&] {
		return probe.instance.callFunction(probe.functions.raw_syscall, { flock, second.value(), shared });
	});
	using namespace std::chrono_literals;
	CHECK(observed.wait_for(5s) == std::future_status::ready);
	CHECK(waiting.wait_for(0s) == std::future_status::timeout);
	CHECK_RESULT(child_files.close(first.value()));
	auto result = waiting.get();
	CHECK_RESULT(result);
	if (result.ok()) CHECK_EQ(result.value().return_value, 0u);
	CHECK(probe.instance.removeThreadListener(listener));
	CHECK_RESULT(parent_files.close(second.value()));

	// Inherited locks survive exec unless the last alias was CLOEXEC.
	const auto contender = parent_files.open(kAtFdcwd, "/data/seed.txt", kO_RdOnly);
	CHECK_RESULT(contender);
	if (!contender.ok()) return;
	CHECK_EQ(probe.raw(flock, contender.value(), exclusive | nonblock), would_block);
	constexpr uint64_t dup3 = 24, alias_fd = 75;
	CHECK(child_files.find(alias_fd) == nullptr);
	CHECK_EQ(child.raw(dup3, second.value(), alias_fd, runtime_vfs::kOCloExec), static_cast<int64_t>(alias_fd));
	const auto cloexec = child_files.closeOnExec(alias_fd);
	CHECK_RESULT(cloexec);
	CHECK(cloexec.ok() && cloexec.value());
	CHECK_RESULT(child_files.close(second.value()));
	CHECK_EQ(probe.raw(flock, contender.value(), exclusive | nonblock), would_block);
	const auto directory = child_files.open(kAtFdcwd, "/data", kO_RdOnly | runtime_vfs::kOCloExec);
	CHECK_RESULT(directory);
	if (!directory.ok()) return;
	CHECK_EQ(child.raw(flock, directory.value(), exclusive), 0);
	RuntimeMemory memory;
	runtime_vfs::VirtualFileSystem exec(memory, {});
	exec.inheritDescriptors(child_files, true);
	child_files.releaseDescriptors();
	CHECK(exec.find(alias_fd) == nullptr);
	CHECK(exec.find(directory.value()) == nullptr);
	const auto reopened = parent_files.open(kAtFdcwd, "/data", kO_RdOnly);
	CHECK_RESULT(reopened);
	if (!reopened.ok()) return;
	CHECK_EQ(probe.raw(flock, reopened.value(), exclusive | nonblock), 0);
	CHECK_RESULT(parent_files.close(reopened.value()));
	CHECK_EQ(probe.raw(flock, contender.value(), exclusive | nonblock), 0);
	CHECK_RESULT(parent_files.close(contender.value()));
}

void checkGeneratedDescription()
{
	std::string source = "abcd";
	unsigned calls = 0;
	runtime_vfs::MemoryFile file("/proc/self/status", [&]() -> Result<std::string> {
		++calls;
		if (source.empty()) return Error{ ErrorCode::NotFound, "missing entry" };
		return source;
	});
	auto metadata = file.stat();
	CHECK_RESULT(metadata);
	if (metadata.ok()) CHECK_EQ(metadata.value().size, 0u);
	char buffer[4]{};
	CHECK_RESULT(file.read(buffer, 0));
	CHECK_RESULT(file.readAt(0, buffer, 0));
	CHECK_EQ(calls, 0u);

	auto expect = [&](Result<uint64_t> read, std::string_view value) {
		CHECK_RESULT(read);
		if (!read.ok()) return;
		CHECK_EQ(read.value(), value.size());
		CHECK(std::string_view(buffer, value.size()) == value);
	};
	expect(file.read(buffer, 2), "ab");
	source = "1234";
	expect(file.readAt(0, buffer, 2), "12");
	source = "WXYZ";
	expect(file.readAt(2, buffer, 2), "34");
	expect(file.readAt(0, buffer, 2), "WX");
	CHECK_EQ(file.position(), 2u);
	expect(file.read(buffer, 2), "cd");
	expect(file.read(buffer, 1), "");
	CHECK(!file.seek(0, SEEK_END).ok());
	CHECK(!file.seek(INT64_MAX, SEEK_CUR).ok());
	CHECK(!file.seek(INT64_MIN, SEEK_CUR).ok());
	CHECK_EQ(file.position(), 4u);

	CHECK_RESULT(file.seek(0, SEEK_SET));
	source.clear();
	auto failed = file.read(buffer, 2);
	CHECK(!failed.ok() && failed.error().code == ErrorCode::NotFound);
	CHECK_EQ(file.position(), 0u);
	source = "5678";
	expect(file.read(buffer, 2), "56");
	file.freeze();
	file.freeze();
	source.clear();
	expect(file.read(buffer, 2), "78");
	CHECK_RESULT(file.seek(0, SEEK_SET));
	expect(file.read(buffer, 4), "5678");
	expect(file.readAt(0, buffer, 4), "5678");

	// A target descriptor can be rebound to its own fdinfo description.
	runtime_vfs::MemoryFile info("/proc/self/fdinfo/3", [&] { return std::to_string(info.position()); });
	expect(info.read(buffer, 1), "0");
	expect(info.readAt(0, buffer, 1), "1");

	runtime_vfs::MemoryFile gone("/proc/self/fdinfo/4", []() -> Result<std::string> {
		return Error{ ErrorCode::NotFound, "closed descriptor" };
	});
	gone.freeze();
	auto unavailable = gone.read(buffer, 1);
	CHECK(!unavailable.ok() && unavailable.error().code == ErrorCode::NotFound);
	CHECK_EQ(gone.position(), 0u);

	runtime_vfs::MemoryFile auxv("/proc/self/auxv", [] { return std::string("spec"); });
	expect(auxv.read(buffer, 2), "sp");
	CHECK_RESULT(auxv.seek(0, SEEK_END));
	CHECK_EQ(auxv.position(), 0u);
}

void checkProcInheritance(bool exec)
{
	RuntimeMemory memory;
	runtime_vfs::VirtualFileSystem child(memory, {});
	uint64_t fd = 0;
	{
		runtime_vfs::VirtualFileSystem parent(memory, {});
		auto owner = std::make_shared<std::string>("data");
		std::weak_ptr<std::string> reference = owner;
		auto added = parent.add(std::make_unique<runtime_vfs::MemoryFile>("/proc/self/maps",
			[owner] { return *owner; }));
		CHECK_RESULT(added);
		if (!added.ok()) return;
		fd = added.value();
		owner.reset();
		CHECK(!reference.expired());
		const auto alias = parent.duplicate(fd);
		CHECK_RESULT(alias);
		if (!alias.ok()) return;
		child.inheritDescriptors(parent, exec);
		// The candidate image may still fail. Its aliases share a snapshot,
		// while the old image must keep its live generator and its cursor.
		CHECK(reference.expired() == !exec);
		CHECK(child.find(fd) == child.find(alias.value()));
		char bytes[2]{};
		auto *reader = exec ? child.find(alias.value()) : parent.find(fd);
		CHECK_RESULT(reader->read(bytes, sizeof(bytes)));
		CHECK(std::string_view(bytes, sizeof(bytes)) == "da");
		if (exec)
		{
			auto original = reference.lock();
			CHECK(original != nullptr);
			if (!original) return;
			*original = "live";
			CHECK_RESULT(parent.find(fd)->read(bytes, sizeof(bytes)));
			CHECK(std::string_view(bytes, sizeof(bytes)) == "li");
		}
	}
	auto *inherited = child.find(fd);
	CHECK(inherited != nullptr);
	if (!inherited) return;
	char bytes[4]{};
	CHECK_RESULT(inherited->read(bytes, sizeof(bytes)));
	CHECK(std::string_view(bytes, 2) == "ta");
	CHECK_RESULT(inherited->seek(0, SEEK_SET));
	CHECK_RESULT(inherited->read(bytes, sizeof(bytes)));
	CHECK(std::string_view(bytes, sizeof(bytes)) == "data");
}

void checkStaticDescription()
{
	auto data = std::make_shared<const std::vector<uint8_t>>(1024, 1);
	runtime_vfs::StaticFile file("property", data);
	auto drain = [&]() {
		uint8_t byte = 0;
		size_t total = 0;
		for (;;)
		{
			auto read = file.read(&byte, 1);
			if (!read.ok() || (read.value() && byte != 1)) return data->size() + 1;
			if (!read.value()) return total;
			++total;
		}
	};
	auto other = std::async(std::launch::async, drain);
	const auto local = drain();
	CHECK_EQ(local + other.get(), data->size());
	CHECK_EQ(file.position(), data->size());
	CHECK(!file.seek(INT64_MAX, SEEK_CUR).ok());
	CHECK_RESULT(file.seek(-1, SEEK_END));
	CHECK_EQ(file.position(), data->size() - 1);
}

// Descriptor inheritance shares File objects, including a pipe endpoint.
// These immediate operations cover lifetime across fork/exec descriptor
// tables; cross-instance blocking wakeups are outside this check.
void checkPipeDescriptionLifetime()
{
	RuntimeMemory memory;
	runtime_vfs::VirtualFileSystem parent(memory, {});
	auto buffer = std::make_shared<runtime_vfs::PipeBuffer>(parent.allocateAnonymousInode());
	auto reader = parent.add(std::make_unique<runtime_vfs::PipeFile>(buffer, true));
	auto writer = parent.add(std::make_unique<runtime_vfs::PipeFile>(buffer, false));
	CHECK_RESULT(reader);
	CHECK_RESULT(writer);
	if (!reader.ok() || !writer.ok())
	{
		return;
	}
	auto copy = parent.duplicate(writer.value());
	CHECK_RESULT(copy);
	if (!copy.ok())
	{
		return;
	}
	CHECK_RESULT(parent.close(writer.value()));
	auto *read_file = parent.find(reader.value());
	uint8_t byte = 0xa5;
	auto zero = read_file->read(&byte, 0);
	CHECK_RESULT(zero);
	if (zero.ok())
	{
		CHECK_EQ(zero.value(), 0u);
	}
	CHECK_EQ(byte, 0xa5);
	CHECK_EQ(read_file->pollEvents(), 0u);
	{
		runtime_vfs::VirtualFileSystem child(memory, {});
		child.inheritDescriptors(parent, false);
		CHECK_RESULT(parent.close(copy.value()));
		auto empty = read_file->read(&byte, 1);
		CHECK(!empty.ok());
		if (!empty.ok())
		{
			CHECK(empty.error().code == ErrorCode::WouldBlock);
		}
		CHECK_EQ(read_file->pollEvents(), 0u);
		const uint8_t payload[] = {'x', 'y'};
		CHECK_RESULT(child.find(copy.value())->write(payload, sizeof(payload)));
		CHECK_RESULT(child.close(copy.value()));
		CHECK_EQ(read_file->pollEvents(), runtime_vfs::kPollIn | runtime_vfs::kPollHup);
		auto first = read_file->read(&byte, 1);
		CHECK_RESULT(first);
		if (first.ok())
		{
			CHECK_EQ(first.value(), 1u);
		}
		CHECK_EQ(byte, 'x');
		auto second = read_file->read(&byte, 1);
		CHECK_RESULT(second);
		if (second.ok())
		{
			CHECK_EQ(second.value(), 1u);
		}
		CHECK_EQ(byte, 'y');
		CHECK_EQ(read_file->pollEvents(), runtime_vfs::kPollHup);
		auto eof = read_file->read(&byte, 1);
		CHECK_RESULT(eof);
		if (eof.ok())
		{
			CHECK_EQ(eof.value(), 0u);
		}
	}
	CHECK_RESULT(parent.close(reader.value()));

	// FD_CLOEXEC is per descriptor. A duplicate without it survives exec
	// inheritance and keeps the shared writing description alive.
	buffer = std::make_shared<runtime_vfs::PipeBuffer>(parent.allocateAnonymousInode());
	reader = parent.add(std::make_unique<runtime_vfs::PipeFile>(buffer, true));
	writer = parent.add(std::make_unique<runtime_vfs::PipeFile>(buffer, false), true);
	CHECK_RESULT(reader);
	CHECK_RESULT(writer);
	if (!reader.ok() || !writer.ok())
	{
		return;
	}
	copy = parent.duplicate(writer.value());
	CHECK_RESULT(copy);
	if (!copy.ok())
	{
		return;
	}
	{
		runtime_vfs::VirtualFileSystem exec_files(memory, {});
		exec_files.inheritDescriptors(parent, true);
		CHECK(exec_files.find(writer.value()) == nullptr);
		CHECK(exec_files.find(copy.value()) != nullptr);
		CHECK_RESULT(parent.close(writer.value()));
		CHECK_RESULT(parent.close(copy.value()));
		CHECK_EQ(parent.find(reader.value())->pollEvents(), 0u);
		CHECK_RESULT(exec_files.close(copy.value()));
		CHECK_EQ(parent.find(reader.value())->pollEvents(), runtime_vfs::kPollHup);
	}
	CHECK_RESULT(parent.close(reader.value()));
}

} // namespace

int main()
{
	checkGeneratedDescription();
	checkProcInheritance(false);
	checkProcInheritance(true);
	checkStaticDescription();
	checkPipeDescriptionLifetime();
	Tree tree;
	tree.root = (fs::temp_directory_path() /
		     ("duckemu-vfs-open-root-" + std::to_string(::getpid())))
		     .string();
	tree.sandbox = (fs::temp_directory_path() /
			("duckemu-vfs-open-box-" + std::to_string(::getpid())))
			.string();
	if (!prepare(tree))
	{
		std::fprintf(stderr, "cannot prepare the open-description fixture\n");
		return test::finish("10c_vfs_open_description");
	}

	auto created = RuntimeInstance::create(baseConfig(tree));
	CHECK_RESULT(created);
	if (created.ok())
	{
		VfsProbe probe(*created.value());
		if (prepareVfsProbe(probe, romLibc()))
		{
			checkIndependentOffsets(probe);
			checkPositionalIo(probe);
			checkAppendAndTruncate(probe);
			checkAccessFlags(probe);
			checkStdio(probe);
			checkErrorFidelity(probe);
			checkFileLocks(probe, tree);
			checkTransferFaults(probe);
			checkArm64Open(probe, tree);
			checkCopyUp(probe, tree);
			checkMutableFileIdentity(probe);
			checkSyscallArguments(probe);
		}
	}

	std::error_code ignored;
	fs::remove_all(tree.root, ignored);
	fs::remove_all(tree.sandbox, ignored);
	return test::finish("10c_vfs_open_description");
}
