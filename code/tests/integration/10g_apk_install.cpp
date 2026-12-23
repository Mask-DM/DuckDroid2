// SPDX-License-Identifier: GPL-2.0-only

#include <array>
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>

#include <sys/stat.h>
#include <unistd.h>

#include "runtime/observer/run_monitor.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/vfs/installed_libraries.hpp"
#include "runtime/vfs/virtual_file_system.hpp"
#include "support/module_maps.hpp"
#include "support/vfs_probe.hpp"

using namespace duckemu;
using namespace duckemu::runtime;
using namespace duckemu::runtime::svc;

namespace
{

constexpr std::string_view kPackage = "org.duckdroid.installprobe";
constexpr std::string_view kMarker = "data written by an ARM64 guest";

void checkEmbeddedMaps(RuntimeConfig &config, const std::filesystem::path &root, const std::string &apk,
	const std::array<uint64_t, 2> &offsets)
{
	std::ifstream input(root / "install.json");
	const auto install = nlohmann::json::parse(input, nullptr, false);
	CHECK(install.contains("native_libraries"));
	if (!install.contains("native_libraries")) return;
	const auto &libraries = install.at("native_libraries");
	CHECK_EQ(libraries.size(), offsets.size());
	if (libraries.size() != offsets.size()) return;
	auto index = vfs::embeddedLibraries(install, root / "code", apk);
	CHECK(index != nullptr);
	if (!index) return;
	// A mismatched index must still undergo the ZIP member name check
	// when the declared local header already belongs to a loaded library.
	const auto wrong = index->directory + "/libwrong.so";
	index->entries.emplace(wrong, index->entries.begin()->second);
	config.apk_libraries = index;
	auto created = RuntimeInstance::create(config);
	CHECK_RESULT(created);
	if (!created.ok()) return;
	auto &instance = *created.value();
	test::VfsProbe probe(instance);
	if (!probe.initialize()) return;
	std::array<uint64_t, 2> bases{};
	for (size_t i = 0; i < bases.size(); ++i)
	{
		const auto path = libraries.at(i).at("guest_path").get<std::string>();
		const auto loaded = instance.loadLibrary(path);
		CHECK_RESULT(loaded);
		if (!loaded.ok()) return;
		const auto reopened = instance.loadLibrary(path);
		CHECK_RESULT(reopened);
		if (reopened.ok()) CHECK_EQ(reopened.value(), loaded.value());
		if (i == 0 && !probe.lookupRaw(loaded.value())) return;
		const auto range = instance.moduleRange(loaded.value());
		CHECK_RESULT(range);
		if (!range.ok()) return;
		bases[i] = range.value().base.value();
	}

	CHECK(bases[0] != bases[1]);
	const auto mismatch = instance.loadLibrary(wrong);
	CHECK(!mismatch.ok() && mismatch.error().code == ErrorCode::InvalidArgument &&
		mismatch.error().message.find("member name mismatch") != std::string::npos);

	// The first APK member supplies the ARM64 syscall trampoline used to read its own maps.
	const auto maps = test::readModuleMaps(probe);
	const auto archive = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(apk), test::kO_RdOnly);
	CHECK(archive >= 3);
	if (archive < 3) return;
	bool checked_tail = false;
	for (size_t i = 0; i < bases.size(); ++i)
	{
		const auto base = bases[i];
		test::checkImageMappings(instance, maps, apk, base, std::nullopt, offsets[i]);

		// Compare the header page to the installed APK at the independently located member offset.
		CHECK_EQ(probe.raw(kSysPread64, archive, probe.data, kGuestPageSize, offsets[i]), kGuestPageSize);
		const auto source = probe.dataString(kGuestPageSize);
		CHECK(source.starts_with("\x7f" "ELF"));
		const auto size = libraries.at(i).at("size").get<uint64_t>();
		if (size < kGuestPageSize)
		{
			// libdev.so ends in this page. The next ZIP header must never enter its mapping.
			CHECK(source.substr(size, 4) == "PK\x03\x04");
			checked_tail = true;
		}
		auto expected = source.substr(0, size);
		expected.resize(kGuestPageSize, '\0');
		std::string page(kGuestPageSize, '\0');
		if (!test::readGuest(instance, base, page.data(), page.size())) break;
		CHECK(page == expected);

		// Dirty only the private header page with the ZIP magic. Leave code and GOT live.
		CHECK_EQ(probe.raw(kSysMprotect, base, kGuestPageSize, PermReadWrite), 0);
		CHECK_EQ(probe.raw(kSysPread64, archive, base, 4, 0), 4);
		CHECK_EQ(probe.raw(kSysMprotect, base, kGuestPageSize, PermRead), 0);
		if (!test::readGuest(instance, base, page.data(), 4)) break;
		CHECK(page.starts_with("PK\x03\x04"));
		CHECK_EQ(probe.raw(kSysPread64, archive, probe.data, 4, offsets[i]), 4);
		CHECK(probe.dataString(4) == source.substr(0, 4));
		CHECK_EQ(probe.raw(kSysMadvise, base, kGuestPageSize, 4), 0); // MADV_DONTNEED
		if (!test::readGuest(instance, base, page.data(), page.size())) break;
		CHECK(page.compare(0, size, source, 0, size) == 0);
		CHECK(page.find_first_not_of('\0', size) == std::string::npos);
	}
	CHECK(checked_tail);
	CHECK_EQ(probe.raw(kSysClose, archive), 0);

	// The APK was loaded first. Its SONAME must neither capture a host
	// preload nor mask an ordinary file for a subsequent host preload.
	const std::filesystem::path source = DUCKEMU_SO_DIR "/libdev.so";
	const auto copy = root / "preload.so";
	std::filesystem::copy_file(source, copy);
	const auto plain = instance.loadLibrary(source.string());
	const auto again = instance.loadLibrary(copy.string());
	CHECK_RESULT(plain);
	CHECK_RESULT(again);
	if (plain.ok() && again.ok())
	{
		const auto range = instance.moduleRange(plain.value());
		CHECK_RESULT(range);
		if (range.ok()) CHECK(range.value().base.value() != bases[1]);
		CHECK_EQ(again.value(), plain.value());
	}
	std::filesystem::remove(copy);
}

void checkInstallPaths(vfs::VirtualFileSystem &files, const std::string &data, const std::string &apk)
{
	const auto dotted = files.resolvePath(test::kAtFdcwd, data + "/./absent.dex");
	const auto trailing = files.resolvePath(test::kAtFdcwd, data + "/");
	CHECK(dotted.ok() && dotted.value() == data + "/absent.dex");
	CHECK(trailing.ok() && trailing.value() == data);

	// User zero is a link to ../data. Its parent must be /data, and a
	// following dot must traverse the link even for a no-follow stat.
	const auto parent = files.resolvePath(test::kAtFdcwd, "/data/user/0/..");
	const auto linked = files.stat(test::kAtFdcwd, "/data/user/0/.", false);
	CHECK(parent.ok() && parent.value() == "/data");
	CHECK(linked.ok() && S_ISDIR(linked.value().mode));

	const auto missing = files.resolvePath(test::kAtFdcwd, data + "/missing/../absent.dex");
	const auto regular = files.resolvePath(test::kAtFdcwd, apk + "/../absent.dex");
	CHECK(!missing.ok() && missing.error().code == ErrorCode::NotFound);
	CHECK(!regular.ok() && regular.error().code == ErrorCode::NotDirectory);
}

void expectBytes(test::VfsProbe &probe, const std::string &path, std::string_view expected)
{
	const auto fd = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(path), test::kO_RdOnly);
	if (fd < 3)
	{
		std::fprintf(stderr, "guest openat(%s) failed: %lld\n", path.c_str(), static_cast<long long>(fd));
		CHECK(fd >= 3);
		return;
	}
	const auto guest_fd = static_cast<uint64_t>(fd);
	CHECK_EQ(probe.raw(kSysPread64, guest_fd, probe.data, expected.size(), 0), expected.size());
	CHECK(probe.dataString(expected.size()) == expected);
	CHECK_EQ(probe.raw(kSysClose, guest_fd), 0);
}

bool writeMarker(test::VfsProbe &probe, const std::string &path)
{
	const auto fd = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(path),
		test::kO_WrOnly | test::kO_Creat | test::kO_Excl, 0600);
	if (fd < 3)
	{
		std::fprintf(stderr, "guest openat(%s) failed: %lld\n", path.c_str(), static_cast<long long>(fd));
		CHECK(fd >= 3);
		return false;
	}
	const auto guest_fd = static_cast<uint64_t>(fd);
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, kMarker.data(), kMarker.size()));
	CHECK_EQ(probe.raw(kSysWrite, guest_fd, probe.data, kMarker.size()), kMarker.size());
	CHECK_EQ(probe.raw(kSysFsync, guest_fd), 0);
	CHECK_EQ(probe.raw(kSysClose, guest_fd), 0);
	return true;
}

void checkTransfers(test::VfsProbe &probe, observer::RunMonitor &monitor, const std::string &path)
{
	const auto fd = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(path),
		test::kO_RdWr | test::kO_Creat | test::kO_Excl, 0600);
	CHECK(fd >= 3);
	if (fd < 3) return;
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.data }, "ab12cdefgh", 10));
	CHECK_EQ(probe.raw(kSysWrite, fd, probe.data, 4), 4);
	CHECK_EQ(probe.raw(kSysPwrite64, fd, probe.data + 4, 2, 2), 2);
	const uint64_t full[] = { probe.data + 6, 1, probe.data + 7, 3 };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, full, sizeof(full)));
	CHECK_EQ(probe.raw(kSysWritev, fd, probe.pair, 2), 4);
	CHECK_EQ(monitor.summary().app_writes.first_incomplete_row, 0);

	// Both lengths are valid. The second buffer fails after the first two bytes.
	const uint64_t partial[] = { probe.data + 2, 2, 0, 5 };
	CHECK_RESULT(probe.instance.writeMemory(GuestVA{ probe.pair }, partial, sizeof(partial)));
	CHECK_EQ(probe.raw(kSysWritev, fd, probe.pair, 2), 2);
	const auto first = monitor.summary().app_writes.first_incomplete_row;
	CHECK(first > 0);
	CHECK_EQ(probe.raw(kSysWrite, fd, 0, 3), -kEfault);
	CHECK_EQ(probe.raw(kSysLseek, fd, 0, test::kSeekCur), 10);
	CHECK_EQ(probe.raw(kSysPread64, fd, probe.data, 12, 0), 10);
	CHECK(probe.dataString(10) == "abcdefgh12");
	CHECK_EQ(probe.raw(kSysFtruncate, fd, 8), 0);
	CHECK_EQ(probe.raw(kSysFsync, fd), 0);
	CHECK_EQ(probe.raw(kSysLseek, fd, 0, test::kSeekSet), 0);
	CHECK_EQ(probe.raw(kSysRead, fd, probe.data, 8), 8);
	CHECK(probe.dataString(8) == "abcdefgh");

	// Neither an invalid vector table nor a negative count has a transfer size.
	CHECK_EQ(probe.raw(kSysWritev, fd, 0, 2), -kEfault);
	CHECK_EQ(probe.raw(kSysWrite, fd, probe.data, UINT64_MAX), -kEinval);
	CHECK_EQ(probe.raw(kSysClose, fd), 0);
	CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(path), 0), 0);

	// Include the earlier marker. Positional overwrites count towards I/O,
	// and truncating the resulting file does not subtract bytes transferred.
	const auto writes = monitor.summary().app_writes;
	CHECK_EQ(writes.calls, 8);
	CHECK_EQ(writes.failed, 3);
	CHECK_EQ(writes.short_writes, 1);
	CHECK_EQ(writes.written_bytes, kMarker.size() + 12);
	CHECK_EQ(writes.first_incomplete_row, first);
}

void checkPathMisses(test::VfsProbe &probe, observer::RunMonitor &monitor, const std::string &data)
{
	const auto a = data + "/source.tmp", dir = data + "/missing-parent", b = dir + "/target.tmp";
	const auto snapshot = [&] { return monitor.summary().app_paths; };
	const auto create = [&] {
		return probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(a), test::kO_Creat | test::kO_Excl, 0600);
	};
	const auto move = [&](const std::string &from, const std::string &to) {
		return probe.raw(kSysRenameat, test::kAtFdcwd, probe.writePath(from), test::kAtFdcwd, probe.writePath2(to));
	};
	const auto start = snapshot();
	CHECK_EQ(start.pending_paths, 0);
	const auto fd = create();
	CHECK(fd >= 3);
	if (fd < 3) return;
	CHECK_EQ(move(a, b), -test::kEnoent); // Missing destination parent.
	const auto initial = snapshot();
	CHECK_EQ(initial.records, start.records + 3);
	CHECK_EQ(initial.unique_paths, start.unique_paths + 2);
	CHECK_EQ(initial.pending_paths, 1);
	CHECK_EQ(initial.pending_parent, 1);
	CHECK(initial.first_pending_row > 0);

	CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(a), 0), 0);
	CHECK_EQ(probe.raw(kSysFaccessat, test::kAtFdcwd, probe.writePath(a), 0), -test::kEnoent);
	const auto both = monitor.summary();
	CHECK_EQ(both.app_paths.first_pending_row, initial.first_pending_row);
	CHECK_EQ(move(b, a), -test::kEnoent); // Same missing name, now the source.
	const auto retry = snapshot();
	CHECK_EQ(retry.misses, start.misses + 3);
	CHECK_EQ(retry.paths_with_misses, start.paths_with_misses + 2);
	CHECK_EQ(retry.pending_paths, 2);
	CHECK_EQ(retry.pending_leaf, 1);
	CHECK_EQ(retry.pending_parent, 1);
	CHECK(retry.first_pending_row > initial.first_pending_row && retry.first_pending_row <= both.rows);

	// The open description survives unlink. It says nothing about the current name.
	constexpr uint64_t empty = 0x1000; // AT_EMPTY_PATH
	CHECK_EQ(probe.raw(kSysRead, fd, probe.data, 1), 0);
	CHECK_EQ(probe.raw(kSysNewfstatat, fd, probe.writePath(""), probe.stat_buffer, empty), 0);
	CHECK_EQ(probe.raw(kSysFaccessat2, fd, probe.writePath(""), 0, empty), 0);
	CHECK_EQ(probe.raw(kSysClose, fd), 0);
	CHECK_EQ(snapshot().pending_paths, 2);
	const auto replacement = create();
	CHECK(replacement >= 3);
	if (replacement >= 3) CHECK_EQ(probe.raw(kSysClose, replacement), 0);
	CHECK(snapshot().first_pending_row > both.rows);
	CHECK_EQ(probe.raw(kSysMkdirat, test::kAtFdcwd, probe.writePath(dir), 0700), 0);
	// Retrying the same name after creating its parent changes the diagnosis.
	CHECK_EQ(probe.raw(kSysFaccessat, test::kAtFdcwd, probe.writePath(b), 0), -test::kEnoent);
	CHECK_EQ(snapshot().pending_parent, 0);
	CHECK_EQ(snapshot().pending_leaf, 1);
	CHECK_EQ(move(a, b), 0);
	CHECK_EQ(snapshot().pending_leaf, 0);
	CHECK_EQ(snapshot().pending_paths, 0);
	CHECK_EQ(snapshot().first_pending_row, 0);
	CHECK_EQ(snapshot().unnumbered, 0);
	CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(b), 0), 0);
	CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(dir), test::kAtRemoveDir), 0);
}

void checkLookupErrors(test::VfsProbe &probe, observer::RunMonitor &monitor,
	const std::filesystem::path &state, const std::string &data, const std::string &library_dir)
{
	const auto link = data + "/lookup-link";
	const auto host_link = state / std::filesystem::path(link).relative_path();
	std::filesystem::create_symlink("lookup-target", host_link);
	CHECK_EQ(probe.raw(kSysFaccessat, test::kAtFdcwd, probe.writePath(link), 0), -test::kEnoent);
	CHECK_EQ(monitor.summary().app_paths.pending_link, 1);
	// Renaming a dangling link looks up the link itself. A missing
	// destination parent must not be attributed to its absent referent.
	const auto to = data + "/lookup-parent/leaf";
	CHECK_EQ(probe.raw(kSysRenameat, test::kAtFdcwd, probe.writePath(link),
		test::kAtFdcwd, probe.writePath2(to)), -test::kEnoent);
	CHECK_EQ(monitor.summary().app_paths.pending_parent, 1);
	CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(link), 0), 0);
	std::filesystem::create_symlink("cache", host_link);
	CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(link), 0), 0);
	CHECK(std::filesystem::is_directory(host_link.parent_path() / "cache"));

	// Only the lower layer has this parent. A failed mkdir does not resolve the miss.
	const auto name = library_dir + "/lookup-child";
	CHECK_EQ(probe.raw(kSysNewfstatat, test::kAtFdcwd, probe.writePath(name), probe.stat_buffer, 0), -test::kEnoent);
	CHECK_EQ(probe.raw(kSysMkdirat, test::kAtFdcwd, probe.writePath(name), 0700), -test::kErofs);
	CHECK_EQ(probe.raw(kSysFaccessat, test::kAtFdcwd, probe.writePath(library_dir), W_OK), -test::kEacces);
	const auto child = library_dir + "/libinstallprobe.so/child";
	CHECK_EQ(probe.raw(kSysFaccessat, test::kAtFdcwd, probe.writePath(child), 0), -test::kEnotdir);
	const auto summary = monitor.summary().app_paths;
	CHECK_EQ(summary.pending_paths, 3);
	CHECK_EQ(summary.pending_leaf, 1);
	CHECK_EQ(summary.pending_link, 1);
	CHECK_EQ(summary.pending_parent, 1);
	CHECK_EQ(summary.pending_unknown, 0);
}

// A path number belongs to the normalized guest name across images. An fd
// can be reused immediately, and a rename moves the inode to another name.
void checkPathEvents(const std::string &text, uint64_t transfer_id, uint64_t first_incomplete)
{
	std::istringstream rows(text);
	std::string line, call, dex_events, apk_events, failed_renames, path_class, reasons;
	std::string file_events, transfers;
	uint64_t path_row = 0, path_id = 0, file_row = 0, file_value = 0, thread = 0;
	uint64_t issue = 0, image = 0, error = 0, original = 0, renamed = 0, apk = 0;
	bool missed = false;
	while (std::getline(rows, line))
	{
		std::istringstream fields(line);
		std::string source, category, operation, status;
		uint64_t seq, time, current, pid, tid, value, related;
		if (!(fields >> source >> seq >> time >> current >> pid >> tid >> category >> operation
				>> status >> value >> related)) continue;
		if (category == "svc")
		{
			call = operation;
			issue = related;
			thread = tid;
			image = current;
			error = value;
			missed = false;
		}
		if (category == "vfs" && related == issue && current == image) missed = true;
		if (category == "app_lookup")
		{
			CHECK_EQ(seq, path_row + 1);
			CHECK_EQ(related, issue);
			CHECK_EQ(current, image);
			CHECK_EQ(value, path_id);
			CHECK_TEXT(operation, path_class);
			CHECK(missed == (error == test::kEnoent));
			path_row = seq;
			reasons += status + " ";
			continue;
		}
		if (category == "app_file" || category == "app_transfer")
		{
			CHECK_EQ(related, issue);
			CHECK_EQ(current, image);
			CHECK_EQ(tid, thread);
			CHECK_TEXT(operation, path_class);
			if (category == "app_file")
			{
				CHECK_EQ(seq, path_row + 1);
				file_row = seq;
				file_value = value;
				if (error) CHECK_EQ(value, error);
				if (path_id == transfer_id)
					file_events += status + "=" + std::to_string(value) + " ";
			}
			else
			{
				CHECK_EQ(seq, file_row + 1);
				CHECK(status == (error ? "failed" : file_value < value ? "short" : "complete"));
				if (!error) CHECK(file_value <= value);
				if (path_id == transfer_id)
				{
					if (call == "writev" && status == "short") CHECK_EQ(file_row, first_incomplete);
					transfers += call + "=" + status + "/" + std::to_string(value) + " ";
				}
			}
			continue;
		}
		if (category != "app_path") continue;
		path_row = seq;
		path_id = value;
		path_class = operation;
		CHECK_EQ(related, issue);
		CHECK_EQ(current, image);
		CHECK(value > 0 && error != test::kEbadf);
		if (call == "renameat" && error == test::kEnoent)
		{
			CHECK(missed && operation == "app_data");
			failed_renames += status + " ";
		}
		if (operation == "base_apk")
		{
			if (!apk) apk = value;
			CHECK_EQ(value, apk);
			apk_events += status + " ";
		}
		if (operation != "dex") continue;
		if (dex_events.empty())
		{
			CHECK(missed && call == "openat" && error == test::kEnoent);
			original = value;
		}
		if (status == "rename_to") renamed = value;
		CHECK_EQ(value, renamed ? renamed : original);
		CHECK_EQ(image, status == "unlinkat" ? 2 : 1);
		dex_events += status + " ";
	}
	CHECK_TEXT(file_events, "opened=0 write=4 pwrite=2 writev=4 writev=2 write_failed=14 "
		"seek=10 pread=10 truncated=8 synced=0 seek=0 read=8 writev_failed=14 write_failed=22 closed=0 ");
	CHECK_TEXT(transfers, "write=complete/4 pwrite64=complete/2 writev=complete/4 writev=short/7 "
		"write=failed/3 pread64=short/12 read=complete/8 ");
	CHECK_TEXT(failed_renames, "rename_from rename_to_missing rename_from_missing rename_to "
		"rename_from rename_to_missing ");
	CHECK_TEXT(reasons, "missing_parent missing_leaf missing_parent missing_leaf missing_leaf missing_leaf "
		"link_target_missing missing_parent missing_leaf read_only access_denied not_directory ");
	CHECK(renamed && renamed != original);
	CHECK_TEXT(dex_events, "openat create_exclusive close rename_from rename_to openat close unlinkat ");
	CHECK_TEXT(apk_events, "openat pread64 close openat dup close read pread64 mmap mmap close ");
}

} // namespace

int main(int argc, char **argv)
{
	if (argc != 3 && argc != 5)
	{
		std::fprintf(stderr, "usage: %s INSTALL_ROOT /data/app/.../base.apk [RAW_ZIP_OFFSET DEV_ZIP_OFFSET]\n", argv[0]);
		return 2;
	}
	const std::filesystem::path root(argv[1]);
	const std::string apk(argv[2]);
	if (!apk.starts_with("/data/app/") || !apk.ends_with("/base.apk") || apk.size() >= 0x1000)
	{
		std::fprintf(stderr, "expected an installed /data/app/.../base.apk path\n");
		return 2;
	}

	RuntimeConfig config;
	config.filesystem_roots = {(root / "code").string()};
	config.filesystem_write_root = (root / "state").string();
	config.device.process_name = kPackage;
	if (argc == 5)
	{
		std::array<uint64_t, 2> offsets{};
		for (size_t i = 0; i < offsets.size(); ++i)
		{
			const std::string_view value(argv[i + 3]);
			const auto end = value.data() + value.size();
			const auto parsed = std::from_chars(value.data(), end, offsets[i]);
			if (parsed.ec != std::errc{} || parsed.ptr != end || !offsets[i] || offsets[i] % kGuestPageSize)
			{
				std::fprintf(stderr, "expected page-aligned ZIP data offsets\n");
				return 2;
			}
		}
		checkEmbeddedMaps(config, root, apk, offsets);
		return test::finish("10g_apk_install embedded maps");
	}
	config.monitor = observer::RunMonitor::create(root.string());
	CHECK(config.monitor != nullptr);
	if (!config.monitor) return test::finish("10g_apk_install");

	const std::string filename = "installprobe-vfs-" + std::to_string(::getpid()) + ".tmp";
	const std::string data = "/data/user/0/" + std::string(kPackage);
	const std::string legacy = "/data/data/" + std::string(kPackage) + "/cache/" + filename;
	const std::string ce = data + "/cache/" + filename;
	const auto transfer_path = data + "/transfer-probe.bin";
	const auto dex = data + "/absent.dex";
	const auto moved = data + "/moved.dex";
	const std::string de = "/data/user_de/0/" + std::string(kPackage);
	const std::string library_dir = apk.substr(0, apk.rfind('/')) + "/lib/arm64";
	const std::string library = library_dir + "/libinstallprobe.so";
	config.apk_install_context = jni::ApkInstallContext{
		.package_name = std::string(kPackage),
		.source_dir = apk,
		.public_source_dir = apk,
		.data_dir = data,
		.files_dir = data + "/files",
		.cache_dir = data + "/cache",
		.code_cache_dir = data + "/code_cache",
		.no_backup_dir = data + "/no_backup",
		.device_protected_data_dir = de,
		.native_library_dir = library_dir,
	};
	constexpr std::string_view raw_so = DUCKEMU_SO_DIR "/libvfsraw.so";

	{
		auto created = RuntimeInstance::create(config);
		CHECK_RESULT(created);
		if (!created.ok())
		{
			return test::finish("10g_apk_install");
		}
		checkInstallPaths(created.value()->vfs(), data, apk);
		auto context = created.value()->resolveApplicationContext();
		CHECK_RESULT(context);
		CHECK(context.ok() && context.value() != 0 &&
			context.value() == created.value()->apkInstallContextObject());
		auto package = created.value()->resolvePackageContext();
		CHECK(!package.ok() && package.error().code == ErrorCode::NotFound);
		test::VfsProbe probe(*created.value());
		if (!probe.initialize() || !test::prepareRawSyscalls(probe, raw_so))
		{
			return test::finish("10g_apk_install");
		}

		expectBytes(probe, apk, "PK\x03\x04");
		expectBytes(probe, library, "\177ELF");
		const auto base = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(apk), test::kO_RdOnly);
		CHECK(base >= 3);
		if (base >= 3)
		{
			const auto copy = probe.raw(kSysDup, base);
			CHECK(copy >= 3);
			CHECK_EQ(probe.raw(kSysClose, base), 0);
			CHECK_EQ(probe.raw(kSysRead, copy, probe.data, 2), 2);
			CHECK_EQ(probe.raw(kSysPread64, copy, 0, 2, 0), -14); // EFAULT
			const auto addr = probe.raw(kSysMmap, 0, 4096, 1, 2, copy, 0);
			CHECK(addr > 0);
			if (addr > 0) CHECK_EQ(probe.raw(kSysMunmap, addr, 4096), 0);
			CHECK_EQ(probe.raw(kSysMmap, 0, 4096, 1, 2, copy, 1), -test::kEinval);
			CHECK_EQ(probe.raw(kSysClose, copy), 0);
			CHECK_EQ(probe.raw(kSysRead, copy, probe.data, 2), -test::kEbadf);
		}
		checkPathMisses(probe, *config.monitor, data);
		CHECK_EQ(probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(dex), 0), -test::kEnoent);
		const auto first = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(data + "/./absent.dex"),
			test::kO_Creat | test::kO_Excl, 0600);
		CHECK(first >= 3);
		if (first >= 3) CHECK_EQ(probe.raw(kSysClose, first), 0);
		CHECK_EQ(probe.raw(kSysRenameat, test::kAtFdcwd, probe.writePath(dex),
			test::kAtFdcwd, probe.writePath2(moved)), 0);
		const auto reused = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(moved), 0);
		CHECK_EQ(reused, first);
		if (reused >= 3) CHECK_EQ(probe.raw(kSysClose, reused), 0);
		const auto de_fd = probe.raw(kSysOpenat, test::kAtFdcwd, probe.writePath(de),
			test::kO_RdOnly | test::kO_Directory);
		CHECK(de_fd >= 3);
		if (de_fd >= 3)
		{
			CHECK_EQ(probe.raw(kSysClose, static_cast<uint64_t>(de_fd)), 0);
		}
		// The legacy alias is a valid directory link. Its missing child is a leaf miss.
		CHECK_EQ(probe.raw(kSysFaccessat, test::kAtFdcwd, probe.writePath(legacy), 0), -test::kEnoent);
		CHECK_EQ(config.monitor->summary().app_paths.pending_leaf, 1);
		if (!writeMarker(probe, legacy))
		{
			return test::finish("10g_apk_install");
		}
		expectBytes(probe, ce, kMarker);
		CHECK_EQ(config.monitor->summary().app_paths.pending_paths, 0);
		checkTransfers(probe, *config.monitor, transfer_path);
		checkLookupErrors(probe, *config.monitor, root / "state", data, library_dir);
	}

	auto reopened = RuntimeInstance::create(config);
	CHECK_RESULT(reopened);
	if (reopened.ok())
	{
		test::VfsProbe probe(*reopened.value());
		if (probe.initialize() && test::prepareRawSyscalls(probe, raw_so))
		{
			expectBytes(probe, ce, kMarker);
			CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(moved), 0), 0);
			CHECK_EQ(probe.raw(kSysUnlinkat, test::kAtFdcwd, probe.writePath(ce), 0), 0);
		}
	}
	const auto log = root / config.monitor->file();
	std::ifstream input(log);
	CHECK(input.is_open());
	std::ostringstream contents;
	contents << input.rdbuf();
	const auto text = contents.str();
	CHECK(text.find("\tapp_file\tbase_apk\topened\t0\t") != text.npos);
	CHECK(text.find("\tapp_file\tbase_apk\tpread\t4\t") != text.npos);
	CHECK(text.find("\tapp_file\tbase_apk\tread\t2\t") != text.npos);
	CHECK(text.find("\tapp_file\tbase_apk\tpread_failed\t14\t") != text.npos);
	CHECK(text.find("\tapp_file\tbase_apk\tmapped\t4096\t") != text.npos);
	CHECK(text.find("\tapp_file\tbase_apk\tmap_failed\t22\t") != text.npos);
	CHECK(text.find("\tapp_file\tbase_apk\tread_failed\t9\t") == text.npos);
	CHECK(text.find("\tapp_file\tso\tpread\t4\t") != text.npos);
	CHECK(text.find("\tapp_file\tdex\topen_failed\t2\t") != text.npos);
	CHECK(text.find("\tapp_file\tapp_data\tpread\t") != text.npos);
	CHECK(text.find("\tapp_transfer\tbase_apk\tfailed\t2\t") != text.npos);
	checkPathEvents(text, config.monitor->appPathId(transfer_path),
		config.monitor->summary().app_writes.first_incomplete_row);
	CHECK(text.find("transfer-probe.bin") == text.npos);
	CHECK(text.find("ab12cdefgh") == text.npos);
	CHECK(text.find("missing-parent") == text.npos);
	CHECK(text.find("lookup-") == text.npos);
	CHECK(text.find("moved.dex") == text.npos);
	CHECK(text.find("absent.dex") == text.npos);
	CHECK(text.find(kPackage) == text.npos);
	CHECK(text.find(kMarker) == text.npos);
	CHECK(std::filesystem::remove(log));
	return test::finish("10g_apk_install");
}
