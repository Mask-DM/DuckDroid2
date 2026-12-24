// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/android_deployment.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <system_error>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "common/application_uid.hpp"
#include "common/uds/socket.hpp"
#include "mcp/arguments.hpp"
#include "runtime/instance/runtime_instance.hpp"
#include "runtime/jni/world/art_process.hpp"
#include "runtime/vfs/installed_libraries.hpp"

extern char **environ;

namespace duckemu::mcp
{
namespace
{

int spawnInstaller(pid_t &pid, int output, std::vector<std::string> &command)
{
	std::vector<char *> argv;
	for (auto &part : command) argv.push_back(part.data());
	argv.push_back(nullptr);

	// A timeout must stop aapt as well as Python, without signalling the MCP group.
	posix_spawnattr_t attributes;
	int error = ::posix_spawnattr_init(&attributes);
	if (error) return error;
	posix_spawn_file_actions_t actions;
	error = ::posix_spawn_file_actions_init(&actions);
	if (!error)
	{
		error = ::posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
		if (!error) error = ::posix_spawnattr_setpgroup(&attributes, 0);
		if (!error) error = ::posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO);
		if (!error) error = ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
		if (!error) error = ::posix_spawnp(&pid, argv.front(), &actions, &attributes, argv.data(), environ);
		::posix_spawn_file_actions_destroy(&actions);
	}
	::posix_spawnattr_destroy(&attributes);
	return error;
}

bool validInstallationId(const std::string &id)
{
	return id.size() == 64 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}

// Host-only file under the installation lease. The version and 64 ASCII hex
// key bytes precede the parcel. A big-endian CRC-32 covers all three fields.
constexpr char cacheFile[] = "package.cache";
constexpr std::string_view cacheVersion = "DDPKG001";

uint32_t cacheChecksum(std::string_view data)
{
	return htonl(static_cast<uint32_t>(::crc32(0, reinterpret_cast<const Bytef *>(data.data()),
		static_cast<uInt>(data.size()))));
}

bool regularCache(const struct stat &info)
{
	return S_ISREG(info.st_mode) && info.st_nlink == 1;
}

Outcome<const char *> loadPackageCache(AndroidInstallation &app)
{
	auto failed = [](const char *message) {
		return fail(Code::CaseFailed, message, Json{ { "step", "package_cache" } });
	};
	struct stat info{};
	if (::fstatat(app.lease, cacheFile, &info, AT_SYMLINK_NOFOLLOW) < 0)
	{
		if (errno == ENOENT) return "missing";
		return failed("cannot inspect package.cache");
	}
	if (!regularCache(info)) return failed("package.cache must be a regular file with a single link");
	const int fd = ::openat(app.lease, cacheFile, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) return failed("cannot open package.cache");
	if (::fstat(fd, &info) < 0 || !regularCache(info))
	{
		::close(fd);
		return failed("invalid package.cache file");
	}
	const auto prefix = cacheVersion.size() + app.cache_key.size();
	const auto overhead = static_cast<off_t>(prefix + sizeof(uint32_t));
	if (info.st_size <= overhead || info.st_size - overhead > static_cast<off_t>(runtime::jni::ArtPackageCache::max_bytes))
	{
		::close(fd);
		return "corrupt";
	}
	std::string data(static_cast<size_t>(info.st_size), '\0');
	size_t offset = 0;
	while (offset < data.size())
	{
		const auto count = ::read(fd, data.data() + offset, data.size() - offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0)
		{
			::close(fd);
			return failed("cannot read package.cache");
		}
		offset += static_cast<size_t>(count);
	}
	::close(fd);
	const auto body = std::string_view(data).substr(0, data.size() - sizeof(uint32_t));
	const auto sum = cacheChecksum(body);
	if (!body.starts_with(cacheVersion) ||
		std::memcmp(data.data() + body.size(), &sum, sizeof(sum)) != 0) return "corrupt";
	data.resize(body.size());
	if (data.compare(cacheVersion.size(), app.cache_key.size(), app.cache_key) != 0) return "stale";
	data.erase(0, prefix);
	app.package_cache->parcel = std::move(data);
	return "available";
}

bool storePackageCache(const AndroidInstallation &app)
{
	const auto &parcel = app.package_cache->parcel;
	if (parcel.empty() || parcel.size() > runtime::jni::ArtPackageCache::max_bytes) return false;
	std::string data;
	data.reserve(cacheVersion.size() + app.cache_key.size() + parcel.size() + sizeof(uint32_t));
	data.append(cacheVersion).append(app.cache_key).append(parcel);
	const auto sum = cacheChecksum(data);
	data.append(reinterpret_cast<const char *>(&sum), sizeof(sum));

	const int dir = app.lease;
	const auto temp = ".package.cache." + std::to_string(::getpid());
	const int fd = ::openat(dir, temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0) return false;
	size_t offset = 0;
	while (offset < data.size())
	{
		const auto count = ::write(fd, data.data() + offset, data.size() - offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) break;
		offset += static_cast<size_t>(count);
	}
	const bool written = offset == data.size() && ::fsync(fd) == 0;
	struct stat info{};
	if (::close(fd) == 0 && written &&
		(::fstatat(dir, cacheFile, &info, AT_SYMLINK_NOFOLLOW) == 0 ? regularCache(info) : errno == ENOENT) &&
		::renameat(dir, temp.c_str(), dir, cacheFile) == 0) return ::fsync(dir) == 0;
	::unlinkat(dir, temp.c_str(), 0);
	return false;
}

ToolError traceError(const char *message)
{
	return fail(Code::CaseFailed, message, Json{ { "step", "art_method_trace" } });
}

Outcome<std::string> readMethodTrace(int fd, bool &truncated)
{
	constexpr off_t limit = 16 * 1024 * 1024;
	struct stat info{};
	if (::fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size < 0)
		return traceError("cannot inspect ART method trace");
	truncated = info.st_size > limit;
	std::string data(static_cast<size_t>(std::min(info.st_size, limit)), '\0');
	size_t offset = 0;
	while (offset < data.size())
	{
		const auto count = ::read(fd, data.data() + offset, data.size() - offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return traceError("cannot read ART method trace");
		offset += static_cast<size_t>(count);
	}
	return data;
}

struct Installer
{
	pid_t pid = -1;
	~Installer()
	{
		if (pid <= 0) return;
		::kill(-pid, SIGKILL);
		while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
	}
};

} // namespace

Outcome<Json> deploymentRequest(const std::vector<std::string> &args, runtime::Initialization *init)
{
	using Budget = runtime::Initialization;
	const auto deadline = init ? init->deadline() : Budget::after(Budget::Clock::now(), Budget::defaultTimeoutUs);
	auto failed = [&](std::string message) {
		return fail(Code::CaseFailed, std::move(message), Json{ { "step", args.empty() ? "deployment" : args.front() } });
	};
	auto timeout = [&]() {
		if (init) init->beginCleanup(true);
		return failed("Android installation helper timed out");
	};
	if (args.empty() || std::ranges::any_of(args, [](const auto &arg) { return arg.find('\0') != arg.npos; }))
		return failed("invalid Android installation arguments");
	std::error_code error;
	auto exe = std::filesystem::read_symlink("/proc/self/exe", error);
	if (error) return failed("cannot locate Android installation helper");
	std::vector<std::string> command{ "python3", "-E", "-s", "-B",
		(exe.parent_path() / "mcp/apk_install.py").string() };
	command.insert(command.end(), args.begin(), args.end());

	common::uds::Socket reader, writer;
	std::string reason;
	if (!common::uds::make_pair(&reader, &writer, &reason)) return failed(reason);
	if (Budget::Clock::now() >= deadline) return timeout();
	pid_t pid = -1;
	if (int rc = spawnInstaller(pid, writer.fd(), command))
		return failed("cannot start Android installation helper: " + std::generic_category().message(rc));
	Installer child{ pid };
	writer.close();

	constexpr size_t limit = 1024 * 1024;
	std::string output;
	pollfd input{ reader.fd(), POLLIN, 0 };
	int status = 0;
	for (;;)
	{
		const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Budget::Clock::now());
		if (left.count() <= 0) return timeout();
		if (input.fd < 0)
		{
			// EOF can precede process exit. Keep the same deadline during interpreter shutdown.
			const auto done = ::waitpid(pid, &status, WNOHANG);
			if (done == pid || (done < 0 && errno == ECHILD)) child.pid = -1;
			if (done == pid) break;
			if (done < 0 && errno != EINTR) return failed("cannot wait for Android installation helper");
			::poll(nullptr, 0, 1);
			continue;
		}
		const int ready = ::poll(&input, 1, static_cast<int>(std::min<int64_t>(left.count(), INT_MAX)));
		if (!ready || (ready < 0 && errno == EINTR)) continue;
		if (ready < 0) return failed("cannot poll Android installation helper");
		char buffer[8192];
		const auto count = ::read(input.fd, buffer, sizeof(buffer));
		if (count < 0 && errno == EINTR) continue;
		if (count < 0) return failed("cannot read Android installation response");
		if (!count) input.fd = -1;
		if (output.size() + static_cast<size_t>(count) > limit) return failed("Android installation response too large");
		output.append(buffer, static_cast<size_t>(count));
	}

	if (WIFSIGNALED(status))
		return failed("Android installation helper terminated by signal " + std::to_string(WTERMSIG(status)));
	auto reply = Json::parse(output, nullptr, false);
	if (reply.is_object() && reply.contains("error") && reply.at("error").is_string())
	{
		if (args.front() == "stage" && reply.contains("step") && reply.at("step") == "installation_busy")
			return fail(Code::CaseFailed, "installation is busy", Json{ { "step", "installation_busy" } });
		return failed(reply.at("error").get<std::string>());
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return failed("Android installation helper failed");
	if (!reply.is_object() || reply.contains("error") || output.find('\0') != output.npos)
		return failed("invalid Android installation response");
	return reply;
}

Outcome<Json> listInstallations(const std::filesystem::path &environment, const Json &arguments)
{
	if (environment.empty()) return fail(Code::NotExposed, "no deployed Android environment");
	std::vector<std::string> command{ "list", "--environment", environment.string() };
	if (arguments.contains("after_id"))
	{
		auto after = requireText(arguments, "after_id");
		if (!after.ok()) return after.error();
		if (!validInstallationId(after.value())) return fail(Code::BadArgument, "invalid after_id");
		command.insert(command.end(), { "--after-id", after.value() });
	}
	return deploymentRequest(command);
}

Outcome<std::string> AndroidInstallation::beginMethodTrace()
{
	if (!trace_name_.empty()) return traceError("ART method trace already requested");
	auto package = requireText(receipt, "package");
	if (!validApplicationUid(receipt) || !package.ok() || package.value() == "." || package.value() == ".." ||
		package.value().find('/') != std::string::npos || package.value().find('\0') != std::string::npos)
		return traceError("invalid installation for ART method trace");

	// Walk the user-0 backing tree, never the app-writable /data/user/0 alias.
	for (const char *part : { "state", "data", "data", package.value().c_str(), "cache" })
	{
		const int next = ::openat(trace_dir_ < 0 ? lease : trace_dir_, part,
			O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (trace_dir_ >= 0) ::close(trace_dir_);
		trace_dir_ = next;
		if (next < 0) return traceError("cannot open application cache for ART method trace");
	}
	// mkostemps uses exclusive creation. Anchor it to the directory we opened.
	trace_name_ = "/proc/self/fd/" + std::to_string(trace_dir_) + "/duck-art-XXXXXX.trace";
	trace_fd_ = ::mkostemps(trace_name_.data(), 6, O_CLOEXEC);
	if (trace_fd_ < 0)
	{
		closeMethodTrace();
		return traceError("cannot create ART method trace");
	}
	trace_name_.erase(0, trace_name_.rfind('/') + 1);
	return trace_name_;
}

Outcome<std::string> AndroidInstallation::consumeMethodTrace(bool &truncated)
{
	truncated = false;
	if (trace_fd_ < 0) return traceError("no pending ART method trace");
	auto result = readMethodTrace(trace_fd_, truncated);
	if (!closeMethodTrace()) return traceError("cannot clean up ART method trace");
	return result;
}

bool AndroidInstallation::closeMethodTrace() noexcept
{
	bool clean = true;
	if (trace_fd_ >= 0)
	{
		// The helper can unlink the file as soon as ART holds its own descriptor.
		// If startup stopped earlier, remove only the original directory entry.
		struct stat owned{}, named{};
		clean = ::fstat(trace_fd_, &owned) == 0;
		if (clean && owned.st_nlink != 0)
		{
			clean = ::fstatat(trace_dir_, trace_name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
				named.st_dev == owned.st_dev && named.st_ino == owned.st_ino &&
				::unlinkat(trace_dir_, trace_name_.c_str(), 0) == 0;
		}
		::close(trace_fd_);
		trace_fd_ = -1;
	}
	if (trace_dir_ >= 0) ::close(trace_dir_);
	trace_dir_ = -1;
	return clean;
}

AndroidInstallation::~AndroidInstallation()
{
	closeMethodTrace();
	if (lease >= 0) ::close(lease);
}

void AndroidInstallation::finishPackageCache()
{
	if (!package_cache) return;
	if (package_cache->restored) cache_status = "hit";
	else if (!package_cache->received || package_cache->parcel.empty()) cache_status = "unsupported";
	else cache_status = storePackageCache(*this) ? "stored" : "write_failed";
}

Outcome<std::unique_ptr<AndroidInstallation>> prepareInstallation(const std::filesystem::path &environment,
	const Json &arguments, runtime::Initialization *init)
{
	namespace fs = std::filesystem;
	const bool reopen = arguments.contains("installation_id");
	if (reopen == arguments.contains("apk"))
		return fail(Code::BadArgument, "provide exactly one of apk or installation_id");
	auto source = requireText(arguments, reopen ? "installation_id" : "apk");
	if (!source.ok()) return source.error();
	if (reopen && !validInstallationId(source.value()))
		return fail(Code::BadArgument, "installation_id must be a lowercase SHA-256 digest");
	if (source.value().find('\0') != std::string::npos)
		return fail(Code::BadArgument, "installation arguments must not contain NUL");
	const auto entry = givenTextOr(arguments, "entry", "library");
	const bool select_library = entry == "library" || arguments.contains("library");
	std::vector<std::string> command{ "stage", "--environment", environment.string() };
	if (select_library)
	{
		auto library = requireText(arguments, "library");
		if (!library.ok()) return library.error();
		if (library.value().find('\0') != std::string::npos)
			return fail(Code::BadArgument, "installation arguments must not contain NUL");
		if (library.value().starts_with("assets/") && entry == "application")
			return fail(Code::BadArgument, "an explicit APK asset requires entry=library or entry=attach");
		command.emplace_back("--library=" + library.value());
		if (const auto inputs = arguments.find("library_inputs");
			inputs != arguments.end() && inputs->contains("asset_copy"))
		{
			if (!library.value().starts_with("assets/"))
				return fail(Code::BadArgument, "asset_copy requires an assets/ library");
			command.emplace_back("--asset-copy=" + givenText(*inputs, "asset_copy"));
		}
	}
	if (init) init->enter("apk_install");
	const auto apps = environment / "apps";
	auto lock = [](const fs::path &path, const char *step) -> Outcome<std::unique_ptr<AndroidInstallation>> {
		auto owner = std::make_unique<AndroidInstallation>();
		owner->lease = ::open(path.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (owner->lease < 0)
			return fail(Code::CaseFailed, "cannot open installation directory", Json{ { "step", step } });
		if (::flock(owner->lease, LOCK_EX | LOCK_NB) != 0)
			return fail(Code::CaseFailed, "installation is busy or cannot be locked",
				Json{ { "step", "installation_busy" } });
		return owner;
	};
	// Serialize publication, then retain only the selected installation lock.
	auto publishing = lock(apps, "apk_install");
	if (!publishing.ok()) return publishing.error();
	std::unique_ptr<AndroidInstallation> owner;
	std::string scratch;
	if (reopen)
	{
		// The ID is known, so claim the installation before checking writable state.
		auto locked = lock(apps / source.value(), "stage");
		if (!locked.ok()) return locked.error();
		owner = std::move(locked).value();
		command.insert(command.end(), { "--installation-id", source.value() });
	}
	else
	{
		scratch = (apps / ".prepare-XXXXXX").string();
		if (!::mkdtemp(scratch.data()))
			return fail(Code::CaseFailed, "cannot create staging directory", Json{ { "step", "apk_install" } });
		command.insert(command.end(), { "--scratch", scratch, "--apk=" + hostPath(source.value()) });
	}
	auto staged = deploymentRequest(command, init);
	if (!scratch.empty())
	{
		// The child may have exceeded its budget in the middle of extraction.
		std::error_code cleanup;
		fs::remove_all(scratch, cleanup);
		if (cleanup) return fail(Code::CaseFailed, "cannot remove installation staging directory",
			Json{ { "step", "apk_cleanup" } });
	}
	if (!staged.ok()) return staged.error();
	const auto &result = staged.value();
	auto id = requireText(result, "id");
	if (!id.ok() || !validInstallationId(id.value()) || !validApplicationUid(result) ||
		(reopen && (id.value() != source.value() || !result.contains("reused") || result.at("reused") != true)) ||
		!requireText(result, "package").ok() || !requireText(result, "source_dir").ok() ||
		!result.contains("target") || !(select_library ? result.at("target").is_object() : result.at("target").is_null()))
		return fail(Code::CaseFailed, "invalid installation receipt", Json{ { "step", "apk_install" } });
	const auto directory = apps / id.value();
	if (!owner)
	{
		auto locked = lock(directory, "apk_install");
		if (!locked.ok()) return locked.error();
		owner = std::move(locked).value();
	}
	owner->record = (directory / "install.json").string();
	owner->receipt = std::move(staged).value();
	if (owner->receipt.contains("package_cache_key"))
	{
		auto key = requireText(owner->receipt, "package_cache_key");
		if (!key.ok() || !validInstallationId(key.value()))
			return fail(Code::CaseFailed, "invalid package cache key", Json{ { "step", "package_cache" } });
		owner->receipt.erase("package_cache_key");
		if (entry != "application") return owner;
		owner->cache_key = std::move(key).value();
		owner->package_cache = std::make_shared<runtime::jni::ArtPackageCache>();
		auto loaded = loadPackageCache(*owner);
		if (!loaded.ok()) return loaded.error();
		owner->cache_status = loaded.value();
	}
	return owner;
}

Outcome<std::string> configureInstalledLibrary(const AndroidInstallation &installation,
	const std::filesystem::path &environment, runtime::RuntimeConfig &config)
{
	namespace fs = std::filesystem;
	auto failed = [](const char *reason) {
		return fail(Code::CaseFailed, reason, Json{ { "step", "installed_library" } });
	};
	// The installer already verified the archive and its extracted bytes. Tie
	// all host paths back to the lease, never to a caller-supplied path.
	const auto &receipt = installation.receipt;
	try
	{
		const auto id = receipt.at("id").get<std::string>();
		const auto directory = environment / "apps" / id;
		const auto code = directory / "code";
		const auto state = directory / "state";
		if (!validInstallationId(id) || directory / "install.json" != installation.record)
			return failed("invalid installation location");
		std::ifstream input(installation.record);
		if (!input) return failed("cannot read install.json");
		const auto install = Json::parse(input);
		for (const auto *field : { "package", "uid", "user", "abi", "source_dir", "native_library_dir",
				"extract_native_libs" })
		{
			if (install.at(field) != receipt.at(field)) return failed("install.json differs from installation receipt");
		}
		const auto source = install.at("source_dir").get<std::string>();
		const auto native = install.at("native_library_dir").get<std::string>();
		if (!validApplicationUid(install) || install.at("abi") != "arm64-v8a" ||
			!source.starts_with("/data/app/") || !source.ends_with("/base.apk") ||
			source.find('\0') != std::string::npos || fs::path(source).lexically_normal().string() != source ||
			native != source.substr(0, source.rfind('/')) + "/lib/arm64" ||
			install.at("filesystem_roots") != Json::array({ code.string() }) ||
			install.at("filesystem_write_root") != state.string() ||
			install.at("host_apk") != (code / fs::path(source).relative_path()).string())
			return failed("invalid installed library mounts");

		const auto &target = receipt.at("target");
		const auto name = target.at("name").get<std::string>();
		const auto &libraries = install.at("native_libraries");
		if (!libraries.is_array() || !name.starts_with("lib") || !name.ends_with(".so") ||
			name.find_first_of("/\\") != std::string::npos || name.find('\0') != std::string::npos)
			return failed("invalid target library name");

		std::vector<std::string> search;
		std::shared_ptr<runtime::vfs::ApkLibraries> embedded;
		const bool extracted = install.at("extract_native_libs").get<bool>();
		if (extracted)
		{
			if (!libraries.empty()) search.push_back((code / fs::path(native).relative_path()).string());
		}
		else
		{
			embedded = runtime::vfs::embeddedLibraries(install, code, source);
			if (!embedded) return failed("invalid embedded library index");
		}
		if (install.at("library_search_paths") != Json(search)) return failed("invalid library search paths");

		std::string path;
		if (target.at("apk_member") == "assets/" + name)
		{
			using Index = runtime::vfs::ApkLibraries;
			path = source + "!/assets/" + name;
			if (target.at("guest_path") != path) return failed("invalid asset path");
			for (const auto key : { "header_offset", "compressed_size", "method", "size", "crc32" })
			{
				if (!target.at(key).is_number_unsigned() || target.at(key).get<uint64_t>() > UINT32_MAX)
					return failed("invalid asset ZIP record");
			}
			if (target.at("size") == 0 || target.at("size") > 128u * 1024 * 1024 ||
				(target.at("method") != 0 && target.at("method") != Z_DEFLATED))
				return failed("unsupported asset size or compression");
			if (!embedded)
			{
				embedded = std::make_shared<Index>();
				embedded->host_apk = install.at("host_apk").get<std::string>();
			}
			else if (!libraries.empty()) search.push_back(embedded->directory);
			embedded->entries.emplace(path, Index::Entry{ target.at("header_offset"), target.at("size"),
				target.at("crc32"), Index::Asset{ target.at("compressed_size"), target.at("method") } });
		}
		else
		{
			const auto found = std::find_if(libraries.begin(), libraries.end(), [&](const Json &library) {
				return library.at("name") == name;
			});
			if (found == libraries.end() || target.at("apk_member") != "lib/arm64-v8a/" + name ||
				found->at("apk_member") != target.at("apk_member") || found->at("guest_path") != target.at("guest_path"))
				return failed("target library differs from installation receipt");
			if (extracted && !runtime::vfs::matchesExtractedLibrary(*found, code, native, name))
				return failed("invalid extracted library path");
			path = found->at(extracted ? "host_path" : "guest_path").get<std::string>();
		}

		config.device.uid = install.at("uid").get<uint32_t>();
		config.device.gid = config.device.uid;
		config.device.process_name = install.at("package").get<std::string>();
		config.filesystem_roots = { code.string(), (environment / "host-app").string(), (environment / "root").string() };
		config.filesystem_write_root = state.string();
		config.mmap_immutable_roots = true;
		config.library_search_paths = std::move(search);
		config.exec_linker_config = (environment / "ld.config.txt").string();
		config.apk_libraries = std::move(embedded);
		return path;
	}
	catch (const Json::exception &)
	{
		return failed("invalid installation record for target library");
	}
}

} // namespace duckemu::mcp
