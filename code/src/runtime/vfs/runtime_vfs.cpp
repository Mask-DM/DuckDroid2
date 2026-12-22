// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/runtime_vfs.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fcntl.h>
#include <utility>

#include <zlib.h>

#include "runtime/vfs/backends/host_paths.hpp"
#include "runtime/vfs/file.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

// Use the same open description for validation, ELF parsing and later page
// refills. No guest descriptor or mutable sequential offset is involved.
bool readExact(File &file, uint64_t offset, void *buffer, size_t length)
{
	auto *bytes = static_cast<uint8_t *>(buffer);
	while (length)
	{
		auto n = file.readAt(offset, bytes, length);
		if (!n.ok() || !n.value()) return false;
		bytes += n.value();
		offset += n.value();
		length -= n.value();
	}
	return true;
}

// A deflated asset is an explicit loader input, never an installed library.
// Stream the compressed side so only the ELF and one read buffer are live.
bool inflateAsset(File &input, uint64_t offset, uint32_t compressed, std::vector<uint8_t> &bytes)
{
	z_stream stream{};
	if (::inflateInit2(&stream, -MAX_WBITS) != Z_OK) return false;
	std::array<uint8_t, 32 * 1024> chunk;
	// Allow the decoder to finish a block at exactly the declared length
	// while still detecting overlong output.
	uint8_t extra;
	stream.next_out = bytes.data();
	stream.avail_out = static_cast<uInt>(bytes.size());
	int status = Z_OK;
	while (status == Z_OK && stream.total_out <= bytes.size())
	{
		if (!stream.avail_in && compressed)
		{
			const auto count = std::min<uint32_t>(compressed, chunk.size());
			if (!readExact(input, offset, chunk.data(), count)) break;
			offset += count;
			stream.next_in = chunk.data();
			stream.avail_in = count;
			compressed -= count;
		}
		if (!stream.avail_out)
		{
			stream.next_out = &extra;
			stream.avail_out = 1;
		}
		status = ::inflate(&stream, Z_NO_FLUSH);
	}
	const bool exact = status == Z_STREAM_END && !compressed && !stream.avail_in && stream.total_out == bytes.size();
	::inflateEnd(&stream);
	return exact;
}

// Staging already selected the central-directory entry. Recheck the local
// header against the record and read only this member, never the whole APK.
Result<LibraryInput> readApkLibrary(const LibraryFile &library, std::string_view path)
{
	const auto &input = library.file;
	const auto &entry = *library.member;
	auto invalid = [&](std::string_view reason) {
		return Error{ ErrorCode::InvalidArgument, "invalid embedded ARM64 library " +
			std::string(path) + ": " + std::string(reason) };
	};
	std::array<uint8_t, 30> header{};
	if (!readExact(*input, entry.header_offset, header.data(), header.size()))
	{
		return invalid("truncated local header");
	}
	const auto word = [&](size_t pos) -> uint32_t {
		return header[pos] | (uint32_t{ header[pos + 1] } << 8);
	};
	const auto dword = [&](size_t pos) { return word(pos) | (word(pos + 2) << 16); };
	const auto method = entry.asset ? entry.asset->method : 0;
	const auto compressed = entry.asset ? entry.asset->compressed_size : entry.size;
	if (dword(0) != 0x04034b50 || (word(6) & 1) != 0 || word(8) != static_cast<uint32_t>(method) ||
		(method != 0 && method != Z_DEFLATED) || (!method && compressed != entry.size))
	{
		return invalid(entry.asset ? "invalid asset ZIP header, encryption or compression" :
			"expected an unencrypted stored ZIP member");
	}
	// With a data descriptor, local CRC and sizes can be zero.
	const auto matches = [&](size_t position, uint32_t expected) {
		const auto field = dword(position);
		return field == expected || ((word(6) & 8) && field == 0);
	};
	if (!matches(14, entry.crc32) || !matches(18, compressed) || !matches(22, entry.size))
	{
		return invalid("local header size or CRC mismatch");
	}
	const auto offset = uint64_t{ entry.header_offset } + header.size() + word(26) + word(28);
	if ((!entry.asset && offset % kGuestPageSize) || offset + compressed > library.size)
	{
		return invalid("unaligned or out-of-range payload");
	}
	std::string name(word(26), '\0');
	const auto separator = path.rfind("!/");
	if (separator == path.npos || !readExact(*input, uint64_t{ entry.header_offset } + header.size(), name.data(), name.size()) ||
		name != path.substr(separator + 2))
	{
		return invalid("member name mismatch");
	}
	std::vector<uint8_t> bytes(entry.size);
	const bool read = method == Z_DEFLATED ? inflateAsset(*input, offset, compressed, bytes) :
		readExact(*input, offset, bytes.data(), bytes.size());
	if (!read || ::crc32(0, bytes.data(), entry.size) != entry.crc32)
	{
		return invalid("truncated payload or CRC mismatch");
	}
	LibraryInput result{ std::move(bytes), {} };
	if (!entry.asset)
	{
		// The linker identifies the member, while /proc maps the containing APK.
		result.mapping = { std::make_shared<MappedFile>(std::string(input->path()),
			library.device, library.inode, input, offset + entry.size), offset };
	}
	return result;
}

} // namespace

RuntimeVfs::RuntimeVfs(std::vector<std::string> search_paths,
	const std::vector<std::string> &filesystem_roots, std::shared_ptr<const ApkLibraries> apk,
	const std::string &write_root)
	: search_paths_(std::move(search_paths)), write_root_(write_root.empty() ? "" : canonicalRoot(write_root)),
	  apk_(std::move(apk))
{
	for (const auto &path : filesystem_roots)
	{
		if (path.empty())
		{
			continue;
		}
		std::error_code error;
		auto configured = std::filesystem::absolute(path, error).lexically_normal();
		auto canonical = canonicalRoot(path);
		if (!error && !canonical.empty())
		{
			roots_.push_back({ configured.string(), std::move(canonical) });
		}
	}
}

void RuntimeVfs::addSearchPath(std::string path)
{
	search_paths_.push_back(std::move(path));
}

Result<LibraryFile> RuntimeVfs::openLibrary(const std::string &path, std::string_view guest_path) const
{
	std::shared_ptr<const ApkLibraries::Entry> entry;
	if (apk_)
	{
		auto found = apk_->entries.find(path);
		if (found != apk_->entries.end()) entry = { apk_, &found->second };
	}
	const auto &source = entry ? apk_->host_apk : path;
	const auto name = entry ? std::string_view(path).substr(0, path.rfind("!/")) : guest_path;
	std::error_code error;
	const auto canonical = !entry && !name.empty() && !write_root_.empty() ?
		std::filesystem::canonical(source, error) : std::filesystem::path{};
	const bool overlay = !error && !canonical.empty() && isWithin(canonical, write_root_);
	auto opened = overlay ?
		HostFile::openWritable(std::string(name), canonical.string(), O_RDONLY, 0, 0, write_root_) :
		HostFile::open(std::string(name), source, true);
	if (!opened.ok()) return opened.error();
	std::shared_ptr<HostFile> input = std::move(opened).value();
	auto info = input->stat();
	if (!info.ok()) return info.error();
	return LibraryFile{ std::move(input), info.value().device, info.value().inode, info.value().size,
		std::move(entry) };
}

bool LibraryFile::sameObject(const LibraryFile &other) const
{
	return device == other.device && inode == other.inode && member == other.member;
}

Result<LibraryInput> LibraryFile::read(const std::string &path) const
{
	if (member) return readApkLibrary(*this, path);
	LibraryInput result;
	result.bytes.resize(size);
	if (!readExact(*file, 0, result.bytes.data(), result.bytes.size()))
		return Error{ ErrorCode::Internal, "cannot read " + path };
	if (!file->path().empty())
	{
		result.mapping.source = std::make_shared<MappedFile>(std::string(file->path()),
			device, inode, file, size);
	}
	return result;
}

std::optional<std::string> RuntimeVfs::findModule(std::string_view directory, std::string_view name) const
{
	namespace fs = std::filesystem;
	std::error_code error;
	fs::path candidate = fs::path(directory) / name;
	if (apk_ && (directory == apk_->directory || directory.ends_with("/base.apk!/assets")))
	{
		if (isApkLibrary(candidate.string())) return candidate.string();
		return std::nullopt;
	}
	if (!roots_.empty())
	{
		// Search directories may use a host alias, while a loaded caller's
		// directory uses the real root. Never follow guest links on the host.
		const auto absolute = fs::absolute(candidate, error).lexically_normal();
		if (error)
		{
			return std::nullopt;
		}
		const Root *mount = nullptr;
		std::string_view prefix;
		for (const auto &root : roots_)
		{
			for (const auto *path : { &root.configured, &root.canonical })
			{
				if (path->size() > prefix.size() && isWithin(absolute, *path))
				{
					mount = &root;
					prefix = *path;
				}
			}
		}
		if (mount != nullptr)
		{
			auto entry = resolveGuestPath(mount->canonical, absolute.lexically_relative(prefix).string());
			if (!entry.ok())
			{
				return std::nullopt;
			}
			candidate = entry.value().path;
		}
	}
	if (!fs::is_regular_file(candidate, error))
	{
		return std::nullopt;
	}
	return candidate.string();
}

Result<std::string> RuntimeVfs::resolveModule(std::string_view name,
	std::string_view requesting_directory) const
{
	if (!requesting_directory.empty())
	{
		if (auto path = findModule(requesting_directory, name))
		{
			return *path;
		}
	}
	for (const std::string &directory : search_paths_)
	{
		if (auto path = findModule(directory, name))
		{
			return *path;
		}
	}
	if (name.empty() || name.find('/') != std::string_view::npos)
	{
		return Error{ ErrorCode::NotFound, "cannot find " + std::string(name) };
	}
	return resolveAndroidLibrary(name, requesting_directory);
}

} // namespace duckemu::runtime::vfs
