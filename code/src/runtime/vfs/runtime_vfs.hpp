// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/memory/region.hpp"

namespace duckemu::runtime::vfs
{

// Immutable ZIP32 index for one session. Keys are absolute guest paths.
// Only an explicitly selected asset may be compressed or unaligned.
struct ApkLibraries
{
	struct Asset
	{
		uint32_t compressed_size;
		uint16_t method;
	};
	struct Entry
	{
		uint32_t header_offset;
		uint32_t size;
		uint32_t crc32;
		std::optional<Asset> asset = std::nullopt;
	};
	std::string host_apk;
	std::string directory;
	std::map<std::string, Entry, std::less<>> entries;
};

// File identity is taken from the descriptor that supplied the bytes.
// An explicit asset or a host input outside the VFS has no guest file mapping.
struct LibraryInput
{
	std::vector<uint8_t> bytes;
	MappedFileSlice mapping;
};

class HostFile;

// Keep the descriptor alive even for inputs that have no guest VMA. An
// unlinked inode cannot be recycled while a loaded object still refers to it.
struct LibraryFile
{
	std::shared_ptr<HostFile> file;
	uint64_t device = 0;
	uint64_t inode = 0;
	uint64_t size = 0;
	// Alias the exact entry in the immutable installation index. Two names
	// claiming the same ZIP offset must each pass local header validation.
	std::shared_ptr<const ApkLibraries::Entry> member;

	[[nodiscard]] bool sameObject(const LibraryFile &other) const;
	[[nodiscard]] Result<LibraryInput> read(const std::string &path) const;
};

// Host search paths used by the loader outside Android linker namespaces.
class RuntimeVfs
{
    public:
	RuntimeVfs() = default;
	explicit RuntimeVfs(std::vector<std::string> search_paths,
		const std::vector<std::string> &filesystem_roots = {},
		std::shared_ptr<const ApkLibraries> apk = {}, const std::string &write_root = {});

	RuntimeVfs(const RuntimeVfs &) = delete;
	RuntimeVfs &operator=(const RuntimeVfs &) = delete;

	void addSearchPath(std::string path);
	[[nodiscard]] bool isApkLibrary(std::string_view path) const
	{
		return apk_ && apk_->entries.contains(path);
	}

	// Identify the file before deciding whether its bytes are needed.
	[[nodiscard]] Result<LibraryFile> openLibrary(const std::string &path, std::string_view guest_path) const;

	// Resolves a DT_NEEDED name: the requesting module's directory first, then
	// configured paths, then the guest's public ARM64 system libraries or
	// a unique APEX that exports the library to this caller.
	[[nodiscard]] Result<std::string> resolveModule(std::string_view name,
		std::string_view requesting_directory) const;

	[[nodiscard]] const std::vector<std::string> &searchPaths() const
	{
		return search_paths_;
	}

    private:
	struct Root
	{
		std::string configured;
		std::string canonical;
	};
	[[nodiscard]] std::optional<std::string> findModule(std::string_view directory, std::string_view name) const;
	[[nodiscard]] Result<std::string> resolveAndroidLibrary(std::string_view name,
		std::string_view requesting_directory) const;
	std::vector<std::string> search_paths_;
	std::vector<Root> roots_;
	std::string write_root_;
	std::shared_ptr<const ApkLibraries> apk_;
};

} // namespace duckemu::runtime::vfs
