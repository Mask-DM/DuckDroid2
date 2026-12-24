// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/dex/dex_declarations.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <new>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unzip.h>

namespace duckemu::runtime::jni
{
namespace
{
struct BootClass
{
	std::string_view name, parent;
};

constexpr BootClass kBootClasses[] = {
#include "duckemu_boot_classes.inc"
};

// Host resource limits, independent of the DEX format's own constraints.
constexpr uint32_t kMaxZipEntries = 1u << 20;
constexpr uint32_t kMaxDexFiles = 256;
constexpr uint64_t kMaxDexBytes = 128u << 20;
constexpr uint64_t kMaxTotalBytes = 1u << 30;

std::string dexName(uint32_t index)
{
	return index == 1 ? "classes.dex" : "classes" + std::to_string(index) + ".dex";
}

uint32_t descriptorHash(std::string_view descriptor)
{
	return static_cast<uint32_t>(std::hash<std::string_view>{}(descriptor));
}

struct DexEntry
{
	unz64_file_pos position{};
	unsigned size = 0;
	std::optional<std::vector<uint32_t>> hashes;
	std::optional<Error> error;
};

Error zipError(const std::string &location, std::string_view action, int code)
{
	return Error{ ErrorCode::InvalidArgument,
		location + ": " + std::string(action) + " failed (minizip " + std::to_string(code) + ")" };
}
} // namespace

struct DexDeclarations::Impl
{
	explicit Impl(std::string path) : apk(std::move(path)) {}
	~Impl()
	{
		if (zip) unzClose(zip);
	}

	std::string apk;
	unzFile zip = nullptr;
	std::optional<Error> directory_error;
	std::map<uint32_t, DexEntry> entries;

	// One live DEX. Destroy the ART view before replacing its backing bytes.
	uint32_t current = 0;
	std::unique_ptr<uint8_t[]> bytes;
	std::unique_ptr<AospDex> dex;

	Result<void> indexArchive(const std::string &path)
	{
		zip = unzOpen64(path.c_str());
		if (!zip) return Error{ ErrorCode::InvalidArgument, apk + ": cannot open DEX archive as ZIP" };
		unz_global_info64 directory{};
		int status = unzGetGlobalInfo64(zip, &directory);
		if (status != UNZ_OK) return zipError(apk, "read ZIP directory", status);
		if (directory.number_entry > kMaxZipEntries)
			return Error{ ErrorCode::Unsupported, apk + ": too many ZIP entries" };

		// minizip can consult the whole filename for Unicode extra fields.
		auto buffer = std::make_unique_for_overwrite<char[]>(UINT16_MAX + 1);
		uint64_t total = 0;
		for (uint64_t i = 0; i < directory.number_entry; ++i)
		{
			status = i == 0 ? unzGoToFirstFile(zip) : unzGoToNextFile(zip);
			if (status != UNZ_OK) return zipError(apk, "seek ZIP directory entry", status);
			unz_file_info64 info{};
			status = unzGetCurrentFileInfo64(zip, &info, buffer.get(), UINT16_MAX + 1, nullptr, 0, nullptr, 0);
			if (status != UNZ_OK) return zipError(apk, "read ZIP directory entry", status);
			const std::string_view name(buffer.get(), info.size_filename);
			if (!name.starts_with("classes") || !name.ends_with(".dex")) continue;
			auto suffix = name;
			suffix.remove_prefix(std::string_view("classes").size());
			suffix.remove_suffix(std::string_view(".dex").size());
			uint32_t index = 1;
			if (!suffix.empty())
			{
				if (suffix.find_first_not_of("0123456789") != std::string_view::npos) continue;
				const auto parsed = std::from_chars(suffix.data(), suffix.data() + suffix.size(), index);
				if (parsed.ec != std::errc{} || index > kMaxDexFiles)
					return Error{ ErrorCode::Unsupported, apk + ": DEX index exceeds " + std::to_string(kMaxDexFiles) };
				if (index <= 1 || suffix.front() == '0')
					return Error{ ErrorCode::InvalidArgument, apk + ": invalid DEX entry " + std::string(name) };
			}
			const std::string location = apk + "!" + std::string(name);
			auto [it, inserted] = entries.try_emplace(index);
			if (!inserted) return Error{ ErrorCode::InvalidArgument, location + ": duplicate DEX entry" };
			if ((info.flag & 1u) || (info.compression_method != 0 && info.compression_method != Z_DEFLATED))
				return Error{ ErrorCode::Unsupported, location + ": unsupported encryption or compression" };
			if (info.uncompressed_size > kMaxDexBytes || info.uncompressed_size > kMaxTotalBytes - total)
				return Error{ ErrorCode::Unsupported, location + ": DEX size limit exceeded" };
			total += info.uncompressed_size;
			it->second.size = static_cast<unsigned>(info.uncompressed_size);
			status = unzGetFilePos64(zip, &it->second.position);
			if (status != UNZ_OK) return zipError(location, "record ZIP position", status);
		}
		uint32_t expected = 1;
		for (const auto &[index, entry] : entries)
		{
			if (index != expected)
				return Error{ ErrorCode::InvalidArgument, apk + ": missing " + dexName(expected) + " before " + dexName(index) };
			++expected;
		}
		return {};
	}

	Result<void> load(uint32_t index, DexEntry &entry)
	{
		const std::string location = apk + "!" + dexName(index);
		int status = unzGoToFilePos64(zip, &entry.position);
		if (status != UNZ_OK) return zipError(location, "seek DEX", status);
		if (entry.size == 0) return Error{ ErrorCode::InvalidArgument, location + ": empty DEX" };
		current = 0;
		dex.reset();
		bytes.reset();
		std::unique_ptr<uint8_t[]> data(new (std::nothrow) uint8_t[entry.size]);
		if (!data) return Error{ ErrorCode::OutOfMemory, location + ": cannot allocate DEX bytes" };
		status = unzOpenCurrentFile(zip);
		if (status != UNZ_OK) return zipError(location, "open DEX", status);
		unsigned offset = 0;
		while (offset < entry.size)
		{
			status = unzReadCurrentFile(zip, data.get() + offset, entry.size - offset);
			if (status <= 0) break;
			offset += static_cast<unsigned>(status);
		}
		// minizip checks CRC32 on close after all uncompressed bytes were read.
		const int closed = unzCloseCurrentFile(zip);
		if (status < 0) return zipError(location, "read DEX", status);
		if (offset != entry.size) return Error{ ErrorCode::InvalidArgument, location + ": truncated DEX entry" };
		if (closed == UNZ_CRCERROR) return Error{ ErrorCode::InvalidArgument, location + ": ZIP CRC32 mismatch" };
		if (closed != UNZ_OK) return zipError(location, "close DEX", closed);

		return verify(index, entry, location, std::move(data));
	}

	Result<void> verify(uint32_t index, DexEntry &entry, const std::string &location,
		std::unique_ptr<uint8_t[]> data)
	{
		std::string reason;
		auto file = AospDex::open({ data.get(), entry.size }, location, &reason);
		if (!file) return Error{ ErrorCode::InvalidArgument, std::move(reason) };
		if (!entry.hashes)
		{
			std::vector<uint32_t> hashes;
			file->forEachClass([&](std::string_view descriptor) { hashes.push_back(descriptorHash(descriptor)); });
			std::sort(hashes.begin(), hashes.end());
			entry.hashes = std::move(hashes);
		}
		bytes = std::move(data);
		dex = std::move(file);
		current = index;
		return {};
	}

	Result<void> openSupplement()
	{
		if (apk.empty() || apk.find('\0') != std::string::npos)
			return Error{ ErrorCode::InvalidArgument, "invalid supplemental DEX path" };

		// Pin the file before probing its format so neither a FIFO nor a
		// path replacement can redirect the subsequent minizip open.
		struct Descriptor
		{
			int fd;
			~Descriptor() { if (fd >= 0) ::close(fd); }
		};
		const Descriptor source{ ::open(apk.c_str(), O_PATH | O_CLOEXEC) };
		if (source.fd < 0)
			return Error{ errno == ENOENT ? ErrorCode::NotFound : ErrorCode::InvalidArgument,
				apk + ": cannot open supplemental DEX source" };
		struct stat info{};
		if (::fstat(source.fd, &info) != 0 || !S_ISREG(info.st_mode))
			return Error{ ErrorCode::InvalidArgument, apk + ": expected a regular file" };
		const std::string pinned = "/proc/self/fd/" + std::to_string(source.fd);
		std::ifstream stream(pinned, std::ios::binary);
		char magic[4];
		if (!stream.read(magic, sizeof(magic)))
			return Error{ ErrorCode::InvalidArgument, apk + ": cannot read supplemental DEX header" };
		if (std::string_view(magic, sizeof(magic)) != "dex\n") return indexArchive(pinned);

		if (info.st_size < 0 || static_cast<uint64_t>(info.st_size) > kMaxDexBytes)
			return Error{ ErrorCode::Unsupported, apk + ": DEX size limit exceeded" };
		auto &entry = entries[1];
		entry.size = static_cast<unsigned>(info.st_size);
		std::unique_ptr<uint8_t[]> data(new (std::nothrow) uint8_t[entry.size]);
		if (!data) return Error{ ErrorCode::OutOfMemory, apk + ": cannot allocate DEX bytes" };
		stream.seekg(0);
		if (!stream.read(reinterpret_cast<char *>(data.get()), entry.size) ||
			stream.peek() != std::ifstream::traits_type::eof() || stream.bad())
			return Error{ ErrorCode::InvalidArgument, apk + ": cannot read complete DEX file" };
		return verify(1, entry, apk, std::move(data));
	}
};

DexDeclarations::DexDeclarations(std::string apk_path) : impl_(std::make_unique<Impl>(std::move(apk_path))) {}
DexDeclarations::~DexDeclarations() = default;

Result<void> DexDeclarations::prepareSupplement()
{
	if (impl_->directory_error) return *impl_->directory_error;
	if (impl_->dex) return {};
	if (!impl_->zip)
	{
		auto opened = impl_->openSupplement();
		if (!opened.ok())
		{
			impl_->directory_error = opened.error();
			return opened.error();
		}
		if (impl_->dex) return {}; // Standalone DEX was verified during open.
	}
	if (impl_->entries.empty())
		return Error{ ErrorCode::InvalidArgument, impl_->apk + ": missing classes.dex" };
	auto &primary = impl_->entries.at(1);
	if (primary.error) return *primary.error;
	auto loaded = impl_->load(1, primary);
	if (!loaded.ok()) primary.error = loaded.error();
	return loaded;
}

std::size_t DexDeclarations::verifiedFileCount() const
{
	return std::count_if(impl_->entries.begin(), impl_->entries.end(),
		[](const auto &entry) { return entry.second.hashes.has_value(); });
}

std::optional<DexClass> DexDeclarations::lookupBoot(std::string_view name)
{
	const auto boot = std::lower_bound(std::begin(kBootClasses), std::end(kBootClasses), name,
		[](const BootClass &entry, std::string_view key) { return entry.name < key; });
	if (boot != std::end(kBootClasses) && boot->name == name)
	{
		DexClass found;
		found.parent = boot->parent;
		found.boot_api = true;
		return std::optional{ std::move(found) };
	}
	return std::nullopt;
}

Result<std::optional<DexClass>> DexDeclarations::lookup(std::string_view name)
{
	if (impl_->apk.empty()) return std::optional<DexClass>{};
	if (impl_->directory_error) return *impl_->directory_error;
	if (!impl_->zip && !impl_->dex)
	{
		auto result = impl_->indexArchive(impl_->apk);
		if (!result)
		{
			impl_->directory_error = result.error();
			return result.error();
		}
	}

	const std::string descriptor = "L" + std::string(name) + ";";
	const auto hash = descriptorHash(descriptor);
	for (auto &[index, entry] : impl_->entries)
	{
		if (entry.error) return *entry.error;
		// A hash miss skips inflation and ART verification. A hit still needs
		// an exact class_def match, preserving DEX order even on collisions.
		if (entry.hashes && !std::binary_search(entry.hashes->begin(), entry.hashes->end(), hash)) continue;
		if (impl_->current != index)
		{
			auto result = impl_->load(index, entry);
			if (!result)
			{
				entry.error = result.error();
				return result.error();
			}
		}
		DexClass found;
		const bool defined = impl_->dex->visit(descriptor,
			[&](std::string_view parent, bool is_interface) {
				found.is_interface = is_interface;
				if (!parent.empty()) found.parent = parent.substr(1, parent.size() - 2);
			},
			[&](std::string_view type) {
				found.interfaces.emplace_back(type.substr(1, type.size() - 2));
			},
			[&](std::string_view method, std::string_view signature, bool is_static, bool is_native) {
				found.methods.push_back({ std::string(method), std::string(signature), is_static, is_native });
			},
			[&](std::string_view field, std::string_view type, bool is_static, bool is_final, bool is_volatile) {
				found.fields.push_back({ std::string(field), std::string(type), is_static, is_final, is_volatile });
			});
		if (defined) return std::optional{ std::move(found) };
	}
	return std::optional<DexClass>{};
}

Result<DexFieldFlow> DexDeclarations::fieldFlow(std::string_view owner, std::string_view name,
	std::string_view signature)
{
	if (auto prepared = prepareSupplement(); !prepared) return prepared.error();
	auto found = lookup(owner);
	if (!found) return found.error();
	if (!found.value()) return Error{ ErrorCode::NotFound, "input DEX class not found" };
	std::string error;
	auto flow = impl_->dex->fieldFlow("L" + std::string(owner) + ";", name, signature, error);
	if (!flow) return Error{ ErrorCode::Unsupported, std::move(error) };
	flow->dex_index = impl_->current;
	return std::move(*flow);
}

Result<std::optional<std::string>> DexDeclarations::publicStringConstant(std::string_view owner,
	std::string_view name)
{
	if (auto prepared = prepareSupplement(); !prepared) return prepared.error();
	auto found = lookup(owner);
	if (!found.ok()) return found.error();
	if (!found.value()) return std::optional<std::string>{};
	return impl_->dex->publicStringConstant("L" + std::string(owner) + ";", name);
}

Result<std::vector<std::string>> DexDeclarations::staticObjectReaders(std::string_view owner, std::string_view field, std::string_view type_name)
{
	if (auto prepared = prepareSupplement(); !prepared) return prepared.error();
	auto found = lookup(owner);
	if (!found) return found.error();
	if (!found.value()) return Error{ ErrorCode::NotFound, "input DEX class not found" };
	std::string error;
	auto readers = impl_->dex->staticObjectReaders("L" + std::string(owner) + ";", field, type_name, error);
	if (!readers) return Error{ ErrorCode::Unsupported, std::move(error) };
	return std::move(*readers);
}
} // namespace duckemu::runtime::jni
