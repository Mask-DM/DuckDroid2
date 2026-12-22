// SPDX-License-Identifier: GPL-2.0-only
#include "mcp/load_image.hpp"

#include <algorithm>
#include <fstream>
#include <iterator>

#include "mcp/arguments.hpp"
#include "mcp/format.hpp"
#include "runtime/loader/elf/elf_image.hpp"

namespace duckemu::mcp
{
namespace
{

// Little-endian fields of the ELF64 header and program headers
// (include/uapi/linux/elf.h), each read bounds-checked.
class View
{
    public:
	explicit View(const std::vector<uint8_t> &bytes)
		: bytes_(bytes)
	{
	}

	[[nodiscard]] bool u16(uint64_t at, uint64_t &out) const
	{
		return scalar(at, 2, out);
	}
	[[nodiscard]] bool u32(uint64_t at, uint64_t &out) const
	{
		return scalar(at, 4, out);
	}
	[[nodiscard]] bool u64(uint64_t at, uint64_t &out) const
	{
		return scalar(at, 8, out);
	}

    private:
	[[nodiscard]] bool scalar(uint64_t at, size_t size, uint64_t &out) const
	{
		if (at > bytes_.size() || size > bytes_.size() - at)
		{
			return false;
		}
		uint64_t value = 0;
		for (size_t i = 0; i < size; ++i)
		{
			value |= static_cast<uint64_t>(bytes_[at + i]) << (8 * i);
		}
		out = value;
		return true;
	}

	const std::vector<uint8_t> &bytes_;
};

// e_ident offsets.
constexpr uint64_t kClass = 4;
constexpr uint64_t kData = 5;
constexpr uint64_t kElfClass64 = 2;
constexpr uint64_t kElfData2Lsb = 1;
// Header fields.
constexpr uint64_t kPhoff = 0x20;
constexpr uint64_t kPhentsize = 0x36;
constexpr uint64_t kPhnum = 0x38;
// Program header fields; p_type PT_LOAD.
constexpr uint64_t kPtLoad = 1;
constexpr uint64_t kPhType = 0x0;
constexpr uint64_t kPhOffset = 0x8;
constexpr uint64_t kPhVaddr = 0x10;
constexpr uint64_t kPhFilesz = 0x20;
constexpr uint64_t kPhdrSize = 0x38;

} // namespace

Outcome<std::shared_ptr<LoadImage> > LoadImage::load(const std::string &path, const std::string &kind)
{
	auto contents = readFile(path);
	if (!contents.has_value())
	{
		return fail(Code::FileUnreadable, "cannot open " + path, Json{ { "path", path } });
	}
	auto image = std::make_shared<LoadImage>();
	image->path_ = path;
	image->kind_ = kind;
	image->bytes_ = std::move(contents.value());
	if (kind == "raw")
	{
		// A flat dump has no header to say how long it is: the file is the
		// span, byte i lies at address i, and there are no symbols.
		if (image->bytes_.empty())
		{
			return fail(Code::EmptyFile, path + " is empty", Json{ { "path", path } });
		}
		image->segments_.push_back(Segment{ 0, 0, image->bytes_.size() });
		image->span_ = image->bytes_.size();
		return image;
	}
	if (kind != "file" && kind != "dump")
	{
		return fail(Code::BadArgument, "unknown kind '" + kind + "': file, dump or raw",
			Json{ { "path", path }, { "kind", kind } });
	}
	const std::vector<uint8_t> &file = image->bytes_;
	if (file.size() < kPhdrSize || file[0] != 0x7f || file[1] != 'E' || file[2] != 'L' ||
	    file[3] != 'F')
	{
		return fail(Code::NotElf, path + " is not an ELF file", Json{ { "path", path } });
	}
	const View view(file);
	if (file[kClass] != kElfClass64 || file[kData] != kElfData2Lsb)
	{
		return fail(Code::NotElf64, path + " is not a little-endian ELF64 file",
			Json{ { "path", path } });
	}
	uint64_t phoff = 0;
	uint64_t phentsize = 0;
	uint64_t phnum = 0;
	if (!view.u64(kPhoff, phoff) || !view.u16(kPhentsize, phentsize) || !view.u16(kPhnum, phnum) ||
	    phnum == 0 || phentsize < kPhdrSize || phoff > file.size() || phnum > (file.size() - phoff) / phentsize)
	{
		return fail(Code::NotElf, path + " has no readable program header table",
			Json{ { "path", path } });
	}

	for (uint64_t i = 0; i < phnum; ++i)
	{
		const uint64_t at = phoff + i * phentsize;
		uint64_t type = 0;
		uint64_t offset = 0;
		uint64_t vaddr = 0;
		uint64_t filesz = 0;
		if (!view.u32(at + kPhType, type) || !view.u64(at + kPhOffset, offset) ||
		    !view.u64(at + kPhVaddr, vaddr) || !view.u64(at + kPhFilesz, filesz))
		{
			return fail(Code::NotElf, path + " has an unreadable program header",
				Json{ { "path", path }, { "header", i } });
		}
		if (type != kPtLoad || filesz == 0)
		{
			continue;
		}
		if (offset > file.size() || filesz > file.size() - offset)
		{
			return fail(Code::NotElf, path + " has a PT_LOAD segment outside the file",
				Json{ { "path", path }, { "segment_vaddr", hexOf(vaddr) } });
		}
		image->segments_.push_back(Segment{ vaddr, offset, filesz });
		image->span_ = std::max(image->span_, vaddr + filesz);
	}
	if (image->segments_.empty())
	{
		return fail(Code::NotElf, path + " has no PT_LOAD segment with data",
			Json{ { "path", path } });
	}

	// The runtime's parser may reject metadata from a file or dump whose
	// loadable bytes are still readable.
	if (auto symbols = runtime::loader::ElfImage::parseSymbols(file, path); symbols.ok())
	{
		for (const runtime::loader::ElfSymbol &symbol : symbols.value())
		{
			if (symbol.name.empty() || symbol.undefined())
			{
				continue;
			}
			image->symbols_[symbol.name] = std::make_pair(symbol.value, symbol.size);
			// STT_GNU_IFUNC (elf.h): the value is the resolver's address.
			if (symbol.type() == 10)
			{
				image->ifuncs_.insert(symbol.name);
			}
		}
	}
	return image;
}

std::vector<uint8_t> LoadImage::read(uint64_t address, size_t size) const
{
	std::vector<uint8_t> out;
	out.reserve(size);
	while (out.size() < size)
	{
		const uint64_t at = address + out.size();
		const auto segment = std::find_if(segments_.begin(), segments_.end(),
			[at](const Segment &candidate) { return at >= candidate.vaddr && at - candidate.vaddr < candidate.filesz; });
		if (segment == segments_.end())
		{
			break;
		}
		const size_t step = std::min<size_t>(size - out.size(), static_cast<size_t>(segment->filesz - (at - segment->vaddr)));
		const size_t from = static_cast<size_t>(segment->offset + (at - segment->vaddr));
		out.insert(out.end(), bytes_.begin() + static_cast<std::ptrdiff_t>(from),
			bytes_.begin() + static_cast<std::ptrdiff_t>(from + step));
	}
	return out;
}

std::string LoadImage::describe() const
{
	return kind_ + " " + path_;
}

} // namespace duckemu::mcp
