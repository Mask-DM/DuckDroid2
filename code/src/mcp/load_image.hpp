// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "mcp/address_book.hpp"

namespace duckemu::mcp
{

// The bytes of one ELF file by virtual address, through its PT_LOAD
// segments: the view xdec takes too, and the only one a memory dump wrapped
// as an ELF has. No section table and no relocations. A flat dump ("raw") is
// its whole file at address 0.
class LoadImage final : public ByteSource
{
    public:
        // `kind` is "file" (an ELF on disk), "dump" (a memory dump wrapped as
        // an ELF) or "raw" (a flat memory dump); it only names what the bytes are.
        static Outcome<std::shared_ptr<LoadImage> > load(const std::string &path, const std::string &kind);

	// The end of the last segment's file image.
	[[nodiscard]] uint64_t span() const
	{
		return span_;
	}
	[[nodiscard]] const std::string &path() const
	{
		return path_;
	}
	[[nodiscard]] const std::string &kind() const
	{
		return kind_;
	}
	// Defined symbols by name: (value, size). Empty when the file has no
	// symbol table the runtime's parser accepts.
	[[nodiscard]] const std::map<std::string, std::pair<uint64_t, uint64_t> > &symbols() const
	{
		return symbols_;
	}
	// The symbols that are IFUNCs: their value is the resolver's address,
	// and a pointer to one at run time is one of its implementations.
	[[nodiscard]] const std::set<std::string> &ifuncs() const
	{
		return ifuncs_;
	}

	[[nodiscard]] std::vector<uint8_t> read(uint64_t address, size_t size) const override;
	[[nodiscard]] std::string describe() const override;

    private:
	struct Segment
	{
		uint64_t vaddr = 0;
		uint64_t offset = 0;
		uint64_t filesz = 0;
	};

	std::string path_;
	std::string kind_;
	std::vector<uint8_t> bytes_;
	std::vector<Segment> segments_;
	uint64_t span_ = 0;
	std::map<std::string, std::pair<uint64_t, uint64_t> > symbols_;
	std::set<std::string> ifuncs_;
};

} // namespace duckemu::mcp
