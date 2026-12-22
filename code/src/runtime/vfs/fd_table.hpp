// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/vfs/file.hpp"

namespace duckemu::runtime::vfs
{

// Standard descriptors are installed explicitly. Automatic allocation starts at 3.
// Entries are shared_ptr so dup()/dup2()/F_DUPFD can point a second descriptor
// at the same open file description (shared offset), as Linux does.
class FdTable
{
    public:
	static constexpr uint64_t kFirstGuestFd = 3;

	[[nodiscard]] Result<uint64_t> insert(std::unique_ptr<File> file);

	// Lowest free descriptor >= `minimum`.
	[[nodiscard]] Result<uint64_t> insertShared(std::shared_ptr<File> file,
		uint64_t minimum = kFirstGuestFd, bool close_on_exec = false);

	// Places `file` at exactly `fd`, closing whatever was there (dup2).
	[[nodiscard]] Result<void> assign(uint64_t fd, std::shared_ptr<File> file, bool close_on_exec = false);

	// Bootstrap installation (standard descriptors). Unlike insert(), it does
	// not skip the host-reserved 0/1/2 range.
	[[nodiscard]] Result<void> install(uint64_t fd, std::shared_ptr<File> file);

	[[nodiscard]] File *find(uint64_t fd) const;
	[[nodiscard]] std::shared_ptr<File> shared(uint64_t fd) const;
	Result<void> remove(uint64_t fd);
	Result<void> setCloseOnExec(uint64_t fd, bool enabled);
	[[nodiscard]] Result<bool> closeOnExec(uint64_t fd) const;
	[[nodiscard]] FdTable cloneForExec() const;

	[[nodiscard]] std::vector<uint64_t> numbers() const;

	[[nodiscard]] uint64_t capacity() const { return capacity_; }
	[[nodiscard]] size_t size() const
	{
		return files_.size();
	}

    private:
	struct Entry
	{
		std::shared_ptr<File> file;
		bool close_on_exec = false;
	};
	// Logical arm64 fdtable capacity. close() does not shrink the table.
	uint64_t capacity_ = 64;
	std::map<uint64_t, Entry> files_;
};

} // namespace duckemu::runtime::vfs
