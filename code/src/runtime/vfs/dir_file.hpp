// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "runtime/vfs/dir_cursor.hpp"
#include "runtime/vfs/dir_entry.hpp"
#include "runtime/vfs/file.hpp"

namespace duckemu::runtime::vfs
{

// An open directory: metadata + a snapshot cursor. read(2)/write(2) answer
// EISDIR; getdents64 drains the cursor. dup shares this object, so the
// cursor is shared exactly like the file offset of a regular description.
class DirFile final : public File
{
    public:
	DirFile(std::string guest_path, FileStat stat, std::vector<DirEntry> entries);
	~DirFile() override;
	DirFile(const DirFile &) = delete;
	DirFile &operator=(const DirFile &) = delete;
	// Only directories opened in the writable layer get a metadata pin.
	// Keep the layer of that open even when another node shadows its name.
	[[nodiscard]] Result<void> trackMetadata(const std::string &host_path, const std::string &root);
	[[nodiscard]] Result<std::string> currentPath() const override;
	[[nodiscard]] bool onWritableLayer() const { return metadata_fd_ >= 0; }

	[[nodiscard]] std::string_view path() const override
	{
		return path_;
	}
	[[nodiscard]] bool writable() const override
	{
		return false;
	}
	[[nodiscard]] FileKind kind() const override
	{
		return FileKind::Directory;
	}
	[[nodiscard]] Result<FileStat> stat() override;
	[[nodiscard]] Result<uint64_t> read(void *, uint64_t) override;
	[[nodiscard]] Result<uint64_t> readAt(uint64_t, void *, uint64_t) override;
	[[nodiscard]] Result<uint64_t> write(const void *, uint64_t) override;
	[[nodiscard]] Result<uint64_t> writeAt(uint64_t, const void *, uint64_t) override;
	[[nodiscard]] Result<uint64_t> seek(int64_t offset, int whence) override;

	using EntryProvider = std::function<Result<std::vector<DirEntry>>()>;
	// Dynamic directories acquire a full listing at the beginning of a scan.
	// The provider includes "." and ".." and is detached before inheritance.
	void setEntryProvider(EntryProvider provider);
	void freeze();
	[[nodiscard]] std::shared_ptr<DirFile> execSnapshot();
	[[nodiscard]] Result<uint64_t> readEntries(void *buffer, uint64_t count,
		uint64_t writable_bytes = UINT64_MAX);
	[[nodiscard]] uint64_t position() const;
	[[nodiscard]] size_t entryCount() const;

    private:
	[[nodiscard]] Result<void> refreshAtStart();

	std::string path_;
	FileStat stat_;
	mutable std::mutex mutex_;
	DirCursor cursor_;
	EntryProvider provider_;
	std::optional<Error> frozen_error_;
	std::string sandbox_root_;
	int metadata_fd_ = -1;
};

} // namespace duckemu::runtime::vfs
