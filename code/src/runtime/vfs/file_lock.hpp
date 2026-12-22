// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <utility>

#include "runtime/vfs/vnode.hpp"

namespace duckemu::runtime::vfs
{
class File;
struct FileLockState;

enum class FileLockMode : uint8_t { None, Shared, Exclusive };

// One owner per open description, including all its dup and fork aliases.
// The table never keeps owners alive. Closing the last alias releases the lock.
class FileLock
{
    public:
	using Wake = std::function<void()>;
	~FileLock();
	FileLock(const FileLock &) = delete;
	FileLock &operator=(const FileLock &) = delete;

	// On conflict an optional subscription is installed before releasing the
	// inode mutex. Its lifetime is controlled by the pending operation.
	bool change(FileLockMode requested, const std::shared_ptr<Wake> &wake = {});

    private:
	friend class FileLockTable;
	explicit FileLock(std::shared_ptr<FileLockState> state) : state_(std::move(state)) {}
	std::shared_ptr<FileLockState> state_;
	FileLockMode mode_ = FileLockMode::None;
};

// Scoped to one guest process tree. Never take locks on host descriptors.
class FileLockTable
{
    public:
	std::shared_ptr<FileLock> owner(File &description, VnodeIdentity identity);

    private:
	std::mutex mutex_;
	std::map<std::pair<uint64_t, uint64_t>, std::weak_ptr<FileLockState>> files_;
};
} // namespace duckemu::runtime::vfs
