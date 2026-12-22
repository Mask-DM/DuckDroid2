// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/file_lock.hpp"

#include <algorithm>
#include <vector>

#include "runtime/vfs/file.hpp"

namespace duckemu::runtime::vfs
{

struct FileLockState
{
	std::mutex mutex;
	size_t readers = 0;
	bool writer = false;
	std::vector<std::weak_ptr<FileLock::Wake>> waiters;
};

std::shared_ptr<FileLock> FileLockTable::owner(File &description, VnodeIdentity identity)
{
	std::lock_guard guard(mutex_);
	if (!description.lock_)
	{
		const auto key = std::make_pair(identity.device, identity.inode);
		auto state = files_[key].lock();
		if (!state)
		{
			std::erase_if(files_, [](const auto &entry) { return entry.second.expired(); });
			state = std::make_shared<FileLockState>();
			files_[key] = state;
		}
		description.lock_ = std::shared_ptr<FileLock>(new FileLock(std::move(state)));
	}
	return description.lock_;
}

FileLock::~FileLock()
{
	change(FileLockMode::None);
}

bool FileLock::change(FileLockMode requested, const std::shared_ptr<Wake> &wake)
{
	std::vector<std::shared_ptr<Wake>> notifications;
	std::unique_lock guard(state_->mutex);
	if (mode_ == requested) return true;

	// flock conversions drop the previous lock even if an upgrade conflicts.
	if (mode_ != FileLockMode::None)
	{
		if (mode_ == FileLockMode::Exclusive) state_->writer = false;
		else --state_->readers;
		for (const auto &registration : state_->waiters)
		{
			if (auto notify = registration.lock()) notifications.push_back(std::move(notify));
		}
		mode_ = FileLockMode::None;
	}
	const bool conflict = requested != FileLockMode::None &&
		(state_->writer || (requested == FileLockMode::Exclusive && state_->readers != 0));
	if (!conflict)
	{
		mode_ = requested;
		if (mode_ == FileLockMode::Exclusive) state_->writer = true;
		else if (mode_ == FileLockMode::Shared) ++state_->readers;
	}
	else if (wake)
	{
		std::erase_if(state_->waiters, [](const auto &entry) { return entry.expired(); });
		state_->waiters.push_back(wake);
	}
	// A scheduler may be tearing down a waiter. Never hold the file mutex
	// across callbacks, and let the queued operation recheck after waking.
	guard.unlock();
	for (const auto &notify : notifications) (*notify)();
	return !conflict;
}

} // namespace duckemu::runtime::vfs
