// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/backends/overlay_fs.hpp"

#include <algorithm>
#include <map>
#include <utility>
#include <vector>

#include "runtime/vfs/backends/host_ro_fs.hpp"
#include "runtime/vfs/backends/sandbox_fs.hpp"
#include "runtime/vfs/vfs_flags.hpp"

namespace duckemu::runtime::vfs
{

OverlayFs::OverlayFs(SandboxFs *upper, std::vector<HostRoFs *> lowers)
	: upper_(upper)
	, lowers_(std::move(lowers))
{
}

Result<OverlayFs::HostEntry> OverlayFs::resolveLower(std::string_view relative, bool follow_final) const
{
	// If no layer has the name, prefer direct evidence about a link
	// target, then a layer that reached the final name, then an ancestor.
	auto miss = PathMiss::Unknown;
	for (HostRoFs *lower : lowers_)
	{
		auto entry = lower->resolve(relative, follow_final);
		if (!entry.ok() && entry.error().code != ErrorCode::NotFound) return entry.error();
		if (entry.ok())
		{
			HostEntry hit;
			hit.backend = lower;
			hit.path = entry.value().path;
			hit.directory = entry.value().directory;
			hit.symlink = entry.value().symlink;
			hit.upper = false;
			return hit;
		}
		miss = std::max(miss, entry.error().path_miss);
	}
	return Error{ ErrorCode::NotFound, "/" + std::string(relative), miss };
}

Result<OverlayFs::HostEntry> OverlayFs::resolveRead(std::string_view relative, bool follow_final) const
{
	auto miss = PathMiss::Unknown;
	if (upper_ != nullptr)
	{
		auto entry = upper_->resolveExisting(relative, follow_final);
		if (!entry.ok() && entry.error().code != ErrorCode::NotFound) return entry.error();
		if (entry.ok())
		{
			HostEntry hit;
			hit.backend = upper_;
			hit.path = entry.value().path;
			hit.directory = entry.value().directory;
			hit.symlink = entry.value().symlink;
			hit.upper = true;
			return hit;
		}
		miss = entry.error().path_miss;
	}
	if (isWhiteout(relative))
	{
		return Error{ ErrorCode::NotFound, "/" + std::string(relative) };
	}
	auto lower = resolveLower(relative, follow_final);
	if (lower.ok() || lower.error().code != ErrorCode::NotFound) return lower;
	return Error{ ErrorCode::NotFound, "/" + std::string(relative), std::max(miss, lower.error().path_miss) };
}

Result<FileStat> OverlayFs::stat(const std::string &guest_path, const std::string &relative) const
{
	auto entry = resolveRead(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	return statHostEntry(entry.value().path, guest_path);
}

Result<FileStat> OverlayFs::statLeaf(const std::string &guest_path, const std::string &relative) const
{
	auto entry = resolveRead(relative, false);
	if (!entry.ok()) return entry.error();
	return statHostEntry(entry.value().path, guest_path);
}

// An upper directory may need materializing when a lower layer already
// supplies it. Neither open(O_CREAT) nor mkdir creates absent guest parents.
static Result<OverlayFs::HostEntry> visibleParent(const OverlayFs &overlay,
	const std::string &guest_path, const std::string &relative)
{
	const auto slash = relative.rfind('/');
	const auto parent_name = slash == std::string::npos ? std::string_view{} :
		std::string_view(relative).substr(0, slash);
	auto parent = overlay.resolveRead(parent_name);
	if (!parent.ok()) return parentError(parent.error());
	if (!parent.value().directory)
		return Error{ ErrorCode::NotDirectory, guest_path + " has a non-directory parent" };
	return parent;
}

Result<std::unique_ptr<File> > OverlayFs::open(const std::string &guest_path,
	const std::string &relative,
	uint64_t flags,
	uint64_t mode) const
{
	const bool create = (flags & kOCreate) != 0;
	const bool exclusive = create && (flags & kOExclusive) != 0;
	// Check the visible leaf, including whiteouts and dangling links.
	auto entry = resolveRead(relative, !create && !(flags & kONoFollow));
	if (!entry.ok())
	{
		if (!create || entry.error().code != ErrorCode::NotFound ||
			entry.error().path_miss == PathMiss::LinkTarget) return entry.error();
		if (!upper_) return Error{ ErrorCode::ReadOnly, guest_path + " is on a read-only mount" };
		const auto parent = visibleParent(*this, guest_path, relative);
		if (!parent.ok()) return parent.error();
		return upper_->open(guest_path, relative, flags, mode);
	}
	if (exclusive) return Error{ ErrorCode::AlreadyExists, guest_path + " already exists" };
	const auto &visible = entry.value();
	if (visible.symlink && (flags & kONoFollow))
	{
		if (flags & kODirectory) return Error{ ErrorCode::NotDirectory, guest_path + " is a link" };
		return Error{ ErrorCode::SymlinkLoop, "final component is a symbolic link" };
	}
	if (visible.directory && create)
		return Error{ ErrorCode::IsDirectory, guest_path + " is a directory" };
	if ((flags & kODirectory) && !visible.directory && !visible.symlink)
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };

	// O_CREAT alone must not shadow a visible lower file with an empty one.
	if (!(flags & (kAccessModeMask | kOTruncate)))
		return visible.backend->open(guest_path, relative, flags & ~(kOCreate | kOAppend), mode);
	if (visible.upper) return upper_->open(guest_path, relative, flags, mode);
	if (!create || !upper_) return Error{ ErrorCode::ReadOnly, guest_path + " is on a read-only mount" };

	// Do not replace a lower symlink with a detached copy of its referent.
	if (visible.symlink) return Error{ ErrorCode::ReadOnly, guest_path + " is a lower link" };
	const auto copied = upper_->copyUp(visible.path, relative, flags);
	if (!copied.ok()) return copied.error();
	return upper_->open(guest_path, relative, flags & ~kOCreate, mode);
}

Result<void> OverlayFs::access(const std::string &guest_path,
	const std::string &relative,
	uint64_t mode) const
{
	// The path is looked up whatever the mode asks: mode 0 (F_OK) is whether
	// it is there at all, and a path that is not there is ENOENT before any
	// access is asked about.
	auto entry = resolveRead(relative);
	if (!entry.ok())
	{
		return entry.error();
	}
	if ((mode & kAccessRead) != 0 && !entry.value().backend->access(guest_path, relative, kAccessRead).ok())
	{
		return Error{ ErrorCode::PermissionDenied, "cannot read " + guest_path };
	}
	if ((mode & kAccessWrite) != 0)
	{
		if (upper_ == nullptr)
		{
			return Error{ ErrorCode::PermissionDenied, guest_path + " is read-only" };
		}
		if (!upper_->access(guest_path, relative, kAccessWrite & ~kAccessRead).ok())
		{
			return Error{ ErrorCode::PermissionDenied, "cannot write " + guest_path };
		}
	}
	return {};
}

Result<std::vector<DirEntry> > OverlayFs::readdir(const std::string &guest_path,
	const std::string &relative) const
{
	auto self = resolveRead(relative);
	if (!self.ok())
	{
		return self.error();
	}
	if (!self.value().directory)
	{
		return Error{ ErrorCode::NotDirectory, guest_path + " is not a directory" };
	}

	const auto child_key = [&relative](const std::string &name) {
		return relative.empty() ? name : relative + "/" + name;
	};

	// Map iteration sorts by name; insertion order is irrelevant.
	std::map<std::string, DirEntry> merged;
	// Later lower entries do not override earlier lowers; the upper layer
	// then overrides everything.
	for (auto lower = lowers_.rbegin(); lower != lowers_.rend(); ++lower)
	{
		auto entries = (*lower)->readdir(guest_path, relative);
		if (!entries.ok())
		{
			continue;
		}
		for (const DirEntry &entry : entries.value())
		{
			if (isWhiteout(child_key(entry.name)))
			{
				continue;
			}
			merged[entry.name] = entry;
		}
	}
	if (upper_ != nullptr)
	{
		auto entries = upper_->readdir(guest_path, relative);
		if (!entries.ok() && self.value().upper) return entries.error();
		if (entries.ok())
		{
			for (const DirEntry &entry : entries.value())
			{
				merged[entry.name] = entry;
			}
		}
	}

	std::vector<DirEntry> result;
	result.reserve(merged.size());
	for (auto &entry : merged)
	{
		result.push_back(std::move(entry.second));
	}
	return result;
}

Result<void> OverlayFs::mkdir(const std::string &guest_path,
	const std::string &relative,
	uint64_t mode)
{
	if (upper_ == nullptr)
	{
		return Error{ ErrorCode::ReadOnly, guest_path + " is on a read-only mount" };
	}
	const auto parent = visibleParent(*this, guest_path, relative);
	if (!parent.ok()) return parent.error();

	const auto leaf = resolveRead(relative, false);
	if (leaf.ok()) return Error{ ErrorCode::AlreadyExists, guest_path + " already exists" };
	if (leaf.error().code != ErrorCode::NotFound) return leaf.error();
	if (!parent.value().upper)
		return Error{ ErrorCode::ReadOnly, guest_path + " has a read-only parent" };
	auto created = upper_->mkdir(guest_path, relative, mode);
	if (created.ok())
	{
		whiteouts_.erase(relative);
	}
	return created;
}

Result<void> OverlayFs::unlink(const std::string &guest_path,
	const std::string &relative,
	bool remove_directory)
{
	if (upper_ == nullptr)
	{
		return Error{ ErrorCode::ReadOnly, guest_path + " is on a read-only mount" };
	}
	const auto entry = resolveRead(relative, false);
	if (!entry.ok()) return entry.error();
	if (!entry.value().upper)
		return Error{ ErrorCode::ReadOnly, guest_path + " is on a read-only mount" };
	const bool in_lower = resolveLower(relative, false).ok();
	auto removed = upper_->unlink(guest_path, relative, remove_directory);
	if (!removed.ok())
	{
		return removed;
	}
	// The lower copy must not resurrect the name.
	if (in_lower)
	{
		whiteouts_.insert(relative);
	}
	return {};
}

Result<void> OverlayFs::rename(const std::string &old_guest_path,
	const std::string &old_relative,
	const std::string &new_guest_path,
	const std::string &new_relative)
{
	if (upper_ == nullptr)
	{
		return Error{ ErrorCode::ReadOnly, old_guest_path + " is on a read-only mount" };
	}
	const auto source = resolveRead(old_relative, false);
	if (!source.ok())
	{
		auto error = source.error();
		error.operand = Error::Operand::Source;
		return error;
	}
	if (!source.value().upper)
		return Error{ ErrorCode::ReadOnly, old_guest_path + " is on a read-only mount" };
	const bool old_in_lower = resolveLower(old_relative, false).ok();

	auto renamed = upper_->rename(old_guest_path, old_relative, new_guest_path, new_relative);
	if (!renamed.ok())
	{
		return renamed;
	}
	// The source name must not fall back to a lower copy after the move.
	if (old_in_lower)
	{
		whiteouts_.insert(old_relative);
	}
	// The destination now has an upper node, so any whiteout there is moot.
	whiteouts_.erase(new_relative);
	return {};
}

} // namespace duckemu::runtime::vfs
