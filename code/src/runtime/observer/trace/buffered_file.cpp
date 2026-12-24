// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/observer/trace/buffered_file.hpp"

#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>

namespace duckemu::runtime::observer
{

BufferedFile::BufferedFile(int fd)
	: fd_(fd)
	, buffer_(std::make_unique<char[]>(kCapacity))
{
}

BufferedFile::~BufferedFile()
{
	close();
}

Result<std::unique_ptr<BufferedFile> > BufferedFile::open(std::string_view path, bool exclusive, bool gzip)
{
	const std::string file_path(path);
	const int flags = O_CREAT | O_WRONLY | O_CLOEXEC | (exclusive ? O_EXCL : O_TRUNC);
	const int fd = ::open(file_path.c_str(), flags, exclusive ? 0600 : 0644);
	if (fd < 0)
	{
		return Error{ ErrorCode::NotFound,
			"cannot open trace file " + file_path + ": " + std::strerror(errno) };
	}
	auto stream = std::unique_ptr<BufferedFile>(new BufferedFile(fd));
	if (gzip)
	{
		stream->compressed_ = ::gzdopen(fd, "wb1");
		if (!stream->compressed_)
			return Error{ ErrorCode::Internal, "cannot initialize gzip trace " + file_path };
	}
	return stream;
}

void BufferedFile::write(std::string_view text)
{
	write(text.data(), text.size());
}

void BufferedFile::write(const char *data, size_t size)
{
	if (failed_ || fd_ < 0 || size == 0)
	{
		return;
	}
	if (size > kCapacity - used_) flush();
	if (size >= kCapacity)
	{
		writeAll(data, size);
		return;
	}
	std::memcpy(buffer_.get() + used_, data, size);
	used_ += size;
}

void BufferedFile::writeAll(const char *data, size_t size)
{
	while (size && !failed_)
	{
		// Bound gzwrite's unsigned length and signed return value.
		const size_t n = size > kCapacity ? kCapacity : size;
		const ssize_t written = compressed_ ? ::gzwrite(compressed_, data, static_cast<unsigned>(n))
		                                    : ::write(fd_, data, n);
		if (written < 0 && !compressed_ && errno == EINTR) continue;
		if (written <= 0)
		{
			failed_ = true;
			return;
		}
		data += written;
		size -= static_cast<size_t>(written);
	}
}

void BufferedFile::flush()
{
	if (fd_ < 0 || !used_) return;
	writeAll(buffer_.get(), used_);
	used_ = 0;
	if (compressed_ && !failed_ && ::gzflush(compressed_, Z_SYNC_FLUSH) != Z_OK)
		failed_ = true;
}

bool BufferedFile::close()
{
	if (fd_ >= 0)
	{
		writeAll(buffer_.get(), used_);
		used_ = 0;
		// gzclose also emits the checksum for an empty channel.
		if (compressed_ ? ::gzclose(compressed_) != Z_OK : ::close(fd_) != 0)
			failed_ = true;
		compressed_ = nullptr;
		fd_ = -1;
	}
	return !failed_;
}

} // namespace duckemu::runtime::observer
