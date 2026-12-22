// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/event_file.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <sys/socket.h>
#include <sys/stat.h>

#include "runtime/device/binder_state.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

constexpr uint64_t kReadSize = 8;

Result<void> requireEightBytes(uint64_t count)
{
	if (count < kReadSize)
	{
		return Error{ ErrorCode::InvalidArgument, "an eventfd/timerfd transfer is 8 bytes" };
	}
	return {};
}

FileStat anonStat(const char *path, uint64_t size)
{
	FileStat result;
	result.inode = std::hash<std::string>{}(path);
	result.mode = S_IFREG | 0600;
	result.size = size;
	result.blocks = (size + 511) / 512;
	result.block_size = 4096;
	return result;
}

} // namespace

std::shared_ptr<const AndroidLogRecord> AndroidLogBuffer::receive(uint32_t uid, uint32_t pid,
	uint32_t sender_tid, uint64_t svc_seq, std::span<const uint8_t> packet, bool truncated)
{
	// LogListener may discard a successful datagram. Security logs require
	// a permission service that is not provided by this endpoint.
	if (packet.size() <= kHeader || uid == kLogdUid) return {};
	const uint8_t id = packet[log_abi::kId];
	if (id >= log_abi::kCount || id == log_abi::kKernel || id == log_abi::kSecurity) return {};

	const auto wire = packet.first(std::min(packet.size(), kMaxPacket));
	auto record = std::make_shared<AndroidLogRecord>();
	record->uid = uid;
	record->pid = pid;
	record->sender_tid = sender_tid;
	record->svc_seq = svc_seq;
	record->id = id;
	record->truncated = truncated || packet.size() > wire.size();
	// The target header is packed. Do not dereference unaligned words.
	std::memcpy(&record->tid, wire.data() + log_abi::kTid, sizeof(record->tid));
	std::memcpy(&record->sec, wire.data() + log_abi::kSec, sizeof(record->sec));
	std::memcpy(&record->nsec, wire.data() + log_abi::kNsec, sizeof(record->nsec));
	record->payload.assign(wire.begin() + kHeader, wire.end());
	std::lock_guard lock(mutex_);
	record->sequence = last_ ? last_->sequence + 1 : 1;
	last_ = record;
	return record;
}

std::optional<AndroidLogRecord> AndroidLogBuffer::latest() const
{
	std::lock_guard lock(mutex_);
	if (!last_) return std::nullopt;
	return *last_;
}

UnixSocketFile::UnixSocketFile(uint64_t inode, uint32_t type)
	: inode_(inode), type_(type), path_("socket:[" + std::to_string(inode) + "]")
{
}

uint32_t UnixSocketFile::pollEvents() const
{
	return kPollOut | (type_ == SOCK_STREAM ? kPollHup : 0);
}

Result<FileStat> UnixSocketFile::stat()
{
	FileStat status;
	status.mode = S_IFSOCK | 0777;
	status.inode = inode_;
	return status;
}

Result<uint64_t> UnixSocketFile::read(void *, uint64_t count)
{
	if (!count) return uint64_t{ 0 };
	if (type_ == SOCK_STREAM) return Error{ ErrorCode::InvalidArgument, "unconnected Unix stream" };
	return Error{ ErrorCode::WouldBlock, "no queued datagram" };
}

Result<uint64_t> UnixSocketFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::NotSeekable, "pread on a socket" };
}

Result<uint64_t> UnixSocketFile::write(const void *, uint64_t)
{
	// Only a syscall supplies sender credentials and datagram boundaries.
	if (isLogWriter()) return Error{ ErrorCode::Unsupported, "socket requires a credentialed send" };
	return Error{ ErrorCode::NotConnected, "Unix socket has no peer" };
}

Result<uint64_t> UnixSocketFile::seek(int64_t, int)
{
	return Error{ ErrorCode::NotSeekable, "lseek on a socket" };
}

Result<void> UnixSocketFile::sync()
{
	return Error{ ErrorCode::InvalidArgument, "fsync on a socket" };
}

Result<void> UnixSocketFile::truncate(uint64_t)
{
	return Error{ ErrorCode::InvalidArgument, "ftruncate on a socket" };
}

EventFile::EventFile(uint32_t initial, bool semaphore)
	: path_("/dev/eventfd")
	, counter_(initial)
	, semaphore_(semaphore)
{
}

uint32_t EventFile::pollEvents() const
{
	return state().mask;
}

PollState EventFile::state(uint32_t interest) const
{
	std::lock_guard lock(mutex_);
	uint32_t events = 0;
	if (counter_ > 0)
	{
		events |= kPollIn;
	}
	if (counter_ < kMaxCount)
	{
		events |= kPollOut;
	}
	// A semaphore read can leave the counter readable. Only writers get
	// a new edge in that case. A write conversely notifies input waiters.
	const uint64_t generation = ((interest & kPollIn) ? input_generation_ : 0) +
				    ((interest & kPollOut) ? output_generation_ : 0);
	return { events, generation };
}

Result<FileStat> EventFile::stat()
{
	return anonStat(path_.c_str(), 0);
}

Result<uint64_t> EventFile::read(void *buffer, uint64_t count)
{
	if (auto enough = requireEightBytes(count); !enough.ok())
	{
		return enough.error();
	}
	std::lock_guard lock(mutex_);
	if (counter_ == 0)
	{
		return Error{ ErrorCode::WouldBlock, "eventfd is empty" };
	}
	++output_generation_;
	uint64_t value = counter_;
	if (semaphore_)
	{
		value = 1;
		counter_ -= 1;
	}
	else
	{
		counter_ = 0;
	}
	std::memcpy(buffer, &value, sizeof(value));
	return kReadSize;
}

Result<uint64_t> EventFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::NotSeekable, "pread on an eventfd" };
}

Result<uint64_t> EventFile::write(const void *buffer, uint64_t count)
{
	if (auto enough = requireEightBytes(count); !enough.ok())
	{
		return enough.error();
	}
	uint64_t value = 0;
	std::memcpy(&value, buffer, sizeof(value));
	if (value == UINT64_MAX)
	{
		return Error{ ErrorCode::InvalidArgument, "eventfd write value -1 is reserved" };
	}
	std::lock_guard lock(mutex_);
	if (value > kMaxCount - counter_)
	{
		return Error{ ErrorCode::WouldBlock, "eventfd counter overflow" };
	}
	++input_generation_;
	counter_ += value;
	return kReadSize;
}

Result<uint64_t> EventFile::seek(int64_t, int)
{
	return Error{ ErrorCode::NotSeekable, "lseek on an eventfd" };
}

namespace
{
constexpr uint64_t kSecond = 1000000000;

uint64_t toNs(uint64_t seconds, uint64_t ns)
{
	return seconds > (INT64_MAX - ns) / kSecond ? INT64_MAX : seconds * kSecond + ns;
}
} // namespace

uint64_t TimerFile::now(const RuntimeClock &clock) const
{
	return realtime_ ? clock.currentRealtimeNs() : clock.currentMonotonicNs();
}

Result<TimerFile::Spec> TimerFile::setTimer(const RuntimeClock &clock, const Spec &spec, bool absolute)
{
	if (spec[0] > INT64_MAX || spec[2] > INT64_MAX || spec[1] >= kSecond || spec[3] >= kSecond)
		return Error{ ErrorCode::InvalidArgument, "invalid timerfd timespec" };

	const auto value = toNs(spec[2], spec[3]);
	std::lock_guard lock(mutex_);
	const auto at = now(clock);
	const auto old = snapshot(at);
	expirations_ = 0;
	interval_ns_ = toNs(spec[0], spec[1]);
	deadline_ns_ = value && !absolute ? at + std::min(value, UINT64_MAX - at) : value;
	return old;
}

TimerFile::Spec TimerFile::snapshot(uint64_t at) const
{
	refresh(at);
	const uint64_t left = deadline_ns_ > at ? deadline_ns_ - at : 0;
	return { interval_ns_ / kSecond, interval_ns_ % kSecond, left / kSecond, left % kSecond };
}

TimerFile::Spec TimerFile::getTimer(const RuntimeClock &clock) const
{
	std::lock_guard lock(mutex_);
	return snapshot(now(clock));
}

void TimerFile::refresh(uint64_t at) const
{
	if (!deadline_ns_ || at < deadline_ns_) return;
	const uint64_t late = at - deadline_ns_;
	const uint64_t periods = interval_ns_ ? 1 + late / interval_ns_ : 1;
	if (!expirations_) ++generation_;
	expirations_ += std::min(periods, UINT64_MAX - expirations_);
	// Find the next period without multiplying a potentially huge missed count.
	const uint64_t step = interval_ns_ ? interval_ns_ - late % interval_ns_ : 0;
	deadline_ns_ = step && step <= UINT64_MAX - at ? at + step : 0;
}

PollState TimerFile::state(const RuntimeClock &clock) const
{
	std::lock_guard lock(mutex_);
	const auto at = now(clock);
	refresh(at);
	return { expirations_ ? kPollIn : 0U, generation_, deadline_ns_ ? deadline_ns_ - at : 0 };
}

uint32_t TimerFile::pollEvents() const
{
	return state(RuntimeClock{}).mask;
}

Result<FileStat> TimerFile::stat()
{
	return anonStat(path_.c_str(), 0);
}

Result<uint64_t> TimerFile::read(void *buffer, uint64_t count)
{
	return readAtTime(RuntimeClock{}, buffer, count);
}

Result<uint64_t> TimerFile::readAtTime(const RuntimeClock &clock, void *buffer, uint64_t count)
{
	if (auto enough = requireEightBytes(count); !enough.ok())
	{
		return enough.error();
	}
	std::lock_guard lock(mutex_);
	refresh(now(clock));
	if (expirations_ == 0)
	{
		return Error{ ErrorCode::WouldBlock, "timer has not expired" };
	}
	const uint64_t value = expirations_;
	expirations_ = 0;
	std::memcpy(buffer, &value, sizeof(value));
	return kReadSize;
}

Result<uint64_t> TimerFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::NotSeekable, "pread on a timerfd" };
}

Result<uint64_t> TimerFile::write(const void *, uint64_t)
{
	return Error{ ErrorCode::InvalidArgument, "timerfd is not writable" };
}

Result<uint64_t> TimerFile::seek(int64_t, int)
{
	return Error{ ErrorCode::NotSeekable, "lseek on a timerfd" };
}

struct PipeActivityState
{
	std::atomic<bool> active{true};
	std::function<void()> callback;
};

class PipeActivityRegistration
{
    public:
	PipeActivityRegistration(std::shared_ptr<PipeBuffer> buffer, uint64_t id,
		std::shared_ptr<PipeActivityState> state)
		: buffer_(std::move(buffer)), id_(id), state_(std::move(state))
	{
	}
	~PipeActivityRegistration()
	{
		// Do not wait for copy-out callbacks: they only queue a wake through a
		// weak thread token and never touch PendingRead or its guest memory.
		state_->active.store(false, std::memory_order_release);
		std::lock_guard<std::mutex> lock(buffer_->mutex);
		buffer_->waiters.erase(id_);
	}
	PipeActivityRegistration(const PipeActivityRegistration &) = delete;
	PipeActivityRegistration &operator=(const PipeActivityRegistration &) = delete;

    private:
	std::shared_ptr<PipeBuffer> buffer_;
	uint64_t id_;
	std::shared_ptr<PipeActivityState> state_;
};

void PipeBuffer::notifyActivity()
{
	std::vector<std::shared_ptr<PipeActivityState>> callbacks;
	{
		std::lock_guard<std::mutex> lock(mutex);
		callbacks.reserve(waiters.size());
		for (const auto &[id, state] : waiters)
		{
			(void)id;
			callbacks.push_back(state);
		}
	}
	for (const auto &state : callbacks)
	{
		if (state->active.load(std::memory_order_acquire) && state->callback)
		{
			state->callback();
		}
	}
}

std::shared_ptr<PipeActivityRegistration> PipeFile::watchActivity(std::function<void()> callback)
{
	auto state = std::make_shared<PipeActivityState>();
	state->callback = std::move(callback);
	std::lock_guard<std::mutex> lock(buffer_->mutex);
	const uint64_t id = buffer_->next_waiter_id++;
	buffer_->waiters.emplace(id, state);
	return std::make_shared<PipeActivityRegistration>(buffer_, id, std::move(state));
}

PipeFile::PipeFile(std::shared_ptr<PipeBuffer> buffer, bool readable_end)
	: path_(readable_end ? "/dev/pipe-read" : "/dev/pipe-write")
	, buffer_(std::move(buffer))
	, readable_end_(readable_end)
{
	std::lock_guard lock(buffer_->mutex);
	++(readable_end_ ? buffer_->readers : buffer_->writers);
}

PipeFile::~PipeFile()
{
	// Duplicated slots share an open file description. Only its destruction
	// removes an endpoint, even if the final alias was in a different image.
	bool last;
	{
		std::lock_guard lock(buffer_->mutex);
		last = --(readable_end_ ? buffer_->readers : buffer_->writers) == 0;
		if (last) ++(readable_end_ ? buffer_->writer_generation : buffer_->reader_generation);
	}
	if (last) buffer_->notifyActivity();
}

uint32_t PipeFile::pollEvents() const
{
	return state().mask;
}

PollState PipeFile::state() const
{
	std::lock_guard<std::mutex> lock(buffer_->mutex);
	if (readable_end_)
	{
		return { (buffer_->data.empty() ? 0 : kPollIn) | (buffer_->writers == 0 ? kPollHup : 0),
			buffer_->reader_generation };
	}
	return { (buffer_->data.size() < PipeBuffer::kCapacity ? kPollOut : 0) |
		(buffer_->readers == 0 ? kPollErr : 0), buffer_->writer_generation };
}

Result<FileStat> PipeFile::stat()
{
	FileStat result;
	result.inode = buffer_->inode;
	result.mode = S_IFIFO | 0600;
	result.block_size = 4096;
	return result;
}

Result<uint64_t> PipeFile::read(void *buffer, uint64_t count)
{
	return readTo(count, [buffer](const void *bytes, uint64_t size) -> Result<uint64_t> {
		std::memcpy(buffer, bytes, static_cast<size_t>(size));
		return size;
	});
}

Result<uint64_t> PipeFile::readTo(uint64_t count,
	const std::function<Result<uint64_t>(const void *, uint64_t)> &sink)
{
	if (!readable_end_)
	{
		return Error{ ErrorCode::BadFileDescriptor, "writing end of the pipe" };
	}
	if (count == 0)
	{
		return uint64_t{0};
	}
	std::lock_guard<std::mutex> lock(buffer_->mutex);
	if (buffer_->data.empty())
	{
		if (buffer_->writers == 0)
		{
			return uint64_t{0};
		}
		return Error{ ErrorCode::WouldBlock, "pipe is empty" };
	}
	const uint64_t take = std::min<uint64_t>(count, buffer_->data.size());
	auto copied = sink(buffer_->data.data(), take);
	if (!copied.ok())
	{
		return copied.error();
	}
	if (copied.value() > take)
	{
		return Error{ ErrorCode::Internal, "pipe read sink exceeded available data" };
	}
	if (copied.value()) ++buffer_->writer_generation;
	buffer_->data.erase(buffer_->data.begin(),
		buffer_->data.begin() + static_cast<std::ptrdiff_t>(copied.value()));
	return copied.value();
}

Result<uint64_t> PipeFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::NotSeekable, "pread on a pipe" };
}

Result<uint64_t> PipeFile::write(const void *buffer, uint64_t count)
{
	if (readable_end_)
	{
		return Error{ ErrorCode::BadFileDescriptor, "reading end of the pipe" };
	}
	if (count == 0)
	{
		return uint64_t{0};
	}
	uint64_t take = 0;
	{
		std::lock_guard<std::mutex> lock(buffer_->mutex);
		if (!buffer_->readers) return Error{ ErrorCode::BrokenPipe, "pipe has no readers" };
		const uint64_t space = PipeBuffer::kCapacity - buffer_->data.size();
		take = std::min<uint64_t>(count, space);
		if (take == 0)
		{
			return Error{ ErrorCode::WouldBlock, "pipe is full" };
		}
		const auto *bytes = static_cast<const uint8_t *>(buffer);
		++buffer_->reader_generation;
		buffer_->data.insert(buffer_->data.end(), bytes, bytes + take);
	}
	buffer_->notifyActivity();
	return take;
}

Result<uint64_t> PipeFile::seek(int64_t, int)
{
	return Error{ ErrorCode::NotSeekable, "lseek on a pipe" };
}

PollState pollState(const File &file, const PollContext &context)
{
	switch (file.kind())
	{
	case FileKind::Binder:
		if (context.binder)
		{
			if (auto pending = context.binder->pending(context.tid))
				return { kPollIn, pending->generation };
		}
		return {};
	case FileKind::Event:
		return static_cast<const EventFile &>(file).state();
	case FileKind::Timer:
		return static_cast<const TimerFile &>(file).state(context.clock);
	case FileKind::Epoll:
		return static_cast<const EpollFile &>(file).state(context);
	case FileKind::Pipe:
		return static_cast<const PipeFile &>(file).state();
	default:
		return { file.pollEvents() };
	}
}

namespace
{
constexpr uint32_t kOneShot = 1U << 30;
constexpr uint32_t kEdgeTriggered = 1U << 31;

PollState watched(const EpollRegistration &entry, const PollContext &context)
{
	if (entry.disabled) return {};
	auto file = entry.target.lock();
	if (!file) return {};
	auto result = file->kind() == FileKind::Event ?
		static_cast<EventFile &>(*file).state(entry.events) : pollState(*file, context);
	result.mask &= entry.events | kPollErr | kPollHup;
	if (!(entry.events & kPollIn)) result.delay_ns = 0;
	if (result.mask && (entry.events & kEdgeTriggered) && entry.delivered_generation == result.generation)
	{
		result.mask = 0;
		result.delay_ns = 0;
	}
	return result;
}
} // namespace

uint32_t EpollFile::pollEvents() const
{
	return state({ RuntimeClock{} }).mask;
}

PollState EpollFile::state(const PollContext &context) const
{
	std::lock_guard lock(mutex_);
	PollState result;
	for (const auto &entry : registrations_)
	{
		const auto current = watched(entry, context);
		if (current.mask) return { kPollIn };
		if (current.delay_ns && (!result.delay_ns || result.delay_ns > current.delay_ns))
			result.delay_ns = current.delay_ns;
	}
	return result;
}

void EpollFile::deliver(const PollContext &context, uint64_t limit, const Emit &emit)
{
	std::lock_guard lock(mutex_);
	const auto count = registrations_.size();
	const auto start = cursor_;
	for (size_t i = 0; i < count && limit; ++i)
	{
		const auto index = (start + i) % count;
		auto &entry = registrations_[index];
		const auto current = watched(entry, context);
		if (!current.mask) continue;
		if (!emit(current.mask, entry.data)) break;
		entry.disabled = (entry.events & kOneShot) != 0;
		entry.delivered_generation = current.generation;
		cursor_ = (index + 1) % count;
		--limit;
	}
}

EpollFile::ControlResult EpollFile::control(ControlOp op, uint64_t fd,
	const std::shared_ptr<File> &target, uint32_t events, uint64_t data)
{
	std::lock_guard lock(mutex_);
	std::erase_if(registrations_, [](const auto &entry) { return entry.target.expired(); });
	auto position = std::find_if(registrations_.begin(), registrations_.end(),
		[&](const auto &entry) { return entry.fd == fd && entry.target.lock() == target; });
	EpollRegistration requested{ fd, target, events, data, false, {} };
	if (op == ControlOp::Add)
	{
		if (position != registrations_.end()) return ControlResult::Exists;
		registrations_.push_back(std::move(requested));
		return ControlResult::Ok;
	}
	if (position == registrations_.end()) return ControlResult::Missing;
	if (op == ControlOp::Delete) registrations_.erase(position);
	else *position = std::move(requested);
	return ControlResult::Ok;
}

Result<FileStat> EpollFile::stat()
{
	return anonStat(path_.c_str(), 0);
}

Result<uint64_t> EpollFile::read(void *, uint64_t)
{
	return Error{ ErrorCode::InvalidArgument, "an epoll fd cannot be read" };
}

Result<uint64_t> EpollFile::readAt(uint64_t, void *, uint64_t)
{
	return Error{ ErrorCode::InvalidArgument, "an epoll fd cannot be read" };
}

Result<uint64_t> EpollFile::write(const void *, uint64_t)
{
	return Error{ ErrorCode::InvalidArgument, "an epoll fd cannot be written" };
}

Result<uint64_t> EpollFile::seek(int64_t, int)
{
	return Error{ ErrorCode::NotSeekable, "epoll fds are not seekable" };
}

} // namespace duckemu::runtime::vfs
