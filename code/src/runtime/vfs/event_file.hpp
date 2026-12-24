// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <atomic>
#include <array>
#include <optional>
#include <span>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "duckemu_aosp15.hpp"
#include "runtime/observer/semantic/android_log_event.hpp"
#include "runtime/vfs/file.hpp"
#include "runtime/clock/runtime_clock.hpp"

namespace duckemu::runtime::device
{
class BinderState;
}

namespace duckemu::runtime::vfs
{

using AndroidLogRecord = observer::AndroidLogEvent;

// The guest namespace has one write-only endpoint. Retain just the last
// accepted record for in-process inspection. No payload is sent to the host log.
class AndroidLogBuffer
{
    public:
	static constexpr char kPath[] = "/dev/socket/logdw";
	static constexpr uint32_t kLogdUid = log_abi::kLogdUid;
	static constexpr size_t kHeader = log_abi::kHeader;
	static constexpr size_t kMaxPacket = kHeader + log_abi::kPayload;
	[[nodiscard]] std::shared_ptr<const AndroidLogRecord> receive(uint32_t uid, uint32_t pid,
		uint32_t sender_tid, uint64_t svc_seq, std::span<const uint8_t> packet, bool truncated);
	[[nodiscard]] std::optional<AndroidLogRecord> latest() const;

    private:
	mutable std::mutex mutex_;
	std::shared_ptr<const AndroidLogRecord> last_;
};

// Guest-only socket. Duplicated descriptors share the peer and open flags.
class UnixSocketFile final : public File
{
    public:
	UnixSocketFile(uint64_t inode, uint32_t type);
	void setLogWriter(bool connected) { log_writer_.store(connected); }
	[[nodiscard]] bool isLogWriter() const { return log_writer_.load(); }
	[[nodiscard]] uint32_t type() const { return type_; }
	[[nodiscard]] std::string_view path() const override { return path_; }
	[[nodiscard]] bool writable() const override { return true; }
	[[nodiscard]] FileKind kind() const override { return FileKind::UnixSocket; }
	[[nodiscard]] uint32_t pollEvents() const override;
	[[nodiscard]] Result<FileStat> stat() override;
	[[nodiscard]] Result<uint64_t> read(void *, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> readAt(uint64_t, void *, uint64_t) override;
	[[nodiscard]] Result<uint64_t> write(const void *, uint64_t) override;
	[[nodiscard]] Result<uint64_t> seek(int64_t, int) override;
	[[nodiscard]] Result<void> sync() override;
	[[nodiscard]] Result<void> truncate(uint64_t) override;

    private:
	const uint64_t inode_;
	const uint32_t type_;
	std::atomic<bool> log_writer_{ false };
	const std::string path_;
};

// Readiness and its generation are sampled under the same lock. A zero
// delay means there is no future timer transition to schedule.
struct PollState
{
	uint32_t mask = 0;
	uint64_t generation = 0;
	uint64_t delay_ns = 0;
};

// Use the waiting guest thread even if another thread wakes it. A shared
// file description does not own the binder queues of any one instance.
struct PollContext
{
	const RuntimeClock &clock;
	const device::BinderState *binder = nullptr;
	uint32_t tid = 0;
};

PollState pollState(const File &file, const PollContext &context);

// eventfd(2): a 64-bit counter. read returns it and clears it (or takes one
// with EFD_SEMAPHORE); write adds. A zero counter reports not-readable, which
// is what poll/epoll waits on.
class EventFile final : public File
{
    public:
	static constexpr uint64_t kMaxCount = 0xFFFFFFFFFFFFFFFEULL;

	EventFile(uint32_t initial, bool semaphore);
	[[nodiscard]] PollState state(uint32_t interest = kPollIn | kPollOut) const;

	[[nodiscard]] std::string_view path() const override
	{
		return path_;
	}
	[[nodiscard]] bool writable() const override
	{
		return true;
	}
	[[nodiscard]] FileKind kind() const override
	{
		return FileKind::Event;
	}
	[[nodiscard]] uint32_t pollEvents() const override;
	[[nodiscard]] Result<FileStat> stat() override;
	[[nodiscard]] Result<uint64_t> read(void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> readAt(uint64_t offset, void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> write(const void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> seek(int64_t offset, int whence) override;

    private:
	std::string path_;
	mutable std::mutex mutex_;
	uint64_t input_generation_ = 0;
	uint64_t output_generation_ = 0;
	uint64_t counter_ = 0;
	bool semaphore_ = false;
};

// Timer descriptors can survive the creating instance. Sample the clock
// of the current caller rather than retaining a pointer into the old image.
class TimerFile final : public File
{
    public:
	// arm64 itimerspec: interval, then value, each {sec, nsec}.
	using Spec = std::array<uint64_t, 4>;
	explicit TimerFile(bool realtime) : realtime_(realtime) {}

	[[nodiscard]] Result<Spec> setTimer(const RuntimeClock &clock, const Spec &spec, bool absolute);
	[[nodiscard]] Spec getTimer(const RuntimeClock &clock) const;
	[[nodiscard]] PollState state(const RuntimeClock &clock) const;
	[[nodiscard]] Result<uint64_t> readAtTime(const RuntimeClock &clock, void *buffer, uint64_t count);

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
		return FileKind::Timer;
	}
	[[nodiscard]] uint32_t pollEvents() const override;
	[[nodiscard]] Result<FileStat> stat() override;
	[[nodiscard]] Result<uint64_t> read(void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> readAt(uint64_t offset, void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> write(const void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> seek(int64_t offset, int whence) override;

    private:
	[[nodiscard]] uint64_t now(const RuntimeClock &clock) const;
	void refresh(uint64_t at) const;
	[[nodiscard]] Spec snapshot(uint64_t at) const;

	const bool realtime_;
	std::string path_ = "/dev/timerfd";
	mutable std::mutex mutex_;
	mutable uint64_t deadline_ns_ = 0;
	uint64_t interval_ns_ = 0;
	mutable uint64_t expirations_ = 0;
	mutable uint64_t generation_ = 0;
};

struct PipeActivityState;
class PipeActivityRegistration;

// Shared state of a pipe pair. The buffer is bounded; a full buffer clears
// POLLOUT on the write end.
struct PipeBuffer
{
	explicit PipeBuffer(uint64_t number) : inode(number) {}

	static constexpr size_t kCapacity = 64 * 1024;
	const uint64_t inode;
	uint64_t reader_generation = 0;
	uint64_t writer_generation = 0;
	size_t readers = 0;
	mutable std::mutex mutex;
	std::vector<uint8_t> data;
	size_t writers = 0;
	uint64_t next_waiter_id = 1;
	std::unordered_map<uint64_t, std::shared_ptr<PipeActivityState>> waiters;

	// Copies subscriptions under mutex, invokes them after releasing it.
	void notifyActivity();
};

// One end of a pipe(fd). `readable_end` decides which direction works; the
// other direction answers EBADF, like a real descriptor. EOF/HUP follows
// the last shared writing File reference, including dup and inheritance.
// Blocking reads subscribe to this buffer and complete on their own scheduler.
// Inherited poll waits use VFS activity notifications. Blocking writes are not implemented.
class PipeFile final : public File
{
    public:
	PipeFile(std::shared_ptr<PipeBuffer> buffer, bool readable_end);
	~PipeFile() override;
	[[nodiscard]] uint64_t inode() const noexcept { return buffer_->inode; }
	[[nodiscard]] PollState state() const;
	PipeFile(const PipeFile &) = delete;
	PipeFile &operator=(const PipeFile &) = delete;
	PipeFile(PipeFile &&) = delete;
	PipeFile &operator=(PipeFile &&) = delete;

	// The sink receives the available bytes under the buffer lock and returns
	// how many it copied. Only those bytes are consumed; errors consume none.
	// The sink must not reenter a pipe.
	Result<uint64_t> readTo(uint64_t count,
		const std::function<Result<uint64_t>(const void *, uint64_t)> &sink);
	// Lifetime of the returned lease controls the subscription. A cancelled
	// copy-out notification may only reach its independent wake-state token.
	std::shared_ptr<PipeActivityRegistration> watchActivity(std::function<void()> callback);

	[[nodiscard]] std::string_view path() const override
	{
		return path_;
	}
	[[nodiscard]] bool writable() const override
	{
		return !readable_end_;
	}
	[[nodiscard]] FileKind kind() const override
	{
		return FileKind::Pipe;
	}
	[[nodiscard]] uint32_t pollEvents() const override;
	[[nodiscard]] Result<FileStat> stat() override;
	[[nodiscard]] Result<uint64_t> read(void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> readAt(uint64_t offset, void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> write(const void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> seek(int64_t offset, int whence) override;

    private:
	std::string path_;
	std::shared_ptr<PipeBuffer> buffer_;
	bool readable_end_ = true;
};

// Interest keys are (descriptor number, open description). A watch must
// survive closure of one alias but must not keep the last alias alive.
struct EpollRegistration
{
	uint64_t fd;
	std::weak_ptr<File> target;
	uint32_t events;
	uint64_t data;
	bool disabled = false;
	std::optional<uint64_t> delivered_generation;
};

class EpollFile final : public File
{
    public:
	enum class ControlOp : int
	{
		Add = 1,
		Delete = 2,
		Modify = 3,
	};
	enum class ControlResult : uint8_t
	{
		Ok,
		Exists,
		Missing,
	};

	EpollFile() = default;

	ControlResult control(ControlOp op, uint64_t fd, const std::shared_ptr<File> &target,
		uint32_t events, uint64_t data);
	[[nodiscard]] PollState state(const PollContext &context) const;
	// Stop on a failed copyout. A fault must not consume the failed entry.
	using Emit = std::function<bool(uint32_t, uint64_t)>;
	void deliver(const PollContext &context, uint64_t limit, const Emit &emit);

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
		return FileKind::Epoll;
	}
	[[nodiscard]] uint32_t pollEvents() const override;
	[[nodiscard]] Result<FileStat> stat() override;
	[[nodiscard]] Result<uint64_t> read(void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> readAt(uint64_t offset, void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> write(const void *buffer, uint64_t count) override;
	[[nodiscard]] Result<uint64_t> seek(int64_t offset, int whence) override;

    private:
	std::string path_ = "/dev/epoll";
	mutable std::mutex mutex_;
	std::vector<EpollRegistration> registrations_;
	size_t cursor_ = 0;
};

} // namespace duckemu::runtime::vfs
