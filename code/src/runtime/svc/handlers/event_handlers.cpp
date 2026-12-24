// SPDX-License-Identifier: GPL-2.0-only
// Event loop surface: eventfd, timerfd, poll/ppoll, epoll and pselect6.
//
// Readiness is evaluated against the descriptor table at the moment of the
// call. A wait that finds nothing ready parks the thread through
// ThreadSystem::parkThread; a deadline or any later guest read/write wakes it
// (VirtualFileSystem::addActivityWaiter) and the pending syscall re-evaluates.
// A wake without progress is reported as spurious (nullopt) and the thread
// keeps sleeping.

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <optional>

#include "runtime/memory/address_space.hpp"
#include "runtime/svc/handler.hpp"
#include "runtime/svc/syscall_numbers.hpp"
#include "runtime/threads/pending_syscall.hpp"
#include "runtime/threads/runtime_thread.hpp"
#include "runtime/threads/thread_system.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

using threads::WakeReason;

constexpr uint32_t kPollNval = 0x020;
constexpr uint32_t kPollInteresting = vfs::kPollIn | vfs::kPollOut | vfs::kPollErr | vfs::kPollHup;
constexpr size_t kPollFdSize = 8; // { i32 fd; i16 events; i16 revents; }
constexpr size_t kFdSetSize = 128; // 1024 bits
constexpr uint64_t kMaxDescriptors = 1024;

constexpr uint64_t kEfdSemaphore = 1;
constexpr uint64_t kTfdTimerAbstime = 1;

int64_t toErrno(const Error &error)
{
	switch (error.code)
	{
	case ErrorCode::NotFound:
		return kError(kEnoent);
	case ErrorCode::PermissionDenied:
		return kError(kEacces);
	case ErrorCode::InvalidArgument:
		return kError(kEinval);
	case ErrorCode::BadFileDescriptor:
		return kError(kEbadf);
	case ErrorCode::WouldBlock:
		return kError(kEagain);
	case ErrorCode::NotSeekable:
		return kError(kEspipe);
	case ErrorCode::Unsupported:
		return kError(kErofs);
	case ErrorCode::OutOfMemory:
		return kError(kEnomem);
	default:
		return kError(kEio);
	}
}

bool fdSetTest(const std::array<uint8_t, kFdSetSize> &bits, int fd)
{
	return ((bits[static_cast<size_t>(fd) / 8] >> (fd % 8)) & 1U) != 0;
}

void fdSetPut(std::array<uint8_t, kFdSetSize> &bits, int fd)
{
	bits[static_cast<size_t>(fd) / 8] |= static_cast<uint8_t>(1U << (fd % 8));
}

// Reads the relative timeout of ppoll/pselect6. `infinite` is set when the
// caller passed a null pointer; returns a negative errno on a bad timespec.
int64_t readTimespecTimeout(RuntimeMemory &memory, uint64_t address, bool &infinite, uint64_t &micros)
{
	infinite = address == 0;
	if (infinite)
	{
		micros = 0;
		return 0;
	}
	int64_t seconds = 0;
	int64_t nanoseconds = 0;
	if (!threads::signalMemoryAccessible(memory, GuestVA{address}, 16, PermRead) ||
	    !memory.read(GuestVA{ address }, &seconds, sizeof(seconds)).ok() ||
	    !memory.read(GuestVA{ address + 8 }, &nanoseconds, sizeof(nanoseconds)).ok())
	{
		return kError(kEfault);
	}
	if (seconds < 0 || nanoseconds < 0 || nanoseconds >= 1000000000LL)
	{
		return kError(kEinval);
	}
	const auto fraction = static_cast<uint64_t>((nanoseconds + 999) / 1000);
	const auto whole = static_cast<uint64_t>(seconds);
	micros = whole > (UINT64_MAX - fraction) / 1000000 ? UINT64_MAX : whole * 1000000 + fraction;
	return 0;
}

// All descriptor waits track the caller's deadline separately from the
// nearest timer. A timer being disarmed or consumed need not end a poll.
class EventWait : public threads::PendingSyscall
{
    public:
	explicit EventWait(SyscallContext &ctx)
		: memory_(ctx.memory), vfs_(ctx.vfs), poll_{ ctx.clock, &ctx.vfs.binder(), ctx.tid }
	{
	}

	~EventWait() override
	{
		if (wake_)
		{
			wake_.reset();
			vfs_.removeActivityWaiter(subscription_);
		}
		// A successful counter read may unblock a POLLOUT waiter. Completion
		// can hold the thread mutex, so notify only after removing our lease.
		if (notify_on_release_) vfs_.notifyActivity();
	}

	static int64_t run(SyscallContext &ctx, std::unique_ptr<EventWait> op,
		bool infinite, uint64_t micros)
	{
		if (!infinite)
		{
			const uint64_t now = ctx.clock.currentMonotonicNs();
			op->deadline_ = micros > (UINT64_MAX - now) / 1000 ? UINT64_MAX : now + micros * 1000;
		}
		if (auto result = op->complete(WakeReason::PollWoke)) return *result;
		if (ctx.thread.nested_call_depth) return kError(kEdeadlk);
		op->wake_ = ctx.threads.makeWakeCallback(ctx.thread, WakeReason::PollWoke);
		op->subscription_ = ctx.vfs.addActivityWaiter(op->wake_->callback());
		// Other instances do not take our execution lock. Recheck after
		// subscribing; a later change stays queued even if it precedes park.
		if (auto result = op->complete(WakeReason::PollWoke)) return *result;
		const auto delay = op->delay_us_;
		return ctx.threads.parkThread(ctx.thread, std::move(op), delay);
	}

	std::optional<int64_t> complete(WakeReason reason) final
	{
		if (reason == WakeReason::ThreadExited) return std::nullopt;
		if (reason == WakeReason::Signal) return kError(kEintr);
		delay_us_ = 0;
		bool timeout = false;
		if (deadline_)
		{
			const uint64_t now = poll_.clock.currentMonotonicNs();
			timeout = now >= *deadline_;
			if (!timeout) shorten(*deadline_ - now);
		}
		const auto result = evaluate(timeout);
		if (result || timeout) return result;
		return std::nullopt;
	}

	[[nodiscard]] std::optional<uint64_t> retryTimeoutUs() const final { return delay_us_; }

    protected:
	virtual int64_t evaluate(bool timeout) = 0;

	void shorten(uint64_t ns)
	{
		if (!ns) return;
		const uint64_t micros = ns / 1000 + (ns % 1000 != 0);
		if (!delay_us_ || micros < delay_us_) delay_us_ = micros;
	}

	uint32_t readiness(const vfs::File &file, bool watch_input)
	{
		const auto current = vfs::pollState(file, poll_);
		if (watch_input) shorten(current.delay_ns);
		return current.mask;
	}

	RuntimeMemory &memory_;
	vfs::VirtualFileSystem &vfs_;
	const vfs::PollContext poll_;
	bool notify_on_release_ = false;

    private:
	std::optional<uint64_t> deadline_;
	uint64_t delay_us_ = 0;
	std::shared_ptr<threads::DeferredWakeRegistration> wake_;
	uint64_t subscription_ = 0;
};

class CounterRead final : public EventWait
{
    public:
	CounterRead(SyscallContext &ctx, std::shared_ptr<vfs::File> file, uint64_t address)
		: EventWait(ctx), file_(std::move(file)), address_(address)
	{
	}

    private:
	int64_t evaluate(bool nonblocking) override
	{
		uint64_t counter = 0;
		if (!(readiness(*file_, true) & vfs::kPollIn)) return nonblocking ? kError(kEagain) : 0;
		if (!threads::signalMemoryAccessible(memory_, address_, sizeof(counter), PermWrite))
			return kError(kEfault);
		auto result = file_->kind() == vfs::FileKind::Timer ?
			static_cast<vfs::TimerFile &>(*file_).readAtTime(poll_.clock, &counter, sizeof(counter)) :
			file_->read(&counter, sizeof(counter));
		if (!result.ok())
		{
			if (!nonblocking && result.error().code == ErrorCode::WouldBlock) return 0;
			return toErrno(result.error());
		}
		if (!memory_.write(address_, &counter, sizeof(counter)).ok()) return kError(kEfault);
		notify_on_release_ = true;
		return sizeof(counter);
	}

	std::shared_ptr<vfs::File> file_;
	GuestVA address_;
};

class PollWait final : public EventWait
{
    public:
	PollWait(SyscallContext &ctx, GuestVA fds, uint64_t count)
		: EventWait(ctx), fds_(fds), count_(count)
	{
	}

    private:
	int64_t evaluate(bool) override
	{
		int64_t ready = 0;
		for (uint64_t i = 0; i < count_; ++i)
		{
			const GuestVA slot{ fds_.value() + i * kPollFdSize };
			int32_t fd = 0;
			uint16_t events = 0;
			if (!threads::signalMemoryAccessible(memory_, slot, 6, PermRead) ||
			    !memory_.read(slot, &fd, sizeof(fd)).ok() ||
			    !memory_.read(GuestVA{ slot.value() + 4 }, &events, sizeof(events)).ok())
				return kError(kEfault);
			uint16_t revents = 0;
			if (fd >= 0)
			{
				auto *file = vfs_.find(static_cast<uint64_t>(fd));
				const auto mask = file ? readiness(*file, (events & vfs::kPollIn) != 0) : 0;
				revents = file ? static_cast<uint16_t>(mask & (events | vfs::kPollErr | vfs::kPollHup) &
					kPollInteresting) : kPollNval;
			}
			const GuestVA output{ slot.value() + 6 };
			if (!threads::signalMemoryAccessible(memory_, output, sizeof(revents), PermWrite) ||
			    !memory_.write(output, &revents, sizeof(revents)).ok()) return kError(kEfault);
			if (revents) ++ready;
		}
		return ready;
	}

	GuestVA fds_;
	uint64_t count_;
};

// Android arm64 aligns data on eight bytes. The host libc may pack this type.
struct Arm64EpollEvent
{
	uint32_t events;
	uint32_t padding;
	uint64_t data;
};
static_assert(sizeof(Arm64EpollEvent) == 16 && offsetof(Arm64EpollEvent, data) == 8);

class EpollWait final : public EventWait
{
    public:
	EpollWait(SyscallContext &ctx, std::shared_ptr<vfs::EpollFile> epoll, GuestVA events, uint64_t max_events)
		: EventWait(ctx), epoll_(std::move(epoll)), events_(events), max_events_(max_events)
	{
	}

    private:
	int64_t evaluate(bool) override
	{
		// Keep the epoll description alive across close, but never hold an
		// extra reference to the watched files between wakeups.
		if (!(readiness(*epoll_, true) & vfs::kPollIn)) return 0;
		int64_t ready = 0;
		epoll_->deliver(poll_, max_events_, [&](uint32_t mask, uint64_t value) {
			const GuestVA slot{ events_.value() + static_cast<uint64_t>(ready) * sizeof(Arm64EpollEvent) };
			const GuestVA data{ slot.value() + offsetof(Arm64EpollEvent, data) };
			// Write separately: padding is untouched even after a partial fault.
			if (!threads::signalMemoryAccessible(memory_, slot, sizeof(mask), PermWrite) ||
			    !memory_.write(slot, &mask, sizeof(mask)).ok() ||
			    !threads::signalMemoryAccessible(memory_, data, sizeof(value), PermWrite) ||
			    !memory_.write(data, &value, sizeof(value)).ok())
			{
				if (!ready) ready = kError(kEfault);
				return false;
			}
			++ready;
			return true;
		});
		return ready;
	}

	std::shared_ptr<vfs::EpollFile> epoll_;
	GuestVA events_;
	uint64_t max_events_;
};

class SelectWait final : public EventWait
{
    public:
	explicit SelectWait(SyscallContext &ctx)
		: EventWait(ctx), nfds_(ctx.args[0]), bytes_(((nfds_ + 63) / 64) * 8),
		  sets_{ GuestVA{ctx.args[1]}, GuestVA{ctx.args[2]}, GuestVA{ctx.args[3]} }
	{
	}

	bool load()
	{
		for (size_t i = 0; i < sets_.size(); ++i)
		{
			const auto addr = sets_[i];
			if (!bytes_ || addr.is_null()) continue;
			if (!threads::signalMemoryAccessible(memory_, addr, bytes_, PermRead) ||
			    !memory_.read(addr, requested_[i].data(), bytes_).ok()) return false;
		}
		return true;
	}

    private:
	using Sets = std::array<std::array<uint8_t, kFdSetSize>, 3>;

	int64_t evaluate(bool timeout) override
	{
		Sets result{};
		int64_t ready = 0;
		for (uint64_t fd = 0; fd < nfds_; ++fd)
		{
			const auto index = static_cast<int>(fd);
			const bool read = fdSetTest(requested_[0], index);
			const bool write = fdSetTest(requested_[1], index);
			if (!read && !write && !fdSetTest(requested_[2], index)) continue;
			const auto *file = vfs_.find(fd);
			if (!file) return kError(kEbadf);
			const auto mask = readiness(*file, read);
			if (read && (mask & (vfs::kPollIn | vfs::kPollHup | vfs::kPollErr)))
			{
				fdSetPut(result[0], index);
				++ready;
			}
			if (write && (mask & (vfs::kPollOut | vfs::kPollErr)))
			{
				fdSetPut(result[1], index);
				++ready;
			}
			// exceptfds corresponds to priority data, not POLLERR. None of
			// the currently modelled files produces POLLPRI.
		}
		if (!ready && !timeout) return 0;
		for (size_t i = 0; i < sets_.size(); ++i)
		{
			const auto addr = sets_[i];
			if (!bytes_ || addr.is_null()) continue;
			if (!threads::signalMemoryAccessible(memory_, addr, bytes_, PermWrite) ||
			    !memory_.write(addr, result[i].data(), bytes_).ok()) return kError(kEfault);
		}
		return ready;
	}

	uint64_t nfds_;
	uint64_t bytes_;
	std::array<GuestVA, 3> sets_;
	Sets requested_{};
};

// ---------------------------------------------------------------------------
// Syscalls
// ---------------------------------------------------------------------------

int64_t addEventDescriptor(SyscallContext &ctx, std::unique_ptr<vfs::File> file, uint64_t flags)
{
	// These anonymous inodes report O_RDWR. Only O_NONBLOCK belongs to the
	// shared status flags. EFD_SEMAPHORE overlaps the access mode bits.
	file->setOpenFlags(2 | (flags & vfs::kONonblock));
	auto added = ctx.vfs.add(std::move(file), (flags & vfs::kOCloExec) != 0);
	return added.ok() ? static_cast<int64_t>(added.value()) : kError(kEnomem);
}

int64_t sysEventfd2(SyscallContext &ctx)
{
	const uint64_t flags = ctx.args[1];
	if ((flags & ~(kEfdSemaphore | vfs::kONonblock | vfs::kOCloExec)) != 0)
	{
		return kError(kEinval);
	}
	auto file = std::make_unique<vfs::EventFile>(static_cast<uint32_t>(ctx.args[0]),
		(flags & kEfdSemaphore) != 0);
	return addEventDescriptor(ctx, std::move(file), flags);
}

int64_t sysTimerfdCreate(SyscallContext &ctx)
{
	const int64_t clock_id = static_cast<int64_t>(ctx.args[0]);
	const uint64_t flags = ctx.args[1];
	// Match clock_gettime: BOOTTIME uses the instance monotonic domain.
	if (clock_id != 0 && clock_id != 1 && clock_id != 7)
	{
		return kError(kEinval);
	}
	if ((flags & ~(vfs::kONonblock | vfs::kOCloExec)) != 0)
	{
		return kError(kEinval);
	}
	return addEventDescriptor(ctx, std::make_unique<vfs::TimerFile>(clock_id == 0), flags);
}

vfs::TimerFile *timerFile(vfs::VirtualFileSystem &vfs, uint64_t fd)
{
	vfs::File *file = vfs.find(fd);
	if (file == nullptr || file->kind() != vfs::FileKind::Timer)
	{
		return nullptr;
	}
	return static_cast<vfs::TimerFile *>(file);
}

int64_t writeItimerspec(RuntimeMemory &memory, uint64_t address, const vfs::TimerFile::Spec &spec)
{
	if (!threads::signalMemoryAccessible(memory, GuestVA{address}, sizeof(spec), PermWrite) ||
	    !memory.write(GuestVA{address}, spec.data(), sizeof(spec)).ok()) return kError(kEfault);
	return 0;
}

int64_t sysTimerfdSettime(SyscallContext &ctx)
{
	const auto fd = static_cast<uint32_t>(ctx.args[0]);
	auto *timer = timerFile(ctx.vfs, fd);
	if (!timer) return ctx.vfs.find(fd) ? kError(kEinval) : kError(kEbadf);
	const uint64_t flags = ctx.args[1];
	if (flags & ~kTfdTimerAbstime) return kError(kEinval);

	vfs::TimerFile::Spec spec;
	const GuestVA source{ctx.args[2]};
	if (!threads::signalMemoryAccessible(ctx.memory, source, sizeof(spec), PermRead) ||
	    !ctx.memory.read(source, spec.data(), sizeof(spec)).ok()) return kError(kEfault);
	auto previous = timer->setTimer(ctx.clock, spec, (flags & kTfdTimerAbstime) != 0);
	if (!previous.ok()) return toErrno(previous.error());
	ctx.vfs.notifyActivity();
	return ctx.args[3] ? writeItimerspec(ctx.memory, ctx.args[3], previous.value()) : 0;
}

int64_t sysTimerfdGettime(SyscallContext &ctx)
{
	const auto fd = static_cast<uint32_t>(ctx.args[0]);
	auto *timer = timerFile(ctx.vfs, fd);
	if (!timer) return ctx.vfs.find(fd) ? kError(kEinval) : kError(kEbadf);
	return writeItimerspec(ctx.memory, ctx.args[1], timer->getTimer(ctx.clock));
}

int64_t sysPipe2(SyscallContext &ctx)
{
	constexpr uint64_t kOCloexec = 0x80000;
	if ((ctx.args[1] & ~(kOCloexec | vfs::kONonblock)) != 0)
	{
		return kError(kEinval);
	}
	if (!threads::signalMemoryAccessible(ctx.memory, GuestVA{ctx.args[0]}, 2 * sizeof(int32_t), PermWrite))
	{
		return kError(kEfault);
	}
	auto buffer = std::make_shared<vfs::PipeBuffer>(ctx.vfs.allocateAnonymousInode());
	auto read_file = std::make_unique<vfs::PipeFile>(buffer, true);
	read_file->setOpenFlags(ctx.args[1] & vfs::kONonblock); // O_RDONLY
	auto read_end = ctx.vfs.add(std::move(read_file), (ctx.args[1] & kOCloexec) != 0);
	if (!read_end.ok())
	{
		return kError(kEnomem);
	}
	auto write_file = std::make_unique<vfs::PipeFile>(buffer, false);
	write_file->setOpenFlags(1 | (ctx.args[1] & vfs::kONonblock)); // O_WRONLY
	auto write_end = ctx.vfs.add(std::move(write_file), (ctx.args[1] & kOCloexec) != 0);
	if (!write_end.ok())
	{
		(void)ctx.vfs.close(read_end.value());
		return kError(kEnomem);
	}
	const int32_t fds[2] = { static_cast<int32_t>(read_end.value()),
		static_cast<int32_t>(write_end.value()) };
	if (!ctx.memory.write(GuestVA{ ctx.args[0] }, fds, sizeof(fds)).ok())
	{
		(void)ctx.vfs.close(read_end.value());
		(void)ctx.vfs.close(write_end.value());
		return kError(kEfault);
	}
	if (ctx.monitor) ctx.event.pipe_inode = buffer->inode;
	return 0;
}

int64_t sysPpoll(SyscallContext &ctx)
{
	const uint64_t nfds = ctx.args[1];
	if (nfds > kMaxDescriptors)
	{
		return kError(kEinval);
	}
	bool infinite = false;
	uint64_t micros = 0;
	const int64_t timeout_error = readTimespecTimeout(ctx.memory, ctx.args[2], infinite, micros);
	if (timeout_error != 0)
	{
		return timeout_error;
	}

	return EventWait::run(ctx, std::make_unique<PollWait>(ctx, GuestVA{ctx.args[0]}, nfds), infinite, micros);
}

int64_t sysPselect6(SyscallContext &ctx)
{
	const uint64_t nfds = ctx.args[0];
	if (nfds > kMaxDescriptors)
	{
		return kError(kEinval);
	}
	bool infinite = false;
	uint64_t micros = 0;
	const int64_t timeout_error = readTimespecTimeout(ctx.memory, ctx.args[4], infinite, micros);
	if (timeout_error != 0)
	{
		return timeout_error;
	}

	auto op = std::make_unique<SelectWait>(ctx);
	if (!op->load()) return kError(kEfault);
	return EventWait::run(ctx, std::move(op), infinite, micros);
}

int64_t sysEpollCreate1(SyscallContext &ctx)
{
	const uint64_t flags = ctx.args[0];
	if ((flags & ~vfs::kOCloExec) != 0)
	{
		return kError(kEinval);
	}
	return addEventDescriptor(ctx, std::make_unique<vfs::EpollFile>(), flags);
}

int64_t sysEpollCtl(SyscallContext &ctx)
{
	using ControlOp = vfs::EpollFile::ControlOp;
	const auto op = static_cast<ControlOp>(ctx.args[1]);
	Arm64EpollEvent event{};
	// Linux copies the whole record before looking up either fd, except for DEL.
	const GuestVA address{ ctx.args[3] };
	if (op != ControlOp::Delete &&
	    (!threads::signalMemoryAccessible(ctx.memory, address, sizeof(event), PermRead) ||
	     !ctx.memory.read(address, &event, sizeof(event)).ok()))
	{
		return kError(kEfault);
	}

	auto *owner = ctx.vfs.find(static_cast<uint32_t>(ctx.args[0]));
	const auto fd = static_cast<uint32_t>(ctx.args[2]);
	auto target = ctx.vfs.describe(fd);
	if (!owner || !target.ok()) return kError(kEbadf);
	if (owner->kind() != vfs::FileKind::Epoll || owner == target.value().get()) return kError(kEinval);
	if (op < ControlOp::Add || op > ControlOp::Modify) return kError(kEinval);
	switch (target.value()->kind())
	{
	case vfs::FileKind::Host:
	case vfs::FileKind::Regular:
	case vfs::FileKind::Directory:
	case vfs::FileKind::Static:
	case vfs::FileKind::Memory:
	case vfs::FileKind::NullDevice:
		return kError(kEperm);
	case vfs::FileKind::Epoll:
		ctx.degrade("nested epoll registrations are not modelled");
		return kError(kEinval);
	default:
		break;
	}
	if (event.events & ~(kPollInteresting | (1U << 30) | (1U << 31)))
		ctx.degrade("additional epoll interest flags are not modelled");
	auto &epoll = static_cast<vfs::EpollFile &>(*owner);
	switch (epoll.control(op, fd, target.value(), event.events, event.data))
	{
	case vfs::EpollFile::ControlResult::Ok:
		ctx.vfs.notifyActivity();
		return 0;
	case vfs::EpollFile::ControlResult::Exists:
		return kError(kEexist);
	case vfs::EpollFile::ControlResult::Missing:
		return kError(kEnoent);
	}
	return kError(kEinval);
}

int64_t sysEpollPwait(SyscallContext &ctx)
{
	const uint64_t max_events = ctx.args[2];
	if (max_events == 0 || max_events > kMaxDescriptors)
	{
		return kError(kEinval);
	}
	// Check arithmetic up front, and page permissions only as records are written.
	const uint64_t events = untagAddress(ctx.args[1]);
	if (max_events * sizeof(Arm64EpollEvent) > (uint64_t{ 1 } << kAddressTagShift) - events)
	{
		return kError(kEfault);
	}
	auto owner = ctx.vfs.describe(static_cast<uint32_t>(ctx.args[0]));
	if (!owner.ok()) return kError(kEbadf);
	if (owner.value()->kind() != vfs::FileKind::Epoll) return kError(kEinval);
	const int64_t timeout_ms = static_cast<int32_t>(ctx.args[3]);
	auto op = std::make_unique<EpollWait>(ctx, std::static_pointer_cast<vfs::EpollFile>(owner.value()),
		GuestVA{events}, max_events);
	return EventWait::run(ctx, std::move(op), timeout_ms < 0,
		timeout_ms > 0 ? static_cast<uint64_t>(timeout_ms) * 1000 : 0);
}

} // namespace

int64_t readEventCounter(SyscallContext &ctx, uint64_t fd, uint64_t address, uint64_t count)
{
	if (count < sizeof(uint64_t)) return kError(kEinval);
	auto file = ctx.vfs.describe(fd);
	if (!file.ok()) return kError(kEbadf);
	const bool blocking = !(file.value()->openFlags() & vfs::kONonblock);
	return EventWait::run(ctx, std::make_unique<CounterRead>(ctx, file.value(), address), blocking, 0);
}

std::optional<int64_t> handleEventSyscall(SyscallContext &ctx, uint32_t number)
{
	switch (number)
	{
	case kSysEventfd2:
		return sysEventfd2(ctx);
	case kSysTimerfdCreate:
		return sysTimerfdCreate(ctx);
	case kSysTimerfdSettime:
		return sysTimerfdSettime(ctx);
	case kSysTimerfdGettime:
		return sysTimerfdGettime(ctx);
	case kSysPipe2:
		return sysPipe2(ctx);
	case kSysPpoll:
		return sysPpoll(ctx);
	case kSysPselect6:
		return sysPselect6(ctx);
	case kSysEpollCreate1:
		return sysEpollCreate1(ctx);
	case kSysEpollCtl:
		return sysEpollCtl(ctx);
	case kSysEpollPwait:
		return sysEpollPwait(ctx);
	default:
		return std::nullopt;
	}
}

} // namespace duckemu::runtime::svc
