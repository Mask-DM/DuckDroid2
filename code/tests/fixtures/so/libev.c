// SPDX-License-Identifier: GPL-2.0-only
// Raw-syscall exercise of the event loop: eventfd2, ppoll, epoll_create1/
// epoll_ctl/epoll_pwait and timerfd_create/settime, including a blocking wait
// that only a timer can end.

#include "thread_fork_fixture.h"

#define SYS_EVENTFD2 19
#define SYS_EPOLL_CREATE1 20
#define SYS_EPOLL_CTL 21
#define SYS_EPOLL_PWAIT 22
#define SYS_DUP 23
#define SYS_FCNTL 25
#define SYS_CLOSE 57
#define SYS_PIPE2 59
#define SYS_READ 63
#define SYS_WRITE 64
#define SYS_PSELECT6 72
#define SYS_PPOLL 73
#define SYS_FSTAT 80
#define SYS_TIMERFD_CREATE 85
#define SYS_TIMERFD_SETTIME 86
#define SYS_SETPRIORITY 140
#define SYS_GETPRIORITY 141
#define SYS_MPROTECT 226

#define F_GETFD 1
#define F_GETFL 3
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC 1
#define O_RDWR 2
#define O_NONBLOCK 0x800
#define O_CLOEXEC 0x80000
#define EFD_SEMAPHORE 1

#define POLLIN 0x001
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define EPOLLONESHOT (1u << 30)
#define EPOLLET (1u << 31)
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3

struct pollfd
{
	int fd;
	short events;
	short revents;
};

struct timespec
{
	long seconds;
	long nanoseconds;
};

struct itimerspec
{
	struct timespec interval;
	struct timespec value;
};

struct epoll_event
{
	unsigned int events;
	unsigned long long data;
};
_Static_assert(sizeof(struct epoll_event) == 16, "ARM64 epoll_event stride");
_Static_assert(__builtin_offsetof(struct epoll_event, data) == 8, "ARM64 epoll_event data");

static long sys1(long number, long a)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
	return x0;
}

static long sys2(long number, long a, long b)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
	return x0;
}

static long sys3(long number, long a, long b, long c)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
	return x0;
}

static long sys4(long number, long a, long b, long c, long d)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
			 : "memory");
	return x0;
}

static long sys5(long number, long a, long b, long c, long d, long e)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
			 : "memory");
	return x0;
}

static long sys6(long number, long a, long b, long c, long d, long e, long f)
{
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x5 __asm__("x5") = f;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "memory");
	return x0;
}

long event_flag_checks(void)
{
	// Each row gives the creation flags and the expected F_GETFL / F_GETFD.
	// A negative status is the errno expected from the creation syscall.
	static const struct {
		long number, flags, status, descriptor;
	} cases[] = {
		{ SYS_EVENTFD2, 0, O_RDWR, 0 },
		{ SYS_EVENTFD2, O_CLOEXEC, O_RDWR, FD_CLOEXEC },
		{ SYS_EVENTFD2, O_NONBLOCK, O_RDWR | O_NONBLOCK, 0 },
		{ SYS_EVENTFD2, O_NONBLOCK | O_CLOEXEC, O_RDWR | O_NONBLOCK, FD_CLOEXEC },
		{ SYS_EVENTFD2, EFD_SEMAPHORE, O_RDWR, 0 },
		{ SYS_TIMERFD_CREATE, 0, O_RDWR, 0 },
		{ SYS_TIMERFD_CREATE, O_CLOEXEC, O_RDWR, FD_CLOEXEC },
		{ SYS_TIMERFD_CREATE, O_NONBLOCK, O_RDWR | O_NONBLOCK, 0 },
		{ SYS_TIMERFD_CREATE, O_NONBLOCK | O_CLOEXEC, O_RDWR | O_NONBLOCK, FD_CLOEXEC },
		{ SYS_EPOLL_CREATE1, 0, O_RDWR, 0 },
		{ SYS_EPOLL_CREATE1, O_CLOEXEC, O_RDWR, FD_CLOEXEC },
		{ SYS_EVENTFD2, O_RDWR, -22, 0 },
		{ SYS_TIMERFD_CREATE, EFD_SEMAPHORE, -22, 0 },
		{ SYS_EPOLL_CREATE1, O_NONBLOCK, -22, 0 },
	};
	for (long i = 0; i < (long)(sizeof(cases) / sizeof(cases[0])); ++i)
	{
		const long number = cases[i].number;
		const long flags = cases[i].flags;
		const long status = cases[i].status;
		// 1 is the initial counter for eventfd and CLOCK_MONOTONIC for timerfd.
		long fd = number == SYS_EPOLL_CREATE1 ? sys1(number, flags) : sys2(number, 1, flags);
		if (status < 0 && fd == status) continue;
		if (fd < 0) return -(10 * i + 1);

		long copy = sys1(SYS_DUP, fd);
		long clo = sys3(SYS_FCNTL, fd, F_DUPFD_CLOEXEC, 0);
		long error = 0;
		if (sys3(SYS_FCNTL, fd, F_GETFL, 0) != status) error = 2;
		else if (sys3(SYS_FCNTL, fd, F_GETFD, 0) != cases[i].descriptor) error = 3;
		if (sys1(SYS_CLOSE, fd) != 0 && !error) error = 4;
		// The status lives on the shared description. Each alias has its own
		// close-on-exec bit and remains valid after closing the original.
		if (!error && (copy < 0 || sys3(SYS_FCNTL, copy, F_GETFL, 0) != status ||
		    sys3(SYS_FCNTL, copy, F_GETFD, 0) != 0)) error = 5;
		if (!error && (clo < 0 || sys3(SYS_FCNTL, clo, F_GETFL, 0) != status ||
		    sys3(SYS_FCNTL, clo, F_GETFD, 0) != FD_CLOEXEC)) error = 6;
		if (copy >= 0 && sys1(SYS_CLOSE, copy) != 0 && !error) error = 7;
		if (clo >= 0 && sys1(SYS_CLOSE, clo) != 0 && !error) error = 8;
		if (error) return -(10 * i + error);
	}
	return 0;
}

// The caller supplies two writable pages. Leave only twelve accessible bytes
// for an incomplete event, so a packed 12-byte copy would incorrectly succeed.
long epoll_layout_checks(long boundary, long page_size)
{
	if (sys3(SYS_MPROTECT, boundary, page_size, 0) != 0) return -1;
	long epoll = sys1(SYS_EPOLL_CREATE1, 0);
	long first = sys2(SYS_EVENTFD2, 1, 0);
	long second = sys2(SYS_EVENTFD2, 1, 0);
	if (epoll < 0 || first < 0 || second < 0) return -2;

	const unsigned long long a = 0x1122334455667788ULL;
	const unsigned long long b = 0x99aabbccddeeff00ULL;
	struct epoll_event interest = { POLLIN, a };
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_ADD, first, (long)&interest) ||
	    sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_ADD, second, (long)&interest)) return -3;
	interest.data = b;
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_MOD, second, (long)&interest)) return -4;

	// Linux writes just the two fields of each record. Keep padding and
	// the slot beyond maxevents intact, independent of readiness order.
	union {
		struct epoll_event events[3];
		unsigned int words[12];
	} ready;
	for (int i = 0; i < 12; ++i) ready.words[i] = 0xa5a5a5a5;
	if (sys6(SYS_EPOLL_PWAIT, epoll, (long)&ready, 2, 0, 0, 0) != 2) return -5;
	if (ready.events[0].events != POLLIN || ready.events[1].events != POLLIN ||
	    !((ready.events[0].data == a && ready.events[1].data == b) ||
	      (ready.events[0].data == b && ready.events[1].data == a))) return -6;
	if (ready.words[1] != 0xa5a5a5a5 || ready.words[5] != 0xa5a5a5a5) return -7;
	for (int i = 8; i < 12; ++i)
		if (ready.words[i] != 0xa5a5a5a5) return -8;

	// A failed data store leaves the preceding events field visible.
	unsigned int *tail = (unsigned int *)(boundary - 12);
	tail[0] = 0;
	if (sys6(SYS_EPOLL_PWAIT, epoll, (long)tail, 1, 0, 0, 0) != -14 || tail[0] != POLLIN) return -9;
	// A fault in a later record returns the number already copied.
	if (sys6(SYS_EPOLL_PWAIT, epoll, boundary - sizeof(interest), 2, 0, 0, 0) != 1) return -10;
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_DEL, second, boundary)) return -11;
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_ADD, second, 0) != -14) return -12;
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_MOD, first, (long)tail) != -14) return -13;
	// Copy-in precedes descriptor lookup.
	if (sys4(SYS_EPOLL_CTL, -1, EPOLL_CTL_ADD, second, (long)tail) != -14) return -14;
	// Failed control operations leave the surviving registration unchanged.
	if (sys6(SYS_EPOLL_PWAIT, epoll, (long)&ready, 2, 0, 0, 0) != 1 ||
	    ready.events[0].data != a) return -15;
	sys1(SYS_CLOSE, first);
	sys1(SYS_CLOSE, second);
	sys1(SYS_CLOSE, epoll);
	return 0;
}

// Reuse a descriptor number while its original description remains alive.
// Both registrations must work until the final alias of the first one closes.
static long epoll_lifetime_checks(void)
{
	long ep = sys1(SYS_EPOLL_CREATE1, 0);
	long fd = sys2(SYS_EVENTFD2, 1, O_NONBLOCK);
	long alias = sys1(SYS_DUP, fd);
	struct epoll_event interest = { POLLIN, 1 }, out[2];
	if (ep < 0 || fd < 0 || alias < 0 ||
	    sys4(SYS_EPOLL_CTL, ep, EPOLL_CTL_ADD, fd, (long)&interest)) return -1;
	if (sys1(SYS_CLOSE, fd) || sys2(SYS_EVENTFD2, 1, O_NONBLOCK) != fd) return -2;
	interest.data = 2;
	if (sys4(SYS_EPOLL_CTL, ep, EPOLL_CTL_ADD, fd, (long)&interest)) return -3;
	if (sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 1 ||
	    sys6(SYS_EPOLL_PWAIT, ep, (long)(out + 1), 1, 0, 0, 0) != 1 ||
	    out[0].data + out[1].data != 3) return -4;
	if (sys1(SYS_CLOSE, alias) || sys6(SYS_EPOLL_PWAIT, ep, (long)out, 2, 0, 0, 0) != 1 ||
	    out[0].data != 2) return -5;

	interest.events = POLLIN | EPOLLONESHOT;
	struct pollfd watch = { (int)ep, POLLIN, 0 };
	struct timespec zero = {0, 0};
	for (int i = 0; i != 2; ++i)
	{
		if (sys4(SYS_EPOLL_CTL, ep, EPOLL_CTL_MOD, fd, (long)&interest)) return -6;
		if (sys5(SYS_PPOLL, (long)&watch, 1, (long)&zero, 0, 0) != 1) return -7;
		if (sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 1 ||
		    sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 0) return -8;
		if (sys5(SYS_PPOLL, (long)&watch, 1, (long)&zero, 0, 0) != 0) return -9;
	}
	interest.events = POLLIN | EPOLLET;
	if (sys4(SYS_EPOLL_CTL, ep, EPOLL_CTL_MOD, fd, (long)&interest)) return -10;
	unsigned long long counter;
	if (sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 1 ||
	    sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 0 ||
	    sys3(SYS_READ, fd, (long)&counter, 8) != 8 ||
	    sys3(SYS_WRITE, fd, (long)&counter, 8) != 8 ||
	    sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 1) return -11;
	if (sys1(SYS_CLOSE, fd) || sys2(SYS_EVENTFD2, 2, O_NONBLOCK | EFD_SEMAPHORE) != fd ||
	    sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 0 ||
	    sys4(SYS_EPOLL_CTL, ep, EPOLL_CTL_ADD, fd, (long)&interest)) return -12;
	// Reading one of two semaphore credits only produces an output edge.
	if (sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 1 ||
	    sys3(SYS_READ, fd, (long)&counter, 8) != 8 || counter != 1 ||
	    sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 0 ||
	    sys3(SYS_WRITE, fd, (long)&counter, 8) != 8 ||
	    sys6(SYS_EPOLL_PWAIT, ep, (long)out, 1, 0, 0, 0) != 1) return -13;
	sys1(SYS_CLOSE, fd);
	sys1(SYS_CLOSE, ep);
	return 0;
}

static long select_checks(void)
{
	long fd = sys2(SYS_EVENTFD2, 1, O_NONBLOCK);
	if (fd < 0 || fd >= 64) return -1;
	const unsigned long bit = 1UL << fd;
	unsigned long read_bits[2] = {bit, 1}, write_bits[2] = {bit, 1};
	struct timespec zero = {0, 0};
	if (sys6(SYS_PSELECT6, fd+1, (long)read_bits, (long)write_bits, 0, (long)&zero, 0) != 2 ||
	    read_bits[0] != bit || write_bits[0] != bit || !read_bits[1] || !write_bits[1]) return -2;
	unsigned long long counter;
	if (sys3(SYS_READ, fd, (long)&counter, 8) != 8 ||
	    sys3(SYS_READ, fd, (long)&counter, 8) != -11) return -3;
	if (sys6(SYS_PSELECT6, fd+1, (long)read_bits, 0, 0, (long)&zero, 0) != 0 ||
	    read_bits[0] || !read_bits[1]) return -4;
	sys1(SYS_CLOSE, fd);
	read_bits[0] = bit;
	if (sys6(SYS_PSELECT6, fd+1, (long)read_bits, 0, 0, (long)&zero, 0) != -9 ||
	    sys6(SYS_PSELECT6, 1, 1, 0, 0, (long)&zero, 0) != -14 ||
	    sys6(SYS_PSELECT6, 0, 1, 0, 0, (long)&zero, 0) != 0) return -5;
	return 0;
}

static long pipe_checks(void)
{
	int pair[2], other[2];
	if (sys2(SYS_PIPE2, (long)pair, 0) || sys2(SYS_PIPE2, (long)other, 0)) return -1;
	// arm64 struct stat begins with st_dev and st_ino.
	unsigned long a[16], b[16], c[16];
	if (sys2(SYS_FSTAT, pair[0], (long)a) || sys2(SYS_FSTAT, pair[1], (long)b) ||
	    sys2(SYS_FSTAT, other[0], (long)c) || a[1] != b[1] || a[1] == c[1]) return -2;
	long copy = sys1(SYS_DUP, pair[0]);
	if (copy < 0 || sys1(SYS_CLOSE, pair[0]) ||
	    sys3(SYS_WRITE, pair[1], (long)"x", 1) != 1 || sys1(SYS_CLOSE, copy)) return -3;
	struct timespec zero = {0, 0};
	struct pollfd writer = {pair[1], POLLOUT, 0};
	if (sys5(SYS_PPOLL, (long)&writer, 1, (long)&zero, 0, 0) != 1 ||
	    writer.revents != (POLLOUT | POLLERR) ||
	    sys3(SYS_WRITE, pair[1], (long)"x", 1) != -32) return -4;
	sys1(SYS_CLOSE, pair[1]);
	sys1(SYS_CLOSE, other[0]);
	sys1(SYS_CLOSE, other[1]);
	return 0;
}

// The host injected different wall and monotonic times, 100 s and 10 s.
long timer_domain_checks(void)
{
	long timer = sys2(SYS_TIMERFD_CREATE, 1, 0);
	long wall = sys2(SYS_TIMERFD_CREATE, 0, O_NONBLOCK);
	if (timer < 0 || timer >= 64 || wall < 0) return -1;
	struct itimerspec previous, spec = {{7,0}, {50,0}};
	if (sys4(SYS_TIMERFD_SETTIME, timer, 1, (long)&spec, (long)&previous) ||
	    previous.interval.seconds || previous.value.seconds) return -2;
	if (sys4(SYS_TIMERFD_SETTIME, wall, 1, (long)&spec, 0)) return -3;
	unsigned long long count;
	if (sys3(SYS_READ, wall, (long)&count, 8) != 8 || count != 8) return -4;
	if (sys3(SYS_READ, wall, (long)&count, 8) != -11) return -5;

	spec.value.seconds = -1;
	if (sys4(SYS_TIMERFD_SETTIME, timer, 0, (long)&spec, 0) != -22) return -6;
	spec.value.seconds = 9;
	if (sys4(SYS_TIMERFD_SETTIME, timer, 1, (long)&spec, (long)&previous) ||
	    previous.interval.seconds != 7 || previous.value.seconds != 40) return -7;
	struct timespec zero = {0,0};
	struct pollfd watch = {(int)timer, POLLIN, 0};
	if (sys5(SYS_PPOLL, (long)&watch, 1, (long)&zero, 0, 0) != 1) return -8;
	spec.interval.seconds = 0;
	spec.value.seconds = 0;
	spec.value.nanoseconds = 2000000;
	if (sys4(SYS_TIMERFD_SETTIME, timer, 0, (long)&spec, 0) ||
	    sys5(SYS_PPOLL, (long)&watch, 1, (long)&zero, 0, 0) != 0) return -9;
	if (sys3(SYS_READ, timer, (long)&count, 8) != 8 || count != 1) return -10;

	if (sys4(SYS_TIMERFD_SETTIME, timer, 0, (long)&spec, 0)) return -11;
	struct timespec second = {1,0};
	unsigned long bits = 1UL << timer;
	if (sys6(SYS_PSELECT6, timer+1, (long)&bits, 0, 0, (long)&second, 0) != 1 ||
	    bits != 1UL << timer || sys3(SYS_READ, timer, (long)&count, 8) != 8 || count != 1) return -12;
	sys1(SYS_CLOSE, wall);
	sys1(SYS_CLOSE, timer);
	return 0;
}


long blocking_counter_read(long fd)
{
	unsigned long long counter = 0;
	long n = sys3(SYS_READ, fd, (long)&counter, sizeof(counter));
	return n == sizeof(counter) ? (long)counter : n;
}

// Each read of gate is released by the parent scheduler's Blocked event.
// No timers or sleeps can hide a missed notification by polling again.
long inherited_event_checks(long gate)
{
	const unsigned long mask = 1UL << 16; // Keep SIGCHLD from interrupting the HUP check.
	if (sys4(135, 0, (long)&mask, 0, sizeof(mask))) return -1;
	int pipe_fds[2];
	if (sys2(SYS_PIPE2, (long)pipe_fds, 0)) return -2;
	long counter = sys2(SYS_EVENTFD2, 0, 0);
	long epoll = sys1(SYS_EPOLL_CREATE1, 0);
	if (counter < 0 || counter >= 64 || epoll < 0) return -3;
	struct epoll_event interest = { POLLIN, 0x37 }, event;
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_ADD, counter, (long)&interest)) return -4;
	long pid = sys5(220, 17, 0, 0, 0, 0); // clone(SIGCHLD)
	if (pid < 0) return pid;
	if (!pid)
	{
		unsigned char token = 0;
		for (unsigned long step = 1; step <= 6; ++step)
		{
			if (sys3(SYS_READ, gate, (long)&token, 1) != 1 || token != step) sys1(94, 1);
			if (step == 6) break; // Exit closes the last writer without an explicit close.
			long target = (step == 1 || step == 5) ? pipe_fds[1] : counter;
			if (sys3(SYS_WRITE, target, (long)&step, sizeof(step)) != sizeof(step)) sys1(94, 2);
		}
		sys1(94, 0);
		__builtin_unreachable();
	}

	if (sys1(SYS_CLOSE, pipe_fds[1])) return -5;
	struct pollfd p = { pipe_fds[0], POLLIN, 0 };
	if (sys5(SYS_PPOLL, (long)&p, 1, 0, 0, 0) != 1 || p.revents != POLLIN ||
	    blocking_counter_read(pipe_fds[0]) != 1) return -6;
	unsigned long bits = 1UL << counter;
	if (sys6(SYS_PSELECT6, counter + 1, (long)&bits, 0, 0, 0, 0) != 1 ||
	    bits != 1UL << counter || blocking_counter_read(counter) != 2) return -7;
	if (sys6(SYS_EPOLL_PWAIT, epoll, (long)&event, 1, -1, 0, 0) != 1 ||
	    event.data != interest.data || event.events != POLLIN ||
	    blocking_counter_read(counter) != 3) return -8;
	if (blocking_counter_read(counter) != 4) return -9;
	if (blocking_counter_read(pipe_fds[0]) != 5) return -10;
	if (sys5(SYS_PPOLL, (long)&p, 1, 0, 0, 0) != 1 || p.revents != POLLHUP ||
	    blocking_counter_read(pipe_fds[0]) != 0) return -11;
	int status = 0;
	if (sys4(260, pid, (long)&status, 0, 0) != pid || status) return -12;
	return 0;
}

int event_checks(void)
{
	long check = epoll_lifetime_checks();
	if (check) return -100 + check;
	check = select_checks();
	if (check) return -200 + check;
	check = pipe_checks();
	if (check) return -300 + check;
	// ------------------------------------------------------------------
	// eventfd + poll, immediate readiness and drain.
	// ------------------------------------------------------------------
	long event = sys2(SYS_EVENTFD2, 0, 0);
	if (event < 3)
	{
		return -1;
	}
	unsigned long long one = 1;
	if (sys3(SYS_WRITE, event, (long)&one, 8) != 8)
	{
		return -2;
	}

	struct pollfd single;
	single.fd = (int)event;
	single.events = POLLIN;
	single.revents = 0;
	struct timespec zero;
	zero.seconds = 0;
	zero.nanoseconds = 0;
	if (sys5(SYS_PPOLL, (long)&single, 1, (long)&zero, 0, 0) != 1)
	{
		return -3;
	}
	if ((single.revents & POLLIN) == 0)
	{
		return -4;
	}
	unsigned long long value = 0;
	if (sys3(SYS_READ, event, (long)&value, 8) != 8 || value != 1)
	{
		return -5;
	}
	single.revents = 0;
	if (sys5(SYS_PPOLL, (long)&single, 1, (long)&zero, 0, 0) != 0)
	{
		return -6;
	}

	// ------------------------------------------------------------------
	// epoll: registration, immediate readiness, data passthrough.
	// ------------------------------------------------------------------
	long epoll = sys1(SYS_EPOLL_CREATE1, 0);
	if (epoll < 3)
	{
		return -7;
	}
	struct epoll_event interest;
	interest.events = POLLIN;
	interest.data = 0xabcdef0123456789ULL;
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_ADD, event, (long)&interest) != 0)
	{
		return -8;
	}
	if (sys3(SYS_WRITE, event, (long)&one, 8) != 8)
	{
		return -9;
	}
	struct epoll_event ready;
	ready.events = 0;
	ready.data = 0;
	if (sys6(SYS_EPOLL_PWAIT, epoll, (long)&ready, 1, 0, 0, 0) != 1)
	{
		return -10;
	}
	if ((ready.events & POLLIN) == 0 || ready.data != interest.data)
	{
		return -11;
	}
	sys3(SYS_READ, event, (long)&value, 8);

	// ------------------------------------------------------------------
	// timerfd ending a 1 s poll: the wait must wake on the 10 ms timer.
	// ------------------------------------------------------------------
	long timer = sys2(SYS_TIMERFD_CREATE, 1, 0);
	if (timer < 3)
	{
		return -12;
	}
	struct itimerspec spec;
	spec.interval.seconds = 0;
	spec.interval.nanoseconds = 0;
	spec.value.seconds = 0;
	spec.value.nanoseconds = 10000000;
	if (sys4(SYS_TIMERFD_SETTIME, timer, 0, (long)&spec, 0) != 0)
	{
		return -13;
	}
	struct pollfd timed;
	timed.fd = (int)timer;
	timed.events = POLLIN;
	timed.revents = 0;
	struct timespec second;
	second.seconds = 1;
	second.nanoseconds = 0;
	if (sys5(SYS_PPOLL, (long)&timed, 1, (long)&second, 0, 0) != 1)
	{
		return -14;
	}
	if ((timed.revents & POLLIN) == 0)
	{
		return -15;
	}
	unsigned long long expirations = 0;
	if (sys3(SYS_READ, timer, (long)&expirations, 8) != 8 || expirations != 1)
	{
		return -16;
	}

	// ------------------------------------------------------------------
	// The same timer inside an infinite epoll wait.
	// ------------------------------------------------------------------
	if (sys4(SYS_EPOLL_CTL, epoll, EPOLL_CTL_ADD, timer, (long)&interest) != 0)
	{
		return -17;
	}
	spec.value.nanoseconds = 5000000;
	if (sys4(SYS_TIMERFD_SETTIME, timer, 0, (long)&spec, 0) != 0)
	{
		return -18;
	}
	if (sys6(SYS_EPOLL_PWAIT, epoll, (long)&ready, 1, -1, 0, 0) != 1)
	{
		return -19;
	}
	sys3(SYS_READ, timer, (long)&expirations, 8);

	// ------------------------------------------------------------------
	// Self-pipe: write, then poll the read end.
	// ------------------------------------------------------------------
	int pipe_fds[2];
	pipe_fds[0] = -1;
	pipe_fds[1] = -1;
	if (sys2(SYS_PIPE2, (long)pipe_fds, 0) != 0)
	{
		return -20;
	}
	if (pipe_fds[0] < 3 || pipe_fds[1] < 3)
	{
		return -21;
	}
	struct pollfd pipe_poll;
	pipe_poll.fd = pipe_fds[0];
	pipe_poll.events = POLLIN;
	pipe_poll.revents = 0;
	if (sys5(SYS_PPOLL, (long)&pipe_poll, 1, (long)&zero, 0, 0) != 0)
	{
		return -22;
	}
	if (sys3(SYS_WRITE, pipe_fds[1], (long)"ab", 2) != 2)
	{
		return -23;
	}
	pipe_poll.revents = 0;
	if (sys5(SYS_PPOLL, (long)&pipe_poll, 1, (long)&zero, 0, 0) != 1)
	{
		return -24;
	}
	if ((pipe_poll.revents & POLLIN) == 0)
	{
		return -25;
	}
	char pipe_bytes[2];
	if (sys3(SYS_READ, pipe_fds[0], (long)pipe_bytes, 2) != 2)
	{
		return -26;
	}
	if (pipe_bytes[0] != 'a' || pipe_bytes[1] != 'b')
	{
		return -27;
	}
	struct pollfd write_poll;
	write_poll.fd = pipe_fds[1];
	write_poll.events = 0x004;
	write_poll.revents = 0;
	if (sys5(SYS_PPOLL, (long)&write_poll, 1, (long)&zero, 0, 0) != 1)
	{
		return -28;
	}

	// dup shares the writing description. Closing its original descriptor
	// must not signal EOF while the duplicate remains open.
	long writer_copy = sys1(SYS_DUP, pipe_fds[1]);
	if (writer_copy < 3 || sys1(SYS_CLOSE, pipe_fds[1]) != 0)
	{
		return -29;
	}
	pipe_poll.revents = 0;
	if (sys5(SYS_PPOLL, (long)&pipe_poll, 1, (long)&zero, 0, 0) != 0)
	{
		return -30;
	}
	if (sys3(SYS_WRITE, writer_copy, (long)"cd", 2) != 2 ||
	    sys1(SYS_CLOSE, writer_copy) != 0)
	{
		return -31;
	}
	pipe_poll.revents = 0;
	if (sys5(SYS_PPOLL, (long)&pipe_poll, 1, (long)&zero, 0, 0) != 1 ||
	    pipe_poll.revents != (POLLIN | POLLHUP))
	{
		return -32;
	}
	if (sys3(SYS_READ, pipe_fds[0], (long)pipe_bytes, 2) != 2 ||
	    pipe_bytes[0] != 'c' || pipe_bytes[1] != 'd')
	{
		return -33;
	}
	if (sys3(SYS_READ, pipe_fds[0], (long)pipe_bytes, 2) != 0)
	{
		return -34;
	}
	// HUP is reported even when it was not requested by the caller.
	pipe_poll.events = 0;
	pipe_poll.revents = 0;
	if (sys5(SYS_PPOLL, (long)&pipe_poll, 1, (long)&zero, 0, 0) != 1 ||
	    pipe_poll.revents != POLLHUP)
	{
		return -35;
	}

	sys1(SYS_CLOSE, event);
	sys1(SYS_CLOSE, timer);
	sys1(SYS_CLOSE, epoll);
	sys1(SYS_CLOSE, pipe_fds[0]);
	return 0;
}

// Any callback after the first SIGKILL would increment the counter again.
int terminate_in_phdr(void *info, unsigned long size, unsigned *visits)
{
	(void)info;
	(void)size;
	if (++*visits == 1)
	{
		long self = sys1(172, 0);
		if (self > 0)
		{
			sys2(129, self, 9);
		}
	}
	return 0;
}

// Explicit SIG_IGN and SA_NOCLDWAIT both prevent a zombie. Only the latter
// still sends the blocked SIGCHLD for a normal child exit.
long child_autoreap_checks(long ignore)
{
	const unsigned long mask = 1UL << 16;
	const unsigned long action[] = { ignore ? 1UL : 0UL, ignore ? 0UL : 2UL, 0, 0 };
	if (sys4(135, 0, (long)&mask, 0, sizeof(mask)) ||
		sys4(134, 17, (long)action, 0, sizeof(mask))) return -1;
	long pid = sys5(220, 17, 0, 0, 0, 0);
	if (pid == 0)
	{
		sys1(94, 17);
		__builtin_unreachable();
	}
	if (pid < 0) return pid;
	if (sys4(260, pid, 0, 0, 0) != -10) return -2; // -ECHILD
	const struct timespec now = { 0, 0 };
	if (sys4(137, (long)&mask, 0, (long)&now, sizeof(mask)) != (ignore ? -11 : 17)) return -3;
	return pid;
}

// Report the raw wait4 status and the corresponding SIGCHLD code and status.
long child_exit_checks(long mode, int *report)
{
	enum { SIGCHLD = 17, SIGKILL = 9, SELF_KILL = 1, PARENT_KILL = 2, EARLY_KILL = 3, EXEC_KILL = 4 };
	const unsigned long mask = 1UL << (SIGCHLD - 1);
	if (sys4(135, 0, (long)&mask, 0, sizeof(mask)) != 0) // SIG_BLOCK
	{
		return -1;
	}
	long ready = mode == PARENT_KILL ? sys2(SYS_EVENTFD2, 0, 0) : 0;
	if (ready < 0) return ready;
	long pid = sys5(220, SIGCHLD, 0, 0, 0, 0);
	if (pid == 0)
	{
		if (mode == EXEC_KILL)
		{
			const char *argv[] = { "/02_exit_group.elf", 0 };
			if (sys4(117, 0, 0, 0, 0) == 0) // PTRACE_TRACEME
				sys3(221, (long)argv[0], (long)argv, 0);
		}
		else if (mode == PARENT_KILL || mode == EARLY_KILL)
		{
			// A missed signal must produce a normal exit before sigtimedwait expires.
			const unsigned long one = 1;
			const struct timespec limit = { 0, 500000000 };
			if (mode == PARENT_KILL && sys3(SYS_WRITE, ready, (long)&one, sizeof(one)) != sizeof(one))
				sys1(94, 3);
			sys2(101, (long)&limit, 0); // nanosleep
		}
		else if (mode == SELF_KILL)
		{
			long self = sys1(172, 0); // getpid
			if (self > 0)
			{
				sys2(129, self, SIGKILL);
			}
		}
		sys1(94, mode ? 2 : 137); // A successful SIGKILL must not reach exit_group.
		__builtin_unreachable();
	}
	if (pid < 0)
	{
		return pid;
	}

	// ARM64 siginfo_t has a four-byte pad before the SIGCHLD payload.
	struct {
		int signo, error, code, pad, pid, uid, status;
		char rest[100];
	} info;
	_Static_assert(sizeof(info) == 128, "ARM64 siginfo_t size");
	const struct timespec timeout = { 2, 0 };
	if (mode == PARENT_KILL && (blocking_counter_read(ready) != 1 || sys1(SYS_CLOSE, ready))) return -3;
	if (mode == EXEC_KILL)
	{
		// Consume the exec stop before checking the final SIGCHLD.
		int stop = 0;
		if (sys4(260, pid, (long)&stop, 0, 0) != pid || stop != 0x57f) return -8;
		if (sys4(137, (long)&mask, (long)&info, (long)&timeout, sizeof(mask)) != SIGCHLD ||
			info.pid != pid || info.code != 4) return -9;
	}
	if (mode >= PARENT_KILL)
	{
		if (sys2(129, pid, 0)) return -4;
		if (sys2(129, pid, SIGKILL)) return -5;
	}
	if (sys4(137, (long)&mask, (long)&info, (long)&timeout, sizeof(mask)) != SIGCHLD ||
		info.signo != SIGCHLD || info.pid != pid)
	{
		return -2;
	}
	report[1] = info.code;
	report[2] = info.status;
	// A zombie remains visible, and a late signal cannot replace its status.
	if (sys2(129, pid, 0) || sys2(129, pid, SIGKILL)) return -10;
	long waited = sys4(260, pid, (long)report, 0, 0);
	if (waited == pid)
	{
		if (sys2(129, pid, 0) != -3 || sys2(129, pid, SIGKILL) != -3) return -6; // ESRCH
		if (sys4(260, pid, 0, 1, 0) != -10) return -7; // WNOHANG, ECHILD
	}
	return waited;
}

typedef int (*thread_fork_create_fn)(unsigned long *, const void *,
	void *(*)(void *), void *);
typedef int (*thread_fork_join_fn)(unsigned long, void **);
typedef int (*thread_fork_pid_fn)(void);
typedef unsigned long (*thread_fork_self_fn)(void);
typedef int (*thread_fork_tid_fn)(unsigned long);
typedef int *(*thread_fork_errno_fn)(void);
typedef int (*thread_fork_tls_get_fn)(void);
typedef int (*thread_fork_tls_set_fn)(int);
typedef int (*thread_fork_prctl_fn)(int, ...);
typedef int (*thread_fork_execve_fn)(const char *, char *const [], char *const []);

static long thread_comm_get_name(thread_fork_prctl_fn prctl, unsigned long long name[2])
{
	name[0] = 0;
	name[1] = 0;
	return prctl(16, (unsigned long)name, 0ul, 0ul, 0ul);
}

static long thread_comm_set_name(thread_fork_prctl_fn prctl, const char *name)
{
	return prctl(15, (unsigned long)name, 0ul, 0ul, 0ul);
}

static long thread_comm_read_file(const char *path, char *bytes, long capacity)
{
	long fd = sys4(56, -100, (long)path, 0, 0);
	if (fd < 0)
	{
		return fd;
	}
	long total = 0;
	long result = -1000;
	while (total < capacity)
	{
		long size = sys3(SYS_READ, fd, (long)(bytes + total), capacity - total);
		if (size == -4)
		{
			continue;
		}
		if (size <= 0)
		{
			result = size < 0 ? size : total;
			break;
		}
		total += size;
	}
	long closed = sys1(SYS_CLOSE, fd);
	return closed == 0 ? result : closed;
}

static int thread_comm_copy_name(unsigned long long name[2], const char *bytes, long count)
{
	name[0] = 0;
	name[1] = 0;
	if (count < 0 || count > 15)
	{
		return 0;
	}
	for (long index = 0; index < count; ++index)
	{
		((char *)name)[index] = bytes[index];
	}
	return 1;
}

static long thread_comm_line(const char *bytes, long count, const char *key, long key_size,
	long *value_size)
{
	for (long start = 0; start < count;)
	{
		long end = start;
		while (end < count && bytes[end] != '\n')
		{
			++end;
		}
		long matched = 0;
		while (matched < key_size && start + matched < end &&
		       bytes[start + matched] == key[matched])
		{
			++matched;
		}
		if (matched == key_size)
		{
			start += key_size;
			while (start < end && (bytes[start] == ' ' || bytes[start] == '\t'))
			{
				++start;
			}
			*value_size = end - start;
			return start;
		}
		start = end + 1;
	}
	return -1;
}

static long thread_comm_number(const char *bytes, long count)
{
	long value = 0;
	if (count < 1 || count > 9)
	{
		return -1;
	}
	for (long index = 0; index < count; ++index)
	{
		if (bytes[index] < '0' || bytes[index] > '9')
		{
			return -1;
		}
		value = value * 10 + bytes[index] - '0';
	}
	return value;
}

static void thread_comm_collect(struct ThreadCommView *view, int thread_self)
{
	char bytes[2048];
	view->status_name[0] = view->status_name[1] = 0;
	view->stat_name[0] = view->stat_name[1] = 0;
	view->comm_name[0] = view->comm_name[1] = 0;
	view->status_pid = view->status_tgid = view->stat_pid = -1;
	view->stat_priority = view->stat_nice = -1;
	view->status_result = thread_comm_read_file(thread_self ?
		"/proc/thread-self/status" : "/proc/self/status", bytes, sizeof(bytes));
	if (view->status_result > 0)
	{
		long size = 0;
		long start = thread_comm_line(bytes, view->status_result, "Name:", 5, &size);
		int valid = start >= 0 && thread_comm_copy_name(view->status_name, bytes + start, size);
		start = thread_comm_line(bytes, view->status_result, "Pid:", 4, &size);
		if (start >= 0)
		{
			view->status_pid = thread_comm_number(bytes + start, size);
		}
		start = thread_comm_line(bytes, view->status_result, "Tgid:", 5, &size);
		if (start >= 0)
		{
			view->status_tgid = thread_comm_number(bytes + start, size);
		}
		if (!valid || view->status_pid < 0 || view->status_tgid < 0)
		{
			view->status_result = -1000;
		}
	}
	view->stat_result = thread_comm_read_file(thread_self ?
		"/proc/thread-self/stat" : "/proc/self/stat", bytes, sizeof(bytes));
	if (view->stat_result > 0)
	{
		long pid_end = 0;
		while (pid_end < view->stat_result && bytes[pid_end] != ' ')
		{
			++pid_end;
		}
		view->stat_pid = thread_comm_number(bytes, pid_end);
		long start = pid_end + 1;
		long end = view->stat_result - 1;
		while (end > start && bytes[end] != ')')
		{
			--end;
		}
		if (view->stat_pid < 0 || start >= end || bytes[start] != '(' ||
		    !thread_comm_copy_name(view->stat_name, bytes + start + 1, end - start - 1))
		{
			view->stat_result = -1000;
		}
		// Field 2 (comm) can contain spaces. Only split after its final ')'.
		long cursor = end + 1;
		for (int field = 3; field <= 19 && cursor < view->stat_result; ++field)
		{
			while (cursor < view->stat_result && bytes[cursor] == ' ') ++cursor;
			long first = cursor;
			while (cursor < view->stat_result && bytes[cursor] != ' ') ++cursor;
			if (field == 18) view->stat_priority = thread_comm_number(bytes + first, cursor - first);
			if (field == 19) view->stat_nice = thread_comm_number(bytes + first, cursor - first);
		}
	}
	view->comm_result = thread_comm_read_file(thread_self ?
		"/proc/thread-self/comm" : "/proc/self/comm", bytes, sizeof(bytes));
	if (view->comm_result > 0)
	{
		long size = view->comm_result;
		if (bytes[size - 1] == '\n')
		{
			--size;
		}
		if (!thread_comm_copy_name(view->comm_name, bytes, size))
		{
			view->comm_result = -1000;
		}
	}
}

static __attribute__((always_inline)) inline unsigned long thread_fork_tp(void)
{
	unsigned long value;
	__asm__ volatile("mrs %0, tpidr_el0" : "=r"(value));
	return value;
}

static __attribute__((always_inline)) inline unsigned long thread_fork_sp(void)
{
	unsigned long value;
	__asm__ volatile("mov %0, sp" : "=r"(value));
	return value;
}

static long thread_fork_mask(unsigned long long *mask)
{
	return sys4(135, 0, 0, (long)mask, 8);
}

static long thread_fork_thread_count(void)
{
	long fd = sys4(56, -100, (long)"/proc/self/status", 0, 0);
	if (fd < 0)
	{
		return fd;
	}
	// Match a line incrementally, including when a read splits its name/value.
	const char *name = "Threads:";
	long matched = 0;
	long count = 0;
	int digits = 0;
	int invalid_line = 0;
	long result = -1;
	long closed;
	char bytes[512];
	for (;;)
	{
		long size = sys3(SYS_READ, fd, (long)bytes, sizeof(bytes));
		if (size == -4)
		{
			continue;
		}
		if (size <= 0)
		{
			result = size < 0 ? size : (matched == 8 && digits && !invalid_line ? count : -1);
			break;
		}
		for (long index = 0; index < size; ++index)
		{
			char byte = bytes[index];
			if (byte == '\n')
			{
				if (matched == 8 && digits && !invalid_line)
				{
					result = count;
					goto finished;
				}
				matched = 0;
				count = 0;
				digits = 0;
				invalid_line = 0;
			}
			else if (!invalid_line && matched < 8)
			{
				if (byte == name[matched])
				{
					++matched;
				}
				else
				{
					invalid_line = 1;
				}
			}
			else if (!invalid_line && byte >= '0' && byte <= '9')
			{
				// A thread count fitting nine decimal digits cannot overflow long.
				if (++digits > 9)
				{
					invalid_line = 1;
				}
				else
				{
					count = count * 10 + byte - '0';
				}
			}
			else if (!invalid_line && byte != ' ' && byte != '\t')
			{
				invalid_line = 1;
			}
		}
	}
finished:
	closed = sys1(SYS_CLOSE, fd);
	return closed == 0 ? result : closed;
}

static void *thread_fork_worker(void *argument)
{
	struct ThreadForkFixture *fixture = argument;
	thread_fork_errno_fn errno_address = (thread_fork_errno_fn)fixture->errno_fn;
	thread_fork_tls_get_fn tls_get = (thread_fork_tls_get_fn)fixture->tls_get_fn;
	thread_fork_tls_set_fn tls_set = (thread_fork_tls_set_fn)fixture->tls_set_fn;
	thread_fork_prctl_fn prctl = (thread_fork_prctl_fn)fixture->prctl_fn;
	volatile long local = 123;
	unsigned long long blocked = 0x200;
	int pipe_fds[2];
	pipe_fds[0] = -1;
	pipe_fds[1] = -1;
	long result = 0;
	fixture->worker_tid = sys1(178, 0);
	fixture->worker_priority_initial = sys2(SYS_GETPRIORITY, 0, 0);
	fixture->worker_priority_set = sys3(SYS_SETPRIORITY, 0, fixture->worker_tid, 5);
	fixture->leader_priority_set = sys3(SYS_SETPRIORITY, 0, sys1(172, 0), 3);
	fixture->worker_name_initial_result = thread_comm_get_name(prctl, fixture->worker_name_initial);
	fixture->worker_name_set_result = thread_comm_set_name(prctl, "comm-worker");
	fixture->worker_name_before_result = thread_comm_get_name(prctl, fixture->worker_name_before);
	thread_comm_collect(&fixture->worker_process_comm, 0);
	thread_comm_collect(&fixture->worker_thread_comm, 1);
	if (tls_set(29) != 0)
	{
		return (void *)-101;
	}
	*errno_address() = 73;
	if (sys4(135, 0, (long)&blocked, 0, 8) != 0)
	{
		return (void *)-102;
	}
	fixture->worker_tp = thread_fork_tp();
	fixture->worker_sp = thread_fork_sp();
	fixture->worker_local_address = (unsigned long)&local;
	if (thread_fork_mask(&fixture->worker_mask) != 0)
	{
		return (void *)-103;
	}
	fixture->bad_tid_pid = sys5(220, 0x100011, 0, 1, 0, 0);
	if (fixture->bad_tid_pid == 0)
	{
		sys1(94, 101);
		__builtin_unreachable();
	}
	// A failed CLONE_PARENT_SETTID store does not undo task creation.
	if (fixture->bad_tid_pid < 0) return (void *)-104;
	int bad_tid_status = 0;
	long reaped;
	do
	{
		reaped = sys4(260, fixture->bad_tid_pid, (long)&bad_tid_status, 0, 0);
	} while (reaped == -4);
	if (reaped != fixture->bad_tid_pid || bad_tid_status != (101 << 8)) return (void *)-104;
	if (sys2(SYS_PIPE2, (long)pipe_fds, 0) != 0)
	{
		return (void *)-105;
	}
	fixture->worker_tls_before = tls_get();
	fixture->worker_errno_before = *errno_address();
	fixture->fork_pid = ((thread_fork_pid_fn)fixture->fork_fn)();
	if (fixture->fork_pid == 0)
	{
		struct ThreadForkReport report;
		long closed = sys1(SYS_CLOSE, pipe_fds[0]);
		report.tp = thread_fork_tp();
		report.sp = thread_fork_sp();
		report.local_address = (unsigned long)&local;
		report.pid = sys1(172, 0);
		report.tid = sys1(178, 0);
		report.inherited_priority = sys2(SYS_GETPRIORITY, 0, 0);
		report.setpriority_result = sys3(SYS_SETPRIORITY, 0, 0, 7);
		report.pthread_tid = ((thread_fork_tid_fn)fixture->pthread_gettid_fn)(
			((thread_fork_self_fn)fixture->pthread_self_fn)());
		report.signal_mask = 0;
		long mask_result = thread_fork_mask(&report.signal_mask);
		report.tls_before = tls_get();
		report.errno_before = *errno_address();
		report.local_before = local;
		report.name_before_result = thread_comm_get_name(prctl, report.name_before);
		report.name_set_result = thread_comm_set_name(prctl, "comm-child");
		report.name_after_result = thread_comm_get_name(prctl, report.name_after);
		thread_comm_collect(&report.process_comm, 0);
		thread_comm_collect(&report.thread_comm, 1);
		long tls_result = tls_set(47);
		*errno_address() = 91;
		local = 456;
		report.tls_after = tls_get();
		report.errno_after = *errno_address();
		report.local_after = local;
		report.thread_count = thread_fork_thread_count();
		long written;
		do
		{
			written = sys3(SYS_WRITE, pipe_fds[1], (long)&report, sizeof(report));
		} while (written == -4);
		long writer_closed = sys1(SYS_CLOSE, pipe_fds[1]);
		long exit_status = closed != 0 || mask_result != 0 || tls_result != 0 ||
			written != sizeof(report) || writer_closed != 0 ? 102 : 0;
		unsigned long action[4] = {0};
		if (sys4(134, 12, 0, (long)action, 8) || action[0] <= 1 ||
			action[1] != 0x10000000 || action[3] != 0x200)
		{
			exit_status = 104;
		}
		if (exit_status == 0 && fixture->exec_path != 0)
		{
			// Send the actual descriptor numbers to the new image as two
			// nonzero bytes. Neither the test nor the image assumes a free fd.
			long fd = sys2(SYS_EVENTFD2, 1, O_CLOEXEC | O_NONBLOCK);
			long copy = fd >= 0 ? sys1(SYS_DUP, fd) : -1;
			exit_status = 105;
			if (fd > 0 && fd < 128 && copy > 0 && copy < 128)
			{
				char descriptors[] = { (char)fd, (char)copy, 0 };
				char *arguments[] = { (char *)fixture->exec_argv0, (char *)fixture->exec_expected_comm,
					(char *)fixture->exec_expected_exe, descriptors, 0 };
				char *environment[] = { 0 };
				((thread_fork_execve_fn)fixture->execve_fn)(
					(const char *)fixture->exec_path, arguments, environment);
				exit_status = 103;
			}
		}
		sys1(94, exit_status);
		__builtin_unreachable();
	}
	if (fixture->fork_pid < 0)
	{
		sys1(SYS_CLOSE, pipe_fds[0]);
		sys1(SYS_CLOSE, pipe_fds[1]);
		return (void *)-106;
	}
	if (sys1(SYS_CLOSE, pipe_fds[1]) != 0)
	{
		result = -107;
	}
	long total = 0;
	while (result == 0 && total < (long)sizeof(fixture->child))
	{
		long size = sys3(SYS_READ, pipe_fds[0], (long)&fixture->child + total,
			sizeof(fixture->child) - total);
		if (size == -4)
		{
			continue;
		}
		if (size <= 0)
		{
			fixture->report_bytes = size < 0 ? size : total;
			result = -108;
			break;
		}
		total += size;
		fixture->report_bytes = total;
	}
	if (sys1(SYS_CLOSE, pipe_fds[0]) != 0 && result == 0)
	{
		result = -109;
	}
	int status = 0;
	do
	{
		fixture->wait_pid = sys4(260, fixture->fork_pid, (long)&status, 0, 0);
	} while (fixture->wait_pid == -4);
	fixture->wait_status = status;
	if ((fixture->wait_pid != fixture->fork_pid || status != 0) && result == 0)
	{
		result = -110;
	}
	fixture->worker_priority_after = sys2(SYS_GETPRIORITY, 0, 0);
	fixture->worker_tls_after = tls_get();
	fixture->worker_errno_after = *errno_address();
	fixture->worker_local_after = local;
	fixture->worker_name_after_result = thread_comm_get_name(prctl, fixture->worker_name_after);
	unsigned long long mask_after = 0;
	if ((thread_fork_mask(&mask_after) != 0 || mask_after != fixture->worker_mask) && result == 0)
	{
		result = -111;
	}
	if ((fixture->worker_tls_before != 29 || fixture->worker_tls_after != 29 ||
	     fixture->worker_errno_before != 73 || fixture->worker_errno_after != 73 ||
	     local != 123) && result == 0)
	{
		result = -112;
	}
	return (void *)result;
}

long thread_fork_checks(struct ThreadForkFixture *fixture)
{
	thread_fork_errno_fn errno_address = (thread_fork_errno_fn)fixture->errno_fn;
	thread_fork_tls_get_fn tls_get = (thread_fork_tls_get_fn)fixture->tls_get_fn;
	thread_fork_tls_set_fn tls_set = (thread_fork_tls_set_fn)fixture->tls_set_fn;
	thread_fork_prctl_fn prctl = (thread_fork_prctl_fn)fixture->prctl_fn;
	fixture->main_priority_set = sys3(SYS_SETPRIORITY, 0, 0, 2);
	fixture->main_name_set_result = thread_comm_set_name(prctl, "comm-main");
	if (tls_set(13) != 0)
	{
		return -1;
	}
	*errno_address() = 41;
	fixture->main_tp = thread_fork_tp();
	fixture->main_sp = thread_fork_sp();
	if (thread_fork_mask(&fixture->main_mask) != 0)
	{
		return -2;
	}
	unsigned long thread = 0;
	fixture->create_result = ((thread_fork_create_fn)fixture->pthread_create_fn)(
		&thread, 0, thread_fork_worker, fixture);
	if (fixture->create_result != 0)
	{
		return -3;
	}
	void *worker_result = 0;
	fixture->join_result = ((thread_fork_join_fn)fixture->pthread_join_fn)(thread, &worker_result);
	fixture->worker_result = (long)worker_result;
	fixture->retired_priority = sys2(SYS_GETPRIORITY, 0, fixture->worker_tid);
	fixture->main_tls_after = tls_get();
	fixture->main_errno_after = *errno_address();
	fixture->main_name_after_result = thread_comm_get_name(prctl, fixture->main_name_after);
	thread_comm_collect(&fixture->main_process_comm, 0);
	thread_comm_collect(&fixture->main_thread_comm, 1);
	if (thread_fork_mask(&fixture->main_mask_after) != 0)
	{
		return -4;
	}
	if (fixture->join_result != 0)
	{
		return -5;
	}
	if (fixture->worker_result != 0)
	{
		return fixture->worker_result;
	}
	if (fixture->main_tls_after != 13 || fixture->main_errno_after != 41 ||
	    fixture->main_mask_after != fixture->main_mask)
	{
		return -6;
	}
	return 0;
}

typedef void (*tls_dtor_fn)(void *);
typedef int (*tls_register_fn)(tls_dtor_fn, void *, void *);
struct tls_fork_probe
{
	unsigned record;
	unsigned after_inner;
	thread_fork_create_fn create;
	thread_fork_join_fn join;
	thread_fork_pid_fn fork;
	void *(*symbol)(void *, const char *);
	int (*close)(void *);
	tls_register_fn install;
	void *handle;
	void *dso;
	tls_dtor_fn first;
};

// Preserve the actual DSO handle and callback chosen by libtls.so so both
// workers can register against the same module through bionic.
static int remember_tls_dtor(tls_dtor_fn fn, void *argument, void *dso)
{
	struct tls_fork_probe *probe = argument; // record is the first member.
	if (!probe->first)
	{
		probe->first = fn;
		probe->dso = dso;
	}
	return probe->install(fn, argument, dso);
}

static long run_tls_worker(struct tls_fork_probe *probe, void *(*entry)(void *))
{
	unsigned long thread;
	if (probe->create(&thread, 0, entry, probe)) return -1;
	void *result;
	if (probe->join(thread, &result)) return -2;
	return (long)result;
}

static void *fork_with_dtors(void *argument)
{
	struct tls_fork_probe *probe = argument;
	volatile int *slot = probe->symbol(probe->handle, "g_tls");
	if (!slot || *slot != 7) return (void *)-3;
	*slot = 5;
	if (probe->install(probe->first, &probe->record, probe->dso)) return (void *)-4;
	if (probe->close(probe->handle) || probe->record) return (void *)-5;

	const int pid = probe->fork();
	if (pid == 0)
	{
		// No linker calls, allocation or pthread teardown in the child.
		// Report the inherited worker's private TLS via the raw exit status.
		int inherited = *slot;
		*slot = 47;
		sys1(94, inherited == 5 && !probe->record ? *slot : 101);
		__builtin_unreachable();
	}
	if (pid < 0) return (void *)-6;
	int status = 0;
	long waited = sys4(260, pid, (long)&status, 0, 0);
	if (waited == -4) waited = sys4(260, pid, (long)&status, 0, 0);
	if (waited != pid || status != (47 << 8)) return (void *)-7;
	if (*slot != 5 || probe->record) return (void *)-8;
	return 0;
}

static void *hold_tls_while_forking(void *argument)
{
	struct tls_fork_probe *probe = argument;
	int (*install_pair)(tls_register_fn, unsigned *) =
		(int (*)(tls_register_fn, unsigned *))probe->symbol(probe->handle, "tls_register_dtors");
	if (!install_pair || install_pair(remember_tls_dtor, &probe->record)) return (void *)-9;
	if (!probe->first || !probe->dso) return (void *)-10;
	long result = run_tls_worker(probe, fork_with_dtors);
	probe->after_inner = probe->record;
	return (void *)result;
}

long tls_fork_checks(thread_fork_create_fn create, thread_fork_join_fn join, thread_fork_pid_fn fork_fn,
	void *(*open)(const char *, int), void *(*symbol)(void *, const char *), int (*close)(void *),
	tls_register_fn install)
{
	struct tls_fork_probe probe = {
		0, 0, create, join, fork_fn, symbol, close, install, open("libtls.so", 2 /* RTLD_NOW */), 0, 0
	};
	if (!probe.handle) return -11;
	long result = run_tls_worker(&probe, hold_tls_while_forking);
	if (result) return result;
	return ((long)probe.after_inner << 32) | probe.record;
}
