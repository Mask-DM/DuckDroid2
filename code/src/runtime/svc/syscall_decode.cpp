// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/svc/syscall_decode.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

#include "runtime/memory/address_space.hpp"
#include "runtime/svc/flag_tables.hpp"
#include "runtime/vfs/event_file.hpp"
#include "runtime/vfs/file.hpp"
#include "runtime/vfs/virtual_file_system.hpp"

namespace duckemu::runtime::svc
{
namespace
{

// A path is cut after this many bytes; the cut is marked in the output.
constexpr size_t kMaxStringBytes = 256;
// How much of a buffer a read/write preview shows.
constexpr size_t kMaxDataBytes = 64;
// The most negative value the kernel returns as an errno.
constexpr int64_t kErrnoFloor = -4095;

struct NamedValue
{
	const char *name;
	uint64_t value;
};

#define DUCKEMU_NAME_VALUE(name, value) { #name, value },

constexpr NamedValue kSignals[] = { DUCKEMU_SIGNAL_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kSigmaskHow[] = { DUCKEMU_SIGMASK_HOW_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kOpenFlags[] = { DUCKEMU_OPEN_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kAtFlags[] = { DUCKEMU_AT_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kAccess[] = { DUCKEMU_ACCESS_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kFcntlCmds[] = { DUCKEMU_FCNTL_CMD_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kCloneFlags[] = { DUCKEMU_CLONE_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kMmapProt[] = { DUCKEMU_MMAP_PROT_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kMmapFlags[] = { DUCKEMU_MMAP_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kMadvise[] = { DUCKEMU_MADVISE_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kPtrace[] = { DUCKEMU_PTRACE_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kPrctl[] = { DUCKEMU_PRCTL_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kPrctlVmaOps[] = { DUCKEMU_PRCTL_VMA_OP_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kClockids[] = { DUCKEMU_CLOCKID_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kSeekWhence[] = { DUCKEMU_SEEK_WHENCE_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kFutexOps[] = { DUCKEMU_FUTEX_OP_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kFutexOpFlags[] = { DUCKEMU_FUTEX_OP_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kEpollOps[] = { DUCKEMU_EPOLL_OP_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kRenameFlags[] = { DUCKEMU_RENAME_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kGetrandomFlags[] = { DUCKEMU_GETRANDOM_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kTimerFlags[] = { DUCKEMU_TIMER_FLAG_TABLE(DUCKEMU_NAME_VALUE) };
constexpr NamedValue kErrnos[] = { DUCKEMU_ERRNO_TABLE(DUCKEMU_NAME_VALUE) };

std::string hex(uint64_t value)
{
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
	return buffer;
}

void join(std::string &out, std::string_view piece)
{
	if (!out.empty())
	{
		out += '|';
	}
	out += piece;
}

// What one value is made of, in the order it is written: a name for bits
// the table knows, and the bits that no entry names, which stay visible
// in hex.
class Pieces
{
    public:
        void add(std::string name)
        {
            names_.push_back(std::move(name));
        }
        void unnamed(uint64_t bits)
        {
            unnamed_ |= bits;
            add(hex(bits));
        }
        // The names joined with '|', or "0" when the value made nothing.
        [[nodiscard]] std::string text() const
        {
            if (names_.empty())
            {
                return "0";
            }
            std::string out;
            for (const std::string &name : names_)
            {
                join(out, name);
            }
            return out;
        }
        [[nodiscard]] FlagParts parts() const
        {
            return FlagParts{ text(), names_, unnamed_ };
        }

    private:
        std::vector<std::string> names_;
        uint64_t unnamed_ = 0;
};

// Names every bit the table knows; what is left goes to the unnamed bits.
template <size_t N>
void describeBits(Pieces &out, uint64_t value, const NamedValue (&table)[N], uint64_t skip = 0)
{
	uint64_t rest = value & ~skip;
	for (const NamedValue &entry : table)
	{
		if (entry.value != 0 && (rest & entry.value) == entry.value)
		{
			out.add(entry.name);
			rest &= ~entry.value;
		}
	}
	if (rest != 0)
	{
		out.unnamed(rest);
	}
}

// A value that is one of a list, not a bit set.
template <size_t N>
void describeEnum(Pieces &out, uint64_t value, const NamedValue (&table)[N])
{
	for (const NamedValue &entry : table)
	{
		if (entry.value == value)
		{
			out.add(entry.name);
			return;
		}
	}
	out.unnamed(value);
}

template <size_t N>
std::string describeBits(uint64_t value, const NamedValue (&table)[N], uint64_t skip = 0)
{
	Pieces out;
	describeBits(out, value, table, skip);
	return out.text();
}

template <size_t N>
std::string describeEnum(uint64_t value, const NamedValue (&table)[N])
{
	Pieces out;
	describeEnum(out, value, table);
	return out.text();
}

std::string signalName(uint64_t signal);

// The access mode comes first. O_RDONLY is 0 and has no table entry, so
// it is written for an access mode of 0.
void openFlags(Pieces &out, uint64_t value)
{
	switch (value & 03)
	{
	case 0:
		out.add("O_RDONLY");
		break;
	case 1:
		out.add("O_WRONLY");
		break;
	case 2:
		out.add("O_RDWR");
		break;
	default:
		out.add("O_ACCMODE(3)");
		break;
	}
	describeBits(out, value, kOpenFlags, 03);
}

std::string openFlags(uint64_t value)
{
	Pieces out;
	openFlags(out, value);
	return out.text();
}

// MAP_TYPE is the low nibble: SHARED, PRIVATE, or SHARED_VALIDATE (both).
void mmapFlags(Pieces &out, uint64_t value)
{
	switch (value & 0x0f)
	{
	case 0x01:
		out.add("MAP_SHARED");
		break;
	case 0x02:
		out.add("MAP_PRIVATE");
		break;
	case 0x03:
		out.add("MAP_SHARED_VALIDATE");
		break;
	default:
		out.add("MAP_TYPE(" + hex(value & 0x0f) + ")");
		break;
	}
	describeBits(out, value, kMmapFlags, 0x0f);
}

std::string mmapFlags(uint64_t value)
{
	Pieces out;
	mmapFlags(out, value);
	return out.text();
}

// The low byte is the exit signal, named last as strace does.
void cloneFlags(Pieces &out, uint64_t value)
{
	describeBits(out, value, kCloneFlags, 0xff);
	if ((value & 0xff) != 0)
	{
		out.add(signalName(value & 0xff));
	}
}

std::string cloneFlags(uint64_t value)
{
	Pieces out;
	cloneFlags(out, value);
	return out.text();
}

void accessMode(Pieces &out, uint64_t value)
{
	if ((value & 7) == 0)
	{
		out.add("F_OK");
		return;
	}
	describeBits(out, value, kAccess);
}

std::string accessMode(uint64_t value)
{
	Pieces out;
	accessMode(out, value);
	return out.text();
}

// One operation in the low bits, plus the PRIVATE and CLOCK_REALTIME
// modifiers.
void futexOperation(Pieces &out, uint64_t value)
{
	constexpr uint64_t kModifiers = 128 | 256;
	describeEnum(out, value & ~kModifiers, kFutexOps);
	// Only the modifiers go through the bit table: the operation itself is
	// not an unrecognized bit.
	describeBits(out, value, kFutexOpFlags, ~kModifiers);
}

std::string futexOperation(uint64_t value)
{
	Pieces out;
	futexOperation(out, value);
	return out.text();
}

// Up to `limit` bytes at `address`, stopping where guest memory ends. Empty
// when the first byte is not mapped.
std::string readGuest(const RuntimeMemory &memory, uint64_t address, size_t limit)
{
	std::string out(limit, '\0');
	size_t got = 0;
	while (got < limit)
	{
		// Page-sized steps, so the read stops exactly at an unmapped page.
		const size_t step = std::min<size_t>({ limit - got, 0x1000 - ((address + got) & 0xfff) });
		if (!memory.read(GuestVA{ address + got }, out.data() + got, step).ok())
		{
			break;
		}
		got += step;
	}
	out.resize(got);
	return out;
}

// Bytes shown in single quotes. Everything outside 0x20..0x7e becomes an
// escape, so the text holds no double quote, tab or newline: it stays one
// svc.log field whatever the guest passed.
std::string quoteBytes(std::string_view raw)
{
	std::string out;
	out.reserve(raw.size() + 2);
	out += '\'';
	for (const char ch : raw)
	{
		const unsigned char byte = static_cast<unsigned char>(ch);
		switch (byte)
		{
		case '\'':
			out += "\\'";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (byte < 0x20 || byte >= 0x7f)
			{
				char escape[8];
				std::snprintf(escape, sizeof(escape), "\\x%02x", byte);
				out += escape;
			}
			else
			{
				out += ch;
			}
		}
	}
	out += '\'';
	return out;
}

// The NUL-terminated string at `address`: from that address to the NUL,
// never the bytes in front of it.
std::string guestString(const RuntimeMemory &memory, uint64_t address)
{
	if (address == 0)
	{
		return "NULL";
	}
	const std::string bytes = readGuest(memory, address, kMaxStringBytes);
	if (bytes.empty())
	{
		return "<unreadable>";
	}
	const size_t end = bytes.find('\0');
	if (end == std::string::npos)
	{
		return quoteBytes(bytes) + "...";
	}
	return quoteBytes(std::string_view(bytes).substr(0, end));
}

// Argument diagnostics stay bounded even for a malformed, unterminated vector.
// Raw pointers remain in the trace; ellipsis marks entries not inspected here.
std::string guestStringVector(const RuntimeMemory &memory, uint64_t address)
{
	if (address == 0)
	{
		return "NULL";
	}
	std::string result = "[";
	constexpr uint64_t kMaxEntries = 8;
	for (uint64_t index = 0; index < kMaxEntries; ++index)
	{
		uint64_t pointer = 0;
		const uint64_t offset = index * sizeof(pointer);
		if (address > ~uint64_t{0} - offset ||
			!memory.read(GuestVA{address + offset}, &pointer, sizeof(pointer)).ok())
		{
			if (index != 0) { result += ", "; }
			return result + "<unreadable>]";
		}
		if (pointer == 0)
		{
			return result + "]";
		}
		if (index != 0) { result += ", "; }
		result += guestString(memory, pointer);
	}
	return result + ", ...]";
}

// struct timespec { tv_sec, tv_nsec } read from guest memory.
std::string guestTimespec(const RuntimeMemory &memory, uint64_t address)
{
	if (address == 0)
	{
		return "NULL";
	}
	int64_t fields[2] = {};
	if (!memory.read(GuestVA{ address }, fields, sizeof(fields)).ok())
	{
		return "<unreadable>";
	}
	return "{" + std::to_string(fields[0]) + "s+" + std::to_string(fields[1]) + "ns}";
}

// ARM64 kernel sigaction: four 64-bit fields. These are memory snapshots
// after the handler, so an alias may contain the old action and a degraded
// implementation may leave output bytes unchanged. Do not call this installed.
std::string guestSignalAction(const RuntimeMemory &memory, uint64_t address)
{
	uint64_t fields[4] = {};
	if (!memory.read(GuestVA{ address }, fields, sizeof(fields)).ok())
	{
		return "<unreadable>";
	}
	return "{handler=" + hex(fields[0]) + ", flags=" + hex(fields[1]) +
		", restorer=" + hex(fields[2]) + ", mask=" + hex(fields[3]) + "}";
}

// A file mode in octal with a leading 0, the way the kernel headers write
// them; zero stays "0".
std::string modeOctal(uint64_t mode)
{
	if ((mode & 07777) == 0)
	{
		return "0";
	}
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), "0%llo", static_cast<unsigned long long>(mode & 07777));
	return buffer;
}

// The name of a signal number. The real-time signals (32 and up) have no
// names of their own: the number is printed and said to be one.
std::string signalName(uint64_t signal)
{
	if (signal == 0)
	{
		return "0";
	}
	const uint32_t number = static_cast<uint32_t>(signal);
	for (const NamedValue &entry : kSignals)
	{
		if (entry.value == number)
		{
			return entry.name;
		}
	}
	if (number >= 32 && number <= 64)
	{
		return std::to_string(number) + " (real-time signal)";
	}
	return hex(signal);
}

// One call being rendered. Arguments go through the setters, which keep the
// separators; finish() appends "= result".
class Call
{
    public:
	Call(uint64_t result, const RuntimeMemory &memory, const vfs::VirtualFileSystem *vfs)
		: memory_(memory), vfs_(vfs), result_(result)
	{
	}

	// An `int` argument. The kernel reads the low 32 bits of the register, so
	// that is the number whether or not the guest sign-extended it: AT_FDCWD
	// arrives as 0xffffff9c, a closed fd as 0xffffffff.
	void number(const char *name, uint64_t value)
	{
		add(name, std::to_string(static_cast<int32_t>(value)));
	}

	// A 64-bit signed argument: offsets and lengths.
	void wide(const char *name, uint64_t value)
	{
		add(name, std::to_string(static_cast<int64_t>(value)));
	}

	void size(const char *name, uint64_t value)
	{
		add(name, std::to_string(value));
	}

	void pointer(const char *name, uint64_t value)
	{
		add(name, hex(value));
	}

	void text(const char *name, std::string_view value)
	{
		add(name, value);
	}

	void string(const char *name, uint64_t address)
	{
		add(name, guestString(memory_, address));
	}

	void stringVector(const char *name, uint64_t address)
	{
		add(name, guestStringVector(memory_, address));
	}

	void signalActionMemory(const char *name, uint64_t address, bool output = false)
	{
		if (address != 0 && (!output || result_ == 0))
		{
			add(name, guestSignalAction(memory_, address));
		}
	}

	void timespec(const char *name, uint64_t address)
	{
		add(name, guestTimespec(memory_, address));
	}

	// A descriptor, with the path it had at this moment: descriptor numbers
	// are reused, and which file fd 3 was is what a later reader of the log
	// cannot reconstruct.
	const vfs::File *fd(const char *name, uint64_t value)
	{
		std::string shown = std::to_string(static_cast<int32_t>(value));
		const auto *file = vfs_ ? vfs_->find(static_cast<uint32_t>(value)) : nullptr;
		if (file) shown += quoteBytes(file->path());
		add(name, shown);
		return file;
	}

	void dirfd(const char *name, uint64_t value)
	{
		if (static_cast<int32_t>(value) == -100)
		{
			add(name, "AT_FDCWD");
		}
		else
		{
			fd(name, static_cast<uint32_t>(value));
		}
	}

	// The NUL-terminated string a successful call wrote to `address`.
	void stringRead(const char *name, uint64_t address)
	{
		if (static_cast<int64_t>(result_) > 0)
		{
			add(name, guestString(memory_, address));
		}
	}

	void hexRead(const char *name, uint64_t address)
	{
		if (static_cast<int64_t>(result_) <= 0)
		{
			return;
		}
		uint32_t value = 0;
		if (memory_.read(GuestVA{ address }, &value, sizeof(value)).ok())
		{
			add(name, hex(value));
		}
	}

	// The two descriptors a successful pipe2 wrote.
	void pipeEnds(uint64_t address)
	{
		if (static_cast<int64_t>(result_) != 0)
		{
			return;
		}
		uint32_t ends[2] = {};
		if (!memory_.read(GuestVA{ address }, ends, sizeof(ends)).ok())
		{
			return;
		}
		add("fds", "[" + std::to_string(ends[0]) + ", " + std::to_string(ends[1]) + "]");
	}

	// What the call read into `address`, bounded by the result.
	void dataRead(uint64_t address)
	{
		const int64_t length = static_cast<int64_t>(result_);
		if (length > 0)
		{
			preview(address, static_cast<uint64_t>(length));
		}
	}

	void dataWritten(const vfs::File *file, uint64_t address, uint64_t count)
	{
		// Only the opt-in Android log listener receives the payload. Check the
		// open description, since a failed write may not have produced an event.
		if (file && file->kind() == vfs::FileKind::UnixSocket &&
			static_cast<const vfs::UnixSocketFile *>(file)->isLogWriter())
		{
			return;
		}
		preview(address, count);
	}

	std::string finish()
	{
		text_ += " = ";
		const int64_t signed_result = static_cast<int64_t>(result_);
		if (signed_result < 0 && signed_result >= kErrnoFloor)
		{
			const uint64_t code = static_cast<uint64_t>(-signed_result);
			const std::string name = errnoName(code);
			text_ += name.empty() ? "-" + hex(code) : "-" + name;
		}
		else
		{
			text_ += hex(result_);
		}
		return text_;
	}

    private:
	void preview(uint64_t address, uint64_t count)
	{
		const size_t shown = static_cast<size_t>(std::min<uint64_t>(count, kMaxDataBytes));
		const std::string bytes = readGuest(memory_, address, shown);
		std::string body = quoteBytes(bytes);
		if (count > bytes.size())
		{
			body += "...";
		}
		add("data", body);
	}

	void add(const char *name, std::string_view value)
	{
		if (!text_.empty())
		{
			text_ += ", ";
		}
		text_ += name;
		text_ += '=';
		text_ += value;
	}

	const RuntimeMemory &memory_;
	const vfs::VirtualFileSystem *vfs_;
	uint64_t result_;
	std::string text_;
};

// The argument lists mirror include/uapi/asm-generic/unistd.h. Every pointer
// is printed; a pointer that names a string or a buffer is also read.
void decode(const std::string &name, const uint64_t a[6], Call &call)
{
	if (name == "openat")
	{
		call.dirfd("dirfd", a[0]);
		call.string("path", a[1]);
		call.text("flags", openFlags(a[2]));
		call.text("mode", modeOctal(a[3]));
	}
	else if (name == "faccessat" || name == "faccessat2")
	{
		call.dirfd("dirfd", a[0]);
		call.string("path", a[1]);
		call.text("mode", accessMode(a[2]));
		if (name == "faccessat2")
		{
			call.text("flags", describeBits(a[3], kAtFlags));
		}
	}
	else if (name == "readlinkat")
	{
		call.dirfd("dirfd", a[0]);
		call.string("path", a[1]);
		call.pointer("buf", a[2]);
		call.size("bufsiz", a[3]);
		// The link text is not NUL-terminated: the result is its length.
		call.dataRead(a[2]);
	}
	else if (name == "newfstatat")
	{
		call.dirfd("dirfd", a[0]);
		call.string("path", a[1]);
		call.pointer("statbuf", a[2]);
		call.text("flags", describeBits(a[3], kAtFlags));
	}
	else if (name == "statfs")
	{
		call.string("path", a[0]);
		call.pointer("buf", a[1]);
	}
	else if (name == "mkdirat" || name == "fchmodat")
	{
		call.dirfd("dirfd", a[0]);
		call.string("path", a[1]);
		call.text("mode", modeOctal(a[2]));
	}
	else if (name == "unlinkat")
	{
		call.dirfd("dirfd", a[0]);
		call.string("path", a[1]);
		call.text("flags", describeBits(a[2], kAtFlags));
	}
	else if (name == "renameat" || name == "renameat2")
	{
		call.dirfd("olddirfd", a[0]);
		call.string("oldpath", a[1]);
		call.dirfd("newdirfd", a[2]);
		call.string("newpath", a[3]);
		if (name == "renameat2")
		{
			call.text("flags", describeBits(a[4], kRenameFlags));
		}
	}
	else if (name == "getcwd")
	{
		call.pointer("buf", a[0]);
		call.size("size", a[1]);
		call.stringRead("cwd", a[0]);
	}
	else if (name == "close" || name == "fsync" || name == "fdatasync")
	{
		call.fd("fd", a[0]);
	}
	else if (name == "fstat" || name == "fstatfs")
	{
		call.fd("fd", a[0]);
		call.pointer("buf", a[1]);
	}
	else if (name == "ftruncate")
	{
		call.fd("fd", a[0]);
		call.wide("length", a[1]);
	}
	else if (name == "dup")
	{
		call.fd("oldfd", a[0]);
	}
	else if (name == "dup2" || name == "dup3")
	{
		call.fd("oldfd", a[0]);
		call.number("newfd", a[1]);
		if (name == "dup3")
		{
			call.text("flags", describeBits(a[2], kOpenFlags));
		}
	}
	else if (name == "lseek")
	{
		call.fd("fd", a[0]);
		call.wide("offset", a[1]);
		call.text("whence", describeEnum(static_cast<uint32_t>(a[2]), kSeekWhence));
	}
	else if (name == "read" || name == "pread64")
	{
		call.fd("fd", a[0]);
		call.pointer("buf", a[1]);
		call.size("count", a[2]);
		if (name == "pread64")
		{
			call.wide("offset", a[3]);
		}
		call.dataRead(a[1]);
	}
	else if (name == "write" || name == "pwrite64")
	{
		const auto *file = call.fd("fd", a[0]);
		call.pointer("buf", a[1]);
		call.size("count", a[2]);
		if (name == "pwrite64")
		{
			call.wide("offset", a[3]);
		}
		call.dataWritten(file, a[1], a[2]);
	}
	else if (name == "getdents64")
	{
		call.fd("fd", a[0]);
		call.pointer("dirp", a[1]);
		call.size("count", a[2]);
	}
	else if (name == "ioctl")
	{
		call.fd("fd", a[0]);
		call.text("cmd", hex(a[1]));
		call.pointer("arg", a[2]);
	}
	else if (name == "getsockopt")
	{
		call.fd("fd", a[0]);
		call.number("level", a[1]);
		call.number("optname", a[2]);
		call.pointer("optval", a[3]);
		call.pointer("optlen", a[4]);
	}
	else if (name == "flock")
	{
		static constexpr NamedValue operations[] = {
			{ "LOCK_SH", vfs::kLockShared }, { "LOCK_EX", vfs::kLockExclusive },
			{ "LOCK_UN", vfs::kLockUnlock }, { "LOCK_NB", vfs::kLockNonblock }
		};
		call.fd("fd", a[0]);
		call.text("operation", describeBits(static_cast<uint32_t>(a[1]), operations));
	}
	else if (name == "fcntl")
	{
		const uint32_t cmd = static_cast<uint32_t>(a[1]);
		call.fd("fd", a[0]);
		call.text("cmd", describeEnum(cmd, kFcntlCmds));
		// F_SETFL takes open flags; F_SETFD takes FD_CLOEXEC (1) or 0.
		if (cmd == 4)
		{
			call.text("arg", openFlags(a[2]));
		}
		else if (cmd == 2)
		{
			call.text("arg", a[2] == 1 ? "FD_CLOEXEC" : hex(a[2]));
		}
		else
		{
			call.pointer("arg", a[2]);
		}
	}
	else if (name == "pipe2")
	{
		call.pointer("pipefd", a[0]);
		call.text("flags", describeBits(a[1], kOpenFlags));
		call.pipeEnds(a[0]);
	}
	else if (name == "mmap")
	{
		call.pointer("addr", a[0]);
		call.size("length", a[1]);
		call.text("prot", describeBits(a[2], kMmapProt));
		call.text("flags", mmapFlags(a[3]));
		// MAP_ANONYMOUS passes -1 here, as 0xffffffff.
		if (static_cast<int32_t>(a[4]) < 0)
		{
			call.number("fd", a[4]);
		}
		else
		{
			call.fd("fd", a[4]);
		}
		call.wide("offset", a[5]);
	}
	else if (name == "munmap")
	{
		call.pointer("addr", a[0]);
		call.size("length", a[1]);
	}
	else if (name == "mremap")
	{
		call.pointer("addr", a[0]);
		call.size("old_size", a[1]);
		call.size("new_size", a[2]);
		call.wide("flags", a[3]);
	}
	else if (name == "mprotect")
	{
		call.pointer("addr", a[0]);
		call.size("length", a[1]);
		call.text("prot", describeBits(a[2], kMmapProt));
	}
	else if (name == "brk")
	{
		call.pointer("addr", a[0]);
	}
	else if (name == "mincore")
	{
		call.pointer("addr", a[0]);
		call.size("length", a[1]);
		call.pointer("vec", a[2]);
	}
	else if (name == "madvise")
	{
		call.pointer("addr", a[0]);
		call.size("length", a[1]);
		call.text("advice", describeEnum(static_cast<uint32_t>(a[2]), kMadvise));
	}
	else if (name == "execve")
	{
		call.string("path", a[0]);
		call.stringVector("argv", a[1]);
	}
	else if (name == "wait4")
	{
		call.number("pid", a[0]);
		call.pointer("status", a[1]);
		call.hexRead("status_value", a[1]);
		call.text("options", hex(a[2]));
		call.pointer("rusage", a[3]);
	}
	else if (name == "clone")
	{
		call.text("flags", cloneFlags(a[0]));
		call.pointer("newsp", a[1]);
		call.pointer("parent_tid", a[2]);
		// CONFIG_CLONE_BACKWARDS: tls precedes child_tid on arm64.
		call.pointer("tls", a[3]);
		call.pointer("child_tid", a[4]);
	}
	else if (name == "exit" || name == "exit_group")
	{
		call.number("status", a[0]);
	}
	else if (name == "set_tid_address")
	{
		call.pointer("tidptr", a[0]);
	}
	else if (name == "kill")
	{
		call.number("pid", a[0]);
		call.text("sig", signalName(a[1]));
	}
	else if (name == "tkill")
	{
		call.number("tid", a[0]);
		call.text("sig", signalName(a[1]));
	}
	else if (name == "tgkill")
	{
		call.number("tgid", a[0]);
		call.number("tid", a[1]);
		call.text("sig", signalName(a[2]));
	}
	else if (name == "rt_sigaction")
	{
		call.text("sig", signalName(a[0]));
		call.pointer("act", a[1]);
		call.pointer("oldact", a[2]);
		call.size("sigsetsize", a[3]);
		if (a[3] == sizeof(uint64_t))
		{
			call.signalActionMemory("act_memory", a[1]);
			call.signalActionMemory("oldact_memory", a[2], true);
		}
	}
	else if (name == "rt_sigprocmask")
	{
		call.text("how", describeEnum(static_cast<uint32_t>(a[0]), kSigmaskHow));
		call.pointer("set", a[1]);
		call.pointer("oldset", a[2]);
		call.size("sigsetsize", a[3]);
	}
	else if (name == "sigaltstack")
	{
		call.pointer("ss", a[0]);
		call.pointer("old_ss", a[1]);
	}
	else if (name == "prctl")
	{
		const uint32_t option = static_cast<uint32_t>(a[0]);
		call.text("option", describeEnum(option, kPrctl));
		// PR_SET_NAME takes the name. PR_SET_VMA takes an operation and, for
		// PR_SET_VMA_ANON_NAME (0), an address range and the name.
		if (option == 15)
		{
			call.string("name", a[1]);
		}
		else if (option == 0x53564d41)
		{
			const uint64_t operation = a[1];
			call.text("operation", describeEnum(operation, kPrctlVmaOps));
			call.pointer("addr", a[2]);
			call.size("len", a[3]);
			if (operation == 0)
			{
				call.string("name", a[4]);
			}
		}
		else
		{
			call.pointer("arg2", a[1]);
			call.pointer("arg3", a[2]);
			call.pointer("arg4", a[3]);
			call.pointer("arg5", a[4]);
		}
	}
	else if (name == "ptrace")
	{
		call.text("request", describeEnum(a[0], kPtrace));
		call.number("pid", a[1]);
		call.pointer("addr", a[2]);
		call.pointer("data", a[3]);
	}
	else if (name == "futex")
	{
		call.pointer("uaddr", a[0]);
		call.text("op", futexOperation(static_cast<uint32_t>(a[1])));
		call.number("val", a[2]);
		const uint64_t operation = a[1] & ~uint64_t{ 128 | 256 };
		if (operation == 3 || operation == 4)
		{
			call.number("requeue_count", a[3]);
		}
		else
		{
			call.pointer("timeout", a[3]);
		}
		call.pointer("uaddr2", a[4]);
		call.pointer("val3", a[5]);
	}
	else if (name == "clock_gettime" || name == "clock_getres")
	{
		call.text("clockid", describeEnum(static_cast<uint32_t>(a[0]), kClockids));
		call.pointer("tp", a[1]);
	}
	else if (name == "gettimeofday")
	{
		call.pointer("tv", a[0]);
		call.pointer("tz", a[1]);
	}
	else if (name == "nanosleep")
	{
		call.timespec("req", a[0]);
		call.pointer("rem", a[1]);
	}
	else if (name == "clock_nanosleep")
	{
		call.text("clockid", describeEnum(static_cast<uint32_t>(a[0]), kClockids));
		call.text("flags", describeBits(a[1], kTimerFlags));
		call.timespec("req", a[2]);
		call.pointer("rem", a[3]);
	}
	else if (name == "getrandom")
	{
		call.pointer("buf", a[0]);
		call.size("buflen", a[1]);
		call.text("flags", describeBits(a[2], kGetrandomFlags));
		call.dataRead(a[0]);
	}
	else if (name == "epoll_create1")
	{
		call.text("flags", describeBits(a[0], kOpenFlags));
	}
	else if (name == "epoll_ctl")
	{
		call.fd("epfd", a[0]);
		call.text("op", describeEnum(static_cast<uint32_t>(a[1]), kEpollOps));
		call.fd("fd", a[2]);
		call.pointer("event", a[3]);
	}
	else if (name == "epoll_pwait")
	{
		call.fd("epfd", a[0]);
		call.pointer("events", a[1]);
		call.size("maxevents", a[2]);
		call.number("timeout", a[3]);
		call.pointer("sigmask", a[4]);
	}
	else if (name == "pselect6")
	{
		call.number("nfds", a[0]);
		call.pointer("readfds", a[1]);
		call.pointer("writefds", a[2]);
		call.pointer("exceptfds", a[3]);
		call.timespec("timeout", a[4]);
		call.pointer("sigmask", a[5]);
	}
	else if (name == "ppoll")
	{
		call.pointer("fds", a[0]);
		call.number("nfds", a[1]);
		call.timespec("tmo", a[2]);
		call.pointer("sigmask", a[3]);
		call.size("sigsetsize", a[4]);
	}
	else if (name == "eventfd2" || name == "timerfd_create")
	{
		if (name == "eventfd2")
		{
			call.size("initval", a[0]);
		}
		else
		{
			call.text("clockid", describeEnum(static_cast<uint32_t>(a[0]), kClockids));
		}
		call.text("flags", describeBits(a[1], kOpenFlags));
	}
	else if (name == "getpriority" || name == "setpriority")
	{
		call.number("which", a[0]);
		call.number("who", a[1]);
		if (name == "setpriority") call.number("nice", a[2]);
	}
	else if (name == "sched_setaffinity" || name == "sched_getaffinity")
	{
		call.number("pid", a[0]);
		call.size("cpusetsize", a[1]);
		call.pointer("mask", a[2]);
	}
	else if (name == "prlimit64")
	{
		call.number("pid", a[0]);
		call.number("resource", a[1]);
		call.pointer("new_limit", a[2]);
		call.pointer("old_limit", a[3]);
	}
	else if (name == "getrlimit" || name == "setrlimit")
	{
		call.number("resource", a[0]);
		call.pointer("rlim", a[1]);
	}
	else if (name == "set_robust_list")
	{
		call.pointer("head", a[0]);
		call.size("len", a[1]);
	}
	else if (name == "membarrier")
	{
		call.text("cmd", hex(a[0]));
		call.text("flags", hex(a[1]));
		call.number("cpu_id", a[2]);
	}
	// Arguments that are not arguments: the registers still hold whatever
	// the caller left there, which is why these print none.
	else if (name == "getpid" || name == "gettid" || name == "getppid" || name == "getuid" ||
	         name == "geteuid" || name == "getgid" || name == "getegid" || name == "sched_yield")
	{
	}
	else
	{
		for (uint64_t i = 0; i < 6; ++i)
		{
			call.pointer(("arg" + std::to_string(i)).c_str(), a[i]);
		}
	}
}

} // namespace

namespace
{

constexpr std::string_view kTableNameOpenFlags = "open_flags";
constexpr std::string_view kTableNameAtFlags = "at_flags";
constexpr std::string_view kTableNameAccess = "access";
constexpr std::string_view kTableNameFcntlCmd = "fcntl_cmd";
constexpr std::string_view kTableNameCloneFlags = "clone_flags";
constexpr std::string_view kTableNameMmapProt = "mmap_prot";
constexpr std::string_view kTableNameMmapFlags = "mmap_flags";
constexpr std::string_view kTableNameMadvise = "madvise";
constexpr std::string_view kTableNamePtraceRequest = "ptrace_request";
constexpr std::string_view kTableNamePrctlOption = "prctl_option";
constexpr std::string_view kTableNamePrctlVmaOp = "prctl_vma_op";
constexpr std::string_view kTableNameRenameFlags = "rename_flags";
constexpr std::string_view kTableNameGetrandomFlags = "getrandom_flags";
constexpr std::string_view kTableNameTimerFlags = "timer_flags";
constexpr std::string_view kTableNameClockid = "clockid";
constexpr std::string_view kTableNameSeekWhence = "seek_whence";
constexpr std::string_view kTableNameSignal = "signal";
constexpr std::string_view kTableNameSigmaskHow = "sigmask_how";
constexpr std::string_view kTableNameFutexOp = "futex_op";
constexpr std::string_view kTableNameEpollOp = "epoll_op";
constexpr std::string_view kTableNameErrno = "errno";

// The names explainFlags answers to, in one list so the tools that name
// them to a caller cannot drift from the dispatcher.
constexpr std::string_view kTableNames[] = {
	kTableNameOpenFlags,     kTableNameAtFlags,       kTableNameAccess,
	kTableNameFcntlCmd,      kTableNameCloneFlags,    kTableNameMmapProt,
	kTableNameMmapFlags,     kTableNameMadvise,       kTableNamePtraceRequest,
	kTableNamePrctlOption,   kTableNamePrctlVmaOp,    kTableNameRenameFlags,
	kTableNameGetrandomFlags, kTableNameTimerFlags,   kTableNameClockid,
	kTableNameSeekWhence,    kTableNameSignal,        kTableNameSigmaskHow,
	kTableNameFutexOp,       kTableNameEpollOp,       kTableNameErrno,
};

} // namespace

std::vector<std::string> flagTableNames()
{
	std::vector<std::string> out;
	for (const std::string_view name : kTableNames)
	{
		out.emplace_back(name);
	}
	return out;
}

std::string errnoName(uint64_t value)
{
	for (const NamedValue &entry : kErrnos)
	{
		if (entry.value == value)
		{
			return entry.name;
		}
	}
	return {};
}

FlagParts explainFlags(const std::string &table, uint64_t value)
{
	Pieces out;
	if (table == kTableNameOpenFlags)
	{
		openFlags(out, value);
	}
	else if (table == kTableNameAtFlags)
	{
		describeBits(out, value, kAtFlags);
	}
	else if (table == kTableNameAccess)
	{
		accessMode(out, value);
	}
	else if (table == kTableNameFcntlCmd)
	{
		describeEnum(out, value, kFcntlCmds);
	}
	else if (table == kTableNameCloneFlags)
	{
		cloneFlags(out, value);
	}
	else if (table == kTableNameMmapProt)
	{
		describeBits(out, value, kMmapProt);
	}
	else if (table == kTableNameMmapFlags)
	{
		mmapFlags(out, value);
	}
	else if (table == kTableNameMadvise)
	{
		describeEnum(out, value, kMadvise);
	}
	else if (table == kTableNamePtraceRequest)
	{
		describeEnum(out, value, kPtrace);
	}
	else if (table == kTableNamePrctlOption)
	{
		describeEnum(out, value, kPrctl);
	}
	else if (table == kTableNamePrctlVmaOp)
	{
		describeEnum(out, value, kPrctlVmaOps);
	}
	else if (table == kTableNameRenameFlags)
	{
		describeBits(out, value, kRenameFlags);
	}
	else if (table == kTableNameGetrandomFlags)
	{
		describeBits(out, value, kGetrandomFlags);
	}
	else if (table == kTableNameTimerFlags)
	{
		describeBits(out, value, kTimerFlags);
	}
	else if (table == kTableNameClockid)
	{
		describeEnum(out, value, kClockids);
	}
	else if (table == kTableNameSeekWhence)
	{
		describeEnum(out, value, kSeekWhence);
	}
	else if (table == kTableNameSignal)
	{
		// 1 to 64 are signals, the real-time ones by number; the rest is not
		// a signal.
		if (value <= 64)
		{
			out.add(signalName(value));
		}
		else
		{
			out.unnamed(value);
		}
	}
	else if (table == kTableNameSigmaskHow)
	{
		describeEnum(out, value, kSigmaskHow);
	}
	else if (table == kTableNameFutexOp)
	{
		futexOperation(out, value);
	}
	else if (table == kTableNameEpollOp)
	{
		describeEnum(out, value, kEpollOps);
	}
	else if (table == kTableNameErrno)
	{
		const std::string name = errnoName(value);
		// 0 is success; it is written as that and not as an errno.
		out.add(value == 0 ? std::string("0") :
			name.empty() ? "errno " + std::to_string(value) : name);
	}
	else
	{
		return FlagParts{};
	}
	return out.parts();
}

std::string describeFlags(const std::string &table, uint64_t value)
{
	return explainFlags(table, value).text;
}

std::string decodeSyscallArgs(const std::string &name,
	const std::array<uint64_t, 6> &args,
	uint64_t result,
	const RuntimeMemory &memory,
	const vfs::VirtualFileSystem *vfs)
{
	Call call(result, memory, vfs);
	decode(name, args.data(), call);
	return call.finish();
}

} // namespace duckemu::runtime::svc
