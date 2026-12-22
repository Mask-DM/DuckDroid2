// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/vfs/proc_fs.hpp"

#include <array>
#include <charconv>
#include <climits>
#include <cstdio>
#include <cstring>
#include <vector>

#include <sys/sysmacros.h>

#include "runtime/device/device_profile.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/memory/region.hpp"
#include "runtime/vfs/fd_table.hpp"

namespace duckemu::runtime::vfs
{
namespace
{

constexpr std::string_view kProcPrefix = "/proc/";

Result<std::string> buildMaps(const ProcContext &context)
{
	std::string text;
	if (context.memory == nullptr)
	{
		return text;
	}

	std::optional<Error> path_error;
	context.memory->forEachRegion([&](const Region &region) {
		if (path_error) return;
		const auto &file = region.mapped_file.source;
		const uint64_t device = file ? file->device : 0;
		char header[128];
		std::snprintf(header, sizeof(header),
			"%08llx-%08llx %c%c%c%c %08llx %02x:%02x %llu ",
			static_cast<unsigned long long>(region.base.value()),
			static_cast<unsigned long long>(region.end()),
			(region.perms & PermRead) != 0 ? 'r' : '-',
			(region.perms & PermWrite) != 0 ? 'w' : '-',
			(region.perms & PermExec) != 0 ? 'x' : '-',
			region.flags.shared ? 's' : 'p',
			static_cast<unsigned long long>(region.mapped_file.offset), major(device), minor(device),
			static_cast<unsigned long long>(file ? file->inode : 0));
		text += header;

		std::string name;
		if (file)
		{
			if (file->file)
			{
				auto current = file->file->currentPath();
				if (!current.ok())
				{
					path_error = current.error();
					return;
				}
				name = std::move(current).value();
			}
			else name = file->guest_path;
		}
		else if (region.anon_name == AnonNameState::Unset && region.name.rfind("module:", 0) == 0 &&
			context.resolve_region_name)
		{
			name = context.resolve_region_name(region.base, region.name);
		}
		else if (region.anon_name == AnonNameState::Named || !region.name.empty())
		{
			name = "[anon:" + region.name + "]";
		}
		// Linux escapes newlines so each mapping occupies exactly one row.
		for (const char c : name)
		{
			if (c == '\n') text += "\\012";
			else text += c;
		}
		text += '\n';
	});
	if (path_error) return *path_error;
	return text;
}

std::string buildStatus(const ProcContext &context)
{
	const device::DeviceProfile *profile = context.device;
	const uint32_t uid = profile != nullptr ? profile->uid : 1000;
	const uint32_t gid = profile != nullptr ? profile->gid : 1000;
	std::string name;
	for (const char character : context.comm)
	{
		if (character == '\n') name += "\\n";
		else if (character == '\\') name += "\\\\";
		else name += character;
	}
	const uint64_t threads = context.thread_count;
	char buffer[2048];
	std::snprintf(buffer,
		sizeof(buffer),
		"Name:\t%s\n"
		"Umask:\t%04o\n"
		"State:\t%s\n"
		"Tgid:\t%u\n"
		"Pid:\t%u\n"
		"PPid:\t%u\n"
		"TracerPid:\t%u\n"
		"Uid:\t%u\t%u\t%u\t%u\n"
		"Gid:\t%u\t%u\t%u\t%u\n"
		"FDSize:\t%llu\n"
		"Groups:\t%u\t%u\n"
		"VmPeak:\t 3400000 kB\n"
		"VmSize:\t 3358000 kB\n"
		"VmRSS:\t   68000 kB\n"
		"VmData:\t  210000 kB\n"
		"VmStk:\t     132 kB\n"
		"VmExe:\t     180 kB\n"
		"VmLib:\t   80000 kB\n"
		"Threads:\t%llu\n"
		"SigQ:\t0/16000\n"
		"SigPnd:\t0000000000000000\n"
		"CapInh:\t0000000000000000\n"
		"CapPrm:\t0000000000000000\n"
		"CapEff:\t0000000000000000\n"
		"CapBnd:\t0000000000000000\n"
		"Seccomp:\t2\n"
		"Seccomp_filters:\t1\n",
		name.c_str(),
		context.umask,
		context.trace_stopped ? "t (tracing stop)" : "R (running)",
		context.pid,
		context.tid,
		context.parent_pid,
		context.tracer_pid,
		uid,
		uid,
		uid,
		uid,
		gid,
		gid,
		gid,
		gid,
		static_cast<unsigned long long>(context.descriptors ? context.descriptors->capacity() : 0),
		gid,
		gid,
		static_cast<unsigned long long>(threads));
	return buffer;
}

std::string buildVersion(const ProcContext &context)
{
	const device::DeviceProfile *profile = context.device;
	const std::string release = profile != nullptr ? profile->kernel_release : "6.1.0-duckemu";
	const std::string version = profile != nullptr ? profile->kernel_version : "#1 SMP";
	return "Linux version " + release + " (android-build@localhost) " + version + "\n";
}

std::string buildCpuinfo(const ProcContext &context)
{
	const device::DeviceProfile *profile = context.device;
	const std::string implementer = profile != nullptr ? profile->cpu_implementer : "0x41";
	const std::string architecture = profile != nullptr ? profile->cpu_architecture : "8";
	const std::string part = profile != nullptr ? profile->cpu_part : "0xd0c";
	const uint32_t revision = profile != nullptr ? profile->cpu_revision : 1;
	const uint32_t count = profile != nullptr ? profile->cpu_count : 8;
	const std::string features = profile != nullptr ? profile->cpu_features :
								 "fp asimd evtstrm aes pmull sha1 sha2 crc32";

	std::string text;
	char buffer[512];
	for (uint32_t core = 0; core < count; ++core)
	{
		std::snprintf(buffer,
			sizeof(buffer),
			"processor\t: %u\n"
			"BogoMIPS\t: 38.40\n"
			"Features\t: %s\n"
			"CPU implementer\t: %s\n"
			"CPU architecture: %s\n"
			"CPU variant\t: 0x7\n"
			"CPU part\t: %s\n"
			"CPU revision\t: %u\n"
			"\n",
			core,
			features.c_str(),
			implementer.c_str(),
			architecture.c_str(),
			part.c_str(),
			revision);
		text += buffer;
	}
	return text;
}

std::string buildCmdline(const ProcContext &context)
{
	std::string text = context.progname;
	text.push_back('\0');
	return text;
}

std::string buildComm(const ProcContext &context)
{
	std::string text = context.comm;
	text.push_back('\n');
	return text;
}

std::string buildStat(const ProcContext &context)
{
	const char state = context.trace_stopped ? 't' : 'R';
	std::string text = std::to_string(context.tid) + " (" + context.comm + ") " + state;

	// Numeric fields 4–52 of /proc/pid/stat. Report zero for unmodelled counters.
	std::array<uint64_t, 49> fields{};
	fields[4 - 4] = context.parent_pid;
	fields[18 - 4] = 20 + context.nice_value; // Normal scheduling policy.
	fields[19 - 4] = context.nice_value;
	fields[20 - 4] = context.thread_count;
	fields[28 - 4] = context.initial_stack_pointer;
	for (const uint64_t field : fields)
	{
		text += ' ';
		text += std::to_string(field);
	}
	text += '\n';
	return text;
}

std::string buildAuxv(const ProcContext &context)
{
	if (!context.auxv || context.memory == nullptr)
	{
		return {};
	}
	auto entry = context.auxv();
	if (!entry.ok() || entry.value().second == 0)
	{
		return {};
	}
	const GuestVA address = entry.value().first;
	const uint64_t size = entry.value().second;
	std::vector<uint8_t> bytes(static_cast<size_t>(size));
	if (!context.memory->read(address, bytes.data(), size).ok())
	{
		return {};
	}
	return std::string(bytes.begin(), bytes.end());
}

} // namespace

std::optional<uint32_t> procNumber(std::string_view component)
{
	if (component.empty() || (component.size() > 1 && component.front() == '0'))
		return std::nullopt;
	uint32_t number = 0;
	const char *end = component.data() + component.size();
	const auto parsed = std::from_chars(component.data(), end, number);
	if (parsed.ec != std::errc{} || parsed.ptr != end || number > INT_MAX)
		return std::nullopt;
	return number;
}

std::optional<ProcPath> procPath(std::string_view relative, const ProcContext &context)
{
	const size_t slash = relative.find('/');
	const auto process = relative.substr(0, slash);
	auto name = slash == std::string_view::npos ? std::string_view{} : relative.substr(slash + 1);
	uint32_t tid = context.tid;
	if (process != "thread-self")
	{
		if (process != "self" && procNumber(process) != context.pid) return std::nullopt;
		if (!name.starts_with("task/")) return ProcPath{ name, nullptr };
		name.remove_prefix(5);
		const auto separator = name.find('/');
		const auto parsed = procNumber(name.substr(0, separator));
		if (!parsed) return std::nullopt;
		tid = *parsed;
		name = separator == std::string_view::npos ? std::string_view{} : name.substr(separator + 1);
	}
	for (const auto &task : context.tasks)
	{
		if (task.tid == tid) return ProcPath{ name, &task };
	}
	return std::nullopt;
}

bool isProcPath(std::string_view path)
{
	return path.compare(0, kProcPrefix.size(), kProcPrefix) == 0;
}

std::optional<std::function<Result<std::string>()> > makeGenerator(std::string_view path,
	const ProcContext &context)
{
	const std::string_view rest = path.substr(kProcPrefix.size());
	const size_t slash = rest.find('/');
	if (slash == std::string_view::npos)
	{
		// Process-independent /proc entries.
		if (rest == "version")
		{
			return [context] {
				return buildVersion(context);
			};
		}
		if (rest == "cpuinfo")
		{
			return [context] {
				return buildCpuinfo(context);
			};
		}
		return std::nullopt;
	}
	const auto node = procPath(rest, context);
	if (!node) return std::nullopt;
	const auto name = node->name;
	if (name.starts_with("fdinfo/"))
	{
		auto fd = procNumber(name.substr(7));
		if (!fd || !context.descriptors || !context.descriptors->find(*fd) || !context.fd_info)
			return std::nullopt;
		return [info = context.fd_info, number = *fd] { return info(number); };
	}

	ProcContext task_context = context;
	task_context.tid = node->task ? node->task->tid : context.pid;
	task_context.comm = node->task ? node->task->comm : context.leader_comm;
	task_context.nice_value = node->task ? node->task->nice_value : context.leader_nice_value;

	if (name == "maps")
	{
		return [context] {
			return buildMaps(context);
		};
	}
	if (name == "mem")
	{
		// The process can open its own mem on device. The emulator has no
		// ptrace-style byte-wise view, so the file is readable and empty.
		return [] {
			return std::string();
		};
	}
	if (name == "status")
	{
		return [task_context] {
			return buildStatus(task_context);
		};
	}
	if (name == "stat")
	{
		return [task_context] {
			return buildStat(task_context);
		};
	}
	if (name == "auxv")
	{
		return [context] {
			return buildAuxv(context);
		};
	}
	if (name == "cmdline")
	{
		return [context] {
			return buildCmdline(context);
		};
	}
	if (name == "comm")
	{
		return [task_context] {
			return buildComm(task_context);
		};
	}
	if (name == "version")
	{
		return [context] {
			return buildVersion(context);
		};
	}
	if (name == "cpuinfo")
	{
		return [context] {
			return buildCpuinfo(context);
		};
	}
	return std::nullopt;
}

} // namespace duckemu::runtime::vfs
