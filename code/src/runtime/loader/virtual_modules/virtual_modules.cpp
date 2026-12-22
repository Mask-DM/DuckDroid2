// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/loader/virtual_modules/virtual_modules.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <unordered_map>
#include <vector>

#include "common/log/logger.hpp"
#include "runtime/loader/bionic/shared_globals.hpp"
#include "runtime/loader/dl_service.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/threads/tls/layout.hpp"

namespace duckemu::runtime::loader
{
namespace
{

// bionic/linker/linker_sdk_versions.cpp initializes and resets target 0 to
// the linker build's __ANDROID_API__. Explicit application targets are independent.
static_assert(tls::abi::kTargetApi == DUCKEMU_ANDROID_API);
constexpr int32_t kCurrentTargetSdk = DUCKEMU_ANDROID_API;

struct VirtualEntry
{
	std::string_view module;
	std::string_view symbol;
};

// Linker callbacks are global. Platform imports require a direct dependency.
constexpr std::string_view kLinker = "ld-android.so";
constexpr VirtualEntry kVirtualEntries[] = {
#include "duckemu_loader_exports.inc"
#include "duckemu_platform_exports.inc"
};

} // namespace

// State behind the __loader_dl* thunks. Shared with the thunks (they capture
// the shared_ptr) so it does not depend on this object's lifetime, and so
// setDlService can land after the thunks were created.
struct DlStubState
{
	struct StringBlock
	{
		GuestVA base;
		uint64_t size = 0;
		uint64_t used = 0;
	};
	RuntimeMemory *memory = nullptr;
	DlService *service = nullptr;
	// Recursive: a constructor run by dlopen may itself call dlopen.
	std::recursive_mutex mutex;
	bool callback_active = false;
	bool closing = false;
	std::atomic<int32_t> target_sdk{ kCurrentTargetSdk };
	// Immutable module/symbol names are independent of callback frames and
	// replaceable error text. Values, including guest addresses, survive fork.
	std::vector<StringBlock> string_blocks;
	std::unordered_map<std::string, GuestVA> strings;
	GuestVA scratch;
	uint64_t scratch_size = 0;
	uint64_t scratch_used = 0;
	GuestVA error;
	uint64_t error_capacity = 0;
	bool error_pending = false;
};

namespace
{

constexpr uint64_t kDlScratchSize = kGuestPageSize;
constexpr uint64_t kMaxGuestString = 4096;

// The target compiler supplies offsets. Keep guest pointers as LP64 words.
using namespace tls::abi;
static_assert(kDlExtInfoSize % sizeof(uint64_t) == 0);
using GuestDlExtInfo = std::array<uint64_t, kDlExtInfoSize / sizeof(uint64_t)>;

template <size_t Offset> uint64_t dlExtWord(const GuestDlExtInfo &info)
{
	static_assert(Offset % sizeof(uint64_t) == 0 && Offset < kDlExtInfoSize);
	return info[Offset / sizeof(uint64_t)];
}

template <size_t Offset, typename T> void writePhdrField(std::array<uint8_t, kDlPhdrInfoSize> &record, T value)
{
	static_assert(Offset + sizeof(T) <= kDlPhdrInfoSize);
	std::memcpy(record.data() + Offset, &value, sizeof(T));
}

std::optional<std::string> readGuestCString(RuntimeMemory &memory, GuestVA address)
{
	std::string text;
	text.reserve(64);
	for (uint64_t i = 0; i < kMaxGuestString; ++i)
	{
		char ch = 0;
		if (!memory.read(GuestVA{ address.value() + i }, &ch, 1).ok())
		{
			return std::nullopt;
		}
		if (ch == '\0')
		{
			return text;
		}
		text.push_back(ch);
	}
	return std::nullopt;
}

Result<GuestVA> allocScratch(DlStubState &state, uint64_t size, uint64_t align)
{
	if (state.memory == nullptr)
	{
		return Error{ ErrorCode::Internal, "loader scratch has no runtime memory" };
	}
	if (state.scratch.value() == 0)
	{
		auto mapped = state.memory->map(kDlScratchSize, PermReadWrite, "dl-scratch");
		if (!mapped.ok())
		{
			return mapped.error();
		}
		state.scratch = mapped.value();
		state.scratch_size = kDlScratchSize;
		state.scratch_used = 0;
	}
	const uint64_t start = alignUp(state.scratch_used, align == 0 ? 8 : align);
	if (size > state.scratch_size || start > state.scratch_size - size)
	{
		return Error{ ErrorCode::OutOfMemory, "loader callback scratch exhausted" };
	}
	state.scratch_used = start + size;
	return GuestVA{ state.scratch.value() + start };
}

Result<void> writeGuestString(RuntimeMemory &memory, GuestVA at, std::string_view text)
{
	if (!text.empty())
	{
		if (auto written = memory.write(at, text.data(), text.size()); !written.ok())
		{
			return written.error();
		}
	}
	const char terminator = '\0';
	return memory.write(GuestVA{ at.value() + text.size() }, &terminator, 1);
}

Result<GuestVA> internGuestString(DlStubState &state, const std::string &text)
{
	if (const auto existing = state.strings.find(text); existing != state.strings.end())
	{
		return existing->second;
	}
	const uint64_t needed = text.size() + 1;
	if (state.string_blocks.empty() ||
		needed > state.string_blocks.back().size - state.string_blocks.back().used)
	{
		const uint64_t size = pageUp(needed);
		auto mapped = state.memory->map(size, PermRead, "dl-strings");
		if (!mapped.ok())
		{
			return mapped.error();
		}
		state.string_blocks.push_back({ mapped.value(), size, 0 });
	}
	auto &block = state.string_blocks.back();
	const GuestVA at{ block.base.value() + block.used };
	if (auto written = writeGuestString(*state.memory, at, text); !written.ok())
	{
		return written.error();
	}
	block.used += needed;
	state.strings.emplace(text, at);
	return at;
}

// dlerror text is replaceable; unique failures never enter the name cache.
void recordError(DlStubState &state, std::string_view message)
{
	state.error_pending = false;
	const uint64_t needed = message.size() + 1;
	if (needed > state.error_capacity)
	{
		const uint64_t size = pageUp(needed);
		auto mapped = state.memory->map(size, PermReadWrite, "dl-error");
		if (!mapped.ok())
		{
			DUCKEMU_ERROR("dlerror storage failed: %s", mapped.error().message.c_str());
			return;
		}
		if (state.error.value() != 0)
		{
			if (auto unmapped = state.memory->unmap(state.error, state.error_capacity); !unmapped.ok())
			{
				DUCKEMU_ERROR("dlerror old buffer release failed: %s", unmapped.error().message.c_str());
			}
		}
		state.error = mapped.value();
		state.error_capacity = size;
	}
	if (auto written = writeGuestString(*state.memory, state.error, message); !written.ok())
	{
		DUCKEMU_ERROR("dlerror message write failed: %s", written.error().message.c_str());
		return;
	}
	state.error_pending = true;
}

void reportLoaderFailure(DlStubState &state, std::string_view operation, const Error &error)
{
	const std::string message = std::string(operation) + ": " + error.message;
	DUCKEMU_ERROR("%s", message.c_str());
	recordError(state, message);
}

Error missingService()
{
	return Error{ ErrorCode::Unsupported, "dynamic linker service is unavailable" };
}

// Guest callbacks can re-enter libdl. Keep borrowed program headers,
// resolver addresses and constructor/destructor lists valid until return.
struct ScopedFlag
{
	bool &flag;
	const bool previous;
	explicit ScopedFlag(bool &value) : flag(value), previous(value) { flag = true; }
	~ScopedFlag() { flag = previous; }
};

struct ScratchFrame
{
	DlStubState &state;
	const uint64_t saved;
	explicit ScratchFrame(DlStubState &value) : state(value), saved(value.scratch_used) {}
	~ScratchFrame() { state.scratch_used = saved; }
};

} // namespace

VirtualBionic::VirtualBionic(RuntimeMemory &memory, ThunkTable &thunks)
	: thunks_(thunks)
	, dl_(std::make_shared<DlStubState>())
{
	dl_->memory = &memory;
}

void VirtualBionic::setDlService(DlService *service)
{
	std::lock_guard<std::recursive_mutex> lock(dl_->mutex);
	dl_->service = service;
}

HostThunk VirtualBionic::makeStub(std::string_view symbol)
{
	if (symbol == "__loader_shared_globals")
	{
		return HostThunk{ [globals = bionic_globals_](HostCallArgs &) -> Result<int64_t> {
			if (!globals)
				return Error{ ErrorCode::Unsupported, "__loader_shared_globals: no bionic shared state" };
			return static_cast<int64_t>(globals->address().value());
		} };
	}

	const std::shared_ptr<DlStubState> state = dl_;

	if (symbol == "__loader_android_get_application_target_sdk_version")
	{
		return HostThunk{ [state](HostCallArgs &) -> int64_t {
			return state->target_sdk.load();
		} };
	}

	if (symbol == "__loader_android_set_application_target_sdk_version")
	{
		return HostThunk{ [state, globals = bionic_globals_](HostCallArgs &args) -> int64_t {
			const auto requested = static_cast<int32_t>(args.x[0]);
			const int32_t target = requested == 0 ? kCurrentTargetSdk : requested;
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			// Publish first. The libc callback can query the linker for the new value.
			state->target_sdk.store(target);
			if (globals == nullptr) return 0;
			const auto hook = globals->targetSdkHook();
			if (!hook.ok())
			{
				reportLoaderFailure(*state, "target SDK hook", hook.error());
				return -1;
			}
			if (!hook.value()) return 0;
			if (!args.call_guest)
			{
				reportLoaderFailure(*state, "target SDK hook",
					Error{ ErrorCode::InvalidArgument, "missing guest callback" });
				return -1;
			}
			const auto called = args.call_guest(GuestVA{ hook.value() }, { static_cast<uint32_t>(target) });
			if (!called.ok())
			{
				reportLoaderFailure(*state, "target SDK hook", called.error());
				return -1;
			}
			return 0; // void linker entry
		} };
	}

	if (symbol == "__loader_android_get_LD_LIBRARY_PATH")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			const auto paths = state->service->defaultLibraryPath();
			if (!paths.ok()) return paths.error();
			// AOSP writes nothing for an empty list and treats truncation as fatal.
			if (paths.value().empty()) return 0;
			const uint64_t required = paths.value().size() + 1;
			if (args.x[1] < required)
				return Error{ ErrorCode::EmulationFault, "android_get_LD_LIBRARY_PATH: buffer too small" };
			const auto start = untagAddress(args.x[0]);
			for (uint64_t cursor = start; cursor < start + required;)
			{
				const auto region = state->memory->regionAt(GuestVA{ cursor });
				if (!region || !(region->perms & PermWrite))
					return Error{ ErrorCode::EmulationFault, "android_get_LD_LIBRARY_PATH: invalid output buffer" };
				cursor = region->end();
			}
			auto written = state->memory->write(GuestVA{ start }, paths.value().c_str(), required);
			if (!written.ok()) return written.error();
			return 0; // void linker entry
		} };
	}

	if (symbol == "__loader_android_get_exported_namespace")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			if (args.x[0] == 0)
			{
				return 0;
			}
			auto name = readGuestCString(*state->memory, GuestVA{ args.x[0] });
			return name ? static_cast<int64_t>(state->service->exportedNamespace(*name)) : 0;
		} };
	}

	if (symbol == "__loader_android_create_namespace")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			auto read_optional = [&](uint64_t address) -> std::optional<std::string> {
				return address ? readGuestCString(*state->memory, GuestVA{ address }) : std::optional<std::string>{ "" };
			};
			auto name = read_optional(args.x[0]);
			auto ld_paths = read_optional(args.x[1]);
			auto default_paths = read_optional(args.x[2]);
			auto permitted = read_optional(args.x[4]);
			if (!name || !ld_paths || !default_paths || !permitted)
			{
				recordError(*state, "android_create_namespace: unreadable argument");
				return 0;
			}
			auto created = state->service->createNamespace({
				.name = *name,
				.ld_library_path = *ld_paths,
				.default_library_path = *default_paths,
				.type = args.x[3],
				.permitted_path = *permitted,
				.parent = args.x[5],
				.caller_address = args.x[6],
			});
			if (!created.ok())
			{
				// The caller only sees a null namespace, so report the reason here.
				DUCKEMU_ERROR("android_create_namespace(%s) failed: %s", name->c_str(),
					created.error().message.c_str());
				recordError(*state, created.error().message);
				return 0;
			}
			return static_cast<int64_t>(created.value());
		} };
	}

	if (symbol == "__loader_android_link_namespaces")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			auto sonames = args.x[2] ? readGuestCString(*state->memory, GuestVA{ args.x[2] }) : std::nullopt;
			if (!sonames)
			{
				recordError(*state, "android_link_namespaces: missing or unreadable SONAME list");
				return 0;
			}
			auto linked = state->service->linkNamespaces(args.x[0], args.x[1], *sonames);
			if (!linked.ok())
			{
				recordError(*state, linked.error().message);
				return 0;
			}
			return 1;
		} };
	}

	if (symbol == "__loader_dlopen" || symbol == "__loader_android_dlopen_ext")
	{
		// Bionic passes the caller's return address last: argument 3 for
		// __loader_dlopen, 4 for android_dlopen_ext (after extinfo).
		const bool extended = symbol == "__loader_android_dlopen_ext";
		return HostThunk{ [state, extended](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			if (state->closing)
			{
				recordError(*state, "dlopen during module finalization is unsupported");
				return 0;
			}
			// Both linker entry points take an int in W1, independently of extinfo.
			const auto mode = static_cast<uint32_t>(args.x[1]);
			if ((mode & ~kRtldValidFlags) != 0)
			{
				char message[64];
				std::snprintf(message, sizeof(message), "invalid flags to dlopen: %x", mode);
				recordError(*state, message);
				return 0;
			}
			std::string name;
			if (args.x[0] != 0)
			{
				auto text = readGuestCString(*state->memory, GuestVA{ args.x[0] });
				if (!text.has_value())
				{
					recordError(*state, "dlopen: unreadable filename");
					return 0;
				}
				name = std::move(text).value();
			}
			GuestDlExtInfo info{};
			if (extended && args.x[2] &&
				!state->memory->read(GuestVA{ args.x[2] }, &info, sizeof(info)).ok())
			{
				recordError(*state, "android_dlopen_ext: unreadable extinfo");
				return 0;
			}
			const auto flags = dlExtWord<kDlExtFlagsOffset>(info);
			if ((flags & ~(kDlExtUseNamespace | kDlExtForceLoad | kDlExtReservedAddress)) != 0)
			{
				recordError(*state, "android_dlopen_ext: unsupported extinfo flags");
				return 0;
			}
			DlOpenOptions options;
			options.no_load = (mode & kRtldNoLoad) != 0;
			options.nodelete = (mode & kRtldNodelete) != 0;
			if ((flags & kDlExtUseNamespace) != 0)
			{
				options.namespace_handle = dlExtWord<kDlExtNamespaceOffset>(info);
			}
			if ((flags & kDlExtReservedAddress) != 0)
			{
				const auto address = dlExtWord<kDlExtAddressOffset>(info);
				const auto size = dlExtWord<kDlExtSizeOffset>(info);
				if (address == 0 || size == 0)
				{
					recordError(*state, "android_dlopen_ext: empty reserved mapping");
					return 0;
				}
				options.reserved_address = GuestVA{ address };
				options.reserved_size = size;
			}
			options.force_load = (flags & kDlExtForceLoad) != 0;
			ScopedFlag callback(state->callback_active);
			auto opened = state->service->open(name, args.x[extended ? 3 : 2], options, args.call_guest);
			if (!opened.ok())
			{
				if (std::getenv("DUCKEMU_LOAD_TRACE") != nullptr)
				{
					std::fprintf(stderr, "dlopen %s: %s\n", name.c_str(), opened.error().message.c_str());
				}
				if (opened.error().code == ErrorCode::EmulationFault || opened.error().code == ErrorCode::Timeout)
					return opened.error();
				recordError(*state, opened.error().message);
				return 0;
			}
			return static_cast<int64_t>(opened.value());
		} };
	}

	if (symbol == "__loader_dlsym" || symbol == "__loader_dlvsym")
	{
		const bool versioned = symbol == "__loader_dlvsym";
		return HostThunk{ [state, versioned](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (versioned && args.x[2] != 0)
			{
				recordError(*state, "dlvsym: symbol versions are unsupported");
				return 0;
			}
			if (!state->service) return missingService();
			if (args.x[1] == 0)
			{
				recordError(*state, "dlsym: null symbol");
				return 0;
			}
			auto text = readGuestCString(*state->memory, GuestVA{ args.x[1] });
			if (!text.has_value())
			{
				recordError(*state, "dlsym: unreadable symbol");
				return 0;
			}
			ScopedFlag callback(state->callback_active);
			auto found = state->service->symbol(args.x[0], text.value(), args.thread_pointer, args.call_guest);
			if (!found.ok())
			{
				if (std::getenv("DUCKEMU_LOAD_TRACE") != nullptr)
				{
					std::fprintf(stderr, "dlsym %s: %s\n", text->c_str(), found.error().message.c_str());
				}
				recordError(*state, found.error().message);
				return 0;
			}
			return static_cast<int64_t>(found.value().value());
		} };
	}

	if (symbol == "__loader_dlerror")
	{
		return HostThunk{ [state](HostCallArgs &) -> int64_t {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->error_pending)
			{
				return 0;
			}
			state->error_pending = false;
			return static_cast<int64_t>(state->error.value());
		} };
	}

	if (symbol == "__loader_add_thread_local_dtor" || symbol == "__loader_remove_thread_local_dtor")
	{
		const bool add = symbol == "__loader_add_thread_local_dtor";
		return HostThunk{ [state, add](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			if (state->closing)
				return Error{ ErrorCode::EmulationFault, "TLS destructor reference changed during unload" };
			ScopedFlag closing(state->closing);
			const bool allow_unload = !state->callback_active && state->scratch_used == 0;
			auto result = state->service->threadLocalDtor(args.x[0], add, allow_unload, args.call_guest);
			if (!result.ok())
			{
				const auto &error = result.error();
				if (error.code == ErrorCode::Timeout || error.code == ErrorCode::Unsupported) return error;
				return Error{ ErrorCode::EmulationFault, error.message };
			}
			return 0; // void entry point
		} };
	}

	if (symbol == "__loader_dlclose")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			if (state->closing)
			{
				recordError(*state, "dlclose inside a loader callback is unsupported");
				return -1;
			}
			ScopedFlag closing(state->closing);
			const bool allow_unload = !state->callback_active && state->scratch_used == 0;
			auto closed = state->service->close(args.x[0], allow_unload, args.call_guest);
			if (!closed.ok())
			{
				const auto &error = closed.error();
				if (error.code == ErrorCode::EmulationFault || error.code == ErrorCode::Timeout)
					return error;
				recordError(*state, error.message);
				return -1;
			}
			return 0;
		} };
	}

	if (symbol == "__loader_dladdr")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			if (args.x[1] == 0)
			{
				return 0;
			}
			DlModuleInfo module;
			std::string symbol_name;
			uint64_t symbol_address = 0;
			if (!state->service->address(args.x[0], module, symbol_name, symbol_address))
			{
				return 0;
			}
			// Dl_info { dli_fname, dli_fbase, dli_sname, dli_saddr }.
			const auto path = internGuestString(*state, module.path);
			const auto name = symbol_name.empty() ? Result<GuestVA>(GuestVA{}) : internGuestString(*state, symbol_name);
			if (!path.ok() || !name.ok())
			{
				reportLoaderFailure(*state, "dladdr", path.ok() ? name.error() : path.error());
				return 0;
			}
			const uint64_t fields[4] = { path.value().value(), module.base, name.value().value(), symbol_address };
			if (auto written = state->memory->write(GuestVA{ args.x[1] }, fields, sizeof(fields)); !written.ok())
			{
				reportLoaderFailure(*state, "dladdr", written.error());
				return 0;
			}
			return 1;
		} };
	}

	if (symbol == "__loader_dl_iterate_phdr")
	{
		return HostThunk{ [state](HostCallArgs &args) -> Result<int64_t> {
			std::lock_guard<std::recursive_mutex> lock(state->mutex);
			if (!state->service) return missingService();
			if (args.x[0] == 0 || !args.call_guest)
			{
				reportLoaderFailure(*state, "dl_iterate_phdr",
					Error{ ErrorCode::InvalidArgument, "missing guest callback" });
				return -1;
			}
			ScratchFrame frame(*state);
			const auto info = allocScratch(*state, kDlPhdrInfoSize, 16);
			if (!info.ok())
			{
				reportLoaderFailure(*state, "dl_iterate_phdr", info.error());
				return -1;
			}
			const uint64_t callback = args.x[0];
			const uint64_t data = args.x[1];
			for (const DlModuleInfo &module : state->service->moduleList())
			{
				const auto name = internGuestString(*state, module.path);
				if (!name.ok())
				{
					reportLoaderFailure(*state, "dl_iterate_phdr", name.error());
					return -1;
				}
				std::array<uint8_t, kDlPhdrInfoSize> record{};
				writePhdrField<kDlPhdrAddressOffset>(record, module.base);
				writePhdrField<kDlPhdrNameOffset>(record, name.value().value());
				writePhdrField<kDlPhdrTableOffset>(record, module.phdr.value());
				writePhdrField<kDlPhdrNumOffset>(record, module.phnum);
				if (auto written = state->memory->write(info.value(), record.data(), record.size()); !written.ok())
				{
					reportLoaderFailure(*state, "dl_iterate_phdr", written.error());
					return -1;
				}
				auto called = args.call_guest(GuestVA{ callback },
					{ info.value().value(), kDlPhdrInfoSize, data });
				if (!called.ok())
				{
					reportLoaderFailure(*state, "dl_iterate_phdr callback", called.error());
					return -1;
				}
				if (called.value() != 0)
				{
					return called.value();
				}
			}
			return 0;
		} };
	}

	// Stop before native code consumes a result, including indirect C++
	// returns. A successful relocation does not imply a working service.
	const char *reason = declares(kLinker, symbol) ? "unsupported linker entry: " :
		"unavailable Android graphics service: ";
	return HostThunk{ [message = reason + std::string(symbol)](HostCallArgs &) -> Result<int64_t> {
		return Error{ ErrorCode::Unsupported, message };
	} };
}

bool VirtualBionic::isVirtualModule(std::string_view soname) const noexcept
{
	return std::ranges::any_of(kVirtualEntries, [soname](const VirtualEntry &entry) {
		return entry.module == soname;
	});
}

bool VirtualBionic::declares(std::string_view module_soname, std::string_view symbol) const noexcept
{
	return module_soname == kLinker && canImport({}, symbol);
}

bool VirtualBionic::canImport(std::span<const std::string> needed, std::string_view symbol) const noexcept
{
	return std::ranges::any_of(kVirtualEntries, [&](const VirtualEntry &entry) {
		return entry.symbol == symbol &&
			(entry.module == kLinker || std::ranges::find(needed, entry.module) != needed.end());
	});
}

Result<void> VirtualBionic::inheritRuntimeStateFrom(const VirtualBionic &source)
{
	if (thunks_.base() != source.thunks_.base() || thunks_.count() > source.thunks_.count())
	{
		return Error{ ErrorCode::Unsupported, "fork thunk bootstrap configuration differs" };
	}
	std::scoped_lock lock(dl_->mutex, source.dl_->mutex);
	if (source.dl_->scratch_used != 0 || source.dl_->callback_active || source.dl_->closing)
	{
		return Error{ ErrorCode::Unsupported, "fork inside an active loader callback is unsupported" };
	}
	const uint32_t prefix = thunks_.count();
	for (uint32_t index = 0; index < source.thunks_.count(); ++index)
	{
		const auto name = source.thunks_.nameOf(index);
		const auto provenance = source.thunks_.sourceOf(index);
		if (provenance == ThunkSource::Custom)
		{
			return Error{ ErrorCode::Unsupported, "fork cannot rebind custom host thunk: " + std::string(name) };
		}
		if (index < prefix)
		{
			if (thunks_.nameOf(index) != name || thunks_.sourceOf(index) != provenance)
			{
				return Error{ ErrorCode::Unsupported, "fork thunk bootstrap differs at index " + std::to_string(index) };
			}
			continue;
		}
		Result<GuestVA> rebound = Error{ ErrorCode::Unsupported,
			"fork has no factory for thunk: " + std::string(name) };
		if (provenance == ThunkSource::VirtualBuiltin)
		{
			rebound = resolve(name);
		}
		if (!rebound.ok())
		{
			return rebound.error();
		}
		const uint64_t expected = thunks_.base().value() + static_cast<uint64_t>(index) * 8;
		if (thunks_.count() != index + 1 || rebound.value().value() != expected ||
			thunks_.nameOf(index) != name || thunks_.sourceOf(index) != provenance)
		{
			return Error{ ErrorCode::Unsupported, "fork thunk identity differs at index " + std::to_string(index) };
		}
	}
	thunks_by_name_ = source.thunks_by_name_;
	// The captured shared_ptr, memory and service pointers stay child-owned.
	dl_->target_sdk.store(source.dl_->target_sdk.load());
	dl_->string_blocks = source.dl_->string_blocks;
	dl_->strings = source.dl_->strings;
	dl_->scratch = source.dl_->scratch;
	dl_->scratch_size = source.dl_->scratch_size;
	dl_->scratch_used = source.dl_->scratch_used;
	dl_->error = source.dl_->error;
	dl_->error_capacity = source.dl_->error_capacity;
	dl_->error_pending = source.dl_->error_pending;
	return {};
}

Result<GuestVA> VirtualBionic::resolve(std::string_view symbol)
{
	for (const auto &[name, address] : thunks_by_name_)
	{
		if (name == symbol)
		{
			return address;
		}
	}

	if (std::ranges::find(kVirtualEntries, symbol, &VirtualEntry::symbol) == std::end(kVirtualEntries))
	{
		return Error{ ErrorCode::NotFound, "undeclared virtual symbol: " + std::string(symbol) };
	}
	auto thunk = thunks_.add(symbol, makeStub(symbol), ThunkSource::VirtualBuiltin);
	if (!thunk.ok())
	{
		return thunk.error();
	}
	thunks_by_name_.emplace_back(std::string(symbol), thunk.value());
	return thunk.value();
}

} // namespace duckemu::runtime::loader
