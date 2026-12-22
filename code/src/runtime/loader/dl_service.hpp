// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/error/result.hpp"
#include "common/id/ids.hpp"

namespace duckemu::runtime::loader
{

// Handle dlopen(NULL) returns: bionic hands back the executable's handle, and
// dlsym on it means the global scope. Our registry handles start at 1, so this
// value cannot collide with a loaded module.
constexpr uint64_t kMainProgramHandle = 0x7FFFFFFFFFFFFFFFULL;

struct DlOpenOptions
{
	std::optional<uint64_t> namespace_handle;
	bool force_load = false;
	GuestVA reserved_address;
	uint64_t reserved_size = 0;
	bool nodelete = false;
	bool no_load = false; // RTLD_NOLOAD permits reuse only.
};

struct DlNamespaceOptions
{
	std::string_view name;
	std::string_view ld_library_path;
	std::string_view default_library_path;
	uint64_t type = 0;
	std::string_view permitted_path;
	uint64_t parent = 0;
	uint64_t caller_address = 0;
};

struct DlModuleInfo
{
	std::string path;
	uint64_t base = 0;
	GuestVA phdr; // guest copy of the program header table, 0 for virtual modules
	uint16_t phnum = 0;
};

// Host side of the bionic linker entry points (__loader_*). RuntimeInstance
// implements it; VirtualBionic marshals the guest arguments and calls back.
// Every method runs on the emulating thread while the execution lock is held,
// so implementing them touches guest memory directly, without re-locking.
class DlService
{
    public:
	// Guest code invoked from inside a host stub: the same nested-engine path
	// pthread_once uses. dlopen runs the new module's constructors and IFUNC
	// resolvers through it.
	using GuestCall =
		std::function<Result<int64_t>(GuestVA entry, const std::array<uint64_t, 8> &args)>;

	virtual ~DlService() = default;

	// dlopen / android_dlopen_ext. An empty `name` is dlopen(NULL).
	// `caller_address` is the return address bionic passes in the third
	// argument; it selects the requesting module's directory for the search.
	virtual Result<uint64_t> open(std::string_view name, uint64_t caller_address,
		const DlOpenOptions &options, const GuestCall &call_guest) = 0;

	// android_get_LD_LIBRARY_PATH reports the default namespace's configured
	// guest search paths, independent of the caller's namespace.
	virtual Result<std::string> defaultLibraryPath() const = 0;
	virtual uint64_t exportedNamespace(std::string_view name) const = 0;
	virtual Result<uint64_t> createNamespace(const DlNamespaceOptions &options) = 0;
	virtual Result<void> linkNamespaces(uint64_t from, uint64_t to, std::string_view sonames) = 0;

	// dlsym. Handle 0 is RTLD_DEFAULT, kMainProgramHandle is dlopen(NULL);
	// both search every loaded module. STT_TLS returns the calling thread's
	// address. STT_GNU_IFUNC returns the implementation selected by the
	// guest resolver.
	virtual Result<GuestVA> symbol(uint64_t handle,
		std::string_view name,
		uint64_t thread_pointer,
		const GuestCall &call_guest) = 0;

	// dladdr. Returns false when `address` belongs to no loaded module.
	virtual bool address(uint64_t address,
		DlModuleInfo &module,
		std::string &symbol,
		uint64_t &symbol_address) = 0;

	// dl_iterate_phdr enumeration, in load order.
	virtual std::vector<DlModuleInfo> moduleList() = 0;

	// Bionic passes an address in the DSO, independently of dlopen handles.
	virtual Result<void> threadLocalDtor(uint64_t dso, bool add, bool allow_unload,
		const GuestCall &call_guest) = 0;
	// Either kind of final reference may cause nested guest destructor calls.
	virtual Result<void> close(uint64_t handle, bool allow_unload, const GuestCall &call_guest) = 0;
};

} // namespace duckemu::runtime::loader
