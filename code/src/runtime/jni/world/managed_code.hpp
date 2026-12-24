// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "common/error/result.hpp"

namespace duckemu::runtime::jni
{

inline constexpr size_t kManagedNativeArgumentLimit = 32;
inline constexpr size_t kManagedReleaseBatch = 256;
inline constexpr uint64_t kManagedObjectLimit = 4096;
inline constexpr uint64_t kManagedReferenceLimit = 4096;
inline constexpr uint64_t kManagedArrayBytes = 1u << 20;
inline constexpr uint64_t kManagedArrayChunk = 2048;

// Array offsets and counts on the wire are in little-endian guest bytes.
constexpr uint64_t managedElementWidth(char tag)
{
	switch (tag)
	{
	case 'Z': case 'B': return 1;
	case 'C': case 'S': return 2;
	case 'I': case 'F': return 4;
	case 'J': case 'D': return 8;
	default: return 0;
	}
}

// IDs below 3 are reserved for boot, primary and optional context.
inline constexpr uint64_t kFirstDynamicLoader = 3;
inline constexpr uint64_t kManagedLoaderLimit = 32;

inline constexpr bool validLoaderType(std::string_view type)
{
	return type == "dalvik/system/DexClassLoader" || type == "dalvik/system/PathClassLoader" ||
		type == "dalvik/system/InMemoryDexClassLoader";
}

struct ManagedLoader
{
	uint64_t parent;
	std::string type;
};

// Qualifiers stay outside JNI descriptors. Unqualified values resolve in
// the primary namespace, including its delegated bootstrap definitions.
inline std::string managedName(std::string_view descriptor, uint64_t loader_id)
{
	return loader_id ? std::to_string(loader_id) + ":" + std::string(descriptor) : std::string(descriptor);
}

struct ManagedObject
{
	uint64_t id;
	std::string descriptor;
	// Present for primitive and reference arrays. Zero is a valid length.
	std::optional<uint64_t> array_length = std::nullopt;
	uint64_t loader_id = 0;
	// The loader represented by the object is distinct from the loader
	// defining its Java class (usually a bootstrap class).
	std::optional<uint64_t> represented_loader = std::nullopt;
	bool operator==(const ManagedObject &) const = default;
};

// Canonical Class mirror in the active loader, named by a complete JVM type
// descriptor (including primitive and void types). It consumes no object ID.
struct ManagedClass
{
	std::string descriptor;
	uint64_t loader_id = 0;
};

// A thrown object is a successful transport outcome, distinct from an
// ordinary object result and from a failed request. Only invocations can throw.
struct ManagedThrow
{
	ManagedObject exception;
};

using ManagedValue = std::variant<std::monostate, uint64_t, std::u16string, ManagedObject, ManagedClass, ManagedThrow>;

// Synchronous, reentrant guest callback. The method ID stays in the host.
// Instance calls prepend the receiver. Arguments and results use the same
// representation as call(), including a possible thrown outcome on return.
using NativeCallback = std::function<Result<ManagedValue>(uint64_t method_id, std::span<const ManagedValue> args)>;

struct ProviderIdentity
{
	std::string package_name;
	std::string name;
	std::string authority;
};

struct ApplicationIdentity
{
	std::string package_name;
	std::string source_dir;
	uint32_t uid;
	std::string public_source_dir;
	std::string data_dir;
	std::string credential_protected_data_dir;
	std::string device_protected_data_dir;
	bool is_device_protected_storage = false;
	std::string native_library_dir;
	// Absent when the caller did not request a live Context permission check.
	std::optional<bool> permission_granted;
	// Empty for an unrequested lookup or a null PackageManager result.
	std::optional<ProviderIdentity> provider;
};

// The transport snapshot never contacts a worker. An open socket does not
// guarantee that the remote process can answer the next request.
struct ArtProcessUsage
{
	std::string state;
	uint64_t starts = 0;
	uint64_t requests = 0;
	// Local transport child only. For a launcher this is the launcher's PID.
	std::optional<int> host_pid;
};

struct LoaderUsage
{
	uint64_t id;
	std::optional<uint64_t> parent;
	std::string source;
	std::string type;
	uint64_t classes = 0;
	uint64_t objects = 0;
	uint64_t registered_natives = 0;
	std::optional<uint64_t> object_id = std::nullopt;
};

// The installed package loader and the Application class's defining
// loader can differ, e.g. for the platform's default Application.
struct ApplicationUsage
{
	uint64_t object_id;
	std::string class_name;
	uint64_t defining_loader;
	uint64_t loader_object_id;
	uint64_t context_object_id;
};

struct JavaUsage
{
	bool has_backend = false;
	std::optional<ArtProcessUsage> art;
	uint64_t local_classes = 0;
	uint64_t imported_classes = 0;
	// Application and supplementary DEX counts exclude the ROM archive.
	std::optional<uint64_t> dex_files;
	uint64_t dex_classes = 0;
	uint64_t boot_api_classes = 0;
	uint64_t framework_classes = 0;
	uint64_t framework_dex_files = 0;
	uint64_t imported_objects = 0;
	uint64_t peak_imported_objects = 0;
	uint64_t released_objects = 0;
	uint64_t registered_natives = 0;
	// RuntimeInstance adds live JNI handles across all its attached threads.
	uint64_t local_refs = 0;
	uint64_t global_refs = 0;
	uint64_t weak_global_refs = 0;
	// Populated only for known namespaces. No worker queries during accounting.
	std::vector<LoaderUsage> class_loaders;
	std::optional<ApplicationUsage> application;
};

// JavaWorld owns guest references and the worker owns ART objects for the session.
class ManagedCodeBackend
{
    public:
	virtual ~ManagedCodeBackend() = default;
	virtual std::optional<ArtProcessUsage> artProcessUsage() const { return std::nullopt; }
	// A missing class is nullopt. An existing root class has an empty parent.
	virtual Result<std::optional<std::string>> lookupClass(std::string_view descriptor) = 0;
	// A negative result means no matching declaration. Unsupported operations
	// may still resolve as native methods and do not prove absence.
	virtual Result<bool> hasMethod(std::string_view descriptor, std::string_view name,
		std::string_view signature, bool is_static) = 0;
	// A missing native method is nullopt. true denotes static and false denotes instance.
	virtual Result<std::optional<bool>> lookupNativeMethod(std::string_view descriptor,
		std::string_view name, std::string_view signature) = 0;
	// Success acknowledges the entire batch. Do not recycle local records before acknowledgement.
	virtual Result<void> releaseObjects(std::span<const uint64_t>)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support releasing ART objects" };
	}
	virtual bool contextDexEnabled() const { return false; }
	virtual bool runtimeLoadersEnabled() const { return false; }
	virtual Result<ManagedLoader> loaderInfo(uint64_t)
	{
		return Error{ ErrorCode::Unsupported, "backend does not provide runtime loader metadata" };
	}
	virtual bool nativeBridgeEnabled() const { return false; }
	virtual Result<void> bindNative(std::string_view, std::string_view, std::string_view, uint64_t, bool)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support native callbacks" };
	}
	virtual NativeCallback swapNativeCallback(NativeCallback) { return {}; }
	// A receiver is present only for instance calls.
	virtual Result<ManagedValue> call(std::string_view descriptor, std::string_view name,
		std::string_view signature, std::optional<uint64_t> receiver, std::span<const ManagedValue> args) = 0;
	// A Class receiver uses its represented type, without creating an object ID.
	virtual Result<ManagedValue> callClassMethod(const ManagedClass &, std::string_view,
		std::string_view, std::span<const ManagedValue>)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Class receivers" };
	}
	// Successful construction yields a fresh object of the exact requested class.
	virtual Result<ManagedValue> construct(std::string_view, std::string_view, std::span<const ManagedValue>)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java construction" };
	}
	virtual Result<ManagedObject> newPrimitiveArray(char, uint64_t)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java array creation" };
	}
	virtual Result<void> readPrimitiveArray(uint64_t, uint64_t, std::span<uint8_t>)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java array reads" };
	}
	virtual Result<void> writePrimitiveArray(uint64_t, uint64_t, std::span<const uint8_t>)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java array writes" };
	}
	// Reference arrays use a full array descriptor and element indices, not byte offsets.
	virtual Result<ManagedObject> newReferenceArray(std::string_view, uint64_t)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java reference array creation" };
	}
	virtual Result<ManagedValue> readReferenceElement(uint64_t, uint64_t)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java reference array reads" };
	}
	virtual Result<void> writeReferenceElement(uint64_t, uint64_t, const ManagedValue &)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support Java reference array writes" };
	}
	virtual Result<bool> hasField(std::string_view descriptor, std::string_view name,
		std::string_view signature, bool is_static) = 0;
	virtual Result<ManagedValue> readField(std::string_view descriptor, std::string_view name,
		std::string_view signature, std::optional<uint64_t> receiver) = 0;
	virtual Result<ManagedValue> applicationContext() = 0;
	// The original package Context exists before the Application is attached.
	// Sessions without a bound package return a null ManagedValue.
	virtual Result<ManagedValue> packageContext() = 0;
	// Explicit, one-shot static inputs for a bound package, before loading the target.
	virtual Result<void> bindLibraryInputs(std::string_view, std::string_view, std::string_view,
		std::string_view, std::string_view)
	{
		return Error{ ErrorCode::Unsupported, "backend does not support library inputs" };
	}
};

} // namespace duckemu::runtime::jni
