// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "common/error/result.hpp"
#include "runtime/jni/dex/dex_declarations.hpp"
#include "runtime/jni/jni_types.hpp"
#include "runtime/jni/world/managed_code.hpp"

namespace duckemu::runtime
{
class RuntimeMemory;
class RuntimeClock;
}

namespace duckemu::runtime::jni
{

class JavaWorld;
class RefTable;

// Arguments of one managed (Java) method invocation. Object arguments are
// object addresses, not JNI handles; the JNI layer resolves handles first.
struct InvokeContext
{
	uint64_t receiver = 0;
	std::vector<uint64_t> args;
	uint32_t tid = 0;
	std::optional<uint64_t> loader = std::nullopt;
	// A failed Java lookup reports the requested name and scope to JNI.
	struct ClassRequest
	{
		std::string descriptor;
		uint64_t loader;
	};
	std::optional<ClassRequest> failed_lookup = std::nullopt;
	// Guest address, consumed by the invoking thread before returning to JNI.
	uint64_t thrown = 0;
};

// A host implementation of a Java method declared by an environment module.
// Returns a primitive value, or an object address for reference results.
using ShimHandler = std::function<Result<uint64_t>(JavaWorld &, InvokeContext &)>;

// Element kind of a Java array. Object arrays carry the element class in
// ArrayView::element_class; primitive arrays never use it.
enum class ArrayElementKind : uint8_t
{
	Boolean = 0,
	Byte,
	Char,
	Short,
	Int,
	Long,
	Float,
	Double,
	Object,
};

// Size in bytes of one primitive array element; 8 for object arrays (the
// element is a guest object address). Void is not an array kind.
uint64_t arrayElementSize(ArrayElementKind kind);

struct ArrayView
{
	ArrayElementKind kind = ArrayElementKind::Object;
	uint64_t length = 0;
	uint64_t storage = 0;
	uint64_t element_class = 0;
};

struct MethodRecord
{
	uint64_t id = 0;
	uint64_t class_object = 0;
	std::string name;
	std::string signature;
	MethodSignature parsed;
	bool is_static = false;
	ShimHandler shim;
	// Non-zero once RegisterNatives (or Java_* binding, later) attached a guest
	// implementation. A method with neither is a declaration without a body.
	uint64_t native_address = 0;
	// A DEX method with a Java body cannot be rebound by RegisterNatives.
	bool dex_non_native = false;
	// This shim creates its receiver in ART and returns the imported object.
	bool managed_constructor = false;
	// Positive method lookup for ART receivers only. The local shim stays callable.
	bool managed_instance = false;
	// An exact bootstrap Wrapper.valueOf(primitive) declaration. ART may reuse its result.
	bool boxing_factory = false;
};

struct FieldRecord
{
	uint64_t id = 0;
	uint64_t class_object = 0;
	std::string name;
	std::string signature;
	ValueKind kind = ValueKind::Object;
	bool is_static = false;
	bool managed = false;
	bool declaration_only = false;
	bool writable_dex_string = false;
};

// Bump allocator for guest-visible JNI metadata (handles, method records,
// UTF-8 buffers). The host metadata tables are keyed by these guest addresses;
// no host pointer is ever written into guest memory.
class JniArena
{
    public:
	explicit JniArena(RuntimeMemory &memory);

	Result<void> initialize();
	Result<uint64_t> allocate(uint64_t size, uint64_t alignment = 8);

    private:
	RuntimeMemory &memory_;
	uint64_t cursor_ = 0;
	uint64_t end_ = 0;
};

// The per-instance Java object model. findClass/findMethod query local metadata.
// resolveClass/resolveMethod can also import metadata from the optional ART
// loader. JNI uses guest identities for both local and ART-backed records.
class JavaWorld
{
    public:
	explicit JavaWorld(RuntimeMemory &memory, RuntimeClock &clock);
	Result<void> installDexDeclarations(std::string apk_path, std::function<void()> on_fault);
	// Loader IDs are local to one JavaWorld. Zero denotes the bootstrap scope.
	// Adding a source does not select it. installSupplement selects a child
	// of the current default for the worker's JNI entry point.
	Result<uint64_t> addDexLoader(std::string path, uint64_t parent = 0);
	// Cache successful loader-zero path resolutions, including absent archives
	// (empty paths). Resolver errors propagate without recording a miss.
	using BootResolver = std::function<Result<std::string>(std::string_view)>;
	Result<void> installSupplement(std::string path, std::function<void()> on_fault,
		BootResolver boot = {}, bool installed = false);
	// Read-only inputs for static fields declared in the boot archive, keyed by owner.name:signature.
	void provideFrameworkField(std::string field, std::string value);
	// Back ROM queries with the same property table and uid used by the native runtime.
	void provideProcessData(std::unordered_map<std::string, std::string> properties, uint32_t uid);
	// Read the pre-Application binding recorded by HostAppProcess.
	Result<uint32_t> provideBindSnapshot(std::string_view package, std::string_view log);
	Result<void> provideDexContext(std::string_view owner, std::string_view field);
	[[nodiscard]] std::string_view boundArchivePath() const;
	Result<void> provideVerifiedArchive(const std::string &facts, const std::string &apk, const std::string &dex);
	// An explicit snapshot for a verified, read-only static String access in the input DEX.
	Result<void> provideDexString(std::string_view owner, std::string_view field, std::string value);
	[[nodiscard]] uint64_t defaultLoader() const { return default_loader_; }
	[[nodiscard]] uint64_t parentLoader(uint64_t loader) const { return loaders_.at(loader).parent; }
	[[nodiscard]] std::optional<uint64_t> definingLoader(uint64_t class_object) const;
	Result<uint64_t> loaderObject(uint64_t loader);
	Result<uint64_t> classLoaderOf(uint64_t class_object);
	[[nodiscard]] bool hasManagedScopes() const { return managed_code_ && (managed_code_->contextDexEnabled() || managed_code_->runtimeLoadersEnabled()); }
	[[nodiscard]] std::optional<uint64_t> loaderForObject(uint64_t object) const;
	Result<void> installManagedCode(std::shared_ptr<ManagedCodeBackend> backend, std::function<void()> on_fault);
	// Local environment modules must expose object references held outside fields.
	using ReferenceVisitor = std::function<void(uint64_t)>;
	using ReferenceTracer = std::function<void(uint64_t, const ReferenceVisitor &)>;
	void addReferenceTracer(ReferenceTracer tracer);
	void addReleaseListener(ReferenceVisitor listener);
	// Only collect at an outer JNI entry, with all preceding results rooted.
	[[nodiscard]] bool needsManagedCollection(uint64_t retirements) const;
	Result<void> collectManaged(const RefTable &refs, std::vector<uint64_t> pending);
	[[nodiscard]] ManagedCodeBackend *nativeBridge() const
	{
		return managed_code_ && managed_code_->nativeBridgeEnabled() ? managed_code_.get() : nullptr;
	}
	// A callback uses guest object addresses, never JNI handles or wire IDs.
	Result<uint64_t> importCallbackArgument(const ManagedValue &value, ValueKind kind);
	Result<ManagedValue> exportManagedArgument(uint64_t value, ValueKind kind);
	Result<ManagedValue> callbackException(uint64_t object) const;
	// Guest object for the prepared Android archive Context, or 0 without a context.
	Result<uint64_t> managedApplicationContext();
	Result<uint64_t> managedPackageContext();
	// Read the current Application's getters without retaining guest strings.
	Result<ApplicationIdentity> readApplicationIdentity(uint64_t expected_context,
		std::string_view permission = {}, std::string_view provider_authority = {});

	// Bootstraps java/lang/Class and java/lang/Object. Must run before any
	// environment module is installed.
	Result<void> initialize();

	// -- Declaration (environment modules only) -----------------------------
	// Only opt in classes whose instances can cross the ART boundary by reference.
	// ArtWithHierarchy also imports the missing superclass chain on demand.
	enum class Construction { Local, ArtWhenConfigured, ArtWithHierarchy };
	// Idempotent while superclass and construction policy match. A conflict is an
	// error. An empty super means "no superclass": use it when the real
	// hierarchy is unknown rather than inventing one.
	Result<uint64_t> declareClass(std::string_view descriptor, std::string_view super_descriptor,
		Construction construction = Construction::Local);
	Result<uint64_t> declareMethod(uint64_t class_object,
		std::string_view name,
		std::string_view signature,
		bool is_static,
		ShimHandler shim);
	Result<uint64_t> declareField(uint64_t class_object,
		std::string_view name,
		std::string_view signature,
		bool is_static);

	// -- Strict resolution (JNI) --------------------------------------------
	// Returns the class object address, or 0 when the descriptor was never
	// declared.
	[[nodiscard]] uint64_t findClass(std::string_view descriptor) const;
	// An installed ART class loader takes precedence over APK declarations.
	// Keep the model and ART load failures distinct from a missing class.
	Result<uint64_t> resolveClass(std::string_view descriptor);
	Result<uint64_t> resolveClass(std::string_view descriptor, uint64_t loader, bool own_only = false);
	[[nodiscard]] bool isStandaloneDexLoader(uint64_t id) const { return id && id == standalone_loader_; }
	[[nodiscard]] bool hasDexDeclarations() const { return loaders_.size() > 1; }
	[[nodiscard]] bool hasManagedCode() const { return managed_code_ != nullptr; }
	// JNI FindClass reaches array types this way: returns the declared array
	// class, creating it on demand ("[B", "[Ljava/lang/Object;", "[[I").
	// Primitive arrays always resolve; an object array requires its element
	// class to be declared. A malformed descriptor or an unknown element class
	// is NotFound.
	Result<uint64_t> findArrayClass(std::string_view descriptor);
	// A missing element and a failed hierarchy lookup can both report
	// NotFound. Only a missing element names a class for a Java exception.
	struct ArrayLookup
	{
		std::string_view missing_component; // Borrows the descriptor.
		bool resolution_failed = false;
	};
	Result<uint64_t> findArrayClass(std::string_view descriptor, uint64_t loader,
		ArrayLookup *lookup = nullptr);
	Result<uint64_t> lookupException(std::string_view type, std::string_view message, uint32_t tid);
	// Returns the method id, or 0. Searches the class and its superclasses.
	[[nodiscard]] uint64_t findMethod(uint64_t class_object,
		std::string_view name,
		std::string_view signature,
		bool is_static) const;
	// Only a conclusive negative lookup in the managed runtime sets managed_miss.
	Result<uint64_t> resolveMethod(uint64_t class_object, std::string_view name,
		std::string_view signature, bool is_static, bool *managed_miss = nullptr);
	std::optional<Error> takeManagedCodeError();
	[[nodiscard]] uint64_t findField(uint64_t class_object,
		std::string_view name,
		std::string_view signature,
		bool is_static) const;
	Result<uint64_t> resolveField(uint64_t class_object, std::string_view name,
		std::string_view signature, bool is_static);

	[[nodiscard]] const MethodRecord *method(uint64_t method_id) const;
	// Non-native NewObject. Returns a guest object, or zero with call.thrown set.
	Result<uint64_t> constructObject(const MethodRecord &ctor, InvokeContext &call);
	// Dispatch a callable shim using the runtime receiver, including inherited JNI IDs.
	Result<uint64_t> invokeShim(const MethodRecord &method, InvokeContext &call);
	[[nodiscard]] uint64_t registeredNativeCount() const;
	[[nodiscard]] bool hasNativeInRange(uint64_t base, uint64_t span) const;
	[[nodiscard]] JavaUsage javaUsage() const;
	[[nodiscard]] const FieldRecord *field(uint64_t field_id) const;
	// Member ids declared by this class itself (not its superclasses), in
	// declaration order. Backs java.lang.Class.getDeclaredMethods/Fields.
	[[nodiscard]] std::vector<uint64_t> declaredMethods(uint64_t class_object) const;
	[[nodiscard]] std::vector<uint64_t> declaredFields(uint64_t class_object) const;
	[[nodiscard]] std::string_view descriptorOfClass(uint64_t class_object) const;
	[[nodiscard]] uint64_t classOf(uint64_t object) const;
	// True when the address is a class object (its class is java/lang/Class).
	[[nodiscard]] bool isClassObject(uint64_t object) const;
	[[nodiscard]] bool isInstanceOf(uint64_t object, uint64_t class_object);
	// API signature parents preserve public assignability only. JNI requires
	// the exact direct parent, including any hidden superclass.
	[[nodiscard]] uint64_t superclassOf(uint64_t class_object) const;
	Result<uint64_t> directSuperclass(uint64_t class_object);
	[[nodiscard]] bool isAssignableFrom(uint64_t class_object, uint64_t source_class);

	// -- Objects and fields --------------------------------------------------
	Result<uint64_t> allocateObject(uint64_t class_object);
	Result<uint64_t> readInstanceField(uint64_t object, uint64_t field_id);
	Result<void> writeInstanceField(uint64_t object, uint64_t field_id, uint64_t value);
	Result<uint64_t> readStaticField(uint64_t class_object, uint64_t field_id);
	Result<void> writeStaticField(uint64_t class_object, uint64_t field_id, uint64_t value);

	// -- Arrays --------------------------------------------------------------
	// Arrays are values, not declared types: their class ("[B",
	// "[Ljava/lang/Object;") is created on demand. JNI FindClass can reach it
	// through findArrayClass() above. Element storage lives in the JNI arena.
	// |initial_element| pre-fills object arrays; 0 leaves them null.
	Result<uint64_t> newArray(ArrayElementKind kind,
		uint64_t length,
		uint64_t element_class = 0,
		uint64_t initial_element = 0);
	// Methods and callbacks can retain an alias to an earlier array.
	// Upload before entering Java, download when resuming the guest.
	Result<void> syncManagedArrays(bool upload);
	Result<ArrayView> arrayView(uint64_t object) const;
	Result<uint64_t> readArrayElement(uint64_t object, uint64_t index) const;
	Result<void> writeArrayElement(uint64_t object, uint64_t index, uint64_t value);

	// -- Strings -------------------------------------------------------------
	// Strings retain UTF-16 code units. JNI UTF slots use modified UTF-8.
	Result<uint64_t> newString(std::string_view utf8);
	// Attaches UTF-8 contents to an object that was allocated as java/lang/String
	// by NewObject, before its constructor shim runs.
	Result<void> setStringContent(uint64_t object, std::string_view utf8);
	Result<std::string> stringUtf8(uint64_t object) const;
	Result<std::string> stringModifiedUtf8(uint64_t object) const;
	Result<uint64_t> stringLength(uint64_t object) const;
	// UTF-16 code unit at |index| (String.charAt).
	Result<uint64_t> stringCharAt(uint64_t object, uint64_t index) const;
	// True when both objects are strings with identical UTF-16 contents.
	Result<bool> stringEquals(uint64_t first, uint64_t second) const;

	// -- Native methods ------------------------------------------------------
	// Binds a guest implementation to a local declaration or an exact native declaration in ART.
	Result<void> registerNative(uint64_t class_object,
		std::string_view name,
		std::string_view signature,
		uint64_t address);

	[[nodiscard]] JniArena &arena()
	{
		return arena_;
	}
	[[nodiscard]] RuntimeMemory &memory()
	{
		return memory_;
	}
	// Shared with the syscall layer: java.lang.System and clock_gettime must
	// observe the same injected/real clock.
	[[nodiscard]] RuntimeClock &clock()
	{
		return clock_;
	}
	[[nodiscard]] uint64_t classClass() const
	{
		return class_class_;
	}
	[[nodiscard]] uint64_t objectClass() const
	{
		return object_class_;
	}
	[[nodiscard]] uint64_t stringClass() const
	{
		return string_class_;
	}

    private:
	enum class ClassSource { Local, Managed, ApkDex, BootApi, FrameworkDex };
	struct ClassRecord
	{
		std::string descriptor;
		uint64_t object = 0;
		uint64_t loader = 0;
		uint64_t super_class = 0;
		uint64_t art_super_class = 0; // Separate from the local method and field lookup chain.
		uint64_t array_component = 0;
		ClassSource source = ClassSource::Local;
		Construction construction = Construction::Local;
		bool resolving_superclass = false;
		bool is_interface = false;
		std::vector<std::string> interfaces;
		std::unordered_map<std::string, size_t> methods; // name \n signature \n static
		std::unordered_map<std::string, size_t> fields;
		std::unordered_map<uint64_t, uint64_t> static_values; // field id -> value
	};

	struct ObjectRecord
	{
		uint64_t class_object = 0;
		bool is_class = false;
		bool archive_read_only = false;
		uint64_t managed_id = 0;
		std::unordered_map<uint64_t, uint64_t> fields; // field id -> value
		// Array payload; array_storage is a guest address in the JNI arena.
		bool is_array = false;
		ArrayElementKind array_kind = ArrayElementKind::Object;
		uint64_t array_length = 0;
		uint64_t array_storage = 0;
		uint64_t array_capacity = 0;
		uint64_t array_element_class = 0;
	};

	[[nodiscard]] const ClassRecord *classRecord(uint64_t class_object) const;
	[[nodiscard]] ClassRecord *classRecord(uint64_t class_object);
	[[nodiscard]] const ObjectRecord *objectRecord(uint64_t object) const;
	[[nodiscard]] ObjectRecord *objectRecord(uint64_t object);
	Result<uint64_t> allocateRecord(uint64_t size, uint32_t kind);
	Result<uint64_t> runtimeSuperclass(uint64_t class_object);
	Result<uint64_t> resolveHierarchy(std::string_view descriptor, uint64_t loader, bool own_only,
		const ClassRecord *child);
	Result<void> importDexMembers(uint64_t owner, const DexClass &definition);
	Result<std::optional<DexClass>> lookupBootClass(std::string_view name);
	Error managedError(Error error);
	Error unavailableField(const FieldRecord &field);
	Result<uint64_t> importNativeMethod(const ClassRecord &klass, std::string_view name,
		std::string_view signature, std::optional<bool> required_static);
	Result<uint64_t> importManagedValue(Result<ManagedValue> result, ValueKind kind,
		InvokeContext *call = nullptr, std::string_view result_type = {}, uint64_t result_loader = 0);
	[[nodiscard]] ManagedClass classMirror(uint64_t klass) const;
	[[nodiscard]] std::string managedOwner(const ClassRecord &klass) const;
	[[nodiscard]] uint64_t qualifier(uint64_t klass) const;
	[[nodiscard]] bool knownLoader(uint64_t id) const;
	Result<void> ensureManagedLoader(uint64_t id);
	Result<uint64_t> verifyContext(const ManagedObject &remote, uint64_t previous, std::string_view base);
	Result<ManagedObject> contextLoader(const ManagedObject &context);
	Result<std::optional<ProviderIdentity>> resolveProvider(uint64_t receiver, std::string_view authority);
	Result<uint64_t> importObject(const ManagedObject &remote, bool exception);
	Result<uint64_t> allocateObjectRecord(uint64_t class_object, uint64_t managed_id);
	Result<uint64_t> invokeManaged(const MethodRecord &target, InvokeContext &call);
	Result<uint64_t> invokeManaged(const MethodRecord &target, InvokeContext &call,
		std::span<const ManagedValue> arguments);
	Result<uint64_t> readManagedField(const FieldRecord &field, std::optional<uint64_t> receiver);
	// Returns the array shell before walking its elements so aliases and cycles
	// resolve to the same guest address during the iterative transfer.
	Result<uint64_t> importReference(const ManagedValue &value);
	Result<void> syncReferenceArrays(bool upload, size_t first = 0);
	Result<uint64_t> importArray(const ManagedObject &remote);
	Result<void> transferArray(uint64_t id, const ObjectRecord &record, std::vector<uint8_t> &snapshot, bool upload);
	Result<uint64_t> newStringUtf16(std::u16string value);

	RuntimeMemory &memory_;
	RuntimeClock &clock_;
	JniArena arena_;
	struct Loader
	{
		uint64_t parent = 0;
		uint64_t object = 0;
		std::string type;
		std::unique_ptr<DexDeclarations> dex;
		std::unordered_map<std::string, size_t> classes;
	};
	std::vector<Loader> loaders_;
	struct BootArchive
	{
		bool resolved = false;
		std::unique_ptr<DexDeclarations> dex;
	};
	BootResolver boot_resolver_;
	BootArchive framework_, core_libart_;
	struct ProcessData
	{
		std::unordered_map<std::string, std::string> properties;
		uint32_t uid;
		uint64_t empty_string = 0;
	};
	std::optional<ProcessData> process_data_;
	void bindProcessQuery(std::string_view owner, MethodRecord &entry);
	struct BindSnapshot
	{
		std::string package;
		uint64_t thread = 0;
		uint64_t package_string = 0;
		std::string code_path;
		uint64_t context = 0;
		uint64_t path_string = 0;
	};
	std::optional<BindSnapshot> binding_;
	Result<void> bindActivityThread(uint64_t owner);
	Result<uint64_t> boundPackageName();
	Result<uint64_t> bindDexReaders(std::string_view owner, std::string_view name, std::string_view type);
	[[nodiscard]] bool isSnapshotReference(uint64_t object) const;
	std::unordered_map<std::string, std::string> framework_fields_;
	std::unordered_map<uint64_t, std::string> dex_strings_;
	uint64_t default_loader_ = 0;
	uint64_t standalone_loader_ = 0;
	[[nodiscard]] uint64_t findClass(std::string_view descriptor, uint64_t loader) const;
	Result<uint64_t> declareInLoader(std::string_view descriptor, uint64_t super_class, uint64_t loader,
		Construction construction = Construction::Local);
	Result<uint64_t> arrayClass(std::string_view descriptor, uint64_t component);
	std::shared_ptr<ManagedCodeBackend> managed_code_;
	std::function<void()> on_managed_fault_;
	std::optional<Error> managed_error_;
	std::deque<ClassRecord> classes_;
	std::unordered_map<uint64_t, size_t> class_by_object_;
	std::unordered_map<uint64_t, ObjectRecord> objects_;
	void trackManagedObject(uint64_t id, uint64_t guest);
	std::vector<ReferenceTracer> reference_tracers_;
	std::vector<ReferenceVisitor> release_listeners_;
	uint64_t last_managed_id_ = 0;
	uint64_t peak_imported_objects_ = 0;
	uint64_t released_objects_ = 0;
	std::unordered_map<uint64_t, uint64_t> managed_objects_;
	uint64_t managed_application_ = 0;
	uint64_t managed_context_ = 0;
	uint64_t managed_package_context_ = 0;
	uint64_t last_retirements_ = 0;
	size_t collection_threshold_ = kManagedReleaseBatch;
	std::vector<uint64_t> free_object_records_;
	std::unordered_map<uint64_t, std::vector<uint64_t>> free_array_storage_;
	// Last synchronized bytes, keyed by ART object ID. Never keep a guest
	// memory pointer across calls or overwrite Java changes with stale data.
	std::unordered_map<uint64_t, std::vector<uint8_t>> managed_array_bytes_;
	struct ReferenceArray
	{
		uint64_t object;
		std::vector<uint64_t> elements;
	};
	std::deque<ReferenceArray> reference_arrays_;
	std::deque<MethodRecord> methods_;
	std::unordered_map<uint64_t, size_t> method_by_id_;
	std::deque<FieldRecord> fields_;
	std::unordered_map<uint64_t, size_t> field_by_id_;
	std::unordered_map<uint64_t, std::u16string> strings_;
	uint64_t class_class_ = 0;
	uint64_t object_class_ = 0;
	uint64_t string_class_ = 0;
};

} // namespace duckemu::runtime::jni
