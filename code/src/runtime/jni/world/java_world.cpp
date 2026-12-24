// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/world/java_world.hpp"

#include <algorithm>
#include <bit>
#include <array>
#include <charconv>
#include <cstring>
#include <unordered_set>
#include <utility>
#include <vector>

#include "common/log/logger.hpp"
#include "runtime/jni/refs/ref_table.hpp"
#include "runtime/memory/address_space.hpp"

namespace duckemu::runtime::jni
{
namespace
{

constexpr uint64_t kPrimaryLoader = 1;
constexpr uint64_t kContextLoader = 2;
constexpr uint64_t kArenaChunkSize = 0x10000;
constexpr uint64_t kMaxArrayLength = 1u << 24;
constexpr uint32_t kRecordKindClass = 0;
constexpr uint32_t kRecordKindObject = 1;
constexpr uint32_t kRecordKindMethod = 2;
constexpr uint32_t kRecordKindField = 3;
constexpr uint64_t kRecordSize = 16;
constexpr std::string_view kActivityThread = "android/app/ActivityThread";

bool booleanConstant(std::string_view owner, std::string_view name, std::string_view signature)
{
	return owner == "java/lang/Boolean" && (name == "TRUE" || name == "FALSE") &&
		signature == "Ljava/lang/Boolean;";
}

bool declaredMemberQuery(std::string_view name)
{
	return name == "getDeclaredMethod" || name == "getDeclaredMethods" ||
		name == "getDeclaredField" || name == "getDeclaredFields";
}

bool boxedObject(const ManagedValue &value, std::string_view owner)
{
	const auto *object = std::get_if<ManagedObject>(&value);
	return object && object->id && !object->loader_id && object->descriptor == owner &&
		!object->array_length && !object->represented_loader;
}

std::string methodKey(std::string_view name, std::string_view signature, bool is_static)
{
	std::string key;
	key.reserve(name.size() + signature.size() + 4);
	key.append(name);
	key.push_back('\n');
	key.append(signature);
	key.push_back('\n');
	key.push_back(is_static ? '1' : '0');
	return key;
}

std::string fieldKey(std::string_view name, std::string_view signature, bool is_static)
{
	return methodKey(name, signature, is_static);
}

// Decode UTF-8 and the code-unit encodings used by JNI modified UTF-8.
std::u16string utf8ToUtf16(std::string_view text)
{
	std::u16string out;
	out.reserve(text.size());
	size_t index = 0;
	while (index < text.size())
	{
		const uint8_t first = static_cast<uint8_t>(text[index]);
		uint32_t code = 0;
		size_t extra = 0;
		if (first < 0x80)
		{
			code = first;
		}
		else if ((first & 0xE0) == 0xC0)
		{
			code = first & 0x1F;
			extra = 1;
		}
		else if ((first & 0xF0) == 0xE0)
		{
			code = first & 0x0F;
			extra = 2;
		}
		else if ((first & 0xF8) == 0xF0)
		{
			code = first & 0x07;
			extra = 3;
		}
		else
		{
			// Invalid byte: keep it as a replacement character rather than
			// silently dropping data.
			code = 0xFFFD;
		}
		for (size_t i = 1; i <= extra && index + i < text.size(); ++i)
		{
			code = (code << 6) | (static_cast<uint8_t>(text[index + i]) & 0x3F);
		}
		index += 1 + extra;
		if (code <= 0xFFFF)
		{
			out.push_back(static_cast<char16_t>(code));
		}
		else
		{
			code -= 0x10000;
			out.push_back(static_cast<char16_t>(0xD800 + (code >> 10)));
			out.push_back(static_cast<char16_t>(0xDC00 + (code & 0x3FF)));
		}
	}
	return out;
}

std::string utf16ToUtf8(std::u16string_view text, bool modified = false)
{
	std::string out;
	out.reserve(text.size());
	for (size_t index = 0; index < text.size(); ++index)
	{
		uint32_t code = text[index];
		if (!modified && code >= 0xD800 && code <= 0xDBFF && index + 1 < text.size())
		{
			const uint32_t low = text[index + 1];
			if (low >= 0xDC00 && low <= 0xDFFF)
			{
				code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
				++index;
			}
		}
		if (code < 0x80 && (code != 0 || !modified))
		{
			out.push_back(static_cast<char>(code));
		}
		else if (code < 0x800)
		{
			out.push_back(static_cast<char>(0xC0 | (code >> 6)));
			out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
		}
		else if (code < 0x10000)
		{
			out.push_back(static_cast<char>(0xE0 | (code >> 12)));
			out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
		}
		else
		{
			out.push_back(static_cast<char>(0xF0 | (code >> 18)));
			out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
		}
	}
	return out;
}

Result<ApplicationIdentity> readApplicationInfo(ManagedCodeBackend &backend, uint64_t receiver)
{
	constexpr std::string_view owner = "android/content/pm/ApplicationInfo";
	ApplicationIdentity identity{};
	const std::pair<std::string_view, std::string *> fields[] = {
		{ "packageName", &identity.package_name },
		{ "sourceDir", &identity.source_dir },
		{ "publicSourceDir", &identity.public_source_dir },
		{ "dataDir", &identity.data_dir },
		{ "credentialProtectedDataDir", &identity.credential_protected_data_dir },
		{ "deviceProtectedDataDir", &identity.device_protected_data_dir },
		{ "nativeLibraryDir", &identity.native_library_dir },
	};
	for (const auto &[name, destination] : fields)
	{
		auto result = backend.readField(owner, name, "Ljava/lang/String;", receiver);
		if (!result.ok()) return result.error();
		const auto *text = std::get_if<std::u16string>(&result.value());
		if (!text || text->empty())
			return Error{ ErrorCode::EmulationFault, "invalid ART ApplicationInfo." + std::string(name) };
		*destination = utf16ToUtf8(*text);
	}
	auto uid = backend.readField(owner, "uid", "I", receiver);
	if (!uid.ok()) return uid.error();
	const auto *value = std::get_if<uint64_t>(&uid.value());
	if (!value || *value > INT32_MAX)
		return Error{ ErrorCode::EmulationFault, "invalid ART ApplicationInfo.uid" };
	auto process = backend.call("android/os/Process", "myUid", "()I", std::nullopt, {});
	if (!process.ok()) return process.error();
	const auto *actual = std::get_if<uint64_t>(&process.value());
	if (!actual || *actual != *value)
		return Error{ ErrorCode::EmulationFault, "ART ApplicationInfo.uid differs from Process.myUid" };
	identity.uid = static_cast<uint32_t>(*value);
	return identity;
}

constexpr std::pair<ArrayElementKind, char> kPrimitiveArrays[] = {
	{ ArrayElementKind::Boolean, 'Z' }, { ArrayElementKind::Byte, 'B' },
	{ ArrayElementKind::Char, 'C' }, { ArrayElementKind::Short, 'S' },
	{ ArrayElementKind::Int, 'I' }, { ArrayElementKind::Long, 'J' },
	{ ArrayElementKind::Float, 'F' }, { ArrayElementKind::Double, 'D' },
};

char arrayPrimitiveTag(ArrayElementKind kind)
{
	for (const auto &[candidate, tag] : kPrimitiveArrays)
		if (candidate == kind) return tag;
	return '\0';
}

} // namespace

uint64_t arrayElementSize(ArrayElementKind kind)
{
	return kind == ArrayElementKind::Object ? 8 : managedElementWidth(arrayPrimitiveTag(kind));
}

JniArena::JniArena(RuntimeMemory &memory)
	: memory_(memory)
{
}

Result<void> JniArena::initialize()
{
	auto mapped = memory_.map(kArenaChunkSize, PermReadWrite, "jni-arena");
	if (!mapped.ok())
	{
		return mapped.error();
	}
	cursor_ = mapped.value().value();
	end_ = cursor_ + kArenaChunkSize;
	return {};
}

Result<uint64_t> JniArena::allocate(uint64_t size, uint64_t alignment)
{
	if (size == 0)
	{
		size = 8;
	}
	if (alignment == 0)
	{
		alignment = 8;
	}
	uint64_t aligned = (cursor_ + alignment - 1) & ~(alignment - 1);
	if (aligned + size > end_)
	{
		const uint64_t chunk = std::max<uint64_t>(kArenaChunkSize, size);
		auto mapped = memory_.map(chunk, PermReadWrite, "jni-arena");
		if (!mapped.ok())
		{
			return mapped.error();
		}
		cursor_ = mapped.value().value();
		end_ = cursor_ + chunk;
		aligned = (cursor_ + alignment - 1) & ~(alignment - 1);
	}
	cursor_ = aligned + size;
	return aligned;
}

JavaWorld::JavaWorld(RuntimeMemory &memory, RuntimeClock &clock)
	: memory_(memory)
	, clock_(clock)
	, arena_(memory)
	, loaders_(1)
{
}

Result<void> JavaWorld::installDexDeclarations(std::string apk_path, std::function<void()> on_fault)
{
	if (apk_path.empty())
	{
		return Error{ ErrorCode::InvalidArgument, "empty APK path" };
	}
	if (hasDexDeclarations() || managed_code_)
	{
		return Error{ ErrorCode::AlreadyExists, "a class source is already installed" };
	}
	loaders_.emplace_back().dex = std::make_unique<DexDeclarations>(std::move(apk_path));
	default_loader_ = loaders_.size() - 1;
	on_managed_fault_ = std::move(on_fault);
	return {};
}

Result<uint64_t> JavaWorld::addDexLoader(std::string path, uint64_t parent)
{
	if (managed_code_ || parent >= loaders_.size())
	{
		return Error{ ErrorCode::InvalidArgument, "invalid parent loader or active ART backend" };
	}
	auto dex = std::make_unique<DexDeclarations>(std::move(path));
	auto prepared = dex->prepareSupplement();
	if (!prepared.ok()) return prepared.error();
	auto &loader = loaders_.emplace_back();
	loader.parent = parent;
	loader.dex = std::move(dex);
	return loaders_.size() - 1;
}

Result<void> JavaWorld::installSupplement(std::string path, std::function<void()> on_fault,
	BootResolver boot, bool installed)
{
	if (boot && boot_resolver_)
		return Error{ ErrorCode::AlreadyExists, "a boot archive resolver is already installed" };
	auto added = addDexLoader(std::move(path), default_loader_);
	if (!added.ok()) return added.error();
	if (boot) boot_resolver_ = std::move(boot);
	if (!default_loader_ && !installed) standalone_loader_ = added.value();
	default_loader_ = added.value();
	on_managed_fault_ = std::move(on_fault);
	return {};
}

std::optional<uint64_t> JavaWorld::definingLoader(uint64_t class_object) const
{
	const auto *klass = classRecord(class_object);
	while (klass && klass->array_component) klass = classRecord(klass->array_component);
	if (!klass || (klass->source == ClassSource::Managed && !hasManagedScopes())) return std::nullopt;
	return klass->loader;
}

uint64_t JavaWorld::qualifier(uint64_t klass) const
{
	const auto id = definingLoader(klass).value_or(0);
	return hasManagedScopes() && id >= kContextLoader ? id : 0;
}

bool JavaWorld::knownLoader(uint64_t id) const
{
	return id < loaders_.size() && (id != kContextLoader || !managed_code_ || managed_code_->contextDexEnabled());
}

Result<void> JavaWorld::ensureManagedLoader(uint64_t id)
{
	if (knownLoader(id)) return {};
	if (!managed_code_ || !managed_code_->runtimeLoadersEnabled() ||
		id < kFirstDynamicLoader || id >= kFirstDynamicLoader + kManagedLoaderLimit)
		return managedError({ ErrorCode::EmulationFault, "unknown ART class loader" });

	// A child can be exported before its parent. The worker assigns dense,
	// parent-first IDs. Validate the whole prefix before exposing any of it.
	const uint64_t first = std::max<uint64_t>(loaders_.size(), kFirstDynamicLoader);
	std::vector<ManagedLoader> pending;
	for (uint64_t next = first; next <= id; ++next)
	{
		auto info = managed_code_->loaderInfo(next);
		if (!info.ok()) return managedError(info.error());
		const uint64_t parent = info.value().parent;
		if (parent >= next || (parent == kContextLoader && !managed_code_->contextDexEnabled()))
			return managedError({ ErrorCode::EmulationFault, "invalid ART class loader parent" });
		pending.push_back(std::move(info.value()));
	}
	loaders_.resize(id + 1);
	for (size_t i = 0; i < pending.size(); ++i)
	{
		auto &loader = loaders_[first + i];
		loader.parent = pending[i].parent;
		loader.type = std::move(pending[i].type);
	}
	return {};
}

std::string JavaWorld::managedOwner(const ClassRecord &klass) const
{
	return managedName(klass.descriptor, qualifier(klass.object));
}

ManagedClass JavaWorld::classMirror(uint64_t klass) const
{
	const auto name = descriptorOfClass(klass);
	for (const auto &primitive : kPrimitiveClasses)
		if (name == primitive.descriptor) return { std::string(1, primitive.tag) };
	return { name.starts_with('[') ? std::string(name) : "L" + std::string(name) + ";", qualifier(klass) };
}

Result<uint64_t> JavaWorld::classLoaderOf(uint64_t class_object)
{
	if (managed_code_)
	{
		// Keep the actual ART identity so the loader can travel back as a
		// receiver or an argument. Never substitute a local ClassLoader.
		auto value = managed_code_->callClassMethod(classMirror(class_object), "getClassLoader",
			"()Ljava/lang/ClassLoader;", {});
		const auto loader = definingLoader(class_object);
		if (value.ok() && managed_code_->runtimeLoadersEnabled() && loader && *loader)
		{
			const auto *remote = std::get_if<ManagedObject>(&value.value());
			if (!remote || remote->represented_loader != loader)
				return managedError({ ErrorCode::EmulationFault, "ART defining loader mismatch" });
		}
		auto result = importManagedValue(std::move(value), ValueKind::Object);
		if (result.ok() && result.value() && hasManagedScopes() && loader)
			loaders_[*loader].object = result.value();
		return result;
	}
	auto loader = definingLoader(class_object);
	if (!loader) return Error{ ErrorCode::Unsupported, "unknown defining ClassLoader" };
	return loaderObject(*loader);
}

Result<uint64_t> JavaWorld::loaderObject(uint64_t loader)
{
	if (!knownLoader(loader)) return Error{ ErrorCode::InvalidArgument, "unknown class loader" };
	auto &record = loaders_[loader];
	if (!record.object)
	{
		if (managed_code_)
			return Error{ ErrorCode::Unsupported, "ART loader object has not been exported" };
		auto object = allocateObject(findClass(loader == 0 ? "java/lang/BootClassLoader" : "java/lang/ClassLoader", 0));
		if (!object.ok()) return object.error();
		record.object = object.value();
	}
	return record.object;
}

std::optional<uint64_t> JavaWorld::loaderForObject(uint64_t object) const
{
	if (!object) return std::nullopt;
	for (size_t i = 0; i < loaders_.size(); ++i)
	{
		if (loaders_[i].object == object) return i;
	}
	return std::nullopt;
}

Result<void> JavaWorld::installManagedCode(std::shared_ptr<ManagedCodeBackend> backend, std::function<void()> on_fault)
{
	if (!backend)
	{
		return Error{ ErrorCode::InvalidArgument, "null ART backend" };
	}
	if (managed_code_)
	{
		return Error{ ErrorCode::AlreadyExists, "an ART backend is already installed" };
	}
	if (std::any_of(loaders_.begin() + 1, loaders_.end(), [](const Loader &loader) { return loader.object != 0; }) ||
		std::any_of(classes_.begin(), classes_.end(), [](const ClassRecord &klass) {
			return klass.source == ClassSource::ApkDex || klass.source == ClassSource::BootApi ||
				klass.source == ClassSource::FrameworkDex;
		}))
	{
		return Error{ ErrorCode::AlreadyExists, "cannot switch class sources after importing DEX metadata" };
	}
	// Legacy workers have one opaque scope. Keep ID 2 reserved for the
	// optional context input even if a dynamic loader is seen first.
	const bool scoped = backend->contextDexEnabled() || backend->runtimeLoadersEnabled();
	loaders_.resize(1);
	boot_resolver_ = {};
	framework_ = {};
	core_libart_ = {};
	framework_fields_.clear();
	if (scoped)
	{
		// LoadedApk supplies the package loader. Learn its concrete type
		// only when the worker exports that loader's actual object.
		auto &primary = loaders_.emplace_back();
		if (!backend->runtimeLoadersEnabled()) primary.type = "dalvik/system/DexClassLoader";
	}
	if (backend->contextDexEnabled()) loaders_.emplace_back().type = "dalvik/system/DexClassLoader";
	default_loader_ = scoped ? kPrimaryLoader : 0;
	managed_code_ = std::move(backend);
	on_managed_fault_ = std::move(on_fault);
	return {};
}

Result<void> JavaWorld::initialize()
{
	auto arena = arena_.initialize();
	if (!arena.ok())
	{
		return arena.error();
	}

	auto class_record = allocateRecord(kRecordSize, kRecordKindClass);
	if (!class_record.ok())
	{
		return class_record.error();
	}
	class_class_ = class_record.value();
	{
		ClassRecord record;
		record.descriptor = "java/lang/Class";
		record.object = class_class_;
		classes_.push_back(std::move(record));
		class_by_object_[class_class_] = 0;
		loaders_[0].classes["java/lang/Class"] = 0;

		ObjectRecord object;
		object.class_object = class_class_;
		object.is_class = true;
		objects_[class_class_] = std::move(object);
	}

	auto object_record = allocateRecord(kRecordSize, kRecordKindClass);
	if (!object_record.ok())
	{
		return object_record.error();
	}
	object_class_ = object_record.value();
	classes_.front().super_class = object_class_;
	{
		ClassRecord record;
		record.descriptor = "java/lang/Object";
		record.object = object_class_;
		classes_.push_back(std::move(record));
		class_by_object_[object_class_] = 1;
		loaders_[0].classes["java/lang/Object"] = 1;

		ObjectRecord object;
		object.class_object = class_class_;
		object.is_class = true;
		objects_[object_class_] = std::move(object);
	}
	return {};
}

Result<uint64_t> JavaWorld::allocateRecord(uint64_t size, uint32_t kind)
{
	auto address = [&]() -> Result<uint64_t> {
		if (kind == kRecordKindObject && size == kRecordSize && !free_object_records_.empty())
		{
			auto recycled = free_object_records_.back();
			free_object_records_.pop_back();
			return recycled;
		}
		return arena_.allocate(size, 8);
	}();
	if (!address.ok())
	{
		return address.error();
	}
	const uint64_t header[2] = {
		(static_cast<uint64_t>(kind) << 32),
		static_cast<uint64_t>(method_by_id_.size() + field_by_id_.size()),
	};
	auto written = memory_.write(GuestVA{ address.value() }, header, sizeof(header));
	if (!written.ok())
	{
		return written.error();
	}
	return address.value();
}

Result<uint64_t> JavaWorld::declareClass(std::string_view descriptor, std::string_view super_descriptor,
	Construction construction)
{
	const uint64_t parent = super_descriptor.empty() ? 0 : findClass(super_descriptor, 0);
	if (!super_descriptor.empty() && !parent)
	{
		return Error{ ErrorCode::NotFound, "superclass " + std::string(super_descriptor) + " is not declared" };
	}
	return declareInLoader(descriptor, parent, 0, construction);
}

Result<uint64_t> JavaWorld::declareInLoader(std::string_view descriptor, uint64_t super_class, uint64_t loader,
	Construction construction)
{
	auto &definitions = loaders_[loader].classes;
	const auto existing = definitions.find(std::string(descriptor));
	if (existing != definitions.end())
	{
		const auto &record = classes_[existing->second];
		if (record.construction != construction)
			return Error{ ErrorCode::AlreadyExists,
				"class " + std::string(descriptor) + " already declared with a different construction policy" };
		if (record.super_class != super_class)
		{
			return Error{ ErrorCode::AlreadyExists,
				"class " + std::string(descriptor) + " already declared with a different superclass" };
		}
		return record.object;
	}

	if (descriptor == "java/lang/Object" || descriptor == "java/lang/Class")
	{
		return Error{ ErrorCode::AlreadyExists,
			"bootstrap class " + std::string(descriptor) + " is already declared" };
	}
	auto record_address = allocateRecord(kRecordSize, kRecordKindClass);
	if (!record_address.ok())
	{
		return record_address.error();
	}

	ClassRecord record;
	record.descriptor = std::string(descriptor);
	record.object = record_address.value();
	record.super_class = super_class;
	record.construction = construction;
	record.loader = loader;

	ObjectRecord object;
	object.class_object = class_class_;
	object.is_class = true;
	objects_[record.object] = std::move(object);

	const size_t index = classes_.size();
	classes_.push_back(std::move(record));
	class_by_object_[classes_.back().object] = index;
	definitions[std::string(descriptor)] = index;
	if (loader == 0 && descriptor == "java/lang/String")
	{
		string_class_ = classes_.back().object;
	}
	return classes_.back().object;
}

Result<uint64_t> JavaWorld::declareMethod(uint64_t class_object,
	std::string_view name,
	std::string_view signature,
	bool is_static,
	ShimHandler shim)
{
	ClassRecord *klass = classRecord(class_object);
	if (klass == nullptr)
	{
		return Error{ ErrorCode::NotFound, "method declared on an unknown class" };
	}
	MethodSignature parsed;
	if (!parseMethodSignature(signature, &parsed))
	{
		return Error{ ErrorCode::InvalidArgument,
			"malformed method signature " + std::string(signature) };
	}
	const std::string key = methodKey(name, signature, is_static);
	if (klass->methods.find(key) != klass->methods.end())
	{
		return Error{ ErrorCode::AlreadyExists,
			"method " + std::string(name) + std::string(signature) + " is already declared" };
	}
	auto id_address = allocateRecord(kRecordSize, kRecordKindMethod);
	if (!id_address.ok())
	{
		return id_address.error();
	}

	MethodRecord record;
	record.id = id_address.value();
	record.class_object = class_object;
	record.name = std::string(name);
	record.signature = std::string(signature);
	record.parsed = std::move(parsed);
	record.is_static = is_static;
	record.shim = std::move(shim);
	if (is_static && name == "valueOf" && klass->loader == 0 && klass->source == ClassSource::Local)
	{
		record.boxing_factory = std::ranges::any_of(kPrimitiveClasses, [&](const auto &type) {
			return type.tag != 'V' && klass->descriptor == type.wrapper && signature == type.factorySignature();
		});
	}

	const size_t index = methods_.size();
	methods_.push_back(std::move(record));
	method_by_id_[methods_.back().id] = index;
	klass->methods[key] = index;
	return methods_.back().id;
}

Result<uint64_t> JavaWorld::declareField(uint64_t class_object,
	std::string_view name,
	std::string_view signature,
	bool is_static)
{
	ClassRecord *klass = classRecord(class_object);
	if (klass == nullptr)
	{
		return Error{ ErrorCode::NotFound, "field declared on an unknown class" };
	}
	bool valid = false;
	ValueKind kind = ValueKind::Void;
	if (!signature.empty() && (signature.front() == 'L' || signature.front() == '['))
	{
		// Object and array fields carry their full descriptor
		// (Ljava/lang/String;, [Ljava/lang/Object;).
		valid = signature.front() == 'L' ? (signature.size() >= 3 && signature.back() == ';') :
						   (signature.size() >= 2);
		kind = ValueKind::Object;
	}
	else if (signature.size() == 1)
	{
		kind = valueKindOf(signature.front(), &valid);
	}
	if (!valid || kind == ValueKind::Void)
	{
		return Error{ ErrorCode::InvalidArgument,
			"unsupported field signature " + std::string(signature) };
	}
	const std::string key = fieldKey(name, signature, is_static);
	if (klass->fields.find(key) != klass->fields.end())
	{
		return Error{ ErrorCode::AlreadyExists,
			"field " + std::string(name) + " is already declared" };
	}
	auto id_address = allocateRecord(kRecordSize, kRecordKindField);
	if (!id_address.ok())
	{
		return id_address.error();
	}

	FieldRecord record;
	record.id = id_address.value();
	record.class_object = class_object;
	record.name = std::string(name);
	record.signature = std::string(signature);
	record.kind = kind;
	record.is_static = is_static;

	const size_t index = fields_.size();
	fields_.push_back(std::move(record));
	field_by_id_[fields_.back().id] = index;
	klass->fields[key] = index;
	return fields_.back().id;
}

uint64_t JavaWorld::findClass(std::string_view descriptor) const
{
	return findClass(descriptor, default_loader_);
}

uint64_t JavaWorld::findClass(std::string_view descriptor, uint64_t loader) const
{
	const std::string name(descriptor);
	for (;; loader = loaders_[loader].parent)
	{
		const auto &definitions = loaders_[loader].classes;
		if (auto found = definitions.find(name); found != definitions.end()) return classes_[found->second].object;
		if (loader == 0) return 0;
	}
}

Result<uint32_t> JavaWorld::provideBindSnapshot(std::string_view package, std::string_view log)
{
	if (managed_code_ || !isStandaloneDexLoader(default_loader_) || binding_ || findClass(kActivityThread, 0))
		return Error{ ErrorCode::InvalidArgument, "binding requires a fresh standalone DEX loader" };
	if (package.empty() || package.find_first_of(" \t\r\n/") != package.npos ||
		package.find('\0') != package.npos || log.find('\0') != log.npos)
		return Error{ ErrorCode::InvalidArgument, "invalid binding input" };

	// HostAppProcess checks thread identity, currentPackageName and the absence
	// of an Application before printing BIND_ONLY_OK. Never combine sessions.
	const Error invalid{ ErrorCode::InvalidArgument, "incomplete, mixed or inconsistent bind-only log" };
	const std::string expected(package);
	enum class Stage { Thread, Bound, Context, BindOnly, Done };
	auto stage = Stage::Thread;
	BindSnapshot snapshot;
	uint32_t uid = 0;
	bool observed_context = false;
	bool ambiguous_path = false;
	while (!log.empty())
	{
		const auto end = log.find('\n');
		auto line = log.substr(0, end);
		log.remove_prefix(end == log.npos ? log.size() : end + 1);
		if (line.ends_with('\r')) line.remove_suffix(1);
		if (line.starts_with("DUCK_ART_ACTIVITY_THREAD_OK"))
		{
			constexpr std::string_view head = "DUCK_ART_ACTIVITY_THREAD_OK uid=";
			if (stage != Stage::Thread || !line.starts_with(head)) return invalid;
			line.remove_prefix(head.size());
			const auto parsed = std::from_chars(line.data(), line.data() + line.size(), uid);
			if (parsed.ec != std::errc{} || uid > INT32_MAX || line.substr(parsed.ptr - line.data()) !=
				" process=" + expected + " appProcess=" + expected) return invalid;
			stage = Stage::Bound;
		}
		else if (line.starts_with("DUCK_ART_BOUND_APPLICATION_OK"))
		{
			if (stage != Stage::Bound || line != "DUCK_ART_BOUND_APPLICATION_OK") return invalid;
			stage = Stage::Context;
		}
		else if (stage == Stage::Context && line.starts_with("DUCK_ART_PM_CALL=notifyDexLoad "))
		{
			// Only a single base archive in the initial package loader is identifiable.
			const auto prefix = "DUCK_ART_PM_CALL=notifyDexLoad package=" + expected + " contexts={";
			constexpr std::string_view suffix = "=PCL[]} isa=arm64";
			if (!snapshot.code_path.empty() || !line.starts_with(prefix) || !line.ends_with(suffix) ||
				line.size() <= prefix.size() + suffix.size())
			{
				ambiguous_path = true;
				continue;
			}
			auto path = line.substr(prefix.size(), line.size() - prefix.size() - suffix.size());
			if (!path.starts_with("/data/app/") || !path.ends_with("/base.apk") ||
				path.find_first_of(" ,{}[]") != path.npos || path.find("/../") != path.npos ||
				path.find("/./") != path.npos || path.find("//") != path.npos)
				ambiguous_path = true;
			else
			{
				const auto parent = path.substr(0, path.size() - std::string_view("/base.apk").size());
				const auto directory = parent.substr(parent.rfind('/') + 1);
				if (!directory.starts_with(expected + "-")) ambiguous_path = true;
				else snapshot.code_path = path;
			}
		}
		else if (line.starts_with("DUCK_ART_CONTEXT_OK"))
		{
			const auto head = "DUCK_ART_CONTEXT_OK package=" + expected + " dataDir=/";
			constexpr std::string_view key = " currentPackage=";
			const auto split = line.find(' ', head.size());
			if (stage != Stage::Context || !line.starts_with(head) || split == line.npos ||
				split == head.size() || !line.substr(split).starts_with(key)) return invalid;
			snapshot.package = line.substr(split + key.size());
			if (snapshot.package != package) return invalid;
			stage = Stage::BindOnly;
		}
		else if (line.starts_with("DUCK_ART_BIND_ONLY_OK"))
		{
			if (stage != Stage::BindOnly || line != "DUCK_ART_BIND_ONLY_OK") return invalid;
			stage = Stage::Done;
		}
		else if (stage == Stage::Done && line == "DUCK_ART_LIBRARY_INPUT_RETURN context")
			observed_context = true;
		else if (line.starts_with("DUCK_ART_APPLICATION_ATTACHED=") ||
			line.starts_with("DUCK_ART_APPLICATION_ONCREATE_OK")) return invalid;
	}
	if (stage != Stage::Done) return invalid;
	if (!observed_context || ambiguous_path) snapshot.code_path.clear();
	binding_ = std::move(snapshot);
	return uid;
}

bool JavaWorld::isSnapshotReference(uint64_t object) const
{
	if (!object || !binding_) return false;
	const auto *entry = objectRecord(object);
	return object == binding_->thread || object == binding_->context || (entry && entry->archive_read_only);
}

Result<void> JavaWorld::bindActivityThread(uint64_t owner)
{
	const auto field_id = findField(owner, "sCurrentActivityThread", "Landroid/app/ActivityThread;", true);
	const auto thread_id = findMethod(owner, "currentActivityThread", "()Landroid/app/ActivityThread;", true);
	const auto package_id = findMethod(owner, "currentPackageName", "()Ljava/lang/String;", true);
	auto matches = [&](uint64_t id) {
		const auto *entry = method(id);
		return entry && entry->class_object == owner && entry->dex_non_native && !entry->shim && !entry->native_address;
	};
	if (!field_id || field(field_id)->class_object != owner || !field(field_id)->declaration_only ||
		!matches(thread_id) || !matches(package_id))
		return Error{ ErrorCode::Unsupported, "ROM lacks the recorded ActivityThread binding declarations" };

	// The reference represents only the identity observed at the bind boundary.
	// Never import a foreign JNI address or give unknown fields default values.
	auto reference = allocateObjectRecord(owner, 0);
	if (!reference.ok()) return reference.error();
	binding_->thread = reference.value();
	classRecord(owner)->static_values.emplace(field_id, binding_->thread);
	methods_[method_by_id_.at(thread_id)].shim = [owner, field_id](JavaWorld &world, InvokeContext &) {
		return world.readStaticField(owner, field_id);
	};
	methods_[method_by_id_.at(package_id)].shim = [](JavaWorld &world, InvokeContext &) {
		return world.boundPackageName();
	};
	return {};
}

Result<uint64_t> JavaWorld::boundPackageName()
{
	if (!binding_->package_string)
	{
		auto name = newString(binding_->package);
		if (!name.ok()) return name.error();
		binding_->package_string = name.value();
	}
	return binding_->package_string;
}

void JavaWorld::provideProcessData(std::unordered_map<std::string, std::string> properties, uint32_t uid)
{
	process_data_ = ProcessData{ std::move(properties), uid };
}

void JavaWorld::bindProcessQuery(std::string_view owner, MethodRecord &entry)
{
	if (!entry.is_static || !entry.dex_non_native) return;
	if (owner == "android/os/SystemProperties" && entry.name == "get" &&
		entry.signature == "(Ljava/lang/String;)Ljava/lang/String;")
	{
		entry.shim = [](JavaWorld &world, InvokeContext &call) -> Result<uint64_t> {
			if (call.args.size() != 1 || !call.args.front())
				return Error{ ErrorCode::InvalidArgument, "SystemProperties.get requires a non-null key" };
			auto key = world.stringUtf8(call.args.front());
			if (!key.ok()) return key.error();
			auto &data = *world.process_data_;
			const auto found = data.properties.find(key.value());
			if (found != data.properties.end() && !found->second.empty())
				return world.newString(found->second);
			// Android 15 native_get(key) passes the same empty String literal as default.
			if (!data.empty_string)
			{
				auto empty = world.newString("");
				if (!empty.ok()) return empty.error();
				data.empty_string = empty.value();
			}
			return data.empty_string;
		};
	}
	else if (owner == "android/os/Process" && entry.name == "isIsolated" && entry.signature == "()Z")
	{
		entry.shim = [](JavaWorld &world, InvokeContext &) -> Result<uint64_t> {
			// AOSP 15 UserHandle.getAppId and Process.isIsolatedUid. App zygote
			// IDs (90000..98999) and isolated IDs (99000..99999) are contiguous.
			const auto app_id = world.process_data_->uid % 100000;
			return uint64_t{ app_id >= 90000 };
		};
	}
}

Result<void> JavaWorld::importDexMembers(uint64_t owner, const DexClass &definition)
{
	for (const auto &method : definition.methods)
	{
		auto id = declareMethod(owner, method.name, method.signature, method.is_static, {});
		if (!id.ok()) return id.error();
		auto &entry = methods_[method_by_id_.at(id.value())];
		entry.dex_non_native = !method.is_native;
		if (process_data_ && classRecord(owner)->source == ClassSource::FrameworkDex)
			bindProcessQuery(descriptorOfClass(owner), entry);
	}
	for (const auto &field : definition.fields)
	{
		auto id = declareField(owner, field.name, field.signature, field.is_static);
		if (!id.ok()) return id.error();
		auto &entry = fields_[field_by_id_.at(id.value())];
		entry.declaration_only = true;
		entry.writable_dex_string = field.is_static && !field.is_final && !field.is_volatile &&
			field.signature == "Ljava/lang/String;" && isStandaloneDexLoader(classRecord(owner)->loader);
	}
	if (binding_ && classRecord(owner)->source == ClassSource::FrameworkDex &&
		descriptorOfClass(owner) == kActivityThread)
		return bindActivityThread(owner);
	return {};
}

Result<std::optional<DexClass>> JavaWorld::lookupBootClass(std::string_view name)
{
	if (!hasDexDeclarations()) return std::optional<DexClass>{};
	if (auto api = DexDeclarations::lookupBoot(name)) return api;
	if (!boot_resolver_) return std::optional<DexClass>{};

	BootArchive *archive;
	std::string_view relative;
	if (name.starts_with("android/") || name.starts_with("com/android/internal/"))
	{
		archive = &framework_;
		relative = "system/framework/framework.jar";
	}
	else if (name.starts_with("dalvik/system/"))
	{
		archive = &core_libart_;
		relative = "apex/com.android.art/javalib/core-libart.jar";
	}
	else return std::optional<DexClass>{};

	// A missing archive is local to its namespace. A malformed one must
	// propagate its error rather than delegate to the application loader.
	if (!archive->resolved)
	{
		auto path = boot_resolver_(relative);
		if (!path.ok()) return path.error();
		if (!path.value().empty()) archive->dex = std::make_unique<DexDeclarations>(std::move(path).value());
		archive->resolved = true;
	}
	if (!archive->dex) return std::optional<DexClass>{};
	auto prepared = archive->dex->prepareSupplement();
	if (!prepared.ok()) return prepared.error();
	return archive->dex->lookup(name);
}

Result<uint64_t> JavaWorld::resolveClass(std::string_view descriptor)
{
	return resolveClass(descriptor, default_loader_);
}

Result<uint64_t> JavaWorld::resolveClass(std::string_view descriptor, uint64_t loader, bool own_only)
{
	return resolveHierarchy(descriptor, loader, own_only, nullptr);
}

Result<uint64_t> JavaWorld::resolveHierarchy(std::string_view descriptor, uint64_t loader, bool own_only,
	const ClassRecord *child)
{
	if (!knownLoader(loader)) return Error{ ErrorCode::InvalidArgument, "unknown class loader" };
	if (hasManagedScopes() && descriptor.find(':') != descriptor.npos)
		return Error{ ErrorCode::InvalidArgument, "invalid JNI class name" };
	if (descriptor.empty() || descriptor.front() == '[') return findClass(descriptor, loader);

	// Find an already defined class first, then delegate parent first. A
	// superclass is resolved in the defining loader of its child. Delay
	// publication until the entire superclass chain has been located.
	struct Definition
	{
		std::string name;
		DexClass data;
		uint64_t loader;
	};
	std::vector<Definition> hierarchy;
	std::vector<uint64_t> chain;
	std::string current(descriptor);
	uint64_t resolved = 0;
	while (!current.empty())
	{
		if (std::any_of(hierarchy.begin(), hierarchy.end(), [&current, loader](const Definition &entry) {
				return entry.loader == loader && entry.name == current;
			}))
		{
			return managedError({ ErrorCode::EmulationFault, "cyclic class hierarchy at " + current });
		}
		// During delegation each loader first checks its own definitions.
		// A parent that defined the class directly must take precedence over
		// a grandparent that also has it. Probe sources on the way back.
		chain.clear();
		for (uint64_t id = loader;; id = loaders_[id].parent)
		{
			const auto &local = loaders_[id].classes;
			if (auto cached = local.find(current); cached != local.end())
			{
				resolved = classes_[cached->second].object;
				break;
			}
			chain.push_back(id);
			if (!id || own_only) break;
		}
		if (resolved) break;
		own_only = false;
		std::optional<DexClass> definition;
		for (auto it = chain.rbegin(); it != chain.rend(); ++it)
		{
			if (managed_code_)
			{
				auto parent = managed_code_->lookupClass(hasManagedScopes() ?
					std::to_string(*it) + ":" + current : current);
				if (!parent.ok()) return managedError(parent.error());
				if (parent.value()) definition.emplace().parent = std::move(*parent.value());
			}
			else if (*it == 0)
			{
				auto boot = lookupBootClass(current);
				if (!boot.ok()) return managedError(boot.error());
				definition = std::move(boot).value();
			}
			else
			{
				auto found = loaders_[*it].dex->lookup(current);
				if (!found.ok()) return managedError(found.error());
				definition = std::move(found).value();
			}
			if (definition)
			{
				loader = *it;
				break;
			}
		}
		if (!definition)
		{
			if (hierarchy.empty()) return uint64_t{ 0 };
			return managedError({ ErrorCode::NotFound,
				std::string(managed_code_ ? "ART" : "DEX") + " superclass not found: " + current });
		}
		hierarchy.push_back({ std::move(current), std::move(*definition), loader });
		current = hierarchy.back().data.parent;
	}
	// A cached definition ends the lookup above. Check the edge back to an
	// existing local child before publishing any newly discovered ancestors.
	if (child)
	{
		for (uint64_t id = resolved; id != object_class_;)
		{
			if (!id)
				return managedError({ ErrorCode::EmulationFault, "incomplete ART superclass chain for " +
					child->descriptor });
			auto base = runtimeSuperclass(id);
			if (!base.ok()) return base.error();
			id = base.value();
		}
	}
	for (auto entry = hierarchy.rbegin(); entry != hierarchy.rend(); ++entry)
	{
		auto declared = declareInLoader(entry->name, resolved, entry->loader);
		if (!declared.ok()) return managedError(declared.error());
		resolved = declared.value();
		auto &source = classRecord(resolved)->source;
		if (managed_code_)
		{
			source = ClassSource::Managed;
		}
		else
		{
			source = entry->loader ? ClassSource::ApkDex :
				entry->data.boot_api ? ClassSource::BootApi : ClassSource::FrameworkDex;
			auto &klass = classes_.back();
			klass.is_interface = entry->data.is_interface;
			klass.interfaces = std::move(entry->data.interfaces);
			auto imported = importDexMembers(resolved, entry->data);
			if (!imported.ok())
			{
				// No callbacks are made during import. Only this class can own
				// trailing records. Keep earlier complete ancestors intact.
				while (!methods_.empty() && methods_.back().class_object == resolved)
				{
					method_by_id_.erase(methods_.back().id);
					methods_.pop_back();
				}
				while (!fields_.empty() && fields_.back().class_object == resolved)
				{
					field_by_id_.erase(fields_.back().id);
					fields_.pop_back();
				}
				if (string_class_ == resolved) string_class_ = 0;
				objects_.erase(resolved);
				class_by_object_.erase(resolved);
				loaders_[klass.loader].classes.erase(klass.descriptor);
				classes_.pop_back();
				return managedError(imported.error());
			}
		}
	}
	return resolved;
}

Result<uint64_t> JavaWorld::findArrayClass(std::string_view descriptor)
{
	return findArrayClass(descriptor, default_loader_);
}

Result<uint64_t> JavaWorld::findArrayClass(std::string_view descriptor, uint64_t loader,
	ArrayLookup *lookup)
{
	if (lookup) *lookup = {};
	if (!knownLoader(loader)) return Error{ ErrorCode::InvalidArgument, "unknown class loader" };
	if (descriptor.size() < 2 || descriptor.front() != '[')
	{
		return Error{ ErrorCode::NotFound,
			"not an array descriptor: " + std::string(descriptor) };
	}
	// A descriptor is one or more '[' followed by a field type. A malformed
	// tail is NotFound, never a synthetic class: a target that asks for an
	// array of a class it never declared must see the same failure it would
	// see on a device.
	size_t index = 0;
	while (index < descriptor.size() && descriptor[index] == '[')
	{
		++index;
	}
	if (index > 255 || index == descriptor.size())
	{
		return Error{ ErrorCode::NotFound,
			"invalid array dimensions: " + std::string(descriptor) };
	}
	uint64_t component = 0;
	const char tag = descriptor[index];
	if (tag == 'L')
	{
		if (descriptor.back() != ';' || descriptor.size() < index + 3)
		{
			return Error{ ErrorCode::NotFound,
				"malformed object array descriptor: " + std::string(descriptor) };
		}
		const std::string_view element = descriptor.substr(index);
		const std::string_view element_class = element.substr(1, element.size() - 2);
		if (element_class.front() == '/' || element_class.back() == '/' ||
			element_class.find("//") != std::string_view::npos ||
			element_class.find_first_of("[.;") != std::string_view::npos ||
			element_class.find('\0') != std::string_view::npos)
			return Error{ ErrorCode::NotFound, "invalid array element name" };
		auto resolved = resolveClass(element_class, loader);
		if (!resolved.ok())
		{
			if (lookup) lookup->resolution_failed = true;
			return resolved.error();
		}
		component = resolved.value();
		if (component == 0)
		{
			if (lookup) lookup->missing_component = element_class;
			return Error{ ErrorCode::NotFound,
				"array element class is not declared: " + std::string(element_class) };
		}
	}
	else if (!tag || std::strchr("ZBCSIJFD", tag) == nullptr || index + 1 != descriptor.size())
	{
		return Error{ ErrorCode::NotFound,
			"malformed array descriptor: " + std::string(descriptor) };
	}

	while (index > 0)
	{
		auto array = arrayClass(descriptor.substr(--index), component);
		if (!array.ok()) return array.error();
		component = array.value();
	}
	return component;
}

Result<uint64_t> JavaWorld::arrayClass(std::string_view descriptor, uint64_t component)
{
	// A primitive array belongs to the bootstrap scope. Other array types
	// have the same defining loader as their immediate component.
	const auto *element = classRecord(component);
	auto array = declareInLoader(descriptor, object_class_, element ? element->loader : 0);
	if (!array.ok()) return array.error();
	classRecord(array.value())->array_component = component;
	return array.value();
}

uint64_t JavaWorld::findMethod(uint64_t class_object,
	std::string_view name,
	std::string_view signature,
	bool is_static) const
{
	const std::string key = methodKey(name, signature, is_static);
	for (uint64_t current = class_object; current != 0;)
	{
		const ClassRecord *klass = classRecord(current);
		if (klass == nullptr)
		{
			return 0;
		}
		const auto found = klass->methods.find(key);
		if (found != klass->methods.end())
		{
			return methods_[found->second].id;
		}
		if (name == "<init>" || name == "<clinit>") break;
		current = klass->super_class;
	}
	return 0;
}

Result<uint64_t> JavaWorld::resolveMethod(uint64_t class_object, std::string_view name,
	std::string_view signature, bool is_static, bool *managed_miss)
{
	if (managed_miss) *managed_miss = false;
	const uint64_t existing = findMethod(class_object, name, signature, is_static);
	const ClassRecord *klass = classRecord(class_object);
	MethodSignature parsed;
	if (klass == nullptr || !managed_code_) return existing;
	if (existing)
	{
		const auto *inherited = method(existing);
		// A host implementation inherited from a local base may hide a Java override.
		if (is_static || klass->source != ClassSource::Managed || !inherited->shim ||
			classRecord(inherited->class_object)->source != ClassSource::Local) return existing;
	}
	if (!parseMethodSignature(signature, &parsed)) return existing;
	// Constructors are never inherited. For opted-in classes the exact owner
	// and signature suffice, even when the local model omits a base class.
	const bool constructing = name == "<init>";
	if (constructing)
	{
		if (is_static || parsed.result != ValueKind::Void ||
			(klass->source != ClassSource::Managed && klass->construction == Construction::Local))
			return uint64_t{ 0 };
	}
	else if (klass->construction == Construction::ArtWithHierarchy)
	{
		auto parent = runtimeSuperclass(class_object);
		if (!parent.ok()) return parent.error();
	}
	else if (klass->source != ClassSource::Managed)
	{
		auto parent = managed_code_->lookupClass(klass->descriptor);
		if (!parent.ok())
		{
			return managedError(parent.error());
		}
		if (!parent.value() || *parent.value() != descriptorOfClass(klass->super_class))
		{
			return uint64_t{ 0 };
		}
	}
	const auto scope = qualifier(class_object);
	const auto descriptor = managedName(klass->descriptor, scope);
	auto found = managed_code_->hasMethod(descriptor, name, signature, is_static);
	if (!found.ok() && found.error().code != ErrorCode::Unsupported)
		return managedError(found.error());
	if (!found.ok() || !found.value())
	{
		if (existing) return existing;
		// Native declarations may only be imported on ART-owned classes.
		if (klass->source != ClassSource::Managed) return uint64_t{ 0 };
		auto native = importNativeMethod(*klass, name, signature, is_static);
		if (managed_miss && found.ok() && native.ok() && !native.value()) *managed_miss = true;
		return native;
	}

	auto declared = declareMethod(class_object, name, signature, is_static, {});
	if (!declared.ok()) return managedError(declared.error());
	auto &record = methods_[method_by_id_.at(declared.value())];
	record.managed_constructor = constructing;
	record.managed_instance = !is_static && !constructing;
	record.shim = [id = record.id](JavaWorld &world, InvokeContext &call) {
		return world.invokeManaged(*world.method(id), call);
	};
	return declared;
}

// Internal resolution and parent-loader probes must stay side-effect free.
// Only the JNI entry point asks ART to construct the pending throwable.
Result<uint64_t> JavaWorld::lookupException(std::string_view descriptor, std::string_view message, uint32_t tid)
{
	auto type = resolveClass(descriptor, 0);
	if (!type.ok()) return type.error();
	if (!type.value()) return Error{ ErrorCode::NotFound, "ART lacks " + std::string(descriptor) };
	if (!managed_code_ && standalone_loader_ && descriptor == "java/lang/ClassNotFoundException" &&
		classRecord(type.value())->source == ClassSource::BootApi)
	{
		// The fast class-miss path in ART's ClassLinker carries the binary name.
		// Model the exception and its message, without synthesizing a Java stack.
		const auto base = findClass("java/lang/Throwable", 0);
		if (!base || classRecord(base)->source != ClassSource::BootApi || !isAssignableFrom(base, type.value()))
			return Error{ ErrorCode::Unsupported, "incomplete class lookup exception hierarchy" };
		auto detail = findField(base, "detailMessage", "Ljava/lang/String;", false);
		if (!detail)
		{
			auto field = declareField(base, "detailMessage", "Ljava/lang/String;", false);
			if (!field.ok()) return field.error();
			detail = field.value();
			auto getter = declareMethod(base, "getMessage", "()Ljava/lang/String;", false,
				[detail](JavaWorld &world, InvokeContext &call) {
					return world.readInstanceField(call.receiver, detail);
				});
			if (!getter.ok()) return getter.error();
		}
		auto text = newString(message);
		if (!text.ok()) return text.error();
		auto object = allocateObjectRecord(type.value(), 0);
		if (!object.ok()) return object.error();
		auto written = writeInstanceField(object.value(), detail, text.value());
		if (!written.ok()) return written.error();
		return object.value();
	}
	auto ctor = resolveMethod(type.value(), "<init>", "(Ljava/lang/String;)V", false);
	if (!ctor.ok()) return ctor.error();
	const auto *record = method(ctor.value());
	if (!record || !record->managed_constructor)
		return Error{ ErrorCode::NotFound, "ART lacks " + std::string(descriptor) + "(String)" };
	// Pass the message by value instead of allocating a local String in the JNI arena.
	const std::array<ManagedValue, 1> arguments{ utf8ToUtf16(message) };
	InvokeContext call;
	call.tid = tid;
	auto object = invokeManaged(*record, call, arguments);
	if (!object.ok()) return object.error();
	return call.thrown ? call.thrown : object.value();
}

Result<uint64_t> JavaWorld::invokeManaged(const MethodRecord &target, InvokeContext &call)
{
	if (call.args.size() != target.parsed.args.size() || (target.name == "<init>" && call.receiver))
		return managedError({ ErrorCode::InvalidArgument, "invalid ART invocation arguments" });
	std::vector<ManagedValue> arguments;
	arguments.reserve(call.args.size());
	for (size_t i = 0; i < call.args.size(); ++i)
	{
		auto argument = exportManagedArgument(call.args[i], target.parsed.args[i]);
		if (!argument.ok())
		{
			return managedError(argument.error());
		}
		arguments.push_back(std::move(argument).value());
	}
	return invokeManaged(target, call, arguments);
}

Result<uint64_t> JavaWorld::invokeManaged(const MethodRecord &target, InvokeContext &call,
	std::span<const ManagedValue> arguments)
{
	const auto scope = qualifier(target.class_object);
	const auto descriptor = managedOwner(*classRecord(target.class_object));
	const bool constructing = target.name == "<init>";
	std::optional<uint64_t> receiver;
	const bool mirror = !target.is_static && descriptor == "java/lang/Class" && isClassObject(call.receiver);
	if (!target.is_static && !constructing && !mirror)
	{
		const ObjectRecord *object = objectRecord(call.receiver);
		if (object == nullptr || object->managed_id == 0)
		{
			return managedError({ ErrorCode::InvalidArgument, "ART call requires an ART receiver" });
		}
		receiver = object->managed_id;
	}
	auto uploaded = syncManagedArrays(true);
	if (!uploaded.ok()) return uploaded.error();
	const auto prior_id = last_managed_id_;
	auto result = [&]() {
		if (constructing) return managed_code_->construct(descriptor, target.signature, arguments);
		if (mirror) return managed_code_->callClassMethod(
			classMirror(call.receiver), target.name, target.signature, arguments);
		return managed_code_->call(descriptor, target.name, target.signature, receiver, arguments);
	}();
	// Exceptions transport a Java result too. Preserve writes that
	// happened before the throw, including through retained aliases.
	if (!result.ok()) return managedError(result.error());
	auto downloaded = syncManagedArrays(false);
	if (!downloaded.ok()) return downloaded.error();
	if (constructing)
	{
		// A nested callback can already have imported the receiver published by
		// this constructor. Only identities predating the call are invalid.
		if (!std::holds_alternative<ManagedThrow>(result.value()))
		{
			const auto *remote = std::get_if<ManagedObject>(&result.value());
			if (!remote)
				return managedError({ ErrorCode::EmulationFault, "ART constructor did not return an object" });
			if (managedName(remote->descriptor, remote->loader_id) != descriptor)
				return managedError({ ErrorCode::EmulationFault, "ART constructor returned a different class" });
			if (remote->id <= prior_id)
				return managedError({ ErrorCode::EmulationFault, "ART constructor reused an object ID" });
		}
		return importManagedValue(std::move(result), ValueKind::Object, &call);
	}
	if (target.boxing_factory && !std::holds_alternative<ManagedThrow>(result.value()) &&
		!boxedObject(result.value(), descriptor))
		return managedError({ ErrorCode::EmulationFault, "ART valueOf returned an invalid wrapper" });
	const auto result_type = std::string_view(target.signature).substr(target.signature.rfind(')') + 1);
	// A missing member throws. A normal result is a bootstrap member or
	// a non-null array of members, independent of the declaring loader.
	if (mirror && declaredMemberQuery(target.name) && !std::holds_alternative<ManagedThrow>(result.value()))
	{
		const auto *member = std::get_if<ManagedObject>(&result.value());
		const bool array = result_type.starts_with('[');
		const auto expected = array ? result_type : result_type.substr(1, result_type.size() - 2);
		if (!member || !member->id || member->loader_id || member->represented_loader ||
			member->array_length.has_value() != array || member->descriptor != expected)
			return managedError({ ErrorCode::EmulationFault, "invalid ART result for Class." + target.name });
	}
	return importManagedValue(std::move(result), target.parsed.result, &call, result_type, scope);
}

Result<uint64_t> JavaWorld::constructObject(const MethodRecord &ctor, InvokeContext &call)
{
	const auto *klass = classRecord(ctor.class_object);
	if (!klass || ctor.name != "<init>" || ctor.is_static || ctor.parsed.result != ValueKind::Void ||
		ctor.native_address || !ctor.shim || call.receiver || call.args.size() != ctor.parsed.args.size())
		return Error{ ErrorCode::InvalidArgument, "invalid Java constructor invocation" };

	// Choose before allocating. The local method ID and shim can predate ART.
	if (managed_code_ && (ctor.managed_constructor || klass->construction != Construction::Local))
		return invokeManaged(ctor, call);

	auto object = allocateObject(ctor.class_object);
	if (!object.ok()) return object.error();
	call.receiver = object.value();
	auto result = ctor.shim(*this, call);
	if (!result.ok()) return result.error();
	return call.thrown ? uint64_t{ 0 } : object.value();
}

Result<uint64_t> JavaWorld::invokeShim(const MethodRecord &target, InvokeContext &call)
{
	const MethodRecord *selected = &target;
	const auto *receiver = managed_code_ && !target.is_static ? objectRecord(call.receiver) : nullptr;
	const bool imported = receiver && receiver->managed_id;
	if (imported && receiver->class_object != target.class_object &&
		classRecord(target.class_object)->source == ClassSource::Local)
	{
		auto resolved = resolveMethod(receiver->class_object, target.name, target.signature, false);
		if (!resolved.ok()) return resolved.error();
		selected = method(resolved.value());
	}
	if (!selected || !selected->shim || selected->managed_constructor)
		return Error{ ErrorCode::Unsupported, "method has no callable Java implementation" };

	// A Class mirror has no managed object ID. Ask its defining runtime for
	// declared members even when no JNI lookup has imported those members.
	if (managed_code_ && selected->class_object == class_class_ && declaredMemberQuery(selected->name))
	{
		const auto *type = classRecord(call.receiver);
		if (type && (type->source == ClassSource::Managed || type->descriptor.starts_with("java/")))
			return invokeManaged(*selected, call);
	}

	// Let the configured runtime decide which boxed values share an identity.
	if (managed_code_ && selected->boxing_factory) return invokeManaged(*selected, call);

	// Class identity and jmethodID can be shared by a local object and a live
	// ART object. Only the receiver tells us which side owns the instance state.
	// Keep VM identity operations and registered loader lookups in JavaWorld.
	if (imported && selected->class_object != object_class_ && selected->name != "<init>" &&
		classRecord(selected->class_object)->source == ClassSource::Local && !loaderForObject(call.receiver))
	{
		if (!selected->managed_instance)
		{
			const auto owner = managedOwner(*classRecord(selected->class_object));
			auto found = managed_code_->hasMethod(owner, selected->name, selected->signature, false);
			if (!found.ok()) return managedError(found.error());
			if (!found.value())
				return managedError({ ErrorCode::Unsupported, "ART receiver method unavailable: " +
					owner + "." + selected->name + selected->signature });
			methods_[method_by_id_.at(selected->id)].managed_instance = true;
		}
		return invokeManaged(*selected, call);
	}
	return selected->shim(*this, call);
}

Result<void> JavaWorld::transferArray(uint64_t id, const ObjectRecord &record,
	std::vector<uint8_t> &snapshot, bool upload)
{
	std::array<uint8_t, kManagedArrayChunk> storage;
	for (size_t offset = 0; offset < snapshot.size();)
	{
		const size_t count = std::min(storage.size(), snapshot.size() - offset);
		auto bytes = std::span(storage).first(count);
		auto *last = snapshot.data() + offset;
		const GuestVA address{ record.array_storage + offset };
		auto read = upload ? memory_.read(address, bytes.data(), count) :
			managed_code_->readPrimitiveArray(id, offset, bytes);
		if (!read.ok()) return read.error();
		if (std::memcmp(last, bytes.data(), count) != 0)
		{
			if (record.array_kind == ArrayElementKind::Boolean &&
				std::any_of(bytes.begin(), bytes.end(), [](uint8_t value) { return value > 1; }))
				return Error{ ErrorCode::InvalidArgument, "noncanonical Java boolean array element" };
			auto write = upload ? managed_code_->writePrimitiveArray(id, offset, bytes) :
				memory_.write(address, bytes.data(), count);
			if (!write.ok()) return write.error();
			std::memcpy(last, bytes.data(), count);
		}
		offset += count;
	}
	return {};
}

Result<void> JavaWorld::syncReferenceArrays(bool upload, size_t first)
{
	// Importing or exporting a nested array appends its shell. A deque keeps
	// the current snapshot stable while walking the graph without recursion.
	for (size_t a = first; a < reference_arrays_.size(); ++a)
	{
		auto &[object, snapshot] = reference_arrays_[a];
		const auto id = objects_.at(object).managed_id;
		for (size_t i = 0; i < snapshot.size(); ++i)
		{
			auto current = readArrayElement(object, i);
			if (!current.ok()) return managedError(current.error());
			if (upload)
			{
				if (snapshot[i] == current.value()) continue;
				auto argument = exportManagedArgument(current.value(), ValueKind::Object);
				if (!argument.ok()) return managedError(argument.error());
				auto written = managed_code_->writeReferenceElement(id, i, argument.value());
				if (!written.ok()) return managedError(written.error());
				snapshot[i] = current.value();
				continue;
			}
			auto value = managed_code_->readReferenceElement(id, i);
			if (!value.ok()) return managedError(value.error());
			// Strings use value transport. Reuse unchanged elements instead of
			// allocating another local String on each round trip.
			if (const auto *text = std::get_if<std::u16string>(&value.value()))
			{
				auto found = strings_.find(current.value());
				if (found != strings_.end() && found->second == *text)
				{
					snapshot[i] = current.value();
					continue;
				}
			}
			auto imported = importReference(value.value());
			if (!imported.ok()) return imported.error();
			if (current.value() != imported.value())
			{
				auto written = writeArrayElement(object, i, imported.value());
				if (!written.ok()) return managedError(written.error());
			}
			snapshot[i] = imported.value();
		}
	}
	return {};
}

Result<void> JavaWorld::syncManagedArrays(bool upload)
{
	// Upload references first to discover new primitive arrays. On download
	// importArray fills newly discovered primitive arrays as they are bound.
	if (upload)
	{
		auto refs = syncReferenceArrays(true);
		if (!refs.ok()) return refs.error();
	}
	for (auto &[id, snapshot] : managed_array_bytes_)
	{
		auto mapped = managed_objects_.find(id);
		const auto *record = mapped == managed_objects_.end() ? nullptr : objectRecord(mapped->second);
		if (!record || record->managed_id != id || !record->is_array ||
			record->array_kind == ArrayElementKind::Object ||
			record->array_length * arrayElementSize(record->array_kind) != snapshot.size())
			return managedError({ ErrorCode::EmulationFault, "inconsistent managed array binding" });
		auto result = transferArray(id, *record, snapshot, upload);
		if (!result.ok()) return managedError(result.error());
	}
	if (!upload) return syncReferenceArrays(false);
	return {};
}

Result<uint64_t> JavaWorld::importArray(const ManagedObject &remote)
{
	if (remote.descriptor.size() < 2 || !remote.descriptor.starts_with('[') || !remote.array_length)
		return managedError({ ErrorCode::EmulationFault, "invalid ART array descriptor" });
	const char tag = remote.descriptor[1];
	const bool refs = tag == '[' || tag == 'L';
	const uint64_t width = managedElementWidth(tag);
	const uint64_t length = *remote.array_length;
	if (refs ? length > kManagedReferenceLimit :
		(!width || remote.descriptor.size() != 2 || length > kManagedArrayBytes / width))
		return managedError({ ErrorCode::EmulationFault, "invalid ART array type or length" });
	auto existing = managed_objects_.find(remote.id);
	if (existing != managed_objects_.end())
	{
		const auto *record = objectRecord(existing->second);
		if (!record || !record->is_array || descriptorOfClass(record->class_object) != remote.descriptor ||
			qualifier(record->class_object) != remote.loader_id ||
			record->array_length != length || (!refs && !managed_array_bytes_.contains(remote.id)))
			return managedError({ ErrorCode::EmulationFault, "ART array changed type or length" });
		return existing->second;
	}
	uint64_t component = 0;
	auto kind = ArrayElementKind::Object;
	if (refs)
	{
		auto type = findArrayClass(remote.descriptor, remote.loader_id ? remote.loader_id : default_loader_);
		if (!type.ok()) return managedError(type.error());
		if (qualifier(type.value()) != remote.loader_id)
			return managedError({ ErrorCode::EmulationFault, "invalid ART array loader" });
		component = classRecord(type.value())->array_component;
	}
	else
	{
		const auto item = std::ranges::find_if(kPrimitiveArrays, [tag](const auto &entry) { return entry.second == tag; });
		if (item == std::end(kPrimitiveArrays))
			return managedError({ ErrorCode::Unsupported, "unsupported ART array type" });
		kind = item->first;
	}
	auto guest = newArray(kind, length, component);
	if (!guest.ok()) return managedError(guest.error());
	auto &record = objects_.at(guest.value());
	if (refs)
	{
		reference_arrays_.push_back({ guest.value(), std::vector<uint64_t>(length) });
	}
	else
	{
		std::vector<uint8_t> snapshot(length * width);
		auto transfer = transferArray(remote.id, record, snapshot, false);
		if (!transfer.ok()) return managedError(transfer.error());
		managed_array_bytes_.emplace(remote.id, std::move(snapshot));
	}
	record.managed_id = remote.id;
	trackManagedObject(remote.id, guest.value());
	return guest.value();
}

Result<ManagedValue> JavaWorld::exportManagedArgument(uint64_t value, ValueKind kind)
{
	if (kind != ValueKind::Object)
	{
		return ManagedValue{ value };
	}
	if (value == 0)
	{
		return ManagedValue{};
	}
	if (auto text = strings_.find(value); text != strings_.end())
	{
		return ManagedValue{ text->second };
	}
	if (isClassObject(value)) return ManagedValue{ classMirror(value) };
	auto *object = objectRecord(value);
	if (object && object->is_array && !object->managed_id)
	{
		const bool refs = object->array_kind == ArrayElementKind::Object;
		const uint64_t bytes = object->array_length * arrayElementSize(object->array_kind);
		if (refs ? object->array_length > kManagedReferenceLimit : bytes > kManagedArrayBytes)
			return Error{ ErrorCode::Unsupported, "ART array exceeds the transfer limit" };
		const auto descriptor = descriptorOfClass(object->class_object);
		const auto scope = qualifier(object->class_object);
		auto remote = refs ? managed_code_->newReferenceArray(managedName(descriptor, scope), object->array_length) :
			managed_code_->newPrimitiveArray(arrayPrimitiveTag(object->array_kind), object->array_length);
		if (!remote.ok()) return remote.error();
		const auto &array = remote.value();
		if (!array.id || array.descriptor != descriptor || array.loader_id != scope ||
			array.array_length != object->array_length || managed_objects_.contains(array.id))
			return Error{ ErrorCode::EmulationFault, "invalid new ART array identity" };
		// Publish the zero-initialized shell before encoding the first element.
		object->managed_id = array.id;
		trackManagedObject(array.id, value);
		if (refs) reference_arrays_.push_back({ value, std::vector<uint64_t>(object->array_length) });
		else managed_array_bytes_.try_emplace(array.id, bytes);
	}
	if (object && object->managed_id)
	{
		return ManagedValue{ ManagedObject{ object->managed_id, {} } };
	}
	return Error{ ErrorCode::Unsupported, "guest JNI object has no ART reference" };
}

Result<uint64_t> JavaWorld::importManagedValue(Result<ManagedValue> result, ValueKind kind,
	InvokeContext *call, std::string_view result_type, uint64_t result_loader)
{
	if (!result.ok())
	{
		return managedError(result.error());
	}
	if (const auto *thrown = std::get_if<ManagedThrow>(&result.value()))
	{
		if (!call) return managedError({ ErrorCode::EmulationFault, "unexpected ART exception result" });
		auto object = importObject(thrown->exception, true);
		if (!object.ok()) return object.error();
		call->thrown = object.value();
		return uint64_t{ 0 };
	}
	if (kind == ValueKind::Object && !std::holds_alternative<std::monostate>(result.value()))
	{
		const auto *remote = std::get_if<ManagedObject>(&result.value());
		// Even equal array descriptors can denote unrelated component types.
		const bool scoped_array = hasManagedScopes() && result_type.starts_with('[') &&
			result_type.find('L') != result_type.npos;
		if (remote && remote->array_length && (result_type != remote->descriptor || scoped_array) &&
			result_type != "Ljava/lang/Object;" && result_type != "Ljava/lang/Cloneable;" &&
			result_type != "Ljava/io/Serializable;" && !result_type.empty())
		{
			// A Java method returning Object[] can legally return String[].
			bool compatible = false;
			if (result_type.starts_with("[L") || result_type.starts_with("[["))
			{
				auto ready = ensureManagedLoader(remote->loader_id);
				if (!ready.ok()) return ready.error();
				auto expected = findArrayClass(result_type, result_loader ? result_loader : default_loader_);
				if (!expected.ok()) return managedError(expected.error());
				auto actual = findArrayClass(remote->descriptor, remote->loader_id ? remote->loader_id : default_loader_);
				if (!actual.ok()) return managedError(actual.error());
				compatible = isAssignableFrom(expected.value(), actual.value());
			}
			if (!compatible)
				return managedError({ ErrorCode::EmulationFault, "ART array does not match the declared result type" });
		}
		if (result_type.starts_with('[') && (!remote || !remote->array_length))
			return managedError({ ErrorCode::EmulationFault, "ART result is not an array" });
		if (result_type == "Ljava/lang/Class;" && !std::holds_alternative<ManagedClass>(result.value()))
			return managedError({ ErrorCode::EmulationFault, "ART result is not a Class mirror" });
	}
	return importCallbackArgument(result.value(), kind);
}

Result<uint64_t> JavaWorld::importCallbackArgument(const ManagedValue &value, ValueKind kind)
{
	if (kind != ValueKind::Object)
	{
		if (const auto *bits = std::get_if<uint64_t>(&value)) return *bits;
		return managedError({ ErrorCode::EmulationFault, "ART value does not match the JNI signature" });
	}
	const auto first = reference_arrays_.size();
	auto object = importReference(value);
	if (!object.ok()) return object.error();
	auto synced = syncReferenceArrays(false, first);
	if (!synced.ok()) return synced.error();
	return object;
}

Result<uint64_t> JavaWorld::importReference(const ManagedValue &value)
{
	if (std::holds_alternative<std::monostate>(value)) return uint64_t{ 0 };
	if (const auto *text = std::get_if<std::u16string>(&value))
	{
		auto string = newStringUtf16(*text);
		if (!string.ok()) return managedError(string.error());
		return string;
	}
	if (const auto *remote = std::get_if<ManagedObject>(&value)) return importObject(*remote, false);
	if (const auto *mirror = std::get_if<ManagedClass>(&value))
	{
		auto ready = ensureManagedLoader(mirror->loader_id);
		if (!ready.ok()) return ready.error();
		const std::string_view type = mirror->descriptor;
		for (const auto &primitive : kPrimitiveClasses)
		{
			if (!mirror->loader_id && type.size() == 1 && type.front() == primitive.tag)
			{
				const auto klass = findClass(primitive.descriptor, 0);
				if (klass) return klass;
				return managedError({ ErrorCode::NotFound, "missing primitive Class mirror" });
			}
		}
		if (type.starts_with('[') || (type.size() > 2 && type.starts_with('L') && type.ends_with(';')))
		{
			const auto loader = mirror->loader_id ? mirror->loader_id : default_loader_;
			auto klass = type.starts_with('[') ? findArrayClass(type, loader) :
				resolveClass(type.substr(1, type.size() - 2), loader);
			if (!klass.ok()) return managedError(klass.error());
			if (klass.value() && qualifier(klass.value()) == mirror->loader_id) return klass;
			return managedError({ ErrorCode::NotFound, "missing ART Class mirror" });
		}
	}
	return managedError({ ErrorCode::EmulationFault, "invalid ART reference value" });
}

Result<uint64_t> JavaWorld::importObject(const ManagedObject &remote, bool exception)
{
	if (!remote.id || remote.descriptor.empty())
		return managedError({ ErrorCode::EmulationFault, "invalid ART object identity" });

	auto ready = ensureManagedLoader(remote.loader_id);
	if (!ready.ok()) return ready.error();
	if (remote.represented_loader)
	{
		const auto id = *remote.represented_loader;
		if (!id || !managed_code_ || !managed_code_->runtimeLoadersEnabled() ||
			remote.loader_id || remote.array_length || exception)
			return managedError({ ErrorCode::EmulationFault, "invalid ART class loader object" });
		ready = ensureManagedLoader(id);
		if (!ready.ok()) return ready.error();
		const auto &loader = loaders_[id];
		if (!validLoaderType(remote.descriptor) ||
			(loader.type != remote.descriptor && !(id == kPrimaryLoader && loader.type.empty())) ||
			(loader.object && objectRecord(loader.object)->managed_id != remote.id))
			return managedError({ ErrorCode::EmulationFault, "inconsistent ART class loader object" });
	}
	if (remote.array_length || remote.descriptor.starts_with('['))
	{
		if (exception) return managedError({ ErrorCode::EmulationFault, "an ART array cannot be thrown" });
		return importArray(remote);
	}

	// A Class mirror requires the identity of its represented class, not just its own type.
	if (remote.descriptor == "java/lang/Class")
		return managedError({ ErrorCode::Unsupported, "ART Class mirror requires a represented type" });
	const auto existing = managed_objects_.find(remote.id);
	uint64_t klass = 0;
	if (existing != managed_objects_.end())
	{
		if (managed_code_ && managed_code_->runtimeLoadersEnabled() &&
			loaderForObject(existing->second).value_or(0) != remote.represented_loader.value_or(0))
			return managedError({ ErrorCode::EmulationFault, "ART object changed loader identity" });
		klass = classOf(existing->second);
		if (descriptorOfClass(klass) != remote.descriptor || qualifier(klass) != remote.loader_id)
			return managedError({ ErrorCode::EmulationFault, "ART object changed class" });
	}
	else
	{
		auto type = resolveClass(remote.descriptor, remote.loader_id ? remote.loader_id : default_loader_);
		if (!type.ok()) return type.error();
		klass = type.value();
		if (!klass || qualifier(klass) != remote.loader_id)
			return managedError({ ErrorCode::NotFound, "ART object class not found: " + remote.descriptor });
	}

	if (remote.represented_loader && definingLoader(klass) != 0)
		return managedError({ ErrorCode::EmulationFault, "ART loader type is not a bootstrap class" });

	// Class lookup has already imported the complete superclass chain.
	// Reject invalid exceptional results before publishing any object ID.
	if (exception && !isAssignableFrom(findClass("java/lang/Throwable"), klass))
		return managedError({ ErrorCode::EmulationFault, "ART exception is not a Throwable" });
	if (existing != managed_objects_.end()) return existing->second;
	auto object = allocateObjectRecord(klass, remote.id);
	if (!object.ok()) return managedError(object.error());
	trackManagedObject(remote.id, object.value());
	if (remote.represented_loader)
	{
		auto &loader = loaders_[*remote.represented_loader];
		if (loader.type.empty()) loader.type = remote.descriptor;
		loader.object = object.value();
	}
	return object;
}

void JavaWorld::trackManagedObject(uint64_t id, uint64_t guest)
{
	managed_objects_.emplace(id, guest);
	last_managed_id_ = std::max(last_managed_id_, id);
	peak_imported_objects_ = std::max<uint64_t>(peak_imported_objects_, managed_objects_.size());
}

void JavaWorld::addReferenceTracer(ReferenceTracer tracer)
{
	reference_tracers_.push_back(std::move(tracer));
}

void JavaWorld::addReleaseListener(ReferenceVisitor listener)
{
	release_listeners_.push_back(std::move(listener));
}

bool JavaWorld::needsManagedCollection(uint64_t retirements) const
{
	return managed_objects_.size() >= collection_threshold_ ||
		((!managed_array_bytes_.empty() || !reference_arrays_.empty()) && retirements != last_retirements_);
}

Result<void> JavaWorld::collectManaged(const RefTable &refs, std::vector<uint64_t> pending)
{
	if (!managed_code_ || managed_objects_.empty()) return {};
	auto roots = refs.roots();
	if (!roots.ok()) return managedError(roots.error());
	std::unordered_set<uint64_t> live;
	std::vector<uint64_t> worklist;
	const ReferenceVisitor mark = [&](uint64_t address) {
		if (address && live.insert(address).second) worklist.push_back(address);
	};
	for (const auto exception : pending) mark(exception);
	for (const auto root : roots.value()) mark(root);
	mark(managed_application_);
	mark(managed_context_);
	mark(managed_package_context_);
	for (const auto &loader : loaders_) mark(loader.object);

	auto fields = [&](const auto &values) {
		for (const auto &[id, value] : values)
		{
			const auto *member = field(id);
			if (member && member->kind == ValueKind::Object) mark(value);
		}
	};
	for (const auto &klass : classes_)
	{
		fields(klass.static_values);
		if (const auto *mirror = objectRecord(klass.object)) fields(mirror->fields);
	}
	// Visit each reachable object once, even if fields or arrays form cycles.
	while (!worklist.empty())
	{
		const auto address = worklist.back();
		worklist.pop_back();
		const auto *record = objectRecord(address);
		if (!record) return managedError({ ErrorCode::EmulationFault, "unknown live JNI object" });
		fields(record->fields);
		for (const auto &trace : reference_tracers_) trace(address, mark);
		if (!record->is_array || record->array_kind != ArrayElementKind::Object) continue;
		for (uint64_t i = 0; i < record->array_length; ++i)
		{
			auto item = readArrayElement(address, i);
			if (!item.ok()) return managedError(item.error());
			mark(item.value());
		}
	}

	// Java may retain an alias after the final JNI reference is gone. Upload
	// dirty edges before retiring any of their target IDs. This can itself
	// export new nested arrays, so build the release list afterwards.
	if (!reference_arrays_.empty() || !managed_array_bytes_.empty())
	{
		auto synced = syncManagedArrays(true);
		if (!synced.ok()) return synced.error();
	}
	std::vector<uint64_t> unused;
	for (const auto &[id, address] : managed_objects_)
		if (!live.contains(address)) unused.push_back(id);
	std::ranges::sort(unused);
	for (std::span<const uint64_t> rest(unused); !rest.empty();)
	{
		const auto batch = rest.first(std::min(rest.size(), kManagedReleaseBatch));
		auto released = managed_code_->releaseObjects(batch);
		if (!released.ok()) return managedError(released.error());
		for (const auto id : batch)
		{
			const auto address = managed_objects_.at(id);
			const auto &record = objects_.at(address);
			if (record.is_array)
			{
				free_array_storage_[record.array_capacity].push_back(record.array_storage);
				managed_array_bytes_.erase(id);
			}
			for (const auto &release : release_listeners_) release(address);
			objects_.erase(address);
			managed_objects_.erase(id);
			free_object_records_.push_back(address);
		}
		released_objects_ += batch.size();
		rest = rest.subspan(batch.size());
	}
	std::erase_if(reference_arrays_, [&](const auto &array) { return !objects_.contains(array.object); });
	last_retirements_ = refs.retirementCount();
	collection_threshold_ = std::min<size_t>(kManagedObjectLimit, managed_objects_.size() + kManagedReleaseBatch);
	return {};
}

Result<ManagedValue> JavaWorld::callbackException(uint64_t object) const
{
	const auto *record = objectRecord(object);
	if (!record || !record->managed_id || record->is_array)
		return Error{ ErrorCode::Unsupported, "native callback exception requires an ART Throwable" };
	return ManagedValue{ ManagedThrow{ ManagedObject{ record->managed_id,
		std::string(descriptorOfClass(record->class_object)) } } };
}

Result<uint64_t> JavaWorld::verifyContext(const ManagedObject &remote, uint64_t previous, std::string_view base)
{
	if (!remote.id || remote.array_length || remote.represented_loader ||
		(previous && objectRecord(previous)->managed_id != remote.id))
		return managedError({ ErrorCode::EmulationFault, "ART context identity changed or is invalid" });
	auto ready = ensureManagedLoader(remote.loader_id);
	if (!ready.ok()) return ready.error();
	auto type = resolveClass(remote.descriptor, remote.loader_id ? remote.loader_id : default_loader_);
	if (!type.ok()) return type.error();
	if (!type.value() || qualifier(type.value()) != remote.loader_id ||
		!isAssignableFrom(findClass(base, 0), type.value()))
		return managedError({ ErrorCode::EmulationFault, "ART context must derive from " + std::string(base) });
	return type;
}

Result<ManagedObject> JavaWorld::contextLoader(const ManagedObject &context)
{
	auto result = managed_code_->call("android/content/Context", "getClassLoader",
		"()Ljava/lang/ClassLoader;", context.id, {});
	if (!result.ok()) return managedError(result.error());
	const auto *loader = std::get_if<ManagedObject>(&result.value());
	if (!loader || loader->represented_loader != kPrimaryLoader || loader->id == context.id)
		return managedError({ ErrorCode::EmulationFault, "ART Context did not return the package loader" });
	return *loader;
}

Result<uint64_t> JavaWorld::managedPackageContext()
{
	if (!managed_code_) return uint64_t{ 0 };
	auto value = managed_code_->packageContext();
	if (!value.ok()) return managedError(value.error());
	if (!managed_package_context_ && std::holds_alternative<std::monostate>(value.value()))
		return uint64_t{ 0 };
	const auto *context = std::get_if<ManagedObject>(&value.value());
	if (!context) return managedError({ ErrorCode::EmulationFault, "invalid ART package Context response" });
	auto type = verifyContext(*context, managed_package_context_, "android/content/Context");
	if (!type.ok()) return type.error();
	// The package can already be bound when getApplicationContext() is null.
	// Validate the original Context directly without consulting the Application.
	if (isAssignableFrom(findClass("android/app/Application", 0), type.value()))
		return managedError({ ErrorCode::EmulationFault, "ART package Context cannot be an Application" });
	if (managed_code_->runtimeLoadersEnabled())
	{
		auto loader = contextLoader(*context);
		if (!loader.ok()) return loader.error();
		auto imported = importObject(loader.value(), false);
		if (!imported.ok()) return imported.error();
	}
	auto imported = importObject(*context, false);
	if (!imported.ok()) return imported.error();
	managed_package_context_ = imported.value();
	return managed_package_context_;
}

Result<uint64_t> JavaWorld::managedApplicationContext()
{
	if (!managed_code_) return uint64_t{ 0 };
	auto value = managed_code_->applicationContext();
	if (!value.ok()) return managedError(value.error());
	if (!managed_code_->runtimeLoadersEnabled())
	{
		auto context = importManagedValue(std::move(value), ValueKind::Object);
		if (context.ok() && !managed_context_) managed_context_ = context.value();
		return context;
	}
	if (!managed_application_ && std::holds_alternative<std::monostate>(value.value())) return uint64_t{ 0 };
	const auto *app = std::get_if<ManagedObject>(&value.value());
	if (!app) return managedError({ ErrorCode::EmulationFault, "ART Application is unavailable" });
	auto valid = verifyContext(*app, managed_application_, "android/app/Application");
	if (!valid.ok()) return valid.error();

	// The attached Application and its application Context are separate
	// framework roles. Keep each identity stable across requests.
	auto result = managed_code_->call("android/content/Context", "getApplicationContext",
		"()Landroid/content/Context;", app->id, {});
	if (!result.ok()) return managedError(result.error());
	const auto *context = std::get_if<ManagedObject>(&result.value());
	if (!context) return managedError({ ErrorCode::EmulationFault, "ART application Context is unavailable" });
	const bool shared = context->id == app->id;
	if ((shared && *context != *app) || (managed_context_ && shared != (managed_application_ == managed_context_)))
		return managedError({ ErrorCode::EmulationFault, "ART application Context identity changed" });

	auto loader = contextLoader(*app);
	if (!loader.ok()) return loader.error();
	if (!shared)
	{
		valid = verifyContext(*context, managed_context_, "android/content/Context");
		if (!valid.ok()) return valid.error();
		auto other = contextLoader(*context);
		if (!other.ok()) return other.error();
		if (other.value() != loader.value())
			return managedError({ ErrorCode::EmulationFault, "ART application Context has a different loader" });
	}

	auto imported = importObject(loader.value(), false);
	if (!imported.ok()) return imported.error();
	auto application = importObject(*app, false);
	if (!application.ok()) return application.error();
	auto current = shared ? application : importObject(*context, false);
	if (!current.ok()) return current.error();
	managed_application_ = application.value();
	managed_context_ = current.value();
	return managed_context_;
}

Result<std::optional<ProviderIdentity>> JavaWorld::resolveProvider(uint64_t receiver, std::string_view authority)
{
	// Keep the manager and result alive through the field reads. An exception
	// or an ill-typed object response may also own a temporary worker ID.
	std::vector<uint64_t> temporary;
	auto track = [&](Result<ManagedValue> result, std::string_view operation) -> Result<ManagedValue> {
		if (!result.ok()) return result.error();
		const auto *thrown = std::get_if<ManagedThrow>(&result.value());
		const auto *object = thrown ? &thrown->exception : std::get_if<ManagedObject>(&result.value());
		if (object && object->id && !managed_objects_.contains(object->id) &&
			std::find(temporary.begin(), temporary.end(), object->id) == temporary.end())
			temporary.push_back(object->id);
		if (thrown)
			return Error{ ErrorCode::EmulationFault, "ART " + std::string(operation) + " threw " + object->descriptor };
		return result;
	};

	auto lookup = [&]() -> Result<std::optional<ProviderIdentity>> {
		auto manager = track(managed_code_->call("android/content/Context", "getPackageManager",
			"()Landroid/content/pm/PackageManager;", receiver, {}), "Context.getPackageManager");
		if (!manager.ok()) return manager.error();
		const auto *pm = std::get_if<ManagedObject>(&manager.value());
		// A Context may supply its own PackageManager implementation. Invoke the
		// public framework declaration so ART dispatches on the actual receiver.
		if (!pm || !pm->id || pm->id == receiver || pm->array_length || pm->represented_loader ||
			pm->descriptor.empty())
			return Error{ ErrorCode::EmulationFault, "invalid ART Context.getPackageManager result" };
		const std::array<ManagedValue, 2> args{ utf8ToUtf16(authority), uint64_t{ 0 } };
		auto resolved = track(managed_code_->call("android/content/pm/PackageManager", "resolveContentProvider",
			"(Ljava/lang/String;I)Landroid/content/pm/ProviderInfo;", pm->id, args),
			"PackageManager.resolveContentProvider");
		if (!resolved.ok()) return resolved.error();
		if (std::holds_alternative<std::monostate>(resolved.value())) return std::optional<ProviderIdentity>{};
		constexpr std::string_view owner = "android/content/pm/ProviderInfo";
		const auto *provider = std::get_if<ManagedObject>(&resolved.value());
		if (!provider || !boxedObject(resolved.value(), owner) || provider->id == pm->id || provider->id == receiver)
			return Error{ ErrorCode::EmulationFault, "invalid ART PackageManager.resolveContentProvider result" };

		ProviderIdentity identity;
		const std::pair<std::string_view, std::string *> fields[] = {
			{ "packageName", &identity.package_name }, { "name", &identity.name }, { "authority", &identity.authority },
		};
		for (const auto &[name, destination] : fields)
		{
			auto field = track(managed_code_->readField(owner, name, "Ljava/lang/String;", provider->id), name);
			if (!field.ok()) return field.error();
			const auto *text = std::get_if<std::u16string>(&field.value());
			if (!text || text->empty())
				return Error{ ErrorCode::EmulationFault, "invalid ART ProviderInfo." + std::string(name) };
			*destination = utf16ToUtf8(*text);
		}
		return std::optional<ProviderIdentity>{ std::move(identity) };
	};
	auto result = lookup();
	if (!temporary.empty())
	{
		auto released = managed_code_->releaseObjects(temporary);
		if (!released.ok())
		{
			if (result.ok()) return released.error();
			auto failure = result.error();
			failure.message += " (releasing provider query objects also failed: " + released.error().message + ")";
			return failure;
		}
	}
	return result;
}

Result<ApplicationIdentity> JavaWorld::readApplicationIdentity(uint64_t expected_context,
	std::string_view permission, std::string_view provider_authority)
{
	auto current = managedApplicationContext();
	if (!current.ok()) return current.error();
	if (!current.value() || current.value() != expected_context)
	{
		return Error{ ErrorCode::EmulationFault, "ART Application identity changed or is unavailable" };
	}
	const auto *object = objectRecord(current.value());
	if (!object || !object->managed_id)
	{
		return managedError({ ErrorCode::EmulationFault, "ART Application has no managed receiver" });
	}
	const uint64_t receiver = object->managed_id;
	// The caller consumes host strings. Importing each result as a JNI
	// reference would keep two extra objects alive for every inspection.
	auto read = [&](std::string_view method) -> Result<std::string> {
		auto result = managed_code_->call("android/content/Context", method,
			"()Ljava/lang/String;", receiver, {});
		if (!result.ok()) return managedError(result.error());
		const auto *text = std::get_if<std::u16string>(&result.value());
		if (!text)
		{
			return managedError({ ErrorCode::EmulationFault, "ART Context did not return a string" });
		}
		return utf16ToUtf8(*text);
	};
	auto package = read("getPackageName");
	if (!package.ok()) return package.error();
	auto path = read("getPackageCodePath");
	if (!path.ok()) return path.error();

	auto metadata = managed_code_->call("android/content/Context", "getApplicationInfo",
		"()Landroid/content/pm/ApplicationInfo;", receiver, {});
	if (!metadata.ok()) return managedError(metadata.error());
	const auto *info = std::get_if<ManagedObject>(&metadata.value());
	if (!info || !info->id || info->array_length || info->represented_loader)
		return managedError({ ErrorCode::EmulationFault, "ART Context did not return an ApplicationInfo" });

	// A Context may return a fresh copy on every call. Retire temporary worker
	// IDs even on field errors, but never invalidate an existing JNI alias.
	auto releaseTemporary = [&](uint64_t id) -> Result<void> {
		if (!id || managed_objects_.contains(id)) return {};
		return managed_code_->releaseObjects(std::span(&id, 1));
	};
	auto identity = readApplicationInfo(*managed_code_, info->id);
	auto released = releaseTemporary(info->id);
	if (!identity.ok()) return managedError(identity.error());
	if (!released.ok()) return managedError(released.error());
	if (identity.value().package_name != package.value())
		return managedError({ ErrorCode::EmulationFault, "ART ApplicationInfo.packageName differs from Context" });
	if (identity.value().source_dir != path.value())
		return managedError({ ErrorCode::EmulationFault, "ART ApplicationInfo.sourceDir differs from Context" });
	// Both queries return primitives. A thrown exception can still carry a
	// temporary object ID which must be released just like ApplicationInfo.
	auto scalar = [&](std::string_view name, std::string_view signature,
		std::span<const ManagedValue> args, uint64_t nonzero) -> Result<uint64_t> {
		auto result = managed_code_->call("android/content/Context", name, signature, receiver, args);
		if (!result.ok()) return result.error();
		const auto *bits = std::get_if<uint64_t>(&result.value());
		if (bits && (*bits == 0 || *bits == nonzero)) return *bits;
		const auto *thrown = std::get_if<ManagedThrow>(&result.value());
		const auto *remote = thrown ? &thrown->exception : std::get_if<ManagedObject>(&result.value());
		if (remote)
		{
			auto cleanup = releaseTemporary(remote->id);
			if (!cleanup.ok()) return cleanup.error();
		}
		return Error{ ErrorCode::EmulationFault, thrown
			? "ART Context." + std::string(name) + " threw " + thrown->exception.descriptor
			: "invalid ART Context." + std::string(name) + " result" };
	};
	auto storage = scalar("isDeviceProtectedStorage", "()Z", {}, 1);
	if (!storage.ok()) return managedError(storage.error());
	auto &app = identity.value();
	app.is_device_protected_storage = storage.value() != 0;
	if (app.data_dir != (app.is_device_protected_storage ? app.device_protected_data_dir
	                                                  : app.credential_protected_data_dir))
		return managedError({ ErrorCode::EmulationFault, "ART ApplicationInfo.dataDir differs from Context storage" });
	if (!permission.empty())
	{
		const std::array<ManagedValue, 1> args{ utf8ToUtf16(permission) };
		// ArtWorker sign-extends Java int values to long before encoding their bits.
		auto grant = scalar("checkSelfPermission", "(Ljava/lang/String;)I", args, UINT64_MAX);
		if (!grant.ok()) return managedError(grant.error());
		app.permission_granted = grant.value() == 0;
	}
	if (!provider_authority.empty())
	{
		auto provider = resolveProvider(receiver, provider_authority);
		if (!provider.ok()) return managedError(provider.error());
		identity.value().provider = std::move(provider).value();
	}
	return identity;
}

Error JavaWorld::managedError(Error error)
{
	if (!managed_error_.has_value())
	{
		managed_error_ = error;
		if (on_managed_fault_)
		{
			on_managed_fault_();
		}
	}
	return error;
}

std::optional<Error> JavaWorld::takeManagedCodeError()
{
	return std::exchange(managed_error_, std::nullopt);
}

uint64_t JavaWorld::findField(uint64_t class_object,
	std::string_view name,
	std::string_view signature,
	bool is_static) const
{
	const std::string key = fieldKey(name, signature, is_static);
	for (uint64_t current = class_object; current != 0;)
	{
		const ClassRecord *klass = classRecord(current);
		if (klass == nullptr)
		{
			return 0;
		}
		const auto found = klass->fields.find(key);
		if (found != klass->fields.end())
		{
			return fields_[found->second].id;
		}
		current = klass->super_class;
	}
	return 0;
}

Result<uint64_t> JavaWorld::resolveField(uint64_t class_object, std::string_view name,
	std::string_view signature, bool is_static)
{
	const uint64_t existing = findField(class_object, name, signature, is_static);
	const ClassRecord *klass = classRecord(class_object);
	if (existing || !klass || !managed_code_) return existing;
	if (klass->source != ClassSource::Managed &&
		!(is_static && !klass->loader && booleanConstant(klass->descriptor, name, signature)))
		return uint64_t{ 0 };
	auto found = managed_code_->hasField(managedOwner(*klass), name, signature, is_static);
	if (!found.ok())
	{
		return managedError(found.error());
	}
	if (!found.value())
	{
		return uint64_t{ 0 };
	}
	auto declared = declareField(class_object, name, signature, is_static);
	if (!declared.ok())
	{
		return managedError(declared.error());
	}
	fields_[field_by_id_.at(declared.value())].managed = true;
	return declared;
}

const MethodRecord *JavaWorld::method(uint64_t method_id) const
{
	const auto found = method_by_id_.find(method_id);
	return found == method_by_id_.end() ? nullptr : &methods_[found->second];
}

const FieldRecord *JavaWorld::field(uint64_t field_id) const
{
	const auto found = field_by_id_.find(field_id);
	return found == field_by_id_.end() ? nullptr : &fields_[found->second];
}

std::vector<uint64_t> JavaWorld::declaredMethods(uint64_t class_object) const
{
	std::vector<uint64_t> ids;
	const ClassRecord *klass = classRecord(class_object);
	if (klass == nullptr)
	{
		return ids;
	}
	ids.reserve(klass->methods.size());
	for (const auto &entry : klass->methods)
	{
		ids.push_back(methods_[entry.second].id);
	}
	return ids;
}

std::vector<uint64_t> JavaWorld::declaredFields(uint64_t class_object) const
{
	std::vector<uint64_t> ids;
	const ClassRecord *klass = classRecord(class_object);
	if (klass == nullptr)
	{
		return ids;
	}
	ids.reserve(klass->fields.size());
	for (const auto &entry : klass->fields)
	{
		ids.push_back(fields_[entry.second].id);
	}
	return ids;
}

std::string_view JavaWorld::descriptorOfClass(uint64_t class_object) const
{
	const ClassRecord *klass = classRecord(class_object);
	return klass == nullptr ? std::string_view{} : std::string_view(klass->descriptor);
}

uint64_t JavaWorld::classOf(uint64_t object) const
{
	const ObjectRecord *record = objectRecord(object);
	return record == nullptr ? 0 : record->class_object;
}

bool JavaWorld::isClassObject(uint64_t object) const
{
	return object != 0 && classOf(object) == class_class_;
}

bool JavaWorld::isInstanceOf(uint64_t object, uint64_t class_object)
{
	const uint64_t actual = classOf(object);
	return actual != 0 && isAssignableFrom(class_object, actual);
}

uint64_t JavaWorld::superclassOf(uint64_t class_object) const
{
	const ClassRecord *klass = classRecord(class_object);
	if (klass == nullptr || klass->is_interface)
	{
		return 0;
	}
	return klass->super_class;
}

Result<uint64_t> JavaWorld::runtimeSuperclass(uint64_t class_object)
{
	auto *klass = classRecord(class_object);
	if (!managed_code_ || !klass || klass->construction != Construction::ArtWithHierarchy)
		return superclassOf(class_object);
	if (klass->art_super_class) return klass->art_super_class;
	if (klass->resolving_superclass)
		return managedError({ ErrorCode::EmulationFault, "cyclic ART superclass chain at " + klass->descriptor });

	// These declarations belong to the bootstrap loader even for an APK
	// with a separate context loader. Only cache a complete, verified chain.
	auto parent = managed_code_->lookupClass(hasManagedScopes() ? "0:" + klass->descriptor : klass->descriptor);
	if (!parent.ok()) return managedError(parent.error());
	if (!parent.value())
		return managedError({ ErrorCode::NotFound, "ART class not found: " + klass->descriptor });
	const auto &name = *parent.value();
	if (name.empty() || name.front() == '[' || name.find(':') != name.npos)
		return managedError({ ErrorCode::EmulationFault, "invalid ART superclass for " + klass->descriptor });
	klass->resolving_superclass = true;
	auto resolved = resolveHierarchy(name, 0, false, klass);
	klass->resolving_superclass = false;
	if (!resolved.ok()) return resolved.error();
	if (!resolved.value())
		return managedError({ ErrorCode::NotFound, "ART superclass not found: " + name });
	klass->art_super_class = resolved.value();
	return resolved.value();
}

Result<uint64_t> JavaWorld::directSuperclass(uint64_t class_object)
{
	const auto *klass = classRecord(class_object);
	if (klass && klass->source == ClassSource::BootApi)
	{
		return managedError({ ErrorCode::Unsupported,
			"GetSuperclass requires ART for a public API declaration: " + klass->descriptor });
	}
	return runtimeSuperclass(class_object);
}

bool JavaWorld::isAssignableFrom(uint64_t class_object, uint64_t source_class)
{
	const auto *target = classRecord(class_object);
	if (!target || !classRecord(source_class)) return false;
	if (class_object == object_class_ || class_object == source_class) return true;
	if (target->array_component)
	{
		const auto component = classRecord(source_class)->array_component;
		return component && isAssignableFrom(target->array_component, component);
	}
	// ART's superclass lookup alone cannot describe interface membership.
	// Use Class.isAssignableFrom for interface targets instead of inferring
	// that an absent superclass implies there are no implementations.
	if (managed_code_ && !target->super_class &&
		(target->source == ClassSource::Managed || target->descriptor.starts_with("java/")))
	{
		const std::array<ManagedValue, 1> args{ classMirror(source_class) };
		auto match = managed_code_->callClassMethod(classMirror(class_object),
			"isAssignableFrom", "(Ljava/lang/Class;)Z", args);
		const auto *bits = match.ok() ? std::get_if<uint64_t>(&match.value()) : nullptr;
		if (!bits || *bits > 1)
		{
			managedError(match.ok() ? Error{ ErrorCode::EmulationFault, "invalid ART assignability result" } :
				match.error());
			return false;
		}
		return *bits == 1;
	}
	if (!target->is_interface)
	{
		for (uint64_t current = source_class; current;)
		{
			auto parent = runtimeSuperclass(current);
			if (!parent.ok()) return false;
			current = parent.value();
			if (current == class_object) return true;
		}
		return false;
	}

	// Resolve interfaces in the declaring scope. A matching spelling from
	// a sibling loader cannot satisfy this conversion.
	std::vector<std::pair<uint64_t, std::string>> pending;
	std::unordered_set<uint64_t> visited;
	auto enqueue = [&](const ClassRecord &klass) {
		for (const auto &name : klass.interfaces) pending.emplace_back(klass.loader, name);
	};
	for (uint64_t current = source_class; current; current = superclassOf(current))
	{
		enqueue(*classRecord(current));
	}
	std::string missing;
	while (!pending.empty())
	{
		auto [loader, name] = std::move(pending.back());
		pending.pop_back();
		auto resolved = resolveClass(name, loader);
		if (!resolved.ok()) return false;
		if (resolved.value() == class_object) return true;
		if (!visited.insert(resolved.value()).second) continue;
		const auto *iface = classRecord(resolved.value());
		if (!iface || !iface->is_interface)
		{
			missing = name;
			continue;
		}
		enqueue(*iface);
	}
	if (!missing.empty()) managedError({ ErrorCode::Unsupported, "unresolved DEX interface: " + missing });
	return false;
}

Result<uint64_t> JavaWorld::allocateObject(uint64_t class_object)
{
	const auto *klass = classRecord(class_object);
	if (klass == nullptr)
	{
		return Error{ ErrorCode::NotFound, "object allocated for an unknown class" };
	}
	if (klass->source != ClassSource::Local)
	{
		return managedError({ ErrorCode::Unsupported, "object allocation requires ART: " + klass->descriptor });
	}
	return allocateObjectRecord(class_object, 0);
}

Result<uint64_t> JavaWorld::allocateObjectRecord(uint64_t class_object, uint64_t managed_id)
{
	auto address = allocateRecord(kRecordSize, kRecordKindObject);
	if (!address.ok())
	{
		return address.error();
	}
	ObjectRecord record;
	record.class_object = class_object;
	record.managed_id = managed_id;
	objects_[address.value()] = std::move(record);
	return address.value();
}

Result<uint64_t> JavaWorld::readManagedField(const FieldRecord &field, std::optional<uint64_t> receiver)
{
	auto uploaded = syncManagedArrays(true);
	if (!uploaded.ok()) return uploaded.error();
	const auto owner = managedOwner(*classRecord(field.class_object));
	auto value = managed_code_->readField(owner, field.name, field.signature, receiver);
	if (!value.ok()) return managedError(value.error());
	auto downloaded = syncManagedArrays(false);
	if (!downloaded.ok()) return downloaded.error();
	if (field.is_static && booleanConstant(owner, field.name, field.signature) && !boxedObject(value.value(), owner))
		return managedError({ ErrorCode::EmulationFault, "ART returned an invalid Boolean constant" });
	return importManagedValue(std::move(value), field.kind, nullptr, field.signature, qualifier(field.class_object));
}

Error JavaWorld::unavailableField(const FieldRecord &field)
{
	return managedError({ ErrorCode::Unsupported, "DEX field access requires ART: " +
		std::string(descriptorOfClass(field.class_object)) + "." + field.name + ":" + field.signature });
}

Result<uint64_t> JavaWorld::readInstanceField(uint64_t object, uint64_t field_id)
{
	const FieldRecord *record = field(field_id);
	if (record == nullptr || record->is_static)
	{
		return Error{ ErrorCode::NotFound, "instance field is not declared" };
	}
	const ObjectRecord *target = objectRecord(object);
	if (target == nullptr)
	{
		return Error{ ErrorCode::InvalidArgument, "field read on an unknown object" };
	}
	if (target->archive_read_only)
	{
		auto it = target->fields.find(field_id);
		if (it != target->fields.end()) return it->second;
	}
	if (record->declaration_only || isSnapshotReference(object))
	{
		return unavailableField(*record);
	}
	if (record->managed || target->managed_id)
	{
		if (target->managed_id == 0)
		{
			return managedError({ ErrorCode::InvalidArgument, "ART field read requires an ART receiver" });
		}
		if (!record->managed)
		{
			const auto owner = managedOwner(*classRecord(record->class_object));
			auto found = managed_code_->hasField(owner, record->name, record->signature, false);
			if (!found.ok()) return managedError(found.error());
			if (!found.value())
				return managedError({ ErrorCode::Unsupported, "ART receiver field unavailable: " +
					owner + "." + record->name + ":" + record->signature });
		}
		return readManagedField(*record, target->managed_id);
	}
	const auto found = target->fields.find(field_id);
	return found == target->fields.end() ? 0 : found->second;
}

Result<void> JavaWorld::writeInstanceField(uint64_t object, uint64_t field_id, uint64_t value)
{
	const FieldRecord *record = field(field_id);
	if (record == nullptr || record->is_static)
	{
		return Error{ ErrorCode::NotFound, "instance field is not declared" };
	}
	if (record->declaration_only || isSnapshotReference(object))
	{
		return unavailableField(*record);
	}
	ObjectRecord *target = objectRecord(object);
	if (target == nullptr)
	{
		return Error{ ErrorCode::InvalidArgument, "field write on an unknown object" };
	}
	if (record->managed || target->managed_id)
	{
		return managedError({ ErrorCode::Unsupported, "ART fields are read-only" });
	}
	target->fields[field_id] = value;
	return {};
}

void JavaWorld::provideFrameworkField(std::string field, std::string value)
{
	framework_fields_.emplace(std::move(field), std::move(value));
}

Result<uint64_t> JavaWorld::bindDexReaders(std::string_view owner, std::string_view name, std::string_view type)
{
	if (managed_code_ || !default_loader_ || !loaders_[default_loader_].dex)
		return Error{ ErrorCode::InvalidArgument, "a DEX field input requires a standalone DEX source" };
	auto readers = loaders_[default_loader_].dex->staticObjectReaders(owner, name, type);
	if (!readers.ok()) return readers.error();
	auto resolved = resolveClass(owner);
	if (!resolved.ok()) return resolved.error();
	const auto klass = resolved.value();
	if (definingLoader(klass) != default_loader_)
		return Error{ ErrorCode::InvalidArgument, "DEX field owner is shadowed by another loader" };
	const auto id = findField(klass, name, type, true);
	const auto *target = field(id);
	if (!target || !target->declaration_only || target->class_object != klass)
		return Error{ ErrorCode::InvalidArgument, "DEX field does not belong to the input class" };
	if (dex_strings_.contains(id) || classRecord(klass)->static_values.contains(id))
		return Error{ ErrorCode::AlreadyExists, "duplicate DEX field input" };
	const auto signature = "()" + std::string(type);
	std::vector<MethodRecord *> methods;
	for (const auto &reader : readers.value())
	{
		const auto method_id = findMethod(klass, reader, signature, true);
		auto *entry = method(method_id);
		if (!entry || entry->class_object != klass || !entry->dex_non_native || entry->shim || entry->native_address)
			return Error{ ErrorCode::InvalidArgument, "inconsistent DEX field reader" };
		methods.push_back(&methods_[method_by_id_.at(method_id)]);
	}
	// The entire DEX body is a same-class sget-object and return-object.
	// Both method and field access must observe exactly the same object.
	for (auto *entry : methods)
		entry->shim = [klass, id](JavaWorld &world, InvokeContext &) { return world.readStaticField(klass, id); };
	return id;
}

Result<void> JavaWorld::provideDexString(std::string_view owner, std::string_view name, std::string value)
{
	auto id = bindDexReaders(owner, name, "Ljava/lang/String;");
	if (!id.ok()) return id.error();
	dex_strings_.emplace(id.value(), std::move(value));
	return {};
}

Result<void> JavaWorld::provideDexContext(std::string_view owner, std::string_view name)
{
	if (!isStandaloneDexLoader(default_loader_) || !binding_ || binding_->code_path.empty() || binding_->context)
		return Error{ ErrorCode::InvalidArgument, "DEX context requires one observed package Context and base path" };
	auto resolved = resolveClass("android/app/ContextImpl", 0);
	if (!resolved.ok()) return resolved.error();
	const auto impl = resolved.value();
	if (!impl || classRecord(impl)->source != ClassSource::FrameworkDex ||
		!isAssignableFrom(findClass("android/content/Context", 0), impl))
		return Error{ ErrorCode::Unsupported, "package Context requires ROM ContextImpl" };
	const auto getter = findMethod(impl, "getPackageCodePath", "()Ljava/lang/String;", false);
	const auto *entry = method(getter);
	if (!entry || entry->class_object != impl || !entry->dex_non_native || entry->shim || entry->native_address)
		return Error{ ErrorCode::Unsupported, "ROM lacks ContextImpl.getPackageCodePath" };

	const auto package_id = findMethod(impl, "getPackageName", "()Ljava/lang/String;", false);
	const auto *package = method(package_id);
	if (!package || package->class_object != impl || !package->dex_non_native || package->shim || package->native_address)
		return Error{ ErrorCode::Unsupported, "ROM lacks ContextImpl.getPackageName" };

	auto id = bindDexReaders(owner, name, "Landroid/content/Context;");
	if (!id.ok()) return id.error();
	auto reference = allocateObjectRecord(impl, 0);
	if (!reference.ok()) return reference.error();
	binding_->context = reference.value();
	classRecord(field(id.value())->class_object)->static_values.emplace(id.value(), binding_->context);
	methods_[method_by_id_.at(package_id)].shim = [](JavaWorld &world, InvokeContext &call) -> Result<uint64_t> {
		if (call.receiver != world.binding_->context)
			return Error{ ErrorCode::InvalidArgument, "receiver is outside the recorded package binding" };
		return world.boundPackageName();
	};
	methods_[method_by_id_.at(getter)].shim = [](JavaWorld &world, InvokeContext &call) -> Result<uint64_t> {
		auto &snapshot = *world.binding_;
		if (call.receiver != snapshot.context)
			return Error{ ErrorCode::InvalidArgument, "receiver is outside the recorded package binding" };
		if (!snapshot.path_string)
		{
			auto path = world.newString(snapshot.code_path);
			if (!path.ok()) return path.error();
			snapshot.path_string = path.value();
		}
		return snapshot.path_string;
	};
	return {};
}

Result<uint64_t> JavaWorld::readStaticField(uint64_t, uint64_t field_id)
{
	const FieldRecord *record = field(field_id);
	if (record == nullptr || !record->is_static)
	{
		return Error{ ErrorCode::NotFound, "static field is not declared" };
	}
	ClassRecord *owner = classRecord(record->class_object);
	if (owner == nullptr)
	{
		return Error{ ErrorCode::Internal, "static field owner disappeared" };
	}
	if (record->declaration_only)
	{
		// A static field must return the same Java object across repeated JNI reads.
		auto cached = owner->static_values.find(field_id);
		if (cached != owner->static_values.end()) return cached->second;
		const auto key = owner->descriptor + "." + record->name + ":" + record->signature;
		const std::string *input = nullptr;
		std::optional<std::string> literal;
		if (owner->source == ClassSource::FrameworkDex)
		{
			auto value = framework_fields_.find(key);
			if (value != framework_fields_.end()) input = &value->second;
			else if (framework_.dex && owner->descriptor.starts_with("android/") &&
				record->signature == "Ljava/lang/String;")
			{
				auto encoded = framework_.dex->publicStringConstant(owner->descriptor, record->name);
				if (!encoded.ok()) return managedError(encoded.error());
				literal = std::move(encoded).value();
				if (literal) input = &*literal;
			}
		}
		else if (auto value = dex_strings_.find(field_id); value != dex_strings_.end()) input = &value->second;
		if (!input) return unavailableField(*record);
		if (record->kind == ValueKind::Int)
		{
			const auto &text = *input;
			int32_t number = 0;
			auto parsed = std::from_chars(text.data(), text.data() + text.size(), number);
			if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
				return managedError({ ErrorCode::InvalidArgument, "invalid decimal integer for " + key });
			return static_cast<uint32_t>(number);
		}
		if (record->signature != "Ljava/lang/String;") return unavailableField(*record);
		auto string = newString(*input);
		if (!string.ok()) return managedError(string.error());
		owner->static_values.emplace(field_id, string.value());
		return string.value();
	}
	if (record->managed)
	{
		return readManagedField(*record, std::nullopt);
	}
	const auto found = owner->static_values.find(field_id);
	return found == owner->static_values.end() ? 0 : found->second;
}

Result<void> JavaWorld::writeStaticField(uint64_t, uint64_t field_id, uint64_t value)
{
	const FieldRecord *record = field(field_id);
	if (record == nullptr || !record->is_static)
	{
		return Error{ ErrorCode::NotFound, "static field is not declared" };
	}
	if (record->declaration_only)
	{
		// The guest supplies the entire value. An unwritten field remains
		// unknown, and an explicit null remains a stored value.
		if (!record->writable_dex_string || dex_strings_.contains(field_id))
			return unavailableField(*record);
		if (value && (classOf(value) != string_class_ || !strings_.contains(value)))
			return managedError({ ErrorCode::InvalidArgument, "expected a String value for " + record->name });
	}
	if (record->managed)
	{
		return managedError({ ErrorCode::Unsupported, "ART fields are read-only" });
	}
	ClassRecord *owner = classRecord(record->class_object);
	if (owner == nullptr)
	{
		return Error{ ErrorCode::Internal, "static field owner disappeared" };
	}
	owner->static_values[field_id] = value;
	return {};
}

Result<uint64_t> JavaWorld::newArray(ArrayElementKind kind,
	uint64_t length,
	uint64_t element_class,
	uint64_t initial_element)
{
	if (length > kMaxArrayLength)
	{
		return Error{ ErrorCode::InvalidArgument, "array is too large" };
	}

	std::string descriptor = "[";
	if (kind == ArrayElementKind::Object)
	{
		if (element_class == 0)
		{
			element_class = object_class_;
		}
		if (classRecord(element_class) == nullptr)
		{
			return Error{ ErrorCode::NotFound, "array element class is not declared" };
		}
		if (initial_element && !isInstanceOf(initial_element, element_class))
		{
			return Error{ ErrorCode::InvalidArgument, "incompatible initial array element" };
		}
		const auto name = descriptorOfClass(element_class);
		if (name.empty() || name.find_first_not_of('[') >= 255)
		{
			return Error{ ErrorCode::InvalidArgument, "invalid array component" };
		}
		descriptor += name.front() == '[' ? std::string(name) : "L" + std::string(name) + ";";
	}
	else
	{
		descriptor.push_back(arrayPrimitiveTag(kind));
	}
	auto declared = arrayClass(descriptor, kind == ArrayElementKind::Object ? element_class : 0);
	if (!declared.ok())
	{
		return declared.error();
	}

	const uint64_t element_size = arrayElementSize(kind);
	const uint64_t bytes = length * element_size;
	// Near-sized arrays can share cleared storage across collection cycles.
	const bool recyclable = managed_code_ && bytes <= kManagedArrayBytes;
	const auto capacity = recyclable ? std::bit_ceil(std::max<uint64_t>(bytes, 8)) : std::max<uint64_t>(bytes, 8);
	auto storage = [&]() -> Result<uint64_t> {
		if (!recyclable) return arena_.allocate(capacity, 8);
		const auto pool = free_array_storage_.find(capacity);
		if (pool == free_array_storage_.end()) return arena_.allocate(capacity, 8);
		const auto recycled = pool->second.back();
		pool->second.pop_back();
		if (pool->second.empty()) free_array_storage_.erase(pool);
		return recycled;
	}();
	if (!storage.ok())
	{
		return storage.error();
	}
	std::vector<uint8_t> zeros(bytes == 0 ? 8 : static_cast<size_t>(bytes), 0);
	auto cleared = memory_.write(GuestVA{ storage.value() }, zeros.data(), zeros.size());
	if (!cleared.ok())
	{
		return cleared.error();
	}
	if (kind == ArrayElementKind::Object && initial_element != 0 && length != 0)
	{
		std::vector<uint64_t> elements(static_cast<size_t>(length), initial_element);
		auto written = memory_.write(GuestVA{ storage.value() }, elements.data(),
			elements.size() * sizeof(uint64_t));
		if (!written.ok())
		{
			return written.error();
		}
	}

	auto object = allocateObject(declared.value());
	if (!object.ok())
	{
		return object.error();
	}
	ObjectRecord &record = objects_[object.value()];
	record.is_array = true;
	record.array_kind = kind;
	record.array_length = length;
	record.array_storage = storage.value();
	record.array_capacity = capacity;
	record.array_element_class = kind == ArrayElementKind::Object ? element_class : 0;
	return object.value();
}

Result<ArrayView> JavaWorld::arrayView(uint64_t object) const
{
	const ObjectRecord *record = objectRecord(object);
	if (record == nullptr || !record->is_array)
	{
		return Error{ ErrorCode::InvalidArgument, "object is not an array" };
	}
	ArrayView view;
	view.kind = record->array_kind;
	view.length = record->array_length;
	view.storage = record->array_storage;
	view.element_class = record->array_element_class;
	return view;
}

Result<uint64_t> JavaWorld::readArrayElement(uint64_t object, uint64_t index) const
{
	auto view = arrayView(object);
	if (!view.ok())
	{
		return view.error();
	}
	if (view.value().kind != ArrayElementKind::Object)
	{
		return Error{ ErrorCode::InvalidArgument, "object is not an object array" };
	}
	if (index >= view.value().length)
	{
		return Error{ ErrorCode::InvalidArgument, "array index is out of bounds" };
	}
	uint64_t value = 0;
	auto read = memory_.read(GuestVA{ view.value().storage + index * 8 }, &value, sizeof(value));
	if (!read.ok())
	{
		return read.error();
	}
	return value;
}

Result<void> JavaWorld::writeArrayElement(uint64_t object, uint64_t index, uint64_t value)
{
	auto view = arrayView(object);
	if (!view.ok())
	{
		return view.error();
	}
	if (view.value().kind != ArrayElementKind::Object)
	{
		return Error{ ErrorCode::InvalidArgument, "object is not an object array" };
	}
	if (index >= view.value().length)
	{
		return Error{ ErrorCode::InvalidArgument, "array index is out of bounds" };
	}
	if (value && !isInstanceOf(value, view.value().element_class))
	{
		return Error{ ErrorCode::InvalidArgument, "incompatible array element" };
	}
	return memory_.write(GuestVA{ view.value().storage + index * 8 }, &value, sizeof(value));
}

Result<void> JavaWorld::setStringContent(uint64_t object, std::string_view utf8)
{
	if (object == 0 || classOf(object) != string_class_)
	{
		return Error{ ErrorCode::InvalidArgument, "object is not a java/lang/String" };
	}
	strings_[object] = utf8ToUtf16(utf8);
	return {};
}

Result<uint64_t> JavaWorld::newString(std::string_view utf8)
{
	return newStringUtf16(utf8ToUtf16(utf8));
}

Result<uint64_t> JavaWorld::newStringUtf16(std::u16string value)
{
	if (string_class_ == 0)
	{
		return Error{ ErrorCode::NotFound, "java/lang/String is not declared" };
	}
	auto object = allocateObject(string_class_);
	if (!object.ok())
	{
		return object.error();
	}
	strings_[object.value()] = std::move(value);
	return object.value();
}

Result<std::string> JavaWorld::stringUtf8(uint64_t object) const
{
	const auto found = strings_.find(object);
	if (found == strings_.end())
	{
		return Error{ ErrorCode::InvalidArgument, "object is not a string" };
	}
	return utf16ToUtf8(found->second);
}

Result<std::string> JavaWorld::stringModifiedUtf8(uint64_t object) const
{
	const auto found = strings_.find(object);
	if (found == strings_.end())
	{
		return Error{ ErrorCode::InvalidArgument, "object is not a string" };
	}
	return utf16ToUtf8(found->second, true);
}

Result<uint64_t> JavaWorld::stringLength(uint64_t object) const
{
	const auto found = strings_.find(object);
	if (found == strings_.end())
	{
		return Error{ ErrorCode::InvalidArgument, "object is not a string" };
	}
	return found->second.size();
}

Result<uint64_t> JavaWorld::stringCharAt(uint64_t object, uint64_t index) const
{
	const auto found = strings_.find(object);
	if (found == strings_.end())
	{
		return Error{ ErrorCode::InvalidArgument, "object is not a string" };
	}
	if (index >= found->second.size())
	{
		return Error{ ErrorCode::InvalidArgument, "string index out of range" };
	}
	return found->second[index];
}

Result<bool> JavaWorld::stringEquals(uint64_t first, uint64_t second) const
{
	const auto first_text = strings_.find(first);
	if (first_text == strings_.end())
	{
		return Error{ ErrorCode::InvalidArgument, "left operand is not a string" };
	}
	if (first == second)
	{
		return true;
	}
	const auto second_text = strings_.find(second);
	if (second_text == strings_.end())
	{
		return false;
	}
	return first_text->second == second_text->second;
}

Result<uint64_t> JavaWorld::importNativeMethod(const ClassRecord &klass, std::string_view name,
	std::string_view signature, std::optional<bool> required_static)
{
	auto native = managed_code_->lookupNativeMethod(managedOwner(klass), name, signature);
	if (!native.ok())
	{
		return managedError(native.error());
	}
	if (!native.value() || (required_static && *native.value() != *required_static))
	{
		return uint64_t{ 0 };
	}
	auto declared = declareMethod(klass.object, name, signature, *native.value(), {});
	if (!declared.ok())
	{
		return managedError(declared.error());
	}
	return declared;
}

JavaUsage JavaWorld::javaUsage() const
{
	JavaUsage usage;
	usage.has_backend = hasManagedCode();
	if (managed_code_)
	{
		usage.art = managed_code_->artProcessUsage();
	}
	const bool scoped = hasManagedScopes();
	if (scoped || (!managed_code_ && hasDexDeclarations())) usage.class_loaders.resize(loaders_.size());
	for (size_t id = 0; id < loaders_.size(); ++id)
	{
		const auto &loader = loaders_[id];
		if (!usage.class_loaders.empty() && knownLoader(id))
		{
			auto &entry = usage.class_loaders[id];
			entry.id = id;
			if (id) entry.parent = loader.parent;
			entry.type = loader.type;
			entry.source = !id ? "boot" : !scoped ? "dex" : id == 1 ? "primary" :
				id == kContextLoader ? "context" : "dynamic";
			const auto *object = objectRecord(loader.object);
			if (object && object->managed_id) entry.object_id = object->managed_id;
		}
		if (loader.dex) usage.dex_files = usage.dex_files.value_or(0) + loader.dex->verifiedFileCount();
	}
	for (const auto *archive : { &framework_, &core_libart_ })
	{
		if (archive->dex) usage.framework_dex_files += archive->dex->verifiedFileCount();
	}
	for (const auto &klass : classes_)
	{
		if (!usage.class_loaders.empty()) ++usage.class_loaders[klass.loader].classes;
		switch (klass.source)
		{
		case ClassSource::Local: ++usage.local_classes; break;
		case ClassSource::Managed: ++usage.imported_classes; break;
		case ClassSource::ApkDex: ++usage.dex_classes; break;
		case ClassSource::BootApi: ++usage.boot_api_classes; break;
		case ClassSource::FrameworkDex: ++usage.framework_classes; break;
		}
	}
	if (managed_application_)
	{
		const auto *app = objectRecord(managed_application_);
		const auto *klass = classRecord(app->class_object);
		const auto *loader = objectRecord(loaders_[kPrimaryLoader].object);
		usage.application = ApplicationUsage{ app->managed_id, klass->descriptor, klass->loader,
			loader->managed_id, objectRecord(managed_context_)->managed_id };
	}
	usage.imported_objects = managed_objects_.size();
	usage.peak_imported_objects = peak_imported_objects_;
	usage.released_objects = released_objects_;
	usage.registered_natives = registeredNativeCount();
	if (!usage.class_loaders.empty())
	{
		for (const auto &[id, guest] : managed_objects_)
			++usage.class_loaders[classRecord(classOf(guest))->loader].objects;
		for (const auto &method : methods_)
			if (method.native_address) ++usage.class_loaders[classRecord(method.class_object)->loader].registered_natives;
		if (loaders_.size() > kContextLoader && !knownLoader(kContextLoader))
			usage.class_loaders.erase(usage.class_loaders.begin() + kContextLoader);
	}
	return usage;
}

bool JavaWorld::hasNativeInRange(uint64_t base, uint64_t span) const
{
	return std::any_of(methods_.begin(), methods_.end(), [=](const MethodRecord &method) {
		return method.native_address && method.native_address >= base && method.native_address - base < span;
	});
}

uint64_t JavaWorld::registeredNativeCount() const
{
	return std::count_if(methods_.begin(), methods_.end(),
		[](const MethodRecord &method) { return method.native_address != 0; });
}

Result<void> JavaWorld::registerNative(uint64_t class_object,
	std::string_view name,
	std::string_view signature,
	uint64_t address)
{
	ClassRecord *klass = classRecord(class_object);
	if (klass == nullptr)
	{
		return Error{ ErrorCode::NotFound, "RegisterNatives on an unknown class" };
	}
	if (address == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "RegisterNatives requires a non-null function" };
	}
	if (signature.starts_with('!')) signature.remove_prefix(1);
	const std::string static_key = methodKey(name, signature, true);
	const std::string instance_key = methodKey(name, signature, false);
	MethodRecord *record = nullptr;
	for (const ClassRecord *owner = klass; owner != nullptr;)
	{
		auto found = owner->methods.find(static_key);
		if (found == owner->methods.end()) found = owner->methods.find(instance_key);
		if (found != owner->methods.end())
		{
			record = &methods_[found->second];
			break;
		}
		// ART also checks each superclass for a matching declaration.
		if (owner->source != ClassSource::ApkDex && owner->source != ClassSource::FrameworkDex) break;
		owner = classRecord(owner->super_class);
	}
	if (record == nullptr && klass->source == ClassSource::Managed)
	{
		auto imported = importNativeMethod(*klass, name, signature, std::nullopt);
		if (!imported.ok())
		{
			return imported.error();
		}
		if (imported.value() != 0)
		{
			record = &methods_[method_by_id_.at(imported.value())];
		}
	}
	if (record == nullptr)
	{
		return Error{ ErrorCode::NotFound,
			"native method " + std::string(name) + std::string(signature) +
				" is not declared by the environment or DEX" };
	}
	if (record->dex_non_native)
	{
		return Error{ ErrorCode::InvalidArgument, "RegisterNatives requires an ACC_NATIVE declaration" };
	}
	if (record->shim)
	{
		return Error{ ErrorCode::AlreadyExists,
			"method " + std::string(name) + " already has a host implementation" };
	}
	if (klass->source == ClassSource::Managed)
	{
		if (auto *bridge = nativeBridge())
		{
			auto bound = bridge->bindNative(managedOwner(*klass), record->name, record->signature, record->id, record->is_static);
			if (!bound.ok())
			{
				if (bound.error().code != ErrorCode::Unsupported) return managedError(bound.error());
				DUCKEMU_WARN("jni: host registration only for %s.%s%s: %s", klass->descriptor.c_str(),
					record->name.c_str(), record->signature.c_str(), bound.error().message.c_str());
			}
		}
	}
	record->native_address = address;
	return {};
}

const JavaWorld::ClassRecord *JavaWorld::classRecord(uint64_t class_object) const
{
	const auto found = class_by_object_.find(class_object);
	return found == class_by_object_.end() ? nullptr : &classes_[found->second];
}

JavaWorld::ClassRecord *JavaWorld::classRecord(uint64_t class_object)
{
	const auto found = class_by_object_.find(class_object);
	return found == class_by_object_.end() ? nullptr : &classes_[found->second];
}

const JavaWorld::ObjectRecord *JavaWorld::objectRecord(uint64_t object) const
{
	const auto found = objects_.find(object);
	return found == objects_.end() ? nullptr : &found->second;
}

JavaWorld::ObjectRecord *JavaWorld::objectRecord(uint64_t object)
{
	const auto found = objects_.find(object);
	return found == objects_.end() ? nullptr : &found->second;
}

} // namespace duckemu::runtime::jni
