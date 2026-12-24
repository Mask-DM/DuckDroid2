// SPDX-License-Identifier: GPL-2.0-only
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "common/id/ids.hpp"
#include "runtime/clock/runtime_clock.hpp"
#include "runtime/jni/envs/envs.hpp"
#include "runtime/jni/world/java_world.hpp"
#include "runtime/memory/address_space.hpp"

namespace duckemu::runtime::jni::envs
{
namespace
{

uint64_t identityHash(uint64_t object)
{
	// Stable for the lifetime of the object, non-zero for non-null objects.
	return (object >> 4) & 0x7FFFFFFFu;
}

Result<void> declare(JavaWorld &world,
	uint64_t klass,
	const char *name,
	const char *signature,
	bool is_static,
	ShimHandler shim)
{
	auto declared = world.declareMethod(klass, name, signature, is_static, std::move(shim));
	if (!declared.ok())
	{
		return declared.error();
	}
	return {};
}

std::string objectToString(JavaWorld &world, uint64_t object)
{
	const uint64_t klass = world.classOf(object);
	std::string name = descriptorToClassName(world.descriptorOfClass(klass));
	name += '@';
	char address[32];
	std::snprintf(address, sizeof(address), "%llx", static_cast<unsigned long long>(object));
	name += address;
	return name;
}

Result<void> installObject(JavaWorld &world)
{
	const uint64_t object = world.findClass("java/lang/Object");
	if (object == 0)
	{
		return Error{ ErrorCode::Internal, "java/lang/Object is not bootstrapped" };
	}

	auto result = declare(world, object, "getClass", "()Ljava/lang/Class;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.classOf(call.receiver);
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, object, "hashCode", "()I", false,
		[](JavaWorld &, InvokeContext &call) -> Result<uint64_t> {
			return identityHash(call.receiver);
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, object, "equals", "(Ljava/lang/Object;)Z", false,
		[](JavaWorld &, InvokeContext &call) -> Result<uint64_t> {
			return call.args[0] == call.receiver ? uint64_t{ 1 } : uint64_t{ 0 };
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, object, "toString", "()Ljava/lang/String;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.newString(objectToString(java, call.receiver));
		});
	return result;
}

Result<uint64_t> makeMethodObject(JavaWorld &world, uint64_t method_id)
{
	const uint64_t method_class = world.findClass("java/lang/reflect/Method");
	if (method_class == 0)
	{
		return Error{ ErrorCode::NotFound, "java/lang/reflect/Method is not installed" };
	}
	const uint64_t id_field = world.findField(method_class, "__id", "J", false);
	auto object = world.allocateObject(method_class);
	if (!object.ok())
	{
		return object.error();
	}
	auto written = world.writeInstanceField(object.value(), id_field, method_id);
	if (!written.ok())
	{
		return written.error();
	}
	return object.value();
}

Result<uint64_t> makeFieldObject(JavaWorld &world, uint64_t field_id)
{
	const uint64_t field_class = world.findClass("java/lang/reflect/Field");
	if (field_class == 0)
	{
		return Error{ ErrorCode::NotFound, "java/lang/reflect/Field is not installed" };
	}
	const uint64_t id_field = world.findField(field_class, "__id", "J", false);
	auto object = world.allocateObject(field_class);
	if (!object.ok())
	{
		return object.error();
	}
	auto written = world.writeInstanceField(object.value(), id_field, field_id);
	if (!written.ok())
	{
		return written.error();
	}
	return object.value();
}

const PrimitiveClass *wrapperFor(ValueKind kind)
{
	for (const auto &type : kPrimitiveClasses)
		if (type.tag != 'V' && valueKindOf(type.tag, nullptr) == kind) return &type;
	return nullptr;
}

// Method.invoke and Field.get must box through the same factory as a JNI caller.
Result<uint64_t> boxValue(JavaWorld &world, InvokeContext &outer, ValueKind kind, uint64_t raw)
{
	if (kind == ValueKind::Object) return raw;
	if (kind == ValueKind::Void) return uint64_t{ 0 };
	const auto *type = wrapperFor(kind);
	if (!type) return Error{ ErrorCode::InvalidArgument, "invalid primitive result type" };
	const auto klass = world.findClass(type->wrapper);
	const auto *factory = world.method(world.findMethod(klass, "valueOf", type->factorySignature(), true));
	if (!factory) return Error{ ErrorCode::NotFound, "missing primitive wrapper factory" };
	InvokeContext call;
	call.tid = outer.tid;
	call.loader = outer.loader;
	call.args = { raw };
	auto result = world.invokeShim(*factory, call);
	if (call.thrown) outer.thrown = call.thrown;
	return result;
}

// The value field is private in libcore. Dispatch the public getter against
// the actual receiver so pre-existing local objects also remain readable.
Result<uint64_t> unboxArgument(JavaWorld &world, ValueKind kind, uint64_t object, InvokeContext *outer = nullptr)
{
	const auto *type = wrapperFor(kind);
	if (!type) return Error{ ErrorCode::InvalidArgument, "invalid primitive argument type" };
	const auto klass = world.findClass(type->wrapper);
	if (!klass) return Error{ ErrorCode::NotFound, "primitive wrapper is not installed" };
	if (!object || !world.isInstanceOf(object, klass))
		return Error{ ErrorCode::InvalidArgument, std::string("expected ") + type->wrapper };
	const auto *getter = world.method(world.findMethod(klass, type->getterName(), type->getterSignature(), false));
	if (!getter) return Error{ ErrorCode::NotFound, "missing primitive wrapper getter" };
	InvokeContext call;
	call.receiver = object;
	if (outer)
	{
		call.tid = outer->tid;
		call.loader = outer->loader;
	}
	auto result = world.invokeShim(*getter, call);
	if (call.thrown)
	{
		if (!outer) return Error{ ErrorCode::EmulationFault, "primitive wrapper getter threw" };
		outer->thrown = call.thrown;
	}
	return result;
}

bool primitiveName(std::string_view name)
{
	return std::ranges::any_of(kPrimitiveClasses, [name](const auto &type) { return name == type.descriptor; });
}

Result<uint64_t> reflectedType(JavaWorld &world, InvokeContext &call, uint64_t owner, std::string_view type)
{
	auto loader = world.definingLoader(owner);
	// A primitive Class is always a bootstrap mirror, even when the worker
	// cannot identify the declaring loader of the reflected method.
	if (type.size() == 1)
	{
		for (const auto &primitive : kPrimitiveClasses)
		{
			if (primitive.tag == type.front())
			{
				type = primitive.descriptor;
				loader = 0;
				break;
			}
		}
	}
	else if (type.starts_with('L'))
	{
		type = type.substr(1, type.size() - 2);
	}
	if (!loader) return Error{ ErrorCode::Unsupported, "unknown declaring ClassLoader" };
	auto resolved = type.starts_with('[') ? world.findArrayClass(type, *loader) : world.resolveClass(type, *loader);
	if (!resolved.ok() || !resolved.value())
	{
		call.failed_lookup = InvokeContext::ClassRequest{ std::string(type), *loader };
		if (!resolved.ok()) return resolved.error();
		return Error{ ErrorCode::NotFound, "unresolved member type: " + std::string(type) };
	}
	return resolved;
}

// declareMethod already validated the signature. Retain each exact descriptor
// here because the ABI treats all arrays and reference types as Object.
Result<std::vector<uint64_t>> parameterTypes(JavaWorld &world, InvokeContext &call, const MethodRecord &method)
{
	std::string_view rest(method.signature);
	rest.remove_prefix(1);
	std::vector<uint64_t> types;
	types.reserve(method.parsed.args.size());
	while (types.size() < method.parsed.args.size())
	{
		const auto element = rest.find_first_not_of('[');
		const auto end = rest[element] == 'L' ? rest.find(';', element) + 1 : element + 1;
		auto type = reflectedType(world, call, method.class_object, rest.substr(0, end));
		if (!type.ok()) return type.error();
		types.push_back(type.value());
		rest.remove_prefix(end);
	}
	return types;
}

enum class ClassLookup { ForName, Load, Find };

Result<uint64_t> lookupByName(JavaWorld &world, InvokeContext &call, ClassLookup lookup)
{
	const auto loader = lookup == ClassLookup::ForName ? call.loader.value_or(world.defaultLoader()) :
		world.loaderForObject(call.receiver);
	if (!loader) return Error{ ErrorCode::Unsupported, "unregistered ClassLoader receiver" };
	if (call.args.empty() || !call.args[0]) return Error{ ErrorCode::InvalidArgument, "null class name" };
	auto text = world.stringUtf8(call.args[0]);
	if (!text.ok()) return text.error();
	auto &name = text.value();
	// Android 15 BaseDexClassLoader.findClass passes the name to DexFile.
	// DotToDescriptor replaces dots and preserves existing internal separators.
	const bool dex_find = lookup == ClassLookup::Find && *loader && world.hasDexDeclarations() &&
		!world.hasManagedCode();
	if (name.empty() || primitiveName(name) || (!dex_find && name.find('/') != std::string::npos))
		return Error{ ErrorCode::NotFound, "invalid binary class name: " + name };
	std::replace(name.begin(), name.end(), '.', '/');
	if (dex_find && !validInternalClassName(name))
		return Error{ ErrorCode::NotFound, "invalid DEX class name: " + name };

	// This host lookup supplies class metadata only. Running <clinit> needs ART.
	auto resolved = lookup == ClassLookup::ForName && name.front() == '[' ?
		world.findArrayClass(name, *loader) : world.resolveClass(name, *loader, lookup == ClassLookup::Find);
	if (!resolved.ok() || !resolved.value()) call.failed_lookup = InvokeContext::ClassRequest{ name, *loader };
	if (!resolved.ok()) return resolved.error();
	if (!resolved.value()) return Error{ ErrorCode::NotFound, "class not found: " + name };
	return resolved;
}

Result<void> installClass(JavaWorld &world)
{
	const uint64_t klass = world.findClass("java/lang/Class");
	if (klass == 0)
	{
		return Error{ ErrorCode::Internal, "java/lang/Class is not bootstrapped" };
	}
	auto named = declare(world, klass, "getName", "()Ljava/lang/String;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.newString(descriptorToClassName(java.descriptorOfClass(call.receiver)));
		});
	if (!named.ok())
	{
		return named.error();
	}
	// Hidden field libcore exposes; reflection reads it to test member
	// visibility. Not carrying per-class access flags yet, so it reads 0.
	auto access_flags = world.declareField(klass, "accessFlags", "I", false);
	if (!access_flags.ok())
	{
		return access_flags.error();
	}
	auto class_loader = declare(world, klass, "getClassLoader", "()Ljava/lang/ClassLoader;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (primitiveName(java.descriptorOfClass(call.receiver))) return uint64_t{ 0 };
			return java.classLoaderOf(call.receiver);
		});
	if (!class_loader.ok()) return class_loader;
	auto for_name = declare(world, klass, "forName",
		"(Ljava/lang/String;)Ljava/lang/Class;", true,
		[](JavaWorld &java, InvokeContext &call) { return lookupByName(java, call, ClassLookup::ForName); });
	if (!for_name.ok())
	{
		return for_name;
	}

	// Local and DEX-only mirrors enumerate registered declarations. ART
	// mirrors dispatch through JavaWorld before these handlers are entered.
	auto methods = declare(world, klass, "getDeclaredMethods",
		"()[Ljava/lang/reflect/Method;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			const uint64_t method_class = java.findClass("java/lang/reflect/Method");
			if (method_class == 0)
			{
				return Error{ ErrorCode::NotFound,
					"java/lang/reflect/Method is not installed" };
			}
			const std::vector<uint64_t> ids = java.declaredMethods(call.receiver);
			auto array = java.newArray(ArrayElementKind::Object, ids.size(), method_class);
			if (!array.ok())
			{
				return array.error();
			}
			for (size_t index = 0; index < ids.size(); ++index)
			{
				auto object = makeMethodObject(java, ids[index]);
				if (!object.ok())
				{
					return object.error();
				}
				auto stored = java.writeArrayElement(array.value(), index, object.value());
				if (!stored.ok())
				{
					return stored.error();
				}
			}
			return array.value();
		});
	if (!methods.ok())
	{
		return methods;
	}
	auto declared_method = declare(world, klass, "getDeclaredMethod",
		"(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (call.args.size() < 2 || !call.args[0])
				return Error{ ErrorCode::InvalidArgument, "missing method name or parameter list" };
			auto name = java.stringUtf8(call.args[0]);
			if (!name.ok()) return name.error();
			size_t count = 0;
			if (call.args[1])
			{
				auto view = java.arrayView(call.args[1]);
				if (!view.ok()) return view.error();
				if (view.value().element_class != java.classClass())
					return Error{ ErrorCode::InvalidArgument, "expected Class[] parameter types" };
				count = view.value().length;
			}
			for (const uint64_t id : java.declaredMethods(call.receiver))
			{
				const auto *record = java.method(id);
				if (!record || record->name != name.value() || record->parsed.args.size() != count ||
					record->name == "<init>" || record->name == "<clinit>") continue;
				auto types = parameterTypes(java, call, *record);
				if (!types.ok()) return types.error();
				size_t matched = 0;
				for (const auto expected : types.value())
				{
					auto argument = java.readArrayElement(call.args[1], matched);
					if (!argument.ok()) return argument.error();
					if (argument.value() != expected) break;
					++matched;
				}
				if (matched == count) return makeMethodObject(java, id);
			}
			return Error{ ErrorCode::NotFound, "no matching declared method: " + name.value() };
		});
	if (!declared_method.ok())
	{
		return declared_method;
	}
	return declare(world, klass, "getDeclaredFields",
		"()[Ljava/lang/reflect/Field;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			const uint64_t field_class = java.findClass("java/lang/reflect/Field");
			if (field_class == 0)
			{
				return Error{ ErrorCode::NotFound,
					"java/lang/reflect/Field is not installed" };
			}
			const std::vector<uint64_t> ids = java.declaredFields(call.receiver);
			auto array = java.newArray(ArrayElementKind::Object, ids.size(), field_class);
			if (!array.ok())
			{
				return array.error();
			}
			for (size_t index = 0; index < ids.size(); ++index)
			{
				auto object = makeFieldObject(java, ids[index]);
				if (!object.ok())
				{
					return object.error();
				}
				auto stored = java.writeArrayElement(array.value(), index, object.value());
				if (!stored.ok())
				{
					return stored.error();
				}
			}
			return array.value();
		});
}

// Local reflection objects store engine member IDs. ART-owned Method and
// Field receivers retain their Java identities and use the managed call path.
Result<void> installReflection(JavaWorld &world)
{
	auto accessible = world.declareClass("java/lang/reflect/AccessibleObject",
		"java/lang/Object");
	if (!accessible.ok())
	{
		return accessible.error();
	}
	auto accessible_set = declare(world, accessible.value(), "setAccessible",
		"(Z)V", false, [](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
			return uint64_t{ 0 };
		});
	if (!accessible_set.ok())
	{
		return accessible_set;
	}
	auto accessible_get = declare(world, accessible.value(), "isAccessible", "()Z",
		false, [](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
			return uint64_t{ 0 };
		});
	if (!accessible_get.ok())
	{
		return accessible_get;
	}

	auto method = world.declareClass("java/lang/reflect/Method",
		"java/lang/reflect/AccessibleObject");
	if (!method.ok())
	{
		return method.error();
	}
	auto method_id = world.declareField(method.value(), "__id", "J", false);
	if (!method_id.ok())
	{
		return method_id.error();
	}
	const uint64_t method_id_field = method_id.value();

	auto method_name = declare(world, method.value(), "getName",
		"()Ljava/lang/String;", false,
		[method_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, method_id_field);
			if (!id.ok())
			{
				return id.error();
			}
			const MethodRecord *record = java.method(id.value());
			if (record == nullptr)
			{
				return uint64_t{ 0 };
			}
			return java.newString(record->name);
		});
	if (!method_name.ok())
	{
		return method_name;
	}
	auto method_declaring = declare(world, method.value(), "getDeclaringClass",
		"()Ljava/lang/Class;", false,
		[method_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, method_id_field);
			if (!id.ok())
			{
				return id.error();
			}
			const MethodRecord *record = java.method(id.value());
			return record == nullptr ? uint64_t{ 0 } : record->class_object;
		});
	if (!method_declaring.ok())
	{
		return method_declaring;
	}
	auto method_parameters = declare(world, method.value(), "getParameterTypes",
		"()[Ljava/lang/Class;", false,
		[method_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, method_id_field);
			if (!id.ok()) return id.error();
			const auto *record = java.method(id.value());
			if (!record) return Error{ ErrorCode::NotFound, "unknown reflected method" };
			auto types = parameterTypes(java, call, *record);
			if (!types.ok()) return types.error();
			auto array = java.newArray(ArrayElementKind::Object, types.value().size(), java.classClass());
			if (!array.ok()) return array.error();
			for (size_t i = 0; i < types.value().size(); ++i)
			{
				auto stored = java.writeArrayElement(array.value(), i, types.value()[i]);
				if (!stored.ok()) return stored.error();
			}
			return array;
		});
	if (!method_parameters.ok()) return method_parameters;
	auto method_return = declare(world, method.value(), "getReturnType",
		"()Ljava/lang/Class;", false,
		[method_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, method_id_field);
			if (!id.ok()) return id.error();
			const auto *record = java.method(id.value());
			if (!record) return Error{ ErrorCode::NotFound, "unknown reflected method" };
			const std::string_view signature(record->signature);
			return reflectedType(java, call, record->class_object, signature.substr(signature.find(')') + 1));
		});
	if (!method_return.ok())
	{
		return method_return;
	}
	auto method_modifiers = declare(world, method.value(), "getModifiers", "()I", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 0 }; });
	if (!method_modifiers.ok())
	{
		return method_modifiers;
	}
	// invoke() flips through the same shim a direct JNI call would reach, and
	// boxes a primitive result the way the Java language requires.
	auto method_invoke = declare(world, method.value(), "invoke",
		"(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false,
		[method_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, method_id_field);
			if (!id.ok())
			{
				return id.error();
			}
			const MethodRecord *record = java.method(id.value());
			if (record == nullptr || !record->shim)
			{
				return uint64_t{ 0 };
			}
			InvokeContext inner;
			inner.receiver = record->is_static || call.args.empty() ? 0 : call.args[0];
			inner.tid = call.tid;
			const uint64_t array = call.args.size() > 1 ? call.args[1] : 0;
			if (array == 0)
			{
				if (!record->parsed.args.empty())
				{
					return uint64_t{ 0 };
				}
			}
			else
			{
				auto view = java.arrayView(array);
				if (!view.ok())
				{
					return view.error();
				}
				if (view.value().length != record->parsed.args.size())
				{
					return uint64_t{ 0 };
				}
				for (size_t index = 0; index < record->parsed.args.size(); ++index)
				{
					auto element = java.readArrayElement(array, index);
					if (!element.ok())
					{
						return element.error();
					}
					const ValueKind kind = record->parsed.args[index];
					if (kind == ValueKind::Object)
					{
						inner.args.push_back(element.value());
						continue;
					}
					auto value = unboxArgument(java, kind, element.value(), &call);
					if (call.thrown) return uint64_t{ 0 };
					if (!value.ok())
					{
						return value.error();
					}
					inner.args.push_back(value.value());
				}
			}
			auto called = java.invokeShim(*record, inner);
			if (!called.ok())
			{
				return called.error();
			}
			if (inner.thrown)
			{
				// Method.invoke wraps the target exception. Use the real ART constructor
				// so getCause() can return the original object in this session.
				auto type = java.resolveClass("java/lang/reflect/InvocationTargetException");
				if (!type.ok()) return type.error();
				auto constructor_id = java.resolveMethod(type.value(), "<init>", "(Ljava/lang/Throwable;)V", false);
				if (!constructor_id.ok()) return constructor_id.error();
				const auto *constructor = java.method(constructor_id.value());
				if (!constructor || !constructor->managed_constructor)
					return Error{ ErrorCode::Unsupported, "missing ART InvocationTargetException constructor" };
				InvokeContext wrapper;
				wrapper.tid = call.tid;
				wrapper.args = { inner.thrown };
				auto result = constructor->shim(java, wrapper);
				if (!result.ok()) return result.error();
				call.thrown = wrapper.thrown ? wrapper.thrown : result.value();
				return uint64_t{ 0 };
			}
			return boxValue(java, call, record->parsed.result, called.value());
		});
	if (!method_invoke.ok())
	{
		return method_invoke;
	}

	auto field = world.declareClass("java/lang/reflect/Field",
		"java/lang/reflect/AccessibleObject");
	if (!field.ok())
	{
		return field.error();
	}
	auto field_id = world.declareField(field.value(), "__id", "J", false);
	if (!field_id.ok())
	{
		return field_id.error();
	}
	const uint64_t field_id_field = field_id.value();
	auto field_name = declare(world, field.value(), "getName", "()Ljava/lang/String;",
		false, [field_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, field_id_field);
			if (!id.ok())
			{
				return id.error();
			}
			const FieldRecord *record = java.field(id.value());
			if (record == nullptr)
			{
				return uint64_t{ 0 };
			}
			return java.newString(record->name);
		});
	if (!field_name.ok())
	{
		return field_name;
	}
	auto field_declaring = declare(world, field.value(), "getDeclaringClass",
		"()Ljava/lang/Class;", false,
		[field_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, field_id_field);
			if (!id.ok())
			{
				return id.error();
			}
			const FieldRecord *record = java.field(id.value());
			return record == nullptr ? uint64_t{ 0 } : record->class_object;
		});
	if (!field_declaring.ok())
	{
		return field_declaring;
	}
	auto field_type = declare(world, field.value(), "getType", "()Ljava/lang/Class;", false,
		[field_id_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, field_id_field);
			if (!id.ok()) return id.error();
			const auto *record = java.field(id.value());
			if (!record) return Error{ ErrorCode::NotFound, "unknown reflected field" };
			return reflectedType(java, call, record->class_object, record->signature);
		});
	if (!field_type.ok()) return field_type;
	const auto read_field = [field_id_field](JavaWorld &java,
				   InvokeContext &call) -> Result<uint64_t> {
		auto id = java.readInstanceField(call.receiver, field_id_field);
		if (!id.ok())
		{
			return id.error();
		}
		const FieldRecord *record = java.field(id.value());
		if (record == nullptr)
		{
			return uint64_t{ 0 };
		}
		const uint64_t target = call.args.empty() ? 0 : call.args[0];
		return record->is_static ? java.readStaticField(record->class_object, record->id) :
					   java.readInstanceField(target, record->id);
	};
	auto field_get = declare(world, field.value(), "get",
		"(Ljava/lang/Object;)Ljava/lang/Object;", false,
		[field_id_field, read_field](JavaWorld &java,
					   InvokeContext &call) -> Result<uint64_t> {
			auto id = java.readInstanceField(call.receiver, field_id_field);
			if (!id.ok())
			{
				return id.error();
			}
			const FieldRecord *record = java.field(id.value());
			if (record == nullptr)
			{
				return uint64_t{ 0 };
			}
			auto value = read_field(java, call);
			if (!value.ok())
			{
				return value.error();
			}
			return boxValue(java, call, record->kind, value.value());
		});
	if (!field_get.ok())
	{
		return field_get;
	}
	const struct
	{
		const char *name;
		const char *signature;
	} raw_getters[] = {
		{ "getBoolean", "(Ljava/lang/Object;)Z" },
		{ "getByte", "(Ljava/lang/Object;)B" },
		{ "getChar", "(Ljava/lang/Object;)C" },
		{ "getShort", "(Ljava/lang/Object;)S" },
		{ "getInt", "(Ljava/lang/Object;)I" },
		{ "getLong", "(Ljava/lang/Object;)J" },
	};
	Result<void> result;
	for (const auto &getter : raw_getters)
	{
		result = declare(world, field.value(), getter.name, getter.signature, false,
			read_field);
		if (!result.ok())
		{
			return result;
		}
	}
	return result;
}

Result<void> installClassLoader(JavaWorld &world)
{
	auto declared = world.declareClass("java/lang/ClassLoader", "java/lang/Object");
	if (!declared.ok()) return declared.error();
	const uint64_t klass = declared.value();
	auto boot = world.declareClass("java/lang/BootClassLoader", "java/lang/ClassLoader");
	if (!boot.ok()) return boot.error();

	// Only loader objects associated with a configured source can serve lookups.
	auto parent = declare(world, klass, "getParent", "()Ljava/lang/ClassLoader;", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto loader = java.loaderForObject(call.receiver);
			if (!loader) return Error{ ErrorCode::Unsupported, "unregistered ClassLoader receiver" };
			if (*loader == 0) return uint64_t{ 0 };
			return java.loaderObject(java.parentLoader(*loader));
		});
	if (!parent.ok()) return parent;
	auto find = declare(world, klass, "findClass",
		"(Ljava/lang/String;)Ljava/lang/Class;", false,
		[](JavaWorld &java, InvokeContext &call) { return lookupByName(java, call, ClassLookup::Find); });
	if (!find.ok()) return find;
	return declare(world, klass, "loadClass",
		"(Ljava/lang/String;)Ljava/lang/Class;", false,
		[](JavaWorld &java, InvokeContext &call) { return lookupByName(java, call, ClassLookup::Load); });
}

Result<void> installString(JavaWorld &world)
{
	auto sequence = world.declareClass("java/lang/CharSequence", "");
	if (!sequence.ok())
	{
		return sequence.error();
	}
	auto declared = world.declareClass("java/lang/String", "java/lang/Object");
	if (!declared.ok())
	{
		return declared.error();
	}
	const uint64_t klass = declared.value();

	auto result = declare(world, klass, "length", "()I", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.stringLength(call.receiver);
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "charAt", "(I)C", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.stringCharAt(call.receiver, call.args[0]);
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "equals", "(Ljava/lang/Object;)Z", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (call.args[0] == 0)
			{
				return uint64_t{ 0 };
			}
			auto equal = java.stringEquals(call.receiver, call.args[0]);
			if (!equal.ok())
			{
				// equals(null) / equals(non-String) is false, not an error.
				return uint64_t{ 0 };
			}
			return equal.value() ? uint64_t{ 1 } : uint64_t{ 0 };
		});
	if (!result.ok())
	{
		return result;
	}
	// java.lang.String.hashCode: s[0]*31^(n-1) + ... + s[n-1] over UTF-16.
	result = declare(world, klass, "hashCode", "()I", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto length = java.stringLength(call.receiver);
			if (!length.ok())
			{
				return length.error();
			}
			uint32_t hash = 0;
			for (uint64_t index = 0; index < length.value(); ++index)
			{
				auto character = java.stringCharAt(call.receiver, index);
				if (!character.ok())
				{
					return character.error();
				}
				hash = hash * 31u + static_cast<uint32_t>(character.value());
			}
			return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(hash)));
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "toString", "()Ljava/lang/String;", false,
		[](JavaWorld &, InvokeContext &call) -> Result<uint64_t> {
			return call.receiver;
		});
	if (!result.ok())
	{
		return result;
	}
	// String([B, String charsetName)V: native code commonly assembles text by
	// passing the byte[] and a charset name. The served targets pass UTF-8, so
	// the name is accepted but not interpreted.
	result = declare(world, klass, "<init>", "([BLjava/lang/String;)V", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (call.args.size() != 2 || call.args[0] == 0)
			{
				return Error{ ErrorCode::InvalidArgument,
					"String([B,String) needs a byte array" };
			}
			auto view = java.arrayView(call.args[0]);
			if (!view.ok())
			{
				return view.error();
			}
			if (view.value().kind != ArrayElementKind::Byte)
			{
				return Error{ ErrorCode::InvalidArgument,
					"String([B,String) expects a byte[]" };
			}
			std::string bytes(static_cast<size_t>(view.value().length), '\0');
			if (!bytes.empty())
			{
				auto read = java.memory().read(GuestVA{ view.value().storage },
					bytes.data(),
					bytes.size());
				if (!read.ok())
				{
					return read.error();
				}
			}
			auto set = java.setStringContent(call.receiver, bytes);
			if (!set.ok())
			{
				return set.error();
			}
			return uint64_t{ 0 };
		});
	if (!result.ok())
	{
		return result;
	}
	// String.getBytes(String charsetName)[B: the charset name is accepted but
	// the bytes are always UTF-8, matching String([B, String) above.
	return declare(world, klass, "getBytes", "(Ljava/lang/String;)[B", false,
		[](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto text = java.stringUtf8(call.receiver);
			if (!text.ok())
			{
				return text.error();
			}
			auto array = java.newArray(ArrayElementKind::Byte, text.value().size());
			if (!array.ok())
			{
				return array.error();
			}
			auto view = java.arrayView(array.value());
			if (!view.ok())
			{
				return view.error();
			}
			if (!text.value().empty())
			{
				auto written = java.memory().write(GuestVA{ view.value().storage },
					text.value().data(),
					text.value().size());
				if (!written.ok())
				{
					return written.error();
				}
			}
			return array.value();
		});
}

Result<void> installSystem(JavaWorld &world)
{
	auto declared = world.declareClass("java/lang/System", "java/lang/Object");
	if (!declared.ok())
	{
		return declared.error();
	}
	const uint64_t klass = declared.value();

	auto result = declare(world, klass, "currentTimeMillis", "()J", true,
		[](JavaWorld &java, InvokeContext &) -> Result<uint64_t> {
			return java.clock().nextRealtimeNs() / 1000000ULL;
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "nanoTime", "()J", true,
		[](JavaWorld &java, InvokeContext &) -> Result<uint64_t> {
			return java.clock().nextMonotonicNs();
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "identityHashCode", "(Ljava/lang/Object;)I", true,
		[](JavaWorld &, InvokeContext &call) -> Result<uint64_t> {
			return call.args[0] == 0 ? uint64_t{ 0 } : identityHash(call.args[0]);
		});
	if (!result.ok())
	{
		return result;
	}
	// System.getProperty serves the JVM properties the Android runtime seeds
	// itself (libcore System.initProperties); unknown keys are null, not "".
	// These are platform constants, not device values: ro.* belongs to the
	// property service and is deliberately not served here.
	return declare(world, klass, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;",
		true, [](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (call.args.empty() || call.args[0] == 0)
			{
				return uint64_t{ 0 };
			}
			auto key = java.stringUtf8(call.args[0]);
			if (!key.ok())
			{
				return key.error();
			}
			const char *value = nullptr;
			if (key.value() == "os.arch")
			{
				value = "aarch64";
			}
			else if (key.value() == "java.vm.version")
			{
				value = "2.1.0";
			}
			else if (key.value() == "java.vm.name")
			{
				value = "Dalvik";
			}
			else if (key.value() == "java.vendor")
			{
				value = "The Android Project";
			}
			else if (key.value() == "os.name")
			{
				value = "Linux";
			}
			if (value == nullptr)
			{
				return uint64_t{ 0 };
			}
			return java.newString(value);
		});
}

// java.lang.Thread: targets that label their signer output with the current
// thread need the object plus its name. One host thread serves the instance,
// so currentThread() always answers the same object.
Result<void> installThread(JavaWorld &world)
{
	auto declared = world.declareClass("java/lang/Thread", "java/lang/Object");
	if (!declared.ok())
	{
		return declared.error();
	}
	const uint64_t klass = declared.value();

	auto element = world.declareClass("java/lang/StackTraceElement", "java/lang/Object");
	if (!element.ok())
	{
		return element.error();
	}
	const uint64_t element_class = element.value();

	// StackTraceElement is a plain value holder; the platform's own trace is
	// empty, but targets resolve (and call) these members on elements they
	// receive from elsewhere.
	uint64_t class_name_field = 0;
	uint64_t method_name_field = 0;
	uint64_t file_name_field = 0;
	uint64_t line_number_field = 0;
	const auto declare_element_field = [&world, element_class](const char *name,
							       const char *signature,
							       uint64_t *slot) -> Result<void> {
		auto field = world.declareField(element_class, name, signature, false);
		if (!field.ok())
		{
			return field.error();
		}
		*slot = field.value();
		return {};
	};
	auto element_field = declare_element_field("className", "Ljava/lang/String;",
		&class_name_field);
	if (!element_field.ok())
	{
		return element_field;
	}
	element_field = declare_element_field("methodName", "Ljava/lang/String;",
		&method_name_field);
	if (!element_field.ok())
	{
		return element_field;
	}
	element_field = declare_element_field("fileName", "Ljava/lang/String;",
		&file_name_field);
	if (!element_field.ok())
	{
		return element_field;
	}
	element_field = declare_element_field("lineNumber", "I", &line_number_field);
	if (!element_field.ok())
	{
		return element_field;
	}
	auto element_result = declare(world, element_class, "<init>", "()V", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 0 }; });
	if (!element_result.ok())
	{
		return element_result;
	}
	const auto string_field_getter = [](uint64_t field) {
		return [field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.readInstanceField(call.receiver, field);
		};
	};
	for (const auto &getter : { std::make_pair("getClassName", class_name_field),
		     std::make_pair("getMethodName", method_name_field),
		     std::make_pair("getFileName", file_name_field) })
	{
		element_result = declare(world, element_class, getter.first,
			"()Ljava/lang/String;", false, string_field_getter(getter.second));
		if (!element_result.ok())
		{
			return element_result;
		}
	}
	element_result = declare(world, element_class, "getLineNumber", "()I", false,
		[line_number_field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			return java.readInstanceField(call.receiver, line_number_field);
		});
	if (!element_result.ok())
	{
		return element_result;
	}
	element_result = declare(world, element_class, "toString", "()Ljava/lang/String;", false,
		[class_name_field, method_name_field, file_name_field, line_number_field](
			JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			auto class_name = java.readInstanceField(call.receiver, class_name_field);
			auto method_name = java.readInstanceField(call.receiver, method_name_field);
			auto file_name = java.readInstanceField(call.receiver, file_name_field);
			auto line_number = java.readInstanceField(call.receiver, line_number_field);
			if (!class_name.ok() || !method_name.ok() || !file_name.ok() ||
				!line_number.ok())
			{
				return Error{ ErrorCode::Internal, "StackTraceElement is incomplete" };
			}
			auto text = [&java](uint64_t object) -> std::string {
				if (object == 0)
				{
					return {};
				}
				auto value = java.stringUtf8(object);
				return value.ok() ? value.value() : std::string{};
			};
			const std::string rendered = text(class_name.value()) + "." +
				text(method_name.value()) + "(" + text(file_name.value()) + ":" +
				std::to_string(static_cast<int32_t>(line_number.value())) + ")";
			return java.newString(rendered);
		});
	if (!element_result.ok())
	{
		return element_result;
	}

	auto thread = world.allocateObject(klass);
	if (!thread.ok())
	{
		return thread.error();
	}
	auto result = declare(world, klass, "<init>", "()V", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> { return uint64_t{ 0 }; });
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "currentThread", "()Ljava/lang/Thread;", true,
		[thread](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
			return thread.value();
		});
	if (!result.ok())
	{
		return result;
	}
	result = declare(world, klass, "getName", "()Ljava/lang/String;", false,
		[](JavaWorld &java, InvokeContext &) -> Result<uint64_t> {
			return java.newString("main");
		});
	if (!result.ok())
	{
		return result;
	}
	// The host thread has no managed frames, so the honest stack trace is the
	// empty array (the class is declared so the element type is real). Targets
	// use this for hook detection and accept an empty trace.
	return declare(world, klass, "getStackTrace", "()[Ljava/lang/StackTraceElement;",
		false, [element_class](JavaWorld &java, InvokeContext &) -> Result<uint64_t> {
			return java.newArray(ArrayElementKind::Object, 0, element_class);
		});
}

Result<void> installNumber(JavaWorld &world)
{
	auto declared = world.declareClass("java/lang/Number", "java/lang/Object");
	if (!declared.ok()) return declared.error();
	return {};
}

Result<uint64_t> installWrapper(JavaWorld &world, const PrimitiveClass &type)
{
	if (type.tag == 'V') return world.declareClass(type.wrapper, "java/lang/Object");
	const bool number = type.tag != 'Z' && type.tag != 'C';
	auto declared = world.declareClass(type.wrapper, number ? "java/lang/Number" : "java/lang/Object",
		JavaWorld::Construction::ArtWhenConfigured);
	if (!declared.ok()) return declared.error();
	const uint64_t klass = declared.value();
	auto value = world.declareField(klass, "value", std::string(1, type.tag), false);
	if (!value.ok()) return value.error();
	const uint64_t field = value.value();

	// These bodies serve instances owned by the local environment. JNI calls
	// with ART configured use the real constructor, factory and public getter.
	auto ctor = world.declareMethod(klass, "<init>", std::string("(") + type.tag + ")V", false,
		[field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (call.args.size() != 1) return Error{ ErrorCode::InvalidArgument, "expected one primitive" };
			auto stored = java.writeInstanceField(call.receiver, field, call.args[0]);
			if (!stored.ok()) return stored.error();
			return uint64_t{ 0 };
		});
	if (!ctor.ok()) return ctor.error();
	auto factory = world.declareMethod(klass, "valueOf", type.factorySignature(), true,
		[klass, field](JavaWorld &java, InvokeContext &call) -> Result<uint64_t> {
			if (call.args.size() != 1) return Error{ ErrorCode::InvalidArgument, "expected one primitive" };
			auto object = java.allocateObject(klass);
			if (!object.ok()) return object.error();
			auto stored = java.writeInstanceField(object.value(), field, call.args[0]);
			if (!stored.ok()) return stored.error();
			return object.value();
		});
	if (!factory.ok()) return factory.error();
	auto getter = world.declareMethod(klass, type.getterName(), type.getterSignature(), false,
		[field](JavaWorld &java, InvokeContext &call) {
			return java.readInstanceField(call.receiver, field);
		});
	if (!getter.ok()) return getter.error();
	return klass;
}

} // namespace

Result<int32_t> integerValue(JavaWorld &world, uint64_t object)
{
	auto value = unboxArgument(world, ValueKind::Int, object);
	if (!value.ok()) return value.error();
	return static_cast<int32_t>(value.value());
}

Result<bool> booleanValue(JavaWorld &world, uint64_t object)
{
	auto value = unboxArgument(world, ValueKind::Boolean, object);
	if (!value.ok()) return value.error();
	return value.value() != 0;
}

Result<uint64_t> longValue(JavaWorld &world, uint64_t object)
{
	return unboxArgument(world, ValueKind::Long, object);
}

// Primitive class objects: reflection compares parameter Types against the
// wrappers' TYPE fields, so `int.class` has to be a real Class object whose
// name is "int". The engine models it as a class with a primitive descriptor.
Result<void> installPrimitiveTypes(JavaWorld &world)
{
	for (const auto &type : kPrimitiveClasses)
	{
		auto installed = installWrapper(world, type);
		if (!installed.ok()) return installed.error();
		const uint64_t wrapper = installed.value();
		auto primitive = world.declareClass(type.descriptor, "");
		if (!primitive.ok())
		{
			return primitive.error();
		}
		auto field = world.declareField(wrapper, "TYPE", "Ljava/lang/Class;", true);
		if (!field.ok())
		{
			return field.error();
		}
		auto written = world.writeStaticField(wrapper, field.value(), primitive.value());
		if (!written.ok())
		{
			return written.error();
		}
	}
	return {};
}

Result<void> installJavaLang(JavaWorld &world)
{
	const auto installers = {
		installObject,
		installClass,
		installReflection,
		installClassLoader,
		installString,
		installSystem,
		installThread,
		installNumber,
		installPrimitiveTypes,
	};
	for (const auto installer : installers)
	{
		auto installed = installer(world);
		if (!installed.ok())
		{
			return installed.error();
		}
	}
	return {};
}

} // namespace duckemu::runtime::jni::envs
