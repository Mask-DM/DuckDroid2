// SPDX-License-Identifier: GPL-2.0-only
#include "runtime/jni/env/jni_state.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <utility>

#include "common/log/logger.hpp"
#include "runtime/backend/arm64_call.hpp"
#include "runtime/jni/abi/abi_adapter.hpp"
#include "runtime/jni/jni_layout.hpp"
#include "runtime/jni/world/java_world.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/event_bus.hpp"
#include "runtime/threads/scheduler.hpp"

namespace duckemu::runtime::jni
{
namespace
{

constexpr uint32_t kCallGroupSize = 30; // ten result kinds, three variants each

// DUCKEMU_JNI_TRACE=1 prints every managed Java call and field access with
// resolved arguments and the raw result. Development aid for environment
// packs: the strict-mode events only name what failed, not what ran.
bool jniTraceEnabled()
{
	static const bool enabled = std::getenv("DUCKEMU_JNI_TRACE") != nullptr;
	return enabled;
}

void traceResult(JavaWorld &world, ValueKind kind, uint64_t value)
{
	std::fprintf(stderr, " = 0x%llx", static_cast<unsigned long long>(value));
	if (kind == ValueKind::Object)
	{
		if (!value)
		{
			std::fputs(" returned_null=true", stderr);
		}
		else if (world.descriptorOfClass(world.classOf(value)) == "java/lang/String")
		{
			auto text = world.stringUtf8(value);
			if (text.ok()) std::fprintf(stderr, " \"%s\"", text.value().c_str());
		}
	}
	std::fputc('\n', stderr);
}

// JNI result kind by type index inside a Call group: Object, Boolean, Byte,
// Char, Short, Int, Long, Float, Double, Void.
constexpr ValueKind kCallKinds[] = {
	ValueKind::Object,
	ValueKind::Boolean,
	ValueKind::Byte,
	ValueKind::Char,
	ValueKind::Short,
	ValueKind::Int,
	ValueKind::Long,
	ValueKind::Float,
	ValueKind::Double,
	ValueKind::Void,
};

// Field access group: Object, Boolean, Byte, Char, Short, Int, Long, Float,
// Double -- nine kinds, no void.
constexpr ValueKind kFieldKinds[] = {
	ValueKind::Object,
	ValueKind::Boolean,
	ValueKind::Byte,
	ValueKind::Char,
	ValueKind::Short,
	ValueKind::Int,
	ValueKind::Long,
	ValueKind::Float,
	ValueKind::Double,
};

// Array slot groups repeat the same eight primitive kinds.
constexpr ArrayElementKind kArrayKinds[] = {
	ArrayElementKind::Boolean,
	ArrayElementKind::Byte,
	ArrayElementKind::Char,
	ArrayElementKind::Short,
	ArrayElementKind::Int,
	ArrayElementKind::Long,
	ArrayElementKind::Float,
	ArrayElementKind::Double,
};

bool isSupportedJniVersion(int64_t version)
{
	return version == kJniVersion1_1 || version == kJniVersion1_2 || version == kJniVersion1_4 ||
	       version == kJniVersion1_6;
}

struct CallSlot
{
	bool valid = false;
	bool is_static = false;
	ValueKind result = ValueKind::Void;
	CallVariant variant = CallVariant::Plain;
};

CallSlot decodeCallSlot(uint32_t slot)
{
	CallSlot decoded;
	if (slot >= JniSlotCallStaticObjectMethod && slot < JniSlotCallStaticObjectMethod + kCallGroupSize)
	{
		decoded.valid = true;
		decoded.is_static = true;
		const uint32_t offset = slot - JniSlotCallStaticObjectMethod;
		decoded.result = kCallKinds[offset / 3];
		decoded.variant = offset % 3 == 0 ? CallVariant::Plain
						  : (offset % 3 == 1 ? CallVariant::VaList : CallVariant::Array);
	}
	else if (slot >= JniSlotCallObjectMethod && slot < JniSlotCallObjectMethod + kCallGroupSize)
	{
		decoded.valid = true;
		decoded.is_static = false;
		const uint32_t offset = slot - JniSlotCallObjectMethod;
		decoded.result = kCallKinds[offset / 3];
		decoded.variant = offset % 3 == 0 ? CallVariant::Plain
						  : (offset % 3 == 1 ? CallVariant::VaList : CallVariant::Array);
	}
	return decoded;
}

struct FieldSlot
{
	bool valid = false;
	bool is_static = false;
	bool is_set = false;
	ValueKind kind = ValueKind::Object;
};

const char *invalidReceiver(uint64_t handle, uint64_t receiver, bool expects_class)
{
	if (!handle) return expects_class ? "null-class" : "null-receiver";
	return receiver && expects_class ? "invalid-class" : "invalid-reference";
}

FieldSlot decodeFieldSlot(uint32_t slot)
{
	FieldSlot decoded;
	if (slot >= JniSlotGetObjectField && slot < JniSlotGetObjectField + 9)
	{
		decoded.valid = true;
		decoded.kind = kFieldKinds[slot - JniSlotGetObjectField];
	}
	else if (slot >= JniSlotSetObjectField && slot < JniSlotSetObjectField + 9)
	{
		decoded.valid = true;
		decoded.is_set = true;
		decoded.kind = kFieldKinds[slot - JniSlotSetObjectField];
	}
	else if (slot >= JniSlotGetStaticObjectField && slot < JniSlotGetStaticObjectField + 9)
	{
		decoded.valid = true;
		decoded.is_static = true;
		decoded.kind = kFieldKinds[slot - JniSlotGetStaticObjectField];
	}
	else if (slot >= JniSlotSetStaticObjectField && slot < JniSlotSetStaticObjectField + 9)
	{
		decoded.valid = true;
		decoded.is_static = true;
		decoded.is_set = true;
		decoded.kind = kFieldKinds[slot - JniSlotSetStaticObjectField];
	}
	return decoded;
}

// Ordinary JNI is a fixed prototype: unlike Call*Method(...), F occupies
// the low 32 bits of an FP slot without variadic double promotion.
Result<Arm64Call> nativeFrame(RefTable &refs, uint64_t thread, uint64_t env, uint64_t receiver,
	const MethodSignature &signature, std::span<const uint64_t> values)
{
	if (signature.args.size() > kManagedNativeArgumentLimit)
		return Error{ ErrorCode::Unsupported, "native argument limit exceeded" };
	if (values.size() < signature.args.size())
		return Error{ ErrorCode::InvalidArgument, "too few native arguments" };
	auto target = refs.newLocal(thread, receiver);
	if (!target.ok()) return target.error();
	Arm64Call frame;
	frame.x[0] = env;
	frame.x[1] = target.value();
	frame.return_fp = isFloating(signature.result);
	size_t gp = 2;
	for (size_t i = 0; i < signature.args.size(); ++i)
	{
		const auto kind = signature.args[i];
		uint64_t raw = valueBits(kind, values[i]);
		if (kind == ValueKind::Object)
		{
			auto local = refs.newLocal(thread, raw);
			if (!local.ok()) return local.error();
			raw = local.value();
		}
		if (isFloating(kind))
		{
			if (frame.d_count < frame.d.size()) frame.d[frame.d_count++] = raw;
			else frame.stack.push_back(raw);
		}
		else if (gp < frame.x.size()) frame.x[gp++] = raw;
		else frame.stack.push_back(raw);
	}
	return frame;
}

} // namespace

JniState::JniState(RuntimeMemory &memory,
	ThunkTable &thunks,
	observer::EventBus *events,
	std::unique_ptr<JavaWorld> world)
	: memory_(memory)
	, thunks_(thunks)
	, events_(events)
	, world_(std::move(world))
	, refs_(memory, world_->arena())
{
}

JniState::~JniState() = default;

Result<void> JniState::inheritForkState(const JniState &parent)
{
	if (active_ || native_only_child_ || world_->hasManagedCode())
		return Error{ ErrorCode::InvalidArgument, "fork requires a fresh child JNI state" };
	if (env_table_ != parent.env_table_ || vm_table_ != parent.vm_table_ || vm_value_ != parent.vm_value_)
		return Error{ ErrorCode::Unsupported, "fork host JNI bootstrap addresses differ" };
	if (parent.active_ && !parent.world_->hasManagedCode())
		return Error{ ErrorCode::Unsupported, "fork after host JNI activity has no object/ref-table inheritance contract" };
	// Guest pages preserve the VM and JNIEnv pointers. Their child-owned thunks
	// must never resolve those pointers against a fresh, unrelated Java heap.
	native_only_child_ = parent.native_only_child_ || parent.world_->hasManagedCode();
	return {};
}

Result<std::unique_ptr<JniState> > JniState::create(RuntimeMemory &memory,
	ThunkTable &thunks,
	observer::EventBus *events,
	std::unique_ptr<JavaWorld> world)
{
	if (world == nullptr)
	{
		return Error{ ErrorCode::InvalidArgument, "JniState requires a Java world" };
	}
	std::unique_ptr<JniState> state(new JniState(memory, thunks, events, std::move(world)));
	if (auto created = state->createTables(); !created.ok())
	{
		return created.error();
	}
	return state;
}

Result<void> JniState::createTables()
{
	auto env_table = memory_.map(kGuestPageSize, PermReadWrite, "jni-env-table");
	if (!env_table.ok())
	{
		return env_table.error();
	}
	env_table_ = env_table.value();

	auto vm_table = memory_.map(kGuestPageSize, PermReadWrite, "jni-vm-table");
	if (!vm_table.ok())
	{
		return vm_table.error();
	}
	vm_table_ = vm_table.value();

	auto vm_slot = memory_.map(kGuestPageSize, PermReadWrite, "jni-java-vm");
	if (!vm_slot.ok())
	{
		return vm_slot.error();
	}
	vm_value_ = vm_slot.value();

	for (uint32_t slot = 0; slot < JniSlotCount; ++slot)
	{
		auto entry = thunks_.add(std::string("JNIEnv::") + jniSlotName(slot),
			[this, slot](HostCallArgs &args) -> Result<int64_t> {
				if (native_only_child_)
					return Error{ ErrorCode::Unsupported, "JNI unavailable in a native fork child before exec" };
				return invokeEnv(slot, args);
			}, ThunkSource::Jni);
		if (!entry.ok())
		{
			return entry.error();
		}
		const uint64_t address = entry.value().value();
		auto written = memory_.write(GuestVA{ env_table_.value() + slot * 8 }, &address, sizeof(address));
		if (!written.ok())
		{
			return written.error();
		}
	}

	for (uint32_t slot = 0; slot < JvmSlotCount; ++slot)
	{
		auto entry = thunks_.add(std::string("JavaVM::") + jvmSlotName(slot),
			[this, slot](HostCallArgs &args) -> Result<int64_t> {
				if (native_only_child_)
					return Error{ ErrorCode::Unsupported, "JNI unavailable in a native fork child before exec" };
				return invokeVm(slot, args);
			}, ThunkSource::Jni);
		if (!entry.ok())
		{
			return entry.error();
		}
		const uint64_t address = entry.value().value();
		auto written = memory_.write(GuestVA{ vm_table_.value() + slot * 8 }, &address, sizeof(address));
		if (!written.ok())
		{
			return written.error();
		}
	}

	const uint64_t table = vm_table_.value();
	if (auto written = memory_.write(vm_value_, &table, sizeof(table)); !written.ok())
	{
		return written.error();
	}

	// The tables are immutable once published. Backends created later replay
	// the region with these permissions.
	if (auto protected_table = memory_.protect(env_table_, kGuestPageSize, PermRead); !protected_table.ok())
	{
		return protected_table.error();
	}
	return memory_.protect(vm_table_, kGuestPageSize, PermRead);
}

Result<uint64_t> JniState::ensureEnvSlot(uint64_t thread_key)
{
	const auto found = env_slots_.find(thread_key);
	if (found != env_slots_.end())
	{
		return found->second.cell;
	}
	uint64_t cell = 0;
	if (!free_env_slots_.empty())
	{
		cell = free_env_slots_.back();
		free_env_slots_.pop_back();
	}
	else
	{
		auto allocated = world_->arena().allocate(sizeof(uint64_t), 8);
		if (!allocated.ok())
		{
			return allocated.error();
		}
		cell = allocated.value();
	}
	const uint64_t table = env_table_.value();
	auto written = memory_.write(GuestVA{ cell }, &table, sizeof(table));
	if (!written.ok())
	{
		free_env_slots_.push_back(cell);
		return written.error();
	}
	env_slots_.emplace(thread_key, EnvSlot{ cell });
	return cell;
}

JavaUsage JniState::javaUsage() const
{
	auto usage = world_->javaUsage();
	usage.local_refs = refs_.liveLocalCount();
	usage.global_refs = refs_.liveGlobalCount();
	usage.weak_global_refs = refs_.liveWeakGlobalCount();
	return usage;
}

void JniState::releaseThread(uint64_t thread_key)
{
	refs_.releaseThread(thread_key);

	const auto found = env_slots_.find(thread_key);
	if (found == env_slots_.end())
	{
		return;
	}
	const uint64_t zero = 0;
	(void)memory_.write(GuestVA{ found->second.cell }, &zero, sizeof(zero));
	free_env_slots_.push_back(found->second.cell);
	env_slots_.erase(found);
}

Result<uint64_t> JniState::newLocal(uint64_t thread_key, uint64_t object)
{
	return refs_.newLocal(thread_key, object);
}

Result<std::string> JniState::readUtf8(uint64_t address)
{
	if (address == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "null JNI string" };
	}
	std::string text;
	text.reserve(32);
	for (uint64_t offset = 0; offset < 4096; ++offset)
	{
		char character = 0;
		auto read = memory_.read(GuestVA{ address + offset }, &character, 1);
		if (!read.ok())
		{
			return read.error();
		}
		if (character == '\0')
		{
			return text;
		}
		text.push_back(character);
	}
	return Error{ ErrorCode::InvalidArgument, "unterminated JNI string" };
}

void JniState::publishMissing(observer::JniEventKind kind,
	std::string class_descriptor,
	std::string name,
	std::string signature,
	uint32_t slot,
	uint32_t tid,
	std::string reason,
	std::optional<uint64_t> loader_id)
{
	DUCKEMU_WARN("jni %s class=%s name=%s sig=%s slot=%s tid=%u reason=%s",
		std::string(observer::jniEventKindName(kind)).c_str(),
		class_descriptor.c_str(),
		name.c_str(),
		signature.c_str(),
		jniSlotName(slot),
		tid,
		reason.c_str());
	if (events_ == nullptr)
	{
		return;
	}
	observer::JniEvent event;
	event.kind = kind;
	event.class_descriptor = std::move(class_descriptor);
	event.name = std::move(name);
	event.signature = std::move(signature);
	event.slot = slot;
	event.tid = tid;
	event.reason = std::move(reason);
	event.loader_id = loader_id;
	events_->publishJni(std::move(event));
}

void JniState::publishUnsupported(uint32_t slot,
	uint32_t tid,
	std::string class_descriptor,
	std::string name,
	std::string signature)
{
	publishMissing(observer::JniEventKind::UnsupportedFunction, std::move(class_descriptor),
		std::move(name), std::move(signature), slot, tid);
}

int64_t JniState::invokeEnv(uint32_t slot, HostCallArgs &args)
{
	auto dispatch = [&]() {
		if (!jniTraceEnabled()) return dispatchEnv(slot, args);
		const auto pending = [&]() -> std::optional<bool> {
			// A nested invocation may change the attachment table.
			const auto it = env_slots_.find(args.thread_pointer);
			if (it == env_slots_.end() || it->second.cell != args.x[0]) return std::nullopt;
			return it->second.pending_exception != 0;
		};
		const auto before = pending();
		const auto result = dispatchEnv(slot, args);
		const auto after = pending();
		if (before && after && (*before != *after || slot == JniSlotExceptionCheck ||
			slot == JniSlotExceptionOccurred || slot == JniSlotExceptionClear || slot == JniSlotExceptionDescribe))
		{
			std::fprintf(stderr, "jni-exception tid=%u operation=%s before=%d after=%d\n",
				args.tid, jniSlotName(slot), *before, *after);
		}
		return result;
	};
	if (!world_->hasManagedCode()) return dispatch();
	// A callback can re-enter JNI with temporary objects only held on the
	// suspended ART stack. Wait for the outer request to publish its result.
	if (!env_depth_ && world_->needsManagedCollection(refs_.retirementCount()))
	{
		std::vector<uint64_t> pending;
		for (const auto &[key, state] : env_slots_)
			if (state.pending_exception) pending.push_back(state.pending_exception);
		auto collected = world_->collectManaged(refs_, std::move(pending));
		if (!collected.ok())
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction, {}, {}, {}, slot, args.tid,
				"managed-release-failed");
			return 0;
		}
	}

	struct Invocation
	{
		unsigned &depth;
		ManagedCodeBackend *bridge;
		NativeCallback previous;
		~Invocation()
		{
			if (bridge) bridge->swapNativeCallback(std::move(previous));
			--depth;
		}
	};
	Invocation current{ env_depth_, world_->nativeBridge(), {} };
	++env_depth_;
	if (current.bridge)
	{
		current.previous = current.bridge->swapNativeCallback(
			[this, &args](uint64_t id, std::span<const ManagedValue> values) {
				return invokeArtCallback(args, id, values);
			});
	}
	return dispatch();
}

Result<ManagedValue> JniState::invokeArtCallback(HostCallArgs &args, uint64_t method_id,
	std::span<const ManagedValue> values)
{
	const auto *target = world_->method(method_id);
	const auto thread = args.thread_pointer;
	const auto attached = env_slots_.find(thread);
	if ((!args.call_guest_frame && !args.call_guest) || !target || !target->native_address || attached == env_slots_.end() ||
		attached->second.pending_exception ||
		values.size() != target->parsed.args.size() + (target->is_static ? 0 : 1))
		return Error{ ErrorCode::InvalidArgument, "invalid ART callback target or thread" };

	auto download = world_->syncManagedArrays(false);
	if (!download.ok()) return download.error();
	uint64_t receiver = target->class_object;
	if (!target->is_static)
	{
		auto object = world_->importCallbackArgument(values.front(), ValueKind::Object);
		if (!object.ok()) return object.error();
		if (!world_->isInstanceOf(object.value(), target->class_object))
			return Error{ ErrorCode::InvalidArgument, "invalid ART callback receiver" };
		receiver = object.value();
		values = values.subspan(1);
	}
	std::vector<uint64_t> arguments;
	arguments.reserve(values.size());
	for (size_t i = 0; i < values.size(); ++i)
	{
		auto argument = world_->importCallbackArgument(values[i], target->parsed.args[i]);
		if (!argument.ok()) return argument.error();
		arguments.push_back(argument.value());
	}
	auto result = invokeNative(args, *target, receiver, arguments);
	if (!result.ok()) return result.error();

	auto &pending = env_slots_.at(thread).pending_exception;
	const auto kind = target->parsed.result;
	uint64_t value = kind == ValueKind::Void ? 0 : static_cast<uint64_t>(result.value());
	if (!pending && kind == ValueKind::Object && value)
	{
		// invokeNative promotes the return value into the caller frame.
		// ART consumes that reference here. The outer JNI entry keeps the
		// object alive until its wire representation and contents are sent.
		const auto handle = value;
		value = refs_.resolve(thread, handle);
		if (!value || !refs_.deleteLocal(thread, handle))
			return Error{ ErrorCode::InvalidArgument, "invalid ART callback result reference" };
	}
	auto reply = pending ? world_->callbackException(pending) : world_->exportManagedArgument(value, kind);
	if (!reply.ok()) return reply.error();
	// The callback may have returned a newly allocated array graph.
	auto upload = world_->syncManagedArrays(true);
	if (!upload.ok()) return upload.error();
	pending = 0;
	return reply;
}

int64_t JniState::dispatchEnv(uint32_t slot, HostCallArgs &args)
{
	active_ = true;
	const uint64_t thread_key = args.thread_pointer;
	const uint32_t tid = args.tid;
	auto attached = env_slots_.find(thread_key);
	if (attached == env_slots_.end() || attached->second.cell != args.x[0])
	{
		publishMissing(observer::JniEventKind::UnsupportedFunction, {}, {}, {}, slot, tid, "invalid-thread-env");
		switch (slot)
		{
		case JniSlotThrow:
		case JniSlotThrowNew:
		case JniSlotPushLocalFrame:
		case JniSlotEnsureLocalCapacity:
		case JniSlotRegisterNatives:
		case JniSlotUnregisterNatives:
		case JniSlotMonitorEnter:
		case JniSlotMonitorExit:
		case JniSlotGetJavaVM:
			return kJniErr;
		default:
			return 0;
		}
	}
	auto local = [&](uint64_t object) -> int64_t {
		if (object == 0)
		{
			return 0;
		}
		auto handle = newLocal(thread_key, object);
		if (!handle.ok())
		{
			DUCKEMU_WARN("jni: cannot allocate a local reference: %s", handle.error().message.c_str());
			return 0;
		}
		return static_cast<int64_t>(handle.value());
	};

	auto raiseLookupError = [&](std::string_view type, std::string_view message, const std::string &owner,
		std::optional<uint64_t> loader) {
		if (env_slots_.at(thread_key).pending_exception) return;
		auto exception = world_->lookupException(type, message, tid);
		auto current = env_slots_.find(thread_key);
		if (exception.ok() && exception.value() && current != env_slots_.end())
		{
			auto &pending = current->second.pending_exception;
			if (!pending) pending = exception.value();
		}
		else
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction, owner, {}, {}, slot,
				tid, "lookup-exception-failed", loader);
		}
	};

	switch (slot)
	{
	case JniSlotGetVersion:
		return kJniVersion1_6;

	case JniSlotFindClass:
	{
		const auto loader = attached->second.loader.value_or(world_->defaultLoader());
		const auto origin = world_->hasManagedCode() && !world_->hasManagedScopes() ? std::nullopt : std::optional{ loader };
		auto name = readUtf8(args.x[1]);
		if (!name.ok())
		{
			publishMissing(observer::JniEventKind::MissingClass, {}, {}, {}, slot, tid, "invalid-name", origin);
			return 0;
		}
		// Resolve the component before selecting an array. An ancestor may
		// already have a same-named array with a different component class.
		const bool array = name.value().starts_with('[');
		JavaWorld::ArrayLookup lookup;
		auto resolved = array ? world_->findArrayClass(name.value(), loader, &lookup) :
			world_->resolveClass(name.value(), loader);
		if (!resolved.ok() && (!array || lookup.resolution_failed || resolved.error().code != ErrorCode::NotFound))
		{
			// A resolver failure (including a lost ART session) is not a negative lookup.
			publishMissing(observer::JniEventKind::ClassResolutionFailed, name.value(), {}, {}, slot, tid,
				"resolution-error", origin);
			return 0;
		}
		const uint64_t klass = resolved.ok() ? resolved.value() : 0;
		if (klass == 0)
		{
			const char *reason = world_->hasManagedCode() ? "managed-miss" :
				world_->hasDexDeclarations() ? "dex-miss" : "local-only";
			if (name.value().empty() || name.value().front() == '[')
			{
				reason = name.value().empty() ? "invalid-name" : "unresolved-array";
			}
			publishMissing(observer::JniEventKind::MissingClass, name.value(), {}, {}, slot, tid, reason, origin);
			const std::string_view missing = array ? lookup.missing_component : std::string_view(name.value());
			// A failed resolution above is not a negative class lookup.
			if (!missing.empty() && (world_->hasManagedCode() ||
				(world_->isStandaloneDexLoader(loader) && validInternalClassName(missing))))
				raiseLookupError("java/lang/ClassNotFoundException", descriptorToClassName(missing),
					name.value(), origin);
			return 0;
		}
		return local(klass);
	}

	case JniSlotGetSuperclass:
	{
		const uint64_t klass = refs_.resolve(thread_key, args.x[1]);
		if (!world_->isClassObject(klass)) return 0;
		auto parent = world_->directSuperclass(klass);
		return parent.ok() && parent.value() ? local(parent.value()) : 0;
	}

	case JniSlotIsAssignableFrom:
	{
		// JNI asks whether java_class1 can be cast to java_class2.
		const uint64_t source = refs_.resolve(thread_key, args.x[1]);
		const uint64_t target = refs_.resolve(thread_key, args.x[2]);
		if (!world_->isClassObject(target) || !world_->isClassObject(source))
		{
			return 0;
		}
		return world_->isAssignableFrom(target, source) ? 1 : 0;
	}

	case JniSlotThrow:
	{
		const uint64_t object = refs_.resolve(thread_key, args.x[1]);
		if (!object || !world_->isInstanceOf(object, world_->findClass("java/lang/Throwable")))
		{
			return kJniErr;
		}
		attached->second.pending_exception = object;
		return kJniOk;
	}

	case JniSlotThrowNew:
		return throwNew(args);

	case JniSlotExceptionOccurred:
		return local(attached->second.pending_exception);

	case JniSlotExceptionDescribe:
		if (const uint64_t pending = attached->second.pending_exception)
		{
			DUCKEMU_WARN("jni: tid=%u pending exception class=%s", tid,
				std::string(world_->descriptorOfClass(world_->classOf(pending))).c_str());
		}
		return 0;

	case JniSlotExceptionClear:
		attached->second.pending_exception = 0;
		return 0;

	case JniSlotExceptionCheck:
		return attached->second.pending_exception != 0 ? 1 : 0;

	case JniSlotPushLocalFrame:
	{
		const int32_t capacity = static_cast<int32_t>(args.x[1]);
		if (capacity < 0 || !refs_.ensureLocalCapacity(thread_key, static_cast<size_t>(capacity)))
		{
			DUCKEMU_WARN("jni: PushLocalFrame cannot reserve %d local references", capacity);
			return kJniErr;
		}
		refs_.pushFrame(thread_key);
		return kJniOk;
	}

	case JniSlotPopLocalFrame:
	{
		auto popped = refs_.popFrame(thread_key, args.x[1]);
		return popped.ok() ? static_cast<int64_t>(popped.value()) : 0;
	}

	case JniSlotNewGlobalRef:
	{
		auto handle = refs_.newGlobal(refs_.resolve(thread_key, args.x[1]));
		return handle.ok() ? static_cast<int64_t>(handle.value()) : 0;
	}

	case JniSlotDeleteGlobalRef:
		if (!refs_.deleteGlobal(args.x[1]))
		{
			DUCKEMU_WARN("jni: DeleteGlobalRef on a handle that is not a live global reference");
		}
		return 0;

	case JniSlotNewWeakGlobalRef:
	{
		auto handle = refs_.newWeakGlobal(refs_.resolve(thread_key, args.x[1]));
		return handle.ok() ? static_cast<int64_t>(handle.value()) : 0;
	}

	case JniSlotDeleteWeakGlobalRef:
		if (!refs_.deleteWeakGlobal(args.x[1]))
		{
			DUCKEMU_WARN("jni: DeleteWeakGlobalRef on a handle that is not a live weak reference");
		}
		return 0;

	case JniSlotDeleteLocalRef:
		if (!refs_.deleteLocal(thread_key, args.x[1]))
		{
			DUCKEMU_WARN("jni: DeleteLocalRef(0x%llx) is not a live reference of this thread",
				static_cast<unsigned long long>(args.x[1]));
		}
		return 0;

	case JniSlotIsSameObject:
	{
		if (!args.x[1] || !args.x[2]) return args.x[1] == args.x[2] ? 1 : 0;
		const uint64_t first = refs_.resolve(thread_key, args.x[1]);
		return first && first == refs_.resolve(thread_key, args.x[2]) ? 1 : 0;
	}

	case JniSlotNewLocalRef:
		return local(refs_.resolve(thread_key, args.x[1]));

	case JniSlotGetObjectRefType:
		return static_cast<int64_t>(refs_.typeOf(thread_key, args.x[1]));

	case JniSlotEnsureLocalCapacity:
	{
		const int32_t capacity = static_cast<int32_t>(args.x[1]);
		if (capacity < 0 || !refs_.ensureLocalCapacity(thread_key, static_cast<size_t>(capacity)))
		{
			DUCKEMU_WARN("jni: EnsureLocalCapacity(%d) cannot be satisfied", capacity);
			return kJniErr;
		}
		return kJniOk;
	}

	case JniSlotAllocObject:
	{
		const uint64_t klass = refs_.resolve(thread_key, args.x[1]);
		if (!world_->isClassObject(klass))
		{
			return 0;
		}
		auto object = world_->allocateObject(klass);
		if (!object.ok())
		{
			publishUnsupported(slot, args.tid, std::string(world_->descriptorOfClass(klass)));
			return 0;
		}
		return local(object.value());
	}

	case JniSlotGetObjectClass:
	{
		const uint64_t object = refs_.resolve(thread_key, args.x[1]);
		return object == 0 ? 0 : local(world_->classOf(object));
	}

	case JniSlotIsInstanceOf:
	{
		const uint64_t object = refs_.resolve(thread_key, args.x[1]);
		const uint64_t klass = refs_.resolve(thread_key, args.x[2]);
		// ART treats a null JNI reference as assignable to any valid
		// class. An invalid non-null handle must not take this path.
		return world_->isClassObject(klass) && (!args.x[1] || world_->isInstanceOf(object, klass)) ? 1 : 0;
	}

	case JniSlotGetMethodID:
	case JniSlotGetStaticMethodID:
	case JniSlotGetFieldID:
	case JniSlotGetStaticFieldID:
	{
		using observer::JniEventKind;
		const bool method = slot == JniSlotGetMethodID || slot == JniSlotGetStaticMethodID;
		const bool is_static = slot == JniSlotGetStaticMethodID || slot == JniSlotGetStaticFieldID;
		const auto missing = method ? JniEventKind::MissingMethod : JniEventKind::MissingField;
		const uint64_t klass = refs_.resolve(thread_key, args.x[1]);
		auto name = readUtf8(args.x[2]);
		auto signature = readUtf8(args.x[3]);
		const bool valid_class = world_->isClassObject(klass);
		if (!valid_class || !name.ok() || !signature.ok())
		{
			const char *reason = !valid_class ? invalidReceiver(args.x[1], klass, true) :
				!name.ok() ? "invalid-name" : "invalid-signature";
			publishMissing(valid_class ? missing : JniEventKind::MissingClass,
				std::string(world_->descriptorOfClass(klass)), name.ok() ? name.value() : "",
				signature.ok() ? signature.value() : "", slot, tid, reason, world_->definingLoader(klass));
			return 0;
		}
		bool managed_miss = false;
		auto resolved = method ? world_->resolveMethod(klass, name.value(), signature.value(), is_static, &managed_miss)
							   : world_->resolveField(klass, name.value(), signature.value(), is_static);
		if (!resolved.ok()) return 0;
		if (!resolved.value())
		{
			const char *reason = method ? "method-not-found" : "field-not-found";
			if (method)
			{
				MethodSignature parsed;
				if (name.value().empty()) reason = "invalid-name";
				else if (!parseMethodSignature(signature.value(), &parsed)) reason = "invalid-signature";
			}
			const std::string owner(world_->descriptorOfClass(klass));
			const auto loader = world_->definingLoader(klass);
			publishMissing(missing, owner, name.value(), signature.value(), slot, tid, reason, loader);
			if (managed_miss && !name.value().empty())
			{
				// ART FindMethodJNI returns a null ID and leaves NoSuchMethodError pending.
				const auto descriptor = owner.starts_with('[') ? owner : "L" + owner + ";";
				const std::string kind = is_static ? "static" : "non-static";
				raiseLookupError("java/lang/NoSuchMethodError", "no " + kind + " method \"" +
					descriptor + "." + name.value() + signature.value() + "\"", owner, loader);
			}
		}
		return static_cast<int64_t>(resolved.value());
	}

	case JniSlotNewStringUTF:
	{
		auto text = readUtf8(args.x[1]);
		if (!text.ok())
		{
			return 0;
		}
		auto object = world_->newString(text.value());
		return object.ok() ? local(object.value()) : 0;
	}

	case JniSlotGetStringLength:
	{
		const uint64_t object = refs_.resolve(thread_key, args.x[1]);
		auto length = world_->stringLength(object);
		return length.ok() ? static_cast<int64_t>(length.value()) : 0;
	}

	case JniSlotGetStringUTFLength:
	{
		const uint64_t object = refs_.resolve(thread_key, args.x[1]);
		auto text = world_->stringModifiedUtf8(object);
		return text.ok() ? static_cast<int64_t>(text.value().size()) : 0;
	}

	case JniSlotGetStringUTFChars:
	{
		const uint64_t object = refs_.resolve(thread_key, args.x[1]);
		auto text = world_->stringModifiedUtf8(object);
		if (!text.ok())
		{
			return 0;
		}
		auto buffer = world_->arena().allocate(text.value().size() + 1, 1);
		if (!buffer.ok())
		{
			return 0;
		}
		if (auto written = memory_.write(GuestVA{ buffer.value() }, text.value().c_str(),
				text.value().size() + 1);
			!written.ok())
		{
			return 0;
		}
		if (args.x[2] != 0)
		{
			const uint8_t is_copy = 1;
			(void)memory_.write(GuestVA{ args.x[2] }, &is_copy, sizeof(is_copy));
		}
		return static_cast<int64_t>(buffer.value());
	}

	case JniSlotReleaseStringUTFChars:
		// The arena is instance-scoped; M5 does not recycle individual buffers.
		return 0;

	case JniSlotMonitorEnter:
	case JniSlotMonitorExit:
		return kJniOk;

	case JniSlotGetJavaVM:
	{
		if (args.x[1] == 0)
		{
			return kJniEInval;
		}
		const uint64_t vm = vm_value_.value();
		auto written = memory_.write(GuestVA{ args.x[1] }, &vm, sizeof(vm));
		return written.ok() ? kJniOk : kJniEInval;
	}

	case JniSlotRegisterNatives:
	{
		using observer::JniEventKind;
		const uint64_t klass = refs_.resolve(thread_key, args.x[1]);
		if (!world_->isClassObject(klass))
		{
			publishMissing(JniEventKind::RegistrationFailed, {}, {}, {}, slot, tid,
				args.x[1] == 0 ? "null-class" : "invalid-class");
			return kJniErr;
		}
		const std::string class_name(world_->descriptorOfClass(klass));
		const auto owner = world_->definingLoader(klass);
		const uint64_t methods = args.x[2];
		const int32_t count = static_cast<int32_t>(args.x[3]);
		if (count < 0 || (count > 0 && methods == 0))
		{
			publishMissing(JniEventKind::RegistrationFailed, class_name, {}, {}, slot, tid,
				count < 0 ? "negative-count" : "null-table", owner);
			return kJniEInval;
		}
		for (int32_t index = 0; index < count; ++index)
		{
			uint64_t fields[3] = {};
			const uint64_t offset = static_cast<uint64_t>(index) * sizeof(fields);
			if (methods > UINT64_MAX - offset - (sizeof(fields) - 1) ||
				!memory_.read(GuestVA{ methods + offset }, fields, sizeof(fields)).ok())
			{
				publishMissing(JniEventKind::RegistrationFailed, class_name, {}, {}, slot, tid,
					"unreadable-entry", owner);
				return kJniErr;
			}
			auto name = readUtf8(fields[0]);
			if (!name.ok() || name.value().empty())
			{
				publishMissing(JniEventKind::RegistrationFailed, class_name, {}, {}, slot, tid, "invalid-name", owner);
				return kJniErr;
			}
			auto signature = readUtf8(fields[1]);
			if (!signature.ok() || signature.value().empty())
			{
				publishMissing(JniEventKind::RegistrationFailed, class_name, name.value(), {}, slot, tid,
					"invalid-signature", owner);
				return kJniErr;
			}
			auto bound = world_->registerNative(klass, name.value(), signature.value(), fields[2]);
			if (!bound.ok())
			{
				const bool missing = bound.error().code == ErrorCode::NotFound;
				const char *reason = missing ? "undeclared-method" : "binding-error";
				if (fields[2] == 0 || bound.error().code == ErrorCode::AlreadyExists)
				{
					reason = fields[2] == 0 ? "null-function" : "implementation-conflict";
				}
				publishMissing(missing ? JniEventKind::MissingMethod : JniEventKind::RegistrationFailed,
					class_name, name.value(), signature.value(), slot, tid, reason, owner);
				return kJniErr;
			}
			if (jniTraceEnabled())
			{
				std::fprintf(stderr, "jni-bind tid=%u %s.%s%s\n", tid, class_name.c_str(),
					name.value().c_str(), signature.value().c_str());
			}
		}
		return kJniOk;
	}

	case JniSlotNewObject:
	case JniSlotNewObjectV:
	case JniSlotNewObjectA:
		return newObject(slot, args);

	default:
		break;
	}

	if (decodeCallSlot(slot).valid || (slot >= JniSlotCallNonvirtualObjectMethod &&
										  slot < JniSlotCallNonvirtualObjectMethod + kCallGroupSize))
	{
		return callMethod(slot, args);
	}
	if (decodeFieldSlot(slot).valid)
	{
		return accessField(slot, args);
	}
	// GetArrayLength, New*Array, *ArrayElements, *ArrayRegion.
	if (slot >= JniSlotGetArrayLength && slot <= JniSlotSetDoubleArrayRegion)
	{
		return accessArray(slot, args);
	}

	publishUnsupported(slot, tid);
	return 0;
}

int64_t JniState::throwNew(HostCallArgs &args)
{
	const uint64_t thread_key = args.thread_pointer;
	const uint64_t klass = refs_.resolve(thread_key, args.x[1]);
	if (!world_->isClassObject(klass) || !world_->isAssignableFrom(world_->findClass("java/lang/Throwable"), klass))
	{
		return kJniErr;
	}

	// Match ART's ThrowNewException selection and exercise the same constructor
	// path as NewObject. A declaration without an implementation cannot throw.
	const char *signature = args.x[2] ? "(Ljava/lang/String;)V" : "()V";
	auto ctor = world_->resolveMethod(klass, "<init>", signature, false);
	if (!ctor.ok()) return kJniErr;
	if (!ctor.value())
	{
		publishMissing(observer::JniEventKind::MissingMethod, std::string(world_->descriptorOfClass(klass)),
			"<init>", signature, JniSlotThrowNew, args.tid, "method-not-found", world_->definingLoader(klass));
		return kJniErr;
	}

	HostCallArgs constructor = args;
	constructor.x[2] = ctor.value();
	constructor.x[3] = 0;
	if (args.x[2])
	{
		const auto message = readUtf8(args.x[2]);
		if (!message.ok()) return kJniErr;
		auto string = world_->newString(message.value());
		if (!string.ok()) return kJniErr;
		auto handle = newLocal(thread_key, string.value());
		if (!handle.ok()) return kJniErr;
		constructor.x[3] = handle.value();
	}
	const auto handle = static_cast<uint64_t>(newObject(JniSlotNewObject, constructor));
	refs_.deleteLocal(thread_key, constructor.x[3]);
	const uint64_t object = refs_.resolve(thread_key, handle);
	refs_.deleteLocal(thread_key, handle);
	// The constructor may re-enter JNI and detach or throw on this thread.
	auto attached = env_slots_.find(thread_key);
	if (!object || attached == env_slots_.end() || attached->second.pending_exception) return kJniErr;
	attached->second.pending_exception = object;
	return kJniOk;
}

bool JniState::resolveArguments(const MethodRecord &method, std::vector<uint64_t> &values,
	uint32_t slot, const HostCallArgs &args)
{
	for (size_t index = 0; index < values.size(); ++index)
	{
		if (method.parsed.args[index] != ValueKind::Object || !values[index]) continue;
		values[index] = refs_.resolve(args.thread_pointer, values[index]);
		if (!values[index])
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction,
				std::string(world_->descriptorOfClass(method.class_object)), method.name, method.signature,
				slot, args.tid, "invalid-reference", world_->definingLoader(method.class_object));
			return false;
		}
	}
	return true;
}

Result<int64_t> JniState::invokeNative(HostCallArgs &args, const MethodRecord &method, uint64_t receiver,
	const std::vector<uint64_t> &values)
{
	const uint64_t key = args.thread_pointer;
	const auto env = env_slots_.at(key).cell;
	// Each invocation owns its argument references, including stack spills.
	refs_.pushFrame(key, RefTable::FrameKind::Native);
	auto invoke = [&]() -> Result<int64_t> {
		auto frame = nativeFrame(refs_, key, env, method.is_static ? method.class_object : receiver,
			method.parsed, values);
		if (!frame.ok()) return frame.error();
		const GuestVA entry{ method.native_address };
		if (args.call_guest_frame) return args.call_guest_frame(entry, frame.value());
		if (!args.call_guest || frame.value().d_count || frame.value().return_fp || !frame.value().stack.empty())
			return Error{ ErrorCode::Unsupported, "native call requires a complete ARM64 frame" };
		return args.call_guest(entry, frame.value().x);
	};
	const auto previous = env_slots_.at(key).loader;
	env_slots_.at(key).loader = world_->definingLoader(method.class_object);
	auto called = invoke();
	auto current = env_slots_.find(key);
	if (current == env_slots_.end() || current->second.cell != env)
	{
		return Error{ ErrorCode::InvalidArgument, "JNI thread detached during native call" };
	}
	current->second.loader = previous;
	const bool pending = current->second.pending_exception != 0;
	const bool promote = called.ok() && !pending && method.parsed.result == ValueKind::Object && called.value() != 0;
	auto popped = refs_.popNativeFrame(key, promote ? static_cast<uint64_t>(called.value()) : 0);
	if (!called.ok()) return called.error();
	if (!popped.ok()) return popped.error();
	if (pending) return int64_t{ 0 };
	if (promote && !popped.value()) return Error{ ErrorCode::InvalidArgument, "invalid native return reference" };
	return promote ? static_cast<int64_t>(popped.value())
		: static_cast<int64_t>(valueBits(method.parsed.result, static_cast<uint64_t>(called.value())));
}

int64_t JniState::callMethod(uint32_t slot, HostCallArgs &args)
{
	// args.x[2] is the method id for every call slot. Looking it up early lets
	// an unsupported event name the method instead of only the slot number.
	const MethodRecord *record = world_->method(args.x[2]);
	const auto reject = [this, slot, &args, record]() {
		if (record == nullptr)
		{
			publishUnsupported(slot, args.tid);
			return;
		}
		publishUnsupported(slot, args.tid,
			std::string(world_->descriptorOfClass(record->class_object)), record->name,
			record->signature);
	};

	const uint32_t nonvirtual_base = JniSlotCallNonvirtualObjectMethod;
	if (slot >= nonvirtual_base && slot < nonvirtual_base + kCallGroupSize)
	{
		reject();
		return 0;
	}

	const CallSlot decoded = decodeCallSlot(slot);
	if (!decoded.valid)
	{
		reject();
		return 0;
	}
	args.return_fp = isFloating(decoded.result);
	const uint64_t receiver_handle = args.x[1];
	const uint64_t receiver_object = refs_.resolve(args.thread_pointer, receiver_handle);
	const auto receiver_class = decoded.is_static ? receiver_object : world_->classOf(receiver_object);
	const char *reason = nullptr;
	if (!record) reason = args.x[2] ? "invalid-method-id" : "null-method-id";
	else if (record->managed_constructor) reason = "managed-constructor";
	else if (record->is_static != decoded.is_static) reason = "static-mismatch";
	else if (record->parsed.result != decoded.result) reason = "type-mismatch";
	if (reason)
	{
		const auto owner = record ? record->class_object : receiver_class;
		publishMissing(observer::JniEventKind::MissingMethod, std::string(world_->descriptorOfClass(owner)),
			record ? record->name : "", record ? record->signature : "",
			slot, args.tid, reason, world_->definingLoader(owner));
		return 0;
	}

	auto raw_args = readCallArguments(record->parsed, args, decoded.variant, memory_);
	if (!raw_args.ok())
	{
		// The method exists and matches the slot; the argument shape does not
		// fit the plain/va_list/array reader yet.
		reject();
		return 0;
	}

	std::vector<uint64_t> resolved = raw_args.value();
	if (!resolveArguments(*record, resolved, slot, args)) return 0;

	if (!world_->isAssignableFrom(record->class_object, receiver_class))
	{
		publishMissing(observer::JniEventKind::MissingMethod,
			std::string(world_->descriptorOfClass(receiver_class)), record->name, record->signature,
			slot, args.tid, "invalid-receiver", world_->definingLoader(receiver_class));
		return 0;
	}

	if (record->native_address != 0)
	{
		if (!args.call_guest_frame && !args.call_guest)
		{
			reject();
			return 0;
		}
		auto called = invokeNative(args, *record, receiver_object, resolved);
		if (!called.ok())
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction,
				std::string(world_->descriptorOfClass(record->class_object)), record->name, record->signature,
				slot, args.tid, "native-call-failed", world_->definingLoader(record->class_object));
			DUCKEMU_WARN("jni: nested call to %s%s failed: %s", record->name.c_str(),
				record->signature.c_str(), called.error().message.c_str());
			return 0;
		}
		return called.value();
	}

	if (!record->shim)
	{
		publishMissing(observer::JniEventKind::MissingMethod,
			std::string(world_->descriptorOfClass(record->class_object)), record->name,
			record->signature, slot, args.tid, "missing-body", world_->definingLoader(record->class_object));
		return 0;
	}

	InvokeContext call;
	call.receiver = receiver_object;
	call.args = std::move(resolved);
	call.tid = args.tid;
	call.loader = env_slots_.at(args.thread_pointer).loader;
	const bool trace = jniTraceEnabled();
	if (trace)
	{
		std::fprintf(stderr, "jni-call tid=%u %s.%s%s%s(", args.tid,
			std::string(world_->descriptorOfClass(record->class_object)).c_str(),
			record->name.c_str(), record->signature.c_str(),
			record->is_static ? " static" : "");
		if (!record->is_static)
		{
			std::fprintf(stderr, "@0x%llx", static_cast<unsigned long long>(receiver_object));
		}
		for (size_t index = 0; index < call.args.size(); ++index)
		{
			std::fprintf(stderr, "%s", index == 0 && record->is_static ? "" : ",");
			const uint64_t argument = call.args[index];
			if (record->parsed.args[index] == ValueKind::Object && argument != 0 &&
				world_->descriptorOfClass(world_->classOf(argument)) == "java/lang/String")
			{
				auto text = world_->stringUtf8(argument);
				if (text.ok())
				{
					std::fprintf(stderr, "\"%s\"", text.value().c_str());
					continue;
				}
			}
			std::fprintf(stderr, "0x%llx", static_cast<unsigned long long>(argument));
		}
		std::fprintf(stderr, ")");
	}
	auto called = world_->invokeShim(*record, call);
	if (!called.ok())
	{
		if (trace) std::fprintf(stderr, " failed\n");
		if (call.failed_lookup)
		{
			const auto &request = *call.failed_lookup;
			publishMissing(observer::JniEventKind::MissingClass, request.descriptor, record->name, record->signature,
				slot, args.tid, "class-lookup-failed", world_->hasManagedCode() && !world_->hasManagedScopes() ?
					std::nullopt : std::optional{ request.loader });
		}
		else
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction,
				std::string(world_->descriptorOfClass(record->class_object)), record->name, record->signature,
				slot, args.tid, "shim-failed", world_->definingLoader(record->class_object));
		}
		DUCKEMU_WARN("jni: %s%s shim failed: %s", record->name.c_str(), record->signature.c_str(),
			called.error().message.c_str());
		return 0;
	}
	if (call.thrown)
	{
		env_slots_.at(args.thread_pointer).pending_exception = call.thrown;
		if (trace)
			std::fprintf(stderr, " threw %s\n", descriptorToClassName(world_->descriptorOfClass(world_->classOf(call.thrown))).c_str());
		return 0;
	}
	uint64_t result = called.value();
	if (trace) traceResult(*world_, decoded.result, result);
	if (decoded.result == ValueKind::Object && result != 0)
	{
		auto handle = newLocal(args.thread_pointer, result);
		if (!handle.ok())
		{
			return 0;
		}
		result = handle.value();
	}
	return static_cast<int64_t>(result);
}

int64_t JniState::accessField(uint32_t slot, HostCallArgs &args)
{
	const FieldSlot decoded = decodeFieldSlot(slot);
	args.return_fp = !decoded.is_set && isFloating(decoded.kind);
	if (!decoded.valid)
	{
		publishUnsupported(slot, args.tid);
		return 0;
	}

	const FieldRecord *record = world_->field(args.x[2]);
	const uint64_t receiver = refs_.resolve(args.thread_pointer, args.x[1]);
	const uint64_t target_class = decoded.is_static ? receiver : world_->classOf(receiver);
	// A failed lookup may leave both inputs null. Report the missing ID
	// on access and the original class error at Get[Static]FieldID.
	const char *reason = nullptr;
	if (!record) reason = args.x[2] ? "invalid-field-id" : "null-field-id";
	else if (!world_->isClassObject(target_class))
		reason = invalidReceiver(args.x[1], receiver, decoded.is_static);
	else if (record->is_static != decoded.is_static) reason = "static-mismatch";
	else if (record->kind != decoded.kind) reason = "type-mismatch";
	else if (!world_->isAssignableFrom(record->class_object, target_class))
	{
		reason = "class-mismatch";
		if (jniTraceEnabled())
		{
			std::fprintf(stderr, "jni-field-type tid=%u operation=%s owner=%s receiver=%s\n",
				args.tid, jniSlotName(slot), std::string(world_->descriptorOfClass(record->class_object)).c_str(),
				std::string(world_->descriptorOfClass(target_class)).c_str());
		}
	}
	if (reason)
	{
		publishMissing(observer::JniEventKind::MissingField, std::string(world_->descriptorOfClass(target_class)),
			record ? record->name : "", record ? record->signature : "",
			slot, args.tid, reason, world_->definingLoader(target_class));
		return 0;
	}

	if (decoded.is_set)
	{
		uint64_t value = args.x[3];
		if (isFloating(decoded.kind))
		{
			auto fp = args.read_fp ? args.read_fp(0) : Result<uint64_t>{ Error{ ErrorCode::Unsupported, "missing d0" } };
			if (!fp.ok())
			{
				publishUnsupported(slot, args.tid);
				return 0;
			}
			value = valueBits(decoded.kind, fp.value());
		}
		else if (decoded.kind == ValueKind::Object) value = refs_.resolve(args.thread_pointer, value);
		if (decoded.kind == ValueKind::Object && args.x[3] && !value)
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction, {}, record->name, record->signature,
				slot, args.tid, "invalid-reference");
			return 0;
		}
		if (jniTraceEnabled())
		{
			std::fprintf(stderr, "jni-field-set tid=%u %s.%s = 0x%llx\n", args.tid,
				std::string(world_->descriptorOfClass(target_class)).c_str(),
				record->name.c_str(), static_cast<unsigned long long>(value));
		}
		const Result<void> written = decoded.is_static
										 ? world_->writeStaticField(target_class, record->id, value)
										 : world_->writeInstanceField(receiver, record->id, value);
		if (!written.ok())
		{
			DUCKEMU_WARN("jni: field write failed: %s", written.error().message.c_str());
		}
		return 0;
	}

	Result<uint64_t> value = decoded.is_static
								 ? world_->readStaticField(target_class, record->id)
								 : world_->readInstanceField(receiver, record->id);
	if (!value.ok())
	{
		return 0;
	}
	if (jniTraceEnabled())
	{
		std::fprintf(stderr, "jni-field-get tid=%u %s.%s", args.tid,
			std::string(world_->descriptorOfClass(target_class)).c_str(), record->name.c_str());
		traceResult(*world_, decoded.kind, value.value());
	}
	if (decoded.kind == ValueKind::Object)
	{
		auto handle = newLocal(args.thread_pointer, value.value());
		return handle.ok() ? static_cast<int64_t>(handle.value()) : 0;
	}
	return static_cast<int64_t>(value.value());
}

int64_t JniState::newObject(uint32_t slot, HostCallArgs &args)
{
	const uint64_t klass = refs_.resolve(args.thread_pointer, args.x[1]);
	if (!world_->isClassObject(klass))
	{
		publishMissing(observer::JniEventKind::MissingClass, {}, {}, {}, slot, args.tid);
		return 0;
	}
	const MethodRecord *record = world_->method(args.x[2]);
	const char *reason = nullptr;
	if (!record) reason = args.x[2] ? "invalid-method-id" : "null-method-id";
	else if (record->is_static) reason = "static-mismatch";
	else if (record->class_object != klass) reason = "class-mismatch";
	else if (record->name != "<init>" || record->parsed.result != ValueKind::Void) reason = "invalid-constructor";
	if (reason)
	{
		publishMissing(observer::JniEventKind::MissingMethod, std::string(world_->descriptorOfClass(klass)),
			record ? record->name : "", record ? record->signature : "",
			slot, args.tid, reason, world_->definingLoader(klass));
		return 0;
	}

	const CallVariant variant = slot == JniSlotNewObjectV
					    ? CallVariant::VaList
					    : (slot == JniSlotNewObjectA ? CallVariant::Array : CallVariant::Plain);
	auto raw_args = readCallArguments(record->parsed, args, variant, memory_);
	if (!raw_args.ok())
	{
		publishUnsupported(slot, args.tid);
		return 0;
	}
	std::vector<uint64_t> resolved = raw_args.value();
	if (!resolveArguments(*record, resolved, slot, args)) return 0;

	uint64_t receiver = 0;
	if (record->native_address != 0)
	{
		auto object = world_->allocateObject(klass);
		if (!object.ok())
		{
			DUCKEMU_WARN("jni: NewObject failed: %s", object.error().message.c_str());
			return 0;
		}
		receiver = object.value();
		if (!args.call_guest_frame && !args.call_guest)
		{
			publishUnsupported(slot, args.tid);
			return 0;
		}
		auto called = invokeNative(args, *record, receiver, resolved);
		if (!called.ok())
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction,
				std::string(world_->descriptorOfClass(klass)), record->name, record->signature,
				slot, args.tid, "native-call-failed", world_->definingLoader(klass));
			DUCKEMU_WARN("jni: nested constructor %s%s failed: %s", record->name.c_str(),
				record->signature.c_str(), called.error().message.c_str());
			return 0;
		}
	}
	else if (record->shim)
	{
		InvokeContext call;
		call.args = std::move(resolved);
		call.tid = args.tid;
		call.loader = env_slots_.at(args.thread_pointer).loader;
		auto called = world_->constructObject(*record, call);
		if (!called.ok())
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction,
				std::string(world_->descriptorOfClass(klass)), record->name, record->signature,
				slot, args.tid, "constructor-failed", world_->definingLoader(klass));
			DUCKEMU_WARN("jni: %s%s shim failed: %s", record->name.c_str(),
				record->signature.c_str(), called.error().message.c_str());
			return 0;
		}
		if (call.thrown)
		{
			env_slots_.at(args.thread_pointer).pending_exception = call.thrown;
			return 0;
		}
		receiver = called.value();
	}
	else
	{
		publishMissing(observer::JniEventKind::MissingMethod,
			std::string(world_->descriptorOfClass(klass)), record->name, record->signature, slot,
			args.tid, "missing-body", world_->definingLoader(klass));
		return 0;
	}

	auto handle = newLocal(args.thread_pointer, receiver);
	return handle.ok() ? static_cast<int64_t>(handle.value()) : 0;
}

int64_t JniState::accessArray(uint32_t slot, HostCallArgs &args)
{
	const auto local = [&](uint64_t object) -> int64_t {
		if (object == 0)
		{
			return 0;
		}
		auto handle = newLocal(args.thread_pointer, object);
		return handle.ok() ? static_cast<int64_t>(handle.value()) : 0;
	};

	if (slot == JniSlotGetArrayLength)
	{
		auto view = world_->arrayView(refs_.resolve(args.thread_pointer, args.x[1]));
		return view.ok() ? static_cast<int64_t>(view.value().length) : 0;
	}
	if (slot == JniSlotNewObjectArray)
	{
		const uint64_t element = refs_.resolve(args.thread_pointer, args.x[3]);
		const uint64_t component = refs_.resolve(args.thread_pointer, args.x[2]);
		if (!world_->isClassObject(component) || (args.x[3] && !element))
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction, {}, {}, {}, slot, args.tid, "invalid-reference");
			return 0;
		}
		auto array = world_->newArray(ArrayElementKind::Object, args.x[1], component, element);
		if (!array.ok())
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction,
				std::string(world_->descriptorOfClass(component)), {}, {}, slot, args.tid,
				array.error().message, world_->definingLoader(component));
			return 0;
		}
		return local(array.value());
	}
	if (slot == JniSlotGetObjectArrayElement)
	{
		auto element = world_->readArrayElement(refs_.resolve(args.thread_pointer, args.x[1]), args.x[2]);
		return element.ok() ? local(element.value()) : 0;
	}
	if (slot == JniSlotSetObjectArrayElement)
	{
		const uint64_t element = refs_.resolve(args.thread_pointer, args.x[3]);
		if (args.x[3] && !element)
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction, {}, {}, {}, slot, args.tid, "invalid-reference");
			return 0;
		}
		auto written = world_->writeArrayElement(refs_.resolve(args.thread_pointer, args.x[1]), args.x[2], element);
		if (!written.ok())
		{
			publishMissing(observer::JniEventKind::UnsupportedFunction, {}, {}, {}, slot, args.tid,
				written.error().message);
		}
		return 0;
	}

	if (slot >= JniSlotNewBooleanArray && slot <= JniSlotNewDoubleArray)
	{
		const ArrayElementKind kind = kArrayKinds[slot - JniSlotNewBooleanArray];
		auto array = world_->newArray(kind, args.x[1]);
		if (!array.ok())
		{
			DUCKEMU_WARN("jni: New*Array failed: %s", array.error().message.c_str());
			return 0;
		}
		return local(array.value());
	}

	if (slot >= JniSlotGetBooleanArrayElements && slot <= JniSlotReleaseDoubleArrayElements)
	{
		// Element storage lives in guest memory and never moves, so Get* answers
		// the real buffer (isCopy = false) and Release* is a no-op.
		if (slot >= JniSlotReleaseBooleanArrayElements)
		{
			return 0;
		}
		const ArrayElementKind kind = kArrayKinds[slot - JniSlotGetBooleanArrayElements];
		auto view = world_->arrayView(refs_.resolve(args.thread_pointer, args.x[1]));
		if (!view.ok() || view.value().kind != kind)
		{
			return 0;
		}
		if (args.x[2] != 0)
		{
			const uint8_t is_copy = 0;
			(void)memory_.write(GuestVA{ args.x[2] }, &is_copy, sizeof(is_copy));
		}
		return static_cast<int64_t>(view.value().storage);
	}

	const uint32_t region_base = slot >= JniSlotSetBooleanArrayRegion
					     ? JniSlotSetBooleanArrayRegion
					     : JniSlotGetBooleanArrayRegion;
	if (slot >= region_base && slot < region_base + 8)
	{
		const bool set = slot >= JniSlotSetBooleanArrayRegion;
		const ArrayElementKind kind = kArrayKinds[slot - region_base];
		auto view = world_->arrayView(refs_.resolve(args.thread_pointer, args.x[1]));
		if (!view.ok() || view.value().kind != kind)
		{
			return 0;
		}
		const int64_t start = static_cast<int32_t>(args.x[2]);
		const int64_t count = static_cast<int32_t>(args.x[3]);
		const uint64_t buffer = args.x[4];
		if (start < 0 || count < 0 ||
			static_cast<uint64_t>(start) + static_cast<uint64_t>(count) > view.value().length)
		{
			return 0;
		}
		const uint64_t element = arrayElementSize(kind);
		const uint64_t bytes = static_cast<uint64_t>(count) * element;
		const uint64_t array_address =
			view.value().storage + static_cast<uint64_t>(start) * element;
		if (bytes != 0 && buffer != 0)
		{
			std::vector<uint8_t> temporary(static_cast<size_t>(bytes));
			Result<void> done = set ? memory_.read(GuestVA{ buffer }, temporary.data(), bytes) :
						  memory_.read(GuestVA{ array_address }, temporary.data(), bytes);
			if (done.ok())
			{
				done = set ? memory_.write(GuestVA{ array_address }, temporary.data(), bytes) :
					     memory_.write(GuestVA{ buffer }, temporary.data(), bytes);
			}
			if (!done.ok())
			{
				DUCKEMU_WARN("jni: *ArrayRegion failed: %s", done.error().message.c_str());
			}
		}
		return 0;
	}

	publishUnsupported(slot, args.tid);
	return 0;
}

int64_t JniState::invokeVm(uint32_t slot, HostCallArgs &args)
{
	active_ = true;
	switch (slot)
	{
	case JvmSlotGetEnv:
	case JvmSlotAttachCurrentThread:
	case JvmSlotAttachCurrentThreadAsDaemon:
	{
		if (slot == JvmSlotGetEnv && !isSupportedJniVersion(static_cast<int64_t>(args.x[2])))
		{
			return kJniEVersion;
		}
		if (args.x[1] == 0)
		{
			return kJniEInval;
		}
		auto env = ensureEnvSlot(args.thread_pointer);
		if (!env.ok())
		{
			return kJniENoMem;
		}
		const uint64_t value = env.value();
		auto written = memory_.write(GuestVA{ args.x[1] }, &value, sizeof(value));
		return written.ok() ? kJniOk : kJniEInval;
	}

	case JvmSlotDetachCurrentThread:
		// The guest thread leaves the JNI world: drop its local references and
		// its JNIEnv slot. The guest thread itself keeps running (the scheduler
		// owns its lifetime), and AttachCurrentThread can create a new env.
		releaseThread(args.thread_pointer);
		return kJniOk;

	case JvmSlotDestroyJavaVM:
		// The instance outlives the guest; destroying the VM is not supported.
		return kJniErr;

	default:
		publishMissing(observer::JniEventKind::UnsupportedFunction, {}, {}, {}, slot, args.tid);
		return kJniErr;
	}
}

std::optional<Error> JniState::uncaughtException(uint64_t thread_key) const
{
	const auto slot = env_slots_.find(thread_key);
	if (slot == env_slots_.end() || !slot->second.pending_exception) return std::nullopt;
	const auto klass = world_->classOf(slot->second.pending_exception);
	return Error{ ErrorCode::EmulationFault,
		"uncaught Java exception: " + descriptorToClassName(world_->descriptorOfClass(klass)) };
}

Result<threads::CallResult> JniState::callOnLoad(threads::ThreadScheduler &scheduler, GuestVA entry)
{
	const auto thread_key = scheduler.mainThreadPointer();
	{
		auto execution = scheduler.lockExecution();
		refs_.pushFrame(thread_key, RefTable::FrameKind::Native);
	}
	auto call = scheduler.callFunction(entry, { javaVm(), 0 });
	auto execution = scheduler.lockExecution();
	auto popped = refs_.popNativeFrame(thread_key, 0);
	if (call.ok() && !call.value().exit_code)
	{
		if (!popped.ok()) return popped.error();
		if (auto error = uncaughtException(thread_key)) return *error;
	}
	return call;
}

Result<uint64_t> JniState::callRegisteredNative(threads::ThreadScheduler &scheduler,
	std::string_view class_descriptor,
	std::string_view name,
	std::string_view signature,
	std::span<const uint64_t> args)
{
	MethodSignature parsed;
	if (!parseMethodSignature(signature, &parsed))
	{
		return Error{ ErrorCode::InvalidArgument, "malformed native signature" };
	}

	if (parsed.args.size() > kManagedNativeArgumentLimit)
		return Error{ ErrorCode::Unsupported, "native argument limit exceeded" };
	if (args.size() < parsed.args.size())
		return Error{ ErrorCode::InvalidArgument, "too few native arguments" };
	std::optional<uint64_t> previous_loader;
	uint64_t native_address = 0;
	uint64_t env = 0;
	uint64_t thread_key = 0;
	Arm64Call frame;
	{
		// Resolving and allocating handles writes guest memory; keep it
		// serialized with any running guest thread.
		auto execution = scheduler.lockExecution();
		active_ = true;
		const uint64_t klass = world_->findClass(class_descriptor);
		if (klass == 0)
		{
			return Error{ ErrorCode::NotFound,
				"class " + std::string(class_descriptor) + " is not declared" };
		}
		uint64_t method_id = world_->findMethod(klass, name, signature, true);
		if (method_id == 0)
		{
			method_id = world_->findMethod(klass, name, signature, false);
		}
		const MethodRecord *record = world_->method(method_id);
		if (record == nullptr || record->native_address == 0)
		{
			return Error{ ErrorCode::NotFound,
				"native method " + std::string(name) + std::string(signature) + " is not registered" };
		}
		if (!record->is_static)
		{
			return Error{ ErrorCode::InvalidArgument, "instance native method requires an object receiver" };
		}
		native_address = record->native_address;
		// The native runs on the scheduler's main guest thread, so its JNI
		// calls are keyed by that thread's TPIDR_EL0. The frame must use the
		// same key or pop would leave every reference it created behind.
		thread_key = scheduler.mainThreadPointer();
		// Everything this call creates belongs to a local frame; only an object
		// result is promoted back to the caller's frame.
		refs_.pushFrame(thread_key, RefTable::FrameKind::Native);
		auto env_slot = ensureEnvSlot(thread_key);
		if (!env_slot.ok())
		{
			refs_.popNativeFrame(thread_key, 0);
			return env_slot.error();
		}
		env = env_slot.value();

		auto prepared = nativeFrame(refs_, thread_key, env, record->class_object, parsed, args);
		if (!prepared.ok())
		{
			refs_.popNativeFrame(thread_key, 0);
			return prepared.error();
		}
		frame = std::move(prepared.value());
		previous_loader = env_slots_.at(thread_key).loader;
		env_slots_.at(thread_key).loader = world_->definingLoader(record->class_object);
	}

	auto called = scheduler.callFrame(GuestVA{ native_address }, frame);
	uint64_t returned = 0;
	{
		auto execution = scheduler.lockExecution();
		auto current = env_slots_.find(thread_key);
		if (current != env_slots_.end() && current->second.cell == env) current->second.loader = previous_loader;
		if (!called.ok())
		{
			refs_.popNativeFrame(thread_key, 0);
			return called.error();
		}
		if (called.value().exit_code.has_value())
		{
			refs_.popNativeFrame(thread_key, 0);
			return Error{ ErrorCode::Unsupported, "a registered native called exit_group" };
		}
		if (auto error = uncaughtException(thread_key))
		{
			refs_.popNativeFrame(thread_key, 0);
			return *error;
		}
		returned = valueBits(parsed.result, called.value().return_value);
		if (parsed.result == ValueKind::Object && returned != 0)
		{
			auto promoted = refs_.popNativeFrame(thread_key, returned);
			if (!promoted.ok())
			{
				return promoted.error();
			}
			returned = promoted.value();
		}
		else
		{
			auto popped = refs_.popNativeFrame(thread_key, 0);
			if (!popped.ok()) return popped.error();
		}
	}
	return returned;
}

Result<GuestVA> JniState::lookupRegisteredNative(std::string_view class_descriptor,
	std::string_view name,
	std::string_view signature) const
{
	const uint64_t klass = world_->findClass(class_descriptor);
	if (klass == 0)
	{
		return Error{ ErrorCode::NotFound,
			"class " + std::string(class_descriptor) + " is not declared" };
	}
	uint64_t method_id = world_->findMethod(klass, name, signature, true);
	if (method_id == 0)
	{
		method_id = world_->findMethod(klass, name, signature, false);
	}
	const MethodRecord *record = world_->method(method_id);
	if (record == nullptr || record->native_address == 0)
	{
		return Error{ ErrorCode::NotFound,
			"native method " + std::string(name) + std::string(signature) + " is not registered" };
	}
	return GuestVA{ record->native_address };
}

Result<std::string> JniState::stringUtf8(uint64_t handle) const
{
	const uint64_t object = refs_.resolve(handle);
	if (object == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "null jstring handle" };
	}
	return world_->stringUtf8(object);
}

Result<uint64_t> JniState::resolveHandle(uint64_t handle) const
{
	if (handle == 0)
	{
		return uint64_t{ 0 };
	}
	const uint64_t object = refs_.resolve(handle);
	if (object == 0)
	{
		return Error{ ErrorCode::InvalidArgument, "handle does not name a live reference" };
	}
	return object;
}

} // namespace duckemu::runtime::jni
