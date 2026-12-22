// SPDX-License-Identifier: GPL-2.0-only
// Unit tests for the JNI reference table: cell recycling, local frames,
// per-thread ownership, weak globals, capacity and thread teardown. No engine
// and no guest code.

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <memory>
#include <vector>

#include "runtime/clock/runtime_clock.hpp"
#include "runtime/jni/env/jni_state.hpp"
#include "runtime/jni/jni_layout.hpp"
#include "runtime/jni/refs/ref_table.hpp"
#include "runtime/jni/world/java_world.hpp"
#include "runtime/memory/address_space.hpp"
#include "runtime/observer/event_bus.hpp"
#include "support/test_harness.hpp"

using namespace duckemu;
using namespace duckemu::runtime;
using namespace duckemu::runtime::jni;

namespace
{

constexpr uint64_t kThreadA = 0x1000;
constexpr uint64_t kThreadB = 0x2000;
constexpr uint64_t kObject1 = 0xaaaa;
constexpr uint64_t kObject2 = 0xbbbb;
constexpr uint64_t kObject3 = 0xcccc;

uint64_t local(RefTable &refs, uint64_t thread, uint64_t object)
{
	auto handle = refs.newLocal(thread, object);
	CHECK(handle.ok());
	return handle.ok() ? handle.value() : 0;
}

uint64_t pop(RefTable &refs, uint64_t thread, uint64_t survivor)
{
	auto popped = refs.popFrame(thread, survivor);
	CHECK(popped.ok());
	return popped.ok() ? popped.value() : 0;
}

// Drive the JNI tables with two distinct guest TLS identities. Guest slices
// run serially under the instance execution lock, including nested calls.
void checkThreadExceptions()
{
	RuntimeMemory memory;
	RuntimeClock clock;
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(thunks);
	if (!thunks.ok()) return;
	auto world = std::make_unique<JavaWorld>(memory, clock);
	CHECK_RESULT(world->initialize());
	constexpr char name[] = "java/lang/Throwable";
	auto type = world->declareClass(name, "java/lang/Object");
	CHECK_RESULT(type);
	auto scratch = world->arena().allocate(64);
	CHECK_RESULT(scratch);
	if (!type.ok() || !scratch.ok()) return;
	const uint64_t descriptor = scratch.value() + sizeof(uint64_t);
	CHECK_RESULT(memory.write(GuestVA{ descriptor }, name, sizeof(name)));

	auto state = JniState::create(memory, *thunks.value(), nullptr, std::move(world));
	CHECK_RESULT(state);
	if (!state.ok()) return;
	auto &jni = *state.value();
	const auto attach = [&](uint64_t key) {
		HostCallArgs args;
		args.thread_pointer = key;
		args.x = { jni.javaVm(), scratch.value() };
		CHECK_EQ(jni.invokeVm(JvmSlotAttachCurrentThread, args), kJniOk);
		uint64_t env = 0;
		CHECK_RESULT(memory.read(GuestVA{ scratch.value() }, &env, sizeof(env)));
		return env;
	};
	const uint64_t first_env = attach(kThreadA);
	const uint64_t second_env = attach(kThreadB);
	CHECK(first_env && second_env && first_env != second_env);
	const auto invoke = [&](uint64_t key, uint32_t slot, uint64_t first = 0, uint64_t second = 0) {
		HostCallArgs args;
		args.thread_pointer = key;
		args.x = { key == kThreadA ? first_env : second_env, first, second };
		return jni.invokeEnv(slot, args);
	};

	const auto clazz = invoke(kThreadA, JniSlotFindClass, descriptor);
	const auto local_exception = invoke(kThreadA, JniSlotAllocObject, clazz);
	const auto global = invoke(kThreadA, JniSlotNewGlobalRef, local_exception);
	CHECK(clazz && local_exception && global);
	CHECK_EQ(invoke(kThreadA, JniSlotIsInstanceOf, 0, clazz), 1);
	CHECK_EQ(invoke(kThreadA, JniSlotIsInstanceOf, 0, 0), 0);
	CHECK_EQ(invoke(kThreadA, JniSlotIsInstanceOf, scratch.value(), clazz), 0);
	CHECK_EQ(invoke(kThreadB, JniSlotGetObjectRefType, local_exception), RefType::Invalid);
	CHECK_EQ(invoke(kThreadB, JniSlotNewGlobalRef, local_exception), 0);
	CHECK_EQ(invoke(kThreadB, JniSlotIsSameObject, local_exception, 0), 0);
	CHECK_EQ(invoke(kThreadB, JniSlotThrow, local_exception), kJniErr);
	CHECK_EQ(invoke(kThreadA, JniSlotThrow, local_exception), kJniOk);
	invoke(kThreadA, JniSlotDeleteLocalRef, local_exception);
	CHECK_EQ(invoke(kThreadA, JniSlotExceptionCheck), 1);
	CHECK_EQ(invoke(kThreadB, JniSlotExceptionOccurred), 0);
	CHECK_EQ(invoke(kThreadB, JniSlotThrow, global), kJniOk);
	invoke(kThreadB, JniSlotExceptionClear);
	CHECK_EQ(invoke(kThreadB, JniSlotExceptionCheck), 0);
	CHECK_EQ(invoke(kThreadA, JniSlotThrow, 0), kJniErr);
	CHECK_EQ(invoke(kThreadA, JniSlotThrow, clazz), kJniErr);
	invoke(kThreadA, JniSlotExceptionDescribe);
	const auto caught = invoke(kThreadA, JniSlotExceptionOccurred);
	CHECK(caught && caught != global);
	CHECK_EQ(invoke(kThreadA, JniSlotIsSameObject, caught, global), 1);
	CHECK_EQ(invoke(kThreadB, JniSlotIsSameObject, caught, global), 0);

	HostCallArgs wrong_env;
	wrong_env.thread_pointer = kThreadB;
	wrong_env.x = { first_env, static_cast<uint64_t>(global) };
	CHECK_EQ(jni.invokeEnv(JniSlotThrow, wrong_env), kJniErr);
	CHECK_EQ(invoke(kThreadB, JniSlotExceptionCheck), 0);
	HostCallArgs detach;
	detach.thread_pointer = kThreadA;
	detach.x[0] = jni.javaVm();
	CHECK_EQ(jni.invokeVm(JvmSlotDetachCurrentThread, detach), kJniOk);
	CHECK_EQ(jni.javaUsage().local_refs, 0);
	CHECK_EQ(attach(kThreadA), first_env);
	CHECK_EQ(invoke(kThreadA, JniSlotExceptionCheck), 0);
	CHECK_EQ(invoke(kThreadB, JniSlotThrow, global), kJniOk);
	jni.releaseThread(kThreadB);
	CHECK_EQ(attach(kThreadB), second_env);
	CHECK_EQ(invoke(kThreadB, JniSlotExceptionCheck), 0);
	invoke(kThreadA, JniSlotDeleteGlobalRef, global);
	CHECK_EQ(jni.javaUsage().global_refs, 0);

	// Neither an invalid class nor an absent or failed constructor can
	// synthesize a successfully thrown exception.
	const auto again = invoke(kThreadA, JniSlotFindClass, descriptor);
	CHECK_EQ(invoke(kThreadA, JniSlotThrowNew, 0), kJniErr);
	CHECK_EQ(invoke(kThreadA, JniSlotThrowNew, again), kJniErr);
	CHECK_RESULT(jni.world().declareMethod(type.value(), "<init>", "()V", false,
		[](JavaWorld &, InvokeContext &) -> Result<uint64_t> {
			return Error{ ErrorCode::InvalidArgument, "test constructor rejected invocation" };
		}));
	CHECK_EQ(invoke(kThreadA, JniSlotThrowNew, again), kJniErr);
	CHECK_EQ(invoke(kThreadA, JniSlotExceptionCheck), 0);
}

void checkNativeLoaderScope()
{
	RuntimeMemory memory;
	RuntimeClock clock;
	auto thunks = ThunkTable::create(memory);
	CHECK_RESULT(thunks);
	if (!thunks.ok()) return;
	auto world = std::make_unique<JavaWorld>(memory, clock);
	CHECK_RESULT(world->initialize());
	CHECK_RESULT(world->installDexDeclarations(DUCKEMU_MULTIDEX_ZIP, {}));
	const auto requireId = [](const Result<uint64_t> &id) -> uint64_t {
		CHECK_RESULT(id);
		if (!id.ok()) return 0;
		CHECK(id.value() != 0);
		return id.value();
	};
	const auto sibling = requireId(world->addDexLoader(DUCKEMU_MULTIDEX_ZIP));
	constexpr char name[] = "org/duckdroid/fixture/DexBase";
	const auto first = requireId(world->resolveClass(name));
	const auto second = requireId(world->resolveClass(name, sibling));
	CHECK(first != second);
	if (!first || !second || first == second) return;
	const auto method = world->findMethod(second, "hash", "([BI)J", true);
	const auto field = world->findField(second, "seed", "J", true);
	CHECK(method && method != world->findMethod(first, "hash", "([BI)J", true));
	CHECK(field && field != world->findField(first, "seed", "J", true));
	const auto entry = thunks.value()->base().value();
	CHECK_RESULT(world->registerNative(second, "hash", "([BI)J", entry));

	// Expose the sibling's real class object through a test environment field.
	// This uses the ordinary JNI reference table, without selecting a new default.
	constexpr char holder[] = "env/Holder";
	const auto owner = requireId(world->declareClass(holder, "java/lang/Object"));
	const auto peer = requireId(world->declareField(owner, "peer", "Ljava/lang/Class;", true));
	constexpr auto prototype = "(Ljava/lang/Class;)Ljava/lang/Class;";
	const auto echo = requireId(world->declareMethod(owner, "echo", prototype, true, {}));
	CHECK_RESULT(world->registerNative(owner, "echo", prototype, entry));
	CHECK_RESULT(world->writeStaticField(owner, peer, second));
	const auto scratch = requireId(world->arena().allocate(sizeof(uint64_t) + sizeof(name) + sizeof(holder)));
	const uint64_t descriptor = scratch + sizeof(uint64_t);
	const uint64_t holder_name = descriptor + sizeof(name);
	CHECK_RESULT(memory.write(GuestVA{ descriptor }, name, sizeof(name)));
	CHECK_RESULT(memory.write(GuestVA{ holder_name }, holder, sizeof(holder)));

	observer::EventBus events;
	std::vector<observer::JniEvent> rejected;
	events.addJniListener([&](const auto &event) { rejected.push_back(event); });
	auto state = JniState::create(memory, *thunks.value(), &events, std::move(world));
	CHECK_RESULT(state);
	if (!state.ok()) return;
	auto &jni = *state.value();
	HostCallArgs args;
	args.thread_pointer = kThreadA;
	args.x = { jni.javaVm(), scratch };
	CHECK_EQ(jni.invokeVm(JvmSlotAttachCurrentThread, args), kJniOk);
	uint64_t env = 0;
	CHECK_RESULT(memory.read(GuestVA{ scratch }, &env, sizeof(env)));
	const auto find = [&](uint64_t address) {
		HostCallArgs request;
		request.thread_pointer = kThreadA;
		request.x = { env, address };
		return static_cast<uint64_t>(jni.invokeEnv(JniSlotFindClass, request));
	};
	const auto first_ref = find(descriptor);
	const auto holder_ref = find(holder_name);
	args.x = { env, holder_ref, peer };
	const auto second_ref = static_cast<uint64_t>(jni.invokeEnv(JniSlotGetStaticObjectField, args));
	CHECK_EQ(requireId(jni.resolveHandle(first_ref)), first);
	CHECK_EQ(requireId(jni.resolveHandle(second_ref)), second);

	unsigned calls = 0;
	uint64_t inner_ref = 0;
	args.call_guest = [&](GuestVA pc, const std::array<uint64_t, 8> &registers) -> Result<int64_t> {
		++calls;
		CHECK_EQ(pc.value(), entry);
		CHECK_EQ(registers[0], env);
		CHECK_EQ(requireId(jni.resolveHandle(registers[1])), second);
		CHECK(registers[1] != second_ref);
		inner_ref = find(descriptor);
		CHECK_EQ(requireId(jni.resolveHandle(inner_ref)), second);
		if (calls == 2) return Error{ ErrorCode::EmulationFault, "injected nested failure" };
		return static_cast<int64_t>(registers[3]);
	};
	args.x = { env, second_ref, method, 0, sizeof(name) };
	CHECK_EQ(jni.invokeEnv(JniSlotCallStaticLongMethod, args), sizeof(name));
	CHECK(!jni.resolveHandle(inner_ref).ok());
	CHECK_EQ(requireId(jni.resolveHandle(find(descriptor))), first);
	CHECK_EQ(jni.invokeEnv(JniSlotCallStaticLongMethod, args), 0);
	CHECK(!jni.resolveHandle(inner_ref).ok());
	CHECK_EQ(requireId(jni.resolveHandle(find(descriptor))), first);
	CHECK_EQ(calls, 2);
	CHECK_EQ(rejected.size(), 1);
	if (rejected.size() == 1)
	{
		CHECK(rejected[0].reason == "native-call-failed");
		CHECK(rejected[0].loader_id == sibling);
	}
	rejected.clear();

	// Nested native arguments have independent local handles. An object
	// returned from an unclosed inner local frame survives in the caller.
	args.call_guest = [&](GuestVA, const std::array<uint64_t, 8> &registers) -> Result<int64_t> {
		CHECK(registers[2] != first_ref);
		CHECK_EQ(requireId(jni.resolveHandle(registers[2])), first);
		HostCallArgs nested;
		nested.thread_pointer = kThreadA;
		nested.x = { env, 1 };
		CHECK_EQ(jni.invokeEnv(JniSlotPushLocalFrame, nested), kJniOk);
		nested.x[1] = registers[2];
		const auto result = jni.invokeEnv(JniSlotNewLocalRef, nested);
		jni.invokeEnv(JniSlotDeleteLocalRef, nested);
		return result;
	};
	args.x = { env, holder_ref, echo, first_ref };
	const auto returned = jni.invokeEnv(JniSlotCallStaticObjectMethod, args);
	CHECK_EQ(requireId(jni.resolveHandle(returned)), first);
	CHECK_EQ(requireId(jni.resolveHandle(first_ref)), first);
	CHECK(returned != static_cast<int64_t>(first_ref));
	CHECK(rejected.empty());

	// The descriptors match, but member IDs cannot cross sibling loaders.
	args.x = { env, first_ref, method, 0, sizeof(name) };
	CHECK_EQ(jni.invokeEnv(JniSlotCallStaticLongMethod, args), 0);
	CHECK_EQ(calls, 2);
	args.x = { env, first_ref, field };
	CHECK_EQ(jni.invokeEnv(JniSlotGetStaticLongField, args), 0);
	CHECK(!jni.world().takeManagedCodeError());
	CHECK_EQ(rejected.size(), 2);
	if (rejected.size() != 2) return;
	CHECK_EQ(rejected[0].kind, observer::JniEventKind::MissingMethod);
	CHECK_EQ(rejected[1].kind, observer::JniEventKind::MissingField);
	for (const auto &event : rejected)
	{
		CHECK(event.loader_id == jni.world().defaultLoader());
		CHECK(event.class_descriptor == name);
	}
}

} // namespace

int main()
{
	RuntimeMemory memory;
	JniArena arena(memory);
	CHECK_RESULT(arena.initialize());
	RefTable refs(memory, arena);

	// -- Local references and ownership ------------------------------------
	const uint64_t first = local(refs, kThreadA, kObject1);
	CHECK(first != 0);
	CHECK_EQ(refs.resolve(first), kObject1);
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(first)), static_cast<uint32_t>(RefType::Local));
	CHECK_EQ(refs.liveLocalCount(kThreadA), 1);

	CHECK_EQ(refs.resolve(kThreadA, first), kObject1);
	CHECK_EQ(refs.resolve(kThreadB, first), 0);
	CHECK_EQ(refs.typeOf(kThreadB, first), RefType::Invalid);
	// The content of an unrelated readable address cannot serve as a JNI reference.
	const auto outside = arena.allocate(sizeof(uint64_t));
	CHECK_RESULT(outside);
	if (outside.ok())
	{
		CHECK_RESULT(memory.write(GuestVA{ outside.value() }, &kObject1, sizeof(kObject1)));
		CHECK_EQ(refs.resolve(kThreadA, outside.value()), 0);
		CHECK_EQ(refs.resolve(outside.value()), 0);
	}

	// A handle belongs to the thread that created it.
	CHECK(!refs.deleteLocal(kThreadB, first));
	CHECK_EQ(refs.resolve(first), kObject1);
	CHECK(refs.deleteLocal(kThreadA, first));
	CHECK_EQ(refs.resolve(first), 0);
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(first)), static_cast<uint32_t>(RefType::Invalid));
	CHECK_EQ(refs.liveLocalCount(kThreadA), 0);
	// A second delete is a no-op, not an error.
	CHECK(!refs.deleteLocal(kThreadA, first));
	// Null is always accepted by the JNI contract.
	CHECK(refs.deleteLocal(kThreadA, 0));

	// -- Cell recycling -----------------------------------------------------
	// The just-freed cell is the first one handed out again.
	const uint64_t recycled = local(refs, kThreadA, kObject2);
	CHECK_EQ(recycled, first);
	CHECK_EQ(refs.resolve(recycled), kObject2);
	CHECK(refs.deleteLocal(kThreadA, recycled));

	// -- Local frames -------------------------------------------------------
	refs.pushFrame(kThreadA);
	const uint64_t outer1 = local(refs, kThreadA, kObject1);
	const uint64_t outer2 = local(refs, kThreadA, kObject2);
	refs.pushFrame(kThreadA);
	const uint64_t inner = local(refs, kThreadA, kObject3);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 3);

	const uint64_t promoted = pop(refs, kThreadA, inner);
	CHECK(promoted != 0);
	CHECK_EQ(refs.resolve(promoted), kObject3);
	// The old handle is invalid after the pop. Its cell may be the one the
	// promoted reference reuses, so only the object identity is asserted.
	CHECK_EQ(refs.resolve(outer1), kObject1);
	CHECK_EQ(refs.resolve(outer2), kObject2);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 3);

	// A deleted survivor promotes nothing: PopLocalFrame must not return a
	// handle whose cell is already zero.
	refs.pushFrame(kThreadA);
	const uint64_t doomed = local(refs, kThreadA, kObject3);
	CHECK(refs.deleteLocal(kThreadA, doomed));
	CHECK_EQ(pop(refs, kThreadA, doomed), 0);

	pop(refs, kThreadA, 0);
	CHECK_EQ(refs.resolve(outer1), 0);
	CHECK_EQ(refs.resolve(outer2), 0);
	CHECK_EQ(refs.resolve(promoted), 0);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 0);
	// A native entry protects its caller and drops any unclosed local frames.
	const auto caller = local(refs, kThreadA, kObject1);
	refs.pushFrame(kThreadA, RefTable::FrameKind::Native);
	local(refs, kThreadA, kObject2);
	CHECK(!refs.popFrame(kThreadA, 0).ok());
	refs.pushFrame(kThreadA);
	const auto inner_local = local(refs, kThreadA, kObject3);
	auto result = refs.popNativeFrame(kThreadA, inner_local);
	CHECK(result.ok() && refs.resolve(result.value()) == kObject3);
	CHECK_EQ(refs.resolve(caller), kObject1);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 2);
	CHECK(!refs.popNativeFrame(kThreadA, 0).ok());
	CHECK(result.ok() && refs.deleteLocal(kThreadA, result.value()));
	refs.pushFrame(kThreadB);
	CHECK_EQ(pop(refs, kThreadB, caller), 0);
	refs.pushFrame(kThreadB, RefTable::FrameKind::Native);
	auto foreign_result = refs.popNativeFrame(kThreadB, caller);
	CHECK(foreign_result.ok() && foreign_result.value() == 0);
	CHECK_EQ(refs.liveLocalCount(kThreadB), 0);
	CHECK_EQ(refs.resolve(caller), kObject1);
	CHECK(refs.deleteLocal(kThreadA, caller));
	CHECK(!refs.popFrame(kThreadA, 0).ok());

	// Holes below a frame mark are deferred until that frame pops, but the
	// frame still releases everything created inside it.
	const uint64_t before = local(refs, kThreadA, kObject1);
	refs.pushFrame(kThreadA);
	CHECK(refs.deleteLocal(kThreadA, before));
	const uint64_t hole = local(refs, kThreadA, kObject2);
	const uint64_t hole2 = local(refs, kThreadA, kObject3);
	pop(refs, kThreadA, 0);
	CHECK_EQ(refs.resolve(before), 0);
	CHECK_EQ(refs.resolve(hole), 0);
	CHECK_EQ(refs.resolve(hole2), 0);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 0);

	// -- EnsureLocalCapacity ------------------------------------------------
	// Capacity is counted against the table top, holes included (ART's
	// conservative accounting), so use a fresh thread for the exact bound.
	constexpr uint64_t kThreadC = 0x3000;
	CHECK(refs.ensureLocalCapacity(kThreadC, 0));
	CHECK(refs.ensureLocalCapacity(kThreadC, 64));
	CHECK(!refs.ensureLocalCapacity(kThreadC, std::numeric_limits<size_t>::max()));
	CHECK(refs.ensureLocalCapacity(kThreadC, RefTable::kMaxLocalRefs));
	const uint64_t capped = local(refs, kThreadC, kObject1);
	CHECK(!refs.ensureLocalCapacity(kThreadC, RefTable::kMaxLocalRefs));
	CHECK(refs.deleteLocal(kThreadC, capped));
	CHECK(refs.ensureLocalCapacity(kThreadC, RefTable::kMaxLocalRefs));

	// -- Global and weak global references ---------------------------------
	const uint64_t strong = refs.newGlobal(kObject1).value();
	CHECK(strong != 0);
	CHECK_EQ(refs.resolve(strong), kObject1);
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(strong)), static_cast<uint32_t>(RefType::Global));

	const uint64_t weak = refs.newWeakGlobal(kObject2).value();
	CHECK(weak != 0);
	CHECK_EQ(refs.liveGlobalCount(), 1);
	CHECK_EQ(refs.liveWeakGlobalCount(), 1);
	CHECK_EQ(refs.resolve(weak), kObject2);
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(weak)),
		static_cast<uint32_t>(RefType::WeakGlobal));

	CHECK_EQ(refs.resolve(kThreadB, weak), kObject2);
	CHECK_EQ(refs.resolve(kThreadB, strong), kObject1);
	CHECK_EQ(refs.typeOf(kThreadA, weak), RefType::WeakGlobal);
	CHECK_EQ(refs.typeOf(kThreadB, strong), RefType::Global);

	const auto root_a = local(refs, kThreadA, kObject3);
	const auto root_b = local(refs, kThreadB, kObject3);
	auto roots = refs.roots();
	CHECK_RESULT(roots);
	if (roots.ok())
	{
		CHECK_EQ(std::ranges::count(roots.value(), kObject3), 2);
		CHECK(std::ranges::find(roots.value(), kObject1) != roots.value().end());
		CHECK(std::ranges::find(roots.value(), kObject2) != roots.value().end());
	}
	const auto retirements = refs.retirementCount();
	CHECK(refs.deleteLocal(kThreadA, root_a));
	CHECK(refs.deleteLocal(kThreadB, root_b));
	CHECK_EQ(refs.retirementCount(), retirements + 2);

	// The two kinds are not interchangeable.
	CHECK(!refs.deleteGlobal(weak));
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(weak)),
		static_cast<uint32_t>(RefType::WeakGlobal));
	CHECK(!refs.deleteWeakGlobal(strong));
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(strong)), static_cast<uint32_t>(RefType::Global));

	CHECK(refs.deleteWeakGlobal(weak));
	CHECK_EQ(refs.resolve(weak), 0);
	CHECK(!refs.deleteWeakGlobal(weak));
	CHECK(refs.deleteGlobal(strong));
	CHECK_EQ(refs.resolve(strong), 0);
	CHECK(!refs.deleteGlobal(strong));
	CHECK_EQ(refs.liveGlobalCount(), 0);
	CHECK_EQ(refs.liveWeakGlobalCount(), 0);

	// A freed global cell can come back as a local reference; the handle is
	// the same guest address but no longer reports as global.
	const uint64_t revived = local(refs, kThreadA, kObject3);
	CHECK_EQ(revived, strong);
	CHECK_EQ(static_cast<uint32_t>(refs.typeOf(revived)), static_cast<uint32_t>(RefType::Local));
	CHECK(refs.deleteLocal(kThreadA, revived));

	// -- Thread teardown ----------------------------------------------------
	const uint64_t a1 = local(refs, kThreadA, kObject1);
	const uint64_t a2 = local(refs, kThreadA, kObject2);
	const uint64_t b1 = local(refs, kThreadB, kObject3);
	refs.pushFrame(kThreadA);
	const uint64_t a3 = local(refs, kThreadA, kObject3);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 3);
	CHECK_EQ(refs.liveLocalCount(kThreadB), 1);

	CHECK_EQ(refs.liveLocalCount(), 4);
	CHECK_EQ(refs.releaseThread(kThreadA), 3);
	CHECK_EQ(refs.liveLocalCount(), 1);
	CHECK_EQ(refs.resolve(a1), 0);
	CHECK_EQ(refs.resolve(a2), 0);
	CHECK_EQ(refs.resolve(a3), 0);
	CHECK_EQ(refs.typeOf(a1), RefType::Invalid);
	CHECK_EQ(refs.liveLocalCount(kThreadA), 0);
	// Frames are gone with the thread.
	CHECK(!refs.popFrame(kThreadA, 0).ok());
	// Other threads are untouched.
	CHECK_EQ(refs.resolve(b1), kObject3);
	CHECK_EQ(refs.liveLocalCount(kThreadB), 1);
	CHECK_EQ(refs.releaseThread(kThreadA), 0);
	// A detached thread can attach again and reuse the released cells.
	const uint64_t fresh = local(refs, kThreadA, kObject1);
	CHECK_EQ(refs.resolve(fresh), kObject1);
	CHECK(refs.deleteLocal(kThreadA, fresh));
	CHECK(refs.deleteLocal(kThreadB, b1));
	CHECK_EQ(refs.liveLocalCount(), 0);

	checkThreadExceptions();
	checkNativeLoaderScope();
	return test::finish("ref_table_test");
}
