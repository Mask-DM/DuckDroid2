// SPDX-License-Identifier: GPL-2.0-only
// Android 15 JVMTI events for the dedicated analysis VM. No class rewriting.
#include "dex_values.hpp"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <unistd.h>

namespace {

enum class Boundary { None, DexOpen, NativeLoad };

struct Frame {
	Boundary boundary;
	jmethodID method;
	unsigned long long id;
	unsigned long long parent;
	unsigned long long enclosing;
	char kind;
	jboolean native;
	char member[512];
	char signature[512];
};

struct Stack {
	Frame *frames;
	size_t used;
	size_t capacity;
	unsigned skipped;
	bool busy;
};

static pthread_key_t stacks;
static pthread_mutex_t streamLock = PTHREAD_MUTEX_INITIALIZER;
static jobject sink;
static int socketFd = -1;
static jvmtiEnv *events;
static unsigned long long counter;
static unsigned long long openCounter;
static unsigned failures;
static bool recording;
// Only the bootstrap loader has process lifetime. No application reference
// or method ID is retained past the corresponding frame exit.
static jmethodID boot[16384];

static void releaseStack(void *ptr)
{
	Stack *s = static_cast<Stack *>(ptr);
	free(s->frames);
	free(s);
}

static void lost()
{
	__atomic_add_fetch(&failures, 1, __ATOMIC_RELAXED);
}

static bool enabled()
{
	return __atomic_load_n(&recording, __ATOMIC_ACQUIRE);
}

__attribute__((format(printf, 2, 3)))
static void packet(JNIEnv *env, const char *fmt, ...)
{
	char packet[5 + 4096];
	va_list args;
	va_start(args, fmt);
	const int n = vsnprintf(packet + 5, sizeof(packet) - 5, fmt, args);
	va_end(args);
	if (n <= 0 || static_cast<size_t>(n) >= sizeof(packet) - 5) {
		lost();
		return;
	}
	packet[0] = 'I';
	packet[1] = packet[2] = 0;
	packet[3] = static_cast<char>(n >> 8);
	packet[4] = static_cast<char>(n);
	// Keep the packet contiguous with respect to Java's synchronized writes.
	pthread_mutex_lock(&streamLock);
	jobject out = sink ? env->NewLocalRef(sink) : nullptr;
	pthread_mutex_unlock(&streamLock);
	if (!out) return;
	if (env->MonitorEnter(out) == JNI_OK) {
		if (enabled()) {
			const size_t length = n + 5;
			size_t written = 0;
			while (written < length) {
				ssize_t k = write(socketFd, packet + written, length - written);
				if (k < 0 && errno == EINTR) continue;
				if (k <= 0) {
					lost();
					__atomic_store_n(&recording, false, __ATOMIC_RELEASE);
					break;
				}
				written += k;
			}
		}
		env->MonitorExit(out);
	} else lost();
	env->DeleteLocalRef(out);
}

static void sendEvent(JNIEnv *env, const Frame &f, const char *event, const char *field, const char *payload)
{
	packet(env,
		"{\"phase\":\"dex\",\"tid\":%d,\"call_id\":%llu,\"parent_call_id\":%llu,\"native\":%s,"
		"\"enclosing_open_id\":%llu,\"method\":\"%s\",\"signature\":\"%s\",\"event\":\"%s\",\"%s\":%s}",
		gettid(), f.id, f.parent, f.native ? "true" : "false", f.enclosing, f.member, f.signature,
		event, field, payload);
}

struct Text {
	jvmtiEnv *ti;
	char *data = nullptr;
	~Text() { if (data) ti->Deallocate(reinterpret_cast<unsigned char *>(data)); }
};

// Modified UTF-8 from DEX cannot be copied verbatim to JSON. Use the same
// percent encoding as the method stream for non-ASCII and special bytes.
static bool symbol(char *out, size_t space, const char *input, bool owner)
{
	if (!input || !space) return false;
	constexpr char hex[] = "0123456789ABCDEF";
	if (owner && *input == 'L') ++input;
	while (*input) {
		unsigned char c = *input++;
		if (owner && c == ';' && !*input) break;
		if (owner && c == '/') c = '.';
		if (c <= 32 || c >= 127 || c == '%' || c == '\\' || c == '"') {
			if (space <= 3) return false;
			*out++ = '%';
			*out++ = hex[c >> 4];
			*out++ = hex[c & 15];
			space -= 3;
		} else {
			if (space <= 1) return false;
			*out++ = c;
			--space;
		}
	}
	*out = 0;
	return true;
}

static Stack *threadStack()
{
	auto *s = static_cast<Stack *>(pthread_getspecific(stacks));
	if (s) return s;
	s = static_cast<Stack *>(calloc(1, sizeof(Stack)));
	if (!s || pthread_setspecific(stacks, s)) {
		free(s);
		lost();
		return nullptr;
	}
	return s;
}

// VM boundaries have a separate sequence, never a DEX call ID.
static unsigned long long activeCall(const Stack *s)
{
	if (!s->used || s->skipped) return 0;
	const Frame &top = s->frames[s->used - 1];
	return top.boundary == Boundary::None ? top.id : top.parent;
}

// DEX calls can re-enter Java while a boot native is still on this thread.
// Carry both parents through nested callbacks without scanning the stack on each call.
static unsigned long long activeOpen(const Stack *s)
{
	if (!s || !s->used || s->skipped) return 0;
	const Frame &top = s->frames[s->used - 1];
	return top.boundary == Boundary::None ? top.enclosing : top.id;
}

// ART exposes the suspended Java frame's DEX PC as a jlocation. Ask only
// at load entry, and never borrow a location from a different method.
static jlocation parentLocation(jvmtiEnv *ti, jthread thread, const Stack *s)
{
	size_t i = s->used;
	while (i && s->frames[i - 1].boundary != Boundary::None) --i;
	if (!i) return -1;
	const Frame &parent = s->frames[i - 1];
	if (!parent.kind || parent.native) return -1;
	jvmtiFrameInfo trace[32];
	jint count = 0;
	if (ti->GetStackTrace(thread, 0, 32, trace, &count) != JVMTI_ERROR_NONE) return -1;
	for (jint n = 0; n < count; ++n) {
		if (trace[n].method == parent.method) return trace[n].location;
	}
	return -1;
}

static bool className(jvmtiEnv *ti, jclass cls, char *out, size_t length)
{
	Text sig{ti};
	return ti->GetClassSignature(cls, &sig.data, nullptr) == JVMTI_ERROR_NONE &&
	       symbol(out, length, sig.data, true);
}

static bool methodName(jvmtiEnv *ti, jclass cls, jmethodID method, Frame &f, Text &sig)
{
	Text name{ti};
	if (!className(ti, cls, f.member, sizeof(f.member)) ||
	    ti->GetMethodName(method, &name.data, &sig.data, nullptr) != JVMTI_ERROR_NONE ||
	    !symbol(f.signature, sizeof(f.signature), sig.data, false)) return false;
	size_t len = strlen(f.member);
	if (len + 1 >= sizeof(f.member)) return false;
	f.member[len++] = '.';
	return symbol(f.member + len, sizeof(f.member) - len, name.data, false);
}

static void JNICALL prepared(jvmtiEnv *ti, JNIEnv *env, jthread, jclass cls)
{
	if (!enabled()) return;
	Stack *s = threadStack();
	if (!s || s->busy) return;
	s->busy = true;
	jobject loader = nullptr;
	if (ti->GetClassLoader(cls, &loader) != JVMTI_ERROR_NONE) {
		lost();
	} else if (loader) {
		jint hash;
		char owner[512];
		if (className(ti, cls, owner, sizeof(owner)) &&
		    ti->GetObjectHashCode(loader, &hash) == JVMTI_ERROR_NONE) {
			packet(env, "{\"phase\":\"vm\",\"event\":\"class_prepare\",\"tid\":%d,"
				"\"parent_call_id\":%llu,\"enclosing_open_id\":%llu,\"class\":\"%s\",\"loader_hash\":%d}",
				gettid(), activeCall(s), activeOpen(s), owner, static_cast<int>(hash));
		} else lost();
		env->DeleteLocalRef(loader);
	}
	s->busy = false;
}

// Limit a failed lookup to the name in findClass(String)'s incoming register.
// Native frames and optimized-away locals may not have a readable slot.
static void lookupName(jvmtiEnv *ti, JNIEnv *env, jthread thread, jmethodID method,
                       char *out, size_t size)
{
	jint total = 0;
	jobject arg = nullptr;
	if (ti->GetMaxLocals(method, &total) != JVMTI_ERROR_NONE || total < 2 ||
	    ti->GetLocalObject(thread, 0, total - 1, &arg) != JVMTI_ERROR_NONE || !arg) return;
	jclass cls = env->GetObjectClass(arg);
	Text sig{ti};
	if (cls && ti->GetClassSignature(cls, &sig.data, nullptr) == JVMTI_ERROR_NONE &&
	    sig.data && !strcmp(sig.data, "Ljava/lang/String;")) {
		auto string = static_cast<jstring>(arg);
		jsize length = env->GetStringLength(string);
		if (length > 0 && length <= 256) {
			jchar chars[256];
			env->GetStringRegion(string, 0, length, chars);
			char text[257];
			bool valid = !env->ExceptionCheck();
			for (jsize i = 0; valid && i < length; ++i) {
				jchar c = chars[i];
				valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
				        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$';
				text[i] = static_cast<char>(c);
			}
			text[length] = 0;
			if (valid) snprintf(out, size, ",\"lookup_class\":\"%s\"", text);
		}
	}
	if (cls) env->DeleteLocalRef(cls);
	env->DeleteLocalRef(arg);
}

// A Java handler entry is a separate observation. A predicted handler may
// never run and JNI can consume the exception between the two callbacks.
static void exceptionEvent(jvmtiEnv *ti, JNIEnv *env, jthread thread, jmethodID method,
                           jlocation location, jobject exception, bool caught, jmethodID handler)
{
	if (!enabled()) return;
	Stack *s = threadStack();
	if (!s || s->busy) return;
	if (env->ExceptionCheck()) {
		lost();
		return;
	}
	s->busy = true;
	jclass type = exception ? env->GetObjectClass(exception) : nullptr;
	jclass owner = nullptr;
	char name[512];
	Frame f;
	Text sig{ti};
	if (type && className(ti, type, name, sizeof(name)) && method &&
	    ti->GetMethodDeclaringClass(method, &owner) == JVMTI_ERROR_NONE && owner &&
	    methodName(ti, owner, method, f, sig)) {
		char lookup[288] = {};
		if (!caught && !strcmp(name, "java.lang.ClassNotFoundException") &&
		    !strcmp(f.member, "dalvik.system.BaseDexClassLoader.findClass") &&
		    !strcmp(f.signature, "(Ljava/lang/String;)Ljava/lang/Class;"))
			lookupName(ti, env, thread, method, lookup, sizeof(lookup));
		char position[40] = {};
		jboolean native = JNI_FALSE;
		if (location >= 0 && location < UINT32_MAX &&
		    ti->IsMethodNative(method, &native) == JVMTI_ERROR_NONE && !native)
			snprintf(position, sizeof(position), ",\"dex_pc\":%u", static_cast<unsigned>(location));
		const char *prediction = caught ? "" :
			handler ? ",\"predicted_catch\":true" : ",\"predicted_catch\":false";
		if (!env->ExceptionCheck()) {
			packet(env, "{\"phase\":\"vm\",\"event\":\"%s\",\"tid\":%d,"
				"\"parent_call_id\":%llu,\"enclosing_open_id\":%llu,\"exception\":\"%s\",\"method\":\"%s\","
				"\"signature\":\"%s\"%s%s%s}",
				caught ? "exception_catch" : "exception", gettid(), activeCall(s), activeOpen(s),
				name, f.member, f.signature, prediction, position, lookup);
		}
	} else lost();
	if (owner) env->DeleteLocalRef(owner);
	if (type) env->DeleteLocalRef(type);
	// ART owns the original throwable outside the callback. Never replace it
	// with a JNI exception raised by observation (none was pending on entry).
	if (env->ExceptionCheck()) {
		env->ExceptionClear();
		lost();
	}
	s->busy = false;
}

static void JNICALL thrown(jvmtiEnv *ti, JNIEnv *env, jthread thread, jmethodID method, jlocation location,
                           jobject exception, jmethodID handler, jlocation)
{
	exceptionEvent(ti, env, thread, method, location, exception, false, handler);
}

static void JNICALL caught(jvmtiEnv *ti, JNIEnv *env, jthread thread, jmethodID method, jlocation location,
                           jobject exception)
{
	exceptionEvent(ti, env, thread, method, location, exception, true, nullptr);
}

// Only the three boot native entry points. No FindClass or class initialization
// from an observer. The caller caches negative matches just like other boot code.
static Boundary boundaryOf(jvmtiEnv *ti, jclass cls, jmethodID method)
{
	jboolean native = JNI_FALSE;
	if (ti->IsMethodNative(method, &native) != JVMTI_ERROR_NONE || !native) return Boundary::None;
	Text name{ti};
	if (ti->GetMethodName(method, &name.data, nullptr, nullptr) != JVMTI_ERROR_NONE || !name.data)
		return Boundary::None;
	bool runtime = !strcmp(name.data, "nativeLoad");
	if (!runtime && strcmp(name.data, "openDexFileNative") && strcmp(name.data, "openInMemoryDexFilesNative"))
		return Boundary::None;
	Text owner{ti};
	if (ti->GetClassSignature(cls, &owner.data, nullptr) != JVMTI_ERROR_NONE || !owner.data)
		return Boundary::None;
	if (!strcmp(owner.data, runtime ? "Ljava/lang/Runtime;" : "Ldalvik/system/DexFile;"))
		return runtime ? Boundary::NativeLoad : Boundary::DexOpen;
	return Boundary::None;
}

static void boundaryEvent(JNIEnv *env, const Frame &f, const char *outcome, jlocation pc = -1)
{
	char position[48] = {};
	if (pc >= 0 && pc <= UINT32_MAX)
		snprintf(position, sizeof(position), ",\"parent_dex_pc\":%u", static_cast<unsigned>(pc));
	bool dex = f.boundary == Boundary::DexOpen;
	const char *event = outcome ? (dex ? "dex_exit" : "native_exit") : (dex ? "dex_open" : "native_load");
	packet(env, "{\"phase\":\"vm\",\"event\":\"%s\",\"tid\":%d,\"parent_call_id\":%llu,"
		"\"open_id\":%llu,\"enclosing_open_id\":%llu,\"method\":\"%s\",\"signature\":\"%s\"%s%s%s%s}",
		event, gettid(), f.parent, f.id, f.enclosing, f.member, f.signature, position,
		outcome ? ",\"outcome\":\"" : "", outcome ? outcome : "", outcome ? "\"" : "");
}

static void JNICALL enter(jvmtiEnv *ti, JNIEnv *env, jthread thread, jmethodID method)
{
	if (!enabled()) return;
	auto &slot = boot[(reinterpret_cast<uintptr_t>(method) >> 2) % 16384];
	if (__atomic_load_n(&slot, __ATOMIC_RELAXED) == method) return;
	auto *s = static_cast<Stack *>(pthread_getspecific(stacks));
	if (s && s->busy) return;
	jclass cls = nullptr;
	jobject loader = nullptr;
	if (ti->GetMethodDeclaringClass(method, &cls) != JVMTI_ERROR_NONE || !cls) {
		lost();
		return;
	}
	if (ti->GetClassLoader(cls, &loader) != JVMTI_ERROR_NONE) {
		env->DeleteLocalRef(cls);
		lost();
		return;
	}
	const auto boundary = loader ? Boundary::None : boundaryOf(ti, cls, method);
	if (!loader && boundary == Boundary::None) {
		__atomic_store_n(&slot, method, __ATOMIC_RELAXED);
		env->DeleteLocalRef(cls);
		return;
	}
	if (loader) env->DeleteLocalRef(loader);
	if (!s && !(s = threadStack())) {
		env->DeleteLocalRef(cls);
		return;
	}
	s->busy = true;
	if (s->capacity == s->used && s->used < 512) {
		const auto capacity = s->capacity ? 2 * s->capacity : 8;
		auto *p = static_cast<Frame *>(realloc(s->frames, sizeof(Frame) * capacity));
		if (p) {
			s->frames = p;
			s->capacity = capacity;
		}
	}
	if (s->used == s->capacity || s->skipped) {
		++s->skipped;
		lost();
	} else {
		auto &f = s->frames[s->used];
		f.method = method;
		f.boundary = boundary;
		f.id = __atomic_add_fetch(boundary == Boundary::None ? &counter : &openCounter, 1, __ATOMIC_RELAXED);
		f.parent = activeCall(s);
		f.enclosing = activeOpen(s);
		++s->used;
		Text sig{ti};
		bool ok = ti->IsMethodNative(method, &f.native) == JVMTI_ERROR_NONE &&
			methodName(ti, cls, method, f, sig);
		const char *end = ok ? strrchr(sig.data, ')') : nullptr;
		if (!end || !end[1]) {
			lost();
			f.kind = 0;
		} else {
			f.kind = end[1];
			if (boundary != Boundary::None) {
				boundaryEvent(env, f, nullptr, parentLocation(ti, thread, s));
			} else {
				char args[2432];
				bool captured = duckdex::arguments(args, sizeof(args), env, ti, thread, method, sig.data);
				sendEvent(env, f, "call", "args", captured ? args : "[{\"unavailable\":\"arguments\"}]");
			}
		}
	}
	s->busy = false;
	env->DeleteLocalRef(cls);
}

static void JNICALL leave(jvmtiEnv *ti, JNIEnv *env, jthread, jmethodID method, jboolean exception, jvalue value)
{
	if (!enabled()) return;
	auto *s = static_cast<Stack *>(pthread_getspecific(stacks));
	if (!s || s->busy) return;
	if (s->skipped) {
		jclass cls = nullptr;
		jobject loader = nullptr;
		if (ti->GetMethodDeclaringClass(method, &cls) == JVMTI_ERROR_NONE && cls) {
			if (ti->GetClassLoader(cls, &loader) == JVMTI_ERROR_NONE &&
			    (loader || boundaryOf(ti, cls, method) != Boundary::None)) {
				--s->skipped;
				if (loader) env->DeleteLocalRef(loader);
			}
			env->DeleteLocalRef(cls);
		}
		return;
	}
	if (!s->used || s->frames[s->used - 1].method != method) return;
	const Frame &f = s->frames[--s->used];
	if (!f.kind) return;
	s->busy = true;
	if (f.boundary != Boundary::None) {
		boundaryEvent(env, f, exception ? "throw" : value.l ? "returned" : "null");
	} else if (exception) {
		// MethodExit does not supply the exception object.
		sendEvent(env, f, "throw", "exception", "{\"unavailable\":\"unwind\"}");
	} else {
		char result[512];
		bool ok = duckdex::value(result, sizeof(result), env, ti, f.kind, value);
		sendEvent(env, f, "return", "result", ok ? result : "{\"unavailable\":\"value\"}");
	}
	s->busy = false;
}

static constexpr jvmtiEvent observed[] = {
	JVMTI_EVENT_CLASS_PREPARE, JVMTI_EVENT_EXCEPTION, JVMTI_EVENT_EXCEPTION_CATCH,
	JVMTI_EVENT_METHOD_EXIT, JVMTI_EVENT_METHOD_ENTRY
};

static int stop(JNIEnv *env)
{
	__atomic_store_n(&recording, false, __ATOMIC_RELEASE);
	int error = 0;
	for (jvmtiEvent event : observed) {
		auto status = events->SetEventNotificationMode(JVMTI_DISABLE, event, nullptr);
		if (!error) error = status;
	}
	pthread_mutex_lock(&streamLock);
	jobject out = sink;
	sink = nullptr;
	pthread_mutex_unlock(&streamLock);
	if (out) {
		if (env->MonitorEnter(out) == JNI_OK) {
			close(socketFd);
			socketFd = -1;
			env->MonitorExit(out);
		}
		env->DeleteGlobalRef(out);
	}
	fprintf(stderr, "DUCK_ART_DEX_EVENTS_END calls=%llu missed=%u\n",
		__atomic_load_n(&counter, __ATOMIC_RELAXED), __atomic_load_n(&failures, __ATOMIC_RELAXED));
	return error;
}

} // namespace

extern "C" JNIEXPORT jint JNICALL
Java_org_duckdroid_art_HostAppProcess_nativeStartDexEvents(JNIEnv *env, jclass, jobject out, jint fd)
{
	JavaVM *vm = nullptr;
	if (events || !out || fd < 0 || env->GetJavaVM(&vm) != JNI_OK) return -1;
	if (vm->GetEnv(reinterpret_cast<void **>(&events), JVMTI_VERSION_1_2) != JNI_OK || !events) return -2;
	jvmtiCapabilities caps{};
	caps.can_generate_method_entry_events = 1;
	caps.can_generate_method_exit_events = 1;
	caps.can_access_local_variables = 1;
	caps.can_generate_exception_events = 1;
	auto err = events->AddCapabilities(&caps);
	if (err) return err;
	jvmtiEventCallbacks handlers{};
	handlers.MethodEntry = enter;
	handlers.MethodExit = leave;
	handlers.ClassPrepare = prepared;
	handlers.Exception = thrown;
	handlers.ExceptionCatch = caught;
	err = events->SetEventCallbacks(&handlers, sizeof(handlers));
	if (err) return err;
	if (pthread_key_create(&stacks, releaseStack)) return -3;
	socketFd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
	if (socketFd < 0) return -4;
	sink = env->NewGlobalRef(out);
	if (!sink) {
		close(socketFd);
		return -5;
	}
	for (jvmtiEvent event : observed) {
		err = events->SetEventNotificationMode(JVMTI_ENABLE, event, nullptr);
		if (err) {
			stop(env);
			return err;
		}
	}
	__atomic_store_n(&recording, true, __ATOMIC_RELEASE);
	fprintf(stderr, "DUCK_ART_DEX_EVENTS_READY\n");
	return 0;
}

extern "C" JNIEXPORT jlong JNICALL
Java_org_duckdroid_art_HostAppProcess_nativeEnclosingOpenId(JNIEnv *, jclass)
{
	if (!enabled()) return -1;
	auto *s = static_cast<Stack *>(pthread_getspecific(stacks));
	if (s && (s->busy || s->skipped)) return -1;
	return static_cast<jlong>(activeOpen(s));
}

extern "C" JNIEXPORT jint JNICALL
Java_org_duckdroid_art_HostAppProcess_nativeStopDexEvents(JNIEnv *env, jclass)
{
	return events ? stop(env) : -1;
}
