// SPDX-License-Identifier: GPL-2.0-only
// Guest-side JNI fixture for the M5 tests. Built for aarch64-linux-android
// with -nostdlib; the only imports are none: every JNI call goes through the
// function table handed over by JNI_OnLoad.
#include <jni.h>
#include <stdarg.h>

#define JNI_FIXTURE_EXPORT __attribute__((visibility("default")))

static jint native_add(JNIEnv *env, jclass klass, jint a, jint b)
{
	(void)env;
	(void)klass;
	return a + b;
}

// Exceed both register banks. The first spilled GP argument differs
// between a Call*Method variadic call (x3) and an ordinary native (x2).
#define MIXED_SIGNATURE "(ZFBDCFSDIFJDIFDFJD)D"
#define MIXED_VALUES 1, 1.25f, -7, -2.5, 0xf123, -0.0f, -3001, 4.5, -1234, 5.25f, \
	(jlong)0x1234567887654321LL, -6.5, 73, 7.25f, 8.5, -9.25f, (jlong)-11, 10.5

static jdouble native_mixed(JNIEnv *env, jclass klass,
	jboolean z, jfloat f0, jbyte b, jdouble d1, jchar c, jfloat f2, jshort s, jdouble d3,
	jint i, jfloat f4, jlong j, jdouble d5, jint p, jfloat f6, jdouble d7, jfloat f8, jlong q, jdouble d9)
{
	(void)env;
	(void)klass;
	if (z != 1 || f0 != 1.25f || b != -7 || d1 != -2.5 || c != 0xf123 || f2 != 0 ||
		!__builtin_signbit(f2) || s != -3001 || d3 != 4.5 || i != -1234 || f4 != 5.25f ||
		j != 0x1234567887654321LL || d5 != -6.5 || p != 73 || f6 != 7.25f ||
		d7 != 8.5 || f8 != -9.25f || q != -11 || d9 != 10.5) return 0;
	return -13.125;
}

static jdouble mixed_v(JNIEnv *env, jclass klass, jmethodID method, ...)
{
	va_list args;
	va_start(args, method);
	jdouble result = (*env)->CallStaticDoubleMethodV(env, klass, method, args);
	va_end(args);
	return result;
}

static jfloat native_bits(JNIEnv *env, jclass klass, jfloat value)
{
	jfieldID field = (*env)->GetStaticFieldID(env, klass, "bits", "F");
	if (!field) return 0;
	(*env)->SetStaticFloatField(env, klass, field, value);
	return (*env)->GetStaticFloatField(env, klass, field);
}

static jint call_mixed(JNIEnv *env, jclass klass)
{
	jmethodID mixed = (*env)->GetStaticMethodID(env, klass, "nativeMixed", MIXED_SIGNATURE);
	jmethodID bits = (*env)->GetStaticMethodID(env, klass, "nativeBits", "(F)F");
	if (!mixed || !bits) return -1;
	if ((*env)->CallStaticDoubleMethod(env, klass, mixed, MIXED_VALUES) != -13.125) return -2;
	if (mixed_v(env, klass, mixed, MIXED_VALUES) != -13.125) return -3;
	// jvalue carries the float itself. Padding in its upper half is ignored.
	jvalue arg = { .j = 0x123456787fc12345LL };
	union { jfloat f; jint i; } result = { .f = (*env)->CallStaticFloatMethodA(env, klass, bits, &arg) };
	return result.i;
}

static jint reject_registrations(JNIEnv *env, jclass klass)
{
	const JNINativeMethod valid = { "nativeAdd", "(II)I", (void *)native_add };
	const JNINativeMethod invalid[] = {
		{ 0, "(II)I", (void *)native_add },
		{ "nativeAdd", 0, (void *)native_add },
		{ "nativeAdd", "(II)I", 0 },
		{ "hostValue", "()I", (void *)native_add },
		{ "notDeclared", "(II)I", (void *)native_add },
	};
	if ((*env)->RegisterNatives(env, klass, 0, 0) != JNI_OK ||
		(*env)->RegisterNatives(env, klass, &valid, 1) != JNI_OK ||
		(*env)->RegisterNatives(env, klass, &valid, -1) != JNI_EINVAL ||
		(*env)->RegisterNatives(env, klass, 0, 1) != JNI_EINVAL ||
		(*env)->RegisterNatives(env, klass, (const JNINativeMethod *)1, 1) != JNI_ERR ||
		(*env)->RegisterNatives(env, klass, (const JNINativeMethod *)-1, 1) != JNI_ERR)
	{
		return 0;
	}
	for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
	{
		if ((*env)->RegisterNatives(env, klass, &invalid[i], 1) != JNI_ERR)
		{
			return 0;
		}
		(*env)->ExceptionClear(env);
	}
	return 1;
}

static jint native_fault(JNIEnv *env, jclass klass, jlong write_address)
{
	(void)env;
	(void)klass;
	if (write_address)
	{
		*(volatile jlong *)write_address = 1;
		return 0;
	}
	jint value;
	// Emit the guest fault explicitly so C null-pointer optimizations cannot
	// remove the invalid read from the ARM64 fixture.
	__asm__ volatile("mov x9, #0\n\tldr %w0, [x9, #0x18]" : "=r"(value) : : "x9", "memory");
	return value;
}

// Enter the same faulting instruction through one or more real JNI frames.
static jint call_fault(JNIEnv *env, jclass klass, jint depth, jlong write_address)
{
	const int leaf = depth == 1;
	jmethodID method = (*env)->GetStaticMethodID(env, klass,
		leaf ? "nativeFault" : "callFault", leaf ? "(J)I" : "(IJ)I");
	if (!method || depth < 1)
	{
		return -102;
	}
	if (leaf)
	{
		return (*env)->CallStaticIntMethod(env, klass, method, write_address);
	}
	return (*env)->CallStaticIntMethod(env, klass, method, depth - 1, write_address);
}

static jobject native_throw(JNIEnv *env, jclass klass)
{
	(void)klass;
	jclass type = (*env)->FindClass(env, "java/lang/Throwable");
	if (!type || (*env)->ThrowNew(env, type, "nested fixture") != JNI_OK) return 0;
	// An exceptional exit must discard this otherwise valid local reference.
	return type;
}

static jint call_throw(JNIEnv *env, jclass klass)
{
	jmethodID method = (*env)->GetStaticMethodID(env, klass, "nativeThrow", "()Ljava/lang/Object;");
	if (!method || (*env)->ExceptionCheck(env))
	{
		return 0;
	}
	if ((*env)->CallStaticObjectMethod(env, klass, method) != 0) return 0;
	jthrowable thrown = (*env)->ExceptionOccurred(env);
	(*env)->ExceptionClear(env);
	if (!thrown || (*env)->ExceptionCheck(env))
	{
		return 0;
	}
	jclass type = (*env)->FindClass(env, "java/lang/Throwable");
	if (!type || !(*env)->IsInstanceOf(env, thrown, type))
	{
		return 0;
	}
	jfieldID field = (*env)->GetFieldID(env, type, "detailMessage", "Ljava/lang/String;");
	jstring message = field ? (jstring)(*env)->GetObjectField(env, thrown, field) : 0;
	const char *text = message ? (*env)->GetStringUTFChars(env, message, 0) : 0;
	if (!text)
	{
		return 0;
	}
	const char expected[] = "nested fixture";
	jint matched = (*env)->GetStringUTFLength(env, message) == (jsize)sizeof(expected) - 1;
	for (unsigned i = 0; matched && i < sizeof(expected); ++i)
	{
		matched = text[i] == expected[i];
	}
	(*env)->ReleaseStringUTFChars(env, message, text);
	return matched;
}

// The outer call owns the timeout. Even if it fails to stop this run,
// the guest has a finite number of iterations and will return.
static jint native_work(JNIEnv *env, jclass klass, jint iterations)
{
	(void)klass;
	if (iterations <= 0 || (*env)->GetVersion(env) != JNI_VERSION_1_6)
	{
		return -103;
	}
	__asm__ volatile("1: subs %w0, %w0, #1\n\tb.ne 1b" : "+r"(iterations) : : "cc");
	return (*env)->ExceptionCheck(env) ? -104 : 42;
}

static jint call_work(JNIEnv *env, jclass klass, jint iterations)
{
	jmethodID method = (*env)->GetStaticMethodID(env, klass, "nativeWork", "(I)I");
	return method ? (*env)->CallStaticIntMethod(env, klass, method, iterations) : -105;
}

static jint call_host(JNIEnv *env, jclass klass)
{
	jmethodID method = (*env)->GetStaticMethodID(env, klass, "hostValue", "()I");
	if (method == 0)
	{
		return -100;
	}
	return (*env)->CallStaticIntMethod(env, klass, method);
}

static jint call_native(JNIEnv *env, jclass klass)
{
	jmethodID method = (*env)->GetStaticMethodID(env, klass, "nativeAdd", "(II)I");
	if (method == 0)
	{
		return -101;
	}
	return (*env)->CallStaticIntMethod(env, klass, method, 20, 22);
}

static jint find_missing(JNIEnv *env, jclass klass)
{
	(void)klass;
	jclass missing = (*env)->FindClass(env, "env/NotDeclared");
	return missing == 0 ? 1 : 0;
}

static jint find_missing_method(JNIEnv *env, jclass klass)
{
	jmethodID method = (*env)->GetStaticMethodID(env, klass, "hostValue", "()J");
	(void)method;
	return method == 0 ? 1 : 0;
}

// Invalid inputs exercise the emulator's diagnostics only. Keep them out
// of JNI_OnLoad so other fixture users still start without diagnostics.
static jint check_field_access(JNIEnv *env, jclass klass)
{
	jclass integer = (*env)->FindClass(env, "java/lang/Integer");
	jclass mirror = (*env)->FindClass(env, "java/lang/Class");
	jclass throwable = (*env)->FindClass(env, "java/lang/Throwable");
	if (!integer || !mirror || !throwable) return 0;
	const char *signature = "Ljava/lang/Class;";
	jfieldID type = (*env)->GetStaticFieldID(env, integer, "TYPE", signature);
	jfieldID version = (*env)->GetStaticFieldID(env, klass, "onLoadVersion", "I");
	jfieldID message = (*env)->GetFieldID(env, throwable, "detailMessage", "Ljava/lang/String;");
	if (!type || !version || !message) return 0;
	jobject before = (*env)->GetStaticObjectField(env, integer, type);
	if (!before || !(*env)->IsInstanceOf(env, before, mirror)) return 0;

	jstring text = (*env)->NewStringUTF(env, "not a class");
	if (!text || (*env)->GetStaticFieldID(env, 0, "TYPE", signature) ||
		(*env)->GetStaticObjectField(env, 0, 0) ||
		(*env)->GetStaticFieldID(env, (jclass)text, "TYPE", signature)) return 0;
	(*env)->DeleteLocalRef(env, text);
	if ((*env)->GetStaticFieldID(env, (jclass)text, "TYPE", signature) ||
		(*env)->GetStaticObjectField(env, (jclass)text, type) ||
		(*env)->GetStaticFieldID(env, integer, 0, signature) ||
		(*env)->GetStaticFieldID(env, integer, "TYPE", 0) ||
		(*env)->GetStaticFieldID(env, integer, "absent", "I") ||
		(*env)->GetStaticObjectField(env, 0, type) ||
		(*env)->GetStaticObjectField(env, integer, 0) ||
		(*env)->GetStaticObjectField(env, integer, (jfieldID)1) ||
		(*env)->GetStaticObjectField(env, throwable, message) ||
		(*env)->GetStaticObjectField(env, klass, version) ||
		(*env)->GetStaticObjectField(env, klass, type) ||
		(*env)->GetObjectField(env, 0, message)) return 0;
	(*env)->SetStaticIntField(env, integer, type, 1);
	jobject after = (*env)->GetStaticObjectField(env, integer, type);
	if ((*env)->ExceptionCheck(env) || !(*env)->IsSameObject(env, before, after)) return 0;

	// The primitive mirror's class loader and a Throwable's unset message
	// both return null without an exception or a missing-member event.
	jmethodID loader = (*env)->GetMethodID(env, mirror, "getClassLoader", "()Ljava/lang/ClassLoader;");
	jmethodID ctor = (*env)->GetMethodID(env, throwable, "<init>", "(Ljava/lang/String;)V");
	jobject error = ctor ? (*env)->NewObject(env, throwable, ctor, (jstring)0) : 0;
	if (!loader || !error || (*env)->CallObjectMethod(env, before, loader) ||
		(*env)->GetObjectField(env, error, message) || (*env)->ExceptionCheck(env)) return 0;

	jmethodID host = (*env)->GetStaticMethodID(env, klass, "hostValue", "()I");
	if (!host || (*env)->GetStaticMethodID(env, 0, "hostValue", "()I") ||
		(*env)->GetMethodID(env, mirror, 0, "()I") ||
		(*env)->GetStaticMethodID(env, klass, "hostValue", 0) ||
		(*env)->GetStaticMethodID(env, klass, "hostValue", "(I") ||
		(*env)->CallStaticIntMethod(env, klass, 0) ||
		(*env)->CallStaticIntMethod(env, klass, (jmethodID)1) ||
		(*env)->CallIntMethod(env, before, host) ||
		(*env)->CallStaticObjectMethod(env, klass, host) ||
		(*env)->NewObject(env, mirror, loader) ||
		(*env)->ThrowNew(env, throwable, 0) != JNI_ERR) return 0;
	return !(*env)->ExceptionCheck(env) && (*env)->CallStaticIntMethod(env, klass, host) == 42;
}

static jint find_declared(JNIEnv *env, jclass klass)
{
	(void)klass;
	jclass declared = (*env)->FindClass(env, "env/Fixture");
	return declared != 0 ? 1 : 0;
}

static jstring make_string(JNIEnv *env, jclass klass)
{
	(void)klass;
	return (*env)->NewStringUTF(env, "value:42");
}

static jint string_length(JNIEnv *env, jclass klass)
{
	(void)klass;
	jstring text = (*env)->NewStringUTF(env, "hello");
	if (text == 0)
	{
		return -102;
	}
	return (*env)->GetStringLength(env, text);
}

// Object arrays: build a one-element String[] from a string the JNI table
// created, then read it back through a local reference.
static jint object_array_length(JNIEnv *env, jclass klass)
{
	(void)klass;
	jclass string_class = (*env)->FindClass(env, "java/lang/String");
	if (string_class == 0)
	{
		return -103;
	}
	jstring text = (*env)->NewStringUTF(env, "hi");
	if (text == 0)
	{
		return -104;
	}
	jobjectArray array = (*env)->NewObjectArray(env, 1, string_class, text);
	if (array == 0)
	{
		return -105;
	}
	if ((*env)->GetArrayLength(env, array) != 1)
	{
		return -106;
	}
	jobject element = (*env)->GetObjectArrayElement(env, array, 0);
	if (element == 0)
	{
		return -107;
	}
	const char *characters = (*env)->GetStringUTFChars(env, (jstring)element, 0);
	if (characters == 0)
	{
		return -108;
	}
	const jint length = (*env)->GetStringLength(env, (jstring)element);
	(*env)->ReleaseStringUTFChars(env, (jstring)element, characters);
	return length;
}

// NewObjectV reads its arguments from a caller-owned va_list, exactly as
// libjdg-style native code does. The constructor shim stores the value.
static jobject new_object_v(JNIEnv *env, jclass klass, jmethodID ctor, ...)
{
	va_list args;
	va_start(args, ctor);
	jobject object = (*env)->NewObjectV(env, klass, ctor, args);
	va_end(args);
	return object;
}

static jint read_value(JNIEnv *env, jobject object)
{
	jclass box = (*env)->GetObjectClass(env, object);
	jfieldID value = (*env)->GetFieldID(env, box, "value", "I");
	return value == 0 ? -113 : (*env)->GetIntField(env, object, value);
}

static jint new_object_value(JNIEnv *env, jclass fixture)
{
	(void)fixture;
	jclass box = (*env)->FindClass(env, "env/Box");
	if (box == 0)
	{
		return -110;
	}
	jmethodID ctor = (*env)->GetMethodID(env, box, "<init>", "(I)V");
	if (ctor == 0)
	{
		return -111;
	}
	jobject object = new_object_v(env, box, ctor, (jint)7);
	if (object == 0)
	{
		return -112;
	}
	const JNINativeMethod reader = { "readValue", "()I", (void *)read_value };
	jmethodID method = (*env)->GetMethodID(env, box, reader.name, reader.signature);
	if (method == 0 || (*env)->RegisterNatives(env, box, &reader, 1) != JNI_OK)
	{
		return -114;
	}
	return (*env)->CallIntMethod(env, object, method);
}

// CallStaticObjectMethodV: the host shim receives a jstring and a jint from a
// va_list and returns a new string.
static jobject call_static_object_v(JNIEnv *env, jclass klass, jmethodID method, ...)
{
	va_list args;
	va_start(args, method);
	jobject result = (*env)->CallStaticObjectMethodV(env, klass, method, args);
	va_end(args);
	return result;
}

static jint call_host_v(JNIEnv *env, jclass fixture)
{
	jmethodID method = (*env)->GetStaticMethodID(
		env, fixture, "hostJoin", "(Ljava/lang/String;I)Ljava/lang/String;");
	if (method == 0)
	{
		return -120;
	}
	jstring argument = (*env)->NewStringUTF(env, "hi");
	if (argument == 0)
	{
		return -121;
	}
	jobject result = call_static_object_v(env, fixture, method, argument, (jint)7);
	if (result == 0)
	{
		return -122;
	}
	return (*env)->GetStringLength(env, (jstring)result);
}

// File scope so the array is initialized at load time; a local array would
// make the compiler emit a memcpy import.
static const JNINativeMethod kMethods[] = {
	{ "nativeMixed", MIXED_SIGNATURE, (void *)native_mixed },
	{ "nativeBits", "(F)F", (void *)native_bits },
	{ "callMixed", "()I", (void *)call_mixed },
	{ "nativeAdd", "(II)I", (void *)native_add },
	{ "nativeFault", "(J)I", (void *)native_fault },
	{ "callFault", "(IJ)I", (void *)call_fault },
	{ "nativeThrow", "()Ljava/lang/Object;", (void *)native_throw },
	{ "callThrow", "()I", (void *)call_throw },
	{ "nativeWork", "(I)I", (void *)native_work },
	{ "callWork", "(I)I", (void *)call_work },
	{ "rejectRegistrations", "()I", (void *)reject_registrations },
	{ "callHost", "()I", (void *)call_host },
	{ "callNative", "()I", (void *)call_native },
	{ "findMissing", "()I", (void *)find_missing },
	{ "findMissingMethod", "()I", (void *)find_missing_method },
	{ "checkFieldAccess", "()I", (void *)check_field_access },
	{ "findDeclared", "()I", (void *)find_declared },
	{ "makeString", "()Ljava/lang/String;", (void *)make_string },
	{ "stringLength", "()I", (void *)string_length },
	{ "objectArrayLength", "()I", (void *)object_array_length },
	{ "newObjectValue", "()I", (void *)new_object_value },
	{ "callHostV", "()I", (void *)call_host_v },
};

JNI_FIXTURE_EXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)reserved;
	JNIEnv *env = 0;
	if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
	{
		return -1;
	}
	jclass klass = (*env)->FindClass(env, "env/Fixture");
	if (klass == 0)
	{
		return -2;
	}
	jclass object = (*env)->FindClass(env, "java/lang/Object");
	if (!object || !(*env)->IsAssignableFrom(env, klass, object) ||
		(*env)->IsAssignableFrom(env, object, klass) ||
		!(*env)->IsSameObject(env, (*env)->GetSuperclass(env, klass), object))
	{
		return JNI_ERR;
	}
	jfieldID version_field = (*env)->GetStaticFieldID(env, klass, "onLoadVersion", "I");
	if (version_field == 0)
	{
		return -4;
	}
	const jint version = (*env)->GetStaticIntField(env, klass, version_field);
	const jint count = (jint)(sizeof(kMethods) / sizeof(kMethods[0]));
	if ((*env)->RegisterNatives(env, klass, kMethods, count) != JNI_OK)
	{
		return -3;
	}
	return version;
}
