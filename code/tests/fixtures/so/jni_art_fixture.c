// SPDX-License-Identifier: GPL-2.0-only

#include <jni.h>
#include <stdarg.h>
#include <stddef.h>

static volatile jint constructor_value;
static jint initial_result;

__attribute__((constructor)) static void initialize_fixture(void)
{
    constructor_value = 42;
}

static jint evaluate(JNIEnv *env, jclass probe, jint input)
{
    jmethodID method = (*env)->GetStaticMethodID(env, probe, "evaluate", "(I)I");
    if (method == NULL) {
        return -1;
    }
    const jvalue argument = {.i = input};
    return (*env)->CallStaticIntMethodA(env, probe, method, &argument);
}

static jint JNICALL exercise(JNIEnv *env, jclass probe, jint input)
{
    return initial_result == 37 ? evaluate(env, probe, input) : -1;
}

static int check_text_value(JNIEnv *env, jstring result, jsize utf16_length,
                            const char *expected, jsize byte_length)
{
    if ((*env)->ExceptionCheck(env)) {
        return 0;
    }
    if (expected == NULL) {
        return result == NULL;
    }
    if (result == NULL) {
        return 0;
    }

    int matches = (*env)->GetStringLength(env, result) == utf16_length &&
                  (*env)->GetStringUTFLength(env, result) == byte_length;
    if (matches) {
        const char *bytes = (*env)->GetStringUTFChars(env, result, NULL);
        if (bytes == NULL) {
            matches = 0;
        } else {
            for (jsize i = 0; i < byte_length; ++i) {
                if (bytes[i] != expected[i]) {
                    matches = 0;
                    break;
                }
            }
            (*env)->ReleaseStringUTFChars(env, result, bytes);
        }
    }
    (*env)->DeleteLocalRef(env, result);
    return matches;
}

static int check_text(JNIEnv *env, jclass probe, jmethodID method, jint sample,
                      jsize utf16_length, const char *expected, jsize byte_length)
{
    const jvalue argument = {.i = sample};
    jstring result = (jstring)(*env)->CallStaticObjectMethodA(env, probe, method, &argument);
    return check_text_value(env, result, utf16_length, expected, byte_length);
}

static int check_fields_and_string_argument(JNIEnv *env, jclass probe)
{
    jfieldID zero = (*env)->GetStaticFieldID(env, probe, "NEGATIVE_ZERO", "F");
    jmethodID typed = (*env)->GetStaticMethodID(env, probe, "typedResult", "(FILjava/lang/Object;D)D");
    if (!zero || !typed) return 0;
    jfloat f = (*env)->GetStaticFloatField(env, probe, zero);
    union { jdouble value; unsigned long long bits; } payload = {.bits = 0x7ff8000000005678ULL};
    jdouble result_bits = (*env)->CallStaticDoubleMethod(env, probe, typed, f, -13, probe, payload.value);
    payload.value = result_bits;
    if ((*env)->ExceptionCheck(env) || payload.bits != 0x7ff8000000005678ULL) return 0;

    jfieldID number = (*env)->GetStaticFieldID(env, probe, "FIELD_NUMBER", "I");
    jfieldID text = (*env)->GetStaticFieldID(env, probe, "FIELD_TEXT", "Ljava/lang/String;");
    jmethodID score = (*env)->GetStaticMethodID(env, probe, "textScore", "(Ljava/lang/String;)I");
    if (number == NULL || text == NULL || score == NULL) {
        return 0;
    }
    if ((*env)->GetStaticIntField(env, probe, number) != -19) {
        return 0;
    }
    static const char expected[] = "F\xc0\x80\xed\xa0\xbd\xed\xb8\x80";
    jstring field_value = (jstring)(*env)->GetStaticObjectField(env, probe, text);
    if (!check_text_value(env, field_value, 4, expected, sizeof(expected) - 1)) {
        return 0;
    }
    jstring argument = (*env)->NewStringUTF(env, "X\xc0\x80Y");
    if (argument == NULL) {
        return 0;
    }
    const jvalue value = {.l = argument};
    const jint result = (*env)->CallStaticIntMethodA(env, probe, score, &value);
    (*env)->DeleteLocalRef(env, argument);
    return result == 63 && !(*env)->ExceptionCheck(env);
}

static int check_java_exception(JNIEnv *env, jclass expected_type, jmethodID get_message,
                                const char *expected, jsize length)
{
    if (!(*env)->ExceptionCheck(env)) {
        return 0;
    }
    jthrowable thrown = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    if (thrown == NULL || (*env)->ExceptionCheck(env) || !(*env)->IsInstanceOf(env, thrown, expected_type)) {
        return 0;
    }
    // The reference must remain a usable ART receiver after clearing the exception.
    jstring message = (jstring)(*env)->CallObjectMethodA(env, thrown, get_message, NULL);
    (*env)->DeleteLocalRef(env, thrown);
    return check_text_value(env, message, length, expected, length);
}

static int check_lookup_exceptions(JNIEnv *env)
{
    jclass type = (*env)->FindClass(env, "java/lang/ClassNotFoundException");
    if (!type) return 0;
    jmethodID message = (*env)->GetMethodID(env, type, "getMessage", "()Ljava/lang/String;");
    if (!message) return 0;
    static const char name[] = "org.duckdroid.AbsentForProbe";
    const char *lookups[] = { "org/duckdroid/AbsentForProbe", "[Lorg/duckdroid/AbsentForProbe;" };
    for (unsigned i = 0; i < sizeof(lookups) / sizeof(lookups[0]); ++i) {
        if ((*env)->FindClass(env, lookups[i]) || !(*env)->ExceptionCheck(env) ||
            !check_java_exception(env, type, message, name, sizeof(name) - 1)) return 0;
    }
    return !(*env)->ExceptionCheck(env);
}

static void call_static_void_v(JNIEnv *env, jclass type, jmethodID method, ...)
{
    va_list arguments;
    va_start(arguments, method);
    (*env)->CallStaticVoidMethodV(env, type, method, arguments);
    va_end(arguments);
}

// The receiver was constructed with instanceNumber 17. The private getter
// observes the side effect of the void call without exposing the backing field.
static int check_hidden_calls(JNIEnv *env, jclass probe, jobject receiver, jclass exception, jmethodID message)
{
    const char *signature = "(ILjava/lang/String;)V";
    jmethodID record = (*env)->GetStaticMethodID(env, probe, "recordHidden", signature);
    jmethodID value = (*env)->GetMethodID(env, probe, "hiddenValue", "(I)I");
    jmethodID count = (*env)->GetMethodID(env, probe, "countBytes", "([B)I");
    if (!record || !value || !count ||
        record != (*env)->GetStaticMethodID(env, probe, "recordHidden", signature) ||
        count != (*env)->GetMethodID(env, probe, "countBytes", "([B)I")) return 0;

    jstring label = (*env)->NewStringUTF(env, "sample");
    jbyteArray bytes = (*env)->NewByteArray(env, 3);
    if (!label || !bytes || (*env)->CallIntMethod(env, receiver, count, bytes) != 3 ||
        (*env)->CallIntMethod(env, receiver, value, 2) != 19 || (*env)->ExceptionCheck(env)) return 0;
    call_static_void_v(env, probe, record, 4, label);
    if ((*env)->ExceptionCheck(env) || (*env)->CallIntMethod(env, receiver, value, 2) != 23) return 0;

    call_static_void_v(env, probe, record, 8, (jstring)NULL);
    static const char error[] = "unexpected label";
    if (!check_java_exception(env, exception, message, error, sizeof(error) - 1)) return 0;
    call_static_void_v(env, probe, record, 5, label);
    return !(*env)->ExceptionCheck(env) && (*env)->CallIntMethod(env, receiver, value, 2) == 28 &&
           !(*env)->ExceptionCheck(env);
}

static jobject construct_v(JNIEnv *env, jclass type, jmethodID constructor, ...)
{
    va_list arguments;
    va_start(arguments, constructor);
    jobject result = (*env)->NewObjectV(env, type, constructor, arguments);
    va_end(arguments);
    return result;
}

static int check_dispatch(JNIEnv *env, jclass probe, jobject receiver)
{
    jclass base = (*env)->FindClass(env, "java/lang/Object");
    jmethodID as_text = base ? (*env)->GetMethodID(env, base, "toString", "()Ljava/lang/String;") : NULL;
    if (!as_text) return 0;
    jstring result = (jstring)(*env)->CallObjectMethod(env, receiver, as_text);
    static const char expected[] = "Probe(17)";
    if (!check_text_value(env, result, sizeof(expected) - 1, expected, sizeof(expected) - 1)) return 0;

    jclass class_type = (*env)->FindClass(env, "java/lang/Class");
    jclass method_type = (*env)->FindClass(env, "java/lang/reflect/Method");
    if (!class_type || !method_type) return 0;
    jmethodID lookup = (*env)->GetMethodID(env, class_type, "getDeclaredMethod",
        "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;");
    jmethodID invoke = (*env)->GetMethodID(env, method_type, "invoke",
        "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;");
    if (!lookup || !invoke) return 0;
    jstring name = (*env)->NewStringUTF(env, "fail");
    jobject method = (*env)->CallObjectMethod(env, probe, lookup, name, NULL);
    if (!method || (*env)->CallObjectMethod(env, method, invoke, receiver, NULL) ||
        !(*env)->ExceptionCheck(env)) return 0;
    jthrowable thrown = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    jclass wrapper = (*env)->FindClass(env, "java/lang/reflect/InvocationTargetException");
    if (!wrapper || !thrown || !(*env)->IsInstanceOf(env, thrown, wrapper)) return 0;
    jmethodID cause = (*env)->GetMethodID(env, wrapper, "getCause", "()Ljava/lang/Throwable;");
    jobject target = cause ? (*env)->CallObjectMethod(env, thrown, cause) : NULL;
    jclass type = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    if (!target || !type || !(*env)->IsInstanceOf(env, target, type)) return 0;
    jmethodID message = (*env)->GetMethodID(env, type, "getMessage", "()Ljava/lang/String;");
    if (!message) return 0;
    result = (jstring)(*env)->CallObjectMethod(env, target, message);
    static const char failure[] = "reflected failure";
    return check_text_value(env, result, sizeof(failure) - 1, failure, sizeof(failure) - 1);
}

static int check_construction(JNIEnv *env, jclass probe, jobject shared, jmethodID match, jfieldID number)
{
    jmethodID ctor = (*env)->GetMethodID(env, probe, "<init>", "(ILorg/duckdroid/art/Probe;)V");
    jfieldID related = (*env)->GetFieldID(env, probe, "related", "Lorg/duckdroid/art/Probe;");
    if (ctor == NULL || related == NULL) {
        return 0;
    }
    const jvalue args[] = {{.i = 17}, {.l = shared}};
    jobject original = (*env)->NewObjectA(env, probe, ctor, args);
    if (original == NULL || (*env)->ExceptionCheck(env)) {
        return 0;
    }
    jobject global = (*env)->NewGlobalRef(env, original);
    (*env)->DeleteLocalRef(env, original);
    if (global == NULL) {
        return 0;
    }
    jobject first = (*env)->NewLocalRef(env, global);
    const int preserved = first != NULL && (*env)->GetObjectRefType(env, global) == JNIGlobalRefType &&
                          (*env)->GetObjectRefType(env, first) == JNILocalRefType &&
                          (*env)->IsSameObject(env, first, global);
    (*env)->DeleteGlobalRef(env, global);
    if (!preserved) {
        return 0;
    }

    // Identical constructor arguments produce distinct receivers and one shared field value.
    jobject second = construct_v(env, probe, ctor, 17, shared);
    if (second == NULL || (*env)->ExceptionCheck(env) ||
        (*env)->IsSameObject(env, first, second) || (*env)->IsSameObject(env, first, shared) ||
        (*env)->IsSameObject(env, second, shared) || (*env)->GetIntField(env, first, number) != 17 ||
        (*env)->GetIntField(env, second, number) != 17 ||
        !(*env)->IsSameObject(env, (*env)->GetObjectField(env, first, related), shared) ||
        !(*env)->IsSameObject(env, (*env)->GetObjectField(env, second, related), shared)) {
        return 0;
    }
    const jvalue self = {.l = first};
    jobject result = (*env)->CallObjectMethodA(env, first, match, &self);
    if (!(*env)->IsSameObject(env, result, first) ||
        (*env)->CallObjectMethodA(env, second, match, &self) != NULL || (*env)->ExceptionCheck(env)) {
        return 0;
    }

    jclass exception = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    if (exception == NULL) {
        return 0;
    }
    jmethodID message = (*env)->GetMethodID(env, exception, "getMessage", "()Ljava/lang/String;");
    static const char ctor_error[] = "number must be nonnegative";
    static const char method_error[] = "input must be nonnegative";
    if (message == NULL || (*env)->NewObject(env, probe, ctor, -1, shared) != NULL ||
        !check_java_exception(env, exception, message, ctor_error, sizeof(ctor_error) - 1)) {
        return 0;
    }
    if (!check_hidden_calls(env, probe, first, exception, message)) return 0;
    static const char native_error[] = "native exception";
    if ((*env)->ThrowNew(env, exception, native_error) != JNI_OK ||
        !check_java_exception(env, exception, message, native_error, sizeof(native_error) - 1)) {
        return 0;
    }
    (void)evaluate(env, probe, -1);
    return check_java_exception(env, exception, message, method_error, sizeof(method_error) - 1) &&
           check_dispatch(env, probe, first) &&
           evaluate(env, probe, 21) == 70 && !(*env)->ExceptionCheck(env) &&
           (*env)->IsSameObject(env, (*env)->GetObjectField(env, first, related), shared);
}

static int check_reference_identity(JNIEnv *env, jclass probe)
{
    jmethodID shared = (*env)->GetStaticMethodID(env, probe, "shared", "()Lorg/duckdroid/art/Probe;");
    jmethodID match = (*env)->GetMethodID(env, probe, "match", "(Ljava/lang/Object;)Lorg/duckdroid/art/Probe;");
    jfieldID number = (*env)->GetFieldID(env, probe, "instanceNumber", "I");
    jfieldID text = (*env)->GetFieldID(env, probe, "instanceText", "Ljava/lang/String;");
    if (shared == NULL || match == NULL || number == NULL || text == NULL) {
        return 0;
    }
    jobject first = (*env)->CallStaticObjectMethodA(env, probe, shared, NULL);
    jobject second = (*env)->CallStaticObjectMethodA(env, probe, shared, NULL);
    if (first == NULL || second == NULL || !(*env)->IsSameObject(env, first, second)) {
        return 0;
    }
    jclass type = (*env)->GetObjectClass(env, first);
    const jvalue argument = {.l = second};
    jobject returned = (*env)->CallObjectMethodA(env, first, match, &argument);
    jstring field_text = (jstring)(*env)->GetObjectField(env, first, text);
    static const char expected[] = "instance";
    const int matches = (*env)->IsSameObject(env, type, probe) &&
                        (*env)->IsSameObject(env, returned, first) &&
                        (*env)->GetIntField(env, first, number) == -23 &&
                        check_text_value(env, field_text, sizeof(expected) - 1, expected, sizeof(expected) - 1);
    (*env)->DeleteLocalRef(env, returned);
    (*env)->DeleteLocalRef(env, type);
    (*env)->DeleteLocalRef(env, second);
    if (!matches || (*env)->PushLocalFrame(env, 48) != JNI_OK) {
        return 0;
    }
    const int constructed = check_construction(env, probe, first, match, number);
    (*env)->PopLocalFrame(env, NULL);
    (*env)->DeleteLocalRef(env, first);
    return constructed && !(*env)->ExceptionCheck(env);
}

static int check_byte_arrays(JNIEnv *env, jclass probe)
{
    jmethodID edit = (*env)->GetStaticMethodID(env, probe, "editBytes", "([B[B)[B");
    jmethodID copy = (*env)->GetStaticMethodID(env, probe, "copyBytes", "([B)[B");
    jmethodID fail = (*env)->GetStaticMethodID(env, probe, "failBytes", "([B)V");
    if (!edit || !copy || !fail) return 0;

    jvalue args[2] = {{.l = NULL}, {.l = NULL}};
    if ((*env)->CallStaticObjectMethodA(env, probe, edit, args) || (*env)->ExceptionCheck(env)) return 0;
    jbyteArray empty = (*env)->NewByteArray(env, 0);
    if (!empty) return 0;
    args[0].l = args[1].l = empty;
    jobject result = (*env)->CallStaticObjectMethodA(env, probe, edit, args);
    if (!result || !(*env)->IsSameObject(env, result, empty) || (*env)->GetArrayLength(env, result) != 0) return 0;

    // The final 17 bytes fall in a separate chunk after the first 8 KiB.
    const jsize boundary = 8192;
    const jsize size = boundary + 17;
    jbyteArray bytes = (*env)->NewByteArray(env, size);
    jbyte *data = bytes ? (*env)->GetByteArrayElements(env, bytes, NULL) : NULL;
    if (!data) return 0;
    for (jsize i = 0; i < size; ++i) data[i] = (jbyte)(29 * i + (i >> 8));
    (*env)->ReleaseByteArrayElements(env, bytes, data, 0);

    args[0].l = bytes;
    args[1].l = (*env)->NewLocalRef(env, bytes);
    if (!args[1].l) return 0;
    result = (*env)->CallStaticObjectMethodA(env, probe, edit, args);
    if (!result || !(*env)->IsSameObject(env, result, bytes)) return 0;
    data = (*env)->GetByteArrayElements(env, bytes, NULL);
    if (!data) return 0;
    int matches = 1;
    for (jsize i = 0; i < size; ++i) {
        if (data[i] != (jbyte)((29 * i + (i >> 8)) ^ 0xa5)) matches = 0;
    }
    (*env)->ReleaseByteArrayElements(env, bytes, data, JNI_ABORT);
    if (!matches) return 0;

    jbyteArray clone = (jbyteArray)(*env)->CallStaticObjectMethod(env, probe, copy, bytes);
    if (!clone || (*env)->IsSameObject(env, bytes, clone) || (*env)->GetArrayLength(env, clone) != size) return 0;
    jbyte from_source = 0, from_copy = 0;
    (*env)->GetByteArrayRegion(env, bytes, size - 1, 1, &from_source);
    (*env)->GetByteArrayRegion(env, clone, size - 1, 1, &from_copy);
    if (from_copy != (jbyte)(from_source ^ 1)) return 0;

    jclass exception = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    jmethodID message = exception ? (*env)->GetMethodID(env, exception, "getMessage", "()Ljava/lang/String;") : NULL;
    if (!message) return 0;
    const jbyte marker = 37;
    (*env)->SetByteArrayRegion(env, clone, boundary, 1, &marker);
    (*env)->CallStaticVoidMethod(env, probe, fail, clone);
    static const char failure[] = "array edited";
    if (!check_java_exception(env, exception, message, failure, sizeof(failure) - 1)) return 0;
    (*env)->GetByteArrayRegion(env, clone, boundary, 1, &from_copy);
    (*env)->GetByteArrayRegion(env, bytes, boundary, 1, &from_source);
    const jbyte unchanged = (jbyte)((29 * boundary + (boundary >> 8)) ^ 0xa5);
    return from_copy == -23 && from_source == unchanged && !(*env)->ExceptionCheck(env);
}

static jclass primitive_type(JNIEnv *env, const char *wrapper)
{
    jclass owner = (*env)->FindClass(env, wrapper);
    jfieldID field = owner ? (*env)->GetStaticFieldID(env, owner, "TYPE", "Ljava/lang/Class;") : NULL;
    return field ? (jclass)(*env)->GetStaticObjectField(env, owner, field) : NULL;
}

static int same_element(JNIEnv *env, jobjectArray array, jsize index, jobject expected)
{
    jobject actual = (*env)->GetObjectArrayElement(env, array, index);
    int same = !(*env)->ExceptionCheck(env) && (*env)->IsSameObject(env, actual, expected);
    (*env)->DeleteLocalRef(env, actual);
    return same;
}

// Query real members before JNI has imported any of their method or field IDs.
static int check_declared_members(JNIEnv *env, jclass probe)
{
    jclass cls = (*env)->FindClass(env, "java/lang/Class");
    jclass method = (*env)->FindClass(env, "java/lang/reflect/Method");
    jclass field = (*env)->FindClass(env, "java/lang/reflect/Field");
    jclass list = (*env)->FindClass(env, "java/util/ArrayList");
    jclass contract = (*env)->FindClass(env, "java/util/List");
    if (!cls || !method || !field || !list || !contract) return 0;
    jmethodID interfaces = (*env)->GetMethodID(env, cls, "getInterfaces", "()[Ljava/lang/Class;");
    jmethodID lookup = (*env)->GetMethodID(env, cls, "getDeclaredMethod",
        "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;");
    if (!interfaces || !lookup) return 0;
    jobjectArray direct = (jobjectArray)(*env)->CallObjectMethod(env, list, interfaces);
    if (!direct || (*env)->ExceptionCheck(env)) return 0;
    int matches = 0;
    for (jsize i = 0; i < (*env)->GetArrayLength(env, direct); ++i) {
        if (same_element(env, direct, i, contract)) ++matches;
    }
    if (matches != 1) return 0;

    jstring name = (*env)->NewStringUTF(env, "maxHeapBytes");
    jobject member = (*env)->CallObjectMethod(env, probe, lookup, name, NULL);
    if (!member || (*env)->ExceptionCheck(env)) return 0;
    jmethodID owner = (*env)->GetMethodID(env, method, "getDeclaringClass", "()Ljava/lang/Class;");
    jmethodID invoke = (*env)->GetMethodID(env, method, "invoke",
        "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;");
    if (!owner || !invoke || !(*env)->IsSameObject(env, probe, (*env)->CallObjectMethod(env, member, owner))) return 0;
    jobject value = (*env)->CallObjectMethod(env, member, invoke, NULL, NULL);
    jclass boxed = (*env)->FindClass(env, "java/lang/Long");
    jmethodID unbox = boxed ? (*env)->GetMethodID(env, boxed, "longValue", "()J") : NULL;
    if (!value || !unbox || !(*env)->IsInstanceOf(env, value, boxed) ||
        (*env)->CallLongMethod(env, value, unbox) <= 0 || (*env)->ExceptionCheck(env)) return 0;

    // Compare the exact declaring class and return type on an interface method.
    jclass primitive = primitive_type(env, "java/lang/Integer");
    jobjectArray params = (*env)->NewObjectArray(env, 1, cls, primitive);
    jstring get = (*env)->NewStringUTF(env, "get");
    jobject element = (*env)->CallObjectMethod(env, contract, lookup, get, params);
    jmethodID result = (*env)->GetMethodID(env, method, "getReturnType", "()Ljava/lang/Class;");
    if (!element || !result || !(*env)->IsSameObject(env, contract, (*env)->CallObjectMethod(env, element, owner)) ||
        !(*env)->IsSameObject(env, (*env)->FindClass(env, "java/lang/Object"),
            (*env)->CallObjectMethod(env, element, result)) || (*env)->ExceptionCheck(env)) return 0;
    jclass missing = (*env)->FindClass(env, "java/lang/NoSuchMethodException");
    if (!missing || (*env)->CallObjectMethod(env, contract, lookup, get, NULL) || !(*env)->ExceptionCheck(env)) return 0;
    jthrowable thrown = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    if (!thrown || !(*env)->IsInstanceOf(env, thrown, missing)) return 0;

    jmethodID read = (*env)->GetMethodID(env, cls, "getDeclaredField", "(Ljava/lang/String;)Ljava/lang/reflect/Field;");
    jmethodID number = (*env)->GetMethodID(env, field, "getInt", "(Ljava/lang/Object;)I");
    if (!read || !number) return 0;
    jstring key = (*env)->NewStringUTF(env, "FIELD_NUMBER");
    jobject constant = (*env)->CallObjectMethod(env, probe, read, key);
    if (!constant || (*env)->CallIntMethod(env, constant, number, NULL) != -19 || (*env)->ExceptionCheck(env)) return 0;

    jclass runnable = (*env)->FindClass(env, "java/lang/Runnable");
    jmethodID methods = (*env)->GetMethodID(env, cls, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
    jmethodID get_name = (*env)->GetMethodID(env, method, "getName", "()Ljava/lang/String;");
    if (!runnable || !methods || !get_name) return 0;
    jobjectArray entries = (jobjectArray)(*env)->CallObjectMethod(env, runnable, methods);
    if (!entries || (*env)->GetArrayLength(env, entries) != 1) return 0;
    jobject entry = (*env)->GetObjectArrayElement(env, entries, 0);
    if (!entry || !(*env)->IsSameObject(env, runnable, (*env)->CallObjectMethod(env, entry, owner))) return 0;
    jstring actual = (jstring)(*env)->CallObjectMethod(env, entry, get_name);
    return check_text_value(env, actual, 3, "run", 3) && !(*env)->ExceptionCheck(env);
}

static int check_mirrors(JNIEnv *env, jclass probe)
{
    jfieldID field = (*env)->GetStaticFieldID(env, probe, "PROBE_TYPE", "Ljava/lang/Class;");
    if (!field || !(*env)->IsSameObject(env, (*env)->GetStaticObjectField(env, probe, field), probe)) return 0;
    jmethodID types = (*env)->GetStaticMethodID(env, probe, "types",
        "(Ljava/lang/Class;[Ljava/lang/Class;)[Ljava/lang/Class;");
    jclass type = (*env)->FindClass(env, "java/lang/Class");
    jclass integer = primitive_type(env, "java/lang/Integer");
    jclass nothing = primitive_type(env, "java/lang/Void");
    jclass text = (*env)->FindClass(env, "java/lang/String");
    jclass matrix = (*env)->FindClass(env, "[[I");
    if (!types || !type || !integer || !nothing || !text || !matrix) return 0;
    jmethodID component = (*env)->GetMethodID(env, type, "getComponentType", "()Ljava/lang/Class;");
    if (!component) return 0;
    jobject row = (*env)->CallObjectMethod(env, matrix, component);
    if (!row || !(*env)->IsSameObject(env, row, (*env)->FindClass(env, "[I")) ||
        !(*env)->IsSameObject(env, (*env)->CallObjectMethod(env, row, component), integer) ||
        (*env)->CallObjectMethod(env, integer, component) || (*env)->ExceptionCheck(env)) return 0;

    // The host has no interface list for the local String class. Let ART
    // decide assignability for both JNI and the returned interface array.
    jclass sequence = (*env)->FindClass(env, "java/lang/CharSequence");
    if (!sequence || !(*env)->IsAssignableFrom(env, text, sequence) ||
        (*env)->IsAssignableFrom(env, probe, sequence)) return 0;
    jmethodID names = (*env)->GetStaticMethodID(env, probe, "names", "([Ljava/lang/CharSequence;)[Ljava/lang/CharSequence;");
    jobjectArray input = (*env)->NewObjectArray(env, 1, sequence, (*env)->NewStringUTF(env, "abc"));
    if (!names || !input) return 0;
    jobjectArray output = (jobjectArray)(*env)->CallStaticObjectMethod(env, probe, names, input);
    if (!output || !check_text_value(env, (jstring)(*env)->GetObjectArrayElement(env, input, 0), 3, "xyz", 3) ||
        !check_text_value(env, (jstring)(*env)->GetObjectArrayElement(env, output, 0), 3, "abc", 3) ||
        !(*env)->IsSameObject(env, (*env)->GetObjectClass(env, output),
                              (*env)->FindClass(env, "[Ljava/lang/String;"))) return 0;
    jobjectArray mirrors = (*env)->NewObjectArray(env, 4, type, NULL);
    if (!mirrors) return 0;
    (*env)->SetObjectArrayElement(env, mirrors, 0, integer);
    (*env)->SetObjectArrayElement(env, mirrors, 1, text);
    (*env)->SetObjectArrayElement(env, mirrors, 2, matrix);
    jobject result = (*env)->CallStaticObjectMethod(env, probe, types, probe, mirrors);
    if (!result || !(*env)->IsSameObject(env, result, mirrors)) return 0;
    jclass probes = (*env)->FindClass(env, "[[Lorg/duckdroid/art/Probe;");
    return probes && same_element(env, mirrors, 0, nothing) && same_element(env, mirrors, 1, probe) &&
           same_element(env, mirrors, 2, matrix) && same_element(env, mirrors, 3, probes);
}

static int check_reference_arrays(JNIEnv *env, jclass probe)
{
    jmethodID edit = (*env)->GetStaticMethodID(env, probe, "editGraph",
        "([Ljava/lang/Object;[[I)[Ljava/lang/Object;");
    jmethodID fail = (*env)->GetStaticMethodID(env, probe, "failReferences", "([Lorg/duckdroid/art/Probe;)V");
    jmethodID shared = (*env)->GetStaticMethodID(env, probe, "shared", "()Lorg/duckdroid/art/Probe;");
    jclass object = (*env)->FindClass(env, "java/lang/Object");
    jclass row_type = (*env)->FindClass(env, "[I");
    if (!edit || !fail || !shared || !object || !row_type) return 0;
    jobject original = (*env)->CallStaticObjectMethod(env, probe, shared);
    jobjectArray roots = (*env)->NewObjectArray(env, 4, object, NULL);
    jintArray row = (*env)->NewIntArray(env, 1);
    jstring text = (*env)->NewStringUTF(env, "guest");
    if (!original || !roots || !row || !text) return 0;
    const jint marker = 17;
    (*env)->SetIntArrayRegion(env, row, 0, 1, &marker);
    jobjectArray grid = (*env)->NewObjectArray(env, 2, row_type, row);
    if (!grid) return 0;
    (*env)->SetObjectArrayElement(env, roots, 0, roots);
    (*env)->SetObjectArrayElement(env, roots, 1, grid);
    (*env)->SetObjectArrayElement(env, roots, 2, text);
    jobjectArray result = (jobjectArray)(*env)->CallStaticObjectMethod(env, probe, edit, roots, grid);
    if (!result || (*env)->GetArrayLength(env, result) != 4 || !same_element(env, result, 0, result) ||
        !same_element(env, result, 1, roots) || !same_element(env, roots, 0, roots) ||
        !same_element(env, roots, 1, grid) || !same_element(env, roots, 2, NULL) ||
        !check_text_value(env, (jstring)(*env)->GetObjectArrayElement(env, roots, 3), 4, "java", 4)) return 0;

    jintArray replacement = (jintArray)(*env)->GetObjectArrayElement(env, grid, 1);
    if (!replacement || !same_element(env, grid, 0, row) || !same_element(env, result, 3, replacement) ||
        (*env)->IsSameObject(env, replacement, row)) return 0;
    jint first = 0, second = 0;
    (*env)->GetIntArrayRegion(env, row, 0, 1, &first);
    (*env)->GetIntArrayRegion(env, replacement, 0, 1, &second);
    if (first != 19 || second != 23 || (*env)->ExceptionCheck(env)) return 0;

    jobjectArray values = (jobjectArray)(*env)->GetObjectArrayElement(env, result, 2);
    jclass array_type = (*env)->FindClass(env, "[Lorg/duckdroid/art/Probe;");
    if (!values || !array_type || !(*env)->IsInstanceOf(env, values, array_type) ||
        !same_element(env, values, 0, original) || !same_element(env, values, 1, NULL)) return 0;
    (*env)->SetObjectArrayElement(env, values, 1, original);
    jclass exception = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    jmethodID message = exception ? (*env)->GetMethodID(env, exception, "getMessage", "()Ljava/lang/String;") : NULL;
    if (!message) return 0;
    (*env)->CallStaticVoidMethod(env, probe, fail, values);
    static const char failure[] = "references edited";
    return check_java_exception(env, exception, message, failure, sizeof(failure) - 1) &&
           same_element(env, values, 0, NULL) && same_element(env, values, 1, original);
}

static int check_other_arrays(JNIEnv *env, jclass probe)
{
    jmethodID edit = (*env)->GetStaticMethodID(env, probe, "editPrimitives", "([Z[C[S[F[D)V");
    jbooleanArray booleans = (*env)->NewBooleanArray(env, 1);
    jcharArray chars = (*env)->NewCharArray(env, 1);
    jshortArray shorts = (*env)->NewShortArray(env, 1);
    jfloatArray floats = (*env)->NewFloatArray(env, 1);
    jdoubleArray doubles = (*env)->NewDoubleArray(env, 1);
    if (!edit || !booleans || !chars || !shorts || !floats || !doubles) return 0;
    jboolean z = JNI_TRUE;
    jchar c = 0xff21;
    jshort s = -257;
    union { jfloat value; unsigned bits; } f = {.bits = 0x80000000U};
    union { jdouble value; unsigned long long bits; } d = {.bits = 0x7ff8000000001234ULL};
    (*env)->SetBooleanArrayRegion(env, booleans, 0, 1, &z);
    (*env)->SetCharArrayRegion(env, chars, 0, 1, &c);
    (*env)->SetShortArrayRegion(env, shorts, 0, 1, &s);
    (*env)->SetFloatArrayRegion(env, floats, 0, 1, &f.value);
    (*env)->SetDoubleArrayRegion(env, doubles, 0, 1, &d.value);
    const jvalue arguments[] = {{.l=booleans}, {.l=chars}, {.l=shorts}, {.l=floats}, {.l=doubles}};
    (*env)->CallStaticVoidMethodA(env, probe, edit, arguments);
    if ((*env)->ExceptionCheck(env)) return 0;
    (*env)->GetBooleanArrayRegion(env, booleans, 0, 1, &z);
    (*env)->GetCharArrayRegion(env, chars, 0, 1, &c);
    (*env)->GetShortArrayRegion(env, shorts, 0, 1, &s);
    (*env)->GetFloatArrayRegion(env, floats, 0, 1, &f.value);
    (*env)->GetDoubleArrayRegion(env, doubles, 0, 1, &d.value);
    return z == JNI_FALSE && c == 0x1234 && s == -32768 && f.bits == 0x7fc01234U &&
           d.bits == 0x8000000000000000ULL && !(*env)->ExceptionCheck(env);
}

static int check_retained_array(JNIEnv *env, jclass probe)
{
    jmethodID keep = (*env)->GetStaticMethodID(env, probe, "keepBytes", "()[B");
    jmethodID read = (*env)->GetStaticMethodID(env, probe, "retainedValue", "()I");
    if (!keep || !read) return 0;
    jbyteArray bytes = (jbyteArray)(*env)->CallStaticObjectMethod(env, probe, keep);
    if (!bytes) return 0;
    const jbyte marker = 73;
    (*env)->SetByteArrayRegion(env, bytes, 0, 1, &marker);
    (*env)->DeleteLocalRef(env, bytes);
    return (*env)->CallStaticIntMethod(env, probe, read) == marker && !(*env)->ExceptionCheck(env);
}

// The same method ID must work for a JNI-created File and a Java factory result.
// Java checks the alias written through JNI independently of the guest lookup.
static int check_runtime_receivers(JNIEnv *env, jclass probe)
{
    jclass file = (*env)->FindClass(env, "java/io/File");
    jclass map = (*env)->FindClass(env, "java/util/HashMap");
    if (!file || !map) return 0;
    jmethodID ctor = (*env)->GetMethodID(env, file, "<init>", "(Ljava/lang/String;)V");
    jmethodID path = (*env)->GetMethodID(env, file, "getAbsolutePath", "()Ljava/lang/String;");
    jmethodID create = (*env)->GetStaticMethodID(env, probe, "runtimeFile", "(Ljava/lang/String;)Ljava/io/File;");
    jmethodID values = (*env)->GetStaticMethodID(env, probe, "runtimeMap", "(Ljava/io/File;)Ljava/util/HashMap;");
    jmethodID verify = (*env)->GetStaticMethodID(env, probe, "containsAlias", "(Ljava/util/HashMap;)Z");
    jmethodID get = (*env)->GetMethodID(env, map, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
    jmethodID put = (*env)->GetMethodID(env, map, "put",
        "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    if (!ctor || !path || !create || !values || !verify || !get || !put) return 0;

    static const char jni_path[] = "/local";
    static const char java_path[] = "/data/local/tmp/entry";
    jstring arg = (*env)->NewStringUTF(env, jni_path);
    jobject created = (*env)->NewObject(env, file, ctor, arg);
    jstring leaf = (*env)->NewStringUTF(env, "entry");
    jobject remote = (*env)->CallStaticObjectMethod(env, probe, create, leaf);
    if (!created || !remote || (*env)->ExceptionCheck(env)) return 0;
    for (int i = 0; i < 2; ++i) {
        jstring first = (jstring)(*env)->CallObjectMethod(env, created, path);
        if (!check_text_value(env, first, sizeof(jni_path) - 1, jni_path, sizeof(jni_path) - 1)) return 0;
        jstring second = (jstring)(*env)->CallObjectMethod(env, remote, path);
        if (!check_text_value(env, second, sizeof(java_path) - 1, java_path, sizeof(java_path) - 1)) return 0;
    }
    jobject data = (*env)->CallStaticObjectMethod(env, probe, values, created);
    if (!data || (*env)->ExceptionCheck(env)) return 0;
    jstring key = (*env)->NewStringUTF(env, "file");
    jstring alias = (*env)->NewStringUTF(env, "alias");
    jobject value = (*env)->CallObjectMethod(env, data, get, key);
    if (!value || !(*env)->IsSameObject(env, value, created)) return 0;
    if ((*env)->CallObjectMethod(env, data, put, alias, value) || (*env)->ExceptionCheck(env)) return 0;
    if (!(*env)->CallStaticBooleanMethod(env, probe, verify, data) || (*env)->ExceptionCheck(env)) return 0;

    jmethodID capacity = (*env)->GetMethodID(env, map, "<init>", "(I)V");
    jclass invalid = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    if (!capacity || !invalid || construct_v(env, map, capacity, -1) || !(*env)->ExceptionCheck(env)) return 0;
    jthrowable thrown = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    if (!thrown || !(*env)->IsInstanceOf(env, thrown, invalid)) return 0;

    // After clearing the exception, Java must see the state written into a JNI-created map.
    jobject copy = construct_v(env, map, capacity, 2);
    if (!copy || (*env)->CallObjectMethod(env, copy, put, key, created) || (*env)->ExceptionCheck(env)) return 0;
    if ((*env)->CallObjectMethod(env, copy, put, alias, value) || (*env)->ExceptionCheck(env)) return 0;
    return (*env)->CallStaticBooleanMethod(env, probe, verify, copy) && !(*env)->ExceptionCheck(env);
}

static int check_collection_hierarchy(JNIEnv *env)
{
    static const struct {
        const char *child, *parent, *contract, *name;
        jsize length;
    } types[] = {
        {"java/util/HashMap", "java/util/AbstractMap", "java/util/Map",
            "java.util.AbstractMap", sizeof("java.util.AbstractMap") - 1},
        {"java/util/ArrayList", "java/util/AbstractList", "java/util/List",
            "java.util.AbstractList", sizeof("java.util.AbstractList") - 1},
        {"java/util/HashSet", "java/util/AbstractSet", "java/util/Set",
            "java.util.AbstractSet", sizeof("java.util.AbstractSet") - 1},
    };
    jclass type = (*env)->FindClass(env, "java/lang/Class");
    jmethodID name = type ? (*env)->GetMethodID(env, type, "getName", "()Ljava/lang/String;") : NULL;
    if (!name) return 0;
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
        jclass child = (*env)->FindClass(env, types[i].child);
        jclass parent = child ? (*env)->GetSuperclass(env, child) : NULL;
        if (!parent) return 0;
        jstring actual = (jstring)(*env)->CallObjectMethod(env, parent, name);
        if (!check_text_value(env, actual, types[i].length, types[i].name, types[i].length)) return 0;
        jclass contract = (*env)->FindClass(env, types[i].contract);
        if (!contract || (*env)->GetSuperclass(env, contract) ||
            !(*env)->IsSameObject(env, parent, (*env)->FindClass(env, types[i].parent)) ||
            !(*env)->IsSameObject(env, parent, (*env)->GetSuperclass(env, child)) ||
            !(*env)->IsAssignableFrom(env, child, parent) || (*env)->IsAssignableFrom(env, parent, child) ||
            !(*env)->IsAssignableFrom(env, child, contract) || (*env)->IsAssignableFrom(env, contract, child) ||
            (*env)->ExceptionCheck(env)) return 0;
    }
    // The managed subclass crosses a locally declared node on its way to AbstractMap.
    jclass linked = (*env)->FindClass(env, "java/util/LinkedHashMap");
    jclass base = (*env)->FindClass(env, "java/util/AbstractMap");
    return linked && base && (*env)->IsAssignableFrom(env, linked, base) && !(*env)->ExceptionCheck(env);
}

// Exercise public overloads absent from the local class declarations. Java
// reads the list during set construction and preserves the original File.
static int check_collection_construction(JNIEnv *env)
{
    jclass file = (*env)->FindClass(env, "java/io/File");
    jclass list = (*env)->FindClass(env, "java/util/ArrayList");
    jclass set = (*env)->FindClass(env, "java/util/HashSet");
    if (!file || !list || !set) return 0;
    jmethodID join = (*env)->GetMethodID(env, file, "<init>", "(Ljava/lang/String;Ljava/lang/String;)V");
    jmethodID path = (*env)->GetMethodID(env, file, "getAbsolutePath", "()Ljava/lang/String;");
    jmethodID empty = (*env)->GetMethodID(env, list, "<init>", "()V");
    jmethodID add = (*env)->GetMethodID(env, list, "add", "(Ljava/lang/Object;)Z");
    jmethodID from = (*env)->GetMethodID(env, set, "<init>", "(Ljava/util/Collection;)V");
    jmethodID array = (*env)->GetMethodID(env, set, "toArray", "()[Ljava/lang/Object;");
    if (!join || !path || !empty || !add || !from || !array) return 0;

    jvalue args[2];
    args[0].l = (*env)->NewStringUTF(env, "/data/local/tmp");
    args[1].l = (*env)->NewStringUTF(env, "entry");
    jobject item = (*env)->NewObjectA(env, file, join, args);
    if (!item || (*env)->ExceptionCheck(env)) return 0;
    static const char expected[] = "/data/local/tmp/entry";
    jstring actual = (jstring)(*env)->CallObjectMethod(env, item, path);
    if (!check_text_value(env, actual, sizeof(expected) - 1, expected, sizeof(expected) - 1)) return 0;
    jobject items = (*env)->NewObject(env, list, empty);
    if (!items || (*env)->ExceptionCheck(env)) return 0;
    for (int i = 0; i < 2; ++i) {
        if (!(*env)->CallBooleanMethod(env, items, add, item) || (*env)->ExceptionCheck(env)) return 0;
    }
    jobject unique = construct_v(env, set, from, items);
    if (!unique || (*env)->ExceptionCheck(env)) return 0;
    jclass base = (*env)->FindClass(env, "java/util/AbstractList");
    jclass collection = (*env)->FindClass(env, "java/util/AbstractCollection");
    if (!base || !collection || !(*env)->IsInstanceOf(env, items, base) ||
        !(*env)->IsInstanceOf(env, items, collection) || !(*env)->IsInstanceOf(env, unique, collection) ||
        (*env)->IsInstanceOf(env, unique, base)) return 0;
    jmethodID get = (*env)->GetMethodID(env, base, "get", "(I)Ljava/lang/Object;");
    jmethodID all = (*env)->GetMethodID(env, set, "containsAll", "(Ljava/util/Collection;)Z");
    if (!get || !all || !(*env)->IsSameObject(env, (*env)->CallObjectMethod(env, items, get, 0), item) ||
        !(*env)->CallBooleanMethod(env, unique, all, items) || (*env)->ExceptionCheck(env)) return 0;
    jobjectArray lists = (*env)->NewObjectArray(env, 2, base, items);
    if (!lists || !same_element(env, lists, 0, items)) return 0;
    (*env)->SetObjectArrayElement(env, lists, 1, items);
    if (!same_element(env, lists, 1, items)) return 0;
    jobjectArray values = (jobjectArray)(*env)->CallObjectMethod(env, unique, array);
    if (!values || (*env)->GetArrayLength(env, values) != 1) return 0;
    jobject original = (*env)->GetObjectArrayElement(env, values, 0);
    return (*env)->IsSameObject(env, original, item) && !(*env)->ExceptionCheck(env);
}

// Keep both JNI handles live while Java stores and retrieves the object.
static jobject map_round_trip(JNIEnv *env, jobject map, jmethodID put, jmethodID get,
                              const char *name, jobject value)
{
    if (!value || (*env)->ExceptionCheck(env)) return NULL;
    jstring key = (*env)->NewStringUTF(env, name);
    if (!key || (*env)->CallObjectMethod(env, map, put, key, value) || (*env)->ExceptionCheck(env)) return NULL;
    jobject result = (*env)->CallObjectMethod(env, map, get, key);
    if (!result || (*env)->ExceptionCheck(env) || !(*env)->IsSameObject(env, result, value)) return NULL;
    return result;
}

static int check_boxed_bits(JNIEnv *env, jobject map, jmethodID put, jmethodID get)
{
    const union { unsigned bits; jfloat value; } negative_zero = { .bits = 0x80000000U };
    const union { unsigned long long bits; jdouble value; } nan = { .bits = 0x7ff8000000004321ULL };
    const struct {
        const char *owner, *factory, *getter, *signature;
        jvalue arg;
    } cases[] = {
        { "java/lang/Long", "(J)Ljava/lang/Long;", "longValue", "()J", { .j = -0x123456789abcdeLL } },
        { "java/lang/Byte", "(B)Ljava/lang/Byte;", "byteValue", "()B", { .b = -128 } },
        { "java/lang/Short", "(S)Ljava/lang/Short;", "shortValue", "()S", { .s = -32768 } },
        { "java/lang/Character", "(C)Ljava/lang/Character;", "charValue", "()C", { .c = 0xffff } },
        { "java/lang/Float", "(F)Ljava/lang/Float;", "floatValue", "()F", { .f = negative_zero.value } },
        { "java/lang/Double", "(D)Ljava/lang/Double;", "doubleValue", "()D", { .d = nan.value } },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        jclass wrapper = (*env)->FindClass(env, cases[i].owner);
        if (!wrapper) return 0;
        jmethodID factory = (*env)->GetStaticMethodID(env, wrapper, "valueOf", cases[i].factory);
        jmethodID read = (*env)->GetMethodID(env, wrapper, cases[i].getter, cases[i].signature);
        if (!factory || !read) return 0;
        const jvalue *arg = &cases[i].arg;
        jobject value = (*env)->CallStaticObjectMethodA(env, wrapper, factory, arg);
        jobject stored = map_round_trip(env, map, put, get, cases[i].owner, value);
        if (!stored) return 0;
        switch (cases[i].signature[2]) {
        case 'J': if ((*env)->CallLongMethod(env, stored, read) != arg->j) return 0; break;
        case 'B': if ((*env)->CallByteMethod(env, stored, read) != arg->b) return 0; break;
        case 'S': if ((*env)->CallShortMethod(env, stored, read) != arg->s) return 0; break;
        case 'C': if ((*env)->CallCharMethod(env, stored, read) != arg->c) return 0; break;
        case 'F': {
            union { jfloat value; unsigned bits; } result = { (*env)->CallFloatMethod(env, stored, read) };
            if (result.bits != negative_zero.bits) return 0;
            break;
        }
        case 'D': {
            union { jdouble value; unsigned long long bits; } result = { (*env)->CallDoubleMethod(env, stored, read) };
            if (result.bits != nan.bits) return 0;
            break;
        }
        default: return 0;
        }
        if ((*env)->ExceptionCheck(env)) return 0;
    }
    return 1;
}

// Field.get must also return a Java wrapper. Find the field by name since
// reflection does not guarantee the declaration order.
static int check_boxed_field(JNIEnv *env, jclass probe, jobject map, jmethodID put, jmethodID get)
{
    jclass clazz = (*env)->FindClass(env, "java/lang/Class");
    jclass field = (*env)->FindClass(env, "java/lang/reflect/Field");
    jclass type = (*env)->FindClass(env, "java/lang/Float");
    if (!clazz || !field || !type) return 0;
    jmethodID fields = (*env)->GetMethodID(env, clazz, "getDeclaredFields", "()[Ljava/lang/reflect/Field;");
    jmethodID name = (*env)->GetMethodID(env, field, "getName", "()Ljava/lang/String;");
    jmethodID read = (*env)->GetMethodID(env, field, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
    jmethodID unbox = (*env)->GetMethodID(env, type, "floatValue", "()F");
    if (!fields || !name || !read || !unbox) return 0;
    jobjectArray array = (jobjectArray)(*env)->CallObjectMethod(env, probe, fields);
    if (!array || (*env)->ExceptionCheck(env)) return 0;
    const jsize count = (*env)->GetArrayLength(env, array);
    static const char key[] = "NEGATIVE_ZERO";
    for (jsize i = 0; i < count; ++i) {
        jobject member = (*env)->GetObjectArrayElement(env, array, i);
        if (!member) return 0;
        jstring actual = (jstring)(*env)->CallObjectMethod(env, member, name);
        if (!check_text_value(env, actual, sizeof(key) - 1, key, sizeof(key) - 1)) {
            (*env)->DeleteLocalRef(env, member);
            if ((*env)->ExceptionCheck(env)) return 0;
            continue;
        }
        jobject boxed = (*env)->CallObjectMethod(env, member, read, NULL);
        jobject stored = map_round_trip(env, map, put, get, key, boxed);
        if (!stored || !(*env)->IsInstanceOf(env, stored, type)) return 0;
        union { jfloat value; unsigned bits; } result = { (*env)->CallFloatMethod(env, stored, unbox) };
        return result.bits == 0x80000000U && !(*env)->ExceptionCheck(env);
    }
    return 0;
}

static int check_boxed_values(JNIEnv *env, jclass probe)
{
    jclass type = (*env)->FindClass(env, "java/util/HashMap");
    if (!type) return 0;
    jmethodID init = (*env)->GetMethodID(env, type, "<init>", "()V");
    jmethodID put = (*env)->GetMethodID(env, type, "put",
        "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    jmethodID get = (*env)->GetMethodID(env, type, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
    if (!init || !put || !get) return 0;
    jobject map = (*env)->NewObject(env, type, init);
    jclass integer = (*env)->FindClass(env, "java/lang/Integer");
    if (!map || !integer) return 0;
    jmethodID of_int = (*env)->GetStaticMethodID(env, integer, "valueOf", "(I)Ljava/lang/Integer;");
    jmethodID as_int = (*env)->GetMethodID(env, integer, "intValue", "()I");
    jmethodID new_int = (*env)->GetMethodID(env, integer, "<init>", "(I)V");
    if (!of_int || !as_int || !new_int) return 0;
    jobject input = (*env)->CallStaticObjectMethod(env, integer, of_int, 21);
    jobject boxed = map_round_trip(env, map, put, get, "number", input);
    if (!boxed || (*env)->CallIntMethod(env, boxed, as_int) != 21) return 0;
    jobject cached = (*env)->CallStaticObjectMethod(env, integer, of_int, 21);
    jobject fresh = (*env)->NewObject(env, integer, new_int, 21);
    if (!cached || !fresh || !(*env)->IsSameObject(env, boxed, cached) ||
        (*env)->IsSameObject(env, boxed, fresh) || !map_round_trip(env, map, put, get, "new", fresh)) return 0;

    jclass boolean = (*env)->FindClass(env, "java/lang/Boolean");
    if (!boolean) return 0;
    jmethodID of_bool = (*env)->GetStaticMethodID(env, boolean, "valueOf", "(Z)Ljava/lang/Boolean;");
    jmethodID as_bool = (*env)->GetMethodID(env, boolean, "booleanValue", "()Z");
    if (!of_bool || !as_bool) return 0;
    for (int i = 0; i <= 1; ++i) {
        const char *name = i ? "TRUE" : "FALSE";
        jfieldID field = (*env)->GetStaticFieldID(env, boolean, name, "Ljava/lang/Boolean;");
        if (!field) return 0;
        jobject constant = (*env)->GetStaticObjectField(env, boolean, field);
        jobject flag = (*env)->CallStaticObjectMethod(env, boolean, of_bool, i);
        if (!flag || !(*env)->IsSameObject(env, flag, constant) ||
            !map_round_trip(env, map, put, get, name, flag) || (*env)->CallBooleanMethod(env, flag, as_bool) != i)
            return 0;
    }

    // Invoke Probe.evaluate(int) through reflection, then pass its boxed return back to ART.
    jclass clazz = (*env)->FindClass(env, "java/lang/Class");
    jclass method = (*env)->FindClass(env, "java/lang/reflect/Method");
    jclass object = (*env)->FindClass(env, "java/lang/Object");
    jclass primitive = primitive_type(env, "java/lang/Integer");
    if (!clazz || !method || !object || !primitive) return 0;
    jmethodID lookup = (*env)->GetMethodID(env, clazz, "getDeclaredMethod",
        "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;");
    jmethodID invoke = (*env)->GetMethodID(env, method, "invoke",
        "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;");
    if (!lookup || !invoke) return 0;
    jobjectArray types = (*env)->NewObjectArray(env, 1, clazz, primitive);
    jobjectArray args = (*env)->NewObjectArray(env, 1, object, boxed);
    jstring name = (*env)->NewStringUTF(env, "evaluate");
    if (!types || !args || !name) return 0;
    jobject target = (*env)->CallObjectMethod(env, probe, lookup, name, types);
    if (!target || (*env)->ExceptionCheck(env)) return 0;
    jobject result = (*env)->CallObjectMethod(env, target, invoke, NULL, args);
    jobject answer = map_round_trip(env, map, put, get, "answer", result);
    if (!answer || (*env)->CallIntMethod(env, answer, as_int) != 70 || (*env)->ExceptionCheck(env)) return 0;
    return check_boxed_bits(env, map, put, get) && check_boxed_field(env, probe, map, put, get);
}

static int check_map_retention(JNIEnv *env, jclass probe)
{
    jclass type = (*env)->FindClass(env, "java/util/HashMap");
    if (!type) return 0;
    jmethodID ctor = (*env)->GetMethodID(env, type, "<init>", "()V");
    jmethodID put = (*env)->GetMethodID(env, type, "put",
        "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    jmethodID get = (*env)->GetMethodID(env, type, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
    jmethodID keep = (*env)->GetStaticMethodID(env, probe, "keepBytes", "()[B");
    jmethodID clear = (*env)->GetStaticMethodID(env, probe, "retainedValue", "()I");
    if (!ctor || !put || !get || !keep || !clear) return 0;
    jobject map = (*env)->NewObject(env, type, ctor);
    jstring key = (*env)->NewStringUTF(env, "window");
    jobject value = (*env)->CallStaticObjectMethod(env, probe, keep);
    if (!map || !key || !value || (*env)->CallStaticIntMethod(env, probe, clear) != 3) return 0;
    if ((*env)->CallObjectMethod(env, map, put, key, value) || (*env)->ExceptionCheck(env)) return 0;
    (*env)->DeleteLocalRef(env, value);
    jbyteArray retained = (jbyteArray)(*env)->CallObjectMethod(env, map, get, key);
    if (!retained || (*env)->GetArrayLength(env, retained) != 1) return 0;
    jbyte result = 0;
    (*env)->GetByteArrayRegion(env, retained, 0, 1, &result);
    return result == 3 && !(*env)->ExceptionCheck(env);
}

static int check_word_arrays(JNIEnv *env, jclass probe)
{
    jmethodID mix = (*env)->GetStaticMethodID(env, probe, "mixWords", "([I[J)V");
    jintArray words = (*env)->NewIntArray(env, 3);
    jlongArray wide = (*env)->NewLongArray(env, 3);
    if (!mix || !words || !wide) return 0;
    const jint ints[] = {0x01020304, (jint)0x89abcdefU, (jint)0x80000000U};
    const jlong longs[] = {0x0123456789abcdefLL, (jlong)0xfedcba9876543210ULL, (jlong)0x8000000000000000ULL};
    (*env)->SetIntArrayRegion(env, words, 0, 3, ints);
    (*env)->SetLongArrayRegion(env, wide, 0, 3, longs);
    const jvalue args[] = {{.l = words}, {.l = wide}};
    (*env)->CallStaticVoidMethodA(env, probe, mix, args);
    if ((*env)->ExceptionCheck(env)) return 0;
    jint output[3] = {0};
    jlong result[3] = {0};
    (*env)->GetIntArrayRegion(env, words, 0, 3, output);
    (*env)->GetLongArrayRegion(env, wide, 0, 3, result);
    return output[0] == ints[0] && output[1] == (jint)0xfedcba98U && output[2] == ints[2] &&
           result[0] == (jlong)0x8000000001020304ULL && result[1] == longs[1] && result[2] == longs[2];
}

// Invoked only by the explicit stress test. Keep each object reachable by
// exactly one kind of root while transient objects exceed the session limit.
static jint JNICALL stress_objects(JNIEnv *env, jclass probe, jint count)
{
    jmethodID ctor = (*env)->GetMethodID(env, probe, "<init>", "(ILorg/duckdroid/art/Probe;)V");
    jfieldID number = (*env)->GetFieldID(env, probe, "instanceNumber", "I");
    jclass object = (*env)->FindClass(env, "java/lang/Object");
    jclass exception = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    jmethodID message = exception ? (*env)->GetMethodID(env, exception, "getMessage", "()Ljava/lang/String;") : NULL;
    if (!ctor || !number || !object || !message || count <= 0) return -1;

    const jint values[] = {0x12345678, 0x23456789, 0x3456789a};
    jobjectArray holders = (*env)->NewObjectArray(env, 1, object, NULL);
    if (!holders) return -2;
    jobject strong = NULL;
    jweak weak = NULL;
    jint status = -3;
    for (int i = 0; i < 3; ++i) {
        jobject item = (*env)->NewObject(env, probe, ctor, values[i], NULL);
        if (!item) goto cleanup;
        if (i == 0) strong = (*env)->NewGlobalRef(env, item);
        else if (i == 1) weak = (*env)->NewWeakGlobalRef(env, item);
        else (*env)->SetObjectArrayElement(env, holders, 0, item);
        (*env)->DeleteLocalRef(env, item);
    }
    if (!strong || !weak || (*env)->ExceptionCheck(env)) goto cleanup;

    status = -4;
    for (jint i = 0; i < count; ++i) {
        const jvalue args[] = {{.i = i}, {.l = NULL}};
        jobject temporary = (*env)->NewObjectA(env, probe, ctor, args);
        if (!temporary) goto cleanup;
        (*env)->DeleteLocalRef(env, temporary);
    }

    // Over one complete collection interval the pending exception is the
    // only root each time a failed constructor returns to the guest.
    status = -5;
    static const char failure[] = "number must be nonnegative";
    for (int i = 0; i < 256; ++i) {
        if ((*env)->NewObject(env, probe, ctor, -1, NULL) != NULL ||
            !check_java_exception(env, exception, message, failure, sizeof(failure) - 1)) goto cleanup;
    }

    status = -6;
    jobject promoted = (*env)->NewLocalRef(env, weak);
    jobject retained = (*env)->GetObjectArrayElement(env, holders, 0);
    if (promoted && retained && (*env)->GetIntField(env, strong, number) == values[0] &&
        (*env)->GetIntField(env, promoted, number) == values[1] &&
        (*env)->GetIntField(env, retained, number) == values[2] && !(*env)->ExceptionCheck(env)) {
        status = count;
    }
cleanup:
    if (strong) (*env)->DeleteGlobalRef(env, strong);
    if (weak) (*env)->DeleteWeakGlobalRef(env, weak);
    return status;
}

static const JNINativeMethod rejected_methods[] = {
    {"missing", "(I)I", (void *)exercise},
    {"exercise", "(J)I", (void *)exercise},
    {"evaluate", "(I)I", (void *)exercise},
};

static jint JNICALL pair(JNIEnv *env, jclass probe, jint a, jint b)
{
    (void)env;
    (void)probe;
    return (jint)((unsigned)a - (unsigned)b);
}

static jlong JNICALL wide(JNIEnv *env, jclass probe, jlong value)
{
    (void)env;
    (void)probe;
    return value ^ 0xffffffffLL;
}

static jdouble JNICALL mixed(JNIEnv *env, jobject receiver, jboolean z, jfloat zero, jbyte b,
    jdouble d1, jchar c, jfloat f2, jshort s, jdouble d3, jint i, jfloat f4, jlong j,
    jdouble d5, jint stacked, jfloat f6, jdouble d7, jfloat f8, jobject alias, jdouble payload,
    jbyte sb, jfloat f10, jlong sj, jdouble d11, jchar sc, jshort ss, jboolean sz, jobject empty,
    jfloat f12, jlong minimum_long, jint minimum_int, jdouble d13, jfloat f14, jdouble d15)
{
    // x2..x7 fill first. The stacked integer precedes two remaining FP registers,
    // then the remaining floats, references and integers share the stack.
    union { jfloat value; unsigned bits; } negative_zero = {.value = zero};
    if (z != JNI_TRUE || negative_zero.bits != 0x80000000U || b != -113 || d1 != 1.25 ||
        c != 0xff21 || f2 != 2.5f || s != -257 || d3 != -3.75 || i != (jint)0x89abcdefU ||
        f4 != -4.25f || j != (jlong)0x8123456789abcdefULL || d5 != 5.5) return -1.0;
    if (stacked != 0x13579bdf || f6 != 6.75f || d7 != -7.25 || f8 != 8.5f) return -2.0;
    if (!receiver || !(*env)->IsSameObject(env, receiver, alias) || empty) return -3.0;
    if (sb != -101 || f10 != -10.75f || sj != 0x76543210fedcba98LL || d11 != 11.125 ||
        sc != 0xfe10 || ss != -22001 || sz != JNI_FALSE || f12 != 12.5f ||
        minimum_long != (jlong)0x8000000000000000ULL || minimum_int != (jint)0x80000000U ||
        d13 != -13.0 || f14 != 14.25f || d15 != -15.5) return -4.0;
    return payload;
}

static jfloat JNICALL float_bits(JNIEnv *env, jclass probe, jdouble zero, jfloat value)
{
    (void)env;
    (void)probe;
    union { jdouble value; unsigned long long bits; } negative_zero = {.value = zero};
    return negative_zero.bits == 0x8000000000000000ULL ? value : 1.0f;
}

static jbyte JNICALL narrow(JNIEnv *env, jclass probe, jboolean z, jbyte b, jshort s, jchar c)
{
    (void)env;
    (void)probe;
    return z == JNI_TRUE && s == -32768 && c == 0xffff ? b : 0;
}

static jint JNICALL edit_window(JNIEnv *env, jclass probe)
{
    // The constructor can publish its receiver before returning its own ID.
    jfieldID published = (*env)->GetStaticFieldID(env, probe, "published", "Lorg/duckdroid/art/Probe;");
    if (!published || !(*env)->GetStaticObjectField(env, probe, published)) return -4;
    jfieldID field = (*env)->GetStaticFieldID(env, probe, "window", "[B");
    if (!field) return -1;
    jbyteArray bytes = (jbyteArray)(*env)->GetStaticObjectField(env, probe, field);
    if (!bytes || (*env)->GetArrayLength(env, bytes) != 1) return -2;
    jbyte original = 0;
    (*env)->GetByteArrayRegion(env, bytes, 0, 1, &original);
    const jbyte changed = (jbyte)(original + 1);
    (*env)->SetByteArrayRegion(env, bytes, 0, 1, &changed);
    return original;
}

static jobject JNICALL edit_references(JNIEnv *env, jobject receiver, jobject owner, jobjectArray values)
{
    if (!owner || !values || !(*env)->IsSameObject(env, owner, receiver) ||
        !same_element(env, values, 0, receiver) || !same_element(env, values, 1, NULL)) return NULL;
    jclass type = (*env)->GetObjectClass(env, receiver);
    jmethodID match = type ? (*env)->GetMethodID(env, type, "match",
        "(Ljava/lang/Object;)Lorg/duckdroid/art/Probe;") : NULL;
    if (!match) return NULL;
    jobject result = (*env)->CallObjectMethod(env, receiver, match, owner);
    if (!result) return NULL;
    (*env)->SetObjectArrayElement(env, values, 1, result);
    return result;
}

static jclass JNICALL echo_type(JNIEnv *env, jclass probe, jclass type)
{
    (void)probe;
    return type ? (jclass)(*env)->NewLocalRef(env, type) : NULL;
}

static jobjectArray JNICALL create_references(JNIEnv *env, jclass probe)
{
    jclass object = (*env)->FindClass(env, "java/lang/Object");
    if (!object) return NULL;
    jobjectArray result = (*env)->NewObjectArray(env, 3, object, NULL);
    if (!result) return NULL;
    (*env)->SetObjectArrayElement(env, result, 0, result);
    (*env)->SetObjectArrayElement(env, result, 1, probe);
    return result;
}

static jint JNICALL reference_length(JNIEnv *env, jclass probe, jobjectArray values)
{
    (void)probe;
    return values ? (*env)->GetArrayLength(env, values) : -1;
}

static void JNICALL update_references(JNIEnv *env, jclass probe, jobjectArray values)
{
    if (!values) {
        jclass exception = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
        if (exception) (*env)->ThrowNew(env, exception, "missing array");
        return;
    }
    jmethodID shared = (*env)->GetStaticMethodID(env, probe, "shared", "()Lorg/duckdroid/art/Probe;");
    jobject value = shared ? (*env)->CallStaticObjectMethod(env, probe, shared) : NULL;
    if (value) (*env)->SetObjectArrayElement(env, values, 2, value);
}

static jint JNICALL run_callbacks(JNIEnv *env, jclass probe)
{
    jmethodID method = (*env)->GetStaticMethodID(env, probe, "callbacks", "([B)I");
    jbyteArray window = (*env)->NewByteArray(env, 1);
    if (!method || !window) return -1;
    jmethodID constructor = (*env)->GetMethodID(env, probe, "<init>", "([B)V");
    jfieldID published = (*env)->GetStaticFieldID(env, probe, "published", "Lorg/duckdroid/art/Probe;");
    if (!constructor || !published) return -4;
    jobject instance = (*env)->NewObject(env, probe, constructor, window);
    if (!instance || !(*env)->IsSameObject(env, instance, (*env)->GetStaticObjectField(env, probe, published)))
        return -5;
    jint result = (*env)->CallStaticIntMethod(env, probe, method, window);
    if ((*env)->ExceptionCheck(env)) return -2;
    jbyte value = 0;
    (*env)->GetByteArrayRegion(env, window, 0, 1, &value);
    return value == 42 ? result : -3;
}

static jint JNICALL scoped_exercise(JNIEnv *env, jclass probe, jint input)
{
    jclass found = (*env)->FindClass(env, "org/duckdroid/art/Probe");
    if (!found || !(*env)->IsSameObject(env, found, probe)) return -1;
    jfieldID field = (*env)->GetStaticFieldID(env, found, "scopeNumber", "I");
    jint marker = field ? (*env)->GetStaticIntField(env, found, field) : 0;
    return marker == 29 || marker == 43 ? (jint)(1000U + (unsigned)input) : -2;
}

static jint JNICALL run_loaders(JNIEnv *env, jclass probe, jint flags)
{
    const int bridge_enabled = flags & 1;
    const int dynamic = flags & 2;
    jclass mirror = (*env)->FindClass(env, "java/lang/Class");
    jclass loader = (*env)->FindClass(env, "java/lang/ClassLoader");
    if (!mirror || !loader) return -2;
    jmethodID defining = (*env)->GetMethodID(env, mirror, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID load = (*env)->GetMethodID(env, loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring name = (*env)->NewStringUTF(env, "org.duckdroid.art.Probe");
    if (!defining || !load || !name) return -3;

    jclass types[2] = {probe, NULL};
    jobject parent = NULL;
    if (dynamic) {
        // The child arrives before its parent. Resolution must still find
        // the parent definition, even though the child has the same DEX.
        jfieldID child_field = (*env)->GetStaticFieldID(env, probe, "runtimeChild", "Ljava/lang/ClassLoader;");
        jmethodID get_parent = (*env)->GetMethodID(env, loader, "getParent", "()Ljava/lang/ClassLoader;");
        if (!child_field || !get_parent) return -16;
        jobject child = (*env)->GetStaticObjectField(env, probe, child_field);
        if (!child || !(*env)->IsSameObject(env, child, (*env)->GetStaticObjectField(env, probe, child_field)))
            return -17;
        parent = (*env)->CallObjectMethod(env, child, get_parent);
        if (!parent || (*env)->IsSameObject(env, child, parent)) return -18;
        types[0] = (jclass)(*env)->CallObjectMethod(env, child, load, name);
        if (!types[0] || (*env)->IsSameObject(env, types[0], probe)) return -19;

        // This loader is first observed through an Object-typed field. The
        // shared instance must reappear under its actual defining class.
        jfieldID field = (*env)->GetStaticFieldID(env, probe, "runtimeInstance", "Ljava/lang/Object;");
        jobject item = field ? (*env)->GetStaticObjectField(env, probe, field) : NULL;
        if (!item || (*env)->IsInstanceOf(env, item, probe)) return -20;
        types[1] = (*env)->GetObjectClass(env, item);
        if (!types[1]) return -21;
        jmethodID shared = (*env)->GetStaticMethodID(env, types[1], "shared", "()Lorg/duckdroid/art/Probe;");
        if (!shared || !(*env)->IsSameObject(env, item, (*env)->CallStaticObjectMethod(env, types[1], shared)))
            return -22;
    } else {
        jmethodID context = (*env)->GetStaticMethodID(env, probe, "contextType", "()Ljava/lang/Class;");
        types[1] = context ? (jclass)(*env)->CallStaticObjectMethod(env, probe, context) : NULL;
    }
    if (!types[1] || (*env)->IsSameObject(env, types[0], types[1]) ||
        (*env)->IsAssignableFrom(env, types[0], types[1]) || (*env)->IsAssignableFrom(env, types[1], types[0])) return -1;

    const jint markers[] = {dynamic ? 37 : 17, dynamic ? 43 : 29};
    jobject loaders[2];
    jfieldID fields[2];
    jmethodID scopes[2];
    jclass arrays[2];
    for (int i = 0; i < 2; ++i) {
        jclass type = types[i];
        loaders[i] = (*env)->CallObjectMethod(env, type, defining);
        if (!loaders[i] || (dynamic && i == 0 && !(*env)->IsSameObject(env, loaders[i], parent))) return -4;
        jobject loaded = (*env)->CallObjectMethod(env, loaders[i], load, name);
        if (!loaded || !(*env)->IsSameObject(env, loaded, type)) return -5;

        fields[i] = (*env)->GetStaticFieldID(env, type, "scopeNumber", "I");
        scopes[i] = (*env)->GetStaticMethodID(env, type, "scope", "(I)I");
        if (!fields[i] || !scopes[i] || (*env)->GetStaticIntField(env, type, fields[i]) != 0 ||
            (*env)->CallStaticIntMethod(env, type, scopes[i], markers[i]) != markers[i]) return -6;

        jmethodID ctor = (*env)->GetMethodID(env, type, "<init>", "(ILorg/duckdroid/art/Probe;)V");
        jobject value = ctor ? (*env)->NewObject(env, type, ctor, markers[i], NULL) : NULL;
        if (!value || !(*env)->IsInstanceOf(env, value, type) ||
            (*env)->IsInstanceOf(env, value, types[1 - i])) return -7;
        jobjectArray values = (*env)->NewObjectArray(env, 1, type, value);
        if (!values || !same_element(env, values, 0, value)) return -8;
        arrays[i] = (*env)->GetObjectClass(env, values);
        jmethodID check = (*env)->GetStaticMethodID(env, type, "checkScope",
            "(Ljava/lang/ClassLoader;Ljava/lang/Class;[Lorg/duckdroid/art/Probe;I)[Lorg/duckdroid/art/Probe;");
        if (!arrays[i] || !check) return -9;
        jobject result = (*env)->CallStaticObjectMethod(env, type, check, loaders[i], loaded, values, markers[i]);
        if (!result || !(*env)->IsSameObject(env, result, values)) return -10;
    }
    if ((*env)->IsSameObject(env, loaders[0], loaders[1]) || fields[0] == fields[1] ||
        scopes[0] == scopes[1] || (*env)->IsSameObject(env, arrays[0], arrays[1]) ||
        (*env)->IsAssignableFrom(env, arrays[0], arrays[1]) ||
        (*env)->IsAssignableFrom(env, arrays[1], arrays[0])) return -11;
    // Re-read the first definition after initializing the same binary name in the sibling.
    for (int i = 0; i < 2; ++i) {
        if ((*env)->GetStaticIntField(env, types[i], fields[i]) != markers[i] ||
            (*env)->CallStaticIntMethod(env, types[i], scopes[i], 0) != markers[i]) return -12;
    }

    if (bridge_enabled) {
        jclass sibling = types[1];
        const JNINativeMethod method = {"exercise", "(I)I", (void *)scoped_exercise};
        if ((*env)->RegisterNatives(env, sibling, &method, 1) != JNI_OK) return -13;
        jmethodID secondary = (*env)->GetStaticMethodID(env, sibling, "callExercise", "(I)I");
        jmethodID primary = (*env)->GetStaticMethodID(env, probe, "callExercise", "(I)I");
        if (!secondary || !primary || (*env)->CallStaticIntMethod(env, sibling, secondary, 21) != 1021 ||
            (*env)->CallStaticIntMethod(env, probe, primary, 21) != 70 ||
            !(*env)->IsSameObject(env, probe, (*env)->FindClass(env, "org/duckdroid/art/Probe"))) return -14;
    }
    return (*env)->ExceptionCheck(env) ? -15 : (dynamic ? 3 : 2);
}

static const JNINativeMethod probe_methods[] = {
    {"runLoaders", "(I)I", (void *)run_loaders},
    {"stressObjects", "(I)I", (void *)stress_objects},
    {"runCallbacks", "()I", (void *)run_callbacks},
    {"pair", "(II)I", (void *)pair},
    {"wide", "(J)J", (void *)wide},
    {"mixed", "(ZFBDCFSDIFJDIFDFLorg/duckdroid/art/Probe;DBFJDCSZLjava/lang/Object;FJIDFD)D",
        (void *)mixed},
    {"floatBits", "(DF)F", (void *)float_bits},
    {"narrow", "(ZBSC)B", (void *)narrow},
    {"editReferences", "(Lorg/duckdroid/art/Probe;[Lorg/duckdroid/art/Probe;)Lorg/duckdroid/art/Probe;",
        (void *)edit_references},
    {"echoType", "(Ljava/lang/Class;)Ljava/lang/Class;", (void *)echo_type},
    {"createReferences", "()[Ljava/lang/Object;", (void *)create_references},
    {"referenceLength", "([Ljava/lang/Object;)I", (void *)reference_length},
    {"updateReferences", "([Ljava/lang/Object;)V", (void *)update_references},
    {"editWindow", "()I", (void *)edit_window},
};
static const JNINativeMethod exercise_method = {"exercise", "(I)I", (void *)exercise};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env = NULL;
    if (constructor_value != 42 || (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    jclass probe = (*env)->FindClass(env, "org/duckdroid/art/Probe");
    if (probe == NULL) {
        return JNI_ERR;
    }

    if ((*env)->PushLocalFrame(env, 48) != JNI_OK) return JNI_ERR;
    const int declared_ok = check_lookup_exceptions(env) && check_declared_members(env, probe);
    (*env)->PopLocalFrame(env, NULL);
    if (!declared_ok || (*env)->ExceptionCheck(env)) return JNI_ERR;

    initial_result = evaluate(env, probe, 10);
    if (initial_result != 37 || (*env)->ExceptionCheck(env)) {
        return JNI_ERR;
    }

    jmethodID text = (*env)->GetStaticMethodID(env, probe, "text", "(I)Ljava/lang/String;");
    // JNI modified UTF-8 encodes NUL as two bytes and each surrogate as three.
    static const char encoded[] = "A\xc0\x80\xed\xa0\xbd\xed\xb8\x80Z";
    if (text == NULL ||
        !check_text(env, probe, text, 0, 0, NULL, 0) ||
        !check_text(env, probe, text, 1, 0, "", 0) ||
        !check_text(env, probe, text, 2, 5, encoded, sizeof(encoded) - 1)) {
        return JNI_ERR;
    }
    if ((*env)->PushLocalFrame(env, 48) != JNI_OK) return JNI_ERR;
    const int hierarchy_ok = check_collection_hierarchy(env);
    (*env)->PopLocalFrame(env, NULL);
    if (!hierarchy_ok || (*env)->ExceptionCheck(env)) return JNI_ERR;
    if ((*env)->PushLocalFrame(env, 80) != JNI_OK) return JNI_ERR;
    const int boxed_ok = check_boxed_values(env, probe);
    (*env)->PopLocalFrame(env, NULL);
    if (!boxed_ok || (*env)->ExceptionCheck(env)) return JNI_ERR;
    if ((*env)->PushLocalFrame(env, 56) != JNI_OK) return JNI_ERR;
    const int receivers_ok = check_runtime_receivers(env, probe) && check_collection_construction(env);
    (*env)->PopLocalFrame(env, NULL);
    if (!receivers_ok || (*env)->ExceptionCheck(env)) return JNI_ERR;
    if (!check_fields_and_string_argument(env, probe) || !check_reference_identity(env, probe)) {
        return JNI_ERR;
    }

    if ((*env)->PushLocalFrame(env, 48) != JNI_OK) return JNI_ERR;
    const int arrays_ok = check_byte_arrays(env, probe) && check_word_arrays(env, probe) &&
                          check_other_arrays(env, probe) && check_retained_array(env, probe) &&
                          check_map_retention(env, probe);
    (*env)->PopLocalFrame(env, NULL);
    if (!arrays_ok || (*env)->ExceptionCheck(env)) return JNI_ERR;

    if ((*env)->PushLocalFrame(env, 48) != JNI_OK) return JNI_ERR;
    const int references_ok = check_mirrors(env, probe) && check_reference_arrays(env, probe);
    (*env)->PopLocalFrame(env, NULL);
    if (!references_ok || (*env)->ExceptionCheck(env)) return JNI_ERR;

    for (size_t i = 0; i < sizeof(rejected_methods) / sizeof(rejected_methods[0]); ++i) {
        if ((*env)->RegisterNatives(env, probe, &rejected_methods[i], 1) >= JNI_OK) {
            return JNI_ERR;
        }
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
    }

    if ((*env)->RegisterNatives(env, probe, probe_methods,
            sizeof(probe_methods) / sizeof(probe_methods[0])) != JNI_OK) return JNI_ERR;
    jmethodID before = (*env)->GetStaticMethodID(env, probe, "exercise", "(I)I");
    const jint status = (*env)->RegisterNatives(env, probe, &exercise_method, 1);
    if (before == NULL || before != (*env)->GetStaticMethodID(env, probe, "exercise", "(I)I")) {
        return JNI_ERR;
    }
    (*env)->DeleteLocalRef(env, probe);
    return status == JNI_OK ? JNI_VERSION_1_6 : JNI_ERR;
}
