// SPDX-License-Identifier: GPL-2.0-only
#include <jni.h>
#include <stddef.h>

static int check_context(JNIEnv *env, jobject app)
{
    jclass context = (*env)->FindClass(env, "android/content/Context");
    if (!context) return 0;
    jmethodID self = (*env)->GetMethodID(env, context, "getApplicationContext", "()Landroid/content/Context;");
    if (!self) return 0;
    jobject actual = (*env)->CallObjectMethodA(env, app, self, NULL);
    if ((*env)->ExceptionCheck(env) || !actual || !(*env)->IsSameObject(env, actual, app)) return 0;

    jmethodID package = (*env)->GetMethodID(env, context, "getPackageName", "()Ljava/lang/String;");
    if (!package) return 0;
    jstring name = (jstring)(*env)->CallObjectMethodA(env, actual, package, NULL);
    if ((*env)->ExceptionCheck(env) || !name) return 0;
    static const char expected[] = "org.duckdroid.peer";
    if ((*env)->GetStringUTFLength(env, name) != (jsize)(sizeof(expected) - 1)) return 0;
    const char *bytes = (*env)->GetStringUTFChars(env, name, NULL);
    if (!bytes) return 0;
    size_t i = 0;
    while (i < sizeof(expected) - 1 && bytes[i] == expected[i]) ++i;
    (*env)->ReleaseStringUTFChars(env, name, bytes);
    return i == sizeof(expected) - 1 && !(*env)->ExceptionCheck(env);
}

static int check_counter(JNIEnv *env, jclass application, jobject app)
{
    jmethodID counter = (*env)->GetMethodID(env, application, "counter", "()Lorg/duckdroid/art/Counter;");
    if (!counter) return 0;
    jobject first = (*env)->CallObjectMethodA(env, app, counter, NULL);
    if ((*env)->ExceptionCheck(env) || !first) return 0;
    jobject second = (*env)->CallObjectMethodA(env, app, counter, NULL);
    if ((*env)->ExceptionCheck(env) || !second || !(*env)->IsSameObject(env, first, second)) return 0;

    jclass type = (*env)->FindClass(env, "org/duckdroid/art/Counter");
    if (!type || !(*env)->IsInstanceOf(env, first, type)) return 0;
    jmethodID value = (*env)->GetMethodID(env, type, "value", "()I");
    if (!value) return 0;
    jmethodID add = (*env)->GetMethodID(env, type, "add", "(I)I");
    if (!add) return 0;
    jclass invalid = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    if (!invalid) return 0;

    jint before = (*env)->CallIntMethodA(env, first, value, NULL);
    if ((*env)->ExceptionCheck(env)) return 0;
    const jvalue delta = {.i = 7};
    jint after = (*env)->CallIntMethodA(env, first, add, &delta);
    // Keep the comparison defined even if the application supplies a boundary value.
    if ((*env)->ExceptionCheck(env) || (unsigned)after != (unsigned)before + 7u) return 0;
    jint observed = (*env)->CallIntMethodA(env, second, value, NULL);
    if ((*env)->ExceptionCheck(env) || observed != after) return 0;

    const jvalue negative = {.i = -1};
    (*env)->CallIntMethodA(env, second, add, &negative);
    jthrowable thrown = (*env)->ExceptionOccurred(env);
    if (!thrown) return 0;
    (*env)->ExceptionClear(env);
    if ((*env)->ExceptionCheck(env) || !(*env)->IsInstanceOf(env, thrown, invalid)) return 0;
    jint final_value = (*env)->CallIntMethodA(env, first, value, NULL);
    return !(*env)->ExceptionCheck(env) && final_value == after;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || !env) return JNI_ERR;
    jclass application = (*env)->FindClass(env, "org/duckdroid/art/PeerApplication");
    if (!application) return JNI_ERR;
    jmethodID current = (*env)->GetStaticMethodID(env, application, "current", "()Lorg/duckdroid/art/PeerApplication;");
    if (!current) return JNI_ERR;
    jobject app = (*env)->CallStaticObjectMethodA(env, application, current, NULL);
    if ((*env)->ExceptionCheck(env) || !app || !check_context(env, app)) return JNI_ERR;
    return check_counter(env, application, app) ? JNI_VERSION_1_6 : JNI_ERR;
}
