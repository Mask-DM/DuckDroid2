// SPDX-License-Identifier: GPL-2.0-only
// Strict initialization against the signed org.duckdroid.art fixture APK.

#include <jni.h>
#include <stddef.h>

static jint JNICALL exercise(JNIEnv *env, jclass probe, jint input)
{
    jmethodID method = (*env)->GetStaticMethodID(env, probe, "evaluate", "(I)I");
    const jvalue arg = {.i = input};
    return method ? (*env)->CallStaticIntMethodA(env, probe, method, &arg) : -1;
}

// The default Application is a boot class. Compare the Context loader to
// an APK-defined class and verify it resolves the same mirror as FindClass.
static int check_package_loader(JNIEnv *env, jclass context, jobject app, jclass probe)
{
    jclass mirror = (*env)->FindClass(env, "java/lang/Class");
    jclass loader = (*env)->FindClass(env, "java/lang/ClassLoader");
    if (!mirror || !loader) return 0;

    jmethodID package = (*env)->GetMethodID(env, context, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID defining = (*env)->GetMethodID(env, mirror, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID load = (*env)->GetMethodID(env, loader, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (!package || !defining || !load) return 0;

    jobject from_context = (*env)->CallObjectMethodA(env, app, package, NULL);
    if (!from_context) return 0;
    jobject from_class = (*env)->CallObjectMethodA(env, probe, defining, NULL);
    if (!from_class || !(*env)->IsSameObject(env, from_context, from_class)) return 0;

    jstring name = (*env)->NewStringUTF(env, "org.duckdroid.art.Probe");
    if (!name) return 0;
    const jvalue arg = {.l = name};
    jobject loaded = (*env)->CallObjectMethodA(env, from_context, load, &arg);
    return loaded && (*env)->IsSameObject(env, probe, loaded);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    jclass thread = (*env)->FindClass(env, "android/app/ActivityThread");
    jclass context = (*env)->FindClass(env, "android/content/Context");
    jclass probe = (*env)->FindClass(env, "org/duckdroid/art/Probe");
    if (!thread || !context || !probe) {
        return JNI_ERR;
    }

    // InputStream already exists locally. ART supplies the missing overload.
    jclass stream = (*env)->FindClass(env, "java/io/InputStream");
    if (!stream) {
        return JNI_ERR;
    }
    jmethodID read = (*env)->GetMethodID(env, stream, "read", "([B)I");
    if (!read || read != (*env)->GetMethodID(env, stream, "read", "([B)I")) {
        return JNI_ERR;
    }

    jmethodID current = (*env)->GetStaticMethodID(env, thread, "currentApplication", "()Landroid/app/Application;");
    jmethodID package = (*env)->GetMethodID(env, context, "getPackageName", "()Ljava/lang/String;");
    jmethodID self = (*env)->GetMethodID(env, context, "getApplicationContext", "()Landroid/content/Context;");
    if (!current || !package || !self) {
        return JNI_ERR;
    }

    jobject app = (*env)->CallStaticObjectMethodA(env, thread, current, NULL);
    if (!app) {
        return JNI_ERR;
    }
    jobject same = (*env)->CallObjectMethodA(env, app, self, NULL);
    if (!same || !(*env)->IsSameObject(env, same, app) || !check_package_loader(env, context, app, probe)) {
        return JNI_ERR;
    }

    jstring s = (*env)->CallObjectMethodA(env, app, package, NULL);
    if (!s) {
        return JNI_ERR;
    }
    const char *name = (*env)->GetStringUTFChars(env, s, NULL);
    const char expected[] = "org.duckdroid.art";
    int matches = name && (*env)->GetStringUTFLength(env, s) == sizeof(expected) - 1;
    for (size_t i = 0; matches && i < sizeof(expected) - 1; i++) {
        matches = name[i] == expected[i];
    }
    if (name) {
        (*env)->ReleaseStringUTFChars(env, s, name);
    }
    if (!matches || exercise(env, probe, 21) != 70 || (*env)->ExceptionCheck(env)) {
        return JNI_ERR;
    }

    const JNINativeMethod native = {"exercise", "(I)I", (void *)exercise};
    return (*env)->RegisterNatives(env, probe, &native, 1) == JNI_OK ? JNI_VERSION_1_6 : JNI_ERR;
}
