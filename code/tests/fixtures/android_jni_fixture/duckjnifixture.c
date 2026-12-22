// SPDX-License-Identifier: GPL-2.0-only
#include <jni.h>
#include <stddef.h>
#include <stdint.h>

static volatile uint32_t constructor_value;
static jint loaded_jni_version;

__attribute__((constructor)) static void duckdroid_fixture_constructor(void)
{
    constructor_value = UINT32_C(0x44444354);
}

static jlongArray JNICALL duckdroid_fixture_measure(JNIEnv *env, jclass cls, jstring input)
{
    (void)cls;
    if (input == NULL) {
        return NULL;
    }
    const char *utf = (*env)->GetStringUTFChars(env, input, NULL);
    if (utf == NULL) {
        return NULL;
    }

    uint32_t hash = UINT32_C(2166136261);
    for (const unsigned char *byte = (const unsigned char *)utf; *byte != 0; ++byte) {
        hash = (hash ^ *byte) * UINT32_C(16777619);
    }
    (*env)->ReleaseStringUTFChars(env, input, utf);

    const jlong values[] = { (jlong)constructor_value, (jlong)loaded_jni_version, (jlong)hash };
    jlongArray result = (*env)->NewLongArray(env, 3);
    if (result != NULL) {
        (*env)->SetLongArrayRegion(env, result, 0, 3, values);
    }
    return result;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env = NULL;
    if (constructor_value != UINT32_C(0x44444354) ||
        (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    jclass probe = (*env)->FindClass(env, "org/duckdroid/fixture/backendjni/NativeProbe");
    if (probe == NULL) {
        return JNI_ERR;
    }
    const JNINativeMethod method = {
        "measure", "(Ljava/lang/String;)[J", (void *)duckdroid_fixture_measure,
    };
    const jint status = (*env)->RegisterNatives(env, probe, &method, 1);
    (*env)->DeleteLocalRef(env, probe);
    if (status != JNI_OK) {
        return JNI_ERR;
    }

    loaded_jni_version = JNI_VERSION_1_6;
    return loaded_jni_version;
}
