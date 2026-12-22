// SPDX-License-Identifier: GPL-2.0-only
#include <jni.h>

static jint add(JNIEnv *env, jclass klass, jint a, jint b)
{
	(void)env;
	(void)klass;
	return a + b;
}

static const JNINativeMethod methods[] = {
	{ "add", "(II)I", (void *)add },
	{ "sum", "(II)I", (void *)add },
};

// A valid version alone cannot establish successful native registration.
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)reserved;
	JNIEnv *env = 0;
	if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
	{
		return JNI_ERR;
	}
	jclass klass = (*env)->FindClass(env, "org/duckdroid/OptionalFeature");
	if (klass == 0)
	{
		(*env)->ExceptionClear(env);
		if ((*env)->RegisterNatives(env, klass, methods, 2) >= JNI_OK)
		{
			return JNI_ERR;
		}
		(*env)->ExceptionClear(env);
		return JNI_VERSION_1_6;
	}

	// Resolve one native before registration and the other afterwards.
	jmethodID first = (*env)->GetStaticMethodID(env, klass, "add", "(II)I");
	if (first == 0 || (*env)->RegisterNatives(env, klass, methods, 2) != JNI_OK)
	{
		return JNI_ERR;
	}
	jmethodID second = (*env)->GetStaticMethodID(env, klass, "sum", "(II)I");
	if (first != (*env)->GetStaticMethodID(env, klass, "add", "(II)I") || second == 0 ||
		(*env)->CallStaticIntMethod(env, klass, first, 20, 22) != 42 ||
		(*env)->CallStaticIntMethod(env, klass, second, 9, 8) != 17)
	{
		return JNI_ERR;
	}
	return JNI_VERSION_1_6;
}
