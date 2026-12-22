// SPDX-License-Identifier: GPL-2.0-only
// Registers the Android framework JNI natives in a standalone ART process.
//
// app_process registers them through AndroidRuntime::startReg before it loads
// the main class. A bare dalvikvm64 process skips that step, so framework
// classes such as SystemClock, MessageQueue and Binder have no native
// implementation. This library calls the same exported entry point with the
// JNIEnv of the running VM.

#include <dlfcn.h>
#include <jni.h>
#include <stdio.h>

// Only the ARM64 installed Application entry owns a Binder context manager.
#if defined(__aarch64__)
#include <binder/Binder.h>
#include <binder/IPCThreadState.h>
#include <binder/ProcessState.h>

#include <android_util_Binder.h>
#endif

typedef jint (*StartReg)(JNIEnv *);

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)reserved;
	JNIEnv *env = NULL;
	if (vm->GetEnv((void **)&env, JNI_VERSION_1_6) != JNI_OK) {
		fprintf(stderr, "framework-jni: GetEnv failed\n");
		return JNI_ERR;
	}
	// The ARM64 runtime preloads the framework. The standalone x86_64
	// launcher makes it available through the class loader namespace.
	JavaVM **java_vm = (JavaVM **)dlsym(RTLD_DEFAULT, "_ZN7android14AndroidRuntime7mJavaVME");
	StartReg start_reg = (StartReg)dlsym(RTLD_DEFAULT, "_ZN7android14AndroidRuntime8startRegEP7_JNIEnv");
	if (java_vm == NULL || start_reg == NULL) {
		void *handle = dlopen("libandroid_runtime.so", RTLD_NOW | RTLD_GLOBAL);
		if (handle == NULL) {
			fprintf(stderr, "framework-jni: dlopen failed: %s\n", dlerror());
			return JNI_ERR;
		}
		java_vm = (JavaVM **)dlsym(handle, "_ZN7android14AndroidRuntime7mJavaVME");
		start_reg = (StartReg)dlsym(handle, "_ZN7android14AndroidRuntime8startRegEP7_JNIEnv");
	}
	if (java_vm == NULL || start_reg == NULL) {
		fprintf(stderr, "framework-jni: AndroidRuntime::startReg is not exported\n");
		return JNI_ERR;
	}
	*java_vm = vm;
	if (start_reg(env) < 0) {
		fprintf(stderr, "framework-jni: AndroidRuntime::startReg failed\n");
		return JNI_ERR;
	}
	fprintf(stderr, "framework-jni: framework natives registered\n");
	return JNI_VERSION_1_6;
}

#if defined(__aarch64__)
extern "C" JNIEXPORT jboolean JNICALL
Java_org_duckdroid_art_HostAppProcess_nativeBecomeContextManager(
	JNIEnv *env, jclass, jobject context_object)
{
	const android::sp<android::IBinder> binder = android::ibinderForJavaObject(env, context_object);
	android::BBinder *local = binder != nullptr ? binder->localBinder() : nullptr;
	if (local == nullptr) {
		fprintf(stderr, "framework-jni: context manager requires a local Binder\n");
		return JNI_FALSE;
	}
	android::IPCThreadState::self()->setTheContextObject(android::sp<android::BBinder>::fromExisting(local));
	return android::ProcessState::self()->becomeContextManager() ? JNI_TRUE : JNI_FALSE;
}
#endif
