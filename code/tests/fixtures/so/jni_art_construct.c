// SPDX-License-Identifier: GPL-2.0-only
#include <jni.h>

// The protocol test varies one response per run. Successful construction
// continues through a primitive array call, release and a Class[] call.
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)reserved;
	JNIEnv *env = 0;
	if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
	jclass type = (*env)->FindClass(env, "org/duckdroid/fixture/DexBase");
	if (!type || (*env)->PushLocalFrame(env, 8) != JNI_OK) return JNI_ERR;
	jmethodID ctor = (*env)->GetMethodID(env, type, "<init>", "()V");
	if (!ctor) return JNI_ERR;
	jobject first = (*env)->NewObjectA(env, type, ctor, 0);
	if (!first || (*env)->ExceptionCheck(env)) return JNI_ERR;
	jobject second = (*env)->NewObject(env, type, ctor);
	if (!second || (*env)->ExceptionCheck(env) || (*env)->IsSameObject(env, first, second) ||
		!(*env)->IsSameObject(env, (*env)->GetObjectClass(env, second), type))
	{
		return JNI_ERR;
	}
	jclass probe = (*env)->FindClass(env, "org/duckdroid/art/Probe");
	if (!probe) return JNI_ERR;
	jmethodID edit = (*env)->GetStaticMethodID(env, probe, "editBytes", "([B[B)[B");
	jbyteArray bytes = (*env)->NewByteArray(env, 2);
	if (!edit || !bytes) return JNI_ERR;
	const jbyte initial[] = {0, 29};
	(*env)->SetByteArrayRegion(env, bytes, 0, 2, initial);
	const jvalue args[] = {{.l = bytes}, {.l = (*env)->NewLocalRef(env, bytes)}};
	jobject updated = (*env)->CallStaticObjectMethodA(env, probe, edit, args);
	if (!updated || !(*env)->IsSameObject(env, updated, bytes)) return JNI_ERR;
	jbyte result[2] = {0};
	(*env)->GetByteArrayRegion(env, bytes, 0, 2, result);
	if (result[0] != (jbyte)0xa5 || result[1] != (jbyte)0xb8 || (*env)->ExceptionCheck(env)) return JNI_ERR;

	// The next JNI entry must retire both constructed objects and the array.
	(*env)->PopLocalFrame(env, 0);
	if ((*env)->GetVersion(env) != JNI_VERSION_1_6) return JNI_ERR;

	probe = (*env)->FindClass(env, "org/duckdroid/art/Probe");
	jclass klass = (*env)->FindClass(env, "java/lang/Class");
	jclass wrapper = (*env)->FindClass(env, "java/lang/Integer");
	if (!probe || !klass || !wrapper) return JNI_ERR;
	jfieldID primitive = (*env)->GetStaticFieldID(env, wrapper, "TYPE", "Ljava/lang/Class;");
	jmethodID types = (*env)->GetStaticMethodID(env, probe, "types",
		"(Ljava/lang/Class;[Ljava/lang/Class;)[Ljava/lang/Class;");
	jobjectArray mirrors = (*env)->NewObjectArray(env, 4, klass, 0);
	if (!primitive || !types || !mirrors) return JNI_ERR;
	(*env)->SetObjectArrayElement(env, mirrors, 0, (*env)->GetStaticObjectField(env, wrapper, primitive));
	(*env)->SetObjectArrayElement(env, mirrors, 1, (*env)->FindClass(env, "java/lang/String"));
	(*env)->SetObjectArrayElement(env, mirrors, 2, (*env)->FindClass(env, "[[I"));
	jobject returned = (*env)->CallStaticObjectMethod(env, probe, types, probe, mirrors);
	if (!returned || !(*env)->IsSameObject(env, returned, mirrors)) return JNI_ERR;
	jobject alias = (*env)->GetObjectArrayElement(env, mirrors, 1);
	jobject matrix = (*env)->GetObjectArrayElement(env, mirrors, 3);
	return (*env)->IsSameObject(env, alias, probe) &&
		(*env)->IsSameObject(env, matrix, (*env)->FindClass(env, "[[Lorg/duckdroid/art/Probe;")) &&
		!(*env)->ExceptionCheck(env) ? JNI_VERSION_1_6 : JNI_ERR;
}
