// SPDX-License-Identifier: GPL-2.0-only
#include <jni.h>

// Each constructor fits a 250 ms budget. Together they require at least
// 360 ms. Use guest nanosleep so the test is independent of CPU speed.
static int completed;

static void wait_once(void)
{
	const long delay[] = { 0, 120000000 };
	register long x0 __asm__("x0") = (long)delay;
	register long x1 __asm__("x1") = 0;
	register long x8 __asm__("x8") = 101; // AArch64 __NR_nanosleep
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc");
	if (x0 == 0)
	{
		++completed;
	}
}

__attribute__((constructor(101))) static void first(void) { wait_once(); }
__attribute__((constructor(102))) static void second(void) { wait_once(); }
__attribute__((constructor(103))) static void third(void) { wait_once(); }

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)reserved;
	JNIEnv *env = 0;
	if (completed != 3 || (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
	{
		return JNI_ERR;
	}
	// Keep the successful path longer than the old 10,000-record default.
	unsigned count = 5001;
	__asm__ volatile("1: subs %w0, %w0, #1\n\tb.ne 1b" : "+r"(count) : : "cc");
	return (*env)->GetVersion(env);
}
