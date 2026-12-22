// SPDX-License-Identifier: GPL-2.0-only
// Loading this graph runs the constructor before either call to a_entry.
#include <android/log.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

extern int b_add(int);

int g_ctor_ran;
int g_once_ran;

static void once_body(void)
{
	g_once_ran += 1;
}

int a_entry(int x)
{
	static const char message[] = "liba\n";

	static pthread_once_t once_control = PTHREAD_ONCE_INIT;
	if (pthread_once(&once_control, once_body) != 0) {
		return -1;
	}

	if (__android_log_write(ANDROID_LOG_WARN, "DuckDroid", "liba") != 1) {
		return -2;
	}

	if (write(-1, message, sizeof(message) - 1) != -1 || errno != EBADF) {
		return -4;
	}

	// volatile keeps the store/load pair from being folded away.
	volatile int *block = malloc(sizeof(*block));
	if (block == 0) {
		return -5;
	}
	*block = x;
	const int stored = *block;
	free((void *)block);
	if (stored != x) {
		return -6;
	}

	if (write(STDOUT_FILENO, message, sizeof(message) - 1) != sizeof(message) - 1) {
		return -3;
	}
	return b_add(x) + g_once_ran;
}

// The body must have an effect the optimizer cannot fold into .data, or
// clang -O1 drops the .init_array entry entirely (measured 2026-10-28).
__attribute__((constructor)) static void a_ctor(void)
{
	g_ctor_ran = b_add(1);
}

__attribute__((section(".init_array"), used)) static void (*null_initializer)(void);
__attribute__((section(".init_array"), used)) static void (*invalid_initializer)(void) = (void (*)(void))-1;
