// SPDX-License-Identifier: GPL-2.0-only
static volatile int constructor_calls;

__attribute__((constructor)) static void prepare(void)
{
	++constructor_calls;
}

int version_constructor_calls(void) { return constructor_calls; }
int old_answer(void) { return 11; }
int current_answer(void) { return 22; }
__thread int old_state = 31;
__thread int current_state = 37;

__asm__(".symver old_answer,version_answer@ABI_1\n"
	".symver current_answer,version_answer@@ABI_2\n"
	".symver old_state,version_state@ABI_1\n"
	".symver current_state,version_state@@ABI_2");

static int implementation(void) { return 5; }
static int (*resolve_answer(void))(void) { return implementation; }
int indirect_answer(void) __attribute__((ifunc("resolve_answer")));
