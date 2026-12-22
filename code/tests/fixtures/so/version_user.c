// SPDX-License-Identifier: GPL-2.0-only
extern int previous(void);
extern int version_answer(void);
extern __thread int previous_state;
extern __thread int version_state;
__asm__(".symver previous,version_answer@ABI_1\n"
	".symver previous_state,version_state@ABI_1");

// The parent itself also consumes a TLS slot before loading dependencies.
__thread int user_state = 41;

int read_previous(void) { return previous(); }
int read_current(void) { return version_answer(); }
int read_previous_state(void) { return previous_state; }
int read_current_state(void) { return version_state; }
int read_user_state(void) { return user_state; }

// The two ABS64 records resolve to the same IFUNC implementation.
extern int indirect_answer(void);
const unsigned char *function_start = (const unsigned char *)indirect_answer;
const unsigned char *function_offset = (const unsigned char *)indirect_answer + 4;
unsigned long read_indirect_delta(void)
{
	return (unsigned long)function_offset - (unsigned long)function_start;
}
