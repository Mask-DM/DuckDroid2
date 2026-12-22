// SPDX-License-Identifier: GPL-2.0-only
// Plugin loaded at runtime by 04d_dlopen. The constructor proves dlopen ran
// init_array through the nested guest-call path before it returned.

static volatile int g_constructor_ran;
static volatile int g_constructor_calls;

// An optional provider reached only through relocation, with no DT_NEEDED edge.
extern int b_add(int x) __attribute__((weak));

int plugin_add(int x)
{
	if (!b_add) return -1;
	return b_add(x);
}

__attribute__((constructor)) static void plugin_constructor(void)
{
	g_constructor_ran = 42;
	++g_constructor_calls;
}

// The caller owns this word so the order is still observable after unmap.
static unsigned *g_fini_record;

void plugin_record_fini(unsigned *record)
{
	g_fini_record = record;
}

__attribute__((destructor(101))) static void plugin_fini_first(void)
{
	if (g_fini_record) *g_fini_record = 10 * *g_fini_record + 1;
}

__attribute__((destructor(102))) static void plugin_fini_second(void)
{
	if (g_fini_record) *g_fini_record = 10 * *g_fini_record + 2;
}

int plugin_value(void)
{
	return g_constructor_ran;
}

int plugin_set_value(int value)
{
	g_constructor_ran = value;
	return value;
}

int plugin_constructor_count(void)
{
	return g_constructor_calls;
}

// DT_FINI follows all .fini_array entries.
void plugin_fini_tail(void)
{
	if (g_fini_record) *g_fini_record = 10 * *g_fini_record + 3;
}

struct plugin_dl_info
{
	const char *filename;
	void *base;
	const char *symbol;
	void *address;
};

// The fork test queries the virtual linker. A device's public namespace
// may hide this private symbol when loading this same DSO.
extern int __loader_dladdr(const void *address, struct plugin_dl_info *info) __attribute__((weak));

unsigned long plugin_base(void)
{
	struct plugin_dl_info info;
	if (!__loader_dladdr) return 0;
	return __loader_dladdr((const void *)plugin_value, &info) != 0 ? (unsigned long)info.base : 0;
}
