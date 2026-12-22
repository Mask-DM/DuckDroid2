// SPDX-License-Identifier: GPL-2.0-only
// Plugin loaded at runtime by 04d_dlopen. The constructor proves dlopen ran
// init_array through the nested guest-call path before it returned.

static volatile int g_constructor_ran;
static volatile int g_constructor_calls;

struct plugin_dl_info
{
	const char *filename;
	void *base;
	const char *symbol;
	void *address;
};

extern int __loader_dladdr(const void *address, struct plugin_dl_info *info);

__attribute__((constructor)) static void plugin_constructor(void)
{
	g_constructor_ran = 42;
	++g_constructor_calls;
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

unsigned long plugin_base(void)
{
	struct plugin_dl_info info;
	return __loader_dladdr((const void *)plugin_value, &info) != 0 ? (unsigned long)info.base : 0;
}
