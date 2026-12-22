// SPDX-License-Identifier: GPL-2.0-only
// M4.5 TLSDESC fixture. clang's aarch64-linux-android target emits
// R_AARCH64_TLSDESC for __thread access (there is no -mtls-dialect=trad), so
// this exercises the descriptor + resolver-stub path against a static TLS
// slot assigned by the loader.

__thread int g_tls = 7;

int tls_get(void)
{
	return g_tls;
}

void tls_set(int value)
{
	g_tls = value;
}

// The record belongs to the caller and outlives pthread_join. The address
// of this DSO's own pointer is the handle bionic associates with the DTORs.
typedef int (*tls_atexit_fn)(void (*)(void *), void *, void *);
static unsigned *g_record;

static void tls_first(void *arg)
{
	unsigned *record = arg;
	*record = *record * 10 + (unsigned)g_tls;
}

static void tls_second(void *arg)
{
	tls_first(arg);
	--g_tls;
}

int tls_register_dtors(tls_atexit_fn register_fn, unsigned *record)
{
	if (!register_fn || !record || g_record || g_tls != 7) return -1;
	g_tls = 2;
	int status = register_fn(tls_first, record, &g_record);
	if (status) return status;
	g_record = record;
	return register_fn(tls_second, record, &g_record);
}

__attribute__((destructor)) static void tls_finish(void)
{
	if (g_record) *g_record = *g_record * 10 + 3;
}
