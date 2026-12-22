// SPDX-License-Identifier: GPL-2.0-only
// Dynamic TLS / DTV fixture.
//
// The module has one __thread variable and is loaded after the real libc has
// finalized static TLS, so its TLSDESC descriptor points at the dynamic
// resolver and its storage lives in each thread's DTV. The helpers create
// bionic threads through the real libc and can park one while the host loads
// another TLS module.
//
// libtlsdtv.so is loaded after libc and declares its own libdl dependency
// so a device can run the same probe. libtlsdtv_static.so starts with libc
// in the initial graph and gets a static slot.

#define SYS_FUTEX 98
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define RTLD_NOW 2
#define RTLD_NOLOAD 4
#define RTLD_DEFAULT ((void *)0)

extern int pthread_create(unsigned long *thread, const void *attr,
	void *(*start)(void *), void *arg);
extern int pthread_join(unsigned long thread, void **retval);
extern void *dlopen(const char *filename, int flags);
extern void *dlsym(void *handle, const char *symbol);
extern int dlclose(void *handle);
extern char *dlerror(void);

__thread int g_dtv_tls = 7;

int dtv_get(void)
{
	return g_dtv_tls;
}

int dtv_set(int value)
{
	g_dtv_tls = value;
	return 0;
}

// dlsym of an STT_TLS symbol must return this thread's copy, not a module
// address. RTLD_DEFAULT searches the global scope, so the same code works for
// the dynamic and the DT_NEEDED-static build of this fixture.
static void *g_dlsym_address;

int dtv_dlsym_addr(void)
{
	g_dlsym_address = dlsym(RTLD_DEFAULT, "g_dtv_tls");
	return g_dlsym_address != 0 ? 0 : -1;
}

int dtv_dlsym_get(void)
{
	return g_dlsym_address != 0 ? *(volatile int *)g_dlsym_address : -1;
}

int dtv_dlsym_set(int value)
{
	if (g_dlsym_address == 0)
	{
		return -1;
	}
	*(volatile int *)g_dlsym_address = value;
	return 0;
}

static long futex(volatile int *address, int op, int value)
{
	register long x8 __asm__("x8") = SYS_FUTEX;
	register long x0 __asm__("x0") = (long)address;
	register long x1 __asm__("x1") = op;
	register long x2 __asm__("x2") = value;
	register long x3 __asm__("x3") = 0;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
	return x0;
}

// A bionic-created thread must see the module initializer (7) and get its own
// copy (9). Returns 7009 when both hold.
static volatile int g_seen_before;
static volatile int g_seen_after;

static void *copy_worker(void *arg)
{
	(void)arg;
	g_seen_before = g_dtv_tls;
	g_dtv_tls = 9;
	g_seen_after = g_dtv_tls;
	return 0;
}

int dtv_thread_probe(void)
{
	unsigned long thread = 0;
	if (pthread_create(&thread, 0, copy_worker, 0) != 0)
	{
		return -1;
	}
	if (pthread_join(thread, 0) != 0)
	{
		return -2;
	}
	return (int)g_seen_before * 1000 + (int)g_seen_after;
}

// Park a thread, let the host load another TLS module, then access that module
// from the parked thread. The DTV generation is stale, so the first access
// must take __tls_get_addr's slow path.
static volatile int *g_gate;
static unsigned long g_worker_thread;
static volatile int g_worker_state; // 1 = parked, 2 = finished
static volatile int g_loaded_tls;

static void *gate_worker(void *arg)
{
	(void)arg;
	g_worker_state = 1;
	while (*g_gate == 0)
	{
		futex(g_gate, FUTEX_WAIT, 0);
	}
	void *handle = dlopen("libtls.so", RTLD_NOW);
	int (*tls_get)(void) = (int (*)(void))dlsym(handle, "tls_get");
	g_loaded_tls = tls_get != 0 ? tls_get() : -1;
	g_worker_state = 2;
	return 0;
}

int start_gate_worker(volatile int *gate)
{
	g_gate = gate;
	g_worker_state = 0;
	g_loaded_tls = 0;
	return pthread_create(&g_worker_thread, 0, gate_worker, 0);
}

int gate_worker_state(void)
{
	return g_worker_state;
}

int gate_worker_tls(void)
{
	return g_loaded_tls;
}

int finish_gate_worker(volatile int *gate)
{
	*gate = 1;
	futex(gate, FUTEX_WAKE, 1);
	return pthread_join(g_worker_thread, 0);
}

// Hand off a borrowed handle while the main thread owns its only reference.
// The worker stays alive across unloads, so its DTV can contain an old block
// at the very same module index when it is asked to run again.
enum reload_phase { STARTING, IDLE, CHECK_TLS, STOP };
struct reload_gate
{
	int phase;
	void *handle;
	int (*get)(void);
	int result;
};

static void signal_phase(struct reload_gate *gate, int phase)
{
	__atomic_store_n(&gate->phase, phase, __ATOMIC_RELEASE);
	futex(&gate->phase, FUTEX_WAKE, 1);
}

static int wait_while(struct reload_gate *gate, int phase)
{
	int current;
	while ((current = __atomic_load_n(&gate->phase, __ATOMIC_ACQUIRE)) == phase)
	{
		futex(&gate->phase, FUTEX_WAIT, phase);
	}
	return current;
}

static int check_worker_tls(struct reload_gate *gate)
{
	// TLSDESC must be the first access on this thread after reload.
	if (gate->get() != 7) return 5;
	int *slot = dlsym(gate->handle, "g_tls");
	if (!slot || *slot != 7) return 6;
	*slot = 97;
	if (gate->get() != 97) return 7;
	return g_dtv_tls == 29 ? 0 : 8;
}

static void *reload_worker(void *arg)
{
	struct reload_gate *gate = arg;
	g_dtv_tls = 29;
	signal_phase(gate, IDLE);
	while (wait_while(gate, IDLE) == CHECK_TLS)
	{
		gate->result = check_worker_tls(gate);
		signal_phase(gate, IDLE);
	}
	return 0;
}

static int check_reload(struct reload_gate *gate)
{
	gate->handle = dlopen("libtls.so", RTLD_NOW);
	if (!gate->handle) return 1;
	// On this thread, make dlsym do the first stale-DTV lookup instead.
	int *slot = dlsym(gate->handle, "g_tls");
	gate->get = (int (*)(void))dlsym(gate->handle, "tls_get");
	void (*set)(int) = (void (*)(int))dlsym(gate->handle, "tls_set");
	if (!slot || !gate->get || !set) return 2;
	if (*slot != 7 || gate->get() != 7) return 3;
	set(73);
	if (*slot != 73) return 4;
	signal_phase(gate, CHECK_TLS);
	wait_while(gate, CHECK_TLS);
	if (gate->result) return gate->result;
	if (*slot != 73 || gate->get() != 73) return 9;
	if (dlclose(gate->handle) != 0) return 10;
	dlerror();
	if (dlopen("libtls.so", RTLD_NOW | RTLD_NOLOAD) || !dlerror()) return 11;
	return g_dtv_tls == 11 ? 0 : 12;
}

int dtv_reload_probe(int rounds)
{
	if (rounds <= 0 || rounds > 10000) return -1;
	struct reload_gate gate = { .phase = STARTING };
	unsigned long worker;
	g_dtv_tls = 11;
	if (pthread_create(&worker, 0, reload_worker, &gate) != 0) return -2;
	wait_while(&gate, STARTING);
	int result = 0;
	for (int round = 1; round <= rounds; ++round)
	{
		int failure = check_reload(&gate);
		if (failure)
		{
			result = round * 100 + failure;
			break;
		}
	}
	signal_phase(&gate, STOP);
	return pthread_join(worker, 0) == 0 ? result : -3;
}
