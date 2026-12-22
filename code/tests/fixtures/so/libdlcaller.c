// SPDX-License-Identifier: GPL-2.0-only
// This test needs a fixed dependency graph and calls ld-android.so directly.
// Host-provided function pointers separately exercise the public libdl wrappers.
#define __BIONIC_DEPRECATED_PAGE_SIZE_MACRO
#include <android/dlext.h>
#include <bits/page_size.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <linux/android/binder.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

// The bionic test header and loader declarations use C++ struct names.
typedef struct android_namespace_t android_namespace_t;
typedef struct dl_phdr_info dl_phdr_info;
#include <dlext_private.h>
#include "duckemu_loader_decls.h"

#define RESERVATION_SIZE (256 * 1024)
#define PHDR_MATCH 19

static void *g_handle;

typedef __typeof__(&dlopen) dl_open_fn;
typedef __typeof__(&dlsym) dl_symbol_fn;
typedef __typeof__(&dlerror) dl_error_fn;
typedef __typeof__(&dladdr) dl_address_fn;
typedef __typeof__(&dl_iterate_phdr) dl_iterate_fn;

// Clang's cross-DSO CFI type ID for int(void) (_ZTSFivE), taken from
// the __cfi_slowpath call in NDK 28.2's aarch64-linux-android35 IR.
const uint64_t cfi_probe_type = UINT64_C(194679795792225349);
uint64_t cfi_probe_record[4];
int cfi_probe_target(void);

// CFIShadow.h requires the aligned check to precede its callable target.
// Keep them in the same section even with -ffunction-sections.
__attribute__((visibility("default"), aligned(4096), section(".text.cfi_probe")))
void __cfi_check(uint64_t type, void *target, void *diagnostics)
{
	if (type != cfi_probe_type || target != (void *)cfi_probe_target) __builtin_trap();
	++cfi_probe_record[0];
	cfi_probe_record[1] = type;
	cfi_probe_record[2] = (uintptr_t)target;
	cfi_probe_record[3] = (uintptr_t)diagnostics;
}

__attribute__((section(".text.cfi_probe")))
int cfi_probe_target(void)
{
	return (int)cfi_probe_record[0];
}

int dlsym_scope_value(void)
{
	return 101;
}

// The host supplies the real ROM libdl entry points. The root's handle must
// search its dependency closure without including unrelated loaded modules.
int dependency_handle_checks(unsigned long open_address, unsigned long symbol_address,
	unsigned long error_address)
{
	dl_open_fn open = (dl_open_fn)open_address;
	dl_symbol_fn symbol = (dl_symbol_fn)symbol_address;
	dl_error_fn error = (dl_error_fn)error_address;
	error();
	void *unrelated = open("libplug.so", RTLD_NOW);
	if (unrelated == 0)
	{
		return 1;
	}
	int (*plugin)(void) = (int (*)(void))symbol(unrelated, "plugin_value");
	if (plugin == 0 || plugin() != 42)
	{
		return 2;
	}
	void *root = open("libdlcaller.so", RTLD_NOW);
	if (root == 0)
	{
		return 3;
	}
	int (*own)(void) = (int (*)(void))symbol(root, "dlsym_scope_value");
	if (own == 0 || own() != 101)
	{
		return 4;
	}
	int (*dependency)(int) = (int (*)(int))symbol(root, "b_add");
	if (dependency == 0)
	{
		return 5;
	}
	if (dependency(5) != 12)
	{
		return 6;
	}
	error();
	if (symbol(root, "plugin_value") != 0)
	{
		return 7;
	}
	char *message = error();
	if (message == 0 || *message == '\0' || error() != 0)
	{
		return 8;
	}
	if (symbol(root, "dependency_symbol_missing") != 0)
	{
		return 9;
	}
	message = error();
	if (message == 0 || *message == '\0' || error() != 0)
	{
		return 10;
	}
	return 0;
}

typedef int (*tls_atexit_fn)(void (*)(void *), void *, void *);
struct tls_dtor_probe
{
	tls_atexit_fn register_fn;
	unsigned record;
	void *liba;
	bool liba_first;
	int (*add)(int);
};

static void tls_group_dtor(void *arg)
{
	struct tls_dtor_probe *probe = arg;
	probe->record = probe->add(5);
}

static void *tls_group_worker(void *arg)
{
	struct tls_dtor_probe *probe = arg;
	const void *caller = __builtin_return_address(0);
	// b_add lies in libb, a DT_NEEDED of both liba and libdlcaller.
	void *dso = __loader_dlsym(probe->liba, "b_add", caller);
	probe->add = (int (*)(int))dso;
	if (!dso || probe->register_fn(tls_group_dtor, probe, dso)) return (void *)11;
	if (__loader_dlclose(probe->liba) || probe->record) return (void *)12;

	__loader_dlerror();
	void *held = __loader_dlopen("liba.so", RTLD_NOW | RTLD_NOLOAD, caller);
	if (!probe->liba_first) return !held && __loader_dlerror() ? 0 : (void *)13;
	if (held != probe->liba || __loader_dlclose(held)) return (void *)14;
	return 0;
}

static void *tls_dtor_worker(void *arg)
{
	struct tls_dtor_probe *probe = arg;
	const void *caller = __builtin_return_address(0);
	void *handle = __loader_dlopen("libtls.so", RTLD_NOW, caller);
	if (!handle) return (void *)1;
	int (*install)(tls_atexit_fn, unsigned *) =
		(int (*)(tls_atexit_fn, unsigned *))__loader_dlsym(handle, "tls_register_dtors", caller);
	if (!install || install(probe->register_fn, &probe->record)) return (void *)2;
	if (__loader_dlclose(handle) || probe->record) return (void *)3;

	// Both destructors still need this DSO, even without an explicit open.
	void *held = __loader_dlopen("libtls.so", RTLD_NOW | RTLD_NOLOAD, caller);
	if (held != handle) return (void *)4;
	if (__loader_dlclose(held) || probe->record) return (void *)5;
	return 0;
}

int tls_destructor_checks(__typeof__(&pthread_create) create, __typeof__(&pthread_join) join,
	tls_atexit_fn register_fn, void *liba, bool liba_first)
{
	struct tls_dtor_probe probe = { .register_fn = register_fn, .liba = liba, .liba_first = liba_first };
	pthread_t thread;
	if (create(&thread, 0, liba ? tls_group_worker : tls_dtor_worker, &probe)) return 6;
	void *status;
	if (join(thread, &status)) return 7;
	if (status) return (int)(uintptr_t)status;
	if (liba) return probe.record == 12 ? 0 : 15;
	// Two LIFO thread destructors read TLS values 2 and 1, then ELF fini appends 3.
	if (probe.record != 213) return 8;
	__loader_dlerror();
	if (__loader_dlopen("libtls.so", RTLD_NOW | RTLD_NOLOAD, __builtin_return_address(0))) return 9;
	return __loader_dlerror() ? 0 : 10;
}

int load_plugin(void)
{
	g_handle = __loader_dlopen("libplug.so", RTLD_NOW, __builtin_return_address(0));
	return g_handle != 0 ? 1 : 0;
}

int call_plugin_value(void)
{
	if (g_handle == 0)
	{
		return -1;
	}
	int (*fn)(void) = (int (*)(void))__loader_dlsym(g_handle,
		"plugin_value",
		__builtin_return_address(0));
	if (fn == 0)
	{
		return -2;
	}
	return fn();
}

// 1: the symbol lookup failed and left a dlerror message behind.
int lookup_missing(void)
{
	if (g_handle == 0)
	{
		return -1;
	}
	void *symbol = __loader_dlsym(g_handle, "plugin_missing", __builtin_return_address(0));
	if (symbol != 0)
	{
		return 0;
	}
	return __loader_dlerror() != 0 ? 1 : 0;
}

// 1: a failed dlopen returns NULL, dlerror reports it once and is then clear.
int open_missing(void)
{
	void *handle = __loader_dlopen("libnope.so", RTLD_NOW, __builtin_return_address(0));
	if (handle != 0)
	{
		return -1;
	}
	if (__loader_dlerror() == 0)
	{
		return -2;
	}
	if (__loader_dlerror() != 0)
	{
		return -3;
	}
	return 1;
}

// The original reference keeps the plugin live after closing the second.
int reload_same_handle(void)
{
	void *again = __loader_dlopen("libplug.so", RTLD_NOW, __builtin_return_address(0));
	if (again == 0 || again != g_handle)
	{
		return 0;
	}
	return __loader_dlclose(again) == 0;
}

static void *open_in_namespace(const char *name, android_namespace_t *namespace)
{
	const android_dlextinfo info = {
		.flags = ANDROID_DLEXT_USE_NAMESPACE,
		.library_namespace = namespace,
	};
	return __loader_android_dlopen_ext(name, RTLD_NOW, &info, __builtin_return_address(0));
}

struct module_path_query
{
	unsigned long base;
	const char *expected;
	const ElfW(Phdr) *phdr;
	unsigned int matches;
	int invalid;
};

static int same_text(const char *left, const char *right)
{
	return left && right && strcmp(left, right) == 0;
}

static int module_path_phdr(struct dl_phdr_info *info, unsigned long size, void *data)
{
	struct module_path_query *query = (struct module_path_query *)data;
	if (info->dlpi_addr == query->base)
	{
		++query->matches;
		query->phdr = info->dlpi_phdr;
		query->invalid = size < sizeof(*info) || info->dlpi_phdr == 0 || info->dlpi_phnum == 0 ||
			!same_text(info->dlpi_name, query->expected);
	}
	return 0;
}

// These addresses enter the public ROM libdl wrappers before __loader_*.
// observed carries the actual base and auxiliary PHDR address back to the host.
int module_path_check(unsigned long address_fn, unsigned long iterate_fn, const void *address,
	const char *expected, unsigned long *observed)
{
	dl_address_fn dl_address = (dl_address_fn)address_fn;
	dl_iterate_fn iterate = (dl_iterate_fn)iterate_fn;
	Dl_info info;
	if (!dl_address(address, &info))
	{
		return 1;
	}
	const int filename_matches = same_text(info.dli_fname, expected);
	struct module_path_query query = { .base = (unsigned long)info.dli_fbase, .expected = expected };
	iterate(module_path_phdr, &query);
	observed[0] = query.base;
	observed[1] = (unsigned long)query.phdr;
	if (!filename_matches)
	{
		return 2;
	}
	return query.matches == 1 && !query.invalid ? 0 : 3;
}

struct module_lifetime_query
{
	struct module_path_query path;
	unsigned long address_fn;
	unsigned long iterate_fn;
	unsigned int errors;
	unsigned int matches;
};

static int module_lifetime_phdr(struct dl_phdr_info *info, unsigned long size, void *data)
{
	struct module_lifetime_query *query = data;
	if (info->dlpi_addr != query->path.base)
	{
		return 0;
	}
	++query->matches;
	if (size < sizeof(*info))
	{
		query->errors |= 32;
		return 0;
	}
	const struct dl_phdr_info saved = *info;
	dl_address_fn dl_address = (dl_address_fn)query->address_fn;
	dl_iterate_fn iterate = (dl_iterate_fn)query->iterate_fn;
	Dl_info other;
	struct module_path_query inner = { .base = query->path.base, .expected = query->path.expected };
	if (!dl_address((void *)query->address_fn, &other) || iterate(module_path_phdr, &inner) != 0 ||
		inner.matches != 1 || inner.invalid)
	{
		query->errors |= 32;
	}
	if (!dl_address((void *)query->address_fn, &other))
	{
		query->errors |= 32;
	}
	__loader_dlerror();
	if (__loader_dlopen("loader-lifetime-missing.so", RTLD_NOW, __builtin_return_address(0)) != 0 ||
		__loader_dlerror() == 0 || __loader_dlerror() != 0)
	{
		query->errors |= 64;
	}
	if (saved.dlpi_addr != info->dlpi_addr || saved.dlpi_name != info->dlpi_name || saved.dlpi_phdr != info->dlpi_phdr ||
		saved.dlpi_phnum != info->dlpi_phnum || saved.dlpi_adds != info->dlpi_adds || saved.dlpi_subs != info->dlpi_subs ||
		saved.dlpi_tls_modid != info->dlpi_tls_modid || saved.dlpi_tls_data != info->dlpi_tls_data)
	{
		query->errors |= 8;
	}
	if (!same_text(saved.dlpi_name, query->path.expected))
	{
		query->errors |= 16;
	}
	return 0;
}

// Return independent failure bits for saved dladdr strings and a live outer
// callback frame across a second dladdr, nested iterate, and dlerror.
int module_string_lifetime_check(unsigned long address_fn, unsigned long iterate_fn,
	const void *address, const char *expected)
{
	dl_address_fn dl_address = (dl_address_fn)address_fn;
	dl_iterate_fn iterate = (dl_iterate_fn)iterate_fn;
	Dl_info info, other;
	if (!dl_address(address, &info) || !same_text(info.dli_fname, expected) || info.dli_sname == 0)
	{
		return 1;
	}
	const char *saved_filename = info.dli_fname;
	const char *saved_symbol = info.dli_sname;
	char symbol_name[256];
	if (strlcpy(symbol_name, saved_symbol, sizeof(symbol_name)) >= sizeof(symbol_name))
	{
		return 1;
	}
	struct module_lifetime_query query = {
		.path = { .base = (unsigned long)info.dli_fbase, .expected = expected },
		.address_fn = address_fn,
		.iterate_fn = iterate_fn,
	};
	if (!dl_address((void *)address_fn, &other))
	{
		return 1;
	}
	if (!same_text(saved_filename, expected) || !same_text(saved_symbol, symbol_name))
	{
		query.errors |= 2;
	}
	if (iterate(module_lifetime_phdr, &query) != 0 || query.matches != 1)
	{
		query.errors |= 32;
	}
	if (!same_text(saved_filename, expected) || !same_text(saved_symbol, symbol_name))
	{
		query.errors |= 4;
	}
	return (int)query.errors;
}

struct module_iteration_depth
{
	unsigned long iterate_fn;
	unsigned int callbacks;
};

static int module_iteration_recurse(struct dl_phdr_info *info, unsigned long size, void *data)
{
	(void)info;
	(void)size;
	struct module_iteration_depth *query = data;
	if (++query->callbacks == 40)
	{
		return 99;
	}
	dl_iterate_fn iterate = (dl_iterate_fn)query->iterate_fn;
	return iterate(module_iteration_recurse, query);
}

// The runtime's bounded nested guest-call stack must report its failure,
// then release every callback frame so another iteration can run normally.
int module_iteration_failure_check(unsigned long iterate_fn)
{
	dl_iterate_fn iterate = (dl_iterate_fn)iterate_fn;
	struct module_iteration_depth query = { .iterate_fn = iterate_fn };
	__loader_dlerror();
	const int result = iterate(module_iteration_recurse, &query);
	char *message = __loader_dlerror();
	return result == -1 && query.callbacks > 0 && query.callbacks < 40 &&
		message != 0 && *message != '\0' && __loader_dlerror() == 0 ? 0 : 1;
}

unsigned long module_path_plugin(unsigned long index)
{
	android_namespace_t *namespace = __loader_android_get_exported_namespace(index == 1 ? "shared" : "probe");
	void *handle = open_in_namespace("libplug.so", namespace);
	if (index == 2 && open_in_namespace("/probe/lib64/libcanonical-alias.so", namespace) != handle)
	{
		return 0;
	}
	if (index == 3)
	{
		const android_dlextinfo info = {
			.flags = ANDROID_DLEXT_USE_NAMESPACE | ANDROID_DLEXT_FORCE_LOAD,
			.library_namespace = namespace,
		};
		handle = __loader_android_dlopen_ext("/probe/lib64/libplug.so", RTLD_NOW, &info,
			__builtin_return_address(0));
	}
	int (*value)(void) = handle ?
		(int (*)(void))__loader_dlsym(handle, "plugin_value", __builtin_return_address(0)) : 0;
	return value != 0 && value() == 42 ? (unsigned long)value : 0;
}

// Return the first failed check so the host can identify the failing policy.
int namespace_checks(void)
{
	android_namespace_t *probe = __loader_android_get_exported_namespace("probe");
	android_namespace_t *shared = __loader_android_get_exported_namespace("shared");
	if (probe == 0 || shared == 0 || probe == shared ||
	    __loader_android_get_exported_namespace("probe") != probe)
	{
		return 1;
	}
	if (__loader_android_get_exported_namespace("hidden") != 0 ||
	    __loader_android_get_exported_namespace("missing") != 0)
	{
		return 2;
	}

	void *plugin = open_in_namespace("libplug.so", probe);
	if (plugin == 0)
	{
		return 3;
	}
	int (*value)(void) = (int (*)(void))__loader_dlsym(plugin, "plugin_value",
		__builtin_return_address(0));
	if (value == 0 || value() != 42)
	{
		return 4;
	}

	void *linked = open_in_namespace("libb.so", probe);
	if (linked == 0)
	{
		return 5;
	}
	int (*add)(int) = (int (*)(int))__loader_dlsym(linked, "b_add", __builtin_return_address(0));
	if (add == 0 || add(5) != 12 || open_in_namespace("libb.so", shared) != linked)
	{
		return 6;
	}

	if (open_in_namespace("libvfsraw.so", probe) != 0 || __loader_dlerror() == 0)
	{
		return 7;
	}
	if (open_in_namespace("/shared/lib64/libvfsraw.so", probe) != 0 || __loader_dlerror() == 0)
	{
		return 8;
	}
	if (open_in_namespace("libvfsraw.so", shared) == 0)
	{
		return 9;
	}
	if (open_in_namespace("libvfsraw.so", probe) != 0 || __loader_dlerror() == 0)
	{
		return 10;
	}
	void *other_plugin = open_in_namespace("libplug.so", shared);
	if (other_plugin == 0 || other_plugin == plugin)
	{
		return 11;
	}
	if (open_in_namespace("libalias.so", probe) != 0 || __loader_dlerror() == 0)
	{
		return 12;
	}
	return 0;
}

int classloader_namespace_checks(void)
{
	android_namespace_t *app = __loader_android_create_namespace("classloader", 0, "/probe/lib64/",
		ANDROID_NAMESPACE_TYPE_ISOLATED, "/data/app/package/", 0, __builtin_return_address(0));
	if (app == 0 || __loader_android_get_exported_namespace("classloader") != 0)
	{
		return 1;
	}
	if (open_in_namespace("libb.so", app) != 0 || __loader_dlerror() == 0)
	{
		return 2;
	}
	if (__loader_android_link_namespaces(0, 0, "libb.so") || __loader_dlerror() == 0 ||
	    !__loader_android_link_namespaces(app, 0, "libb.so"))
	{
		return 3;
	}
	void *linked = open_in_namespace("libb.so", app);
	int (*add)(int) = linked ? (int (*)(int))__loader_dlsym(linked, "b_add", __builtin_return_address(0)) : 0;
	if (add == 0 || add(5) != 12)
	{
		return 4;
	}
	// A loaded direct export wins over an unopened file in the app directory.
	android_namespace_t *shared = __loader_android_get_exported_namespace("shared");
	void *exported = shared ? open_in_namespace("libplug.so", shared) : 0;
	if (exported == 0 || !__loader_android_link_namespaces(app, shared, "libplug.so") ||
	    open_in_namespace("libvfsraw.so", app) != 0 || __loader_dlerror() == 0)
	{
		return 7;
	}
	void *plugin = open_in_namespace("libplug.so", app);
	if (plugin != exported)
	{
		return 8;
	}
	// A path selects the private file. Its loaded SONAME then takes precedence.
	void *local = open_in_namespace("/probe/lib64/libplug.so", app);
	if (local == 0 || local == exported || open_in_namespace("libplug.so", app) != local)
	{
		return 9;
	}
	int (*value)(void) = plugin ?
		(int (*)(void))__loader_dlsym(plugin, "plugin_value", __builtin_return_address(0)) : 0;
	if (value == 0 || value() != 42 || open_in_namespace("/data/app/package/lib/libvfsraw.so", app) == 0)
	{
		return 5;
	}
	if (open_in_namespace("/system/lib64/libvfsraw.so", app) != 0 || __loader_dlerror() == 0 ||
	    open_in_namespace("libalias.so", app) != 0 || __loader_dlerror() == 0)
	{
		return 6;
	}
	return 0;
}

long module_path_read_maps(char *buffer, unsigned long capacity)
{
	const long fd = syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
	if (fd < 0)
	{
		return -errno;
	}
	unsigned long used = 0;
	ssize_t count = 0;
	while (used < capacity && (count = read(fd, buffer + used, capacity - used)) > 0)
	{
		used += (unsigned long)count;
	}
	const long result = count < 0 ? -errno : used == capacity ? -1 : (long)used;
	syscall(SYS_close, fd);
	return result;
}

static void *reserve_pages(void)
{
	long mapped = syscall(SYS_mmap, 0, RESERVATION_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	return mapped > 0 ? (void *)mapped : 0;
}

static void *open_reserved(android_namespace_t *namespace, void *begin, unsigned long size)
{
	const android_dlextinfo info = {
		.flags = ANDROID_DLEXT_USE_NAMESPACE | ANDROID_DLEXT_FORCE_LOAD | ANDROID_DLEXT_RESERVED_ADDRESS,
		.reserved_addr = begin,
		.reserved_size = size,
		.library_namespace = namespace,
	};
	return __loader_android_dlopen_ext("/probe/lib64/libplug.so", RTLD_NOW, &info, __builtin_return_address(0));
}

static int reservation_phdr(struct dl_phdr_info *info, unsigned long size, void *data)
{
	const unsigned long begin = (unsigned long)data;
	if (info->dlpi_addr != begin || size < sizeof(*info) || info->dlpi_phdr == 0)
	{
		return 0;
	}
	unsigned int loads = 0;
	for (unsigned int i = 0; i < info->dlpi_phnum; ++i)
	{
		const ElfW(Phdr) *segment = &info->dlpi_phdr[i];
		if (segment->p_type != PT_LOAD)
		{
			continue;
		}
		const unsigned long start = info->dlpi_addr + segment->p_vaddr;
		if ((loads == 0 && start != begin) || start < begin || start >= begin + RESERVATION_SIZE ||
		    segment->p_memsz > begin + RESERVATION_SIZE - start || segment->p_filesz > segment->p_memsz)
		{
			return 0;
		}
		++loads;
	}
	return loads >= 2 ? PHDR_MATCH : 0;
}

// ART forces a new OAT mapping into a PROT_NONE reservation, then inspects it.
int reserved_address_checks(void)
{
	android_namespace_t *probe = __loader_android_get_exported_namespace("probe");
	void *existing = open_in_namespace("libplug.so", probe);
	void *begin = reserve_pages();
	if (probe == 0 || existing == 0 || begin == 0)
	{
		return 1;
	}
	if (open_reserved(probe, begin, PAGE_SIZE) != 0 || __loader_dlerror() == 0)
	{
		return 2;
	}
	void *loaded = open_reserved(probe, begin, RESERVATION_SIZE);
	if (loaded == 0 || loaded == existing)
	{
		return 3;
	}
	int (*value)(void) = (int (*)(void))__loader_dlsym(loaded, "plugin_value", __builtin_return_address(0));
	if (value == 0 || value() != 42)
	{
		return 4;
	}
	if (__loader_dl_iterate_phdr(reservation_phdr, begin) != PHDR_MATCH)
	{
		return 5;
	}

	void *partial = reserve_pages();
	if (partial == 0)
	{
		return 6;
	}
	volatile unsigned long *occupied = (volatile unsigned long *)((unsigned long)partial + PAGE_SIZE);
	if (mprotect((void *)occupied, PAGE_SIZE, PROT_READ | PROT_WRITE) != 0)
	{
		return 7;
	}
	const unsigned long sentinel = 0x123456789ABCDEF0UL;
	*occupied = sentinel;
	if (open_reserved(probe, partial, RESERVATION_SIZE) != 0 || __loader_dlerror() == 0 ||
	    *occupied != sentinel)
	{
		return 8;
	}
	return 0;
}

static int try_close_in_callback(struct dl_phdr_info *info, unsigned long size, void *handle)
{
	(void)info;
	(void)size;
	// A balanced reopen is safe. Releasing the last reference would
	// invalidate the program headers borrowed by the ongoing traversal.
	void *self = __loader_dlopen("libdlcaller.so", RTLD_NOW | RTLD_NOLOAD, __builtin_return_address(0));
	if (!self || __loader_dlclose(self) != 0) return -1;
	__loader_dlerror();
	return __loader_dlclose(handle) == -1 && __loader_dlerror() ? 1 : -1;
}

// Run with libdl's CFI table published. A stale entry blocks reuse of this
// exact address even if the old handle has already disappeared.
int reopen_reserved(void)
{
	android_namespace_t *probe = __loader_android_get_exported_namespace("probe");
	void *begin = reserve_pages();
	if (!probe || !begin) return 1;
	for (unsigned round = 0; round < 2; ++round)
	{
		void *handle = open_reserved(probe, begin, RESERVATION_SIZE);
		if (!handle) return 2 + 10 * round;
		if (__loader_dl_iterate_phdr(reservation_phdr, begin) != PHDR_MATCH) return 3;
		if (__loader_dl_iterate_phdr(try_close_in_callback, handle) != 1) return 4;
		int (*value)(void) = (int (*)(void))__loader_dlsym(handle, "plugin_value", __builtin_return_address(0));
		if (!value || value() != 42) return 5;
		if (__loader_dlclose(handle) != 0) return 6;
		if (__loader_dl_iterate_phdr(reservation_phdr, begin) != 0) return 7;
	}
	return 0;
}

// A command and the transaction data behind it, as the driver reads them.
struct binder_command
{
	unsigned int command;
	struct binder_transaction_data data;
} __attribute__((packed));

// /dev/binder answers the driver's control ioctls, hands a transaction to a
// looper thread of this process and carries the reply back.
int binder_device_checks(void)
{
	long fd = syscall(SYS_openat, AT_FDCWD, "/dev/binder", O_RDWR, 0);
	if (fd < 0)
	{
		return 1;
	}
	struct binder_version version = { 0 };
	if (syscall(SYS_ioctl, fd, BINDER_VERSION, &version) != 0 ||
		version.protocol_version != BINDER_CURRENT_PROTOCOL_VERSION)
	{
		return 2;
	}
	void *region = (void *)syscall(SYS_mmap, 0, PAGE_SIZE, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0);
	if (region == MAP_FAILED || region == 0 || *(volatile unsigned char *)region != 0)
	{
		return 3;
	}

	// Without a context manager, handle 0 is dead and any other handle invalid.
	// The driver consumes every command and answers with a return command.
	struct binder_command call = { .command = BC_TRANSACTION };
	unsigned int read_buffer[32] = { 0 };
	struct binder_write_read request = {
		.write_size = sizeof(call),
		.write_consumed = 0,
		.read_size = sizeof(read_buffer),
		.read_consumed = 0,
		.write_buffer = (binder_uintptr_t)&call,
		.read_buffer = (binder_uintptr_t)read_buffer,
	};
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0)
	{
		return 4;
	}
	if (request.write_consumed != sizeof(call) || request.read_consumed != sizeof(read_buffer[0]) ||
		read_buffer[0] != BR_DEAD_REPLY)
	{
		return 5;
	}
	call.data.target.handle = 1;
	read_buffer[0] = 0;
	request.write_consumed = 0;
	request.read_consumed = 0;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0)
	{
		return 6;
	}
	if (request.write_consumed != sizeof(call) || request.read_consumed != sizeof(read_buffer[0]) ||
		read_buffer[0] != BR_FAILED_REPLY)
	{
		return 7;
	}

	// A refcount command for a ref that does not exist is consumed without a reply.
	unsigned int refcount[2] = { BC_INCREFS, 0 };
	request.write_size = sizeof(refcount);
	request.write_consumed = 0;
	request.read_size = 0;
	request.read_consumed = 0;
	request.write_buffer = (binder_uintptr_t)refcount;
	request.read_buffer = 0;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0 ||
		request.write_consumed != sizeof(refcount) || request.read_consumed != 0)
	{
		return 8;
	}

	// A BC_TRANSACTION with the wrong payload size is refused.
	unsigned int unknown[1] = { _IOW('c', _IOC_NR(BC_TRANSACTION), binder_uintptr_t) };
	request.write_size = sizeof(unknown);
	request.write_consumed = 0;
	request.write_buffer = (binder_uintptr_t)unknown;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != -1 || errno != EINVAL)
	{
		return 9;
	}
	if (syscall(SYS_ioctl, fd, 0x12345678, 0) != -1 || errno != ENOTTY)
	{
		return 10;
	}

	// This process becomes the service manager; a second attempt is refused.
	if (syscall(SYS_ioctl, fd, BINDER_SET_CONTEXT_MGR, 0) != 0)
	{
		return 11;
	}
	if (syscall(SYS_ioctl, fd, BINDER_SET_CONTEXT_MGR, 0) != -1 || errno != EBUSY)
	{
		return 12;
	}

	// A transaction to handle 0 reaches the context manager. No looper has taken
	// it yet, so the sender's read answers BR_TRANSACTION_COMPLETE.
	unsigned int payload[2] = { 0x11223344, 0x55667788 };
	call.data.target.handle = 0;
	call.data.code = 0x5f504e47UL;
	call.data.data_size = sizeof(payload);
	call.data.data.ptr.buffer = (binder_uintptr_t)payload;
	call.data.data.ptr.offsets = 0;
	read_buffer[0] = 0;
	request.write_size = sizeof(call);
	request.write_consumed = 0;
	request.read_size = sizeof(read_buffer);
	request.read_consumed = 0;
	request.write_buffer = (binder_uintptr_t)&call;
	request.read_buffer = (binder_uintptr_t)read_buffer;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0 ||
		request.read_consumed != sizeof(read_buffer[0]) || read_buffer[0] != BR_TRANSACTION_COMPLETE)
	{
		return 13;
	}

	// The same thread enters the looper and reads the transaction the process
	// queued. Its data lives in the driver's mapped region.
	unsigned int enter[1] = { BC_ENTER_LOOPER };
	request.write_size = sizeof(enter);
	request.write_consumed = 0;
	request.read_consumed = 0;
	request.write_buffer = (binder_uintptr_t)enter;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0 ||
		request.read_consumed != sizeof(struct binder_command) ||
		read_buffer[0] != BR_TRANSACTION)
	{
		return 14;
	}
	struct binder_transaction_data served;
	memcpy(&served, &read_buffer[1], sizeof(served));
	if (served.target.ptr != 0 || served.cookie != 0 || served.code != call.data.code ||
		served.data_size != sizeof(payload) || served.offsets_size != 0 ||
		served.data.ptr.buffer < (binder_uintptr_t)region ||
		served.data.ptr.buffer + served.data_size > (binder_uintptr_t)region + PAGE_SIZE ||
		*(unsigned int *)served.data.ptr.buffer != payload[0] ||
		((unsigned int *)served.data.ptr.buffer)[1] != payload[1])
	{
		return 15;
	}

	// The reply goes back to the sender and the serving thread frees the
	// transaction's buffer. Without a read on this call, the two return commands
	// it produced wait for the next one.
	unsigned int reply_payload[1] = { 0x0a0b0c0d };
	struct
	{
		struct binder_command reply;
		unsigned int free_command;
		binder_uintptr_t buffer;
	} __attribute__((packed)) answer = { 0 };
	answer.reply.command = BC_REPLY;
	answer.reply.data.data_size = sizeof(reply_payload);
	answer.reply.data.data.ptr.buffer = (binder_uintptr_t)reply_payload;
	answer.free_command = BC_FREE_BUFFER;
	answer.buffer = served.data.ptr.buffer;
	request.write_size = sizeof(answer);
	request.write_consumed = 0;
	request.read_size = 0;
	request.read_consumed = 0;
	request.write_buffer = (binder_uintptr_t)&answer;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0 ||
		request.write_consumed != sizeof(answer) || request.read_consumed != 0)
	{
		return 16;
	}

	// The next read answers the reply to this thread and carries the reply to
	// the sender, in that order.
	read_buffer[0] = 0;
	read_buffer[1] = 0;
	request.write_size = 0;
	request.read_size = sizeof(read_buffer);
	request.read_consumed = 0;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0 ||
		request.read_consumed != sizeof(read_buffer[0]) + sizeof(struct binder_command) ||
		read_buffer[0] != BR_TRANSACTION_COMPLETE || read_buffer[1] != BR_REPLY)
	{
		return 17;
	}
	struct binder_transaction_data replied;
	memcpy(&replied, &read_buffer[2], sizeof(replied));
	if (replied.data_size != sizeof(reply_payload) ||
		replied.data.ptr.buffer < (binder_uintptr_t)region ||
		*(unsigned int *)replied.data.ptr.buffer != reply_payload[0])
	{
		return 18;
	}

	// The sender frees the reply's buffer and the thread leaves the looper.
	struct
	{
		unsigned int command;
		binder_uintptr_t buffer;
	} __attribute__((packed)) leave = { BC_FREE_BUFFER, replied.data.ptr.buffer };
	request.write_size = sizeof(leave);
	request.write_consumed = 0;
	request.read_size = 0;
	request.read_consumed = 0;
	request.write_buffer = (binder_uintptr_t)&leave;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0 ||
		request.write_consumed != sizeof(leave))
	{
		return 19;
	}
	unsigned int exit_looper[1] = { BC_EXIT_LOOPER };
	request.write_size = sizeof(exit_looper);
	request.write_consumed = 0;
	request.write_buffer = (binder_uintptr_t)exit_looper;
	if (syscall(SYS_ioctl, fd, BINDER_WRITE_READ, &request) != 0)
	{
		return 20;
	}
	if (syscall(SYS_close, fd) != 0)
	{
		return 21;
	}
	return 0;
}
