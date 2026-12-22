// SPDX-License-Identifier: GPL-2.0-only
#include <dlfcn.h>
#include <stdint.h>

typedef int (*check_args)(int, char **, char **);
extern int check_constructor_args(int argc, char **argv, char **envp);

// Capture the original process stack before a compiler-generated prologue.
__asm__(".text\n.global _start\n_start:\n"
        "mov x0, sp\nbl check_entry\nmov x8, #93\nsvc #0\n"); // exit

int check_entry(const uintptr_t *stack)
{
    const int argc = (int)stack[0];
    if (argc != 3) return __LINE__;
    char **argv = (char **)(stack + 1);
    char **envp = argv + argc + 1;
    if (!argv[0] || !argv[1] || !argv[2] || argv[argc] || !envp[0] || envp[1]) return __LINE__;

    // Keep both verdicts even if the startup dependency received bad arguments.
    int status = check_constructor_args(argc, argv, envp) ? 0 : 1;
    void *handle = dlopen("libctor_late.so", RTLD_NOW);
    if (!handle) return __LINE__;
    check_args late = (check_args)dlsym(handle, "check_constructor_args");
    if (!late || late == check_constructor_args) return __LINE__;
    if (!late(argc, argv, envp)) status |= 2;
    return status;
}
