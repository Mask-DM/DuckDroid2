// SPDX-License-Identifier: GPL-2.0-only
// Android 15 linker_soinfo.cpp passes argc, argv and envp to both callbacks.
struct arguments {
    int argc;
    char **argv;
    char **envp;
};

static struct arguments init_args, array_args;
static unsigned calls;

void record_init(int argc, char **argv, char **envp)
{
    init_args = (struct arguments){argc, argv, envp};
    ++calls;
}

static void record_array(int argc, char **argv, char **envp)
{
    if (calls == 1) array_args = (struct arguments){argc, argv, envp};
    ++calls;
}

__attribute__((used, section(".init_array")))
static void (*const init_slot)(int, char **, char **) = record_array;

int check_constructor_args(int argc, char **argv, char **envp)
{
    return calls == 2 &&
           init_args.argc == argc && init_args.argv == argv && init_args.envp == envp &&
           array_args.argc == argc && array_args.argv == argv && array_args.envp == envp;
}
