// SPDX-License-Identifier: GPL-2.0-only
// ARM64, no libc. Hold sibling B and grandchild G at separate pipe barriers
// while child A creates a thread. Re-enter this ELF to test exec inheritance.
typedef unsigned long word;
enum { MPROTECT = 226, DUP3 = 24, PIPE2 = 59, READ = 63, WRITE = 64, EXIT_GROUP = 94,
       GETPID = 172, GETPPID = 173, GETTID = 178, CLONE = 220, EXECVE = 221, WAIT4 = 260 };
enum { SIGCHLD = 17, CHILD_REPORT = 81 };

static inline long call5(long number, word a, word b, word c, word d, word e)
{
    register word x0 __asm__("x0") = a;
    register word x1 __asm__("x1") = b;
    register word x2 __asm__("x2") = c;
    register word x3 __asm__("x3") = d;
    register word x4 __asm__("x4") = e;
    register word x8 __asm__("x8") = number;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
    return (long)x0;
}

static inline long call(long number, word a, word b, word c, word d)
{
    return call5(number, a, b, c, d, 0);
}

static __attribute__((noreturn)) void finish(long code)
{
    call(EXIT_GROUP, code, 0, 0, 0);
    __builtin_unreachable();
}

static void make_pair(int pair[2])
{
    if (call(PIPE2, (word)pair, 0, 0, 0)) finish(10);
}

static long receive(int fd)
{
    long value;
    if (call(READ, fd, (word)&value, sizeof(value), 0) != sizeof(value)) finish(11);
    return value;
}

static void send(int fd, long value)
{
    if (call(WRITE, fd, (word)&value, sizeof(value), 0) != sizeof(value)) finish(12);
}

static int join(long pid)
{
    int status = 0;
    if (call(WAIT4, pid, (word)&status, 0, 0) != pid || (status & 127)) finish(13);
    return status >> 8;
}

static void report(const char *name, long value)
{
    char text[48];
    int end = 0;
    while (*name) text[end++] = *name++;
    text[end++] = '\t';
    int start = end;
    do { text[end++] = '0' + value % 10; value /= 10; } while (value);
    for (int i = start, j = end - 1; i < j; ++i, --j) {
        char temp = text[i]; text[i] = text[j]; text[j] = temp;
    }
    text[end++] = '\n';
    if (call(WRITE, 1, (word)text, end, 0) != end) finish(14);
}

// The child returns from clone with a new stack. It only reports its TID
// and exits, without running a C epilogue on its parent's frame.
static long spawn_thread(int fd, word tid_address)
{
    static _Alignas(16) char stack[4096];
    register long x0 __asm__("x0") = 0x10900; // CLONE_THREAD | CLONE_SIGHAND | CLONE_VM
    register char *x1 __asm__("x1") = stack + sizeof(stack);
    if (tid_address) x0 |= 0x01100000; // CLONE_PARENT_SETTID | CLONE_CHILD_SETTID
    register word x2 __asm__("x2") = tid_address;
    register word x4 __asm__("x4") = tid_address;
    register long x5 __asm__("x5") = fd;
    __asm__ volatile(
        "mov x8, #220\n svc #0\n cbnz x0, 1f\n"
        "mov x8, #178\n svc #0\n str x0, [sp, #-16]!\n"
        "mov x0, x5\n mov x1, sp\n mov x2, #8\n mov x8, #64\n svc #0\n"
        "mov x0, #0\n mov x8, #93\n svc #0\n1:"
        : "+r"(x0), "+r"(x1), "+r"(x2) : "r"(x4), "r"(x5) : "x8", "memory");
    return x0;
}

// A TID store is local to the specified address space. Test both a
// missing address and a mapped read-only page, plus the writable control.
static void check_tid_stores(void)
{
    static _Alignas(4096) volatile int page[1024];
    page[0] = page[1] = 7;
    if (call(MPROTECT, (word)page, sizeof(page), 1, 0)) finish(50);
    int errors = 0;
    for (int i = 0; i < 5; i++) {
        volatile int parent = 0, child = 0;
        word p = (i == 1 || i == 4) ? 1 : i == 3 ? (word)page : (word)&parent;
        word c = i == 2 ? 1 : i == 3 ? (word)page : (word)&child;
        word flags = 0x00100000 | SIGCHLD; // CLONE_PARENT_SETTID
        if (i != 4) flags |= 0x01000000; // CLONE_CHILD_SETTID
        long pid = call5(CLONE, flags, 0, p, 0, i == 4 ? 0 : c);
        if (!pid) {
            long expect = i < 2 ? call(GETPID, 0, 0, 0, 0) : 0;
            finish(parent || child != expect || (i == 3 && page[0] != 7) ? 51 : 0);
        }
        int status = pid < 0 ? 52 : join(pid);
        long expect = i == 0 || i == 2 ? pid : 0;
        if (parent != expect || child || (i == 3 && page[0] != 7)) status = 53;
        report(i == 0 ? "writable" : i == 1 ? "invalid_parent" :
               i == 2 ? "invalid_child" : i == 3 ? "readonly" : "parent_only", status);
        errors += status != 0;
    }
    int thread[2];
    make_pair(thread);
    long tid = spawn_thread(thread[1], (word)&page[1]);
    if (tid < 0 || receive(thread[0]) != tid) finish(55);
    report("thread_readonly", page[1] != 7);
    finish(errors || page[1] != 7 ? 54 : 0);
}

static void branch(void)
{
    int gate[2], thread[2];
    make_pair(gate);
    make_pair(thread);
    long a = call(GETPID, 0, 0, 0, 0);
    if (a != call(GETTID, 0, 0, 0, 0)) finish(20);
    long g = call(CLONE, SIGCHLD, 0, 0, 0);
    if (g < 0) finish(21);
    if (!g) {
        long self = receive(gate[0]);
        finish(call(GETPPID, 0, 0, 0, 0) != a || call(GETPID, 0, 0, 0, 0) != self ||
               call(GETTID, 0, 0, 0, 0) != self ? 22 : 0);
    }
    long t = spawn_thread(thread[1], 0);
    if (t < 0 || receive(thread[0]) != t) finish(23);
    send(gate[1], g);
    if (join(g)) finish(24);
    send(CHILD_REPORT, a);
    send(CHILD_REPORT, call(GETPPID, 0, 0, 0, 0));
    send(CHILD_REPORT, g);
    send(CHILD_REPORT, t);
    finish(0);
}

__asm__(".text\n.global _start\n_start:\n mov x0, sp\n b check_tree\n");
void check_tree(word *sp)
{
    if (sp[0] == 3) {
        if (sp[5] != 0) finish(37); // empty environment after exec
        branch();
    }
    static const char path[] = "./10_task_tree.elf";
    if (sp[0] == 0 || (sp[0] == 1 && !*(const char *)sp[1])) {
        report("argc", sp[0]);
        if (sp[0] != 1 || sp[2] || sp[3]) finish(38);
        for (word *aux = sp + 4; aux[0]; aux += 2) {
            if (aux[0] != 31) continue; // AT_EXECFN
            const char *file = (const char *)aux[1];
            for (word i = 0; i < sizeof(path); i++)
                if (!file || file[i] != path[i]) finish(42);
            report("execfn_match", 1);
            finish(0);
        }
        finish(43);
    }
    if (sp[0] == 2 && *(const char *)sp[2] != 'e') {
        const char mode = *(const char *)sp[2];
        if (mode == 't') check_tid_stores();
        if (mode == 'x') finish(44); // an invalid envp was accepted
        if (mode == 'b' || mode == 'g') {
            static _Alignas(4096) char guard[4096];
            const char *argv[] = { (const char *)sp[1], "x", 0 };
            const char *env[] = { "FAIL=1", 0 }; // unexpected exec fails the empty env check
            if (mode == 'g' && call(MPROTECT, (word)guard, sizeof(guard), 0, 0)) finish(45);
            word invalid = mode == 'b' ? 1 : (word)guard;
            long bad_env = call(EXECVE, sp[1], (word)argv, invalid, 0);
            long bad_argv = call(EXECVE, sp[1], invalid, (word)env, 0);
            if (bad_env != -14 || bad_argv != -14) finish(39);
            report("efault_count", 2);
            finish(0);
        }
        const word terminator = 0;
        call(EXECVE, (word)path, mode == 'n' ? 0 : (word)&terminator, 0, 0);
        finish(41);
    }
    int start[2], hold[2], reply[2];
    make_pair(start);
    make_pair(hold);
    make_pair(reply);
    long root = call(GETPID, 0, 0, 0, 0);
    if (call(GETTID, 0, 0, 0, 0) != root) finish(46);
    long a = call(CLONE, SIGCHLD, 0, 0, 0);
    if (a < 0) finish(30);
    if (!a) {
        receive(start[0]);
        if (call(DUP3, reply[1], CHILD_REPORT, 0, 0) != CHILD_REPORT) finish(31);
        if (sp[0] == 2) {
            const char *argv[] = { (const char *)sp[1], "after", "exec", 0 };
            call(EXECVE, sp[1], (word)argv, 0, 0);
            finish(32);
        }
        branch();
    }
    long b = call(CLONE, SIGCHLD, 0, 0, 0);
    if (b < 0) finish(33);
    if (!b) {
        long self = receive(hold[0]);
        finish(call(GETPPID, 0, 0, 0, 0) != root || call(GETPID, 0, 0, 0, 0) != self ||
               call(GETTID, 0, 0, 0, 0) != self ? 34 : 0);
    }
    send(start[1], 1);
    int status = join(a);
    send(hold[1], b);
    if (join(b)) finish(35);
    if (status) finish(status);
    if (receive(reply[0]) != a || receive(reply[0]) != root) finish(36);
    long g = receive(reply[0]);
    long t = receive(reply[0]);
    report("root", root);
    report("child_a", a);
    report("child_b", b);
    report("grandchild", g);
    report("worker_tid", t);
    long ids[] = {root, a, b, g, t};
    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < i; ++j)
            if (ids[i] == ids[j]) finish(40);
    finish(0);
}
