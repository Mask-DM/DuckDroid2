// SPDX-License-Identifier: GPL-2.0-only
// Ordinary JNI in a dedicated 64-bit ART process. Each method has its own
// static entry point even if several methods have identical signatures.
#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__aarch64__) && defined(__AARCH64EL__)
enum { JAVA_GP_REGS = 6 };
#define ENTER_SLOT(N) "hint #34\nmov w16, #" #N "\nb duck_capture\n" /* bti c */
#elif defined(__x86_64__) && defined(__LP64__)
enum { JAVA_GP_REGS = 4 };
#define ENTER_SLOT(N) "endbr64\nmovl $" #N ", %r10d\njmp duck_capture\n"
#else
#error "The ART callback bridge requires little-endian AArch64 or x86_64"
#endif

static jclass worker;
static jclass object_class;
static jmethodID dispatch;
static jmethodID dispatch_object;

#define SLOTS(F) \
    F(0) F(1) F(2) F(3) F(4) F(5) F(6) F(7) \
    F(8) F(9) F(10) F(11) F(12) F(13) F(14) F(15)

#define ENTRY(N) \
    extern void duck_entry_##N(void); \
    __asm__(".text\n.p2align 2\n.hidden duck_entry_" #N "\n" \
            ".type duck_entry_" #N ", %function\n" \
            "duck_entry_" #N ":\n.cfi_startproc\n" \
            ENTER_SLOT(N) ".cfi_endproc\n" \
            ".size duck_entry_" #N ", .-duck_entry_" #N "\n");
SLOTS(ENTRY)

#define ADDRESS(N) (void *)duck_entry_##N,
static void *const entries[] = {SLOTS(ADDRESS)};

struct Registers {
    uint64_t general[JAVA_GP_REGS];
    uint64_t floating[8];
};

#if defined(__aarch64__)
// x0 and x1 (JNIEnv and class/receiver) pass straight through. The other
// argument registers must be saved before any compiler-generated prologue.
// Return the same raw bits in both AAPCS64 result banks to avoid conversions.
_Static_assert(offsetof(struct Registers, floating) == 48 && sizeof(struct Registers) == 112,
               "Capture frame layout changed");
__asm__(
    ".text\n.p2align 2\n.type duck_capture, %function\n"
    "duck_capture:\n.cfi_startproc\n"
    "stp x29, x30, [sp, #-128]!\n"
    ".cfi_def_cfa_offset 128\n.cfi_offset x29, -128\n.cfi_offset x30, -120\n"
    "mov x29, sp\n"
    "stp x2, x3, [sp, #16]\n"
    "stp x4, x5, [sp, #32]\n"
    "stp x6, x7, [sp, #48]\n"
    "stp d0, d1, [sp, #64]\n"
    "stp d2, d3, [sp, #80]\n"
    "stp d4, d5, [sp, #96]\n"
    "stp d6, d7, [sp, #112]\n"
    "mov w2, w16\n"
    "add x3, sp, #16\n"
    "add x4, sp, #128\n"
    "bl duck_dispatch\n"
    "fmov d0, x0\n"
    "ldp x29, x30, [sp], #128\n"
    ".cfi_def_cfa_offset 0\n.cfi_restore x29\n.cfi_restore x30\n"
    "ret\n.cfi_endproc\n.size duck_capture, .-duck_capture\n");

#else
// SysV AMD64 leaves four GP registers after JNIEnv and the class/receiver.
// Reserve eight bytes of padding for call alignment and skip the caller's
// saved return PC to locate the first stack argument.
_Static_assert(offsetof(struct Registers, floating) == 32 && sizeof(struct Registers) == 96,
               "Capture frame layout changed");
__asm__(
    ".text\n.p2align 4\n.type duck_capture, %function\n"
    "duck_capture:\n.cfi_startproc\n"
    "subq $104, %rsp\n.cfi_def_cfa_offset 112\n"
    "movq %rdx, 0(%rsp)\n"
    "movq %rcx, 8(%rsp)\n"
    "movq %r8, 16(%rsp)\n"
    "movq %r9, 24(%rsp)\n"
    "movq %xmm0, 32(%rsp)\n"
    "movq %xmm1, 40(%rsp)\n"
    "movq %xmm2, 48(%rsp)\n"
    "movq %xmm3, 56(%rsp)\n"
    "movq %xmm4, 64(%rsp)\n"
    "movq %xmm5, 72(%rsp)\n"
    "movq %xmm6, 80(%rsp)\n"
    "movq %xmm7, 88(%rsp)\n"
    "movl %r10d, %edx\n"
    "movq %rsp, %rcx\n"
    "leaq 112(%rsp), %r8\n"
    "call duck_dispatch\n"
    "movq %rax, %xmm0\n"
    "addq $104, %rsp\n.cfi_def_cfa_offset 8\n"
    "ret\n.cfi_endproc\n.size duck_capture, .-duck_capture\n");
#endif

enum { MAX_PARAMETERS = 32 };
struct Layout {
    char parameters[MAX_PARAMETERS];
    int count;
    char result;
};

// Mirrors ArtWorker.ACTIVE_BRIDGE. A native call on any thread other than
// the one that bound the method has no layout and must not read its stack.
static _Thread_local struct Layout layouts[sizeof(entries) / sizeof(entries[0])];

// Java matched the exact declared native Method before binding. Collapse
// array and object descriptors to their single JNI reference argument.
static char next_type(const char **cursor)
{
    const char *start = *cursor;
    const char *p = start;
    while (*p == '[') ++p;
    if (*p == 'L') {
        const char *end = strchr(p + 1, ';');
        if (!end || end == p + 1) return 0;
        *cursor = end + 1;
        return 'L';
    }
    if (!*p || !strchr("ZBCSIJFD", *p)) return 0;
    *cursor = p + 1;
    return p == start ? *p : 'L';
}

static int parse_layout(const char *sig, struct Layout *layout)
{
    if (*sig++ != '(') return 0;
    while (*sig != ')') {
        char type = next_type(&sig);
        if (!type || layout->count == MAX_PARAMETERS) return 0;
        layout->parameters[layout->count++] = type;
    }
    ++sig;
    layout->result = *sig == 'V' ? *sig++ : next_type(&sig);
    return layout->result && !*sig;
}

static void throw_error(JNIEnv *env, const char *type, const char *message)
{
    jclass error = (*env)->FindClass(env, type);
    if (error) (*env)->ThrowNew(env, error, message);
}

__attribute__((used))
static uint64_t duck_dispatch(JNIEnv *env, jobject target, jint slot,
                              const struct Registers *regs, const uint64_t *stack)
{
    const struct Layout *layout = &layouts[slot];
    if (!layout->result) {
        throw_error(env, "java/lang/UnsupportedOperationException", "Native callback outside the ART session thread");
        return 0;
    }

    jobjectArray refs = (*env)->NewObjectArray(env, layout->count, object_class, NULL);
    if (!refs) return 0;
    jlong bits[MAX_PARAMETERS] = {0};
    unsigned gp = 0, fp = 0;
    for (int i = 0; i < layout->count; ++i) {
        // Integer and FP registers exhaust independently. All spills occupy
        // eight bytes in declaration order; upper bits of narrow types vary.
        char type = layout->parameters[i];
        uint64_t raw;
        if (type == 'F' || type == 'D') {
            raw = fp < 8 ? regs->floating[fp++] : *stack++;
        } else {
            raw = gp < JAVA_GP_REGS ? regs->general[gp++] : *stack++;
        }
        switch (type) {
            case 'L':
                (*env)->SetObjectArrayElement(env, refs, i, (jobject)raw);
                if ((*env)->ExceptionCheck(env)) return 0;
                break;
            case 'Z': bits[i] = (jboolean)raw != 0; break;
            case 'B': bits[i] = (jbyte)raw; break;
            case 'C': bits[i] = (jchar)raw; break;
            case 'S': bits[i] = (jshort)raw; break;
            case 'I': bits[i] = (jint)raw; break;
            case 'F': bits[i] = (uint32_t)raw; break;
            default: bits[i] = (jlong)raw; break; // J or D
        }
    }
    jlongArray values = (*env)->NewLongArray(env, layout->count);
    if (!values) return 0;
    (*env)->SetLongArrayRegion(env, values, 0, layout->count, bits);
    if ((*env)->ExceptionCheck(env)) return 0;
    const jvalue args[] = {{.i = slot}, {.l = target}, {.l = values}, {.l = refs}};
    if (layout->result == 'L') {
        return (uintptr_t)(*env)->CallStaticObjectMethodA(env, worker, dispatch_object, args);
    }
    return (uint64_t)(*env)->CallStaticLongMethodA(env, worker, dispatch, args);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass type = (*env)->FindClass(env, "org/duckdroid/art/ArtWorker");
    if (!type) return JNI_ERR;
    dispatch = (*env)->GetStaticMethodID(env, type, "nativeCallback",
        "(ILjava/lang/Object;[J[Ljava/lang/Object;)J");
    if (!dispatch) return JNI_ERR;
    dispatch_object = (*env)->GetStaticMethodID(env, type, "nativeObjectCallback",
        "(ILjava/lang/Object;[J[Ljava/lang/Object;)Ljava/lang/Object;");
    if (!dispatch_object) return JNI_ERR;
    jclass base = (*env)->FindClass(env, "java/lang/Object");
    if (!base) return JNI_ERR;
    object_class = (*env)->NewGlobalRef(env, base);
    if (!object_class) return JNI_ERR;
    worker = (*env)->NewGlobalRef(env, type);
    if (!worker) {
        (*env)->DeleteGlobalRef(env, object_class);
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}

JNIEXPORT jboolean JNICALL Java_org_duckdroid_art_ArtWorker_bindNative(
        JNIEnv *env, jclass caller, jclass owner, jstring name, jstring signature, jint slot)
{
    if (!(*env)->IsSameObject(env, caller, worker) || !owner || !name || !signature ||
        slot < 0 || (size_t)slot >= sizeof(entries) / sizeof(entries[0]) || layouts[slot].result) {
        throw_error(env, "java/lang/IllegalArgumentException", "Invalid native callback slot");
        return JNI_FALSE;
    }
    const char *sig = (*env)->GetStringUTFChars(env, signature, NULL);
    if (!sig) return JNI_FALSE;
    struct Layout layout = {0};
    jboolean registered = JNI_FALSE;
    if (parse_layout(sig, &layout)) {
        const char *method = (*env)->GetStringUTFChars(env, name, NULL);
        if (method) {
            JNINativeMethod binding = {method, sig, entries[slot]};
            if ((*env)->RegisterNatives(env, owner, &binding, 1) == JNI_OK) {
                layouts[slot] = layout;
                registered = JNI_TRUE;
            } else if (!(*env)->ExceptionCheck(env)) {
                throw_error(env, "java/lang/UnsatisfiedLinkError", "Binding failed");
            }
            (*env)->ReleaseStringUTFChars(env, name, method);
        }
    }
    (*env)->ReleaseStringUTFChars(env, signature, sig);
    return registered;
}
