// SPDX-License-Identifier: GPL-2.0-only
#ifndef SCALAR_VM_H
#define SCALAR_VM_H
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { VM_F32=0x102, VM_F64=0x103 };

/* Types are widths 8, 16, 32, 64 or VM_F32 / VM_F64. Every instruction consumes uint32_t words.
   The caller owns the slot array. On failure earlier writes are retained.
   Initialize out->value with the caller's result-buffer contents. A float32
   return replaces its low word only. Other supported returns replace it all.
   A path with no return leaves the result buffer untouched.
   pc_log is NULL or a caller-owned output buffer of at least budget entries.
   It is never read by the VM. Only the first out->steps entries are valid. */
typedef struct { uint64_t value, other; uint8_t flag, reserved[7]; } Slot;
typedef enum { VM_OK, VM_UNSUPPORTED, VM_BOUNDS, VM_LIMIT, VM_BAD_PHI } Status;
typedef struct {
    uint64_t value;
    uint32_t tag;       /* 10..13: integers, 20: binary32, 30: binary64. */
    size_t steps, pc;   /* Word offset of Ret, failed instruction, next step at limit, or end.
                          A failed instruction counts as a step. A budget stop does not. */
} Output;
/* One caller-owned, non-aliasing little-endian data buffer. Slot addresses
   are guest integers only. No access to host pointers, slots or instructions.
   For a preloaded buffer set used=length. For an allocation arena start with
   used=0, nonzero aligned base and reserved storage. The local placement
   policy is independent of bionic. Access is checked against [0, used),
   including padding. Initialize all storage before first use. This is a
   single window, without per-object bounds. The caller owns its lifetime.
   Only the final bytes are modeled, not intermediate writes or MMIO. */
typedef struct {
    uint64_t base;
    uint8_t *bytes;
    size_t length, used;
} VmBuffer;
Status scalar_vm_buffer(const uint32_t *words, size_t n, const uint32_t *labels, size_t nl,
                        const unsigned *bits, size_t nt, Slot *slots, size_t ns,
                        size_t budget, size_t *pc_log, Output *out, VmBuffer *buffer);
Status scalar_vm(const uint32_t *words, size_t n, const uint32_t *labels, size_t nl,
                  const unsigned *bits, size_t nt, Slot *slots, size_t ns,
                  size_t budget, size_t *pc_log, Output *out);
#ifdef __cplusplus
}
#endif
#endif
