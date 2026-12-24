// SPDX-License-Identifier: GPL-2.0-only
#ifndef SCALAR_VM_EXAMPLES_H
#define SCALAR_VM_EXAMPLES_H
#include "scalar_vm.h"

/* The same pointer-free input/output record crosses the x86_64 / ARM64 boundary.
   Sized for the longest fixed example, triangular(24). */
enum Program { SUM_TO, DECISIONS, SUFFIX16 };
typedef struct {
    Slot slots[6];
    uint64_t base;
    uint8_t bytes[32];
    Output result;
    size_t positions[6 + 7 * 24];
} ExampleRun;
#ifdef __cplusplus
extern "C"
#endif
Status run_example(enum Program program, ExampleRun *run);

/* Fixed arithmetic programs with known results. */
typedef struct {
    const char *name;
    uint32_t words[24], n, labels[3];
    uint64_t result;
} Example;
#define UPPER UINT64_C(0x7654321000000000)
static const Example examples[] = {
    {"icmp",{28,3,0,1,2,40, 10,3,2},9,{0},UPPER},
    {"branch",{11,1,1,2,2, 3,2,3,3,0,3, 10,3,3, 3,2,3,3,1,3, 10,3,3},23,{0,5,14},4},
    {"phi",{11,0,1, 16,2,2,0,1,1,0, 10,3,2},13,{0,3},4},
    {"phi_keep",{11,0,1, 16,2,1,0,1, 10,3,2},11,{0,3},UPPER},
    {"zext",{3,1,0,1,4,2, 10,3,2},9,{0},0x1234},
    {"ret",{10,3,0},3,{0},9},
    {"add",{2,0,3,0,1,2, 10,3,2},9,{0},13}
};
static const uint64_t inputs[6]={9,4,UPPER,0x1122,0x1234,0};
/* Count two decisions on one condition. Slot 4 holds one, slot 5 zero.
   Slot 2 has an initial high word that must survive the comparison. */
static const uint32_t decisions[]={
    28,3,0,1,2,40,             /* 0: signed less-than */
    29,3,2,3,4,5,3,            /* 6: select one or zero using all of slot 2 */
    11,1,1,2,2,                /* 13: branch on the low word of slot 2 */
    2,0,3,3,4,3,               /* 18: count a second true decision */
    10,3,3                     /* 24: return count */
};
static const uint32_t decision_labels[]={0,18,24};

static inline unsigned plain_decisions(int64_t a, int64_t b, uint64_t seed) {
    if (a < b) return 2;
    return (seed >> 32) != 0;
}

/* Accumulate 1..n via two PHIs, initially from slot 5, then slots 2 and 3. */
static const uint32_t triangular[]={
    11,0,1,                     /* 0: enter */
    16,2,2,5,0,2,2,             /* 3: sum */
    16,3,2,5,0,3,2,             /* 10: i */
    28,3,3,0,1,40,              /* 17: i < n */
    11,1,2,1,3,                 /* 23: choose body or exit */
    2,0,3,3,4,3,                /* 28: ++i */
    2,0,3,2,3,2,                /* 34: sum += i */
    11,0,1,                     /* 40: next iteration */
    10,3,2                      /* 43: return sum */
};
static const uint32_t blocks[]={0,3,28,43};

static inline uint64_t plain_sum(unsigned n) {
    uint64_t sum=0;
    for (uint64_t k=1;k<=n;k++) sum+=k;
    return sum;
}
/* Six slots: base, number left, one, sum, element address, signed element.
   Compute in 32 bits, writing each partial sum back modulo 2^16. */
static const uint32_t suffix_words[]={
    11,1,1,1,2,                 /* 0: while (left) */
    2,1,3,1,2,1,                /* 5: --left */
    43,4,0,1,2,0,1,             /* 11: base + 2*left */
    20,1,4,5,                   /* 18: load int16 */
    2,0,2,3,5,3,                /* 22: sum += element */
    44,1,3,4,                   /* 28: store low half */
    11,0,0,                     /* 32: continue */
    10,2,3                      /* 35: return int32 */
};
static const uint32_t suffix_labels[]={0,5,35};
/* Domain: 0..16 little-endian signed halfwords, possibly unaligned. */
static inline int32_t suffix_sums(uint8_t *data, unsigned count) {
    int32_t sum=0;
    while (count) {
        uint8_t *p=data+2*(--count);
        int32_t x=p[0]+256*p[1];
        sum+=x>=32768 ? x-65536 : x;
        uint16_t low=sum;
        p[0]=low & 255;
        p[1]=low >> 8;
    }
    return sum;
}
#endif
