// SPDX-License-Identifier: GPL-2.0-only
.text
.p2align 2

// Sum from n down to one. The model instead counts up using two PHIs.
.global sum_to
.type sum_to, %function
sum_to:
    mov     x1, xzr
    cbz     x0, 2f
1:  add     x1, x1, x0
    subs    x0, x0, #1
    b.ne    1b
2:  mov     x0, x1
    ret
.size sum_to, .-sum_to

// Count the true decisions when reading a shared condition as 64 and 32 bits.
// x2 initially holds the old slot. The comparison replaces its low word.
.global decisions
.type decisions, %function
decisions:
    cmp     x0, x1
    cset    w3, lt
    bfi     x2, x3, #0, #32
    cmp     x2, #0
    cset    w0, ne
    cbz     w2, 1f
    add     w0, w0, #1
1:  ret
.size decisions, .-decisions

// Signed halfwords in, low halfword of each suffix sum out. Return the full sum.
.global suffix16
.type suffix16, %function
suffix16:
    mov     w2, wzr
    cbz     w1, 2f
1:  sub     w1, w1, #1
    ldrsh   w3, [x0, w1, uxtw #1]
    add     w2, w2, w3
    strh    w2, [x0, w1, uxtw #1]
    cbnz    w1, 1b
2:  sxtw    x0, w2
    ret
.size suffix16, .-suffix16

.section .note.GNU-stack,"",%progbits
