// SPDX-License-Identifier: GPL-2.0-only
#include "scalar_vm.h"
#include <float.h>
#include <math.h>
#include <string.h>

_Static_assert(sizeof(Slot) == 24 && offsetof(Slot, flag) == 16, "slot layout");

static uint64_t sext(uint64_t x, unsigned bits) {
    uint64_t sign = UINT64_C(1) << (bits - 1);
    return ((x & (sign + sign - 1)) ^ sign) - sign;
}

static void store32(uint64_t *d, uint32_t v) {
    *d = (*d & UINT64_C(0xffffffff00000000)) | v;
}

/* The unsigned magnitude also represents abs(INT64_MIN) exactly. */
static uint64_t sdiv64(uint64_t a, uint64_t b) {
    if (!b) return 0;
    uint64_t q = ((a >> 63) ? -a : a) / ((b >> 63) ? -b : b);
    return ((a ^ b) >> 63) ? -q : q;
}

static uint32_t shift(uint32_t sub, unsigned bits, uint64_t a, uint64_t b) {
    unsigned width = bits == 64 ? 64 : 32;
    unsigned k = b & (width - 1);
    uint64_t mask = width == 64 ? UINT64_MAX : UINT32_MAX;
    /* Halfword LSL and ASR use LDRSH W. The byte cases use LDRB. */
    if (bits == 8) a &= 255;
    if (bits == 16) a = sub == 8 ? a & 65535 : sext(a, 16);
    a &= mask;
    if (sub == 7) return (uint32_t)(a << k);
    uint64_t v = a >> k;
    if (sub == 9 && k && (a >> (width - 1))) v |= mask << (width - k);
    return (uint32_t)v;
}

/* Finite IEEE 754 inputs, round to nearest. NaNs and infinities are out of scope. */
_Static_assert(sizeof(double)==8 && sizeof(float)==4 && FLT_RADIX==2 &&
               FLT_MANT_DIG==24 && DBL_MANT_DIG==53, "requires binary32 and binary64");

static int fp(unsigned t) { return t == VM_F32 || t == VM_F64; }

static double read_fp(uint64_t x, unsigned t) {
    if (t == VM_F32) {
        float f;
        uint32_t y = (uint32_t)x;
        memcpy(&f, &y, 4);
        return f;
    }
    double d;
    memcpy(&d, &x, 8);
    return d;
}

static Status write_fp(Slot *d, unsigned t, double v) {
    if (!isfinite(v)) return VM_UNSUPPORTED;
    if (t == VM_F32) {
        if (fabs(v) > FLT_MAX) return VM_UNSUPPORTED;
        float f = (float)v;
        uint32_t y;
        memcpy(&y, &f, 4);
        store32(&d->value, y);
    } else memcpy(&d->value, &v, 8);
    return VM_OK;
}

static Status fp_binary(uint32_t op, unsigned t, uint64_t x, uint64_t y, Slot *d) {
    double a = read_fp(x, t), b = read_fp(y, t);
    if (!isfinite(a) || !isfinite(b)) return VM_UNSUPPORTED;
    if (t == VM_F32) {
        float f = (float)a, g = (float)b;
        switch (op) {
        case 0: return write_fp(d, t, f + g);
        case 1: return write_fp(d, t, f - g);
        case 2: return write_fp(d, t, f * g);
        case 3: case 4: return g == 0 ? VM_UNSUPPORTED : write_fp(d, t, f / g);
        default: return VM_UNSUPPORTED;
        }
    }
    switch (op) {
    case 0: return write_fp(d, t, a + b);
    case 1: return write_fp(d, t, a - b);
    case 2: return write_fp(d, t, a * b);
    case 3: case 4: return b == 0 ? VM_UNSUPPORTED : write_fp(d, t, a / b);
    default: return VM_UNSUPPORTED;
    }
}

/* For raw 3 the first type is the destination, the second is the source. */
static Status convert(uint32_t sub, unsigned to, unsigned from, uint64_t x, Slot *d) {
    if ((sub == 3 || sub == 4) && fp(from) && !fp(to)) {
        double v = read_fp(x, from);
        if (!isfinite(v)) return VM_UNSUPPORTED;
        /* FCVTZ{S,U} targets W for 8/16/32, then narrows the result. */
        unsigned n = to == 64 ? 64 : 32;
        if (sub == 3) {
            double limit = n == 64 ? 0x1p64 : 0x1p32;
            uint64_t r = v <= 0 ? 0 : v >= limit ? UINT64_MAX : (uint64_t)v;
            d->value = r & (UINT64_MAX >> (64-to));
        } else {
            double limit = n == 64 ? 0x1p63 : 0x1p31;
            uint64_t sign = UINT64_C(1) << (n-1);
            uint64_t r = v <= -limit ? sign : v >= limit ? sign-1 : (uint64_t)(int64_t)v;
            d->value = sext(r, to);
        }
        return VM_OK;
    }
    if ((sub == 5 || sub == 6) && fp(to) && !fp(from)) {
        uint64_t r = x & (UINT64_MAX >> (64-from));
        if (sub == 5) return write_fp(d, to, to == VM_F32 ? (double)(float)r : (double)r);
        uint64_t s = sext(r, from);
        int64_t v = s >> 63 ? -1 - (int64_t)~s : (int64_t)s;
        return write_fp(d, to, to == VM_F32 ? (double)(float)v : (double)v);
    }
    if ((sub == 7 && to == VM_F32 && from == VM_F64) ||
        (sub == 8 && to == VM_F64 && from == VM_F32))
        return write_fp(d, to, read_fp(x, from));
    return VM_UNSUPPORTED;
}

static Status binary(uint32_t sub, unsigned bits, uint64_t x, uint64_t y, Slot *d) {
    if (fp(bits)) return fp_binary(sub,bits,x,y,d);
    uint64_t a = sext(x, bits), b = sext(y, bits);
    switch (sub) {
    case 0: d->value = a + b; break;
    case 1: d->value = a - b; break;
    case 2: d->value = a * b; break;
    case 3: d->value = y ? x / y : 0; break;
    case 4: d->value = sdiv64(a, b); break;
    case 5: d->value = y ? x % y : x; break;
    case 6: d->value = a - sdiv64(a, b) * b; break;
    case 7: case 8: case 9: store32(&d->value, shift(sub, bits, x, y)); break;
    case 10: d->value = a & b; break;
    case 11: d->value = a | b; break;
    case 12: d->value = a ^ b; break;
    default: return VM_UNSUPPORTED;
    }
    return VM_OK;
}

static Status compare(uint32_t pred, unsigned bits, uint64_t x, uint64_t y, Slot *d) {
    if (fp(bits)) return VM_UNSUPPORTED;
    /* Biasing the sign bit converts signed ordering to unsigned ordering. */
    uint64_t a = sext(x, bits) ^ (UINT64_C(1) << 63);
    uint64_t b = sext(y, bits) ^ (UINT64_C(1) << 63);
    int v;
    switch (pred) {
    case 32: v = a == b; break;
    case 33: v = a != b; break;
    case 34: v = x > y; break;
    case 35: v = x >= y; break;
    case 36: v = x < y; break;
    case 37: v = x <= y; break;
    case 38: v = a > b; break;
    case 39: v = a >= b; break;
    case 40: v = a < b; break;
    case 41: v = a <= b; break;
    default: return VM_UNSUPPORTED;
    }
    store32(&d->value, (uint32_t)v);
    return VM_OK;
}

static Status unary(uint32_t sub, unsigned to, unsigned from, uint64_t x, Slot *d) {
    if (sub >= 3 && sub <= 8) return convert(sub, to, from, x, d);
    if (fp(to) || fp(from)) return VM_UNSUPPORTED;
    switch (sub) {
    case 0: d->value = x & ((UINT64_C(1) << (to & 63)) - 1); break;
    case 1: d->value = x & (UINT64_MAX >> (64 - from)); break;
    case 2: case 9: case 10: case 11: case 12:
        d->value = x;
        d->flag = 0;
        break;
    default: return VM_UNSUPPORTED;
    }
    return VM_OK;
}

static unsigned scalar_size(unsigned type) {
    return type == VM_F32 ? 4 : type == VM_F64 ? 8 : type / 8;
}

static Status transfer(VmBuffer *data, uint64_t address, unsigned type, Slot *slot, int write) {
    if (!data) return VM_UNSUPPORTED;
    unsigned n = scalar_size(type);
    if (address < data->base || n > data->used || address - data->base > data->used - n)
        return VM_BOUNDS;
    uint8_t *at = data->bytes + (size_t)(address - data->base);
    if (write) {
        for (unsigned i = 0; i < n; ++i) at[i] = (uint8_t)(slot->value >> (8 * i));
    } else {
        uint64_t value = 0;
        for (unsigned i = 0; i < n; ++i) value |= (uint64_t)at[i] << (8 * i);
        // LDRSB/LDRSH extend into W0. The subsequent STR W0 preserves
        // the destination slot's upper word for all sub-64-bit loads.
        if (n == 8) slot->value = value;
        else store32(&slot->value, (uint32_t)(n == 4 ? value : sext(value, n * 8)));
    }
    return VM_OK;
}

Status scalar_vm(const uint32_t *words, size_t n, const uint32_t *labels, size_t nl,
                  const unsigned *bits, size_t nt, Slot *s, size_t ns,
                  size_t budget, size_t *pc_log, Output *out) {
    return scalar_vm_buffer(words, n, labels, nl, bits, nt, s, ns, budget, pc_log, out, NULL);
}

Status scalar_vm_buffer(const uint32_t *words, size_t n, const uint32_t *labels, size_t nl,
                        const unsigned *bits, size_t nt, Slot *s, size_t ns,
                        size_t budget, size_t *pc_log, Output *out, VmBuffer *data) {
    if (!out) return VM_BOUNDS;
    out->tag = 0;
    out->steps = out->pc = 0;
    if (!words || !n || !bits || !s || (nl && !labels)) return VM_BOUNDS;
    if (data && (!data->bytes || !data->length || data->used > data->length ||
                 data->length - 1 > UINT64_MAX - data->base))
        return VM_BOUNDS;
    for (size_t i = 0; i < nt; i++)
        if (bits[i] != 8 && bits[i] != 16 && bits[i] != 32 && bits[i] != 64 && !fp(bits[i]))
            return VM_UNSUPPORTED;
    uint32_t block = 0, prev = 0, first_label = 0;
    while (out->pc < n) {
        if (out->steps >= budget) return VM_LIMIT;
        const uint32_t *p = words + out->pc;
        size_t left = n - out->pc;
        Status rc;
        if (pc_log) pc_log[out->steps] = out->pc;
        out->steps++;
        switch (*p) {
        case 2:
            if (left < 6 || p[2] >= nt || p[3] >= ns || p[4] >= ns || p[5] >= ns)
                return VM_BOUNDS;
            rc = binary(p[1], bits[p[2]], s[p[3]].value, s[p[4]].value, &s[p[5]]);
            if (rc != VM_OK) return rc;
            out->pc += 6;
            break;
        case 3:
            if (left < 6 || p[2] >= nt || p[3] >= nt || p[4] >= ns || p[5] >= ns)
                return VM_BOUNDS;
            rc = unary(p[1], bits[p[2]], bits[p[3]], s[p[4]].value, &s[p[5]]);
            if (rc != VM_OK) return rc;
            out->pc += 6;
            break;
        case 19: {
            if (left < 3 || p[1] >= nt || p[2] >= ns) return VM_BOUNDS;
            if (!data) return VM_UNSUPPORTED;
            if (!data->base || data->base % 8) return VM_BOUNDS;
            size_t padding = (8 - data->used % 8) % 8;
            size_t bytes = scalar_size(bits[p[1]]);
            if (padding + bytes > data->length - data->used) return VM_BOUNDS;
            size_t start = data->used + padding;
            memset(data->bytes + start, 0, bytes);
            data->used = start + bytes;
            s[p[2]].value = data->base + start;
            s[p[2]].flag = 1;
            out->pc += 3;
            break;
        }
        case 43: {
            // A scalar base, optionally followed by a single element index.
            // Only address arithmetic here. Loads and stores check the buffer.
            if (left < 5 || p[1] >= ns || p[3] >= nt || p[4] > left - 5) return VM_BOUNDS;
            if (p[2] || !p[4] || p[4] > 2) return VM_UNSUPPORTED;
            if (p[5] >= ns || (p[4]==2 && p[6]>=ns)) return VM_BOUNDS;
            uint32_t index = p[4]==2 ? (uint32_t)s[p[6]].value : 0;
            uint32_t delta = index * scalar_size(bits[p[3]]);
            s[p[1]].value = s[p[5]].value + sext(delta, 32);
            out->pc += 5 + p[4];
            break;
        }
        case 20:
        case 44: {
            if (left < 4 || p[1] >= nt || p[2] >= ns || p[3] >= ns) return VM_BOUNDS;
            int write = *p == 44;
            uint64_t address = s[p[write ? 3 : 2]].value;
            rc = transfer(data, address, bits[p[1]], &s[p[write ? 2 : 3]], write);
            if (rc != VM_OK) return rc;
            out->pc += 4;
            break;
        }
        case 29: {
            if (left < 7 || p[1] >= nt || p[2] >= ns || p[3] >= nt ||
                p[4] >= ns || p[5] >= ns || p[6] >= ns) return VM_BOUNDS;
            // Select looks at the entire condition slot. Narrow selected
            // bit patterns are sign-extended to the entire destination.
            unsigned size = scalar_size(bits[p[3]]);
            size_t source = s[p[2]].value ? p[4] : p[5];
            s[p[6]].value = sext(s[source].value, size * 8);
            out->pc += 7;
            break;
        }
        case 28:
            if (left < 6 || p[1] >= nt || p[2] >= ns || p[3] >= ns || p[4] >= ns)
                return VM_BOUNDS;
            rc = compare(p[5], bits[p[1]], s[p[2]].value, s[p[3]].value, &s[p[4]]);
            if (rc != VM_OK) return rc;
            out->pc += 6;
            break;
        case 12: {
            if (left < 4 || p[1] >= ns || p[2] >= nl || p[3] > (left - 4) / 2)
                return VM_BOUNDS;
            uint32_t target = p[2];
            int matched = 0;
            for (size_t i = 0; i < p[3]; i++) {
                uint32_t slot = p[4 + 2*i], label = p[5 + 2*i];
                if (slot >= ns || label >= nl) return VM_BOUNDS;
                if (!matched && s[p[1]].value == s[slot].value) {
                    target = label;
                    matched = 1;
                }
            }
            if (labels[target] >= n) return VM_BOUNDS;
            /* Switch updates the block, but PHI still reads the last Branch's metadata. */
            block = target;
            out->pc = labels[block];
            break;
        }
        case 11:
            if (left < 3 || p[2] >= nl || (p[1] && (left < 5 || p[3] >= ns || p[4] >= nl)))
                return VM_BOUNDS;
            first_label = p[2];
            prev = block;
            block = p[1] && !(uint32_t)s[p[3]].value ? p[4] : first_label;
            if (labels[block] >= n) return VM_BOUNDS;
            out->pc = labels[block];
            break;
        case 16: {
            if (left < 3 || p[1] >= ns || p[2] > (left - 3) / 2) return VM_BOUNDS;
            if (!p[2]) return VM_BAD_PHI;
            size_t chosen = ns;
            int seen_label = 0;
            for (size_t i = 0; i < p[2]; i++) {
                uint32_t slot = p[3 + i*2], label = p[4 + i*2];
                if (slot >= ns) return VM_BOUNDS;
                if (chosen == ns && label == prev) chosen = slot;
                if (label == first_label) seen_label = 1;
            }
            if (chosen != ns) s[p[1]].value = s[chosen].value;
            else if (!seen_label) return VM_BAD_PHI;
            out->pc += 3 + (size_t)p[2] * 2;
            break;
        }
        case 10: {
            if (left < 3 || p[1] >= nt || p[2] >= ns) return VM_BOUNDS;
            unsigned width = bits[p[1]];
            uint64_t value = s[p[2]].value;
            if (fp(width)) {
                if (!isfinite(read_fp(value, width))) return VM_UNSUPPORTED;
                /* Copy bits verbatim so that -0 survives. Only F32 writes a partial result. */
                if (width == VM_F32) store32(&out->value, (uint32_t)value);
                else out->value = value;
                out->tag = width == VM_F32 ? 20 : 30;
            } else {
                out->value = sext(value, width);
                out->tag = width == 8 ? 10 : width == 16 ? 11 : width == 32 ? 12 : 13;
            }
            return VM_OK;
        }
        default: return VM_UNSUPPORTED;
        }
    }
    return VM_OK; /* Reaching the end without Ret produces tag 0. */
}
