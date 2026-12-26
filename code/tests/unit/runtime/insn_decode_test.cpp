// SPDX-License-Identifier: GPL-2.0-only
// M8 decoder gate: capstone's explicit operand access flags + implicit
// registers produce the same read/write sets the QBDI trace records.
#include <array>
#include <cstdint>
#include <string>

#include "runtime/observer/trace/insn_decode.hpp"
#include "support/test_harness.hpp"

using duckemu::runtime::observer::InsnDecoder;
using duckemu::runtime::observer::InsnInfo;
using duckemu::runtime::observer::InsnReg;

namespace {

bool hasReg(const std::array<InsnReg, 8>& regs, uint8_t count, InsnReg reg) {
    for (uint8_t i = 0; i < count; ++i) {
        if (regs[i] == reg) {
            return true;
        }
    }
    return false;
}

void expectRead(const InsnInfo& info, InsnReg reg) {
    CHECK(hasReg(info.reads, info.read_count, reg));
}

void expectWrite(const InsnInfo& info, InsnReg reg) {
    CHECK(hasReg(info.writes, info.write_count, reg));
}

} // namespace

int main() {
    InsnDecoder decoder;

    // stp x29, x30, [sp, #-0x60]!
    const InsnInfo* stp = decoder.decode(0x1000, 0xa9ba7bfd);
    CHECK(stp != nullptr);
    CHECK(stp->text == "stp x29, x30, [sp, #-0x60]!");
    expectRead(*stp, InsnReg::Fp);
    expectRead(*stp, InsnReg::Lr);
    expectRead(*stp, InsnReg::Sp);
    expectWrite(*stp, InsnReg::Sp);
    CHECK_EQ(stp->read_count, 3);
    CHECK_EQ(stp->write_count, 1);

    // mov x29, sp
    const InsnInfo* mov = decoder.decode(0x1004, 0x910003fd);
    expectRead(*mov, InsnReg::Sp);
    expectWrite(*mov, InsnReg::Fp);
    CHECK_EQ(mov->read_count, 1);
    CHECK_EQ(mov->write_count, 1);

    // sub sp, sp, #0x2b0
    const InsnInfo* sub = decoder.decode(0x1008, 0xd10ac3ff);
    expectRead(*sub, InsnReg::Sp);
    expectWrite(*sub, InsnReg::Sp);

    // mov w10, #0xe905
    const InsnInfo* movw = decoder.decode(0x100c, 0x529d20aa);
    CHECK_EQ(movw->read_count, 0);
    CHECK_EQ(movw->write_count, 1);
    expectWrite(*movw, InsnReg::W10);

    // movk w10, #0xcdb8, lsl #16
    const InsnInfo* movk = decoder.decode(0x1010, 0x72b9b70a);
    expectRead(*movk, InsnReg::W10);
    expectWrite(*movk, InsnReg::W10);

    // ldrb w16, [x9, x16]
    const InsnInfo* ldrb = decoder.decode(0x1018, 0x38706930);
    expectRead(*ldrb, InsnReg::X9);
    expectRead(*ldrb, InsnReg::X16);
    expectWrite(*ldrb, InsnReg::W16);

    // strb w16, [x8]
    const InsnInfo* strb = decoder.decode(0x101c, 0x39000110);
    expectRead(*strb, InsnReg::W16);
    expectRead(*strb, InsnReg::X8);
    CHECK_EQ(strb->write_count, 0);

    // ldr x1, [x0], #8 : base is both read and written by writeback.
    const InsnInfo* ldr = decoder.decode(0x1020, 0xf8408401);
    expectRead(*ldr, InsnReg::X0);
    expectWrite(*ldr, InsnReg::X1);
    expectWrite(*ldr, InsnReg::X0);
    CHECK_EQ(ldr->read_count, 1);
    CHECK_EQ(ldr->write_count, 2);

    // blr x8
    const InsnInfo* blr = decoder.decode(0x1024, 0xd63f0100);
    CHECK(blr->is_call);
    CHECK_EQ(blr->call_reg, InsnReg::X8);
    expectRead(*blr, InsnReg::X8);
    expectWrite(*blr, InsnReg::Lr);

    // bl #0x103c
    const InsnInfo* bl = decoder.decode(0x1028, 0x94000005);
    CHECK(bl->is_call);
    expectWrite(*bl, InsnReg::Lr);
    CHECK_EQ(bl->call_target, 0x103c);

    // paciasp: reads sp and lr, writes lr.
    const InsnInfo* pac = decoder.decode(0x102c, 0xd503233f);
    expectRead(*pac, InsnReg::Sp);
    expectRead(*pac, InsnReg::Lr);
    expectWrite(*pac, InsnReg::Lr);

    // svc #0: no GPR writes, even though capstone reports LR.
    const InsnInfo* svc = decoder.decode(0x1034, 0xd4000001);
    CHECK(svc->is_svc);
    CHECK_EQ(svc->svc_imm, 0);
    CHECK_EQ(svc->write_count, 0);
    CHECK_EQ(svc->read_count, 0);

    // ret: implicit LR read.
    const InsnInfo* ret = decoder.decode(0x1038, 0xd65f03c0);
    CHECK(ret->is_return);
    expectRead(*ret, InsnReg::Lr);
    CHECK_EQ(ret->write_count, 0);
    CHECK_EQ(ret->read_count, 1);

    // RET Xn reads the selected return address, not a second implicit LR.
    auto explicitReturn = [&](uint32_t word, InsnReg reg) {
        const InsnInfo* info = decoder.decode(0x103c, word);
        CHECK(info->is_return);
        CHECK(!info->is_call);
        CHECK_EQ(info->write_count, 0);
        if (reg != InsnReg::None) expectRead(*info, reg);
        CHECK_EQ(info->read_count, reg == InsnReg::None ? 0 : 1);
    };
    explicitReturn(0xd65f0120, InsnReg::X9);   // ret x9
    explicitReturn(0xd65f03a0, InsnReg::Fp);   // ret x29
    explicitReturn(0xd65f03e0, InsnReg::None); // ret xzr

    // CMP, CMN and TST discard the arithmetic result. All GPR operands
    // are inputs, including operand zero in the disassembled aliases.
    auto compare = [&](uint32_t word, InsnReg first, InsnReg second = InsnReg::None) {
        const InsnInfo* info = decoder.decode(0x1040, word);
        CHECK(info != nullptr);
        expectRead(*info, first);
        if (second != InsnReg::None) expectRead(*info, second);
        CHECK_EQ(info->read_count, second == InsnReg::None ? 1 : 2);
        CHECK_EQ(info->write_count, 0);
    };
    compare(0xeb0600bf, InsnReg::X5, InsnReg::X6);  // cmp x5, x6
    compare(0x71001c9f, InsnReg::W4);               // cmp w4, #7
    compare(0x2b07007f, InsnReg::W3, InsnReg::W7);  // cmn w3, w7
    compare(0xea09011f, InsnReg::X8, InsnReg::X9);  // tst x8, x9
    // subs x2, x5, x6 keeps a real destination.
    const InsnInfo* subs = decoder.decode(0x1044, 0xeb0600a2);
    expectRead(*subs, InsnReg::X5);
    expectRead(*subs, InsnReg::X6);
    expectWrite(*subs, InsnReg::X2);
    CHECK_EQ(subs->read_count, 2);
    CHECK_EQ(subs->write_count, 1);

    // SBFM and UBFM aliases overwrite Rd, even when Capstone marks it read/write.
    auto overwrite = [&](uint32_t word, InsnReg dst, InsnReg src) {
        const InsnInfo* info = decoder.decode(0x1048, word);
        expectWrite(*info, dst);
        CHECK_EQ(info->write_count, 1);
        if (src != InsnReg::None) expectRead(*info, src);
        CHECK_EQ(info->read_count, src == InsnReg::None ? 0 : 1);
    };
    overwrite(0x530102a8, InsnReg::W8, InsnReg::W21);  // lsl w8, w21, #31
    overwrite(0xd341fd0c, InsnReg::X12, InsnReg::X8);  // lsr x12, x8, #1
    overwrite(0x53001c67, InsnReg::W7, InsnReg::W3);   // uxtb w7, w3
    overwrite(0x9347fc83, InsnReg::X3, InsnReg::X4);   // asr x3, x4, #7
    overwrite(0x53033123, InsnReg::W3, InsnReg::W9);   // ubfx w3, w9, #3, #10
    overwrite(0x93401c41, InsnReg::X1, InsnReg::W2);   // sxtb x1, w2
    overwrite(0xd37df021, InsnReg::X1, InsnReg::X1);   // lsl x1, x1, #3
    overwrite(0x53001c84, InsnReg::W4, InsnReg::W4);   // uxtb w4, w4
    overwrite(0xd351ffe2, InsnReg::X2, InsnReg::None); // lsr x2, xzr, #17

    // Register shift counts and BFM's preserved destination bits are real inputs.
    const InsnInfo* shift = decoder.decode(0x104c, 0x1ac524c5); // lsr w5, w6, w5
    expectRead(*shift, InsnReg::W6);
    expectRead(*shift, InsnReg::W5);
    expectWrite(*shift, InsnReg::W5);
    CHECK_EQ(shift->read_count, 2);
    CHECK_EQ(shift->write_count, 1);
    const InsnInfo* insert = decoder.decode(0x1050, 0xb37d1ca4); // bfi x4, x5, #3, #8
    expectRead(*insert, InsnReg::X4);
    expectRead(*insert, InsnReg::X5);
    expectWrite(*insert, InsnReg::X4);
    CHECK_EQ(insert->read_count, 2);
    CHECK_EQ(insert->write_count, 1);

    // The cache is keyed by address and re-decodes when the word changes (SMC).
    const InsnInfo* nop = decoder.decode(0x2000, 0xd503201f);
    CHECK(nop->text == "nop");
    const InsnInfo* replaced = decoder.decode(0x2000, 0x94000000);
    CHECK(replaced->is_call);
    CHECK(replaced->text.rfind("bl", 0) == 0);

    return duckemu::test::finish("insn_decode_test");
}
