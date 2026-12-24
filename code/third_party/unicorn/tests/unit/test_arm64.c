#include "acutest.h"
#include "unicorn/unicorn.h"
#include "unicorn_test.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

const uint64_t code_start = 0x1000;
const uint64_t code_len = 0x4000;

static void uc_common_setup(uc_engine **uc, uc_arch arch, uc_mode mode,
                            const char *code, uint64_t size, uc_cpu_arm64 cpu)
{
    OK(uc_open(arch, mode, uc));
    OK(uc_ctl_set_cpu_model(*uc, cpu));
    OK(uc_mem_map(*uc, code_start, code_len, UC_PROT_ALL));
    OK(uc_mem_write(*uc, code_start, code, size));
}

static void test_arm64_until(void)
{
    uc_engine *uc;
    char code[] = "\x30\x00\x80\xd2\x11\x04\x80\xd2\x9c\x23\x00\x91";

    /*
    mov x16, #1
    mov x17, #0x20
    add x28, x28, 8
    */

    uint64_t r_x16 = 0x12341234;
    uint64_t r_x17 = 0x78907890;
    uint64_t r_pc = 0x00000000;
    uint64_t r_x28 = 0x12341234;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);

    // initialize machine registers
    OK(uc_reg_write(uc, UC_ARM64_REG_X16, &r_x16));
    OK(uc_reg_write(uc, UC_ARM64_REG_X17, &r_x17));
    OK(uc_reg_write(uc, UC_ARM64_REG_X28, &r_x28));

    // emulate the three instructions
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 3));

    OK(uc_reg_read(uc, UC_ARM64_REG_X16, &r_x16));
    OK(uc_reg_read(uc, UC_ARM64_REG_X17, &r_x17));
    OK(uc_reg_read(uc, UC_ARM64_REG_X28, &r_x28));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));

    TEST_CHECK(r_x16 == 0x1);
    TEST_CHECK(r_x17 == 0x20);
    TEST_CHECK(r_x28 == 0x1234123c);
    TEST_CHECK(r_pc == (code_start + sizeof(code) - 1));

    OK(uc_close(uc));
}

static void test_arm64_code_patching(void)
{
    uc_engine *uc;
    char code[] = "\x00\x04\x00\x11"; // add w0, w0, 0x1
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    // zero out x0
    uint64_t r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    // emulate the instruction
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 == 0x1);
    // patch instruction
    char patch_code[] = "\x00\xfc\x1f\x11"; // add w0, w0, 0x7FF
    OK(uc_mem_write(uc, code_start, patch_code, sizeof(patch_code) - 1));
    // zero out x0
    r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(patch_code) - 1, 0, 0));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 != 0x1);
    TEST_CHECK(r_x0 == 0x7ff);

    OK(uc_close(uc));
}

// Explicit cache removal remains valid after a host write.
static void test_arm64_code_patching_count(void)
{
    uc_engine *uc;
    char code[] = "\x00\x04\x00\x11"; // add w0, w0, 0x1
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    // zero out x0
    uint64_t r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    // emulate the instruction
    OK(uc_emu_start(uc, code_start, -1, 0, 1));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 == 0x1);
    // patch instruction
    char patch_code[] = "\x00\xfc\x1f\x11"; // add w0, w0, 0x7FF
    OK(uc_mem_write(uc, code_start, patch_code, sizeof(patch_code) - 1));
    OK(uc_ctl_remove_cache(uc, code_start,
                           code_start + sizeof(patch_code) - 1));
    // zero out x0
    r_x0 = 0x0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_emu_start(uc, code_start, -1, 0, 1));
    // check value
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    TEST_CHECK(r_x0 != 0x1);
    TEST_CHECK(r_x0 == 0x7ff);

    OK(uc_close(uc));
}

static void test_arm64_v8_pac(void)
{
    uc_engine *uc;
    char code[] = "\x28\xfd\xea\xc8"; // casal x10, x8, [x9]
    uint64_t r_x9, r_x8, mem;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_MAX);

    OK(uc_mem_map(uc, 0x40000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x40000, "\x00\x00\x00\x00\x00\x00\x00\x00", 8));
    r_x9 = 0x40000;
    OK(uc_reg_write(uc, UC_ARM64_REG_X9, &r_x9));
    r_x8 = 0xdeadbeafdeadbeaf;
    OK(uc_reg_write(uc, UC_ARM64_REG_X8, &r_x8));

    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_mem_read(uc, 0x40000, (void *)&mem, 8));

    TEST_CHECK(LEINT64(mem) == r_x8);

    OK(uc_close(uc));
}

static void test_arm64_read_sctlr(void)
{
    uc_engine *uc;
    uc_arm64_cp_reg reg;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN | UC_MODE_ARM, &uc));

    // SCTLR_EL1. See arm reference.
    reg.crn = 1;
    reg.crm = 0;
    reg.op0 = 0b11;
    reg.op1 = 0;
    reg.op2 = 0;

    OK(uc_reg_read(uc, UC_ARM64_REG_CP_REG, &reg));

    TEST_CHECK((reg.val >> 58) == 0);

    OK(uc_close(uc));
}

static uint32_t test_arm64_mrs_hook_cb(uc_engine *uc, uc_arm64_reg reg,
                                       const uc_arm64_cp_reg *cp_reg)
{
    uint64_t r_x2 = 0x114514;

    OK(uc_reg_write(uc, reg, &r_x2));

    // Skip
    return 1;
}

static void test_arm64_mrs_hook(void)
{
    uc_engine *uc;
    uc_hook hk;
    uint64_t r_x2;
    // mrs        x2, tpidrro_el0
    char code[] = "\x62\xd0\x3b\xd5";

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN | UC_MODE_ARM,
                    code, sizeof(code) - 1, UC_CPU_ARM64_A72);

    OK(uc_hook_add(uc, &hk, UC_HOOK_INSN, (void *)test_arm64_mrs_hook_cb, NULL,
                   1, 0, UC_ARM64_INS_MRS));

    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &r_x2));

    TEST_CHECK(r_x2 == 0x114514);

    OK(uc_hook_del(uc, hk));

    OK(uc_close(uc));
}

static bool test_arm64_correct_address_in_small_jump_hook_callback(
    uc_engine *uc, int type, uint64_t address, int size, int64_t value,
    void *user_data)
{
    // Check registers
    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7F00);
    TEST_CHECK(r_pc == 0x7F00);

    // Check address
    // printf("%lx\n", address);
    TEST_CHECK(address == 0x7F00);

    return false;
}

static void test_arm64_correct_address_in_small_jump_hook(void)
{
    uc_engine *uc;
    // mov x0, 0x7F00;
    // br x0
    char code[] = "\x00\xe0\x8f\xd2\x00\x00\x1f\xd6";

    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    uc_hook hook;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_UNMAPPED,
                   test_arm64_correct_address_in_small_jump_hook_callback, NULL,
                   1, 0));

    uc_assert_err(
        UC_ERR_FETCH_UNMAPPED,
        uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7F00);
    TEST_CHECK(r_pc == 0x7F00);

    OK(uc_close(uc));
}

static bool test_arm64_correct_address_in_long_jump_hook_callback(
    uc_engine *uc, int type, uint64_t address, int size, int64_t value,
    void *user_data)
{
    // Check registers
    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7FFFFFFFFFFFFF00);
    TEST_CHECK(r_pc == 0x7FFFFFFFFFFFFF00);

    // Check address
    // printf("%lx\n", address);
    TEST_CHECK(address == 0x7FFFFFFFFFFFFF00);

    return false;
}

static void test_arm64_correct_address_in_long_jump_hook(void)
{
    uc_engine *uc;
    // mov x0, 0x7FFFFFFFFFFFFF00;
    // br x0
    char code[] = "\xe0\xdb\x78\xb2\x00\x00\x1f\xd6";

    uint64_t r_x0 = 0x0;
    uint64_t r_pc = 0x0;
    uc_hook hook;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_UNMAPPED,
                   test_arm64_correct_address_in_long_jump_hook_callback, NULL,
                   1, 0));

    uc_assert_err(
        UC_ERR_FETCH_UNMAPPED,
        uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    TEST_CHECK(r_x0 == 0x7FFFFFFFFFFFFF00);
    TEST_CHECK(r_pc == 0x7FFFFFFFFFFFFF00);

    OK(uc_close(uc));
}

static void test_arm64_block_sync_pc_cb(uc_engine *uc, uint64_t addr,
                                        uint32_t size, void *data)
{
    uint64_t pc;
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, (void *)&pc));
    TEST_CHECK(pc == addr);
    uint64_t val = code_start;
    bool first = *(bool *)data;
    if (first) {
        OK(uc_reg_write(uc, UC_ARM64_REG_PC, (void *)&val));
        *(bool *)data = false;
    }
}

static void test_arm64_block_sync_pc(void)
{
    uc_engine *uc;
    // add x0, x0, #1234;bl t;t:mov x1, #5678;
    const char code[] = "\x00\x48\x13\x91\x01\x00\x00\x94\xc1\xc5\x82\xd2";
    uc_hook hk;
    uint64_t x0;
    bool data = true;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &hk, UC_HOOK_BLOCK, test_arm64_block_sync_pc_cb,
                   (void *)&data, code_start + 8, code_start + 12));

    x0 = 0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, (void *)&x0));
    OK(uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, (void *)&x0));

    TEST_CHECK(x0 == (1234 * 2));

    OK(uc_hook_del(uc, hk));
    OK(uc_close(uc));
}

static bool
test_arm64_block_invalid_mem_read_write_sync_cb(uc_engine *uc, int type,
                                                uint64_t address, int size,
                                                int64_t value, void *user_data)
{
    return 0;
}

static void test_arm64_block_invalid_mem_read_write_sync(void)
{
    uc_engine *uc;
    // mov x0, #1
    // mov x1, #2
    // ldr x0, [x1]
    const char code[] = "\x20\x00\x80\xd2\x41\x00\x80\xd2\x20\x00\x40\xf9";
    uint64_t r_pc, r_x0, r_x1;
    uc_hook hk;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);

    OK(uc_hook_add(uc, &hk, UC_HOOK_MEM_READ,
                   test_arm64_block_invalid_mem_read_write_sync_cb, NULL, 1,
                   0));

    uc_assert_err(
        UC_ERR_READ_UNMAPPED,
        uc_emu_start(uc, code_start, code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &r_pc));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &r_x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &r_x1));

    TEST_CHECK(r_pc == code_start + 8);
    TEST_CHECK(r_x0 == 1);
    TEST_CHECK(r_x1 == 2);

    OK(uc_close(uc));
}

static void test_arm64_mmu(void)
{
    uc_engine *uc;
    char *data;
    char tlbe[8];
    uint64_t x0, x1, x2;
    /*
     * Not exact the binary, but aarch64-linux-gnu-as generate this code and
     reference sometimes data after ttb0_base.
     * // Read data from physical address
     * ldr X0, =0x40000000
     * ldr X1, [X0]

     * // Initialize translation table control registers
     * ldr X0, =0x180803F20
     * msr TCR_EL1, X0
     * ldr X0, =0xFFFFFFFF
     * msr MAIR_EL1, X0

     * // Set translation table
     * adr X0, ttb0_base
     * msr TTBR0_EL1, X0

     * // Enable caches and the MMU
     * mrs X0, SCTLR_EL1
     * orr X0, X0, #(0x1 << 2) // The C bit (data cache).
     * orr X0, X0, #(0x1 << 12) // The I bit (instruction cache)
     * orr X0, X0, #0x1 // The M bit (MMU).
     * msr SCTLR_EL1, X0
     * dsb SY
     * isb

     * // Read the same memory area through virtual address
     * ldr X0, =0x80000000
     * ldr X2, [X0]
     *
     * // Stop
     * b .
     */
    char code[] = "\x00\x81\x00\x58\x01\x00\x40\xf9\x00\x81\x00\x58\x40\x20\x18"
                  "\xd5\x00\x81\x00\x58\x00\xa2\x18\xd5\x40\x7f\x00\x10\x00\x20"
                  "\x18\xd5\x00\x10\x38\xd5\x00\x00\x7e\xb2\x00\x00\x74\xb2\x00"
                  "\x00\x40\xb2\x00\x10\x18\xd5\x9f\x3f\x03\xd5\xdf\x3f\x03\xd5"
                  "\xe0\x7f\x00\x58\x02\x00\x40\xf9\x00\x00\x00\x14\x1f\x20\x03"
                  "\xd5\x1f\x20\x03\xd5\x1F\x20\x03\xD5\x1F\x20\x03\xD5";

    data = malloc(0x1000);
    TEST_CHECK(data != NULL);

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_CPU));
    OK(uc_mem_map(uc, 0, 0x2000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0, code, sizeof(code) - 1));

    // generate tlb entries
    tlbe[0] = 0x41;
    tlbe[1] = 0x07;
    tlbe[2] = 0;
    tlbe[3] = 0;
    tlbe[4] = 0;
    tlbe[5] = 0;
    tlbe[6] = 0;
    tlbe[7] = 0;
    OK(uc_mem_write(uc, 0x1000, tlbe, sizeof(tlbe)));
    tlbe[3] = 0x40;
    OK(uc_mem_write(uc, 0x1008, tlbe, sizeof(tlbe)));
    OK(uc_mem_write(uc, 0x1010, tlbe, sizeof(tlbe)));
    OK(uc_mem_write(uc, 0x1018, tlbe, sizeof(tlbe)));

    // mentioned data referenced by the asm generated my aarch64-linux-gnu-as
    tlbe[0] = 0;
    tlbe[1] = 0;
    OK(uc_mem_write(uc, 0x1020, tlbe, sizeof(tlbe)));
    tlbe[0] = 0x20;
    tlbe[1] = 0x3f;
    tlbe[2] = 0x80;
    tlbe[3] = 0x80;
    tlbe[4] = 0x1;
    OK(uc_mem_write(uc, 0x1028, tlbe, sizeof(tlbe)));
    tlbe[0] = 0xff;
    tlbe[1] = 0xff;
    tlbe[2] = 0xff;
    tlbe[3] = 0xff;
    tlbe[4] = 0x00;
    OK(uc_mem_write(uc, 0x1030, tlbe, sizeof(tlbe)));
    tlbe[0] = 0x00;
    tlbe[1] = 0x00;
    tlbe[2] = 0x00;
    tlbe[3] = 0x80;
    OK(uc_mem_write(uc, 0x1038, tlbe, sizeof(tlbe)));

    for (size_t i = 0; i < 0x1000; i++) {
        data[i] = 0x44;
    }
    OK(uc_mem_map_ptr(uc, 0x40000000, 0x1000, UC_PROT_READ, data));

    OK(uc_emu_start(uc, 0, 0x44, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_read(uc, UC_ARM64_REG_X2, &x2));

    TEST_CHECK(x0 == 0x80000000);
    TEST_CHECK(x1 == 0x4444444444444444);
    TEST_CHECK(x2 == 0x4444444444444444);
    free(data);
    OK(uc_close(uc));
}

static void test_arm64_last_region_split(void)
{
    uc_engine *uc;
    const uint64_t page = 4096;
    const uint64_t base = UINT64_MAX - (3 * page - 1);
    uc_mem_region *regions;
    uint32_t count;
    uint8_t bytes[3 * 4096] = {0};
    uint8_t value;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    bytes[sizeof(bytes) - 1] = 0x5a;
    OK(uc_mem_map_ptr(uc, base, sizeof(bytes), UC_PROT_ALL, bytes));
    OK(uc_mem_protect(uc, base + page, page, UC_PROT_READ));
    OK(uc_mem_regions(uc, &regions, &count));
    if (TEST_CHECK(count == 3)) {
        TEST_CHECK(regions[0].perms == UC_PROT_ALL);
        TEST_CHECK(regions[1].perms == UC_PROT_READ);
        TEST_CHECK(regions[2].perms == UC_PROT_ALL);
        TEST_CHECK(regions[2].end == UINT64_MAX);
    }
    uc_free(regions);
    OK(uc_mem_read(uc, UINT64_MAX, &value, 1));
    TEST_CHECK(value == 0x5a);
    OK(uc_close(uc));

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, base, 3 * page, UC_PROT_ALL));
    OK(uc_mem_write(uc, UINT64_MAX, &bytes[sizeof(bytes) - 1], 1));
    OK(uc_mem_unmap(uc, base, page));
    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc, base, &value, 1));
    value = 0;
    OK(uc_mem_read(uc, UINT64_MAX, &value, 1));
    TEST_CHECK(value == 0x5a);
    OK(uc_mem_unmap(uc, base + 2 * page, page));
    OK(uc_mem_read(uc, base + page, &value, 1));
    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc, UINT64_MAX, &value, 1));
    OK(uc_close(uc));
}

static void test_arm64_protect_unmap_wrap(void)
{
    uc_engine *uc;
    const uint64_t page = 4096, top = UINT64_MAX - (page - 1);
    uc_mem_region *regions;
    uint32_t count;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, 0, page, UC_PROT_ALL));
    OK(uc_mem_map(uc, top, page, UC_PROT_ALL));
    uc_assert_err(UC_ERR_ARG, uc_mem_protect(uc, top, page * 2, UC_PROT_READ));
    uc_assert_err(UC_ERR_ARG, uc_mem_unmap(uc, top, page * 2));
    OK(uc_mem_regions(uc, &regions, &count));
    if (TEST_CHECK(count == 2)) {
        TEST_CHECK(regions[0].perms == UC_PROT_ALL);
        TEST_CHECK(regions[1].perms == UC_PROT_ALL);
    }
    uc_free(regions);
    OK(uc_close(uc));
}

static void test_arm64_ram_permission_toggle(void)
{
    uc_engine *uc;
    // str w0, [x1]
    const char code[] = "\x20\x00\x00\xb9";
    const uint64_t target = 0x20000;
    uint8_t data[4096] = {0};

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A57);
    OK(uc_mem_map_ptr(uc, target, sizeof(data), UC_PROT_ALL, data));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &target));
    for (uint64_t i = 1; i <= 8; i++) {
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &i));
        OK(uc_mem_protect(uc, target, sizeof(data), UC_PROT_READ));
        uc_assert_err(UC_ERR_WRITE_PROT,
                      uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        TEST_CHECK(data[0] == i - 1);
        OK(uc_mem_protect(uc, target, sizeof(data), UC_PROT_READ | UC_PROT_WRITE));
        OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        TEST_CHECK(data[0] == i);
    }
    OK(uc_close(uc));
}

static void test_arm64_sparse_ram_insert(void)
{
    uc_engine *uc;
    enum { page = 4096, count = 64 };
    const uint64_t base = 0x700000000000ULL;
    const uint64_t tag = 1ULL << 56;
    uint8_t anchor[page] = {0x7a};
    uint8_t data[count][page] = {0};
    uint8_t value;
    uc_mem_map_ptr_entry initial[] = {
        {base, page, UC_PROT_READ, anchor},
        {base | tag, page, UC_PROT_READ, anchor},
    };

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map_ptr_batch(uc, initial, 2));
    /* Fill gaps out of order across multiple radix levels. Keep a lookup
     * cached while the dispatch section array grows through 16, 32 and 64. */
    for (unsigned i = 0; i < count; i++) {
        unsigned slot = (i * 37) % count;
        uint64_t addr = base + ((uint64_t)(slot + 1) << 21);

        OK(uc_mem_read(uc, base, &value, 1));
        TEST_CHECK(value == anchor[0]);
        data[slot][0] = slot + 1;
        OK(uc_mem_map_ptr(uc, addr, page, UC_PROT_READ, data[slot]));
        OK(uc_mem_read(uc, base, &value, 1));
        TEST_CHECK(value == anchor[0]);
    }
    OK(uc_mem_map(uc, 0, page, UC_PROT_ALL));
    OK(uc_mem_map_ptr(uc, UINT64_MAX - page + 1, page, UC_PROT_READ, anchor));
    uc_assert_err(UC_ERR_MAP, uc_mem_map(uc, base, page, UC_PROT_ALL));
    for (unsigned i = 0; i < count; i++) {
        uint64_t addr = base + ((uint64_t)(i + 1) << 21);
        OK(uc_mem_read(uc, addr, &value, 1));
        TEST_CHECK(value == i + 1);
        uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc, addr + page, &value, 1));
    }
    OK(uc_mem_read(uc, base | tag, &value, 1));
    TEST_CHECK(value == anchor[0]);
    OK(uc_mem_read(uc, UINT64_MAX - page + 1, &value, 1));
    TEST_CHECK(value == anchor[0]);
    OK(uc_close(uc));
}

static void test_arm64_insert_exec_page(void)
{
    uc_engine *uc;
    const uint64_t boundary = code_start + code_len;
    const uint64_t start = boundary - 4;
    uint8_t add_one[4096] = {0x00, 0x04, 0x00, 0x11}; // add w0, w0, #1
    uint8_t add_two[4096] = {0x00, 0x08, 0x00, 0x11}; // add w0, w0, #2
    uint64_t x0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, code_start, code_len, UC_PROT_ALL));
    OK(uc_mem_write(uc, start, add_one, 4));
    uc_assert_err(UC_ERR_FETCH_UNMAPPED,
                  uc_emu_start(uc, start, boundary + 4, 0, 0));
    OK(uc_mem_map_ptr(uc, boundary, sizeof(add_one), UC_PROT_READ, add_one));
    uc_assert_err(UC_ERR_FETCH_PROT,
                  uc_emu_start(uc, start, boundary + 4, 0, 0));
    OK(uc_mem_protect(uc, boundary, sizeof(add_one), UC_PROT_ALL));
    x0 = 0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_emu_start(uc, start, boundary + 4, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 2);

    OK(uc_mem_unmap(uc, boundary, sizeof(add_one)));
    OK(uc_mem_map_ptr(uc, boundary, sizeof(add_two), UC_PROT_ALL, add_two));
    OK(uc_emu_start(uc, start, boundary + 4, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 5);
    OK(uc_close(uc));
}

/* Stop on SVC without changing the configured exit address. */
static void arm64_stop_on_svc(uc_engine *uc, uint32_t intno, void *opaque)
{
    TEST_CHECK(intno == 2);
    OK(uc_emu_stop(uc));
}

struct arm64_observations {
    uc_hook self;
    unsigned reads, writes, after, code, block, mrs, once;
};

static void arm64_memory_event(uc_engine *uc, uc_mem_type type, uint64_t addr,
                               int size, int64_t value, void *opaque)
{
    struct arm64_observations *s = opaque;
    TEST_CHECK(addr == code_start + 4096 && size == 8);
    if (type == UC_MEM_READ) s->reads++;
    if (type == UC_MEM_WRITE) s->writes++;
    if (type == UC_MEM_READ_AFTER) s->after++;
}

static void arm64_observe_pc(uc_engine *uc, uint64_t pc, uint32_t size,
                             void *opaque)
{
    struct arm64_observations *s = opaque;
    if (pc == code_start && size == 20) {
        s->block++;
    } else {
        TEST_CHECK(pc == code_start + 4 && size == 4);
        s->code++;
    }
}

static uint32_t arm64_observe_mrs(uc_engine *uc, uc_arm64_reg reg,
                                  const uc_arm64_cp_reg *cp, void *opaque)
{
    struct arm64_observations *s = opaque;
    TEST_CHECK(reg == UC_ARM64_REG_X2);
    s->mrs++;
    return 0;
}

static void arm64_unsubscribe_once(uc_engine *uc, uint64_t pc, uint32_t size,
                                   void *opaque)
{
    struct arm64_observations *s = opaque;
    s->once++;
    OK(uc_hook_del(uc, s->self));
}

static void test_arm64_warm_hooks(void)
{
    /* ldr x0,[x1], add x0,x0,#1, str x0,[x1], mrs x2,nzcv, svc #0 */
    const uint32_t program[] = {
        LEINT32(0xf9400020), LEINT32(0x91000400), LEINT32(0xf9000020),
        LEINT32(0xd53b4202), LEINT32(0xd4000001)
    };
    uc_engine *uc;
    uc_hook intr, data, code, block, mrs;
    struct arm64_observations s = {0};
    uint64_t addr = code_start + 4096, value;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)program,
                    sizeof(program), UC_CPU_ARM64_A72);
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &addr));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));

    /* Keep the same entry and exit throughout. Each new observer must
     * become visible independently, including an interior instruction. */
    OK(uc_hook_add(uc, &data, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE |
                   UC_HOOK_MEM_READ_AFTER, arm64_memory_event, &s, addr, addr));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.reads == 1 && s.writes == 1 && s.after == 1);
    OK(uc_hook_add(uc, &code, UC_HOOK_CODE, arm64_observe_pc, &s,
                   code_start + 4, code_start + 4));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.code == 1);
    OK(uc_hook_add(uc, &block, UC_HOOK_BLOCK, arm64_observe_pc, &s,
                   code_start, code_start));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.block == 1 && s.code == 2);
    OK(uc_hook_add(uc, &mrs, UC_HOOK_INSN, arm64_observe_mrs, &s,
                   code_start + 12, code_start + 12, UC_ARM64_INS_MRS));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.mrs == 1);
    OK(uc_hook_del(uc, mrs));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.mrs == 1);
    OK(uc_hook_del(uc, code));
    OK(uc_hook_del(uc, block));
    OK(uc_hook_del(uc, data));
    OK(uc_hook_del(uc, data));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.reads == 5 && s.writes == 5 && s.after == 5);
    TEST_CHECK(s.block == 3 && s.code == 4 && s.mrs == 1);

    OK(uc_hook_add(uc, &s.self, UC_HOOK_CODE, arm64_unsubscribe_once, &s, 1, 0));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    OK(uc_emu_start(uc, code_start, 0, 0, 0));
    TEST_CHECK(s.once == 1);
    OK(uc_mem_read(uc, addr, &value, sizeof(value)));
    TEST_CHECK(value == LEINT64(9));
    uc_assert_err(UC_ERR_HOOK, uc_hook_add(uc, &code, 0, arm64_observe_pc, &s, 1, 0));
    TEST_CHECK(code == 0);
    uc_assert_err(UC_ERR_ARG, uc_hook_add(uc, &code, UC_HOOK_CODE, NULL, &s, 1, 0));
    OK(uc_close(uc));
}

static void test_arm64_warm_exits(void)
{
    /* Four increments followed by SVC. Move the stop into a previously
     * longer block, including its first PC, then remove all stops. */
    const uint32_t program[] = {
        LEINT32(0x91000400), LEINT32(0x91000400), LEINT32(0x91000400),
        LEINT32(0x91000400), LEINT32(0xd4000001)
    };
    const unsigned ends[] = {5, 2, 0, 3, 5, 1, 5};
    uint64_t pc, x0, zero = 0;
    uc_engine *uc;
    uc_hook intr;
    uc_tb tb;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)program,
                    sizeof(program), UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_ctl_request_cache(uc, code_start, &tb));
    for (unsigned multi = 0; multi < 2; ++multi) {
        if (multi) OK(uc_ctl_exits_enable(uc));
        for (unsigned i = 0; i < sizeof(ends) / sizeof(ends[0]); ++i) {
            uint64_t exits[] = {code_start + 4 * ends[i], code_start + 24};
            if (multi) OK(uc_ctl_set_exits(uc, exits, (size_t)(ends[i] == 5 ? 0 : 2)));
            OK(uc_reg_write(uc, UC_ARM64_REG_X0, &zero));
            OK(uc_emu_start(uc, code_start, multi ? code_start : exits[0], 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
            OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
            TEST_CHECK(pc == exits[0] && x0 == (ends[i] == 5 ? 4 : ends[i]));
        }
    }
    OK(uc_ctl_exits_disable(uc));
    OK(uc_emu_start(uc, code_start, code_start + 8, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    TEST_CHECK(pc == code_start + 8);
    OK(uc_close(uc));
}

static void test_arm64_host_write_alias(void)
{
    uint8_t host[4096 + 4] = {0};
    const uint32_t program[] = {LEINT32(0x91000400), LEINT32(0xd4000001)};
    const uint32_t add_two = LEINT32(0x91000800);
    const uint64_t data = code_start + 0x10000;
    uc_engine *uc;
    uc_hook intr;
    uint64_t x0 = 0;
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_set_page_size(uc, 4096));
    OK(uc_mem_map_ptr(uc, code_start, 4096, UC_PROT_READ | UC_PROT_EXEC, host + 4));
    OK(uc_mem_map_ptr(uc, data, 4096, UC_PROT_READ | UC_PROT_WRITE, host));
    OK(uc_mem_write(uc, code_start + 16, program, sizeof(program)));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_emu_start(uc, code_start + 16, 0, 0, 0));
    OK(uc_mem_write(uc, data + 20, &add_two, sizeof(add_two)));
    OK(uc_emu_start(uc, code_start + 16, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 3);
    OK(uc_close(uc));
}

static void test_arm64_revoke_exec(void)
{
    const uint64_t page = code_start;
    const uint64_t pc = page + 0x124;
    const char code[] = "\x00\x04\x00\x11\x01\x00\x00\xd4"; // add w0,w0,#1; svc #0
    const char patch[] = "\x00\x08\x00\x11"; // add w0,w0,#2
    const unsigned rx = UC_PROT_READ | UC_PROT_EXEC;
    const uint64_t alias = page + 0x100000;
    unsigned char host[4096 + 4] = {0};
    unsigned i;

    for (i = 0; i < 3; i++) {
        uc_engine *uc;
        uc_hook intr;
        uint64_t x0 = 0;

        OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
        OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
        if (i == 0) {
            OK(uc_mem_map(uc, page, 4096, rx));
        } else {
            OK(uc_mem_map_ptr(uc, page, 4096, rx, host + 4));
            if (i == 2) {
                OK(uc_mem_map_ptr(uc, alias, 4096, rx, host + 4));
            }
        }
        OK(uc_mem_write(uc, pc, code, sizeof(code) - 1));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_mem_protect(uc, page, 4096, UC_PROT_READ));
        uc_assert_err(UC_ERR_FETCH_PROT, uc_emu_start(uc, pc, 0, 0, 0));
        uc_assert_err(UC_ERR_FETCH_PROT, uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 1);

        if (i == 2) {
            OK(uc_emu_start(uc, alias + (pc - page), 0, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
            TEST_CHECK(x0 == 2);
        }
        OK(uc_mem_protect(uc, page, 4096, rx));
        OK(uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_mem_protect(uc, page, 4096, UC_PROT_READ | UC_PROT_WRITE));
        OK(uc_mem_write(uc, pc, patch, sizeof(patch) - 1));
        OK(uc_mem_protect(uc, page, 4096, rx));
        OK(uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == (i == 2 ? 5 : 4));
        OK(uc_mem_unmap(uc, page, 4096));
        uc_assert_err(UC_ERR_FETCH_UNMAPPED, uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_mem_map(uc, page, 4096, rx));
        OK(uc_mem_write(uc, pc, code, sizeof(code) - 1));
        OK(uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == (i == 2 ? 6 : 5));
        OK(uc_close(uc));
    }
}

enum arm64_fetch_repair {
    ARM64_FETCH_PROTECT,
    ARM64_FETCH_REPLACE,
    ARM64_FETCH_MAP,
    ARM64_FETCH_PRETRANSLATE,
};

struct arm64_fetch_state {
    enum arm64_fetch_repair action;
    unsigned calls;
};

static bool arm64_repair_fetch(uc_engine *uc, uc_mem_type type, uint64_t addr,
                               int size, int64_t value, void *opaque)
{
    struct arm64_fetch_state *state = opaque;
    const unsigned rx = UC_PROT_READ | UC_PROT_EXEC;
    const char code[] = "\x00\x08\x00\x11\x01\x00\x00\xd4"; // add w0,w0,#2; svc #0

    TEST_CHECK(addr == code_start + 0x124 && size == 4 && value == 0);
    if (++state->calls > 1) {
        TEST_CHECK(type == UC_MEM_FETCH_PROT);
        return false;
    }
    TEST_CHECK(type == (state->action < ARM64_FETCH_MAP ? UC_MEM_FETCH_PROT
                                                        : UC_MEM_FETCH_UNMAPPED));
    if (state->action == ARM64_FETCH_PROTECT) {
        OK(uc_mem_protect(uc, code_start, 4096, rx));
    } else {
        if (state->action == ARM64_FETCH_REPLACE) {
            OK(uc_mem_unmap(uc, code_start, 4096));
            /* Allocate a data page so the new code has a different RAM offset. */
            OK(uc_mem_map(uc, code_start + 4096, 4096, UC_PROT_READ | UC_PROT_WRITE));
        }
        OK(uc_mem_map(uc, code_start, 4096, rx));
        OK(uc_mem_write(uc, addr, code, sizeof(code) - 1));
    }
    return true;
}

static void test_arm64_fetch_repair(void)
{
    const uint64_t start = code_start + 0x124;
    const char code[] = "\x00\x04\x00\x11\x01\x00\x00\xd4"; // add w0,w0,#1; svc #0
    enum arm64_fetch_repair action;

    for (action = ARM64_FETCH_PROTECT; action <= ARM64_FETCH_PRETRANSLATE; action++) {
        struct arm64_fetch_state state = {action, 0};
        const uint64_t step = action == ARM64_FETCH_PROTECT ? 1 : 2;
        uint64_t x0 = 0, pc;
        uc_engine *uc;
        uc_hook intr, fault;
        unsigned i;

        OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
        OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
        OK(uc_hook_add(uc, &fault, UC_HOOK_MEM_FETCH_PROT | UC_HOOK_MEM_FETCH_UNMAPPED,
                       arm64_repair_fetch, &state, 1, 0));
        if (action < ARM64_FETCH_MAP) {
            OK(uc_mem_map(uc, code_start, 4096, UC_PROT_READ | UC_PROT_WRITE));
            OK(uc_mem_write(uc, start, code, sizeof(code) - 1));
        } else if (action == ARM64_FETCH_PRETRANSLATE) {
            uc_tb tb;
            OK(uc_ctl_request_cache(uc, start, &tb));
            TEST_CHECK(tb.pc == start);
        }

        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        for (i = 1; i <= 2; i++) {
            OK(uc_emu_start(uc, start, 0, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
            TEST_CHECK(x0 == step * i && state.calls == 1);
        }

        OK(uc_mem_protect(uc, code_start, 4096, UC_PROT_READ));
        for (i = 1; i <= 2; i++) {
            uc_assert_err(UC_ERR_FETCH_PROT, uc_emu_start(uc, start, 0, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
            OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
            TEST_CHECK(pc == start && x0 == 2 * step && state.calls == 1 + i);
        }
        OK(uc_mem_protect(uc, code_start, 4096, UC_PROT_READ | UC_PROT_EXEC));
        OK(uc_emu_start(uc, start, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 3 * step && state.calls == 3);
        OK(uc_close(uc));
    }
}

static bool arm64_translate_exec(uc_engine *uc, uint64_t va, uc_mem_type type,
                                 uc_tlb_entry *entry, void *opaque)
{
    /* The VA numerically equal to the physical code page goes elsewhere. */
    entry->paddr = va == 0x30000 ? 0x20000 : 0x21000;
    entry->perms = UC_PROT_READ | UC_PROT_EXEC;
    return true;
}

static void test_arm64_revoke_physical_exec(void)
{
    uc_engine *uc;
    uc_hook intr, tlb;
    const char code[] = "\x00\x04\x00\x11\x01\x00\x00\xd4"; // add w0,w0,#1; svc #0
    const unsigned rx = UC_PROT_READ | UC_PROT_EXEC;
    uint64_t x0 = 0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &tlb, UC_HOOK_TLB_FILL, arm64_translate_exec, NULL, 1, 0));
    OK(uc_mem_map(uc, 0x20000, 4096, rx));
    OK(uc_mem_map(uc, 0x21000, 4096, rx));
    OK(uc_mem_write(uc, 0x20000, code, sizeof(code) - 1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_emu_start(uc, 0x30000, 0, 0, 0));
    OK(uc_mem_protect(uc, 0x20000, 4096, UC_PROT_READ));
    uc_assert_err(UC_ERR_FETCH_PROT, uc_emu_start(uc, 0x30000, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 1);
    OK(uc_close(uc));
}

static void test_arm64_remap_physical_exec(void)
{
    uint32_t images[2][1024] = {
        {LEINT32(0x91000400), LEINT32(0xd4000001)},
        {LEINT32(0x91000800), LEINT32(0xd4000001)}
    };
    const unsigned rx = UC_PROT_READ | UC_PROT_EXEC;
    uc_engine *uc;
    uc_hook intr, tlb;
    uint64_t x0 = 0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_hook_add(uc, &tlb, UC_HOOK_TLB_FILL, arm64_translate_exec, NULL, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    for (unsigned i = 0; i < 4; i++) {
        /* Reuse the only RAM slot. No host write can mask a stale TB. */
        OK(uc_mem_map_ptr(uc, 0x20000, 4096, rx, images[i % 2]));
        OK(uc_emu_start(uc, 0x30000, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == (i + 1) + (i + 1) / 2);
        TEST_MSG("mapping %u, x0=%llu", i, (unsigned long long)x0);
        OK(uc_mem_unmap(uc, 0x20000, 4096));
    }
    OK(uc_close(uc));
}

static void test_arm64_remove_fragmented_cache(void)
{
    uint32_t a[1024] = {0}, b[1024] = {0};
    const uint64_t pc = code_start + sizeof(a);
    const unsigned rx = UC_PROT_READ | UC_PROT_EXEC;
    uc_engine *uc;
    uc_hook intr;
    uint64_t x0 = 0;
    a[1023] = b[0] = LEINT32(0x91000400);
    b[1] = LEINT32(0xd4000001);

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_mem_map_ptr(uc, code_start, sizeof(a), rx, a));
    OK(uc_mem_map(uc, pc + sizeof(b), 4096, UC_PROT_READ));
    OK(uc_mem_map_ptr(uc, pc, sizeof(b), rx, b));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_emu_start(uc, pc - 4, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 2);
    a[1023] = b[0] = LEINT32(0x91000800);
    OK(uc_ctl_remove_cache(uc, pc - 4, pc + 4));
    OK(uc_emu_start(uc, pc - 4, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 6);
    TEST_MSG("fragmented range, x0=%llu", (unsigned long long)x0);
    OK(uc_mem_unmap(uc, code_start, sizeof(a)));
    b[0] = LEINT32(0x91001000);
    OK(uc_ctl_remove_cache(uc, pc - 4, pc + 4));
    OK(uc_emu_start(uc, pc, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 10);
    TEST_MSG("hole in range, x0=%llu", (unsigned long long)x0);
    b[0] = LEINT32(0x91000400);
    OK(uc_ctl_remove_cache(uc, (uint64_t)0, UINT64_MAX));
    OK(uc_emu_start(uc, pc, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 11);
    OK(uc_close(uc));
}

static void test_arm64_restore_code_snapshot(void)
{
    for (unsigned mode = 0; mode < 4; mode++) {
        unsigned detach = mode & 1;
        unsigned perms = mode & 2 ? UC_PROT_ALL : UC_PROT_READ | UC_PROT_EXEC;
        uint32_t image[1024] = {LEINT32(0x91000400), LEINT32(0xd4000001)};
        const uint32_t add_two = LEINT32(0x91000800);
        uint32_t word = 0;
        uint64_t x0 = 0;
        uc_engine *uc;
        uc_context *ctx;
        uc_hook intr;

        OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
        OK(uc_mem_map_ptr(uc, code_start, sizeof(image), perms, image));
        OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
        OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));
        OK(uc_context_alloc(uc, &ctx));
        OK(uc_context_save(uc, ctx));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_mem_write(uc, code_start, &add_two, sizeof(add_two)));
        OK(uc_emu_start(uc, code_start, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 2);
        if (detach) {
            OK(uc_mem_unmap(uc, code_start, sizeof(image)));
        }
        OK(uc_context_restore(uc, ctx));
        /* Reuse the old copy-on-write slot without touching the program. */
        OK(uc_mem_write(uc, code_start + 64, &add_two, sizeof(add_two)));
        OK(uc_mem_read(uc, code_start, &word, sizeof(word)));
        TEST_CHECK(word == image[0]);
        OK(uc_emu_start(uc, code_start, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 3);
        TEST_MSG("mode %u, x0=%llu", mode, (unsigned long long)x0);
        OK(uc_context_free(ctx));
        OK(uc_close(uc));
    }
}

static void test_arm64_guest_write_alias(void)
{
    const uint32_t writer[] = {LEINT32(0xb9000022), LEINT32(0xd4000001)};
    const uint64_t data = code_start + 0x10000;
    const uint64_t pc = data + 0x20000;
    const unsigned rx = UC_PROT_READ | UC_PROT_EXEC;
    const unsigned rw = UC_PROT_READ | UC_PROT_WRITE;

    for (unsigned i = 0; i < 4; i++) {
        uint32_t host[1024 + 16] = {0};
        unsigned skew = (i & 1) ? 16 : 0;
        uint64_t write = data + skew * sizeof(*host);
        uc_engine *uc;
        uc_hook intr;
        uint64_t x0 = 0;

        host[skew] = LEINT32(0x91000400);
        host[skew + 1] = LEINT32(0xd4000001);
        uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)writer,
                        sizeof(writer), UC_CPU_ARM64_A72);
        OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X1, &write));
        if (i < 2) {
            uint32_t add = 0x91000400;
            OK(uc_mem_map_ptr(uc, data, 4096, rw, host));
            OK(uc_mem_map_ptr(uc, pc, 4096, UC_PROT_READ, host + skew));
            /* A data write can warm the TLB before the other view gains X. */
            OK(uc_reg_write(uc, UC_ARM64_REG_W2, &add));
            OK(uc_emu_start(uc, code_start, 0, 0, 0));
            OK(uc_mem_protect(uc, pc, 4096, rx));
        } else {
            OK(uc_mem_map_ptr(uc, pc, 4096, rx, host + skew));
        }
        OK(uc_emu_start(uc, pc, 0, 0, 0));
        if (i >= 2) {
            OK(uc_mem_map_ptr(uc, data, 4096, rw, host));
        }
        for (unsigned step = 2; step <= 4; step++) {
            uint32_t add = 0x91000000 | (step << 10);
            OK(uc_reg_write(uc, UC_ARM64_REG_W2, &add));
            OK(uc_emu_start(uc, code_start, 0, 0, 0));
            TEST_CHECK(host[skew] == LEINT32(add));
            OK(uc_emu_start(uc, pc, 0, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
            TEST_CHECK(x0 == step * (step + 1) / 2);
            TEST_MSG("alias %u, step %u, x0=%llu", i, step, (unsigned long long)x0);
        }
        OK(uc_mem_protect(uc, data, 4096, UC_PROT_READ));
        uc_assert_err(UC_ERR_WRITE_PROT, uc_emu_start(uc, code_start, 0, 0, 0));
        TEST_CHECK(host[skew] == LEINT32(0x91001000));
        OK(uc_mem_protect(uc, pc, 4096, UC_PROT_READ));
        uc_assert_err(UC_ERR_FETCH_PROT, uc_emu_start(uc, pc, 0, 0, 0));
        OK(uc_close(uc));
    }
}

static void arm64_observe_count_switch(uc_engine *uc, uint64_t pc,
                                       uint32_t size, void *opaque)
{
    unsigned *seen = opaque;
    TEST_CHECK(pc == code_start + 4 * *seen);
    (*seen)++;
}

static void test_arm64_count_hook_switch(void)
{
    uc_engine *uc;
    uc_hook code;
    unsigned i, seen = 0;
    uint64_t x0 = 0;
    /* Warm a counted translation with only its internal counter, then
     * attach and detach a user observer without changing the budget. */
    const char adds[] = "\x00\x04\x00\x91\x00\x04\x00\x91"
                        "\x00\x04\x00\x91\x00\x04\x00\x91";
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, adds, sizeof(adds) - 1,
                    UC_CPU_ARM64_A72);
    for (i = 0; i < 5; ++i) {
        seen = 0;
        x0 = 0;
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        if (i & 1) {
            OK(uc_hook_add(uc, &code, UC_HOOK_CODE, arm64_observe_count_switch,
                           &seen, 1, 0));
        }
        OK(uc_emu_start(uc, code_start, 0, 0, 3));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 3 && seen == ((i & 1) ? 3 : 0));
        if (i & 1) OK(uc_hook_del(uc, code));
    }
    OK(uc_close(uc));
}

struct arm64_count_state {
    unsigned limit, outer, inner, calls;
    bool via_svc;
};

static void arm64_run_counted_child(uc_engine *uc, struct arm64_count_state *s)
{
    uc_context *saved;
    const uint64_t start = code_start + 4096;
    const unsigned expected = s->limit ? s->limit : 5;
    uint64_t pc, x0, x1;

    if (s->calls++ != 0) {
        TEST_CHECK(false);
        return;
    }
    OK(uc_context_alloc(uc, &saved));
    OK(uc_context_save(uc, saved));
    OK(uc_emu_start(uc, start, start + 5 * 4, 0, s->limit));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
    TEST_CHECK(pc == start + 4 * expected);
    TEST_CHECK(x0 == 1 && x1 == expected && s->inner == expected);
    OK(uc_context_restore(uc, saved));
    OK(uc_context_free(saved));
}

static void arm64_count_svc(uc_engine *uc, uint32_t intno, void *opaque)
{
    TEST_CHECK(intno == 2);
    arm64_run_counted_child(uc, opaque);
}

static void arm64_count_observe(uc_engine *uc, uint64_t pc, uint32_t size,
                                void *opaque)
{
    struct arm64_count_state *s = opaque;
    if (pc >= code_start + 4096) {
        TEST_CHECK(pc == code_start + 4096 + 4 * s->inner);
        s->inner++;
    } else {
        TEST_CHECK(pc == code_start + 4 * s->outer);
        s->outer++;
        if (!s->via_svc && pc == code_start + 4) {
            arm64_run_counted_child(uc, s);
        }
    }
}

static void test_arm64_nested_count(void)
{
    const unsigned limits[] = {0, 1, 3};
    unsigned svc, i, budget, k;
    /* Enter a child on instruction two, either before the ADD or from
     * the SVC handler. The outer run must retain its own remaining budget. */
    for (svc = 0; svc < 2; ++svc) {
        uint32_t parent[7], child[5];
        for (k = 0; k < 7; ++k) parent[k] = LEINT32(0x91000400); // add x0,x0,#1
        for (k = 0; k < 5; ++k) child[k] = LEINT32(0x91000421); // add x1,x1,#1
        if (svc) parent[1] = LEINT32(0xd4000001); // svc #0
        for (budget = 0; budget <= 4; budget += 4) {
            const unsigned expected = budget ? budget : 7;
            for (i = 0; i < sizeof(limits) / sizeof(limits[0]); ++i) {
                struct arm64_count_state state = {limits[i], 0, 0, 0, svc};
                uc_engine *uc;
                uc_hook code, intr;
                uint64_t pc, x0, x1, zero = 0;
                uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM,
                                (const char *)parent, sizeof(parent), UC_CPU_ARM64_A72);
                OK(uc_mem_write(uc, code_start + 4096, child, sizeof(child)));
                OK(uc_hook_add(uc, &code, UC_HOOK_CODE, arm64_count_observe,
                               &state, 1, 0));
                if (svc) {
                    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_count_svc,
                                   &state, 1, 0));
                }
                OK(uc_reg_write(uc, UC_ARM64_REG_X0, &zero));
                OK(uc_reg_write(uc, UC_ARM64_REG_X1, &zero));
                OK(uc_emu_start(uc, code_start, code_start + sizeof(parent),
                                0, budget));
                OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
                OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
                OK(uc_reg_read(uc, UC_ARM64_REG_X1, &x1));
                TEST_CHECK(state.calls == 1 && state.outer == expected);
                TEST_CHECK(pc == code_start + 4 * expected);
                TEST_CHECK(x0 == expected - svc && x1 == 0);
                OK(uc_close(uc));
            }
        }
    }
}

struct arm64_timed_run {
    bool loop;
    size_t timed_out;
    unsigned calls;
};

static void arm64_timed_child(uc_engine *uc, uint32_t intno, void *opaque)
{
    struct arm64_timed_run *run = opaque;
    uc_context *saved;
    uint64_t pc;
    run->calls++;
    OK(uc_context_alloc(uc, &saved));
    OK(uc_context_save(uc, saved));
    /* The inner loop either stops on its own timer or hits the count
     * limit at its first instruction. Query before resuming the parent. */
    OK(uc_emu_start(uc, code_start + 4096, 0, run->loop ? 10000 : 500000,
                    run->loop ? 0 : 1));
    OK(uc_query(uc, UC_QUERY_TIMEOUT, &run->timed_out));
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
    TEST_CHECK(pc == code_start + 4096);
    OK(uc_context_restore(uc, saved));
    OK(uc_context_free(saved));
}

static void test_arm64_nested_timeout(void)
{
    const uint32_t parent[] = {LEINT32(0xd4000001), LEINT32(0x91000400)};
    const uint32_t loop = LEINT32(0x14000000); // b .
    uc_engine *uc;
    uc_hook intr;
    struct arm64_timed_run state = {0};
    uint64_t x0 = 0;
    size_t expired;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)parent,
                    sizeof(parent), UC_CPU_ARM64_A72);
    OK(uc_mem_write(uc, code_start + 4096, &loop, sizeof(loop)));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_timed_child, &state, 1, 0));
    for (unsigned i = 0; i < 2; ++i) {
        state.loop = i != 0;
        OK(uc_emu_start(uc, code_start, code_start + sizeof(parent), 2000000, 0));
        OK(uc_query(uc, UC_QUERY_TIMEOUT, &expired));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(!expired && state.timed_out == i);
        TEST_CHECK(x0 == i + 1 && state.calls == i + 1);
    }
    uc_assert_err(UC_ERR_ARG, uc_emu_start(uc, code_start, 0, UINT64_MAX, 1));
    OK(uc_close(uc));
}

static void test_arm64_count_after_warm_branch(void)
{
    uc_engine *uc;
    uc_hook intr;
    const char first[] = "\x00\x04\x00\x11\xff\x03\x00\x14"; // add #1; b next
    const char next[] = "\x00\x08\x00\x11\x00\x10\x00\x11\x01\x00\x00\xd4"; // add #2; add #4; svc
    uint64_t x0, pc;
    unsigned pass;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, first, sizeof(first) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_mem_write(uc, code_start + 4096, next, sizeof(next) - 1));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    for (pass = 0; pass < 2; pass++) {
        x0 = 0;
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_emu_start(uc, code_start, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 7);
        /* The second pass starts with a cold entry but a warm destination. */
        if (pass) OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
        x0 = 0;
        OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_emu_start(uc, code_start, 0, 0, 3));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
        TEST_CHECK(x0 == 3);
        TEST_CHECK(pc == code_start + 4096 + 4);
    }
    OK(uc_close(uc));
}

static bool arm64_map_exec_page(uc_engine *uc, uint64_t vaddr, uc_mem_type type,
                                uc_tlb_entry *entry, void *opaque)
{
    entry->paddr = *(const uint64_t *)opaque;
    entry->perms = UC_PROT_READ | UC_PROT_EXEC;
    return true;
}

static void test_arm64_fetch_remapped_page(void)
{
    uc_engine *uc;
    uc_hook hook, intr;
    const uint64_t va = UINT64_C(0x100000000);
    const uint64_t offset = 0x124;
    const uint64_t pc = va + offset;
    const char add_one[] = "\x00\x04\x00\x11\x01\x00\x00\xd4"; // add w0, w0, #1; svc #0
    const char add_two[] = "\x00\x08\x00\x11\x01\x00\x00\xd4"; // add w0, w0, #2; svc #0
    uint64_t page = code_start;
    uint64_t x0 = 0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_tlb_mode(uc, UC_TLB_VIRTUAL));
    OK(uc_mem_map(uc, page, 8192, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, page + offset, add_one, sizeof(add_one) - 1));
    OK(uc_mem_write(uc, page + 4096 + offset, add_two, sizeof(add_two) - 1));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_hook_add(uc, &hook, UC_HOOK_TLB_FILL, arm64_map_exec_page, &page,
                   va, va + 4095));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));

    /* Keep the translated blocks. Only the physical page behind pc changes. */
    OK(uc_emu_start(uc, pc, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 1);
    page += 4096;
    OK(uc_ctl_flush_tlb(uc));
    OK(uc_emu_start(uc, pc, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 3);
    page -= 4096;
    OK(uc_ctl_flush_tlb(uc));
    OK(uc_emu_start(uc, pc, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 4);
    OK(uc_close(uc));
}

static void test_arm64_store_code_page(void)
{
    uc_engine *uc;
    uc_hook intr;
    const char store[] = "\x22\x00\x00\xb9"; // str w2, [x1]
    const uint64_t pc = code_start + code_len + 0x124;
    const uint64_t page = pc & ~UINT64_C(4095);
    const char code[] = "\x00\x04\x00\x11\x01\x00\x00\xd4"; // add w0, w0, #1; svc #0
    const uint32_t add_one = 0x11000400;
    const uint32_t add_two = 0x11000800;
    uint64_t x0 = 0;
    uint32_t insn;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, store, sizeof(store) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_mem_map(uc, page, 4096, UC_PROT_ALL));
    OK(uc_mem_write(uc, pc, code, sizeof(code) - 1));
    OK(uc_hook_add(uc, &intr, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &x0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &pc));
    OK(uc_reg_write(uc, UC_ARM64_REG_W2, &add_two));
    OK(uc_emu_start(uc, pc, 0, 0, 0));

    /* A guest store must invalidate the existing translation of this page. */
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_emu_start(uc, pc, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 3);

    OK(uc_mem_protect(uc, page, 4096, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_reg_write(uc, UC_ARM64_REG_W2, &add_one));
    uc_assert_err(UC_ERR_WRITE_PROT, uc_emu_start(uc, code_start,
                                                   code_start + 4, 0, 0));
    OK(uc_mem_read(uc, pc, &insn, sizeof(insn)));
    TEST_CHECK(insn == add_two);
    OK(uc_close(uc));
}

static void test_arm64_store_snapshot(void)
{
    uc_engine *uc;
    uc_context *ctx;
    const char store[] = "\x20\x00\x00\xb9"; // str w0, [x1]
    const uint64_t target = 0x20000;
    uint32_t value = 17;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, store, sizeof(store) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_mem_map(uc, target, 4096, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &target));
    OK(uc_reg_write(uc, UC_ARM64_REG_W0, &value));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));
    OK(uc_context_alloc(uc, &ctx));
    OK(uc_context_save(uc, ctx));
    value = 29;
    OK(uc_reg_write(uc, UC_ARM64_REG_W0, &value));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_mem_read(uc, target, &value, sizeof(value)));
    TEST_CHECK(value == 29);
    OK(uc_context_restore(uc, ctx));
    OK(uc_mem_read(uc, target, &value, sizeof(value)));
    TEST_CHECK(value == 17);
    OK(uc_context_free(ctx));
    OK(uc_close(uc));
}

static void check_arm64_code_alias(unsigned skew)
{
    uc_engine *uc;
    uc_hook hook;
    const uint64_t alias = code_start + 0x100000;
    uint8_t buffer[8192 + 4];
    uint8_t *host = buffer + ((-(uintptr_t)buffer) & 4095) + skew;
    uint64_t x0 = 0;

    memcpy(host, "\x40\x05\x80\x52\x01\x00\x00\xd4", 8); // mov w0, #42; svc #0
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map_ptr(uc, code_start, 4096, UC_PROT_ALL, host));
    OK(uc_mem_map_ptr(uc, alias, 4096, UC_PROT_ALL, host));
    OK(uc_hook_add(uc, &hook, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_emu_start(uc, alias, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 42);

    memcpy(host, "\x60\x0c\x80\x52", 4); // mov w0, #99
    OK(uc_emu_start(uc, alias, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 42);
    OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
    OK(uc_emu_start(uc, alias, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 99);

    /* The cached list match may have been the block just removed. */
    OK(uc_mem_unmap(uc, code_start, 4096));
    memcpy(host, "\x40\x05\x80\x52", 4);
    OK(uc_ctl_remove_cache(uc, alias, alias + 4));
    OK(uc_emu_start(uc, alias, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 42);
    OK(uc_close(uc));
}

static void test_arm64_code_alias(void)
{
    check_arm64_code_alias(0);
    check_arm64_code_alias(4);
}

static void test_arm64_invalidate_warm_page(void)
{
    uc_engine *uc;
    uc_hook hook;
    const uint64_t alias = code_start + 0x100000;
    const uint64_t second = code_start + 0x200000;
    uint8_t *buffer = calloc(1, 64 * 4096 + 8192);
    uint64_t x0 = 0;
    TEST_ASSERT(buffer != NULL);
    uint8_t *host = buffer + ((-(uintptr_t)buffer) & 4095);
    uint8_t *other = host + 64 * 4096;

    memcpy(host + 64, "\x40\x05\x80\x52\x01\x00\x00\xd4", 8); // mov w0, #42; svc #0
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map_ptr(uc, code_start, 4096, UC_PROT_ALL, host));
    OK(uc_hook_add(uc, &hook, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));
    OK(uc_emu_start(uc, code_start + 64, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 42);

    /* Warm the page with a different byte range, then invalidate the code. */
    OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
    memcpy(host + 64, "\x60\x0c\x80\x52", 4); // mov w0, #99
    OK(uc_ctl_remove_cache(uc, code_start + 64, code_start + 68));
    OK(uc_emu_start(uc, code_start + 64, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 99);

    /* Distinct host pages whose page numbers select the same cache slot. */
    memcpy(other, host + 64, 8);
    OK(uc_mem_map_ptr(uc, second, 4096, UC_PROT_ALL, other));
    OK(uc_emu_start(uc, second, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 99);
    OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
    memcpy(other, "\x40\x05\x80\x52", 4);
    OK(uc_ctl_remove_cache(uc, second, second + 4));
    OK(uc_emu_start(uc, second, 0, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
    TEST_CHECK(x0 == 42);

    /* An alias added after the first scan must receive the next invalidation.
     * Also cover a partial-page overlap and removal between repeated lookups. */
    for (unsigned skew = 0; skew <= 4; skew += 4) {
        OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
        OK(uc_mem_map_ptr(uc, alias, 4096, UC_PROT_ALL, host + skew));
        OK(uc_emu_start(uc, alias + 64 - skew, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 99);
        /* At skew 4 this first range misses the alias, the write hits both. */
        OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
        OK(uc_mem_write(uc, code_start + 64, "\x40\x05\x80\x52", 4));
        OK(uc_emu_start(uc, alias + 64 - skew, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 42);
        OK(uc_mem_unmap(uc, alias, 4096));
        OK(uc_mem_write(uc, code_start + 64, "\x60\x0c\x80\x52", 4));
        OK(uc_emu_start(uc, code_start + 64, 0, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
        TEST_CHECK(x0 == 99);
    }
    OK(uc_close(uc));
    free(buffer);
}

static void test_arm64_invalidate_many_aliases(void)
{
    uc_engine *uc;
    uc_hook hook;
    uint8_t buffer[8192];
    uint8_t *host = buffer + ((-(uintptr_t)buffer) & 4095);
    uint64_t x0 = 0;

    memcpy(host, "\x40\x05\x80\x52\x01\x00\x00\xd4", 8);
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_hook_add(uc, &hook, UC_HOOK_INTR, arm64_stop_on_svc, NULL, 1, 0));

    /* Grow past the inline capacity. A truncated list would leave a stale
     * translation in one of the views after the second invalidation. */
    for (unsigned count = 1; count <= 6; count++) {
        OK(uc_mem_map_ptr(uc, code_start * count, 4096, UC_PROT_ALL, host));
        for (unsigned pass = 0; pass < 2; pass++) {
            OK(uc_ctl_remove_cache(uc, code_start + 64, code_start + 68));
            for (unsigned index = 1; index <= count; index++) {
                OK(uc_emu_start(uc, code_start * index, 0, 0, 0));
                OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));
                TEST_CHECK(x0 == (pass ? 99 : 42));
            }
            memcpy(host, pass ? "\x40\x05\x80\x52" : "\x60\x0c\x80\x52", 4);
            OK(uc_ctl_remove_cache(uc, code_start, code_start + 4));
        }
    }
    OK(uc_close(uc));
}

static void test_arm64_insert_after_snapshot(void)
{
    uc_engine *uc;
    uc_context *ctx;
    uint8_t value = 0x53;
    const uint64_t page = 4096;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, page, page, UC_PROT_ALL));
    OK(uc_mem_map(uc, 3 * page, page, UC_PROT_ALL));
    OK(uc_mem_write(uc, page, &value, 1));
    OK(uc_ctl_context_mode(uc, UC_CTL_CONTEXT_MEMORY));
    OK(uc_context_alloc(uc, &ctx));
    OK(uc_context_save(uc, ctx));
    OK(uc_mem_map(uc, 2 * page, page, UC_PROT_ALL));
    value = 0x29;
    OK(uc_mem_write(uc, 2 * page, &value, 1));
    OK(uc_context_restore(uc, ctx));
    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc, 2 * page, &value, 1));
    OK(uc_mem_read(uc, page, &value, 1));
    TEST_CHECK(value == 0x53);
    OK(uc_context_free(ctx));
    OK(uc_close(uc));
}

static uint64_t arm64_mmio_read(uc_engine *uc, uint64_t offset, unsigned size,
                                void *user_data)
{
    return *(uint8_t *)user_data;
}

static void test_arm64_mmio_split_permissions(void)
{
    uc_engine *uc;
    const uint64_t page = 4096, base = UINT64_MAX - (3 * page - 1);
    uc_mem_region *regions;
    uint32_t count;
    uint8_t marker = 0x35, value = 0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mmio_map(uc, base, 3 * page, arm64_mmio_read, &marker, NULL, NULL));
    OK(uc_mem_protect(uc, base, 3 * page, UC_PROT_NONE));
    OK(uc_mem_unmap(uc, base + page, page));
    OK(uc_mem_regions(uc, &regions, &count));
    if (TEST_CHECK(count == 2)) {
        TEST_CHECK(regions[0].perms == UC_PROT_NONE);
        TEST_CHECK(regions[1].perms == UC_PROT_NONE);
        TEST_CHECK(regions[1].end == UINT64_MAX);
    }
    uc_free(regions);
    OK(uc_mem_protect(uc, base + 2 * page, page, UC_PROT_READ));
    OK(uc_mem_read(uc, base + 2 * page, &value, 1));
    TEST_CHECK(value == marker);
    OK(uc_close(uc));
}

static void test_arm64_pc_wrap(void)
{
    uc_engine *uc;
    // add x1 x2
    char add_x1_x2[] = "\x20\x00\x02\x8b";
    // add x1 x3
    char add_x1_x3[] = "\x20\x00\x03\x8b";
    uint64_t x0, x1, x2, x3;
    uint64_t pc = 0xFFFFFFFFFFFFFFFCULL;
    uint64_t page = 0xFFFFFFFFFFFFF000ULL;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_mem_map(uc, page, 4096, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, pc, add_x1_x2, sizeof(add_x1_x2) - 1));

    x1 = 1;
    x2 = 2;
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));

    OK(uc_emu_start(uc, pc, pc + 4, 0, 1));

    OK(uc_mem_unmap(uc, page, 4096));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));

    TEST_CHECK((x0 == 1 + 2));

    OK(uc_mem_map(uc, page, 4096, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_write(uc, pc, add_x1_x3, sizeof(add_x1_x3) - 1));

    x1 = 5;
    x2 = 0;
    x3 = 5;
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &x1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X2, &x2));
    OK(uc_reg_write(uc, UC_ARM64_REG_X3, &x3));

    OK(uc_emu_start(uc, pc, pc + 4, 0, 1));

    OK(uc_mem_unmap(uc, page, 4096));

    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &x0));

    TEST_CHECK((x0 == 5 + 5));

    OK(uc_close(uc));
}

static void test_arm64_mem_prot_regress_hook_mem(uc_engine *uc,
                                                 uc_mem_type type,
                                                 uint64_t address, int size,
                                                 int64_t value, void *user_data)
{
    // fprintf(stderr, "%s %p %d\n", (type == UC_MEM_WRITE) ? "UC_MEM_WRITE" :
    // "UC_MEM_READ", (void *)address, size);
}

static bool test_arm64_mem_prot_regress_hook_prot(uc_engine *uc,
                                                  uc_mem_type type,
                                                  uint64_t address, int size,
                                                  int64_t value,
                                                  void *user_data)
{
    // fprintf(stderr, "%s %p %d\n", (type == UC_MEM_WRITE_PROT) ?
    // "UC_MEM_WRITE_PROT" : ((type == UC_MEM_FETCH_PROT) ? "UC_MEM_FETCH_PROT"
    // : "UC_MEM_READ_PROT"), (void *)address, size);
    return false;
}

static bool test_arm64_mem_prot_regress_hook_unm(uc_engine *uc,
                                                 uc_mem_type type,
                                                 uint64_t address, int size,
                                                 int64_t value, void *user_data)
{
    // fprintf(stderr, "%s %p %d\n", (type == UC_MEM_WRITE_UNMAPPED) ?
    // "UC_MEM_WRITE_UNMAPPED" : ((type == UC_MEM_FETCH_UNMAPPED) ?
    // "UC_MEM_FETCH_UNMAPPED" : "UC_MEM_READ_UNMAPPED"), (void *)address,
    // size);
    return false;
}

// https://github.com/unicorn-engine/unicorn/issues/2078
static void test_arm64_mem_prot_regress(void)
{
    const uint8_t code[] = {
        0x08, 0x40, 0x5e, 0x78, // ldurh w8, [x0, #-0x1c]
    };

    uc_engine *uc;
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));

    OK(uc_mem_map(uc, 0, 0x4000, UC_PROT_READ | UC_PROT_EXEC));
    OK(uc_mem_map(uc, 0x4000, 0xC000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(uc, 0, code, sizeof(code)));
    uc_hook hh_mem;
    OK(uc_hook_add(uc, &hh_mem, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                   test_arm64_mem_prot_regress_hook_mem, NULL, 1, 0));

    uc_hook hh_prot;
    OK(uc_hook_add(uc, &hh_prot, UC_HOOK_MEM_PROT,
                   test_arm64_mem_prot_regress_hook_prot, NULL, 1, 0));

    uc_hook hh_unm;
    OK(uc_hook_add(uc, &hh_unm, UC_HOOK_MEM_UNMAPPED,
                   test_arm64_mem_prot_regress_hook_unm, NULL, 1, 0));

    const uint64_t value = 0x801b;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &value));

    OK(uc_emu_start(uc, 0, sizeof(code), 0, 0));

    OK(uc_close(uc));
}

static bool test_arm64_mem_read_write_cb(uc_engine *uc, int type,
                                         uint64_t address, int size,
                                         int64_t value, void *user_data)
{
    uint64_t *count = (uint64_t *)user_data;
    switch (type) {
    case UC_MEM_READ:
        count[0]++;
        break;
    case UC_MEM_WRITE:
        count[1]++;
        break;
    }

    return 0;
}
static void test_arm64_mem_hook_read_write(void)
{
    uc_engine *uc;
    // ldp x1, x2, [sp]
    // stp x1, x2,[sp]
    // ldp x1, x2, [sp]
    // stp x1, x2,[sp]
    const char code[] = {0xe1, 0x0b, 0x40, 0xa9, 0xe1, 0x0b, 0x00, 0xa9,
                         0xe1, 0x0b, 0x40, 0xa9, 0xe1, 0x0b, 0x00, 0xa9};
    uint64_t r_sp;
    r_sp = 0x16db6a040;
    uc_hook hk;
    uint64_t counter[2] = {0, 0};

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code),
                    UC_CPU_ARM64_A72);

    uc_reg_write(uc, UC_ARM64_REG_SP, &r_sp);
    uc_mem_map(uc, 0x16db68000, 1024 * 16, UC_PROT_ALL);

    OK(uc_hook_add(uc, &hk, UC_HOOK_MEM_READ, test_arm64_mem_read_write_cb,
                   counter, 1, 0));
    OK(uc_hook_add(uc, &hk, UC_HOOK_MEM_WRITE, test_arm64_mem_read_write_cb,
                   counter, 1, 0));

    uc_assert_err(UC_ERR_OK, uc_emu_start(uc, code_start,
                                          code_start + sizeof(code), 0, 0));

    TEST_CHECK(counter[0] == 4 && counter[1] == 4);
    OK(uc_close(uc));
}

static bool count_split_fault(uc_engine *uc, uc_mem_type type, uint64_t address,
                              int size, int64_t value, void *user_data)
{
    unsigned *count = user_data;
    (*count)++;
    TEST_CHECK(address == code_start + code_len);
    TEST_CHECK(type == UC_MEM_READ_PROT || type == UC_MEM_WRITE_PROT ||
               type == UC_MEM_WRITE_UNMAPPED);
    return false;
}

static void test_arm64_split_access(void)
{
    uc_engine *uc;
    uc_hook invalid, read;
    // ldr x0, [x1]; str x0, [x1]
    const char code[] = "\x20\x00\x40\xf9\x20\x00\x00\xf9";
    const uint64_t edge = code_start + code_len;
    uint64_t operand = edge - 4, value = 0x123456789abcdef0ULL, result = 0;
    uint64_t reads[2] = {0};
    unsigned faults = 0;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_A72);
    OK(uc_hook_add(uc, &invalid, UC_HOOK_MEM_INVALID, count_split_fault,
                   &faults, 1, 0));
    OK(uc_hook_add(uc, &read, UC_HOOK_MEM_READ, test_arm64_mem_read_write_cb,
                   reads, 1, 0));
    OK(uc_reg_write(uc, UC_ARM64_REG_X1, &operand));
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &value));
    uc_assert_err(UC_ERR_WRITE_UNMAPPED,
                  uc_emu_start(uc, code_start + 4, code_start + 8, 0, 0));
    TEST_CHECK(faults == 1);
    OK(uc_mem_map(uc, edge, 0x1000, UC_PROT_NONE));
    uc_assert_err(UC_ERR_READ_PROT,
                  uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &result));
    TEST_CHECK(faults == 2 && reads[0] == 1 && result == value);
    uc_assert_err(UC_ERR_WRITE_PROT,
                  uc_emu_start(uc, code_start + 4, code_start + 8, 0, 0));
    TEST_CHECK(faults == 3);
    OK(uc_mem_protect(uc, edge, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_emu_start(uc, code_start + 4, code_start + 8, 0, 0));
    result = 0;
    OK(uc_reg_write(uc, UC_ARM64_REG_X0, &result));
    OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
    OK(uc_reg_read(uc, UC_ARM64_REG_X0, &result));
    TEST_CHECK(faults == 3 && reads[0] == 2 && result == value);
    OK(uc_close(uc));
}

struct access_retry {
    uint32_t permission;
    bool repair;
    unsigned faults, before, after;
};

static bool restore_access(uc_engine *uc, uc_mem_type type, uint64_t address,
                           int size, int64_t value, void *data)
{
    struct access_retry *state = data;
    TEST_CHECK(address == 0x9020 && size == 8);
    ++state->faults;
    if (state->repair) {
        OK(uc_mem_protect(uc, 0x9000, 4096, state->permission));
    }
    /* A positive reply with unchanged permissions is not a repair. */
    return true;
}

static void change_access(uc_engine *uc, uc_mem_type type, uint64_t address,
                          int size, int64_t value, void *data)
{
    struct access_retry *state = data;
    if (type == UC_MEM_READ_AFTER) {
        ++state->after;
    } else if (++state->before == 1) {
        OK(uc_mem_protect(uc, 0x9000, 4096, state->permission));
    }
}

static void test_arm64_refresh_after_callback(void)
{
    /* ldr x10,[x9],#8 and str x10,[x9],#8. Check the first access,
     * post-index writeback, and the subsequent access with cached code. */
    const char code[] = "\x2a\x85\x40\xf8\x2a\x85\x00\xf8";
    unsigned store, mode, i;
    for (store = 0; store < 2; ++store) {
        const unsigned need = store ? UC_PROT_WRITE : UC_PROT_READ;
        const unsigned other = store ? UC_PROT_READ : UC_PROT_WRITE;
        const uint64_t pc = code_start + 4 * store, address = 0x9020;
        for (mode = 0; mode < 4; ++mode) {
            /* Repair, acknowledge without repair, keep or revoke access
             * while splitting the middle page from a larger mapping. */
            uc_engine *uc;
            uc_hook invalid, valid;
            bool pre = mode >= 2, success = !(mode & 1);
            struct access_retry state = {success ? need : other, !pre && success};
            uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code,
                            sizeof(code) - 1, UC_CPU_ARM64_MAX);
            OK(uc_mem_map(uc, 0x8000, 3 * 4096, pre ? need | other : other));
            OK(uc_hook_add(uc, &invalid, UC_HOOK_MEM_READ_PROT |
                           UC_HOOK_MEM_WRITE_PROT, restore_access, &state, 1, 0));
            if (pre) {
                OK(uc_hook_add(uc, &valid, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE |
                               UC_HOOK_MEM_READ_AFTER, change_access, &state, 1, 0));
            }
            for (i = 0; i < 2; ++i) {
                uint64_t original = 0x1234 + i, reg = 0x9876 + i, result;
                uc_err error = store ? UC_ERR_WRITE_PROT : UC_ERR_READ_PROT;
                OK(uc_reg_write(uc, UC_ARM64_REG_X9, &address));
                OK(uc_reg_write(uc, UC_ARM64_REG_X10, &reg));
                OK(uc_mem_write(uc, address, &original, 8));
                uc_assert_err(success ? UC_ERR_OK : error,
                              uc_emu_start(uc, pc, pc + 4, 0, 0));
                OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
                TEST_CHECK(result == address + (success ? 8 : 0));
                OK(uc_reg_read(uc, UC_ARM64_REG_X10, &result));
                TEST_CHECK(result == (success && !store ? original : reg));
                OK(uc_mem_read(uc, address, &result, 8));
                TEST_CHECK(result == (success && store ? reg : original));
            }
            TEST_CHECK(state.faults == (success ? !pre : 2));
            TEST_CHECK(state.before == (pre ? 2 : 0));
            TEST_CHECK(state.after == (pre && success && !store ? 2 : 0));
            OK(uc_close(uc));
        }
    }
}

struct split_fault {
    unsigned calls;
    uint64_t page;
    int size;
    uint64_t value;
    bool repair;
};

static bool repair_split_store(uc_engine *uc, uc_mem_type type, uint64_t addr,
                               int size, int64_t value, void *opaque)
{
    struct split_fault *fault = opaque;
    fault->calls++;
    TEST_CHECK(addr == fault->page);
    TEST_CHECK(size == fault->size && (uint64_t)value == fault->value);
    if (!fault->repair) {
        return false;
    }
    if (type == UC_MEM_WRITE_UNMAPPED) {
        OK(uc_mem_map(uc, addr, 4096, UC_PROT_ALL));
    } else {
        TEST_CHECK(type == UC_MEM_WRITE_PROT);
        OK(uc_mem_protect(uc, addr, 4096, UC_PROT_ALL));
    }
    return true;
}

static uint8_t *split_page_marker(const void *data, uint64_t page)
{
    uint8_t *const *flags = data;
    /* The standalone CPU may use 1 KiB TLB pages. All translations
     * within this 4 KiB backing page share one ownership marker. */
    return page >= code_start + code_len - 4096 && page < code_start + code_len
        ? *flags : NULL;
}

static void test_arm64_store_commit(void)
{
    /* post-index str x10, stp x10/x11, str q0, stp q0/q1. */
    const char code[] = "\x2a\x85\x00\xf8\x2a\x2d\x81\xa8"
                        "\x20\x05\x81\x3c\x20\x05\x81\xac";
    const struct {
        unsigned pc, left, committed, width, failed_size;
        uint8_t byte;
    } cases[] = {
        {0, 4, 0, 8, 1, 0x55}, {4, 8, 0, 16, 8, 0x77},
        {4, 11, 0, 16, 1, 0x77}, {8, 8, 0, 16, 8, 0x55},
        {12, 5, 0, 32, 1, 0x55}, {12, 21, 16, 32, 1, 0x77},
        {12, 24, 16, 32, 8, 0x77},
    };
    uint8_t data[32], expected[32];
    uint64_t q0[] = {0x5555555555555555ULL, 0x5555555555555555ULL};
    uint64_t q1[] = {0x7777777777777777ULL, 0x7777777777777777ULL};
    const uint64_t page = code_start + code_len;
    unsigned i, mode;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint64_t addr = page - cases[i].left;
        uint64_t pc = code_start + cases[i].pc;
        for (mode = 0; mode < 6; ++mode) {
            uc_engine *uc;
            uc_hook handle;
            uint64_t result = 0;
            bool mapped = mode & 1;
            uint8_t mark = 0, *marker = &mark;
            struct split_fault fault = {0, page, cases[i].failed_size,
                cases[i].failed_size == 1 ? cases[i].byte :
                cases[i].byte * 0x0101010101010101ULL, mode >= 4};
            uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                            UC_CPU_ARM64_MAX);
            OK(uc_set_ram_write_marker(uc, split_page_marker, &marker));
            if (mapped) {
                OK(uc_mem_map(uc, page, 4096, UC_PROT_READ));
            }
            if (mode >= 2) {
                OK(uc_hook_add(uc, &handle, UC_HOOK_MEM_WRITE_UNMAPPED |
                               UC_HOOK_MEM_WRITE_PROT, repair_split_store,
                               &fault, 1, 0));
            }
            OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
            OK(uc_reg_write(uc, UC_ARM64_REG_X10, q0));
            OK(uc_reg_write(uc, UC_ARM64_REG_X11, q1));
            OK(uc_reg_write(uc, UC_ARM64_REG_Q0, q0));
            OK(uc_reg_write(uc, UC_ARM64_REG_Q1, q1));
            memset(expected, 0x33, sizeof(expected));
            OK(uc_mem_write(uc, addr, expected, cases[i].left));
            if (fault.repair) {
                OK(uc_emu_start(uc, pc, pc + 4, 0, 0));
                memset(expected, 0x55, cases[i].width);
                if (cases[i].pc == 4 || cases[i].pc == 12) {
                    memset(expected + cases[i].width / 2, 0x77, cases[i].width / 2);
                }
            } else {
                uc_err err = mapped ? UC_ERR_WRITE_PROT : UC_ERR_WRITE_UNMAPPED;
                uc_assert_err(err, uc_emu_start(uc, pc, pc + 4, 0, 0));
                memset(expected, 0x55, cases[i].committed);
                OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
                TEST_CHECK(result == pc);
            }
            unsigned len = fault.repair ? cases[i].width : cases[i].left;
            OK(uc_mem_read(uc, addr, data, len));
            TEST_CHECK(memcmp(data, expected, len) == 0);
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
            TEST_CHECK(result == addr + (fault.repair ? cases[i].width : 0));
            TEST_CHECK(fault.calls == (mode >= 2));
            TEST_CHECK(mark == (fault.repair || cases[i].committed != 0));
            OK(uc_close(uc));
        }
    }
}

static void uc_common_setup_commit(uc_engine **uc, const char *code, uint64_t size,
                                   int block)
{
    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, uc));
    OK(uc_ctl_set_cpu_model(*uc, UC_CPU_ARM64_MAX));
    OK(uc_ctl_set_arm64_store_commit_block(*uc, block));
    OK(uc_mem_map(*uc, code_start, code_len, UC_PROT_ALL));
    OK(uc_mem_write(*uc, code_start, code, size));
}

static void test_arm64_store_commit_block_ctl(void)
{
    uc_engine *uc;
    int block = -1;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_get_arm64_store_commit_block(uc, &block));
    TEST_CHECK(block == 16);
    OK(uc_close(uc));

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_store_commit_block(uc, 0));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_store_commit_block(uc, 8));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_store_commit_block(uc, 24));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_store_commit_block(uc, 33));
    OK(uc_ctl_set_arm64_store_commit_block(uc, 32));
    /* Like the CPU model, reading the block size initializes the engine and
     * fixes it. */
    OK(uc_ctl_get_arm64_store_commit_block(uc, &block));
    TEST_CHECK(block == 32);
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_store_commit_block(uc, 16));
    OK(uc_close(uc));
}

/* Bytes each instruction of the blob below stores, in address order. */
static void store_commit_pattern(uint8_t *out, unsigned pc)
{
    static const uint8_t x[16] = {
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77};
    static const uint8_t q[32] = {
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
        0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe};
    memcpy(out, pc == 0 ? x : q, pc == 0 ? sizeof(x) : sizeof(q));
}

static void stp_mmio_write(uc_engine *uc, uint64_t offset, unsigned size,
                           uint64_t value, void *opaque)
{
    unsigned *written = opaque;
    TEST_CHECK(offset == 4096 - 16 + *written);
    *written += size;
}

static void test_arm64_store_commit_mmio(void)
{
    const char code[] = "\x20\x05\x81\xac"; /* stp q0, q1, [x9], #32 */
    const uint64_t q0[] = {0x5555555555555555ULL, 0x5555555555555555ULL};
    const uint64_t q1[] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    const uint64_t page = code_start + code_len + 4096;
    const uint64_t addr = page - 16;

    /* MMIO writes are observable even when the following RAM page faults. */
    for (int block = 16; block <= 32; block *= 2) {
        uc_engine *uc;
        uc_hook handle;
        unsigned written = 0;
        uint64_t result = 0;
        struct split_fault fault = {0, page, 8, q1[0], false};
        uc_common_setup_commit(&uc, code, sizeof(code) - 1, block);
        OK(uc_mmio_map(uc, page - 4096, 4096, NULL, NULL, stp_mmio_write,
                       &written));
        OK(uc_mem_map(uc, page, 4096, UC_PROT_READ));
        OK(uc_hook_add(uc, &handle, UC_HOOK_MEM_WRITE_PROT, repair_split_store,
                       &fault, 1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
        OK(uc_reg_write(uc, UC_ARM64_REG_Q0, q0));
        OK(uc_reg_write(uc, UC_ARM64_REG_Q1, q1));
        uc_assert_err(UC_ERR_WRITE_PROT,
                      uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        TEST_CHECK(written == 16 && fault.calls == 1);
        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
        TEST_CHECK(result == code_start);
        OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
        TEST_CHECK(result == addr);
        OK(uc_close(uc));
    }
}

static void test_arm64_store_commit_pair(void)
{
    /* stp x10/x11 and stp q0/q1 post-indexed from x9, stnp q0/q1 from x9. */
    const char code[] = "\x2a\x2d\x81\xa8"
                        "\x20\x05\x81\xac"
                        "\x20\x05\x00\xac";
    const uint64_t x10 = 0x5555555555555555ULL, x11 = 0x7777777777777777ULL;
    const uint64_t q0[] = {0x5555555555555555ULL, 0x5555555555555555ULL};
    const uint64_t q1[] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    /* pc, bytes left in the page, bytes committed, bytes the instruction
     * stores, size and value reported for the failing access, x9 update on
     * success. */
    const struct {
        unsigned pc, left, committed, width, failed_size, wback;
        uint64_t value;
    } cases[] = {
        {0, 8, 0, 16, 8, 16, 0x7777777777777777ULL},
        {0, 11, 0, 16, 1, 16, 0x77},
        {4, 16, 0, 32, 8, 32, 0x0123456789abcdefULL},
        {4, 21, 0, 32, 1, 32, 0x45},
        {4, 24, 0, 32, 1, 32, 0x10},
        {4, 31, 0, 32, 1, 32, 0xfe},
        {4, 5, 0, 32, 1, 32, 0x55},
        {4, 32, 32, 32, 0, 32, 0},
        {8, 16, 0, 32, 8, 0, 0x0123456789abcdefULL},
        {8, 24, 0, 32, 1, 0, 0x10},
    };
    uint8_t data[32], expected[32], pattern[32];
    const uint64_t page = code_start + code_len;
    unsigned i, mode;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint64_t addr = page - cases[i].left;
        uint64_t pc = code_start + cases[i].pc;
        bool faults = cases[i].left < cases[i].width;
        store_commit_pattern(pattern, cases[i].pc);
        for (mode = 0; mode < 6; ++mode) {
            uc_engine *uc;
            uc_hook handle;
            uint64_t result = 0;
            bool mapped = mode & 1;
            bool full = mode >= 4 || !faults;
            uint8_t mark = 0, *marker = &mark;
            struct split_fault fault = {0, page, cases[i].failed_size,
                cases[i].value, mode >= 4};
            uc_common_setup_commit(&uc, code, sizeof(code) - 1, 32);
            OK(uc_set_ram_write_marker(uc, split_page_marker, &marker));
            if (mapped) {
                OK(uc_mem_map(uc, page, 4096, UC_PROT_READ));
            }
            if (mode >= 2) {
                OK(uc_hook_add(uc, &handle, UC_HOOK_MEM_WRITE_UNMAPPED |
                               UC_HOOK_MEM_WRITE_PROT, repair_split_store,
                               &fault, 1, 0));
            }
            OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
            OK(uc_reg_write(uc, UC_ARM64_REG_X10, &x10));
            OK(uc_reg_write(uc, UC_ARM64_REG_X11, &x11));
            OK(uc_reg_write(uc, UC_ARM64_REG_Q0, q0));
            OK(uc_reg_write(uc, UC_ARM64_REG_Q1, q1));
            memset(expected, 0x33, sizeof(expected));
            OK(uc_mem_write(uc, addr, expected, cases[i].left));
            if (full) {
                OK(uc_emu_start(uc, pc, pc + 4, 0, 0));
                memcpy(expected, pattern, cases[i].width);
            } else {
                uc_err err = mapped ? UC_ERR_WRITE_PROT : UC_ERR_WRITE_UNMAPPED;
                uc_assert_err(err, uc_emu_start(uc, pc, pc + 4, 0, 0));
                memcpy(expected, pattern, cases[i].committed);
                OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
                TEST_CHECK(result == pc);
            }
            unsigned len = full ? cases[i].width : cases[i].left;
            OK(uc_mem_read(uc, addr, data, len));
            TEST_CHECK(memcmp(data, expected, len) == 0);
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
            TEST_CHECK(result == addr + (full ? cases[i].wback : 0));
            TEST_CHECK(fault.calls == (mode >= 2 && faults));
            TEST_CHECK(mark == full);
            OK(uc_close(uc));
        }
    }
}

struct neon_struct_fault {
    unsigned calls;
    uint64_t address;
    int size;
    uint64_t value;
};

static bool neon_struct_fault_hook(uc_engine *uc, uc_mem_type type, uint64_t addr,
                                   int size, int64_t value, void *opaque)
{
    struct neon_struct_fault *fault = opaque;
    fault->calls++;
    fault->address = addr;
    fault->size = size;
    fault->value = value;
    return false;
}

/* Register that supplies or receives byte n of the instruction's stream. */
static unsigned neon_struct_register(unsigned ebytes, unsigned selem, unsigned n)
{
    return selem == 1 ? n / 16 : (n / ebytes) % selem;
}

/* Byte of that register where byte n of the stream lands. */
static unsigned neon_struct_lane(unsigned ebytes, unsigned selem, unsigned n)
{
    return selem == 1 ? n % 16 : (n / (selem * ebytes)) * ebytes + n % ebytes;
}

/* Every byte of v0-v3 carries its own register's value. */
static void neon_struct_fill(uint8_t fill[4][16])
{
    unsigned r;
    for (r = 0; r < 4; ++r) memset(fill[r], 0xd1 + r, 16);
}

static void neon_struct_check_regs(uc_engine *uc, uint8_t expect[4][16])
{
    uint8_t out[4][16];
    OK(uc_reg_read(uc, UC_ARM64_REG_Q0, out[0]));
    OK(uc_reg_read(uc, UC_ARM64_REG_Q1, out[1]));
    OK(uc_reg_read(uc, UC_ARM64_REG_Q2, out[2]));
    OK(uc_reg_read(uc, UC_ARM64_REG_Q3, out[3]));
    TEST_CHECK(memcmp(out, expect, sizeof(out)) == 0);
}

/* AdvSIMD load/store multiple structures across a page boundary. A store
 * commits block * (left / block) bytes: the block that reaches the next page
 * is discarded as a whole and the fault is reported at that page's first byte,
 * by the precheck as one byte of value 0 when the block straddles, otherwise
 * by the usual path as the first element. A load leaves every destination
 * register unchanged and does not write the base back. */
static void test_arm64_neon_struct_commit(void)
{
    /* st1 {v0,v1}.16b, st2, st3, st4 .16b, st4 .8h, st4 .4s post-indexed
     * from x9; the same six as loads; ld2r {v0,v1}.16b; ld4r {v0-v3}.8b. */
    const char code[] =
        "\x20\xa1\x9f\x4c\x20\x81\x9f\x4c\x20\x41\x9f\x4c\x20\x01\x9f\x4c"
        "\x20\x05\x9f\x4c\x20\x09\x9f\x4c"
        "\x20\xa1\xdf\x4c\x20\x81\xdf\x4c\x20\x41\xdf\x4c\x20\x01\xdf\x4c"
        "\x20\x05\xdf\x4c\x20\x09\xdf\x4c"
        "\x20\xc1\xff\x4d\x20\xe1\xff\x0d";
    /* pc, bytes transferred, element size, structure elements */
    static const struct {
        unsigned pc, bytes, ebytes, selem;
    } insns[] = {
        {0, 32, 1, 1}, {4, 32, 1, 2}, {8, 48, 1, 3}, {12, 64, 1, 4},
        {16, 64, 2, 4}, {20, 64, 4, 4},
        {24, 32, 1, 1}, {28, 32, 1, 2}, {32, 48, 1, 3}, {36, 64, 1, 4},
        {40, 64, 2, 4}, {44, 64, 4, 4},
        {48, 2, 1, 2}, {52, 4, 1, 4},
    };
    /* Byte counts left in the writable page: at block boundaries, one byte
     * before them, inside blocks and at the start. */
    static const unsigned lefts[] = {64, 63, 48, 47, 33, 32, 31, 24, 17, 16, 15, 8, 1};
    const uint64_t page = code_start + code_len;
    uint8_t fill[4][16], expected[4][16], stream[64], data[64];
    unsigned i, block, mapped, l;
    neon_struct_fill(fill);

    for (i = 0; i < 14; ++i) {
        bool load = i >= 6, replicate = i >= 12;
        for (block = 16; block <= 32; block += 16) {
            for (mapped = 0; mapped < 2; ++mapped) {
                for (l = 0; l < sizeof(lefts) / sizeof(lefts[0]); ++l) {
                    unsigned left = lefts[l], n;
                    uint64_t addr, pc, result = 0;
                    uc_engine *uc;
                    uc_hook handle;
                    struct neon_struct_fault fault = {0, 0, 0, 0};
                    bool faults;
                    if (left > insns[i].bytes) continue;
                    addr = page - left;
                    pc = code_start + insns[i].pc;
                    faults = left < insns[i].bytes;
                    uc_common_setup_commit(&uc, code, sizeof(code) - 1, block);
                    OK(uc_hook_add(uc, &handle,
                                   UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_READ_PROT |
                                   UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_WRITE_PROT,
                                   neon_struct_fault_hook, &fault, 1, 0));
                    if (mapped) {
                        OK(uc_mem_map(uc, page, 4096, load ? UC_PROT_NONE : UC_PROT_READ));
                    }
                    OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
                    OK(uc_reg_write(uc, UC_ARM64_REG_Q0, fill[0]));
                    OK(uc_reg_write(uc, UC_ARM64_REG_Q1, fill[1]));
                    OK(uc_reg_write(uc, UC_ARM64_REG_Q2, fill[2]));
                    OK(uc_reg_write(uc, UC_ARM64_REG_Q3, fill[3]));
                    /* The end of the writable page holds the untouched
                     * pattern or the load source. */
                    for (n = 0; n < left; ++n) {
                        data[n] = load ? (uint8_t)(n * 13 + 5) : 0x33;
                    }
                    OK(uc_mem_write(uc, addr, data, left));
                    if (faults) {
                        uc_err err = mapped ? (load ? UC_ERR_READ_PROT : UC_ERR_WRITE_PROT)
                                            : (load ? UC_ERR_READ_UNMAPPED : UC_ERR_WRITE_UNMAPPED);
                        uc_assert_err(err, uc_emu_start(uc, pc, pc + 4, 0, 0));
                        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
                        TEST_CHECK(result == pc);
                        OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
                        TEST_CHECK(result == addr);
                        TEST_CHECK(fault.calls == 1 && fault.address == page);
                        /* The straddling block is reported by the precheck as
                         * 1 byte of value 0; a block that starts on the next
                         * page is reported by the usual path as its first
                         * element. */
                        if (!load && left % block != 0) {
                            TEST_CHECK(fault.size == 1 && fault.value == 0);
                        }
                    } else {
                        OK(uc_emu_start(uc, pc, pc + 4, 0, 0));
                        OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
                        TEST_CHECK(result == addr + insns[i].bytes);
                        TEST_CHECK(fault.calls == 0);
                    }
                    memcpy(expected, fill, sizeof(expected));
                    if (load) {
                        if (!faults) {
                            if (replicate) {
                                /* Each byte fills one register; the upper half
                                 * of a 64-bit result is cleared. */
                                for (n = 0; n < insns[i].bytes; ++n) {
                                    memset(expected[n], data[n], 16);
                                    if (insns[i].bytes == 4) {
                                        memset(expected[n] + 8, 0, 8);
                                    }
                                }
                            } else {
                                for (n = 0; n < insns[i].bytes; ++n) {
                                    expected[neon_struct_register(insns[i].ebytes, insns[i].selem, n)]
                                            [neon_struct_lane(insns[i].ebytes, insns[i].selem, n)] = data[n];
                                }
                            }
                        }
                        neon_struct_check_regs(uc, expected);
                    } else {
                        unsigned committed = faults ? block * (left / block) : insns[i].bytes;
                        for (n = 0; n < committed; ++n) {
                            stream[n] = 0xd1 + neon_struct_register(insns[i].ebytes, insns[i].selem, n);
                        }
                        memset(stream + committed, 0x33, left - committed);
                        OK(uc_mem_read(uc, addr, data, left));
                        TEST_CHECK(memcmp(data, stream, left) == 0);
                    }
                    OK(uc_close(uc));
                }
            }
        }
    }
}

static void test_arm64_neon_struct_wrap(void)
{
    /* ST4/LD4 and ST1/LD1 {v31.8b, v0.8b, v1.8b, v2.8b}, [x9], #32. */
    const char code[] = "\x3f\x01\x9f\x0c\x3f\x01\xdf\x0c"
                        "\x3f\x21\x9f\x0c\x3f\x21\xdf\x0c";
    const int regs[] = {UC_ARM64_REG_Q31, UC_ARM64_REG_Q0,
                        UC_ARM64_REG_Q1, UC_ARM64_REG_Q2};
    const uint64_t page = code_start + code_len, addr = page - 13;
    uint8_t vectors[4][16] = {{0}}, stream[32], data[32], poison[16];
    unsigned block, pair, r, lane;

    memset(poison, 0xcc, sizeof(poison));
    for (block = 16; block <= 32; block += 16) {
        uc_engine *uc;
        uc_common_setup_commit(&uc, code, sizeof(code) - 1, block);
        OK(uc_mem_map(uc, page, 4096, UC_PROT_READ | UC_PROT_WRITE));
        for (pair = 0; pair < 2; ++pair) {
            uint64_t pc = code_start + 8 * pair, base;
            for (r = 0; r < 4; ++r) {
                for (lane = 0; lane < 8; ++lane) {
                    unsigned n = pair == 0 ? 4 * lane + r : 8 * r + lane;
                    stream[n] = vectors[r][lane] = 1 + 8 * r + lane;
                }
                OK(uc_reg_write(uc, regs[r], vectors[r]));
            }
            OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
            OK(uc_emu_start(uc, pc, pc + 4, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &base));
            TEST_CHECK(base == addr + sizeof(stream));
            OK(uc_mem_read(uc, addr, data, sizeof(data)));
            TEST_CHECK(memcmp(data, stream, sizeof(data)) == 0);

            /* The 64-bit load must replace the low lanes and clear the high half. */
            for (r = 0; r < 4; ++r) {
                OK(uc_reg_write(uc, regs[r], poison));
            }
            OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
            OK(uc_emu_start(uc, pc + 4, pc + 8, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &base));
            TEST_CHECK(base == addr + sizeof(stream));
            for (r = 0; r < 4; ++r) {
                OK(uc_reg_read(uc, regs[r], data));
                TEST_CHECK(memcmp(data, vectors[r], sizeof(vectors[r])) == 0);
            }
        }
        OK(uc_close(uc));
    }
}

/* LSE compares at the access width. Even signed min/max return the
 * zero-extended original bits, and stores (Rt == ZR) discard the result. */
static void test_arm64_lse_minmax(void)
{
    /* Rs = x10, Rn = x9. The inputs are the sign bit and +1 in both orders. */
    static const struct {
        uint32_t insn;
        unsigned bits;
        bool select_sign;
        int rt;
    } cases[] = {
        {0x382a412b,  8, false, UC_ARM64_REG_X11}, /* ldsmaxb */
        {0x382a512b,  8, true,  UC_ARM64_REG_X11}, /* ldsminb */
        {0x78aa412b, 16, false, UC_ARM64_REG_X11}, /* ldsmaxah */
        {0x786a512b, 16, true,  UC_ARM64_REG_X11}, /* ldsminlh */
        {0xb8ea412b, 32, false, UC_ARM64_REG_X11}, /* ldsmaxal */
        {0xb82a512b, 32, true,  UC_ARM64_REG_X11}, /* ldsmin */
        {0xf82a412b, 64, false, UC_ARM64_REG_X11}, /* ldsmax */
        {0xf82a512b, 64, true,  UC_ARM64_REG_X11}, /* ldsmin */
        {0x382a612b,  8, true,  UC_ARM64_REG_X11}, /* ldumaxb */
        {0x382a712b,  8, false, UC_ARM64_REG_X11}, /* lduminb */
        {0x382a413f,  8, false, UC_ARM64_REG_XZR}, /* stsmaxb */
        {0x786a513f, 16, true,  UC_ARM64_REG_XZR}, /* stsminlh */
        {0x38ea412a,  8, false, UC_ARM64_REG_X10}, /* ldsmaxalb, Rs == Rt */
    };
    uint32_t code[sizeof(cases) / sizeof(cases[0])];
    const uint64_t addr = code_start + code_len;
    const uint64_t marker = 0xa5a5a5a5a5a5a5a5ULL;
    uc_engine *uc;

    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        code[i] = LEINT32(cases[i].insn);
    }
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, (const char *)code,
                    sizeof(code), UC_CPU_ARM64_MAX);
    OK(uc_mem_map(uc, addr, 4096, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint64_t pc = code_start + 4 * i;
        uint64_t sign = 1ULL << (cases[i].bits - 1);
        uint64_t mask = sign | (sign - 1);
        uint64_t guard = marker & ~mask;
        for (unsigned swap = 0; swap < 2; swap++) {
            uint64_t old = swap ? 1 : sign;
            uint64_t src = (~marker & ~mask) | (swap ? sign : 1);
            uint64_t cell = LEINT64(guard | old), result;
            OK(uc_reg_write(uc, UC_ARM64_REG_X10, &src));
            OK(uc_reg_write(uc, UC_ARM64_REG_X11, &marker));
            OK(uc_mem_write(uc, addr, &cell, sizeof(cell)));
            OK(uc_emu_start(uc, pc, pc + 4, 0, 0));
            OK(uc_mem_read(uc, addr, &cell, sizeof(cell)));
            TEST_CHECK(LEINT64(cell) == (guard | (cases[i].select_sign ? sign : 1)));
            TEST_MSG("insn=%08x swap=%u", cases[i].insn, swap);
            OK(uc_reg_read(uc, UC_ARM64_REG_X11, &result));
            TEST_CHECK(result == (cases[i].rt == UC_ARM64_REG_X11 ? old : marker));
            OK(uc_reg_read(uc, UC_ARM64_REG_X10, &result));
            TEST_CHECK(result == (cases[i].rt == UC_ARM64_REG_X10 ? old : src));
        }
    }
    OK(uc_close(uc));
}

static void test_arm64_lse_fault_retry(void)
{
    /* nop; ldsminb w10, w11, [x9]. Fault after reading, before returning old. */
    const char code[] = "\x1f\x20\x03\xd5\x2b\x51\x2a\x38";
    const uint64_t addr = code_start + code_len;
    const uint64_t src = 0x80, marker = UINT64_MAX;
    struct split_fault fault = {0, addr, 1, src, false};
    uint8_t cell = 1;
    uint64_t result;
    uc_engine *uc;
    uc_hook handle;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_MAX);
    OK(uc_mem_map(uc, addr, 4096, UC_PROT_READ));
    OK(uc_mem_write(uc, addr, &cell, 1));
    OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
    OK(uc_reg_write(uc, UC_ARM64_REG_X10, &src));
    OK(uc_reg_write(uc, UC_ARM64_REG_X11, &marker));
    OK(uc_hook_add(uc, &handle, UC_HOOK_MEM_WRITE_PROT, repair_split_store,
                   &fault, addr, addr));
    uc_assert_err(UC_ERR_WRITE_PROT,
                  uc_emu_start(uc, code_start, code_start + 8, 0, 0));
    TEST_CHECK(fault.calls == 1);
    OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
    TEST_CHECK(result == code_start + 4);
    OK(uc_reg_read(uc, UC_ARM64_REG_X11, &result));
    TEST_CHECK(result == marker);
    OK(uc_mem_read(uc, addr, &cell, 1));
    TEST_CHECK(cell == 1);

    fault.repair = true;
    OK(uc_emu_start(uc, code_start + 4, code_start + 8, 0, 0));
    TEST_CHECK(fault.calls == 2);
    OK(uc_reg_read(uc, UC_ARM64_REG_X11, &result));
    TEST_CHECK(result == 1);
    OK(uc_mem_read(uc, addr, &cell, 1));
    TEST_CHECK(cell == 0x80);
    OK(uc_close(uc));
}

static void test_arm64_lane_store_fault(void)
{
    /* ST2 .s[1], ST3 .h[3], ST4 .s[2], ST4 .d[1], post-indexed from X9. */
    const char code[] = "\x20\x91\xbf\x0d\x20\x79\x9f\x0d"
                        "\x20\xa1\xbf\x4d\x20\xa5\xbf\x4d";
    static const struct {
        unsigned pc, width, lane, count, left, keep16, keep32;
    } cases[] = {
        {0,  4, 1, 2,  4,  0, 0},
        {4,  2, 3, 3,  3,  0, 0},
        {4,  2, 3, 3,  4,  4, 4},
        {4,  2, 3, 3,  5,  4, 4},
        {8,  4, 2, 4, 12,  0, 0},
        {12, 8, 1, 4, 15,  0, 0},
        {12, 8, 1, 4, 16, 16, 0},
        {12, 8, 1, 4, 24, 16, 0},
        {12, 8, 1, 4, 31, 16, 0},
    };
    const uint64_t page = code_start + code_len;
    uint8_t vectors[4][16], stream[32], data[32];
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        unsigned width = cases[i].width, len = width * cases[i].count;
        unsigned left = cases[i].left;
        uint64_t pc = code_start + cases[i].pc, addr = page - left;
        for (unsigned r = 0; r < cases[i].count; r++) {
            for (unsigned b = 0; b < 16; b++) {
                vectors[r][b] = 16 * r + b;
            }
            memcpy(stream + r * width, vectors[r] + cases[i].lane * width, width);
        }
        for (unsigned block = 16; block <= 32; block *= 2) {
            unsigned keep = block == 16 ? cases[i].keep16 : cases[i].keep32;
            struct neon_struct_fault fault = {0};
            uc_engine *uc;
            uc_hook handle;
            uint64_t result;
            uc_common_setup_commit(&uc, code, sizeof(code) - 1, block);
            OK(uc_hook_add(uc, &handle, UC_HOOK_MEM_WRITE_UNMAPPED,
                           neon_struct_fault_hook, &fault, 1, 0));
            OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
            for (unsigned r = 0; r < cases[i].count; r++) {
                OK(uc_reg_write(uc, UC_ARM64_REG_Q0 + r, vectors[r]));
            }
            memset(data, 0xcc, left);
            OK(uc_mem_write(uc, addr, data, left));
            uc_assert_err(UC_ERR_WRITE_UNMAPPED, uc_emu_start(uc, pc, pc + 4, 0, 0));
            TEST_CHECK(fault.calls == 1 && fault.address == page);
            OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
            TEST_CHECK(result == pc);
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
            TEST_CHECK(result == addr);
            OK(uc_mem_read(uc, addr, data, left));
            TEST_CHECK(memcmp(data, stream, keep) == 0);
            for (unsigned b = keep; b < left; b++) {
                TEST_CHECK(data[b] == 0xcc);
            }

            OK(uc_mem_map(uc, page, 4096, UC_PROT_ALL));
            OK(uc_emu_start(uc, pc, pc + 4, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
            TEST_CHECK(result == addr + len && fault.calls == 1);
            OK(uc_mem_read(uc, addr, data, len));
            TEST_CHECK(memcmp(data, stream, len) == 0);
            OK(uc_close(uc));
        }
    }
}

static void test_arm64_lane_load_retry(void)
{
    /* ld4 {v31.s,v0.s,v1.s,v2.s}[3], [x9], x10 */
    const char code[] = "\x3f\xb1\xea\x4d";
    const int regs[] = {UC_ARM64_REG_Q31, UC_ARM64_REG_Q0,
                        UC_ARM64_REG_Q1, UC_ARM64_REG_Q2};
    const uint64_t page = code_start + code_len, addr = page - 12;
    const uint64_t increment = 35;
    uint64_t result;
    uint8_t expected[4][16], data[16], out[16];
    uc_engine *uc;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_MAX);
    OK(uc_mem_map(uc, page, 4096, UC_PROT_NONE));
    for (unsigned b = 0; b < 16; b++) {
        data[b] = 1 + b;
    }
    OK(uc_mem_write(uc, addr, data, sizeof(data)));
    OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
    OK(uc_reg_write(uc, UC_ARM64_REG_X10, &increment));
    neon_struct_fill(expected);
    for (unsigned r = 0; r < 4; r++) {
        OK(uc_reg_write(uc, regs[r], expected[r]));
    }
    for (unsigned retry = 0; retry < 2; retry++) {
        if (retry) {
            OK(uc_mem_protect(uc, page, 4096, UC_PROT_READ));
        }
        uc_assert_err(retry ? UC_ERR_OK : UC_ERR_READ_PROT,
                      uc_emu_start(uc, code_start, code_start + 4, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &result));
        TEST_CHECK(result == code_start + 4 * retry);
        OK(uc_reg_read(uc, UC_ARM64_REG_X9, &result));
        TEST_CHECK(result == addr + increment * retry);
        for (unsigned r = 0; r < 4; r++) {
            if (retry) {
                memcpy(expected[r] + 12, data + r * 4, 4);
            }
            OK(uc_reg_read(uc, regs[r], out));
            TEST_CHECK(memcmp(out, expected[r], 16) == 0);
        }
    }
    OK(uc_close(uc));
}

static void test_arm64_sp_alignment(void)
{
    /* AArch64 encodings checked with Capstone. Check the original SP, not
     * the effective address after applying the pre-index displacement. */
    enum { STORE_SP, LOAD_SP, LOAD_BYTE_OFFSET, LOAD_X9 };
    const char code[] = "\xea\x8f\x00\xf8"  /* str x10, [sp, #8]! */
                        "\xea\x87\x40\xf8"  /* ldr x10, [sp], #8 */
                        "\xea\x1f\x40\xf8"  /* ldr x10, [sp, #1]! */
                        "\x2a\x85\x40\xf8"; /* ldr x10, [x9], #8 */
    const uint64_t edge = code_start + code_len;
    const struct {
        unsigned op;
        uint64_t base;
        unsigned offset;
        bool expect_sp_fault;
    } cases[] = {
        {STORE_SP, 0x3008, 8, true}, {STORE_SP, edge - 8, 8, true},
        {LOAD_SP, 0x3008, 0, true}, {LOAD_SP, 0x3000, 0, false},
        {LOAD_BYTE_OFFSET, 0x3000, 1, false}, {LOAD_X9, 0x3008, 0, false},
    };
    for (unsigned enabled = 0; enabled <= 1; ++enabled) {
        uc_engine *uc;
        uc_hook access, invalid;
        uint64_t count[2] = {0}, got;
        unsigned faults = 0;
        OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
        if (enabled) {
            uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_sp_alignment(uc, 2));
            OK(uc_ctl_set_arm64_sp_alignment(uc, 0));
            OK(uc_ctl_set_arm64_sp_alignment(uc, 1));
        }
        OK(uc_mem_map(uc, code_start, code_len, UC_PROT_ALL));
        OK(uc_mem_map(uc, edge, 4096, UC_PROT_READ));
        uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_sp_alignment(uc, !enabled));
        OK(uc_mem_write(uc, code_start, code, sizeof(code) - 1));
        OK(uc_hook_add(uc, &access, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                       test_arm64_mem_read_write_cb, count, 1, 0));
        OK(uc_hook_add(uc, &invalid, UC_HOOK_MEM_INVALID, count_split_fault,
                       &faults, 1, 0));
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            unsigned op = cases[i].op;
            uint64_t pc = code_start + 4 * op, base = cases[i].base;
            uint64_t addr = base + cases[i].offset, cell = LEINT64(17), reg = 42;
            bool store = op == STORE_SP, sp = op != LOAD_X9;
            bool trap = enabled && cases[i].expect_sp_fault;
            uc_err err = trap ? UC_ERR_SP_UNALIGNED :
                         addr == edge ? UC_ERR_WRITE_PROT : UC_ERR_OK;
            uint64_t delta = err ? 0 : op == LOAD_BYTE_OFFSET ? 1 : 8;
            OK(uc_mem_write(uc, addr, &cell, sizeof(cell)));
            OK(uc_reg_write(uc, UC_ARM64_REG_SP, &base));
            OK(uc_reg_write(uc, UC_ARM64_REG_X9, &base));
            OK(uc_reg_write(uc, UC_ARM64_REG_X10, &reg));
            faults = 0;
            count[0] = count[1] = 0;
            uc_assert_err(err, uc_emu_start(uc, pc, pc + 4, 0, 0));
            TEST_CHECK(faults == (err == UC_ERR_WRITE_PROT));
            TEST_CHECK(count[0] == (!trap && !store));
            TEST_CHECK(count[1] == (!trap && store));
            OK(uc_reg_read(uc, UC_ARM64_REG_PC, &got));
            TEST_CHECK(got == pc + (err ? 0 : 4));
            OK(uc_reg_read(uc, UC_ARM64_REG_SP, &got));
            TEST_CHECK(got == base + (sp ? delta : 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X9, &got));
            TEST_CHECK(got == base + (sp ? 0 : delta));
            OK(uc_reg_read(uc, UC_ARM64_REG_X10, &got));
            TEST_CHECK(got == (!err && !store ? 17 : reg));
            OK(uc_mem_read(uc, addr, &got, sizeof(got)));
            TEST_CHECK(LEINT64(got) == (!err && store ? reg : 17));
        }
        OK(uc_close(uc));
    }
}

static void test_arm64_atomic_boundary(void)
{
    /* llvm-mc -triple=aarch64 -mattr=+lse,+lor,+rcpc -show-encoding */
    static const struct {
        const char *op;
        unsigned bytes;
        uc_err fault;
        bool rmw;
    } cases[] = {
        {"\x2a\xfd\xdf\x88",  4, UC_ERR_READ_UNALIGNED,  false}, /* LDAR W */
        {"\x2a\xfd\x9f\x88",  4, UC_ERR_WRITE_UNALIGNED, false}, /* STLR W */
        {"\x2a\x7d\xdf\x88",  4, UC_ERR_READ_UNALIGNED,  false}, /* LDLAR W */
        {"\x2a\x7d\x9f\x88",  4, UC_ERR_WRITE_UNALIGNED, false}, /* STLLR W */
        {"\x2c\x7d\xaa\x88",  4, UC_ERR_WRITE_UNALIGNED, true},  /* CAS W */
        {"\x2c\x7d\x2a\x08",  8, UC_ERR_WRITE_UNALIGNED, true},  /* CASP W */
        {"\x2c\x7d\x2a\x48", 16, UC_ERR_WRITE_UNALIGNED, true},  /* CASP X */
        {"\x2b\x01\x2a\xb8",  4, UC_ERR_WRITE_UNALIGNED, true},  /* LDADD W */
        {"\x3f\x01\x2a\xf8",  8, UC_ERR_WRITE_UNALIGNED, true},  /* STADD X */
        {"\x2b\x81\xea\x78",  2, UC_ERR_WRITE_UNALIGNED, true},  /* SWPALH */
        {"\x2a\xc1\xbf\x78",  2, UC_ERR_READ_UNALIGNED,  false}, /* LDAPRH */
        {"\x2a\x7d\x5f\x88",  4, UC_ERR_READ_UNALIGNED,  false}, /* LDXR W */
        {"\x2c\x7d\x0a\xc8",  8, UC_ERR_WRITE_UNALIGNED, false}, /* STXR X */
        {"\x2c\x35\x2a\xc8", 16, UC_ERR_WRITE_UNALIGNED, false}, /* STXP X */
    };
    uc_engine *uc;
    uc_hook hook;
    uint64_t count[2] = {0}, address = 0;
    uint32_t bytes = 0;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    OK(uc_ctl_set_cpu_model(uc, UC_CPU_ARM64_MAX));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_android_atomics(uc, 2));
    OK(uc_ctl_set_arm64_android_atomics(uc, 1));
    OK(uc_ctl_set_arm64_store_commit_block(uc, 32));
    OK(uc_mem_map(uc, code_start, code_len, UC_PROT_ALL));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_android_atomics(uc, 0));
    uc_assert_err(UC_ERR_ARG, uc_ctl_get_arm64_alignment_fault(uc, &address, &bytes));
    OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                   test_arm64_mem_read_write_cb, count, 1, 0));
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint64_t pc = code_start + 8 * i, got;
        uint64_t base = 0x3000 + 16 - cases[i].bytes + 1;
        uint64_t sentinel = 0xfedcba9876543210ULL;
        int rmw = -1;
        TEST_CASE_("atomic boundary case %u", i);
        OK(uc_mem_write(uc, pc, "\x5f\x3f\x03\xd5", 4)); /* CLREX */
        OK(uc_mem_write(uc, pc + 4, cases[i].op, 4));
        OK(uc_reg_write(uc, UC_ARM64_REG_X9, &base));
        OK(uc_reg_write(uc, UC_ARM64_REG_X10, &sentinel));
        OK(uc_reg_write(uc, UC_ARM64_REG_X11, &sentinel));
        count[0] = count[1] = 0;
        uc_assert_err(cases[i].fault, uc_emu_start(uc, pc, pc + 8, 0, 0));
        TEST_CHECK(count[0] == 0 && count[1] == 0);
        OK(uc_ctl_get_arm64_alignment_fault(uc, &address, &bytes));
        TEST_CHECK(address == base && bytes == cases[i].bytes);
        /* Supply both pointers so a broken arity check cannot read past
         * the varargs. Only the encoded argument count is invalid. */
        uc_assert_err(UC_ERR_ARG, uc_ctl(uc, UC_CTL_READ(UC_CTL_ARM64_ALIGNMENT_FAULT, 1),
                                        &address, &bytes));
        uc_assert_err(UC_ERR_ARG, uc_ctl_get_arm64_alignment_fault_ex(
                                    uc, (uint64_t *)NULL, &bytes, &rmw));
        uc_assert_err(UC_ERR_ARG, uc_ctl_get_arm64_alignment_fault_ex(
                                    uc, &address, (uint32_t *)NULL, &rmw));
        uc_assert_err(UC_ERR_ARG, uc_ctl_get_arm64_alignment_fault_ex(
                                    uc, &address, &bytes, (int *)NULL));
        address = bytes = 0;
        OK(uc_ctl_get_arm64_alignment_fault_ex(uc, &address, &bytes, &rmw));
        TEST_CHECK(address == base && bytes == cases[i].bytes && rmw == cases[i].rmw);
        OK(uc_reg_read(uc, UC_ARM64_REG_PC, &got));
        TEST_CHECK(got == pc + 4);
        OK(uc_reg_read(uc, UC_ARM64_REG_X10, &got));
        TEST_CHECK(got == sentinel);
        OK(uc_reg_read(uc, UC_ARM64_REG_X11, &got));
        TEST_CHECK(got == sentinel);

        /* Retry the same PC inside one block, off natural alignment
         * whenever the transfer is smaller than a full block. */
        base = 0x3000 + (cases[i].bytes < 16);
        OK(uc_reg_write(uc, UC_ARM64_REG_X9, &base));
        OK(uc_emu_start(uc, pc + 4, pc + 8, 0, 0));
        uc_assert_err(UC_ERR_ARG, uc_ctl_get_arm64_alignment_fault(uc, &address, &bytes));
        uc_assert_err(UC_ERR_ARG, uc_ctl_get_arm64_alignment_fault_ex(
                                    uc, &address, &bytes, &rmw));
    }
    OK(uc_close(uc));
}

static void arm64_exclusive_svc(uc_engine *uc, uint32_t intno, void *opaque)
{
    TEST_CHECK(uc_ctl(uc, UC_CTL_ARM64_CLEAR_EXCLUSIVE) == UC_ERR_ARG);
    arm64_stop_on_svc(uc, intno, opaque);
}

static void test_arm64_svc_exclusive(void)
{
    enum { RESUME, SYSCALL, HANDOFF };
    const char code[] = "\x2a\x7d\x5f\x88"  /* LDXR W10, [X9] */
                        "\x01\x00\x00\xd4"  /* SVC #0 */
                        "\x2c\x7d\x0b\x88"; /* STXR W11, W12, [X9] */
    for (unsigned enabled = 0; enabled <= 1; ++enabled) {
        uc_engine *uc;
        uc_hook svc;
        uint64_t base = 0x3000, desired = 9;
        OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
        TEST_CHECK(uc_ctl(uc, UC_CTL_ARM64_CLEAR_EXCLUSIVE) == UC_ERR_ARG);
        if (enabled) {
            OK(uc_ctl_set_arm64_android_atomics(uc, 1));
        }
        OK(uc_mem_map(uc, code_start, code_len, UC_PROT_ALL));
        OK(uc_mem_write(uc, code_start, code, sizeof(code) - 1));
        OK(uc_hook_add(uc, &svc, UC_HOOK_INTR, arm64_exclusive_svc, NULL, 1, 0));
        OK(uc_reg_write(uc, UC_ARM64_REG_X9, &base));
        OK(uc_reg_write(uc, UC_ARM64_REG_X12, &desired));
        for (unsigned mode = RESUME; mode <= HANDOFF; ++mode) {
            const bool fails = mode == HANDOFF || (enabled && mode == SYSCALL);
            uint32_t cell = LEINT32(5);
            uint64_t status = 0;
            OK(uc_mem_write(uc, base, &cell, sizeof(cell)));
            OK(uc_emu_start(uc, code_start, code_start + 4, 0, 0));
            if (mode == SYSCALL) {
                OK(uc_emu_start(uc, code_start + 4, code_start + 8, 0, 0));
            } else if (mode == HANDOFF) {
                uint64_t pc = 0, loaded = 0;
                OK(uc_ctl(uc, UC_CTL_ARM64_CLEAR_EXCLUSIVE));
                OK(uc_reg_read(uc, UC_ARM64_REG_PC, &pc));
                OK(uc_reg_read(uc, UC_ARM64_REG_X10, &loaded));
                TEST_CHECK(pc == code_start + 4 && loaded == 5);
            }
            OK(uc_emu_start(uc, code_start + 8, code_start + 12, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X11, &status));
            OK(uc_mem_read(uc, base, &cell, sizeof(cell)));
            TEST_CHECK(status == fails);
            TEST_CHECK(LEINT32(cell) == (fails ? 5 : 9));
        }
        OK(uc_close(uc));
    }
}

static void arm64_record_exclusive(uc_engine *uc, uc_mem_type type, uint64_t addr,
                                   int size, int64_t value, void *opaque)
{
    uint64_t *writes = opaque;
    ++writes[0];
    writes[1] = addr;
}

static void check_arm64_exclusive_monitor(int profile, bool hooked)
{
    /* The reservation at byte 80 covers [64,128). The ordinary stores at
     * 56 and 57 differ by one byte and only the latter enters this range. */
    enum { SAME, RESTORE, STORE, HOST, RETRY, TARGET, ALIAS, DISTINCT, REMAP };
    const struct { unsigned action, offset; bool overlaps; } cases[] = {
        {STORE, 80, true}, {SAME, 80, true}, {RESTORE, 80, true},
        {STORE, 120, true}, {STORE, 128, false},
        {STORE, 56, false}, {STORE, 57, true},
        {HOST, 120, true}, {HOST, 128, false},
        {TARGET, 88, true}, {TARGET, 128, false},
        {RETRY, 80, false}, {ALIAS, 80, false}, {DISTINCT, 80, false},
        {REMAP, 80, false},
    };
    const uint32_t code[] = {
        LEINT32(0xf90001df), /* str xzr, [x14] -- warm the writable TLB */
        LEINT32(0x885f7d2a), /* ldxr w10, [x9] */
        LEINT32(0xf90001cf), /* str x15, [x14] */
        LEINT32(0xf90001df), /* str xzr, [x14] */
        LEINT32(0x880b7dac), /* stxr w11, w12, [x13] */
    };
    const uint64_t page = 0x20000, stxr = code_start + 16;
    const uint64_t tag1 = page | (1ULL << 56), tag2 = page | (2ULL << 56);
    const uint64_t desired = 9, changed = 1;
    const unsigned rw = UC_PROT_READ | UC_PROT_WRITE;
    enum { cell = 80 / sizeof(uint32_t) };
    uint32_t ram[1024] = {0}, other[1024] = {0};
    uint64_t writes[2] = {0};
    uc_engine *uc;
    uc_hook hook;

    OK(uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &uc));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_exclusive_monitor(uc, -1));
    if (profile) {
        OK(uc_ctl_set_arm64_exclusive_monitor(uc, profile));
    }
    OK(uc_mem_map(uc, code_start, code_len, UC_PROT_ALL));
    uc_assert_err(UC_ERR_ARG, uc_ctl_set_arm64_exclusive_monitor(
                                  uc, UC_ARM64_EXCLUSIVE_A510));
    OK(uc_mem_write(uc, code_start, code, sizeof(code)));
    OK(uc_mem_map_ptr(uc, page, sizeof(ram), rw, ram));
    OK(uc_mem_map_ptr(uc, tag1, sizeof(ram), rw, ram));
    OK(uc_mem_map_ptr(uc, tag2, sizeof(ram), rw, ram));
    if (hooked) {
        OK(uc_hook_add(uc, &hook, UC_HOOK_MEM_WRITE, arm64_record_exclusive,
                       writes, 1, 0));
    }
    OK(uc_reg_write(uc, UC_ARM64_REG_X12, &desired));
    OK(uc_reg_write(uc, UC_ARM64_REG_X15, &changed));
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        unsigned action = cases[i].action, offset = cases[i].offset;
        bool tagged = action == ALIAS || action == DISTINCT;
        uint64_t load = (tagged ? tag1 : page) + 80;
        unsigned dest = action == TARGET ? offset / sizeof(uint32_t) : cell;
        uint64_t store = (tagged ? tag2 : page) + dest * sizeof(uint32_t);
        uint64_t at = page + (action == TARGET ? 80 : offset), status = 42;
        bool guest = action == SAME || action == RESTORE || action == STORE;
        bool invalidates = guest ? profile == UC_ARM64_EXCLUSIVE_A510 :
                           action == HOST && profile != UC_ARM64_EXCLUSIVE_DEFAULT;
        bool changed_word = action == STORE && offset == 80;
        bool fail = action == DISTINCT || (profile && action == REMAP) ||
                    (!profile && (tagged || changed_word)) ||
                    (action == TARGET ? !profile || !cases[i].overlaps :
                     invalidates && cases[i].overlaps);
        uint32_t before = action == TARGET ? 17 : changed_word;

        TEST_CASE_("profile %d hook %d case %u", profile, hooked, i);
        if (action == DISTINCT) {
            OK(uc_mem_unmap(uc, tag2, sizeof(ram)));
            OK(uc_mem_map_ptr(uc, tag2, sizeof(other), rw, other));
        }
        ram[cell] = 0;
        if (action == TARGET) ram[dest] = LEINT32(17);
        OK(uc_reg_write(uc, UC_ARM64_REG_X9, &load));
        OK(uc_reg_write(uc, UC_ARM64_REG_X13, &store));
        OK(uc_reg_write(uc, UC_ARM64_REG_X14, &at));
        OK(uc_reg_write(uc, UC_ARM64_REG_X11, &status));
        OK(uc_emu_start(uc, code_start, code_start + 8, 0, 0));
        if (guest) {
            uint64_t from = code_start + (action == SAME ? 12 : 8);
            OK(uc_emu_start(uc, from, from + (action == RESTORE ? 8 : 4), 0, 0));
        } else if (action == HOST) {
            OK(uc_mem_write(uc, tag2 + offset, &changed, sizeof(changed)));
        } else if (action == REMAP) {
            OK(uc_mem_unmap(uc, page, sizeof(ram)));
            OK(uc_mem_map_ptr(uc, page, sizeof(other), rw, other));
        } else if (action == RETRY) {
            OK(uc_mem_protect(uc, page, sizeof(ram), UC_PROT_READ));
            uc_assert_err(UC_ERR_WRITE_PROT, uc_emu_start(uc, stxr, stxr + 4, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X11, &status));
            TEST_CHECK(status == 42 && ram[cell] == 0);
            OK(uc_mem_protect(uc, page, sizeof(ram), rw));
        }
        for (unsigned attempt = 0; attempt < 2; ++attempt) {
            bool success = !fail && !attempt;
            if (attempt) OK(uc_reg_write(uc, UC_ARM64_REG_X13, &load));
            writes[0] = 0;
            OK(uc_emu_start(uc, stxr, stxr + 4, 0, 0));
            OK(uc_reg_read(uc, UC_ARM64_REG_X11, &status));
            TEST_CHECK(status == !success);
            TEST_CHECK(writes[0] == (hooked && success));
            if (writes[0]) TEST_CHECK(writes[1] == store);
            uint32_t *target = action == REMAP ? other : ram;
            TEST_CHECK(LEINT32(target[dest]) == (fail ? before : desired));
            if (dest != cell) TEST_CHECK(ram[cell] == 0);
            if (action != REMAP) TEST_CHECK(other[cell] == 0);
        }
    }
    OK(uc_close(uc));
}

static void test_arm64_exclusive_monitor(void)
{
    const int profiles[] = {UC_ARM64_EXCLUSIVE_DEFAULT, UC_ARM64_EXCLUSIVE_A510,
                            UC_ARM64_EXCLUSIVE_A710};
    for (unsigned i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i) {
        check_arm64_exclusive_monitor(profiles[i], false);
        check_arm64_exclusive_monitor(profiles[i], true);
    }
}

static void test_arm64_vector_pair_fault(void)
{
    /* ldp s0/s1, d0/d1 and q0/q1, all post-indexed from x9. */
    const char code[] = "\x20\x05\xc1\x2c\x20\x05\xc1\x6c\x20\x05\xc1\xac";
    uint64_t vector[] = {0x123456789abcdef0ULL, 0xfedcba9876543210ULL};
    uint64_t out[2], base;
    unsigned i;
    uc_engine *uc;
    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code) - 1,
                    UC_CPU_ARM64_MAX);
    OK(uc_mem_map(uc, code_start + code_len, 4096, UC_PROT_NONE));
    for (i = 0; i < 3; ++i) {
        uint64_t pc = code_start + 4 * i;
        uint64_t addr = code_start + code_len - (4u << i);
        OK(uc_reg_write(uc, UC_ARM64_REG_X9, &addr));
        OK(uc_reg_write(uc, UC_ARM64_REG_Q0, vector));
        OK(uc_reg_write(uc, UC_ARM64_REG_Q1, vector));
        uc_assert_err(UC_ERR_READ_PROT, uc_emu_start(uc, pc, pc + 4, 0, 0));
        OK(uc_reg_read(uc, UC_ARM64_REG_X9, &base));
        TEST_CHECK(base == addr);
        OK(uc_reg_read(uc, UC_ARM64_REG_Q0, out));
        TEST_CHECK(memcmp(out, vector, sizeof(out)) == 0);
        OK(uc_reg_read(uc, UC_ARM64_REG_Q1, out));
        TEST_CHECK(memcmp(out, vector, sizeof(out)) == 0);
    }
    OK(uc_close(uc));
}

static void test_arm64_pc_guarantee(void)
{
    uc_engine *uc;
    // ks.asm("mov x0, #1; mov x1, #2; ldr x0, [x1]")
    const char code[] = "\x20\x00\x80\xd2\x41\x00\x80\xd2\x20\x00\x40\xf9";
    uint64_t rip;

    uc_common_setup(&uc, UC_ARCH_ARM64, UC_MODE_ARM, code, sizeof(code),
                    UC_CPU_ARM64_A72);

    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_emu_start(uc, code_start,
                                          code_start + sizeof(code) - 1, 0, 0));

    OK(uc_reg_read(uc, UC_ARM64_REG_PC, (void*)&rip));
    TEST_CHECK(rip == code_start + 8);
    OK(uc_close(uc));
}

TEST_LIST = {{"test_arm64_until", test_arm64_until},
             {"test_arm64_code_patching", test_arm64_code_patching},
             {"test_arm64_code_patching_count", test_arm64_code_patching_count},
             {"test_arm64_v8_pac", test_arm64_v8_pac},
             {"test_arm64_read_sctlr", test_arm64_read_sctlr},
             {"test_arm64_mrs_hook", test_arm64_mrs_hook},
             {"test_arm64_correct_address_in_small_jump_hook",
              test_arm64_correct_address_in_small_jump_hook},
             {"test_arm64_correct_address_in_long_jump_hook",
              test_arm64_correct_address_in_long_jump_hook},
             {"test_arm64_block_sync_pc", test_arm64_block_sync_pc},
             {"test_arm64_block_invalid_mem_read_write_sync",
              test_arm64_block_invalid_mem_read_write_sync},
             {"test_arm64_mmu", test_arm64_mmu},
             {"test_arm64_pc_wrap", test_arm64_pc_wrap},
             {"test_arm64_mmio_split_permissions",
              test_arm64_mmio_split_permissions},
             {"test_arm64_last_region_split", test_arm64_last_region_split},
             {"test_arm64_protect_unmap_wrap", test_arm64_protect_unmap_wrap},
             {"test_arm64_ram_permission_toggle", test_arm64_ram_permission_toggle},
             {"test_arm64_sparse_ram_insert", test_arm64_sparse_ram_insert},
             {"test_arm64_insert_exec_page", test_arm64_insert_exec_page},
             {"test_arm64_code_alias", test_arm64_code_alias},
             {"test_arm64_invalidate_warm_page", test_arm64_invalidate_warm_page},
             {"test_arm64_invalidate_many_aliases", test_arm64_invalidate_many_aliases},
             {"test_arm64_fetch_remapped_page", test_arm64_fetch_remapped_page},
             {"test_arm64_warm_hooks", test_arm64_warm_hooks},
             {"test_arm64_warm_exits", test_arm64_warm_exits},
             {"test_arm64_remap_physical_exec", test_arm64_remap_physical_exec},
             {"test_arm64_remove_fragmented_cache", test_arm64_remove_fragmented_cache},
             {"test_arm64_restore_code_snapshot", test_arm64_restore_code_snapshot},
             {"test_arm64_guest_write_alias", test_arm64_guest_write_alias},
             {"test_arm64_host_write_alias", test_arm64_host_write_alias},
             {"test_arm64_revoke_exec", test_arm64_revoke_exec},
             {"test_arm64_fetch_repair", test_arm64_fetch_repair},
             {"test_arm64_revoke_physical_exec", test_arm64_revoke_physical_exec},
             {"test_arm64_count_hook_switch", test_arm64_count_hook_switch},
             {"test_arm64_nested_count", test_arm64_nested_count},
             {"test_arm64_nested_timeout", test_arm64_nested_timeout},
             {"test_arm64_count_after_warm_branch", test_arm64_count_after_warm_branch},
             {"test_arm64_store_code_page", test_arm64_store_code_page},
             {"test_arm64_store_snapshot", test_arm64_store_snapshot},
             {"test_arm64_insert_after_snapshot", test_arm64_insert_after_snapshot},
             {"test_arm64_mem_prot_regress", test_arm64_mem_prot_regress},
             {"test_arm64_mem_hook_read_write", test_arm64_mem_hook_read_write},
             {"test_arm64_refresh_after_callback", test_arm64_refresh_after_callback},
             {"test_arm64_store_commit", test_arm64_store_commit},
             {"test_arm64_store_commit_block_ctl", test_arm64_store_commit_block_ctl},
             {"test_arm64_store_commit_pair", test_arm64_store_commit_pair},
             {"test_arm64_store_commit_mmio", test_arm64_store_commit_mmio},
             {"test_arm64_neon_struct_commit", test_arm64_neon_struct_commit},
             {"test_arm64_neon_struct_wrap", test_arm64_neon_struct_wrap},
             {"test_arm64_lse_minmax", test_arm64_lse_minmax},
             {"test_arm64_lse_fault_retry", test_arm64_lse_fault_retry},
             {"test_arm64_lane_store_fault", test_arm64_lane_store_fault},
             {"test_arm64_lane_load_retry", test_arm64_lane_load_retry},
             {"test_arm64_sp_alignment", test_arm64_sp_alignment},
             {"test_arm64_atomic_boundary", test_arm64_atomic_boundary},
             {"test_arm64_svc_exclusive", test_arm64_svc_exclusive},
             {"test_arm64_exclusive_monitor", test_arm64_exclusive_monitor},
             {"test_arm64_vector_pair_fault", test_arm64_vector_pair_fault},
             {"test_arm64_split_access", test_arm64_split_access},
             {"test_arm64_pc_guarantee", test_arm64_pc_guarantee},
             {NULL, NULL}};
