// SPDX-License-Identifier: GPL-2.0-only
#include "scalar_vm.h"
#include "examples.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static size_t checks;
#define MUST(x) do { if (!(x)) {fprintf(stderr, "failed at line %d: %s\n",__LINE__,#x); return 1;} ++checks; } while (0)
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
static int check_switch(void) {
    const size_t before=checks;
    const unsigned t[]={64};
    Slot s[6]={0};
    Output o={0};
    uint32_t words[]={12,0,1,2,1,2,4,3,10,0,2,10,0,3,10,0,5};
    const uint32_t labels[]={0,8,11,14,50};
    s[1].value=s[4].value=1;
    s[2].value=7;
    s[3].value=8;
    s[5].value=9;
#define SELECT(w) scalar_vm((w),COUNT(w),labels,COUNT(labels),t,1,s,COUNT(s),4,NULL,&o)
    s[0].value=UINT64_C(0x100000001);
    MUST(SELECT(words)==VM_OK && o.tag==13 && o.value==7);
    s[0].value=1;
    MUST(SELECT(words)==VM_OK && o.value==8);
    words[5]=1; /* The first match can have the same target as the default. */
    MUST(SELECT(words)==VM_OK && o.value==7);
    words[3]=0;
    MUST(SELECT(words)==VM_OK && o.value==7);
    const uint32_t short_header[]={12,0,1}, partial_pair[]={12,0,1,1,1};
    const uint32_t bad_count[]={12,0,1,UINT32_MAX}, loop[]={12,0,0,0};
    const uint32_t bad_key[]={12,6,1,0}, bad_default[]={12,0,5,0};
    const uint32_t bad_slot[]={12,0,0,1,6,1}, bad_label[]={12,0,0,1,1,5};
    const uint32_t bad_pc[]={12,0,4,0};
    MUST(SELECT(short_header)==VM_BOUNDS);
    MUST(SELECT(partial_pair)==VM_BOUNDS);
    MUST(SELECT(bad_count)==VM_BOUNDS);
    MUST(SELECT(bad_key)==VM_BOUNDS);
    MUST(SELECT(bad_default)==VM_BOUNDS);
    MUST(SELECT(bad_slot)==VM_BOUNDS);
    MUST(SELECT(bad_label)==VM_BOUNDS);
    MUST(SELECT(bad_pc)==VM_BOUNDS);
    MUST(SELECT(loop)==VM_LIMIT && o.steps==4);
#undef SELECT
    printf("switch checks=%zu\n",checks-before);
    return 0;
}

static Status run_suffix(VmBuffer *mem, unsigned offset, unsigned n, size_t budget,
                         size_t *pc, Output *o) {
    const unsigned types[]={8,16,32,64};
    Slot slots[6]={0};
    slots[0].value=mem->base+offset;
    slots[1].value=n;
    slots[2].value=1;
    return scalar_vm_buffer(suffix_words,COUNT(suffix_words),suffix_labels,COUNT(suffix_labels),
                            types,COUNT(types),slots,COUNT(slots),budget,pc,o,mem);
}

static int check_suffix(void) {
    const uint8_t input[]={0xa5, 0xff,0x7f, 0xff,0x7f, 0xff,0xff, 0xa5};
    const uint8_t expected[]={0xa5, 0xfd,0xff, 0xfe,0x7f, 0xff,0xff, 0xa5};
    uint8_t direct[sizeof input], actual[sizeof input];
    VmBuffer mem={0x1000,actual,sizeof actual,sizeof actual};
    Output o={0};
    memcpy(direct,input,sizeof input);
    memcpy(actual,input,sizeof input);
    MUST(suffix_sums(direct+1,0)==0 && !memcmp(direct,input,sizeof input));
    MUST(run_suffix(&mem,1,0,2,NULL,&o)==VM_OK && o.tag==12 && !o.value && o.steps==2);
    MUST(!memcmp(actual,input,sizeof input));
    MUST(suffix_sums(direct+1,3)==65533 && !memcmp(direct,expected,sizeof input));
    MUST(run_suffix(&mem,1,3,23,NULL,&o)==VM_OK);
    MUST(o.tag==12 && o.steps==23 && o.value==65533 && !memcmp(actual,expected,sizeof input));

    /* Sixteen copies of -32768. The extra byte is outside the active window. */
    uint8_t full[33]={0}, reference[sizeof full], bytes[sizeof full];
    for (size_t i=1;i<32;i+=2) full[i]=0x80;
    full[32]=0xa5;
    memcpy(reference,full,sizeof full);
    MUST(suffix_sums(reference,16)==-524288 && reference[32]==0xa5);
    mem=(VmBuffer){0x1000,bytes,sizeof bytes,32};
    size_t pc[115];
    const uint64_t sentinel=UINT64_C(0x123456789abcdef0);
    for (size_t budget=113;budget<=114;budget++) {
        memcpy(bytes,full,sizeof full);
        for (size_t i=0;i<COUNT(pc);i++) pc[i]=SIZE_MAX;
        o.value=sentinel;
        Status rc=run_suffix(&mem,0,16,budget,pc,&o);
        MUST(o.steps==budget && o.pc==35 && pc[112]==0 && pc[budget]==SIZE_MAX);
        MUST(!memcmp(bytes,reference,sizeof full));
        /* All stores precede the final return instruction. */
        if (budget==113) MUST(rc==VM_LIMIT && !o.tag && o.value==sentinel);
        else MUST(rc==VM_OK && pc[113]==35 && o.tag==12 && o.value==(uint64_t)-524288);
    }
    memcpy(bytes,full,sizeof full);
    o.value=sentinel;
    pc[3]=SIZE_MAX;
    MUST(run_suffix(&mem,1,16,114,pc,&o)==VM_BOUNDS);
    MUST(o.steps==4 && o.pc==18 && pc[3]==18 && !o.tag && o.value==sentinel);
    MUST(!memcmp(bytes,full,sizeof full));
    return 0;
}

static int check_phi(void) {
    const unsigned types[]={64};
    const uint32_t labels[]={0,3};
    uint32_t words[]={11,0,1, 16,2,2,0,0,1,0, 10,0,2};
    Slot s[3]={0};
    Output o={0};
    s[0].value=9;
    s[1].value=4;
    /* A duplicate predecessor selects the first slot. All slots must be valid. */
    MUST(scalar_vm(words,COUNT(words),labels,2,types,1,s,3,3,NULL,&o)==VM_OK);
    MUST(o.tag==13 && o.value==9 && s[2].value==9);
    words[8]=3;
    s[2].value=UPPER;
    MUST(scalar_vm(words,COUNT(words),labels,2,types,1,s,3,3,NULL,&o)==VM_BOUNDS);
    MUST(!o.tag && o.steps==2 && o.pc==3 && s[2].value==UPPER);
    return 0;
}

static int check_decisions(void) {
    const unsigned types[]={8,16,32,64};
    const struct { int64_t a, b; uint64_t seed, condition, answer; } cases[]={
        {9,4,0,0,0},
        {9,4,UINT32_MAX,0,0},
        {9,4,UINT64_C(1)<<32,UINT64_C(1)<<32,1},
        {4,9,UINT64_C(1)<<32,(UINT64_C(1)<<32)|1,2}
    };
    for (size_t i=0;i<COUNT(cases);i++) {
        Slot s[6]={0};
        s[0].value=cases[i].a;
        s[1].value=cases[i].b;
        s[2].value=cases[i].seed;
        s[4].value=1;
        Output o={0};
        size_t pc[5];
        MUST(scalar_vm(decisions,COUNT(decisions),decision_labels,COUNT(decision_labels),
                       types,COUNT(types),s,COUNT(s),COUNT(pc),pc,&o)==VM_OK);
        MUST(o.tag==13 && o.value==cases[i].answer && s[2].value==cases[i].condition);
        MUST(plain_decisions(cases[i].a,cases[i].b,cases[i].seed)==o.value);
        printf("condition=0x%016" PRIx64 " decisions=%" PRIu64 " steps=%zu\n",s[2].value,o.value,o.steps);
    }
    return 0;
}

int main(void) {
    if (check_switch() || check_suffix() || check_phi() || check_decisions()) return 1;
    const unsigned t[]={8,16,32,64,VM_F32,VM_F64};
    Slot v[6]={0};
    Output o={0};
    const uint32_t jumps[]={0,10,400};
    for (size_t i=0;i<COUNT(examples);i++) {
        Example e=examples[i];
        memset(v,0,sizeof v);
        for (size_t j=0;j<6;j++) v[j].value=inputs[j];
        MUST(scalar_vm(e.words,e.n,e.labels,3,t,6,v,6,20,NULL,&o)==VM_OK);
        MUST(o.tag==13 && o.value==e.result);
        printf("%-10s tag=%u value=0x%016" PRIx64 " steps=%zu\n",e.name,o.tag,o.value,o.steps);
    }
    for (unsigned n=0; n<=24; n++) {
        size_t pc[200];
        memset(v,0,sizeof v);
        v[0].value=n;
        v[4].value=1;
        MUST(scalar_vm(triangular,COUNT(triangular),blocks,COUNT(blocks),t,6,v,6,COUNT(pc),pc,&o)==VM_OK);
        MUST(o.tag==13 && o.value==plain_sum(n) && o.value==n*(n+1)/2);
        MUST(o.steps==6+7*n && pc[0]==0 && pc[o.steps-1]==43);
    }
    const uint32_t sum[]={2,0,3,0,1,2,10,3,2};
    const uint32_t unsupported[]={34}, bad_sub[]={2,13,3,0,1,2};
    const uint32_t short_branch[]={11,1,0,3}, endless[]={11,0,0}, past[]={11,0,2};
    const uint32_t bad_slot[]={28,3,0,6,2,32}, bad_type[]={10,6,0};
    const uint32_t zero_phi[]={16,2,0}, bad_phi[]={16,1,1,2,4};
    const uint32_t bad_count[]={16,0,UINT32_MAX}, bad_compare[]={28,3,0,1,2,42};
    const uint32_t partial[]={2,0,3,0,1,2,34};
    const uint32_t float_rem[]={2,5,4,0,1,2}, float_div[]={2,3,4,0,1,2};
    const uint32_t bad_cast[]={3,7,0,0,0,1}, too_large[]={3,7,4,5,0,2};
    const uint32_t sdiv[]={2,4,3,0,1,2,10,3,2}, srem[]={2,6,3,0,1,2,10,3,2};
    const uint32_t udiv8[]={2,3,0,0,1,2,10,3,2}, urem8[]={2,5,0,0,1,2,10,3,2};
    const uint32_t asr[]={2,9,3,0,1,2,10,3,2}, lsl[]={2,7,3,0,1,2,10,3,2};
    const uint32_t eq[]={28,0,0,1,2,32,10,3,2}, ugt[]={28,0,0,1,2,34,10,3,2};
    const uint32_t mask[]={3,0,3,2,0,2,10,3,2}, copy[]={3,2,0,0,0,2,10,3,2};
    const unsigned invalid[]={24};
#define RUN(a) scalar_vm(a,COUNT(a),jumps,3,t,6,v,6,15,NULL,&o)
    MUST(scalar_vm(sum,COUNT(sum),jumps,3,invalid,1,v,6,2,NULL,&o)==VM_UNSUPPORTED);
    MUST(scalar_vm(sum,COUNT(sum),NULL,0,t,6,v,6,0,NULL,&o)==VM_LIMIT && o.steps==0);
    MUST(scalar_vm(sum,COUNT(sum),NULL,1,t,6,v,6,2,NULL,&o)==VM_BOUNDS);
    for(size_t n=0;n<6;n++) MUST(scalar_vm(sum,n,NULL,0,t,6,v,6,2,NULL,&o)==VM_BOUNDS);
    MUST(RUN(unsupported)==VM_UNSUPPORTED);
    MUST(RUN(bad_sub)==VM_UNSUPPORTED);
    MUST(RUN(short_branch)==VM_BOUNDS);
    MUST(RUN(endless)==VM_LIMIT && o.steps==15 && o.pc==0);
    MUST(RUN(past)==VM_BOUNDS);
    MUST(RUN(bad_slot)==VM_BOUNDS);
    MUST(RUN(bad_type)==VM_BOUNDS);
    MUST(RUN(zero_phi)==VM_BAD_PHI);
    MUST(RUN(bad_phi)==VM_BAD_PHI);
    MUST(RUN(bad_count)==VM_BOUNDS);
    MUST(RUN(bad_compare)==VM_UNSUPPORTED);
    v[0].value=8; v[1].value=11;
    MUST(RUN(partial)==VM_UNSUPPORTED && o.pc==6 && v[2].value==19);
    MUST(RUN(float_rem)==VM_UNSUPPORTED);
    v[1].value=0;
    MUST(RUN(float_div)==VM_UNSUPPORTED);
    MUST(RUN(bad_cast)==VM_UNSUPPORTED);
    v[0].value=UINT64_C(0x7ff8000000000000);
    MUST(RUN(too_large)==VM_UNSUPPORTED);
    v[0].value=UINT64_C(0x7fefffffffffffff);
    MUST(RUN(too_large)==VM_UNSUPPORTED);
    v[0].value=UINT64_C(1)<<63; v[1].value=UINT64_MAX;
    MUST(RUN(sdiv)==VM_OK && o.value==v[0].value);
    MUST(RUN(srem)==VM_OK && o.value==0);
    v[1].value=0;
    MUST(RUN(sdiv)==VM_OK && o.value==0);
    MUST(RUN(srem)==VM_OK && o.value==v[0].value);
    v[1].value=63; v[2].value=UPPER;
    MUST(RUN(asr)==VM_OK && o.value==(UPPER|UINT32_MAX));
    /* Unsigned division uses full slots. Even a 64-bit shift writes only 32 bits. */
    v[0].value=0x100; v[1].value=3;
    MUST(RUN(udiv8)==VM_OK && o.value==85);
    MUST(RUN(urem8)==VM_OK && o.value==1);
    v[0].value=UINT64_C(1)<<62; v[1].value=1; v[2].value=UPPER|7;
    MUST(RUN(lsl)==VM_OK && o.value==UPPER);
    v[0].value=3; v[1].value=64;
    MUST(RUN(lsl)==VM_OK && o.value==(UPPER|3));
    v[0].value=UINT64_C(0x100000001); v[1].value=1;
    MUST(RUN(eq)==VM_OK && o.value==(UPPER|1));
    MUST(RUN(ugt)==VM_OK && o.value==(UPPER|1));
    MUST(RUN(mask)==VM_OK && o.value==0);
    v[2].flag=1;
    MUST(RUN(copy)==VM_OK && o.value==v[0].value && !v[2].flag);
    /* Independent known answers with distinct source, slot and result high words. */
    const uint32_t ret32[]={10,4,0}, ret64[]={10,5,0}, i32[]={10,2,0}, i64[]={10,3,0};
    const uint32_t mul32[]={2,2,4,0,1,2,10,4,2}, add64[]={2,0,5,0,1,2,10,5,2};
    const uint32_t narrow[]={3,7,4,5,0,2,10,4,2}, widen[]={3,8,5,4,0,2,10,5,2};
    const uint32_t short_ret[]={10,4}, bad_return_slot[]={10,5,6};
    const uint64_t initial=UINT64_C(0x13579bdf2468ace0);
    o.value=initial;
    v[0].value=UINT64_C(0x0123456780000000);
    MUST(RUN(ret32)==VM_OK && o.tag==20 && o.value==UINT64_C(0x13579bdf80000000));
    MUST(v[0].value==UINT64_C(0x0123456780000000) && o.steps==1 && o.pc==0);
    MUST(RUN(i32)==VM_OK && o.tag==12 && o.value==UINT64_C(0xffffffff80000000));
    v[0].value=UINT64_C(0x8000000000000000);
    MUST(RUN(ret64)==VM_OK && o.tag==30 && o.value==v[0].value);
    MUST(RUN(i64)==VM_OK && o.tag==13 && o.value==v[0].value);
    o.value=initial;
    MUST(RUN(narrow)==VM_OK && o.tag==20 && o.value==UINT64_C(0x13579bdf80000000));
    v[0].value=UINT64_C(0x0123456780000000);
    MUST(RUN(widen)==VM_OK && o.tag==30 && o.value==UINT64_C(0x8000000000000000));
    o.value=initial;
    v[0].value=0;
    v[1].value=0xc0000000;
    v[2].value=UPPER|7;
    MUST(RUN(mul32)==VM_OK && o.tag==20 && o.value==UINT64_C(0x13579bdf80000000));
    MUST(v[2].value==(UPPER|0x80000000) && o.steps==2 && o.pc==6);
    v[0].value=UINT64_C(0xbff8000000000000);
    v[1].value=UINT64_C(0x4004000000000000);
    MUST(RUN(add64)==VM_OK && o.tag==30 && o.value==UINT64_C(0x3ff0000000000000));
    MUST(RUN(short_ret)==VM_BOUNDS && o.tag==0);
    MUST(RUN(bad_return_slot)==VM_BOUNDS && o.tag==0);
    /* Two halfway cases round to even in opposite directions, then exact FLT_MAX. */
    const struct { uint64_t source; uint32_t rounded; } cases[]={
        {UINT64_C(0x3ff0000010000000),0x3f800000},
        {UINT64_C(0x3ff0000030000000),0x3f800002},
        {UINT64_C(0x47efffffe0000000),0x7f7fffff}
    };
    for (size_t i=0;i<COUNT(cases);i++) {
        o.value=initial;
        v[0].value=cases[i].source;
        v[2].value=UPPER|7;
        MUST(RUN(narrow)==VM_OK && o.tag==20);
        MUST(o.value==(UINT64_C(0x13579bdf00000000)|cases[i].rounded));
        MUST(v[2].value==(UPPER|cases[i].rounded));
    }
    /* One binary64 ULP above FLT_MAX is rejected before rounding. */
    o.value=initial;
    v[0].value=UINT64_C(0x47efffffe0000001);
    v[2].value=UPPER|7;
    MUST(RUN(narrow)==VM_UNSUPPORTED && !o.tag && o.steps==1 && !o.pc);
    MUST(o.value==initial && v[2].value==(UPPER|7));
    v[0].value=0x7f800000;
    MUST(RUN(ret32)==VM_UNSUPPORTED && o.tag==0);
    v[0].value=UINT64_C(0x7ff8000000000000);
    MUST(RUN(ret64)==VM_UNSUPPORTED && o.tag==0);
    {
        uint8_t bytes[10] = {0x6a,0x80,0x81,0,0x80,0x01,2,3,4,0xd3};
        VmBuffer mem = {0x100,bytes,sizeof bytes,sizeof bytes};
        uint32_t read[] = {20,0,0,2}, write[] = {44,1,1,0};
        const uint32_t combined[] = {44,1,1,0,20,1,0,2,10,3,2};
        const uint32_t stop[] = {44,1,1,0,20,3,0,2};
        const uint64_t expected[] = {UPPER|0xffffff80,UPPER|0xffff8180,UPPER|0x80008180,
                                      UINT64_C(0x0403020180008180)};
#define DATA(p,n) scalar_vm_buffer(p,n,NULL,0,t,6,v,6,6,NULL,&o,&mem)
        memset(v,0,sizeof v);
        v[0].value=0x101;
        v[2].flag=1;
        for (unsigned i=0; i<4; ++i) {
            read[1]=i; v[2].value=UPPER|0x55555555;
            MUST(DATA(read,4)==VM_OK && v[2].value==expected[i] && v[2].flag==1);
        }
        MUST(RUN(read)==VM_UNSUPPORTED);
        MUST(DATA(read,3)==VM_BOUNDS && DATA(write,3)==VM_BOUNDS);
        v[0].value=0xff;
        MUST(DATA(read,4)==VM_BOUNDS && DATA(write,4)==VM_BOUNDS);
        v[0].value=0x103;
        MUST(DATA(read,4)==VM_BOUNDS);
        v[0].value=0x109;
        MUST(DATA(write,4)==VM_BOUNDS && bytes[9]==0xd3);
        v[0].value=0x108; v[1].value=0xff83; v[2].value=UPPER;
        MUST(DATA(combined,COUNT(combined))==VM_OK && o.value==(UPPER|0xffffff83));
        MUST(bytes[7]==3 && bytes[8]==0x83 && bytes[9]==0xff);
        v[1].value=1;
        MUST(DATA(stop,COUNT(stop))==VM_BOUNDS && o.pc==4 && bytes[8]==1 && bytes[9]==0);
        v[0].value=UINT64_MAX;
        MUST(DATA(read,4)==VM_BOUNDS);
        mem.base=UINT64_MAX-8;
        MUST(DATA(write,4)==VM_BOUNDS);
        mem.base=UINT64_MAX-9; v[0].value=UINT64_MAX-1;
        MUST(DATA(write,4)==VM_OK);
        mem.length=0;
        MUST(DATA(read,4)==VM_BOUNDS);
        mem.length=10; mem.bytes=NULL;
        MUST(DATA(read,4)==VM_BOUNDS);
        mem.bytes=bytes; read[1]=6;
        MUST(DATA(read,4)==VM_BOUNDS);
        read[1]=0; read[2]=6;
        MUST(DATA(read,4)==VM_BOUNDS);
        write[2]=6;
        MUST(DATA(write,4)==VM_BOUNDS);
#undef DATA
    }
    {
        uint8_t region[16];
        memset(region,0xa5,sizeof region);
        VmBuffer arena={0x1000,region,sizeof region,0};
        const uint32_t create[]={19,0,0,19,3,1};
        const uint32_t set[]={44,2,3,2};
        const uint32_t indexed[]={43,2,0,2,2,1,3};
        const uint32_t nested[]={43,2,0,2,3,1,3,4};
        const uint32_t invalid_type[]={19,6,0}, invalid_slot[]={19,0,6};
        const uint32_t no_base[]={43,2,0,2,0}, short_index[]={43,2,0,2,2,1};
        const uint32_t invalid_index[]={43,2,0,2,2,1,6};
        memset(v,0,sizeof v);
#define ARENA(p) scalar_vm_buffer(p,COUNT(p),NULL,0,t,6,v,6,6,NULL,&o,&arena)
        MUST(RUN(create)==VM_UNSUPPORTED);
        MUST(ARENA(create)==VM_OK && arena.used==16);
        MUST(v[0].flag==1 && v[1].flag==1 && v[0].value==0x1000 && v[1].value==0x1008);
        MUST(region[0]==0 && region[1]==0xa5 && region[8]==0 && region[15]==0);
        MUST(ARENA(create)==VM_BOUNDS && arena.used==16 && o.pc==0);
        MUST(ARENA(invalid_type)==VM_BOUNDS && ARENA(invalid_slot)==VM_BOUNDS);
        v[3].value=UINT64_MAX; v[2].flag=0x55;
        MUST(ARENA(indexed)==VM_OK && v[2].value==0x1004 && v[2].flag==0x55);
        v[3].value=UINT64_C(0x100000001);
        MUST(ARENA(indexed)==VM_OK && v[2].value==0x100c);
        v[3].value=0x40000000;
        MUST(ARENA(indexed)==VM_OK && v[2].value==0x1008);
        v[3].value=0x20000000;
        MUST(ARENA(indexed)==VM_OK && v[2].value==UINT64_C(0xffffffff80001008));
        MUST(ARENA(set)==VM_BOUNDS && region[8]==0);
        MUST(ARENA(nested)==VM_UNSUPPORTED && ARENA(no_base)==VM_UNSUPPORTED);
        MUST(ARENA(short_index)==VM_BOUNDS && ARENA(invalid_index)==VM_BOUNDS);
        arena.used=17;
        o=(Output){0x7821,13,3,7};
        MUST(ARENA(create)==VM_BOUNDS);
        MUST(o.value==0x7821 && !o.tag && !o.steps && !o.pc);
#undef ARENA
    }
    {
        uint32_t select[]={29,3,0,0,1,3,2,10,3,2};
        v[0].value=UINT64_C(1)<<32;
        v[1].value=0x80;
        const uint32_t branch[]={11,1,1,0,2,10,3,1,10,3,3};
        const uint32_t targets[]={0,5,8};
        v[3].value=0x7f;
        MUST(scalar_vm(branch,COUNT(branch),targets,3,t,6,v,6,2,NULL,&o)==VM_OK && o.value==127);
        v[2].flag=1;
        MUST(RUN(select)==VM_OK && o.value==UINT64_MAX-127 && v[2].flag==1);
        v[0].value=0;
        MUST(RUN(select)==VM_OK && o.value==127);
        select[6]=0;
        MUST(RUN(select)==VM_OK && v[0].value==127);
        MUST(scalar_vm(select,6,NULL,0,t,6,v,6,2,NULL,&o)==VM_BOUNDS);
        for (unsigned i=1;i<=6;++i) {
            uint32_t saved=select[i];
            select[i]=6;
            MUST(RUN(select)==VM_BOUNDS);
            select[i]=saved;
        }
    }
    {
        ExampleRun sample={0};
        MUST(run_example(SUM_TO,NULL)==VM_BOUNDS);
        MUST(run_example((enum Program)99,&sample)==VM_UNSUPPORTED);
        sample.slots[0].value=24;
        sample.slots[4].value=1;
        MUST(run_example(SUM_TO,&sample)==VM_OK && sample.result.value==300 &&
             sample.result.steps==COUNT(sample.positions));
        sample=(ExampleRun){0};
        sample.slots[0].value=25;
        sample.slots[4].value=1;
        MUST(run_example(SUM_TO,&sample)==VM_LIMIT && !sample.result.tag &&
             sample.result.steps==COUNT(sample.positions));
    }
    printf("host assertions passed=%zu\n",checks);
    return 0;
}
