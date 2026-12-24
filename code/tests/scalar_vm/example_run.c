// SPDX-License-Identifier: GPL-2.0-only
#include "examples.h"

#define COUNT(a) (sizeof(a)/sizeof((a)[0]))

/* RuntimeInstance calls this small C interface with two register arguments.
   No host pointers are carried inside the record. */
Status run_example(enum Program program, ExampleRun *run) {
    static const unsigned types[]={8,16,32,64};
    static const struct {
        const uint32_t *words, *labels;
        size_t count, label_count;
    } programs[]={
        [SUM_TO]={triangular,blocks,COUNT(triangular),COUNT(blocks)},
        [DECISIONS]={decisions,decision_labels,COUNT(decisions),COUNT(decision_labels)},
        [SUFFIX16]={suffix_words,suffix_labels,COUNT(suffix_words),COUNT(suffix_labels)}
    };
    if (!run) return VM_BOUNDS;
    if ((unsigned)program>=COUNT(programs)) return VM_UNSUPPORTED;
    VmBuffer window={run->base,run->bytes,sizeof run->bytes,sizeof run->bytes};
    return scalar_vm_buffer(programs[program].words,programs[program].count,
                            programs[program].labels,programs[program].label_count,
                            types,COUNT(types),run->slots,COUNT(run->slots),
                            COUNT(run->positions),run->positions,&run->result,
                            program==SUFFIX16 ? &window : NULL);
}
