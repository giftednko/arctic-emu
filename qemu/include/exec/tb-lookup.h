/*
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 */
#ifndef EXEC_TB_LOOKUP_H
#define EXEC_TB_LOOKUP_H

#ifdef NEED_CPU_H
#include "cpu.h"
#else
#include "exec/poison.h"
#endif

#include "exec/exec-all.h"
#include "exec/tb-hash.h"

static inline void tb_jmp_cache_set(CPUState *cpu, uint32_t hash,
                                    TranslationBlock *tb)
{
    if (tb) {
        tb->jmp_cache_flushes = cpu->jmp_cache_flushes;
    }
    cpu->tb_jmp_cache[hash] = tb;
}

/*
 * Sogen: whether a block that was found before a flush of the TLB is the one
 * that tb_htable_lookup would find now. The pages are asked for as they are
 * there: a walk of the page tables leaves its traces in them, or faults.
 */
static inline bool tb_is_still_there(CPUState *cpu, const TranslationBlock *tb)
{
    CPUArchState *env = (CPUArchState *)cpu->env_ptr;
#ifdef TARGET_ARM
    struct uc_struct *uc = cpu->uc;
#endif
    const tb_page_addr_t phys_pc = get_page_addr_code(env, tb->pc);

    return phys_pc != -1 && (phys_pc & TARGET_PAGE_MASK) == tb->page_addr[0] &&
           (tb->page_addr[1] == -1 ||
            tb->page_addr[1] ==
                get_page_addr_code(env, (tb->pc & TARGET_PAGE_MASK) +
                                            TARGET_PAGE_SIZE));
}

/* Might cause an exception, so have a longjmp destination ready */
static inline TranslationBlock *
tb_lookup__cpu_state(CPUState *cpu, target_ulong *pc, target_ulong *cs_base,
                     uint32_t *flags, uint32_t cf_mask)
{
    CPUArchState *env = (CPUArchState *)cpu->env_ptr;
    TranslationBlock *tb;
    uint32_t hash;

    cpu_get_tb_cpu_state(env, pc, cs_base, flags);
    hash = tb_jmp_cache_hash_func(env->uc, *pc);
    tb = cpu->tb_jmp_cache[hash];

    cf_mask &= ~CF_CLUSTER_MASK;
    cf_mask |= ((uint32_t)cpu->cluster_index) << CF_CLUSTER_SHIFT;

    if (likely(tb &&
               tb->pc == *pc &&
               tb->cs_base == *cs_base &&
               tb->flags == *flags &&
               tb->trace_vcpu_dstate == *cpu->trace_dstate &&
               (tb_cflags(tb) & (CF_HASH_MASK | CF_INVALID)) == cf_mask)) {
        if (likely(tb->jmp_cache_flushes == cpu->jmp_cache_flushes)) {
            return tb;
        }
        if (tb_is_still_there(cpu, tb)) {
            tb->jmp_cache_flushes = cpu->jmp_cache_flushes;
            return tb;
        }
    }
    tb = tb_htable_lookup(cpu, *pc, *cs_base, *flags, cf_mask);
    if (tb == NULL) {
        return NULL;
    }
    tb_jmp_cache_set(cpu, hash, tb);
    return tb;
}

#endif /* EXEC_TB_LOOKUP_H */
