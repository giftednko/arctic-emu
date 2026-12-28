/*
 * Tiny Code Generator for QEMU
 *
 * Copyright (c) 2008 Fabrice Bellard
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
#include "qemu/osdep.h"
#include "qemu/host-utils.h"
#include "cpu.h"

#include "exec/helper-adapter.h"
#include "exec/helper-proto.h"
#include "exec/cpu_ldst.h"
#include "exec/exec-all.h"
#include "exec/tb-lookup.h"
#include "tcg/tcg.h"

#include <uc_priv.h>

/* 32-bit helpers */

int32_t HELPER(div_i32)(int32_t arg1, int32_t arg2)
{
    return arg1 / arg2;
}

int32_t HELPER(rem_i32)(int32_t arg1, int32_t arg2)
{
    return arg1 % arg2;
}

uint32_t HELPER(divu_i32)(uint32_t arg1, uint32_t arg2)
{
    return arg1 / arg2;
}

uint32_t HELPER(remu_i32)(uint32_t arg1, uint32_t arg2)
{
    return arg1 % arg2;
}

/* 64-bit helpers */

uint64_t HELPER(shl_i64)(uint64_t arg1, uint64_t arg2)
{
    return arg1 << arg2;
}

uint64_t HELPER(shr_i64)(uint64_t arg1, uint64_t arg2)
{
    return arg1 >> arg2;
}

int64_t HELPER(sar_i64)(int64_t arg1, int64_t arg2)
{
    return arg1 >> arg2;
}

int64_t HELPER(div_i64)(int64_t arg1, int64_t arg2)
{
    return arg1 / arg2;
}

int64_t HELPER(rem_i64)(int64_t arg1, int64_t arg2)
{
    return arg1 % arg2;
}

uint64_t HELPER(divu_i64)(uint64_t arg1, uint64_t arg2)
{
    return arg1 / arg2;
}

uint64_t HELPER(remu_i64)(uint64_t arg1, uint64_t arg2)
{
    return arg1 % arg2;
}

uint64_t HELPER(muluh_i64)(uint64_t arg1, uint64_t arg2)
{
    uint64_t l, h;
    mulu64(&l, &h, arg1, arg2);
    return h;
}

int64_t HELPER(mulsh_i64)(int64_t arg1, int64_t arg2)
{
    uint64_t l, h;
    muls64(&l, &h, arg1, arg2);
    return h;
}

uint32_t HELPER(clz_i32)(uint32_t arg, uint32_t zero_val)
{
    return arg ? clz32(arg) : zero_val;
}

uint32_t HELPER(ctz_i32)(uint32_t arg, uint32_t zero_val)
{
    return arg ? ctz32(arg) : zero_val;
}

uint64_t HELPER(clz_i64)(uint64_t arg, uint64_t zero_val)
{
    return arg ? clz64(arg) : zero_val;
}

uint64_t HELPER(ctz_i64)(uint64_t arg, uint64_t zero_val)
{
    return arg ? ctz64(arg) : zero_val;
}

uint32_t HELPER(clrsb_i32)(uint32_t arg)
{
    return clrsb32(arg);
}

uint64_t HELPER(clrsb_i64)(uint64_t arg)
{
    return clrsb64(arg);
}

uint32_t HELPER(ctpop_i32)(uint32_t arg)
{
    return ctpop32(arg);
}

uint64_t HELPER(ctpop_i64)(uint64_t arg)
{
    return ctpop64(arg);
}

/* Not inlined, so that the way there needs no registers saved. */
static QEMU_NOINLINE void *find_tb_ptr(CPUArchState *env)
{
    TranslationBlock *tb;
    target_ulong cs_base, pc;
    uint32_t flags;

#if defined(TARGET_I386)
    /* Sogen: what the last instruction has asked for comes before a fault of
       the page where the next one is. */
    if (cpu_loop_exit_requested(env_cpu(env))) {
        return env->uc->tcg_ctx->code_gen_epilogue;
    }
#endif
    tb = tb_lookup__cpu_state(env_cpu(env), &pc, &cs_base, &flags,
                              curr_cflags());
    return tb ? tb->tc.ptr : env->uc->tcg_ctx->code_gen_epilogue;
}

void *HELPER(lookup_tb_ptr)(CPUArchState *env)
{
    CPUState *cpu = env_cpu(env);
    const uint32_t cflags =
        curr_cflags() | (uint32_t)cpu->cluster_index << CF_CLUSTER_SHIFT;
    const TranslationBlock *tb;
    target_ulong cs_base, pc;
    uint32_t flags;

#if defined(TARGET_I386)
    /* Sogen: the block is over. A fault of the next one's page has nothing
       to give back of it. */
    cpu_neg(cpu)->insns_unrun = 0;
#endif
    /* Sogen: what tb_lookup__cpu_state finds at once. */
    cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);
    tb = cpu->tb_jmp_cache[tb_jmp_cache_hash_func(env->uc, pc)];
    if (likely(tb && tb->pc == pc && tb->cs_base == cs_base &&
               tb->flags == flags && tb->cflags == cflags &&
               tb->trace_vcpu_dstate == *cpu->trace_dstate &&
               tb->jmp_cache_flushes == cpu->jmp_cache_flushes)) {
        return tb->tc.ptr;
    }
    return find_tb_ptr(env);
}

void HELPER(exit_atomic)(CPUArchState *env)
{
    cpu_loop_exit_atomic(env_cpu(env), GETPC());
}

void HELPER(check_exit_request)(void *p, uint32_t in_delay_slot) {
    uc_engine *uc = p;

#if defined(TARGET_I386)
    if (in_delay_slot == EXIT_CHECK_ACCESS) {
        if (uc->cpu->exit_request &&
            (!uc->stop_request || !uc->stop_behind_instruction ||
             uc->quit_request)) {
            cpu_leave_block(uc->cpu, GETPC(), INSN_COUNTED);
        }
        return;
    }
    if (in_delay_slot == EXIT_CHECK_STOP) {
        if (x86_end_insn(uc->cpu->env_ptr) || uc->stop_request) {
            cpu_leave_block(uc->cpu, GETPC(), INSN_NOT_COUNTED);
        }
        return;
    }
    /* The run ends in front of the instruction, and the next one counts it. */
    if (uc->stop_request && uc->emu_count) {
        uc->emu_counted--;
    }
#endif
    if (cpu_loop_exit_requested(uc->cpu) && !in_delay_slot) {
        /* For an interrupt the instruction is only put off. */
        cpu_leave_block(uc->cpu, GETPC(),
                        uc->x86_interrupt_wake && !uc->stop_request
                            ? INSN_COUNTED_AGAIN
                            : INSN_COUNTED);
    }
}

#if defined(TARGET_I386)
/* Sogen: an instruction of a block with CF_COUNT_EACH begins. */
void HELPER(count_insn)(CPUArchState *env)
{
    CPUState *cpu = env_cpu(env);

    if (!cpu_count_insn(cpu)) {
        cpu_leave_block(cpu, GETPC(), INSN_COUNTED);
    }
}
#endif
