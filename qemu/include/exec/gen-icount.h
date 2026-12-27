#ifndef GEN_ICOUNT_H
#define GEN_ICOUNT_H

#include "qemu/timer.h"

/* Helpers for instruction counting code generation.  */

static inline void gen_io_start(TCGContext *tcg_ctx)
{
    TCGv_i32 tmp = tcg_const_i32(tcg_ctx, 1);
    tcg_gen_st_i32(tcg_ctx, tmp, tcg_ctx->cpu_env,
                   offsetof(ArchCPU, parent_obj.can_do_io) -
                   offsetof(ArchCPU, env));
    tcg_temp_free_i32(tcg_ctx, tmp);
}

/*
 * cpu->can_do_io is cleared automatically at the beginning of
 * each translation block.  The cost is minimal and only paid
 * for -icount, plus it would be very easy to forget doing it
 * in the translator.  Therefore, backends only need to call
 * gen_io_start.
 */
static inline void gen_io_end(TCGContext *tcg_ctx)
{
    TCGv_i32 tmp = tcg_const_i32(tcg_ctx, 0);
    tcg_gen_st_i32(tcg_ctx, tmp, tcg_ctx->cpu_env,
                   offsetof(ArchCPU, parent_obj.can_do_io) -
                   offsetof(ArchCPU, env));
    tcg_temp_free_i32(tcg_ctx, tmp);
}

#if defined(TARGET_I386)
/*
 * Sogen: a block takes all of its instructions off the count of the run when
 * it begins (CPUNegativeOffsetState.insns_left). It does not begin when the
 * count has not so many left, or when something asks for the main loop, which
 * then puts them back. Where a block is left in the middle the ones that have
 * not begun are given back: cpu_restore_state finds out how many from the
 * place in the block, and an instruction that calls a helper which may leave
 * without one says it beforehand (gen_insns_unrun).
 */
static inline void gen_tb_start(TCGContext *tcg_ctx, TranslationBlock *tb)
{
    TCGv_i32 exit = tcg_temp_new_i32(tcg_ctx);

    tcg_ctx->exitreq_label = gen_new_label(tcg_ctx);
    tcg_ctx->insns_unrun_op = NULL;
    tcg_gen_ld_i32(tcg_ctx, exit, tcg_ctx->cpu_env,
                   offsetof(ArchCPU, neg.icount_decr.u32) -
                   offsetof(ArchCPU, env));
    if (!(tb_cflags(tb) & CF_COUNT_EACH)) {
        const tcg_target_long place = offsetof(ArchCPU, neg.insns_left) -
                                      offsetof(ArchCPU, env);
        TCGv_i32 left = tcg_temp_new_i32(tcg_ctx);
        TCGv_i32 insns = tcg_const_i32(tcg_ctx, 0);

        tcg_ctx->icount_start_insn = tcg_last_op(tcg_ctx);
        tcg_gen_ld_i32(tcg_ctx, left, tcg_ctx->cpu_env, place);
        tcg_gen_sub_i32(tcg_ctx, left, left, insns);
        tcg_gen_st_i32(tcg_ctx, left, tcg_ctx->cpu_env, place);
        tcg_gen_or_i32(tcg_ctx, exit, exit, left);
        tcg_temp_free_i32(tcg_ctx, insns);
        tcg_temp_free_i32(tcg_ctx, left);
    }
    tcg_gen_brcondi_i32(tcg_ctx, TCG_COND_LT, exit, 0, tcg_ctx->exitreq_label);
    tcg_temp_free_i32(tcg_ctx, exit);
}

/* So many instructions of the block have begun. How many have not is known at
   the end of the block. Until then the operation has the number of those that
   have, and the operation of the same kind before it. */
static inline void gen_insns_unrun(TCGContext *tcg_ctx, TranslationBlock *tb,
                                   int begun)
{
    TCGv_i32 unrun;
    TCGOp *op;

    if (tb_cflags(tb) & CF_COUNT_EACH) {
        return;
    }
    unrun = tcg_const_i32(tcg_ctx, begun);
    op = tcg_last_op(tcg_ctx);
    op->args[2] = (TCGArg)tcg_ctx->insns_unrun_op;
    tcg_ctx->insns_unrun_op = op;
    tcg_gen_st_i32(tcg_ctx, unrun, tcg_ctx->cpu_env,
                   offsetof(ArchCPU, neg.insns_unrun) - offsetof(ArchCPU, env));
    tcg_temp_free_i32(tcg_ctx, unrun);
}

/* Nothing is to be given back, until an instruction says otherwise. */
static inline void gen_insns_all_run(TCGContext *tcg_ctx)
{
    TCGv_i32 none = tcg_const_i32(tcg_ctx, 0);

    tcg_gen_st_i32(tcg_ctx, none, tcg_ctx->cpu_env,
                   offsetof(ArchCPU, neg.insns_unrun) - offsetof(ArchCPU, env));
    tcg_temp_free_i32(tcg_ctx, none);
}

static inline void gen_tb_end(TCGContext *tcg_ctx, TranslationBlock *tb, int num_insns)
{
    TCGOp *op, *earlier;

    tb->counted = (tb_cflags(tb) & CF_COUNT_EACH) ? 0 : num_insns;
    if (tb->counted) {
        tcg_set_insn_param(tcg_ctx->icount_start_insn, 1, tb->counted);
    }
    for (op = tcg_ctx->insns_unrun_op; op; op = earlier) {
        earlier = (TCGOp *)op->args[2];
        op->args[1] = tb->counted - op->args[1];
    }
    gen_set_label(tcg_ctx, tcg_ctx->exitreq_label);
    tcg_gen_exit_tb(tcg_ctx, tb, TB_EXIT_REQUESTED);
}
#else
static inline void gen_tb_start(TCGContext *tcg_ctx, TranslationBlock *tb)
{
    TCGv_ptr puc = tcg_const_ptr(tcg_ctx, tcg_ctx->uc);
    TCGv_i32 tmp = tcg_const_i32(tcg_ctx, 0);
    // Unicorn:
    //    We CANT'T use brcondi_i32 here or we will fail liveness analysis
    //    because it marks the end of BB
    if (tcg_ctx->delay_slot_flag != NULL) {
        tcg_gen_mov_i32(tcg_ctx, tmp, tcg_ctx->delay_slot_flag);
    }
    gen_helper_check_exit_request(tcg_ctx, puc, tmp);
    tcg_temp_free_i32(tcg_ctx, tmp);
    tcg_temp_free_ptr(tcg_ctx, puc);
}

static inline void gen_tb_end(TCGContext *tcg_ctx, TranslationBlock *tb, int num_insns)
{
    if (tcg_ctx->delay_slot_flag != NULL){
        tcg_temp_free_i32(tcg_ctx, tcg_ctx->delay_slot_flag);
    }
    tcg_ctx->delay_slot_flag = NULL;
    if (tb_cflags(tb) & CF_USE_ICOUNT) {
        /* Update the num_insn immediate parameter now that we know
         * the actual insn count.  */
        tcg_set_insn_param(tcg_ctx->icount_start_insn, 1, num_insns);
    }

    tcg_gen_exit_tb(tcg_ctx, tb, TB_EXIT_REQUESTED);
}
#endif

#endif
