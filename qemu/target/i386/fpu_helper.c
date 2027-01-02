/*
 *  x86 FPU, MMX/3DNow!/SSE/SSE2/SSE3/SSSE3/SSE4/PNI helpers
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include <math.h>
#include "cpu.h"
#include "exec/helper-proto.h"
#include "qemu/host-utils.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "fpu/softfloat.h"
#include "x87_number.h"

/* Sogen: the bits MXCSR has; its masks are its exception bits this much
   higher. */
#define MXCSR_BITS          0xffffu
#define SSE_MASKS_SHIFT     7

/* Sogen: the softfloat routines collect the exceptions of SSE operations in
   sse_status. They were never moved into the register the guest reads, so MXCSR
   stayed clean whatever was computed, and an unmasked exception was never
   raised. They are moved when the guest looks: STMXCSR, FXSAVE, XSAVE and every
   SSE instruction while an exception is unmasked. The exception bits have the
   places of those in the status word of the x87 unit. A result that was flushed
   to zero is an underflow, and inexact. */
static uint32_t x86_exception_bits(int flags)
{
    return ((flags & float_flag_invalid) ? FPUS_IE : 0) |
           ((flags & float_flag_denormal_operand) ? FPUS_DE : 0) |
           ((flags & float_flag_divbyzero) ? FPUS_ZE : 0) |
           ((flags & float_flag_overflow) ? FPUS_OE : 0) |
           ((flags & float_flag_underflow) ? FPUS_UE : 0) |
           ((flags & float_flag_inexact) ? FPUS_PE : 0) |
           ((flags & float_flag_output_denormal) ? FPUS_UE | FPUS_PE : 0);
}

void x86_update_mxcsr(CPUX86State *env)
{
    const int flags = get_float_exception_flags(&env->sse_status);

    if (flags) {
        set_float_exception_flags(0, &env->sse_status);
        env->mxcsr |= x86_exception_bits(flags);
    }
}

void helper_update_mxcsr(CPUX86State *env)
{
    x86_update_mxcsr(env);
}

/* An SSE instruction has calculated, and its result is still to be stored: it
   is not when an exception is raised that is unmasked. Those of the operands
   are found before anything is calculated, so when one of them is raised none
   of the others is told. */
static void sse_raise_unmasked(CPUX86State *env, uint32_t unmasked,
                               uintptr_t retaddr)
{
    const uint32_t of_operands = FPUS_IE | FPUS_DE | FPUS_ZE;
    uint32_t raised;

    raised = x86_exception_bits(get_float_exception_flags(&env->sse_status));
    if (raised & unmasked & of_operands) {
        raised &= of_operands;
    }
    env->mxcsr |= raised;

    /* The host calculates only while this flag is set, which is as good as
       told already when it is in MXCSR and masked. */
    set_float_exception_flags((env->mxcsr & ~unmasked & FPUS_PE)
                                  ? float_flag_inexact : 0,
                              &env->sse_status);

    if (raised & unmasked) {
        raise_exception_ra(env, (env->cr[4] & CR4_OSXMMEXCPT_MASK)
                                    ? EXCP13_XM : EXCP06_ILLOP,
                           retaddr);
    }
}

static inline void sse_raise_exceptions(CPUX86State *env, uintptr_t retaddr)
{
    const uint32_t unmasked = ~(env->mxcsr >> SSE_MASKS_SHIFT) & 0x3f;

    if (unlikely(unmasked)) {
        sse_raise_unmasked(env, unmasked, retaddr);
    }
}

#define XO(X)  offsetof(X86XSaveArea, X)

/* The bit of XCOMP_BV that says that an area has the compacted format. */
#define XCOMP_BV_COMPACTED (1ULL << 63)

/* Sogen: one of the two pointers: all of it, or 32 bits of it and behind them
   its selector. */
static void save_pointer(CPUX86State *env, target_ulong ptr, uint64_t offset,
                         uint16_t selector, uint32_t wide, uintptr_t ra)
{
    const uint64_t narrow = (uint32_t)offset | (uint64_t)selector << 32;

    cpu_stq_data_ra(env, ptr, wide ? offset : narrow, ra);
}

static void do_xsave_fpu(CPUX86State *env, target_ulong ptr, uint32_t wide,
                         uintptr_t ra)
{
    const target_ulong registers = ptr + XO(legacy.fpregs);
    const uint16_t status = x87_status_word(env);
    uint16_t tags = 0;
    int i;

    for (i = 0; i < 8; i++) {
        tags |= !env->fptags[i] << i;
    }

    cpu_stw_data_ra(env, ptr + XO(legacy.fcw), env->fpuc, ra);
    cpu_stw_data_ra(env, ptr + XO(legacy.fsw), status, ra);
    cpu_stw_data_ra(env, ptr + XO(legacy.ftw), tags, ra);

    /* An AMD processor tells of the last instruction only while an exception
       waits. */
    if (IS_AMD_CPU(env) && !(status & FPUS_SE)) {
        cpu_stw_data_ra(env, ptr + XO(legacy.fpop), 0, ra);
        cpu_stq_data_ra(env, ptr + XO(legacy.fpip), 0, ra);
        cpu_stq_data_ra(env, ptr + XO(legacy.fpdp), 0, ra);
    } else {
        cpu_stw_data_ra(env, ptr + XO(legacy.fpop), env->fpop, ra);
        save_pointer(env, ptr + XO(legacy.fpip), env->fpip, env->fpcs, wide,
                     ra);
        save_pointer(env, ptr + XO(legacy.fpdp), env->fpdp, env->fpds, wide,
                     ra);
    }

    for (i = 0; i < 8; i++) {
        cpu_stq_data_ra(env, registers + i * 16, ST(i).low, ra);
        cpu_stq_data_ra(env, registers + i * 16 + 8, ST(i).high, ra);
    }
}

static void do_xsave_mxcsr(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    x86_update_mxcsr(env);
    cpu_stl_data_ra(env, ptr + XO(legacy.mxcsr), env->mxcsr, ra);
    cpu_stl_data_ra(env, ptr + XO(legacy.mxcsr_mask), MXCSR_BITS, ra);
}

static void do_xsave_sse(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    int i, nb_xmm_regs;
    target_ulong addr;

    if (env->hflags & HF_CS64_MASK) {
        nb_xmm_regs = 16;
    } else {
        nb_xmm_regs = 8;
    }

    addr = ptr + XO(legacy.xmm_regs);
    for (i = 0; i < nb_xmm_regs; i++) {
        cpu_stq_data_ra(env, addr, env->xmm_regs[i].ZMM_Q(0), ra);
        cpu_stq_data_ra(env, addr + 8, env->xmm_regs[i].ZMM_Q(1), ra);
        addr += 16;
    }
}

static void do_xsave_bndregs(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    target_ulong addr = ptr + offsetof(XSaveBNDREG, bnd_regs);
    int i;

    for (i = 0; i < 4; i++, addr += 16) {
        cpu_stq_data_ra(env, addr, env->bnd_regs[i].lb, ra);
        cpu_stq_data_ra(env, addr + 8, env->bnd_regs[i].ub, ra);
    }
}

static void do_xsave_bndcsr(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    cpu_stq_data_ra(env, ptr + offsetof(XSaveBNDCSR, bndcsr.cfgu),
                    env->bndcs_regs.cfgu, ra);
    cpu_stq_data_ra(env, ptr + offsetof(XSaveBNDCSR, bndcsr.sts),
                    env->bndcs_regs.sts, ra);
}

static void do_xsave_pkru(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    cpu_stq_data_ra(env, ptr, env->pkru, ra);
}

/* The operand must be 16 byte aligned. Sogen: where a program has alignment
   checked, one that is not even aligned to 4 is found by that. */
static void check_fxsave_operand(CPUX86State *env, target_ulong ptr,
                                 uintptr_t ra)
{
    x86_check_alignment(env, ptr, 4, ra);
    if (ptr & 0xf) {
        raise_exception_ra(env, EXCP0D_GPF, ra);
    }
}

void helper_fxsave(CPUX86State *env, target_ulong ptr, uint32_t wide)
{
    uintptr_t ra = GETPC();

    check_fxsave_operand(env, ptr, ra);
    x86_probe_store(env, ptr, sizeof(X86LegacyXSaveArea), ra);
    do_xsave_fpu(env, ptr, wide, ra);

    if (env->cr[4] & CR4_OSFXSR_MASK) {
        do_xsave_mxcsr(env, ptr, ra);
        /* Fast FXSAVE leaves out the XMM registers */
        if (!(env->efer & MSR_EFER_FFXSR)
            || (env->hflags & HF_CPL_MASK)
            || !(env->hflags & HF_LMA_MASK)) {
            do_xsave_sse(env, ptr, ra);
        }
    }
}

static uint64_t get_xinuse(CPUX86State *env)
{
    uint64_t inuse = -1;

    /* For the most part, we don't track XINUSE.  We could calculate it
       here for all components, but it's probably less work to simply
       indicate in use.  That said, the state of BNDREGS is important
       enough to track in HFLAGS, so we might as well use that here.  */
    if ((env->hflags & HF_MPX_IU_MASK) == 0) {
       inuse &= ~XSTATE_BNDREGS_MASK;
    }

    /* Sogen: BNDCFGU and BNDSTATUS are in their initial state while they are
       zero, which they stay unless a program turns MPX on. */
    if (env->bndcs_regs.cfgu == 0 && env->bndcs_regs.sts == 0) {
        inuse &= ~XSTATE_BNDCSR_MASK;
    }

    return inuse;
}

// Sogen: what every instruction of the family asks for first.
static void check_xsave_operand(CPUX86State *env, target_ulong ptr,
                                uintptr_t ra)
{
    /* The OS must have enabled XSAVE.  */
    if (!(env->cr[4] & CR4_OSXSAVE_MASK)) {
        raise_exception_ra(env, EXCP06_ILLOP, ra);
    }
    if (env->cr[0] & CR0_TS_MASK) {
        raise_exception_ra(env, EXCP07_PREX, ra);
    }

    /* The operand must be 64 byte aligned.  */
    if (ptr & 63) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, ra);
    }
}

// Sogen: where a component is in an area: at its own place, or, in the
// compacted format, behind those that are in the area before it. The layout is
// XCOMP_BV without the bit that says so, and has the x87 state always.
static target_ulong component_offset(uint64_t layout, int component,
                                     target_ulong standard)
{
    return layout ? x86_xsave_compacted_offset(layout, component) : standard;
}

/* Sogen: how far these components reach in the area. */
static size_t components_size(uint64_t layout, uint64_t components)
{
    const uint64_t all = components | XSTATE_FP_MASK;

    return layout ? x86_xsave_compacted_offset(layout, 64 - clz64(all))
                  : x86_xsave_area_size(all);
}

static void do_xsave_extended(CPUX86State *env, target_ulong ptr,
                              uint64_t components, uint64_t layout,
                              uintptr_t ra)
{
    if (components & XSTATE_BNDREGS_MASK) {
        do_xsave_bndregs(env, ptr + component_offset(layout, XSTATE_BNDREGS_BIT, XO(bndreg_state)), ra);
    }
    if (components & XSTATE_BNDCSR_MASK) {
        do_xsave_bndcsr(env, ptr + component_offset(layout, XSTATE_BNDCSR_BIT, XO(bndcsr_state)), ra);
    }
    if (components & XSTATE_PKRU_MASK) {
        do_xsave_pkru(env, ptr + component_offset(layout, XSTATE_PKRU_BIT, XO(pkru_state)), ra);
    }
}

static void do_xsave(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                     uint64_t inuse, uint64_t opt, uint32_t wide, uintptr_t ra)
{
    uint64_t old_bv, new_bv;

    check_xsave_operand(env, ptr, ra);

    /* Never save anything not enabled by XCR0.  */
    rfbm &= env->xcr0;
    opt &= rfbm;
    x86_probe_store(env, ptr, components_size(0, opt), ra);

    if (opt & XSTATE_FP_MASK) {
        do_xsave_fpu(env, ptr, wide, ra);
    }
    if (rfbm & XSTATE_SSE_MASK) {
        /* Note that saving MXCSR is not suppressed by XSAVEOPT.  */
        do_xsave_mxcsr(env, ptr, ra);
    }
    if (opt & XSTATE_SSE_MASK) {
        do_xsave_sse(env, ptr, ra);
    }
    do_xsave_extended(env, ptr, opt, 0, ra);

    /* Update the XSTATE_BV field.  */
    old_bv = x86_ldq_rmw(env, ptr + XO(header.xstate_bv), ra);
    new_bv = (old_bv & ~rfbm) | (inuse & rfbm);
    cpu_stq_data_ra(env, ptr + XO(header.xstate_bv), new_bv, ra);
}

void helper_xsave(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                  uint32_t wide)
{
    do_xsave(env, ptr, rfbm, get_xinuse(env), -1, wide, GETPC());
}

void helper_xsaveopt(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                     uint32_t wide)
{
    uint64_t inuse = get_xinuse(env);
    do_xsave(env, ptr, rfbm, inuse, inuse, wide, GETPC());
}

// Sogen: XSAVEC, and XSAVES, which can do more only where IA32_XSS has a bit.
static void do_xsave_compacted(CPUX86State *env, target_ulong ptr,
                               uint64_t rfbm, uint32_t wide, uintptr_t ra)
{
    uint64_t saved, layout;

    check_xsave_operand(env, ptr, ra);
    rfbm &= env->xcr0 | env->xss;
    saved = rfbm & get_xinuse(env);
    layout = rfbm | XSTATE_FP_MASK;
    x86_probe_store(env, ptr, components_size(layout, saved), ra);

    if (saved & XSTATE_FP_MASK) {
        do_xsave_fpu(env, ptr, wide, ra);
    }
    if (saved & XSTATE_SSE_MASK) {
        do_xsave_mxcsr(env, ptr, ra);
        do_xsave_sse(env, ptr, ra);
    }
    do_xsave_extended(env, ptr, saved, layout, ra);
    cpu_stq_data_ra(env, ptr + XO(header.xstate_bv), saved, ra);
    cpu_stq_data_ra(env, ptr + XO(header.xcomp_bv), rfbm | XCOMP_BV_COMPACTED, ra);
}

void helper_xsavec(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                   uint32_t wide)
{
    do_xsave_compacted(env, ptr, rfbm, wide, GETPC());
}

void helper_xsaves(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                   uint32_t wide)
{
    vmx_check_xsaves(env, GETPC());
    do_xsave_compacted(env, ptr, rfbm, wide, GETPC());
}

static void do_xrstor_fpu(CPUX86State *env, target_ulong ptr, uint32_t wide,
                          uintptr_t ra)
{
    const target_ulong registers = ptr + XO(legacy.fpregs);
    const uint8_t tags = cpu_ldub_data_ra(env, ptr + XO(legacy.ftw), ra);
    const uint16_t opcode = cpu_lduw_data_ra(env, ptr + XO(legacy.fpop), ra);
    const uint64_t instruction = cpu_ldq_data_ra(env, ptr + XO(legacy.fpip),
                                                 ra);
    const uint64_t data = cpu_ldq_data_ra(env, ptr + XO(legacy.fpdp), ra);
    int i;

    x87_set_control_word(env, cpu_lduw_data_ra(env, ptr + XO(legacy.fcw), ra));
    x87_set_status_word(env, cpu_lduw_data_ra(env, ptr + XO(legacy.fsw), ra));

    for (i = 0; i < 8; i++) {
        env->fptags[i] = !((tags >> i) & 1);
    }

    env->fpop = opcode & X87_OPCODE_MASK;
    env->fpip = wide ? instruction : (uint32_t)instruction;
    env->fpdp = wide ? data : (uint32_t)data;
    x87_set_pointer_selectors(env, wide ? 0 : instruction >> 32,
                              wide ? 0 : data >> 32);

    for (i = 0; i < 8; i++) {
        ST(i) = x87_load_extended(env, registers + i * 16, ra);
    }
}

/* Sogen: MXCSR does not take the bits it does not have. */
static uint32_t check_mxcsr(CPUX86State *env, uint32_t mxcsr, uintptr_t ra)
{
    if (mxcsr & ~MXCSR_BITS) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, ra);
    }
    return mxcsr;
}

static uint32_t saved_mxcsr(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    return check_mxcsr(env, cpu_ldl_data_ra(env, ptr + XO(legacy.mxcsr), ra), ra);
}

static void do_xrstor_sse(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    int i, nb_xmm_regs;
    target_ulong addr;

    if (env->hflags & HF_CS64_MASK) {
        nb_xmm_regs = 16;
    } else {
        nb_xmm_regs = 8;
    }

    addr = ptr + XO(legacy.xmm_regs);
    for (i = 0; i < nb_xmm_regs; i++) {
        env->xmm_regs[i].ZMM_Q(0) = cpu_ldq_data_ra(env, addr, ra);
        env->xmm_regs[i].ZMM_Q(1) = cpu_ldq_data_ra(env, addr + 8, ra);
        addr += 16;
    }
}

static void do_xrstor_bndregs(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    target_ulong addr = ptr + offsetof(XSaveBNDREG, bnd_regs);
    int i;

    for (i = 0; i < 4; i++, addr += 16) {
        env->bnd_regs[i].lb = cpu_ldq_data_ra(env, addr, ra);
        env->bnd_regs[i].ub = cpu_ldq_data_ra(env, addr + 8, ra);
    }
}

static void do_xrstor_bndcsr(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    /* FIXME: Extend highest implemented bit of linear address.  */
    env->bndcs_regs.cfgu
        = cpu_ldq_data_ra(env, ptr + offsetof(XSaveBNDCSR, bndcsr.cfgu), ra);
    env->bndcs_regs.sts
        = cpu_ldq_data_ra(env, ptr + offsetof(XSaveBNDCSR, bndcsr.sts), ra);
}

static void do_xrstor_pkru(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    env->pkru = cpu_ldq_data_ra(env, ptr, ra);
}

void helper_fxrstor(CPUX86State *env, target_ulong ptr, uint32_t wide)
{
    uintptr_t ra = GETPC();
    uint32_t mxcsr = env->mxcsr;

    check_fxsave_operand(env, ptr, ra);
    x86_probe_load(env, ptr, sizeof(X86LegacyXSaveArea), ra);
    if (env->cr[4] & CR4_OSFXSR_MASK) {
        mxcsr = saved_mxcsr(env, ptr, ra);
    }

    do_xrstor_fpu(env, ptr, wide, ra);

    if (env->cr[4] & CR4_OSFXSR_MASK) {
        cpu_set_mxcsr(env, mxcsr);
        /* Fast FXRSTOR leaves out the XMM registers */
        if (!(env->efer & MSR_EFER_FFXSR)
            || (env->hflags & HF_CPL_MASK)
            || !(env->hflags & HF_LMA_MASK)) {
            do_xrstor_sse(env, ptr, ra);
        }
    }
}

// Sogen: what the header of a compacted area has to be, and the components
// there is room for in the area (Intel SDM 1 13.8.2, 13.12).
static uint64_t compacted_layout(CPUX86State *env, target_ulong ptr,
                                 uint64_t xstate_bv, uint64_t xcomp_bv,
                                 uint64_t enabled, uintptr_t ra)
{
    uint64_t layout = xcomp_bv & ~XCOMP_BV_COMPACTED;
    bool fits = xcomp_bv != layout && (env->features[FEAT_XSAVE] & CPUID_XSAVE_XSAVEC) &&
                !(layout & ~enabled) && !(xstate_bv & ~layout);
    int i;

    for (i = 0; fits && i < 6; ++i) {
        fits = cpu_ldq_data_ra(env, ptr + XO(header.reserve0) + i * 8, ra) == 0;
    }
    if (!fits) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, ra);
    }
    return layout | XSTATE_FP_MASK;
}

static void do_xrstor(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                      bool supervisor, uint32_t wide, uintptr_t ra)
{
    uint64_t enabled = env->xcr0 | (supervisor ? env->xss : 0);
    uint64_t xstate_bv, xcomp_bv, layout = 0;
    uint32_t mxcsr = 0x1f80;

    check_xsave_operand(env, ptr, ra);
    rfbm &= enabled;
    x86_probe_load(env, ptr, components_size(0, 0), ra);

    xstate_bv = cpu_ldq_data_ra(env, ptr + XO(header.xstate_bv), ra);
    xcomp_bv = cpu_ldq_data_ra(env, ptr + XO(header.xcomp_bv), ra);
    if (supervisor || (xcomp_bv & XCOMP_BV_COMPACTED)) {
        layout = compacted_layout(env, ptr, xstate_bv, xcomp_bv, enabled, ra);
    } else if (xstate_bv & ~env->xcr0 || xcomp_bv ||
               cpu_ldq_data_ra(env, ptr + XO(header.reserve0), ra)) {
        /* The XSTATE_BV field must not set bits not present in XCR0.
           The XCOMP_BV field must be zero.  Note that, as of the April 2016
           revision, the description of the XSAVE Header (Vol 1, Sec 13.4.2)
           describes only XCOMP_BV, but the description of the standard form
           of XRSTOR (Vol 1, Sec 13.8.1) checks bytes 23:8 for zero, which
           includes the next 64-bit field.  */
        raise_exception_err_ra(env, EXCP0D_GPF, 0, ra);
    }

    /* Note that the standard form of XRSTOR loads MXCSR from memory
       whether or not the XSTATE_BV bit is set.  */
    if ((rfbm & XSTATE_SSE_MASK) &&
        (!layout || (xstate_bv & XSTATE_SSE_MASK))) {
        mxcsr = saved_mxcsr(env, ptr, ra);
    }

    if (rfbm & XSTATE_FP_MASK) {
        if (xstate_bv & XSTATE_FP_MASK) {
            do_xrstor_fpu(env, ptr, wide, ra);
        } else {
            x87_init(env);
            memset(env->fpregs, 0, sizeof(env->fpregs));
        }
    }
    if (rfbm & XSTATE_SSE_MASK) {
        cpu_set_mxcsr(env, mxcsr);
        if (xstate_bv & XSTATE_SSE_MASK) {
            do_xrstor_sse(env, ptr, ra);
        } else {
            /* ??? When AVX is implemented, we may have to be more
               selective in the clearing.  */
            memset(env->xmm_regs, 0, sizeof(env->xmm_regs));
        }
    }
    if (rfbm & XSTATE_BNDREGS_MASK) {
        if (xstate_bv & XSTATE_BNDREGS_MASK) {
            do_xrstor_bndregs(env, ptr + component_offset(layout, XSTATE_BNDREGS_BIT, XO(bndreg_state)), ra);
            env->hflags |= HF_MPX_IU_MASK;
        } else {
            memset(env->bnd_regs, 0, sizeof(env->bnd_regs));
            env->hflags &= ~HF_MPX_IU_MASK;
        }
    }
    if (rfbm & XSTATE_BNDCSR_MASK) {
        if (xstate_bv & XSTATE_BNDCSR_MASK) {
            do_xrstor_bndcsr(env, ptr + component_offset(layout, XSTATE_BNDCSR_BIT, XO(bndcsr_state)), ra);
        } else {
            memset(&env->bndcs_regs, 0, sizeof(env->bndcs_regs));
        }
        cpu_sync_bndcs_hflags(env);
    }
    if (rfbm & XSTATE_PKRU_MASK) {
        uint64_t old_pkru = env->pkru;
        if (xstate_bv & XSTATE_PKRU_MASK) {
            do_xrstor_pkru(env, ptr + component_offset(layout, XSTATE_PKRU_BIT, XO(pkru_state)), ra);
        } else {
            env->pkru = 0;
        }
        if (env->pkru != old_pkru) {
            CPUState *cs = env_cpu(env);
            tlb_flush(cs);
        }
    }
}

void helper_xrstor(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                   uint32_t wide)
{
    do_xrstor(env, ptr, rfbm, false, wide, GETPC());
}

void helper_xrstors(CPUX86State *env, target_ulong ptr, uint64_t rfbm,
                    uint32_t wide)
{
    vmx_check_xsaves(env, GETPC());
    do_xrstor(env, ptr, rfbm, true, wide, GETPC());
}

#undef XO

uint64_t helper_xgetbv(CPUX86State *env, uint32_t ecx)
{
    /* The OS must have enabled XSAVE.  */
    if (!(env->cr[4] & CR4_OSXSAVE_MASK)) {
        raise_exception_ra(env, EXCP06_ILLOP, GETPC());
    }

    switch (ecx) {
    case 0:
        return env->xcr0;
    case 1:
        if (env->features[FEAT_XSAVE] & CPUID_XSAVE_XGETBV1) {
            return env->xcr0 & get_xinuse(env);
        }
        break;
    }
    raise_exception_ra(env, EXCP0D_GPF, GETPC());
}

void helper_xsetbv(CPUX86State *env, uint32_t ecx, uint64_t mask)
{
    uint32_t dummy, ena_lo, ena_hi;
    uint64_t ena;

    /* The OS must have enabled XSAVE.  */
    if (!(env->cr[4] & CR4_OSXSAVE_MASK)) {
        raise_exception_ra(env, EXCP06_ILLOP, GETPC());
    }

    /* Only XCR0 is defined at present; the FPU may not be disabled.  */
    if (ecx != 0 || (mask & XSTATE_FP_MASK) == 0) {
        goto do_gpf;
    }

    /* Disallow enabling unimplemented features.  */
    cpu_x86_cpuid(env, 0x0d, 0, &ena_lo, &dummy, &dummy, &ena_hi);
    ena = ((uint64_t)ena_hi << 32) | ena_lo;
    if (mask & ~ena) {
        goto do_gpf;
    }

    /* Disallow enabling only half of MPX.  */
    if ((mask ^ (mask * (XSTATE_BNDCSR_MASK / XSTATE_BNDREGS_MASK)))
        & XSTATE_BNDCSR_MASK) {
        goto do_gpf;
    }

    env->xcr0 = mask;
    cpu_sync_bndcs_hflags(env);
    return;

 do_gpf:
    raise_exception_ra(env, EXCP0D_GPF, GETPC());
}

/* MMX/SSE */

#define SSE_DAZ             0x0040
#define SSE_RC_MASK         0x6000
#define SSE_RC_NEAR         0x0000
#define SSE_RC_DOWN         0x2000
#define SSE_RC_UP           0x4000
#define SSE_RC_CHOP         0x6000
#define SSE_FZ              0x8000

/* Sogen: how SSE calculates, which is what MXCSR says. */
void x86_apply_mxcsr(CPUX86State *env)
{
    uint32_t mxcsr = env->mxcsr;
    int rnd_type;

    set_float_traps(((mxcsr & (FPUS_OE << SSE_MASKS_SHIFT))
                         ? 0 : float_flag_overflow) |
                        ((mxcsr & (FPUS_UE << SSE_MASKS_SHIFT))
                             ? 0 : float_flag_underflow),
                    &env->sse_status);

    /* set rounding mode */
    switch (mxcsr & SSE_RC_MASK) {
    default:
    case SSE_RC_NEAR:
        rnd_type = float_round_nearest_even;
        break;
    case SSE_RC_DOWN:
        rnd_type = float_round_down;
        break;
    case SSE_RC_UP:
        rnd_type = float_round_up;
        break;
    case SSE_RC_CHOP:
        rnd_type = float_round_to_zero;
        break;
    }
    set_float_rounding_mode(rnd_type, &env->sse_status);

    /* set denormals are zero */
    set_flush_inputs_to_zero((mxcsr & SSE_DAZ) ? 1 : 0, &env->sse_status);

    /* set flush to zero. Sogen: for SSE, whose state this is; it was set
       for the x87. */
    set_flush_to_zero((mxcsr & SSE_FZ) ? 1 : 0, &env->sse_status);
}

/* Sogen: MXCSR was loaded, and its exception bits are the loaded ones. */
void update_mxcsr_status(CPUX86State *env)
{
    set_float_exception_flags(0, &env->sse_status);
    x86_apply_mxcsr(env);
}

void helper_ldmxcsr(CPUX86State *env, uint32_t val)
{
    cpu_set_mxcsr(env, check_mxcsr(env, val, GETPC()));
}

/* XXX: suppress */
void helper_movq(CPUX86State *env, void *d, void *s)
{
    *(uint64_t *)d = *(uint64_t *)s;
}

#define SHIFT 0
#include "ops_sse.h"

#define SHIFT 1
#include "ops_sse.h"
