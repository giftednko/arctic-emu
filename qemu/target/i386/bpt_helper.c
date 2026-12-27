/*
 *  i386 breakpoint helpers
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
#include "cpu.h"
#include "exec/exec-all.h"
#include "exec/helper-proto.h"


static inline bool hw_local_breakpoint_enabled(unsigned long dr7, int index)
{
    return (dr7 >> (index * 2)) & 1;
}

static inline bool hw_global_breakpoint_enabled(unsigned long dr7, int index)
{
    return (dr7 >> (index * 2)) & 2;

}
static inline bool hw_breakpoint_enabled(unsigned long dr7, int index)
{
    return hw_global_breakpoint_enabled(dr7, index) ||
           hw_local_breakpoint_enabled(dr7, index);
}

static inline int hw_breakpoint_type(unsigned long dr7, int index)
{
    return (dr7 >> (DR7_TYPE_SHIFT + (index * 4))) & 3;
}

static inline int hw_breakpoint_len(unsigned long dr7, int index)
{
    int len = ((dr7 >> (DR7_LEN_SHIFT + (index * 4))) & 3);
    return (len == 2) ? 8 : len + 1;
}

static int hw_breakpoint_insert(CPUX86State *env, int index)
{
    CPUState *cs = env_cpu(env);
    target_ulong dr7 = env->dr[7];
    target_ulong drN = env->dr[index];
    int err = 0;

    // Sogen: a breakpoint that is met while SVM's global interrupt flag is off
    // is no exception, and none later (AMD64 APM 2, table 15-10).
    if (!(env->hflags2 & HF2_GIF_MASK)) {
        return 0;
    }

    switch (hw_breakpoint_type(dr7, index)) {
    case DR7_TYPE_BP_INST:
        if (hw_breakpoint_enabled(dr7, index)) {
            err = cpu_breakpoint_insert(cs, drN, BP_CPU,
                                        &env->cpu_breakpoint[index]);
        }
        break;

    case DR7_TYPE_IO_RW:
        /* Notice when we should enable calls to bpt_io.  */
        return hw_breakpoint_enabled(env->dr[7], index)
               ? HF_IOBPT_MASK : 0;

    case DR7_TYPE_DATA_WR:
        if (hw_breakpoint_enabled(dr7, index)) {
            err = cpu_watchpoint_insert(cs, drN,
                                        hw_breakpoint_len(dr7, index),
                                        BP_CPU | BP_MEM_WRITE,
                                        &env->cpu_watchpoint[index]);
        }
        break;

    case DR7_TYPE_DATA_RW:
        if (hw_breakpoint_enabled(dr7, index)) {
            err = cpu_watchpoint_insert(cs, drN,
                                        hw_breakpoint_len(dr7, index),
                                        BP_CPU | BP_MEM_ACCESS,
                                        &env->cpu_watchpoint[index]);
        }
        break;
    }
    if (err) {
        env->cpu_breakpoint[index] = NULL;
    }
    return 0;
}

static void hw_breakpoint_remove(CPUX86State *env, int index)
{
    CPUState *cs = env_cpu(env);

    switch (hw_breakpoint_type(env->dr[7], index)) {
    case DR7_TYPE_BP_INST:
        if (env->cpu_breakpoint[index]) {
            cpu_breakpoint_remove_by_ref(cs, env->cpu_breakpoint[index]);
            env->cpu_breakpoint[index] = NULL;
        }
        break;

    case DR7_TYPE_DATA_WR:
    case DR7_TYPE_DATA_RW:
        if (env->cpu_breakpoint[index]) {
            cpu_watchpoint_remove_by_ref(cs, env->cpu_watchpoint[index]);
            env->cpu_breakpoint[index] = NULL;
        }
        break;

    case DR7_TYPE_IO_RW:
        /* HF_IOBPT_MASK cleared elsewhere.  */
        break;
    }
}

void cpu_x86_update_dr7(CPUX86State *env, uint32_t new_dr7)
{
    target_ulong old_dr7 = env->dr[7];
    int iobpt = 0;
    int i;

    new_dr7 |= DR7_FIXED_1;

    /* If nothing is changing except the global/local enable bits,
       then we can make the change more efficient.  */
    if (((old_dr7 ^ new_dr7) & ~0xff) == 0) {
        /* Fold the global and local enable bits together into the
           global fields, then xor to show which registers have
           changed collective enable state.  */
        int mod = ((old_dr7 | old_dr7 * 2) ^ (new_dr7 | new_dr7 * 2)) & 0xff;

        for (i = 0; i < DR7_MAX_BP; i++) {
            if ((mod & (2 << i * 2)) && !hw_breakpoint_enabled(new_dr7, i)) {
                hw_breakpoint_remove(env, i);
            }
        }
        env->dr[7] = new_dr7;
        for (i = 0; i < DR7_MAX_BP; i++) {
            if (mod & (2 << i * 2) && hw_breakpoint_enabled(new_dr7, i)) {
                iobpt |= hw_breakpoint_insert(env, i);
            } else if (hw_breakpoint_type(new_dr7, i) == DR7_TYPE_IO_RW
                       && hw_breakpoint_enabled(new_dr7, i)) {
                iobpt |= HF_IOBPT_MASK;
            }
        }
    } else {
        for (i = 0; i < DR7_MAX_BP; i++) {
            hw_breakpoint_remove(env, i);
        }
        env->dr[7] = new_dr7;
        for (i = 0; i < DR7_MAX_BP; i++) {
            iobpt |= hw_breakpoint_insert(env, i);
        }
    }

    if (!(env->hflags2 & HF2_GIF_MASK)) {
        iobpt = 0;
    }
    env->hflags = (env->hflags & ~HF_IOBPT_MASK) | iobpt;
}

/* Sogen: the breakpoints and watchpoints the debug registers have set are
   objects of the host. These say which there are, by register, and leave
   exactly the asked ones, made anew for what the registers have. */
uint8_t x86_breakpoints(const CPUX86State *env)
{
    uint8_t set = 0;
    int i;

    for (i = 0; i < DR7_MAX_BP; i++) {
        set |= (env->cpu_breakpoint[i] != NULL) << i;
    }
    return set;
}

void x86_set_breakpoints(CPUX86State *env, uint8_t wanted)
{
    int i;

    for (i = 0; i < DR7_MAX_BP; i++) {
        hw_breakpoint_remove(env, i);
        if (wanted & (1 << i)) {
            hw_breakpoint_insert(env, i);
        }
    }
}

// Sogen: the global interrupt flag has changed.
void x86_renew_breakpoints(CPUX86State *env)
{
    target_ulong dr7 = env->dr[7];

    if (dr7 & 0xff) {
        cpu_x86_update_dr7(env, (uint32_t)dr7 & ~0xffU);
        cpu_x86_update_dr7(env, (uint32_t)dr7);
    }
}

static bool check_hw_breakpoints(CPUX86State *env, bool force_dr6_update)
{
    target_ulong dr6;
    int reg;
    bool hit_enabled = false;

    dr6 = env->dr[6] & ~0xf;
    for (reg = 0; reg < DR7_MAX_BP; reg++) {
        bool bp_match = false;
        bool wp_match = false;

        switch (hw_breakpoint_type(env->dr[7], reg)) {
        case DR7_TYPE_BP_INST:
            if (env->dr[reg] == env->eip) {
                bp_match = true;
            }
            break;
        case DR7_TYPE_DATA_WR:
        case DR7_TYPE_DATA_RW:
            if (env->cpu_watchpoint[reg] &&
                env->cpu_watchpoint[reg]->flags & BP_WATCHPOINT_HIT) {
                wp_match = true;
            }
            break;
        case DR7_TYPE_IO_RW:
            break;
        }
        if (bp_match || wp_match) {
            dr6 |= 1ULL << reg;
            if (hw_breakpoint_enabled(env->dr[7], reg)) {
                hit_enabled = true;
            }
        }
    }

    if (hit_enabled || force_dr6_update) {
        env->dr[6] = dr6;
    }

    return hit_enabled;
}

// Sogen: a debug exception of a VMX guest may be its host's, or have to wait
// (vmx_debug_exception). DR6 has what it is already.
static void tell_vmx_host(CPUX86State *env, target_ulong old_dr6,
                          uint32_t cause, bool trap)
{
    uint32_t breakpoints = env->dr[6] & 0xf;

    if (env->vmx.guest) {
        vmx_debug_exception(env, old_dr6,
                            cause | breakpoints | (breakpoints ? 1U << 12 : 0),
                            trap);
    }
}

void breakpoint_handler(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    CPUBreakpoint *bp;

    target_ulong old_dr6 = env->dr[6];

    if (cs->watchpoint_hit) {
        if (cs->watchpoint_hit->flags & BP_CPU) {
            cs->watchpoint_hit = NULL;
            if (check_hw_breakpoints(env, false)) {
                tell_vmx_host(env, old_dr6, 0, true);
                raise_exception(env, EXCP01_DB);
            } else {
                cpu_loop_exit_noexc(cs);
            }
        }
    } else {
        QTAILQ_FOREACH(bp, &cs->breakpoints, entry) {
            if (bp->pc == env->eip) {
                if (bp->flags & BP_CPU) {
                    if (cpu_count_unfetched(cs)) {
                        cpu_loop_exit_noexc(cs);
                    }
                    check_hw_breakpoints(env, true);
                    tell_vmx_host(env, old_dr6, 0, false);
                    raise_exception(env, EXCP01_DB);
                }
                break;
            }
        }
    }
}

// Sogen: with DebugCtl.BTF the trap flag asks for a trap behind a branch that
// is taken, and behind no other instruction (AMD64 APM 2 13.1.6.2, Intel SDM
// 3B 17.4.3).
void helper_single_step(CPUX86State *env)
{
    target_ulong old_dr6 = env->dr[6];
    bool branched = env->branch_taken;

    env->branch_taken = false;
    if ((env->debugctl & DEBUGCTL_BTF) && !branched) {
        return;
    }
    check_hw_breakpoints(env, true);
    env->dr[6] |= DR6_BS;
    tell_vmx_host(env, old_dr6, DR6_BS, true);
    raise_exception(env, EXCP01_DB);
}

void helper_rechecking_single_step(CPUX86State *env)
{
    // Sogen: SYSCALL and SYSRET, whose trap this is, are branches. One that has
    // cleared the trap flag leaves nothing for a later trap.
    env->branch_taken = (env->eflags & TF_MASK) != 0;
    if (env->branch_taken) {
        helper_single_step(env);
    }
}

// Sogen: with DR7.GD set an access to a debug register is a debug exception in
// front of the instruction (Intel SDM 3B 17.2.4). The bit is cleared where the
// exception is delivered.
static void check_general_detect(CPUX86State *env, uintptr_t retaddr)
{
    target_ulong old_dr6 = env->dr[6];

    if (!(env->dr[7] & DR7_GD)) {
        return;
    }
    cpu_restore_state(env_cpu(env), retaddr, true);
    // This debug exception is a fault that no breakpoint has made, and is
    // pushed as other faults are (17.3.1.1).
    env->eflags |= RF_MASK;
    env->dr[6] = (old_dr6 & ~(target_ulong)0xf) | DR6_BD;
    tell_vmx_host(env, old_dr6, DR6_BD, false);
    raise_exception(env, EXCP01_DB);
}

void x86_set_dr(CPUX86State *env, int reg, target_ulong t0)
{
    switch (reg) {
    case 0: case 1: case 2: case 3:
        if (hw_breakpoint_enabled(env->dr[7], reg)
            && hw_breakpoint_type(env->dr[7], reg) != DR7_TYPE_IO_RW) {
            hw_breakpoint_remove(env, reg);
            env->dr[reg] = t0;
            hw_breakpoint_insert(env, reg);
        } else {
            env->dr[reg] = t0;
        }
        return;
    case 4:
    case 6:
        env->dr[6] = t0 | DR6_FIXED_1;
        return;
    case 5:
    case 7:
        cpu_x86_update_dr7(env, t0);
        return;
    }
}

/* Sogen: DR4 and DR5 are the other names of DR6 and DR7 until a system says
   otherwise. */
static void check_dr_access(CPUX86State *env, int reg, uintptr_t retaddr)
{
    if ((reg == 4 || reg == 5) && (env->cr[4] & CR4_DE_MASK)) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    check_general_detect(env, retaddr);
}

/* Sogen: the upper halves of DR6 and DR7 are to be zero (Intel SDM 2B, MOV to
   a debug register). */
void helper_set_dr(CPUX86State *env, int reg, target_ulong t0)
{
    check_dr_access(env, reg, GETPC());
    if (reg >= 4 && ((uint64_t)t0 >> 32)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }
    x86_set_dr(env, reg, t0);
}

target_ulong helper_get_dr(CPUX86State *env, int reg)
{
    check_dr_access(env, reg, GETPC());
    return env->dr[(reg == 4 || reg == 5) ? reg + 2 : reg];
}

/* Check if Port I/O is trapped by a breakpoint.  */
void helper_bpt_io(CPUX86State *env, uint32_t port,
                   uint32_t size, target_ulong next_eip)
{
    target_ulong dr7 = env->dr[7];
    int i, hit = 0;

    for (i = 0; i < DR7_MAX_BP; ++i) {
        if (hw_breakpoint_type(dr7, i) == DR7_TYPE_IO_RW
            && hw_breakpoint_enabled(dr7, i)) {
            int bpt_len = hw_breakpoint_len(dr7, i);
            if (port + size - 1 >= env->dr[i]
                && port <= env->dr[i] + bpt_len - 1) {
                hit |= 1 << i;
            }
        }
    }

    if (hit) {
        target_ulong old_dr6 = env->dr[6];

        env->dr[6] = (env->dr[6] & ~0xf) | hit;
        env->eip = next_eip;
        tell_vmx_host(env, old_dr6, 0, true);
        raise_exception(env, EXCP01_DB);
    }
}
