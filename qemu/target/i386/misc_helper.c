/*
 *  x86 misc helpers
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
#include "exec/helper-proto.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "exec/ioport.h"

#include "uc_priv.h"
#include "tcg/tcg-apple-jit.h"

void helper_outb(CPUX86State *env, uint32_t port, uint32_t data)
{
// #ifdef UNICORN_ARCH_POSTFIX
//     glue(address_space_stb, UNICORN_ARCH_POSTFIX)(env->uc, &env->uc->address_space_io, port, data & 0xff,
// #else
//     address_space_stb(env->uc, &env->uc->address_space_io, port, data & 0xff,
// #endif
//                       cpu_get_mem_attrs(env), NULL);
    return cpu_outb(env->uc, port, data, GETPC());
}

target_ulong helper_inb(CPUX86State *env, uint32_t port)
{
// #ifdef UNICORN_ARCH_POSTFIX
//     return glue(address_space_ldub, UNICORN_ARCH_POSTFIX)(env->uc, &env->uc->address_space_io, port,
// #else
//     return address_space_ldub(env->uc, &env->uc->address_space_io, port,
// #endif
//                               cpu_get_mem_attrs(env), NULL);
    return cpu_inb(env->uc, port, GETPC());
}

void helper_outw(CPUX86State *env, uint32_t port, uint32_t data)
{
// #ifdef UNICORN_ARCH_POSTFIX
//     glue(address_space_stw, UNICORN_ARCH_POSTFIX)(env->uc, &env->uc->address_space_io, port, data & 0xffff,
// #else
//     address_space_stw(env->uc, &env->uc->address_space_io, port, data & 0xffff,
// #endif
//                       cpu_get_mem_attrs(env), NULL);
    return cpu_outw(env->uc, port, data, GETPC());
}

target_ulong helper_inw(CPUX86State *env, uint32_t port)
{
// #ifdef UNICORN_ARCH_POSTFIX
//     return glue(address_space_lduw, UNICORN_ARCH_POSTFIX)(env->uc, &env->uc->address_space_io, port,
// #else
//     return address_space_lduw(env->uc, &env->uc->address_space_io, port,
// #endif
//                               cpu_get_mem_attrs(env), NULL);
    return cpu_inw(env->uc, port, GETPC());
}

void helper_outl(CPUX86State *env, uint32_t port, uint32_t data)
{
// #ifdef UNICORN_ARCH_POSTFIX
//     glue(address_space_stl, UNICORN_ARCH_POSTFIX)(env->uc, &env->uc->address_space_io, port, data,
// #else
//     address_space_stl(env->uc, &env->uc->address_space_io, port, data,
// #endif
//                       cpu_get_mem_attrs(env), NULL);
    return cpu_outl(env->uc, port, data, GETPC());
}

target_ulong helper_inl(CPUX86State *env, uint32_t port)
{
// #ifdef UNICORN_ARCH_POSTFIX
//     return glue(address_space_ldl, UNICORN_ARCH_POSTFIX)(env->uc, &env->uc->address_space_io, port,
// #else
//     return address_space_ldl(env->uc, &env->uc->address_space_io, port,
// #endif
//                              cpu_get_mem_attrs(env), NULL);
    return cpu_inl(env->uc, port, GETPC());
}

void helper_into(CPUX86State *env, int next_eip_addend)
{
    int eflags;

    eflags = cpu_cc_compute_all(env, CC_OP);
    if (eflags & CC_O) {
        helper_svm_software_event(env, EXCP04_INTO, 0xce);
        raise_interrupt(env, EXCP04_INTO, X86_SOFTWARE_EXCEPTION, 0,
                        next_eip_addend);
    }
}

void helper_cpuid(CPUX86State *env)
{
    uint32_t eax, ebx, ecx, edx;
    uc_engine *uc = env->uc;
    struct hook *hook;
    int skip_cpuid = 0;
    bool synced = false;
    cpu_svm_check_intercept_param(env, SVM_EXIT_CPUID, 0, GETPC());

    // Unicorn: call registered CPUID hooks
    HOOK_FOREACH_VAR_DECLARE;
    HOOK_FOREACH(env->uc, hook, UC_HOOK_INSN) {
        if (hook->to_delete)
            continue;
        if (!HOOK_BOUND_CHECK(hook, env->eip))
            continue;
        
        // Multiple cpuid callbacks returning different values is undefined.
        // true -> skip the cpuid instruction
        if (hook->insn == UC_X86_INS_CPUID) {
            uintptr_t pc = GETPC();
            if (!synced && !uc->skip_sync_pc_on_exit && pc) {
                cpu_restore_state(uc->cpu, pc, false);
                synced = true;
            }
            JIT_CALLBACK_GUARD_VAR(skip_cpuid, ((uc_cb_insn_cpuid_t)hook->callback)(env->uc, hook->user_data));
        }

        // the last callback may already asked to stop emulation
        if (env->uc->stop_request)
            break;
    }

    if (!skip_cpuid) {
        cpu_x86_cpuid(env, (uint32_t)env->regs[R_EAX], (uint32_t)env->regs[R_ECX],
                    &eax, &ebx, &ecx, &edx);
        env->regs[R_EAX] = eax;
        env->regs[R_EBX] = ebx;
        env->regs[R_ECX] = ecx;
        env->regs[R_EDX] = edx;
    }
    
}

// Sogen: the embedder runs long mode without paging, which no processor can
// be in. What the guest reads is long mode as it exists: with paging on.
static target_ulong shown_cr0(CPUX86State *env)
{
    return env->cr[0] | ((env->hflags & HF_LMA_MASK) ? CR0_PG_MASK : 0);
}

target_ulong helper_read_crN(CPUX86State *env, int reg)
{
    target_ulong val;

    cpu_svm_check_intercept_param(env, SVM_EXIT_READ_CR0 + reg,
                                  env->svm.operand, GETPC());
    switch (reg) {
    default:
        val = env->cr[reg];
        break;
    case 0:
        val = shown_cr0(env);
        break;
    case 8:
        // Sogen: there is no APIC, so the task priority is the value the
        // guest and the host read and write as CR8. The guest of a
        // hypervisor that masks its interrupts virtually has a task priority
        // of its own, and the processor's stays the host's.
        val = svm_read_tpr(env);
        break;
    }
    if (env->vmx.guest) {
        val = vmx_read_cr(env, reg, val, GETPC());
    }
    return val;
}

// Sogen: the entries of the uppermost table of PAE paging are read again when
// CR3 is loaded, and when one of the bits changes that say how the guest pages
// (Intel SDM 3A 4.4.1).
static void load_pdptes_of_guest(CPUX86State *env, int reg, target_ulong t0,
                                 uintptr_t retaddr)
{
    const target_ulong of_cr0 = CR0_PG_MASK | CR0_CD_MASK | CR0_NW_MASK;
    const target_ulong of_cr4 = CR4_PAE_MASK | CR4_PGE_MASK | CR4_PSE_MASK | CR4_SMEP_MASK;

    if (reg == 3 || (reg == 0 && ((t0 ^ env->cr[0]) & of_cr0)) || (reg == 4 && ((t0 ^ env->cr[4]) & of_cr4))) {
        vmx_load_pdptes(env, reg == 0 ? t0 : env->cr[0], reg == 3 ? t0 : env->cr[3],
                        reg == 4 ? t0 : env->cr[4], retaddr);
    }
}

// Sogen: a bit of CR4 can be set on a processor that has what it is for.
uint64_t x86_possible_cr4(CPUX86State *env)
{
    static const struct {
        FeatureWord word;
        uint32_t feature;
        uint32_t bits;
    } features[] = {
        {FEAT_1_EDX, CPUID_VME, CR4_VME_MASK | CR4_PVI_MASK},
        {FEAT_1_EDX, CPUID_TSC, CR4_TSD_MASK},
        {FEAT_1_EDX, CPUID_DE, CR4_DE_MASK},
        {FEAT_1_EDX, CPUID_PSE, CR4_PSE_MASK},
        {FEAT_1_EDX, CPUID_PAE, CR4_PAE_MASK},
        {FEAT_1_EDX, CPUID_MCE, CR4_MCE_MASK},
        {FEAT_1_EDX, CPUID_PGE, CR4_PGE_MASK},
        {FEAT_1_EDX, CPUID_FXSR, CR4_OSFXSR_MASK},
        {FEAT_1_EDX, CPUID_SSE, CR4_OSXMMEXCPT_MASK},
        {FEAT_7_0_ECX, CPUID_7_0_ECX_LA57, CR4_LA57_MASK},
        {FEAT_1_ECX, CPUID_EXT_VMX, CR4_VMXE_MASK},
        {FEAT_7_0_EBX, CPUID_7_0_EBX_FSGSBASE, CR4_FSGSBASE_MASK},
        {FEAT_1_ECX, CPUID_EXT_PCID, CR4_PCIDE_MASK},
        {FEAT_1_ECX, CPUID_EXT_XSAVE, CR4_OSXSAVE_MASK},
        {FEAT_7_0_EBX, CPUID_7_0_EBX_SMEP, CR4_SMEP_MASK},
        {FEAT_7_0_EBX, CPUID_7_0_EBX_SMAP, CR4_SMAP_MASK},
        {FEAT_7_0_ECX, CPUID_7_0_ECX_PKU, CR4_PKE_MASK},
    };
    uint64_t possible = CR4_PCE_MASK;
    unsigned i;

    for (i = 0; i < ARRAY_SIZE(features); ++i) {
        if (env->features[features[i].word] & features[i].feature) {
            possible |= features[i].bits;
        }
    }
    return possible;
}

// Sogen: the values a control register does not take (Intel SDM 2B, MOV to a
// control register, 3A 2.5, 4.10.1 and 10.8.5; AMD64 APM 2 3.1 and 14.6.1).
// CR0 has paging with protection only, and does not write through with the
// caches on. Long mode begins with PAE and outside of 64-bit code, does not
// end in it, and keeps how its tables are made. Process context identifiers
// are for long mode, begin with the identifier 0, and keep paging on. A bit of
// CR4 that the embedder has set can stay, whatever the processor is for.
bool x86_cr_write_faults(CPUX86State *env, int reg, uint64_t value)
{
    const bool long_mode = env->hflags & HF_LMA_MASK;
    const bool has_pcid = env->cr[4] & CR4_PCIDE_MASK;
    const bool pages = shown_cr0(env) & CR0_PG_MASK;

    switch (reg) {
    case 0:
        if ((value >> 32) || ((value & CR0_PG_MASK) && !(value & CR0_PE_MASK)) ||
            ((value & CR0_NW_MASK) && !(value & CR0_CD_MASK))) {
            return true;
        }
        if (!(value & CR0_PG_MASK)) {
            return pages && (has_pcid || (env->hflags & HF_CS64_MASK));
        }
        return !pages && (env->efer & MSR_EFER_LME) &&
               (!(env->cr[4] & CR4_PAE_MASK) || (env->segs[R_CS].flags & DESC_L_MASK));
    case 3:
        value &= has_pcid ? ~CR3_KEEP_TRANSLATIONS : ~0ULL;
        return long_mode && (value >> env_archcpu(env)->phys_bits);
    case 4:
        if (value & ~(x86_possible_cr4(env) | env->cr[4])) {
            return true;
        }
        if ((value & CR4_PCIDE_MASK) && !has_pcid && (!long_mode || (env->cr[3] & CR3_PCID_MASK))) {
            return true;
        }
        return long_mode && ((env->cr[4] & ~value & CR4_PAE_MASK) || ((env->cr[4] ^ value) & CR4_LA57_MASK));
    case 8:
        return value & ~0xfULL;
    default:
        return false;
    }
}

void helper_write_crN(CPUX86State *env, int reg, target_ulong t0)
{
    svm_check_cr_write(env, reg, t0, GETPC());
    if (env->vmx.guest) {
        t0 = vmx_write_cr(env, reg, t0, GETPC());
        if (reg == 8 && !(t0 & ~(target_ulong)0xf) && vmx_write_tpr(env, t0)) {
            return;
        }
    }
    // Sogen: a processor in VMX operation cannot have every CR0 and CR4.
    vmx_check_fixed_bits(env, reg, t0, GETPC());
    if (x86_cr_write_faults(env, reg, t0)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }
    if (env->vmx.guest) {
        load_pdptes_of_guest(env, reg, t0, GETPC());
    }
    switch (reg) {
    case 0:
        // Sogen: long mode without paging stays without it. The bit is shown
        // to the guest (helper_read_crN) and not kept: written back as it was
        // read, it would have turned on a paging there are no tables for.
        if ((env->hflags & HF_LMA_MASK) && !(env->cr[0] & CR0_PG_MASK)) {
            t0 &= ~(target_ulong)CR0_PG_MASK;
        }
        // The bits that CR0 does not have stay clear, whatever is written.
        cpu_x86_update_cr0(env, (uint32_t)t0 & CR0_BITS);
        break;
    case 3:
        // Sogen: a write may ask for translations to stay. Here they never do.
        if (env->cr[4] & CR4_PCIDE_MASK) {
            t0 &= ~(target_ulong)CR3_KEEP_TRANSLATIONS;
        }
        cpu_x86_update_cr3(env, t0);
        break;
    case 4:
        cpu_x86_update_cr4(env, (uint32_t)t0);
        break;
    case 8:
#if 0
        if (!(env->hflags2 & HF2_VINTR_MASK)) {
            cpu_set_apic_tpr(env_archcpu(env)->apic_state, t0);
        }
#endif
        // Sogen: see helper_read_crN.
        svm_write_tpr(env, t0);
        break;
    default:
        env->cr[reg] = t0;
        break;
    }
}

void helper_lmsw(CPUX86State *env, target_ulong t0)
{
    /* only 4 lower bits of CR0 are modified. PE cannot be set to zero
       if already set to one. */
    // Sogen: in a VMX guest the four bits are checked against what its host
    // owns of them, and not as a write of the whole register would be.
    if (env->vmx.guest) {
        t0 = vmx_lmsw(env, t0, GETPC());
        cpu_x86_update_cr0(env, (uint32_t)((env->cr[0] & ~0xe) | (t0 & 0xf)));
        return;
    }
    t0 = (shown_cr0(env) & ~0xe) | (t0 & 0xf);
    helper_write_crN(env, 0, t0);
}

void helper_invlpg(CPUX86State *env, target_ulong addr)
{
    X86CPU *cpu = env_archcpu(env);

    // Sogen: the host is told the address.
    cpu_svm_check_intercept_param(env, SVM_EXIT_INVLPG, addr, GETPC());
    tlb_flush_page(CPU(cpu), addr);
}

// Sogen: INVPCID throws away every translation, which is more than any of its
// types asks for. The descriptor is the identifier, reserved bits and a linear
// address.
void helper_invpcid(CPUX86State *env, target_ulong type, target_ulong address)
{
    enum { ONE_ADDRESS, ONE_IDENTIFIER, TYPES = 4 };
    uintptr_t retaddr = GETPC();
    uint64_t identifier, linear;

    vmx_check_invpcid(env, retaddr);
    identifier = cpu_ldq_data_ra(env, address, retaddr);
    linear = cpu_ldq_data_ra(env, address + 8, retaddr);
    if (type >= TYPES || (identifier & ~CR3_PCID_MASK) ||
        (type <= ONE_IDENTIFIER && identifier && !(env->cr[4] & CR4_PCIDE_MASK)) ||
        (type == ONE_ADDRESS && !x86_canonical(linear))) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    tlb_flush(env_cpu(env));
}

// Sogen: CLFLUSH and its like have nothing to do here, and fault as a read of
// the byte they name.
void helper_probe_line(CPUX86State *env, target_ulong address)
{
    x86_probe_load(env, address, 1, GETPC());
}

// Sogen: the time stamp counter as a guest reads it: at the rate its host has
// given it, and from the host's offset on.
static uint64_t guest_time_stamp(CPUX86State *env, uint64_t tsc)
{
    if (!env->vmx.guest) {
        return svm_time_stamp(env, tsc);
    }
    if (env->vmx.tsc_scaled) {
        uint64_t low, high;

        mulu64(&low, &high, tsc, env->vmx.tsc_multiplier);
        tsc = (low >> 48) | (high << 16);
    }
    return tsc + env->tsc_offset;
}

// Sogen: a hook gave the machine's counter in the registers.
static void show_guest_time_stamp(CPUX86State *env)
{
    uint64_t tsc = ((uint64_t)(uint32_t)env->regs[R_EDX] << 32) |
                   (uint32_t)env->regs[R_EAX];

    if (env->hflags & HF_GUEST_MASK) {
        tsc = guest_time_stamp(env, tsc);
        env->regs[R_EAX] = (uint32_t)tsc;
        env->regs[R_EDX] = (uint32_t)(tsc >> 32);
    }
}

void helper_rdtsc(CPUX86State *env)
{
    uint64_t val;
    uc_engine *uc = env->uc;
    struct hook *hook;
    int skip_rdtsc = 0;
    bool synced = false;

    if ((env->cr[4] & CR4_TSD_MASK) && ((env->hflags & HF_CPL_MASK) != 0)) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    cpu_svm_check_intercept_param(env, SVM_EXIT_RDTSC, 0, GETPC());

    // Unicorn: call registered RDTSC hooks
    HOOK_FOREACH_VAR_DECLARE;
    HOOK_FOREACH(env->uc, hook, UC_HOOK_INSN) {
        if (hook->to_delete)
            continue;
        if (!HOOK_BOUND_CHECK(hook, env->eip))
            continue;
        
        // Multiple rdtsc callbacks returning different values is undefined.
        // true -> skip the rdtsc instruction
        if (hook->insn == UC_X86_INS_RDTSC) {
            uintptr_t pc = GETPC();
            if (!synced && !uc->skip_sync_pc_on_exit && pc) {
                cpu_restore_state(uc->cpu, pc, false);
                synced = true;
            }
            JIT_CALLBACK_GUARD_VAR(skip_rdtsc, ((uc_cb_insn_cpuid_t)hook->callback)(env->uc, hook->user_data));
        }

        // the last callback may already asked to stop emulation
        if (env->uc->stop_request)
            break;
    }

    if (!skip_rdtsc) {
        val = guest_time_stamp(env, cpu_get_tsc(env));
        env->regs[R_EAX] = (uint32_t)(val);
        env->regs[R_EDX] = (uint32_t)(val >> 32);
    } else {
        show_guest_time_stamp(env);
    }
}

void helper_rdtscp(CPUX86State *env)
{
    uint64_t val;
    uc_engine *uc = env->uc;
    struct hook *hook;
    int skip_rdtscp = 0;
    bool synced = false;

    if ((env->cr[4] & CR4_TSD_MASK) && ((env->hflags & HF_CPL_MASK) != 0)) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    // Sogen: RDTSCP has an intercept of its own. It was taken for RDTSC.
    cpu_svm_check_intercept_param(env, SVM_EXIT_RDTSCP, 0, GETPC());
    // Sogen: a hook that has only the counter to give finds the rest done.
    env->regs[R_ECX] = (uint32_t)(env->tsc_aux);

    // Unicorn: call registered RDTSCP hooks
    HOOK_FOREACH_VAR_DECLARE;
    HOOK_FOREACH(env->uc, hook, UC_HOOK_INSN) {
        if (hook->to_delete)
            continue;
        if (!HOOK_BOUND_CHECK(hook, env->eip))
            continue;
        
        // Multiple rdtscp callbacks returning different values is undefined.
        // true -> skip the rdtscp instruction
        if (hook->insn == UC_X86_INS_RDTSCP) {
            uintptr_t pc = GETPC();
            if (!synced && !uc->skip_sync_pc_on_exit && pc) {
                cpu_restore_state(uc->cpu, pc, false);
                synced = true;
            }
            JIT_CALLBACK_GUARD_VAR(skip_rdtscp, ((uc_cb_insn_cpuid_t)hook->callback)(env->uc, hook->user_data));
        }

        // the last callback may already asked to stop emulation
        if (env->uc->stop_request)
            break;
    }

    if (!skip_rdtscp) {
        val = guest_time_stamp(env, cpu_get_tsc(env));
        env->regs[R_EAX] = (uint32_t)(val);
        env->regs[R_EDX] = (uint32_t)(val >> 32);
    } else {
        show_guest_time_stamp(env);
    }
}

void helper_rdpmc(CPUX86State *env)
{
    // Sogen: outside ring 0 the instruction needs CR4.PCE. The test was the
    // other way round, and ring 3 got an undefined opcode instead.
    if (!(env->cr[4] & CR4_PCE_MASK) && ((env->hflags & HF_CPL_MASK) != 0)) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    cpu_svm_check_intercept_param(env, SVM_EXIT_RDPMC, 0, GETPC());

    // Sogen: a processor whose CPUID names no performance counters has none
    // the instruction could read.
    raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
}

// Sogen: what the RDMSR or WRMSR hooks make of the register ECX names. The
// accesses of uc_reg_read and uc_reg_write are not instructions and go to the
// processor model.
static int msr_access_hooks(CPUX86State *env, int instruction, uintptr_t retaddr)
{
    uc_engine *uc = env->uc;
    struct hook *hook;
    int access = UC_X86_MSR_ACCESS_PROCESSOR;
    bool synced = false;

    if (uc->msr_access_from_host) {
        return UC_X86_MSR_ACCESS_PROCESSOR;
    }

    HOOK_FOREACH_VAR_DECLARE;
    HOOK_FOREACH(uc, hook, UC_HOOK_INSN) {
        if (hook->to_delete)
            continue;
        if (!HOOK_BOUND_CHECK(hook, env->eip))
            continue;
        if (hook->insn == instruction) {
            if (!synced && !uc->skip_sync_pc_on_exit && retaddr) {
                cpu_restore_state(uc->cpu, retaddr, false);
                synced = true;
            }
            JIT_CALLBACK_GUARD_VAR(access, ((uc_cb_insn_msr_t)hook->callback)(uc, hook->user_data));
        }
        if (uc->stop_request || access != UC_X86_MSR_ACCESS_PROCESSOR)
            break;
    }

    return access;
}

// Sogen: what registers of the processor can hold. WRMSR of anything else is a
// general protection fault.

uint64_t cpu_x86_efer_bits(CPUX86State *env)
{
    uint64_t bits = 0;

    if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_SYSCALL) {
        bits |= MSR_EFER_SCE;
    }
    if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_LM) {
        bits |= MSR_EFER_LME | MSR_EFER_LMA;
    }
    if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_NX) {
        bits |= MSR_EFER_NXE;
    }
    return bits;
}

// Bits 0 and 1, and 6 to 14: branch records and traces, their freezing, and
// single steps from branch to branch. The processor keeps them, and has the
// steps alone of what they turn on.
uint64_t cpu_x86_debugctl_bits(CPUX86State *env)
{
    return 0x7fc3;
}

bool cpu_x86_pat_valid(uint64_t value)
{
    int i;

    for (i = 0; i < 8; ++i, value >>= 8) {
        uint8_t type = (uint8_t)value;

        if (type > 7 || type == 2 || type == 3) {
            return false;
        }
    }
    return true;
}

bool cpu_x86_bndcfgs_valid(uint64_t value)
{
    return !(value & 0xffc) && x86_canonical(value & ~(uint64_t)0xfff);
}

static bool rdmsr_faults(CPUX86State *env, uint32_t index);

static bool wrmsr_faults(CPUX86State *env, uint32_t index, uint64_t value)
{
    uint64_t ignored;

    switch (index) {
    case MSR_IA32_SYSENTER_ESP:
    case MSR_IA32_SYSENTER_EIP:
#ifdef TARGET_X86_64
    case MSR_LSTAR:
    case MSR_CSTAR:
    case MSR_FSBASE:
    case MSR_GSBASE:
    case MSR_KERNELGSBASE:
#endif
        return !x86_canonical(value);
    case MSR_PAT:
        return !cpu_x86_pat_valid(value);
    case MSR_EFER:
        // Long mode is chosen while there is no paging. An AMD processor has
        // bits of its own in it.
        if ((shown_cr0(env) & CR0_PG_MASK) && ((value ^ env->efer) & MSR_EFER_LME)) {
            return true;
        }
        return IS_INTEL_CPU(env) && (value & ~cpu_x86_efer_bits(env));
    case MSR_IA32_FEATURE_CONTROL:
        return (env->features[FEAT_1_ECX] & CPUID_EXT_VMX) &&
               (env->msr_ia32_feature_control & FEATURE_CONTROL_LOCKED);
    case MSR_DEBUGCTL:
        return IS_INTEL_CPU(env) && (value & ~cpu_x86_debugctl_bits(env));
    case MSR_IA32_BNDCFGS:
        return !cpu_x86_bndcfgs_valid(value);
    case MSR_IA32_XSS:
        // CPUID names no component a system could ask for with it.
        return value != 0 || rdmsr_faults(env, index);
    default:
        return vmx_read_capability(env, index, &ignored);
    }
}

static bool rdmsr_faults(CPUX86State *env, uint32_t index)
{
    uint64_t ignored;

    if (index == MSR_IA32_XSS) {
        return !(env->features[FEAT_XSAVE] & CPUID_XSAVE_XSAVES);
    }
    return index >= 0x480 && index <= 0x493 && !vmx_read_capability(env, index, &ignored);
}

// The registers a hypervisor has listed for its guest or for itself: the
// processor does with each what the instruction does in ring 0, and asks the
// embedder about it, but for one that runs the processor without paging, for
// whom the instruction is a program's.
bool cpu_x86_read_msr(CPUX86State *env, uint32_t index, uint64_t *value)
{
    target_ulong ecx = env->regs[R_ECX];
    target_ulong eax = env->regs[R_EAX];
    target_ulong edx = env->regs[R_EDX];
    bool from_host = env->uc->msr_access_from_host;
    int access;

    env->regs[R_ECX] = index;
    env->uc->msr_access_from_host = env->uc->x86_translate != NULL;
    access = msr_access_hooks(env, UC_X86_INS_RDMSR, 0);
    env->uc->msr_access_from_host = true;
    if (access == UC_X86_MSR_ACCESS_PROCESSOR) {
        helper_rdmsr(env);
    }
    env->uc->msr_access_from_host = from_host;
    *value = (uint32_t)env->regs[R_EAX] | ((uint64_t)(uint32_t)env->regs[R_EDX] << 32);
    env->regs[R_ECX] = ecx;
    env->regs[R_EAX] = eax;
    env->regs[R_EDX] = edx;
    return access != UC_X86_MSR_ACCESS_FAULT && !rdmsr_faults(env, index);
}

bool cpu_x86_write_msr(CPUX86State *env, uint32_t index, uint64_t value)
{
    target_ulong ecx = env->regs[R_ECX];
    target_ulong eax = env->regs[R_EAX];
    target_ulong edx = env->regs[R_EDX];
    bool from_host = env->uc->msr_access_from_host;
    int access;

    if (wrmsr_faults(env, index, value)) {
        return false;
    }
    env->regs[R_ECX] = index;
    env->regs[R_EAX] = (uint32_t)value;
    env->regs[R_EDX] = (uint32_t)(value >> 32);
    env->uc->msr_access_from_host = env->uc->x86_translate != NULL;
    access = msr_access_hooks(env, UC_X86_INS_WRMSR, 0);
    env->uc->msr_access_from_host = true;
    if (access == UC_X86_MSR_ACCESS_PROCESSOR) {
        helper_wrmsr(env);
    }
    env->uc->msr_access_from_host = from_host;
    env->regs[R_ECX] = ecx;
    env->regs[R_EAX] = eax;
    env->regs[R_EDX] = edx;
    return access != UC_X86_MSR_ACCESS_FAULT;
}

void helper_wrmsr(CPUX86State *env)
{
    uint64_t val;

    cpu_svm_check_intercept_param(env, SVM_EXIT_MSR, 1, GETPC());
    // Sogen: a register of the x2APIC that a VMX host virtualizes.
    if (vmx_x2apic_msr(env, true, GETPC())) {
        return;
    }

    switch (msr_access_hooks(env, UC_X86_INS_WRMSR, GETPC())) {
    case UC_X86_MSR_ACCESS_DONE:
        return;
    case UC_X86_MSR_ACCESS_FAULT:
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    default:
        break;
    }

    val = ((uint32_t)env->regs[R_EAX]) |
        ((uint64_t)((uint32_t)env->regs[R_EDX]) << 32);

    // Sogen: the registers of SVM, with their checks.
    if (svm_write_msr(env, (uint32_t)env->regs[R_ECX], val, GETPC())) {
        return;
    }
    if (!env->uc->msr_access_from_host &&
        wrmsr_faults(env, (uint32_t)env->regs[R_ECX], val)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }

    switch ((uint32_t)env->regs[R_ECX]) {
    case MSR_IA32_SYSENTER_CS:
        env->sysenter_cs = val & 0xffff;
        break;
    case MSR_IA32_SYSENTER_ESP:
        env->sysenter_esp = val;
        break;
    case MSR_IA32_SYSENTER_EIP:
        env->sysenter_eip = val;
        break;
    case MSR_IA32_APICBASE:
        // cpu_set_apic_base(env_archcpu(env)->apic_state, val);
        break;
    case MSR_EFER:
        {
            uint64_t update_mask;

            // Sogen: a processor with SVM refuses what must be zero, and SVM
            // where it is disabled.
            if (cpu_has_svm(env) && !env->uc->msr_access_from_host) {
                svm_check_efer_write(env, val, GETPC());
            }
            update_mask = 0;
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_SYSCALL) {
                update_mask |= MSR_EFER_SCE;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_LM) {
                update_mask |= MSR_EFER_LME;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_FFXSR) {
                update_mask |= MSR_EFER_FFXSR;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_NX) {
                update_mask |= MSR_EFER_NXE;
            }
            if (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_SVM) {
                update_mask |= MSR_EFER_SVME;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_FFXSR) {
                update_mask |= MSR_EFER_FFXSR;
            }
            cpu_load_efer(env, (env->efer & ~update_mask) |
                          (val & update_mask));
        }
        break;
    case MSR_STAR:
        env->star = val;
        break;
    case MSR_PAT:
        env->pat = val;
        break;
    case MSR_VM_HSAVE_PA:
        env->vm_hsave = val;
        break;
    case MSR_IA32_FEATURE_CONTROL:
        // Sogen: the register a machine's firmware allows VMX with, and
        // locks. Without VMX the processor has none.
        if (!(env->features[FEAT_1_ECX] & CPUID_EXT_VMX)) {
            break;
        }
        if (env->msr_ia32_feature_control & FEATURE_CONTROL_LOCKED) {
            break;
        }
        env->msr_ia32_feature_control = val;
        break;
#ifdef TARGET_X86_64
    case MSR_LSTAR:
        env->lstar = val;
        break;
    case MSR_CSTAR:
        env->cstar = val;
        break;
    case MSR_FMASK:
        env->fmask = val;
        break;
    case MSR_FSBASE:
        env->segs[R_FS].base = val;
        break;
    case MSR_GSBASE:
        env->segs[R_GS].base = val;
        break;
    case MSR_KERNELGSBASE:
        env->kernelgsbase = val;
        break;
#endif
    case MSR_MTRRphysBase(0):
    case MSR_MTRRphysBase(1):
    case MSR_MTRRphysBase(2):
    case MSR_MTRRphysBase(3):
    case MSR_MTRRphysBase(4):
    case MSR_MTRRphysBase(5):
    case MSR_MTRRphysBase(6):
    case MSR_MTRRphysBase(7):
        env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                       MSR_MTRRphysBase(0)) / 2].base = val;
        break;
    case MSR_MTRRphysMask(0):
    case MSR_MTRRphysMask(1):
    case MSR_MTRRphysMask(2):
    case MSR_MTRRphysMask(3):
    case MSR_MTRRphysMask(4):
    case MSR_MTRRphysMask(5):
    case MSR_MTRRphysMask(6):
    case MSR_MTRRphysMask(7):
        env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                       MSR_MTRRphysMask(0)) / 2].mask = val;
        break;
    case MSR_MTRRfix64K_00000:
        env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                        MSR_MTRRfix64K_00000] = val;
        break;
    case MSR_MTRRfix16K_80000:
    case MSR_MTRRfix16K_A0000:
        env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                        MSR_MTRRfix16K_80000 + 1] = val;
        break;
    case MSR_MTRRfix4K_C0000:
    case MSR_MTRRfix4K_C8000:
    case MSR_MTRRfix4K_D0000:
    case MSR_MTRRfix4K_D8000:
    case MSR_MTRRfix4K_E0000:
    case MSR_MTRRfix4K_E8000:
    case MSR_MTRRfix4K_F0000:
    case MSR_MTRRfix4K_F8000:
        env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                        MSR_MTRRfix4K_C0000 + 3] = val;
        break;
    case MSR_MTRRdefType:
        env->mtrr_deftype = val;
        break;
    case MSR_MCG_STATUS:
        env->mcg_status = val;
        break;
    case MSR_MCG_CTL:
        if ((env->mcg_cap & MCG_CTL_P)
            && (val == 0 || val == ~(uint64_t)0)) {
            env->mcg_ctl = val;
        }
        break;
    case MSR_TSC_AUX:
        env->tsc_aux = val;
        break;
    case MSR_IA32_MISC_ENABLE:
        env->msr_ia32_misc_enable = val;
        break;
    case MSR_DEBUGCTL:
        env->debugctl = val;
        break;
    case MSR_IA32_BNDCFGS:
        /* FIXME: Extend highest implemented bit of linear address.  */
        env->msr_bndcfgs = val;
        cpu_sync_bndcs_hflags(env);
        break;
    default:
        if ((uint32_t)env->regs[R_ECX] >= MSR_MC0_CTL
            && (uint32_t)env->regs[R_ECX] < MSR_MC0_CTL +
            (4 * env->mcg_cap & 0xff)) {
            uint32_t offset = (uint32_t)env->regs[R_ECX] - MSR_MC0_CTL;
            if ((offset & 0x3) != 0
                || (val == 0 || val == ~(uint64_t)0)) {
                env->mce_banks[offset] = val;
            }
            break;
        }
        /* XXX: exception? */
        break;
    }
}

void helper_rdmsr(CPUX86State *env)
{
    X86CPU *x86_cpu = env_archcpu(env);
    uint64_t val;

    cpu_svm_check_intercept_param(env, SVM_EXIT_MSR, 0, GETPC());
    // Sogen: a register of the x2APIC that a VMX host virtualizes.
    if (vmx_x2apic_msr(env, false, GETPC())) {
        return;
    }

    switch (msr_access_hooks(env, UC_X86_INS_RDMSR, GETPC())) {
    case UC_X86_MSR_ACCESS_DONE:
        // Sogen: a guest reads the time stamp counter as its host shows it.
        if ((uint32_t)env->regs[R_ECX] == MSR_IA32_TSC) {
            show_guest_time_stamp(env);
        }
        return;
    case UC_X86_MSR_ACCESS_FAULT:
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    default:
        break;
    }

    if (!env->uc->msr_access_from_host &&
        rdmsr_faults(env, (uint32_t)env->regs[R_ECX])) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }

    switch ((uint32_t)env->regs[R_ECX]) {
    case MSR_IA32_TSC:
        val = guest_time_stamp(env, cpu_get_tsc(env));
        break;
    case MSR_DEBUGCTL:
        val = env->debugctl;
        break;
    case MSR_IA32_SYSENTER_CS:
        val = env->sysenter_cs;
        break;
    case MSR_IA32_SYSENTER_ESP:
        val = env->sysenter_esp;
        break;
    case MSR_IA32_SYSENTER_EIP:
        val = env->sysenter_eip;
        break;
    case MSR_IA32_APICBASE:
        val = 0; // cpu_get_apic_base(env_archcpu(env)->apic_state);
        break;
    case MSR_EFER:
        val = env->efer;
        break;
    case MSR_STAR:
        val = env->star;
        break;
    case MSR_PAT:
        val = env->pat;
        break;
    case MSR_VM_HSAVE_PA:
        val = env->vm_hsave;
        break;
    case MSR_IA32_FEATURE_CONTROL:
        val = (env->features[FEAT_1_ECX] & CPUID_EXT_VMX) ? env->msr_ia32_feature_control : 0;
        break;
    case MSR_IA32_PERF_STATUS:
        /* tsc_increment_by_tick */
        val = 1000ULL;
        /* CPU multiplier */
        val |= (((uint64_t)4ULL) << 40);
        break;
#ifdef TARGET_X86_64
    case MSR_LSTAR:
        val = env->lstar;
        break;
    case MSR_CSTAR:
        val = env->cstar;
        break;
    case MSR_FMASK:
        val = env->fmask;
        break;
    case MSR_FSBASE:
        val = env->segs[R_FS].base;
        break;
    case MSR_GSBASE:
        val = env->segs[R_GS].base;
        break;
    case MSR_KERNELGSBASE:
        val = env->kernelgsbase;
        break;
    case MSR_TSC_AUX:
        val = env->tsc_aux;
        break;
#endif
    case MSR_SMI_COUNT:
        val = env->msr_smi_count;
        break;
    case MSR_MTRRphysBase(0):
    case MSR_MTRRphysBase(1):
    case MSR_MTRRphysBase(2):
    case MSR_MTRRphysBase(3):
    case MSR_MTRRphysBase(4):
    case MSR_MTRRphysBase(5):
    case MSR_MTRRphysBase(6):
    case MSR_MTRRphysBase(7):
        val = env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                             MSR_MTRRphysBase(0)) / 2].base;
        break;
    case MSR_MTRRphysMask(0):
    case MSR_MTRRphysMask(1):
    case MSR_MTRRphysMask(2):
    case MSR_MTRRphysMask(3):
    case MSR_MTRRphysMask(4):
    case MSR_MTRRphysMask(5):
    case MSR_MTRRphysMask(6):
    case MSR_MTRRphysMask(7):
        val = env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                             MSR_MTRRphysMask(0)) / 2].mask;
        break;
    case MSR_MTRRfix64K_00000:
        val = env->mtrr_fixed[0];
        break;
    case MSR_MTRRfix16K_80000:
    case MSR_MTRRfix16K_A0000:
        val = env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                              MSR_MTRRfix16K_80000 + 1];
        break;
    case MSR_MTRRfix4K_C0000:
    case MSR_MTRRfix4K_C8000:
    case MSR_MTRRfix4K_D0000:
    case MSR_MTRRfix4K_D8000:
    case MSR_MTRRfix4K_E0000:
    case MSR_MTRRfix4K_E8000:
    case MSR_MTRRfix4K_F0000:
    case MSR_MTRRfix4K_F8000:
        val = env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                              MSR_MTRRfix4K_C0000 + 3];
        break;
    case MSR_MTRRdefType:
        val = env->mtrr_deftype;
        break;
    case MSR_MTRRcap:
        if (env->features[FEAT_1_EDX] & CPUID_MTRR) {
            val = MSR_MTRRcap_VCNT | MSR_MTRRcap_FIXRANGE_SUPPORT |
                MSR_MTRRcap_WC_SUPPORTED;
        } else {
            /* XXX: exception? */
            val = 0;
        }
        break;
    case MSR_MCG_CAP:
        val = env->mcg_cap;
        break;
    case MSR_MCG_CTL:
        if (env->mcg_cap & MCG_CTL_P) {
            val = env->mcg_ctl;
        } else {
            val = 0;
        }
        break;
    case MSR_MCG_STATUS:
        val = env->mcg_status;
        break;
    case MSR_IA32_MISC_ENABLE:
        val = env->msr_ia32_misc_enable;
        break;
    case MSR_IA32_BNDCFGS:
        val = env->msr_bndcfgs;
        break;
    case MSR_IA32_XSS:
        val = env->xss;
        break;
     case MSR_IA32_UCODE_REV:
        val = x86_cpu->ucode_rev;
        break;
    default:
        if ((uint32_t)env->regs[R_ECX] >= MSR_MC0_CTL
            && (uint32_t)env->regs[R_ECX] < MSR_MC0_CTL +
            (4 * env->mcg_cap & 0xff)) {
            uint32_t offset = (uint32_t)env->regs[R_ECX] - MSR_MC0_CTL;
            val = env->mce_banks[offset];
            break;
        }
        // Sogen: what the processor has of VMX.
        if (vmx_read_capability(env, (uint32_t)env->regs[R_ECX], &val) ||
            svm_read_msr(env, (uint32_t)env->regs[R_ECX], &val, GETPC())) {
            break;
        }
        /* XXX: exception? */
        val = 0;
        break;
    }
    env->regs[R_EAX] = (uint32_t)(val);
    env->regs[R_EDX] = (uint32_t)(val >> 32);
}

static void do_pause(X86CPU *cpu)
{
    CPUState *cs = CPU(cpu);

    /* Just let another CPU run.  */
    cs->exception_index = EXCP_INTERRUPT;
    cpu_loop_exit(cs);
}

static void do_hlt(X86CPU *cpu)
{
    CPUState *cs = CPU(cpu);
    CPUX86State *env = &cpu->env;

    env->hflags &= ~HF_INHIBIT_IRQ_MASK; /* needed if sti is just before */
    x86_begin_idle(env);
    cs->halted = 1;
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

// Unicorn: the embedder hears of a HLT. The run ends with it as it ends
// when a count of instructions is reached, and nothing else tells the two
// apart. The program counter is behind the instruction.
void cpu_x86_notify_halt(CPUX86State *env)
{
    uc_engine *uc = env->uc;
    struct hook *hook;
    int ignored = 0;

    HOOK_FOREACH_VAR_DECLARE;
    HOOK_FOREACH(uc, hook, UC_HOOK_INSN) {
        if (hook->to_delete)
            continue;
        if (!HOOK_BOUND_CHECK(hook, env->eip))
            continue;
        if (hook->insn == UC_X86_INS_HLT) {
            JIT_CALLBACK_GUARD_VAR(ignored, ((uc_cb_insn_msr_t)hook->callback)(uc, hook->user_data));
        }
        if (uc->stop_request)
            break;
    }
    (void)ignored;
}

// Sogen: an instruction whose helper does not come back to its block is done
// here: what comes next is behind it, and the resume flag was for it alone.
static void finish_instruction(CPUX86State *env, int next_eip_addend)
{
    env->eip += next_eip_addend;
    env->eflags &= ~RF_MASK;
}

void helper_hlt(CPUX86State *env, int next_eip_addend)
{
    X86CPU *cpu = env_archcpu(env);

    cpu_svm_check_intercept_param(env, SVM_EXIT_HLT, 0, GETPC());
    finish_instruction(env, next_eip_addend);
    // Sogen: a debug exception wakes the processor (Intel SDM 2A, HLT), and
    // with the trap flag set there is one behind this instruction.
    if (env->eflags & TF_MASK) {
        env->hflags &= ~HF_INHIBIT_IRQ_MASK;
        helper_single_step(env);
    }
    // Sogen: a VMX guest is halted for its host to see (vmx_halt).
    if (env->vmx.guest) {
        vmx_halt(env);
    }
    // Sogen: the guest of an SVM host may have an interrupt waiting for the
    // end of the instruction's shadow that nobody but the processor knows
    // of. The HLT is over with it.
    if (svm_in_guest(env)) {
        CPUState *cs = env_cpu(env);

        env->hflags &= ~HF_INHIBIT_IRQ_MASK;
        if (x86_cpu_pending_interrupt(cs, cs->interrupt_request)) {
            cpu_loop_exit_noexc(cs);
        }
    }

    cpu_x86_notify_halt(env);
    do_hlt(cpu);
}

// Sogen: for a VMX host the instruction is asked about before it can fault for
// what the registers have (Intel SDM 3C 25.1.1), for one of SVM behind that.
static void check_monitor(CPUX86State *env, uint32_t intercept,
                          uint32_t extensions, uintptr_t retaddr)
{
    if (env->vmx.guest) {
        cpu_svm_check_intercept_param(env, intercept, 0, retaddr);
    }
    if ((uint32_t)env->regs[R_ECX] & ~extensions) {
        raise_exception_ra(env, EXCP0D_GPF, retaddr);
    }
    if (!env->vmx.guest) {
        cpu_svm_check_intercept_param(env, intercept, 0, retaddr);
    }
}

void helper_monitor(CPUX86State *env, target_ulong ptr)
{
    check_monitor(env, SVM_EXIT_MONITOR, 0, GETPC());
    /* XXX: store address? */
    // Sogen: a processor with SVM tells its host of an MWAIT that would wait.
    if (cpu_has_svm(env)) {
        cpu_ldub_data_ra(env, ptr, GETPC());
        helper_svm_monitor(env, ptr);
    } else {
        env->monitor_armed = true;
    }
}

static void do_mwait(CPUX86State *env, int next_eip_addend, uint32_t extensions,
                     uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    X86CPU *cpu = env_archcpu(env);

    if (cpu_has_svm(env)) {
        svm_monitor_waits(env);
    }
    check_monitor(env, SVM_EXIT_MWAIT, extensions, retaddr);
    finish_instruction(env, next_eip_addend);
    // Sogen: without a line that is watched there is nothing to wait for.
    if (cpu_has_svm(env) && !env->monitor_armed) {
        return;
    }
    env->monitor_armed = false;

    /* XXX: not complete but not completely erroneous */
    // if (cs->cpu_index != 0 || CPU_NEXT(cs) != NULL) { // TODO
    if (cs->cpu_index != 0) {
        // do_pause(cpu);
    } else {
        do_hlt(cpu);
    }
}

// Sogen: an interrupt may be asked to end the wait where it is masked. The wait
// is over at once anyway.
void helper_mwait(CPUX86State *env, int next_eip_addend)
{
    do_mwait(env, next_eip_addend,
             env_archcpu(env)->mwait.ecx & CPUID_MWAIT_IBE ? 1 : 0, GETPC());
}

// Sogen: MWAITX can be told to wake for an interrupt that is masked and after
// a time in EBX. Like MWAIT it may end for reasons of the processor's own.
void helper_mwaitx(CPUX86State *env, int next_eip_addend)
{
    do_mwait(env, next_eip_addend, 3, GETPC());
}

void helper_pause(CPUX86State *env, int next_eip_addend)
{
    X86CPU *cpu = env_archcpu(env);

    cpu_svm_check_intercept_param(env, SVM_EXIT_PAUSE, 0, GETPC());
    finish_instruction(env, next_eip_addend);

    do_pause(cpu);
}

void helper_debug(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    /* Sogen: the instruction in front of the one with the breakpoint is over,
       and what it has met comes first. */
    x86_end_insn(env);
    cs->exception_index = EXCP_DEBUG;
    cpu_loop_exit(cs);
}

uint64_t helper_rdpkru(CPUX86State *env, uint32_t ecx)
{
    if ((env->cr[4] & CR4_PKE_MASK) == 0) {
        raise_exception_err_ra(env, EXCP06_ILLOP, 0, GETPC());
    }
    if (ecx != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }

    return env->pkru;
}

void helper_wrpkru(CPUX86State *env, uint32_t ecx, uint64_t val)
{
    CPUState *cs = env_cpu(env);

    if ((env->cr[4] & CR4_PKE_MASK) == 0) {
        raise_exception_err_ra(env, EXCP06_ILLOP, 0, GETPC());
    }
    if (ecx != 0 || (val & 0xFFFFFFFF00000000ull)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }

    env->pkru = val;
    tlb_flush(cs);
}
