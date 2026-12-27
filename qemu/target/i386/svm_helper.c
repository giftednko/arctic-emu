/*
 *  x86 SVM helpers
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

/*
 * Sogen: AMD's SVM for the emulated x86 processor, after the AMD64
 * Architecture Programmer's Manual, volume 2 (24593), chapter 15; the numbers
 * in the comments are its sections. What the processor does not have is not
 * in CPUID leaf 8000_000A.
 *
 * VMRUN reads the control block into env->svm, and an exit writes it back:
 * while the guest runs nothing of the control block is looked at. An exit
 * travels to the CPU loop as the exception index EXCP_VMEXIT, with what it
 * will say in env->svm.
 *
 * The translations of the host and of its guest are never in the TLB
 * together: a switch between the two empties it. Address space identifiers,
 * the TLB control and INVLPGA have nothing left to do for that reason, and
 * the clean bits, which are a hint, are not taken.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "qemu/host-utils.h"
#include "uc_priv.h"

#define VMCB(field) offsetof(struct vmcb, field)

/* The vectors EVENTINJ can name as an exception: those of the exceptions the
   architecture has (8.2), the NMI not being one. */
#define SVM_EXCEPTION_VECTORS 0x702F7DFBU

#define PAE_PDPE_RESERVED 0x1E6ULL
#define LARGE_PAGE_LEGACY_RESERVED (1U << 21)

/* The registers of a virtual APIC, by their place in its page (16.3.2) */
#define AVIC_ID 0x20
#define AVIC_VERSION 0x30
#define AVIC_TPR 0x80
#define AVIC_APR 0x90
#define AVIC_PPR 0xA0
#define AVIC_EOI 0xB0
#define AVIC_REMOTE_READ 0xC0
#define AVIC_LDR 0xD0
#define AVIC_DFR 0xE0
#define AVIC_SPURIOUS 0xF0
#define AVIC_ISR 0x100
#define AVIC_TMR 0x180
#define AVIC_IRR 0x200
#define AVIC_ESR 0x280
#define AVIC_ICR_LOW 0x300
#define AVIC_ICR_HIGH 0x310
#define AVIC_FIRST_LVT 0x320
#define AVIC_LAST_LVT 0x370
#define AVIC_TIMER_INITIAL 0x380
#define AVIC_TIMER_CURRENT 0x390
#define AVIC_TIMER_DIVIDE 0x3E0
#define AVIC_FIRST_EXTENDED 0x400

#define AVIC_EXIT_WRITE (1ULL << 32)

/* An interrupt command (16.5) */
#define ICR_MESSAGE_TYPE 0x700U
#define ICR_LOGICAL (1U << 11)
#define ICR_LEVEL_TRIGGERED (1U << 15)
#define ICR_SHORTHAND(command) (((command) >> 18) & 3)
#define SHORTHAND_SELF 1
#define SHORTHAND_ALL 2
#define SHORTHAND_OTHERS 3
#define ICR_BROADCAST 0xFF
#define DFR_FLAT 0xF

/* An entry of the table of physical APIC identifiers, and of logical ones
   (15.29.5) */
#define AVIC_PHYSICAL_VALID (1ULL << 63)
#define AVIC_PHYSICAL_RUNNING (1ULL << 62)
#define AVIC_LOGICAL_VALID (1U << 31)
#define AVIC_LAST_PHYSICAL_ID 0xFE
#define AVIC_CLUSTERS 15

/* Why an interrupt command came out (15.29.9.1) */
#define IPI_INVALID_TYPE 0
#define IPI_TARGET_NOT_RUNNING 1
#define IPI_INVALID_TARGET 2
#define IPI_INVALID_BACKING_PAGE 3
#define IPI_INVALID_VECTOR 4

#define SECURE_LOADER_BLOCK 0x10000

/* --- The control block and the host's save area --------------------------- */

static bool svm_address_fits(CPUX86State *env, uint64_t address)
{
    return !(address >> env_archcpu(env)->phys_bits);
}

/* What VMRUN and VMLOAD load for a base is made canonical (15.5.1). */
static uint64_t svm_canonical(uint64_t address)
{
    return (uint64_t)((int64_t)(address << 16) >> 16);
}

static void svm_save_seg(CPUX86State *env, hwaddr addr, const SegmentCache *sc)
{
    CPUState *cs = env_cpu(env);

    x86_stw_phys(cs, addr + offsetof(struct vmcb_seg, selector),
             sc->selector);
    x86_stq_phys(cs, addr + offsetof(struct vmcb_seg, base),
             sc->base);
    x86_stl_phys(cs, addr + offsetof(struct vmcb_seg, limit),
             sc->limit);
    x86_stw_phys(cs, addr + offsetof(struct vmcb_seg, attrib),
             ((sc->flags >> 8) & 0xff) | ((sc->flags >> 12) & 0x0f00));
}

static void svm_load_seg(CPUX86State *env, hwaddr addr, SegmentCache *sc)
{
    CPUState *cs = env_cpu(env);
    unsigned int flags;

    sc->selector = x86_lduw_phys(cs,
                             addr + offsetof(struct vmcb_seg, selector));
    sc->base = svm_canonical(x86_ldq_phys(cs, addr + offsetof(struct vmcb_seg, base)));
    sc->limit = x86_ldl_phys(cs, addr + offsetof(struct vmcb_seg, limit));
    flags = x86_lduw_phys(cs, addr + offsetof(struct vmcb_seg, attrib));
    sc->flags = ((flags & 0xff) << 8) | ((flags & 0x0f00) << 12);
}

static void svm_load_table(CPUX86State *env, hwaddr addr, SegmentCache *sc)
{
    CPUState *cs = env_cpu(env);

    sc->base = svm_canonical(x86_ldq_phys(cs, addr + offsetof(struct vmcb_seg, base)));
    sc->limit = x86_ldl_phys(cs, addr + offsetof(struct vmcb_seg, limit)) & 0xffff;
}

static void svm_save_table(CPUX86State *env, hwaddr addr, const SegmentCache *sc)
{
    CPUState *cs = env_cpu(env);

    x86_stq_phys(cs, addr + offsetof(struct vmcb_seg, base), sc->base);
    x86_stl_phys(cs, addr + offsetof(struct vmcb_seg, limit), sc->limit);
}

static const struct {
    int reg;
    size_t place;
} switched_segments[] = {
    {R_ES, VMCB(save.es)},
    {R_CS, VMCB(save.cs)},
    {R_SS, VMCB(save.ss)},
    {R_DS, VMCB(save.ds)},
};

/* What VMRUN and #VMEXIT exchange, in the control block for the guest and in
   the host's save area for the host. */
static void svm_save_state(CPUX86State *env, hwaddr area, target_ulong rip)
{
    CPUState *cs = env_cpu(env);
    int i;

    for (i = 0; i < ARRAY_SIZE(switched_segments); ++i) {
        svm_save_seg(env, area + switched_segments[i].place, &env->segs[switched_segments[i].reg]);
    }
    svm_save_table(env, area + VMCB(save.gdtr), &env->gdt);
    svm_save_table(env, area + VMCB(save.idtr), &env->idt);
    x86_stq_phys(cs, area + VMCB(save.efer), env->efer);
    x86_stq_phys(cs, area + VMCB(save.cr0), env->cr[0]);
    x86_stq_phys(cs, area + VMCB(save.cr3), env->cr[3]);
    x86_stq_phys(cs, area + VMCB(save.cr4), env->cr[4]);
    x86_stq_phys(cs, area + VMCB(save.rflags), cpu_compute_eflags(env));
    x86_stq_phys(cs, area + VMCB(save.rip), rip);
    x86_stq_phys(cs, area + VMCB(save.rsp), env->regs[R_ESP]);
    x86_stq_phys(cs, area + VMCB(save.rax), env->regs[R_EAX]);
}

static void svm_load_state(CPUX86State *env, hwaddr area, uint32_t cr0, uint32_t eflags, int cpl)
{
    CPUState *cs = env_cpu(env);
    uint64_t efer = x86_ldq_phys(cs, area + VMCB(save.efer)) & ~(uint64_t)MSR_EFER_LMA;
    int i;

    if ((efer & MSR_EFER_LME) && (cr0 & CR0_PG_MASK)) {
        efer |= MSR_EFER_LMA;
    }
    /* The world that is left may be in long mode and the other not, or the
       other way round. That is no switch of modes by CR0. */
    env->efer &= ~(uint64_t)MSR_EFER_LME;
    cpu_x86_update_cr0(env, cr0);
    cpu_x86_update_cr4(env, (uint32_t)x86_ldq_phys(cs, area + VMCB(save.cr4)));
    cpu_load_efer(env, efer);
    cpu_x86_update_cr3(env, x86_ldq_phys(cs, area + VMCB(save.cr3)));

    env->eflags = 0;
    cpu_load_eflags(env, eflags, ~(CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | DF_MASK));
    for (i = 0; i < ARRAY_SIZE(switched_segments); ++i) {
        SegmentCache sc;

        svm_load_seg(env, area + switched_segments[i].place, &sc);
        /* The privilege level is that of the stack segment here. */
        if (switched_segments[i].reg == R_SS) {
            sc.flags = (sc.flags & ~DESC_DPL_MASK) | (cpl << DESC_DPL_SHIFT);
        }
        cpu_x86_load_seg_cache(env, switched_segments[i].reg, sc.selector,
                               (uint32_t)sc.base, sc.limit, sc.flags);
    }
    svm_load_table(env, area + VMCB(save.gdtr), &env->gdt);
    svm_load_table(env, area + VMCB(save.idtr), &env->idt);

    env->eip = x86_ldq_phys(cs, area + VMCB(save.rip));
    env->regs[R_ESP] = x86_ldq_phys(cs, area + VMCB(save.rsp));
    env->regs[R_EAX] = x86_ldq_phys(cs, area + VMCB(save.rax));
    tlb_flush(cs);
}

static void svm_update_debugctl(CPUX86State *env, uint64_t value)
{
    env->debugctl = value;
    env->hflags = (value & DEBUGCTL_LBR) ? (env->hflags | HF_LBR_MASK) : (env->hflags & ~HF_LBR_MASK);
}

static void svm_save_lbr(CPUX86State *env, hwaddr area)
{
    CPUState *cs = env_cpu(env);

    x86_stq_phys(cs, area + VMCB(save.dbgctl), env->debugctl);
    x86_stq_phys(cs, area + VMCB(save.br_from), env->last_branch_from);
    x86_stq_phys(cs, area + VMCB(save.br_to), env->last_branch_to);
    x86_stq_phys(cs, area + VMCB(save.last_excp_from), env->last_int_from);
    x86_stq_phys(cs, area + VMCB(save.last_excp_to), env->last_int_to);
}

static void svm_load_lbr(CPUX86State *env, hwaddr area)
{
    CPUState *cs = env_cpu(env);

    svm_update_debugctl(env, x86_ldq_phys(cs, area + VMCB(save.dbgctl)));
    env->last_branch_from = x86_ldq_phys(cs, area + VMCB(save.br_from));
    env->last_branch_to = x86_ldq_phys(cs, area + VMCB(save.br_to));
    env->last_int_from = x86_ldq_phys(cs, area + VMCB(save.last_excp_from));
    env->last_int_to = x86_ldq_phys(cs, area + VMCB(save.last_excp_to));
}

/* --- The intercepts ------------------------------------------------------- */

bool svm_intercepts(const CPUX86State *env, uint32_t exit_code)
{
    return (env->svm.intercepts[exit_code / 32] >> (exit_code % 32)) & 1;
}

/* The exits that say where the instruction behind goes on (15.7.1): those an
   instruction asked for, and the exceptions that are an instruction's
   making. */
static bool svm_exit_has_next_rip(uint64_t exit_code)
{
    switch (exit_code) {
    case SVM_EXIT_EXCP_BASE + EXCP03_INT3:
    case SVM_EXIT_EXCP_BASE + EXCP04_INTO:
    case SVM_EXIT_EXCP_BASE + EXCP05_BOUND:
        return true;
    case SVM_EXIT_TASK_SWITCH:
    case SVM_EXIT_FERR_FREEZE:
    case SVM_EXIT_SHUTDOWN:
        return false;
    default:
        return exit_code < SVM_EXIT_EXCP_BASE ||
               (exit_code >= SVM_EXIT_CR0_SEL_WRITE && exit_code < SVM_EXIT_INTERCEPTS);
    }
}

static void svm_fetch_instruction(CPUX86State *env);

static void QEMU_NORETURN svm_exit(CPUX86State *env, uint64_t exit_code, uint64_t exit_info_1, uint64_t exit_info_2)
{
    CPUState *cs = env_cpu(env);
    target_ulong next = env->eip + env->vmx.insn_length;

    env->svm.exit_code = exit_code;
    env->svm.exit_info_1 = exit_info_1;
    env->svm.exit_info_2 = exit_info_2;
    env->svm.exit_next_rip = !svm_exit_has_next_rip(exit_code) ? 0 : (env->hflags & HF_CS64_MASK) ? next : (uint32_t)next;
    env->svm.exit_insn_count = 0;
    if ((exit_code == SVM_EXIT_NPF || exit_code == SVM_EXIT_EXCP_BASE + EXCP0E_PAGE) && !env->svm.fetches) {
        svm_fetch_instruction(env);
    }

    cs->exception_index = EXCP_VMEXIT;
    env->old_exception = -1;
    cpu_loop_exit(cs);
}

void QEMU_NORETURN cpu_vmexit(CPUX86State *env, uint32_t exit_code, uint64_t exit_info_1, uint64_t exit_info_2,
                              uintptr_t retaddr)
{
    cpu_restore_state(env_cpu(env), retaddr, true);
    svm_exit(env, exit_code, exit_info_1, exit_info_2);
}

/* The map of the model specific registers: two bits for each, reads before
   writes, in three ranges; what is in none of them is always intercepted
   (15.11). */
static bool svm_msr_intercepted(CPUX86State *env, bool write)
{
    static const uint32_t ranges[] = {0x00000000U, 0xC0000000U, 0xC0010000U};
    uint32_t index = (uint32_t)env->regs[R_ECX];
    int i;

    for (i = 0; i < ARRAY_SIZE(ranges); ++i) {
        if (index - ranges[i] < 0x2000) {
            uint32_t bit = (index - ranges[i]) * 2 + (write ? 1 : 0);

            return (x86_ldub_phys(env_cpu(env), env->svm.msr_map + i * 0x800 + bit / 8) >> (bit % 8)) & 1;
        }
    }
    return true;
}

static uint64_t svm_processor_time(CPUX86State *env)
{
    struct uc_struct *uc = env->uc;
    uint64_t now = 0;

    if (!uc->x86_time_stamp) {
        return cpu_get_tsc(env);
    }
    JIT_CALLBACK_GUARD_VAR(now, uc->x86_time_stamp(uc, uc->x86_time_stamp_data));
    return now;
}

/* Every PAUSE takes one off the count, which begins anew where the last one
   is further back than the threshold; the one that finds nothing left comes
   out (15.14.4). */
static bool svm_pause_filtered(CPUX86State *env)
{
    if (env->svm.pause_threshold) {
        uint64_t now = svm_processor_time(env);

        if (now - env->svm.pause_time > env->svm.pause_threshold) {
            env->svm.pause_count = env->svm.pause_filter;
        }
        env->svm.pause_time = now;
    }
    if (env->svm.pause_count == 0) {
        return false;
    }
    --env->svm.pause_count;
    return true;
}

void cpu_svm_check_intercept_param(CPUX86State *env, uint32_t type,
                                   uint64_t param, uintptr_t retaddr)
{
    uint64_t info_2 = 0;

    if (likely(!(env->hflags & HF_GUEST_MASK))) {
        return;
    }

    // Sogen: the guest of a VMX host. The checks are where they are for SVM,
    // and what they are called there says what the guest is doing.
    if (env->vmx.guest) {
        vmx_check_intercept(env, type, param, retaddr);
        return;
    }

    /* The intercept of an MWAIT that would have waited is asked first
       (15.9). */
    if (type == SVM_EXIT_MWAIT && env->monitor_armed && svm_intercepts(env, SVM_EXIT_MWAIT_ARMED)) {
        type = SVM_EXIT_MWAIT_ARMED;
    }
    if (!svm_intercepts(env, type)) {
        return;
    }
    if ((type == SVM_EXIT_MSR && !svm_msr_intercepted(env, param != 0)) ||
        (type == SVM_EXIT_PAUSE && svm_pause_filtered(env))) {
        return;
    }
    if (type == SVM_EXIT_EXCP_BASE + EXCP0E_PAGE) {
        info_2 = env->vmx.fault_address;
    }
    cpu_vmexit(env, type, param, info_2, retaddr);
}

void helper_svm_check_intercept_param(CPUX86State *env, uint32_t type,
                                      uint64_t param)
{
    cpu_svm_check_intercept_param(env, type, param, GETPC());
}

/* The software interrupt or the exception an instruction is about to raise.
   INT n has an intercept of its own, and none that looks at the vector;
   INT3 and INTO are exceptions the host can ask for by their vector; and
   ICEBP, whose intercept has been asked, is one it cannot (15.7.2, 15.9,
   15.12). */
void helper_svm_software_event(CPUX86State *env, int intno, int opcode)
{
    if (!svm_in_guest(env)) {
        return;
    }
    env->svm.event_interrupt = opcode == 0xcd;
    env->svm.event_unchecked = opcode == 0xf1;
    if (opcode == 0xcd) {
        cpu_svm_check_intercept_param(env, SVM_EXIT_SWINT, (uint64_t)intno, GETPC());
    } else if (opcode == 0xcc || opcode == 0xce) {
        cpu_svm_check_intercept_param(env, SVM_EXIT_EXCP_BASE + intno, 0, GETPC());
    }
}

void helper_svm_check_io(CPUX86State *env, uint32_t port, uint32_t param,
                         uint32_t next_eip_addend)
{
    uint32_t size = (param >> SVM_IOIO_SIZE_SHIFT) & 7;
    uint32_t bits = ((1U << size) - 1) << (port & 7);

    if (env->vmx.guest) {
        vmx_check_io(env, port, param, GETPC());
        return;
    }
    // Sogen: bit 1 is the translator's word for a port that is an operand,
    // which only a VMX exit tells of.
    param &= ~2U;

    if (svm_intercepts(env, SVM_EXIT_IOIO) && (x86_lduw_phys(env_cpu(env), env->svm.io_map + port / 8) & bits)) {
        cpu_vmexit(env, SVM_EXIT_IOIO, param | (port << SVM_IOIO_PORT_SHIFT), env->eip + next_eip_addend, GETPC());
    }
}

/* --- Control and debug registers ------------------------------------------ */

/* The bits of CR4 the processor has a feature for. */
static uint64_t svm_cr4_bits(CPUX86State *env)
{
    uint64_t bits = CR4_TSD_MASK | CR4_DE_MASK | CR4_PSE_MASK | CR4_PAE_MASK | CR4_MCE_MASK | CR4_PGE_MASK |
                    CR4_PCE_MASK | CR4_OSFXSR_MASK | CR4_OSXMMEXCPT_MASK;

    bits |= (env->features[FEAT_1_EDX] & CPUID_VME) ? CR4_VME_MASK | CR4_PVI_MASK : 0;
    bits |= (env->features[FEAT_1_ECX] & CPUID_EXT_XSAVE) ? CR4_OSXSAVE_MASK : 0;
    bits |= (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_FSGSBASE) ? CR4_FSGSBASE_MASK : 0;
    bits |= (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SMEP) ? CR4_SMEP_MASK : 0;
    bits |= (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SMAP) ? CR4_SMAP_MASK : 0;
    bits |= (env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_PKU) ? CR4_PKE_MASK : 0;
    bits |= (env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_LA57) ? CR4_LA57_MASK : 0;
    return bits;
}

/* The bits of EFER that must be zero. Bits 1 to 7 read as zero whatever is
   written (3.1.7). */
static uint64_t svm_efer_reserved(CPUX86State *env)
{
    uint64_t bits = MSR_EFER_SCE | 0xFE | MSR_EFER_LME | MSR_EFER_LMA | MSR_EFER_NXE;

    bits |= (env->vm_cr & SVM_VM_CR_SVMDIS) ? 0 : MSR_EFER_SVME;
    bits |= (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_FFXSR) ? MSR_EFER_FFXSR : 0;
    bits |= (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_TCE) ? MSR_EFER_TCE : 0;
    return ~bits;
}

void svm_check_efer_write(CPUX86State *env, uint64_t value, uintptr_t retaddr)
{
    if ((value & svm_efer_reserved(env)) || ((value ^ env->efer) & MSR_EFER_LMA) ||
        ((env->cr[0] & CR0_PG_MASK) && ((value ^ env->efer) & MSR_EFER_LME))) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
}

static bool svm_cr_write_faults(CPUX86State *env, int reg, uint64_t value)
{
    bool long_mode = env->hflags & HF_LMA_MASK;

    switch (reg) {
    case 0:
        if ((value >> 32) || ((value & CR0_PG_MASK) && !(value & CR0_PE_MASK)) ||
            ((value & CR0_NW_MASK) && !(value & CR0_CD_MASK))) {
            return true;
        }
        if (!(value & CR0_PG_MASK)) {
            return (env->hflags & HF_CS64_MASK) != 0;
        }
        return !(env->cr[0] & CR0_PG_MASK) && (env->efer & MSR_EFER_LME) &&
               (!(env->cr[4] & CR4_PAE_MASK) || (env->segs[R_CS].flags & DESC_L_MASK));
    case 3:
        return long_mode && !svm_address_fits(env, value);
    case 4:
        return (value & ~svm_cr4_bits(env)) || (long_mode && !(value & CR4_PAE_MASK)) ||
               (long_mode && ((value ^ env->cr[4]) & CR4_LA57_MASK));
    case 8:
        return (value & ~0xfULL) != 0;
    default:
        return false;
    }
}

/* A write of a control register: what no processor of this make takes is a
   general protection fault first, and then the host is asked (15.9). LMSW
   counts as a write the selective intercept is for, whatever it writes. */
void svm_check_cr_write(CPUX86State *env, int reg, target_ulong value, uintptr_t retaddr)
{
    if (cpu_has_svm(env) && svm_cr_write_faults(env, reg, value)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    if (!svm_in_guest(env)) {
        return;
    }
    cpu_svm_check_intercept_param(env, SVM_EXIT_WRITE_CR0 + reg, env->svm.operand, retaddr);
    if (reg == 0 && (!(env->svm.operand & SVM_EXITINFO_MOV_CR) ||
                     ((value ^ env->cr[0]) & ~(uint64_t)(CR0_TS_MASK | CR0_MP_MASK)))) {
        cpu_svm_check_intercept_param(env, SVM_EXIT_CR0_SEL_WRITE, env->svm.operand, retaddr);
    }
}

/* A move to or from a debug register. All of its exceptions come before the
   intercept (15.9). */
void helper_svm_check_dr(CPUX86State *env, int reg, int write, int gpr, target_ulong value)
{
    uintptr_t retaddr = GETPC();

    if ((reg == 4 || reg == 5) && (env->cr[4] & CR4_DE_MASK)) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->dr[7] & DR7_GD) {
        env->eflags |= RF_MASK;
        env->dr[6] |= DR6_BD;
        cpu_x86_update_dr7(env, env->dr[7] & ~(target_ulong)DR7_GD);
        raise_exception_ra(env, EXCP01_DB, retaddr);
    }
    if (write && reg >= 4 && (value >> 32)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    cpu_svm_check_intercept_param(env, (write ? SVM_EXIT_WRITE_DR0 : SVM_EXIT_READ_DR0) + reg, (uint64_t)gpr, retaddr);
}

/* With V_INTR_MASKING, or with a virtual interrupt controller of its own, the
   guest's task priority is not the processor's (15.21.2, 15.29.4.1). */
target_ulong svm_read_tpr(CPUX86State *env)
{
    return ((env->hflags2 & HF2_VINTR_MASK) || env->svm.avic) ? env->v_tpr : env->cr[8];
}

/* --- Paging --------------------------------------------------------------- */

/* A way through page tables, without a trace left in them. */
typedef struct {
    hwaddr places[4];
    uint64_t entries[4];
    int count;
    bool user;
    bool writable;
    bool no_execute;
    bool present;
    bool reserved;
    hwaddr address;
} SvmWalk;

static bool svm_peek_nested(CPUX86State *env, hwaddr gphys, MMUAccessType access_type, hwaddr *address);

static uint64_t svm_reserved_bits(uint32_t mode, int level, bool large, int shift)
{
    uint64_t bits;

    if (!(mode & SVM_NPT_PAE)) {
        return large && level == 2 ? LARGE_PAGE_LEGACY_RESERVED : 0;
    }
    bits = PG_HI_RSVD_MASK | ((mode & SVM_NPT_NXE) ? 0 : PG_NX_MASK);
    if (!(mode & SVM_NPT_LMA)) {
        bits |= PG_HI_USER_MASK | (level == 3 ? PAE_PDPE_RESERVED | PG_NX_MASK : 0);
    }
    if (level == 4) {
        bits |= PG_PSE_MASK | PG_GLOBAL_MASK;
    }
    if (large) {
        bits |= ((1ULL << shift) - 1) & PG_ADDRESS_MASK & ~(uint64_t)PG_PSE_PAT_MASK;
    }
    return bits;
}

/*
 * The tables of a paging mode (SVM_NPT_*) from their root to the entry that
 * maps an address. The tables of a guest lie in the guest's physical memory,
 * and each of their entries is read where the nested tables say it is.
 */
static void svm_walk(CPUX86State *env, uint32_t mode, uint64_t root, uint64_t address, bool nested, SvmWalk *walk)
{
    CPUState *cs = env_cpu(env);
    bool wide = mode & SVM_NPT_PAE;
    int bits = wide ? 9 : 10;
    int level = (mode & SVM_NPT_LMA) ? 4 : wide ? 3 : 2;
    uint64_t table = root & ((mode & SVM_NPT_LMA) ? PG_ADDRESS_MASK : wide ? 0xffffffe0ULL : 0xfffff000ULL);

    memset(walk, 0, sizeof(*walk));
    walk->user = true;
    walk->writable = true;
    if (!(mode & SVM_NPT_LMA)) {
        address = (uint32_t)address;
    }

    for (;; --level) {
        int shift = 12 + (level - 1) * bits;
        hwaddr place = table + ((address >> shift) & ((1U << bits) - 1)) * (wide ? 8 : 4);
        uint64_t entry;
        bool large;

        if (!nested && !svm_peek_nested(env, place, MMU_DATA_LOAD, &place)) {
            return;
        }
        entry = wide ? x86_ldq_phys(cs, place) : x86_ldl_phys(cs, place);
        walk->places[walk->count] = place;
        walk->entries[walk->count++] = entry;
        if (!(entry & PG_PRESENT_MASK)) {
            return;
        }
        large = level == 1 || ((entry & PG_PSE_MASK) && level < 4 &&
                               (wide ? (level == 2 || (mode & SVM_NPT_LMA)) : (mode & SVM_NPT_PSE) != 0));
        if (entry & svm_reserved_bits(mode, level, large, shift)) {
            walk->reserved = true;
            return;
        }
        /* The four entries a legacy PAE walk begins with have no rights. */
        if (mode & SVM_NPT_LMA || !wide || level < 3) {
            walk->user = walk->user && (entry & PG_USER_MASK);
            walk->writable = walk->writable && (entry & PG_RW_MASK);
            walk->no_execute = walk->no_execute || (wide && (entry & PG_NX_MASK));
        }
        if (large) {
            uint64_t offset = (1ULL << shift) - 1;

            /* PSE-36: bits 13 to 20 are bits 32 to 39 of the address. */
            if (!wide && level == 2) {
                entry = (entry & 0xffc00000ULL) | ((entry & 0x1fe000ULL) << (32 - 13));
            }
            walk->address = (entry & PG_ADDRESS_MASK & ~offset) | (address & offset);
            walk->present = true;
            return;
        }
        table = entry & PG_ADDRESS_MASK;
    }
}

/*
 * Whether the nested tables let the guest do what it is about to do: every
 * access of a guest is a user's there (15.25.5). With the guest mode execute
 * trap the flag for the user's pages is about code alone, and says that the
 * guest's supervisor may not run it (15.25.13).
 */
static bool svm_nested_allows(CPUX86State *env, const SvmWalk *walk, MMUAccessType access_type)
{
    if (env->svm.guest_execute_trap) {
        if (access_type == MMU_INST_FETCH && walk->user && !env->svm.from_user) {
            return false;
        }
    } else if (!walk->user) {
        return false;
    }
    return access_type == MMU_DATA_STORE ? walk->writable : access_type == MMU_INST_FETCH ? !walk->no_execute : true;
}

static bool svm_peek_nested(CPUX86State *env, hwaddr gphys, MMUAccessType access_type, hwaddr *address)
{
    SvmWalk walk;

    if (!(env->hflags2 & HF2_NPT_MASK)) {
        *address = gphys;
        return true;
    }
    svm_walk(env, env->nested_pg_mode, env->nested_cr3, gphys, true, &walk);
    *address = walk.address;
    return walk.present && svm_nested_allows(env, &walk, access_type);
}

static uint32_t svm_paging_mode(CPUX86State *env)
{
    return ((env->cr[4] & CR4_PAE_MASK) ? SVM_NPT_PAE : 0) | ((env->hflags & HF_LMA_MASK) ? SVM_NPT_LMA : 0) |
           ((env->efer & MSR_EFER_NXE) ? SVM_NPT_NXE : 0) | ((env->cr[4] & CR4_PSE_MASK) ? SVM_NPT_PSE : 0);
}

/* Where a linear address of what runs leads, without a fault, a trace in the
   page tables or an exit. */
static bool svm_peek(CPUX86State *env, target_ulong linear, MMUAccessType access_type, hwaddr *address)
{
    SvmWalk walk;

    if (!(env->cr[0] & CR0_PG_MASK)) {
        return svm_peek_nested(env, (uint32_t)linear, access_type, address);
    }
    svm_walk(env, svm_paging_mode(env), env->cr[3], linear, false, &walk);
    if (!walk.present || (access_type == MMU_INST_FETCH && walk.no_execute) ||
        ((env->hflags & HF_CPL_MASK) == 3 && !walk.user)) {
        return false;
    }
    return svm_peek_nested(env, walk.address, access_type, address);
}

/* The bytes at the guest's instruction, as many of 15 as can be fetched
   (15.8.4). */
static void svm_fetch_instruction(CPUX86State *env)
{
    bool code64 = env->hflags & HF_CS64_MASK;
    hwaddr page = 0;
    int i;

    for (i = 0; i < ARRAY_SIZE(env->svm.exit_insn_bytes); ++i) {
        target_ulong linear = env->segs[R_CS].base + env->eip + i;

        if (!code64) {
            if (env->eip + i > env->segs[R_CS].limit) {
                break;
            }
            linear = (uint32_t)linear;
        }
        if ((i == 0 || !(linear & ~TARGET_PAGE_MASK)) && !svm_peek(env, linear, MMU_INST_FETCH, &page)) {
            break;
        }
        env->svm.exit_insn_bytes[i] = x86_ldub_phys(env_cpu(env), (page & TARGET_PAGE_MASK) | (linear & ~TARGET_PAGE_MASK));
    }
    env->svm.exit_insn_count = i;
}

/*
 * The second translation of a guest with nested paging: from what the guest
 * takes for a physical address to the machine's, through tables of the paging
 * mode the host was in at VMRUN. An entry of the guest's own page tables
 * (prot is NULL) is read and written there as a user's data is written. A
 * page that is not dirty is not remembered as one that can be written, so
 * that the first write comes here.
 */
hwaddr svm_nested_address(CPUState *cs, hwaddr gphys, MMUAccessType access_type, int *prot)
{
    CPUX86State *env = &X86_CPU(cs)->env;
    bool write = access_type == MMU_DATA_STORE;
    uint64_t error = prot ? SVM_NPTEXIT_GPA : SVM_NPTEXIT_GPT;
    SvmWalk walk;
    int i;

    svm_walk(env, env->nested_pg_mode, env->nested_cr3, gphys, true, &walk);
    if (!walk.present || !svm_nested_allows(env, &walk, access_type)) {
        error |= (walk.present || walk.reserved) ? SVM_NPTEXIT_P : 0;
        error |= walk.reserved ? SVM_NPTEXIT_RSVD : 0;
        error |= write ? SVM_NPTEXIT_RW : 0;
        error |= access_type == MMU_INST_FETCH ? SVM_NPTEXIT_ID : 0;
        error |= !prot || !env->svm.guest_execute_trap || env->svm.from_user ? SVM_NPTEXIT_US : 0;
        cpu_vmexit(env, SVM_EXIT_NPF, error, gphys, env->retaddr);
    }

    for (i = 0; i < walk.count; ++i) {
        uint64_t flags = PG_ACCESSED_MASK | (write && i == walk.count - 1 ? PG_DIRTY_MASK : 0);

        if (i == 0 && (env->nested_pg_mode & (SVM_NPT_PAE | SVM_NPT_LMA)) == SVM_NPT_PAE) {
            continue;
        }
        if ((walk.entries[i] & flags) != flags) {
            walk.entries[i] |= flags;
            x86_stl_phys_notdirty(cs, walk.places[i], (uint32_t)walk.entries[i]);
        }
    }
    if (prot) {
        if (!walk.writable || !(walk.entries[walk.count - 1] & PG_DIRTY_MASK)) {
            *prot &= ~PAGE_WRITE;
        }
        if (!svm_nested_allows(env, &walk, MMU_INST_FETCH)) {
            *prot &= ~PAGE_EXEC;
        }
    }
    return walk.address;
}

/* --- The events a guest is given ------------------------------------------ */

void svm_begin_delivery(CPUX86State *env, int vector, int is_int, int error_code, int is_hw)
{
    uint32_t type = is_hw ? (vector == EXCP02_NMI ? SVM_EVTINJ_TYPE_NMI : SVM_EVTINJ_TYPE_INTR)
                          : (is_int && env->svm.event_interrupt) ? SVM_EVTINJ_TYPE_SOFT : SVM_EVTINJ_TYPE_EXEPT;
    bool with_error = !is_hw && !is_int && (env->cr[0] & CR0_PE_MASK) && x86_exception_has_error_code(vector);

    env->monitor_armed = false;
    if (env->svm.event_injected) {
        env->svm.event_injected = false;
        return;
    }
    env->svm.event = SVM_EVTINJ_VALID | type | (with_error ? SVM_EVTINJ_VALID_ERR : 0) | (uint32_t)vector;
    env->svm.event_error = with_error ? (uint32_t)error_code : 0;
}

void svm_end_delivery(CPUX86State *env)
{
    env->svm.event = 0;
    env->svm.event_error = 0;
    env->svm.event_interrupt = false;
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
}

/* Whether an event in EVENTINJ is one a guest can be handed (15.20). There is
   no BOUND and no INTO in 64-bit code. */
static bool svm_event_fits(uint32_t event, bool code64)
{
    uint32_t vector = event & SVM_EVTINJ_VEC_MASK;

    if (!(event & SVM_EVTINJ_VALID)) {
        return true;
    }
    switch (event & SVM_EVTINJ_TYPE_MASK) {
    case SVM_EVTINJ_TYPE_INTR:
    case SVM_EVTINJ_TYPE_NMI:
    case SVM_EVTINJ_TYPE_SOFT:
        return true;
    case SVM_EVTINJ_TYPE_EXEPT:
        return vector < 32 && ((SVM_EXCEPTION_VECTORS >> vector) & 1) &&
               !(code64 && (vector == EXCP04_INTO || vector == EXCP05_BOUND));
    default:
        return false;
    }
}

/*
 * The guest takes the event before its first instruction, without the host
 * being asked for it. What an instruction would have raised - a software
 * interrupt, a breakpoint, an overflow - returns behind the instruction,
 * which is where nRIP says. An injected NMI holds no other back, but for a
 * guest that has a blocking of its own.
 */
static void svm_inject_event(CPUX86State *env, uint32_t event, uint32_t error_code, uint64_t next_rip)
{
    uint32_t type = event & SVM_EVTINJ_TYPE_MASK;
    int vector = type == SVM_EVTINJ_TYPE_NMI ? EXCP02_NMI : (int)(event & SVM_EVTINJ_VEC_MASK);
    bool from_instruction = type == SVM_EVTINJ_TYPE_SOFT ||
                            (type == SVM_EVTINJ_TYPE_EXEPT && (vector == EXCP03_INT3 || vector == EXCP04_INTO));

    env->svm.event = event;
    env->svm.event_error = error_code;
    env->svm.event_injected = true;
    if (type == SVM_EVTINJ_TYPE_NMI && env->svm.nmi_enabled) {
        env->svm.nmi_blocked = true;
    }
    env->old_exception = type == SVM_EVTINJ_TYPE_EXEPT ? x86_exception_in_flight(vector) : -1;
    x86_deliver_event(env, vector, from_instruction, (int)error_code, next_rip,
                      type == SVM_EVTINJ_TYPE_INTR || type == SVM_EVTINJ_TYPE_NMI);
    env->old_exception = -1;
}

static void svm_update_request(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    if (env->svm.irq_pending || env->svm.nmi_pending || env->svm.avic_pending || env->svm.avic_written) {
        cs->interrupt_request |= CPU_INTERRUPT_VIRQ;
    } else {
        cs->interrupt_request &= ~CPU_INTERRUPT_VIRQ;
    }
}

/* Whether an interrupt of the machine gets through to a guest. With
   V_INTR_MASKING the host's interrupt flag at VMRUN decides, and without it
   the guest's (15.21.1); an exit does not wait for the end of an interrupt
   shadow. */
bool svm_interrupt_open(CPUX86State *env)
{
    bool open = (env->hflags2 & HF2_VINTR_MASK) ? (env->hflags2 & HF2_HIF_MASK) != 0 : (env->eflags & IF_MASK) != 0;

    return open && (svm_intercepts(env, SVM_EXIT_INTR) || !(env->hflags & HF_INHIBIT_IRQ_MASK));
}

static bool svm_virtual_gif(CPUX86State *env)
{
    return !env->svm.gif_enabled || env->svm.gif;
}

bool svm_virtual_nmi_ready(CPUX86State *env)
{
    return env->svm.nmi_enabled && env->svm.nmi_pending && !env->svm.nmi_blocked && svm_virtual_gif(env) &&
           !(env->hflags & HF_INHIBIT_IRQ_MASK);
}

bool svm_virtual_interrupt_ready(CPUX86State *env)
{
    bool waits = env->svm.avic ? env->svm.avic_pending
                               : env->svm.irq_pending &&
                                     (env->svm.irq_ignores_tpr || env->svm.irq_priority > env->v_tpr);

    return waits && (env->eflags & IF_MASK) && !(env->hflags & HF_INHIBIT_IRQ_MASK) && svm_virtual_gif(env);
}

/* An IRET lets the next non-maskable interrupt in: the guest's own where it
   has virtual ones. */
void svm_iret(CPUX86State *env)
{
    if (env->svm.nmi_enabled) {
        env->svm.nmi_blocked = false;
    } else {
        env->hflags2 &= ~HF2_NMI_MASK;
    }
}

/* --- The virtual interrupt controller ------------------------------------- */

static uint32_t avic_read(CPUX86State *env, uint32_t offset)
{
    return x86_ldl_phys(env_cpu(env), env->svm.avic_page + offset);
}

static void avic_write(CPUX86State *env, uint32_t offset, uint32_t value)
{
    x86_stl_phys(env_cpu(env), env->svm.avic_page + offset, value);
}

/* The registers with a bit for every vector are eight words, 16 bytes
   apart. */
static void avic_set_vector(CPUX86State *env, hwaddr page, uint32_t base, uint8_t vector, bool set)
{
    CPUState *cs = env_cpu(env);
    hwaddr word = page + base + (vector / 32) * 0x10;
    uint32_t bit = 1U << (vector % 32);
    uint32_t vectors = x86_ldl_phys(cs, word);

    x86_stl_phys(cs, word, set ? (vectors | bit) : (vectors & ~bit));
}

static bool avic_has_vector(CPUX86State *env, uint32_t base, uint8_t vector)
{
    return (avic_read(env, base + (vector / 32) * 0x10) >> (vector % 32)) & 1;
}

static int avic_highest_vector(CPUX86State *env, uint32_t base)
{
    int word;

    for (word = 7; word >= 0; --word) {
        uint32_t vectors = avic_read(env, base + word * 0x10);

        if (vectors) {
            return word * 32 + 31 - clz32(vectors);
        }
    }
    return -1;
}

/* The processor priority of the virtual controller, and whether it lets an
   interrupt of the page in. */
static void avic_evaluate(CPUX86State *env)
{
    uint32_t priority = avic_read(env, AVIC_TPR) & 0xff;
    int serviced = avic_highest_vector(env, AVIC_ISR);
    int requested = avic_highest_vector(env, AVIC_IRR);

    if ((serviced >> 4) > (int)(priority >> 4)) {
        priority = serviced & 0xf0;
    }
    avic_write(env, AVIC_PPR, priority);
    env->svm.avic_pending = (requested >> 4) > (int)(priority >> 4);
    env->svm.avic_vector = (uint8_t)requested;
    svm_update_request(env);
}

static void avic_take_interrupt(CPUX86State *env)
{
    uint8_t vector = env->svm.avic_vector;

    avic_set_vector(env, env->svm.avic_page, AVIC_IRR, vector, false);
    avic_set_vector(env, env->svm.avic_page, AVIC_ISR, vector, true);
    avic_evaluate(env);
    do_interrupt_x86_hardirq(env, vector, 1);
}

void svm_write_tpr(CPUX86State *env, target_ulong value)
{
    env->v_tpr = value & V_TPR_MASK;
    if (env->svm.avic) {
        avic_write(env, AVIC_TPR, env->v_tpr << 4);
        avic_evaluate(env);
    } else if (!(env->hflags2 & HF2_VINTR_MASK)) {
        env->cr[8] = env->v_tpr;
    }
}

static void QEMU_NORETURN avic_refuse_command(CPUX86State *env, uint32_t cause, uint32_t index)
{
    svm_exit(env, SVM_EXIT_AVIC_INCOMPLETE_IPI,
             ((uint64_t)avic_read(env, AVIC_ICR_HIGH) << 32) | avic_read(env, AVIC_ICR_LOW), ((uint64_t)cause << 32) | index);
}

/* The processors of the guest that a logical destination names, by their
   physical identifiers: a bit each in the flat model, and in a cluster a bit
   for each of its four (15.29.5.3). */
static int avic_logical_targets(CPUX86State *env, uint8_t destination, uint8_t *targets)
{
    bool flat = (avic_read(env, AVIC_DFR) >> 28) == DFR_FLAT;
    uint32_t first = flat ? 0 : (destination >> 4) * 4;
    uint32_t members = flat ? destination : (destination & 0xf);
    int count = 0;
    uint32_t i;

    if (!flat && (destination >> 4) >= AVIC_CLUSTERS) {
        avic_refuse_command(env, IPI_INVALID_TARGET, first);
    }
    for (i = 0; i < 8; ++i) {
        uint32_t entry;

        if (!((members >> i) & 1)) {
            continue;
        }
        entry = x86_ldl_phys(env_cpu(env), env->svm.avic_logical + (first + i) * 4);
        if (!(entry & AVIC_LOGICAL_VALID)) {
            avic_refuse_command(env, IPI_INVALID_TARGET, first + i);
        }
        targets[count++] = (uint8_t)entry;
    }
    return count;
}

/*
 * The interrupt command the guest has written: a fixed interrupt, triggered
 * by an edge, is requested in the page of every processor of the guest it is
 * for. The machine has one processor, so the doorbell that tells a processor
 * of it can only be this one's. A target that is not running, or that there
 * is not, is the host's to look after (15.29.6.1).
 */
static void avic_send_interrupt(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    uint32_t command = avic_read(env, AVIC_ICR_LOW);
    uint8_t destination = avic_read(env, AVIC_ICR_HIGH) >> 24;
    uint8_t self = avic_read(env, AVIC_ID) >> 24;
    uint8_t vector = (uint8_t)command;
    uint32_t shorthand = ICR_SHORTHAND(command);
    bool everyone = shorthand > SHORTHAND_SELF || (shorthand == 0 && destination == ICR_BROADCAST);
    uint8_t targets[256];
    int count = 0;
    int not_running = -1;
    int i;

    if ((command & ICR_MESSAGE_TYPE) || (command & ICR_LEVEL_TRIGGERED)) {
        avic_refuse_command(env, IPI_INVALID_TYPE, 0);
    }
    if (vector < 16) {
        avic_refuse_command(env, IPI_INVALID_VECTOR, 0);
    }
    if (shorthand == SHORTHAND_SELF) {
        avic_set_vector(env, env->svm.avic_page, AVIC_TMR, vector, false);
        avic_set_vector(env, env->svm.avic_page, AVIC_IRR, vector, true);
        avic_evaluate(env);
        return;
    }

    if (everyone) {
        for (i = 0; i <= env->svm.avic_last_id; ++i) {
            if ((shorthand != SHORTHAND_OTHERS || i != self) &&
                (x86_ldq_phys(cs, env->svm.avic_physical + i * 8) & AVIC_PHYSICAL_VALID)) {
                targets[count++] = (uint8_t)i;
            }
        }
    } else if (command & ICR_LOGICAL) {
        count = avic_logical_targets(env, destination, targets);
    } else {
        targets[count++] = destination;
    }

    for (i = 0; i < count; ++i) {
        uint64_t entry = x86_ldq_phys(cs, env->svm.avic_physical + targets[i] * 8);

        if (targets[i] > env->svm.avic_last_id || !(entry & AVIC_PHYSICAL_VALID)) {
            avic_refuse_command(env, IPI_INVALID_TARGET, targets[i]);
        }
        if (!svm_address_fits(env, entry & PG_ADDRESS_MASK)) {
            avic_refuse_command(env, IPI_INVALID_BACKING_PAGE, targets[i]);
        }
    }
    for (i = 0; i < count; ++i) {
        uint64_t entry = x86_ldq_phys(cs, env->svm.avic_physical + targets[i] * 8);

        avic_set_vector(env, entry & PG_ADDRESS_MASK, AVIC_TMR, vector, false);
        avic_set_vector(env, entry & PG_ADDRESS_MASK, AVIC_IRR, vector, true);
        if (!(entry & AVIC_PHYSICAL_RUNNING) && not_running < 0) {
            not_running = targets[i];
        }
    }
    avic_evaluate(env);
    if (not_running >= 0) {
        avic_refuse_command(env, IPI_TARGET_NOT_RUNNING, not_running);
    }
}

/* What a write to the page of the guest's controller does, once the
   instruction that made it is over (15.29.3.1). */
static void avic_finish_write(CPUX86State *env)
{
    uint32_t offset = env->svm.avic_offset;
    int serviced;

    env->svm.avic_written = false;
    env->svm.avic_step = false;
    svm_update_request(env);
    switch (offset) {
    case AVIC_TPR:
        env->v_tpr = (avic_read(env, AVIC_TPR) >> 4) & V_TPR_MASK;
        avic_evaluate(env);
        return;
    case AVIC_EOI:
        serviced = avic_highest_vector(env, AVIC_ISR);
        if (serviced >= 0 && avic_has_vector(env, AVIC_TMR, (uint8_t)serviced)) {
            svm_exit(env, SVM_EXIT_AVIC_NOACCEL, AVIC_EXIT_WRITE | offset, (uint64_t)serviced);
        }
        if (serviced >= 0) {
            avic_set_vector(env, env->svm.avic_page, AVIC_ISR, (uint8_t)serviced, false);
        }
        avic_evaluate(env);
        return;
    case AVIC_ICR_LOW:
        avic_send_interrupt(env);
        return;
    default:
        svm_exit(env, SVM_EXIT_AVIC_NOACCEL, AVIC_EXIT_WRITE | offset, 0);
    }
}

typedef enum {
    AVIC_ALLOWED,
    /* The host gets the processor before the access. */
    AVIC_FAULT,
    /* The processor does something, or the host gets it, behind the
       access. */
    AVIC_ACTS,
} AvicAccess;

/* Table 15-22. Where it has no register, the page is memory. */
static AvicAccess avic_access_kind(uint32_t offset, bool write)
{
    if (offset >= AVIC_FIRST_EXTENDED || offset == AVIC_APR || offset == AVIC_TIMER_CURRENT) {
        return AVIC_FAULT;
    }
    if (!write) {
        return AVIC_ALLOWED;
    }
    switch (offset) {
    case AVIC_VERSION:
    case AVIC_PPR:
        return AVIC_FAULT;
    case AVIC_ID:
    case AVIC_TPR:
    case AVIC_EOI:
    case AVIC_REMOTE_READ:
    case AVIC_LDR:
    case AVIC_DFR:
    case AVIC_SPURIOUS:
    case AVIC_ESR:
    case AVIC_ICR_LOW:
    case AVIC_TIMER_INITIAL:
    case AVIC_TIMER_DIVIDE:
        return AVIC_ACTS;
    default:
        if (offset >= AVIC_ISR && offset < AVIC_ESR) {
            return AVIC_FAULT;
        }
        return offset >= AVIC_FIRST_LVT && offset <= AVIC_LAST_LVT ? AVIC_ACTS : AVIC_ALLOWED;
    }
}

/*
 * An access of the guest to the page its interrupt controller is at, which
 * goes to the page behind it whatever frame the nested tables have there.
 * What a write does is done behind its instruction, so the instruction is run
 * again as a block of its own. Nothing of the page is remembered: every
 * access to it comes here.
 */
hwaddr svm_avic_access(CPUState *cs, hwaddr gphys, hwaddr paddr, MMUAccessType access_type, int *prot, int *page_size)
{
    CPUX86State *env = &X86_CPU(cs)->env;
    uint32_t place = (uint32_t)(gphys & 0xff0);
    bool write = access_type == MMU_DATA_STORE;
    AvicAccess kind;

    if ((gphys ^ env->svm.avic_bar) & PG_ADDRESS_MASK) {
        return paddr;
    }

    kind = avic_access_kind(place, write);
    if (kind == AVIC_FAULT) {
        cpu_vmexit(env, SVM_EXIT_AVIC_NOACCEL, (write ? AVIC_EXIT_WRITE : 0) | place, 0, env->retaddr);
    }
    if (kind == AVIC_ACTS && env->retaddr) {
        /* The instruction that writes, for the comparison. */
        cpu_restore_state(cs, env->retaddr, false);
        if (!(env->svm.avic_step && env->eip == env->svm.avic_step_eip)) {
            cpu_restore_state(cs, env->retaddr, true);
            env->svm.avic_step = true;
            env->svm.avic_step_eip = env->eip;
            cs->cflags_next_tb = 1 | curr_cflags();
            cpu_count_insn_again(cs);
            cpu_loop_exit_noexc(cs);
        }
        env->svm.avic_written = true;
        env->svm.avic_offset = place;
        svm_update_request(env);
    }
    *page_size = 1;
    *prot = 1 << access_type;
    return env->svm.avic_page | (gphys & 0xfff);
}

bool svm_request_pending(CPUX86State *env)
{
    return env->svm.avic_written;
}

/* Between two instructions of the guest: what the processor does behind a
   write to the guest's interrupt controller, and the virtual interrupts that
   can be taken. The interrupt of the control block is gone from it once it is
   on its way, and still there where the host asked to be told
   (15.21.4). */
void svm_serve_request(CPUX86State *env)
{
    if (env->svm.avic_written) {
        avic_finish_write(env);
    } else if (svm_virtual_nmi_ready(env)) {
        env->svm.nmi_pending = false;
        env->svm.nmi_blocked = true;
        svm_update_request(env);
        do_interrupt_x86_hardirq(env, EXCP02_NMI, 1);
    } else if (!svm_virtual_interrupt_ready(env)) {
        return;
    } else if (env->svm.avic) {
        avic_take_interrupt(env);
    } else {
        cpu_svm_check_intercept_param(env, SVM_EXIT_VINTR, 0, 0);
        env->svm.irq_pending = false;
        svm_update_request(env);
        do_interrupt_x86_hardirq(env, env->svm.irq_vector, 1);
    }
}

/* --- VMRUN and #VMEXIT ---------------------------------------------------- */

/* The attributes of memory a page attribute table can name: 2 and 3 are
   none. */
static bool svm_pat_fits(uint64_t pat)
{
    int i;

    for (i = 0; i < 8; ++i) {
        uint8_t type = (uint8_t)(pat >> (8 * i));

        if (type > 7 || type == 2 || type == 3) {
            return false;
        }
    }
    return true;
}

/* The four entries a guest in legacy PAE mode has CR3 point at are read when
   it is entered, but for one with nested paging (15.5.1, 15.25.10). */
static bool svm_pdpes_fit(CPUX86State *env, uint64_t cr3)
{
    hwaddr table = cr3 & 0xffffffe0ULL;
    int i;

    for (i = 0; i < 4; ++i) {
        uint64_t entry = x86_ldq_phys(env_cpu(env), table + i * 8);

        if ((entry & PG_PRESENT_MASK) &&
            (entry & (PG_HI_RSVD_MASK | PG_HI_USER_MASK | PG_NX_MASK | PAE_PDPE_RESERVED))) {
            return false;
        }
    }
    return true;
}

static bool svm_guest_state_fits(CPUX86State *env, bool nested)
{
    CPUState *cs = env_cpu(env);
    hwaddr vmcb = env->vm_vmcb;
    uint64_t cr0 = x86_ldq_phys(cs, vmcb + VMCB(save.cr0));
    uint64_t cr3 = x86_ldq_phys(cs, vmcb + VMCB(save.cr3));
    uint64_t cr4 = x86_ldq_phys(cs, vmcb + VMCB(save.cr4));
    uint64_t efer = x86_ldq_phys(cs, vmcb + VMCB(save.efer));
    uint32_t code = x86_lduw_phys(cs, vmcb + VMCB(save.cs.attrib));
    bool long_mode = (efer & MSR_EFER_LME) && (cr0 & CR0_PG_MASK);
    bool code64 = long_mode && (code & (DESC_L_MASK >> 12));

    if (!(efer & MSR_EFER_SVME) || (efer & svm_efer_reserved(env)) || (cr0 >> 32) ||
        ((cr0 & CR0_NW_MASK) && !(cr0 & CR0_CD_MASK)) || (cr4 & ~svm_cr4_bits(env)) ||
        (x86_ldq_phys(cs, vmcb + VMCB(save.dr6)) >> 32) || (x86_ldq_phys(cs, vmcb + VMCB(save.dr7)) >> 32)) {
        return false;
    }
    if (long_mode && (!(cr4 & CR4_PAE_MASK) || !(cr0 & CR0_PE_MASK) || !svm_address_fits(env, cr3) ||
                      (code64 && (code & (DESC_B_MASK >> 12))))) {
        return false;
    }
    if (!long_mode && !nested && (cr0 & CR0_PG_MASK) && (cr4 & CR4_PAE_MASK) && !svm_pdpes_fit(env, cr3)) {
        return false;
    }
    return svm_event_fits(x86_ldl_phys(cs, vmcb + VMCB(control.event_inj)), code64);
}

static bool svm_controls_fit(CPUX86State *env, bool nested)
{
    CPUState *cs = env_cpu(env);
    hwaddr vmcb = env->vm_vmcb;
    uint32_t int_ctl = x86_ldl_phys(cs, vmcb + VMCB(control.int_ctl));
    uint32_t interrupts = x86_ldl_phys(cs, vmcb + VMCB(control.intercepts[SVM_EXIT_INTR / 32]));
    uint32_t instructions = x86_ldl_phys(cs, vmcb + VMCB(control.intercepts[SVM_EXIT_VMRUN / 32]));
    uint64_t io_map = x86_ldq_phys(cs, vmcb + VMCB(control.iopm_base_pa)) & TARGET_PAGE_MASK;
    uint64_t msr_map = x86_ldq_phys(cs, vmcb + VMCB(control.msrpm_base_pa)) & TARGET_PAGE_MASK;

    if (!(instructions & 1) || !x86_ldl_phys(cs, vmcb + VMCB(control.asid)) || !svm_address_fits(env, io_map + 0x2fff) ||
        !svm_address_fits(env, msr_map + 0x1fff)) {
        return false;
    }
    if (nested) {
        uint64_t root = x86_ldq_phys(cs, vmcb + VMCB(control.nested_cr3));

        if (!(env->cr[0] & CR0_PG_MASK) || !svm_pat_fits(x86_ldq_phys(cs, vmcb + VMCB(save.g_pat))) ||
            !((env->hflags & HF_LMA_MASK) ? svm_address_fits(env, root) : !(root >> 32))) {
            return false;
        }
    }
    if ((int_ctl & V_AVIC_ENABLE_MASK) &&
        (!nested || !svm_address_fits(env, x86_ldq_phys(cs, vmcb + VMCB(control.avic_backing_page))) ||
         !svm_address_fits(env, x86_ldq_phys(cs, vmcb + VMCB(control.avic_logical_table))) ||
         !svm_address_fits(env, x86_ldq_phys(cs, vmcb + VMCB(control.avic_physical_table))) ||
         (x86_ldl_phys(cs, vmcb + VMCB(control.avic_physical_table)) & 0xff) > AVIC_LAST_PHYSICAL_ID)) {
        return false;
    }
    /* Virtual non-maskable interrupts are for a host that takes the
       machine's. */
    return !(int_ctl & V_NMI_ENABLE_MASK) || (interrupts & (1U << (SVM_EXIT_NMI % 32)));
}

static void svm_load_controls(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    hwaddr vmcb = env->vm_vmcb;
    uint32_t int_ctl = x86_ldl_phys(cs, vmcb + VMCB(control.int_ctl));
    uint64_t nested_ctl = x86_ldq_phys(cs, vmcb + VMCB(control.nested_ctl));
    uint64_t extensions = x86_ldq_phys(cs, vmcb + VMCB(control.extensions));
    int i;

    for (i = 0; i < ARRAY_SIZE(env->svm.intercepts); ++i) {
        env->svm.intercepts[i] = x86_ldl_phys(cs, vmcb + VMCB(control.intercepts) + i * 4);
    }
    env->svm.io_map = x86_ldq_phys(cs, vmcb + VMCB(control.iopm_base_pa)) & TARGET_PAGE_MASK;
    env->svm.msr_map = x86_ldq_phys(cs, vmcb + VMCB(control.msrpm_base_pa)) & TARGET_PAGE_MASK;
    env->tsc_offset = x86_ldq_phys(cs, vmcb + VMCB(control.tsc_offset));
    env->svm.pause_threshold = x86_lduw_phys(cs, vmcb + VMCB(control.pause_filter_threshold));
    env->svm.pause_filter = x86_lduw_phys(cs, vmcb + VMCB(control.pause_filter_count));
    env->svm.pause_count = env->svm.pause_filter;

    if (nested_ctl & SVM_NPT_ENABLED) {
        env->nested_cr3 = x86_ldq_phys(cs, vmcb + VMCB(control.nested_cr3));
        env->nested_pg_mode = svm_paging_mode(env);
        env->svm.guest_execute_trap = (nested_ctl & SVM_NPT_GMET) != 0;
        env->hflags2 |= HF2_NPT_MASK;
    }
    env->svm.virtual_lbr = (extensions & SVM_VIRTUAL_LBR) != 0;
    env->svm.virtual_vmload = (extensions & SVM_VIRTUAL_VMLOAD) != 0;

    env->v_tpr = int_ctl & V_TPR_MASK;
    env->hflags2 &= ~(HF2_HIF_MASK | HF2_VINTR_MASK);
    if (int_ctl & V_INTR_MASKING_MASK) {
        env->hflags2 |= HF2_VINTR_MASK;
        if (env->eflags & IF_MASK) {
            env->hflags2 |= HF2_HIF_MASK;
        }
    }
    env->svm.gif_enabled = (int_ctl & V_GIF_ENABLE_MASK) != 0;
    env->svm.gif = (int_ctl & V_GIF_MASK) != 0;
    env->svm.nmi_enabled = (int_ctl & V_NMI_ENABLE_MASK) != 0;
    env->svm.nmi_pending = env->svm.nmi_enabled && (int_ctl & V_NMI_PENDING_MASK);
    env->svm.nmi_blocked = env->svm.nmi_enabled && (int_ctl & V_NMI_BLOCKED_MASK);
    env->svm.avic = (int_ctl & V_AVIC_ENABLE_MASK) != 0;
    if (env->svm.avic) {
        uint64_t physical = x86_ldq_phys(cs, vmcb + VMCB(control.avic_physical_table));

        env->svm.avic_bar = x86_ldq_phys(cs, vmcb + VMCB(control.avic_bar)) & PG_ADDRESS_MASK;
        env->svm.avic_page = x86_ldq_phys(cs, vmcb + VMCB(control.avic_backing_page)) & PG_ADDRESS_MASK;
        env->svm.avic_logical = x86_ldq_phys(cs, vmcb + VMCB(control.avic_logical_table)) & PG_ADDRESS_MASK;
        env->svm.avic_physical = physical & PG_ADDRESS_MASK;
        env->svm.avic_last_id = (uint8_t)physical;
        avic_evaluate(env);
    } else {
        env->svm.irq_pending = (int_ctl & V_IRQ_MASK) != 0;
        env->svm.irq_ignores_tpr = (int_ctl & V_IGN_TPR_MASK) != 0;
        env->svm.irq_priority = (int_ctl & V_INTR_PRIO_MASK) >> V_INTR_PRIO_SHIFT;
        env->svm.irq_vector = (uint8_t)x86_ldl_phys(cs, vmcb + VMCB(control.int_vector));
        svm_update_request(env);
    }
}

/* An instruction pointer that nothing can be fetched from is no illegal state.
   It is the first exception of what runs there (15.5.1, 15.6). */
static bool svm_rip_fits(CPUX86State *env)
{
    if (env->hflags & HF_CS64_MASK) {
        return env->eip == svm_canonical(env->eip);
    }
    return env->eip <= env->segs[R_CS].limit;
}

static bool svm_pages_by_pae(CPUX86State *env)
{
    return !(env->hflags & HF_LMA_MASK) && (env->cr[0] & CR0_PG_MASK) && (env->cr[4] & CR4_PAE_MASK);
}

/* The processor is the host's again (15.6): interrupts of every kind are held
   back, the intercepts are gone, and the breakpoints are off. VMRUN is one
   instruction to the host, which has its trap behind it where the host steps
   through its code. */
static void svm_enter_host(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    hwaddr area = env->vm_hsave;

    env->hflags &= ~(HF_GUEST_MASK | HF_INHIBIT_IRQ_MASK);
    env->hflags2 &= ~(HF2_GIF_MASK | HF2_HIF_MASK | HF2_VINTR_MASK | HF2_NPT_MASK);
    env->tsc_offset = 0;
    env->monitor_armed = false;
    memset(&env->svm, 0, sizeof(env->svm));
    cs->interrupt_request &= ~CPU_INTERRUPT_VIRQ;
    cs->halted = 0;

    svm_load_state(env, area, (uint32_t)x86_ldq_phys(cs, area + VMCB(save.cr0)) | CR0_PE_MASK,
                   (uint32_t)x86_ldq_phys(cs, area + VMCB(save.rflags)) & ~(VM_MASK | RF_MASK), 0);
    cpu_x86_update_dr7(env, DR7_FIXED_1);

    env->error_code = 0;
    env->exception_is_int = 0;
    env->exception_next_eip = env->eip;
    cs->exception_index = -1;
    if (svm_pages_by_pae(env) && !svm_pdpes_fit(env, env->cr[3])) {
        x86_shut_down(env);
        cs->exception_index = EXCP_HLT;
    } else if ((env->eflags & TF_MASK) && !(env->debugctl & DEBUGCTL_BTF)) {
        env->dr[6] |= DR6_BS;
        cs->exception_index = EXCP01_DB;
    } else if (!svm_rip_fits(env)) {
        cs->exception_index = EXCP0D_GPF;
    }
}

/* What the control block has of an exit. EVENTINJ has been taken, whatever
   came of it. */
static void svm_write_exit(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    hwaddr vmcb = env->vm_vmcb;
    int i;

    x86_stq_phys(cs, vmcb + VMCB(control.exit_code), env->svm.exit_code);
    x86_stq_phys(cs, vmcb + VMCB(control.exit_info_1), env->svm.exit_info_1);
    x86_stq_phys(cs, vmcb + VMCB(control.exit_info_2), env->svm.exit_info_2);
    x86_stl_phys(cs, vmcb + VMCB(control.exit_int_info), env->svm.event);
    x86_stl_phys(cs, vmcb + VMCB(control.exit_int_info_err), env->svm.event_error);
    x86_stl_phys(cs, vmcb + VMCB(control.event_inj), 0);
    x86_stq_phys(cs, vmcb + VMCB(control.next_rip), env->svm.exit_next_rip);
    x86_stb_phys(cs, vmcb + VMCB(control.insn_bytes_fetched), env->svm.exit_insn_count);
    for (i = 0; i < env->svm.exit_insn_count; ++i) {
        x86_stb_phys(cs, vmcb + VMCB(control.insn_bytes) + i, env->svm.exit_insn_bytes[i]);
    }
}

void do_vmexit(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    hwaddr vmcb = env->vm_vmcb;
    uint32_t int_ctl = x86_ldl_phys(cs, vmcb + VMCB(control.int_ctl));

    svm_save_state(env, vmcb, env->eip);
    x86_stq_phys(cs, vmcb + VMCB(save.cr2), env->cr[2]);
    x86_stq_phys(cs, vmcb + VMCB(save.dr6), env->dr[6]);
    x86_stq_phys(cs, vmcb + VMCB(save.dr7), env->dr[7]);
    x86_stb_phys(cs, vmcb + VMCB(save.cpl), env->hflags & HF_CPL_MASK);
    if (env->hflags2 & HF2_NPT_MASK) {
        x86_stq_phys(cs, vmcb + VMCB(save.g_pat), env->pat);
        env->pat = x86_ldq_phys(cs, env->vm_hsave + VMCB(save.g_pat));
    }
    if (env->svm.virtual_lbr) {
        svm_save_lbr(env, vmcb);
        svm_load_lbr(env, env->vm_hsave);
    }

    int_ctl = (int_ctl & ~V_TPR_MASK) | env->v_tpr;
    if (!env->svm.avic) {
        int_ctl = (int_ctl & ~V_IRQ_MASK) | (env->svm.irq_pending ? V_IRQ_MASK : 0);
    }
    if (env->svm.gif_enabled) {
        int_ctl = (int_ctl & ~V_GIF_MASK) | (env->svm.gif ? V_GIF_MASK : 0);
    }
    if (env->svm.nmi_enabled) {
        int_ctl = (int_ctl & ~(V_NMI_PENDING_MASK | V_NMI_BLOCKED_MASK)) | (env->svm.nmi_pending ? V_NMI_PENDING_MASK : 0) |
                  (env->svm.nmi_blocked ? V_NMI_BLOCKED_MASK : 0);
    }
    x86_stl_phys(cs, vmcb + VMCB(control.int_ctl), int_ctl);
    x86_stl_phys(cs, vmcb + VMCB(control.int_state),
                 ((env->hflags & HF_INHIBIT_IRQ_MASK) ? SVM_INTERRUPT_SHADOW_MASK : 0) |
                     ((env->eflags & IF_MASK) ? SVM_GUEST_INTERRUPT_MASK : 0));

    svm_write_exit(env);
    svm_enter_host(env);
}

/* The page rAX names: within what the processor can address, and at the
   beginning of a page. */
static hwaddr svm_operand(CPUX86State *env, int aflag, uintptr_t retaddr)
{
    hwaddr address = aflag == 2 ? env->regs[R_EAX] : aflag == 1 ? (uint32_t)env->regs[R_EAX] : (uint16_t)env->regs[R_EAX];

    if ((address & ~TARGET_PAGE_MASK) || !svm_address_fits(env, address)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    return address;
}

void helper_vmrun(CPUX86State *env, int aflag, int next_eip_addend)
{
    CPUState *cs = env_cpu(env);
    hwaddr vmcb = svm_operand(env, aflag, GETPC());
    bool nested;
    uint32_t cr0, eflags, int_state, event;
    uint64_t next_rip;
    int cpl;

    cpu_svm_check_intercept_param(env, SVM_EXIT_VMRUN, 0, GETPC());

    env->vm_vmcb = vmcb;
    svm_save_state(env, env->vm_hsave, env->eip + next_eip_addend);
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    env->monitor_armed = false;
    memset(&env->svm, 0, sizeof(env->svm));

    nested = x86_ldq_phys(cs, vmcb + VMCB(control.nested_ctl)) & SVM_NPT_ENABLED;
    if (!svm_controls_fit(env, nested) || !svm_guest_state_fits(env, nested)) {
        env->svm.exit_code = SVM_EXIT_INVALID;
        svm_write_exit(env);
        svm_enter_host(env);
        if (cs->exception_index >= 0) {
            cpu_loop_exit(cs);
        }
        return;
    }

    cr0 = (uint32_t)x86_ldq_phys(cs, vmcb + VMCB(save.cr0));
    eflags = (uint32_t)x86_ldq_phys(cs, vmcb + VMCB(save.rflags));
    int_state = x86_ldl_phys(cs, vmcb + VMCB(control.int_state));
    event = x86_ldl_phys(cs, vmcb + VMCB(control.event_inj));
    next_rip = x86_ldq_phys(cs, vmcb + VMCB(control.next_rip));
    cpl = !(cr0 & CR0_PE_MASK) ? 0 : (eflags & VM_MASK) ? 3 : x86_ldub_phys(cs, vmcb + VMCB(save.cpl)) & 3;

    svm_load_controls(env);
    if (nested) {
        x86_stq_phys(cs, env->vm_hsave + VMCB(save.g_pat), env->pat);
        env->pat = x86_ldq_phys(cs, vmcb + VMCB(save.g_pat));
    }
    if (env->svm.virtual_lbr) {
        svm_save_lbr(env, env->vm_hsave);
        svm_load_lbr(env, vmcb);
    }
    svm_load_state(env, vmcb, cr0, eflags, cpl);
    env->hflags |= HF_GUEST_MASK;
    env->hflags2 |= HF2_GIF_MASK;
    env->cr[2] = x86_ldq_phys(cs, vmcb + VMCB(save.cr2));
    env->dr[6] = x86_ldq_phys(cs, vmcb + VMCB(save.dr6)) | DR6_FIXED_1;
    cpu_x86_update_dr7(env, (uint32_t)x86_ldq_phys(cs, vmcb + VMCB(save.dr7)));
    if (int_state & SVM_INTERRUPT_SHADOW_MASK) {
        env->hflags |= HF_INHIBIT_IRQ_MASK;
    }
    if (event & SVM_EVTINJ_VALID) {
        svm_inject_event(env, event, x86_ldl_phys(cs, vmcb + VMCB(control.event_inj_err)), next_rip);
    }
    if (!svm_rip_fits(env)) {
        raise_exception_err(env, EXCP0D_GPF, 0);
    }
}

/* --- The other instructions ----------------------------------------------- */

void helper_vmmcall(CPUX86State *env)
{
    cpu_svm_check_intercept_param(env, SVM_EXIT_VMMCALL, 0, GETPC());
    raise_exception_ra(env, EXCP06_ILLOP, GETPC());
}

/*
 * The control block VMLOAD and VMSAVE are for. A guest whose host has given
 * it the two names one by a guest physical address, which the nested tables
 * lead on; without nested paging, or from a host that is not in long mode,
 * there is no such gift and the instruction comes out (15.33.1).
 */
static hwaddr svm_additional_state(CPUX86State *env, int aflag, uint32_t exit_code, uintptr_t retaddr)
{
    hwaddr address = svm_operand(env, aflag, retaddr);
    int prot = PAGE_READ | PAGE_WRITE;

    cpu_svm_check_intercept_param(env, exit_code, 0, retaddr);
    if (!svm_in_guest(env) || !env->svm.virtual_vmload) {
        return address;
    }
    if (!(env->hflags2 & HF2_NPT_MASK) || !(env->nested_pg_mode & SVM_NPT_LMA)) {
        cpu_vmexit(env, exit_code, 0, 0, retaddr);
    }
    env->retaddr = retaddr;
    env->svm.fetches = false;
    env->svm.from_user = false;
    return svm_nested_address(env_cpu(env), address, exit_code == SVM_EXIT_VMSAVE ? MMU_DATA_STORE : MMU_DATA_LOAD, &prot);
}

void helper_vmload(CPUX86State *env, int aflag)
{
    CPUState *cs = env_cpu(env);
    hwaddr addr = svm_additional_state(env, aflag, SVM_EXIT_VMLOAD, GETPC());

    svm_load_seg(env, addr + VMCB(save.fs), &env->segs[R_FS]);
    svm_load_seg(env, addr + VMCB(save.gs), &env->segs[R_GS]);
    svm_load_seg(env, addr + VMCB(save.tr), &env->tr);
    svm_load_seg(env, addr + VMCB(save.ldtr), &env->ldt);

#ifdef TARGET_X86_64
    env->kernelgsbase = svm_canonical(x86_ldq_phys(cs, addr + VMCB(save.kernel_gs_base)));
    env->lstar = x86_ldq_phys(cs, addr + VMCB(save.lstar));
    env->cstar = x86_ldq_phys(cs, addr + VMCB(save.cstar));
    env->fmask = x86_ldq_phys(cs, addr + VMCB(save.sfmask));
#endif
    env->star = x86_ldq_phys(cs, addr + VMCB(save.star));
    env->sysenter_cs = x86_ldq_phys(cs, addr + VMCB(save.sysenter_cs));
    env->sysenter_esp = x86_ldq_phys(cs, addr + VMCB(save.sysenter_esp));
    env->sysenter_eip = x86_ldq_phys(cs, addr + VMCB(save.sysenter_eip));
}

void helper_vmsave(CPUX86State *env, int aflag)
{
    CPUState *cs = env_cpu(env);
    hwaddr addr = svm_additional_state(env, aflag, SVM_EXIT_VMSAVE, GETPC());

    svm_save_seg(env, addr + VMCB(save.fs), &env->segs[R_FS]);
    svm_save_seg(env, addr + VMCB(save.gs), &env->segs[R_GS]);
    svm_save_seg(env, addr + VMCB(save.tr), &env->tr);
    svm_save_seg(env, addr + VMCB(save.ldtr), &env->ldt);

#ifdef TARGET_X86_64
    x86_stq_phys(cs, addr + VMCB(save.kernel_gs_base), env->kernelgsbase);
    x86_stq_phys(cs, addr + VMCB(save.lstar), env->lstar);
    x86_stq_phys(cs, addr + VMCB(save.cstar), env->cstar);
    x86_stq_phys(cs, addr + VMCB(save.sfmask), env->fmask);
#endif
    x86_stq_phys(cs, addr + VMCB(save.star), env->star);
    x86_stq_phys(cs, addr + VMCB(save.sysenter_cs), env->sysenter_cs);
    x86_stq_phys(cs, addr + VMCB(save.sysenter_esp), env->sysenter_esp);
    x86_stq_phys(cs, addr + VMCB(save.sysenter_eip), env->sysenter_eip);
}

/* The flag of a guest that has one of its own holds back the guest's virtual
   interrupts, and leaves the processor's as it is (15.33.2). */
static void svm_set_gif(CPUX86State *env, bool set)
{
    if (svm_in_guest(env) && env->svm.gif_enabled) {
        env->svm.gif = set;
    } else {
        env->hflags2 = set ? (env->hflags2 | HF2_GIF_MASK) : (env->hflags2 & ~HF2_GIF_MASK);
        x86_renew_breakpoints(env);
    }
}

void helper_stgi(CPUX86State *env)
{
    cpu_svm_check_intercept_param(env, SVM_EXIT_STGI, 0, GETPC());
    svm_set_gif(env, true);
}

void helper_clgi(CPUX86State *env)
{
    cpu_svm_check_intercept_param(env, SVM_EXIT_CLGI, 0, GETPC());
    svm_set_gif(env, false);
}

/*
 * SKINIT: the processor begins anew, in protected mode with flat segments of
 * 32 bits and without paging, at the entry point the secure loader has in its
 * first word, with every interrupt held back. The loader's image is not told
 * to a TPM (15.27.6).
 */
void helper_skinit(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    uint32_t block = (uint32_t)env->regs[R_EAX] & ~(uint32_t)(SECURE_LOADER_BLOCK - 1);
    int interrupts = cs->interrupt_request;
    uint32_t segment = DESC_P_MASK | DESC_S_MASK | DESC_A_MASK | DESC_G_MASK | DESC_B_MASK;

    cpu_svm_check_intercept_param(env, SVM_EXIT_SKINIT, 0, GETPC());

    do_cpu_init(env_archcpu(env));
    cs->interrupt_request = interrupts;
    cpu_x86_update_cr0(env, env->cr[0] | CR0_PE_MASK);
    cpu_load_efer(env, 0);
    cpu_x86_load_seg_cache(env, R_CS, 0x08, 0, 0xffffffff, segment | DESC_CS_MASK | DESC_R_MASK);
    cpu_x86_load_seg_cache(env, R_SS, 0x10, 0, 0xffffffff, segment | DESC_W_MASK);
    env->vm_cr |= SVM_VM_CR_DPD | SVM_VM_CR_R_INIT | SVM_VM_CR_DIS_A20M;
    env->hflags2 &= ~HF2_GIF_MASK;
    env->regs[R_EAX] = block;
    env->regs[R_ESP] = block + SECURE_LOADER_BLOCK;
    env->eip = block + x86_lduw_phys(cs, block);
    cpu_loop_exit_noexc(cs);
}

/* What the processor remembers of translations is of the address space that
   runs, and what of another could be thrown away is not there. */
void helper_invlpga(CPUX86State *env, int aflag)
{
    target_ulong addr = aflag == 2 ? env->regs[R_EAX] : aflag == 1 ? (uint32_t)env->regs[R_EAX] : (uint16_t)env->regs[R_EAX];

    cpu_svm_check_intercept_param(env, SVM_EXIT_INVLPGA, 0, GETPC());
    tlb_flush_page(env_cpu(env), addr);
}

/* --- MONITOR and MWAIT ---------------------------------------------------- */

/* MONITOR arms the processor for a store to the line of an address, which is
   seen here by what the line has when MWAIT looks: nothing but the processor
   itself and the devices can have written it. */
void helper_svm_monitor(CPUX86State *env, target_ulong address)
{
    CPUState *cs = env_cpu(env);
    hwaddr physical;
    int i;

    env->monitor_armed = svm_peek(env, address, MMU_DATA_LOAD, &physical);
    if (!env->monitor_armed) {
        return;
    }
    env->monitor_line = physical & ~(hwaddr)(SVM_MONITOR_LINE - 1);
    for (i = 0; i < ARRAY_SIZE(env->monitor_words); ++i) {
        env->monitor_words[i] = x86_ldq_phys(cs, env->monitor_line + i * 8);
    }
}

bool svm_monitor_waits(CPUX86State *env)
{
    int i;

    for (i = 0; env->monitor_armed && i < ARRAY_SIZE(env->monitor_words); ++i) {
        env->monitor_armed = x86_ldq_phys(env_cpu(env), env->monitor_line + i * 8) == env->monitor_words[i];
    }
    return env->monitor_armed;
}

/* --- The model specific registers ----------------------------------------- */

/* The time stamp counter as what runs reads it: a guest's is the processor's
   by the ratio its host has set, and then with the host's offset
   (15.30.5). */
static uint64_t svm_by_ratio(CPUX86State *env, uint64_t counter)
{
    uint64_t low, high;

    if (!svm_in_guest(env)) {
        return counter;
    }
    mulu64(&low, &high, counter, env->tsc_ratio);
    return (low >> 32) | (high << 32);
}

uint64_t svm_time_stamp(CPUX86State *env, uint64_t counter)
{
    return svm_by_ratio(env, counter) + env->tsc_offset;
}

void x86_begin_idle(CPUX86State *env)
{
    if (cpu_has_svm(env)) {
        env->idle = true;
        env->idle_since = svm_processor_time(env);
    }
}

void x86_end_idle(CPUX86State *env)
{
    if (env->idle) {
        env->idle = false;
        env->idle_time += svm_processor_time(env) - env->idle_since;
    }
}

/* The clocks of the state C0, which MPERF counts at the frequency of P0 and
   APERF at the one the processor runs at. Here they are the same (17.3). */
static uint64_t svm_clocks_awake(CPUX86State *env)
{
    return svm_processor_time(env) - env->idle_time;
}

/* What ECX names besides the two is 0. */
void helper_rdpru(CPUX86State *env)
{
    uint32_t index = (uint32_t)env->regs[R_ECX];
    uint64_t value = 0;

    if ((env->cr[4] & CR4_TSD_MASK) && (env->hflags & HF_CPL_MASK)) {
        raise_exception_ra(env, EXCP06_ILLOP, GETPC());
    }
    cpu_svm_check_intercept_param(env, SVM_EXIT_RDPRU, 0, GETPC());
    if (index <= SVM_RDPRU_LAST) {
        value = svm_clocks_awake(env) + (index ? env->aperf_offset : env->mperf_offset);
    }
    env->regs[R_EAX] = (uint32_t)value;
    env->regs[R_EDX] = (uint32_t)(value >> 32);
}

bool svm_read_msr(CPUX86State *env, uint32_t index, uint64_t *value, uintptr_t retaddr)
{
    if (!cpu_has_svm(env)) {
        return false;
    }
    switch (index) {
    case MSR_VM_CR:
        *value = env->vm_cr;
        return true;
    case MSR_IGNNE:
        *value = (env->hflags2 & HF2_IGNNE_MASK) ? 1 : 0;
        return true;
    case MSR_SVM_KEY:
        *value = 0;
        return true;
    case MSR_TSC_RATIO:
        *value = env->tsc_ratio;
        return true;
    case MSR_IA32_MPERF:
        *value = svm_by_ratio(env, svm_clocks_awake(env) + env->mperf_offset);
        return true;
    case MSR_IA32_APERF:
        *value = svm_clocks_awake(env) + env->aperf_offset;
        return true;
    case MSR_MPERF_READ_ONLY:
        *value = svm_by_ratio(env, svm_clocks_awake(env));
        return true;
    case MSR_APERF_READ_ONLY:
        *value = svm_clocks_awake(env);
        return true;
    case MSR_DEBUGCTL:
        *value = env->debugctl;
        return true;
    case MSR_LAST_BRANCH_FROM:
        *value = env->last_branch_from;
        return true;
    case MSR_LAST_BRANCH_TO:
        *value = env->last_branch_to;
        return true;
    case MSR_LAST_INT_FROM:
        *value = env->last_int_from;
        return true;
    case MSR_LAST_INT_TO:
        *value = env->last_int_to;
        return true;
    /* The two can be written only. */
    case MSR_SMM_CTL:
    case MSR_AVIC_DOORBELL:
        if (!env->uc->msr_access_from_host) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
        }
        *value = 0;
        return true;
    default:
        return false;
    }
}

/* SVMDIS and LOCK stay as they are under a lock, and SVM cannot be disabled
   while it is on (15.30.1). */
static bool svm_write_vm_cr(CPUX86State *env, uint64_t value)
{
    uint64_t locked = SVM_VM_CR_LOCK | SVM_VM_CR_SVMDIS;

    if ((value >> 5) || ((value & SVM_VM_CR_SVMDIS) && (env->efer & MSR_EFER_SVME))) {
        return false;
    }
    env->vm_cr = (env->vm_cr & SVM_VM_CR_LOCK) ? (env->vm_cr & locked) | (value & ~locked) : value;
    return true;
}

/* The key is taken while the lock is open, and opens it when it comes again
   (15.31.1). */
static void svm_write_key(CPUX86State *env, uint64_t value)
{
    if (!(env->vm_cr & SVM_VM_CR_LOCK)) {
        env->svm_key = value;
    } else if (value && value == env->svm_key) {
        env->vm_cr &= ~SVM_VM_CR_LOCK;
    }
}

bool svm_write_msr(CPUX86State *env, uint32_t index, uint64_t value, uintptr_t retaddr)
{
    bool fits = true;

    if (!cpu_has_svm(env)) {
        return false;
    }
    switch (index) {
    case MSR_VM_CR:
        fits = svm_write_vm_cr(env, value);
        break;
    case MSR_IGNNE:
        fits = !(value >> 1);
        if (fits) {
            env->hflags2 = value ? (env->hflags2 | HF2_IGNNE_MASK) : (env->hflags2 & ~HF2_IGNNE_MASK);
        }
        break;
    case MSR_SMM_CTL:
        fits = !(value >> 5);
        if (fits && (value & 1)) {
            env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_SMI;
        }
        break;
    case MSR_VM_HSAVE_PA:
        fits = !(value & ~TARGET_PAGE_MASK) && svm_address_fits(env, value);
        if (fits) {
            env->vm_hsave = value;
        }
        break;
    case MSR_SVM_KEY:
        svm_write_key(env, value);
        break;
    /* The doorbell of a processor. The guest of this one has its interrupt
       controller looked at; without a guest the next VMRUN does that. */
    case MSR_AVIC_DOORBELL:
        fits = !(value >> 8);
        if (fits && value == env_archcpu(env)->apic_id && svm_in_guest(env) && env->svm.avic) {
            avic_evaluate(env);
        }
        break;
    case MSR_TSC_RATIO:
        fits = !(value >> 40);
        if (fits) {
            env->tsc_ratio = value;
        }
        break;
    case MSR_IA32_MPERF:
        env->mperf_offset = value - svm_clocks_awake(env);
        break;
    case MSR_IA32_APERF:
        env->aperf_offset = value - svm_clocks_awake(env);
        break;
    case MSR_MPERF_READ_ONLY:
    case MSR_APERF_READ_ONLY:
        fits = false;
        break;
    case MSR_DEBUGCTL:
        fits = !(value >> 6);
        if (fits) {
            svm_update_debugctl(env, value);
        }
        break;
    case MSR_LAST_BRANCH_FROM:
    case MSR_LAST_BRANCH_TO:
    case MSR_LAST_INT_FROM:
    case MSR_LAST_INT_TO:
        fits = false;
        break;
    default:
        return false;
    }
    if (!fits && !env->uc->msr_access_from_host) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    return true;
}

/* An interrupt or an exception is a transfer of control that is recorded as
   branches are: the last branch before it is kept, but by a debug or a
   machine check exception, and the first of these ends the recording and the
   steps from branch to branch (13.1.6). An interrupt that has the vector of
   one of them is not that exception. */
void x86_record_interrupt(CPUX86State *env, int vector, bool exception,
                          target_ulong from)
{
    if (exception && vector == EXCP01_DB) {
        svm_update_debugctl(env, env->debugctl & ~(DEBUGCTL_LBR | DEBUGCTL_BTF));
        return;
    }
    if (!(env->hflags & HF_LBR_MASK)) {
        return;
    }
    if (!exception || vector != EXCP12_MCHK) {
        env->last_int_from = env->last_branch_from;
        env->last_int_to = env->last_branch_to;
    }
    env->last_branch_from = from;
    env->last_branch_to = env->eip;
}
