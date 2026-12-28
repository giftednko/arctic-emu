/*
 * Sogen: Intel's VMX for the emulated x86 processor.
 *
 * The processor enters VMX operation with VMXON, keeps a current virtual
 * machine control structure, runs a guest from it (VMLAUNCH, VMRESUME) and
 * comes back to the host at a VM exit. What is here follows the Intel 64 and
 * IA-32 Architectures Software Developer's Manual, volume 3, chapters 23 to
 * 30; what the processor does not have is not in its capability registers
 * (vmx_checks.c).
 *
 * A guest runs with HF_GUEST_MASK set, as an SVM guest does, so that the
 * translator's intercept checks are in its code; env->vmx.guest says which
 * of the two it is.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "sysemu/sysemu.h"
#include "uc_priv.h"
#include "vmx_internal.h"

#define ARITHMETIC_FLAGS (CC_C | CC_P | CC_A | CC_Z | CC_S | CC_O)

/*
 * An embedder may run the processor in long mode without paging, which no
 * processor can be in, and show CR0 with paging on (helper_read_crN). A
 * hypervisor there writes CR0 into its control structure as it reads it, and
 * the processor stays as the embedder has it.
 */
bool vmx_flat(CPUX86State *env)
{
    return (env->hflags & HF_LMA_MASK) && !(env->cr[0] & CR0_PG_MASK);
}

static uint64_t vmx_shown_cr0(CPUX86State *env)
{
    return env->cr[0] | (vmx_flat(env) ? CR0_PG_MASK : 0);
}

static const int segment_order[6] = {R_ES, R_CS, R_SS, R_DS, R_FS, R_GS};

/* --- The control structure ------------------------------------------------ */

/*
 * A field's place in the structure. The encoding names the width, the kind
 * and an index; each of the 16 groups of a width and a kind has its part of
 * the page. Whether the processor has the field is for vmcs_has_field.
 */
static hwaddr vmcs_offset(uint32_t field)
{
    uint32_t index = (field >> 1) & 0x1FF;
    uint32_t group = ((field >> 13) & 3) * 4 + ((field >> 10) & 3);

    return VMCS_FIELDS + group * VMCS_GROUP_SIZE + index * 8 + ((field & 1) ? 4 : 0);
}

static uint64_t vmcs_get_at(CPUX86State *env, hwaddr structure, uint32_t field)
{
    CPUState *cs = env_cpu(env);
    hwaddr address = structure + vmcs_offset(field);

    switch ((field >> 13) & 3) {
    case 0:
        return x86_lduw_phys(cs, address);
    case 2:
        return x86_ldl_phys(cs, address);
    case 1:
        return (field & 1) ? x86_ldl_phys(cs, address) : x86_ldq_phys(cs, address);
    default:
        return x86_ldq_phys(cs, address);
    }
}

uint64_t vmcs_get(CPUX86State *env, uint32_t field)
{
    return vmcs_get_at(env, env->vmx.vmcs, field);
}

static void vmcs_set_at(CPUX86State *env, hwaddr structure, uint32_t field, uint64_t value)
{
    CPUState *cs = env_cpu(env);
    hwaddr address = structure + vmcs_offset(field);

    switch ((field >> 13) & 3) {
    case 0:
        x86_stw_phys(cs, address, (uint16_t)value);
        break;
    case 2:
        x86_stl_phys(cs, address, (uint32_t)value);
        break;
    case 1:
        if (field & 1) {
            x86_stl_phys(cs, address, (uint32_t)value);
        } else {
            x86_stq_phys(cs, address, value);
        }
        break;
    default:
        x86_stq_phys(cs, address, value);
        break;
    }
}

static void vmcs_set(CPUX86State *env, uint32_t field, uint64_t value)
{
    vmcs_set_at(env, env->vmx.vmcs, field, value);
}

/* --- What an instruction of VMX leaves in the flags ----------------------- */

static void vmx_flags(CPUX86State *env, uint32_t set)
{
    CC_SRC = (cpu_cc_compute_all(env, CC_OP) & ~ARITHMETIC_FLAGS) | set;
    CC_OP = CC_OP_EFLAGS;
}

static void vmx_succeed(CPUX86State *env)
{
    vmx_flags(env, 0);
}

static void vmx_fail(CPUX86State *env, uint32_t error)
{
    if (env->vmx.vmcs == VMCS_NONE) {
        vmx_flags(env, CC_C);
        return;
    }
    vmx_flags(env, CC_Z);
    vmcs_set(env, F_INSTRUCTION_ERROR, error);
}

/* --- The exit to the host -------------------------------------------------- */

static void QEMU_NORETURN vmx_leave(CPUX86State *env, uint32_t reason, uint64_t qualification, uint32_t length)
{
    CPUState *cs = env_cpu(env);

    env->vmx.exit_qualification = qualification;
    env->vmx.exit_insn_length = length;
    cs->exception_index = EXCP_VMEXIT + VMX_EXIT_INDEX + reason;
    env->old_exception = -1;
    cpu_loop_exit(cs);
}

static void QEMU_NORETURN vmx_vmexit(CPUX86State *env, uint32_t reason, uint64_t qualification, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);

    cpu_restore_state(cs, retaddr, true);
    vmx_leave(env, reason, qualification, env->vmx.insn_length);
}

/* An exit for an instruction with an operand in memory, which the translator
   has left word of (27.2.4). */
static void QEMU_NORETURN vmx_operand_exit(CPUX86State *env, uint32_t reason, uintptr_t retaddr)
{
    env->vmx.exit_insn_info = env->vmx.insn_info;
    vmx_vmexit(env, reason, env->vmx.insn_displacement, retaddr);
}

static bool vmx_delivering(CPUX86State *env)
{
    return (env->vmx.vectoring_info & EVENT_VALID) != 0;
}

/* The bit by which an exit says that the IRET it interrupts had already ended
   the blocking of NMIs. An exit during the delivery of an event has none
   (tables 24-15 and 27-7). */
static uint32_t vmx_nmi_unblocked(CPUX86State *env)
{
    return env->vmx.nmi_unblocked && !vmx_delivering(env) ? NMI_UNBLOCKED_BY_IRET : 0;
}

/*
 * A processor that cannot come out of its guest is in a shutdown nothing but a
 * reset ends (27.7). The structure says why, and for the embedder the run ends
 * as it does with a triple fault.
 */
static void QEMU_NORETURN vmx_abort(CPUX86State *env, uint32_t indicator)
{
    CPUState *cs = env_cpu(env);

    x86_stl_phys(cs, env->vmx.vmcs + VMCS_ABORT_INDICATOR, indicator);
    if (env->uc->invalid_error == UC_ERR_OK) {
        env->uc->invalid_error = UC_ERR_EXCEPTION;
    }
    qemu_system_reset_request(env->uc);
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

/*
 * The access rights of a segment as its descriptor has them. A segment that is
 * not present is one that cannot be used. A processor has marked a segment it
 * has loaded as accessed, and the task it runs as busy, also in what it keeps
 * of the descriptor; this one marks the descriptor alone.
 */
static uint32_t descriptor_rights(uint32_t flags)
{
    uint32_t rights = ((flags >> 8) & 0xFF) | (((flags >> 20) & 0xF) << 12);

    if (!(flags & DESC_P_MASK)) {
        return rights | 0x10000;
    }
    return rights | ((flags & DESC_S_MASK) ? 1 : ((rights & 7) == 1 ? 2 : 0));
}

static void vmx_save_segment(CPUX86State *env, const SegmentCache *segment, int index)
{
    vmcs_set(env, F_GUEST_ES_SELECTOR + index * 2, segment->selector);
    vmcs_set(env, F_GUEST_ES_BASE + index * 2, segment->base);
    vmcs_set(env, F_GUEST_ES_LIMIT + index * 2, segment->limit);
    vmcs_set(env, F_GUEST_ES_ACCESS + index * 2, descriptor_rights(segment->flags));
}

/* The privilege level of the guest is that of its stack segment, also where
   the segment cannot be used (27.3.2). */
static void vmx_save_privilege(CPUX86State *env)
{
    uint32_t rights = (uint32_t)vmcs_get(env, F_GUEST_ES_ACCESS + 2 * 2);

    vmcs_set(env, F_GUEST_ES_ACCESS + 2 * 2, (rights & ~0x60U) | ((env->hflags & HF_CPL_MASK) << 5));
}

/*
 * An embedder may have put a selector into a segment register without its
 * descriptor (uc_reg_write in 64-bit mode does), so that the register has no
 * more of its segment than the privilege level, or the rest of the segment
 * that was there before. A processor has the descriptor, and a hypervisor that
 * enters its guest again gets back what the exit gave it: the limit and the
 * access rights are read where the selector leads, in the descriptor table.
 * This is done once the processor has left the guest, so that the read is the
 * processor's own.
 */
static bool has_own_descriptor(int index, const SegmentCache *segment)
{
    uint32_t privilege = (segment->flags >> DESC_DPL_SHIFT) & 3;

    if (!(segment->flags & DESC_P_MASK)) {
        return false;
    }
    return (index != R_CS && index != R_SS) || privilege == (segment->selector & 3);
}

static void vmx_complete_segment(CPUX86State *env, int index, const SegmentCache *segment)
{
    uint32_t selector = segment->selector;
    target_ulong entry = env->gdt.base + (selector & ~7U);
    int mmu_idx = cpu_mmu_index_kernel(env);
    uint32_t low, high, limit;

    if (has_own_descriptor(index, segment) || (selector & ~7U) == 0 || (selector & 4) || (selector | 7) > env->gdt.limit) {
        return;
    }

    low = cpu_ldl_mmuidx_ra(env, entry, mmu_idx, 0);
    high = cpu_ldl_mmuidx_ra(env, entry + 4, mmu_idx, 0);
    limit = (low & 0xFFFF) | (high & 0x000F0000);
    if (high & DESC_G_MASK) {
        limit = (limit << 12) | 0xFFF;
    }
    vmcs_set(env, F_GUEST_ES_LIMIT + index * 2, limit);
    vmcs_set(env, F_GUEST_ES_ACCESS + index * 2, descriptor_rights(high));
}

/*
 * The model specific registers a control structure names in one of its three
 * areas are read and written as RDMSR and WRMSR would (26.4, 27.4, 27.6). An
 * area may not name the bases of FS and GS for loading, which the control
 * structure has itself, nor a register of the x2APIC, nor one of
 * system-management mode. What comes back is the count of the first entry
 * that cannot be done, or 0.
 */
#define MSR_SMM_MONITOR_CONTROL 0x9BU
#define MSR_SMBASE 0x9EU

static bool msr_entry_fits(uint32_t index, uint32_t reserved, bool load)
{
    if (reserved || (index >> 8) == 8 || index == MSR_SMBASE) {
        return false;
    }
    return !load || (index != MSR_FSBASE && index != MSR_GSBASE && index != MSR_SMM_MONITOR_CONTROL);
}

static uint32_t vmx_load_msrs(CPUX86State *env, uint32_t address_field, uint32_t count_field)
{
    CPUState *cs = env_cpu(env);
    hwaddr area = vmcs_get(env, address_field);
    uint32_t count = (uint32_t)vmcs_get(env, count_field);
    uint32_t i;

    for (i = 0; i < count; ++i) {
        uint32_t index = x86_ldl_phys(cs, area + i * 16);

        if (!msr_entry_fits(index, x86_ldl_phys(cs, area + i * 16 + 4), true) ||
            !cpu_x86_write_msr(env, index, x86_ldq_phys(cs, area + i * 16 + 8))) {
            return i + 1;
        }
    }
    return 0;
}

static uint32_t vmx_store_msrs(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    hwaddr area = vmcs_get(env, F_EXIT_MSR_STORE);
    uint32_t count = (uint32_t)vmcs_get(env, F_EXIT_MSR_STORE_COUNT);
    uint32_t i;

    for (i = 0; i < count; ++i) {
        uint32_t index = x86_ldl_phys(cs, area + i * 16);
        uint64_t value;

        if (!msr_entry_fits(index, x86_ldl_phys(cs, area + i * 16 + 4), false) || !cpu_x86_read_msr(env, index, &value)) {
            return i + 1;
        }
        x86_stq_phys(cs, area + i * 16 + 8, value);
    }
    return 0;
}

/*
 * Whether non-maskable interrupts are held back from the guest. A guest whose
 * host has virtual NMIs has a blocking of its own, which the processor keeps
 * for it; for any other it is the processor's.
 */
static bool vmx_nmi_blocked(CPUX86State *env)
{
    return (env->vmx.pin & PIN_VIRTUAL_NMI) ? env->vmx.virtual_nmi_blocked : (env->hflags2 & HF2_NMI_MASK) != 0;
}

/*
 * The VMX-preemption timer counts the time stamp counter, which is the
 * embedder's clock where it has said so (uc_x86_time_stamp).
 */
static uint64_t vmx_time_stamp(CPUX86State *env)
{
    struct uc_struct *uc = env->uc;
    uint64_t now = 0;

    if (!uc->x86_time_stamp) {
        return cpu_get_tsc(env);
    }
    JIT_CALLBACK_GUARD_VAR(now, uc->x86_time_stamp(uc, uc->x86_time_stamp_data));
    return now;
}

static bool vmx_timer_expired(CPUX86State *env)
{
    return env->vmx.timer_armed && vmx_time_stamp(env) >= env->vmx.timer_deadline;
}

static uint32_t vmx_timer_left(CPUX86State *env)
{
    uint64_t now = vmx_time_stamp(env);

    return now >= env->vmx.timer_deadline ? 0 : (uint32_t)((env->vmx.timer_deadline - now) >> PREEMPTION_TIMER_RATE);
}

static void vmx_leave_guest(CPUX86State *env)
{
    env->hflags &= ~(HF_GUEST_MASK | HF_INHIBIT_IRQ_MASK);
    env->hflags2 &= ~HF2_NPT_MASK;
    env->vmx.guest = false;
    env->vmx.ept = false;
    env->vmx.activity = ACTIVITY_ACTIVE;
    env->vmx.timer_armed = false;
    env->vmx.apic_written = false;
    env->vmx.tpr_entered = false;
    env->vmx.virtual_pending = false;
    env->vmx.acknowledged = false;
    env->vmx.apic_step = false;
    env->vmx.monitor_trap = false;
    env->vmx.monitor_step = false;
    env->vmx.monitor_pending = false;
    env->vmx.pending_debug = 0;
    x86_forget_breakpoints(env);
    env->vmx.nmi_unblocked = false;
    env->vmx.injected = 0;
    env->vmx.tsc_offset = 0;
    env->vmx.tsc_scaled = false;
    env->tsc_offset = 0;
    env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_VIRQ;
}

/*
 * The registers that say in which mode the processor is, all at once: without
 * long mode while CR0 and CR4 change, so that no state between the two worlds
 * is taken for a step from one mode into the other. The bits for the caches,
 * ET and what is reserved of CR0 stay as they are (26.3.2.1, 27.5.1).
 */
static void vmx_load_mode(CPUX86State *env, uint64_t cr0, uint64_t cr3, uint64_t cr4, uint64_t efer)
{
    bool flat = vmx_flat(env);

    cpu_load_efer(env, env->efer & ~(uint64_t)(MSR_EFER_LMA | MSR_EFER_LME));
    cr0 = (cr0 & ~CR0_KEPT) | (env->cr[0] & CR0_KEPT);
    cpu_x86_update_cr0(env, (uint32_t)(flat ? cr0 & ~(uint64_t)CR0_PG_MASK : cr0));
    cpu_x86_update_cr4(env, (uint32_t)cr4);
    cpu_load_efer(env, efer);
    cpu_x86_update_cr3(env, cr3);
    tlb_flush(env_cpu(env));
}

/* The breakpoints of DR7 are the processor's own, but for an embedder that
   delivers the exceptions itself, which looks for them itself as well. */
static void vmx_load_dr7(CPUX86State *env, uint64_t value)
{
    uint32_t dr7 = ((uint32_t)value & ~0xD000U) | DR7_FIXED_1;

    if (vmx_flat(env)) {
        env->dr[7] = dr7;
    } else {
        cpu_x86_update_dr7(env, dr7);
    }
}

static void vmx_load_host_segments(CPUX86State *env, bool long_mode)
{
    uint32_t code = DESC_P_MASK | DESC_S_MASK | (11 << DESC_TYPE_SHIFT) | DESC_G_MASK | (long_mode ? DESC_L_MASK : DESC_B_MASK);
    uint32_t data = DESC_P_MASK | DESC_S_MASK | (3 << DESC_TYPE_SHIFT) | DESC_G_MASK | DESC_B_MASK;
    int i;

    for (i = 0; i < 6; ++i) {
        int index = segment_order[i];
        uint32_t selector = (uint32_t)vmcs_get(env, F_HOST_ES_SELECTOR + i * 2);
        uint64_t base = index == R_FS ? vmcs_get(env, F_HOST_FS_BASE) : index == R_GS ? vmcs_get(env, F_HOST_GS_BASE) : 0;

        cpu_x86_load_seg_cache(env, index, selector, base, 0xFFFFFFFF, index == R_CS ? code : selector ? data : 0);
    }

    env->tr.selector = (uint32_t)vmcs_get(env, F_HOST_TR_SELECTOR);
    env->tr.base = vmcs_get(env, F_HOST_TR_BASE);
    env->tr.limit = 0x67;
    env->tr.flags = DESC_P_MASK | (11 << DESC_TYPE_SHIFT);
    env->ldt.selector = 0;
    env->ldt.base = 0;
    env->ldt.limit = 0;
    env->ldt.flags = 0;
    env->gdt.base = vmcs_get(env, F_HOST_GDTR_BASE);
    env->gdt.limit = 0xFFFF;
    env->idt.base = vmcs_get(env, F_HOST_IDTR_BASE);
    env->idt.limit = 0xFFFF;
}

static void vmx_load_host_state(CPUX86State *env)
{
    uint32_t controls = (uint32_t)vmcs_get(env, F_EXIT_CONTROLS);
    bool long_mode = controls & EXIT_HOST_LONG_MODE;
    uint64_t mode = MSR_EFER_LMA | MSR_EFER_LME;
    uint64_t efer = (controls & EXIT_LOAD_EFER) ? vmcs_get(env, F_HOST_EFER) : env->efer;
    uint64_t cr3 = vmcs_get(env, F_HOST_CR3);
    uint64_t cr4 = vmcs_get(env, F_HOST_CR4);
    int i;

    vmx_leave_guest(env);
    env->monitor_armed = false;

    vmx_load_mode(env, vmcs_get(env, F_HOST_CR0), cr3, cr4, long_mode ? (efer | mode) : (efer & ~mode));
    if (vmx_uses_pae(env->cr[0], cr4, long_mode)) {
        for (i = 0; i < 4; ++i) {
            if (!vmx_pdpte_fits(x86_ldq_phys(env_cpu(env), (cr3 & 0xFFFFFFE0ULL) + i * 8))) {
                vmx_abort(env, ABORT_HOST_PDPTES);
            }
        }
    }
    vmx_load_host_segments(env, long_mode);

    env->sysenter_cs = (uint32_t)vmcs_get(env, F_HOST_SYSENTER_CS);
    env->sysenter_esp = vmcs_get(env, F_HOST_SYSENTER_ESP);
    env->sysenter_eip = vmcs_get(env, F_HOST_SYSENTER_EIP);
    if (controls & EXIT_LOAD_PAT) {
        env->pat = vmcs_get(env, F_HOST_PAT);
    }
    if (controls & EXIT_CLEAR_BNDCFGS) {
        env->msr_bndcfgs = 0;
        cpu_sync_bndcs_hflags(env);
    }
    env->debugctl = 0;
    vmx_load_dr7(env, DR7_FIXED_1);

    cpu_load_eflags(env, 2, ~(CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | DF_MASK));
    env->regs[R_ESP] = vmcs_get(env, F_HOST_RSP);
    env->eip = vmcs_get(env, F_HOST_RIP);

    if (vmx_load_msrs(env, F_EXIT_MSR_LOAD, F_EXIT_MSR_LOAD_COUNT)) {
        vmx_abort(env, ABORT_LOADING_MSRS);
    }
}

/* What a guest runs under where the exit is one the host has asked for an
   instruction for, and not something that came in between. */
static bool exit_of_instruction(uint32_t reason)
{
    switch (reason) {
    case REASON_EXCEPTION:
    case REASON_EXTERNAL_INTERRUPT:
    case REASON_TRIPLE_FAULT:
    case REASON_INIT:
    case REASON_INTERRUPT_WINDOW:
    case REASON_NMI_WINDOW:
    case REASON_TASK_SWITCH:
    case REASON_MONITOR_TRAP:
    case REASON_TPR_BELOW_THRESHOLD:
    case REASON_APIC_ACCESS:
    case REASON_VIRTUALIZED_EOI:
    case REASON_EPT_VIOLATION:
    case REASON_EPT_MISCONFIGURATION:
    case REASON_PREEMPTION_TIMER:
    case REASON_APIC_WRITE:
    case REASON_PML_FULL:
        return false;
    default:
        return true;
    }
}

/*
 * The resume flag as the exit saves it (27.3.3). An instruction the host asked
 * for has it clear. An event the host asked for has it as the image has it
 * that would have been pushed. An access the host's tables did not let through
 * is met again when the guest goes on, and has it set, but on the way of an
 * event, whose image has it already (do_interrupt_all).
 */
static uint32_t vmx_saved_flags(CPUX86State *env, uint32_t reason)
{
    uint32_t flags = cpu_compute_eflags(env);
    uint32_t event = env->vmx.exit_intr_info;
    bool of_access = reason == REASON_APIC_ACCESS || reason == REASON_EPT_VIOLATION || reason == REASON_EPT_MISCONFIGURATION ||
                     reason == REASON_PML_FULL;

    if (exit_of_instruction(reason)) {
        return flags & ~RF_MASK;
    }
    if (reason == REASON_EXCEPTION) {
        return (flags & ~RF_MASK) | x86_pushed_resume_flag(env, event & 0xFF, EVENT_KIND(event) > KIND_EXCEPTION,
                                                           EVENT_KIND(event) == KIND_NMI);
    }
    return of_access && !vmx_delivering(env) ? flags | RF_MASK : flags;
}

bool x86_behind_mov_ss(const CPUX86State *env)
{
    return (env->hflags & HF_INHIBIT_IRQ_MASK) && env->vmx.mov_ss;
}

static uint32_t vmx_interruptibility(CPUX86State *env)
{
    uint32_t shadow = (env->hflags & HF_INHIBIT_IRQ_MASK) ? (env->vmx.mov_ss ? BLOCKING_BY_MOV_SS : BLOCKING_BY_STI) : 0;

    return shadow | (vmx_nmi_blocked(env) ? BLOCKING_BY_NMI : 0);
}

/* The breakpoints on data that the instruction before has met, as a debug
   exception that waits says them. */
static uint32_t vmx_trapping_breakpoints(CPUX86State *env)
{
    const uint32_t met = env->trapping_breakpoints;

    return met ? met | PENDING_ENABLED : 0;
}

/* The debug exceptions that still wait go with the exits that come before
   them, and with any exit behind a MOV to SS, which holds them back
   (27.3.4). */
static uint32_t vmx_saved_pending_debug(CPUX86State *env, uint32_t reason)
{
    switch (reason) {
    case REASON_INIT:
    case REASON_MONITOR_TRAP:
    case REASON_TPR_BELOW_THRESHOLD:
    case REASON_VIRTUALIZED_EOI:
    case REASON_APIC_WRITE:
        return env->vmx.pending_debug;
    default:
        return x86_behind_mov_ss(env) ?
               env->vmx.pending_debug | vmx_trapping_breakpoints(env) : 0;
    }
}

static void vmx_save_guest_state(CPUX86State *env, uint32_t reason, uint32_t controls)
{
    int i;

    if (!vmx_flat(env)) {
        uint32_t entry_controls = (uint32_t)vmcs_get(env, F_ENTRY_CONTROLS);

        vmcs_set(env, F_ENTRY_CONTROLS,
                 (env->hflags & HF_LMA_MASK) ? (entry_controls | ENTRY_GUEST_LONG_MODE)
                                             : (entry_controls & ~ENTRY_GUEST_LONG_MODE));
    }
    vmcs_set(env, F_GUEST_CR0, vmx_shown_cr0(env));
    vmcs_set(env, F_GUEST_CR3, env->cr[3]);
    vmcs_set(env, F_GUEST_CR4, env->cr[4]);
    for (i = 0; i < 6; ++i) {
        vmx_save_segment(env, &env->segs[segment_order[i]], i);
    }
    vmx_save_privilege(env);
    vmx_save_segment(env, &env->ldt, 6);
    vmx_save_segment(env, &env->tr, 7);
    vmcs_set(env, F_GUEST_GDTR_BASE, env->gdt.base);
    vmcs_set(env, F_GUEST_GDTR_LIMIT, env->gdt.limit);
    vmcs_set(env, F_GUEST_IDTR_BASE, env->idt.base);
    vmcs_set(env, F_GUEST_IDTR_LIMIT, env->idt.limit);
    vmcs_set(env, F_GUEST_RSP, env->regs[R_ESP]);
    vmcs_set(env, F_GUEST_RIP, env->eip);
    vmcs_set(env, F_GUEST_RFLAGS, vmx_saved_flags(env, reason));
    vmcs_set(env, F_GUEST_SYSENTER_CS, env->sysenter_cs);
    vmcs_set(env, F_GUEST_SYSENTER_ESP, env->sysenter_esp);
    vmcs_set(env, F_GUEST_SYSENTER_EIP, env->sysenter_eip);
    vmcs_set(env, F_GUEST_INTERRUPTIBILITY, vmx_interruptibility(env));
    vmcs_set(env, F_GUEST_ACTIVITY, env->vmx.activity);
    vmcs_set(env, F_GUEST_PENDING_DEBUG, vmx_saved_pending_debug(env, reason));
    if (controls & EXIT_SAVE_DEBUG) {
        vmcs_set(env, F_GUEST_DR7, env->dr[7]);
        vmcs_set(env, F_GUEST_DEBUGCTL, env->debugctl);
    }
    if (controls & EXIT_SAVE_EFER) {
        vmcs_set(env, F_GUEST_EFER, env->efer);
    }
    if (controls & EXIT_SAVE_PAT) {
        vmcs_set(env, F_GUEST_PAT, env->pat);
    }
    if (vmx_has_mpx(env)) {
        vmcs_set(env, F_GUEST_BNDCFGS, env->msr_bndcfgs);
    }
    if (env->vmx.ept && vmx_uses_pae(env->cr[0], env->cr[4], env->hflags & HF_LMA_MASK)) {
        for (i = 0; i < 4; ++i) {
            vmcs_set(env, F_GUEST_PDPTE + i * 2, env->vmx.pdptes[i]);
        }
    }
    if (env->vmx.proc2 & PROC2_PML) {
        vmcs_set(env, F_GUEST_PML_INDEX, env->vmx.pml_index);
    }
    if (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        vmcs_set(env, F_GUEST_INTERRUPT_STATUS, env->vmx.rvi | ((uint32_t)env->vmx.svi << 8));
    }
    if (env->vmx.timer_armed && (controls & EXIT_SAVE_PREEMPTION_TIMER)) {
        vmcs_set(env, F_PREEMPTION_TIMER, reason == REASON_PREEMPTION_TIMER ? 0 : vmx_timer_left(env));
    }
}

/* An interrupt of the machine that the host wants handed over with the exit is
   acknowledged here, and its vector goes with the exit. */
static uint32_t vmx_acknowledge_interrupt(CPUX86State *env)
{
    struct uc_struct *uc = env->uc;
    int vector = -1;

    env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_HARD;
    /* The interrupt is acknowledged already where the processor had to see
       whether it was the notification of posted interrupts. */
    if (env->vmx.acknowledged) {
        vector = env->vmx.acknowledged_vector;
    } else if (uc->x86_interrupt_ack) {
        JIT_CALLBACK_GUARD_VAR(vector, uc->x86_interrupt_ack(uc, uc->x86_interrupt_ack_data));
    }
    return vector >= 0 ? (EVENT_VALID | (uint32_t)vector) : 0;
}

/* The processor has left the guest's code: its state goes into the structure,
   what brought it out goes behind it, and the host's state comes in. */
void do_vmx_vmexit(CPUX86State *env, uint32_t reason)
{
    uint32_t controls = (uint32_t)vmcs_get(env, F_EXIT_CONTROLS);
    uint32_t interrupt = env->vmx.exit_intr_info;
    uint32_t kind = EVENT_KIND(env->vmx.vectoring_info);
    bool was_long = env->hflags & HF_LMA_MASK;
    bool flat = vmx_flat(env);
    int i;

    /* INT1 is delivered from behind the instruction, and an exit out of that
       is one in front of it, as with the others (27.3.3). */
    if (vmx_delivering(env) && kind == KIND_PRIVILEGED_SOFTWARE_EXCEPTION) {
        env->eip -= env->vmx.vectoring_length;
    }
    vmx_save_guest_state(env, reason, controls);
    if (reason == REASON_EXTERNAL_INTERRUPT && (controls & EXIT_ACKNOWLEDGE)) {
        interrupt = vmx_acknowledge_interrupt(env);
    }

    vmcs_set(env, F_EXIT_REASON, reason);
    vmcs_set(env, F_EXIT_QUALIFICATION, env->vmx.exit_qualification);
    /* An exit during the delivery of what an instruction of the guest asked
       for has the length of that instruction (27.2.4). */
    if (vmx_delivering(env) && kind >= KIND_SOFTWARE_INTERRUPT) {
        env->vmx.exit_insn_length = env->vmx.vectoring_length;
    }
    vmcs_set(env, F_EXIT_INSN_LENGTH, env->vmx.exit_insn_length);
    vmcs_set(env, F_EXIT_INSN_INFO, env->vmx.exit_insn_info);
    vmcs_set(env, F_EXIT_INTR_INFO, interrupt);
    vmcs_set(env, F_EXIT_INTR_ERROR, env->vmx.exit_intr_error);
    /* What the processor was delivering to the guest when it had to leave. */
    vmcs_set(env, F_IDT_VECTORING_INFO, env->vmx.vectoring_info);
    vmcs_set(env, F_IDT_VECTORING_ERROR, env->vmx.vectoring_error);
    vmcs_set(env, F_GUEST_PHYSICAL, env->vmx.exit_guest_physical);
    vmcs_set(env, F_GUEST_LINEAR, env->vmx.exit_guest_linear);
    vmcs_set(env, F_ENTRY_INTR_INFO, vmcs_get(env, F_ENTRY_INTR_INFO) & ~(uint64_t)EVENT_VALID);
    /* A non-maskable interrupt that took the processor out of the guest holds
       the next one back, as one that is delivered does, until an IRET of the
       host. */
    if (reason == REASON_EXCEPTION && EVENT_KIND(interrupt) == KIND_NMI) {
        env->hflags2 |= HF2_NMI_MASK;
    }
    env->vmx.exit_intr_info = 0;
    env->vmx.exit_intr_error = 0;
    env->vmx.exit_insn_info = 0;
    env->vmx.vectoring_info = 0;
    env->vmx.vectoring_error = 0;
    env->vmx.vectoring_length = 0;
    env->vmx.exit_guest_physical = 0;
    env->vmx.exit_guest_linear = 0;

    vmx_leave_guest(env);
    env->vmx.left_guest = true;
    for (i = 0; flat && i < 6; ++i) {
        vmx_complete_segment(env, i, &env->segs[segment_order[i]]);
    }
    if (vmx_store_msrs(env)) {
        vmx_abort(env, ABORT_SAVING_MSRS);
    }
    if (was_long && !(controls & EXIT_HOST_LONG_MODE)) {
        vmx_abort(env, ABORT_HOST_ADDRESS_SPACE);
    }
    vmx_load_host_state(env);
}

/* The processor's VMX operation outlasts what an embedder does to the
   registers of what runs: after it has put back a context, or the state of
   another of its processors, the processor is in its guest or not as that
   state says. */
void vmx_apply_processor_state(CPUX86State *env)
{
    uint32_t flags = env->hflags;
    uint32_t flags2 = env->hflags2;

    if (!(env->features[FEAT_1_ECX] & CPUID_EXT_VMX)) {
        return;
    }
    if (env->vmx.guest) {
        env->hflags |= HF_GUEST_MASK;
        env->hflags2 = env->vmx.ept ? (env->hflags2 | HF2_NPT_MASK) : (env->hflags2 & ~HF2_NPT_MASK);
        env->tsc_offset = env->vmx.tsc_offset;
        env_cpu(env)->interrupt_request |= CPU_INTERRUPT_VIRQ;
    } else {
        env->hflags &= ~HF_GUEST_MASK;
        env->hflags2 &= ~HF2_NPT_MASK;
        env->tsc_offset = 0;
        env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_VIRQ;
    }
    if (env->vmx.on) {
        env->cr[4] |= CR4_VMXE_MASK;
    }
    /* What the processor remembers of translations is the other world's. */
    if (flags != env->hflags || flags2 != env->hflags2 || env->vmx.ept) {
        tlb_flush(env_cpu(env));
    }
}

/* --- The delivery of an event to the guest --------------------------------- */

static bool error_code_of(int vector)
{
    return vector == EXCP08_DBLE || (vector >= EXCP0A_TSS && vector <= EXCP0E_PAGE) || vector == EXCP11_ALGN;
}

static uint32_t delivery_kind(int vector, int is_int, int is_hw)
{
    if (is_hw) {
        return vector == EXCP02_NMI ? KIND_NMI : KIND_INTERRUPT;
    }
    switch (is_int) {
    case X86_SOFTWARE_INTERRUPT:
        return KIND_SOFTWARE_INTERRUPT;
    case X86_SOFTWARE_EXCEPTION:
        return KIND_SOFTWARE_EXCEPTION;
    default:
        return KIND_EXCEPTION;
    }
}

/* The processor begins to deliver an interrupt or an exception to the guest,
   which wakes it. Should it have to leave the guest before that is done, the
   exit says what was under way. Behind the delivery is the boundary the
   monitor trap flag waits for (25.5.2). */
void vmx_begin_delivery(CPUX86State *env, int vector, int is_int, int error_code, target_ulong next_eip, int is_hw)
{
    uint32_t length = is_int ? (uint32_t)(next_eip - env->eip) : 0;
    uint32_t kind = delivery_kind(vector, is_int, is_hw);
    bool with_error;

    if (env->vmx.injected) {
        kind = EVENT_KIND(env->vmx.injected);
        length = kind >= KIND_SOFTWARE_INTERRUPT ? env->vmx.injected_length : 0;
        env->vmx.injected = 0;
    }
    with_error = kind == KIND_EXCEPTION && error_code_of(vector) && (env->cr[0] & CR0_PE_MASK);

    env->vmx.activity = ACTIVITY_ACTIVE;
    env->vmx.pending_debug = 0;
    env->vmx.nmi_unblocked = false;
    env->vmx.apic_step = false;
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    if (env->vmx.monitor_step) {
        env->vmx.monitor_step = false;
        env->vmx.monitor_pending = true;
    }
    env->vmx.vectoring_info = EVENT_VALID | (kind << 8) | (with_error ? EVENT_ERROR_CODE : 0) | (uint32_t)vector;
    env->vmx.vectoring_error = with_error ? (uint32_t)error_code : 0;
    env->vmx.vectoring_length = length;
}

void vmx_end_delivery(CPUX86State *env)
{
    env->vmx.vectoring_info = 0;
    env->vmx.vectoring_error = 0;
    env->vmx.vectoring_length = 0;
}

/* The error code of a fault that comes while an event is delivered that is
   not of the program's own making has the bit for that (Intel SDM 3A 6.13). */
int vmx_nested_error_code(CPUX86State *env, int vector, int error_code)
{
    uint32_t kind = EVENT_KIND(env->vmx.vectoring_info);

    if (!vmx_delivering(env) || vector < EXCP0A_TSS || vector > EXCP0D_GPF || kind == KIND_SOFTWARE_INTERRUPT ||
        kind == KIND_SOFTWARE_EXCEPTION) {
        return error_code;
    }
    return error_code | 1;
}

/* --- What brings the processor out of the guest --------------------------- */

bool vmx_intercepts_page_fault(CPUX86State *env, uint32_t error_code)
{
    bool matches = (error_code & env->vmx.pf_mask) == env->vmx.pf_match;

    return (env->vmx.exception_bitmap & (1U << EXCP0E_PAGE)) ? matches : !matches;
}

static void QEMU_NORETURN vmx_exception_exit(CPUX86State *env, uint32_t kind, int vector, uint32_t error_code,
                                             uint64_t qualification, uintptr_t retaddr)
{
    bool with_error = kind == KIND_EXCEPTION && error_code_of(vector) && (env->cr[0] & CR0_PE_MASK);

    env->vmx.exit_intr_info = EVENT_VALID | (kind << 8) | (with_error ? EVENT_ERROR_CODE : 0) |
                              (vector == EXCP08_DBLE ? 0 : vmx_nmi_unblocked(env)) | (uint32_t)vector;
    env->vmx.exit_intr_error = with_error ? error_code : 0;
    vmx_vmexit(env, REASON_EXCEPTION, qualification, retaddr);
}

/*
 * A debug exception of the guest. One the host asked for says with the exit
 * what it was, and leaves DR6 as it was before (27.1); the caller has changed
 * the register already. One that comes with something that goes before it -
 * the monitor trap flag, or what a write to the APIC's page does - waits
 * until that is done, where it is a trap behind the instruction and not a
 * fault in front of it.
 */
void vmx_debug_exception(CPUX86State *env, target_ulong old_dr6, uint32_t cause, bool trap)
{
    if (trap && (env->vmx.apic_written || env->vmx.monitor_pending)) {
        env->dr[6] = old_dr6;
        env->vmx.pending_debug = cause;
        cpu_loop_exit_noexc(env_cpu(env));
    }
    if (env->vmx.exception_bitmap & (1U << EXCP01_DB)) {
        env->dr[6] = old_dr6;
        vmx_exception_exit(env, KIND_EXCEPTION, EXCP01_DB, 0, cause & ~PENDING_ENABLED, 0);
    }
}

/* The guest's debug exception that waited is delivered between two
   instructions, as one that comes with an instruction is behind it. */
static void vmx_deliver_pending_debug(CPUX86State *env)
{
    uint32_t cause = env->vmx.pending_debug;
    target_ulong old_dr6 = env->dr[6];

    env->vmx.pending_debug = 0;
    env->dr[6] = (old_dr6 & ~(target_ulong)PENDING_BREAKPOINTS) | (cause & ~PENDING_ENABLED);
    vmx_debug_exception(env, old_dr6, cause, true);
    raise_exception(env, EXCP01_DB);
}

/* A double fault the processor makes of two exceptions is asked about as one
   that was raised, and is then no longer the delivery of the first. */
void vmx_check_double_fault(CPUX86State *env, uintptr_t retaddr)
{
    if (env->vmx.exception_bitmap & (1U << EXCP08_DBLE)) {
        vmx_end_delivery(env);
        vmx_exception_exit(env, KIND_EXCEPTION, EXCP08_DBLE, 0, 0, retaddr);
    }
}

void vmx_triple_fault(CPUX86State *env, uintptr_t retaddr)
{
    cpu_restore_state(env_cpu(env), retaddr, true);
    vmx_end_delivery(env);
    vmx_leave(env, REASON_TRIPLE_FAULT, 0, 0);
}

/* A guest does not switch tasks: the host is told which one it was to be, and
   what asked for it (25.4.2). */
void vmx_task_switch(CPUX86State *env, uint32_t selector, uint32_t source, uintptr_t retaddr)
{
    uint32_t kind = EVENT_KIND(env->vmx.vectoring_info);
    bool by_event = vmx_delivering(env);

    cpu_restore_state(env_cpu(env), retaddr, true);
    vmx_leave(env, REASON_TASK_SWITCH, selector | ((uint64_t)(by_event ? 3 : source) << 30),
              by_event && kind < KIND_SOFTWARE_INTERRUPT ? 0 : env->vmx.insn_length);
}

/* The register of a MOV to or from a control or debug register: the low
   three bits of the ModRM byte, and REX.B. */
static uint32_t operand_register(CPUX86State *env)
{
    target_ulong pc = env->segs[R_CS].base + env->eip;
    uint32_t rex = 0;
    int i;

    for (i = 0; i < 14; ++i) {
        uint8_t byte = cpu_ldub_code(env, pc + i);

        if ((byte & 0xF0) == 0x40) {
            rex = byte;
        } else if (byte == 0x0F) {
            return (cpu_ldub_code(env, pc + i + 2) & 7) | ((rex & 1) << 3);
        }
    }
    return 0;
}

static void QEMU_NORETURN vmx_register_exit(CPUX86State *env, uint32_t reason, uint64_t qualification, uintptr_t retaddr)
{
    cpu_restore_state(env_cpu(env), retaddr, true);
    vmx_leave(env, reason, qualification | ((uint64_t)operand_register(env) << 8), env->vmx.insn_length);
}

static void vmx_check_msr(CPUX86State *env, bool write, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    uint32_t index = (uint32_t)env->regs[R_ECX];
    uint32_t reason = write ? REASON_WRMSR : REASON_RDMSR;
    hwaddr map = env->vmx.msr_bitmap + (write ? 0x800 : 0);

    if (!(env->vmx.proc & PROC_MSR_BITMAPS)) {
        vmx_vmexit(env, reason, 0, retaddr);
    }
    if (index >= 0xC0000000U && index <= 0xC0001FFFU) {
        map += 0x400;
        index &= 0x1FFF;
    } else if (index > 0x1FFF) {
        vmx_vmexit(env, reason, 0, retaddr);
    }
    if (x86_ldub_phys(cs, map + index / 8) & (1U << (index & 7))) {
        vmx_vmexit(env, reason, 0, retaddr);
    }
}

/*
 * The host waits for its guest to be able to take an interrupt, or a
 * non-maskable one, and wants the processor back then. The window for an
 * interrupt is open when the guest's interrupt flag lets one in; the window
 * for an NMI when the guest's virtual NMIs are not blocked. Neither is open
 * behind an instruction that holds events back for one instruction.
 */
static bool vmx_window_open(CPUX86State *env, bool nmi)
{
    if (env->hflags & HF_INHIBIT_IRQ_MASK) {
        return false;
    }
    if (nmi) {
        return (env->vmx.proc & PROC_NMI_WINDOW) && !env->vmx.virtual_nmi_blocked;
    }
    return (env->vmx.proc & PROC_INTERRUPT_WINDOW) && (env->eflags & IF_MASK);
}

/*
 * IRET ends the handling of a non-maskable interrupt, and with it the
 * blocking of the next, also where the instruction then faults. In a guest
 * whose host takes the NMIs it leaves the processor's blocking alone, and
 * ends the guest's own where the host has virtual NMIs. An exit from the
 * middle of the instruction says that there was a blocking to end.
 */
void vmx_iret(CPUX86State *env)
{
    env->vmx.nmi_unblocked = false;
    if (env->vmx.pin & PIN_VIRTUAL_NMI) {
        env->vmx.nmi_unblocked = env->vmx.virtual_nmi_blocked;
        env->vmx.virtual_nmi_blocked = false;
    } else if (!(env->vmx.pin & PIN_NMI)) {
        env->vmx.nmi_unblocked = (env->hflags2 & HF2_NMI_MASK) != 0;
        env->hflags2 &= ~HF2_NMI_MASK;
    }
}

void vmx_iret_done(CPUX86State *env)
{
    env->vmx.nmi_unblocked = false;
}

/*
 * A loop of PAUSE in ring 0 (25.1.3): one that comes within the gap of the
 * last is of the same loop, and a loop that lasts longer than the window
 * brings the processor out. The time between two instructions is counted in
 * the instructions that were run between them, for the time stamp counter of
 * an embedder may stand still while the processor runs.
 */
static bool vmx_pause_loop(CPUX86State *env)
{
    uint64_t now = env->uc->emu_counted + uc_insns_begun(env->uc);
    bool goes_on = env->vmx.pause_seen && now - env->vmx.pause_last <= env->vmx.ple_gap;

    env->vmx.pause_seen = true;
    env->vmx.pause_last = now;
    if (!goes_on) {
        env->vmx.pause_first = now;
        return false;
    }
    return now - env->vmx.pause_first > env->vmx.ple_window;
}

static bool vmx_intercepts_pause(CPUX86State *env)
{
    if (env->vmx.proc & PROC_PAUSE) {
        return true;
    }
    return (env->vmx.proc2 & PROC2_PAUSE_LOOP) && (env->hflags & HF_CPL_MASK) == 0 && vmx_pause_loop(env);
}

/* HLT of the guest's kernel where the host has not asked for it: the guest is
   halted, and whether something wakes it at once is looked at on the way. */
void vmx_halt(CPUX86State *env)
{
    if (vmx_flat(env)) {
        return;
    }
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    env->vmx.activity = ACTIVITY_HLT;
    cpu_loop_exit_noexc(env_cpu(env));
}

/* --- The virtual APIC ------------------------------------------------------ */

static uint32_t vapic_read(CPUX86State *env, uint32_t offset)
{
    return x86_ldl_phys(env_cpu(env), env->vmx.virtual_apic + offset);
}

static void vapic_write(CPUX86State *env, uint32_t offset, uint32_t value)
{
    x86_stl_phys(env_cpu(env), env->vmx.virtual_apic + offset, value);
}

/* The registers of 256 bits - in service, requested - are eight words of the
   page, 16 bytes apart. */
static void vapic_set_vector(CPUX86State *env, uint32_t base, uint32_t vector, bool set)
{
    uint32_t word = base + (vector / 32) * 0x10;
    uint32_t bit = 1U << (vector % 32);

    vapic_write(env, word, set ? (vapic_read(env, word) | bit) : (vapic_read(env, word) & ~bit));
}

static uint8_t vapic_highest_vector(CPUX86State *env, uint32_t base)
{
    int word;

    for (word = 7; word >= 0; --word) {
        uint32_t vectors = vapic_read(env, base + word * 0x10);

        if (vectors) {
            return (uint8_t)(word * 32 + 31 - clz32(vectors));
        }
    }
    return 0;
}

/* The processor priority of the virtual APIC: the task priority, or the
   class of the interrupt in service where that is higher (29.1.3). */
static void vmx_virtualize_ppr(CPUX86State *env)
{
    uint32_t priority = vapic_read(env, VIRTUAL_TPR) & 0xFF;

    vapic_write(env, VIRTUAL_PPR, (priority >> 4) >= (uint32_t)(env->vmx.svi >> 4) ? priority : (env->vmx.svi & 0xF0U));
}

/* Whether a virtual interrupt waits that the guest's priority lets in. A
   host that waits for its interrupt window is asked first (29.2.1). */
static void vmx_evaluate_virtual_interrupts(CPUX86State *env)
{
    env->vmx.virtual_pending = !(env->vmx.proc & PROC_INTERRUPT_WINDOW) &&
                               (uint32_t)(env->vmx.rvi >> 4) > ((vapic_read(env, VIRTUAL_PPR) >> 4) & 0xF);
    if (env->vmx.virtual_pending) {
        env_cpu(env)->interrupt_request |= CPU_INTERRUPT_VIRQ;
    }
}

static bool vmx_virtual_interrupt_ready(CPUX86State *env)
{
    return env->vmx.virtual_pending && (env->eflags & IF_MASK) && !(env->hflags & HF_INHIBIT_IRQ_MASK);
}

/* The virtual interrupt that waits goes to the guest's handler, as one of
   the machine would, and is in service from then on (29.2.2). */
static void vmx_take_virtual_interrupt(CPUX86State *env)
{
    uint8_t vector = env->vmx.rvi;

    if (!vmx_virtual_interrupt_ready(env)) {
        return;
    }
    vapic_set_vector(env, VIRTUAL_ISR, vector, true);
    env->vmx.svi = vector;
    vapic_write(env, VIRTUAL_PPR, vector & 0xF0U);
    vapic_set_vector(env, VIRTUAL_IRR, vector, false);
    env->vmx.rvi = vapic_highest_vector(env, VIRTUAL_IRR);
    env->vmx.virtual_pending = false;
    do_interrupt_x86_hardirq(env, vector, 1);
}

/*
 * The task priority the guest has put into the page of its virtual APIC. A
 * host that has the processor deliver virtual interrupts has it work out the
 * processor priority and what waits; for any other, a priority below the
 * threshold leaves the guest behind the instruction that wrote it, which is
 * skip bytes away where it has not been left yet (29.1.2).
 */
static void vmx_virtualize_tpr(CPUX86State *env, uint32_t skip)
{
    if (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        vmx_virtualize_ppr(env);
        vmx_evaluate_virtual_interrupts(env);
        return;
    }
    if (((vapic_read(env, VIRTUAL_TPR) >> 4) & 0xF) < env->vmx.tpr_threshold) {
        env->eip += skip;
        vmx_leave(env, REASON_TPR_BELOW_THRESHOLD, 0, 0);
    }
}

/* The end of the interrupt in service. The host is told of the vectors it
   has named in its four bitmaps (29.1.4). */
static void vmx_virtualize_eoi(CPUX86State *env, uint32_t skip)
{
    uint8_t vector = env->vmx.svi;

    vapic_set_vector(env, VIRTUAL_ISR, vector, false);
    env->vmx.svi = vapic_highest_vector(env, VIRTUAL_ISR);
    vmx_virtualize_ppr(env);
    if (env->vmx.eoi_exit[vector / 64] & (1ULL << (vector % 64))) {
        env->eip += skip;
        vmx_leave(env, REASON_VIRTUALIZED_EOI, vector, 0);
    }
    vmx_evaluate_virtual_interrupts(env);
}

/* An interrupt the guest sends itself (29.1.5). */
static void vmx_virtualize_self_ipi(CPUX86State *env, uint8_t vector)
{
    vapic_set_vector(env, VIRTUAL_IRR, vector, true);
    if (vector > env->vmx.rvi) {
        env->vmx.rvi = vector;
    }
    vmx_evaluate_virtual_interrupts(env);
}

/* Whether the interrupt command the guest has written is one to itself that
   the processor delivers: fixed, edge, by the shorthand, with a vector that
   is none of the first sixteen, and no bit set that has no meaning. */
static bool self_ipi_command(uint32_t command)
{
    return !(command & 0xFFF33000U) && (command & 0x000C0000U) == 0x00040000U && !(command & 0x8700U) && (command & 0xF0U);
}

/* What a write to the page of the APIC does, once the instruction that made
   it is over. A register the processor does nothing with is the host's to
   look at (29.4.3.2). */
static void vmx_emulate_apic_write(CPUX86State *env)
{
    uint32_t offset = env->vmx.apic_write_offset;
    bool interrupts = (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) != 0;

    switch (offset) {
    case VIRTUAL_TPR:
        vapic_write(env, VIRTUAL_TPR, vapic_read(env, VIRTUAL_TPR) & 0xFF);
        vmx_virtualize_tpr(env, 0);
        return;
    case VIRTUAL_EOI:
        if (interrupts) {
            vapic_write(env, VIRTUAL_EOI, 0);
            vmx_virtualize_eoi(env, 0);
            return;
        }
        break;
    case VIRTUAL_ICR:
        if (interrupts && self_ipi_command(vapic_read(env, VIRTUAL_ICR))) {
            vmx_virtualize_self_ipi(env, (uint8_t)vapic_read(env, VIRTUAL_ICR));
            return;
        }
        break;
    case VIRTUAL_ICR_HIGH:
        vapic_write(env, VIRTUAL_ICR_HIGH, vapic_read(env, VIRTUAL_ICR_HIGH) & 0xFF000000U);
        return;
    default:
        break;
    }
    vmx_leave(env, REASON_APIC_WRITE, offset, 0);
}

/*
 * An interrupt of the machine for a guest whose host has interrupts posted
 * to it. The interrupt is acknowledged; where it is the host's notification
 * it is ended in the machine's APIC, and what the descriptor has requested
 * becomes requests of the virtual APIC, without the guest being left
 * (29.6). What comes back is whether it was the notification.
 */
static bool vmx_posted_notification(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    struct uc_struct *uc = env->uc;
    hwaddr descriptor = env->vmx.posted_descriptor;
    int vector = -1;
    int word;

    cs->interrupt_request &= ~CPU_INTERRUPT_HARD;
    if (uc->x86_interrupt_ack) {
        JIT_CALLBACK_GUARD_VAR(vector, uc->x86_interrupt_ack(uc, uc->x86_interrupt_ack_data));
    }
    if (vector != (int)env->vmx.posted_vector) {
        env->vmx.acknowledged = true;
        env->vmx.acknowledged_vector = vector;
        return false;
    }

    x86_stl_phys(cs, descriptor + POSTED_OUTSTANDING, x86_ldl_phys(cs, descriptor + POSTED_OUTSTANDING) & ~1U);
    x86_stl_phys(cs, LOCAL_APIC_EOI, 0);
    for (word = 0; word < 8; ++word) {
        uint32_t requests = x86_ldl_phys(cs, descriptor + word * 4);

        if (requests) {
            uint8_t highest = (uint8_t)(word * 32 + 31 - clz32(requests));

            x86_stl_phys(cs, descriptor + word * 4, 0);
            vapic_write(env, VIRTUAL_IRR + word * 0x10, vapic_read(env, VIRTUAL_IRR + word * 0x10) | requests);
            if (highest > env->vmx.rvi) {
                env->vmx.rvi = highest;
            }
        }
    }
    vmx_evaluate_virtual_interrupts(env);
    vmx_take_virtual_interrupt(env);
    return true;
}

/*
 * What happens between two instructions of the guest, in the order of the
 * SDM's priorities (25.2, 25.5.2, 26.6.3 to 26.6.8 and Intel SDM 3A 6.9): what
 * a write to the APIC's page still has to do, the task priority's threshold at
 * the entry, INIT, the monitor trap flag, a debug exception that waits, the
 * preemption timer, the window for an NMI and an NMI, the window for an
 * interrupt or a virtual interrupt, and an interrupt of the machine.
 */
typedef enum VMXEvent {
    EVENT_NONE,
    EVENT_APIC_WRITE,
    EVENT_TPR_THRESHOLD,
    EVENT_INIT,
    EVENT_MONITOR_TRAP,
    EVENT_DEBUG_EXCEPTION,
    EVENT_PREEMPTION_TIMER,
    EVENT_NMI_WINDOW,
    EVENT_NMI,
    EVENT_INTERRUPT_WINDOW,
    EVENT_VIRTUAL_INTERRUPT,
    EVENT_INTERRUPT,
    EVENT_STEP,
    EVENT_INACTIVE,
} VMXEvent;

static bool vmx_interrupt_waits(CPUX86State *env, int request)
{
    if (!(request & CPU_INTERRUPT_HARD) || env->uc->x86_interrupt_priority <= (int)(env->cr[8] & 0xf)) {
        return false;
    }
    /* A host that takes the machine's interrupts takes them whatever its
       guest's interrupt flag says. */
    return (env->vmx.pin & PIN_EXTERNAL_INTERRUPT) || ((env->eflags & IF_MASK) && !(env->hflags & HF_INHIBIT_IRQ_MASK));
}

/* A guest that is shut down is woken by nothing below an NMI but for its
   host's timer, and one that waits for its start by nothing there is on a
   machine of one processor. */
static VMXEvent vmx_next_event(CPUX86State *env, int request)
{
    bool shut_down = env->vmx.activity == ACTIVITY_SHUTDOWN;

    if (env->vmx.activity == ACTIVITY_WAIT_FOR_SIPI) {
        return EVENT_INACTIVE;
    }
    if (env->vmx.apic_written) {
        return EVENT_APIC_WRITE;
    }
    if (env->vmx.tpr_entered && !shut_down) {
        return EVENT_TPR_THRESHOLD;
    }
    if (request & CPU_INTERRUPT_INIT) {
        return EVENT_INIT;
    }
    if (env->vmx.monitor_pending && !shut_down) {
        return EVENT_MONITOR_TRAP;
    }
    if ((env->vmx.pending_debug & PENDING_VALID) && !shut_down && !x86_behind_mov_ss(env)) {
        return EVENT_DEBUG_EXCEPTION;
    }
    if (vmx_timer_expired(env)) {
        return EVENT_PREEMPTION_TIMER;
    }
    if (vmx_window_open(env, true)) {
        return EVENT_NMI_WINDOW;
    }
    if ((request & CPU_INTERRUPT_NMI) && !(env->hflags2 & HF2_NMI_MASK) && !x86_behind_mov_ss(env)) {
        return EVENT_NMI;
    }
    if (!shut_down) {
        if (vmx_window_open(env, false)) {
            return EVENT_INTERRUPT_WINDOW;
        }
        if (vmx_virtual_interrupt_ready(env)) {
            return EVENT_VIRTUAL_INTERRUPT;
        }
        if (vmx_interrupt_waits(env, request)) {
            return EVENT_INTERRUPT;
        }
    }
    if (env->vmx.activity != ACTIVITY_ACTIVE) {
        return EVENT_INACTIVE;
    }
    return env->vmx.monitor_step ? EVENT_STEP : EVENT_NONE;
}

int vmx_pending_interrupt(CPUX86State *env, int request)
{
    switch (vmx_next_event(env, request)) {
    case EVENT_NONE:
        return 0;
    case EVENT_NMI:
        return CPU_INTERRUPT_NMI;
    case EVENT_INTERRUPT:
        return CPU_INTERRUPT_HARD;
    default:
        return CPU_INTERRUPT_VIRQ;
    }
}

/* The guest runs no instructions until something wakes it. The run ends with
   that as with the HLT of a program, and the embedder lets the machine's time
   pass; the processor looks again when it is run the next time. */
static void QEMU_NORETURN vmx_stay_inactive(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    cpu_x86_notify_halt(env);
    cs->halted = 1;
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

/* The monitor trap flag gives the guest one instruction, and none where the
   entry handed it an event. */
static void vmx_run_one_instruction(CPUX86State *env)
{
    env->vmx.monitor_step = false;
    env->vmx.monitor_pending = true;
    env_cpu(env)->cflags_next_tb = 1 | curr_cflags();
}

static void vmx_serve_event(CPUX86State *env)
{
    switch (vmx_next_event(env, env_cpu(env)->interrupt_request)) {
    case EVENT_APIC_WRITE:
        env->vmx.apic_written = false;
        env->vmx.apic_step = false;
        vmx_emulate_apic_write(env);
        break;
    case EVENT_TPR_THRESHOLD:
        env->vmx.tpr_entered = false;
        vmx_virtualize_tpr(env, 0);
        break;
    case EVENT_INIT:
        env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_INIT;
        vmx_leave(env, REASON_INIT, 0, 0);
    case EVENT_MONITOR_TRAP:
        vmx_leave(env, REASON_MONITOR_TRAP, 0, 0);
    case EVENT_DEBUG_EXCEPTION:
        vmx_deliver_pending_debug(env);
        break;
    case EVENT_PREEMPTION_TIMER:
        vmx_leave(env, REASON_PREEMPTION_TIMER, 0, 0);
    case EVENT_NMI_WINDOW:
        vmx_leave(env, REASON_NMI_WINDOW, 0, 0);
    case EVENT_INTERRUPT_WINDOW:
        vmx_leave(env, REASON_INTERRUPT_WINDOW, 0, 0);
    case EVENT_VIRTUAL_INTERRUPT:
        vmx_take_virtual_interrupt(env);
        break;
    case EVENT_STEP:
        vmx_run_one_instruction(env);
        break;
    case EVENT_INACTIVE:
        vmx_stay_inactive(env);
    default:
        break;
    }
}

void vmx_check_intercept(CPUX86State *env, uint32_t type, uint64_t param, uintptr_t retaddr)
{
    uint32_t proc = env->vmx.proc;
    uint32_t proc2 = env->vmx.proc2;

    if (type >= SVM_EXIT_EXCP_BASE && type <= SVM_EXIT_EXCP_BASE + 31) {
        int vector = type - SVM_EXIT_EXCP_BASE;
        bool leaves = vector == EXCP0E_PAGE ? vmx_intercepts_page_fault(env, (uint32_t)param)
                                            : (env->vmx.exception_bitmap & (1U << vector)) != 0;
        if (leaves) {
            vmx_exception_exit(env, KIND_EXCEPTION, vector, (uint32_t)param,
                               vector == EXCP0E_PAGE ? env->vmx.fault_address : 0, retaddr);
        }
        return;
    }
    if (type >= SVM_EXIT_READ_DR0 && type <= SVM_EXIT_READ_DR0 + 7) {
        if (proc & PROC_MOV_DR) {
            vmx_register_exit(env, REASON_DR_ACCESS, (type - SVM_EXIT_READ_DR0) | 0x10, retaddr);
        }
        return;
    }
    if (type >= SVM_EXIT_WRITE_DR0 && type <= SVM_EXIT_WRITE_DR0 + 7) {
        if (proc & PROC_MOV_DR) {
            vmx_register_exit(env, REASON_DR_ACCESS, type - SVM_EXIT_WRITE_DR0, retaddr);
        }
        return;
    }

    switch (type) {
    /* Between two instructions, and so with no instruction to tell of. */
    case SVM_EXIT_INTR:
        if (env->vmx.pin & PIN_EXTERNAL_INTERRUPT) {
            if ((env->vmx.pin & PIN_POSTED_INTERRUPTS) && vmx_posted_notification(env)) {
                break;
            }
            vmx_leave(env, REASON_EXTERNAL_INTERRUPT, 0, 0);
        }
        break;
    case SVM_EXIT_NMI:
        if (env->vmx.pin & PIN_NMI) {
            env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_NMI;
            env->vmx.exit_intr_info = EVENT_VALID | (KIND_NMI << 8) | EXCP02_NMI;
            vmx_leave(env, REASON_EXCEPTION, 0, 0);
        }
        break;
    case SVM_EXIT_VINTR:
        vmx_serve_event(env);
        break;
    /* The operand is in what the translator has left of it. */
    case SVM_EXIT_GDTR_READ:
    case SVM_EXIT_IDTR_READ:
    case SVM_EXIT_GDTR_WRITE:
    case SVM_EXIT_IDTR_WRITE:
        if (proc2 & PROC2_DESCRIPTOR_TABLES) {
            vmx_operand_exit(env, REASON_GDTR_IDTR, retaddr);
        }
        break;
    case SVM_EXIT_LDTR_READ:
    case SVM_EXIT_TR_READ:
    case SVM_EXIT_LDTR_WRITE:
    case SVM_EXIT_TR_WRITE:
        if (proc2 & PROC2_DESCRIPTOR_TABLES) {
            vmx_operand_exit(env, REASON_LDTR_TR, retaddr);
        }
        break;
    case SVM_EXIT_CPUID:
        vmx_vmexit(env, REASON_CPUID, 0, retaddr);
    case SVM_EXIT_INVD:
        vmx_vmexit(env, REASON_INVD, 0, retaddr);
    case SVM_EXIT_XSETBV:
        vmx_vmexit(env, REASON_XSETBV, 0, retaddr);
    case SVM_EXIT_HLT:
        if (proc & PROC_HLT) {
            vmx_vmexit(env, REASON_HLT, 0, retaddr);
        }
        break;
    case SVM_EXIT_INVLPG:
        if (proc & PROC_INVLPG) {
            vmx_vmexit(env, REASON_INVLPG, param, retaddr);
        }
        break;
    case SVM_EXIT_RDPMC:
        if (proc & PROC_RDPMC) {
            vmx_vmexit(env, REASON_RDPMC, 0, retaddr);
        }
        break;
    case SVM_EXIT_RDTSC:
        if (proc & PROC_RDTSC) {
            vmx_vmexit(env, REASON_RDTSC, 0, retaddr);
        }
        break;
    case SVM_EXIT_RDTSCP:
        if (proc & PROC_RDTSC) {
            vmx_vmexit(env, REASON_RDTSCP, 0, retaddr);
        }
        break;
    case SVM_EXIT_PAUSE:
        if (vmx_intercepts_pause(env)) {
            vmx_vmexit(env, REASON_PAUSE, 0, retaddr);
        }
        break;
    case SVM_EXIT_MWAIT:
        if (proc & PROC_MWAIT) {
            vmx_vmexit(env, REASON_MWAIT, env->monitor_armed, retaddr);
        }
        break;
    case SVM_EXIT_MONITOR:
        if (proc & PROC_MONITOR) {
            vmx_vmexit(env, REASON_MONITOR, 0, retaddr);
        }
        break;
    case SVM_EXIT_WBINVD:
        if (proc2 & PROC2_WBINVD) {
            vmx_vmexit(env, REASON_WBINVD, 0, retaddr);
        }
        break;
    case SVM_EXIT_ICEBP:
        if (env->vmx.exception_bitmap & (1U << EXCP01_DB)) {
            vmx_exception_exit(env, KIND_PRIVILEGED_SOFTWARE_EXCEPTION, EXCP01_DB, 0, 0, retaddr);
        }
        env->vmx.injected = EVENT_VALID | (KIND_PRIVILEGED_SOFTWARE_EXCEPTION << 8) | EXCP01_DB;
        env->vmx.injected_length = env->vmx.insn_length;
        break;
    case SVM_EXIT_MSR:
        if (!env->uc->msr_access_from_host) {
            vmx_check_msr(env, param != 0, retaddr);
        }
        break;
    default:
        break;
    }
}

/* An instruction the guest has when its host says so, and that is an invalid
   opcode otherwise, before anything else it could be (25.3). */
static void vmx_need_control(CPUX86State *env, uint32_t control, uintptr_t retaddr)
{
    if (env->vmx.guest && !(env->vmx.proc2 & control)) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
}

void helper_vmx_check_rdtscp(CPUX86State *env)
{
    vmx_need_control(env, PROC2_RDTSCP, GETPC());
}

static void check_kernel_mode(CPUX86State *env, uintptr_t retaddr)
{
    if (env->hflags & HF_CPL_MASK) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
}

/* A host that asked for INVLPG gets INVPCID with it (25.1.3). */
void vmx_check_invpcid(CPUX86State *env, uintptr_t retaddr)
{
    vmx_need_control(env, PROC2_INVPCID, retaddr);
    check_kernel_mode(env, retaddr);
    if (env->vmx.guest && (env->vmx.proc & PROC_INVLPG)) {
        vmx_operand_exit(env, REASON_INVPCID, retaddr);
    }
}

/* XSAVES and XRSTORS. They leave a guest for the components that IA32_XSS
   and the bitmap of the host both name, and the register has none here. */
void vmx_check_xsaves(CPUX86State *env, uintptr_t retaddr)
{
    vmx_need_control(env, PROC2_XSAVES, retaddr);
    check_kernel_mode(env, retaddr);
}

/* RDRAND and RDSEED of the guest, where the host asked for them: the exit
   tells the register and the size of the operand. */
void helper_vmx_random(CPUX86State *env, int seed, int info)
{
    if (env->vmx.guest && (env->vmx.proc2 & (seed ? PROC2_RDSEED : PROC2_RDRAND))) {
        env->vmx.exit_insn_info = (uint32_t)info;
        vmx_vmexit(env, seed ? REASON_RDSEED : REASON_RDRAND, 0, GETPC());
    }
}

/* INT3 and INTO are exceptions of the program's making, which the host can
   ask for as it asks for the others. INT n with their vectors is not. */
void vmx_check_software_exception(CPUX86State *env, int vector, int length)
{
    if (env->vmx.exception_bitmap & (1U << vector)) {
        env->vmx.exit_intr_info = EVENT_VALID | (KIND_SOFTWARE_EXCEPTION << 8) | (uint32_t)vector;
        vmx_leave(env, REASON_EXCEPTION, 0, (uint32_t)length);
    }
}

/* An IN or OUT of the guest. param has what the SVM check is told: bit 0 for
   an IN, bit 2 for a string, bit 3 for a repeat, and the size from bit 4;
   and in bit 1 whether the port is an operand of the instruction. Ports that
   run over the end of their numbers are always the host's where it has maps
   of them. A string has an address, which goes with the exit. */
void vmx_check_io(CPUX86State *env, uint32_t port, uint32_t param, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    uint32_t size = (param >> 4) & 7;
    bool leaves = false;
    uint32_t i;

    if (env->vmx.proc & PROC_IO_BITMAPS) {
        leaves = port + size > 0x10000;
        for (i = 0; i < size && !leaves; ++i) {
            uint32_t one = port + i;
            hwaddr map = one < 0x8000 ? env->vmx.io_bitmap_a : env->vmx.io_bitmap_b;

            leaves = x86_ldub_phys(cs, map + (one & 0x7FFF) / 8) & (1U << (one & 7));
        }
    } else {
        leaves = env->vmx.proc & PROC_IO_ALWAYS;
    }
    if (!leaves) {
        return;
    }
    if (param & 4) {
        env->vmx.exit_insn_info = env->vmx.insn_info;
        env->vmx.exit_guest_linear = env->vmx.insn_linear;
    }
    vmx_vmexit(env, REASON_IO,
               (size - 1) | ((param & 1) << 3) | ((param & 4) << 2) | ((param & 8) << 2) | ((param & 2) << 5) |
                   ((uint64_t)port << 16),
               retaddr);
}

/* A control register read by the guest: the host's shadow shows through the
   mask, and a read the host asked for leaves the guest. */
target_ulong vmx_read_cr(CPUX86State *env, int reg, target_ulong value, uintptr_t retaddr)
{
    switch (reg) {
    case 0:
        return (value & ~env->vmx.cr0_mask) | (env->vmx.cr0_shadow & env->vmx.cr0_mask);
    case 4:
        return (value & ~env->vmx.cr4_mask) | (env->vmx.cr4_shadow & env->vmx.cr4_mask);
    case 3:
        if (env->vmx.proc & PROC_CR3_STORE) {
            vmx_register_exit(env, REASON_CR_ACCESS, 3 | 0x10, retaddr);
        }
        return value;
    case 8:
        if (env->vmx.proc & PROC_CR8_STORE) {
            vmx_register_exit(env, REASON_CR_ACCESS, 8 | 0x10, retaddr);
        }
        if (env->vmx.proc & PROC_TPR_SHADOW) {
            return (x86_ldl_phys(env_cpu(env), env->vmx.virtual_apic + VIRTUAL_TPR) >> 4) & 0xF;
        }
        return value;
    default:
        return value;
    }
}

/* A control register written by the guest: a bit the host owns may only be
   written as the shadow has it, and the host's own value stays under it. */
target_ulong vmx_write_cr(CPUX86State *env, int reg, target_ulong value, uintptr_t retaddr)
{
    switch (reg) {
    case 0:
        if ((value ^ env->vmx.cr0_shadow) & env->vmx.cr0_mask) {
            vmx_register_exit(env, REASON_CR_ACCESS, 0, retaddr);
        }
        return (value & ~env->vmx.cr0_mask) | (env->cr[0] & env->vmx.cr0_mask);
    case 4:
        if ((value ^ env->vmx.cr4_shadow) & env->vmx.cr4_mask) {
            vmx_register_exit(env, REASON_CR_ACCESS, 4, retaddr);
        }
        return (value & ~env->vmx.cr4_mask) | (env->cr[4] & env->vmx.cr4_mask);
    case 3:
        if (env->vmx.proc & PROC_CR3_LOAD) {
            uint32_t i;

            /* A value the host has named beforehand is loaded as it is. */
            for (i = 0; i < env->vmx.cr3_target_count; ++i) {
                if (env->vmx.cr3_targets[i] == value) {
                    return value;
                }
            }
            vmx_register_exit(env, REASON_CR_ACCESS, 3, retaddr);
        }
        return value;
    case 8:
        if (env->vmx.proc & PROC_CR8_LOAD) {
            vmx_register_exit(env, REASON_CR_ACCESS, 8, retaddr);
        }
        return value;
    default:
        return value;
    }
}

/*
 * A guest whose host shadows the task priority writes CR8 into the page of
 * its virtual APIC, and the processor's own priority stays the host's. What
 * comes back is whether the write went to the shadow.
 */
bool vmx_write_tpr(CPUX86State *env, target_ulong value)
{
    if (!(env->vmx.proc & PROC_TPR_SHADOW)) {
        return false;
    }
    vapic_write(env, VIRTUAL_TPR, (uint32_t)(value & 0xF) << 4);
    vmx_virtualize_tpr(env, env->vmx.insn_length);
    return true;
}

/* LMSW writes the low four bits of CR0, and cannot clear the first. What
   comes back is those four bits as the guest may have them. An operand in
   memory is told of with its address, as the translator has left it. */
target_ulong vmx_lmsw(CPUX86State *env, target_ulong value, uintptr_t retaddr)
{
    target_ulong mask = env->vmx.cr0_mask & 0xF;
    target_ulong differs = (value ^ env->vmx.cr0_shadow) & mask;

    if ((differs & 0xE) || ((differs & 1) && (value & 1))) {
        bool in_memory = env->vmx.insn_info != 0;

        env->vmx.exit_guest_linear = in_memory ? env->vmx.insn_linear : 0;
        vmx_vmexit(env, REASON_CR_ACCESS, (3U << 4) | (in_memory ? 1U << 6 : 0) | ((value & 0xFFFF) << 16), retaddr);
    }
    return (value & ~mask) | (env->cr[0] & mask);
}

/* CLTS: whether the guest may clear the bit. */
bool vmx_clts(CPUX86State *env, uintptr_t retaddr)
{
    if (!(env->vmx.cr0_mask & CR0_TS_MASK)) {
        return true;
    }
    if (env->vmx.cr0_shadow & CR0_TS_MASK) {
        vmx_vmexit(env, REASON_CR_ACCESS, 2U << 4, retaddr);
    }
    return false;
}

/*
 * What CR0 and CR4 cannot be in VMX operation, for a host and for its guest,
 * whose own bits these are after the host's were put in (25.3). An
 * unrestricted guest may do without protection and paging, but not without
 * the first alone.
 */
void vmx_check_fixed_bits(CPUX86State *env, int reg, target_ulong value, uintptr_t retaddr)
{
    uint64_t required = CR0_REQUIRED;
    bool fits = true;

    if (!env->vmx.on) {
        return;
    }
    if (reg == 0) {
        if (env->vmx.guest && (env->vmx.proc2 & PROC2_UNRESTRICTED)) {
            required &= ~(uint64_t)(CR0_PE_MASK | CR0_PG_MASK);
        }
        if (vmx_flat(env)) {
            value |= CR0_PG_MASK;
        }
        fits = (value & required) == required && !((value & CR0_PG_MASK) && !(value & CR0_PE_MASK)) &&
               !((value & CR0_PG_MASK) && (env->efer & MSR_EFER_LME) && !(env->cr[4] & CR4_PAE_MASK));
    } else if (reg == 4) {
        fits = (value & CR4_REQUIRED) == CR4_REQUIRED && !(value & ~x86_possible_cr4(env));
    }
    if (!fits) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
}

/*
 * The second translation of a guest with extended page tables: from what the
 * guest takes for a physical address to the machine's (28.2). What is asked
 * for is the address a linear one translates to, or an entry of the guest's
 * own page tables on the way there, or the four entries PAE paging loads with
 * CR3.
 */
typedef enum EPTAccess {
    ACCESS_OF_TRANSLATION,
    ACCESS_OF_TABLE,
    ACCESS_OF_PDPTES,
} EPTAccess;

/* What the guest's own page tables say of the linear address (bits 9 to 11 of
   the qualification). */
#define LINEAR_USER 1U
#define LINEAR_WRITABLE 2U
#define LINEAR_NO_EXECUTE 4U

void vmx_note_linear_rights(CPUX86State *env, bool user, bool writable, bool no_execute)
{
    env->vmx.linear_rights =
        (user ? LINEAR_USER : 0) | (writable ? LINEAR_WRITABLE : 0) | (no_execute ? LINEAR_NO_EXECUTE : 0);
}

static void vmx_use_ept(CPUX86State *env, uint64_t pointer)
{
    env->vmx.ept_root = pointer & 0x000FFFFFFFFFF000ULL;
    env->vmx.ept_flags = (pointer & EPTP_FLAGS) != 0;
}

/* The right to execute at the linear address at hand: at a user-mode address
   it is another bit where the host has execute rights by the guest's mode. */
static uint64_t ept_execute_right(CPUX86State *env)
{
    return (env->vmx.proc2 & PROC2_MODE_EXECUTE) && (env->vmx.linear_rights & LINEAR_USER) ? EPT_USER_EXECUTE : EPT_EXECUTE;
}

/* An entry that is there can still be one that means nothing (28.2.3.1). */
static bool ept_entry_fits(uint64_t entry, int level)
{
    uint64_t reserved = 0;
    uint32_t type = EPT_MEMORY_TYPE(entry);

    if ((entry & (EPT_READ | EPT_WRITE)) == EPT_WRITE || PHYSICAL_RESERVED(entry & 0x000FFFFFFFFFFFFFULL)) {
        return false;
    }
    if (level == 0 || (level < EPT_LEVELS - 1 && (entry & EPT_PAGE))) {
        reserved = ((1ULL << (9 * level)) - 1) << 12;
        return !(entry & reserved) && type != 2 && type != 3 && type != 7;
    }
    reserved = level == EPT_LEVELS - 1 ? 0xF8 : 0x78;
    return !(entry & reserved);
}

/*
 * An access the tables do not allow leaves the guest - or is the guest's own
 * exception, where its host has the two of them settle such a thing without it
 * and the entry does not object: with what the exit would have said in the
 * page the host has named, which has to be free (25.5.6).
 */
static void QEMU_NORETURN vmx_ept_violation(CPUX86State *env, hwaddr gphys, uint64_t access, uint64_t rights,
                                            uint64_t entry, EPTAccess kind)
{
    CPUState *cs = env_cpu(env);
    hwaddr information = env->vmx.ve_information;
    uint64_t qualification = access | ((rights & EPT_RIGHTS) << VIOLATION_RIGHTS_SHIFT) | vmx_nmi_unblocked(env);

    if ((env->vmx.proc2 & PROC2_MODE_EXECUTE) && (rights & EPT_USER_EXECUTE)) {
        qualification |= VIOLATION_USER_EXECUTE;
    }
    if (kind != ACCESS_OF_PDPTES) {
        qualification |= VIOLATION_LINEAR_VALID;
        env->vmx.exit_guest_linear = env->vmx.fault_address;
    }
    if (kind == ACCESS_OF_TRANSLATION) {
        qualification |= VIOLATION_OF_TRANSLATION | ((uint64_t)env->vmx.linear_rights << VIOLATION_LINEAR_SHIFT);
    }
    env->vmx.exit_guest_physical = gphys;

    if ((env->vmx.proc2 & PROC2_EPT_VE) && !(entry & EPT_SUPPRESS_VE) && (env->cr[0] & CR0_PE_MASK) &&
        !vmx_delivering(env) && !x86_ldl_phys(cs, information + VE_BUSY)) {
        x86_stl_phys(cs, information + VE_REASON, REASON_EPT_VIOLATION);
        x86_stl_phys(cs, information + VE_BUSY, 0xFFFFFFFFU);
        x86_stq_phys(cs, information + VE_QUALIFICATION, qualification);
        x86_stq_phys(cs, information + VE_LINEAR, env->vmx.exit_guest_linear);
        x86_stq_phys(cs, information + VE_PHYSICAL, gphys);
        x86_stw_phys(cs, information + VE_EPTP_INDEX, env->vmx.eptp_index);
        env->vmx.exit_guest_physical = 0;
        env->vmx.exit_guest_linear = 0;
        raise_exception_ra(env, EXCP14_VE, env->retaddr);
    }
    vmx_vmexit(env, REASON_EPT_VIOLATION, qualification, env->retaddr);
}

/* Where the entry for an address is in a table, which the entry above it
   names, so many tables below the uppermost one. */
static hwaddr ept_place(uint64_t above, hwaddr gphys, int depth)
{
    return (above & 0x000FFFFFFFFFF000ULL) + ((gphys >> (12 + 9 * (EPT_LEVELS - 1 - depth))) & 0x1FF) * 8;
}

/*
 * The flags are set by a translation that is made: accessed in every entry on
 * the way, dirty in the last one by a write (28.2.4). Where the host has the
 * modified pages logged, a page that becomes dirty is written into its log,
 * and a log that is full brings the processor out before any flag is set
 * (28.2.5).
 */
static void vmx_set_ept_flags(CPUX86State *env, hwaddr gphys, const EPTWalk *walk, bool write)
{
    CPUState *cs = env_cpu(env);
    const uint64_t *entries = walk->entries;
    const int used = walk->used;
    bool logs = env->vmx.proc2 & PROC2_PML;
    bool dirties = write && !(entries[used - 1] & EPT_DIRTY);
    bool changes = dirties;
    int i;

    for (i = 0; i < used; ++i) {
        changes = changes || !(entries[i] & EPT_ACCESSED);
    }
    if (!changes) {
        return;
    }
    if (logs && env->vmx.pml_index >= PML_ENTRIES) {
        vmx_vmexit(env, REASON_PML_FULL, vmx_nmi_unblocked(env), env->retaddr);
    }
    for (i = 0; i < used; ++i) {
        uint64_t with_flags = entries[i] | EPT_ACCESSED | (dirties && i == used - 1 ? EPT_DIRTY : 0);

        if (with_flags != entries[i]) {
            x86_stq_phys(cs, ept_place(i ? entries[i - 1] : walk->root, gphys, i), with_flags);
        }
    }
    if (logs && dirties) {
        x86_stq_phys(cs, env->vmx.pml_address + env->vmx.pml_index * 8, gphys & ~(hwaddr)0xFFF);
        --env->vmx.pml_index;
    }
}

static const EPTWalk *vmx_ept_walk(CPUState *cs, hwaddr gphys, uint64_t access, uint64_t present, EPTAccess kind)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    const hwaddr page = gphys & ~(hwaddr)0xFFF;
    const hwaddr no_page = ~(hwaddr)0;
    EPTWalk *walk = &cpu->ept_walks[(gphys >> 12) % ARRAY_SIZE(cpu->ept_walks)];
    uint64_t entry = env->vmx.ept_root;
    bool is_memory = true;
    int i;

    if (cpu->ept_walks_map != cs->memory_map_changes) {
        memset(cpu->ept_walks, -1, sizeof(cpu->ept_walks));
        cpu->ept_walks_map = cs->memory_map_changes;
    }
    if (walk->page == page && walk->root == env->vmx.ept_root && walk->present == present) {
        for (i = 0; i < walk->used && ldq_p(walk->places[i]) == walk->entries[i]; ++i) {
        }
        if (i == walk->used) {
            return walk;
        }
    }

    walk->page = no_page;
    walk->root = env->vmx.ept_root;
    walk->present = present;
    i = 0;
    do {
        const hwaddr place = ept_place(entry, gphys, i);

        walk->places[i] = cs->uc->x86_physical ? NULL : cpu_physical_ram(cs, place, sizeof(entry));
        is_memory = is_memory && walk->places[i];
        entry = walk->places[i] ? ldq_p(walk->places[i]) : x86_ldq_phys(cs, place);
        walk->entries[i++] = entry;
        if (!(entry & present)) {
            vmx_ept_violation(env, gphys, access, 0, entry, kind);
        }
        if (!ept_entry_fits(entry, EPT_LEVELS - i)) {
            env->vmx.exit_guest_physical = gphys;
            vmx_vmexit(env, REASON_EPT_MISCONFIGURATION, 0, env->retaddr);
        }
    } while (i < EPT_LEVELS && !(entry & EPT_PAGE));
    walk->used = i;
    walk->page = is_memory ? page : no_page;
    return walk;
}

static hwaddr vmx_ept_translate(CPUState *cs, hwaddr gphys, uint64_t access, EPTAccess kind, int *prot)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    uint64_t execute = ept_execute_right(env);
    uint64_t present = EPT_RIGHTS | ((env->vmx.proc2 & PROC2_MODE_EXECUTE) ? EPT_USER_EXECUTE : 0);
    uint64_t needed = (access & (VIOLATION_READ | VIOLATION_WRITE)) | ((access & VIOLATION_FETCH) ? execute : 0);
    const EPTWalk *walk = vmx_ept_walk(cs, gphys, access, present, kind);
    const uint64_t entry = walk->entries[walk->used - 1];
    const uint64_t page_mask = (1ULL << (12 + 9 * (EPT_LEVELS - walk->used))) - 1;
    uint64_t rights = present;
    int i;

    for (i = 0; i < walk->used; ++i) {
        rights &= walk->entries[i];
    }

    if ((rights & needed) != needed) {
        vmx_ept_violation(env, gphys, access, rights, entry, kind);
    }
    if (env->vmx.ept_flags) {
        vmx_set_ept_flags(env, gphys, walk, access & VIOLATION_WRITE);
    }

    if (prot) {
        /* A page that is not dirty is not remembered as one that can be
           written, so that the first write comes here. */
        bool clean = env->vmx.ept_flags && !(access & VIOLATION_WRITE) && !(entry & EPT_DIRTY);

        *prot &= ((rights & EPT_READ) ? PAGE_READ : 0) | ((rights & EPT_WRITE) && !clean ? PAGE_WRITE : 0) |
                 ((rights & execute) ? PAGE_EXEC : 0);
    }
    return (entry & 0x000FFFFFFFFFF000ULL & ~page_mask) | (gphys & page_mask);
}

/* A page walk of the guest's that comes to the page its host has named for
   the APIC is one no virtual APIC answers (29.4.5). */
static void vmx_check_apic_page(CPUX86State *env, hwaddr address)
{
    if ((env->vmx.proc2 & PROC2_APIC_ACCESSES) && !((address ^ env->vmx.apic_access) & ~(hwaddr)0xFFF)) {
        vmx_vmexit(env, REASON_APIC_ACCESS, (vmx_delivering(env) ? 10U : 15U) << 12, env->retaddr);
    }
}

/*
 * The address the engine has memory at for an access of a guest under
 * extended page tables. With paging, that is where the tables lead from the
 * guest's physical address, and an access without rights to give back is one
 * to the guest's own page tables: a read, or with accessed and dirty flags a
 * write as well (28.2.3.2). For an embedder that runs the processor without
 * paging (uc_x86_physical_memory) what comes in is the linear address as the
 * engine maps it: the embedder says which physical address lies under the
 * linear one, the hypervisor's tables are asked about that, and where they
 * lead somewhere else the embedder says at which linear address that is.
 */
hwaddr vmx_ept_address(CPUState *cs, hwaddr gphys, MMUAccessType access_type, int *prot)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    struct uc_struct *uc = cs->uc;
    uint64_t access = access_type == MMU_DATA_STORE   ? VIOLATION_WRITE
                      : access_type == MMU_INST_FETCH ? VIOLATION_FETCH
                                                      : VIOLATION_READ;
    uint64_t guest_physical = 0;
    uint64_t host_physical;
    uint64_t linear = 0;
    bool known = false;

    if (!uc->x86_translate) {
        if (prot) {
            return vmx_ept_translate(cs, gphys, access, ACCESS_OF_TRANSLATION, prot);
        }
        env->vmx.walked_entry = gphys;
        host_physical = vmx_ept_translate(cs, gphys, VIOLATION_READ | (env->vmx.ept_flags ? VIOLATION_WRITE : 0),
                                          ACCESS_OF_TABLE, NULL);
        vmx_check_apic_page(env, host_physical);
        return host_physical;
    }

    JIT_CALLBACK_GUARD_VAR(known, uc->x86_translate(uc, env->vmx.fault_address, true, &guest_physical, uc->x86_physical_data));
    /* Memory the embedder's page tables do not have is not the guest's. */
    if (!known) {
        return gphys;
    }
    host_physical = vmx_ept_translate(cs, guest_physical, access, ACCESS_OF_TRANSLATION, prot);
    if (((host_physical ^ guest_physical) & ~(uint64_t)0xFFF) == 0) {
        return gphys;
    }
    JIT_CALLBACK_GUARD_VAR(known, uc->x86_translate(uc, host_physical, false, &linear, uc->x86_physical_data));
    /* A frame that is nowhere in the engine: an address nothing is mapped at. */
    return known ? (linear & 0x0000FFFFFFFFFFFFULL) : 0x000F000000000000ULL;
}

/* The guest's page walk sets a flag in the entry it has just read, which is a
   write to it. Where the tables have flags themselves the walk was one
   already. */
void vmx_write_walked_entry(CPUState *cs)
{
    CPUX86State *env = &X86_CPU(cs)->env;

    if (!env->vmx.ept_flags) {
        vmx_ept_translate(cs, env->vmx.walked_entry, VIOLATION_WRITE, ACCESS_OF_TABLE, NULL);
    }
}

/*
 * The four entries of the uppermost table with PAE paging are read when CR3 is
 * loaded, or when paging changes, and kept (Intel SDM 3A 4.4.1). Only a guest
 * with extended page tables can tell: what its host finds of them in the
 * control structure, and leaves there, is what it runs with. An entry that
 * cannot be is a fault of the instruction that loads it.
 */
void vmx_load_pdptes(CPUX86State *env, uint64_t cr0, uint64_t cr3, uint64_t cr4, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    uint64_t entries[4];
    hwaddr table;
    int i;

    if (!env->vmx.ept || !vmx_uses_pae(cr0, cr4, (env->efer & MSR_EFER_LME) != 0)) {
        return;
    }
    env->retaddr = retaddr;
    table = vmx_ept_translate(cs, cr3 & 0xFFFFFFE0ULL, VIOLATION_READ, ACCESS_OF_PDPTES, NULL);
    for (i = 0; i < 4; ++i) {
        entries[i] = x86_ldq_phys(cs, table + i * 8);
        if (!vmx_pdpte_fits(entries[i])) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
        }
    }
    memcpy(env->vmx.pdptes, entries, sizeof(entries));
}

/* The registers of the page that are read, and those that are written, in
   the page of the virtual APIC where the host virtualizes the APIC's
   registers (29.4.2 and 29.4.3). */
static bool apic_register_virtual(uint32_t offset, bool write)
{
    switch (offset) {
    case 0x20:
    case VIRTUAL_TPR:
    case VIRTUAL_EOI:
    case 0xD0:
    case 0xE0:
    case 0xF0:
    case 0x280:
    case VIRTUAL_ICR:
    case VIRTUAL_ICR_HIGH:
    case 0x380:
    case 0x3E0:
        return true;
    case 0x30:
        return !write;
    default:
        return (offset >= 0x320 && offset <= 0x370) || (!write && offset >= VIRTUAL_ISR && offset <= 0x270);
    }
}

/* Whether an access to the page of the APIC is one to the virtual APIC: of
   at most four bytes within a register, by a guest whose host shadows the
   task priority, and to a register the host's settings give it. Where the
   host does not virtualize the APIC's registers it is one that begins with
   the first byte of the task priority or, for a write whose interrupts are
   virtual, of the registers that end and send them. */
static bool apic_access_virtual(CPUX86State *env, uint32_t offset, uint32_t size, MMUAccessType access_type)
{
    bool write = access_type == MMU_DATA_STORE;

    if (!(env->vmx.proc & PROC_TPR_SHADOW) || access_type == MMU_INST_FETCH || (offset & 0xF) + size > 4) {
        return false;
    }
    if (env->vmx.proc2 & PROC2_APIC_REGISTERS) {
        return apic_register_virtual(offset & ~0xFU, write);
    }
    return offset == VIRTUAL_TPR ||
           (write && (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) && (offset == VIRTUAL_EOI || offset == VIRTUAL_ICR));
}

/*
 * An access of the guest that comes to the page its host has named for the
 * APIC. It leaves the guest, with the place in the page and the kind of the
 * access - but for the registers that are the virtual APIC's, which are read
 * and written in its page (29.4). What a write does to the guest
 * is done behind the instruction, so the instruction is run again as a block
 * of its own. Nothing of the page is remembered: every access to it comes
 * here.
 */
hwaddr vmx_apic_access(CPUState *cs, hwaddr paddr, int size, MMUAccessType access_type, int *prot, int *page_size)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    uint32_t offset = (uint32_t)(paddr & 0xFFF);
    bool write = access_type == MMU_DATA_STORE;

    if (!(env->vmx.proc2 & PROC2_APIC_ACCESSES) || ((paddr ^ env->vmx.apic_access) & ~(hwaddr)0xFFF)) {
        return paddr;
    }
    if (!apic_access_virtual(env, offset, (uint32_t)size, access_type) || (write && !env->retaddr)) {
        uint32_t kind = vmx_delivering(env) ? 3U : write ? 1U : access_type == MMU_INST_FETCH ? 2U : 0U;

        vmx_vmexit(env, REASON_APIC_ACCESS, offset | (kind << 12), env->retaddr);
    }
    /* The instruction that writes, for the comparison. */
    if (write) {
        cpu_restore_state(cs, env->retaddr, false);
    }
    if (write && !(env->vmx.apic_step && env->eip == env->vmx.apic_step_eip)) {
        cpu_restore_state(cs, env->retaddr, true);
        env->vmx.apic_step = true;
        env->vmx.apic_step_eip = env->eip;
        /* The one instruction of the monitor trap flag is still to be run. */
        if (env->vmx.monitor_pending) {
            env->vmx.monitor_pending = false;
            env->vmx.monitor_step = true;
        }
        cs->cflags_next_tb = 1 | curr_cflags();
        cpu_count_insn_again(cs);
        cpu_loop_exit_noexc(cs);
    }
    if (write) {
        env->vmx.apic_written = true;
        env->vmx.apic_write_offset = offset & ~0xFU;
        cs->interrupt_request |= CPU_INTERRUPT_VIRQ;
    }
    *page_size = 1;
    *prot = write ? (PAGE_READ | PAGE_WRITE) : PAGE_READ;
    return env->vmx.virtual_apic | offset;
}

/*
 * RDMSR and WRMSR of a register of the x2APIC by a guest whose host
 * virtualizes the x2APIC. The task priority is the one in the page of the
 * virtual APIC; where the host virtualizes the APIC's registers every
 * register is read there, and where it has virtual interrupts delivered the
 * end of an interrupt and an interrupt to itself are the virtual APIC's
 * (29.5). What comes back is whether the instruction was that.
 */
bool vmx_x2apic_msr(CPUX86State *env, bool write, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    uint32_t index = (uint32_t)env->regs[R_ECX];
    uint64_t value = (uint32_t)env->regs[R_EAX] | ((uint64_t)(uint32_t)env->regs[R_EDX] << 32);
    bool interrupts = (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) != 0;

    if (!env->vmx.guest || env->uc->msr_access_from_host || !(env->vmx.proc2 & PROC2_X2APIC) || index < MSR_X2APIC_FIRST ||
        index > MSR_X2APIC_LAST) {
        return false;
    }
    if (!write) {
        hwaddr place = env->vmx.virtual_apic + ((index & 0xFF) << 4);

        if (!(env->vmx.proc2 & PROC2_APIC_REGISTERS) && index != MSR_X2APIC_TPR) {
            return false;
        }
        env->regs[R_EAX] = x86_ldl_phys(cs, place);
        env->regs[R_EDX] = x86_ldl_phys(cs, place + 4);
        return true;
    }

    if (index == MSR_X2APIC_TPR) {
        if (value & ~0xFFULL) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
        }
        x86_stq_phys(cs, env->vmx.virtual_apic + VIRTUAL_TPR, value);
        vmx_virtualize_tpr(env, env->vmx.insn_length);
    } else if (index == MSR_X2APIC_EOI && interrupts) {
        if (value) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
        }
        x86_stq_phys(cs, env->vmx.virtual_apic + VIRTUAL_EOI, 0);
        vmx_virtualize_eoi(env, env->vmx.insn_length);
    } else if (index == MSR_X2APIC_SELF_IPI && interrupts) {
        if (value & ~0xFFULL) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
        }
        x86_stq_phys(cs, env->vmx.virtual_apic + VIRTUAL_SELF_IPI, value);
        /* A vector no interrupt can have is for the host to see (29.5). */
        if (!(value & 0xF0)) {
            env->eip += env->vmx.insn_length;
            vmx_leave(env, REASON_APIC_WRITE, VIRTUAL_SELF_IPI, 0);
        }
        vmx_virtualize_self_ipi(env, (uint8_t)value);
    } else {
        return false;
    }
    /* An interrupt the write has let in is the guest's before its next
       instruction. */
    if (vmx_virtual_interrupt_ready(env)) {
        env->eip += env->vmx.insn_length;
        cpu_loop_exit_noexc(cs);
    }
    return true;
}

/* --- The instructions ----------------------------------------------------- */

/* Every instruction of VMX but VMXON: outside VMX operation it is no
   instruction, in a guest it leaves the guest, and it is the host's kernel's.
   In which modes it is one the translator knows. */
static void vmx_instruction(CPUX86State *env, uint32_t reason, bool operand, uintptr_t retaddr)
{
    if (!env->vmx.on) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->vmx.guest) {
        if (operand) {
            vmx_operand_exit(env, reason, retaddr);
        }
        vmx_vmexit(env, reason, 0, retaddr);
    }
    if ((env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
}

void helper_vmxon(CPUX86State *env, target_ulong address)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint64_t pointer;

    if (!(env->cr[4] & CR4_VMXE_MASK) || !(env->features[FEAT_1_ECX] & CPUID_EXT_VMX)) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->vmx.on) {
        vmx_instruction(env, REASON_VMXON, true, retaddr);
        vmx_fail(env, ERROR_VMXON_IN_ROOT);
        return;
    }
    /* The firmware has to have allowed it, and locked that; and the processor
       has to be in the mode VMX operation is for, with every address line. */
    if ((env->hflags & HF_CPL_MASK) != 0 || (env->msr_ia32_feature_control & 5) != 5 ||
        (vmx_shown_cr0(env) & CR0_REQUIRED) != CR0_REQUIRED || (env->cr[4] & ~x86_possible_cr4(env)) || env->a20_mask != -1) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }

    pointer = cpu_ldq_data_ra(env, address, retaddr);
    if (!vmx_page_address(pointer) || x86_ldl_phys(cs, pointer) != VMCS_REVISION) {
        vmx_flags(env, CC_C);
        return;
    }
    env->vmx.on = true;
    env->vmx.region = pointer;
    env->vmx.vmcs = VMCS_NONE;
    env->monitor_armed = false;
    vmx_succeed(env);
}

void helper_vmxoff(CPUX86State *env)
{
    vmx_instruction(env, REASON_VMXOFF, false, GETPC());
    env->vmx.on = false;
    env->vmx.left_guest = false;
    env->vmx.vmcs = VMCS_NONE;
    env->monitor_armed = false;
    vmx_succeed(env);
}

void helper_vmclear(CPUX86State *env, target_ulong address)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint64_t pointer;

    vmx_instruction(env, REASON_VMCLEAR, true, retaddr);
    pointer = cpu_ldq_data_ra(env, address, retaddr);
    if (!vmx_page_address(pointer)) {
        vmx_fail(env, ERROR_VMCLEAR_ADDRESS);
        return;
    }
    if (pointer == env->vmx.region) {
        vmx_fail(env, ERROR_VMCLEAR_VMXON);
        return;
    }
    x86_stl_phys(cs, pointer + VMCS_LAUNCH_STATE, 0);
    if (pointer == env->vmx.vmcs) {
        env->vmx.vmcs = VMCS_NONE;
    }
    vmx_succeed(env);
}

void helper_vmptrld(CPUX86State *env, target_ulong address)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint64_t pointer;

    vmx_instruction(env, REASON_VMPTRLD, true, retaddr);
    pointer = cpu_ldq_data_ra(env, address, retaddr);
    if (!vmx_page_address(pointer)) {
        vmx_fail(env, ERROR_VMPTRLD_ADDRESS);
        return;
    }
    if (pointer == env->vmx.region) {
        vmx_fail(env, ERROR_VMPTRLD_VMXON);
        return;
    }
    if ((x86_ldl_phys(cs, pointer) & ~VMCS_SHADOW) != VMCS_REVISION) {
        vmx_fail(env, ERROR_VMPTRLD_REVISION);
        return;
    }
    env->vmx.vmcs = pointer;
    vmx_succeed(env);
}

void helper_vmptrst(CPUX86State *env, target_ulong address)
{
    uintptr_t retaddr = GETPC();

    vmx_instruction(env, REASON_VMPTRST, true, retaddr);
    cpu_stq_data_ra(env, address, env->vmx.vmcs, retaddr);
    vmx_succeed(env);
}

/*
 * The structure a VMREAD or VMWRITE is for. The host's is the current one. A
 * guest whose host shadows the structure reads and writes the one the link of
 * the current structure names, but for the fields its host keeps to itself in
 * the two bitmaps; any other guest is left.
 */
static hwaddr vmx_field_structure(CPUX86State *env, target_ulong field, bool write, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);

    if (!env->vmx.on) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->vmx.guest) {
        hwaddr map = write ? env->vmx.vmwrite_bitmap : env->vmx.vmread_bitmap;

        if (!(env->vmx.proc2 & PROC2_SHADOW_VMCS) || (field >> 15) ||
            (x86_ldub_phys(cs, map + (field >> 3)) & (1U << (field & 7)))) {
            vmx_operand_exit(env, write ? REASON_VMWRITE : REASON_VMREAD, retaddr);
        }
    }
    if ((env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    return env->vmx.guest ? env->vmx.shadow : env->vmx.vmcs;
}

static void vmx_field_fail(CPUX86State *env, hwaddr structure)
{
    vmx_flags(env, CC_Z);
    vmcs_set_at(env, structure, F_INSTRUCTION_ERROR, ERROR_FIELD);
}

/* The other operand of VMREAD and VMWRITE is in memory (bit 0 of form) or in a
   register, and has 64 bits (bit 1) or 32. */
#define FORM_MEMORY 1
#define FORM_64_BITS 2

/* VMREAD: a fault of the operand in memory comes after what the instruction
   itself can fail for. */
void helper_vmread(CPUX86State *env, target_ulong field, int reg, target_ulong address, int form)
{
    uintptr_t retaddr = GETPC();
    hwaddr structure = vmx_field_structure(env, field, false, retaddr);
    uint64_t value;

    if (structure == VMCS_NONE) {
        vmx_flags(env, CC_C);
        return;
    }
    if ((field >> 32) || !vmcs_has_field(env, (uint32_t)field)) {
        vmx_field_fail(env, structure);
        return;
    }

    value = vmcs_get_at(env, structure, (uint32_t)field);
    if (!(form & FORM_64_BITS)) {
        value = (uint32_t)value;
    }
    if (!(form & FORM_MEMORY)) {
        env->regs[reg] = value;
    } else if (form & FORM_64_BITS) {
        cpu_stq_data_ra(env, address, value, retaddr);
    } else {
        cpu_stl_data_ra(env, address, (uint32_t)value, retaddr);
    }
    vmx_succeed(env);
}

/* VMWRITE: the operand in memory is read before the field is looked at. */
void helper_vmwrite(CPUX86State *env, target_ulong field, target_ulong operand, int form)
{
    uintptr_t retaddr = GETPC();
    hwaddr structure = vmx_field_structure(env, field, true, retaddr);
    uint64_t value = operand;

    if (structure == VMCS_NONE) {
        vmx_flags(env, CC_C);
        return;
    }
    if (form & FORM_MEMORY) {
        value = (form & FORM_64_BITS) ? cpu_ldq_data_ra(env, operand, retaddr) : cpu_ldl_data_ra(env, operand, retaddr);
    }
    if ((field >> 32) || !vmcs_has_field(env, (uint32_t)field)) {
        vmx_field_fail(env, structure);
        return;
    }
    vmcs_set_at(env, structure, (uint32_t)field, value);
    vmx_succeed(env);
}

/* A guest may call its host from any mode and any ring; for a host the
   instruction is one of its kernel's, and there is no monitor of
   system-management mode it could reach. */
void helper_vmcall(CPUX86State *env)
{
    uintptr_t retaddr = GETPC();

    if (!env->vmx.on || (!env->vmx.guest && ((env->eflags & VM_MASK) ||
                                             ((env->hflags & HF_LMA_MASK) && !(env->hflags & HF_CS64_MASK))))) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    vmx_instruction(env, REASON_VMCALL, false, retaddr);
    vmx_fail(env, ERROR_VMCALL_IN_ROOT);
}

/*
 * VMFUNC: a function the host has given its guest, which runs without leaving
 * the guest. The one there is takes another root of the extended page tables
 * out of the host's list, by its number in ECX (25.5.5).
 */
void helper_vmfunc(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint32_t function = (uint32_t)env->regs[R_EAX];
    uint32_t number = (uint32_t)env->regs[R_ECX];
    uint64_t pointer;

    if (!env->vmx.guest || !(env->vmx.proc2 & PROC2_VM_FUNCTIONS) || function > 63) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (!(env->vmx.functions & (1ULL << function)) || number >= EPTP_LIST_ENTRIES) {
        vmx_vmexit(env, REASON_VMFUNC, 0, retaddr);
    }
    pointer = x86_ldq_phys(cs, env->vmx.eptp_list + number * 8);
    if (!vmx_ept_pointer_fits(pointer)) {
        vmx_vmexit(env, REASON_VMFUNC, 0, retaddr);
    }
    vmcs_set(env, F_EPT_POINTER, pointer);
    vmcs_set(env, F_EPTP_INDEX, number);
    env->vmx.eptp_index = (uint16_t)number;
    vmx_use_ept(env, pointer);
    tlb_flush(cs);
}

static bool ept_descriptor_fits(uint64_t type, uint64_t pointer)
{
    return type == 2 || (type == 1 && vmx_ept_pointer_fits(pointer));
}

static bool vpid_descriptor_fits(uint64_t type, uint64_t vpid, uint64_t address)
{
    if (type > 3 || (vpid >> 16)) {
        return false;
    }
    return type == 2 || (vpid && (type != 0 || x86_canonical(address)));
}

/* INVEPT and INVVPID: what they throw away of the translations the processor
   remembers is all it remembers. */
void helper_vmx_invalidate(CPUX86State *env, target_ulong type, target_ulong address, int vpid)
{
    uintptr_t retaddr = GETPC();
    uint64_t low = 0;
    uint64_t high = 0;

    vmx_instruction(env, vpid ? REASON_INVVPID : REASON_INVEPT, true, retaddr);
    if (vpid ? type <= 3 : (type == 1 || type == 2)) {
        low = cpu_ldq_data_ra(env, address, retaddr);
        high = cpu_ldq_data_ra(env, address + 8, retaddr);
    }
    if (!(vpid ? vpid_descriptor_fits(type, low, high) : ept_descriptor_fits(type, low))) {
        vmx_fail(env, ERROR_INVEPT_OPERAND);
        return;
    }
    tlb_flush(env_cpu(env));
    vmx_succeed(env);
}

/* --- The entry into the guest ----------------------------------------------- */

static void vmx_load_segment(CPUX86State *env, int index, SegmentCache *segment)
{
    uint32_t rights = (uint32_t)vmcs_get(env, F_GUEST_ES_ACCESS + index * 2);
    uint32_t flags = ((rights & 0xFF) << 8) | (((rights >> 12) & 0xF) << 20);
    uint32_t selector = (uint32_t)vmcs_get(env, F_GUEST_ES_SELECTOR + index * 2);
    uint64_t base = vmcs_get(env, F_GUEST_ES_BASE + index * 2);
    uint32_t limit = (uint32_t)vmcs_get(env, F_GUEST_ES_LIMIT + index * 2);

    /* Of a segment that cannot be used the privilege level is what counts,
       which is the guest's where it is the one of the stack (26.3.2.2). */
    if (rights & 0x10000) {
        flags &= DESC_DPL_MASK;
        flags |= index == 2 ? DESC_B_MASK : 0;
    }
    if (segment) {
        segment->selector = selector;
        segment->base = base;
        segment->limit = limit;
        segment->flags = flags;
    } else {
        cpu_x86_load_seg_cache(env, segment_order[index], selector, base, limit, flags);
    }
}

static void vmx_load_controls(CPUX86State *env, const VMXControls *controls)
{
    int i;

    env->vmx.pin = controls->pin;
    env->vmx.proc = controls->proc;
    env->vmx.proc2 = controls->proc2;
    env->vmx.cr3_target_count = (uint32_t)vmcs_get(env, F_CR3_TARGET_COUNT);
    for (i = 0; i < 4; ++i) {
        env->vmx.cr3_targets[i] = vmcs_get(env, F_CR3_TARGET + i * 2);
        env->vmx.eoi_exit[i] = vmcs_get(env, F_EOI_EXIT + i * 2);
    }
    env->vmx.exception_bitmap = (uint32_t)vmcs_get(env, F_EXCEPTION_BITMAP);
    env->vmx.pf_mask = (uint32_t)vmcs_get(env, F_PF_ERROR_MASK);
    env->vmx.pf_match = (uint32_t)vmcs_get(env, F_PF_ERROR_MATCH);
    env->vmx.cr0_mask = vmcs_get(env, F_CR0_MASK);
    env->vmx.cr4_mask = vmcs_get(env, F_CR4_MASK);
    env->vmx.cr0_shadow = vmcs_get(env, F_CR0_SHADOW);
    env->vmx.cr4_shadow = vmcs_get(env, F_CR4_SHADOW);
    env->vmx.msr_bitmap = vmcs_get(env, F_MSR_BITMAP);
    env->vmx.io_bitmap_a = vmcs_get(env, F_IO_BITMAP_A);
    env->vmx.io_bitmap_b = vmcs_get(env, F_IO_BITMAP_B);
    env->vmx.virtual_apic = vmcs_get(env, F_VIRTUAL_APIC);
    env->vmx.tpr_threshold = (uint32_t)vmcs_get(env, F_TPR_THRESHOLD);
    env->vmx.shadow = (controls->proc2 & PROC2_SHADOW_VMCS) ? vmcs_get(env, F_VMCS_LINK) : VMCS_NONE;
    env->vmx.vmread_bitmap = vmcs_get(env, F_VMREAD_BITMAP);
    env->vmx.vmwrite_bitmap = vmcs_get(env, F_VMWRITE_BITMAP);
    env->vmx.functions = (controls->proc2 & PROC2_VM_FUNCTIONS) ? vmcs_get(env, F_VM_FUNCTIONS) : 0;
    env->vmx.eptp_list = vmcs_get(env, F_EPTP_LIST);
    env->vmx.eptp_index = (uint16_t)vmcs_get(env, F_EPTP_INDEX);
    env->vmx.ve_information = vmcs_get(env, F_VE_INFORMATION);
    env->vmx.pml_address = vmcs_get(env, F_PML_ADDRESS);
    env->vmx.pml_index = (uint16_t)vmcs_get(env, F_GUEST_PML_INDEX);
    env->vmx.ple_gap = (uint32_t)vmcs_get(env, F_PLE_GAP);
    env->vmx.ple_window = (uint32_t)vmcs_get(env, F_PLE_WINDOW);
    env->vmx.pause_seen = false;
    env->vmx.apic_access = vmcs_get(env, F_APIC_ACCESS);
    env->vmx.rvi = (uint8_t)vmcs_get(env, F_GUEST_INTERRUPT_STATUS);
    env->vmx.svi = (uint8_t)(vmcs_get(env, F_GUEST_INTERRUPT_STATUS) >> 8);
    env->vmx.posted_vector = (uint32_t)vmcs_get(env, F_POSTED_VECTOR) & 0xFF;
    env->vmx.posted_descriptor = vmcs_get(env, F_POSTED_DESCRIPTOR);
    env->vmx.exit_insn_info = 0;
    env->vmx.exit_intr_info = 0;
    env->vmx.exit_intr_error = 0;
    env->vmx.exit_guest_physical = 0;
    env->vmx.exit_guest_linear = 0;
    vmx_end_delivery(env);
}

static void vmx_load_guest_state(CPUX86State *env, const VMXControls *controls)
{
    bool long_mode = controls->entry & ENTRY_GUEST_LONG_MODE;
    uint64_t cr0 = vmcs_get(env, F_GUEST_CR0);
    uint64_t cr4 = vmcs_get(env, F_GUEST_CR4);
    uint64_t efer = vmcs_get(env, F_GUEST_EFER);
    int i;

    /* Without a register of its own the guest's mode is the entry control's,
       and the enable bit follows it where the guest has paging
       (26.3.2.1). */
    if (!(controls->entry & ENTRY_LOAD_EFER)) {
        uint64_t mode = MSR_EFER_LMA | ((cr0 & CR0_PG_MASK) ? MSR_EFER_LME : 0);

        efer = long_mode ? (env->efer | mode) : (env->efer & ~mode);
    }
    if (controls->proc2 & PROC2_EPT) {
        env->vmx.ept = true;
        vmx_use_ept(env, vmcs_get(env, F_EPT_POINTER));
        env->hflags2 |= HF2_NPT_MASK;
        for (i = 0; i < 4; ++i) {
            env->vmx.pdptes[i] = vmcs_get(env, F_GUEST_PDPTE + i * 2);
        }
    }
    vmx_load_mode(env, cr0, vmcs_get(env, F_GUEST_CR3), cr4, efer);
    /* The flags say how the segments are taken: as those of a virtual-8086
       task, where they are one's. */
    cpu_load_eflags(env, (int)vmcs_get(env, F_GUEST_RFLAGS), ~(CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | DF_MASK));

    for (i = 0; i < 6; ++i) {
        vmx_load_segment(env, i, NULL);
    }
    vmx_load_segment(env, 6, &env->ldt);
    vmx_load_segment(env, 7, &env->tr);
    env->gdt.base = vmcs_get(env, F_GUEST_GDTR_BASE);
    env->gdt.limit = (uint32_t)vmcs_get(env, F_GUEST_GDTR_LIMIT);
    env->idt.base = vmcs_get(env, F_GUEST_IDTR_BASE);
    env->idt.limit = (uint32_t)vmcs_get(env, F_GUEST_IDTR_LIMIT);
    env->sysenter_cs = (uint32_t)vmcs_get(env, F_GUEST_SYSENTER_CS);
    env->sysenter_esp = vmcs_get(env, F_GUEST_SYSENTER_ESP);
    env->sysenter_eip = vmcs_get(env, F_GUEST_SYSENTER_EIP);
    if (controls->entry & ENTRY_LOAD_DEBUG) {
        vmx_load_dr7(env, vmcs_get(env, F_GUEST_DR7));
        env->debugctl = vmcs_get(env, F_GUEST_DEBUGCTL);
    }
    if (controls->entry & ENTRY_LOAD_PAT) {
        env->pat = vmcs_get(env, F_GUEST_PAT);
    }
    if (controls->entry & ENTRY_LOAD_BNDCFGS) {
        env->msr_bndcfgs = vmcs_get(env, F_GUEST_BNDCFGS);
        cpu_sync_bndcs_hflags(env);
    }
    env->regs[R_ESP] = vmcs_get(env, F_GUEST_RSP);
    env->eip = vmcs_get(env, F_GUEST_RIP);
}

/* What the guest waits for and what waits for it. An entry that hands the
   guest an event wakes it, and ends what one instruction holds back
   (26.6.1 to 26.6.3). */
static void vmx_load_waiting_state(CPUX86State *env, const VMXControls *controls, uint32_t event)
{
    uint32_t interruptibility = (uint32_t)vmcs_get(env, F_GUEST_INTERRUPTIBILITY);
    uint32_t kind = EVENT_KIND(event);
    bool vectoring = (event & EVENT_VALID) && kind != KIND_OTHER;
    bool traps = controls->proc & PROC_MONITOR_TRAP;

    env->vmx.mov_ss = (interruptibility & BLOCKING_BY_MOV_SS) != 0;
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    if (!vectoring && (interruptibility & (BLOCKING_BY_STI | BLOCKING_BY_MOV_SS))) {
        env->hflags |= HF_INHIBIT_IRQ_MASK;
    }
    env->vmx.activity = vectoring ? ACTIVITY_ACTIVE : (uint32_t)vmcs_get(env, F_GUEST_ACTIVITY);
    env->vmx.pending_debug =
        vectoring || env->vmx.activity >= ACTIVITY_SHUTDOWN ? 0 : (uint32_t)vmcs_get(env, F_GUEST_PENDING_DEBUG);

    /* The blocking by NMI the guest is entered with is its own where the host
       has virtual NMIs, and the processor's, which then holds back none, where
       it has not. An NMI holds the next one back until the IRET of its
       handler. */
    env->vmx.virtual_nmi_blocked = false;
    env->hflags2 &= ~HF2_NMI_MASK;
    if ((interruptibility & BLOCKING_BY_NMI) || (vectoring && kind == KIND_NMI)) {
        if (controls->pin & PIN_VIRTUAL_NMI) {
            env->vmx.virtual_nmi_blocked = true;
        } else {
            env->hflags2 |= HF2_NMI_MASK;
        }
    }

    env->vmx.monitor_trap = traps;
    env->vmx.monitor_step = traps && !(event & EVENT_VALID);
    env->vmx.monitor_pending = (event & EVENT_VALID) && (traps || kind == KIND_OTHER);
    env->vmx.tpr_entered = (controls->proc & PROC_TPR_SHADOW) && (controls->proc2 & PROC2_APIC_ACCESSES) &&
                           !(controls->proc2 & PROC2_VIRTUAL_INTERRUPTS);
    env->vmx.virtual_pending = false;
    env->vmx.acknowledged = false;
    env->vmx.nmi_unblocked = false;
    env->monitor_armed = false;
}

/* Exceptions whose delivery makes a double fault of another one. */
static bool begins_double_fault(uint32_t kind, int vector)
{
    return kind == KIND_EXCEPTION && (vector == EXCP00_DIVZ || (vector >= EXCP0A_TSS && vector <= EXCP0E_PAGE) ||
                                      vector == EXCP08_DBLE || vector == EXCP14_VE);
}

/* An event the host hands the guest with the entry (26.5). It is delivered as
   one that had come up in the guest, and never asked about itself. */
static void vmx_inject(CPUX86State *env, uint32_t event)
{
    CPUState *cs = env_cpu(env);
    uint32_t kind = EVENT_KIND(event);
    int vector = event & 0xFF;
    uint32_t length = (uint32_t)vmcs_get(env, F_ENTRY_INSN_LENGTH);

    env->vmx.injected = event;
    env->vmx.injected_length = length;
    if (kind == KIND_INTERRUPT || kind == KIND_NMI) {
        do_interrupt_x86_hardirq(env, vector, 1);
        return;
    }
    cs->exception_index = vector;
    env->error_code = (event & EVENT_ERROR_CODE) ? (int)vmcs_get(env, F_ENTRY_EXCEPTION_ERROR) : 0;
    env->exception_is_int = kind == KIND_SOFTWARE_INTERRUPT   ? X86_SOFTWARE_INTERRUPT
                            : kind == KIND_SOFTWARE_EXCEPTION ? X86_SOFTWARE_EXCEPTION
                                                              : 0;
    env->exception_next_eip = env->eip + length;
    if (kind == KIND_PRIVILEGED_SOFTWARE_EXCEPTION) {
        env->eip += length;
    }
    env->old_exception = begins_double_fault(kind, vector) ? vector : -1;
    cpu_loop_exit(cs);
}

/* An entry that fails for the guest's state or for a register it is to load
   ends as an exit does, with the host's state, but leaves the rest of the
   structure as it was (26.7). */
static void vmx_entry_fails(CPUX86State *env, uint32_t reason, uint64_t qualification)
{
    bool nmi_blocked = env->vmx.host_nmi_blocked;

    vmcs_set(env, F_EXIT_REASON, REASON_ENTRY_FAILED | reason);
    vmcs_set(env, F_EXIT_QUALIFICATION, qualification);
    env->hflags2 = nmi_blocked ? (env->hflags2 | HF2_NMI_MASK) : (env->hflags2 & ~HF2_NMI_MASK);
    vmx_load_host_state(env);
}

/* An entry that is refused is over like any other instruction, and is stepped
   over like one. */
static void vmx_entry_refused(CPUX86State *env)
{
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    if (env->eflags & TF_MASK) {
        helper_single_step(env);
    }
}

static bool vmx_entry_checks(CPUX86State *env, const VMXControls *controls, bool resume, bool behind_mov_ss)
{
    bool launched = x86_ldl_phys(env_cpu(env), env->vmx.vmcs + VMCS_LAUNCH_STATE) != 0;
    uint32_t error = 0;

    if (behind_mov_ss) {
        error = ERROR_ENTRY_MOV_SS;
    } else if (!resume && launched) {
        error = ERROR_VMLAUNCH_NOT_CLEAR;
    } else if (resume && !launched) {
        error = ERROR_VMRESUME_NOT_LAUNCHED;
    } else if (!vmx_controls_fit(env, controls)) {
        error = ERROR_ENTRY_CONTROLS;
    } else if (!vmx_host_state_fits(env, controls)) {
        error = ERROR_ENTRY_HOST_STATE;
    }
    if (error) {
        vmx_fail(env, error);
    }
    return !error;
}

/* VMLAUNCH and VMRESUME. */
void helper_vmentry(CPUX86State *env, int resume, int next_eip_addend)
{
    CPUState *cs = env_cpu(env);
    uint32_t event;
    uint32_t failed;
    uint64_t qualification;
    VMXControls controls;

    vmx_instruction(env, resume ? REASON_VMRESUME : REASON_VMLAUNCH, false, GETPC());
    /* Where the host goes on when the entry is refused. */
    env->eip += next_eip_addend;
    /* A shadow is read and written by a guest, and no guest is entered from
       it. */
    if (env->vmx.vmcs == VMCS_NONE || (x86_ldl_phys(cs, env->vmx.vmcs) & VMCS_SHADOW)) {
        vmx_flags(env, CC_C);
        vmx_entry_refused(env);
        return;
    }

    controls.pin = (uint32_t)vmcs_get(env, F_PIN_CONTROLS);
    controls.proc = (uint32_t)vmcs_get(env, F_PROC_CONTROLS);
    controls.proc2 = (controls.proc & PROC_SECONDARY) ? (uint32_t)vmcs_get(env, F_PROC_CONTROLS2) : 0;
    controls.exit = (uint32_t)vmcs_get(env, F_EXIT_CONTROLS);
    controls.entry = (uint32_t)vmcs_get(env, F_ENTRY_CONTROLS);
    if (!vmx_entry_checks(env, &controls, resume, x86_behind_mov_ss(env))) {
        vmx_entry_refused(env);
        return;
    }

    /* A guest whose state the processor cannot take is left before it has
       run: the exit says so in its reason. */
    env->vmx.host_nmi_blocked = (env->hflags2 & HF2_NMI_MASK) != 0;
    if (!vmx_guest_state_fits(env, &controls, &qualification)) {
        vmx_entry_fails(env, REASON_ENTRY_GUEST_STATE, qualification);
        return;
    }
    event = (uint32_t)vmcs_get(env, F_ENTRY_INTR_INFO);
    vmx_load_controls(env, &controls);
    vmx_load_guest_state(env, &controls);
    vmx_load_waiting_state(env, &controls, event);

    /* The registers the host has listed for the guest, written while the
       processor is still its own: from here on it is the guest's. */
    failed = vmx_load_msrs(env, F_ENTRY_MSR_LOAD, F_ENTRY_MSR_LOAD_COUNT);
    if (failed) {
        vmx_entry_fails(env, REASON_ENTRY_MSR_LOAD, failed);
        return;
    }
    x86_stl_phys(cs, env->vmx.vmcs + VMCS_LAUNCH_STATE, 1);
    if (controls.proc & PROC_TSC_OFFSET) {
        env->vmx.tsc_offset = vmcs_get(env, F_TSC_OFFSET);
        env->vmx.tsc_multiplier = vmcs_get(env, F_TSC_MULTIPLIER);
        env->vmx.tsc_scaled = (controls.proc2 & PROC2_TSC_SCALING) != 0;
    }
    env->tsc_offset = env->vmx.tsc_offset;
    env->vmx.guest = true;
    env->vmx.left_guest = false;
    env->hflags |= HF_GUEST_MASK;
    cs->interrupt_request |= CPU_INTERRUPT_VIRQ;

    /* The virtual APIC's processor priority, and what waits there for the
       guest. */
    if (controls.proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        vmx_virtualize_ppr(env);
        vmx_evaluate_virtual_interrupts(env);
    }
    if (controls.pin & PIN_PREEMPTION_TIMER) {
        env->vmx.timer_armed = true;
        env->vmx.timer_deadline =
            vmx_time_stamp(env) + ((uint64_t)(uint32_t)vmcs_get(env, F_PREEMPTION_TIMER) << PREEMPTION_TIMER_RATE);
    }
    if ((event & EVENT_VALID) && EVENT_KIND(event) != KIND_OTHER) {
        vmx_inject(env, event);
    }
}
