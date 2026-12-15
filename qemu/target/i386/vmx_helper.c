/*
 * Sogen: Intel's VMX for the emulated x86 processor.
 *
 * The processor enters VMX operation with VMXON, keeps a current virtual
 * machine control structure, runs a guest from it (VMLAUNCH, VMRESUME) and
 * comes back to the host at a VM exit. What is here follows the Intel 64 and
 * IA-32 Architectures Software Developer's Manual, volume 3, chapters 23 to
 * 28; what the processor does not have is not in its capability registers.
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
#include "uc_priv.h"

#define VMCS_REVISION 1U
#define VMCS_NONE (~(uint64_t)0)

#define VMCS_LAUNCH_STATE 8
#define VMCS_FIELDS 0x100
#define VMCS_GROUP_SIZE 0xE0

/* Control fields */
#define F_VPID 0x0000
#define F_POSTED_VECTOR 0x0002
#define F_IO_BITMAP_A 0x2000
#define F_IO_BITMAP_B 0x2002
#define F_MSR_BITMAP 0x2004
#define F_EXIT_MSR_STORE 0x2006
#define F_EXIT_MSR_LOAD 0x2008
#define F_ENTRY_MSR_LOAD 0x200A
#define F_TSC_OFFSET 0x2010
#define F_VIRTUAL_APIC 0x2012
#define F_APIC_ACCESS 0x2014
#define F_POSTED_DESCRIPTOR 0x2016
#define F_EOI_EXIT 0x201C
#define F_VM_FUNCTIONS 0x2018
#define F_EPT_POINTER 0x201A
#define F_EPTP_LIST 0x2024
#define F_VMREAD_BITMAP 0x2026
#define F_VMWRITE_BITMAP 0x2028
#define F_PIN_CONTROLS 0x4000
#define F_PROC_CONTROLS 0x4002
#define F_EXCEPTION_BITMAP 0x4004
#define F_PF_ERROR_MASK 0x4006
#define F_PF_ERROR_MATCH 0x4008
#define F_CR3_TARGET_COUNT 0x400A
#define F_EXIT_CONTROLS 0x400C
#define F_EXIT_MSR_STORE_COUNT 0x400E
#define F_EXIT_MSR_LOAD_COUNT 0x4010
#define F_ENTRY_CONTROLS 0x4012
#define F_ENTRY_MSR_LOAD_COUNT 0x4014
#define F_ENTRY_INTR_INFO 0x4016
#define F_ENTRY_EXCEPTION_ERROR 0x4018
#define F_ENTRY_INSN_LENGTH 0x401A
#define F_TPR_THRESHOLD 0x401C
#define F_PROC_CONTROLS2 0x401E
#define F_CR0_MASK 0x6000
#define F_CR4_MASK 0x6002
#define F_CR0_SHADOW 0x6004
#define F_CR4_SHADOW 0x6006
#define F_CR3_TARGET 0x6008

/* What a VM exit tells */
#define F_GUEST_PHYSICAL 0x2400
#define F_INSTRUCTION_ERROR 0x4400
#define F_EXIT_REASON 0x4402
#define F_EXIT_INTR_INFO 0x4404
#define F_EXIT_INTR_ERROR 0x4406
#define F_IDT_VECTORING_INFO 0x4408
#define F_IDT_VECTORING_ERROR 0x440A
#define F_EXIT_INSN_LENGTH 0x440C
#define F_EXIT_INSN_INFO 0x440E
#define F_EXIT_QUALIFICATION 0x6400
#define F_GUEST_LINEAR 0x640A

/* The guest */
#define F_GUEST_ES_SELECTOR 0x0800
#define F_GUEST_LDTR_SELECTOR 0x080C
#define F_GUEST_TR_SELECTOR 0x080E
#define F_GUEST_INTERRUPT_STATUS 0x0810
#define F_VMCS_LINK 0x2800
#define F_GUEST_DEBUGCTL 0x2802
#define F_GUEST_PAT 0x2804
#define F_GUEST_EFER 0x2806
#define F_GUEST_BNDCFGS 0x2812
#define F_GUEST_ES_LIMIT 0x4800
#define F_GUEST_LDTR_LIMIT 0x480C
#define F_GUEST_TR_LIMIT 0x480E
#define F_GUEST_GDTR_LIMIT 0x4810
#define F_GUEST_IDTR_LIMIT 0x4812
#define F_GUEST_ES_ACCESS 0x4814
#define F_GUEST_LDTR_ACCESS 0x4820
#define F_GUEST_TR_ACCESS 0x4822
#define F_GUEST_INTERRUPTIBILITY 0x4824
#define F_GUEST_ACTIVITY 0x4826
#define F_PREEMPTION_TIMER 0x482E
#define F_GUEST_SYSENTER_CS 0x482A
#define F_GUEST_CR0 0x6800
#define F_GUEST_CR3 0x6802
#define F_GUEST_CR4 0x6804
#define F_GUEST_ES_BASE 0x6806
#define F_GUEST_LDTR_BASE 0x6812
#define F_GUEST_TR_BASE 0x6814
#define F_GUEST_GDTR_BASE 0x6816
#define F_GUEST_IDTR_BASE 0x6818
#define F_GUEST_DR7 0x681A
#define F_GUEST_RSP 0x681C
#define F_GUEST_RIP 0x681E
#define F_GUEST_RFLAGS 0x6820
#define F_GUEST_PENDING_DEBUG 0x6822
#define F_GUEST_SYSENTER_ESP 0x6824
#define F_GUEST_SYSENTER_EIP 0x6826

/* The host */
#define F_HOST_ES_SELECTOR 0x0C00
#define F_HOST_CS_SELECTOR 0x0C02
#define F_HOST_SS_SELECTOR 0x0C04
#define F_HOST_DS_SELECTOR 0x0C06
#define F_HOST_FS_SELECTOR 0x0C08
#define F_HOST_GS_SELECTOR 0x0C0A
#define F_HOST_TR_SELECTOR 0x0C0C
#define F_HOST_PAT 0x2C00
#define F_HOST_EFER 0x2C02
#define F_HOST_SYSENTER_CS 0x4C00
#define F_HOST_CR0 0x6C00
#define F_HOST_CR3 0x6C02
#define F_HOST_CR4 0x6C04
#define F_HOST_FS_BASE 0x6C06
#define F_HOST_GS_BASE 0x6C08
#define F_HOST_TR_BASE 0x6C0A
#define F_HOST_GDTR_BASE 0x6C0C
#define F_HOST_IDTR_BASE 0x6C0E
#define F_HOST_SYSENTER_ESP 0x6C10
#define F_HOST_SYSENTER_EIP 0x6C12
#define F_HOST_RSP 0x6C14
#define F_HOST_RIP 0x6C16

/* Pin-based controls */
#define PIN_EXTERNAL_INTERRUPT (1U << 0)
#define PIN_NMI (1U << 3)
#define PIN_VIRTUAL_NMI (1U << 5)
#define PIN_PREEMPTION_TIMER (1U << 6)
#define PIN_POSTED_INTERRUPTS (1U << 7)
#define PIN_FIXED 0x00000016U
#define PIN_ALLOWED                                                            \
    (PIN_FIXED | PIN_EXTERNAL_INTERRUPT | PIN_NMI | PIN_VIRTUAL_NMI |           \
     PIN_PREEMPTION_TIMER)

/* Processor-based controls */
#define PROC_INTERRUPT_WINDOW (1U << 2)
#define PROC_TSC_OFFSET (1U << 3)
#define PROC_HLT (1U << 7)
#define PROC_INVLPG (1U << 9)
#define PROC_MWAIT (1U << 10)
#define PROC_RDPMC (1U << 11)
#define PROC_RDTSC (1U << 12)
#define PROC_CR3_LOAD (1U << 15)
#define PROC_CR3_STORE (1U << 16)
#define PROC_CR8_LOAD (1U << 19)
#define PROC_CR8_STORE (1U << 20)
#define PROC_TPR_SHADOW (1U << 21)
#define PROC_NMI_WINDOW (1U << 22)
#define PROC_MOV_DR (1U << 23)
#define PROC_IO_ALWAYS (1U << 24)
#define PROC_IO_BITMAPS (1U << 25)
#define PROC_MONITOR_TRAP (1U << 27)
#define PROC_MSR_BITMAPS (1U << 28)
#define PROC_MONITOR (1U << 29)
#define PROC_PAUSE (1U << 30)
#define PROC_SECONDARY (1U << 31)
#define PROC_FIXED 0x0401E172U
#define PROC_TRUE_FIXED 0x04006172U
#define PROC_ALLOWED                                                           \
    (PROC_FIXED | PROC_INTERRUPT_WINDOW | PROC_TSC_OFFSET | PROC_HLT |          \
     PROC_INVLPG | PROC_MWAIT | PROC_RDPMC | PROC_RDTSC | PROC_CR3_LOAD |       \
     PROC_CR3_STORE | PROC_CR8_LOAD | PROC_CR8_STORE | PROC_TPR_SHADOW |        \
     PROC_NMI_WINDOW | PROC_MOV_DR | PROC_IO_ALWAYS | PROC_IO_BITMAPS |         \
     PROC_MONITOR_TRAP | PROC_MSR_BITMAPS | PROC_MONITOR | PROC_PAUSE |         \
     PROC_SECONDARY)

#define PROC2_APIC_ACCESSES (1U << 0)
#define PROC2_EPT (1U << 1)
#define PROC2_DESCRIPTOR_TABLES (1U << 2)
#define PROC2_RDTSCP (1U << 3)
#define PROC2_X2APIC (1U << 4)
#define PROC2_VPID (1U << 5)
#define PROC2_WBINVD (1U << 6)
#define PROC2_UNRESTRICTED (1U << 7)
#define PROC2_APIC_REGISTERS (1U << 8)
#define PROC2_VIRTUAL_INTERRUPTS (1U << 9)
#define PROC2_RDRAND (1U << 11)
#define PROC2_VM_FUNCTIONS (1U << 13)
#define PROC2_SHADOW_VMCS (1U << 14)
#define PROC2_RDSEED (1U << 16)
#define PROC2_ALLOWED                                                          \
    (PROC2_EPT | PROC2_DESCRIPTOR_TABLES | PROC2_RDTSCP | PROC2_VPID |          \
     PROC2_WBINVD | PROC2_VM_FUNCTIONS | PROC2_SHADOW_VMCS | PROC2_X2APIC)
/* What needs the machine's own paging under the guest, and what is for a
   machine with an interrupt controller: an embedder that runs the processor
   without paging is that controller itself, and hands in no interrupts. */
#define PROC2_PAGED (PROC2_APIC_ACCESSES | PROC2_UNRESTRICTED)
#define PROC2_INTERRUPTS (PROC2_APIC_REGISTERS | PROC2_VIRTUAL_INTERRUPTS)

/* The one function a guest can be given: another root of its extended page
   tables, out of a list of 512. */
#define FUNCTION_EPTP_SWITCHING 1ULL
#define EPTP_LIST_ENTRIES 512U

/* The pointer to the extended page tables asks for their accessed and dirty
   flags in bit 6; the flags are bits 8 and 9 of an entry. */
#define EPTP_FLAGS (1ULL << 6)
#define EPTP_RESERVED 0xF80ULL
#define EPT_ACCESSED (1ULL << 8)
#define EPT_DIRTY (1ULL << 9)

/* The VMX-preemption timer counts down once for every 32 the time stamp
   counter counts (bits 4:0 of IA32_VMX_MISC). */
#define PREEMPTION_TIMER_RATE 5

/* Bit 31 of a structure's revision says that it is a shadow. */
#define VMCS_SHADOW 0x80000000U

/* What holds events back from the guest (its interruptibility state) */
#define BLOCKING_BY_STI (1U << 0)
#define BLOCKING_BY_MOV_SS (1U << 1)
#define BLOCKING_BY_NMI (1U << 3)

/* The registers in the page of the virtual APIC that the processor works
   with itself, and those of the x2APIC that are the same ones: a register
   of the x2APIC is 16 bytes of the page, by the low byte of its number. */
#define VIRTUAL_TPR 0x80
#define VIRTUAL_PPR 0xA0
#define VIRTUAL_EOI 0xB0
#define VIRTUAL_ISR 0x100
#define VIRTUAL_IRR 0x200
#define VIRTUAL_ICR 0x300
#define VIRTUAL_ICR_HIGH 0x310
#define VIRTUAL_SELF_IPI 0x3F0
#define MSR_X2APIC_FIRST 0x800U
#define MSR_X2APIC_TPR 0x808U
#define MSR_X2APIC_EOI 0x80BU
#define MSR_X2APIC_SELF_IPI 0x83FU
#define MSR_X2APIC_LAST 0x8FFU

/* Where the end of an interrupt is written to the machine's local APIC. */
#define LOCAL_APIC_EOI 0xFEE000B0ULL

/* The descriptor of posted interrupts: 256 bits of requests, then the bit
   that says a notification is outstanding. */
#define POSTED_OUTSTANDING 0x20

/* VM-exit controls */
#define EXIT_SAVE_DEBUG (1U << 2)
#define EXIT_HOST_LONG_MODE (1U << 9)
#define EXIT_ACKNOWLEDGE (1U << 15)
#define EXIT_SAVE_PAT (1U << 18)
#define EXIT_LOAD_PAT (1U << 19)
#define EXIT_SAVE_EFER (1U << 20)
#define EXIT_LOAD_EFER (1U << 21)
#define EXIT_SAVE_PREEMPTION_TIMER (1U << 22)
#define EXIT_CLEAR_BNDCFGS (1U << 23)
#define EXIT_FIXED 0x00036DFFU
#define EXIT_ALLOWED                                                           \
    (EXIT_FIXED | EXIT_HOST_LONG_MODE | EXIT_ACKNOWLEDGE | EXIT_SAVE_PAT |      \
     EXIT_LOAD_PAT | EXIT_SAVE_EFER | EXIT_LOAD_EFER |                          \
     EXIT_SAVE_PREEMPTION_TIMER)

/* VM-entry controls */
#define ENTRY_GUEST_LONG_MODE (1U << 9)
#define ENTRY_LOAD_PAT (1U << 14)
#define ENTRY_LOAD_EFER (1U << 15)
#define ENTRY_LOAD_BNDCFGS (1U << 16)
#define ENTRY_FIXED 0x000011FFU
#define ENTRY_ALLOWED                                                          \
    (ENTRY_FIXED | ENTRY_GUEST_LONG_MODE | ENTRY_LOAD_PAT | ENTRY_LOAD_EFER)

/* Basic exit reasons */
#define REASON_EXCEPTION 0
#define REASON_EXTERNAL_INTERRUPT 1
#define REASON_INTERRUPT_WINDOW 7
#define REASON_NMI_WINDOW 8
#define REASON_CPUID 10
#define REASON_HLT 12
#define REASON_INVD 13
#define REASON_INVLPG 14
#define REASON_RDPMC 15
#define REASON_RDTSC 16
#define REASON_VMCALL 18
#define REASON_VMCLEAR 19
#define REASON_VMLAUNCH 20
#define REASON_VMPTRLD 21
#define REASON_VMPTRST 22
#define REASON_VMREAD 23
#define REASON_VMRESUME 24
#define REASON_VMWRITE 25
#define REASON_VMXOFF 26
#define REASON_VMXON 27
#define REASON_CR_ACCESS 28
#define REASON_DR_ACCESS 29
#define REASON_IO 30
#define REASON_RDMSR 31
#define REASON_WRMSR 32
#define REASON_ENTRY_GUEST_STATE 33
#define REASON_ENTRY_MSR_LOAD 34
#define REASON_MWAIT 36
#define REASON_MONITOR_TRAP 37
#define REASON_MONITOR 39
#define REASON_PAUSE 40
#define REASON_TPR_BELOW_THRESHOLD 43
#define REASON_APIC_ACCESS 44
#define REASON_VIRTUALIZED_EOI 45
#define REASON_GDTR_IDTR 46
#define REASON_LDTR_TR 47
#define REASON_EPT_VIOLATION 48
#define REASON_EPT_MISCONFIGURATION 49
#define REASON_INVEPT 50
#define REASON_RDTSCP 51
#define REASON_PREEMPTION_TIMER 52
#define REASON_INVVPID 53
#define REASON_WBINVD 54
#define REASON_XSETBV 55
#define REASON_APIC_WRITE 56
#define REASON_RDRAND 57
#define REASON_VMFUNC 59
#define REASON_RDSEED 61

/* VM-instruction errors */
#define ERROR_VMCALL_IN_ROOT 1
#define ERROR_VMCLEAR_ADDRESS 2
#define ERROR_VMCLEAR_VMXON 3
#define ERROR_VMLAUNCH_NOT_CLEAR 4
#define ERROR_VMRESUME_NOT_LAUNCHED 5
#define ERROR_ENTRY_CONTROLS 7
#define ERROR_ENTRY_HOST_STATE 8
#define ERROR_VMPTRLD_ADDRESS 9
#define ERROR_VMPTRLD_VMXON 10
#define ERROR_VMPTRLD_REVISION 11
#define ERROR_FIELD 12
#define ERROR_FIELD_READ_ONLY 13
#define ERROR_VMXON_IN_ROOT 15
#define ERROR_INVEPT_OPERAND 28

#define CR0_REQUIRED 0x80000021ULL
#define CR4_REQUIRED 0x2000ULL
#define CR4_POSSIBLE 0x003727FFULL

#define MSR_AREA_ENTRIES 512U

#define ARITHMETIC_FLAGS (CC_C | CC_P | CC_A | CC_Z | CC_S | CC_O)

/*
 * An embedder may run the processor in long mode without paging, which no
 * processor can be in, and show CR0 with paging on (helper_read_crN). A
 * hypervisor there writes CR0 into its control structure as it reads it, and
 * the processor stays as the embedder has it.
 */
static bool vmx_flat(CPUX86State *env)
{
    return (env->hflags & HF_LMA_MASK) && !(env->cr[0] & CR0_PG_MASK);
}

static uint64_t vmx_shown_cr0(CPUX86State *env)
{
    return env->cr[0] | (vmx_flat(env) ? CR0_PG_MASK : 0);
}

static uint32_t vmx_kept_cr0(CPUX86State *env, uint64_t value)
{
    return (uint32_t)(vmx_flat(env) ? value & ~(uint64_t)CR0_PG_MASK : value);
}

static const int segment_order[6] = {R_ES, R_CS, R_SS, R_DS, R_FS, R_GS};

/* --- The control structure ------------------------------------------------ */

/*
 * A field's place in the structure, or -1 for a field the processor does not
 * have. The encoding names the width, the kind and an index; each of the 16
 * groups of a width and a kind has its part of the page.
 */
static int vmcs_offset(uint32_t field)
{
    static const uint8_t fields[16] = {
        3,  0, 9,  7,  /* 16 bits: control, read-only, guest, host */
        26, 1, 10, 3,  /* 64 bits */
        18, 8, 24, 1,  /* 32 bits */
        8,  6, 20, 12, /* natural width */
    };
    uint32_t index = (field >> 1) & 0x1FF;
    uint32_t group = ((field >> 13) & 3) * 4 + ((field >> 10) & 3);

    if ((field & ~0x7FFFU) || (field & 0x1000) || index >= fields[group]) {
        return -1;
    }
    if ((field & 1) && ((field >> 13) & 3) != 1) {
        return -1;
    }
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

static uint64_t vmcs_get(CPUX86State *env, uint32_t field)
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

/* --- The capability registers --------------------------------------------- */

/*
 * Some controls are for what a processor may or may not have: the exits for
 * RDRAND and RDSEED, and for a processor with MPX the bounds configuration
 * register, loaded on the way into the guest and cleared on the way out.
 */
static bool has_mpx(CPUX86State *env)
{
    return (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_MPX) != 0;
}

static uint32_t pin_allowed(CPUX86State *env)
{
    return PIN_ALLOWED | (vmx_flat(env) ? 0 : PIN_POSTED_INTERRUPTS);
}

static uint32_t proc2_allowed(CPUX86State *env)
{
    return PROC2_ALLOWED | (vmx_flat(env) ? 0 : (PROC2_PAGED | PROC2_INTERRUPTS)) | ((env->features[FEAT_1_ECX] & CPUID_EXT_RDRAND) ? PROC2_RDRAND : 0) |
           ((env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_RDSEED) ? PROC2_RDSEED : 0);
}

static uint32_t exit_allowed(CPUX86State *env)
{
    return EXIT_ALLOWED | (has_mpx(env) ? EXIT_CLEAR_BNDCFGS : 0);
}

static uint32_t entry_allowed(CPUX86State *env)
{
    return ENTRY_ALLOWED | (has_mpx(env) ? ENTRY_LOAD_BNDCFGS : 0);
}

bool vmx_read_capability(CPUX86State *env, uint32_t index, uint64_t *value)
{
    if (!(env->features[FEAT_1_ECX] & CPUID_EXT_VMX)) {
        return false;
    }

    switch (index) {
    case 0x480: /* basic: revision, a region of one page, write-back memory,
                   information on INS and OUTS, the "true" controls */
        *value = VMCS_REVISION | (0x1000ULL << 32) | (6ULL << 50) | (1ULL << 54) | (1ULL << 55);
        return true;
    case 0x481:
    case 0x48D:
        *value = PIN_FIXED | ((uint64_t)pin_allowed(env) << 32);
        return true;
    case 0x482:
        *value = PROC_FIXED | ((uint64_t)PROC_ALLOWED << 32);
        return true;
    case 0x48E:
        *value = PROC_TRUE_FIXED | ((uint64_t)PROC_ALLOWED << 32);
        return true;
    case 0x483:
    case 0x48F:
        *value = EXIT_FIXED | ((uint64_t)exit_allowed(env) << 32);
        return true;
    case 0x484:
    case 0x490:
        *value = ENTRY_FIXED | ((uint64_t)entry_allowed(env) << 32);
        return true;
    case 0x485: /* miscellaneous: the rate of the preemption timer, and four
                   CR3 targets */
        /* Bit 5: an exit leaves the guest's mode in the entry control for it,
           as a processor does that can run a guest without paging. */
        *value = PREEMPTION_TIMER_RATE | (vmx_flat(env) ? 0 : (1ULL << 5)) | (4ULL << 16);
        return true;
    case 0x486:
        *value = CR0_REQUIRED;
        return true;
    case 0x487:
        *value = 0xFFFFFFFFULL;
        return true;
    case 0x488:
        *value = CR4_REQUIRED;
        return true;
    case 0x489:
        *value = CR4_POSSIBLE;
        return true;
    case 0x48A: /* the highest index of a field */
        *value = 25U << 1;
        return true;
    case 0x48B:
        *value = (uint64_t)proc2_allowed(env) << 32;
        return true;
    case 0x48C: /* EPT and VPID: walks of four levels, write-back tables, pages
                   of 2 MiB and 1 GiB, accessed and dirty flags, INVEPT and
                   INVVPID of every kind */
        *value = (1ULL << 6) | (1ULL << 14) | (1ULL << 16) | (1ULL << 17) | (1ULL << 20) | (1ULL << 21) |
                 (1ULL << 25) | (1ULL << 26) | (1ULL << 32) | (0xFULL << 40);
        return true;
    case 0x491:
        *value = FUNCTION_EPTP_SWITCHING;
        return true;
    default:
        return false;
    }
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

void QEMU_NORETURN vmx_vmexit(CPUX86State *env, uint32_t reason, uint64_t qualification, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);

    cpu_restore_state(cs, retaddr, true);
    vmx_leave(env, reason, qualification, env->vmx.insn_length);
}

static uint32_t access_rights(const SegmentCache *segment)
{
    uint32_t rights = ((segment->flags >> 8) & 0xFF) | (((segment->flags >> 20) & 0xF) << 12);

    /* A segment that is not present cannot be used. */
    if (!(segment->flags & DESC_P_MASK)) {
        rights |= 0x10000;
    }
    return rights;
}

static void vmx_save_segment(CPUX86State *env, const SegmentCache *segment, int index)
{
    vmcs_set(env, F_GUEST_ES_SELECTOR + index * 2, segment->selector);
    vmcs_set(env, F_GUEST_ES_BASE + index * 2, segment->base);
    vmcs_set(env, F_GUEST_ES_LIMIT + index * 2, segment->limit);
    vmcs_set(env, F_GUEST_ES_ACCESS + index * 2, access_rights(segment));
}

/*
 * An embedder may have put a selector into a segment register without its
 * descriptor (uc_reg_write in 64-bit mode does), so that the register has no
 * more of its segment than the privilege level. A processor has the
 * descriptor, and a hypervisor that enters its guest again gets back what the
 * exit gave it: the limit and the access rights are read where the selector
 * leads, in the descriptor table. This is done once the processor has left
 * the guest, so that the read is the processor's own.
 */
static void vmx_complete_segment(CPUX86State *env, int index, const SegmentCache *segment)
{
    uint32_t selector = segment->selector;
    target_ulong entry = env->gdt.base + (selector & ~7U);
    int mmu_idx = cpu_mmu_index_kernel(env);
    uint32_t low, high, limit;

    if ((segment->flags & DESC_P_MASK) || (selector & ~7U) == 0 || (selector & 4) || (selector | 7) > env->gdt.limit) {
        return;
    }

    low = cpu_ldl_mmuidx_ra(env, entry, mmu_idx, 0);
    high = cpu_ldl_mmuidx_ra(env, entry + 4, mmu_idx, 0);
    limit = (low & 0xFFFF) | (high & 0x000F0000);
    if (high & DESC_G_MASK) {
        limit = (limit << 12) | 0xFFF;
    }
    vmcs_set(env, F_GUEST_ES_LIMIT + index * 2, limit);
    vmcs_set(env, F_GUEST_ES_ACCESS + index * 2, ((high >> 8) & 0xFF) | (((high >> 20) & 0xF) << 12));
}

/*
 * The model specific registers a control structure names in one of its three
 * areas are read and written as RDMSR and WRMSR would, by the processor and
 * not by its guest: no intercept is looked at and no hook of the embedder.
 */
static uint64_t vmx_read_msr(CPUX86State *env, uint32_t index)
{
    target_ulong ecx = env->regs[R_ECX];
    target_ulong eax = env->regs[R_EAX];
    target_ulong edx = env->regs[R_EDX];
    bool from_host = env->uc->msr_access_from_host;
    uint64_t value;

    env->regs[R_ECX] = index;
    env->uc->msr_access_from_host = true;
    helper_rdmsr(env);
    env->uc->msr_access_from_host = from_host;
    value = (uint32_t)env->regs[R_EAX] | ((uint64_t)(uint32_t)env->regs[R_EDX] << 32);
    env->regs[R_ECX] = ecx;
    env->regs[R_EAX] = eax;
    env->regs[R_EDX] = edx;
    return value;
}

static void vmx_write_msr(CPUX86State *env, uint32_t index, uint64_t value)
{
    target_ulong ecx = env->regs[R_ECX];
    target_ulong eax = env->regs[R_EAX];
    target_ulong edx = env->regs[R_EDX];
    bool from_host = env->uc->msr_access_from_host;

    env->regs[R_ECX] = index;
    env->regs[R_EAX] = (uint32_t)value;
    env->regs[R_EDX] = (uint32_t)(value >> 32);
    env->uc->msr_access_from_host = true;
    helper_wrmsr(env);
    env->uc->msr_access_from_host = from_host;
    env->regs[R_ECX] = ecx;
    env->regs[R_EAX] = eax;
    env->regs[R_EDX] = edx;
}

/* An area may not name the bases of FS and GS, which the control structure
   has itself, nor a register of the x2APIC. The count of the first entry
   that does comes back, or 0. */
static uint32_t vmx_bad_msr_entry(CPUX86State *env, uint32_t address_field, uint32_t count_field)
{
    CPUState *cs = env_cpu(env);
    hwaddr area = vmcs_get(env, address_field);
    uint32_t count = (uint32_t)vmcs_get(env, count_field);
    uint32_t i;

    for (i = 0; i < count; ++i) {
        uint32_t index = x86_ldl_phys(cs, area + i * 16);

        if (index == MSR_FSBASE || index == MSR_GSBASE || (index >> 8) == 8 || x86_ldl_phys(cs, area + i * 16 + 4)) {
            return i + 1;
        }
    }
    return 0;
}

static void vmx_load_msrs(CPUX86State *env, uint32_t address_field, uint32_t count_field)
{
    CPUState *cs = env_cpu(env);
    hwaddr area = vmcs_get(env, address_field);
    uint32_t count = (uint32_t)vmcs_get(env, count_field);
    uint32_t i;

    for (i = 0; i < count; ++i) {
        vmx_write_msr(env, x86_ldl_phys(cs, area + i * 16), x86_ldq_phys(cs, area + i * 16 + 8));
    }
}

static void vmx_store_msrs(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    hwaddr area = vmcs_get(env, F_EXIT_MSR_STORE);
    uint32_t count = (uint32_t)vmcs_get(env, F_EXIT_MSR_STORE_COUNT);
    uint32_t i;

    for (i = 0; i < count; ++i) {
        x86_stq_phys(cs, area + i * 16 + 8, vmx_read_msr(env, x86_ldl_phys(cs, area + i * 16)));
    }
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
    env->vmx.timer_armed = false;
    env->vmx.apic_written = false;
    env->vmx.tpr_entered = false;
    env->vmx.virtual_pending = false;
    env->vmx.acknowledged = false;
    env->vmx.apic_step = false;
    env->vmx.monitor_trap = false;
    env->vmx.monitor_step = false;
    env->vmx.tsc_offset = 0;
    env->tsc_offset = 0;
    env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_VIRQ;
}

static void vmx_load_host_state(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);
    uint32_t controls = (uint32_t)vmcs_get(env, F_EXIT_CONTROLS);
    bool long_mode = controls & EXIT_HOST_LONG_MODE;
    uint32_t code = DESC_P_MASK | DESC_S_MASK | (11 << DESC_TYPE_SHIFT) | DESC_G_MASK | (long_mode ? DESC_L_MASK : DESC_B_MASK);
    uint32_t data = DESC_P_MASK | DESC_S_MASK | (3 << DESC_TYPE_SHIFT) | DESC_G_MASK | DESC_B_MASK;
    uint64_t efer = env->efer;
    uint32_t selector;

    vmx_leave_guest(env);

    if (controls & EXIT_LOAD_EFER) {
        efer = vmcs_get(env, F_HOST_EFER);
    } else if (long_mode) {
        efer |= MSR_EFER_LMA | MSR_EFER_LME;
    } else {
        efer &= ~(uint64_t)(MSR_EFER_LMA | MSR_EFER_LME);
    }
    cpu_x86_update_cr0(env, vmx_kept_cr0(env, vmcs_get(env, F_HOST_CR0)));
    cpu_x86_update_cr4(env, (uint32_t)vmcs_get(env, F_HOST_CR4));
    cpu_load_efer(env, efer);
    cpu_x86_update_cr3(env, vmcs_get(env, F_HOST_CR3));

    cpu_x86_load_seg_cache(env, R_CS, (uint32_t)vmcs_get(env, F_HOST_CS_SELECTOR), 0, 0xFFFFFFFF, code);
    cpu_x86_load_seg_cache(env, R_SS, (uint32_t)vmcs_get(env, F_HOST_SS_SELECTOR), 0, 0xFFFFFFFF, data);
    selector = (uint32_t)vmcs_get(env, F_HOST_DS_SELECTOR);
    cpu_x86_load_seg_cache(env, R_DS, selector, 0, 0xFFFFFFFF, selector ? data : 0);
    selector = (uint32_t)vmcs_get(env, F_HOST_ES_SELECTOR);
    cpu_x86_load_seg_cache(env, R_ES, selector, 0, 0xFFFFFFFF, selector ? data : 0);
    selector = (uint32_t)vmcs_get(env, F_HOST_FS_SELECTOR);
    cpu_x86_load_seg_cache(env, R_FS, selector, vmcs_get(env, F_HOST_FS_BASE), 0xFFFFFFFF, selector ? data : 0);
    selector = (uint32_t)vmcs_get(env, F_HOST_GS_SELECTOR);
    cpu_x86_load_seg_cache(env, R_GS, selector, vmcs_get(env, F_HOST_GS_BASE), 0xFFFFFFFF, selector ? data : 0);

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
    env->dr[7] = 0x400;

    cpu_load_eflags(env, 2, ~(CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | DF_MASK));
    env->regs[R_ESP] = vmcs_get(env, F_HOST_RSP);
    env->eip = vmcs_get(env, F_HOST_RIP);
    tlb_flush(cs);

    vmx_load_msrs(env, F_EXIT_MSR_LOAD, F_EXIT_MSR_LOAD_COUNT);
}

/* The processor has left the guest's code: its state goes into the structure,
   what brought it out goes behind it, and the host's state comes in. */
void do_vmx_vmexit(CPUX86State *env, uint32_t reason)
{
    uint32_t controls = (uint32_t)vmcs_get(env, F_EXIT_CONTROLS);
    uint32_t interrupt = env->vmx.exit_intr_info;
    uint32_t kind;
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
    vmx_save_segment(env, &env->ldt, 6);
    vmx_save_segment(env, &env->tr, 7);
    vmcs_set(env, F_GUEST_GDTR_BASE, env->gdt.base);
    vmcs_set(env, F_GUEST_GDTR_LIMIT, env->gdt.limit);
    vmcs_set(env, F_GUEST_IDTR_BASE, env->idt.base);
    vmcs_set(env, F_GUEST_IDTR_LIMIT, env->idt.limit);
    vmcs_set(env, F_GUEST_RSP, env->regs[R_ESP]);
    vmcs_set(env, F_GUEST_RIP, env->eip);
    vmcs_set(env, F_GUEST_RFLAGS, cpu_compute_eflags(env));
    vmcs_set(env, F_GUEST_SYSENTER_CS, env->sysenter_cs);
    vmcs_set(env, F_GUEST_SYSENTER_ESP, env->sysenter_esp);
    vmcs_set(env, F_GUEST_SYSENTER_EIP, env->sysenter_eip);
    vmcs_set(env, F_GUEST_INTERRUPTIBILITY,
             ((env->hflags & HF_INHIBIT_IRQ_MASK) ? BLOCKING_BY_STI : 0) | (vmx_nmi_blocked(env) ? BLOCKING_BY_NMI : 0));
    vmcs_set(env, F_GUEST_ACTIVITY, reason == REASON_HLT ? 0 : (env_cpu(env)->halted ? 1 : 0));
    if (controls & EXIT_SAVE_DEBUG) {
        vmcs_set(env, F_GUEST_DR7, env->dr[7]);
    }
    if (controls & EXIT_SAVE_EFER) {
        vmcs_set(env, F_GUEST_EFER, env->efer);
    }
    if (controls & EXIT_SAVE_PAT) {
        vmcs_set(env, F_GUEST_PAT, env->pat);
    }
    if (has_mpx(env)) {
        vmcs_set(env, F_GUEST_BNDCFGS, env->msr_bndcfgs);
    }
    if (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        vmcs_set(env, F_GUEST_INTERRUPT_STATUS, env->vmx.rvi | ((uint32_t)env->vmx.svi << 8));
    }
    if (env->vmx.timer_armed && (controls & EXIT_SAVE_PREEMPTION_TIMER)) {
        vmcs_set(env, F_PREEMPTION_TIMER, reason == REASON_PREEMPTION_TIMER ? 0 : vmx_timer_left(env));
    }

    /* An interrupt of the machine that the host wants handed over with the
       exit is acknowledged here, and its vector goes with the exit. */
    if (reason == REASON_EXTERNAL_INTERRUPT && (controls & EXIT_ACKNOWLEDGE)) {
        struct uc_struct *uc = env->uc;
        int vector = -1;

        env_cpu(env)->interrupt_request &= ~CPU_INTERRUPT_HARD;
        /* The interrupt is acknowledged already where the processor had to
           see whether it was the notification of posted interrupts. */
        if (env->vmx.acknowledged) {
            vector = env->vmx.acknowledged_vector;
        } else if (uc->x86_interrupt_ack) {
            JIT_CALLBACK_GUARD_VAR(vector, uc->x86_interrupt_ack(uc, uc->x86_interrupt_ack_data));
        }
        interrupt = vector >= 0 ? (0x80000000U | (uint32_t)vector) : 0;
    }

    vmcs_set(env, F_EXIT_REASON, reason);
    vmcs_set(env, F_EXIT_QUALIFICATION, env->vmx.exit_qualification);
    /* An exit during the delivery of what an instruction of the guest asked
       for has the length of that instruction (Intel SDM 3C 28.2.5). */
    kind = (env->vmx.vectoring_info >> 8) & 7;
    if ((env->vmx.vectoring_info & 0x80000000U) && (kind == 4 || kind == 6)) {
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
    vmcs_set(env, F_ENTRY_INTR_INFO, vmcs_get(env, F_ENTRY_INTR_INFO) & 0x7FFFFFFF);
    /* A non-maskable interrupt that took the processor out of the guest holds
       the next one back, as one that is delivered does, until an IRET of the
       host. */
    if (reason == REASON_EXCEPTION && ((interrupt >> 8) & 7) == 2) {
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
    env_cpu(env)->halted = 0;

    vmx_leave_guest(env);
    env->vmx.left_guest = true;
    for (i = 0; i < 6; ++i) {
        vmx_complete_segment(env, i, &env->segs[segment_order[i]]);
    }
    vmx_store_msrs(env);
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
        if (env->vmx.timer_armed || env->vmx.monitor_trap || env->vmx.apic_written || env->vmx.tpr_entered ||
            env->vmx.virtual_pending) {
            env_cpu(env)->interrupt_request |= CPU_INTERRUPT_VIRQ;
        }
    } else {
        env->hflags &= ~HF_GUEST_MASK;
        env->hflags2 &= ~HF2_NPT_MASK;
        env->tsc_offset = 0;
    }
    if (env->vmx.on) {
        env->cr[4] |= CR4_VMXE_MASK;
    }
    /* What the processor remembers of translations is the other world's. */
    if (flags != env->hflags || flags2 != env->hflags2 || env->vmx.ept) {
        tlb_flush(env_cpu(env));
    }
}

/* The processor begins to deliver an interrupt or an exception to the guest.
   Should it have to leave the guest before that is done, the exit says what
   was under way. */
void vmx_begin_delivery(CPUX86State *env, int vector, int is_int, int error_code, target_ulong next_eip, int is_hw)
{
    uint32_t length = is_int ? (uint32_t)(next_eip - env->eip) : 0;
    /* INT3 and INTO are exceptions of the program's making; INT n with the
       same vector is an interrupt of it, and two bytes long. */
    bool exception = is_int && length == 1 && (vector == EXCP03_INT3 || vector == EXCP04_INTO);
    uint32_t kind = is_hw ? (vector == EXCP02_NMI ? 2 : 0) : exception ? 6 : is_int ? 4 : 3;
    bool with_error = kind == 3 && (vector == 8 || (vector >= 10 && vector <= 14) || vector == 17);

    env->vmx.vectoring_info = 0x80000000U | (kind << 8) | (with_error ? 0x800 : 0) | (uint32_t)vector;
    env->vmx.vectoring_error = with_error ? (uint32_t)error_code : 0;
    env->vmx.vectoring_length = length;
}

void vmx_end_delivery(CPUX86State *env)
{
    env->vmx.vectoring_info = 0;
    env->vmx.vectoring_error = 0;
    env->vmx.vectoring_length = 0;
}

/* --- What brings the processor out of the guest --------------------------- */

static bool error_code_of(int vector)
{
    return vector == 8 || (vector >= 10 && vector <= 14) || vector == 17;
}

bool vmx_intercepts_page_fault(CPUX86State *env, uint32_t error_code)
{
    bool matches = (error_code & env->vmx.pf_mask) == env->vmx.pf_match;

    return (env->vmx.exception_bitmap & (1U << EXCP0E_PAGE)) ? matches : !matches;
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
bool vmx_window_open(CPUX86State *env, bool nmi)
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
 * blocking of the next. In a guest whose host takes the NMIs it leaves the
 * processor's blocking alone, and ends the guest's own where the host has
 * virtual NMIs.
 */
void vmx_iret(CPUX86State *env)
{
    if (!(env->vmx.pin & PIN_NMI)) {
        env->hflags2 &= ~HF2_NMI_MASK;
    } else if (env->vmx.pin & PIN_VIRTUAL_NMI) {
        env->vmx.virtual_nmi_blocked = false;
    }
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
   class of the interrupt in service where that is higher (Intel SDM 3C
   29.1.3). */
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

bool vmx_request_pending(CPUX86State *env)
{
    return env->vmx.apic_written || env->vmx.tpr_entered || env->vmx.monitor_trap || vmx_virtual_interrupt_ready(env) ||
           vmx_timer_expired(env);
}

/*
 * Between two instructions of the guest: what the processor does of its own
 * there, and what its host waits for. The monitor trap flag gives the guest
 * one instruction, and none where the entry handed it an event.
 */
static void vmx_serve_request(CPUX86State *env)
{
    if (env->vmx.apic_written) {
        env->vmx.apic_written = false;
        env->vmx.apic_step = false;
        vmx_emulate_apic_write(env);
    }
    if (env->vmx.tpr_entered) {
        env->vmx.tpr_entered = false;
        vmx_virtualize_tpr(env, 0);
    }
    if (env->vmx.monitor_trap && !env->vmx.monitor_step) {
        vmx_leave(env, REASON_MONITOR_TRAP, 0, 0);
    }
    if (env->vmx.monitor_step) {
        env->vmx.monitor_step = false;
        env_cpu(env)->cflags_next_tb = 1 | curr_cflags();
    }
    if (vmx_timer_expired(env)) {
        vmx_leave(env, REASON_PREEMPTION_TIMER, 0, 0);
    }
    if (vmx_window_open(env, true)) {
        vmx_leave(env, REASON_NMI_WINDOW, 0, 0);
    }
    if (vmx_window_open(env, false)) {
        vmx_leave(env, REASON_INTERRUPT_WINDOW, 0, 0);
    }
    vmx_take_virtual_interrupt(env);
}

void vmx_check_intercept(CPUX86State *env, uint32_t type, uint64_t param, uintptr_t retaddr)
{
    uint32_t proc = env->vmx.proc;

    if (type >= SVM_EXIT_EXCP_BASE && type <= SVM_EXIT_EXCP_BASE + 31) {
        int vector = type - SVM_EXIT_EXCP_BASE;
        bool leaves = vector == EXCP0E_PAGE ? vmx_intercepts_page_fault(env, (uint32_t)param)
                                            : (env->vmx.exception_bitmap & (1U << vector)) != 0;
        if (leaves) {
            /* A hardware exception, with its error code where it has one. */
            env->vmx.exit_intr_info = 0x80000000U | (3U << 8) | (error_code_of(vector) ? 0x800 : 0) | vector;
            env->vmx.exit_intr_error = error_code_of(vector) ? (uint32_t)param : 0;
            vmx_vmexit(env, REASON_EXCEPTION, vector == EXCP0E_PAGE ? env->vmx.fault_address : 0, retaddr);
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
            env->vmx.exit_intr_info = 0x80000000U | (2U << 8) | EXCP02_NMI;
            vmx_leave(env, REASON_EXCEPTION, 0, 0);
        }
        break;
    case SVM_EXIT_VINTR:
        vmx_serve_request(env);
        break;
    /* The operand is in what the translator has left of it. */
    case SVM_EXIT_GDTR_READ:
    case SVM_EXIT_IDTR_READ:
    case SVM_EXIT_GDTR_WRITE:
    case SVM_EXIT_IDTR_WRITE:
        if (env->vmx.proc2 & PROC2_DESCRIPTOR_TABLES) {
            env->vmx.exit_insn_info = env->vmx.insn_info;
            vmx_vmexit(env, REASON_GDTR_IDTR, env->vmx.insn_displacement, retaddr);
        }
        break;
    case SVM_EXIT_LDTR_READ:
    case SVM_EXIT_TR_READ:
    case SVM_EXIT_LDTR_WRITE:
    case SVM_EXIT_TR_WRITE:
        if (env->vmx.proc2 & PROC2_DESCRIPTOR_TABLES) {
            env->vmx.exit_insn_info = env->vmx.insn_info;
            vmx_vmexit(env, REASON_LDTR_TR, env->vmx.insn_displacement, retaddr);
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
        /* The guest has the instruction when its host says so. */
        if (!(env->vmx.proc2 & PROC2_RDTSCP)) {
            raise_exception_ra(env, EXCP06_ILLOP, retaddr);
        }
        if (proc & PROC_RDTSC) {
            vmx_vmexit(env, REASON_RDTSCP, 0, retaddr);
        }
        break;
    case SVM_EXIT_PAUSE:
        if (proc & PROC_PAUSE) {
            vmx_vmexit(env, REASON_PAUSE, 0, retaddr);
        }
        break;
    case SVM_EXIT_MWAIT:
        if (proc & PROC_MWAIT) {
            vmx_vmexit(env, REASON_MWAIT, 0, retaddr);
        }
        break;
    case SVM_EXIT_MONITOR:
        if (proc & PROC_MONITOR) {
            vmx_vmexit(env, REASON_MONITOR, 0, retaddr);
        }
        break;
    case SVM_EXIT_WBINVD:
        if (env->vmx.proc2 & PROC2_WBINVD) {
            vmx_vmexit(env, REASON_WBINVD, 0, retaddr);
        }
        break;
    case SVM_EXIT_MSR:
        vmx_check_msr(env, param != 0, retaddr);
        break;
    default:
        break;
    }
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
   ask for as it asks for the others. INT n is not: an instruction of two
   bytes, where those two have one. */
void vmx_check_software_exception(CPUX86State *env, int vector, int length)
{
    if ((vector == EXCP03_INT3 || vector == EXCP04_INTO) && length == 1 &&
        (env->vmx.exception_bitmap & (1U << vector))) {
        env->vmx.exit_intr_info = 0x80000000U | (6U << 8) | (uint32_t)vector;
        vmx_leave(env, REASON_EXCEPTION, 0, (uint32_t)length);
    }
}

/* An IN or OUT of the guest. param has what the SVM check is told: bit 0 for
   an IN, bit 2 for a string, bit 3 for a repeat, and the size from bit 4;
   and in bit 1 whether the port is an operand of the instruction. */
void vmx_check_io(CPUX86State *env, uint32_t port, uint32_t param, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    uint32_t size = (param >> 4) & 7;
    bool leaves = false;
    uint32_t i;

    if (env->vmx.proc & PROC_IO_BITMAPS) {
        for (i = 0; i < size; ++i) {
            uint32_t one = (port + i) & 0xFFFF;
            hwaddr map = one < 0x8000 ? env->vmx.io_bitmap_a : env->vmx.io_bitmap_b;

            leaves = leaves || (x86_ldub_phys(cs, map + (one & 0x7FFF) / 8) & (1U << (one & 7)));
        }
    } else {
        leaves = env->vmx.proc & PROC_IO_ALWAYS;
    }
    if (leaves) {
        vmx_vmexit(env, REASON_IO,
                   (size - 1) | ((param & 1) << 3) | ((param & 4) << 2) | ((param & 8) << 2) | ((param & 2) << 5) |
                       ((uint64_t)port << 16),
                   retaddr);
    }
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
   comes back is those four bits as the guest may have them. */
target_ulong vmx_lmsw(CPUX86State *env, target_ulong value, uintptr_t retaddr)
{
    target_ulong mask = env->vmx.cr0_mask & 0xF;
    target_ulong differs = (value ^ env->vmx.cr0_shadow) & mask;

    if ((differs & 0xE) || ((differs & 1) && (value & 1))) {
        vmx_vmexit(env, REASON_CR_ACCESS, (3U << 4) | ((value & 0xFFFF) << 16), retaddr);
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
 * The second translation of a guest with extended page tables: from what the
 * guest takes for a physical address to the machine's. An entry gives the
 * right to read, write and execute in its low three bits; where no entry
 * gives the right that is wanted, the guest is left with an EPT violation.
 */
static bool ept_pointer_fits(uint64_t pointer)
{
    return (pointer & 7) == 6 && ((pointer >> 3) & 7) == 3 && !(pointer & EPTP_RESERVED) && !(pointer >> 40);
}

static void vmx_use_ept(CPUX86State *env, uint64_t pointer)
{
    env->vmx.ept_root = pointer & 0x000FFFFFFFFFF000ULL;
    env->vmx.ept_flags = (pointer & EPTP_FLAGS) != 0;
}

static hwaddr vmx_ept_translate(CPUState *cs, hwaddr gphys, MMUAccessType access_type, int *prot)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    hwaddr table = env->vmx.ept_root;
    hwaddr places[4];
    uint64_t entries[4];
    int used = 0;
    uint64_t rights = 7;
    uint64_t entry = 0;
    uint64_t wanted = access_type == MMU_DATA_STORE ? 2 : access_type == MMU_INST_FETCH ? 4 : 1;
    int level;

    for (level = 3; level >= 0; --level) {
        places[used] = table + ((gphys >> (12 + 9 * level)) & 0x1FF) * 8;
        entry = x86_ldq_phys(cs, places[used]);
        entries[used++] = entry;
        if (!(entry & 7)) {
            rights = 0;
            break;
        }
        /* An entry that lets write and not read means nothing, nor does one
           that lets execute alone. */
        if ((entry & 3) == 2 || (entry & 7) == 4) {
            env->vmx.exit_guest_physical = gphys;
            vmx_vmexit(env, REASON_EPT_MISCONFIGURATION, 0, env->retaddr);
        }
        rights &= entry;
        if (level == 0 || ((entry & 0x80) && level < 3)) {
            break;
        }
        table = entry & 0x000FFFFFFFFFF000ULL;
    }

    if (!(rights & wanted)) {
        env->vmx.exit_guest_physical = gphys;
        env->vmx.exit_guest_linear = env->vmx.fault_address;
        /* The linear address is there, and bit 8 says the access was to what
           it names and not to the guest's page tables on the way. */
        vmx_vmexit(env, REASON_EPT_VIOLATION, wanted | ((rights & 7) << 3) | 0x80 | (prot ? 0x100 : 0), env->retaddr);
    }

    /* The flags are set by a translation that is made: accessed in every
       entry on the way, dirty in the last one by a write. A page that is
       not dirty is not remembered as one that can be written, so that the
       first write comes here (Intel SDM 3C 28.3.5). */
    if (env->vmx.ept_flags) {
        int i;

        if (wanted == 2) {
            entry |= EPT_DIRTY;
        }
        for (i = 0; i < used; ++i) {
            uint64_t with_flags = entries[i] | EPT_ACCESSED | (i == used - 1 ? (entry & EPT_DIRTY) : 0);

            if (with_flags != entries[i]) {
                x86_stq_phys(cs, places[i], with_flags);
            }
        }
        if (prot && !(entry & EPT_DIRTY)) {
            *prot &= ~PAGE_WRITE;
        }
    }

    if (prot) {
        if (!(rights & 2)) {
            *prot &= ~PAGE_WRITE;
        }
        if (!(rights & 4)) {
            *prot &= ~PAGE_EXEC;
        }
    }
    {
        uint64_t page_mask = (1ULL << (12 + 9 * level)) - 1;

        return (entry & 0x000FFFFFFFFFF000ULL & ~page_mask) | (gphys & page_mask);
    }
}

/*
 * The address the engine has memory at for an access of a guest under
 * extended page tables. With paging, that is where the tables lead from the
 * guest's physical address. For an embedder that runs the processor without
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
    uint64_t guest_physical = 0;
    uint64_t host_physical;
    uint64_t linear = 0;
    bool known = false;

    if (!uc->x86_translate) {
        return vmx_ept_translate(cs, gphys, access_type, prot);
    }

    JIT_CALLBACK_GUARD_VAR(known, uc->x86_translate(uc, env->vmx.fault_address, true, &guest_physical, uc->x86_physical_data));
    /* Memory the embedder's page tables do not have is not the guest's. */
    if (!known) {
        return gphys;
    }
    host_physical = vmx_ept_translate(cs, guest_physical, access_type, prot);
    if (((host_physical ^ guest_physical) & ~(uint64_t)0xFFF) == 0) {
        return gphys;
    }
    JIT_CALLBACK_GUARD_VAR(known, uc->x86_translate(uc, host_physical, false, &linear, uc->x86_physical_data));
    /* A frame that is nowhere in the engine: an address nothing is mapped at. */
    return known ? (linear & 0x0000FFFFFFFFFFFFULL) : 0x000F000000000000ULL;
}

/* The registers of the page that are read, and those that are written, in
   the page of the virtual APIC where the host virtualizes the APIC's
   registers (Intel SDM 3C 29.4.2 and 29.4.3). */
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
   task priority, and to a register the host's settings give it. */
static bool apic_access_virtual(CPUX86State *env, uint32_t offset, uint32_t size, MMUAccessType access_type)
{
    uint32_t place = offset & ~0xFU;

    if (!(env->vmx.proc & PROC_TPR_SHADOW) || access_type == MMU_INST_FETCH || (offset & 0xF) + size > 4) {
        return false;
    }
    if (env->vmx.proc2 & PROC2_APIC_REGISTERS) {
        return apic_register_virtual(place, access_type == MMU_DATA_STORE);
    }
    if (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        return place == VIRTUAL_TPR || place == VIRTUAL_EOI || place == VIRTUAL_ICR;
    }
    return place == VIRTUAL_TPR;
}

/*
 * An access of the guest that comes to the page its host has named for the
 * APIC. It leaves the guest, with the place in the page and the kind of the
 * access - but for the registers that are the virtual APIC's, which are read
 * and written in its page (Intel SDM 3C 29.4). What a write does to the guest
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
        vmx_vmexit(env, REASON_APIC_ACCESS, offset | ((write ? 1U : access_type == MMU_INST_FETCH ? 2U : 0U) << 12),
                   env->retaddr);
    }
    if (write && !(env->vmx.apic_step && env->eip == env->vmx.apic_step_eip)) {
        cpu_restore_state(cs, env->retaddr, true);
        env->vmx.apic_step = true;
        env->vmx.apic_step_eip = env->eip;
        cs->cflags_next_tb = 1 | curr_cflags();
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
 * (Intel SDM 3C 29.5). What comes back is whether the instruction was that.
 */
bool vmx_x2apic_msr(CPUX86State *env, bool write, uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);
    uint32_t index = (uint32_t)env->regs[R_ECX];
    uint64_t value = (uint32_t)env->regs[R_EAX] | ((uint64_t)(uint32_t)env->regs[R_EDX] << 32);
    bool interrupts = (env->vmx.proc2 & PROC2_VIRTUAL_INTERRUPTS) != 0;

    if (!env->vmx.guest || !(env->vmx.proc2 & PROC2_X2APIC) || index < MSR_X2APIC_FIRST || index > MSR_X2APIC_LAST) {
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
   instruction, in a guest it leaves the guest, and it is the host's kernel's. */
static void vmx_instruction(CPUX86State *env, uint32_t reason, uintptr_t retaddr)
{
    if (!env->vmx.on) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->vmx.guest) {
        vmx_vmexit(env, reason, 0, retaddr);
    }
    if ((env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
}

static bool region_address(uint64_t pointer)
{
    return !(pointer & 0xFFF) && !(pointer >> 40);
}

void helper_vmxon(CPUX86State *env, target_ulong address)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint64_t pointer;

    if (!(env->cr[4] & CR4_VMXE_MASK) || !(env->features[FEAT_1_ECX] & CPUID_EXT_VMX)) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->vmx.guest) {
        vmx_vmexit(env, REASON_VMXON, 0, retaddr);
    }
    if ((env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    if (env->vmx.on) {
        vmx_fail(env, ERROR_VMXON_IN_ROOT);
        return;
    }
    /* The firmware has to have allowed it, and locked that; and the processor
       has to be in the mode VMX operation is for. */
    if ((env->msr_ia32_feature_control & 5) != 5 || (vmx_shown_cr0(env) & CR0_REQUIRED) != CR0_REQUIRED) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }

    pointer = cpu_ldq_data_ra(env, address, retaddr);
    if (!region_address(pointer) || (x86_ldl_phys(cs, pointer) & 0x7FFFFFFF) != VMCS_REVISION) {
        vmx_flags(env, CC_C);
        return;
    }
    env->vmx.on = true;
    env->vmx.region = pointer;
    env->vmx.vmcs = VMCS_NONE;
    vmx_succeed(env);
}

void helper_vmxoff(CPUX86State *env)
{
    vmx_instruction(env, REASON_VMXOFF, GETPC());
    env->vmx.on = false;
    env->vmx.left_guest = false;
    env->vmx.vmcs = VMCS_NONE;
    vmx_succeed(env);
}

void helper_vmclear(CPUX86State *env, target_ulong address)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint64_t pointer;

    vmx_instruction(env, REASON_VMCLEAR, retaddr);
    pointer = cpu_ldq_data_ra(env, address, retaddr);
    if (!region_address(pointer)) {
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

    vmx_instruction(env, REASON_VMPTRLD, retaddr);
    pointer = cpu_ldq_data_ra(env, address, retaddr);
    if (!region_address(pointer)) {
        vmx_fail(env, ERROR_VMPTRLD_ADDRESS);
        return;
    }
    if (pointer == env->vmx.region) {
        vmx_fail(env, ERROR_VMPTRLD_VMXON);
        return;
    }
    if ((x86_ldl_phys(cs, pointer) & 0x7FFFFFFF) != VMCS_REVISION) {
        vmx_fail(env, ERROR_VMPTRLD_REVISION);
        return;
    }
    env->vmx.vmcs = pointer;
    vmx_succeed(env);
}

void helper_vmptrst(CPUX86State *env, target_ulong address)
{
    uintptr_t retaddr = GETPC();

    vmx_instruction(env, REASON_VMPTRST, retaddr);
    cpu_stq_data_ra(env, address, env->vmx.vmcs, retaddr);
    vmx_succeed(env);
}

/* VMREAD: the field's value goes to memory (bit 0 of form) or to a register,
   as 64 bits (bit 1) or as 32. */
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
            vmx_vmexit(env, write ? REASON_VMWRITE : REASON_VMREAD, 0, retaddr);
        }
    }
    if ((env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    return env->vmx.guest ? env->vmx.shadow : env->vmx.vmcs;
}

void helper_vmread(CPUX86State *env, target_ulong field, int reg, target_ulong address, int form)
{
    uintptr_t retaddr = GETPC();
    hwaddr structure = vmx_field_structure(env, field, false, retaddr);
    uint64_t value;

    if (structure == VMCS_NONE) {
        vmx_flags(env, CC_C);
        return;
    }
    if ((field >> 32) || vmcs_offset((uint32_t)field) < 0) {
        vmx_fail(env, ERROR_FIELD);
        return;
    }

    value = vmcs_get_at(env, structure, (uint32_t)field);
    if (!(form & 2)) {
        value = (uint32_t)value;
    }
    if (!(form & 1)) {
        env->regs[reg] = value;
    } else if (form & 2) {
        cpu_stq_data_ra(env, address, value, retaddr);
    } else {
        cpu_stl_data_ra(env, address, (uint32_t)value, retaddr);
    }
    vmx_succeed(env);
}

void helper_vmwrite(CPUX86State *env, target_ulong field, target_ulong value)
{
    hwaddr structure = vmx_field_structure(env, field, true, GETPC());

    if (structure == VMCS_NONE) {
        vmx_flags(env, CC_C);
        return;
    }
    if ((field >> 32) || vmcs_offset((uint32_t)field) < 0) {
        vmx_fail(env, ERROR_FIELD);
        return;
    }
    if (((field >> 10) & 3) == 1) {
        vmx_fail(env, ERROR_FIELD_READ_ONLY);
        return;
    }
    vmcs_set_at(env, structure, (uint32_t)field, value);
    vmx_succeed(env);
}

void helper_vmcall(CPUX86State *env)
{
    uintptr_t retaddr = GETPC();

    if (!env->vmx.on) {
        raise_exception_ra(env, EXCP06_ILLOP, retaddr);
    }
    if (env->vmx.guest) {
        vmx_vmexit(env, REASON_VMCALL, 0, retaddr);
    }
    if ((env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
    vmx_fail(env, ERROR_VMCALL_IN_ROOT);
}

/*
 * VMFUNC: a function the host has given its guest, which runs without leaving
 * the guest. The one there is takes another root of the extended page tables
 * out of the host's list, by its number in ECX (Intel SDM 3C 25.5.6).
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
    if (!ept_pointer_fits(pointer)) {
        vmx_vmexit(env, REASON_VMFUNC, 0, retaddr);
    }
    vmcs_set(env, F_EPT_POINTER, pointer);
    vmx_use_ept(env, pointer);
    tlb_flush(cs);
}

/* INVEPT and INVVPID: what they throw away of the translations the processor
   remembers is all it remembers. */
void helper_vmx_invalidate(CPUX86State *env, target_ulong type, int vpid)
{
    vmx_instruction(env, vpid ? REASON_INVVPID : REASON_INVEPT, GETPC());
    if (type > 3 || (!vpid && type != 1 && type != 2)) {
        vmx_fail(env, ERROR_INVEPT_OPERAND);
        return;
    }
    tlb_flush(env_cpu(env));
    vmx_succeed(env);
}

static void vmx_load_segment(CPUX86State *env, int index, SegmentCache *segment)
{
    uint32_t rights = (uint32_t)vmcs_get(env, F_GUEST_ES_ACCESS + index * 2);
    uint32_t flags = (rights & 0x10000) ? 0 : (((rights & 0xFF) << 8) | (((rights >> 12) & 0xF) << 20));
    uint32_t selector = (uint32_t)vmcs_get(env, F_GUEST_ES_SELECTOR + index * 2);
    uint64_t base = vmcs_get(env, F_GUEST_ES_BASE + index * 2);
    uint32_t limit = (uint32_t)vmcs_get(env, F_GUEST_ES_LIMIT + index * 2);

    if (segment) {
        segment->selector = selector;
        segment->base = base;
        segment->limit = limit;
        segment->flags = flags;
    } else {
        cpu_x86_load_seg_cache(env, segment_order[index], selector, base, limit, flags);
    }
}

static bool controls_fit(uint32_t value, uint32_t fixed, uint32_t allowed)
{
    return (value & fixed) == fixed && !(value & ~allowed);
}

/* The page of the virtual APIC and the threshold a host gives with the
   shadow of the task priority: the threshold is a priority class, and not
   above the one the page has. A host that names a page for the APIC may
   set it above, and gets the processor back before the guest's first
   instruction then; one that has virtual interrupts delivered has no use
   for the threshold (Intel SDM 3C 26.2.1.1 and 26.7.7). */
static bool tpr_shadow_fits(CPUX86State *env, uint32_t proc2)
{
    uint64_t page = vmcs_get(env, F_VIRTUAL_APIC);
    uint32_t threshold = (uint32_t)vmcs_get(env, F_TPR_THRESHOLD);

    if (!region_address(page)) {
        return false;
    }
    if (proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        return true;
    }
    if (threshold & ~0xFU) {
        return false;
    }
    return (proc2 & PROC2_APIC_ACCESSES) || threshold <= ((x86_ldl_phys(env_cpu(env), page + VIRTUAL_TPR) >> 4) & 0xF);
}

/* The link of a structure is to nothing, or to a structure that is a shadow
   exactly when the host shadows (Intel SDM 3C 26.3.1.5). */
static bool link_fits(CPUX86State *env, uint32_t proc2)
{
    uint64_t link = vmcs_get(env, F_VMCS_LINK);
    uint32_t revision;

    if (link == VMCS_NONE) {
        return true;
    }
    if (!region_address(link)) {
        return false;
    }
    revision = x86_ldl_phys(env_cpu(env), link);
    return (revision & ~VMCS_SHADOW) == VMCS_REVISION && !(revision & VMCS_SHADOW) == !(proc2 & PROC2_SHADOW_VMCS);
}

/* Interrupts are posted to a guest whose virtual interrupts the processor
   delivers, by a host that has its own acknowledged when the guest is left;
   the descriptor is 64 bytes at an address of that alignment. */
static bool posted_fits(CPUX86State *env, uint32_t proc2, uint32_t exit_controls)
{
    uint64_t descriptor = vmcs_get(env, F_POSTED_DESCRIPTOR);

    return (proc2 & PROC2_VIRTUAL_INTERRUPTS) && (exit_controls & EXIT_ACKNOWLEDGE) &&
           !(vmcs_get(env, F_POSTED_VECTOR) & 0xFF00) && !(descriptor & 0x3F) && !(descriptor >> 40);
}

static bool functions_fit(CPUX86State *env, uint32_t proc2)
{
    uint64_t functions = vmcs_get(env, F_VM_FUNCTIONS);

    if (functions & ~FUNCTION_EPTP_SWITCHING) {
        return false;
    }
    return !functions || ((proc2 & PROC2_EPT) && region_address(vmcs_get(env, F_EPTP_LIST)));
}

static bool canonical(uint64_t address)
{
    return ((int64_t)address >> 47) == 0 || ((int64_t)address >> 47) == -1;
}

/* VMLAUNCH and VMRESUME. */
void helper_vmentry(CPUX86State *env, int resume, int next_eip_addend)
{
    CPUState *cs = env_cpu(env);
    uintptr_t retaddr = GETPC();
    uint32_t pin, proc, proc2, exit_controls, entry_controls, launched, interruption, interruptibility;
    uint64_t guest_cr0, guest_cr4, guest_efer, pointer, cr0_required;
    bool long_mode;
    int i;

    vmx_instruction(env, resume ? REASON_VMRESUME : REASON_VMLAUNCH, retaddr);
    /* Where the host goes on when the entry is refused. */
    env->eip += next_eip_addend;
    /* A shadow is read and written by a guest, and no guest is entered from
       it. */
    if (env->vmx.vmcs == VMCS_NONE || (x86_ldl_phys(cs, env->vmx.vmcs) & VMCS_SHADOW)) {
        vmx_flags(env, CC_C);
        return;
    }
    launched = x86_ldl_phys(cs, env->vmx.vmcs + VMCS_LAUNCH_STATE);
    if (!resume && launched) {
        vmx_fail(env, ERROR_VMLAUNCH_NOT_CLEAR);
        return;
    }
    if (resume && !launched) {
        vmx_fail(env, ERROR_VMRESUME_NOT_LAUNCHED);
        return;
    }

    pin = (uint32_t)vmcs_get(env, F_PIN_CONTROLS);
    proc = (uint32_t)vmcs_get(env, F_PROC_CONTROLS);
    proc2 = (proc & PROC_SECONDARY) ? (uint32_t)vmcs_get(env, F_PROC_CONTROLS2) : 0;
    exit_controls = (uint32_t)vmcs_get(env, F_EXIT_CONTROLS);
    entry_controls = (uint32_t)vmcs_get(env, F_ENTRY_CONTROLS);
    pointer = vmcs_get(env, F_EPT_POINTER);
    if (!controls_fit(pin, PIN_FIXED, pin_allowed(env)) || !controls_fit(proc, PROC_TRUE_FIXED, PROC_ALLOWED) ||
        !controls_fit(proc2, 0, proc2_allowed(env)) || !controls_fit(exit_controls, EXIT_FIXED, exit_allowed(env)) ||
        !controls_fit(entry_controls, ENTRY_FIXED, entry_allowed(env)) || vmcs_get(env, F_CR3_TARGET_COUNT) > 4 ||
        vmcs_get(env, F_EXIT_MSR_STORE_COUNT) > MSR_AREA_ENTRIES ||
        vmcs_get(env, F_EXIT_MSR_LOAD_COUNT) > MSR_AREA_ENTRIES ||
        vmcs_get(env, F_ENTRY_MSR_LOAD_COUNT) > MSR_AREA_ENTRIES ||
        (vmcs_get(env, F_EXIT_MSR_STORE_COUNT) && (vmcs_get(env, F_EXIT_MSR_STORE) & 0xF)) ||
        (vmcs_get(env, F_EXIT_MSR_LOAD_COUNT) && (vmcs_get(env, F_EXIT_MSR_LOAD) & 0xF)) ||
        (vmcs_get(env, F_ENTRY_MSR_LOAD_COUNT) && (vmcs_get(env, F_ENTRY_MSR_LOAD) & 0xF)) ||
        vmx_bad_msr_entry(env, F_EXIT_MSR_LOAD, F_EXIT_MSR_LOAD_COUNT) ||
        ((proc & PROC_MSR_BITMAPS) && !region_address(vmcs_get(env, F_MSR_BITMAP))) ||
        ((proc & PROC_IO_BITMAPS) &&
         (!region_address(vmcs_get(env, F_IO_BITMAP_A)) || !region_address(vmcs_get(env, F_IO_BITMAP_B)))) ||
        ((proc2 & PROC2_EPT) && !ept_pointer_fits(pointer)) ||
        ((proc2 & PROC2_VM_FUNCTIONS) && !functions_fit(env, proc2)) ||
        ((proc2 & PROC2_UNRESTRICTED) && !(proc2 & PROC2_EPT)) ||
        ((proc2 & PROC2_INTERRUPTS) && !(proc & PROC_TPR_SHADOW)) ||
        ((proc2 & PROC2_VIRTUAL_INTERRUPTS) && !(pin & PIN_EXTERNAL_INTERRUPT)) ||
        ((pin & PIN_POSTED_INTERRUPTS) && !posted_fits(env, proc2, exit_controls)) ||
        ((proc2 & PROC2_APIC_ACCESSES) && !region_address(vmcs_get(env, F_APIC_ACCESS))) ||
        ((proc2 & PROC2_X2APIC) && (!(proc & PROC_TPR_SHADOW) || (proc2 & PROC2_APIC_ACCESSES))) ||
        ((proc2 & PROC2_SHADOW_VMCS) &&
         (!region_address(vmcs_get(env, F_VMREAD_BITMAP)) || !region_address(vmcs_get(env, F_VMWRITE_BITMAP)))) ||
        ((exit_controls & EXIT_SAVE_PREEMPTION_TIMER) && !(pin & PIN_PREEMPTION_TIMER)) ||
        ((proc2 & PROC2_VPID) && !vmcs_get(env, F_VPID)) ||
        /* Virtual NMIs are for a host that takes the NMIs, and their window
           for one that has them. */
        ((pin & PIN_VIRTUAL_NMI) && !(pin & PIN_NMI)) || ((proc & PROC_NMI_WINDOW) && !(pin & PIN_VIRTUAL_NMI)) ||
        ((proc & PROC_TPR_SHADOW) && !tpr_shadow_fits(env, proc2))) {
        vmx_fail(env, ERROR_ENTRY_CONTROLS);
        return;
    }

    if (!(exit_controls & EXIT_HOST_LONG_MODE) || (vmcs_get(env, F_HOST_CR0) & CR0_REQUIRED) != CR0_REQUIRED ||
        !(vmcs_get(env, F_HOST_CR4) & CR4_REQUIRED) || !(vmcs_get(env, F_HOST_CR4) & CR4_PAE_MASK) ||
        (vmcs_get(env, F_HOST_CS_SELECTOR) & 7) || !vmcs_get(env, F_HOST_CS_SELECTOR) ||
        (vmcs_get(env, F_HOST_SS_SELECTOR) & 7) || (vmcs_get(env, F_HOST_TR_SELECTOR) & 7) ||
        !vmcs_get(env, F_HOST_TR_SELECTOR) || !canonical(vmcs_get(env, F_HOST_RIP)) ||
        !canonical(vmcs_get(env, F_HOST_FS_BASE)) || !canonical(vmcs_get(env, F_HOST_GS_BASE)) ||
        !canonical(vmcs_get(env, F_HOST_TR_BASE)) || !canonical(vmcs_get(env, F_HOST_GDTR_BASE)) ||
        !canonical(vmcs_get(env, F_HOST_IDTR_BASE))) {
        vmx_fail(env, ERROR_ENTRY_HOST_STATE);
        return;
    }

    /* A guest whose state the processor cannot take is left before it has
       run: the exit says so in its reason. */
    guest_cr0 = vmcs_get(env, F_GUEST_CR0);
    guest_cr4 = vmcs_get(env, F_GUEST_CR4);
    long_mode = entry_controls & ENTRY_GUEST_LONG_MODE;
    guest_efer = (entry_controls & ENTRY_LOAD_EFER) ? vmcs_get(env, F_GUEST_EFER) : env->efer;
    interruption = (uint32_t)vmcs_get(env, F_ENTRY_INTR_INFO);
    interruptibility = (uint32_t)vmcs_get(env, F_GUEST_INTERRUPTIBILITY);
    /* An unrestricted guest may be without paging, and then without
       protection as well: in real mode (Intel SDM 3C 26.3.1.1). */
    cr0_required = (proc2 & PROC2_UNRESTRICTED) ? (CR0_REQUIRED & ~(uint64_t)(CR0_PE_MASK | CR0_PG_MASK)) : CR0_REQUIRED;
    if ((guest_cr0 & cr0_required) != cr0_required || ((guest_cr0 & CR0_PG_MASK) && !(guest_cr0 & CR0_PE_MASK)) ||
        !(guest_cr4 & CR4_REQUIRED) || (guest_cr4 & ~CR4_POSSIBLE) ||
        (long_mode && (!(guest_cr4 & CR4_PAE_MASK) || !(guest_cr0 & CR0_PG_MASK))) ||
        ((entry_controls & ENTRY_LOAD_EFER) &&
         (!!(guest_efer & MSR_EFER_LMA) != long_mode ||
          ((guest_cr0 & CR0_PG_MASK) && !!(guest_efer & MSR_EFER_LME) != long_mode))) ||
        !(vmcs_get(env, F_GUEST_RFLAGS) & 2) || (long_mode && !canonical(vmcs_get(env, F_GUEST_RIP))) ||
        /* The bounds configuration has an address and no bit between that and
           its two low ones. */
        ((entry_controls & ENTRY_LOAD_BNDCFGS) &&
         ((vmcs_get(env, F_GUEST_BNDCFGS) & 0xFFC) || !canonical(vmcs_get(env, F_GUEST_BNDCFGS) & ~(uint64_t)0xFFF))) ||
        /* An NMI cannot be handed to a guest that is behind a MOV to SS, or
           whose virtual NMIs are blocked. */
        ((interruption & 0x80000700U) == 0x80000200U &&
         ((interruptibility & BLOCKING_BY_MOV_SS) ||
          ((pin & PIN_VIRTUAL_NMI) && (interruptibility & BLOCKING_BY_NMI)))) ||
        !link_fits(env, proc2)) {
        vmcs_set(env, F_EXIT_REASON, 0x80000000U | REASON_ENTRY_GUEST_STATE);
        vmcs_set(env, F_EXIT_QUALIFICATION, link_fits(env, proc2) ? 0 : 4);
        vmx_load_host_state(env);
        return;
    }
    i = (int)vmx_bad_msr_entry(env, F_ENTRY_MSR_LOAD, F_ENTRY_MSR_LOAD_COUNT);
    if (i) {
        vmcs_set(env, F_EXIT_REASON, 0x80000000U | REASON_ENTRY_MSR_LOAD);
        vmcs_set(env, F_EXIT_QUALIFICATION, (uint64_t)i);
        vmx_load_host_state(env);
        return;
    }

    env->vmx.cr3_target_count = (uint32_t)vmcs_get(env, F_CR3_TARGET_COUNT);
    for (i = 0; i < 4; ++i) {
        env->vmx.cr3_targets[i] = vmcs_get(env, F_CR3_TARGET + i * 2);
    }
    env->vmx.pin = pin;
    env->vmx.proc = proc;
    env->vmx.proc2 = proc2;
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
    env->vmx.shadow = (proc2 & PROC2_SHADOW_VMCS) ? vmcs_get(env, F_VMCS_LINK) : VMCS_NONE;
    env->vmx.vmread_bitmap = vmcs_get(env, F_VMREAD_BITMAP);
    env->vmx.vmwrite_bitmap = vmcs_get(env, F_VMWRITE_BITMAP);
    env->vmx.functions = (proc2 & PROC2_VM_FUNCTIONS) ? vmcs_get(env, F_VM_FUNCTIONS) : 0;
    env->vmx.eptp_list = vmcs_get(env, F_EPTP_LIST);
    env->vmx.apic_access = vmcs_get(env, F_APIC_ACCESS);
    env->vmx.tpr_entered = (proc & PROC_TPR_SHADOW) && (proc2 & PROC2_APIC_ACCESSES) && !(proc2 & PROC2_VIRTUAL_INTERRUPTS);
    env->vmx.rvi = (uint8_t)vmcs_get(env, F_GUEST_INTERRUPT_STATUS);
    env->vmx.svi = (uint8_t)(vmcs_get(env, F_GUEST_INTERRUPT_STATUS) >> 8);
    for (i = 0; i < 4; ++i) {
        env->vmx.eoi_exit[i] = vmcs_get(env, F_EOI_EXIT + i * 2);
    }
    env->vmx.posted_vector = (uint32_t)vmcs_get(env, F_POSTED_VECTOR) & 0xFF;
    env->vmx.posted_descriptor = vmcs_get(env, F_POSTED_DESCRIPTOR);
    env->vmx.virtual_pending = false;
    env->vmx.acknowledged = false;
    env->vmx.monitor_trap = (proc & PROC_MONITOR_TRAP) != 0;
    env->vmx.monitor_step = env->vmx.monitor_trap && !(interruption & 0x80000000U);
    env->vmx.exit_insn_info = 0;
    env->vmx.exit_intr_info = 0;
    env->vmx.exit_intr_error = 0;
    env->vmx.exit_guest_physical = 0;
    env->vmx.exit_guest_linear = 0;
    env->vmx.vectoring_info = 0;
    env->vmx.vectoring_error = 0;
    x86_stl_phys(cs, env->vmx.vmcs + VMCS_LAUNCH_STATE, 1);

    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    if (proc2 & PROC2_EPT) {
        env->vmx.ept = true;
        vmx_use_ept(env, pointer);
        env->hflags2 |= HF2_NPT_MASK;
    }

    /* Without a register of its own the guest's mode is the entry control's,
       and the enable bit follows it where the guest has paging (Intel SDM
       3C 26.3.2.1). */
    if (!(entry_controls & ENTRY_LOAD_EFER)) {
        uint64_t mode = MSR_EFER_LMA | ((guest_cr0 & CR0_PG_MASK) ? MSR_EFER_LME : 0);

        guest_efer = long_mode ? (guest_efer | mode) : (guest_efer & ~mode);
    }
    cpu_x86_update_cr0(env, vmx_kept_cr0(env, guest_cr0));
    cpu_x86_update_cr4(env, (uint32_t)guest_cr4);
    cpu_load_efer(env, guest_efer);
    cpu_x86_update_cr3(env, vmcs_get(env, F_GUEST_CR3));
    tlb_flush(cs);

    for (i = 0; i < 6; ++i) {
        vmx_load_segment(env, i, NULL);
    }
    vmx_load_segment(env, 6, &env->ldt);
    vmx_load_segment(env, 7, &env->tr);
    env->gdt.base = vmcs_get(env, F_GUEST_GDTR_BASE);
    env->gdt.limit = (uint32_t)vmcs_get(env, F_GUEST_GDTR_LIMIT);
    env->idt.base = vmcs_get(env, F_GUEST_IDTR_BASE);
    env->idt.limit = (uint32_t)vmcs_get(env, F_GUEST_IDTR_LIMIT);
    env->dr[7] = vmcs_get(env, F_GUEST_DR7);
    env->sysenter_cs = (uint32_t)vmcs_get(env, F_GUEST_SYSENTER_CS);
    env->sysenter_esp = vmcs_get(env, F_GUEST_SYSENTER_ESP);
    env->sysenter_eip = vmcs_get(env, F_GUEST_SYSENTER_EIP);
    if (entry_controls & ENTRY_LOAD_PAT) {
        env->pat = vmcs_get(env, F_GUEST_PAT);
    }
    if (entry_controls & ENTRY_LOAD_BNDCFGS) {
        env->msr_bndcfgs = vmcs_get(env, F_GUEST_BNDCFGS);
        cpu_sync_bndcs_hflags(env);
    }
    cpu_load_eflags(env, (int)vmcs_get(env, F_GUEST_RFLAGS), ~(CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | DF_MASK));
    env->regs[R_ESP] = vmcs_get(env, F_GUEST_RSP);
    env->eip = vmcs_get(env, F_GUEST_RIP);
    if (interruptibility & (BLOCKING_BY_STI | BLOCKING_BY_MOV_SS)) {
        env->hflags |= HF_INHIBIT_IRQ_MASK;
    }
    /* The blocking by NMI the guest is entered with is its own where the
       host has virtual NMIs, and the processor's where it has not. */
    env->vmx.virtual_nmi_blocked = (pin & PIN_VIRTUAL_NMI) && (interruptibility & BLOCKING_BY_NMI);
    if (!(pin & PIN_VIRTUAL_NMI)) {
        env->hflags2 = (interruptibility & BLOCKING_BY_NMI) ? (env->hflags2 | HF2_NMI_MASK) : (env->hflags2 & ~HF2_NMI_MASK);
    }

    /* The registers the host has listed for the guest, written while the
       processor is still its own: from here on it is the guest's. */
    vmx_load_msrs(env, F_ENTRY_MSR_LOAD, F_ENTRY_MSR_LOAD_COUNT);
    env->vmx.tsc_offset = (proc & PROC_TSC_OFFSET) ? vmcs_get(env, F_TSC_OFFSET) : 0;
    env->tsc_offset = env->vmx.tsc_offset;
    env->vmx.guest = true;
    env->vmx.left_guest = false;
    env->hflags |= HF_GUEST_MASK;

    /* The virtual APIC's processor priority, and what waits there for the
       guest. */
    if (proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        vmx_virtualize_ppr(env);
        vmx_evaluate_virtual_interrupts(env);
    }

    /* The host waits for the guest to let interrupts in, or NMIs, or for its
       timer. */
    if (pin & PIN_PREEMPTION_TIMER) {
        env->vmx.timer_armed = true;
        env->vmx.timer_deadline =
            vmx_time_stamp(env) + ((uint64_t)(uint32_t)vmcs_get(env, F_PREEMPTION_TIMER) << PREEMPTION_TIMER_RATE);
    }
    if ((proc & (PROC_INTERRUPT_WINDOW | PROC_NMI_WINDOW | PROC_MONITOR_TRAP)) || (pin & PIN_PREEMPTION_TIMER) ||
        env->vmx.tpr_entered) {
        cs->interrupt_request |= CPU_INTERRUPT_VIRQ;
    }

    /* An event the host hands the guest with the entry. */
    if (interruption & 0x80000000U) {
        uint32_t kind = (interruption >> 8) & 7;

        /* An NMI holds the next one back until the IRET of its handler. */
        if (kind == 2 && (pin & PIN_VIRTUAL_NMI)) {
            env->vmx.virtual_nmi_blocked = true;
        } else if (kind == 2) {
            env->hflags2 |= HF2_NMI_MASK;
        }
        if (kind == 0 || kind == 2) {
            do_interrupt_x86_hardirq(env, interruption & 0xFF, 1);
            return;
        }
        cs->exception_index = interruption & 0xFF;
        env->error_code = (interruption & 0x800) ? (int)vmcs_get(env, F_ENTRY_EXCEPTION_ERROR) : 0;
        env->exception_is_int = kind == 4 || kind == 6;
        env->exception_next_eip = env->eip + vmcs_get(env, F_ENTRY_INSN_LENGTH);
        env->old_exception = -1;
        cpu_loop_exit(cs);
    }
}
