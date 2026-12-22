/*
 * Sogen: what the files of Intel's VMX share (vmx_helper.c): the fields of a
 * virtual machine control structure, the controls, the reasons of an exit
 * and the errors of an instruction, after the Intel 64 and IA-32
 * Architectures Software Developer's Manual, volume 3, the chapters on VMX
 * and appendices A to C. The sections named in these files are those of the
 * edition in which chapter 26 is the one about VM entries.
 */

#ifndef I386_VMX_INTERNAL_H
#define I386_VMX_INTERNAL_H

#define VMCS_REVISION 1U
#define VMCS_NONE (~(uint64_t)0)

/* What a region has besides its fields: the indicator of a VMX abort is where
   the architecture puts it, the launch state where this processor does. */
#define VMCS_ABORT_INDICATOR 4
#define VMCS_LAUNCH_STATE 8
#define VMCS_FIELDS 0x100
#define VMCS_GROUP_SIZE 0xE0

/* Control fields */
#define F_VPID 0x0000
#define F_POSTED_VECTOR 0x0002
#define F_EPTP_INDEX 0x0004
#define F_IO_BITMAP_A 0x2000
#define F_IO_BITMAP_B 0x2002
#define F_MSR_BITMAP 0x2004
#define F_EXIT_MSR_STORE 0x2006
#define F_EXIT_MSR_LOAD 0x2008
#define F_ENTRY_MSR_LOAD 0x200A
#define F_EXECUTIVE_VMCS 0x200C
#define F_PML_ADDRESS 0x200E
#define F_TSC_OFFSET 0x2010
#define F_VIRTUAL_APIC 0x2012
#define F_APIC_ACCESS 0x2014
#define F_POSTED_DESCRIPTOR 0x2016
#define F_VM_FUNCTIONS 0x2018
#define F_EPT_POINTER 0x201A
#define F_EOI_EXIT 0x201C
#define F_EOI_EXIT_LAST 0x2022
#define F_EPTP_LIST 0x2024
#define F_VMREAD_BITMAP 0x2026
#define F_VMWRITE_BITMAP 0x2028
#define F_VE_INFORMATION 0x202A
#define F_XSS_EXIT_BITMAP 0x202C
#define F_TSC_MULTIPLIER 0x2032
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
#define F_PLE_GAP 0x4020
#define F_PLE_WINDOW 0x4022
#define F_CR0_MASK 0x6000
#define F_CR4_MASK 0x6002
#define F_CR0_SHADOW 0x6004
#define F_CR4_SHADOW 0x6006
#define F_CR3_TARGET 0x6008
#define F_CR3_TARGET_LAST 0x600E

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
#define F_IO_RCX 0x6402
#define F_IO_RIP 0x6408
#define F_GUEST_LINEAR 0x640A

/* The guest */
#define F_GUEST_ES_SELECTOR 0x0800
#define F_GUEST_LDTR_SELECTOR 0x080C
#define F_GUEST_TR_SELECTOR 0x080E
#define F_GUEST_INTERRUPT_STATUS 0x0810
#define F_GUEST_PML_INDEX 0x0812
#define F_VMCS_LINK 0x2800
#define F_GUEST_DEBUGCTL 0x2802
#define F_GUEST_PAT 0x2804
#define F_GUEST_EFER 0x2806
#define F_GUEST_PDPTE 0x280A
#define F_GUEST_PDPTE_LAST 0x2810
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
#define F_GUEST_SMBASE 0x4828
#define F_GUEST_SYSENTER_CS 0x482A
#define F_PREEMPTION_TIMER 0x482E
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
#define PROC2_PAUSE_LOOP (1U << 10)
#define PROC2_RDRAND (1U << 11)
#define PROC2_INVPCID (1U << 12)
#define PROC2_VM_FUNCTIONS (1U << 13)
#define PROC2_SHADOW_VMCS (1U << 14)
#define PROC2_RDSEED (1U << 16)
#define PROC2_PML (1U << 17)
#define PROC2_EPT_VE (1U << 18)
#define PROC2_XSAVES (1U << 20)
#define PROC2_MODE_EXECUTE (1U << 22)
#define PROC2_TSC_SCALING (1U << 25)
#define PROC2_ALLOWED                                                          \
    (PROC2_EPT | PROC2_DESCRIPTOR_TABLES | PROC2_RDTSCP | PROC2_VPID |          \
     PROC2_WBINVD | PROC2_VM_FUNCTIONS | PROC2_SHADOW_VMCS | PROC2_X2APIC |     \
     PROC2_PML | PROC2_TSC_SCALING)
/* What needs the machine's own paging under the guest, and what is for a
   machine with an interrupt controller: an embedder that runs the processor
   without paging is that controller itself, and hands in no interrupts. It
   delivers the exceptions of the guest as well, and counts none of its
   instructions, by which the processor tells a loop of PAUSE. */
#define PROC2_PAGED                                                            \
    (PROC2_APIC_ACCESSES | PROC2_UNRESTRICTED | PROC2_PAUSE_LOOP |              \
     PROC2_EPT_VE | PROC2_MODE_EXECUTE)
#define PROC2_INTERRUPTS (PROC2_APIC_REGISTERS | PROC2_VIRTUAL_INTERRUPTS)

/* The one function a guest can be given: another root of its extended page
   tables, out of a list of 512. */
#define FUNCTION_EPTP_SWITCHING 1ULL
#define EPTP_LIST_ENTRIES 512U

/* The pointer to the extended page tables asks for their accessed and dirty
   flags in bit 6; the flags are bits 8 and 9 of an entry. */
#define EPTP_FLAGS (1ULL << 6)
#define EPTP_RESERVED 0xF80ULL

/* An entry of the extended page tables. The right to execute is one for code
   at supervisor-mode addresses alone where the host has execute rights by the
   guest's mode, and then another bit is the one for user-mode addresses. */
#define EPT_READ (1ULL << 0)
#define EPT_WRITE (1ULL << 1)
#define EPT_EXECUTE (1ULL << 2)
#define EPT_RIGHTS (EPT_READ | EPT_WRITE | EPT_EXECUTE)
#define EPT_MEMORY_TYPE(entry) (((entry) >> 3) & 7)
#define EPT_PAGE (1ULL << 7)
#define EPT_ACCESSED (1ULL << 8)
#define EPT_DIRTY (1ULL << 9)
#define EPT_USER_EXECUTE (1ULL << 10)
#define EPT_SUPPRESS_VE (1ULL << 63)
#define EPT_LEVELS 4

/* The qualification of an EPT violation (table 27-7). Bits 9 to 11 are those
   of a processor with advanced information for them. */
#define VIOLATION_READ (1ULL << 0)
#define VIOLATION_WRITE (1ULL << 1)
#define VIOLATION_FETCH (1ULL << 2)
#define VIOLATION_RIGHTS_SHIFT 3
#define VIOLATION_USER_EXECUTE (1ULL << 6)
#define VIOLATION_LINEAR_VALID (1ULL << 7)
#define VIOLATION_OF_TRANSLATION (1ULL << 8)
#define VIOLATION_LINEAR_SHIFT 9
#define NMI_UNBLOCKED_BY_IRET (1U << 12)

/* The log of modified pages has 512 entries, filled from the last one down. */
#define PML_ENTRIES 512U

/* The information a virtualization exception leaves in its page: the word at
   offset 4 is set with it, and holds the next one back until it is cleared
   (25.5.6.2). */
#define VE_REASON 0
#define VE_BUSY 4
#define VE_QUALIFICATION 8
#define VE_LINEAR 16
#define VE_PHYSICAL 24
#define VE_EPTP_INDEX 32

/* The VMX-preemption timer counts down once for every 32 the time stamp
   counter counts (bits 4:0 of IA32_VMX_MISC). */
#define PREEMPTION_TIMER_RATE 5

/* Bit 31 of a structure's revision says that it is a shadow. */
#define VMCS_SHADOW 0x80000000U

/* What holds events back from the guest (its interruptibility state) */
#define BLOCKING_BY_STI (1U << 0)
#define BLOCKING_BY_MOV_SS (1U << 1)
#define BLOCKING_BY_SMI (1U << 2)
#define BLOCKING_BY_NMI (1U << 3)

/* What a guest that runs no instructions waits for (its activity state). */
#define ACTIVITY_ACTIVE 0U
#define ACTIVITY_HLT 1U
#define ACTIVITY_SHUTDOWN 2U
#define ACTIVITY_WAIT_FOR_SIPI 3U

/* Debug exceptions that wait for their delivery, in the bits of DR6 but for
   the one that says that one of them was enabled. */
#define PENDING_BREAKPOINTS 0xFU
#define PENDING_ENABLED (1U << 12)
#define PENDING_SINGLE_STEP (1U << 14)
#define PENDING_POSSIBLE (PENDING_BREAKPOINTS | PENDING_ENABLED | PENDING_SINGLE_STEP)
#define PENDING_VALID (PENDING_ENABLED | PENDING_SINGLE_STEP)

/* The information on an event: the vector, its kind, whether it has an error
   code, and whether there is an event. */
#define EVENT_VALID 0x80000000U
#define EVENT_ERROR_CODE 0x800U
#define EVENT_KIND(information) (((information) >> 8) & 7)
#define EVENT_RESERVED 0x7FFFF000U
#define KIND_INTERRUPT 0U
#define KIND_NMI 2U
#define KIND_EXCEPTION 3U
#define KIND_SOFTWARE_INTERRUPT 4U
#define KIND_PRIVILEGED_SOFTWARE_EXCEPTION 5U
#define KIND_SOFTWARE_EXCEPTION 6U
#define KIND_OTHER 7U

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
/* The debug controls are saved and loaded whatever the bit for them says by a
   processor of the first generation; the "true" registers let it be clear. */
#define EXIT_FIXED 0x00036DFFU
#define EXIT_TRUE_FIXED (EXIT_FIXED & ~EXIT_SAVE_DEBUG)
#define EXIT_ALLOWED                                                           \
    (EXIT_FIXED | EXIT_HOST_LONG_MODE | EXIT_ACKNOWLEDGE | EXIT_SAVE_PAT |      \
     EXIT_LOAD_PAT | EXIT_SAVE_EFER | EXIT_LOAD_EFER |                          \
     EXIT_SAVE_PREEMPTION_TIMER)

/* VM-entry controls */
#define ENTRY_LOAD_DEBUG (1U << 2)
#define ENTRY_GUEST_LONG_MODE (1U << 9)
#define ENTRY_LOAD_PAT (1U << 14)
#define ENTRY_LOAD_EFER (1U << 15)
#define ENTRY_LOAD_BNDCFGS (1U << 16)
#define ENTRY_FIXED 0x000011FFU
#define ENTRY_TRUE_FIXED (ENTRY_FIXED & ~ENTRY_LOAD_DEBUG)
#define ENTRY_ALLOWED                                                          \
    (ENTRY_FIXED | ENTRY_GUEST_LONG_MODE | ENTRY_LOAD_PAT | ENTRY_LOAD_EFER)

/* Basic exit reasons */
#define REASON_EXCEPTION 0
#define REASON_EXTERNAL_INTERRUPT 1
#define REASON_TRIPLE_FAULT VMX_EXIT_TRIPLE_FAULT
#define REASON_INIT 3
#define REASON_INTERRUPT_WINDOW 7
#define REASON_NMI_WINDOW 8
#define REASON_TASK_SWITCH 9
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
#define REASON_INVPCID 58
#define REASON_VMFUNC 59
#define REASON_RDSEED 61
#define REASON_PML_FULL 62
#define REASON_XSAVES 63
#define REASON_XRSTORS 64
#define REASON_ENTRY_FAILED 0x80000000U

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
#define ERROR_ENTRY_MOV_SS 26
#define ERROR_INVEPT_OPERAND 28

/* What an entry that fails for the guest's state says of it (26.7). */
#define FAILURE_PDPTE 2
#define FAILURE_LINK_POINTER 4

/* What ends in a VMX abort (27.7). */
#define ABORT_SAVING_MSRS 1
#define ABORT_HOST_PDPTES 2
#define ABORT_LOADING_MSRS 4
#define ABORT_HOST_ADDRESS_SPACE 6

#define CR0_REQUIRED 0x80000021ULL
#define CR4_REQUIRED 0x2000ULL

/* What an entry and an exit leave as it is of CR0: ET, NW and CD, and the bits
   that are reserved. */
#define CR0_KEPT 0x7FFAFFD0ULL

#define PHYSICAL_BITS 40
#define PHYSICAL_RESERVED(address) ((address) >> PHYSICAL_BITS)

#define MSR_AREA_ENTRIES 512U

/* vmx_checks.c: what the processor has of VMX, and what a control structure
   has to be like for a guest to be entered. */
typedef struct VMXControls {
    uint32_t pin;
    uint32_t proc;
    uint32_t proc2;
    uint32_t exit;
    uint32_t entry;
} VMXControls;

bool vmcs_has_field(CPUX86State *env, uint32_t field);
bool vmx_controls_fit(CPUX86State *env, const VMXControls *controls);
bool vmx_host_state_fits(CPUX86State *env, const VMXControls *controls);
bool vmx_guest_state_fits(CPUX86State *env, const VMXControls *controls, uint64_t *qualification);
bool vmx_ept_pointer_fits(uint64_t pointer);
bool vmx_pdpte_fits(uint64_t entry);
bool vmx_uses_pae(uint64_t cr0, uint64_t cr4, bool long_mode);
uint64_t vmx_possible_cr4(CPUX86State *env);

static inline bool vmx_page_address(uint64_t address)
{
    return !(address & 0xFFF) && !PHYSICAL_RESERVED(address);
}

static inline bool vmx_canonical(uint64_t address)
{
    return ((int64_t)address >> 47) == 0 || ((int64_t)address >> 47) == -1;
}

/* vmx_helper.c */
bool vmx_flat(CPUX86State *env);
bool vmx_has_mpx(CPUX86State *env);
uint64_t vmcs_get(CPUX86State *env, uint32_t field);

#endif
