#pragma once

#include "efi_checks.h"

#include <intrin.h>

// A small hypervisor for the programs that hold the processor's VMX to the Intel 64 and IA-32 Architectures Software
// Developer's Manual, volume 3: the control structure's fields and controls, the way into a guest and back, and a guest
// that is this program's own world at another place.

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT64 Base;
} DESCRIPTOR_TABLE;

#pragma pack(pop)

// The fields of the virtual machine control structure, by their encodings.
enum
{
    VMCS_VPID = 0x0000,
    VMCS_POSTED_VECTOR = 0x0002,
    VMCS_EPTP_INDEX = 0x0004,
    VMCS_GUEST_SELECTOR = 0x0800,
    VMCS_GUEST_INTERRUPT_STATUS = 0x0810,
    VMCS_PML_INDEX = 0x0812,
    VMCS_HOST_SELECTOR = 0x0C00,
    VMCS_IO_BITMAP_A = 0x2000,
    VMCS_IO_BITMAP_B = 0x2002,
    VMCS_MSR_BITMAP = 0x2004,
    VMCS_EXIT_MSR_STORE = 0x2006,
    VMCS_EXIT_MSR_LOAD = 0x2008,
    VMCS_ENTRY_MSR_LOAD = 0x200A,
    VMCS_PML_ADDRESS = 0x200E,
    VMCS_TSC_OFFSET = 0x2010,
    VMCS_VIRTUAL_APIC = 0x2012,
    VMCS_APIC_ACCESS = 0x2014,
    VMCS_POSTED_DESCRIPTOR = 0x2016,
    VMCS_VM_FUNCTIONS = 0x2018,
    VMCS_EPT_POINTER = 0x201A,
    VMCS_EOI_EXIT = 0x201C,
    VMCS_EPTP_LIST = 0x2024,
    VMCS_VMREAD_BITMAP = 0x2026,
    VMCS_VMWRITE_BITMAP = 0x2028,
    VMCS_VE_INFORMATION = 0x202A,
    VMCS_XSS_EXIT_BITMAP = 0x202C,
    VMCS_TSC_MULTIPLIER = 0x2032,
    VMCS_GUEST_PHYSICAL = 0x2400,
    VMCS_LINK = 0x2800,
    VMCS_GUEST_DEBUG_CONTROL = 0x2802,
    VMCS_GUEST_PAT = 0x2804,
    VMCS_GUEST_EFER = 0x2806,
    VMCS_GUEST_PDPTE = 0x280A,
    VMCS_GUEST_BOUNDS = 0x2812,
    VMCS_HOST_PAT = 0x2C00,
    VMCS_HOST_EFER = 0x2C02,
    VMCS_PIN = 0x4000,
    VMCS_PROCESSOR = 0x4002,
    VMCS_EXCEPTIONS = 0x4004,
    VMCS_PAGE_FAULT_MASK = 0x4006,
    VMCS_PAGE_FAULT_MATCH = 0x4008,
    VMCS_CR3_TARGET_COUNT = 0x400A,
    VMCS_EXIT_CONTROLS = 0x400C,
    VMCS_EXIT_MSR_STORE_COUNT = 0x400E,
    VMCS_EXIT_MSR_LOAD_COUNT = 0x4010,
    VMCS_ENTRY_CONTROLS = 0x4012,
    VMCS_ENTRY_MSR_LOAD_COUNT = 0x4014,
    VMCS_ENTRY_INTERRUPTION = 0x4016,
    VMCS_ENTRY_ERROR_CODE = 0x4018,
    VMCS_ENTRY_INSTRUCTION_LENGTH = 0x401A,
    VMCS_TPR_THRESHOLD = 0x401C,
    VMCS_PROCESSOR_2 = 0x401E,
    VMCS_PAUSE_GAP = 0x4020,
    VMCS_PAUSE_WINDOW = 0x4022,
    VMCS_INSTRUCTION_ERROR = 0x4400,
    VMCS_EXIT_REASON = 0x4402,
    VMCS_EXIT_INTERRUPTION = 0x4404,
    VMCS_EXIT_INTERRUPTION_ERROR = 0x4406,
    VMCS_VECTORING = 0x4408,
    VMCS_VECTORING_ERROR = 0x440A,
    VMCS_EXIT_INSTRUCTION_LENGTH = 0x440C,
    VMCS_EXIT_INSTRUCTION_INFORMATION = 0x440E,
    VMCS_GUEST_LIMIT = 0x4800,
    VMCS_GUEST_GDTR_LIMIT = 0x4810,
    VMCS_GUEST_IDTR_LIMIT = 0x4812,
    VMCS_GUEST_ACCESS = 0x4814,
    VMCS_GUEST_INTERRUPTIBILITY = 0x4824,
    VMCS_GUEST_ACTIVITY = 0x4826,
    VMCS_PREEMPTION_TIMER = 0x482E,
    VMCS_CR0_MASK = 0x6000,
    VMCS_CR4_MASK = 0x6002,
    VMCS_CR0_SHADOW = 0x6004,
    VMCS_CR4_SHADOW = 0x6006,
    VMCS_CR3_TARGET = 0x6008,
    VMCS_EXIT_QUALIFICATION = 0x6400,
    VMCS_GUEST_LINEAR = 0x640A,
    VMCS_GUEST_CR0 = 0x6800,
    VMCS_GUEST_CR3 = 0x6802,
    VMCS_GUEST_CR4 = 0x6804,
    VMCS_GUEST_BASE = 0x6806,
    VMCS_GUEST_GDTR_BASE = 0x6816,
    VMCS_GUEST_IDTR_BASE = 0x6818,
    VMCS_GUEST_DR7 = 0x681A,
    VMCS_GUEST_RSP = 0x681C,
    VMCS_GUEST_RIP = 0x681E,
    VMCS_GUEST_RFLAGS = 0x6820,
    VMCS_GUEST_PENDING_DEBUG = 0x6822,
    VMCS_GUEST_SYSENTER_ESP = 0x6824,
    VMCS_GUEST_SYSENTER_EIP = 0x6826,
    VMCS_HOST_CR0 = 0x6C00,
    VMCS_HOST_CR3 = 0x6C02,
    VMCS_HOST_CR4 = 0x6C04,
    VMCS_HOST_FS_BASE = 0x6C06,
    VMCS_HOST_GS_BASE = 0x6C08,
    VMCS_HOST_TR_BASE = 0x6C0A,
    VMCS_HOST_GDTR_BASE = 0x6C0C,
    VMCS_HOST_IDTR_BASE = 0x6C0E,
    VMCS_HOST_SYSENTER_ESP = 0x6C10,
    VMCS_HOST_SYSENTER_EIP = 0x6C12,
    VMCS_HOST_RSP = 0x6C14,
    VMCS_HOST_RIP = 0x6C16,
    VMCS_NO_SUCH_FIELD = 0x6C7E,
};

enum
{
    REASON_EXCEPTION = 0,
    REASON_INTERRUPT = 1,
    REASON_TRIPLE_FAULT = 2,
    REASON_INIT = 3,
    REASON_INTERRUPT_WINDOW = 7,
    REASON_NMI_WINDOW = 8,
    REASON_TASK_SWITCH = 9,
    REASON_CPUID = 10,
    REASON_HLT = 12,
    REASON_INVD = 13,
    REASON_INVLPG = 14,
    REASON_RDPMC = 15,
    REASON_RDTSC = 16,
    REASON_VMCALL = 18,
    REASON_VMCLEAR = 19,
    REASON_VMLAUNCH = 20,
    REASON_VMPTRLD = 21,
    REASON_VMPTRST = 22,
    REASON_VMREAD = 23,
    REASON_VMRESUME = 24,
    REASON_VMWRITE = 25,
    REASON_VMXOFF = 26,
    REASON_VMXON = 27,
    REASON_CONTROL_REGISTER = 28,
    REASON_DEBUG_REGISTER = 29,
    REASON_IO = 30,
    REASON_RDMSR = 31,
    REASON_WRMSR = 32,
    REASON_GUEST_STATE = 33,
    REASON_MSR_LOADING = 34,
    REASON_MWAIT = 36,
    REASON_MONITOR_TRAP = 37,
    REASON_MONITOR = 39,
    REASON_PAUSE = 40,
    REASON_TPR_BELOW_THRESHOLD = 43,
    REASON_APIC_ACCESS = 44,
    REASON_VIRTUALIZED_EOI = 45,
    REASON_DESCRIPTOR_TABLE = 46,
    REASON_TASK_REGISTER = 47,
    REASON_EPT_VIOLATION = 48,
    REASON_EPT_MISCONFIGURATION = 49,
    REASON_INVEPT = 50,
    REASON_RDTSCP = 51,
    REASON_PREEMPTION_TIMER = 52,
    REASON_INVVPID = 53,
    REASON_WBINVD = 54,
    REASON_XSETBV = 55,
    REASON_APIC_WRITE = 56,
    REASON_RDRAND = 57,
    REASON_INVPCID = 58,
    REASON_VM_FUNCTION = 59,
    REASON_RDSEED = 61,
    REASON_LOG_FULL = 62,
    // Bit 31 of the reason: the guest was not entered.
    ENTRY_FAILED = 0x80000000,
};

// The controls, by their bits.
enum
{
    PIN_INTERRUPTS = 1U << 0,
    PIN_NMIS = 1U << 3,
    PIN_VIRTUAL_NMIS = 1U << 5,
    PIN_TIMER = 1U << 6,

    PROCESSOR_INTERRUPT_WINDOW = 1U << 2,
    PROCESSOR_TSC_OFFSET = 1U << 3,
    PROCESSOR_HLT = 1U << 7,
    PROCESSOR_INVLPG = 1U << 9,
    PROCESSOR_MWAIT = 1U << 10,
    PROCESSOR_RDPMC = 1U << 11,
    PROCESSOR_RDTSC = 1U << 12,
    PROCESSOR_CR3_LOAD = 1U << 15,
    PROCESSOR_CR3_STORE = 1U << 16,
    PROCESSOR_CR8_LOAD = 1U << 19,
    PROCESSOR_CR8_STORE = 1U << 20,
    PROCESSOR_TPR_SHADOW = 1U << 21,
    PROCESSOR_NMI_WINDOW = 1U << 22,
    PROCESSOR_MOV_DR = 1U << 23,
    PROCESSOR_IO = 1U << 24,
    PROCESSOR_IO_BITMAPS = 1U << 25,
    PROCESSOR_MONITOR_TRAP = 1U << 27,
    PROCESSOR_MSR_BITMAPS = 1U << 28,
    PROCESSOR_MONITOR = 1U << 29,
    PROCESSOR_PAUSE = 1U << 30,

    SECONDARY_APIC_ACCESSES = 1U << 0,
    SECONDARY_EPT = 1U << 1,
    SECONDARY_DESCRIPTOR_TABLES = 1U << 2,
    SECONDARY_RDTSCP = 1U << 3,
    SECONDARY_X2APIC = 1U << 4,
    SECONDARY_VPID = 1U << 5,
    SECONDARY_WBINVD = 1U << 6,
    SECONDARY_UNRESTRICTED = 1U << 7,
    SECONDARY_APIC_REGISTERS = 1U << 8,
    SECONDARY_VIRTUAL_INTERRUPTS = 1U << 9,
    SECONDARY_PAUSE_LOOP = 1U << 10,
    SECONDARY_RDRAND = 1U << 11,
    SECONDARY_INVPCID = 1U << 12,
    SECONDARY_VM_FUNCTIONS = 1U << 13,
    SECONDARY_SHADOW = 1U << 14,
    SECONDARY_RDSEED = 1U << 16,
    SECONDARY_LOG = 1U << 17,
    SECONDARY_EPT_EXCEPTION = 1U << 18,
    SECONDARY_XSAVES = 1U << 20,
    SECONDARY_MODE_EXECUTE = 1U << 22,
    SECONDARY_TSC_SCALING = 1U << 25,

    EXIT_SAVE_DEBUG = 1U << 2,
    EXIT_LONG_MODE = 1U << 9,
    EXIT_ACKNOWLEDGE = 1U << 15,
    EXIT_SAVE_PAT = 1U << 18,
    EXIT_LOAD_PAT = 1U << 19,
    EXIT_SAVE_EFER = 1U << 20,
    EXIT_LOAD_EFER = 1U << 21,
    EXIT_SAVE_TIMER = 1U << 22,
    EXIT_CLEAR_BOUNDS = 1U << 23,

    ENTRY_LOAD_DEBUG = 1U << 2,
    ENTRY_LONG_MODE = 1U << 9,
    ENTRY_LOAD_PAT = 1U << 14,
    ENTRY_LOAD_EFER = 1U << 15,
    ENTRY_LOAD_BOUNDS = 1U << 16,
};

// The registers with what the processor has of VMX.
enum
{
    CAPABILITY_BASIC = 0x480,
    CAPABILITY_MISCELLANEOUS = 0x485,
    CAPABILITY_SECONDARY = 0x48B,
    CAPABILITY_EPT = 0x48C,
};

// What the state of the guest the processor does not keep is made of. RESUMED says whether the guest was entered
// before.
enum
{
    STATE_RAX = 0,
    STATE_RESUMED = 1,
    STATE_RCX = 2,
    STATE_RDX = 3,
    STATE_RBX = 4,
    STATE_RBP = 5,
    STATE_RSI = 6,
    STATE_RDI = 7,
    STATE_R8 = 8,
    STATE_WORDS = 16,
};

// This program as a hypervisor. It has a stack for its guest, a page for the guest's code and the guest's registers.
typedef struct
{
    UINT64* structure;
    UINT32 revision;
    BOOLEAN true_controls;
    UINT16 code_segment;
    UINT16 data_segment;
    UINT16 task_segment;
    UINT64 task_base;
    UINT8* stack;
    UINT8* guest;
    UINT64 state[STATE_WORDS];

    EFI_PHYSICAL_ADDRESS pages;

    UINT64(EFIAPI* run)(UINT64*);

    DESCRIPTOR_TABLE firmware_descriptors;
    DESCRIPTOR_TABLE firmware_interrupts;
} VMX_HOST;

#define VMX_HOST_PAGES 8

static inline UINT64 field(UINT64 encoding)
{
    UINT64 value = 0;
    __vmx_vmread(encoding, &value);

    return value;
}

// What the processor makes of the controls a hypervisor wants: the capability register has the bits that must be
// set in its low half and the bits that may be set in its high half.
static inline UINT32 controls(UINT32 wanted, UINT32 capability)
{
    const UINT64 allowed = __readmsr(capability);
    return (wanted | (UINT32)allowed) & (UINT32)(allowed >> 32);
}

// A guest that is the hypervisor's own world again, as the one for SVM is, in a control structure made new: the
// structure is cleared, so the guest is entered with VMLAUNCH. The host the processor comes back to is this
// program; where exactly, and on which stack, the entry says when it is made.
static inline BOOLEAN prepare_vmx_guest(
    const VMX_HOST* host,
    const UINT8* code,
    UINT32 pin,
    UINT32 processor,
    UINT32 processor_2,
    UINT32 exit_controls
)
{
    DESCRIPTOR_TABLE table;
    UINT64 address = (UINT64)host->structure;

    __vmx_vmclear(&address);
    g_system->BootServices->SetMem(host->structure, 0x1000, 0);
    *(UINT32*)host->structure = host->revision;

    if (__vmx_vmclear(&address) != 0 || __vmx_vmptrld(&address) != 0)
    {
        return FALSE;
    }

    const BOOLEAN real = host->true_controls;
    __vmx_vmwrite(VMCS_PIN, controls(pin, real ? 0x48D : 0x481));
    __vmx_vmwrite(VMCS_PROCESSOR, controls(processor | (processor_2 != 0 ? 1U << 31 : 0), real ? 0x48E : 0x482));

    if (processor_2 != 0)
    {
        __vmx_vmwrite(VMCS_PROCESSOR_2, controls(processor_2, 0x48B));
    }

    __vmx_vmwrite(VMCS_EXIT_CONTROLS, controls(exit_controls | (1U << 9), real ? 0x48F : 0x483));
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, controls(1U << 9, real ? 0x490 : 0x484));
    __vmx_vmwrite(VMCS_LINK, ~0ULL);

    // ES, CS, SS, DS, FS, GS, then the local descriptor table, which the guest has none of, and the task.
    for (UINT64 i = 0; i < 8; ++i)
    {
        const BOOLEAN is_code = i == 1;
        const BOOLEAN is_table = i == 6;
        const BOOLEAN is_task = i == 7;

        const UINT16 selector = is_code ? host->code_segment
            : is_task                   ? host->task_segment
            : is_table                  ? 0
                                        : host->data_segment;

        const UINT32 access = is_code ? 0xA09B : is_task ? 0x8B : is_table ? 0x10000 : 0xC093;

        __vmx_vmwrite(VMCS_GUEST_SELECTOR + i * 2, selector);
        __vmx_vmwrite(VMCS_GUEST_BASE + i * 2, is_task ? host->task_base : 0);
        __vmx_vmwrite(VMCS_GUEST_LIMIT + i * 2, is_task ? 0x67 : is_table ? 0 : 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + i * 2, access);

        if (i < 6)
        {
            __vmx_vmwrite(VMCS_HOST_SELECTOR + i * 2, is_code ? host->code_segment : host->data_segment);
        }
    }

    __vmx_vmwrite(VMCS_HOST_SELECTOR + 12, host->task_segment);
    __vmx_vmwrite(VMCS_HOST_TR_BASE, host->task_base);
    __vmx_vmwrite(VMCS_HOST_FS_BASE, __readmsr(0xC0000100));
    __vmx_vmwrite(VMCS_HOST_GS_BASE, __readmsr(0xC0000101));

    _sgdt(&table);

    __vmx_vmwrite(VMCS_GUEST_GDTR_BASE, table.Base);
    __vmx_vmwrite(VMCS_GUEST_GDTR_LIMIT, table.Limit);
    __vmx_vmwrite(VMCS_HOST_GDTR_BASE, table.Base);

    __sidt(&table);

    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, table.Base);
    __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, table.Limit);
    __vmx_vmwrite(VMCS_HOST_IDTR_BASE, table.Base);

    __vmx_vmwrite(VMCS_GUEST_CR0, __readcr0());
    __vmx_vmwrite(VMCS_GUEST_CR3, __readcr3());
    __vmx_vmwrite(VMCS_GUEST_CR4, __readcr4());
    __vmx_vmwrite(VMCS_HOST_CR0, __readcr0());
    __vmx_vmwrite(VMCS_HOST_CR3, __readcr3());
    __vmx_vmwrite(VMCS_HOST_CR4, __readcr4());
    __vmx_vmwrite(VMCS_GUEST_DR7, 0x400);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2);
    __vmx_vmwrite(VMCS_GUEST_RIP, (UINT64)code);
    __vmx_vmwrite(VMCS_GUEST_RSP, (UINT64)host->stack);

    return TRUE;
}

// Whether this processor is one of Intel's with VMX that its firmware has allowed. The firmware of a machine allows it
// and locks that; where it has left the register open, the hypervisor does.
static inline BOOLEAN vmx_is_there(VOID)
{
    int vendor[4] = {0, 0, 0, 0};
    int features[4] = {0, 0, 0, 0};

    __cpuid(vendor, 0);
    __cpuid(features, 1);

    // "GenuineIntel"
    if (vendor[1] != 0x756E6547 || vendor[3] != 0x49656E69 || vendor[2] != 0x6C65746E || (features[2] & 0x20) == 0)
    {
        return FALSE;
    }

    if ((__readmsr(0x3A) & 1) == 0)
    {
        __writemsr(0x3A, __readmsr(0x3A) | 5);
    }

    return (__readmsr(0x3A) & 5) == 5;
}

// The processor goes into VMX operation, with what a host needs for that: a region, a control structure, the code that
// enters a guest, and a task register, which the firmware has none of: the descriptor table gets a task state segment
// behind what it has.
static inline BOOLEAN start_vmx(VMX_HOST* host)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    // mov ax, cs; ret - mov ax, ss; ret - ltr cx; ret
    static const UINT8 segments[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3, 0x0F, 0x00, 0xD9, 0xC3};

    // The entry into the guest. The processor comes back at "back" on the stack it is entered from, and that the entry
    // tells the control structure; where the entry is refused, the next instruction runs.
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15, rcx; mov eax, 0x6C14; vmwrite rax, rsp; lea rdx, [back];
    // mov eax, 0x6C16; vmwrite rax, rdx; mov rax, [rcx + 8]; test rax, rax; the guest's registers from the state;
    // jnz resume; vmlaunch; jmp refused; resume: vmresume; refused: pop rcx; mov eax, 1; jmp out; back: the guest's
    // registers into the state; xor eax, eax; out: pop ...; ret
    static const UINT8 enter[] = {
        0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x51, 0xB8, 0x14, 0x6C, 0x00,
        0x00, 0x0F, 0x79, 0xC4, 0x48, 0x8D, 0x15, 0x5C, 0x00, 0x00, 0x00, 0xB8, 0x16, 0x6C, 0x00, 0x00, 0x0F,
        0x79, 0xC2, 0x48, 0x8B, 0x41, 0x08, 0x48, 0x85, 0xC0, 0x48, 0x8B, 0x01, 0x48, 0x8B, 0x51, 0x18, 0x48,
        0x8B, 0x59, 0x20, 0x48, 0x8B, 0x69, 0x28, 0x48, 0x8B, 0x71, 0x30, 0x48, 0x8B, 0x79, 0x38, 0x4C, 0x8B,
        0x41, 0x40, 0x4C, 0x8B, 0x49, 0x48, 0x4C, 0x8B, 0x51, 0x50, 0x4C, 0x8B, 0x59, 0x58, 0x4C, 0x8B, 0x61,
        0x60, 0x4C, 0x8B, 0x69, 0x68, 0x4C, 0x8B, 0x71, 0x70, 0x4C, 0x8B, 0x79, 0x78, 0x48, 0x8B, 0x49, 0x10,
        0x75, 0x05, 0x0F, 0x01, 0xC2, 0xEB, 0x03, 0x0F, 0x01, 0xC3, 0x59, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB,
        0x45, 0x51, 0x48, 0x8B, 0x4C, 0x24, 0x08, 0x48, 0x89, 0x01, 0x48, 0x89, 0x51, 0x18, 0x48, 0x89, 0x59,
        0x20, 0x48, 0x89, 0x69, 0x28, 0x48, 0x89, 0x71, 0x30, 0x48, 0x89, 0x79, 0x38, 0x4C, 0x89, 0x41, 0x40,
        0x4C, 0x89, 0x49, 0x48, 0x4C, 0x89, 0x51, 0x50, 0x4C, 0x89, 0x59, 0x58, 0x4C, 0x89, 0x61, 0x60, 0x4C,
        0x89, 0x69, 0x68, 0x4C, 0x89, 0x71, 0x70, 0x4C, 0x89, 0x79, 0x78, 0x5A, 0x48, 0x89, 0x51, 0x10, 0x59,
        0x33, 0xC0, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3
    };

    if (!vmx_is_there()
        || boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, VMX_HOST_PAGES, &host->pages) != EFI_SUCCESS)
    {
        return FALSE;
    }

    UINT8* block = (UINT8*)host->pages;
    UINT8* code = block + 0x2000;
    UINT8* descriptors = block + 0x3000;
    UINT8* task = block + 0x4000;

    boot->SetMem(block, VMX_HOST_PAGES * 0x1000, 0);
    boot->CopyMem(code, (VOID*)segments, sizeof(segments));
    boot->CopyMem(code + 0x10, (VOID*)enter, sizeof(enter));

    host->run = (UINT64(EFIAPI*)(UINT64*))(code + 0x10);
    host->structure = (UINT64*)(block + 0x1000);
    host->guest = block + 0x7000;
    host->stack = block + 0x7000;

    DESCRIPTOR_TABLE table;

    _sgdt(&host->firmware_descriptors);
    __sidt(&host->firmware_interrupts);

    const UINT16 used = (UINT16)(host->firmware_descriptors.Limit + 1);
    boot->CopyMem(descriptors, (VOID*)host->firmware_descriptors.Base, used);

    const UINT64 task_base = (UINT64)task;

    descriptors[used] = 0x67;
    descriptors[used + 2] = (UINT8)task_base;
    descriptors[used + 3] = (UINT8)(task_base >> 8);
    descriptors[used + 4] = (UINT8)(task_base >> 16);
    descriptors[used + 5] = 0x89;
    descriptors[used + 7] = (UINT8)(task_base >> 24);

    *(UINT32*)(descriptors + used + 8) = (UINT32)(task_base >> 32);
    table.Limit = (UINT16)(used + 15);
    table.Base = (UINT64)descriptors;
    _lgdt(&table);
    ((VOID(EFIAPI*)(UINT16))(code + 8))(used);

    host->revision = (UINT32)__readmsr(CAPABILITY_BASIC) & 0x7FFFFFFF;
    host->true_controls = (BOOLEAN)((__readmsr(CAPABILITY_BASIC) >> 55) & 1);
    host->code_segment = ((UINT16(EFIAPI*)(void))code)();
    host->data_segment = ((UINT16(EFIAPI*)(void))(code + 4))();
    host->task_segment = used;
    host->task_base = task_base;

    boot->SetMem(host->state, sizeof(host->state), 0);

    __writecr0(__readcr0() | 0x20);
    __writecr4(__readcr4() | 0x2000);
    *(UINT32*)block = host->revision;

    UINT64 region = (UINT64)block;

    if (__vmx_on(&region) != 0)
    {
        _lgdt(&host->firmware_descriptors);
        boot->FreePages(host->pages, VMX_HOST_PAGES);

        return FALSE;
    }

    return TRUE;
}

static inline VOID stop_vmx(VMX_HOST* host)
{
    __vmx_off();
    __writecr4(__readcr4() & ~0x2000ULL);
    _lgdt(&host->firmware_descriptors);
    __lidt(&host->firmware_interrupts);
    g_system->BootServices->FreePages(host->pages, VMX_HOST_PAGES);
}

// A control structure made new for a guest whose code this is.
static inline BOOLEAN new_guest(
    VMX_HOST* host,
    const UINT8* code,
    UINTN size,
    UINT32 pin,
    UINT32 processor,
    UINT32 processor_2,
    UINT32 exit_controls
)
{
    g_system->BootServices->CopyMem(host->guest, (VOID*)code, size);
    g_system->BootServices->SetMem(host->state, sizeof(host->state), 0);

    return prepare_vmx_guest(host, host->guest, pin, processor, processor_2, exit_controls);
}

// What comes of entering the guest: the reason of its exit, or REFUSED and the error in the control structure.
#define REFUSED 0xFFFFFFFFU

static inline UINT32 enter_guest(VMX_HOST* host)
{
    if (host->run(host->state) != 0)
    {
        return REFUSED;
    }

    host->state[STATE_RESUMED] = 1;

    return (UINT32)field(VMCS_EXIT_REASON);
}

static inline VOID skip_instruction(VOID)
{
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
}

// The guest goes on behind the instruction it was left at.
static inline UINT32 go_on(VMX_HOST* host)
{
    skip_instruction();
    return enter_guest(host);
}

// Where the guest's handlers are, behind its code, when handle_with_calls has given it any.
enum
{
    HANDLERS = 0x800,
    HANDLER_SIZE = 16,
    HANDLED_VECTORS = 0x60,
};

// Every exception and interrupt of the guest leads to a VMCALL of its own. The table is a page of the caller's.
static inline VOID handle_with_calls(VMX_HOST* host, UINT8* table)
{
    static const UINT8 calls[] = {0x0F, 0x01, 0xC1};

    for (UINTN i = 0; i < HANDLED_VECTORS; ++i)
    {
        UINT8* handler = host->guest + HANDLERS + i * HANDLER_SIZE;
        g_system->BootServices->CopyMem(handler, (VOID*)calls, sizeof(calls));
        set_gate(table, i, handler, host->code_segment);
    }

    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, (UINT64)table);
    __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, HANDLED_VECTORS * 16 - 1);
}

static inline BOOLEAN is_handling(const VMX_HOST* host, UINT32 reason, UINTN vector)
{
    return reason == REASON_VMCALL && field(VMCS_GUEST_RIP) == (UINT64)host->guest + HANDLERS + vector * HANDLER_SIZE;
}
