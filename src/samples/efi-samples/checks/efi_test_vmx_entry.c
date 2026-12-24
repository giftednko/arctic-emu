#include "efi_vmx.h"

// The way into a guest: which control structures the processor refuses, in what order and with what word of it (Intel
// 64 and IA-32 Architectures Software Developer's Manual, volume 3, chapter 26). Every case takes a guest that can be
// entered and changes one field, so that the one thing wrong is the thing asked about.

typedef struct
{
    UINT32 pin;
    UINT32 processor;
    UINT32 processor_2;
    UINT32 exit_controls;
    UINT32 entry_controls;
    UINT32 field;
    UINT64 clear;
    UINT64 set;
} CASE;

#define EVERY_BIT     0xFFFFFFFFFFFFFFFFULL
#define BEYOND_WIDTH  (1ULL << 51)
#define NOT_CANONICAL 0x0000900000000000ULL
#define VALID         0x80000000U

// vmcall
static const UINT8 g_calls[] = {0x0F, 0x01, 0xC1};

static UINT64 g_page;

// Controls that need an address or a value of their own get one the processor takes.
static VOID fill_what_controls_need(const CASE* one)
{
    __vmx_vmwrite(VMCS_IO_BITMAP_A, g_page);
    __vmx_vmwrite(VMCS_IO_BITMAP_B, g_page);
    __vmx_vmwrite(VMCS_MSR_BITMAP, g_page);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, g_page);
    __vmx_vmwrite(VMCS_APIC_ACCESS, g_page + 0x1000);
    __vmx_vmwrite(VMCS_VPID, 1);
    __vmx_vmwrite(VMCS_EPT_POINTER, g_page | (3 << 3) | 6);
    __vmx_vmwrite(VMCS_PML_ADDRESS, g_page);
    __vmx_vmwrite(VMCS_EPTP_LIST, g_page);
    __vmx_vmwrite(VMCS_VMREAD_BITMAP, g_page);
    __vmx_vmwrite(VMCS_VMWRITE_BITMAP, g_page);
    __vmx_vmwrite(VMCS_VE_INFORMATION, g_page);
    __vmx_vmwrite(VMCS_POSTED_DESCRIPTOR, g_page);
    __vmx_vmwrite(VMCS_POSTED_VECTOR, 0x40);
    __vmx_vmwrite(VMCS_GUEST_PAT, __readmsr(0x277));
    __vmx_vmwrite(VMCS_HOST_PAT, __readmsr(0x277));
    __vmx_vmwrite(VMCS_GUEST_EFER, __readmsr(0xC0000080));
    __vmx_vmwrite(VMCS_HOST_EFER, __readmsr(0xC0000080));
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | one->entry_controls);
}

static UINT32 try_case(VMX_HOST* host, const CASE* one)
{
    new_guest(host, g_calls, sizeof(g_calls), one->pin, one->processor, one->processor_2, one->exit_controls);
    fill_what_controls_need(one);

    if ((one->clear | one->set) != 0)
    {
        __vmx_vmwrite(one->field, (field(one->field) & ~one->clear) | one->set);
    }

    return enter_guest(host);
}

typedef enum
{
    REFUSED_FOR_CONTROLS = 7,
    REFUSED_FOR_HOST = 8,
    FAILS_FOR_GUEST,
    ENTERS,
} OUTCOME;

static BOOLEAN comes_to(VMX_HOST* host, const CASE* one, OUTCOME outcome)
{
    const UINT32 reason = try_case(host, one);

    switch (outcome)
    {
    case ENTERS:
        return reason == REASON_VMCALL;
    case FAILS_FOR_GUEST:
        return reason == (ENTRY_FAILED | REASON_GUEST_STATE) && field(VMCS_EXIT_QUALIFICATION) == 0;
    default:
        return reason == REFUSED && field(VMCS_INSTRUCTION_ERROR) == (UINT64)outcome;
    }
}

static BOOLEAN all_come_to(VMX_HOST* host, const CASE* cases, UINTN count, OUTCOME outcome)
{
    BOOLEAN all = TRUE;

    for (UINTN i = 0; i < count; ++i)
    {
        if (!comes_to(host, &cases[i], outcome))
        {
            print(L"  not so: case ");
            print_hex(i);
            print(L", the exit reason ");
            print_hex(field(VMCS_EXIT_REASON));
            print(L", the error ");
            print_hex(field(VMCS_INSTRUCTION_ERROR));
            print(L"\r\n");
            all = FALSE;
        }
    }

    return all;
}

#define COUNT(cases) (sizeof(cases) / sizeof((cases)[0]))

static VOID check_controls(VMX_HOST* host)
{
    static const CASE execution[] = {
        // Bits that have to be set or clear.
        {0, 0, 0, 0, 0, VMCS_PIN, 1U << 1, 0},
        {0, 0, 0, 0, 0, VMCS_PIN, 0, 1U << 8},
        {0, 0, 0, 0, 0, VMCS_PROCESSOR, 1U << 4, 0},
        {0, 0, 0, 0, 0, VMCS_PROCESSOR, 0, 1U << 0},
        {0, 0, SECONDARY_WBINVD, 0, 0, VMCS_PROCESSOR_2, 0, 1U << 29},
        // More CR3 targets than there are.
        {0, 0, 0, 0, 0, VMCS_CR3_TARGET_COUNT, 0, 5},
        // Bitmaps that are no page, or none of the machine's.
        {0, PROCESSOR_IO_BITMAPS, 0, 0, 0, VMCS_IO_BITMAP_A, 0, 1},
        {0, PROCESSOR_IO_BITMAPS, 0, 0, 0, VMCS_IO_BITMAP_B, 0, BEYOND_WIDTH},
        {0, PROCESSOR_MSR_BITMAPS, 0, 0, 0, VMCS_MSR_BITMAP, 0, 0x800},
        // The shadow of the task priority, and what needs it.
        {0, PROCESSOR_TPR_SHADOW, 0, 0, 0, VMCS_VIRTUAL_APIC, 0, 8},
        {0, PROCESSOR_TPR_SHADOW, 0, 0, 0, VMCS_TPR_THRESHOLD, 0, 0x10},
        {0, PROCESSOR_TPR_SHADOW, 0, 0, 0, VMCS_TPR_THRESHOLD, 0, 1},
        {0, 0, SECONDARY_X2APIC, 0, 0, 0, 0, 0},
        {0, 0, SECONDARY_APIC_REGISTERS, 0, 0, 0, 0, 0},
        {PIN_INTERRUPTS, 0, SECONDARY_VIRTUAL_INTERRUPTS, 0, 0, 0, 0, 0},
        {0, PROCESSOR_TPR_SHADOW, SECONDARY_X2APIC | SECONDARY_APIC_ACCESSES, 0, 0, 0, 0, 0},
        {0, PROCESSOR_TPR_SHADOW, SECONDARY_VIRTUAL_INTERRUPTS, 0, 0, 0, 0, 0},
        {0, 0, SECONDARY_APIC_ACCESSES, 0, 0, VMCS_APIC_ACCESS, 0, 4},
        // Posted interrupts without the acknowledge, with a vector of more than a byte, and at an odd place.
        {PIN_INTERRUPTS | (1U << 7), PROCESSOR_TPR_SHADOW, SECONDARY_VIRTUAL_INTERRUPTS, 0, 0, 0, 0, 0},
        {
            PIN_INTERRUPTS | (1U << 7),
            PROCESSOR_TPR_SHADOW,
            SECONDARY_VIRTUAL_INTERRUPTS,
            EXIT_ACKNOWLEDGE,
            0,
            VMCS_POSTED_VECTOR,
            0,
            0x100,
        },
        {
            PIN_INTERRUPTS | (1U << 7),
            PROCESSOR_TPR_SHADOW,
            SECONDARY_VIRTUAL_INTERRUPTS,
            EXIT_ACKNOWLEDGE,
            0,
            VMCS_POSTED_DESCRIPTOR,
            0,
            0x20,
        },
        // Virtual NMIs without the NMIs, and their window without them.
        {PIN_VIRTUAL_NMIS, 0, 0, 0, 0, 0, 0, 0},
        {PIN_NMIS, PROCESSOR_NMI_WINDOW, 0, 0, 0, 0, 0, 0},
        {0, 0, SECONDARY_VPID, 0, 0, VMCS_VPID, EVERY_BIT, 0},
        // The pointer to the extended page tables: the memory type, the levels, a reserved bit, the width.
        {0, 0, SECONDARY_EPT, 0, 0, VMCS_EPT_POINTER, 7, 1},
        {0, 0, SECONDARY_EPT, 0, 0, VMCS_EPT_POINTER, 7 << 3, 2 << 3},
        {0, 0, SECONDARY_EPT, 0, 0, VMCS_EPT_POINTER, 0, 1 << 8},
        {0, 0, SECONDARY_EPT, 0, 0, VMCS_EPT_POINTER, 0, BEYOND_WIDTH},
        // What needs those tables.
        {0, 0, SECONDARY_UNRESTRICTED, 0, 0, 0, 0, 0},
        {0, 0, SECONDARY_LOG, 0, 0, 0, 0, 0},
        {0, 0, SECONDARY_MODE_EXECUTE, 0, 0, 0, 0, 0},
        {0, 0, SECONDARY_LOG | SECONDARY_EPT, 0, 0, VMCS_PML_ADDRESS, 0, 0x10},
        {0, 0, SECONDARY_VM_FUNCTIONS, 0, 0, VMCS_VM_FUNCTIONS, 0, 2},
        {0, 0, SECONDARY_VM_FUNCTIONS, 0, 0, VMCS_VM_FUNCTIONS, 0, 1},
        {0, 0, SECONDARY_SHADOW, 0, 0, VMCS_VMREAD_BITMAP, 0, 1},
        {0, 0, SECONDARY_SHADOW, 0, 0, VMCS_VMWRITE_BITMAP, 0, 1},
        {0, 0, SECONDARY_EPT_EXCEPTION, 0, 0, VMCS_VE_INFORMATION, 0, 0x40},
    };

    check(
        all_come_to(host, execution, COUNT(execution), REFUSED_FOR_CONTROLS),
        L"a guest is not entered with execution controls the processor does not have, that need each other, or whose "
        L"addresses are none: error 7"
    );

    static const CASE transitions[] = {
        {0, 0, 0, 0, 0, VMCS_EXIT_CONTROLS, 1, 0},
        {0, 0, 0, 0, 0, VMCS_EXIT_CONTROLS, 0, 1U << 27},
        {0, 0, 0, 0, 0, VMCS_ENTRY_CONTROLS, 1, 0},
        // The entry into system-management mode, and the end of its monitor.
        {0, 0, 0, 0, 0, VMCS_ENTRY_CONTROLS, 0, 1U << 10},
        {0, 0, 0, 0, 0, VMCS_ENTRY_CONTROLS, 0, 1U << 11},
        // The timer kept that does not run.
        {0, 0, 0, EXIT_SAVE_TIMER, 0, 0, 0, 0},
    };

    check(
        all_come_to(host, transitions, COUNT(transitions), REFUSED_FOR_CONTROLS),
        L"nor with controls for the exit and the entry it does not have"
    );

    static const UINT32 areas[3][2] = {
        {VMCS_EXIT_MSR_STORE, VMCS_EXIT_MSR_STORE_COUNT},
        {VMCS_EXIT_MSR_LOAD, VMCS_EXIT_MSR_LOAD_COUNT},
        {VMCS_ENTRY_MSR_LOAD, VMCS_ENTRY_MSR_LOAD_COUNT},
    };

    BOOLEAN areas_kept = TRUE;

    for (UINTN i = 0; i < 3; ++i)
    {
        static const UINT64 places[] = {8, BEYOND_WIDTH, (1ULL << 40) - 16};
        const CASE plain = {0};

        for (UINTN j = 0; j < COUNT(places); ++j)
        {
            new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
            __vmx_vmwrite(areas[i][0], places[j]);
            areas_kept = areas_kept && enter_guest(host) == REASON_VMCALL;
            new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
            __vmx_vmwrite(areas[i][0], places[j]);
            __vmx_vmwrite(areas[i][1], 2);

            areas_kept = areas_kept && enter_guest(host) == REFUSED
                && field(VMCS_INSTRUCTION_ERROR) == REFUSED_FOR_CONTROLS;
        }

        areas_kept = areas_kept && try_case(host, &plain) == REASON_VMCALL;
    }

    check(
        areas_kept,
        L"an area of registers to load or store has to be 16 bytes aligned and within the machine's addresses to its "
        L"last byte, once it has an entry"
    );

    static const CASE events[] = {
        // A kind that is none, an NMI of another vector, an exception that is none, another event than the one there
        // is.
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | (1 << 8) | 0x20},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | (2 << 8) | 3},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | (3 << 8) | 32},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | (7 << 8) | 1},
        // An error code for an exception that has none, for an interrupt, and none for one that has it.
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | 0x800 | (3 << 8) | 6},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | 0x800 | 0x40},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | (3 << 8) | 13},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | (1 << 12) | (3 << 8) | 6},
    };

    BOOLEAN refused = all_come_to(host, events, COUNT(events), REFUSED_FOR_CONTROLS);

    new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | 0x800 | (3 << 8) | 13);
    __vmx_vmwrite(VMCS_ENTRY_ERROR_CODE, 0x8000);
    refused = refused && enter_guest(host) == REFUSED && field(VMCS_INSTRUCTION_ERROR) == REFUSED_FOR_CONTROLS;
    new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | (4 << 8) | 0x40);
    __vmx_vmwrite(VMCS_ENTRY_INSTRUCTION_LENGTH, 16);
    refused = refused && enter_guest(host) == REFUSED && field(VMCS_INSTRUCTION_ERROR) == REFUSED_FOR_CONTROLS;

    check(
        refused,
        L"an event for the guest has to be one there is, with an error code exactly where it has one, and of an "
        L"instruction that can be so long"
    );
}

static VOID check_host(VMX_HOST* host)
{
    const CASE cases[] = {
        {0, 0, 0, 0, 0, VMCS_HOST_CR0, 0x20, 0},
        {0, 0, 0, 0, 0, VMCS_HOST_CR0, 1, 0},
        {0, 0, 0, 0, 0, VMCS_HOST_CR4, 0x2000, 0},
        {0, 0, 0, 0, 0, VMCS_HOST_CR4, 0, 1ULL << 30},
        {0, 0, 0, 0, 0, VMCS_HOST_CR4, 0x20, 0},
        {0, 0, 0, 0, 0, VMCS_HOST_CR3, 0, BEYOND_WIDTH},
        {0, 0, 0, 0, 0, VMCS_HOST_SYSENTER_ESP, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_HOST_SYSENTER_EIP, EVERY_BIT, NOT_CANONICAL},
        // Selectors of another ring, of a local table, and none where there has to be one.
        {0, 0, 0, 0, 0, VMCS_HOST_SELECTOR, 0, 3},
        {0, 0, 0, 0, 0, VMCS_HOST_SELECTOR + 2, 0, 4},
        {0, 0, 0, 0, 0, VMCS_HOST_SELECTOR + 2, EVERY_BIT, 0},
        {0, 0, 0, 0, 0, VMCS_HOST_SELECTOR + 12, EVERY_BIT, 0},
        {0, 0, 0, 0, 0, VMCS_HOST_FS_BASE, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_HOST_GS_BASE, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_HOST_TR_BASE, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_HOST_GDTR_BASE, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_HOST_IDTR_BASE, EVERY_BIT, NOT_CANONICAL},
        // The registers it asks for: a memory type that is none, a reserved bit, and another mode than its own.
        {0, 0, 0, EXIT_LOAD_PAT, 0, VMCS_HOST_PAT, 0xFF, 2},
        {0, 0, 0, EXIT_LOAD_EFER, 0, VMCS_HOST_EFER, 0, 2},
        {0, 0, 0, EXIT_LOAD_EFER, 0, VMCS_HOST_EFER, 0x400, 0},
        {0, 0, 0, EXIT_LOAD_EFER, 0, VMCS_HOST_EFER, 0x100, 0},
        {0, 0, 0, 0, 0, VMCS_EXIT_CONTROLS, EXIT_LONG_MODE, 0},
    };

    check(
        all_come_to(host, cases, COUNT(cases), REFUSED_FOR_HOST),
        L"a guest is not entered from a host the processor could not come back to: error 8"
    );
}

static VOID check_guest(VMX_HOST* host)
{
    static const CASE registers[] = {
        {0, 0, 0, 0, 0, VMCS_GUEST_CR0, 0x20, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_CR0, 1, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_CR0, 0x80000000, 0},
        {0, 0, SECONDARY_EPT | SECONDARY_UNRESTRICTED, 0, 0, VMCS_GUEST_CR0, 1, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_CR4, 0x2000, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_CR4, 0, 1ULL << 30},
        {0, 0, 0, 0, 0, VMCS_GUEST_CR4, 0x20, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_CR3, 0, BEYOND_WIDTH},
        {0, 0, 0, 0, ENTRY_LOAD_DEBUG, VMCS_GUEST_DEBUG_CONTROL, 0, 1 << 3},
        {0, 0, 0, 0, ENTRY_LOAD_DEBUG, VMCS_GUEST_DR7, 0, 1ULL << 32},
        {0, 0, 0, 0, 0, VMCS_GUEST_SYSENTER_ESP, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_GUEST_SYSENTER_EIP, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, ENTRY_LOAD_PAT, VMCS_GUEST_PAT, 0xFF, 3},
        {0, 0, 0, 0, ENTRY_LOAD_EFER, VMCS_GUEST_EFER, 0, 2},
        {0, 0, 0, 0, ENTRY_LOAD_EFER, VMCS_GUEST_EFER, 0x400, 0},
        {0, 0, 0, 0, ENTRY_LOAD_EFER, VMCS_GUEST_EFER, 0x100, 0},
        {0, 0, 0, 0, ENTRY_LOAD_BOUNDS, VMCS_GUEST_BOUNDS, 0, 4},
        {0, 0, 0, 0, 0, VMCS_GUEST_GDTR_BASE, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_GUEST_IDTR_BASE, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_GUEST_GDTR_LIMIT, 0, 0x10000},
        {0, 0, 0, 0, 0, VMCS_GUEST_IDTR_LIMIT, 0, 0x10000},
        {0, 0, 0, 0, 0, VMCS_GUEST_RIP, EVERY_BIT, 1ULL << 48},
        {0, 0, 0, 0, 0, VMCS_GUEST_RIP, EVERY_BIT, 0x7FFF800000000000ULL},
        // Flags that have to be clear or set, a virtual-8086 task in long mode, and an interrupt for a guest that takes
        // none.
        {0, 0, 0, 0, 0, VMCS_GUEST_RFLAGS, 2, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_RFLAGS, 0, 1 << 3},
        {0, 0, 0, 0, 0, VMCS_GUEST_RFLAGS, 0, 1ULL << 22},
        {0, 0, 0, 0, 0, VMCS_GUEST_RFLAGS, 0, 1 << 17},
        {0, 0, 0, 0, 0, VMCS_ENTRY_INTERRUPTION, 0, VALID | 0x40},
    };

    check(
        all_come_to(host, registers, COUNT(registers), FAILS_FOR_GUEST),
        L"a guest whose registers the processor cannot have is left before it has run, with reason 33 and the bit for "
        L"that"
    );

    // ES, CS, SS, DS, FS, GS, LDTR and TR are two apart in each run of fields.
    enum
    {
        ES = 0,
        CS = 2,
        SS = 4,
        DS = 6,
        FS = 8,
        LDTR = 12,
        TR = 14,
    };

    static const CASE segments[] = {
        {0, 0, 0, 0, 0, VMCS_GUEST_SELECTOR + TR, 0, 4},
        {0, 0, 0, 0, 0, VMCS_GUEST_SELECTOR + SS, 0, 3},
        {0, 0, 0, 0, 0, VMCS_GUEST_BASE + CS, 0, 1ULL << 32},
        {0, 0, 0, 0, 0, VMCS_GUEST_BASE + DS, 0, 1ULL << 32},
        {0, 0, 0, 0, 0, VMCS_GUEST_BASE + FS, EVERY_BIT, NOT_CANONICAL},
        {0, 0, 0, 0, 0, VMCS_GUEST_BASE + TR, EVERY_BIT, NOT_CANONICAL},
        // Code that was never touched, a stack of code, a stack that grows into its limit is one; data only to run.
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + CS, 1, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + CS, 0xF, 3},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + SS, 0xF, 0xB},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + ES, 1, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + DS, 0xF, 9},
        // A system segment, one that is not present, a reserved bit, another ring.
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + CS, 0x10, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + DS, 0x80, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + SS, 0, 0x100},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + CS, 0, 0x60},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + SS, 0, 0x60},
        // Code of 64 bits and of 32 at once, and a granularity the limit does not have.
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + CS, 0, 0x4000},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + CS, 0x8000, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_LIMIT + DS, 1, 0},
        // The task: not busy, one of 16 bits, none; and a local table that is another thing.
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + TR, 2, 0},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + TR, 0xF, 3},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + TR, 0, 0x10000},
        {0, 0, 0, 0, 0, VMCS_GUEST_ACCESS + LDTR, EVERY_BIT, 0x83},
    };

    check(
        all_come_to(host, segments, COUNT(segments), FAILS_FOR_GUEST),
        L"and so is one whose segments are none, or none of its mode and ring"
    );

    static const CASE waiting[] = {
        {0, 0, 0, 0, 0, VMCS_GUEST_ACTIVITY, 0, 4},
        {0, 0, 0, 0, 0, VMCS_GUEST_INTERRUPTIBILITY, 0, 1 << 5},
        {0, 0, 0, 0, 0, VMCS_GUEST_INTERRUPTIBILITY, 0, 1 << 2},
        {0, 0, 0, 0, 0, VMCS_GUEST_INTERRUPTIBILITY, 0, 1},
        {0, 0, 0, 0, 0, VMCS_GUEST_PENDING_DEBUG, 0, 1 << 4},
        {0, 0, 0, 0, 0, VMCS_GUEST_PENDING_DEBUG, 0, 1 << 16},
    };

    // Two fields at once: what waits against what holds back, by the field's encoding and its value.
    static const UINT64 pairs[][6] = {
        // Both shadows at once; a halted guest behind STI or MOV SS.
        {VMCS_GUEST_RFLAGS, 0x202, VMCS_GUEST_INTERRUPTIBILITY, 3, 0, 0},
        {VMCS_GUEST_ACTIVITY, 1, VMCS_GUEST_INTERRUPTIBILITY, 2, 0, 0},
        // Events that do not reach a guest that is halted, shut down or waiting for its start.
        {VMCS_GUEST_ACTIVITY, 1, VMCS_ENTRY_INTERRUPTION, VALID | (3 << 8) | 6, 0, 0},
        {VMCS_GUEST_ACTIVITY, 2, VMCS_GUEST_RFLAGS, 0x202, VMCS_ENTRY_INTERRUPTION, VALID | 0x40},
        {VMCS_GUEST_ACTIVITY, 3, VMCS_ENTRY_INTERRUPTION, VALID | (2 << 8) | 2, 0, 0},
        // An interrupt behind STI, and an NMI behind MOV SS.
        {VMCS_GUEST_RFLAGS, 0x202, VMCS_GUEST_INTERRUPTIBILITY, 1, VMCS_ENTRY_INTERRUPTION, VALID | 0x40},
        {VMCS_GUEST_INTERRUPTIBILITY, 2, VMCS_ENTRY_INTERRUPTION, VALID | (2 << 8) | 2, 0, 0},
        // The trap flag and a single step that waits go together where one is held back.
        {VMCS_GUEST_RFLAGS, 0x102, VMCS_GUEST_INTERRUPTIBILITY, 2, 0, 0},
        {VMCS_GUEST_PENDING_DEBUG, 1 << 14, VMCS_GUEST_INTERRUPTIBILITY, 2, 0, 0},
    };

    BOOLEAN all = all_come_to(host, waiting, COUNT(waiting), FAILS_FOR_GUEST);

    for (UINTN i = 0; i < COUNT(pairs); ++i)
    {
        new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);

        for (UINTN j = 0; j < 6 && pairs[i][j] != 0; j += 2)
        {
            __vmx_vmwrite(pairs[i][j], pairs[i][j + 1]);
        }

        all = all && enter_guest(host) == (ENTRY_FAILED | REASON_GUEST_STATE) && field(VMCS_EXIT_QUALIFICATION) == 0;
    }

    check(
        all, L"and one that waits in a way there is not, or is to be handed an event that what it waits for holds back"
    );

    // A virtual NMI for a guest that still handles the last; without virtual NMIs the same is no contradiction.
    new_guest(host, g_calls, sizeof(g_calls), PIN_NMIS | PIN_VIRTUAL_NMIS, 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, 8);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | (2 << 8) | 2);

    check(
        enter_guest(host) == (ENTRY_FAILED | REASON_GUEST_STATE),
        L"a virtual NMI is not handed to a guest that still handles the last one"
    );
}

// The end of the lower half and the last byte below the upper one: a guest can come there by running on, or its
// hypervisor can take it there over an instruction, and it is the guest's to fault for it.
static VOID check_place_that_is_none(VMX_HOST* host)
{
    static const UINT64 places[] = {0x0000800000000000ULL, 0xFFFF7FFFFFFFFFFFULL};
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(places); ++i)
    {
        new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
        __vmx_vmwrite(VMCS_EXCEPTIONS, 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_RIP, places[i]);

        right = right && enter_guest(host) == REASON_EXCEPTION
            && field(VMCS_EXIT_INTERRUPTION) == (VALID | 0x800 | (3 << 8) | 13)
            && field(VMCS_EXIT_INTERRUPTION_ERROR) == 0 && field(VMCS_GUEST_RIP) == places[i];
    }

    check(
        right,
        L"a guest whose RIP has the same bits from 48 on is entered, also where that is no canonical address, and has "
        L"the general protection fault for it itself"
    );
}

static VOID check_link(VMX_HOST* host)
{
    static UINT64 qualifications[4];
    UINT8* other = (UINT8*)g_page + 0x2000;
    const UINT64 links[4] = {(UINT64)other | 0x10, BEYOND_WIDTH, (UINT64)other, (UINT64)host->structure};
    BOOLEAN each = TRUE;

    *(UINT32*)other = host->revision ^ 0x40;

    for (UINTN i = 0; i < 4; ++i)
    {
        new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
        __vmx_vmwrite(VMCS_LINK, links[i]);
        each = each && enter_guest(host) == (ENTRY_FAILED | REASON_GUEST_STATE);
        qualifications[i] = field(VMCS_EXIT_QUALIFICATION);
        each = each && qualifications[i] == 4;
    }

    *(UINT32*)other = host->revision;
    new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_LINK, (UINT64)other);

    check(
        each && enter_guest(host) == REASON_VMCALL,
        L"the link of a structure is to nothing or to another structure: one to an address that is none, to memory "
        L"without the processor's revision or to the structure itself fails with the qualification for it"
    );
}

static VOID check_failed_entry(VMX_HOST* host)
{
    // The registers the host has listed: the entry that cannot be loaded is told by its number, and what was wrong with
    // it is what WRMSR would fault for, or a register that is never loaded this way.
    static const UINT64 entries[][2] = {
        {0xC0000100, 0},             // the base of FS, which the control structure has
        {0xC0000101, 0},             // and that of GS
        {0x808, 0},                  // a register of the x2APIC
        {0x100000277, 0},            // a reserved bit
        {0x277, 2},                  // a memory type that is none
        {0xC0000082, NOT_CANONICAL}, // a place for SYSCALL that is none
        {CAPABILITY_BASIC, 0},       // a register that can only be read
    };

    UINT64* area = (UINT64*)(g_page + 0x3000);
    BOOLEAN each = TRUE;

    for (UINTN i = 0; i < COUNT(entries); ++i)
    {
        area[0] = 0xC0000103;
        area[1] = 0x77;
        area[2] = entries[i][0];
        area[3] = entries[i][1];

        new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
        __vmx_vmwrite(VMCS_ENTRY_MSR_LOAD, (UINT64)area);
        __vmx_vmwrite(VMCS_ENTRY_MSR_LOAD_COUNT, 2);
        each = each && enter_guest(host) == (ENTRY_FAILED | REASON_MSR_LOADING) && field(VMCS_EXIT_QUALIFICATION) == 2;
    }

    check(
        each && __readmsr(0xC0000103) == 0x77,
        L"a register of the host's list that cannot be loaded fails the entry with reason 34 and its number, behind "
        L"those that were loaded"
    );

    __writemsr(0xC0000103, 0);

    // The structure stays as it was, the event to be handed in as well, and it is still one to launch.
    new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);

    __vmx_vmwrite(VMCS_EXIT_INSTRUCTION_LENGTH, 0x55);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | (3 << 8) | 6);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 0);

    const BOOLEAN failed = enter_guest(host) == (ENTRY_FAILED | REASON_GUEST_STATE)
        && field(VMCS_ENTRY_INTERRUPTION) == (VALID | (3 << 8) | 6) && field(VMCS_GUEST_RIP) == (UINT64)host->guest
        && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 0x55;

    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, 0);
    host->state[1] = 0;

    check(
        failed && enter_guest(host) == REASON_VMCALL,
        L"an entry that failed for the guest's state leaves the structure as it was, the event to be handed in as "
        L"well, and the next one is a VMLAUNCH still"
    );
}

static VOID check_launch_state(VMX_HOST* host)
{
    // mov eax, ss; mov ss, ax; vmlaunch; pushfq; pop rax; ret
    static const UINT8 behind_mov_ss[] = {0x8C, 0xD0, 0x8E, 0xD0, 0x0F, 0x01, 0xC2, 0x9C, 0x58, 0xC3};
    UINT8* code = (UINT8*)g_page + 0x4000;

    g_system->BootServices->CopyMem(code, (VOID*)behind_mov_ss, sizeof(behind_mov_ss));

    new_guest(host, g_calls, sizeof(g_calls), 0, 0, 0, 0);
    host->state[1] = 1;

    const BOOLEAN not_launched = enter_guest(host) == REFUSED && field(VMCS_INSTRUCTION_ERROR) == 5;

    host->state[1] = 0;

    const BOOLEAN launched = enter_guest(host) == REASON_VMCALL;

    host->state[1] = 0;

    const BOOLEAN twice = enter_guest(host) == REFUSED && field(VMCS_INSTRUCTION_ERROR) == 4;

    // The structure is launched, and what MOV SS holds back is looked at first.
    const UINT64 flags = ((UINT64(EFIAPI*)(void))code)();
    const BOOLEAN behind = (flags & 0x8D5) == 0x40 && field(VMCS_INSTRUCTION_ERROR) == 26;
    UINT64 structure = (UINT64)host->structure;

    __vmx_vmclear(&structure);

    const BOOLEAN nothing_current = __vmx_vmlaunch() == 2;

    check(
        not_launched && launched && twice && nothing_current && behind,
        L"VMRESUME wants a structure that was launched and VMLAUNCH one that was not, neither is done behind a MOV to "
        L"SS, and without a current structure there is no error number to leave"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    VMX_HOST host;
    EFI_PHYSICAL_ADDRESS pages = 0;

    if (!vmx_is_there() || !start_vmx(&host))
    {
        return;
    }

    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 8, &pages);
    g_system->BootServices->SetMem((VOID*)pages, 8 * 0x1000, 0);
    g_page = pages;

    const CASE plain = {0};
    check(try_case(&host, &plain) == REASON_VMCALL, L"the guest every case starts from is entered");
    check_launch_state(&host);
    check_controls(&host);
    check_host(&host);
    check_guest(&host);
    check_place_that_is_none(&host);
    check_link(&host);
    check_failed_entry(&host);

    stop_vmx(&host);
    g_system->BootServices->FreePages(pages, 8);
}
