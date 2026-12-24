#include "efi_vmx.h"

// Guests in the modes a processor has besides that of the firmware - real mode, virtual-8086 mode, protected mode with
// and without paging, compatibility mode, user mode -, and what of theirs comes out: the exits that are behind a fault
// and those in front of one, task switches, the exceptions only 32 bits have, and the way from one mode to another
// (Intel 64 and IA-32 Architectures Software Developer's Manual, volume 3, sections 25.1.1, 25.4.2, 26.3.1 and 27.2).

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

#define VALID        0x80000000U
#define EVERY_VECTOR 0xFFFFFFFFU
#define HARDWARE     (VALID | (3 << 8))
#define ERROR_CODE   0x800U
#define SOFTWARE     (VALID | (6 << 8))
#define INTERRUPT    (VALID | (4 << 8))

enum
{
    PAGE_EXTENDED,
    PAGE_LONG = 2,
    PAGE_DIRECTORY = 4,
    PAGE_INTERRUPTS,
    PAGE_DESCRIPTORS,
    PAGE_TASK,
    PAGE_OTHER_TASK,
    PAGE_BITMAPS,
    PAGE_NARROW_HOST,
    BLOCK_PAGES,

    CODE = 8,
    DATA = 16,
    FREE_TASK = 0x28,
    BUSY_TASK = 0x30,
    TASK_GATE = 0x30,

    CR0_PROTECTION = 1 << 0,
    CR0_REQUIRED = 0x30,
    CR4_COUNTERS_FOR_ALL = 1 << 8,
    CR4_LARGE_PAGES = 1 << 4,
    CR4_COUNTER_FOR_KERNEL = 1 << 2,
    CR4_XSAVE = 1 << 18,
    CR4_VMX = 1 << 13,

    FLAG_INTERRUPT = 1 << 9,
    FLAG_NESTED = 1 << 14,
    FLAG_VIRTUAL_8086 = 1 << 17,

    UD_FAULT = 6,
    GP_FAULT = 13,
    PF_FAULT = 14,
    // An outcome that is an exception and not a reason.
    FAULTS = 0x100,

    PORT_MAP = 0x68,

    HANDLER = 0x100,
    LOW_STACK = 0xF00,
};

#define CR0_PAGING 0x80000000U

typedef enum
{
    REAL,
    VIRTUAL_8086,
    PROTECTED,
    PAGED,
} MODE;

// vmcall
static const UINT8 g_calls[] = {0x0F, 0x01, 0xC1};

static UINT8* g_block;

// A page below the first megabyte.
static UINT8* g_low;

static UINT8* page_at(UINTN index)
{
    return g_block + index * 0x1000;
}

static VOID copy(VOID* to, const VOID* from, UINTN size)
{
    g_system->BootServices->CopyMem(to, (VOID*)from, size);
}

// 512 gigabytes at their own addresses, in two pages.
static VOID make_identity(UINT64* pages, UINT64 table, UINT64 leaf)
{
    enum
    {
        LARGE = 1 << 7,
    };

    pages[0] = (UINT64)(pages + 512) | table;

    for (UINT64 i = 0; i < 512; ++i)
    {
        pages[512 + i] = (i << 30) | leaf | LARGE;
    }
}

static BOOLEAN has_unrestricted_guests(VOID)
{
    const UINT32 needed = SECONDARY_EPT | SECONDARY_UNRESTRICTED;
    return ((UINT32)(__readmsr(CAPABILITY_SECONDARY) >> 32) & needed) == needed;
}

// A guest that is not in long mode. Its code is in the low page where its segments are those of 8086 mode.
static VOID other_guest(VMX_HOST* host, MODE mode, const UINT8* code, UINTN size, UINT32 exit_controls)
{
    const BOOLEAN segments_8086 = mode == REAL || mode == VIRTUAL_8086;

    new_guest(host, code, size, 0, PROCESSOR_MSR_BITMAPS, SECONDARY_EPT | SECONDARY_UNRESTRICTED, exit_controls);
    copy(g_low, code, size);

    __vmx_vmwrite(VMCS_EPT_POINTER, (UINT64)page_at(PAGE_EXTENDED) | (3 << 3) | 6);
    __vmx_vmwrite(VMCS_MSR_BITMAP, (UINT64)page_at(PAGE_BITMAPS));

    __vmx_vmwrite(
        VMCS_ENTRY_CONTROLS, controls(ENTRY_LOAD_EFER, host->true_controls ? 0x490 : 0x484) & ~(UINT64)ENTRY_LONG_MODE
    );

    __vmx_vmwrite(VMCS_GUEST_EFER, 0);

    __vmx_vmwrite(
        VMCS_GUEST_CR0, CR0_REQUIRED | (mode == REAL ? 0 : CR0_PROTECTION) | (mode == PAGED ? CR0_PAGING : 0)
    );

    __vmx_vmwrite(VMCS_GUEST_CR4, CR4_VMX | (mode == PAGED ? CR4_LARGE_PAGES : 0));
    __vmx_vmwrite(VMCS_GUEST_CR3, mode == PAGED ? (UINT64)page_at(PAGE_DIRECTORY) : 0);

    for (UINT64 i = 0; i < 6; ++i)
    {
        const BOOLEAN is_code = i == 1;

        const UINT64 access = mode == VIRTUAL_8086 ? 0xF3
            : mode == REAL                         ? (is_code ? 0x9B : 0x93)
            : is_code                              ? 0xC09B
                                                   : 0xC093;

        __vmx_vmwrite(VMCS_GUEST_SELECTOR + i * 2, segments_8086 ? (UINT64)g_low >> 4 : is_code ? CODE : DATA);
        __vmx_vmwrite(VMCS_GUEST_BASE + i * 2, segments_8086 ? (UINT64)g_low : 0);
        __vmx_vmwrite(VMCS_GUEST_LIMIT + i * 2, segments_8086 ? 0xFFFF : 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + i * 2, access);
    }

    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, (UINT64)page_at(PAGE_INTERRUPTS));
    __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, 0x3FF);
    __vmx_vmwrite(VMCS_GUEST_GDTR_BASE, (UINT64)page_at(PAGE_DESCRIPTORS));
    __vmx_vmwrite(VMCS_GUEST_GDTR_LIMIT, 0xFF);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | (mode == VIRTUAL_8086 ? FLAG_VIRTUAL_8086 : 0));
    __vmx_vmwrite(VMCS_GUEST_RIP, segments_8086 ? 0 : (UINT64)host->guest);
    __vmx_vmwrite(VMCS_GUEST_RSP, segments_8086 ? LOW_STACK : (UINT64)host->stack);
}

static BOOLEAN faults(UINT32 reason, UINT32 information, UINT64 error)
{
    return reason == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == information
        && ((information & ERROR_CODE) == 0 || field(VMCS_EXIT_INTERRUPTION_ERROR) == error);
}

static BOOLEAN in_real_handler(UINT32 reason, UINT16 came_from)
{
    const UINT16* stack = (UINT16*)(g_low + LOW_STACK - 6);

    return reason == REASON_VMCALL && field(VMCS_GUEST_RIP) == HANDLER
        && field(VMCS_GUEST_SELECTOR + 2) == (UINT64)g_low >> 4 && field(VMCS_GUEST_BASE + 2) == (UINT64)g_low
        && field(VMCS_GUEST_RSP) == LOW_STACK - 6 && stack[0] == came_from && stack[1] == (UINT64)g_low >> 4;
}

static VOID check_real_mode(VMX_HOST* host)
{
    enum
    {
        SERVICE = 0x21,
        EXTERNAL = 0x41,
    };

    // int 0x21 - ud2 - mov eax, 0x80000000; mov cr0, eax
    static const UINT8 interrupts[] = {0xCD, SERVICE};
    static const UINT8 invalid[] = {0x0F, 0x0B};
    static const UINT8 pages[] = {0x66, 0xB8, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0};
    UINT32* vectors = (UINT32*)page_at(PAGE_INTERRUPTS);
    const UINT32 handler = ((UINT32)(UINT64)g_low << 12) | HANDLER;

    copy(g_low + HANDLER, g_calls, sizeof(g_calls));

    vectors[SERVICE] = handler;
    vectors[EXTERNAL] = handler;
    vectors[UD_FAULT] = handler;

    other_guest(host, REAL, interrupts, sizeof(interrupts), 0);

    BOOLEAN right = in_real_handler(enter_guest(host), 2);

    other_guest(host, REAL, invalid, sizeof(invalid), 0);
    right = right && in_real_handler(enter_guest(host), 0);
    other_guest(host, REAL, invalid, sizeof(invalid), 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | EXTERNAL);
    right = right && in_real_handler(enter_guest(host), 0) && (field(VMCS_GUEST_RFLAGS) & FLAG_INTERRUPT) == 0;

    check(
        right,
        L"a guest in real mode takes its interrupts and exceptions, and those of the entry, through the table of real "
        L"mode"
    );

    other_guest(host, REAL, pages, sizeof(pages), 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
    right = faults(enter_guest(host), HARDWARE | GP_FAULT, 0) && field(VMCS_GUEST_RIP) == 6;
    check(right, L"and an exception of real mode comes out without an error code");
}

static VOID check_virtual_8086(VMX_HOST* host)
{
    // cpuid - vmcall - vmptrst [bx + si] - hlt - int 0x21 - mov eax, cr0
    static const struct
    {
        UINT8 code[4];
        UINT32 outcome;
    } cases[] = {
        {{0x0F, 0xA2}, REASON_CPUID},
        {{0x0F, 0x01, 0xC1}, REASON_VMCALL},
        {{0x0F, 0xC7, 0x38}, FAULTS | UD_FAULT},
        {{0xF4}, FAULTS | GP_FAULT},
        {{0xCD, 0x21}, FAULTS | GP_FAULT},
        {{0x0F, 0x20, 0xC0}, FAULTS | GP_FAULT},
    };

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(cases); ++i)
    {
        other_guest(host, VIRTUAL_8086, cases[i].code, sizeof(cases[i].code), 0);
        __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
        __vmx_vmwrite(VMCS_PROCESSOR, field(VMCS_PROCESSOR) | PROCESSOR_HLT);

        const UINT32 reason = enter_guest(host);
        const UINT32 vector = cases[i].outcome & 0xFF;

        right = right
            && (cases[i].outcome & FAULTS ? faults(reason, HARDWARE | vector | (vector == GP_FAULT ? ERROR_CODE : 0), 0)
                                          : reason == cases[i].outcome)
            && field(VMCS_GUEST_RIP) == 0 && (field(VMCS_GUEST_RFLAGS) & FLAG_VIRTUAL_8086) != 0
            && field(VMCS_GUEST_SELECTOR + 2) == (UINT64)g_low >> 4 && field(VMCS_GUEST_ACCESS + 2) == 0xF3
            && field(VMCS_GUEST_LIMIT + 2) == 0xFFFF;
    }

    check(
        right,
        L"a guest in virtual-8086 mode is entered and left with its segments, an instruction it may not have there is "
        L"its exception first, and VMCALL comes out"
    );
}

static VOID check_compatibility_mode(VMX_HOST* host)
{
    // vmcall - cpuid - vmptrst [eax] - vmxoff - vmread eax, eax - invept eax, [eax]
    static const struct
    {
        UINT8 code[5];
        UINT32 outcome;
    } cases[] = {
        {{0x0F, 0x01, 0xC1}, REASON_VMCALL},
        {{0x0F, 0xA2}, REASON_CPUID},
        {{0x0F, 0xC7, 0x38}, FAULTS | UD_FAULT},
        {{0x0F, 0x01, 0xC4}, FAULTS | UD_FAULT},
        {{0x0F, 0x78, 0xC0}, FAULTS | UD_FAULT},
        {{0x66, 0x0F, 0x38, 0x80, 0x00}, FAULTS | UD_FAULT},
    };

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(cases); ++i)
    {
        new_guest(host, cases[i].code, sizeof(cases[i].code), 0, 0, 0, 0);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + 2, 0xC09B);
        __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);

        const UINT32 reason = enter_guest(host);

        right = right
            && (cases[i].outcome & FAULTS ? faults(reason, HARDWARE | UD_FAULT, 0) : reason == cases[i].outcome);
    }

    // vmptrst [eax] of a guest that is not in long mode is an exit, with an address of 32 bits and EAX as its base.
    if (has_unrestricted_guests())
    {
        const UINT64 mask = (7 << 7) | (1 << 10) | (7 << 15) | (1 << 22) | (0x1F << 23);

        other_guest(host, PROTECTED, cases[2].code, sizeof(cases[2].code), 0);

        right = right && enter_guest(host) == REASON_VMPTRST
            && (field(VMCS_EXIT_INSTRUCTION_INFORMATION) & mask) == ((1 << 7) | (3 << 15) | (1 << 22));
    }

    check(
        right,
        L"in compatibility mode the instructions of VMX are none, but VMCALL; a guest of 32 bits has them, and they "
        L"come out"
    );
}

// The guest is entered in user mode, under page tables that let it, and with a task that gives it no port.
static VOID into_ring_3(VOID)
{
    enum
    {
        // Where a task state segment of 64 bits says where its map of the ports is.
        MAP_PLACE = 0x66,
    };

    UINT8* task = page_at(PAGE_TASK);
    *(UINT16*)(task + MAP_PLACE) = PORT_MAP;

    __vmx_vmwrite(VMCS_GUEST_BASE + 14, (UINT64)task);
    __vmx_vmwrite(VMCS_GUEST_LIMIT + 14, PORT_MAP - 1);
    __vmx_vmwrite(VMCS_GUEST_CR3, (UINT64)page_at(PAGE_LONG));

    // The segments of the code and of the stack.
    for (UINT64 segment = 1; segment < 3; ++segment)
    {
        __vmx_vmwrite(VMCS_GUEST_SELECTOR + segment * 2, field(VMCS_GUEST_SELECTOR + segment * 2) | 3);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + segment * 2, field(VMCS_GUEST_ACCESS + segment * 2) | (3 << 5));
    }
}

static VOID check_ports_of_ring_3(VMX_HOST* host)
{
    enum
    {
        PORT = 0x80,
    };

    // in al, 0x80; vmcall
    static const UINT8 reads[] = {0xE4, PORT, 0x0F, 0x01, 0xC1};
    UINT8* map = page_at(PAGE_TASK) + PORT_MAP;
    BOOLEAN right = TRUE;

    for (UINT8 closed = 0; closed < 2; ++closed)
    {
        map[PORT / 8] = closed;
        new_guest(host, reads, sizeof(reads), 0, 0, 0, 0);
        into_ring_3();
        __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
        __vmx_vmwrite(VMCS_GUEST_LIMIT + 14, PORT_MAP + PORT / 8 + 1);

        const UINT32 reason = enter_guest(host);
        right = right && (closed ? faults(reason, HARDWARE | ERROR_CODE | GP_FAULT, 0) : reason == REASON_VMCALL);
    }

    map[PORT / 8] = 0;
    check(right, L"a guest's user mode has the ports its task's map gives it, and no others");
}

static VOID check_ring_3(VMX_HOST* host)
{
    enum
    {
        ASKED = PROCESSOR_HLT | PROCESSOR_INVLPG | PROCESSOR_MWAIT | PROCESSOR_RDPMC | PROCESSOR_RDTSC
            | PROCESSOR_CR3_LOAD | PROCESSOR_CR3_STORE | PROCESSOR_MOV_DR | PROCESSOR_IO | PROCESSOR_MONITOR
            | PROCESSOR_PAUSE,
    };

    // cpuid, vmcall, vmxoff, sgdt [rcx], pause, rdtsc, rdpmc, and mov rax, dr7, whose exit is in front of the fault
    // (25.1.3) - hlt, rdmsr, wrmsr, invd, wbinvd, mov rax, cr3, clts, invlpg [rcx], lgdt [rcx], in al, 0x60, xsetbv,
    // rdpmc - monitor, mwait - rdtsc
    static const struct
    {
        UINT8 code[4];
        UINT32 outcome;
        UINT32 cr4;
    } cases[] = {
        {{0x0F, 0xA2}, REASON_CPUID, 0},
        {{0x0F, 0x01, 0xC1}, REASON_VMCALL, 0},
        {{0x0F, 0x01, 0xC4}, REASON_VMXOFF, 0},
        {{0x0F, 0x01, 0x01}, REASON_DESCRIPTOR_TABLE, 0},
        {{0xF3, 0x90}, REASON_PAUSE, 0},
        {{0x0F, 0x31}, REASON_RDTSC, 0},
        {{0x0F, 0x21, 0xF8}, REASON_DEBUG_REGISTER, 0},
        {{0x0F, 0x33}, REASON_RDPMC, CR4_COUNTERS_FOR_ALL},
        {{0xF4}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x32}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x30}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x08}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x09}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x20, 0xD8}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x06}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x01, 0x39}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x01, 0x11}, FAULTS | GP_FAULT, 0},
        {{0xE4, 0x60}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x01, 0xD1}, FAULTS | GP_FAULT, CR4_XSAVE},
        {{0x0F, 0x33}, FAULTS | GP_FAULT, 0},
        {{0x0F, 0x01, 0xC8}, FAULTS | UD_FAULT, 0},
        {{0x0F, 0x01, 0xC9}, FAULTS | UD_FAULT, 0},
        {{0x0F, 0x31}, FAULTS | GP_FAULT, CR4_COUNTER_FOR_KERNEL},
    };

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(cases); ++i)
    {
        new_guest(
            host, cases[i].code, sizeof(cases[i].code), 0, ASKED, SECONDARY_WBINVD | SECONDARY_DESCRIPTOR_TABLES, 0
        );

        __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
        into_ring_3();

        const UINT64 changed = CR4_COUNTERS_FOR_ALL | CR4_COUNTER_FOR_KERNEL | CR4_XSAVE;
        __vmx_vmwrite(VMCS_GUEST_CR4, (field(VMCS_GUEST_CR4) & ~changed) | cases[i].cr4);

        const UINT32 reason = enter_guest(host);
        const UINT32 vector = cases[i].outcome & 0xFF;

        right = right
            && (cases[i].outcome & FAULTS ? faults(reason, HARDWARE | vector | (vector == GP_FAULT ? ERROR_CODE : 0), 0)
                                          : reason == cases[i].outcome)
            && field(VMCS_GUEST_RIP) == (UINT64)host->guest;
    }

    check(
        right,
        L"what a guest's user mode may not do is its exception, also where the hypervisor asked for the instruction, "
        L"and what it may do comes out"
    );
}

static VOID check_task_switches(VMX_HOST* host)
{
    enum
    {
        BY_CALL = 0,
        BY_IRET = 1,
        BY_JMP = 2,
        BY_GATE = 3,
        ERROR_OF_BUSY = BUSY_TASK,
    };

    // jmp 0x28:0 - call 0x28:0 - iretd - int 0x30 - jmp 0x30:0
    static const UINT8 jumps[] = {0xEA, 0, 0, 0, 0, FREE_TASK, 0};
    static const UINT8 calls[] = {0x9A, 0, 0, 0, 0, FREE_TASK, 0};
    static const UINT8 returns[] = {0xCF};
    static const UINT8 interrupts[] = {0xCD, TASK_GATE};
    static const UINT8 jumps_to_busy[] = {0xEA, 0, 0, 0, 0, BUSY_TASK, 0};

    static const struct
    {
        const UINT8* code;
        UINT32 size;
        UINT32 source;
        UINT32 selector;
        UINT32 vectoring;
    } cases[] = {
        {jumps, sizeof(jumps), BY_JMP, FREE_TASK, 0},
        {calls, sizeof(calls), BY_CALL, FREE_TASK, 0},
        {returns, sizeof(returns), BY_IRET, BUSY_TASK, 0},
        {interrupts, sizeof(interrupts), BY_GATE, FREE_TASK, INTERRUPT | TASK_GATE},
    };

    const UINT64 task = (UINT64)page_at(PAGE_OTHER_TASK);
    UINT64* descriptors = (UINT64*)page_at(PAGE_DESCRIPTORS);
    UINT64* gates = (UINT64*)page_at(PAGE_INTERRUPTS);
    const UINT64 place = ((task & 0xFFFFFF) << 16) | ((task >> 24) << 56) | 0x67;

    descriptors[CODE / 8] = 0x00CF9B000000FFFFULL;
    descriptors[DATA / 8] = 0x00CF93000000FFFFULL;
    descriptors[FREE_TASK / 8] = place | (0x89ULL << 40);
    descriptors[BUSY_TASK / 8] = place | (0x8BULL << 40);

    gates[TASK_GATE] = (0x85ULL << 40) | (FREE_TASK << 16);
    *(UINT16*)page_at(PAGE_TASK) = BUSY_TASK;

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(cases); ++i)
    {
        other_guest(host, PROTECTED, cases[i].code, cases[i].size, 0);
        __vmx_vmwrite(VMCS_GUEST_BASE + 14, (UINT64)page_at(PAGE_TASK));
        __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | (cases[i].source == BY_IRET ? FLAG_NESTED : 0));

        right = right && enter_guest(host) == REASON_TASK_SWITCH
            && field(VMCS_EXIT_QUALIFICATION) == (cases[i].selector | ((UINT64)cases[i].source << 30))
            && field(VMCS_VECTORING) == cases[i].vectoring && field(VMCS_EXIT_INSTRUCTION_LENGTH) == cases[i].size
            && field(VMCS_GUEST_RIP) == (UINT64)host->guest;
    }

    other_guest(host, PROTECTED, g_calls, sizeof(g_calls), 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | TASK_GATE);

    right = right && enter_guest(host) == REASON_TASK_SWITCH
        && field(VMCS_EXIT_QUALIFICATION) == (FREE_TASK | ((UINT64)BY_GATE << 30))
        && field(VMCS_VECTORING) == (VALID | TASK_GATE);

    check(
        right,
        L"a guest that switches tasks comes out with the task and with what asked for it: a jump, a call, IRET, or an "
        L"event with a task gate"
    );

    // iretq
    static const UINT8 long_returns[] = {0x48, 0xCF};

    other_guest(host, PROTECTED, jumps_to_busy, sizeof(jumps_to_busy), 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
    right = faults(enter_guest(host), HARDWARE | ERROR_CODE | GP_FAULT, ERROR_OF_BUSY);
    new_guest(host, long_returns, sizeof(long_returns), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_NESTED);
    right = right && faults(enter_guest(host), HARDWARE | ERROR_CODE | GP_FAULT, 0);
    check(right, L"a task that is busy, and any in long mode, is a fault before that");
}

// 4 gigabytes at their own addresses, for page tables of two levels.
static UINT32* make_directory(VOID)
{
    enum
    {
        PRESENT_LARGE = 0xE7,
    };

    UINT32* directory = (UINT32*)page_at(PAGE_DIRECTORY);

    for (UINT32 i = 0; i < 1024; ++i)
    {
        directory[i] = (i << 22) | PRESENT_LARGE;
    }

    return directory;
}

static VOID check_protected_mode(VMX_HOST* host)
{
    // mov al, 0x7F; add al, 0x7F; into - with a prefix - bound eax, [ecx] - mov eax, [ecx]; vmcall
    static const UINT8 overflows[] = {0xB0, 0x7F, 0x04, 0x7F, 0xCE};
    static const UINT8 overflows_with_prefix[] = {0xB0, 0x7F, 0x04, 0x7F, 0x66, 0xCE};
    static const UINT8 bounds[] = {0x62, 0x01};
    static const UINT8 reads[] = {0x8B, 0x01, 0x0F, 0x01, 0xC1};

    enum
    {
        OVERFLOW = 4,
        BOUND_RANGE = 5,
    };

    UINT32 values[2] = {0, 1};

    other_guest(host, PROTECTED, overflows, sizeof(overflows), 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);

    BOOLEAN right = faults(enter_guest(host), SOFTWARE | OVERFLOW, 0) && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 1
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 4;

    other_guest(host, PROTECTED, overflows_with_prefix, sizeof(overflows_with_prefix), 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);

    right = right && faults(enter_guest(host), SOFTWARE | OVERFLOW, 0) && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 2
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 4;

    other_guest(host, PROTECTED, bounds, sizeof(bounds), 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
    host->state[STATE_RAX] = 5;
    host->state[STATE_RCX] = (UINT64)values;

    right = right && faults(enter_guest(host), HARDWARE | BOUND_RANGE, 0)
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest;

    check(right, L"INTO comes out as the exception of software it is, and BOUND as one of hardware");

    UINT32* directory = make_directory();

    values[0] = 0x12345678;
    other_guest(host, PAGED, reads, sizeof(reads), 0);
    host->state[STATE_RCX] = (UINT64)values;
    right = enter_guest(host) == REASON_VMCALL && (UINT32)host->state[STATE_RAX] == 0x12345678;
    directory[1023] = 0;
    other_guest(host, PAGED, reads, sizeof(reads), 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, EVERY_VECTOR);
    host->state[STATE_RCX] = 0xFFFFF000;

    right = right && faults(enter_guest(host), HARDWARE | ERROR_CODE | PF_FAULT, 0)
        && field(VMCS_EXIT_QUALIFICATION) == 0xFFFFF000;

    check(
        right,
        L"a guest with page tables of two levels runs in its 32 bits, and its page fault comes out with the address"
    );
}

static VOID check_way_to_long_mode(VMX_HOST* host)
{
    // mov ecx, 0xC0000080; mov eax, 0x100; xor edx, edx; wrmsr; mov eax, cr4; or eax, 0x20; mov cr4, eax; mov cr3, ebx;
    // mov eax, cr0; or eax, 0x80000000; mov cr0, eax; vmcall
    static const UINT8 enables[] = {0xB9, 0x80, 0x00, 0x00, 0xC0, 0xB8, 0x00, 0x01, 0x00, 0x00, 0x33, 0xD2, 0x0F, 0x30,
                                    0x0F, 0x20, 0xE0, 0x83, 0xC8, 0x20, 0x0F, 0x22, 0xE0, 0x0F, 0x22, 0xDB, 0x0F, 0x20,
                                    0xC0, 0x0D, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0, 0x0F, 0x01, 0xC1};

    enum
    {
        ENABLED_AND_ACTIVE = 0x500,
    };

    other_guest(host, PROTECTED, enables, sizeof(enables), EXIT_SAVE_EFER);
    host->state[STATE_RBX] = (UINT64)page_at(PAGE_LONG);

    BOOLEAN right = enter_guest(host) == REASON_VMCALL && (field(VMCS_ENTRY_CONTROLS) & ENTRY_LONG_MODE) != 0
        && field(VMCS_GUEST_EFER) == ENABLED_AND_ACTIVE && (field(VMCS_GUEST_CR0) & CR0_PAGING) != 0;

    // And on, in compatibility mode, as it was left.
    __vmx_vmwrite(VMCS_GUEST_RIP, (UINT64)host->guest);
    copy(host->guest, g_calls, sizeof(g_calls));
    right = right && enter_guest(host) == REASON_VMCALL;

    check(
        right,
        L"an unrestricted guest takes itself into long mode, and the exit leaves that in the entry controls and in its "
        L"EFER"
    );
}

// A hypervisor of 32 bits. The control structure is filled in 64-bit mode; then the processor leaves VMX operation and
// long mode, enters VMX operation again in protected mode with page tables of two levels, enters the guest and is taken
// out of it, and comes back the same way.
static VOID check_narrow_host(VMX_HOST* host)
{
    enum
    {
        // Where the pieces of code are in the page, and behind them what they work with.
        NARROW = 0x100,
        TAKEN_OUT = 0x200,
        WAY_BACK = 0x280,
        WIDE = 0x380,
        STACK = 0x800,

        EXIT_HOST_LONG_MODE = 1 << 9,
        REFUSED_FOR_HOST = 8,
    };

    typedef struct
    {
        UINT64 region;
        UINT64 structure;
        UINT64 stack;
        UINT32 cr3;
        UINT32 cr4;
        UINT32 narrow_cr4;
        UINT32 narrow_cr3;
        UINT32 data_segment;
        UINT32 unused;
        UINT32 into[2];
        UINT32 out[2];

        UINT32 seen_code_segment;
        UINT32 seen_cr4;
        UINT32 seen_stack;
    } WORK;

    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15; pushfq; cli; mov rbx, rcx; mov [rbx + stack], rsp; mov rax, cr3;
    // mov [rbx + cr3], eax; mov rax, cr4; mov [rbx + cr4], eax; jmp far [rbx + into]
    static const UINT8 begins[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                                   0x9C, 0xFA, 0x48, 0x8B, 0xD9, 0x48, 0x89, 0xA3, 0x10, 0x08, 0x00, 0x00,
                                   0x0F, 0x20, 0xD8, 0x89, 0x83, 0x18, 0x08, 0x00, 0x00, 0x0F, 0x20, 0xE0,
                                   0x89, 0x83, 0x1C, 0x08, 0x00, 0x00, 0xFF, 0xAB, 0x30, 0x08, 0x00, 0x00};

    // mov eax, [ebx + data_segment]; mov ds, ax; mov es, ax; mov ss, ax; lea esp, [ebx + STACK]; paging off; EFER.LME
    // off; mov eax, [ebx + narrow_cr4]; mov cr4, eax; mov eax, [ebx + narrow_cr3]; mov cr3, eax; paging on; vmxon [ebx
    // + region]; vmptrld [ebx + structure]; vmlaunch; lea eax, [ebx + WAY_BACK]; jmp eax
    static const UINT8 narrow[] = {0x8B, 0x83, 0x28, 0x08, 0x00, 0x00, 0x66, 0x8E, 0xD8, 0x66, 0x8E, 0xC0, 0x66,
                                   0x8E, 0xD0, 0x8D, 0xA3, 0x00, 0x08, 0x00, 0x00, 0x0F, 0x20, 0xC0, 0x25, 0xFF,
                                   0xFF, 0xFF, 0x7F, 0x0F, 0x22, 0xC0, 0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32,
                                   0x80, 0xE4, 0xFE, 0x0F, 0x30, 0x8B, 0x83, 0x20, 0x08, 0x00, 0x00, 0x0F, 0x22,
                                   0xE0, 0x8B, 0x83, 0x24, 0x08, 0x00, 0x00, 0x0F, 0x22, 0xD8, 0x0F, 0x20, 0xC0,
                                   0x0D, 0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0, 0xF3, 0x0F, 0xC7, 0xB3, 0x00,
                                   0x08, 0x00, 0x00, 0x0F, 0xC7, 0xB3, 0x08, 0x08, 0x00, 0x00, 0x0F, 0x01, 0xC2,
                                   0x8D, 0x83, 0x80, 0x02, 0x00, 0x00, 0xFF, 0xE0};

    // mov eax, cs; mov [ebx + seen_code_segment], eax; mov eax, cr4; mov [ebx + seen_cr4], eax; mov [ebx + seen_stack],
    // esp; lea eax, [ebx + WAY_BACK]; jmp eax
    static const UINT8 taken_out[] = {0x8C, 0xC8, 0x89, 0x83, 0x40, 0x08, 0x00, 0x00, 0x0F, 0x20, 0xE0,
                                      0x89, 0x83, 0x44, 0x08, 0x00, 0x00, 0x89, 0xA3, 0x48, 0x08, 0x00,
                                      0x00, 0x8D, 0x83, 0x80, 0x02, 0x00, 0x00, 0xFF, 0xE0};

    // vmclear [ebx + structure]; vmxoff; paging off; mov eax, [ebx + cr4]; mov cr4, eax; mov eax, [ebx + cr3]; mov cr3,
    // eax; EFER.LME on; paging on; jmp far [ebx + out]
    static const UINT8 way_back[] = {0x66, 0x0F, 0xC7, 0xB3, 0x08, 0x08, 0x00, 0x00, 0x0F, 0x01, 0xC4, 0x0F, 0x20, 0xC0,
                                     0x25, 0xFF, 0xFF, 0xFF, 0x7F, 0x0F, 0x22, 0xC0, 0x8B, 0x83, 0x1C, 0x08, 0x00, 0x00,
                                     0x0F, 0x22, 0xE0, 0x8B, 0x83, 0x18, 0x08, 0x00, 0x00, 0x0F, 0x22, 0xD8, 0xB9, 0x80,
                                     0x00, 0x00, 0xC0, 0x0F, 0x32, 0x80, 0xCC, 0x01, 0x0F, 0x30, 0x0F, 0x20, 0xC0, 0x0D,
                                     0x00, 0x00, 0x00, 0x80, 0x0F, 0x22, 0xC0, 0xFF, 0xAB, 0x38, 0x08, 0x00, 0x00};

    // mov rsp, [rbx + stack]; popfq; pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    static const UINT8 ends[] = {0x48, 0x8B, 0xA3, 0x10, 0x08, 0x00, 0x00, 0x9D, 0x41, 0x5F, 0x41,
                                 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

    UINT8* page = page_at(PAGE_NARROW_HOST);
    WORK* work = (WORK*)(page + STACK);

    copy(page, begins, sizeof(begins));
    copy(page + NARROW, narrow, sizeof(narrow));
    copy(page + TAKEN_OUT, taken_out, sizeof(taken_out));
    copy(page + WAY_BACK, way_back, sizeof(way_back));
    copy(page + WIDE, ends, sizeof(ends));

    // A code segment of 32 bits behind the task's, which has the last descriptor.
    DESCRIPTOR_TABLE table;
    _sgdt(&table);

    const UINT16 narrow_segment = (UINT16)(host->task_segment + 16);
    *(UINT64*)(table.Base + narrow_segment) = 0x00CF9B000000FFFFULL;
    table.Limit = (UINT16)(narrow_segment + 7);
    _lgdt(&table);

    const UINT32 directory = (UINT32)(UINT64)make_directory();
    const UINT32 narrow_cr4 = CR4_VMX | CR4_LARGE_PAGES;

    other_guest(host, PAGED, g_calls, sizeof(g_calls), 0);

    __vmx_vmwrite(VMCS_EXIT_CONTROLS, field(VMCS_EXIT_CONTROLS) & ~(UINT64)EXIT_HOST_LONG_MODE);
    __vmx_vmwrite(VMCS_HOST_SELECTOR + 2, narrow_segment);
    __vmx_vmwrite(VMCS_HOST_CR3, directory);
    __vmx_vmwrite(VMCS_HOST_CR4, narrow_cr4);
    __vmx_vmwrite(VMCS_HOST_RSP, (UINT64)work);
    __vmx_vmwrite(VMCS_HOST_RIP, (UINT64)page + TAKEN_OUT);

    // In long mode that host is refused.
    BOOLEAN right = __vmx_vmlaunch() == 1 && field(VMCS_INSTRUCTION_ERROR) == REFUSED_FOR_HOST;

    UINT64 structure = (UINT64)host->structure;
    UINT64 region = (UINT64)host->pages;

    *work = (WORK){
        .region = region,
        .structure = structure,
        .narrow_cr4 = narrow_cr4,
        .narrow_cr3 = directory,
        .data_segment = host->data_segment,
        .into = {(UINT32)((UINT64)page + NARROW), narrow_segment},
        .out = {(UINT32)((UINT64)page + WIDE), host->code_segment}
    };

    __vmx_vmclear(&structure);
    __vmx_off();
    ((VOID(EFIAPI*)(UINT8*))page)(page);
    right = right && __vmx_on(&region) == 0 && __vmx_vmptrld(&structure) == 0;

    right = right && work->seen_code_segment == narrow_segment && work->seen_cr4 == narrow_cr4
        && work->seen_stack == (UINT32)(UINT64)work && field(VMCS_EXIT_REASON) == REASON_VMCALL
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest;

    check(
        right,
        L"a hypervisor of 32 bits enters its guest and gets the processor back in its own mode, and is refused one of "
        L"64 bits"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    enum
    {
        EXTENDED = 7,
        WRITE_BACK = 6 << 3,
        FOR_USERS = 0x27,
        LEAF_FOR_USERS = 0x67,
    };

    (VOID) image;
    (VOID) loaded;

    VMX_HOST host;
    EFI_PHYSICAL_ADDRESS pages = 0;
    EFI_PHYSICAL_ADDRESS low = 0x9FFFF;

    if (!vmx_is_there() || !start_vmx(&host))
    {
        return;
    }

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, BLOCK_PAGES, &pages);
    boot->SetMem((VOID*)pages, BLOCK_PAGES * 0x1000, 0);
    g_block = (UINT8*)pages;
    make_identity((UINT64*)page_at(PAGE_EXTENDED), EXTENDED, EXTENDED | WRITE_BACK);
    make_identity((UINT64*)page_at(PAGE_LONG), FOR_USERS, LEAF_FOR_USERS);
    _disable();

    check_ring_3(&host);
    check_ports_of_ring_3(&host);

    if (boot->AllocatePages(AllocateMaxAddress, EfiLoaderCode, 1, &low) == EFI_SUCCESS)
    {
        g_low = (UINT8*)low;
        check_compatibility_mode(&host);

        if (has_unrestricted_guests())
        {
            check_real_mode(&host);
            check_virtual_8086(&host);
            check_task_switches(&host);
            check_protected_mode(&host);
            check_way_to_long_mode(&host);
            check_narrow_host(&host);
        }

        boot->FreePages(low, 1);
    }

    _enable();
    stop_vmx(&host);
    boot->FreePages(pages, BLOCK_PAGES);
}
