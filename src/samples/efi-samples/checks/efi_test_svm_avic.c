#include "svm_host.h"

// The virtual interrupt controller of an SVM guest (AVIC), held to the AMD64 Architecture Programmer's Manual, volume
// 2, 15.29: which registers the processor answers by itself and which come out before or after the access, the
// priorities, interrupts that wait in the backing page, their end, the interrupts processors send each other, and the
// doorbell.

enum
{
    APIC_ID = 0x20,
    APIC_VERSION = 0x30,
    APIC_TASK_PRIORITY = 0x80,
    APIC_ARBITRATION = 0x90,
    APIC_PROCESSOR_PRIORITY = 0xA0,
    APIC_END = 0xB0,
    APIC_REMOTE_READ = 0xC0,
    APIC_LOGICAL_ID = 0xD0,
    APIC_DESTINATION_FORMAT = 0xE0,
    APIC_SPURIOUS = 0xF0,
    APIC_IN_SERVICE = 0x100,
    APIC_TRIGGER_MODE = 0x180,
    APIC_REQUESTED = 0x200,
    APIC_ERROR = 0x280,
    APIC_COMMAND = 0x300,
    APIC_COMMAND_HIGH = 0x310,
    APIC_LOCAL_FIRST = 0x320,
    APIC_LOCAL_LAST = 0x370,
    APIC_TIMER_INITIAL = 0x380,
    APIC_TIMER_CURRENT = 0x390,
    APIC_TIMER_DIVIDE = 0x3E0,
    APIC_EXTENDED = 0x400,
};

// The interrupt the checks use, and where it is in the registers that have a bit for every vector.
enum
{
    VECTOR = 0x42,
    VECTOR_WORD = VECTOR / 32 * 0x10,
    VECTOR_BIT = 1U << (VECTOR % 32),
};

#define GUEST_APIC    0xFEE00000ULL
#define ENTRY_VALID   (1ULL << 63)
#define ENTRY_RUNNING (1ULL << 62)
#define LOGICAL_VALID (1U << 31)
#define WRITTEN       (1ULL << 32)
#define ALL_FLAT      0xFFFFFFFFU
#define ALL_CLUSTERS  0x0FFFFFFFU

static SVM_HOST g_host;

// The controllers of the guest's processors 0, which runs, and 1, and the tables of their identifiers.
static UINT8* g_own;
static UINT8* g_other;
static UINT64* g_physical;
static UINT32* g_logical;

static const UINT8 g_calls[] = {0x0F, 0x01, 0xD9};

// mov eax, [rsi]; vmmcall
static const UINT8 g_reads[] = {0x8B, 0x06, 0x0F, 0x01, 0xD9};

// mov [rsi], ecx; vmmcall
static const UINT8 g_writes[] = {0x89, 0x0E, 0x0F, 0x01, 0xD9};

// sti; nop; vmmcall
static const UINT8 g_opens[] = {0xFB, 0x90, 0x0F, 0x01, 0xD9};

static VOID prepare(SVM_HOST* host, const UINT8* code, UINTN size)
{
    UINT8* block = host->block;

    g_own = host->spare + 0x4000;
    g_other = host->spare + 0x5000;
    g_physical = (UINT64*)(host->spare + 0x6000);
    g_logical = (UINT32*)(host->spare + 0x7000);
    g_system->BootServices->SetMem(g_own, 0x4000, 0);
    put32(g_other, APIC_ID, 1U << 24);
    put32(g_own, APIC_DESTINATION_FORMAT, ALL_FLAT);
    g_physical[0] = (UINT64)g_own | ENTRY_VALID | ENTRY_RUNNING;
    g_physical[1] = (UINT64)g_other | ENTRY_VALID;

    svm_prepare(host, code, size);
    svm_own_interrupts(host);
    svm_handle(host, VECTOR, g_calls, sizeof(g_calls));
    svm_nest(host, (UINT64)host->spare);
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_AVIC);

    put64(block, VMCB_AVIC_BAR, GUEST_APIC);
    put64(block, VMCB_AVIC_PAGE, (UINT64)g_own);
    put64(block, VMCB_AVIC_LOGICAL, (UINT64)g_logical);
    put64(block, VMCB_AVIC_PHYSICAL, (UINT64)g_physical | 1);
}

static BOOLEAN has_vector(const UINT8* controller, UINT32 registers)
{
    return (get32(controller, registers + VECTOR_WORD) & VECTOR_BIT) != 0;
}

typedef enum
{
    ALLOWED,
    BEFORE,
    AFTER,
} ANSWER;

// Table 15-22. The registers the processor does something with have checks of their own.
static ANSWER answer_to(UINT32 offset, BOOLEAN write)
{
    if (offset >= APIC_EXTENDED || offset == APIC_ARBITRATION || offset == APIC_TIMER_CURRENT)
    {
        return BEFORE;
    }

    if (!write)
    {
        return ALLOWED;
    }

    if (offset == APIC_VERSION || offset == APIC_PROCESSOR_PRIORITY
        || (offset >= APIC_IN_SERVICE && offset < APIC_ERROR))
    {
        return BEFORE;
    }

    if (offset == APIC_ID || (offset >= APIC_REMOTE_READ && offset <= APIC_SPURIOUS) || offset == APIC_ERROR
        || (offset >= APIC_LOCAL_FIRST && offset <= APIC_TIMER_INITIAL) || offset == APIC_TIMER_DIVIDE)
    {
        return AFTER;
    }

    return ALLOWED;
}

static UINT64 time_of(SVM_HOST* host, const UINT8* code, UINTN size, UINT64 address)
{
    prepare(host, code, size);
    host->registers->rsi = address;
    host->registers->rcx = 0;

    const UINT64 begin = __rdtsc();
    const UINT64 exit = svm_run(host);
    const UINT64 passed = __rdtsc() - begin;

    return exit == EXIT_VMMCALL ? passed : 0;
}

static VOID check_time(SVM_HOST* host)
{
    const EFI_EVENT timer = begin_time();
    const UINT64 none = time_of(host, g_calls, sizeof(g_calls), 0);
    const UINT64 usual = time_of(host, g_writes, sizeof(g_writes), (UINT64)g_other + APIC_TASK_PRIORITY);
    const UINT64 acts = time_of(host, g_writes, sizeof(g_writes), GUEST_APIC + APIC_TASK_PRIORITY);

    g_system->BootServices->CloseEvent(timer);

    check(
        none != 0 && usual > none && acts == usual,
        L"a write the processor does something with takes the time of one instruction"
    );
}

// 15.29.3.1, 15.29.9.2
static VOID check_registers(SVM_HOST* host)
{
    const UINT32 value = 0x5A000000;
    const UINT8* block = host->block;
    BOOLEAN reads = TRUE;
    BOOLEAN writes = TRUE;

    for (UINT32 offset = 0; offset < 0x500; offset += 0x10)
    {
        const BOOLEAN acts = offset == APIC_TASK_PRIORITY || offset == APIC_END || offset == APIC_COMMAND;
        const BOOLEAN keeps = offset == APIC_PROCESSOR_PRIORITY || (offset >= APIC_IN_SERVICE && offset < APIC_ERROR);
        const ANSWER reading = answer_to(offset, FALSE);

        prepare(host, g_reads, sizeof(g_reads));
        put32(g_own, offset, keeps ? 0 : value);
        host->registers->rsi = GUEST_APIC + offset;

        UINT64 exit = svm_run(host);

        const BOOLEAN read = reading == ALLOWED
            ? exit == EXIT_VMMCALL && get64(block, VMCB_RAX) == get32(g_own, offset)
            : exit == EXIT_AVIC_NOT_ACCELERATED && get64(block, VMCB_EXIT_INFO_1) == offset && svm_left_at(host, 0, 0);

        BOOLEAN written = TRUE;

        if (!acts)
        {
            const ANSWER writing = answer_to(offset, TRUE);

            prepare(host, g_writes, sizeof(g_writes));

            const UINT32 before = get32(g_own, offset);

            host->registers->rsi = GUEST_APIC + offset;
            host->registers->rcx = value;
            exit = svm_run(host);
            written = get32(g_own, offset) == (writing == BEFORE ? before : value);

            written = written
                && (writing == ALLOWED
                        ? exit == EXIT_VMMCALL
                        : exit == EXIT_AVIC_NOT_ACCELERATED && get64(block, VMCB_EXIT_INFO_1) == (WRITTEN | offset)
                            && get64(block, VMCB_RIP) == (UINT64)host->code + (writing == BEFORE ? 0 : 2));
        }

        if (!read || !written)
        {
            print(L"      the register at ");
            print_hex(offset);
            print(read ? L" written\r\n" : L" read\r\n");
        }

        reads = reads && read;
        writes = writes && written;
    }

    check(
        reads, L"the guest reads its controller in the backing page, but for the registers the hypervisor has to give"
    );

    check(
        writes,
        L"a write goes to the backing page, and comes out behind it or, where the register is not to be written, "
        L"before it"
    );

    // The nested tables say whether the guest may, not where the page is.
    prepare(host, g_reads, sizeof(g_reads));
    put32(g_own, APIC_ID, value);

    UINT64* entry = svm_nest(host, GUEST_APIC);

    host->registers->rsi = GUEST_APIC + APIC_ID;

    const BOOLEAN there = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == value;

    *entry = 0;
    put32(host->block, VMCB_TLB_CONTROL, 3);
    put64(host->block, VMCB_RIP, (UINT64)host->code);

    svm_check(
        host,
        there && svm_run(host) == EXIT_NESTED_PAGE_FAULT && get64(block, VMCB_EXIT_INFO_2) == GUEST_APIC + APIC_ID,
        L"the page of the controller has to be allowed by the nested tables"
    );
}

// 15.29.3.1, 15.29.8.3
static VOID check_priorities(SVM_HOST* host)
{
    UINT8* block = host->block;

    // mov [rsi], ecx; mov rax, cr8; mov ecx, 5; mov cr8, rcx; mov ebx, [rsi]; mov edx, [rsi + 0x20]; vmmcall
    static const UINT8 priorities[] = {0x89, 0x0E, 0x44, 0x0F, 0x20, 0xC0, 0xB9, 0x05, 0x00, 0x00, 0x00, 0x44,
                                       0x0F, 0x22, 0xC1, 0x8B, 0x1E, 0x8B, 0x56, 0x20, 0x0F, 0x01, 0xD9};

    prepare(host, priorities, sizeof(priorities));
    host->registers->rsi = GUEST_APIC + APIC_TASK_PRIORITY;
    host->registers->rcx = 0x37;

    svm_check(
        host,
        svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 3 && host->registers->rbx == 0x50
            && host->registers->rdx == 0x50 && (get32(block, VMCB_VIRTUAL_INTERRUPT) & 0xFF) == 5 && __readcr8() == 0,
        L"the task priority of the controller, CR8 and the control block's are one, and the processor priority follows"
    );

    // The interrupt of the control block is not looked at.
    prepare(host, g_opens, sizeof(g_opens));

    put32(
        block,
        VMCB_VIRTUAL_INTERRUPT,
        VIRTUAL_AVIC | VIRTUAL_INTERRUPT | VIRTUAL_IGNORES_PRIORITY | 15 * VIRTUAL_PRIORITY
    );

    put32(block, VMCB_VIRTUAL_VECTOR, VECTOR);

    const BOOLEAN ignored = svm_run(host) == EXIT_VMMCALL && svm_left_at(host, 2, 3);

    prepare(host, g_opens, sizeof(g_opens));
    put32(g_own, APIC_REQUESTED + VECTOR_WORD, VECTOR_BIT);

    const BOOLEAN taken = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->handlers
        && !has_vector(g_own, APIC_REQUESTED) && has_vector(g_own, APIC_IN_SERVICE)
        && get32(g_own, APIC_PROCESSOR_PRIORITY) == (VECTOR & 0xF0);

    prepare(host, g_opens, sizeof(g_opens));

    put32(g_own, APIC_REQUESTED + VECTOR_WORD, VECTOR_BIT);
    put32(g_own, APIC_TASK_PRIORITY, VECTOR & 0xF0);
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_AVIC | VECTOR >> 4);

    const BOOLEAN held = svm_run(host) == EXIT_VMMCALL && svm_left_at(host, 2, 3) && has_vector(g_own, APIC_REQUESTED);

    svm_check(
        host,
        ignored && taken && held,
        L"an interrupt that waits in the backing page is delivered when flag and priority let it, and is in service "
        L"then"
    );

    // mov eax, [rsi + 0x70]; mov dword ptr [rsi], 0; mov ebx, [rsi + 0x70]; vmmcall
    static const UINT8 ends[] = {
        0x8B, 0x46, 0x70, 0xC7, 0x06, 0x00, 0x00, 0x00, 0x00, 0x8B, 0x5E, 0x70, 0x0F, 0x01, 0xD9
    };

    prepare(host, ends, sizeof(ends));
    put32(g_own, APIC_IN_SERVICE + VECTOR_WORD, VECTOR_BIT);
    host->registers->rsi = GUEST_APIC + APIC_END;

    const BOOLEAN edge = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == VECTOR_BIT
        && host->registers->rbx == 0 && get32(g_own, APIC_PROCESSOR_PRIORITY) == 0;

    prepare(host, ends, sizeof(ends));
    put32(g_own, APIC_IN_SERVICE + VECTOR_WORD, VECTOR_BIT);
    put32(g_own, APIC_TRIGGER_MODE + VECTOR_WORD, VECTOR_BIT);
    host->registers->rsi = GUEST_APIC + APIC_END;

    svm_check(
        host,
        edge && svm_run(host) == EXIT_AVIC_NOT_ACCELERATED && get64(block, VMCB_EXIT_INFO_1) == (WRITTEN | APIC_END)
            && (get64(block, VMCB_EXIT_INFO_2) & 0xFF) == VECTOR && get64(block, VMCB_RIP) == (UINT64)host->code + 9,
        L"the end of an interrupt is the processor's to do, and for one that is triggered by a level the hypervisor's"
    );
}

// 15.29.6.1, 15.29.9.1
static VOID check_commands(SVM_HOST* host)
{
    enum
    {
        NOT_THERE = 5,
        DONE = -1,
    };

    enum
    {
        LOGICAL = 0x800,
        MESSAGE_NMI = 0x400,
        LEVEL = 0xC000,
        TO_ALL = 0x80000,
        TO_OTHERS = 0xC0000,
        WRONG_TYPE = 0,
        NOT_RUNNING = 1,
        WRONG_TARGET = 2,
    };

    static const struct
    {
        const CHAR16* what;
        UINT32 command;
        UINT32 format;
        UINT8 destination;
        BOOLEAN runs;
        INT32 cause;
        UINT32 index;
        BOOLEAN own;
        BOOLEAN other;
    } commands[] = {
        {L"an NMI", MESSAGE_NMI, ALL_FLAT, 1, TRUE, WRONG_TYPE, 0, FALSE, FALSE},
        {L"a level", LEVEL, ALL_FLAT, 1, TRUE, WRONG_TYPE, 0, FALSE, FALSE},
        {L"one that runs", 0, ALL_FLAT, 1, TRUE, DONE, 0, FALSE, TRUE},
        {L"one that does not run", 0, ALL_FLAT, 1, FALSE, NOT_RUNNING, 1, FALSE, TRUE},
        {L"one that is not there", 0, ALL_FLAT, NOT_THERE, TRUE, WRONG_TARGET, NOT_THERE, FALSE, FALSE},
        {L"the broadcast", 0, ALL_FLAT, 0xFF, TRUE, DONE, 0, TRUE, TRUE},
        {L"all", TO_ALL, ALL_FLAT, 0, TRUE, DONE, 0, TRUE, TRUE},
        {L"the others", TO_OTHERS, ALL_FLAT, 0, FALSE, NOT_RUNNING, 1, FALSE, TRUE},
        {L"a logical one", LOGICAL, ALL_FLAT, 1 << 3, TRUE, DONE, 0, FALSE, TRUE},
        {L"two logical ones", LOGICAL, ALL_FLAT, 1 << 3 | 1 << 2, TRUE, DONE, 0, TRUE, TRUE},
        {L"a logical one that is not there", LOGICAL, ALL_FLAT, 1 << 6, TRUE, WRONG_TARGET, 6, FALSE, FALSE},
        {L"one of a cluster", LOGICAL, ALL_CLUSTERS, 0x21, TRUE, DONE, 0, FALSE, TRUE},
    };

    UINT8* block = host->block;

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i)
    {
        prepare(host, g_writes, sizeof(g_writes));

        g_logical[2] = LOGICAL_VALID | 0;
        g_logical[3] = LOGICAL_VALID | 1;
        g_logical[2 * 4] = LOGICAL_VALID | 1;

        g_physical[1] |= commands[i].runs ? ENTRY_RUNNING : 0;
        put32(g_own, APIC_DESTINATION_FORMAT, commands[i].format);
        put32(g_own, APIC_COMMAND_HIGH, (UINT32)commands[i].destination << 24);
        host->registers->rsi = GUEST_APIC + APIC_COMMAND;
        host->registers->rcx = commands[i].command | VECTOR;

        const UINT64 exit = svm_run(host);

        const BOOLEAN told = commands[i].cause == DONE
            ? exit == EXIT_VMMCALL
            : exit == EXIT_AVIC_INCOMPLETE && get64(block, VMCB_RIP) == (UINT64)host->code + 2
                && get64(block, VMCB_EXIT_INFO_1)
                    == ((UINT64)commands[i].destination << 56 | commands[i].command | VECTOR)
                && get64(block, VMCB_EXIT_INFO_2) >> 32 == (UINT64)commands[i].cause
                && (commands[i].cause == WRONG_TYPE || (get64(block, VMCB_EXIT_INFO_2) & 0xFF) == commands[i].index);

        if (!told || has_vector(g_own, APIC_REQUESTED) != commands[i].own
            || has_vector(g_other, APIC_REQUESTED) != commands[i].other)
        {
            fine = FALSE;

            print(L"      ");
            print(commands[i].what);
            print(L": ");

            print_hex(exit);
            print(L", info 2 ");
            print_hex(get64(block, VMCB_EXIT_INFO_2));
            print(L"\r\n");
        }
    }

    check(
        fine,
        L"an interrupt for the guest's processors is requested in their pages, and comes out where one does not run or "
        L"is none"
    );

    // mov [rsi], ecx; sti; nop; vmmcall
    static const UINT8 sends[] = {0x89, 0x0E, 0xFB, 0x90, 0x0F, 0x01, 0xD9};
    prepare(host, sends, sizeof(sends));
    host->registers->rsi = GUEST_APIC + APIC_COMMAND;
    host->registers->rcx = 0x40000 | VECTOR;

    svm_check(
        host,
        svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->handlers
            && has_vector(g_own, APIC_IN_SERVICE),
        L"an interrupt the guest sends itself is taken without the hypervisor"
    );
}

// 15.29.4.3, 15.29.8.2
static VOID check_doorbell(SVM_HOST* host)
{
    static const UINT8 rdmsr[] = {0x0F, 0x32};
    UINT8* block = host->block;

    // bts dword ptr [rsi], 2; sti; nop; mov ecx, 0xC001011B; xor edx, edx; wrmsr; nop; vmmcall
    static const UINT8 rings[] = {
        0x0F, 0xBA, 0x2E, 0x02, 0xFB, 0x90, 0xB9, 0x1B, 0x01, 0x01, 0xC0, 0x33, 0xD2, 0x0F, 0x30, 0x90, 0x0F, 0x01, 0xD9
    };

    prepare(host, rings, sizeof(rings));
    host->registers->rsi = (UINT64)g_own + APIC_REQUESTED + VECTOR_WORD;
    put64(block, VMCB_RAX, LOCAL_APIC[APIC_ID / 4] >> 24);

    const BOOLEAN seen = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->handlers;

    svm_check(
        host,
        seen && raised_by(rdmsr, sizeof(rdmsr), MSR_DOORBELL, 0) == 13 && msr_refuses(MSR_DOORBELL, 0x100),
        L"the doorbell makes the processor look at the guest's interrupts again, and can only be written"
    );

    int sizes[4] = {0, 0, 0, 0};
    __cpuid(sizes, 0x80000008);

    const UINTN width = sizes[0] & 0xFF;
    static const UINTN pointers[] = {VMCB_AVIC_PAGE, VMCB_AVIC_LOGICAL, VMCB_AVIC_PHYSICAL};
    BOOLEAN refused = TRUE;

    for (UINTN i = 0; width < 52 && i < sizeof(pointers) / sizeof(pointers[0]); ++i)
    {
        prepare(host, g_calls, sizeof(g_calls));
        put64(block, pointers[i], 1ULL << width);
        refused = refused && svm_run(host) == EXIT_INVALID;
    }

    svm_check(host, refused, L"a guest whose controller is where the processor has no memory is not entered");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    if (!has_svm())
    {
        check_without_svm();
        return;
    }

    if (!svm_open(&g_host))
    {
        return;
    }

    check((g_host.features & SVM_AVIC) != 0, L"the processor has a virtual interrupt controller for its guests");
    check_registers(&g_host);
    check_time(&g_host);
    check_priorities(&g_host);
    check_commands(&g_host);
    check_doorbell(&g_host);
    svm_close(&g_host);
}
