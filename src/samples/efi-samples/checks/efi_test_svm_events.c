#include "svm_host.h"

// The events of an SVM guest, held to the manual: the exceptions its hypervisor asks for, what an exit says of the
// event whose delivery it broke off, the events a hypervisor hands in, virtual interrupts, the machine's interrupts,
// the global interrupt flag and task switches. The numbers in the comments are sections of the AMD64 Architecture
// Programmer's Manual, volume 2.

#define FLAG_TRAP      0x100U
#define FLAG_INTERRUPT 0x200U
#define FLAG_RESUME    0x10000U
#define FLAG_NESTED    0x4000U

#define NOWHERE        0x7000000000ULL
#define NO_ADDRESS     (1ULL << 47)

enum
{
    IPI_SELF = 0x40000,
    IPI_ASSERT = 0x4000,
    IPI_NMI = 0x400,
    MACHINE_VECTOR = 0x70,

    APIC_TIMER = 0x320 / 4,
    APIC_TIMER_COUNT = 0x380 / 4,
    APIC_MASKED = 0x10000,
    APIC_PERIODIC = 0x20000,
};

static SVM_HOST g_host;

typedef struct
{
    const CHAR16* what;
    UINT8 code[16];
    UINT8 vector;

    // The place the guest is left at, and the length of the instruction there, where the exit says what follows it.
    UINT8 place;
    UINT8 length;
    BOOLEAN has_error;
    UINT32 error;
    UINT32 flags;
    UINT64 cr0;
} EXCEPTION;

// 15.12
static VOID check_exceptions(SVM_HOST* host)
{
    static const EXCEPTION exceptions[] = {
        {L"a division by zero", {0x33, 0xC9, 0xF7, 0xF1}, 0, 2, 0, FALSE, 0, 0, 0},
        {L"a single step", {0x90, 0x90, 0x90}, 1, 1, 0, FALSE, 0, FLAG_TRAP, 0},
        {L"INT3", {0x90, 0xCC, 0x90}, 3, 1, 1, FALSE, 0, 0, 0},
        {L"UD2", {0x0F, 0x0B}, 6, 0, 0, FALSE, 0, 0, 0},
        {L"FNOP with CR0.TS", {0xD9, 0xD0}, 7, 0, 0, FALSE, 0, 0, 8},
        {L"MOV of 16 to CR8", {0xB8, 0x10, 0x00, 0x00, 0x00, 0x44, 0x0F, 0x22, 0xC0}, 13, 5, 0, TRUE, 0, 0, 0},
        // fldcw word ptr [rsi]; fld1; fldz; fdivp st(1), st; fwait
        {
            L"FWAIT behind a division by zero",
            {0xD9, 0x2E, 0xD9, 0xE8, 0xD9, 0xEE, 0xDE, 0xF9, 0x9B},
            16,
            8,
            0,
            FALSE,
            0,
            0,
            0x20,
        },
    };

    static const UINT8 fninit[] = {0xDB, 0xE3};
    UINT8* block = host->block;

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(exceptions) / sizeof(exceptions[0]); ++i)
    {
        const EXCEPTION* one = &exceptions[i];
        svm_prepare(host, one->code, sizeof(one->code));
        svm_intercept(host, EXIT_EXCEPTION + one->vector);
        put64(block, VMCB_RFLAGS, 2 | one->flags);
        put64(block, VMCB_CR0, get64(block, VMCB_CR0) | one->cr0);
        put16(host->spare, 0, 0x37B);
        host->registers->rsi = (UINT64)host->spare;

        const UINT64 exit = svm_run(host);

        if (exit != EXIT_EXCEPTION + (UINT64)one->vector || !svm_left_at(host, one->place, one->length)
            || get32(block, VMCB_EXIT_EVENT) != 0 || (one->has_error && get64(block, VMCB_EXIT_INFO_1) != one->error)
            || (one->vector == 1 && (get64(block, VMCB_DR6) & 0x4000) == 0))
        {
            fine = FALSE;

            print(L"      ");
            print(one->what);
            print(L": ");

            print_hex(exit);
            print(L" at ");
            print_hex(get64(block, VMCB_RIP) - (UINT64)host->code);
            print(L"\r\n");
        }
    }

    check(
        fine, L"an exception the hypervisor asks for comes out by its vector, at its instruction, with its error code"
    );

    // 15.14.2: with CR0.NE clear the processor stands still for the old way of telling.
    ((VOID(EFIAPI*)(void))svm_function(host, fninit, sizeof(fninit)))();
    svm_prepare(host, exceptions[6].code, sizeof(exceptions[6].code));
    svm_intercept(host, EXIT_FERR_FREEZE);
    svm_intercept(host, EXIT_EXCEPTION + 16);
    put64(block, VMCB_CR0, get64(block, VMCB_CR0) & ~0x20ULL);
    host->registers->rsi = (UINT64)host->spare;

    const UINT64 frozen = svm_run(host);

    ((VOID(EFIAPI*)(void))svm_function(host, fninit, sizeof(fninit)))();

    svm_check(
        host,
        frozen == EXIT_FERR_FREEZE && get64(block, VMCB_RIP) == (UINT64)host->code + 8,
        L"without CR0.NE an exception of the x87 unit freezes the processor, which has an exit of its own"
    );

    // The address of a page fault is told, and CR2 has not been written yet; and so are the bytes of the instruction.
    // nop; mov byte ptr [rsi + rcx * 2 + 8], 0x5A
    static const UINT8 writes[] = {0x90, 0xC6, 0x44, 0x4E, 0x08, 0x5A};
    svm_prepare(host, writes, sizeof(writes));
    svm_intercept(host, EXIT_EXCEPTION + 14);
    put64(block, VMCB_CR2, 0x1111);
    host->registers->rsi = NOWHERE;
    host->registers->rcx = 1;

    svm_check(
        host,
        svm_run(host) == EXIT_EXCEPTION + 14 && svm_left_at(host, 1, 0) && get64(block, VMCB_EXIT_INFO_1) == 2
            && get64(block, VMCB_EXIT_INFO_2) == NOWHERE + 10 && get64(block, VMCB_CR2) == 0x1111
            && block[VMCB_FETCHED] >= 5 && same_bytes(block + VMCB_FETCHED + 1, writes + 1, 5),
        L"a page fault tells its error code, its address and the bytes of its instruction, and CR2 is as it was"
    );

    put64(block, VMCB_RIP, NOWHERE);

    svm_check(
        host,
        svm_run(host) == EXIT_EXCEPTION + 14 && get64(block, VMCB_RIP) == NOWHERE
            && get64(block, VMCB_EXIT_INFO_2) == NOWHERE && (get64(block, VMCB_EXIT_INFO_1) & ~0x10ULL) == 0
            && block[VMCB_FETCHED] == 0,
        L"a page fault of the fetch has no bytes to tell"
    );

    // 15.5.1: an instruction pointer that is no address is the guest's first exception.
    svm_prepare(host, writes, sizeof(writes));
    svm_intercept(host, EXIT_EXCEPTION + 13);
    put64(block, VMCB_RIP, 1ULL << 47);

    svm_check(
        host,
        svm_run(host) == EXIT_EXCEPTION + 13 && get64(block, VMCB_RIP) == 1ULL << 47
            && get64(block, VMCB_EXIT_INFO_1) == 0,
        L"a guest that is entered at an address that is none has a general protection fault there"
    );
}

// 13.1.1.2 and 15.12.2: a breakpoint on data is met by the instruction, and DR6 is written before the exit.
static VOID check_data_breakpoint(SVM_HOST* host)
{
    enum
    {
        ACCESS_OF_FOUR_BYTES = 0xF0402,
        CAUSES = 0xF00F,
        FIRST_BREAKPOINT = 1,
    };

    // mov ecx, [rsi]; nop
    static const UINT8 reads[] = {0x8B, 0x0E, 0x90};
    UINT8* block = host->block;

    svm_prepare(host, reads, sizeof(reads));
    svm_intercept(host, EXIT_EXCEPTION + 1);
    put64(block, VMCB_DR7, ACCESS_OF_FOUR_BYTES);
    put32(host->spare, 0, 0x11223344);

    host->registers->rsi = (UINT64)host->spare;
    __writedr(0, (UINT64)host->spare);

    const UINT64 exit = svm_run(host);

    __writedr(0, 0);

    svm_check(
        host,
        exit == EXIT_EXCEPTION + 1 && svm_left_at(host, sizeof(reads) - 1, 0) && host->registers->rcx == 0x11223344
            && (get64(block, VMCB_DR6) & CAUSES) == FIRST_BREAKPOINT,
        L"a breakpoint on data comes out behind the instruction that has read it, with DR6 saying which"
    );
}

static UINT64 event(UINT32 kind, UINT32 vector)
{
    return EVENT_VALID | kind | vector;
}

static UINT64 event_with_error(UINT32 vector, UINT64 error)
{
    return event(EVENT_EXCEPTION | EVENT_HAS_ERROR, vector) | error << 32;
}

// The error code of a fault at the gate of an event: the vector, and whether the event came from outside (8.4.1): an
// interrupt does, and INT n does not. For an exception the manual leaves it open.
static BOOLEAN is_gate_error(UINT64 error, UINT64 what)
{
    enum
    {
        EVENT_KINDS = 7U << 8,
        FROM_OUTSIDE = 1,
    };

    const UINT64 kind = what & EVENT_KINDS;
    const UINT64 gate = (what & 0xFF) * 8 + 2;

    if (kind == EVENT_EXCEPTION)
    {
        return (error & ~(UINT64)FROM_OUTSIDE) == gate;
    }

    return error == (kind == EVENT_SOFTWARE ? gate : gate | FROM_OUTSIDE);
}

// 15.7.2 and 15.12: exceptions in the delivery of others, each asked for before the two are made one.
static VOID check_deliveries(SVM_HOST* host)
{
    static const UINT8 invalid[] = {0x0F, 0x0B};
    static const UINT8 calls[] = {0xCD, 0x81};
    UINT8* block = host->block;

    // Without a table UD2 becomes a general protection fault, that a double fault, and that a shutdown.
    svm_prepare(host, invalid, sizeof(invalid));
    put_segment(block, VMCB_IDTR, 0, 0, 0, 0);
    svm_intercept(host, EXIT_EXCEPTION + 13);

    const BOOLEAN second = svm_run(host) == EXIT_EXCEPTION + 13
        && is_gate_error(get64(block, VMCB_EXIT_INFO_1), event(EVENT_EXCEPTION, 6))
        && get64(block, VMCB_EXIT_EVENT) == event(EVENT_EXCEPTION, 6) && svm_left_at(host, 0, 0);

    svm_let_through(host, EXIT_EXCEPTION + 13);
    svm_intercept(host, EXIT_EXCEPTION + 8);

    const BOOLEAN both = svm_run(host) == EXIT_EXCEPTION + 8
        && get32(block, VMCB_EXIT_EVENT) == event(EVENT_EXCEPTION | EVENT_HAS_ERROR, 13)
        && is_gate_error(get32(block, VMCB_EXIT_EVENT + 4), event(EVENT_EXCEPTION, 6));

    svm_let_through(host, EXIT_EXCEPTION + 8);

    svm_check(
        host,
        second && both && svm_run(host) == EXIT_SHUTDOWN,
        L"an exception in the delivery of another comes out with the first, and unasked they end in a double fault and "
        L"a shutdown"
    );

    svm_prepare(host, calls, sizeof(calls));
    svm_own_interrupts(host);
    svm_intercept(host, EXIT_EXCEPTION + 11);
    svm_intercept(host, EXIT_EXCEPTION + 13);
    host->interrupt_table[0x81 * 16 + 2] = (UINT8)host->code_segment;
    host->interrupt_table[0x81 * 16 + 5] = 0x0E;

    svm_check(
        host,
        svm_run(host) == EXIT_EXCEPTION + 11 && get64(block, VMCB_EXIT_INFO_1) == 0x81 * 8 + 2
            && get64(block, VMCB_EXIT_EVENT) == event(EVENT_SOFTWARE, 0x81) && svm_left_at(host, 0, 0),
        L"an INT n through a gate that is not present comes out as the segment that is not, with the INT n as the event"
    );
}

// pop rax; vmmcall
static const UINT8 g_tells[] = {0x58, 0x0F, 0x01, 0xD9};

// 15.20
static VOID check_injection(SVM_HOST* host)
{
    static const struct
    {
        const CHAR16* what;
        UINT32 kind;
        UINT32 vector;
        UINT32 error;
        UINT8 handler;

        // How far behind the place the guest is entered at the handler returns to.
        UINT8 behind;
    } events[] = {
        {L"an interrupt", EVENT_INTERRUPT, 0x40, 0, 0x40, 0},
        {L"an NMI, whose vector is not looked at", EVENT_NMI, 0x55, 0, 2, 0},
        {L"an exception", EVENT_EXCEPTION, 6, 0, 6, 0},
        {L"an exception with an error code", EVENT_EXCEPTION | EVENT_HAS_ERROR, 13, 0x1234, 13, 0},
        {L"an exception with an error code of 32 bits", EVENT_EXCEPTION | EVENT_HAS_ERROR, 14, 0x80000007, 14, 0},
        {L"an INT n", EVENT_SOFTWARE, 0x81, 0, 0x81, 2},
        {L"an INT3", EVENT_EXCEPTION, 3, 0, 3, 1},
    };

    static const UINT8 stops[] = {0x0F, 0x0B, 0x0F, 0x0B};
    UINT8* block = host->block;

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(events) / sizeof(events[0]); ++i)
    {
        svm_prepare(host, stops, sizeof(stops));
        svm_own_interrupts(host);
        svm_handle(host, events[i].handler, g_tells, sizeof(g_tells));

        // Neither the interrupt flag nor an intercept of the vector is in the way of an event that is handed in.
        svm_intercept(host, EXIT_NMI);
        svm_intercept(host, EXIT_SOFTWARE_INTERRUPT);

        if (events[i].vector < 32 && events[i].kind != EVENT_NMI)
        {
            svm_intercept(host, EXIT_EXCEPTION + events[i].vector);
        }

        put64(block, VMCB_EVENT, event(events[i].kind, events[i].vector) | (UINT64)events[i].error << 32);
        put64(block, VMCB_NEXT_RIP, (UINT64)host->code + events[i].behind);

        const UINT64 exit = svm_run(host);
        const UINT64 pushed = events[i].error != 0 ? events[i].error : (UINT64)host->code + events[i].behind;

        if (exit != EXIT_VMMCALL || get64(block, VMCB_RAX) != pushed
            || get64(block, VMCB_RIP) != (UINT64)host->handlers + 1 || (get32(block, VMCB_EVENT) & EVENT_VALID) != 0
            || get32(block, VMCB_EXIT_EVENT) != 0)
        {
            fine = FALSE;

            print(L"      ");
            print(events[i].what);
            print(L": ");

            print_hex(exit);
            print(L", pushed ");
            print_hex(get64(block, VMCB_RAX));
            print(L"\r\n");
        }
    }

    check(
        fine, L"an event that is handed in is delivered before the first instruction, whatever is masked or asked for"
    );

    // What happens on the way of one is asked for, and the exit has the event that did not arrive.
    svm_prepare(host, stops, sizeof(stops));
    svm_own_interrupts(host);
    svm_intercept(host, EXIT_EXCEPTION + 13);
    put64(block, VMCB_EVENT, event_with_error(14, 7));

    svm_check(
        host,
        svm_run(host) == EXIT_EXCEPTION + 13
            && is_gate_error(get64(block, VMCB_EXIT_INFO_1), event(EVENT_EXCEPTION, 14))
            && get64(block, VMCB_EXIT_EVENT) == event_with_error(14, 7)
            && (get32(block, VMCB_EVENT) & EVENT_VALID) == 0,
        L"an event that is handed in and does not arrive is what the exit was in the delivery of, with its error code"
    );

    // The privilege level of the gate is looked at for an INT n and for an INT3, and not for others.
    static const struct
    {
        UINT32 kind;
        UINT32 vector;
        UINT64 exit;
    } gates[] = {
        {EVENT_EXCEPTION, 3, EXIT_EXCEPTION + 13},
        {EVENT_SOFTWARE, 3, EXIT_EXCEPTION + 13},
        {EVENT_EXCEPTION, 6, EXIT_EXCEPTION + 11},
        {EVENT_INTERRUPT, 0x40, EXIT_EXCEPTION + 11},
    };

    fine = TRUE;

    for (UINTN i = 0; i < sizeof(gates) / sizeof(gates[0]); ++i)
    {
        svm_prepare(host, stops, sizeof(stops));
        svm_own_interrupts(host);
        svm_in_ring_3(host);
        svm_intercept(host, EXIT_EXCEPTION + 11);
        svm_intercept(host, EXIT_EXCEPTION + 13);
        svm_handle(host, gates[i].vector, g_tells, sizeof(g_tells));
        host->interrupt_table[gates[i].vector * 16 + 5] &= 0x7F;
        put64(block, VMCB_EVENT, event(gates[i].kind, gates[i].vector));
        put64(block, VMCB_NEXT_RIP, (UINT64)host->code);

        const UINT64 exit = svm_run(host);

        const UINT64 handed_in = event(gates[i].kind, gates[i].vector);

        fine = fine && exit == gates[i].exit && is_gate_error(get64(block, VMCB_EXIT_INFO_1), handed_in)
            && get64(block, VMCB_EXIT_EVENT) == handed_in;
    }

    svm_check(
        host,
        fine,
        L"the privilege level of a gate counts for an INT n and an INT3 that are handed in, and for nothing else"
    );
}

// The guest is handed an event whose gate is not present, and has a handler for the exception that makes. Its stack is
// in the middle of a page.
static VOID hand_in_through_absent_gate(SVM_HOST* host, UINT64 what, UINT64 stack)
{
    static const UINT8 stops[] = {0x0F, 0x0B};
    const UINT32 vector = what & 0xFF;

    svm_prepare(host, stops, sizeof(stops));
    svm_own_interrupts(host);
    svm_handle(host, 11, g_tells, sizeof(g_tells));
    svm_handle(host, vector, g_tells, sizeof(g_tells));
    host->interrupt_table[vector * 16 + 5] &= 0x7F;

    put64(host->block, VMCB_RSP, stack);
    put64(host->block, VMCB_EVENT, what);
    put64(host->block, VMCB_NEXT_RIP, (UINT64)host->code);
}

// Whether the guest is in its first handler, which has taken its exception's error code from the stack.
static BOOLEAN is_handled_with_error(SVM_HOST* host, UINT64 stack)
{
    return get64(host->block, VMCB_EXIT_CODE) == EXIT_VMMCALL
        && get64(host->block, VMCB_RIP) == (UINT64)host->handlers + 1
        && get64(host->block, VMCB_RSP) == stack - 5 * sizeof(UINT64);
}

// 15.7.3, 15.20: an exception on the way of an event that is handed in is the guest's own.
static VOID check_exceptions_of_injection(SVM_HOST* host)
{
    static const UINT8 stops[] = {0x0F, 0x0B};
    const UINT64 events[] = {event(EVENT_EXCEPTION, 6), event(EVENT_INTERRUPT, 0x40), event(EVENT_SOFTWARE, 0x40)};
    UINT8* block = host->block;
    const UINT64 stack = (UINT64)host->spare + 0x5800;

    BOOLEAN handled = TRUE;

    for (UINTN i = 0; i < sizeof(events) / sizeof(events[0]); ++i)
    {
        hand_in_through_absent_gate(host, events[i], stack);
        svm_run(host);

        handled = handled && is_handled_with_error(host, stack) && is_gate_error(get64(block, VMCB_RAX), events[i]);
    }

    // An exception that cannot be delivered becomes a double fault.
    svm_prepare(host, stops, sizeof(stops));
    svm_own_interrupts(host);
    svm_handle(host, 8, g_tells, sizeof(g_tells));
    put64(block, VMCB_RSP, stack);
    put64(block, VMCB_EVENT, event(EVENT_EXCEPTION, 0));
    svm_run(host);
    handled = handled && is_handled_with_error(host, stack) && get64(block, VMCB_RAX) == 0;

    // The gate of an interrupt has the first stack of the task state segment, and there is no memory.
    UINT8* task = host->spare + 0x6000;

    svm_prepare(host, stops, sizeof(stops));
    svm_own_interrupts(host);
    svm_handle(host, 14, g_tells, sizeof(g_tells));
    svm_handle(host, 0x40, g_tells, sizeof(g_tells));
    host->interrupt_table[0x40 * 16 + 4] = 1;

    put64(task, 0x24, NOWHERE);
    put64(block, VMCB_RSP, stack);
    put64(block, VMCB_EVENT, event(EVENT_INTERRUPT, 0x40));

    // The task register is not VMRUN's to load.
    __svm_vmsave((UINTN)host->spare);
    __svm_vmsave((UINTN)block);
    put_segment(block, VMCB_TR, 0x28, 0x8B, 0x67, (UINT64)task);
    __svm_vmload((UINTN)block);
    svm_run(host);
    __svm_vmload((UINTN)host->spare);

    handled = handled && is_handled_with_error(host, stack) && get64(block, VMCB_RAX) == 2
        && get64(block, VMCB_CR2) == NOWHERE - 8;

    svm_check(
        host,
        handled,
        L"an exception on the way of an event that is handed in comes to the guest's handler with its error code"
    );

    // The exception cannot be delivered for a page the nested tables do not have. The hypervisor puts the page there,
    // and hands in what the exit names.
    BOOLEAN named = TRUE;

    for (UINTN i = 0; i < sizeof(events) / sizeof(events[0]); ++i)
    {
        hand_in_through_absent_gate(host, events[i], stack);

        UINT64* entry = svm_nest(host, stack);
        const UINT64 mapped = *entry;

        *entry = 0;

        named = named && svm_run(host) == EXIT_NESTED_PAGE_FAULT
            && get32(block, VMCB_EXIT_EVENT) == event(EVENT_EXCEPTION | EVENT_HAS_ERROR, 11)
            && is_gate_error(get32(block, VMCB_EXIT_EVENT + 4), events[i]);

        *entry = mapped;
        put64(block, VMCB_EVENT, get64(block, VMCB_EXIT_EVENT));
        svm_run(host);
        named = named && is_handled_with_error(host, stack) && is_gate_error(get64(block, VMCB_RAX), events[i]);
    }

    svm_check(
        host, named, L"and an exit in the delivery of that exception names it, and not the event that was handed in"
    );
}

// A 32-bit guest runs INT 0x40, whose gate leads into a code segment that ends with the three bytes of its handler.
static UINT64 interrupt_into_short_segment(SVM_HOST* host, UINT32 offset)
{
    enum
    {
        SHORT_CODE = 0x30,
        CODE_32 = 0x409B,
        INTERRUPT_GATE_32 = 0x8E00,
    };

    static const UINT8 interrupts[] = {0xCD, 0x40};
    static const UINT8 calls[] = {0x0F, 0x01, 0xD9};

    svm_prepare(host, interrupts, sizeof(interrupts));
    svm_in_protected_mode(host);
    svm_own_interrupts(host);
    svm_intercept(host, EXIT_EXCEPTION + 13);
    g_system->BootServices->CopyMem(host->handlers, (VOID*)calls, sizeof(calls));
    put64(host->spare + 0x3000, SHORT_CODE, svm_descriptor_32((UINT64)host->handlers, sizeof(calls) - 1, CODE_32));
    put32(host->interrupt_table, 0x40 * 8, SHORT_CODE << 16 | offset);
    put32(host->interrupt_table, 0x40 * 8 + 4, INTERRUPT_GATE_32);

    return svm_run(host);
}

// 8.2.14: the gate leads to no address, or behind the end of the code segment.
static VOID check_handlers_out_of_reach(SVM_HOST* host)
{
    static const UINT8 invalid[] = {0x0F, 0x0B};
    UINT8* block = host->block;
    const UINT64 stack = (UINT64)host->spare + 0x5800;

    svm_prepare(host, invalid, sizeof(invalid));
    svm_own_interrupts(host);
    svm_handle(host, 13, g_tells, sizeof(g_tells));
    set_gate(host->interrupt_table, 6, (const UINT8*)NO_ADDRESS, host->code_segment);
    put64(block, VMCB_RSP, stack);
    svm_run(host);

    const BOOLEAN handled = is_handled_with_error(host, stack) && (get64(block, VMCB_RAX) & ~1ULL) == 0;

    set_gate(host->interrupt_table, 13, (const UINT8*)NO_ADDRESS, host->code_segment);
    put64(block, VMCB_RIP, (UINT64)host->code);

    svm_check(
        host,
        handled && svm_run(host) == EXIT_SHUTDOWN,
        L"a gate that leads to no canonical address is a general protection fault, and where that has such a gate too "
        L"a shutdown"
    );

    const BOOLEAN inside = interrupt_into_short_segment(host, 0) == EXIT_VMMCALL && get64(block, VMCB_RIP) == 0;

    svm_check(
        host,
        inside && interrupt_into_short_segment(host, 3) == EXIT_EXCEPTION + 13 && get64(block, VMCB_EXIT_INFO_1) == 0
            && get64(block, VMCB_EXIT_EVENT) == event(EVENT_SOFTWARE, 0x40) && svm_left_at(host, 0, 0),
        L"and so is a gate of a 32-bit guest that leads behind the end of its segment"
    );
}

typedef struct
{
    const CHAR16* what;
    UINT8 code[16];
    UINT32 control;
    UINT32 flags;
    UINT32 shadow;

    // Where the interrupt was taken, or -1 when the guest got to its VMMCALL without it.
    INT32 taken;
} VIRTUAL;

// 15.21.4, 15.21.5
static VOID check_virtual_interrupts(SVM_HOST* host)
{
    static const VIRTUAL cases[] = {
        {L"behind the shadow of STI", {0x90, 0xFB, 0x90, 0x90, 0x0F, 0x01, 0xD9}, 5 * VIRTUAL_PRIORITY, 0, 0, 3},
        {L"with the interrupt flag clear", {0x90, 0x0F, 0x01, 0xD9}, 5 * VIRTUAL_PRIORITY, 0, 0, -1},
        {L"at once", {0x90, 0x0F, 0x01, 0xD9}, 5 * VIRTUAL_PRIORITY, FLAG_INTERRUPT, 0, 0},
        {
            L"behind the shadow the guest is entered with",
            {0x90, 0x0F, 0x01, 0xD9},
            5 * VIRTUAL_PRIORITY,
            FLAG_INTERRUPT,
            1,
            1,
        },
        {L"with the task priority as high", {0x90, 0x0F, 0x01, 0xD9}, 5 * VIRTUAL_PRIORITY | 5, FLAG_INTERRUPT, 0, -1},
        {L"with the task priority one lower", {0x90, 0x0F, 0x01, 0xD9}, 5 * VIRTUAL_PRIORITY | 4, FLAG_INTERRUPT, 0, 0},
        {
            L"that ignores the task priority",
            {0x90, 0x0F, 0x01, 0xD9},
            5 * VIRTUAL_PRIORITY | VIRTUAL_IGNORES_PRIORITY | 15,
            FLAG_INTERRUPT,
            0,
            0,
        },
        {L"of priority 0", {0x90, 0x0F, 0x01, 0xD9}, 0, FLAG_INTERRUPT, 0, -1},
        // sti; hlt; vmmcall
        {L"that ends a HLT", {0xFB, 0xF4, 0x0F, 0x01, 0xD9}, 5 * VIRTUAL_PRIORITY, 0, 0, 2},
        // xor ecx, ecx; mov cr8, rcx; nop; vmmcall
        {
            L"when the guest lowers its task priority",
            {0x33, 0xC9, 0x44, 0x0F, 0x22, 0xC1, 0x90, 0x0F, 0x01, 0xD9},
            5 * VIRTUAL_PRIORITY | VIRTUAL_MASKING | 8,
            FLAG_INTERRUPT,
            0,
            6,
        },
    };

    UINT8* block = host->block;

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        svm_prepare(host, cases[i].code, sizeof(cases[i].code));
        svm_own_interrupts(host);
        svm_handle(host, 0x42, g_tells, sizeof(g_tells));
        put64(block, VMCB_RFLAGS, 2 | cases[i].flags);

        put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_INTERRUPT | cases[i].control);
        put32(block, VMCB_VIRTUAL_VECTOR, 0x42);
        put32(block, VMCB_INTERRUPT_STATE, cases[i].shadow);

        const UINT64 exit = svm_run(host);
        const BOOLEAN waits = (get32(block, VMCB_VIRTUAL_INTERRUPT) & VIRTUAL_INTERRUPT) != 0;
        const BOOLEAN taken = get64(block, VMCB_RIP) == (UINT64)host->handlers + 1;

        if (exit != EXIT_VMMCALL || taken != (cases[i].taken >= 0) || waits == taken
            || (taken && get64(block, VMCB_RAX) != (UINT64)host->code + (UINT64)cases[i].taken))
        {
            fine = FALSE;

            print(L"      one ");
            print(cases[i].what);
            print(L": ");

            print_hex(exit);
            print(L" at ");
            print_hex(get64(block, VMCB_RIP) - (UINT64)host->code);
            print(L", pushed ");
            print_hex(get64(block, VMCB_RAX) - (UINT64)host->code);
            print(L"\r\n");
        }
    }

    check(fine, L"a virtual interrupt comes when the flag, the shadow and the task priority let it, and is gone then");

    // 15.13.5: just before it is taken, with the interrupt still pending.
    svm_prepare(host, cases[0].code, sizeof(cases[0].code));
    svm_own_interrupts(host);
    svm_handle(host, 0x42, g_tells, sizeof(g_tells));
    svm_intercept(host, EXIT_VIRTUAL_INTERRUPT);
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_INTERRUPT | 5 * VIRTUAL_PRIORITY);
    put32(block, VMCB_VIRTUAL_VECTOR, 0x42);

    svm_check(
        host,
        svm_run(host) == EXIT_VIRTUAL_INTERRUPT && svm_left_at(host, 3, 0)
            && (get32(block, VMCB_VIRTUAL_INTERRUPT) & VIRTUAL_INTERRUPT) != 0 && get32(block, VMCB_EXIT_EVENT) == 0,
        L"the intercept of virtual interrupts comes where the interrupt would have, which stays pending"
    );

    // 15.21.2
    // mov rax, cr8; mov ecx, 5; mov cr8, rcx; vmmcall
    static const UINT8 priorities[] = {
        0x44, 0x0F, 0x20, 0xC0, 0xB9, 0x05, 0x00, 0x00, 0x00, 0x44, 0x0F, 0x22, 0xC1, 0x0F, 0x01, 0xD9
    };

    svm_prepare(host, priorities, sizeof(priorities));
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_MASKING | 9);

    const BOOLEAN own = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 9
        && (get32(block, VMCB_VIRTUAL_INTERRUPT) & 0xFF) == 5 && __readcr8() == 0;

    svm_prepare(host, priorities, sizeof(priorities));
    put32(block, VMCB_VIRTUAL_INTERRUPT, 9);

    const BOOLEAN shared = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0
        && (get32(block, VMCB_VIRTUAL_INTERRUPT) & 0xFF) == 5 && __readcr8() == 5;

    __writecr8(0);

    svm_check(
        host,
        own && shared,
        L"CR8 is the guest's own task priority where interrupts are virtual, and otherwise the machine's as well"
    );
}

static volatile UINT32 g_interrupts;
static volatile UINT32 g_nmis;
static volatile UINT32 g_breakpoints;

static VOID EFIAPI on_interrupt(UINT64* frame)
{
    (VOID) frame;
    ++g_interrupts;
    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID EFIAPI on_nmi(UINT64* frame)
{
    (VOID) frame;
    ++g_nmis;
}

static VOID EFIAPI on_breakpoint(UINT64* frame)
{
    ++g_breakpoints;
    frame[2] |= FLAG_RESUME;
}

static VOID send_to_self(UINT32 command)
{
    LOCAL_APIC[0x300 / 4] = IPI_ASSERT | command;
}

// 15.13.1: a guest whose handler cannot begin takes the same exception for ever, with interrupts off and the stack of
// its task state segment, and no instruction of it is ever run.
static VOID check_faults_for_ever(SVM_HOST* host)
{
    enum
    {
        FIRST_STACK = 0x24,
        BREAKPOINT = 0x401,
        // What an exception pushes: from the end of the stack to the address it came at.
        PUSHED_PLACE = 5,
    };

    static const UINT8 nothing[] = {0x90};
    static const UINT8 vectors[] = {14, 1};
    UINT8* block = host->block;
    UINT8* task = host->spare + 0x6000;
    UINT64* stack = (UINT64*)(host->spare + 0x5800);
    const UINT64 places[] = {NOWHERE, (UINT64)host->handlers};

    svm_prepare(host, nothing, sizeof(nothing));
    svm_own_interrupts(host);
    svm_handle(host, 1, nothing, sizeof(nothing));
    set_gate(host->interrupt_table, 14, (const UINT8*)NOWHERE, host->code_segment);
    host->interrupt_table[1 * 16 + 4] = 1;
    host->interrupt_table[14 * 16 + 4] = 1;
    put64(task, FIRST_STACK, (UINT64)stack);
    svm_intercept(host, EXIT_INTERRUPT);
    host->interrupts = TRUE;
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_MASKING);

    // The task register is not VMRUN's to load.
    __svm_vmsave((UINTN)host->spare);
    __svm_vmsave((UINTN)block);
    put_segment(block, VMCB_TR, 0x28, 0x8B, 0x67, (UINT64)task);
    __svm_vmload((UINTN)block);
    __writedr(0, places[1]);

    // The timer goes from here on, and its first interrupt is one the hypervisor waits for.
    LOCAL_APIC[APIC_TIMER] = APIC_PERIODIC | MACHINE_VECTOR;
    LOCAL_APIC[APIC_TIMER_COUNT] = 10000;
    _enable();
    __halt();
    _disable();

    BOOLEAN left = TRUE;

    for (UINTN i = 0; i < 2; ++i)
    {
        put64(block, VMCB_RIP, places[i]);
        put64(block, VMCB_DR7, vectors[i] == 1 ? BREAKPOINT : 0x400);
        stack[-PUSHED_PLACE] = 0;
        g_interrupts = 0;

        left = left && svm_run(host) == EXIT_INTERRUPT && get64(block, VMCB_RIP) == places[i]
            && stack[-PUSHED_PLACE] == places[i];

        _enable();
        __nop();
        _disable();
        left = left && g_interrupts == 1;
    }

    LOCAL_APIC[APIC_TIMER] = APIC_MASKED;
    LOCAL_APIC[APIC_TIMER_COUNT] = 0;
    __writedr(0, 0);
    __svm_vmload((UINTN)host->spare);

    svm_check(
        host,
        left,
        L"an interrupt of the machine takes the processor out of a guest whose handler for a fault is a page that is "
        L"not there, or begins with a breakpoint"
    );
}

// 15.13.1, 15.13.2, 15.17, 15.21.1, 15.21.9
static VOID check_machine_interrupts(SVM_HOST* host)
{
    static const UINT8 calls[] = {0x90, 0x0F, 0x01, 0xD9};
    UINT8* block = host->block;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS handlers = 0;
    DESCRIPTOR_TABLE table;
    UINT8 kept[3][16];

    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &handlers) != EFI_SUCCESS)
    {
        check(FALSE, L"there is a page for the hypervisor's handlers");
        return;
    }

    __sidt(&table);

    UINT8* gates = (UINT8*)table.Base;
    boot->CopyMem(kept[0], gates + MACHINE_VECTOR * 16, 16);
    boot->CopyMem(kept[1], gates + 2 * 16, 16);
    boot->CopyMem(kept[2], gates + 1 * 16, 16);

    UINT8* nmi = make_handler((UINT8*)handlers, on_interrupt, FALSE);
    UINT8* breakpoint = make_handler(nmi, on_nmi, FALSE);

    make_handler(breakpoint, on_breakpoint, FALSE);
    _disable();

    set_gate(gates, MACHINE_VECTOR, (UINT8*)handlers, host->code_segment);
    set_gate(gates, 2, nmi, host->code_segment);
    set_gate(gates, 1, breakpoint, host->code_segment);

    const UINT32 spurious = LOCAL_APIC[0xF0 / 4];
    LOCAL_APIC[0xF0 / 4] = spurious | 0x100;

    svm_prepare(host, calls, sizeof(calls));
    svm_intercept(host, EXIT_INTERRUPT);
    host->interrupts = TRUE;
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_MASKING);
    send_to_self(IPI_SELF | MACHINE_VECTOR);

    const BOOLEAN out = svm_run(host) == EXIT_INTERRUPT && svm_left_at(host, 0, 0) && g_interrupts == 0;

    _enable();
    __nop();
    _disable();

    svm_check(
        host,
        out && g_interrupts == 1,
        L"an interrupt of the machine takes the guest out, and stays for the hypervisor to have"
    );

    svm_prepare(host, calls, sizeof(calls));
    svm_intercept(host, EXIT_INTERRUPT);
    put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_MASKING);
    put64(block, VMCB_RFLAGS, 2 | FLAG_INTERRUPT);
    send_to_self(IPI_SELF | MACHINE_VECTOR);

    const BOOLEAN masked = svm_run(host) == EXIT_VMMCALL;

    svm_prepare(host, calls, sizeof(calls));
    svm_own_interrupts(host);
    svm_handle(host, MACHINE_VECTOR, g_tells, sizeof(g_tells));
    put64(block, VMCB_RFLAGS, 2 | FLAG_INTERRUPT);

    const BOOLEAN direct = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == (UINT64)host->code;

    LOCAL_APIC[0xB0 / 4] = 0;
    _enable();
    __nop();
    _disable();

    svm_check(
        host,
        masked && direct && g_interrupts == 1,
        L"where interrupts are virtual the hypervisor's flag masks the machine's; otherwise the guest's does, which "
        L"takes them itself"
    );

    svm_prepare(host, calls, sizeof(calls));
    svm_own_interrupts(host);
    svm_intercept(host, EXIT_EXCEPTION + 13);
    put64(block, VMCB_RFLAGS, 2 | FLAG_INTERRUPT);
    send_to_self(IPI_SELF | MACHINE_VECTOR);

    const BOOLEAN lost = svm_run(host) == EXIT_EXCEPTION + 13
        && is_gate_error(get64(block, VMCB_EXIT_INFO_1), MACHINE_VECTOR)
        && get64(block, VMCB_EXIT_EVENT) == event(EVENT_INTERRUPT, MACHINE_VECTOR);

    LOCAL_APIC[0xB0 / 4] = 0;

    svm_check(
        host,
        lost,
        L"an interrupt of the machine that does not arrive in the guest is told as the event, for the hypervisor to "
        L"hand in"
    );

    // The global interrupt flag holds interrupts and NMIs, and discards a breakpoint.
    g_interrupts = 0;
    __svm_clgi();
    send_to_self(IPI_SELF | MACHINE_VECTOR);
    send_to_self(IPI_NMI | LOCAL_APIC[0x20 / 4] >> 24 << 24);
    _enable();
    __nop();

    const BOOLEAN held = g_interrupts == 0 && g_nmis == 0;

    __svm_stgi();
    __nop();
    _disable();

    check(
        held && g_interrupts == 1 && g_nmis == 1, L"without the global interrupt flag interrupts and NMIs wait for it"
    );

    static const UINT8 nothing[] = {0x90};
    VOID(EFIAPI * does_nothing)(void) = (VOID(EFIAPI*)(void))svm_function(host, nothing, sizeof(nothing));
    __writedr(0, (UINT64)does_nothing);
    __writedr(7, 0x401);
    __svm_clgi();
    does_nothing();

    const BOOLEAN ignored = g_breakpoints == 0;

    __svm_stgi();

    const BOOLEAN late = g_breakpoints == 0;

    does_nothing();
    __writedr(7, 0x400);
    check(ignored && late && g_breakpoints == 1, L"and a breakpoint is none then, nor later");

    // An NMI takes the guest out, or is the guest's.
    svm_prepare(host, calls, sizeof(calls));
    svm_intercept(host, EXIT_NMI);
    g_nmis = 0;
    __svm_clgi();
    send_to_self(IPI_NMI);

    const BOOLEAN nmi_out = svm_run(host) == EXIT_NMI && svm_left_at(host, 0, 0) && g_nmis == 1;

    svm_prepare(host, calls, sizeof(calls));
    svm_own_interrupts(host);

    // pop rax; vmmcall; push rax; iretq
    static const UINT8 tells_and_returns[] = {0x58, 0x0F, 0x01, 0xD9, 0x50, 0x48, 0xCF};
    svm_handle(host, 2, tells_and_returns, sizeof(tells_and_returns));
    __svm_clgi();
    send_to_self(IPI_NMI);

    const BOOLEAN nmi_in = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == (UINT64)host->code && g_nmis == 1;
    const BOOLEAN over = svm_run_behind(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->code + 1;

    svm_check(
        host, nmi_out && nmi_in && over, L"an NMI takes the guest out for the hypervisor to have, or is the guest's"
    );

    check_faults_for_ever(host);

    LOCAL_APIC[0xF0 / 4] = spurious;

    boot->CopyMem(gates + MACHINE_VECTOR * 16, kept[0], 16);
    boot->CopyMem(gates + 2 * 16, kept[1], 16);
    boot->CopyMem(gates + 1 * 16, kept[2], 16);

    _enable();
    boot->FreePages(handlers, 1);
}

// 15.33.2, and the virtual NMIs of the control block's word at 60h
static VOID check_virtual_flags(SVM_HOST* host)
{
    // clgi; sti; nop; nop; stgi; nop; vmmcall
    static const UINT8 closes[] = {0x0F, 0x01, 0xDD, 0xFB, 0x90, 0x90, 0x0F, 0x01, 0xDC, 0x90, 0x0F, 0x01, 0xD9};
    static const UINT8 closes_only[] = {0x0F, 0x01, 0xDD, 0x0F, 0x01, 0xD9};
    static const UINT8 calls[] = {0x90, 0x0F, 0x01, 0xD9, 0x90, 0x0F, 0x01, 0xD9};
    UINT8* block = host->block;

    if ((host->features & SVM_VIRTUAL_GIF) != 0)
    {
        svm_prepare(host, closes, sizeof(closes));
        svm_own_interrupts(host);
        svm_handle(host, 0x42, g_tells, sizeof(g_tells));

        put32(
            block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_GIF_ENABLED | VIRTUAL_GIF | VIRTUAL_INTERRUPT | 5 * VIRTUAL_PRIORITY
        );

        put32(block, VMCB_VIRTUAL_VECTOR, 0x42);

        const BOOLEAN held = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == (UINT64)host->code + 9
            && (get32(block, VMCB_VIRTUAL_INTERRUPT) & (VIRTUAL_GIF | VIRTUAL_INTERRUPT)) == VIRTUAL_GIF;

        svm_prepare(host, closes_only, sizeof(closes_only));
        put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_GIF_ENABLED | VIRTUAL_GIF);

        const BOOLEAN closed = svm_run(host) == EXIT_VMMCALL
            && (get32(block, VMCB_VIRTUAL_INTERRUPT) & VIRTUAL_GIF) == 0;

        put64(block, VMCB_RIP, (UINT64)host->code);
        svm_intercept(host, EXIT_CLGI);

        svm_check(
            host,
            held && closed && svm_run(host) == EXIT_CLGI,
            L"a guest that has the global interrupt flag virtually holds its virtual interrupts with it"
        );
    }

    if ((host->features & SVM_VIRTUAL_NMI) != 0)
    {
        // vmmcall; iretq
        static const UINT8 handler[] = {0x0F, 0x01, 0xD9, 0x48, 0xCF};
        const UINT32 state = VIRTUAL_NMI | VIRTUAL_NMI_BLOCKED;

        svm_prepare(host, calls, sizeof(calls));
        svm_own_interrupts(host);
        svm_handle(host, 2, handler, sizeof(handler));
        svm_intercept(host, EXIT_NMI);
        put32(block, VMCB_VIRTUAL_INTERRUPT, VIRTUAL_NMI_ENABLED | VIRTUAL_NMI);

        const BOOLEAN taken = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->handlers
            && (get32(block, VMCB_VIRTUAL_INTERRUPT) & state) == VIRTUAL_NMI_BLOCKED;

        // A second one waits for the IRET of the first.
        put32(block, VMCB_VIRTUAL_INTERRUPT, get32(block, VMCB_VIRTUAL_INTERRUPT) | VIRTUAL_NMI);
        put64(block, VMCB_RIP, (UINT64)host->handlers);

        const BOOLEAN waits = svm_run(host) == EXIT_VMMCALL && (get32(block, VMCB_VIRTUAL_INTERRUPT) & state) == state;

        const BOOLEAN second = svm_run_behind(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->handlers
            && (get32(block, VMCB_VIRTUAL_INTERRUPT) & state) == VIRTUAL_NMI_BLOCKED;

        const BOOLEAN over = svm_run_behind(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == (UINT64)host->code + 1
            && (get32(block, VMCB_VIRTUAL_INTERRUPT) & state) == 0;

        svm_check(
            host,
            taken && waits && second && over,
            L"a virtual NMI is delivered by the processor, and the next waits for the IRET"
        );
    }
}

// 15.12.5, 15.12.6, 15.14.1
static VOID check_protected_mode(SVM_HOST* host)
{
    // mov al, 0x7F; add al, 1; into; vmmcall
    static const UINT8 overflows[] = {0xB0, 0x7F, 0x04, 0x01, 0xCE, 0x0F, 0x01, 0xD9};

    // mov eax, 5; bound eax, qword ptr [esi]
    static const UINT8 bounds[] = {0xB8, 0x05, 0x00, 0x00, 0x00, 0x62, 0x06};
    UINT8* block = host->block;

    svm_prepare(host, overflows, sizeof(overflows));
    svm_in_protected_mode(host);
    svm_intercept(host, EXIT_EXCEPTION + 4);
    svm_intercept(host, EXIT_SOFTWARE_INTERRUPT);

    const BOOLEAN into = svm_run(host) == EXIT_EXCEPTION + 4 && svm_left_at(host, 4, 1);

    svm_prepare(host, bounds, sizeof(bounds));
    svm_in_protected_mode(host);
    svm_intercept(host, EXIT_EXCEPTION + 5);
    put64(host->spare, 0, 0);
    host->registers->rsi = (UINT64)host->spare;

    svm_check(
        host,
        into && svm_run(host) == EXIT_EXCEPTION + 5 && svm_left_at(host, 5, 2),
        L"INTO and BOUND of a 32-bit guest come out by their vectors, with the address behind them"
    );

    static const struct
    {
        const CHAR16* what;
        UINT8 code[8];
        UINT32 flags;

        // The vector whose gate leads to the task.
        UINT8 gate;
        UINT8 place;
        UINT16 task;

        // EXITINFO2 but for its bit 48.
        UINT64 info;
        UINT64 event;
    } switches[] = {
        // jmp 0x20:0, call 0x20:0, iretd, int 0x80, and mov eax, 0x1234; mov ds, ax
        {L"a far jump", {0xEA, 0, 0, 0, 0, SVM_FREE_TASK, 0}, 0, 0, 0, SVM_FREE_TASK, 1ULL << 38, 0},
        {L"a far call", {0x9A, 0, 0, 0, 0, SVM_FREE_TASK, 0}, 0, 0, 0, SVM_FREE_TASK, 0, 0},
        {L"an IRET", {0xCF}, FLAG_NESTED, 0, 0, SVM_WAITING_TASK, 1ULL << 36, 0},
        {L"an INT n through a task gate", {0xCD, 0x80}, 0, 0x80, 0, SVM_FREE_TASK, 0, 0x80000480ULL},
        {
            L"an exception through a task gate",
            {0xB8, 0x34, 0x12, 0x00, 0x00, 0x66, 0x8E, 0xD8},
            0,
            13,
            5,
            SVM_FREE_TASK,
            1ULL << 44 | 0x1234,
            0x123480000B0DULL,
        },
    };

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(switches) / sizeof(switches[0]); ++i)
    {
        svm_prepare(host, switches[i].code, sizeof(switches[i].code));
        svm_in_protected_mode(host);
        svm_own_interrupts(host);
        svm_intercept(host, EXIT_TASK_SWITCH);
        put64(host->interrupt_table, switches[i].gate * 8, 0x850000000000ULL | SVM_FREE_TASK << 16);
        put64(block, VMCB_RFLAGS, 2 | switches[i].flags);

        // The task register is not VMRUN's to load.
        __svm_vmsave((UINTN)host->spare);
        __svm_vmload((UINTN)block);

        const UINT64 exit = svm_run(host);

        __svm_vmload((UINTN)host->spare);

        if (exit != EXIT_TASK_SWITCH || !svm_left_at(host, switches[i].place, 0)
            || get64(block, VMCB_EXIT_INFO_1) != switches[i].task
            || (get64(block, VMCB_EXIT_INFO_2) & ~(1ULL << 48)) != switches[i].info
            || get64(block, VMCB_EXIT_EVENT) != switches[i].event)
        {
            fine = FALSE;

            print(L"      ");
            print(switches[i].what);
            print(L": ");

            print_hex(exit);
            print(L", info ");
            print_hex(get64(block, VMCB_EXIT_INFO_1));
            print(L" ");
            print_hex(get64(block, VMCB_EXIT_INFO_2));
            print(L", event ");
            print_hex(get64(block, VMCB_EXIT_EVENT));
            print(L"\r\n");
        }
    }

    check(
        fine, L"a task switch comes out before it happens, with the task, what caused it, its error code and its event"
    );

    // mov cr0, ebx; mov cr4, ecx; mov dr6, edx; mov dr7, esi; vmmcall
    static const UINT8 moves[] = {
        0x0F, 0x22, 0xC3, 0x0F, 0x22, 0xE1, 0x0F, 0x23, 0xF2, 0x0F, 0x23, 0xFE, 0x0F, 0x01, 0xD9
    };

    const UINT64 left_over = 0xFFFFFFFF00000000ULL;

    svm_prepare(host, moves, sizeof(moves));
    svm_in_protected_mode(host);
    svm_intercept(host, EXIT_EXCEPTION + 13);

    host->registers->rbx = left_over | 0x31;
    host->registers->rcx = left_over | 0x10;
    host->registers->rdx = left_over | 0xFFFF0FF1;
    host->registers->rsi = left_over | 0x500;

    svm_check(
        host,
        svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_CR0) == 0x31 && get64(block, VMCB_CR4) == 0x10
            && get64(block, VMCB_DR6) == 0xFFFF0FF1 && get64(block, VMCB_DR7) == 0x500,
        L"a 32-bit guest moves 32 bits to a control or a debug register, whatever 64-bit code has left above them"
    );

    // 15.19: real mode with paging, which only VMRUN can make.
    static const UINT8 calls[] = {0x0F, 0x01, 0xD9};
    svm_prepare(host, calls, sizeof(calls));

    UINT32* directory = (UINT32*)(host->spare + 0x1000);

    for (UINT32 i = 0; i < 1024; ++i)
    {
        directory[i] = i << 22 | 0x87;
    }

    put64(block, VMCB_CR0, 0x80000010);
    put64(block, VMCB_CR3, (UINT64)directory);
    put64(block, VMCB_CR4, 0x10);
    put64(block, VMCB_EFER, EFER_SVME);
    put64(block, VMCB_RIP, 0);

    put_segment(block, VMCB_CS, 0x1000, 0x9B, 0xFFFF, (UINT64)host->code);

    svm_check(
        host,
        svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RIP) == 0 && get64(block, VMCB_NEXT_RIP) == 3,
        L"a guest can be in real mode with paging"
    );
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

    check_exceptions(&g_host);
    check_data_breakpoint(&g_host);
    check_deliveries(&g_host);
    check_injection(&g_host);
    check_exceptions_of_injection(&g_host);
    check_handlers_out_of_reach(&g_host);
    check_virtual_interrupts(&g_host);
    check_machine_interrupts(&g_host);
    check_virtual_flags(&g_host);
    check_protected_mode(&g_host);
    svm_close(&g_host);
}
