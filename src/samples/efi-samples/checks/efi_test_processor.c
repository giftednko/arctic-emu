#include "efi_checks.h"

#include <intrin.h>

// The processor where a system leans on it: code that a disk brings in behind the system's page tables, a fault while a
// fault is delivered, the stack an interrupt changes to, and the resume flag in what an exception pushes.

static EFI_GUID g_block_io = EFI_BLOCK_IO_PROTOCOL_GUID;

static volatile UINTN g_double_faults;
static volatile UINT64 g_go_on_at;
static volatile UINT64 g_stack_of_handler;
static volatile UINT64 g_refused_with;
static volatile UINT64 g_refused_at;

enum
{
    FLAG_TRAP = 1U << 8,
    FLAG_RESUME = 1U << 16,
    MOST_EVENTS = 8,
};

// The exceptions that came: where, and with which flags.
static volatile UINTN g_events;
static volatile UINT64 g_event_places[MOST_EVENTS];
static volatile UINT64 g_event_flags[MOST_EVENTS];

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT8* Base;
} DESCRIPTOR_TABLE;

#pragma pack(pop)

static VOID EFIAPI on_double_fault(UINT64* frame)
{
    ++g_double_faults;
    frame[1] = g_go_on_at;
}

static VOID EFIAPI on_general_protection(UINT64* frame)
{
    g_refused_with = frame[0];
    g_refused_at = frame[1];
    frame[1] = g_go_on_at;
}

static VOID EFIAPI on_interrupt(UINT64* frame)
{
    g_stack_of_handler = (UINT64)frame;
}

static VOID note_event(const UINT64* frame)
{
    if (g_events < MOST_EVENTS)
    {
        g_event_places[g_events] = frame[0];
        g_event_flags[g_events] = frame[2];
    }

    ++g_events;
}

static VOID EFIAPI on_invalid_opcode(UINT64* frame)
{
    note_event(frame);
    frame[0] = g_go_on_at;
}

static VOID EFIAPI on_breakpoint_instruction(UINT64* frame)
{
    note_event(frame);
}

// The instruction a breakpoint is on is run with the resume flag set. A step goes on until there were MOST_EVENTS.
static VOID EFIAPI on_debug_exception(UINT64* frame)
{
    note_event(frame);
    frame[2] |= FLAG_RESUME;

    if (g_events >= MOST_EVENTS)
    {
        frame[2] &= ~(UINT64)FLAG_TRAP;
    }
}

// The code segment a gate names: mov ax, cs; ret.
static UINT16 code_segment(UINT8* scratch)
{
    static const UINT8 code[] = {0x66, 0x8C, 0xC8, 0xC3};
    g_system->BootServices->CopyMem(scratch, (VOID*)code, sizeof(code));

    return ((UINT16(EFIAPI*)(void))scratch)();
}

static VOID check_code_from_the_disk(EFI_BLOCK_IO_PROTOCOL* disk, UINT8* pages)
{
    // The code's page at an address of its own, through tables that have the firmware's beside it.
    const UINT64 elsewhere = 0x0000100000000000ULL;
    UINT64* level4 = (UINT64*)pages;
    UINT64* level3 = (UINT64*)(pages + 0x1000);
    UINT64* level2 = (UINT64*)(pages + 0x2000);
    UINT64* level1 = (UINT64*)(pages + 0x3000);
    UINT8* code = pages + 0x4000;
    UINT8* kept = pages + 0x5000;
    UINT8* sector = pages + 0x6000;

    // mov eax, 1; ret - and with 2
    static const UINT8 first[] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    static const UINT8 second[] = {0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT64 last = disk->Media->LastBlock;
    const UINT64 tables = __readcr3();

    boot->CopyMem(level4, (VOID*)(tables & ~0xFFFULL), 0x1000);
    level4[(elsewhere >> 39) & 511] = (UINT64)level3 | 3;
    level3[0] = (UINT64)level2 | 3;
    level2[0] = (UINT64)level1 | 3;
    level1[0] = (UINT64)code | 3;

    // Where the memory's own address is, these tables have another page, as those of a system have.
    const UINT64 place = (UINT64)code;
    UINT64* low3 = (UINT64*)(pages + 0x7000);
    UINT64* low2 = (UINT64*)(pages + 0x8000);
    UINT64* low1 = (UINT64*)(pages + 0x9000);
    const UINT64 mask = 0x000FFFFFFFFFF000ULL;

    boot->CopyMem(low3, (VOID*)(level4[0] & mask), 0x1000);
    boot->CopyMem(low2, (VOID*)(low3[(place >> 30) & 511] & mask), 0x1000);

    for (UINTN i = 0; i < 512; ++i)
    {
        low1[i] = ((place & ~0x1FFFFFULL) + i * 0x1000) | 3;
    }

    low1[(place >> 12) & 511] = (UINT64)(pages + 0xA000) | 3;
    low2[(place >> 21) & 511] = (UINT64)low1 | 3;
    low3[(place >> 30) & 511] = (UINT64)low2 | 3;
    level4[0] = (UINT64)low3 | 3;
    boot->CopyMem(code, (VOID*)first, sizeof(first));
    boot->CopyMem(sector, (VOID*)second, sizeof(second));

    BOOLEAN read = disk->ReadBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, kept) == EFI_SUCCESS
        && disk->WriteBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, sector) == EFI_SUCCESS;

    __writecr3((UINT64)level4);

    const UINT32 before = ((UINT32(EFIAPI*)(void))elsewhere)();

    read = read
        && disk->ReadBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, (VOID*)elsewhere) == EFI_SUCCESS;

    const UINT32 after = ((UINT32(EFIAPI*)(void))elsewhere)();

    __writecr3(tables);
    disk->WriteBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, kept);

    check(
        read && before == 1 && after == 2,
        L"code read from the disk replaces code that ran, wherever the page tables have it"
    );
}

static VOID check_double_fault(UINT8* pages)
{
    DESCRIPTOR_TABLE table;
    UINT8 old[2][16];
    UINT8* handler = pages + 0x100;

    // mov rax, [rcx]; ret
    static const UINT8 reads[] = {0x48, 0x8B, 0x01, 0xC3};
    UINT8* code = pages + 0x80;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT16 segment = code_segment(pages);

    boot->CopyMem(code, (VOID*)reads, sizeof(reads));
    make_handler(handler, on_double_fault, TRUE);
    __sidt(&table);
    boot->CopyMem(old[0], table.Base + 8 * 16, 16);
    boot->CopyMem(old[1], table.Base + 13 * 16, 16);
    set_gate(table.Base, 8, handler, segment);

    // A gate whose segment is none: the delivery of the first fault is the second.
    set_gate(table.Base, 13, handler, 0);

    g_double_faults = 0;
    g_go_on_at = (UINT64)(code + 3);
    ((UINT64(EFIAPI*)(UINT64))code)(0x8000000000000000ULL);
    boot->CopyMem(table.Base + 8 * 16, old[0], 16);
    boot->CopyMem(table.Base + 13 * 16, old[1], 16);
    check(g_double_faults == 1, L"a fault while a fault is delivered is a double fault");
}

static VOID check_stack_of_a_gate(UINT8* pages)
{
    // Behind the reset the task register names a segment at address 0, and an image is not told of another. Its first
    // stack for interrupts is at 0x24.
    DESCRIPTOR_TABLE table;
    volatile UINT64* first_stack = (volatile UINT64*)(UINTN)0x24;
    const UINT64 kept = *first_stack;
    const UINT64 stack = (UINT64)pages + 0xB000;
    UINT8* handler = pages + 0x200;

    // int 0x51; ret
    static const UINT8 interrupts[] = {0xCD, 0x51, 0xC3};
    UINT8* code = pages + 0x90;

    g_system->BootServices->CopyMem(code, (VOID*)interrupts, sizeof(interrupts));
    make_handler(handler, on_interrupt, FALSE);
    __sidt(&table);
    set_gate(table.Base, 0x51, handler, code_segment(pages));
    table.Base[0x51 * 16 + 4] = 1;
    *first_stack = stack;
    g_stack_of_handler = 0;
    ((VOID(EFIAPI*)(void))code)();
    *first_stack = kept;
    set_gate(table.Base, 0x51, NULL, 0);

    check(
        g_stack_of_handler < stack && g_stack_of_handler >= stack - 0x100,
        L"a gate that names a stack gets it from the task state segment"
    );
}

static VOID check_gate_to_no_address(UINT8* pages)
{
    DESCRIPTOR_TABLE table;
    UINT8 old[16];
    UINT8* handler = pages + 0x200;

    // int 0x51; ret
    static const UINT8 interrupts[] = {0xCD, 0x51, 0xC3};
    UINT8* code = pages + 0x90;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT16 segment = code_segment(pages);

    boot->CopyMem(code, (VOID*)interrupts, sizeof(interrupts));
    make_handler(handler, on_general_protection, TRUE);
    __sidt(&table);
    boot->CopyMem(old, table.Base + 13 * 16, 16);
    set_gate(table.Base, 13, handler, segment);
    set_gate(table.Base, 0x51, (const UINT8*)(1ULL << 47), segment);
    g_refused_with = ~0ULL;
    g_refused_at = 0;
    g_go_on_at = (UINT64)(code + 2);
    ((VOID(EFIAPI*)(void))code)();
    boot->CopyMem(table.Base + 13 * 16, old, 16);
    set_gate(table.Base, 0x51, NULL, 0);

    check(
        g_refused_with == 0 && g_refused_at == (UINT64)code,
        L"an INT n through a gate that leads to no canonical address is a general protection fault at the INT n"
    );
}

static BOOLEAN is_made_by_amd(VOID)
{
    // "Auth", which "AuthenticAMD" begins with.
    const int amd = 0x68747541;
    int values[4];

    __cpuid(values, 0);

    return values[1] == amd;
}

static BOOLEAN event_was(UINTN index, UINT64 place, BOOLEAN resumes)
{
    return index < g_events && g_event_places[index] == place
        && ((g_event_flags[index] & FLAG_RESUME) != 0) == (resumes != 0);
}

// Intel 64 and IA-32 Architectures Software Developer's Manual, volume 3B, 17.3.1.1; AMD64 Architecture Programmer's
// Manual, volume 2, 3.1.6, which says nothing of a trap between two rounds: a processor of the Zen 5 family pushes the
// flag clear there.
static VOID check_resume_flag(UINT8* pages)
{
    enum
    {
        DEBUG_EXCEPTION = 1,
        BREAKPOINT_EXCEPTION = 3,
        INVALID_OPCODE = 6,
        BOTH_BREAKPOINTS = 0x40A,
        NO_BREAKPOINT = 0x400,
        STEPPED = 10,
    };

    static VOID(EFIAPI* const handlers[])(UINT64*) = {on_debug_exception, on_breakpoint_instruction, on_invalid_opcode};

    static const UINT8 vectors[] = {DEBUG_EXCEPTION, BREAKPOINT_EXCEPTION, INVALID_OPCODE};

    // ud2; rep int3; ret
    static const UINT8 raises[] = {0x0F, 0x0B, 0xF3, 0xCC, 0xC3};

    // nop; nop; nop; ret
    static const UINT8 nothing[] = {0x90, 0x90, 0x90, 0xC3};

    // pushfq; or qword ptr [rsp], 0x100; popfq; rep lodsb; pushfq; pop rax; and eax, 0xFFFFFEFF; push rax; popfq; ret
    static const UINT8 steps[] = {0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D, 0xF3,
                                  0xAC, 0x9C, 0x58, 0x25, 0xFF, 0xFE, 0xFF, 0xFF, 0x50, 0x9D, 0xC3};

    // push rsi; mov rsi, rcx; mov ecx, 3; call rdx; pop rsi; ret
    static const UINT8 calls[] = {0x56, 0x48, 0x8B, 0xF1, 0xB9, 0x03, 0x00, 0x00, 0x00, 0xFF, 0xD2, 0x5E, 0xC3};
    DESCRIPTOR_TABLE table;
    UINT8 old[3][16];
    UINT8* code = pages + 0x800;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT16 segment = code_segment(pages);

    __sidt(&table);
    _disable();

    for (UINTN i = 0; i < 3; ++i)
    {
        boot->CopyMem(old[i], table.Base + vectors[i] * 16, 16);
        make_handler(pages + 0x300 + i * 0x100, handlers[i], FALSE);
        set_gate(table.Base, vectors[i], pages + 0x300 + i * 0x100, segment);
    }

    boot->CopyMem(code, (VOID*)raises, sizeof(raises));
    g_go_on_at = (UINT64)(code + 2);
    g_events = 0;
    ((VOID(EFIAPI*)(void))code)();

    const BOOLEAN raised = g_events == 2 && event_was(0, (UINT64)code, TRUE) && event_was(1, (UINT64)(code + 4), FALSE);

    // Two breakpoints one behind the other: the flag is for the first instruction alone.
    boot->CopyMem(code, (VOID*)nothing, sizeof(nothing));

    __writedr(0, (UINT64)code);
    __writedr(1, (UINT64)(code + 1));
    __writedr(7, BOTH_BREAKPOINTS);

    g_events = 0;
    ((VOID(EFIAPI*)(void))code)();

    __writedr(7, NO_BREAKPOINT);
    __writedr(0, 0);
    __writedr(1, 0);

    const BOOLEAN met = g_events == 2 && event_was(0, (UINT64)code, FALSE) && event_was(1, (UINT64)(code + 1), FALSE);

    check(
        raised && met,
        L"a fault pushes the resume flag set, INT3 and a breakpoint clear, and what comes back with it set passes one "
        L"breakpoint"
    );

    boot->CopyMem(code, (VOID*)steps, sizeof(steps));
    boot->CopyMem(code + 0x40, (VOID*)calls, sizeof(calls));
    g_events = 0;
    ((VOID(EFIAPI*)(UINT8*, UINT8*))(code + 0x40))(pages, code);
    __writedr(6, 0xFFFF0FF0ULL);

    const UINT64 string = (UINT64)(code + STEPPED);
    const BOOLEAN between_rounds = !is_made_by_amd();

    check(
        event_was(0, string, between_rounds) && event_was(1, string, between_rounds) && event_was(2, string + 2, FALSE)
            && event_was(3, string + 3, FALSE),
        L"a step behind any round of a repeated string instruction but the last pushes it as this make of processor "
        L"does, and any other step clear"
    );

    for (UINTN i = 0; i < 3; ++i)
    {
        boot->CopyMem(table.Base + vectors[i] * 16, old[i], 16);
    }

    _enable();
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    EFI_BLOCK_IO_PROTOCOL* disk = NULL;
    EFI_PHYSICAL_ADDRESS pages = 0;

    g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_block_io, (VOID**)&disk);
    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 11, &pages);
    check_code_from_the_disk(disk, (UINT8*)pages);
    check_double_fault((UINT8*)pages);
    check_stack_of_a_gate((UINT8*)pages);
    check_gate_to_no_address((UINT8*)pages);
    check_resume_flag((UINT8*)pages);
    g_system->BootServices->FreePages(pages, 11);
}
