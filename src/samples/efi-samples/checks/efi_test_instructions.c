#include "efi_faults.h"

// Instructions a system uses because CPUID names them, and what each refuses (Intel 64 and IA-32 Architectures Software
// Developer's Manual, volume 2, and volume 1, chapter 13): the compacted format of the extended states, process context
// identifiers, the lines of the caches, the guarded debug registers and the wait for a store.

enum
{
    DB_FAULT = 1,
    UD_FAULT = 6,
    NM_FAULT = 7,
    GP_FAULT = 13,
    PF_FAULT = 14,

    CR0_TASK_SWITCHED = 1U << 3,
    CR0_PAGING = 1U << 31,
    CR4_PCID = 1U << 17,
    CR4_XSAVE = 1U << 18,

    STATE_X87 = 1U << 0,
    STATE_SSE = 1U << 1,
    STATE_BOUNDS = 1U << 3,
    STATE_BOUNDS_CONTROL = 1U << 4,
};

#define COMPACTED       (1ULL << 63)
#define KEEP            (1ULL << 63)
#define MSR_XSS         0xDA0
// Where a save area has the XMM registers, its header, and what comes behind it.
#define AREA_XMM        (160 / 8)
#define AREA_STATES     (512 / 8)
#define AREA_COMPACTION (520 / 8)
#define AREA_RESERVED   (528 / 8)
#define AREA_EXTENDED   (576 / 8)
// An address below the end of the lower half of the linear addresses that the firmware has nothing at.
#define ELSEWHERE       0x0000100000000000ULL

static FAULT_CATCHER g_catcher;

static BOOLEAN has(UINT32 leaf, UINT32 subleaf, UINTN word, UINTN bit)
{
    int values[4] = {0, 0, 0, 0};
    __cpuidex(values, (int)leaf, (int)subleaf);
    return (BOOLEAN)(((UINT32)values[word] >> bit) & 1);
}

static UINT64 fault(UINT64(EFIAPI* function)(UINT64), UINT64 argument)
{
    FAULT unused;
    return fault_of(&g_catcher, function, argument, &unused);
}

// What the functions below that save and load a state work with.
static UINT64* g_area;

static UINT64 EFIAPI save_compacted(UINT64 states)
{
    _xsavec64(g_area, states);
    return 0;
}

static UINT64 EFIAPI save_supervisor(UINT64 states)
{
    _xsaves64(g_area, states);
    return 0;
}

static UINT64 EFIAPI load_supervisor(UINT64 states)
{
    _xrstors64(g_area, states);
    return 0;
}

static UINT64 EFIAPI load_any(UINT64 states)
{
    _xrstor64(g_area, states);
    return 0;
}

static UINT64 EFIAPI save_with_task_switched(UINT64 states)
{
    __writecr0(__readcr0() | CR0_TASK_SWITCHED);
    _xsavec64(g_area, states);
    return 0;
}

static UINT64 EFIAPI write_xcr0(UINT64 value)
{
    _xsetbv(0, value);
    return 0;
}

static UINT64 EFIAPI write_xss(UINT64 value)
{
    __writemsr(MSR_XSS, value);
    return __readmsr(MSR_XSS);
}

static VOID new_area(UINT64 states, UINT64 compaction)
{
    g_system->BootServices->SetMem(g_area, 0x1000, 0);
    g_area[AREA_STATES] = states;
    g_area[AREA_COMPACTION] = compaction;
    // The control word and MXCSR as a reset leaves them.
    *(UINT16*)g_area = 0x37F;
    ((UINT32*)g_area)[6] = 0x1F80;
}

static BOOLEAN load_faults(UINT64 states, UINT64 compaction, UINTN word, UINT64 value)
{
    new_area(states, compaction);
    g_area[word] = value;
    return fault(load_supervisor, STATE_X87 | STATE_SSE) == GP_FAULT;
}

static VOID check_compacted_states(VOID)
{
    if (!has(0xD, 1, 0, 1))
    {
        return;
    }

    // What the compiler has in registers is kept beside the area, and given back.
    UINT64* registers = g_area + 0x1000 / 8;
    _fxsave64(registers);
    new_area(~0ULL, 0);
    g_area[AREA_RESERVED] = 0x1234;
    const BOOLEAN saved = fault(save_compacted, STATE_X87 | STATE_SSE) == NO_FAULT &&
                          g_area[AREA_COMPACTION] == (COMPACTED | STATE_X87 | STATE_SSE) &&
                          (g_area[AREA_STATES] & ~(UINT64)(STATE_X87 | STATE_SSE)) == 0 && g_area[AREA_RESERVED] == 0x1234;
    new_area(STATE_SSE, COMPACTED | STATE_SSE);
    g_area[AREA_XMM] = 0x0123456789ABCDEFULL;
    g_area[AREA_XMM + 31] = 0x76543210FEDCBA98ULL;
    _xrstor64(g_area, STATE_SSE);
    new_area(0, 0);
    _xsave64(g_area, STATE_SSE);
    _fxrstor64(registers);
    check(saved && g_area[AREA_XMM] == 0x0123456789ABCDEFULL && g_area[AREA_XMM + 31] == 0x76543210FEDCBA98ULL,
          L"XSAVEC writes the two words of the header that say what the area has, and XRSTOR reads the compacted format");

    // The bounds registers of MPX are a state with a place of its own.
    if (has(0xD, 0, 0, 4))
    {
        const UINT64 kept = _xgetbv(0);
        int place[4];
        __cpuidex(place, 0xD, 4);
        _xsetbv(0, STATE_X87 | STATE_SSE | STATE_BOUNDS | STATE_BOUNDS_CONTROL);
        int size[4];
        __cpuidex(size, 0xD, 1);
        new_area(STATE_BOUNDS_CONTROL, COMPACTED | STATE_BOUNDS_CONTROL);
        g_area[AREA_EXTENDED] = 0x5000;
        _xrstor64(g_area, STATE_BOUNDS_CONTROL);
        new_area(0, 0);
        _xsave64(g_area, STATE_BOUNDS_CONTROL);
        const BOOLEAN alone = g_area[(UINT32)place[1] / 8] == 0x5000;
        new_area(0, 0);
        _xsavec64(g_area, STATE_BOUNDS | STATE_BOUNDS_CONTROL);
        const BOOLEAN behind = g_area[AREA_EXTENDED + 8] == 0x5000;
        new_area(0, COMPACTED | STATE_BOUNDS | STATE_BOUNDS_CONTROL);
        _xrstor64(g_area, STATE_BOUNDS | STATE_BOUNDS_CONTROL);
        _xsetbv(0, kept);
        check(alone && behind && (!has(0xD, 1, 0, 3) || size[1] == 576 + 64 + 64),
              L"in the compacted format a state is behind those that are in the area before it, and CPUID says how large the area is");
    }
}

static VOID check_supervisor_states(VOID)
{
    if (!has(0xD, 1, 0, 3))
    {
        new_area(0, 0);
        check(fault(save_supervisor, STATE_X87) == UD_FAULT && fault(load_supervisor, STATE_X87) == UD_FAULT,
              L"XSAVES and XRSTORS are no instructions where CPUID does not have them");
        return;
    }

    const UINT64 both = STATE_X87 | STATE_SSE;
    new_area(both, COMPACTED | both);
    const BOOLEAN works = fault(load_supervisor, both) == NO_FAULT && fault(save_supervisor, both) == NO_FAULT &&
                          g_area[AREA_COMPACTION] == (COMPACTED | both);
    const BOOLEAN refuses =
        // The standard format, a state that is not on, one the area has no room for, and what is reserved.
        load_faults(both, 0, 0, 0x37F) && load_faults(both, COMPACTED | both | (1ULL << 40), 0, 0x37F) &&
        load_faults(both, COMPACTED | STATE_SSE, 0, 0x37F) && load_faults(both, COMPACTED | both, AREA_RESERVED, 1) &&
        load_faults(both, COMPACTED | both, AREA_RESERVED + 5, 1);
    check(works && refuses, L"XSAVES saves what XRSTORS loads, and XRSTORS refuses a header that is not one of the compacted format");
    check(fault(write_xss, 0) == NO_FAULT && fault(write_xss, 1ULL << 8) == GP_FAULT && fault(write_xss, 1) == GP_FAULT,
          L"IA32_XSS takes no state that CPUID does not name");
}

static VOID check_order_of_faults(VOID)
{
    if (!has(1, 0, 2, 26))
    {
        return;
    }
    const UINT64 cr0 = __readcr0();
    const UINT64 cr4 = __readcr4();
    new_area(0, 0);
    BOOLEAN right = TRUE;
    if (has(0xD, 1, 0, 1))
    {
        right = fault(save_with_task_switched, STATE_X87) == NM_FAULT;
        __writecr0(cr0);
        g_area += 1;
        right = right && fault(save_compacted, STATE_X87) == GP_FAULT;
        g_area -= 1;
    }
    right = right && fault(load_any, 0) == NO_FAULT && fault(write_xcr0, 0) == GP_FAULT;
    __writecr4(cr4 & ~(UINT64)CR4_XSAVE);
    right = right && fault(load_any, 0) == UD_FAULT && fault(write_xcr0, 0) == UD_FAULT;
    __writecr4(cr4);
    check(right, L"the extended states need CR4.OSXSAVE, a clear CR0.TS and an aligned area, asked for in this order");
}

static UINT64 EFIAPI write_cr0(UINT64 value)
{
    __writecr0(value);
    return 0;
}

static UINT64 EFIAPI write_cr3(UINT64 value)
{
    __writecr3(value);
    return __readcr3();
}

static UINT64 EFIAPI write_cr4(UINT64 value)
{
    __writecr4(value);
    return 0;
}

static UINT64 g_descriptor[2];

static UINT64 EFIAPI invalidate(UINT64 type)
{
    _invpcid((UINT32)type, g_descriptor);
    return 0;
}

static UINT64 invalidation(UINT64 type, UINT64 identifier, UINT64 address)
{
    g_descriptor[0] = identifier;
    g_descriptor[1] = address;
    return fault(invalidate, type);
}

// One page at ELSEWHERE, in tables that have the firmware's own beside it. The entry of the page is what is given back.
static UINT64* map_elsewhere(UINT8* pages)
{
    UINT64* tables = (UINT64*)pages;
    g_system->BootServices->SetMem(pages, 0x4000, 0);
    g_system->BootServices->CopyMem(tables, (VOID*)(__readcr3() & ~0xFFFULL), 0x1000);
    tables[ELSEWHERE >> 39] = (UINT64)(pages + 0x1000) | 3;
    tables[0x200] = (UINT64)(pages + 0x2000) | 3;
    tables[0x400] = (UINT64)(pages + 0x3000) | 3;
    return tables + 0x600;
}

static VOID check_identifiers(UINT8* pages)
{
    if (!has(1, 0, 2, 17) || !has(7, 0, 1, 10))
    {
        check(invalidation(2, 0, 0) == UD_FAULT || has(7, 0, 1, 10), L"INVPCID is no instruction where CPUID does not have it");
        return;
    }

    const UINT64 cr3 = __readcr3();
    const UINT64 cr4 = __readcr4();
    FAULT outcome;
    const BOOLEAN without = invalidation(0, 1, 0) == GP_FAULT && invalidation(1, 1, 0) == GP_FAULT && invalidation(0, 0, 0) == NO_FAULT &&
                            invalidation(2, 1, 0) == NO_FAULT && invalidation(4, 0, 0) == GP_FAULT;

    UINT64* entry = map_elsewhere(pages);
    const UINT64 tables = (UINT64)pages;
    UINT8* first = pages + 0x4000;
    UINT8* second = pages + 0x5000;
    first[0] = 1;
    second[0] = 2;
    *entry = (UINT64)first | 3;

    __writecr3(tables | 0x18);
    const BOOLEAN begins = fault(write_cr4, cr4 | CR4_PCID) == GP_FAULT;
    __writecr3(tables);
    const BOOLEAN on = fault(write_cr4, cr4 | CR4_PCID) == NO_FAULT && fault(write_cr0, __readcr0() & ~(UINT64)CR0_PAGING) == GP_FAULT;
    fault_of(&g_catcher, write_cr3, tables | 5, &outcome);
    BOOLEAN named = outcome.vector == NO_FAULT && outcome.result == (tables | 5);
    fault_of(&g_catcher, write_cr3, tables | 6 | KEEP, &outcome);
    named = named && outcome.vector == NO_FAULT && outcome.result == (tables | 6);
    BOOLEAN renews = TRUE;
    for (UINT64 type = 0; type < 4; ++type)
    {
        *entry = (UINT64)first | 3;
        renews = renews && invalidation(type, 6, ELSEWHERE) == NO_FAULT && *(volatile UINT8*)ELSEWHERE == 1;
        *entry = (UINT64)second | 3;
        renews = renews && invalidation(type, 6, ELSEWHERE) == NO_FAULT && *(volatile UINT8*)ELSEWHERE == 2;
    }
    const BOOLEAN refuses = invalidation(0, 6, 1ULL << 63) == GP_FAULT && invalidation(1, 0x1000, 0) == GP_FAULT &&
                            invalidation(3, 1ULL << 63, 0) == GP_FAULT && invalidation(4, 0, 0) == GP_FAULT;
    __writecr3(tables);
    __writecr4(cr4);
    __writecr3(cr3);
    const BOOLEAN reserved = fault(write_cr3, cr3 | KEEP) == GP_FAULT;
    check(begins && on && named && reserved,
          L"CR3 carries a process context identifier while CR4.PCIDE is set, which wants the identifier 0 and stays with paging");
    check(without && renews && refuses, L"INVPCID forgets translations in each of its four ways, and refuses a descriptor that is none");
}

static UINT64 EFIAPI flush(UINT64 address)
{
    _mm_clflush((const VOID*)address);
    return 0;
}

static UINT64 EFIAPI flush_optimized(UINT64 address)
{
    _mm_clflushopt((const VOID*)address);
    return 0;
}

static VOID check_cache_lines(VOID)
{
    FAULT outcome;
    BOOLEAN faults =
        fault_of(&g_catcher, flush, ELSEWHERE + 0x123, &outcome) == PF_FAULT && outcome.pushed[0] == 0 && __readcr2() == ELSEWHERE + 0x123;
    if (has(7, 0, 1, 23))
    {
        faults = faults && fault(flush_optimized, ELSEWHERE) == PF_FAULT && fault(flush_optimized, (UINT64)g_area) == NO_FAULT;
    }
    check(faults && fault(flush, (UINT64)g_area) == NO_FAULT, L"CLFLUSH of a page that is not there is a page fault, as a read of it is");
}

static UINT64 EFIAPI read_dr0(UINT64 unused)
{
    (VOID) unused;
    return __readdr(0);
}

static UINT64 EFIAPI write_dr3(UINT64 value)
{
    __writedr(3, value);
    return 0;
}

static VOID check_guarded_debug_registers(VOID)
{
    enum
    {
        GUARDED = 1U << 13,
    };

    FAULT outcome;
    __writedr(6, 0xFFFF0FF0);
    __writedr(7, 0x400 | GUARDED);
    const UINT64 vector = fault_of(&g_catcher, read_dr0, 0, &outcome);
    const BOOLEAN read = vector == DB_FAULT && outcome.pushed[0] >= (UINT64)read_dr0 && outcome.pushed[0] < (UINT64)read_dr0 + 16 &&
                         (__readdr(6) & GUARDED) != 0 && (__readdr(7) & GUARDED) == 0;
    __writedr(6, 0xFFFF0FF0);
    __writedr(7, 0x400 | GUARDED);
    const BOOLEAN written = fault(write_dr3, 0x1234) == DB_FAULT && __readdr(3) != 0x1234;
    __writedr(6, 0xFFFF0FF0);
    __writedr(7, 0x400);
    check(read && written, L"with DR7.GD set a move to or from a debug register is a debug exception in front of it, which clears the bit");
}

static UINT64 EFIAPI arm(UINT64 extensions)
{
    _mm_monitor(g_area, (UINT32)extensions, 0);
    return 0;
}

static UINT64 EFIAPI wait(UINT64 extensions)
{
    _mm_monitor(g_area, 0, 0);
    _mm_mwait((UINT32)extensions, 0);
    return 0;
}

static VOID check_wait(VOID)
{
    if (!has(1, 0, 2, 3))
    {
        return;
    }
    check(fault(wait, 1) == (has(5, 0, 2, 1) ? NO_FAULT : GP_FAULT) && fault(wait, 2) == GP_FAULT && fault(arm, 1) == GP_FAULT,
          L"MWAIT takes the one extension CPUID names, and MONITOR none");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;
    EFI_PHYSICAL_ADDRESS pages = 0;
    const UINT64 cr4 = __readcr4();
    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderData, 8, &pages);
    g_area = (UINT64*)(pages + 0x6000);
    __writecr4(cr4 | CR4_XSAVE);
    start_catching(&g_catcher);

    check_compacted_states();
    check_supervisor_states();
    check_order_of_faults();
    check_identifiers((UINT8*)pages);
    check_cache_lines();
    check_guarded_debug_registers();
    check_wait();

    stop_catching(&g_catcher);
    __writecr4(cr4);
    g_system->BootServices->FreePages(pages, 8);
}
