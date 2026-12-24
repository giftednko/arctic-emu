#include "efi_checks.h"

#include <intrin.h>

// The devices of the machine where a program touches them in the ways that are easily got wrong: accesses that run past
// a register, addresses nobody answers at, the destinations of an interrupt, and the modes of the event timer.

#define LOCAL_APIC  0xFEE00000ULL
#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL

static volatile UINTN g_interrupts;

static UINT32 read32(UINT64 address)
{
    return *(volatile UINT32*)address;
}

static VOID write32(UINT64 address, UINT32 value)
{
    *(volatile UINT32*)address = value;
}

static UINT64 read64(UINT64 address)
{
    return *(volatile UINT64*)address;
}

static VOID write64(UINT64 address, UINT64 value)
{
    *(volatile UINT64*)address = value;
}

static VOID check_configuration_ports(VOID)
{
    const UINT32 last_register = 0x80000000 | (0x1F << 11) | 0xFC;
    __outdword(0xCF8, last_register);

    const UINT8 last = __inbyte(0xCFF);
    const UINT32 across = __indword(0xCFF);

    __outdword(0xCFF, 0x55555555);
    __outdword(0xCF8, 0x80000000 | (0x1F << 11) | (2 << 8));

    const UINT32 storage = __indword(0xCFC);

    __outdword(0xCF8, last_register);

    check(
        across == (0xFFFFFF00 | last) && __inbyte(0xCFF) == last && storage != 0xFFFFFFFF,
        L"an access that runs past the last port of the configuration space reaches nothing there"
    );
}

static VOID check_unanswered(VOID)
{
    const UINT64 nowhere = 0xFD000000;
    const UINT32 before = read32(nowhere);

    write32(nowhere, 0x12345678);

    check(
        before == 0xFFFFFFFF && read32(nowhere) == 0xFFFFFFFF && read64(nowhere + 0x200000) == ~0ULL,
        L"where no device answers a read finds every bit set, and a write is lost"
    );
}

static VOID EFIAPI on_interrupt(UINT64* frame)
{
    (VOID) frame;
    ++g_interrupts;
    write32(LOCAL_APIC + 0xB0, 0);
}

static UINTN interrupts_of(UINT32 destination, UINT32 command)
{
    g_interrupts = 0;
    write32(LOCAL_APIC + 0x310, destination << 24);
    write32(LOCAL_APIC + 0x300, command);
    _enable();

    for (volatile UINTN i = 0; i < 1000; ++i)
    {
    }

    _disable();

    return g_interrupts;
}

static VOID check_destinations(EFI_BOOT_SERVICES* boot)
{
#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT8* Base;
    } table;

#pragma pack(pop)

    // mov ax, cs; ret
    static const UINT8 reads_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    const UINT32 vector = 0x50;
    const UINT32 logical = 1U << 11;
    EFI_PHYSICAL_ADDRESS page = 0;

    boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &page);
    boot->CopyMem((VOID*)page, (VOID*)reads_segment, sizeof(reads_segment));

    UINT8* handler = (UINT8*)page + 16;
    make_handler(handler, on_interrupt, FALSE);
    __sidt(&table);
    set_gate(table.Base, vector, handler, ((UINT16(EFIAPI*)(void))page)());

    const UINT32 spurious = read32(LOCAL_APIC + 0xF0);
    const UINT32 own = read32(LOCAL_APIC + 0x20) >> 24;

    write32(LOCAL_APIC + 0xF0, spurious | 0x100);
    write32(LOCAL_APIC + 0xE0, 0xFFFFFFFF);
    write32(LOCAL_APIC + 0xD0, 0x04000000);

    check(
        interrupts_of(0x04, vector | logical) == 1 && interrupts_of(0x06, vector | logical) == 1
            && interrupts_of(0x02, vector | logical) == 0 && interrupts_of(0x00, vector | logical) == 0
            && interrupts_of(own, vector) == 1 && interrupts_of(0xFF, vector) == 1,
        L"an interrupt command finds the processor by its logical destination and by its number"
    );

    write32(LOCAL_APIC + 0xE0, 0x0FFFFFFF);
    write32(LOCAL_APIC + 0xD0, 0x21000000);

    check(
        interrupts_of(0x21, vector | logical) == 1 && interrupts_of(0x31, vector | logical) == 0
            && interrupts_of(0x22, vector | logical) == 0,
        L"and by its place in a cluster"
    );

    write32(LOCAL_APIC + 0xE0, 0xFFFFFFFF);
    write32(LOCAL_APIC + 0xD0, 0);
    write32(LOCAL_APIC + 0xF0, spurious);

    set_gate(table.Base, vector, NULL, 0);
    boot->FreePages(page, 1);
}

static VOID run_to(UINT64 count)
{
    while (read64(EVENT_TIMER + 0xF0) < count)
    {
    }

    // What the timers have to say is there when the processor has run on for a while.
    for (volatile UINTN i = 0; i < 6000000; ++i)
    {
    }
}

static VOID check_event_timer(VOID)
{
    const UINT64 timer = EVENT_TIMER + 0x140;
    const UINT64 comparator = timer + 8;
    const UINT64 periodic = 0x8;
    const UINT64 sets_value = 0x40;
    const UINT64 of_32_bits = 0x100;
    const UINT64 level_interrupt = 0x6;
    const UINT64 unused_line = 22 << 9;

    write64(EVENT_TIMER + 0x10, 0);
    write64(EVENT_TIMER + 0xF0, 0);
    write64(timer, periodic | sets_value);
    write64(comparator, 0x100001000ULL);

    const UINT64 set = read64(comparator);

    write64(comparator, 0x200005000ULL);

    check(
        set == 0x100001000ULL && read64(comparator) == set,
        L"a write of the period leaves the next match of the event timer where it is"
    );

    write64(timer, periodic | sets_value);
    write32(comparator, 100000);
    write32(comparator + 4, 0);

    write64(timer, periodic | sets_value);
    write64(comparator, 100000);
    write64(comparator, 30000);
    write64(EVENT_TIMER + 0x10, 1);

    run_to(200000);

    const UINT64 next = read64(comparator);

    check(
        next > 200000 && (next - 100000) % 30000 == 0,
        L"and is added to every match from then on, whole, however it was written"
    );

    write64(EVENT_TIMER + 0x10, 0);
    write64(EVENT_TIMER + 0x20, 7);
    write64(EVENT_TIMER + 0xF0, 0x100000000ULL);
    write64(timer, of_32_bits | level_interrupt | unused_line);

    write32(comparator, 20000000);
    write64(EVENT_TIMER + 0x10, 1);
    run_to(0x100000000ULL + 1500000);

    const UINT64 early = read64(EVENT_TIMER + 0x20) & 4;

    run_to(0x100000000ULL + 20000000);

    check(
        early == 0 && (read64(EVENT_TIMER + 0x20) & 4) != 0 && read64(comparator) == 20000000,
        L"a timer of 32 bits compares the lower half of the counter, however far that has come"
    );

    write64(EVENT_TIMER + 0x10, 0);
    write64(timer, 0);
    write64(EVENT_TIMER + 0x20, 7);
    write64(EVENT_TIMER + 0xF0, 0);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;
    check_configuration_ports();
    check_unanswered();
    check_destinations(g_system->BootServices);
    check_event_timer();
}
