#include "efi_checks.h"

#include <intrin.h>

// The power management registers: the events with their interrupt, and what ends the run of a machine. Without an
// option the program asks for the timer's event; with one it does what the option says, which is one of the ways a
// machine is switched off, put to sleep or reset.

#define LOCAL_APIC 0xFEE00000ULL
#define IO_APIC    0xFEC00000ULL

enum
{
    VECTOR = 0x51,

    // ACPI 6.5, 4.8.3.1 and 4.8.3.2: the events, and the type of sleep with the bit that begins it.
    TIMER_EVENT = 0x0001,
    BUTTON_EVENT = 0x0100,
    ACPI_IS_ON = 0x0001,
    TYPE_SHIFT = 10,
    TYPE_BITS = 7 << TYPE_SHIFT,
    BEGIN_SLEEP = 0x2000,

    // 4.8.3.3: the timer runs at 3.579545 MHz.
    TIMER_RATE = 3579545,

    // RST_CNT of the chipset: the kind of the reset, and the bit whose rise resets.
    RESET_PORT = 0xCF9,
    HARD = 0x02,
    RESET = 0x04,

    KEYBOARD_DATA = 0x60,
    KEYBOARD_COMMAND = 0x64,
    WRITE_OUTPUT_PORT = 0xD1,
    PULSE_RESET = 0xFE,
};

static UINT16 g_status;
static UINT16 g_enable;
static UINT16 g_control;
static UINT16 g_timer;
static volatile UINT32 g_interrupts;
static volatile UINT16 g_seen;

// The interrupt at which the handler takes the event back.
static UINT32 g_taken_back_at;

static UINT16 port_at(const UINT8* fixed, UINTN offset)
{
    return *(const UINT16*)(fixed + offset);
}

static VOID EFIAPI on_event(UINT64* frame)
{
    (VOID) frame;
    g_seen = __inword(g_status);

    if (++g_interrupts >= g_taken_back_at)
    {
        __outword(g_status, g_seen);
    }

    *(volatile UINT32*)(LOCAL_APIC + 0xB0) = 0;
}

static VOID write_line(UINT32 line, UINT32 high, UINT32 low)
{
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * line + 1;
    *(volatile UINT32*)(IO_APIC + 0x10) = high;
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * line;
    *(volatile UINT32*)(IO_APIC + 0x10) = low;
}

// The input of the I/O APIC that an interrupt of the PC's old numbering is at, with its polarity and its trigger mode:
// what the table of the interrupt controllers says where it names the interrupt, and the bus's own way where it does
// not.
static VOID find_line(UINT32 interrupt, UINT32* line, UINT32* mode)
{
    const ACPI_TABLE_HEADER* table = find_description_table("APIC");

    *line = interrupt;
    *mode = 0;

    for (UINT32 at = 44; table != NULL && at < table->Length; at += ((const UINT8*)table)[at + 1])
    {
        const UINT8* entry = (const UINT8*)table + at;

        if (entry[0] == 2 && entry[3] == interrupt)
        {
            const UINT16 flags = *(const UINT16*)(entry + 8);

            *line = *(const UINT32*)(entry + 4);
            *mode = ((flags & 3) == 3 ? 1U << 13 : 0) | ((flags >> 2 & 3) == 3 ? 1U << 15 : 0);
        }
    }
}

static VOID connect_interrupt(const UINT8* fixed)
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
    EFI_PHYSICAL_ADDRESS page = 0;

    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &page);
    g_system->BootServices->CopyMem((VOID*)page, (VOID*)reads_segment, sizeof(reads_segment));

    UINT8* handler = (UINT8*)page + 16;
    make_handler(handler, on_event, FALSE);
    __sidt(&table);
    set_gate(table.Base, VECTOR, handler, ((UINT16(EFIAPI*)(void))page)());

    UINT32 line = 0;
    UINT32 mode = 0;

    find_line(port_at(fixed, 46), &line, &mode);
    *(volatile UINT32*)(LOCAL_APIC + 0xF0) |= 0x100;
    write_line(line, *(volatile UINT32*)(LOCAL_APIC + 0x20) & 0xFF000000, VECTOR | mode);
}

static VOID wait_for_interrupts(UINT32 count)
{
    g_interrupts = 0;
    g_taken_back_at = count;

    for (UINT32 i = 0; g_interrupts < count && i < 2000000; ++i)
    {
        _enable();
        __halt();
        _disable();
    }
}

static VOID check_timer_event(const UINT8* fixed)
{
    const UINT32 top = 0x80000000;

    // The upper half of the timer's turn: 2^31 ticks are ten minutes, less 41 milliseconds.
    const UINT64 half_turn = 600ULL * 1000000;

    __outword(g_enable, 0);
    __outword(g_status, 0xFFFF);

    const UINT16 before = __inword(g_status);

    g_system->BootServices->Stall(half_turn);

    const UINT16 after = __inword(g_status);

    __outword(g_status, 0);
    __outword(g_status, BUTTON_EVENT);

    const UINT16 kept = __inword(g_status);

    __outword(g_status, TIMER_EVENT);

    check(
        (fixed[112] & 1) != 0 && (before & TIMER_EVENT) == 0 && (after & TIMER_EVENT) != 0 && (kept & TIMER_EVENT) != 0
            && (__inword(g_status) & TIMER_EVENT) == 0,
        L"the turn of the timer's highest bit is an event, which a written 1 takes back and nothing else"
    );

    connect_interrupt(fixed);

    const UINT32 begin = __indword(g_timer);

    __outword(g_enable, TIMER_EVENT);
    wait_for_interrupts(1);

    const UINT32 end = __indword(g_timer);

    check(
        g_interrupts == 1 && g_seen == TIMER_EVENT && ((begin ^ end) & top) != 0 && (end & ~top) < TIMER_RATE / 100,
        L"the event wakes a halted processor with ACPI's interrupt, when the timer turns"
    );

    wait_for_interrupts(3);

    check(
        g_interrupts == 3 && __inword(g_status) == 0,
        L"the interrupt is a level: it comes again until the event is taken back"
    );

    __outword(g_enable, 0);
    __outword(g_control, __inword(g_control) | 6 << TYPE_SHIFT);

    const UINT16 control = __inword(g_control);
    __outword(g_control, control & ~TYPE_BITS);

    check(
        (control & (TYPE_BITS | BEGIN_SLEEP)) == 6 << TYPE_SHIFT && (control & ACPI_IS_ON) != 0
            && (__inword(g_control) & TYPE_BITS) == 0,
        L"the type of sleep alone puts no machine to sleep"
    );
}

// Name (\_S5, Package () { type, ...): the first number behind the package's length and its count.
static UINT16 type_of_off(const UINT8* fixed)
{
    const ACPI_TABLE_HEADER* table = *(const ACPI_TABLE_HEADER* const*)(fixed + 140);
    const UINT8* code = (const UINT8*)table;

    for (UINT32 i = sizeof(ACPI_TABLE_HEADER); i + 12 < table->Length; ++i)
    {
        if (same_bytes(code + i, "_S5_", 4) && code[i + 4] == 0x12)
        {
            const UINT8* number = code + i + 6 + (code[i + 5] >> 6) + 1;
            return *number == 0x0A ? number[1] : *number;
        }
    }

    return 0;
}

static VOID sleep(UINT16 type)
{
    __outword(g_control, type << TYPE_SHIFT);
    __outword(g_control, type << TYPE_SHIFT | BEGIN_SLEEP);
}

static VOID switch_off_by_button(const UINT8* fixed)
{
    connect_interrupt(fixed);
    __outword(g_status, 0xFFFF);
    __outword(g_enable, BUTTON_EVENT);
    wait_for_interrupts(1);

    check(
        g_interrupts == 1 && g_seen == BUTTON_EVENT && __inword(g_status) == 0,
        L"the power button wakes the machine with an event"
    );

    sleep(type_of_off(fixed));
}

static BOOLEAN end_machine(const CHAR16* way, const UINT8* fixed)
{
    switch (way[0])
    {
    case L'o':
        sleep(type_of_off(fixed));
        return TRUE;

    case L'z':
        sleep((type_of_off(fixed) + 1) & 7);
        return TRUE;

    case L'b':
        switch_off_by_button(fixed);
        return TRUE;

    case L's':
        __outbyte(RESET_PORT, 0);
        __outbyte(RESET_PORT, RESET);

        return TRUE;

    case L'h':
        __outbyte(RESET_PORT, HARD);
        __outbyte(RESET_PORT, HARD | RESET);

        return TRUE;

    case L'k':
        __outbyte(KEYBOARD_COMMAND, PULSE_RESET);
        return TRUE;

    case L'l':
        // Every line of the output port stays as it is but the lowest, which is the processor's reset.
        __outbyte(KEYBOARD_COMMAND, WRITE_OUTPUT_PORT);
        __outbyte(KEYBOARD_DATA, 0xDE);

        return TRUE;

    case L'd':
        g_system->RuntimeServices->ResetSystem(2, EFI_SUCCESS, 0, NULL);
        return TRUE;

    default:
        return FALSE;
    }
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    const UINT8* fixed = (const UINT8*)find_description_table("FACP");

    if (fixed == NULL)
    {
        check(FALSE, L"the fixed table names the power management registers");
        return;
    }

    g_status = port_at(fixed, 56);
    g_enable = g_status + fixed[88] / 2;
    g_control = port_at(fixed, 64);
    g_timer = port_at(fixed, 76);

    if (loaded->LoadOptionsSize != 0 && end_machine((const CHAR16*)loaded->LoadOptions, fixed))
    {
        check(FALSE, L"the machine is not what it was behind its end");
        return;
    }

    // The boot manager gives a program five minutes.
    g_system->BootServices->SetWatchdogTimer(0, 0, 0, NULL);
    check_timer_event(fixed);
}
