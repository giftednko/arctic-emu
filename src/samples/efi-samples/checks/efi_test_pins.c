#include "efi_checks.h"

#include <intrin.h>

// The ways of the PCI functions' interrupt pins to the old interrupt controllers, for a system that has no use for the
// I/O APIC: the registers of the bridge to the old devices that lead them there (Intel I/O Controller Hub 9, 13.1),
// what the functions say of their line, and what the namespace has for it. The interrupt is the SATA controller's.

#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL

// The event timer counts 100 MHz.
#define MILLISECOND 100000ULL

enum
{
    BRIDGE = 0,
    STORAGE = 2,
    ROUTES_A_TO_D = 0x60,
    ROUTES_E_TO_H = 0x68,
    INTERRUPT = 0x3C,
    LEADS_NOWHERE = 0x80,

    FIRST = 0x20,
    FIRST_MASK = 0x21,
    SECOND = 0xA0,
    SECOND_MASK = 0xA1,
    FIRST_LEVELS = 0x4D0,
    SECOND_LEVELS = 0x4D1,
    END = 0x20,
    READ_REQUESTS = 0x0A,
    READ_SERVICE = 0x0B,
    FIRST_BASE = 0x90,
    SECOND_BASE = 0x98,
    CASCADE = 2,
    OTHER_LINE = 5,

    // The I/O APIC's line of the pin, whose interrupt is as a level, and low.
    PIN_LINE = 16,
    THROUGH_IO_APIC = 0x71,
    BY_LEVEL = 0xA000,
    MASKED = 0x10000,

    // The registers of the controller, and of its first port.
    GLOBAL_CONTROL = 0x04 / 4,
    GLOBAL_STATUS = 0x08 / 4,
    PORT = 0x100 / 4,
    COMMAND_LIST = PORT + 0x00 / 4,
    RECEIVED = PORT + 0x08 / 4,
    PORT_STATUS = PORT + 0x10 / 4,
    PORT_ENABLE = PORT + 0x14 / 4,
    PORT_COMMAND = PORT + 0x18 / 4,
    LINK_ERROR = PORT + 0x30 / 4,
    ISSUED = PORT + 0x38 / 4,
};

static volatile UINT32* g_storage;
static volatile UINT32 g_calls;
static volatile UINT32 g_apic_calls;
static volatile UINT32 g_calls_before_status;

static UINT32 configuration(UINT32 function, UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (0x1F << 11) | (function << 8) | offset);
    return __indword(0xCFC);
}

static VOID configure(UINT32 function, UINT32 offset, UINT32 value)
{
    __outdword(0xCF8, 0x80000000 | (0x1F << 11) | (function << 8) | offset);
    __outdword(0xCFC, value);
}

static VOID lead_first_pin(UINT8 route)
{
    configure(BRIDGE, ROUTES_A_TO_D, (configuration(BRIDGE, ROUTES_A_TO_D) & 0xFFFFFF00) | route);
}

static VOID wait(UINT64 time)
{
    const volatile UINT64* counter = (const volatile UINT64*)(EVENT_TIMER + 0xF0);
    const UINT64 begin = *counter;

    while (*counter - begin < time)
    {
    }
}

static VOID take_status_back(void)
{
    g_storage[PORT_STATUS] = g_storage[PORT_STATUS];
    g_storage[GLOBAL_STATUS] = g_storage[GLOBAL_STATUS];
}

static VOID count_call(volatile UINT32* calls)
{
    if (++*calls >= g_calls_before_status)
    {
        take_status_back();
    }
}

static VOID EFIAPI on_line_of_first(UINT64* frame)
{
    (VOID) frame;
    count_call(&g_calls);
    __outbyte(FIRST, END);
}

static VOID EFIAPI on_line_of_second(UINT64* frame)
{
    (VOID) frame;
    count_call(&g_calls);
    __outbyte(SECOND, END);
    __outbyte(FIRST, END);
}

static VOID EFIAPI on_line_of_io_apic(UINT64* frame)
{
    (VOID) frame;
    count_call(&g_apic_calls);
    *(volatile UINT32*)0xFEE000B0ULL = 0;
}

static VOID set_io_apic_line(UINT32 low)
{
    *(volatile UINT32*)IO_APIC = 0x11 + 2 * PIN_LINE;
    *(volatile UINT32*)(IO_APIC + 0x10) = *(volatile UINT32*)0xFEE00020ULL & 0xFF000000;
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * PIN_LINE;
    *(volatile UINT32*)(IO_APIC + 0x10) = low;
}

static VOID mask_all_but(UINT32 lines)
{
    __outbyte(FIRST_MASK, (UINT8)~lines);
    __outbyte(SECOND_MASK, (UINT8)(~lines >> 8));
}

static VOID set_up_controllers(void)
{
    static const UINT8 bases[2] = {FIRST_BASE, SECOND_BASE};
    static const UINT8 cascaded[2] = {1 << CASCADE, CASCADE};

    for (UINT16 i = 0; i < 2; ++i)
    {
        const UINT16 port = i == 0 ? FIRST : SECOND;
        __outbyte(port, 0x11);
        __outbyte(port + 1, bases[i]);
        __outbyte(port + 1, cascaded[i]);
        __outbyte(port + 1, 0x01);
    }

    mask_all_but(0);
}

static UINT32 requests(void)
{
    __outbyte(FIRST, READ_REQUESTS);
    __outbyte(SECOND, READ_REQUESTS);

    return __inbyte(FIRST) | ((UINT32)__inbyte(SECOND) << 8);
}

// IDENTIFY DEVICE, whose end the controller's pin tells of, and a moment in which its interrupts come.
static VOID ask_disk(UINT8* memory, UINT32 calls_before_status)
{
    g_calls = 0;
    g_apic_calls = 0;
    g_calls_before_status = calls_before_status;

    UINT32* header = (UINT32*)memory;
    UINT8* table = memory + 0x800;

    header[0] = 5 | (1U << 16);
    header[1] = 0;
    *(UINT64*)(header + 2) = (UINT64)table;

    table[0] = 0x27;
    table[1] = 0x80;
    table[2] = 0xEC;

    *(UINT64*)(table + 0x80) = (UINT64)memory + 0x1000;
    *(UINT32*)(table + 0x8C) = 511;
    g_storage[ISSUED] = 1;
    _enable();
    wait(MILLISECOND);
    _disable();
}

static VOID check_registers(UINT32 line)
{
    const UINT32 first = configuration(BRIDGE, ROUTES_A_TO_D);
    const UINT32 last = configuration(BRIDGE, ROUTES_E_TO_H);
    UINT32 levels = 0;

    for (UINT32 i = 0; i < 4; ++i)
    {
        levels |= 1U << (first >> 8 * i & 0xF) | 1U << (last >> 8 * i & 0xF);
    }

    const UINT32 are_levels = __inbyte(FIRST_LEVELS) | ((UINT32)__inbyte(SECOND_LEVELS) << 8);

    configure(BRIDGE, ROUTES_A_TO_D, 0xFFFFFFFF);
    configure(BRIDGE, ROUTES_E_TO_H, 0);

    const BOOLEAN kept = configuration(BRIDGE, ROUTES_A_TO_D) == 0x8F8F8F8F
        && configuration(BRIDGE, ROUTES_E_TO_H) == 0;

    configure(BRIDGE, ROUTES_A_TO_D, first);
    configure(BRIDGE, ROUTES_E_TO_H, last);

    check(
        line == (first & 0xFF) && (configuration(STORAGE, INTERRUPT) >> 8 & 0xFF) == 1 && (0xDEF8 >> line & 1) != 0
            && (are_levels & levels) == levels && kept,
        L"the bridge leads each pin to a line of the old controllers that takes levels, and a function names the line "
        L"of its own"
    );
}

static VOID check_ways(UINT8* memory, UINT32 line)
{
    mask_all_but(1U << line | 1U << CASCADE);
    ask_disk(memory, 3);

    const UINT32 by_level = g_calls;
    const UINT32 left = requests() >> line & 1;

    check(
        by_level == 3 && left == 0,
        L"the controller's interrupt comes through the old controllers for as long as its pin is held"
    );

    // Held while nobody takes it, and led elsewhere meanwhile.
    mask_all_but(0);
    ask_disk(memory, 1);

    const UINT32 at_first = requests();

    lead_first_pin(LEADS_NOWHERE | OTHER_LINE);

    const UINT32 at_none = requests();

    lead_first_pin(OTHER_LINE);
    __outbyte(FIRST_LEVELS, 1 << OTHER_LINE);

    const UINT32 at_other = requests();

    mask_all_but(1 << OTHER_LINE);
    _enable();
    wait(MILLISECOND);
    _disable();

    const UINT32 moved = g_calls;
    const UINT32 lines = 1U << line | 1U << OTHER_LINE;

    check(
        (at_first & lines) == 1U << line && (at_none & lines) == 0 && (at_other & lines) == 1U << OTHER_LINE
            && moved == 1 && (requests() & lines) == 0,
        L"a register of the bridge moves a pin to another line, or cuts it off, also while it is held"
    );

    // The I/O APIC's line is there whatever the register says, and the line of the old controllers is none of its.
    lead_first_pin(LEADS_NOWHERE);
    mask_all_but(0);
    set_io_apic_line(BY_LEVEL | THROUGH_IO_APIC);
    ask_disk(memory, 1);
    set_io_apic_line(MASKED);
    check(g_apic_calls == 1 && g_calls == 0, L"the pin's own line of the I/O APIC has it however the register stands");
    lead_first_pin((UINT8)line);
}

static const UINT8* find(const UINT8* at, const UINT8* end, const VOID* bytes, UINTN size)
{
    for (; at + size <= end; ++at)
    {
        if (same_bytes(at, bytes, size))
        {
            return at;
        }
    }

    return NULL;
}

static VOID check_namespace(void)
{
    // OperationRegion (..., PCI_Config, 0x60, 0x0C), the hardware identifier of a link device, and the way of the
    // controller's pin A to the first of them: Package () { 0x001FFFFF, 0, \_SB.PCI0.LPCB.LNKA, 0 }.
    static const UINT8 region[] = {0x02, 0x0A, 0x60, 0x0A, 0x0C};
    static const UINT8 link[] = {0x08, '_', 'H', 'I', 'D', 0x0C, 0x41, 0xD0, 0x0C, 0x0F};

    static const UINT8 way[] = {
        0x04, 0x0C, 0xFF, 0xFF, 0x1F, 0x00, 0x00, '\\', 0x2F, 0x04, '_', 'S', 'B',  '_',
        'P',  'C',  'I',  '0',  'L',  'P',  'C',  'B',  'L',  'N',  'K', 'A', 0x00,
    };

    static const UINT8 told[] = {'\\', '_', 'P', 'I', 'C', 0x01};
    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    const ACPI_TABLE_HEADER* table = (const ACPI_TABLE_HEADER*)(UINTN) * (const UINT32*)(fixed + 40);
    const UINT8* begin = (const UINT8*)table;
    const UINT8* end = begin + table->Length;
    UINT32 links = 0;

    for (const UINT8* at = find(begin, end, link, sizeof(link)); at != NULL; at = find(at + 1, end, link, sizeof(link)))
    {
        ++links;
    }

    check(
        find(begin, end, region, sizeof(region)) != NULL && links == 8 && find(begin, end, way, sizeof(way)) != NULL
            && find(begin, end, told, sizeof(told)) != NULL,
        L"the namespace has the registers of the ways, a device for each of the eight, and is told which controllers a "
        L"system uses"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    EFI_PHYSICAL_ADDRESS pages = 0;

    if (g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderData, 2, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"memory for the disk's commands");
        return;
    }

    UINT8* memory = (UINT8*)pages;
    g_system->BootServices->SetMem(memory, 0x2000, 0);

    _disable();
    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 1;
    set_up_controllers();

    for (UINTN i = 0; i < 8; ++i)
    {
        catch_interrupt(FIRST_BASE + i, on_line_of_first);
        catch_interrupt(SECOND_BASE + i, on_line_of_second);
    }

    catch_interrupt(THROUGH_IO_APIC, on_line_of_io_apic);
    *(volatile UINT32*)0xFEE000F0ULL = 0x1FF;

    // The first local interrupt, by which the old controllers reach the processor.
    *(volatile UINT32*)0xFEE00350ULL = 0x700;

    g_storage = (volatile UINT32*)(UINTN)(configuration(STORAGE, 0x24) & ~0xFU);
    *(volatile UINT64*)(g_storage + COMMAND_LIST) = (UINT64)memory;
    *(volatile UINT64*)(g_storage + RECEIVED) = (UINT64)memory + 0x400;

    g_storage[PORT_COMMAND] |= 0x10;
    g_storage[PORT_COMMAND] |= 0x01;
    g_storage[LINK_ERROR] = g_storage[LINK_ERROR];

    take_status_back();
    g_storage[PORT_ENABLE] = 2;
    g_storage[GLOBAL_CONTROL] |= 2;

    const UINT32 line = configuration(STORAGE, INTERRUPT) & 0xFF;
    check_registers(line);
    check_ways(memory, line);
    check_namespace();

    g_storage[GLOBAL_CONTROL] &= ~2U;
    g_storage[PORT_ENABLE] = 0;
    g_storage[PORT_COMMAND] &= ~0x01U;
    g_storage[PORT_COMMAND] &= ~0x10U;

    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 0;
}
