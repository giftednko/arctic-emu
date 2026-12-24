#include "efi_checks.h"

#include <intrin.h>

// The PCI bus without the firmware's protocols: the configuration space in memory beside its ports (PCI Firmware
// Specification 3.2, chapter 4), the capabilities of a function (PCI Local Bus Specification 3.0, 6.7 and 6.8, and PCI
// Bus Power Management Interface Specification 1.2), and the link and the interrupts of the SATA controller (Serial ATA
// AHCI 1.3.1, 3.3.11 and 10.7.2).

#define LOCAL_APIC ((volatile UINT32*)0xFEE00000ULL)
#define IO_APIC    ((volatile UINT32*)0xFEC00000ULL)

enum
{
    CONTROLLER = (0x1F << 15) | (2 << 12),
    OTHER_BUS = 1 << 20,
    NOBODY = 0x1E << 15,

    COMMAND = 0x04,
    STATUS = 0x06,
    REGISTERS = 0x24,
    CAPABILITIES = 0x34,
    INTERRUPT_LINE = 0x3C,
    // The line of the I/O APIC that the controller's pin is.
    CONTROLLER_LINE = 16,
    BRIDGE_SPACE = 0x60,

    POWER = 0x01,
    MESSAGES = 0x05,
    HAS_CAPABILITIES = 0x10,
    INTERRUPT_PENDING = 0x08,

    CONTROL = 0x04 / 4,
    INTERRUPT_STATUS = 0x08 / 4,
    VERSION = 0x10 / 4,
    CONTROLLER_RESET = 0x1,
    INTERRUPTS_ENABLED = 0x2,

    PORT = 0x100 / 4,
    PORT_LIST = PORT,
    PORT_RECEIVED = PORT + 0x08 / 4,
    PORT_STATUS = PORT + 0x10 / 4,
    PORT_ENABLE = PORT + 0x14 / 4,
    PORT_COMMAND = PORT + 0x18 / 4,
    PORT_TASK_FILE = PORT + 0x20 / 4,
    PORT_LINK = PORT + 0x28 / 4,
    PORT_LINK_CONTROL = PORT + 0x2C / 4,
    PORT_LINK_ERROR = PORT + 0x30 / 4,
    PORT_ISSUED = PORT + 0x38 / 4,
    STARTED = 0x1,
    RECEIVES = 0x10,

    MESSAGE_VECTOR = 0x83,
    LINE_VECTOR = 0x93,
};

static volatile UINT8* g_space;
static volatile UINT32* g_registers;
static volatile UINT32 g_messages;
static volatile UINT32 g_line_calls;

static UINT32 by_ports(UINT32 place, UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (place >> 4) | offset);
    return __indword(0xCFC);
}

static UINT32 configuration(UINT32 offset)
{
    return *(volatile UINT32*)(g_space + CONTROLLER + offset);
}

static VOID set_configuration(UINT32 offset, UINT32 value)
{
    *(volatile UINT32*)(g_space + CONTROLLER + offset) = value;
}

static BOOLEAN check_tables(VOID)
{
    const UINT8* table = (const UINT8*)find_description_table("MCFG");
    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    UINT64 base = 0;

    if (table != NULL)
    {
        g_system->BootServices->CopyMem(&base, (VOID*)(table + 44), sizeof(base));
    }

    check(
        table != NULL && *(const UINT32*)(table + 4) == 60 && *(const UINT16*)(table + 52) == 0 && table[54] == 0
            && table[55] == 255 && base != 0 && by_ports(0, BRIDGE_SPACE) == ((UINT32)base | 1)
            && by_ports(0, BRIDGE_SPACE + 4) == base >> 32 && fixed != NULL && (*(const UINT16*)(fixed + 109) & 8) == 0,
        L"the tables tell where the configuration space of every bus is in memory, as the host bridge does, and allow "
        L"messages"
    );

    g_space = (volatile UINT8*)base;

    return base != 0;
}

static VOID check_space(VOID)
{
    UINTN functions = 0;
    BOOLEAN same = TRUE;
    BOOLEAN ends = TRUE;

    for (UINT32 place = 0; place < OTHER_BUS; place += 0x1000)
    {
        const volatile UINT32* function = (const volatile UINT32*)(g_space + place);
        same = same && function[0] == by_ports(place, 0);

        if (function[0] == 0xFFFFFFFF)
        {
            continue;
        }

        ++functions;

        for (UINT32 i = 0; i < 64; ++i)
        {
            same = same && function[i] == by_ports(place, i * 4);
        }

        ends = ends && function[0x100 / 4] == 0 && function[0xFFC / 4] == 0;
    }

    check(
        functions >= 3 && same && ends && *(volatile UINT32*)(g_space + OTHER_BUS) == 0xFFFFFFFF,
        L"every function is in memory what it is behind the ports, and has nothing behind its 256 bytes"
    );

    const UINT32 whole = configuration(0);
    const UINT32 line = configuration(INTERRUPT_LINE);

    const BOOLEAN parts = *(volatile UINT16*)(g_space + CONTROLLER + 2) == whole >> 16
        && g_space[CONTROLLER + 1] == (UINT8)(whole >> 8)
        && *(volatile UINT64*)(g_space + CONTROLLER) == ((UINT64)configuration(4) << 32 | whole);

    g_space[CONTROLLER + INTERRUPT_LINE] = 0x5A;
    set_configuration(0, 0x12345678);

    const UINT32 written = by_ports(CONTROLLER, INTERRUPT_LINE);

    set_configuration(INTERRUPT_LINE, line);

    check(
        parts && written == ((line & ~0xFFU) | 0x5A) && by_ports(CONTROLLER, 0) == whole
            && by_ports(CONTROLLER, INTERRUPT_LINE) == line,
        L"it is read in every width, and written where the ports write"
    );
}

static UINT32 find_capability(UINT8 kind)
{
    UINT32 place = (configuration(STATUS & ~3U) >> 16 & HAS_CAPABILITIES) != 0 ? configuration(CAPABILITIES) & 0xFC : 0;

    for (UINTN i = 0; place != 0 && i < 48; ++i)
    {
        const UINT32 head = configuration(place);

        if ((head & 0xFF) == kind)
        {
            return place;
        }

        place = head >> 8 & 0xFC;
    }

    return 0;
}

static VOID check_power(VOID)
{
    const UINT32 place = find_capability(POWER);

    if (place == 0)
    {
        check(FALSE, L"the SATA controller can be turned off by its power management");
        return;
    }

    const UINT32 control = place + 4;
    const UINT32 version = g_registers[VERSION];
    const UINT32 before = configuration(control);
    const UINT32 base = configuration(REGISTERS);

    set_configuration(control, before | 1);

    const UINT32 light = configuration(control) & 3;
    const BOOLEAN offered = (configuration(place) >> 16 & 0x200) != 0;

    set_configuration(control, before | 3);

    const UINT32 off = configuration(control) & 3;
    const UINT32 silent = g_registers[VERSION];

    set_configuration(control, before & ~3U);

    check(
        (before & 3) == 0 && !offered && light == 0 && off == 3 && silent == 0xFFFFFFFF
            && configuration(REGISTERS) == base && version != 0xFFFFFFFF && g_registers[VERSION] == version,
        L"the SATA controller is silent while its power management has it off, and has kept all it had when it is on "
        L"again"
    );
}

static VOID check_link(VOID)
{
    const UINT32 before = g_registers[PORT_LINK_CONTROL];

    g_registers[PORT_LINK_CONTROL] = 0x301;

    const UINT32 resetting = g_registers[PORT_LINK] & 0xF;

    g_registers[PORT_LINK_CONTROL] = 0x300;

    const BOOLEAN kept = g_registers[PORT_LINK_CONTROL] == 0x300 && g_registers[PORT_LINK] == 0x133;

    g_registers[PORT_LINK_CONTROL] = 0x311;
    g_registers[PORT_LINK_CONTROL] = 0x310;

    const UINT32 slow = g_registers[PORT_LINK];

    g_registers[PORT_LINK_CONTROL] = 0x304;

    const BOOLEAN off = g_registers[PORT_LINK] == 4 && (g_registers[PORT_TASK_FILE] & 0xFF) == 0x7F;

    g_registers[PORT_LINK_CONTROL] = 0x301;
    g_registers[PORT_LINK_CONTROL] = before;

    check(
        resetting != 3 && kept && slow == 0x113 && off && g_registers[PORT_LINK] == 0x133
            && (g_registers[PORT_TASK_FILE] & 0xFF) == 0x50,
        L"the disk's link is reset, limited in its speed and turned off, and its control register reads as it was "
        L"written"
    );
}

static VOID EFIAPI on_message(UINT64* frame)
{
    (VOID) frame;
    ++g_messages;
    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID forget_reasons(VOID)
{
    g_registers[PORT_STATUS] = g_registers[PORT_STATUS];
    g_registers[INTERRUPT_STATUS] = g_registers[INTERRUPT_STATUS];
}

static VOID EFIAPI on_line(UINT64* frame)
{
    (VOID) frame;
    ++g_line_calls;
    forget_reasons();
    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID set_line(UINT32 line, UINT32 entry)
{
    IO_APIC[0] = 0x11 + 2 * line;
    IO_APIC[4] = LOCAL_APIC[0x20 / 4] & 0xFF000000;
    IO_APIC[0] = 0x10 + 2 * line;
    IO_APIC[4] = entry;
}

static VOID spin(VOID)
{
    for (volatile UINTN turns = 0; turns < 2000; ++turns)
    {
    }
}

static BOOLEAN read_sector(VOID)
{
    g_registers[PORT_ISSUED] = 1;

    for (UINTN turns = 0; g_registers[PORT_ISSUED] != 0 && turns < 100000; ++turns)
    {
    }

    spin();

    return g_registers[PORT_ISSUED] == 0;
}

static VOID check_messages(VOID)
{
    const UINT32 place = find_capability(MESSAGES);

    if (place == 0)
    {
        check(FALSE, L"the SATA controller sends its interrupts as messages");
        return;
    }

    const UINT32 control = configuration(place);
    const UINT32 data = place + ((control >> 16 & 0x80) != 0 ? 12 : 8);

    catch_interrupt(MESSAGE_VECTOR, on_message);
    catch_interrupt(LINE_VECTOR, on_line);
    LOCAL_APIC[0xF0 / 4] |= 0x100;
    set_line(CONTROLLER_LINE, 0xA000 | LINE_VECTOR);
    forget_reasons();

    set_configuration(place + 4, 0xFEE00000 | (LOCAL_APIC[0x20 / 4] >> 24 << 12));
    set_configuration(data, MESSAGE_VECTOR);
    set_configuration(place, control | 0x10000);

    g_registers[PORT_ENABLE] = 1;
    g_registers[CONTROL] |= INTERRUPTS_ENABLED;
    _enable();

    const BOOLEAN first = read_sector() && g_messages == 1 && (configuration(COMMAND) >> 16 & INTERRUPT_PENDING) != 0;
    const BOOLEAN pending = read_sector() && g_messages == 1;

    forget_reasons();

    const BOOLEAN next = read_sector() && g_messages == 2;

    check(
        first && pending && next && g_line_calls == 0,
        L"the controller sends a message for what is new, none for what it has told already, and leaves its pin alone"
    );

    g_registers[INTERRUPT_STATUS] = 1;
    spin();

    const UINT32 again = g_messages;

    set_configuration(place, control);
    spin();

    check(
        again == 3 && g_messages == 3 && g_line_calls == 1 && (configuration(COMMAND) >> 16 & INTERRUPT_PENDING) == 0,
        L"it sends another for what is left when it is told that all is done, and holds its pin once messages are off"
    );

    set_line(CONTROLLER_LINE, 0x10000);
    g_registers[CONTROL] &= ~(UINT32)INTERRUPTS_ENABLED;
    g_registers[PORT_ENABLE] = 0;
    release_interrupt(MESSAGE_VECTOR);
    release_interrupt(LINE_VECTOR);
}

static VOID check_resets(UINT32 command)
{
    read_sector();

    g_registers[PORT_COMMAND] = command & ~(UINT32)(STARTED | RECEIVES);
    g_registers[PORT_LINK_CONTROL] = 0x301;
    g_registers[PORT_LINK_CONTROL] = 0x300;

    const UINT32 kept = g_registers[PORT_STATUS] & 1;

    g_registers[CONTROL] |= CONTROLLER_RESET;

    check(
        kept == 1 && (g_registers[CONTROL] & CONTROLLER_RESET) == 0 && (g_registers[PORT_STATUS] & 1) == 0
            && g_registers[PORT_LINK_CONTROL] == 0,
        L"what a port has to report outlasts a reset of its link, and not one of the controller"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    if (!check_tables())
    {
        return;
    }

    check_space();
    g_registers = (volatile UINT32*)(UINT64)(configuration(REGISTERS) & ~0xFU);
    check_power();

    EFI_PHYSICAL_ADDRESS pages = 0;

    if (g_system->BootServices->AllocatePages(AllocateAnyPages, EfiBootServicesData, 2, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"memory for the controller");
        return;
    }

    const UINT32 command = g_registers[PORT_COMMAND];
    const UINT32 list = g_registers[PORT_LIST];
    const UINT32 received = g_registers[PORT_RECEIVED];

    g_registers[PORT_COMMAND] = command & ~(UINT32)(STARTED | RECEIVES);
    check_link();

    // READ DMA EXT of the first sector, as slot 0: the list of commands, what the port receives at 0x400, the command's
    // table at 0x800, and the sector in the second page.
    static const UINT8 read[] = {0x27, 0x80, 0x25, 0, 0, 0, 0, 0x40, 0, 0, 0, 0, 1};
    UINT32* memory = (UINT32*)pages;

    g_system->BootServices->SetMem(memory, 2 * 4096, 0);
    memory[0] = 5 | (1 << 16);
    memory[2] = (UINT32)pages + 0x800;
    g_system->BootServices->CopyMem((UINT8*)memory + 0x800, (VOID*)read, sizeof(read));
    memory[0x880 / 4] = (UINT32)pages + 4096;
    memory[0x88C / 4] = 512 - 1;

    g_registers[PORT_LIST] = (UINT32)pages;
    g_registers[PORT_RECEIVED] = (UINT32)pages + 0x400;
    g_registers[PORT_LINK_ERROR] = g_registers[PORT_LINK_ERROR];
    g_registers[PORT_COMMAND] = command | RECEIVES;
    g_registers[PORT_COMMAND] = command | RECEIVES | STARTED;

    check_messages();
    check_resets(command);

    g_registers[PORT_LIST] = list;
    g_registers[PORT_RECEIVED] = received;
    g_registers[PORT_COMMAND] = command;

    g_system->BootServices->FreePages(pages, 2);
}
