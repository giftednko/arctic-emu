#include "efi_checks.h"

#include <intrin.h>

// The machine's PCI bus and the SATA controller on it, which has the disk the firmware serves: the configuration
// space behind its two ports (PCI Local Bus Specification 3.0), the ACPI namespace that names the bus (ACPI 6.5),
// and the controller as the driver of a system uses it (Serial ATA AHCI 1.3.1), against the firmware's own block
// device for the same disk.

#define LOCAL_APIC ((volatile UINT32*)0xFEE00000ULL)
#define IO_APIC    ((volatile UINT32*)0xFEC00000ULL)

enum
{
    CONTROLLER_DEVICE = 0x1F,
    CONTROLLER_FUNCTION = 2,
    CONTROLLER_VECTOR = 0x42,
    // A port's registers, as indexes of 32 bits from the port's first.
    PORT_COMMAND_LIST = 0x00 / 4,
    PORT_RECEIVED = 0x08 / 4,
    PORT_STATUS = 0x10 / 4,
    PORT_ENABLE = 0x14 / 4,
    PORT_COMMAND = 0x18 / 4,
    PORT_TASK_FILE = 0x20 / 4,
    PORT_SIGNATURE = 0x24 / 4,
    PORT_LINK = 0x28 / 4,
    PORT_LINK_ERROR = 0x30 / 4,
    PORT_ACTIVE = 0x34 / 4,
    PORT_ISSUED = 0x38 / 4,
};

static EFI_GUID g_block_io = EFI_BLOCK_IO_PROTOCOL_GUID;
static UINT8 g_through_firmware[1024];
static volatile UINT32* g_controller;
static volatile UINTN g_controller_interrupts;

static UINT32 configuration(UINT32 device, UINT32 function, UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (device << 11) | (function << 8) | (offset & 0xFC));
    return __indword(0xCFC);
}

static VOID set_configuration(UINT32 device, UINT32 function, UINT32 offset, UINT32 value)
{
    __outdword(0xCF8, 0x80000000 | (device << 11) | (function << 8) | (offset & 0xFC));
    __outdword(0xCFC, value);
}

// The length an operation of ACPI's machine language has in front of what it holds, and in size the bytes that
// length takes itself.
static UINT32 package_length(const UINT8* at, UINT32* size)
{
    const UINT32 more = at[0] >> 6;
    UINT32 length = more == 0 ? at[0] & 0x3FU : at[0] & 0x0FU;

    for (UINT32 i = 0; i < more; ++i)
    {
        length |= (UINT32)at[1 + i] << (4 + 8 * i);
    }

    *size = more + 1;

    return length;
}

// How long a data object is - an integer, a buffer or a package - or 0 for anything else.
static UINT32 object_size(const UINT8* at)
{
    UINT32 size = 0;

    switch (at[0])
    {
    case 0x00:
    case 0x01:
        return 1;

    case 0x0A:
        return 2;

    case 0x0B:
        return 3;

    case 0x0C:
        return 5;

    case 0x0E:
        return 9;

    case 0x11:
    case 0x12:
        return 1 + package_length(at + 1, &size);

    default:
        return 0;
    }
}

static UINT64 integer_at(const UINT8* at)
{
    UINT64 value = 0;

    if (at[0] <= 0x01)
    {
        return at[0];
    }

    for (UINT32 i = 0; i + 1 < object_size(at); ++i)
    {
        value |= (UINT64)at[1 + i] << (8 * i);
    }

    return value;
}

// How long the name of an object is: names of four letters behind the root's backslash, where it has one.
static UINT32 name_size(const UINT8* at)
{
    const UINT32 root = at[0] == '\\' ? 1U : 0U;
    const UINT32 names = at[root] == 0x2E ? 2U : at[root] == 0x2F ? at[root + 1] : 1U;

    return root + (names == 1 ? 0U : names == 2 ? 1U : 2U) + 4 * names;
}

// How long the definition of an object is - a name, a method, a device, a region with its field, or the field of a
// buffer - or 0 for anything else.
static UINT32 definition_size(const UINT8* at)
{
    UINT32 size = 0;
    UINT32 length = 0;

    switch (at[0] == 0x5B ? 0x5B00 | at[1] : at[0])
    {
    case 0x08:
        length = 1 + name_size(at + 1);
        return object_size(at + length) == 0 ? 0 : length + object_size(at + length);

    case 0x14:
        return 1 + package_length(at + 1, &size);

    case 0x8B:
        length = 1 + name_size(at + 1);
        length += object_size(at + length);

        return length + name_size(at + length);

    case 0x5B80:
        length = 3 + name_size(at + 2);
        length += object_size(at + length);

        return length + object_size(at + length);

    case 0x5B81:
    case 0x5B82:
        return 2 + package_length(at + 2, &size);

    default:
        return 0;
    }
}

// Whether definitions follow one another from here to the end.
static BOOLEAN are_definitions(const UINT8* at, const UINT8* end)
{
    while (at < end && definition_size(at) != 0)
    {
        at += definition_size(at);
    }

    return at == end;
}

// The namespace of the differentiated table: \_SB.CPU0, and \_SB.PCI0 with its named objects and, behind them, the
// devices below the bus with theirs, each of which has to end where the next begins and the last where the scope ends,
// and behind the scope \_S5, the state the machine is off in, and what else there is up to the table's end. What comes
// back is the bus's resources, the line of the I/O APIC the controller's interrupt pin leads to, which of the keyboard
// and the mouse are named as a PC names them, and whether all of it was as the language has it.
static BOOLEAN walk_namespace(
    const ACPI_TABLE_HEADER* table,
    UINT32* memory_first,
    UINT32* memory_last,
    UINT32* line,
    UINT32* input
)
{
    const UINT8* code = (const UINT8*)table + sizeof(ACPI_TABLE_HEADER);
    const UINT8* whole = (const UINT8*)table + table->Length;
    UINT32 size = 0;

    if (code + 16 > whole || code[0] != 0x10)
    {
        return FALSE;
    }

    const UINT8* end = code + 1 + package_length(code + 1, &size);

    if (end + 8 > whole || code[1 + size] != '\\' || !same_bytes(code + 2 + size, "_SB_", 4))
    {
        return FALSE;
    }

    // Name (\_S5, Package () { type, type, 0, 0 }): the type of sleep is one of three bits.
    const UINT8* off = end + 6;

    if (end[0] != 0x08 || end[1] != '\\' || !same_bytes(end + 2, "_S5_", 4) || off[0] != 0x12
        || !are_definitions(off + object_size(off), whole) || integer_at(off + 3) == 0 || integer_at(off + 3) > 7)
    {
        return FALSE;
    }

    const UINT8* processor = code + 6 + size;

    if (processor[0] != 0x5B || processor[1] != 0x82)
    {
        return FALSE;
    }

    const UINT8* device = processor + 2 + package_length(processor + 2, &size);

    if (device + 8 > end || !same_bytes(processor + 2 + size, "CPU0", 4) || device[0] != 0x5B || device[1] != 0x82
        || device + 2 + package_length(device + 2, &size) != end || !same_bytes(device + 2 + size, "PCI0", 4))
    {
        return FALSE;
    }

    UINT32 found = 0;
    const UINT8* at = device + 6 + size;

    while (at + 6 <= end && at[0] == 0x08)
    {
        const UINT8* object = at + 5;
        const UINT32 length = object_size(object);

        if (length == 0 || object + length > end)
        {
            return FALSE;
        }

        if (same_bytes(at + 1, "_HID", 4))
        {
            // PNP0A03, a PCI bus.
            found |= integer_at(object) == 0x030AD041 ? 1 : 0;
        }
        else if (same_bytes(at + 1, "_CRS", 4) && object[0] == 0x11)
        {
            // The descriptors of the buffer, to the end tag; the one of memory of 32 bits has what is asked for.
            const UINT8* item = object + 1 + (package_length(object + 1, &size), size);
            item += object_size(item);

            while (item < object + length && item[0] != 0x79)
            {
                const UINT32 item_size = (item[0] & 0x80) != 0 ? 3U + item[1] + ((UINT32)item[2] << 8)
                                                               : 1U + (item[0] & 7U);

                if (item[0] == 0x87 && item[3] == 0)
                {
                    *memory_first = *(const UINT32*)(item + 10);
                    *memory_last = *(const UINT32*)(item + 14);
                    found |= *(const UINT32*)(item + 22) == *memory_last - *memory_first + 1 ? 2 : 0;
                }

                item += item_size;
            }

            found |= item + 2 == object + length ? 4 : 0;
        }

        at = object + length;
    }

    // Method (_PRT) { If (\PICM) { Return (Package () { ... } } ... }: the ways for a system that uses the I/O APIC.
    // The first entry: the device, the pin, no link device, the line.
    if (at + 8 <= end && at[0] == 0x14)
    {
        const UINT8* name = at + 1 + (package_length(at + 1, &size), size);
        const UINT8* condition = name + 6 + (package_length(name + 6, &size), size);
        const UINT8* object = condition + name_size(condition) + 1;

        if (same_bytes(name, "_PRT", 4) && name[5] == 0xA0 && condition[0] == '\\' && object[-1] == 0xA4
            && object[0] == 0x12)
        {
            const UINT8* entry = object + 2 + (package_length(object + 1, &size), size);
            const UINT8* value = entry + 2 + (package_length(entry + 1, &size), size);
            const UINT64 address = integer_at(value);

            value += object_size(value);

            const UINT64 pin = integer_at(value);

            value += object_size(value);

            const UINT64 source = integer_at(value);

            value += object_size(value);
            *line = (UINT32)integer_at(value);

            found |= entry[0] == 0x12 && address == (((UINT64)CONTROLLER_DEVICE << 16) | 0xFFFF) && pin == 0
                    && source == 0
                ? 8
                : 0;
        }

        at += definition_size(at);
    }

    while (at + 8 <= end && at[0] == 0x5B && at[1] == 0x82)
    {
        const UINT8* device_end = at + 2 + package_length(at + 2, &size);
        const UINT8* inner = at + 6 + size;
        UINT64 identity = 0;
        UINT32 ports = 0;
        UINT32 lines = 0;

        if (device_end > end)
        {
            return FALSE;
        }

        while (inner + 6 <= device_end && inner[0] == 0x08)
        {
            const UINT8* object = inner + 5;
            const UINT32 length = object_size(object);

            if (length == 0 || object + length > device_end)
            {
                return FALSE;
            }

            if (same_bytes(inner + 1, "_HID", 4))
            {
                identity = integer_at(object);
            }
            else if (same_bytes(inner + 1, "_CRS", 4) && object[0] == 0x11)
            {
                // A port that is decoded with 16 bits, one byte long, and the lines of an interrupt.
                const UINT8* item = object + 1 + (package_length(object + 1, &size), size);
                item += object_size(item);

                while (item < object + length && item[0] != 0x79)
                {
                    if (item[0] == 0x47 && item[1] == 1 && item[2] == item[4] && item[3] == 0 && item[5] == 0
                        && item[7] == 1)
                    {
                        ports |= item[2] == 0x60 ? 1 : item[2] == 0x64 ? 2 : 4;
                    }
                    else if (item[0] == 0x22)
                    {
                        lines |= item[1] | ((UINT32)item[2] << 8);
                    }

                    item += (item[0] & 0x80) != 0 ? 3U + item[1] + ((UINT32)item[2] << 8) : 1U + (item[0] & 7U);
                }

                if (item + 2 != object + length)
                {
                    return FALSE;
                }
            }

            inner = object + length;
        }

        if (!are_definitions(inner, device_end))
        {
            return FALSE;
        }

        // PNP0303, the keyboard of a PC, and PNP0F13, a PS/2 mouse.
        *input |= identity == 0x0303D041 && ports == 3 && lines == (1U << 1) ? 1 : 0;
        *input |= identity == 0x130FD041 && ports == 0 && lines == (1U << 12) ? 2 : 0;
        at = device_end;
    }

    return at == end && found == 15;
}

typedef struct
{
    VOID* at;
    UINT32 bytes;
} REGION;

// One command for the disk on the first port, in a slot of the command list: the frame to the disk with its
// command, address and count, and the regions of memory for its data. The port has run it when it comes back, or has
// failed.
static VOID give_command_in(
    UINT8* memory,
    UINT32 slot,
    UINT8 command,
    UINT64 sector,
    UINT16 count,
    const REGION* regions,
    UINT32 number,
    BOOLEAN queued
)
{
    volatile UINT32* port = g_controller + 0x100 / 4;
    UINT32* header = (UINT32*)(memory + slot * 0x20);
    UINT8* table = memory + 0x800;

    g_system->BootServices->SetMem(table, 0x100, 0);

    table[0] = 0x27;
    table[1] = 0x80;
    table[2] = command;
    table[4] = (UINT8)sector;
    table[5] = (UINT8)(sector >> 8);
    table[6] = (UINT8)(sector >> 16);
    table[7] = 0x40;
    table[8] = (UINT8)(sector >> 24);
    table[9] = (UINT8)(sector >> 32);
    table[10] = (UINT8)(sector >> 40);

    if (queued)
    {
        // A queued command has its count where the others have their features, and its tag in the count.
        table[3] = (UINT8)count;
        table[11] = (UINT8)(count >> 8);
        table[12] = (UINT8)(slot << 3);
    }
    else
    {
        table[12] = (UINT8)count;
        table[13] = (UINT8)(count >> 8);
    }

    for (UINT32 i = 0; i < number; ++i)
    {
        *(UINT64*)(table + 0x80 + i * 16) = (UINT64)regions[i].at;
        *(UINT32*)(table + 0x8C + i * 16) = regions[i].bytes - 1;
    }

    // Five double words of frame, the regions, and whether the data goes to the disk.
    header[0] = 5 | (number << 16) | (command == 0x35 || command == 0x61 ? 0x40U : 0);
    header[1] = 0;
    *(UINT64*)(header + 2) = (UINT64)table;

    if (queued)
    {
        port[PORT_ACTIVE] = 1U << slot;
    }

    port[PORT_ISSUED] = 1U << slot;

    const UINT32 any_error = 0x7D000000;

    for (UINTN turns = 0;
         ((port[PORT_ISSUED] | port[PORT_ACTIVE]) != 0) && (port[PORT_STATUS] & any_error) == 0 && turns < 1000000;
         ++turns)
    {
    }
}

static VOID give_command(
    UINT8* memory,
    UINT32 slot,
    UINT8 command,
    UINT64 sector,
    UINT16 count,
    VOID* data,
    UINT32 bytes,
    BOOLEAN queued
)
{
    const REGION region = {data, bytes};
    give_command_in(memory, slot, command, sector, count, &region, bytes != 0 ? 1 : 0, queued);
}

// The handler of the controller's interrupt. The first time it leaves the controller as it is, so that the line
// stays held; the second time it takes the controller's status back.
static VOID EFIAPI on_controller_interrupt(UINT64* frame)
{
    (VOID) frame;

    if (++g_controller_interrupts >= 2)
    {
        volatile UINT32* port = g_controller + 0x100 / 4;
        port[PORT_STATUS] = port[PORT_STATUS];
        g_controller[0x08 / 4] = g_controller[0x08 / 4];
    }

    LOCAL_APIC[0xB0 / 4] = 0;
}

VOID check_storage(VOID (*check)(BOOLEAN condition, const CHAR16* text))
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    const UINT32 bridge = configuration(0, 0, 0);
    const UINT32 old_devices = configuration(CONTROLLER_DEVICE, 0, 0x08);
    const UINT32 controller = configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x08);
    const UINT32 registers = configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x24);

    set_configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x24, 0xFFFFFFFF);

    const UINT32 sized = configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x24);

    set_configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x24, registers);
    __outdword(0xCF8, 0x80010000);

    const UINT32 other_bus = __indword(0xCFC);

    check(
        (bridge & 0xFFFF) == 0x8086 && (configuration(0, 0, 0x08) >> 8) == 0x060000 && (old_devices >> 8) == 0x060100
            && (configuration(CONTROLLER_DEVICE, 0, 0x0C) & 0x800000) != 0 && (controller >> 8) == 0x010601
            && (registers & 0xF) == 0 && registers != 0 && sized == 0xFFFFF800
            && configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x24) == registers
            && (configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x04) & 2) != 0
            && configuration(5, 0, 0) == 0xFFFFFFFF && other_bus == 0xFFFFFFFF,
        L"the PCI bus answers behind its two ports: a host bridge, the chipset's bridge and its SATA controller in "
        L"AHCI mode, whose registers take 2 KiB of memory, and every bit set where no device is"
    );

    const ACPI_TABLE_HEADER* fixed = find_description_table("FACP");
    const ACPI_TABLE_HEADER* differentiated = NULL;

    if (fixed != NULL)
    {
        boot->CopyMem((VOID*)&differentiated, (VOID*)((const UINT8*)fixed + 140), 8);
    }

    UINT32 memory_first = 0;
    UINT32 memory_last = 0;
    UINT32 line = 0;
    UINT32 input = 0;

    const BOOLEAN named = differentiated != NULL
        && walk_namespace(differentiated, &memory_first, &memory_last, &line, &input);

    check(
        named && registers >= memory_first && registers + 0x7FF <= memory_last
            && memory_first > (UINT32)(UINTN)&g_controller
            && (configuration(CONTROLLER_DEVICE, CONTROLLER_FUNCTION, 0x3C) >> 8 & 0xFF) == 1 && line < 24,
        L"the ACPI namespace names the PCI bus, with the memory behind the machine's own that it hands its devices and "
        L"the line of the I/O APIC that the controller's interrupt pin leads to, and the state the machine is off in"
    );

    check(
        named && input == 3,
        L"below the bus it names the keyboard, with the two ports of the keyboard controller and line 1, and the "
        L"mouse, with line 12"
    );

    UINTN count = 0;
    EFI_HANDLE* handles = NULL;
    EFI_BLOCK_IO_PROTOCOL* disk = NULL;
    EFI_BLOCK_IO_PROTOCOL* partition = NULL;

    boot->LocateHandleBuffer(ByProtocol, &g_block_io, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* device = NULL;

        if (boot->HandleProtocol(handles[i], &g_block_io, (VOID**)&device) == EFI_SUCCESS)
        {
            if (device->Media->LogicalPartition)
            {
                partition = device;
            }
            else
            {
                disk = device;
            }
        }
    }

    EFI_PHYSICAL_ADDRESS pages = 0;

    if (!named || disk == NULL || partition == NULL
        || boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 12, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"the SATA controller has the firmware's disk on its first port");
        return;
    }

    boot->SetMem((VOID*)pages, 4 * 0x1000, 0);

    UINT8* memory = (UINT8*)pages;
    UINT8* received = memory + 0x400;
    UINT8* data = memory + 0x1000;
    UINT8* code = memory + 0x2000;

    g_controller = (volatile UINT32*)(UINTN)(registers & ~0xFU);

    volatile UINT32* port = g_controller + 0x100 / 4;
    volatile UINT32* empty_port = g_controller + 0x180 / 4;

    check(
        (g_controller[0] & (1U << 18)) != 0 && (g_controller[0x04 / 4] & 0x80000000) != 0
            && (g_controller[0x0C / 4] & 1) != 0 && (g_controller[0x10 / 4] >> 16) == 1 && (port[PORT_LINK] & 0xF) == 3
            && port[PORT_SIGNATURE] == 0x101 && (port[PORT_TASK_FILE] & 0xFF) == 0x50
            && (empty_port[PORT_LINK] & 0xF) == 0 && empty_port[PORT_SIGNATURE] == 0xFFFFFFFF,
        L"the controller is one of AHCI only, with a disk on its first port and none on the second"
    );

    // The port gets its list of commands and the area for what it receives, and its two engines are started.
    port[PORT_COMMAND_LIST] = (UINT32)(UINT64)memory;
    port[PORT_COMMAND_LIST + 1] = (UINT32)((UINT64)memory >> 32);
    port[PORT_RECEIVED] = (UINT32)(UINT64)received;
    port[PORT_RECEIVED + 1] = (UINT32)((UINT64)received >> 32);
    port[PORT_COMMAND] |= 0x10;
    port[PORT_COMMAND] |= 0x01;
    port[PORT_STATUS] = port[PORT_STATUS];

    // That the link came up stays in the port's status for as long as the register of the link's errors says so.
    const BOOLEAN link_noted = (port[PORT_STATUS] & 0x00400040) == 0x00400040;

    port[PORT_LINK_ERROR] = port[PORT_LINK_ERROR];

    const BOOLEAN started = (port[PORT_COMMAND] & 0xC011) == 0xC011 && link_noted && port[PORT_STATUS] == 0;

    // IDENTIFY DEVICE: what the disk says of itself, as data the disk hands over by itself.
    give_command(memory, 0, 0xEC, 0, 0, data, 512, FALSE);

    const UINT16* words = (const UINT16*)data;
    UINT8 sum = 0;

    for (UINTN i = 0; i < 512; ++i)
    {
        sum = (UINT8)(sum + data[i]);
    }

    check(
        started && port[PORT_ISSUED] == 0 && (port[PORT_STATUS] & 2) != 0 && ((UINT32*)memory)[1] == 512
            && received[0x20] == 0x5F && *(const UINT64*)(words + 100) == disk->Media->LastBlock + 1
            && (words[83] & 0x400) != 0 && (words[76] & 0x100) != 0 && (words[255] & 0xFF) == 0xA5 && sum == 0,
        L"the disk on the port identifies itself: as large as the firmware's block device, with addresses of 48 bits "
        L"and queued commands"
    );

    port[PORT_STATUS] = port[PORT_STATUS];

    // READ DMA EXT of the partition table's header and of the first sector of the partition, against the firmware.
    const UINT64 partition_start = 0x800;

    give_command(memory, 0, 0x25, 1, 1, data, 512, FALSE);

    BOOLEAN same = disk->ReadBlocks(disk, disk->Media->MediaId, 1, 512, g_through_firmware) == EFI_SUCCESS
        && same_bytes(data, g_through_firmware, 512) && same_bytes(data, "EFI PART", 8) && (port[PORT_STATUS] & 1) != 0
        && received[0x40] == 0x34 && received[0x42] == 0x50;

    port[PORT_STATUS] = port[PORT_STATUS];
    give_command(memory, 0, 0x25, partition_start, 2, data, 1024, FALSE);

    same = same
        && partition->ReadBlocks(partition, partition->Media->MediaId, 0, 1024, g_through_firmware) == EFI_SUCCESS
        && same_bytes(data, g_through_firmware, 1024) && ((UINT32*)memory)[1] == 1024 && port[PORT_ISSUED] == 0;

    port[PORT_STATUS] = port[PORT_STATUS];
    check(same, L"READ DMA EXT through the controller reads what the firmware's block devices read");

    // WRITE DMA EXT into a sector behind the partition, read back by the firmware and by a queued command in another
    // slot, which the disk answers by taking its bit back.
    const UINT64 unused = partition_start + partition->Media->LastBlock + 18;

    for (UINTN i = 0; i < 512; ++i)
    {
        data[i] = (UINT8)(i * 7 + 3);
    }

    give_command(memory, 0, 0x35, unused, 1, data, 512, FALSE);

    const BOOLEAN written = port[PORT_ISSUED] == 0
        && disk->ReadBlocks(disk, disk->Media->MediaId, unused, 512, g_through_firmware) == EFI_SUCCESS
        && same_bytes(data, g_through_firmware, 512);

    port[PORT_STATUS] = port[PORT_STATUS];
    boot->SetMem(data, 512, 0);
    give_command(memory, 3, 0x60, unused, 1, data, 512, TRUE);

    check(
        written && port[PORT_ISSUED] == 0 && port[PORT_ACTIVE] == 0 && (port[PORT_STATUS] & 8) != 0
            && received[0x58] == 0xA1 && *(const UINT32*)(received + 0x5C) == 8
            && same_bytes(data, g_through_firmware, 512),
        L"a sector written through the controller is on the firmware's disk, and a queued command reads it back"
    );

    port[PORT_STATUS] = port[PORT_STATUS];

    // A transfer in pieces, as a system makes them of the pages of its buffers: 24 sectors written from two regions
    // of memory, and read back into three that are neither in order nor next to each other.
    UINT8* pieces = memory + 0x4000;
    UINT8* whole = memory + 0x8000;
    const UINT32 length = 24 * 512;

    for (UINT32 i = 0; i < length; ++i)
    {
        whole[i] = (UINT8)(i * 13 + (i >> 9) * 31 + 5);
    }

    const REGION from[2] = {{whole, 5 * 512}, {whole + 5 * 512, 19 * 512}};
    give_command_in(memory, 5, 0x61, unused + 1, 24, from, 2, TRUE);

    const BOOLEAN went = port[PORT_ISSUED] == 0 && port[PORT_ACTIVE] == 0
        && disk->ReadBlocks(disk, disk->Media->MediaId, unused + 1, length, pieces) == EFI_SUCCESS
        && same_bytes(pieces, whole, length);

    port[PORT_STATUS] = port[PORT_STATUS];
    boot->SetMem(pieces, 0x4000, 0);

    const REGION to[3] = {{pieces + 0x3000, 512}, {pieces, 4096}, {pieces + 0x1000, 15 * 512}};
    give_command_in(memory, 7, 0x60, unused + 1, 24, to, 3, TRUE);

    check(
        went && port[PORT_ISSUED] == 0 && port[PORT_ACTIVE] == 0 && same_bytes(pieces + 0x3000, whole, 512)
            && same_bytes(pieces, whole + 512, 4096) && same_bytes(pieces + 0x1000, whole + 512 + 4096, 15 * 512)
            && pieces[0x1000 + 15 * 512] == 0 && pieces[0x3000 + 512] == 0,
        L"a queued write from two regions of memory is on the firmware's disk, and a queued read brings it back into "
        L"three regions, each with its share and no more"
    );

    port[PORT_STATUS] = port[PORT_STATUS];

    // A command the disk does not have fails, and the port holds until its engine has been stopped and started.
    give_command(memory, 0, 0x06, 0, 1, data, 512, FALSE);

    const BOOLEAN failed = (port[PORT_STATUS] & 0x40000000) != 0 && (port[PORT_TASK_FILE] & 0xFFFF) == 0x0451
        && port[PORT_ISSUED] == 1;

    port[PORT_COMMAND] &= ~0x01U;

    const BOOLEAN stopped = port[PORT_ISSUED] == 0 && (port[PORT_COMMAND] & 0x8000) == 0;

    port[PORT_STATUS] = port[PORT_STATUS];
    port[PORT_COMMAND] |= 0x01;
    give_command(memory, 0, 0x25, 1, 1, data, 512, FALSE);

    check(
        failed && stopped && port[PORT_ISSUED] == 0 && same_bytes(data, "EFI PART", 8),
        L"a command the disk does not have fails with its error, and the port goes on once its engine was stopped and "
        L"started"
    );

    port[PORT_STATUS] = port[PORT_STATUS];

    // The controller's interrupt, through the line the namespace names, as a level: the handler leaves the controller
    // as it is the first time, and is called again.
#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT8* Base;
    } table;

#pragma pack(pop)

    // mov ax, cs; ret
    static const UINT8 read_code_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    boot->CopyMem(code, (VOID*)read_code_segment, sizeof(read_code_segment));

    const UINT16 code_segment = ((UINT16(EFIAPI*)(void))code)();

    make_handler(code + 16, on_controller_interrupt, FALSE);
    __sidt(&table);
    set_gate(table.Base, CONTROLLER_VECTOR, code + 16, code_segment);

    const UINT32 own = LOCAL_APIC[0x20 / 4] >> 24;

    LOCAL_APIC[0xF0 / 4] = 0x1FF;

    IO_APIC[0] = 0x11 + 2 * line;
    IO_APIC[4] = own << 24;
    IO_APIC[0] = 0x10 + 2 * line;
    IO_APIC[4] = 0x8000 | CONTROLLER_VECTOR;

    port[PORT_ENABLE] = 1;
    g_controller[0x04 / 4] |= 2;
    g_controller_interrupts = 0;
    give_command(memory, 0, 0x25, 1, 1, data, 512, FALSE);
    _enable();

    for (UINTN spins = 0; g_controller_interrupts < 2 && spins < 100000; ++spins)
    {
    }

    for (volatile UINTN spins = 0; spins < 1000; ++spins)
    {
    }

    _disable();

    check(
        g_controller_interrupts == 2 && port[PORT_STATUS] == 0 && g_controller[0x08 / 4] == 0,
        L"the controller's interrupt comes through its line of the I/O APIC for as long as the controller holds it"
    );

    IO_APIC[0] = 0x10 + 2 * line;
    IO_APIC[4] = 0x10000;
    g_controller[0x04 / 4] &= ~2U;

    port[PORT_ENABLE] = 0;
    port[PORT_COMMAND] &= ~0x01U;
    port[PORT_COMMAND] &= ~0x10U;

    set_gate(table.Base, CONTROLLER_VECTOR, NULL, 0);
    boot->FreePages(pages, 12);
}
