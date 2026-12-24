#include "efi_checks.h"

#include <intrin.h>

// The PCI bus by the firmware's protocols, held against the ports of the bus and the registers of its devices
// themselves. At the end a driver that has nothing but these protocols reads a sector of the disk through the SATA
// controller.

enum
{
    WIDTH_8 = 0,
    WIDTH_16 = 1,
    WIDTH_32 = 2,
    FIFO_32 = 6,
    FILL_32 = 10,
    ATTRIBUTE_GET = 0,
    ATTRIBUTE_ENABLE = 2,
    ATTRIBUTE_DISABLE = 3,
    ATTRIBUTE_SUPPORTED = 4,
    OF_MEMORY = 0x200,
    OF_MASTER = 0x400,
    OF_VGA = 0x10000,
    REGISTERS_BAR = 5,
    SECTOR = 512,
};

typedef struct PCI_IO PCI_IO;
typedef EFI_STATUS(EFIAPI* BAR_ACCESS)(PCI_IO* This, UINT32 width, UINT8 bar, UINT64 offset, UINTN count, VOID* buffer);

typedef EFI_STATUS(EFIAPI* BAR_POLL)(
    PCI_IO* This,
    UINT32 width,
    UINT8 bar,
    UINT64 offset,
    UINT64 mask,
    UINT64 value,
    UINT64 delay,
    UINT64* result
);

typedef EFI_STATUS(EFIAPI* CONFIGURATION_ACCESS)(PCI_IO* This, UINT32 width, UINT32 offset, UINTN count, VOID* buffer);

struct PCI_IO
{
    BAR_POLL PollMem;
    BAR_POLL PollIo;
    BAR_ACCESS MemRead;
    BAR_ACCESS MemWrite;
    BAR_ACCESS IoRead;
    BAR_ACCESS IoWrite;
    CONFIGURATION_ACCESS PciRead;
    CONFIGURATION_ACCESS PciWrite;
    VOID* CopyMem;

    EFI_STATUS(EFIAPI* Map)(PCI_IO* This, UINT32 operation, VOID* host, UINTN* size, UINT64* device, VOID** mapping);
    EFI_STATUS(EFIAPI* Unmap)(PCI_IO* This, VOID* mapping);

    EFI_STATUS(EFIAPI* AllocateBuffer)(
        PCI_IO* This,
        UINT32 type,
        UINT32 memory,
        UINTN pages,
        VOID** host,
        UINT64 attributes
    );

    EFI_STATUS(EFIAPI* FreeBuffer)(PCI_IO* This, UINTN pages, VOID* host);
    EFI_STATUS(EFIAPI* Flush)(PCI_IO* This);
    EFI_STATUS(EFIAPI* GetLocation)(PCI_IO* This, UINTN* segment, UINTN* bus, UINTN* device, UINTN* function);
    EFI_STATUS(EFIAPI* Attributes)(PCI_IO* This, UINT32 operation, UINT64 attributes, UINT64* result);
    EFI_STATUS(EFIAPI* GetBarAttributes)(PCI_IO* This, UINT8 bar, UINT64* supports, UINT8** resources);

    VOID* SetBarAttributes;
    UINT64 RomSize;
    VOID* RomImage;
};

typedef struct ROOT_BRIDGE ROOT_BRIDGE;
typedef EFI_STATUS(EFIAPI* BUS_ACCESS)(ROOT_BRIDGE* This, UINT32 width, UINT64 address, UINTN count, VOID* buffer);

struct ROOT_BRIDGE
{
    EFI_HANDLE ParentHandle;

    EFI_STATUS(EFIAPI* PollMem)(
        ROOT_BRIDGE* This,
        UINT32 width,
        UINT64 address,
        UINT64 mask,
        UINT64 value,
        UINT64 delay,
        UINT64* result
    );

    VOID* PollIo;
    BUS_ACCESS MemRead;
    BUS_ACCESS MemWrite;
    BUS_ACCESS IoRead;
    BUS_ACCESS IoWrite;
    BUS_ACCESS PciRead;
    BUS_ACCESS PciWrite;

    EFI_STATUS(EFIAPI* CopyMem)(ROOT_BRIDGE* This, UINT32 width, UINT64 to, UINT64 from, UINTN count);

    VOID* Memory[5];

    EFI_STATUS(EFIAPI* GetAttributes)(ROOT_BRIDGE* This, UINT64* supports, UINT64* attributes);
    EFI_STATUS(EFIAPI* SetAttributes)(ROOT_BRIDGE* This, UINT64 attributes, UINT64* base, UINT64* size);
    EFI_STATUS(EFIAPI* Configuration)(ROOT_BRIDGE* This, UINT8** resources);

    UINT32 SegmentNumber;
};

static EFI_GUID g_pci_io = {0x4CF5B200, 0x68B8, 0x4CA5, {0x9E, 0xEC, 0xB2, 0x3E, 0x3F, 0x50, 0x02, 0x9A}};

static UINT32 by_ports(UINTN device, UINTN function, UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (UINT32)(device << 11) | (UINT32)(function << 8) | offset);
    return __indword(0xCFC);
}

static UINT64 number_at(const UINT8* data)
{
    return *(const UINT64*)data;
}

static ROOT_BRIDGE* check_root_bridge(VOID)
{
    static EFI_GUID root_bridge = {0x2F707EBB, 0x4A1A, 0x11D4, {0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    ROOT_BRIDGE* bridge = NULL;
    const EFI_STATUS found = boot->LocateProtocol(&root_bridge, NULL, (VOID**)&bridge);

    check(
        found == EFI_SUCCESS && bridge->SegmentNumber == 0 && bridge->ParentHandle == NULL,
        L"the firmware has the root bridge of the bus"
    );

    if (found != EFI_SUCCESS)
    {
        return NULL;
    }

    const UINT64 storage = (0x1FULL << 16) | (2 << 8);
    const UINT64 nobody = (0x1EULL << 16) | (7 << 8);
    UINT32 id = 0;
    UINT32 none = 0;
    UINT8 bytes[4] = {0, 0, 0, 0};
    UINT32 behind[2] = {1, 1};
    const EFI_STATUS whole = bridge->PciRead(bridge, WIDTH_32, storage, 1, &id);
    const EFI_STATUS parts = bridge->PciRead(bridge, WIDTH_8, storage | 1, 3, bytes + 1);
    const EFI_STATUS absent = bridge->PciRead(bridge, WIDTH_32, nobody, 1, &none);

    check(
        whole == EFI_SUCCESS && id == by_ports(0x1F, 2, 0) && parts == EFI_SUCCESS
            && same_bytes(bytes + 1, (const UINT8*)&id + 1, 3) && absent == EFI_SUCCESS && none == 0xFFFFFFFF
            && bridge->PciRead(bridge, 12, storage, 1, &id) == EFI_INVALID_PARAMETER
            && bridge->PciRead(bridge, WIDTH_32, storage | (0xFF8ULL << 32), 2, behind) == EFI_SUCCESS && behind[0] == 0
            && behind[1] == 0
            && bridge->PciRead(bridge, WIDTH_32, storage | (0xFFCULL << 32), 2, behind) == EFI_UNSUPPORTED,
        L"it reads the configuration space as the ports do, and nothing where no device is"
    );

    UINT8* ranges = NULL;
    const EFI_STATUS told = bridge->Configuration(bridge, &ranges);
    UINTN kinds = 0;
    const UINT32 registers = by_ports(0x1F, 2, 0x24) & ~0xFU;
    BOOLEAN has_registers = FALSE;

    for (; told == EFI_SUCCESS && ranges[0] == 0x8A; ranges += 46)
    {
        kinds |= (UINTN)1 << ranges[3];

        has_registers = has_registers
            || (ranges[3] == 0 && number_at(ranges + 14) <= registers && number_at(ranges + 22) > registers);
    }

    check(
        kinds == 7 && ranges[0] == 0x79 && has_registers,
        L"it tells of the buses, the ports and the memory it hands its devices"
    );

    return bridge;
}

static PCI_IO* check_functions(VOID)
{
    static EFI_GUID device_path = EFI_DEVICE_PATH_PROTOCOL_GUID;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;
    PCI_IO* storage = NULL;

    boot->LocateHandleBuffer(ByProtocol, &g_pci_io, NULL, &count, &handles);

    BOOLEAN right = count >= 3;

    for (UINTN i = 0; i < count; ++i)
    {
        PCI_IO* io = NULL;
        const UINT8* path = NULL;
        UINTN place[4] = {9, 9, 99, 99};
        static UINT32 header[64];

        boot->HandleProtocol(handles[i], &g_pci_io, (VOID**)&io);
        boot->HandleProtocol(handles[i], &device_path, (VOID**)&path);

        right = right && io->GetLocation(io, place, place + 1, place + 2, place + 3) == EFI_SUCCESS && place[0] == 0
            && place[1] == 0;

        // A node of the root bridge of twelve bytes, and then one that names the function and the device.
        right = right && path != NULL && path[12] == 1 && path[13] == 1 && path[16] == place[3] && path[17] == place[2]
            && path[18] == 0x7F;

        right = right && io->PciRead(io, WIDTH_32, 0, 64, header) == EFI_SUCCESS;

        for (UINT32 j = 0; right && j < 64; ++j)
        {
            right = header[j] == by_ports(place[2], place[3], j * 4);
        }

        if (header[2] >> 8 == 0x010601)
        {
            storage = io;
        }
    }

    check(
        right && storage != NULL,
        L"each function of the bus has a handle with its path, its place and its configuration space"
    );

    return storage;
}

static VOID check_registers(PCI_IO* io, ROOT_BRIDGE* bridge)
{
    const UINT32 bar = by_ports(0x1F, 2, 0x24) & ~0xFU;
    const volatile UINT32* registers = (const volatile UINT32*)(UINT64)bar;
    UINT8* range = NULL;
    UINT64 supports = 1;
    const EFI_STATUS told = io->GetBarAttributes(io, REGISTERS_BAR, &supports, &range);

    check(
        told == EFI_SUCCESS && range[0] == 0x8A && range[3] == 0 && number_at(range + 14) == bar
            && number_at(range + 38) == 0x800 && range[46] == 0x79
            && io->GetBarAttributes(io, 0, &supports, NULL) == EFI_UNSUPPORTED
            && io->GetBarAttributes(io, REGISTERS_BAR, NULL, NULL) == EFI_INVALID_PARAMETER,
        L"the controller's registers are where its base address says, and as many as there are"
    );

    UINT32 version[3] = {0, 0, 0};
    UINT16 half = 0;
    UINT32 from_bridge = 0;
    const EFI_STATUS same_place = io->MemRead(io, FIFO_32, REGISTERS_BAR, 0x10, 3, version);
    const BOOLEAN thrice = version[0] == registers[4] && version[1] == version[0] && version[2] == version[0];
    const EFI_STATUS over_and_over = io->MemRead(io, FILL_32, REGISTERS_BAR, 0x08, 3, version);
    const BOOLEAN last = version[0] == registers[4];
    const EFI_STATUS part = io->MemRead(io, WIDTH_16, REGISTERS_BAR, 0x12, 1, &half);
    const EFI_STATUS bridged = bridge->MemRead(bridge, WIDTH_32, bar + 0x10, 1, &from_bridge);

    check(
        same_place == EFI_SUCCESS && thrice && over_and_over == EFI_SUCCESS && last && part == EFI_SUCCESS
            && half == registers[4] >> 16 && bridged == EFI_SUCCESS && from_bridge == registers[4],
        L"registers are read in every width, with the device or the buffer standing still, and through the bridge"
    );

    check(
        io->MemRead(io, WIDTH_32, REGISTERS_BAR, 0x7FC, 2, version) == EFI_UNSUPPORTED
            && io->MemRead(io, WIDTH_32, 0, 0, 1, version) == EFI_UNSUPPORTED
            && io->IoRead(io, WIDTH_32, REGISTERS_BAR, 0, 1, version) == EFI_UNSUPPORTED
            && io->MemRead(io, WIDTH_32, REGISTERS_BAR, 0, 1, NULL) == EFI_INVALID_PARAMETER,
        L"what is behind the registers, or no register at all, is refused"
    );

    UINT64 can = 0;
    UINT64 has = 0;

    io->Attributes(io, ATTRIBUTE_SUPPORTED, 0, &can);
    io->Attributes(io, ATTRIBUTE_GET, 0, &has);

    const UINT32 answered = registers[4];
    const EFI_STATUS off = io->Attributes(io, ATTRIBUTE_DISABLE, OF_MEMORY, NULL);
    const UINT32 silent = registers[4];
    const BOOLEAN command_off = (by_ports(0x1F, 2, 4) & 6) == 4;
    const EFI_STATUS on = io->Attributes(io, ATTRIBUTE_ENABLE, OF_MEMORY, NULL);

    check(
        (can & (OF_MEMORY | OF_MASTER)) == (OF_MEMORY | OF_MASTER) && (has & can) == has && off == EFI_SUCCESS
            && silent == 0xFFFFFFFF && command_off && on == EFI_SUCCESS && registers[4] == answered
            && (by_ports(0x1F, 2, 4) & 6) == 6 && io->Attributes(io, ATTRIBUTE_ENABLE, OF_VGA, NULL) == EFI_UNSUPPORTED
            && io->Attributes(io, 5, 0, NULL) == EFI_INVALID_PARAMETER,
        L"the controller is turned off and on again by its attributes"
    );

    // The registers move to another place of the bus's memory and back.
    UINT32 elsewhere = bar - 0x100000;
    const volatile UINT32* moved = (const volatile UINT32*)(UINT64)elsewhere;
    const UINT32 nothing = moved[4];
    const EFI_STATUS moves = io->PciWrite(io, WIDTH_32, 0x24, 1, &elsewhere);
    const UINT32 there = moved[4];

    io->MemRead(io, WIDTH_32, REGISTERS_BAR, 0x10, 1, version);

    UINT32 home = bar;
    io->PciWrite(io, WIDTH_32, 0x24, 1, &home);

    check(
        nothing == 0xFFFFFFFF && moves == EFI_SUCCESS && there == answered && version[0] == answered
            && registers[4] == answered,
        L"registers that are moved answer at the new place, and the driver does not notice"
    );

    UINT64 result = 0;
    const EFI_STATUS at_once = io->PollMem(io, WIDTH_32, REGISTERS_BAR, 0x10, 0xFFFFFFFF, answered, 0, &result);
    const UINT64 seen = result;
    const UINT64 before = __rdtsc();
    const EFI_STATUS never = io->PollMem(io, WIDTH_32, REGISTERS_BAR, 0x10, 0xFFFFFFFF, answered + 1, 10000, &result);
    const UINT64 after = __rdtsc();

    g_system->BootServices->Stall(1000);

    const UINT64 stalled = __rdtsc() - after;

    check(
        at_once == EFI_SUCCESS && seen == answered && never == EFI_TIMEOUT && result == answered
            && after - before >= stalled / 10 * 9,
        L"a register is waited for as long as it was asked for"
    );
}

static VOID check_copies(ROOT_BRIDGE* bridge)
{
    static EFI_GUID graphics_output = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    EFI_GRAPHICS_OUTPUT_PROTOCOL* display = NULL;

    g_system->BootServices->LocateProtocol(&graphics_output, NULL, (VOID**)&display);

    volatile UINT32* pixels = (volatile UINT32*)display->Mode->FrameBufferBase;
    const UINT64 place = display->Mode->FrameBufferBase;
    UINT32 colours[4] = {0x10, 0x20, 0x30, 0x40};
    UINT32 one = 0x55;
    const EFI_STATUS written = bridge->MemWrite(bridge, WIDTH_32, place, 4, colours);
    const EFI_STATUS copied = bridge->CopyMem(bridge, WIDTH_32, place + 4, place, 4);

    const BOOLEAN overlaps = pixels[0] == 0x10 && pixels[1] == 0x10 && pixels[2] == 0x20 && pixels[3] == 0x30
        && pixels[4] == 0x40;

    const EFI_STATUS filled = bridge->MemWrite(bridge, FILL_32, place, 5, &one);

    check(
        written == EFI_SUCCESS && copied == EFI_SUCCESS && overlaps && filled == EFI_SUCCESS && pixels[0] == 0x55
            && pixels[4] == 0x55 && pixels[5] == 0
            && bridge->MemWrite(bridge, WIDTH_32, 0x100000, 1, &one) == EFI_UNSUPPORTED,
        L"memory of the bus is written, copied onto itself and filled"
    );
}

static UINT32 port_register(PCI_IO* io, UINT32 offset)
{
    UINT32 value = 0;
    io->MemRead(io, WIDTH_32, REGISTERS_BAR, 0x100 + offset, 1, &value);

    return value;
}

static VOID set_port_register(PCI_IO* io, UINT32 offset, UINT32 value)
{
    io->MemWrite(io, WIDTH_32, REGISTERS_BAR, 0x100 + offset, 1, &value);
}

static VOID check_driver(PCI_IO* io)
{
    enum
    {
        LIST = 0x00,
        RECEIVED = 0x08,
        COMMAND = 0x18,
        ISSUED = 0x38,
        STARTED = 0x1,
        RECEIVES = 0x10,
        RUNS = 0xC000,
    };

    UINT8* memory = NULL;
    VOID* mapping = NULL;
    UINT64 device = 0;
    UINT64 left = 0;
    UINTN size = 2 * 4096;
    const EFI_STATUS taken = io->AllocateBuffer(io, 0, 4, 2, (VOID**)&memory, 0);
    const EFI_STATUS mapped = taken == EFI_SUCCESS ? io->Map(io, 2, memory, &size, &device, &mapping) : EFI_ABORTED;

    check(
        taken == EFI_SUCCESS && mapped == EFI_SUCCESS && size == 2 * 4096
            && io->Map(io, 3, memory, &size, &device, &mapping) == EFI_INVALID_PARAMETER,
        L"a driver gets memory its device reaches"
    );

    if (mapped != EFI_SUCCESS)
    {
        return;
    }

    g_system->BootServices->SetMem(memory, size, 0);

    // The list of commands is at the start, what the port receives at 0x400, the command's table at 0x800, and the
    // sector goes to the second page: READ DMA EXT of sector 1, the header of the table of partitions.
    const UINT32 command = port_register(io, COMMAND);
    const UINT32 list = port_register(io, LIST);
    const UINT32 received = port_register(io, RECEIVED);

    set_port_register(io, COMMAND, command & ~(UINT32)(STARTED | RECEIVES));

    const EFI_STATUS stopped = io->PollMem(io, WIDTH_32, REGISTERS_BAR, 0x100 + COMMAND, RUNS, 0, 5000000, &left);

    set_port_register(io, LIST, (UINT32)device);
    set_port_register(io, RECEIVED, (UINT32)device + 0x400);
    set_port_register(io, COMMAND, (command & ~(UINT32)STARTED) | RECEIVES);
    set_port_register(io, COMMAND, command | RECEIVES | STARTED);

    UINT32* entry = (UINT32*)memory;
    entry[0] = 5 | (1 << 16);
    entry[2] = (UINT32)device + 0x800;

    static const UINT8 read[] = {0x27, 0x80, 0x25, 0, 1, 0, 0, 0x40, 0, 0, 0, 0, 1};
    g_system->BootServices->CopyMem(memory + 0x800, (VOID*)read, sizeof(read));

    UINT32* region = (UINT32*)(memory + 0x880);
    region[0] = (UINT32)device + 4096;
    region[3] = SECTOR - 1;
    io->Flush(io);
    set_port_register(io, ISSUED, 1);

    const EFI_STATUS done = io->PollMem(io, WIDTH_32, REGISTERS_BAR, 0x100 + ISSUED, 1, 0, 10000000, &left);

    static EFI_GUID block_io = EFI_BLOCK_IO_PROTOCOL_GUID;
    static UINT8 expected[SECTOR];
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;

    g_system->BootServices->LocateHandleBuffer(ByProtocol, &block_io, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* blocks = NULL;
        g_system->BootServices->HandleProtocol(handles[i], &block_io, (VOID**)&blocks);

        if (!blocks->Media->LogicalPartition)
        {
            blocks->ReadBlocks(blocks, blocks->Media->MediaId, 1, SECTOR, expected);
        }
    }

    check(
        stopped == EFI_SUCCESS && done == EFI_SUCCESS && same_bytes(memory + 4096, "EFI PART", 8)
            && same_bytes(memory + 4096, expected, SECTOR),
        L"and reads a sector of the disk with nothing but the protocol"
    );

    set_port_register(io, COMMAND, command & ~(UINT32)(STARTED | RECEIVES));
    set_port_register(io, LIST, list);
    set_port_register(io, RECEIVED, received);
    set_port_register(io, COMMAND, command);

    check(
        io->Unmap(io, (VOID*)~0ULL) == EFI_SUCCESS && io->FreeBuffer(io, 1, memory) == EFI_INVALID_PARAMETER
            && io->FreeBuffer(io, 2, memory) == EFI_SUCCESS && io->FreeBuffer(io, 2, memory) == EFI_INVALID_PARAMETER,
        L"the memory goes back as it was taken, and once"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    ROOT_BRIDGE* bridge = check_root_bridge();

    if (bridge == NULL)
    {
        return;
    }

    PCI_IO* storage = check_functions();

    if (storage == NULL)
    {
        return;
    }

    check_registers(storage, bridge);
    check_copies(bridge);
    check_driver(storage);
}
