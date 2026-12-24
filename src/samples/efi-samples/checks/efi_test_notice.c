#include "efi_checks.h"

#include <intrin.h>

// Does what "What the firmware notices" in docs/uefi-firmware.md lists, each act by every way there is to do it: by a
// store, through a service of the firmware that writes where it is told, and through a device that reads into memory.
// The answers say that the act took effect. The test holds the firmware's list of what it noticed to the acts, one by
// one and in this order.

typedef struct
{
    UINT64 Revision;

    EFI_STATUS(EFIAPI* ReadDisk)(VOID* This, UINT32 MediaId, UINT64 Offset, UINTN BufferSize, VOID* Buffer);
    EFI_STATUS(EFIAPI* WriteDisk)(VOID* This, UINT32 MediaId, UINT64 Offset, UINTN BufferSize, const VOID* Buffer);
} DISK_IO;

typedef EFI_STATUS(EFIAPI* ANY_FUNCTION)(void);

static UINT8 g_sector[0x1000];

static EFI_STATUS EFIAPI own_function(void)
{
    return EFI_ABORTED;
}

static UINT64 own_address(void)
{
    return (UINT64)own_function;
}

static VOID* protocol_of(EFI_HANDLE handle, const EFI_GUID* id)
{
    EFI_GUID wanted = *id;
    VOID* found = NULL;

    g_system->BootServices->HandleProtocol(handle, &wanted, &found);

    return found;
}

// --[ Pointers
// ]--------------------------------------------------------------------------------------------------------

static BOOLEAN calls_own(const volatile UINT64* slot)
{
    return ((ANY_FUNCTION)*slot)() == EFI_ABORTED;
}

static VOID check_services(EFI_BOOT_SERVICES* boot)
{
    const UINT64 own = own_address();
    volatile UINT64* slot = (volatile UINT64*)&boot->CreateEventEx;
    const UINT64 kept = *slot;

    *slot = own;

    const BOOLEAN by_store = calls_own(slot);

    *slot = kept;

    slot = (volatile UINT64*)&boot->GetNextMonotonicCount;

    const UINT64 count = *slot;

    boot->CopyMem((VOID*)slot, (VOID*)&own, sizeof(own));

    const BOOLEAN by_copy = calls_own(slot);

    boot->CopyMem((VOID*)slot, (VOID*)&count, sizeof(count));

    slot = (volatile UINT64*)&boot->UnloadImage;

    const UINT64 unload = *slot;

    for (UINTN i = 0; i < sizeof(own); ++i)
    {
        ((volatile UINT8*)slot)[i] = (UINT8)(own >> (8 * i));
    }

    const BOOLEAN by_bytes = calls_own(slot);

    *slot = unload;

    // The answer of a service is written where its caller says, too.
    slot = (volatile UINT64*)&boot->ProtocolsPerHandle;

    const UINT64 protocols = *slot;

    boot->AllocatePool(EfiLoaderData, 16, (VOID**)slot);

    const BOOLEAN by_answer = *slot != protocols;

    *slot = protocols;

    // What is written over a pointer and leaves it as it was is nothing.
    *slot = protocols;
    boot->CopyMem((VOID*)slot, (VOID*)&protocols, sizeof(protocols));

    check(
        by_store && by_copy && by_bytes && by_answer,
        L"a service leads to where the program says, whichever way that is written"
    );
}

static VOID replace(VOID* function)
{
    volatile UINT64* slot = (volatile UINT64*)function;
    const UINT64 kept = *slot;

    *slot = own_address();
    *slot = kept;
}

static VOID check_protocols(
    EFI_BOOT_SERVICES* boot,
    EFI_LOADED_IMAGE_PROTOCOL* loaded,
    EFI_BLOCK_IO_PROTOCOL* blocks,
    DISK_IO* bytes
)
{
    static const EFI_GUID file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    static EFI_GUID graphics_output = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = protocol_of(loaded->DeviceHandle, &file_system);
    EFI_GRAPHICS_OUTPUT_PROTOCOL* graphics = NULL;
    EFI_FILE_PROTOCOL* root = NULL;

    volume->OpenVolume(volume, &root);
    boot->LocateProtocol(&graphics_output, NULL, (VOID**)&graphics);

    volatile UINT64* slot = (volatile UINT64*)&blocks->ReadBlocks;
    const UINT64 kept = *slot;

    *slot = own_address();

    const BOOLEAN hooked = blocks->ReadBlocks(blocks, blocks->Media->MediaId, 0, 512, g_sector) == EFI_ABORTED;

    *slot = kept;

    replace((VOID*)&bytes->ReadDisk);
    replace((VOID*)&root->Read);
    replace((VOID*)&volume->OpenVolume);
    replace((VOID*)&graphics->Blt);

    // A file that is closed with a function of the program's in it is the firmware's to put right.
    *(volatile UINT64*)&root->Write = own_address();
    root->Close(root);
    volume->OpenVolume(volume, &root);

    UINTN nothing = 0;
    const BOOLEAN restored = root->Write(root, &nothing, NULL) != EFI_ABORTED;

    root->Close(root);
    check(hooked && restored, L"a function of a device and of a file can be replaced");
}

static VOID check_fields(EFI_SYSTEM_TABLE* system)
{
    VOID* const fields[] = {
        (VOID*)&system->FirmwareVendor,
        (VOID*)&system->ConsoleInHandle,
        (VOID*)&system->ConIn,
        (VOID*)&system->ConsoleOutHandle,
        (VOID*)&system->ConOut,
        (VOID*)&system->StandardErrorHandle,
        (VOID*)&system->StdErr,
        (VOID*)&system->RuntimeServices,
        (VOID*)&system->BootServices,
        (VOID*)&system->NumberOfTableEntries,
        (VOID*)&system->ConfigurationTable,
    };

    for (UINTN i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
    {
        volatile UINT64* field = (volatile UINT64*)fields[i];
        const UINT64 kept = *field;

        *field = 0x1234;
        *field = kept;
    }

    *(volatile UINT32*)&system->FirmwareRevision = 0x00020000;
    check(system->FirmwareRevision == 0x00020000, L"the fields of the system table can be changed");
}

// --[ Another image
// ]---------------------------------------------------------------------------------------------------

static UINT32 configuration(UINT32 offset)
{
    __outdword(0xCF8, 0x80000000U | (0x1F << 11) | (2 << 8) | offset);
    return __indword(0xCFC);
}

// One command of the disk behind the SATA controller, with one region of memory for its data.
static BOOLEAN move_sector(EFI_BOOT_SERVICES* boot, UINT8 command, UINT64 sector, VOID* data)
{
    static UINT8* memory;
    volatile UINT32* port = (volatile UINT32*)(UINT64)((configuration(0x24) & ~0xFU) + 0x100);

    if (memory == NULL)
    {
        EFI_PHYSICAL_ADDRESS pages = 0;
        boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, &pages);
        memory = (UINT8*)pages;
        boot->SetMem(memory, 0x1000, 0);

        port[0] = (UINT32)pages;
        port[1] = (UINT32)(pages >> 32);
        port[2] = (UINT32)pages + 0x400;
        port[3] = (UINT32)(pages >> 32);
        port[6] |= 0x10;
        port[6] |= 1;
    }

    UINT8* table = memory + 0x800;

    const UINT8 fis[] = {
        0x27,
        0x80,
        command,
        0,
        (UINT8)sector,
        (UINT8)(sector >> 8),
        (UINT8)(sector >> 16),
        0x40,
        0,
        0,
        0,
        0,
        1,
        0,
    };

    boot->CopyMem(table, (VOID*)fis, sizeof(fis));
    *(UINT64*)(table + 0x80) = (UINT64)data;
    *(UINT32*)(table + 0x8C) = 511;
    *(UINT32*)memory = 5 | (1 << 16) | (command == 0x35 ? 0x40 : 0);
    *(UINT64*)(memory + 8) = (UINT64)table;
    port[0x38 / 4] = 1;

    while (port[0x38 / 4] != 0)
    {
    }

    return (port[0x20 / 4] & 1) == 0;
}

static VOID check_images(
    EFI_BOOT_SERVICES* boot,
    EFI_HANDLE image,
    EFI_LOADED_IMAGE_PROTOCOL* loaded,
    EFI_BLOCK_IO_PROTOCOL* blocks
)
{
    static const EFI_GUID loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    static CHAR16 text[260];
    EFI_HANDLE child = NULL;

    boot->LoadImage(FALSE, image, path_of_neighbour(loaded, L"efi-test-child.efi", text), NULL, 0, &child);

    UINT8* base = (UINT8*)((EFI_LOADED_IMAGE_PROTOCOL*)protocol_of(child, &loaded_image))->ImageBase;

    base[0x1200] = 0xCC;

    boot->CopyMem(base + 0x1010, (VOID*)own_address(), 16);
    boot->SetMem(base + 0x1100, 8, 0x90);

    // Bytes that follow are one patch.
    boot->SetMem(base + 0x1108, 8, 0xC3);

    const BOOLEAN read = blocks->ReadBlocks(blocks, blocks->Media->MediaId, 0, 512, base + 0x400) == EFI_SUCCESS;
    const BOOLEAN moved = move_sector(boot, 0x25, 0, base + 0x200);

    check(
        base[0x1200] == 0xCC && same_bytes(base + 0x1010, (VOID*)own_address(), 16) && base[0x1107] == 0x90
            && base[0x110F] == 0xC3 && read && base[0x5FE] == 0x55 && moved && base[0x3FE] == 0x55
            && base[0x3FF] == 0xAA,
        L"the next image has in it what a store, a service and the disk's controller wrote"
    );

    boot->UnloadImage(child);

    // Into itself a program writes as it likes.
    boot->SetMem(g_sector, sizeof(g_sector), 0);
    blocks->ReadBlocks(blocks, blocks->Media->MediaId, 0, 512, g_sector);
}

static VOID check_gates(EFI_BOOT_SERVICES* boot)
{
    struct
    {
        UINT16 pad[3];
        UINT16 limit;
        UINT8* base;
    } table;

    __sidt(&table.limit);

    UINT8 gates[3 * 16];
    boot->SetMem(gates, sizeof(gates), 0x11);

    // The one in the middle stays as it is.
    boot->SetMem(gates + 16, 16, 0);
    *(volatile UINT64*)(table.base + 0x70 * 16) = 0x1234;
    *(volatile UINT64*)(table.base + 0x70 * 16 + 8) = 0x1234;
    boot->CopyMem(table.base + 0x71 * 16, gates, sizeof(gates));

    check(
        table.base[0x71 * 16] == 0x11 && table.base[0x73 * 16 + 15] == 0x11,
        L"the gates of the interrupt table can be written"
    );
}

// --[ The disk
// ]--------------------------------------------------------------------------------------------------------

// Where the partition has the first sector of a file of its root directory, or 0. A file is known by its size and by
// how it begins.
static UINT64 find_file(DISK_IO* bytes, UINT32 media, const UINT8* begins, UINT32 size)
{
    static UINT8 cluster[0x8000];
    static UINT8 begin[512];
    UINT8 boot_sector[512];

    bytes->ReadDisk(bytes, media, 0, sizeof(boot_sector), boot_sector);

    const UINT32 per_cluster = boot_sector[13] * 512U;
    const UINT64 tables = *(UINT16*)(boot_sector + 14) * 512ULL;
    const UINT64 data = tables + boot_sector[16] * (UINT64) * (UINT32*)(boot_sector + 36) * 512;

    for (UINT32 at = *(UINT32*)(boot_sector + 44); at >= 2 && at < 0x0FFFFFF8 && per_cluster <= sizeof(cluster);)
    {
        bytes->ReadDisk(bytes, media, data + (at - 2) * (UINT64)per_cluster, per_cluster, cluster);

        for (UINT32 i = 0; i < per_cluster; i += 32)
        {
            const UINT32 first = ((UINT32) * (UINT16*)(cluster + i + 20) << 16) | *(UINT16*)(cluster + i + 26);

            if (cluster[i + 11] != 0x0F && *(UINT32*)(cluster + i + 28) == size && first >= 2)
            {
                const UINT64 place = data + (first - 2) * (UINT64)per_cluster;
                bytes->ReadDisk(bytes, media, place, sizeof(begin), begin);

                if (same_bytes(begin, begins, sizeof(begin)))
                {
                    return place / 512;
                }
            }
        }

        bytes->ReadDisk(bytes, media, tables + at * 4ULL, 4, &at);
        at &= 0x0FFFFFFF;
    }

    return 0;
}

static VOID check_sectors(
    EFI_BOOT_SERVICES* boot,
    EFI_LOADED_IMAGE_PROTOCOL* loaded,
    EFI_BLOCK_IO_PROTOCOL* blocks,
    DISK_IO* bytes
)
{
    static EFI_GUID block_io = EFI_BLOCK_IO_PROTOCOL_GUID;
    static const EFI_GUID file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    static UINT8 begins[512];
    const UINT32 media = blocks->Media->MediaId;
    EFI_BLOCK_IO_PROTOCOL* disk = NULL;
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;

    boot->LocateHandleBuffer(ByProtocol, &block_io, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* device = protocol_of(handles[i], &block_io);
        disk = !device->Media->LogicalPartition ? device : disk;
    }

    // The partition's first sector and the disk's second follow one another by their numbers, and by nothing else.
    bytes->ReadDisk(bytes, media, 3, 4, begins);

    BOOLEAN written = bytes->WriteDisk(bytes, media, 3, 4, begins) == EFI_SUCCESS;

    disk->ReadBlocks(disk, disk->Media->MediaId, 1, 512, g_sector);
    written &= disk->WriteBlocks(disk, disk->Media->MediaId, 1, 512, g_sector) == EFI_SUCCESS;

    // These two do.
    disk->ReadBlocks(disk, disk->Media->MediaId, 2, 1024, g_sector);

    written &= disk->WriteBlocks(disk, disk->Media->MediaId, 2, 512, g_sector) == EFI_SUCCESS;
    written &= disk->WriteBlocks(disk, disk->Media->MediaId, 3, 512, g_sector + 512) == EFI_SUCCESS;
    written &= move_sector(boot, 0x25, 0, g_sector) && move_sector(boot, 0x35, 0, g_sector);

    check(written, L"sectors are written through the partition, the disk and its controller");

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = protocol_of(loaded->DeviceHandle, &file_system);
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;

    volume->OpenVolume(volume, &root);
    root->Open(root, &file, L"efi-test-child.efi", EFI_FILE_MODE_READ, 0);

    UINTN size = sizeof(begins);
    file->Read(file, &size, begins);

    UINT64 end = 0;

    file->SetPosition(file, ~0ULL);
    file->GetPosition(file, &end);

    const UINT64 place = find_file(bytes, media, begins, (UINT32)end);

    check(
        place != 0 && blocks->WriteBlocks(blocks, media, place, 512, begins) == EFI_SUCCESS,
        L"a file's sectors are found and written"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static const EFI_GUID block_io = EFI_BLOCK_IO_PROTOCOL_GUID;
    static const EFI_GUID disk_io = {0xCE345171, 0xBA0B, 0x11D2, {0x8E, 0x4F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    static EFI_GUID vendor = {0x5E1C0A77, 0x3D20, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    EFI_BLOCK_IO_PROTOCOL* blocks = protocol_of(loaded->DeviceHandle, &block_io);
    DISK_IO* bytes = protocol_of(loaded->DeviceHandle, &disk_io);

    check_services(boot);
    check_protocols(boot, loaded, blocks, bytes);
    check_fields(g_system);
    check_images(boot, image, loaded, blocks);
    check_gates(boot);
    check_sectors(boot, loaded, blocks, bytes);

    EFI_PHYSICAL_ADDRESS kept[2] = {0};
    boot->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData, 2, &kept[0]);
    boot->AllocatePages(AllocateAnyPages, EfiACPIMemoryNVS, 1, &kept[1]);

    UINT32 value = 1;

    const EFI_STATUS made = runtime->SetVariable(
        L"Noticed", &vendor, EFI_VARIABLE_BOOTSERVICE_ACCESS, sizeof(value), &value
    );

    const EFI_STATUS deleted = runtime->SetVariable(L"Noticed", &vendor, EFI_VARIABLE_BOOTSERVICE_ACCESS, 0, NULL);

    check(
        kept[0] != 0 && kept[1] != 0 && made == EFI_SUCCESS && deleted == EFI_SUCCESS,
        L"memory and a variable are kept for a system"
    );
}
