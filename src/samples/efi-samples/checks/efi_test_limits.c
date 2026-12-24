#include "efi_checks.h"

#include <intrin.h>

// What a program may not reach: the directories of the host above the partition, and the registers of the disk
// controller by a command of its own.

static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_file_info = EFI_FILE_INFO_GUID;

static UINTN entries_of(EFI_FILE_PROTOCOL* directory)
{
    static UINT8 buffer[0x1000];
    UINTN entries = 0;

    for (;;)
    {
        UINTN size = sizeof(buffer);

        if (directory->Read(directory, &size, buffer) != EFI_SUCCESS || size == 0)
        {
            return entries;
        }

        ++entries;
    }
}

static VOID check_partition(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* above = NULL;

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_file_system, (VOID**)&volume) != EFI_SUCCESS
        || volume->OpenVolume(volume, &root) != EFI_SUCCESS)
    {
        check(FALSE, L"the partition's root opens");
        return;
    }

    const UINTN own = entries_of(root);

    // From a directory below the root where the test has made one.
    EFI_FILE_PROTOCOL* inner = NULL;
    const BOOLEAN nested = root->Open(root, &inner, L"\\inner", EFI_FILE_MODE_READ, 0) == EFI_SUCCESS;
    const EFI_STATUS back = root->Open(root, &above, nested ? L"\\inner\\.." : L"\\", EFI_FILE_MODE_READ, 0);
    EFI_FILE_PROTOCOL* outside = NULL;
    const EFI_STATUS further = root->Open(root, &outside, nested ? L"\\inner\\..\\.." : L"\\..", EFI_FILE_MODE_READ, 0);

    check(
        back == EFI_SUCCESS && own != 0 && entries_of(above) == own && further == EFI_INVALID_PARAMETER
            && outside == NULL,
        L"a path goes up as far as the partition's root and no further"
    );
}

static UINT32 read_configuration(UINT32 device, UINT32 function, UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (device << 11) | (function << 8) | offset);
    return __indword(0xCFC);
}

static VOID check_controller(VOID)
{
    volatile UINT32* registers = (volatile UINT32*)(UINTN)(read_configuration(0x1F, 2, 0x24) & ~0x1FFFu);
    volatile UINT32* port = registers + 0x100 / 4;
    EFI_PHYSICAL_ADDRESS page = 0;

    if (g_system->BootServices->AllocatePages(AllocateAnyPages, EfiBootServicesData, 2, &page) != EFI_SUCCESS)
    {
        check(FALSE, L"memory for a command");
        return;
    }

    UINT32* list = (UINT32*)page;
    UINT8* table = (UINT8*)(page + 0x1000);

    g_system->BootServices->SetMem(list, 0x2000, 0);

    port[0x18 / 4] &= ~0x11u;
    port[0x00 / 4] = (UINT32)page;
    port[0x04 / 4] = (UINT32)(page >> 32);
    port[0x08 / 4] = (UINT32)page + 0x400;
    port[0x0C / 4] = (UINT32)(page >> 32);
    port[0x30 / 4] = 0xFFFFFFFF;
    port[0x10 / 4] = 0xFFFFFFFF;
    port[0x18 / 4] |= 0x10;
    port[0x18 / 4] |= 0x1;

    // IDENTIFY DEVICE, with its one region of data at the port's own registers: each of them that is written has the
    // port look for commands, and this one is still there.
    list[0] = 5 | (1u << 16);
    list[2] = (UINT32)(UINTN)table;

    table[0] = 0x27;
    table[1] = 0x80;
    table[2] = 0xEC;

    *(UINT64*)(table + 0x80) = (UINT64)(UINTN)(port + 0x28 / 4);
    *(UINT32*)(table + 0x8C) = 511;
    port[0x38 / 4] = 1;

    for (UINTN turns = 0; port[0x10 / 4] == 0 && turns < 1000000; ++turns)
    {
    }

    check(
        (port[0x10 / 4] & (1u << 30)) != 0 || (port[0x10 / 4] & (1u << 29)) != 0,
        L"a command whose data has no memory to go to ends with an error of the port"
    );

    port[0x18 / 4] &= ~0x1u;
    g_system->BootServices->FreePages(page, 2);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    check_partition(loaded);
    check_controller();
}
