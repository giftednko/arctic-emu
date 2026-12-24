#include "efi_checks.h"

// What the firmware leaves a system of the start itself: when each part of it was reached (FPDT), and the picture it
// showed meanwhile (BGRT). With the load option "logo" there is one, of the colours picture_at() has.

enum
{
    EFI_RESERVED_MEMORY = 0,
    TEN_MILLISECONDS = 10000,
};

#pragma pack(push, 1)

typedef struct
{
    UINT16 Type;
    UINT8 Length;
    UINT8 Revision;
    UINT32 Reserved;
} RECORD;

typedef struct
{
    ACPI_TABLE_HEADER Header;
    RECORD Record;
    UINT64 Times;
} PERFORMANCE_TABLE;

typedef struct
{
    UINT8 Signature[4];
    UINT32 Length;
    RECORD Record;
    UINT64 ResetEnd;
    UINT64 LoaderLoaded;
    UINT64 LoaderStarted;
    UINT64 ExitBegun;
    UINT64 ExitOver;
} START_TIMES;

typedef struct
{
    ACPI_TABLE_HEADER Header;
    UINT16 Version;
    UINT8 Status;
    UINT8 ImageType;
    UINT64 Image;
    UINT32 Left;
    UINT32 Top;
} PICTURE_TABLE;

#pragma pack(pop)

typedef struct
{
    BOOLEAN whole;
    BOOLEAN shown;
    BOOLEAN on_display;
    BOOLEAN centered;
} PICTURE;

static EFI_GUID g_graphics = {0x9042A9DE, 0x23DC, 0x4A38, {0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A}};

static BOOLEAN is_whole(const ACPI_TABLE_HEADER* table)
{
    UINT8 sum = 0;

    for (UINTN i = 0; i < table->Length; ++i)
    {
        sum = (UINT8)(sum + ((const UINT8*)table)[i]);
    }

    return sum == 0;
}

static UINT32 picture_at(UINT32 x, UINT32 y)
{
    return 0x5A0000 | (y * 8 & 0xFF) << 8 | (x * 4 & 0xFF);
}

static PICTURE look_at_picture(const PICTURE_TABLE* table)
{
    PICTURE seen = {0};
    EFI_GRAPHICS_OUTPUT_PROTOCOL* graphics = NULL;

    if (table == NULL || g_system->BootServices->LocateProtocol(&g_graphics, NULL, (VOID**)&graphics) != EFI_SUCCESS)
    {
        return seen;
    }

    const UINT8* image = (const UINT8*)table->Image;
    const UINT32 width = *(const UINT32*)(image + 18);
    const UINT32 height = *(const UINT32*)(image + 22);
    const UINT32 display = graphics->Mode->Info->HorizontalResolution;
    const UINT32* pixels = (const UINT32*)graphics->Mode->FrameBufferBase;

    seen.whole = is_whole(&table->Header) && table->Header.Length == sizeof(PICTURE_TABLE) && table->Version == 1
        && table->ImageType == 0 && image[0] == 'B' && image[1] == 'M';

    seen.shown = (table->Status & 1) != 0;

    seen.centered = table->Left == (display - width) / 2 && table->Top != 0
        && table->Top + height / 2 < graphics->Mode->Info->VerticalResolution / 2;

    seen.on_display = TRUE;

    for (UINT32 y = 0; y < height; ++y)
    {
        for (UINT32 x = 0; x < width; ++x)
        {
            seen.on_display &= (pixels[(table->Top + y) * display + table->Left + x] & 0xFFFFFF) == picture_at(x, y);
        }
    }

    return seen;
}

static UINT32 type_of_memory(const UINT8* map, UINTN size, UINTN step, UINT64 address)
{
    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* range = (const EFI_MEMORY_DESCRIPTOR*)(map + at);

        if (address >= range->PhysicalStart && address - range->PhysicalStart < range->NumberOfPages * 0x1000)
        {
            return range->Type;
        }
    }

    return 0xFFFFFFFF;
}

static VOID check_times(EFI_HANDLE image)
{
    static UINT8 map[0x8000];
    const PERFORMANCE_TABLE* table = (const PERFORMANCE_TABLE*)find_description_table("FPDT");

    check(
        table != NULL && is_whole(&table->Header) && table->Record.Type == 0 && table->Record.Length == 16
            && table->Record.Revision == 1 && table->Times != 0,
        L"the table of the start's times is whole"
    );

    if (table == NULL)
    {
        return;
    }

    const START_TIMES* times = (const START_TIMES*)table->Times;

    check(
        same_bytes(times->Signature, "FBPT", 4) && times->Length == sizeof(START_TIMES) && times->Record.Type == 2
            && times->Record.Length == 48 && times->Record.Revision == 2,
        L"it leads to a record of the times"
    );

    check(
        times->LoaderLoaded <= times->LoaderStarted && times->ExitBegun == 0 && times->ExitOver == 0,
        L"the program was loaded and then started, and the boot services are still there"
    );

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    boot->Stall(TEN_MILLISECONDS);

    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version);

    const UINT32 type = type_of_memory(map, size, step, table->Times);
    const EFI_STATUS left = boot->ExitBootServices(image, key);

    check(type == EFI_RESERVED_MEMORY, L"the record is where no system puts anything");

    check(
        left == EFI_SUCCESS && times->ExitBegun >= times->LoaderStarted + TEN_MILLISECONDS * 1000
            && times->ExitOver >= times->ExitBegun && times->ExitOver < times->ExitBegun + 1000000000,
        L"the exit from the boot services is written down, in nanoseconds"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    // The first answer is text on the display, over the picture.
    const PICTURE_TABLE* table = (const PICTURE_TABLE*)find_description_table("BGRT");
    const PICTURE seen = look_at_picture(table);

    if (loaded->LoadOptionsSize > 2 && *(const CHAR16*)loaded->LoadOptions == L'l')
    {
        check(seen.whole && seen.shown, L"a system is told of the picture");
        check(seen.on_display, L"every pixel of it is on the display");
        check(seen.centered, L"it is in the middle, above the half of the display");
        check(table != NULL && is_whole(&table->Header) && (table->Status & 1) == 0, L"text on the display ends that");
    }
    else
    {
        check(table == NULL, L"without a picture there is no table of one");
    }

    check_times(image);
}
