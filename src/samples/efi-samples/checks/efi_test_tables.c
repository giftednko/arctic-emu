#include "efi_checks.h"

// The tables the firmware keeps up to date by itself: what a system may do with the memory of the runtime services, and
// where a debugger finds the images and the system table.

#define EFI_MEMORY_XP      0x4000ULL
#define EFI_MEMORY_RO      0x20000ULL
#define EFI_MEMORY_RUNTIME 0x8000000000000000ULL
#define DEBUG_ALIGNMENT    0x400000ULL
#define IBI_SYST           0x5453595320494249ULL

enum
{
    PAGE = 0x1000,
    MOST_PARTS = 0x100,
    SECTION_IS_EXECUTABLE = 0x20000000,
};

static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;

static const EFI_GUID g_attributes_id = {0xDCFA911D, 0x26EB, 0x469F, {0xA2, 0x20, 0x38, 0xB7, 0xDC, 0x46, 0x12, 0x20}};
static const EFI_GUID g_images_id = {0x49152E77, 0x1ADA, 0x4764, {0xB7, 0xA2, 0x7A, 0xFE, 0xFE, 0xD9, 0x5E, 0x8B}};

typedef struct
{
    UINT32 Version;
    UINT32 NumberOfEntries;
    UINT32 DescriptorSize;
    UINT32 Flags;
} ATTRIBUTES_TABLE;

typedef struct
{
    UINT32 ImageInfoType;
    EFI_LOADED_IMAGE_PROTOCOL* LoadedImageProtocolInstance;
    EFI_HANDLE ImageHandle;
} IMAGE_ENTRY;

typedef struct
{
    volatile UINT32 UpdateStatus;
    UINT32 TableSize;
    IMAGE_ENTRY** Table;
} IMAGE_TABLE;

typedef struct
{
    UINT64 Signature;
    EFI_PHYSICAL_ADDRESS EfiSystemTableBase;
    UINT32 Crc32;
} TABLE_POINTER;

static UINT8 g_map[0x8000];

static const EFI_MEMORY_DESCRIPTOR* attributes_at(UINT32 index)
{
    const ATTRIBUTES_TABLE* table = (const ATTRIBUTES_TABLE*)find_configuration_table(&g_attributes_id);
    return (const EFI_MEMORY_DESCRIPTOR*)((const UINT8*)(table + 1) + (UINTN)index * table->DescriptorSize);
}

static UINT32 attributes_count(void)
{
    const ATTRIBUTES_TABLE* table = (const ATTRIBUTES_TABLE*)find_configuration_table(&g_attributes_id);
    return table != NULL && table->Version == 2 && table->Flags == 0 ? table->NumberOfEntries : 0;
}

// Whether each page of the runtime services is in the table once, under the type it has in the memory map, and no other
// page is.
static BOOLEAN agrees_with_map(void)
{
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    if (g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &step, &version)
        != EFI_SUCCESS)
    {
        return FALSE;
    }

    const UINT32 count = attributes_count();
    UINT32 entry = 0;
    BOOLEAN same = count != 0;

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* region = (const EFI_MEMORY_DESCRIPTOR*)(g_map + at);

        if (region->Type != EfiRuntimeServicesCode && region->Type != EfiRuntimeServicesData)
        {
            continue;
        }

        const UINT64 end = region->PhysicalStart + region->NumberOfPages * PAGE;
        UINT64 next = region->PhysicalStart;

        for (; entry < count && attributes_at(entry)->PhysicalStart == next && next < end; ++entry)
        {
            const EFI_MEMORY_DESCRIPTOR* part = attributes_at(entry);
            next += part->NumberOfPages * PAGE;
            same = same && part->Type == region->Type && part->VirtualStart == 0 && part->NumberOfPages != 0;
        }

        same = same && next == end;
    }

    return same && entry == count;
}

static UINT64 attribute_of(UINT64 address)
{
    for (UINT32 i = 0; i < attributes_count(); ++i)
    {
        const EFI_MEMORY_DESCRIPTOR* part = attributes_at(i);

        if (address >= part->PhysicalStart && address - part->PhysicalStart < part->NumberOfPages * PAGE)
        {
            return part->Attribute;
        }
    }

    return 0;
}

static BOOLEAN sections_are_protected(const UINT8* base)
{
    const UINT8* headers = base + *(const UINT32*)(base + 0x3C);
    const UINT16 count = *(const UINT16*)(headers + 6);
    const UINT8* section = headers + 24 + *(const UINT16*)(headers + 20);
    BOOLEAN right = attribute_of((UINT64)base) == (EFI_MEMORY_RUNTIME | EFI_MEMORY_XP);
    UINTN executable = 0;

    for (UINT16 i = 0; i < count; ++i, section += 40)
    {
        const UINT64 first = (UINT64)base + *(const UINT32*)(section + 12);
        const UINT32 size = *(const UINT32*)(section + 8);
        const BOOLEAN runs = (*(const UINT32*)(section + 36) & SECTION_IS_EXECUTABLE) != 0;
        const UINT64 expected = EFI_MEMORY_RUNTIME | (runs ? EFI_MEMORY_RO : EFI_MEMORY_XP);

        right = right && attribute_of(first) == expected && attribute_of(first + size - 1) == expected;
        executable += runs ? 1 : 0;
    }

    return right && executable != 0 && executable < count;
}

static const IMAGE_ENTRY* entry_of(const IMAGE_TABLE* table, EFI_HANDLE image)
{
    const IMAGE_ENTRY* found = NULL;

    for (UINT32 i = 0; i < table->TableSize; ++i)
    {
        if (table->Table[i] != NULL && table->Table[i]->ImageHandle == image)
        {
            found = table->Table[i];
        }
    }

    return found;
}

static VOID check_images(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    IMAGE_TABLE* table = (IMAGE_TABLE*)find_configuration_table(&g_images_id);
    const IMAGE_ENTRY* own = table != NULL ? entry_of(table, image) : NULL;

    check(
        own != NULL && own->ImageInfoType == 1 && own->LoadedImageProtocolInstance == loaded,
        L"a debugger finds the program in the table of the images"
    );

    if (own == NULL)
    {
        return;
    }

    const UINT32 before = table->TableSize;

    table->UpdateStatus = 0;

    const BOOLEAN map_agrees = agrees_with_map();
    const EFI_HANDLE driver = load_as_runtime_driver(image, loaded);
    EFI_LOADED_IMAGE_PROTOCOL* driver_image = NULL;

    boot->HandleProtocol(driver, &g_loaded_image, (VOID**)&driver_image);

    const IMAGE_ENTRY* second = driver != NULL ? entry_of(table, driver) : NULL;

    check(
        second != NULL && second->LoadedImageProtocolInstance == driver_image && table->TableSize == before + 1
            && table->UpdateStatus == 2 && entry_of(table, image) != NULL,
        L"an image that is loaded comes into the table, which says that it was changed"
    );

    if (driver_image == NULL)
    {
        return;
    }

    const UINT8* base = (const UINT8*)driver_image->ImageBase;

    check(
        map_agrees && agrees_with_map() && sections_are_protected(base),
        L"the code of a runtime driver may not be written, and the rest of it not be executed"
    );

    table->UpdateStatus = 0;
    boot->UnloadImage(driver);

    check(
        entry_of(table, driver) == NULL && table->TableSize == before && table->UpdateStatus == 2
            && attribute_of((UINT64)base) == 0 && agrees_with_map(),
        L"an image that is unloaded is in neither table"
    );

    // More than any table has room for at its first entry
    static EFI_HANDLE many[40];
    BOOLEAN all = TRUE;

    for (UINTN i = 0; i < 40; ++i)
    {
        many[i] = load_as_runtime_driver(image, loaded);
        all = all && many[i] != NULL && entry_of(table, many[i]) != NULL;
    }

    all = all && table->TableSize == before + 40 && agrees_with_map() && attributes_count() > 80;

    for (UINTN i = 0; i < 40; ++i)
    {
        all = all && boot->UnloadImage(many[i]) == EFI_SUCCESS;
    }

    check(all && table->TableSize == before && agrees_with_map(), L"the tables grow with the images");
}

static VOID check_runtime_memory(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS data = 0;
    EFI_PHYSICAL_ADDRESS code = 0;
    const BOOLEAN from_begin = agrees_with_map();

    boot->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData, 3, &data);
    boot->AllocatePages(AllocateAnyPages, EfiRuntimeServicesCode, 3, &code);

    const BOOLEAN with_pages = agrees_with_map();

    check(
        from_begin && with_pages && attribute_of(data) == (EFI_MEMORY_RUNTIME | EFI_MEMORY_XP)
            && attribute_of(code) == EFI_MEMORY_RUNTIME && (attribute_of((UINT64)g_system) & EFI_MEMORY_XP) != 0
            && attribute_of((UINT64)g_system->RuntimeServices->GetTime) == (EFI_MEMORY_RUNTIME | EFI_MEMORY_RO),
        L"a table says of each page of the runtime services whether it is written or executed"
    );

    boot->FreePages(code + PAGE, 1);
    boot->FreePages(data, 3);

    const BOOLEAN without = agrees_with_map() && attribute_of(data) == 0 && attribute_of(code + PAGE) == 0
        && attribute_of(code) != 0;

    boot->FreePages(code, 1);
    boot->FreePages(code + 2 * PAGE, 1);
    check(without && agrees_with_map(), L"what is given back of that memory is not in the table");
}

static VOID check_pointer(void)
{
    TABLE_POINTER copy = {0, 0, 0};
    UINT32 checksum = 0;
    UINTN found = 0;
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &step, &version);

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* region = (const EFI_MEMORY_DESCRIPTOR*)(g_map + at);
        const UINT64 end = region->PhysicalStart + region->NumberOfPages * PAGE;

        for (UINT64 place = (region->PhysicalStart + DEBUG_ALIGNMENT - 1) & ~(DEBUG_ALIGNMENT - 1); place < end;
             place += DEBUG_ALIGNMENT)
        {
            if (region->Type != EfiBootServicesData || *(const UINT64*)place != IBI_SYST)
            {
                continue;
            }

            g_system->BootServices->CopyMem(&copy, (VOID*)place, sizeof(copy));
            ++found;
        }
    }

    const UINT32 stored = copy.Crc32;

    copy.Crc32 = 0;
    g_system->BootServices->CalculateCrc32(&copy, sizeof(copy), &checksum);

    check(
        found == 1 && copy.EfiSystemTableBase == (UINT64)g_system && stored == checksum,
        L"a debugger finds the system table by looking at each multiple of 4 MiB"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    check_runtime_memory();
    check_images(image, loaded);
    check_pointer();
}
