#include "efi_checks.h"

#include <intrin.h>

// A driver of the runtime when a system gives the runtime services addresses of its own: the firmware puts right the
// addresses in its image, but not those the driver has changed itself. The program is the system, and loads itself as
// the driver.

#define EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE 0x60000202U
#define EFI_MEMORY_RUNTIME                0x8000000000000000ULL
#define TPL_NOTIFY                        16

typedef struct
{
    const UINT32* Numbers;

    // The numbers' address where the driver finds it, with what the driver has done to it meanwhile.
    const UINT32* Converted;
    const UINT32* Replaced;
    const UINT32* Pool;

    UINT32(EFIAPI* Function)(void);

    BOOLEAN WereOldAtTheEvent;
} DRIVER_VALUES;

// The memory once more, where the system has it.
static const UINT64 g_everything = 0xFFFF900000000000ULL;

static const UINT32 g_numbers[4] = {11, 22, 33, 44};

static UINT8 g_map[0x8000];

static UINT32 EFIAPI sum(void)
{
    return g_numbers[0] + g_numbers[3];
}

static DRIVER_VALUES g_values = {g_numbers, g_numbers + 1, g_numbers + 2, NULL, sum, FALSE};

static VOID EFIAPI on_address_change(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
    g_values.WereOldAtTheEvent = g_values.Numbers == g_numbers && (UINT64)g_values.Numbers < g_everything;
    g_system->RuntimeServices->ConvertPointer(0, (VOID**)&g_values.Converted);
    g_values.Replaced = (const UINT32*)0x1234;
}

static VOID be_a_driver(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_EVENT event = NULL;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    boot->CreateEvent(EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE, TPL_CALLBACK, on_address_change, NULL, &event);
    boot->AllocatePool(EfiRuntimeServicesData, sizeof(UINT32), (VOID**)&g_values.Pool);
    *(DRIVER_VALUES**)loaded->LoadOptions = &g_values;
    boot->Exit(image, EFI_SUCCESS, 0, NULL);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    if (loaded->ImageCodeType == EfiRuntimeServicesCode)
    {
        be_a_driver(image, loaded);
    }

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    static EFI_GUID loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    static DRIVER_VALUES* values;
    EFI_LOADED_IMAGE_PROTOCOL* driver_image = NULL;
    const EFI_HANDLE driver = load_as_runtime_driver(image, loaded);

    if (driver == NULL || boot->HandleProtocol(driver, &loaded_image, (VOID**)&driver_image) != EFI_SUCCESS)
    {
        check(FALSE, L"the program can be loaded as a driver of the runtime");
        return;
    }

    driver_image->LoadOptions = &values;
    driver_image->LoadOptionsSize = sizeof(values);

    const UINT64 base = (UINT64)driver_image->ImageBase;
    const UINT64 end = base + driver_image->ImageSize;
    const EFI_STATUS started = boot->StartImage(driver, NULL, NULL);

    check(
        started == EFI_SUCCESS && (UINT64)values > base && (UINT64)values < end && (UINT64)values->Numbers > base
            && (UINT64)values->Numbers < end && values->Function() == 55,
        L"a driver of the runtime stays where it was loaded, with its addresses put right for that"
    );

    const DRIVER_VALUES before = *values;

    const UINT64 tables = __readcr3();
    EFI_PHYSICAL_ADDRESS page = 0;

    boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, &page);

    UINT64* level4 = (UINT64*)page;
    boot->CopyMem(level4, (VOID*)(tables & ~0xFFFULL), 0x1000);
    level4[(g_everything >> 39) & 511] = level4[0];

    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN each = 0;
    UINT32 version = 0;

    // The driver's function has a lower level than this one.
    boot->RaiseTPL(TPL_NOTIFY);
    boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &each, &version);

    const EFI_STATUS left = boot->ExitBootServices(image, key);

    for (UINTN at = 0; at < size; at += each)
    {
        EFI_MEMORY_DESCRIPTOR* entry = (EFI_MEMORY_DESCRIPTOR*)(g_map + at);
        entry->VirtualStart = (entry->Attribute & EFI_MEMORY_RUNTIME) != 0 ? g_everything + entry->PhysicalStart : 0;
    }

    __writecr3(page);

    const EFI_STATUS moved = runtime->SetVirtualAddressMap(size, each, version, (EFI_MEMORY_DESCRIPTOR*)g_map);
    const DRIVER_VALUES after = *(const DRIVER_VALUES*)(g_everything + (UINT64)values);
    const BOOLEAN function_moved = (UINT64)after.Function == g_everything + (UINT64)before.Function;
    const UINT32 answer = function_moved ? after.Function() : 0;

    __writecr3(tables);

    check(
        left == EFI_SUCCESS && moved == EFI_SUCCESS && after.WereOldAtTheEvent,
        L"a driver is told of the change while its image has the old addresses, whatever level the system left at"
    );

    check(
        (UINT64)after.Numbers == g_everything + (UINT64)before.Numbers && answer == 55,
        L"behind the change the addresses in its image are the system's, and its functions run there"
    );

    check(
        (UINT64)after.Converted == g_everything + (UINT64)before.Converted && (UINT64)after.Replaced == 0x1234,
        L"what the driver has changed itself is left alone"
    );

    check(before.Pool != NULL && after.Pool == before.Pool, L"and so is an address that is not of its image");
}
