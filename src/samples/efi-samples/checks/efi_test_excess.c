#include "efi_checks.h"

#include <intrin.h>

// More than a program has a reason to ask for: controllers one below the other in a long chain, or with so many ways
// down to them that nobody could go all of them, and sizes and lists that go round and round in one page of memory,
// which page tables of a program can lead to from as many addresses as they like. Every service comes to an end with
// them. The program loads itself once more, with the size of its load options for a sign, for the chain.

#define LEFT_IN_CHAIN (EFI_ERROR_BIT | 0x124)

enum
{
    ENTRIES = 512,
    CHAIN_LENGTH = 2000,
    LEAVES_IN_CHAIN = 1,
    PAIRS = 20,
};

static EFI_GUID g_link_id = {0x7B1D6A04, 0x1111, 0x4222, {0x83, 0x33, 1, 2, 3, 4, 5, 6}};
static UINTN g_link;
static EFI_HANDLE g_chain[CHAIN_LENGTH];

static EFI_STATUS EFIAPI not_supported(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) This;
    (VOID) controller;
    (VOID) path;

    return EFI_UNSUPPORTED;
}

static EFI_STATUS EFIAPI leave_at_the_end(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    if (controller != g_chain[CHAIN_LENGTH - 1])
    {
        return EFI_UNSUPPORTED;
    }

    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    for (UINTN i = 0; i < CHAIN_LENGTH; ++i)
    {
        if (i + 1 < CHAIN_LENGTH)
        {
            ((CLOSE)boot->CloseProtocol)(g_chain[i], &g_link_id, This->DriverBindingHandle, g_chain[i + 1]);
        }

        boot->UninstallProtocolInterface(g_chain[i], &g_link_id, &g_link);
    }

    boot->UninstallProtocolInterface(This->DriverBindingHandle, &g_binding_id, This);

    return boot->Exit(This->ImageHandle, LEFT_IN_CHAIN, 0, NULL);
}

static VOID leave_in_chain(EFI_HANDLE image)
{
    static DRIVER_BINDING driver = {leave_at_the_end, not_supported, NULL, 1, NULL, NULL};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    VOID* interface = NULL;

    driver.ImageHandle = image;
    boot->InstallProtocolInterface(&driver.DriverBindingHandle, &g_binding_id, 0, &driver);

    for (UINTN i = 0; i < CHAIN_LENGTH; ++i)
    {
        boot->InstallProtocolInterface(&g_chain[i], &g_link_id, 0, &g_link);

        if (i != 0)
        {
            ((OPEN)boot->OpenProtocol)(
                g_chain[i - 1], &g_link_id, &interface, driver.DriverBindingHandle, g_chain[i], BY_CHILD
            );
        }
    }

    ((CONNECT)boot->ConnectController)(g_chain[0], NULL, NULL, TRUE);
}

static UINTN g_asked;

static EFI_STATUS EFIAPI count_asking(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) This;
    (VOID) controller;
    (VOID) path;

    ++g_asked;

    return EFI_UNSUPPORTED;
}

// Pairs of controllers, each of which is a child of both of the pair above it: every pair doubles the ways down to it.
static VOID check_ways_down(EFI_BOOT_SERVICES* boot)
{
    static DRIVER_BINDING driver = {count_asking, not_supported, NULL, 1, NULL, NULL};
    static EFI_HANDLE pairs[PAIRS][2];
    VOID* interface = NULL;

    boot->InstallProtocolInterface(&driver.DriverBindingHandle, &g_binding_id, 0, &driver);

    for (UINTN i = 0; i < 2 * PAIRS; ++i)
    {
        boot->InstallProtocolInterface(&pairs[i / 2][i % 2], &g_link_id, 0, &g_link);
    }

    for (UINTN i = 0; i < 4 * (PAIRS - 1); ++i)
    {
        ((OPEN)boot->OpenProtocol)(
            pairs[i / 4][i % 2],
            &g_link_id,
            &interface,
            driver.DriverBindingHandle,
            pairs[i / 4 + 1][i / 2 % 2],
            BY_CHILD
        );
    }

    ((CONNECT)boot->ConnectController)(pairs[0][0], NULL, NULL, TRUE);
    check(g_asked == 2 * PAIRS - 1, L"a controller is connected once, however many ways lead down to it");

    for (UINTN i = 0; i < 4 * (PAIRS - 1); ++i)
    {
        ((CLOSE)boot->CloseProtocol)(
            pairs[i / 4][i % 2], &g_link_id, driver.DriverBindingHandle, pairs[i / 4 + 1][i / 2 % 2]
        );
    }

    boot->UninstallProtocolInterface(driver.DriverBindingHandle, &g_binding_id, &driver);

    for (UINTN i = 0; i < 2 * PAIRS; ++i)
    {
        boot->UninstallProtocolInterface(pairs[i / 2][i % 2], &g_link_id, &g_link);
    }
}

// The page behind every address of a stretch of 512 GiB.
static UINT64* go_round(VOID)
{
    UINT64* page = (UINT64*)enter_elsewhere("MZ", 2);
    const UINT64* level4 = (const UINT64*)__readcr3();
    UINT64* level3 = (UINT64*)(level4[(ADDRESS_ELSEWHERE >> 39) & 511] & ~0xFFFULL);
    UINT64* level2 = (UINT64*)(level3[0] & ~0xFFFULL);
    UINT64* level1 = (UINT64*)(level2[0] & ~0xFFFULL);

    for (UINTN i = 0; i < ENTRIES; ++i)
    {
        level1[i] = (UINT64)page | 3;
        level2[i] = (UINT64)level1 | 3;
        level3[i] = (UINT64)level2 | 3;
    }

    __writecr3((UINT64)level4);

    return page;
}

static VOID fill(UINT64* page, const VOID* entry)
{
    for (UINTN i = 0; i < ENTRIES; ++i)
    {
        page[i] = (UINT64)entry;
    }
}

static VOID check_sizes(EFI_BOOT_SERVICES* boot, EFI_HANDLE image)
{
    const UINTN size = 3ULL << 30;
    VOID* const there = (VOID*)ADDRESS_ELSEWHERE;
    EFI_HANDLE child = NULL;

    check(
        boot->LoadImage(FALSE, image, NULL, there, size, &child) == EFI_OUT_OF_RESOURCES && child == NULL,
        L"an image larger than the memory is not loaded"
    );

    check(
        boot->Exit(image, EFI_SUCCESS, size, (CHAR16*)there) == EFI_OUT_OF_RESOURCES,
        L"an image does not leave with more than the memory can keep"
    );
}

static VOID check_lists(EFI_BOOT_SERVICES* boot, UINT64* page)
{
    static DRIVER_BINDING driver = {not_supported, not_supported, NULL, 1, NULL, NULL};
    boot->InstallProtocolInterface(&driver.DriverBindingHandle, &g_binding_id, 0, &driver);
    fill(page, driver.DriverBindingHandle);

    check(
        ((CONNECT)boot->ConnectController)(driver.DriverBindingHandle, (EFI_HANDLE*)ADDRESS_ELSEWHERE, NULL, FALSE)
            == EFI_NOT_FOUND,
        L"a list of drivers without an end is one of as many as there are"
    );

    boot->UninstallProtocolInterface(driver.DriverBindingHandle, &g_binding_id, &driver);

    EFI_EVENT never = NULL;
    EFI_EVENT timer = NULL;
    UINTN index = 0;

    boot->CreateEvent(0, 0, NULL, NULL, &never);
    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer);
    boot->SetTimer(timer, TimerRelative, 1000);

    fill(page, never);
    page[7] = page[9] = (UINT64)timer;

    check(
        boot->WaitForEvent(1ULL << 36, (EFI_EVENT*)ADDRESS_ELSEWHERE, &index) == EFI_SUCCESS && index == 7,
        L"of events that are waited for again and again one ends the wait, where it is first"
    );

    boot->CloseEvent(never);
    boot->CloseEvent(timer);
}

static VOID check_address_map(EFI_BOOT_SERVICES* boot, EFI_HANDLE image, UINT64* page)
{
    static UINT8 map[0x8000];
    const UINTN size_of_entry = 64;
    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version);

    const UINT8* entry = map;

    while ((((const EFI_MEMORY_DESCRIPTOR*)entry)->Attribute & 0x8000000000000000ULL) == 0)
    {
        entry += step;
    }

    for (UINTN i = 0; i < 0x1000 / size_of_entry; ++i)
    {
        *(EFI_MEMORY_DESCRIPTOR*)((UINT8*)page + i * size_of_entry) = *(const EFI_MEMORY_DESCRIPTOR*)entry;
    }

    boot->ExitBootServices(image, key);

    check(
        g_system->RuntimeServices->SetVirtualAddressMap(
            1ULL << 38, size_of_entry, version, (EFI_MEMORY_DESCRIPTOR*)ADDRESS_ELSEWHERE
        ) == EFI_NO_MAPPING,
        L"a map that has one range again and again has none of the others"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    if (loaded->LoadOptionsSize == LEAVES_IN_CHAIN)
    {
        leave_in_chain(image);
        return;
    }

    check(
        boot->StartImage(load_again(image, NULL, LEAVES_IN_CHAIN), NULL, NULL) == LEFT_IN_CHAIN,
        L"an image can leave from however deep the firmware is among the children of its controllers"
    );

    check_ways_down(boot);

    UINT64* const page = go_round();

    check_sizes(boot, image);
    check_lists(boot, page);
    check_address_map(boot, image, page);
}
