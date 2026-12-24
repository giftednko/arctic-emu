#include "efi_checks.h"

// Capsules: which of them the firmware takes, and what is there of them behind a reset. Without an option the program
// asks what is taken; with one it hands capsules over and resets the machine, and looks for them when it is started
// again.

enum
{
    PAGE = 0x1000,
    HEADER_SIZE = 0x20,
    PERSISTS = 0x10000,
    POPULATES = 0x20000,
    RESETS = 0x40000,
    RESET_COLD = 0,
    RESET_WARM = 1,
    LARGE = 0x2800,
    SMALL = 0x60,
    // Kept without power, there while the boot services are, and at runtime
    VARIABLE_ATTRIBUTES = 7,
};

typedef struct
{
    EFI_GUID CapsuleGuid;
    UINT32 HeaderSize;
    UINT32 Flags;
    UINT32 CapsuleImageSize;
} CAPSULE_HEADER;

typedef struct
{
    UINT64 Length;
    EFI_PHYSICAL_ADDRESS Address;
} BLOCK;

typedef struct
{
    UINT32 CapsuleArrayNumber;
    const UINT8* CapsulePtr[2];
} CAPSULE_TABLE;

static EFI_GUID g_first_kind = {0x3A9C1E52, 0x60B7, 0x4D1F, {0x8C, 0x25, 0x71, 0x0E, 0x94, 0xD3, 0x5B, 0xA6}};
static EFI_GUID g_other_kind = {0x3A9C1E53, 0x60B7, 0x4D1F, {0x8C, 0x25, 0x71, 0x0E, 0x94, 0xD3, 0x5B, 0xA6}};
static CHAR16 g_kept_name[] = L"CapsuleStart";
static UINT8 g_map[0x8000];

static UINT8 byte_of(UINT32 index, UINT8 seed)
{
    return (UINT8)(index * 13 + (index >> 8) + seed);
}

static VOID fill(UINT8* data, const EFI_GUID* kind, UINT32 flags, UINT32 size, UINT8 seed)
{
    CAPSULE_HEADER* header = (CAPSULE_HEADER*)data;

    for (UINT32 i = 0; i < size; ++i)
    {
        data[i] = byte_of(i, seed);
    }

    header->CapsuleGuid = *kind;
    header->HeaderSize = HEADER_SIZE;
    header->Flags = flags;
    header->CapsuleImageSize = size;
}

static BOOLEAN is_filled(const UINT8* data, const EFI_GUID* kind, UINT32 size, UINT8 seed)
{
    const CAPSULE_HEADER* header = (const CAPSULE_HEADER*)data;

    BOOLEAN same = same_bytes(&header->CapsuleGuid, kind, sizeof(EFI_GUID)) && header->HeaderSize == HEADER_SIZE
        && header->CapsuleImageSize == size;

    for (UINT32 i = sizeof(CAPSULE_HEADER); same && i < size; ++i)
    {
        same = data[i] == byte_of(i, seed);
    }

    return same;
}

static VOID check_what_is_taken(void)
{
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    static UINT8 data[SMALL];
    static BLOCK list[2];
    VOID* capsules[1] = {data};
    const EFI_PHYSICAL_ADDRESS blocks = (EFI_PHYSICAL_ADDRESS)list;
    UINT64 most = 0;
    UINT32 reset = 0xFF;

    list[0].Length = SMALL;
    list[0].Address = (EFI_PHYSICAL_ADDRESS)data;

    fill(data, &g_first_kind, PERSISTS | POPULATES, SMALL, 1);

    const EFI_STATUS asked = runtime->QueryCapsuleCapabilities(capsules, 1, &most, &reset);

    check(
        asked == EFI_SUCCESS && most >= LARGE && reset == RESET_WARM,
        L"a capsule for the system is taken, for a warm reset"
    );

    check(
        runtime->QueryCapsuleCapabilities(capsules, 1, NULL, &reset) == EFI_INVALID_PARAMETER
            && runtime->QueryCapsuleCapabilities(capsules, 1, &most, NULL) == EFI_INVALID_PARAMETER
            && runtime->QueryCapsuleCapabilities(capsules, 0, &most, &reset) == EFI_INVALID_PARAMETER
            && runtime->UpdateCapsule(capsules, 0, blocks) == EFI_INVALID_PARAMETER
            && runtime->UpdateCapsule(capsules, 1, 0) == EFI_INVALID_PARAMETER,
        L"a question needs an answer's place, and capsules need the list of their blocks"
    );

    fill(data, &g_first_kind, POPULATES, SMALL, 1);

    const EFI_STATUS populates_alone = runtime->UpdateCapsule(capsules, 1, blocks);

    fill(data, &g_first_kind, RESETS, SMALL, 1);

    const EFI_STATUS resets_alone = runtime->UpdateCapsule(capsules, 1, blocks);

    check(
        populates_alone == EFI_INVALID_PARAMETER && resets_alone == EFI_INVALID_PARAMETER,
        L"what is for after a reset has to persist over it"
    );

    fill(data, &g_first_kind, PERSISTS, SMALL, 1);

    const EFI_STATUS for_firmware = runtime->UpdateCapsule(capsules, 1, blocks);

    fill(data, &g_first_kind, 0, SMALL, 1);

    check(
        for_firmware == EFI_UNSUPPORTED && runtime->UpdateCapsule(capsules, 1, blocks) == EFI_UNSUPPORTED
            && runtime->QueryCapsuleCapabilities(capsules, 1, &most, &reset) == EFI_UNSUPPORTED,
        L"the firmware takes no capsule that would replace a part of it"
    );
}

// Two capsules of a kind and one of another, in blocks that are in no order, with a list in two parts.
static EFI_PHYSICAL_ADDRESS scatter(VOID** headers, UINT32 flags)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS pages = 0;
    EFI_PHYSICAL_ADDRESS place = 0;

    boot->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData, 3, &pages);
    boot->AllocatePages(AllocateAnyPages, EfiRuntimeServicesData, 5, &place);
    fill((UINT8*)pages, &g_first_kind, flags, LARGE, 1);

    boot->CopyMem((VOID*)(place + 0x3000), (VOID*)pages, PAGE);
    boot->CopyMem((VOID*)(place + 0x1000), (VOID*)(pages + PAGE), PAGE);
    boot->CopyMem((VOID*)place, (VOID*)(pages + 2 * PAGE), LARGE - 2 * PAGE);

    UINT8* others = (UINT8*)(place + 0x2010);
    fill(others, &g_other_kind, PERSISTS | POPULATES, SMALL, 2);
    fill(others + SMALL, &g_first_kind, PERSISTS | POPULATES, SMALL, 3);

    const BLOCK begin[] = {{PAGE, place + 0x3000}, {PAGE, place + 0x1000}, {0, place + 0x4800}};
    const BLOCK rest[] = {{LARGE - 2 * PAGE, place}, {2 * SMALL, (UINT64)others}, {0, 0}};

    boot->CopyMem((VOID*)(place + 0x4000), (VOID*)begin, sizeof(begin));
    boot->CopyMem((VOID*)(place + 0x4800), (VOID*)rest, sizeof(rest));
    boot->SetMem((VOID*)(pages + PAGE), 2 * PAGE, 0);

    headers[0] = (VOID*)pages;
    headers[1] = others;
    headers[2] = others + SMALL;

    return place + 0x4000;
}

static BOOLEAN is_runtime_data(const VOID* address)
{
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &step, &version);

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* region = (const EFI_MEMORY_DESCRIPTOR*)(g_map + at);

        if ((UINT64)address - region->PhysicalStart < region->NumberOfPages * PAGE)
        {
            return region->Type == EfiRuntimeServicesData;
        }
    }

    return FALSE;
}

static VOID look_for_capsules(BOOLEAN expected)
{
    const CAPSULE_TABLE* first = (const CAPSULE_TABLE*)find_configuration_table(&g_first_kind);
    const CAPSULE_TABLE* other = (const CAPSULE_TABLE*)find_configuration_table(&g_other_kind);

    if (!expected)
    {
        check(first == NULL && other == NULL, L"behind this reset there are no capsules");
        return;
    }

    check(
        first != NULL && other != NULL && first->CapsuleArrayNumber == 2 && other->CapsuleArrayNumber == 1
            && is_filled(first->CapsulePtr[0], &g_first_kind, LARGE, 1)
            && is_filled(first->CapsulePtr[1], &g_first_kind, SMALL, 3)
            && is_filled(other->CapsulePtr[0], &g_other_kind, SMALL, 2),
        L"behind the reset the capsules are whole, in a table for each kind"
    );

    check(
        first != NULL && is_runtime_data(first) && is_runtime_data(first->CapsulePtr[0])
            && is_runtime_data(first->CapsulePtr[1]),
        L"they are in memory that a system finds as well behind the end of the boot services"
    );
}

// Long enough to save the machine between what a start does and the reset at its end: until the reset, the firmware
// knows no more of the capsules than where their list is.
static VOID pass_time(void)
{
    for (volatile UINTN i = 0; i < 5000; ++i)
    {
    }
}

static VOID leave_boot_services(EFI_HANDLE image)
{
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &step, &version);
    g_system->BootServices->ExitBootServices(image, key);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;

    struct
    {
        CHAR16 Way;
        UINT16 Start;
    } kept = {0, 0};

    // The option is there at the first start alone.
    UINTN size = sizeof(kept);

    if (runtime->GetVariable(g_kept_name, &g_first_kind, NULL, &size, &kept) != EFI_SUCCESS)
    {
        if (loaded->LoadOptionsSize == 0)
        {
            check_what_is_taken();
            return;
        }

        kept.Way = *(const CHAR16*)loaded->LoadOptions;
    }

    ++kept.Start;
    runtime->SetVariable(g_kept_name, &g_first_kind, VARIABLE_ATTRIBUTES, sizeof(kept), &kept);

    if (kept.Start == 2)
    {
        look_for_capsules(kept.Way != L'c');
        pass_time();
        runtime->ResetSystem(RESET_WARM, EFI_SUCCESS, 0, NULL);
    }

    if (kept.Start == 3)
    {
        look_for_capsules(FALSE);
        pass_time();

        return;
    }

    VOID* headers[3];
    const EFI_PHYSICAL_ADDRESS list = scatter(headers, PERSISTS | POPULATES | (kept.Way == L'i' ? RESETS : 0));

    if (kept.Way == L'i')
    {
        leave_boot_services(image);
    }

    const EFI_STATUS status = runtime->UpdateCapsule(headers, 3, list);
    check(status == EFI_SUCCESS && kept.Way != L'i', L"the capsules are taken, and the program goes on");
    pass_time();
    runtime->ResetSystem(kept.Way == L'c' ? RESET_COLD : RESET_WARM, EFI_SUCCESS, 0, NULL);
}
