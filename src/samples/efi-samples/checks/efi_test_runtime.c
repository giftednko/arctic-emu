#include "efi_checks.h"

#include <intrin.h>

// The runtime services as a system uses them that has left the boot services: at addresses of its own, with its own
// page tables, and with buffers whose pages lie anywhere.

#define EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE 0x60000202U
#define EFI_MEMORY_RUNTIME                0x8000000000000000ULL
#define VARIABLE_ATTRIBUTES               7U

// All of the memory once more, and two pages in the other order than they have in memory.
static const UINT64 g_everything = 0xFFFF900000000000ULL;
static const UINT64 g_two_pages = 0xFFFFA00000000000ULL;

static EFI_GUID g_vendor = {0x5D2C1A60, 0x7E11, 0x4C0B, {0xA1, 0x3E, 0x20, 0x31, 0x42, 0x53, 0x64, 0x75}};
static EFI_STATUS g_converted;
static VOID* g_pointer;
static UINT8 g_map[0x8000];

static VOID EFIAPI on_address_change(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;

    for (volatile UINTN i = 0; i < 1500; ++i)
    {
    }

    g_pointer = (VOID*)g_system->RuntimeServices;
    g_converted = g_system->RuntimeServices->ConvertPointer(0, &g_pointer);
}

static CHAR16 g_order[8];
static UINTN g_told;

static VOID EFIAPI on_exit(EFI_EVENT event, VOID* context)
{
    (VOID) event;

    if (g_told < 7)
    {
        g_order[g_told++] = *(const CHAR16*)context;
    }
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) loaded;

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    const UINT64 tables = __readcr3();
    EFI_PHYSICAL_ADDRESS pages = 0;
    EFI_EVENT event = NULL;
    UINT8 value[32];

    for (UINTN i = 0; i < sizeof(value); ++i)
    {
        value[i] = (UINT8)(i * 7 + 1);
    }

    boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 6, &pages);

    UINT64* level4 = (UINT64*)pages;
    UINT64* level3 = (UINT64*)(pages + 0x1000);
    UINT64* level2 = (UINT64*)(pages + 0x2000);
    UINT64* level1 = (UINT64*)(pages + 0x3000);

    boot->SetMem((VOID*)pages, 0x6000, 0);
    boot->CopyMem(level4, (VOID*)(tables & ~0xFFFULL), 0x1000);
    level4[(g_everything >> 39) & 511] = level4[0];
    level4[(g_two_pages >> 39) & 511] = (UINT64)level3 | 3;
    level3[0] = (UINT64)level2 | 3;
    level2[0] = (UINT64)level1 | 3;
    level1[0] = (pages + 0x5000) | 3;
    level1[1] = (pages + 0x4000) | 3;

    boot->CreateEvent(EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE, TPL_CALLBACK, on_address_change, NULL, &event);

    runtime->SetVariable(L"Crossing", &g_vendor, VARIABLE_ATTRIBUTES, sizeof(value), value);

    // One for the boot programs alone, and one that does not outlast them.
    runtime->SetVariable(L"BootOnly", &g_vendor, 3U, sizeof(value), value);
    runtime->SetVariable(L"Volatile", &g_vendor, 6U, sizeof(value), value);

    static const EFI_GUID before_exit = {0x8BE0E274, 0x3970, 0x4B44, {0x80, 0xC5, 0x1A, 0xB9, 0x50, 0x2F, 0x3B, 0xFC}};
    static const EFI_GUID at_exit = {0x27ABF055, 0xB1B8, 0x4C26, {0x80, 0x48, 0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF}};
    EFI_EVENT told = NULL;

    boot->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, on_exit, L"c", &at_exit, &told);
    boot->CreateEventEx(EVT_NOTIFY_SIGNAL, 16, on_exit, L"n", &at_exit, &told);
    boot->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, on_exit, L"b", &before_exit, &told);

    const EFI_STATUS old_key = boot->ExitBootServices(image, 0x12345678);
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN each = 0;
    UINT32 version = 0;

    boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &each, &version);

    const EFI_STATUS early = runtime->SetVirtualAddressMap(size, each, version, (EFI_MEMORY_DESCRIPTOR*)g_map);
    const EFI_STATUS left = boot->ExitBootServices(image, key);

    for (UINTN at = 0; at < size; at += each)
    {
        EFI_MEMORY_DESCRIPTOR* entry = (EFI_MEMORY_DESCRIPTOR*)(g_map + at);
        entry->VirtualStart = (entry->Attribute & EFI_MEMORY_RUNTIME) != 0 ? g_everything + entry->PhysicalStart : 0;
    }

    __writecr3((UINT64)level4);

    VOID* unconverted = (VOID*)runtime;
    const EFI_STATUS outside = runtime->ConvertPointer(0, &unconverted);
    const EFI_STATUS wrong = runtime->SetVirtualAddressMap(size, each, version + 1, (EFI_MEMORY_DESCRIPTOR*)g_map);

    // One range of the runtime services without an address, and an address for memory the machine does not have.
    EFI_MEMORY_DESCRIPTOR* some = (EFI_MEMORY_DESCRIPTOR*)g_map;

    while ((some->Attribute & EFI_MEMORY_RUNTIME) == 0)
    {
        some = (EFI_MEMORY_DESCRIPTOR*)((UINT8*)some + each);
    }

    const UINT64 its_address = some->VirtualStart;

    some->VirtualStart = 0;

    const EFI_STATUS without = runtime->SetVirtualAddressMap(size, each, version, (EFI_MEMORY_DESCRIPTOR*)g_map);

    some->VirtualStart = its_address;

    EFI_MEMORY_DESCRIPTOR* const behind = (EFI_MEMORY_DESCRIPTOR*)(g_map + size);
    behind->Type = EfiRuntimeServicesData;
    behind->PhysicalStart = 1ULL << 46;
    behind->VirtualStart = g_everything + behind->PhysicalStart;
    behind->NumberOfPages = 1;
    behind->Attribute = EFI_MEMORY_RUNTIME;

    const EFI_STATUS nowhere = runtime->SetVirtualAddressMap(size + each, each, version, (EFI_MEMORY_DESCRIPTOR*)g_map);
    const BOOLEAN untouched = g_system->RuntimeServices == runtime && g_pointer == NULL;

    // The map too is where the system has it.
    const EFI_STATUS moved = runtime->SetVirtualAddressMap(
        size, each, version, (EFI_MEMORY_DESCRIPTOR*)(g_everything + (UINT64)g_map)
    );

    const EFI_STATUS again = runtime->SetVirtualAddressMap(size, each, version, (EFI_MEMORY_DESCRIPTOR*)g_map);

    // From here on by the system's addresses alone. The buffer goes over the border of the two pages.
    EFI_RUNTIME_SERVICES* const high = g_system->RuntimeServices;

    const BOOLEAN tables_moved = (UINT64)high == g_everything + (UINT64)runtime
        && (UINT64)high->GetVariable > g_everything && (UINT64)high->SetVariable > g_everything
        && (UINT64)high->GetTime > g_everything;

    UINT8* const crossing = (UINT8*)(g_two_pages + 0x1000 - 10);
    UINTN* const length = (UINTN*)(g_two_pages + 0x100);
    EFI_TIME* const time = (EFI_TIME*)(g_two_pages + 0x200);
    CHAR16* const name = (CHAR16*)(g_everything + (UINT64)L"Crossing");
    EFI_GUID* const vendor = (EFI_GUID*)(g_everything + (UINT64)&g_vendor);

    *length = 64;

    const EFI_STATUS read = tables_moved ? high->GetVariable(name, vendor, NULL, length, crossing) : EFI_ABORTED;
    BOOLEAN same = *length == sizeof(value);

    for (UINTN i = 0; i < sizeof(value); ++i)
    {
        same = same && crossing[i] == value[i];
        crossing[i] = (UINT8)(0xFF - i);
    }

    const EFI_STATUS written = tables_moved
        ? high->SetVariable(name, vendor, VARIABLE_ATTRIBUTES, sizeof(value), crossing)
        : EFI_ABORTED;

    for (UINTN i = 0; i < sizeof(value); ++i)
    {
        crossing[i] = 0;
    }

    *length = 64;

    const EFI_STATUS read_back = tables_moved ? high->GetVariable(name, vendor, NULL, length, crossing) : EFI_ABORTED;
    BOOLEAN kept = *length == sizeof(value);

    for (UINTN i = 0; i < sizeof(value); ++i)
    {
        kept = kept && crossing[i] == (UINT8)(0xFF - i);
    }

    const EFI_STATUS timed = tables_moved ? high->GetTime(time, NULL) : EFI_ABORTED;

    // The rules a system finds the variables under. The names go through the two pages as well.
    CHAR16* const next = (CHAR16*)(g_two_pages + 0x1000 - 6);
    EFI_GUID* const owner = (EFI_GUID*)(g_two_pages + 0x300);
    BOOLEAN named = FALSE;
    BOOLEAN hidden = TRUE;

    next[0] = 0;

    for (UINTN i = 0; tables_moved && i < 200; ++i)
    {
        *length = 256;

        if (high->GetNextVariableName(length, next, owner) != EFI_SUCCESS)
        {
            break;
        }

        named = named || (next[0] == L'C' && next[1] == L'r' && next[7] == L'g' && next[8] == 0);
        hidden = hidden && !(next[0] == L'B' && next[4] == L'O' && next[7] == L'y' && next[8] == 0);
    }

    const EFI_STATUS created = tables_moved
        ? high->SetVariable((CHAR16*)(g_everything + (UINT64)L"Created"), vendor, 3U, 4, crossing)
        : EFI_ABORTED;

    const EFI_STATUS changed = tables_moved
        ? high->SetVariable((CHAR16*)(g_everything + (UINT64)L"Volatile"), vendor, 6U, 4, crossing)
        : EFI_ABORTED;

    const BOOLEAN plausible = time->Year >= 1998 && time->Month >= 1 && time->Month <= 12;

    __writecr3(tables);

    check(
        old_key == EFI_INVALID_PARAMETER && g_told == 3 && g_order[0] == L'b' && g_order[1] == L'n'
            && g_order[2] == L'c',
        L"the exit is told of once in front of it, and then by the levels of the events"
    );

    check(
        early == EFI_UNSUPPORTED && left == EFI_SUCCESS && wrong == EFI_INVALID_PARAMETER,
        L"SetVirtualAddressMap is for a system that has left the boot services, and for a map it knows"
    );

    check(
        without == EFI_NO_MAPPING && nowhere == EFI_NOT_FOUND && untouched,
        L"a map has to have an address for all the memory of the runtime services, and for none there is not"
    );

    check(moved == EFI_SUCCESS && again == EFI_UNSUPPORTED, L"a system names its addresses once");

    check(
        outside == EFI_UNSUPPORTED && g_converted == EFI_SUCCESS && (UINT64)g_pointer == g_everything + (UINT64)runtime,
        L"ConvertPointer gives the new address while the change is told of, and only then"
    );

    check(tables_moved, L"the tables name the runtime services where the system has them");
    check(read == EFI_SUCCESS && same, L"GetVariable at its new address writes through the page tables of its caller");

    check(
        written == EFI_SUCCESS && read_back == EFI_SUCCESS && kept, L"SetVariable at its new address reads through them"
    );

    check(
        named && hidden && created == EFI_INVALID_PARAMETER && changed == EFI_WRITE_PROTECTED,
        L"a system sees the variables made for it, and writes the nonvolatile ones"
    );

    check(timed == EFI_SUCCESS && plausible, L"GetTime answers at its new address");
}
