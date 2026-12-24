#include "efi_checks.h"

#include <intrin.h>

// Services in the cases few programs meet: a clock that is set, the groups of events the firmware signals itself, what
// an image may ask of its place, and what is left once the boot services are gone. With the option "reset" the program
// resets the machine, and with "slow" and "asleep" it lets a watchdog do that: one of its own, and the one a boot
// option starts with. With "memory" it only tells how much of it the memory map has. With "1" to "3" it gives a service
// more memory to work on than any machine has.

#define EVT_NOTIFY_WAIT                   0x00000100U
#define EVT_SIGNAL_EXIT_BOOT_SERVICES     0x00000201U
#define EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE 0x60000202U

static UINTN g_calls;

static VOID EFIAPI note(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    ++*(UINTN*)context;
}

// --[ The clock
// ]-------------------------------------------------------------------------------------------------------

static UINT64 seconds_of(const EFI_TIME* time)
{
    return ((time->Day * 24ULL + time->Hour) * 60 + time->Minute) * 60 + time->Second;
}

// What the time stamp counter counts in a tenth of a second, held against a wait.
static UINT64 g_tenth;

// Waits until most of the clock's present second is over: the next one is then a short piece of work away.
static VOID wait_for_a_late_moment(EFI_BOOT_SERVICES* boot, EFI_RUNTIME_SERVICES* runtime)
{
    EFI_TIME before;
    EFI_TIME now;

    runtime->GetTime(&before, NULL);

    do
    {
        boot->Stall(20000);
        runtime->GetTime(&now, NULL);
    } while (now.Second == before.Second);

    boot->Stall(850000);
}

static VOID work_for_three_tenths(VOID)
{
    const UINT64 begin = __rdtsc();

    while (__rdtsc() - begin < g_tenth * 3)
    {
    }
}

static VOID check_time(EFI_BOOT_SERVICES* boot, EFI_RUNTIME_SERVICES* runtime)
{
    EFI_TIME before;
    EFI_TIME now;

    runtime->GetTime(&before, NULL);

    const EFI_TIME wanted = {2030, 2, 28, 23, 59, 58, 0, 0, 60, 1, 0};
    const EFI_STATUS set = runtime->SetTime(&wanted);

    boot->Stall(3000000);
    runtime->GetTime(&now, NULL);

    check(
        set == EFI_SUCCESS && now.Year == 2030 && now.Month == 3 && now.Day == 1 && now.Hour == 0 && now.Minute == 0
            && now.Second == 1 && now.TimeZone == 60 && now.Daylight == 1,
        L"a clock that is set goes on from there, and keeps its time zone"
    );

    // One field each that no time has: a month, a day, an hour, a minute, a second, a zone, and no time at all.
    EFI_TIME wrong[6] = {wanted, wanted, wanted, wanted, wanted, wanted};
    wrong[0].Month = 13;
    wrong[1].Day = 29;
    wrong[2].Hour = 24;
    wrong[3].Minute = 60;
    wrong[4].Second = 60;
    wrong[5].TimeZone = 1441;

    BOOLEAN refused = runtime->SetTime(NULL) == EFI_INVALID_PARAMETER;

    for (UINTN i = 0; i < 6; ++i)
    {
        refused &= runtime->SetTime(&wrong[i]) == EFI_INVALID_PARAMETER;
    }

    EFI_TIME after;
    runtime->GetTime(&after, NULL);

    check(
        refused && after.Year == 2030 && seconds_of(&after) - seconds_of(&now) < 2, L"a time that cannot be is refused"
    );

    const UINT64 start = __rdtsc();

    boot->Stall(100000);
    g_tenth = __rdtsc() - start;
    wait_for_a_late_moment(boot, runtime);
    runtime->GetTime(&before, NULL);
    work_for_three_tenths();
    runtime->GetTime(&now, NULL);
    check(seconds_of(&now) - seconds_of(&before) == 1, L"the clock goes on while the processor works");
}

// --[ Events
// ]----------------------------------------------------------------------------------------------------------

static VOID check_groups(EFI_BOOT_SERVICES* boot)
{
    static const EFI_GUID map_change = {0x78BEE926, 0x692F, 0x48FD, {0x9E, 0xDB, 0x01, 0x42, 0x2E, 0xF0, 0xD7, 0xAB}};
    static EFI_GUID own_table = {0x3C2B1A60, 0x7E11, 0x4C0B, {0xA1, 0x3E, 0x20, 0x31, 0x42, 0x53, 0x64, 0x76}};
    static const UINT64 table = 0x1234;
    EFI_EVENT event = NULL;
    UINTN calls = 0;

    boot->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, note, &calls, &map_change, &event);

    EFI_PHYSICAL_ADDRESS page = 0;
    const EFI_STATUS allocated = boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, &page);
    const UINTN on_allocation = calls;

    boot->FreePages(page, 1);

    const UINTN on_release = calls;

    boot->Stall(1);
    boot->CloseEvent(event);

    check(
        allocated == EFI_SUCCESS && on_allocation == 1 && on_release == 2 && calls == 2,
        L"a change of the memory map is told"
    );

    calls = 0;
    boot->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, note, &calls, &own_table, &event);
    boot->InstallConfigurationTable(&own_table, (VOID*)&table);

    const UINTN on_arrival = calls;

    boot->InstallConfigurationTable(&own_table, NULL);
    boot->CloseEvent(event);
    check(on_arrival == 1 && calls == 2, L"a configuration table is announced to the group with its name");
}

typedef EFI_STATUS(EFIAPI* WIDE_CREATE_EVENT)(
    UINT64 type,
    EFI_TPL level,
    EFI_EVENT_NOTIFY function,
    VOID* context,
    EFI_EVENT* event
);

static VOID check_event_types(EFI_BOOT_SERVICES* boot)
{
    static const EFI_GUID group = {0x3C2B1A60, 0x7E11, 0x4C0B, {0xA1, 0x3E, 0x20, 0x31, 0x42, 0x53, 0x64, 0x77}};
    EFI_EVENT event = NULL;
    const EFI_STATUS unknown = boot->CreateEvent(0x12, TPL_CALLBACK, note, &g_calls, &event);

    const EFI_STATUS both = boot->CreateEvent(
        EVT_NOTIFY_WAIT | EVT_NOTIFY_SIGNAL, TPL_CALLBACK, note, &g_calls, &event
    );

    const EFI_STATUS no_level = boot->CreateEvent(EVT_NOTIFY_SIGNAL, 99, note, &g_calls, &event);

    const EFI_STATUS exit = boot->CreateEventEx(
        EVT_SIGNAL_EXIT_BOOT_SERVICES, TPL_CALLBACK, note, &g_calls, &group, &event
    );

    const EFI_STATUS change = boot->CreateEventEx(
        EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE, TPL_CALLBACK, note, &g_calls, &group, &event
    );

    check(
        unknown == EFI_INVALID_PARAMETER && both == EFI_INVALID_PARAMETER && no_level == EFI_INVALID_PARAMETER
            && exit == EFI_INVALID_PARAMETER && change == EFI_INVALID_PARAMETER,
        L"an event of a type or a level there is not is refused"
    );

    // What a caller leaves in the upper half of a register is no part of a 32-bit argument.
    const EFI_STATUS wide = ((WIDE_CREATE_EVENT)boot->CreateEvent)(
        0xDEAD000000000000ULL | EVT_TIMER, TPL_CALLBACK, NULL, NULL, &event
    );

    check(
        wide == EFI_SUCCESS && boot->SetTimer(event, TimerRelative, 1) == EFI_SUCCESS
            && boot->CloseEvent(event) == EFI_SUCCESS,
        L"a type of 32 bits is read as one"
    );
}

// --[ Handles, images and memory
// ]--------------------------------------------------------------------------------------

static VOID check_handles(EFI_BOOT_SERVICES* boot, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static EFI_GUID device_path = EFI_DEVICE_PATH_PROTOCOL_GUID;
    EFI_DEVICE_PATH_PROTOCOL* path = NULL;
    EFI_HANDLE twin = NULL;
    EFI_HANDLE found = NULL;
    static UINT8 copy[0x100];

    boot->HandleProtocol(loaded->DeviceHandle, &device_path, (VOID**)&path);
    boot->CopyMem(copy, path, sizeof(copy));
    boot->InstallProtocolInterface(&twin, &device_path, 0, copy);

    const EFI_STATUS status = boot->LocateDevicePath(&device_path, &path, &found);

    boot->UninstallProtocolInterface(twin, &device_path, copy);

    UINTN size = 0x8000;

    check(
        status == EFI_SUCCESS && found == loaded->DeviceHandle
            && boot->LocateHandle(AllHandles, NULL, NULL, &size, NULL) == EFI_INVALID_PARAMETER,
        L"of two devices with the same path the first is found, and handles without room for them are refused"
    );
}

static VOID check_places(EFI_BOOT_SERVICES* boot, EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    enum
    {
        ALIGNMENT = 0x40000,
    };

    static EFI_GUID loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    static UINT8 file[0x1000];

    boot->CopyMem(file, loaded->ImageBase, 0x400);

    UINT8* const headers = file + *(UINT32*)(file + 0x3C);
    UINT8* const optional = headers + 24;

    *(UINT16*)(headers + 6) = 0;

    *(UINT32*)(optional + 32) = ALIGNMENT;
    *(UINT32*)(optional + 56) = 0x2000;
    *(UINT32*)(optional + 60) = 0x400;

    boot->SetMem(optional + 112 + 5 * 8, 8, 0);
    boot->SetMem(optional + 112 + 2 * 8, 8, 0);

    EFI_HANDLE children[3] = {NULL};
    BOOLEAN aligned = TRUE;

    for (UINTN i = 0; i < 3; ++i)
    {
        EFI_LOADED_IMAGE_PROTOCOL* child = NULL;

        aligned &= boot->LoadImage(FALSE, image, NULL, file, sizeof(file), &children[i]) == EFI_SUCCESS
            && boot->HandleProtocol(children[i], &loaded_image, (VOID**)&child) == EFI_SUCCESS
            && (UINT64)child->ImageBase % ALIGNMENT == 0;
    }

    for (UINTN i = 0; i < 3; ++i)
    {
        boot->UnloadImage(children[i]);
    }

    *(UINT32*)(optional + 32) = 0x3000;

    const EFI_STATUS uneven = boot->LoadImage(FALSE, image, NULL, file, sizeof(file), &children[0]);
    check(aligned && uneven == EFI_LOAD_ERROR, L"an image lies at a multiple of what its sections ask for");

    *(UINT16*)(headers + 4) = 0x14C;
    *(UINT16*)optional = 0x10B;

    check(
        boot->LoadImage(FALSE, image, NULL, file, sizeof(file), &children[0]) == EFI_UNSUPPORTED,
        L"an image for a 32-bit processor is one the machine does not support"
    );
}

static UINT32 checksum(const UINT8* data, UINTN size, UINTN left_out)
{
    UINT32 value = 0xFFFFFFFF;

    for (UINTN i = 0; i < size; ++i)
    {
        value ^= i - left_out < 4 ? 0 : data[i];

        for (UINTN bit = 0; bit < 8; ++bit)
        {
            value = (value >> 1) ^ ((value & 1) != 0 ? 0xEDB88320 : 0);
        }
    }

    return ~value;
}

// Stretches of more than one piece the firmware works in, which are copied over themselves in both directions.
static VOID check_stretches(EFI_BOOT_SERVICES* boot)
{
    enum
    {
        SIZE = 0x34567,
        DISTANCE = 0x4321,
    };

    UINT8* block = NULL;
    UINT32 whole = 0;

    boot->AllocatePool(EfiLoaderData, SIZE + DISTANCE, (VOID**)&block);
    boot->SetMem(block, SIZE + DISTANCE, 0xA5);

    BOOLEAN set = TRUE;

    for (UINTN i = 0; i < SIZE + DISTANCE; ++i)
    {
        set = set && block[i] == 0xA5;
        block[i] = (UINT8)(i * 7 + (i >> 8));
    }

    boot->CalculateCrc32(block, SIZE, &whole);

    const BOOLEAN summed = whole == checksum(block, SIZE, SIZE);

    boot->CopyMem(block + DISTANCE, block, SIZE);

    const BOOLEAN up = checksum(block + DISTANCE, SIZE, SIZE) == whole;

    boot->CopyMem(block, block + DISTANCE, SIZE);

    const BOOLEAN down = checksum(block, SIZE, SIZE) == whole;
    check(set && summed && up && down, L"memory is set, summed and copied over itself in stretches of any size");
    boot->FreePool(block);
}

static VOID ask_too_much(EFI_BOOT_SERVICES* boot, CHAR16 service)
{
    static UINT8 here[16];
    const UINTN too_much = 1ULL << 45;
    UINT32 sum = 0;

    switch (service)
    {
    case L'1':
        boot->SetMem((VOID*)0x100000, too_much, 0);
        break;

    case L'2':
        boot->CopyMem(here, here + 1, too_much);
        break;

    default:
        boot->CalculateCrc32(here, too_much, &sum);
    }
}

static UINT8 g_map[0x8000];

static BOOLEAN read_map(EFI_BOOT_SERVICES* boot, UINTN* size, UINTN* key, UINTN* step)
{
    UINT32 version = 0;

    *size = sizeof(g_map);

    return boot->GetMemoryMap(size, (EFI_MEMORY_DESCRIPTOR*)g_map, key, step, &version) == EFI_SUCCESS;
}

static VOID check_map(EFI_BOOT_SERVICES* boot)
{
    UINTN size = 0;
    UINTN key = 0;
    UINTN step = 0;
    BOOLEAN every_kind = read_map(boot, &size, &key, &step);

    for (UINTN at = 0; at < size; at += step)
    {
        // Uncached, write-combined, write-through and write-back.
        const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(g_map + at);
        every_kind &= entry->Type != EfiConventionalMemory || (entry->Attribute & 0xF) == 0xF;
    }

    check(every_kind, L"memory can be cached in every way there is");
}

// Every kind but the devices' registers (11 and 12) and what is reserved is the machine's memory.
static VOID tell_memory(EFI_BOOT_SERVICES* boot)
{
    UINTN size = 0;
    UINTN key = 0;
    UINTN step = 0;
    UINT64 pages = 0;
    UINT64 end = 0;

    read_map(boot, &size, &key, &step);

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(g_map + at);

        if (entry->Type != 0 && entry->Type != 11 && entry->Type != 12)
        {
            const UINT64 behind = entry->PhysicalStart + entry->NumberOfPages * 0x1000;

            pages += entry->NumberOfPages;
            end = behind > end ? behind : end;
        }
    }

    print_hex(pages * 0x1000);
    print(L" bytes up to ");
    print_hex(end);
}

static VOID check_properties(EFI_RUNTIME_SERVICES* runtime)
{
    static const EFI_GUID properties = {0xEB66918A, 0x7EEF, 0x402A, {0x84, 0x2E, 0x93, 0x1D, 0x21, 0xC3, 0x8A, 0xE9}};
    const UINT8* table = (const UINT8*)find_configuration_table(&properties);
    BOOLEAN enabled = FALSE;
    BOOLEAN pending = FALSE;
    EFI_TIME time;
    UINT64 capsule_size = 0;
    UINT32 reset = 0;
    VOID* capsules[1] = {NULL};
    const BOOLEAN wakes = runtime->GetWakeupTime(&enabled, &pending, &time) != EFI_UNSUPPORTED;

    const BOOLEAN takes_capsules = runtime->QueryCapsuleCapabilities(capsules, 1, &capsule_size, &reset)
        != EFI_UNSUPPORTED;

    const UINT32 supported = table != NULL ? *(const UINT32*)(table + 4) : 0;

    check(
        table != NULL && *(const UINT16*)table == 1 && *(const UINT16*)(table + 2) == 8
            && (supported & 0x27F3) == 0x27F3 && ((supported & 0x4) != 0) == wakes
            && ((supported & 0x1000) != 0) == takes_capsules,
        L"a table says which of the runtime services there are"
    );
}

// --[ The end of the boot services
// ]------------------------------------------------------------------------------------

static VOID check_exit(EFI_BOOT_SERVICES* boot, EFI_RUNTIME_SERVICES* runtime, EFI_HANDLE image)
{
    UINTN size = 0;
    UINTN key = 0;
    UINTN step = 0;

    read_map(boot, &size, &key, &step);

    // A watchdog that would bite during the work below, if it were not for the exit.
    wait_for_a_late_moment(boot, runtime);
    boot->SetWatchdogTimer(1, 0x10000, 0, NULL);
    boot->Stall(900000);

    const EFI_STATUS left = boot->ExitBootServices(image, key);
    const UINT8* table = (const UINT8*)g_system;

    const BOOLEAN gone = g_system->BootServices == NULL && g_system->ConIn == NULL && g_system->ConOut == NULL
        && g_system->StdErr == NULL && g_system->ConsoleInHandle == NULL && g_system->ConsoleOutHandle == NULL
        && g_system->StandardErrorHandle == NULL;

    const BOOLEAN stays = g_system->RuntimeServices == runtime && g_system->ConfigurationTable != NULL
        && g_system->NumberOfTableEntries >= 2;

    const BOOLEAN sound = checksum(table, g_system->Hdr.HeaderSize, 16) == g_system->Hdr.CRC32;
    EFI_TIME before;
    EFI_TIME after;
    const EFI_STATUS told = runtime->GetTime(&before, NULL);

    work_for_three_tenths();
    runtime->GetTime(&after, NULL);

    check(
        left == EFI_SUCCESS && gone && stays && sound,
        L"the system table has nothing of the boot services once they are gone"
    );

    check(
        told == EFI_SUCCESS && seconds_of(&after) > seconds_of(&before),
        L"the runtime services stay, and no watchdog bites a system"
    );
}

static VOID EFIAPI say_so(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
    print(L"told of the reset\r\n");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static const EFI_GUID on_reset = {0x62DA6A56, 0x13FB, 0x485A, {0xA8, 0xDA, 0xA3, 0xDD, 0x79, 0x12, 0xCB, 0x6B}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    const CHAR16 option = loaded->LoadOptionsSize > 2 ? *(const CHAR16*)loaded->LoadOptions : L' ';

    if (option == L'r')
    {
        static const CHAR16 reason[] = L"it has seen enough";
        EFI_EVENT event = NULL;

        boot->CreateEventEx(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, say_so, NULL, &on_reset, &event);
        runtime->ResetSystem(1, EFI_ABORTED, sizeof(reason), reason);
    }

    if (option == L'm')
    {
        tell_memory(boot);
        return;
    }

    if (option >= L'1' && option <= L'3')
    {
        ask_too_much(boot, option);
        return;
    }

    if (option == L's')
    {
        static const CHAR16 reason[] = L"the disk does not answer";
        boot->SetWatchdogTimer(7, 0x12345, sizeof(reason), reason);
    }

    if (option == L's' || option == L'a')
    {
        for (UINTN i = 0; i < 1000; ++i)
        {
            boot->Stall(1000000);
            print(L".");
        }
    }

    check_time(boot, runtime);
    check_groups(boot);
    check_event_types(boot);
    check_handles(boot, loaded);
    check_places(boot, image, loaded);
    check_stretches(boot);
    check_map(boot);
    check_properties(runtime);
    boot->SetWatchdogTimer(2, 0x10000, 0, NULL);
    boot->Stall(1000000);

    const EFI_STATUS stopped = boot->SetWatchdogTimer(0, 0, 0, NULL);

    boot->Stall(400000000);
    check(stopped == EFI_SUCCESS, L"a watchdog that was stopped does not bite");
    check_exit(boot, runtime, image);
}
