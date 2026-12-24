#include "efi_checks.h"

#include <intrin.h>

// The boot services in the corners a driver goes to: task priority levels, the functions of events, memory that is
// given back in parts, and what the processor has when a function of the program returns (UEFI 2.10, 2.3.4 and 7.1
// to 7.2).

#define EVT_NOTIFY_WAIT 0x00000100U
#define TPL_APPLICATION 4
#define TPL_NOTIFY      16
#define TPL_HIGH_LEVEL  31
#define TIMER_PERIODIC  1

static UINTN g_order[8];
static UINTN g_calls;
static EFI_EVENT g_plain;

static VOID EFIAPI note(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    g_order[g_calls++ % 8] = (UINTN)context;
}

static VOID EFIAPI signals_plain(EFI_EVENT event, VOID* context)
{
    (VOID) event;

    if (++*(UINTN*)context == 3)
    {
        g_system->BootServices->SignalEvent(g_plain);
    }
}

static VOID EFIAPI signals_itself(EFI_EVENT event, VOID* context)
{
    if (++*(UINTN*)context == 2)
    {
        g_system->BootServices->SignalEvent(event);
    }
}

static VOID EFIAPI sets_debug_register(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    __writedr(1, (UINT64)context);
}

static VOID check_levels(EFI_BOOT_SERVICES* boot)
{
    EFI_EVENT low = NULL;
    EFI_EVENT high = NULL;
    const EFI_TPL first = boot->RaiseTPL(TPL_CALLBACK);
    const EFI_TPL second = boot->RaiseTPL(TPL_HIGH_LEVEL);

    boot->RestoreTPL(TPL_APPLICATION);
    check(first == TPL_APPLICATION && second == TPL_CALLBACK, L"RaiseTPL gives back the level there was");

    check(
        boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_APPLICATION, note, NULL, &low) == EFI_INVALID_PARAMETER
            && boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_HIGH_LEVEL, note, NULL, &low) == EFI_INVALID_PARAMETER,
        L"a function of an event has a level between the application's and the highest"
    );

    boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, note, (VOID*)1, &low);
    boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_NOTIFY, note, (VOID*)2, &high);
    g_calls = 0;

    boot->RaiseTPL(TPL_NOTIFY);
    boot->SignalEvent(low);
    boot->SignalEvent(high);
    boot->SignalEvent(low);

    const UINTN held = g_calls;

    boot->RestoreTPL(TPL_CALLBACK);

    const UINTN between = g_calls;

    boot->RestoreTPL(TPL_APPLICATION);

    check(
        held == 0 && between == 1 && g_calls == 2 && g_order[0] == 2 && g_order[1] == 1,
        L"functions wait until the level is below theirs, the highest first, and are called once for an event "
        L"signalled twice"
    );

    boot->CloseEvent(low);
    boot->CloseEvent(high);
}

static VOID check_waits(EFI_BOOT_SERVICES* boot)
{
    EFI_EVENT timer = NULL;
    EFI_EVENT asked = NULL;
    UINTN index = 9;
    UINTN ticks = 0;

    boot->CreateEvent(0, 0, NULL, NULL, &g_plain);
    boot->CreateEvent(EVT_TIMER | EVT_NOTIFY_SIGNAL, TPL_CALLBACK, signals_plain, &ticks, &timer);
    boot->SetTimer(timer, TIMER_PERIODIC, 10000);

    check(
        boot->WaitForEvent(1, &g_plain, &index) == EFI_SUCCESS && index == 0 && ticks == 3,
        L"WaitForEvent waits for an event that the function of a timer signals"
    );

    boot->CloseEvent(timer);

    UINTN questions = 0;
    boot->CreateEvent(EVT_NOTIFY_WAIT, TPL_CALLBACK, signals_itself, &questions, &asked);

    const EFI_STATUS before = boot->CheckEvent(asked);
    const EFI_STATUS after = boot->CheckEvent(asked);

    check(
        before == EFI_NOT_READY && after == EFI_SUCCESS && questions == 2,
        L"CheckEvent asks the function of an event for its state"
    );

    questions = 0;

    check(
        boot->WaitForEvent(1, &asked, &index) == EFI_SUCCESS && questions == 2,
        L"and so does WaitForEvent, again and again"
    );

    boot->RaiseTPL(TPL_CALLBACK);

    const EFI_STATUS raised = boot->WaitForEvent(1, &g_plain, &index);

    boot->RestoreTPL(TPL_APPLICATION);
    check(raised == EFI_UNSUPPORTED, L"WaitForEvent is there at the application's level alone");
    boot->CloseEvent(asked);
    boot->CloseEvent(g_plain);
}

static VOID check_pages(EFI_BOOT_SERVICES* boot)
{
    EFI_PHYSICAL_ADDRESS whole = 0;
    boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 8, &whole);

    check(
        boot->FreePages(whole + 0x3000, 2) == EFI_SUCCESS && boot->FreePages(whole, 8) == EFI_NOT_FOUND
            && boot->FreePages(whole, 3) == EFI_SUCCESS && boot->FreePages(whole + 0x6000, 2) == EFI_SUCCESS
            && boot->FreePages(whole + 0x5000, 1) == EFI_SUCCESS,
        L"FreePages takes back the middle, the head and the tail of an allocation"
    );

    EFI_PHYSICAL_ADDRESS left = whole;
    EFI_PHYSICAL_ADDRESS right = whole + 0x4000;

    check(
        boot->AllocatePages(AllocateAddress, EfiLoaderData, 4, &left) == EFI_SUCCESS
            && boot->AllocatePages(AllocateAddress, EfiLoaderData, 4, &right) == EFI_SUCCESS
            && boot->FreePages(whole, 8) == EFI_SUCCESS,
        L"and two neighbouring allocations at once"
    );

    EFI_PHYSICAL_ADDRESS anywhere = ~(EFI_PHYSICAL_ADDRESS)0;

    check(
        boot->AllocatePages(AllocateMaxAddress, EfiLoaderData, 1, &anywhere) == EFI_SUCCESS
            && boot->FreePages(anywhere, 1) == EFI_SUCCESS,
        L"the highest address there is, is no limit"
    );
}

static UINT32 type_of(EFI_BOOT_SERVICES* boot, UINT64 address)
{
    static UINT8 map[0x8000];
    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    if (boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version) != EFI_SUCCESS)
    {
        return ~0U;
    }

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(map + at);

        if (address >= entry->PhysicalStart && address - entry->PhysicalStart < entry->NumberOfPages * 0x1000)
        {
            return entry->Type;
        }
    }

    return ~0U;
}

static VOID check_processor(EFI_BOOT_SERVICES* boot)
{
    // fnstcw [rcx]; ret
    static const UINT8 reads_control_word[] = {0xD9, 0x39, 0xC3};
    EFI_PHYSICAL_ADDRESS code = 0;
    UINT16 control = 0;

    boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &code);
    boot->CopyMem((VOID*)code, (VOID*)reads_control_word, sizeof(reads_control_word));
    ((VOID(EFIAPI*)(UINT16*))code)(&control);
    boot->FreePages(code, 1);
    check(control == 0x037F && _mm_getcsr() == 0x1F80, L"an image starts with every floating point exception masked");

    EFI_EVENT event = NULL;
    const UINT64 before = __readdr(1);

    boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, sets_debug_register, (VOID*)0x123456, &event);
    boot->SignalEvent(event);

    const UINT64 after = __readdr(1);

    __writedr(1, before);
    boot->CloseEvent(event);
    check(after == 0x123456, L"what a function of the program does to the processor stays when it returns");

    check(
        type_of(boot, (UINT64)g_system->RuntimeServices->GetTime) == EfiRuntimeServicesCode
            && type_of(boot, (UINT64)g_system->RuntimeServices->SetVariable) == EfiRuntimeServicesCode
            && type_of(boot, (UINT64)boot->Stall) != EfiRuntimeServicesCode,
        L"the runtime services lie in memory that stays, and the boot services do not"
    );
}

static VOID check_variables(VOID)
{
    static EFI_GUID vendor = {0xA7C1E5D3, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
    static CHAR16 name[] = L"ArcticAppended";
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    const UINT32 access = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;
    const UINT32 append = access | 0x40;
    UINT32 value = 7;
    UINT32 read = 0;
    UINTN size = sizeof(read);

    runtime->SetVariable(name, &vendor, access, sizeof(value), &value);

    check(
        runtime->SetVariable(name, &vendor, append, 0, NULL) == EFI_SUCCESS
            && runtime->GetVariable(name, &vendor, NULL, &size, &read) == EFI_SUCCESS && size == sizeof(read)
            && read == 7,
        L"appending nothing to a variable leaves it as it is"
    );

    UINT64 sizes[3];

    const BOOLEAN refused = runtime->SetVariable(name, &vendor, EFI_VARIABLE_BOOTSERVICE_ACCESS, sizeof(value), &value)
            == EFI_INVALID_PARAMETER
        && runtime->SetVariable(L"ArcticWrong", &vendor, EFI_VARIABLE_RUNTIME_ACCESS, sizeof(value), &value)
            == EFI_INVALID_PARAMETER
        && runtime->SetVariable(L"ArcticWrong", &vendor, access | 0x100, sizeof(value), &value) == EFI_INVALID_PARAMETER
        && runtime->SetVariable(L"ArcticWrong", &vendor, access | 0x8, sizeof(value), &value) == EFI_INVALID_PARAMETER
        && runtime->SetVariable(L"ArcticWrong", &vendor, access | 0x11, sizeof(value), &value) == EFI_UNSUPPORTED
        && runtime->GetVariable(L"ArcticWrong", &vendor, NULL, &size, &read) == EFI_NOT_FOUND;

    check(
        refused && runtime->QueryVariableInfo(0, &sizes[0], &sizes[1], &sizes[2]) == EFI_INVALID_PARAMETER
            && runtime->QueryVariableInfo(EFI_VARIABLE_RUNTIME_ACCESS, &sizes[0], &sizes[1], &sizes[2])
                == EFI_INVALID_PARAMETER
            && runtime->QueryVariableInfo(access, &sizes[0], &sizes[1], &sizes[2]) == EFI_SUCCESS
            && sizes[1] <= sizes[0],
        L"a variable has attributes that go together, and keeps the ones it has"
    );

    runtime->SetVariable(name, &vendor, access, 0, NULL);
}

static VOID check_clock(EFI_BOOT_SERVICES* boot)
{
    BOOLEAN forward = TRUE;
    UINT64 before = 0;

    // 40 looks 100 ms apart go over the border of a second four times.
    for (UINTN i = 0; i < 40; ++i)
    {
        EFI_TIME now;
        g_system->RuntimeServices->GetTime(&now, NULL);

        const UINT64 at = ((now.Day * 24ULL + now.Hour) * 60 + now.Minute) * 60 * 1000000000ULL
            + now.Second * 1000000000ULL + now.Nanosecond;

        // The first of a month is less than the last of the one before.
        forward = forward && now.Nanosecond < 1000000000U && (at > before || now.Day == 1);
        before = at;
        boot->Stall(100000);
    }

    check(forward, L"the clock only goes forward");
}

static VOID check_registrations(EFI_BOOT_SERVICES* boot)
{
    static EFI_GUID protocol = {0xA7C1E5D4, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
    static UINT32 interfaces[2];
    EFI_HANDLE handles[2] = {NULL, NULL};
    VOID* found[3] = {NULL, NULL, NULL};
    VOID* registration = NULL;
    EFI_EVENT event = NULL;

    g_calls = 0;
    boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, note, NULL, &event);
    boot->RegisterProtocolNotify(&protocol, event, &registration);

    const EFI_STATUS before = boot->LocateProtocol(&protocol, registration, &found[2]);

    boot->InstallProtocolInterface(&handles[0], &protocol, 0, &interfaces[0]);
    boot->InstallProtocolInterface(&handles[1], &protocol, 0, &interfaces[1]);

    check(
        before == EFI_NOT_FOUND && g_calls == 2
            && boot->LocateProtocol(&protocol, registration, &found[0]) == EFI_SUCCESS
            && boot->LocateProtocol(&protocol, registration, &found[1]) == EFI_SUCCESS && found[0] == &interfaces[0]
            && found[1] == &interfaces[1] && boot->LocateProtocol(&protocol, registration, &found[2]) == EFI_NOT_FOUND,
        L"a registration finds each new interface of its protocol once"
    );

    boot->UninstallProtocolInterface(handles[0], &protocol, &interfaces[0]);
    boot->UninstallProtocolInterface(handles[1], &protocol, &interfaces[1]);
    boot->CloseEvent(event);
}

static VOID check_refusals(EFI_BOOT_SERVICES* boot)
{
    EFI_PHYSICAL_ADDRESS last = 0xFFFFFFFFFFFFF000ULL;
    EFI_PHYSICAL_ADDRESS any = 0;
    VOID* block = NULL;

    check(
        boot->AllocatePages(AllocateAddress, EfiLoaderData, 1, &last) == EFI_NOT_FOUND
            && boot->AllocatePool(EfiLoaderData, (UINTN)-1, &block) == EFI_OUT_OF_RESOURCES
            && boot->AllocatePool(EfiLoaderData, (UINTN)-8, &block) == EFI_OUT_OF_RESOURCES,
        L"memory there is not is refused"
    );

    check(
        boot->AllocatePages(AllocateAnyPages, 7, 1, &any) == EFI_INVALID_PARAMETER
            && boot->AllocatePool(14, 16, &block) == EFI_INVALID_PARAMETER,
        L"free and persistent memory are no types to allocate"
    );

    UINT32 high[2] = {0, 0};
    UINT64 count = 0;

    g_system->RuntimeServices->GetNextHighMonotonicCount(&high[0]);
    g_system->RuntimeServices->GetNextHighMonotonicCount(&high[1]);
    boot->GetNextMonotonicCount(&count);

    check(
        high[1] == high[0] + 1 && (count >> 32) == high[1],
        L"the monotonic count has its high half from the runtime service"
    );
}

static VOID check_periodic_timer(EFI_BOOT_SERVICES* boot)
{
    // 10 ms, for a second
    EFI_EVENT timer = NULL;
    boot->CreateEvent(EVT_TIMER | EVT_NOTIFY_SIGNAL, TPL_CALLBACK, note, NULL, &timer);
    g_calls = 0;
    boot->SetTimer(timer, 1, 100000);
    boot->Stall(1000000);

    const UINTN calls = g_calls;

    boot->CloseEvent(timer);
    check(calls >= 98 && calls <= 101, L"a periodic timer goes on through a long stall");
}

static VOID check_pool(EFI_BOOT_SERVICES* boot)
{
    // More in all than the machine has memory, and never more than one block at a time.
    BOOLEAN given = TRUE;

    for (UINTN i = 0; i < 6000 && given; ++i)
    {
        VOID* block = NULL;

        given = boot->AllocatePool(EfiLoaderData, 100000, &block) == EFI_SUCCESS
            && boot->FreePool(block) == EFI_SUCCESS;
    }

    check(given, L"memory of the pool that was given back is given out again");
}

static VOID check_all_or_none(EFI_BOOT_SERVICES* boot)
{
    static EFI_GUID first = {0xA7C1E5D5, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
    static EFI_GUID second = {0xA7C1E5D6, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
    static UINT32 interfaces[2];
    EFI_HANDLE handle = NULL;
    VOID* found = NULL;

    const EFI_STATUS twice = boot->InstallMultipleProtocolInterfaces(
        &handle, &first, &interfaces[0], &second, &interfaces[1], &first, &interfaces[0], NULL
    );

    const BOOLEAN none = handle == NULL && boot->LocateProtocol(&first, NULL, &found) == EFI_NOT_FOUND;

    boot->InstallMultipleProtocolInterfaces(&handle, &first, &interfaces[0], NULL);

    const EFI_STATUS missing = boot->UninstallMultipleProtocolInterfaces(
        handle, &first, &interfaces[0], &second, &interfaces[1], NULL
    );

    const BOOLEAN kept = boot->LocateProtocol(&first, NULL, &found) == EFI_SUCCESS && found == &interfaces[0];

    check(
        twice == EFI_INVALID_PARAMETER && none && missing == EFI_INVALID_PARAMETER && kept
            && boot->UninstallMultipleProtocolInterfaces(handle, &first, &interfaces[0], NULL) == EFI_SUCCESS,
        L"several protocols are installed and uninstalled all or none"
    );
}

// An image of nothing but the headers of this one, with some of them changed.
static VOID check_damaged_images(EFI_BOOT_SERVICES* boot, EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    UINT8* file = NULL;
    boot->AllocatePool(EfiLoaderData, 0x1000, (VOID**)&file);
    boot->SetMem(file, 0x1000, 0);
    boot->CopyMem(file, loaded->ImageBase, 0x400);

    const UINTN headers = *(UINT32*)(file + 0x3C);
    UINT8* const optional = file + headers + 24;
    UINT32* const relocations = (UINT32*)(optional + 112 + 5 * 8);

    *(UINT16*)(file + headers + 6) = 0;
    *(UINT32*)(optional + 56) = 0x2000;
    *(UINT32*)(optional + 60) = 0x400;
    relocations[0] = 0;
    relocations[1] = 0;

    EFI_HANDLE whole = NULL;
    EFI_HANDLE other = NULL;

    const BOOLEAN good = boot->LoadImage(FALSE, image, NULL, file, 0x1000, &whole) == EFI_SUCCESS
        && boot->UnloadImage(whole) == EFI_SUCCESS;

    const EFI_STATUS cut = boot->LoadImage(FALSE, image, NULL, file, headers + 24 + 72, &other);

    relocations[0] = 0xF0000000U;
    relocations[1] = 0x100;

    const EFI_STATUS outside = boot->LoadImage(FALSE, image, NULL, file, 0x1000, &other);

    // A block of relocations in the headers, for a place behind the image.
    UINT32* const block = (UINT32*)(file + 0x3C0);

    relocations[0] = 0x3C0;
    relocations[1] = 12;

    block[0] = 0x7FFF0000U;
    block[1] = 12;
    block[2] = 0xA000;

    const EFI_STATUS behind = boot->LoadImage(FALSE, image, NULL, file, 0x1000, &other);

    relocations[1] = 0;
    *(UINT16*)(file + headers + 22) |= 1;
    *(UINT64*)(optional + 24) = 0x7000000000000000ULL;

    const EFI_STATUS nowhere = boot->LoadImage(FALSE, image, NULL, file, 0x1000, &other);

    check(
        good && cut == EFI_LOAD_ERROR && outside == EFI_LOAD_ERROR && behind == EFI_LOAD_ERROR
            && nowhere == EFI_LOAD_ERROR,
        L"a damaged image, and one that cannot be where it has to be, are refused"
    );

    boot->FreePool(file);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    check_processor(boot);
    check_levels(boot);
    check_waits(boot);
    check_pages(boot);
    check_variables();
    check_registrations(boot);
    check_clock(boot);
    check_refusals(boot);
    check_periodic_timer(boot);
    check_pool(boot);
    check_all_or_none(boot);
    check_damaged_images(boot, image, loaded);
}
