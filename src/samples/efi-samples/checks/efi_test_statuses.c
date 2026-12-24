#include "efi_checks.h"

// Every status the specification has for a boot service or a runtime service (UEFI 2.10, chapters 7 and 8), asked for
// one after the other, and those of a machine whose memory is used up. A wrong answer is printed with the line that
// asked.

#define ASK(call, wanted) ask((call), (wanted), __LINE__)

#define EVT_NOTIFY_WAIT   0x00000100U
#define STORED            0x7U
#define SHOWN             0x6U
#define APPENDS           0x40U

typedef EFI_STATUS(EFIAPI* PROTOCOLS)(EFI_HANDLE handle, EFI_GUID*** protocols, UINTN* count);

static EFI_GUID g_here = {0x5D1C6A10, 0x71E2, 0x4B0F, {0x91, 0x0C, 1, 2, 3, 4, 5, 6}};
static EFI_GUID g_nowhere = {0x5D1C6A11, 0x71E2, 0x4B0F, {0x91, 0x0C, 1, 2, 3, 4, 5, 6}};
static EFI_GUID g_vendor = {0x5D1C6A12, 0x71E2, 0x4B0F, {0x91, 0x0C, 1, 2, 3, 4, 5, 6}};
static EFI_GUID g_global = EFI_GLOBAL_VARIABLE_GUID;
static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;

static EFI_BOOT_SERVICES* g_boot;
static BOOLEAN g_right = TRUE;

// An address that is no handle, no event and no image.
static UINT64 g_nothing[8];

static VOID ask(EFI_STATUS status, EFI_STATUS wanted, UINTN line)
{
    if (status == wanted)
    {
        return;
    }

    g_right = FALSE;
    print(L"  line ");
    print_hex(line);
    print(L" answers ");
    print_hex(status);
    print(L" and not ");
    print_hex(wanted);
    print(L"\r\n");
}

static VOID conclude(const CHAR16* text)
{
    check(g_right, text);
    g_right = TRUE;
}

static VOID EFIAPI nothing_to_do(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
}

static VOID ask_memory(VOID)
{
    EFI_PHYSICAL_ADDRESS place = 0;
    EFI_PHYSICAL_ADDRESS taken = 0;
    VOID* block = NULL;

    ASK(g_boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePages(3, EfiLoaderData, 1, &place), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePages(AllocateAnyPages, 16, 1, &place), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePages(AllocateAnyPages, 0x6FFFFFFF, 1, &place), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 0, &place), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 1ULL << 40, &place), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->AllocatePages(AllocateAnyPages, EfiLoaderData, ~0ULL, &place), EFI_OUT_OF_RESOURCES);

    place = 0xFFF;
    ASK(g_boot->AllocatePages(AllocateMaxAddress, EfiLoaderData, 1, &place), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->AllocatePages(AllocateAnyPages, 0x80000001U, 2, &taken), EFI_SUCCESS);
    place = taken;
    ASK(g_boot->AllocatePages(AllocateAddress, EfiLoaderData, 1, &place), EFI_NOT_FOUND);
    place = 0x1000000000000ULL;

    ASK(g_boot->AllocatePages(AllocateAddress, EfiLoaderData, 1, &place), EFI_NOT_FOUND);
    ASK(g_boot->FreePages(taken + 1, 1), EFI_INVALID_PARAMETER);
    ASK(g_boot->FreePages(taken, 2), EFI_SUCCESS);
    ASK(g_boot->FreePages(taken, 2), EFI_NOT_FOUND);
    ASK(g_boot->FreePages(0x1000000000000ULL, 1), EFI_NOT_FOUND);

    conclude(L"AllocatePages and FreePages");

    ASK(g_boot->AllocatePool(EfiLoaderData, 16, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePool(16, 16, &block), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePool(EfiConventionalMemory, 16, &block), EFI_INVALID_PARAMETER);
    ASK(g_boot->AllocatePool(EfiLoaderData, 1ULL << 50, &block), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->AllocatePool(EfiLoaderData, ~0ULL, &block), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->FreePool(NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->FreePool(g_nothing), EFI_INVALID_PARAMETER);

    conclude(L"AllocatePool and FreePool");

    static UINT8 map[0x6000];
    UINTN size = 0;
    UINTN key = 0;
    UINTN needed_key = 0;
    UINTN each = 0;
    UINT32 version = 0;

    ASK(g_boot->GetMemoryMap(NULL, NULL, &key, &each, &version), EFI_INVALID_PARAMETER);
    ASK(g_boot->GetMemoryMap(&size, NULL, &needed_key, &each, &version), EFI_BUFFER_TOO_SMALL);
    g_right &= size != 0 && size % each == 0 && each >= sizeof(EFI_MEMORY_DESCRIPTOR) && version == 1;
    size = sizeof(map);
    ASK(g_boot->GetMemoryMap(&size, NULL, &key, &each, &version), EFI_INVALID_PARAMETER);
    size = sizeof(map);
    ASK(g_boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &each, &version), EFI_SUCCESS);
    g_right &= key == needed_key;
    size = sizeof(map);
    ASK(g_boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, NULL, NULL, NULL), EFI_SUCCESS);
    conclude(L"GetMemoryMap, which has the key of the map for a buffer that is too small as well");
}

static VOID ask_events(VOID)
{
    EFI_EVENT plain = NULL;
    EFI_EVENT timer = NULL;
    EFI_EVENT signalled = NULL;
    EFI_EVENT none = NULL;

    ASK(g_boot->CreateEvent(0, 0, NULL, NULL, NULL), EFI_INVALID_PARAMETER);

    ASK(g_boot->CreateEvent(EVT_NOTIFY_SIGNAL | EVT_NOTIFY_WAIT, TPL_CALLBACK, nothing_to_do, NULL, &none),
        EFI_INVALID_PARAMETER);

    ASK(g_boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, NULL, NULL, &none), EFI_INVALID_PARAMETER);
    ASK(g_boot->CreateEvent(EVT_NOTIFY_WAIT, TPL_CALLBACK, NULL, NULL, &none), EFI_INVALID_PARAMETER);

    for (EFI_TPL level = 0; level <= 32; ++level)
    {
        const BOOLEAN is_one = level == TPL_CALLBACK || level == 16;

        ASK(g_boot->CreateEvent(EVT_NOTIFY_SIGNAL, level, nothing_to_do, NULL, &none),
            is_one ? EFI_SUCCESS : EFI_INVALID_PARAMETER);

        if (is_one)
        {
            g_boot->CloseEvent(none);
        }
    }

    ASK(g_boot->CreateEventEx(0x201, TPL_CALLBACK, nothing_to_do, NULL, &g_here, &none), EFI_INVALID_PARAMETER);
    ASK(g_boot->CreateEvent(0, 0, NULL, NULL, &plain), EFI_SUCCESS);
    ASK(g_boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer), EFI_SUCCESS);
    ASK(g_boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, nothing_to_do, NULL, &signalled), EFI_SUCCESS);

    conclude(L"CreateEvent, which has two levels for functions");

    ASK(g_boot->SetTimer(plain, TimerRelative, 10), EFI_INVALID_PARAMETER);
    ASK(g_boot->SetTimer(plain, TimerCancel, 0), EFI_INVALID_PARAMETER);
    ASK(g_boot->SetTimer(timer, 3, 10), EFI_INVALID_PARAMETER);
    ASK(g_boot->SetTimer(NULL, TimerRelative, 10), EFI_INVALID_PARAMETER);
    ASK(g_boot->SetTimer(g_nothing, TimerRelative, 10), EFI_INVALID_PARAMETER);
    ASK(g_boot->SetTimer(timer, TimerCancel, 0), EFI_SUCCESS);

    conclude(L"SetTimer");

    EFI_EVENT list[2] = {plain, signalled};
    UINTN index = 7;

    ASK(g_boot->WaitForEvent(0, list, &index), EFI_INVALID_PARAMETER);
    ASK(g_boot->WaitForEvent(1, NULL, &index), EFI_INVALID_PARAMETER);
    ASK(g_boot->WaitForEvent(2, list, &index), EFI_INVALID_PARAMETER);

    g_right &= index == 1;

    const EFI_TPL before = g_boot->RaiseTPL(TPL_CALLBACK);

    ASK(g_boot->WaitForEvent(0, NULL, NULL), EFI_UNSUPPORTED);
    g_boot->RestoreTPL(before);
    ASK(g_boot->SignalEvent(plain), EFI_SUCCESS);

    // The events are looked at in their order, and the first that is signalled ends the wait.
    ASK(g_boot->WaitForEvent(2, list, &index), EFI_SUCCESS);
    g_right &= index == 0;

    ASK(g_boot->CheckEvent(plain), EFI_NOT_READY);
    ASK(g_boot->SignalEvent(plain), EFI_SUCCESS);
    ASK(g_boot->WaitForEvent(1, list, NULL), EFI_SUCCESS);
    ASK(g_boot->CheckEvent(signalled), EFI_INVALID_PARAMETER);
    ASK(g_boot->CheckEvent(NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->CheckEvent(g_nothing), EFI_INVALID_PARAMETER);
    ASK(g_boot->SignalEvent(g_nothing), EFI_INVALID_PARAMETER);

    conclude(L"WaitForEvent, CheckEvent and SignalEvent");

    ASK(g_boot->CloseEvent(NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->CloseEvent(g_nothing), EFI_INVALID_PARAMETER);
    ASK(g_boot->CloseEvent(plain), EFI_SUCCESS);
    ASK(g_boot->CloseEvent(timer), EFI_SUCCESS);
    ASK(g_boot->CloseEvent(signalled), EFI_SUCCESS);
    ASK(g_boot->CloseEvent(signalled), EFI_INVALID_PARAMETER);
    ASK(g_boot->SetTimer(timer, TimerRelative, 10), EFI_INVALID_PARAMETER);

    conclude(L"CloseEvent, behind which there is no event");
}

static VOID ask_protocols(EFI_HANDLE image)
{
    const REINSTALL reinstall = (REINSTALL)g_boot->ReinstallProtocolInterface;
    static UINTN interface;
    static UINTN other;
    EFI_HANDLE handle = NULL;
    VOID* found = NULL;

    ASK(g_boot->InstallProtocolInterface(NULL, &g_here, 0, &interface), EFI_INVALID_PARAMETER);
    ASK(g_boot->InstallProtocolInterface(&handle, NULL, 0, &interface), EFI_INVALID_PARAMETER);
    ASK(g_boot->InstallProtocolInterface(&handle, &g_here, 1, &interface), EFI_INVALID_PARAMETER);

    handle = g_nothing;
    ASK(g_boot->InstallProtocolInterface(&handle, &g_here, 0, &interface), EFI_INVALID_PARAMETER);
    handle = NULL;

    ASK(g_boot->InstallProtocolInterface(&handle, &g_here, 0, &interface), EFI_SUCCESS);
    ASK(g_boot->InstallProtocolInterface(&handle, &g_here, 0, &other), EFI_INVALID_PARAMETER);
    ASK(reinstall(NULL, &g_here, &interface, &other), EFI_INVALID_PARAMETER);
    ASK(reinstall(g_nothing, &g_here, &interface, &other), EFI_INVALID_PARAMETER);
    ASK(reinstall(handle, NULL, &interface, &other), EFI_INVALID_PARAMETER);
    ASK(reinstall(handle, &g_here, &other, &interface), EFI_NOT_FOUND);
    ASK(reinstall(handle, &g_nowhere, &interface, &other), EFI_NOT_FOUND);
    ASK(g_boot->UninstallProtocolInterface(NULL, &g_here, &interface), EFI_INVALID_PARAMETER);
    ASK(g_boot->UninstallProtocolInterface(handle, NULL, &interface), EFI_INVALID_PARAMETER);
    ASK(g_boot->UninstallProtocolInterface(handle, &g_here, &other), EFI_NOT_FOUND);
    ASK(g_boot->UninstallProtocolInterface(handle, &g_nowhere, &interface), EFI_NOT_FOUND);
    ASK(g_boot->InstallMultipleProtocolInterfaces(NULL, &g_nowhere, &interface, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->InstallMultipleProtocolInterfaces(&handle, &g_here, &interface, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->UninstallMultipleProtocolInterfaces(handle, &g_here, &other, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->UninstallMultipleProtocolInterfaces(g_nothing, &g_here, &interface, NULL), EFI_INVALID_PARAMETER);

    conclude(L"the services that install protocols and take them away");

    ASK(g_boot->HandleProtocol(NULL, &g_here, &found), EFI_INVALID_PARAMETER);
    ASK(g_boot->HandleProtocol(g_nothing, &g_here, &found), EFI_INVALID_PARAMETER);
    ASK(g_boot->HandleProtocol(handle, NULL, &found), EFI_INVALID_PARAMETER);
    ASK(g_boot->HandleProtocol(handle, &g_here, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->HandleProtocol(handle, &g_nowhere, &found), EFI_UNSUPPORTED);
    ASK(g_boot->HandleProtocol(handle, &g_here, &found), EFI_SUCCESS);

    const OPEN open = (OPEN)g_boot->OpenProtocol;
    const CLOSE close = (CLOSE)g_boot->CloseProtocol;

    ASK(open(handle, NULL, &found, image, NULL, BY_GET), EFI_INVALID_PARAMETER);
    ASK(open(NULL, &g_here, &found, image, NULL, BY_GET), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, NULL, image, NULL, BY_GET), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, NULL, image, NULL, BY_TEST), EFI_SUCCESS);
    ASK(open(handle, &g_here, &found, NULL, NULL, BY_GET), EFI_SUCCESS);
    ASK(open(handle, &g_here, &found, g_nothing, handle, BY_DRIVER), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, &found, image, g_nothing, BY_DRIVER), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, &found, NULL, NULL, EXCLUSIVE), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, &found, image, NULL, 0), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, &found, image, NULL, BY_GET | BY_TEST), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_here, &found, image, NULL, 0x40), EFI_INVALID_PARAMETER);
    ASK(open(handle, &g_nowhere, &found, image, NULL, BY_GET), EFI_UNSUPPORTED);
    ASK(open(handle, &g_here, &found, image, handle, BY_DRIVER | EXCLUSIVE), EFI_SUCCESS);
    ASK(open(handle, &g_here, &found, image, handle, BY_DRIVER | EXCLUSIVE), EFI_ALREADY_STARTED);
    ASK(open(handle, &g_here, &found, image, NULL, EXCLUSIVE), EFI_ACCESS_DENIED);
    ASK(close(NULL, &g_here, image, handle), EFI_INVALID_PARAMETER);
    ASK(close(handle, NULL, image, handle), EFI_INVALID_PARAMETER);
    ASK(close(handle, &g_here, NULL, handle), EFI_INVALID_PARAMETER);
    ASK(close(handle, &g_here, image, g_nothing), EFI_INVALID_PARAMETER);
    ASK(close(handle, &g_nowhere, image, handle), EFI_NOT_FOUND);
    ASK(close(handle, &g_here, image, handle), EFI_SUCCESS);
    ASK(close(handle, &g_here, image, handle), EFI_NOT_FOUND);

    conclude(L"HandleProtocol, OpenProtocol and CloseProtocol");

    const INFORMATION information = (INFORMATION)g_boot->OpenProtocolInformation;
    const PROTOCOLS protocols_of = (PROTOCOLS)g_boot->ProtocolsPerHandle;
    OPEN_ENTRY* entries = NULL;
    EFI_GUID** protocols = NULL;
    UINTN count = 0;

    ASK(information(handle, &g_here, NULL, &count), EFI_INVALID_PARAMETER);
    ASK(information(handle, &g_here, &entries, NULL), EFI_INVALID_PARAMETER);
    ASK(information(handle, &g_nowhere, &entries, &count), EFI_NOT_FOUND);
    ASK(protocols_of(NULL, &protocols, &count), EFI_INVALID_PARAMETER);
    ASK(protocols_of(g_nothing, &protocols, &count), EFI_INVALID_PARAMETER);
    ASK(protocols_of(handle, NULL, &count), EFI_INVALID_PARAMETER);
    ASK(protocols_of(handle, &protocols, NULL), EFI_INVALID_PARAMETER);
    ASK(protocols_of(handle, &protocols, &count), EFI_SUCCESS);

    g_right &= count == 1 && same_bytes(protocols[0], &g_here, sizeof(g_here));
    ASK(g_boot->FreePool(protocols), EFI_SUCCESS);
    conclude(L"OpenProtocolInformation and ProtocolsPerHandle");

    EFI_HANDLE* handles = NULL;
    EFI_HANDLE one = NULL;
    UINTN size = 0;

    ASK(g_boot->LocateHandle(3, &g_here, NULL, &size, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandle(ByProtocol, NULL, NULL, &size, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandle(ByRegisterNotify, NULL, NULL, &size, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandle(ByProtocol, &g_here, NULL, NULL, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandle(ByProtocol, &g_here, NULL, &size, NULL), EFI_BUFFER_TOO_SMALL);

    g_right &= size == sizeof(EFI_HANDLE);
    ASK(g_boot->LocateHandle(ByProtocol, &g_here, NULL, &size, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandle(ByProtocol, &g_here, NULL, &size, &one), EFI_SUCCESS);
    g_right &= one == handle;

    ASK(g_boot->LocateHandle(ByProtocol, &g_nowhere, NULL, &size, &one), EFI_NOT_FOUND);
    ASK(g_boot->LocateHandleBuffer(ByProtocol, &g_here, NULL, NULL, &handles), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandleBuffer(ByProtocol, &g_here, NULL, &count, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandleBuffer(ByProtocol, NULL, NULL, &count, &handles), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateHandleBuffer(ByProtocol, &g_nowhere, NULL, &count, &handles), EFI_NOT_FOUND);
    ASK(g_boot->LocateProtocol(NULL, NULL, &found), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateProtocol(&g_here, NULL, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateProtocol(&g_nowhere, NULL, &found), EFI_NOT_FOUND);

    g_right &= found == NULL;
    conclude(L"LocateHandle, LocateHandleBuffer and LocateProtocol");

    EFI_EVENT event = NULL;
    g_boot->CreateEvent(0, 0, NULL, NULL, &event);

    ASK(g_boot->RegisterProtocolNotify(NULL, event, &found), EFI_INVALID_PARAMETER);
    ASK(g_boot->RegisterProtocolNotify(&g_here, NULL, &found), EFI_INVALID_PARAMETER);
    ASK(g_boot->RegisterProtocolNotify(&g_here, event, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->RegisterProtocolNotify(&g_here, event, &found), EFI_SUCCESS);

    // A search by the registration leaves the protocol alone.
    EFI_GUID* const ignored = (EFI_GUID*)0x123456789000ULL;
    ASK(g_boot->LocateHandle(ByRegisterNotify, ignored, found, &size, &one), EFI_NOT_FOUND);
    ASK(g_boot->LocateHandleBuffer(ByRegisterNotify, ignored, found, &count, &handles), EFI_NOT_FOUND);

    // A handle a protocol came to more than once is still one.
    ASK(((REINSTALL)g_boot->ReinstallProtocolInterface)(handle, &g_here, &interface, &interface), EFI_SUCCESS);
    ASK(((REINSTALL)g_boot->ReinstallProtocolInterface)(handle, &g_here, &interface, &interface), EFI_SUCCESS);
    ASK(g_boot->LocateHandle(ByRegisterNotify, NULL, found, &size, &one), EFI_SUCCESS);

    g_right &= one == handle;
    ASK(g_boot->LocateHandle(ByRegisterNotify, NULL, found, &size, &one), EFI_NOT_FOUND);
    g_boot->CloseEvent(event);

    static UINT8 path[] = {4, 4, 6, 0, 'x', 0, 0x7F, 0xFF, 4, 0};
    EFI_DEVICE_PATH_PROTOCOL* rest = (EFI_DEVICE_PATH_PROTOCOL*)path;
    EFI_DEVICE_PATH_PROTOCOL* no_path = NULL;

    ASK(g_boot->LocateDevicePath(NULL, &rest, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateDevicePath(&g_here, NULL, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateDevicePath(&g_here, &no_path, &one), EFI_INVALID_PARAMETER);
    ASK(g_boot->LocateDevicePath(&g_here, &rest, &one), EFI_NOT_FOUND);
    ASK(g_boot->InstallConfigurationTable(NULL, &interface), EFI_INVALID_PARAMETER);
    ASK(g_boot->InstallConfigurationTable(&g_nowhere, NULL), EFI_NOT_FOUND);

    conclude(L"RegisterProtocolNotify, LocateDevicePath and InstallConfigurationTable");

    const CONNECT connect = (CONNECT)g_boot->ConnectController;
    const DISCONNECT disconnect = (DISCONNECT)g_boot->DisconnectController;

    ASK(connect(NULL, NULL, NULL, FALSE), EFI_INVALID_PARAMETER);
    ASK(connect(handle, NULL, NULL, FALSE), EFI_NOT_FOUND);
    ASK(disconnect(NULL, NULL, NULL), EFI_INVALID_PARAMETER);
    ASK(disconnect(handle, g_nothing, NULL), EFI_INVALID_PARAMETER);
    ASK(disconnect(handle, NULL, g_nothing), EFI_INVALID_PARAMETER);
    ASK(disconnect(handle, NULL, NULL), EFI_SUCCESS);
    ASK(g_boot->UninstallProtocolInterface(handle, &g_here, &interface), EFI_SUCCESS);
    ASK(g_boot->UninstallProtocolInterface(handle, &g_here, &interface), EFI_INVALID_PARAMETER);
    ASK(connect(handle, NULL, NULL, FALSE), EFI_INVALID_PARAMETER);

    conclude(L"ConnectController and DisconnectController, and no handle is left without a protocol");
}

static VOID ask_images(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_HANDLE child = NULL;
    UINTN size = 0;
    UINT8* data = own_file_as(loaded, 10, &size);

    ASK(g_boot->LoadImage(FALSE, image, NULL, data, size, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->LoadImage(FALSE, NULL, NULL, data, size, &child), EFI_INVALID_PARAMETER);
    ASK(g_boot->LoadImage(FALSE, g_nothing, NULL, data, size, &child), EFI_INVALID_PARAMETER);
    ASK(g_boot->LoadImage(FALSE, loaded->DeviceHandle, NULL, data, size, &child), EFI_INVALID_PARAMETER);
    ASK(g_boot->LoadImage(FALSE, image, NULL, NULL, 0, &child), EFI_NOT_FOUND);
    ASK(g_boot->LoadImage(FALSE, image, NULL, data, 0x20, &child), EFI_LOAD_ERROR);
    ASK(g_boot->LoadImage(FALSE, image, NULL, data, size, &child), EFI_SUCCESS);
    ASK(g_boot->StartImage(NULL, NULL, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->StartImage(g_nothing, NULL, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->StartImage(image, NULL, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->UnloadImage(NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->UnloadImage(g_nothing), EFI_INVALID_PARAMETER);
    ASK(g_boot->UnloadImage(image), EFI_UNSUPPORTED);

    // What an image had open is closed with it.
    static UINT64 interface;
    EFI_HANDLE handle = NULL;
    VOID* found = NULL;
    OPEN_ENTRY* entries = NULL;
    UINTN count = 0;

    ASK(g_boot->InstallProtocolInterface(&handle, &g_here, 0, &interface), EFI_SUCCESS);
    ASK(((OPEN)g_boot->OpenProtocol)(handle, &g_here, &found, child, NULL, BY_GET), EFI_SUCCESS);
    ASK(((INFORMATION)g_boot->OpenProtocolInformation)(handle, &g_here, &entries, &count), EFI_SUCCESS);
    ASK(count, 1);
    ASK(g_boot->FreePool(entries), EFI_SUCCESS);
    ASK(g_boot->UnloadImage(child), EFI_SUCCESS);
    ASK(((INFORMATION)g_boot->OpenProtocolInformation)(handle, &g_here, &entries, &count), EFI_SUCCESS);
    ASK(count, 0);
    ASK(g_boot->FreePool(entries), EFI_SUCCESS);
    ASK(g_boot->UninstallProtocolInterface(handle, &g_here, &interface), EFI_SUCCESS);
    ASK(g_boot->UnloadImage(child), EFI_INVALID_PARAMETER);
    ASK(g_boot->StartImage(child, NULL, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->Exit(g_nothing, EFI_SUCCESS, 0, NULL), EFI_INVALID_PARAMETER);

    g_boot->FreePool(data);

    // An image of the ROM of a card is for a loader of its own.
    data = own_file_as(loaded, 13, &size);
    ASK(g_boot->LoadImage(FALSE, image, NULL, data, size, &child), EFI_UNSUPPORTED);
    g_boot->FreePool(data);
    conclude(L"LoadImage, StartImage, UnloadImage and Exit");

    UINT32 crc = 0;
    ASK(g_boot->CalculateCrc32(NULL, 4, &crc), EFI_INVALID_PARAMETER);
    ASK(g_boot->CalculateCrc32(g_nothing, 0, &crc), EFI_INVALID_PARAMETER);
    ASK(g_boot->CalculateCrc32(g_nothing, 4, NULL), EFI_INVALID_PARAMETER);
    ASK(g_boot->CalculateCrc32("123456789", 9, &crc), EFI_SUCCESS);

    g_right &= crc == 0xCBF43926;

    ASK(g_boot->GetNextMonotonicCount(NULL), EFI_INVALID_PARAMETER);
    ASK(g_system->RuntimeServices->GetNextHighMonotonicCount(NULL), EFI_INVALID_PARAMETER);
    ASK(g_system->RuntimeServices->GetTime(NULL, NULL), EFI_INVALID_PARAMETER);

    conclude(L"CalculateCrc32, the monotonic count and GetTime");
}

static VOID ask_variables(VOID)
{
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    static CHAR16 name[] = L"Statuses";
    static CHAR16 missing[] = L"Missing";
    static CHAR16 no_name[] = L"";
    static UINT8 data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static UINT8 large[0x20000];
    UINT8 read[8] = {0};
    UINT32 attributes = 0;
    UINTN size = sizeof(data);

    ASK(runtime->SetVariable(NULL, &g_vendor, STORED, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(no_name, &g_vendor, STORED, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, NULL, STORED, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, &g_vendor, STORED, size, NULL), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, &g_vendor, 5, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, &g_vendor, 1, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, &g_vendor, 0x100 | STORED, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, &g_vendor, 0x10 | STORED, size, data), EFI_UNSUPPORTED);
    ASK(runtime->SetVariable(name, &g_vendor, 0x8 | STORED, size, data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(name, &g_vendor, STORED, sizeof(large), large), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(missing, &g_vendor, STORED, 0, NULL), EFI_NOT_FOUND);
    ASK(runtime->SetVariable(missing, &g_vendor, 0, size, data), EFI_NOT_FOUND);
    ASK(runtime->SetVariable(missing, &g_vendor, APPENDS | STORED, 0, NULL), EFI_SUCCESS);
    ASK(runtime->GetVariable(missing, &g_vendor, NULL, &size, read), EFI_NOT_FOUND);
    ASK(runtime->SetVariable(name, &g_vendor, STORED, sizeof(data), data), EFI_SUCCESS);
    ASK(runtime->SetVariable(name, &g_vendor, SHOWN, sizeof(data), data), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(L"SecureBoot", &g_global, SHOWN, 1, data), EFI_WRITE_PROTECTED);

    conclude(L"SetVariable");

    size = sizeof(read);

    ASK(runtime->GetVariable(NULL, &g_vendor, NULL, &size, read), EFI_INVALID_PARAMETER);
    ASK(runtime->GetVariable(name, NULL, NULL, &size, read), EFI_INVALID_PARAMETER);
    ASK(runtime->GetVariable(name, &g_vendor, NULL, NULL, read), EFI_INVALID_PARAMETER);
    ASK(runtime->GetVariable(name, &g_vendor, NULL, &size, NULL), EFI_INVALID_PARAMETER);
    ASK(runtime->GetVariable(no_name, &g_vendor, NULL, &size, read), EFI_NOT_FOUND);

    size = 0;
    ASK(runtime->GetVariable(name, &g_vendor, &attributes, &size, NULL), EFI_BUFFER_TOO_SMALL);
    g_right &= size == sizeof(data) && attributes == STORED;
    ASK(runtime->GetVariable(name, &g_vendor, NULL, &size, read), EFI_SUCCESS);
    g_right &= same_bytes(read, data, sizeof(data));

    static CHAR16 next[64];
    EFI_GUID vendor = g_vendor;

    size = sizeof(next);

    ASK(runtime->GetNextVariableName(NULL, next, &vendor), EFI_INVALID_PARAMETER);
    ASK(runtime->GetNextVariableName(&size, NULL, &vendor), EFI_INVALID_PARAMETER);
    ASK(runtime->GetNextVariableName(&size, next, NULL), EFI_INVALID_PARAMETER);

    g_boot->CopyMem(next, missing, sizeof(missing));
    ASK(runtime->GetNextVariableName(&size, next, &vendor), EFI_INVALID_PARAMETER);

    // The name that is given has its end within the size that is given.
    g_boot->CopyMem(next, name, sizeof(name));
    size = 4;
    ASK(runtime->GetNextVariableName(&size, next, &vendor), EFI_INVALID_PARAMETER);
    next[0] = 0;
    size = sizeof(CHAR16);
    ASK(runtime->GetNextVariableName(&size, next, &vendor), EFI_BUFFER_TOO_SMALL);
    g_right &= size > sizeof(CHAR16);

    EFI_STATUS status = EFI_SUCCESS;

    for (UINTN i = 0; i < 200 && status == EFI_SUCCESS; ++i)
    {
        size = sizeof(next);
        status = runtime->GetNextVariableName(&size, next, &vendor);
    }

    ASK(status, EFI_NOT_FOUND);
    conclude(L"GetVariable and GetNextVariableName");

    UINT64 most = 0;
    UINT64 left = 0;
    UINT64 largest = 0;

    ASK(runtime->QueryVariableInfo(0, &most, &left, &largest), EFI_INVALID_PARAMETER);
    ASK(runtime->QueryVariableInfo(5, &most, &left, &largest), EFI_INVALID_PARAMETER);
    ASK(runtime->QueryVariableInfo(0x10 | STORED, &most, &left, &largest), EFI_UNSUPPORTED);
    ASK(runtime->QueryVariableInfo(STORED, NULL, &left, &largest), EFI_INVALID_PARAMETER);
    ASK(runtime->QueryVariableInfo(STORED, &most, NULL, &largest), EFI_INVALID_PARAMETER);
    ASK(runtime->QueryVariableInfo(STORED, &most, &left, NULL), EFI_INVALID_PARAMETER);
    ASK(runtime->QueryVariableInfo(STORED, &most, &left, &largest), EFI_SUCCESS);

    g_right &= left <= most && largest <= most && largest != 0;
    ASK(runtime->SetVariable(name, &g_vendor, 0, 0, NULL), EFI_SUCCESS);
    conclude(L"QueryVariableInfo");
}

// A name can take up what a variable can, and every letter of it counts.
static VOID ask_long_names(VOID)
{
    enum
    {
        LETTERS = 5000,
        NO_END = 0x20000,
    };

    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    static CHAR16 name[LETTERS + 1];
    static CHAR16 next[LETTERS + 1];
    static CHAR16 no_end[NO_END];
    UINT8 value = 1;
    UINTN size = sizeof(value);

    g_boot->SetMem(name, sizeof(name) - sizeof(CHAR16), 'a');
    g_boot->SetMem(no_end, sizeof(no_end), 'a');
    ASK(runtime->SetVariable(name, &g_vendor, STORED, sizeof(value), &value), EFI_SUCCESS);
    ++name[LETTERS - 1];
    ASK(runtime->GetVariable(name, &g_vendor, NULL, &size, &value), EFI_NOT_FOUND);
    --name[LETTERS - 1];

    EFI_GUID vendor = g_vendor;
    EFI_STATUS status = EFI_SUCCESS;
    BOOLEAN seen = FALSE;

    for (UINTN i = 0; i < 200 && status == EFI_SUCCESS; ++i)
    {
        size = sizeof(next);
        status = runtime->GetNextVariableName(&size, next, &vendor);
        seen |= status == EFI_SUCCESS && size == sizeof(name) && same_bytes(next, name, sizeof(name));
    }

    ASK(status, EFI_NOT_FOUND);
    g_right &= seen;

    ASK(runtime->SetVariable(name, &g_vendor, 0, 0, NULL), EFI_SUCCESS);
    ASK(runtime->SetVariable(no_end, &g_vendor, STORED, sizeof(value), &value), EFI_INVALID_PARAMETER);
    ASK(runtime->GetVariable(no_end, &g_vendor, NULL, &size, &value), EFI_NOT_FOUND);

    conclude(L"names of thousands of letters");
}

// The variables that have a meaning of their own have the attributes and the form the specification gives them.
static VOID ask_documented_variables(VOID)
{
    typedef struct
    {
        CHAR16* Name;
        UINT32 Attributes;
        UINTN Right;
        UINTN Wrong;
        const UINT8* Data;
    } DOCUMENTED;

    static const UINT8 zeros[24] = {0};

    // A path without its end, and one whose last node goes on behind the variable.
    static const UINT8 path[] = {0x7F, 0xFF, 4, 0};

    // The attributes, the length of the path, the name "x" and the path.
    static const UINT8 option[] = {1, 0, 0, 0, 4, 0, 'x', 0, 0, 0, 0x7F, 0xFF, 4, 0};

    static const DOCUMENTED documented[] = {
        {L"Timeout", STORED, 2, 1, zeros},
        {L"BootNext", STORED, 2, 4, zeros},
        {L"BootOrder", STORED, 4, 3, zeros},
        {L"DriverOrder", STORED, 2, 1, zeros},
        {L"SysPrepOrder", STORED, 2, 5, zeros},
        {L"OsIndications", STORED, 8, 4, zeros},
        {L"HwErrRecSupport", STORED, 2, 3, zeros},
        {L"BootOptionSupport", SHOWN, 4, 8, zeros},
        {L"ErrOut", STORED, 4, 3, path},
        {L"ErrOutDev", SHOWN, 4, 2, path},
        {L"Lang", STORED, 1, 0, zeros},
        {L"Boot7F01", STORED, sizeof(option), sizeof(option) - 1, option},
        {L"Driver7F01", STORED, sizeof(option), 5, option},
        {L"SysPrep7F01", STORED, sizeof(option), 9, option},
        {L"Key7F01", STORED, 14, 12, zeros},
    };

    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    static UINT8 kept[0x400];

    for (UINTN i = 0; i < sizeof(documented) / sizeof(documented[0]); ++i)
    {
        const DOCUMENTED* each = &documented[i];
        VOID* data = (VOID*)each->Data;
        UINTN size = sizeof(kept);
        const EFI_STATUS had = runtime->GetVariable(each->Name, &g_global, NULL, &size, kept);
        const BOOLEAN was_right = g_right;

        g_right = TRUE;

        if (had == EFI_SUCCESS)
        {
            ASK(runtime->SetVariable(each->Name, &g_global, 0, 0, NULL), EFI_SUCCESS);
        }

        ASK(runtime->SetVariable(each->Name, &g_global, each->Attributes ^ 1, each->Right, data),
            EFI_INVALID_PARAMETER);

        ASK(runtime->SetVariable(each->Name, &g_global, 2, each->Right, data), EFI_INVALID_PARAMETER);

        if (each->Wrong != 0)
        {
            ASK(runtime->SetVariable(each->Name, &g_global, each->Attributes, each->Wrong, data),
                EFI_INVALID_PARAMETER);
        }

        ASK(runtime->SetVariable(each->Name, &g_global, each->Attributes, each->Right, data), EFI_SUCCESS);
        ASK(runtime->SetVariable(each->Name, &g_global, 0, 0, NULL), EFI_SUCCESS);

        if (had == EFI_SUCCESS)
        {
            ASK(runtime->SetVariable(each->Name, &g_global, each->Attributes, size, kept), EFI_SUCCESS);
        }

        if (!g_right)
        {
            print(L"  at the variable ");
            print(each->Name);
            print(L"\r\n");
        }

        g_right &= was_right;
    }

    static UINT8 letters[] = {'e', 'n'};
    ASK(runtime->SetVariable(L"PlatformLang", &g_global, STORED, sizeof(letters), letters), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(L"Boot7f01", &g_global, STORED, sizeof(option), (VOID*)option), EFI_INVALID_PARAMETER);
    ASK(runtime->SetVariable(L"Boots", &g_global, STORED, 2, letters), EFI_INVALID_PARAMETER);

    conclude(L"the variables of the specification have the attributes and the form it gives them");
}

// --[ A machine without memory
// ]----------------------------------------------------------------------------------------

typedef struct TAKEN TAKEN;

struct TAKEN
{
    TAKEN* Next;
    UINTN Pages;
};

static TAKEN* g_pages;
static TAKEN* g_blocks;

// Everything there is, from the largest piece down to the last block of the pool.
static VOID take_all_memory(UINT32 type)
{
    for (UINTN pages = 1ULL << 20; pages != 0; pages /= 2)
    {
        EFI_PHYSICAL_ADDRESS place = 0;

        while (g_boot->AllocatePages(AllocateAnyPages, type, pages, &place) == EFI_SUCCESS)
        {
            TAKEN* taken = (TAKEN*)place;
            taken->Next = g_pages;
            taken->Pages = pages;
            g_pages = taken;
        }
    }

    for (UINTN size = 0x1000; size >= sizeof(TAKEN); size /= 2)
    {
        TAKEN* taken = NULL;

        while (g_boot->AllocatePool(type, size, (VOID**)&taken) == EFI_SUCCESS)
        {
            taken->Next = g_blocks;
            g_blocks = taken;
        }
    }
}

static VOID give_back_memory(VOID)
{
    while (g_blocks != NULL)
    {
        TAKEN* next = g_blocks->Next;

        g_boot->FreePool(g_blocks);
        g_blocks = next;
    }

    while (g_pages != NULL)
    {
        TAKEN* next = g_pages->Next;

        g_boot->FreePages((EFI_PHYSICAL_ADDRESS)g_pages, g_pages->Pages);
        g_pages = next;
    }
}

static VOID ask_without_memory(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static UINTN interface;
    static UINT8 value[] = {1};
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    EFI_FILE_PROTOCOL* root = open_own_volume(loaded);
    EFI_FILE_PROTOCOL* file = NULL;
    UINTN size = 0;
    UINT8* data = own_file_as(loaded, 10, &size);
    EFI_EVENT event = NULL;
    EFI_EVENT next_event = NULL;
    EFI_HANDLE handle = NULL;
    EFI_HANDLE next_handle = NULL;
    VOID* registration = NULL;

    g_boot->CreateEvent(0, 0, NULL, NULL, &event);
    g_boot->InstallProtocolInterface(&handle, &g_here, 0, &interface);

    // The firmware keeps what it makes in memory of this kind.
    take_all_memory(EfiBootServicesData);

    ASK(g_boot->CreateEvent(0, 0, NULL, NULL, &next_event), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->InstallProtocolInterface(&next_handle, &g_here, 0, &interface), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->RegisterProtocolNotify(&g_here, event, &registration), EFI_OUT_OF_RESOURCES);

    // The volume may have kept what the files needed that are closed.
    EFI_FILE_PROTOCOL* files[16];
    UINTN opened = 0;
    EFI_STATUS status = EFI_SUCCESS;

    while (opened < 16 && (status = root->Open(root, &files[opened], L"\\", EFI_FILE_MODE_READ, 0)) == EFI_SUCCESS)
    {
        ++opened;
    }

    ASK(status, EFI_OUT_OF_RESOURCES);

    EFI_HANDLE* found = NULL;
    EFI_HANDLE child = NULL;
    EFI_GUID** protocols = NULL;
    OPEN_ENTRY* entries = NULL;
    UINTN count = 0;

    ASK(g_boot->LocateHandleBuffer(AllHandles, NULL, NULL, &count, &found), EFI_OUT_OF_RESOURCES);
    ASK(((PROTOCOLS)g_boot->ProtocolsPerHandle)(image, &protocols, &count), EFI_OUT_OF_RESOURCES);
    ASK(((INFORMATION)g_boot->OpenProtocolInformation)(image, &g_loaded_image, &entries, &count), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->LoadImage(FALSE, image, NULL, data, size, &child), EFI_OUT_OF_RESOURCES);

    conclude(L"a machine whose memory is used up says so, whatever service takes some");

    ASK(g_boot->CloseEvent(event), EFI_SUCCESS);
    ASK(g_boot->CreateEvent(0, 0, NULL, NULL, &next_event), EFI_SUCCESS);
    ASK(g_boot->CreateEvent(0, 0, NULL, NULL, &event), EFI_OUT_OF_RESOURCES);
    ASK(g_boot->UninstallProtocolInterface(handle, &g_here, &interface), EFI_SUCCESS);
    ASK(g_boot->InstallProtocolInterface(&next_handle, &g_here, 0, &interface), EFI_SUCCESS);

    handle = NULL;

    ASK(g_boot->InstallProtocolInterface(&handle, &g_here, 0, &interface), EFI_OUT_OF_RESOURCES);
    ASK(runtime->SetVariable(L"NoMemory", &g_vendor, STORED, sizeof(value), value), EFI_SUCCESS);
    ASK(runtime->SetVariable(L"NoMemory", &g_vendor, STORED, 0, NULL), EFI_SUCCESS);

    conclude(L"and an event or a handle that is gone makes room for the next one");

    while (opened != 0)
    {
        --opened;
        ASK(files[opened]->Close(files[opened]), EFI_SUCCESS);
    }

    ASK(g_boot->CloseEvent(next_event), EFI_SUCCESS);
    ASK(g_boot->UninstallProtocolInterface(next_handle, &g_here, &interface), EFI_SUCCESS);
    give_back_memory();

    ASK(root->Open(root, &file, L"\\", EFI_FILE_MODE_READ, 0), EFI_SUCCESS);
    ASK(file->Close(file), EFI_SUCCESS);
    ASK(g_boot->LoadImage(FALSE, image, NULL, data, size, &child), EFI_SUCCESS);
    ASK(g_boot->UnloadImage(child), EFI_SUCCESS);

    g_boot->FreePool(data);
    root->Close(root);
    conclude(L"with its memory back the machine goes on");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    g_boot = g_system->BootServices;
    ask_memory();
    ask_events();
    ask_protocols(image);
    ask_images(image, loaded);
    ask_variables();
    ask_long_names();
    ask_documented_variables();
    ask_without_memory(image, loaded);
}
