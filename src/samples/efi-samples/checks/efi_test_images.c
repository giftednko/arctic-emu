#include "efi_checks.h"

// Images that start others: what is left of one that is over, and what it hands back. The program starts itself, and
// its load options say what it does as a child.

static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID g_loaded_path = {0xBC62157E, 0x3E33, 0x4FEC, {0x99, 0x20, 0x2D, 0x3B, 0x36, 0xD7, 0x50, 0xDF}};
static EFI_GUID g_device_path = {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_file_info = {0x09576E92, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_load_file = {0x56EC3091, 0x954C, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_load_file2 = {0x4006C0C1, 0xFCB3, 0x403E, {0x99, 0x6D, 0x4A, 0x6C, 0x87, 0x24, 0xE0, 0x6D}};

// The whole path of this image, and how long it is with its end.
static const UINT8* g_path;

static UINTN g_path_size;

static UINTN path_size(const UINT8* path)
{
    UINTN size = 0;

    while (path[size] != 0x7F)
    {
        size += path[size + 2] | (UINTN)path[size + 3] << 8;
    }

    return size + 4;
}

static EFI_HANDLE load(EFI_HANDLE image, CHAR16* what, EFI_LOADED_IMAGE_PROTOCOL** child)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_HANDLE handle = NULL;

    *child = NULL;

    if (boot->LoadImage(FALSE, image, (EFI_DEVICE_PATH_PROTOCOL*)g_path, NULL, 0, &handle) != EFI_SUCCESS
        || boot->HandleProtocol(handle, &g_loaded_image, (VOID**)child) != EFI_SUCCESS)
    {
        return NULL;
    }

    (*child)->LoadOptions = what;
    (*child)->LoadOptionsSize = 2 * sizeof(CHAR16);

    return handle;
}

static VOID run_as_child(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded, CHAR16 what)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    if (what == L'd')
    {
        CHAR16* data = NULL;
        boot->AllocatePool(EfiLoaderData, 20, (VOID**)&data);
        boot->CopyMem(data, L"over now!", 20);
        boot->Exit(image, 0x52, 20, data);
    }

    if (what == L'p')
    {
        const EFI_STATUS status = boot->Exit(loaded->ParentHandle, 0x99, 0, NULL);
        boot->Exit(image, status == EFI_INVALID_PARAMETER ? 0x53 : 0x54, 0, NULL);
    }

    boot->Exit(image, 0x51, 0, NULL);
}

// This image's own file, and devices of the program that hand it out: a file system, a loader, and a volume in front of
// the firmware's.
static UINT8* g_file_data;
static UINT64 g_file_size;
static UINTN g_opened;
static UINTN g_open_files;
static UINTN g_asked;
static CHAR16 g_names[2][16];
static BOOLEAN g_policy;

static EFI_STATUS EFIAPI
own_open(EFI_FILE_PROTOCOL* self, EFI_FILE_PROTOCOL** file, const CHAR16* name, UINT64 mode, UINT64 attributes)
{
    (VOID) attributes;

    for (UINTN i = 0; g_opened < 2 && i < 15 && name[i] != 0; ++i)
    {
        g_names[g_opened][i] = name[i];
    }

    ++g_opened;
    ++g_open_files;
    *file = self;

    return mode == EFI_FILE_MODE_READ ? EFI_SUCCESS : EFI_INVALID_PARAMETER;
}

static EFI_STATUS EFIAPI own_close(EFI_FILE_PROTOCOL* self)
{
    (VOID) self;
    --g_open_files;

    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI own_read(EFI_FILE_PROTOCOL* self, UINTN* size, VOID* buffer)
{
    (VOID) self;
    *size = *size < g_file_size ? *size : g_file_size;
    g_system->BootServices->CopyMem(buffer, g_file_data, *size);

    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI own_info(EFI_FILE_PROTOCOL* self, EFI_GUID* kind, UINTN* size, VOID* buffer)
{
    (VOID) self;

    if (!same_bytes(kind, &g_file_info, sizeof(EFI_GUID)))
    {
        return EFI_UNSUPPORTED;
    }

    UINT64* info = (UINT64*)buffer;

    g_system->BootServices->SetMem(buffer, 82, 0);

    info[0] = 82;
    info[1] = g_file_size;
    info[2] = g_file_size;

    *size = 82;

    return EFI_SUCCESS;
}

static EFI_FILE_PROTOCOL g_own_file;

static EFI_STATUS EFIAPI own_volume(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* self, EFI_FILE_PROTOCOL** root)
{
    (VOID) self;
    ++g_asked;
    ++g_open_files;
    *root = &g_own_file;

    return EFI_SUCCESS;
}

static EFI_STATUS(EFIAPI* g_first_volume)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* self, EFI_FILE_PROTOCOL** root);

static EFI_STATUS EFIAPI counted_volume(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* self, EFI_FILE_PROTOCOL** root)
{
    ++g_asked;
    return g_first_volume(self, root);
}

static EFI_STATUS EFIAPI own_load(VOID* self, const UINT8* path, BOOLEAN policy, UINTN* size, VOID* buffer)
{
    (VOID) self;
    ++g_asked;
    g_policy = policy;

    if (path[0] != 0x7F)
    {
        return EFI_INVALID_PARAMETER;
    }

    if (*size < g_file_size || buffer == NULL)
    {
        *size = g_file_size;
        return EFI_BUFFER_TOO_SMALL;
    }

    *size = g_file_size;
    g_system->BootServices->CopyMem(buffer, g_file_data, g_file_size);

    return EFI_SUCCESS;
}

static BOOLEAN read_own_file(EFI_LOADED_IMAGE_PROTOCOL* loaded, EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume)
{
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;
    static UINT64 info[0x40];
    UINTN size = sizeof(info);

    if (volume->OpenVolume(volume, &root) != EFI_SUCCESS
        || root->Open(root, &file, (const CHAR16*)((const UINT8*)loaded->FilePath + 4), EFI_FILE_MODE_READ, 0)
            != EFI_SUCCESS
        || file->GetInfo(file, &g_file_info, &size, info) != EFI_SUCCESS)
    {
        return FALSE;
    }

    g_file_size = info[1];
    size = info[1];

    return g_system->BootServices->AllocatePool(EfiLoaderData, size, (VOID**)&g_file_data) == EFI_SUCCESS
        && file->Read(file, &size, g_file_data) == EFI_SUCCESS && size == g_file_size;
}

static EFI_STATUS load_and_start(EFI_HANDLE image, BOOLEAN policy, const UINT8* path, EFI_HANDLE device)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;
    const EFI_STATUS status = boot->LoadImage(policy, image, (EFI_DEVICE_PATH_PROTOCOL*)path, NULL, 0, &child);

    if (status != EFI_SUCCESS || boot->HandleProtocol(child, &g_loaded_image, (VOID**)&loaded) != EFI_SUCCESS)
    {
        return status;
    }

    loaded->LoadOptions = L"r";
    loaded->LoadOptionsSize = 2 * sizeof(CHAR16);

    return loaded->DeviceHandle == device ? boot->StartImage(child, NULL, NULL) : EFI_ABORTED;
}

static VOID check_paths(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    static UINT8 path[0x400];
    EFI_DEVICE_PATH_PROTOCOL* rest = (EFI_DEVICE_PATH_PROTOCOL*)g_path;
    EFI_HANDLE device = NULL;
    const EFI_STATUS located = boot->LocateDevicePath(&g_file_system, &rest, &device);
    const UINTN file_size = path_size((const UINT8*)loaded->FilePath);

    check(
        located == EFI_SUCCESS && device == loaded->DeviceHandle && path_size((const UINT8*)rest) == file_size
            && same_bytes(rest, loaded->FilePath, file_size),
        L"the path an image was loaded with leads to its device, and the rest is its FilePath"
    );

    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* child_image = NULL;
    const UINT8* child_path = NULL;

    boot->CopyMem(path, (VOID*)g_path, g_path_size);

    const EFI_STATUS from_copy = boot->LoadImage(FALSE, image, (EFI_DEVICE_PATH_PROTOCOL*)path, NULL, 0, &child);

    boot->SetMem(path, sizeof(path), 0xEE);

    check(
        from_copy == EFI_SUCCESS && boot->HandleProtocol(child, &g_loaded_image, (VOID**)&child_image) == EFI_SUCCESS
            && boot->HandleProtocol(child, &g_loaded_path, (VOID**)&child_path) == EFI_SUCCESS
            && same_bytes(child_path, g_path, g_path_size)
            && same_bytes(child_image->FilePath, loaded->FilePath, file_size),
        L"the paths of a loaded image are the firmware's copies, and FilePath is without the device"
    );

    boot->UnloadImage(child);

    // The port of the disk is in the path's third node: the root bridge has 12 bytes and the controller 6.
    boot->CopyMem(path, (VOID*)g_path, g_path_size);
    path[12 + 6 + 4] ^= 5;

    const EFI_STATUS other_port = boot->LoadImage(FALSE, image, (EFI_DEVICE_PATH_PROTOCOL*)path, NULL, 0, &child);
    const EFI_STATUS no_device = boot->LoadImage(FALSE, image, loaded->FilePath, NULL, 0, &child);

    check(
        path[12 + 6] == 3 && other_port == EFI_NOT_FOUND && no_device == EFI_NOT_FOUND,
        L"an image is not found on a device that is not there"
    );

    const EFI_STATUS nothing = boot->LoadImage(FALSE, image, NULL, NULL, 0, &child);

    const EFI_STATUS no_parent = boot->LoadImage(
        FALSE, loaded->DeviceHandle, (EFI_DEVICE_PATH_PROTOCOL*)g_path, NULL, 0, &child
    );

    check(
        nothing == EFI_NOT_FOUND && no_parent == EFI_INVALID_PARAMETER,
        L"an image needs a source, and a parent that is one"
    );

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;

    if (boot->HandleProtocol(loaded->DeviceHandle, &g_file_system, (VOID**)&volume) != EFI_SUCCESS
        || !read_own_file(loaded, volume))
    {
        check(FALSE, L"the program can read its own file");
        return;
    }

    const VOID* no_path = path;
    const EFI_STATUS from_memory = boot->LoadImage(FALSE, image, NULL, g_file_data, g_file_size, &child);
    const EFI_STATUS has_none = boot->HandleProtocol(child, &g_loaded_path, (VOID**)&no_path);

    boot->HandleProtocol(child, &g_loaded_image, (VOID**)&child_image);

    check(
        from_memory == EFI_SUCCESS && has_none == EFI_SUCCESS && no_path == NULL && child_image->DeviceHandle == NULL
            && child_image->FilePath == NULL,
        L"an image from memory without a path has the protocol of its path, and no path"
    );

    boot->UnloadImage(child);

    // Somebody else's function in front of the volume's
    g_first_volume = volume->OpenVolume;
    volume->OpenVolume = counted_volume;

    const EFI_STATUS through_hook = load_and_start(image, FALSE, g_path, loaded->DeviceHandle);

    volume->OpenVolume = g_first_volume;
    check(through_hook == 0x51 && g_asked == 1, L"LoadImage asks the function that was put before the volume's");

    // A device of the program's own, with two nodes behind it
    static UINT8 own_path[] = {1,    4,    20,   0,    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                               0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 1,    2,    0x7F, 0xFF, 4,    0};

    static const UINT8 two_nodes[] = {
        4, 4, 10, 0, 'd', 0, 'i', 0, 0, 0, 4, 4, 10, 0, 'f', 0, '1', 0, 0, 0, 0x7F, 0xFF, 4, 0,
    };

    static EFI_SIMPLE_FILE_SYSTEM_PROTOCOL own_file_system;
    own_file_system.Revision = 0x10000;
    own_file_system.OpenVolume = own_volume;

    g_own_file.Revision = 0x10000;
    g_own_file.Open = own_open;
    g_own_file.Close = own_close;
    g_own_file.Read = own_read;
    g_own_file.GetInfo = own_info;

    EFI_HANDLE own_device = NULL;
    boot->InstallProtocolInterface(&own_device, &g_device_path, 0, own_path);
    boot->InstallProtocolInterface(&own_device, &g_file_system, 0, &own_file_system);
    boot->CopyMem(path, own_path, 20);
    boot->CopyMem(path + 20, (VOID*)two_nodes, sizeof(two_nodes));

    g_asked = 0;

    const EFI_STATUS from_own = load_and_start(image, FALSE, path, own_device);

    boot->UninstallProtocolInterface(own_device, &g_file_system, &own_file_system);

    check(
        from_own == 0x51 && g_asked == 1 && g_opened == 2 && g_open_files == 0 && same_bytes(g_names[0], L"di", 6)
            && same_bytes(g_names[1], L"f1", 6),
        L"LoadImage reads from a file system of the program's, node by node, and closes what it opened"
    );

    // Loaders: the second kind is for whatever is not a choice of the boot manager
    static VOID* load_file = (VOID*)own_load;
    static VOID* load_file2 = (VOID*)own_load;

    boot->InstallProtocolInterface(&own_device, &g_load_file2, 0, &load_file2);
    g_asked = 0;

    const EFI_STATUS second_kind = load_and_start(image, FALSE, own_path, own_device);
    const EFI_STATUS not_by_policy = load_and_start(image, TRUE, own_path, own_device);
    const UINTN asked_second = g_asked;

    boot->InstallProtocolInterface(&own_device, &g_load_file, 0, &load_file);

    const EFI_STATUS first_kind = load_and_start(image, TRUE, own_path, own_device);

    check(
        second_kind == 0x51 && asked_second == 2 && not_by_policy == EFI_NOT_FOUND && first_kind == 0x51 && g_asked == 4
            && g_policy == TRUE,
        L"LoadImage asks a loader for the size and then for the image"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    if (loaded->LoadOptionsSize == 2 * sizeof(CHAR16))
    {
        run_as_child(image, loaded, *(const CHAR16*)loaded->LoadOptions);
    }

    boot->HandleProtocol(image, &g_loaded_path, (VOID**)&g_path);
    g_path_size = path_size(g_path);

    EFI_LOADED_IMAGE_PROTOCOL* child = NULL;
    VOID* gone = NULL;
    EFI_HANDLE first = load(image, L"r", &child);
    const VOID* first_place = child != NULL ? child->ImageBase : NULL;
    const EFI_STATUS returned = first != NULL ? boot->StartImage(first, NULL, NULL) : EFI_ABORTED;
    const EFI_STATUS left = boot->HandleProtocol(first, &g_loaded_image, &gone);
    EFI_HANDLE second = load(image, L"r", &child);
    const VOID* second_place = child != NULL ? child->ImageBase : NULL;
    const EFI_STATUS returned_too = second != NULL ? boot->StartImage(second, NULL, NULL) : EFI_ABORTED;

    check(
        returned == 0x51 && returned_too == 0x51 && left == EFI_INVALID_PARAMETER,
        L"the handle of an application is gone when it is over"
    );

    check(first_place != NULL && first_place == second_place, L"its memory is there for the next one");

    UINTN size = 0;
    CHAR16* data = NULL;
    EFI_HANDLE third = load(image, L"d", &child);
    const EFI_STATUS exited = third != NULL ? boot->StartImage(third, &size, &data) : EFI_ABORTED;

    check(
        exited == 0x52 && size == 20 && data != NULL && same_bytes(data, L"over now!", 20)
            && boot->FreePool(data) == EFI_SUCCESS,
        L"what an image leaves with reaches the one that started it"
    );

    EFI_HANDLE fourth = load(image, L"p", &child);

    check(
        fourth != NULL && boot->StartImage(fourth, NULL, NULL) == 0x53, L"an image cannot end the one that started it"
    );

    EFI_HANDLE fifth = load(image, L"r", &child);

    check(
        fifth != NULL && boot->Exit(fifth, EFI_SUCCESS, 0, NULL) == EFI_SUCCESS
            && boot->HandleProtocol(fifth, &g_loaded_image, &gone) == EFI_INVALID_PARAMETER,
        L"Exit unloads an image that was not started"
    );

    check_paths(image, loaded);
}
