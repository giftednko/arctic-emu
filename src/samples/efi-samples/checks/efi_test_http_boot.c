#include "efi_checks.h"

// Starting from a page (UEFI 2.10, 24.7): the handle that loads by HTTP, and what a program finds that was started so.
// With the option "reset" the program resets the machine, which starts again by its boot option.

enum
{
    MESSAGING = 3,
    MAC_NODE = 11,
    IPV4_NODE = 12,
    DNS_NODE = 31,
    URI_NODE = 24,
    END = 0x7F,
};

typedef struct LOAD_FILE LOAD_FILE;

struct LOAD_FILE
{
    EFI_STATUS(EFIAPI* LoadFile)(LOAD_FILE* This, VOID* path, BOOLEAN boots, UINTN* size, VOID* buffer);
};

static EFI_GUID g_load_file_id = {0x56EC3091, 0x954C, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_path_id = EFI_DEVICE_PATH_PROTOCOL_GUID;

static const UINT8* node_of(const UINT8* path, UINT8 subtype)
{
    while (path != NULL && path[0] != END)
    {
        if (path[0] == MESSAGING && path[1] == subtype)
        {
            return path;
        }

        path += path[2] | path[3] << 8;
    }

    return NULL;
}

static BOOLEAN same(const UINT8* a, const UINT8* b, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        if (a[i] != b[i])
        {
            return FALSE;
        }
    }

    return TRUE;
}

// The address stands in the node with the zero at its end.
static BOOLEAN names(const UINT8* node, const char* page)
{
    const UINTN size = (UINTN)(node[2] | node[3] << 8) - 4;

    for (UINTN i = 0; i < size; ++i)
    {
        if (node[4 + i] != (UINT8)page[i])
        {
            return FALSE;
        }
    }

    return page[size - 1] == 0;
}

static UINT8* path_of(EFI_HANDLE handle)
{
    UINT8* path = NULL;
    g_system->BootServices->HandleProtocol(handle, &g_path_id, (VOID**)&path);

    return path;
}

// The first of the handles that load a file whose path has a page's address, or none.
static EFI_HANDLE find_loader(UINTN* count)
{
    EFI_HANDLE* handles = NULL;
    EFI_HANDLE found = NULL;

    *count = 0;
    g_system->BootServices->LocateHandleBuffer(2, &g_load_file_id, NULL, count, &handles);

    for (UINTN i = 0; i < *count && found == NULL; ++i)
    {
        found = node_of(path_of(handles[i]), URI_NODE) != NULL ? handles[i] : NULL;
    }

    return found;
}

static VOID check_start(EFI_LOADED_IMAGE_PROTOCOL* loaded, LOAD_FILE* loader, UINT8* path)
{
    check(
        loaded->DeviceHandle != NULL && path_of(loaded->DeviceHandle) == path
            && names(node_of(path, URI_NODE), "http://10.0.2.2/boot/efi-test-http-boot.efi"),
        L"the program was started from a page, and the path of its device has the address"
    );

    static const UINT8 place[] = {10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 80, 0, 6, 0, 0, 10, 0, 2, 2, 255, 255, 255, 0};
    static const UINT8 name_server[] = {0, 10, 0, 2, 3};

    check(
        same(node_of(path, IPV4_NODE) + 4, place, sizeof(place))
            && same(node_of(path, DNS_NODE) + 4, name_server, sizeof(name_server)),
        L"the machine's place on the network, and who knows names there"
    );

    UINTN size = 0;
    const EFI_STATUS status = loader->LoadFile(loader, path, TRUE, &size, NULL);

    check(status == EFI_BUFFER_TOO_SMALL && size > 0x1000, L"the size of the page is told");

    UINT8* page = NULL;
    g_system->BootServices->AllocatePool(EfiLoaderData, size, (VOID**)&page);

    check(
        loader->LoadFile(loader, path, TRUE, &size, page) == EFI_SUCCESS && page[0] == 'M' && page[1] == 'Z',
        L"and it comes again"
    );

    g_system->BootServices->FreePool(page);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    if (loaded->LoadOptionsSize != 0 && *(const CHAR16*)loaded->LoadOptions == L'r')
    {
        g_system->RuntimeServices->ResetSystem(0, EFI_SUCCESS, 0, NULL);
    }

    UINTN count = 0;
    const EFI_HANDLE handle = find_loader(&count);

    if (count == 0)
    {
        check(handle == NULL, L"without a network card nothing is loaded from a page");
        return;
    }

    UINT8* path = path_of(handle);

    check(handle != NULL && count == 2, L"the card loads by its two ways");

    check(
        node_of(path, MAC_NODE) != NULL && node_of(path, IPV4_NODE) != NULL,
        L"the path of the one by HTTP goes through the card and IPv4"
    );

    LOAD_FILE* loader = NULL;
    g_system->BootServices->HandleProtocol(handle, &g_load_file_id, (VOID**)&loader);

    UINTN size = 0;

    check(
        loader->LoadFile(loader, path, FALSE, &size, NULL) == EFI_UNSUPPORTED
            && loader->LoadFile(loader, path, TRUE, NULL, NULL) == EFI_INVALID_PARAMETER,
        L"only a boot manager starts from there"
    );

    if (node_of(path, URI_NODE)[2] != 4)
    {
        check_start(loaded, loader, path);
    }
}
