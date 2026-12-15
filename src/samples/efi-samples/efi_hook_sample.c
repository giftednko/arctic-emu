#include "efi.h"

// Does, harmlessly, what a boot program does to take hold of what comes after it, so that the tests can hold the
// firmware to noticing each of these: it puts functions of its own in the place of two boot services, loads the next
// image and writes into it before starting it, allocates memory that outlives the boot services, writes a variable
// and leaves the boot services. Its functions only count their calls and pass them on.

static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID g_own_vendor = {0xA7C1E5D3, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};

static EFI_STATUS(EFIAPI* g_load_image)(BOOLEAN, EFI_HANDLE, EFI_DEVICE_PATH_PROTOCOL*, VOID*, UINTN, EFI_HANDLE*);
static EFI_STATUS(EFIAPI* g_exit_boot_services)(EFI_HANDLE, UINTN);
static UINTN g_load_image_calls;
static UINTN g_exit_boot_services_calls;
static UINT8 g_map[0x4000];

static EFI_STATUS EFIAPI counted_load_image(BOOLEAN policy, EFI_HANDLE parent, EFI_DEVICE_PATH_PROTOCOL* path, VOID* source, UINTN size,
                                            EFI_HANDLE* handle)
{
    ++g_load_image_calls;
    return g_load_image(policy, parent, path, source, size, handle);
}

static EFI_STATUS EFIAPI counted_exit_boot_services(EFI_HANDLE image, UINTN key)
{
    ++g_exit_boot_services_calls;
    return g_exit_boot_services(image, key);
}

static VOID seal(EFI_TABLE_HEADER* header)
{
    UINT32 crc = 0;
    header->CRC32 = 0;
    g_system->BootServices->CalculateCrc32(header, header->HeaderSize, &crc);
    header->CRC32 = crc;
}

static EFI_STATUS EFIAPI no_time(VOID* time, VOID* capabilities)
{
    (VOID) time;
    (VOID) capabilities;
    return EFI_ABORTED;
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* system)
{
    g_system = system;
    EFI_BOOT_SERVICES* boot = system->BootServices;
    print(L"hook sample\r\n");

    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;
    if (boot->HandleProtocol(image, &g_loaded_image, (VOID**)&loaded) != EFI_SUCCESS)
    {
        return EFI_ABORTED;
    }

    g_load_image = boot->LoadImage;
    boot->LoadImage = counted_load_image;
    seal(&boot->Hdr);

    static CHAR16 text[260];
    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* child_image = NULL;
    EFI_DEVICE_PATH_PROTOCOL* path = path_of_neighbour(loaded, L"efi-test-child.efi", text);
    if (!path || boot->LoadImage(FALSE, image, path, NULL, 0, &child) != EFI_SUCCESS ||
        boot->HandleProtocol(child, &g_loaded_image, (VOID**)&child_image) != EFI_SUCCESS)
    {
        return EFI_ABORTED;
    }

    // The next image says "original" until this is written over it.
    static const CHAR16 before[] = L"original";
    static CHAR16 after[] = L"patched ";
    UINT8* bytes = (UINT8*)child_image->ImageBase;
    for (UINT64 offset = 0; offset + sizeof(before) <= child_image->ImageSize; offset += 2)
    {
        if (same_bytes(bytes + offset, before, sizeof(before) - sizeof(CHAR16)))
        {
            boot->CopyMem(g_map, after, sizeof(after) - sizeof(CHAR16));
            for (UINTN i = 0; i < sizeof(after) - sizeof(CHAR16); ++i)
            {
                bytes[offset + i] = g_map[i];
            }
            break;
        }
    }
    boot->StartImage(child, NULL, NULL);

    UINT8* kept = NULL;
    if (boot->AllocatePool(EfiRuntimeServicesCode, 64, (VOID**)&kept) != EFI_SUCCESS)
    {
        return EFI_ABORTED;
    }
    boot->SetMem(kept, 64, 0xC3);

    static CHAR16 name[] = L"ArcticHookSample";
    static UINT32 value = 0x1234;
    system->RuntimeServices->SetVariable(name, &g_own_vendor, EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS, sizeof(value),
                                         &value);

    g_exit_boot_services = boot->ExitBootServices;
    boot->ExitBootServices = counted_exit_boot_services;
    seal(&boot->Hdr);

    print(L"hook sample: leaving the boot services\r\n");
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN descriptor_size = 0;
    UINT32 version = 0;
    if (boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &descriptor_size, &version) != EFI_SUCCESS ||
        boot->ExitBootServices(image, key) != EFI_SUCCESS)
    {
        return EFI_ABORTED;
    }

    // The boot services are gone, and with them their table: its memory is the system's, which writes there what it
    // likes. The runtime services stay, and a function put into their table is called by whoever asks for the time.
    *(VOID**)&boot->Stall = NULL;
    *(VOID**)&system->RuntimeServices->GetTime = (VOID*)no_time;

    return g_load_image_calls == 1 && g_exit_boot_services_calls == 1 ? EFI_SUCCESS : EFI_ABORTED;
}
