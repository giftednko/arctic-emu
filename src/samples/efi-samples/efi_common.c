#include "efi.h"

EFI_SYSTEM_TABLE* g_system;

static EFI_GUID g_acpi_tables = EFI_ACPI_20_TABLE_GUID;

void* memset(void* destination, int value, unsigned long long size);
void* memcpy(void* destination, const void* source, unsigned long long size);

// The compiler turns the loops of these two into calls of them when it optimises.
#pragma function(memset, memcpy)
#pragma optimize("", off)

void* memset(void* destination, int value, unsigned long long size)
{
    UINT8* bytes = (UINT8*)destination;

    for (unsigned long long i = 0; i < size; ++i)
    {
        bytes[i] = (UINT8)value;
    }

    return destination;
}

void* memcpy(void* destination, const void* source, unsigned long long size)
{
    UINT8* to = (UINT8*)destination;
    const UINT8* from = (const UINT8*)source;

    for (unsigned long long i = 0; i < size; ++i)
    {
        to[i] = from[i];
    }

    return destination;
}

#pragma optimize("", on)

// The console a program has is gone from the table once it leaves the boot services. This firmware serves it all the
// same.
VOID print(const CHAR16* text)
{
    static EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* out;
    out = g_system->ConOut != NULL ? g_system->ConOut : out;
    out->OutputString(out, text);
}

VOID print_hex(UINT64 value)
{
    CHAR16 text[19];
    text[0] = L'0';
    text[1] = L'x';

    for (int i = 0; i < 16; ++i)
    {
        const UINT64 digit = (value >> ((15 - i) * 4)) & 0xF;
        text[2 + i] = (CHAR16)(digit < 10 ? L'0' + digit : L'A' + digit - 10);
    }

    text[18] = 0;
    print(text);
}

UINTN text_length(const CHAR16* text)
{
    UINTN length = 0;

    while (text[length] != 0)
    {
        ++length;
    }

    return length;
}

BOOLEAN same_bytes(const VOID* a, const VOID* b, UINTN size)
{
    const UINT8* left = (const UINT8*)a;
    const UINT8* right = (const UINT8*)b;

    for (UINTN i = 0; i < size; ++i)
    {
        if (left[i] != right[i])
        {
            return FALSE;
        }
    }

    return TRUE;
}

static EFI_GUID g_device_path_protocol = EFI_DEVICE_PATH_PROTOCOL_GUID;

UINTN device_path_size(const EFI_DEVICE_PATH_PROTOCOL* path)
{
    UINTN size = 0;

    while (path->Type != 0x7F)
    {
        const UINTN length = (UINTN)path->Length[0] | ((UINTN)path->Length[1] << 8);
        size += length;
        path = (const EFI_DEVICE_PATH_PROTOCOL*)((const UINT8*)path + length);
    }

    return size;
}

// The device path of a file that lies next to this image: the device's path, a node with the file's path, the end.
EFI_DEVICE_PATH_PROTOCOL* path_of_neighbour(EFI_LOADED_IMAGE_PROTOCOL* loaded, const CHAR16* name, CHAR16* text)
{
    const CHAR16* own = (const CHAR16*)((const UINT8*)loaded->FilePath + 4);
    UINTN last = 0;

    for (UINTN i = 0; own[i] != 0; ++i)
    {
        text[i] = own[i];
        last = own[i] == L'\\' ? i + 1 : last;
    }

    for (UINTN i = 0;; ++i)
    {
        text[last + i] = name[i];

        if (name[i] == 0)
        {
            break;
        }
    }

    EFI_DEVICE_PATH_PROTOCOL* device = NULL;

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_device_path_protocol, (VOID**)&device)
        != EFI_SUCCESS)
    {
        return NULL;
    }

    const UINTN device_size = device_path_size(device);
    const UINTN text_size = (text_length(text) + 1) * sizeof(CHAR16);
    UINT8* path = NULL;

    if (g_system->BootServices->AllocatePool(EfiBootServicesData, device_size + 4 + text_size + 4, (VOID**)&path)
        != EFI_SUCCESS)
    {
        return NULL;
    }

    g_system->BootServices->CopyMem(path, device, device_size);

    UINT8* node = path + device_size;
    node[0] = 4;
    node[1] = 4;
    node[2] = (UINT8)((4 + text_size) & 0xFF);
    node[3] = (UINT8)((4 + text_size) >> 8);

    g_system->BootServices->CopyMem(node + 4, text, text_size);

    node += 4 + text_size;
    node[0] = 0x7F;
    node[1] = 0xFF;
    node[2] = 4;
    node[3] = 0;

    return (EFI_DEVICE_PATH_PROTOCOL*)path;
}

VOID* find_configuration_table(const EFI_GUID* id)
{
    const EFI_CONFIGURATION_TABLE* tables = (const EFI_CONFIGURATION_TABLE*)g_system->ConfigurationTable;

    for (UINTN i = 0; i < g_system->NumberOfTableEntries; ++i)
    {
        if (same_bytes(&tables[i].VendorGuid, id, sizeof(EFI_GUID)))
        {
            return tables[i].VendorTable;
        }
    }

    return NULL;
}

const ACPI_TABLE_HEADER* find_description_table(const char* signature)
{
    const ACPI_ROOT_POINTER* root = (const ACPI_ROOT_POINTER*)find_configuration_table(&g_acpi_tables);

    if (root == NULL)
    {
        return NULL;
    }

    const ACPI_TABLE_HEADER* extended = (const ACPI_TABLE_HEADER*)root->XsdtAddress;

    for (UINTN entry = 0; entry < (extended->Length - sizeof(ACPI_TABLE_HEADER)) / 8; ++entry)
    {
        const ACPI_TABLE_HEADER* table = NULL;

        g_system->BootServices->CopyMem(
            (VOID*)&table, (VOID*)((const UINT8*)extended + sizeof(ACPI_TABLE_HEADER) + entry * 8), 8
        );

        if (table != NULL && same_bytes(table->Signature, signature, 4))
        {
            return table;
        }
    }

    return NULL;
}
