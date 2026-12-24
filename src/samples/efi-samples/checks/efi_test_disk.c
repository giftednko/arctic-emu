#include "efi_checks.h"

// The partition the program was started from: what its path and its protocols say of it, held against the table the
// disk itself has of its partitions, by a reader of the program's own.

#define SECTOR 512
#define MOST   16

enum
{
    BOOT_RECORD = 1,
    GUID_TABLE = 2,
    CATALOG = 3,
};

typedef struct
{
    UINT32 Number;
    UINT64 First;
    UINT64 Count;
    UINT8 Signature[16];
    UINT8 Entry[128];
    BOOLEAN IsSystem;
} FOUND;

static EFI_GUID g_path_id = {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_block_id = EFI_BLOCK_IO_PROTOCOL_GUID;
static EFI_GUID g_info_id = {0x8CF2F62C, 0xBC9B, 0x4821, {0x80, 0x8D, 0xEC, 0x9E, 0xC4, 0x21, 0xA1, 0xA0}};
static EFI_GUID g_system_type = {0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};

static EFI_BLOCK_IO_PROTOCOL* g_disk;
static UINT32 g_kind_of_table;
static FOUND g_found[MOST];
static UINTN g_count;
static UINT8 g_sectors[4 * SECTOR];
static UINT8 g_second[SECTOR];

static UINT64 number(const UINT8* bytes, UINTN size)
{
    UINT64 value = 0;

    for (UINTN i = size; i > 0; --i)
    {
        value = (value << 8) | bytes[i - 1];
    }

    return value;
}

static VOID copy_bytes(UINT8* to, const UINT8* from, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        to[i] = from[i];
    }
}

static EFI_STATUS read_disk(UINT64 sector, UINTN count, UINT8* data)
{
    return g_disk->ReadBlocks(g_disk, g_disk->Media->MediaId, sector, count * SECTOR, data);
}

// --[ The table of the disk
// ]------------------------------------------------------------------------------------------------------

static FOUND* add(UINT32 index, UINT64 first, UINT64 count)
{
    FOUND* found = &g_found[g_count++];
    found->Number = index;
    found->First = first;
    found->Count = count;

    return found;
}

static VOID read_guid_table(VOID)
{
    g_kind_of_table = GUID_TABLE;
    read_disk(1, 1, g_sectors);

    if (!same_bytes(g_sectors, "EFI PART", 8))
    {
        read_disk(g_disk->Media->LastBlock, 1, g_sectors);
    }

    const UINT64 entries = number(g_sectors + 72, 8);
    const UINTN size = (UINTN)number(g_sectors + 84, 4);

    for (UINT32 i = 0; i < (UINT32)number(g_sectors + 80, 4) && g_count < MOST; ++i)
    {
        read_disk(entries + i * size / SECTOR, 1, g_second);

        const UINT8* entry = g_second + i * size % SECTOR;
        const UINT64 first = number(entry + 32, 8);

        if (first != 0)
        {
            FOUND* found = add(i + 1, first, number(entry + 40, 8) - first + 1);
            copy_bytes(found->Signature, entry + 16, 16);
            copy_bytes(found->Entry, entry, 128);
            found->IsSystem = same_bytes(entry, &g_system_type, 16);
        }
    }
}

static VOID read_boot_record(VOID)
{
    for (UINT32 i = 0; i < 4; ++i)
    {
        const UINT8* entry = g_sectors + 446 + i * 16;

        if (entry[4] != 0)
        {
            g_kind_of_table = BOOT_RECORD;

            FOUND* found = add(i + 1, number(entry + 8, 4), number(entry + 12, 4));
            copy_bytes(found->Signature, g_sectors + 440, 4);
            copy_bytes(found->Entry, entry, 16);
            found->IsSystem = entry[4] == 0xEF;
        }
    }
}

// The catalog's entry for the firmware of other machines comes first, and the one for EFI behind a header of its own.
static VOID read_catalog(VOID)
{
    g_kind_of_table = CATALOG;
    read_disk(17 * 4, 4, g_sectors);
    read_disk(number(g_sectors + 0x47, 4) * 4, 4, g_sectors);

    const UINT8* entry = g_sectors + 3 * 32;
    add(1, number(entry + 8, 4) * 4, number(entry + 6, 2))->IsSystem = TRUE;
}

static VOID read_table(VOID)
{
    read_disk(0, 1, g_sectors);

    if (g_sectors[446 + 4] == 0xEE)
    {
        read_guid_table();
        return;
    }

    read_boot_record();

    if (g_count == 0)
    {
        read_catalog();
    }
}

// --[ The questions
// ]--------------------------------------------------------------------------------------------------------------

static const UINT8* last_node(const UINT8* path)
{
    const UINT8* last = path;

    for (; path[0] != 0x7F; path += number(path + 2, 2))
    {
        last = path;
    }

    return last;
}

static BOOLEAN is_path_of(const UINT8* node, const FOUND* found)
{
    if (node[0] != 4 || number(node + 4, 4) != found->Number || number(node + 8, 8) != found->First
        || number(node + 16, 8) != found->Count)
    {
        return FALSE;
    }

    if (g_kind_of_table == CATALOG)
    {
        return node[1] == 2 && number(node + 2, 2) == 24;
    }

    return node[1] == 1 && number(node + 2, 2) == 42 && same_bytes(node + 24, found->Signature, 16)
        && node[40] == g_kind_of_table && node[41] == g_kind_of_table;
}

static BOOLEAN is_described(EFI_HANDLE handle, const FOUND* found)
{
    const UINT8* info = NULL;

    if (g_system->BootServices->HandleProtocol(handle, &g_info_id, (VOID**)&info) != EFI_SUCCESS
        || number(info, 4) != 0x1000 || number(info + 4, 4) != (g_kind_of_table == CATALOG ? 0 : g_kind_of_table)
        || info[8] != found->IsSystem)
    {
        return FALSE;
    }

    return g_kind_of_table == CATALOG || same_bytes(info + 16, found->Entry, g_kind_of_table == GUID_TABLE ? 128 : 16);
}

static BOOLEAN has_its_sectors(EFI_BLOCK_IO_PROTOCOL* blocks, const FOUND* found)
{
    const UINT64 last = found->Count - 1;
    const UINT32 media = blocks->Media->MediaId;

    if (!blocks->Media->LogicalPartition || blocks->Media->LastBlock != last
        || blocks->ReadBlocks(blocks, media, found->Count, SECTOR, g_sectors) != EFI_INVALID_PARAMETER)
    {
        return FALSE;
    }

    BOOLEAN same = blocks->ReadBlocks(blocks, media, 0, SECTOR, g_sectors) == EFI_SUCCESS
        && read_disk(found->First, 1, g_second) == EFI_SUCCESS && same_bytes(g_sectors, g_second, SECTOR);

    same = same && blocks->ReadBlocks(blocks, media, last, SECTOR, g_sectors) == EFI_SUCCESS
        && read_disk(found->First + last, 1, g_second) == EFI_SUCCESS && same_bytes(g_sectors, g_second, SECTOR);

    return same;
}

static BOOLEAN find_disk(const UINT8* path)
{
    static UINT8 above[0x100];
    const UINTN length = (UINTN)(last_node(path) - path);
    const UINT8 end[] = {0x7F, 0xFF, 4, 0};

    copy_bytes(above, path, length);
    copy_bytes(above + length, end, sizeof(end));

    EFI_DEVICE_PATH_PROTOCOL* rest = (EFI_DEVICE_PATH_PROTOCOL*)above;
    EFI_HANDLE disk = NULL;

    return g_system->BootServices->LocateDevicePath(&g_block_id, &rest, &disk) == EFI_SUCCESS
        && *(const UINT8*)rest == 0x7F
        && g_system->BootServices->HandleProtocol(disk, &g_block_id, (VOID**)&g_disk) == EFI_SUCCESS
        && !g_disk->Media->LogicalPartition;
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT8* own_path = NULL;

    boot->HandleProtocol(loaded->DeviceHandle, &g_path_id, (VOID**)&own_path);

    const BOOLEAN has_disk = own_path && find_disk(own_path);
    check(has_disk, L"the partition is on a disk that has a handle too");

    if (!has_disk)
    {
        return;
    }

    read_table();

    EFI_HANDLE* handles = NULL;
    UINTN count = 0;
    UINTN partitions = 0;
    UINTN with_path = 0;
    UINTN described = 0;
    UINTN with_sectors = 0;
    BOOLEAN own_is_system = FALSE;

    boot->LocateHandleBuffer(ByProtocol, &g_block_id, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* blocks = NULL;
        const UINT8* path = NULL;

        boot->HandleProtocol(handles[i], &g_block_id, (VOID**)&blocks);
        boot->HandleProtocol(handles[i], &g_path_id, (VOID**)&path);
        partitions += blocks->Media->LogicalPartition ? 1 : 0;

        for (UINTN k = 0; path && k < g_count; ++k)
        {
            if (is_path_of(last_node(path), &g_found[k]))
            {
                ++with_path;
                described += is_described(handles[i], &g_found[k]) ? 1 : 0;
                with_sectors += has_its_sectors(blocks, &g_found[k]) ? 1 : 0;
                own_is_system = own_is_system || (handles[i] == loaded->DeviceHandle && g_found[k].IsSystem);
            }
        }
    }

    boot->FreePool(handles);

    check(
        g_count != 0 && partitions == g_count && with_path == g_count,
        L"every partition of the disk's table has a handle, and no other"
    );

    check(described == g_count, L"each says what the table has of it");
    check(with_sectors == g_count, L"and has the sectors the table gives it");
    check(own_is_system, L"the program was started from the one that is there for that");
}
