#include "efi.h"

// The checks of the disk the image was started from: the block devices, the partition table, and the files as the
// FAT32 volume has them against the files as the file protocol hands them out.

static EFI_GUID g_block_io = EFI_BLOCK_IO_PROTOCOL_GUID;
static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;

static const EFI_GUID g_system_partition =
    {0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};

static UINT8 g_sector[512];
static UINT8 g_other[512];
static UINT8 g_table[512];
static UINT8 g_entries[0x4000];
static CHAR16 g_long_name[261];

#pragma pack(push, 1)

typedef struct
{
    UINT8 Signature[8];
    UINT32 Revision;
    UINT32 HeaderSize;
    UINT32 HeaderCRC32;
    UINT32 Reserved;
    UINT64 MyLBA;
    UINT64 AlternateLBA;
    UINT64 FirstUsableLBA;
    UINT64 LastUsableLBA;
    EFI_GUID DiskGUID;
    UINT64 PartitionEntryLBA;
    UINT32 NumberOfPartitionEntries;
    UINT32 SizeOfPartitionEntry;
    UINT32 PartitionEntryArrayCRC32;
} GPT_HEADER;

typedef struct
{
    EFI_GUID Type;
    EFI_GUID Unique;
    UINT64 StartingLBA;
    UINT64 EndingLBA;
    UINT64 Attributes;
    CHAR16 Name[36];
} GPT_ENTRY;

typedef struct
{
    UINT8 Name[11];
    UINT8 Attributes;
    UINT8 CaseFlags;

    UINT8 CreatedTenth;
    UINT16 CreatedTime;
    UINT16 CreatedDate;

    UINT16 AccessedDate;
    UINT16 ClusterHigh;
    UINT16 WrittenTime;
    UINT16 WrittenDate;
    UINT16 ClusterLow;
    UINT32 Size;
} FAT_ENTRY;

#pragma pack(pop)

typedef struct
{
    EFI_BLOCK_IO_PROTOCOL* device;
    UINT32 sectors_per_cluster;
    UINT32 table_start;
    UINT32 data_start;
    UINT32 root_cluster;
} FAT_VOLUME;

static EFI_STATUS read_sectors(EFI_BLOCK_IO_PROTOCOL* device, UINT64 sector, UINTN count, VOID* buffer)
{
    return device->ReadBlocks(device, device->Media->MediaId, sector, count * 512, buffer);
}

static CHAR16 lower(CHAR16 c)
{
    return (CHAR16)(c >= L'A' && c <= L'Z' ? c - L'A' + L'a' : c);
}

static BOOLEAN same_name(const CHAR16* a, const CHAR16* b, UINTN length)
{
    for (UINTN i = 0; i < length; ++i)
    {
        if (lower(a[i]) != lower(b[i]))
        {
            return FALSE;
        }
    }

    return a[length] == 0;
}

static UINT32 next_cluster(const FAT_VOLUME* volume, UINT32 cluster)
{
    if (read_sectors(volume->device, volume->table_start + cluster / 128, 1, g_table) != EFI_SUCCESS)
    {
        return 0x0FFFFFFF;
    }

    return ((const UINT32*)g_table)[cluster % 128] & 0x0FFFFFFF;
}

// The entry of a name in a directory: by its long name where it has one, else by its 8.3 name in the case the
// entry's flags give it.
static BOOLEAN find_in_directory(
    const FAT_VOLUME* volume,
    UINT32 directory,
    const CHAR16* name,
    UINTN length,
    FAT_ENTRY* found
)
{
    BOOLEAN has_long_name = FALSE;

    for (UINT32 cluster = directory; cluster >= 2 && cluster < 0x0FFFFFF8; cluster = next_cluster(volume, cluster))
    {
        for (UINT32 sector = 0; sector < volume->sectors_per_cluster; ++sector)
        {
            if (read_sectors(
                    volume->device,
                    volume->data_start + (UINT64)(cluster - 2) * volume->sectors_per_cluster + sector,
                    1,
                    g_other
                )
                != EFI_SUCCESS)
            {
                return FALSE;
            }

            for (UINTN i = 0; i < 512 / sizeof(FAT_ENTRY); ++i)
            {
                const FAT_ENTRY* entry = (const FAT_ENTRY*)g_other + i;

                if (entry->Name[0] == 0)
                {
                    return FALSE;
                }

                if (entry->Attributes == 0x0F)
                {
                    static const UINT8 places[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
                    const UINTN part = (UINTN)(entry->Name[0] & 0x1F) - 1;

                    if ((entry->Name[0] & 0x40) != 0)
                    {
                        g_long_name[(part + 1) * 13] = 0;
                    }

                    for (UINTN k = 0; k < 13 && part * 13 + k < 260; ++k)
                    {
                        const UINT8* bytes = (const UINT8*)entry + places[k];
                        const CHAR16 character = (CHAR16)(bytes[0] | (bytes[1] << 8));

                        g_long_name[part * 13 + k] = character == 0xFFFF ? 0 : character;
                    }

                    has_long_name = TRUE;

                    continue;
                }

                if (!has_long_name)
                {
                    UINTN size = 0;

                    for (UINTN k = 0; k < 8 && entry->Name[k] != ' '; ++k)
                    {
                        g_long_name[size++] = entry->Name[k];
                    }

                    if (entry->Name[8] != ' ')
                    {
                        g_long_name[size++] = L'.';
                    }

                    for (UINTN k = 8; k < 11 && entry->Name[k] != ' '; ++k)
                    {
                        g_long_name[size++] = entry->Name[k];
                    }

                    g_long_name[size] = 0;
                }

                has_long_name = FALSE;

                if ((entry->Attributes & 0x08) == 0 && same_name(g_long_name, name, length))
                {
                    *found = *entry;
                    return TRUE;
                }
            }
        }
    }

    return FALSE;
}

// Reads a file by its path on the volume into a buffer from the pool, through the allocation table.
static UINT8* read_through_table(const FAT_VOLUME* volume, const CHAR16* path, UINT32* size)
{
    FAT_ENTRY entry = {0};
    UINT32 directory = volume->root_cluster;

    for (const CHAR16* part = path; *part != 0;)
    {
        while (*part == L'\\')
        {
            ++part;
        }

        UINTN length = 0;

        while (part[length] != 0 && part[length] != L'\\')
        {
            ++length;
        }

        if (length == 0)
        {
            break;
        }

        if (!find_in_directory(volume, directory, part, length, &entry))
        {
            return NULL;
        }

        directory = ((UINT32)entry.ClusterHigh << 16) | entry.ClusterLow;
        part += length;
    }

    UINT8* data = NULL;
    const UINT32 cluster_bytes = volume->sectors_per_cluster * 512;
    const UINT32 rounded = (entry.Size + cluster_bytes - 1) / cluster_bytes * cluster_bytes;

    if (g_system->BootServices->AllocatePool(EfiLoaderData, rounded + cluster_bytes, (VOID**)&data) != EFI_SUCCESS)
    {
        return NULL;
    }

    UINT32 offset = 0;

    for (UINT32 cluster = directory; offset < rounded && cluster >= 2 && cluster < 0x0FFFFFF8;
         cluster = next_cluster(volume, cluster))
    {
        if (read_sectors(
                volume->device,
                volume->data_start + (UINT64)(cluster - 2) * volume->sectors_per_cluster,
                volume->sectors_per_cluster,
                data + offset
            )
            != EFI_SUCCESS)
        {
            return NULL;
        }

        offset += cluster_bytes;
    }

    *size = offset >= entry.Size ? entry.Size : 0;

    return data;
}

VOID check_disk(EFI_LOADED_IMAGE_PROTOCOL* loaded, VOID (*check)(BOOLEAN condition, const CHAR16* text))
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    EFI_BLOCK_IO_PROTOCOL* partition = NULL;

    check(
        boot->HandleProtocol(loaded->DeviceHandle, &g_block_io, (VOID**)&partition) == EFI_SUCCESS
            && partition->Media->BlockSize == 512 && partition->Media->MediaPresent
            && partition->Media->LogicalPartition,
        L"the device the image came from is a block device, a partition of 512-byte blocks"
    );

    if (!partition)
    {
        return;
    }

    UINTN count = 0;
    EFI_HANDLE* handles = NULL;
    EFI_BLOCK_IO_PROTOCOL* disk = NULL;

    boot->LocateHandleBuffer(ByProtocol, &g_block_io, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* device = NULL;

        if (boot->HandleProtocol(handles[i], &g_block_io, (VOID**)&device) == EFI_SUCCESS
            && !device->Media->LogicalPartition)
        {
            disk = device;
        }
    }

    check(
        count >= 2 && disk != NULL && disk->Media->LastBlock > partition->Media->LastBlock,
        L"the whole disk is a block device too, and larger than its partition"
    );

    if (!disk)
    {
        return;
    }

    check(
        read_sectors(disk, 0, 1, g_sector) == EFI_SUCCESS && g_sector[510] == 0x55 && g_sector[511] == 0xAA
            && g_sector[450] == 0xEE,
        L"the first sector of the disk is a protective MBR"
    );

    GPT_HEADER header;
    UINT32 crc = 0;
    EFI_STATUS status = read_sectors(disk, 1, 1, g_sector);

    boot->CopyMem(&header, g_sector, sizeof(header));

    const UINT32 header_crc = header.HeaderCRC32;

    ((GPT_HEADER*)g_sector)->HeaderCRC32 = 0;
    boot->CalculateCrc32(g_sector, header.HeaderSize <= 512 ? header.HeaderSize : 0, &crc);

    check(
        status == EFI_SUCCESS && same_bytes(header.Signature, "EFI PART", 8) && header.HeaderSize == 92
            && crc == header_crc && header.MyLBA == 1 && header.AlternateLBA == disk->Media->LastBlock
            && header.PartitionEntryLBA == 2,
        L"the second sector is the header of a GUID partition table, with its CRC32"
    );

    GPT_ENTRY entry;

    status = read_sectors(disk, header.PartitionEntryLBA, sizeof(g_entries) / 512, g_entries);
    boot->CopyMem(&entry, g_entries, sizeof(entry));
    boot->CalculateCrc32(g_entries, sizeof(g_entries), &crc);

    check(
        status == EFI_SUCCESS && header.NumberOfPartitionEntries * header.SizeOfPartitionEntry == sizeof(g_entries)
            && crc == header.PartitionEntryArrayCRC32 && same_bytes(&entry.Type, &g_system_partition, sizeof(EFI_GUID))
            && entry.EndingLBA - entry.StartingLBA == partition->Media->LastBlock,
        L"its first entry is an EFI system partition of the size of the partition's block device"
    );

    status = read_sectors(disk, entry.StartingLBA, 1, g_sector);

    const UINT16 bytes_per_sector = (UINT16)(g_sector[11] | (g_sector[12] << 8));

    check(
        status == EFI_SUCCESS && read_sectors(partition, 0, 1, g_other) == EFI_SUCCESS
            && same_bytes(g_sector, g_other, 512) && g_sector[510] == 0x55 && g_sector[511] == 0xAA
            && same_bytes(g_sector + 82, "FAT32   ", 8) && bytes_per_sector == 512,
        L"the partition begins where the entry says, with the boot sector of a FAT32 volume"
    );

    FAT_VOLUME volume;
    volume.device = partition;
    volume.sectors_per_cluster = g_sector[13];
    volume.table_start = (UINT32)(g_sector[14] | (g_sector[15] << 8));
    volume.data_start = volume.table_start + g_sector[16] * *(const UINT32*)(g_sector + 36);
    volume.root_cluster = *(const UINT32*)(g_sector + 44);

    // The neighbour's path on the volume, which the file protocol takes too.
    static CHAR16 path[260];
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* file_system = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;
    UINT32 size_on_volume = 0;
    UINTN size_of_file = 0x40000;
    UINT8* through_protocol = NULL;

    path_of_neighbour(loaded, L"efi-test-child.efi", path);

    UINT8* through_table = read_through_table(&volume, path, &size_on_volume);

    if (boot->HandleProtocol(loaded->DeviceHandle, &g_file_system, (VOID**)&file_system) == EFI_SUCCESS
        && file_system->OpenVolume(file_system, &root) == EFI_SUCCESS
        && root->Open(root, &file, path, EFI_FILE_MODE_READ, 0) == EFI_SUCCESS
        && boot->AllocatePool(EfiLoaderData, size_of_file, (VOID**)&through_protocol) == EFI_SUCCESS)
    {
        file->Read(file, &size_of_file, through_protocol);
        file->Close(file);
    }

    check(
        through_table != NULL && through_protocol != NULL && size_on_volume > 0x400 && size_on_volume == size_of_file
            && same_bytes(through_table, through_protocol, size_of_file),
        L"a file read through the allocation table of the volume is the file the file protocol reads"
    );

    check(
        disk->ReadBlocks(disk, disk->Media->MediaId, 0, 100, g_sector) == EFI_BAD_BUFFER_SIZE
            && disk->ReadBlocks(disk, disk->Media->MediaId, disk->Media->LastBlock + 1, 512, g_sector)
                == EFI_INVALID_PARAMETER
            && disk->ReadBlocks(disk, disk->Media->MediaId + 1, 0, 512, g_sector) == EFI_MEDIA_CHANGED,
        L"ReadBlocks refuses half a block, a block behind the end, and another medium"
    );

    const UINT64 unused = entry.EndingLBA + 16;

    boot->SetMem(g_sector, 512, 0xA5);
    boot->SetMem(g_other, 512, 0);

    check(
        disk->WriteBlocks(disk, disk->Media->MediaId, unused, 512, g_sector) == EFI_SUCCESS
            && read_sectors(disk, unused, 1, g_other) == EFI_SUCCESS && same_bytes(g_sector, g_other, 512),
        L"a block that was written reads back as it was written"
    );
}
