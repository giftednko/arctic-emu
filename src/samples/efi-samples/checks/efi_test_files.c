#include "efi_checks.h"

// The files of the partition: made, written, renamed and deleted through the file protocol, and looked for on the disk
// itself by a reader of the program's own.

typedef EFI_STATUS(EFIAPI* DELETE_FILE)(EFI_FILE_PROTOCOL* This);
typedef EFI_STATUS(EFIAPI* SET_INFORMATION)(EFI_FILE_PROTOCOL* This, EFI_GUID* kind, UINTN size, VOID* buffer);
typedef EFI_STATUS(EFIAPI* FLUSH)(EFI_FILE_PROTOCOL* This);

typedef struct
{
    UINT64 Size;
    BOOLEAN ReadOnly;
    UINT64 VolumeSize;
    UINT64 FreeSpace;
    UINT32 BlockSize;
    CHAR16 VolumeLabel[1];
} VOLUME_INFO;

#define ACCESS_DENIED       (EFI_ERROR_BIT | 15)
#define DEVICE_ERROR        (EFI_ERROR_BIT | 7)
#define WARN_DELETE_FAILURE 2
#define TO_READ             EFI_FILE_MODE_READ
#define TO_WRITE            (EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE)
#define TO_CREATE           (TO_WRITE | 0x8000000000000000ULL)
#define READ_ONLY           0x01
#define ARCHIVE             0x20
#define SECTOR              512
#define FIRST_SIZE          600

static EFI_GUID g_info_id = EFI_FILE_INFO_GUID;
static EFI_GUID g_volume_info_id = {0x09576E93, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_label_id = {0xDB47D7D3, 0xFE81, 0x11D3, {0x9A, 0x35, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static EFI_GUID g_volume_id = {0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_block_id = EFI_BLOCK_IO_PROTOCOL_GUID;

static EFI_FILE_PROTOCOL* g_root;
static UINT64 g_information[0x200];
static UINT8 g_pattern[FIRST_SIZE];
static UINT8 g_bytes[0x1000];

static BOOLEAN same_text(const CHAR16* a, const CHAR16* b)
{
    for (; *a != 0 && *a == *b; ++a, ++b)
    {
    }

    return *a == *b;
}

static UINTN length_of(const CHAR16* text)
{
    UINTN length = 0;

    while (text[length] != 0)
    {
        ++length;
    }

    return length;
}

static EFI_FILE_PROTOCOL* open(const CHAR16* name, UINT64 mode, UINT64 attributes)
{
    EFI_FILE_PROTOCOL* file = NULL;
    return g_root->Open(g_root, &file, name, mode, attributes) == EFI_SUCCESS ? file : NULL;
}

static EFI_STATUS status_of(EFI_FILE_PROTOCOL* from, const CHAR16* name, UINT64 mode, UINT64 attributes)
{
    EFI_FILE_PROTOCOL* file = NULL;
    const EFI_STATUS status = from->Open(from, &file, name, mode, attributes);

    if (status == EFI_SUCCESS)
    {
        file->Close(file);
    }

    return status;
}

static EFI_FILE_INFO* information_of(EFI_FILE_PROTOCOL* file)
{
    UINTN size = sizeof(g_information);
    return file->GetInfo(file, &g_info_id, &size, g_information) == EFI_SUCCESS ? (EFI_FILE_INFO*)g_information : NULL;
}

static VOLUME_INFO* volume_information(VOID)
{
    UINTN size = sizeof(g_information);

    return g_root->GetInfo(g_root, &g_volume_info_id, &size, g_information) == EFI_SUCCESS ? (VOLUME_INFO*)g_information
                                                                                           : NULL;
}

static EFI_STATUS set_information(EFI_FILE_PROTOCOL* file)
{
    const EFI_FILE_INFO* info = (const EFI_FILE_INFO*)g_information;
    const UINTN size = 0x50 + (length_of(info->FileName) + 1) * sizeof(CHAR16);

    return ((SET_INFORMATION)file->SetInfo)(file, &g_info_id, size, g_information);
}

static EFI_STATUS rename_to(EFI_FILE_PROTOCOL* file, const CHAR16* name)
{
    EFI_FILE_INFO* info = information_of(file);

    for (UINTN i = 0; i <= length_of(name); ++i)
    {
        info->FileName[i] = name[i];
    }

    return set_information(file);
}

static EFI_STATUS resize_to(EFI_FILE_PROTOCOL* file, UINT64 size)
{
    information_of(file)->FileSize = size;
    return set_information(file);
}

static EFI_STATUS put(EFI_FILE_PROTOCOL* file, UINT64 position, const VOID* data, UINTN size)
{
    file->SetPosition(file, position);
    return file->Write(file, &size, (VOID*)data);
}

static BOOLEAN has(EFI_FILE_PROTOCOL* file, UINT64 position, const UINT8* data, UINTN size)
{
    UINTN got = size;

    file->SetPosition(file, position);

    if (file->Read(file, &got, g_bytes) != EFI_SUCCESS || got != size)
    {
        return FALSE;
    }

    for (UINTN i = 0; i < size; ++i)
    {
        if (g_bytes[i] != (data ? data[i] : 0))
        {
            return FALSE;
        }
    }

    return TRUE;
}

static EFI_STATUS delete (EFI_FILE_PROTOCOL* file)
{
    return ((DELETE_FILE)file->Delete)(file);
}

// --[ The volume by its sectors: Microsoft's FAT specification
// ]-----------------------------------------------------------------

static EFI_BLOCK_IO_PROTOCOL* g_blocks;
static UINT8 g_boot[SECTOR];
static UINT8 g_sector[SECTOR];
static UINT32 g_entry_bits;
static UINT32 g_table_sectors;
static UINT32 g_root_sectors;

static UINT32 number(const UINT8* bytes, UINTN size)
{
    UINT32 value = 0;

    for (UINTN i = size; i > 0; --i)
    {
        value = (value << 8) | bytes[i - 1];
    }

    return value;
}

static VOID read_sector(UINT64 sector, UINT8* data)
{
    g_blocks->ReadBlocks(g_blocks, g_blocks->Media->MediaId, sector, SECTOR, data);
}

// The number of its clusters alone says how wide the entries of a volume's table are.
static VOID read_volume(VOID)
{
    read_sector(0, g_boot);

    const UINT32 sectors = number(g_boot + 19, 2) != 0 ? number(g_boot + 19, 2) : number(g_boot + 32, 4);

    g_table_sectors = number(g_boot + 22, 2) != 0 ? number(g_boot + 22, 2) : number(g_boot + 36, 4);
    g_root_sectors = (number(g_boot + 17, 2) * 32 + SECTOR - 1) / SECTOR;

    const UINT32 clusters = (sectors - number(g_boot + 14, 2) - g_boot[16] * g_table_sectors - g_root_sectors)
        / g_boot[13];

    g_entry_bits = clusters < 4085 ? 12 : clusters < 65525 ? 16 : 32;
}

static UINT64 sector_of(UINT32 cluster)
{
    return number(g_boot + 14, 2) + (UINT64)g_boot[16] * g_table_sectors + g_root_sectors
        + (UINT64)(cluster - 2) * g_boot[13];
}

static UINT32 next_cluster(UINT32 cluster, UINT32 table)
{
    static UINT8 entries[2 * SECTOR];
    const UINT32 place = cluster * g_entry_bits / 8;
    const UINT64 sector = number(g_boot + 14, 2) + (UINT64)table * g_table_sectors + place / SECTOR;

    read_sector(sector, entries);
    read_sector(sector + 1, entries + SECTOR);

    const UINT8* entry = entries + place % SECTOR;

    if (g_entry_bits == 12)
    {
        return (number(entry, 2) >> (cluster % 2 * 4)) & 0xFFF;
    }

    return g_entry_bits == 16 ? number(entry, 2) : number(entry, 4) & 0x0FFFFFFF;
}

static BOOLEAN is_end(UINT32 cluster)
{
    return (cluster | 0xF0000007 | (0xFFFFFFFFU << (g_entry_bits == 32 ? 28 : g_entry_bits))) == 0xFFFFFFFF;
}

// The entry of a file by its 8.3 name in sectors of a directory, which leaves its bytes in the last sector that was
// read.
static const UINT8* find_in(UINT64 first, UINT32 count, const char* name)
{
    for (UINT32 i = 0; i < count; ++i)
    {
        read_sector(first + i, g_sector);

        for (UINTN offset = 0; offset < SECTOR; offset += 32)
        {
            UINTN same = 0;

            while (same < 11 && g_sector[offset + same] == (UINT8)name[same])
            {
                ++same;
            }

            if (same == 11 && (g_sector[offset + 11] & 0x3F) != 0x0F)
            {
                return g_sector + offset;
            }
        }
    }

    return NULL;
}

// The same in the root directory, which has sectors of its own before the clusters where the table is a narrow one.
static const UINT8* find_on_disk(const char* name)
{
    if (g_entry_bits != 32)
    {
        return find_in(sector_of(2) - g_root_sectors, g_root_sectors, name);
    }

    const UINT8* entry = NULL;

    for (UINT32 cluster = number(g_boot + 44, 4); !entry && !is_end(cluster); cluster = next_cluster(cluster, 0))
    {
        entry = find_in(sector_of(cluster), g_boot[13], name);
    }

    return entry;
}

static VOID check_sectors(EFI_FILE_PROTOCOL* file)
{
    read_volume();

    const UINT8* entry = find_on_disk("MADE    TXT");
    const UINT32 size = entry ? number(entry + 28, 4) : 0;
    const UINT32 cluster = entry ? (number(entry + 20, 2) << 16) | number(entry + 26, 2) : 0;
    BOOLEAN same = cluster != 0 && size == FIRST_SIZE;
    UINT32 current = cluster;

    for (UINT32 position = 0; same && position < FIRST_SIZE; position += SECTOR)
    {
        read_sector(sector_of(current), g_sector);

        for (UINT32 i = 0; i < SECTOR && position + i < FIRST_SIZE; ++i)
        {
            same = same && g_sector[i] == g_pattern[position + i];
        }

        same = same && next_cluster(current, 0) == next_cluster(current, 1);
        current = next_cluster(current, 0);
    }

    check(same && is_end(current), L"the disk has the file, in the clusters its entry and both tables say");

    read_sector(sector_of(cluster), g_sector);
    g_sector[1] = 0xEE;
    g_blocks->WriteBlocks(g_blocks, g_blocks->Media->MediaId, sector_of(cluster), SECTOR, g_sector);

    check(
        has(file, 1, g_sector + 1, 1) && put(file, 1, g_pattern + 1, 1) == EFI_SUCCESS,
        L"what is written to the disk's sectors is in the file"
    );
}

// --[ The questions ]--------------------------------------------------------------------------------------------------

static EFI_FILE_PROTOCOL* check_writing(VOID)
{
    EFI_TIME now;
    g_system->RuntimeServices->GetTime(&now, NULL);

    EFI_FILE_PROTOCOL* file = open(L"\\made.txt", TO_CREATE, 0);
    const EFI_STATUS written = file ? put(file, 0, g_pattern, FIRST_SIZE) : EFI_NOT_FOUND;
    EFI_FILE_PROTOCOL* again = open(L"MADE.TXT", TO_READ, 0);
    const EFI_FILE_INFO* info = again ? information_of(again) : NULL;

    check(
        written == EFI_SUCCESS && info && info->FileSize == FIRST_SIZE && info->Attribute == ARCHIVE
            && same_text(info->FileName, L"made.txt") && has(again, 0, g_pattern, FIRST_SIZE),
        L"a file that is made has what was written to it"
    );

    info = again ? information_of(again) : NULL;

    check(
        info && info->CreateTime.Year == now.Year && info->CreateTime.Month == now.Month
            && info->CreateTime.Day == now.Day && info->ModificationTime.Hour == now.Hour
            && info->CreateTime.TimeZone == 0x7FF,
        L"and the time it was made, of no zone"
    );

    if (!file || !again)
    {
        return NULL;
    }

    UINTN size = 4;

    check(
        again->Write(again, &size, g_pattern) == ACCESS_DENIED && ((FLUSH)again->Flush)(again) == ACCESS_DENIED
            && ((FLUSH)file->Flush)(file) == EFI_SUCCESS && g_root->Write(g_root, &size, g_pattern) == EFI_UNSUPPORTED,
        L"a file opened to be read, and a directory, are not written"
    );

    again->Close(again);

    return file;
}

static VOID check_sizes(EFI_FILE_PROTOCOL* file)
{
    const EFI_STATUS behind = put(file, 2000, "tail", 4);
    const UINT32 block = volume_information()->BlockSize;
    const EFI_FILE_INFO* info = information_of(file);

    check(
        behind == EFI_SUCCESS && info->FileSize == 2004 && info->PhysicalSize == (2004 + block - 1) / block * block
            && has(file, 0, g_pattern, FIRST_SIZE) && has(file, FIRST_SIZE, NULL, 2000 - FIRST_SIZE)
            && has(file, 2000, (const UINT8*)"tail", 4),
        L"what is written behind the end has zeros in front of it"
    );

    const EFI_STATUS shorter = resize_to(file, 100);
    const EFI_STATUS longer = resize_to(file, 1500);

    check(
        shorter == EFI_SUCCESS && longer == EFI_SUCCESS && has(file, 0, g_pattern, 100) && has(file, 100, NULL, 1400),
        L"a file is cut off and made longer, and nothing of the old end comes back"
    );
}

static VOID check_names(EFI_FILE_PROTOCOL* file)
{
    check(
        status_of(g_root, L"made.txt", 0, 0) == EFI_INVALID_PARAMETER
            && status_of(g_root, L"made.txt", TO_CREATE & ~EFI_FILE_MODE_WRITE, 0) == EFI_INVALID_PARAMETER
            && status_of(g_root, L"other.txt", TO_CREATE, READ_ONLY) == EFI_INVALID_PARAMETER
            && status_of(g_root, L"other.txt", TO_WRITE, 0) == EFI_NOT_FOUND,
        L"Open takes the modes there are"
    );

    check(
        status_of(g_root, L"", TO_READ, 0) == EFI_INVALID_PARAMETER
            && status_of(g_root, L"..", TO_READ, 0) == EFI_INVALID_PARAMETER
            && status_of(g_root, L"ma*e.txt", TO_READ, 0) == EFI_INVALID_PARAMETER
            && status_of(g_root, L"made.txt\\", TO_READ, 0) == EFI_NOT_FOUND
            && status_of(file, L"made.txt", TO_READ, 0) == EFI_NOT_FOUND
            && status_of(file, L"..\\made.txt. .", TO_READ, 0) == EFI_SUCCESS
            && status_of(g_root, L"no\\made.txt", TO_CREATE, 0) == EFI_NOT_FOUND,
        L"and the names a file system has"
    );
}

static UINTN list(EFI_FILE_PROTOCOL* directory, BOOLEAN* dots)
{
    UINTN count = 0;

    directory->SetPosition(directory, 0);

    for (;; ++count)
    {
        UINTN size = sizeof(g_information);

        if (directory->Read(directory, &size, g_information) != EFI_SUCCESS || size == 0)
        {
            return count;
        }

        const EFI_FILE_INFO* info = (const EFI_FILE_INFO*)g_information;

        *dots = count == 0 ? same_text(info->FileName, L".")
                           : *dots && (count != 1 || same_text(info->FileName, L".."));
    }
}

static VOID number_name(CHAR16* name, UINTN index)
{
    name[22] = (CHAR16)(L'0' + index / 10);
    name[23] = (CHAR16)(L'0' + index % 10);
}

static VOID check_directories(EFI_FILE_PROTOCOL* file)
{
    BOOLEAN dots = FALSE;
    EFI_FILE_PROTOCOL* folder = open(L"\\folder", TO_CREATE, EFI_FILE_DIRECTORY);
    static CHAR16 name[] = L"\\folder\\A longer name 00.text";
    BOOLEAN made = folder != NULL;

    for (UINTN i = 0; i < 40; ++i)
    {
        number_name(name, i);
        made = status_of(g_root, name, TO_CREATE, 0) == EFI_SUCCESS && made;
    }

    const UINTN there = made ? list(folder, &dots) : 0;
    const EFI_FILE_INFO* info = folder ? information_of(folder) : NULL;

    check(
        there == 42 && dots && info->Attribute == EFI_FILE_DIRECTORY && info->FileSize == info->PhysicalSize
            && info->FileSize >= 42 * 32,
        L"a directory is made, and grows with its files"
    );

    if (!folder)
    {
        return;
    }

    check(
        status_of(folder, L"ALONGE~1.TEX", TO_READ, 0) == EFI_SUCCESS
            && status_of(folder, L"a LONGER name 39.TEXT", TO_READ, 0) == EFI_SUCCESS
            && status_of(folder, L"alonge~40.tex", TO_READ, 0) == EFI_NOT_FOUND,
        L"its files have a long name and a short one"
    );

    EFI_FILE_PROTOCOL* other = open(L"\\made.txt", TO_READ, 0);
    const EFI_STATUS renamed = rename_to(file, L"\\folder\\Moved.txt");
    const BOOLEAN followed = same_text(information_of(other)->FileName, L"Moved.txt") && has(other, 0, g_pattern, 100);

    check(
        renamed == EFI_SUCCESS && followed && status_of(g_root, L"\\made.txt", TO_READ, 0) == EFI_NOT_FOUND
            && status_of(g_root, L"\\folder\\moved.txt", TO_READ, 0) == EFI_SUCCESS
            && rename_to(file, L"a longer name 01.text") == ACCESS_DENIED
            && rename_to(other, L"other.txt") == ACCESS_DENIED && rename_to(file, L"MOVED.TXT") == EFI_SUCCESS
            && same_text(information_of(other)->FileName, L"MOVED.TXT"),
        L"a file is renamed and moved, and whoever has it open keeps it"
    );

    const EFI_STATUS into_itself = rename_to(folder, L"folder\\deeper");
    const EFI_STATUS folder_renamed = rename_to(folder, L"holder");
    EFI_FILE_PROTOCOL* above = NULL;

    folder->Open(folder, &above, L"..", TO_READ, 0);

    check(
        into_itself == ACCESS_DENIED && folder_renamed == EFI_SUCCESS && above
            && information_of(above)->FileName[0] == 0 && has(other, 0, g_pattern, 100)
            && status_of(g_root, L"holder\\moved.txt", TO_READ, 0) == EFI_SUCCESS,
        L"and so is a directory with all it has, but not into itself"
    );

    information_of(file)->Attribute = READ_ONLY | ARCHIVE;

    const EFI_STATUS closed = set_information(file);
    const EFI_STATUS refused = status_of(g_root, L"holder\\moved.txt", TO_WRITE, 0);
    const EFI_STATUS cut = resize_to(file, 1);

    information_of(file)->Attribute = EFI_FILE_DIRECTORY;

    const EFI_STATUS turned = set_information(file);

    information_of(file)->Attribute = ARCHIVE;

    const EFI_STATUS opened = set_information(file);
    const EFI_STATUS too_short = ((SET_INFORMATION)file->SetInfo)(file, &g_info_id, 0x50, g_information);

    check(
        closed == EFI_SUCCESS && refused == ACCESS_DENIED && cut == ACCESS_DENIED && turned == EFI_INVALID_PARAMETER
            && opened == EFI_SUCCESS && status_of(g_root, L"holder\\moved.txt", TO_WRITE, 0) == EFI_SUCCESS
            && too_short == EFI_BAD_BUFFER_SIZE,
        L"the attributes are set, and a file to be read only is that"
    );

    EFI_FILE_PROTOCOL* full = open(L"\\holder", TO_WRITE, 0);
    const EFI_STATUS not_empty = delete (full);
    const EFI_STATUS by_reader = delete (open(L"\\holder\\moved.txt", TO_READ, 0));
    const EFI_STATUS deleted = delete (file);
    UINTN size = 1;

    check(
        not_empty == WARN_DELETE_FAILURE && by_reader == WARN_DELETE_FAILURE && deleted == EFI_SUCCESS
            && other->Read(other, &size, g_bytes) == DEVICE_ERROR
            && status_of(g_root, L"holder\\moved.txt", TO_READ, 0) == EFI_NOT_FOUND,
        L"a file that is deleted is gone for all, and a directory goes when it is empty"
    );

    other->Close(other);
    above->Close(above);
}

static VOID delete_folder(VOID)
{
    static CHAR16 name[] = L"\\holder\\A longer name 00.text";
    BOOLEAN gone = TRUE;

    for (UINTN i = 0; i < 40; ++i)
    {
        number_name(name, i);

        EFI_FILE_PROTOCOL* file = open(name, TO_WRITE, 0);
        gone = file && delete (file) == EFI_SUCCESS && gone;
    }

    EFI_FILE_PROTOCOL* folder = open(L"\\holder", TO_WRITE, 0);

    check(
        gone && folder && delete (folder) == EFI_SUCCESS && status_of(g_root, L"\\holder", TO_READ, 0) == EFI_NOT_FOUND,
        L"an empty directory is deleted"
    );
}

static VOID check_volume(UINT64 free_before)
{
    const VOLUME_INFO* info = volume_information();
    const UINT64 partition = (g_blocks->Media->LastBlock + 1) * SECTOR;

    // The root directory keeps the cluster it may have grown by.
    check(
        info && !info->ReadOnly && info->FreeSpace <= free_before && free_before - info->FreeSpace <= info->BlockSize
            && info->VolumeSize < partition && info->VolumeSize > partition / 2,
        L"the volume has the space of all that was deleted again"
    );

    static CHAR16 label[] = L"Arctic ice";
    static CHAR16 before[16];
    UINTN size = sizeof(before);

    g_root->GetInfo(g_root, &g_label_id, &size, before);

    const EFI_STATUS set = ((SET_INFORMATION)g_root->SetInfo)(g_root, &g_label_id, sizeof(label), label);
    CHAR16 now[16];
    UINTN now_size = sizeof(now);

    g_root->GetInfo(g_root, &g_label_id, &now_size, now);
    ((SET_INFORMATION)g_root->SetInfo)(g_root, &g_label_id, size, before);
    check(set == EFI_SUCCESS && same_text(now, L"ARCTIC ICE"), L"and a label that can be set");
}

static VOID check_next_stage(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static EFI_GUID path_id = {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    static UINT8 path[0x200];
    const UINT8* device = NULL;

    g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &path_id, (VOID**)&device);

    UINTN used = 0;

    while (device[used] != 0x7F)
    {
        const UINTN length = number(device + used + 2, 2);

        for (UINTN i = 0; i < length; ++i)
        {
            path[used + i] = device[used + i];
        }

        used += length;
    }

    static const CHAR16 name[] = L"\\stage.efi";
    const UINT8 head[] = {4, 4, 4 + sizeof(name), 0};
    const UINT8 end[] = {0x7F, 0xFF, 4, 0};

    for (UINTN i = 0; i < 4; ++i)
    {
        path[used + i] = head[i];
        path[used + 4 + sizeof(name) + i] = end[i];
    }

    for (UINTN i = 0; i < sizeof(name); ++i)
    {
        path[used + 4 + i] = ((const UINT8*)name)[i];
    }

    EFI_FILE_PROTOCOL* own = open((const CHAR16*)((const UINT8*)loaded->FilePath + 4), TO_READ, 0);
    EFI_FILE_PROTOCOL* stage = open(name, TO_CREATE, 0);
    EFI_HANDLE next = NULL;

    const EFI_STATUS empty = g_system->BootServices->LoadImage(
        FALSE, image, (EFI_DEVICE_PATH_PROTOCOL*)path, NULL, 0, &next
    );

    UINTN size = sizeof(g_bytes);
    BOOLEAN copied = own && stage;

    while (copied && own->Read(own, &size, g_bytes) == EFI_SUCCESS && size != 0)
    {
        copied = stage->Write(stage, &size, g_bytes) == EFI_SUCCESS;
        size = sizeof(g_bytes);
    }

    const EFI_STATUS status = g_system->BootServices->LoadImage(
        FALSE, image, (EFI_DEVICE_PATH_PROTOCOL*)path, NULL, 0, &next
    );

    check(
        copied && empty != EFI_SUCCESS && status == EFI_SUCCESS
            && g_system->BootServices->UnloadImage(next) == EFI_SUCCESS,
        L"LoadImage loads a file the program has written"
    );

    own->Close(own);
    delete (stage);
}

// A CD: its files are there to read, and stay as they are.
static VOID check_read_only(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static UINT8 block[2048];
    static UINT8 later[2048];
    static CHAR16 label[] = L"Arctic ice";
    const CHAR16* own_name = (const CHAR16*)((const UINT8*)loaded->FilePath + 4);
    EFI_FILE_PROTOCOL* file = open(own_name, TO_READ, 0);
    const EFI_FILE_INFO* info = file ? information_of(file) : NULL;
    const UINT64 size = info ? info->FileSize : 0;

    const BOOLEAN whole = file && has(file, 0, (const UINT8*)"MZ", 2) && file->SetPosition(file, ~0ULL) == EFI_SUCCESS
        && file->GetPosition(file, &g_information[0]) == EFI_SUCCESS && g_information[0] == size && size != 0;

    check(
        whole && g_blocks->Media->BlockSize == sizeof(block) && g_blocks->Media->ReadOnly
            && g_blocks->Media->RemovableMedia,
        L"the program is on a medium with blocks of 2048 bytes that is only read, and its file is there"
    );

    g_blocks->ReadBlocks(g_blocks, g_blocks->Media->MediaId, 0, sizeof(block), block);

    const BOOLEAN refused = status_of(g_root, own_name, TO_WRITE, 0) == EFI_WRITE_PROTECTED
        && status_of(g_root, L"\\new.txt", TO_CREATE, 0) == EFI_WRITE_PROTECTED
        && status_of(g_root, L"\\new.txt", TO_READ, 0) == EFI_NOT_FOUND
        && ((SET_INFORMATION)g_root->SetInfo)(g_root, &g_label_id, sizeof(label), label) == EFI_WRITE_PROTECTED
        && g_blocks->WriteBlocks(g_blocks, g_blocks->Media->MediaId, 0, sizeof(block), later) == EFI_WRITE_PROTECTED;

    g_blocks->ReadBlocks(g_blocks, g_blocks->Media->MediaId, 0, sizeof(later), later);

    check(
        refused && same_bytes(block, later, sizeof(block)),
        L"no file is made or changed on it, by its name or by its blocks"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_volume_id, (VOID**)&volume);
    g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_block_id, (VOID**)&g_blocks);
    volume->OpenVolume(volume, &g_root);

    for (UINTN i = 0; i < sizeof(g_pattern); ++i)
    {
        g_pattern[i] = (UINT8)(i * 7 + i / 256 + 1);
    }

    if (loaded->LoadOptionsSize != 0)
    {
        // Leaves files behind for a reader of the disk.
        EFI_FILE_PROTOCOL* folder = open(L"\\left behind", TO_CREATE, EFI_FILE_DIRECTORY);
        EFI_FILE_PROTOCOL* file = open(L"\\left behind\\With a long name.txt", TO_CREATE, 0);

        check(
            folder && file && put(file, 0, g_pattern, FIRST_SIZE) == EFI_SUCCESS
                && put(file, 100000, "end", 3) == EFI_SUCCESS,
            L"files are left on the disk"
        );

        return;
    }

    if (volume_information()->ReadOnly)
    {
        check_read_only(loaded);
        return;
    }

    const UINT64 free_before = volume_information()->FreeSpace;
    EFI_FILE_PROTOCOL* file = check_writing();

    if (!file)
    {
        return;
    }

    check_sectors(file);
    check_sizes(file);
    check_names(file);
    check_directories(file);
    delete_folder();
    check_next_stage(image, loaded);
    check_volume(free_before);
}
