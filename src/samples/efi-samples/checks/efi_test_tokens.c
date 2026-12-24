#include "efi_checks.h"

// Requests to the disk and to files that tell an event of their end, and what the disk and its partition say of
// themselves.

enum
{
    SECTOR = 512,
};

typedef struct
{
    EFI_EVENT Event;
    EFI_STATUS Status;
    UINTN Size;
    VOID* Buffer;
} TOKEN;

typedef struct BLOCK_IO2 BLOCK_IO2;

struct BLOCK_IO2
{
    EFI_BLOCK_IO_MEDIA* Media;

    EFI_STATUS(EFIAPI* Reset)(BLOCK_IO2* This, BOOLEAN extended);

    EFI_STATUS(EFIAPI* ReadBlocksEx)(
        BLOCK_IO2* This,
        UINT32 media,
        UINT64 block,
        TOKEN* token,
        UINTN size,
        VOID* buffer
    );

    EFI_STATUS(EFIAPI* WriteBlocksEx)(
        BLOCK_IO2* This,
        UINT32 media,
        UINT64 block,
        TOKEN* token,
        UINTN size,
        VOID* buffer
    );

    EFI_STATUS(EFIAPI* FlushBlocksEx)(BLOCK_IO2* This, TOKEN* token);
};

typedef struct DISK_IO2 DISK_IO2;

struct DISK_IO2
{
    UINT64 Revision;

    EFI_STATUS(EFIAPI* Cancel)(DISK_IO2* This);
    EFI_STATUS(EFIAPI* ReadDiskEx)(DISK_IO2* This, UINT32 media, UINT64 offset, TOKEN* token, UINTN size, VOID* buffer);

    EFI_STATUS(EFIAPI* WriteDiskEx)(
        DISK_IO2* This,
        UINT32 media,
        UINT64 offset,
        TOKEN* token,
        UINTN size,
        VOID* buffer
    );

    EFI_STATUS(EFIAPI* FlushDiskEx)(DISK_IO2* This, TOKEN* token);
};

// The second revision of the file protocol goes on behind the first.
typedef struct
{
    EFI_FILE_PROTOCOL First;

    EFI_STATUS(EFIAPI* OpenEx)(VOID* This, VOID** file, CHAR16* name, UINT64 mode, UINT64 attributes, TOKEN* token);
    EFI_STATUS(EFIAPI* ReadEx)(VOID* This, TOKEN* token);
    EFI_STATUS(EFIAPI* WriteEx)(VOID* This, TOKEN* token);
    EFI_STATUS(EFIAPI* FlushEx)(VOID* This, TOKEN* token);
} FILE2;

typedef struct DISK_INFO DISK_INFO;

struct DISK_INFO
{
    EFI_GUID Interface;

    EFI_STATUS(EFIAPI* Inquiry)(DISK_INFO* This, VOID* data, UINT32* size);
    EFI_STATUS(EFIAPI* Identify)(DISK_INFO* This, VOID* data, UINT32* size);
    EFI_STATUS(EFIAPI* SenseData)(DISK_INFO* This, VOID* data, UINT32* size, UINT8* number);
    EFI_STATUS(EFIAPI* WhichIde)(DISK_INFO* This, UINT32* channel, UINT32* device);
};

static UINT8 g_first[2 * SECTOR];
static UINT8 g_second[2 * SECTOR];
static EFI_EVENT g_event;
static UINTN g_told;

static VOID EFIAPI on_end(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    ++*(UINTN*)context;
}

// A token whose event has not heard of the last request; the status is one no request ends with.
static TOKEN* fresh(TOKEN* token)
{
    token->Event = g_event;
    token->Status = 0x1234;
    g_told = 0;

    return token;
}

static BOOLEAN is_over(const TOKEN* token, EFI_STATUS status)
{
    return g_told == 1 && token->Status == status;
}

static VOID check_disk_tokens(EFI_BLOCK_IO_PROTOCOL* blocks, BLOCK_IO2* blocks2, DISK_IO2* bytes2)
{
    TOKEN token;
    const UINT32 media = blocks->Media->MediaId;
    const UINT64 last = blocks->Media->LastBlock;

    blocks->ReadBlocks(blocks, media, 0, 2 * SECTOR, g_first);

    const EFI_STATUS read = blocks2->ReadBlocksEx(blocks2, media, 0, fresh(&token), 2 * SECTOR, g_second);
    const BOOLEAN told = is_over(&token, EFI_SUCCESS) && same_bytes(g_first, g_second, 2 * SECTOR);

    g_system->BootServices->SetMem(g_second, sizeof(g_second), 0);

    const EFI_STATUS plain = blocks2->ReadBlocksEx(blocks2, media, 1, NULL, SECTOR, g_second);

    check(
        blocks2->Media == blocks->Media && read == EFI_SUCCESS && told && plain == EFI_SUCCESS
            && same_bytes(g_first + SECTOR, g_second, SECTOR),
        L"blocks are read with a token, whose event is told, and without one"
    );

    const EFI_STATUS beyond = blocks2->ReadBlocksEx(blocks2, media, last, fresh(&token), 2 * SECTOR, g_second);
    const BOOLEAN silent = g_told == 0;
    const EFI_STATUS other_media = blocks2->ReadBlocksEx(blocks2, media + 1, 0, fresh(&token), SECTOR, g_second);
    const EFI_STATUS uneven = blocks2->ReadBlocksEx(blocks2, media, 0, fresh(&token), SECTOR + 1, g_second);

    check(
        beyond == EFI_INVALID_PARAMETER && silent && other_media == EFI_MEDIA_CHANGED && uneven == EFI_BAD_BUFFER_SIZE
            && g_told == 0,
        L"a request that is wrong is refused at once, and its event hears nothing"
    );

    // The last block of the disk is that of the table of partitions' copy: it is changed, read back, and put right
    // again.
    blocks->ReadBlocks(blocks, media, last, SECTOR, g_first);
    g_system->BootServices->CopyMem(g_second, g_first, SECTOR);
    g_second[400] = 0x5A;

    const EFI_STATUS written = blocks2->WriteBlocksEx(blocks2, media, last, fresh(&token), SECTOR, g_second);
    const BOOLEAN told_of_write = is_over(&token, EFI_SUCCESS);
    UINT8 byte = 0;
    const EFI_STATUS one = bytes2->ReadDiskEx(bytes2, media, last * SECTOR + 400, fresh(&token), 1, &byte);
    const BOOLEAN told_of_byte = is_over(&token, EFI_SUCCESS) && byte == 0x5A;
    const EFI_STATUS back = bytes2->WriteDiskEx(bytes2, media, last * SECTOR + 400, fresh(&token), 1, g_first + 400);
    const BOOLEAN told_of_repair = is_over(&token, EFI_SUCCESS);

    blocks->ReadBlocks(blocks, media, last, SECTOR, g_second);

    check(
        written == EFI_SUCCESS && told_of_write && one == EFI_SUCCESS && told_of_byte && back == EFI_SUCCESS
            && told_of_repair && same_bytes(g_first, g_second, SECTOR),
        L"blocks and single bytes are written and read back in the same way"
    );

    const EFI_STATUS flushed = blocks2->FlushBlocksEx(blocks2, fresh(&token));
    const BOOLEAN told_of_flush = is_over(&token, EFI_SUCCESS);
    const EFI_STATUS flushed_bytes = bytes2->FlushDiskEx(bytes2, fresh(&token));

    check(
        bytes2->Revision == 0x20000 && flushed == EFI_SUCCESS && told_of_flush && flushed_bytes == EFI_SUCCESS
            && is_over(&token, EFI_SUCCESS) && bytes2->Cancel(bytes2) == EFI_SUCCESS
            && blocks2->Reset(blocks2, FALSE) == EFI_SUCCESS,
        L"and what was written is flushed"
    );
}

static VOID check_files(EFI_HANDLE device)
{
    static EFI_GUID file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    FILE2* file = NULL;
    TOKEN token;
    static UINT8 text[] = "told of its end";
    static UINT8 read_back[64];

    g_system->BootServices->HandleProtocol(device, &file_system, (VOID**)&volume);
    volume->OpenVolume(volume, &root);

    FILE2* top = (FILE2*)root;
    const EFI_STATUS opened = top->OpenEx(top, (VOID**)&file, L"tokens.txt", 0x8000000000000003ULL, 0, fresh(&token));

    check(
        root->Revision == 0x20000 && opened == EFI_SUCCESS && is_over(&token, EFI_SUCCESS) && file != NULL,
        L"a file is made and opened with a token"
    );

    if (opened != EFI_SUCCESS)
    {
        return;
    }

    fresh(&token);
    token.Size = sizeof(text);
    token.Buffer = text;

    const EFI_STATUS written = file->WriteEx(file, &token);
    const BOOLEAN told_of_write = is_over(&token, EFI_SUCCESS) && token.Size == sizeof(text);
    const EFI_STATUS flushed = file->FlushEx(file, fresh(&token));
    const BOOLEAN told_of_flush = is_over(&token, EFI_SUCCESS);

    file->First.SetPosition(&file->First, 0);
    fresh(&token);
    token.Size = sizeof(read_back);
    token.Buffer = read_back;

    const EFI_STATUS read = file->ReadEx(file, &token);

    check(
        written == EFI_SUCCESS && told_of_write && flushed == EFI_SUCCESS && told_of_flush && read == EFI_SUCCESS
            && is_over(&token, EFI_SUCCESS) && token.Size == sizeof(text) && same_bytes(text, read_back, sizeof(text)),
        L"it is written, flushed and read, and the token says how much"
    );

    ((EFI_STATUS(EFIAPI*)(VOID*))file->First.Delete)(file);

    const EFI_STATUS missing = top->OpenEx(top, (VOID**)&file, L"tokens.txt", 1, 0, fresh(&token));
    check(missing == EFI_NOT_FOUND && g_told == 0, L"a file that is not there is refused at once");
}

static VOID check_descriptions(EFI_HANDLE partition, EFI_HANDLE disk, EFI_BLOCK_IO_PROTOCOL* blocks)
{
    static EFI_GUID partition_info = {0x8CF2F62C, 0xBC9B, 0x4821, {0x80, 0x8D, 0xEC, 0x9E, 0xC4, 0x21, 0xA1, 0xA0}};
    static EFI_GUID disk_info = {0xD432A67F, 0x14DC, 0x484B, {0xB3, 0xBB, 0x3F, 0x02, 0x91, 0x84, 0x93, 0x27}};
    static EFI_GUID ahci = {0x9E498932, 0x4ABC, 0x45AF, {0xA3, 0x4D, 0x02, 0x47, 0x78, 0x7B, 0xE7, 0xC6}};
    static EFI_GUID system_partition = {0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT8* info = NULL;
    DISK_INFO* identity = NULL;
    const EFI_STATUS has_info = boot->HandleProtocol(partition, &partition_info, (VOID**)&info);

    blocks->ReadBlocks(blocks, blocks->Media->MediaId, 2, SECTOR, g_first);

    check(
        has_info == EFI_SUCCESS && *(const UINT32*)info == 0x1000 && *(const UINT32*)(info + 4) == 2 && info[8] == 1
            && same_bytes(info + 16, g_first, 128) && same_bytes(info + 16, &system_partition, 16),
        L"the partition says that it is the system's, and has its entry of the disk's table"
    );

    const EFI_STATUS has_identity = boot->HandleProtocol(disk, &disk_info, (VOID**)&identity);
    UINT32 size = 100;
    UINT32 channel = 9;
    UINT32 device = 9;
    const UINT16* words = (const UINT16*)g_second;
    const EFI_STATUS small = has_identity == EFI_SUCCESS ? identity->Identify(identity, g_second, &size) : EFI_ABORTED;
    const EFI_STATUS told = has_identity == EFI_SUCCESS ? identity->Identify(identity, g_second, &size) : EFI_ABORTED;

    check(
        small == EFI_BUFFER_TOO_SMALL && told == EFI_SUCCESS && size == 512
            && same_bytes(&identity->Interface, &ahci, sizeof(ahci))
            && *(const UINT64*)(words + 100) == blocks->Media->LastBlock + 1
            && identity->WhichIde(identity, &channel, &device) == EFI_SUCCESS && channel == 0
            && identity->Inquiry(identity, g_second, &size) == EFI_NOT_FOUND,
        L"the disk says what it is, how large, and where it is connected"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    static EFI_GUID block_io = EFI_BLOCK_IO_PROTOCOL_GUID;
    static EFI_GUID block_io2 = {0xA77B2472, 0xE282, 0x4E9F, {0xA2, 0x45, 0xC2, 0xC0, 0xE2, 0x7B, 0xBC, 0xC1}};
    static EFI_GUID disk_io2 = {0x151C8EAE, 0x7F2C, 0x472C, {0x9E, 0x54, 0x98, 0x28, 0x19, 0x4F, 0x6A, 0x88}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;
    EFI_HANDLE disk = NULL;
    EFI_BLOCK_IO_PROTOCOL* blocks = NULL;
    BLOCK_IO2* blocks2 = NULL;
    DISK_IO2* bytes2 = NULL;

    boot->CreateEvent(EVT_NOTIFY_SIGNAL, 8, on_end, &g_told, &g_event);
    boot->LocateHandleBuffer(ByProtocol, &block_io, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* candidate = NULL;

        if (boot->HandleProtocol(handles[i], &block_io, (VOID**)&candidate) == EFI_SUCCESS
            && !candidate->Media->LogicalPartition)
        {
            disk = handles[i];
            blocks = candidate;
        }
    }

    const BOOLEAN there = blocks != NULL && boot->HandleProtocol(disk, &block_io2, (VOID**)&blocks2) == EFI_SUCCESS
        && boot->HandleProtocol(disk, &disk_io2, (VOID**)&bytes2) == EFI_SUCCESS;

    check(there, L"the disk takes requests that tell an event of their end");

    if (there)
    {
        check_disk_tokens(blocks, blocks2, bytes2);
    }

    check_files(loaded->DeviceHandle);

    if (blocks != NULL)
    {
        check_descriptions(loaded->DeviceHandle, disk, blocks);
    }
}
