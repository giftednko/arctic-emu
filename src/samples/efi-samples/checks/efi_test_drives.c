#include "efi_checks.h"
#include "efi_sata.h"

// A machine with four drives: the disk it was started from; on port 1 a disk with a boot record; on port 2 one that is empty; and on
// port 3 a CD that others start from. What the firmware says of them, and what the CD drive does with the packets a system sends it
// (Multi-Media Commands - 6).

typedef struct EFI_DISK_IO_PROTOCOL EFI_DISK_IO_PROTOCOL;

struct EFI_DISK_IO_PROTOCOL
{
    UINT64 Revision;
    EFI_STATUS(EFIAPI* ReadDisk)(EFI_DISK_IO_PROTOCOL* This, UINT32 MediaId, UINT64 Offset, UINTN Size, VOID* Buffer);
    EFI_STATUS(EFIAPI* WriteDisk)(EFI_DISK_IO_PROTOCOL* This, UINT32 MediaId, UINT64 Offset, UINTN Size, VOID* Buffer);
};

typedef struct EFI_DISK_INFO_PROTOCOL EFI_DISK_INFO_PROTOCOL;

struct EFI_DISK_INFO_PROTOCOL
{
    EFI_GUID Interface;
    VOID* Inquiry;
    EFI_STATUS(EFIAPI* Identify)(EFI_DISK_INFO_PROTOCOL* This, VOID* Data, UINT32* Size);
    VOID* SenseData;
    EFI_STATUS(EFIAPI* WhichIde)(EFI_DISK_INFO_PROTOCOL* This, UINT32* Channel, UINT32* Device);
};

enum
{
    DRIVES = 4,
    BLOCK = 2048,
    WRITE_DMA = 0x35,

    NOT_READY = 0x02,
    ILLEGAL_REQUEST = 0x05,
    UNIT_ATTENTION = 0x06,
};

typedef struct
{
    EFI_HANDLE handle;
    EFI_BLOCK_IO_PROTOCOL* blocks;
    // Of the last partition that was found, with the node of the path that says where it is.
    EFI_BLOCK_IO_PROTOCOL* partition;
    const UINT8* place;
    UINTN partitions;
} DRIVE;

static EFI_GUID g_blocks_id = EFI_BLOCK_IO_PROTOCOL_GUID;
static EFI_GUID g_path_id = EFI_DEVICE_PATH_PROTOCOL_GUID;
static DRIVE g_drives[DRIVES];
static UINT8* g_data;
static UINT8* g_other;

static VOID* protocol_of(EFI_HANDLE handle, EFI_GUID* id)
{
    VOID* found = NULL;
    return g_system->BootServices->HandleProtocol(handle, id, &found) == EFI_SUCCESS ? found : NULL;
}

static UINT32 big(const UINT8* bytes, UINTN size)
{
    UINT32 value = 0;
    for (UINTN i = 0; i < size; ++i)
    {
        value = value << 8 | bytes[i];
    }
    return value;
}

// Sorts what has blocks by the port in its path, which is the node of a SATA device, and by whether there is a node behind that.
static VOID find_drives(void)
{
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;
    g_system->BootServices->LocateHandleBuffer(ByProtocol, &g_blocks_id, NULL, &count, &handles);
    for (UINTN i = 0; i < count; ++i)
    {
        const UINT8* node = protocol_of(handles[i], &g_path_id);
        while (node != NULL && node[0] != 0x7F && !(node[0] == 3 && node[1] == 18))
        {
            node += *(const UINT16*)(node + 2);
        }
        const UINT16 port = node != NULL && node[0] == 3 ? *(const UINT16*)(node + 4) : DRIVES;
        if (port >= DRIVES)
        {
            continue;
        }
        const UINT8* behind = node + *(const UINT16*)(node + 2);
        if (behind[0] == 0x7F)
        {
            g_drives[port].handle = handles[i];
            g_drives[port].blocks = protocol_of(handles[i], &g_blocks_id);
        }
        else
        {
            g_drives[port].partition = protocol_of(handles[i], &g_blocks_id);
            g_drives[port].place = behind;
            ++g_drives[port].partitions;
        }
    }
}

static VOID check_devices(void)
{
    for (UINTN i = 0; i < DRIVES; ++i)
    {
        if (g_drives[i].blocks == NULL)
        {
            check(FALSE, L"every drive has a handle");
            return;
        }
    }
    const EFI_BLOCK_IO_MEDIA* disk = g_drives[1].blocks->Media;
    const EFI_BLOCK_IO_MEDIA* empty = g_drives[2].blocks->Media;
    const EFI_BLOCK_IO_MEDIA* cd = g_drives[3].blocks->Media;
    check(disk->BlockSize == 512 && !disk->ReadOnly && !disk->RemovableMedia && empty->BlockSize == 512 && empty->LastBlock == 0x3FFF &&
              !empty->ReadOnly && cd->BlockSize == BLOCK && cd->ReadOnly && cd->RemovableMedia && cd->MediaPresent && !cd->LogicalPartition,
          L"every drive has a handle: disks with sectors of 512 bytes, one of them of 8 MiB, and a CD with blocks of 2048, read-only");

    const UINT8* record = g_drives[1].place;
    const UINT8* image = g_drives[3].place;
    const EFI_BLOCK_IO_MEDIA* in_image = g_drives[3].partition != NULL ? g_drives[3].partition->Media : NULL;
    check(g_drives[0].partitions == 1 && g_drives[1].partitions == 2 && record[0] == 4 && record[1] == 1 && record[40] == 1 &&
              g_drives[2].partitions == 0 && g_drives[3].partitions == 1 && image[0] == 4 && image[1] == 2 &&
              *(const UINT64*)(image + 16) == in_image->LastBlock + 1 && in_image->BlockSize == BLOCK && in_image->LogicalPartition,
          L"their partitions have handles too: by a boot record, and by the boot catalog of the CD in blocks of the CD");
}

static VOID check_cd_blocks(void)
{
    static EFI_GUID bytes_id = {0xCE345171, 0xBA0B, 0x11D2, {0x8E, 0x4F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    EFI_BLOCK_IO_PROTOCOL* cd = g_drives[3].blocks;
    EFI_DISK_IO_PROTOCOL* bytes = protocol_of(g_drives[3].handle, &bytes_id);
    const UINT32 id = cd->Media->MediaId;
    const BOOLEAN read = cd->ReadBlocks(cd, id, 16, 2 * BLOCK, g_data) == EFI_SUCCESS && same_bytes(g_data + 1, "CD001", 5) &&
                         same_bytes(g_data + BLOCK + 7, "EL TORITO SPECIFICATION", 23);
    const BOOLEAN within = bytes != NULL && bytes->ReadDisk(bytes, id, 17 * BLOCK - 3, 40, g_other) == EFI_SUCCESS &&
                           same_bytes(g_other, g_data + BLOCK - 3, 40);
    const UINT32 catalog = *(const UINT32*)(g_data + BLOCK + 0x47);
    const BOOLEAN image = cd->ReadBlocks(cd, id, catalog, BLOCK, g_data) == EFI_SUCCESS &&
                          *(const UINT32*)(g_data + 96 + 8) == *(const UINT64*)(g_drives[3].place + 8) &&
                          g_drives[3].partition->ReadBlocks(g_drives[3].partition, id, 0, BLOCK, g_other) == EFI_SUCCESS &&
                          same_bytes(g_other + 3, "MSDOS5.0", 8);
    check(read && within && image && cd->ReadBlocks(cd, id, 16, 512, g_data) == EFI_BAD_BUFFER_SIZE &&
              cd->ReadBlocks(cd, id, cd->Media->LastBlock + 1, BLOCK, g_data) == EFI_INVALID_PARAMETER &&
              cd->WriteBlocks(cd, id, 16, BLOCK, g_data) == EFI_WRITE_PROTECTED,
          L"the CD is read by its blocks and by bytes, the image on it by its own, and nothing is written to it");
}

static VOID check_empty_disk(void)
{
    SATA_PORT port;
    EFI_BLOCK_IO_PROTOCOL* disk = g_drives[2].blocks;
    EFI_BLOCK_IO_PROTOCOL* first = g_drives[0].blocks;
    const UINT32 id = disk->Media->MediaId;
    const BOOLEAN empty =
        disk->ReadBlocks(disk, id, 0, 512, g_data) == EFI_SUCCESS && *(UINT64*)g_data == 0 && *(UINT64*)(g_data + 504) == 0;
    first->ReadBlocks(first, id, 5, 1024, g_other);

    g_system->BootServices->SetMem(g_data, 512, 0xC5);
    const BOOLEAN by_firmware = disk->WriteBlocks(disk, id, 5, 512, g_data) == EFI_SUCCESS;
    BOOLEAN by_controller = FALSE;
    if (sata_open(&port, 2))
    {
        g_system->BootServices->SetMem(g_data, 512, 0xC6);
        by_controller = sata_run((SATA_COMMAND){.code = WRITE_DMA, .count = 1, .address = 6, .data = g_data, .bytes = 512}) &&
                        sata_run((SATA_COMMAND){.code = READ_DMA_EXT, .count = 1, .address = 5, .data = g_data, .bytes = 512}) &&
                        g_data[0] == 0xC5 && g_data[511] == 0xC5;
        sata_close(&port);
    }
    const BOOLEAN both = disk->ReadBlocks(disk, id, 6, 512, g_data) == EFI_SUCCESS && g_data[0] == 0xC6 && g_data[511] == 0xC6;
    const BOOLEAN others = first->ReadBlocks(first, id, 5, 1024, g_data) == EFI_SUCCESS && same_bytes(g_data, g_other, 1024);
    check(empty && by_firmware && by_controller && both && others,
          L"what is written to the empty disk is there for the firmware and for the controller, and on no other disk");
}

static VOID check_information(void)
{
    static EFI_GUID id = {0xD432A67F, 0x14DC, 0x484B, {0xB3, 0xBB, 0x3F, 0x02, 0x91, 0x84, 0x93, 0x27}};
    EFI_DISK_INFO_PROTOCOL* disk = protocol_of(g_drives[2].handle, &id);
    EFI_DISK_INFO_PROTOCOL* cd = protocol_of(g_drives[3].handle, &id);
    UINT32 size = 512;
    UINT32 channel = 0;
    UINT32 device = 0;
    const BOOLEAN of_disk = disk != NULL && disk->Identify(disk, g_data, &size) == EFI_SUCCESS && *(UINT32*)(g_data + 200) == 0x4000 &&
                            disk->WhichIde(disk, &channel, &device) == EFI_SUCCESS && channel == 2;
    const BOOLEAN of_cd = cd != NULL && cd->Identify(cd, g_other, &size) == EFI_SUCCESS && *(UINT16*)g_other == 0x85C0 &&
                          cd->WhichIde(cd, &channel, &device) == EFI_SUCCESS && channel == 3;
    // The serial numbers, of which each drive has its own.
    check(of_disk && of_cd && !same_bytes(g_data + 20, g_other + 20, 20),
          L"the firmware tells what each drive says of itself, and its port");
}

static BOOLEAN give(const UINT8* packet, UINT32 bytes)
{
    // Every other time the drive announces the data in pieces of no more than 1024 bytes, and does not move it by itself.
    static BOOLEAN announced;
    announced = !announced;
    g_system->BootServices->SetMem(g_data, 4096, 0xEE);
    return sata_run((SATA_COMMAND){.code = PACKET,
                                   .features = announced ? 0 : 1,
                                   .address = announced ? 1024 << 8 : 0,
                                   .data = g_data,
                                   .bytes = bytes,
                                   .packet = packet});
}

// Why the last command failed, in the key and two bytes more; 0 where it did not. The register for errors has the key too.
static UINT32 reason(BOOLEAN succeeded)
{
    static const UINT8 request_sense[12] = {0x03, 0, 0, 0, 18};
    const UINT32 error = sata_error_of(succeeded);
    const BOOLEAN told = give(request_sense, 18) && g_data[0] == 0x70 && g_data[7] == 10;
    return told && error == (UINT32)g_data[2] << 4 ? (UINT32)g_data[2] << 16 | big(g_data + 12, 2) : ~0U;
}

static VOID check_kind(void)
{
    static const UINT8 inquiry[12] = {0x12, 0, 0, 0, 36};
    static const UINT8 serial_number[12] = {0x12, 1, 0x80, 0, 64};
    static const UINT8 unknown_page[12] = {0x12, 1, 0x99, 0, 64};
    const SATA_COMMAND as_disk = {.code = IDENTIFY, .data = g_data, .bytes = 512};
    const SATA_COMMAND as_cd = {.code = IDENTIFY_PACKET, .data = g_data, .bytes = 512};
    const BOOLEAN no_disk = g_port[SIGNATURE] == 0xEB140101 && sata_error_of(sata_run(as_disk)) == ABORTED;
    UINT8 sum = 0;
    const BOOLEAN identified = sata_run(as_cd) && *(UINT16*)g_data == 0x85C0;
    for (UINTN i = 0; i < 512; ++i)
    {
        sum = (UINT8)(sum + g_data[i]);
    }
    const BOOLEAN asked =
        give(inquiry, 36) && g_data[0] == 5 && g_data[1] == 0x80 && g_data[4] == 31 && same_bytes(g_data + 8, "ARCTIC  ", 8);
    const BOOLEAN numbered = give(serial_number, 64) && g_data[1] == 0x80 && g_data[3] == 20 && same_bytes(g_data + 4, "ARCTIC", 6) &&
                             *(UINT32*)(g_sata_memory + 4) == 24;
    check(no_disk && identified && sum == 0 && asked && numbered && reason(give(unknown_page, 64)) == 0x052400,
          L"the CD drive is none for the commands of a disk, and says what it is by those of its own");
}

static VOID check_reading(void)
{
    static const UINT8 ready[12] = {0x00};
    static const UINT8 capacity[12] = {0x25};
    static const UINT8 read_10[12] = {0x28, 0, 0, 0, 0, 16, 0, 0, 2};
    static const UINT8 read_12[12] = {0xA8, 0, 0, 0, 0, 17, 0, 0, 0, 1};
    static const UINT8 behind[12] = {0x28, 0, 0x7F, 0, 0, 0, 0, 0, 1};
    static const UINT8 unknown[12] = {0xF7};
    EFI_BLOCK_IO_PROTOCOL* cd = g_drives[3].blocks;
    cd->ReadBlocks(cd, cd->Media->MediaId, 16, 2 * BLOCK, g_other);
    const BOOLEAN sized = give(ready, 0) && give(capacity, 8) && big(g_data, 4) == cd->Media->LastBlock && big(g_data + 4, 4) == BLOCK;
    const BOOLEAN read = give(read_10, 2 * BLOCK) && same_bytes(g_data, g_other, 2 * BLOCK) && give(read_10, 2 * BLOCK) &&
                         same_bytes(g_data, g_other, 2 * BLOCK) && give(read_12, BLOCK) && same_bytes(g_data, g_other + BLOCK, BLOCK);
    check(sized && read && reason(give(behind, BLOCK)) == 0x052100 && reason(give(unknown, 0)) == 0x052000 && reason(give(ready, 0)) == 0,
          L"it reads the blocks the firmware reads, moved by itself or in pieces, and says why it does not read others");
}

static VOID check_description(void)
{
    static const UINT8 contents[12] = {0x43, 0, 0, 0, 0, 0, 0, 0, 20};
    static const UINT8 contents_by_time[12] = {0x43, 2, 0, 0, 0, 0, 0, 0, 20};
    static const UINT8 features[12] = {0x46, 0, 0, 0, 0, 0, 0, 1, 0};
    static const UINT8 modes[12] = {0x5A, 0, 0x2A, 0, 0, 0, 0, 0, 64};
    static const UINT8 structure[12] = {0xAD, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x04};
    static const UINT8 disc[12] = {0x51, 0, 0, 0, 0, 0, 0, 0, 34};
    const UINT32 blocks = (UINT32)g_drives[3].blocks->Media->LastBlock + 1;
    const BOOLEAN listed = give(contents, 20) && big(g_data, 2) == 18 && g_data[5] == 0x14 && g_data[6] == 1 && big(g_data + 8, 4) == 0 &&
                           g_data[14] == 0xAA && big(g_data + 16, 4) == blocks;
    // Two seconds are in front of the first block.
    const BOOLEAN timed =
        give(contents_by_time, 20) && big(g_data + 8, 4) == 0x000200 && (g_data[17] * 60U + g_data[18]) * 75 + g_data[19] == blocks + 150;
    const BOOLEAN able = give(features, 256) && big(g_data + 6, 2) == 0x0010 && big(g_data, 4) + 4 == *(UINT32*)(g_sata_memory + 4) &&
                         big(g_data + 8, 2) == 0 && g_data[14] == 1;
    const BOOLEAN set = give(modes, 64) && g_data[8] == 0x2A && (g_data[14] & 0x29) == 0x29;
    const BOOLEAN pressed = give(structure, BLOCK + 4) && big(g_data, 2) == BLOCK + 2 && big(g_data + 8, 4) == 0x030000 &&
                            big(g_data + 12, 4) == 0x030000 + blocks - 1;
    check(listed && timed && able && set && pressed && give(disc, 34) && (g_data[2] & 0xF) == 0x0E,
          L"it describes the medium, one track of data on a DVD, and what it can do itself");
}

static VOID check_tray(void)
{
    static const UINT8 ready[12] = {0x00};
    static const UINT8 lock[12] = {0x1E, 0, 0, 0, 1};
    static const UINT8 unlock[12] = {0x1E};
    static const UINT8 eject[12] = {0x1B, 0, 0, 0, 2};
    static const UINT8 load[12] = {0x1B, 0, 0, 0, 3};
    static const UINT8 events[12] = {0x4A, 1, 0, 0, 0x10, 0, 0, 0, 8};
    const BOOLEAN held = give(lock, 0) && reason(give(eject, 0)) == 0x055302 && give(ready, 0);
    const BOOLEAN quiet = give(events, 8) && g_data[2] == 4 && g_data[4] == 0 && g_data[5] == 2;
    const BOOLEAN opened =
        give(unlock, 0) && give(eject, 0) && reason(give(ready, 0)) == 0x023A00 && give(events, 8) && g_data[4] == 3 && g_data[5] == 1;
    const BOOLEAN closed = give(load, 0) && give(events, 8) && g_data[4] == 2 && g_data[5] == 2 && reason(give(ready, 0)) == 0x062800;
    check(held && quiet && opened && closed && give(ready, 0),
          L"its tray opens when it is not locked, and whoever asks learns that the medium is gone and that it is another one then");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;
    EFI_PHYSICAL_ADDRESS pages = 0xFFFFFFFF;
    g_system->BootServices->AllocatePages(AllocateMaxAddress, EfiBootServicesData, 4, &pages);
    g_data = (UINT8*)pages;
    g_other = g_data + 0x2000;
    find_drives();
    check_devices();
    check_cd_blocks();
    check_empty_disk();
    check_information();

    SATA_PORT port;
    if (!sata_open(&port, 3))
    {
        check(FALSE, L"memory for the controller");
        return;
    }
    check_kind();
    check_reading();
    check_description();
    check_tray();
    sata_close(&port);
    g_system->BootServices->FreePages(pages, 4);
}
