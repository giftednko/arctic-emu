#include "efi_checks.h"

// A machine with two disks beside the one it was started from: one with this program where a drive has its system, and
// an empty one of 8 MiB. The program puts a copy of the first onto the second and starts the machine again, which has
// to come from there. Then it takes the copy its partitions, and the machine has to come from its own disk once more.

#define EFI_VARIABLE_NON_VOLATILE 0x1U
#define COPIED_SIGNATURE          0xC0B1ED00U

enum
{
    SECTOR = 512,
    CHUNK = 0x10000,
    SIGNATURE = 0x1B8,
    OPTION = 7,
    RESET_COLD = 0,
    STORED = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,

    MEDIA = 4,
    HARD_DRIVE = 1,
    HARD_DRIVE_SIZE = 42,
};

#pragma pack(push, 1)

typedef struct
{
    UINT32 Attributes;
    UINT16 PathSize;
    CHAR16 Description[2];
    UINT8 Path[HARD_DRIVE_SIZE + 4];
} SHORT_OPTION;

#pragma pack(pop)

static EFI_GUID g_blocks_id = EFI_BLOCK_IO_PROTOCOL_GUID;
static EFI_GUID g_path_id = EFI_DEVICE_PATH_PROTOCOL_GUID;
static EFI_GUID g_volume_id = {0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_global = {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};
static EFI_GUID g_own = {0x5B1D7D52, 0x7F3A, 0x4C11, {0x9A, 0x3E, 0x20, 0x4C, 0x61, 0x72, 0x63, 0x01}};

static CHAR16 g_file_of_a_drive[] = L"\\EFI\\BOOT\\BOOTX64.EFI";
static CHAR16 g_mark[] = L"\\mark.txt";
static CHAR16 g_step[] = L"Step";
static CHAR16 g_order[] = L"BootOrder";
static CHAR16 g_current[] = L"BootCurrent";

static VOID* protocol_of(EFI_HANDLE handle, EFI_GUID* id)
{
    VOID* found = NULL;
    return g_system->BootServices->HandleProtocol(handle, id, &found) == EFI_SUCCESS ? found : NULL;
}

static VOID copy(VOID* to, const VOID* from, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        ((UINT8*)to)[i] = ((const UINT8*)from)[i];
    }
}

static UINTN length_of(const UINT8* node)
{
    return *(const UINT16*)(node + 2);
}

// The node of a SATA device in the path of a handle.
static const UINT8* drive_of(EFI_HANDLE handle)
{
    const UINT8* node = protocol_of(handle, &g_path_id);

    while (node != NULL && node[0] != 0x7F && !(node[0] == 3 && node[1] == 18))
    {
        node += length_of(node);
    }

    return node != NULL && node[0] == 3 ? node : NULL;
}

static UINTN port_of(EFI_HANDLE handle)
{
    const UINT8* drive = drive_of(handle);
    return drive != NULL ? *(const UINT16*)(drive + 4) : ~(UINTN)0;
}

// The number of handles with a protocol on a port, and the last of them. The whole disk has a path that ends with the
// drive.
static UINTN on_port(EFI_GUID* id, UINTN port, BOOLEAN whole, EFI_HANDLE* last)
{
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;
    UINTN found = 0;

    *last = NULL;
    g_system->BootServices->LocateHandleBuffer(ByProtocol, id, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        const UINT8* drive = drive_of(handles[i]);

        if (drive != NULL && port_of(handles[i]) == port && (drive[length_of(drive)] == 0x7F) == whole)
        {
            *last = handles[i];
            ++found;
        }
    }

    return found;
}

static EFI_FILE_PROTOCOL* volume_on(UINTN port)
{
    EFI_HANDLE handle;
    EFI_FILE_PROTOCOL* root = NULL;

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = on_port(&g_volume_id, port, FALSE, &handle) == 1
        ? protocol_of(handle, &g_volume_id)
        : NULL;

    return volume != NULL && volume->OpenVolume(volume, &root) == EFI_SUCCESS ? root : NULL;
}

static BOOLEAN has_file(UINTN port, const CHAR16* name)
{
    EFI_FILE_PROTOCOL* root = volume_on(port);
    EFI_FILE_PROTOCOL* file = NULL;
    const BOOLEAN there = root != NULL && root->Open(root, &file, name, EFI_FILE_MODE_READ, 0) == EFI_SUCCESS;

    if (there)
    {
        file->Close(file);
    }

    return there;
}

static UINT16 number_in(CHAR16* name, UINTN index)
{
    UINT16 numbers[8] = {0};
    UINTN size = sizeof(numbers);
    const EFI_STATUS status = g_system->RuntimeServices->GetVariable(name, &g_global, NULL, &size, numbers);

    return status == EFI_SUCCESS && index < size / 2 ? numbers[index] : 0xFFFF;
}

static VOID start_again(UINT8 step)
{
    g_system->RuntimeServices->SetVariable(g_step, &g_own, STORED, sizeof(step), &step);
    g_system->RuntimeServices->ResetSystem(RESET_COLD, EFI_SUCCESS, 0, NULL);
}

static VOID check_files(VOID)
{
    EFI_FILE_PROTOCOL* root = volume_on(1);
    EFI_FILE_PROTOCOL* file = NULL;
    UINTN size = 4;

    const BOOLEAN made = root != NULL && root->Open(root, &file, g_mark, 0x8000000000000003ULL, 0) == EFI_SUCCESS
        && file->Write(file, &size, "mark") == EFI_SUCCESS && file->Close(file) == EFI_SUCCESS;

    check(
        made && has_file(1, g_mark) && !has_file(0, g_mark) && has_file(1, g_file_of_a_drive) && volume_on(2) == NULL,
        L"a partition of the other disk has files of its own, and what is made there is on no other"
    );
}

static VOID check_loading(EFI_HANDLE image)
{
    enum
    {
        PATH_SIZE = 0x200,
    };

    static UINT8 path[PATH_SIZE];
    EFI_HANDLE partition;
    EFI_HANDLE loaded = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* told = NULL;
    static EFI_GUID loaded_id = EFI_LOADED_IMAGE_PROTOCOL_GUID;

    on_port(&g_volume_id, 1, FALSE, &partition);

    const UINT8* device = protocol_of(partition, &g_path_id);
    UINTN size = 0;

    while (device[size] != 0x7F)
    {
        size += length_of(device + size);
    }

    copy(path, device, size);
    path[size] = MEDIA;
    path[size + 1] = 4;
    *(UINT16*)(path + size + 2) = 4 + sizeof(g_file_of_a_drive);
    copy(path + size + 4, g_file_of_a_drive, sizeof(g_file_of_a_drive));
    copy(path + size + 4 + sizeof(g_file_of_a_drive), device + size, 4);

    const BOOLEAN is_loaded = g_system->BootServices->LoadImage(
                                  FALSE, image, (EFI_DEVICE_PATH_PROTOCOL*)path, NULL, 0, &loaded
                              )
        == EFI_SUCCESS;

    if (is_loaded)
    {
        told = protocol_of(loaded, &loaded_id);
    }

    check(
        told != NULL && told->DeviceHandle == partition && g_system->BootServices->UnloadImage(loaded) == EFI_SUCCESS,
        L"an image is loaded from there by its path"
    );

    // The option the firmware made of that drive is behind the one of the program.
    const UINT16 offered = number_in(g_order, 1);
    CHAR16 name[] = L"Boot0000";
    static UINT8 option[PATH_SIZE];
    UINTN option_size = sizeof(option);

    name[7] = (CHAR16)(L'0' + offered);

    const BOOLEAN there = offered < 10
        && g_system->RuntimeServices->GetVariable(name, &g_global, NULL, &option_size, option) == EFI_SUCCESS;

    check(
        there && number_in(g_order, 2) == 0xFFFF && option_size > size + 4
            && same_bytes(option + option_size - size - 4, device, size + 4),
        L"a drive that can start a machine is an option of the firmware, behind the others"
    );
}

static VOID install(VOID)
{
    EFI_HANDLE from_handle;
    EFI_HANDLE to_handle;

    on_port(&g_blocks_id, 1, TRUE, &from_handle);
    on_port(&g_blocks_id, 2, TRUE, &to_handle);

    EFI_BLOCK_IO_PROTOCOL* from = protocol_of(from_handle, &g_blocks_id);
    EFI_BLOCK_IO_PROTOCOL* to = protocol_of(to_handle, &g_blocks_id);
    UINT8* data = NULL;

    g_system->BootServices->AllocatePool(EfiLoaderData, CHUNK, (VOID**)&data);

    BOOLEAN copied = from->Media->LastBlock <= to->Media->LastBlock;

    for (UINT64 sector = 0; copied && sector <= from->Media->LastBlock; sector += CHUNK / SECTOR)
    {
        const UINT64 left = (from->Media->LastBlock + 1 - sector) * SECTOR;
        const UINTN size = left < CHUNK ? (UINTN)left : CHUNK;

        copied = from->ReadBlocks(from, from->Media->MediaId, sector, size, data) == EFI_SUCCESS;

        if (sector == 0)
        {
            *(UINT32*)(data + SIGNATURE) = COPIED_SIGNATURE;
        }

        copied = copied && to->WriteBlocks(to, to->Media->MediaId, sector, size, data) == EFI_SUCCESS;
    }

    g_system->BootServices->FreePool(data);

    // The option names the partition alone, by the signature of the copy, as an installer does; the file is left to the
    // firmware.
    static SHORT_OPTION option = {.Attributes = 1, .PathSize = HARD_DRIVE_SIZE + 4, .Description = {L'C', 0}};
    static const UINT16 order[3] = {OPTION, 0, 1};
    CHAR16 name[] = L"Boot0007";
    EFI_HANDLE partition;

    on_port(&g_volume_id, 1, FALSE, &partition);

    const UINT8* drive = drive_of(partition);
    copy(option.Path, drive + length_of(drive), HARD_DRIVE_SIZE + 4);
    *(UINT32*)(option.Path + 24) = COPIED_SIGNATURE;

    const BOOLEAN stored = option.Path[0] == MEDIA && option.Path[1] == HARD_DRIVE
        && g_system->RuntimeServices->SetVariable(name, &g_global, STORED, sizeof(option), &option) == EFI_SUCCESS
        && g_system->RuntimeServices->SetVariable(g_order, &g_global, STORED, sizeof(order), (VOID*)order)
            == EFI_SUCCESS;

    check(copied && stored && volume_on(2) == NULL, L"the disk is copied, and its copy is the first option");
}

static VOID take_partitions(VOID)
{
    static UINT8 nothing[SECTOR];
    EFI_HANDLE handle;

    on_port(&g_blocks_id, 2, TRUE, &handle);

    EFI_BLOCK_IO_PROTOCOL* disk = protocol_of(handle, &g_blocks_id);

    check(
        disk->WriteBlocks(disk, disk->Media->MediaId, 0, SECTOR, nothing) == EFI_SUCCESS && has_file(2, g_mark),
        L"a table that is gone counts from the next start on"
    );
}

static BOOLEAN have_the_same(UINTN port, UINTN other, UINT64 sector)
{
    static UINT64 data[2][CHUNK / 8];
    const UINTN ports[2] = {port, other};

    for (UINTN i = 0; i < 2; ++i)
    {
        EFI_HANDLE handle;
        on_port(&g_blocks_id, ports[i], TRUE, &handle);

        EFI_BLOCK_IO_PROTOCOL* disk = protocol_of(handle, &g_blocks_id);

        if (disk->ReadBlocks(disk, disk->Media->MediaId, sector, CHUNK, data[i]) != EFI_SUCCESS)
        {
            return FALSE;
        }
    }

    UINT64 differences = 0;

    for (UINTN i = 0; i < CHUNK / 8; ++i)
    {
        differences |= data[0][i] ^ data[1][i];
    }

    return differences == 0;
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    UINT8 step = 0;
    UINTN size = sizeof(step);
    EFI_HANDLE found;

    g_system->RuntimeServices->GetVariable(g_step, &g_own, NULL, &size, &step);

    if (step == 0)
    {
        check(
            port_of(loaded->DeviceHandle) == 0 && on_port(&g_blocks_id, 2, TRUE, &found) == 1
                && on_port(&g_blocks_id, 2, FALSE, &found) == 0,
            L"the program comes from the machine's own disk, and there is an empty one"
        );

        check_files();
        check_loading(image);
        install();
        start_again(1);
    }

    if (step == 1)
    {
        check(
            port_of(loaded->DeviceHandle) == 2 && number_in(g_current, 0) == OPTION,
            L"the machine starts from the copy, by the node of its partition"
        );

        check(
            on_port(&g_blocks_id, 2, FALSE, &found) == on_port(&g_blocks_id, 1, FALSE, &found) && has_file(2, g_mark)
                && has_file(1, g_mark) && !has_file(0, g_mark),
            L"the partitions that were written are there, with their files"
        );

        take_partitions();
        start_again(2);
    }

    check(port_of(loaded->DeviceHandle) == 0 && number_in(g_current, 0) == 0, L"what leads nowhere is passed over");

    check(
        on_port(&g_blocks_id, 2, TRUE, &found) == 1 && on_port(&g_blocks_id, 2, FALSE, &found) == 0
            && volume_on(2) == NULL,
        L"the disk is one without partitions again"
    );

    check(!have_the_same(1, 2, 0) && have_the_same(1, 2, 1), L"and the rest of it is as it was written");
}
