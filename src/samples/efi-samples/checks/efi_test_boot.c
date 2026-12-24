#include "efi_checks.h"

// The firmware's boot options and consoles, as a boot manager or a recovery tool walks them. With the option "leave"
// the program puts an entry of its own in the place of the firmware's, which has the option "again" for the program:
// the next start is by it. With the option "reset" it asks for a start by another entry, leaves something of each kind
// behind and resets the machine; as "after" it looks at what is still there and resets the machine once more, and that
// start is by the firmware's own entry.

static EFI_GUID g_variables = {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};
static EFI_GUID g_device_path = {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_text_input = {0x387477C1, 0x69C7, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_text_output = {0x387477C2, 0x69C7, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

enum
{
    IN_BOTH = 6,
    STORED = 7,
    ACTIVE = 1,
    PATH_SIZE_PLACE = 4,
    DESCRIPTION_PLACE = 6,
    MOST = 1024,
    COLD = 0,
};

#define CREATE 0x8000000000000000ULL

typedef struct
{
    UINT8 Data[MOST];
    UINTN Size;
    UINT32 Attributes;
} VALUE;

typedef struct
{
    const UINT8* Path;
    UINTN PathSize;
    const UINT8* Options;
    UINTN OptionsSize;
    UINTN Letters;
} OPTION;

static BOOLEAN read_variable(CHAR16* name, VALUE* value)
{
    value->Size = MOST;
    value->Attributes = 0;

    return g_system->RuntimeServices->GetVariable(name, &g_variables, &value->Attributes, &value->Size, value->Data)
        == EFI_SUCCESS;
}

static CHAR16* name_of(UINT16 number)
{
    static CHAR16 name[] = L"Boot0000";

    for (int i = 0; i < 4; ++i)
    {
        name[7 - i] = L"0123456789ABCDEF"[(number >> (4 * i)) & 0xF];
    }

    return name;
}

static BOOLEAN take_apart(const VALUE* value, OPTION* option)
{
    UINTN at = DESCRIPTION_PLACE;

    while (at + 2 <= value->Size && *(const CHAR16*)(value->Data + at) != 0)
    {
        at += sizeof(CHAR16);
    }

    option->Letters = (at - DESCRIPTION_PLACE) / sizeof(CHAR16);
    at += sizeof(CHAR16);
    option->Path = value->Data + at;
    option->PathSize = *(const UINT16*)(value->Data + PATH_SIZE_PLACE);

    if (at + option->PathSize > value->Size)
    {
        return FALSE;
    }

    option->Options = option->Path + option->PathSize;
    option->OptionsSize = value->Size - at - option->PathSize;

    return TRUE;
}

static UINTN nodes_size(const UINT8* path)
{
    UINTN size = 0;

    while (path[size] != 0x7F)
    {
        size += (UINTN)path[size + 2] | (UINTN)path[size + 3] << 8;
    }

    return size;
}

// The path of the device the image was started from with that of its file behind it.
static BOOLEAN leads_to(const OPTION* option, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    const UINT8* device = NULL;
    const UINT8* file = (const UINT8*)loaded->FilePath;

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_device_path, (VOID**)&device) != EFI_SUCCESS)
    {
        return FALSE;
    }

    const UINTN first = nodes_size(device);
    const UINTN second = nodes_size(file) + 4;

    return option->PathSize == first + second && same_bytes(option->Path, device, first)
        && same_bytes(option->Path + first, file, second);
}

static VOID check_console(CHAR16* name, CHAR16* all, EFI_GUID* protocol, const CHAR16* text)
{
    static VALUE used;
    static VALUE there;
    EFI_HANDLE device = NULL;
    VOID* interface = NULL;

    const BOOLEAN read = read_variable(name, &used) && read_variable(all, &there) && used.Attributes == STORED
        && there.Attributes == IN_BOTH && used.Size == there.Size && same_bytes(used.Data, there.Data, used.Size);

    EFI_DEVICE_PATH_PROTOCOL* path = (EFI_DEVICE_PATH_PROTOCOL*)used.Data;

    check(
        read && g_system->BootServices->LocateDevicePath(protocol, &path, &device) == EFI_SUCCESS && path->Type == 0x7F
            && g_system->BootServices->HandleProtocol(device, protocol, &interface) == EFI_SUCCESS && interface != NULL,
        text
    );
}

static BOOLEAN has_option(EFI_LOADED_IMAGE_PROTOCOL* loaded, const CHAR16* text)
{
    return loaded->LoadOptionsSize == 6 * sizeof(CHAR16) && same_bytes(loaded->LoadOptions, text, 6 * sizeof(CHAR16));
}

static VOID check_next_start(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static VALUE value;
    OPTION option;

    check(
        read_variable(L"BootCurrent", &value) && value.Size == 2 && *(UINT16*)value.Data == 0x1A7,
        L"the image is started by the option that leads to it"
    );

    check(
        read_variable(L"BootOrder", &value) && value.Size == 2 && *(UINT16*)value.Data == 0x1A7,
        L"the order of the options is as the last run left it"
    );

    check(
        read_variable(name_of(0x1A7), &value) && take_apart(&value, &option) && leads_to(&option, loaded)
            && !read_variable(name_of(0), &value),
        L"and so are the options"
    );
}

static EFI_FILE_PROTOCOL* open_note(EFI_LOADED_IMAGE_PROTOCOL* loaded, UINT64 mode)
{
    static EFI_GUID file_system = {0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* note = NULL;

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &file_system, (VOID**)&volume) == EFI_SUCCESS
        && volume->OpenVolume(volume, &root) == EFI_SUCCESS)
    {
        root->Open(root, &note, L"note.txt", mode, 0);
    }

    return note;
}

static UINT64 seconds_of_day(VOID)
{
    EFI_TIME now = {0};
    g_system->RuntimeServices->GetTime(&now, NULL);

    return now.Hour * 3600ull + now.Minute * 60 + now.Second;
}

typedef struct
{
    UINT64 Count;
    UINT64 Time;
} LEFT;

static VOID leave_and_reset(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static VALUE value;
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    UINT16 number = 0xBEE;
    LEFT left = {0};
    UINTN size = sizeof(number);
    EFI_FILE_PROTOCOL* note = open_note(loaded, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | CREATE);

    const BOOLEAN wrote = note != NULL && note->Write(note, &size, &number) == EFI_SUCCESS
        && note->Close(note) == EFI_SUCCESS;

    left.Time = seconds_of_day();
    g_system->BootServices->GetNextMonotonicCount(&left.Count);

    // The path of the entry begins with the partition, as systems write it.
    OPTION option = {0};

    read_variable(name_of(0), &value);
    take_apart(&value, &option);

    static UINT8 entry[MOST];
    UINTN skipped = 0;

    while (option.Path[skipped] != 4)
    {
        skipped += option.Path[skipped + 2];
    }

    const UINT16 path_size = (UINT16)(option.PathSize - skipped);

    *(UINT32*)entry = ACTIVE;
    *(UINT16*)(entry + PATH_SIZE_PLACE) = path_size;
    g_system->BootServices->CopyMem(entry + DESCRIPTION_PLACE, L"next", 5 * sizeof(CHAR16));

    UINTN at = DESCRIPTION_PLACE + 5 * sizeof(CHAR16);
    g_system->BootServices->CopyMem(entry + at, (VOID*)(option.Path + skipped), path_size);
    at += path_size;
    g_system->BootServices->CopyMem(entry + at, L"after", 6 * sizeof(CHAR16));
    at += 6 * sizeof(CHAR16);

    check(
        wrote && runtime->SetVariable(name_of(number), &g_variables, STORED, at, entry) == EFI_SUCCESS
            && runtime->SetVariable(L"BootNext", &g_variables, STORED, sizeof(number), &number) == EFI_SUCCESS
            && runtime->SetVariable(L"Left", &g_device_path, STORED, sizeof(left), &left) == EFI_SUCCESS
            && runtime->SetVariable(L"Gone", &g_device_path, IN_BOTH, sizeof(left), &left) == EFI_SUCCESS,
        L"the program leaves a file, variables and an entry for the next start"
    );

    runtime->ResetSystem(COLD, EFI_SUCCESS, 0, NULL);
}

static VOID check_after_reset(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static VALUE value;
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;

    check(
        read_variable(L"BootCurrent", &value) && *(UINT16*)value.Data == 0xBEE && !read_variable(L"BootNext", &value)
            && read_variable(L"BootOrder", &value) && value.Size == 2 && *(UINT16*)value.Data == 0,
        L"the start is by BootNext, which is for one start"
    );

    LEFT left = {0};
    UINTN size = sizeof(left);
    const EFI_STATUS stored = runtime->GetVariable(L"Left", &g_device_path, NULL, &size, &left);

    size = sizeof(left);

    LEFT gone;

    check(
        stored == EFI_SUCCESS && runtime->GetVariable(L"Gone", &g_device_path, NULL, &size, &gone) == EFI_NOT_FOUND,
        L"a variable that is not volatile outlives the reset, and one that is does not"
    );

    UINT64 count = 0;
    const UINT64 passed = (seconds_of_day() + 86400 - left.Time) % 86400;

    check(
        g_system->BootServices->GetNextMonotonicCount(&count) == EFI_SUCCESS && count >> 32 == (left.Count >> 32) + 1
            && passed < 60,
        L"the count that never goes back has a new high half, and the clock went on"
    );

    UINT16 word = 0;
    size = sizeof(word);

    EFI_FILE_PROTOCOL* note = open_note(loaded, EFI_FILE_MODE_READ);

    check(
        note != NULL && note->Read(note, &size, &word) == EFI_SUCCESS && size == sizeof(word) && word == 0xBEE,
        L"what was written to the disk is there"
    );

    __outbyte(0xCF9, 0x02);
    __outbyte(0xCF9, 0x06);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static VALUE order;
    static VALUE current;
    static VALUE value;
    OPTION option = {0};

    // A machine can be put away between two stretches of a run, and each start is to have a few of them.
    for (volatile UINT32 i = 0; i < 5000; ++i)
    {
    }

    if (has_option(loaded, L"again"))
    {
        check_next_start(loaded);
        return;
    }

    if (has_option(loaded, L"after"))
    {
        check_after_reset(loaded);
        return;
    }

    if (has_option(loaded, L"reset"))
    {
        leave_and_reset(loaded);
        return;
    }

    check(
        read_variable(L"BootOrder", &order) && order.Size == 2 && order.Attributes == STORED
            && read_variable(L"BootCurrent", &current) && current.Size == 2 && current.Attributes == IN_BOTH
            && same_bytes(order.Data, current.Data, 2),
        L"the order of the boot options has the one of this start"
    );

    const BOOLEAN whole = read_variable(name_of(*(UINT16*)current.Data), &value) && take_apart(&value, &option);

    check(
        whole && value.Attributes == STORED && *(UINT32*)value.Data == ACTIVE && option.Letters != 0
            && option.OptionsSize == 0 && leads_to(&option, loaded),
        L"the option is an active one with a name, and leads to this image"
    );

    EFI_HANDLE second = NULL;

    check(
        whole
            && g_system->BootServices->LoadImage(TRUE, image, (EFI_DEVICE_PATH_PROTOCOL*)option.Path, NULL, 0, &second)
                == EFI_SUCCESS
            && g_system->BootServices->UnloadImage(second) == EFI_SUCCESS,
        L"a boot manager loads the image by its option"
    );

    check_console(L"ConIn", L"ConInDev", &g_text_input, L"ConIn leads to a device that reads keys");
    check_console(L"ConOut", L"ConOutDev", &g_text_output, L"ConOut leads to a device that writes text");
    check_console(L"ErrOut", L"ErrOutDev", &g_text_output, L"and so does ErrOut");

    if (has_option(loaded, L"leave"))
    {
        UINT16 number = 0x1A7;

        g_system->BootServices->CopyMem(value.Data + value.Size, L"again", 6 * sizeof(CHAR16));
        value.Size += 6 * sizeof(CHAR16);

        check(
            g_system->RuntimeServices->SetVariable(name_of(number), &g_variables, STORED, value.Size, value.Data)
                    == EFI_SUCCESS
                && g_system->RuntimeServices->SetVariable(L"BootOrder", &g_variables, STORED, sizeof(number), &number)
                    == EFI_SUCCESS
                && g_system->RuntimeServices->SetVariable(name_of(0), &g_variables, STORED, 0, NULL) == EFI_SUCCESS,
            L"the program leaves an option of its own"
        );
    }
}
