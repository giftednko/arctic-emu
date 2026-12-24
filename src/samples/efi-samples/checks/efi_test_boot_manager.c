#include "efi_checks.h"

// What a boot manager starts before the boot option, and what it does when one fails. The program writes a driver,
// which is the program itself as an image of another subsystem, and the variables that name what is to be started. With
// an option that begins with a dash it resets the machine then; the letter behind the dash says what the variables are
// to lead to. At the next start each option has its part of the program for its data, and each part puts a letter
// behind the others.

enum
{
    APPLICATION = 10,
    BOOT_DRIVER = 11,
    COLD = 0,
    ACTIVE = 1,
    RECONNECTS = 2,
    OF_APPLICATIONS = 0x100,
    // There while the boot services are, and at runtime
    VOLATILE = 6,
    STORED = 7,
    MOST_LETTERS = 32,
    ANSWER = 0x2A17,
    RECOVERY = 0x40,
};

#define CREATE          0x8000000000000000ULL
#define ALREADY_STARTED (EFI_ERROR_BIT | 20)

typedef UINT32(EFIAPI* QUESTION)(VOID);

static EFI_GUID g_variables = {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};
static EFI_GUID g_ready_to_boot = {0x7CE88FB3, 0x4BD7, 0x4679, {0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B}};
static EFI_GUID g_after_ready_to_boot = {0x3A2A00AD, 0x98B9, 0x4CDF, {0xA4, 0x78, 0x70, 0x27, 0x77, 0xF1, 0xC1, 0x0B}};
static EFI_GUID g_own = {0x5D0C2B71, 0x3E48, 0x4F0A, {0x9B, 0x16, 0x42, 0x7D, 0xE1, 0x08, 0xC3, 0x95}};

static UINTN letters_of(const CHAR16* text)
{
    UINTN letters = 0;

    while (text[letters] != 0)
    {
        ++letters;
    }

    return letters;
}

static UINTN read_story(CHAR16* story)
{
    UINTN size = MOST_LETTERS * sizeof(CHAR16);

    return g_system->RuntimeServices->GetVariable(L"Story", &g_own, NULL, &size, story) == EFI_SUCCESS
        ? size / sizeof(CHAR16)
        : 0;
}

static VOID tell(CHAR16 letter)
{
    CHAR16 story[MOST_LETTERS + 1];
    const UINTN length = read_story(story);

    story[length] = letter;
    g_system->RuntimeServices->SetVariable(L"Story", &g_own, VOLATILE, (length + 1) * sizeof(CHAR16), story);
}

static BOOLEAN story_is(const CHAR16* expected)
{
    CHAR16 story[MOST_LETTERS + 1];
    const UINTN length = read_story(story);

    return length == letters_of(expected) && same_bytes(story, expected, length * sizeof(CHAR16));
}

// The number of the boot option of this start, or -1.
static INT64 current_option(VOID)
{
    UINT16 number = 0;
    UINTN size = sizeof(number);

    return g_system->RuntimeServices->GetVariable(L"BootCurrent", &g_variables, NULL, &size, &number) == EFI_SUCCESS
        ? number
        : -1;
}

// --[ The driver
// ]------------------------------------------------------------------------------------------------------

static UINT32 EFIAPI answer(VOID)
{
    return ANSWER;
}

static EFI_STATUS EFIAPI supports(DRIVER_BINDING* self, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    VOID* interface = NULL;

    const EFI_STATUS status = ((OPEN)g_system->BootServices->OpenProtocol)(
        controller, &g_own, &interface, self->DriverBindingHandle, controller, BY_DRIVER
    );

    if (status == EFI_SUCCESS)
    {
        ((CLOSE)g_system->BootServices->CloseProtocol)(controller, &g_own, self->DriverBindingHandle, controller);
    }

    return status == ALREADY_STARTED || status == EFI_SUCCESS ? status : EFI_UNSUPPORTED;
}

static EFI_STATUS EFIAPI begins(DRIVER_BINDING* self, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    VOID* interface = NULL;

    tell(L'c');

    return ((OPEN)g_system->BootServices->OpenProtocol)(
        controller, &g_own, &interface, self->DriverBindingHandle, controller, BY_DRIVER
    );
}

static EFI_STATUS EFIAPI ends(DRIVER_BINDING* self, EFI_HANDLE controller, UINTN count, EFI_HANDLE* children)
{
    (VOID) count;
    (VOID) children;
    tell(L'e');

    return ((CLOSE)g_system->BootServices->CloseProtocol)(controller, &g_own, self->DriverBindingHandle, controller);
}

static VOID EFIAPI hears_of_boot(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    tell(*(const CHAR16*)context);
}

static VOID be_the_driver(EFI_HANDLE image)
{
    static DRIVER_BINDING binding = {supports, begins, ends, 1, NULL, NULL};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_HANDLE device = NULL;
    static CHAR16 letters[] = L"ra";
    EFI_EVENT events[2];

    binding.ImageHandle = image;
    binding.DriverBindingHandle = image;
    tell(L'D');

    check(
        current_option() == -1 && boot->InstallProtocolInterface(&device, &g_own, 0, (VOID*)answer) == EFI_SUCCESS
            && boot->InstallProtocolInterface(&image, &g_binding_id, 0, &binding) == EFI_SUCCESS
            && ((CONNECT)boot->ConnectController)(device, NULL, NULL, TRUE) == EFI_SUCCESS
            && boot->CreateEventEx(
                   EVT_NOTIFY_SIGNAL, TPL_CALLBACK, hears_of_boot, letters + 1, &g_after_ready_to_boot, events
               ) == EFI_SUCCESS
            && boot->CreateEventEx(
                   EVT_NOTIFY_SIGNAL, TPL_CALLBACK, hears_of_boot, letters, &g_ready_to_boot, events + 1
               ) == EFI_SUCCESS,
        L"a driver is started before there is a boot option"
    );
}

// --[ The options
// ]-----------------------------------------------------------------------------------------------------

static VOID write_option(
    const CHAR16* kind,
    UINT16 number,
    UINT32 attributes,
    EFI_DEVICE_PATH_PROTOCOL* path,
    const CHAR16* data
)
{
    static UINT8 option[1024];
    CHAR16 name[16];
    UINTN letters = letters_of(kind);

    g_system->BootServices->CopyMem(name, (VOID*)kind, letters * sizeof(CHAR16));

    for (int i = 3; i >= 0; --i)
    {
        name[letters++] = L"0123456789ABCDEF"[(number >> (4 * i)) & 0xF];
    }

    name[letters] = 0;

    const UINTN path_size = device_path_size(path) + 4;
    const UINTN data_size = (letters_of(data) + 1) * sizeof(CHAR16);
    UINTN at = 6;

    *(UINT32*)option = attributes;
    *(UINT16*)(option + 4) = (UINT16)path_size;
    g_system->BootServices->CopyMem(option + at, (VOID*)data, data_size);
    at += data_size;
    g_system->BootServices->CopyMem(option + at, path, path_size);
    at += path_size;
    g_system->BootServices->CopyMem(option + at, (VOID*)data, data_size);
    at += data_size;
    g_system->RuntimeServices->SetVariable(name, &g_variables, STORED, at, option);
}

// The program's own file under another name, as an image of a subsystem.
static BOOLEAN write_image(EFI_LOADED_IMAGE_PROTOCOL* loaded, const CHAR16* name, UINT16 subsystem)
{
    UINTN size = 0;
    UINT8* data = own_file_as(loaded, subsystem, &size);
    EFI_FILE_PROTOCOL* root = open_own_volume(loaded);
    EFI_FILE_PROTOCOL* file = NULL;
    const UINTN whole = size;

    return data != NULL && root != NULL
        && root->Open(root, &file, name, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | CREATE, 0) == EFI_SUCCESS
        && file->Write(file, &size, data) == EFI_SUCCESS && size == whole && file->Close(file) == EFI_SUCCESS
        && root->Close(root) == EFI_SUCCESS;
}

static BOOLEAN make_directory(EFI_LOADED_IMAGE_PROTOCOL* loaded, const CHAR16* name)
{
    EFI_FILE_PROTOCOL* root = open_own_volume(loaded);
    EFI_FILE_PROTOCOL* directory = NULL;

    return root != NULL
        && root->Open(root, &directory, name, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | CREATE, EFI_FILE_DIRECTORY)
        == EFI_SUCCESS
        && directory->Close(directory) == EFI_SUCCESS && root->Close(root) == EFI_SUCCESS;
}

// The nodes of a path from the one of its file on.
static EFI_DEVICE_PATH_PROTOCOL* file_of(EFI_DEVICE_PATH_PROTOCOL* path)
{
    while (path->Type != 4 || path->SubType != 4)
    {
        path = (EFI_DEVICE_PATH_PROTOCOL*)((UINT8*)path + path->Length[0] + (path->Length[1] << 8));
    }

    return path;
}

static VOID leave_a_recovery(EFI_LOADED_IMAGE_PROTOCOL* loaded, BOOLEAN asked_for)
{
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    UINT64 indications = RECOVERY;
    UINT64 supported = 0;
    UINTN size = sizeof(supported);

    check(
        make_directory(loaded, L"EFI") && make_directory(loaded, L"EFI\\BOOT")
            && write_image(loaded, L"EFI\\BOOT\\BOOTX64.EFI", APPLICATION),
        L"the drive gets a system of its own"
    );

    check(
        runtime->GetVariable(L"OsIndicationsSupported", &g_variables, NULL, &size, &supported) == EFI_SUCCESS
            && (supported & RECOVERY) != 0
            && (!asked_for
                || runtime->SetVariable(L"OsIndications", &g_variables, STORED, sizeof(indications), &indications)
                    == EFI_SUCCESS),
        L"the recovery can be asked for"
    );

    size = 0;

    check(
        runtime->GetVariable(L"PlatformRecovery0000", &g_variables, NULL, &size, NULL) == EFI_BUFFER_TOO_SMALL
            && runtime->SetVariable(L"PlatformRecovery0000", &g_variables, VOLATILE, sizeof(indications), &indications)
                == EFI_WRITE_PROTECTED,
        L"what the recovery is belongs to the firmware"
    );
}

static VOID leave_options(EFI_LOADED_IMAGE_PROTOCOL* loaded, CHAR16 way)
{
    static CHAR16 text[3][256];
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    EFI_DEVICE_PATH_PROTOCOL* driver = path_of_neighbour(loaded, L"driver.efi", text[0]);
    EFI_DEVICE_PATH_PROTOCOL* program = path_of_neighbour(loaded, L"efi-test-boot-manager.efi", text[1]);
    EFI_DEVICE_PATH_PROTOCOL* nothing = path_of_neighbour(loaded, L"nothing.efi", text[2]);
    UINT16 drivers[] = {2, 4, 1, 9};
    UINT16 preparations[] = {3};
    UINT16 options[] = {0x13, 0x14, 0x11, 0x10, 0x12};

    write_option(L"Driver", 1, ACTIVE | RECONNECTS, driver, L"driver");
    write_option(L"Driver", 2, 0, program, L"sleeps");
    write_option(L"Driver", 4, ACTIVE, program, L"broken");
    write_option(L"SysPrep", 3, ACTIVE, program, L"prepares");
    write_option(L"Boot", 0x10, ACTIVE, file_of(program), L"fails");
    write_option(L"Boot", 0x11, ACTIVE | OF_APPLICATIONS, program, L"sleeps");
    write_option(L"Boot", 0x12, ACTIVE, program, L"boots");
    write_option(L"Boot", 0x13, ACTIVE, nothing, L"nothing");

    // Without the option that boots, those are left that fail; with the first alone there is none that could be
    // started.
    const UINTN size = way == L'n'   ? sizeof(UINT16)
        : way == L'f' || way == L'r' ? sizeof(options) - sizeof(UINT16)
                                     : sizeof(options);

    check(
        write_image(loaded, L"driver.efi", BOOT_DRIVER)
            && runtime->SetVariable(L"DriverOrder", &g_variables, STORED, sizeof(drivers), drivers) == EFI_SUCCESS
            && runtime->SetVariable(L"SysPrepOrder", &g_variables, STORED, sizeof(preparations), preparations)
                == EFI_SUCCESS
            && runtime->SetVariable(L"BootOrder", &g_variables, STORED, size, options) == EFI_SUCCESS,
        L"the program leaves a driver and what is to be started"
    );

    if (way == L'r' || way == L'i')
    {
        leave_a_recovery(loaded, way == L'i');
    }
}

// The system of the drive, which no option has data for.
static VOID recover(VOID)
{
    UINT64 indications = RECOVERY;
    UINTN size = sizeof(indications);

    if (current_option() == -1)
    {
        check(
            story_is(L"xDcecPra")
                && g_system->RuntimeServices->GetVariable(L"OsIndications", &g_variables, NULL, &size, &indications)
                    == EFI_SUCCESS
                && indications == 0,
            L"the recovery comes in place of the boot options where it is asked for, once"
        );

        return;
    }

    check(
        story_is(L"xDcecPraraFra") && current_option() == 0x10, L"the recovery comes behind the last option that fails"
    );
}

static VOID look_for_driver(VOID)
{
    EFI_HANDLE devices[2];
    UINTN size = sizeof(devices);
    QUESTION question = NULL;

    enum
    {
        BY_PROTOCOL = 2,
    };

    check(
        g_system->BootServices->LocateHandle(BY_PROTOCOL, &g_own, NULL, &size, devices) == EFI_SUCCESS
            && size == sizeof(EFI_HANDLE)
            && g_system->BootServices->HandleProtocol(devices[0], &g_own, (VOID**)&question) == EFI_SUCCESS
            && question() == ANSWER,
        L"the driver is there for what comes behind it"
    );
}

// Long enough to save the machine in each part of the program.
static VOID pass_time(VOID)
{
    for (volatile UINTN i = 0; i < 3000; ++i)
    {
    }
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    const CHAR16 part = loaded->LoadOptionsSize != 0 ? *(const CHAR16*)loaded->LoadOptions : 0;

    pass_time();

    switch (part)
    {
    case L'd':
        be_the_driver(image);
        break;

    case L's':
        tell(L'S');
        break;

    case L'p':
        check(
            story_is(L"xDcec") && current_option() == -1,
            L"what prepares the system comes when the drivers have their devices"
        );

        tell(L'P');
        break;

    case L'f':
        check(
            story_is(L"xDcecPrara") && current_option() == 0x10,
            L"an option that leads nowhere is followed by the next one"
        );

        tell(L'F');
        g_system->BootServices->Exit(image, EFI_LOAD_ERROR, 0, NULL);
        break;

    case L'b':
        if (current_option() == -1)
        {
            tell(L'x');
            g_system->BootServices->Exit(image, EFI_LOAD_ERROR, 0, NULL);
        }

        check(story_is(L"xDcecPraraFra") && current_option() == 0x12, L"and so is one that fails");
        look_for_driver();
        break;

    case L'g':
        check(
            story_is(L"xDcecPra") && current_option() == 0,
            L"the image a machine is given is started behind them as well"
        );

        look_for_driver();
        break;

    case L'-':
        leave_options(loaded, ((const CHAR16*)loaded->LoadOptions)[1]);
        pass_time();
        g_system->RuntimeServices->ResetSystem(COLD, EFI_SUCCESS, 0, NULL);
        break;

    default:
        if (story_is(L""))
        {
            leave_options(loaded, 0);
        }
        else
        {
            recover();
        }
    }
}
