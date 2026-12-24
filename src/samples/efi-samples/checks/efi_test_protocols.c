#include "efi_checks.h"

// The protocols of the firmware that are no device: device paths and their texts, the processors, random numbers,
// names, and what the display and the partition tell of themselves.

typedef struct
{
    UINTN(EFIAPI* GetDevicePathSize)(const UINT8* path);
    UINT8*(EFIAPI* DuplicateDevicePath)(const UINT8* path);
    UINT8*(EFIAPI* AppendDevicePath)(const UINT8* first, const UINT8* second);
    UINT8*(EFIAPI* AppendDeviceNode)(const UINT8* path, const UINT8* node);
    UINT8*(EFIAPI* AppendDevicePathInstance)(const UINT8* path, const UINT8* instance);
    UINT8*(EFIAPI* GetNextDevicePathInstance)(const UINT8** path, UINTN* size);
    BOOLEAN(EFIAPI* IsDevicePathMultiInstance)(const UINT8* path);
    UINT8*(EFIAPI* CreateDeviceNode)(UINT8 type, UINT8 subtype, UINT16 length);
} PATH_UTILITIES;

typedef struct
{
    CHAR16*(EFIAPI* ConvertDeviceNodeToText)(const UINT8* node, BOOLEAN display, BOOLEAN shortcuts);
    CHAR16*(EFIAPI* ConvertDevicePathToText)(const UINT8* path, BOOLEAN display, BOOLEAN shortcuts);
} TO_TEXT;

typedef struct
{
    UINT8*(EFIAPI* ConvertTextToDeviceNode)(const CHAR16* text);
    UINT8*(EFIAPI* ConvertTextToDevicePath)(const CHAR16* text);
} FROM_TEXT;

typedef struct
{
    EFI_STATUS(EFIAPI* GetNumberOfProcessors)(VOID* This, UINTN* all, UINTN* enabled);
    EFI_STATUS(EFIAPI* GetProcessorInfo)(VOID* This, UINTN number, UINT32* information);

    EFI_STATUS(EFIAPI* StartupAllAPs)(
        VOID* This,
        VOID* procedure,
        BOOLEAN single,
        EFI_EVENT event,
        UINTN timeout,
        VOID* argument,
        UINTN** failed
    );

    EFI_STATUS(EFIAPI* StartupThisAP)(
        VOID* This,
        VOID* procedure,
        UINTN number,
        EFI_EVENT event,
        UINTN timeout,
        VOID* argument,
        BOOLEAN* done
    );

    EFI_STATUS(EFIAPI* SwitchBSP)(VOID* This, UINTN number, BOOLEAN enable);
    EFI_STATUS(EFIAPI* EnableDisableAP)(VOID* This, UINTN number, BOOLEAN enable, UINT32* health);
    EFI_STATUS(EFIAPI* WhoAmI)(VOID* This, UINTN* number);
} PROCESSORS;

typedef struct
{
    EFI_STATUS(EFIAPI* GetInfo)(VOID* This, UINTN* size, EFI_GUID* list);
    EFI_STATUS(EFIAPI* GetRNG)(VOID* This, const EFI_GUID* algorithm, UINTN length, UINT8* value);
} RANDOM_NUMBERS;

typedef struct
{
    long long(EFIAPI* StriColl)(VOID* This, const CHAR16* a, const CHAR16* b);
    BOOLEAN(EFIAPI* MetaiMatch)(VOID* This, const CHAR16* text, const CHAR16* pattern);
    VOID(EFIAPI* StrLwr)(VOID* This, CHAR16* text);
    VOID(EFIAPI* StrUpr)(VOID* This, CHAR16* text);
    VOID(EFIAPI* FatToStr)(VOID* This, UINTN size, const UINT8* fat, CHAR16* text);
    BOOLEAN(EFIAPI* StrToFat)(VOID* This, const CHAR16* text, UINTN size, UINT8* fat);

    const UINT8* SupportedLanguages;
} NAMES;

typedef struct
{
    UINT32 SizeOfEdid;
    const UINT8* Edid;
} DISPLAY_IDENTITY;

static BOOLEAN is_text(const CHAR16* a, const CHAR16* b)
{
    for (; a != NULL && *a != 0 && *a == *b; ++a, ++b)
    {
    }

    return a != NULL && *a == *b;
}

static VOID* protocol(UINT32 first, UINT16 second, UINT16 third, const UINT8* rest)
{
    EFI_GUID id = {first, second, third, {0}};
    VOID* found = NULL;

    g_system->BootServices->CopyMem(id.Data4, (VOID*)rest, 8);

    return g_system->BootServices->LocateProtocol(&id, NULL, &found) == EFI_SUCCESS ? found : NULL;
}

static VOID check_texts(const PATH_UTILITIES* paths, const TO_TEXT* to_text, const FROM_TEXT* from_text)
{
    // Every line stands for itself: its path has the same text again.
    static const CHAR16* const lines[] = {
        L"PciRoot(0x0)/Pci(0x1F,0x2)/Sata(0x0,0xFFFF,0x0)/HD(1,GPT,01234567-89AB-CDEF-0123-456789ABCDEF,0x800,0x32000)/"
        L"\\EFI\\BOOT\\BOOTX64.EFI",
        L"PcieRoot(0x1)/Pci(0x1C,0x4)/Pci(0x0,0x0)/NVMe(0x1,00-25-38-B1-21-00-4A-7F)/HD(2,MBR,0xDEADBEEF,0x3F,0x1000)",
        L"PciRoot(0x0)/Pci(0x14,0x0)/USB(0x3,0x0)/CDROM(0x1,0x40,0x800)",
        L"PciRoot(0x0)/Pci(0x1,0x0)/Pci(0x0,0x0)/MAC(001122AABBCC,0x1)",
        L"VenHw(01234567-89AB-CDEF-0123-456789ABCDEF,0102ff)/VenMedia(89ABCDEF-0123-4567-89AB-CDEF01234567)",
        L"MemoryMapped(0xB,0x100000,0x1FFFFF)/FvFile(01234567-89AB-CDEF-0123-456789ABCDEF)",
        L"Acpi(PNP0C0F,0x2)/Acpi(0x12345678,0x0)/AcpiAdr(0x80010100,0x80010200)/Ata(Secondary,Slave,0x0)/Scsi(0x1,0x2)",
        L"Msg(200,0a0b)/MediaPath(99)/Path(9,7,ff)/Uri(http://a.example/b,c)",
        L"PciRoot(0x0)/Pci(0x1,0x0),PciRoot(0x0)/Pci(0x2,0x0)",
        L"Serial(0x0)/Uart(115200,8,N,1)/VenUtf8(),Serial(0x1)/Uart(DEFAULT,5,E,1.5)/VenPcAnsi(),Uart(300,7,S,2)/"
        L"VenVt100Plus()",
    };

    BOOLEAN same = TRUE;

    for (UINTN i = 0; i < sizeof(lines) / sizeof(lines[0]); ++i)
    {
        const UINT8* path = from_text->ConvertTextToDevicePath(lines[i]);
        const CHAR16* text = to_text->ConvertDevicePathToText(path, FALSE, FALSE);

        // The case of the digits in a number is the only thing that may differ.
        CHAR16 mine[200];
        CHAR16 theirs[200];
        UINTN k = 0;

        for (; text != NULL && k < 199 && (text[k] != 0 || lines[i][k] != 0); ++k)
        {
            mine[k] = (CHAR16)(text[k] | 0x20);
            theirs[k] = (CHAR16)(lines[i][k] | 0x20);
        }

        mine[k] = 0;
        theirs[k] = 0;

        if (k == 0 || !is_text(mine, theirs))
        {
            same = FALSE;

            print(L"  ");
            print(text != NULL ? text : L"no text");
            print(L"\r\n");
        }
    }

    check(same, L"a device path goes to its text and back");

    static const UINT8 sata[] = {3, 18, 10, 0, 1, 0, 0xFF, 0xFF, 0, 0, 0x7F, 0xFF, 4, 0};
    static const UINT8 uart[] = {3, 14, 19, 0, 0, 0, 0, 0, 0x80, 0x25, 0, 0, 0, 0, 0, 0, 7, 2, 3};

    static const UINT8 terminal[] = {3,    10,   20,   0,    0x65, 0x60, 0xA6, 0xDF, 0x19, 0xB4,
                                     0xD3, 0x11, 0x9A, 0x2D, 0,    0x90, 0x27, 0x3F, 0xC1, 0x4D};

    static const UINT8 disk[] = {2, 1, 12, 0, 0xD0, 0x41, 3, 0x0A, 0, 0, 0, 0, 1, 1, 6, 0, 2, 0x1F, 0x7F, 0xFF, 4, 0};
    const UINT8* made = from_text->ConvertTextToDevicePath(L"PciRoot(0x0)/Pci(0x1F,0x2)");
    const UINT8* node = from_text->ConvertTextToDeviceNode(L"Sata(1,65535,0)");

    check(
        made != NULL && same_bytes(made, disk, sizeof(disk)) && node != NULL && same_bytes(node, sata, 10)
            && same_bytes(from_text->ConvertTextToDeviceNode(L"Uart(9600,7,E,2)"), uart, sizeof(uart))
            && same_bytes(from_text->ConvertTextToDeviceNode(L"VenVt100()"), terminal, sizeof(terminal))
            && is_text(to_text->ConvertDeviceNodeToText(sata, FALSE, FALSE), L"Sata(0x1,0xFFFF,0x0)") == FALSE
            && is_text(to_text->ConvertDeviceNodeToText(sata, FALSE, FALSE), L"Sata(0x1,0xffff,0x0)"),
        L"the bytes are those of the specification"
    );

    const UINT8* appended = paths->AppendDeviceNode(disk, sata);
    const UINT8* joined = paths->AppendDevicePath(disk, sata);

    check(
        paths->GetDevicePathSize(disk) == sizeof(disk) && paths->GetDevicePathSize(NULL) == 0
            && paths->GetDevicePathSize(appended) == sizeof(disk) + 10
            && same_bytes(appended, joined, sizeof(disk) + 10)
            && same_bytes(appended + sizeof(disk) - 4, sata, sizeof(sata))
            && same_bytes(paths->DuplicateDevicePath(disk), disk, sizeof(disk))
            && paths->DuplicateDevicePath(NULL) == NULL
            && paths->GetDevicePathSize(paths->AppendDevicePath(NULL, NULL)) == 4,
        L"paths are put together from paths and nodes"
    );

    const UINT8* two = paths->AppendDevicePathInstance(disk, sata);
    const UINT8* rest = two;
    UINTN first_size = 0;
    UINTN second_size = 0;
    const UINT8* first = paths->GetNextDevicePathInstance(&rest, &first_size);
    const UINT8* second = paths->GetNextDevicePathInstance(&rest, &second_size);

    check(
        paths->IsDevicePathMultiInstance(two) && !paths->IsDevicePathMultiInstance(disk) && first_size == sizeof(disk)
            && same_bytes(first, disk, sizeof(disk)) && second_size == sizeof(sata)
            && same_bytes(second, sata, sizeof(sata)) && rest == NULL
            && paths->GetNextDevicePathInstance(&rest, NULL) == NULL,
        L"the instances of a path come one by one"
    );

    const UINT8* empty = paths->CreateDeviceNode(4, 9, 6);

    check(
        empty != NULL && empty[0] == 4 && empty[1] == 9 && empty[2] == 6 && empty[3] == 0 && empty[4] == 0
            && empty[5] == 0 && paths->CreateDeviceNode(4, 9, 3) == NULL,
        L"a node is made with its header and nothing in it"
    );
}

static VOID check_processors(PROCESSORS* processors)
{
    UINTN all = 0;
    UINTN enabled = 0;
    UINTN own = 9;
    UINT32 information[12] = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
    UINTN* failed = &all;
    const EFI_STATUS counted = processors->GetNumberOfProcessors(processors, &all, &enabled);
    const EFI_STATUS told = processors->GetProcessorInfo(processors, 0, information);

    check(
        counted == EFI_SUCCESS && all == 1 && enabled == 1 && processors->WhoAmI(processors, &own) == EFI_SUCCESS
            && own == 0 && told == EFI_SUCCESS && information[0] == 0 && information[1] == 0 && information[2] == 7
            && information[6] == 9,
        L"there is one processor, which started the machine"
    );

    check(
        processors->GetProcessorInfo(processors, 1, information) == EFI_NOT_FOUND
            && processors->StartupAllAPs(processors, (VOID*)check_processors, FALSE, NULL, 0, NULL, &failed)
                == (EFI_ERROR_BIT | 19)
            && failed == NULL
            && processors->StartupThisAP(processors, (VOID*)check_processors, 0, NULL, 0, NULL, NULL)
                == EFI_INVALID_PARAMETER
            && processors->StartupThisAP(processors, (VOID*)check_processors, 1, NULL, 0, NULL, NULL) == EFI_NOT_FOUND
            && processors->SwitchBSP(processors, 0, TRUE) == EFI_INVALID_PARAMETER
            && processors->EnableDisableAP(processors, 1, TRUE, NULL) == EFI_NOT_FOUND,
        L"and no other one to start"
    );
}

static VOID check_random(RANDOM_NUMBERS* random)
{
    static const EFI_GUID raw = {0xE43176D7, 0xB6E8, 0x4827, {0xB7, 0x84, 0x7F, 0xFD, 0xC4, 0xB6, 0x85, 0x61}};
    static const EFI_GUID unknown = {0xE43176D7, 0xB6E8, 0x4827, {0xB7, 0x84, 0x7F, 0xFD, 0xC4, 0xB6, 0x85, 0x62}};
    EFI_GUID list[4];
    UINTN size = 0;
    const EFI_STATUS small = random->GetInfo(random, &size, list);
    const UINTN needed = size;

    size = sizeof(list);

    const EFI_STATUS listed = random->GetInfo(random, &size, list);
    BOOLEAN has_raw = FALSE;

    for (UINTN i = 0; i < size / sizeof(EFI_GUID); ++i)
    {
        has_raw = has_raw || same_bytes(&list[i], &raw, sizeof(raw));
    }

    UINT8 one[41];
    UINT8 other[41];

    g_system->BootServices->SetMem(one, sizeof(one), 0);
    g_system->BootServices->SetMem(other, sizeof(other), 0);

    const EFI_STATUS got = random->GetRNG(random, NULL, 40, one);
    const EFI_STATUS got_raw = random->GetRNG(random, &raw, 40, other);

    check(
        small == EFI_BUFFER_TOO_SMALL && needed == size && listed == EFI_SUCCESS && has_raw && got == EFI_SUCCESS
            && got_raw == EFI_SUCCESS && !same_bytes(one, other, 40) && !same_bytes(one, one + 20, 20) && one[40] == 0
            && other[40] == 0,
        L"random numbers differ, and are as many as were asked for"
    );

    check(
        random->GetRNG(random, &unknown, 40, one) == EFI_UNSUPPORTED
            && random->GetRNG(random, NULL, 0, one) == EFI_INVALID_PARAMETER
            && random->GetRNG(random, NULL, 40, NULL) == EFI_INVALID_PARAMETER,
        L"and not every wish for them can be met"
    );
}

static VOID check_names(NAMES* names)
{
    CHAR16 text[16] = L"B\u00E9ta-9";
    names->StrUpr(names, text);

    const BOOLEAN up = is_text(text, L"B\u00C9TA-9");

    names->StrLwr(names, text);

    check(up && is_text(text, L"b\u00E9ta-9"), L"letters are made capitals and small again");

    check(
        names->StriColl(names, L"Boot", L"bOOT") == 0 && names->StriColl(names, L"a", L"B") < 0
            && names->StriColl(names, L"ab", L"A") > 0,
        L"names are compared without their case"
    );

    check(
        names->MetaiMatch(names, L"bootx64.efi", L"BOOT*.EFI") && names->MetaiMatch(names, L"a7", L"?[0-9]")
            && names->MetaiMatch(names, L"", L"*") && !names->MetaiMatch(names, L"ab", L"?")
            && !names->MetaiMatch(names, L"ax", L"?[0-9]"),
        L"a pattern fits the names it is made for"
    );

    UINT8 fat[12];
    g_system->BootServices->SetMem(fat, sizeof(fat), 0x20);

    const BOOLEAN plain = names->StrToFat(names, L"re ad.me", 8, fat);

    names->FatToStr(names, 6, fat, text);

    const BOOLEAN back = is_text(text, L"README");
    const BOOLEAN replaced = names->StrToFat(names, L"a+b", 8, fat);

    check(
        !plain && back && replaced && same_bytes(fat, "A_B", 3) && same_bytes(names->SupportedLanguages, "en", 3),
        L"a name goes to its short form and back"
    );
}

static VOID check_identities(EFI_BOOT_SERVICES* boot, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static const UINT8 active_rest[] = {0x92, 0xA8, 0xA6, 0x33, 0x7F, 0x81, 0x79, 0x86};
    const DISPLAY_IDENTITY* display = (const DISPLAY_IDENTITY*)protocol(0xBD8C1056, 0x9F36, 0x44EC, active_rest);
    UINT8 sum = 0;

    for (UINTN i = 0; display != NULL && i < 128; ++i)
    {
        sum = (UINT8)(sum + display->Edid[i]);
    }

    check(
        display != NULL && display->SizeOfEdid == 128 && sum == 0 && display->Edid[0] == 0 && display->Edid[1] == 0xFF
            && (display->Edid[56] | (display->Edid[58] & 0xF0) << 4) == 1024
            && (display->Edid[59] | (display->Edid[61] & 0xF0) << 4) == 768,
        L"the display says what it is, and that it has 1024 by 768 pixels"
    );

    static EFI_GUID system_partition = {0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};
    UINTN count = 0;
    EFI_HANDLE* handles = NULL;

    check(
        boot->LocateHandleBuffer(2, &system_partition, NULL, &count, &handles) == EFI_SUCCESS && count == 1
            && handles[0] == loaded->DeviceHandle,
        L"the system partition is found by its type"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    static const UINT8 utilities_rest[] = {0xB0, 0x37, 0xED, 0xB8, 0x2F, 0xB7, 0x72, 0xA4};
    static const UINT8 to_text_rest[] = {0x90, 0xCC, 0x55, 0x1A, 0x4E, 0x4A, 0x7F, 0x1C};
    static const UINT8 from_text_rest[] = {0x8A, 0x5F, 0x35, 0xDF, 0x33, 0x43, 0xF5, 0x1E};
    static const UINT8 processors_rest[] = {0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08};
    static const UINT8 random_rest[] = {0x86, 0x2E, 0xC0, 0x1C, 0xDC, 0x29, 0x1F, 0x44};
    static const UINT8 names_rest[] = {0x92, 0xE9, 0x49, 0x64, 0xCF, 0x63, 0xF3, 0x49};
    const PATH_UTILITIES* paths = (const PATH_UTILITIES*)protocol(0x0379BE4E, 0xD706, 0x437D, utilities_rest);
    const TO_TEXT* to_text = (const TO_TEXT*)protocol(0x8B843E20, 0x8132, 0x4852, to_text_rest);
    const FROM_TEXT* from_text = (const FROM_TEXT*)protocol(0x05C99A21, 0xC70F, 0x4AD2, from_text_rest);
    PROCESSORS* processors = (PROCESSORS*)protocol(0x3FDDA605, 0xA76E, 0x4F46, processors_rest);
    RANDOM_NUMBERS* random = (RANDOM_NUMBERS*)protocol(0x3152BCA5, 0xEADE, 0x433D, random_rest);
    NAMES* names = (NAMES*)protocol(0xA4C751FC, 0x23AE, 0x4C3E, names_rest);

    check_identities(g_system->BootServices, loaded);

    const BOOLEAN there = paths != NULL && to_text != NULL && from_text != NULL && processors != NULL && random != NULL
        && names != NULL;

    check(there, L"the protocols a program counts on are there");

    if (there)
    {
        check_texts(paths, to_text, from_text);
        check_processors(processors);
        check_random(random);
        check_names(names);
    }
}
