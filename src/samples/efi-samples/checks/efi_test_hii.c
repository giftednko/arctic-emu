#include "efi_checks.h"

// The database of packages and strings, asked with lists that are put together here byte by byte (UEFI 2.10, 33.3).

enum
{
    TYPE_ALL = 0x00,
    TYPE_GUID = 0x01,
    TYPE_STRINGS = 0x04,
    TYPE_DEVICE_PATH = 0x08,
    TYPE_KEYBOARD = 0x09,
    TYPE_END = 0xDF,
    TOLD_NEW = 1,
    TOLD_REMOVED = 2,
    TOLD_EXPORTED = 4,
    TOLD_ADDED = 8,
    LIST_HEADER = 20,
};

#define INVALID_LANGUAGE (0x8000000000000000ULL | 32)

typedef VOID* EFI_HII_HANDLE;

typedef EFI_STATUS(EFIAPI* PACKAGE_NOTIFY)(
    UINT8 type,
    const EFI_GUID* guid,
    const UINT8* package,
    EFI_HII_HANDLE list,
    UINTN what
);

typedef struct DATABASE DATABASE;

struct DATABASE
{
    EFI_STATUS(EFIAPI* NewPackageList)(DATABASE* This, const VOID* list, EFI_HANDLE driver, EFI_HII_HANDLE* handle);
    EFI_STATUS(EFIAPI* RemovePackageList)(DATABASE* This, EFI_HII_HANDLE handle);
    EFI_STATUS(EFIAPI* UpdatePackageList)(DATABASE* This, EFI_HII_HANDLE handle, const VOID* list);

    EFI_STATUS(EFIAPI* ListPackageLists)(
        DATABASE* This,
        UINT8 type,
        const EFI_GUID* guid,
        UINTN* size,
        EFI_HII_HANDLE* handles
    );

    EFI_STATUS(EFIAPI* ExportPackageLists)(DATABASE* This, EFI_HII_HANDLE handle, UINTN* size, VOID* buffer);

    EFI_STATUS(EFIAPI* RegisterPackageNotify)(
        DATABASE* This,
        UINT8 type,
        const EFI_GUID* guid,
        PACKAGE_NOTIFY function,
        UINTN what,
        EFI_HANDLE* registration
    );

    EFI_STATUS(EFIAPI* UnregisterPackageNotify)(DATABASE* This, EFI_HANDLE registration);
    EFI_STATUS(EFIAPI* FindKeyboardLayouts)(DATABASE* This, UINT16* size, EFI_GUID* guids);
    EFI_STATUS(EFIAPI* GetKeyboardLayout)(DATABASE* This, const EFI_GUID* guid, UINT16* size, VOID* layout);
    EFI_STATUS(EFIAPI* SetKeyboardLayout)(DATABASE* This, const EFI_GUID* guid);
    EFI_STATUS(EFIAPI* GetPackageListHandle)(DATABASE* This, EFI_HII_HANDLE handle, EFI_HANDLE* driver);
};

typedef struct STRINGS STRINGS;

struct STRINGS
{
    EFI_STATUS(EFIAPI* NewString)(
        STRINGS* This,
        EFI_HII_HANDLE list,
        UINT16* id,
        const char* language,
        const CHAR16* name,
        const CHAR16* text,
        const VOID* font
    );

    EFI_STATUS(EFIAPI* GetString)(
        STRINGS* This,
        const char* language,
        EFI_HII_HANDLE list,
        UINT16 id,
        CHAR16* text,
        UINTN* size,
        VOID** font
    );

    EFI_STATUS(EFIAPI* SetString)(
        STRINGS* This,
        EFI_HII_HANDLE list,
        UINT16 id,
        const char* language,
        const CHAR16* text,
        const VOID* font
    );

    EFI_STATUS(EFIAPI* GetLanguages)(STRINGS* This, EFI_HII_HANDLE list, char* languages, UINTN* size);

    EFI_STATUS(EFIAPI* GetSecondaryLanguages)(
        STRINGS* This,
        EFI_HII_HANDLE list,
        const char* primary,
        char* languages,
        UINTN* size
    );
};

static EFI_GUID g_database_id = {0xEF9FC172, 0xA1B2, 0x4693, {0xB3, 0x27, 0x6D, 0x32, 0xFC, 0x41, 0x60, 0x42}};
static EFI_GUID g_strings_id = {0x0FD96974, 0x23AA, 0x4CDC, {0xB9, 0xCB, 0x98, 0xD1, 0x77, 0x50, 0x32, 0x2A}};
static EFI_GUID g_image_list_id = {0x6A1EE763, 0xD47A, 0x43B4, {0xAA, 0xBE, 0xEF, 0x1D, 0xE2, 0xAB, 0x56, 0xFC}};
static EFI_GUID g_layout_event = {0x14982A4F, 0xB0ED, 0x45B8, {0xA8, 0x11, 0x5A, 0x7A, 0x9B, 0xC2, 0x32, 0xDF}};
static EFI_GUID g_own_list = {0x5D1C7A10, 0x3B44, 0x4E0F, {0x91, 0x02, 0x44, 0x7A, 0x18, 0xC6, 0x20, 0x01}};
static EFI_GUID g_own_kind = {0x5D1C7A10, 0x3B44, 0x4E0F, {0x91, 0x02, 0x44, 0x7A, 0x18, 0xC6, 0x20, 0x02}};
static EFI_GUID g_own_layout = {0x5D1C7A10, 0x3B44, 0x4E0F, {0x91, 0x02, 0x44, 0x7A, 0x18, 0xC6, 0x20, 0x03}};

static DATABASE* g_database;
static STRINGS* g_strings;
static UINT8 g_list[0x800];
static UINT8 g_other[0x800];
static UINT8 g_file[0x40000];

// --[ Putting a list together ]---------------------------------------------------------------------------------------

static UINTN put(UINT8* list, UINTN at, const VOID* data, UINTN size)
{
    memcpy(list + at, data, size);
    return at + size;
}

static VOID put_number(UINT8* place, UINT32 value)
{
    memcpy(place, &value, sizeof(value));
}

static UINT32 number(const UINT8* place)
{
    UINT32 value;
    memcpy(&value, place, sizeof(value));

    return value;
}

static VOID close_package(UINT8* list, UINTN begin, UINTN end, UINT8 type)
{
    put_number(list + begin, (UINT32)(end - begin) | (UINT32)type << 24);
}

static UINTN put_strings(UINT8* list, UINTN at, const char* language, const VOID* blocks, UINTN size)
{
    const UINTN begin = at;
    UINTN letters = 0;

    while (language[letters++] != 0)
    {
    }

    memset(list + begin, 0, 46);
    put_number(list + begin + 4, (UINT32)(46 + letters));
    put_number(list + begin + 8, (UINT32)(46 + letters));
    list[begin + 44] = 1;
    at = put(list, begin + 46, language, letters);
    at = put(list, at, blocks, size);
    close_package(list, begin, at, TYPE_STRINGS);

    return at;
}

static UINTN close_list(UINT8* list, UINTN at)
{
    put_number(list + at, 4 | (UINT32)TYPE_END << 24);
    put(list, 0, &g_own_list, sizeof(g_own_list));
    put_number(list + 16, (UINT32)(at + 4));

    return at + 4;
}

// 1 "English", 2 "One", 3 "Two", 4 nothing, 5 nothing, 6 the second once more, 7 "End", with every way to say a string.
static const UINT8 g_english[] = {
    0x14, 'E',  0,   'n', 0,   'g', 0, 'l', 0,   'i', 0, 's', 0, 'h', 0, 0, 0, // in wide characters
    0x12, 2,    0,   'O', 'n', 'e', 0, 'T', 'w', 'o', 0,                       // two, in bytes
    0x22, 2,                                                                   // two numbers without a string
    0x30, 0x40, 7,   1,   2,   3,   4,                                         // a block that has no string
    0x20, 2,    0,                                                             // the second one again
    0x11, 5,    'E', 'n', 'd', 0,                                              // in a font
    0x00,
};

static const UINT8 g_italian[] = {0x10, 'I', 't', 'a', 0, 0x10, 'U', 'n', 'o', 0, 0x21, 1, 0, 0x10, 'Q', 0, 0x00};

static UINTN put_own_kind(UINT8* list, UINTN at, UINT32 content)
{
    const UINTN begin = at;
    at = put(list, begin + 4, &g_own_kind, sizeof(g_own_kind));
    at = put(list, at, &content, sizeof(content));
    close_package(list, begin, at, TYPE_GUID);

    return at;
}

static UINTN make_list(UINT8* list)
{
    UINTN at = put_strings(list, LIST_HEADER, "en-US;en-GB;en", g_english, sizeof(g_english));
    at = put_strings(list, at, "it-IT", g_italian, sizeof(g_italian));
    at = put_own_kind(list, at, 0x11223344);

    return close_list(list, at);
}

// --[ Asking
// ]----------------------------------------------------------------------------------------------------------

static BOOLEAN says(EFI_HII_HANDLE list, const char* language, UINT16 id, const CHAR16* expected)
{
    CHAR16 text[0x40];
    UINTN size = sizeof(text);
    const UINTN wanted = (text_length(expected) + 1) * sizeof(CHAR16);

    return g_strings->GetString(g_strings, language, list, id, text, &size, NULL) == EFI_SUCCESS && size == wanted
        && same_bytes(text, expected, wanted);
}

static EFI_STATUS answer(EFI_HII_HANDLE list, const char* language, UINT16 id)
{
    CHAR16 text[0x40];
    UINTN size = sizeof(text);

    return g_strings->GetString(g_strings, language, list, id, text, &size, NULL);
}

static UINTN g_told_count;
static UINTN g_told_what;
static UINT8 g_told_type;
static UINT32 g_told_content;
static BOOLEAN g_told_right;

static EFI_STATUS EFIAPI
on_package(UINT8 type, const EFI_GUID* guid, const UINT8* package, EFI_HII_HANDLE list, UINTN what)
{
    ++g_told_count;
    g_told_what = what;
    g_told_type = type;
    g_told_content = type == TYPE_GUID ? number(package + 20) : 0;

    g_told_right = list != NULL && package[3] == type
        && (type != TYPE_GUID || same_bytes(guid, &g_own_kind, sizeof(g_own_kind)));

    return EFI_SUCCESS;
}

static const UINT8* find_package(const UINT8* list, UINT8 type)
{
    for (UINTN at = LIST_HEADER; at < number(list + 16); at += number(list + at) & 0xFFFFFF)
    {
        if (list[at + 3] == type)
        {
            return list + at;
        }
    }

    return NULL;
}

// --[ The questions
// ]---------------------------------------------------------------------------------------------------

static VOID check_strings(EFI_HII_HANDLE list)
{
    check(
        says(list, "en-US", 1, L"English") && says(list, "en-US", 2, L"One") && says(list, "en-US", 3, L"Two")
            && says(list, "en-US", 6, L"One") && says(list, "en-US", 7, L"End") && says(list, "it-IT", 2, L"Uno"),
        L"GetString finds a string by number and language, however the package says it"
    );

    CHAR16 text[2] = {0x55, 0x55};
    UINTN size = 4;
    const EFI_STATUS small = g_strings->GetString(g_strings, "en-US", list, 1, text, &size, NULL);

    check(
        small == EFI_BUFFER_TOO_SMALL && size == 16 && text[0] == 0x55 && answer(list, "en-US", 8) == EFI_NOT_FOUND
            && answer(list, "it-IT", 7) == INVALID_LANGUAGE && answer(list, "de-DE", 1) == INVALID_LANGUAGE
            && answer((EFI_HII_HANDLE)g_other, "en-US", 1) == EFI_NOT_FOUND,
        L"GetString tells a small buffer, a number and a language that are not there apart"
    );

    UINT16 id = 0;
    const EFI_STATUS made = g_strings->NewString(g_strings, list, &id, "it-IT", NULL, L"Nuova", NULL);
    UINT16 next = 0;

    g_strings->NewString(g_strings, list, &next, "fr-FR", L"Fran\u00E7ais", L"Neuf", NULL);

    check(
        made == EFI_SUCCESS && id == 8 && next == 9 && says(list, "it-IT", 8, L"Nuova")
            && says(list, "fr-FR", 9, L"Neuf") && says(list, "fr-FR", 1, L"Fran\u00E7ais")
            && answer(list, "en-US", 8) == INVALID_LANGUAGE && says(list, "it-IT", 4, L"Q"),
        L"NewString gives a number that is new in every language"
    );

    const EFI_STATUS changed = g_strings->SetString(g_strings, list, 6, "en-US", L"Another", NULL);
    const EFI_STATUS missing = g_strings->SetString(g_strings, list, 4, "en-US", L"Nobody", NULL);

    check(
        changed == EFI_SUCCESS && missing == EFI_NOT_FOUND && says(list, "en-US", 6, L"Another")
            && says(list, "en-US", 2, L"One") && says(list, "en-US", 7, L"End"),
        L"SetString changes one string and leaves the others"
    );

    char languages[0x40];
    char others[0x40];
    UINTN languages_size = 0;
    UINTN others_size = sizeof(others);
    const EFI_STATUS asked = g_strings->GetLanguages(g_strings, list, NULL, &languages_size);
    const UINTN needed = languages_size;
    const EFI_STATUS told = g_strings->GetLanguages(g_strings, list, languages, &languages_size);
    const EFI_STATUS secondary = g_strings->GetSecondaryLanguages(g_strings, list, "en-US", others, &others_size);

    check(
        asked == EFI_BUFFER_TOO_SMALL && needed == 18 && told == EFI_SUCCESS
            && same_bytes(languages, "en-US;it-IT;fr-FR", 18) && secondary == EFI_SUCCESS && others_size == 9
            && same_bytes(others, "en-GB;en", 9),
        L"the languages of a list are told, and those that go with one"
    );
}

static VOID check_lists(EFI_HII_HANDLE list, EFI_HANDLE driver)
{
    EFI_HANDLE owner = NULL;
    EFI_HII_HANDLE handles[8];
    UINTN size = 0;
    const EFI_STATUS asked = g_database->ListPackageLists(g_database, TYPE_GUID, &g_own_kind, &size, NULL);
    const UINTN needed = size;
    const EFI_STATUS listed = g_database->ListPackageLists(g_database, TYPE_GUID, &g_own_kind, &size, handles);
    UINTN other_size = sizeof(handles);
    const EFI_STATUS other = g_database->ListPackageLists(g_database, TYPE_GUID, &g_own_list, &other_size, handles + 1);

    check(
        g_database->GetPackageListHandle(g_database, list, &owner) == EFI_SUCCESS && owner == driver
            && asked == EFI_BUFFER_TOO_SMALL && needed == sizeof(EFI_HII_HANDLE) && listed == EFI_SUCCESS
            && handles[0] == list && other == EFI_NOT_FOUND
            && g_database->ListPackageLists(g_database, TYPE_GUID, NULL, &size, handles) == EFI_INVALID_PARAMETER
            && g_database->ListPackageLists(g_database, TYPE_STRINGS, &g_own_kind, &size, handles)
                == EFI_INVALID_PARAMETER,
        L"a list is found by the packages it has, and knows whose it is"
    );

    // What comes out is a list again, with the same strings and the path of the driver's device.
    static EFI_GUID device_path = EFI_DEVICE_PATH_PROTOCOL_GUID;
    UINT8* path = NULL;

    g_system->BootServices->HandleProtocol(driver, &device_path, (VOID**)&path);

    UINTN out = 0;
    const EFI_STATUS small = g_database->ExportPackageLists(g_database, list, &out, NULL);

    const EFI_STATUS exported = out <= sizeof(g_other) ? g_database->ExportPackageLists(g_database, list, &out, g_other)
                                                       : small;

    const UINT8* place = find_package(g_other, TYPE_DEVICE_PATH);
    const UINT8* kind = find_package(g_other, TYPE_GUID);
    EFI_HII_HANDLE copy = NULL;
    const EFI_STATUS again = g_database->NewPackageList(g_database, g_other, NULL, &copy);

    check(
        small == EFI_BUFFER_TOO_SMALL && exported == EFI_SUCCESS && out == number(g_other + 16)
            && same_bytes(g_other, &g_own_list, sizeof(g_own_list))
            && number(g_other + out - 4) == (4 | (UINT32)TYPE_END << 24) && place != NULL && path != NULL
            && same_bytes(place + 4, path, (number(place) & 0xFFFFFF) - 4) && kind != NULL
            && number(kind + 20) == 0x11223344,
        L"ExportPackageLists writes the whole list, with the path of the driver's device"
    );

    check(
        again == EFI_SUCCESS && copy != list && says(copy, "en-US", 1, L"English") && says(copy, "en-US", 6, L"Another")
            && says(copy, "en-US", 7, L"End") && says(copy, "it-IT", 8, L"Nuova") && says(copy, "fr-FR", 9, L"Neuf")
            && answer(copy, "it-IT", 3) == INVALID_LANGUAGE,
        L"a list that was exported says the same when it is put in again"
    );

    g_database->RemovePackageList(g_database, copy);
}

static VOID check_changes(EFI_HII_HANDLE list)
{
    EFI_HANDLE registrations[4] = {NULL};
    const UINTN what[] = {TOLD_NEW, TOLD_REMOVED, TOLD_EXPORTED, TOLD_ADDED};
    BOOLEAN registered = TRUE;

    for (UINTN i = 0; i < 4; ++i)
    {
        registered &= g_database->RegisterPackageNotify(
                          g_database, TYPE_GUID, &g_own_kind, on_package, what[i], &registrations[i]
                      )
            == EFI_SUCCESS;
    }

    EFI_HII_HANDLE second = NULL;

    make_list(g_list);
    g_database->NewPackageList(g_database, g_list, NULL, &second);

    const BOOLEAN on_new = g_told_count == 1 && g_told_what == TOLD_NEW && g_told_type == TYPE_GUID && g_told_right;
    UINTN size = sizeof(g_other);

    g_database->ExportPackageLists(g_database, second, &size, g_other);

    const BOOLEAN on_export = g_told_count == 2 && g_told_what == TOLD_EXPORTED;

    g_database->RemovePackageList(g_database, second);

    const BOOLEAN on_removal = g_told_count == 3 && g_told_what == TOLD_REMOVED && g_told_content == 0x11223344;

    check(
        registered && on_new && on_export && on_removal
            && g_database->RemovePackageList(g_database, second) == EFI_NOT_FOUND,
        L"who asked for it hears of packages that come, go out and are taken away"
    );

    // Only the package of the kind that comes anew is replaced.
    close_list(g_list, put_own_kind(g_list, LIST_HEADER, 0x55667788));

    const EFI_STATUS updated = g_database->UpdatePackageList(g_database, list, g_list);
    const BOOLEAN on_update = g_told_count == 5 && g_told_what == TOLD_ADDED && g_told_content == 0x55667788;

    for (UINTN i = 0; i < 4; ++i)
    {
        registered &= g_database->UnregisterPackageNotify(g_database, registrations[i]) == EFI_SUCCESS;
    }

    size = sizeof(g_other);
    g_database->ExportPackageLists(g_database, list, &size, g_other);

    const UINT8* kind = find_package(g_other, TYPE_GUID);

    check(
        updated == EFI_SUCCESS && on_update && kind != NULL && number(kind + 20) == 0x55667788
            && says(list, "en-US", 1, L"English") && registered && g_told_count == 5
            && g_database->UnregisterPackageNotify(g_database, registrations[0]) == EFI_NOT_FOUND,
        L"UpdatePackageList replaces the packages of the same kind, and nobody hears who does not want to"
    );
}

static volatile UINTN g_layout_changes;

static VOID EFIAPI on_layout(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
    ++g_layout_changes;
}

static VOID check_layouts(VOID)
{
    enum
    {
        LAYOUT_SIZE = 40,
        NOTIFY_SIGNAL = 0x200,
    };

    UINT8 layout[LAYOUT_SIZE] = {LAYOUT_SIZE, 0};
    memcpy(layout + 2, &g_own_layout, sizeof(g_own_layout));

    for (UINT8 i = 18; i < LAYOUT_SIZE; ++i)
    {
        layout[i] = i;
    }

    UINT16 size = 0;
    const EFI_STATUS none = g_database->FindKeyboardLayouts(g_database, &size, NULL);

    const UINT16 count = 1;
    UINTN at = put(g_list, LIST_HEADER + 4, &count, sizeof(count));

    at = put(g_list, at, layout, sizeof(layout));
    close_package(g_list, LIST_HEADER, at, TYPE_KEYBOARD);
    close_list(g_list, at);

    EFI_HII_HANDLE list = NULL;
    g_database->NewPackageList(g_database, g_list, NULL, &list);

    EFI_EVENT event = NULL;
    g_system->BootServices->CreateEventEx(NOTIFY_SIGNAL, 8, on_layout, NULL, &g_layout_event, &event);

    EFI_GUID found[2];
    size = sizeof(found);

    const EFI_STATUS listed = g_database->FindKeyboardLayouts(g_database, &size, found);
    UINT8 told[LAYOUT_SIZE];
    UINT16 told_size = 0;
    const EFI_STATUS no_current = g_database->GetKeyboardLayout(g_database, NULL, &told_size, NULL);
    const EFI_STATUS set = g_database->SetKeyboardLayout(g_database, &g_own_layout);
    const EFI_STATUS other = g_database->SetKeyboardLayout(g_database, &g_own_kind);
    const EFI_STATUS small = g_database->GetKeyboardLayout(g_database, NULL, &told_size, NULL);

    const EFI_STATUS current = told_size == LAYOUT_SIZE
        ? g_database->GetKeyboardLayout(g_database, NULL, &told_size, told)
        : small;

    check(
        none == EFI_NOT_FOUND && listed == EFI_SUCCESS && size == sizeof(EFI_GUID)
            && same_bytes(found, &g_own_layout, sizeof(EFI_GUID)) && no_current == EFI_NOT_FOUND && set == EFI_SUCCESS
            && other == EFI_NOT_FOUND && small == EFI_BUFFER_TOO_SMALL && current == EFI_SUCCESS
            && same_bytes(told, layout, sizeof(layout)) && g_layout_changes == 1,
        L"a keyboard layout is found, chosen and handed out, and the choice is announced"
    );

    g_system->BootServices->CloseEvent(event);
    g_database->RemovePackageList(g_database, list);
}

static VOID check_damaged(VOID)
{
    EFI_HII_HANDLE list = NULL;
    BOOLEAN refused = g_database->NewPackageList(g_database, NULL, NULL, &list) == EFI_INVALID_PARAMETER;

    // A package that is longer than its list.
    make_list(g_list);
    put_number(g_list + LIST_HEADER, 0xFFFF | (UINT32)TYPE_STRINGS << 24);
    refused &= g_database->NewPackageList(g_database, g_list, NULL, &list) == EFI_INVALID_PARAMETER;

    // Strings that begin inside of the header, and behind the package.
    make_list(g_list);
    put_number(g_list + LIST_HEADER + 8, 0);
    refused &= g_database->NewPackageList(g_database, g_list, NULL, &list) == EFI_INVALID_PARAMETER;
    put_number(g_list + LIST_HEADER + 8, 0x10000);
    refused &= g_database->NewPackageList(g_database, g_list, NULL, &list) == EFI_INVALID_PARAMETER;

    // Strings without an end.
    close_list(g_list, put_strings(g_list, LIST_HEADER, "en-US", "\x10no end", 7));
    refused &= g_database->NewPackageList(g_database, g_list, NULL, &list) == EFI_INVALID_PARAMETER;
    check(refused, L"a list that is damaged is refused");
}

// --[ The list an image brings along
// ]----------------------------------------------------------------------------------

// The resources of an image: three levels of directories, the name of the type, where the data is, and the data.
static __declspec(align(16)) UINT8 g_resources[0x400] = {1};

static UINTN file_offset(const UINT8* file, UINT32 address)
{
    const UINT8* headers = file + number(file + 0x3C);
    const UINTN count = headers[6];
    const UINT8* section = headers + 24 + (headers[20] | (UINTN)headers[21] << 8);

    for (UINTN i = 0; i < count; ++i, section += 40)
    {
        if (address - number(section + 12) < number(section + 16))
        {
            return address - number(section + 12) + number(section + 20);
        }
    }

    return 0;
}

static UINTN read_own_file(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static EFI_GUID volume_id = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;
    UINTN size = sizeof(g_file);

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &volume_id, (VOID**)&volume) != EFI_SUCCESS
        || volume->OpenVolume(volume, &root) != EFI_SUCCESS
        || root->Open(root, &file, (const CHAR16*)((const UINT8*)loaded->FilePath + 4), 1, 0) != EFI_SUCCESS)
    {
        return 0;
    }

    const EFI_STATUS status = file->Read(file, &size, g_file);

    file->Close(file);
    root->Close(root);

    return status == EFI_SUCCESS && size < sizeof(g_file) ? size : 0;
}

static VOID check_image(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static const UINT8 name[] = {3, 0, 'H', 0, 'I', 0, 'I', 0};

    enum
    {
        NAME = 0x60,
        ENTRY = 0x70,
        DATA = 0x80,
        RESOURCES = 2,
    };

    const UINTN size = read_own_file(loaded);
    const UINT32 address = (UINT32)(g_resources - (const UINT8*)loaded->ImageBase);
    const UINTN place = size != 0 ? file_offset(g_file, address) : 0;
    VOID* found = NULL;
    const EFI_STATUS without = g_system->BootServices->HandleProtocol(image, &g_image_list_id, &found);

    if (place == 0)
    {
        check(FALSE, L"an image brings its list along among its resources");
        return;
    }

    UINT8* tree = g_file + place;
    memset(tree, 0, sizeof(g_resources));
    tree[12] = 1;
    put_number(tree + 16, 0x80000000 | NAME);
    put_number(tree + 20, 0x80000000 | 0x20);
    tree[0x20 + 14] = 1;
    put_number(tree + 0x20 + 16, 1);
    put_number(tree + 0x20 + 20, 0x80000000 | 0x40);
    tree[0x40 + 14] = 1;
    put_number(tree + 0x40 + 16, 0x409);
    put_number(tree + 0x40 + 20, ENTRY);
    memcpy(tree + NAME, name, sizeof(name));

    const UINTN list_size = make_list(tree + DATA);

    put_number(tree + ENTRY, address + DATA);
    put_number(tree + ENTRY + 4, (UINT32)list_size);

    UINT8* directory = g_file + number(g_file + 0x3C) + 24 + 112 + RESOURCES * 8;
    put_number(directory, address);
    put_number(directory + 4, (UINT32)sizeof(g_resources));

    EFI_HANDLE child = NULL;
    const EFI_STATUS status = g_system->BootServices->LoadImage(FALSE, image, NULL, g_file, size, &child);
    const EFI_STATUS with = g_system->BootServices->HandleProtocol(child, &g_image_list_id, &found);
    EFI_HII_HANDLE list = NULL;
    const EFI_STATUS taken = with == EFI_SUCCESS ? g_database->NewPackageList(g_database, found, child, &list) : with;

    check(
        without != EFI_SUCCESS && status == EFI_SUCCESS && taken == EFI_SUCCESS && says(list, "en-US", 7, L"End"),
        L"an image brings its list along among its resources"
    );

    g_database->RemovePackageList(g_database, list);
    g_system->BootServices->UnloadImage(child);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const EFI_STATUS has_database = boot->LocateProtocol(&g_database_id, NULL, (VOID**)&g_database);
    const EFI_STATUS has_strings = boot->LocateProtocol(&g_strings_id, NULL, (VOID**)&g_strings);

    check(has_database == EFI_SUCCESS && has_strings == EFI_SUCCESS, L"the firmware has the database and its strings");

    if (has_database != EFI_SUCCESS || has_strings != EFI_SUCCESS)
    {
        return;
    }

    EFI_HII_HANDLE list = NULL;

    make_list(g_list);

    const EFI_STATUS taken = g_database->NewPackageList(g_database, g_list, loaded->DeviceHandle, &list);
    check(taken == EFI_SUCCESS && list != NULL, L"NewPackageList takes a list");
    check_strings(list);
    check_lists(list, loaded->DeviceHandle);
    check_changes(list);

    check(
        g_database->RemovePackageList(g_database, list) == EFI_SUCCESS && answer(list, "en-US", 1) == EFI_NOT_FOUND,
        L"a list that is taken away has no strings anymore"
    );

    check_layouts();
    check_damaged();
    check_image(image, loaded);
}
