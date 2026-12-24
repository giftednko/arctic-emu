#include "efi_checks.h"

#include <intrin.h>

// The console: what the text output does with the cursor, and what the input makes of the keys. The program types the
// keys itself, with the command of the keyboard controller that puts a byte where the keyboard's own would be.

#define NOT_READY EFI_NOT_READY

typedef struct
{
    UINT16 Scan;
    CHAR16 Character;
    UINT32 Shifts;
    UINT8 Toggles;
} KEY_DATA;

typedef EFI_STATUS(EFIAPI* NOTIFY)(KEY_DATA* key);

typedef struct INPUT_EX INPUT_EX;

struct INPUT_EX
{
    EFI_STATUS(EFIAPI* Reset)(INPUT_EX* This, BOOLEAN extended);
    EFI_STATUS(EFIAPI* ReadKeyStrokeEx)(INPUT_EX* This, KEY_DATA* key);

    EFI_EVENT WaitForKeyEx;

    EFI_STATUS(EFIAPI* SetState)(INPUT_EX* This, const UINT8* toggles);
    EFI_STATUS(EFIAPI* RegisterKeyNotify)(INPUT_EX* This, const KEY_DATA* key, NOTIFY function, VOID** handle);
    EFI_STATUS(EFIAPI* UnregisterKeyNotify)(INPUT_EX* This, VOID* handle);
};

typedef struct INPUT INPUT;

struct INPUT
{
    EFI_STATUS(EFIAPI* Reset)(INPUT* This, BOOLEAN extended);
    EFI_STATUS(EFIAPI* ReadKeyStroke)(INPUT* This, UINT16* key);

    EFI_EVENT WaitForKey;
};

static INPUT* g_in;
static EFI_EVENT g_idle;
static UINT16 g_key[2];
static UINTN g_told;
static CHAR16 g_told_of[4];

static VOID type(const UINT8* codes)
{
    for (; *codes != 0; ++codes)
    {
        __outbyte(0x64, 0xD2);
        __outbyte(0x60, *codes);

        // The firmware takes the byte out while it looks for events.
        g_system->BootServices->CheckEvent(g_idle);
    }
}

static BOOLEAN is_read(UINT16 scan, CHAR16 character)
{
    g_key[0] = 0xEEEE;
    g_key[1] = 0xEEEE;

    return g_in->ReadKeyStroke(g_in, g_key) == EFI_SUCCESS && g_key[0] == scan && g_key[1] == character;
}

static BOOLEAN nothing_to_read(void)
{
    return g_in->ReadKeyStroke(g_in, g_key) == NOT_READY;
}

static EFI_STATUS EFIAPI told(KEY_DATA* key)
{
    if (g_told < 4)
    {
        g_told_of[g_told] = key->Character;
    }

    ++g_told;

    return EFI_SUCCESS;
}

static VOID check_output(void)
{
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* out = g_system->ConOut;
    const EFI_SIMPLE_TEXT_OUTPUT_MODE* mode = out->Mode;

    // What a compiler leaves above the BOOLEAN.
    typedef EFI_STATUS(EFIAPI * WIDE)(VOID * This, UINT64 visible);

    out->OutputString(out, L"\r\nab\b");

    const INT32 behind_a = mode->CursorColumn;

    out->OutputString(out, L"\r\b");

    const INT32 at_the_margin = mode->CursorColumn;

    out->OutputString(out, L"\r\n");
    out->SetCursorPosition(out, 10, 10);

    const EFI_STATUS same_mode = out->SetMode(out, 0);
    const BOOLEAN home = mode->CursorColumn == 0 && mode->CursorRow == 0;

    out->SetCursorPosition(out, 10, 10);
    out->SetAttribute(out, 0x1E);

    const EFI_STATUS reset = out->Reset(out, FALSE);
    const BOOLEAN on_black = mode->CursorColumn == 0 && mode->CursorRow == 0 && mode->Attribute == 0x0E;
    const EFI_STATUS no_color = out->SetAttribute(out, 0x1234);
    const INT32 color = mode->Attribute;

    out->SetAttribute(out, 0x07);

    const EFI_STATUS hidden = ((WIDE)out->EnableCursor)(out, 0xDEAD00);
    const BOOLEAN visible = mode->CursorVisible;

    out->EnableCursor(out, 1);

    check(behind_a == 1 && at_the_margin == 0, L"a backspace moves the cursor to the left, as far as the margin");
    check(same_mode == EFI_SUCCESS && home, L"SetMode puts the cursor into the corner");
    check(reset == EFI_SUCCESS && on_black, L"Reset does as well, and takes the background away");
    check(no_color == EFI_UNSUPPORTED && color == 0x0E, L"SetAttribute refuses what is no color");
    check(hidden == EFI_SUCCESS && !visible, L"a BOOLEAN is the lowest byte of its register");
}

static VOID check_keys(void)
{
    static const UINT8 control_c[] = {0x1D, 0x2E, 0xAE, 0x9D, 0};
    static const UINT8 pad[] = {0x47, 0xC7, 0x4C, 0xCC, 0x53, 0xD3, 0x45, 0xC5, 0x47, 0xC7, 0x4C, 0xCC, 0};
    static const UINT8 pad_with_shift[] = {0x2A, 0x47, 0xC7, 0xAA, 0x45, 0xC5, 0};
    static const UINT8 signs[] = {0x4A, 0xCA, 0x4E, 0xCE, 0};

    type(control_c);
    check(is_read(0, 3) && nothing_to_read(), L"Ctrl with C is the control character 3");
    type(pad);

    check(
        is_read(5, 0) && is_read(8, 0) && is_read(0, L'7') && is_read(0, L'5') && nothing_to_read(),
        L"the number pad moves without its lock, and writes digits with it"
    );

    type(pad_with_shift);
    check(is_read(5, 0) && nothing_to_read(), L"shift takes the digits from the number pad again");
    type(signs);
    check(is_read(0, L'-') && is_read(0, L'+'), L"the signs of the number pad are there without the lock");
}

static VOID check_extended(INPUT_EX* ex)
{
    static const UINT8 shifted_a[] = {0x2A, 0x1E, 0x9E, 0};
    static const UINT8 shifted_up[] = {0xE0, 0x48, 0xE0, 0xC8, 0};
    static const UINT8 shift_goes[] = {0xAA, 0};
    static const UINT8 control_c[] = {0x1D, 0x2E, 0xAE, 0x9D, 0};
    static const UINT8 shift[] = {0x36, 0xB6, 0};
    static const UINT8 capital_a[] = {0x3A, 0xBA, 0x1E, 0x9E, 0x3A, 0xBA, 0};
    static const UINT8 x_twice_and_y[] = {0x2D, 0xAD, 0x2D, 0xAD, 0x15, 0x95, 0};
    KEY_DATA key;

    type(shifted_a);

    const BOOLEAN a = ex->ReadKeyStrokeEx(ex, &key) == EFI_SUCCESS && key.Character == L'A' && key.Shifts == 0x80000000
        && key.Toggles == 0x80;

    type(shifted_up);

    const BOOLEAN up = ex->ReadKeyStrokeEx(ex, &key) == EFI_SUCCESS && key.Scan == 1 && key.Character == 0
        && key.Shifts == 0x80000002;

    const BOOLEAN held = ex->ReadKeyStrokeEx(ex, &key) == NOT_READY && key.Scan == 0 && key.Character == 0
        && key.Shifts == 0x80000002;

    type(shift_goes);

    const BOOLEAN free = ex->ReadKeyStrokeEx(ex, &key) == NOT_READY && key.Shifts == 0x80000000;

    check(a && up, L"a key comes with the shift that is held, if the shift is not in the character");
    check(held && free, L"the state of the shifts can be asked for without a key");

    type(control_c);

    check(
        ex->ReadKeyStrokeEx(ex, &key) == EFI_SUCCESS && key.Character == L'c' && key.Shifts == 0x80000008,
        L"Ctrl with C is the letter and Ctrl"
    );

    type(capital_a);

    check(
        ex->ReadKeyStrokeEx(ex, &key) == EFI_SUCCESS && key.Character == L'A' && key.Toggles == 0x84,
        L"the lock of the capitals is on, and told of"
    );

    type(shift);

    const BOOLEAN silent = ex->ReadKeyStrokeEx(ex, &key) == NOT_READY;
    UINT8 state = 0x40;
    const EFI_STATUS invalid = ex->SetState(ex, &state);

    state = 0xC2;

    const EFI_STATUS exposed = ex->SetState(ex, &state);

    type(shift);

    const EFI_STATUS plain_waits = g_system->BootServices->CheckEvent(g_in->WaitForKey);
    const EFI_STATUS waits = g_system->BootServices->CheckEvent(ex->WaitForKeyEx);

    const BOOLEAN alone = ex->ReadKeyStrokeEx(ex, &key) == EFI_SUCCESS && key.Scan == 0 && key.Character == 0
        && key.Shifts == 0x80000001 && key.Toggles == 0xC2;

    type(shift);

    const BOOLEAN hidden = nothing_to_read();

    state = 0x80;
    ex->SetState(ex, &state);

    check(
        silent && invalid == EFI_UNSUPPORTED && exposed == EFI_SUCCESS && waits == EFI_SUCCESS && alone,
        L"a shift is a key of its own once the program asks for it"
    );

    check(plain_waits == NOT_READY && hidden, L"and is none for ReadKeyStroke");

    KEY_DATA wanted = {0, L'x', 0, 0};
    VOID* first = NULL;
    VOID* again = NULL;
    const EFI_STATUS registered = ex->RegisterKeyNotify(ex, &wanted, told, &first);
    const EFI_STATUS registered_again = ex->RegisterKeyNotify(ex, &wanted, told, &again);

    type(x_twice_and_y);

    const UINTN calls = g_told;
    const BOOLEAN there = is_read(0, L'x') && is_read(0, L'x') && is_read(0, L'y');
    const EFI_STATUS gone = ex->UnregisterKeyNotify(ex, first);
    const EFI_STATUS gone_already = ex->UnregisterKeyNotify(ex, first);

    type(x_twice_and_y);

    check(
        registered == EFI_SUCCESS && registered_again == EFI_SUCCESS && first != NULL && first == again && calls == 2
            && g_told_of[0] == L'x' && g_told_of[1] == L'x' && there,
        L"a function registered for a key is told of each, and the key can be read still"
    );

    check(
        gone == EFI_SUCCESS && gone_already == EFI_INVALID_PARAMETER && g_told == 2,
        L"and of none once it is taken back"
    );

    ex->Reset(ex, FALSE);
    check(nothing_to_read(), L"Reset takes the keys that wait");
}

static VOID check_narrow(EFI_BOOT_SERVICES* boot)
{
    // What a compiler leaves above a value that is narrower than the register it is in.
    const UINT64 above = 0xDEAD000000000000ULL;

    typedef EFI_STATUS(EFIAPI * WIDE)(UINT64, UINT64, UINT64, VOID*, VOID*);

    EFI_PHYSICAL_ADDRESS page = 0;
    VOID* block = NULL;
    UINTN count = 0;
    EFI_HANDLE* handles = NULL;
    const EFI_STATUS pages = ((WIDE)boot->AllocatePages)(above, above | EfiLoaderData, 1, &page, NULL);
    const EFI_STATUS pool = ((WIDE)boot->AllocatePool)(above | EfiLoaderData, 16, (UINT64)&block, NULL, NULL);
    const EFI_STATUS found = ((WIDE)boot->LocateHandleBuffer)(above, 0, 0, &count, &handles);
    EFI_EVENT timer = NULL;

    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer);

    const EFI_STATUS set = ((WIDE)boot->SetTimer)((UINT64)timer, above | 2, 10, NULL, NULL);

    boot->CloseEvent(timer);

    check(
        pages == EFI_SUCCESS && pool == EFI_SUCCESS && found == EFI_SUCCESS && count != 0 && set == EFI_SUCCESS,
        L"what is above a UINT32 in its register is no part of it"
    );

    boot->FreePages(page, 1);
    boot->FreePool(block);
    boot->FreePool(handles);
}

static VOID check_label(EFI_BOOT_SERVICES* boot, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static EFI_GUID file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    static EFI_GUID label_id = {0xDB47D7D3, 0xFE81, 0x11D3, {0x9A, 0x35, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
    static EFI_GUID info_id = {0x09576E93, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    static UINT8 info[0x200];
    CHAR16 label[32];
    UINTN size = sizeof(label);
    UINTN info_size = sizeof(info);

    const BOOLEAN open = boot->HandleProtocol(loaded->DeviceHandle, &file_system, (VOID**)&volume) == EFI_SUCCESS
        && volume->OpenVolume(volume, &root) == EFI_SUCCESS;

    const EFI_STATUS told_of = open ? root->GetInfo(root, &label_id, &size, label) : EFI_ABORTED;
    const EFI_STATUS whole = open ? root->GetInfo(root, &info_id, &info_size, info) : EFI_ABORTED;

    check(
        told_of == EFI_SUCCESS && whole == EFI_SUCCESS && size > 2 && info_size == 36 + size
            && same_bytes(info + 36, label, size),
        L"the volume's label is the one its information has"
    );
}

// With somebody at the keyboard who holds a key: a menu that counts down from two seconds, three times.
static VOID check_countdown(EFI_BOOT_SERVICES* boot)
{
    EFI_EVENT events[2] = {g_in->WaitForKey, NULL};
    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &events[1]);

    UINTN keys = 0;

    for (UINTN i = 0; i < 3; ++i)
    {
        UINTN index = 9;

        boot->SetTimer(events[1], 2, 20000000);
        keys += boot->WaitForEvent(2, events, &index) == EFI_SUCCESS && index == 0 && is_read(0, L'x') ? 1 : 0;
    }

    check(keys == 3, L"a key that is held comes again and again while a menu counts down");
}

// Milliseconds by the time stamp counter, which goes with the machine's time at 3 GHz.
static UINT64 now_in_milliseconds(void)
{
    return __rdtsc() / 3000000;
}

// With somebody who presses x three seconds after the machine was started, and y after five: a program that waits for
// ten, and one that asks again and again.
static VOID check_time_of_keys(EFI_BOOT_SERVICES* boot)
{
    EFI_EVENT events[2] = {g_in->WaitForKey, NULL};
    UINTN index = 9;

    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &events[1]);
    boot->SetTimer(events[1], 2, 100000000);

    const EFI_STATUS waited = boot->WaitForEvent(2, events, &index);
    const UINT64 first = now_in_milliseconds();

    check(
        waited == EFI_SUCCESS && index == 0 && is_read(0, L'x') && first >= 3000 && first < 3200,
        L"a key pressed three seconds after the start ends a wait of ten"
    );

    UINTN asked = 0;

    while (asked < 100 && nothing_to_read())
    {
        boot->Stall(100000);
        ++asked;
    }

    const UINT64 second = now_in_milliseconds();

    check(
        g_key[0] == 0 && g_key[1] == L'y' && second >= 5000 && second < 5300,
        L"and one pressed after five is there for who asks then"
    );
}

// The waits of a program at which a person sits: a fifth of a second each.
static VOID check_waits(EFI_BOOT_SERVICES* boot)
{
    EFI_EVENT timer = NULL;
    UINTN index = 9;
    const UINT64 start = now_in_milliseconds();
    const EFI_STATUS stalled = boot->Stall(200000);
    const UINT64 after_stall = now_in_milliseconds();

    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer);
    boot->SetTimer(timer, 2, 2000000);

    const EFI_STATUS waited = boot->WaitForEvent(1, &timer, &index);
    const UINT64 after_wait = now_in_milliseconds();

    boot->SetTimer(timer, 2, 2000000);

    while (boot->CheckEvent(timer) == NOT_READY)
    {
    }

    const UINT64 after_asking = now_in_milliseconds();

    check(
        stalled == EFI_SUCCESS && waited == EFI_SUCCESS && index == 0 && after_stall - start >= 199
            && after_stall - start < 230 && after_wait - after_stall >= 199 && after_wait - after_stall < 230
            && after_asking - after_wait >= 199 && after_asking - after_wait < 230,
        L"every wait takes the machine as long as the program says"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    static EFI_GUID input_ex = {0xDD9E7534, 0x7762, 0x4698, {0x8C, 0x14, 0xF5, 0x85, 0x17, 0xA6, 0x25, 0xAA}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    g_in = (INPUT*)g_system->ConIn;
    boot->CreateEvent(0, 0, NULL, NULL, &g_idle);

    if (loaded->LoadOptionsSize != 0)
    {
        const CHAR16 option = *(const CHAR16*)loaded->LoadOptions;
        (option == L't' ? check_time_of_keys : option == L'w' ? check_waits : check_countdown)(boot);

        return;
    }

    check_output();
    check_narrow(boot);
    check_label(boot, loaded);
    check_keys();

    INPUT_EX* ex = NULL;
    const EFI_STATUS there = boot->HandleProtocol(g_system->ConsoleInHandle, &input_ex, (VOID**)&ex);

    check(there == EFI_SUCCESS, L"the console has the extended input");

    if (there == EFI_SUCCESS)
    {
        check_extended(ex);
    }
}
