#include "efi_checks.h"

// What a person has in front of them: the mouse, by the protocol for pointers, and a display of the size the run was
// given. With the option "mouse" the run moves the mouse, presses its left button, turns its wheel and presses a key,
// each at a time of its own.

typedef struct
{
    INT32 X;
    INT32 Y;
    INT32 Z;
    BOOLEAN Left;
    BOOLEAN Right;
} POINTER_STATE;

typedef struct
{
    UINT64 X;
    UINT64 Y;
    UINT64 Z;
    BOOLEAN Left;
    BOOLEAN Right;
} POINTER_MODE;

typedef struct POINTER POINTER;

struct POINTER
{
    EFI_STATUS(EFIAPI* Reset)(POINTER* This, BOOLEAN extended);
    EFI_STATUS(EFIAPI* GetState)(POINTER* This, POINTER_STATE* state);

    EFI_EVENT WaitForInput;
    POINTER_MODE* Mode;
};

typedef struct INPUT INPUT;

struct INPUT
{
    EFI_STATUS(EFIAPI* Reset)(INPUT* This, BOOLEAN extended);
    EFI_STATUS(EFIAPI* ReadKeyStroke)(INPUT* This, UINT16* key);

    EFI_EVENT WaitForKey;
};

typedef struct
{
    UINT32 Size;
    const UINT8* Data;
} DISPLAY_IDENTITY;

static BOOLEAN state_is(const POINTER_STATE* state, INT32 x, INT32 y, INT32 z, BOOLEAN left)
{
    return state->X == x && state->Y == y && state->Z == z && state->Left == left && !state->Right;
}

static VOID add(POINTER_STATE* all, const POINTER_STATE* state)
{
    all->X += state->X;
    all->Y += state->Y;
    all->Z += state->Z;
    all->Left = state->Left;
    all->Right = state->Right;
}

// Waits for the pointer, for ten seconds of the machine at the most.
static BOOLEAN comes(POINTER* pointer, POINTER_STATE* state)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_EVENT events[2] = {pointer->WaitForInput, NULL};
    UINTN which = 9;

    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &events[1]);
    boot->SetTimer(events[1], TimerRelative, 100000000);

    const EFI_STATUS waited = boot->WaitForEvent(2, events, &which);

    boot->CloseEvent(events[1]);

    return waited == EFI_SUCCESS && which == 0 && pointer->GetState(pointer, state) == EFI_SUCCESS;
}

static VOID check_mouse(BOOLEAN touched)
{
    static EFI_GUID simple_pointer = {0x31878C87, 0x0B75, 0x11D5, {0x9A, 0x4F, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    POINTER* pointer = NULL;
    const EFI_STATUS found = boot->HandleProtocol(g_system->ConsoleInHandle, &simple_pointer, (VOID**)&pointer);

    check(
        found == EFI_SUCCESS && pointer->Mode->X != 0 && pointer->Mode->X == pointer->Mode->Y && pointer->Mode->Z != 0
            && pointer->Mode->Left && pointer->Mode->Right,
        L"the console has a pointer with two buttons and a wheel"
    );

    if (found != EFI_SUCCESS)
    {
        return;
    }

    POINTER_STATE state = {7, 7, 7, TRUE, TRUE};
    const EFI_STATUS early = pointer->GetState(pointer, &state);

    check(
        early == EFI_NOT_READY && state.X == 7 && boot->CheckEvent(pointer->WaitForInput) == EFI_NOT_READY
            && pointer->GetState(pointer, NULL) == EFI_INVALID_PARAMETER,
        L"a pointer that nobody touched has nothing to tell"
    );

    if (!touched)
    {
        return;
    }

    // A hand takes its time: the movement comes in parts, and so does the turning of the wheel.
    POINTER_STATE all = {0, 0, 0, FALSE, FALSE};

    while (all.X < 300 && comes(pointer, &state))
    {
        add(&all, &state);
    }

    check(
        state_is(&all, 300, -40, 0, FALSE) && pointer->GetState(pointer, &state) == EFI_NOT_READY
            && boot->CheckEvent(pointer->WaitForInput) == EFI_NOT_READY,
        L"it tells of a movement to the right and up, all of it and once"
    );

    const BOOLEAN pressed = comes(pointer, &state) && state_is(&state, 0, 0, 0, TRUE);

    check(
        pressed && comes(pointer, &state) && state_is(&state, 0, 0, 0, FALSE), L"of its left button, pressed and let go"
    );

    all.X = 0;
    all.Y = 0;

    while (all.Z < 2 && comes(pointer, &state))
    {
        add(&all, &state);
    }

    check(state_is(&all, 0, 0, 2, FALSE), L"and of its wheel, turned away from the hand");

    UINTN which = 9;
    INPUT* keys = (INPUT*)g_system->ConIn;
    UINT16 key[2] = {0, 0};

    boot->WaitForEvent(1, &keys->WaitForKey, &which);

    const EFI_STATUS typed = keys->ReadKeyStroke(keys, key);
    check(typed == EFI_SUCCESS && key[1] == L'm', L"the keys come as before");
    boot->Stall(2000000);

    const BOOLEAN told = boot->CheckEvent(pointer->WaitForInput) == EFI_SUCCESS;

    check(
        told && pointer->Reset(pointer, FALSE) == EFI_SUCCESS && pointer->GetState(pointer, &state) == EFI_NOT_READY,
        L"a pointer that is reset has forgotten where it was moved"
    );
}

static VOID check_native_size(VOID)
{
    static EFI_GUID graphics_output = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    static EFI_GUID edid_active = {0xBD8C1056, 0x9F36, 0x44EC, {0x92, 0xA8, 0xA6, 0x33, 0x7F, 0x81, 0x79, 0x86}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_GRAPHICS_OUTPUT_PROTOCOL* display = NULL;
    const DISPLAY_IDENTITY* identity = NULL;

    boot->LocateProtocol(&graphics_output, NULL, (VOID**)&display);
    boot->LocateProtocol(&edid_active, NULL, (VOID**)&identity);

    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* now = display->Mode->Info;

    check(
        now->HorizontalResolution == 1920 && now->VerticalResolution == 1080 && now->PixelsPerScanLine == 1920
            && display->Mode->FrameBufferSize >= 1920 * 1080 * 4,
        L"the display starts in the size it was made for"
    );

    UINTN columns = 0;
    UINTN rows = 0;

    const EFI_STATUS text = g_system->ConOut->QueryMode(
        g_system->ConOut, (UINTN)g_system->ConOut->Mode->MaxMode - 1, &columns, &rows
    );

    check(text == EFI_SUCCESS && columns == 240 && rows == 56, L"the console has a mode that fills it");

    // The timing is 1920 + 160 by 1080 + 31 at 138.5 MHz, VESA's with reduced blanking for this size.
    UINT8 sum = 0;

    for (UINTN i = 0; i < 128; ++i)
    {
        sum = (UINT8)(sum + identity->Data[i]);
    }

    const UINT8* timing = identity->Data + 54;
    static const UINT8 expected[12] = {0x1A, 0x36, 0x80, 0xA0, 0x70, 0x38, 0x1F, 0x40, 0x30, 0x20, 0x35, 0x00};

    check(
        identity->Size == 128 && sum == 0 && same_bytes(timing, expected, sizeof(expected)) && identity->Data[21] == 50
            && identity->Data[22] == 28,
        L"and it says of itself what that size is, and how it is shown"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    const CHAR16 option = loaded->LoadOptionsSize > 2 ? *(const CHAR16*)loaded->LoadOptions : L' ';

    if (option == L'd')
    {
        check_native_size();
        return;
    }

    check_mouse(option == L'm');
}
