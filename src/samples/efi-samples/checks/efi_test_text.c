#include "efi_checks.h"

// The console's text on the display: each character is looked for in the frame buffer, where a console of 8 by 19
// pixels a character in the middle of the screen has it.

enum
{
    WIDTH = 8,
    HEIGHT = 19,
    BLACK = 0x000000,
    BLUE = 0x000098,
    GRAY = 0x989898,
    YELLOW = 0xFFFF00,
    YELLOW_ON_BLUE = 0x1E,
    GRAY_ON_BLACK = 0x07,
};

#define UNKNOWN_GLYPH 1

static EFI_GRAPHICS_OUTPUT_PROTOCOL* g_display;
static EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* g_out;
static UINTN g_columns = 80;
static UINTN g_rows = 25;

static UINT32 pixel_of(UINTN column, UINTN row, UINTN x, UINTN y)
{
    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* mode = g_display->Mode->Info;
    const UINTN left = (mode->HorizontalResolution - g_columns * WIDTH) / 2 + column * WIDTH + x;
    const UINTN top = (mode->VerticalResolution - g_rows * HEIGHT) / 2 + row * HEIGHT + y;

    return ((volatile UINT32*)g_display->Mode->FrameBufferBase)[top * mode->PixelsPerScanLine + left] & 0x00FFFFFF;
}

static UINTN count_in(UINTN column, UINTN row, UINT32 color)
{
    UINTN count = 0;

    for (UINTN i = 0; i < WIDTH * HEIGHT; ++i)
    {
        count += pixel_of(column, row, i % WIDTH, i / WIDTH) == color ? 1 : 0;
    }

    return count;
}

static BOOLEAN is_all(UINTN column, UINTN row, UINT32 color)
{
    return count_in(column, row, color) == WIDTH * HEIGHT;
}

static BOOLEAN same_cells(UINTN column, UINTN row, UINTN other_column, UINTN other_row)
{
    for (UINTN i = 0; i < WIDTH * HEIGHT; ++i)
    {
        if (pixel_of(column, row, i % WIDTH, i / WIDTH) != pixel_of(other_column, other_row, i % WIDTH, i / WIDTH))
        {
            return FALSE;
        }
    }

    return TRUE;
}

static EFI_STATUS put(UINTN column, UINTN row, const CHAR16* text)
{
    g_out->SetCursorPosition(g_out, column, row);
    return g_out->OutputString(g_out, text);
}

static BOOLEAN is_at(const EFI_SIMPLE_TEXT_OUTPUT_MODE* mode, INT32 column, INT32 row)
{
    return mode->CursorColumn == column && mode->CursorRow == row;
}

// The answers are kept until the screen may change.
static BOOLEAN g_answers[32];

static const CHAR16* g_texts[32];

static UINTN g_count;

static VOID keep(BOOLEAN condition, const CHAR16* text)
{
    g_answers[g_count] = condition;
    g_texts[g_count] = text;
    ++g_count;
}

static VOID check_cells(const EFI_SIMPLE_TEXT_OUTPUT_MODE* mode)
{
    g_out->EnableCursor(g_out, FALSE);
    g_out->SetAttribute(g_out, YELLOW_ON_BLUE);
    put(3, 2, L"\x2588 A");

    keep(
        is_all(3, 2, YELLOW) && is_all(4, 2, BLUE) && is_all(2, 2, BLACK) && is_all(3, 1, BLACK) && is_all(3, 3, BLACK),
        L"a character is drawn in its cell, in the colors of the attribute, and nothing around it"
    );

    const UINTN lit = count_in(5, 2, YELLOW);

    put(20, 7, L"AB");

    keep(
        lit > 10 && lit + count_in(5, 2, BLUE) == WIDTH * HEIGHT && same_cells(5, 2, 20, 7)
            && !same_cells(20, 7, 21, 7),
        L"a letter looks the same wherever it is, and not like another one"
    );

    put(10, 10, L"\x250C\x2500\x2510");
    put(10, 11, L"\x2502 \x2502");

    BOOLEAN joined = TRUE;
    UINTN lines = 0;

    for (UINTN y = 0; y < HEIGHT; ++y)
    {
        const BOOLEAN line = pixel_of(11, 10, 0, y) == YELLOW;
        lines += line ? 1 : 0;

        joined = joined && (pixel_of(10, 10, WIDTH - 1, y) == YELLOW) == line
            && (pixel_of(12, 10, 0, y) == YELLOW) == line;
    }

    for (UINTN x = 0; x < WIDTH; ++x)
    {
        joined = joined && pixel_of(10, 10, x, HEIGHT - 1) == pixel_of(10, 11, x, 0);
    }

    keep(
        joined && lines != 0 && lines < HEIGHT && count_in(10, 11, YELLOW) != 0,
        L"the lines of a frame meet at its corners"
    );

    keep(
        g_out->TestString(g_out, L"\x2554\x2551\x2591\x25BA\x2191 \xE9~\r\n\b") == EFI_SUCCESS
            && g_out->TestString(g_out, L"\x4E2D") == EFI_UNSUPPORTED
            && g_out->TestString(g_out, L"a\xE123") == EFI_UNSUPPORTED,
        L"TestString tells the characters the console has from others"
    );

    const EFI_STATUS unknown = put(
        30,
        7,
        L"A\x4E2D"
        L"B"
    );

    keep(
        unknown == UNKNOWN_GLYPH && is_at(mode, 32, 7) && same_cells(30, 7, 20, 7) && same_cells(31, 7, 21, 7),
        L"OutputString leaves out what the console does not have, and warns of it"
    );

    put(40, 7, L"\xFFF1");

    const BOOLEAN none = is_at(mode, 40, 7);

    put(40,
        7,
        L"\xFFF1"
        L"A\xFFF0"
        L"A");

    const BOOLEAN wide = is_at(mode, 43, 7) && same_cells(40, 7, 20, 7) && is_all(41, 7, BLUE)
        && same_cells(42, 7, 20, 7);

    put(50, 7, L"A");

    keep(
        none && wide && is_at(mode, 51, 7),
        L"a character printed wide takes two columns, and the switches for that take none"
    );

    put(79,
        7,
        L"\xFFF1"
        L"A");

    keep(
        is_all(79, 7, BLACK) && same_cells(0, 8, 20, 7) && is_at(mode, 2, 8),
        L"and it does not begin in the last column"
    );

    put(60, 5, L"");
    g_out->EnableCursor(g_out, TRUE);

    const UINTN shown = count_in(60, 5, BLACK);

    put(61, 5, L"");

    const BOOLEAN moved = is_all(60, 5, BLACK) && count_in(61, 5, BLACK) == shown;

    g_out->EnableCursor(g_out, FALSE);

    keep(
        shown < WIDTH * HEIGHT && shown != 0 && moved && is_all(61, 5, BLACK),
        L"the cursor is on the screen where it is, while it is enabled"
    );
}

static VOID check_scrolling(const EFI_SIMPLE_TEXT_OUTPUT_MODE* mode)
{
    g_out->SetAttribute(g_out, GRAY_ON_BLACK);
    g_out->ClearScreen(g_out);
    put(5, 1, L"A");
    put(6, 24, L"B");
    g_out->SetAttribute(g_out, YELLOW_ON_BLUE);
    put(7, 24, L"\n");

    const BOOLEAN up = is_at(mode, 7, 24) && count_in(5, 0, GRAY) > 10 && is_all(5, 1, BLACK)
        && count_in(6, 23, GRAY) > 10;

    keep(up && is_all(6, 24, BLUE) && is_all(0, 24, BLUE), L"a line feed in the last row moves the screen up by a row");
    put(79, 24, L"A");

    keep(
        is_at(mode, 0, 24) && count_in(5, 0, GRAY) == 0 && count_in(79, 23, YELLOW) > 10 && is_all(79, 24, BLUE),
        L"and so does a character in the last column of that row"
    );

    g_out->ClearScreen(g_out);

    const volatile UINT32* pixels = (const volatile UINT32*)g_display->Mode->FrameBufferBase;
    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* info = g_display->Mode->Info;
    BOOLEAN clear = TRUE;

    for (UINTN i = 0; i < (UINTN)info->PixelsPerScanLine * info->VerticalResolution; ++i)
    {
        clear = clear && (pixels[i] & 0x00FFFFFF) == BLUE;
    }

    keep(clear && is_at(mode, 0, 0), L"ClearScreen paints the whole display in the color of the background");
}

static VOID check_modes(const EFI_SIMPLE_TEXT_OUTPUT_MODE* mode)
{
    UINTN columns[5] = {0};
    UINTN rows[5] = {0};
    EFI_STATUS answers[5];

    for (UINTN i = 0; i < 5; ++i)
    {
        answers[i] = g_out->QueryMode(g_out, i, &columns[i], &rows[i]);
    }

    // 1024 by 768 pixels have 128 columns and 40 rows; the 80 by 50 of mode 1 has no room on it.
    keep(
        mode->MaxMode == 4 && answers[0] == EFI_SUCCESS && columns[0] == 80 && rows[0] == 25
            && answers[1] == EFI_UNSUPPORTED && answers[2] == EFI_SUCCESS && columns[2] == 100 && rows[2] == 31
            && answers[3] == EFI_SUCCESS && columns[3] == 128 && rows[3] == 40 && answers[4] == EFI_UNSUPPORTED,
        L"the console has the modes that fit on the display"
    );

    const EFI_STATUS refused = g_out->SetMode(g_out, 1);
    const BOOLEAN kept = mode->Mode == 0;

    g_out->SetAttribute(g_out, YELLOW_ON_BLUE);

    const EFI_STATUS set = g_out->SetMode(g_out, 3);

    g_columns = 128;
    g_rows = 40;
    put(126, 39, L"\x2588");

    const EFI_STATUS outside = g_out->SetCursorPosition(g_out, 128, 0);

    keep(
        refused == EFI_UNSUPPORTED && kept && set == EFI_SUCCESS && mode->Mode == 3 && outside == EFI_UNSUPPORTED
            && is_all(126, 39, YELLOW) && is_all(127, 39, BLUE) && is_all(0, 0, BLUE),
        L"SetMode gives the text another size, and clears the screen"
    );

    const UINT32 before = g_display->Mode->Mode;

    g_display->SetMode(g_display, 0);

    const EFI_STATUS back = g_out->SetMode(g_out, 0);

    g_columns = 80;
    g_rows = 25;
    put(4, 4, L"\x2588");

    keep(
        back == EFI_SUCCESS && g_display->Mode->Mode == before && is_all(4, 4, YELLOW),
        L"SetMode of the text takes the display back from a program that had set another mode"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    static EFI_GUID graphics_output = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;

    g_out = g_system->ConOut;

    if (g_system->BootServices->LocateProtocol(&graphics_output, NULL, (VOID**)&g_display) != EFI_SUCCESS)
    {
        check(FALSE, L"the firmware has a graphics output");
        return;
    }

    const EFI_SIMPLE_TEXT_OUTPUT_MODE* mode = g_out->Mode;
    check_cells(mode);
    check_scrolling(mode);
    check_modes(mode);

    g_out->Reset(g_out, FALSE);
    g_out->SetAttribute(g_out, GRAY_ON_BLACK);
    g_out->EnableCursor(g_out, TRUE);

    for (UINTN i = 0; i < g_count; ++i)
    {
        check(g_answers[i], g_texts[i]);
    }
}
