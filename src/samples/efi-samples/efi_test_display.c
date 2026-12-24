#include "efi.h"

// The machine's display: the firmware's Graphics Output Protocol (UEFI 2.10, 12.9) and the frame buffer behind it,
// each checked against the other.

enum
{
    FILL = 0,
    VIDEO_TO_BUFFER = 1,
    BUFFER_TO_VIDEO = 2,
    VIDEO_TO_VIDEO = 3,
    BLUE_GREEN_RED = 1,
    COLOUR = 0x00112233,
    OWN_PIXEL = 0x00ABCDEF,
    UNTOUCHED = 0x55555555,
    ROW = 8,
};

static EFI_GUID g_graphics_output = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
static EFI_GUID g_device_path = EFI_DEVICE_PATH_PROTOCOL_GUID;
static EFI_GRAPHICS_OUTPUT_PROTOCOL* g_display;
static UINT32 g_pixels[ROW * ROW];

static volatile UINT32* pixel_at(UINTN x, UINTN y)
{
    const EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE* mode = g_display->Mode;
    return (volatile UINT32*)mode->FrameBufferBase + y * mode->Info->PixelsPerScanLine + x;
}

static UINT32 colour_at(UINTN x, UINTN y)
{
    return *pixel_at(x, y) & 0x00FFFFFF;
}

static UINT32 colour_in(UINTN x, UINTN y)
{
    return g_pixels[y * ROW + x] & 0x00FFFFFF;
}

// What the buffer has at a place, so that a pixel on the screen says where in the buffer it came from.
static UINT32 pattern(UINTN x, UINTN y)
{
    return (UINT32)(((y + 1) << 16) | (x + 1));
}

static const EFI_DEVICE_PATH_PROTOCOL* next_node(const EFI_DEVICE_PATH_PROTOCOL* node)
{
    return (const EFI_DEVICE_PATH_PROTOCOL*)((const UINT8*)node + node->Length[0] + ((UINTN)node->Length[1] << 8));
}

VOID check_display(VOID (*check)(BOOLEAN condition, const CHAR16* text))
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    if (boot->LocateProtocol(&g_graphics_output, NULL, (VOID**)&g_display) != EFI_SUCCESS || g_display == NULL)
    {
        check(FALSE, L"the firmware has a graphics output");
        return;
    }

    EFI_HANDLE* handles = NULL;
    UINTN count = 0;
    BOOLEAN same = TRUE;
    BOOLEAN on_console = FALSE;
    BOOLEAN on_device = FALSE;

    boot->LocateHandleBuffer(ByProtocol, &g_graphics_output, NULL, &count, &handles);

    for (UINTN i = 0; i < count; ++i)
    {
        VOID* interface = NULL;
        EFI_DEVICE_PATH_PROTOCOL* path = NULL;

        same = same && boot->HandleProtocol(handles[i], &g_graphics_output, &interface) == EFI_SUCCESS
            && interface == g_display;

        if (handles[i] == g_system->ConsoleOutHandle)
        {
            on_console = TRUE;
        }
        else if (boot->HandleProtocol(handles[i], &g_device_path, (VOID**)&path) == EFI_SUCCESS && path != NULL)
        {
            // From a root bridge of ACPI to the address of an output of the adapter, which is a node of ACPI too.
            const EFI_DEVICE_PATH_PROTOCOL* last = path;

            for (const EFI_DEVICE_PATH_PROTOCOL* node = path; node->Type != 0x7F; node = next_node(node))
            {
                last = node;
            }

            on_device = path->Type == 2 && path->SubType == 1 && last->Type == 2 && last->SubType == 3;
        }
    }

    if (handles != NULL)
    {
        boot->FreePool(handles);
    }

    check(
        count == 2 && same && on_console && on_device,
        L"the graphics output is on a device of its own, whose path ends at an output of a display adapter, and on the "
        L"console"
    );

    const EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE* mode = g_display->Mode;
    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* first = mode->Info;
    EFI_PHYSICAL_ADDRESS frame_buffer = mode->FrameBufferBase;

    check(
        mode->MaxMode >= 2 && mode->Mode < mode->MaxMode && mode->SizeOfInfo == sizeof(*first) && first->Version == 0
            && first->PixelFormat == BLUE_GREEN_RED && first->HorizontalResolution >= 640
            && first->VerticalResolution >= 480 && first->PixelsPerScanLine >= first->HorizontalResolution
            && frame_buffer != 0
            && mode->FrameBufferSize >= (UINTN)first->PixelsPerScanLine * first->VerticalResolution * sizeof(UINT32)
            && (boot->AllocatePages(AllocateAddress, EfiLoaderData, 1, &frame_buffer) & EFI_ERROR_BIT) != 0,
        L"the display's mode is described: its size, pixels of blue, green and red, and a frame buffer that is not "
        L"memory to allocate"
    );

    // Every mode, and among them the one this goes on with.
    BOOLEAN described = TRUE;
    UINT32 wanted = mode->MaxMode;

    for (UINT32 number = 0; number < mode->MaxMode; ++number)
    {
        UINTN size = 0;
        EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* information = NULL;

        if (g_display->QueryMode(g_display, number, &size, &information) != EFI_SUCCESS || information == NULL
            || information == first || size != sizeof(*information))
        {
            described = FALSE;
            continue;
        }

        described = described && information->HorizontalResolution != 0 && information->VerticalResolution != 0
            && information->PixelsPerScanLine >= information->HorizontalResolution
            && information->PixelFormat == BLUE_GREEN_RED
            && (number != mode->Mode || same_bytes(information, first, sizeof(*information)));

        if (information->HorizontalResolution == 800 && information->VerticalResolution == 600 && number != mode->Mode)
        {
            wanted = number;
        }

        described = described && boot->FreePool(information) == EFI_SUCCESS;
    }

    UINTN size = 0;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* information = NULL;

    check(
        described && wanted != mode->MaxMode
            && g_display->QueryMode(g_display, mode->MaxMode, &size, &information) == EFI_INVALID_PARAMETER
            && g_display->QueryMode(g_display, 0, NULL, &information) == EFI_INVALID_PARAMETER
            && g_display->QueryMode(g_display, 0, &size, NULL) == EFI_INVALID_PARAMETER,
        L"QueryMode describes every mode in memory the caller frees, and refuses a mode the display does not have"
    );

    if (wanted == mode->MaxMode)
    {
        return;
    }

    *pixel_at(5, 5) = OWN_PIXEL;

    const UINT32 before = mode->Mode;
    const EFI_STATUS refused = g_display->SetMode(g_display, mode->MaxMode);
    const BOOLEAN kept = mode->Mode == before && colour_at(5, 5) == OWN_PIXEL;
    const EFI_STATUS set = g_display->SetMode(g_display, wanted);
    const UINTN width = mode->Info->HorizontalResolution;
    const UINTN height = mode->Info->VerticalResolution;

    check(
        refused == EFI_UNSUPPORTED && kept && set == EFI_SUCCESS && mode->Mode == wanted && width == 800
            && height == 600 && mode->FrameBufferSize >= width * height * sizeof(UINT32) && colour_at(5, 5) == 0,
        L"SetMode changes the mode and blanks the screen, and refuses a mode the display does not have"
    );

    // The console writes its answers below what is drawn here.
    g_system->ConOut->SetCursorPosition(g_system->ConOut, 0, 10);

    UINT32 colour = COLOUR;
    const EFI_STATUS filled = g_display->Blt(g_display, &colour, FILL, 0, 0, 10, 20, 30, 40, 0);
    BOOLEAN inside = TRUE;

    for (UINTN y = 20; y < 60; ++y)
    {
        for (UINTN x = 10; x < 40; ++x)
        {
            inside = inside && colour_at(x, y) == COLOUR;
        }
    }

    check(
        filled == EFI_SUCCESS && inside && colour_at(9, 20) == 0 && colour_at(40, 20) == 0 && colour_at(10, 19) == 0
            && colour_at(10, 60) == 0,
        L"a rectangle filled through Blt is in the frame buffer, pixel for pixel, and nothing around it"
    );

    // The screen from (8, 18) on goes to the buffer from (1, 1) on: the rectangle's corner at (10, 20) is at (3, 3).
    for (UINTN i = 0; i < ROW * ROW; ++i)
    {
        g_pixels[i] = UNTOUCHED;
    }

    const EFI_STATUS read = g_display->Blt(
        g_display, g_pixels, VIDEO_TO_BUFFER, 8, 18, 1, 1, 4, 4, ROW * sizeof(UINT32)
    );

    check(
        read == EFI_SUCCESS && colour_in(1, 1) == 0 && colour_in(2, 3) == 0 && colour_in(3, 2) == 0
            && colour_in(3, 3) == COLOUR && colour_in(4, 4) == COLOUR && g_pixels[0] == UNTOUCHED
            && g_pixels[1 * ROW] == UNTOUCHED && g_pixels[1 * ROW + 5] == UNTOUCHED
            && g_pixels[5 * ROW + 1] == UNTOUCHED,
        L"Blt reads a part of the screen into a place of a buffer whose rows are as long as the caller says"
    );

    for (UINTN i = 0; i < ROW * ROW; ++i)
    {
        g_pixels[i] = pattern(i % ROW, i / ROW);
    }

    const EFI_STATUS drawn = g_display->Blt(
        g_display, g_pixels, BUFFER_TO_VIDEO, 2, 3, 100, 100, 4, 2, ROW * sizeof(UINT32)
    );

    // Without a length of the rows, a row is as long as the rectangle is wide.
    const EFI_STATUS packed = g_display->Blt(g_display, g_pixels, BUFFER_TO_VIDEO, 0, 0, 120, 100, 4, 2, 0);

    check(
        drawn == EFI_SUCCESS && colour_at(100, 100) == pattern(2, 3) && colour_at(103, 101) == pattern(5, 4)
            && colour_at(99, 100) == 0 && colour_at(104, 100) == 0 && colour_at(100, 102) == 0 && packed == EFI_SUCCESS
            && colour_at(120, 100) == pattern(0, 0) && colour_at(123, 101) == pattern(7, 0),
        L"Blt draws a part of a buffer onto the screen"
    );

    // Two pixels to the right, onto itself: what is moved is what was there before.
    const EFI_STATUS moved = g_display->Blt(g_display, NULL, VIDEO_TO_VIDEO, 100, 100, 102, 100, 4, 2, 0);

    check(
        moved == EFI_SUCCESS && colour_at(100, 100) == pattern(2, 3) && colour_at(101, 100) == pattern(3, 3)
            && colour_at(102, 100) == pattern(2, 3) && colour_at(104, 100) == pattern(4, 3)
            && colour_at(105, 101) == pattern(5, 4) && colour_at(106, 100) == 0,
        L"Blt moves a part of the screen onto itself"
    );

    check(
        g_display->Blt(g_display, &colour, FILL, 0, 0, width - 1, 0, 2, 1, 0) == EFI_INVALID_PARAMETER
            && g_display->Blt(g_display, &colour, FILL, 0, 0, 0, height, 1, 1, 0) == EFI_INVALID_PARAMETER
            && g_display->Blt(g_display, g_pixels, VIDEO_TO_BUFFER, width, 0, 0, 0, 1, 1, 0) == EFI_INVALID_PARAMETER
            && g_display->Blt(g_display, &colour, FILL, 0, 0, 0, 0, 0, 1, 0) == EFI_INVALID_PARAMETER
            && g_display->Blt(g_display, &colour, VIDEO_TO_VIDEO + 1, 0, 0, 0, 0, 1, 1, 0) == EFI_INVALID_PARAMETER
            && colour_at(width - 1, 0) == 0 && colour_at(0, 0) == 0,
        L"Blt refuses a rectangle that leaves the screen or is empty, and an operation it does not have"
    );

    *pixel_at(200, 50) = OWN_PIXEL;
    g_pixels[0] = UNTOUCHED;

    check(
        g_display->Blt(g_display, g_pixels, VIDEO_TO_BUFFER, 200, 50, 0, 0, 1, 1, 0) == EFI_SUCCESS
            && colour_in(0, 0) == OWN_PIXEL,
        L"what a program writes into the frame buffer is on the screen Blt reads"
    );
}
