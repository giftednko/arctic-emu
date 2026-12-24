#include "efi_checks.h"

#include <intrin.h>

// The display adapter by its registers (QEMU's docs/specs/standard-vga.rst) beside the firmware's graphics output,
// which is the same display. The program leaves the adapter in a mode of its own, of which the run's last picture is.

enum
{
    ADAPTER = 2 << 11,
    COMMAND = 0x04,
    MEMORY_BAR = 0x10,
    REGISTERS_BAR = 0x18,
    MEMORY_ENABLED = 0x2,

    DESCRIPTION_SIZE = 128,
    INTERFACE = 0x500 / 2,
    WIDTH = INTERFACE + 1,
    HEIGHT = INTERFACE + 2,
    DEPTH = INTERFACE + 3,
    ENABLE = INTERFACE + 4,
    LINE_WIDTH = INTERFACE + 6,
    LEFT = INTERFACE + 8,
    TOP = INTERFACE + 9,
    MEMORY_SIZE = INTERFACE + 10,
};

typedef struct
{
    UINT32 SizeOfEdid;
    UINT8* Edid;
} EDID;

static UINT32 configuration(UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | ADAPTER | offset);
    return __indword(0xCFC);
}

static VOID set_configuration(UINT32 offset, UINT32 value)
{
    __outdword(0xCF8, 0x80000000 | ADAPTER | offset);
    __outdword(0xCFC, value);
}

static VOID check_memory(volatile UINT32* pixels)
{
    const UINT32 base = configuration(MEMORY_BAR);
    const UINT32 command = configuration(COMMAND);
    const UINT32 size = 0x1000000;
    const UINT32 last = pixels[size / 4 - 1];

    pixels[size / 4 - 1] = 0x00ABCDEF;

    set_configuration(COMMAND, command & ~(UINT32)MEMORY_ENABLED);
    set_configuration(MEMORY_BAR, 0xFFFFFFFF);

    const UINT32 sized = configuration(MEMORY_BAR);
    const UINT32 silent = pixels[size / 4 - 1];
    volatile UINT32* moved = pixels + 4 * (size / 4);

    set_configuration(MEMORY_BAR, base + 4 * size);
    set_configuration(COMMAND, command);

    const UINT32 there = moved[size / 4 - 1];
    const UINT32 left = pixels[size / 4 - 1];

    moved[size / 4 - 1] = 0x00FEDCBA;
    set_configuration(MEMORY_BAR, base);

    check(
        (base & 0xF) == 8 && sized == (0xFF000000 | 8) && silent == 0xFFFFFFFF && there == 0x00ABCDEF
            && left == 0xFFFFFFFF && pixels[size / 4 - 1] == 0x00FEDCBA,
        L"the picture's memory answers where its base address register puts it, and keeps the picture when it is off "
        L"or moved"
    );

    pixels[size / 4 - 1] = last;
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    static EFI_GUID graphics_output = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    static EFI_GUID edid_active = {0xBD8C1056, 0x9F36, 0x44EC, {0x92, 0xA8, 0xA6, 0x33, 0x7F, 0x81, 0x79, 0x86}};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_GRAPHICS_OUTPUT_PROTOCOL* display = NULL;
    EDID* description = NULL;

    boot->LocateProtocol(&graphics_output, NULL, (VOID**)&display);
    boot->LocateProtocol(&edid_active, NULL, (VOID**)&description);

    const UINT32 base = configuration(MEMORY_BAR) & ~0xFU;
    volatile UINT16* registers = (volatile UINT16*)(UINT64)(configuration(REGISTERS_BAR) & ~0xFU);

    const BOOLEAN is_there = configuration(0) == 0x11111234 && configuration(8) >> 24 == 3 && base != 0
        && registers != NULL;

    check(
        is_there && display->Mode->FrameBufferBase == base,
        L"the display is an adapter on the PCI bus, whose memory is the frame buffer of the graphics output"
    );

    if (!is_there)
    {
        return;
    }

    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* mode = display->Mode->Info;

    const BOOLEAN first = registers[WIDTH] == mode->HorizontalResolution
        && registers[HEIGHT] == mode->VerticalResolution;

    const UINT32 number = display->Mode->Mode;
    display->SetMode(display, number == 0 ? 1 : 0);

    const BOOLEAN second = registers[WIDTH] == mode->HorizontalResolution
        && registers[HEIGHT] == mode->VerticalResolution;

    display->SetMode(display, number);

    check(
        (registers[INTERFACE] & 0xFFF0) == 0xB0C0 && first && second && registers[DEPTH] == 32
            && (registers[ENABLE] & 1) != 0 && registers[MEMORY_SIZE] == 0x100,
        L"its registers have the mode the graphics output is in, and the size of its memory"
    );

    check(
        description->SizeOfEdid == DESCRIPTION_SIZE
            && same_bytes((const VOID*)registers, description->Edid, DESCRIPTION_SIZE),
        L"it hands on what the display tells of itself"
    );

    check_memory((volatile UINT32*)(UINT64)base);

    registers[ENABLE] = 0;
    registers[INTERFACE] = 0;
    registers[WIDTH] = 1152;
    registers[HEIGHT] = 864;
    registers[LINE_WIDTH] = 1200;
    registers[LEFT] = 16;
    registers[TOP] = 800;
    registers[ENABLE] = 0x41;

    volatile UINT32* shown = (volatile UINT32*)(UINT64)base + 800 * 1200 + 16;
    shown[0] = 0xFF123456;
    shown[1152] = 0x00FFFFFF;
    shown[863 * 1200 + 1151] = 0x00654321;

    check(
        registers[WIDTH] == 1152 && registers[LINE_WIDTH] == 1200 && (registers[INTERFACE] & 0xFFF0) == 0xB0C0,
        L"it takes a mode the firmware does not have"
    );
}
