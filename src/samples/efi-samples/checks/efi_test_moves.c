#include "efi_checks.h"

#include <intrin.h>

// The registers of the machine's PCI devices are put elsewhere, as a system may, and stay a while at every place: a
// machine that is put away there has to find them there again, and nothing where they were.

enum
{
    CARD = 3 << 11,
    DISPLAY = 2 << 11,
    STORAGE = (0x1F << 11) | (2 << 8),
    COMMAND = 0x04,
    DECODES_MEMORY = 2,
    CARD_BASE = 0x10,
    DISPLAY_BASE = 0x10,
    ADDRESS_OF_MEMORY = ~0xF,
    STORAGE_BASE = 0x24,
    // A register of each that only that device has.
    AHCI_VERSION = 0x10,
    FLOW_TIME = 0x0170,
    MARK = 0x1234,
};

#define NOTHING      0xFFFFFFFFU
#define MEGABYTE     0x100000U
#define CARD_SIZE    0x20000U
#define DISPLAY_SIZE 0x1000000U
#define FREE_PLACE   0xFD000000U

static UINT32 configuration(UINT32 function, UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | function | offset);
    return __indword(0xCFC);
}

static VOID configure(UINT32 function, UINT32 offset, UINT32 value)
{
    __outdword(0xCF8, 0x80000000 | function | offset);
    __outdword(0xCFC, value);
}

static UINT32 value_at(UINT32 address)
{
    return *(volatile UINT32*)(UINT64)address;
}

// Some thousand instructions, longer than the shortest stretch of a run.
static VOID stay(VOID)
{
    for (volatile UINTN i = 0; i < 1000; ++i)
    {
    }
}

// Whether a register has its value before and after a while in which another machine may have taken over.
static BOOLEAN stays(UINT32 address, UINT32 value)
{
    const BOOLEAN before = value_at(address) == value;

    stay();

    return before && value_at(address) == value;
}

static VOID check_controller(UINT32 base, UINT32 version)
{
    const UINT32 command = configuration(STORAGE, COMMAND) & 0xFFFF;
    configure(STORAGE, COMMAND, command & ~(UINT32)DECODES_MEMORY);

    const BOOLEAN off = stays(base + AHCI_VERSION, NOTHING);

    configure(STORAGE, COMMAND, command);

    check(
        off && stays(base + AHCI_VERSION, version),
        L"the disk controller's registers are gone while it decodes no memory"
    );

    const UINT32 below = base - MEGABYTE;
    configure(STORAGE, STORAGE_BASE, below);

    const BOOLEAN left = stays(base + AHCI_VERSION, NOTHING);
    const BOOLEAN moved = stays(below + AHCI_VERSION, version);

    configure(STORAGE, STORAGE_BASE, base);

    check(
        left && moved && stays(base + AHCI_VERSION, version) && value_at(below + AHCI_VERSION) == NOTHING,
        L"they are at the place they are moved to, and nothing is where they were"
    );
}

static VOID check_exchange(UINT32 storage, UINT32 version)
{
    // Beside the controller's own place are the registers of another device.
    const UINT32 below = storage - MEGABYTE;
    const UINT32 card = configuration(CARD, CARD_BASE);
    const UINT32 over_storage = below & ~(CARD_SIZE - 1);

    configure(STORAGE, STORAGE_BASE, below);
    *(volatile UINT32*)(UINT64)(card + FLOW_TIME) = MARK;

    configure(CARD, CARD_BASE, FREE_PLACE);
    configure(STORAGE, STORAGE_BASE, card);

    const BOOLEAN followed = stays(card + AHCI_VERSION, version) && stays(FREE_PLACE + FLOW_TIME, MARK);

    configure(CARD, CARD_BASE, over_storage);

    const BOOLEAN exchanged = stays(card + AHCI_VERSION, version) && stays(over_storage + FLOW_TIME, MARK)
        && stays(FREE_PLACE + FLOW_TIME, NOTHING);

    configure(CARD, CARD_BASE, FREE_PLACE);
    configure(STORAGE, STORAGE_BASE, storage);
    configure(CARD, CARD_BASE, card);

    check(
        followed && exchanged && stays(storage + AHCI_VERSION, version) && stays(card + FLOW_TIME, MARK),
        L"two devices exchange their places, and take them back"
    );
}

// The memory of the display adapter goes with all that is in it.
static VOID check_display_memory(VOID)
{
    const UINT32 base = configuration(DISPLAY, DISPLAY_BASE) & (UINT32)ADDRESS_OF_MEMORY;
    const UINT32 last = base + DISPLAY_SIZE - sizeof(UINT32);
    const UINT32 kept = value_at(last);

    *(volatile UINT32*)(UINT64)last = MARK;
    configure(DISPLAY, DISPLAY_BASE, FREE_PLACE);

    const BOOLEAN moved = stays(FREE_PLACE + DISPLAY_SIZE - sizeof(UINT32), MARK) && value_at(last) == NOTHING;

    *(volatile UINT32*)(UINT64)(FREE_PLACE + DISPLAY_SIZE - sizeof(UINT32)) = kept;
    configure(DISPLAY, DISPLAY_BASE, base);

    check(
        moved && stays(last, kept) && value_at(FREE_PLACE + DISPLAY_SIZE - sizeof(UINT32)) == NOTHING,
        L"the display's memory is moved with what is in it, and back"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    const UINT32 storage = configuration(STORAGE, STORAGE_BASE);
    const UINT32 version = value_at(storage + AHCI_VERSION);

    check(version != NOTHING && version != 0, L"the disk controller says which version of AHCI it is made by");
    check_controller(storage, version);
    check_display_memory();

    if (configuration(CARD, 0) != NOTHING)
    {
        check_exchange(storage, version);
    }
}
