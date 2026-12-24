#include "efi_checks.h"

// What the machine's ACPI tables say of its processor, and where the tables are found.

enum
{
    LOCAL_APIC = 0,
    FIRST_ENTRY = 0x2C,
    DSDT = 0x28,
    PROFILE = 0x2D,
    LEVEL2_LATENCY = 0x60,
    LEVEL3_LATENCY = 0x62,
    X_DSDT = 0x8C,
    DESKTOP = 1,
    NO_LEVEL2 = 101,
    NO_LEVEL3 = 1001,
};

static EFI_GUID g_acpi1 = {0xEB9D2D30, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static EFI_GUID g_acpi2 = EFI_ACPI_20_TABLE_GUID;

static UINT16 word_at(const VOID* table, UINTN place)
{
    UINT16 value = 0;
    g_system->BootServices->CopyMem(&value, (VOID*)((const UINT8*)table + place), sizeof(value));

    return value;
}

static UINT32 double_word_at(const VOID* table, UINTN place)
{
    UINT32 value = 0;
    g_system->BootServices->CopyMem(&value, (VOID*)((const UINT8*)table + place), sizeof(value));

    return value;
}

static const UINT8* find_bytes(const UINT8* from, const UINT8* end, const VOID* bytes, UINTN size)
{
    for (; from + size <= end; ++from)
    {
        if (same_bytes(from, bytes, size))
        {
            return from;
        }
    }

    return NULL;
}

// The number a name of the namespace stands for, when it is one byte (ACPI 6.5, 20.2.3: ZeroOp, OneOp and BytePrefix).
static UINT32 small_number_behind(const UINT8* name)
{
    const UINT8* value = name + 4;
    return value[0] <= 1 ? value[0] : value[0] == 0x0A ? value[1] : 0xFFFFFFFF;
}

static UINT32 processor_of_controllers(const ACPI_TABLE_HEADER* controllers)
{
    const UINT8* table = (const UINT8*)controllers;

    for (UINTN at = FIRST_ENTRY; at < controllers->Length; at += table[at + 1])
    {
        if (table[at] == LOCAL_APIC)
        {
            return table[at + 2];
        }
    }

    return 0xFFFFFFFE;
}

static VOID check_processor(const ACPI_TABLE_HEADER* fixed)
{
    const ACPI_TABLE_HEADER* controllers = find_description_table("APIC");
    const ACPI_TABLE_HEADER* space = (const ACPI_TABLE_HEADER*)(UINTN)double_word_at(fixed, DSDT);
    const UINT8* end = (const UINT8*)space + space->Length;

    // A device is its name and what it has: each a NameOp, a name and a value, here a text and a number.
    static const char identity[] = "\x08_HID\x0D\x41\x43PI0007";
    const UINT8* device = find_bytes((const UINT8*)(space + 1), end, "CPU0", 4);
    const UINT8* number = device != NULL ? find_bytes(device, end, "_UID", 4) : NULL;

    check(
        number == device + 4 + sizeof(identity) + 1 && same_bytes(device + 4, identity, sizeof(identity)),
        L"the namespace has a processor"
    );

    check(
        number != NULL && controllers != NULL && small_number_behind(number) == processor_of_controllers(controllers),
        L"it is the one that has the local APIC"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (void)image, (void)loaded;

    const ACPI_ROOT_POINTER* root = (const ACPI_ROOT_POINTER*)find_configuration_table(&g_acpi1);

    check(
        root != NULL && root == find_configuration_table(&g_acpi2) && same_bytes(root->Signature, "RSD PTR ", 8),
        L"programs of ACPI 1.0 find the tables too"
    );

    const ACPI_TABLE_HEADER* fixed = find_description_table("FACP");

    check(
        fixed != NULL && ((const UINT8*)fixed)[PROFILE] == DESKTOP && word_at(fixed, LEVEL2_LATENCY) == NO_LEVEL2
            && word_at(fixed, LEVEL3_LATENCY) == NO_LEVEL3
            && double_word_at(fixed, DSDT) == double_word_at(fixed, X_DSDT),
        L"it is a desktop PC without the deeper states of an idle processor"
    );

    if (fixed != NULL)
    {
        check_processor(fixed);
    }
}
