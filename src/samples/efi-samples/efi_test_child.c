#include "efi.h"

#include <intrin.h>

// The image the other samples load. Its load options say what it does: "exit" leaves through the Exit service with a
// status of its own, "reset" resets the machine through the reset register the fixed ACPI table names, anything else
// returns a status from the entry point. What it prints lies in its code section, where the hook sample writes over
// it.

#pragma comment(linker, "/MERGE:.rdata=.text")

static const CHAR16 g_greeting[] = L"child: original\r\n";

#define CHILD_RETURNED 0x51
#define CHILD_EXITED   0x52

static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* system)
{
    g_system = system;
    print(g_greeting);

    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;

    if (system->BootServices->HandleProtocol(image, &g_loaded_image, (VOID**)&loaded) != EFI_SUCCESS)
    {
        return EFI_ABORTED;
    }

    const CHAR16* options = (const CHAR16*)loaded->LoadOptions;

    if (options && loaded->LoadOptionsSize >= 5 * sizeof(CHAR16) && same_bytes(options, L"exit", 4 * sizeof(CHAR16)))
    {
        system->BootServices->Exit(image, CHILD_EXITED, 0, NULL);
        return EFI_ABORTED;
    }

    if (options && loaded->LoadOptionsSize >= 6 * sizeof(CHAR16) && same_bytes(options, L"reset", 5 * sizeof(CHAR16)))
    {
        const UINT8* fixed = (const UINT8*)find_description_table("FACP");
        UINT32 flags = 0;
        UINT64 port = 0;

        if (fixed != NULL)
        {
            system->BootServices->CopyMem(&flags, (VOID*)(fixed + 112), 4);
            system->BootServices->CopyMem(&port, (VOID*)(fixed + 116 + 4), 8);
        }

        if ((flags & (1U << 10)) != 0 && fixed[116] == 1 && fixed[117] == 8)
        {
            __outbyte((UINT16)port, fixed[128]);
        }

        print(L"child: not reset\r\n");

        return EFI_ABORTED;
    }

    return CHILD_RETURNED;
}
