#include "efi_checks.h"

#include <intrin.h>

// A loop that writes into the instructions it has just run: the processor begins the one that writes again, with the
// code as it is then, and it is one instruction all the same.

enum
{
    SIZE_OF_CODE = 23,
    DISPLACEMENT = 14,
    TO_THE_CODE = -8,
    BEHIND_THE_CODE = 0x40,
    INSTRUCTIONS_OF_A_TURN = 5,
};

typedef UINT64 (*FUNCTION)(void);

static VOID put_code(volatile UINT8* place, INT32 displacement)
{
    // mov ecx, 100; xor eax, eax; again: add rax, 1; nop; mov byte [the 1 or behind the code], cl; dec ecx; jnz again;
    // ret
    static const UINT8 code[SIZE_OF_CODE] = {0xB9, 0x64, 0x00, 0x00, 0x00, 0x31, 0xC0, 0x48, 0x83, 0xC0, 0x01, 0x90,
                                             0x88, 0x0D, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xC9, 0x75, 0xF1, 0xC3};

    for (UINTN i = 0; i < sizeof(code); ++i)
    {
        place[i] = code[i];
    }

    for (UINTN i = 0; i < sizeof(INT32); ++i)
    {
        place[DISPLACEMENT + i] = (UINT8)(displacement >> (8 * i));
    }
}

// Not a part of its caller: what lies between the two readings is the same code for every function.
static __declspec(noinline) UINT64 time_of(FUNCTION function, UINT64* answer)
{
    const UINT64 begin = __rdtsc();

    *answer = function();

    return __rdtsc() - begin;
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    EFI_PHYSICAL_ADDRESS place = 0;

    if (g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &place) != EFI_SUCCESS)
    {
        check(FALSE, L"there is a page for code");
        return;
    }

    BOOLEAN right = TRUE;
    BOOLEAN in_time = TRUE;
    const EFI_EVENT timer = begin_time();

    for (UINTN i = 0; i < 20; ++i)
    {
        UINT64 unchanged = 0;
        UINT64 changed = 0;

        put_code((volatile UINT8*)place, BEHIND_THE_CODE);

        const UINT64 usual = time_of((FUNCTION)place, &unchanged);

        put_code((volatile UINT8*)place, TO_THE_CODE);
        in_time = in_time && time_of((FUNCTION)place, &changed) == usual && usual > 100 * INSTRUCTIONS_OF_A_TURN;

        // The first turn adds 1, and each one behind it what the turn before has written: 100 down to 2.
        right = right && unchanged == 100 && changed == 1 + 100 * 101 / 2 - 1;
    }

    g_system->BootServices->CloseEvent(timer);
    check(right, L"a loop that writes into the instructions it has just run goes by what it has written");
    check(in_time, L"it takes the time of one that writes elsewhere");
}
