#include "efi_checks.h"

#include <intrin.h>

// The timers of the firmware, whose functions come by an interrupt: while the program computes and asks for nothing,
// while it is halted, and not while it keeps interrupts or their level out. With the option "still" the program halts
// for ever with nothing to wait for.

#define EFLAGS_CARRY        0x001ULL
#define EFLAGS_INTERRUPT    0x200ULL
#define EFLAGS_DIRECTION    0x400ULL

#define EfiBootServicesCode 3

#define TPL_APPLICATION     4
#define TPL_NOTIFY          16
#define TPL_HIGH_LEVEL      31

#define MILLISECONDS(count) ((count) * 10000ULL)

typedef struct
{
    volatile UINT64 calls;
    volatile UINT64 flags;
    volatile UINT64 first;
    volatile UINT64 last;
} TOLD;

static VOID EFIAPI tell(EFI_EVENT event, VOID* context)
{
    (VOID) event;

    TOLD* told = context;
    told->last = __rdtsc();
    told->first = told->calls == 0 ? told->last : told->first;
    told->flags = __readeflags();
    ++told->calls;
}

// What the time stamp counter counts in a millisecond, held against a wait.
static UINT64 g_millisecond;

// Computes for so long at most, or until a number is reached. Nothing in here asks the firmware for anything.
static BOOLEAN compute_until(const volatile UINT64* number, UINT64 wanted, UINT64 milliseconds)
{
    const UINT64 begin = __rdtsc();

    while (*number < wanted && __rdtsc() - begin < milliseconds * g_millisecond)
    {
    }

    return *number >= wanted;
}

static EFI_EVENT start_timer(
    EFI_BOOT_SERVICES* boot,
    UINTN level,
    EFI_EVENT_NOTIFY function,
    VOID* context,
    UINT32 kind,
    UINT64 time
)
{
    EFI_EVENT event = NULL;
    boot->CreateEvent(EVT_TIMER | EVT_NOTIFY_SIGNAL, level, function, context, &event);
    boot->SetTimer(event, kind, time);

    return event;
}

static BOOLEAN is_about(UINT64 ticks, UINT64 milliseconds)
{
    return ticks + g_millisecond / 10 >= milliseconds * g_millisecond && ticks <= (milliseconds + 2) * g_millisecond;
}

// --[ While the program computes
// ]--------------------------------------------------------------------------------------

static VOID check_computing(EFI_BOOT_SERVICES* boot, UINT64 flags_at_entry)
{
    check((flags_at_entry & EFLAGS_INTERRUPT) != 0, L"a program begins with interrupts on");

    TOLD once = {0};
    UINT64 begin = __rdtsc();
    EFI_EVENT event = start_timer(boot, TPL_CALLBACK, tell, &once, TimerRelative, MILLISECONDS(10));
    const BOOLEAN came = compute_until(&once.calls, 1, 100);

    check(
        came && is_about(once.first - begin, 10),
        L"the function of a timer runs while the program computes, at its time"
    );

    check((once.flags & EFLAGS_INTERRUPT) != 0 && (once.flags & EFLAGS_DIRECTION) == 0, L"it runs with interrupts on");
    compute_until(&once.calls, 2, 30);
    check(once.calls == 1, L"a timer that is set for once comes once");

    TOLD often = {0};

    boot->CloseEvent(event);
    event = start_timer(boot, TPL_CALLBACK, tell, &often, TimerPeriodic, MILLISECONDS(5));

    const BOOLEAN all = compute_until(&often.calls, 11, 200);

    boot->SetTimer(event, TimerCancel, 0);
    check(all && is_about(often.last - often.first, 50), L"a periodic timer comes again and again, by its period");

    const UINT64 before = often.calls;
    compute_until(&often.calls, before + 1, 30);
    check(often.calls == before, L"and no more once it is stopped");
    boot->CloseEvent(event);

    // The work in front of it lies in the same stretch of the run as the timer's beginning.
    TOLD late = {0};
    TOLD later = {0};

    event = start_timer(boot, TPL_CALLBACK, tell, &late, TimerRelative, MILLISECONDS(40));

    for (volatile UINT32 i = 0; i < 1000000; ++i)
    {
    }

    begin = __rdtsc();

    const EFI_EVENT second = start_timer(boot, TPL_CALLBACK, tell, &later, TimerRelative, MILLISECONDS(6));

    compute_until(&later.calls, 1, 100);
    compute_until(&late.calls, 1, 100);

    check(
        later.calls == 1 && late.calls == 1 && later.first - begin >= 6 * g_millisecond - g_millisecond / 10
            && later.first < late.first,
        L"a timer that is set behind long work has its whole time"
    );

    boot->CloseEvent(second);
    boot->CloseEvent(event);

    EFI_EVENT plain = NULL;
    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &plain);
    boot->SetTimer(plain, TimerRelative, MILLISECONDS(20));

    const UINT64 nothing = 0;
    compute_until(&nothing, 1, 30);

    check(
        boot->CheckEvent(plain) == EFI_SUCCESS, L"the time that is computed away counts for a timer without a function"
    );

    boot->CloseEvent(plain);
}

// --[ The registers
// ]---------------------------------------------------------------------------------------------------

typedef struct
{
    volatile UINT64 calls;
    UINT64 flags;
    UINT64 registers[6];
    UINT64 vectors[6][2];
    UINT64 pi;
} SEEN;

static VOID check_registers(EFI_BOOT_SERVICES* boot)
{
    // A function that leaves nothing of what it may use: inc qword [rdx]; xor of rax, rcx, r8 to r11 and xmm0 to xmm5;
    // fninit; xor edx, edx; ret.
    static const UINT8 spoils[] = {0x48, 0xFF, 0x02, 0x31, 0xC0, 0x31, 0xC9, 0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9, 0x45,
                                   0x31, 0xD2, 0x45, 0x31, 0xDB, 0x0F, 0x57, 0xC0, 0x0F, 0x57, 0xC9, 0x0F, 0x57, 0xD2,
                                   0x0F, 0x57, 0xDB, 0x0F, 0x57, 0xE4, 0x0F, 0x57, 0xED, 0xDB, 0xE3, 0x31, 0xD2, 0xC3};

    // push rbx; push rsi; mov rbx, rcx; mov eax, 11h; mov edx, 22h; mov r8d, 33h; mov r9d, 44h; mov r10d, 55h; mov
    // r11d, 66h; movups xmm0 to xmm5, [rbx + 40h ...]; fldpi; std; stc; again: mov rcx, [rbx]; jrcxz again; pushfq; pop
    // rsi; cld; mov [rbx + 8], rsi; mov [rbx + 10h ...], rax, rdx, r8 to r11; movups [rbx + 40h ...], xmm0 to xmm5;
    // fstp qword [rbx + 0A0h]; pop rsi; pop rbx; ret
    static const UINT8 watches[] = {0x53, 0x56, 0x48, 0x89, 0xCB, 0xB8, 0x11, 0,    0,    0,    0xBA, 0x22, 0,    0,
                                    0,    0x41, 0xB8, 0x33, 0,    0,    0,    0x41, 0xB9, 0x44, 0,    0,    0,    0x41,
                                    0xBA, 0x55, 0,    0,    0,    0x41, 0xBB, 0x66, 0,    0,    0,    0x0F, 0x10, 0x43,
                                    0x40, 0x0F, 0x10, 0x4B, 0x50, 0x0F, 0x10, 0x53, 0x60, 0x0F, 0x10, 0x5B, 0x70, 0x0F,
                                    0x10, 0xA3, 0x80, 0,    0,    0,    0x0F, 0x10, 0xAB, 0x90, 0,    0,    0,    0xD9,
                                    0xEB, 0xFD, 0xF9, 0x48, 0x8B, 0x0B, 0xE3, 0xFB, 0x9C, 0x5E, 0xFC, 0x48, 0x89, 0x73,
                                    0x08, 0x48, 0x89, 0x43, 0x10, 0x48, 0x89, 0x53, 0x18, 0x4C, 0x89, 0x43, 0x20, 0x4C,
                                    0x89, 0x4B, 0x28, 0x4C, 0x89, 0x53, 0x30, 0x4C, 0x89, 0x5B, 0x38, 0x0F, 0x11, 0x43,
                                    0x40, 0x0F, 0x11, 0x4B, 0x50, 0x0F, 0x11, 0x53, 0x60, 0x0F, 0x11, 0x5B, 0x70, 0x0F,
                                    0x11, 0xA3, 0x80, 0,    0,    0,    0x0F, 0x11, 0xAB, 0x90, 0,    0,    0,    0xDD,
                                    0x9B, 0xA0, 0,    0,    0,    0x5E, 0x5B, 0xC3};

    UINT8* code = NULL;
    boot->AllocatePool(EfiBootServicesCode, sizeof(spoils) + sizeof(watches), (VOID**)&code);
    boot->CopyMem(code, (VOID*)spoils, sizeof(spoils));
    boot->CopyMem(code + sizeof(spoils), (VOID*)watches, sizeof(watches));

    SEEN seen = {0};

    for (UINTN i = 0; i < 6; ++i)
    {
        seen.vectors[i][0] = 0x0101010101010101ULL * (i + 1);
        seen.vectors[i][1] = ~seen.vectors[i][0];
    }

    const EFI_EVENT event = start_timer(
        boot, TPL_CALLBACK, (EFI_EVENT_NOTIFY)code, &seen, TimerRelative, MILLISECONDS(3)
    );

    ((VOID(EFIAPI*)(SEEN*))(code + sizeof(spoils)))(&seen);
    boot->CloseEvent(event);

    BOOLEAN kept = seen.calls == 1 && seen.pi == 0x400921FB54442D18ULL;

    for (UINTN i = 0; i < 6; ++i)
    {
        kept &= seen.registers[i] == 0x11 * (i + 1) && seen.vectors[i][0] == 0x0101010101010101ULL * (i + 1)
            && seen.vectors[i][1] == ~seen.vectors[i][0];
    }

    check(kept, L"the program has all its registers again, whatever the function did to them");

    check(
        (seen.flags & EFLAGS_CARRY) != 0 && (seen.flags & EFLAGS_DIRECTION) != 0
            && (seen.flags & EFLAGS_INTERRUPT) != 0,
        L"and its flags"
    );

    boot->FreePool(code);
}

// --[ What keeps a function out
// ]---------------------------------------------------------------------------------------

typedef struct
{
    TOLD inner;
    volatile UINT64 came;
    volatile UINT64 over;
} NESTED;

static VOID EFIAPI wait_for_another(EFI_EVENT event, VOID* context)
{
    (VOID) event;

    NESTED* nested = context;
    nested->came = compute_until(&nested->inner.calls, 1, 100);
    ++nested->over;
}

static VOID check_levels(EFI_BOOT_SERVICES* boot)
{
    TOLD told = {0};
    EFI_TPL before = boot->RaiseTPL(TPL_NOTIFY);
    EFI_EVENT event = start_timer(boot, TPL_CALLBACK, tell, &told, TimerRelative, MILLISECONDS(2));
    const BOOLEAN early = compute_until(&told.calls, 1, 20);

    boot->RestoreTPL(before);

    check(
        before == TPL_APPLICATION && !early && told.calls == 1,
        L"a function of a level that is kept out comes with the level's end"
    );

    boot->CloseEvent(event);

    NESTED nested = {0};
    event = start_timer(boot, TPL_CALLBACK, wait_for_another, &nested, TimerRelative, MILLISECONDS(2));

    const EFI_EVENT higher = start_timer(boot, TPL_NOTIFY, tell, &nested.inner, TimerRelative, MILLISECONDS(6));

    compute_until(&nested.over, 1, 200);
    check(nested.over == 1 && nested.came, L"a function of a higher level comes while a lower one works");
    boot->CloseEvent(higher);
    boot->CloseEvent(event);

    before = boot->RaiseTPL(TPL_HIGH_LEVEL);

    const UINT64 highest = __readeflags();

    boot->RestoreTPL(before);

    check(
        (highest & EFLAGS_INTERRUPT) == 0 && (__readeflags() & EFLAGS_INTERRUPT) != 0,
        L"the highest level is without interrupts"
    );

    TOLD kept = {0};

    _disable();
    event = start_timer(boot, TPL_CALLBACK, tell, &kept, TimerRelative, MILLISECONDS(2));

    const BOOLEAN disturbed = compute_until(&kept.calls, 1, 20);

    _enable();
    __nop();
    __nop();
    check(!disturbed && kept.calls == 1, L"with interrupts off no function comes, and then at once");
    boot->CloseEvent(event);
}

static VOID EFIAPI stay_at_highest(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
    g_system->BootServices->RaiseTPL(TPL_HIGH_LEVEL);
}

// A program that works is told of its timer, at the level it has always had.
static BOOLEAN is_as_before(EFI_BOOT_SERVICES* boot)
{
    TOLD told = {0};
    const EFI_EVENT event = start_timer(boot, TPL_CALLBACK, tell, &told, TimerRelative, MILLISECONDS(2));
    const BOOLEAN came = compute_until(&told.calls, 1, 20);

    boot->CloseEvent(event);

    const EFI_TPL level = boot->RaiseTPL(TPL_HIGH_LEVEL);
    boot->RestoreTPL(level);

    return came && level == TPL_APPLICATION;
}

static VOID check_highest_left_behind(EFI_BOOT_SERVICES* boot, EFI_HANDLE image)
{
    static CHAR16 returns[] = L"return";
    static CHAR16 exits[] = L"exit";
    const EFI_STATUS returned = boot->StartImage(load_again(image, returns, sizeof(returns)), NULL, NULL);
    const BOOLEAN after_return = is_as_before(boot);
    const EFI_STATUS left = boot->StartImage(load_again(image, exits, sizeof(exits)), NULL, NULL);
    const BOOLEAN after_exit = is_as_before(boot);

    check(
        returned == EFI_SUCCESS && after_return && left == EFI_SUCCESS && after_exit,
        L"an image that ends at the highest level leaves interrupts on, however it ends"
    );

    EFI_EVENT event = NULL;
    boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, stay_at_highest, NULL, &event);
    boot->SignalEvent(event);
    check(is_as_before(boot), L"and so does a function that stays there");
    boot->CloseEvent(event);
}

// --[ While the processor is halted
// ]-----------------------------------------------------------------------------------

static VOID check_halted(EFI_BOOT_SERVICES* boot)
{
    TOLD told = {0};
    UINT64 begin = __rdtsc();
    EFI_EVENT event = start_timer(boot, TPL_CALLBACK, tell, &told, TimerRelative, MILLISECONDS(25));
    UINTN halts = 0;

    while (told.calls == 0 && halts < 1000)
    {
        __halt();
        ++halts;
    }

    check(told.calls == 1 && is_about(told.first - begin, 25), L"a halted processor wakes for a timer's function");
    boot->CloseEvent(event);

    begin = __rdtsc();
    __halt();
    check(__rdtsc() - begin <= 11 * g_millisecond, L"and with the firmware's clock when no timer is set");
}

// --[ The interrupt table
// ]---------------------------------------------------------------------------------------------

#pragma pack(push, 1)

typedef struct
{
    UINT16 limit;
    UINT64 base;
} TABLE_REGISTER;

#pragma pack(pop)

static VOID check_table(EFI_BOOT_SERVICES* boot)
{
    TABLE_REGISTER firmware = {0};
    __sidt(&firmware);

    UINT8* table = NULL;
    boot->AllocatePool(EfiBootServicesData, 4096, (VOID**)&table);
    boot->SetMem(table, 4096, 0);
    boot->CopyMem(table, (VOID*)firmware.base, firmware.limit + 1ULL);

    TOLD told = {0};
    const TABLE_REGISTER own = {4095, (UINT64)table};

    __lidt((VOID*)&own);

    EFI_EVENT event = start_timer(boot, TPL_CALLBACK, tell, &told, TimerRelative, MILLISECONDS(2));
    const BOOLEAN from_copy = compute_until(&told.calls, 1, 20);

    boot->SetMem(table, 4096, 0);
    boot->SetTimer(event, TimerRelative, MILLISECONDS(2));

    const BOOLEAN from_empty = compute_until(&told.calls, 2, 20);

    __lidt(&firmware);

    const BOOLEAN afterwards = compute_until(&told.calls, 2, 20);

    check(from_copy, L"a copy of the firmware's interrupt table has its clock too");
    check(!from_empty && afterwards, L"a table without it has not, and the firmware's own has it again");
    boot->CloseEvent(event);
    boot->FreePool(table);
}

// --[ The end of the boot services
// ]------------------------------------------------------------------------------------

static VOID check_exit(EFI_BOOT_SERVICES* boot, EFI_HANDLE image)
{
    static UINT8 map[0x8000];
    TOLD told = {0};

    start_timer(boot, TPL_CALLBACK, tell, &told, TimerPeriodic, MILLISECONDS(2));
    compute_until(&told.calls, 2, 20);

    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;

    boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version);

    const EFI_STATUS left = boot->ExitBootServices(image, key);
    const UINT64 flags = __readeflags();
    const UINT64 before = told.calls;

    _enable();
    compute_until(&told.calls, before + 1, 20);
    _disable();

    check(
        left == EFI_SUCCESS && (flags & EFLAGS_INTERRUPT) == 0 && before >= 2 && told.calls == before,
        L"a system finds interrupts off, and the clock is gone with the boot services"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    const UINT64 flags = __readeflags();
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const CHAR16 option = loaded->LoadOptionsSize > 2 ? *(const CHAR16*)loaded->LoadOptions : L' ';

    if (option == L's')
    {
        for (;;)
        {
            __halt();
        }
    }

    if (option == L'r' || option == L'e')
    {
        // As a child of the program.
        boot->RaiseTPL(TPL_HIGH_LEVEL);

        if (option == L'e')
        {
            boot->Exit(image, EFI_SUCCESS, 0, NULL);
        }

        return;
    }

    const UINT64 begin = __rdtsc();

    boot->Stall(10000);
    g_millisecond = (__rdtsc() - begin) / 10;
    check_computing(boot, flags);
    check_registers(boot);
    check_levels(boot);
    check_highest_left_behind(boot, image);
    check_halted(boot);
    check_table(boot);
    check_exit(boot, image);
}
