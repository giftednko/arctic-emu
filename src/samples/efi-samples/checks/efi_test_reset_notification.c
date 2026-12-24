#include "efi_checks.h"

#include <intrin.h>

// Who hears of a reset, and in which order; and the counter of the timestamp protocol. With the load option "reset" the
// program resets the machine at its end, and with "nested" the first function that hears of it does so in its turn.

typedef VOID(EFIAPI* RESET_FUNCTION)(UINT32 type, EFI_STATUS status, UINTN size, VOID* data);

typedef struct RESET_NOTIFICATION RESET_NOTIFICATION;

struct RESET_NOTIFICATION
{
    EFI_STATUS(EFIAPI* Register)(RESET_NOTIFICATION* This, RESET_FUNCTION function);
    EFI_STATUS(EFIAPI* Unregister)(RESET_NOTIFICATION* This, RESET_FUNCTION function);
};

typedef struct
{
    UINT64 Frequency;
    UINT64 EndValue;
} TIMESTAMP_PROPERTIES;

typedef struct
{
    UINT64(EFIAPI* GetTimestamp)(void);
    EFI_STATUS(EFIAPI* GetProperties)(TIMESTAMP_PROPERTIES* properties);
} TIMESTAMP;

enum
{
    COLD = 0,
    WARM = 1,
    TEN_MILLISECONDS = 10000,
};

static EFI_GUID g_reset_notification = {0x9DA34AE0, 0xEAF9, 0x4BBF, {0x8E, 0xC3, 0xFD, 0x60, 0x22, 0x6C, 0x44, 0xBE}};
static EFI_GUID g_timestamp = {0xAFBFDE41, 0x2E6E, 0x4262, {0xBA, 0x65, 0x62, 0xB9, 0x23, 0x6E, 0x54, 0x95}};
static CHAR16 g_reason[] = L"the end of the checks";
static UINTN g_heard;
static BOOLEAN g_nested;

static BOOLEAN is_ours(UINT32 type, EFI_STATUS status, UINTN size, const VOID* data)
{
    return type == COLD && status == EFI_ABORTED && size == sizeof(g_reason) && data == g_reason;
}

static VOID EFIAPI first(UINT32 type, EFI_STATUS status, UINTN size, VOID* data)
{
    check(
        is_ours(type, status, size, data) && g_heard++ == 0, L"the first function hears of the reset, and of its reason"
    );

    if (g_nested)
    {
        g_system->RuntimeServices->ResetSystem(WARM, EFI_SUCCESS, 0, NULL);
    }
}

static VOID EFIAPI second(UINT32 type, EFI_STATUS status, UINTN size, VOID* data)
{
    check(is_ours(type, status, size, data) && g_heard++ == 1, L"the second one hears of it behind the first");
}

static VOID EFIAPI withdrawn(UINT32 type, EFI_STATUS status, UINTN size, VOID* data)
{
    (void)type, (void)status, (void)size, (void)data;
    check(FALSE, L"a function that was withdrawn hears of nothing");
}

static VOID check_timestamp(const TIMESTAMP* timestamp)
{
    TIMESTAMP_PROPERTIES properties = {0};

    check(
        timestamp->GetProperties(NULL) == EFI_INVALID_PARAMETER && timestamp->GetProperties(&properties) == EFI_SUCCESS
            && properties.Frequency != 0 && properties.EndValue == ~0ULL,
        L"the timestamp says how fast and how far it counts"
    );

    const UINT64 before = timestamp->GetTimestamp();

    g_system->BootServices->Stall(TEN_MILLISECONDS);

    const UINT64 passed = timestamp->GetTimestamp() - before;
    const UINT64 expected = properties.Frequency / 100;

    check(passed >= expected && passed < expected * 2, L"ten milliseconds are ten milliseconds of it");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (void)image;

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    RESET_NOTIFICATION* notification = NULL;
    TIMESTAMP* timestamp = NULL;

    const BOOLEAN there = boot->LocateProtocol(&g_reset_notification, NULL, (VOID**)&notification) == EFI_SUCCESS
        && boot->LocateProtocol(&g_timestamp, NULL, (VOID**)&timestamp) == EFI_SUCCESS;

    check(there, L"the firmware has both protocols");

    if (!there)
    {
        return;
    }

    check_timestamp(timestamp);

    check(
        notification->Register(notification, NULL) == EFI_INVALID_PARAMETER
            && notification->Register(notification, first) == EFI_SUCCESS
            && notification->Register(notification, first) == EFI_ALREADY_STARTED
            && notification->Register(notification, withdrawn) == EFI_SUCCESS
            && notification->Register(notification, second) == EFI_SUCCESS,
        L"a function is registered once"
    );

    check(
        notification->Unregister(notification, withdrawn) == EFI_SUCCESS
            && notification->Unregister(notification, withdrawn) == EFI_INVALID_PARAMETER
            && notification->Unregister(notification, NULL) == EFI_INVALID_PARAMETER,
        L"and withdrawn once"
    );

    const CHAR16 how = loaded->LoadOptionsSize > 2 ? *(const CHAR16*)loaded->LoadOptions : L'\0';
    g_nested = how == L'n';

    if (how != L'\0')
    {
        g_system->RuntimeServices->ResetSystem(COLD, EFI_ABORTED, sizeof(g_reason), g_reason);
    }
}
