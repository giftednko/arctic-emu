#include "efi_checks.h"
#include "efi_tpm.h"

// EFI_TCG2_PROTOCOL (TCG EFI Protocol Specification, family 2.0) and the log of what the firmware has measured, from
// which the PCRs are computed once more. With the option "banks" the program asks for other banks of PCRs and resets
// the machine, and has them then; with "options" it leaves a boot option in front of its own that fails. With "full" it
// measures until the log has no room any more, and with "policy" it changes a variable of secure boot.

typedef struct EFI_TCG2_PROTOCOL EFI_TCG2_PROTOCOL;

struct EFI_TCG2_PROTOCOL
{
    EFI_STATUS(EFIAPI* GetCapability)(EFI_TCG2_PROTOCOL* This, VOID* Capability);

    EFI_STATUS(EFIAPI* GetEventLog)(
        EFI_TCG2_PROTOCOL* This,
        UINT32 Format,
        EFI_PHYSICAL_ADDRESS* Location,
        EFI_PHYSICAL_ADDRESS* LastEntry,
        BOOLEAN* Truncated
    );

    EFI_STATUS(EFIAPI* HashLogExtendEvent)(
        EFI_TCG2_PROTOCOL* This,
        UINT64 Flags,
        EFI_PHYSICAL_ADDRESS Data,
        UINT64 Size,
        const VOID* Event
    );

    EFI_STATUS(EFIAPI* SubmitCommand)(
        EFI_TCG2_PROTOCOL* This,
        UINT32 InputSize,
        const UINT8* Input,
        UINT32 OutputSize,
        UINT8* Output
    );

    EFI_STATUS(EFIAPI* GetActivePcrBanks)(EFI_TCG2_PROTOCOL* This, UINT32* Banks);
    EFI_STATUS(EFIAPI* SetActivePcrBanks)(EFI_TCG2_PROTOCOL* This, UINT32 Banks);
    EFI_STATUS(EFIAPI* GetResultOfSetActivePcrBanks)(EFI_TCG2_PROTOCOL* This, UINT32* Operation, UINT32* Response);
};

typedef struct EFI_HASH2_PROTOCOL EFI_HASH2_PROTOCOL;

struct EFI_HASH2_PROTOCOL
{
    VOID* GetHashSize;

    EFI_STATUS(EFIAPI* Hash)(
        EFI_HASH2_PROTOCOL* This,
        const EFI_GUID* Algorithm,
        const VOID* Message,
        UINTN Size,
        VOID* Hash
    );
};

typedef struct
{
    EFI_STATUS(EFIAPI* CreateChild)(VOID* This, EFI_HANDLE* Child);

    VOID* DestroyChild;
} EFI_SERVICE_BINDING_PROTOCOL;

typedef struct
{
    UINT8 Size;
    UINT8 StructureVersion[2];
    UINT8 ProtocolVersion[2];
    UINT32 HashAlgorithms;
    UINT32 EventLogs;
    BOOLEAN HasTpm;
    UINT16 LargestCommand;
    UINT16 LargestResponse;
    UINT32 Manufacturer;
    UINT32 BankCount;
    UINT32 ActiveBanks;
} CAPABILITY;

#pragma pack(push, 1)

typedef struct
{
    UINT32 Size;
    UINT32 HeaderSize;
    UINT16 HeaderVersion;
    UINT32 Pcr;
    UINT32 Type;
    UINT8 Data[0x2000];
} EVENT_REQUEST;

typedef struct
{
    UINT64 Version;
    UINT64 Count;
    UINT8 Events[1];
} FINAL_EVENTS;

#pragma pack(pop)

typedef struct
{
    UINT32 Pcr;
    UINT32 Type;
    UINT32 Count;
    const UINT8* Digests[3];
    const UINT8* Data;
    UINT32 Size;
    const UINT8* Next;
} LOG_EVENT;

enum
{
    BANKS = 3,
    PCRS = 24,
    LARGEST_DIGEST = 48,
    OLD_HEADER = 32,

    OLD_FORMAT = 1,
    NEW_FORMAT = 2,
    EXTEND_ONLY = 0x01,
    IS_IMAGE = 0x10,
    REQUEST_HEADER = 18,

    NO_ACTION = 0x03,
    SEPARATOR = 0x04,
    IPL = 0x0D,
    FIRMWARE_VERSION = 0x08,
    DEBUG_PCR = 16,
    APPLICATION = 10,
};

#define EFI_VOLUME_FULL  (EFI_ERROR_BIT | 11)
#define DRIVER_CONFIG    0x80000001U
#define BOOT_APPLICATION 0x80000003U
#define RUNTIME_DRIVER   0x80000005U
#define PARTITION_TABLE  0x80000006U
#define ACTION           0x80000007U
#define FIRMWARE_BLOB    0x8000000AU
#define HANDOFF_TABLES   0x8000000BU
#define BOOT_VARIABLE    0x8000000CU

static EFI_GUID g_tcg2 = {0x607F766C, 0x7455, 0x42BE, {0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F}};
static EFI_GUID g_final_events = {0x1E2ED096, 0x30E2, 0x4254, {0xBD, 0x89, 0x86, 0x3B, 0xBE, 0xF8, 0x23, 0x25}};
static EFI_GUID g_hash2 = {0x55B1D734, 0xC5E1, 0x49DB, {0x96, 0x47, 0xB1, 0x6A, 0xFB, 0x0E, 0x30, 0x5B}};
static EFI_GUID g_hash2_binding = {0xDA836F8D, 0x217F, 0x4CA0, {0x99, 0xC2, 0x1C, 0xA4, 0xE1, 0x60, 0x77, 0xEA}};
static EFI_GUID g_global_variable = {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};

static const EFI_GUID g_algorithms[BANKS] = {
    {0x2AE9D80F, 0x3FB2, 0x4095, {0xB7, 0xB1, 0xE9, 0x31, 0x57, 0xB9, 0x46, 0xB6}},
    {0x51AA59DE, 0xFDF2, 0x4EA3, {0xBC, 0x63, 0x87, 0x5F, 0xB7, 0x84, 0x2E, 0xE9}},
    {0xEFA96432, 0xDE33, 0x4DD2, {0xAE, 0xE6, 0x32, 0x8C, 0x33, 0xDF, 0x77, 0x7A}},
};

static const UINT32 g_numbers[BANKS] = {TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384};
static const UINT32 g_sizes[BANKS] = {20, 32, 48};

static EFI_TCG2_PROTOCOL* g_protocol;
static EFI_HASH2_PROTOCOL* g_hash;
static TPM_BUFFER g_command;
static TPM_BUFFER g_response;
static EVENT_REQUEST g_request;
static UINT8 g_replayed[BANKS][PCRS][LARGEST_DIGEST];
static UINT8 g_message[2 * LARGEST_DIGEST];

static UINT32 send(void)
{
    if (g_protocol->SubmitCommand(
            g_protocol, g_command.Size, g_command.Bytes, sizeof(g_response.Bytes), g_response.Bytes
        )
        != EFI_SUCCESS)
    {
        return 0xFFFFFFFF;
    }

    g_response.Size = tpm_number(g_response.Bytes + 2, 4);

    return tpm_code(&g_response);
}

static const UINT8* pcr_value(UINT32 bank, UINT32 pcr)
{
    tpm_make_pcr_read(&g_command, g_numbers[bank], pcr);
    return send() == TPM_SUCCESS ? tpm_pcr_in(&g_response, g_sizes[bank]) : NULL;
}

static BOOLEAN pcr_is(UINT32 bank, UINT32 pcr, const UINT8* expected)
{
    const UINT8* value = pcr_value(bank, pcr);
    return value != NULL && same_bytes(value, expected, g_sizes[bank]);
}

static UINT32 active_banks(void)
{
    UINT32 banks = 0;
    g_protocol->GetActivePcrBanks(g_protocol, &banks);

    return banks;
}

// --[ The log
// ]---------------------------------------------------------------------------------------------------------

static UINT32 bank_of(UINT32 algorithm)
{
    UINT32 bank = 0;

    while (bank < BANKS && g_numbers[bank] != algorithm)
    {
        ++bank;
    }

    return bank;
}

static BOOLEAN read_event(const UINT8* at, LOG_EVENT* event)
{
    event->Pcr = *(const UINT32*)at;
    event->Type = *(const UINT32*)(at + 4);
    event->Count = *(const UINT32*)(at + 8);
    event->Digests[0] = event->Digests[1] = event->Digests[2] = NULL;

    at += 12;

    for (UINT32 i = 0; i < event->Count; ++i)
    {
        const UINT32 bank = bank_of(*(const UINT16*)at);

        if (bank == BANKS)
        {
            return FALSE;
        }

        event->Digests[bank] = at + 2;
        at += 2 + g_sizes[bank];
    }

    event->Size = *(const UINT32*)at;
    event->Data = at + 4;
    event->Next = event->Data + event->Size;

    return TRUE;
}

static BOOLEAN find_log(UINT32 format, const UINT8** log, const UINT8** last, BOOLEAN* is_cut)
{
    EFI_PHYSICAL_ADDRESS begin = 0;
    EFI_PHYSICAL_ADDRESS last_entry = 0;
    const EFI_STATUS status = g_protocol->GetEventLog(g_protocol, format, &begin, &last_entry, is_cut);

    *log = (const UINT8*)begin;
    *last = (const UINT8*)last_entry;

    return status == EFI_SUCCESS && begin != 0;
}

// The first event that is no header, and in `end` what is behind the last one.
static const UINT8* first_event(const UINT8** end)
{
    const UINT8* log;
    const UINT8* last;
    BOOLEAN is_cut;
    LOG_EVENT event = {0};

    if (!find_log(NEW_FORMAT, &log, &last, &is_cut))
    {
        return NULL;
    }

    const UINT8* first = log + OLD_HEADER + *(const UINT32*)(log + OLD_HEADER - 4);
    *end = first;

    if (last != log && read_event(last, &event))
    {
        *end = event.Next;
    }

    return first;
}

static BOOLEAN last_event(LOG_EVENT* event)
{
    const UINT8* log;
    const UINT8* last;
    BOOLEAN is_cut;

    return find_log(NEW_FORMAT, &log, &last, &is_cut) && last != log && read_event(last, event);
}

static VOID extend(UINT32 bank, UINT8* value, const UINT8* digest)
{
    g_system->BootServices->CopyMem(g_message, value, g_sizes[bank]);
    g_system->BootServices->CopyMem(g_message + g_sizes[bank], (VOID*)digest, g_sizes[bank]);
    g_hash->Hash(g_hash, &g_algorithms[bank], g_message, 2 * g_sizes[bank], value);
}

static VOID check_header(void)
{
    static const UINT8 signature[16] = "Spec ID Event03";
    const UINT8* log;
    const UINT8* last;
    BOOLEAN is_cut = TRUE;
    const BOOLEAN there = find_log(NEW_FORMAT, &log, &last, &is_cut);
    const UINT8* data = log + OLD_HEADER;
    UINT32 algorithms = 0;

    BOOLEAN right = there && !is_cut && *(const UINT32*)log == 0 && *(const UINT32*)(log + 4) == NO_ACTION
        && same_bytes(data, signature, sizeof(signature)) && *(const UINT32*)(data + 16) == 0 && data[20] == 0
        && data[21] == 2 && data[22] == 105 && data[23] == 2;

    for (UINT32 i = 0; i < 20; ++i)
    {
        right = right && log[8 + i] == 0;
    }

    const UINT32 count = *(const UINT32*)(data + 24);

    for (UINT32 i = 0; i < count && right; ++i)
    {
        const UINT16* entry = (const UINT16*)(data + 28 + 4 * i);
        const UINT32 bank = bank_of(entry[0]);

        right = bank < BANKS && entry[1] == g_sizes[bank];
        algorithms |= 1U << bank;
    }

    check(
        right && algorithms == active_banks() && *(const UINT32*)(log + OLD_HEADER - 4) == 28 + 4 * count + 1,
        L"the log begins with the event that says which banks it has"
    );

    const ACPI_TABLE_HEADER* table = find_description_table("TPM2");

    check(
        table != NULL && *(const UINT32*)((const UINT8*)table + 64) == 0x10000
            && *(const UINT64*)((const UINT8*)table + 68) == (UINT64)log,
        L"the table TPM2 leads to the same log"
    );

    print(L"The log is at ");
    print_hex((UINT64)log);
    print(L"\r\n");
}

// What the PCRs have to be after the events of the log.
static VOID check_replay(void)
{
    const UINT8* end;
    const UINT8* at = first_event(&end);
    LOG_EVENT event = {0};
    BOOLEAN right = at != NULL && g_hash != NULL;
    const UINT32 banks = active_banks();
    UINT32 events = 0;

    g_system->BootServices->SetMem(g_replayed, sizeof(g_replayed), 0);

    for (; right && at < end; at = event.Next, ++events)
    {
        right = read_event(at, &event) && event.Pcr < PCRS;

        for (UINT32 bank = 0; bank < BANKS && right; ++bank)
        {
            right = (event.Digests[bank] != NULL) == ((banks >> bank & 1) != 0);

            if (right && event.Digests[bank] != NULL && event.Type != NO_ACTION)
            {
                extend(bank, g_replayed[bank][event.Pcr], event.Digests[bank]);
            }
        }
    }

    for (UINT32 bank = 0; bank < BANKS; ++bank)
    {
        for (UINT32 pcr = 0; pcr < 8 && (banks >> bank & 1) != 0; ++pcr)
        {
            right = right && pcr_is(bank, pcr, g_replayed[bank][pcr]);
        }
    }

    check(right && events > 16 && at == end, L"the PCRs of every bank are what the log's events make of zeros");
}

// The digest of most events is the one of what the log has as their data.
static VOID check_digests(void)
{
    const UINT8* end;
    LOG_EVENT event = {0};
    UINT8 digest[LARGEST_DIGEST];
    BOOLEAN right = TRUE;
    UINT32 separators = 0;

    for (const UINT8* at = first_event(&end); at < end && read_event(at, &event); at = event.Next)
    {
        if (event.Type == SEPARATOR)
        {
            separators += event.Size == 4 && *(const UINT32*)event.Data == 0 ? 1U << 4 * event.Pcr : 0;
        }

        if (event.Type == FIRMWARE_BLOB || event.Type == HANDOFF_TABLES || event.Type == BOOT_APPLICATION
            || event.Type == IPL)
        {
            continue;
        }

        for (UINT32 bank = 0; bank < BANKS; ++bank)
        {
            g_hash->Hash(g_hash, &g_algorithms[bank], event.Data, event.Size, digest);
            right = right && (event.Digests[bank] == NULL || same_bytes(digest, event.Digests[bank], g_sizes[bank]));
        }
    }

    check(right, L"the digests of variables, actions, separators and the partition table are those of the events");
    check(separators == 0x11111111, L"each of the PCRs from 0 to 7 has one separator");
}

typedef struct
{
    UINT32 Pcr;
    UINT32 Type;

    // A text in the event's data, or none: of a variable its name, and of an action the whole.
    const CHAR16* Name;
} EXPECTED;

static BOOLEAN has_name(const LOG_EVENT* event, const CHAR16* name)
{
    enum
    {
        NAME_LENGTH = 16,
        NAME = 32,
    };

    const UINTN length = text_length(name);

    if (event->Type == ACTION)
    {
        BOOLEAN same = event->Size == length;

        for (UINTN i = 0; i < length && same; ++i)
        {
            same = event->Data[i] == (UINT8)name[i];
        }

        return same;
    }

    return *(const UINT64*)(event->Data + NAME_LENGTH) == length && same_bytes(event->Data + NAME, name, 2 * length);
}

static VOID check_order(void)
{
    static const EXPECTED expected[] = {
        {0, FIRMWARE_VERSION, NULL},
        {0, FIRMWARE_BLOB, NULL},
        {0, FIRMWARE_BLOB, NULL},
        {7, DRIVER_CONFIG, L"SecureBoot"},
        {7, DRIVER_CONFIG, L"PK"},
        {7, DRIVER_CONFIG, L"KEK"},
        {7, DRIVER_CONFIG, L"db"},
        {7, DRIVER_CONFIG, L"dbx"},
        {7, DRIVER_CONFIG, L"AuditMode"},
        {7, DRIVER_CONFIG, L"DeployedMode"},
        {7, SEPARATOR, NULL},
        {1, HANDOFF_TABLES, NULL},
        {1, BOOT_VARIABLE, L"BootOrder"},
        {1, BOOT_VARIABLE, L"Boot0000"},
        {4, ACTION, L"Calling EFI Application from Boot Option"},
        {0, SEPARATOR, NULL},
        {1, SEPARATOR, NULL},
        {2, SEPARATOR, NULL},
        {3, SEPARATOR, NULL},
        {4, SEPARATOR, NULL},
        {5, SEPARATOR, NULL},
        {6, SEPARATOR, NULL},
        {5, PARTITION_TABLE, NULL},
        {4, BOOT_APPLICATION, NULL},
    };

    const UINT8* end;
    const UINT8* at = first_event(&end);
    LOG_EVENT event = {0};
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < sizeof(expected) / sizeof(expected[0]) && right; ++i)
    {
        right = at < end && read_event(at, &event) && event.Pcr == expected[i].Pcr && event.Type == expected[i].Type
            && (expected[i].Name == NULL || has_name(&event, expected[i].Name));

        at = event.Next;
    }

    check(
        right,
        L"the firmware measures itself, the keys, the machine, the options, the disk and the program, in this order"
    );
}

// The older log has the same events with the digest of SHA-1 alone, and no header.
static VOID check_old_log(void)
{
    const UINT8* end;
    const UINT8* log = NULL;
    const UINT8* last = NULL;
    BOOLEAN is_cut = TRUE;
    LOG_EVENT event = {0};
    const EFI_STATUS other = g_protocol->GetEventLog(g_protocol, 4, NULL, NULL, NULL);
    const BOOLEAN there = find_log(OLD_FORMAT, &log, &last, &is_cut);

    if ((active_banks() & 1) == 0)
    {
        check(!there && other == EFI_INVALID_PARAMETER, L"without the bank of SHA-1 there is no older log");
        return;
    }

    const UINT8* old = log;
    const UINT8* begin_of_last = NULL;
    BOOLEAN right = there && !is_cut && other == EFI_INVALID_PARAMETER;

    for (const UINT8* at = first_event(&end); at < end && right && read_event(at, &event); at = event.Next)
    {
        begin_of_last = old;

        right = *(const UINT32*)old == event.Pcr && *(const UINT32*)(old + 4) == event.Type
            && same_bytes(old + 8, event.Digests[0], 20) && *(const UINT32*)(old + 28) == event.Size
            && same_bytes(old + OLD_HEADER, event.Data, event.Size);

        old += OLD_HEADER + event.Size;
    }

    check(right && begin_of_last == last, L"the log of the first format has the same events with the digests of SHA-1");
}

// --[ What a program measures
// ]-----------------------------------------------------------------------------------------

static EFI_STATUS measure(UINT64 flags, UINT32 pcr, UINT32 type, const VOID* data, UINTN size, UINT32 event_size)
{
    g_request.Size = REQUEST_HEADER + event_size;
    g_request.HeaderSize = REQUEST_HEADER - 4;
    g_request.HeaderVersion = 1;
    g_request.Pcr = pcr;
    g_request.Type = type;

    return g_protocol->HashLogExtendEvent(g_protocol, flags, (EFI_PHYSICAL_ADDRESS)data, size, &g_request);
}

static BOOLEAN reset_debug_pcr(void)
{
    tpm_make_pcr_reset(&g_command, DEBUG_PCR);
    return send() == TPM_SUCCESS;
}

static BOOLEAN debug_pcr_is_zero(void)
{
    static const UINT8 zeros[SHA256_SIZE] = {0};
    return pcr_is(1, DEBUG_PCR, zeros);
}

static VOID check_measuring(void)
{
    static const UINT8 text[] = {'p', 'r', 'o', 'g', 'r', 'a', 'm'};
    const FINAL_EVENTS* table = (const FINAL_EVENTS*)find_configuration_table(&g_final_events);
    const UINT64 before = table != NULL ? table->Count : 0;
    LOG_EVENT event = {0};
    LOG_EVENT final = {0};

    g_system->BootServices->CopyMem(g_request.Data, (VOID*)text, sizeof(text));

    const BOOLEAN reset = reset_debug_pcr();
    const EFI_STATUS measured = measure(0, DEBUG_PCR, IPL, "abc", 3, sizeof(text));

    check(
        reset && measured == EFI_SUCCESS && pcr_is(1, DEBUG_PCR, g_pcr_with_abc) && last_event(&event)
            && event.Pcr == DEBUG_PCR && event.Type == IPL && event.Size == sizeof(text)
            && same_bytes(event.Data, text, sizeof(text)) && event.Digests[1] != NULL
            && same_bytes(event.Digests[1], g_digest_of_abc, SHA256_SIZE),
        L"what a program measures is in the PCR and in the log"
    );

    const UINT8* at = table != NULL ? table->Events : NULL;
    BOOLEAN right = table != NULL && table->Version == 1 && table->Count == before + 1;

    for (UINT64 i = 0; right && i < table->Count; ++i)
    {
        right = read_event(at, &final);
        at = final.Next;
    }

    check(
        right && final.Pcr == DEBUG_PCR && final.Size == sizeof(text) && same_bytes(final.Data, text, sizeof(text)),
        L"an event since the log was asked for is in the table of the final events too"
    );

    // An event of this type changes no PCR, and its digests are zeros.
    reset_debug_pcr();

    const UINT8* end;
    first_event(&end);

    const EFI_STATUS remark = measure(0, DEBUG_PCR, NO_ACTION, "abc", 3, 1);
    BOOLEAN zeros = last_event(&event) && event.Type == NO_ACTION && (const UINT8*)event.Next > end;

    for (UINT32 i = 0; zeros && i < SHA256_SIZE; ++i)
    {
        zeros = event.Digests[1][i] == 0;
    }

    const BOOLEAN is_same = debug_pcr_is_zero();

    first_event(&end);

    const EFI_STATUS only_extended = measure(EXTEND_ONLY, DEBUG_PCR, IPL, "abc", 3, 1);
    const UINT8* end_after;

    first_event(&end_after);
    check(remark == EFI_SUCCESS && zeros && is_same, L"a remark is in the log alone");

    check(
        only_extended == EFI_SUCCESS && end == end_after && pcr_is(1, DEBUG_PCR, g_pcr_with_abc),
        L"and a measurement can be in the PCR alone"
    );
}

static VOID check_wrong_measurements(void)
{
    static const UINT8 no_image[0x100] = {'M', 'Z'};

    reset_debug_pcr();

    EFI_STATUS wrong[7];
    wrong[0] = measure(0, PCRS, IPL, "abc", 3, 1);
    wrong[1] = measure(0, DEBUG_PCR, IPL, NULL, 3, 1);
    wrong[2] = g_protocol->HashLogExtendEvent(g_protocol, 0, (EFI_PHYSICAL_ADDRESS) "abc", 3, NULL);
    wrong[3] = g_protocol->HashLogExtendEvent(NULL, 0, (EFI_PHYSICAL_ADDRESS) "abc", 3, &g_request);

    measure(0, DEBUG_PCR, IPL, NULL, 3, 1);
    g_request.Size = REQUEST_HEADER - 1;
    wrong[4] = g_protocol->HashLogExtendEvent(g_protocol, 0, (EFI_PHYSICAL_ADDRESS) "abc", 3, &g_request);
    g_request.Size = REQUEST_HEADER;
    g_request.HeaderSize = REQUEST_HEADER;
    wrong[5] = g_protocol->HashLogExtendEvent(g_protocol, 0, (EFI_PHYSICAL_ADDRESS) "abc", 3, &g_request);
    g_request.HeaderSize = REQUEST_HEADER - 4;
    g_request.HeaderVersion = 2;
    wrong[6] = g_protocol->HashLogExtendEvent(g_protocol, 0, (EFI_PHYSICAL_ADDRESS) "abc", 3, &g_request);

    BOOLEAN right = TRUE;

    for (UINT32 i = 0; i < 7; ++i)
    {
        right = right && wrong[i] == EFI_INVALID_PARAMETER;
    }

    check(
        right && measure(IS_IMAGE, DEBUG_PCR, IPL, no_image, sizeof(no_image), 1) == EFI_UNSUPPORTED
            && debug_pcr_is_zero(),
        L"what is no measurement or no image changes nothing"
    );
}

// The program itself: the firmware has measured the file it was started from.
static VOID check_images(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    const UINT8* end;
    LOG_EVENT event = {0};
    LOG_EVENT own = {0};
    UINTN size = 0;
    UINT8* file = own_file_as(loaded, APPLICATION, &size);

    for (const UINT8* at = first_event(&end); at < end && read_event(at, &event); at = event.Next)
    {
        own = event.Type == BOOT_APPLICATION && own.Data == NULL ? event : own;
    }

    const EFI_STATUS measured = file != NULL ? measure(IS_IMAGE, DEBUG_PCR, IPL, file, size, 1) : EFI_NOT_FOUND;
    BOOLEAN right = measured == EFI_SUCCESS && last_event(&event) && own.Data != NULL && own.Pcr == 4;

    for (UINT32 bank = 0; bank < BANKS && right; ++bank)
    {
        right = own.Digests[bank] == NULL || same_bytes(own.Digests[bank], event.Digests[bank], g_sizes[bank]);
    }

    const UINT64* place = (const UINT64*)own.Data;

    check(
        right && place[0] == (UINT64)loaded->ImageBase && place[1] == loaded->ImageSize && place[3] == own.Size - 32
            && place[3] > 4,
        L"the program's own image is in PCR 4 with the digest that a signature of it has"
    );

    const EFI_HANDLE driver = load_as_runtime_driver(image, loaded);
    const BOOLEAN is_driver = driver != NULL && last_event(&event) && event.Type == RUNTIME_DRIVER && event.Pcr == 2;
    const EFI_HANDLE again = load_again(image, NULL, 0);

    const BOOLEAN is_application = again != NULL && last_event(&event) && event.Type == BOOT_APPLICATION
        && event.Pcr == 4;

    g_system->BootServices->UnloadImage(driver);
    g_system->BootServices->UnloadImage(again);
    check(is_driver && is_application, L"LoadImage measures a driver into PCR 2 and an application into PCR 4");
}

// --[ The TPM behind the protocol
// ]-------------------------------------------------------------------------------------

static VOID check_capability(void)
{
    CAPABILITY whole = {.Size = sizeof(CAPABILITY)};
    CAPABILITY old = {.Size = 28, .BankCount = 0x55, .ActiveBanks = 0x55};
    CAPABILITY short_one = {.Size = 27};
    const EFI_STATUS status = g_protocol->GetCapability(g_protocol, &whole);
    const EFI_STATUS old_status = g_protocol->GetCapability(g_protocol, &old);
    const EFI_STATUS short_status = g_protocol->GetCapability(g_protocol, &short_one);
    const UINT32 banks = active_banks();
    const UINT32 count = (banks & 1) + (banks >> 1 & 1) + (banks >> 2 & 1);

    check(
        status == EFI_SUCCESS && whole.Size == sizeof(CAPABILITY) && whole.StructureVersion[0] == 1
            && whole.StructureVersion[1] == 1 && whole.ProtocolVersion[0] == 1 && whole.ProtocolVersion[1] == 1
            && whole.HashAlgorithms == 7 && whole.EventLogs == (2 | (banks & 1)) && whole.HasTpm == TRUE
            && whole.LargestCommand == TPM_LARGEST_COMMAND && whole.LargestResponse == TPM_LARGEST_COMMAND
            && whole.Manufacturer != 0 && whole.BankCount == count && whole.ActiveBanks == banks,
        L"the protocol says what it and the TPM can do"
    );

    check(
        old_status == EFI_SUCCESS && old.Size == 28 && old.StructureVersion[1] == 0 && old.ProtocolVersion[1] == 0
            && old.Manufacturer == whole.Manufacturer && old.BankCount == 0x55 && old.ActiveBanks == 0x55
            && short_status == EFI_BUFFER_TOO_SMALL && short_one.Size == sizeof(CAPABILITY)
            && g_protocol->GetCapability(g_protocol, NULL) == EFI_INVALID_PARAMETER,
        L"a program of the first version gets what that had, and one with less room is told how much it takes"
    );

    // TPM_PT_MANUFACTURER, a number with the high byte first.
    tpm_make_get_capability(&g_command, 6, 0x105, 1);

    const BOOLEAN answered = send() == TPM_SUCCESS;

    check(
        answered && same_bytes(g_response.Bytes + 23, &whole.Manufacturer, 4),
        L"the manufacturer is the one the TPM names"
    );
}

static VOID check_commands(void)
{
    tpm_make_get_random(&g_command, 16);

    const BOOLEAN answered = send() == TPM_SUCCESS && g_response.Size == 28;

    const EFI_STATUS too_small = g_protocol->SubmitCommand(
        g_protocol, g_command.Size, g_command.Bytes, 27, g_response.Bytes
    );

    const EFI_STATUS empty = g_protocol->SubmitCommand(
        g_protocol, 0, g_command.Bytes, sizeof(g_response.Bytes), g_response.Bytes
    );

    const EFI_STATUS nowhere = g_protocol->SubmitCommand(
        g_protocol, g_command.Size, g_command.Bytes, sizeof(g_response.Bytes), NULL
    );

    const EFI_STATUS too_long = g_protocol->SubmitCommand(
        g_protocol, TPM_LARGEST_COMMAND + 1, g_command.Bytes, sizeof(g_response.Bytes), g_response.Bytes
    );

    check(
        answered && too_small == EFI_BUFFER_TOO_SMALL && empty == EFI_INVALID_PARAMETER
            && nowhere == EFI_INVALID_PARAMETER && too_long == EFI_INVALID_PARAMETER,
        L"commands go to the TPM, and their answers need the room they need"
    );

    // The platform's hierarchy is the firmware's: its password is none that a program knows.
    tpm_begin(&g_command, 0x121, TRUE);
    tpm_add(&g_command, 0x4000000C, 4);
    tpm_add_bytes(&g_command, g_password_session, sizeof(g_password_session));
    tpm_add(&g_command, 0x4000000C, 4);
    tpm_add(&g_command, 0, 1);
    tpm_end(&g_command);

    const UINT32 refused = send();
    check(refused == 0x9A2, L"a program cannot act for the platform");
}

static VOID check_banks(void)
{
    UINT32 operation = 0x55;
    UINT32 response = 0x55;
    const EFI_STATUS asked = g_protocol->GetResultOfSetActivePcrBanks(g_protocol, &operation, &response);
    const EFI_STATUS none = g_protocol->SetActivePcrBanks(g_protocol, 0);
    const EFI_STATUS unknown = g_protocol->SetActivePcrBanks(g_protocol, 0x1002);
    const EFI_STATUS same = g_protocol->SetActivePcrBanks(g_protocol, active_banks());

    check(
        active_banks() == 7 && asked == EFI_SUCCESS && operation == 0 && response == 0 && none == EFI_INVALID_PARAMETER
            && unknown == EFI_INVALID_PARAMETER && same == EFI_SUCCESS
            && g_protocol->GetActivePcrBanks(g_protocol, NULL) == EFI_INVALID_PARAMETER,
        L"all three banks are active, and nobody has asked for others"
    );
}

static VOID check_other_banks(void)
{
    if (active_banks() == 7)
    {
        g_protocol->SetActivePcrBanks(g_protocol, 2);

        if (g_protocol->SetActivePcrBanks(g_protocol, 6) == EFI_SUCCESS && active_banks() == 7)
        {
            g_system->RuntimeServices->ResetSystem(0, EFI_SUCCESS, 0, NULL);
        }

        check(FALSE, L"other banks can be asked for");

        return;
    }

    UINT32 operation = 0;
    UINT32 response = 0x55;
    const EFI_STATUS asked = g_protocol->GetResultOfSetActivePcrBanks(g_protocol, &operation, &response);

    check(
        active_banks() == 6 && asked == EFI_SUCCESS && operation == 23 && response == 0 && pcr_value(0, 0) == NULL,
        L"after the reset the TPM has the banks that were asked for"
    );
}

// --[ The end of the log, and of the boot services
// ]--------------------------------------------------------------------

static VOID check_full_log(void)
{
    EFI_STATUS status = EFI_SUCCESS;
    UINT32 events = 0;
    LOG_EVENT event = {0};
    const UINT8* log;
    const UINT8* last;
    BOOLEAN is_cut = FALSE;

    reset_debug_pcr();

    for (; status == EFI_SUCCESS && events < 32; ++events)
    {
        reset_debug_pcr();
        status = measure(0, DEBUG_PCR, IPL, "abc", 3, sizeof(g_request.Data));
    }

    const BOOLEAN was_extended = pcr_is(1, DEBUG_PCR, g_pcr_with_abc);

    find_log(NEW_FORMAT, &log, &last, &is_cut);

    const BOOLEAN fits = read_event(last, &event) && event.Next <= log + 0x10000;

    reset_debug_pcr();

    const EFI_STATUS only_extended = measure(EXTEND_ONLY, DEBUG_PCR, IPL, "abc", 3, 1);

    check(
        status == EFI_VOLUME_FULL && events > 4 && was_extended && is_cut && fits && only_extended == EFI_VOLUME_FULL,
        L"a log without room is said to be cut, and the PCRs are extended all the same"
    );
}

static VOID check_policy(void)
{
    static const UINT8 on = 1;
    LOG_EVENT event = {0};
    const EFI_STATUS set = g_system->RuntimeServices->SetVariable(L"AuditMode", &g_global_variable, 0x6, 1, (VOID*)&on);

    check(
        set == EFI_SUCCESS && last_event(&event) && event.Pcr == 7 && event.Type == DRIVER_CONFIG
            && has_name(&event, L"AuditMode") && event.Size == 32 + 18 + 1 && event.Data[event.Size - 1] == 1,
        L"a variable of secure boot that changes is measured again"
    );
}

// A boot option that leads to nothing is in front of the program's own after the reset.
static BOOLEAN has_other_option(void)
{
    UINT8 option[0x400];
    UINTN size = sizeof(option);

    return g_system->RuntimeServices->GetVariable(L"Boot0077", &g_global_variable, NULL, &size, option) == EFI_SUCCESS;
}

static VOID leave_other_option(void)
{
    static const UINT16 order[] = {0x77, 0};
    static UINT8 option[0x400];
    UINTN size = sizeof(option);
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;

    if (runtime->GetVariable(L"Boot0000", &g_global_variable, NULL, &size, option) == EFI_SUCCESS)
    {
        // The last letter of the file's name, in front of the end of the text and that of the path.
        const UINTN path = 6 + 2 * (text_length((const CHAR16*)(option + 6)) + 1);
        option[path + *(const UINT16*)(option + 4) - 8] = 'x';

        runtime->SetVariable(L"Boot0077", &g_global_variable, 0x7, size, option);
        runtime->SetVariable(L"BootOrder", &g_global_variable, 0x7, sizeof(order), (VOID*)order);
        runtime->ResetSystem(0, EFI_SUCCESS, 0, NULL);
    }

    check(FALSE, L"another boot option can be written");
}

static VOID check_attempts(void)
{
    static const CHAR16* expected[] = {
        L"Calling EFI Application from Boot Option",
        L"Returning from EFI Application from Boot Option",
        L"Calling EFI Application from Boot Option",
    };

    const UINT8* end;
    LOG_EVENT event = {0};
    UINT32 actions = 0;
    UINT32 options = 0;
    BOOLEAN right = TRUE;

    for (const UINT8* at = first_event(&end); at < end && read_event(at, &event); at = event.Next)
    {
        if (event.Pcr == 4 && event.Type == ACTION)
        {
            right = right && actions < 3 && has_name(&event, expected[actions]);
            ++actions;
        }

        options += event.Pcr == 1 && event.Type == BOOT_VARIABLE;
    }

    check(
        right && actions == 3 && options == 3,
        L"each boot option that is tried is in PCR 4, and the options are in PCR 1"
    );

    check_digests();
}

static VOID check_leaving(EFI_HANDLE image)
{
    static UINT8 map[0x4000];
    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;
    const FINAL_EVENTS* table = (const FINAL_EVENTS*)find_configuration_table(&g_final_events);
    const UINT64 before = table->Count;
    const EFI_STATUS refused = g_system->BootServices->ExitBootServices(image, 0x12345678);

    g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version);

    const EFI_STATUS left = g_system->BootServices->ExitBootServices(image, key);

    static const CHAR16* expected[] = {
        L"Exit Boot Services Invocation",
        L"Exit Boot Services Returned with Failure",
        L"Exit Boot Services Invocation",
        L"Exit Boot Services Returned with Success",
    };

    LOG_EVENT event = {0};
    const UINT8* at = table->Events;
    BOOLEAN right = table->Count == before + 4;

    for (UINT64 i = 0; right && i < table->Count; ++i, at = event.Next)
    {
        right = read_event(at, &event)
            && (i < before || (event.Pcr == 5 && event.Type == ACTION && has_name(&event, expected[i - before])));
    }

    check(
        refused == EFI_INVALID_PARAMETER && left == EFI_SUCCESS && right,
        L"the end of the boot services is the last that is measured, and in the table of the final events"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_SERVICE_BINDING_PROTOCOL* binding = NULL;
    EFI_HANDLE child = NULL;
    const CHAR16 way = loaded->LoadOptionsSize != 0 ? *(const CHAR16*)loaded->LoadOptions : 0;

    if (boot->LocateProtocol(&g_tcg2, NULL, (VOID**)&g_protocol) != EFI_SUCCESS)
    {
        check(find_configuration_table(&g_final_events) == NULL, L"without a TPM there is nothing to measure with");
        return;
    }

    if (boot->LocateProtocol(&g_hash2_binding, NULL, (VOID**)&binding) != EFI_SUCCESS
        || binding->CreateChild(binding, &child) != EFI_SUCCESS
        || boot->HandleProtocol(child, &g_hash2, (VOID**)&g_hash) != EFI_SUCCESS)
    {
        check(FALSE, L"there is something to compute digests with");
        return;
    }

    const BOOLEAN has_all_banks = active_banks() == 7;

    if (way == L'b' || !has_all_banks)
    {
        check_other_banks();
    }

    check_header();
    check_replay();

    if (has_other_option())
    {
        check_attempts();
        return;
    }

    if (way == L'o')
    {
        leave_other_option();
        return;
    }

    if (way == L'f')
    {
        check_full_log();
        return;
    }

    if (way == L'p')
    {
        check_policy();
        return;
    }

    check_digests();
    check_order();
    check_old_log();
    check_capability();
    check_commands();

    if (has_all_banks)
    {
        check_banks();
    }

    check_measuring();
    check_wrong_measurements();
    check_images(image, loaded);
    check_replay();
    check_leaving(image);
}
