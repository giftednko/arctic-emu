#include "efi_checks.h"
#include "efi_tpm.h"

#include <intrin.h>

// The TPM by its registers, as the driver of a system uses them (TCG PC Client Platform TPM Profile 1.05): the FIFO of
// a machine as it is, and with the option "crb" the command and response buffer, which the program selects before a
// reset. With "keep" the TPM's own memory has to have after a reset what was written to it before. A machine without a
// TPM has no registers there.

#define TPM         0xFED40000ULL
#define LOCAL_APIC  0xFEE00000ULL
#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL

// The event timer counts 100 MHz.
#define MILLISECOND 100000ULL

enum
{
    PAGE = 0x1000,
    INTERFACE_ID = 0x30,
    SELECTS_CRB = 1 << 17,
    SELECTOR = 3 << 17,
    SELECTOR_LOCKED = 1 << 19,

    // The FIFO's registers.
    ACCESS = 0x00,
    INTERRUPT_ENABLE = 0x08,
    INTERRUPT_VECTOR = 0x0C,
    INTERRUPT_STATUS = 0x10,
    CAPABILITY = 0x14,
    STATUS = 0x18,
    HASH_END = 0x20,
    DATA = 0x24,
    HASH_START = 0x28,
    WIDE_DATA = 0x80,
    VENDOR = 0xF00,

    NO_DYNAMIC_START = 0x01,
    REQUEST_USE = 0x02,
    OTHERS_WAIT = 0x04,
    SEIZE = 0x08,
    SEIZED = 0x10,
    ACTIVE = 0x20,
    ACCESS_VALID = 0x80,

    RETRY = 0x02,
    EXPECT = 0x08,
    AVAILABLE = 0x10,
    GO = 0x20,
    READY = 0x40,
    STATUS_VALID = 0x80,
    CANCEL = 1 << 24,
    RESET_ESTABLISHMENT = 1 << 25,
    FAMILY = 1 << 26,

    DATA_INTERRUPT = 0x01,
    VALID_INTERRUPT = 0x02,
    LOCALITY_INTERRUPT = 0x04,
    READY_INTERRUPT = 0x80,
    LOW_LEVEL = 0x08,

    // The buffer's registers.
    STATE = 0x00,
    CONTROL = 0x08,
    LOCALITY_STATUS = 0x0C,
    REQUEST = 0x40,
    CONTROL_STATUS = 0x44,
    CANCEL_COMMAND = 0x48,
    START = 0x4C,
    CRB_INTERRUPT_ENABLE = 0x50,
    CRB_INTERRUPT_STATUS = 0x54,
    COMMAND_SIZE = 0x58,
    COMMAND_LOW = 0x5C,
    RESPONSE_SIZE = 0x64,
    RESPONSE_LOW = 0x68,
    BUFFER = 0x80,

    LINE = 5,
    VECTOR = 0x65,
    // As a level, and low.
    BY_LEVEL = 0xA000,
    MASKED = 0x10000,

    KEPT_INDEX = 0x01500010,
};

#define GLOBAL_INTERRUPT 0x80000000U

static TPM_BUFFER g_command;
static TPM_BUFFER g_response;
static volatile UINT32 g_calls;
static volatile UINT32 g_reasons;
static UINT32 g_status_register;

static UINT32 tpm_read(UINT32 locality, UINT32 place)
{
    return *(const volatile UINT32*)(TPM + locality * PAGE + place);
}

static VOID tpm_write(UINT32 locality, UINT32 place, UINT32 value)
{
    *(volatile UINT32*)(TPM + locality * PAGE + place) = value;
}

static UINT8 access(UINT32 locality)
{
    return *(const volatile UINT8*)(TPM + locality * PAGE + ACCESS);
}

static VOID set_access(UINT32 locality, UINT8 value)
{
    *(volatile UINT8*)(TPM + locality * PAGE + ACCESS) = value;
}

static UINT64 now(void)
{
    return *(const volatile UINT64*)(EVENT_TIMER + 0xF0);
}

// --[ The FIFO
// ]--------------------------------------------------------------------------------------------------------

static UINT32 burst(UINT32 status)
{
    return status >> 8 & 0xFFFF;
}

static BOOLEAN wait_for_status(UINT32 locality, UINT32 bits)
{
    const UINT64 begin = now();

    while ((tpm_read(locality, STATUS) & bits) != bits)
    {
        if (now() - begin > 2000 * MILLISECOND)
        {
            return FALSE;
        }
    }

    return TRUE;
}

// Hands the command over in as many bytes at a time as the TPM takes. It expects more until it has the last one.
static BOOLEAN put_command(UINT32 locality, const TPM_BUFFER* command)
{
    tpm_write(locality, STATUS, READY);

    if (!wait_for_status(locality, READY))
    {
        return FALSE;
    }

    BOOLEAN right = TRUE;

    for (UINT32 done = 0; done < command->Size;)
    {
        for (UINT32 room = burst(tpm_read(locality, STATUS)); room != 0 && done < command->Size; --room, ++done)
        {
            *(volatile UINT8*)(TPM + locality * PAGE + DATA) = command->Bytes[done];
        }

        const BOOLEAN expects = (tpm_read(locality, STATUS) & (STATUS_VALID | EXPECT)) == (STATUS_VALID | EXPECT);
        right = right && expects == (done < command->Size);
    }

    return right;
}

static BOOLEAN take_response(UINT32 locality, TPM_BUFFER* response)
{
    response->Size = 0;

    while (response->Size < sizeof(response->Bytes) && (tpm_read(locality, STATUS) & AVAILABLE) != 0)
    {
        for (UINT32 count = burst(tpm_read(locality, STATUS)); count != 0; --count)
        {
            response->Bytes[response->Size++] = *(volatile UINT8*)(TPM + locality * PAGE + DATA);
        }
    }

    return response->Size >= TPM_HEADER_SIZE && tpm_number(response->Bytes + 2, 4) == response->Size;
}

static UINT32 send_by_fifo(UINT32 locality, const TPM_BUFFER* command)
{
    if (!put_command(locality, command))
    {
        return 0xFFFFFFFF;
    }

    tpm_write(locality, STATUS, GO);

    if (!wait_for_status(locality, STATUS_VALID | AVAILABLE) || !take_response(locality, &g_response))
    {
        return 0xFFFFFFFF;
    }

    tpm_write(locality, STATUS, READY);

    return tpm_code(&g_response);
}

static BOOLEAN pcr_is(UINT32 (*send)(UINT32, const TPM_BUFFER*), UINT32 locality, UINT32 pcr, const UINT8* expected)
{
    tpm_make_pcr_read(&g_command, TPM_ALG_SHA256, pcr);

    const UINT32 code = send(locality, &g_command);
    const UINT8* value = tpm_pcr_in(&g_response, SHA256_SIZE);

    return code == TPM_SUCCESS && value != NULL && same_bytes(value, expected, SHA256_SIZE);
}

static BOOLEAN request(UINT32 locality)
{
    set_access(locality, REQUEST_USE);
    return (access(locality) & (ACCESS_VALID | ACTIVE)) == (ACCESS_VALID | ACTIVE);
}

static VOID check_tables(BOOLEAN has_crb)
{
    const ACPI_TABLE_HEADER* table = find_description_table("TPM2");
    const ACPI_TABLE_HEADER* fixed = find_description_table("FACP");
    const UINT8* bytes = (const UINT8*)table;
    const UINT64 control = bytes != NULL ? *(const UINT64*)(bytes + 40) : 0;
    const UINT32 method = bytes != NULL ? *(const UINT32*)(bytes + 48) : 0;

    check(
        table != NULL && table->Length >= 76 && control == (has_crb ? TPM + REQUEST : 0)
            && method == (has_crb ? 7U : 6U),
        L"the table TPM2 names the interface that the TPM has"
    );

    const ACPI_TABLE_HEADER* space = (const ACPI_TABLE_HEADER*)(UINTN) * (const UINT32*)((const UINT8*)fixed + 40);
    const UINT8* at = (const UINT8*)(space + 1);
    const UINT8* end = (const UINT8*)space + space->Length - 8;

    while (at < end && !same_bytes(at, "MSFT0101", 8))
    {
        ++at;
    }

    check(at < end, L"the namespace has the device MSFT0101");

    // A range of memory that a bus hands on (ACPI 6.5, 6.4.3.5.2), with its first and its last address behind the flags
    // and the granularity.
    static const UINT8 range[] = {0x87, 0x17, 0x00, 0x00};
    BOOLEAN is_handed_on = FALSE;

    for (const UINT8* from = (const UINT8*)(space + 1); from < at && !is_handed_on; ++from)
    {
        const UINT32* bounds = (const UINT32*)(from + 10);
        is_handed_on = same_bytes(from, range, sizeof(range)) && bounds[0] <= TPM && bounds[1] >= TPM + 5 * PAGE - 1;
    }

    check(is_handed_on, L"the bus above it hands on the memory that it answers in");
}

static VOID check_what_it_is(void)
{
    const UINT32 identifier = tpm_read(0, INTERFACE_ID);

    check(
        (identifier & 0xF) == 0 && (identifier & SELECTOR) == 0 && (identifier & (3 << 13)) == (3 << 13)
            && (identifier & (1 << 8)) != 0,
        L"it has the FIFO, and could have the buffer, in five localities"
    );

    const UINT32 vendor = tpm_read(0, VENDOR);
    const UINT32 capability = tpm_read(0, CAPABILITY);

    check(
        vendor != 0 && vendor != 0xFFFFFFFF && capability >> 28 == 3
            && (capability & (LOCALITY_INTERRUPT | LOW_LEVEL << 1)) != 0 && tpm_read(5, ACCESS) == 0xFFFFFFFF,
        L"it says who made it and what it can do, and has nothing behind the fifth locality"
    );
}

static VOID check_localities(void)
{
    check(
        access(0) == (ACCESS_VALID | NO_DYNAMIC_START) && tpm_read(0, STATUS) == 0xFFFFFFFF && request(0)
            && (tpm_read(0, STATUS) & FAMILY) != 0 && tpm_read(1, STATUS) == 0xFFFFFFFF,
        L"a locality that asks for the TPM has it, and the registers of the others say nothing"
    );

    set_access(2, REQUEST_USE);

    const BOOLEAN waits = (access(2) & (REQUEST_USE | ACTIVE)) == REQUEST_USE
        && (access(0) & (OTHERS_WAIT | ACTIVE)) == (OTHERS_WAIT | ACTIVE);

    set_access(0, ACTIVE);

    check(
        waits && (access(2) & (REQUEST_USE | ACTIVE)) == ACTIVE && (access(0) & (OTHERS_WAIT | ACTIVE)) == 0,
        L"another one waits until it is given up"
    );

    set_access(1, SEIZE);

    const BOOLEAN kept = (access(2) & ACTIVE) != 0;

    set_access(3, SEIZE);

    const BOOLEAN lost = (access(2) & (ACTIVE | SEIZED)) == SEIZED && (access(3) & ACTIVE) != 0;

    set_access(2, SEIZED);
    check(kept && lost && (access(2) & SEIZED) == 0, L"a higher locality takes it away, a lower one cannot");
    set_access(3, ACTIVE);
}

static VOID check_commands(void)
{
    tpm_make_startup(&g_command);
    check(send_by_fifo(0, &g_command) == TPM_RC_INITIALIZE, L"the firmware has started it already");

    tpm_make_get_random(&g_command, 16);

    const UINT32 first = send_by_fifo(0, &g_command);
    const UINT32 size = g_response.Size;
    UINT8 number[16];

    g_system->BootServices->CopyMem(number, g_response.Bytes + 12, sizeof(number));

    const UINT32 second = send_by_fifo(0, &g_command);

    check(
        first == TPM_SUCCESS && second == TPM_SUCCESS && size == 28
            && !same_bytes(number, g_response.Bytes + 12, sizeof(number)),
        L"it answers a command, and each random number is another one"
    );

    // This command is one byte longer than the FIFO.
    tpm_make_pcr_reset(&g_command, 16);

    const UINT32 reset = send_by_fifo(0, &g_command);

    tpm_make_pcr_extend(&g_command, 16, g_digest_of_abc);

    const UINT32 extended = send_by_fifo(0, &g_command);

    check(
        reset == TPM_SUCCESS && extended == TPM_SUCCESS && pcr_is(send_by_fifo, 0, 16, g_pcr_with_abc),
        L"a PCR is what SHA-256 makes of its zeros and the digest"
    );
}

static VOID check_errors(void)
{
    tpm_begin(&g_command, 0x1FF, FALSE);
    tpm_end(&g_command);

    const UINT32 unknown = send_by_fifo(0, &g_command);

    tpm_make_get_random(&g_command, 8);
    tpm_put_number(g_command.Bytes + 2, 5, 4);
    g_command.Size = TPM_HEADER_SIZE;

    const UINT32 too_short = send_by_fifo(0, &g_command);

    check(
        unknown == TPM_RC_COMMAND_CODE && too_short == TPM_RC_COMMAND_SIZE,
        L"it refuses a code it does not have and a size that is none"
    );

    // Half a command, and then another one from the start.
    tpm_write(0, STATUS, READY);

    for (UINT32 i = 0; i < 7; ++i)
    {
        *(volatile UINT8*)(TPM + DATA) = 0xFF;
    }

    const BOOLEAN expects = (tpm_read(0, STATUS) & EXPECT) != 0;

    tpm_write(0, STATUS, GO);

    const BOOLEAN still = (tpm_read(0, STATUS) & (EXPECT | STATUS_VALID)) == (EXPECT | STATUS_VALID);

    tpm_make_get_random(&g_command, 8);

    check(
        expects && still && send_by_fifo(0, &g_command) == TPM_SUCCESS,
        L"it does not run half a command, and forgets it when it is made ready"
    );
}

static VOID check_response(void)
{
    // The commands it has are several times what the FIFO holds.
    tpm_make_get_capability(&g_command, 2, 0x11F, 0x100);

    const BOOLEAN put = put_command(0, &g_command);

    tpm_write(0, STATUS, GO);

    const BOOLEAN came = wait_for_status(0, STATUS_VALID | AVAILABLE);
    const UINT32 begin = tpm_read(0, WIDE_DATA);

    tpm_write(0, STATUS, RETRY);

    const BOOLEAN taken = take_response(0, &g_response);
    const UINT32 end = tpm_read(0, STATUS);
    const UINT32 nothing = tpm_read(0, DATA);

    check(
        put && came && taken && begin == *(const UINT32*)g_response.Bytes && g_response.Size > 256
            && tpm_code(&g_response) == TPM_SUCCESS && (end & AVAILABLE) == 0 && nothing == 0xFFFFFFFF,
        L"a long response comes in pieces, and once more from its beginning when that is asked for"
    );

    tpm_write(0, STATUS, READY);
}

// A key of the curve P-256 for the storage of others, which takes the TPM a while.
static VOID make_create_key(void)
{
    static const UINT8 template[] = {0x00, 0x23, 0x00, 0x0B, 0x00, 0x03, 0x00, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00,
                                     0x80, 0x00, 0x43, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00};

    tpm_begin(&g_command, 0x131, TRUE);
    tpm_add(&g_command, 0x40000001, 4);
    tpm_add_bytes(&g_command, g_password_session, sizeof(g_password_session));

    tpm_add(&g_command, 4, 2);
    tpm_add(&g_command, 0, 4);
    tpm_add(&g_command, sizeof(template), 2);

    tpm_add_bytes(&g_command, template, sizeof(template));
    tpm_add(&g_command, 0, 2);
    tpm_add(&g_command, 0, 4);
    tpm_end(&g_command);
}

static BOOLEAN remove_key(UINT32 (*send)(UINT32, const TPM_BUFFER*), UINT32 handle)
{
    tpm_begin(&g_command, 0x165, FALSE);
    tpm_add(&g_command, handle, 4);
    tpm_end(&g_command);

    return send(0, &g_command) == TPM_SUCCESS;
}

static VOID check_cancel(void)
{
    make_create_key();

    const BOOLEAN put = put_command(0, &g_command);

    tpm_write(0, STATUS, GO);

    const UINT32 at_work = tpm_read(0, STATUS);

    tpm_write(0, STATUS, CANCEL);

    const BOOLEAN came = wait_for_status(0, STATUS_VALID | AVAILABLE) && take_response(0, &g_response);
    const UINT32 cancelled = tpm_code(&g_response);

    const UINT64 begin = now();
    const UINT32 made = send_by_fifo(0, &g_command);
    const UINT64 took = now() - begin;
    const UINT32 handle = tpm_number(g_response.Bytes + TPM_HEADER_SIZE, 4);

    check(
        put && came && (at_work & (STATUS_VALID | AVAILABLE | READY)) == 0 && cancelled == TPM_RC_CANCELED
            && made == TPM_SUCCESS && took > MILLISECOND && handle >> 24 == 0x80 && remove_key(send_by_fifo, handle),
        L"a command that takes its time can be cancelled, and is done when nobody does so"
    );
}

// --[ Its interrupt
// ]---------------------------------------------------------------------------------------------------

static VOID EFIAPI on_line(UINT64* frame)
{
    (VOID) frame;

    const UINT32 reasons = tpm_read(0, g_status_register);
    g_reasons |= reasons;
    tpm_write(0, g_status_register, reasons);
    ++g_calls;
    *(volatile UINT32*)(LOCAL_APIC + 0xB0) = 0;
}

static VOID connect_line(UINT32 low)
{
    *(volatile UINT32*)IO_APIC = 0x11 + 2 * LINE;
    *(volatile UINT32*)(IO_APIC + 0x10) = *(volatile UINT32*)(LOCAL_APIC + 0x20) & 0xFF000000;
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * LINE;
    *(volatile UINT32*)(IO_APIC + 0x10) = low;
}

static UINT32 reasons_until(UINT64 limit, UINT32 calls)
{
    const UINT64 begin = now();

    _enable();

    while (g_calls < calls && now() - begin < limit)
    {
    }

    _disable();

    const UINT32 reasons = g_reasons;

    g_reasons = 0;
    g_calls = 0;

    return reasons;
}

static VOID check_interrupts(void)
{
    _disable();
    g_status_register = INTERRUPT_STATUS;
    catch_interrupt(VECTOR, on_line);
    connect_line(BY_LEVEL | VECTOR);
    tpm_write(0, STATUS, READY);
    tpm_make_get_random(&g_command, 8);
    send_by_fifo(0, &g_command);

    const UINT32 all = DATA_INTERRUPT | VALID_INTERRUPT | LOCALITY_INTERRUPT | READY_INTERRUPT;

    tpm_write(0, INTERRUPT_VECTOR, LINE);
    tpm_write(0, INTERRUPT_STATUS, all);
    tpm_write(0, INTERRUPT_ENABLE, GLOBAL_INTERRUPT | LOW_LEVEL | DATA_INTERRUPT | VALID_INTERRUPT | READY_INTERRUPT);

    BOOLEAN right = put_command(0, &g_command);

    tpm_write(0, STATUS, GO);

    const UINT32 done = reasons_until(100 * MILLISECOND, 1);

    right = right && take_response(0, &g_response);
    tpm_write(0, STATUS, READY);

    const UINT32 ready = reasons_until(100 * MILLISECOND, 1);

    check(
        right && (done & (DATA_INTERRUPT | VALID_INTERRUPT)) == (DATA_INTERRUPT | VALID_INTERRUPT)
            && ready == READY_INTERRUPT,
        L"it interrupts on the line it is given when it is ready and when it has an answer"
    );

    tpm_write(0, INTERRUPT_ENABLE, LOW_LEVEL | DATA_INTERRUPT);
    send_by_fifo(0, &g_command);

    const UINT32 without = reasons_until(5 * MILLISECOND, 1);
    const UINT32 polled = tpm_read(0, INTERRUPT_STATUS);

    tpm_write(0, INTERRUPT_STATUS, polled);

    check(
        without == 0 && (polled & DATA_INTERRUPT) != 0 && tpm_read(0, INTERRUPT_STATUS) == 0,
        L"where interrupts are off as a whole its status can still be asked for them"
    );

    tpm_write(0, INTERRUPT_ENABLE, LOW_LEVEL);
    connect_line(MASKED);
    release_interrupt(VECTOR);
    _enable();
}

// --[ A dynamic start of the measurements
// ]-----------------------------------------------------------------------------

static VOID check_rights_of_localities(void)
{
    request(0);
    tpm_make_pcr_extend(&g_command, 17, g_digest_of_abc);

    const UINT32 from_first = send_by_fifo(0, &g_command);

    set_access(0, ACTIVE);
    request(2);

    const UINT32 from_third = send_by_fifo(2, &g_command);

    set_access(2, ACTIVE);

    check(
        from_first == TPM_RC_LOCALITY && from_third == TPM_SUCCESS,
        L"PCR 17 can be extended from locality 2, and not from locality 0"
    );
}

static VOID check_dynamic_start(void)
{
    static const UINT8 zeros[SHA256_SIZE] = {0};
    volatile UINT8* fourth = (volatile UINT8*)(TPM + 4 * PAGE);

    fourth[HASH_START] = 0;
    fourth[DATA] = 'a';
    *(volatile UINT16*)(fourth + DATA) = 'b' | 'c' << 8;
    fourth[HASH_END] = 0;

    const BOOLEAN free = (access(4) & (ACTIVE | NO_DYNAMIC_START)) == 0;

    request(0);

    check(
        free && pcr_is(send_by_fifo, 0, 17, g_pcr_with_abc) && pcr_is(send_by_fifo, 0, 18, zeros),
        L"a dynamic start resets the PCRs from 17 on, and has what it hashes in PCR 17"
    );

    tpm_write(0, STATUS, RESET_ESTABLISHMENT);

    const BOOLEAN stays = (access(0) & NO_DYNAMIC_START) == 0;

    set_access(0, ACTIVE);
    request(3);
    tpm_write(3, STATUS, RESET_ESTABLISHMENT);

    const BOOLEAN gone = (access(3) & NO_DYNAMIC_START) != 0;

    tpm_write(3, STATUS, READY);
    set_access(3, ACTIVE);
    check(stays && gone, L"it says that there was one until locality 3 or 4 takes that back");
}

// --[ The command and response buffer
// ]---------------------------------------------------------------------------------

static UINT32 send_by_buffer(UINT32 locality, const TPM_BUFFER* command)
{
    volatile UINT8* buffer = (volatile UINT8*)(TPM + locality * PAGE + BUFFER);

    tpm_write(locality, REQUEST, 1);

    const UINT64 begin = now();

    while (tpm_read(locality, REQUEST) != 0 && now() - begin < 1000 * MILLISECOND)
    {
    }

    for (UINT32 i = 0; i < command->Size; ++i)
    {
        buffer[i] = command->Bytes[i];
    }

    tpm_write(locality, START, 1);

    while (tpm_read(locality, START) != 0 && now() - begin < 2000 * MILLISECOND)
    {
    }

    for (g_response.Size = 0; g_response.Size < TPM_HEADER_SIZE; ++g_response.Size)
    {
        g_response.Bytes[g_response.Size] = buffer[g_response.Size];
    }

    const UINT32 size = tpm_number(g_response.Bytes + 2, 4);

    for (; g_response.Size < size && size <= sizeof(g_response.Bytes); ++g_response.Size)
    {
        g_response.Bytes[g_response.Size] = buffer[g_response.Size];
    }

    return tpm_code(&g_response);
}

static VOID check_buffer(void)
{
    const UINT32 identifier = tpm_read(0, INTERFACE_ID);

    check(
        (identifier & 0xF) == 1 && (identifier >> 4 & 0xF) == 1 && (identifier & SELECTOR) == SELECTS_CRB,
        L"the interface that was selected is there after the reset"
    );

    const UINT32 before = tpm_read(0, STATE);

    tpm_write(0, CONTROL, 1);

    const UINT32 state = tpm_read(0, STATE);

    check(
        (before & 0x83) == 0x81 && (state & 0x9F) == 0x83 && tpm_read(0, LOCALITY_STATUS) == 1
            && tpm_read(1, LOCALITY_STATUS) == 0,
        L"a locality is granted the TPM by the buffer's registers"
    );

    check(
        tpm_read(0, COMMAND_LOW) == (UINT32)(TPM + BUFFER) && tpm_read(0, RESPONSE_LOW) == (UINT32)(TPM + BUFFER)
            && tpm_read(0, COMMAND_SIZE) == TPM_LARGEST_COMMAND && tpm_read(0, RESPONSE_SIZE) == TPM_LARGEST_COMMAND,
        L"the control area says where the buffers are, and how large"
    );

    const UINT32 idle = tpm_read(0, CONTROL_STATUS);

    tpm_make_pcr_reset(&g_command, 16);

    const UINT32 reset = send_by_buffer(0, &g_command);
    const UINT32 busy = tpm_read(0, CONTROL_STATUS);

    tpm_make_pcr_extend(&g_command, 16, g_digest_of_abc);

    const UINT32 extended = send_by_buffer(0, &g_command);
    const BOOLEAN same = pcr_is(send_by_buffer, 0, 16, g_pcr_with_abc);

    tpm_write(0, REQUEST, 2);

    check(
        idle == 2 && busy == 0 && reset == TPM_SUCCESS && extended == TPM_SUCCESS && same
            && tpm_read(0, CONTROL_STATUS) == 2,
        L"commands go through the buffer, and the TPM is idle before and after them"
    );

    make_create_key();
    tpm_write(0, REQUEST, 1);

    for (UINT32 i = 0; i < g_command.Size; ++i)
    {
        *(volatile UINT8*)(TPM + BUFFER + i) = g_command.Bytes[i];
    }

    tpm_write(0, START, 1);

    const UINT32 runs = tpm_read(0, START);

    tpm_write(0, CANCEL_COMMAND, 1);

    const UINT64 begin = now();

    while (tpm_read(0, START) != 0 && now() - begin < 1000 * MILLISECOND)
    {
    }

    const UINT32 answer = _byteswap_ulong(*(volatile UINT32*)(TPM + BUFFER + 6));

    tpm_write(0, CANCEL_COMMAND, 0);

    const UINT32 made = send_by_buffer(0, &g_command);

    check(
        runs == 1 && answer == TPM_RC_CANCELED && made == TPM_SUCCESS
            && remove_key(send_by_buffer, tpm_number(g_response.Bytes + TPM_HEADER_SIZE, 4)),
        L"a command in the buffer can be cancelled"
    );

    tpm_write(0, CRB_INTERRUPT_ENABLE, 1);
    tpm_make_get_random(&g_command, 8);
    send_by_buffer(0, &g_command);

    const UINT32 finished = tpm_read(0, CRB_INTERRUPT_STATUS);
    tpm_write(0, CRB_INTERRUPT_STATUS, finished);
    check(finished == 1 && tpm_read(0, CRB_INTERRUPT_STATUS) == 0, L"the end of a command is in the interrupt status");
    tpm_write(0, CRB_INTERRUPT_ENABLE, 0);
    tpm_write(0, CONTROL, 2);

    // A dynamic start: the data have their length in front.
    volatile UINT8* fourth = (volatile UINT8*)(TPM + 4 * PAGE);
    static const UINT8 data[] = {0, 3, 'a', 'b', 'c'};

    tpm_write(4, CONTROL, 1);

    for (UINT32 i = 0; i < sizeof(data); ++i)
    {
        fourth[BUFFER + i] = data[i];
    }

    tpm_write(4, CONTROL, 2);
    tpm_write(4, CONTROL, 4);
    tpm_write(0, CONTROL, 1);

    check(
        (tpm_read(0, STATE) & 1) == 0 && pcr_is(send_by_buffer, 0, 17, g_pcr_with_abc),
        L"locality 4 has a dynamic start by the buffer's registers too"
    );

    tpm_write(0, INTERFACE_ID, SELECTOR_LOCKED);
    tpm_write(0, INTERFACE_ID, SELECTS_CRB);

    check(
        (tpm_read(0, INTERFACE_ID) & (SELECTOR | SELECTOR_LOCKED)) == SELECTOR_LOCKED,
        L"the FIFO is selected again, and nobody changes that until the next reset"
    );
}

// --[ What the TPM keeps
// ]----------------------------------------------------------------------------------------------

static const UINT8 g_kept[8] = {'k', 'e', 'p', 't', 1, 2, 3, 4};

static VOID begin_with_index(UINT32 code)
{
    tpm_begin(&g_command, code, TRUE);
    tpm_add(&g_command, 0x40000001, 4);
    tpm_add(&g_command, KEPT_INDEX, 4);
    tpm_add_bytes(&g_command, g_password_session, sizeof(g_password_session));
}

static BOOLEAN keep(void)
{
    tpm_begin(&g_command, 0x12A, TRUE);
    tpm_add(&g_command, 0x40000001, 4);
    tpm_add_bytes(&g_command, g_password_session, sizeof(g_password_session));

    tpm_add(&g_command, 0, 2);
    tpm_add(&g_command, 14, 2);
    tpm_add(&g_command, KEPT_INDEX, 4);
    tpm_add(&g_command, TPM_ALG_SHA256, 2);
    tpm_add(&g_command, 0x02060006, 4);
    tpm_add(&g_command, 0, 2);
    tpm_add(&g_command, sizeof(g_kept), 2);

    tpm_end(&g_command);

    if (send_by_fifo(0, &g_command) != TPM_SUCCESS)
    {
        return FALSE;
    }

    begin_with_index(0x137);
    tpm_add(&g_command, sizeof(g_kept), 2);
    tpm_add_bytes(&g_command, g_kept, sizeof(g_kept));
    tpm_add(&g_command, 0, 2);
    tpm_end(&g_command);

    return send_by_fifo(0, &g_command) == TPM_SUCCESS;
}

static BOOLEAN has_kept(void)
{
    begin_with_index(0x14E);
    tpm_add(&g_command, sizeof(g_kept), 2);
    tpm_add(&g_command, 0, 2);
    tpm_end(&g_command);

    return send_by_fifo(0, &g_command) == TPM_SUCCESS
        && same_bytes(g_response.Bytes + TPM_HEADER_SIZE + 6, g_kept, sizeof(g_kept));
}

static VOID check_memory(void)
{
    static const UINT8 zeros[SHA256_SIZE] = {0};
    check(pcr_is(send_by_fifo, 0, 16, zeros), L"the TPM has what was written to it before the reset, and not the PCRs");
}

static VOID leave_something(void)
{
    tpm_make_pcr_extend(&g_command, 16, g_digest_of_abc);

    if (send_by_fifo(0, &g_command) == TPM_SUCCESS && keep())
    {
        g_system->RuntimeServices->ResetSystem(0, EFI_SUCCESS, 0, NULL);
    }

    check(FALSE, L"the TPM could be written to");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    const CHAR16 way = loaded->LoadOptionsSize != 0 ? *(const CHAR16*)loaded->LoadOptions : 0;
    const BOOLEAN has_crb = tpm_read(0, INTERFACE_ID) != 0xFFFFFFFF && (tpm_read(0, INTERFACE_ID) & 0xF) == 1;

    if (tpm_read(0, INTERFACE_ID) == 0xFFFFFFFF)
    {
        check(
            tpm_read(0, ACCESS) == 0xFFFFFFFF && find_description_table("TPM2") == NULL,
            L"the machine has no TPM and says so"
        );

        return;
    }

    if (way == L'c' && !has_crb)
    {
        tpm_write(0, INTERFACE_ID, SELECTS_CRB);
        g_system->RuntimeServices->ResetSystem(0, EFI_SUCCESS, 0, NULL);
    }

    *(volatile UINT64*)(EVENT_TIMER + 0x10) |= 1;

    if (!has_crb && request(0))
    {
        if (has_kept())
        {
            check_memory();
            return;
        }

        if (way == L'k')
        {
            leave_something();
        }

        set_access(0, ACTIVE);
    }

    check_tables(has_crb);

    if (has_crb)
    {
        check_buffer();
        return;
    }

    check_what_it_is();
    check_localities();
    request(0);
    check_commands();
    check_errors();
    check_response();
    check_cancel();
    check_interrupts();
    set_access(0, ACTIVE);
    check_rights_of_localities();
    check_dynamic_start();
}
