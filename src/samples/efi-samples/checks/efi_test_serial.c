#include "efi_checks.h"

#include <intrin.h>

// The serial port as a system finds and uses it: a 16550A (National Semiconductor PC16550D) at port 0x3F8 with its way
// back to itself, what the tables of ACPI say about it, and the firmware's driver of it (UEFI 2.10, 12.8). With an
// option the program talks to the other end of the line instead: "send" writes to it, "echo" gives back what comes
// until a line ends, asleep while nothing does, "wait" does the same and has the firmware wait for it, and "keys" says
// what keys the console has until one of them is q.

#define LOCAL_APIC  0xFEE00000ULL
#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL

// The event timer counts 100 MHz.
#define MICROSECOND 100ULL
#define SECOND      100000000ULL

enum
{
    PORT = 0x3F8,
    DATA = PORT,
    INTERRUPTS = PORT + 1,
    CAUSE = PORT + 2,
    FIFOS = PORT + 2,
    LINE = PORT + 3,
    MODEM = PORT + 4,
    LINE_STATUS = PORT + 5,
    MODEM_STATUS = PORT + 6,
    SCRATCH = PORT + 7,

    DATA_INTERRUPT = 0x01,
    EMPTY_INTERRUPT = 0x02,
    LINE_INTERRUPT = 0x04,
    MODEM_INTERRUPT = 0x08,

    // What the port says of its interrupts, with the FIFOs on.
    NOTHING = 0xC1,
    LINE_CAUSE = 0xC6,
    DATA_CAUSE = 0xC4,
    TIMEOUT_CAUSE = 0xCC,
    EMPTY_CAUSE = 0xC2,
    MODEM_CAUSE = 0xC0,

    FIFOS_ON = 0x01,
    CLEAR_BOTH = 0x06,
    TRIGGER_8 = 0x80,
    TRIGGER_14 = 0xC0,

    EIGHT_BITS = 0x03,
    TWO_STOP_BITS = 0x04,
    PARITY = 0x08,
    EVEN = 0x10,
    BREAK = 0x40,
    DIVISOR = 0x80,

    TERMINAL_READY = 0x01,
    REQUEST_TO_SEND = 0x02,
    OUTPUT_1 = 0x04,
    OUTPUT_2 = 0x08,
    LOOP = 0x10,

    READY = 0x01,
    OVERRUN = 0x02,
    FRAMING = 0x08,
    BROKEN = 0x10,
    HOLDING_EMPTY = 0x20,
    IDLE = 0x40,
    ERROR_BEHIND = 0x80,

    SERIAL_VECTOR = 0x72,
    TICK_VECTOR = 0x73,
    SERIAL_LINE = 4,
    END_OF_INTERRUPT = 0xB0,
    SPURIOUS = 0xF0,
    LVT_TIMER = 0x320,
    TIMER_COUNT = 0x380,
    TIMER_DIVISOR = 0x3E0,
    PERIODIC = 0x20000,
    MASKED = 0x10000,
    BY_ONE = 0x0B,
};

typedef struct SERIAL_MODE
{
    UINT32 ControlMask;
    UINT32 Timeout;
    UINT64 BaudRate;
    UINT32 ReceiveFifoDepth;
    UINT32 DataBits;
    UINT32 Parity;
    UINT32 StopBits;
} SERIAL_MODE;

typedef struct SERIAL_IO SERIAL_IO;

struct SERIAL_IO
{
    UINT32 Revision;

    EFI_STATUS(EFIAPI* Reset)(SERIAL_IO* This);

    EFI_STATUS(EFIAPI* SetAttributes)
    (SERIAL_IO* This, UINT64 rate, UINT32 depth, UINT32 timeout, UINT32 parity, UINT8 data_bits, UINT32 stop_bits);

    EFI_STATUS(EFIAPI* SetControl)(SERIAL_IO* This, UINT32 control);
    EFI_STATUS(EFIAPI* GetControl)(SERIAL_IO* This, UINT32* control);
    EFI_STATUS(EFIAPI* Write)(SERIAL_IO* This, UINTN* size, VOID* buffer);
    EFI_STATUS(EFIAPI* Read)(SERIAL_IO* This, UINTN* size, VOID* buffer);

    SERIAL_MODE* Mode;
};

typedef struct INPUT INPUT;

struct INPUT
{
    VOID* Reset;

    // A scan code and a character.
    EFI_STATUS(EFIAPI* ReadKeyStroke)(INPUT* This, UINT16* key);

    EFI_EVENT WaitForKey;
};

static EFI_GUID g_serial_io = {0xBB25CF6F, 0xF1D4, 0x11D2, {0x9A, 0x0C, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0xFD}};
static EFI_GUID g_device_path = EFI_DEVICE_PATH_PROTOCOL_GUID;

static volatile UINT32 g_calls;
static volatile UINT8 g_cause;
static volatile UINT8 g_received[64];
static volatile UINT32 g_received_count;
static volatile UINT32 g_ticks;

// Signaled when the port has interrupted, where a program waits for it.
static EFI_EVENT g_came;

// --[ Time, and the registers
// ]-----------------------------------------------------------------------------------------

static UINT64 now(void)
{
    return *(volatile UINT64*)(EVENT_TIMER + 0xF0);
}

static VOID wait(UINT64 time)
{
    const UINT64 begin = now();

    while (now() - begin < time)
    {
    }
}

static BOOLEAN about(UINT64 value, UINT64 wanted, UINT64 off)
{
    return value + off >= wanted && value <= wanted + off;
}

static UINT8 status_once(UINT8 bits)
{
    const UINT64 begin = now();
    UINT8 status = __inbyte(LINE_STATUS);

    while ((status & bits) == 0 && now() - begin < SECOND / 10)
    {
        status = __inbyte(LINE_STATUS);
    }

    return status;
}

// The port as a driver sets it up: in loopback or not, with nothing left of what was before.
static VOID set_up(UINT16 divisor, UINT8 line, UINT8 fifos, UINT8 modem)
{
    __outbyte(INTERRUPTS, 0);
    __outbyte(MODEM, modem);
    __outbyte(LINE, DIVISOR);
    __outbyte(DATA, (UINT8)divisor);
    __outbyte(INTERRUPTS, (UINT8)(divisor >> 8));
    __outbyte(LINE, line);

    // A character that is on the line still arrives.
    status_once(IDLE);
    __outbyte(FIFOS, 0);
    __outbyte(FIFOS, fifos != 0 ? (UINT8)(fifos | CLEAR_BOTH) : 0);

    __inbyte(LINE_STATUS);
    __inbyte(DATA);
    __inbyte(MODEM_STATUS);
    __inbyte(CAUSE);
}

static VOID send(UINT32 count)
{
    for (UINT32 i = 0; i < count; ++i)
    {
        __outbyte(DATA, (UINT8)(0x30 + i));
    }
}

static VOID send_and_wait(UINT32 count)
{
    send(count);
    status_once(IDLE);
}

// --[ The part
// ]--------------------------------------------------------------------------------------------------------

static VOID check_registers(void)
{
    set_up(0x1234, EIGHT_BITS, FIFOS_ON, 0);
    __outbyte(SCRATCH, 0xA5);

    const BOOLEAN scratch = __inbyte(SCRATCH) == 0xA5;

    __outbyte(LINE, DIVISOR | EIGHT_BITS);

    const BOOLEAN divisor = __inbyte(DATA) == 0x34 && __inbyte(INTERRUPTS) == 0x12;

    __outbyte(LINE, EIGHT_BITS);
    __outbyte(INTERRUPTS, 0xF0);
    __outbyte(MODEM, 0xE0);

    const BOOLEAN zeros = __inbyte(INTERRUPTS) == 0 && __inbyte(MODEM) == 0;
    const UINT8 with_fifos = __inbyte(CAUSE);

    __outbyte(FIFOS, 0);

    const UINT8 without = __inbyte(CAUSE);

    check(
        scratch && divisor && zeros && with_fifos == NOTHING && without == 0x01
            && __inbyte(LINE_STATUS) == (HOLDING_EMPTY | IDLE),
        L"the registers keep what they have bits for, the divisor behind its bit, and say that the FIFOs are on"
    );
}

static VOID check_loop(void)
{
    set_up(1, EIGHT_BITS, FIFOS_ON, LOOP);

    BOOLEAN same = TRUE;

    for (UINT32 i = 0; i < 256; ++i)
    {
        __outbyte(DATA, (UINT8)i);

        const UINT8 status = status_once(READY);
        same = same && (status & (READY | OVERRUN | FRAMING | BROKEN)) == READY && __inbyte(DATA) == i;
    }

    set_up(1, 0, FIFOS_ON, LOOP);
    __outbyte(DATA, 0xFF);
    status_once(READY);

    check(
        same && __inbyte(DATA) == 0x1F,
        L"each of the 256 bytes comes back in loopback, and of five bits as many as there are"
    );
}

static VOID EFIAPI on_tick(UINT64* frame)
{
    (VOID) frame;
    ++g_ticks;
    *(volatile UINT32*)(LOCAL_APIC + END_OF_INTERRUPT) = 0;
}

static VOID check_string_input(void)
{
    // The timer of the local APIC interrupts the instruction between two bytes, again and again: each byte is read
    // once.
    set_up(1, EIGHT_BITS, FIFOS_ON, LOOP);
    catch_interrupt(TICK_VECTOR, on_tick);

    *(volatile UINT32*)(LOCAL_APIC + SPURIOUS) = 0x1FF;
    *(volatile UINT32*)(LOCAL_APIC + TIMER_DIVISOR) = BY_ONE;
    *(volatile UINT32*)(LOCAL_APIC + LVT_TIMER) = PERIODIC | TICK_VECTOR;
    *(volatile UINT32*)(LOCAL_APIC + TIMER_COUNT) = 10000;

    UINT32 wrong = 0;

    for (UINT32 round = 0; round < 50; ++round)
    {
        UINT8 got[14];
        send_and_wait(sizeof(got));
        __inbytestring(DATA, got, sizeof(got));

        for (UINT32 i = 0; i < sizeof(got); ++i)
        {
            wrong += got[i] != 0x30 + i ? 1 : 0;
        }
    }

    *(volatile UINT32*)(LOCAL_APIC + TIMER_COUNT) = 0;
    *(volatile UINT32*)(LOCAL_APIC + LVT_TIMER) = MASKED;
    release_interrupt(TICK_VECTOR);
    check(g_ticks > 100 && wrong == 0, L"a string instruction reads each character once, whatever interrupts it");
}

static UINT64 time_of(UINT32 count)
{
    const UINT64 begin = now();

    send(count);
    status_once(IDLE);

    return now() - begin;
}

static VOID check_time(void)
{
    // 9600 bits a second, a start bit, eight of data and a stop bit: 1041.67 microseconds.
    set_up(12, EIGHT_BITS, FIFOS_ON, LOOP);

    const UINT64 usual = time_of(16);

    // 38400, with a bit for the parity and two stop bits: 312.5. With five bits a character has one and a half: 195.3.
    set_up(3, EIGHT_BITS | PARITY | EVEN | TWO_STOP_BITS, FIFOS_ON, LOOP);

    const UINT64 longest = time_of(16);

    set_up(3, TWO_STOP_BITS, FIFOS_ON, LOOP);

    const UINT64 shortest = time_of(16);

    check(
        about(usual, 1666667, 500) && about(longest, 500000, 500) && about(shortest, 312500, 500),
        L"a character takes the time of its bits at the rate of the divisor"
    );
}

static VOID check_transmitter(void)
{
    set_up(12, EIGHT_BITS, 0, LOOP);
    __outbyte(DATA, 'a');

    const UINT8 one = __inbyte(LINE_STATUS);

    __outbyte(DATA, 'b');

    const UINT8 two = __inbyte(LINE_STATUS);

    set_up(12, EIGHT_BITS, FIFOS_ON, LOOP);
    send(2);

    const UINT8 of_fifo = __inbyte(LINE_STATUS);

    __outbyte(FIFOS, FIFOS_ON | 0x04);

    const UINT8 cleared = __inbyte(LINE_STATUS);

    status_once(IDLE);

    const UINT8 first = __inbyte(DATA);

    check(
        one == HOLDING_EMPTY && two == 0 && of_fifo == 0 && cleared == HOLDING_EMPTY && first == '0'
            && (__inbyte(LINE_STATUS) & READY) == 0,
        L"the line status tells the character that waits from the one that is sent, and clearing the FIFO leaves the "
        L"latter"
    );
}

static VOID check_receiver(void)
{
    set_up(1, EIGHT_BITS, FIFOS_ON | TRIGGER_8, LOOP);
    __outbyte(INTERRUPTS, DATA_INTERRUPT);
    send_and_wait(7);

    const UINT8 below = __inbyte(CAUSE);

    send_and_wait(1);

    const UINT8 at = __inbyte(CAUSE);

    __inbyte(DATA);

    const UINT8 below_again = __inbyte(CAUSE);

    check(
        below == NOTHING && at == DATA_CAUSE && below_again == NOTHING,
        L"the receiver asks when as many characters are there as it is told"
    );

    // Seven are left, and four characters without a new one or a look are 347 microseconds.
    const UINT64 begin = now();

    while (__inbyte(CAUSE) == NOTHING && now() - begin < SECOND / 10)
    {
    }

    const UINT64 took = now() - begin;
    const UINT8 cause = __inbyte(CAUSE);

    __inbyte(DATA);

    const UINT8 read = __inbyte(CAUSE);

    check(
        about(took, 34722, 1000) && cause == TIMEOUT_CAUSE && read == NOTHING,
        L"below that it asks after the time of four characters, until one is read"
    );

    set_up(1, EIGHT_BITS, FIFOS_ON | TRIGGER_14, LOOP);
    __outbyte(INTERRUPTS, DATA_INTERRUPT | LINE_INTERRUPT);
    send_and_wait(16);

    const UINT8 full = __inbyte(CAUSE);

    send(1);
    wait(200 * MICROSECOND);

    const UINT8 over = __inbyte(CAUSE);
    const UINT8 status = __inbyte(LINE_STATUS);
    const UINT8 after = __inbyte(LINE_STATUS);
    BOOLEAN kept = TRUE;

    for (UINT32 i = 0; i < 16; ++i)
    {
        kept = __inbyte(DATA) == 0x30 + i && kept;
    }

    const BOOLEAN with_fifos = full == DATA_CAUSE && over == LINE_CAUSE && (status & OVERRUN) != 0
        && (after & OVERRUN) == 0 && kept && (__inbyte(LINE_STATUS) & READY) == 0;

    set_up(1, EIGHT_BITS, 0, LOOP);
    send_and_wait(1);
    send_and_wait(1);
    __outbyte(DATA, 'z');
    status_once(IDLE);

    check(
        with_fifos && (__inbyte(LINE_STATUS) & (OVERRUN | READY)) == READY && __inbyte(DATA) == 'z',
        L"a character too many is lost behind sixteen others, and takes the place of the last where there are no FIFOs"
    );
}

static VOID check_break(void)
{
    set_up(1, EIGHT_BITS, FIFOS_ON | TRIGGER_14, LOOP);
    __outbyte(INTERRUPTS, LINE_INTERRUPT);
    send_and_wait(1);
    __outbyte(LINE, EIGHT_BITS | BREAK);
    wait(1000 * MICROSECOND);
    __outbyte(LINE, EIGHT_BITS);
    send_and_wait(1);

    const UINT8 behind = __inbyte(LINE_STATUS);
    const UINT8 not_yet = __inbyte(CAUSE);
    const UINT8 first = __inbyte(DATA);
    const UINT8 cause = __inbyte(CAUSE);
    const UINT8 broken = __inbyte(LINE_STATUS);
    const UINT8 seen = __inbyte(LINE_STATUS);
    const UINT8 zero = __inbyte(DATA);
    const UINT8 last = __inbyte(DATA);

    check(
        (behind & (ERROR_BEHIND | READY | FRAMING | BROKEN)) == (ERROR_BEHIND | READY) && not_yet == NOTHING
            && first == '0' && cause == LINE_CAUSE
            && (broken & (READY | FRAMING | BROKEN)) == (READY | FRAMING | BROKEN)
            && (seen & (ERROR_BEHIND | FRAMING | BROKEN)) == 0 && zero == 0 && last == '0'
            && (__inbyte(LINE_STATUS) & READY) == 0,
        L"a break is one zero with its errors, which show when it is the next character, and once"
    );
}

static VOID check_modem(void)
{
    set_up(1, EIGHT_BITS, FIFOS_ON, LOOP);
    __outbyte(INTERRUPTS, MODEM_INTERRUPT);

    static const UINT8 outputs[] = {REQUEST_TO_SEND, TERMINAL_READY, OUTPUT_1, OUTPUT_2};
    BOOLEAN right = TRUE;

    for (UINT32 i = 0; i < 4; ++i)
    {
        // The inputs in their order: clear to send, data set ready, ring and carrier. The ring's change is its end.
        const UINT8 input = (UINT8)(0x10 << i);
        const UINT8 change = (UINT8)(1 << i);
        const BOOLEAN is_ring = outputs[i] == OUTPUT_1;

        __outbyte(MODEM, LOOP | outputs[i]);

        const UINT8 cause_on = __inbyte(CAUSE);
        const UINT8 on = __inbyte(MODEM_STATUS);
        const UINT8 again = __inbyte(MODEM_STATUS);

        __outbyte(MODEM, LOOP);

        const UINT8 cause_off = __inbyte(CAUSE);
        const UINT8 off = __inbyte(MODEM_STATUS);

        right = right && on == (input | (is_ring ? 0 : change)) && again == input && off == change
            && cause_off == MODEM_CAUSE && cause_on == (is_ring ? NOTHING : MODEM_CAUSE) && __inbyte(CAUSE) == NOTHING;
    }

    check(right, L"the modem's four lines are the outputs in loopback, and each change of them is told once");
}

static VOID check_causes(void)
{
    set_up(1, EIGHT_BITS, FIFOS_ON, LOOP);
    __outbyte(INTERRUPTS, EMPTY_INTERRUPT);

    const UINT8 enabled = __inbyte(CAUSE);
    const UINT8 told = __inbyte(CAUSE);

    send(1);

    const UINT8 emptied = __inbyte(CAUSE);

    status_once(READY);

    // All four at once: a character and a break behind it, an empty transmitter and a line of the modem.
    set_up(1, EIGHT_BITS, FIFOS_ON, LOOP);
    __outbyte(LINE, EIGHT_BITS | BREAK);
    wait(1000 * MICROSECOND);
    __outbyte(LINE, EIGHT_BITS);
    __outbyte(MODEM, LOOP | REQUEST_TO_SEND);

    const UINT8 disabled = __inbyte(CAUSE);

    __outbyte(INTERRUPTS, 0x0F);

    UINT8 causes[5];
    causes[0] = __inbyte(CAUSE);
    __inbyte(LINE_STATUS);
    causes[1] = __inbyte(CAUSE);
    __inbyte(DATA);
    causes[2] = __inbyte(CAUSE);
    causes[3] = __inbyte(CAUSE);
    __inbyte(MODEM_STATUS);
    causes[4] = __inbyte(CAUSE);

    check(
        enabled == EMPTY_CAUSE && told == NOTHING && emptied == EMPTY_CAUSE,
        L"the transmitter asks when it is empty and when it is let to, until it is known"
    );

    check(
        disabled == NOTHING && causes[0] == LINE_CAUSE && causes[1] == DATA_CAUSE && causes[2] == EMPTY_CAUSE
            && causes[3] == MODEM_CAUSE && causes[4] == NOTHING,
        L"of four causes the port says the most urgent: line, data, transmitter, modem"
    );
}

// --[ Its interrupt
// ]---------------------------------------------------------------------------------------------------

static VOID EFIAPI on_serial(UINT64* frame)
{
    (VOID) frame;
    ++g_calls;

    for (UINT8 cause = __inbyte(CAUSE); (cause & 1) == 0; cause = __inbyte(CAUSE))
    {
        g_cause = cause;

        while ((__inbyte(LINE_STATUS) & READY) != 0)
        {
            const UINT8 byte = __inbyte(DATA);

            if (g_received_count < sizeof(g_received))
            {
                g_received[g_received_count++] = byte;
            }
        }
    }

    if (g_came != NULL)
    {
        g_system->BootServices->SignalEvent(g_came);
    }

    *(volatile UINT32*)(LOCAL_APIC + END_OF_INTERRUPT) = 0;
}

static VOID route_line(BOOLEAN on)
{
    *(volatile UINT32*)IO_APIC = 0x11 + 2 * SERIAL_LINE;
    *(volatile UINT32*)(IO_APIC + 0x10) = *(volatile UINT32*)(LOCAL_APIC + 0x20) & 0xFF000000;
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * SERIAL_LINE;
    *(volatile UINT32*)(IO_APIC + 0x10) = SERIAL_VECTOR | (on ? 0 : 0x10000);
}

static VOID check_line(void)
{
    catch_interrupt(SERIAL_VECTOR, on_serial);
    route_line(TRUE);
    set_up(1, EIGHT_BITS, FIFOS_ON, 0);
    __outbyte(INTERRUPTS, EMPTY_INTERRUPT);
    wait(100 * MICROSECOND);

    const UINT32 held_back = g_calls;

    __outbyte(MODEM, OUTPUT_2);
    wait(100 * MICROSECOND);

    const UINT32 let_through = g_calls;
    const UINT8 cause = g_cause;

    for (UINT32 i = 0; i < 4; ++i)
    {
        send(1);
        wait(200 * MICROSECOND);
    }

    check(
        held_back == 0 && let_through == 1 && cause == EMPTY_CAUSE && g_calls == 5,
        L"the port has line 4, once its second output lets it through"
    );

    __outbyte(MODEM, 0);
    __outbyte(INTERRUPTS, 0);
    route_line(FALSE);
}

// --[ The tables
// ]------------------------------------------------------------------------------------------------------

static BOOLEAN is_name_of_port(const UINT8* name)
{
    static const char wanted[] = "\\_SB.PCI0.COM1";
    UINTN same = 0;

    while (same < sizeof(wanted) && name[same] == (UINT8)wanted[same])
    {
        ++same;
    }

    return same == sizeof(wanted);
}

static BOOLEAN is_address_of_port(const UINT8* address)
{
    // Ports, eight bits wide, one byte at a time.
    return address[0] == 1 && address[1] == 8 && address[2] == 0 && address[3] == 1
        && *(const UINT64*)(address + 4) == PORT;
}

static VOID check_tables(void)
{
    const UINT8* console = (const UINT8*)find_description_table("SPCR");

    check(
        console != NULL && console[8] >= 2 && console[36] == 0 && is_address_of_port(console + 40)
            && (console[52] & 3) == 3 && console[53] == SERIAL_LINE && *(const UINT32*)(console + 54) == SERIAL_LINE
            && console[58] == 7 && console[59] == 0 && console[60] == 1 && *(const UINT16*)(console + 64) == 0xFFFF
            && *(const UINT16*)(console + 66) == 0xFFFF,
        L"the table SPCR has the port as the console's: where it is, its line and its rate"
    );

    const UINT8* debugger = (const UINT8*)find_description_table("DBG2");
    const UINT8* device = debugger != NULL ? debugger + *(const UINT32*)(debugger + 36) : NULL;

    check(
        device != NULL && *(const UINT32*)(debugger + 40) == 1 && device[0] == 0 && device[3] == 1
            && *(const UINT16*)(device + 12) == 0x8000 && *(const UINT16*)(device + 14) == 0
            && is_address_of_port(device + *(const UINT16*)(device + 18))
            && *(const UINT32*)(device + *(const UINT16*)(device + 20)) == 8
            && is_name_of_port(device + *(const UINT16*)(device + 6))
            && device + *(const UINT16*)(device + 1) == debugger + *(const UINT32*)(debugger + 4),
        L"the table DBG2 has it as a debugger's, a full 16550, with its name"
    );
}

// --[ The firmware's driver
// ]-------------------------------------------------------------------------------------------

// The last node of the port's path, or NULL.
static const UINT8* node_of_port(EFI_HANDLE port)
{
    const UINT8* node = NULL;
    const UINT8* last = NULL;

    g_system->BootServices->HandleProtocol(port, &g_device_path, (VOID**)&node);

    while (node != NULL && node[0] != 0x7F)
    {
        last = node;
        node += *(const UINT16*)(node + 2);
    }

    return last;
}

static BOOLEAN has_attributes(
    const SERIAL_IO* serial,
    const UINT8* node,
    UINT64 rate,
    UINT32 parity,
    UINT32 data_bits,
    UINT32 stop_bits
)
{
    __outbyte(LINE, (UINT8)(__inbyte(LINE) | DIVISOR));

    const UINT32 divisor = __inbyte(DATA) | __inbyte(INTERRUPTS) << 8;

    __outbyte(LINE, (UINT8)(__inbyte(LINE) & ~DIVISOR));

    const SERIAL_MODE* mode = serial->Mode;

    return mode->BaudRate == rate && mode->Parity == parity && mode->DataBits == data_bits
        && mode->StopBits == stop_bits && *(const UINT64*)(node + 8) == rate && node[16] == data_bits
        && node[17] == parity && node[18] == stop_bits && divisor == 115200 / rate;
}

static VOID check_attributes(SERIAL_IO* serial, const UINT8* node)
{
    const SERIAL_MODE* mode = serial->Mode;

    check(
        serial->Revision >= 0x00010000 && node[0] == 3 && node[1] == 14 && *(const UINT16*)(node + 2) == 19
            && has_attributes(serial, node, 115200, 1, 8, 1) && mode->Timeout == 1000000 && mode->ReceiveFifoDepth >= 1,
        L"the firmware has a serial port for programs, and its path says 115200 bits a second, eight bits, no parity, "
        L"one stop bit"
    );

    // Even parity, seven bits, two stop bits; a rate that the part does not have; and what is usual for zeros.
    const EFI_STATUS slow = serial->SetAttributes(serial, 9600, 16, 5000, 2, 7, 3);

    const BOOLEAN is_slow = has_attributes(serial, node, 9600, 2, 7, 3)
        && __inbyte(LINE) == (0x02 | TWO_STOP_BITS | PARITY | EVEN) && mode->Timeout == 5000
        && mode->ReceiveFifoDepth == 16;

    const EFI_STATUS odd = serial->SetAttributes(serial, 100000, 1, 5000, 1, 8, 1);
    const BOOLEAN is_lower = has_attributes(serial, node, 57600, 1, 8, 1);
    const EFI_STATUS fast = serial->SetAttributes(serial, ~0ULL, 1, 5000, 1, 8, 1);
    const BOOLEAN is_fastest = has_attributes(serial, node, 115200, 1, 8, 1);

    serial->SetAttributes(serial, 57600, 1, 5000, 1, 8, 1);

    const EFI_STATUS wrong_bits = serial->SetAttributes(serial, 9600, 1, 0, 1, 9, 1);
    const EFI_STATUS wrong_parity = serial->SetAttributes(serial, 9600, 1, 0, 6, 8, 1);
    const EFI_STATUS wrong_stop_bits = serial->SetAttributes(serial, 9600, 1, 0, 1, 8, 4);
    const EFI_STATUS wrong_rate = serial->SetAttributes(serial, 1, 1, 0, 1, 8, 1);
    const BOOLEAN unchanged = has_attributes(serial, node, 57600, 1, 8, 1);
    const EFI_STATUS usual = serial->SetAttributes(serial, 0, 0, 0, 0, 0, 0);

    check(
        slow == EFI_SUCCESS && is_slow && odd == EFI_SUCCESS && is_lower && fast == EFI_SUCCESS && is_fastest
            && usual == EFI_SUCCESS && has_attributes(serial, node, 115200, 1, 8, 1) && mode->Timeout == 1000000,
        L"SetAttributes sets the part, the mode and the path, a rate rounded down, and what is usual for zeros"
    );

    check(
        wrong_bits == EFI_INVALID_PARAMETER && wrong_parity == EFI_INVALID_PARAMETER
            && wrong_stop_bits == EFI_INVALID_PARAMETER && wrong_rate == EFI_INVALID_PARAMETER && unchanged,
        L"attributes that the part cannot have are refused, and change nothing"
    );
}

static VOID check_transfers(SERIAL_IO* serial)
{
    UINT32 control = 0;
    UINT8 text[] = "sixteen and some more";
    UINT8 back[sizeof(text)] = {0};
    const EFI_STATUS looped = serial->SetControl(serial, 0x1003);

    serial->GetControl(serial, &control);

    const UINT32 before = control;
    UINTN size = 16;
    const EFI_STATUS written = serial->Write(serial, &size, text);

    wait(1000 * MICROSECOND);
    serial->GetControl(serial, &control);

    UINTN read_size = 16;
    const EFI_STATUS read = serial->Read(serial, &read_size, back);
    BOOLEAN same = size == 16 && read_size == 16;

    for (UINTN i = 0; i < 16; ++i)
    {
        same = same && back[i] == text[i];
    }

    // Both outputs are on, and their inputs with them: clear to send and data set ready. Nothing to read, nothing to
    // send.
    check(
        looped == EFI_SUCCESS && before == 0x1333 && control == 0x1233 && written == EFI_SUCCESS && read == EFI_SUCCESS
            && same,
        L"Write and Read take a text around the loop of the part, and GetControl knows it"
    );

    serial->SetAttributes(serial, 0, 0, 2000, 0, 0, 0);
    size = 1;
    serial->Write(serial, &size, text);
    read_size = 4;

    const UINT64 begin = now();
    const EFI_STATUS over = serial->Read(serial, &read_size, back);
    const UINT64 took = now() - begin;

    size = 0;

    const EFI_STATUS nothing = serial->Read(serial, &size, back);

    check(
        over == EFI_TIMEOUT && read_size == 1 && about(took, 2087 * MICROSECOND, 50 * MICROSECOND)
            && nothing == EFI_SUCCESS,
        L"Read waits as long for a character as the attributes say, and tells how many came"
    );

    const EFI_STATUS software = serial->SetControl(serial, 0x2000);

    size = 5;
    serial->Write(serial, &size, text + 1);

    const BOOLEAN stays = (__inbyte(LINE_STATUS) & IDLE) != 0;

    read_size = 5;

    const EFI_STATUS from_software = serial->Read(serial, &read_size, back);
    const EFI_STATUS unknown = serial->SetControl(serial, 0x10);

    check(
        software == EFI_SUCCESS && stays && from_software == EFI_SUCCESS && read_size == 5 && back[0] == 'i'
            && back[4] == 'e' && unknown == EFI_UNSUPPORTED,
        L"the driver's own loop leaves the part alone, and an input is not to be set"
    );

    __outbyte(DATA, 'x');

    const EFI_STATUS reset = serial->Reset(serial);

    serial->GetControl(serial, &control);

    check(
        reset == EFI_SUCCESS && (control & 0x7303) == 0x0303 && serial->Mode->Timeout == 2000,
        L"Reset empties the port and ends the loops, and leaves the attributes"
    );

    // The mode is in memory a program can write. What it makes of it there is no rate and no format of the part.
    g_system->BootServices->SetMem(serial->Mode, sizeof(*serial->Mode), 0xFF);

    const EFI_STATUS spoiled = serial->Reset(serial);
    const UINT64 rate_of_spoiled = serial->Mode->BaudRate;

    g_system->BootServices->SetMem(serial->Mode, sizeof(*serial->Mode), 0);

    check(
        spoiled == EFI_SUCCESS && rate_of_spoiled == 115200 && serial->Reset(serial) == EFI_SUCCESS
            && serial->Mode->BaudRate == 115200,
        L"Reset finds back to the usual attributes from a mode that a program has written over"
    );

    serial->SetAttributes(serial, 0, 0, 0, 0, 0, 0);
}

static SERIAL_IO* find_serial(EFI_HANDLE* port)
{
    SERIAL_IO* serial = NULL;
    UINTN size = sizeof(*port);

    // One handle has room, so a second one would be an error.
    if (g_system->BootServices->LocateHandle(ByProtocol, &g_serial_io, NULL, &size, port) != EFI_SUCCESS
        || g_system->BootServices->HandleProtocol(*port, &g_serial_io, (VOID**)&serial) != EFI_SUCCESS)
    {
        return NULL;
    }

    return serial;
}

// --[ With somebody at the other end
// ]----------------------------------------------------------------------------------

static VOID send_to_line(SERIAL_IO* serial)
{
    static UINT8 text[] = "The machine says:\r\n\xFF\x00\x01 and so on.\n";
    UINTN size = sizeof(text) - 1;
    const EFI_STATUS written = serial->Write(serial, &size, text);

    check(
        written == EFI_SUCCESS && size == sizeof(text) - 1 && (__inbyte(MODEM_STATUS) & 0xB0) == 0xB0,
        L"the port sends what the program has, and somebody is there"
    );

    status_once(IDLE);
}

static VOID echo_line(void)
{
    catch_interrupt(SERIAL_VECTOR, on_serial);
    route_line(TRUE);
    set_up(1, EIGHT_BITS, FIFOS_ON, TERMINAL_READY | REQUEST_TO_SEND | OUTPUT_2);
    __outbyte(INTERRUPTS, DATA_INTERRUPT);
    send(3);

    UINT32 answered = 0;
    UINT8 last = 0;

    while (last != '\n')
    {
        _disable();

        if (answered == g_received_count && g_came != NULL)
        {
            UINTN index = 0;

            _enable();
            g_system->BootServices->WaitForEvent(1, &g_came, &index);

            continue;
        }

        if (answered == g_received_count)
        {
            // sti lets no interrupt in before the instruction behind it, so none is missed.
            _enable();
            __halt();

            continue;
        }

        _enable();
        last = g_received[answered++];
        status_once(HOLDING_EMPTY);
        __outbyte(DATA, last >= 'a' && last <= 'z' ? (UINT8)(last - 0x20) : last);
    }

    status_once(IDLE);
    check(g_calls != 0 && g_calls <= g_received_count, L"what came was told by interrupts");
    route_line(FALSE);
}

// The variable of a console has the terminal as its second device.
static BOOLEAN has_terminal(CHAR16* name)
{
    // VenUtf8().
    static const UINT8 terminal[] = {3,    10,   20,   0,    0xD6, 0xA0, 0x15, 0xAD, 0xEC, 0x8B,
                                     0xCF, 0x4A, 0xA0, 0x73, 0xD0, 0x1D, 0xE7, 0x7E, 0x2D, 0x88};

    static EFI_GUID global = EFI_GLOBAL_VARIABLE_GUID;
    UINT8 path[256];
    UINTN size = sizeof(path);
    UINT32 devices = 1;

    if (g_system->RuntimeServices->GetVariable(name, &global, NULL, &size, path) != EFI_SUCCESS)
    {
        return FALSE;
    }

    const UINT8* node = path;
    const UINT8* last = path;

    while (node < path + size && !(node[0] == 0x7F && node[1] == 0xFF))
    {
        devices += node[0] == 0x7F;
        last = node;
        node += *(const UINT16*)(node + 2);
    }

    UINTN same = 0;

    while (same < sizeof(terminal) && last[same] == terminal[same])
    {
        ++same;
    }

    return devices == 2 && same == sizeof(terminal);
}

static VOID say_keys(void)
{
    check(
        has_terminal(L"ConIn") && has_terminal(L"ConOut") && has_terminal(L"ErrOut"),
        L"the terminal is a device of each console"
    );

    INPUT* in = (INPUT*)g_system->ConIn;
    UINT16 key[2] = {0, 0};

    g_system->ConOut->SetAttribute(g_system->ConOut, 0x1E);
    g_system->ConOut->SetCursorPosition(g_system->ConOut, 4, 2);

    print(
        L"gr\x00FC\x00DF"
        L"e \x2502\r\n"
    );

    while (key[1] != L'q')
    {
        UINTN index = 0;
        g_system->BootServices->WaitForEvent(1, &in->WaitForKey, &index);

        if (in->ReadKeyStroke(in, key) != EFI_SUCCESS)
        {
            continue;
        }

        print(L"key ");
        print_hex(key[0]);
        print(L" ");
        print_hex(key[1]);
        print(L"\r\n");
    }
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    EFI_HANDLE port = NULL;
    SERIAL_IO* serial = find_serial(&port);
    const UINT8* node = serial != NULL ? node_of_port(port) : NULL;

    if (node == NULL)
    {
        check(FALSE, L"the firmware has a serial port for programs");
        return;
    }

    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 1;

    const CHAR16 option = loaded->LoadOptionsSize != 0 ? *(const CHAR16*)loaded->LoadOptions : L'\0';

    if (option == L's')
    {
        send_to_line(serial);
        return;
    }

    if (option == L'e' || option == L'w')
    {
        if (option == L'w')
        {
            g_system->BootServices->CreateEvent(0, 0, NULL, NULL, &g_came);
        }

        echo_line();

        return;
    }

    if (option == L'k')
    {
        say_keys();
        return;
    }

    check_attributes(serial, node);
    check_transfers(serial);
    check_tables();
    check_registers();
    check_loop();
    check_string_input();
    check_time();
    check_transmitter();
    check_receiver();
    check_break();
    check_modem();
    check_causes();
    check_line();
    serial->Reset(serial);
}
