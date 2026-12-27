#include "efi_checks.h"

#include <intrin.h>

// The old devices of a PC as a system finds and uses them: the interval timer (Intel 8254) with what the chipset has
// around it at port 0x61, the pair of interrupt controllers (Intel 8259A) with their registers for edges and levels,
// the way of their interrupts to the processor, the ports of the board, and what the tables of ACPI say about all of
// them. With the option "reset" the program resets the machine at port 0x92.

#define LOCAL_APIC  0xFEE00000ULL
#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL

// The event timer counts 100 MHz, the interval timer 105/88 MHz.
#define MICROSECOND 100ULL
#define SECOND      100000000ULL

enum
{
    // The interval timer, and the control words for it.
    COUNTER_0 = 0x40,
    COUNTER_2 = 0x42,
    CONTROL = 0x43,
    LATCH = 0x00,
    LOW_BYTE = 0x10,
    HIGH_BYTE = 0x20,
    BOTH_BYTES = 0x30,
    DECIMAL = 0x01,
    READ_BACK = 0xC0,
    NO_COUNT = 0x20,
    NO_STATUS = 0x10,
    OUTPUT = 0x80,
    NULL_COUNT = 0x40,

    BOARD = 0x61,
    PROGRESS = 0x80,
    CLOCK = 0x71,
    SERIAL_STATUS = 0x3FD,
    GATE = 0x01,
    REFRESH = 0x10,
    SPEAKER = 0x20,

    // The interrupt controllers.
    FIRST = 0x20,
    FIRST_MASK = 0x21,
    SECOND_ONE = 0xA0,
    SECOND_MASK = 0xA1,
    FIRST_LEVELS = 0x4D0,
    SECOND_LEVELS = 0x4D1,
    END = 0x20,
    END_OF = 0x60,
    END_AND_ROTATE = 0xA0,
    LOWEST_IS = 0xC0,
    READ_REQUESTS = 0x0A,
    READ_SERVICE = 0x0B,
    POLL = 0x0C,
    SPECIAL_MASK = 0x68,
    NO_SPECIAL_MASK = 0x48,

    TIMER_LINE = 0,
    CASCADE = 2,
    CLOCK_LINE = 8,

    // Where the program has the interrupts of the two.
    FIRST_BASE = 0x90,
    SECOND_BASE = 0x98,
    THROUGH_IO_APIC = 0x71,
    FIRMWARE_TICK = 0x68,

    LVT_LINT0 = 0x350,
    END_OF_INTERRUPT = 0xB0,
    IN_SERVICE = 0x100,
    EXTERNAL = 0x700,
    MASKED = 0x10000,
};

static volatile UINT32 g_timer_calls;
static volatile UINT32 g_clock_calls;
static volatile UINT32 g_apic_calls;
static volatile UINT32 g_spurious_calls;
static volatile UINT8 g_spurious_service;
static volatile UINT8 g_order[8];
static volatile UINT32 g_order_length;
static volatile UINT8 g_service;
static volatile UINT8 g_clock_service;

// What a handler does besides, the next time it is called.
static VOID (*volatile g_in_timer)(void);
static VOID (*volatile g_in_clock)(void);

static volatile UINT8 g_end = END;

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

static UINT64 pulses(UINT64 time)
{
    return (time * 105 + 88 * 50) / (88 * 100);
}

static BOOLEAN about(UINT64 value, UINT64 wanted, UINT64 off)
{
    return value + off >= wanted && value <= wanted + off;
}

static UINT32 local(UINT64 offset)
{
    return *(volatile UINT32*)(LOCAL_APIC + offset);
}

static VOID set_local(UINT64 offset, UINT32 value)
{
    *(volatile UINT32*)(LOCAL_APIC + offset) = value;
}

static VOID set_io_apic_line(UINT32 line, UINT32 entry)
{
    *(volatile UINT32*)IO_APIC = 0x11 + 2 * line;
    *(volatile UINT32*)(IO_APIC + 0x10) = local(0x20) & 0xFF000000;
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * line;
    *(volatile UINT32*)(IO_APIC + 0x10) = entry;
}

static VOID clock_write(UINT8 place, UINT8 value)
{
    __outbyte(0x70, place);
    __outbyte(0x71, value);
}

static UINT8 clock_read(UINT8 place)
{
    __outbyte(0x70, place);
    return __inbyte(0x71);
}

// The clock's periodic interrupt, 1024 times a second, or none.
static VOID start_clock(BOOLEAN on)
{
    clock_write(0xA, 0x26);
    clock_write(0xB, on ? 0x42 : 0x02);
    clock_read(0xC);
}

// --[ The interval timer
// ]----------------------------------------------------------------------------------------------

static VOID set_counter(UINTN counter, UINT8 mode, UINT16 count)
{
    __outbyte(CONTROL, (UINT8)(counter << 6 | BOTH_BYTES | mode << 1));
    __outbyte((UINT16)(COUNTER_0 + counter), (UINT8)count);
    __outbyte((UINT16)(COUNTER_0 + counter), (UINT8)(count >> 8));
}

static UINT16 read_word(UINTN counter)
{
    const UINT8 low = __inbyte((UINT16)(COUNTER_0 + counter));
    return (UINT16)(low | __inbyte((UINT16)(COUNTER_0 + counter)) << 8);
}

static UINT16 latched_count(UINTN counter)
{
    __outbyte(CONTROL, (UINT8)(counter << 6 | LATCH));
    return read_word(counter);
}

static UINT8 status_of(UINTN counter)
{
    __outbyte(CONTROL, (UINT8)(READ_BACK | NO_COUNT | 2 << counter));
    return __inbyte((UINT16)(COUNTER_0 + counter));
}

static VOID set_gate_2(BOOLEAN open)
{
    __outbyte(BOARD, (UINT8)((__inbyte(BOARD) & 0x0C) | (open ? GATE : 0)));
}

// How long it is until the output of counter 2 has this level, in the timer's pulses. Too long is all ones. A look at
// the port takes longer than one pulse, so a level that lasts no longer is not always seen.
static UINT64 until_output(BOOLEAN high)
{
    const UINT64 begin = now();

    while (((__inbyte(BOARD) & SPEAKER) != 0) != high)
    {
        if (now() - begin > SECOND / 100)
        {
            return ~0ULL;
        }
    }

    return pulses(now() - begin);
}

static VOID check_rates(void)
{
    set_gate_2(TRUE);
    set_counter(2, 2, 0);

    const UINT16 first = latched_count(2);
    const UINT32 power_first = power_timer();
    const UINT64 begin = now();

    wait(50 * 1000 * MICROSECOND);

    const UINT16 last = latched_count(2);
    const UINT32 power_last = power_timer();
    const UINT64 took = now() - begin;

    // 3.579545 MHz is three times the rate of the interval timer.
    check(
        about((UINT16)(first - last), pulses(took), 4) && about(power_last - power_first, 3 * pulses(took), 12),
        L"the interval timer, the power management timer and the event timer count the same time"
    );

    UINT32 changes = 0;
    UINT8 level = __inbyte(BOARD) & REFRESH;
    const UINT64 start = now();

    while (now() - start < 1000 * MICROSECOND)
    {
        const UINT8 next = __inbyte(BOARD) & REFRESH;
        changes += next != level;
        level = next;
    }

    __outbyte(BOARD, 0xFC);

    const UINT8 kept = __inbyte(BOARD);

    __outbyte(BOARD, 0);

    // Counter 1 has a refresh of the memory every 18 pulses, which are 15.09 microseconds.
    check(
        about(changes, 66, 1) && (kept & 0xCF) == 0x0C && (__inbyte(BOARD) & 0xCF) == 0,
        L"port 0x61 shows the refresh of the memory every 15 microseconds, and keeps the bits it has"
    );
}

static VOID open_gate_anew(void)
{
    set_gate_2(FALSE);
    set_gate_2(TRUE);
}

static VOID begin_mode_4(void)
{
    set_counter(2, 4, 1000);
}

// How many of sixteen strobes are seen that are due 1001 pulses after their beginning. One at another time, or a long
// one, makes it none.
static UINT32 strobes_seen(VOID (*begin)(void))
{
    UINT32 seen = 0;

    for (UINT64 i = 0; i < 16; ++i)
    {
        wait(i * 7);
        begin();

        const UINT64 strobe = until_output(FALSE);

        if (strobe == ~0ULL)
        {
            continue;
        }

        if (!about(strobe, 1001, 2) || until_output(TRUE) > 2 || until_output(FALSE) != ~0ULL)
        {
            return 0;
        }

        ++seen;
    }

    return seen;
}

static VOID check_modes_without_gate(void)
{
    set_gate_2(TRUE);
    __outbyte(CONTROL, 0xB0);

    const BOOLEAN low_at_once = (__inbyte(BOARD) & SPEAKER) == 0;

    wait(100 * MICROSECOND);

    const BOOLEAN waits_for_count = (__inbyte(BOARD) & SPEAKER) == 0 && (status_of(2) & NULL_COUNT) != 0;

    set_counter(2, 0, 1000);

    const UINT64 ends = until_output(TRUE);

    wait(500 * MICROSECOND);

    const BOOLEAN stays = (__inbyte(BOARD) & SPEAKER) != 0;

    set_counter(2, 0, 1000);
    wait(300 * MICROSECOND);
    set_gate_2(FALSE);

    const UINT16 held = latched_count(2);

    wait(1000 * MICROSECOND);

    const BOOLEAN stands = latched_count(2) == held && (__inbyte(BOARD) & SPEAKER) == 0;

    set_gate_2(TRUE);

    const UINT64 rest = until_output(TRUE);

    check(
        low_at_once && waits_for_count && about(ends, 1001, 2) && stays && stands && about(rest, held, 3),
        L"mode 0 raises the output at the end of its count, once, and its gate holds the count"
    );

    begin_mode_4();

    const BOOLEAN high = (__inbyte(BOARD) & SPEAKER) != 0;
    check(high && strobes_seen(begin_mode_4) >= 4, L"mode 4 gives one strobe, of one pulse, at the end of its count");
}

static VOID check_modes_with_gate(void)
{
    set_gate_2(FALSE);
    set_counter(2, 1, 1000);

    const BOOLEAN high = (__inbyte(BOARD) & SPEAKER) != 0 && until_output(FALSE) == ~0ULL;

    open_gate_anew();

    const UINT64 begins = until_output(FALSE);
    const UINT64 lasts = until_output(TRUE);

    open_gate_anew();
    until_output(FALSE);
    wait(500 * MICROSECOND);
    open_gate_anew();

    const UINT64 again = until_output(TRUE);

    check(
        high && begins <= 2 && about(lasts, 1000, 2) && about(again, 1000, 3),
        L"mode 1 is a pulse of its count's length, begun by the gate and begun anew by it"
    );

    set_gate_2(FALSE);
    set_counter(2, 5, 1000);

    const BOOLEAN waits = until_output(FALSE) == ~0ULL;
    check(waits && strobes_seen(open_gate_anew) >= 4, L"mode 5 gives its strobe a count after the gate has opened");
}

static VOID check_periods(void)
{
    // The output is low for one pulse of four, which so many looks at it have to find.
    set_gate_2(TRUE);
    set_counter(2, 2, 4);

    UINT32 low = 0;

    for (UINT32 i = 0; i < 4000; ++i)
    {
        low += (__inbyte(BOARD) & SPEAKER) == 0;
    }

    set_counter(2, 2, 10000);
    wait(1000 * MICROSECOND);

    const UINT16 running = latched_count(2);

    set_gate_2(FALSE);

    const UINT16 held = latched_count(2);
    const BOOLEAN high_without_gate = (__inbyte(BOARD) & SPEAKER) != 0;

    wait(1000 * MICROSECOND);

    const BOOLEAN stands = latched_count(2) == held;

    set_gate_2(TRUE);

    const UINT16 anew = latched_count(2);

    check(
        about(low, 1000, 60) && about(running, 10000 - 1193, 10) && high_without_gate && stands
            && about(anew, 10000, 10),
        L"mode 2 has its output low for the last pulse of each period, and begins anew with its gate"
    );

    set_counter(2, 3, 1001);
    until_output(FALSE);
    until_output(TRUE);

    const UINT64 high_half = until_output(FALSE);
    const UINT64 low_half = until_output(TRUE);
    const UINT16 even_first = latched_count(2);
    const UINT16 even_second = latched_count(2);

    // A new count waits for the end of a half of the period.
    set_counter(2, 3, 1000);

    until_output(FALSE);
    until_output(TRUE);
    until_output(FALSE);

    const UINT64 new_half = until_output(TRUE);

    check(
        about(high_half, 501, 2) && about(low_half, 500, 2) && (even_first & 1) == 0 && (even_second & 1) == 0
            && about(new_half, 500, 2),
        L"mode 3 is a square wave that counts by two, whose high half has the odd pulse"
    );
}

static VOID check_reading(void)
{
    set_gate_2(TRUE);
    set_counter(2, 2, 50000);
    wait(100 * MICROSECOND);
    __outbyte(CONTROL, 2 << 6 | LATCH);
    wait(1000 * MICROSECOND);
    __outbyte(CONTROL, 2 << 6 | LATCH);

    const UINT16 first_latch = read_word(2);
    const UINT16 later = latched_count(2);
    const BOOLEAN latches = about(first_latch, 50000 - 119, 8) && about((UINT16)(first_latch - later), 1193, 8);

    // The status and the count of one counter, latched together: the status is read first.
    __outbyte(CONTROL, READ_BACK | 8);

    const UINT8 status = __inbyte(COUNTER_2);
    const UINT16 count = read_word(2);

    const BOOLEAN both = (status & 0x3F) == (BOTH_BYTES | 2 << 1) && (status & NULL_COUNT) == 0
        && (status & OUTPUT) != 0 && count < later && later - count < 30;

    // One half of the count alone, and the other half of a count written that way is zero.
    __outbyte(CONTROL, 2 << 6 | HIGH_BYTE | 2 << 1);
    __outbyte(COUNTER_2, 0x80);
    wait(10 * MICROSECOND);

    const UINT8 high = __inbyte(COUNTER_2);

    __outbyte(CONTROL, 2 << 6 | LOW_BYTE | 2 << 1);
    __outbyte(COUNTER_2, 0xF0);
    wait(10 * MICROSECOND);

    const UINT8 low = __inbyte(COUNTER_2);
    const BOOLEAN halves = high == 0x7F && low < 0xF0 && low > 0xD0 && (status_of(2) & BOTH_BYTES) == LOW_BYTE;

    __outbyte(CONTROL, 2 << 6 | BOTH_BYTES | 2 << 1 | DECIMAL);
    __outbyte(COUNTER_2, 0x00);
    __outbyte(COUNTER_2, 0x10);

    wait(100 * MICROSECOND);

    const UINT16 digits = latched_count(2);
    BOOLEAN decimal = TRUE;
    UINT32 value = 0;

    for (UINT32 left = 4; left != 0; --left)
    {
        const UINT32 digit = digits >> (4 * left - 4) & 0xF;
        decimal = decimal && digit < 10;
        value = value * 10 + digit;
    }

    check(
        latches && both && halves && decimal && about(value, 1000 - 119, 5) && (status_of(2) & DECIMAL) != 0,
        L"a count is read latched, with its status, by halves and in decimal digits"
    );
}

// --[ The interrupt controllers
// ]---------------------------------------------------------------------------------------

static VOID EFIAPI on_tick(UINT64* frame)
{
    (VOID) frame;
}

static VOID note(UINT8 line)
{
    if (g_order_length < sizeof(g_order))
    {
        g_order[g_order_length++] = line;
    }
}

static UINT8 read_controller(UINT16 port, UINT8 what)
{
    __outbyte(port, what);
    return __inbyte(port);
}

static VOID do_once(VOID (*volatile* what)(void))
{
    VOID (*const function)(void) = *what;
    *what = NULL;

    if (function != NULL)
    {
        function();
    }
}

static VOID EFIAPI on_timer(UINT64* frame)
{
    (VOID) frame;
    ++g_timer_calls;
    note(TIMER_LINE);
    g_service = read_controller(FIRST, READ_SERVICE);
    do_once(&g_in_timer);

    if (g_end != 0)
    {
        __outbyte(FIRST, g_end);
    }
}

static VOID EFIAPI on_clock(UINT64* frame)
{
    (VOID) frame;
    ++g_clock_calls;
    note(CLOCK_LINE);
    g_clock_service = read_controller(SECOND_ONE, READ_SERVICE);
    clock_read(0xC);
    do_once(&g_in_clock);
    __outbyte(SECOND_ONE, END);
    __outbyte(FIRST, END);
}

static VOID EFIAPI on_spurious(UINT64* frame)
{
    (VOID) frame;
    ++g_spurious_calls;
    g_spurious_service = read_controller(FIRST, READ_SERVICE);
}

static VOID EFIAPI on_apic(UINT64* frame)
{
    (VOID) frame;
    ++g_apic_calls;
    set_local(END_OF_INTERRUPT, 0);
}

static VOID set_up_controllers(UINT8 last_word)
{
    __outbyte(FIRST, 0x11);
    __outbyte(FIRST_MASK, FIRST_BASE);
    __outbyte(FIRST_MASK, 1 << CASCADE);
    __outbyte(FIRST_MASK, last_word);
    __outbyte(SECOND_ONE, 0x11);
    __outbyte(SECOND_MASK, SECOND_BASE);
    __outbyte(SECOND_MASK, CASCADE);
    __outbyte(SECOND_MASK, last_word);
    __outbyte(FIRST_MASK, 0xFF);
    __outbyte(SECOND_MASK, 0xFF);
}

static VOID forget_calls(void)
{
    g_timer_calls = 0;
    g_clock_calls = 0;
    g_apic_calls = 0;
    g_spurious_calls = 0;
    g_order_length = 0;
}

static VOID open_lines(BOOLEAN timer, BOOLEAN clock)
{
    __outbyte(FIRST_MASK, (UINT8) ~((timer ? 1 << TIMER_LINE : 0) | (clock ? 1 << CASCADE : 0)));
    __outbyte(SECOND_MASK, clock ? 0xFE : 0xFF);
}

static VOID take_interrupts(UINT64 time)
{
    _enable();
    wait(time);
    _disable();
}

static VOID check_lines(void)
{
    // A thousand times a second from the timer, and 1024 times from the clock.
    set_counter(0, 2, 1193);
    start_clock(TRUE);
    set_up_controllers(0x01);
    open_lines(TRUE, FALSE);

    const BOOLEAN masks = __inbyte(FIRST_MASK) == 0xFE && __inbyte(SECOND_MASK) == 0xFF;

    forget_calls();
    take_interrupts(100 * 1000 * MICROSECOND);

    const BOOLEAN timer_only = about(g_timer_calls, 100, 1) && g_clock_calls == 0 && g_service == 1;

    open_lines(FALSE, TRUE);
    clock_read(0xC);
    forget_calls();
    take_interrupts(100 * 1000 * MICROSECOND);

    check(
        masks && timer_only && about(g_clock_calls, 102, 1) && g_timer_calls == 0 && g_clock_service == 1,
        L"the lines come as the vectors the controllers are given, each as often as its device asks, and none that is "
        L"masked"
    );

    // The local APIC has no part in them.
    const UINT32 lint0 = local(LVT_LINT0);
    BOOLEAN in_service = FALSE;

    for (UINT64 at = 0; at < 0x80; at += 0x10)
    {
        in_service = in_service || local(IN_SERVICE + at) != 0;
    }

    set_local(LVT_LINT0, EXTERNAL | MASKED);
    clock_read(0xC);
    forget_calls();
    take_interrupts(10 * 1000 * MICROSECOND);

    const BOOLEAN cut = g_clock_calls == 0 && read_controller(SECOND_ONE, READ_REQUESTS) == 1;

    set_local(LVT_LINT0, EXTERNAL);
    take_interrupts(10 * 1000 * MICROSECOND);

    check(
        (lint0 & (MASKED | EXTERNAL)) == EXTERNAL && !in_service && cut && g_clock_calls >= 9,
        L"they reach the processor through the first local interrupt of its APIC, which the firmware leaves open for "
        L"them"
    );
}

// Whether the timer has come once a millisecond while a program did nothing but use a port, again and again.
static BOOLEAN comes_while_using(UINT16 port, BOOLEAN writes)
{
    forget_calls();

    const UINT64 begin = now();

    _enable();

    for (UINT32 i = 0; i < 20 * 1000; ++i)
    {
        if (writes)
        {
            __outbyte(port, 0);
        }
        else
        {
            __inbyte(port);
        }
    }

    _disable();

    const UINT64 took = (now() - begin) / (1000 * MICROSECOND);

    return took >= 10 && about(g_timer_calls, took, 1);
}

static VOID check_busy_ports(void)
{
    set_counter(0, 2, 1193);
    open_lines(TRUE, FALSE);

    const BOOLEAN status = comes_while_using(SERIAL_STATUS, FALSE);
    const BOOLEAN board = comes_while_using(BOARD, FALSE);
    const BOOLEAN clock = comes_while_using(CLOCK, FALSE);
    const BOOLEAN progress = comes_while_using(PROGRESS, TRUE);

    check(
        status && board && clock && progress,
        L"they come at their time while a program waits at a port of another device"
    );
}

static VOID check_masked_lines(void)
{
    // Whether anybody hears the line or not, the controller has a request for each edge. Setting it up anew forgets the
    // last one.
    __outbyte(FIRST_MASK, 0xFF);

    UINT32 requests = 0;
    const UINT64 begin = now();

    while (now() - begin < 20 * 1000 * MICROSECOND)
    {
        if ((read_controller(FIRST, READ_REQUESTS) & 1) != 0)
        {
            ++requests;
            set_up_controllers(0x01);
        }
    }

    set_counter(0, 0, 100);

    const BOOLEAN early = (read_controller(FIRST, READ_REQUESTS) & 1) != 0;

    wait(200 * MICROSECOND);

    const BOOLEAN ended = (read_controller(FIRST, READ_REQUESTS) & 1) != 0;

    check(
        about(requests, 20, 1) && !early && ended,
        L"a line that is masked at the controllers is among their requests all the same"
    );

    // Opened between two ticks: the old controller has kept the one before, and the I/O APIC waits for the next.
    set_counter(0, 2, 1193);
    wait(3500 * MICROSECOND);
    forget_calls();
    _enable();
    open_lines(TRUE, FALSE);
    wait(100 * MICROSECOND);
    _disable();

    const BOOLEAN kept = g_timer_calls == 1;

    __outbyte(FIRST_MASK, 0xFF);
    set_counter(0, 2, 1193);
    wait(3500 * MICROSECOND);
    forget_calls();
    _enable();
    set_io_apic_line(2, THROUGH_IO_APIC);
    wait(300 * MICROSECOND);

    const BOOLEAN lost = g_apic_calls == 0;

    wait(400 * MICROSECOND);
    _disable();
    set_io_apic_line(2, MASKED);

    check(
        kept && lost && g_apic_calls == 1,
        L"an edge that comes while its line is masked waits at the old controllers, and is lost at the I/O APIC"
    );
}

static VOID check_waiting_service(void)
{
    open_lines(TRUE, FALSE);
    forget_calls();
    _enable();
    g_system->BootServices->Stall(100 * 1000);
    _disable();
    check(about(g_timer_calls, 100, 1) && g_service == 1, L"they come while a service of the firmware waits, too");
}

static VOID enable_in_handler(void)
{
    _enable();
    wait(3000 * MICROSECOND);
    _disable();
}

static VOID mask_own_line_specially(void)
{
    __outbyte(FIRST_MASK, 0xFB);
    __outbyte(FIRST, SPECIAL_MASK);
    _enable();
    wait(3000 * MICROSECOND);
    _disable();
    __outbyte(FIRST, NO_SPECIAL_MASK);
    __outbyte(FIRST_MASK, 0xFA);
}

static VOID check_priorities(void)
{
    // Both wait with the interrupts off, and what is in service lets only what is above it through.
    set_up_controllers(0x01);
    open_lines(TRUE, TRUE);
    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    g_in_clock = enable_in_handler;
    take_interrupts(20 * MICROSECOND);

    const BOOLEAN nests = g_order[0] == TIMER_LINE && g_order[1] == CLOCK_LINE && g_order[2] == TIMER_LINE
        && g_order[3] == TIMER_LINE;

    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    g_in_timer = enable_in_handler;
    take_interrupts(20 * MICROSECOND);

    const BOOLEAN holds_back = g_order[0] == TIMER_LINE && g_order[1] == TIMER_LINE && g_order[2] == CLOCK_LINE;

    // Without an end of the interrupt nothing of its level or below comes again.
    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    g_end = 0;
    take_interrupts(5000 * MICROSECOND);

    const BOOLEAN stands = g_timer_calls == 1 && g_clock_calls == 0 && read_controller(FIRST, READ_SERVICE) == 1;

    __outbyte(FIRST, END_OF | TIMER_LINE);
    g_end = END;

    const BOOLEAN ended = read_controller(FIRST, READ_SERVICE) == 0;

    forget_calls();
    take_interrupts(5000 * MICROSECOND);

    check(
        nests && holds_back && stands && ended && g_timer_calls >= 4 && g_clock_calls >= 4,
        L"line 0 interrupts the handler of line 8, and an interrupt holds its own level and those below until its end"
    );

    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    g_in_timer = mask_own_line_specially;
    take_interrupts(20 * MICROSECOND);

    check(
        g_order[0] == TIMER_LINE && g_order[1] == CLOCK_LINE && g_order[2] == CLOCK_LINE,
        L"the special mask lets the lines below an interrupt through while that is in service"
    );
}

// A tick that comes while the interrupts are taken is one more of its line, and says nothing of the order.
static BOOLEAN came_before(UINT8 earlier, UINT8 later)
{
    BOOLEAN has_come = FALSE;

    for (UINT32 i = 0; i < g_order_length; ++i)
    {
        if (g_order[i] == later)
        {
            return has_come;
        }

        has_come = has_come || g_order[i] == earlier;
    }

    return FALSE;
}

static VOID check_rotation(void)
{
    set_up_controllers(0x01);
    open_lines(TRUE, TRUE);

    // Line 0 is made the lowest, then line 7 again.
    __outbyte(FIRST, LOWEST_IS | TIMER_LINE);
    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    take_interrupts(20 * MICROSECOND);

    const BOOLEAN set = came_before(CLOCK_LINE, TIMER_LINE);

    __outbyte(FIRST, LOWEST_IS | 7);
    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    g_end = END_AND_ROTATE;
    take_interrupts(20 * MICROSECOND);
    g_end = END;

    const BOOLEAN first = came_before(TIMER_LINE, CLOCK_LINE);

    clock_read(0xC);
    wait(2000 * MICROSECOND);
    forget_calls();
    take_interrupts(20 * MICROSECOND);

    check(
        set && first && came_before(CLOCK_LINE, TIMER_LINE),
        L"the priorities are set by command, and turned by an end of interrupt that rotates them"
    );

    __outbyte(FIRST, LOWEST_IS | 7);
}

static VOID check_other_ways(void)
{
    // An automatic end, for which the handler does nothing.
    set_up_controllers(0x03);
    open_lines(TRUE, FALSE);
    forget_calls();
    g_end = 0;
    take_interrupts(20 * 1000 * MICROSECOND);
    g_end = END;

    const BOOLEAN automatic = about(g_timer_calls, 20, 1) && g_service == 0;

    // The poll of a controller whose interrupts nobody takes.
    set_up_controllers(0x01);
    set_local(LVT_LINT0, EXTERNAL | MASKED);
    __outbyte(FIRST, POLL);

    const UINT8 nothing = __inbyte(FIRST);

    open_lines(TRUE, FALSE);
    wait(1500 * MICROSECOND);
    __outbyte(FIRST, POLL);

    const UINT8 polled = __inbyte(FIRST);
    const BOOLEAN taken = read_controller(FIRST, READ_SERVICE) == 1;

    __outbyte(FIRST, END);
    set_local(LVT_LINT0, EXTERNAL);

    check(
        automatic && (nothing & 0x80) == 0 && polled == (0x80 | TIMER_LINE) && taken,
        L"an interrupt ends by itself where the controllers are set up so, and a poll takes one without the processor"
    );

    // A line that has fallen before the processor asks for the vector.
    set_local(LVT_LINT0, EXTERNAL | MASKED);
    set_up_controllers(0x01);
    set_counter(0, 0, 100);
    open_lines(TRUE, FALSE);
    set_io_apic_line(0, EXTERNAL);
    wait(200 * MICROSECOND);
    __outbyte(CONTROL, BOTH_BYTES);
    forget_calls();
    take_interrupts(100 * MICROSECOND);
    set_io_apic_line(0, MASKED);
    set_local(LVT_LINT0, EXTERNAL);

    check(
        g_spurious_calls == 1 && g_spurious_service == 0 && g_timer_calls == 0,
        L"what has gone before the processor asks for it is the vector of line 7, with nothing in service"
    );
}

static VOID check_levels(void)
{
    __outbyte(FIRST_LEVELS, 0xFF);
    __outbyte(SECOND_LEVELS, 0xFF);

    const BOOLEAN written = __inbyte(FIRST_LEVELS) == 0xF8 && __inbyte(SECOND_LEVELS) == 0xDE;

    __outbyte(FIRST_LEVELS, 0);
    __outbyte(SECOND_LEVELS, 0);

    check(
        written && __inbyte(FIRST_LEVELS) == 0 && __inbyte(SECOND_LEVELS) == 0,
        L"the lines of the timer, the keyboard, the cascade, the clock and the coprocessor are edges and cannot be "
        L"made levels"
    );
}

static VOID check_io_apic(void)
{
    set_up_controllers(0x01);
    set_counter(0, 2, 1193);
    set_io_apic_line(2, THROUGH_IO_APIC);
    forget_calls();
    take_interrupts(20 * 1000 * MICROSECOND);

    const BOOLEAN timer = about(g_apic_calls, 20, 1) && g_timer_calls == 0;

    // The event timer takes the places of the timer and of the clock: its first two timers, 2000 times a second.
    volatile UINT64* event = (volatile UINT64*)EVENT_TIMER;
    event[2] = 0;
    event[0x100 / 8] = 0x4 | 0x8 | 0x40;
    event[0x108 / 8] = now() + 500 * MICROSECOND;
    event[0x108 / 8] = 500 * MICROSECOND;
    event[2] = 3;

    forget_calls();
    take_interrupts(20 * 1000 * MICROSECOND);

    const UINT32 replaced = g_apic_calls;

    set_io_apic_line(2, MASKED);
    open_lines(TRUE, FALSE);
    forget_calls();
    take_interrupts(20 * 1000 * MICROSECOND);

    const UINT32 at_controllers = g_timer_calls;

    event[2] = 1;
    event[0x100 / 8] = 0;
    forget_calls();
    take_interrupts(20 * 1000 * MICROSECOND);

    check(
        timer && about(replaced, 40, 1) && about(at_controllers, 40, 1) && about(g_timer_calls, 20, 1),
        L"line 0 is line 2 of the I/O APIC, and the event timer takes it over at both as long as it is told to"
    );
}

// --[ The board and the tables
// ]----------------------------------------------------------------------------------------

static VOID check_board(void)
{
    __outbyte(0x80, 0x5A);

    const UINT8 control = __inbyte(0x92);
    __outbyte(0x92, (UINT8)(control | 2));

    check(
        __inbyte(0x80) == 0x5A && (control & 1) == 0 && __inbyte(0x92) == (control | 2) && __inbyte(0x2E) == 0xFF
            && __inbyte(0x4E) == 0xFF && __inbyte(0x4F) == 0xFF,
        L"the port of a firmware's progress keeps its byte, port 0x92 the gate's bit, and there is no super I/O chip"
    );
}

static BOOLEAN names_device(const UINT8* code, UINT32 length, UINT32 number)
{
    // PNPxxxx in the form ACPI has for it: three letters of five bits, and the digits, behind the name _HID. It is a
    // number of 32 bits, or of 16 where the digits are zeros.
    const UINT8 name[] = {
        '_',
        'H',
        'I',
        'D',
        number != 0 ? 0x0C : 0x0B,
        0x41,
        0xD0,
        (UINT8)(number >> 8),
        (UINT8)number,
    };

    const UINT8 wide_zero[] = {'_', 'H', 'I', 'D', 0x0C, 0x41, 0xD0, 0, 0};
    const UINTN size = number != 0 ? sizeof(name) : sizeof(name) - 2;

    for (UINT32 at = 0; at + sizeof(name) <= length; ++at)
    {
        UINTN same = 0;

        while (same < size && code[at + same] == name[same])
        {
            ++same;
        }

        UINTN same_wide = 0;

        while (number == 0 && same_wide < sizeof(wide_zero) && code[at + same_wide] == wide_zero[same_wide])
        {
            ++same_wide;
        }

        if (same == size || same_wide == sizeof(wide_zero))
        {
            return TRUE;
        }
    }

    return FALSE;
}

static VOID check_tables(void)
{
    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    const UINT8* interrupts = (const UINT8*)find_description_table("APIC");
    BOOLEAN line_0 = FALSE;

    for (UINT32 at = 44; at + 2 <= *(const UINT32*)(interrupts + 4) && interrupts[at + 1] != 0;
         at += interrupts[at + 1])
    {
        const UINT8* entry = interrupts + at;

        line_0 = line_0
            || (entry[0] == 2 && entry[2] == 0 && entry[3] == TIMER_LINE && *(const UINT32*)(entry + 4) == 2
                && *(const UINT16*)(entry + 8) == 0);
    }

    const UINT16 architecture = *(const UINT16*)(fixed + 109);

    check(
        (*(const UINT32*)(interrupts + 40) & 1) != 0 && line_0,
        L"the table of the APICs has the old controllers and line 0 as line 2"
    );

    check(
        fixed[108] == 0x32 && (architecture & 0x01) != 0 && (architecture & 0x20) == 0,
        L"the fixed table has the century's place and the old devices, and does not deny the clock"
    );

    const UINT8* code = (const UINT8*)(UINTN) * (const UINT32*)(fixed + 40);
    const UINT32 length = *(const UINT32*)(code + 4);
    static const UINT32 numbers[] = {0x0000, 0x0100, 0x0103, 0x0800, 0x0B00, 0x0501, 0x0C02};
    BOOLEAN all = TRUE;

    for (UINTN i = 0; i < sizeof(numbers) / sizeof(numbers[0]); ++i)
    {
        all = names_device(code, length, numbers[i]) && all;
    }

    check(
        all, L"the namespace has the controllers, both timers, the speaker, the clock, the serial port and the board"
    );
}

static VOID check_firmware_handler(void)
{
    // The vectors as a firmware has them, and its own handler for the timer.
    __outbyte(FIRST, 0x11);
    __outbyte(FIRST_MASK, FIRMWARE_TICK);
    __outbyte(FIRST_MASK, 1 << CASCADE);
    __outbyte(FIRST_MASK, 0x01);
    __outbyte(FIRST_MASK, 0xFE);

    set_counter(0, 2, 1193);
    _enable();

    UINT32 in_service = 0;
    UINT32 waiting = 0;

    for (UINT32 i = 0; i < 100; ++i)
    {
        wait(100 * MICROSECOND);
        in_service += read_controller(FIRST, READ_SERVICE) & 1;
        waiting += read_controller(FIRST, READ_REQUESTS) & 1;
    }

    _disable();
    __outbyte(FIRST_MASK, 0xFF);

    check(
        in_service == 0 && waiting == 0,
        L"the firmware's handler ends the interrupt of the interval timer that a program lets through"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    if (loaded->LoadOptionsSize != 0)
    {
        __outbyte(0x92, 0x03);
        check(FALSE, L"the program goes on behind a reset at port 0x92");

        return;
    }

    _disable();
    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 1;
    check_firmware_handler();

    catch_interrupt(FIRMWARE_TICK, on_tick);
    catch_interrupt(THROUGH_IO_APIC, on_apic);
    catch_interrupt(FIRST_BASE + TIMER_LINE, on_timer);
    catch_interrupt(FIRST_BASE + 7, on_spurious);
    catch_interrupt(SECOND_BASE, on_clock);

    check_tables();
    check_board();
    check_rates();
    check_modes_without_gate();
    check_modes_with_gate();
    check_periods();
    check_reading();
    check_lines();
    check_busy_ports();
    check_masked_lines();
    check_waiting_service();
    check_priorities();
    check_rotation();
    check_other_ways();
    check_levels();
    check_io_apic();
    start_clock(FALSE);
    set_up_controllers(0x01);
    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 0;
}
