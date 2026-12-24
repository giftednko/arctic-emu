#include "efi_checks.h"

#include <intrin.h>

// The interrupt hardware by its manuals: the local APIC (Intel SDM volume 3, "Advanced programmable interrupt
// controller"), the I/O APIC (82093AA and the chipset's ICH9) and the event timer (IA-PC HPET 1.0a); when their
// interrupts come, and what ends the wait of a halted processor. With the option "init" the program sends its own
// processor an INIT.

#define LOCAL_APIC  0xFEE00000ULL
#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL

enum
{
    APIC_ID = 0x20,
    TASK_PRIORITY = 0x80,
    PROCESSOR_PRIORITY = 0xA0,
    END_OF_INTERRUPT = 0xB0,
    SPURIOUS = 0xF0,
    IN_SERVICE = 0x100,
    TRIGGER_MODE = 0x180,
    REQUESTED = 0x200,
    ERROR_STATUS = 0x280,
    COMMAND_LOW = 0x300,
    COMMAND_HIGH = 0x310,
    LVT_TIMER = 0x320,
    LVT_LINT0 = 0x350,
    LVT_ERROR = 0x370,
    INITIAL_COUNT = 0x380,
    CURRENT_COUNT = 0x390,
    DIVIDE = 0x3E0,

    MASKED = 0x10000,
    BY_ONE = 0xB,
    BY_SIXTEEN = 0x3,
    APIC_IS_ON = 0x100,
    SENT_ILLEGAL_VECTOR = 0x20,
    RECEIVED_ILLEGAL_VECTOR = 0x40,

    LEVEL = 0x8000,
    REMOTE_REQUEST = 0x4000,
    NON_MASKABLE = 0x400,

    // The event timer: its registers, the bits of a timer, and the ticks of 10 ns in a microsecond.
    CONFIGURATION = 0x10,
    STATUS = 0x20,
    COUNTER = 0xF0,
    THIRD_TIMER = 0x140,
    THIRD_COMPARATOR = 0x148,
    BY_LEVEL = 0x2,
    INTERRUPTS = 0x4,
    PERIODIC = 0x8,
    SETS_VALUE = 0x40,
    MICROSECOND = 100,

    FIRMWARE_TICK = 0x68,
    TIMER_VECTOR = 0x71,
    LINE_VECTOR = 0x81,
    LOW_VECTOR = 0x61,
    ERROR_VECTOR = 0x72,
    // A line no other device of the machine has.
    LINE = 22,
};

static volatile UINT32 g_timer_calls;
static volatile UINT64 g_timer_at;

static volatile UINT32 g_line_calls;
static volatile UINT32 g_line_mode;
static volatile UINT32 g_line_ends;

static volatile UINT32 g_low_calls;
static volatile UINT32 g_error_calls;
static volatile UINT32 g_non_maskable_calls;

static UINT32 local(UINT64 offset)
{
    return *(volatile UINT32*)(LOCAL_APIC + offset);
}

static VOID set_local(UINT64 offset, UINT32 value)
{
    *(volatile UINT32*)(LOCAL_APIC + offset) = value;
}

static UINT32 line_register(UINT32 index)
{
    *(volatile UINT32*)IO_APIC = index;
    return *(volatile UINT32*)(IO_APIC + 0x10);
}

static VOID set_line_register(UINT32 index, UINT32 value)
{
    *(volatile UINT32*)IO_APIC = index;
    *(volatile UINT32*)(IO_APIC + 0x10) = value;
}

static VOID set_line(UINT32 entry)
{
    set_line_register(0x10 + 2 * LINE + 1, local(APIC_ID) & 0xFF000000);
    set_line_register(0x10 + 2 * LINE, entry);
}

static UINT64 timer(UINT64 offset)
{
    return *(volatile UINT64*)(EVENT_TIMER + offset);
}

static VOID set_timer(UINT64 offset, UINT64 value)
{
    *(volatile UINT64*)(EVENT_TIMER + offset) = value;
}

// The third timer of the event timer from a counter that starts at 0.
static VOID start_event_timer(UINT64 configuration, UINT64 comparator)
{
    set_timer(CONFIGURATION, 0);
    set_timer(STATUS, 7);
    set_timer(COUNTER, 0);
    set_timer(THIRD_TIMER, configuration | LINE << 9);
    set_timer(THIRD_COMPARATOR, comparator);
    set_timer(CONFIGURATION, 1);
}

static VOID stop_event_timer(void)
{
    set_timer(CONFIGURATION, 0);
    set_timer(THIRD_TIMER, 0);
    set_timer(STATUS, 7);
    set_timer(COUNTER, 0);
}

static VOID wait_for_counter(UINT64 count)
{
    while (timer(COUNTER) < count)
    {
    }
}

static VOID spin(UINTN turns)
{
    for (volatile UINTN i = 0; i < turns; ++i)
    {
    }
}

static VOID EFIAPI on_timer(UINT64* frame)
{
    (VOID) frame;
    g_timer_at = __rdtsc();
    ++g_timer_calls;
    set_local(END_OF_INTERRUPT, 0);
}

static VOID EFIAPI on_line(UINT64* frame)
{
    (VOID) frame;
    ++g_line_calls;
    g_line_mode = local(TRIGGER_MODE + 0x10 * (LINE_VECTOR / 32));

    if (g_line_calls >= g_line_ends)
    {
        set_timer(STATUS, 4);
    }

    set_local(END_OF_INTERRUPT, 0);
}

static VOID EFIAPI on_low(UINT64* frame)
{
    (VOID) frame;
    ++g_low_calls;
    set_local(END_OF_INTERRUPT, 0);
}

static VOID EFIAPI on_error(UINT64* frame)
{
    (VOID) frame;
    ++g_error_calls;
    set_local(END_OF_INTERRUPT, 0);
}

static VOID EFIAPI on_non_maskable(UINT64* frame)
{
    (VOID) frame;
    ++g_non_maskable_calls;
}

static VOID send_to_self(UINT32 command)
{
    set_local(COMMAND_HIGH, local(APIC_ID) & 0xFF000000);
    set_local(COMMAND_LOW, command);
}

// --[ When an interrupt comes
// ]-----------------------------------------------------------------------------------------

static UINT64 microseconds(UINT64 ticks)
{
    // The time stamp counter's ticks in a microsecond, by the event timer.
    static UINT64 rate;

    if (rate == 0)
    {
        set_timer(CONFIGURATION, 1);

        const UINT64 first = timer(COUNTER);
        const UINT64 begin = __rdtsc();

        wait_for_counter(first + 1000 * MICROSECOND);
        rate = (__rdtsc() - begin) / 1000;
        set_timer(CONFIGURATION, 0);
    }

    return ticks / rate;
}

static VOID check_time_of_timer(void)
{
    microseconds(0);
    set_local(DIVIDE, BY_ONE);
    set_local(LVT_TIMER, TIMER_VECTOR);

    BOOLEAN in_time = TRUE;

    _enable();

    for (UINT32 i = 0; i < 4; ++i)
    {
        // Work in front of it, so that the timer is set long after the machine last looked for what is due.
        spin(20000 * i);

        const UINT32 before = g_timer_calls;
        const UINT64 begin = __rdtsc();

        set_local(INITIAL_COUNT, 100 * 1000);

        while (g_timer_calls == before && __rdtsc() - begin < 300000000ULL)
        {
        }

        const UINT64 took = microseconds(g_timer_at - begin);
        in_time = in_time && g_timer_calls == before + 1 && took >= 99 && took <= 105;
    }

    _disable();
    check(in_time, L"the timer of the local APIC interrupts a processor that computes when its count is over");

    set_local(LVT_TIMER, MASKED | TIMER_VECTOR);
    set_local(INITIAL_COUNT, 0xFFFFFFFF);
    spin(1000);

    const UINT32 first = local(CURRENT_COUNT);

    set_local(DIVIDE, BY_SIXTEEN);

    const UINT32 second = local(CURRENT_COUNT);

    spin(2000);

    const UINT32 third = local(CURRENT_COUNT);

    check(
        second <= first && first - second < 10000 && third < second && (second - third) < (0xFFFFFFFF - second),
        L"its count goes on from where it is at another rate"
    );

    set_local(INITIAL_COUNT, 0);
    set_local(DIVIDE, BY_ONE);
}

// --[ What ends a halt
// ]------------------------------------------------------------------------------------------------

static VOID check_halt(void)
{
    UINT32 returns = 0;

    g_line_calls = 0;
    g_line_ends = 1;
    set_line(LINE_VECTOR);
    set_local(LVT_TIMER, MASKED | TIMER_VECTOR);
    set_local(INITIAL_COUNT, 200 * 1000);
    start_event_timer(INTERRUPTS, 500 * MICROSECOND);

    while (g_line_calls == 0 && returns < 10)
    {
        _enable();
        __halt();
        _disable();
        ++returns;
    }

    const UINT64 woken = timer(COUNTER);

    check(
        g_line_calls == 1 && returns == 1 && woken >= 500 * MICROSECOND && woken < 510 * MICROSECOND,
        L"a halted processor stays halted while a timer runs out that is masked"
    );

    // The low one waits below the task priority, and is taken when that is let down.
    __writecr8(LOW_VECTOR >> 4);
    send_to_self(LOW_VECTOR);
    g_low_calls = 0;
    g_line_calls = 0;
    returns = 0;
    start_event_timer(INTERRUPTS, 500 * MICROSECOND);

    while (g_line_calls == 0 && returns < 10)
    {
        _enable();
        __halt();
        _disable();
        ++returns;
    }

    const BOOLEAN kept_out = g_low_calls == 0;

    __writecr8(0);
    _enable();
    spin(100);
    _disable();

    check(
        kept_out && g_line_calls == 1 && returns == 1 && g_low_calls == 1,
        L"and while an interrupt waits that the task priority keeps out"
    );

    g_low_calls = 0;
    send_to_self(LOW_VECTOR);
    start_event_timer(0, 0);
    _enable();
    __halt();
    _disable();

    const UINT64 took = timer(COUNTER);
    check(g_low_calls == 1 && took < 10 * MICROSECOND, L"one that waits already has it go on at once");

    g_non_maskable_calls = 0;
    set_line(NON_MASKABLE);
    start_event_timer(INTERRUPTS, 500 * MICROSECOND);
    __halt();
    check(g_non_maskable_calls == 1, L"a non-maskable interrupt wakes it with its interrupts off");

    g_non_maskable_calls = 0;
    set_line(MASKED);
    start_event_timer(INTERRUPTS | BY_LEVEL, 100 * MICROSECOND);
    set_line(NON_MASKABLE | LEVEL);
    wait_for_counter(200 * MICROSECOND);
    spin(100);
    check(g_non_maskable_calls == 1, L"and comes once from an entry that says it is a level");
    set_line(MASKED);
    stop_event_timer();
}

// --[ The local APIC
// ]--------------------------------------------------------------------------------------------------

static VOID check_switch(void)
{
    const UINT32 spurious = local(SPURIOUS);

    set_local(LVT_TIMER, TIMER_VECTOR);
    set_local(SPURIOUS, spurious & ~APIC_IS_ON);

    const UINT32 masked = local(LVT_TIMER);

    set_local(LVT_TIMER, TIMER_VECTOR);

    const UINT32 still_masked = local(LVT_TIMER);

    g_low_calls = 0;
    send_to_self(LOW_VECTOR);
    _enable();
    spin(100);
    _disable();

    const UINT32 while_off = g_low_calls;

    set_local(SPURIOUS, spurious | APIC_IS_ON);
    send_to_self(LOW_VECTOR);
    _enable();
    spin(100);
    _disable();

    check(
        (spurious & APIC_IS_ON) != 0 && while_off == 0 && g_low_calls == 1 && masked == (MASKED | TIMER_VECTOR)
            && still_masked == masked,
        L"the firmware leaves the local APIC on, and one that is switched off takes no interrupt and masks its own"
    );

    set_local(SPURIOUS, spurious);
}

static VOID check_priorities(void)
{
    set_local(TASK_PRIORITY, 0x3A);

    const UINT32 priority = local(PROCESSOR_PRIORITY);

    __writecr8(5);

    const UINT32 task = local(TASK_PRIORITY);

    __writecr8(0);

    check(
        priority == 0x3A && task == 0x50,
        L"the processor's priority is the task's where that is higher, and CR8 has no lower half"
    );
}

static VOID check_errors(void)
{
    set_local(LVT_ERROR, ERROR_VECTOR);
    set_local(ERROR_STATUS, 0);
    set_local(ERROR_STATUS, 0);

    const UINT32 none = local(ERROR_STATUS);

    g_error_calls = 0;
    send_to_self(5);

    const UINT32 not_latched = local(ERROR_STATUS);

    set_local(ERROR_STATUS, 0);

    const UINT32 sent = local(ERROR_STATUS);

    set_line(5);
    start_event_timer(INTERRUPTS, 100 * MICROSECOND);
    wait_for_counter(200 * MICROSECOND);
    set_local(ERROR_STATUS, 0);

    const UINT32 received = local(ERROR_STATUS);

    set_line(MASKED);
    stop_event_timer();
    _enable();
    spin(100);
    _disable();

    check(
        none == 0 && not_latched == 0 && sent == SENT_ILLEGAL_VECTOR && received == RECEIVED_ILLEGAL_VECTOR
            && local(REQUESTED) == 0 && g_error_calls >= 1,
        L"a vector of the processor's own is an error of who sends it and of who is given it, and is not taken"
    );

    set_local(LVT_ERROR, MASKED);
}

static VOID check_written_bits(void)
{
    const UINT32 ones = 0xFFFFFFFF;
    const UINT32 line_0 = local(LVT_LINT0);

    set_local(LVT_TIMER, ones);
    set_local(LVT_LINT0, ones);
    set_local(LVT_ERROR, ones);
    set_local(COMMAND_HIGH, ones);

    set_line_register(0x10 + 2 * LINE, ones);
    set_line_register(0x10 + 2 * LINE + 1, ones);

    check(
        local(LVT_TIMER) == 0x700FF && local(LVT_LINT0) == 0x1A7FF && local(LVT_ERROR) == 0x100FF
            && local(COMMAND_HIGH) == 0xFF000000 && line_register(0x10 + 2 * LINE) == 0x1AFFF
            && line_register(0x10 + 2 * LINE + 1) == 0xFF000000 && line_register(2) == line_register(0),
        L"the registers of both APICs keep the bits they have and no others"
    );

    set_local(LVT_TIMER, MASKED);
    set_local(LVT_LINT0, line_0);
    set_local(LVT_ERROR, MASKED);

    set_line(MASKED);
}

// --[ Levels
// ]----------------------------------------------------------------------------------------------------------

static VOID check_levels(void)
{
    const UINT32 bit = 1U << (LINE_VECTOR % 32);

    set_line(LINE_VECTOR);
    g_line_calls = 0;
    g_line_ends = 1;
    start_event_timer(INTERRUPTS, 100 * MICROSECOND);
    _enable();
    wait_for_counter(200 * MICROSECOND);
    _disable();

    const UINT32 mode_of_edge = g_line_mode;
    const UINT32 edges = g_line_calls;

    set_line(LINE_VECTOR | LEVEL);
    g_line_calls = 0;
    g_line_ends = 3;
    start_event_timer(INTERRUPTS | BY_LEVEL, 100 * MICROSECOND);
    _enable();
    wait_for_counter(300 * MICROSECOND);
    _disable();

    check(
        edges == 1 && (mode_of_edge & bit) == 0 && g_line_calls == 3 && (g_line_mode & bit) != 0 && timer(STATUS) == 0,
        L"a level of the event timer comes again until its status is taken back, and the trigger mode register tells "
        L"it from an edge"
    );

    // Nobody takes this one: the end is written to the I/O APIC itself, while the line is held and after it.
    const UINT32 entry = 0x10 + 2 * LINE;

    start_event_timer(INTERRUPTS | BY_LEVEL, 100 * MICROSECOND);
    wait_for_counter(200 * MICROSECOND);

    const UINT32 sent = line_register(entry);

    *(volatile UINT32*)(IO_APIC + 0x40) = LINE_VECTOR;

    const UINT32 sent_again = line_register(entry);

    set_timer(STATUS, 4);

    const UINT32 released = line_register(entry);

    *(volatile UINT32*)(IO_APIC + 0x40) = LINE_VECTOR;

    const UINT32 ended = line_register(entry);

    check(
        (sent & REMOTE_REQUEST) != 0 && (sent_again & REMOTE_REQUEST) != 0 && (released & REMOTE_REQUEST) != 0
            && (ended & REMOTE_REQUEST) == 0,
        L"the I/O APIC's own register ends the interrupts of a vector"
    );

    set_line(MASKED);
    stop_event_timer();
    g_line_ends = 0;
    _enable();
    spin(100);
    _disable();
}

// --[ The event timer
// ]-------------------------------------------------------------------------------------------------

static VOID check_fresh_timer(void)
{
    set_timer(THIRD_TIMER, PERIODIC | SETS_VALUE);

    const UINT64 configuration = timer(THIRD_TIMER);

    set_timer(THIRD_TIMER, 0);

    check(
        timer(THIRD_COMPARATOR) == ~0ULL && (configuration & (PERIODIC | SETS_VALUE)) == PERIODIC,
        L"a comparator of the event timer begins with every bit set, and the bit that sets its value reads as zero"
    );
}

static UINT64 status_after(UINT64 microseconds_passed)
{
    wait_for_counter(timer(COUNTER) + microseconds_passed * MICROSECOND);
    return timer(STATUS) & 4;
}

static VOID check_matches(void)
{
    // The status of a level is there without an interrupt, for a program that looks.
    start_event_timer(BY_LEVEL, 100 * MICROSECOND);

    const UINT64 early = status_after(90);
    const UINT64 matched = status_after(20);

    *(volatile UINT32*)(EVENT_TIMER + STATUS + 4) = 0xFFFFFFFF;

    const UINT64 kept = timer(STATUS) & 4;

    set_timer(STATUS, 4);

    const UINT64 cleared = status_after(100);

    check(
        early == 0 && matched != 0 && kept != 0 && cleared == 0,
        L"a level's status is there when the counter comes to the comparator, without an interrupt as well"
    );

    set_timer(CONFIGURATION, 0);
    set_timer(COUNTER, 0);
    set_timer(CONFIGURATION, 1);

    const UINT64 early_again = status_after(90);
    const UINT64 again = status_after(20);

    check(early_again == 0 && again != 0, L"a counter that is set back comes to it again");

    set_timer(STATUS, 4);
    set_timer(THIRD_COMPARATOR, 10);
    check(status_after(200) == 0, L"a value the counter is past already is missed");
    stop_event_timer();
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    if (loaded->LoadOptionsSize != 0)
    {
        send_to_self(0x4500);
        check(FALSE, L"the program goes on behind an INIT to its own processor");

        return;
    }

    _disable();

    // The firmware's tick would wake the processor too.
    catch_interrupt(FIRMWARE_TICK, on_low);
    catch_interrupt(TIMER_VECTOR, on_timer);
    catch_interrupt(LINE_VECTOR, on_line);
    catch_interrupt(LOW_VECTOR, on_low);
    catch_interrupt(ERROR_VECTOR, on_error);
    catch_interrupt(2, on_non_maskable);

    check_fresh_timer();
    check_time_of_timer();
    check_halt();
    check_switch();
    check_priorities();
    check_errors();
    check_written_bits();
    check_levels();
    check_matches();
}
