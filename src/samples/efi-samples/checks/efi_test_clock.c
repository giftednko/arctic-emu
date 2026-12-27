#include "efi_checks.h"

#include <intrin.h>

// The real-time clock and its memory (Motorola MC146818A, with what Intel's chipset adds), as a system uses them, and
// the time services of the firmware, which are the same clock. With the option "keep" the program leaves a mark in the
// memory and an alarm, and resets the machine; when it finds the mark it looks for the alarm. With "show" it says what
// time it is.

enum
{
    INDEX = 0x70,
    DATA = 0x71,
    UPPER_INDEX = 0x72,
    UPPER_DATA = 0x73,
    READABLE_INDEX = 0x74,

    SECONDS = 0,
    SECONDS_ALARM = 1,
    MINUTES = 2,
    MINUTES_ALARM = 3,
    HOURS = 4,
    HOURS_ALARM = 5,
    WEEKDAY = 6,
    DAY = 7,
    MONTH = 8,
    YEAR = 9,
    REGISTER_A = 0xA,
    REGISTER_B = 0xB,
    REGISTER_C = 0xC,
    REGISTER_D = 0xD,
    SHUTDOWN_STATUS = 0xF,
    CENTURY = 0x32,
    ANY = 0xC0,

    UPDATING = 0x80,
    STOPPED = 0x80,
    PERIODIC = 0x40,
    ALARM = 0x20,
    UPDATE_ENDED = 0x10,
    BINARY = 0x04,
    WHOLE_DAY = 0x02,
    REQUESTED = 0x80,

    LOCAL_APIC_END = 0xB0,
    VECTOR = 0x61,
    EVENT_VECTOR = 0x62,
    FIRMWARE_TICK = 0x68,
    CLOCK_LINE = 8,
    EVENT_LINE = 9,
    BY_LEVEL = 0x8000,
    MASKED = 0x10000,
    CLOCK_EVENT = 0x0400,

    MARK_PLACE = 0x55,
    MARK = 0xA7,
};

#define LOCAL_APIC  0xFEE00000ULL
#define IO_APIC     0xFEC00000ULL
#define EVENT_TIMER 0xFED00000ULL
#define MICROSECOND 100ULL
#define SECOND      100000000ULL

static volatile UINT32 g_calls;
static volatile UINT8 g_reasons;
static volatile UINT64 g_called_at;
static volatile UINT32 g_events;
static UINT16 g_event_status;

static UINT8 clock_read(UINT8 place)
{
    __outbyte(INDEX, place);
    return __inbyte(DATA);
}

static VOID clock_write(UINT8 place, UINT8 value)
{
    __outbyte(INDEX, place);
    __outbyte(DATA, value);
}

static UINT8 decimal(UINTN value)
{
    return (UINT8)(value / 10 << 4 | value % 10);
}

// The event timer's counter, which runs from the beginning of the checks on.
static UINT64 now(void)
{
    return *(volatile UINT64*)(EVENT_TIMER + 0xF0);
}

static VOID wait(UINT64 time)
{
    g_system->BootServices->Stall(time / MICROSECOND);
}

static VOID EFIAPI on_clock(UINT64* frame)
{
    (VOID) frame;
    g_called_at = now();
    g_reasons = clock_read(REGISTER_C);
    ++g_calls;
    *(volatile UINT32*)(LOCAL_APIC + LOCAL_APIC_END) = 0;
}

static VOID EFIAPI on_tick(UINT64* frame)
{
    (VOID) frame;
}

// ACPI's interrupt, as a system takes it: the event's bit first, and what brought it behind that.
static VOID EFIAPI on_event(UINT64* frame)
{
    (VOID) frame;
    __outword(g_event_status, CLOCK_EVENT);
    clock_read(REGISTER_C);
    ++g_events;
    *(volatile UINT32*)(LOCAL_APIC + LOCAL_APIC_END) = 0;
}

static VOID connect(UINT32 line, UINT32 low)
{
    *(volatile UINT32*)IO_APIC = 0x10 + 2 * line;
    *(volatile UINT32*)(IO_APIC + 0x10) = low;
}

static VOID connect_line(UINT32 low)
{
    connect(CLOCK_LINE, low);
}

// The clock interrupts for these reasons and no others, and what is left of earlier ones is gone.
static VOID interrupt_for(UINT8 reasons)
{
    clock_write(REGISTER_B, WHOLE_DAY);
    clock_read(REGISTER_C);
    g_calls = 0;
    g_reasons = 0;
    clock_write(REGISTER_B, WHOLE_DAY | reasons);
}

static BOOLEAN sleep_until(UINT32 calls, UINT64 limit)
{
    const UINT64 begin = now();

    while (g_calls < calls && now() - begin < limit)
    {
        _enable();
        __halt();
        _disable();
    }

    return g_calls >= calls;
}

static VOID wait_for_update(void)
{
    while ((clock_read(REGISTER_A) & UPDATING) == 0)
    {
    }

    while ((clock_read(REGISTER_A) & UPDATING) != 0)
    {
    }
}

// Puts a date and a time into the registers as a system does it, with the updates stopped meanwhile.
static VOID set_clock(UINTN year, UINTN month, UINTN day, UINTN weekday, UINTN hour, UINTN minute, UINTN second)
{
    clock_write(REGISTER_B, WHOLE_DAY | STOPPED);
    clock_write(CENTURY, decimal(year / 100));
    clock_write(YEAR, decimal(year % 100));
    clock_write(MONTH, decimal(month));
    clock_write(DAY, decimal(day));
    clock_write(WEEKDAY, decimal(weekday));
    clock_write(HOURS, decimal(hour));
    clock_write(MINUTES, decimal(minute));
    clock_write(SECONDS, decimal(second));
    clock_write(REGISTER_B, WHOLE_DAY);
}

static BOOLEAN clock_says(UINTN year, UINTN month, UINTN day, UINTN weekday, UINTN hour, UINTN minute, UINTN second)
{
    return clock_read(CENTURY) == decimal(year / 100) && clock_read(YEAR) == decimal(year % 100)
        && clock_read(MONTH) == decimal(month) && clock_read(DAY) == decimal(day)
        && clock_read(WEEKDAY) == decimal(weekday) && clock_read(HOURS) == decimal(hour)
        && clock_read(MINUTES) == decimal(minute) && clock_read(SECONDS) == decimal(second);
}

static BOOLEAN firmware_says(UINTN year, UINTN month, UINTN day, UINTN hour, UINTN minute, UINTN second)
{
    EFI_TIME time;

    return g_system->RuntimeServices->GetTime(&time, NULL) == EFI_SUCCESS && time.Year == year && time.Month == month
        && time.Day == day && time.Hour == hour && time.Minute == minute && time.Second == second;
}

// --[ The time
// ]--------------------------------------------------------------------------------------------------------

static VOID check_updates(void)
{
    set_clock(2026, 12, 22, 3, 13, 5, 40);
    wait_for_update();

    const UINT8 first = clock_read(SECONDS);
    UINT64 begin = now();

    while ((clock_read(REGISTER_A) & UPDATING) == 0)
    {
    }

    const UINT64 rises = now() - begin;
    const UINT8 before = clock_read(SECONDS);

    while ((clock_read(REGISTER_A) & UPDATING) != 0)
    {
    }

    const UINT64 falls = now() - begin;
    const UINT64 lasts = falls - rises;

    check(
        clock_read(REGISTER_D) == 0x80 && first == before && clock_read(SECONDS) == first + 1
            && falls > SECOND - 20 * MICROSECOND && falls < SECOND + 20 * MICROSECOND && lasts > 2200 * MICROSECOND
            && lasts < 2250 * MICROSECOND,
        L"the clock counts seconds, with an update in progress for 2228 microseconds in front of each"
    );
}

static VOID check_calendar(void)
{
    set_clock(2027, 12, 31, 6, 23, 59, 59);
    wait_for_update();

    const BOOLEAN year = clock_says(2028, 1, 1, 7, 0, 0, 0) && firmware_says(2028, 1, 1, 0, 0, 0);

    set_clock(2028, 2, 28, 2, 23, 59, 59);
    wait_for_update();

    const BOOLEAN leap_day = clock_says(2028, 2, 29, 3, 0, 0, 0);

    set_clock(2027, 2, 28, 1, 23, 59, 59);
    wait_for_update();

    const BOOLEAN no_leap_day = clock_says(2027, 3, 1, 2, 0, 0, 0);

    set_clock(2099, 12, 31, 5, 23, 59, 59);
    wait_for_update();

    const BOOLEAN century = clock_says(2100, 1, 1, 6, 0, 0, 0) && firmware_says(2100, 1, 1, 0, 0, 0);

    check(
        year && leap_day && no_leap_day && century,
        L"its calendar knows the months, the leap years and, for the firmware, the century"
    );
}

static VOID check_ways_to_count(void)
{
    set_clock(2026, 12, 22, 3, 12, 34, 56);

    clock_write(REGISTER_B, STOPPED | BINARY);
    clock_write(HOURS, 0x80 | 12);
    clock_write(MINUTES, 59);
    clock_write(SECONDS, 58);
    clock_write(MONTH, 12);
    clock_write(DAY, 22);
    clock_write(YEAR, 26);
    clock_write(CENTURY, 20);
    clock_write(WEEKDAY, 3);
    clock_write(REGISTER_B, BINARY);

    wait_for_update();

    const BOOLEAN half_past = firmware_says(2026, 12, 22, 12, 59, 59);

    wait_for_update();

    const BOOLEAN afternoon = clock_read(HOURS) == (0x80 | 1) && clock_read(SECONDS) == 0
        && firmware_says(2026, 12, 22, 13, 0, 0);

    clock_write(REGISTER_B, STOPPED);
    clock_write(HOURS, 0x80 | 0x11);
    clock_write(MINUTES, 0x59);
    clock_write(SECONDS, 0x59);
    clock_write(MONTH, 0x12);
    clock_write(DAY, 0x22);
    clock_write(YEAR, 0x26);
    clock_write(CENTURY, 0x20);
    clock_write(REGISTER_B, 0);

    wait_for_update();

    const BOOLEAN midnight = clock_read(HOURS) == 0x12 && clock_read(DAY) == 0x23
        && firmware_says(2026, 12, 23, 0, 0, 0);

    clock_write(REGISTER_B, WHOLE_DAY);

    check(
        half_past && afternoon && midnight,
        L"it counts in binary and in decimal, and in halves of a day with their own hours"
    );

    set_clock(2026, 12, 22, 3, 12, 0, 0);
    clock_write(REGISTER_B, WHOLE_DAY | STOPPED | UPDATE_ENDED);

    const UINT8 control = clock_read(REGISTER_B);

    wait(3 * SECOND);

    const BOOLEAN stood = clock_read(SECONDS) == 0 && (clock_read(REGISTER_A) & UPDATING) == 0;

    clock_write(REGISTER_B, WHOLE_DAY);
    wait_for_update();

    check(
        stood && clock_read(SECONDS) == 1 && control == (WHOLE_DAY | STOPPED),
        L"it stands still while a program stops the updates, whose interrupt goes with them"
    );
}

// --[ The interrupts
// ]--------------------------------------------------------------------------------------------------

static VOID check_interrupts(void)
{
    connect_line(VECTOR);
    interrupt_for(UPDATE_ENDED);

    const BOOLEAN first = sleep_until(1, 2 * SECOND);
    const UINT64 begin = g_called_at;
    const BOOLEAN more = sleep_until(4, 4 * SECOND);
    const UINT64 took = g_called_at - begin;

    check(
        first && more && (g_reasons & (REQUESTED | UPDATE_ENDED)) == (REQUESTED | UPDATE_ENDED)
            && took > 3 * SECOND - 20 * MICROSECOND && took < 3 * SECOND + 20 * MICROSECOND,
        L"it interrupts on line 8 at the end of each update"
    );

    // The rates of the 32.768 kHz crystal: 6 is 1024 Hz, 1 is 256 Hz and 15 is 2 Hz.
    static const UINT8 rates[] = {6, 1, 15};
    static const UINT32 calls[] = {1024, 256, 2};
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < 3; ++i)
    {
        clock_write(REGISTER_A, 0x20 | rates[i]);
        interrupt_for(PERIODIC);
        right = sleep_until(1, SECOND) && right;

        const UINT64 from = g_called_at;

        right = sleep_until(1 + calls[i], 2 * SECOND) && right;

        const UINT64 second = g_called_at - from;

        right = right && (g_reasons & (REQUESTED | PERIODIC)) == (REQUESTED | PERIODIC)
            && second > SECOND - 20 * MICROSECOND && second < SECOND + 20 * MICROSECOND;
    }

    clock_write(REGISTER_A, 0x26);
    check(right, L"its periodic interrupt comes with the rate that is chosen, to the time of the crystal");

    // The line is held until register C is read, whose reasons are there without an interrupt as well.
    connect_line(0x10000 | VECTOR);
    interrupt_for(PERIODIC);
    wait(SECOND / 100);
    connect_line(VECTOR);
    _enable();
    wait(SECOND / 100);
    _disable();

    const UINT32 without_an_edge = g_calls;

    clock_read(REGISTER_C);

    const BOOLEAN edge = sleep_until(1, SECOND / 100);

    interrupt_for(0);
    wait(SECOND / 100);

    const UINT8 polled = clock_read(REGISTER_C);

    check(
        without_an_edge == 0 && edge && (polled & (REQUESTED | PERIODIC)) == PERIODIC && clock_read(REGISTER_C) == 0,
        L"the request stands until register C is read, which clears it, and is no request without the interrupt"
    );
}

static VOID check_alarm(void)
{
    set_clock(2026, 12, 22, 3, 9, 59, 57);

    // The day of the month, where the fixed table says that the alarm has one, or any.
    clock_write(
        find_description_table("FACP") != NULL ? ((const UINT8*)find_description_table("FACP"))[106] : REGISTER_D, 0
    );

    clock_write(HOURS_ALARM, 0x10);
    clock_write(MINUTES_ALARM, 0x00);
    clock_write(SECONDS_ALARM, 0x00);

    interrupt_for(ALARM);

    const BOOLEAN came = sleep_until(1, 5 * SECOND);

    const BOOLEAN on_time = clock_says(2026, 12, 22, 3, 10, 0, 0)
        && (g_reasons & (REQUESTED | ALARM)) == (REQUESTED | ALARM);

    _enable();
    wait(3 * SECOND);
    _disable();

    const BOOLEAN once = g_calls == 1;

    clock_write(HOURS_ALARM, ANY);
    clock_write(MINUTES_ALARM, ANY);
    clock_write(SECONDS_ALARM, ANY);

    interrupt_for(ALARM);

    const BOOLEAN each_second = sleep_until(3, 7 * SECOND / 2);

    check(
        came && on_time && once && each_second,
        L"the alarm comes at its time, and every second where it leaves its bytes open"
    );

    interrupt_for(0);
    connect_line(MASKED);
}

static VOID check_event(void)
{
    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    g_event_status = *(const UINT16*)(fixed + 56);

    // The register that enables the events is the second half of their block.
    const UINT16 enable = (UINT16)(g_event_status + fixed[88] / 2);

    __outword(g_event_status, CLOCK_EVENT);
    __outword(enable, CLOCK_EVENT);
    connect(EVENT_LINE, BY_LEVEL | EVENT_VECTOR);

    // Three alarms, a second from each to the next.
    wait_for_update();
    g_events = 0;
    interrupt_for(ALARM);
    _enable();
    wait(7 * SECOND / 2);
    _disable();

    const UINT32 alarms = g_events;

    // The line stays up behind this one, which is the same alarm all the time.
    __outword(enable, 0);
    wait(SECOND);

    const BOOLEAN set = (__inword(g_event_status) & CLOCK_EVENT) != 0;

    __outword(g_event_status, CLOCK_EVENT);
    wait(3 * SECOND);
    clock_read(REGISTER_A);

    const BOOLEAN set_again = (__inword(g_event_status) & CLOCK_EVENT) != 0;
    const UINT8 reasons = clock_read(REGISTER_C);

    check(
        alarms == 3 && set && !set_again && (reasons & (REQUESTED | ALARM)) == (REQUESTED | ALARM),
        L"each alarm is one event of ACPI and one interrupt of it, also where register C is read behind the event's "
        L"bit or not at all"
    );

    interrupt_for(0);
    connect(EVENT_LINE, MASKED);
}

// --[ The firmware's services
// ]-----------------------------------------------------------------------------------------

static VOID check_services(void)
{
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    EFI_TIME time = {0};

    time.Year = 2031;
    time.Month = 5;
    time.Day = 6;
    time.Hour = 7;
    time.Minute = 8;
    time.Second = 9;
    time.TimeZone = -120;

    const EFI_STATUS set = runtime->SetTime(&time);

    // 6 May 2031 is a Tuesday.
    const BOOLEAN moved = clock_says(2031, 5, 6, 3, 7, 8, 9);

    clock_write(MONTH, 0x13);

    EFI_TIME nonsense;
    const EFI_STATUS broken = runtime->GetTime(&nonsense, NULL);

    clock_write(MONTH, 0x05);

    check(
        set == EFI_SUCCESS && moved && broken == EFI_DEVICE_ERROR && firmware_says(2031, 5, 6, 7, 8, 9),
        L"SetTime and GetTime are this clock, and what is no time in its registers is an error"
    );

    BOOLEAN enabled = TRUE;
    BOOLEAN pending = TRUE;
    EFI_TIME alarm = {0};
    const EFI_STATUS before = runtime->GetWakeupTime(&enabled, &pending, &alarm);

    const BOOLEAN was_off = (before == EFI_SUCCESS || before == EFI_DEVICE_ERROR)
        && (before != EFI_SUCCESS || (!enabled && !pending));

    time.Second = 12;

    const EFI_STATUS armed = runtime->SetWakeupTime(TRUE, &time);
    const EFI_STATUS asked = runtime->GetWakeupTime(&enabled, &pending, &alarm);

    const BOOLEAN waits = enabled && !pending && alarm.Year == 2031 && alarm.Month == 5 && alarm.Day == 6
        && alarm.Hour == 7 && alarm.Minute == 8 && alarm.Second == 12 && alarm.TimeZone == -120;

    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    const UINT16 status = (UINT16)(fixed[56] | fixed[57] << 8);

    __outword(status, CLOCK_EVENT);

    const UINT16 no_event = __inword(status) & CLOCK_EVENT;

    wait(4 * SECOND);
    alarm = (EFI_TIME){0};
    runtime->GetWakeupTime(&enabled, &pending, &alarm);

    const BOOLEAN is_the_same = alarm.Year == 2031 && alarm.Month == 5 && alarm.Day == 6 && alarm.Hour == 7
        && alarm.Minute == 8 && alarm.Second == 12;

    const UINT16 event = __inword(status) & CLOCK_EVENT;

    check(
        was_off && armed == EFI_SUCCESS && asked == EFI_SUCCESS && waits && enabled && pending && no_event == 0
            && event != 0,
        L"SetWakeupTime sets the alarm, GetWakeupTime says that it came, and ACPI has it for an event"
    );

    check(is_the_same, L"a wakeup time that has come is still the one that was set, until somebody takes notice");

    runtime->SetWakeupTime(FALSE, NULL);
    runtime->GetWakeupTime(&enabled, &pending, &alarm);

    const BOOLEAN off = !enabled && !pending;

    time.Year = 2032;

    const EFI_STATUS far_away = runtime->SetWakeupTime(TRUE, &time);

    time.Month = 13;

    const EFI_STATUS wrong = runtime->SetWakeupTime(TRUE, &time);

    check(
        off && far_away == EFI_UNSUPPORTED && wrong == EFI_INVALID_PARAMETER
            && runtime->SetWakeupTime(TRUE, NULL) == EFI_INVALID_PARAMETER,
        L"a wakeup time goes again, and is refused where the alarm cannot name it"
    );
}

// --[ The memory
// ]------------------------------------------------------------------------------------------------------

static UINT16 clock_word(UINT8 place)
{
    return (UINT16)(clock_read(place) | clock_read(place + 1) << 8);
}

// The end of the machine's memory, by the firmware's map.
static UINT64 end_of_memory(void)
{
    static UINT8 map[0x4000];
    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;
    UINT64 end = 0;

    g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version);

    for (UINTN at = 0; step != 0 && at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* range = (const EFI_MEMORY_DESCRIPTOR*)(map + at);
        const UINT64 range_end = range->PhysicalStart + range->NumberOfPages * 0x1000;

        end = range->Type < 11 && range_end > end ? range_end : end;
    }

    return end;
}

static VOID check_memory(void)
{
    UINT32 sum = 0;

    for (UINT8 place = 0x10; place < 0x2E; ++place)
    {
        sum += clock_read(place);
    }

    const UINT64 memory = end_of_memory();
    const UINT64 above_16_megabytes = clock_word(0x34) * 0x10000ULL + 0x1000000;

    check(
        clock_word(0x15) == 640 && clock_word(0x17) == clock_word(0x30) && clock_word(0x17) >= 15 * 1024
            && above_16_megabytes == memory && clock_read(0x2E) == (UINT8)(sum >> 8) && clock_read(0x2F) == (UINT8)sum
            && clock_read(SHUTDOWN_STATUS) == 0,
        L"its memory says how much memory the machine has, and the sum over it is right"
    );

    for (UINT8 place = 0; place < 0x80; ++place)
    {
        __outbyte(UPPER_INDEX, place);
        __outbyte(UPPER_DATA, (UINT8)(place * 7 + 1));
    }

    BOOLEAN kept = TRUE;

    for (UINT8 place = 0; place < 0x80; ++place)
    {
        __outbyte(UPPER_INDEX, place);
        kept = kept && __inbyte(UPPER_DATA) == (UINT8)(place * 7 + 1);
    }

    clock_write(SHUTDOWN_STATUS, 0x0A);

    // The highest bit of the number is the mask of the non-maskable interrupt, and no part of the number.
    const BOOLEAN masked = clock_read(0x80 | SHUTDOWN_STATUS) == 0x0A && __inbyte(READABLE_INDEX) == SHUTDOWN_STATUS;

    clock_write(SHUTDOWN_STATUS, 0);

    check(
        kept && masked && clock_word(0x15) == 640,
        L"both banks of it keep what is written, whatever the mask in the number's port says"
    );
}

// --[ Over a reset
// ]----------------------------------------------------------------------------------------------------

static VOID leave_and_reset(void)
{
    EFI_TIME alarm = {0};

    set_clock(2029, 3, 4, 1, 5, 6, 7);

    alarm.Year = 2029;
    alarm.Month = 3;
    alarm.Day = 4;
    alarm.Hour = 6;

    g_system->RuntimeServices->SetWakeupTime(TRUE, &alarm);
    clock_write(MARK_PLACE, MARK);
    clock_write(REGISTER_A, 0x2F);
    g_system->RuntimeServices->ResetSystem(0, EFI_SUCCESS, 0, NULL);
}

static VOID check_what_was_left(void)
{
    BOOLEAN enabled = FALSE;
    BOOLEAN pending = FALSE;
    EFI_TIME time;
    EFI_TIME alarm;

    g_system->RuntimeServices->GetTime(&time, NULL);
    g_system->RuntimeServices->GetWakeupTime(&enabled, &pending, &alarm);

    // An update may be in progress.
    const UINT8 rate = clock_read(REGISTER_A) & ~UPDATING;

    check(
        time.Year == 2029 && time.Month == 3 && time.Day == 4 && time.Hour == 5 && time.Minute == 6 && time.Second >= 7
            && enabled && !pending && alarm.Hour == 6 && rate == 0x26,
        L"the clock goes on over a reset, and its memory and its alarm are kept"
    );
}

static VOID show_time(void)
{
    static const UINT8 places[] = {CENTURY, YEAR, MONTH, DAY, HOURS, MINUTES, SECONDS};
    CHAR16 text[] = L"00";

    for (UINTN i = 0; i < sizeof(places); ++i)
    {
        const UINT8 value = clock_read(places[i]);
        text[0] = (CHAR16)(L'0' + (value >> 4));
        text[1] = (CHAR16)(L'0' + (value & 0xF));
        print(text);
    }

    print(L"\r\n");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    if (clock_read(MARK_PLACE) == MARK)
    {
        check_what_was_left();
        return;
    }

    if (loaded->LoadOptionsSize != 0)
    {
        if (*(const CHAR16*)loaded->LoadOptions == L's')
        {
            show_time();
            return;
        }

        leave_and_reset();
        check(FALSE, L"the program goes on behind a reset");

        return;
    }

    _disable();

    catch_interrupt(FIRMWARE_TICK, on_tick);
    catch_interrupt(VECTOR, on_clock);
    catch_interrupt(EVENT_VECTOR, on_event);

    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 1;
    g_system->BootServices->SetWatchdogTimer(0, 0, 0, NULL);

    check_memory();
    check_updates();
    check_calendar();
    check_ways_to_count();
    check_interrupts();
    check_alarm();
    check_event();
    check_services();
    *(volatile UINT64*)(EVENT_TIMER + 0x10) = 0;
}
