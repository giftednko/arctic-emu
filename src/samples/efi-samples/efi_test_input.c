#include "efi_checks.h"

// The keyboard controller of a PC (the 8042 of the AT) behind ports 0x60 and 0x64, with the keyboard on its first
// port and the mouse on its second: what each answers when it is told something, and the way of a byte of either
// to a handler through its line of the I/O APIC. With the load option "input" the program also waits for what is
// done at the keyboard and the mouse - the run it is started in knows what that is.

enum
{
    DATA = 0x60,
    COMMAND = 0x64,

    OUTPUT_FULL = 0x01,
    SYSTEM_FLAG = 0x04,
    COMMAND_WRITTEN = 0x08,
    UNLOCKED = 0x10,
    FROM_MOUSE = 0x20,

    KEYBOARD_INTERRUPTS = 0x01,
    MOUSE_INTERRUPTS = 0x02,
    KEYBOARD_OFF = 0x10,
    MOUSE_OFF = 0x20,
    TRANSLATION = 0x40,

    ACKNOWLEDGE = 0xFA,
    KEYBOARD_VECTOR = 0x42,
    MOUSE_VECTOR = 0x43,
    KEYBOARD_LINE = 1,
    MOUSE_LINE = 12,
    MASKED = 0x10000,
    ROOM = 32,
};

#define LOCAL_APIC  ((volatile UINT32*)0xFEE00000ULL)
#define IO_APIC     ((volatile UINT32*)0xFEC00000ULL)
#define EVENT_TIMER ((volatile UINT64*)0xFED00000ULL)

typedef struct
{
    UINT16 ScanCode;
    CHAR16 UnicodeChar;
} EFI_INPUT_KEY;

typedef struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL
{
    EFI_STATUS(EFIAPI* Reset)(struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL* This, BOOLEAN ExtendedVerification);
    EFI_STATUS(EFIAPI* ReadKeyStroke)(struct EFI_SIMPLE_TEXT_INPUT_PROTOCOL* This, EFI_INPUT_KEY* Key);

    EFI_EVENT WaitForKey;
} EFI_SIMPLE_TEXT_INPUT_PROTOCOL;

static volatile UINT8 g_keyboard_bytes[ROOM];
static volatile UINT32 g_keyboard_times[ROOM];
static volatile UINTN g_keyboard_count;
static volatile UINT8 g_mouse_bytes[ROOM];
static volatile UINTN g_mouse_count;
static UINT16 g_timer_port;

static VOID EFIAPI on_input_interrupt(UINT64* frame)
{
    (VOID) frame;

    const UINT8 status = __inbyte(COMMAND);

    if ((status & OUTPUT_FULL) != 0)
    {
        const UINT8 byte = __inbyte(DATA);

        if ((status & FROM_MOUSE) != 0 && g_mouse_count < ROOM)
        {
            g_mouse_bytes[g_mouse_count++] = byte;
        }
        else if ((status & FROM_MOUSE) == 0 && g_keyboard_count < ROOM)
        {
            g_keyboard_times[g_keyboard_count] = g_timer_port != 0 ? __indword(g_timer_port) : 0;
            g_keyboard_bytes[g_keyboard_count++] = byte;
        }
    }

    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID configure(UINT8 value)
{
    __outbyte(COMMAND, 0x60);
    __outbyte(DATA, value);
}

static UINT8 configuration(void)
{
    __outbyte(COMMAND, 0x20);
    return __inbyte(DATA);
}

static VOID tell_mouse(UINT8 value)
{
    __outbyte(COMMAND, 0xD4);
    __outbyte(DATA, value);
}

// Whether exactly these bytes wait to be read, each as the device's that is asked for.
static BOOLEAN waiting(UINT8 source, const UINT8* expected, UINTN count)
{
    BOOLEAN same = TRUE;
    UINTN taken = 0;

    for (;;)
    {
        const UINT8 status = __inbyte(COMMAND);

        if ((status & OUTPUT_FULL) == 0)
        {
            break;
        }

        const UINT8 byte = __inbyte(DATA);
        same = same && taken < count && byte == expected[taken] && (status & FROM_MOUSE) == source;
        ++taken;
    }

    return same && taken == count;
}

static BOOLEAN keyboard_answers(UINT8 told, const UINT8* expected, UINTN count)
{
    __outbyte(DATA, told);
    return waiting(0, expected, count);
}

static BOOLEAN mouse_answers(UINT8 told, const UINT8* expected, UINTN count)
{
    tell_mouse(told);
    return waiting(FROM_MOUSE, expected, count);
}

static VOID route(UINT32 line, UINT32 entry)
{
    IO_APIC[0] = 0x10 + 2 * line + 1;
    IO_APIC[4] = LOCAL_APIC[0x20 / 4] & 0xFF000000;
    IO_APIC[0] = 0x10 + 2 * line;
    IO_APIC[4] = entry;
}

static VOID spin_for(volatile UINTN* counter, UINTN wanted)
{
    _enable();

    for (UINTN spins = 0; *counter < wanted && spins < 2000000; ++spins)
    {
    }

    _disable();
}

// The processor stands still until so many bytes have come: only the keyboard and the mouse bring them, and in between
// it is the firmware's clock that wakes it.
static VOID halt_for(volatile UINTN* counter, UINTN wanted)
{
    for (UINTN waits = 0; *counter < wanted && waits < 10000; ++waits)
    {
        _enable();
        __halt();
        _disable();
    }
}

static BOOLEAN bytes_are(volatile UINT8* bytes, const UINT8* expected, UINTN count)
{
    for (UINTN i = 0; i < count; ++i)
    {
        if (bytes[i] != expected[i])
        {
            return FALSE;
        }
    }

    return TRUE;
}

static BOOLEAN mouse_knocks(void)
{
    static const UINT8 rates[3] = {200, 100, 80};
    static const UINT8 acknowledged[1] = {ACKNOWLEDGE};
    BOOLEAN done = TRUE;

    for (UINTN i = 0; i < 3; ++i)
    {
        done = mouse_answers(0xF3, acknowledged, 1) && done;
        done = mouse_answers(rates[i], acknowledged, 1) && done;
    }

    return done;
}

static VOID check_given_input(VOID (*check)(BOOLEAN condition, const CHAR16* text), UINT8 firmware_configuration)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    static const UINT8 acknowledged[1] = {ACKNOWLEDGE};

    // Nothing else may wake the processor: the timers stand still.
    int features[4] = {0, 0, 0, 0};
    __cpuid(features, 1);
    LOCAL_APIC[0x320 / 4] = MASKED;
    LOCAL_APIC[0x380 / 4] = 0;

    if ((features[2] & (1 << 24)) != 0)
    {
        __writemsr(0x6E0, 0);
    }

    EVENT_TIMER[0x10 / 8] = 0;

    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    UINT32 events = 0;
    UINT32 timer = 0;

    if (fixed != NULL)
    {
        boot->CopyMem(&events, (VOID*)(fixed + 56), 4);
        boot->CopyMem(&timer, (VOID*)(fixed + 76), 4);
        __outword((UINT16)(events + 2), 0);
    }

    g_timer_port = (UINT16)timer;

    // Shift and A together, as a keyboard of the second set says it.
    static const UINT8 chord[6] = {0x12, 0x1C, 0xF0, 0x1C, 0xF0, 0x12};

    configure(SYSTEM_FLAG);

    const BOOLEAN sends = keyboard_answers(0xF4, acknowledged, 1);

    g_keyboard_count = 0;
    configure(SYSTEM_FLAG | KEYBOARD_INTERRUPTS);
    halt_for(&g_keyboard_count, sizeof(chord));

    check(
        sends && g_keyboard_count == sizeof(chord) && bytes_are(g_keyboard_bytes, chord, sizeof(chord)),
        L"keys pressed together come as their codes of the second set, in their order, and are let go in the other"
    );

    // The cursor's key to the right, as the controller's translation hands it on.
    static const UINT8 extended[4] = {0xE0, 0x4D, 0xE0, 0xCD};

    g_keyboard_count = 0;
    configure(SYSTEM_FLAG | KEYBOARD_INTERRUPTS | TRANSLATION);
    halt_for(&g_keyboard_count, sizeof(extended));

    check(
        g_keyboard_count == sizeof(extended) && bytes_are(g_keyboard_bytes, extended, sizeof(extended)),
        L"with translation a key of the extended kind comes in the first set, let go with its highest bit"
    );

    // A key that is pressed and stays down: the power management timer, which counts 3.579545 MHz, says when its
    // code came again.
    static const UINT8 held[4] = {0x22, 0x22, 0x22, 0x22};

    g_keyboard_count = 0;
    configure(SYSTEM_FLAG | KEYBOARD_INTERRUPTS);
    halt_for(&g_keyboard_count, sizeof(held));

    const UINT32 delay = g_keyboard_times[1] - g_keyboard_times[0];
    const UINT32 period = g_keyboard_times[2] - g_keyboard_times[1];
    const UINT32 again = g_keyboard_times[3] - g_keyboard_times[2];

    configure(SYSTEM_FLAG);

    static const UINT8 reset_keyboard[2] = {ACKNOWLEDGE, 0xAA};
    const BOOLEAN stopped = keyboard_answers(0xFF, reset_keyboard, 2);

    check(
        timer != 0 && g_keyboard_count == sizeof(held) && bytes_are(g_keyboard_bytes, held, sizeof(held))
            && delay > 1700000 && delay < 1880000 && period > 310000 && period < 346000 && again > 310000
            && again < 346000 && stopped,
        L"a key that stays down comes again after half a second, and then eleven times a second"
    );

    // The mouse, a plain one: moved five counts to the right and three up, in two reports, and its left button.
    static const UINT8 reset_mouse[3] = {ACKNOWLEDGE, 0xAA, 0x00};
    const BOOLEAN reports = mouse_answers(0xFF, reset_mouse, 3) && mouse_answers(0xF4, acknowledged, 1);

    g_mouse_count = 0;
    configure(SYSTEM_FLAG | MOUSE_INTERRUPTS);
    halt_for(&g_mouse_count, 6);

    INT32 right = 0;
    INT32 up = 0;
    BOOLEAN marked = g_mouse_count == 6;

    for (UINTN i = 0; marked && i < 6; i += 3)
    {
        marked = (g_mouse_bytes[i] & 0xCF) == 0x08;
        right += (INT32)g_mouse_bytes[i + 1] - ((g_mouse_bytes[i] & 0x10) != 0 ? 0x100 : 0);
        up += (INT32)g_mouse_bytes[i + 2] - ((g_mouse_bytes[i] & 0x20) != 0 ? 0x100 : 0);
    }

    static const UINT8 click[6] = {0x09, 0x00, 0x00, 0x08, 0x00, 0x00};

    g_mouse_count = 0;
    halt_for(&g_mouse_count, sizeof(click));

    check(
        reports && marked && right == 5 && up == 3 && g_mouse_count == sizeof(click)
            && bytes_are(g_mouse_bytes, click, sizeof(click)),
        L"the mouse reports where it is moved, a little at a time, and a button that is pressed and let go"
    );

    // And as a mouse with a wheel: a notch away from the hand counts down.
    static const UINT8 notch[4] = {0x08, 0x00, 0x00, 0xFF};

    configure(SYSTEM_FLAG);

    const BOOLEAN wheeled = mouse_knocks();

    g_mouse_count = 0;
    configure(SYSTEM_FLAG | MOUSE_INTERRUPTS);
    halt_for(&g_mouse_count, sizeof(notch));

    check(
        wheeled && g_mouse_count == sizeof(notch) && bytes_are(g_mouse_bytes, notch, sizeof(notch)),
        L"and, as a mouse with a wheel, the notch its wheel is turned by"
    );

    // The firmware's console: its driver reads the keyboard, which the handler here leaves alone from now on.
    route(KEYBOARD_LINE, MASKED);
    route(MOUSE_LINE, MASKED);
    configure(SYSTEM_FLAG);

    static const UINT8 off[1] = {ACKNOWLEDGE};
    const BOOLEAN quiet_mouse = mouse_answers(0xF5, off, 1);

    configure(firmware_configuration);

    EFI_SIMPLE_TEXT_INPUT_PROTOCOL* console = (EFI_SIMPLE_TEXT_INPUT_PROTOCOL*)g_system->ConIn;
    EFI_INPUT_KEY typed[4];

    boot->SetMem(typed, sizeof(typed), 0xFF);

    EFI_INPUT_KEY none;
    const BOOLEAN nothing_yet = console != NULL && console->ReadKeyStroke(console, &none) == EFI_NOT_READY;
    UINTN got = 0;

    for (UINTN waits = 0; console != NULL && got < 4 && waits < 16; ++waits)
    {
        UINTN index = 1;

        if (boot->WaitForEvent(1, &console->WaitForKey, &index) != EFI_SUCCESS || index != 0)
        {
            break;
        }

        while (got < 4 && console->ReadKeyStroke(console, &typed[got]) == EFI_SUCCESS)
        {
            ++got;
        }
    }

    check(
        quiet_mouse && nothing_yet && got == 4 && typed[0].ScanCode == 0 && typed[0].UnicodeChar == L'H'
            && typed[1].ScanCode == 0 && typed[1].UnicodeChar == L'i' && typed[2].ScanCode == 0
            && typed[2].UnicodeChar == L'!' && typed[3].ScanCode == 1 && typed[3].UnicodeChar == 0,
        L"the firmware's console hands out the keys that are typed, with shift where a character needs it, and a "
        L"cursor key by its scan code"
    );
}

VOID check_input(VOID (*check)(BOOLEAN condition, const CHAR16* text), BOOLEAN given)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    static const UINT8 acknowledged[1] = {ACKNOWLEDGE};
    static const UINT8 passed[1] = {0x55};
    static const UINT8 fine[1] = {0x00};

    // The controller: nothing waits, and it passes its test and those of its two ports. A test may leave the
    // configuration as the controller likes it, so that is written behind it.
    const UINT8 first_status = __inbyte(COMMAND);
    const UINT8 at_start = configuration();

    __outbyte(COMMAND, 0xAA);

    const BOOLEAN tested = waiting(0, passed, 1);

    configure(SYSTEM_FLAG);
    __outbyte(COMMAND, 0xAB);

    const BOOLEAN first_port = waiting(0, fine, 1);

    __outbyte(COMMAND, 0xA9);

    const BOOLEAN second_port = waiting(0, fine, 1);

    check(
        (first_status & (OUTPUT_FULL | SYSTEM_FLAG | UNLOCKED)) == (SYSTEM_FLAG | UNLOCKED)
            && (at_start & (KEYBOARD_INTERRUPTS | TRANSLATION | KEYBOARD_OFF)) == (KEYBOARD_INTERRUPTS | TRANSLATION)
            && tested && first_port && second_port,
        L"the keyboard controller has nothing waiting, lets the keyboard interrupt and translates its codes, and "
        L"passes its test and those of its two ports"
    );

    __outbyte(COMMAND, 0x60);

    const BOOLEAN after_command = (__inbyte(COMMAND) & COMMAND_WRITTEN) != 0;

    __outbyte(DATA, SYSTEM_FLAG | KEYBOARD_OFF);

    const BOOLEAN after_byte = (__inbyte(COMMAND) & COMMAND_WRITTEN) == 0;
    BOOLEAN kept = configuration() == (SYSTEM_FLAG | KEYBOARD_OFF);

    __outbyte(COMMAND, 0xAE);
    kept = kept && configuration() == SYSTEM_FLAG;
    __outbyte(COMMAND, 0xA7);
    kept = kept && configuration() == (SYSTEM_FLAG | MOUSE_OFF);
    __outbyte(COMMAND, 0xA8);
    kept = kept && configuration() == SYSTEM_FLAG;

    check(
        after_command && after_byte && kept,
        L"its configuration is kept as it is written, its status tells a command from a byte for a device, and the "
        L"commands that switch a device off and on are bits of it"
    );

    // The keyboard: reset with its test, what it is, an echo, its lights, and the set of codes it sends.
    static const UINT8 reset_keyboard[2] = {ACKNOWLEDGE, 0xAA};
    static const UINT8 identity[3] = {ACKNOWLEDGE, 0xAB, 0x83};
    static const UINT8 echo[1] = {0xEE};
    static const UINT8 second_set[2] = {ACKNOWLEDGE, 0x02};

    const BOOLEAN keyboard = keyboard_answers(0xFF, reset_keyboard, 2) && keyboard_answers(0xF2, identity, 3)
        && keyboard_answers(0xEE, echo, 1) && keyboard_answers(0xED, acknowledged, 1)
        && keyboard_answers(0x07, acknowledged, 1) && keyboard_answers(0xF0, acknowledged, 1)
        && keyboard_answers(0x00, second_set, 2);

    check(
        keyboard,
        L"the keyboard is reset and passes its test, says what it is, echoes, takes its lights, and sends the second "
        L"set of codes"
    );

    static const UINT8 translated_identity[3] = {ACKNOWLEDGE, 0xAB, 0x41};
    static const UINT8 translated_set[2] = {ACKNOWLEDGE, 0x41};

    configure(SYSTEM_FLAG | TRANSLATION);

    const BOOLEAN translates = keyboard_answers(0xF2, translated_identity, 3) && keyboard_answers(0xF0, acknowledged, 1)
        && keyboard_answers(0x00, translated_set, 2);

    configure(SYSTEM_FLAG);

    check(
        translates, L"with the controller's translation, what the keyboard says comes as the first set of codes has it"
    );

    // The mouse: a plain one after its reset, one with a wheel after the three rates, and its state as it tells
    // it - not reporting, four counts a millimetre, and the rate set last.
    static const UINT8 reset_mouse[3] = {ACKNOWLEDGE, 0xAA, 0x00};
    static const UINT8 plain[2] = {ACKNOWLEDGE, 0x00};
    static const UINT8 with_wheel[2] = {ACKNOWLEDGE, 0x03};
    static const UINT8 state[4] = {ACKNOWLEDGE, 0x00, 0x02, 80};
    static const UINT8 wrapped[1] = {0x5A};

    const BOOLEAN mouse = mouse_answers(0xFF, reset_mouse, 3) && mouse_answers(0xF2, plain, 2) && mouse_knocks()
        && mouse_answers(0xF2, with_wheel, 2) && mouse_answers(0xE9, state, 4) && mouse_answers(0xEE, acknowledged, 1)
        && mouse_answers(0x5A, wrapped, 1) && mouse_answers(0xEC, acknowledged, 1);

    check(
        mouse,
        L"the mouse is reset and passes its test, is a plain one, becomes one with a wheel at the three rates that ask "
        L"for it, tells its state, and sends back what it is sent while it wraps"
    );

    // A byte of either device, put where the program reads it by the controller's own command for that, comes
    // with an interrupt on the device's line where the configuration lets it, and without one where it does not.
    EFI_PHYSICAL_ADDRESS pages = 0;

    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"a page for the handler of the keyboard's and the mouse's interrupts");
        configure(at_start);

        return;
    }

    // mov ax, cs; ret
    static const UINT8 read_code_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    UINT8* code = (UINT8*)pages;

    boot->CopyMem(code, (VOID*)read_code_segment, sizeof(read_code_segment));

    const UINT16 code_segment = ((UINT16(EFIAPI*)(void))code)();
    UINT8* handler = code + 16;

    make_handler(handler, on_input_interrupt, FALSE);

#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT8* Base;
    } table;

#pragma pack(pop)

    __sidt(&table);
    set_gate(table.Base, KEYBOARD_VECTOR, handler, code_segment);
    set_gate(table.Base, MOUSE_VECTOR, handler, code_segment);

    const UINT32 spurious = LOCAL_APIC[0xF0 / 4];
    LOCAL_APIC[0xF0 / 4] = spurious | 0x100;
    route(KEYBOARD_LINE, KEYBOARD_VECTOR);
    route(MOUSE_LINE, MOUSE_VECTOR);

    __outbyte(COMMAND, 0xD2);
    __outbyte(DATA, 0x1E);
    spin_for(&g_keyboard_count, 1);

    static const UINT8 unseen[1] = {0x1E};
    const BOOLEAN silent = g_keyboard_count == 0 && g_mouse_count == 0 && waiting(0, unseen, 1);

    configure(SYSTEM_FLAG | KEYBOARD_INTERRUPTS | MOUSE_INTERRUPTS);
    __outbyte(COMMAND, 0xD2);
    __outbyte(DATA, 0x1E);
    spin_for(&g_keyboard_count, 1);
    __outbyte(COMMAND, 0xD3);
    __outbyte(DATA, 0x55);
    spin_for(&g_mouse_count, 1);

    check(
        silent && g_keyboard_count == 1 && g_keyboard_bytes[0] == 0x1E && g_mouse_count == 1
            && g_mouse_bytes[0] == 0x55,
        L"a byte of the keyboard interrupts on line 1 and one of the mouse on line 12, and neither where the "
        L"configuration does not let it"
    );

    if (given)
    {
        check_given_input(check, at_start);
    }

    route(KEYBOARD_LINE, MASKED);
    route(MOUSE_LINE, MASKED);
    LOCAL_APIC[0xF0 / 4] = spurious;
    set_gate(table.Base, KEYBOARD_VECTOR, NULL, 0);
    set_gate(table.Base, MOUSE_VECTOR, NULL, 0);
    configure(at_start);
    boot->FreePages(pages, 1);
}
