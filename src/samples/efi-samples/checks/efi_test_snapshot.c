#include "efi_checks.h"

#include <intrin.h>

// A program that stays long in the states of a machine that are easily lost where the machine is saved and goes on: an
// interrupt that waits, the instruction behind an STI, a non-maskable interrupt in progress, the registers of the
// floating point units, armed breakpoints, ring 3, a hypervisor's guest and its timers, and calls of the firmware into
// the program that lie in one another. Each part looks at the end whether the machine kept to the manuals meanwhile.

// The device path the image was loaded by.
static EFI_GUID g_image_path = {0xBC62157E, 0x3E33, 0x4FEC, {0x99, 0x20, 0x2D, 0x3B, 0x36, 0xD7, 0x50, 0xDF}};
static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_random_numbers = {0x3152BCA5, 0xEADE, 0x433D, {0x86, 0x2E, 0xC0, 0x1C, 0xDC, 0x29, 0x1F, 0x44}};
static EFI_GUID g_reset_notification = {0x9DA34AE0, 0xEAF9, 0x4BBF, {0x8E, 0xC3, 0xFD, 0x60, 0x22, 0x6C, 0x44, 0xBE}};

static EFI_GUID g_lent_id = {0x6E1B52C7, 0x40D3, 0x4A9A, {0x8F, 0x15, 0x3B, 0x7C, 0x60, 0xD2, 0x91, 0x4E}};
static EFI_GUID g_awaited_id = {0x6E1B52C8, 0x40D3, 0x4A9A, {0x8F, 0x15, 0x3B, 0x7C, 0x60, 0xD2, 0x91, 0x4E}};

#define LOCAL_APIC  ((volatile UINT32*)0xFEE00000ULL)
#define IO_APIC     ((volatile UINT32*)0xFEC00000ULL)
#define EVENT_TIMER ((volatile UINT32*)0xFED00000ULL)
#define USER_BASE   0x8000000000ULL
#define CHILD_ENDED 0x1234

enum
{
    TIMER_VECTOR = 0x40,
    LEVEL_VECTOR = 0x41,
    USER_GATE = 0x62,
    KEYBOARD_LINE = 1,
    KEYBOARD_BYTE = 0x5A,
    LINE_IS_MASKED = 0x10000,
    LINE_IS_LEVEL = 0x8000,
    LINE_WAS_SEEN = 0x4000,
    MODE_OF_TEXT = 2,
    RESET_IS_COLD = 2,
    OPEN_BY_DRIVER = 0x10,
    TIMER_PERIOD = 2500,
    PAGES = 32,
};

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT64 Base;
} TABLE_REGISTER;

#pragma pack(pop)

typedef struct TEXT_INPUT
{
    VOID* Reset;
    EFI_STATUS(EFIAPI* ReadKeyStroke)(struct TEXT_INPUT* This, UINT16* Key);
    EFI_EVENT WaitForKey;
} TEXT_INPUT;

typedef struct
{
    EFI_STATUS(EFIAPI* GetInfo)(VOID* This, UINTN* size, EFI_GUID* list);
    EFI_STATUS(EFIAPI* GetRNG)(VOID* This, const EFI_GUID* algorithm, UINTN length, UINT8* value);
} RANDOM_NUMBERS;

typedef VOID(EFIAPI* RESET_FUNCTION)(UINT32 type, EFI_STATUS status, UINTN size, VOID* data);

typedef struct RESET_NOTIFICATION
{
    EFI_STATUS(EFIAPI* Register)(struct RESET_NOTIFICATION* This, RESET_FUNCTION function);
    EFI_STATUS(EFIAPI* Unregister)(struct RESET_NOTIFICATION* This, RESET_FUNCTION function);
} RESET_NOTIFICATION;

// What the firmware never says twice.
typedef struct
{
    UINT64 count;
    UINT64 random;
} NUMBERS;

typedef EFI_STATUS(EFIAPI* OPEN)(EFI_HANDLE handle, EFI_GUID* protocol, VOID** interface, EFI_HANDLE agent, EFI_HANDLE controller,
                                 UINT32 how);

// What a program leaves with the firmware and the devices, and comes back for much later.
typedef struct
{
    EFI_HANDLE lent;
    EFI_EVENT arrival;
    VOID* registration;
    RESET_NOTIFICATION* resets;
} BELONGINGS;

typedef struct
{
    UINT8* pages;
    UINT8* code;
    UINT16 code_segment;
    UINT16 data_segment;
    UINT16 user_segments;
    UINT16 task_segment;
    UINT64 task;
    UINT8* interrupt_table;
} WORLD;

static volatile UINTN g_interrupts;
static volatile UINT64 g_places;
static volatile UINT64 g_held_place;
static volatile UINTN g_too_early;
static volatile UINTN g_levels;
static volatile UINTN g_non_maskable;
static volatile UINTN g_nested;
static volatile UINTN g_marks;
static volatile UINT64 g_ring0_stack;
static volatile UINT64 g_way_back;
static volatile UINTN g_arrivals;
static volatile UINTN g_notified;
static UINT16 g_ring0_code;
static UINT16 g_ring0_data;

static VOID spin(UINTN turns)
{
    for (volatile UINTN i = 0; i < turns; ++i)
    {
    }
}

static VOID EFIAPI on_timer(UINT64* frame)
{
    ++g_interrupts;
    g_places = _rotl64(g_places, 5) ^ frame[0];
    g_too_early += frame[0] == g_held_place ? 1 : 0;
    LOCAL_APIC[0xB0 / 4] = 0;
}

// The keyboard's controller holds its line until the byte that waits is read.
static VOID EFIAPI on_level(UINT64* frame)
{
    (VOID) frame;
    g_levels = g_levels * 0x100 + __inbyte(0x60);
    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID send_non_maskable(void)
{
    LOCAL_APIC[0x310 / 4] = LOCAL_APIC[0x20 / 4];
    LOCAL_APIC[0x300 / 4] = 0x4400;
}

// The first one sends the next, which has to wait until this handler is over.
static VOID EFIAPI on_non_maskable(UINT64* frame)
{
    (VOID) frame;
    const UINTN before = ++g_non_maskable;
    if (before % 2 == 1)
    {
        send_non_maskable();
    }
    spin(700);
    g_nested += g_non_maskable != before ? 1 : 0;
}

static VOID EFIAPI on_debug(UINT64* frame)
{
    const UINT64 hit = __readdr(6);
    g_marks += hit & 1;
    __writedr(6, 0xFFFF0FF0);
    // The instruction at the breakpoint runs when the processor goes back.
    frame[2] |= 0x10000;
}

static VOID EFIAPI on_user_gate(UINT64* frame)
{
    ++g_arrivals;
    frame[0] = g_way_back;
    frame[1] = g_ring0_code;
    frame[3] = g_ring0_stack;
    frame[4] = g_ring0_data;
}

static VOID EFIAPI on_debug_service(UINT64* frame)
{
    (VOID) frame;
}

static VOID EFIAPI on_event(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
    ++g_notified;
    spin(400);
}

// The timer runs from here on, and has interrupted the program once. Interrupts are off behind this.
static VOID start_timer(void)
{
    const UINTN before = g_interrupts;
    LOCAL_APIC[0xF0 / 4] = 0x1FF;
    LOCAL_APIC[0x3E0 / 4] = 0xB;
    LOCAL_APIC[0x320 / 4] = 0x20000 | TIMER_VECTOR;
    LOCAL_APIC[0x380 / 4] = TIMER_PERIOD;
    _enable();
    while (g_interrupts == before)
    {
    }
    _disable();
}

static VOID stop_timer(void)
{
    LOCAL_APIC[0x320 / 4] = 0x10000;
    LOCAL_APIC[0x380 / 4] = 0;
}

static VOID* put_code(const WORLD* world, UINTN offset, const UINT8* code, UINTN size)
{
    g_system->BootServices->CopyMem(world->code + offset, (VOID*)code, size);
    return world->code + offset;
}

// Segments of ring 3 and a task state segment behind the descriptors of the firmware, and the program's handlers.
static VOID make_world(WORLD* world, UINT8* pages)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    // mov ax, cs; ret - mov ax, ss; ret - ltr cx; ret
    static const UINT8 segments[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3, 0x0F, 0x00, 0xD9, 0xC3};
    world->pages = pages;
    world->code = pages;
    const UINT8* read = put_code(world, 0, segments, sizeof(segments));
    world->code_segment = ((UINT16(EFIAPI*)(void))read)();
    world->data_segment = ((UINT16(EFIAPI*)(void))(read + 4))();
    g_ring0_code = world->code_segment;
    g_ring0_data = world->data_segment;

    TABLE_REGISTER table;
    UINT8* descriptors = pages + 0x1000;
    UINT8* task = pages + 0x2000;
    _sgdt(&table);
    const UINT16 used = (UINT16)(table.Limit + 1);
    boot->CopyMem(descriptors, (VOID*)table.Base, used);
    world->user_segments = used;
    world->task_segment = (UINT16)(used + 16);
    world->task = (UINT64)task;
    *(UINT64*)(descriptors + used) = 0x00CFF3000000FFFFULL;
    *(UINT64*)(descriptors + used + 8) = 0x00AFFB000000FFFFULL;
    *(UINT64*)(descriptors + used + 16) = 0x0000890000000067ULL | ((world->task & 0xFFFFFF) << 16) | ((world->task >> 24 & 0xFF) << 56);
    *(UINT64*)(descriptors + used + 24) = world->task >> 32;
    *(UINT64*)(task + 4) = (UINT64)pages + 0x4000;
    *(UINT16*)(task + 0x66) = 0x68;
    table.Limit = (UINT16)(used + 31);
    table.Base = (UINT64)descriptors;
    _lgdt(&table);
    ((VOID(EFIAPI*)(UINT16))(read + 8))(world->task_segment);

    TABLE_REGISTER interrupts;
    __sidt(&interrupts);
    world->interrupt_table = (UINT8*)interrupts.Base;
    UINT8* handler = world->code + 0x800;
    UINT8* next = make_handler(handler, on_timer, FALSE);
    set_gate(world->interrupt_table, TIMER_VECTOR, handler, world->code_segment);
    handler = next;
    next = make_handler(handler, on_non_maskable, FALSE);
    set_gate(world->interrupt_table, 2, handler, world->code_segment);
    handler = next;
    next = make_handler(handler, on_debug, FALSE);
    set_gate(world->interrupt_table, 1, handler, world->code_segment);
    handler = next;
    next = make_handler(handler, on_level, FALSE);
    set_gate(world->interrupt_table, LEVEL_VECTOR, handler, world->code_segment);
    handler = next;
    next = make_handler(handler, on_debug_service, FALSE);
    set_gate(world->interrupt_table, 0x2D, handler, world->code_segment);
    handler = next;
    make_handler(handler, on_user_gate, FALSE);
    set_gate(world->interrupt_table, USER_GATE, handler, world->code_segment);
    world->interrupt_table[USER_GATE * 16 + 5] = 0xEE;
}

static VOID check_interrupts(const WORLD* world)
{
    // lea rax, [behind]; mov [rdx], rax; again: cli; nop; sti; behind: nop; nop; dec rcx; jnz again; cli; ret
    static const UINT8 holds_back[] = {0x48, 0x8D, 0x05, 0x06, 0x00, 0x00, 0x00, 0x48, 0x89, 0x02, 0xFA,
                                       0x90, 0xFB, 0x90, 0x90, 0x48, 0xFF, 0xC9, 0x75, 0xF6, 0xFA, 0xC3};
    VOID(EFIAPI * run)(UINT64, volatile UINT64*) =
        (VOID(EFIAPI*)(UINT64, volatile UINT64*))put_code(world, 0x100, holds_back, sizeof(holds_back));
    _disable();
    start_timer();
    const UINTN before = g_interrupts;
    run(2500, &g_held_place);
    const UINTN taken = g_interrupts;
    check(taken >= before + 5 && g_too_early == 0, L"interrupts that wait for an STI are taken behind the instruction that follows it");
    g_held_place = 0;

    spin(1500);
    const UINTN held = g_interrupts;
    _enable();
    spin(10);
    _disable();
    check(held == taken && g_interrupts == held + 1, L"an interrupt waits for as long as the interrupt flag is off, and is there once");
    stop_timer();

    send_non_maskable();
    spin(10);
    check(g_non_maskable == 2 && g_nested == 0, L"a non-maskable interrupt in the handler of one waits until that is over");
}

static BOOLEAN same(const UINT8* one, const UINT8* other, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        if (one[i] != other[i])
        {
            return FALSE;
        }
    }
    return TRUE;
}

// The two halves of a register of the event timer are one write where the same instruction writes both.
static __declspec(noinline) VOID write_half(UINTN offset, UINT32 value)
{
    EVENT_TIMER[offset / 4] = value;
}

static UINT32 route_line(UINT32 line, UINT32 entry)
{
    IO_APIC[0] = 0x10 + line * 2;
    IO_APIC[4] = entry;
    return IO_APIC[4];
}

static VOID check_held_line(VOID)
{
    route_line(KEYBOARD_LINE, LINE_IS_MASKED | LINE_IS_LEVEL | LEVEL_VECTOR);
    __outbyte(0x64, 0x20);
    const UINT8 before = __inbyte(0x60);
    __outbyte(0x64, 0x60);
    __outbyte(0x60, (UINT8)(before | 1));
    __outbyte(0x64, 0xD2);
    __outbyte(0x60, KEYBOARD_BYTE);
    spin(2000);

    _disable();
    const UINT32 waiting = route_line(KEYBOARD_LINE, LINE_IS_LEVEL | LEVEL_VECTOR);
    _enable();
    spin(10);
    _disable();
    const UINT32 over = route_line(KEYBOARD_LINE, LINE_IS_MASKED | LINE_IS_LEVEL | LEVEL_VECTOR);
    __outbyte(0x64, 0x60);
    __outbyte(0x60, before);
    check((waiting & LINE_WAS_SEEN) != 0 && (over & LINE_WAS_SEEN) == 0 && g_levels == KEYBOARD_BYTE,
          L"a line that a device holds is seen once somebody listens to it, and is let go when the device was served");
}

// The headers of the program lie once more behind its code, and a debugger is told of an image there, as a system of the NT
// kind tells it.
static VOID tell_of_an_image(const WORLD* world, const EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    // mov eax, 3; mov rdx, rcx; int 0x2D; ret
    static const UINT8 tells[] = {0xB8, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xD1, 0xCD, 0x2D, 0xC3};
    VOID(EFIAPI * tell)(UINT8**) = (VOID(EFIAPI*)(UINT8**))put_code(world, 0x700, tells, sizeof(tells));
    UINT8* copy = world->pages + 0x17000;
    g_system->BootServices->CopyMem(copy, loaded->ImageBase, 0x1000);
    tell(&copy);
}

static VOID EFIAPI hear_of_a_reset(UINT32 type, EFI_STATUS status, UINTN size, VOID* data)
{
    (void)type, (void)status, (void)size, (void)data;
}

static VOID leave_belongings(EFI_HANDLE image, BELONGINGS* own)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    static UINT32 lent = 0x4C454E54;
    VOID* interface = NULL;
    own->lent = NULL;
    boot->InstallProtocolInterface(&own->lent, &g_lent_id, 0, &lent);
    ((OPEN)boot->OpenProtocol)(own->lent, &g_lent_id, &interface, image, own->lent, OPEN_BY_DRIVER);
    boot->CreateEvent(0, 0, NULL, NULL, &own->arrival);
    boot->RegisterProtocolNotify(&g_awaited_id, own->arrival, &own->registration);
    boot->InstallConfigurationTable(&g_lent_id, &lent);
    boot->LocateProtocol(&g_reset_notification, NULL, (VOID**)&own->resets);
    own->resets->Register(own->resets, hear_of_a_reset);
    g_system->ConOut->SetMode(g_system->ConOut, MODE_OF_TEXT);
    __outbyte(0xCF9, RESET_IS_COLD);

    // A periodic timer has half of what it is to be told: once it is there the next match and the period are both of it.
    EVENT_TIMER[0x100 / 4] = 0x48;
    write_half(0x108, 0xFFFF0000);
}

static VOID look_for_belongings(EFI_HANDLE image, const BELONGINGS* own)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    VOID* interface = NULL;
    EFI_HANDLE found = NULL;
    EFI_HANDLE arrived = NULL;
    UINTN size = sizeof(found);
    const EFI_STATUS open = ((OPEN)boot->OpenProtocol)(own->lent, &g_lent_id, &interface, image, own->lent, OPEN_BY_DRIVER);
    const EFI_STATUS removed = boot->UninstallProtocolInterface(own->lent, &g_lent_id, (VOID*)&g_lent_id);
    const EFI_STATUS early = boot->CheckEvent(own->arrival);
    boot->InstallProtocolInterface(&arrived, &g_awaited_id, 0, NULL);
    const EFI_STATUS told = boot->CheckEvent(own->arrival);
    const EFI_STATUS located = boot->LocateHandle(ByRegisterNotify, NULL, own->registration, &size, &found);
    check(open == EFI_ALREADY_STARTED && removed == EFI_NOT_FOUND && early == EFI_NOT_READY && told == EFI_SUCCESS &&
              located == EFI_SUCCESS && found == arrived,
          L"the firmware knows who opened an interface, and tells of the protocol that was waited for");

    const EFI_CONFIGURATION_TABLE* tables = (const EFI_CONFIGURATION_TABLE*)g_system->ConfigurationTable;
    const UINTN before = g_system->NumberOfTableEntries;
    const BOOLEAN last = before != 0 && same((const UINT8*)&tables[before - 1].VendorGuid, (const UINT8*)&g_lent_id, sizeof(g_lent_id));
    boot->InstallConfigurationTable(&g_awaited_id, (VOID*)&g_awaited_id);
    check(last && g_system->NumberOfTableEntries == before + 1, L"a table of the program's is still among the firmware's, and one more is");

    check(own->resets->Register(own->resets, hear_of_a_reset) == EFI_ALREADY_STARTED &&
              own->resets->Unregister(own->resets, hear_of_a_reset) == EFI_SUCCESS,
          L"a function that is to hear of a reset is still registered");

    UINTN columns = 0;
    UINTN rows = 0;
    g_system->ConOut->QueryMode(g_system->ConOut, MODE_OF_TEXT, &columns, &rows);
    const INT32 row = g_system->ConOut->Mode->CursorRow;
    const EFI_STATUS to_the_end = g_system->ConOut->SetCursorPosition(g_system->ConOut, columns - 1, row);
    g_system->ConOut->SetCursorPosition(g_system->ConOut, 0, row);
    check(columns > 80 && to_the_end == EFI_SUCCESS, L"the text has the size it was given");

    write_half(0x10C, 0x12);
    check(EVENT_TIMER[0x108 / 4] == 0xFFFF0000 && EVENT_TIMER[0x10C / 4] == 0x12 && __inbyte(0xCF9) == RESET_IS_COLD,
          L"the devices have what they were told, and half a write is made whole");
}

static VOID check_floating_point(const WORLD* world)
{
    // Rounds towards minus infinity in the x87 unit, and to zero in the other one.
    // fninit; fldcw [rdx]; ldmxcsr [rdx + 4]; fldpi; fldl2e; fld1; movups xmm0, [rdx + 32]; movups xmm1, [rdx + 64];
    // xorps xmm2, xmm2; turn: mulps xmm2, xmm1; addps xmm2, xmm0; fmul st, st(1); fsqrt; fadd st, st(2); fxch; dec rcx;
    // jnz turn; movups [rdx + 96], xmm2; stmxcsr [rdx + 128]; fnstsw [rdx + 132]; fstp tbyte [rdx + 144], [rdx + 160],
    // [rdx + 176]; fninit; ret
    static const UINT8 computes[] = {0xDB, 0xE3, 0xD9, 0x2A, 0x0F, 0xAE, 0x52, 0x04, 0xD9, 0xEB, 0xD9, 0xEA, 0xD9, 0xE8, 0x0F, 0x10, 0x42,
                                     0x20, 0x0F, 0x10, 0x4A, 0x40, 0x0F, 0x57, 0xD2, 0x0F, 0x59, 0xD1, 0x0F, 0x58, 0xD0, 0xD8, 0xC9, 0xD9,
                                     0xFA, 0xD8, 0xC2, 0xD9, 0xC9, 0x48, 0xFF, 0xC9, 0x75, 0xED, 0x0F, 0x11, 0x52, 0x60, 0x0F, 0xAE, 0x9A,
                                     0x80, 0x00, 0x00, 0x00, 0xDD, 0xBA, 0x84, 0x00, 0x00, 0x00, 0xDB, 0xBA, 0x90, 0x00, 0x00, 0x00, 0xDB,
                                     0xBA, 0xA0, 0x00, 0x00, 0x00, 0xDB, 0xBA, 0xB0, 0x00, 0x00, 0x00, 0xDB, 0xE3, 0xC3};
    VOID(EFIAPI * run)(UINT64, UINT8*) = (VOID(EFIAPI*)(UINT64, UINT8*))put_code(world, 0x200, computes, sizeof(computes));
    UINT8* first = world->pages + 0x5000;
    UINT8* second = first + 0x200;
    *(UINT16*)first = 0x077F;
    *(UINT32*)(first + 4) = 0x7F80;
    for (UINT32 i = 0; i < 4; ++i)
    {
        ((UINT32*)(first + 32))[i] = 0x3F9D70A4 + i * 0x012345;
        ((UINT32*)(first + 64))[i] = 0x3F7D70A4 - i * 0x054321;
    }
    g_system->BootServices->CopyMem(second, first, 0x200);

    const UINT32 vector_control = _mm_getcsr();
    run(1200, first);
    run(1200, second);
    _mm_setcsr(vector_control);
    check(same(first, second, 0x200) && *(UINT64*)(first + 96) != 0 && *(UINT64*)(first + 144) != 0,
          L"the same long computation in the registers of the x87 unit and of SSE has the same result twice");
}

static VOID check_breakpoint(const WORLD* world)
{
    // lea rax, [here]; mov ecx, 1000; turn: dec ecx; jnz turn; here: nop; ret
    static const UINT8 marked[] = {0x48, 0x8D, 0x05, 0x09, 0x00, 0x00, 0x00, 0xB9, 0xE8,
                                   0x03, 0x00, 0x00, 0xFF, 0xC9, 0x75, 0xFC, 0x90, 0xC3};
    UINT64(EFIAPI * run)(void) = (UINT64(EFIAPI*)(void))put_code(world, 0x300, marked, sizeof(marked));
    __writedr(0, run());
    __writedr(7, 0x401);
    for (UINTN i = 0; i < 5; ++i)
    {
        run();
    }
    __writedr(7, 0x400);
    check(g_marks == 5, L"a breakpoint that was armed long ago is met each time the processor comes to it");
}

static VOID check_ring3(const WORLD* world)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15; mov rax, g_ring0_stack; mov [rax], rsp; push r9; push rdx; pushfq;
    // or qword [rsp], 0x200; push r8; push rcx; iretq; back: pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    static const UINT8 enters[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0xB8,
                                   0,    0,    0,    0,    0,    0,    0,    0,    0x48, 0x89, 0x20, 0x41, 0x51, 0x52,
                                   0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x02, 0x00, 0x00, 0x41, 0x50, 0x51, 0x48, 0xCF,
                                   0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

    enum
    {
        STACK_PLACE = 14,
        BACK = 42,
        USER = 7,
    };

    // mov ecx, 8000; turn: dec ecx; jnz turn; int 0x62
    static const UINT8 user[] = {0xB9, 0x40, 0x1F, 0x00, 0x00, 0xFF, 0xC9, 0x75, 0xFC, 0xCD, USER_GATE};
    UINT8* enter = put_code(world, 0x400, enters, sizeof(enters));
    const volatile UINT64* kept = &g_ring0_stack;
    boot->CopyMem(enter + STACK_PLACE, (VOID*)&kept, sizeof(kept));
    g_way_back = (UINT64)enter + BACK;
    boot->CopyMem(world->pages + 0x6000, (VOID*)user, sizeof(user));

    UINT64* tables = (UINT64*)(world->pages + 0x8000);
    const UINT64 firmware_tables = __readcr3();
    boot->CopyMem(tables, (VOID*)(firmware_tables & 0x000FFFFFFFFFF000ULL), 0x1000);
    tables[1] = (UINT64)(tables + 512) | USER;
    tables[512] = (UINT64)(tables + 1024) | USER;
    tables[1024] = (UINT64)(tables + 1536) | USER;
    tables[1536] = ((UINT64)world->pages + 0x6000) | USER;
    tables[1537] = ((UINT64)world->pages + 0x7000) | USER;

    start_timer();
    const UINTN before = g_interrupts;
    __writecr3((UINT64)tables);
    ((VOID(EFIAPI*)(UINT64, UINT64, UINT64, UINT64))enter)(USER_BASE, USER_BASE + 0x1FF0, world->user_segments + 8 + 3,
                                                           world->user_segments + 3);
    __writecr3(firmware_tables);
    stop_timer();
    check(g_arrivals == 1 && g_interrupts >= before + 3, L"code in ring 3 is interrupted, goes on, and comes back through a gate");
}

static VOID check_svm(const WORLD* world)
{
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15; mov rax, rcx; clgi; sti; mov ecx, edx; turn: dec ecx; jnz turn;
    // vmrun rax; mov ecx, 300; turn: dec ecx; jnz turn; cli; stgi; pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    static const UINT8 enters[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8B, 0xC1,
                                   0x0F, 0x01, 0xDD, 0xFB, 0x8B, 0xCA, 0x0F, 0x1F, 0x00, 0xFF, 0xC9, 0x75, 0xFC, 0x0F, 0x01,
                                   0xD8, 0xB9, 0x2C, 0x01, 0x00, 0x00, 0xFF, 0xC9, 0x75, 0xFC, 0xFA, 0x0F, 0x01, 0xDC, 0x41,
                                   0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};
    // turn: inc rax; jmp turn
    static const UINT8 counts[] = {0x48, 0xFF, 0xC0, 0xEB, 0xFB};
    VOID(EFIAPI * run)(UINT8*, UINT32) = (VOID(EFIAPI*)(UINT8*, UINT32))put_code(world, 0x500, enters, sizeof(enters));
    UINT8* guest = put_code(world, 0x600, counts, sizeof(counts));
    UINT8* block = world->pages + 0x10000;
    __writemsr(0xC0000080, __readmsr(0xC0000080) | 0x1000);
    __writemsr(0xC0010117, (UINT64)world->pages + 0x11000);

    // The virtual machine control block: VMRUN and the machine's interrupts come out, and the guest's interrupt flag
    // holds none of them back; the state is the program's own.
    TABLE_REGISTER table;
    *(UINT32*)(block + 0x00C) = 1;
    *(UINT32*)(block + 0x010) = 1;
    *(UINT32*)(block + 0x058) = 1;
    *(UINT64*)(block + 0x060) = 1ULL << 24;
    for (UINTN segment = 0x400; segment <= 0x430; segment += 0x10)
    {
        *(UINT16*)(block + segment) = segment == 0x410 ? world->code_segment : world->data_segment;
        *(UINT16*)(block + segment + 2) = segment == 0x410 ? 0xA9B : 0xC93;
        *(UINT32*)(block + segment + 4) = 0xFFFFFFFF;
    }
    _sgdt(&table);
    *(UINT32*)(block + 0x464) = table.Limit;
    *(UINT64*)(block + 0x468) = table.Base;
    __sidt(&table);
    *(UINT32*)(block + 0x484) = table.Limit;
    *(UINT64*)(block + 0x488) = table.Base;
    *(UINT64*)(block + 0x4D0) = __readmsr(0xC0000080);
    *(UINT64*)(block + 0x548) = __readcr4();
    *(UINT64*)(block + 0x550) = __readcr3();
    *(UINT64*)(block + 0x558) = __readcr0();
    *(UINT64*)(block + 0x560) = 0x400;
    *(UINT64*)(block + 0x568) = 0xFFFF0FF0;
    *(UINT64*)(block + 0x570) = 2;
    *(UINT64*)(block + 0x578) = (UINT64)guest;
    *(UINT64*)(block + 0x5D8) = (UINT64)world->pages + 0x13000;
    *(UINT64*)(block + 0x668) = __readmsr(0x277);

    BOOLEAN interrupted = TRUE;
    UINT64 counted = 0;
    start_timer();
    const UINTN before = g_interrupts;
    for (UINTN i = 0; i < 20; ++i)
    {
        // The long way to the guest outlasts the timer: the guest is left for that interrupt as soon as it is entered.
        run(block, i % 4 != 0 ? 300 : 4000);
        interrupted = interrupted && *(UINT64*)(block + 0x070) == 0x60 && *(UINT64*)(block + 0x5F8) >= counted;
        counted = *(UINT64*)(block + 0x5F8);
        _enable();
        spin(5);
        _disable();
    }
    stop_timer();
    check(interrupted && counted > 1000 && g_interrupts >= before + 20,
          L"interrupts take the processor out of a guest that counts, and wait while the global interrupt flag is off");
    __writemsr(0xC0000080, __readmsr(0xC0000080) & ~0x1000ULL);
}

// What the processor makes of the controls that are wanted: a capability register has the bits that must be set in its low
// half and those that may be in its high half.
static UINT64 controls(UINT32 wanted, UINT32 capability)
{
    const UINT64 allowed = __readmsr(capability);
    return (wanted | (UINT32)allowed) & (UINT32)(allowed >> 32);
}

static VOID check_vmx(const WORLD* world)
{
    // rcx points at the guest's RAX, in and out, and behind it at whether the guest was entered before.
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15, rcx; mov eax, 0x6C14; vmwrite rax, rsp; lea rdx, [back];
    // mov eax, 0x6C16; vmwrite rax, rdx; mov rax, [rcx + 8]; test rax, rax; mov rax, [rcx]; jnz resume; vmlaunch;
    // jmp refused; resume: vmresume; refused: pop rcx; mov eax, 1; jmp out; back: pop rcx; mov [rcx], rax; xor eax, eax;
    // out: pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    static const UINT8 enters[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x51, 0xB8, 0x14, 0x6C, 0x00,
                                   0x00, 0x0F, 0x79, 0xC4, 0x48, 0x8D, 0x15, 0x24, 0x00, 0x00, 0x00, 0xB8, 0x16, 0x6C, 0x00, 0x00, 0x0F,
                                   0x79, 0xC2, 0x48, 0x8B, 0x41, 0x08, 0x48, 0x85, 0xC0, 0x48, 0x8B, 0x01, 0x75, 0x05, 0x0F, 0x01, 0xC2,
                                   0xEB, 0x03, 0x0F, 0x01, 0xC3, 0x59, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x06, 0x59, 0x48, 0x89, 0x01,
                                   0x33, 0xC0, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};
    // turn: inc rax; jmp turn
    static const UINT8 counts[] = {0x48, 0xFF, 0xC0, 0xEB, 0xFB};

    enum
    {
        INTERRUPT = 1,
        TIMER_EXPIRED = 52,
        TIMER_VALUE = 260,
    };

    UINT64(EFIAPI * run)(UINT64*) = (UINT64(EFIAPI*)(UINT64*))put_code(world, 0x500, enters, sizeof(enters));
    UINT8* guest = put_code(world, 0x600, counts, sizeof(counts));
    UINT64 operation = (UINT64)world->pages + 0x10000;
    UINT64 structure = (UINT64)world->pages + 0x11000;
    const UINT32 revision = (UINT32)__readmsr(0x480) & 0x7FFFFFFF;
    const BOOLEAN real = ((__readmsr(0x480) >> 55) & 1) != 0;
    *(UINT32*)operation = revision;
    *(UINT32*)structure = revision;
    __writecr4(__readcr4() | 0x2000);
    if (__vmx_on(&operation) != 0 || __vmx_vmclear(&structure) != 0 || __vmx_vmptrld(&structure) != 0)
    {
        check(FALSE, L"VMXON");
        return;
    }

    // The machine's interrupts and the preemption timer come out, and what is left of the timer is kept when they do. The
    // guest and the host are the program's own world.
    __vmx_vmwrite(0x4000, controls(0x41, real ? 0x48D : 0x481));
    __vmx_vmwrite(0x4002, controls(0, real ? 0x48E : 0x482));
    __vmx_vmwrite(0x400C, controls(0x400200, real ? 0x48F : 0x483));
    __vmx_vmwrite(0x4012, controls(0x200, real ? 0x490 : 0x484));
    __vmx_vmwrite(0x2800, ~0ULL);
    __vmx_vmwrite(0x482E, TIMER_VALUE);
    for (UINT64 i = 0; i < 8; ++i)
    {
        const BOOLEAN task = i == 7;
        const BOOLEAN local_table = i == 6;
        const UINT16 selector = i == 1 ? world->code_segment : task ? world->task_segment : local_table ? 0 : world->data_segment;
        __vmx_vmwrite(0x0800 + i * 2, selector);
        __vmx_vmwrite(0x4800 + i * 2, task ? 0x67 : local_table ? 0 : 0xFFFFFFFF);
        __vmx_vmwrite(0x4814 + i * 2, i == 1 ? 0xA09B : task ? 0x8B : local_table ? 0x10000 : 0xC093);
        __vmx_vmwrite(0x6806 + i * 2, task ? world->task : 0);
        if (i < 6)
        {
            __vmx_vmwrite(0x0C00 + i * 2, selector);
        }
    }
    __vmx_vmwrite(0x0C0C, world->task_segment);
    __vmx_vmwrite(0x6C0A, world->task);
    __vmx_vmwrite(0x6C06, __readmsr(0xC0000100));
    __vmx_vmwrite(0x6C08, __readmsr(0xC0000101));
    TABLE_REGISTER table;
    _sgdt(&table);
    __vmx_vmwrite(0x6816, table.Base);
    __vmx_vmwrite(0x4810, table.Limit);
    __vmx_vmwrite(0x6C0C, table.Base);
    __sidt(&table);
    __vmx_vmwrite(0x6818, table.Base);
    __vmx_vmwrite(0x4812, table.Limit);
    __vmx_vmwrite(0x6C0E, table.Base);
    __vmx_vmwrite(0x6800, __readcr0());
    __vmx_vmwrite(0x6C00, __readcr0());
    __vmx_vmwrite(0x6802, __readcr3());
    __vmx_vmwrite(0x6C02, __readcr3());
    __vmx_vmwrite(0x6804, __readcr4());
    __vmx_vmwrite(0x6C04, __readcr4());
    __vmx_vmwrite(0x681A, 0x400);
    __vmx_vmwrite(0x681C, (UINT64)world->pages + 0x13000);
    __vmx_vmwrite(0x681E, (UINT64)guest);
    __vmx_vmwrite(0x6820, 2);

    UINT64 state[2] = {0, 0};
    UINTN interrupts = 0;
    UINTN expired = 0;
    UINTN others = 0;
    start_timer();
    for (UINTN i = 0; i < 40 && expired < 6 && others == 0; ++i)
    {
        UINT64 reason = 0;
        const UINT64 refused = run(state);
        state[1] = 1;
        __vmx_vmread(0x4402, &reason);
        if (refused == 0 && reason == TIMER_EXPIRED)
        {
            ++expired;
            __vmx_vmwrite(0x482E, TIMER_VALUE);
        }
        else if (refused == 0 && reason == INTERRUPT)
        {
            ++interrupts;
            _enable();
            spin(5);
            _disable();
        }
        else
        {
            ++others;
        }
    }
    stop_timer();
    check(expired == 6 && interrupts != 0 && others == 0 && state[0] > 1000,
          L"the preemption timer of a guest that counts goes on over the interrupts that take the processor out of it");
    __vmx_off();
    __writecr4(__readcr4() & ~0x2000ULL);
}

// The image starts itself once more. That one waits for an event while the function of another one is called again and
// again, and ends within such a wait of its own.
static VOID wait_as_child(EFI_HANDLE image)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_EVENT often = NULL;
    EFI_EVENT once = NULL;
    UINTN index = 0;
    boot->CreateEvent(EVT_TIMER | EVT_NOTIFY_SIGNAL, TPL_CALLBACK, on_event, NULL, &often);
    boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &once);
    boot->SetTimer(often, TimerPeriodic, 10000);
    boot->SetTimer(once, TimerRelative, 45000);
    const EFI_STATUS waited = boot->WaitForEvent(1, &once, &index);
    const UINTN while_waiting = g_notified;
    boot->Stall(3000);
    const BOOLEAN right = waited == EFI_SUCCESS && index == 0 && while_waiting >= 4 && g_notified >= while_waiting + 2;
    boot->CloseEvent(often);
    boot->CloseEvent(once);
    spin(500);
    boot->Exit(image, right ? CHILD_ENDED : EFI_ABORTED, 0, NULL);
}

static VOID check_calls(EFI_HANDLE image)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    static CHAR16 options[] = L"child";
    VOID* path = NULL;
    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;
    if (boot->HandleProtocol(image, &g_image_path, &path) != EFI_SUCCESS ||
        boot->LoadImage(FALSE, image, path, NULL, 0, &child) != EFI_SUCCESS ||
        boot->HandleProtocol(child, &g_loaded_image, (VOID**)&loaded) != EFI_SUCCESS)
    {
        check(FALSE, L"the image can be loaded once more");
        return;
    }
    loaded->LoadOptions = options;
    loaded->LoadOptionsSize = sizeof(options);
    check(boot->StartImage(child, NULL, NULL) == CHILD_ENDED,
          L"an image that was started waits, is told of its timer meanwhile, and comes back to whoever started it");
}

static NUMBERS next_numbers(void)
{
    NUMBERS numbers = {0, 0};
    RANDOM_NUMBERS* random = NULL;
    g_system->BootServices->GetNextMonotonicCount(&numbers.count);
    if (g_system->BootServices->LocateProtocol(&g_random_numbers, NULL, (VOID**)&random) == EFI_SUCCESS)
    {
        random->GetRNG(random, NULL, sizeof(numbers.random), (UINT8*)&numbers.random);
    }
    return numbers;
}

static EFI_FILE_PROTOCOL* open_volume(void)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    if (g_system->BootServices->LocateProtocol(&g_file_system, NULL, (VOID**)&volume) == EFI_SUCCESS)
    {
        volume->OpenVolume(volume, &root);
    }
    return root;
}

static EFI_STATUS EFIAPI read_nothing(EFI_FILE_PROTOCOL* root, UINTN* size, VOID* buffer)
{
    (void)root;
    (void)buffer;
    *size = 0;
    return EFI_SUCCESS;
}

// Nothing but a person ends this wait.
static VOID wait_for_a_key(CHAR16 character)
{
    TEXT_INPUT* console = (TEXT_INPUT*)g_system->ConIn;
    UINT16 key[2] = {0, 0};
    UINTN index = 1;
    const EFI_STATUS waited = g_system->BootServices->WaitForEvent(1, &console->WaitForKey, &index);
    check(waited == EFI_SUCCESS && index == 0 && console->ReadKeyStroke(console, key) == EFI_SUCCESS && key[1] == character,
          L"a wait for a key ends with the key");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    const CHAR16* options = (const CHAR16*)loaded->LoadOptions;
    if (loaded->LoadOptionsSize != 0 && options[0] == L'k')
    {
        for (const CHAR16* character = options + 1; *character != 0; ++character)
        {
            wait_for_a_key(*character);
        }
        return;
    }
    if (loaded->LoadOptionsSize != 0 && options[0] == L'h')
    {
        // Only the firmware's clock wakes it, and that is nothing to go on for.
        _enable();
        for (;;)
        {
            __halt();
        }
    }
    if (loaded->LoadOptionsSize != 0)
    {
        wait_as_child(image);
        return;
    }

    const NUMBERS first = next_numbers();
    EFI_FILE_PROTOCOL* root = open_volume();
    EFI_PHYSICAL_ADDRESS pages = 0;
    if (g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, PAGES, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"pages for the checks");
        return;
    }
    g_system->BootServices->SetMem((VOID*)pages, PAGES * 0x1000, 0);
    WORLD world;
    make_world(&world, (UINT8*)pages);
    BELONGINGS own;
    leave_belongings(image, &own);
    tell_of_an_image(&world, loaded);
    check_interrupts(&world);
    check_held_line();
    check_floating_point(&world);
    check_breakpoint(&world);
    check_ring3(&world);

    int vendor[4] = {0, 0, 0, 0};
    __cpuid(vendor, 0);
    // "Auth"
    const BOOLEAN amd = vendor[1] == 0x68747541;
    _disable();
    if (amd)
    {
        check_svm(&world);
    }
    else
    {
        check_vmx(&world);
    }
    _enable();
    check_calls(image);
    look_for_belongings(image, &own);

    const NUMBERS last = next_numbers();
    check(first.random != 0 && last.random != 0 && first.random != last.random && last.count == first.count + 1,
          L"the firmware's count goes up by one, and its random numbers do not begin again");

    // The firmware's summary says that a service of the root, which is open since the beginning, was replaced.
    UINT64 information[64];
    UINTN size = sizeof(information);
    const BOOLEAN is_open = root != NULL && root->Read(root, &size, information) == EFI_SUCCESS && size != 0;
    if (is_open)
    {
        root->Read = read_nothing;
        root->Close(root);
    }
    check(is_open, L"a directory that was opened long ago is still open");
}
