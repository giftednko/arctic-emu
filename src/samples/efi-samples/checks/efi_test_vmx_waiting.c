#include "efi_vmx.h"

// What happens between two instructions of a guest, and to one that runs none: the activity states and what ends them,
// the order of the events that come at once, the monitor trap flag, the windows and the exceptions that wait (Intel 64
// and IA-32 Architectures Software Developer's Manual, volume 3, sections 24.4.2, 25.2, 25.5 and 26.6).

#define LOCAL_APIC     ((volatile UINT32*)0xFEE00000ULL)
#define VALID          0x80000000U
#define ERROR_CODE     0x800U
#define NMI_INTERCEPT  (VALID | KIND_NMI | 2)
#define TRAP_EXCEPTION (VALID | KIND_EXCEPTION | 1)

enum
{
    KIND_NMI = 2 << 8,
    KIND_EXCEPTION = 3 << 8,
    KIND_MONITOR_TRAP = 7 << 8,

    FLAG_TRAP = 1U << 8,
    FLAG_INTERRUPT = 1U << 9,
    FLAG_RESUME = 1U << 16,

    ACTIVE = 0,
    HALTED = 1,
    SHUT_DOWN = 2,

    BLOCKED_BY_MOV_SS = 2,
    BLOCKED_BY_NMI = 8,

    PENDING_BREAKPOINT_0 = 1U << 0,
    PENDING_ENABLED = 1U << 12,
    PENDING_STEP = 1U << 14,

    APIC_IDENTITY = 0x20 / 4,
    APIC_EOI = 0xB0 / 4,
    APIC_SPURIOUS = 0xF0 / 4,
    APIC_COMMAND = 0x300 / 4,
    APIC_COMMAND_HIGH = 0x310 / 4,
    APIC_TIMER = 0x320 / 4,
    APIC_TIMER_COUNT = 0x380 / 4,
    APIC_TIMER_DIVIDE = 0x3E0 / 4,
    APIC_MASKED = 0x10000,
    APIC_PERIODIC = 0x20000,
    APIC_TO_ITSELF = 1U << 18,
    APIC_NMI = 4U << 8,

    TICK = 0x40,
    OTHER = 0x41,
    VIRTUAL = 0x50,

    // In counts of the APIC's timer, and in those of the processor's, which is far behind it.
    SOON = 1000,
    LATE = 0x1000000,
};

static UINT8* g_table;
static UINT8* g_virtual_apic;
static UINT8* g_unblock;

static VOID begin_timer(UINT32 count)
{
    LOCAL_APIC[APIC_TIMER] = TICK;
    LOCAL_APIC[APIC_TIMER_COUNT] = count;
}

static VOID interrupt_itself(UINT32 vector)
{
    LOCAL_APIC[APIC_COMMAND] = APIC_TO_ITSELF | vector;
}

static VOID end_interrupt(VOID)
{
    LOCAL_APIC[APIC_EOI] = 0;
}

static VOID send_nmi(VOID)
{
    LOCAL_APIC[APIC_COMMAND_HIGH] = LOCAL_APIC[APIC_IDENTITY];
    LOCAL_APIC[APIC_COMMAND] = APIC_NMI;
}

static VOID waiting_guest(
    VMX_HOST* host,
    const UINT8* code,
    UINTN size,
    UINT32 pin,
    UINT32 processor,
    UINT32 processor_2
)
{
    new_guest(host, code, size, pin, processor, processor_2, pin & PIN_INTERRUPTS ? EXIT_ACKNOWLEDGE : 0);
    handle_with_calls(host, g_table);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)g_virtual_apic);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, LATE);
}

// Where the guest was when the event came that it handles.
static UINT64 interrupted_at(const VMX_HOST* host)
{
    return *(UINT64*)field(VMCS_GUEST_RSP) - (UINT64)host->guest;
}

static BOOLEAN is_at(const VMX_HOST* host, UINT64 offset, UINT64 activity)
{
    return field(VMCS_GUEST_RIP) == (UINT64)host->guest + offset && field(VMCS_GUEST_ACTIVITY) == activity;
}

// hlt; vmcall
static const UINT8 g_halts[] = {0xF4, 0x0F, 0x01, 0xC1};

// nop; nop; vmcall
static const UINT8 g_runs[] = {0x90, 0x90, 0x0F, 0x01, 0xC1};

static VOID check_halted(VMX_HOST* host)
{
    waiting_guest(host, g_halts, sizeof(g_halts), PIN_INTERRUPTS | PIN_TIMER, 0, 0);
    begin_timer(SOON);

    BOOLEAN right = enter_guest(host) == REASON_INTERRUPT && field(VMCS_EXIT_INTERRUPTION) == (VALID | TICK)
        && is_at(host, 1, HALTED);

    end_interrupt();

    // Entered again as it was left, it is halted still.
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, SOON);
    right = right && enter_guest(host) == REASON_PREEMPTION_TIMER && is_at(host, 1, HALTED);

    check(
        right,
        L"HLT of a guest halts it where its host has not asked for it, and the machine's interrupt and the preemption "
        L"timer take the processor out of the halted guest"
    );

    waiting_guest(host, g_halts, sizeof(g_halts), PIN_TIMER, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    begin_timer(SOON);

    right = is_handling(host, enter_guest(host), TICK) && interrupted_at(host) == 1
        && field(VMCS_GUEST_ACTIVITY) == ACTIVE;

    end_interrupt();

    // One that takes no interrupts sleeps on.
    waiting_guest(host, g_halts, sizeof(g_halts), PIN_TIMER, 0, 0);
    begin_timer(SOON);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, SOON * 100);
    right = right && enter_guest(host) == REASON_PREEMPTION_TIMER && is_at(host, 1, HALTED);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, LATE);
    right = right && is_handling(host, enter_guest(host), TICK) && interrupted_at(host) == 1;
    end_interrupt();

    check(
        right,
        L"an interrupt the guest takes itself wakes it for its handler, behind the HLT, and one it has masked does not"
    );

    waiting_guest(host, g_runs, sizeof(g_runs), 0, 0, 0);

    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, HALTED);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | OTHER);

    right = is_handling(host, enter_guest(host), OTHER) && interrupted_at(host) == 0
        && field(VMCS_GUEST_ACTIVITY) == ACTIVE;

    // The same from the virtual APIC.
    g_system->BootServices->SetMem(g_virtual_apic, 0x1000, 0);
    waiting_guest(host, g_runs, sizeof(g_runs), PIN_INTERRUPTS, PROCESSOR_TPR_SHADOW, SECONDARY_VIRTUAL_INTERRUPTS);

    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, HALTED);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPT_STATUS, VIRTUAL);

    right = right && is_handling(host, enter_guest(host), VIRTUAL) && interrupted_at(host) == 0
        && field(VMCS_GUEST_INTERRUPT_STATUS) == VIRTUAL << 8 && field(VMCS_GUEST_ACTIVITY) == ACTIVE;

    check(right, L"a guest that is entered halted is woken by the event of the entry and by a virtual interrupt");
}

static VOID check_non_maskable(VMX_HOST* host)
{
    // mov dword [rax], 0x400; nop; nop; vmcall
    static const UINT8 sends[] = {0xC7, 0x00, 0x00, 0x04, 0x00, 0x00, 0x90, 0x90, 0x0F, 0x01, 0xC1};

    LOCAL_APIC[APIC_COMMAND_HIGH] = LOCAL_APIC[APIC_IDENTITY];
    waiting_guest(host, sends, sizeof(sends), PIN_NMIS, 0, 0);
    host->state[0] = (UINT64)(LOCAL_APIC + APIC_COMMAND);

    BOOLEAN right = enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == NMI_INTERCEPT;

    // From here on the host handles that one, so that the next waits for the guest it is to meet.
    send_nmi();
    waiting_guest(host, g_halts, sizeof(g_halts), PIN_NMIS, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, HALTED);

    right = right && enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == NMI_INTERCEPT
        && is_at(host, 0, HALTED);

    send_nmi();
    waiting_guest(host, g_halts, sizeof(g_halts), PIN_NMIS, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, SHUT_DOWN);

    right = right && enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == NMI_INTERCEPT
        && is_at(host, 0, SHUT_DOWN);

    send_nmi();
    waiting_guest(host, g_halts, sizeof(g_halts), 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, SHUT_DOWN);

    right = right && is_handling(host, enter_guest(host), 2) && field(VMCS_GUEST_ACTIVITY) == ACTIVE
        && field(VMCS_GUEST_INTERRUPTIBILITY) == BLOCKED_BY_NMI;

    ((VOID(EFIAPI*)(void))g_unblock)();

    check(
        right,
        L"a non-maskable interrupt takes the processor out of a guest that is halted or shut down, or wakes the guest "
        L"for its handler"
    );
}

static VOID check_shut_down(VMX_HOST* host)
{
    waiting_guest(
        host,
        g_halts,
        sizeof(g_halts),
        PIN_INTERRUPTS | PIN_TIMER,
        PROCESSOR_INTERRUPT_WINDOW | PROCESSOR_MONITOR_TRAP,
        0
    );

    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, SHUT_DOWN);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, SOON);

    interrupt_itself(TICK);

    BOOLEAN right = enter_guest(host) == REASON_PREEMPTION_TIMER && is_at(host, 0, SHUT_DOWN);

    // The interrupt waited, for a guest that runs or for its host.
    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, ACTIVE);

    __vmx_vmwrite(
        VMCS_PROCESSOR, field(VMCS_PROCESSOR) & ~(UINT64)(PROCESSOR_INTERRUPT_WINDOW | PROCESSOR_MONITOR_TRAP)
    );

    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, LATE);

    right = right && enter_guest(host) == REASON_INTERRUPT && field(VMCS_EXIT_INTERRUPTION) == (VALID | TICK)
        && is_at(host, 0, ACTIVE);

    end_interrupt();

    check(
        right,
        L"a guest that is shut down is left by the preemption timer, and not for an interrupt, its window or the "
        L"monitor trap flag"
    );
}

static VOID check_order(VMX_HOST* host)
{
    waiting_guest(
        host,
        g_runs,
        sizeof(g_runs),
        PIN_INTERRUPTS | PIN_NMIS | PIN_VIRTUAL_NMIS | PIN_TIMER,
        PROCESSOR_NMI_WINDOW | PROCESSOR_INTERRUPT_WINDOW,
        0
    );

    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_STEP);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, 0);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | KIND_MONITOR_TRAP);

    interrupt_itself(TICK);

    BOOLEAN right = enter_guest(host) == REASON_MONITOR_TRAP && field(VMCS_GUEST_PENDING_DEBUG) == PENDING_STEP
        && is_at(host, 0, ACTIVE);

    right = right && enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == TRAP_EXCEPTION
        && field(VMCS_EXIT_QUALIFICATION) == PENDING_STEP && field(VMCS_GUEST_PENDING_DEBUG) == 0;

    right = right && enter_guest(host) == REASON_PREEMPTION_TIMER;
    __vmx_vmwrite(VMCS_PIN, field(VMCS_PIN) & ~(UINT64)PIN_TIMER);
    right = right && enter_guest(host) == REASON_NMI_WINDOW;
    __vmx_vmwrite(VMCS_PROCESSOR, field(VMCS_PROCESSOR) & ~(UINT64)PROCESSOR_NMI_WINDOW);
    right = right && enter_guest(host) == REASON_INTERRUPT_WINDOW;
    __vmx_vmwrite(VMCS_PROCESSOR, field(VMCS_PROCESSOR) & ~(UINT64)PROCESSOR_INTERRUPT_WINDOW);

    right = right && enter_guest(host) == REASON_INTERRUPT && field(VMCS_EXIT_INTERRUPTION) == (VALID | TICK)
        && is_at(host, 0, ACTIVE);

    end_interrupt();

    check(
        right,
        L"of what comes at once the monitor trap flag is first, then a debug exception that waited, the preemption "
        L"timer, the window for an NMI, that for an interrupt, and the interrupt"
    );

    // sti; nop; vmcall
    static const UINT8 lets_in[] = {0xFB, 0x90, 0x0F, 0x01, 0xC1};
    waiting_guest(host, lets_in, sizeof(lets_in), 0, PROCESSOR_INTERRUPT_WINDOW, 0);
    right = enter_guest(host) == REASON_INTERRUPT_WINDOW && is_at(host, 2, ACTIVE);
    waiting_guest(host, g_runs, sizeof(g_runs), 0, PROCESSOR_INTERRUPT_WINDOW, 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, BLOCKED_BY_MOV_SS);
    right = right && enter_guest(host) == REASON_INTERRUPT_WINDOW && is_at(host, 1, ACTIVE);
    waiting_guest(host, g_runs, sizeof(g_runs), 0, PROCESSOR_INTERRUPT_WINDOW, 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, HALTED);
    right = right && enter_guest(host) == REASON_INTERRUPT_WINDOW && is_at(host, 0, HALTED);
    waiting_guest(host, g_runs, sizeof(g_runs), PIN_NMIS | PIN_VIRTUAL_NMIS, PROCESSOR_NMI_WINDOW, 0);
    __vmx_vmwrite(VMCS_GUEST_ACTIVITY, SHUT_DOWN);
    right = right && enter_guest(host) == REASON_NMI_WINDOW && is_at(host, 0, SHUT_DOWN);

    check(
        right,
        L"a window opens one instruction behind STI and MOV SS, that for interrupts in a halted guest and that for "
        L"NMIs in one that is shut down as well"
    );
}

static VOID check_monitor_trap(VMX_HOST* host)
{
    waiting_guest(host, g_runs, sizeof(g_runs), 0, PROCESSOR_MONITOR_TRAP, 0);

    BOOLEAN right = enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, 1, ACTIVE)
        && enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, 2, ACTIVE) && enter_guest(host) == REASON_VMCALL;

    waiting_guest(host, g_halts, sizeof(g_halts), 0, PROCESSOR_MONITOR_TRAP, 0);
    right = right && enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, 1, HALTED);

    // mov ecx, 3; lea rdi, [rsp - 0x100]; rep stosb; vmcall
    static const UINT8 fills[] = {
        0xB9, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8D, 0xBC, 0x24, 0x00, 0xFF, 0xFF, 0xFF, 0xF3, 0xAA, 0x0F, 0x01, 0xC1
    };

    static const UINT64 places[] = {5, 13, 13, 13, 15};

    waiting_guest(host, fills, sizeof(fills), 0, PROCESSOR_MONITOR_TRAP, 0);

    for (UINTN i = 0; i < sizeof(places) / sizeof(places[0]); ++i)
    {
        right = right && enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, places[i], ACTIVE);
    }

    check(
        right,
        L"the monitor trap flag gives a guest one instruction, of a repeated one one round, and leaves it halted "
        L"behind a HLT"
    );

    // int 0x41; ud2
    static const UINT8 interrupts[] = {0xCD, OTHER};
    static const UINT8 invalid[] = {0x0F, 0x0B};

    waiting_guest(host, interrupts, sizeof(interrupts), 0, PROCESSOR_MONITOR_TRAP, 0);

    right = enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, HANDLERS + OTHER * HANDLER_SIZE, ACTIVE)
        && interrupted_at(host) == 2;

    waiting_guest(host, invalid, sizeof(invalid), 0, PROCESSOR_MONITOR_TRAP, 0);

    right = right && enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, HANDLERS + 6 * HANDLER_SIZE, ACTIVE)
        && interrupted_at(host) == 0;

    waiting_guest(host, g_runs, sizeof(g_runs), 0, PROCESSOR_MONITOR_TRAP, 0);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | KIND_NMI | 2);

    right = right && enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, HANDLERS + 2 * HANDLER_SIZE, ACTIVE)
        && interrupted_at(host) == 0;

    waiting_guest(host, g_runs, sizeof(g_runs), 0, PROCESSOR_MONITOR_TRAP, 0);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_STEP);

    right = right && enter_guest(host) == REASON_MONITOR_TRAP && is_at(host, HANDLERS + 1 * HANDLER_SIZE, ACTIVE)
        && interrupted_at(host) == 0;

    check(
        right,
        L"and where the first thing is an interrupt or an exception, of the guest's or of the entry, it leaves the "
        L"guest at the first instruction of the handler"
    );
}

static VOID repeating_guest(VMX_HOST* host, UINT32 pin, UINT64 rounds)
{
    // rep lodsb; vmcall
    static const UINT8 reads[] = {0xF3, 0xAC, 0x0F, 0x01, 0xC1};
    waiting_guest(host, reads, sizeof(reads), pin, 0, 0);
    host->state[STATE_RCX] = rounds;
    host->state[STATE_RSI] = 0x100000;
}

// What comes between two rounds of a repeated string instruction finds the resume flag set, so that a breakpoint on the
// instruction is met once, however often it is interrupted (volume 3B, 17.3.1.1).
static VOID check_repeated_string(VMX_HOST* host)
{
    enum
    {
        MANY = 0x10000000,
        BREAKPOINT_0 = 0x402,
    };

    repeating_guest(host, PIN_INTERRUPTS, MANY);
    begin_timer(SOON);

    BOOLEAN right = enter_guest(host) == REASON_INTERRUPT && is_at(host, 0, ACTIVE) && host->state[STATE_RCX] < MANY
        && host->state[STATE_RCX] != 0 && (field(VMCS_GUEST_RFLAGS) & FLAG_RESUME) != 0;

    end_interrupt();
    repeating_guest(host, 0, MANY);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    begin_timer(SOON);

    right = right && is_handling(host, enter_guest(host), TICK) && interrupted_at(host) == 0
        && host->state[STATE_RCX] < MANY && host->state[STATE_RCX] != 0
        && (((UINT64*)field(VMCS_GUEST_RSP))[2] & FLAG_RESUME) != 0;

    end_interrupt();

    check(
        right,
        L"an interrupt between two rounds of a repeated string instruction has the resume flag set in what is saved, "
        L"by an exit and on the stack of the guest's handler"
    );

    // Two steps: behind a round that is not the last, and behind the last.
    repeating_guest(host, 0, 2);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_TRAP);

    right = enter_guest(host) == REASON_EXCEPTION && is_at(host, 0, ACTIVE)
        && field(VMCS_GUEST_RFLAGS) == (2 | FLAG_TRAP | FLAG_RESUME);

    right = right && enter_guest(host) == REASON_EXCEPTION && is_at(host, 2, ACTIVE)
        && field(VMCS_GUEST_RFLAGS) == (2 | FLAG_TRAP);

    repeating_guest(host, PIN_INTERRUPTS, MANY);

    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_DEBUG);
    __vmx_vmwrite(VMCS_GUEST_DR7, BREAKPOINT_0);

    __writedr(0, (UINT64)host->guest);

    right = right && enter_guest(host) == REASON_EXCEPTION && is_at(host, 0, ACTIVE) && host->state[STATE_RCX] == MANY
        && (field(VMCS_GUEST_RFLAGS) & FLAG_RESUME) == 0;

    __vmx_vmwrite(VMCS_GUEST_RFLAGS, field(VMCS_GUEST_RFLAGS) | FLAG_RESUME);
    begin_timer(SOON);
    right = right && enter_guest(host) == REASON_INTERRUPT && host->state[STATE_RCX] < MANY;
    end_interrupt();
    host->state[STATE_RCX] = 2;
    right = right && enter_guest(host) == REASON_VMCALL && is_at(host, 2, ACTIVE);
    __writedr(0, 0);

    check(
        right,
        L"so has a step behind any round but the last, and a breakpoint on the instruction is met once, although an "
        L"interrupt comes between its rounds"
    );
}

static VOID check_pending_debug(VMX_HOST* host)
{
    const UINT64 status = __readdr(6);

    waiting_guest(host, g_runs, sizeof(g_runs), 0, 0, 0);

    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, BLOCKED_BY_MOV_SS);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_ENABLED | PENDING_BREAKPOINT_0);

    BOOLEAN right = enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == TRAP_EXCEPTION
        && field(VMCS_EXIT_QUALIFICATION) == PENDING_BREAKPOINT_0 && is_at(host, 1, ACTIVE) && __readdr(6) == status;

    // vmcall, behind the MOV to SS still
    static const UINT8 calls[] = {0x0F, 0x01, 0xC1};
    waiting_guest(host, calls, sizeof(calls), 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, BLOCKED_BY_MOV_SS);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_ENABLED | PENDING_BREAKPOINT_0);

    right = right && enter_guest(host) == REASON_VMCALL && is_at(host, 0, ACTIVE)
        && field(VMCS_GUEST_PENDING_DEBUG) == (PENDING_ENABLED | PENDING_BREAKPOINT_0)
        && field(VMCS_GUEST_INTERRUPTIBILITY) == BLOCKED_BY_MOV_SS;

    check(
        right,
        L"a debug exception that waits behind a MOV to SS comes one instruction later, and is saved as waiting by an "
        L"exit before that"
    );

    waiting_guest(host, g_runs, sizeof(g_runs), 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_ENABLED | PENDING_BREAKPOINT_0);

    right = is_handling(host, enter_guest(host), 1) && interrupted_at(host) == 0
        && (__readdr(6) & 0xF) == PENDING_BREAKPOINT_0;

    __writedr(6, status);

    // An event of the entry drops what waits, and so does a guest without anything enabled.
    waiting_guest(host, g_runs, sizeof(g_runs), 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_STEP);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | KIND_NMI | 2);
    right = right && is_handling(host, enter_guest(host), 2) && field(VMCS_GUEST_PENDING_DEBUG) == 0;
    waiting_guest(host, g_runs, sizeof(g_runs), 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_PENDING_DEBUG, PENDING_BREAKPOINT_0);
    right = right && enter_guest(host) == REASON_VMCALL && is_at(host, 2, ACTIVE);

    // hlt with the trap flag
    waiting_guest(host, g_halts, sizeof(g_halts), 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_TRAP);

    right = right && enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_QUALIFICATION) == PENDING_STEP
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 1;

    check(
        right,
        L"the guest takes one that is its own with DR6 saying which, loses it to an event of the entry, and a step "
        L"over HLT wakes it"
    );
}

// A guest with a breakpoint on the accesses to a word, which its RCX leads to.
static VOID watching_guest(VMX_HOST* host, const UINT8* code, UINTN size, const UINT16* word)
{
    enum
    {
        ACCESS_OF_TWO_BYTES = 0x70402,
    };

    waiting_guest(host, code, size, 0, 0, 0);

    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_DEBUG);
    __vmx_vmwrite(VMCS_GUEST_DR7, ACCESS_OF_TWO_BYTES);

    host->state[STATE_RCX] = (UINT64)word;
    __writedr(0, (UINT64)word);
}

static VOID check_data_breakpoint(VMX_HOST* host)
{
    // mov ax, [rcx]; vmcall
    static const UINT8 reads[] = {0x66, 0x8B, 0x01, 0x0F, 0x01, 0xC1};

    // mov ss, [rcx]; vmcall
    static const UINT8 loads[] = {0x8E, 0x11, 0x0F, 0x01, 0xC1};

    static const UINT16 no_selector = 0;
    const UINT64 status = __readdr(6);

    watching_guest(host, reads, sizeof(reads), &no_selector);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);

    BOOLEAN right = enter_guest(host) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == TRAP_EXCEPTION
        && field(VMCS_EXIT_QUALIFICATION) == PENDING_BREAKPOINT_0 && is_at(host, 3, ACTIVE) && __readdr(6) == status
        && field(VMCS_GUEST_PENDING_DEBUG) == 0;

    watching_guest(host, reads, sizeof(reads), &no_selector);

    right = right && is_handling(host, enter_guest(host), 1) && interrupted_at(host) == 3
        && (__readdr(6) & 0xF) == PENDING_BREAKPOINT_0;

    __writedr(6, status);
    watching_guest(host, loads, sizeof(loads), &no_selector);

    right = right && enter_guest(host) == REASON_VMCALL && is_at(host, 2, ACTIVE)
        && field(VMCS_GUEST_PENDING_DEBUG) == (PENDING_ENABLED | PENDING_BREAKPOINT_0)
        && field(VMCS_GUEST_INTERRUPTIBILITY) == BLOCKED_BY_MOV_SS;

    __writedr(0, 0);

    check(
        right,
        L"a breakpoint on data is an exit or the guest's exception behind the instruction, and one that a MOV to SS "
        L"has met is saved as waiting by the exit of the next"
    );
}

static VOID check_end_of_nmi(VMX_HOST* host)
{
    enum
    {
        UNBLOCKED_BY_IRET = 1U << 12,
        PAGE_FAULT = KIND_EXCEPTION | 14,
    };

    // iretq, from a stack that is not there
    static const UINT8 returns[] = {0x48, 0xCF};
    BOOLEAN right = TRUE;

    for (UINTN blocked = 0; blocked < 2; ++blocked)
    {
        for (UINTN virtual_nmis = 0; virtual_nmis < 2; ++virtual_nmis)
        {
            waiting_guest(host, returns, sizeof(returns), virtual_nmis ? PIN_NMIS | PIN_VIRTUAL_NMIS : 0, 0, 0);

            __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 14);
            __vmx_vmwrite(VMCS_GUEST_RSP, 0x100000000000ULL);
            __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, blocked ? BLOCKED_BY_NMI : 0);

            right = right && enter_guest(host) == REASON_EXCEPTION
                && (UINT32)field(VMCS_EXIT_INTERRUPTION)
                    == (VALID | ERROR_CODE | PAGE_FAULT | (blocked ? UNBLOCKED_BY_IRET : 0))
                && field(VMCS_GUEST_INTERRUPTIBILITY) == 0;
        }
    }

    check(
        right,
        L"IRET ends the blocking of NMIs, of the guest or of the processor, also where it faults, and the exit for the "
        L"fault says that there was one"
    );
}

static VOID check_threshold(VMX_HOST* host)
{
    enum
    {
        TASK_PRIORITY = 0x80,
    };

    g_system->BootServices->SetMem(g_virtual_apic, 0x1000, 0);
    g_virtual_apic[TASK_PRIORITY] = 0x20;

    BOOLEAN right = TRUE;

    for (UINT64 threshold = 2; threshold < 4; ++threshold)
    {
        waiting_guest(host, g_runs, sizeof(g_runs), 0, PROCESSOR_TPR_SHADOW, SECONDARY_APIC_ACCESSES);
        __vmx_vmwrite(VMCS_APIC_ACCESS, (UINT64)g_virtual_apic);
        __vmx_vmwrite(VMCS_TPR_THRESHOLD, threshold);

        const UINT32 reason = enter_guest(host);

        right = right
            && (threshold == 2 ? reason == REASON_VMCALL
                               : reason == REASON_TPR_BELOW_THRESHOLD && is_at(host, 0, ACTIVE));
    }

    check(
        right, L"a guest that is entered with a task priority below the threshold is left before its first instruction"
    );
}

// A handler that cannot begin: the exception comes for ever, with interrupts off and the stack of the task state
// segment, and no instruction of the guest is ever run.
static VOID check_faults_for_ever(VMX_HOST* host)
{
    enum
    {
        FIRST_STACK = 0x24,
        BREAKPOINT = 0x401,
        // What an exception pushes: from the end of the stack to the address it came at.
        PUSHED_PLACE = 5,
    };

    const UINT64 nowhere = 0x7000000000ULL;
    const UINT64 places[] = {nowhere, (UINT64)host->guest + HANDLERS + HANDLER_SIZE};
    const UINT8 vectors[] = {14, 1};
    UINT64* first_stack = (UINT64*)(host->task_base + FIRST_STACK);
    UINT64* stack = (UINT64*)(host->guest + 0xF00);

    *first_stack = (UINT64)stack;
    __writedr(0, places[1]);

    // The timer goes from here on, and its first interrupt is that of a guest that waits.
    waiting_guest(host, g_halts, sizeof(g_halts), PIN_INTERRUPTS, 0, 0);
    LOCAL_APIC[APIC_TIMER] = APIC_PERIODIC | TICK;
    LOCAL_APIC[APIC_TIMER_COUNT] = SOON * 100;

    BOOLEAN right = enter_guest(host) == REASON_INTERRUPT;

    end_interrupt();

    for (UINTN i = 0; i < 2; ++i)
    {
        waiting_guest(host, g_runs, sizeof(g_runs), PIN_INTERRUPTS, 0, 0);
        __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_DEBUG);
        set_gate(g_table, 14, (const UINT8*)nowhere, host->code_segment);
        g_table[vectors[i] * 16 + 4] = 1;
        __vmx_vmwrite(VMCS_GUEST_RIP, places[i]);
        __vmx_vmwrite(VMCS_GUEST_DR7, vectors[i] == 1 ? BREAKPOINT : 0x400);
        stack[-PUSHED_PLACE] = 0;

        right = right && enter_guest(host) == REASON_INTERRUPT && field(VMCS_EXIT_INTERRUPTION) == (VALID | TICK)
            && field(VMCS_GUEST_RIP) == places[i] && stack[-PUSHED_PLACE] == places[i];

        end_interrupt();
        g_table[vectors[i] * 16 + 4] = 0;
    }

    LOCAL_APIC[APIC_TIMER] = APIC_MASKED;
    LOCAL_APIC[APIC_TIMER_COUNT] = 0;
    __writedr(0, 0);
    *first_stack = 0;

    check(
        right,
        L"an interrupt of the machine takes the processor out of a guest whose handler for a fault is a page that is "
        L"not there, or begins with a breakpoint"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    // mov rax, rsp; push ss, rax, the flags, cs and the address of ret; iretq; ret
    static const UINT8 unblock[] = {0x48, 0x8B, 0xC4, 0x8C, 0xD1, 0x51, 0x50, 0x9C, 0x8C, 0xC9, 0x51,
                                    0x48, 0x8D, 0x0D, 0x03, 0x00, 0x00, 0x00, 0x51, 0x48, 0xCF, 0xC3};

    (VOID) image;
    (VOID) loaded;

    VMX_HOST host;
    EFI_PHYSICAL_ADDRESS pages = 0;

    if (!vmx_is_there() || !start_vmx(&host))
    {
        return;
    }

    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 3, &pages);
    g_system->BootServices->SetMem((VOID*)pages, 3 * 0x1000, 0);
    g_table = (UINT8*)pages;
    g_virtual_apic = g_table + 0x1000;
    g_unblock = g_table + 0x2000;
    g_system->BootServices->CopyMem(g_unblock, (VOID*)unblock, sizeof(unblock));

    const UINT32 spurious = LOCAL_APIC[APIC_SPURIOUS];

    _disable();
    LOCAL_APIC[APIC_SPURIOUS] = 0x1FF;
    LOCAL_APIC[APIC_TIMER_DIVIDE] = 0xB;

    check_halted(&host);
    check_non_maskable(&host);
    check_shut_down(&host);
    check_order(&host);
    check_monitor_trap(&host);
    check_repeated_string(&host);
    check_pending_debug(&host);
    check_data_breakpoint(&host);
    check_end_of_nmi(&host);
    check_threshold(&host);
    check_faults_for_ever(&host);

    LOCAL_APIC[APIC_TIMER] = APIC_MASKED;
    LOCAL_APIC[APIC_SPURIOUS] = spurious;
    _enable();
    stop_vmx(&host);
    g_system->BootServices->FreePages(pages, 3);
}
