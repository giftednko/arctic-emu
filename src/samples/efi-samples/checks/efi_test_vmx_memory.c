#include "efi_vmx.h"

// The memory of a guest behind the extended page tables: what an access without a right to it says, entries that mean
// nothing, the log of modified pages, the exception a guest has instead of an exit, execute rights by the guest's mode,
// PAE paging and the page of the APIC (Intel 64 and IA-32 Architectures Software Developer's Manual, volume 3, sections
// 25.5.5 to 25.5.7, 27.2.1, 28.2 and 29.4).

// The pages of the checks, which lie in 2 megabytes that both maps have in pages of 4 kilobytes.
enum
{
    // The extended page tables, another set of them, and the guest's own, each with its four levels.
    PAGE_EXTENDED = 0,
    PAGE_OTHER = 4,
    PAGE_OWN = 8,
    MAP_PAGES = 4,

    PAGE_INTERRUPTS = 12,
    PAGE_LIST,
    PAGE_LOG,
    PAGE_INFORMATION,
    PAGE_CODE,
    PAGE_PAE_POINTERS,
    PAGE_PAE_DIRECTORIES,
    PAGE_TARGET = PAGE_PAE_DIRECTORIES + 4,
    PAGE_NEXT,
    PAGE_VIRTUAL_APIC,
    BLOCK_PAGES,

    LEVEL_POINTERS = 1,
    LEVEL_DIRECTORY = 2,
    LEVEL_TABLE = 3,
};

// The entries of the extended page tables and the qualification of an exit for them.
#define SUPPRESS_EXCEPTION (1ULL << 63)
#define NO_EXECUTE         (1ULL << 63)
#define FRAME              0x000FFFFFFFFFF000ULL
#define EFER               0xC0000080U

enum
{
    READ = 1 << 0,
    WRITE = 1 << 1,
    EXECUTE = 1 << 2,
    ACCESS_RIGHTS = READ | WRITE | EXECUTE,
    WRITE_BACK = 6 << 3,
    LARGE = 1 << 7,
    ACCESSED = 1 << 8,
    DIRTY = 1 << 9,
    USER_EXECUTE = 1 << 10,
    EXTENDED_TABLE = ACCESS_RIGHTS | USER_EXECUTE | ACCESSED,
    EXTENDED_LEAF = EXTENDED_TABLE | WRITE_BACK | DIRTY,

    POINTER_LEVELS = 3 << 3,
    POINTER_FLAGS = 1 << 6,

    RIGHTS_SHIFT = 3,
    HAD_USER_EXECUTE = 1 << 6,
    HAS_LINEAR = 1 << 7,
    OF_TRANSLATION = 1 << 8,
    LINEAR_USER = 1 << 9,
    LINEAR_WRITABLE = 1 << 10,
    LINEAR_NO_EXECUTE = 1 << 11,
    UNBLOCKED_BY_IRET = 1 << 12,

    CAPABILITY_ADVANCED = 1 << 22,

    // The guest's own entries.
    PRESENT = 1 << 0,
    WRITABLE = 1 << 1,
    USER = 1 << 2,
    OWN_TABLE = PRESENT | WRITABLE | USER | (1 << 5),
    OWN_LEAF = OWN_TABLE | (1 << 6),

    LOG_ENTRIES = 512,
    LOG_FULL = 0xFFFF,

    VECTOR_GENERAL = 13,
    VECTOR_VIRTUALIZATION = 20,
    SOME_INTERRUPT = 0x41,
    BLOCKED_BY_NMI = 8,
    RING_3 = 3,
};

// What the processor writes for the guest that has an exception instead of an exit.
typedef struct
{
    UINT32 reason;
    UINT32 busy;
    UINT64 qualification;
    UINT64 linear;
    UINT64 physical;
    UINT16 pointer_index;
} VIOLATION_INFORMATION;

// mov rax, [rcx]; vmcall
static const UINT8 g_reads[] = {0x48, 0x8B, 0x01, 0x0F, 0x01, 0xC1};

// mov [rcx], rax; vmcall
static const UINT8 g_writes[] = {0x48, 0x89, 0x01, 0x0F, 0x01, 0xC1};

// add [rcx], rax; vmcall
static const UINT8 g_changes[] = {0x48, 0x01, 0x01, 0x0F, 0x01, 0xC1};

// jmp rcx
static const UINT8 g_jumps[] = {0xFF, 0xE1};

// vmcall
static const UINT8 g_calls[] = {0x0F, 0x01, 0xC1};

static UINT8* g_block;

static UINT64 (*g_invept)(UINT64 type, const UINT64* descriptor);

static UINT8* page_at(UINTN index)
{
    return g_block + index * 0x1000;
}

static UINT64* level_of(UINTN map, UINTN level)
{
    return (UINT64*)page_at(map + level);
}

static UINT64* entry_of(UINTN map, UINTN page)
{
    return &level_of(map, LEVEL_TABLE)[((UINT64)page_at(page) >> 12) & 511];
}

// 512 gigabytes at their own addresses.
static VOID make_map(UINTN map, UINT64 table, UINT64 leaf)
{
    const UINT64 block = (UINT64)g_block;
    const UINT64 gigabyte = block & ~((1ULL << 30) - 1);
    const UINT64 region = block & ~((1ULL << 21) - 1);

    for (UINT64 i = 0; i < 512; ++i)
    {
        level_of(map, LEVEL_POINTERS)[i] = (i << 30) | leaf | LARGE;
        level_of(map, LEVEL_DIRECTORY)[i] = (gigabyte + (i << 21)) | leaf | LARGE;
        level_of(map, LEVEL_TABLE)[i] = (region + (i << 12)) | leaf;
    }

    level_of(map, 0)[0] = (UINT64)level_of(map, LEVEL_POINTERS) | table;
    level_of(map, LEVEL_POINTERS)[block >> 30] = (UINT64)level_of(map, LEVEL_DIRECTORY) | table;
    level_of(map, LEVEL_DIRECTORY)[(block >> 21) & 511] = (UINT64)level_of(map, LEVEL_TABLE) | table;
}

static UINT64 pointer_to(UINTN map)
{
    return (UINT64)page_at(map) | POINTER_LEVELS | (WRITE_BACK >> 3);
}

static VOID set_rights(UINTN page, UINT64 rights)
{
    UINT64* entry = entry_of(PAGE_EXTENDED, page);
    *entry = (*entry & ~(UINT64)(ACCESS_RIGHTS | USER_EXECUTE)) | rights;
}

static VOID copy(VOID* to, const VOID* from, UINTN size)
{
    g_system->BootServices->CopyMem(to, (VOID*)from, size);
}

// A guest with both maps as new, its RCX at the target.
static VOID memory_guest(VMX_HOST* host, const UINT8* code, UINTN size, UINT32 processor_2)
{
    make_map(PAGE_EXTENDED, EXTENDED_TABLE, EXTENDED_LEAF);
    make_map(PAGE_OWN, OWN_TABLE, OWN_LEAF);
    new_guest(host, code, size, 0, 0, processor_2 | SECONDARY_EPT, 0);
    handle_with_calls(host, page_at(PAGE_INTERRUPTS));

    __vmx_vmwrite(VMCS_EPT_POINTER, pointer_to(PAGE_EXTENDED));
    __vmx_vmwrite(VMCS_GUEST_CR3, (UINT64)page_at(PAGE_OWN));
    __vmx_vmwrite(VMCS_VE_INFORMATION, (UINT64)page_at(PAGE_INFORMATION));
    __vmx_vmwrite(VMCS_PML_ADDRESS, (UINT64)page_at(PAGE_LOG));
    __vmx_vmwrite(VMCS_EPTP_LIST, (UINT64)page_at(PAGE_LIST));
    __vmx_vmwrite(VMCS_VM_FUNCTIONS, 1);

    host->state[STATE_RCX] = (UINT64)page_at(PAGE_TARGET);
    copy(page_at(PAGE_TARGET), g_calls, sizeof(g_calls));
}

static UINT32 run_guest(VMX_HOST* host)
{
    enum
    {
        ALL_CONTEXTS = 2,
    };

    const UINT64 descriptor[2] = {0, 0};
    g_invept(ALL_CONTEXTS, descriptor);

    return enter_guest(host);
}

static UINT64 advanced(UINT64 bits)
{
    return __readmsr(CAPABILITY_EPT) & CAPABILITY_ADVANCED ? bits : 0;
}

static BOOLEAN is_violation(UINT32 reason, UINT64 qualification, UINT64 physical)
{
    return reason == REASON_EPT_VIOLATION && field(VMCS_EXIT_QUALIFICATION) == qualification
        && field(VMCS_GUEST_PHYSICAL) == physical;
}

static VOID check_rights(VMX_HOST* host)
{
    static const struct
    {
        const UINT8* code;
        UINTN size;
        UINT64 needs;
    } accesses[] = {
        {g_reads, sizeof(g_reads), READ},
        {g_writes, sizeof(g_writes), WRITE},
        {g_jumps, sizeof(g_jumps), EXECUTE},
    };

    static const UINT64 rights[] = {0, READ, READ | WRITE, EXECUTE, READ | EXECUTE, ACCESS_RIGHTS};
    const UINT64 target = (UINT64)page_at(PAGE_TARGET);
    BOOLEAN allowed = TRUE;
    BOOLEAN refused = TRUE;

    for (UINTN i = 0; i < sizeof(accesses) / sizeof(accesses[0]); ++i)
    {
        const BOOLEAN jumps = accesses[i].needs == EXECUTE;

        for (UINTN j = 0; j < sizeof(rights) / sizeof(rights[0]); ++j)
        {
            memory_guest(host, accesses[i].code, accesses[i].size, 0);
            set_rights(PAGE_TARGET, rights[j]);

            const UINT32 reason = run_guest(host);
            const UINT64 at = field(VMCS_GUEST_RIP);

            if (rights[j] & accesses[i].needs)
            {
                allowed = allowed && reason == REASON_VMCALL && at == (jumps ? target : (UINT64)host->guest + 3);
                continue;
            }

            const UINT64 qualification = accesses[i].needs | (rights[j] << RIGHTS_SHIFT) | HAS_LINEAR | OF_TRANSLATION
                | advanced(LINEAR_USER | LINEAR_WRITABLE);

            refused = refused && is_violation(reason, qualification, target) && field(VMCS_GUEST_LINEAR) == target
                && at == (jumps ? target : (UINT64)host->guest);
        }
    }

    check(
        allowed,
        L"a guest reads, writes and executes a page where every level of the extended page tables has the right for it"
    );

    check(
        refused, L"without that right the exit says which access it was, which rights the page has, and both addresses"
    );

    memory_guest(host, g_reads, sizeof(g_reads), 0);
    *entry_of(PAGE_OWN, PAGE_TARGET) = (*entry_of(PAGE_OWN, PAGE_TARGET) & ~(UINT64)(WRITABLE | USER)) | NO_EXECUTE;
    set_rights(PAGE_TARGET, 0);

    BOOLEAN right = is_violation(
        run_guest(host), READ | HAS_LINEAR | OF_TRANSLATION | advanced(LINEAR_NO_EXECUTE), target
    );

    // The rights of all levels count together.
    memory_guest(host, g_writes, sizeof(g_writes), 0);
    set_rights(PAGE_TARGET, READ | WRITE);
    level_of(PAGE_EXTENDED, LEVEL_DIRECTORY)[(target >> 21) & 511] &= ~(UINT64)WRITE;

    // The accessed flags of the guest's own tables are set, so that the walk writes nothing there.
    right = right
        && is_violation(
                run_guest(host),
                WRITE | (READ << RIGHTS_SHIFT) | HAS_LINEAR | OF_TRANSLATION | advanced(LINEAR_USER | LINEAR_WRITABLE),
                target
        );

    check(right, L"it says what the guest's own page tables allow, and the rights are those of all levels together");
}

// An instruction that reads and writes its operand comes out for the write, also where the read has no right either.
// Whether the exit names the read too is up to the processor (27.2.1, table 27-7).
static VOID check_changes(VMX_HOST* host)
{
    static const UINT64 rights[] = {0, READ, EXECUTE, READ | EXECUTE};
    const UINT64 target = (UINT64)page_at(PAGE_TARGET);
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < sizeof(rights) / sizeof(rights[0]); ++i)
    {
        memory_guest(host, g_changes, sizeof(g_changes), 0);
        set_rights(PAGE_TARGET, rights[i]);

        const UINT64 qualification = READ | WRITE | (rights[i] << RIGHTS_SHIFT) | HAS_LINEAR | OF_TRANSLATION
            | advanced(LINEAR_USER | LINEAR_WRITABLE);

        right = right && run_guest(host) == REASON_EPT_VIOLATION
            && (field(VMCS_EXIT_QUALIFICATION) | READ) == qualification && field(VMCS_GUEST_PHYSICAL) == target
            && field(VMCS_GUEST_RIP) == (UINT64)host->guest;
    }

    check(right, L"an instruction that reads and writes a page comes out for the write, whatever else has no right");
}

static VOID check_walk(VMX_HOST* host)
{
    const UINT64 own = (UINT64)page_at(PAGE_OWN);

    memory_guest(host, g_calls, sizeof(g_calls), 0);
    set_rights(PAGE_OWN, 0);

    BOOLEAN right = run_guest(host) == REASON_EPT_VIOLATION
        && (field(VMCS_EXIT_QUALIFICATION) & 0x1FF) == (READ | HAS_LINEAR) && field(VMCS_GUEST_PHYSICAL) == own
        && field(VMCS_GUEST_LINEAR) == (UINT64)host->guest;

    // With accessed and dirty flags asked for, the walk is a write there.
    memory_guest(host, g_calls, sizeof(g_calls), 0);
    __vmx_vmwrite(VMCS_EPT_POINTER, pointer_to(PAGE_EXTENDED) | POINTER_FLAGS);
    set_rights(PAGE_OWN, READ);

    right = right && run_guest(host) == REASON_EPT_VIOLATION
        && (field(VMCS_EXIT_QUALIFICATION) & 0x1FF) == (READ | WRITE | (READ << RIGHTS_SHIFT) | HAS_LINEAR)
        && field(VMCS_GUEST_PHYSICAL) == own;

    check(
        right,
        L"a walk through the guest's own page tables that comes to a page without the right for it comes out with the "
        L"address of the entry, and is a write where the accessed flags are asked for"
    );
}

static VOID check_misconfigurations(VMX_HOST* host)
{
    int widths[4];
    __cpuid(widths, 0x80000008);

    const UINT64 beyond = 1ULL << (widths[0] & 0xFF);
    const UINT64 target = (UINT64)page_at(PAGE_TARGET);

    const struct
    {
        UINTN level;
        UINT64 clears;
        UINT64 sets;
    } wrong[] = {
        {LEVEL_TABLE, ACCESS_RIGHTS, WRITE},
        {LEVEL_TABLE, ACCESS_RIGHTS, WRITE | EXECUTE},
        {LEVEL_TABLE, 7 << 3, 2 << 3},
        {LEVEL_TABLE, 7 << 3, 3 << 3},
        {LEVEL_TABLE, 7 << 3, 7 << 3},
        {LEVEL_TABLE, 0, beyond},
        {LEVEL_DIRECTORY, 0, 1 << 3},
        {LEVEL_DIRECTORY, 0, 1 << 6},
        {LEVEL_DIRECTORY, 0, beyond},
        {LEVEL_DIRECTORY, FRAME, LARGE | WRITE_BACK | (1 << 12)},
        {LEVEL_POINTERS, 0, 1 << 5},
        {LEVEL_POINTERS, FRAME, LARGE | WRITE_BACK | (1 << 29)},
        {0, 0, LARGE},
        {0, 0, 1 << 3},
    };

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < sizeof(wrong) / sizeof(wrong[0]); ++i)
    {
        memory_guest(host, g_reads, sizeof(g_reads), 0);

        UINT64* entry = &level_of(PAGE_EXTENDED, wrong[i].level)[(target >> (12 + 9 * (3 - wrong[i].level))) & 511];
        *entry = (*entry & ~wrong[i].clears) | wrong[i].sets;

        // What is above the last level the guest's own page tables come to first.
        const UINT64 first = wrong[i].level == LEVEL_TABLE ? target : (UINT64)page_at(PAGE_OWN);
        const UINT32 reason = run_guest(host);

        right = right && reason == REASON_EPT_MISCONFIGURATION && field(VMCS_GUEST_PHYSICAL) == first;
    }

    check(
        right,
        L"entries that may be written and not read, with a memory type there is none of, or with reserved bits come "
        L"out as what they are"
    );

    memory_guest(host, g_reads, sizeof(g_reads), 0);
    *entry_of(PAGE_EXTENDED, PAGE_TARGET) = beyond | (7 << 3);

    right = is_violation(
        run_guest(host), READ | HAS_LINEAR | OF_TRANSLATION | advanced(LINEAR_USER | LINEAR_WRITABLE), target
    );

    check(right, L"and one that is not there is a violation, whatever else it has");
}

static VOID check_places(VMX_HOST* host)
{
    // nop; nop
    static const UINT8 runs[] = {0x90, 0x90};

    // clflush [rcx]; vmcall
    static const UINT8 flushes[] = {0x0F, 0xAE, 0x39, 0x0F, 0x01, 0xC1};
    const UINT64 next = (UINT64)page_at(PAGE_NEXT);

    memory_guest(host, g_reads, sizeof(g_reads), 0);
    set_rights(PAGE_NEXT, 0);
    host->state[STATE_RCX] = next - 4;

    BOOLEAN right = run_guest(host) == REASON_EPT_VIOLATION && (field(VMCS_GUEST_PHYSICAL) & FRAME) == next
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest;

    memory_guest(host, flushes, sizeof(flushes), 0);
    set_rights(PAGE_TARGET, 0);

    right = right && run_guest(host) == REASON_EPT_VIOLATION
        && (field(VMCS_EXIT_QUALIFICATION) & ACCESS_RIGHTS) == READ;

    // The first two bytes of an instruction with three, then two instructions, then one that ends with the page.
    memory_guest(host, g_jumps, sizeof(g_jumps), 0);
    set_rights(PAGE_NEXT, 0);
    copy((VOID*)(next - 2), g_reads, 2);
    host->state[STATE_RCX] = next - 2;

    right = right && run_guest(host) == REASON_EPT_VIOLATION
        && (field(VMCS_EXIT_QUALIFICATION) & ACCESS_RIGHTS) == EXECUTE && (field(VMCS_GUEST_PHYSICAL) & FRAME) == next
        && field(VMCS_GUEST_RIP) == next - 2;

    memory_guest(host, g_jumps, sizeof(g_jumps), 0);
    set_rights(PAGE_NEXT, 0);
    copy((VOID*)(next - 2), runs, sizeof(runs));
    host->state[STATE_RCX] = next - 2;
    right = right && run_guest(host) == REASON_EPT_VIOLATION && field(VMCS_GUEST_RIP) == next;
    memory_guest(host, g_jumps, sizeof(g_jumps), 0);
    set_rights(PAGE_NEXT, 0);
    copy((VOID*)(next - 3), g_calls, sizeof(g_calls));
    host->state[STATE_RCX] = next - 3;
    right = right && run_guest(host) == REASON_VMCALL && field(VMCS_GUEST_RIP) == next - 3;

    check(
        right,
        L"an access and an instruction that reach into a page without rights come out for that page, and code in front "
        L"of it runs to its last instruction"
    );
}

static VOID check_delivery(VMX_HOST* host)
{
    static const UINT8 interrupts[] = {0xCD, SOME_INTERRUPT};
    static const UINT8 returns[] = {0x48, 0xCF};
    const UINT64 target = (UINT64)page_at(PAGE_TARGET);

    memory_guest(host, interrupts, sizeof(interrupts), 0);
    set_rights(PAGE_TARGET, READ);
    __vmx_vmwrite(VMCS_GUEST_RSP, target + 0x800);

    BOOLEAN right = run_guest(host) == REASON_EPT_VIOLATION
        && (field(VMCS_EXIT_QUALIFICATION) & (ACCESS_RIGHTS | (ACCESS_RIGHTS << RIGHTS_SHIFT)))
            == (WRITE | (READ << RIGHTS_SHIFT))
        && (field(VMCS_GUEST_PHYSICAL) & FRAME) == target && field(VMCS_VECTORING) == (0x80000400U | SOME_INTERRUPT)
        && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 2 && field(VMCS_GUEST_RIP) == (UINT64)host->guest;

    for (UINT64 blocked = 0; blocked < 2; ++blocked)
    {
        memory_guest(host, returns, sizeof(returns), 0);
        set_rights(PAGE_TARGET, 0);
        __vmx_vmwrite(VMCS_GUEST_RSP, target);
        __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, blocked ? BLOCKED_BY_NMI : 0);

        right = right && run_guest(host) == REASON_EPT_VIOLATION && field(VMCS_GUEST_INTERRUPTIBILITY) == 0
            && (field(VMCS_EXIT_QUALIFICATION) & UNBLOCKED_BY_IRET) == (blocked ? UNBLOCKED_BY_IRET : 0);
    }

    check(
        right,
        L"a violation on the way to a handler says what was delivered, and one of IRET that it had ended the blocking "
        L"of NMIs"
    );
}

static VOID check_log(VMX_HOST* host)
{
    // mov [rcx], rax; mov [rdx], rax; vmcall
    static const UINT8 writes[] = {0x48, 0x89, 0x01, 0x48, 0x89, 0x02, 0x0F, 0x01, 0xC1};
    const UINT64 target = (UINT64)page_at(PAGE_TARGET);
    const UINT64 next = (UINT64)page_at(PAGE_NEXT);
    UINT64* log = (UINT64*)page_at(PAGE_LOG);
    BOOLEAN right = TRUE;
    BOOLEAN full = TRUE;

    static const struct
    {
        UINT64 index;
        UINT64 after;
        BOOLEAN fits;
    } cases[] = {{LOG_ENTRIES - 1, LOG_ENTRIES - 3, TRUE}, {0, LOG_FULL, FALSE}, {LOG_ENTRIES, LOG_ENTRIES, FALSE}};

    for (UINTN i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        memory_guest(host, writes, sizeof(writes), SECONDARY_LOG);
        __vmx_vmwrite(VMCS_EPT_POINTER, pointer_to(PAGE_EXTENDED) | POINTER_FLAGS);
        g_system->BootServices->SetMem(log, 0x1000, 0);
        *entry_of(PAGE_EXTENDED, PAGE_TARGET) &= ~(UINT64)DIRTY;
        *entry_of(PAGE_EXTENDED, PAGE_NEXT) &= ~(UINT64)DIRTY;
        __vmx_vmwrite(VMCS_PML_INDEX, cases[i].index);
        host->state[STATE_RCX] = target + 0x128;
        host->state[STATE_RDX] = next + 8;

        const UINT32 reason = run_guest(host);
        const BOOLEAN index = field(VMCS_PML_INDEX) == cases[i].after;

        if (cases[i].fits)
        {
            right = right && reason == REASON_VMCALL && index && log[LOG_ENTRIES - 1] == target
                && log[LOG_ENTRIES - 2] == next && log[LOG_ENTRIES - 3] == 0
                && (*entry_of(PAGE_EXTENDED, PAGE_NEXT) & DIRTY) != 0;

            // What is dirty is not logged again.
            __vmx_vmwrite(VMCS_GUEST_RIP, (UINT64)host->guest);
            right = right && enter_guest(host) == REASON_VMCALL && field(VMCS_PML_INDEX) == cases[i].after;

            continue;
        }

        const UINTN stopped = cases[i].index == 0 ? PAGE_NEXT : PAGE_TARGET;

        full = full && reason == REASON_LOG_FULL && index && field(VMCS_EXIT_QUALIFICATION) == 0
            && field(VMCS_GUEST_RIP) == (UINT64)host->guest + (stopped == PAGE_NEXT ? 3 : 0)
            && (*entry_of(PAGE_EXTENDED, stopped) & DIRTY) == 0 && log[0] == (stopped == PAGE_NEXT ? target : 0);
    }

    check(right, L"a page the guest makes dirty is written into the hypervisor's log, once, from its end downwards");
    check(full, L"and where the log is full, the guest is left before the write, and the page is not dirty");
}

static VOID check_exception(VMX_HOST* host)
{
    // mov eax, 0; mov ecx, 1; vmfunc; mov rax, [rdx]; vmcall
    static const UINT8 switches[] = {
        0xB8, 0x00, 0x00, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x01, 0xD4, 0x48, 0x8B, 0x02, 0x0F, 0x01, 0xC1
    };

    const UINT64 target = (UINT64)page_at(PAGE_TARGET);
    const UINT64 qualification = READ | HAS_LINEAR | OF_TRANSLATION | advanced(LINEAR_USER | LINEAR_WRITABLE);
    VIOLATION_INFORMATION* information = (VIOLATION_INFORMATION*)page_at(PAGE_INFORMATION);

    g_system->BootServices->SetMem(information, sizeof(*information), 0xCC);
    information->busy = 0;
    memory_guest(host, g_reads, sizeof(g_reads), SECONDARY_EPT_EXCEPTION);
    set_rights(PAGE_TARGET, 0);

    BOOLEAN right = is_handling(host, run_guest(host), VECTOR_VIRTUALIZATION)
        && *(UINT64*)field(VMCS_GUEST_RSP) == (UINT64)host->guest && information->reason == REASON_EPT_VIOLATION
        && information->busy == 0xFFFFFFFF && information->qualification == qualification
        && information->linear == target && information->physical == target && information->pointer_index == 0;

    check(
        right,
        L"where the hypervisor has given it that, the guest has an exception instead of the exit, and finds in the "
        L"page for it what the exit would have said"
    );

    memory_guest(host, g_reads, sizeof(g_reads), SECONDARY_EPT_EXCEPTION);
    set_rights(PAGE_TARGET, 0);

    const BOOLEAN busy = is_violation(run_guest(host), qualification, target);
    information->busy = 0;
    memory_guest(host, g_reads, sizeof(g_reads), SECONDARY_EPT_EXCEPTION);
    set_rights(PAGE_TARGET, 0);
    *entry_of(PAGE_EXTENDED, PAGE_TARGET) |= SUPPRESS_EXCEPTION;

    const BOOLEAN suppressed = is_violation(run_guest(host), qualification, target) && information->busy == 0;

    memory_guest(host, g_reads, sizeof(g_reads), SECONDARY_EPT_EXCEPTION);
    set_rights(PAGE_TARGET, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << VECTOR_VIRTUALIZATION);

    right = run_guest(host) == REASON_EXCEPTION
        && field(VMCS_EXIT_INTERRUPTION) == (0x80000300U | VECTOR_VIRTUALIZATION) && information->busy == 0xFFFFFFFF;

    check(
        busy && suppressed && right,
        L"it comes out as before while the page is in use and where the entry says so, and the exception is one the "
        L"hypervisor can ask for"
    );

    information->busy = 0;

    UINT64* list = (UINT64*)page_at(PAGE_LIST);

    memory_guest(host, switches, sizeof(switches), SECONDARY_EPT_EXCEPTION | SECONDARY_VM_FUNCTIONS);
    make_map(PAGE_OTHER, EXTENDED_TABLE, EXTENDED_LEAF);
    *entry_of(PAGE_OTHER, PAGE_TARGET) &= ~(UINT64)(ACCESS_RIGHTS | USER_EXECUTE);
    list[0] = pointer_to(PAGE_EXTENDED);
    list[1] = pointer_to(PAGE_OTHER);
    host->state[STATE_RDX] = target;

    right = is_handling(host, run_guest(host), VECTOR_VIRTUALIZATION) && information->pointer_index == 1
        && field(VMCS_EPTP_INDEX) == 1 && field(VMCS_EPT_POINTER) == list[1];

    memory_guest(host, switches, sizeof(switches), SECONDARY_EPT_EXCEPTION | SECONDARY_VM_FUNCTIONS);
    list[1] = pointer_to(PAGE_OTHER) | (1 << 7);
    host->state[STATE_RDX] = target;

    right = right && run_guest(host) == REASON_VM_FUNCTION && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 10
        && field(VMCS_EPTP_INDEX) == 0 && field(VMCS_EPT_POINTER) == list[0];

    check(
        right,
        L"a guest that has taken other tables out of the list finds their number there, and a pointer that means "
        L"nothing comes out"
    );
}

static VOID check_modes(VMX_HOST* host)
{
    static const struct
    {
        BOOLEAN ring_3;
        BOOLEAN user_page;
        UINT64 rights;
        BOOLEAN runs;
    } cases[] = {
        {TRUE, TRUE, READ | EXECUTE, FALSE},
        {TRUE, TRUE, READ | USER_EXECUTE, TRUE},
        {FALSE, TRUE, READ | EXECUTE, FALSE},
        {FALSE, TRUE, READ | USER_EXECUTE, TRUE},
        {FALSE, FALSE, READ | EXECUTE, TRUE},
        {FALSE, FALSE, READ | USER_EXECUTE, FALSE},
        {TRUE, TRUE, USER_EXECUTE, TRUE},
    };

    const UINT64 target = (UINT64)page_at(PAGE_TARGET);
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        memory_guest(host, g_jumps, sizeof(g_jumps), SECONDARY_MODE_EXECUTE);

        if (cases[i].ring_3)
        {
            // The code segment and the stack's.
            for (UINT64 segment = 1; segment < 3; ++segment)
            {
                __vmx_vmwrite(VMCS_GUEST_SELECTOR + segment * 2, field(VMCS_GUEST_SELECTOR + segment * 2) | RING_3);
                __vmx_vmwrite(VMCS_GUEST_ACCESS + segment * 2, field(VMCS_GUEST_ACCESS + segment * 2) | (RING_3 << 5));
            }
        }

        if (!cases[i].user_page)
        {
            *entry_of(PAGE_OWN, PAGE_TARGET) &= ~(UINT64)USER;
        }

        set_rights(PAGE_TARGET, cases[i].rights);

        const UINT32 reason = run_guest(host);

        const UINT64 had = ((cases[i].rights & ACCESS_RIGHTS) << RIGHTS_SHIFT)
            | (cases[i].rights & USER_EXECUTE ? HAD_USER_EXECUTE : 0);

        const UINT64 qualification = EXECUTE | had | HAS_LINEAR | OF_TRANSLATION
            | advanced(LINEAR_WRITABLE | (cases[i].user_page ? LINEAR_USER : 0));

        right = right && field(VMCS_GUEST_RIP) == target
            && (cases[i].runs ? reason == REASON_VMCALL : is_violation(reason, qualification, target));
    }

    check(
        right,
        L"with execute rights by the guest's mode the pages of its user mode and of its supervisor mode have a right "
        L"each, and the exit says which ones there are"
    );
}

static VOID check_pae(VMX_HOST* host)
{
    // mov eax, cr3; mov cr3, eax; vmcall
    static const UINT8 loads[] = {0x0F, 0x20, 0xD8, 0x0F, 0x22, 0xD8, 0x0F, 0x01, 0xC1};

    enum
    {
        CODE_32 = 0xC09B,
        // One bit the processor ignores, and one that has to be clear.
        IGNORED = 1 << 9,
        RESERVED = 1 << 5,
    };

    UINT64* pointers = (UINT64*)page_at(PAGE_PAE_POINTERS);
    UINT64* directories = (UINT64*)page_at(PAGE_PAE_DIRECTORIES);
    BOOLEAN right[3] = {FALSE, FALSE, FALSE};

    for (UINT64 i = 0; i < 4 * 512; ++i)
    {
        directories[i] = (i << 21) | OWN_LEAF | LARGE;
    }

    for (UINTN i = 0; i < 3; ++i)
    {
        memory_guest(host, loads, sizeof(loads), 0);

        __vmx_vmwrite(VMCS_ENTRY_CONTROLS, controls(0, host->true_controls ? 0x490 : 0x484) & ~(UINT64)ENTRY_LONG_MODE);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + 2, CODE_32);
        __vmx_vmwrite(VMCS_GUEST_CR3, (UINT64)pointers);
        __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << VECTOR_GENERAL);

        for (UINTN j = 0; j < 4; ++j)
        {
            const UINT64 pointer = ((UINT64)directories + j * 0x1000) | PRESENT;
            __vmx_vmwrite(VMCS_GUEST_PDPTE + j * 2, pointer);
            pointers[j] = pointer | (i == 0 ? IGNORED : RESERVED);
        }

        if (i == 2)
        {
            set_rights(PAGE_PAE_POINTERS, 0);
        }

        const UINT32 reason = run_guest(host);
        const UINT64 at = field(VMCS_GUEST_RIP) - (UINT64)host->guest;

        switch (i)
        {
        case 0:
            right[i] = reason == REASON_VMCALL && field(VMCS_GUEST_PDPTE) == pointers[0]
                && field(VMCS_GUEST_PDPTE + 6) == pointers[3];

            break;

        case 1:
            right[i] = reason == REASON_EXCEPTION && (field(VMCS_EXIT_INTERRUPTION) & 0xFF) == VECTOR_GENERAL && at == 3
                && field(VMCS_GUEST_PDPTE) == (pointers[0] & ~(UINT64)RESERVED);

            break;

        default:
            right[i] = is_violation(reason, READ, (UINT64)pointers) && at == 3;
            break;
        }
    }

    check(
        right[0] && right[1] && right[2],
        L"a guest with PAE paging has the four entries the control structure names until it loads CR3, which reads "
        L"them from its memory with the checks for them"
    );
}

static VOID check_apic_page(VMX_HOST* host)
{
    enum
    {
        KIND_READ = 0,
        KIND_WRITE = 1,
        KIND_FETCH = 2,
        KIND_DELIVERY = 3,
        KIND_WALK = 15,
    };

    static const UINT8 interrupts[] = {0xCD, SOME_INTERRUPT};
    const UINT64 target = (UINT64)page_at(PAGE_TARGET);

    const struct
    {
        const UINT8* code;
        UINTN size;
        UINT64 offset;
        UINT64 kind;
    } accesses[] = {
        {g_reads, sizeof(g_reads), 0x20, KIND_READ},
        {g_writes, sizeof(g_writes), 0x310, KIND_WRITE},
        {g_jumps, sizeof(g_jumps), 0x7F0, KIND_FETCH},
        {interrupts, sizeof(interrupts), 0x7F8, KIND_DELIVERY},
    };

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < sizeof(accesses) / sizeof(accesses[0]); ++i)
    {
        memory_guest(host, accesses[i].code, accesses[i].size, SECONDARY_APIC_ACCESSES);
        __vmx_vmwrite(VMCS_APIC_ACCESS, target);
        host->state[STATE_RCX] = target + accesses[i].offset;

        if (accesses[i].kind == KIND_DELIVERY)
        {
            __vmx_vmwrite(VMCS_GUEST_RSP, target + 0x800);
        }

        right = right && run_guest(host) == REASON_APIC_ACCESS
            && field(VMCS_EXIT_QUALIFICATION) == (accesses[i].offset | (accesses[i].kind << 12))
            && field(VMCS_VECTORING) == (accesses[i].kind == KIND_DELIVERY ? 0x80000400U | SOME_INTERRUPT : 0);
    }

    memory_guest(host, g_calls, sizeof(g_calls), SECONDARY_APIC_ACCESSES);
    __vmx_vmwrite(VMCS_APIC_ACCESS, (UINT64)page_at(PAGE_OWN));
    right = right && run_guest(host) == REASON_APIC_ACCESS && field(VMCS_EXIT_QUALIFICATION) >> 12 == KIND_WALK;

    check(
        right,
        L"the page the hypervisor names for the APIC comes out with the register and what the guest did there: a read, "
        L"a write, a fetch, the delivery of an event, or a walk through its page tables"
    );
}

// Without virtualization of the APIC's registers an access is the virtual APIC's where it begins with the first byte of
// a register: a read that of the task priority, and a write with virtual interrupts also those that end and send one.
static VOID check_virtual_registers(VMX_HOST* host)
{
    enum
    {
        TASK_PRIORITY = 0x80,
        END_OF_INTERRUPT = 0xB0,
        COMMAND = 0x300,
        KIND_WRITE = 1 << 12,
        INTERRUPTS = SECONDARY_VIRTUAL_INTERRUPTS,
    };

    // mov al, [rcx]; vmcall - mov eax, [rcx]; vmcall - mov [rcx], al; vmcall - mov [rcx], eax; vmcall
    static const UINT8 codes[][5] = {
        {0x8A, 0x01, 0x0F, 0x01, 0xC1},
        {0x8B, 0x01, 0x0F, 0x01, 0xC1},
        {0x88, 0x01, 0x0F, 0x01, 0xC1},
        {0x89, 0x01, 0x0F, 0x01, 0xC1},
    };

    static const struct
    {
        UINT8 code;
        UINT32 offset;
        UINT32 processor_2;
        UINT32 reason;
    } accesses[] = {
        {0, TASK_PRIORITY, 0, REASON_VMCALL},
        {0, TASK_PRIORITY + 1, 0, REASON_APIC_ACCESS},
        {1, TASK_PRIORITY, INTERRUPTS, REASON_VMCALL},
        {1, END_OF_INTERRUPT, INTERRUPTS, REASON_APIC_ACCESS},
        {1, COMMAND, INTERRUPTS, REASON_APIC_ACCESS},
        {2, TASK_PRIORITY, 0, REASON_VMCALL},
        {2, TASK_PRIORITY + 1, 0, REASON_APIC_ACCESS},
        {2, COMMAND + 1, INTERRUPTS, REASON_APIC_ACCESS},
        {3, END_OF_INTERRUPT, 0, REASON_APIC_ACCESS},
        {3, END_OF_INTERRUPT, INTERRUPTS, REASON_VMCALL},
        {3, COMMAND, INTERRUPTS, REASON_APIC_WRITE},
    };

    const UINT64 target = (UINT64)page_at(PAGE_TARGET);
    UINT8* registers = page_at(PAGE_VIRTUAL_APIC);
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < sizeof(accesses) / sizeof(accesses[0]); ++i)
    {
        const BOOLEAN writes = accesses[i].code >= 2;

        memory_guest(
            host, codes[accesses[i].code], sizeof(codes[0]), SECONDARY_APIC_ACCESSES | accesses[i].processor_2
        );

        __vmx_vmwrite(VMCS_PIN, field(VMCS_PIN) | PIN_INTERRUPTS);
        __vmx_vmwrite(VMCS_PROCESSOR, field(VMCS_PROCESSOR) | PROCESSOR_TPR_SHADOW);
        __vmx_vmwrite(VMCS_APIC_ACCESS, target);
        __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)registers);

        g_system->BootServices->SetMem(registers, 0x1000, 0);
        *(UINT32*)(registers + TASK_PRIORITY) = 0x20;
        host->state[STATE_RAX] = 0x40;
        host->state[STATE_RCX] = target + accesses[i].offset;

        const UINT32 reason = run_guest(host);
        right = right && reason == accesses[i].reason;

        if (reason == REASON_APIC_ACCESS)
        {
            right = right && field(VMCS_EXIT_QUALIFICATION) == (accesses[i].offset | (writes ? KIND_WRITE : 0U))
                && host->state[STATE_RAX] == 0x40;
        }
        else if (accesses[i].offset == TASK_PRIORITY)
        {
            right = right && *(UINT32*)(registers + TASK_PRIORITY) == (writes ? 0x40U : 0x20U)
                && host->state[STATE_RAX] == (writes ? 0x40U : 0x20U);
        }
    }

    check(
        right,
        L"where the hypervisor does not virtualize the APIC's registers a read is the virtual APIC's at the task "
        L"priority alone, a write with virtual interrupts also where they are ended and sent, and both only at the "
        L"register's first byte"
    );
}

static UINT64 time_of(VMX_HOST* host, const UINT8* code, UINTN size, UINT64 address)
{
    memory_guest(host, code, size, SECONDARY_APIC_ACCESSES);

    __vmx_vmwrite(VMCS_PROCESSOR, field(VMCS_PROCESSOR) | PROCESSOR_TPR_SHADOW);
    __vmx_vmwrite(VMCS_APIC_ACCESS, (UINT64)page_at(PAGE_TARGET));
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)page_at(PAGE_VIRTUAL_APIC));

    host->state[STATE_RAX] = 0;
    host->state[STATE_RCX] = address;

    const UINT64 begin = __rdtsc();
    const UINT32 reason = run_guest(host);
    const UINT64 passed = __rdtsc() - begin;

    return reason == REASON_VMCALL ? passed : 0;
}

static VOID check_time(VMX_HOST* host)
{
    enum
    {
        TASK_PRIORITY = 0x80,
    };

    // mov [rcx], eax; vmcall
    static const UINT8 writes[] = {0x89, 0x01, 0x0F, 0x01, 0xC1};

    const EFI_EVENT timer = begin_time();
    const UINT64 none = time_of(host, g_calls, sizeof(g_calls), 0);
    const UINT64 usual = time_of(host, writes, sizeof(writes), (UINT64)page_at(PAGE_NEXT) + TASK_PRIORITY);
    const UINT64 acts = time_of(host, writes, sizeof(writes), (UINT64)page_at(PAGE_TARGET) + TASK_PRIORITY);

    g_system->BootServices->CloseEvent(timer);
    check(none != 0 && usual > none && acts == usual, L"a write to the virtual APIC takes the time of one instruction");
}

// A hook of a hypervisor's in a service: the guest runs a copy of the service's page, which begins otherwise, and reads
// and writes neither of them.
static VOID check_hooked_service(VMX_HOST* host)
{
    // sub rsp, 0x28; call rbx; vmcall
    static const UINT8 calls[] = {0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD3, 0x0F, 0x01, 0xC1};

    // inc rsi
    static const UINT8 counts[] = {0x48, 0xFF, 0xC6};

    memory_guest(host, calls, sizeof(calls), 0);

    const UINT64 service = (UINT64)g_system->BootServices->CalculateCrc32;
    UINT64* const directory = &level_of(PAGE_EXTENDED, LEVEL_DIRECTORY)[(service >> 21) & 511];

    if ((*directory & LARGE) != 0)
    {
        for (UINT64 i = 0; i < 512; ++i)
        {
            level_of(PAGE_OTHER, 0)[i] = (*directory & FRAME) + (i << 12) + EXTENDED_LEAF;
        }

        *directory = (UINT64)page_at(PAGE_OTHER) | EXTENDED_TABLE;
    }

    UINT8* const page = page_at(PAGE_OTHER + 1);
    copy(page, (const VOID*)(service & FRAME), 0x1000);
    g_system->BootServices->SetMem(page + (service & 0xFFF), 16, 0x90);
    copy(page + (service & 0xFFF), counts, sizeof(counts));
    ((UINT64*)(*directory & FRAME))[(service >> 12) & 511] = (UINT64)page | WRITE_BACK | EXECUTE;

    host->state[STATE_RBX] = service;
    host->state[STATE_RCX] = (UINT64) "123456789";
    host->state[STATE_RDX] = 9;
    host->state[STATE_R8] = (UINT64)page_at(PAGE_TARGET);
    host->state[STATE_RSI] = 0;

    check(
        run_guest(host) == REASON_VMCALL && host->state[STATE_RAX] == EFI_SUCCESS
            && *(UINT32*)page_at(PAGE_TARGET) == 0xCBF43926 && host->state[STATE_RSI] == 1,
        L"a service works that a guest runs in a copy with the hypervisor's hook in it"
    );
}

// A service of the firmware's that a guest calls, with what it is given at the end of a page that is elsewhere and at
// the beginning of the next.
static VOID check_service(VMX_HOST* host)
{
    // sub rsp, 0x28; call rbx; vmcall
    static const UINT8 calls[] = {0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD3, 0x0F, 0x01, 0xC1};

    memory_guest(host, calls, sizeof(calls), 0);

    UINT8* const page = page_at(PAGE_TARGET);
    UINT8* const elsewhere = page_at(PAGE_OTHER);

    *entry_of(PAGE_EXTENDED, PAGE_TARGET) = (UINT64)elsewhere | EXTENDED_LEAF;
    g_system->BootServices->SetMem(page, 0x1000, 0);
    copy(elsewhere + 0xFFC, "1234", 4);
    copy(page + 0x1000, "56789", 5);

    host->state[STATE_RBX] = (UINT64)g_system->BootServices->CalculateCrc32;
    host->state[STATE_RCX] = (UINT64)page + 0xFFC;
    host->state[STATE_RDX] = 9;
    host->state[STATE_R8] = (UINT64)page + 0x100;

    check(
        run_guest(host) == REASON_VMCALL && host->state[STATE_RAX] == EFI_SUCCESS
            && *(UINT32*)(elsewhere + 0x100) == 0xCBF43926 && *(UINT32*)(page + 0x100) == 0,
        L"a service that a guest calls finds what it is given where the hypervisor's tables have it"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    // invept rcx, [rdx]; pushfq; pop rax; ret
    static const UINT8 invept[] = {0x66, 0x0F, 0x38, 0x80, 0x0A, 0x9C, 0x58, 0xC3};

    enum
    {
        EFER_NO_EXECUTE = 0x800,
    };

    (VOID) image;
    (VOID) loaded;

    VMX_HOST host;
    EFI_PHYSICAL_ADDRESS pages = 0;

    if (!vmx_is_there() || !start_vmx(&host))
    {
        return;
    }

    // Twice what is needed, so that one half lies in 2 megabytes that are one page of the next size.
    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 2 * BLOCK_PAGES, &pages);
    g_system->BootServices->SetMem((VOID*)pages, 2 * BLOCK_PAGES * 0x1000, 0);

    const UINT64 boundary = (pages + 0x1FFFFF) & ~0x1FFFFFULL;
    g_block = (UINT8*)(boundary - pages < BLOCK_PAGES * 0x1000 ? boundary : pages);
    copy(page_at(PAGE_CODE), invept, sizeof(invept));
    g_invept = (UINT64 (*)(UINT64, const UINT64*))page_at(PAGE_CODE);

    const UINT64 efer = __readmsr(EFER);

    _disable();
    __writemsr(EFER, efer | EFER_NO_EXECUTE);

    check_rights(&host);
    check_changes(&host);
    check_walk(&host);
    check_misconfigurations(&host);
    check_places(&host);
    check_delivery(&host);
    check_log(&host);
    check_exception(&host);
    check_modes(&host);
    check_pae(&host);
    check_apic_page(&host);
    check_virtual_registers(&host);
    check_time(&host);
    check_service(&host);
    check_hooked_service(&host);

    __writemsr(EFER, efer);
    _enable();
    stop_vmx(&host);
    g_system->BootServices->FreePages(pages, 2 * BLOCK_PAGES);
}
