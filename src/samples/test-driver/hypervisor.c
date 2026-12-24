// A small hypervisor of the kind that is a driver: it takes every processor of the machine into VMX operation, one
// after the other, and launches the system that is running - the kernel, this driver, every program - as its guest,
// serves the guest's exits, and gives the processors back when it is asked to (Intel 64 and IA-32 Architectures
// Software Developer's Manual, volume 3, chapters 23 to 28).
#include <intrin.h>

#include "hypervisor.h"

typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned short USHORT;
typedef unsigned char UCHAR;
typedef UCHAR BOOLEAN;
typedef long long LONGLONG;
typedef unsigned long long ULONG64;
typedef unsigned long long SIZE_T;
typedef void* PVOID;

#define STATUS_SUCCESS                ((NTSTATUS)0)
#define STATUS_UNSUCCESSFUL           ((NTSTATUS)0xC0000001L)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)

__declspec(dllimport) PVOID
MmAllocateContiguousMemorySpecifyCache(SIZE_T size, LONGLONG lowest, LONGLONG highest, LONGLONG boundary, int cache);

__declspec(dllimport) void MmFreeContiguousMemory(PVOID address);
__declspec(dllimport) LONGLONG MmGetPhysicalAddress(PVOID address);
__declspec(dllimport) PVOID ExAllocatePoolWithTag(int pool_type, SIZE_T size, ULONG tag);
__declspec(dllimport) void ExFreePoolWithTag(PVOID pool, ULONG tag);
__declspec(dllimport) ULONG KeQueryActiveProcessorCount(ULONG64* active_processors);
__declspec(dllimport) ULONG64 KeSetSystemAffinityThreadEx(ULONG64 affinity);
__declspec(dllimport) void KeRevertToUserAffinityThreadEx(ULONG64 affinity);

#define PAGE 0x1000ULL
#define TAG  'vHgS'

// The pages the hypervisor needs, which lie behind one another in physical memory: those it has once, and behind
// them those it has for every processor - the region VMXON wants, the control structure and a stack.
enum
{
    PAGE_MSR_MAP,
    PAGE_EPT_TOP,
    PAGE_EPT_POINTERS,
    PAGE_EPT_DIRECTORY,
    PAGE_EPT_TABLE,
    PAGE_PROTECTED,
    PAGE_OTHER,
    SHARED_PAGES,
};

enum
{
    PAGE_VMXON,
    PAGE_STRUCTURE,
    PAGE_STACK,
    PROCESSOR_PAGES = PAGE_STACK + 4,
};

#define MAXIMUM_PROCESSORS 64

// The registers the exit stub pushes, in the order they lie on the stack.
enum
{
    R15,
    R14,
    R13,
    R12,
    R11,
    R10,
    R9,
    R8,
    RDI,
    RSI,
    RBP,
    RBX,
    RDX,
    RCX,
    RAX,
};

enum
{
    FIELD_VPID = 0x0000,
    FIELD_MSR_MAP = 0x2004,
    FIELD_EPT_POINTER = 0x201A,
    FIELD_GUEST_PHYSICAL = 0x2400,
    FIELD_LINK = 0x2800,
    FIELD_PIN = 0x4000,
    FIELD_PROCESSOR = 0x4002,
    FIELD_EXIT_CONTROLS = 0x400C,
    FIELD_ENTRY_CONTROLS = 0x4012,
    FIELD_ENTRY_INTERRUPTION = 0x4016,
    FIELD_ENTRY_ERROR_CODE = 0x4018,
    FIELD_PROCESSOR_2 = 0x401E,
    FIELD_INSTRUCTION_ERROR = 0x4400,
    FIELD_EXIT_REASON = 0x4402,
    FIELD_EXIT_INSTRUCTION_LENGTH = 0x440C,
    FIELD_CR0_SHADOW = 0x6004,
    FIELD_CR4_SHADOW = 0x6006,
    FIELD_EXIT_QUALIFICATION = 0x6400,
    FIELD_GUEST_LINEAR = 0x640A,
    FIELD_GUEST_SELECTOR = 0x0800,
    FIELD_GUEST_LIMIT = 0x4800,
    FIELD_GUEST_GDTR_LIMIT = 0x4810,
    FIELD_GUEST_IDTR_LIMIT = 0x4812,
    FIELD_GUEST_ACCESS = 0x4814,
    FIELD_GUEST_SYSENTER_CS = 0x482A,
    FIELD_GUEST_CR0 = 0x6800,
    FIELD_GUEST_CR3 = 0x6802,
    FIELD_GUEST_CR4 = 0x6804,
    FIELD_GUEST_BASE = 0x6806,
    FIELD_GUEST_GDTR_BASE = 0x6816,
    FIELD_GUEST_IDTR_BASE = 0x6818,
    FIELD_GUEST_DR7 = 0x681A,
    FIELD_GUEST_RSP = 0x681C,
    FIELD_GUEST_RIP = 0x681E,
    FIELD_GUEST_RFLAGS = 0x6820,
    FIELD_GUEST_SYSENTER_ESP = 0x6824,
    FIELD_GUEST_SYSENTER_EIP = 0x6826,
    FIELD_HOST_SELECTOR = 0x0C00,
    FIELD_HOST_SYSENTER_CS = 0x4C00,
    FIELD_HOST_CR0 = 0x6C00,
    FIELD_HOST_CR3 = 0x6C02,
    FIELD_HOST_CR4 = 0x6C04,
    FIELD_HOST_FS_BASE = 0x6C06,
    FIELD_HOST_GS_BASE = 0x6C08,
    FIELD_HOST_TR_BASE = 0x6C0A,
    FIELD_HOST_GDTR_BASE = 0x6C0C,
    FIELD_HOST_IDTR_BASE = 0x6C0E,
    FIELD_HOST_SYSENTER_ESP = 0x6C10,
    FIELD_HOST_SYSENTER_EIP = 0x6C12,
    FIELD_HOST_RSP = 0x6C14,
    FIELD_HOST_RIP = 0x6C16,
};

enum
{
    REASON_CPUID = 10,
    REASON_INVD = 13,
    REASON_VMCALL = 18,
    REASON_VMXON = 27,
    REASON_RDMSR = 31,
    REASON_WRMSR = 32,
    REASON_MONITOR_TRAP = 37,
    REASON_EPT_VIOLATION = 48,
    REASON_INVEPT = 50,
    REASON_INVVPID = 53,
    REASON_XSETBV = 55,
};

// What the guest asks of the hypervisor with VMCALL, in RCX.
#define MONITOR_TRAP_FLAG (1U << 27)

#define CALL_STOP         0x53746F70ULL
#define CALL_FLUSH        0x466C7573ULL

#pragma pack(push, 1)

typedef struct
{
    USHORT Limit;
    ULONG64 Base;
} TABLE_REGISTER;

#pragma pack(pop)

// Machine code the compiler has no words for. It is copied to pool that code can run from, where the address of the
// exit handler is written into it.
//
// The selectors: mov ax, cs / ss / ds / es / fs / gs; str eax; sldt eax - each followed by ret.
static const UCHAR g_selectors[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3, 0x66, 0x8C, 0xD8,
                                    0xC3, 0x66, 0x8C, 0xC0, 0xC3, 0x66, 0x8C, 0xE0, 0xC3, 0x66, 0x8C,
                                    0xE8, 0xC3, 0x0F, 0x00, 0xC8, 0xC3, 0x0F, 0x00, 0xC0, 0xC3};

// The launch. The guest is this very code: it goes on at "resumed", on the stack it is launched from, and returns 0
// to its caller as the guest. Where the launch is refused it returns 1.
// push rbx, rbp, rsi, rdi, r12, r13, r14, r15; pushfq; mov eax, 0x681C; vmwrite rax, rsp; lea rdx, [resumed];
// mov eax, 0x681E; vmwrite rax, rdx; vmlaunch; popfq; mov eax, 1; jmp out; resumed: popfq; xor eax, eax;
// out: pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
static const UCHAR g_launch[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x9C,
                                 0xB8, 0x1C, 0x68, 0x00, 0x00, 0x0F, 0x79, 0xC4, 0x48, 0x8D, 0x15, 0x13, 0x00,
                                 0x00, 0x00, 0xB8, 0x1E, 0x68, 0x00, 0x00, 0x0F, 0x79, 0xC2, 0x0F, 0x01, 0xC2,
                                 0x9D, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x03, 0x9D, 0x31, 0xC0, 0x41, 0x5F,
                                 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

// Where the processor comes out of the guest. The guest's registers go on the hypervisor's stack and the handler
// gets them - the general ones, and the six of XMM that a function may use without putting them back; then the guest
// is entered again, or - the handler has left VMX operation - what was the guest goes on as itself, with its stack
// in RCX, its next instruction in RDX and its flags in R8.
// push rax, rcx, rdx, rbx, rbp, rsi, rdi, r8 ... r15; mov rcx, rsp; sub rsp, 0x88; movaps [rsp + 0x20 ...], xmm0 ...
// xmm5; mov rax, handler; call rax; movaps xmm0 ... xmm5, [rsp + 0x20 ...]; add rsp, 0x88; test al, al; pop r15 ...
// r8, rdi, rsi, rbp, rbx, rdx, rcx, rax; jnz leave; vmresume; jmp $; leave: mov rsp, rcx; push r8; popfq; jmp rdx
static const UCHAR g_exit[] = {
    0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x41, 0x54, 0x41, 0x55,
    0x41, 0x56, 0x41, 0x57, 0x48, 0x89, 0xE1, 0x48, 0x81, 0xEC, 0x88, 0x00, 0x00, 0x00, 0x0F, 0x29, 0x44, 0x24, 0x20,
    0x0F, 0x29, 0x4C, 0x24, 0x30, 0x0F, 0x29, 0x54, 0x24, 0x40, 0x0F, 0x29, 0x5C, 0x24, 0x50, 0x0F, 0x29, 0x64, 0x24,
    0x60, 0x0F, 0x29, 0x6C, 0x24, 0x70, 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD0, 0x0F,
    0x28, 0x44, 0x24, 0x20, 0x0F, 0x28, 0x4C, 0x24, 0x30, 0x0F, 0x28, 0x54, 0x24, 0x40, 0x0F, 0x28, 0x5C, 0x24, 0x50,
    0x0F, 0x28, 0x64, 0x24, 0x60, 0x0F, 0x28, 0x6C, 0x24, 0x70, 0x48, 0x81, 0xC4, 0x88, 0x00, 0x00, 0x00, 0x84, 0xC0,
    0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5F, 0x5E, 0x5D,
    0x5B, 0x5A, 0x59, 0x58, 0x75, 0x05, 0x0F, 0x01, 0xC3, 0xEB, 0xFE, 0x48, 0x89, 0xCC, 0x41, 0x50, 0x9D, 0xFF, 0xE2
};

#define EXIT_HANDLER_OFFSET 0x41

// vmcall; ret - and invept rcx, [rdx]; ret
static const UCHAR g_call[] = {0x0F, 0x01, 0xC1, 0xC3};
static const UCHAR g_flush[] = {0x66, 0x0F, 0x38, 0x80, 0x0A, 0xC3};

enum
{
    CODE_SELECTORS = 0x00,
    CODE_LAUNCH = 0x40,
    CODE_EXIT = 0x80,
    CODE_CALL = 0x120,
    CODE_FLUSH = 0x130,
    CODE_SIZE = 0x140,
};

static struct
{
    UCHAR* Pages;
    UCHAR* Code;
    ULONG64 Physical;
    ULONG64 TablesPointer;
    ULONG Processors;
    UCHAR Launched[MAXIMUM_PROCESSORS];
    UCHAR CanStep;

    // Read by the exit handler in the middle of the writes it is set around.
    volatile UCHAR Watching;
    SOGEN_HYPERVISOR State;
} g;

static UCHAR* page(const ULONG index)
{
    return g.Pages + index * PAGE;
}

static ULONG64 physical(const ULONG index)
{
    return g.Physical + index * PAGE;
}

static ULONG64 field(const ULONG64 encoding)
{
    ULONG64 value = 0;
    __vmx_vmread(encoding, &value);

    return value;
}

static USHORT selector(const ULONG which)
{
    return ((USHORT (*)(void))(g.Code + CODE_SELECTORS + which * 4))();
}

// What the processor makes of the controls a hypervisor wants: the capability register has the bits that must be
// set in its low half and the bits that may be set in its high half.
static ULONG controls(const ULONG wanted, const ULONG capability)
{
    const ULONG64 allowed = __readmsr(capability);
    return (wanted | (ULONG)allowed) & (ULONG)(allowed >> 32);
}

static ULONG of_processor(const ULONG processor, const ULONG index)
{
    return SHARED_PAGES + processor * PROCESSOR_PAGES + index;
}

// A segment as the descriptor table has it.
static void describe(const ULONG64 descriptors, const USHORT segment, ULONG64* base, ULONG* limit, ULONG* access)
{
    *base = 0;
    *limit = 0;
    *access = 0x10000;

    if ((segment & ~7) == 0 || (segment & 4) != 0)
    {
        return;
    }

    const UCHAR* entry = (const UCHAR*)(descriptors + (segment & ~7));
    const ULONG raw = entry[0] | ((ULONG)entry[1] << 8) | ((ULONG)(entry[6] & 0xF) << 16);

    *base = entry[2] | ((ULONG64)entry[3] << 8) | ((ULONG64)entry[4] << 16) | ((ULONG64)entry[7] << 24);

    if ((entry[5] & 0x10) == 0)
    {
        *base |= (ULONG64) * (const ULONG*)(entry + 8) << 32;
    }

    *limit = (entry[6] & 0x80) != 0 ? (raw << 12) | 0xFFF : raw;
    *access = entry[5] | ((ULONG)(entry[6] & 0xF0) << 8);
}

static void inject(const ULONG interruption, const BOOLEAN with_error_code)
{
    __vmx_vmwrite(FIELD_ENTRY_INTERRUPTION, interruption);

    if (with_error_code)
    {
        __vmx_vmwrite(FIELD_ENTRY_ERROR_CODE, 0);
    }
}

// The guest has left. What comes back says whether it is entered again (0) or the processor is given back (1).
static UCHAR on_exit(ULONG64* registers)
{
    const ULONG reason = (ULONG)field(FIELD_EXIT_REASON) & 0xFFFF;
    const ULONG64 next = field(FIELD_GUEST_RIP) + field(FIELD_EXIT_INSTRUCTION_LENGTH);

    ++g.State.Exits;

    switch (reason)
    {
    case REASON_CPUID: {
        int answer[4] = {0, 0, 0, 0};

        if ((ULONG)registers[RAX] == SOGEN_HYPERVISOR_LEAF)
        {
            answer[0] = (int)SOGEN_HYPERVISOR_SIGNATURE;
        }
        else
        {
            __cpuidex(answer, (int)registers[RAX], (int)registers[RCX]);
        }

        registers[RAX] = (ULONG)answer[0];
        registers[RBX] = (ULONG)answer[1];
        registers[RCX] = (ULONG)answer[2];
        registers[RDX] = (ULONG)answer[3];

        ++g.State.CpuidExits;
        break;
    }

    case REASON_VMCALL:
        if (registers[RCX] == CALL_STOP)
        {
            // What was the guest goes on behind its VMCALL as itself, with the tables it had: an exit leaves the
            // limits of both at their largest.
            TABLE_REGISTER table;
            table.Base = field(FIELD_GUEST_GDTR_BASE);
            table.Limit = (USHORT)field(FIELD_GUEST_GDTR_LIMIT);
            _lgdt(&table);
            table.Base = field(FIELD_GUEST_IDTR_BASE);
            table.Limit = (USHORT)field(FIELD_GUEST_IDTR_LIMIT);
            __lidt(&table);

            registers[RCX] = field(FIELD_GUEST_RSP);
            registers[RDX] = next;
            registers[R8] = field(FIELD_GUEST_RFLAGS);
            registers[RAX] = 0;

            __vmx_off();
            __writecr4(__readcr4() & ~0x2000ULL);

            return 1;
        }

        if (registers[RCX] == CALL_FLUSH)
        {
            ULONG64 descriptor[2] = {g.TablesPointer, 0};
            ((void (*)(ULONG64, ULONG64*))(g.Code + CODE_FLUSH))(1, descriptor);
            registers[RAX] = 0;
            break;
        }

        inject(0x80000306, 0);

        return 0;

    case REASON_EPT_VIOLATION: {
        const ULONG64 address = field(FIELD_GUEST_PHYSICAL);

        if ((address & ~(PAGE - 1)) == physical(PAGE_PROTECTED))
        {
            ULONG64 descriptor[2] = {g.TablesPointer, 0};

            if (g.Watching)
            {
                __vmx_vmwrite(FIELD_PROCESSOR, field(FIELD_PROCESSOR) | MONITOR_TRAP_FLAG);
                ++g.State.WatchedWrites;
            }
            else
            {
                g.State.ViolationPhysical = address;
                g.State.ViolationLinear = field(FIELD_GUEST_LINEAR);
                g.State.ViolationQualification = field(FIELD_EXIT_QUALIFICATION);
                ++g.State.PageExits;
            }

            ((ULONG64*)page(PAGE_EPT_TABLE))[(address >> 12) & 511] |= 2;
            ((void (*)(ULONG64, ULONG64*))(g.Code + CODE_FLUSH))(1, descriptor);
        }
        else if (g.State.Unexpected == 0)
        {
            g.State.Unexpected = (ULONG64)reason + 1;
        }

        return 0;
    }

    case REASON_MONITOR_TRAP: {
        // The instruction that was let through has run, or something else took its place: the right is taken back.
        ULONG64 descriptor[2] = {g.TablesPointer, 0};

        __vmx_vmwrite(FIELD_PROCESSOR, field(FIELD_PROCESSOR) & ~(ULONG64)MONITOR_TRAP_FLAG);
        ((ULONG64*)page(PAGE_EPT_TABLE))[(physical(PAGE_PROTECTED) >> 12) & 511] &= ~2ULL;
        ((void (*)(ULONG64, ULONG64*))(g.Code + CODE_FLUSH))(1, descriptor);
        ++g.State.WatchSteps;

        return 0;
    }

    case REASON_XSETBV:
        _xsetbv((ULONG)registers[RCX], (registers[RDX] << 32) | (ULONG)registers[RAX]);
        break;

    case REASON_INVD:
        break;

    case REASON_RDMSR:
    case REASON_WRMSR:
        // With a map that asks for none of them, these are registers the processor does not have.
        inject(0x80000B0D, 1);
        return 0;

    default:
        if ((reason >= REASON_VMCALL && reason <= REASON_VMXON) || reason == REASON_INVEPT || reason == REASON_INVVPID)
        {
            // The guest has no virtual machine extensions of its own.
            inject(0x80000306, 0);
            return 0;
        }

        if (g.State.Unexpected == 0)
        {
            g.State.Unexpected = (ULONG64)reason + 1;
        }

        break;
    }

    __vmx_vmwrite(FIELD_GUEST_RIP, next);

    return 0;
}

// Extended page tables that map every physical address to itself, a gigabyte to an entry. The gigabyte and the two
// megabytes around one page are in smaller pieces, so that the page can be protected by itself.
static void build_tables(void)
{
    ULONG64* top = (ULONG64*)page(PAGE_EPT_TOP);
    ULONG64* pointers = (ULONG64*)page(PAGE_EPT_POINTERS);
    ULONG64* directory = (ULONG64*)page(PAGE_EPT_DIRECTORY);
    ULONG64* table = (ULONG64*)page(PAGE_EPT_TABLE);
    const ULONG64 everything = 7;
    const ULONG64 memory = 6 << 3;
    const ULONG64 target = physical(PAGE_PROTECTED);

    top[0] = physical(PAGE_EPT_POINTERS) | everything;

    for (ULONG64 i = 0; i < 512; ++i)
    {
        pointers[i] = (i << 30) | 0x80 | memory | everything;
        directory[i] = (target & ~0x3FFFFFFFULL) | (i << 21) | 0x80 | memory | everything;
        table[i] = (target & ~0x1FFFFFULL) | (i << 12) | memory | everything;
    }

    pointers[(target >> 30) & 511] = physical(PAGE_EPT_DIRECTORY) | everything;
    directory[(target >> 21) & 511] = physical(PAGE_EPT_TABLE) | everything;
    g.TablesPointer = physical(PAGE_EPT_TOP) | (3 << 3) | 6;
}

static BOOLEAN prepare(void)
{
    if (g.Pages != 0)
    {
        return 1;
    }

    g.Processors = KeQueryActiveProcessorCount(0);

    if (g.Processors > MAXIMUM_PROCESSORS)
    {
        g.Processors = MAXIMUM_PROCESSORS;
    }

    g.Pages = (UCHAR*)MmAllocateContiguousMemorySpecifyCache(
        (SHARED_PAGES + g.Processors * PROCESSOR_PAGES) * PAGE, 0, 0x7FFFFFFFFFLL, 0, 1
    );

    g.Code = (UCHAR*)ExAllocatePoolWithTag(0, CODE_SIZE, TAG);

    if (g.Pages == 0 || g.Code == 0)
    {
        return 0;
    }

    g.Physical = (ULONG64)MmGetPhysicalAddress(g.Pages);

    for (ULONG i = 0; i < sizeof(g_selectors); ++i)
    {
        g.Code[CODE_SELECTORS + i] = g_selectors[i];
    }

    for (ULONG i = 0; i < sizeof(g_launch); ++i)
    {
        g.Code[CODE_LAUNCH + i] = g_launch[i];
    }

    for (ULONG i = 0; i < sizeof(g_exit); ++i)
    {
        g.Code[CODE_EXIT + i] = g_exit[i];
    }

    *(ULONG64*)(g.Code + CODE_EXIT + EXIT_HANDLER_OFFSET) = (ULONG64)on_exit;

    for (ULONG i = 0; i < sizeof(g_call); ++i)
    {
        g.Code[CODE_CALL + i] = g_call[i];
    }

    for (ULONG i = 0; i < sizeof(g_flush); ++i)
    {
        g.Code[CODE_FLUSH + i] = g_flush[i];
    }

    return 1;
}

// The control structure: the guest is the system as it runs now on this processor, and the host is the same system
// at the exit stub, on a stack of the processor's own.
static void fill_structure(const ULONG processor)
{
    TABLE_REGISTER descriptors;
    TABLE_REGISTER interrupts;

    _sgdt(&descriptors);
    __sidt(&interrupts);

    const BOOLEAN real = (__readmsr(0x480) >> 55) & 1;
    __vmx_vmwrite(FIELD_PIN, controls(0, real ? 0x48D : 0x481));
    __vmx_vmwrite(FIELD_PROCESSOR, controls((1U << 28) | (1U << 31), real ? 0x48E : 0x482));
    g.CanStep = (controls(MONITOR_TRAP_FLAG, real ? 0x48E : 0x482) & MONITOR_TRAP_FLAG) != 0;

    __vmx_vmwrite(FIELD_PROCESSOR_2, controls((1U << 1) | (1U << 3) | (1U << 5), 0x48B));
    __vmx_vmwrite(FIELD_EXIT_CONTROLS, controls(1U << 9, real ? 0x48F : 0x483));
    __vmx_vmwrite(FIELD_ENTRY_CONTROLS, controls(1U << 9, real ? 0x490 : 0x484));
    __vmx_vmwrite(FIELD_VPID, processor + 1);
    __vmx_vmwrite(FIELD_MSR_MAP, physical(PAGE_MSR_MAP));
    __vmx_vmwrite(FIELD_EPT_POINTER, g.TablesPointer);
    __vmx_vmwrite(FIELD_LINK, ~0ULL);

    // ES, CS, SS, DS, FS, GS, the local descriptor table and the task, as the fields are numbered.
    static const UCHAR order[8] = {3, 0, 1, 2, 4, 5, 7, 6};
    ULONG64 task_base = 0;

    for (ULONG i = 0; i < 8; ++i)
    {
        const USHORT segment = selector(order[i]);
        ULONG64 base = 0;
        ULONG limit = 0;
        ULONG access = 0;

        describe(descriptors.Base, segment, &base, &limit, &access);

        if (i == 4)
        {
            base = __readmsr(0xC0000100);
        }

        if (i == 5)
        {
            base = __readmsr(0xC0000101);
        }

        if (i == 7)
        {
            task_base = base;
        }

        __vmx_vmwrite(FIELD_GUEST_SELECTOR + i * 2, segment);
        __vmx_vmwrite(FIELD_GUEST_BASE + i * 2, base);
        __vmx_vmwrite(FIELD_GUEST_LIMIT + i * 2, limit);
        __vmx_vmwrite(FIELD_GUEST_ACCESS + i * 2, access);

        if (i != 6)
        {
            __vmx_vmwrite(FIELD_HOST_SELECTOR + (i == 7 ? 6 : i) * 2, segment & 0xF8);
        }
    }

    __vmx_vmwrite(FIELD_HOST_TR_BASE, task_base);
    __vmx_vmwrite(FIELD_HOST_FS_BASE, __readmsr(0xC0000100));
    __vmx_vmwrite(FIELD_HOST_GS_BASE, __readmsr(0xC0000101));

    __vmx_vmwrite(FIELD_GUEST_GDTR_BASE, descriptors.Base);
    __vmx_vmwrite(FIELD_GUEST_GDTR_LIMIT, descriptors.Limit);
    __vmx_vmwrite(FIELD_HOST_GDTR_BASE, descriptors.Base);
    __vmx_vmwrite(FIELD_GUEST_IDTR_BASE, interrupts.Base);
    __vmx_vmwrite(FIELD_GUEST_IDTR_LIMIT, interrupts.Limit);
    __vmx_vmwrite(FIELD_HOST_IDTR_BASE, interrupts.Base);

    __vmx_vmwrite(FIELD_GUEST_CR0, __readcr0());
    __vmx_vmwrite(FIELD_GUEST_CR3, __readcr3());
    __vmx_vmwrite(FIELD_GUEST_CR4, __readcr4());
    __vmx_vmwrite(FIELD_CR0_SHADOW, __readcr0());
    __vmx_vmwrite(FIELD_CR4_SHADOW, __readcr4());
    __vmx_vmwrite(FIELD_HOST_CR0, __readcr0());
    __vmx_vmwrite(FIELD_HOST_CR3, __readcr3());
    __vmx_vmwrite(FIELD_HOST_CR4, __readcr4());
    __vmx_vmwrite(FIELD_GUEST_DR7, __readdr(7));
    __vmx_vmwrite(FIELD_GUEST_RFLAGS, __readeflags());

    __vmx_vmwrite(FIELD_GUEST_SYSENTER_CS, __readmsr(0x174));
    __vmx_vmwrite(FIELD_GUEST_SYSENTER_ESP, __readmsr(0x175));
    __vmx_vmwrite(FIELD_GUEST_SYSENTER_EIP, __readmsr(0x176));
    __vmx_vmwrite(FIELD_HOST_SYSENTER_CS, __readmsr(0x174));
    __vmx_vmwrite(FIELD_HOST_SYSENTER_ESP, __readmsr(0x175));
    __vmx_vmwrite(FIELD_HOST_SYSENTER_EIP, __readmsr(0x176));

    __vmx_vmwrite(FIELD_HOST_RSP, (ULONG64)page(of_processor(processor, PROCESSOR_PAGES - 1)) + PAGE - 0x40);
    __vmx_vmwrite(FIELD_HOST_RIP, (ULONG64)(g.Code + CODE_EXIT));
}

static ULONG signature(void)
{
    int answer[4] = {0, 0, 0, 0};
    __cpuid(answer, (int)SOGEN_HYPERVISOR_LEAF);

    return (ULONG)answer[0];
}

// Takes the processor the thread is on. What comes back says how far it got: 0 not at all, 1 into VMX operation, 2
// with the guest launched - and then it is the guest that returns.
static ULONG start_here(const ULONG processor)
{
    const ULONG revision = (ULONG)__readmsr(0x480) & 0x7FFFFFFF;

    for (ULONG64 i = 0; i < 2 * PAGE; ++i)
    {
        page(of_processor(processor, PAGE_VMXON))[i] = 0;
    }

    *(ULONG*)page(of_processor(processor, PAGE_VMXON)) = revision;
    *(ULONG*)page(of_processor(processor, PAGE_STRUCTURE)) = revision;

    ULONG64 region = physical(of_processor(processor, PAGE_VMXON));
    ULONG64 structure = physical(of_processor(processor, PAGE_STRUCTURE));

    __writecr4(__readcr4() | 0x2000);

    if (__vmx_on(&region) != 0)
    {
        __writecr4(__readcr4() & ~0x2000ULL);
        return 0;
    }

    if (__vmx_vmclear(&structure) != 0 || __vmx_vmptrld(&structure) != 0)
    {
        __vmx_off();
        __writecr4(__readcr4() & ~0x2000ULL);

        return 0;
    }

    fill_structure(processor);

    if (((ULONG64 (*)(void))(g.Code + CODE_LAUNCH))() != 0)
    {
        g.State.InstructionError = (ULONG)field(FIELD_INSTRUCTION_ERROR);
        __vmx_off();
        __writecr4(__readcr4() & ~0x2000ULL);

        return 1;
    }

    // From here on this is the guest.
    g.Launched[processor] = 1;

    return 2;
}

static void start(void)
{
    int features[4] = {0, 0, 0, 0};
    __cpuid(features, 1);
    g.State.Present = (features[2] & 0x20) != 0;

    if (!g.State.Present || g.State.Launched || !prepare())
    {
        return;
    }

    // The firmware of a machine allows the extensions and locks that. Where it has left the register open, the
    // hypervisor does.
    if ((__readmsr(0x3A) & 1) == 0)
    {
        __writemsr(0x3A, __readmsr(0x3A) | 5);
    }

    g.State.Allowed = (__readmsr(0x3A) & 5) == 5;

    if (!g.State.Allowed)
    {
        return;
    }

    for (ULONG64 i = 0; i < SHARED_PAGES * PAGE; ++i)
    {
        g.Pages[i] = 0;
    }

    build_tables();

    // One processor after the other: the thread binds itself to each in turn and takes the one it is on.
    g.State.Processors = g.Processors;
    g.State.Entered = 0;
    g.State.Launched = 0;

    for (ULONG processor = 0; processor < g.Processors; ++processor)
    {
        const ULONG64 previous = KeSetSystemAffinityThreadEx(1ULL << processor);
        const ULONG reached = start_here(processor);

        g.State.Entered += reached >= 1;
        g.State.Launched += reached == 2;
        KeRevertToUserAffinityThreadEx(previous);
    }

    g.State.Stopped = 0;
    g.State.Signature = signature();
}

// The guest's write to a page the hypervisor has taken the right to write from: the hypervisor is told, lets the
// write through, and the guest goes on with it.
static void protect(void)
{
    if (!g.State.Launched)
    {
        return;
    }

    volatile ULONG64* target = (volatile ULONG64*)(page(PAGE_PROTECTED) + 0x128);
    const ULONG64 call = (ULONG64)(g.Code + CODE_CALL);

    g.State.PagePhysical = physical(PAGE_PROTECTED);
    ((ULONG64*)page(PAGE_EPT_TABLE))[(physical(PAGE_PROTECTED) >> 12) & 511] &= ~2ULL;
    ((ULONG64 (*)(ULONG64))call)(CALL_FLUSH);
    *target = 0x0BADCAFE600DF00DULL;
    g.State.PageValue = *target;

    // Another frame under the same page: the guest reads what that frame holds, at the address it always used.
    ULONG64* entry = &((ULONG64*)page(PAGE_EPT_TABLE))[(physical(PAGE_PROTECTED) >> 12) & 511];
    const ULONG64 own = *entry;

    *(volatile ULONG64*)(page(PAGE_OTHER) + 0x128) = 0x5EC0DF4A3E0F0E11ULL;
    *entry = (own & 0xFFF) | physical(PAGE_OTHER);
    ((ULONG64 (*)(ULONG64))call)(CALL_FLUSH);
    g.State.OtherValue = *target;
    *entry = own;
    ((ULONG64 (*)(ULONG64))call)(CALL_FLUSH);
    g.State.OwnValue = *target;

    // The page watched: every write to it comes out, because the right to write is there for one instruction only.
    if (g.CanStep)
    {
        g.Watching = 1;
        *entry = own & ~2ULL;
        ((ULONG64 (*)(ULONG64))call)(CALL_FLUSH);
        *target = 0x1111111111111111ULL;
        *target = 0x2222222222222222ULL;
        g.Watching = 0;
        *entry = own;
        ((ULONG64 (*)(ULONG64))call)(CALL_FLUSH);
        g.State.WatchedValue = *target;
    }
}

static void stop(void)
{
    if (!g.State.Launched)
    {
        return;
    }

    for (ULONG processor = 0; processor < g.Processors; ++processor)
    {
        if (g.Launched[processor])
        {
            const ULONG64 previous = KeSetSystemAffinityThreadEx(1ULL << processor);

            ((ULONG64 (*)(ULONG64))(g.Code + CODE_CALL))(CALL_STOP);
            g.Launched[processor] = 0;
            KeRevertToUserAffinityThreadEx(previous);
        }
    }

    g.State.Launched = 0;
    g.State.Entered = 0;
    g.State.Stopped = 1;
    g.State.SignatureAfter = signature();
}

void sogen_hypervisor_unload(void)
{
    stop();

    if (g.Pages != 0)
    {
        MmFreeContiguousMemory(g.Pages);
        g.Pages = 0;
    }

    if (g.Code != 0)
    {
        ExFreePoolWithTag(g.Code, TAG);
        g.Code = 0;
    }
}

NTSTATUS sogen_hypervisor(const ULONG command, SOGEN_HYPERVISOR* result)
{
    switch (command)
    {
    case SOGEN_HYPERVISOR_START:
        start();
        break;

    case SOGEN_HYPERVISOR_PROTECT:
        protect();
        break;

    case SOGEN_HYPERVISOR_STOP:
        stop();
        break;

    default:
        break;
    }

    *result = g.State;

    return STATUS_SUCCESS;
}
