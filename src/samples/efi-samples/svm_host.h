#pragma once

#include "efi_checks.h"

#include <intrin.h>

// A small hypervisor for an AMD processor, for the programs that hold its virtualization, SVM, to the manual (AMD64
// Architecture Programmer's Manual, volume 2, chapter 15). Its guest is this program's own world again - its segments,
// its tables, its paging - at another place and on another stack, until a check changes something of that.

#define LOCAL_APIC ((volatile UINT32*)0xFEE00000ULL)

// The virtual machine control block (appendix B): the control area, and from 0x400 the state of the guest.
enum
{
    VMCB_INTERCEPTS = 0x000,
    VMCB_PAUSE_THRESHOLD = 0x03C,
    VMCB_PAUSE_COUNT = 0x03E,
    VMCB_IO_MAP = 0x040,
    VMCB_MSR_MAP = 0x048,
    VMCB_TSC_OFFSET = 0x050,
    VMCB_ASID = 0x058,
    VMCB_TLB_CONTROL = 0x05C,
    VMCB_VIRTUAL_INTERRUPT = 0x060,
    VMCB_VIRTUAL_VECTOR = 0x064,
    VMCB_INTERRUPT_STATE = 0x068,
    VMCB_EXIT_CODE = 0x070,
    VMCB_EXIT_INFO_1 = 0x078,
    VMCB_EXIT_INFO_2 = 0x080,
    VMCB_EXIT_EVENT = 0x088,
    VMCB_NESTED_PAGING = 0x090,
    VMCB_AVIC_BAR = 0x098,
    VMCB_EVENT = 0x0A8,
    VMCB_EVENT_ERROR = 0x0AC,
    VMCB_NESTED_CR3 = 0x0B0,
    VMCB_EXTENSIONS = 0x0B8,
    VMCB_CLEAN = 0x0C0,
    VMCB_NEXT_RIP = 0x0C8,
    VMCB_FETCHED = 0x0D0,
    VMCB_AVIC_PAGE = 0x0E0,
    VMCB_AVIC_LOGICAL = 0x0F0,
    VMCB_AVIC_PHYSICAL = 0x0F8,
    VMCB_ES = 0x400,
    VMCB_CS = 0x410,
    VMCB_SS = 0x420,
    VMCB_DS = 0x430,
    VMCB_FS = 0x440,
    VMCB_GS = 0x450,
    VMCB_GDTR = 0x460,
    VMCB_LDTR = 0x470,
    VMCB_IDTR = 0x480,
    VMCB_TR = 0x490,
    VMCB_CPL = 0x4CB,
    VMCB_EFER = 0x4D0,
    VMCB_CR4 = 0x548,
    VMCB_CR3 = 0x550,
    VMCB_CR0 = 0x558,
    VMCB_DR7 = 0x560,
    VMCB_DR6 = 0x568,
    VMCB_RFLAGS = 0x570,
    VMCB_RIP = 0x578,
    VMCB_RSP = 0x5D8,
    VMCB_RAX = 0x5F8,
    VMCB_STAR = 0x600,
    VMCB_LSTAR = 0x608,
    VMCB_CSTAR = 0x610,
    VMCB_SFMASK = 0x618,
    VMCB_KERNEL_GS = 0x620,
    VMCB_SYSENTER_CS = 0x628,
    VMCB_SYSENTER_ESP = 0x630,
    VMCB_SYSENTER_EIP = 0x638,
    VMCB_CR2 = 0x640,
    VMCB_PAT = 0x668,
    VMCB_DEBUG_CONTROL = 0x670,
    VMCB_BRANCH_FROM = 0x678,
    VMCB_BRANCH_TO = 0x680,
    VMCB_INTERRUPT_FROM = 0x688,
    VMCB_INTERRUPT_TO = 0x690,
};

// The exit codes (appendix C). One below 0xC0 is also the place of its intercept in the control block's first words.
enum
{
    EXIT_READ_CR = 0x00,
    EXIT_WRITE_CR = 0x10,
    EXIT_READ_DR = 0x20,
    EXIT_WRITE_DR = 0x30,
    EXIT_EXCEPTION = 0x40,
    EXIT_INTERRUPT = 0x60,
    EXIT_NMI = 0x61,
    EXIT_SMI = 0x62,
    EXIT_INIT = 0x63,
    EXIT_VIRTUAL_INTERRUPT = 0x64,
    EXIT_WRITE_CR0_SELECTIVE = 0x65,
    EXIT_READ_IDTR = 0x66,
    EXIT_READ_GDTR = 0x67,
    EXIT_READ_LDTR = 0x68,
    EXIT_READ_TR = 0x69,
    EXIT_WRITE_IDTR = 0x6A,
    EXIT_WRITE_GDTR = 0x6B,
    EXIT_WRITE_LDTR = 0x6C,
    EXIT_WRITE_TR = 0x6D,
    EXIT_RDTSC = 0x6E,
    EXIT_RDPMC = 0x6F,
    EXIT_PUSHF = 0x70,
    EXIT_POPF = 0x71,
    EXIT_CPUID = 0x72,
    EXIT_RSM = 0x73,
    EXIT_IRET = 0x74,
    EXIT_SOFTWARE_INTERRUPT = 0x75,
    EXIT_INVD = 0x76,
    EXIT_PAUSE = 0x77,
    EXIT_HLT = 0x78,
    EXIT_INVLPG = 0x79,
    EXIT_INVLPGA = 0x7A,
    EXIT_IO = 0x7B,
    EXIT_MSR = 0x7C,
    EXIT_TASK_SWITCH = 0x7D,
    EXIT_FERR_FREEZE = 0x7E,
    EXIT_SHUTDOWN = 0x7F,
    EXIT_VMRUN = 0x80,
    EXIT_VMMCALL = 0x81,
    EXIT_VMLOAD = 0x82,
    EXIT_VMSAVE = 0x83,
    EXIT_STGI = 0x84,
    EXIT_CLGI = 0x85,
    EXIT_SKINIT = 0x86,
    EXIT_RDTSCP = 0x87,
    EXIT_ICEBP = 0x88,
    EXIT_WBINVD = 0x89,
    EXIT_MONITOR = 0x8A,
    EXIT_MWAIT = 0x8B,
    EXIT_MWAIT_ARMED = 0x8C,
    EXIT_XSETBV = 0x8D,
    EXIT_RDPRU = 0x8E,
    EXIT_NESTED_PAGE_FAULT = 0x400,
    EXIT_AVIC_INCOMPLETE = 0x401,
    EXIT_AVIC_NOT_ACCELERATED = 0x402,
};

#define EXIT_INVALID (~0ULL)

// What the features of leaf 8000_000A are called in EDX.
enum
{
    SVM_NESTED_PAGING = 1U << 0,
    SVM_BRANCH_RECORDS = 1U << 1,
    SVM_LOCK = 1U << 2,
    SVM_NEXT_RIP = 1U << 3,
    SVM_TSC_RATIO = 1U << 4,
    SVM_CLEAN_BITS = 1U << 5,
    SVM_FLUSH_BY_ASID = 1U << 6,
    SVM_DECODE_ASSISTS = 1U << 7,
    SVM_PAUSE_FILTER = 1U << 10,
    SVM_PAUSE_THRESHOLD = 1U << 12,
    SVM_AVIC = 1U << 13,
    SVM_VIRTUAL_VMLOAD = 1U << 15,
    SVM_VIRTUAL_GIF = 1U << 16,
    SVM_EXECUTE_TRAP = 1U << 17,
    SVM_VIRTUAL_NMI = 1U << 25,
};

#define MSR_EFER           0xC0000080U
#define MSR_STAR           0xC0000081U
#define MSR_LSTAR          0xC0000082U
#define MSR_SFMASK         0xC0000084U
#define MSR_FS_BASE        0xC0000100U
#define MSR_GS_BASE        0xC0000101U
#define MSR_KERNEL_GS_BASE 0xC0000102U
#define MSR_TSC_RATIO      0xC0000104U
#define MSR_VM_CR          0xC0010114U
#define MSR_VM_HSAVE_PA    0xC0010117U
#define MSR_SVM_KEY        0xC0010118U
#define MSR_DOORBELL       0xC001011BU
#define EFER_SVME          0x1000ULL

// An event in EVENTINJ and in EXITINTINFO: the vector, and these.
enum
{
    EVENT_INTERRUPT = 0U << 8,
    EVENT_NMI = 2U << 8,
    EVENT_EXCEPTION = 3U << 8,
    EVENT_SOFTWARE = 4U << 8,
    EVENT_HAS_ERROR = 1U << 11,
};

#define EVENT_VALID 0x80000000U

// What the control block has at VMCB_VIRTUAL_INTERRUPT beside the task priority: the virtual interrupt and its
// priority, and the switches of what is virtual.
enum
{
    VIRTUAL_INTERRUPT = 1U << 8,
    VIRTUAL_GIF = 1U << 9,
    VIRTUAL_NMI = 1U << 11,
    VIRTUAL_NMI_BLOCKED = 1U << 12,
    VIRTUAL_PRIORITY = 1U << 16,
    VIRTUAL_IGNORES_PRIORITY = 1U << 20,
    VIRTUAL_MASKING = 1U << 24,
    VIRTUAL_GIF_ENABLED = 1U << 25,
    VIRTUAL_NMI_ENABLED = 1U << 26,
};

#define VIRTUAL_AVIC 0x80000000U

#define PAGE_ENTRY   7ULL
#define LARGE_PAGE   0x80ULL
#define NO_EXECUTE   0x8000000000000000ULL

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT64 Base;
} DESCRIPTOR_TABLE;

#pragma pack(pop)

// The guest's registers that the control block does not have, in and out.
typedef struct
{
    UINT64 rcx;
    UINT64 rdx;
    UINT64 rbx;
    UINT64 rsi;
    UINT64 rdi;
    UINT64 r8;
    UINT64 r9;
    UINT64 r10;
} GUEST_REGISTERS;

typedef struct
{
    EFI_PHYSICAL_ADDRESS pages;
    UINT32 features;

    // The control block, and where the processor keeps the host.
    UINT8* block;
    UINT8* host_state;

    // The guest's code, its stack, the guest's handlers of interrupts and where the next one goes, an interrupt table
    // for a guest that has one of its own, and pages to do something with.
    UINT8* code;
    UINT8* stack;
    UINT8* handlers;
    UINT8* handler;
    UINT8* interrupt_table;
    UINT8* spare;
    UINT8* io_map;
    UINT8* msr_map;

    // The tables of nested paging: the top, the level below it, four directories, and one table.
    UINT64* nested;
    UINT16 code_segment;
    UINT16 data_segment;
    GUEST_REGISTERS* registers;

    // Whether the machine's interrupts are let in while the guest runs.
    BOOLEAN interrupts;

    VOID(EFIAPI* enter)(GUEST_REGISTERS* registers, UINT8* block, UINT64 interrupts);
} SVM_HOST;

enum
{
    SVM_SPARE_PAGES = 8,
    SVM_HOST_PAGES = 1 + 1 + 1 + 2 + SVM_SPARE_PAGES + 1 + 3 + 2 + 7,
};

static __inline VOID put16(UINT8* block, UINTN offset, UINT16 value)
{
    *(UINT16*)(block + offset) = value;
}

static __inline VOID put32(UINT8* block, UINTN offset, UINT32 value)
{
    *(UINT32*)(block + offset) = value;
}

static __inline VOID put64(UINT8* block, UINTN offset, UINT64 value)
{
    *(UINT64*)(block + offset) = value;
}

static __inline UINT32 get32(const UINT8* block, UINTN offset)
{
    return *(const UINT32*)(block + offset);
}

static __inline UINT64 get64(const UINT8* block, UINTN offset)
{
    return *(const UINT64*)(block + offset);
}

// A segment as the control block keeps it: selector, attributes, limit, base.
static __inline VOID put_segment(
    UINT8* block,
    UINTN offset,
    UINT16 selector,
    UINT16 attributes,
    UINT32 limit,
    UINT64 base
)
{
    put16(block, offset, selector);
    put16(block, offset + 2, attributes);
    put32(block, offset + 4, limit);
    put64(block, offset + 8, base);
}

static __inline BOOLEAN has_svm(void)
{
    int extended[4] = {0, 0, 0, 0};
    __cpuid(extended, 0x80000001);

    return (extended[2] & 4) != 0;
}

static __inline UINT32 svm_features(void)
{
    int leaf[4] = {0, 0, 0, 0};
    __cpuid(leaf, 0x8000000A);

    return (UINT32)leaf[3];
}

// SVM is switched on, and the hypervisor has its memory. An answer is given only when that fails.
static __inline BOOLEAN svm_open(SVM_HOST* host)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    boot->SetMem(host, sizeof(*host), 0);

    if ((__readmsr(MSR_VM_CR) & 0x10) != 0
        || boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, SVM_HOST_PAGES, &host->pages) != EFI_SUCCESS)
    {
        check(FALSE, L"SVM is not disabled, and the hypervisor has its memory");
        return FALSE;
    }

    boot->SetMem((VOID*)host->pages, SVM_HOST_PAGES * 0x1000, 0);

    host->features = svm_features();
    host->block = (UINT8*)host->pages;
    host->host_state = host->block + 0x1000;
    host->code = host->host_state + 0x1000;
    host->handlers = host->code + 0x800;
    host->registers = (GUEST_REGISTERS*)(host->code + 0xE00);
    host->stack = host->code + 0x3000;
    host->spare = host->stack;
    host->interrupt_table = host->spare + SVM_SPARE_PAGES * 0x1000;
    host->io_map = host->interrupt_table + 0x1000;
    host->msr_map = host->io_map + 0x3000;
    host->nested = (UINT64*)(host->msr_map + 0x2000);

    // mov ax, cs; ret - mov ax, ss; ret
    static const UINT8 segments[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3};

    // The entry into the guest, with the guest's registers in rcx, the control block in rdx and in r8 whether the
    // machine's interrupts are let in while the guest runs. The two worlds are apart with the global interrupt flag
    // off, and the function comes back with the interrupt flag off.
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15, rcx; mov rax, rdx; mov rbp, r8; mov rdx, [rcx + 8]; ...;
    // mov r10, [rcx + 56]; mov rcx, [rcx]; clgi; test ebp, ebp; jz closed; sti; closed: vmrun rax; xchg rcx, [rsp];
    // mov [rcx + 8], rdx; ...; mov [rcx + 56], r10; pop qword ptr [rcx]; cli; stgi; pop r15, ..., rbx; ret
    static const UINT8 enter[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x51, 0x48,
                                  0x8B, 0xC2, 0x49, 0x8B, 0xE8, 0x48, 0x8B, 0x51, 0x08, 0x48, 0x8B, 0x59, 0x10, 0x48,
                                  0x8B, 0x71, 0x18, 0x48, 0x8B, 0x79, 0x20, 0x4C, 0x8B, 0x41, 0x28, 0x4C, 0x8B, 0x49,
                                  0x30, 0x4C, 0x8B, 0x51, 0x38, 0x48, 0x8B, 0x09, 0x0F, 0x01, 0xDD, 0x85, 0xED, 0x74,
                                  0x01, 0xFB, 0x0F, 0x01, 0xD8, 0x48, 0x87, 0x0C, 0x24, 0x48, 0x89, 0x51, 0x08, 0x48,
                                  0x89, 0x59, 0x10, 0x48, 0x89, 0x71, 0x18, 0x48, 0x89, 0x79, 0x20, 0x4C, 0x89, 0x41,
                                  0x28, 0x4C, 0x89, 0x49, 0x30, 0x4C, 0x89, 0x51, 0x38, 0x8F, 0x01, 0xFA, 0x0F, 0x01,
                                  0xDC, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

    UINT8* own = host->code + 0xF00;
    boot->CopyMem(own, (VOID*)segments, sizeof(segments));
    host->code_segment = ((UINT16(EFIAPI*)(void))own)();
    host->data_segment = ((UINT16(EFIAPI*)(void))(own + 4))();
    boot->CopyMem(own + 0x10, (VOID*)enter, sizeof(enter));
    host->enter = (VOID(EFIAPI*)(GUEST_REGISTERS*, UINT8*, UINT64))(own + 0x10);

    __writemsr(MSR_EFER, __readmsr(MSR_EFER) | EFER_SVME);
    __writemsr(MSR_VM_HSAVE_PA, (UINT64)host->host_state);

    return TRUE;
}

static __inline VOID svm_close(SVM_HOST* host)
{
    __writemsr(MSR_VM_HSAVE_PA, 0);
    __writemsr(MSR_EFER, __readmsr(MSR_EFER) & ~EFER_SVME);
    g_system->BootServices->FreePages(host->pages, SVM_HOST_PAGES);
}

static __inline VOID svm_intercept(SVM_HOST* host, UINT32 exit_code)
{
    put32(
        host->block,
        VMCB_INTERCEPTS + exit_code / 32 * 4,
        get32(host->block, VMCB_INTERCEPTS + exit_code / 32 * 4) | 1U << (exit_code % 32)
    );
}

static __inline VOID svm_let_through(SVM_HOST* host, UINT32 exit_code)
{
    put32(
        host->block,
        VMCB_INTERCEPTS + exit_code / 32 * 4,
        get32(host->block, VMCB_INTERCEPTS + exit_code / 32 * 4) & ~(1U << (exit_code % 32))
    );
}

// A control block made new for a guest that runs the code. VMRUN and VMMCALL always come out, and so does a shutdown,
// which would be the machine's otherwise.
static __inline VOID svm_prepare(SVM_HOST* host, const UINT8* code, UINTN size)
{
    DESCRIPTOR_TABLE table;
    UINT8* block = host->block;

    g_system->BootServices->SetMem(block, 0x1000, 0);
    g_system->BootServices->SetMem(host->registers, sizeof(*host->registers), 0);
    g_system->BootServices->CopyMem(host->code, (VOID*)code, size);

    host->interrupts = FALSE;

    svm_intercept(host, EXIT_VMRUN);
    svm_intercept(host, EXIT_VMMCALL);
    svm_intercept(host, EXIT_SHUTDOWN);

    put32(block, VMCB_ASID, 1);
    put64(block, VMCB_IO_MAP, (UINT64)host->io_map);
    put64(block, VMCB_MSR_MAP, (UINT64)host->msr_map);

    put_segment(block, VMCB_CS, host->code_segment, 0xA9B, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_SS, host->data_segment, 0xC93, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_DS, host->data_segment, 0xC93, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_ES, host->data_segment, 0xC93, 0xFFFFFFFF, 0);

    _sgdt(&table);
    put_segment(block, VMCB_GDTR, 0, 0, table.Limit, table.Base);
    __sidt(&table);
    put_segment(block, VMCB_IDTR, 0, 0, table.Limit, table.Base);

    put64(block, VMCB_EFER, __readmsr(MSR_EFER));
    put64(block, VMCB_CR4, __readcr4());
    put64(block, VMCB_CR3, __readcr3());
    put64(block, VMCB_CR0, __readcr0());
    put64(block, VMCB_DR7, 0x400);
    put64(block, VMCB_DR6, 0xFFFF0FF0);
    put64(block, VMCB_RFLAGS, 2);
    put64(block, VMCB_RIP, (UINT64)host->code);
    put64(block, VMCB_RSP, (UINT64)host->stack);
    put64(block, VMCB_PAT, __readmsr(0x277));
}

// The guest gets an interrupt table with nothing in it, and handlers for vectors.
static __inline VOID svm_own_interrupts(SVM_HOST* host)
{
    g_system->BootServices->SetMem(host->interrupt_table, 0x1000, 0);
    put_segment(host->block, VMCB_IDTR, 0, 0, 0xFFF, (UINT64)host->interrupt_table);
    host->handler = host->handlers;
}

static __inline VOID svm_handle(SVM_HOST* host, UINTN vector, const UINT8* code, UINTN size)
{
    g_system->BootServices->CopyMem(host->handler, (VOID*)code, size);
    set_gate(host->interrupt_table, vector, host->handler, host->code_segment);
    host->handler += (size + 15) & ~15ULL;
}

// The guest is in ring 3. The program's page tables are the supervisor's, so it gets others, in two of the spare pages.
static __inline VOID svm_in_ring_3(SVM_HOST* host)
{
    UINT64* tables = (UINT64*)(host->spare + 0x1000);
    g_system->BootServices->SetMem(tables, 0x2000, 0);
    tables[0] = (UINT64)(tables + 512) | PAGE_ENTRY;

    for (UINT64 gigabyte = 0; gigabyte < 4; ++gigabyte)
    {
        tables[512 + gigabyte] = gigabyte << 30 | LARGE_PAGE | PAGE_ENTRY;
    }

    put64(host->block, VMCB_CR3, (UINT64)tables);
    host->block[VMCB_CPL] = 3;
}

// The guest is in 32-bit protected mode without paging. Its segments are flat, and besides them its descriptor table,
// in the fourth of the spare pages, has three task state segments: the one it is in, one that is free, and one that
// waits for the return from the first.
enum
{
    SVM_CODE_32 = 0x08,
    SVM_DATA_32 = 0x10,
    SVM_OWN_TASK = 0x18,
    SVM_FREE_TASK = 0x20,
    SVM_WAITING_TASK = 0x28,
};

static __inline UINT64 svm_descriptor_32(UINT64 base, UINT64 limit, UINT64 attributes)
{
    return (limit & 0xFFFF) | (base & 0xFFFFFF) << 16 | (attributes & 0xF0FF) << 40 | (limit >> 16 & 0xF) << 48
        | (base >> 24 & 0xFF) << 56;
}

static __inline VOID svm_in_protected_mode(SVM_HOST* host)
{
    UINT8* block = host->block;
    UINT64* table = (UINT64*)(host->spare + 0x3000);
    UINT8* tasks = host->spare + 0x3100;

    g_system->BootServices->SetMem(table, 0x1000, 0);

    table[SVM_CODE_32 / 8] = svm_descriptor_32(0, 0xFFFFF, 0xC09B);
    table[SVM_DATA_32 / 8] = svm_descriptor_32(0, 0xFFFFF, 0xC093);
    table[SVM_OWN_TASK / 8] = svm_descriptor_32((UINT64)tasks, 0x67, 0x8B);
    table[SVM_FREE_TASK / 8] = svm_descriptor_32((UINT64)tasks + 0x80, 0x67, 0x89);
    table[SVM_WAITING_TASK / 8] = svm_descriptor_32((UINT64)tasks + 0x100, 0x67, 0x8B);

    put16(tasks, 0, SVM_WAITING_TASK);

    put_segment(block, VMCB_CS, SVM_CODE_32, 0xC9B, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_SS, SVM_DATA_32, 0xC93, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_DS, SVM_DATA_32, 0xC93, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_ES, SVM_DATA_32, 0xC93, 0xFFFFFFFF, 0);
    put_segment(block, VMCB_TR, SVM_OWN_TASK, 0x8B, 0x67, (UINT64)tasks);
    put_segment(block, VMCB_GDTR, 0, 0, 0xFF, (UINT64)table);

    put64(block, VMCB_CR0, 0x11);
    put64(block, VMCB_CR4, 0);
    put64(block, VMCB_EFER, EFER_SVME);
}

// Enters the guest. What comes back is the exit code.
static __inline UINT64 svm_run(SVM_HOST* host)
{
    host->enter(host->registers, host->block, host->interrupts);
    return get64(host->block, VMCB_EXIT_CODE);
}

// The guest goes on behind the instruction it was left at.
static __inline UINT64 svm_run_behind(SVM_HOST* host)
{
    put64(host->block, VMCB_RIP, get64(host->block, VMCB_NEXT_RIP));
    return svm_run(host);
}

// A few bytes of code as a function of the hypervisor's own.
static __inline VOID* svm_function(SVM_HOST* host, const UINT8* code, UINTN size)
{
    UINT8* place = host->code + 0x700;
    g_system->BootServices->CopyMem(place, (VOID*)code, size);
    place[size] = 0xC3;

    return place;
}

// Whether the guest was left at an instruction, so many bytes behind the beginning of its code, and nRIP is behind
// that.
static __inline BOOLEAN svm_left_at(const SVM_HOST* host, UINTN place, UINTN length)
{
    return get64(host->block, VMCB_RIP) == (UINT64)host->code + place
        && get64(host->block, VMCB_NEXT_RIP) == (length == 0 ? 0 : (UINT64)host->code + place + length);
}

// Nested page tables that map the first 4 GiB to themselves in pages of 2 MiB, but for the 2 MiB around one address,
// which are in pages of 4 KiB. What comes back is the entry of that address.
static __inline UINT64* svm_nest(SVM_HOST* host, UINT64 split)
{
    UINT64* pointers = host->nested + 512;
    UINT64* directories = host->nested + 2 * 512;
    UINT64* table = host->nested + 6 * 512;

    g_system->BootServices->SetMem(host->nested, 2 * 0x1000, 0);
    host->nested[0] = (UINT64)pointers | PAGE_ENTRY;

    for (UINT64 i = 0; i < 4; ++i)
    {
        pointers[i] = (UINT64)(directories + i * 512) | PAGE_ENTRY;
    }

    for (UINT64 i = 0; i < 4 * 512; ++i)
    {
        directories[i] = (i << 21) | LARGE_PAGE | PAGE_ENTRY;
    }

    for (UINT64 i = 0; i < 512; ++i)
    {
        table[i] = (split & ~0x1FFFFFULL) | (i << 12) | PAGE_ENTRY;
    }

    directories[split >> 21] = (UINT64)table | PAGE_ENTRY;
    put64(host->block, VMCB_NESTED_PAGING, 1);
    put64(host->block, VMCB_NESTED_CR3, (UINT64)host->nested);

    return &table[(split >> 12) & 511];
}

// An answer about the guest. One that is wrong says how the guest was left.
static __inline VOID svm_check(const SVM_HOST* host, BOOLEAN condition, const CHAR16* text)
{
    static const struct
    {
        const CHAR16* name;
        UINTN offset;
    } fields[] = {
        {L" exit code ", VMCB_EXIT_CODE},
        {L" info 1 ", VMCB_EXIT_INFO_1},
        {L" info 2 ", VMCB_EXIT_INFO_2},
        {L" event ", VMCB_EXIT_EVENT},
        {L" rip ", VMCB_RIP},
        {L" nrip ", VMCB_NEXT_RIP},
        {L" rax ", VMCB_RAX},
    };

    check(condition, text);

    if (condition)
    {
        return;
    }

    print(L"      code at ");
    print_hex((UINT64)host->code);

    for (UINTN i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
    {
        print(fields[i].name);
        print_hex(get64(host->block, fields[i].offset));
    }

    print(L"\r\n");
}

// The vector of the exception an instruction of the program's own raises, or -1, with its error code: the instruction
// is run with a value in RCX and another in RAX, and in EDX the high half of the latter, as WRMSR takes it.
static volatile UINT32 g_raised_error;
static volatile UINT64 g_raised_vector;
static UINT8* g_raised_return;

static VOID EFIAPI on_invalid_opcode(UINT64* frame)
{
    g_raised_vector = 6;
    frame[0] = (UINT64)g_raised_return;
}

static VOID EFIAPI on_general_protection(UINT64* frame)
{
    g_raised_vector = 13;
    g_raised_error = (UINT32)frame[0];
    frame[1] = (UINT64)g_raised_return;
}

static __inline INT32 raised_by(const UINT8* instruction, UINTN size, UINT64 rcx, UINT64 rax)
{
    // mov rax, rdx; shr rdx, 32
    static const UINT8 before[] = {0x48, 0x89, 0xD0, 0x48, 0xC1, 0xEA, 0x20};
    static const UINT8 read_code_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS page = 0;
    DESCRIPTOR_TABLE table;
    UINT8 kept[2][16];

    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &page) != EFI_SUCCESS)
    {
        return -2;
    }

    UINT8* code = (UINT8*)page;
    boot->CopyMem(code + 0x800, (VOID*)read_code_segment, sizeof(read_code_segment));

    const UINT16 segment = ((UINT16(EFIAPI*)(void))(code + 0x800))();

    boot->CopyMem(code, (VOID*)before, sizeof(before));
    boot->CopyMem(code + sizeof(before), (VOID*)instruction, size);
    g_raised_return = code + sizeof(before) + size;
    *g_raised_return = 0xC3;

    UINT8* invalid_opcode = code + 0x100;
    UINT8* general_protection = make_handler(invalid_opcode, on_invalid_opcode, FALSE);

    make_handler(general_protection, on_general_protection, TRUE);

    __sidt(&table);
    boot->CopyMem(kept[0], (UINT8*)table.Base + 6 * 16, 16);
    boot->CopyMem(kept[1], (UINT8*)table.Base + 13 * 16, 16);
    set_gate((UINT8*)table.Base, 6, invalid_opcode, segment);
    set_gate((UINT8*)table.Base, 13, general_protection, segment);
    g_raised_vector = ~0ULL;
    ((VOID(EFIAPI*)(UINT64, UINT64))code)(rcx, rax);

    boot->CopyMem((UINT8*)table.Base + 6 * 16, kept[0], 16);
    boot->CopyMem((UINT8*)table.Base + 13 * 16, kept[1], 16);
    boot->FreePages(page, 1);

    return (INT32)g_raised_vector;
}

// Whether the processor refuses a value for a model specific register, with a general protection fault.
static __inline BOOLEAN msr_refuses(UINT32 index, UINT64 value)
{
    static const UINT8 wrmsr[] = {0x0F, 0x30};
    return raised_by(wrmsr, sizeof(wrmsr), index, value) == 13 && g_raised_error == 0;
}

// On a processor of another make there is no SVM, and its instructions are none.
static __inline VOID check_without_svm(void)
{
    static const UINT8 vmrun[] = {0x0F, 0x01, 0xD8};
    static const UINT8 vmmcall[] = {0x0F, 0x01, 0xD9};

    check(
        raised_by(vmrun, sizeof(vmrun), 0, 0) == 6 && raised_by(vmmcall, sizeof(vmmcall), 0, 0) == 6,
        L"on a processor without SVM VMRUN and VMMCALL are invalid opcodes"
    );
}
