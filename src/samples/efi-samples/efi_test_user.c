#include "efi_checks.h"

#include <intrin.h>

// Code in ring 3: the processor leaves ring 0 for a page and a stack that are a user's, and comes back through a
// gate of the interrupt table onto the stack the task state segment names. Supervisor mode access prevention is on
// meanwhile, as a system has it: what ring 0 may not touch then is the user's own to use, also for an instruction
// that is the supervisor's by habit - an IRETQ in ring 3 takes its frame from the user's stack (Intel SDM volume 3,
// 4.6.1 and 6.14).

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT64 Base;
} TABLE_REGISTER;

#pragma pack(pop)

enum
{
    PAGE_FAULT = 14,
    USER_GATE = 0x62,
    USER_PAGE = 7,
    ACCESS_PREVENTION = 0x200000,
    INTERRUPT_HERE = 0x80,
    DROPPED = 0x100,
};

// 512 GiB up, behind the second entry of the top page table: the user's code, and then its stack.
#define USER_BASE  0x8000000000ULL
#define USER_STACK (USER_BASE + 0x2000 - 0x10)

static volatile UINTN g_arrivals;
static volatile UINTN g_faults;
static volatile UINT64 g_arrival[5];
static volatile UINT64 g_arrival_frame;
static UINT64 g_way_back;
static const UINT64* g_ring0_stack;
static UINT64 g_ring0_code_segment;
static UINT64 g_ring0_stack_segment;

// The processor goes on in ring 0 where it left it: the frame it returns through is the handler's to write.
static VOID leave_ring3(UINT64* frame)
{
    frame[0] = g_way_back;
    frame[1] = g_ring0_code_segment;
    frame[3] = *g_ring0_stack;
    frame[4] = g_ring0_stack_segment;
}

static VOID EFIAPI on_user_gate(UINT64* frame)
{
    ++g_arrivals;
    g_arrival_frame = (UINT64)frame;
    for (UINTN i = 0; i < 5; ++i)
    {
        g_arrival[i] = frame[i];
    }
    leave_ring3(frame);
}

static VOID EFIAPI on_user_fault(UINT64* frame)
{
    ++g_faults;
    leave_ring3(frame + 1);
}

VOID check_user_mode(VOID (*check)(BOOLEAN condition, const CHAR16* text))
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS pages = 0;
    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 10, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"pages for the code in ring 3");
        return;
    }
    boot->SetMem((VOID*)pages, 10 * 0x1000, 0);
    UINT8* block = (UINT8*)pages;
    UINT8* code = block;
    UINT8* descriptors = block + 0x1000;
    UINT8* task = block + 0x2000;
    const UINT64 ring0_stack = (UINT64)block + 0x4000;
    UINT8* user_code = block + 0x4000;
    UINT64* top = (UINT64*)(block + 0x6000);
    UINT64* second = (UINT64*)(block + 0x7000);
    UINT64* third = (UINT64*)(block + 0x8000);
    UINT64* fourth = (UINT64*)(block + 0x9000);

    // mov ax, cs; ret - mov ax, ss; ret - mov ax, ds; ret - ltr cx; ret - mov ds, cx; mov es, cx; ret
    static const UINT8 segments[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3, 0x66, 0x8C, 0xD8,
                                     0xC3, 0x0F, 0x00, 0xD9, 0xC3, 0x8E, 0xD9, 0x8E, 0xC1, 0xC3};
    // The way into ring 3, with the instruction pointer, the stack pointer and the two selectors the user gets. The
    // stack pointer of ring 0 is kept where a handler finds it, and the handler returns to "back".
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15; mov rax, g_ring0_stack; mov [rax], rsp; push r9; push rdx;
    // pushfq; push r8; push rcx; iretq; back: pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    static const UINT8 enter[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0xB8, 0,    0,
                                  0,    0,    0,    0,    0,    0,    0x48, 0x89, 0x20, 0x41, 0x51, 0x52, 0x9C, 0x41, 0x50, 0x51,
                                  0x48, 0xCF, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

    enum
    {
        KEPT_STACK = 14,
        BACK = 34,
    };

    // The user's code: an IRETQ of its own to the next instruction, with a stack pointer 0x100 lower, and from there
    // through the gate.
    // mov rax, rsp; sub rax, 0x100; lea rdx, [next]; mov ecx, ss; push rcx; push rax; pushfq; mov ecx, cs; push rcx;
    // push rdx; iretq; next: int 0x62; jmp to itself
    static const UINT8 returns[] = {0x48, 0x89, 0xE0, 0x48, 0x2D, 0x00, 0x01, 0x00, 0x00, 0x48, 0x8D, 0x15, 0x0B,      0x00, 0x00, 0x00,
                                    0x8C, 0xD1, 0x51, 0x50, 0x9C, 0x8C, 0xC9, 0x51, 0x52, 0x48, 0xCF, 0xCD, USER_GATE, 0xEB, 0xFE};
    // int 0x62; jmp to itself
    static const UINT8 asks[] = {0xCD, USER_GATE, 0xEB, 0xFE};

    boot->CopyMem(code, (VOID*)segments, sizeof(segments));
    UINT8* entry = code + 0x20;
    boot->CopyMem(entry, (VOID*)enter, sizeof(enter));
    // Kept in the block and not in the image: the entry is code of the block, and not the image's.
    g_ring0_stack = (const UINT64*)(code + 0xF00);
    boot->CopyMem(entry + KEPT_STACK, (VOID*)&g_ring0_stack, sizeof(g_ring0_stack));
    VOID(EFIAPI * go)(UINT64, UINT64, UINT64, UINT64) = (VOID(EFIAPI*)(UINT64, UINT64, UINT64, UINT64))entry;
    UINT8* gate_handler = code + 0x80;
    UINT8* fault_handler = make_handler(gate_handler, on_user_gate, FALSE);
    make_handler(fault_handler, on_user_fault, TRUE);
    boot->CopyMem(user_code, (VOID*)returns, sizeof(returns));
    boot->CopyMem(user_code + INTERRUPT_HERE, (VOID*)asks, sizeof(asks));

    g_way_back = (UINT64)entry + BACK;
    g_ring0_code_segment = ((UINT16(EFIAPI*)(void))code)();
    g_ring0_stack_segment = ((UINT16(EFIAPI*)(void))(code + 4))();
    const UINT16 data_segment = ((UINT16(EFIAPI*)(void))(code + 8))();

    // The firmware's descriptors, and behind them a data and a code segment of ring 3 and a task state segment with
    // the stack of ring 0.
    TABLE_REGISTER firmware_descriptors;
    TABLE_REGISTER table;
    TABLE_REGISTER interrupts;
    _sgdt(&firmware_descriptors);
    __sidt(&interrupts);
    const UINT16 used = (UINT16)(firmware_descriptors.Limit + 1);
    const UINT64 user_stack_segment = used | 3U;
    const UINT64 user_code_segment = (used + 8U) | 3U;
    const UINT16 task_segment = (UINT16)(used + 16);
    const UINT64 task_base = (UINT64)task;
    boot->CopyMem(descriptors, (VOID*)firmware_descriptors.Base, used);
    *(UINT64*)(descriptors + used) = 0x00CFF3000000FFFFULL;
    *(UINT64*)(descriptors + used + 8) = 0x00AFFB000000FFFFULL;
    descriptors[task_segment] = 0x67;
    descriptors[task_segment + 2] = (UINT8)task_base;
    descriptors[task_segment + 3] = (UINT8)(task_base >> 8);
    descriptors[task_segment + 4] = (UINT8)(task_base >> 16);
    descriptors[task_segment + 5] = 0x89;
    descriptors[task_segment + 7] = (UINT8)(task_base >> 24);
    *(UINT32*)(descriptors + task_segment + 8) = (UINT32)(task_base >> 32);
    *(UINT64*)(task + 4) = ring0_stack;
    *(UINT16*)(task + 0x66) = 0x68;
    table.Limit = (UINT16)(task_segment + 15);
    table.Base = (UINT64)descriptors;

    // The firmware's page tables, and for the user two pages that every level of the tables calls the user's.
    const UINT64 address_mask = 0x000FFFFFFFFFF000ULL;
    const UINT64 firmware_tables = __readcr3();
    boot->CopyMem(top, (VOID*)(firmware_tables & address_mask), 0x1000);
    top[1] = (UINT64)second | USER_PAGE;
    second[0] = (UINT64)third | USER_PAGE;
    third[0] = (UINT64)fourth | USER_PAGE;
    fourth[0] = (UINT64)user_code | USER_PAGE;
    fourth[1] = ((UINT64)user_code + 0x1000) | USER_PAGE;

    UINT8* interrupt_table = (UINT8*)interrupts.Base;
    UINT8 gates[32];
    boot->CopyMem(gates, interrupt_table + PAGE_FAULT * 16, 16);
    boot->CopyMem(gates + 16, interrupt_table + USER_GATE * 16, 16);
    set_gate(interrupt_table, PAGE_FAULT, fault_handler, (UINT16)g_ring0_code_segment);
    set_gate(interrupt_table, USER_GATE, gate_handler, (UINT16)g_ring0_code_segment);
    // The gate is one that code in ring 3 may ask for.
    interrupt_table[USER_GATE * 16 + 5] = 0xEE;

    int features[4] = {0, 0, 0, 0};
    __cpuidex(features, 7, 0);
    const BOOLEAN prevention = ((UINT32)features[1] & 0x100000) != 0;
    const UINT64 control = __readcr4();
    _disable();
    _lgdt(&table);
    ((VOID(EFIAPI*)(UINT16))(code + 12))(task_segment);
    __writecr3((UINT64)top);
    if (prevention)
    {
        __writecr4(control | ACCESS_PREVENTION);
    }

    go(USER_BASE + INTERRUPT_HERE, USER_STACK, user_code_segment, user_stack_segment);
    const BOOLEAN there_and_back = g_arrivals == 1 && g_faults == 0 && g_arrival[0] == USER_BASE + INTERRUPT_HERE + 2 &&
                                   g_arrival[1] == user_code_segment && g_arrival[3] == USER_STACK && g_arrival[4] == user_stack_segment &&
                                   g_arrival_frame == ring0_stack - 5 * sizeof(UINT64);

    g_arrivals = 0;
    go(USER_BASE, USER_STACK, user_code_segment, user_stack_segment);
    const BOOLEAN returned = g_arrivals == 1 && g_faults == 0 && g_arrival[0] == USER_BASE + sizeof(returns) - 2 &&
                             g_arrival[1] == user_code_segment && g_arrival[3] == USER_STACK - DROPPED &&
                             g_arrival[4] == user_stack_segment;

    __writecr4(control);
    __writecr3(firmware_tables);
    _lgdt(&firmware_descriptors);
    ((VOID(EFIAPI*)(UINT16))(code + 16))(data_segment);
    boot->CopyMem(interrupt_table + PAGE_FAULT * 16, gates, 16);
    boot->CopyMem(interrupt_table + USER_GATE * 16, gates + 16, 16);

    check(there_and_back, L"the processor runs code in ring 3 and comes back through a gate, onto the stack the task state segment names");
    check(prevention && returned,
          L"an IRETQ in ring 3 takes its frame from the user's stack while supervisor mode access prevention is on");
    boot->FreePages(pages, 10);
}
