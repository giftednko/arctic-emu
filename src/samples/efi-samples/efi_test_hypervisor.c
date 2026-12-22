#include "efi_checks.h"

#include <intrin.h>

// A small hypervisor, to hold the processor's virtualization to what the manuals say of it: it enters a guest and
// looks at what brings the processor back out. On an AMD processor that is SVM (AMD64 Architecture Programmer's
// Manual, volume 2, chapter 15), on an Intel processor VMX (Intel 64 and IA-32 Architectures Software Developer's
// Manual, volume 3, chapters 23 to 28).

#define LOCAL_APIC ((volatile UINT32*)0xFEE00000ULL)

// The virtual machine control block: the control area, and from 0x400 the state of the guest.
enum
{
    VMCB_EXCEPTIONS = 0x008,
    VMCB_INTERCEPTS = 0x00C,
    VMCB_INSTRUCTIONS = 0x010,
    VMCB_IO_MAP = 0x040,
    VMCB_ASID = 0x058,
    VMCB_VIRTUAL_INTERRUPT = 0x060,
    VMCB_EXIT_CODE = 0x070,
    VMCB_EXIT_INFO_1 = 0x078,
    VMCB_EXIT_INFO_2 = 0x080,
    VMCB_NESTED_PAGING = 0x090,
    VMCB_NESTED_CR3 = 0x0B0,
    VMCB_NEXT_RIP = 0x0C8,
    VMCB_ES = 0x400,
    VMCB_CS = 0x410,
    VMCB_SS = 0x420,
    VMCB_DS = 0x430,
    VMCB_GDTR = 0x460,
    VMCB_IDTR = 0x480,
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
    VMCB_PAT = 0x668,
};

enum
{
    EXIT_EXCEPTION = 0x40,
    EXIT_INTERRUPT = 0x60,
    EXIT_CPUID = 0x72,
    EXIT_IO = 0x7B,
    EXIT_VMMCALL = 0x81,
    EXIT_NESTED_PAGE_FAULT = 0x400,
};

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT64 Base;
} DESCRIPTOR_TABLE;

#pragma pack(pop)

static VOID put32(UINT8* block, UINTN offset, UINT32 value)
{
    *(UINT32*)(block + offset) = value;
}

static VOID put64(UINT8* block, UINTN offset, UINT64 value)
{
    *(UINT64*)(block + offset) = value;
}

static UINT64 get64(const UINT8* block, UINTN offset)
{
    return *(const UINT64*)(block + offset);
}

// A segment as the control block keeps it: selector, attributes, limit, base.
static VOID put_segment(UINT8* block, UINTN offset, UINT16 selector, UINT16 attributes)
{
    *(UINT16*)(block + offset) = selector;
    *(UINT16*)(block + offset + 2) = attributes;
    put32(block, offset + 4, 0xFFFFFFFF);
    put64(block, offset + 8, 0);
}

// A guest that is the hypervisor's own world again - its segments, its tables, its paging - at another place and
// on another stack. VMRUN and VMMCALL always come out.
static VOID prepare_guest(UINT8* block, const UINT8* code, UINT8* stack, UINT16 code_segment, UINT16 data_segment)
{
    DESCRIPTOR_TABLE table;
    g_system->BootServices->SetMem(block, 0x1000, 0);
    put32(block, VMCB_INSTRUCTIONS, 3);
    put32(block, VMCB_ASID, 1);
    put_segment(block, VMCB_CS, code_segment, 0xA9B);
    put_segment(block, VMCB_SS, data_segment, 0xC93);
    put_segment(block, VMCB_DS, data_segment, 0xC93);
    put_segment(block, VMCB_ES, data_segment, 0xC93);
    _sgdt(&table);
    put32(block, VMCB_GDTR + 4, table.Limit);
    put64(block, VMCB_GDTR + 8, table.Base);
    __sidt(&table);
    put32(block, VMCB_IDTR + 4, table.Limit);
    put64(block, VMCB_IDTR + 8, table.Base);
    put64(block, VMCB_EFER, __readmsr(0xC0000080));
    put64(block, VMCB_CR4, __readcr4());
    put64(block, VMCB_CR3, __readcr3());
    put64(block, VMCB_CR0, __readcr0());
    put64(block, VMCB_DR7, 0x400);
    put64(block, VMCB_DR6, 0xFFFF0FF0);
    put64(block, VMCB_RFLAGS, 2);
    put64(block, VMCB_RIP, (UINT64)code);
    put64(block, VMCB_RSP, (UINT64)stack);
    put64(block, VMCB_PAT, __readmsr(0x277));
}

static VOID check_svm(VOID (*check)(BOOLEAN condition, const CHAR16* text), volatile UINTN* timer_interrupts)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    int extended[4] = {0, 0, 0, 0};
    int svm[4] = {0, 0, 0, 0};
    __cpuid(extended, 0x80000001);
    __cpuid(svm, 0x8000000A);
    const BOOLEAN present = (extended[2] & 4) != 0 && (svm[0] & 0xFF) >= 1 && (svm[3] & 1) != 0 && (__readmsr(0xC0010114) & 0x10) == 0;
    if (present)
    {
        __writemsr(0xC0000080, __readmsr(0xC0000080) | 0x1000);
    }
    check(present && (__readmsr(0xC0000080) & 0x1000) != 0, L"the processor has SVM with nested paging, and its enable bit can be set");
    // Where the processor says that it saves the address behind an intercepted instruction, it has to.
    const BOOLEAN next = (svm[3] & 8) != 0;

    EFI_PHYSICAL_ADDRESS pages = 0;
    if (!present || boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 15, &pages) != EFI_SUCCESS)
    {
        return;
    }
    boot->SetMem((VOID*)pages, 15 * 0x1000, 0);
    UINT8* block = (UINT8*)pages;
    UINT8* host_state = block + 0x1000;
    UINT8* ports = block + 0xC000;
    UINT8* stack = block + 0x3000;
    UINT8* code = block + 0x3000;
    UINT64* nested = (UINT64*)(block + 0x4000);
    UINT64* test_page = (UINT64*)(block + 0xB000);
    __writemsr(0xC0010117, (UINT64)host_state);

    // mov ax, cs; ret - mov ax, ss; ret
    static const UINT8 read_segments[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3};
    // The entry into the guest: it keeps the registers a function has to keep, holds interrupts back for the time
    // the processor is between the two worlds, and enters with the hypervisor's interrupt flag set, so that the
    // machine's interrupts are let in while the guest runs.
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15; mov rax, rcx; clgi; sti; vmrun rax; cli; stgi; pop ...; ret
    static const UINT8 enter[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48,
                                  0x89, 0xC8, 0x0F, 0x01, 0xDD, 0xFB, 0x0F, 0x01, 0xD8, 0xFA, 0x0F, 0x01, 0xDC,
                                  0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};
    // mov eax, 0x40000000; cpuid; vmmcall; hlt
    static const UINT8 asks[] = {0xB8, 0x00, 0x00, 0x00, 0x40, 0x0F, 0xA2, 0x0F, 0x01, 0xD9, 0xF4};
    // ud2
    static const UINT8 faults[] = {0x0F, 0x0B};
    // mov rax, [address]; vmmcall; hlt
    static const UINT8 reads[] = {0x48, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0, 0x0F, 0x01, 0xD9, 0xF4};
    // jmp to itself
    static const UINT8 spins[] = {0xEB, 0xFE};

    boot->CopyMem(code, (VOID*)read_segments, sizeof(read_segments));
    const UINT16 code_segment = ((UINT16(EFIAPI*)(void))code)();
    const UINT16 data_segment = ((UINT16(EFIAPI*)(void))(code + 4))();
    UINT8* entry = code + 0x10;
    UINT8* guest = code + 0x80;
    boot->CopyMem(entry, (VOID*)enter, sizeof(enter));
    VOID(EFIAPI * run)(UINT8*) = (VOID(EFIAPI*)(UINT8*))entry;

    boot->CopyMem(guest, (VOID*)asks, sizeof(asks));
    prepare_guest(block, guest, stack, code_segment, data_segment);
    put32(block, VMCB_INTERCEPTS, 1U << 18);
    run(block);
    check(get64(block, VMCB_EXIT_CODE) == EXIT_CPUID && get64(block, VMCB_RIP) == (UINT64)guest + 5 &&
              (!next || get64(block, VMCB_NEXT_RIP) == (UINT64)guest + 7),
          L"VMRUN enters the guest, and the guest's CPUID brings the processor back to the hypervisor");

    put64(block, VMCB_RAX, 0x1234ABCD);
    put64(block, VMCB_RIP, get64(block, VMCB_RIP) + 2);
    run(block);
    check(get64(block, VMCB_EXIT_CODE) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0x1234ABCD &&
              get64(block, VMCB_RIP) == (UINT64)guest + 7 && (!next || get64(block, VMCB_NEXT_RIP) == (UINT64)guest + 10),
          L"the guest goes on with what the hypervisor answered, and its VMMCALL comes out");

    boot->CopyMem(guest, (VOID*)faults, sizeof(faults));
    prepare_guest(block, guest, stack, code_segment, data_segment);
    put32(block, VMCB_EXCEPTIONS, 1U << 6);
    run(block);
    check(get64(block, VMCB_EXIT_CODE) == EXIT_EXCEPTION + 6 && get64(block, VMCB_RIP) == (UINT64)guest,
          L"an exception the hypervisor asked for comes out before the guest gets it");

    // Nested page tables that map the first 4 GiB to themselves, in pages of 2 MiB but for the 2 MiB around one
    // page, which are in pages of 4 KiB with that one page left out.
    UINT64* top = nested;
    UINT64* pointers = nested + 512;
    UINT64* directories = nested + 2 * 512;
    UINT64* table = nested + 6 * 512;
    const UINT64 everyone = 7;
    const UINT64 missing = (UINT64)test_page;
    top[0] = (UINT64)pointers | everyone;
    for (UINT64 i = 0; i < 4; ++i)
    {
        pointers[i] = (UINT64)(directories + i * 512) | everyone;
    }
    for (UINT64 i = 0; i < 4 * 512; ++i)
    {
        directories[i] = (i << 21) | 0x80 | everyone;
    }
    for (UINT64 i = 0; i < 512; ++i)
    {
        const UINT64 page = (missing & ~0x1FFFFFULL) + (i << 12);
        table[i] = page == missing ? 0 : page | everyone;
    }
    directories[missing >> 21] = (UINT64)table | everyone;

    boot->CopyMem(guest, (VOID*)reads, sizeof(reads));
    boot->CopyMem(guest + 2, (VOID*)&missing, sizeof(missing));
    test_page[0] = 0x0BADCAFE600DF00DULL;
    prepare_guest(block, guest, stack, code_segment, data_segment);
    put64(block, VMCB_NESTED_PAGING, 1);
    put64(block, VMCB_NESTED_CR3, (UINT64)top);
    run(block);
    const BOOLEAN came_out = get64(block, VMCB_EXIT_CODE) == EXIT_NESTED_PAGE_FAULT && get64(block, VMCB_EXIT_INFO_2) == missing &&
                             (get64(block, VMCB_EXIT_INFO_1) & 1) == 0 && get64(block, VMCB_RIP) == (UINT64)guest;
    table[(missing >> 12) & 511] = missing | everyone;
    run(block);
    check(came_out && get64(block, VMCB_EXIT_CODE) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0x0BADCAFE600DF00DULL,
          L"with nested paging a page the hypervisor left out comes out as a nested page fault with its address, and is read once it is "
          L"there");

    // Port I/O of the guest's kernel, with a map of the ports the hypervisor wants: here all of them.
    // out 0x80, al; vmmcall
    static const UINT8 writes[] = {0xE6, 0x80, 0x0F, 0x01, 0xD9};
    boot->SetMem(ports, 3 * 0x1000, 0xFF);
    boot->CopyMem(guest, (VOID*)writes, sizeof(writes));
    prepare_guest(block, guest, stack, code_segment, data_segment);
    put32(block, VMCB_INTERCEPTS, 1U << 27);
    put64(block, VMCB_IO_MAP, (UINT64)ports);
    run(block);
    check(get64(block, VMCB_EXIT_CODE) == EXIT_IO && (get64(block, VMCB_EXIT_INFO_1) & 0xFFFF007F) == 0x00800010 &&
              get64(block, VMCB_EXIT_INFO_2) == (UINT64)guest + 2 && get64(block, VMCB_RIP) == (UINT64)guest,
          L"an OUT of the guest's kernel to a port the hypervisor wants comes out with the port, the size and the address behind "
          L"the instruction");

    // The machine's interrupt while the guest runs: the timer of the APIC, which the hypervisor wants for itself.
    boot->CopyMem(guest, (VOID*)spins, sizeof(spins));
    prepare_guest(block, guest, stack, code_segment, data_segment);
    put32(block, VMCB_INTERCEPTS, 1);
    put64(block, VMCB_VIRTUAL_INTERRUPT, 1ULL << 24);
    *timer_interrupts = 0;
    LOCAL_APIC[0xF0 / 4] = 0x1FF;
    LOCAL_APIC[0x3E0 / 4] = 0xB;
    LOCAL_APIC[0x320 / 4] = 0x40;
    LOCAL_APIC[0x380 / 4] = 100000;
    run(block);
    const UINTN before = *timer_interrupts;
    _enable();
    for (UINTN spin = 0; *timer_interrupts == 0 && spin < 1000; ++spin)
    {
    }
    _disable();
    check(get64(block, VMCB_EXIT_CODE) == EXIT_INTERRUPT && before == 0 && *timer_interrupts == 1,
          L"an interrupt of the machine takes the processor out of the guest, and the hypervisor's handler gets it");
    LOCAL_APIC[0x320 / 4] = 0x10000;

    __writemsr(0xC0000080, __readmsr(0xC0000080) & ~0x1000ULL);
    boot->FreePages(pages, 15);
}

// The fields of the virtual machine control structure, by their encodings.
enum
{
    VMCS_POSTED_VECTOR = 0x0002,
    VMCS_GUEST_INTERRUPT_STATUS = 0x0810,
    VMCS_MSR_BITMAP = 0x2004,
    VMCS_VIRTUAL_APIC = 0x2012,
    VMCS_APIC_ACCESS = 0x2014,
    VMCS_POSTED_DESCRIPTOR = 0x2016,
    VMCS_VM_FUNCTIONS = 0x2018,
    VMCS_EPT_POINTER = 0x201A,
    VMCS_EOI_EXIT = 0x201C,
    VMCS_EPTP_LIST = 0x2024,
    VMCS_VMREAD_BITMAP = 0x2026,
    VMCS_VMWRITE_BITMAP = 0x2028,
    VMCS_EXIT_MSR_STORE = 0x2006,
    VMCS_EXIT_MSR_LOAD = 0x2008,
    VMCS_ENTRY_MSR_LOAD = 0x200A,
    VMCS_GUEST_PHYSICAL = 0x2400,
    VMCS_LINK = 0x2800,
    VMCS_GUEST_EFER = 0x2806,
    VMCS_GUEST_BOUNDS = 0x2812,
    VMCS_PIN = 0x4000,
    VMCS_PROCESSOR = 0x4002,
    VMCS_EXCEPTIONS = 0x4004,
    VMCS_EXIT_CONTROLS = 0x400C,
    VMCS_EXIT_MSR_STORE_COUNT = 0x400E,
    VMCS_EXIT_MSR_LOAD_COUNT = 0x4010,
    VMCS_ENTRY_CONTROLS = 0x4012,
    VMCS_ENTRY_MSR_LOAD_COUNT = 0x4014,
    VMCS_ENTRY_INTERRUPTION = 0x4016,
    VMCS_ENTRY_INSTRUCTION_LENGTH = 0x401A,
    VMCS_TPR_THRESHOLD = 0x401C,
    VMCS_PROCESSOR_2 = 0x401E,
    VMCS_INSTRUCTION_ERROR = 0x4400,
    VMCS_EXIT_REASON = 0x4402,
    VMCS_EXIT_INTERRUPTION = 0x4404,
    VMCS_EXIT_INTERRUPTION_ERROR = 0x4406,
    VMCS_VECTORING = 0x4408,
    VMCS_EXIT_INSTRUCTION_LENGTH = 0x440C,
    VMCS_EXIT_INSTRUCTION_INFORMATION = 0x440E,
    VMCS_EXIT_QUALIFICATION = 0x6400,
    VMCS_GUEST_SELECTOR = 0x0800,
    VMCS_GUEST_LIMIT = 0x4800,
    VMCS_GUEST_GDTR_LIMIT = 0x4810,
    VMCS_GUEST_IDTR_LIMIT = 0x4812,
    VMCS_GUEST_ACCESS = 0x4814,
    VMCS_GUEST_INTERRUPTIBILITY = 0x4824,
    VMCS_PREEMPTION_TIMER = 0x482E,
    VMCS_GUEST_CR0 = 0x6800,
    VMCS_GUEST_CR3 = 0x6802,
    VMCS_GUEST_CR4 = 0x6804,
    VMCS_GUEST_BASE = 0x6806,
    VMCS_GUEST_GDTR_BASE = 0x6816,
    VMCS_GUEST_IDTR_BASE = 0x6818,
    VMCS_GUEST_DR7 = 0x681A,
    VMCS_GUEST_RSP = 0x681C,
    VMCS_GUEST_RIP = 0x681E,
    VMCS_GUEST_RFLAGS = 0x6820,
    VMCS_HOST_SELECTOR = 0x0C00,
    VMCS_HOST_CR0 = 0x6C00,
    VMCS_HOST_CR3 = 0x6C02,
    VMCS_HOST_CR4 = 0x6C04,
    VMCS_HOST_FS_BASE = 0x6C06,
    VMCS_HOST_GS_BASE = 0x6C08,
    VMCS_HOST_TR_BASE = 0x6C0A,
    VMCS_HOST_GDTR_BASE = 0x6C0C,
    VMCS_HOST_IDTR_BASE = 0x6C0E,
    VMCS_NO_SUCH_FIELD = 0x6C7E,
};

enum
{
    REASON_EXCEPTION = 0,
    REASON_INTERRUPT = 1,
    REASON_NMI_WINDOW = 8,
    REASON_CPUID = 10,
    REASON_HLT = 12,
    REASON_VMCALL = 18,
    REASON_VMREAD = 23,
    REASON_CONTROL_REGISTER = 28,
    REASON_IO = 30,
    REASON_RDMSR = 31,
    REASON_MONITOR_TRAP = 37,
    REASON_TPR_BELOW_THRESHOLD = 43,
    REASON_APIC_ACCESS = 44,
    REASON_VIRTUALIZED_EOI = 45,
    REASON_DESCRIPTOR_TABLE = 46,
    REASON_TASK_REGISTER = 47,
    REASON_EPT_VIOLATION = 48,
    REASON_PREEMPTION_TIMER = 52,
    REASON_APIC_WRITE = 56,
    REASON_RDRAND = 57,
    REASON_VM_FUNCTION = 59,
};

typedef struct
{
    UINT64* structure;
    UINT32 revision;
    BOOLEAN true_controls;
    UINT16 code_segment;
    UINT16 data_segment;
    UINT16 task_segment;
    UINT64 task_base;
    UINT8* stack;
} VMX_HOST;

static UINT64 field(UINT64 encoding)
{
    UINT64 value = 0;
    __vmx_vmread(encoding, &value);
    return value;
}

// What the processor makes of the controls a hypervisor wants: the capability register has the bits that must be
// set in its low half and the bits that may be set in its high half.
static UINT32 controls(UINT32 wanted, UINT32 capability)
{
    const UINT64 allowed = __readmsr(capability);
    return (wanted | (UINT32)allowed) & (UINT32)(allowed >> 32);
}

// A guest that is the hypervisor's own world again, as the one for SVM is, in a control structure made new: the
// structure is cleared, so the guest is entered with VMLAUNCH. The host the processor comes back to is this
// program; where exactly, and on which stack, the entry says when it is made.
static BOOLEAN prepare_vmx_guest(const VMX_HOST* host, const UINT8* code, UINT32 pin, UINT32 processor, UINT32 processor_2,
                                 UINT32 exit_controls)
{
    DESCRIPTOR_TABLE table;
    UINT64 address = (UINT64)host->structure;
    __vmx_vmclear(&address);
    g_system->BootServices->SetMem(host->structure, 0x1000, 0);
    *(UINT32*)host->structure = host->revision;
    if (__vmx_vmclear(&address) != 0 || __vmx_vmptrld(&address) != 0)
    {
        return FALSE;
    }

    const BOOLEAN real = host->true_controls;
    __vmx_vmwrite(VMCS_PIN, controls(pin, real ? 0x48D : 0x481));
    __vmx_vmwrite(VMCS_PROCESSOR, controls(processor | (processor_2 != 0 ? 1U << 31 : 0), real ? 0x48E : 0x482));
    if (processor_2 != 0)
    {
        __vmx_vmwrite(VMCS_PROCESSOR_2, controls(processor_2, 0x48B));
    }
    __vmx_vmwrite(VMCS_EXIT_CONTROLS, controls(exit_controls | (1U << 9), real ? 0x48F : 0x483));
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, controls(1U << 9, real ? 0x490 : 0x484));
    __vmx_vmwrite(VMCS_LINK, ~0ULL);

    // ES, CS, SS, DS, FS, GS, then the local descriptor table, which the guest has none of, and the task.
    for (UINT64 i = 0; i < 8; ++i)
    {
        const BOOLEAN is_code = i == 1;
        const BOOLEAN is_table = i == 6;
        const BOOLEAN is_task = i == 7;
        const UINT16 selector = is_code ? host->code_segment : is_task ? host->task_segment : is_table ? 0 : host->data_segment;
        const UINT32 access = is_code ? 0xA09B : is_task ? 0x8B : is_table ? 0x10000 : 0xC093;
        __vmx_vmwrite(VMCS_GUEST_SELECTOR + i * 2, selector);
        __vmx_vmwrite(VMCS_GUEST_BASE + i * 2, is_task ? host->task_base : 0);
        __vmx_vmwrite(VMCS_GUEST_LIMIT + i * 2, is_task ? 0x67 : is_table ? 0 : 0xFFFFFFFF);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + i * 2, access);
        if (i < 6)
        {
            __vmx_vmwrite(VMCS_HOST_SELECTOR + i * 2, is_code ? host->code_segment : host->data_segment);
        }
    }
    __vmx_vmwrite(VMCS_HOST_SELECTOR + 12, host->task_segment);
    __vmx_vmwrite(VMCS_HOST_TR_BASE, host->task_base);
    __vmx_vmwrite(VMCS_HOST_FS_BASE, __readmsr(0xC0000100));
    __vmx_vmwrite(VMCS_HOST_GS_BASE, __readmsr(0xC0000101));

    _sgdt(&table);
    __vmx_vmwrite(VMCS_GUEST_GDTR_BASE, table.Base);
    __vmx_vmwrite(VMCS_GUEST_GDTR_LIMIT, table.Limit);
    __vmx_vmwrite(VMCS_HOST_GDTR_BASE, table.Base);
    __sidt(&table);
    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, table.Base);
    __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, table.Limit);
    __vmx_vmwrite(VMCS_HOST_IDTR_BASE, table.Base);

    __vmx_vmwrite(VMCS_GUEST_CR0, __readcr0());
    __vmx_vmwrite(VMCS_GUEST_CR3, __readcr3());
    __vmx_vmwrite(VMCS_GUEST_CR4, __readcr4());
    __vmx_vmwrite(VMCS_HOST_CR0, __readcr0());
    __vmx_vmwrite(VMCS_HOST_CR3, __readcr3());
    __vmx_vmwrite(VMCS_HOST_CR4, __readcr4());
    __vmx_vmwrite(VMCS_GUEST_DR7, 0x400);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2);
    __vmx_vmwrite(VMCS_GUEST_RIP, (UINT64)code);
    __vmx_vmwrite(VMCS_GUEST_RSP, (UINT64)host->stack);
    return TRUE;
}

static VOID check_vmx(VOID (*check)(BOOLEAN condition, const CHAR16* text), volatile UINTN* timer_interrupts, volatile UINTN* non_maskable)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    int features[4] = {0, 0, 0, 0};
    __cpuid(features, 1);
    const BOOLEAN present = (features[2] & 0x20) != 0;
    // The firmware of a machine allows VMX and locks that. Where it has left the register open, the hypervisor does.
    if (present && (__readmsr(0x3A) & 1) == 0)
    {
        __writemsr(0x3A, __readmsr(0x3A) | 5);
    }
    const BOOLEAN allowed = present && (__readmsr(0x3A) & 5) == 5;

    EFI_PHYSICAL_ADDRESS pages = 0;
    if (!allowed || boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 32, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"the processor has VMX, its firmware has allowed it, and VMXON takes the processor into VMX operation");
        return;
    }
    boot->SetMem((VOID*)pages, 32 * 0x1000, 0);
    UINT8* block = (UINT8*)pages;
    UINT8* more = block + 0x10000;
    UINT8* code = block + 0x3000;
    UINT64* nested = (UINT64*)(block + 0x4000);
    UINT64* test_page = (UINT64*)(block + 0xB000);
    UINT8* descriptors = block + 0xC000;
    UINT8* task = block + 0xD000;
    UINT64* areas = (UINT64*)(block + 0xE000);

    // mov ax, cs; ret - mov ax, ss; ret - ltr cx; ret
    static const UINT8 segments[] = {0x66, 0x8C, 0xC8, 0xC3, 0x66, 0x8C, 0xD0, 0xC3, 0x0F, 0x00, 0xD9, 0xC3};
    // The entry into the guest. state[0] is the guest's RAX, in and out; state[1] says whether the guest has been
    // entered before. The processor comes back at "back" on the stack it is entered from, and that the entry tells
    // the control structure; where the entry is refused, the next instruction runs.
    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15, rcx; mov eax, 0x6C14; vmwrite rax, rsp; lea rdx, [back];
    // mov eax, 0x6C16; vmwrite rax, rdx; mov rax, [rcx + 8]; test rax, rax; mov rax, [rcx]; jnz resume; vmlaunch;
    // jmp refused; resume: vmresume; refused: pop rcx; mov eax, 1; jmp out; back: pop rcx; mov [rcx], rax;
    // xor eax, eax; out: pop ...; ret
    static const UINT8 enter[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x51, 0xB8, 0x14, 0x6C, 0x00,
                                  0x00, 0x0F, 0x79, 0xC4, 0x48, 0x8D, 0x15, 0x24, 0x00, 0x00, 0x00, 0xB8, 0x16, 0x6C, 0x00, 0x00, 0x0F,
                                  0x79, 0xC2, 0x48, 0x8B, 0x41, 0x08, 0x48, 0x85, 0xC0, 0x48, 0x8B, 0x01, 0x75, 0x05, 0x0F, 0x01, 0xC2,
                                  0xEB, 0x03, 0x0F, 0x01, 0xC3, 0x59, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x06, 0x59, 0x48, 0x89, 0x01,
                                  0x31, 0xC0, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};
    // mov eax, 0x40000000; cpuid; vmcall; hlt
    static const UINT8 asks[] = {0xB8, 0x00, 0x00, 0x00, 0x40, 0x0F, 0xA2, 0x0F, 0x01, 0xC1, 0xF4};
    // ud2
    static const UINT8 faults[] = {0x0F, 0x0B};
    // mov rax, [address]; vmcall; hlt
    static const UINT8 reads[] = {0x48, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0, 0x0F, 0x01, 0xC1, 0xF4};
    // vmcall; hlt
    static const UINT8 calls[] = {0x0F, 0x01, 0xC1, 0xF4};
    // jmp to itself
    static const UINT8 spins[] = {0xEB, 0xFE};

    boot->CopyMem(code, (VOID*)segments, sizeof(segments));
    UINT8* entry = code + 0x10;
    UINT8* guest = code + 0x80;
    boot->CopyMem(entry, (VOID*)enter, sizeof(enter));
    UINT64(EFIAPI * run)(UINT64*) = (UINT64(EFIAPI*)(UINT64*))entry;

    // A hypervisor's host needs a task register, which the firmware has none of: the descriptor table gets a task
    // state segment behind what it has.
    DESCRIPTOR_TABLE firmware_descriptors;
    DESCRIPTOR_TABLE firmware_interrupts;
    DESCRIPTOR_TABLE table;
    _sgdt(&firmware_descriptors);
    __sidt(&firmware_interrupts);
    const UINT16 used = (UINT16)(firmware_descriptors.Limit + 1);
    boot->CopyMem(descriptors, (VOID*)firmware_descriptors.Base, used);
    const UINT64 task_base = (UINT64)task;
    descriptors[used] = 0x67;
    descriptors[used + 2] = (UINT8)task_base;
    descriptors[used + 3] = (UINT8)(task_base >> 8);
    descriptors[used + 4] = (UINT8)(task_base >> 16);
    descriptors[used + 5] = 0x89;
    descriptors[used + 7] = (UINT8)(task_base >> 24);
    *(UINT32*)(descriptors + used + 8) = (UINT32)(task_base >> 32);
    table.Limit = (UINT16)(used + 15);
    table.Base = (UINT64)descriptors;
    _lgdt(&table);
    ((VOID(EFIAPI*)(UINT16))(code + 8))(used);

    VMX_HOST host;
    host.structure = (UINT64*)(block + 0x1000);
    host.revision = (UINT32)__readmsr(0x480) & 0x7FFFFFFF;
    host.true_controls = (BOOLEAN)((__readmsr(0x480) >> 55) & 1);
    host.code_segment = ((UINT16(EFIAPI*)(void))code)();
    host.data_segment = ((UINT16(EFIAPI*)(void))(code + 4))();
    host.task_segment = used;
    host.task_base = task_base;
    host.stack = block + 0x3000;

    __writecr0(__readcr0() | 0x20);
    __writecr4(__readcr4() | 0x2000);
    *(UINT32*)block = host.revision;
    UINT64 region = (UINT64)block;
    const BOOLEAN on = __vmx_on(&region) == 0;
    check(on, L"the processor has VMX, its firmware has allowed it, and VMXON takes the processor into VMX operation");
    if (!on)
    {
        _lgdt(&firmware_descriptors);
        boot->FreePages(pages, 32);
        return;
    }

    UINT64 state[2] = {0, 0};
    UINT64 value = 0;
    BOOLEAN made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    const BOOLEAN kept = __vmx_vmwrite(VMCS_GUEST_RSP, 0x1122334455667788ULL) == 0 && field(VMCS_GUEST_RSP) == 0x1122334455667788ULL;
    const BOOLEAN refused = __vmx_vmread(VMCS_NO_SUCH_FIELD, &value) == 1 && field(VMCS_INSTRUCTION_ERROR) == 12;
    // A field that only tells of an exit cannot be written, unless the processor says that it can.
    const BOOLEAN told =
        ((__readmsr(0x485) >> 29) & 1) != 0 || (__vmx_vmwrite(VMCS_EXIT_REASON, 1) == 1 && field(VMCS_INSTRUCTION_ERROR) == 13);
    check(made && kept && refused && told,
          L"a control structure is made the current one, a field keeps what is written to it, and a field the processor does not have "
          L"or does not let be written is refused with the error for it");

    boot->CopyMem(guest, (VOID*)asks, sizeof(asks));
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    BOOLEAN out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_CPUID && field(VMCS_GUEST_RIP) == (UINT64)guest + 5 &&
              field(VMCS_EXIT_INSTRUCTION_LENGTH) == 2,
          L"VMLAUNCH enters the guest, and the guest's CPUID brings the processor back to the hypervisor with the length of the "
          L"instruction");

    state[0] = 0x1234ABCD;
    state[1] = 1;
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    out = run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == 0x1234ABCD && field(VMCS_GUEST_RIP) == (UINT64)guest + 7 &&
              field(VMCS_EXIT_INSTRUCTION_LENGTH) == 3,
          L"VMRESUME lets the guest go on with what the hypervisor answered, and its VMCALL comes out");

    boot->CopyMem(guest, (VOID*)faults, sizeof(faults));
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 6);
    state[1] = 0;
    out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == 0x80000306 &&
              field(VMCS_GUEST_RIP) == (UINT64)guest,
          L"an exception the hypervisor asked for comes out before the guest gets it, and the exit says which");

    // An INT n of the guest through a gate its interrupt table does not have: the fault of the delivery comes out,
    // and the exit names the INT that was on its way, at the instruction and with its length. Handed in again as
    // the exit named it, with the gate there now, it reaches the guest's handler with the address behind it.
    // int 0x60; vmcall; hlt
    static const UINT8 interrupts[] = {0xCD, 0x60, 0x0F, 0x01, 0xC1, 0xF4};
    // mov rax, [rsp]; vmcall; hlt
    static const UINT8 handles[] = {0x48, 0x8B, 0x04, 0x24, 0x0F, 0x01, 0xC1, 0xF4};
    boot->CopyMem(guest, (VOID*)interrupts, sizeof(interrupts));
    boot->CopyMem(guest + 0x20, (VOID*)handles, sizeof(handles));
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 13);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN on_its_way = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == 0x80000B0D &&
                               field(VMCS_EXIT_INTERRUPTION_ERROR) == 0x60 * 8 + 2 && field(VMCS_VECTORING) == 0x80000460 &&
                               field(VMCS_GUEST_RIP) == (UINT64)guest && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 2;
    set_gate((UINT8*)firmware_interrupts.Base, 0x60, guest + 0x20, host.code_segment);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, field(VMCS_VECTORING));
    __vmx_vmwrite(VMCS_ENTRY_INSTRUCTION_LENGTH, field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[1] = 1;
    out = run(state) == 0;
    set_gate((UINT8*)firmware_interrupts.Base, 0x60, NULL, 0);
    check(on_its_way && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == (UINT64)guest + 2,
          L"an INT n of the guest whose delivery faults comes out with the INT that was on its way, at the instruction and with its "
          L"length, and handed in again it reaches the guest's handler");

    // Extended page tables that map the first 4 GiB to themselves, in pages of 2 MiB but for the 2 MiB around one
    // page, which are in pages of 4 KiB with that one page left out. A page is write-back memory.
    UINT64* top = nested;
    UINT64* pointers = nested + 512;
    UINT64* directories = nested + 2 * 512;
    UINT64* small = nested + 6 * 512;
    const UINT64 everything = 7;
    const UINT64 memory = 6 << 3;
    const UINT64 missing = (UINT64)test_page;
    top[0] = (UINT64)pointers | everything;
    for (UINT64 i = 0; i < 4; ++i)
    {
        pointers[i] = (UINT64)(directories + i * 512) | everything;
    }
    for (UINT64 i = 0; i < 4 * 512; ++i)
    {
        directories[i] = (i << 21) | 0x80 | memory | everything;
    }
    for (UINT64 i = 0; i < 512; ++i)
    {
        const UINT64 page = (missing & ~0x1FFFFFULL) + (i << 12);
        small[i] = page == missing ? 0 : page | memory | everything;
    }
    directories[missing >> 21] = (UINT64)small | everything;

    boot->CopyMem(guest, (VOID*)reads, sizeof(reads));
    boot->CopyMem(guest + 2, (VOID*)&missing, sizeof(missing));
    test_page[0] = 0x0BADCAFE600DF00DULL;
    made = prepare_vmx_guest(&host, guest, 0, 0, 1U << 1, 0);
    __vmx_vmwrite(VMCS_EPT_POINTER, (UINT64)top | (3 << 3) | 6);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN came_out = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_EPT_VIOLATION && field(VMCS_GUEST_PHYSICAL) == missing &&
                             (field(VMCS_EXIT_QUALIFICATION) & 0x3F) == 1 && field(VMCS_GUEST_RIP) == (UINT64)guest;
    small[(missing >> 12) & 511] = missing | memory | everything;
    state[1] = 1;
    out = run(state) == 0;
    check(came_out && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == 0x0BADCAFE600DF00DULL,
          L"with extended page tables a page the hypervisor left out comes out as an EPT violation with its address, and is read once "
          L"it is there");

    // The registers a hypervisor has the processor load and store on the way in and out. The guest gets one value,
    // which is stored when it is left, and the hypervisor another.
    boot->CopyMem(guest, (VOID*)calls, sizeof(calls));
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    areas[0] = 0xC0000103;
    areas[1] = 0x1234;
    areas[2] = 0xC0000103;
    areas[3] = 0;
    areas[4] = 0xC0000103;
    areas[5] = 0x5678;
    __vmx_vmwrite(VMCS_ENTRY_MSR_LOAD, (UINT64)areas);
    __vmx_vmwrite(VMCS_ENTRY_MSR_LOAD_COUNT, 1);
    __vmx_vmwrite(VMCS_EXIT_MSR_STORE, (UINT64)(areas + 2));
    __vmx_vmwrite(VMCS_EXIT_MSR_STORE_COUNT, 1);
    __vmx_vmwrite(VMCS_EXIT_MSR_LOAD, (UINT64)(areas + 4));
    __vmx_vmwrite(VMCS_EXIT_MSR_LOAD_COUNT, 1);
    __writemsr(0xC0000103, 0x1111);
    state[1] = 0;
    out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && areas[3] == 0x1234 && __readmsr(0xC0000103) == 0x5678,
          L"the registers listed for the entry are the guest's while it runs, are stored when it is left, and those listed for the "
          L"exit are the hypervisor's again");
    __writemsr(0xC0000103, 0);

    // What the guest's kernel does to the machine, and the hypervisor asked for: a new root of the page tables, a
    // port, a model specific register and a halt come out one after the other, each with what it was and how long.
    // An exit with nothing more to tell has a qualification of 0.
    // mov cr3, rax; out 0x80, al; mov ecx, 0x10; rdmsr; hlt; vmcall
    static const UINT8 works[] = {0x0F, 0x22, 0xD8, 0xE6, 0x80, 0xB9, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x32, 0xF4, 0x0F, 0x01, 0xC1};
    static const UINT64 expected[5][3] = {
        {REASON_CONTROL_REGISTER, 0x3, 3}, {REASON_IO, 0x800040, 2}, {REASON_RDMSR, 0, 2}, {REASON_HLT, 0, 1}, {REASON_VMCALL, 0, 3}};
    boot->CopyMem(guest, (VOID*)works, sizeof(works));
    made = prepare_vmx_guest(&host, guest, 0, (1U << 7) | (1U << 15) | (1U << 24), 0, 0);
    state[0] = __readcr3();
    state[1] = 0;
    BOOLEAN each = made;
    for (UINTN i = 0; i < 5 && each; ++i)
    {
        each = run(state) == 0 && (UINT16)field(VMCS_EXIT_REASON) == expected[i][0] && field(VMCS_EXIT_QUALIFICATION) == expected[i][1] &&
               field(VMCS_EXIT_INSTRUCTION_LENGTH) == expected[i][2];
        __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
        state[1] = 1;
    }
    check(each, L"a write of CR3, an OUT, an RDMSR and a HLT of the guest's kernel come out one after the other, each with what "
                L"it was and its length");

    // The machine's interrupt while the guest runs: the timer of the APIC, which the hypervisor wants for itself.
    boot->CopyMem(guest, (VOID*)spins, sizeof(spins));
    made = prepare_vmx_guest(&host, guest, 1, 0, 0, 0);
    *timer_interrupts = 0;
    LOCAL_APIC[0xF0 / 4] = 0x1FF;
    LOCAL_APIC[0x3E0 / 4] = 0xB;
    LOCAL_APIC[0x320 / 4] = 0x40;
    LOCAL_APIC[0x380 / 4] = 100000;
    state[1] = 0;
    out = made && run(state) == 0;
    const UINTN before = *timer_interrupts;
    _enable();
    for (UINTN spin = 0; *timer_interrupts == 0 && spin < 1000; ++spin)
    {
    }
    _disable();
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_INTERRUPT && before == 0 && *timer_interrupts == 1,
          L"an interrupt of the machine takes the processor out of the guest whatever the guest's interrupt flag, and the "
          L"hypervisor's handler gets it");

    // The same with the interrupt acknowledged on the way out: the exit has the vector, and no handler is called.
    made = prepare_vmx_guest(&host, guest, 1, 0, 0, 1U << 15);
    *timer_interrupts = 0;
    LOCAL_APIC[0x380 / 4] = 100000;
    state[1] = 0;
    out = made && run(state) == 0;
    const UINT64 interruption = field(VMCS_EXIT_INTERRUPTION);
    LOCAL_APIC[0xB0 / 4] = 0;
    _enable();
    for (volatile UINTN spin = 0; spin < 1000; ++spin)
    {
    }
    _disable();
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_INTERRUPT && interruption == 0x80000040 && *timer_interrupts == 0,
          L"where the hypervisor has the interrupt acknowledged when the guest is left, the exit has its vector and the handler is "
          L"not called");
    LOCAL_APIC[0x320 / 4] = 0x10000;

    // An event the hypervisor hands its guest with the entry: the timer's interrupt, which the guest's handler gets
    // before the guest's first instruction.
    boot->CopyMem(guest, (VOID*)calls, sizeof(calls));
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x202);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, 0x80000040);
    *timer_interrupts = 0;
    state[1] = 0;
    out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && *timer_interrupts == 1 && field(VMCS_ENTRY_INTERRUPTION) == 0x40 &&
              field(VMCS_GUEST_RIP) == (UINT64)guest,
          L"an interrupt the hypervisor hands the guest with the entry goes to the guest's handler before its first instruction");

    // A non-maskable interrupt the guest sends itself. Where the hypervisor has not asked for them it goes to the
    // guest's handler. Where it has, the guest is left with it, and the processor holds the next one back until
    // the hypervisor's IRET.
    // mov eax, 0xFEE00310; mov dword [rax], id << 24; mov dword [rax - 0x10], 0x400; vmcall; hlt
    static const UINT8 sends[] = {0xB8, 0x10, 0x03, 0xE0, 0xFE, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00,
                                  0xC7, 0x40, 0xF0, 0x00, 0x04, 0x00, 0x00, 0x0F, 0x01, 0xC1, 0xF4};
    // mov rax, rsp; mov ecx, ss; push rcx; push rax; pushfq; mov ecx, cs; push rcx; lea rdx, [behind]; push rdx;
    // iretq; behind: ret
    static const UINT8 returns[] = {0x48, 0x89, 0xE0, 0x8C, 0xD1, 0x51, 0x50, 0x9C, 0x8C, 0xC9, 0x51,
                                    0x48, 0x8D, 0x15, 0x03, 0x00, 0x00, 0x00, 0x52, 0x48, 0xCF, 0xC3};
    const UINT32 own = LOCAL_APIC[0x20 / 4] >> 24;
    UINT8* interrupt_return = code + 0x400;
    boot->CopyMem(interrupt_return, (VOID*)returns, sizeof(returns));
    boot->CopyMem(guest, (VOID*)sends, sizeof(sends));
    guest[10] = (UINT8)own;
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 0);
    *non_maskable = 0;
    state[1] = 0;
    out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && *non_maskable == 1,
          L"a non-maskable interrupt goes to the guest's handler where the hypervisor has not asked for it");

    made = prepare_vmx_guest(&host, guest, 1U << 3, 0, 0, 0);
    *non_maskable = 0;
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN taken = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == 0x80000202 &&
                          field(VMCS_GUEST_RIP) == (UINT64)guest + 18 && *non_maskable == 0;
    LOCAL_APIC[0x310 / 4] = own << 24;
    LOCAL_APIC[0x300 / 4] = 0x400;
    for (volatile UINTN spin = 0; spin < 1000; ++spin)
    {
    }
    const UINTN held_back = *non_maskable;
    ((VOID(EFIAPI*)(void))interrupt_return)();
    for (volatile UINTN spin = 0; *non_maskable == 0 && spin < 1000; ++spin)
    {
    }
    check(taken && held_back == 0 && *non_maskable == 1,
          L"where the hypervisor has asked for non-maskable interrupts the guest is left with one, and the next waits for the "
          L"hypervisor's IRET");

    // Virtual NMIs: the blocking is the guest's own, and the hypervisor can wait for it to end. The window stays
    // closed while the guest handles the one handed to it with the entry, and opens with the handler's IRET.
    boot->CopyMem(guest, (VOID*)asks, sizeof(asks));
    made = prepare_vmx_guest(&host, guest, 1U << 5, 0, 0, 0);
    state[1] = 0;
    const BOOLEAN without = made && run(state) == 1 && field(VMCS_INSTRUCTION_ERROR) == 7;
    made = prepare_vmx_guest(&host, guest, (1U << 3) | (1U << 5), 1U << 22, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPTIBILITY, 8);
    out = made && run(state) == 0;
    const BOOLEAN closed = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_CPUID && (field(VMCS_GUEST_INTERRUPTIBILITY) & 8) != 0;
    made = prepare_vmx_guest(&host, guest, (1U << 3) | (1U << 5), 1U << 22, 0, 0);
    __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, 0x80000202);
    *non_maskable = 0;
    out = made && run(state) == 0;
    check(without && closed && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_NMI_WINDOW && *non_maskable == 1 &&
              field(VMCS_GUEST_RIP) == (UINT64)guest && (field(VMCS_GUEST_INTERRUPTIBILITY) & 8) == 0,
          L"with virtual NMIs the hypervisor's window stays closed while the guest handles the one handed to it, and opens with "
          L"the handler's IRET");

    // The shadow of the task priority: the guest reads and writes CR8 in the page of its virtual APIC, the
    // processor's own priority stays the hypervisor's, and a priority below the threshold comes out behind the
    // write. A threshold above the priority the page has is no setting the processor takes.
    // mov rax, cr8; mov ecx, 2; mov cr8, rcx; vmcall; hlt
    static const UINT8 priorities[] = {0x44, 0x0F, 0x20, 0xC0, 0xB9, 0x02, 0x00, 0x00, 0x00,
                                       0x44, 0x0F, 0x22, 0xC1, 0x0F, 0x01, 0xC1, 0xF4};
    volatile UINT32* virtual_apic = (volatile UINT32*)(block + 0xF000);
    boot->CopyMem(guest, (VOID*)priorities, sizeof(priorities));
    made = prepare_vmx_guest(&host, guest, 0, 1U << 21, 0, 0);
    virtual_apic[0x80 / 4] = 0x50;
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
    __vmx_vmwrite(VMCS_TPR_THRESHOLD, 6);
    const BOOLEAN above = made && run(state) == 1 && field(VMCS_INSTRUCTION_ERROR) == 7;
    __vmx_vmwrite(VMCS_TPR_THRESHOLD, 3);
    const UINT64 priority = __readcr8();
    out = made && run(state) == 0;
    check(above && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_TPR_BELOW_THRESHOLD && state[0] == 5 &&
              virtual_apic[0x80 / 4] == 0x20 && field(VMCS_GUEST_RIP) == (UINT64)guest + 13 && __readcr8() == priority,
          L"with the shadow of the task priority the guest's CR8 is in the page of its virtual APIC, and a priority below the "
          L"hypervisor's threshold comes out behind the write");

    // The instructions on the descriptor tables come out with their operand: the registers of the address or the
    // register itself, and the displacement, which for an address relative to the instruction pointer is the address.
    // sgdt [rax]; sidt [rip + 0x10]; sldt ecx; vmcall; hlt
    static const UINT8 describes[] = {0x0F, 0x01, 0x00, 0x0F, 0x01, 0x0D, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x00, 0xC1, 0x0F, 0x01, 0xC1, 0xF4};
    // The reason, the instruction information with the bits that have a meaning for it, the displacement, the length.
    static const UINT64 operands[4][5] = {{REASON_DESCRIPTOR_TABLE, 0x00418100, 0xFFFFF7FF, 0, 3},
                                          {REASON_DESCRIPTOR_TABLE, 0x18418100, 0xFFFFF7FF, 0x1A, 7},
                                          {REASON_TASK_REGISTER, 0x00000408, 0x30000478, 0, 3},
                                          {REASON_VMCALL, 0, 0, 0, 3}};
    boot->CopyMem(guest, (VOID*)describes, sizeof(describes));
    made = prepare_vmx_guest(&host, guest, 0, 0, 1U << 2, 0);
    state[0] = (UINT64)test_page;
    state[1] = 0;
    each = made;
    for (UINTN i = 0; i < 4 && each; ++i)
    {
        each = run(state) == 0 && (UINT16)field(VMCS_EXIT_REASON) == operands[i][0] &&
               (field(VMCS_EXIT_INSTRUCTION_INFORMATION) & operands[i][2]) == operands[i][1] &&
               field(VMCS_EXIT_QUALIFICATION) == operands[i][3] + (i == 1 ? (UINT64)guest : 0) &&
               field(VMCS_EXIT_INSTRUCTION_LENGTH) == operands[i][4];
        __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
        state[1] = 1;
    }
    check(each, L"SGDT, SIDT and SLDT of the guest come out where the hypervisor asked for the descriptor tables, each with its "
                L"operand");

    // What goes with the rest of the processor: its RDRAND comes out where the hypervisor asked for it, with the
    // register and the size of the operand, and the bounds configuration register of MPX is the guest's on the way
    // in and empty on the way out.
    // rdrand ecx; vmcall; hlt
    static const UINT8 draws[] = {0x0F, 0xC7, 0xF1, 0x0F, 0x01, 0xC1, 0xF4};
    boot->CopyMem(guest, (VOID*)draws, sizeof(draws));
    made = prepare_vmx_guest(&host, guest, 0, 0, 1U << 11, 0);
    state[1] = 0;
    out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_RDRAND && (field(VMCS_EXIT_INSTRUCTION_INFORMATION) & 0x1878) == 0x808 &&
              field(VMCS_GUEST_RIP) == (UINT64)guest && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 3,
          L"RDRAND of the guest comes out where the hypervisor asked for it, with its register and the size of its operand");

    boot->CopyMem(guest, (VOID*)calls, sizeof(calls));
    made = prepare_vmx_guest(&host, guest, 0, 0, 0, 1U << 23);
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | (1U << 16));
    __vmx_vmwrite(VMCS_GUEST_BOUNDS, 0x5001);
    __writemsr(0xD90, 0x7001);
    out = made && run(state) == 0;
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && field(VMCS_GUEST_BOUNDS) == 0x5001 && __readmsr(0xD90) == 0,
          L"the bounds configuration register is loaded for the guest, saved when it is left, and cleared for the hypervisor");

    // The accessed and dirty flags of the extended page tables, where the pointer to the tables asks for them: a
    // read sets the accessed flag in every entry on the way, and a write the dirty flag in the last one.
    // mov rax, [address]; vmcall; mov [address], rax; vmcall; hlt
    static const UINT8 touches[] = {0x48, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0,    0x0F, 0x01, 0xC1, 0x48,
                                    0xA3, 0,    0, 0, 0, 0, 0, 0, 0, 0x0F, 0x01, 0xC1, 0xF4};
    const UINT64 flags = 0x300;
    const UINT64 was_read = 0x100;
    UINT64* last = &small[(missing >> 12) & 511];
    boot->CopyMem(guest, (VOID*)touches, sizeof(touches));
    boot->CopyMem(guest + 2, (VOID*)&missing, sizeof(missing));
    boot->CopyMem(guest + 15, (VOID*)&missing, sizeof(missing));
    made = prepare_vmx_guest(&host, guest, 0, 0, 1U << 1, 0);
    __vmx_vmwrite(VMCS_EPT_POINTER, (UINT64)top | (3 << 3) | 6 | (1 << 6));
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN accessed = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && (*last & flags) == was_read &&
                             (directories[missing >> 21] & was_read) != 0 && (pointers[missing >> 30] & was_read) != 0 &&
                             (top[0] & was_read) != 0;
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[1] = 1;
    out = run(state) == 0;
    check(accessed && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && (*last & flags) == flags,
          L"with their accessed and dirty flags asked for, the extended page tables have the accessed flag in every entry a read "
          L"went through, and the dirty flag in the last one after a write");

    // A function the hypervisor gives its guest: the guest takes another root of its extended page tables out of
    // the hypervisor's list without leaving, and reads the frame the page has there. A number the list does not
    // have comes out.
    UINT64* top_2 = (UINT64*)more;
    UINT64* pointers_2 = (UINT64*)(more + 0x1000);
    UINT64* directories_2 = (UINT64*)(more + 0x2000);
    UINT64* small_2 = (UINT64*)(more + 0x3000);
    UINT64* list = (UINT64*)(more + 0x4000);
    UINT64* other_page = (UINT64*)(more + 0x5000);
    const UINT64 gigabyte = missing >> 30;
    top_2[0] = (UINT64)pointers_2 | everything;
    for (UINT64 i = 0; i < 4; ++i)
    {
        pointers_2[i] = (i == gigabyte ? (UINT64)directories_2 : (UINT64)(directories + i * 512)) | everything;
    }
    boot->CopyMem(directories_2, directories + gigabyte * 512, 0x1000);
    boot->CopyMem(small_2, small, 0x1000);
    directories_2[(missing >> 21) & 511] = (UINT64)small_2 | everything;
    small_2[(missing >> 12) & 511] = (UINT64)other_page | memory | everything;
    list[0] = (UINT64)top | (3 << 3) | 6;
    list[1] = (UINT64)top_2 | (3 << 3) | 6;
    other_page[0] = 0x1122334455667788ULL;
    // xor eax, eax; mov ecx, 1; vmfunc; mov rax, [address]; vmcall; xor eax, eax; mov ecx, 512; vmfunc; hlt
    static const UINT8 switches[] = {0x31, 0xC0, 0xB9, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x01, 0xD4, 0x48, 0xA1, 0,    0,    0,    0,    0,
                                     0,    0,    0,    0x0F, 0x01, 0xC1, 0x31, 0xC0, 0xB9, 0x00, 0x02, 0x00, 0x00, 0x0F, 0x01, 0xD4, 0xF4};
    boot->CopyMem(guest, (VOID*)switches, sizeof(switches));
    boot->CopyMem(guest + 12, (VOID*)&missing, sizeof(missing));
    made = prepare_vmx_guest(&host, guest, 0, 0, (1U << 1) | (1U << 13), 0);
    __vmx_vmwrite(VMCS_VM_FUNCTIONS, 1);
    __vmx_vmwrite(VMCS_EPTP_LIST, (UINT64)list);
    __vmx_vmwrite(VMCS_EPT_POINTER, list[0]);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN switched =
        out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == 0x1122334455667788ULL && field(VMCS_EPT_POINTER) == list[1];
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[1] = 1;
    out = run(state) == 0;
    check(switched && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VM_FUNCTION && field(VMCS_GUEST_RIP) == (UINT64)guest + 30 &&
              field(VMCS_EXIT_INSTRUCTION_LENGTH) == 3,
          L"VMFUNC of the guest takes another root of its extended page tables out of the hypervisor's list without leaving the "
          L"guest, and a number the list does not have comes out");

    // The VMX-preemption timer: the processor counts it down by the time stamp counter while the guest runs and
    // comes back to the hypervisor when it is at zero - before the guest's first instruction where it starts
    // there -, and an exit for something else keeps what was left of it.
    const UINT32 rate = (UINT32)__readmsr(0x485) & 0x1F;
    const UINT64 long_count = 0x10000000;
    const UINT64 short_count = 20000;
    boot->CopyMem(guest, (VOID*)calls, sizeof(calls));
    made = prepare_vmx_guest(&host, guest, 1U << 6, 0, 0, 1U << 22);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, 0);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN at_once = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_PREEMPTION_TIMER && field(VMCS_GUEST_RIP) == (UINT64)guest;
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, long_count);
    state[1] = 1;
    out = run(state) == 0;
    const UINT64 left = field(VMCS_PREEMPTION_TIMER);
    const BOOLEAN kept_count = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && left != 0 && left <= long_count;
    boot->CopyMem(guest, (VOID*)spins, sizeof(spins));
    made = prepare_vmx_guest(&host, guest, 1U << 6, 0, 0, 1U << 22);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, short_count);
    state[1] = 0;
    const UINT64 started = __rdtsc();
    out = made && run(state) == 0;
    const UINT64 passed = __rdtsc() - started;
    check(at_once && kept_count && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_PREEMPTION_TIMER && field(VMCS_PREEMPTION_TIMER) == 0 &&
              passed >= (short_count << rate),
          L"the VMX-preemption timer takes the processor out of a guest that spins once the time stamp counter has counted it down, "
          L"at once where it starts at zero, and an exit for something else keeps what was left of it");

    // A shadow of the control structure: the guest reads and writes the fields of the structure the link names
    // without leaving, the hypervisor's own structure stays as it is, and a field the hypervisor keeps to itself in
    // its bitmap comes out. A link to a structure that is no shadow is no state the guest can be entered with, and
    // no guest is entered from a shadow.
    UINT8* shadow = more + 0x6000;
    UINT8* read_map = more + 0x7000;
    UINT8* write_map = more + 0x8000;
    const UINT32 is_shadow = 0x80000000;
    UINT64 shadow_address = (UINT64)shadow;
    *(UINT32*)shadow = host.revision | is_shadow;
    __vmx_vmclear(&shadow_address);
    read_map[VMCS_GUEST_RFLAGS / 8] = (UINT8)(1 << (VMCS_GUEST_RFLAGS % 8));
    // mov eax, 0x681C; mov rcx, 0x1122334455667788; vmwrite rax, rcx; vmread rdx, rax; mov rax, rdx; vmcall;
    // mov eax, 0x6820; vmread rdx, rax; hlt
    static const UINT8 shadows[] = {0xB8, 0x1C, 0x68, 0x00, 0x00, 0x48, 0xB9, 0x88, 0x77, 0x66, 0x55, 0x44,
                                    0x33, 0x22, 0x11, 0x0F, 0x79, 0xC1, 0x0F, 0x78, 0xC2, 0x48, 0x89, 0xD0,
                                    0x0F, 0x01, 0xC1, 0xB8, 0x20, 0x68, 0x00, 0x00, 0x0F, 0x78, 0xC2, 0xF4};
    boot->CopyMem(guest, (VOID*)shadows, sizeof(shadows));
    made = prepare_vmx_guest(&host, guest, 0, 0, 1U << 14, 0);
    __vmx_vmwrite(VMCS_LINK, shadow_address);
    __vmx_vmwrite(VMCS_VMREAD_BITMAP, (UINT64)read_map);
    __vmx_vmwrite(VMCS_VMWRITE_BITMAP, (UINT64)write_map);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN its_own = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == 0x1122334455667788ULL &&
                            field(VMCS_GUEST_RSP) == (UINT64)host.stack;
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[1] = 1;
    out = run(state) == 0;
    const BOOLEAN withheld = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMREAD && field(VMCS_GUEST_RIP) == (UINT64)guest + 32 &&
                             field(VMCS_EXIT_INSTRUCTION_LENGTH) == 3;
    __vmx_vmclear(&shadow_address);
    *(UINT32*)shadow = host.revision;
    out = run(state) == 0;
    const BOOLEAN no_shadow = out && (UINT32)field(VMCS_EXIT_REASON) == 0x80000021 && field(VMCS_EXIT_QUALIFICATION) == 4;
    *(UINT32*)shadow = host.revision | is_shadow;
    const BOOLEAN read_back =
        __vmx_vmptrld(&shadow_address) == 0 && field(VMCS_GUEST_RSP) == 0x1122334455667788ULL && __vmx_vmlaunch() == 2;
    check(its_own && withheld && no_shadow && read_back,
          L"where the hypervisor shadows the control structure its guest reads and writes the structure the link names without "
          L"leaving, a field kept back in the bitmap comes out, and no guest is entered from a shadow or with a link to none");

    // The monitor trap flag: the guest is left behind one instruction, whatever the instruction is.
    // inc eax; inc eax; vmcall; hlt
    static const UINT8 steps[] = {0xFF, 0xC0, 0xFF, 0xC0, 0x0F, 0x01, 0xC1, 0xF4};
    const UINT32 monitor_trap = 1U << 27;
    boot->CopyMem(guest, (VOID*)steps, sizeof(steps));
    made = prepare_vmx_guest(&host, guest, 0, monitor_trap, 0, 0);
    state[0] = 5;
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN stepped =
        out && (UINT16)field(VMCS_EXIT_REASON) == REASON_MONITOR_TRAP && field(VMCS_GUEST_RIP) == (UINT64)guest + 2 && state[0] == 6;
    __vmx_vmwrite(VMCS_PROCESSOR, field(VMCS_PROCESSOR) & ~(UINT64)monitor_trap);
    state[1] = 1;
    out = run(state) == 0;
    check(stepped && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == 7,
          L"with the monitor trap flag the guest is left behind one instruction, and without it runs on");

    // An unrestricted guest: one that starts in real mode, without protection and without paging, as a machine
    // does, with the extended page tables under it. It computes in 16 bits, and takes itself into protected mode
    // without leaving. The exit leaves the guest's mode in the entry control for it.
    // mov ax, 0x1234; mov bx, ax; add ax, bx; vmcall; mov eax, cr0; or al, 1; mov cr0, eax; vmcall; hlt
    static const UINT8 real_mode[] = {0xB8, 0x34, 0x12, 0x89, 0xC3, 0x01, 0xD8, 0x0F, 0x01, 0xC1, 0x0F,
                                      0x20, 0xC0, 0x0C, 0x01, 0x0F, 0x22, 0xC0, 0x0F, 0x01, 0xC1, 0xF4};
    const UINT64 protection_and_paging = 0x80000001;
    boot->CopyMem(guest, (VOID*)real_mode, sizeof(real_mode));
    made = prepare_vmx_guest(&host, guest, 0, 0, (1U << 1) | (1U << 7), 0);
    __vmx_vmwrite(VMCS_EPT_POINTER, (UINT64)top | (3 << 3) | 6);
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, controls(1U << 15, host.true_controls ? 0x490 : 0x484));
    __vmx_vmwrite(VMCS_GUEST_EFER, 0);
    __vmx_vmwrite(VMCS_GUEST_CR0, 0x30);
    __vmx_vmwrite(VMCS_GUEST_CR4, 0x2000);
    __vmx_vmwrite(VMCS_GUEST_CR3, 0);
    for (UINT64 i = 0; i < 6; ++i)
    {
        const BOOLEAN is_code = i == 1;
        __vmx_vmwrite(VMCS_GUEST_SELECTOR + i * 2, 0);
        __vmx_vmwrite(VMCS_GUEST_BASE + i * 2, is_code ? (UINT64)guest : 0);
        __vmx_vmwrite(VMCS_GUEST_LIMIT + i * 2, 0xFFFF);
        __vmx_vmwrite(VMCS_GUEST_ACCESS + i * 2, is_code ? 0x9B : 0x93);
    }
    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, 0);
    __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, 0x3FF);
    __vmx_vmwrite(VMCS_GUEST_RIP, 0);
    __vmx_vmwrite(VMCS_GUEST_RSP, 0);
    state[0] = 0;
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN in_real_mode = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && (UINT16)state[0] == 0x2468 &&
                                 field(VMCS_GUEST_RIP) == 7 && (field(VMCS_GUEST_CR0) & protection_and_paging) == 0 &&
                                 (field(VMCS_ENTRY_CONTROLS) & (1U << 9)) == 0;
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[1] = 1;
    out = run(state) == 0;
    check(in_real_mode && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && field(VMCS_GUEST_RIP) == 18 &&
              (field(VMCS_GUEST_CR0) & protection_and_paging) == 1,
          L"an unrestricted guest starts in real mode over the extended page tables, computes in 16 bits, and takes itself into "
          L"protected mode without leaving");

    // The page the hypervisor names for its guest's APIC: the task priority there is the one in the page of the
    // virtual APIC, read and written without leaving, and a priority below the threshold comes out behind the
    // write. Any other register of the page comes out, with its place and the kind of the access.
    volatile UINT32* apic_page = (volatile UINT32*)(more + 0x9000);
    const UINT64 priority_register = (UINT64)apic_page + 0x80;
    const UINT64 identity_register = (UINT64)apic_page + 0x20;
    // mov eax, [priority]; vmcall; mov [priority], eax; mov eax, [identity]; hlt
    static const UINT8 apic_registers[] = {0xA1, 0, 0, 0, 0, 0,    0, 0, 0, 0x0F, 0x01, 0xC1, 0xA3, 0, 0,   0,
                                           0,    0, 0, 0, 0, 0xA1, 0, 0, 0, 0,    0,    0,    0,    0, 0xF4};
    boot->CopyMem(guest, (VOID*)apic_registers, sizeof(apic_registers));
    boot->CopyMem(guest + 1, (VOID*)&priority_register, sizeof(priority_register));
    boot->CopyMem(guest + 13, (VOID*)&priority_register, sizeof(priority_register));
    boot->CopyMem(guest + 22, (VOID*)&identity_register, sizeof(identity_register));
    apic_page[0x80 / 4] = 0xAAAAAAAA;
    virtual_apic[0x80 / 4] = 0x50;
    made = prepare_vmx_guest(&host, guest, 0, 1U << 21, 1U << 0, 0);
    __vmx_vmwrite(VMCS_APIC_ACCESS, (UINT64)apic_page);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
    __vmx_vmwrite(VMCS_TPR_THRESHOLD, 3);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN from_shadow = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && (UINT32)state[0] == 0x50;
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[0] = 0x20;
    state[1] = 1;
    out = run(state) == 0;
    const BOOLEAN into_shadow = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_TPR_BELOW_THRESHOLD &&
                                field(VMCS_GUEST_RIP) == (UINT64)guest + 21 && virtual_apic[0x80 / 4] == 0x20 &&
                                apic_page[0x80 / 4] == 0xAAAAAAAA;
    __vmx_vmwrite(VMCS_TPR_THRESHOLD, 0);
    out = run(state) == 0;
    check(from_shadow && into_shadow && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_APIC_ACCESS &&
              field(VMCS_EXIT_QUALIFICATION) == 0x20 && field(VMCS_GUEST_RIP) == (UINT64)guest + 21,
          L"in the page the hypervisor names for the guest's APIC the task priority is the virtual APIC's, read and written "
          L"without leaving, and any other register comes out with its place in the page");

    // The same priority as a register of the x2APIC, where the hypervisor virtualizes that one.
    // mov ecx, 0x808; rdmsr; vmcall; mov ecx, 0x808; mov eax, 0x20; xor edx, edx; wrmsr; hlt
    static const UINT8 x2apic_registers[] = {0xB9, 0x08, 0x08, 0x00, 0x00, 0x0F, 0x32, 0x0F, 0x01, 0xC1, 0xB9, 0x08, 0x08,
                                             0x00, 0x00, 0xB8, 0x20, 0x00, 0x00, 0x00, 0x31, 0xD2, 0x0F, 0x30, 0xF4};
    UINT8* register_map = more + 0xA000;
    boot->CopyMem(guest, (VOID*)x2apic_registers, sizeof(x2apic_registers));
    virtual_apic[0x80 / 4] = 0x50;
    made = prepare_vmx_guest(&host, guest, 0, (1U << 21) | (1U << 28), 1U << 4, 0);
    __vmx_vmwrite(VMCS_MSR_BITMAP, (UINT64)register_map);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
    __vmx_vmwrite(VMCS_TPR_THRESHOLD, 3);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN as_register = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && (UINT32)state[0] == 0x50;
    __vmx_vmwrite(VMCS_GUEST_RIP, field(VMCS_GUEST_RIP) + field(VMCS_EXIT_INSTRUCTION_LENGTH));
    state[1] = 1;
    out = run(state) == 0;
    check(as_register && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_TPR_BELOW_THRESHOLD &&
              field(VMCS_GUEST_RIP) == (UINT64)guest + 24 && virtual_apic[0x80 / 4] == 0x20 && __readcr8() == priority,
          L"where the hypervisor virtualizes the x2APIC the guest reads and writes the task priority of its virtual APIC as a "
          L"register, and the processor's own priority stays the hypervisor's");

    // Virtual interrupts: the hypervisor says in the guest's interrupt status what the virtual APIC has requested,
    // and the processor delivers it to the guest's handler itself, before the guest's first instruction where the
    // guest lets interrupts in. The handler reads what is in service and ends the interrupt, both as registers of
    // the x2APIC and without leaving, and reads that nothing is in service any more.
    // mov ecx, 0x813; rdmsr; mov esi, eax; mov ecx, 0x80B; xor eax, eax; xor edx, edx; wrmsr; mov ecx, 0x813; rdmsr;
    // shl eax, 8; or eax, esi; vmcall; hlt
    static const UINT8 serves[] = {0xB9, 0x13, 0x08, 0x00, 0x00, 0x0F, 0x32, 0x89, 0xC6, 0xB9, 0x0B, 0x08,
                                   0x00, 0x00, 0x31, 0xC0, 0x31, 0xD2, 0x0F, 0x30, 0xB9, 0x13, 0x08, 0x00,
                                   0x00, 0x0F, 0x32, 0xC1, 0xE0, 0x08, 0x09, 0xF0, 0x0F, 0x01, 0xC1, 0xF4};
    const UINT32 external_interrupts = 1U << 0;
    const UINT32 x2apic_with_interrupts = (1U << 4) | (1U << 8) | (1U << 9);
    const UINT32 handed = 0x60;
    const UINT32 requested_word = (0x200 + handed / 32 * 0x10) / 4;
    const UINT32 in_service_word = (0x100 + handed / 32 * 0x10) / 4;
    UINT8* handler = guest + 0x40;
    boot->CopyMem(guest, (VOID*)calls, sizeof(calls));
    boot->CopyMem(handler, (VOID*)serves, sizeof(serves));
    boot->SetMem((VOID*)virtual_apic, 0x1000, 0);
    virtual_apic[requested_word] = 1U << (handed % 32);
    set_gate((UINT8*)firmware_interrupts.Base, handed, handler, host.code_segment);
    made = prepare_vmx_guest(&host, guest, external_interrupts, (1U << 21) | (1U << 28), x2apic_with_interrupts, 0);
    __vmx_vmwrite(VMCS_MSR_BITMAP, (UINT64)register_map);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
    __vmx_vmwrite(VMCS_GUEST_INTERRUPT_STATUS, handed);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x202);
    state[0] = 0;
    state[1] = 0;
    out = made && run(state) == 0;
    set_gate((UINT8*)firmware_interrupts.Base, handed, NULL, 0);
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && state[0] == 1 && field(VMCS_GUEST_RIP) == (UINT64)handler + 32 &&
              *(UINT64*)field(VMCS_GUEST_RSP) == (UINT64)guest && field(VMCS_GUEST_INTERRUPT_STATUS) == 0 &&
              virtual_apic[requested_word] == 0 && virtual_apic[in_service_word] == 0 && virtual_apic[0xA0 / 4] == 0,
          L"a virtual interrupt the hypervisor leaves in the guest's interrupt status is delivered to the guest's handler by the "
          L"processor, and the handler ends it in the virtual APIC, without the guest being left");

    // The same through the page the hypervisor names for the APIC, with the APIC's registers in the page of the
    // virtual APIC. An interrupt the guest sends itself is delivered behind the write that sends it. The end of an
    // interrupt the hypervisor asked to be told of comes out behind the write, with the vector; so does the write
    // of a register the processor does nothing with, with its place; and a register is read without leaving.
    // mov rax, page; mov dword [rax + 0x300], 0x40061; vmcall; hlt
    static const UINT8 sends_itself[] = {0x48, 0xB8, 0,    0,    0,    0,    0,    0,    0,    0,    0xC7, 0x80,
                                         0x00, 0x03, 0x00, 0x00, 0x61, 0x00, 0x04, 0x00, 0x0F, 0x01, 0xC1, 0xF4};
    // mov dword [rax + 0xB0], 0; mov dword [rax + 0x380], 0x1234; mov eax, [rax + 0x30]; vmcall; hlt
    static const UINT8 ends[] = {0xC7, 0x80, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x80, 0x80, 0x03,
                                 0x00, 0x00, 0x34, 0x12, 0x00, 0x00, 0x8B, 0x40, 0x30, 0x0F, 0x01, 0xC1, 0xF4};
    const UINT32 page_with_interrupts = (1U << 0) | (1U << 8) | (1U << 9);
    const UINT32 sent = 0x61;
    const UINT32 command = 0x40000 | sent;
    const UINT64 page_address = (UINT64)apic_page;
    boot->CopyMem(guest, (VOID*)sends_itself, sizeof(sends_itself));
    boot->CopyMem(guest + 2, (VOID*)&page_address, sizeof(page_address));
    boot->CopyMem(handler, (VOID*)ends, sizeof(ends));
    boot->SetMem((VOID*)virtual_apic, 0x1000, 0);
    boot->SetMem((VOID*)apic_page, 0x1000, 0);
    virtual_apic[0x30 / 4] = 0x50014;
    set_gate((UINT8*)firmware_interrupts.Base, sent, handler, host.code_segment);
    made = prepare_vmx_guest(&host, guest, external_interrupts, 1U << 21, page_with_interrupts, 0);
    __vmx_vmwrite(VMCS_APIC_ACCESS, page_address);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
    __vmx_vmwrite(VMCS_EOI_EXIT + 2, 1ULL << (sent - 64));
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x202);
    state[1] = 0;
    out = made && run(state) == 0;
    const BOOLEAN ended = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VIRTUALIZED_EOI && field(VMCS_EXIT_QUALIFICATION) == sent &&
                          field(VMCS_GUEST_RIP) == (UINT64)handler + 10 && *(UINT64*)field(VMCS_GUEST_RSP) == (UINT64)guest + 20 &&
                          virtual_apic[0x300 / 4] == command && apic_page[0x300 / 4] == 0 && field(VMCS_GUEST_INTERRUPT_STATUS) == 0;
    state[1] = 1;
    out = run(state) == 0;
    const BOOLEAN told_of_write = out && (UINT16)field(VMCS_EXIT_REASON) == REASON_APIC_WRITE && field(VMCS_EXIT_QUALIFICATION) == 0x380 &&
                                  field(VMCS_GUEST_RIP) == (UINT64)handler + 20 && virtual_apic[0x380 / 4] == 0x1234;
    out = run(state) == 0;
    set_gate((UINT8*)firmware_interrupts.Base, sent, NULL, 0);
    check(ended && told_of_write && out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && (UINT32)state[0] == 0x50014,
          L"with the APIC's registers in the page of the virtual APIC an interrupt the guest sends itself is delivered behind the "
          L"write, its end and the write of a register the processor leaves alone come out, and a register is read without leaving");

    // Interrupts posted to the guest: the hypervisor's notification - here the timer's interrupt - does not take
    // the processor out of the guest. The processor ends it in the machine's APIC, takes what the descriptor has
    // requested into the virtual APIC, and delivers that to the guest's handler.
    volatile UINT32* posted = (volatile UINT32*)(more + 0xB000);
    const UINT32 posted_interrupts = 1U << 7;
    const UINT32 notification = 0x40;
    const UINT32 wanted = 0x62;
    boot->CopyMem(guest, (VOID*)spins, sizeof(spins));
    boot->CopyMem(handler, (VOID*)calls, sizeof(calls));
    boot->SetMem((VOID*)virtual_apic, 0x1000, 0);
    posted[wanted / 32] = 1U << (wanted % 32);
    posted[8] = 1;
    set_gate((UINT8*)firmware_interrupts.Base, wanted, handler, host.code_segment);
    made =
        prepare_vmx_guest(&host, guest, external_interrupts | posted_interrupts, (1U << 21) | (1U << 28), (1U << 4) | (1U << 9), 1U << 15);
    __vmx_vmwrite(VMCS_MSR_BITMAP, (UINT64)register_map);
    __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
    __vmx_vmwrite(VMCS_POSTED_VECTOR, notification);
    __vmx_vmwrite(VMCS_POSTED_DESCRIPTOR, (UINT64)posted);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 0x202);
    *timer_interrupts = 0;
    LOCAL_APIC[0x320 / 4] = notification;
    LOCAL_APIC[0x380 / 4] = 100000;
    state[1] = 0;
    out = made && run(state) == 0;
    LOCAL_APIC[0x320 / 4] = 0x10000;
    set_gate((UINT8*)firmware_interrupts.Base, wanted, NULL, 0);
    check(out && (UINT16)field(VMCS_EXIT_REASON) == REASON_VMCALL && field(VMCS_GUEST_RIP) == (UINT64)handler &&
              *(UINT64*)field(VMCS_GUEST_RSP) == (UINT64)guest && field(VMCS_GUEST_INTERRUPT_STATUS) == wanted << 8 && posted[8] == 0 &&
              posted[wanted / 32] == 0 && *timer_interrupts == 0 && (LOCAL_APIC[(0x100 + notification / 32 * 0x10) / 4] & 1) == 0,
          L"the notification of posted interrupts does not take the processor out of the guest: the processor ends it, takes what "
          L"the descriptor has requested into the virtual APIC, and delivers that to the guest's handler");

    __vmx_off();
    __writecr4(__readcr4() & ~0x2000ULL);
    _lgdt(&firmware_descriptors);
    __lidt(&firmware_interrupts);
    boot->FreePages(pages, 32);
}

VOID check_hypervisor(VOID (*check)(BOOLEAN condition, const CHAR16* text), volatile UINTN* timer_interrupts, volatile UINTN* non_maskable)
{
    int vendor[4] = {0, 0, 0, 0};
    __cpuid(vendor, 0);
    // "AuthenticAMD"
    if (vendor[1] == 0x68747541 && vendor[3] == 0x69746E65 && vendor[2] == 0x444D4163)
    {
        check_svm(check, timer_interrupts);
    }
    // "GenuineIntel"
    if (vendor[1] == 0x756E6547 && vendor[3] == 0x49656E69 && vendor[2] == 0x6C65746E)
    {
        check_vmx(check, timer_interrupts, non_maskable);
    }
}
