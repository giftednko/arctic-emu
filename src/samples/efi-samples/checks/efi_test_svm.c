#include "svm_host.h"

// SVM, held to the manual: what the processor says it has, its registers, what VMRUN refuses, what is exchanged at the
// entry and at the exit, and every intercept of an instruction with what its exit has to tell. The numbers in the
// comments are sections of the AMD64 Architecture Programmer's Manual, volume 2.

static SVM_HOST g_host;

// 15.4, 15.30, 15.31
static VOID check_registers(void)
{
    static const UINT8 vmrun[] = {0x0F, 0x01, 0xD8};
    static const UINT8 vmload[] = {0x0F, 0x01, 0xDA};
    static const UINT8 vmsave[] = {0x0F, 0x01, 0xDB};
    static const UINT8 stgi[] = {0x0F, 0x01, 0xDC};
    static const UINT8 clgi[] = {0x0F, 0x01, 0xDD};
    static const UINT8 vmmcall[] = {0x0F, 0x01, 0xD9};
    static const UINT8 rdmsr[] = {0x0F, 0x32};
    int leaf[4] = {0, 0, 0, 0};
    int extended[4] = {0, 0, 0, 0};

    __cpuid(leaf, 0x8000000A);
    __cpuid(extended, 0x80000008);

    const UINT64 top = 1ULL << (extended[0] & 0xFF);

    const UINT32 needed = SVM_NESTED_PAGING | SVM_BRANCH_RECORDS | SVM_LOCK | SVM_NEXT_RIP | SVM_TSC_RATIO
        | SVM_CLEAN_BITS | SVM_FLUSH_BY_ASID | SVM_DECODE_ASSISTS | SVM_PAUSE_FILTER | SVM_PAUSE_THRESHOLD;

    check(
        (leaf[0] & 0xFF) == 1 && (UINT32)leaf[1] > 1 && ((UINT32)leaf[3] & needed) == needed,
        L"leaf 8000_000A has the revision, the address spaces and the features a current processor has"
    );

    check(
        raised_by(vmrun, sizeof(vmrun), 0, 0) == 6 && raised_by(vmload, sizeof(vmload), 0, 0) == 6
            && raised_by(vmsave, sizeof(vmsave), 0, 0) == 6 && raised_by(clgi, sizeof(clgi), 0, 0) == 6
            && raised_by(vmmcall, sizeof(vmmcall), 0, 0) == 6,
        L"with SVM off its instructions are invalid opcodes"
    );

    const UINT64 efer = __readmsr(MSR_EFER);

    check(
        msr_refuses(MSR_EFER, efer | 0x200) && msr_refuses(MSR_EFER, efer | (1ULL << 40))
            && msr_refuses(MSR_EFER, efer & ~0x100ULL) && msr_refuses(MSR_EFER, efer ^ 0x400)
            && __readmsr(MSR_EFER) == efer,
        L"EFER refuses the bits that must be zero, and the switch of long mode under paging"
    );

    // The lock keeps SVM disabled until the key comes again, and neither can be read back.
    const BOOLEAN reserved = msr_refuses(MSR_VM_CR, 0x20);

    __writemsr(MSR_SVM_KEY, 0x1234567890ABCDEFULL);
    __writemsr(MSR_VM_CR, 0x18);

    const BOOLEAN disabled = __readmsr(MSR_VM_CR) == 0x18 && msr_refuses(MSR_EFER, efer | EFER_SVME);

    __writemsr(MSR_VM_CR, 0);

    const BOOLEAN locked = __readmsr(MSR_VM_CR) == 0x18;

    __writemsr(MSR_SVM_KEY, 1);

    const BOOLEAN kept = __readmsr(MSR_VM_CR) == 0x18 && __readmsr(MSR_SVM_KEY) == 0;

    __writemsr(MSR_SVM_KEY, 0x1234567890ABCDEFULL);

    const BOOLEAN opened = __readmsr(MSR_VM_CR) == 0x10;

    __writemsr(MSR_VM_CR, 0);
    __writemsr(MSR_SVM_KEY, 0);

    check(
        reserved && disabled && locked && kept && opened && __readmsr(MSR_VM_CR) == 0,
        L"VM_CR disables SVM, its lock holds that, and only the key that was set opens it"
    );

    __writemsr(MSR_EFER, efer | EFER_SVME);

    check(
        (__readmsr(MSR_EFER) & EFER_SVME) != 0 && msr_refuses(MSR_VM_CR, 0x10),
        L"SVM can be enabled, and not be disabled while it is"
    );

    check(
        msr_refuses(MSR_VM_HSAVE_PA, 0x1001) && msr_refuses(MSR_VM_HSAVE_PA, top)
            && msr_refuses(MSR_TSC_RATIO, 1ULL << 40) && __readmsr(MSR_TSC_RATIO) == 1ULL << 32
            && raised_by(rdmsr, sizeof(rdmsr), MSR_DOORBELL, 0) == 13,
        L"the save area is a page the processor can address, the ratio has 40 bits and is one, and the doorbell is not "
        L"read"
    );

    check(
        raised_by(vmrun, sizeof(vmrun), 0, 0x1010) == 13 && raised_by(vmload, sizeof(vmload), 0, top) == 13
            && raised_by(vmsave, sizeof(vmsave), 0, 0x1010) == 13 && raised_by(vmmcall, sizeof(vmmcall), 0, 0) == 6
            && raised_by(stgi, sizeof(stgi), 0, 0) == -1,
        L"a control block is at the beginning of a page the processor can address, and a VMMCALL nobody intercepts is "
        L"no instruction"
    );

    __writemsr(MSR_EFER, efer);
}

typedef struct
{
    const CHAR16* what;
    UINT16 offset;
    UINT64 clear;
    UINT64 set;
} CHANGE;

// 15.5.1: each of these alone is a guest the processor does not enter.
static VOID check_refusals(SVM_HOST* host)
{
    static const UINT8 calls[] = {0x0F, 0x01, 0xD9};

    static const CHANGE refused[] = {
        {L"EFER.SVME clear", VMCB_EFER, EFER_SVME, 0},
        {L"a bit of EFER that must be zero", VMCB_EFER, 0, 1ULL << 9},
        {L"another bit of EFER that must be zero", VMCB_EFER, 0, 1ULL << 63},
        {L"CR0.NW without CR0.CD", VMCB_CR0, 1ULL << 30, 1ULL << 29},
        {L"the high half of CR0", VMCB_CR0, 0, 1ULL << 32},
        {L"long mode without protection", VMCB_CR0, 1, 0},
        {L"a bit of CR3 that must be zero", VMCB_CR3, 0, 1ULL << 52},
        {L"a bit of CR4 that must be zero", VMCB_CR4, 0, 1ULL << 15},
        {L"the high half of CR4", VMCB_CR4, 0, 1ULL << 32},
        {L"long mode without PAE", VMCB_CR4, 1ULL << 5, 0},
        {L"the high half of DR6", VMCB_DR6, 0, 1ULL << 32},
        {L"the high half of DR7", VMCB_DR7, 0, 1ULL << 63},
        {L"CS.L with CS.D", VMCB_CS, 0, 0x400ULL << 16},
        {L"no intercept of VMRUN", VMCB_INTERCEPTS + 16, 1, 0},
        {L"the address space 0", VMCB_ASID, 1, 0},
        {L"an I/O map past the last address", VMCB_IO_MAP, ~0ULL, 0xFFFFFFE000ULL},
        {L"an MSR map past the last address", VMCB_MSR_MAP, ~0ULL, 0xFFFFFFF000ULL},
        {L"an event of no type", VMCB_EVENT, 0, 0x80000130ULL},
        {L"the vector of the NMI as an exception", VMCB_EVENT, 0, 0x80000302ULL},
        {L"an exception of no vector", VMCB_EVENT, 0, 0x80000320ULL},
        {L"a reserved vector as an exception", VMCB_EVENT, 0, 0x8000030FULL},
        {L"a BOUND in 64-bit code", VMCB_EVENT, 0, 0x80000305ULL},
        {L"an INTO in 64-bit code", VMCB_EVENT, 0, 0x80000304ULL},
        {L"a virtual NMI without the intercept", VMCB_VIRTUAL_INTERRUPT, 0, 1ULL << 26},
    };

    static const CHANGE taken[] = {
        {L"the low bits of the address of the I/O map", VMCB_IO_MAP, 0, 0xFFF},
        {L"the low bits of the address of the MSR map", VMCB_MSR_MAP, 0, 0xFFF},
        {L"an I/O map up to the last address", VMCB_IO_MAP, ~0ULL, 0xFFFFFFD000ULL},
        {L"the bits of EFER that read as zero", VMCB_EFER, 0, 0x10},
        {L"the low bits of CR3", VMCB_CR3, 0, 0x7},
        {L"CR0.CD with CR0.NW", VMCB_CR0, 0, 3ULL << 29},
    };

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i)
    {
        svm_prepare(host, calls, sizeof(calls));

        put64(
            host->block, refused[i].offset, (get64(host->block, refused[i].offset) & ~refused[i].clear) | refused[i].set
        );

        const UINT64 before = get64(host->block, VMCB_RIP);

        if (svm_run(host) != EXIT_INVALID || get64(host->block, VMCB_RIP) != before
            || get32(host->block, VMCB_EXIT_EVENT) != 0)
        {
            fine = FALSE;

            print(L"      entered: ");
            print(refused[i].what);
            print(L"\r\n");
        }
    }

    check(fine, L"VMRUN refuses a guest whose state or whose controls make no sense, and the hypervisor goes on");

    fine = TRUE;

    for (UINTN i = 0; i < sizeof(taken) / sizeof(taken[0]); ++i)
    {
        svm_prepare(host, calls, sizeof(calls));
        put64(host->block, taken[i].offset, (get64(host->block, taken[i].offset) & ~taken[i].clear) | taken[i].set);

        if (svm_run(host) != EXIT_VMMCALL)
        {
            fine = FALSE;

            print(L"      refused: ");
            print(taken[i].what);
            print(L"\r\n");
        }
    }

    check(fine, L"and it takes what only looks odd");

    // With nested paging the root of its tables and the guest's page attribute table are looked at (15.25.4).
    svm_prepare(host, calls, sizeof(calls));
    svm_nest(host, 0);

    const BOOLEAN entered = svm_run(host) == EXIT_VMMCALL;

    put64(host->block, VMCB_NESTED_CR3, (UINT64)host->nested | 1ULL << 52);

    const BOOLEAN root = svm_run(host) == EXIT_INVALID;

    put64(host->block, VMCB_NESTED_CR3, (UINT64)host->nested);
    put64(host->block, VMCB_PAT, 0x0007040600070402ULL);

    check(
        entered && root && svm_run(host) == EXIT_INVALID,
        L"with nested paging the root of the nested tables and the guest's page attribute table have to make sense"
    );
}

// 15.5.1, 15.5.2, 15.6
static VOID check_world_switch(SVM_HOST* host)
{
    // mov rax, 0x1122334455667788; mov rsp, 0x5000; mov cr2, rax; mov ecx, 0xC0000102; mov edx, 0x77;
    // mov eax, 0x66000; wrmsr; mov eax, 6; mov dr7, rax; stc; std; mov eax, 0xABCD; vmmcall
    static const UINT8 changes[] = {0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x48, 0xC7, 0xC4, 0x00,
                                    0x50, 0x00, 0x00, 0x0F, 0x22, 0xD0, 0xB9, 0x02, 0x01, 0x00, 0xC0, 0xBA, 0x77, 0x00,
                                    0x00, 0x00, 0xB8, 0x00, 0x60, 0x06, 0x00, 0x0F, 0x30, 0xB8, 0x06, 0x00, 0x00, 0x00,
                                    0x0F, 0x23, 0xF8, 0xF9, 0xFD, 0xB8, 0xCD, 0xAB, 0x00, 0x00, 0x0F, 0x01, 0xD9};

    static const UINT8 calls[] = {0x0F, 0x01, 0xD9};
    DESCRIPTOR_TABLE before[2];
    DESCRIPTOR_TABLE after[2];
    UINT8* block = host->block;

    svm_prepare(host, changes, sizeof(changes));

    const UINT64 kernel_gs = __readmsr(MSR_KERNEL_GS_BASE);
    const UINT64 cr3 = __readcr3();
    const UINT64 cr4 = __readcr4();

    __writedr(7, 0x401);
    __writemsr(MSR_KERNEL_GS_BASE, 0x1000);
    _sgdt(&before[0]);
    __sidt(&before[1]);
    put64(block, VMCB_CR4, cr4 | 0x80);
    put_segment(block, VMCB_GDTR, 0, 0, 0x7F, before[0].Base);

    const UINT64 out = svm_run(host);

    _sgdt(&after[0]);
    __sidt(&after[1]);

    svm_check(
        host,
        out == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0xABCD && get64(block, VMCB_RSP) == 0x5000
            && get64(block, VMCB_CR2) == 0x1122334455667788ULL && get64(block, VMCB_DR7) == 0x406
            && (get64(block, VMCB_RFLAGS) & 0x401) == 0x401 && block[VMCB_CPL] == 0 && svm_left_at(host, 52, 3),
        L"the exit writes the guest's registers back: RAX, RSP, CR2, DR7, the flags and the privilege level"
    );

    check(
        same_bytes(before, after, sizeof(before)) && __readcr3() == cr3 && __readcr4() == cr4 && __readdr(7) == 0x400
            && (__readmsr(MSR_EFER) & EFER_SVME) != 0,
        L"the hypervisor has its descriptor tables and its control registers back, and its breakpoints are off"
    );

    check(__readmsr(MSR_KERNEL_GS_BASE) == 0x7700066000ULL, L"what VMRUN does not exchange is as the guest left it");

    // VMSAVE and VMLOAD carry the rest, and make its bases canonical.
    __writemsr(MSR_STAR, 0x0023001000000000ULL);
    __writemsr(0x174, 0x10);
    __svm_vmsave((UINTN)block);

    const BOOLEAN saved = get64(block, VMCB_KERNEL_GS) == 0x7700066000ULL
        && get64(block, VMCB_STAR) == 0x0023001000000000ULL && get64(block, VMCB_SYSENTER_CS) == 0x10
        && get64(block, VMCB_FS + 8) == __readmsr(MSR_FS_BASE) && get64(block, VMCB_GS + 8) == __readmsr(MSR_GS_BASE);

    put64(block, VMCB_KERNEL_GS, 0x0000900000000000ULL);
    put64(block, VMCB_FS + 8, 0x1234800000000000ULL);
    put64(block, VMCB_STAR, 0x0033002000000000ULL);

    __svm_vmload((UINTN)block);

    const BOOLEAN loaded = __readmsr(MSR_KERNEL_GS_BASE) == 0xFFFF900000000000ULL
        && __readmsr(MSR_FS_BASE) == 0xFFFF800000000000ULL && __readmsr(MSR_STAR) == 0x0033002000000000ULL;

    __writemsr(MSR_FS_BASE, 0);
    __writemsr(MSR_KERNEL_GS_BASE, kernel_gs);
    __writemsr(MSR_STAR, 0);
    __writemsr(0x174, 0);

    check(
        saved && loaded,
        L"VMSAVE and VMLOAD carry FS, GS, KernelGsBase, STAR and SYSENTER_CS, and a base that is loaded is canonical"
    );

    svm_prepare(host, calls, sizeof(calls));
    put64(block, VMCB_IDTR + 8, 0x1234800000001000ULL);

    svm_check(
        host,
        svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_IDTR + 8) == 0xFFFF800000001000ULL,
        L"VMRUN makes the base of a descriptor table canonical"
    );

    // The registers' own interrupt shadow and the flag that lets interrupts in (15.21.5).
    // sti; vmmcall
    static const UINT8 opens[] = {0xFB, 0x0F, 0x01, 0xD9};
    svm_prepare(host, opens, sizeof(opens));

    const BOOLEAN shadow = svm_run(host) == EXIT_VMMCALL && get32(block, VMCB_INTERRUPT_STATE) == 3;

    put64(block, VMCB_RIP, (UINT64)host->code + 1);
    put32(block, VMCB_INTERRUPT_STATE, 0);

    const BOOLEAN lifted = svm_run(host) == EXIT_VMMCALL && get32(block, VMCB_INTERRUPT_STATE) == 2;

    svm_check(
        host, shadow && lifted, L"the exit tells of the interrupt shadow behind STI, and of the guest's interrupt flag"
    );
}

typedef struct
{
    const CHAR16* what;
    UINT8 code[16];

    // The instruction that is intercepted, by its place in the code, and its length.
    UINT8 place;
    UINT8 length;
    UINT16 exit;
    UINT64 rax;
    UINT64 rcx;
    UINT64 info_1;
} INTERCEPT;

#define MOVED 0x8000000000000000ULL

// 15.8, 15.9 and appendix C: the code, the instruction it says, the address behind it, and what the exit tells of it.
static VOID check_instructions(SVM_HOST* host)
{
    static const INTERCEPT intercepts[] = {
        {L"mov rdx, cr0", {0x0F, 0x20, 0xC2}, 0, 3, EXIT_READ_CR + 0, 0, 0, MOVED | 2},
        {L"mov r9, cr2", {0x41, 0x0F, 0x20, 0xD1}, 0, 4, EXIT_READ_CR + 2, 0, 0, MOVED | 9},
        {L"mov rbx, cr3", {0x0F, 0x20, 0xDB}, 0, 3, EXIT_READ_CR + 3, 0, 0, MOVED | 3},
        {L"mov rsi, cr4", {0x0F, 0x20, 0xE6}, 0, 3, EXIT_READ_CR + 4, 0, 0, MOVED | 6},
        {L"mov r15, cr8", {0x45, 0x0F, 0x20, 0xC7}, 0, 4, EXIT_READ_CR + 8, 0, 0, MOVED | 15},
        {L"smsw ax", {0x66, 0x0F, 0x01, 0xE0}, 0, 4, EXIT_READ_CR + 0, 0, 0, 0},
        {L"mov cr0, rax", {0x0F, 0x20, 0xC0, 0x0F, 0x22, 0xC0}, 3, 3, EXIT_WRITE_CR + 0, 0, 0, MOVED | 0},
        {L"mov cr2, rcx", {0x0F, 0x22, 0xD1}, 0, 3, EXIT_WRITE_CR + 2, 0, 0, MOVED | 1},
        {L"mov cr3, rax", {0x0F, 0x20, 0xD8, 0x0F, 0x22, 0xD8}, 3, 3, EXIT_WRITE_CR + 3, 0, 0, MOVED | 0},
        {L"mov cr4, rax", {0x0F, 0x20, 0xE0, 0x0F, 0x22, 0xE0}, 3, 3, EXIT_WRITE_CR + 4, 0, 0, MOVED | 0},
        {L"mov cr8, rcx", {0x44, 0x0F, 0x22, 0xC1}, 0, 4, EXIT_WRITE_CR + 8, 0, 3, MOVED | 1},
        {L"clts", {0x0F, 0x06}, 0, 2, EXIT_WRITE_CR + 0, 0, 0, 0},
        {L"lmsw ax", {0x0F, 0x01, 0xF0}, 0, 3, EXIT_WRITE_CR + 0, 0x33, 0, 0},
        {L"mov rdi, dr0", {0x0F, 0x21, 0xC7}, 0, 3, EXIT_READ_DR + 0, 0, 0, 7},
        {L"mov rax, dr3", {0x0F, 0x21, 0xD8}, 0, 3, EXIT_READ_DR + 3, 0, 0, 0},
        {L"mov r10, dr6", {0x41, 0x0F, 0x21, 0xF2}, 0, 4, EXIT_READ_DR + 6, 0, 0, 10},
        {L"mov dr1, rcx", {0x0F, 0x23, 0xC9}, 0, 3, EXIT_WRITE_DR + 1, 0, 0, 1},
        {L"mov dr7, rax", {0x0F, 0x23, 0xF8}, 0, 3, EXIT_WRITE_DR + 7, 0x400, 0, 0},
        {L"sidt", {0x0F, 0x01, 0x4C, 0x24, 0xF0}, 0, 5, EXIT_READ_IDTR, 0, 0, 0},
        {L"sgdt", {0x0F, 0x01, 0x44, 0x24, 0xF0}, 0, 5, EXIT_READ_GDTR, 0, 0, 0},
        {L"sldt ax", {0x66, 0x0F, 0x00, 0xC0}, 0, 4, EXIT_READ_LDTR, 0, 0, 0},
        {L"str ax", {0x66, 0x0F, 0x00, 0xC8}, 0, 4, EXIT_READ_TR, 0, 0, 0},
        {L"lidt", {0x0F, 0x01, 0x5C, 0x24, 0xF0}, 0, 5, EXIT_WRITE_IDTR, 0, 0, 0},
        {L"lgdt", {0x0F, 0x01, 0x54, 0x24, 0xF0}, 0, 5, EXIT_WRITE_GDTR, 0, 0, 0},
        {L"lldt ax", {0x0F, 0x00, 0xD0}, 0, 3, EXIT_WRITE_LDTR, 0, 0, 0},
        {L"ltr ax", {0x0F, 0x00, 0xD8}, 0, 3, EXIT_WRITE_TR, 0, 0, 0},
        {L"rdtsc", {0x0F, 0x31}, 0, 2, EXIT_RDTSC, 0, 0, 0},
        {L"rdpmc", {0x0F, 0x33}, 0, 2, EXIT_RDPMC, 0, 0, 0},
        {L"pushfq", {0x9C}, 0, 1, EXIT_PUSHF, 0, 0, 0},
        {L"popfq", {0x9D}, 0, 1, EXIT_POPF, 0, 0, 0},
        {L"cpuid", {0x0F, 0xA2}, 0, 2, EXIT_CPUID, 0, 0, 0},
        {L"rsm", {0x0F, 0xAA}, 0, 2, EXIT_RSM, 0, 0, 0},
        {L"iretq", {0x48, 0xCF}, 0, 2, EXIT_IRET, 0, 0, 0},
        {L"int 0x81", {0xCD, 0x81}, 0, 2, EXIT_SOFTWARE_INTERRUPT, 0, 0, 0x81},
        {L"int 3 of two bytes", {0xCD, 0x03}, 0, 2, EXIT_SOFTWARE_INTERRUPT, 0, 0, 3},
        {L"invd", {0x0F, 0x08}, 0, 2, EXIT_INVD, 0, 0, 0},
        {L"wbinvd", {0x0F, 0x09}, 0, 2, EXIT_WBINVD, 0, 0, 0},
        {L"pause", {0xF3, 0x90}, 0, 2, EXIT_PAUSE, 0, 0, 0},
        {L"hlt", {0xF4}, 0, 1, EXIT_HLT, 0, 0, 0},
        {L"invlpg [rcx + 16]", {0x0F, 0x01, 0x79, 0x10}, 0, 4, EXIT_INVLPG, 0, 0x123456789000ULL, 0x123456789010ULL},
        {L"invlpga", {0x0F, 0x01, 0xDF}, 0, 3, EXIT_INVLPGA, 0x1000, 1, 0},
        {L"vmrun", {0x0F, 0x01, 0xD8}, 0, 3, EXIT_VMRUN, 0x1000, 0, 0},
        {L"vmmcall", {0x0F, 0x01, 0xD9}, 0, 3, EXIT_VMMCALL, 0, 0, 0},
        {L"vmload", {0x0F, 0x01, 0xDA}, 0, 3, EXIT_VMLOAD, 0x1000, 0, 0},
        {L"vmsave", {0x0F, 0x01, 0xDB}, 0, 3, EXIT_VMSAVE, 0x1000, 0, 0},
        {L"stgi", {0x90, 0x0F, 0x01, 0xDC}, 1, 3, EXIT_STGI, 0, 0, 0},
        {L"clgi", {0x0F, 0x01, 0xDD}, 0, 3, EXIT_CLGI, 0, 0, 0},
        {L"skinit", {0x0F, 0x01, 0xDE}, 0, 3, EXIT_SKINIT, 0, 0, 0},
        {L"rdtscp", {0x0F, 0x01, 0xF9}, 0, 3, EXIT_RDTSCP, 0, 0, 0},
        {L"icebp", {0xF1}, 0, 1, EXIT_ICEBP, 0, 0, 0},
        {L"monitor", {0x48, 0x8D, 0x04, 0x24, 0x31, 0xD2, 0x0F, 0x01, 0xC8}, 6, 3, EXIT_MONITOR, 0, 0, 0},
        {L"mwait", {0x0F, 0x01, 0xC9}, 0, 3, EXIT_MWAIT, 0, 0, 0},
        {L"xsetbv", {0x0F, 0x01, 0xD1}, 0, 3, EXIT_XSETBV, 0, 7, 0},
        {L"wbnoinvd", {0xF3, 0x0F, 0x09}, 0, 3, EXIT_WBINVD, 0, 0, 0},
        {L"monitorx", {0x48, 0x8D, 0x04, 0x24, 0x31, 0xD2, 0x0F, 0x01, 0xFA}, 6, 3, EXIT_MONITOR, 0, 0, 0},
        {L"mwaitx", {0x0F, 0x01, 0xFB}, 0, 3, EXIT_MWAIT, 0, 3, 0},
        {L"rdpru", {0x0F, 0x01, 0xFD}, 0, 3, EXIT_RDPRU, 0, 1, 0},
    };

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(intercepts) / sizeof(intercepts[0]); ++i)
    {
        const INTERCEPT* one = &intercepts[i];
        svm_prepare(host, one->code, sizeof(one->code));
        svm_intercept(host, one->exit);
        put64(host->block, VMCB_RAX, one->rax);
        host->registers->rcx = one->rcx;

        if (svm_run(host) != one->exit || !svm_left_at(host, one->place, one->length)
            || get64(host->block, VMCB_EXIT_INFO_1) != one->info_1 || get32(host->block, VMCB_EXIT_EVENT) != 0
            || host->block[VMCB_FETCHED] != 0)
        {
            fine = FALSE;

            print(L"      ");
            print(one->what);
            print(L": ");

            print_hex(get64(host->block, VMCB_EXIT_CODE));
            print(L" at ");
            print_hex(get64(host->block, VMCB_RIP) - (UINT64)host->code);
            print(L", next ");
            print_hex(get64(host->block, VMCB_NEXT_RIP) - (UINT64)host->code);
            print(L", info ");
            print_hex(get64(host->block, VMCB_EXIT_INFO_1));
            print(L"\r\n");
        }
    }

    check(
        fine,
        L"every instruction with an intercept comes out with its code, the address behind it and what its exit tells"
    );

    // A selective intercept of CR0 lets TS and MP through, and is asked after the one for every write (15.9).
    // mov rax, cr0; xor eax, 8; mov cr0, rax; xor eax, 0x10000; mov cr0, rax
    static const UINT8 selects[] = {
        0x0F, 0x20, 0xC0, 0x83, 0xF0, 0x08, 0x0F, 0x22, 0xC0, 0x35, 0x00, 0x00, 0x01, 0x00, 0x0F, 0x22, 0xC0
    };

    static const UINT8 lmsw[] = {0x0F, 0x20, 0xC0, 0x0F, 0x01, 0xF0};

    svm_prepare(host, selects, sizeof(selects));
    svm_intercept(host, EXIT_WRITE_CR0_SELECTIVE);

    const BOOLEAN selective = svm_run(host) == EXIT_WRITE_CR0_SELECTIVE && svm_left_at(host, 14, 3)
        && get64(host->block, VMCB_EXIT_INFO_1) == MOVED && (get64(host->block, VMCB_CR0) & 8) != 0;

    svm_prepare(host, selects, sizeof(selects));
    svm_intercept(host, EXIT_WRITE_CR0_SELECTIVE);
    svm_intercept(host, EXIT_WRITE_CR + 0);

    const BOOLEAN every = svm_run(host) == EXIT_WRITE_CR + 0 && svm_left_at(host, 6, 3);

    svm_prepare(host, lmsw, sizeof(lmsw));
    svm_intercept(host, EXIT_WRITE_CR0_SELECTIVE);

    svm_check(
        host,
        selective && every && svm_run(host) == EXIT_WRITE_CR0_SELECTIVE && svm_left_at(host, 3, 3),
        L"the selective intercept of CR0 is for writes that change more than TS and MP, and for LMSW"
    );
}

// 15.10 and 15.11
static VOID check_maps(SVM_HOST* host)
{
    static const struct
    {
        const CHAR16* what;
        UINT8 code[8];
        UINT8 length;
        UINT16 port;

        // The byte of the map that intercepts the access.
        UINT16 byte;
        UINT8 bits;
        UINT32 info;
    } accesses[] = {
        {L"in al, 0x80", {0xE4, 0x80}, 2, 0, 0x10, 0x01, 0x00800211},
        {L"out dx, ax", {0x66, 0xEF}, 2, 0x3F8, 0x7F, 0x02, 0x03F80220},
        {L"in eax, dx, whose last port is in the next byte", {0xED}, 1, 0xCFD, 0x1A0, 0x01, 0x0CFD0241},
        {L"out dx, al at the last port", {0xEE}, 1, 0xFFFF, 0x1FFF, 0x80, 0xFFFF0210},
        {L"in eax, dx past the last port", {0xED}, 1, 0xFFFE, 0x2000, 0x01, 0xFFFE0241},
        {L"rep outsb", {0xF3, 0x6E}, 2, 0x70, 0xE, 0x01, 0x00700E1C},
        {L"outsd from fs, 32-bit addresses", {0x64, 0x67, 0x6F}, 3, 0x70, 0xE, 0x01, 0x00701144},
        {L"insw", {0x66, 0x6D}, 2, 0x70, 0xE, 0x02, 0x00700225},
    };

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(accesses) / sizeof(accesses[0]); ++i)
    {
        svm_prepare(host, accesses[i].code, sizeof(accesses[i].code));
        svm_intercept(host, EXIT_IO);

        host->registers->rdx = accesses[i].port;
        host->registers->rcx = 1;
        host->registers->rsi = (UINT64)host->spare;
        host->registers->rdi = (UINT64)host->spare;
        host->io_map[accesses[i].byte] = accesses[i].bits;

        const UINT64 exit = svm_run(host);

        host->io_map[accesses[i].byte] = 0;

        if (exit != EXIT_IO || get64(host->block, VMCB_EXIT_INFO_1) != accesses[i].info
            || !svm_left_at(host, 0, accesses[i].length)
            || get64(host->block, VMCB_EXIT_INFO_2) != (UINT64)host->code + accesses[i].length)
        {
            fine = FALSE;

            print(L"      ");
            print(accesses[i].what);
            print(L": ");

            print_hex(exit);
            print(L", info ");
            print_hex(get64(host->block, VMCB_EXIT_INFO_1));
            print(L"\r\n");
        }
    }

    check(
        fine,
        L"a port access comes out when any of its ports is in the map, with the port, the sizes, the segment and what "
        L"follows it"
    );

    // out 0x80, al; vmmcall
    static const UINT8 writes[] = {0xE6, 0x80, 0x0F, 0x01, 0xD9};
    svm_prepare(host, writes, sizeof(writes));
    svm_intercept(host, EXIT_IO);
    host->io_map[0x10] = 0xFE;

    const UINT64 passed = svm_run(host);

    host->io_map[0x10] = 0;
    svm_check(host, passed == EXIT_VMMCALL, L"a port that is not in the map is the guest's");

    static const struct
    {
        UINT32 index;
        BOOLEAN write;
        UINT16 byte;
        UINT8 bits;
        UINT64 exit;
    } registers[] = {
        {0x00000277, FALSE, 0x09D, 0x40, EXIT_MSR},
        {0x00000277, FALSE, 0x09D, 0xBF, EXIT_VMMCALL},
        {0xC0000100, TRUE, 0x840, 0x02, EXIT_MSR},
        {0xC0000100, TRUE, 0x840, 0x01, EXIT_VMMCALL},
        {0xC0010117, FALSE, 0x1045, 0x40, EXIT_MSR},
        {0xC0000100, FALSE, 0x1840, 0xFF, EXIT_VMMCALL},
        {0x00002000, FALSE, 0, 0, EXIT_MSR},
        {0xC0002000, TRUE, 0, 0, EXIT_MSR},
    };

    // rdmsr or wrmsr; vmmcall
    static const UINT8 reads[] = {0x0F, 0x32, 0x0F, 0x01, 0xD9};
    static const UINT8 stores[] = {0x0F, 0x30, 0x0F, 0x01, 0xD9};

    fine = TRUE;

    for (UINTN i = 0; i < sizeof(registers) / sizeof(registers[0]); ++i)
    {
        svm_prepare(host, registers[i].write ? stores : reads, sizeof(reads));
        svm_intercept(host, EXIT_MSR);
        host->registers->rcx = registers[i].index;
        host->msr_map[registers[i].byte] = registers[i].bits;

        const UINT64 exit = svm_run(host);

        host->msr_map[registers[i].byte] = 0;

        if (exit != registers[i].exit
            || (exit == EXIT_MSR
                && (get64(host->block, VMCB_EXIT_INFO_1) != registers[i].write || !svm_left_at(host, 0, 2))))
        {
            fine = FALSE;
            print(L"      register ");
            print_hex(registers[i].index);
            print(L": ");
            print_hex(exit);
            print(L"\r\n");
        }
    }

    check(
        fine,
        L"a model specific register comes out by its two bits in the map, and always where the map has no place for it"
    );
}

// 15.9: which of an exception and an intercept comes first.
static VOID check_priorities(SVM_HOST* host)
{
    static const struct
    {
        const CHAR16* what;
        UINT8 code[16];
        UINT16 intercept;

        // What the guest is run with: CR4 bits to set, and its privilege level.
        UINT32 cr4;
        UINT8 level;
        UINT64 rax;
        UINT64 exit;
    } orders[] = {
        {
            L"a MOV to CR0 that turns off protection under paging",
            {0x0F, 0x20, 0xC0, 0xFF, 0xC8, 0x0F, 0x22, 0xC0},
            EXIT_WRITE_CR,
            0,
            0,
            0,
            EXIT_EXCEPTION + 13,
        },
        {
            L"a MOV to CR3 with a reserved bit",
            {0x0F, 0x22, 0xD8},
            EXIT_WRITE_CR + 3,
            0,
            0,
            1ULL << 52,
            EXIT_EXCEPTION + 13,
        },
        {
            L"a MOV to CR4 with a reserved bit",
            {0x0F, 0x22, 0xE0},
            EXIT_WRITE_CR + 4,
            0,
            0,
            1ULL << 15,
            EXIT_EXCEPTION + 13,
        },
        {L"a MOV to CR8 of more than 15", {0x44, 0x0F, 0x22, 0xC0}, EXIT_WRITE_CR + 8, 0, 0, 16, EXIT_EXCEPTION + 13},
        {L"a MOV to CR1, which there is not", {0x0F, 0x22, 0xC8}, EXIT_WRITE_CR + 1, 0, 0, 0, EXIT_EXCEPTION + 6},
        {L"a MOV from DR4 with CR4.DE", {0x0F, 0x21, 0xE0}, EXIT_READ_DR + 4, 8, 0, 0, EXIT_EXCEPTION + 6},
        {
            L"a MOV to DR6 with a high half",
            {0x0F, 0x23, 0xF0},
            EXIT_WRITE_DR + 6,
            0,
            0,
            1ULL << 32,
            EXIT_EXCEPTION + 13,
        },
        {L"HLT in ring 3", {0xF4}, EXIT_HLT, 0, 3, 0, EXIT_EXCEPTION + 13},
        {L"RDTSC in ring 3 with CR4.TSD", {0x0F, 0x31}, EXIT_RDTSC, 4, 3, 0, EXIT_EXCEPTION + 13},
        {L"RDPRU in ring 3 with CR4.TSD", {0x0F, 0x01, 0xFD}, EXIT_RDPRU, 4, 3, 0, EXIT_EXCEPTION + 6},
        {L"INVLPG in ring 3", {0x0F, 0x01, 0x38}, EXIT_INVLPG, 0, 3, 0, EXIT_EXCEPTION + 13},
        {L"RDMSR in ring 3", {0x0F, 0x32}, EXIT_MSR, 0, 3, 0, EXIT_EXCEPTION + 13},
        {L"WBINVD in ring 3", {0x0F, 0x09}, EXIT_WBINVD, 0, 3, 0, EXIT_EXCEPTION + 13},
        {L"LGDT in ring 3", {0x0F, 0x01, 0x10}, EXIT_WRITE_GDTR, 0, 3, 0, EXIT_EXCEPTION + 13},
        {L"SKINIT in ring 3", {0x0F, 0x01, 0xDE}, EXIT_SKINIT, 0, 3, 0, EXIT_EXCEPTION + 13},
        {L"VMLOAD of no page", {0x0F, 0x01, 0xDA}, EXIT_VMLOAD, 0, 0, 0x1010, EXIT_EXCEPTION + 13},
        {L"XSETBV in ring 3", {0x0F, 0x01, 0xD1}, EXIT_XSETBV, 1U << 18, 3, 0, EXIT_XSETBV},
        {L"RSM outside of system management mode", {0x0F, 0xAA}, EXIT_RSM, 0, 0, 0, EXIT_RSM},
        {L"POPF from a stack that is not there", {0x9D}, EXIT_POPF, 0, 0, 0, EXIT_POPF},
        {L"IRET from a stack that is not there", {0x48, 0xCF}, EXIT_IRET, 0, 0, 0, EXIT_IRET},
        {L"INT n without a gate", {0xCD, 0xFE}, EXIT_SOFTWARE_INTERRUPT, 0, 3, 0, EXIT_SOFTWARE_INTERRUPT},
        {L"VMMCALL in ring 3", {0x0F, 0x01, 0xD9}, EXIT_VMMCALL, 0, 3, 0, EXIT_VMMCALL},
    };

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(orders) / sizeof(orders[0]); ++i)
    {
        UINT8* block = host->block;

        svm_prepare(host, orders[i].code, sizeof(orders[i].code));

        svm_intercept(host, orders[i].intercept);
        svm_intercept(host, EXIT_EXCEPTION + 6);
        svm_intercept(host, EXIT_EXCEPTION + 13);
        svm_intercept(host, EXIT_EXCEPTION + 14);

        put64(block, VMCB_CR4, get64(block, VMCB_CR4) | orders[i].cr4);
        put64(block, VMCB_RAX, orders[i].rax);
        put64(block, VMCB_RSP, orders[i].level == 0 ? 0x7000000000ULL : (UINT64)host->stack);

        if (orders[i].level != 0)
        {
            svm_in_ring_3(host);
        }

        const UINT64 exit = svm_run(host);

        if (exit != orders[i].exit)
        {
            fine = FALSE;

            print(L"      ");
            print(orders[i].what);
            print(L": ");

            print_hex(exit);
            print(L"\r\n");
        }
    }

    check(fine, L"of an exception and an intercept of one instruction the one comes that the manual puts first");
}

// 15.27: SKINIT hands the processor, made new, to a secure loader. This one, at 0x10 in its block, writes down what it
// finds from 0x800 on, and goes back to the program with what that left at 0x840.
enum
{
    LOADER_CODE = 0x10,
    LOADER_BACK = 0x700,
    FOUND_RAX = 0x800,
    FOUND_RDX = 0x804,
    FOUND_RSP = 0x808,
    FOUND_OTHERS = 0x80C,
    FOUND_CR0 = 0x810,
    FOUND_CR4 = 0x814,
    FOUND_CR3 = 0x818,
    FOUND_RFLAGS = 0x81C,
    FOUND_SEGMENTS = 0x820,
    FOUND_EFER = 0x824,
    FOUND_VM_CR = 0x828,
    LEFT_CR4 = 0x840,
    LEFT_CR3 = 0x844,
    LEFT_EFER = 0x848,
    LEFT_CR0 = 0x84C,
    LEFT_GDTR = 0x850,
    LEFT_CODE_SEGMENT = 0x858,
    LEFT_DATA_SEGMENT = 0x85C,
    LEFT_IDTR = 0x870,
};

static VOID check_secure_loader(const SVM_HOST* host)
{
    // Of 32 bits. mov ss:[eax + 0x800], eax; the same with edx and esp; or ebx, ecx; or ebx, esi; or ebx, edi;
    // or ebx, ebp; the same with ebx, cr0, cr4, cr3, eflags, cs and ss, EFER and VM_CR; mov eax, ss:[esi + 0x840];
    // mov cr4, eax; the same with cr3 and EFER; lgdt ss:[esi + 0x850]; mov eax, ss:[esi + 0x84C]; mov cr0, eax;
    // push dword ptr ss:[esi + 0x858]; lea eax, [esi + 0x700]; push eax; retf
    static const UINT8 loader[] = {
        0x36, 0x89, 0x80, 0x00, 0x08, 0x00, 0x00, 0x36, 0x89, 0x90, 0x04, 0x08, 0x00, 0x00, 0x36, 0x89, 0xA0, 0x08,
        0x08, 0x00, 0x00, 0x0B, 0xD9, 0x0B, 0xDE, 0x0B, 0xDF, 0x0B, 0xDD, 0x36, 0x89, 0x98, 0x0C, 0x08, 0x00, 0x00,
        0x0F, 0x20, 0xC1, 0x36, 0x89, 0x88, 0x10, 0x08, 0x00, 0x00, 0x0F, 0x20, 0xE1, 0x36, 0x89, 0x88, 0x14, 0x08,
        0x00, 0x00, 0x0F, 0x20, 0xD9, 0x36, 0x89, 0x88, 0x18, 0x08, 0x00, 0x00, 0x9C, 0x59, 0x36, 0x89, 0x88, 0x1C,
        0x08, 0x00, 0x00, 0x66, 0x8C, 0xC9, 0xC1, 0xE1, 0x10, 0x66, 0x8C, 0xD1, 0x36, 0x89, 0x88, 0x20, 0x08, 0x00,
        0x00, 0x8B, 0xF0, 0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32, 0x36, 0x89, 0x86, 0x24, 0x08, 0x00, 0x00, 0xB9,
        0x14, 0x01, 0x01, 0xC0, 0x0F, 0x32, 0x36, 0x89, 0x86, 0x28, 0x08, 0x00, 0x00, 0x36, 0x8B, 0x86, 0x40, 0x08,
        0x00, 0x00, 0x0F, 0x22, 0xE0, 0x36, 0x8B, 0x86, 0x44, 0x08, 0x00, 0x00, 0x0F, 0x22, 0xD8, 0xB9, 0x80, 0x00,
        0x00, 0xC0, 0x36, 0x8B, 0x86, 0x48, 0x08, 0x00, 0x00, 0x33, 0xD2, 0x0F, 0x30, 0x36, 0x0F, 0x01, 0x96, 0x50,
        0x08, 0x00, 0x00, 0x36, 0x8B, 0x86, 0x4C, 0x08, 0x00, 0x00, 0x0F, 0x22, 0xC0, 0x36, 0xFF, 0xB6, 0x58, 0x08,
        0x00, 0x00, 0x8D, 0x86, 0x00, 0x07, 0x00, 0x00, 0x50, 0xCB
    };

    // Of 64 bits. mov eax, [rsi + 0x85C]; mov ss, ax; mov ds, ax; mov es, ax; mov rsp, [rsi + 0x860]; lidt [rsi +
    // 0x870]; pop r15, r14, r13, r12, rdi, rsi, rbp, rbx; ret
    static const UINT8 back[] = {0x8B, 0x86, 0x5C, 0x08, 0x00, 0x00, 0x66, 0x8E, 0xD0, 0x66, 0x8E, 0xD8, 0x66, 0x8E,
                                 0xC0, 0x48, 0x8B, 0xA6, 0x60, 0x08, 0x00, 0x00, 0x0F, 0x01, 0x9E, 0x70, 0x08, 0x00,
                                 0x00, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

    // push rbx, rbp, rsi, rdi, r12, r13, r14, r15; mov [rcx + 0x860], rsp; mov rax, rcx; add rax, 0x123; or rbx, -1;
    // skinit
    static const UINT8 launch[] = {0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                                   0x48, 0x89, 0xA1, 0x60, 0x08, 0x00, 0x00, 0x48, 0x8B, 0xC1, 0x48, 0x05,
                                   0x23, 0x01, 0x00, 0x00, 0x48, 0x83, 0xCB, 0xFF, 0x0F, 0x01, 0xDE};

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS pages = 0xFFFFFFFF;
    DESCRIPTOR_TABLE table;
    int signature[4] = {0, 0, 0, 0};

    __cpuid(signature, 1);

    if (boot->AllocatePages(AllocateMaxAddress, EfiLoaderCode, 32, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"there is memory for a secure loader");
        return;
    }

    UINT8* block = (UINT8*)((pages + 0xFFFF) & ~0xFFFFULL);
    boot->SetMem(block, 0x1000, 0);
    put16(block, 0, LOADER_CODE);
    put16(block, 2, 0x1000);

    boot->CopyMem(block + LOADER_CODE, (VOID*)loader, sizeof(loader));
    boot->CopyMem(block + LOADER_BACK, (VOID*)back, sizeof(back));
    boot->CopyMem(block + LOADER_BACK + 0x80, (VOID*)launch, sizeof(launch));

    put32(block, LEFT_CR4, (UINT32)__readcr4());
    put32(block, LEFT_CR3, (UINT32)__readcr3());
    put32(block, LEFT_EFER, (UINT32)(__readmsr(MSR_EFER) & ~0x400ULL));
    put32(block, LEFT_CR0, (UINT32)__readcr0());
    put32(block, LEFT_CODE_SEGMENT, host->code_segment);
    put32(block, LEFT_DATA_SEGMENT, host->data_segment);

    _sgdt(&table);
    boot->CopyMem(block + LEFT_GDTR, &table, sizeof(UINT16) + sizeof(UINT32));
    __sidt(&table);
    boot->CopyMem(block + LEFT_IDTR, &table, sizeof(table));

    const UINT64 flags = __readeflags();
    const UINT64 fs = __readmsr(MSR_FS_BASE);
    const UINT64 gs = __readmsr(MSR_GS_BASE);
    const UINT64 attributes = __readmsr(0x277);
    const UINT64 memory_types = __readmsr(0x2FF);

    _disable();
    __writecr8(3);
    ((VOID(EFIAPI*)(UINT8*))(block + LOADER_BACK + 0x80))(block);

    const UINT64 task_priority = __readcr8();
    const UINT64 vm_cr = __readmsr(MSR_VM_CR);

    __writecr8(0);
    __writemsr(MSR_VM_CR, 0);
    __svm_stgi();
    __writemsr(MSR_FS_BASE, fs);
    __writemsr(MSR_GS_BASE, gs);
    __writeeflags(flags);

    check(
        get32(block, FOUND_RAX) == (UINT32)(UINT64)block && get32(block, FOUND_RSP) == (UINT32)(UINT64)block + 0x10000
            && get32(block, FOUND_RDX) == (UINT32)signature[0] && get32(block, FOUND_OTHERS) == 0
            && get32(block, FOUND_CR0) == ((get32(block, LEFT_CR0) & 0x60000000) | 0x11) && get32(block, FOUND_CR4) == 0
            && get32(block, FOUND_CR3) == 0 && (get32(block, FOUND_RFLAGS) & ~0x8D5U) == 2
            && get32(block, FOUND_SEGMENTS) == 0x80010 && get32(block, FOUND_EFER) == 0,
        L"SKINIT starts a secure loader in flat 32-bit mode, with its block and the processor's signature"
    );

    check(
        get32(block, FOUND_VM_CR) == 7 && vm_cr == 7 && task_priority == 3 && __readmsr(0x277) == attributes
            && __readmsr(0x2FF) == memory_types && __readmsr(MSR_VM_HSAVE_PA) == (UINT64)host->host_state,
        L"and it leaves the registers alone that an INIT does"
    );

    boot->FreePages(pages, 32);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    if (!has_svm())
    {
        check_without_svm();
        return;
    }

    check_registers();

    if (!svm_open(&g_host))
    {
        return;
    }

    check_refusals(&g_host);
    check_world_switch(&g_host);
    check_instructions(&g_host);
    check_maps(&g_host);
    check_priorities(&g_host);
    check_secure_loader(&g_host);
    svm_close(&g_host);
}
