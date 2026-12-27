#include "svm_host.h"

// The memory and the time of an SVM guest, held to the manual: the faults of nested paging and what they tell, the
// flags the processor sets in the nested tables, what a change of them needs, the page attribute table, the time stamp
// counter by its ratio and its offset, the filter of PAUSE, MONITOR and MWAIT, branch records, and VMLOAD and VMSAVE of
// a guest's own. The numbers in the comments are sections of the AMD64 Architecture Programmer's Manual, volume 2.

#define PAGE_PRESENT   0x1ULL
#define PAGE_WRITE     0x2ULL
#define PAGE_USER      0x4ULL
#define PAGE_ACCESSED  0x20ULL
#define PAGE_DIRTY     0x40ULL

#define AT_THE_PAGE    0x100000000ULL
#define AT_THE_TABLES  0x200000000ULL
#define PAGE_ATTRIBUTE 0x277U

static SVM_HOST g_host;

static const UINT8 g_calls[] = {0x0F, 0x01, 0xD9};

// mov al, [rsi]; vmmcall
static const UINT8 g_reads[] = {0x8A, 0x06, 0x0F, 0x01, 0xD9};

// mov [rsi], al; vmmcall
static const UINT8 g_writes[] = {0x88, 0x06, 0x0F, 0x01, 0xD9};

// 15.25.5, 15.25.6 and 15.8.4
static VOID check_nested_faults(SVM_HOST* host)
{
    static const struct
    {
        const CHAR16* what;

        // mov al, [rsi]; mov [rsi], al; add [rsi], al; jmp rsi
        UINT8 code[2];
        UINT64 clear;
        UINT64 set;
        UINT64 info;
        BOOLEAN fetches;
    } faults[] = {
        {L"a read of a page that is not there", {0x8A, 0x06}, PAGE_PRESENT, 0, 0x04, FALSE},
        {L"a write to a page that is not there", {0x88, 0x06}, PAGE_PRESENT, 0, 0x06, FALSE},
        {L"a change of a page that is not there", {0x00, 0x06}, PAGE_PRESENT, 0, 0x06, FALSE},
        {L"a fetch from a page that is not there", {0xFF, 0xE6}, PAGE_PRESENT, 0, 0x14, TRUE},
        {L"a write to a page that is read only", {0x88, 0x06}, PAGE_WRITE, 0, 0x07, FALSE},
        {L"a change of a page that is read only", {0x00, 0x06}, PAGE_WRITE, 0, 0x07, FALSE},
        {L"a read of a page that is not the user's", {0x8A, 0x06}, PAGE_USER, 0, 0x05, FALSE},
        {L"a fetch from a page of data", {0xFF, 0xE6}, 0, NO_EXECUTE, 0x15, TRUE},
        {L"a read through an entry with a reserved bit", {0x8A, 0x06}, 0, 1ULL << 51, 0x0D, FALSE},
    };

    UINT8* block = host->block;
    const UINT64 page = (UINT64)host->spare + 0x5000;
    const UINT64 target = page + 0x123;

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(faults) / sizeof(faults[0]); ++i)
    {
        svm_prepare(host, faults[i].code, sizeof(faults[i].code));

        UINT64* entry = svm_nest(host, page);
        *entry = (*entry & ~faults[i].clear) | faults[i].set;
        put64(block, VMCB_CR2, 0x1111);
        host->registers->rsi = target;

        const UINT64 exit = svm_run(host);
        const UINT64 place = faults[i].fetches ? target : (UINT64)host->code;

        const BOOLEAN bytes = faults[i].fetches
            ? block[VMCB_FETCHED] == 0
            : block[VMCB_FETCHED] >= 2 && same_bytes(block + VMCB_FETCHED + 1, faults[i].code, 2);

        if (exit != EXIT_NESTED_PAGE_FAULT || get64(block, VMCB_EXIT_INFO_1) != (faults[i].info | AT_THE_PAGE)
            || get64(block, VMCB_EXIT_INFO_2) != target || get64(block, VMCB_RIP) != place
            || get64(block, VMCB_CR2) != 0x1111 || !bytes)
        {
            fine = FALSE;

            print(L"      ");
            print(faults[i].what);
            print(L": ");

            print_hex(exit);
            print(L", info ");
            print_hex(get64(block, VMCB_EXIT_INFO_1));
            print(L" ");
            print_hex(get64(block, VMCB_EXIT_INFO_2));
            print(L"\r\n");
        }
    }

    check(
        fine,
        L"a fault of the nested tables tells what the guest did, what was wrong with the page, its address and the "
        L"instruction"
    );

    // The guest's page tables are read as if they were written, whatever the guest does.
    g_system->BootServices->CopyMem((VOID*)page, (VOID*)(__readcr3() & 0xFFFFFFFFFF000ULL), 0x1000);
    svm_prepare(host, g_calls, sizeof(g_calls));

    UINT64* entry = svm_nest(host, page);

    put64(block, VMCB_CR3, page);
    *entry &= ~PAGE_PRESENT;

    const BOOLEAN absent = svm_run(host) == EXIT_NESTED_PAGE_FAULT
        && get64(block, VMCB_EXIT_INFO_1) == (AT_THE_TABLES | 0x06) && get64(block, VMCB_EXIT_INFO_2) == page;

    *entry = (*entry | PAGE_PRESENT) & ~PAGE_WRITE;

    const BOOLEAN read_only = svm_run(host) == EXIT_NESTED_PAGE_FAULT
        && get64(block, VMCB_EXIT_INFO_1) == (AT_THE_TABLES | 0x07);

    *entry |= PAGE_WRITE;

    svm_check(
        host,
        absent && read_only && svm_run(host) == EXIT_VMMCALL,
        L"the walk of the guest's own tables is a user's write to the nested ones, and says that it was the walk"
    );

    // An event whose gate cannot be read has not arrived.
    svm_prepare(host, g_calls, sizeof(g_calls));
    svm_own_interrupts(host);
    entry = svm_nest(host, (UINT64)host->interrupt_table);
    *entry &= ~PAGE_PRESENT;
    put32(block, VMCB_EVENT, EVENT_VALID | EVENT_INTERRUPT | 0x40);

    svm_check(
        host,
        svm_run(host) == EXIT_NESTED_PAGE_FAULT && get64(block, VMCB_EXIT_INFO_1) == (AT_THE_PAGE | 0x04)
            && get64(block, VMCB_EXIT_INFO_2) == (UINT64)host->interrupt_table + 0x400
            && get32(block, VMCB_EXIT_EVENT) == (EVENT_VALID | EVENT_INTERRUPT | 0x40) && svm_left_at(host, 0, 0),
        L"a nested fault in the delivery of an event has the event"
    );
}

// 15.16, 15.25.5, 15.25.13
static VOID check_nested_tables(SVM_HOST* host)
{
    UINT8* block = host->block;
    const UINT64 page = (UINT64)host->spare + 0x5000;
    const UINT64 flags = PAGE_ACCESSED | PAGE_DIRTY;

    svm_prepare(host, g_reads, sizeof(g_reads));

    UINT64* entry = svm_nest(host, page);
    UINT64* tables = host->nested + 2 * 512;

    host->registers->rsi = page;

    const BOOLEAN read = svm_run(host) == EXIT_VMMCALL && (*entry & flags) == PAGE_ACCESSED
        && (host->nested[0] & PAGE_ACCESSED) != 0;

    svm_prepare(host, g_writes, sizeof(g_writes));
    entry = svm_nest(host, page);
    put32(block, VMCB_TLB_CONTROL, 3);
    host->registers->rsi = page;

    const BOOLEAN written = svm_run(host) == EXIT_VMMCALL && (*entry & flags) == flags;

    svm_prepare(host, g_reads, sizeof(g_reads));
    svm_nest(host, page);
    put32(block, VMCB_TLB_CONTROL, 3);
    host->registers->rsi = 0x200000;

    const BOOLEAN large = svm_run(host) == EXIT_VMMCALL && (tables[1] & flags) == PAGE_ACCESSED
        && (tables[2] & flags) == 0;

    svm_check(
        host,
        read && written && large,
        L"the processor marks the nested entries it has used, and those of pages that were written"
    );

    svm_prepare(host, g_calls, sizeof(g_calls));
    svm_nest(host, page);
    put32(block, VMCB_TLB_CONTROL, 3);

    for (UINT64 i = 0; i < 4; ++i)
    {
        host->nested[512 + i] = i << 30 | LARGE_PAGE | PAGE_ENTRY;
    }

    svm_check(host, svm_run(host) == EXIT_VMMCALL, L"a nested page can have 1 GiB");

    // A change of the nested tables is seen after a flush of the guest's translations, and in another address space.
    // mov rax, [rsi]; vmmcall; mov rax, [rsi]; vmmcall
    static const UINT8 reads_twice[] = {0x48, 0x8B, 0x06, 0x0F, 0x01, 0xD9, 0x48, 0x8B, 0x06, 0x0F, 0x01, 0xD9};

    static const struct
    {
        UINT32 command;
        UINT32 space;
    } ways[] = {{1, 1}, {3, 1}, {0, 2}};

    BOOLEAN seen = TRUE;

    put64((UINT8*)page, 0, 0x5A);
    put64((UINT8*)page, 0x1000, 0xA5);

    for (UINTN i = 0; i < sizeof(ways) / sizeof(ways[0]); ++i)
    {
        svm_prepare(host, reads_twice, sizeof(reads_twice));
        entry = svm_nest(host, page);
        put32(block, VMCB_TLB_CONTROL, 3);
        host->registers->rsi = page;
        seen = seen && svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0x5A;
        *entry += 0x1000;
        put32(block, VMCB_TLB_CONTROL, ways[i].command);
        put32(block, VMCB_ASID, ways[i].space);
        seen = seen && svm_run_behind(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0xA5;
    }

    svm_check(host, seen, L"another page is seen in the nested tables after a flush, and in another address space");

    // The same for a guest whose tables are the hypervisor's: INVLPGA takes one page out of its address space.
    svm_prepare(host, reads_twice, sizeof(reads_twice));
    svm_nest(host, page);
    put64(block, VMCB_NESTED_PAGING, 0);
    put64(block, VMCB_CR3, (UINT64)host->nested);
    entry = host->nested + 6 * 512 + (page >> 12 & 511);
    host->registers->rsi = page;

    const BOOLEAN before = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0x5A;

    *entry += 0x1000;
    __svm_invlpga((VOID*)page, 1);

    svm_check(
        host,
        before && svm_run_behind(host) == EXIT_VMMCALL && get64(block, VMCB_RAX) == 0xA5,
        L"INVLPGA makes the guest see a change in the tables the hypervisor keeps for it"
    );

    if ((host->features & SVM_EXECUTE_TRAP) != 0)
    {
        svm_prepare(host, g_calls, sizeof(g_calls));
        entry = svm_nest(host, (UINT64)host->code);
        put64(block, VMCB_NESTED_PAGING, 1 | 8);
        put32(block, VMCB_TLB_CONTROL, 3);

        const BOOLEAN kernel = svm_run(host) == EXIT_NESTED_PAGE_FAULT
            && get64(block, VMCB_EXIT_INFO_1) == (AT_THE_PAGE | 0x11)
            && get64(block, VMCB_EXIT_INFO_2) == (UINT64)host->code;

        *entry &= ~PAGE_USER;

        const BOOLEAN allowed = svm_run(host) == EXIT_VMMCALL;

        *entry |= PAGE_USER;
        svm_in_ring_3(host);

        svm_check(
            host,
            kernel && allowed && svm_run(host) == EXIT_VMMCALL,
            L"with the execute trap the guest's kernel runs no page that is the user's in the nested tables, and its "
            L"programs do"
        );
    }

    // 15.25.4: with nested paging the guest has a page attribute table of its own.
    // mov ecx, 0x277; rdmsr; mov ebx, eax; mov eax, 0x06060606; mov edx, eax; wrmsr; vmmcall
    static const UINT8 sets_attributes[] = {0xB9, 0x77, 0x02, 0x00, 0x00, 0x0F, 0x32, 0x8B, 0xD8, 0xB8, 0x06,
                                            0x06, 0x06, 0x06, 0x8B, 0xD0, 0x0F, 0x30, 0x0F, 0x01, 0xD9};

    const UINT64 attributes = __readmsr(PAGE_ATTRIBUTE);

    svm_prepare(host, sets_attributes, sizeof(sets_attributes));
    svm_nest(host, page);
    put64(block, VMCB_PAT, 0x0007010600070101ULL);

    svm_check(
        host,
        svm_run(host) == EXIT_VMMCALL && host->registers->rbx == 0x00070101
            && get64(block, VMCB_PAT) == 0x0606060606060606ULL && __readmsr(PAGE_ATTRIBUTE) == attributes,
        L"with nested paging the guest's page attribute table is its own"
    );
}

// 15.30.5 and the offset of 15.5
static VOID check_time(SVM_HOST* host)
{
    // rdtsc, rdtscp, rdmsr of 10h, and of MPERF; shl rdx, 32; or rax, rdx; vmmcall
    static const struct
    {
        UINT8 code[16];
        UINT32 index;
        BOOLEAN offset;
    } counters[] = {
        {{0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2, 0x0F, 0x01, 0xD9}, 0, TRUE},
        {{0x0F, 0x01, 0xF9, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2, 0x0F, 0x01, 0xD9}, 0, TRUE},
        {{0x0F, 0x32, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2, 0x0F, 0x01, 0xD9}, 0x10, TRUE},
        {{0x0F, 0x32, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2, 0x0F, 0x01, 0xD9}, 0xE7, FALSE},
    };

    const UINT64 offset = 1ULL << 50;
    UINT8* block = host->block;

    BOOLEAN fine = TRUE;

    for (UINTN i = 0; i < sizeof(counters) / sizeof(counters[0]); ++i)
    {
        svm_prepare(host, counters[i].code, sizeof(counters[i].code));
        put64(block, VMCB_TSC_OFFSET, offset);
        host->registers->rcx = counters[i].index;
        __writemsr(MSR_TSC_RATIO, 4ULL << 32);

        const UINT64 first = counters[i].offset ? __rdtsc() : __readmsr(counters[i].index);
        const UINT64 exit = svm_run(host);
        const UINT64 last = counters[i].offset ? __rdtsc() : __readmsr(counters[i].index);

        __writemsr(MSR_TSC_RATIO, 1ULL << 32);

        const UINT64 counted = get64(block, VMCB_RAX) - (counters[i].offset ? offset : 0);
        fine = fine && exit == EXIT_VMMCALL && first * 4 <= counted && counted <= last * 4;
    }

    svm_check(
        host,
        fine,
        L"a guest's time stamp counter is the processor's by the ratio and with the offset, and its MPERF by the ratio "
        L"alone"
    );

    // rdpru; shl rdx, 32; or rax, rdx
    static const UINT8 rdpru[] = {0x0F, 0x01, 0xFD, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2};
    int extended[4] = {0, 0, 0, 0};
    int power[4] = {0, 0, 0, 0};

    __cpuid(extended, 0x80000008);
    __cpuid(power, 6);

    if ((extended[1] & 0x10) != 0)
    {
        UINT64(EFIAPI * reads)(UINT64) = (UINT64(EFIAPI*)(UINT64))svm_function(host, rdpru, sizeof(rdpru));
        __writemsr(0xE8, 1ULL << 40);

        const UINT64 maximum = __readmsr(0xE7);
        const UINT64 actual = __readmsr(0xE8);
        const UINT64 pru_maximum = reads(0);
        const UINT64 pru_actual = reads(1);

        check(
            (power[2] & 1) != 0 && ((UINT32)extended[3] >> 16) == 1 && actual >= 1ULL << 40 && pru_maximum >= maximum
                && pru_maximum - maximum < 1ULL << 32 && pru_actual >= actual && pru_actual - actual < 1ULL << 32
                && reads(2) == 0,
            L"RDPRU reads MPERF and APERF, and of a register it does not know a zero"
        );
    }

    // 15.14.4
    // pause five times; vmmcall
    static const UINT8 pauses[] = {0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90, 0xF3, 0x90, 0x0F, 0x01, 0xD9};

    // pause twice; mov ecx, 200; again: rdtsc; dec ecx; jnz again; pause five times; vmmcall
    static const UINT8 pauses_apart[] = {0xF3, 0x90, 0xF3, 0x90, 0xB9, 0xC8, 0x00, 0x00, 0x00, 0x0F,
                                         0x31, 0xFF, 0xC9, 0x75, 0xFA, 0xF3, 0x90, 0xF3, 0x90, 0xF3,
                                         0x90, 0xF3, 0x90, 0xF3, 0x90, 0x0F, 0x01, 0xD9};

    svm_prepare(host, pauses, sizeof(pauses));
    svm_intercept(host, EXIT_PAUSE);
    put16(block, VMCB_PAUSE_COUNT, 3);

    const BOOLEAN counted = svm_run(host) == EXIT_PAUSE && svm_left_at(host, 6, 2);

    svm_prepare(host, pauses_apart, sizeof(pauses_apart));
    svm_intercept(host, EXIT_PAUSE);
    put16(block, VMCB_PAUSE_COUNT, 2);

    const BOOLEAN without = svm_run(host) == EXIT_PAUSE && svm_left_at(host, 15, 2);

    put64(block, VMCB_RIP, (UINT64)host->code);
    put16(block, VMCB_PAUSE_THRESHOLD, 1000);

    svm_check(
        host,
        counted && without && svm_run(host) == EXIT_PAUSE && get64(block, VMCB_RIP) > (UINT64)host->code + 15,
        L"PAUSE comes out when the filter has counted down, which begins anew when the last PAUSE is long ago"
    );
}

// 15.9
static VOID check_monitor(SVM_HOST* host)
{
    // mov rax, rsi; xor ecx, ecx; xor edx, edx; monitor; mwait; vmmcall
    static const UINT8 waits[] = {
        0x48, 0x8B, 0xC6, 0x33, 0xC9, 0x33, 0xD2, 0x0F, 0x01, 0xC8, 0x0F, 0x01, 0xC9, 0x0F, 0x01, 0xD9
    };

    // the same with inc byte ptr [rsi] behind the monitor
    static const UINT8 touches[] = {
        0x48, 0x8B, 0xC6, 0x33, 0xC9, 0x33, 0xD2, 0x0F, 0x01, 0xC8, 0xFE, 0x06, 0x0F, 0x01, 0xC9, 0x0F, 0x01, 0xD9
    };

    svm_prepare(host, waits, sizeof(waits));
    svm_intercept(host, EXIT_MWAIT);
    svm_intercept(host, EXIT_MWAIT_ARMED);
    host->registers->rsi = (UINT64)host->spare;

    const BOOLEAN armed = svm_run(host) == EXIT_MWAIT_ARMED && svm_left_at(host, 10, 3);

    svm_prepare(host, touches, sizeof(touches));
    svm_intercept(host, EXIT_MWAIT_ARMED);
    host->registers->rsi = (UINT64)host->spare;

    const BOOLEAN passes = svm_run(host) == EXIT_VMMCALL;

    svm_intercept(host, EXIT_MWAIT);
    put64(host->block, VMCB_RIP, (UINT64)host->code);

    svm_check(
        host,
        armed && passes && svm_run(host) == EXIT_MWAIT && svm_left_at(host, 12, 3),
        L"an MWAIT that would wait has an intercept of its own, and one behind a write to the line does not wait"
    );
}

// 15.23.1, 15.33.1
static VOID check_accelerated(SVM_HOST* host)
{
    // jmp to the next instruction; vmmcall
    static const UINT8 jumps[] = {0xEB, 0x00, 0x0F, 0x01, 0xD9};
    UINT8* block = host->block;

    __writemsr(0x1D9, 0);

    const UINT64 from = __readmsr(0x1DB);
    const UINT64 to = __readmsr(0x1DC);

    svm_prepare(host, jumps, sizeof(jumps));
    put64(block, VMCB_EXTENSIONS, 1);
    put64(block, VMCB_DEBUG_CONTROL, 1);

    const BOOLEAN recorded = svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_BRANCH_FROM) == (UINT64)host->code
        && get64(block, VMCB_BRANCH_TO) == (UINT64)host->code + 2 && get64(block, VMCB_DEBUG_CONTROL) == 1;

    const BOOLEAN kept = __readmsr(0x1D9) == 0 && __readmsr(0x1DB) == from && __readmsr(0x1DC) == to;

    svm_prepare(host, jumps, sizeof(jumps));
    put64(block, VMCB_DEBUG_CONTROL, 1);

    svm_check(
        host,
        recorded && kept && svm_run(host) == EXIT_VMMCALL && get64(block, VMCB_BRANCH_FROM) == 0,
        L"the guest's branch records are its own where the control block says so, and the hypervisor's are kept"
    );

    // vmsave; vmmcall, and vmload; vmmcall
    static const UINT8 saves[] = {0x0F, 0x01, 0xDB, 0x0F, 0x01, 0xD9};
    static const UINT8 loads[] = {0x0F, 0x01, 0xDA, 0x0F, 0x01, 0xD9};
    UINT8* page = host->spare + 0x5000;
    UINT8* other = page + 0x1000;

    if ((host->features & SVM_VIRTUAL_VMLOAD) == 0)
    {
        return;
    }

    g_system->BootServices->SetMem(page, 0x2000, 0);

    const UINT64 kernel_gs = __readmsr(MSR_KERNEL_GS_BASE);

    __writemsr(MSR_KERNEL_GS_BASE, 0x12345000);
    svm_prepare(host, saves, sizeof(saves));
    put64(block, VMCB_EXTENSIONS, 2);
    put64(block, VMCB_RAX, (UINT64)page);

    const BOOLEAN without = svm_run(host) == EXIT_VMSAVE && svm_left_at(host, 0, 3);
    UINT64* entry = svm_nest(host, (UINT64)page);

    *entry += 0x1000;

    const BOOLEAN saved = svm_run(host) == EXIT_VMMCALL && get64(other, VMCB_KERNEL_GS) == 0x12345000
        && get64(page, VMCB_KERNEL_GS) == 0;

    *entry &= ~PAGE_WRITE;
    put32(block, VMCB_TLB_CONTROL, 3);
    put64(block, VMCB_RIP, (UINT64)host->code);

    const BOOLEAN refused = svm_run(host) == EXIT_NESTED_PAGE_FAULT
        && get64(block, VMCB_EXIT_INFO_1) == (AT_THE_PAGE | 0x07);

    put64(other, VMCB_KERNEL_GS, 0x54321000);
    g_system->BootServices->CopyMem(host->code, (VOID*)loads, sizeof(loads));

    const BOOLEAN loaded = svm_run(host) == EXIT_VMMCALL && __readmsr(MSR_KERNEL_GS_BASE) == 0x54321000;

    svm_intercept(host, EXIT_VMLOAD);
    put64(block, VMCB_RIP, (UINT64)host->code);

    const BOOLEAN asked = svm_run(host) == EXIT_VMLOAD;

    __writemsr(MSR_KERNEL_GS_BASE, kernel_gs);

    svm_check(
        host,
        without && saved && refused && loaded && asked,
        L"a guest's own VMSAVE and VMLOAD go through the nested tables, and come out without them and where they are "
        L"asked for"
    );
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

    if (!svm_open(&g_host))
    {
        return;
    }

    check_nested_faults(&g_host);
    check_nested_tables(&g_host);
    check_time(&g_host);
    check_monitor(&g_host);
    check_accelerated(&g_host);
    svm_close(&g_host);
}
