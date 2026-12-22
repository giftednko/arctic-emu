#include "efi_checks.h"

#include <intrin.h>

// The processor where a system leans on it: code that a disk brings in behind the system's page tables, a fault while a
// fault is delivered, and the stack an interrupt changes to.

static EFI_GUID g_block_io = EFI_BLOCK_IO_PROTOCOL_GUID;

static volatile UINTN g_double_faults;
static volatile UINT64 g_go_on_at;
static volatile UINT64 g_stack_of_handler;

#pragma pack(push, 1)

typedef struct
{
    UINT16 Limit;
    UINT8* Base;
} DESCRIPTOR_TABLE;

#pragma pack(pop)

static VOID EFIAPI on_double_fault(UINT64* frame)
{
    ++g_double_faults;
    frame[1] = g_go_on_at;
}

static VOID EFIAPI on_interrupt(UINT64* frame)
{
    g_stack_of_handler = (UINT64)frame;
}

// The code segment a gate names: mov ax, cs; ret.
static UINT16 code_segment(UINT8* scratch)
{
    static const UINT8 code[] = {0x66, 0x8C, 0xC8, 0xC3};
    g_system->BootServices->CopyMem(scratch, (VOID*)code, sizeof(code));
    return ((UINT16(EFIAPI*)(void))scratch)();
}

static VOID check_code_from_the_disk(EFI_BLOCK_IO_PROTOCOL* disk, UINT8* pages)
{
    // The code's page at an address of its own, through tables that have the firmware's beside it.
    const UINT64 elsewhere = 0x0000100000000000ULL;
    UINT64* level4 = (UINT64*)pages;
    UINT64* level3 = (UINT64*)(pages + 0x1000);
    UINT64* level2 = (UINT64*)(pages + 0x2000);
    UINT64* level1 = (UINT64*)(pages + 0x3000);
    UINT8* code = pages + 0x4000;
    UINT8* kept = pages + 0x5000;
    UINT8* sector = pages + 0x6000;
    // mov eax, 1; ret - and with 2
    static const UINT8 first[] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    static const UINT8 second[] = {0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT64 last = disk->Media->LastBlock;
    const UINT64 tables = __readcr3();

    boot->CopyMem(level4, (VOID*)(tables & ~0xFFFULL), 0x1000);
    level4[(elsewhere >> 39) & 511] = (UINT64)level3 | 3;
    level3[0] = (UINT64)level2 | 3;
    level2[0] = (UINT64)level1 | 3;
    level1[0] = (UINT64)code | 3;
    // Where the memory's own address is, these tables have another page, as those of a system have.
    const UINT64 place = (UINT64)code;
    UINT64* low3 = (UINT64*)(pages + 0x7000);
    UINT64* low2 = (UINT64*)(pages + 0x8000);
    UINT64* low1 = (UINT64*)(pages + 0x9000);
    const UINT64 mask = 0x000FFFFFFFFFF000ULL;
    boot->CopyMem(low3, (VOID*)(level4[0] & mask), 0x1000);
    boot->CopyMem(low2, (VOID*)(low3[(place >> 30) & 511] & mask), 0x1000);
    for (UINTN i = 0; i < 512; ++i)
    {
        low1[i] = ((place & ~0x1FFFFFULL) + i * 0x1000) | 3;
    }
    low1[(place >> 12) & 511] = (UINT64)(pages + 0xA000) | 3;
    low2[(place >> 21) & 511] = (UINT64)low1 | 3;
    low3[(place >> 30) & 511] = (UINT64)low2 | 3;
    level4[0] = (UINT64)low3 | 3;
    boot->CopyMem(code, (VOID*)first, sizeof(first));
    boot->CopyMem(sector, (VOID*)second, sizeof(second));

    BOOLEAN read = disk->ReadBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, kept) == EFI_SUCCESS &&
                   disk->WriteBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, sector) == EFI_SUCCESS;
    __writecr3((UINT64)level4);
    const UINT32 before = ((UINT32(EFIAPI*)(void))elsewhere)();
    read = read && disk->ReadBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, code) == EFI_SUCCESS;
    const UINT32 after = ((UINT32(EFIAPI*)(void))elsewhere)();
    __writecr3(tables);
    disk->WriteBlocks(disk, disk->Media->MediaId, last, disk->Media->BlockSize, kept);
    check(read && before == 1 && after == 2, L"code read from the disk replaces code that ran, wherever the page tables have it");
}

static VOID check_double_fault(UINT8* pages)
{
    DESCRIPTOR_TABLE table;
    UINT8 old[2][16];
    UINT8* handler = pages + 0x100;
    // mov rax, [rcx]; ret
    static const UINT8 reads[] = {0x48, 0x8B, 0x01, 0xC3};
    UINT8* code = pages + 0x80;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT16 segment = code_segment(pages);
    boot->CopyMem(code, (VOID*)reads, sizeof(reads));
    make_handler(handler, on_double_fault, TRUE);
    __sidt(&table);
    boot->CopyMem(old[0], table.Base + 8 * 16, 16);
    boot->CopyMem(old[1], table.Base + 13 * 16, 16);
    set_gate(table.Base, 8, handler, segment);
    // A gate whose segment is none: the delivery of the first fault is the second.
    set_gate(table.Base, 13, handler, 0);

    g_double_faults = 0;
    g_go_on_at = (UINT64)(code + 3);
    ((UINT64(EFIAPI*)(UINT64))code)(0x8000000000000000ULL);
    boot->CopyMem(table.Base + 8 * 16, old[0], 16);
    boot->CopyMem(table.Base + 13 * 16, old[1], 16);
    check(g_double_faults == 1, L"a fault while a fault is delivered is a double fault");
}

static VOID check_stack_of_a_gate(UINT8* pages)
{
    // Behind the reset the task register names a segment at address 0, and an image is not told of another. Its first
    // stack for interrupts is at 0x24.
    DESCRIPTOR_TABLE table;
    volatile UINT64* first_stack = (volatile UINT64*)(UINTN)0x24;
    const UINT64 kept = *first_stack;
    const UINT64 stack = (UINT64)pages + 0xB000;
    UINT8* handler = pages + 0x200;
    // int 0x51; ret
    static const UINT8 interrupts[] = {0xCD, 0x51, 0xC3};
    UINT8* code = pages + 0x90;
    g_system->BootServices->CopyMem(code, (VOID*)interrupts, sizeof(interrupts));
    make_handler(handler, on_interrupt, FALSE);
    __sidt(&table);
    set_gate(table.Base, 0x51, handler, code_segment(pages));
    table.Base[0x51 * 16 + 4] = 1;
    *first_stack = stack;
    g_stack_of_handler = 0;
    ((VOID(EFIAPI*)(void))code)();
    *first_stack = kept;
    set_gate(table.Base, 0x51, NULL, 0);
    check(g_stack_of_handler < stack && g_stack_of_handler >= stack - 0x100,
          L"a gate that names a stack gets it from the task state segment");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    EFI_BLOCK_IO_PROTOCOL* disk = NULL;
    EFI_PHYSICAL_ADDRESS pages = 0;
    g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_block_io, (VOID**)&disk);
    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 11, &pages);
    check_code_from_the_disk(disk, (UINT8*)pages);
    check_double_fault((UINT8*)pages);
    check_stack_of_a_gate((UINT8*)pages);
    g_system->BootServices->FreePages(pages, 11);
}
