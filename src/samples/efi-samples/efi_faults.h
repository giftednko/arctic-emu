#pragma once

#include "efi_checks.h"

#include <intrin.h>

// For programs that run into exceptions on purpose: a function is called with the gates of all 32 exceptions led to
// code that gives up the call, and the caller is told which exception it was, and what the processor pushed for it.

#define NO_FAULT (~0ULL)

typedef struct
{
    // The code's own: where its stack was when it called the function.
    UINT64 stack;

    // The exception, or NO_FAULT.
    UINT64 vector;

    // What the function gave back.
    UINT64 result;

    // The two uppermost words the processor pushed.
    UINT64 pushed[2];
} FAULT;

#pragma pack(push, 1)

typedef struct
{
    UINT16 limit;
    UINT64 base;
} INTERRUPT_TABLE;

#pragma pack(pop)

typedef struct
{
    // The code that calls the function, and behind it the interrupt table that is used.
    EFI_PHYSICAL_ADDRESS pages;
    INTERRUPT_TABLE before;
} FAULT_CATCHER;

#define FAULT_CATCHER_PAGES 2

static inline VOID start_catching(FAULT_CATCHER* catcher)
{
    // The first eight bytes are the code's memory of its FAULT.
    // push rbx, rbp, rsi, rdi, r12 to r15; pushfq; push r8; sub rsp, 0x28; mov [memory], r8; mov [r8], rsp;
    // mov rax, rcx; mov rcx, rdx; call rax; mov r8, [memory]; mov [r8 + 16], rax; mov qword [r8 + 8], -1; jmp out;
    // fault (0x42, the vector in ecx): mov rdx, rsp; mov r8, [memory]; mov rsp, [r8]; mov [r8 + 8], rcx;
    // mov rax, [rdx]; mov [r8 + 24], rax; mov rax, [rdx + 8]; mov [r8 + 32], rax;
    // out: add rsp, 0x28; pop r8; popfq; pop ...; ret
    static const UINT8 code[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54,
                                 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x9C, 0x41, 0x50, 0x48, 0x83, 0xEC, 0x28, 0x4C,
                                 0x89, 0x05, 0xDE, 0xFF, 0xFF, 0xFF, 0x49, 0x89, 0x20, 0x48, 0x8B, 0xC1, 0x48, 0x8B,
                                 0xCA, 0xFF, 0xD0, 0x4C, 0x8B, 0x05, 0xCC, 0xFF, 0xFF, 0xFF, 0x49, 0x89, 0x40, 0x10,
                                 0x49, 0xC7, 0x40, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xEB, 0x20, 0x48, 0x8B, 0xD4, 0x4C,
                                 0x8B, 0x05, 0xB4, 0xFF, 0xFF, 0xFF, 0x49, 0x8B, 0x20, 0x49, 0x89, 0x48, 0x08, 0x48,
                                 0x8B, 0x02, 0x49, 0x89, 0x40, 0x18, 0x48, 0x8B, 0x42, 0x08, 0x49, 0x89, 0x40, 0x20,
                                 0x48, 0x83, 0xC4, 0x28, 0x41, 0x58, 0x9D, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41,
                                 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};

    // mov ax, cs; ret
    static const UINT8 segment[] = {0x66, 0x8C, 0xC8, 0xC3};

    enum
    {
        FAULT_CODE = 0x42,
        STUBS = 0x100,
        SEGMENT_CODE = 0x300,
    };

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, FAULT_CATCHER_PAGES, &catcher->pages);

    UINT8* page = (UINT8*)catcher->pages;
    UINT8* table = page + 0x1000;

    boot->SetMem(page, FAULT_CATCHER_PAGES * 0x1000, 0);
    boot->CopyMem(page, (VOID*)code, sizeof(code));
    boot->CopyMem(page + SEGMENT_CODE, (VOID*)segment, sizeof(segment));

    const UINT16 code_segment = ((UINT16(EFIAPI*)(void))(page + SEGMENT_CODE))();

    __sidt(&catcher->before);

    boot->CopyMem(
        table, (VOID*)catcher->before.base, catcher->before.limit < 0xFFF ? catcher->before.limit + 1 : 0x1000
    );

    for (UINTN i = 0; i < 32; ++i)
    {
        // mov ecx, the vector; jmp fault
        UINT8* stub = page + STUBS + i * 16;
        const INT32 distance = (INT32)(FAULT_CODE - (STUBS + i * 16 + 10));

        stub[0] = 0xB9;
        stub[1] = (UINT8)i;
        stub[5] = 0xE9;

        boot->CopyMem(stub + 6, (VOID*)&distance, sizeof(distance));
        set_gate(table, i, stub, code_segment);
    }

    INTERRUPT_TABLE own = {0xFFF, (UINT64)table};
    __lidt(&own);
}

static inline VOID stop_catching(FAULT_CATCHER* catcher)
{
    __lidt(&catcher->before);
    g_system->BootServices->FreePages(catcher->pages, FAULT_CATCHER_PAGES);
}

// The exception the function runs into, or NO_FAULT.
static inline UINT64 fault_of(FAULT_CATCHER* catcher, UINT64(EFIAPI* function)(UINT64), UINT64 argument, FAULT* fault)
{
    ((VOID(EFIAPI*)(UINT64(EFIAPI*)(UINT64), UINT64, FAULT*))(catcher->pages + 8))(function, argument, fault);
    return fault->vector;
}
