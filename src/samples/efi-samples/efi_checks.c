#include "efi_checks.h"

#include <intrin.h>

EFI_GUID g_binding_id = {0x18A031AB, 0xB443, 0x4D1A, {0xA5, 0xC0, 0x0C, 0x09, 0x26, 0x1E, 0x9F, 0x71}};
static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID g_image_path = {0xBC62157E, 0x3E33, 0x4FEC, {0x99, 0x20, 0x2D, 0x3B, 0x36, 0xD7, 0x50, 0xDF}};
static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_file_info = EFI_FILE_INFO_GUID;
static UINTN g_failures;
static UINT64 g_usual_tables;

VOID check(BOOLEAN condition, const CHAR16* text)
{
    print(condition ? L"PASS: " : L"FAIL: ");
    print(text);
    print(L"\r\n");

    g_failures += condition ? 0 : 1;
}

// The code of a handler: it keeps the registers a function may change, calls the function with the address of what
// the processor pushed - the error code where the exception has one, then the instruction pointer - and returns
// from the interrupt, past the error code.
UINT8* make_handler(UINT8* code, VOID(EFIAPI* function)(UINT64*), BOOLEAN error_code)
{
    // push rax, rcx, rdx, r8, r9, r10, r11; lea rcx, [rsp + 0x38]; sub rsp, 0x20 or 0x28; mov rax, function
    static const UINT8 before[] = {0x50, 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53,
                                   0x48, 0x8D, 0x4C, 0x24, 0x38, 0x48, 0x83, 0xEC, 0x20, 0x48, 0xB8};

    // call rax; add rsp, 0x20 or 0x28; pop r11, r10, r9, r8, rdx, rcx, rax
    static const UINT8 after[] = {
        0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x20, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58
    };

    // add rsp, 8
    static const UINT8 drop_error_code[] = {0x48, 0x83, 0xC4, 0x08};

    // iretq
    static const UINT8 leave[] = {0x48, 0xCF};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    UINT8* at = code;

    boot->CopyMem(at, (VOID*)before, sizeof(before));
    at += sizeof(before);
    boot->CopyMem(at, (VOID*)&function, sizeof(function));
    at += sizeof(function);
    boot->CopyMem(at, (VOID*)after, sizeof(after));
    at += sizeof(after);

    if (error_code)
    {
        // The error code makes the stack 8 bytes deeper, and the stack of a call is a multiple of 16.
        code[19] = 0x28;
        at[-12] = 0x28;
        boot->CopyMem(at, (VOID*)drop_error_code, sizeof(drop_error_code));
        at += sizeof(drop_error_code);
    }

    boot->CopyMem(at, (VOID*)leave, sizeof(leave));

    return at + sizeof(leave);
}

VOID set_gate(UINT8* table, UINTN vector, const UINT8* handler, UINT16 code_segment)
{
    UINT8* gate = table + vector * 16;
    const UINT64 address = (UINT64)handler;

    g_system->BootServices->SetMem(gate, 16, 0);

    if (handler == NULL)
    {
        return;
    }

    gate[0] = (UINT8)address;
    gate[1] = (UINT8)(address >> 8);
    gate[2] = (UINT8)code_segment;
    gate[3] = (UINT8)(code_segment >> 8);
    gate[5] = 0x8E;
    gate[6] = (UINT8)(address >> 16);
    gate[7] = (UINT8)(address >> 24);

    for (UINTN i = 0; i < 4; ++i)
    {
        gate[8 + i] = (UINT8)(address >> (32 + 8 * i));
    }
}

EFI_EVENT begin_time(VOID)
{
    const UINT64 hour = 36000000000ULL;
    EFI_EVENT timer = NULL;

    g_system->BootServices->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer);
    g_system->BootServices->SetTimer(timer, TimerRelative, hour);

    return timer;
}

// Where the interrupt table is that the processor uses.
static UINT8* interrupt_table(void)
{
#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT8* Base;
    } table;

#pragma pack(pop)

    __sidt(&table);

    return table.Base;
}

VOID catch_interrupt(UINTN vector, VOID(EFIAPI* function)(UINT64*))
{
    static UINT8* code;
    static UINT16 code_segment;

    if (code == NULL)
    {
        // mov ax, cs; ret
        static const UINT8 read_code_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
        EFI_PHYSICAL_ADDRESS pages = 0;

        if (g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &pages) != EFI_SUCCESS)
        {
            check(FALSE, L"a page for the interrupt handlers");
            return;
        }

        code = (UINT8*)pages;
        g_system->BootServices->CopyMem(code, (VOID*)read_code_segment, sizeof(read_code_segment));
        code_segment = ((UINT16(EFIAPI*)(void))code)();
        code += 16;
    }

    UINT8* handler = code;
    code = make_handler(handler, function, FALSE);
    set_gate(interrupt_table(), vector, handler, code_segment);
}

VOID release_interrupt(UINTN vector)
{
    set_gate(interrupt_table(), vector, NULL, 0);
}

UINT32 power_timer(void)
{
    static UINT16 port;

    if (port == 0)
    {
        const UINT8* fixed = (const UINT8*)find_description_table("FACP");
        port = (UINT16)(fixed[76] | (fixed[77] << 8));
    }

    return __indword(port);
}

EFI_FILE_PROTOCOL* open_own_volume(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_file_system, (VOID**)&volume) != EFI_SUCCESS
        || volume->OpenVolume(volume, &root) != EFI_SUCCESS)
    {
        return NULL;
    }

    return root;
}

UINT8* own_file_as(EFI_LOADED_IMAGE_PROTOCOL* loaded, UINT16 subsystem, UINTN* size)
{
    enum
    {
        SUBSYSTEM = 24 + 68,
    };

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_FILE_PROTOCOL* root = open_own_volume(loaded);
    EFI_FILE_PROTOCOL* file = NULL;
    static UINT64 info[0x40];
    UINT8* data = NULL;

    if (root == NULL)
    {
        return NULL;
    }

    if (root->Open(root, &file, (const CHAR16*)((const UINT8*)loaded->FilePath + 4), EFI_FILE_MODE_READ, 0)
        == EFI_SUCCESS)
    {
        *size = sizeof(info);
        file->GetInfo(file, &g_file_info, size, info);
        *size = ((const EFI_FILE_INFO*)info)->FileSize;

        if (boot->AllocatePool(EfiLoaderData, *size, (VOID**)&data) == EFI_SUCCESS
            && file->Read(file, size, data) == EFI_SUCCESS)
        {
            *(UINT16*)(data + *(const UINT32*)(data + 0x3C) + SUBSYSTEM) = subsystem;
        }

        file->Close(file);
    }

    root->Close(root);

    return data;
}

EFI_HANDLE load_as_runtime_driver(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    enum
    {
        RUNTIME_DRIVER = 12,
    };

    EFI_HANDLE driver = NULL;
    UINTN size = 0;
    UINT8* data = own_file_as(loaded, RUNTIME_DRIVER, &size);

    if (data != NULL)
    {
        g_system->BootServices->LoadImage(FALSE, image, NULL, data, size, &driver);
        g_system->BootServices->FreePool(data);
    }

    return driver;
}

EFI_HANDLE load_again(EFI_HANDLE image, VOID* options, UINT32 size)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_DEVICE_PATH_PROTOCOL* path = NULL;
    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;

    if (boot->HandleProtocol(image, &g_image_path, (VOID**)&path) != EFI_SUCCESS
        || boot->LoadImage(FALSE, image, path, NULL, 0, &child) != EFI_SUCCESS
        || boot->HandleProtocol(child, &g_loaded_image, (VOID**)&loaded) != EFI_SUCCESS)
    {
        return NULL;
    }

    loaded->LoadOptions = options;
    loaded->LoadOptionsSize = size;

    return child;
}

// The four levels of the tables and the two pages.
enum
{
    PAGES_ELSEWHERE = 6,
};

UINT8* enter_elsewhere(const VOID* data, UINTN size)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS block = 0;

    boot->AllocatePages(AllocateAnyPages, EfiLoaderData, PAGES_ELSEWHERE, &block);
    boot->SetMem((VOID*)block, PAGES_ELSEWHERE * 0x1000, 0);

    UINT64* level4 = (UINT64*)block;
    UINT64* level3 = (UINT64*)(block + 0x1000);
    UINT64* level2 = (UINT64*)(block + 0x2000);
    UINT64* level1 = (UINT64*)(block + 0x3000);
    UINT8* pages = (UINT8*)(block + 0x4000);

    boot->CopyMem(pages, (VOID*)data, size);
    g_usual_tables = __readcr3();
    boot->CopyMem(level4, (VOID*)(g_usual_tables & ~0xFFFULL), 0x1000);
    level4[(ADDRESS_ELSEWHERE >> 39) & 511] = (UINT64)level3 | 3;
    level3[0] = (UINT64)level2 | 3;
    level2[0] = (UINT64)level1 | 3;
    level1[0] = (UINT64)pages | 3;
    level1[1] = (UINT64)(pages + 0x1000) | 3;
    __writecr3((UINT64)level4);

    return pages;
}

VOID leave_elsewhere(VOID)
{
    const UINT64 own_tables = __readcr3();

    __writecr3(g_usual_tables);
    g_system->BootServices->FreePages(own_tables, PAGES_ELSEWHERE);
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* system)
{
    g_system = system;

    // The console is kept for the answers that come after the boot services.
    print(L"");

    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;
    system->BootServices->HandleProtocol(image, &g_loaded_image, (VOID**)&loaded);
    run_checks(image, loaded);

    print(g_failures == 0 ? L"ALL PASSED\r\n" : L"SOME FAILED\r\n");

    return g_failures == 0 ? EFI_SUCCESS : EFI_ABORTED;
}
