#include "efi_checks.h"

#include <intrin.h>

#include "svm_host.h"

// Services for callers of every kind: with page tables of their own, with a stack elsewhere, through a hook in the code of
// a service, with interrupts of their own that go on while a service waits, and in the guest of a hypervisor.

#define ELSEWHERE 0x0000200000000000ULL

typedef struct
{
    EFI_HANDLE Agent;
    EFI_HANDLE Controller;
    UINT32 Attributes;
    UINT32 Count;
} OPEN_ENTRY;

typedef EFI_STATUS(EFIAPI* INFORMATION)(EFI_HANDLE handle, EFI_GUID* protocol, OPEN_ENTRY** entries, UINTN* count);
typedef EFI_STATUS(EFIAPI* ONE_ARGUMENT)(UINTN argument);
typedef EFI_STATUS(EFIAPI* DECOMPRESS)(VOID* This, const VOID* source, UINT32 size, VOID* target, UINT32 room, VOID* scratch,
                                       UINT32 scratch_size);

static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID g_vendor = {0x5D1C6A20, 0x71E2, 0x4B0F, {0x91, 0x0C, 1, 2, 3, 4, 5, 6}};
static EFI_BOOT_SERVICES* g_boot;

static UINT8* allocate_code(UINTN pages)
{
    EFI_PHYSICAL_ADDRESS place = 0;
    g_boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, pages, &place);
    g_boot->SetMem((VOID*)place, pages * 0x1000, 0);
    return (UINT8*)place;
}

// Tables with everything that is there now, and with two pages at an address of their own.
static VOID use_own_tables(UINT8* pages, const UINT8* data)
{
    UINT64* level4 = (UINT64*)pages;
    UINT64* level3 = (UINT64*)(pages + 0x1000);
    UINT64* level2 = (UINT64*)(pages + 0x2000);
    UINT64* level1 = (UINT64*)(pages + 0x3000);
    g_boot->CopyMem(level4, (VOID*)(__readcr3() & ~0xFFFULL), 0x1000);
    level4[(ELSEWHERE >> 39) & 511] = (UINT64)level3 | 3;
    level3[0] = (UINT64)level2 | 3;
    level2[0] = (UINT64)level1 | 3;
    level1[0] = (UINT64)data | 3;
    level1[1] = (UINT64)(data + 0x1000) | 3;
    __writecr3((UINT64)level4);
}

// 256 times the letter x, packed, comes out across the border of two pages.
static VOID check_unpacked(const UINT8* data, UINT8* there)
{
    enum
    {
        LENGTH = 256,
        AT = 0xF80,
        SCRATCH = 0x4000,
    };

    // The sizes, and then a block of 256 symbols whose codes have one symbol each and take no bits.
    static const UINT8 packed[] = {8, 0, 0, 0, 0, 1, 0, 0, 0x01, 0x00, 0x00, 0x00, 0x07, 0x80, 0x00, 0x00};
    static EFI_GUID decompress = {0xD8117CFE, 0x94A6, 0x11D4, {0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
    VOID** protocol = NULL;
    VOID* scratch = NULL;
    g_boot->LocateProtocol(&decompress, NULL, (VOID**)&protocol);
    g_boot->AllocatePool(EfiLoaderData, SCRATCH, &scratch);
    g_boot->CopyMem(there + 0x100, (VOID*)packed, sizeof(packed));
    BOOLEAN right = protocol != NULL &&
                    ((DECOMPRESS)protocol[1])(protocol, there + 0x100, sizeof(packed), there + AT, LENGTH, scratch, SCRATCH) == EFI_SUCCESS;
    for (UINTN i = 0; i < LENGTH; ++i)
    {
        right = right && data[AT + i] == 'x';
    }
    check(right, L"and one that unpacks into them");
    g_boot->FreePool(scratch);
}

static VOID check_own_tables(VOID)
{
    UINT8* pages = allocate_code(7);
    UINT8* data = pages + 0x4000;
    UINT8* const there = (UINT8*)ELSEWHERE;
    const UINT64 tables = __readcr3();
    use_own_tables(pages, data);

    UINT32 crc = 0;
    g_boot->CopyMem(there + 0xFFC, "123456789", 9);
    const EFI_STATUS summed = g_boot->CalculateCrc32(there + 0xFFC, 9, &crc);
    VOID** const block = (VOID**)(there + 0x20);
    const EFI_STATUS allocated = g_boot->AllocatePool(EfiLoaderData, 16, block);
    const EFI_STATUS freed = g_boot->FreePool(*block);
    check(summed == EFI_SUCCESS && crc == 0xCBF43926 && same_bytes(data + 0xFFC, "123456789", 9) && allocated == EFI_SUCCESS &&
              freed == EFI_SUCCESS,
          L"a boot service finds what it is given where the caller's page tables have it");

    EFI_FILE_PROTOCOL* root = NULL;
    static EFI_GUID file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    static EFI_GUID file_info = EFI_FILE_INFO_GUID;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    g_boot->LocateProtocol(&file_system, NULL, (VOID**)&volume);
    UINTN* const size = (UINTN*)(there + 0x40);
    *size = 0x200;
    const BOOLEAN told = volume != NULL && volume->OpenVolume(volume, (EFI_FILE_PROTOCOL**)(there + 0x48)) == EFI_SUCCESS &&
                         (root = *(EFI_FILE_PROTOCOL**)(data + 0x48)) != NULL &&
                         root->GetInfo(root, &file_info, size, there + 0x1000 - 0x20) == EFI_SUCCESS &&
                         (((EFI_FILE_INFO*)(there + 0x1000 - 0x20))->Attribute & EFI_FILE_DIRECTORY) != 0;
    check(told && root->Close(root) == EFI_SUCCESS, L"and so does a protocol of the firmware's");
    check_unpacked(data, there);

    // push rbx; mov rbx, rsp; mov rsp, rdx; sub rsp, 0x20; mov rax, rcx; mov rcx, r8; call rax; mov rsp, rbx; pop rbx; ret
    static const UINT8 with_stack[] = {0x53, 0x48, 0x89, 0xE3, 0x48, 0x89, 0xD4, 0x48, 0x83, 0xEC, 0x20, 0x48,
                                       0x89, 0xC8, 0x4C, 0x89, 0xC1, 0xFF, 0xD0, 0x48, 0x89, 0xDC, 0x5B, 0xC3};
    UINT8* const code = pages + 0x6000;
    g_boot->CopyMem(code, (VOID*)with_stack, sizeof(with_stack));
    typedef EFI_STATUS(EFIAPI * ON_STACK)(ONE_ARGUMENT function, UINT8 * stack, UINTN argument);
    const EFI_STATUS stalled = ((ON_STACK)code)(g_boot->Stall, there + 0x2000, 10);
    __writecr3(tables);
    check(stalled == EFI_SUCCESS, L"a service is called on a stack that only the caller's page tables have");
    g_boot->FreePages((EFI_PHYSICAL_ADDRESS)pages, 7);
}

static UINTN g_hooked;
static ONE_ARGUMENT g_original;

static EFI_STATUS EFIAPI hooked_stall(UINTN microseconds)
{
    ++g_hooked;
    return g_original(microseconds);
}

static VOID write_jump(UINT8* place, UINT64 target)
{
    // jmp [rip]
    static const UINT8 jump[] = {0xFF, 0x25, 0, 0, 0, 0};
    for (UINTN i = 0; i < sizeof(jump); ++i)
    {
        place[i] = jump[i];
    }
    for (UINTN i = 0; i < 8; ++i)
    {
        place[sizeof(jump) + i] = (UINT8)(target >> (i * 8));
    }
}

// What a hook library does: the first instructions go elsewhere with a jump back behind them, and a jump to the hook takes
// their place.
static VOID check_hook(VOID)
{
    enum
    {
        MOVED = 16,
    };

    UINT8* const service = (UINT8*)g_boot->Stall;
    UINT8* const trampoline = allocate_code(1);
    UINT8 kept[MOVED];
    for (UINTN i = 0; i < MOVED; ++i)
    {
        kept[i] = trampoline[i] = service[i];
    }
    write_jump(trampoline + MOVED, (UINT64)service + MOVED);
    g_original = (ONE_ARGUMENT)trampoline;
    write_jump(service, (UINT64)hooked_stall);
    const UINT64 begin = __rdtsc();
    const EFI_STATUS stalled = g_boot->Stall(1000);
    const UINT64 passed = __rdtsc() - begin;
    for (UINTN i = 0; i < MOVED; ++i)
    {
        service[i] = kept[i];
    }
    const UINT64 again = __rdtsc();
    const EFI_STATUS unhooked = g_boot->Stall(1000);
    const UINT64 usual = __rdtsc() - again;
    check(stalled == EFI_SUCCESS && unhooked == EFI_SUCCESS && g_hooked == 1 && passed >= usual / 2 && passed <= usual * 2,
          L"a service works through a hook that has moved its first instructions");
    g_boot->FreePages((EFI_PHYSICAL_ADDRESS)trampoline, 1);
}

static volatile UINT32* const g_apic = (volatile UINT32*)0xFEE00000ULL;
static volatile UINTN g_interrupts;
static EFI_EVENT g_event;
static UINTN g_signals_at;

static VOID EFIAPI on_interrupt(UINT64* frame)
{
    (VOID) frame;
    ++g_interrupts;
    if (g_interrupts == g_signals_at)
    {
        g_boot->SignalEvent(g_event);
    }
    g_apic[0xB0 / 4] = 0;
}

static VOID check_interrupts(VOID)
{
    enum
    {
        VECTOR = 0x41,
    };

#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT64 Base;
    } table;

#pragma pack(pop)

    // The local APIC's timer, periodic, by the clock of 1 GHz through 16.
    __sidt(&table);
    UINT8* const code = allocate_code(1);
    make_handler(code, on_interrupt, FALSE);
    // mov ax, cs; ret
    static const UINT8 segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    g_boot->CopyMem(code + 0x800, (VOID*)segment, sizeof(segment));
    set_gate((UINT8*)table.Base, VECTOR, code, ((UINT16(EFIAPI*)(void))(code + 0x800))());
    const UINT32 spurious = g_apic[0xF0 / 4];
    g_apic[0xF0 / 4] = 0x1FF;
    g_apic[0x3E0 / 4] = 3;
    g_apic[0x320 / 4] = 0x20000 | VECTOR;
    g_apic[0x380 / 4] = 0x10000;
    _enable();

    // The period is what a wait with the processor at work finds: as many interrupts have to come in a wait of a service.
    const UINT64 begin = __rdtsc();
    g_boot->Stall(1000);
    const UINT64 millisecond = __rdtsc() - begin;
    g_interrupts = 0;
    const UINT64 start = __rdtsc();
    while (__rdtsc() - start < millisecond * 20)
    {
    }
    const UINTN while_working = g_interrupts;
    g_interrupts = 0;
    g_boot->Stall(20000);
    const UINTN in_stall = g_interrupts;
    check(while_working > 4 && in_stall + 2 >= while_working && in_stall <= while_working + 2,
          L"the interrupts of a device come while Stall waits");

    EFI_EVENT timer = NULL;
    UINTN index = 7;
    g_boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer);
    g_boot->SetTimer(timer, TimerRelative, 200000);
    g_interrupts = 0;
    const EFI_STATUS waited = g_boot->WaitForEvent(1, &timer, &index);
    const UINTN in_wait = g_interrupts;
    check(waited == EFI_SUCCESS && index == 0 && in_wait + 2 >= while_working && in_wait <= while_working + 2,
          L"and while WaitForEvent does");

    g_boot->CreateEvent(0, 0, NULL, NULL, &g_event);
    g_interrupts = 0;
    g_signals_at = 5;
    const EFI_STATUS signalled = g_boot->WaitForEvent(1, &g_event, &index);
    check(signalled == EFI_SUCCESS && g_interrupts == 5, L"the handler of one can signal the event a program waits for");

    _disable();
    g_interrupts = 0;
    g_boot->Stall(20000);
    const UINTN kept_out = g_interrupts;
    _enable();
    g_boot->Stall(0);
    check(kept_out == 0 && g_interrupts >= 1, L"none comes where the caller has them off, and one that waited comes behind it");
    g_apic[0x320 / 4] = 0x10000;
    g_apic[0x380 / 4] = 0;
    g_apic[0xF0 / 4] = spurious;
    set_gate((UINT8*)table.Base, VECTOR, NULL, 0);
    g_boot->CloseEvent(timer);
    g_boot->CloseEvent(g_event);
    g_boot->FreePages((EFI_PHYSICAL_ADDRESS)code, 1);
}

// A guest whose hypervisor has one page elsewhere: what is given to a service begins at the end of that page and goes on in
// the next, and the answer belongs into the page that has taken the first one's place.
static VOID check_guest(VOID)
{
    // sub rsp, 0x28; call rbx; vmmcall
    static const UINT8 calls[] = {0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD3, 0x0F, 0x01, 0xD9};
    static SVM_HOST host;
    if (!has_svm() || !svm_open(&host))
    {
        return;
    }
    _disable();
    svm_prepare(&host, calls, sizeof(calls));
    UINT8* const page = host.spare + 0x5000;
    *svm_nest(&host, (UINT64)page) += 0x1000;
    put32(host.block, VMCB_TLB_CONTROL, 1);
    g_boot->SetMem(page, 0x2000, 0);
    g_boot->CopyMem(page + 0x1FFC, "1234", 4);
    g_boot->CopyMem(page + 0x1000, "56789", 5);
    host.registers->rbx = (UINT64)g_boot->CalculateCrc32;
    host.registers->rcx = (UINT64)page + 0xFFC;
    host.registers->rdx = 9;
    host.registers->r8 = (UINT64)page + 0x100;
    const UINT64 exit = svm_run(&host);
    svm_check(&host,
              exit == EXIT_VMMCALL && get64(host.block, VMCB_RAX) == EFI_SUCCESS && get32(page, 0x1100) == 0xCBF43926 &&
                  get32(page, 0x100) == 0,
              L"a service that a hypervisor's guest calls finds what it is given where the hypervisor's tables have it");
    _enable();
    svm_close(&host);
}

// The firmware is an image as well: the parent of the program it starts, and the agent of what HandleProtocol opens.
static VOID check_firmware_image(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_HANDLE firmware = loaded->ParentHandle;
    EFI_LOADED_IMAGE_PROTOCOL* own = NULL;
    const EFI_STATUS found = g_boot->HandleProtocol(firmware, &g_loaded_image, (VOID**)&own);
    check(found == EFI_SUCCESS && own->ParentHandle == NULL && own->SystemTable == g_system &&
              (UINT64)g_boot->Stall - (UINT64)own->ImageBase < own->ImageSize && g_boot->UnloadImage(firmware) == EFI_UNSUPPORTED,
          L"the parent of the first image is the firmware's own, with the services in it");

    static UINTN interface;
    EFI_HANDLE handle = NULL;
    VOID* got = NULL;
    OPEN_ENTRY* entries = NULL;
    UINTN count = 0;
    g_boot->InstallProtocolInterface(&handle, &g_vendor, 0, &interface);
    g_boot->HandleProtocol(handle, &g_vendor, &got);
    g_boot->HandleProtocol(handle, &g_vendor, &got);
    ((OPEN)g_boot->OpenProtocol)(handle, &g_vendor, &got, image, NULL, BY_GET);
    const EFI_STATUS told = ((INFORMATION)g_boot->OpenProtocolInformation)(handle, &g_vendor, &entries, &count);
    check(told == EFI_SUCCESS && count == 2 && entries[0].Agent == firmware && entries[0].Controller == NULL &&
              entries[0].Attributes == 1 && entries[0].Count == 2 && entries[1].Agent == image &&
              g_boot->FreePool(entries) == EFI_SUCCESS && ((CLOSE)g_boot->CloseProtocol)(handle, &g_vendor, firmware, NULL) == EFI_SUCCESS,
          L"what HandleProtocol gives out the firmware has open");
    g_boot->UninstallProtocolInterface(handle, &g_vendor, &interface);

    UINTN size = 0;
    UINT8* data = own_file_as(loaded, 10, &size);
    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* child_image = NULL;
    const EFI_STATUS load = g_boot->LoadImage(FALSE, firmware, NULL, data, size, &child);
    g_boot->HandleProtocol(child, &g_loaded_image, (VOID**)&child_image);
    check(load == EFI_SUCCESS && child_image != NULL && child_image->ParentHandle == firmware && g_boot->UnloadImage(child) == EFI_SUCCESS,
          L"and an image can have it as its parent");
    g_boot->FreePool(data);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    g_boot = g_system->BootServices;
    check_own_tables();
    check_hook();
    check_interrupts();
    check_firmware_image(image, loaded);
    check_guest();
}
