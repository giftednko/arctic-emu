#include "efi.h"

#include <intrin.h>

// Asks the firmware for what the UEFI specification says a boot program gets, and prints a line for each answer:
// "PASS: ..." or "FAIL: ...". It returns EFI_SUCCESS when no answer was wrong.

#define CHILD_RETURNED 0x51
#define CHILD_EXITED   0x52

extern UINT8 __ImageBase;

static EFI_GUID g_loaded_image = EFI_LOADED_IMAGE_PROTOCOL_GUID;
static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_file_info = EFI_FILE_INFO_GUID;
static EFI_GUID g_global_variable = EFI_GLOBAL_VARIABLE_GUID;
static EFI_GUID g_acpi_table = EFI_ACPI_20_TABLE_GUID;
static EFI_GUID g_own_protocol = {0xA7C1E5D0, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static EFI_GUID g_unknown_protocol = {0xA7C1E5D1, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};
static EFI_GUID g_own_vendor = {0xA7C1E5D2, 0x1234, 0x4B6F, {0x91, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}};

static UINTN g_failures;
static UINTN g_notified;
static VOID* g_notify_context;
static UINT8 g_buffer[0x4000];

static VOID check(BOOLEAN condition, const CHAR16* text)
{
    print(condition ? L"PASS: " : L"FAIL: ");
    print(text);
    print(L"\r\n");
    g_failures += condition ? 0 : 1;
}

static VOID EFIAPI on_notify(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    ++g_notified;
    g_notify_context = context;
}

static UINT32 crc_of_table(EFI_TABLE_HEADER* header)
{
    const UINT32 stored = header->CRC32;
    UINT32 computed = 0;
    header->CRC32 = 0;
    g_system->BootServices->CalculateCrc32(header, header->HeaderSize, &computed);
    header->CRC32 = stored;
    return computed;
}

// The processor as UEFI hands it over: paging on, every address mapped to itself, and tables of the program's own
// obeyed when it switches to them.
static VOID check_processor(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT64 present_and_writable = 3;
    const UINT64 address_mask = 0x000FFFFFFFFFF000ULL;

    check((__readcr0() & 0x80000001) == 0x80000001 && (__readcr4() & 0x20) != 0 && (__readmsr(0xC0000080) & 0x500) == 0x500,
          L"the processor is in long mode with paging on");

    static UINT64 marker = 0x1122334455667788ULL;
    const UINT64 address = (UINT64)&marker;
    const UINT64* table = (const UINT64*)(__readcr3() & address_mask);
    UINT64 mapped = 0;
    for (int level = 3; level >= 0; --level)
    {
        const UINT64 entry = table[(address >> (12 + 9 * level)) & 0x1FF];
        if ((entry & 1) == 0)
        {
            break;
        }
        if (level == 0 || (entry & 0x80) != 0)
        {
            const UINT64 page_mask = (1ULL << (12 + 9 * level)) - 1;
            mapped = (entry & address_mask & ~page_mask) | (address & page_mask);
            break;
        }
        table = (const UINT64*)(entry & address_mask);
    }
    check(mapped == address, L"the firmware's page tables map an address to itself");

    // Tables of the program's own: the firmware's top level, and one entry more that maps an address 512 GiB up
    // to a page of the pool.
    EFI_PHYSICAL_ADDRESS pages = 0;
    BOOLEAN obeyed = FALSE;
    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 5, &pages) == EFI_SUCCESS)
    {
        UINT64* top = (UINT64*)pages;
        UINT64* second = (UINT64*)(pages + 0x1000);
        UINT64* third = (UINT64*)(pages + 0x2000);
        UINT64* fourth = (UINT64*)(pages + 0x3000);
        UINT64* page = (UINT64*)(pages + 0x4000);
        const UINT64 firmware_tables = __readcr3();
        boot->CopyMem(top, (VOID*)(firmware_tables & address_mask), 0x1000);
        boot->SetMem(second, 0x3000, 0);
        top[1] = (UINT64)second | present_and_writable;
        second[0] = (UINT64)third | present_and_writable;
        third[0] = (UINT64)fourth | present_and_writable;
        fourth[0] = (UINT64)page | present_and_writable;
        page[0] = marker;

        volatile UINT64* alias = (volatile UINT64*)0x8000000000ULL;
        __writecr3((UINT64)top);
        const UINT64 seen = alias[0];
        alias[1] = ~marker;
        __writecr3(firmware_tables);
        obeyed = seen == marker && page[1] == ~marker;
        boot->FreePages(pages, 5);
    }
    check(obeyed, L"page tables of the program's own are obeyed: a page is read and written through another address");

    const UINT64 first = __rdtsc();
    boot->Stall(1000);
    const UINT64 second_reading = __rdtsc();
    boot->Stall(2000);
    const UINT64 third_reading = __rdtsc();
    const UINT64 one = second_reading - first;
    const UINT64 two = third_reading - second_reading;
    check(second_reading > first && two > one + one / 2 && two < 3 * one, L"the time stamp counter goes with the time Stall takes");
}

static VOID check_tables(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    check(g_system->Hdr.Signature == 0x5453595320494249ULL && g_system->Hdr.HeaderSize == sizeof(EFI_SYSTEM_TABLE),
          L"the system table has its signature and its size");
    check(boot->Hdr.Signature == 0x56524553544F4F42ULL && boot->Hdr.HeaderSize == sizeof(EFI_BOOT_SERVICES),
          L"the boot services table has its signature and its size");
    check(g_system->RuntimeServices->Hdr.Signature == 0x56524553544E5552ULL &&
              g_system->RuntimeServices->Hdr.HeaderSize == sizeof(EFI_RUNTIME_SERVICES),
          L"the runtime services table has its signature and its size");
    check(crc_of_table(&g_system->Hdr) == g_system->Hdr.CRC32 && crc_of_table(&boot->Hdr) == boot->Hdr.CRC32 &&
              crc_of_table(&g_system->RuntimeServices->Hdr) == g_system->RuntimeServices->Hdr.CRC32,
          L"the three tables carry the CRC32 of themselves");

    UINT32 crc = 0;
    check(boot->CalculateCrc32((VOID*)"123456789", 9, &crc) == EFI_SUCCESS && crc == 0xCBF43926,
          L"CalculateCrc32 of \"123456789\" is 0xCBF43926");

    UINTN columns = 0;
    UINTN rows = 0;
    check(g_system->ConOut->QueryMode(g_system->ConOut, 0, &columns, &rows) == EFI_SUCCESS && columns >= 80 && rows >= 25,
          L"the console has at least 80 columns and 25 rows");
}

static VOID check_memory(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    UINT8* pool = NULL;
    check(boot->AllocatePool(EfiLoaderData, 100, (VOID**)&pool) == EFI_SUCCESS && pool != NULL, L"AllocatePool gives memory");
    boot->SetMem(pool, 100, 0x5A);
    boot->CopyMem(g_buffer, pool, 100);
    check(g_buffer[0] == 0x5A && g_buffer[99] == 0x5A, L"SetMem fills and CopyMem copies");
    check(boot->FreePool(pool) == EFI_SUCCESS && boot->FreePool(g_buffer) == EFI_INVALID_PARAMETER,
          L"FreePool frees a block and refuses what is none");
    check(boot->AllocatePool(EfiLoaderData, 100, NULL) == EFI_INVALID_PARAMETER, L"AllocatePool refuses a missing result pointer");

    EFI_PHYSICAL_ADDRESS pages = 0;
    check(boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 3, &pages) == EFI_SUCCESS && pages != 0 && (pages & 0xFFF) == 0,
          L"AllocatePages gives pages on a page boundary");
    ((UINT8*)pages)[0x2FFF] = 1;

    EFI_PHYSICAL_ADDRESS same = pages;
    check(boot->AllocatePages(AllocateAddress, EfiLoaderData, 1, &same) == EFI_NOT_FOUND,
          L"AllocatePages at an address that is taken answers EFI_NOT_FOUND");

    EFI_PHYSICAL_ADDRESS below = pages - 1;
    check(boot->AllocatePages(AllocateMaxAddress, EfiLoaderData, 1, &below) == EFI_SUCCESS && below + 0x1000 <= pages,
          L"AllocatePages below a limit stays below it");

    UINTN size = 0;
    UINTN key = 0;
    UINTN descriptor_size = 0;
    UINT32 version = 0;
    check(boot->GetMemoryMap(&size, NULL, &key, &descriptor_size, &version) == EFI_BUFFER_TOO_SMALL && size != 0 &&
              descriptor_size >= sizeof(EFI_MEMORY_DESCRIPTOR),
          L"GetMemoryMap tells the size it needs and the size of a descriptor");

    size = sizeof(g_buffer);
    BOOLEAN own_image = FALSE;
    BOOLEAN own_pages = FALSE;
    BOOLEAN ordered = TRUE;
    EFI_STATUS status = boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_buffer, &key, &descriptor_size, &version);
    EFI_PHYSICAL_ADDRESS previous_end = 0;
    for (UINTN offset = 0; status == EFI_SUCCESS && offset + descriptor_size <= size; offset += descriptor_size)
    {
        const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(g_buffer + offset);
        const EFI_PHYSICAL_ADDRESS end = entry->PhysicalStart + entry->NumberOfPages * 0x1000;
        const EFI_PHYSICAL_ADDRESS image = (EFI_PHYSICAL_ADDRESS)&__ImageBase;
        own_image = own_image || (entry->Type == EfiLoaderCode && image >= entry->PhysicalStart && image < end);
        own_pages = own_pages || (entry->Type == EfiLoaderData && pages >= entry->PhysicalStart && pages + 0x3000 <= end);
        ordered = ordered && entry->PhysicalStart >= previous_end && entry->NumberOfPages != 0;
        previous_end = end;
    }
    check(status == EFI_SUCCESS && own_image && own_pages && ordered,
          L"the memory map is in order and has this image as loader code and the pages as loader data");

    check(boot->FreePages(pages, 3) == EFI_SUCCESS && boot->FreePages(below, 1) == EFI_SUCCESS &&
              boot->FreePages(pages, 3) == EFI_NOT_FOUND,
          L"FreePages frees pages once");

    UINTN new_key = 0;
    size = sizeof(g_buffer);
    boot->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_buffer, &new_key, &descriptor_size, &version);
    check(new_key != key, L"the key of the memory map changes when the map does");
    check(boot->ExitBootServices(NULL, key) == EFI_INVALID_PARAMETER, L"ExitBootServices refuses the key of an old memory map");
}

static UINT8 sum_of(const VOID* bytes, UINTN size)
{
    UINT8 sum = 0;
    for (UINTN i = 0; i < size; ++i)
    {
        sum = (UINT8)(sum + ((const UINT8*)bytes)[i]);
    }
    return sum;
}

// What the memory map calls the memory at an address, or -1 where the map has nothing.
static UINT32 type_of_memory(EFI_PHYSICAL_ADDRESS address)
{
    UINTN size = sizeof(g_buffer);
    UINTN key = 0;
    UINTN descriptor_size = 0;
    UINT32 version = 0;
    if (g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_buffer, &key, &descriptor_size, &version) != EFI_SUCCESS)
    {
        return (UINT32)-1;
    }
    for (UINTN offset = 0; offset + descriptor_size <= size; offset += descriptor_size)
    {
        const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(g_buffer + offset);
        if (address >= entry->PhysicalStart && address < entry->PhysicalStart + entry->NumberOfPages * 0x1000)
        {
            return entry->Type;
        }
    }
    return (UINT32)-1;
}

// What a firmware tells the system about the machine: the memory of a PC, and the ACPI tables.
static VOID check_platform(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    check(type_of_memory(0x1000) == EfiConventionalMemory && type_of_memory(0x9F000) == EfiConventionalMemory &&
              type_of_memory(0) != EfiConventionalMemory && type_of_memory(0xA0000) != EfiConventionalMemory &&
              type_of_memory(0xFF000) != EfiConventionalMemory && type_of_memory(0x100000) != (UINT32)-1,
          L"the memory map has the 640 KiB of a PC without their first page, and no memory to use from there to 1 MiB");

    volatile UINT64* free_memory = (volatile UINT64*)0x2000;
    const UINT64 before = *free_memory;
    *free_memory = 0x1122334455667788ULL;
    const BOOLEAN kept = *free_memory == 0x1122334455667788ULL;
    *free_memory = before;
    check(kept, L"memory that nobody allocated is memory all the same: it is read and written");

    const ACPI_ROOT_POINTER* pointer = NULL;
    const EFI_CONFIGURATION_TABLE* tables = (const EFI_CONFIGURATION_TABLE*)g_system->ConfigurationTable;
    for (UINTN i = 0; i < g_system->NumberOfTableEntries; ++i)
    {
        if (same_bytes(&tables[i].VendorGuid, &g_acpi_table, sizeof(EFI_GUID)))
        {
            pointer = (const ACPI_ROOT_POINTER*)tables[i].VendorTable;
        }
    }
    check(pointer != NULL && same_bytes(pointer->Signature, "RSD PTR ", 8) && pointer->Revision >= 2 && sum_of(pointer, 20) == 0 &&
              sum_of(pointer, pointer->Length) == 0,
          L"the configuration table leads to the root pointer of ACPI, and both its checksums are right");

    const ACPI_TABLE_HEADER* extended = pointer != NULL ? (const ACPI_TABLE_HEADER*)pointer->XsdtAddress : NULL;
    const ACPI_TABLE_HEADER* fixed = NULL;
    const ACPI_TABLE_HEADER* processors = NULL;
    BOOLEAN sums = extended != NULL && same_bytes(extended->Signature, "XSDT", 4) && sum_of(extended, extended->Length) == 0;
    for (UINTN i = 0; sums && i < (extended->Length - sizeof(ACPI_TABLE_HEADER)) / 8; ++i)
    {
        const ACPI_TABLE_HEADER* table = NULL;
        boot->CopyMem((VOID*)&table, (VOID*)((const UINT8*)extended + sizeof(ACPI_TABLE_HEADER) + i * 8), 8);
        sums = table != NULL && sum_of(table, table->Length) == 0;
        if (sums && same_bytes(table->Signature, "FACP", 4))
        {
            fixed = table;
        }
        if (sums && same_bytes(table->Signature, "APIC", 4))
        {
            processors = table;
        }
    }
    check(sums && fixed != NULL && processors != NULL,
          L"the extended system description table lists the fixed table and the APIC table, and every table adds up to zero");

    UINT64 definition_block = 0;
    UINT32 firmware_control = 0;
    if (fixed != NULL)
    {
        boot->CopyMem(&definition_block, (VOID*)((const UINT8*)fixed + 140), 8);
        boot->CopyMem(&firmware_control, (VOID*)((const UINT8*)fixed + 36), 4);
    }
    const ACPI_TABLE_HEADER* differentiated = (const ACPI_TABLE_HEADER*)definition_block;
    check(differentiated != NULL && same_bytes(differentiated->Signature, "DSDT", 4) &&
              sum_of(differentiated, differentiated->Length) == 0 && firmware_control != 0 &&
              same_bytes((const VOID*)(UINTN)firmware_control, "FACS", 4),
          L"the fixed table leads to the DSDT and to the firmware's control structure");
    check(type_of_memory((EFI_PHYSICAL_ADDRESS)pointer) == EfiACPIReclaimMemory &&
              type_of_memory((EFI_PHYSICAL_ADDRESS)fixed) == EfiACPIReclaimMemory && type_of_memory(firmware_control) == EfiACPIMemoryNVS,
          L"the tables lie in memory the system may take back, and the control structure in memory that stays the firmware's");

    int identification[4] = {0, 0, 0, 0};
    __cpuid(identification, 1);
    const UINT8 own = (UINT8)((UINT32)identification[1] >> 24);
    BOOLEAN listed = FALSE;
    for (UINT32 offset = 44; processors != NULL && offset + 2 <= processors->Length;)
    {
        const UINT8* entry = (const UINT8*)processors + offset;
        if (entry[1] < 2)
        {
            break;
        }
        listed = listed || (entry[0] == 0 && entry[1] == 8 && entry[3] == own && (entry[4] & 1) != 0);
        offset += entry[1];
    }
    check(listed, L"the APIC table has the processor this runs on, enabled, under the number CPUID gives it");
}

// The interrupt hardware of a PC: the local APIC with its timer, the I/O APIC, the event timer, and the way of an
// interrupt and of an exception into a handler of the program's own.
#define LOCAL_APIC ((volatile UINT32*)0xFEE00000ULL)
#define IO_APIC    ((volatile UINT32*)0xFEC00000ULL)

static volatile UINTN g_timer_interrupts;
static volatile UINTN g_line_interrupts;
static volatile UINTN g_non_maskable;
static volatile UINTN g_breakpoints;
static volatile UINT64 g_breakpoint_return;

static VOID EFIAPI on_timer_interrupt(UINT64* frame)
{
    (VOID) frame;
    ++g_timer_interrupts;
    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID EFIAPI on_line_interrupt(UINT64* frame)
{
    (VOID) frame;
    ++g_line_interrupts;
    LOCAL_APIC[0xB0 / 4] = 0;
}

static VOID EFIAPI on_non_maskable(UINT64* frame)
{
    (VOID) frame;
    ++g_non_maskable;
}

static VOID EFIAPI on_breakpoint(UINT64* frame)
{
    ++g_breakpoints;
    g_breakpoint_return = frame[0];
}

static volatile UINTN g_page_faults;
static volatile UINT64 g_fault_address;
static volatile UINT64 g_fault_code;
static volatile UINT64* g_missing_entry;
static UINT64 g_missing_value;

// The page that is missing is put into the page table, so the instruction that wanted it goes through when the
// processor runs it again.
static VOID EFIAPI on_page_fault(UINT64* frame)
{
    ++g_page_faults;
    g_fault_code = frame[0];
    g_fault_address = __readcr2();
    *g_missing_entry = g_missing_value;
    __invlpg((VOID*)g_fault_address);
}

static volatile UINTN g_protection_faults;
static volatile UINT64 g_protection_code;
static volatile UINT64 g_protection_place;

// The instruction that faulted is an INT n, two bytes that the handler steps over.
static VOID EFIAPI on_protection_fault(UINT64* frame)
{
    ++g_protection_faults;
    g_protection_code = frame[0];
    g_protection_place = frame[1];
    frame[1] += 2;
}

static volatile UINTN g_invalid_opcodes;
static volatile UINT64 g_invalid_place;

// The instruction that was no instruction is a SYSCALL, two bytes that the handler steps over.
static VOID EFIAPI on_invalid_opcode(UINT64* frame)
{
    ++g_invalid_opcodes;
    g_invalid_place = frame[0];
    frame[0] += 2;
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
    static const UINT8 after[] = {0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x20, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58};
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

static VOID wait_for(volatile UINTN* counter)
{
    _enable();
    for (UINTN spins = 0; *counter == 0 && spins < 200000000; ++spins)
    {
    }
    _disable();
}

static VOID check_interrupts(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS pages = 0;
    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &pages) != EFI_SUCCESS)
    {
        check(FALSE, L"a page for the interrupt handlers");
        return;
    }

    // mov ax, cs; ret
    static const UINT8 read_code_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    UINT8* code = (UINT8*)pages;
    boot->CopyMem(code, (VOID*)read_code_segment, sizeof(read_code_segment));
    const UINT16 code_segment = ((UINT16(EFIAPI*)(void))code)();
    UINT8* timer_handler = code + 16;
    UINT8* line_handler = make_handler(timer_handler, on_timer_interrupt, FALSE);
    UINT8* breakpoint_handler = make_handler(line_handler, on_line_interrupt, FALSE);
    UINT8* fault_handler = make_handler(breakpoint_handler, on_breakpoint, FALSE);
    UINT8* non_maskable_handler = make_handler(fault_handler, on_page_fault, TRUE);
    UINT8* protection_handler = make_handler(non_maskable_handler, on_non_maskable, FALSE);
    UINT8* asks_missing = make_handler(protection_handler, on_protection_fault, TRUE);

#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT8* Base;
    } table;

#pragma pack(pop)
    __sidt(&table);
    set_gate(table.Base, 2, non_maskable_handler, code_segment);
    set_gate(table.Base, 3, breakpoint_handler, code_segment);
    set_gate(table.Base, 14, fault_handler, code_segment);
    set_gate(table.Base, 0x40, timer_handler, code_segment);
    set_gate(table.Base, 0x41, line_handler, code_segment);

    int identification[4] = {0, 0, 0, 0};
    __cpuid(identification, 1);
    const UINT32 own = (UINT32)identification[1] >> 24;
    const UINT64 base = __readmsr(0x1B);
    IO_APIC[0] = 1;
    const UINT32 lines = IO_APIC[4];
    check((base & 0x800) != 0 && (base & 0xFFFFFF000ULL) == 0xFEE00000ULL && (LOCAL_APIC[0x30 / 4] & 0xFF) >= 0x10 &&
              (LOCAL_APIC[0x20 / 4] >> 24) == own && (lines & 0xFF) >= 0x10 && ((lines >> 16) & 0xFF) >= 15,
          L"the local APIC is enabled at its address under the processor's number, and the I/O APIC tells its version and its lines");

    __debugbreak();
    check(g_breakpoints == 1 && g_breakpoint_return != 0,
          L"a breakpoint goes to the handler the program put into the interrupt table, and comes back behind it");

    // Page tables of the program's own with a page that is not there: the handler puts it in.
    EFI_PHYSICAL_ADDRESS tables = 0;
    BOOLEAN faulted = FALSE;
    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderData, 5, &tables) == EFI_SUCCESS)
    {
        const UINT64 present_and_writable = 3;
        const UINT64 firmware_tables = __readcr3();
        UINT64* top = (UINT64*)tables;
        UINT64* second = (UINT64*)(tables + 0x1000);
        UINT64* third = (UINT64*)(tables + 0x2000);
        UINT64* fourth = (UINT64*)(tables + 0x3000);
        UINT64* page = (UINT64*)(tables + 0x4000);
        boot->CopyMem(top, (VOID*)(firmware_tables & 0x000FFFFFFFFFF000ULL), 0x1000);
        boot->SetMem(second, 0x3000, 0);
        top[1] = (UINT64)second | present_and_writable;
        second[0] = (UINT64)third | present_and_writable;
        third[0] = (UINT64)fourth | present_and_writable;
        g_missing_entry = &fourth[1];
        g_missing_value = (UINT64)page | present_and_writable;

        volatile UINT64* missing = (volatile UINT64*)0x8000001000ULL;
        __writecr3((UINT64)top);
        missing[2] = 0x1020304050607080ULL;
        __writecr3(firmware_tables);
        faulted = g_page_faults == 1 && g_fault_address == 0x8000001010ULL && (g_fault_code & 7) == 2 && page[2] == 0x1020304050607080ULL;
        boot->FreePages(tables, 5);
    }
    check(faulted, L"a page fault goes to the program's handler with the address and the error code, and the write is run again");

    // An INT n through a gate the table does not have: the fault is at the instruction, not behind it, and its
    // error code has the vector where a selector has its index, with the bit for the interrupt table.
    // int 0x60; ret
    static const UINT8 missing_gate[] = {0xCD, 0x60, 0xC3};
    boot->CopyMem(asks_missing, (VOID*)missing_gate, sizeof(missing_gate));
    set_gate(table.Base, 13, protection_handler, code_segment);
    ((VOID(EFIAPI*)(void))asks_missing)();
    set_gate(table.Base, 13, NULL, 0);
    check(g_protection_faults == 1 && g_protection_place == (UINT64)asks_missing && g_protection_code == 0x60 * 8 + 2,
          L"an INT n whose gate the interrupt table does not have is a general protection fault at the instruction, with the "
          L"vector in its error code");

    // SYSCALL. With the system calls off, as a machine that has just started has them, it is an invalid opcode. Once
    // a system has turned them on it goes to the address in LSTAR, in the code segment STAR names, with the address
    // behind it in RCX and the flags in R11, and without the flags the mask names.
    // syscall; ret
    static const UINT8 stray[] = {0x0F, 0x05, 0xC3};
    // mov r8, rcx; mov dx, ss; stc; std; syscall; ret - and where the system call goes: mov [r8], rcx;
    // mov [r8 + 8], r11; pushfq; pop rax; mov [r8 + 16], rax; mov ax, cs; movzx eax, ax; mov [r8 + 24], rax;
    // mov ss, dx; cld; jmp rcx
    static const UINT8 calls_system[] = {0x49, 0x89, 0xC8, 0x66, 0x8C, 0xD2, 0xF9, 0xFD, 0x0F, 0x05, 0xC3, 0x49, 0x89,
                                         0x08, 0x4D, 0x89, 0x58, 0x08, 0x9C, 0x58, 0x49, 0x89, 0x40, 0x10, 0x66, 0x8C,
                                         0xC8, 0x0F, 0xB7, 0xC0, 0x49, 0x89, 0x40, 0x18, 0x8E, 0xD2, 0xFC, 0xFF, 0xE1};

    enum
    {
        BEHIND_THE_CALL = 10,
        WHERE_IT_GOES = 11,
    };

    UINT8* invalid_handler = asks_missing + 16;
    UINT8* stray_call = make_handler(invalid_handler, on_invalid_opcode, FALSE);
    UINT8* system_call = stray_call + 16;
    boot->CopyMem(stray_call, (VOID*)stray, sizeof(stray));
    boot->CopyMem(system_call, (VOID*)calls_system, sizeof(calls_system));
    const UINT64 extended = __readmsr(0xC0000080);
    const UINT64 segments = __readmsr(0xC0000081);
    const UINT64 target = __readmsr(0xC0000082);
    const UINT64 mask = __readmsr(0xC0000084);
    set_gate(table.Base, 6, invalid_handler, code_segment);
    ((VOID(EFIAPI*)(void))stray_call)();
    set_gate(table.Base, 6, NULL, 0);
    UINT64 seen[4] = {0, 0, 0, 0};
    __writemsr(0xC0000081, (UINT64)code_segment << 32);
    __writemsr(0xC0000082, (UINT64)(system_call + WHERE_IT_GOES));
    __writemsr(0xC0000084, 0x401);
    __writemsr(0xC0000080, extended | 1);
    ((VOID(EFIAPI*)(UINT64*))system_call)(seen);
    __writemsr(0xC0000080, extended);
    __writemsr(0xC0000081, segments);
    __writemsr(0xC0000082, target);
    __writemsr(0xC0000084, mask);
    check((extended & 1) == 0 && g_invalid_opcodes == 1 && g_invalid_place == (UINT64)stray_call &&
              seen[0] == (UINT64)(system_call + BEHIND_THE_CALL) && (seen[1] & 0x401) == 0x401 && (seen[2] & 0x401) == 0 &&
              seen[3] == code_segment,
          L"SYSCALL is an invalid opcode while the system calls are off, and with them on it goes where the program's registers "
          L"say, with the address behind it, the flags and the mask");

    LOCAL_APIC[0xF0 / 4] = 0x1FF;
    LOCAL_APIC[0x3E0 / 4] = 0xB;
    LOCAL_APIC[0x320 / 4] = 0x40;
    LOCAL_APIC[0x380 / 4] = 100000;
    const UINT32 running = LOCAL_APIC[0x390 / 4];
    wait_for(&g_timer_interrupts);
    check(running != 0 && running <= 100000 && g_timer_interrupts == 1 && LOCAL_APIC[0x390 / 4] == 0,
          L"the APIC's timer counts down and interrupts once when it is at zero");
    LOCAL_APIC[0x320 / 4] = 0x10000;

    // An interrupt the processor sends itself is there with the next instructions when nothing holds it back, and
    // waits behind the task priority for as long as that is not below its own.
    g_timer_interrupts = 0;
    _enable();
    LOCAL_APIC[0x300 / 4] = 0x40040;
    UINTN waited = 0;
    while (g_timer_interrupts == 0 && waited < 1000)
    {
        ++waited;
    }
    _disable();
    check(g_timer_interrupts == 1 && waited < 1000, L"an interrupt the processor sends itself arrives at once");

    g_timer_interrupts = 0;
    __writecr8(4);
    _enable();
    LOCAL_APIC[0x300 / 4] = 0x40040;
    for (waited = 0; waited < 100000; ++waited)
    {
        _mm_pause();
    }
    const UINTN while_masked = g_timer_interrupts;
    const UINT32 pending = LOCAL_APIC[(0x200 + 0x20) / 4];
    __writecr8(3);
    for (waited = 0; g_timer_interrupts == 0 && waited < 1000; ++waited)
    {
    }
    _disable();
    __writecr8(0);
    check(while_masked == 0 && (pending & 1) != 0 && g_timer_interrupts == 1 && waited < 1000,
          L"the task priority holds an interrupt of its class back, and lowering it lets the interrupt in");
    g_timer_interrupts = 1;

    // A non-maskable interrupt does not ask the interrupt flag, and has no priority to wait behind.
    LOCAL_APIC[0x310 / 4] = own << 24;
    LOCAL_APIC[0x300 / 4] = 0x400;
    for (waited = 0; g_non_maskable == 0 && waited < 1000; ++waited)
    {
    }
    check(g_non_maskable == 1 && waited < 1000,
          L"a non-maskable interrupt the processor sends itself goes to its handler with the interrupt flag clear");

    const ACPI_TABLE_HEADER* description = find_description_table("HPET");
    UINT64 address = 0;
    if (description != NULL)
    {
        boot->CopyMem(&address, (VOID*)((const UINT8*)description + 44), 8);
    }
    if (address == 0)
    {
        check(FALSE, L"the ACPI tables name a high precision event timer");
        return;
    }

    volatile UINT64* timer = (volatile UINT64*)address;
    const UINT64 femtoseconds = timer[0] >> 32;
    timer[0x10 / 8] = 1;
    const UINT64 first = timer[0xF0 / 8];
    boot->Stall(1000);
    const UINT64 passed = (timer[0xF0 / 8] - first) * femtoseconds;
    check(femtoseconds != 0 && femtoseconds <= 100000000 && passed > 900000000000ULL && passed < 1100000000000ULL,
          L"the event timer counts the millisecond that Stall takes");

    // The timer takes a line of the I/O APIC that it says it can take, and the line a vector.
    const UINT32 possible = (UINT32)(timer[0x100 / 8] >> 32);
    UINT32 line = 0;
    while (line < 32 && (possible & (1U << line)) == 0)
    {
        ++line;
    }
    if (femtoseconds != 0 && line < 32)
    {
        IO_APIC[0] = 0x11 + 2 * line;
        IO_APIC[4] = own << 24;
        IO_APIC[0] = 0x10 + 2 * line;
        IO_APIC[4] = 0x41;
        timer[0x100 / 8] = ((UINT64)line << 9) | 4;
        timer[0x108 / 8] = timer[0xF0 / 8] + 100000000000ULL / femtoseconds;
        wait_for(&g_line_interrupts);
        timer[0x100 / 8] = 0;
        IO_APIC[0] = 0x10 + 2 * line;
        IO_APIC[4] = 0x10000;
    }
    check(g_line_interrupts == 1 && g_timer_interrupts == 1,
          L"the event timer interrupts once, through the line of the I/O APIC it was given");

    timer[0x10 / 8] = 0;
    check_hypervisor(check, &g_timer_interrupts, &g_non_maskable);
    set_gate(table.Base, 2, NULL, 0);
    set_gate(table.Base, 3, NULL, 0);
    set_gate(table.Base, 14, NULL, 0);
    set_gate(table.Base, 0x40, NULL, 0);
    set_gate(table.Base, 0x41, NULL, 0);
    boot->FreePages(pages, 1);
}

// The fixed hardware of ACPI: the power management registers at the ports the fixed table names, and their timer.
static VOID check_power_management(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT8* fixed = (const UINT8*)find_description_table("FACP");
    UINT32 events = 0;
    UINT32 control = 0;
    UINT32 timer = 0;
    UINT32 flags = 0;
    UINT64 addresses[3] = {0, 0, 0};
    if (fixed != NULL)
    {
        boot->CopyMem(&events, (VOID*)(fixed + 56), 4);
        boot->CopyMem(&control, (VOID*)(fixed + 64), 4);
        boot->CopyMem(&timer, (VOID*)(fixed + 76), 4);
        boot->CopyMem(&flags, (VOID*)(fixed + 112), 4);
        boot->CopyMem(&addresses[0], (VOID*)(fixed + 148 + 4), 8);
        boot->CopyMem(&addresses[1], (VOID*)(fixed + 172 + 4), 8);
        boot->CopyMem(&addresses[2], (VOID*)(fixed + 208 + 4), 8);
    }
    const BOOLEAN named = fixed != NULL && events != 0 && control != 0 && timer != 0 && fixed[88] == 4 && fixed[89] == 2 &&
                          fixed[91] == 4 && fixed[148] == 1 && fixed[172] == 1 && fixed[208] == 1 && addresses[0] == events &&
                          addresses[1] == control && addresses[2] == timer && (flags & (1U << 20)) == 0;
    check(named, L"the fixed table names the power management registers, as ports and as generic addresses, and the machine "
                 L"is not hardware-reduced");
    if (!named)
    {
        return;
    }

    __outword((UINT16)(events + 2), 0x0020);
    const UINT16 enabled = __inword((UINT16)(events + 2));
    __outword((UINT16)(events + 2), 0);
    check((__inword((UINT16)control) & 1) != 0 && enabled == 0x0020 && __inword((UINT16)(events + 2)) == 0 &&
              (__inword((UINT16)events) & 0x0721) == 0,
          L"the control register says that ACPI has the machine, the events that interrupt are kept as they are written, and no "
          L"event has happened");

    const UINT32 first = __indword((UINT16)timer);
    boot->Stall(1000);
    const UINT32 counted = __indword((UINT16)timer) - first;
    check(counted > 3221 && counted < 3938, L"the power management timer counts the millisecond that Stall takes");

    check(__inbyte(0x3E0) == 0xFF && __indword(0x3E0) == 0xFFFFFFFF, L"a port no device answers reads as every bit set");

    // The reset register: the chipset's reset control, which resets the machine when its bit for the processor is
    // set. The bit for the kind of reset alone is kept and resets nothing.
    UINT64 reset = 0;
    boot->CopyMem(&reset, (VOID*)(fixed + 116 + 4), 8);
    const BOOLEAN can_reset = (flags & (1U << 10)) != 0 && fixed[116] == 1 && fixed[117] == 8 && reset == 0xCF9 && fixed[128] == 0x06;
    BOOLEAN kept = FALSE;
    if (can_reset)
    {
        const UINT8 before = __inbyte((UINT16)reset);
        __outbyte((UINT16)reset, 0x02);
        kept = before == 0 && __inbyte((UINT16)reset) == 0x02;
        __outbyte((UINT16)reset, 0);
        kept = kept && __inbyte((UINT16)reset) == 0;
    }
    check(can_reset && kept, L"the fixed table names the chipset's reset control as the reset register, with the value that resets, and "
                             L"the register keeps the kind of reset that is written to it");
}

// The memory type range registers as firmware leaves them. A variable range has an address when the bits its mask
// names are those of its base.
static VOID check_memory_types(void)
{
    int widths[4] = {0, 0, 0, 0};
    __cpuid(widths, 0x80000008);
    const UINT64 addresses = (1ULL << (widths[0] & 0xFF)) - 1;
    const UINT64 type = __readmsr(0x2FF);
    const UINT64 ranges = __readmsr(0xFE) & 0xFF;
    const UINT64 own = (UINT64)(UINTN)&__ImageBase;
    BOOLEAN formed = TRUE;
    BOOLEAN own_in_range = FALSE;
    BOOLEAN devices_out = FALSE;
    for (UINT32 i = 0; i < ranges; ++i)
    {
        const UINT64 base = __readmsr(0x200 + 2 * i);
        const UINT64 mask = __readmsr(0x201 + 2 * i);
        if ((mask & 0x800) == 0)
        {
            continue;
        }
        const UINT64 named = mask & ~0xFFFULL;
        const UINT64 length = (~named & addresses) + 1;
        formed = formed && (named & ~addresses) == 0 && (length & (length - 1)) == 0 && (base & (length - 1) & ~0xFFFULL) == 0;
        own_in_range = own_in_range || (own & named) == (base & named);
        devices_out =
            devices_out || ((0xFEC00000ULL & named) == (base & named) && (0xFEE00000ULL & named) == (base & named) && (base & 0xFF) == 0);
    }
    check((type & 0xC00) == 0xC00 && (type & 0xFF) == 6 && formed && !own_in_range && devices_out &&
              __readmsr(0x250) == 0x0606060606060606ULL && __readmsr(0x258) == 0x0606060606060606ULL && __readmsr(0x259) == 0,
          L"the memory type range registers are on: memory is write-back, the 640 KiB at the bottom by fixed ranges as well, "
          L"and where the devices answer below 4 GiB nothing is cached");
}

static VOID check_protocols(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL** loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    check(boot->HandleProtocol(image, &g_loaded_image, (VOID**)loaded) == EFI_SUCCESS && (*loaded)->ImageBase == (VOID*)&__ImageBase &&
              (*loaded)->SystemTable == g_system && (*loaded)->ImageCodeType == EfiLoaderCode,
          L"the image's handle has the loaded image protocol, with the image's base and the system table");

    VOID* interface = (VOID*)1;
    check(boot->HandleProtocol(image, &g_unknown_protocol, &interface) == EFI_UNSUPPORTED,
          L"HandleProtocol answers EFI_UNSUPPORTED for a protocol the handle has not");
    check(boot->LocateProtocol(&g_unknown_protocol, NULL, &interface) == EFI_NOT_FOUND && interface == NULL,
          L"LocateProtocol answers EFI_NOT_FOUND for a protocol nobody has");

    EFI_EVENT installed = NULL;
    VOID* registration = NULL;
    static UINTN own_interface = 0x1234;
    EFI_STATUS status = boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, on_notify, &own_interface, &installed);
    status = status == EFI_SUCCESS ? boot->RegisterProtocolNotify(&g_own_protocol, installed, &registration) : status;

    EFI_HANDLE handle = NULL;
    g_notified = 0;
    check(status == EFI_SUCCESS && boot->InstallProtocolInterface(&handle, &g_own_protocol, 0, &own_interface) == EFI_SUCCESS &&
              handle != NULL && g_notified == 1 && g_notify_context == &own_interface,
          L"InstallProtocolInterface makes a handle and tells who asked to be told of the protocol");
    check(boot->InstallProtocolInterface(&handle, &g_own_protocol, 0, &own_interface) == EFI_INVALID_PARAMETER,
          L"a protocol is on a handle once");
    check(boot->LocateProtocol(&g_own_protocol, NULL, &interface) == EFI_SUCCESS && interface == &own_interface,
          L"LocateProtocol finds the interface that was installed");

    UINTN count = 0;
    EFI_HANDLE* handles = NULL;
    check(boot->LocateHandleBuffer(ByProtocol, &g_own_protocol, NULL, &count, &handles) == EFI_SUCCESS && count == 1 &&
              handles[0] == handle,
          L"LocateHandleBuffer finds the one handle with the protocol");
    boot->FreePool(handles);

    check(boot->UninstallProtocolInterface(handle, &g_own_protocol, &own_interface) == EFI_SUCCESS &&
              boot->LocateProtocol(&g_own_protocol, NULL, &interface) == EFI_NOT_FOUND,
          L"an uninstalled protocol is gone");
    boot->CloseEvent(installed);
}

static VOID check_events(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    EFI_EVENT signal = NULL;
    static UINTN context = 7;
    g_notified = 0;
    check(boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, on_notify, &context, &signal) == EFI_SUCCESS &&
              boot->SignalEvent(signal) == EFI_SUCCESS && g_notified == 1 && g_notify_context == &context,
          L"SignalEvent calls the notification function of the event with its context");
    check(boot->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, NULL, NULL, &signal) == EFI_INVALID_PARAMETER,
          L"an event that notifies needs a function");

    EFI_EVENT plain = NULL;
    check(boot->CreateEvent(0, 0, NULL, NULL, &plain) == EFI_SUCCESS && boot->CheckEvent(plain) == EFI_NOT_READY &&
              boot->SignalEvent(plain) == EFI_SUCCESS && boot->CheckEvent(plain) == EFI_SUCCESS && boot->CheckEvent(plain) == EFI_NOT_READY,
          L"CheckEvent sees a signaled event once");

    EFI_EVENT timer = NULL;
    EFI_EVENT both[2];
    UINTN index = 99;
    EFI_STATUS status = boot->CreateEvent(EVT_TIMER, 0, NULL, NULL, &timer);
    both[0] = plain;
    both[1] = timer;
    check(status == EFI_SUCCESS && boot->SetTimer(timer, TimerRelative, 10000000) == EFI_SUCCESS &&
              boot->WaitForEvent(2, both, &index) == EFI_SUCCESS && index == 1,
          L"WaitForEvent comes back with the timer that ran out");
    check(boot->SetTimer(plain, TimerRelative, 1) == EFI_INVALID_PARAMETER, L"SetTimer refuses an event that is no timer");

    UINT64 first = 0;
    UINT64 second = 0;
    check(boot->GetNextMonotonicCount(&first) == EFI_SUCCESS && boot->GetNextMonotonicCount(&second) == EFI_SUCCESS && second > first &&
              boot->Stall(1000) == EFI_SUCCESS,
          L"the monotonic count counts up, and Stall comes back");

    boot->CloseEvent(plain);
    boot->CloseEvent(timer);
    check(boot->CloseEvent(timer) == EFI_INVALID_PARAMETER, L"a closed event is no event");
}

static VOID check_variables(void)
{
    EFI_RUNTIME_SERVICES* runtime = g_system->RuntimeServices;
    static CHAR16 name[] = L"ArcticTestVariable";
    static UINT8 value[] = {1, 2, 3, 4, 5};
    const UINT32 attributes = EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

    UINTN size = sizeof(g_buffer);
    check(runtime->GetVariable(name, &g_own_vendor, NULL, &size, g_buffer) == EFI_NOT_FOUND, L"a variable nobody wrote is not found");
    check(runtime->SetVariable(name, &g_own_vendor, attributes, sizeof(value), value) == EFI_SUCCESS, L"SetVariable writes a variable");

    size = 2;
    check(runtime->GetVariable(name, &g_own_vendor, NULL, &size, g_buffer) == EFI_BUFFER_TOO_SMALL && size == sizeof(value),
          L"GetVariable tells the size a variable needs");

    UINT32 read_attributes = 0;
    size = sizeof(g_buffer);
    check(runtime->GetVariable(name, &g_own_vendor, &read_attributes, &size, g_buffer) == EFI_SUCCESS && size == sizeof(value) &&
              same_bytes(g_buffer, value, sizeof(value)) && read_attributes == attributes,
          L"GetVariable reads back what was written, and its attributes");

    static CHAR16 walked[128];
    EFI_GUID vendor = {0};
    BOOLEAN found = FALSE;
    walked[0] = 0;
    for (UINTN i = 0; i < 256; ++i)
    {
        size = sizeof(walked);
        if (runtime->GetNextVariableName(&size, walked, &vendor) != EFI_SUCCESS)
        {
            break;
        }
        found = found || (same_bytes(&vendor, &g_own_vendor, sizeof(vendor)) && same_bytes(walked, name, sizeof(name)));
    }
    check(found, L"GetNextVariableName walks to the variable");

    check(runtime->SetVariable(name, &g_own_vendor, attributes, 0, NULL) == EFI_SUCCESS &&
              runtime->GetVariable(name, &g_own_vendor, NULL, &size, g_buffer) == EFI_NOT_FOUND,
          L"a variable written with no data is deleted");

    static CHAR16 secure_boot[] = L"SecureBoot";
    size = sizeof(g_buffer);
    check(runtime->GetVariable(secure_boot, &g_global_variable, NULL, &size, g_buffer) == EFI_SUCCESS && size == 1 && g_buffer[0] <= 1,
          L"the firmware says whether secure boot is on");

    EFI_TIME time;
    check(runtime->GetTime(&time, NULL) == EFI_SUCCESS && time.Year >= 2024 && time.Month >= 1 && time.Month <= 12 && time.Day >= 1 &&
              time.Day <= 31 && time.Hour < 24,
          L"GetTime gives a date");
}

static VOID check_files(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* file_system = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;

    check(boot->HandleProtocol(loaded->DeviceHandle, &g_file_system, (VOID**)&file_system) == EFI_SUCCESS &&
              file_system->OpenVolume(file_system, &root) == EFI_SUCCESS && root != NULL,
          L"the device the image came from has a file system, and its volume opens");
    if (!root)
    {
        return;
    }

    const CHAR16* own_path = (const CHAR16*)((const UINT8*)loaded->FilePath + 4);
    check(loaded->FilePath->Type == 4 && loaded->FilePath->SubType == 4 &&
              root->Open(root, &file, own_path, EFI_FILE_MODE_READ, 0) == EFI_SUCCESS,
          L"the image's own file opens by the path of the loaded image protocol");
    if (file)
    {
        UINTN size = 2;
        UINT64 position = 99;
        check(file->Read(file, &size, g_buffer) == EFI_SUCCESS && size == 2 && g_buffer[0] == 'M' && g_buffer[1] == 'Z' &&
                  file->GetPosition(file, &position) == EFI_SUCCESS && position == 2,
              L"the file begins with MZ, and reading moves its position");

        size = sizeof(g_buffer);
        const EFI_FILE_INFO* info = (const EFI_FILE_INFO*)g_buffer;
        EFI_STATUS status = file->GetInfo(file, &g_file_info, &size, g_buffer);
        const UINT64 file_size = info->FileSize;
        check(status == EFI_SUCCESS && file_size > 0x400 && (info->Attribute & EFI_FILE_DIRECTORY) == 0 && info->Size == size,
              L"GetInfo tells the size of the file");

        size = 16;
        check(file->SetPosition(file, 0xFFFFFFFFFFFFFFFFULL) == EFI_SUCCESS && file->GetPosition(file, &position) == EFI_SUCCESS &&
                  position == file_size && file->Read(file, &size, g_buffer) == EFI_SUCCESS && size == 0,
              L"a file's position can be set to its end, where nothing is read");
        check(file->Write(file, &size, g_buffer) == EFI_WRITE_PROTECTED, L"the system partition is read-only");
        file->Close(file);
    }

    // The directory this image lies in: its own path up to the last backslash, or the root.
    static CHAR16 directory_path[260];
    UINTN last = 0;
    for (UINTN i = 0; own_path[i] != 0 && i + 1 < sizeof(directory_path) / sizeof(CHAR16); ++i)
    {
        directory_path[i] = own_path[i];
        last = own_path[i] == L'\\' ? i : last;
    }
    directory_path[last] = 0;

    EFI_FILE_PROTOCOL* directory = root;
    if (last != 0 && root->Open(root, &directory, directory_path, EFI_FILE_MODE_READ, 0) != EFI_SUCCESS)
    {
        directory = root;
    }

    BOOLEAN child_listed = FALSE;
    for (UINTN i = 0; i < 4096; ++i)
    {
        UINTN size = sizeof(g_buffer);
        if (directory->Read(directory, &size, g_buffer) != EFI_SUCCESS || size == 0)
        {
            break;
        }
        const EFI_FILE_INFO* info = (const EFI_FILE_INFO*)g_buffer;
        child_listed = child_listed || same_bytes(info->FileName, L"efi-test-child.efi", sizeof(L"efi-test-child.efi"));
    }
    check(child_listed, L"reading the directory lists the files in it");
    if (directory != root)
    {
        directory->Close(directory);
    }

    check(root->Open(root, &file, L"\\no-such-file.efi", EFI_FILE_MODE_READ, 0) == EFI_NOT_FOUND, L"a file that is not there is not found");
    root->Close(root);
}

static volatile UINTN g_spoken;
static volatile UINTN g_debug_services;

static VOID EFIAPI on_debug_service(UINT64* frame)
{
    (VOID) frame;
    ++g_debug_services;
}

// What a copy of this image is called at: it calls the firmware from the copy's code and counts in the copy's own
// data, both of which it reaches from where it is. The counting comes behind the call, so that the call returns into
// the copy and the firmware sees where it came from.
static VOID EFIAPI speaks(void)
{
    g_spoken += g_system->ConOut->OutputString(g_system->ConOut, L"") == EFI_SUCCESS ? 1 : 2;
}

static VOID check_images(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    static CHAR16 text[260];
    static CHAR16 exit_option[] = L"exit";
    EFI_DEVICE_PATH_PROTOCOL* path = path_of_neighbour(loaded, L"efi-test-child.efi", text);

    EFI_HANDLE child = NULL;
    EFI_LOADED_IMAGE_PROTOCOL* child_image = NULL;
    check(path != NULL && boot->LoadImage(FALSE, image, path, NULL, 0, &child) == EFI_SUCCESS && child != NULL &&
              boot->HandleProtocol(child, &g_loaded_image, (VOID**)&child_image) == EFI_SUCCESS && child_image->ParentHandle == image &&
              child_image->DeviceHandle == loaded->DeviceHandle,
          L"LoadImage loads an image from the device, with this image as its parent");
    check(child != NULL && boot->StartImage(child, NULL, NULL) == CHILD_RETURNED, L"StartImage gives back what the image returns");
    check(child != NULL && boot->StartImage(child, NULL, NULL) == EFI_INVALID_PARAMETER, L"an image is started once");

    EFI_HANDLE second = NULL;
    EFI_STATUS status = path != NULL ? boot->LoadImage(FALSE, image, path, NULL, 0, &second) : EFI_ABORTED;
    if (status == EFI_SUCCESS && boot->HandleProtocol(second, &g_loaded_image, (VOID**)&child_image) == EFI_SUCCESS)
    {
        child_image->LoadOptions = exit_option;
        child_image->LoadOptionsSize = sizeof(exit_option);
    }
    check(status == EFI_SUCCESS && boot->StartImage(second, NULL, NULL) == CHILD_EXITED,
          L"StartImage gives back the status an image leaves through Exit with");

    EFI_HANDLE from_memory = NULL;
    check(boot->LoadImage(FALSE, image, NULL, &__ImageBase, 16, &from_memory) == EFI_LOAD_ERROR,
          L"LoadImage refuses a buffer that is no image");

    text[0] = 0;
    EFI_DEVICE_PATH_PROTOCOL* missing = path_of_neighbour(loaded, L"no-such-image.efi", text);
    check(missing != NULL && boot->LoadImage(FALSE, image, missing, NULL, 0, &from_memory) == EFI_NOT_FOUND,
          L"LoadImage does not find a file that is not there");
    check(boot->Exit(child, EFI_SUCCESS, 0, NULL) == EFI_INVALID_PARAMETER, L"Exit refuses an image that is not running");

    // A copy of this image in memory that nobody allocated, as a system makes of its images once it has the machine
    // to itself. The firmware has no record of it and has to find it by its headers.
    UINT8* copy = (UINT8*)0x1000000;
    BOOLEAN ran = FALSE;
    if (type_of_memory((EFI_PHYSICAL_ADDRESS)copy) == EfiConventionalMemory &&
        type_of_memory((EFI_PHYSICAL_ADDRESS)copy + loaded->ImageSize - 1) == EfiConventionalMemory)
    {
        boot->CopyMem(copy, loaded->ImageBase, loaded->ImageSize);
        const UINTN counter = (UINTN)((UINT8*)&g_spoken - (UINT8*)loaded->ImageBase);
        ((VOID(EFIAPI*)(void))(copy + ((UINT8*)speaks - (UINT8*)loaded->ImageBase)))();
        ran = g_spoken == 0 && *(volatile UINTN*)(copy + counter) == 1;
    }
    check(ran, L"a copy of the image in memory that nobody allocated runs, and calls the firmware from there");

    // A second copy, which no code of runs: the firmware hears of it the way a system of the NT kind tells its
    // debugger of an image it has loaded - INT 0x2D with the service 3 in EAX and, behind RDX, where the image is.
    UINT8* told = (UINT8*)0x1200000;
    BOOLEAN said = FALSE;
    EFI_PHYSICAL_ADDRESS page = 0;
    if (type_of_memory((EFI_PHYSICAL_ADDRESS)told) == EfiConventionalMemory &&
        type_of_memory((EFI_PHYSICAL_ADDRESS)told + loaded->ImageSize - 1) == EfiConventionalMemory &&
        boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &page) == EFI_SUCCESS)
    {
#pragma pack(push, 1)

        struct
        {
            UINT16 Limit;
            UINT8* Base;
        } table;

#pragma pack(pop)
        // mov ax, cs; ret - and: mov eax, 3; mov rdx, rcx; int 0x2d; ret
        static const UINT8 tells[] = {0x66, 0x8C, 0xC8, 0xC3, 0xB8, 0x03, 0x00, 0x00, 0x00, 0x48, 0x89, 0xCA, 0xCD, 0x2D, 0xC3};
        UINT8* code = (UINT8*)page;
        UINT64 where[4] = {(UINT64)told, 0, 0, loaded->ImageSize};
        boot->CopyMem(told, loaded->ImageBase, loaded->ImageSize);
        boot->CopyMem(code, (VOID*)tells, sizeof(tells));
        make_handler(code + 32, on_debug_service, FALSE);
        __sidt(&table);
        set_gate(table.Base, 0x2D, code + 32, ((UINT16(EFIAPI*)(void))code)());
        ((VOID(EFIAPI*)(UINT64*))(code + 4))(where);
        set_gate(table.Base, 0x2D, NULL, 0);
        boot->FreePages(page, 1);
        said = g_debug_services == 1;
    }
    check(said, L"INT 0x2D with the service of a loaded image goes to the program's handler like any other");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* system)
{
    g_system = system;
    print(L"Arctic EFI test\r\n");

    EFI_LOADED_IMAGE_PROTOCOL* loaded = NULL;
    check_tables();
    check_processor();
    check_memory();
    check_platform();
    check_interrupts();
    check_user_mode(check);
    check_power_management();
    check_memory_types();
    check_protocols(image, &loaded);
    check_events();
    check_variables();
    if (loaded)
    {
        check_files(loaded);
        check_disk(loaded, check);
        check_storage(check);
        check_display(check);
        check_input(check, loaded->LoadOptionsSize >= 5 * sizeof(CHAR16) && same_bytes(loaded->LoadOptions, L"input", 5 * sizeof(CHAR16)));
        check_images(image, loaded);
    }

    print(g_failures == 0 ? L"ALL PASSED\r\n" : L"SOME FAILED\r\n");
    return g_failures == 0 ? EFI_SUCCESS : EFI_ABORTED;
}
