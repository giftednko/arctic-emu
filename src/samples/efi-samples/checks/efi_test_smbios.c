#include "efi_checks.h"

#include <intrin.h>

// The description of the machine by its firmware (DSP0134), read as a system reads it, and held against what the
// processor and the memory map say themselves.

enum
{
    MOST_STRUCTURES = 64,
    HEADER_SIZE = 4,
    NO_HANDLE = 0xFFFF,
    END_OF_TABLE = 127,
    EFI_RUNTIME_DATA = 6,
};

static EFI_GUID g_table = {0xEB9D2D31, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static EFI_GUID g_table3 = {0xF2FD1544, 0x9794, 0x4A2C, {0x99, 0x2E, 0xE5, 0xBB, 0xCF, 0x20, 0xE3, 0x94}};

static const UINT8* g_structures[MOST_STRUCTURES];

static UINTN g_count;
static UINTN g_greatest;

static UINT16 word_at(const UINT8* bytes, UINTN place)
{
    return *(const UINT16*)(bytes + place);
}

static UINT32 double_word_at(const UINT8* bytes, UINTN place)
{
    return *(const UINT32*)(bytes + place);
}

static BOOLEAN adds_up_to_zero(const UINT8* bytes, UINTN size)
{
    UINT8 sum = 0;

    for (UINTN i = 0; i < size; ++i)
    {
        sum = (UINT8)(sum + bytes[i]);
    }

    return sum == 0;
}

// Behind a structure come its texts, each with a zero, and one zero more; without any text there are two zeros.
static const UINT8* behind(const UINT8* structure)
{
    const UINT8* at = structure + structure[1];

    while (at[0] != 0 || at[1] != 0)
    {
        ++at;
    }

    return at + 2;
}

static UINTN walk(const UINT8* table, UINTN size)
{
    const UINT8* at = table;

    g_count = 0;
    g_greatest = 0;

    while (at < table + size && g_count < MOST_STRUCTURES)
    {
        const UINT8* next = behind(at);

        g_structures[g_count++] = at;
        g_greatest = (UINTN)(next - at) > g_greatest ? (UINTN)(next - at) : g_greatest;

        if (at[0] == END_OF_TABLE)
        {
            return (UINTN)(next - table);
        }

        at = next;
    }

    return 0;
}

static const UINT8* of_type(UINT8 type)
{
    for (UINTN i = 0; i < g_count; ++i)
    {
        if (g_structures[i][0] == type)
        {
            return g_structures[i];
        }
    }

    return NULL;
}

static const UINT8* of_handle(UINT16 handle)
{
    for (UINTN i = 0; i < g_count; ++i)
    {
        if (word_at(g_structures[i], 2) == handle)
        {
            return g_structures[i];
        }
    }

    return NULL;
}

// The text a member of a structure has the number of, or NULL.
static const UINT8* text_of(const UINT8* structure, UINTN member)
{
    const UINT8* text = structure + structure[1];
    UINT8 number = structure[member];

    if (number == 0)
    {
        return NULL;
    }

    while (--number != 0 && *text != 0)
    {
        while (*text++ != 0)
        {
        }
    }

    return *text != 0 ? text : NULL;
}

static VOID check_entry_points(void)
{
    const UINT8* old = (const UINT8*)find_configuration_table(&g_table);
    const UINT8* entry = (const UINT8*)find_configuration_table(&g_table3);

    check(
        entry != NULL && same_bytes(entry, "_SM3_", 5) && entry[6] == 0x18 && adds_up_to_zero(entry, entry[6])
            && entry[7] == 3,
        L"the entry point of 64 bits is whole"
    );

    check(
        old != NULL && same_bytes(old, "_SM_", 4) && old[5] == 0x1F && adds_up_to_zero(old, old[5])
            && same_bytes(old + 0x10, "_DMI_", 5) && adds_up_to_zero(old + 0x10, 0x0F),
        L"and so is the one of 32 bits, in both its parts"
    );

    if (entry == NULL || old == NULL)
    {
        return;
    }

    const UINT8* table = (const UINT8*)*(const UINT64*)(entry + 0x10);
    const UINTN size = walk(table, double_word_at(entry, 0x0C));

    check(
        size != 0 && size == double_word_at(entry, 0x0C) && size == word_at(old, 0x16)
            && (UINT64)table == double_word_at(old, 0x18) && g_count == word_at(old, 0x1C)
            && g_greatest == word_at(old, 8),
        L"both lead to the same table, and know its size and what is in it"
    );
}

static VOID check_structures(void)
{
    static const UINT8 required[] = {0, 1, 3, 4, 7, 16, 17, 19, 32};
    BOOLEAN there = TRUE;
    BOOLEAN single = TRUE;

    for (UINTN i = 0; i < sizeof(required); ++i)
    {
        there = there && of_type(required[i]) != NULL;
    }

    for (UINTN i = 0; i < g_count; ++i)
    {
        single = single && of_handle(word_at(g_structures[i], 2)) == g_structures[i];
    }

    check(there && single, L"the structures the specification asks for are there, each with a handle of its own");

    const UINT8* system = of_type(1);
    const UINT8* board = of_type(2);
    const UINT8* enclosure = board != NULL ? of_handle(word_at(board, 0x0B)) : NULL;

    check(
        system != NULL && text_of(system, 4) != NULL && text_of(system, 5) != NULL && enclosure != NULL
            && enclosure[0] == 3,
        L"the machine has a maker and a name, and its board is in its enclosure"
    );
}

static VOID check_processor(void)
{
    const UINT8* processor = of_type(4);
    int answer[4];

    if (processor == NULL)
    {
        check(FALSE, L"there is a processor");
        return;
    }

    __cpuid(answer, 1);

    const BOOLEAN same = double_word_at(processor, 8) == (UINT32)answer[0]
        && double_word_at(processor, 12) == (UINT32)answer[3];

    __cpuid(answer, 0);

    const int maker[] = {answer[1], answer[3], answer[2]};
    const UINT8* text = text_of(processor, 7);
    int name[12];

    for (int i = 0; i < 3; ++i)
    {
        __cpuid(name + 4 * i, 0x80000002 + i);
    }

    const UINT8* version = text_of(processor, 0x10);

    check(
        same && text != NULL && same_bytes(text, maker, sizeof(maker)) && version != NULL
            && same_bytes(version, name, 16),
        L"the processor is the one that CPUID tells of"
    );

    const BOOLEAN amd = maker[0] == 0x68747541;
    BOOLEAN right = TRUE;

    for (int i = 0; i < 8; ++i)
    {
        __cpuidex(answer, amd ? (int)0x8000001D : 4, i);

        const UINT32 level = ((UINT32)answer[0] >> 5) & 7;

        if ((answer[0] & 0x1F) == 0)
        {
            right = right && i != 0;
            break;
        }

        const UINT64 ebx = (UINT32)answer[1];

        const UINT64 size = ((ebx >> 22) + 1) * (((ebx >> 12) & 0x3FF) + 1) * ((ebx & 0xFFF) + 1)
            * ((UINT64)(UINT32)answer[2] + 1);

        BOOLEAN found = FALSE;

        for (UINTN n = 0; n < g_count; ++n)
        {
            const UINT8* cache = g_structures[n];

            found = found
                || (cache[0] == 7 && (word_at(cache, 5) & 7U) == level - 1
                    && double_word_at(cache, 0x17) == size / 1024);
        }

        right = right && found;
    }

    for (UINTN i = 0; i < 3; ++i)
    {
        const UINT16 handle = word_at(processor, 0x1A + 2 * i);
        const UINT8* cache = of_handle(handle);

        right = right && (handle == NO_HANDLE || (cache != NULL && cache[0] == 7 && (word_at(cache, 5) & 7U) == i));
    }

    check(right, L"and so are its caches");
}

static VOID check_memory(void)
{
    static UINT8 map[0x8000];
    UINTN size = sizeof(map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;
    UINT64 top = 0;
    BOOLEAN kept = FALSE;
    const UINT64 place = (UINT64)find_configuration_table(&g_table3);

    g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)map, &key, &step, &version);

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* region = (const EFI_MEMORY_DESCRIPTOR*)(map + at);
        const UINT64 end = region->PhysicalStart + region->NumberOfPages * 0x1000;

        // Behind the memory there is what the devices have, which is none.
        top = region->Type == 7 && end > top ? end : top;
        kept = kept || (region->Type == EFI_RUNTIME_DATA && region->PhysicalStart <= place && place < end);
    }

    const UINT8* array = of_type(16);
    const UINT8* device = of_type(17);
    const UINT8* mapped = of_type(19);
    const UINT64 mebibytes = device != NULL ? word_at(device, 0x0C) : 0;

    check(
        array != NULL && device != NULL && mapped != NULL && word_at(device, 4) == word_at(array, 2)
            && word_at(mapped, 0x0C) == word_at(array, 2) && double_word_at(array, 7) == mebibytes * 1024
            && double_word_at(mapped, 4) == 0 && double_word_at(mapped, 8) == mebibytes * 1024 - 1
            && top <= mebibytes << 20 && top > (mebibytes - 32) << 20,
        L"the memory is as large as the machine's"
    );

    check(kept, L"the tables stay where they are when a system runs");
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;
    check_entry_points();
    check_structures();
    check_processor();
    check_memory();
}
