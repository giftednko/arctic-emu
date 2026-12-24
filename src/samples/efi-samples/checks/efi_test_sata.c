#include "efi_checks.h"
#include "efi_sata.h"

// The SATA controller and the disk on it beyond what a system does all the time: commands that take their time, a queue
// of them, what goes wrong and how it is told (Serial ATA AHCI 1.3.1, chapter 6), and the commands of a disk for what
// it is set to, its logs, its health and the sectors a system gives back (ACS-3).

enum
{
    BUSY = 0x80,

    DISCARD = 0x06,
    READ_LOG_EXT = 0x2F,
    WRITE_DMA_EXT = 0x35,
    VERIFY_EXT = 0x42,
    SMART = 0xB0,
    READ_MULTIPLE = 0xC4,
    SET_MULTIPLE = 0xC6,
    STANDBY_NOW = 0xE0,
    READ_BUFFER = 0xE4,
    CHECK_POWER = 0xE5,
    SLEEP = 0xE6,
    WRITE_BUFFER = 0xE8,
    SET_FEATURES = 0xEF,
};

static UINT8* g_data;
static UINT64 g_sectors;
static UINT64 g_unused;

static BOOLEAN set(UINT8 code, UINT16 features, UINT16 count)
{
    return sata_run((SATA_COMMAND){.code = code, .features = features, .count = count});
}

static BOOLEAN move(UINT8 code, UINT64 address, UINT16 count, UINT32 bytes)
{
    return sata_run((SATA_COMMAND){.code = code, .count = count, .address = address, .data = g_data, .bytes = bytes});
}

static UINT64 address_in(const UINT8* frame)
{
    return (*(const UINT32*)(frame + 4) & 0xFFFFFF) | (UINT64)(*(const UINT32*)(frame + 8) & 0xFFFFFF) << 24;
}

static UINT16 word_of_identity(UINTN index)
{
    return move(IDENTIFY, 0, 0, 512) ? ((const UINT16*)g_data)[index] : 0;
}

static BOOLEAN is_sealed(const UINT8* page)
{
    UINT8 sum = 0;

    for (UINTN i = 0; i < 512; ++i)
    {
        sum = (UINT8)(sum + page[i]);
    }

    return sum == 0;
}

static BOOLEAN is_all(const UINT8* data, UINTN size, UINT8 value)
{
    while (size != 0 && data[size - 1] == value)
    {
        --size;
    }

    return size == 0;
}

static VOID check_time(void)
{
    // Eight commands of the queue at the same time, which the disk ends one behind the other.
    for (UINT32 slot = 0; slot < 8; ++slot)
    {
        const SATA_COMMAND given = {
            .code = READ_QUEUED,
            .count = 8,
            .address = slot * 8,
            .data = g_data + slot * 4096,
            .bytes = 4096,
        };

        sata_place(slot, &given);
    }

    g_system->BootServices->SetMem(g_data, 8 * 4096, 0xEE);

    const UINT32 before = power_timer();

    sata_issue(0xFF, 0xFF);

    const UINT32 taken = g_port[ISSUED];
    const UINT32 waiting = g_port[ACTIVE];
    UINT32 fewer = 0;

    for (UINT32 last = waiting, turns = 0; last != 0 && turns < 100000; ++turns)
    {
        const UINT32 now = g_port[ACTIVE];
        fewer += now != last ? 1 : 0;
        last = now;
    }

    // 32 KiB take 55 microseconds on a link of 600 MB/s: 196 ticks of the timer.
    const UINT32 ticks = power_timer() - before;
    const BOOLEAN read = sata_await() && same_bytes(g_data + 512, "EFI PART", 8);

    sata_recover();

    // Another command is not over with the write that gives it either, and keeps the port busy.
    const SATA_COMMAND given = {.code = READ_DMA_EXT, .count = 8, .data = g_data, .bytes = 4096};
    sata_place(0, &given);
    sata_issue(1, 0);

    const BOOLEAN busy = g_port[ISSUED] == 1 && (g_port[TASK_FILE] & BUSY) != 0;

    check(
        taken == 0 && waiting == 0xFF && fewer == 8 && ticks > 196 && read && busy && sata_await()
            && (g_port[TASK_FILE] & 0xFF) == READY,
        L"a command takes its time: eight of the queue are with the disk together and end one by one, and another "
        L"keeps the port busy"
    );
}

static VOID check_empty_port(void)
{
    volatile UINT32* own = g_port;

    g_port += 0x80 / 4;

    const UINT32 list = g_port[LIST];

    g_port[LIST] = own[LIST];
    g_port[COMMAND] |= STARTED;
    g_data[0] = 0xEE;

    const BOOLEAN answered = move(IDENTIFY, 0, 0, 512);
    const BOOLEAN waits = g_port[ISSUED] == 1 && (g_port[TASK_FILE] & 0xFF) == 0x7F && g_data[0] == 0xEE;

    g_port[COMMAND] &= ~(UINT32)STARTED;

    const BOOLEAN forgotten = g_port[ISSUED] == 0;

    g_port[LIST] = list;
    g_port = own;

    g_port[COMMAND] &= ~(UINT32)STARTED;
    g_port[ISSUED] = 1;

    const BOOLEAN closed = g_port[ISSUED] == 0;

    sata_recover();

    check(
        !answered && waits && forgotten && closed,
        L"nobody answers a command on a port without a disk, and a port whose engine stands takes none"
    );
}

static VOID check_queue_error(void)
{
    const UINT8* received = g_sata_memory + 0x400;

    g_system->BootServices->SetMem(g_sata_memory + 0x400, 0x100, 0);

    const SATA_COMMAND first = {
        .code = READ_QUEUED,
        .count = 8,
        .address = g_sectors - 4,
        .data = g_data,
        .bytes = 4096,
    };

    const SATA_COMMAND second = {.code = READ_QUEUED, .count = 8, .data = g_data, .bytes = 4096};

    sata_place(3, &first);
    sata_place(4, &second);
    sata_issue(3 << 3, 3 << 3);

    const BOOLEAN went = sata_await();
    const UINT32 status = g_port[STATUS];

    const BOOLEAN told = !went && (status & (COMMAND_FAILED | BITS_FRAME)) == (COMMAND_FAILED | BITS_FRAME)
        && received[0x58] == 0xA1 && received[0x5A] == FAILED && received[0x5B] == NOT_FOUND && g_port[ACTIVE] == 3 << 3
        && g_port[ISSUED] == 0;

    sata_recover();

    const BOOLEAN held = sata_error_of(move(READ_DMA_EXT, 0, 1, 512)) == ABORTED;

    const BOOLEAN logged = move(READ_LOG_EXT, 0x10, 1, 512) && is_sealed(g_data) && g_data[0] == 3
        && g_data[2] == FAILED && g_data[3] == NOT_FOUND && address_in(g_data) == g_sectors
        && move(READ_DMA_EXT, 1, 1, 512) && same_bytes(g_data, "EFI PART", 8);

    sata_recover();

    const BOOLEAN listed = move(READ_LOG_EXT, 0, 1, 512) && ((const UINT16*)g_data)[0] == 1
        && ((const UINT16*)g_data)[0x10] == 1;

    check(
        told && held && logged && listed && sata_error_of(move(READ_LOG_EXT, 0x77, 1, 512)) == ABORTED,
        L"a command of the queue fails with all that are in it, and the disk takes no other until its log was read for "
        L"it"
    );
}

static VOID check_regions(void)
{
    const BOOLEAN whole = move(READ_DMA_EXT, 1, 1, 0x80000000 | 512) && (g_port[STATUS] & REGION_DONE) != 0;
    const BOOLEAN part = move(READ_DMA_EXT, 1, 1, 0x80000000 | 1024) && (g_port[STATUS] & REGION_DONE) == 0;

    const BOOLEAN small = !move(READ_DMA_EXT, 1, 2, 512) && (g_port[STATUS] & (OVERFLOW | COMMAND_FAILED)) == OVERFLOW
        && (g_port[TASK_FILE] & 0xFF) == READY;

    sata_recover();

    const SATA_COMMAND nowhere = {.code = READ_DMA_EXT, .count = 1, .data = (VOID*)0xFE000000ULL, .bytes = 512};
    const BOOLEAN missing = !sata_run(nowhere) && (g_port[STATUS] & (NO_MEMORY | COMMAND_FAILED)) == NO_MEMORY;

    sata_recover();

    check(
        whole && part && small && missing,
        L"a region of memory says when it is full, and one that is too small or is no memory is an error of the port "
        L"and not of the disk"
    );
}

static VOID check_status_bytes(void)
{
    const BOOLEAN failed = !move(0x05, 0, 0, 0)
        && (g_port[STATUS] & (COMMAND_FAILED | REGISTER_FRAME)) == (COMMAND_FAILED | REGISTER_FRAME);

    *(volatile UINT8*)(g_port + STATUS) = REGISTER_FRAME;

    const BOOLEAN kept = (g_port[STATUS] & (COMMAND_FAILED | REGISTER_FRAME)) == COMMAND_FAILED;

    sata_recover();

    // Without the bus the controller moves nothing, and has forgotten the command when it comes back.
    const UINT32 before = sata_bus_command();
    const SATA_COMMAND given = {.code = READ_DMA_EXT, .count = 1, .address = 1, .data = g_data, .bytes = 512};

    g_data[0] = 0xEE;
    set_sata_bus_command(before & ~(UINT32)SATA_BUS_MASTER);
    sata_place(0, &given);
    sata_issue(1, 0);

    const BOOLEAN stood = !sata_await() && g_data[0] == 0xEE;

    set_sata_bus_command(before);
    sata_recover();
    sata_issue(1, 0);

    check(
        failed && kept && stood && sata_await() && same_bytes(g_data, "EFI PART", 8),
        L"a byte written to the port's status takes back what it names and no more, and without the bus no command is "
        L"carried out"
    );
}

static VOID check_settings(void)
{
    const BOOLEAN on = (word_of_identity(85) & 0x60) == 0x60;
    const BOOLEAN off = set(SET_FEATURES, 0x82, 0) && (word_of_identity(85) & 0x60) == 0x40;

    const BOOLEAN mode = set(SET_FEATURES, 0x03, 0x22) && word_of_identity(63) == 0x0407
        && word_of_identity(88) == 0x007F;

    const BOOLEAN unknown = sata_error_of(set(SET_FEATURES, 0x77, 0)) == ABORTED
        && sata_error_of(set(SET_FEATURES, 0x03, 0x47)) == ABORTED;

    sata_reset_link();

    const BOOLEAN back = (word_of_identity(85) & 0x60) == 0x60 && word_of_identity(88) == 0x407F
        && word_of_identity(77) == 0x0006;

    check(
        on && off && mode && unknown && back,
        L"the disk says of itself what it was set to, refuses what it does not have, and is as it was behind a reset "
        L"of its link"
    );
}

static VOID check_blocks(void)
{
    const BOOLEAN closed = sata_error_of(move(READ_MULTIPLE, 1, 1, 512)) == ABORTED && word_of_identity(59) == 0;

    const BOOLEAN open = set(SET_MULTIPLE, 0, 8) && word_of_identity(59) == 0x0108 && move(READ_MULTIPLE, 1, 2, 1024)
        && same_bytes(g_data, "EFI PART", 8) && sata_error_of(set(SET_MULTIPLE, 0, 32)) == ABORTED;

    g_system->BootServices->SetMem(g_data, 512, 0xA7);

    const BOOLEAN put = move(WRITE_BUFFER, 0, 0, 512);

    g_system->BootServices->SetMem(g_data, 512, 0);

    check(
        closed && open && put && move(READ_BUFFER, 0, 0, 512) && is_all(g_data, 512, 0xA7),
        L"sectors are read in blocks once their size was set, and the disk's buffer gives back what was put there"
    );
}

static VOID check_verify(void)
{
    const BOOLEAN there = move(VERIFY_EXT, g_sectors - 8, 8, 0) && address_in(g_sata_memory + 0x440) == 0;
    const BOOLEAN behind = sata_error_of(move(VERIFY_EXT, g_sectors - 4, 8, 0)) == NOT_FOUND;

    check(
        there && behind && address_in(g_sata_memory + 0x440) == g_sectors,
        L"the disk verifies the sectors it has, and names the first one it does not have"
    );
}

static UINT64 count_of(UINT8 number)
{
    const SATA_COMMAND given = {.code = SMART, .features = 0xD0, .address = 0xC24F00, .data = g_data, .bytes = 512};

    for (UINTN i = 0; sata_run(given) && is_sealed(g_data) && i < 30; ++i)
    {
        const UINT8* value = g_data + 2 + i * 12;

        if (value[0] == number)
        {
            return *(const UINT32*)(value + 5);
        }
    }

    return ~0ULL;
}

static VOID check_health(void)
{
    const SATA_COMMAND status = {.code = SMART, .features = 0xDA, .address = 0xC24F00};
    const SATA_COMMAND unsigned_one = {.code = SMART, .features = 0xDA};
    const UINT64 before = count_of(242);
    const BOOLEAN counted = move(READ_DMA_EXT, 0, 64, 64 * 512) && count_of(242) == before + 64;

    const BOOLEAN well = sata_run(status) && address_in(g_sata_memory + 0x440) == 0xC24F00
        && sata_error_of(sata_run(unsigned_one)) == ABORTED;

    const SATA_COMMAND off = {.code = SMART, .features = 0xD9, .address = 0xC24F00};
    const SATA_COMMAND on = {.code = SMART, .features = 0xD8, .address = 0xC24F00};

    const BOOLEAN closed = sata_run(off) && (word_of_identity(85) & 1) == 0
        && sata_error_of(sata_run(status)) == ABORTED;

    check(
        before != ~0ULL && counted && well && closed && sata_run(on) && (word_of_identity(85) & 1) == 1
            && sata_run(status),
        L"the disk tells of its health: the sectors that were read, that all is well, and nothing while that is off"
    );
}

// Has the disk take back two sectors and one, with an entry between them that names none.
static BOOLEAN discard(UINT64 first, UINT64 second)
{
    const SATA_COMMAND given = {.code = DISCARD, .features = 1, .count = 1, .data = g_data, .bytes = 512};

    g_system->BootServices->SetMem(g_data, 512, 0);
    ((UINT64*)g_data)[0] = first | 2ULL << 48;
    ((UINT64*)g_data)[2] = second | 1ULL << 48;

    return sata_run(given);
}

static VOID check_discard(void)
{
    static EFI_GUID id = EFI_BLOCK_IO_PROTOCOL_GUID;
    EFI_HANDLE* handles = NULL;
    UINTN number = 0;
    EFI_BLOCK_IO_PROTOCOL* disk = NULL;

    g_system->BootServices->LocateHandleBuffer(ByProtocol, &id, NULL, &number, &handles);

    for (UINTN i = 0; i < number; ++i)
    {
        EFI_BLOCK_IO_PROTOCOL* found = NULL;

        if (g_system->BootServices->HandleProtocol(handles[i], &id, (VOID**)&found) == EFI_SUCCESS
            && !found->Media->LogicalPartition)
        {
            disk = found;
        }
    }

    if (disk == NULL)
    {
        check(FALSE, L"the firmware has the disk as well");
        return;
    }

    g_system->BootServices->SetMem(g_data, 8 * 512, 0x5A);

    const BOOLEAN written = move(WRITE_DMA_EXT, g_unused, 8, 8 * 512);
    const BOOLEAN discarded = (word_of_identity(169) & 1) != 0 && discard(g_unused + 2, g_unused + 4);
    const BOOLEAN read = disk->ReadBlocks(disk, disk->Media->MediaId, g_unused, 8 * 512, g_data) == EFI_SUCCESS;

    const BOOLEAN zeros = is_all(g_data, 2 * 512, 0x5A) && is_all(g_data + 2 * 512, 3 * 512, 0)
        && is_all(g_data + 5 * 512, 3 * 512, 0x5A);

    g_system->BootServices->SetMem(g_data, 512, 0x33);

    const BOOLEAN again = move(WRITE_DMA_EXT, g_unused + 3, 1, 512) && move(READ_DMA_EXT, g_unused + 2, 3, 3 * 512)
        && is_all(g_data, 512, 0) && is_all(g_data + 512, 512, 0x33) && is_all(g_data + 1024, 512, 0);

    check(
        written && discarded && read && zeros && again && sata_error_of(discard(g_sectors - 1, g_unused)) == ABORTED,
        L"sectors that are given back read as zeros until they are written again, for the firmware too, and those "
        L"around them stay"
    );
}

static VOID check_sleep(void)
{
    const UINT8* count = g_sata_memory + 0x44C;
    const BOOLEAN active = set(CHECK_POWER, 0, 0) && *count == 0xFF;

    const BOOLEAN standby = set(STANDBY_NOW, 0, 0) && set(CHECK_POWER, 0, 0) && *count == 0
        && move(READ_DMA_EXT, 1, 1, 512) && set(CHECK_POWER, 0, 0) && *count == 0xFF;

    const BOOLEAN asleep = set(SLEEP, 0, 0) && !move(READ_DMA_EXT, 1, 1, 512) && g_port[ISSUED] == 1;

    sata_reset_link();

    check(
        active && standby && asleep && move(READ_DMA_EXT, 1, 1, 512) && same_bytes(g_data, "EFI PART", 8),
        L"the disk stands by until sectors are wanted, and one that sleeps is woken by a reset alone"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    SATA_PORT port;

    if (g_system->BootServices->AllocatePool(EfiBootServicesData, 0x9000, (VOID**)&g_data) != EFI_SUCCESS
        || !sata_open(&port, 0))
    {
        check(FALSE, L"memory for the controller");
        return;
    }

    // The last sector of the first partition, in the disk's table, and one behind it that nobody uses.
    const BOOLEAN identified = move(IDENTIFY, 0, 0, 512) && is_sealed(g_data);

    g_sectors = *(const UINT64*)(g_data + 200);

    const BOOLEAN listed = move(READ_DMA_EXT, 2, 1, 512);

    g_unused = *(const UINT64*)(g_data + 40) + 18;

    if (!identified || !listed || g_unused + 8 > g_sectors)
    {
        check(FALSE, L"the disk says what it is");
        return;
    }

    check_time();
    check_empty_port();
    check_queue_error();
    check_regions();
    check_status_bytes();
    check_settings();
    check_blocks();
    check_verify();
    check_health();
    check_discard();
    check_sleep();

    sata_close(&port);
    g_system->BootServices->FreePool(g_data);
}
