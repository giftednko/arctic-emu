#include "efi_sata.h"

#include <intrin.h>

volatile UINT32* g_port;
UINT8* g_sata_memory;

UINT32 sata_bus_command(void)
{
    __outdword(0xCF8, SATA_CONTROLLER | SATA_BUS_COMMAND);
    return __indword(0xCFC) & 0xFFFF;
}

VOID set_sata_bus_command(UINT32 value)
{
    __outdword(0xCF8, SATA_CONTROLLER | SATA_BUS_COMMAND);
    __outdword(0xCFC, value);
}

VOID sata_place(UINT32 slot, const SATA_COMMAND* given)
{
    const BOOLEAN queued = given->code == READ_QUEUED;
    UINT32* header = (UINT32*)(g_sata_memory + slot * 0x20);
    UINT8* table = g_sata_memory + 0x1000 + slot * 0x100;

    g_system->BootServices->SetMem(table, 0x100, 0);

    for (UINTN i = 0; given->packet != NULL && i < 12; ++i)
    {
        table[0x40 + i] = given->packet[i];
    }

    const UINT16 features = queued ? given->count : given->features;
    const UINT16 count = queued ? (UINT16)(slot << 3) : given->count;

    table[0] = 0x27;
    table[1] = 0x80;
    table[2] = given->code;
    table[3] = (UINT8)features;
    table[7] = 0x40;
    table[11] = (UINT8)(features >> 8);
    table[12] = (UINT8)count;
    table[13] = (UINT8)(count >> 8);

    for (UINTN i = 0; i < 3; ++i)
    {
        table[4 + i] = (UINT8)(given->address >> (8 * i));
        table[8 + i] = (UINT8)(given->address >> (24 + 8 * i));
    }

    *(UINT64*)(table + 0x80) = (UINT64)given->data;
    *(UINT32*)(table + 0x8C) = given->bytes - 1;
    header[0] = 5 | (given->packet != NULL ? 0x20 : 0) | (given->bytes != 0 ? 1U << 16 : 0);
    header[1] = 0;
    *(UINT64*)(header + 2) = (UINT64)table;
}

VOID sata_issue(UINT32 slots, UINT32 queued)
{
    g_port[ACTIVE] = queued;
    g_port[ISSUED] = slots;
}

BOOLEAN sata_await(void)
{
    for (UINTN turns = 0; turns < 100000; ++turns)
    {
        if ((g_port[STATUS] & ANY_ERROR) != 0)
        {
            return FALSE;
        }

        if ((g_port[ISSUED] | g_port[ACTIVE]) == 0)
        {
            return TRUE;
        }
    }

    return FALSE;
}

VOID sata_recover(void)
{
    g_port[COMMAND] &= ~(UINT32)STARTED;
    g_port[LINK_ERROR] = g_port[LINK_ERROR];
    g_port[STATUS] = g_port[STATUS];
    g_port[COMMAND] |= STARTED;
}

VOID sata_reset_link(void)
{
    g_port[COMMAND] &= ~(UINT32)STARTED;
    g_port[LINK_CONTROL] = 0x301;
    g_port[LINK_CONTROL] = 0x300;

    sata_recover();
}

BOOLEAN sata_run(SATA_COMMAND given)
{
    g_port[STATUS] = g_port[STATUS];
    sata_place(0, &given);
    sata_issue(1, 0);

    return sata_await();
}

UINT32 sata_error_of(BOOLEAN succeeded)
{
    const UINT32 task_file = g_port[TASK_FILE];
    const UINT32 error = !succeeded && (task_file & 0xFF) == FAILED ? task_file >> 8 & 0xFF : 0;

    sata_recover();

    return error;
}

BOOLEAN sata_open(SATA_PORT* port, UINTN number)
{
    enum
    {
        REGISTERS = 0x24,
        PAGES = 3,
    };

    EFI_PHYSICAL_ADDRESS pages = 0xFFFFFFFF;

    if (g_system->BootServices->AllocatePages(AllocateMaxAddress, EfiBootServicesData, PAGES, &pages) != EFI_SUCCESS)
    {
        return FALSE;
    }

    g_sata_memory = (UINT8*)pages;
    g_system->BootServices->SetMem(g_sata_memory, PAGES * 0x1000, 0);
    __outdword(0xCF8, SATA_CONTROLLER | REGISTERS);
    g_port = (volatile UINT32*)(UINT64)((__indword(0xCFC) & ~0xFU) + 0x100 + number * SATA_PORT_SIZE);
    *port = (SATA_PORT){.list = g_port[LIST], .received = g_port[RECEIVED], .command = g_port[COMMAND]};

    g_port[COMMAND] = port->command & ~(UINT32)(STARTED | RECEIVES);
    g_port[LIST] = (UINT32)pages;
    g_port[RECEIVED] = (UINT32)pages + 0x400;
    g_port[COMMAND] |= RECEIVES;

    sata_recover();

    return TRUE;
}

VOID sata_close(const SATA_PORT* port)
{
    g_port[COMMAND] = port->command & ~(UINT32)(STARTED | RECEIVES);
    g_port[LIST] = port->list;
    g_port[RECEIVED] = port->received;
    g_port[COMMAND] = port->command;

    g_system->BootServices->FreePages((EFI_PHYSICAL_ADDRESS)g_sata_memory, 3);
}
