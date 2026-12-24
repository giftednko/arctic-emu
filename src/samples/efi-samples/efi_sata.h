#pragma once

#include "efi.h"

// A port of the SATA controller as a driver has it (Serial ATA AHCI 1.3.1), with memory of the program's own for its
// list of commands and for what it receives.

#define SATA_CONTROLLER (0x80000000U | (0x1F << 11) | (2 << 8))

enum
{
    SATA_BUS_COMMAND = 0x04,
    SATA_BUS_MASTER = 0x4,
    SATA_PORT_SIZE = 0x80,

    // The registers of a port, as indexes of 32 bits.
    LIST = 0x00 / 4,
    RECEIVED = 0x08 / 4,
    STATUS = 0x10 / 4,
    COMMAND = 0x18 / 4,
    TASK_FILE = 0x20 / 4,
    SIGNATURE = 0x24 / 4,
    LINK_CONTROL = 0x2C / 4,
    LINK_ERROR = 0x30 / 4,
    ACTIVE = 0x34 / 4,
    ISSUED = 0x38 / 4,

    STARTED = 0x1,
    RECEIVES = 0x10,

    REGISTER_FRAME = 0x01,
    BITS_FRAME = 0x08,
    REGION_DONE = 0x20,
    OVERFLOW = 0x01000000,
    NO_MEMORY = 0x20000000,
    COMMAND_FAILED = 0x40000000,
    ANY_ERROR = 0x7D000000,

    // The commands of all drives, and a status that tells of an error, with two of the errors.
    READ_DMA_EXT = 0x25,
    READ_QUEUED = 0x60,
    PACKET = 0xA0,
    IDENTIFY_PACKET = 0xA1,
    IDENTIFY = 0xEC,
    READY = 0x50,
    FAILED = 0x51,
    ABORTED = 0x04,
    NOT_FOUND = 0x10,
};

typedef struct
{
    UINT8 code;
    UINT16 features;
    UINT16 count;
    UINT64 address;

    // The one region of memory for the data: its size, and in the highest bit whether it asks for an interrupt behind
    // it.
    VOID* data;
    UINT32 bytes;

    // The twelve bytes of a command for a drive that takes packets.
    const UINT8* packet;
} SATA_COMMAND;

typedef struct
{
    UINT32 list;
    UINT32 received;
    UINT32 command;
} SATA_PORT;

extern volatile UINT32* g_port;

// The list of commands, at 0x400 what the port receives, and from 0x1000 on a table for each slot.
extern UINT8* g_sata_memory;

UINT32 sata_bus_command(void);
VOID set_sata_bus_command(UINT32 value);

// Takes the port over from the firmware, and gives it back as it was. The commands in between are for this one.
BOOLEAN sata_open(SATA_PORT* port, UINTN number);
VOID sata_close(const SATA_PORT* port);
VOID sata_place(UINT32 slot, const SATA_COMMAND* given);
VOID sata_issue(UINT32 slots, UINT32 queued);

// Whether all that was issued has ended without an error.
BOOLEAN sata_await(void);

// Stops the engine for the commands, forgets what was reported, and starts it again.
VOID sata_recover(void);
VOID sata_reset_link(void);

// Runs one command. Behind one that failed the port has to recover.
BOOLEAN sata_run(SATA_COMMAND given);

// How a command failed: by its error register, or 0 where it did not. The port is ready again then.
UINT32 sata_error_of(BOOLEAN succeeded);
