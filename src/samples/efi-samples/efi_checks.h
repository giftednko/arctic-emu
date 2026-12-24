#pragma once

#include "efi.h"

// What the programs share that ask the firmware and the machine questions: efi_checks.c has their entry point, and says
// at the end whether every answer was right.

// The driver model: a driver's functions, and the services that efi.h has without their types.
typedef struct DRIVER_BINDING DRIVER_BINDING;

struct DRIVER_BINDING
{
    EFI_STATUS(EFIAPI* Supported)(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path);
    EFI_STATUS(EFIAPI* Start)(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path);
    EFI_STATUS(EFIAPI* Stop)(DRIVER_BINDING* This, EFI_HANDLE controller, UINTN count, EFI_HANDLE* children);

    UINT32 Version;
    EFI_HANDLE ImageHandle;
    EFI_HANDLE DriverBindingHandle;
};

typedef EFI_STATUS(EFIAPI* OPEN)(
    EFI_HANDLE handle,
    EFI_GUID* protocol,
    VOID** interface,
    EFI_HANDLE agent,
    EFI_HANDLE controller,
    UINT32 how
);

typedef EFI_STATUS(EFIAPI* CLOSE)(EFI_HANDLE handle, EFI_GUID* protocol, EFI_HANDLE agent, EFI_HANDLE controller);
typedef EFI_STATUS(EFIAPI* CONNECT)(EFI_HANDLE controller, EFI_HANDLE* drivers, const UINT8* path, BOOLEAN recursive);
typedef EFI_STATUS(EFIAPI* DISCONNECT)(EFI_HANDLE controller, EFI_HANDLE driver, EFI_HANDLE child);
typedef EFI_STATUS(EFIAPI* REINSTALL)(EFI_HANDLE handle, EFI_GUID* protocol, VOID* old, VOID* replacement);

typedef struct
{
    EFI_HANDLE Agent;
    EFI_HANDLE Controller;
    UINT32 Attributes;
    UINT32 Count;
} OPEN_ENTRY;

typedef EFI_STATUS(EFIAPI* INFORMATION)(EFI_HANDLE handle, EFI_GUID* protocol, OPEN_ENTRY** entries, UINTN* count);

#define BY_GET    0x02
#define BY_TEST   0x04
#define BY_CHILD  0x08
#define BY_DRIVER 0x10
#define EXCLUSIVE 0x20

extern EFI_GUID g_binding_id;

// The program's questions.
VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded);

// An answer: a line that begins with PASS or FAIL and says what was asked.
VOID check(BOOLEAN condition, const CHAR16* text);

// While a timer is set, the time stamps of this machine go by the instructions, one a nanosecond. The timer is to be
// closed.
EFI_EVENT begin_time(VOID);

// The root of the volume the program was started from, or NULL.
EFI_FILE_PROTOCOL* open_own_volume(EFI_LOADED_IMAGE_PROTOCOL* loaded);

// The program's own file as an image of another subsystem, in memory of the pool, or NULL.
UINT8* own_file_as(EFI_LOADED_IMAGE_PROTOCOL* loaded, UINT16 subsystem, UINTN* size);

// The same, loaded once more as a driver of the runtime, or NULL.
EFI_HANDLE load_as_runtime_driver(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded);

// The program, loaded once more with load options, or NULL.
EFI_HANDLE load_again(EFI_HANDLE image, VOID* options, UINT32 size);

// Gives the program page tables of its own, with everything that was there before and with two pages more at an address
// nothing else has. They begin with the data, and are returned with the address they have in memory.
#define ADDRESS_ELSEWHERE 0x0000200000000000ULL

UINT8* enter_elsewhere(const VOID* data, UINTN size);
VOID leave_elsewhere(VOID);

// What a program has for an interrupt: the code of a handler that calls a function and returns from the interrupt,
// which is as far as the code goes that comes back; and a gate of an interrupt table that leads to it.
UINT8* make_handler(UINT8* code, VOID(EFIAPI* function)(UINT64*), BOOLEAN error_code);
VOID set_gate(UINT8* table, UINTN vector, const UINT8* handler, UINT16 code_segment);

// The two together: an interrupt that comes with a vector calls a function from now on, with the program's code
// segment.
VOID catch_interrupt(UINTN vector, VOID(EFIAPI* function)(UINT64*));
VOID release_interrupt(UINTN vector);

// The power management timer, which counts 3.579545 MHz in 32 bits.
UINT32 power_timer(void);
