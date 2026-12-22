#pragma once

#include "efi.h"

// What the programs share that ask the firmware and the machine questions: efi_checks.c has their entry point, and says
// at the end whether every answer was right.

// The program's questions.
VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded);
// An answer: a line that begins with PASS or FAIL and says what was asked.
VOID check(BOOLEAN condition, const CHAR16* text);
// What a program has for an interrupt: the code of a handler that calls a function and returns from the interrupt,
// which is as far as the code goes that comes back; and a gate of an interrupt table that leads to it.
UINT8* make_handler(UINT8* code, VOID(EFIAPI* function)(UINT64*), BOOLEAN error_code);
VOID set_gate(UINT8* table, UINTN vector, const UINT8* handler, UINT16 code_segment);
