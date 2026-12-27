#pragma once

#include "efi.h"

// Commands of a TPM 2.0 as its interfaces take them, with the high byte of each number first, for the programs that
// send some.

#define TPM_SUCCESS         0x000
#define TPM_RC_INITIALIZE   0x100
#define TPM_RC_COMMAND_SIZE 0x142
#define TPM_RC_COMMAND_CODE 0x143
#define TPM_RC_LOCALITY     0x907
#define TPM_RC_CANCELED     0x909
#define TPM_HEADER_SIZE     10
#define TPM_LARGEST_COMMAND 0xF80
#define TPM_ALG_SHA1        0x0004
#define TPM_ALG_SHA256      0x000B
#define TPM_ALG_SHA384      0x000C
#define SHA256_SIZE         32

typedef struct
{
    UINT32 Size;
    UINT8 Bytes[TPM_LARGEST_COMMAND];
} TPM_BUFFER;

static const UINT8 g_password_session[] =
    {0x00, 0x00, 0x00, 0x09, 0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00};

// SHA-256 of "abc", and what a PCR of zeros is that it is extended with (FIPS 180-4, B.1; computed apart from this
// project).
static const UINT8 g_digest_of_abc[SHA256_SIZE] = {0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40,
                                                   0xDE, 0x5D, 0xAE, 0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17,
                                                   0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD};

static const UINT8 g_pcr_with_abc[SHA256_SIZE] = {0x58, 0x9F, 0x9F, 0xFE, 0xD4, 0xC4, 0x77, 0x96, 0x6B, 0xFB, 0x8D,
                                                  0x41, 0xF3, 0x78, 0x95, 0xB0, 0x8C, 0x69, 0x04, 0x7D, 0xF8, 0xF9,
                                                  0x11, 0xD6, 0xF3, 0xB5, 0x7F, 0xBE, 0x08, 0xFA, 0xEE, 0x8D};

static UINT32 tpm_number(const UINT8* bytes, UINTN size)
{
    UINT32 value = 0;

    for (UINTN i = 0; i < size; ++i)
    {
        value = value << 8 | bytes[i];
    }

    return value;
}

static VOID tpm_put_number(UINT8* bytes, UINT32 value, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        bytes[i] = (UINT8)(value >> 8 * (size - 1 - i));
    }
}

static VOID tpm_add(TPM_BUFFER* buffer, UINT32 value, UINTN size)
{
    tpm_put_number(buffer->Bytes + buffer->Size, value, size);
    buffer->Size += (UINT32)size;
}

static VOID tpm_add_bytes(TPM_BUFFER* buffer, const VOID* bytes, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        buffer->Bytes[buffer->Size++] = ((const UINT8*)bytes)[i];
    }
}

static VOID tpm_begin(TPM_BUFFER* buffer, UINT32 code, BOOLEAN has_sessions)
{
    buffer->Size = 0;

    tpm_add(buffer, has_sessions ? 0x8002 : 0x8001, 2);
    tpm_add(buffer, 0, 4);
    tpm_add(buffer, code, 4);
}

static VOID tpm_end(TPM_BUFFER* buffer)
{
    tpm_put_number(buffer->Bytes + 2, buffer->Size, 4);
}

static UINT32 tpm_code(const TPM_BUFFER* response)
{
    return response->Size >= TPM_HEADER_SIZE && tpm_number(response->Bytes + 2, 4) == response->Size
        ? tpm_number(response->Bytes + 6, 4)
        : 0xFFFFFFFF;
}

static VOID tpm_make_startup(TPM_BUFFER* command)
{
    tpm_begin(command, 0x144, FALSE);
    tpm_add(command, 0, 2);
    tpm_end(command);
}

static VOID tpm_make_get_random(TPM_BUFFER* command, UINT32 count)
{
    tpm_begin(command, 0x17B, FALSE);
    tpm_add(command, count, 2);
    tpm_end(command);
}

static VOID tpm_make_get_capability(TPM_BUFFER* command, UINT32 capability, UINT32 property, UINT32 count)
{
    tpm_begin(command, 0x17A, FALSE);

    tpm_add(command, capability, 4);
    tpm_add(command, property, 4);
    tpm_add(command, count, 4);

    tpm_end(command);
}

static VOID tpm_make_pcr_read(TPM_BUFFER* command, UINT32 algorithm, UINT32 pcr)
{
    tpm_begin(command, 0x17E, FALSE);

    tpm_add(command, 1, 4);
    tpm_add(command, algorithm, 2);
    tpm_add(command, 3, 1);

    for (UINT32 i = 0; i < 3; ++i)
    {
        tpm_add(command, pcr / 8 == i ? 1U << pcr % 8 : 0, 1);
    }

    tpm_end(command);
}

// The value in the response to it: behind the header the count of updates, the selection and the count of the digests,
// and the digest's size.
static const UINT8* tpm_pcr_in(const TPM_BUFFER* response, UINTN size)
{
    const UINT8* digest = response->Bytes + TPM_HEADER_SIZE + 4 + 10 + 4;
    return response->Size == 30 + size && tpm_number(digest, 2) == size ? digest + 2 : NULL;
}

static VOID tpm_make_pcr_reset(TPM_BUFFER* command, UINT32 pcr)
{
    tpm_begin(command, 0x13D, TRUE);
    tpm_add(command, pcr, 4);
    tpm_add_bytes(command, g_password_session, sizeof(g_password_session));
    tpm_end(command);
}

static VOID tpm_make_pcr_extend(TPM_BUFFER* command, UINT32 pcr, const UINT8* digest)
{
    tpm_begin(command, 0x182, TRUE);
    tpm_add(command, pcr, 4);
    tpm_add_bytes(command, g_password_session, sizeof(g_password_session));
    tpm_add(command, 1, 4);
    tpm_add(command, TPM_ALG_SHA256, 2);
    tpm_add_bytes(command, digest, SHA256_SIZE);
    tpm_end(command);
}
