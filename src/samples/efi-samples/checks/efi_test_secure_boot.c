#include "efi_checks.h"

// Secure boot and the variables it keeps to. Started by itself, on a machine without keys, the program asks what a
// machine in setup mode says and takes, and goes into audit mode. Where the partition has a file of steps
// (secure-boot.steps) it does those instead, one after the other: a test writes them, with the variables and images it
// has signed and the status each has to end with.

#define EFI_WARN_STALE_DATA                         5
#define EFI_OUT_OF_RESOURCES                        (EFI_ERROR_BIT | 9)
#define EFI_ACCESS_DENIED                           (EFI_ERROR_BIT | 15)
#define EFI_ALREADY_STARTED                         (EFI_ERROR_BIT | 20)
#define EFI_SECURITY_VIOLATION                      (EFI_ERROR_BIT | 26)

#define EFI_VARIABLE_NON_VOLATILE                   0x01U
#define EFI_VARIABLE_HARDWARE_ERROR_RECORD          0x08U
#define EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS     0x10U
#define EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE 0x20U
#define EFI_VARIABLE_APPEND_WRITE                   0x40U
#define EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS  0x80U

#define ACCESS                                      (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)
#define KEY_ATTRIBUTES (EFI_VARIABLE_NON_VOLATILE | ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE)

#define EFI_IMAGE_EXECUTION_AUTH_UNTESTED 0x0U
#define EFI_IMAGE_EXECUTION_INITIALIZED   0x8U

typedef EFI_STATUS(EFIAPI* EFI_QUERY_VARIABLE_INFO)(
    UINT32 Attributes,
    UINT64* Maximum,
    UINT64* Remaining,
    UINT64* MaximumSize
);

typedef struct
{
    VOID* GetHashSize;
    VOID* Hash;
    VOID* HashInit;
    VOID* HashUpdate;
    VOID* HashFinal;
} EFI_HASH2_PROTOCOL;

typedef EFI_STATUS(EFIAPI* EFI_HASH2_GET_HASH_SIZE)(
    EFI_HASH2_PROTOCOL* This,
    const EFI_GUID* Algorithm,
    UINTN* HashSize
);

typedef EFI_STATUS(EFIAPI* EFI_HASH2_HASH)(
    EFI_HASH2_PROTOCOL* This,
    const EFI_GUID* Algorithm,
    const VOID* Message,
    UINTN Size,
    VOID* Hash
);

typedef EFI_STATUS(EFIAPI* EFI_HASH2_HASH_INIT)(EFI_HASH2_PROTOCOL* This, const EFI_GUID* Algorithm);
typedef EFI_STATUS(EFIAPI* EFI_HASH2_HASH_UPDATE)(EFI_HASH2_PROTOCOL* This, const VOID* Message, UINTN Size);
typedef EFI_STATUS(EFIAPI* EFI_HASH2_HASH_FINAL)(EFI_HASH2_PROTOCOL* This, VOID* Hash);

typedef struct EFI_SERVICE_BINDING_PROTOCOL EFI_SERVICE_BINDING_PROTOCOL;

struct EFI_SERVICE_BINDING_PROTOCOL
{
    EFI_STATUS(EFIAPI* CreateChild)(EFI_SERVICE_BINDING_PROTOCOL* This, EFI_HANDLE* ChildHandle);
    EFI_STATUS(EFIAPI* DestroyChild)(EFI_SERVICE_BINDING_PROTOCOL* This, EFI_HANDLE ChildHandle);
};

typedef struct EFI_PKCS7_VERIFY_PROTOCOL EFI_PKCS7_VERIFY_PROTOCOL;

struct EFI_PKCS7_VERIFY_PROTOCOL
{
    EFI_STATUS(EFIAPI* VerifyBuffer)(
        EFI_PKCS7_VERIFY_PROTOCOL* This,
        VOID* SignedData,
        UINTN SignedDataSize,
        VOID* InData,
        UINTN InDataSize,
        VOID** AllowedDb,
        VOID** RevokedDb,
        VOID** TimeStampDb,
        VOID* Content,
        UINTN* ContentSize
    );

    EFI_STATUS(EFIAPI* VerifySignature)(
        EFI_PKCS7_VERIFY_PROTOCOL* This,
        VOID* Signature,
        UINTN SignatureSize,
        VOID* InHash,
        UINTN InHashSize,
        VOID** AllowedDb,
        VOID** RevokedDb,
        VOID** TimeStampDb
    );
};

typedef struct EFI_SECURITY2_ARCH_PROTOCOL EFI_SECURITY2_ARCH_PROTOCOL;

typedef EFI_STATUS(EFIAPI* EFI_SECURITY2_FILE_AUTHENTICATION)(
    const EFI_SECURITY2_ARCH_PROTOCOL* This,
    const EFI_DEVICE_PATH_PROTOCOL* File,
    VOID* FileBuffer,
    UINTN FileSize,
    BOOLEAN BootPolicy
);

struct EFI_SECURITY2_ARCH_PROTOCOL
{
    EFI_SECURITY2_FILE_AUTHENTICATION FileAuthentication;
};

#pragma pack(push, 1)

typedef struct
{
    EFI_TIME TimeStamp;
    UINT32 Length;
    UINT16 Revision;
    UINT16 CertificateType;
    EFI_GUID CertType;
} AUTHENTICATION_2;

typedef struct
{
    AUTHENTICATION_2 Descriptor;
    EFI_GUID SignatureType;
    UINT32 SignatureListSize;
    UINT32 SignatureHeaderSize;
    UINT32 SignatureSize;
    EFI_GUID SignatureOwner;
    UINT8 Digest[32];
} DIGEST_UPDATE;

typedef struct
{
    UINT8 Version;
    UINT8 Type;
    UINT32 MetadataSize;
    UINT32 Flags;
    UINT32 NonceSize;
    UINT8 Nonce[8];
    UINT32 Length;
    UINT16 Revision;
    UINT16 CertificateType;
    EFI_GUID CertType;
} AUTHENTICATION_3;

// A step of a test: what is done, to what, and what it has to come to. Behind it are the name, the text that says what
// is asked, and the data.
typedef struct
{
    UINT32 Size;
    UINT32 What;
    UINT32 Attributes;
    UINT32 NameSize;
    UINT32 TextSize;
    UINT32 DataSize;
    UINT64 Expected;
    EFI_GUID Vendor;
} STEP;

// In front of the data of a step that verifies a signature: the sizes of its parts, which follow one another.
typedef struct
{
    UINT32 SignedSize;
    UINT32 InSize;
    UINT32 AllowedSize;
    UINT32 RevokedSize;
    UINT32 TimeStampSize;
} VERIFICATION;

#pragma pack(pop)

enum
{
    // SetVariable ends with the status.
    StepSet = 1,
    // GetVariable ends with the status, and hands out these attributes and these data.
    StepGet = 2,
    // LoadImage of the file of this name ends with the status, and gives a handle where the image was loaded.
    StepLoad = 3,
    // StartImage of the image loaded last ends with the status.
    StepStart = 4,
    // The image execution information table has as many entries as the step has attributes, and the last has the status
    // for its action, a name that ends with this one, and these data for its signatures.
    StepRecord = 5,
    // LoadImage of the data, without a device path, ends with the status.
    StepLoadData = 6,
    // EFI_PKCS7_VERIFY_PROTOCOL.VerifyBuffer, and with attributes VerifySignature, ends with the status.
    StepVerify = 7,
    // GetNextHighMonotonicCount gives the status as its count.
    StepCount = 8,
    // ExitBootServices ends with the status.
    StepExit = 9,
    // With attributes the memory is taken but for what an image needs, and without them it is given back.
    StepMemory = 10,
    // Some thousand instructions pass without a service, with attributes in the middle of a digest.
    StepPause = 11,
    // A digest is begun that nobody finishes.
    StepAbandon = 12,
    // Since the last step of this kind the memory a system does not get back has become no more pages larger than the
    // step has attributes.
    StepRuntimeData = 13,
};

static EFI_GUID g_global_variable = EFI_GLOBAL_VARIABLE_GUID;
static EFI_GUID g_security_database = {0xD719B2CB, 0x3D3A, 0x4596, {0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F}};
static EFI_GUID g_hardware_error = {0x414E6BDD, 0xE47B, 0x47CC, {0xB2, 0x44, 0xBB, 0x61, 0x02, 0x0C, 0xF5, 0x16}};
static EFI_GUID g_certificate_sha256 = {0xC1C41626, 0x504C, 0x4092, {0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28}};
static EFI_GUID g_certificate_x509 = {0xA5C059A1, 0x94E4, 0x4AA7, {0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72}};
static EFI_GUID g_signed_data = {0x4AAFD29D, 0x68DF, 0x49EE, {0x8A, 0xA9, 0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7}};
static EFI_GUID g_hash2 = {0x55B1D734, 0xC5E1, 0x49DB, {0x96, 0x47, 0xB1, 0x6A, 0xFB, 0x0E, 0x30, 0x5B}};
static EFI_GUID g_hash2_binding = {0xDA836F8D, 0x217F, 0x4CA0, {0x99, 0xC2, 0x1C, 0xA4, 0xE1, 0x60, 0x77, 0xEA}};
static EFI_GUID g_pkcs7_verify = {0x47889FB2, 0xD671, 0x4FAB, {0xA0, 0xCA, 0xDF, 0x0E, 0x44, 0xDF, 0x70, 0xD6}};
static EFI_GUID g_security2 = {0x94AB2F58, 0x1438, 0x4EF1, {0x91, 0x52, 0x18, 0x94, 0x1A, 0x3A, 0x0E, 0x68}};
static EFI_GUID g_file_system = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
static EFI_GUID g_own_vendor = {0x7C1F4E12, 0x5A0B, 0x4D3C, {0x91, 0x64, 0x2B, 0x7E, 0x08, 0xD5, 0x3A, 0x90}};

static UINT8 g_data[0x4000];

static EFI_STATUS set(const CHAR16* name, EFI_GUID* vendor, UINT32 attributes, UINTN size, const VOID* data)
{
    return g_system->RuntimeServices->SetVariable((CHAR16*)name, vendor, attributes, size, (VOID*)data);
}

static BOOLEAN has(const CHAR16* name, EFI_GUID* vendor, UINT32 attributes, const VOID* data, UINTN size)
{
    UINT32 found = 0;
    UINTN available = sizeof(g_data);

    return g_system->RuntimeServices->GetVariable((CHAR16*)name, vendor, &found, &available, g_data) == EFI_SUCCESS
        && available == size && found == attributes && same_bytes(g_data, data, size);
}

static BOOLEAN is(const CHAR16* name, UINT8 value)
{
    return has(name, &g_global_variable, ACCESS, &value, 1);
}

static BOOLEAN is_missing(const CHAR16* name, EFI_GUID* vendor)
{
    UINTN size = sizeof(g_data);
    return g_system->RuntimeServices->GetVariable((CHAR16*)name, vendor, NULL, &size, g_data) == EFI_NOT_FOUND;
}

// The memory the program took: every block has the address of the one before it and, unless it is one of the pool, how
// many pages it has.
typedef struct TAKEN_BLOCK TAKEN_BLOCK;

struct TAKEN_BLOCK
{
    TAKEN_BLOCK* Last;
    UINTN Pages;
};

static TAKEN_BLOCK* g_taken;

static VOID keep_block(VOID* memory, UINTN pages)
{
    TAKEN_BLOCK* block = (TAKEN_BLOCK*)memory;
    block->Last = g_taken;
    block->Pages = pages;
    g_taken = block;
}

static VOID take_all_pages(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    for (UINTN pages = 0x100000; pages != 0; pages /= 2)
    {
        EFI_PHYSICAL_ADDRESS address = 0;

        while (boot->AllocatePages(AllocateAnyPages, EfiLoaderData, pages, &address) == EFI_SUCCESS)
        {
            keep_block((VOID*)(UINTN)address, pages);
        }
    }
}

// Once there are no pages any more: what the pool has of a type of memory are pieces of the ones it took before.
static VOID take_pool(UINT32 type)
{
    for (UINTN size = 0x1000; size >= sizeof(TAKEN_BLOCK); size -= sizeof(TAKEN_BLOCK))
    {
        VOID* memory = NULL;

        while (g_system->BootServices->AllocatePool(type, size, &memory) == EFI_SUCCESS)
        {
            keep_block(memory, 0);
        }
    }
}

// Leaves pages for a small image and what the pool has for the protocols of one, and nothing of the memory the table of
// the images that were not started is in.
static BOOLEAN take_memory_for_records(void)
{
    enum
    {
        ImagePages = 16,
    };

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS room = 0;

    if (boot->AllocatePages(AllocateAnyPages, EfiLoaderData, ImagePages, &room) != EFI_SUCCESS)
    {
        return FALSE;
    }

    take_all_pages();
    take_pool(EfiRuntimeServicesData);

    return g_taken != NULL && boot->FreePages(room, ImagePages) == EFI_SUCCESS;
}

static BOOLEAN give_memory_back(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    BOOLEAN right = g_taken != NULL;

    while (g_taken != NULL)
    {
        TAKEN_BLOCK* block = g_taken;
        g_taken = block->Last;

        const EFI_STATUS status = block->Pages != 0 ? boot->FreePages((EFI_PHYSICAL_ADDRESS)(UINTN)block, block->Pages)
                                                    : boot->FreePool(block);

        right = right && status == EFI_SUCCESS;
    }

    return right;
}

static VOID check_setup_mode(void)
{
    check(
        is(L"SetupMode", 1) && is(L"AuditMode", 0) && is(L"DeployedMode", 0) && is(L"SecureBoot", 0)
            && is(L"VendorKeys", 0),
        L"a machine without a platform key is in setup mode, and secure boot is off"
    );

    check(
        is_missing(L"PK", &g_global_variable) && is_missing(L"KEK", &g_global_variable)
            && is_missing(L"db", &g_security_database) && is_missing(L"dbx", &g_security_database),
        L"it has no keys and no databases"
    );

    UINTN size = sizeof(g_data);
    BOOLEAN has_sha256 = FALSE;
    BOOLEAN has_x509 = FALSE;

    const EFI_STATUS status = g_system->RuntimeServices->GetVariable(
        L"SignatureSupport", &g_global_variable, NULL, &size, g_data
    );

    for (UINTN i = 0; status == EFI_SUCCESS && i + sizeof(EFI_GUID) <= size; i += sizeof(EFI_GUID))
    {
        has_sha256 = has_sha256 || same_bytes(g_data + i, &g_certificate_sha256, sizeof(EFI_GUID));
        has_x509 = has_x509 || same_bytes(g_data + i, &g_certificate_x509, sizeof(EFI_GUID));
    }

    check(
        size % sizeof(EFI_GUID) == 0 && has_sha256 && has_x509,
        L"SignatureSupport lists digests of SHA-256 and certificates"
    );
}

static VOID check_attributes(void)
{
    static const UINT8 value[] = {1, 2, 3};
    static const UINT8 twice[] = {1, 2, 3, 1, 2, 3};
    static const CHAR16 name[] = L"ArcticSecureBootTest";

    check(
        set(name, &g_own_vendor, EFI_VARIABLE_RUNTIME_ACCESS, sizeof(value), value) == EFI_INVALID_PARAMETER
            && set(name, &g_own_vendor, EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_RUNTIME_ACCESS, sizeof(value), value)
                == EFI_INVALID_PARAMETER,
        L"a variable of the runtime is one of the boot services too"
    );

    check(
        set(name, &g_own_vendor, EFI_VARIABLE_NON_VOLATILE, sizeof(value), value) == EFI_INVALID_PARAMETER
            && set(name, &g_own_vendor, ACCESS | 0x100, sizeof(value), value) == EFI_INVALID_PARAMETER,
        L"a variable without access and one with a reserved attribute are refused"
    );

    check(
        set(name, &g_own_vendor, ACCESS | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS, sizeof(value), value)
            == EFI_UNSUPPORTED,
        L"the authentication by a counter is not supported"
    );

    check(
        set(name,
            &g_own_vendor,
            ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE | EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS,
            sizeof(value),
            value)
            == EFI_INVALID_PARAMETER,
        L"a variable has one kind of authentication"
    );

    check(
        set(L"", &g_own_vendor, ACCESS, sizeof(value), value) == EFI_INVALID_PARAMETER
            && set(name, &g_own_vendor, ACCESS, sizeof(value), NULL) == EFI_INVALID_PARAMETER
            && set(name, &g_own_vendor, ACCESS, ~(UINTN)0, value) == EFI_INVALID_PARAMETER,
        L"no name, no data and too many data are refused"
    );

    check(
        set(L"ArcticNoSuchVariable", &g_global_variable, ACCESS, sizeof(value), value) == EFI_INVALID_PARAMETER
            && set(L"dba", &g_security_database, KEY_ATTRIBUTES, sizeof(value), value) == EFI_INVALID_PARAMETER,
        L"the specification's identifiers take the specification's variables alone"
    );

    check(
        set(name, &g_own_vendor, ACCESS, sizeof(value), value) == EFI_SUCCESS
            && set(name, &g_own_vendor, ACCESS | EFI_VARIABLE_NON_VOLATILE, sizeof(value), value)
                == EFI_INVALID_PARAMETER
            && set(name, &g_own_vendor, EFI_VARIABLE_BOOTSERVICE_ACCESS, sizeof(value), value) == EFI_INVALID_PARAMETER
            && has(name, &g_own_vendor, ACCESS, value, sizeof(value)),
        L"a variable keeps its attributes"
    );

    check(
        set(name, &g_own_vendor, ACCESS | EFI_VARIABLE_APPEND_WRITE, sizeof(value), value) == EFI_SUCCESS
            && has(name, &g_own_vendor, ACCESS, twice, sizeof(twice))
            && set(name, &g_own_vendor, ACCESS | EFI_VARIABLE_APPEND_WRITE, 0, NULL) == EFI_SUCCESS
            && has(name, &g_own_vendor, ACCESS, twice, sizeof(twice)),
        L"an append puts data behind the variable's, and none change nothing"
    );

    check(
        set(name, &g_own_vendor, 0, 0, NULL) == EFI_SUCCESS && is_missing(name, &g_own_vendor)
            && set(name, &g_own_vendor, 0, 0, NULL) == EFI_NOT_FOUND
            && set(name, &g_own_vendor, ACCESS, 0, NULL) == EFI_NOT_FOUND,
        L"a variable written without attributes is deleted, once"
    );

    static const CHAR16* read_only[] = {
        L"SetupMode",
        L"SecureBoot",
        L"SignatureSupport",
        L"VendorKeys",
        L"PKDefault",
        L"dbxDefault",
    };

    BOOLEAN refused = TRUE;

    for (UINTN i = 0; i < sizeof(read_only) / sizeof(read_only[0]); ++i)
    {
        refused = refused && set(read_only[i], &g_global_variable, ACCESS, 1, value) == EFI_WRITE_PROTECTED;
    }

    check(
        refused && set(L"SetupMode", &g_global_variable, 0, 0, NULL) == EFI_WRITE_PROTECTED && is(L"SetupMode", 1),
        L"what the firmware says of itself is read-only"
    );

    const UINT32 record = EFI_VARIABLE_NON_VOLATILE | ACCESS | EFI_VARIABLE_HARDWARE_ERROR_RECORD;

    check(
        set(name, &g_own_vendor, record, sizeof(value), value) == EFI_INVALID_PARAMETER
            && set(L"HwErrRec0001", &g_hardware_error, EFI_VARIABLE_NON_VOLATILE | ACCESS, sizeof(value), value)
                == EFI_INVALID_PARAMETER
            && set(L"HwErrRec0001", &g_hardware_error, record, sizeof(value), value) == EFI_SUCCESS
            && set(L"HwErrRec0001", &g_hardware_error, record, 0, NULL) == EFI_SUCCESS,
        L"a record of a hardware error has its own name and its own attributes"
    );

    EFI_QUERY_VARIABLE_INFO query = (EFI_QUERY_VARIABLE_INFO)g_system->RuntimeServices->QueryVariableInfo;
    UINT64 maximum = 0;
    UINT64 before = 0;
    UINT64 after = 0;
    UINT64 largest = 0;

    check(
        query(0, &maximum, &before, &largest) == EFI_INVALID_PARAMETER
            && query(EFI_VARIABLE_RUNTIME_ACCESS, &maximum, &before, &largest) == EFI_INVALID_PARAMETER
            && query(ACCESS, NULL, &before, &largest) == EFI_INVALID_PARAMETER,
        L"QueryVariableInfo refuses attributes no variable has"
    );

    check(
        query(ACCESS, &maximum, &before, &largest) == EFI_SUCCESS && before <= maximum && largest <= maximum
            && set(name, &g_own_vendor, ACCESS, sizeof(value), value) == EFI_SUCCESS
            && query(ACCESS, &maximum, &after, &largest) == EFI_SUCCESS
            && after + sizeof(value) + sizeof(name) <= before && set(name, &g_own_vendor, 0, 0, NULL) == EFI_SUCCESS
            && query(ACCESS, &maximum, &after, &largest) == EFI_SUCCESS && after == before,
        L"QueryVariableInfo counts what a variable takes"
    );
}

static VOID fill_descriptor(AUTHENTICATION_2* descriptor)
{
    static const EFI_TIME time = {.Year = 2026, .Month = 3, .Day = 1};
    descriptor->TimeStamp = time;
    descriptor->Length = sizeof(AUTHENTICATION_2) - sizeof(EFI_TIME);
    descriptor->Revision = 0x0200;
    descriptor->CertificateType = 0x0EF1;
    descriptor->CertType = g_signed_data;
}

static VOID fill_update(DIGEST_UPDATE* update, UINT8 digest)
{
    fill_descriptor(&update->Descriptor);

    update->SignatureType = g_certificate_sha256;
    update->SignatureListSize = sizeof(DIGEST_UPDATE) - sizeof(AUTHENTICATION_2);
    update->SignatureHeaderSize = 0;
    update->SignatureSize = sizeof(EFI_GUID) + sizeof(update->Digest);
    update->SignatureOwner = g_own_vendor;

    g_system->BootServices->SetMem(update->Digest, sizeof(update->Digest), digest);
}

static EFI_STATUS write_database(const DIGEST_UPDATE* update, UINT32 attributes)
{
    return set(L"db", &g_security_database, attributes, sizeof(DIGEST_UPDATE), update);
}

static VOID check_databases(void)
{
    static DIGEST_UPDATE update;
    static DIGEST_UPDATE other;
    const UINTN list_size = sizeof(DIGEST_UPDATE) - sizeof(AUTHENTICATION_2);
    const UINT32 append = KEY_ATTRIBUTES | EFI_VARIABLE_APPEND_WRITE;

    fill_update(&update, 0x11);

    check(
        write_database(&update, ACCESS | EFI_VARIABLE_NON_VOLATILE) == EFI_INVALID_PARAMETER
            && write_database(&update, ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE) == EFI_INVALID_PARAMETER
            && write_database(
                   &update,
                   KEY_ATTRIBUTES & ~EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE
                       | EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS
               ) == EFI_INVALID_PARAMETER,
        L"a database has the attributes the specification gives it"
    );

    check(
        set(L"db", &g_security_database, KEY_ATTRIBUTES, 0, NULL) == EFI_SECURITY_VIOLATION
            && set(L"db", &g_security_database, KEY_ATTRIBUTES, sizeof(AUTHENTICATION_2) - 1, &update)
                == EFI_SECURITY_VIOLATION,
        L"data without a whole descriptor in front are refused"
    );

    update.Descriptor.Length = sizeof(DIGEST_UPDATE);
    check(write_database(&update, KEY_ATTRIBUTES) == EFI_SECURITY_VIOLATION, L"and a descriptor longer than the data");
    fill_update(&update, 0x11);
    update.Descriptor.TimeStamp.Nanosecond = 1;
    check(write_database(&update, KEY_ATTRIBUTES) == EFI_SECURITY_VIOLATION, L"and a time stamp with nanoseconds");
    fill_update(&update, 0x11);
    update.Descriptor.TimeStamp.TimeZone = 60;
    check(write_database(&update, KEY_ATTRIBUTES) == EFI_SECURITY_VIOLATION, L"and one of another time zone");
    fill_update(&update, 0x11);
    update.SignatureListSize += 1;

    check(
        write_database(&update, KEY_ATTRIBUTES) == EFI_INVALID_PARAMETER, L"a list longer than the data is no database"
    );

    fill_update(&update, 0x11);
    update.SignatureType = g_certificate_x509;
    check(write_database(&update, KEY_ATTRIBUTES) == EFI_INVALID_PARAMETER, L"nor is a certificate that is none");
    update.SignatureType = g_own_vendor;
    check(write_database(&update, KEY_ATTRIBUTES) == EFI_INVALID_PARAMETER, L"nor a type nobody knows");

    fill_update(&update, 0x11);

    const VOID* list = (const UINT8*)&update + sizeof(AUTHENTICATION_2);

    check(
        write_database(&update, KEY_ATTRIBUTES) == EFI_SUCCESS
            && has(L"db", &g_security_database, KEY_ATTRIBUTES, list, list_size),
        L"in setup mode a database is written without a signature, and read without the descriptor"
    );

    check(
        write_database(&update, append) == EFI_SUCCESS
            && has(L"db", &g_security_database, KEY_ATTRIBUTES, list, list_size),
        L"an append of what is there changes nothing"
    );

    fill_update(&other, 0x22);

    UINTN size = 0;

    check(
        write_database(&other, append) == EFI_SUCCESS
            && g_system->RuntimeServices->GetVariable(L"db", &g_security_database, NULL, &size, NULL)
                == EFI_BUFFER_TOO_SMALL
            && size == 2 * list_size,
        L"and one of something new adds it"
    );

    check(
        set(L"PK", &g_global_variable, KEY_ATTRIBUTES, sizeof(update), &update) == EFI_INVALID_PARAMETER
            && is(L"SetupMode", 1),
        L"a digest is no platform key"
    );

    check(
        set(L"db", &g_security_database, 0, 0, NULL) == EFI_INVALID_PARAMETER
            && set(L"db", &g_security_database, KEY_ATTRIBUTES, sizeof(AUTHENTICATION_2), &update) == EFI_SUCCESS
            && is_missing(L"db", &g_security_database)
            && set(L"db", &g_security_database, KEY_ATTRIBUTES, sizeof(AUTHENTICATION_2), &update) == EFI_NOT_FOUND,
        L"a descriptor with nothing behind it deletes the database, once"
    );
}

static VOID check_private_variables(void)
{
    static const CHAR16 name[] = L"ArcticSignedVariable";
    static DIGEST_UPDATE update;

    fill_update(&update, 0x33);

    const UINT32 attributes = ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE;

    check(
        set(name, &g_own_vendor, attributes, sizeof(update), &update) == EFI_SECURITY_VIOLATION
            && is_missing(name, &g_own_vendor),
        L"a variable of the program's own has to be signed in setup mode too"
    );

    update.Descriptor.CertType = g_own_vendor;

    check(
        set(name, &g_own_vendor, attributes, sizeof(update), &update) == EFI_SECURITY_VIOLATION,
        L"and by a signature of the type the specification has"
    );

    static AUTHENTICATION_3 enhanced;
    enhanced.Version = 1;
    enhanced.Type = 2;
    enhanced.MetadataSize = sizeof(enhanced);
    enhanced.NonceSize = sizeof(enhanced.Nonce);
    enhanced.Length = 24;
    enhanced.Revision = 0x0200;
    enhanced.CertificateType = 0x0EF1;
    enhanced.CertType = g_signed_data;

    const UINT32 with_nonce = ACCESS | EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS;

    check(
        set(name, &g_own_vendor, with_nonce, sizeof(enhanced), &enhanced) == EFI_UNSUPPORTED,
        L"the firmware has no nonce of its own to give"
    );

    enhanced.Nonce[0] = 1;

    check(
        set(name, &g_own_vendor, with_nonce, sizeof(enhanced), &enhanced) == EFI_SECURITY_VIOLATION,
        L"with a nonce the signature is missed"
    );

    enhanced.Version = 2;

    check(
        set(name, &g_own_vendor, with_nonce, sizeof(enhanced), &enhanced) == EFI_SECURITY_VIOLATION,
        L"a descriptor of another version is refused"
    );

    enhanced.Version = 1;
    enhanced.NonceSize = 0;

    check(
        set(name, &g_own_vendor, with_nonce, sizeof(enhanced), &enhanced) == EFI_INVALID_PARAMETER,
        L"a nonce has a size"
    );
}

// The digest of a message whose parts are given to the protocol one after the other.
static BOOLEAN hash_parts(
    EFI_HASH2_PROTOCOL* hash,
    const EFI_GUID* algorithm,
    const UINT8* message,
    UINTN size,
    UINTN part,
    UINT8* digest
)
{
    if (((EFI_HASH2_HASH_INIT)hash->HashInit)(hash, algorithm) != EFI_SUCCESS)
    {
        return FALSE;
    }

    for (UINTN at = 0; at < size; at += part)
    {
        if (((EFI_HASH2_HASH_UPDATE)hash->HashUpdate)(hash, message + at, part < size - at ? part : size - at)
            != EFI_SUCCESS)
        {
            return FALSE;
        }
    }

    return ((EFI_HASH2_HASH_FINAL)hash->HashFinal)(hash, digest) == EFI_SUCCESS;
}

static VOID check_long_messages(EFI_HASH2_PROTOCOL* hash, const EFI_GUID* sha256)
{
    // The digest of a million times the letter a (FIPS 180-2, B.3).
    static const UINT8 expected[] = {0xCD, 0xC7, 0x6E, 0x5C, 0x99, 0x14, 0xFB, 0x92, 0x81, 0xA1, 0xC7,
                                     0xE2, 0x84, 0xD7, 0x3E, 0x67, 0xF1, 0x80, 0x9A, 0x48, 0xA4, 0x97,
                                     0x20, 0x0E, 0x04, 0x6D, 0x39, 0xCC, 0xC7, 0x11, 0x2C, 0xD0};

    static UINT8 whole[32];
    static UINT8 parts[32];
    const UINTN size = 1000000;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    UINT8* message = NULL;

    if (boot->AllocatePool(EfiLoaderData, size, (VOID**)&message) != EFI_SUCCESS)
    {
        check(FALSE, L"there is memory for a long message");
        return;
    }

    boot->SetMem(message, size, 'a');

    check(
        ((EFI_HASH2_HASH)hash->Hash)(hash, sha256, message, size, whole) == EFI_SUCCESS
            && same_bytes(whole, expected, sizeof(expected)) && hash_parts(hash, sha256, message, size, size / 2, parts)
            && same_bytes(parts, expected, sizeof(expected)),
        L"and that of a million letters, at once and in halves"
    );

    for (UINTN i = 0; i < size; ++i)
    {
        message[i] = (UINT8)(i ^ (i >> 8) ^ (i >> 16));
    }

    check(
        ((EFI_HASH2_HASH)hash->Hash)(hash, sha256, message, size, whole) == EFI_SUCCESS
            && hash_parts(hash, sha256, message, size, 1021, parts) && same_bytes(whole, parts, sizeof(whole)),
        L"and that of a long message whose every part is another, at once and in small parts"
    );

    boot->FreePool(message);
}

static const struct
{
    EFI_GUID algorithm;
    UINTN size;

    // The first eight bytes of the digest of "abc" (FIPS 180-4, and RFC 1321 for MD5).
    UINT8 start[8];
} g_digests[] = {
    {
        {0x0AF7C79C, 0x65B5, 0x4319, {0xB0, 0xAE, 0x44, 0xEC, 0x48, 0x4E, 0x4A, 0xD7}},
        16,
        {0x90, 0x01, 0x50, 0x98, 0x3C, 0xD2, 0x4F, 0xB0},
    },
    {
        {0x2AE9D80F, 0x3FB2, 0x4095, {0xB7, 0xB1, 0xE9, 0x31, 0x57, 0xB9, 0x46, 0xB6}},
        20,
        {0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A},
    },
    {
        {0x8DF01A06, 0x9BD5, 0x4BF7, {0xB0, 0x21, 0xDB, 0x4F, 0xD9, 0xCC, 0xF4, 0x5B}},
        28,
        {0x23, 0x09, 0x7D, 0x22, 0x34, 0x05, 0xD8, 0x22},
    },
    {
        {0x51AA59DE, 0xFDF2, 0x4EA3, {0xBC, 0x63, 0x87, 0x5F, 0xB7, 0x84, 0x2E, 0xE9}},
        32,
        {0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA},
    },
    {
        {0xEFA96432, 0xDE33, 0x4DD2, {0xAE, 0xE6, 0x32, 0x8C, 0x33, 0xDF, 0x77, 0x7A}},
        48,
        {0xCB, 0x00, 0x75, 0x3F, 0x45, 0xA3, 0x5E, 0x8B},
    },
    {
        {0xCAA4381E, 0x750C, 0x4770, {0xB8, 0x70, 0x7A, 0x23, 0xB4, 0xE4, 0x21, 0x30}},
        64,
        {0xDD, 0xAF, 0x35, 0xA1, 0x93, 0x61, 0x7A, 0xBA},
    },
};

static VOID check_digests(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_SERVICE_BINDING_PROTOCOL* binding = NULL;
    EFI_HANDLE child = NULL;
    EFI_HASH2_PROTOCOL* hash = NULL;

    check(
        boot->LocateProtocol(&g_hash2_binding, NULL, (VOID**)&binding) == EFI_SUCCESS
            && binding->CreateChild(binding, NULL) == EFI_INVALID_PARAMETER
            && binding->CreateChild(binding, &child) == EFI_SUCCESS && child != NULL
            && boot->HandleProtocol(child, &g_hash2, (VOID**)&hash) == EFI_SUCCESS,
        L"the hash protocol is made for whom asks for it"
    );

    if (hash == NULL)
    {
        return;
    }

    BOOLEAN right = TRUE;
    BOOLEAN same = TRUE;

    for (UINTN i = 0; i < sizeof(g_digests) / sizeof(g_digests[0]); ++i)
    {
        static UINT8 whole[64];
        static UINT8 parts[64];
        UINTN size = 0;

        right = right
            && ((EFI_HASH2_GET_HASH_SIZE)hash->GetHashSize)(hash, &g_digests[i].algorithm, &size) == EFI_SUCCESS
            && size == g_digests[i].size
            && ((EFI_HASH2_HASH)hash->Hash)(hash, &g_digests[i].algorithm, "abc", 3, whole) == EFI_SUCCESS
            && same_bytes(whole, g_digests[i].start, sizeof(g_digests[i].start));

        same = same && ((EFI_HASH2_HASH_INIT)hash->HashInit)(hash, &g_digests[i].algorithm) == EFI_SUCCESS
            && ((EFI_HASH2_HASH_UPDATE)hash->HashUpdate)(hash, "a", 1) == EFI_SUCCESS
            && ((EFI_HASH2_HASH_UPDATE)hash->HashUpdate)(hash, "bc", 2) == EFI_SUCCESS
            && ((EFI_HASH2_HASH_FINAL)hash->HashFinal)(hash, parts) == EFI_SUCCESS
            && same_bytes(whole, parts, g_digests[i].size);
    }

    check(right, L"it computes the digests the standards give for \"abc\"");
    check(same, L"and the same ones from parts");
    check_long_messages(hash, &g_digests[3].algorithm);

    UINTN size = 0;

    check(
        ((EFI_HASH2_GET_HASH_SIZE)hash->GetHashSize)(hash, &g_own_vendor, &size) == EFI_UNSUPPORTED
            && ((EFI_HASH2_GET_HASH_SIZE)hash->GetHashSize)(hash, &g_digests[0].algorithm, NULL)
                == EFI_INVALID_PARAMETER
            && ((EFI_HASH2_HASH_UPDATE)hash->HashUpdate)(hash, "abc", 3) == EFI_NOT_READY
            && ((EFI_HASH2_HASH_INIT)hash->HashInit)(hash, &g_digests[0].algorithm) == EFI_SUCCESS
            && ((EFI_HASH2_HASH_INIT)hash->HashInit)(hash, &g_digests[0].algorithm) == EFI_ALREADY_STARTED
            && ((EFI_HASH2_HASH_FINAL)hash->HashFinal)(hash, g_data) == EFI_NOT_READY,
        L"a digest is begun once, fed and then ended"
    );

    check(
        binding->DestroyChild(binding, NULL) == EFI_INVALID_PARAMETER
            && binding->DestroyChild(binding, child) == EFI_SUCCESS
            && binding->DestroyChild(binding, child) == EFI_UNSUPPORTED,
        L"and the protocol goes when it is no longer wanted"
    );
}

static VOID pause(void)
{
    for (volatile UINTN i = 0; i < 1000; ++i)
    {
    }
}

typedef struct
{
    EFI_SERVICE_BINDING_PROTOCOL* binding;
    EFI_HANDLE child;
    EFI_HASH2_PROTOCOL* hash;
} BEGUN_DIGEST;

enum
{
    Sha256 = 3,
};

// The digest of "ab", and of what is still to come.
static BOOLEAN begin_digest(BEGUN_DIGEST* begun)
{
    begun->child = NULL;

    return g_system->BootServices->LocateProtocol(&g_hash2_binding, NULL, (VOID**)&begun->binding) == EFI_SUCCESS
        && begun->binding->CreateChild(begun->binding, &begun->child) == EFI_SUCCESS
        && g_system->BootServices->HandleProtocol(begun->child, &g_hash2, (VOID**)&begun->hash) == EFI_SUCCESS
        && ((EFI_HASH2_HASH_INIT)begun->hash->HashInit)(begun->hash, &g_digests[Sha256].algorithm) == EFI_SUCCESS
        && ((EFI_HASH2_HASH_UPDATE)begun->hash->HashUpdate)(begun->hash, "ab", 2) == EFI_SUCCESS;
}

static BOOLEAN pause_in_a_digest(void)
{
    BEGUN_DIGEST begun;
    static UINT8 digest[32];

    if (!begin_digest(&begun))
    {
        return FALSE;
    }

    pause();

    return ((EFI_HASH2_HASH_UPDATE)begun.hash->HashUpdate)(begun.hash, "c", 1) == EFI_SUCCESS
        && ((EFI_HASH2_HASH_FINAL)begun.hash->HashFinal)(begun.hash, digest) == EFI_SUCCESS
        && same_bytes(digest, g_digests[Sha256].start, sizeof(g_digests[Sha256].start))
        && begun.binding->DestroyChild(begun.binding, begun.child) == EFI_SUCCESS;
}

static VOID check_exhausted_memory(void)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_SERVICE_BINDING_PROTOCOL* binding = NULL;
    EFI_HANDLE child = NULL;
    VOID* room = NULL;
    const UINTN tables = g_system->NumberOfTableEntries;

    const BOOLEAN ready = boot->LocateProtocol(&g_hash2_binding, NULL, (VOID**)&binding) == EFI_SUCCESS
        && boot->AllocatePool(EfiBootServicesData, sizeof(EFI_HASH2_PROTOCOL), &room) == EFI_SUCCESS;

    if (!ready)
    {
        check(FALSE, L"the hash protocols can be asked for");
        return;
    }

    take_all_pages();
    take_pool(EfiBootServicesData);
    take_pool(EfiRuntimeServicesData);

    const EFI_STATUS without_any = binding->CreateChild(binding, &child);
    const EFI_STATUS without_handle = boot->InstallProtocolInterface(&child, &g_own_vendor, 0, NULL);
    const EFI_STATUS without_table = boot->InstallConfigurationTable(&g_own_vendor, g_data);

    // There is memory for the protocol now, and none for its handle.
    boot->FreePool(room);

    const EFI_STATUS with_protocol = binding->CreateChild(binding, &child);

    const BOOLEAN is_given_back = boot->AllocatePool(EfiBootServicesData, sizeof(EFI_HASH2_PROTOCOL), &room)
        == EFI_SUCCESS;

    const BOOLEAN right = give_memory_back();

    boot->FreePool(room);

    check(
        without_any == EFI_OUT_OF_RESOURCES && with_protocol == EFI_OUT_OF_RESOURCES && is_given_back && child == NULL,
        L"without memory there is no hash protocol, and nothing is kept of it"
    );

    check(
        without_handle == EFI_OUT_OF_RESOURCES && without_table == EFI_OUT_OF_RESOURCES
            && g_system->NumberOfTableEntries == tables,
        L"and no handle, and no configuration table more"
    );

    check(
        right && binding->CreateChild(binding, &child) == EFI_SUCCESS
            && binding->DestroyChild(binding, child) == EFI_SUCCESS,
        L"with memory there is one again"
    );
}

static VOID check_many_lists(EFI_PKCS7_VERIFY_PROTOCOL* verify, UINT8* garbage, UINTN garbage_size)
{
    static VOID* lists[33];
    const UINT32 header_size = 28;
    const UINT32 size = header_size + 0x100000;
    UINT8* list = NULL;
    BOOLEAN refused = g_system->BootServices->AllocatePool(EfiLoaderData, size, (VOID**)&list) == EFI_SUCCESS;

    if (refused)
    {
        g_system->BootServices->SetMem(list, size, 0);
        *(UINT32*)(list + 16) = size;
        *(UINT32*)(list + 24) = sizeof(EFI_GUID);

        for (UINTN i = 0; i + 1 < sizeof(lists) / sizeof(lists[0]); ++i)
        {
            lists[i] = list;
        }

        UINTN content_size = 0;

        refused = verify->VerifyBuffer(verify, garbage, garbage_size, g_data, 1, lists, NULL, NULL, NULL, &content_size)
            == EFI_ABORTED;

        lists[1] = NULL;

        refused = refused
            && verify->VerifyBuffer(verify, garbage, garbage_size, g_data, 1, lists, NULL, NULL, NULL, &content_size)
                == EFI_UNSUPPORTED;

        g_system->BootServices->FreePool(list);
    }

    check(refused, L"it takes a list of a megabyte, and not thirty-two of them");
}

static VOID check_signature_protocol(void)
{
    static UINT8 garbage[64] = {0x30, 0x3E, 0x06};
    static VOID* no_lists[] = {NULL};
    static UINT8 broken_list[28] = {0};
    static VOID* broken_lists[] = {broken_list, NULL};
    EFI_PKCS7_VERIFY_PROTOCOL* verify = NULL;

    check(
        g_system->BootServices->LocateProtocol(&g_pkcs7_verify, NULL, (VOID**)&verify) == EFI_SUCCESS,
        L"the firmware verifies signatures for programs"
    );

    if (verify == NULL)
    {
        return;
    }

    UINTN size = 0;

    check(
        verify->VerifyBuffer(verify, NULL, 0, NULL, 0, no_lists, NULL, NULL, NULL, &size) == EFI_INVALID_PARAMETER
            && verify->VerifyBuffer(verify, garbage, sizeof(garbage), NULL, 0, NULL, NULL, NULL, NULL, &size)
                == EFI_INVALID_PARAMETER
            && verify->VerifyBuffer(verify, garbage, sizeof(garbage), NULL, 0, no_lists, NULL, NULL, g_data, NULL)
                == EFI_INVALID_PARAMETER
            && verify->VerifySignature(verify, garbage, sizeof(garbage), NULL, 0, no_lists, NULL, NULL)
                == EFI_INVALID_PARAMETER,
        L"it wants a signature, what was signed and the certificates to trust"
    );

    check(
        verify->VerifyBuffer(verify, garbage, sizeof(garbage), g_data, 1, no_lists, NULL, NULL, NULL, &size)
                == EFI_UNSUPPORTED
            && verify->VerifyBuffer(verify, garbage, sizeof(garbage), g_data, 1, broken_lists, NULL, NULL, NULL, &size)
                == EFI_ABORTED,
        L"and tells what is no signature and what is no list of certificates"
    );

    check_many_lists(verify, garbage, sizeof(garbage));
}

static EFI_STATUS g_answer;
static UINTN g_asked;

static EFI_STATUS EFIAPI answer_for_all(
    const EFI_SECURITY2_ARCH_PROTOCOL* This,
    const EFI_DEVICE_PATH_PROTOCOL* File,
    VOID* FileBuffer,
    UINTN FileSize,
    BOOLEAN BootPolicy
)
{
    (VOID) This;
    (VOID) BootPolicy;

    g_asked += File != NULL && FileBuffer != NULL && FileSize > 2 && ((UINT8*)FileBuffer)[0] == 'M'
        && ((UINT8*)FileBuffer)[1] == 'Z';

    return g_answer;
}

static VOID check_security_protocol(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static CHAR16 text[260];
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_DEVICE_PATH_PROTOCOL* path = path_of_neighbour(loaded, L"efi-test-child.efi", text);
    EFI_SECURITY2_ARCH_PROTOCOL* security = NULL;

    check(
        boot->LocateProtocol(&g_security2, NULL, (VOID**)&security) == EFI_SUCCESS
            && security->FileAuthentication(security, path, g_data, sizeof(g_data), FALSE) == EFI_SUCCESS,
        L"without keys the firmware's security protocol lets everything in"
    );

    if (security == NULL)
    {
        return;
    }

    const EFI_SECURITY2_FILE_AUTHENTICATION own = security->FileAuthentication;

    security->FileAuthentication = answer_for_all;

    EFI_HANDLE child = image;

    g_answer = EFI_ACCESS_DENIED;

    check(
        boot->LoadImage(FALSE, image, path, NULL, 0, &child) == EFI_ACCESS_DENIED && g_asked == 1 && child == NULL,
        L"LoadImage asks whoever stands in the protocol, with the whole file, and loads nothing that is denied"
    );

    g_answer = EFI_SECURITY_VIOLATION;

    check(
        boot->LoadImage(FALSE, image, path, NULL, 0, &child) == EFI_SECURITY_VIOLATION && g_asked == 2 && child != NULL
            && boot->StartImage(child, NULL, NULL) == EFI_SECURITY_VIOLATION,
        L"an image that violates the policy is loaded and does not start"
    );

    g_answer = EFI_SUCCESS;

    check(
        boot->LoadImage(FALSE, image, path, NULL, 0, &child) == EFI_SUCCESS && g_asked == 3
            && boot->StartImage(child, NULL, NULL) == 0x51,
        L"and one that is let in starts"
    );

    g_answer = EFI_WARN_STALE_DATA;

    check(
        boot->LoadImage(FALSE, image, path, NULL, 0, &child) == EFI_SUCCESS && g_asked == 4
            && boot->StartImage(child, NULL, NULL) == 0x51,
        L"as does one that is let in with a warning"
    );

    security->FileAuthentication = own;
}

typedef struct
{
    UINT64 count;
    const UINT8* last;
    UINT32 action;
    const CHAR16* name;
    const UINT8* signatures;
    UINTN signatures_size;
} IMAGE_RECORDS;

static IMAGE_RECORDS read_image_records(void)
{
    IMAGE_RECORDS records = {0};
    const EFI_CONFIGURATION_TABLE* tables = (const EFI_CONFIGURATION_TABLE*)g_system->ConfigurationTable;

    for (UINTN i = 0; i < g_system->NumberOfTableEntries; ++i)
    {
        if (!same_bytes(&tables[i].VendorGuid, &g_security_database, sizeof(EFI_GUID)))
        {
            continue;
        }

        const UINT8* table = (const UINT8*)tables[i].VendorTable;
        records.count = *(const UINT64*)table;

        const UINT8* at = table + 8;

        for (UINT64 k = 0; k < records.count; ++k)
        {
            records.last = at;
            at += *(const UINT32*)(at + 4);
        }

        if (records.count != 0)
        {
            records.action = *(const UINT32*)records.last;
            records.name = (const CHAR16*)(records.last + 8);

            const UINT8* node = records.last + 8 + (text_length(records.name) + 1) * sizeof(CHAR16);

            while (node[0] != 0x7F)
            {
                node += (UINTN)node[2] | ((UINTN)node[3] << 8);
            }

            records.signatures = node + 4;
            records.signatures_size = (UINTN)(at - records.signatures);
        }
    }

    return records;
}

static BOOLEAN ends_with(const CHAR16* text, const CHAR16* end)
{
    const UINTN size = text_length(text);
    const UINTN end_size = text_length(end);

    return size >= end_size && same_bytes(text + size - end_size, end, end_size * sizeof(CHAR16));
}

static VOID check_audit_mode(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static const UINT8 one = 1;
    static const UINT8 two = 2;

    check(
        set(L"DeployedMode", &g_global_variable, ACCESS, 1, &one) == EFI_WRITE_PROTECTED
            && set(L"AuditMode", &g_global_variable, ACCESS, 1, &two) == EFI_INVALID_PARAMETER
            && set(L"AuditMode", &g_global_variable, ACCESS | EFI_VARIABLE_NON_VOLATILE, 1, &one)
                == EFI_INVALID_PARAMETER,
        L"setup mode does not lead to deployed mode, and AuditMode is 0 or 1"
    );

    check(
        set(L"AuditMode", &g_global_variable, ACCESS, 1, &one) == EFI_SUCCESS && is(L"AuditMode", 1)
            && is(L"SetupMode", 1) && is(L"DeployedMode", 0) && is(L"SecureBoot", 0),
        L"AuditMode takes the machine into audit mode"
    );

    check(
        set(L"AuditMode", &g_global_variable, ACCESS, 1, &one) == EFI_WRITE_PROTECTED
            && set(L"DeployedMode", &g_global_variable, ACCESS, 1, &one) == EFI_WRITE_PROTECTED,
        L"which nothing but a platform key leads out of"
    );

    static CHAR16 text[260];
    EFI_HANDLE child = NULL;

    const EFI_STATUS status = g_system->BootServices->LoadImage(
        FALSE, image, path_of_neighbour(loaded, L"efi-test-child.efi", text), NULL, 0, &child
    );

    const IMAGE_RECORDS records = read_image_records();

    check(
        status == EFI_SUCCESS && g_system->BootServices->StartImage(child, NULL, NULL) == 0x51,
        L"in audit mode an image nobody signed starts"
    );

    check(
        records.count == 1 && records.action == (EFI_IMAGE_EXECUTION_AUTH_UNTESTED | EFI_IMAGE_EXECUTION_INITIALIZED)
            && ends_with(records.name, L"efi-test-child.efi") && records.signatures_size == 28 + 16 + 32
            && same_bytes(records.signatures, &g_certificate_sha256, sizeof(EFI_GUID)),
        L"and is on record with its digest"
    );
}

static EFI_HANDLE g_loaded;

static BOOLEAN load(
    const STEP* step,
    EFI_HANDLE image,
    EFI_LOADED_IMAGE_PROTOCOL* loaded,
    const CHAR16* name,
    UINT8* data
)
{
    static CHAR16 text[260];

    g_loaded = image;

    const BOOLEAN from_memory = step->What == StepLoadData;

    const EFI_STATUS status = g_system->BootServices->LoadImage(
        FALSE,
        image,
        from_memory ? NULL : path_of_neighbour(loaded, name, text),
        from_memory ? data : NULL,
        from_memory ? step->DataSize : 0,
        &g_loaded
    );

    const BOOLEAN is_loaded = g_loaded != NULL && g_loaded != image;

    return status == step->Expected && is_loaded == (status == EFI_SUCCESS || status == EFI_SECURITY_VIOLATION);
}

// The lists of a database one by one, as the protocol takes them.
static VOID** separate_lists(UINT8* database, UINTN size, VOID** lists)
{
    UINTN count = 0;

    for (UINTN at = 0; at < size; at += *(UINT32*)(database + at + sizeof(EFI_GUID)))
    {
        lists[count++] = database + at;
    }

    lists[count] = NULL;

    return lists;
}

static BOOLEAN verify(const STEP* step, UINT8* data)
{
    static VOID* allowed[16];
    static VOID* revoked[16];
    static VOID* time_stamps[16];
    const VERIFICATION* sizes = (const VERIFICATION*)data;
    UINT8* signed_data = data + sizeof(VERIFICATION);
    UINT8* in = signed_data + sizes->SignedSize;
    UINT8* lists = in + sizes->InSize;

    separate_lists(lists, sizes->AllowedSize, allowed);
    separate_lists(lists + sizes->AllowedSize, sizes->RevokedSize, revoked);
    separate_lists(lists + sizes->AllowedSize + sizes->RevokedSize, sizes->TimeStampSize, time_stamps);

    EFI_PKCS7_VERIFY_PROTOCOL* protocol = NULL;

    if (g_system->BootServices->LocateProtocol(&g_pkcs7_verify, NULL, (VOID**)&protocol) != EFI_SUCCESS)
    {
        return FALSE;
    }

    if (step->Attributes != 0)
    {
        return protocol->VerifySignature(
                   protocol, signed_data, sizes->SignedSize, in, sizes->InSize, allowed, revoked, time_stamps
               )
            == step->Expected;
    }

    UINTN content_size = sizeof(g_data);

    const EFI_STATUS status = protocol->VerifyBuffer(
        protocol,
        signed_data,
        sizes->SignedSize,
        sizes->InSize != 0 ? in : NULL,
        sizes->InSize,
        allowed,
        revoked,
        time_stamps,
        g_data,
        &content_size
    );

    return status == step->Expected
        && (status != EFI_SUCCESS || sizes->InSize == 0
            || (content_size == sizes->InSize && same_bytes(g_data, in, content_size)));
}

static EFI_STATUS leave_boot_services(EFI_HANDLE image)
{
    UINTN size = sizeof(g_data);
    UINTN key = 0;
    UINTN each = 0;
    UINT32 version = 0;

    const EFI_STATUS status = g_system->BootServices->GetMemoryMap(
        &size, (EFI_MEMORY_DESCRIPTOR*)g_data, &key, &each, &version
    );

    return status == EFI_SUCCESS ? g_system->BootServices->ExitBootServices(image, key) : status;
}

static UINTN count_pages(UINT32 type)
{
    UINTN size = sizeof(g_data);
    UINTN key = 0;
    UINTN each = 0;
    UINT32 version = 0;
    UINTN pages = 0;

    if (g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_data, &key, &each, &version)
        == EFI_SUCCESS)
    {
        for (UINTN at = 0; at < size; at += each)
        {
            const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(g_data + at);
            pages += entry->Type == type ? (UINTN)entry->NumberOfPages : 0;
        }
    }

    return pages;
}

static BOOLEAN has_runtime_data_grown_by(UINT32 most)
{
    static UINTN before;
    const UINTN last = before;

    before = count_pages(EfiRuntimeServicesData);

    return before != 0 && before <= last + most;
}

static BOOLEAN do_step(const STEP* step, EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    CHAR16* name = (CHAR16*)(step + 1);
    UINT8* data = (UINT8*)name + step->NameSize + step->TextSize;
    EFI_GUID vendor = step->Vendor;

    switch (step->What)
    {
    case StepSet:
        return set(name, &vendor, step->Attributes, step->DataSize, data) == step->Expected;

    case StepGet: {
        UINTN size = sizeof(g_data);
        UINT32 attributes = 0;
        const EFI_STATUS status = g_system->RuntimeServices->GetVariable(name, &vendor, &attributes, &size, g_data);

        return status == step->Expected
            && (status != EFI_SUCCESS
                || (attributes == step->Attributes && size == step->DataSize && same_bytes(g_data, data, size)));
    }

    case StepLoad:
    case StepLoadData:
        return load(step, image, loaded, name, data);

    case StepStart:
        return g_system->BootServices->StartImage(g_loaded, NULL, NULL) == step->Expected;

    case StepRecord: {
        const IMAGE_RECORDS records = read_image_records();

        return records.count == step->Attributes
            && (records.count == 0
                || (records.action == step->Expected && ends_with(records.name, name)
                    && records.signatures_size == step->DataSize
                    && same_bytes(records.signatures, data, step->DataSize)));
    }

    case StepVerify:
        return verify(step, data);

    case StepMemory:
        return step->Attributes != 0 ? take_memory_for_records() : give_memory_back();

    case StepPause:
        if (step->Attributes != 0)
        {
            return pause_in_a_digest();
        }

        pause();

        return TRUE;

    case StepAbandon: {
        BEGUN_DIGEST begun;
        return begin_digest(&begun);
    }

    case StepRuntimeData:
        return has_runtime_data_grown_by(step->Attributes);

    case StepExit:
        return leave_boot_services(image) == step->Expected;

    case StepCount: {
        UINT32 count = 0;
        return g_system->RuntimeServices->GetNextHighMonotonicCount(&count) == EFI_SUCCESS && count == step->Expected;
    }

    default:
        return FALSE;
    }
}

static const UINT8* read_steps(EFI_LOADED_IMAGE_PROTOCOL* loaded, UINTN* size)
{
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* volume = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;

    if (g_system->BootServices->HandleProtocol(loaded->DeviceHandle, &g_file_system, (VOID**)&volume) != EFI_SUCCESS
        || volume->OpenVolume(volume, &root) != EFI_SUCCESS
        || root->Open(root, &file, L"\\secure-boot.steps", EFI_FILE_MODE_READ, 0) != EFI_SUCCESS)
    {
        return NULL;
    }

    UINT8* steps = NULL;

    *size = 0x400000;

    if (g_system->BootServices->AllocatePool(EfiLoaderData, *size, (VOID**)&steps) != EFI_SUCCESS
        || file->Read(file, size, steps) != EFI_SUCCESS)
    {
        *size = 0;
    }

    file->Close(file);

    return steps;
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    UINTN size = 0;
    const UINT8* steps = read_steps(loaded, &size);

    if (steps != NULL)
    {
        check(size != 0, L"the steps of the test are there");

        for (UINTN at = 0; at < size; at += ((const STEP*)(steps + at))->Size)
        {
            const STEP* step = (const STEP*)(steps + at);
            check(do_step(step, image, loaded), (const CHAR16*)((const UINT8*)(step + 1) + step->NameSize));
        }

        return;
    }

    check_setup_mode();
    check_attributes();
    check_databases();
    check_private_variables();
    check_digests();
    check_exhausted_memory();
    check_signature_protocol();
    check_security_protocol(image, loaded);
    check_audit_mode(image, loaded);
}
