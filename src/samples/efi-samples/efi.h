#pragma once

// The part of the UEFI specification (2.10) the EFI samples use, for x64.

typedef unsigned char UINT8;
typedef unsigned short UINT16;
typedef unsigned int UINT32;
typedef unsigned long long UINT64;

typedef long long INT64;
typedef int INT32;
typedef short INT16;

typedef UINT64 UINTN;
typedef UINT8 BOOLEAN;
typedef unsigned short CHAR16;
typedef void VOID;

typedef UINTN EFI_STATUS;
typedef VOID* EFI_HANDLE;
typedef VOID* EFI_EVENT;
typedef UINT64 EFI_PHYSICAL_ADDRESS;
typedef UINTN EFI_TPL;

#define EFIAPI
#define NULL                  ((VOID*)0)
#define TRUE                  1
#define FALSE                 0

#define EFI_ERROR_BIT         0x8000000000000000ULL
#define EFI_SUCCESS           0
#define EFI_LOAD_ERROR        (EFI_ERROR_BIT | 1)
#define EFI_INVALID_PARAMETER (EFI_ERROR_BIT | 2)
#define EFI_UNSUPPORTED       (EFI_ERROR_BIT | 3)
#define EFI_BAD_BUFFER_SIZE   (EFI_ERROR_BIT | 4)
#define EFI_ACCESS_DENIED     (EFI_ERROR_BIT | 15)
#define EFI_BUFFER_TOO_SMALL  (EFI_ERROR_BIT | 5)
#define EFI_NOT_READY         (EFI_ERROR_BIT | 6)
#define EFI_DEVICE_ERROR      (EFI_ERROR_BIT | 7)
#define EFI_WRITE_PROTECTED   (EFI_ERROR_BIT | 8)
#define EFI_MEDIA_CHANGED     (EFI_ERROR_BIT | 13)
#define EFI_OUT_OF_RESOURCES  (EFI_ERROR_BIT | 9)
#define EFI_NOT_FOUND         (EFI_ERROR_BIT | 14)
#define EFI_NO_MAPPING        (EFI_ERROR_BIT | 17)
#define EFI_NOT_STARTED       (EFI_ERROR_BIT | 19)
#define EFI_ALREADY_STARTED   (EFI_ERROR_BIT | 20)
#define EFI_TIMEOUT           (EFI_ERROR_BIT | 18)
#define EFI_ABORTED           (EFI_ERROR_BIT | 21)

typedef struct
{
    UINT32 Data1;
    UINT16 Data2;
    UINT16 Data3;
    UINT8 Data4[8];
} EFI_GUID;

typedef struct
{
    UINT64 Signature;
    UINT32 Revision;
    UINT32 HeaderSize;
    UINT32 CRC32;
    UINT32 Reserved;
} EFI_TABLE_HEADER;

typedef struct
{
    UINT16 Year;
    UINT8 Month;
    UINT8 Day;
    UINT8 Hour;
    UINT8 Minute;
    UINT8 Second;
    UINT8 Pad1;
    UINT32 Nanosecond;
    INT16 TimeZone;
    UINT8 Daylight;
    UINT8 Pad2;
} EFI_TIME;

typedef struct
{
    UINT32 Type;
    EFI_PHYSICAL_ADDRESS PhysicalStart;
    UINT64 VirtualStart;
    UINT64 NumberOfPages;
    UINT64 Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef struct
{
    UINT8 Type;
    UINT8 SubType;
    UINT8 Length[2];
} EFI_DEVICE_PATH_PROTOCOL;

enum
{
    EfiLoaderCode = 1,
    EfiLoaderData = 2,
    EfiBootServicesData = 4,
    EfiRuntimeServicesCode = 5,
    EfiRuntimeServicesData = 6,
    EfiConventionalMemory = 7,
    EfiACPIReclaimMemory = 9,
    EfiACPIMemoryNVS = 10,
};

enum
{
    AllocateAnyPages = 0,
    AllocateMaxAddress = 1,
    AllocateAddress = 2,
};

enum
{
    TimerCancel = 0,
    TimerPeriodic = 1,
    TimerRelative = 2,
};

enum
{
    AllHandles = 0,
    ByRegisterNotify = 1,
    ByProtocol = 2,
};

#define EVT_TIMER                       0x80000000U
#define EVT_NOTIFY_SIGNAL               0x00000200U
#define TPL_CALLBACK                    8

#define EFI_VARIABLE_BOOTSERVICE_ACCESS 0x2U
#define EFI_VARIABLE_RUNTIME_ACCESS     0x4U

#define EFI_FILE_MODE_READ              0x1ULL
#define EFI_FILE_MODE_WRITE             0x2ULL
#define EFI_FILE_DIRECTORY              0x10ULL

typedef VOID(EFIAPI* EFI_EVENT_NOTIFY)(EFI_EVENT Event, VOID* Context);

typedef struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;

typedef struct
{
    INT32 MaxMode;
    INT32 Mode;
    INT32 Attribute;
    INT32 CursorColumn;
    INT32 CursorRow;
    BOOLEAN CursorVisible;
} EFI_SIMPLE_TEXT_OUTPUT_MODE;

struct EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL
{
    EFI_STATUS(EFIAPI* Reset)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, BOOLEAN ExtendedVerification);
    EFI_STATUS(EFIAPI* OutputString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, const CHAR16* String);
    EFI_STATUS(EFIAPI* TestString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, const CHAR16* String);
    EFI_STATUS(EFIAPI* QueryMode)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, UINTN ModeNumber, UINTN* Columns, UINTN* Rows);
    EFI_STATUS(EFIAPI* SetMode)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, UINTN ModeNumber);
    EFI_STATUS(EFIAPI* SetAttribute)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, UINTN Attribute);
    EFI_STATUS(EFIAPI* ClearScreen)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This);
    EFI_STATUS(EFIAPI* SetCursorPosition)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, UINTN Column, UINTN Row);
    EFI_STATUS(EFIAPI* EnableCursor)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* This, BOOLEAN Visible);

    EFI_SIMPLE_TEXT_OUTPUT_MODE* Mode;
};

typedef struct
{
    EFI_TABLE_HEADER Hdr;

    EFI_TPL(EFIAPI* RaiseTPL)(EFI_TPL NewTpl);
    VOID(EFIAPI* RestoreTPL)(EFI_TPL OldTpl);
    EFI_STATUS(EFIAPI* AllocatePages)(UINT32 Type, UINT32 MemoryType, UINTN Pages, EFI_PHYSICAL_ADDRESS* Memory);
    EFI_STATUS(EFIAPI* FreePages)(EFI_PHYSICAL_ADDRESS Memory, UINTN Pages);

    EFI_STATUS(EFIAPI* GetMemoryMap)(
        UINTN* MemoryMapSize,
        EFI_MEMORY_DESCRIPTOR* MemoryMap,
        UINTN* MapKey,
        UINTN* DescriptorSize,
        UINT32* DescriptorVersion
    );

    EFI_STATUS(EFIAPI* AllocatePool)(UINT32 PoolType, UINTN Size, VOID** Buffer);
    EFI_STATUS(EFIAPI* FreePool)(VOID* Buffer);

    EFI_STATUS(EFIAPI* CreateEvent)(
        UINT32 Type,
        EFI_TPL NotifyTpl,
        EFI_EVENT_NOTIFY NotifyFunction,
        VOID* NotifyContext,
        EFI_EVENT* Event
    );

    EFI_STATUS(EFIAPI* SetTimer)(EFI_EVENT Event, UINT32 Type, UINT64 TriggerTime);
    EFI_STATUS(EFIAPI* WaitForEvent)(UINTN NumberOfEvents, EFI_EVENT* Event, UINTN* Index);
    EFI_STATUS(EFIAPI* SignalEvent)(EFI_EVENT Event);
    EFI_STATUS(EFIAPI* CloseEvent)(EFI_EVENT Event);
    EFI_STATUS(EFIAPI* CheckEvent)(EFI_EVENT Event);

    EFI_STATUS(EFIAPI* InstallProtocolInterface)(
        EFI_HANDLE* Handle,
        EFI_GUID* Protocol,
        UINT32 InterfaceType,
        VOID* Interface
    );

    VOID* ReinstallProtocolInterface;

    EFI_STATUS(EFIAPI* UninstallProtocolInterface)(EFI_HANDLE Handle, EFI_GUID* Protocol, VOID* Interface);
    EFI_STATUS(EFIAPI* HandleProtocol)(EFI_HANDLE Handle, EFI_GUID* Protocol, VOID** Interface);

    VOID* Reserved;

    EFI_STATUS(EFIAPI* RegisterProtocolNotify)(EFI_GUID* Protocol, EFI_EVENT Event, VOID** Registration);

    EFI_STATUS(EFIAPI* LocateHandle)(
        UINT32 SearchType,
        EFI_GUID* Protocol,
        VOID* SearchKey,
        UINTN* BufferSize,
        EFI_HANDLE* Buffer
    );

    EFI_STATUS(EFIAPI* LocateDevicePath)(
        const EFI_GUID* Protocol,
        EFI_DEVICE_PATH_PROTOCOL** DevicePath,
        EFI_HANDLE* Device
    );

    EFI_STATUS(EFIAPI* InstallConfigurationTable)(EFI_GUID* Guid, VOID* Table);

    EFI_STATUS(EFIAPI* LoadImage)(
        BOOLEAN BootPolicy,
        EFI_HANDLE ParentImageHandle,
        EFI_DEVICE_PATH_PROTOCOL* DevicePath,
        VOID* SourceBuffer,
        UINTN SourceSize,
        EFI_HANDLE* ImageHandle
    );

    EFI_STATUS(EFIAPI* StartImage)(EFI_HANDLE ImageHandle, UINTN* ExitDataSize, CHAR16** ExitData);
    EFI_STATUS(EFIAPI* Exit)(EFI_HANDLE ImageHandle, EFI_STATUS ExitStatus, UINTN ExitDataSize, CHAR16* ExitData);
    EFI_STATUS(EFIAPI* UnloadImage)(EFI_HANDLE ImageHandle);
    EFI_STATUS(EFIAPI* ExitBootServices)(EFI_HANDLE ImageHandle, UINTN MapKey);
    EFI_STATUS(EFIAPI* GetNextMonotonicCount)(UINT64* Count);
    EFI_STATUS(EFIAPI* Stall)(UINTN Microseconds);

    EFI_STATUS(EFIAPI* SetWatchdogTimer)(
        UINTN Timeout,
        UINT64 WatchdogCode,
        UINTN DataSize,
        const CHAR16* WatchdogData
    );

    VOID* ConnectController;
    VOID* DisconnectController;
    VOID* OpenProtocol;
    VOID* CloseProtocol;
    VOID* OpenProtocolInformation;
    VOID* ProtocolsPerHandle;

    EFI_STATUS(EFIAPI* LocateHandleBuffer)(
        UINT32 SearchType,
        EFI_GUID* Protocol,
        VOID* SearchKey,
        UINTN* NoHandles,
        EFI_HANDLE** Buffer
    );

    EFI_STATUS(EFIAPI* LocateProtocol)(EFI_GUID* Protocol, VOID* Registration, VOID** Interface);
    EFI_STATUS(EFIAPI* InstallMultipleProtocolInterfaces)(EFI_HANDLE* Handle, ...);
    EFI_STATUS(EFIAPI* UninstallMultipleProtocolInterfaces)(EFI_HANDLE Handle, ...);
    EFI_STATUS(EFIAPI* CalculateCrc32)(VOID* Data, UINTN DataSize, UINT32* Crc32);
    VOID(EFIAPI* CopyMem)(VOID* Destination, VOID* Source, UINTN Length);
    VOID(EFIAPI* SetMem)(VOID* Buffer, UINTN Size, UINT8 Value);

    EFI_STATUS(EFIAPI* CreateEventEx)(
        UINT32 Type,
        EFI_TPL NotifyTpl,
        EFI_EVENT_NOTIFY NotifyFunction,
        const VOID* NotifyContext,
        const EFI_GUID* EventGroup,
        EFI_EVENT* Event
    );
} EFI_BOOT_SERVICES;

typedef struct
{
    EFI_TABLE_HEADER Hdr;

    EFI_STATUS(EFIAPI* GetTime)(EFI_TIME* Time, VOID* Capabilities);
    EFI_STATUS(EFIAPI* SetTime)(const EFI_TIME* Time);
    EFI_STATUS(EFIAPI* GetWakeupTime)(BOOLEAN* Enabled, BOOLEAN* Pending, EFI_TIME* Time);
    EFI_STATUS(EFIAPI* SetWakeupTime)(BOOLEAN Enable, const EFI_TIME* Time);

    EFI_STATUS(EFIAPI* SetVirtualAddressMap)(
        UINTN MemoryMapSize,
        UINTN DescriptorSize,
        UINT32 DescriptorVersion,
        EFI_MEMORY_DESCRIPTOR* VirtualMap
    );

    EFI_STATUS(EFIAPI* ConvertPointer)(UINTN DebugDisposition, VOID** Address);

    EFI_STATUS(EFIAPI* GetVariable)(
        CHAR16* VariableName,
        EFI_GUID* VendorGuid,
        UINT32* Attributes,
        UINTN* DataSize,
        VOID* Data
    );

    EFI_STATUS(EFIAPI* GetNextVariableName)(UINTN* VariableNameSize, CHAR16* VariableName, EFI_GUID* VendorGuid);

    EFI_STATUS(EFIAPI* SetVariable)(
        CHAR16* VariableName,
        EFI_GUID* VendorGuid,
        UINT32 Attributes,
        UINTN DataSize,
        VOID* Data
    );

    EFI_STATUS(EFIAPI* GetNextHighMonotonicCount)(UINT32* HighCount);
    VOID(EFIAPI* ResetSystem)(UINT32 ResetType, EFI_STATUS ResetStatus, UINTN DataSize, const VOID* ResetData);
    EFI_STATUS(EFIAPI* UpdateCapsule)(VOID** Capsules, UINTN CapsuleCount, EFI_PHYSICAL_ADDRESS ScatterGatherList);

    EFI_STATUS(EFIAPI* QueryCapsuleCapabilities)(
        VOID** Capsules,
        UINTN CapsuleCount,
        UINT64* MaximumCapsuleSize,
        UINT32* ResetType
    );

    EFI_STATUS(EFIAPI* QueryVariableInfo)(
        UINT32 Attributes,
        UINT64* MaximumVariableStorageSize,
        UINT64* RemainingVariableStorageSize,
        UINT64* MaximumVariableSize
    );
} EFI_RUNTIME_SERVICES;

typedef struct
{
    EFI_TABLE_HEADER Hdr;
    CHAR16* FirmwareVendor;
    UINT32 FirmwareRevision;
    EFI_HANDLE ConsoleInHandle;
    VOID* ConIn;
    EFI_HANDLE ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* ConOut;
    EFI_HANDLE StandardErrorHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL* StdErr;
    EFI_RUNTIME_SERVICES* RuntimeServices;
    EFI_BOOT_SERVICES* BootServices;
    UINTN NumberOfTableEntries;
    VOID* ConfigurationTable;
} EFI_SYSTEM_TABLE;

typedef struct
{
    EFI_GUID VendorGuid;
    VOID* VendorTable;
} EFI_CONFIGURATION_TABLE;

// The ACPI specification's root pointer and the header of its tables, which are packed.
#pragma pack(push, 1)

typedef struct
{
    UINT8 Signature[8];
    UINT8 Checksum;
    UINT8 OemId[6];
    UINT8 Revision;
    UINT32 RsdtAddress;
    UINT32 Length;
    UINT64 XsdtAddress;
    UINT8 ExtendedChecksum;
    UINT8 Reserved[3];
} ACPI_ROOT_POINTER;

typedef struct
{
    UINT8 Signature[4];
    UINT32 Length;
    UINT8 Revision;
    UINT8 Checksum;

    UINT8 OemId[6];
    UINT8 OemTableId[8];
    UINT32 OemRevision;

    UINT32 CreatorId;
    UINT32 CreatorRevision;
} ACPI_TABLE_HEADER;

#pragma pack(pop)

typedef struct
{
    UINT32 Revision;
    EFI_HANDLE ParentHandle;
    EFI_SYSTEM_TABLE* SystemTable;
    EFI_HANDLE DeviceHandle;
    EFI_DEVICE_PATH_PROTOCOL* FilePath;
    VOID* Reserved;
    UINT32 LoadOptionsSize;
    VOID* LoadOptions;

    VOID* ImageBase;
    UINT64 ImageSize;
    UINT32 ImageCodeType;
    UINT32 ImageDataType;

    VOID* Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;

struct EFI_FILE_PROTOCOL
{
    UINT64 Revision;

    EFI_STATUS(EFIAPI* Open)(
        EFI_FILE_PROTOCOL* This,
        EFI_FILE_PROTOCOL** NewHandle,
        const CHAR16* FileName,
        UINT64 OpenMode,
        UINT64 Attributes
    );

    EFI_STATUS(EFIAPI* Close)(EFI_FILE_PROTOCOL* This);

    VOID* Delete;

    EFI_STATUS(EFIAPI* Read)(EFI_FILE_PROTOCOL* This, UINTN* BufferSize, VOID* Buffer);
    EFI_STATUS(EFIAPI* Write)(EFI_FILE_PROTOCOL* This, UINTN* BufferSize, VOID* Buffer);
    EFI_STATUS(EFIAPI* GetPosition)(EFI_FILE_PROTOCOL* This, UINT64* Position);
    EFI_STATUS(EFIAPI* SetPosition)(EFI_FILE_PROTOCOL* This, UINT64 Position);
    EFI_STATUS(EFIAPI* GetInfo)(EFI_FILE_PROTOCOL* This, EFI_GUID* InformationType, UINTN* BufferSize, VOID* Buffer);

    VOID* SetInfo;
    VOID* Flush;
};

typedef struct
{
    UINT32 MediaId;
    BOOLEAN RemovableMedia;
    BOOLEAN MediaPresent;
    BOOLEAN LogicalPartition;
    BOOLEAN ReadOnly;
    BOOLEAN WriteCaching;
    UINT32 BlockSize;
    UINT32 IoAlign;
    UINT64 LastBlock;
    UINT64 LowestAlignedLba;
    UINT32 LogicalBlocksPerPhysicalBlock;
    UINT32 OptimalTransferLengthGranularity;
} EFI_BLOCK_IO_MEDIA;

typedef struct EFI_BLOCK_IO_PROTOCOL EFI_BLOCK_IO_PROTOCOL;

struct EFI_BLOCK_IO_PROTOCOL
{
    UINT64 Revision;
    EFI_BLOCK_IO_MEDIA* Media;

    EFI_STATUS(EFIAPI* Reset)(EFI_BLOCK_IO_PROTOCOL* This, BOOLEAN ExtendedVerification);

    EFI_STATUS(EFIAPI* ReadBlocks)(
        EFI_BLOCK_IO_PROTOCOL* This,
        UINT32 MediaId,
        UINT64 Lba,
        UINTN BufferSize,
        VOID* Buffer
    );

    EFI_STATUS(EFIAPI* WriteBlocks)(
        EFI_BLOCK_IO_PROTOCOL* This,
        UINT32 MediaId,
        UINT64 Lba,
        UINTN BufferSize,
        VOID* Buffer
    );

    EFI_STATUS(EFIAPI* FlushBlocks)(EFI_BLOCK_IO_PROTOCOL* This);
};

typedef struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL
{
    UINT64 Revision;

    EFI_STATUS(EFIAPI* OpenVolume)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* This, EFI_FILE_PROTOCOL** Root);
};

typedef struct
{
    UINT64 Size;
    UINT64 FileSize;
    UINT64 PhysicalSize;
    EFI_TIME CreateTime;
    EFI_TIME LastAccessTime;
    EFI_TIME ModificationTime;
    UINT64 Attribute;
    CHAR16 FileName[1];
} EFI_FILE_INFO;

typedef struct
{
    UINT32 Version;
    UINT32 HorizontalResolution;
    UINT32 VerticalResolution;
    UINT32 PixelFormat;
    UINT32 PixelInformation[4];
    UINT32 PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;

typedef struct
{
    UINT32 MaxMode;
    UINT32 Mode;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION* Info;
    UINTN SizeOfInfo;
    EFI_PHYSICAL_ADDRESS FrameBufferBase;
    UINTN FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;

typedef struct EFI_GRAPHICS_OUTPUT_PROTOCOL EFI_GRAPHICS_OUTPUT_PROTOCOL;

struct EFI_GRAPHICS_OUTPUT_PROTOCOL
{
    EFI_STATUS(EFIAPI* QueryMode)(
        EFI_GRAPHICS_OUTPUT_PROTOCOL* This,
        UINT32 ModeNumber,
        UINTN* SizeOfInfo,
        EFI_GRAPHICS_OUTPUT_MODE_INFORMATION** Info
    );

    EFI_STATUS(EFIAPI* SetMode)(EFI_GRAPHICS_OUTPUT_PROTOCOL* This, UINT32 ModeNumber);

    EFI_STATUS(EFIAPI* Blt)(
        EFI_GRAPHICS_OUTPUT_PROTOCOL* This,
        UINT32* BltBuffer,
        UINT32 BltOperation,
        UINTN SourceX,
        UINTN SourceY,
        UINTN DestinationX,
        UINTN DestinationY,
        UINTN Width,
        UINTN Height,
        UINTN Delta
    );

    EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE* Mode;
};

#define EFI_LOADED_IMAGE_PROTOCOL_GUID    {0x5B1B31A1, 0x9562, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}}
#define EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID {0x9042A9DE, 0x23DC, 0x4A38, {0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A}}
#define EFI_DEVICE_PATH_PROTOCOL_GUID     {0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}}
#define EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID \
    {0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}}
#define EFI_BLOCK_IO_PROTOCOL_GUID {0x964E5B21, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}}
#define EFI_FILE_INFO_GUID         {0x09576E92, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}}
#define EFI_GLOBAL_VARIABLE_GUID   {0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}}
#define EFI_ACPI_20_TABLE_GUID     {0x8868E871, 0xE4F1, 0x11D3, {0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81}}

// What the samples share: a console, and the two routines the compiler calls by itself.
extern EFI_SYSTEM_TABLE* g_system;

VOID print(const CHAR16* text);
VOID print_hex(UINT64 value);
UINTN text_length(const CHAR16* text);
BOOLEAN same_bytes(const VOID* a, const VOID* b, UINTN size);

// The device path of a file that lies next to an image; text takes the file's path on the device.
EFI_DEVICE_PATH_PROTOCOL* path_of_neighbour(EFI_LOADED_IMAGE_PROTOCOL* loaded, const CHAR16* name, CHAR16* text);

// The size of a path without its end.
UINTN device_path_size(const EFI_DEVICE_PATH_PROTOCOL* path);

// The checks of the disk an image was started from; each answer goes to check.
VOID check_disk(EFI_LOADED_IMAGE_PROTOCOL* loaded, VOID (*check)(BOOLEAN condition, const CHAR16* text));

// The checks of the PCI bus and of the SATA controller that has the same disk.
VOID check_storage(VOID (*check)(BOOLEAN condition, const CHAR16* text));

// The checks of code in ring 3. The caller has no handlers of its own in the interrupt table meanwhile.
VOID check_user_mode(VOID (*check)(BOOLEAN condition, const CHAR16* text));

// The checks of the display. They leave a picture on it: 800 by 600 pixels, black, with a rectangle of 30 by 40
// pixels of the colour 0x112233 at (10, 20) and a pixel of the colour 0xABCDEF at (200, 50) among what is drawn.
VOID check_display(VOID (*check)(BOOLEAN condition, const CHAR16* text));

// The keyboard controller with its keyboard and its mouse; with `given`, also what is done at them meanwhile.
VOID check_input(VOID (*check)(BOOLEAN condition, const CHAR16* text), BOOLEAN given);

// What the configuration table has under an identifier.
VOID* find_configuration_table(const EFI_GUID* id);

// A description table of ACPI by its signature, from the extended system description table.
const ACPI_TABLE_HEADER* find_description_table(const char* signature);

// The checks of the processor's virtualization, with a small hypervisor. The caller has a handler on interrupt
// vector 0x40 that counts in timer_interrupts and tells the APIC that it is done.
VOID check_hypervisor(
    VOID (*check)(BOOLEAN condition, const CHAR16* text),
    volatile UINTN* timer_interrupts,
    volatile UINTN* non_maskable
);
