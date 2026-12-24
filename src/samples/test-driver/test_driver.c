// A small WDM driver for the kernel driver tests. It builds with the regular MSVC toolchain, without the WDK: the
// structures it touches are declared below as wdm.h declares them, and ntoskrnl.lib is generated from ntoskrnl.def.
#include <intrin.h>
#include <stddef.h>

#include "hypervisor.h"

// The alignment specifiers below pad structures on purpose, as in wdm.h.
#pragma warning(disable : 4324)

typedef long NTSTATUS;
typedef long LONG;
typedef unsigned long ULONG;
typedef short CSHORT;
typedef unsigned short USHORT;
typedef char CHAR;
typedef unsigned char UCHAR;
typedef UCHAR BOOLEAN;
typedef long long LONGLONG;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long SIZE_T;
typedef void* PVOID;
typedef void* HANDLE;
typedef wchar_t WCHAR;

#define NT_SUCCESS(status)              ((NTSTATUS)(status) >= 0)
#define STATUS_SUCCESS                  ((NTSTATUS)0)
#define STATUS_INVALID_DEVICE_REQUEST   ((NTSTATUS)0xC0000010L)
#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS)0xC0000016L)
#define STATUS_BUFFER_TOO_SMALL         ((NTSTATUS)0xC0000023L)
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009AL)

#define POINTER_ALIGNMENT               __declspec(align(8))

typedef struct _UNICODE_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _LIST_ENTRY
{
    struct _LIST_ENTRY* Flink;
    struct _LIST_ENTRY* Blink;
} LIST_ENTRY;

typedef struct _IO_STATUS_BLOCK
{
    union
    {
        NTSTATUS Status;
        PVOID Pointer;
    };

    ULONG_PTR Information;
} IO_STATUS_BLOCK;

typedef struct _DISPATCHER_HEADER
{
    UCHAR Type;
    UCHAR Signalling;
    UCHAR Size;
    UCHAR Reserved1;
    LONG SignalState;
    LIST_ENTRY WaitListHead;
} DISPATCHER_HEADER;

typedef struct _KEVENT
{
    DISPATCHER_HEADER Header;
} KEVENT;

typedef struct _KDEVICE_QUEUE
{
    CSHORT Type;
    CSHORT Size;
    LIST_ENTRY DeviceListHead;
    ULONG_PTR Lock;
    ULONG_PTR Busy;
} KDEVICE_QUEUE;

typedef struct _KDPC
{
    UCHAR Type;
    UCHAR Importance;
    USHORT Number;
    PVOID DpcListEntry;
    ULONG_PTR ProcessorHistory;
    PVOID DeferredRoutine;
    PVOID DeferredContext;
    PVOID SystemArgument1;
    PVOID SystemArgument2;
    PVOID DpcData;
} KDPC;

typedef struct _MDL
{
    struct _MDL* Next;

    CSHORT Size;
    CSHORT MdlFlags;
    USHORT AllocationProcessorNumber;
    USHORT Reserved;
    PVOID Process;
    PVOID MappedSystemVa;
    PVOID StartVa;
    ULONG ByteCount;
    ULONG ByteOffset;
} MDL;

struct _DRIVER_OBJECT;
struct _IRP;

typedef struct __declspec(align(16)) _DEVICE_OBJECT
{
    CSHORT Type;
    USHORT Size;
    LONG ReferenceCount;

    struct _DRIVER_OBJECT* DriverObject;
    struct _DEVICE_OBJECT* NextDevice;
    struct _DEVICE_OBJECT* AttachedDevice;
    struct _IRP* CurrentIrp;

    PVOID Timer;
    ULONG Flags;
    ULONG Characteristics;
    PVOID Vpb;
    PVOID DeviceExtension;
    ULONG DeviceType;
    CHAR StackSize;

    union
    {
        LIST_ENTRY ListEntry;
        UCHAR Wcb[0x48];
    } Queue;

    ULONG AlignmentRequirement;
    KDEVICE_QUEUE DeviceQueue;
    KDPC Dpc;
    ULONG ActiveThreadCount;
    PVOID SecurityDescriptor;
    KEVENT DeviceLock;
    USHORT SectorSize;
    USHORT Spare1;
    PVOID DeviceObjectExtension;
    PVOID Reserved;
} DEVICE_OBJECT, *PDEVICE_OBJECT;

typedef NTSTATUS (*PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, struct _IRP* Irp);
typedef void (*PDRIVER_UNLOAD)(struct _DRIVER_OBJECT* DriverObject);

typedef struct _DRIVER_OBJECT
{
    CSHORT Type;
    CSHORT Size;
    PDEVICE_OBJECT DeviceObject;
    ULONG Flags;

    PVOID DriverStart;
    ULONG DriverSize;
    PVOID DriverSection;
    PVOID DriverExtension;
    UNICODE_STRING DriverName;

    PUNICODE_STRING HardwareDatabase;
    PVOID FastIoDispatch;

    PVOID DriverInit;
    PVOID DriverStartIo;
    PDRIVER_UNLOAD DriverUnload;

    PDRIVER_DISPATCH MajorFunction[28];
} DRIVER_OBJECT, *PDRIVER_OBJECT;

typedef struct _IO_STACK_LOCATION
{
    UCHAR MajorFunction;
    UCHAR MinorFunction;
    UCHAR Flags;
    UCHAR Control;

    union
    {
        struct
        {
            PVOID SecurityContext;
            ULONG Options;
            USHORT POINTER_ALIGNMENT FileAttributes;
            USHORT ShareAccess;
            ULONG POINTER_ALIGNMENT EaLength;
        } Create;

        struct
        {
            ULONG OutputBufferLength;
            ULONG POINTER_ALIGNMENT InputBufferLength;
            ULONG POINTER_ALIGNMENT IoControlCode;
            PVOID Type3InputBuffer;
        } DeviceIoControl;

        struct
        {
            PVOID Argument1;
            PVOID Argument2;
            PVOID Argument3;
            PVOID Argument4;
        } Others;
    } Parameters;

    PDEVICE_OBJECT DeviceObject;
    PVOID FileObject;
    PVOID CompletionRoutine;
    PVOID Context;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

typedef struct _IRP
{
    CSHORT Type;
    USHORT Size;
    USHORT AllocationProcessorNumber;
    USHORT Reserved;
    MDL* MdlAddress;
    ULONG Flags;

    union
    {
        struct _IRP* MasterIrp;

        LONG IrpCount;
        PVOID SystemBuffer;
    } AssociatedIrp;

    LIST_ENTRY ThreadListEntry;
    IO_STATUS_BLOCK IoStatus;
    CHAR RequestorMode;
    BOOLEAN PendingReturned;
    CHAR StackCount;
    CHAR CurrentLocation;
    BOOLEAN Cancel;
    UCHAR CancelIrql;
    CHAR ApcEnvironment;
    UCHAR AllocationFlags;
    IO_STATUS_BLOCK* UserIosb;
    KEVENT* UserEvent;

    union
    {
        struct
        {
            PVOID UserApcRoutine;
            PVOID UserApcContext;
        } AsynchronousParameters;

        LONGLONG AllocationSize;
    } Overlay;

    PVOID CancelRoutine;
    PVOID UserBuffer;

    union
    {
        struct
        {
            PVOID DriverContext[4];
            PVOID Thread;
            CHAR* AuxiliaryBuffer;
            LIST_ENTRY ListEntry;
            PIO_STACK_LOCATION CurrentStackLocation;
            PVOID OriginalFileObject;
            PVOID IrpExtension;
        } Overlay;

        UCHAR Apc[0x58];
    } Tail;
} IRP, *PIRP;

// The layouts drivers are compiled against (dt nt!_DEVICE_OBJECT, nt!_IRP, ... on x64 Windows).
_Static_assert(sizeof(DEVICE_OBJECT) == 0x150, "DEVICE_OBJECT");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceExtension) == 0x40, "DEVICE_OBJECT.DeviceExtension");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceObjectExtension) == 0x138, "DEVICE_OBJECT.DeviceObjectExtension");
_Static_assert(sizeof(DRIVER_OBJECT) == 0x150, "DRIVER_OBJECT");
_Static_assert(offsetof(DRIVER_OBJECT, MajorFunction) == 0x70, "DRIVER_OBJECT.MajorFunction");
_Static_assert(sizeof(IO_STACK_LOCATION) == 0x48, "IO_STACK_LOCATION");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.IoControlCode) == 0x18, "IoControlCode");
_Static_assert(sizeof(IRP) == 0xD0, "IRP");
_Static_assert(offsetof(IRP, IoStatus) == 0x30, "IRP.IoStatus");
_Static_assert(offsetof(IRP, UserBuffer) == 0x70, "IRP.UserBuffer");
_Static_assert(offsetof(IRP, Tail.Overlay.CurrentStackLocation) == 0xB8, "IRP.CurrentStackLocation");
_Static_assert(sizeof(MDL) == 0x30, "MDL");

#define IRP_MJ_CREATE                            0x00
#define IRP_MJ_CLOSE                             0x02
#define IRP_MJ_READ                              0x03
#define IRP_MJ_WRITE                             0x04
#define IRP_MJ_DEVICE_CONTROL                    0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL           0x0F
#define IRP_MJ_CLEANUP                           0x12

#define DO_BUFFERED_IO                           0x00000004
#define DO_DEVICE_INITIALIZING                   0x00000080
#define FILE_DEVICE_UNKNOWN                      0x00000022
#define MDL_MAPPED_TO_SYSTEM_VA                  0x0001
#define MDL_SOURCE_IS_NONPAGED_POOL              0x0004

#define METHOD_BUFFERED                          0
#define METHOD_OUT_DIRECT                        2
#define METHOD_NEITHER                           3
#define CTL_CODE(type, function, method, access) (((type) << 16) | ((access) << 14) | ((function) << 2) | (method))

#define IOCTL_SOGEN_ECHO                         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_INFO                         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_DIRECT                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_OUT_DIRECT, 0)
#define IOCTL_SOGEN_NEITHER                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_NEITHER, 0)
#define IOCTL_SOGEN_WORK_ITEM                    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_CALL_DRIVER                  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_INTERNAL                     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_NEITHER, 0)
#define IOCTL_SOGEN_COMPLETION                   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_RING0                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_KERNEL_SPACE                 CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_OBJECTS                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_NOTIFY                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_GUARDED_READ                 CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80C, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_SYSTEM_THREAD                CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_CALLBACKS                    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80E, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_PLATFORM                     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80F, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_MACHINE                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_REGISTERS                    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_DISPATCH                     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x812, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_CAPTURE                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_PAGING                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_SECTIONS                     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_CRYPTO                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x816, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_HANDLES                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_INTEGRITY                    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_CATALOG                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_FILES                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81A, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_REQUESTS                     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_MODULES                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81C, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_WRITES                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_IDS                          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81E, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_THREADS                      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81F, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_IDLE                         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_WAITS                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_LOCKS                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x822, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_CANCEL                       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x823, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_QUEUE                        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x824, METHOD_BUFFERED, 0)
#define IOCTL_SOGEN_HYPERVISOR                   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x825, METHOD_BUFFERED, 0)

#define SYSTEM_THREAD_START                      1
#define SYSTEM_THREAD_QUERY                      2
#define SYSTEM_THREAD_RELEASE                    3

// Where Windows 11 24H2 keeps what this driver reads without asking, as drivers do that know the build they run on.
#define EPROCESS_DIRECTORY_TABLE_BASE            0x28
#define EPROCESS_UNIQUE_PROCESS_ID               0x1D0
#define EPROCESS_ACTIVE_PROCESS_LINKS            0x1D8
#define EPROCESS_IMAGE_FILE_NAME                 0x338
#define ETHREAD_PROCESS                          0x220
#define ETHREAD_PREVIOUS_MODE                    0x232
#define ETHREAD_UNIQUE_THREAD                    0x510

#define NOTIFY_START                             1
#define NOTIFY_QUERY                             2
#define NOTIFY_STOP                              3

// IO_STACK_LOCATION.Control: when the completion routine of the location runs
#define SL_INVOKE_ON_CANCEL                      0x20
#define SL_INVOKE_ON_SUCCESS                     0x40
#define SL_INVOKE_ON_ERROR                       0x80

// Checks DriverEntry runs; IOCTL_SOGEN_INFO reports which of them passed.
#define CHECK_POOL                               0x01
#define CHECK_NTDLL_RTL                          0x02
#define CHECK_ROUTINE_ADDRESS                    0x04
#define CHECK_ZW_CALL                            0x08
#define CHECK_IRQL                               0x10
#define CHECK_REGISTRY_PATH                      0x20
#define CHECK_DRIVER_OBJECT                      0x40
#define CHECK_SYSTEM_THREAD                      0x80
#define CHECK_ALL                                0xFF

typedef struct _SOGEN_INFO
{
    ULONG Magic;
    ULONG OpenCount;
    ULONG_PTR ProcessId;
    ULONG Irql;
    ULONG EntryChecks;
} SOGEN_INFO;

// Where the driver finds itself and the kernel's things in the address space.
typedef struct _SOGEN_KERNEL_SPACE
{
    ULONG_PTR ImageBase;
    ULONG_PTR DriverObject;
    ULONG_PTR DeviceObject;
    ULONG_PTR Pool;
    ULONG_PTR Stack;
    ULONG_PTR Routine;
    ULONG_PTR IdtBase;
    ULONG_PTR PageFaultHandler;
    ULONG_PTR GdtBase;
    ULONG SharedMajorVersion;
    ULONG SharedBuildNumber;
    ULONG UserValue;
    ULONG Reserved;
} SOGEN_KERNEL_SPACE;

// An entry of PsLoadedModuleList.
typedef struct _KLDR_DATA_TABLE_ENTRY
{
    LIST_ENTRY InLoadOrderLinks;
    PVOID ExceptionTable;
    ULONG ExceptionTableSize;
    PVOID GpValue;
    PVOID NonPagedDebugInfo;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    ULONG Flags;
    USHORT LoadCount;
} KLDR_DATA_TABLE_ENTRY;

// The kernel's own account of the process, the thread, the modules and the processor, read the way drivers read it.
typedef struct _SOGEN_OBJECTS
{
    ULONG_PTR Process;
    ULONG_PTR ProcessId;
    ULONG_PTR RawProcessId;
    ULONG_PTR InitialSystemProcessId;
    ULONG_PTR DirectoryTableBase;
    ULONG_PTR Cr3;
    ULONG_PTR Cr4;
    ULONG_PTR Efer;
    ULONG_PTR Star;
    ULONG_PTR Lstar;
    ULONG_PTR SyscallMask;
    ULONG_PTR ThreadId;
    ULONG_PTR RawThreadId;
    ULONG_PTR ThreadProcess;
    ULONG_PTR KernelBase;
    ULONG_PTR KernelSize;
    ULONG_PTR OwnSectionBase;
    ULONG_PTR ActiveMask;
    ULONG ProcessesInList;
    ULONG SystemInList;
    ULONG SelfInList;
    ULONG ModulesInList;
    ULONG OwnModuleInList;
    ULONG PreviousMode;
    ULONG NumberProcessors;
    ULONG ActiveProcessors;
    CHAR ImageName[16];
    WCHAR FirstModule[16];
} SOGEN_OBJECTS;

// What the driver was told of threads and images since NOTIFY_START, and how its registrations went.
typedef struct _SOGEN_NOTIFY
{
    NTSTATUS ThreadStatus;
    NTSTATUS ImageStatus;
    NTSTATUS ProcessStatus;
    NTSTATUS ProcessExStatus;
    NTSTATUS DuplicateStatus;
    NTSTATUS RemoveAgainStatus;
    LONG ThreadsCreated;
    LONG ThreadsExited;
    LONG Images;
    ULONG ImageMatched;
    ULONG ImageProperties;
    ULONG Reserved;
    ULONG_PTR CreatedThread;
    ULONG_PTR CreatedThreadProcess;
    ULONG_PTR CreatingThread;
    ULONG_PTR ExitedThread;
    ULONG_PTR ExitingThread;

    ULONG_PTR ImageBase;
    ULONG_PTR ImageSize;
    ULONG_PTR ImageProcess;
    WCHAR ImageName[96];
} SOGEN_NOTIFY;

typedef struct _SOGEN_NOTIFY_REQUEST
{
    ULONG Command;

    // The end of the name of the image to look out for.
    WCHAR ImageSuffix[30];
} SOGEN_NOTIFY_REQUEST;

typedef struct _IMAGE_INFO
{
    ULONG Properties;
    PVOID ImageBase;
    ULONG ImageSelector;
    SIZE_T ImageSize;
    ULONG ImageSectionNumber;
} IMAGE_INFO;

#pragma pack(push, 1)

typedef struct _DESCRIPTOR_TABLE
{
    USHORT Limit;
    ULONG_PTR Base;
} DESCRIPTOR_TABLE;

#pragma pack(pop)

typedef struct _DEVICE_EXTENSION
{
    volatile LONG OpenCount;
    ULONG EntryChecks;
    KEVENT WorkDone;
    volatile LONG WorkValue;
    ULONG StoredLength;
    UCHAR Stored[64];
} DEVICE_EXTENSION;

typedef struct _PROCESS_BASIC_INFORMATION
{
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

typedef void (*PIO_WORKITEM_ROUTINE)(PDEVICE_OBJECT DeviceObject, PVOID Context);

__declspec(dllimport) ULONG DbgPrint(const char* format, ...);

__declspec(dllimport) NTSTATUS IoCreateDevice(
    PDRIVER_OBJECT driver,
    ULONG extension_size,
    PUNICODE_STRING name,
    ULONG type,
    ULONG characteristics,
    BOOLEAN exclusive,
    PDEVICE_OBJECT* device
);

__declspec(dllimport) void IoDeleteDevice(PDEVICE_OBJECT device);
__declspec(dllimport) NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING link, PUNICODE_STRING target);
__declspec(dllimport) NTSTATUS IoDeleteSymbolicLink(PUNICODE_STRING link);
__declspec(dllimport) void __fastcall IofCompleteRequest(PIRP irp, CHAR boost);
__declspec(dllimport) NTSTATUS __fastcall IofCallDriver(PDEVICE_OBJECT device, PIRP irp);
__declspec(dllimport) PIRP IoAllocateIrp(CHAR stack_size, BOOLEAN charge_quota);
__declspec(dllimport) void IoFreeIrp(PIRP irp);
__declspec(dllimport) PVOID IoAllocateWorkItem(PDEVICE_OBJECT device);
__declspec(dllimport) void IoQueueWorkItem(PVOID item, PIO_WORKITEM_ROUTINE routine, int queue_type, PVOID context);
__declspec(dllimport) void IoFreeWorkItem(PVOID item);
__declspec(dllimport) void KeInitializeEvent(KEVENT* event, int type, BOOLEAN state);
__declspec(dllimport) LONG KeSetEvent(KEVENT* event, LONG increment, BOOLEAN wait);

__declspec(dllimport) NTSTATUS
KeWaitForSingleObject(PVOID object, int reason, CHAR mode, BOOLEAN alertable, LONGLONG* timeout);

__declspec(dllimport) void KeInitializeTimer(PVOID timer);
__declspec(dllimport) BOOLEAN KeSetTimer(PVOID timer, LONGLONG due_time, PVOID dpc);
__declspec(dllimport) BOOLEAN KeCancelTimer(PVOID timer);
__declspec(dllimport) BOOLEAN KeReadStateTimer(PVOID timer);
__declspec(dllimport) PVOID ExAllocatePoolWithTag(int pool_type, SIZE_T size, ULONG tag);
__declspec(dllimport) void ExFreePoolWithTag(PVOID pointer, ULONG tag);

__declspec(dllimport) PVOID
MmMapLockedPagesSpecifyCache(MDL* mdl, CHAR mode, int cache, PVOID address, ULONG bug_check, ULONG priority);

__declspec(dllimport) PVOID MmGetSystemRoutineAddress(PUNICODE_STRING name);
__declspec(dllimport) HANDLE PsGetCurrentProcessId(void);
__declspec(dllimport) HANDLE PsGetCurrentThreadId(void);
__declspec(dllimport) HANDLE PsGetProcessId(PVOID process);
__declspec(dllimport) PVOID IoGetCurrentProcess(void);
__declspec(dllimport) ULONG KeQueryActiveProcessorCount(ULONG_PTR* active_processors);

typedef void (*PCREATE_THREAD_NOTIFY_ROUTINE)(HANDLE process_id, HANDLE thread_id, BOOLEAN create);
typedef void (*PLOAD_IMAGE_NOTIFY_ROUTINE)(PUNICODE_STRING name, HANDLE process_id, IMAGE_INFO* info);
typedef void (*PCREATE_PROCESS_NOTIFY_ROUTINE)(HANDLE parent_id, HANDLE process_id, BOOLEAN create);

__declspec(dllimport) NTSTATUS PsSetCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE routine);
__declspec(dllimport) NTSTATUS PsRemoveCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE routine);
__declspec(dllimport) NTSTATUS PsSetLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine);
__declspec(dllimport) NTSTATUS PsRemoveLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine);
__declspec(dllimport) NTSTATUS PsSetCreateProcessNotifyRoutine(PCREATE_PROCESS_NOTIFY_ROUTINE routine, BOOLEAN remove);

// The extended routine has other arguments. It is only ever refused here, so it is declared with these.
__declspec(dllimport) NTSTATUS
PsSetCreateProcessNotifyRoutineEx(PCREATE_PROCESS_NOTIFY_ROUTINE routine, BOOLEAN remove);

typedef void (*PKSTART_ROUTINE)(PVOID context);

__declspec(dllimport) NTSTATUS PsCreateSystemThread(
    HANDLE* thread,
    ULONG access,
    PVOID attributes,
    HANDLE process,
    ULONG_PTR* client_id,
    PKSTART_ROUTINE routine,
    PVOID context
);

__declspec(dllimport) NTSTATUS PsTerminateSystemThread(NTSTATUS status);
__declspec(dllimport) NTSTATUS ZwClose(HANDLE handle);

__declspec(dllimport) LIST_ENTRY PsLoadedModuleList;
__declspec(dllimport) PVOID PsInitialSystemProcess;
__declspec(dllimport) CHAR KeNumberProcessors;

unsigned long __cdecl _exception_code(void);
__declspec(dllimport) void RtlInitUnicodeString(PUNICODE_STRING destination, const WCHAR* source);
__declspec(dllimport) void RtlFreeUnicodeString(PUNICODE_STRING string);

__declspec(dllimport) NTSTATUS
ZwQueryInformationProcess(HANDLE process, int information_class, PVOID information, ULONG length, ULONG* return_length);

static UNICODE_STRING g_device_name =
    {sizeof(L"\\Device\\SogenTest") - 2, sizeof(L"\\Device\\SogenTest"), L"\\Device\\SogenTest"};

static UNICODE_STRING g_link_name =
    {sizeof(L"\\DosDevices\\SogenTest") - 2, sizeof(L"\\DosDevices\\SogenTest"), L"\\DosDevices\\SogenTest"};

// --- callbacks for the handles to processes and threads, and for the registry ---------------------------------------

#define STATUS_ACCESS_DENIED     ((NTSTATUS)0xC0000022L)
#define STATUS_CALLBACK_BYPASS   ((NTSTATUS)0xC0000503L)

#define CALLBACKS_QUERY          0
#define CALLBACKS_WATCH_HANDLES  1
#define CALLBACKS_LEAVE_HANDLES  2
#define CALLBACKS_WATCH_REGISTRY 3
#define CALLBACKS_LEAVE_REGISTRY 4

// What the callbacks saw, for the client to check.
typedef struct _SOGEN_CALLBACKS
{
    NTSTATUS ObjectStatus;
    NTSTATUS RegistryStatus;
    ULONG ProcessPre;
    ULONG ProcessPost;
    ULONG ThreadPre;
    ULONG ThreadPost;
    ULONG Duplicates;

    // Of the latest handle to a process: the access that was asked for, and the access that was left of it.
    ULONG OriginalAccess;
    ULONG GrantedAccess;

    // Bit 0 the object was the calling process, bit 1 the context of the registration arrived, bit 2 the context a
    // callback left before the operation came back to it afterwards, bit 3 the type was the type of processes.
    ULONG ObjectChecks;

    // The low word counts the callbacks before the operation, the high word the ones after it.
    ULONG KeyCreates;
    ULONG KeyOpens;
    ULONG ValueSets;
    ULONG ValueQueries;
    ULONG Refused;

    // Bit 0 the key had the test key's name, bit 1 the value's type and size were the caller's, bit 2 afterwards the
    // callback was handed the structure of before and its own context, bit 3 the operation's status was success.
    ULONG RegistryChecks;
} SOGEN_CALLBACKS;

typedef struct _OB_PRE_OPERATION_INFORMATION
{
    ULONG Operation;
    ULONG Flags;
    PVOID Object;
    PVOID ObjectType;
    PVOID CallContext;

    // DesiredAccess, OriginalDesiredAccess and, for a copy, the processes it goes from and to.
    ULONG* Parameters;
} OB_PRE_OPERATION_INFORMATION;

typedef struct _OB_POST_OPERATION_INFORMATION
{
    ULONG Operation;
    ULONG Flags;
    PVOID Object;
    PVOID ObjectType;
    PVOID CallContext;
    NTSTATUS ReturnStatus;

    // GrantedAccess
    ULONG* Parameters;
} OB_POST_OPERATION_INFORMATION;

typedef ULONG (*POB_PRE_OPERATION_CALLBACK)(PVOID context, OB_PRE_OPERATION_INFORMATION* info);
typedef void (*POB_POST_OPERATION_CALLBACK)(PVOID context, OB_POST_OPERATION_INFORMATION* info);

typedef struct _OB_OPERATION_REGISTRATION
{
    PVOID* ObjectType;
    ULONG Operations;
    POB_PRE_OPERATION_CALLBACK PreOperation;
    POB_POST_OPERATION_CALLBACK PostOperation;
} OB_OPERATION_REGISTRATION;

typedef struct _OB_CALLBACK_REGISTRATION
{
    USHORT Version;
    USHORT OperationRegistrationCount;
    UNICODE_STRING Altitude;
    PVOID RegistrationContext;
    OB_OPERATION_REGISTRATION* OperationRegistration;
} OB_CALLBACK_REGISTRATION;

_Static_assert(sizeof(OB_PRE_OPERATION_INFORMATION) == 0x28, "OB_PRE_OPERATION_INFORMATION");
_Static_assert(offsetof(OB_POST_OPERATION_INFORMATION, Parameters) == 0x28, "OB_POST_OPERATION_INFORMATION.Parameters");
_Static_assert(sizeof(OB_OPERATION_REGISTRATION) == 0x20, "OB_OPERATION_REGISTRATION");

_Static_assert(
    offsetof(OB_CALLBACK_REGISTRATION, OperationRegistration) == 0x20,
    "OB_CALLBACK_REGISTRATION.OperationRegistration"
);

typedef struct _REG_SET_VALUE_KEY_INFORMATION
{
    PVOID Object;
    PUNICODE_STRING ValueName;
    ULONG TitleIndex;
    ULONG Type;
    PVOID Data;
    ULONG DataSize;
    PVOID CallContext;
    PVOID ObjectContext;
    PVOID Reserved;
} REG_SET_VALUE_KEY_INFORMATION;

typedef struct _REG_POST_OPERATION_INFORMATION
{
    PVOID Object;
    NTSTATUS Status;
    PVOID PreInformation;
    NTSTATUS ReturnStatus;
    PVOID CallContext;
    PVOID ObjectContext;
    PVOID Reserved;
} REG_POST_OPERATION_INFORMATION;

_Static_assert(
    offsetof(REG_SET_VALUE_KEY_INFORMATION, CallContext) == 0x28,
    "REG_SET_VALUE_KEY_INFORMATION.CallContext"
);

_Static_assert(
    offsetof(REG_POST_OPERATION_INFORMATION, CallContext) == 0x20,
    "REG_POST_OPERATION_INFORMATION.CallContext"
);

__declspec(dllimport) NTSTATUS ObRegisterCallbacks(OB_CALLBACK_REGISTRATION* registration, PVOID* handle);
__declspec(dllimport) void ObUnRegisterCallbacks(PVOID handle);

__declspec(dllimport) NTSTATUS CmRegisterCallbackEx(
    NTSTATUS (*function)(PVOID, PVOID, PVOID),
    PUNICODE_STRING altitude,
    PVOID driver,
    PVOID context,
    LONGLONG* cookie,
    PVOID reserved
);

__declspec(dllimport) NTSTATUS CmUnRegisterCallback(LONGLONG cookie);

__declspec(dllimport) NTSTATUS CmCallbackGetKeyObjectIDEx(
    LONGLONG* cookie,
    PVOID object,
    ULONG_PTR* object_id,
    const UNICODE_STRING** object_name,
    ULONG flags
);

__declspec(dllimport) void CmCallbackReleaseKeyObjectIDEx(const UNICODE_STRING* object_name);

__declspec(dllimport) PVOID PsProcessType;
__declspec(dllimport) PVOID PsThreadType;

static SOGEN_CALLBACKS g_callbacks;
static OB_OPERATION_REGISTRATION g_operations[2];
static PVOID g_object_registration;
static LONGLONG g_registry_cookie;
static BOOLEAN g_registry_watched;

static WCHAR g_handle_altitude[] = L"321000";
static WCHAR g_registry_altitude[] = L"380010";

static const WCHAR g_test_key[] = L"SogenCallbackTest";

// Takes the right to write the process's memory out of every handle to a process, and the right to suspend out of
// every handle to a thread - what a driver that protects a process does.
static ULONG object_pre_callback(PVOID context, OB_PRE_OPERATION_INFORMATION* info)
{
    if (context == &g_callbacks)
    {
        g_callbacks.ObjectChecks |= 2;
    }

    if (info->Operation == 2)
    {
        ++g_callbacks.Duplicates;
    }

    if (info->ObjectType == PsProcessType)
    {
        ++g_callbacks.ProcessPre;
        g_callbacks.ObjectChecks |= 8;

        if (info->Object == IoGetCurrentProcess())
        {
            g_callbacks.ObjectChecks |= 1;
        }

        g_callbacks.OriginalAccess = info->Parameters[1];
        info->Parameters[0] &= ~0x20UL;
    }
    else
    {
        ++g_callbacks.ThreadPre;
        info->Parameters[0] &= ~0x2UL;
    }

    info->CallContext = (PVOID)(ULONG_PTR)(0x5000 + info->Operation);

    return 0;
}

static void object_post_callback(PVOID context, OB_POST_OPERATION_INFORMATION* info)
{
    (void)context;

    if (info->ObjectType == PsProcessType)
    {
        ++g_callbacks.ProcessPost;
        g_callbacks.GrantedAccess = info->Parameters[0];
    }
    else
    {
        ++g_callbacks.ThreadPost;
    }

    if (info->CallContext == (PVOID)(ULONG_PTR)(0x5000 + info->Operation))
    {
        g_callbacks.ObjectChecks |= 4;
    }
}

static WCHAR fold(const WCHAR character)
{
    return character >= L'A' && character <= L'Z' ? (WCHAR)(character + 32) : character;
}

// Whether the string ends with the text, whatever the case of its letters.
static BOOLEAN ends_with(const UNICODE_STRING* string, const WCHAR* text, const USHORT characters)
{
    if (!string || !string->Buffer || string->Length / sizeof(WCHAR) < characters)
    {
        return 0;
    }

    const WCHAR* end = string->Buffer + string->Length / sizeof(WCHAR) - characters;

    for (USHORT i = 0; i < characters; ++i)
    {
        if (fold(end[i]) != fold(text[i]))
        {
            return 0;
        }
    }

    return 1;
}

#define ENDS_WITH(string, text) ends_with(string, text, (USHORT)(sizeof(text) / sizeof(WCHAR) - 1))

static BOOLEAN is_test_key(PVOID object)
{
    const UNICODE_STRING* name = 0;

    if (!object || !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_registry_cookie, object, 0, &name, 0)))
    {
        return 0;
    }

    const BOOLEAN result = ENDS_WITH(name, g_test_key);

    CmCallbackReleaseKeyObjectIDEx(name);

    return result;
}

// Watches the test key: counts what happens to it, refuses the value named "Refused" and takes over the one named
// "Bypassed", which then is not written.
static NTSTATUS registry_callback(PVOID context, PVOID argument1, PVOID argument2)
{
    (void)context;

    switch ((ULONG)(ULONG_PTR)argument1)
    {
    case 26: // RegNtPreCreateKeyEx: the structure begins with the name
        if (ENDS_WITH(*(const UNICODE_STRING**)argument2, g_test_key))
        {
            g_callbacks.KeyCreates += 1;
        }

        break;

    case 27: // RegNtPostCreateKeyEx
        if (is_test_key(((REG_POST_OPERATION_INFORMATION*)argument2)->Object))
        {
            g_callbacks.KeyCreates += 0x10000;
        }

        break;

    case 28: // RegNtPreOpenKeyEx
        if (ENDS_WITH(*(const UNICODE_STRING**)argument2, g_test_key))
        {
            g_callbacks.KeyOpens += 1;
        }

        break;

    case 29: // RegNtPostOpenKeyEx
        if (is_test_key(((REG_POST_OPERATION_INFORMATION*)argument2)->Object))
        {
            g_callbacks.KeyOpens += 0x10000;
        }

        break;

    case 1: { // RegNtPreSetValueKey
        REG_SET_VALUE_KEY_INFORMATION* info = (REG_SET_VALUE_KEY_INFORMATION*)argument2;

        if (!is_test_key(info->Object))
        {
            break;
        }

        g_callbacks.ValueSets += 1;
        g_callbacks.RegistryChecks |= 1;

        if (info->Type == 4 && info->DataSize == sizeof(ULONG))
        {
            g_callbacks.RegistryChecks |= 2;
        }

        info->CallContext = (PVOID)(ULONG_PTR)0x7E57;

        if (ENDS_WITH(info->ValueName, L"Refused"))
        {
            ++g_callbacks.Refused;
            return STATUS_ACCESS_DENIED;
        }

        if (ENDS_WITH(info->ValueName, L"Bypassed"))
        {
            ++g_callbacks.Refused;
            return STATUS_CALLBACK_BYPASS;
        }

        break;
    }

    case 16: { // RegNtPostSetValueKey
        const REG_POST_OPERATION_INFORMATION* post = (const REG_POST_OPERATION_INFORMATION*)argument2;

        if (!is_test_key(post->Object))
        {
            break;
        }

        g_callbacks.ValueSets += 0x10000;

        if (post->PreInformation && ((const REG_SET_VALUE_KEY_INFORMATION*)post->PreInformation)->Object == post->Object
            && post->CallContext == (PVOID)(ULONG_PTR)0x7E57)
        {
            g_callbacks.RegistryChecks |= 4;
        }

        if (post->Status == STATUS_SUCCESS)
        {
            g_callbacks.RegistryChecks |= 8;
        }

        break;
    }

    case 8: // RegNtPreQueryValueKey: the structure begins with the key
        if (is_test_key(*(PVOID*)argument2))
        {
            ++g_callbacks.ValueQueries;
        }

        break;

    default:
        break;
    }

    return STATUS_SUCCESS;
}

static void leave_handles(void)
{
    if (g_object_registration)
    {
        ObUnRegisterCallbacks(g_object_registration);
        g_object_registration = 0;
    }
}

static void leave_registry(void)
{
    if (g_registry_watched)
    {
        CmUnRegisterCallback(g_registry_cookie);
        g_registry_watched = 0;
    }
}

static void run_callback_command(const ULONG command, const PDRIVER_OBJECT driver)
{
    if (command == CALLBACKS_WATCH_HANDLES && !g_object_registration)
    {
        memset(&g_callbacks, 0, sizeof(g_callbacks));

        for (int i = 0; i < 2; ++i)
        {
            g_operations[i].ObjectType = i == 0 ? &PsProcessType : &PsThreadType;

            // OB_OPERATION_HANDLE_CREATE and OB_OPERATION_HANDLE_DUPLICATE
            g_operations[i].Operations = 3;
            g_operations[i].PreOperation = object_pre_callback;
            g_operations[i].PostOperation = object_post_callback;
        }

        OB_CALLBACK_REGISTRATION registration = {0};
        registration.Version = 0x100;
        registration.OperationRegistrationCount = 2;
        registration.Altitude.Buffer = g_handle_altitude;
        registration.Altitude.Length = sizeof(g_handle_altitude) - sizeof(WCHAR);
        registration.Altitude.MaximumLength = sizeof(g_handle_altitude);
        registration.RegistrationContext = &g_callbacks;
        registration.OperationRegistration = g_operations;

        g_callbacks.ObjectStatus = ObRegisterCallbacks(&registration, &g_object_registration);
    }
    else if (command == CALLBACKS_LEAVE_HANDLES)
    {
        leave_handles();
    }
    else if (command == CALLBACKS_WATCH_REGISTRY && !g_registry_watched)
    {
        UNICODE_STRING altitude = {
            sizeof(g_registry_altitude) - sizeof(WCHAR),
            sizeof(g_registry_altitude),
            g_registry_altitude,
        };

        g_callbacks.RegistryStatus = CmRegisterCallbackEx(
            registry_callback, &altitude, driver, 0, &g_registry_cookie, 0
        );

        g_registry_watched = NT_SUCCESS(g_callbacks.RegistryStatus);
    }
    else if (command == CALLBACKS_LEAVE_REGISTRY)
    {
        leave_registry();
    }
}

// --- the security of the platform: secure boot, code integrity, virtualization-based security, the TPM -------------

// What the kernel told the driver, for the client to check.
typedef struct _SOGEN_PLATFORM
{
    NTSTATUS SecureBootStatus;
    UCHAR SecureBoot[2];
    UCHAR Reserved[2];
    ULONG CodeIntegrity;
    ULONG IsolatedUserMode;

    // The firmware's SecureBoot variable: the status of reading it, its value, and its attributes.
    NTSTATUS VariableStatus;
    ULONG Variable;
    ULONG VariableAttributes;

    // The TPM: the result of asking for the device, its version, the result of making a context and of a command.
    ULONG TbsDevice;
    ULONG TpmVersion;
    ULONG TbsContext;
    ULONG TbsSubmit;

    // TPM2_GetCapability: the response code, the family and the manufacturer.
    ULONG TpmResponse;
    ULONG TpmFamily;
    ULONG TpmManufacturer;

    // TPM2_ReadPublic of the endorsement key: the response code and the size of the key's modulus.
    ULONG EndorsementResponse;
    ULONG EndorsementModulus;

    // CPUID: the hypervisor bit, and the first letters of the hypervisor's name.
    ULONG HypervisorBit;
    ULONG HypervisorName;

    // Code that was written into the pool: 1 when it ran, 2 when running it was an access violation.
    ULONG PoolExecution;
} SOGEN_PLATFORM;

__declspec(dllimport) NTSTATUS
ZwQuerySystemInformation(int information_class, PVOID information, ULONG length, ULONG* return_length);

__declspec(dllimport) NTSTATUS ExGetFirmwareEnvironmentVariable(
    PUNICODE_STRING name,
    const UCHAR* vendor,
    PVOID value,
    ULONG* length,
    ULONG* attributes
);

__declspec(dllimport) ULONG Tbsi_GetDeviceInfo(ULONG size, PVOID info);
__declspec(dllimport) ULONG Tbsi_Context_Create(const ULONG* parameters, PVOID* context);
__declspec(dllimport) ULONG Tbsip_Context_Close(PVOID context);

__declspec(dllimport) ULONG Tbsip_Submit_Command(
    PVOID context,
    ULONG locality,
    ULONG priority,
    const UCHAR* command,
    ULONG command_size,
    UCHAR* result,
    ULONG* result_size
);

static ULONG big_endian(const UCHAR* bytes, const int count)
{
    ULONG value = 0;

    for (int i = 0; i < count; ++i)
    {
        value = (value << 8) | bytes[i];
    }

    return value;
}

static void describe_platform(SOGEN_PLATFORM* platform)
{
    memset(platform, 0, sizeof(*platform));

    // SystemSecureBootInformation, SystemCodeIntegrityInformation, SystemIsolatedUserModeInformation
    platform->SecureBootStatus = ZwQuerySystemInformation(145, platform->SecureBoot, sizeof(platform->SecureBoot), 0);

    ULONG integrity[2] = {sizeof(integrity), 0};

    if (NT_SUCCESS(ZwQuerySystemInformation(103, integrity, sizeof(integrity), 0)))
    {
        platform->CodeIntegrity = integrity[1];
    }

    ULONG isolated[4] = {0};

    if (NT_SUCCESS(ZwQuerySystemInformation(165, isolated, sizeof(isolated), 0)))
    {
        platform->IsolatedUserMode = isolated[0];
    }

    // EFI_GLOBAL_VARIABLE
    static const UCHAR global_variable[16] = {
        0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C
    };

    static WCHAR secure_boot[] = L"SecureBoot";
    UNICODE_STRING name = {sizeof(secure_boot) - sizeof(WCHAR), sizeof(secure_boot), secure_boot};
    UCHAR value = 0xFF;
    ULONG length = sizeof(value);

    platform->VariableStatus = ExGetFirmwareEnvironmentVariable(
        &name, global_variable, &value, &length, &platform->VariableAttributes
    );

    platform->Variable = value;

    // TPM_DEVICE_INFO: the version of the structure, of the TPM, its interface and its revision.
    ULONG device[4] = {0};
    platform->TbsDevice = Tbsi_GetDeviceInfo(sizeof(device), device);
    platform->TpmVersion = device[1];

    // TBS_CONTEXT_PARAMS2: version 2, with a TPM 2.0.
    const ULONG parameters[2] = {2, 4};
    PVOID context = 0;

    platform->TbsContext = Tbsi_Context_Create(parameters, &context);

    if (platform->TbsContext == 0)
    {
        // TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_FAMILY_INDICATOR, 6)
        static const UCHAR get_capability[] = {0x80, 0x01, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x01, 0x7A, 0x00,
                                               0x00, 0x00, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x06};

        UCHAR response[512];
        ULONG size = sizeof(response);

        memset(response, 0, sizeof(response));

        platform->TbsSubmit = Tbsip_Submit_Command(
            context, 0, 100, get_capability, sizeof(get_capability), response, &size
        );

        if (platform->TbsSubmit == 0 && size >= 67)
        {
            platform->TpmResponse = big_endian(response + 6, 4);
            platform->TpmFamily = big_endian(response + 23, 4);
            platform->TpmManufacturer = big_endian(response + 63, 4);
        }

        // TPM2_ReadPublic(0x81010001), the endorsement key. The modulus is the last field of its public area.
        static const UCHAR read_public[] = {
            0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x73, 0x81, 0x01, 0x00, 0x01
        };

        size = sizeof(response);
        memset(response, 0, sizeof(response));

        if (Tbsip_Submit_Command(context, 0, 100, read_public, sizeof(read_public), response, &size) == 0 && size >= 70)
        {
            platform->EndorsementResponse = big_endian(response + 6, 4);
            platform->EndorsementModulus = big_endian(response + 68, 2);
        }
        else
        {
            platform->EndorsementResponse = 0xFFFFFFFF;
        }

        Tbsip_Context_Close(context);
    }

    int registers[4];
    __cpuid(registers, 1);
    platform->HypervisorBit = ((ULONG)registers[2] >> 31) & 1;
    __cpuid(registers, 0x40000000);
    platform->HypervisorName = (ULONG)registers[1];

    // What memory integrity is about: a page that was written is not executed. The pool is written, so code in it
    // does not run. mov eax, 0x5A5A; ret
    static const UCHAR code[] = {0xB8, 0x5A, 0x5A, 0x00, 0x00, 0xC3};
    UCHAR* pool = (UCHAR*)ExAllocatePoolWithTag(0, 0x100, 'tgoS');

    if (pool)
    {
        memcpy(pool, code, sizeof(code));

        __try
        {
            platform->PoolExecution = ((ULONG (*)(void))pool)() == 0x5A5A ? 1 : 0;
        }
        __except (1)
        {
            platform->PoolExecution = 2;
        }

        ExFreePoolWithTag(pool, 'tgoS');
    }
}

// --- the machine under the driver: the processor's control region, the images of the kernel, its primitives ---------

// Where Windows keeps what a driver reads through GS (KPCR, and the KPRCB at 0x180 of it).
#define KPCR_GDT_BASE     0x0
#define KPCR_SELF         0x18
#define KPCR_CURRENT_PRCB 0x20
#define KPCR_LOCK_ARRAY   0x28
#define KPCR_USED_SELF    0x30
#define KPCR_IDT_BASE     0x38
#define KPCR_PRCB         0x180
#define KPRCB_THREAD      0x8
#define KPRCB_NUMBER      0x24

// KSPIN_LOCK_QUEUE_NUMBER: LockQueueNonPagedPoolLock
#define QUEUED_LOCK       6

typedef struct _SOGEN_MACHINE
{
    // The processor control region, as GS has it.
    ULONG_PTR PcrSelf;
    ULONG_PTR PcrPrcb;
    ULONG_PTR PcrTeb;
    ULONG_PTR PcrIdt;
    ULONG_PTR PcrGdt;
    ULONG_PTR PcrThread;

    // What the kernel and the processor say of the same things.
    ULONG_PTR CurrentThread;
    ULONG_PTR Idt;
    ULONG_PTR Gdt;
    ULONG PrcbNumber;
    ULONG ProcessorNumber;

    // RtlPcToFileHeader: for a queued spin lock of the kernel, for a routine of the kernel, for a routine of this
    // driver and for an address of the program.
    ULONG_PTR LockImage;
    ULONG_PTR KernelImage;
    ULONG_PTR KernelBase;
    ULONG_PTR OwnImage;
    ULONG_PTR OwnBase;
    ULONG_PTR UserImage;

    // The export directory of the kernel: how many names, and whether RtlInitUnicodeString is one, inside the image.
    ULONG KernelExports;
    ULONG ExportInsideImage;

    // MmGetSystemRoutineAddress: a routine the kernel exports, one that only ntdll has, and one nobody has.
    ULONG_PTR KernelRoutine;
    ULONG_PTR ForeignRoutine;
    ULONG_PTR MissingRoutine;

    // Whether CI.dll and cng.sys are among the loaded modules and export what theirs do.
    ULONG CodeIntegrityExport;
    ULONG CngExport;

    // Rundown protection, plain and aware of caches: bit 0 for getting in, bit 1 for getting in after the rundown,
    // bit 2 for getting in after it was initialized again.
    ULONG Rundown;
    ULONG CacheAwareRundown;

    // A mutant taken twice by its owner and released twice.
    NTSTATUS MutantFirst;
    NTSTATUS MutantSecond;
    LONG MutantFirstRelease;
    LONG MutantSecondRelease;
    LONG MutantState;
    ULONG Reserved;
    ULONG_PTR MutantOwner;

    // IoCreateFileEx on a file of the system.
    NTSTATUS FileStatus;

    // MmAllocatePagesForMdl: the size of the list, and whether what was written through its mapping is read back.
    ULONG PageBytes;
    ULONG PagesKeep;
    ULONG ImagePathLength;

    // The path of this driver's image, as its entry in the list of loaded modules has it.
    WCHAR ImagePath[128];
} SOGEN_MACHINE;

typedef struct _KMUTANT
{
    DISPATCHER_HEADER Header;
    LIST_ENTRY MutantListEntry;
    PVOID OwnerThread;
    UCHAR Abandoned;
    UCHAR ApcDisable;
} KMUTANT;

typedef struct _OBJECT_ATTRIBUTES
{
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

__declspec(dllimport) PVOID RtlPcToFileHeader(PVOID address, PVOID* base);
__declspec(dllimport) ULONG KeGetCurrentProcessorNumberEx(PVOID number);
__declspec(dllimport) PVOID PsGetCurrentThread(void);
__declspec(dllimport) void ExInitializeRundownProtection(ULONG_PTR* rundown);
__declspec(dllimport) void ExReInitializeRundownProtection(ULONG_PTR* rundown);
__declspec(dllimport) BOOLEAN ExAcquireRundownProtection(ULONG_PTR* rundown);
__declspec(dllimport) void ExReleaseRundownProtection(ULONG_PTR* rundown);
__declspec(dllimport) void ExWaitForRundownProtectionRelease(ULONG_PTR* rundown);
__declspec(dllimport) PVOID ExAllocateCacheAwareRundownProtection(int pool_type, ULONG tag);
__declspec(dllimport) void ExFreeCacheAwareRundownProtection(PVOID rundown);
__declspec(dllimport) BOOLEAN ExAcquireRundownProtectionCacheAware(PVOID rundown);
__declspec(dllimport) void ExReleaseRundownProtectionCacheAware(PVOID rundown);
__declspec(dllimport) void ExWaitForRundownProtectionReleaseCacheAware(PVOID rundown);
__declspec(dllimport) void KeInitializeMutant(KMUTANT* mutant, BOOLEAN initial_owner);
__declspec(dllimport) LONG KeReleaseMutant(KMUTANT* mutant, LONG increment, BOOLEAN abandoned, BOOLEAN wait);

__declspec(dllimport) NTSTATUS IoCreateFileEx(
    HANDLE* file,
    ULONG access,
    OBJECT_ATTRIBUTES* attributes,
    IO_STATUS_BLOCK* status_block,
    LONGLONG* allocation_size,
    ULONG file_attributes,
    ULONG share_access,
    ULONG disposition,
    ULONG create_options,
    PVOID ea_buffer,
    ULONG ea_length,
    int create_file_type,
    PVOID internal_parameters,
    ULONG options,
    PVOID driver_context
);

__declspec(dllimport) MDL* MmAllocatePagesForMdl(
    LONGLONG low_address,
    LONGLONG high_address,
    LONGLONG skip_bytes,
    SIZE_T total_bytes
);

__declspec(dllimport) void MmFreePagesFromMdl(MDL* mdl);
__declspec(dllimport) void MmUnmapLockedPages(PVOID address, MDL* mdl);

static BOOLEAN same_text(const char* left, const char* right)
{
    while (*left && *left == *right)
    {
        ++left;
        ++right;
    }

    return *left == *right;
}

// The export of an image by its name, found the way a driver finds it that does not ask the kernel: in the image's
// export directory. The number of names goes to count.
static const UCHAR* find_image_export(const UCHAR* base, const char* name, ULONG* count)
{
    const ULONG headers = *(const ULONG*)(base + 0x3C);
    const ULONG directory_rva = *(const ULONG*)(base + headers + 0x18 + 112);

    if (!directory_rva)
    {
        return 0;
    }

    const UCHAR* directory = base + directory_rva;
    const ULONG names = *(const ULONG*)(directory + 24);
    const ULONG* functions = (const ULONG*)(base + *(const ULONG*)(directory + 28));
    const ULONG* name_rvas = (const ULONG*)(base + *(const ULONG*)(directory + 32));
    const USHORT* ordinals = (const USHORT*)(base + *(const ULONG*)(directory + 36));

    if (count)
    {
        *count = names;
    }

    for (ULONG i = 0; i < names; ++i)
    {
        if (same_text((const char*)(base + name_rvas[i]), name))
        {
            return base + functions[ordinals[i]];
        }
    }

    return 0;
}

static const KLDR_DATA_TABLE_ENTRY* find_loaded_module(const WCHAR* name, const USHORT characters)
{
    for (const LIST_ENTRY* link = PsLoadedModuleList.Flink; link != &PsLoadedModuleList; link = link->Flink)
    {
        const KLDR_DATA_TABLE_ENTRY* entry = (const KLDR_DATA_TABLE_ENTRY*)link;

        if (entry->BaseDllName.Length == characters * sizeof(WCHAR) && ends_with(&entry->BaseDllName, name, characters))
        {
            return entry;
        }
    }

    return 0;
}

#define FIND_LOADED_MODULE(name) find_loaded_module(name, (USHORT)(sizeof(name) / sizeof(WCHAR) - 1))

static ULONG try_rundown(ULONG_PTR* rundown)
{
    ULONG result = 0;

    ExInitializeRundownProtection(rundown);

    if (ExAcquireRundownProtection(rundown))
    {
        result |= 1;
        ExReleaseRundownProtection(rundown);
    }

    ExWaitForRundownProtectionRelease(rundown);

    if (ExAcquireRundownProtection(rundown))
    {
        result |= 2;
        ExReleaseRundownProtection(rundown);
    }

    ExReInitializeRundownProtection(rundown);

    if (ExAcquireRundownProtection(rundown))
    {
        result |= 4;
        ExReleaseRundownProtection(rundown);
    }

    return result;
}

static ULONG try_cache_aware_rundown(void)
{
    ULONG result = 0;
    PVOID rundown = ExAllocateCacheAwareRundownProtection(0, 'tgoS');

    if (!rundown)
    {
        return 0x80000000;
    }

    if (ExAcquireRundownProtectionCacheAware(rundown))
    {
        result |= 1;
        ExReleaseRundownProtectionCacheAware(rundown);
    }

    ExWaitForRundownProtectionReleaseCacheAware(rundown);

    if (ExAcquireRundownProtectionCacheAware(rundown))
    {
        result |= 2;
        ExReleaseRundownProtectionCacheAware(rundown);
    }

    ExFreeCacheAwareRundownProtection(rundown);

    return result;
}

// An RDMSR or a WRMSR the program asks for, and what came of it: the value, and the exception the instruction raised.
typedef struct _SOGEN_MSR_ACCESS
{
    ULONG Index;
    ULONG Write;
    unsigned long long Value;
    NTSTATUS Status;
    ULONG Reserved;
} SOGEN_MSR_ACCESS;

// The fields of this driver's image header that the list of loaded modules repeats, and the accesses.
typedef struct _SOGEN_REGISTERS
{
    ULONG ImageChecksum;
    ULONG ImageTimeDateStamp;
    ULONG Count;
    ULONG Reserved;
    SOGEN_MSR_ACCESS Accesses[16];
} SOGEN_REGISTERS;

static void access_registers(const PDRIVER_OBJECT driver, SOGEN_REGISTERS* registers)
{
    const UCHAR* base = (const UCHAR*)driver->DriverStart;
    const ULONG nt_offset = *(const ULONG*)(base + 0x3C);

    registers->ImageTimeDateStamp = *(const ULONG*)(base + nt_offset + 0x8);
    registers->ImageChecksum = *(const ULONG*)(base + nt_offset + 0x18 + 0x40);

    for (ULONG i = 0; i < registers->Count && i < sizeof(registers->Accesses) / sizeof(registers->Accesses[0]); ++i)
    {
        SOGEN_MSR_ACCESS* access = &registers->Accesses[i];
        NTSTATUS code = STATUS_SUCCESS;

        __try
        {
            if (access->Write)
            {
                __writemsr(access->Index, access->Value);
            }
            else
            {
                access->Value = __readmsr(access->Index);
            }
        }
        __except (code = _exception_code(), 1)
        {
        }

        access->Status = code;
    }
}

// A timer of the kernel, and INT 0x20 in ring 0.
typedef struct _SOGEN_DISPATCH
{
    // KeSetTimer on a timer that is not set and on one that is; KeCancelTimer on a timer that is set and on one that
    // is not.
    BOOLEAN FirstSet;
    BOOLEAN SecondSet;
    BOOLEAN FirstCancel;
    BOOLEAN SecondCancel;

    // A timer due in 10 ms: its state before it is waited for, the wait, and its state after the wait.
    BOOLEAN StateBefore;
    BOOLEAN StateAfter;
    USHORT Reserved;
    NTSTATUS Wait;

    // INT 0x20, the kernel's software interrupt, returns to the code that raised it.
    ULONG SoftwareInterruptReturned;
} SOGEN_DISPATCH;

typedef struct _KTIMER
{
    ULONG_PTR Reserved[8];
} KTIMER;

#pragma section(".text$sogen", read, execute)

// int 0x20; ret
__declspec(allocate(".text$sogen")) static const UCHAR g_software_interrupt[] = {0xCD, 0x20, 0xC3};

static void describe_dispatch(SOGEN_DISPATCH* dispatch)
{
    memset(dispatch, 0, sizeof(*dispatch));

    KTIMER timer;
    KeInitializeTimer(&timer);

    dispatch->FirstSet = KeSetTimer(&timer, -10000000, 0);
    dispatch->SecondSet = KeSetTimer(&timer, -10000000, 0);
    dispatch->FirstCancel = KeCancelTimer(&timer);
    dispatch->SecondCancel = KeCancelTimer(&timer);

    KeSetTimer(&timer, -100000, 0);
    dispatch->StateBefore = KeReadStateTimer(&timer);

    LONGLONG timeout = -50000000;
    dispatch->Wait = KeWaitForSingleObject(&timer, 0, 0, 0, &timeout);
    dispatch->StateAfter = KeReadStateTimer(&timer);

    ((void (*)(void))(ULONG_PTR)g_software_interrupt)();
    dispatch->SoftwareInterruptReturned = 1;
}

// What KeCapturePersistentThreadState wrote for the calling thread, as the driver reads it back, and MmIsAddressValid.
typedef struct _SOGEN_CAPTURE
{
    ULONG Size;
    ULONG Signature;
    ULONG ValidDump;
    ULONG MajorVersion;
    ULONG MinorVersion;
    ULONG MachineImageType;
    ULONG NumberProcessors;
    ULONG BugCheckCode;
    ULONG_PTR BugCheckParameter4;
    ULONG_PTR LoadedModuleList;
    ULONG_PTR ActiveProcessHead;
    ULONG_PTR DebuggerDataBlock;
    ULONG_PTR ExceptionAddress;
    ULONG ExceptionCode;
    ULONG ValidOffset;
    ULONG ValidityTag;
    ULONG DebuggerDataOffset;
    ULONG DebuggerDataSize;
    ULONG OwnerTag;
    ULONG BlockSize;
    ULONG ProcessorNumber;
    ULONG CurrentProcessor;
    ULONG SystemProcessListed;
    ULONG_PTR ContextRip;
    ULONG_PTR ContextRsp;
    ULONG_PTR ModuleListAddress;
    ULONG_PTR KernBase;
    ULONG_PTR KernelBase;
    ULONG_PTR BlockModuleList;
    ULONG_PTR BlockActiveProcessHead;
    ULONG_PTR ProcessorBlock;
    ULONG_PTR CurrentPrcb;
    ULONG_PTR ProcessId;
    ULONG_PTR CurrentProcessId;
    ULONG_PTR TopOfStack;
    ULONG CallStackSize;
    ULONG StackCopied;
    ULONG ThreadCopied;
    ULONG DriverCount;
    ULONG ModuleCount;
    ULONG FirstDriverNamed;

    ULONG_PTR DataBlockAddress;
    ULONG DataBlockCount;
    ULONG DataBlockSize;

    ULONG CodeCopied;
    BOOLEAN OwnCodeValid;
    BOOLEAN PoolValid;
    BOOLEAN NullValid;
    BOOLEAN Reserved;
} SOGEN_CAPTURE;

// CONTEXT, which RtlCaptureContext fills and the dump copies.
typedef struct __declspec(align(16)) _SOGEN_CONTEXT_RECORD
{
    UCHAR Bytes[0x4D0];
} SOGEN_CONTEXT_RECORD;

__declspec(dllimport) void RtlCaptureContext(SOGEN_CONTEXT_RECORD* context);

__declspec(dllimport) ULONG KeCapturePersistentThreadState(
    SOGEN_CONTEXT_RECORD* context,
    PVOID thread,
    ULONG code,
    ULONG_PTR parameter1,
    ULONG_PTR parameter2,
    ULONG_PTR parameter3,
    ULONG_PTR parameter4,
    PVOID buffer
);

__declspec(dllimport) BOOLEAN MmIsAddressValid(PVOID address);

#define SOGEN_DUMP_SIZE              0x40000

// EPROCESS of Windows 11 24H2: UniqueProcessId and ActiveProcessLinks.
#define SOGEN_EPROCESS_PROCESS_ID    0x1D0
#define SOGEN_EPROCESS_PROCESS_LINKS 0x1D8

static ULONG dump_ulong(const UCHAR* dump, ULONG offset)
{
    return offset <= SOGEN_DUMP_SIZE - sizeof(ULONG) ? *(const ULONG*)(dump + offset) : 0;
}

static ULONG_PTR dump_pointer(const UCHAR* dump, ULONG offset)
{
    return offset <= SOGEN_DUMP_SIZE - sizeof(ULONG_PTR) ? *(const ULONG_PTR*)(dump + offset) : 0;
}

static ULONG same_bytes(const UCHAR* first, const UCHAR* second, SIZE_T size)
{
    for (SIZE_T i = 0; i < size; ++i)
    {
        if (first[i] != second[i])
        {
            return 0;
        }
    }

    return 1;
}

static void describe_capture(SOGEN_CAPTURE* capture)
{
    memset(capture, 0, sizeof(*capture));

    UCHAR* dump = (UCHAR*)ExAllocatePoolWithTag(0, SOGEN_DUMP_SIZE, 'pmDS');

    if (!dump)
    {
        return;
    }

    SOGEN_CONTEXT_RECORD context;
    RtlCaptureContext(&context);

    capture->Size = KeCapturePersistentThreadState(&context, 0, 0x1234, 1, 2, 3, 0x5678, dump);
    capture->ContextRip = *(const ULONG_PTR*)(context.Bytes + 0xF8);
    capture->ContextRsp = *(const ULONG_PTR*)(context.Bytes + 0x98);

    // DUMP_HEADER64
    capture->Signature = dump_ulong(dump, 0x0);
    capture->ValidDump = dump_ulong(dump, 0x4);
    capture->MajorVersion = dump_ulong(dump, 0x8);
    capture->MinorVersion = dump_ulong(dump, 0xC);
    capture->LoadedModuleList = dump_pointer(dump, 0x20);
    capture->ActiveProcessHead = dump_pointer(dump, 0x28);
    capture->MachineImageType = dump_ulong(dump, 0x30);
    capture->NumberProcessors = dump_ulong(dump, 0x34);
    capture->BugCheckCode = dump_ulong(dump, 0x38);
    capture->BugCheckParameter4 = dump_pointer(dump, 0x58);
    capture->DebuggerDataBlock = dump_pointer(dump, 0x80);
    capture->ExceptionCode = dump_ulong(dump, 0xF00);
    capture->ExceptionAddress = dump_pointer(dump, 0xF10);

    // TRIAGE_DUMP64
    capture->ValidOffset = dump_ulong(dump, 0x2008);
    capture->ValidityTag = dump_ulong(dump, capture->ValidOffset);
    capture->DebuggerDataOffset = dump_ulong(dump, 0x2070);
    capture->DebuggerDataSize = dump_ulong(dump, 0x2074);

    // KDDEBUGGER_DATA64
    const ULONG block = capture->DebuggerDataOffset;
    capture->OwnerTag = dump_ulong(dump, block + 0x10);
    capture->BlockSize = dump_ulong(dump, block + 0x14);
    capture->KernBase = dump_pointer(dump, block + 0x18);
    capture->BlockModuleList = dump_pointer(dump, block + 0x48);
    capture->BlockActiveProcessHead = dump_pointer(dump, block + 0x50);
    capture->ModuleListAddress = (ULONG_PTR)&PsLoadedModuleList;
    capture->KernelBase = *(const ULONG_PTR*)((const UCHAR*)PsLoadedModuleList.Flink + 0x30);

    capture->CurrentProcessor = KeGetCurrentProcessorNumberEx(0);
    capture->CurrentPrcb = __readgsqword(KPCR_CURRENT_PRCB);

    const ULONG_PTR processors = dump_pointer(dump, block + 0x218);
    capture->ProcessorBlock = processors ? ((const ULONG_PTR*)processors)[capture->CurrentProcessor] : 0;

    const LIST_ENTRY* head = (const LIST_ENTRY*)capture->BlockActiveProcessHead;
    ULONG walked = 0;

    for (const LIST_ENTRY* entry = head ? head->Flink : 0; entry && entry != head && walked < 0x10000;
         entry = entry->Flink, ++walked)
    {
        if ((const UCHAR*)entry - SOGEN_EPROCESS_PROCESS_LINKS == (const UCHAR*)PsInitialSystemProcess)
        {
            capture->SystemProcessListed = 1;
        }
    }

    // The copies of the processor's control block, the process and the thread.
    capture->ProcessorNumber = dump_ulong(dump, dump_ulong(dump, 0x201C) + 0x24);
    capture->ProcessId = dump_pointer(dump, dump_ulong(dump, 0x2020) + SOGEN_EPROCESS_PROCESS_ID);
    capture->CurrentProcessId = (ULONG_PTR)PsGetCurrentProcessId();

    const ULONG thread = dump_ulong(dump, 0x2024);

    capture->ThreadCopied = thread && thread <= SOGEN_DUMP_SIZE - 0x40
        && same_bytes(dump + thread, (const UCHAR*)PsGetCurrentThread(), 0x40);

    // The stack from the context's stack pointer up.
    const ULONG stack = dump_ulong(dump, 0x2028);

    capture->CallStackSize = dump_ulong(dump, 0x202C);
    capture->TopOfStack = dump_pointer(dump, 0x2048);

    capture->StackCopied = stack && capture->CallStackSize >= 0x40 && stack <= SOGEN_DUMP_SIZE - 0x40
        && same_bytes(dump + stack, (const UCHAR*)capture->TopOfStack, 0x40);

    // The loaded drivers, each with its name in the string pool.
    capture->DriverCount = dump_ulong(dump, 0x2034);

    for (const LIST_ENTRY* entry = PsLoadedModuleList.Flink;
         entry != &PsLoadedModuleList && capture->ModuleCount < 0x10000;
         entry = entry->Flink)
    {
        ++capture->ModuleCount;
    }

    const ULONG name = dump_ulong(dump, dump_ulong(dump, 0x2030));
    static const WCHAR kernel_name[] = L"ntoskrnl.exe";

    capture->FirstDriverNamed = name && dump_ulong(dump, name) == 12
        && name <= SOGEN_DUMP_SIZE - 4 - sizeof(kernel_name)
        && same_bytes(dump + name + 4, (const UCHAR*)kernel_name, sizeof(kernel_name));

    // The code around the instruction pointer.
    capture->DataBlockCount = dump_ulong(dump, 0x207C);

    const ULONG data_block = dump_ulong(dump, 0x2078);
    capture->DataBlockAddress = dump_pointer(dump, data_block);

    const ULONG data = dump_ulong(dump, data_block + 8);

    capture->DataBlockSize = dump_ulong(dump, data_block + 12);

    capture->CodeCopied = data_block && data && data + capture->DataBlockSize <= SOGEN_DUMP_SIZE
        && same_bytes(dump + data, (const UCHAR*)capture->DataBlockAddress, capture->DataBlockSize);

    capture->OwnCodeValid = MmIsAddressValid((PVOID)(ULONG_PTR)describe_capture);
    capture->PoolValid = MmIsAddressValid(dump);
    capture->NullValid = MmIsAddressValid(0);

    ExFreePoolWithTag(dump, 'pmDS');
}

// What the driver finds of paging: where the page directory maps itself, found from CR3 as drivers find it, the
// entries of its own pages there, and the routines of the memory manager that work with physical memory.
typedef struct _SOGEN_PAGING
{
    ULONG_PTR Directory;
    ULONG_PTR SelfMapIndex;
    ULONG_PTR SelfMapEntry;
    ULONG_PTR PteBase;
    ULONG_PTR CodeEntry;
    ULONG_PTR CodePhysical;

    ULONG_PTR Page;
    ULONG_PTR PageEntry;
    ULONG_PTR PagePhysical;

    ULONG_PTR OffsetPhysical;
    ULONG_PTR PageVirtual;
    ULONG_PTR HighBitsPhysical;
    ULONG_PTR DirectoryValid;

    ULONG_PTR Unmapped;
    ULONG_PTR UnmappedValid;
    ULONG_PTR UnmappedEntryValid;

    ULONG_PTR CopyStatus;
    ULONG_PTR CopyBytes;
    ULONG_PTR CopySame;
    ULONG_PTR CopyFlagsStatus;
    ULONG_PTR CopyBeyondStatus;
    ULONG_PTR CopyHoleStatus;
    ULONG_PTR CopyHoleBytes;
    ULONG_PTR CopyUnmappedStatus;

    ULONG_PTR AliasEntry;
    ULONG_PTR AliasRead;
    ULONG_PTR AliasWrite;

    ULONG_PTR RangeCount;
    ULONG_PTR RangePages;
    ULONG_PTR LowestRangePage;
    ULONG_PTR HighestRangePage;
    ULONG_PTR NonPagedFrame;
    ULONG_PTR LockedFrame;
    ULONG_PTR LockedFlags;
    ULONG_PTR ProbeException;

    ULONG_PTR Contiguous;
    ULONG_PTR ContiguousPhysical;
    ULONG_PTR ContiguousFollow;

    ULONG_PTR ConstantsFound;
    ULONG_PTR ConstantsMatched;
    ULONG_PTR ExecutableEntry;
    ULONG_PTR PfnDatabase;
    ULONG_PTR DumpPfnDatabase;
    ULONG_PTR PageEntryAddress;
    ULONG_PTR PageTableFrame;

    ULONG_PTR PfnPteAddress;
    ULONG_PTR PfnState;
    ULONG_PTR PfnPteFrame;

    ULONG_PTR DirectoryPfnPteAddress;
    ULONG_PTR DirectoryPfnPteFrame;
    ULONG_PTR SelfMapEntryAddress;
} SOGEN_PAGING;

typedef struct _PHYSICAL_MEMORY_RANGE
{
    LONGLONG BaseAddress;
    LONGLONG NumberOfBytes;
} PHYSICAL_MEMORY_RANGE;

__declspec(dllimport) LONGLONG MmGetPhysicalAddress(PVOID address);
__declspec(dllimport) PVOID MmGetVirtualForPhysical(LONGLONG address);

__declspec(dllimport) NTSTATUS
MmCopyMemory(PVOID target, ULONG_PTR source, SIZE_T size, ULONG flags, SIZE_T* transferred);

__declspec(dllimport) PVOID MmMapIoSpace(LONGLONG address, SIZE_T size, int cache);
__declspec(dllimport) void MmUnmapIoSpace(PVOID address, SIZE_T size);
__declspec(dllimport) PHYSICAL_MEMORY_RANGE* MmGetPhysicalMemoryRanges(void);

__declspec(dllimport) MDL* IoAllocateMdl(
    PVOID address,
    ULONG length,
    BOOLEAN secondary,
    BOOLEAN charge_quota,
    PVOID irp
);

__declspec(dllimport) void IoFreeMdl(MDL* mdl);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(MDL* mdl);
__declspec(dllimport) void MmProbeAndLockPages(MDL* mdl, CHAR mode, int operation);
__declspec(dllimport) void MmUnlockPages(MDL* mdl);

__declspec(dllimport) PVOID
MmAllocateContiguousMemorySpecifyCache(SIZE_T size, LONGLONG lowest, LONGLONG highest, LONGLONG boundary, int cache);

__declspec(dllimport) void MmFreeContiguousMemory(PVOID address);

#define SOGEN_COPY_PHYSICAL     0x1
#define SOGEN_COPY_VIRTUAL      0x2
#define SOGEN_PAGE_SIZE         0x1000
#define SOGEN_KERNEL_HALF       0xFFFF000000000000ULL
#define SOGEN_NON_PAGED_POOL_NX 512

static ULONG_PTR* entry_of(const ULONG_PTR pte_base, const ULONG_PTR address)
{
    return (ULONG_PTR*)(pte_base + ((address >> 9) & 0x7FFFFFFFF8ULL));
}

static ULONG_PTR frame_of(const MDL* mdl)
{
    return *(const ULONG_PTR*)(mdl + 1);
}

static void describe_paging(SOGEN_PAGING* paging)
{
    memset(paging, 0, sizeof(*paging));

    // The directory maps itself at the index whose address of the entry for itself is the directory.
    paging->Directory = __readcr3() & ~(ULONG_PTR)0xFFF;

    for (ULONG_PTR index = 0x100; index < 0x200 && !paging->PteBase; ++index)
    {
        const ULONG_PTR self = SOGEN_KERNEL_HALF | index << 39 | index << 30 | index << 21 | index << 12;

        if ((ULONG_PTR)MmGetPhysicalAddress((PVOID)self) == paging->Directory)
        {
            paging->SelfMapIndex = index;
            paging->PteBase = SOGEN_KERNEL_HALF | index << 39;
        }
    }

    if (!paging->PteBase)
    {
        return;
    }

    const ULONG_PTR base = paging->PteBase;

    const ULONG_PTR directory_page = (ULONG_PTR)entry_of(
        base, (ULONG_PTR)entry_of(base, (ULONG_PTR)entry_of(base, base))
    );

    paging->SelfMapEntry = ((const ULONG_PTR*)directory_page)[paging->SelfMapIndex];
    paging->DirectoryValid = MmIsAddressValid((PVOID)directory_page);

    paging->CodeEntry = *entry_of(base, (ULONG_PTR)describe_paging);
    paging->CodePhysical = (ULONG_PTR)MmGetPhysicalAddress((PVOID)(ULONG_PTR)describe_paging);

    // The first slot of the kernel half the directory has nothing in.
    for (ULONG_PTR index = 0x100; index < 0x200 && !paging->Unmapped; ++index)
    {
        if ((((const ULONG_PTR*)directory_page)[index] & 1) == 0)
        {
            paging->Unmapped = SOGEN_KERNEL_HALF | index << 39;
        }
    }

    paging->UnmappedValid = MmIsAddressValid((PVOID)paging->Unmapped);
    paging->UnmappedEntryValid = MmIsAddressValid(entry_of(base, paging->Unmapped));

    UCHAR* pool = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, 2 * SOGEN_PAGE_SIZE, 'gPgS');

    if (!pool)
    {
        return;
    }

    UCHAR* page = (UCHAR*)(((ULONG_PTR)pool + SOGEN_PAGE_SIZE - 1) & ~(ULONG_PTR)(SOGEN_PAGE_SIZE - 1));

    for (ULONG i = 0; i < 0x40; ++i)
    {
        page[i] = (UCHAR)(0xA0 + i);
    }

    paging->Page = (ULONG_PTR)page;
    paging->PageEntry = *entry_of(base, (ULONG_PTR)page);
    paging->PagePhysical = (ULONG_PTR)MmGetPhysicalAddress(page);
    paging->OffsetPhysical = (ULONG_PTR)MmGetPhysicalAddress(page + 0x123);
    paging->PageVirtual = (ULONG_PTR)MmGetVirtualForPhysical((LONGLONG)paging->PagePhysical);
    paging->HighBitsPhysical = (ULONG_PTR)MmGetPhysicalAddress((PVOID)((ULONG_PTR)page & 0x0000FFFFFFFFFFFFULL));

    UCHAR copy[0x40] = {0};
    SIZE_T bytes = 0;

    paging->CopyStatus = (ULONG)MmCopyMemory(copy, paging->PagePhysical, sizeof(copy), SOGEN_COPY_PHYSICAL, &bytes);
    paging->CopyBytes = bytes;
    paging->CopySame = same_bytes(copy, page, sizeof(copy));

    paging->CopyFlagsStatus = (ULONG)MmCopyMemory(
        copy, paging->PagePhysical, 8, SOGEN_COPY_PHYSICAL | SOGEN_COPY_VIRTUAL, &bytes
    );

    paging->CopyBeyondStatus = (ULONG)MmCopyMemory(copy, 1ULL << 40, 8, SOGEN_COPY_PHYSICAL, &bytes);
    paging->CopyHoleStatus = (ULONG)MmCopyMemory(copy, 0xA0000, 8, SOGEN_COPY_PHYSICAL, &bytes);
    paging->CopyHoleBytes = bytes;
    paging->CopyUnmappedStatus = (ULONG)MmCopyMemory(copy, paging->Unmapped, 8, SOGEN_COPY_VIRTUAL, &bytes);

    volatile UCHAR* alias = (volatile UCHAR*)MmMapIoSpace((LONGLONG)paging->PagePhysical, 0x40, 0);

    if (alias)
    {
        paging->AliasEntry = *entry_of(base, (ULONG_PTR)alias);
        paging->AliasRead = alias[0] == 0xA0 && alias[0x3F] == 0xDF;
        alias[1] = 0x77;
        paging->AliasWrite = page[1] == 0x77;
        MmUnmapIoSpace((PVOID)alias, 0x40);
    }

    PHYSICAL_MEMORY_RANGE* ranges = MmGetPhysicalMemoryRanges();

    for (const PHYSICAL_MEMORY_RANGE* range = ranges; range && (range->BaseAddress || range->NumberOfBytes); ++range)
    {
        if (!paging->RangeCount++)
        {
            paging->LowestRangePage = (ULONG_PTR)range->BaseAddress / SOGEN_PAGE_SIZE;
        }

        paging->RangePages += (ULONG_PTR)range->NumberOfBytes / SOGEN_PAGE_SIZE;
        paging->HighestRangePage = (ULONG_PTR)(range->BaseAddress + range->NumberOfBytes) / SOGEN_PAGE_SIZE - 1;
    }

    if (ranges)
    {
        ExFreePoolWithTag(ranges, 0);
    }

    MDL* described = IoAllocateMdl(page, 0x40, 0, 0, 0);

    if (described)
    {
        MmBuildMdlForNonPagedPool(described);
        paging->NonPagedFrame = frame_of(described);
        IoFreeMdl(described);
    }

    MDL* locked = IoAllocateMdl(page, 0x40, 0, 0, 0);

    if (locked)
    {
        __try
        {
            MmProbeAndLockPages(locked, 0, 1);
            paging->LockedFrame = frame_of(locked);
            paging->LockedFlags = (USHORT)locked->MdlFlags;
            MmUnlockPages(locked);
        }
        __except (1)
        {
        }

        IoFreeMdl(locked);
    }

    MDL* missing = IoAllocateMdl((PVOID)paging->Unmapped, SOGEN_PAGE_SIZE, 0, 0, 0);

    if (missing)
    {
        ULONG code = 0;

        __try
        {
            MmProbeAndLockPages(missing, 0, 0);
            MmUnlockPages(missing);
        }
        __except (code = _exception_code(), 1)
        {
        }

        paging->ProbeException = code;
        IoFreeMdl(missing);
    }

    UCHAR* contiguous = (UCHAR*)MmAllocateContiguousMemorySpecifyCache(3 * SOGEN_PAGE_SIZE, 0, 0xFFFFFFFF, 0, 1);

    if (contiguous)
    {
        paging->Contiguous = (ULONG_PTR)contiguous;
        paging->ContiguousPhysical = (ULONG_PTR)MmGetPhysicalAddress(contiguous);

        paging->ContiguousFollow = (ULONG_PTR)MmGetPhysicalAddress(contiguous + SOGEN_PAGE_SIZE)
                == paging->ContiguousPhysical + SOGEN_PAGE_SIZE
            && (ULONG_PTR)MmGetPhysicalAddress(contiguous + 2 * SOGEN_PAGE_SIZE)
                == paging->ContiguousPhysical + 2 * SOGEN_PAGE_SIZE;

        MmFreeContiguousMemory(contiguous);
    }

    // The PFN database, which the debugger data block names, as the copy of the block in a triage dump shows.
    UCHAR* dump = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, SOGEN_DUMP_SIZE, 'gPgS');

    if (dump)
    {
        SOGEN_CONTEXT_RECORD context;
        RtlCaptureContext(&context);

        if (KeCapturePersistentThreadState(&context, 0, 0, 0, 0, 0, 0, dump) == SOGEN_DUMP_SIZE)
        {
            const ULONG_PTR variable = dump_pointer(dump, dump_ulong(dump, 0x2070) + 0xC0);
            paging->PfnDatabase = variable ? *(const ULONG_PTR*)variable : 0;
            paging->DumpPfnDatabase = dump_pointer(dump, 0x18);
        }

        ExFreePoolWithTag(dump, 'gPgS');
    }

    if (paging->PfnDatabase)
    {
        const UCHAR* pfn = (const UCHAR*)(paging->PfnDatabase + (paging->PagePhysical >> 12) * 0x30);

        paging->PageEntryAddress = (ULONG_PTR)entry_of(base, (ULONG_PTR)page);
        paging->PageTableFrame = (*entry_of(base, paging->PageEntryAddress) & 0x000FFFFFFFFFF000ULL) >> 12;
        paging->PfnPteAddress = *(const ULONG_PTR*)(pfn + 0x8);
        paging->PfnState = pfn[0x22];
        paging->PfnPteFrame = *(const ULONG_PTR*)(pfn + 0x28);

        const UCHAR* directory_pfn = (const UCHAR*)(paging->PfnDatabase + (paging->Directory >> 12) * 0x30);
        paging->DirectoryPfnPteAddress = *(const ULONG_PTR*)(directory_pfn + 0x8);
        paging->DirectoryPfnPteFrame = *(const ULONG_PTR*)(directory_pfn + 0x28);
        paging->SelfMapEntryAddress = directory_page + paging->SelfMapIndex * 8;
    }

    // MOV r64, imm64 in the kernel's routines, of a value that could be where the tables or the PFN database are.
    const UCHAR* routines[] = {
        (const UCHAR*)(ULONG_PTR)MmGetPhysicalAddress,
        (const UCHAR*)(ULONG_PTR)MmGetVirtualForPhysical,
    };

    for (ULONG r = 0; r < sizeof(routines) / sizeof(routines[0]); ++r)
    {
        const UCHAR* routine = routines[r];

        for (ULONG i = 0; i + 10 <= 0x40; ++i)
        {
            const ULONG_PTR value = *(const ULONG_PTR*)(routine + i + 2);

            if ((routine[i] == 0x48 || routine[i] == 0x49) && routine[i + 1] >= 0xB8 && routine[i + 1] <= 0xBF
                && (value & 0x7FFFFFFFFFULL) < 0x30 && value >= 0xFFFF800000000000ULL)
            {
                ++paging->ConstantsFound;

                paging->ConstantsMatched += value == base
                    || (paging->PfnDatabase && value - paging->PfnDatabase < 0x30);
            }
        }
    }

    void* executable = ExAllocatePoolWithTag(0, 0x40, 'gPgS');

    if (executable)
    {
        paging->ExecutableEntry = *entry_of(base, (ULONG_PTR)executable);
        ExFreePoolWithTag(executable, 'gPgS');
    }

    ExFreePoolWithTag(pool, 'gPgS');
}

// The system's ntdll.dll through its file object and through sections mapped into system space, the priority of the
// calling thread, and the callbacks for the verification of images.
typedef struct _SOGEN_SECTIONS
{
    ULONG_PTR FileStatus;
    ULONG_PTR QueryStatus;
    ULONG_PTR QueryLength;
    ULONG_PTR FileSize;

    ULONG_PTR ImageStatus;
    ULONG_PTR ImageMapStatus;
    ULONG_PTR ImageBase;
    ULONG_PTR ImageViewSize;
    ULONG_PTR ImageSize;
    ULONG_PTR ImageTimeStamp;
    ULONG_PTR ImageChecksum;
    ULONG_PTR ImageUnmapStatus;

    ULONG_PTR DataStatus;
    ULONG_PTR DataMapStatus;
    ULONG_PTR DataViewSize;
    ULONG_PTR DataSignature;

    ULONG_PTR FirstIncrement;
    ULONG_PTR RaisedPriority;
    ULONG_PTR SecondIncrement;
    ULONG_PTR RestoredPriority;
    ULONG_PTR RegisterStatus;
    ULONG_PTR RegisterHandle;
    ULONG_PTR CallbackTypeStatus;
    ULONG_PTR ImageTypeStatus;
    ULONG_PTR TokenStatus;
    UCHAR Code[16];
} SOGEN_SECTIONS;

typedef struct _SOGEN_FILE_STANDARD_INFORMATION
{
    LONGLONG AllocationSize;
    LONGLONG EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending;
    BOOLEAN Directory;
} SOGEN_FILE_STANDARD_INFORMATION;

__declspec(dllimport) NTSTATUS
ObReferenceObjectByHandle(HANDLE handle, ULONG access, PVOID type, CHAR mode, PVOID* object, PVOID information);

__declspec(dllimport) LONGLONG ObfDereferenceObject(PVOID object);

__declspec(dllimport) NTSTATUS
IoQueryFileInformation(PVOID file_object, int information_class, ULONG length, PVOID information, ULONG* returned);

__declspec(dllimport) NTSTATUS MmCreateSection(
    PVOID* section,
    ULONG access,
    OBJECT_ATTRIBUTES* attributes,
    LONGLONG* maximum_size,
    ULONG protection,
    ULONG allocation_attributes,
    HANDLE file,
    PVOID file_object
);

__declspec(dllimport) NTSTATUS MmMapViewInSystemSpace(PVOID section, PVOID* base, SIZE_T* size);
__declspec(dllimport) NTSTATUS MmUnmapViewInSystemSpace(PVOID base);
__declspec(dllimport) LONG KeSetBasePriorityThread(PVOID thread, LONG increment);
__declspec(dllimport) LONG KeQueryPriorityThread(PVOID thread);

__declspec(dllimport) NTSTATUS SeRegisterImageVerificationCallback(
    int image_type,
    int callback_type,
    PVOID callback,
    PVOID context,
    PVOID token,
    PVOID* handle
);

__declspec(dllimport) void SeUnregisterImageVerificationCallback(PVOID handle);

#define SOGEN_FILE_STANDARD_INFORMATION_CLASS 5
#define SOGEN_SECTION_ALL_ACCESS              0xF001F
#define SOGEN_PAGE_READONLY                   0x2
#define SOGEN_SEC_IMAGE                       0x1000000
#define SOGEN_SEC_COMMIT                      0x8000000

static void verification_callback(PVOID context, int image_type, PVOID information)
{
    (void)context;
    (void)image_type;
    (void)information;
}

static void describe_sections(SOGEN_SECTIONS* sections, const ULONG rva)
{
    memset(sections, 0, sizeof(*sections));

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\ntdll.dll");

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE file = 0;

    NTSTATUS status = IoCreateFileEx(
        &file, 0x1200A9, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0
    );

    sections->FileStatus = (ULONG)status;

    if (!NT_SUCCESS(status))
    {
        return;
    }

    PVOID object = 0;

    if (NT_SUCCESS(ObReferenceObjectByHandle(file, 0, 0, 0, &object, 0)))
    {
        SOGEN_FILE_STANDARD_INFORMATION standard = {0};
        ULONG returned = 0;

        sections->QueryStatus = (ULONG)IoQueryFileInformation(
            object, SOGEN_FILE_STANDARD_INFORMATION_CLASS, sizeof(standard), &standard, &returned
        );

        sections->QueryLength = returned;
        sections->FileSize = (ULONG_PTR)standard.EndOfFile;

        ObfDereferenceObject(object);
    }

    PVOID image = 0;
    status = MmCreateSection(&image, SOGEN_SECTION_ALL_ACCESS, 0, 0, SOGEN_PAGE_READONLY, SOGEN_SEC_IMAGE, file, 0);
    sections->ImageStatus = (ULONG)status;

    if (NT_SUCCESS(status))
    {
        PVOID view = 0;
        SIZE_T size = 0;

        status = MmMapViewInSystemSpace(image, &view, &size);
        sections->ImageMapStatus = (ULONG)status;

        if (NT_SUCCESS(status))
        {
            const UCHAR* base = (const UCHAR*)view;
            const UCHAR* headers = base + *(const LONG*)(base + 0x3C);

            sections->ImageBase = (ULONG_PTR)base;
            sections->ImageViewSize = size;
            sections->ImageTimeStamp = *(const ULONG*)(headers + 0x8);
            sections->ImageSize = *(const ULONG*)(headers + 0x50);
            sections->ImageChecksum = *(const ULONG*)(headers + 0x58);

            if (size >= sizeof(sections->Code) && rva <= size - sizeof(sections->Code))
            {
                memcpy(sections->Code, base + rva, sizeof(sections->Code));
            }

            sections->ImageUnmapStatus = (ULONG)MmUnmapViewInSystemSpace(view);
        }

        ObfDereferenceObject(image);
    }

    PVOID data = 0;
    status = MmCreateSection(&data, SOGEN_SECTION_ALL_ACCESS, 0, 0, SOGEN_PAGE_READONLY, SOGEN_SEC_COMMIT, file, 0);
    sections->DataStatus = (ULONG)status;

    if (NT_SUCCESS(status))
    {
        PVOID view = 0;
        SIZE_T size = 0;

        status = MmMapViewInSystemSpace(data, &view, &size);
        sections->DataMapStatus = (ULONG)status;

        if (NT_SUCCESS(status))
        {
            sections->DataViewSize = size;
            sections->DataSignature = *(const USHORT*)view;
            MmUnmapViewInSystemSpace(view);
        }

        ObfDereferenceObject(data);
    }

    ZwClose(file);

    PVOID thread = PsGetCurrentThread();
    sections->FirstIncrement = (ULONG)KeSetBasePriorityThread(thread, 1);
    sections->RaisedPriority = (ULONG)KeQueryPriorityThread(thread);
    sections->SecondIncrement = (ULONG)KeSetBasePriorityThread(thread, 0);
    sections->RestoredPriority = (ULONG)KeQueryPriorityThread(thread);

    PVOID handle = 0;
    PVOID refused = 0;

    sections->RegisterStatus = (ULONG)SeRegisterImageVerificationCallback(
        1, 0, (PVOID)(ULONG_PTR)verification_callback, 0, 0, &handle
    );

    sections->RegisterHandle = (ULONG_PTR)handle;

    sections->CallbackTypeStatus = (ULONG)SeRegisterImageVerificationCallback(
        1, 1, (PVOID)(ULONG_PTR)verification_callback, 0, 0, &refused
    );

    sections->ImageTypeStatus = (ULONG)SeRegisterImageVerificationCallback(
        7, 0, (PVOID)(ULONG_PTR)verification_callback, 0, 0, &refused
    );

    sections->TokenStatus = (ULONG)SeRegisterImageVerificationCallback(
        1, 0, (PVOID)(ULONG_PTR)verification_callback, 0, (PVOID)(ULONG_PTR)1, &refused
    );

    if (handle)
    {
        SeUnregisterImageVerificationCallback(handle);
    }
}

// cng.sys as a driver uses it: hashes, a hash with a key, and public keys that verify signatures.
typedef struct _SOGEN_CRYPTO
{
    ULONG_PTR OpenStatus;
    ULONG_PTR ObjectLength;
    ULONG_PTR KeyedObjectLength;
    ULONG_PTR DigestLength;
    ULONG_PTR UnknownAlgorithmStatus;
    ULONG_PTR UnknownPropertyStatus;
    ULONG_PTR SmallPropertyStatus;
    ULONG_PTR ShortFinishStatus;
    ULONG_PTR DataAfterFinishStatus;

    ULONG_PTR EccImportStatus;
    ULONG_PTR EccVerifyStatus;
    ULONG_PTR EccTamperedStatus;

    ULONG_PTR RsaImportStatus;
    ULONG_PTR RsaVerifyStatus;
    ULONG_PTR RsaTamperedStatus;
    ULONG_PTR RsaSignatureLength;

    ULONG_PTR GarbageImportStatus;
    ULONG_PTR RandomStatus;
    ULONG_PTR RandomDiffers;
    UCHAR Md5[16];
    UCHAR Sha1[20];
    UCHAR Sha256[32];
    UCHAR Sha384[48];
    UCHAR Sha512[64];
    UCHAR Keyed[32];
} SOGEN_CRYPTO;

__declspec(dllimport) NTSTATUS
BCryptOpenAlgorithmProvider(PVOID* algorithm, const WCHAR* name, const WCHAR* implementation, ULONG flags);

__declspec(dllimport) NTSTATUS BCryptCloseAlgorithmProvider(PVOID algorithm, ULONG flags);

__declspec(dllimport) NTSTATUS
BCryptGetProperty(PVOID object, const WCHAR* name, UCHAR* output, ULONG size, ULONG* result, ULONG flags);

__declspec(dllimport) NTSTATUS BCryptCreateHash(
    PVOID algorithm,
    PVOID* hash,
    UCHAR* object,
    ULONG object_size,
    UCHAR* secret,
    ULONG secret_size,
    ULONG flags
);

__declspec(dllimport) NTSTATUS BCryptHashData(PVOID hash, UCHAR* input, ULONG size, ULONG flags);
__declspec(dllimport) NTSTATUS BCryptFinishHash(PVOID hash, UCHAR* output, ULONG size, ULONG flags);
__declspec(dllimport) NTSTATUS BCryptDestroyHash(PVOID hash);

__declspec(dllimport) NTSTATUS BCryptImportKeyPair(
    PVOID algorithm,
    PVOID import_key,
    const WCHAR* type,
    PVOID* key,
    UCHAR* input,
    ULONG size,
    ULONG flags
);

__declspec(dllimport) NTSTATUS BCryptVerifySignature(
    PVOID key,
    PVOID padding,
    UCHAR* hash,
    ULONG hash_size,
    UCHAR* signature,
    ULONG signature_size,
    ULONG flags
);

__declspec(dllimport) NTSTATUS BCryptDestroyKey(PVOID key);
__declspec(dllimport) NTSTATUS BCryptGenRandom(PVOID algorithm, UCHAR* buffer, ULONG size, ULONG flags);

#define SOGEN_HASH_WITH_KEY 0x8
#define SOGEN_PAD_PKCS1     0x2
#define SOGEN_SYSTEM_RNG    0x2

// The public key and the signature of "sample" of RFC 6979, A.2.5 (P-256 with SHA-256), and an RSA key of 1024 bits
// made for this test with its PKCS #1 signature of the same hash.
static const UCHAR g_ecc_public_key[64] = {
    0x60, 0xFE, 0xD4, 0xBA, 0x25, 0x5A, 0x9D, 0x31, 0xC9, 0x61, 0xEB, 0x74, 0xC6, 0x35, 0x6D, 0x68,
    0xC0, 0x49, 0xB8, 0x92, 0x3B, 0x61, 0xFA, 0x6C, 0xE6, 0x69, 0x62, 0x2E, 0x60, 0xF2, 0x9F, 0xB6,
    0x79, 0x03, 0xFE, 0x10, 0x08, 0xB8, 0xBC, 0x99, 0xA4, 0x1A, 0xE9, 0xE9, 0x56, 0x28, 0xBC, 0x64,
    0xF2, 0xF1, 0xB2, 0x0C, 0x2D, 0x7E, 0x9F, 0x51, 0x77, 0xA3, 0xC2, 0x94, 0xD4, 0x46, 0x22, 0x99,
};

static const UCHAR g_ecc_signature[64] = {
    0xEF, 0xD4, 0x8B, 0x2A, 0xAC, 0xB6, 0xA8, 0xFD, 0x11, 0x40, 0xDD, 0x9C, 0xD4, 0x5E, 0x81, 0xD6,
    0x9D, 0x2C, 0x87, 0x7B, 0x56, 0xAA, 0xF9, 0x91, 0xC3, 0x4D, 0x0E, 0xA8, 0x4E, 0xAF, 0x37, 0x16,
    0xF7, 0xCB, 0x1C, 0x94, 0x2D, 0x65, 0x7C, 0x41, 0xD4, 0x36, 0xC7, 0xA1, 0xB6, 0xE2, 0x9F, 0x65,
    0xF3, 0xE9, 0x00, 0xDB, 0xB9, 0xAF, 0xF4, 0x06, 0x4D, 0xC4, 0xAB, 0x2F, 0x84, 0x3A, 0xCD, 0xA8,
};

static const UCHAR g_rsa_modulus[128] = {
    0xC2, 0x5C, 0x68, 0x2F, 0xFD, 0x08, 0xE7, 0xDB, 0x0D, 0x0B, 0x7C, 0x35, 0x2A, 0xA9, 0x78, 0xEA, 0x00, 0x4C, 0x46,
    0xD1, 0xC1, 0x62, 0x36, 0x46, 0x8A, 0x72, 0x31, 0xC4, 0x54, 0x71, 0x17, 0xC4, 0xC8, 0xA7, 0xA9, 0x70, 0xB9, 0x37,
    0xE5, 0xFC, 0x2A, 0x62, 0xF8, 0xEC, 0x53, 0xDC, 0x83, 0xCF, 0x75, 0xDA, 0x94, 0x47, 0x47, 0x94, 0x64, 0xAC, 0x4E,
    0x0C, 0xFB, 0x2E, 0xBF, 0xEC, 0x4A, 0x49, 0x44, 0xBE, 0xDC, 0x8A, 0x8E, 0xD3, 0xCE, 0xF1, 0x47, 0xC9, 0x7E, 0x75,
    0xDA, 0xD9, 0xBE, 0xAE, 0x06, 0x8E, 0xCD, 0xB6, 0x76, 0x4E, 0x6C, 0x03, 0x53, 0x9B, 0x1F, 0xB4, 0x04, 0xB7, 0x62,
    0x89, 0x7D, 0x57, 0xE7, 0x2F, 0x56, 0xC1, 0x4B, 0x83, 0xD2, 0x85, 0x39, 0x1F, 0xF7, 0x90, 0xBB, 0xDB, 0x2A, 0xE3,
    0x24, 0xE3, 0x59, 0x46, 0x77, 0x39, 0xC1, 0x06, 0xBC, 0x4E, 0xFD, 0xEF, 0x01, 0x91,
};

static const UCHAR g_rsa_signature[128] = {
    0x61, 0x73, 0xE7, 0x32, 0xE6, 0x06, 0x6E, 0x76, 0x15, 0x54, 0xD6, 0x25, 0x0C, 0xE3, 0x1B, 0x8B, 0xC5, 0x59, 0x12,
    0x4D, 0x7A, 0x42, 0x46, 0xB6, 0xF8, 0x05, 0xFF, 0xCA, 0x99, 0xFE, 0x44, 0xFE, 0x06, 0xD8, 0xD7, 0x51, 0x8F, 0x07,
    0x37, 0x55, 0x21, 0x05, 0x6A, 0x51, 0xF2, 0x69, 0xC7, 0x73, 0xE9, 0xDD, 0x85, 0x5D, 0x68, 0x2B, 0x1A, 0xF9, 0xC6,
    0xEF, 0xD4, 0x53, 0x49, 0x85, 0x48, 0xAD, 0x75, 0xA6, 0x12, 0x89, 0x7C, 0x0C, 0x77, 0x39, 0x8D, 0x38, 0x85, 0xC0,
    0x29, 0x7C, 0x66, 0x1B, 0x00, 0xB8, 0xEE, 0xCD, 0x58, 0xB1, 0x81, 0x53, 0x76, 0xF2, 0xF3, 0xD3, 0x28, 0x57, 0x1E,
    0x2E, 0xE2, 0x73, 0x60, 0x9D, 0x0D, 0x93, 0x19, 0xCB, 0xFC, 0x7B, 0x08, 0xC5, 0xB0, 0x7F, 0x76, 0x74, 0xAE, 0x94,
    0x55, 0xC5, 0x18, 0x89, 0x48, 0xD8, 0xD8, 0x92, 0x92, 0x5D, 0x7F, 0x7D, 0x2F, 0x6E,
};

static NTSTATUS hash_bytes(
    const WCHAR* algorithm,
    ULONG flags,
    const char* secret,
    const char* data,
    UCHAR* digest,
    ULONG digest_size
)
{
    ULONG secret_size = 0;
    ULONG size = 0;

    while (secret && secret[secret_size])
    {
        ++secret_size;
    }

    while (data[size])
    {
        ++size;
    }

    PVOID provider = 0;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&provider, algorithm, 0, flags);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    PVOID hash = 0;
    status = BCryptCreateHash(provider, &hash, 0, 0, (UCHAR*)secret, secret_size, 0);

    if (NT_SUCCESS(status))
    {
        status = BCryptHashData(hash, (UCHAR*)data, size, 0);

        if (NT_SUCCESS(status))
        {
            status = BCryptFinishHash(hash, digest, digest_size, 0);
        }

        BCryptDestroyHash(hash);
    }

    BCryptCloseAlgorithmProvider(provider, 0);

    return status;
}

static ULONG provider_property(const WCHAR* algorithm, ULONG flags, const WCHAR* name)
{
    PVOID provider = 0;
    ULONG value = 0;
    ULONG size = 0;

    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&provider, algorithm, 0, flags)))
    {
        BCryptGetProperty(provider, name, (UCHAR*)&value, sizeof(value), &size, 0);
        BCryptCloseAlgorithmProvider(provider, 0);
    }

    return value;
}

static void describe_crypto(SOGEN_CRYPTO* crypto)
{
    memset(crypto, 0, sizeof(*crypto));

    hash_bytes(L"MD5", 0, 0, "abc", crypto->Md5, sizeof(crypto->Md5));
    hash_bytes(L"SHA1", 0, 0, "abc", crypto->Sha1, sizeof(crypto->Sha1));
    crypto->OpenStatus = (ULONG)hash_bytes(L"SHA256", 0, 0, "abc", crypto->Sha256, sizeof(crypto->Sha256));

    hash_bytes(L"SHA384", 0, 0, "abc", crypto->Sha384, sizeof(crypto->Sha384));
    hash_bytes(L"SHA512", 0, 0, "abc", crypto->Sha512, sizeof(crypto->Sha512));

    hash_bytes(
        L"SHA256", SOGEN_HASH_WITH_KEY, "Jefe", "what do ya want for nothing?", crypto->Keyed, sizeof(crypto->Keyed)
    );

    crypto->ObjectLength = provider_property(L"SHA256", 0, L"ObjectLength");
    crypto->KeyedObjectLength = provider_property(L"SHA256", SOGEN_HASH_WITH_KEY, L"ObjectLength");
    crypto->DigestLength = provider_property(L"SHA256", 0, L"HashDigestLength");

    // What a provider refuses.
    PVOID provider = 0;
    PVOID hash = 0;
    UCHAR digest[32] = {0};
    ULONG value = 0;
    ULONG size = 0;

    crypto->UnknownAlgorithmStatus = (ULONG)BCryptOpenAlgorithmProvider(&provider, L"NOSUCH", 0, 0);

    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&provider, L"SHA256", 0, 0)))
    {
        crypto->UnknownPropertyStatus = (ULONG)BCryptGetProperty(
            provider, L"NoSuchProperty", (UCHAR*)&value, sizeof(value), &size, 0
        );

        crypto->SmallPropertyStatus = (ULONG)BCryptGetProperty(provider, L"ObjectLength", (UCHAR*)&value, 2, &size, 0);

        if (NT_SUCCESS(BCryptCreateHash(provider, &hash, 0, 0, 0, 0, 0)))
        {
            crypto->ShortFinishStatus = (ULONG)BCryptFinishHash(hash, digest, 16, 0);
            BCryptFinishHash(hash, digest, sizeof(digest), 0);
            crypto->DataAfterFinishStatus = (ULONG)BCryptHashData(hash, digest, sizeof(digest), 0);
            BCryptDestroyHash(hash);
        }

        BCryptCloseAlgorithmProvider(provider, 0);
    }

    hash_bytes(L"SHA256", 0, 0, "sample", digest, sizeof(digest));

    // BCRYPT_ECCKEY_BLOB: the magic of a public key of P-256, the size of a coordinate, then X and Y.
    UCHAR ecc_blob[8 + sizeof(g_ecc_public_key)];
    *(ULONG*)ecc_blob = 0x31534345;
    *(ULONG*)(ecc_blob + 4) = 32;
    memcpy(ecc_blob + 8, g_ecc_public_key, sizeof(g_ecc_public_key));

    UCHAR signature[sizeof(g_rsa_signature)];
    PVOID key = 0;

    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&provider, L"ECDSA_P256", 0, 0)))
    {
        crypto->EccImportStatus = (ULONG)BCryptImportKeyPair(
            provider, 0, L"ECCPUBLICBLOB", &key, ecc_blob, sizeof(ecc_blob), 0
        );

        if (NT_SUCCESS((NTSTATUS)crypto->EccImportStatus))
        {
            memcpy(signature, g_ecc_signature, sizeof(g_ecc_signature));

            crypto->EccVerifyStatus = (ULONG)BCryptVerifySignature(
                key, 0, digest, sizeof(digest), signature, sizeof(g_ecc_signature), 0
            );

            signature[5] ^= 1;

            crypto->EccTamperedStatus = (ULONG)BCryptVerifySignature(
                key, 0, digest, sizeof(digest), signature, sizeof(g_ecc_signature), 0
            );

            BCryptDestroyKey(key);
        }

        BCryptCloseAlgorithmProvider(provider, 0);
    }

    // BCRYPT_RSAKEY_BLOB: RSA1, the bit length, the sizes of the exponent, the modulus and the two primes, then the
    // exponent and the modulus.
    UCHAR rsa_blob[24 + 3 + sizeof(g_rsa_modulus)];
    const ULONG rsa_header[6] = {0x31415352, sizeof(g_rsa_modulus) * 8, 3, sizeof(g_rsa_modulus), 0, 0};

    memcpy(rsa_blob, rsa_header, sizeof(rsa_header));

    rsa_blob[24] = 1;
    rsa_blob[25] = 0;
    rsa_blob[26] = 1;

    memcpy(rsa_blob + 27, g_rsa_modulus, sizeof(g_rsa_modulus));

    const WCHAR* padding[1] = {L"SHA256"};

    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&provider, L"RSA", 0, 0)))
    {
        UCHAR garbage[64] = {0};

        crypto->GarbageImportStatus = (ULONG)BCryptImportKeyPair(
            provider, 0, L"RSAPUBLICBLOB", &key, garbage, sizeof(garbage), 0
        );

        crypto->RsaImportStatus = (ULONG)BCryptImportKeyPair(
            provider, 0, L"RSAPUBLICBLOB", &key, rsa_blob, sizeof(rsa_blob), 0
        );

        if (NT_SUCCESS((NTSTATUS)crypto->RsaImportStatus))
        {
            BCryptGetProperty(key, L"SignatureLength", (UCHAR*)&value, sizeof(value), &size, 0);
            crypto->RsaSignatureLength = value;
            memcpy(signature, g_rsa_signature, sizeof(g_rsa_signature));

            crypto->RsaVerifyStatus = (ULONG)BCryptVerifySignature(
                key, (PVOID)padding, digest, sizeof(digest), signature, sizeof(g_rsa_signature), SOGEN_PAD_PKCS1
            );

            digest[0] ^= 1;

            crypto->RsaTamperedStatus = (ULONG)BCryptVerifySignature(
                key, (PVOID)padding, digest, sizeof(digest), signature, sizeof(g_rsa_signature), SOGEN_PAD_PKCS1
            );

            BCryptDestroyKey(key);
        }

        BCryptCloseAlgorithmProvider(provider, 0);
    }

    UCHAR first[16] = {0};
    UCHAR second[16] = {0};

    crypto->RandomStatus = (ULONG)BCryptGenRandom(0, first, sizeof(first), SOGEN_SYSTEM_RNG);
    BCryptGenRandom(0, second, sizeof(second), SOGEN_SYSTEM_RNG);
    crypto->RandomDiffers = !same_bytes(first, second, sizeof(first));
}

// The handle table of the calling process as ExEnumHandleTable shows it, and the type of the objects behind its
// entries.
typedef struct _SOGEN_HANDLES
{
    ULONG_PTR Count;
    ULONG_PTR Found;
    ULONG_PTR FoundHandle;
    ULONG_PTR Entry;
    ULONG_PTR LookupEntry;
    ULONG_PTR Locked;
    ULONG_PTR EntryObject;
    ULONG_PTR ReferencedObject;
    ULONG_PTR EntryAccess;
    ULONG_PTR ObjectType;
    ULONG_PTR ThreadType;
    ULONG_PTR ProcessObjectType;
    ULONG_PTR ProcessType;
    ULONG_PTR TypeIndex;
    ULONG_PTR TypeNamed;
    ULONG_PTR TableProcess;
    ULONG_PTR CurrentProcess;
} SOGEN_HANDLES;

typedef struct _SOGEN_HANDLE_SEARCH
{
    ULONG_PTR Wanted;
    ULONG_PTR Strip;
    SOGEN_HANDLES* Report;
} SOGEN_HANDLE_SEARCH;

__declspec(dllimport) BOOLEAN ExEnumHandleTable(PVOID table, PVOID routine, PVOID parameter, HANDLE* handle);
__declspec(dllimport) PVOID ObGetObjectType(PVOID object);
__declspec(dllimport) PVOID IoGetCurrentProcess(void);

// EPROCESS.ObjectTable of Windows 11 24H2.
#define SOGEN_EPROCESS_OBJECT_TABLE 0x300

// The routine gets each entry locked and gives it back unlocked, as ExEnumHandleTable has expected since Windows 8.
static BOOLEAN examine_handle(PVOID table, ULONG_PTR* entry, HANDLE handle, PVOID parameter)
{
    (void)table;

    SOGEN_HANDLE_SEARCH* search = (SOGEN_HANDLE_SEARCH*)parameter;
    SOGEN_HANDLES* report = search->Report;
    BOOLEAN found = 0;

    ++report->Count;

    if (((ULONG_PTR)handle & ~(ULONG_PTR)3) == search->Wanted)
    {
        report->Entry = (ULONG_PTR)entry;
        report->Locked = (entry[0] & 1) == 0;

        // The object's header from the entry's ObjectPointerBits, and the object after it.
        report->EntryObject = (((entry[0] >> 20) << 4) | 0xFFFF000000000000ULL) + 0x30;
        report->EntryAccess = entry[1] & 0x1FFFFFF;

        entry[1] &= ~search->Strip;
        found = 1;
    }

    _InterlockedOr64((volatile LONGLONG*)entry, 1);

    return found;
}

static void describe_handles(SOGEN_HANDLES* handles, const ULONG_PTR wanted, const ULONG_PTR strip)
{
    memset(handles, 0, sizeof(*handles));

    const UCHAR* process = (const UCHAR*)IoGetCurrentProcess();
    const UCHAR* table = *(const UCHAR* const*)(process + SOGEN_EPROCESS_OBJECT_TABLE);
    SOGEN_HANDLE_SEARCH search = {wanted & ~(ULONG_PTR)3, strip, handles};
    HANDLE found = 0;

    handles->Found = ExEnumHandleTable((PVOID)table, (PVOID)(ULONG_PTR)examine_handle, &search, &found);
    handles->FoundHandle = (ULONG_PTR)found;
    handles->CurrentProcess = (ULONG_PTR)process;
    handles->TableProcess = *(const ULONG_PTR*)(table + 0x10);

    // ExpLookupHandleTableEntry: the entries themselves, or one or two directories above pages of 256 entries.
    const ULONG_PTR code = *(const ULONG_PTR*)(table + 0x8);
    const ULONG_PTR value = search.Wanted;

    if (value < *(const ULONG*)table)
    {
        if ((code & 3) == 0)
        {
            handles->LookupEntry = code + value * 4;
        }
        else if ((code & 3) == 1)
        {
            handles->LookupEntry = *(const ULONG_PTR*)(code - 1 + (value >> 10) * 8) + (value & 0x3FF) * 4;
        }
        else
        {
            const ULONG_PTR middle = *(const ULONG_PTR*)(code - 2 + (value >> 19) * 8);
            handles->LookupEntry = *(const ULONG_PTR*)(middle + ((value >> 10) & 0x1FF) * 8) + (value & 0x3FF) * 4;
        }
    }

    PVOID referenced = 0;

    if (NT_SUCCESS(ObReferenceObjectByHandle((HANDLE)wanted, 0, 0, 0, &referenced, 0)))
    {
        handles->ReferencedObject = (ULONG_PTR)referenced;
        ObfDereferenceObject(referenced);
    }

    if (handles->EntryObject)
    {
        const UCHAR* type = (const UCHAR*)ObGetObjectType((PVOID)handles->EntryObject);
        handles->ObjectType = (ULONG_PTR)type;

        if (type)
        {
            // OBJECT_TYPE: Name and Index.
            static const WCHAR thread_name[] = L"Thread";
            const UNICODE_STRING* name = (const UNICODE_STRING*)(type + 0x10);

            handles->TypeIndex = type[0x28];

            handles->TypeNamed = name->Length == sizeof(thread_name) - sizeof(WCHAR) && name->Buffer
                && same_bytes((const UCHAR*)name->Buffer, (const UCHAR*)thread_name, name->Length);
        }
    }

    handles->ThreadType = (ULONG_PTR)PsThreadType;
    handles->ProcessObjectType = (ULONG_PTR)ObGetObjectType((PVOID)process);
    handles->ProcessType = (ULONG_PTR)PsProcessType;
}

// The signature a file carries as CI.dll verifies it: the digest of the file, the certificates of the signer and of
// the time stamp, and what CiCheckSignedFile answers for that digest and for others.
typedef struct _SOGEN_INTEGRITY
{
    ULONG_PTR ValidateStatus;
    ULONG_PTR DigestSize;
    ULONG_PTR DigestAlgorithm;
    ULONG_PTR SigningTime;
    ULONG_PTR SignerSize;
    ULONG_PTR SignerStatus;
    ULONG_PTR NotBefore;
    ULONG_PTR NotAfter;
    ULONG_PTR MemberCount;
    ULONG_PTR KeyCount;
    ULONG_PTR LeafDigestAlgorithm;
    ULONG_PTR LeafDigestSize;
    ULONG_PTR CertificateEncoded;
    ULONG_PTR RootSelfSigned;
    ULONG_PTR StamperMemberCount;
    ULONG_PTR FreedSize;
    ULONG_PTR FreedChain;

    ULONG_PTR CheckStatus;
    ULONG_PTR CheckTime;
    ULONG_PTR CheckMemberCount;

    ULONG_PTR TamperedDigestStatus;
    ULONG_PTR WrongAlgorithmStatus;
    ULONG_PTR TamperedSignatureStatus;
    UCHAR Digest[64];
    CHAR LeafSubject[64];
    CHAR RootSubject[64];
} SOGEN_INTEGRITY;

// PolicyInfo, which CI.dll fills for the signer and for the time stamp.
typedef struct _SOGEN_POLICY_INFO
{
    ULONG StructSize;
    NTSTATUS VerificationStatus;
    ULONG Flags;
    UCHAR* ChainInfo;
    LONGLONG RevocationTime;
    LONGLONG NotBeforeTime;
    LONGLONG NotAfterTime;
} SOGEN_POLICY_INFO;

_Static_assert(sizeof(SOGEN_POLICY_INFO) == 0x30, "PolicyInfo");

__declspec(dllimport) NTSTATUS CiValidateFileObject(
    PVOID file_object,
    int flags,
    int level,
    SOGEN_POLICY_INFO* signer,
    SOGEN_POLICY_INFO* time_stamper,
    LONGLONG* signing_time,
    UCHAR* digest,
    int* digest_size,
    int* digest_algorithm
);

__declspec(dllimport) NTSTATUS CiCheckSignedFile(
    const UCHAR* digest,
    int digest_size,
    int digest_algorithm,
    const UCHAR* certificate,
    int size,
    SOGEN_POLICY_INFO* signer,
    LONGLONG* signing_time,
    SOGEN_POLICY_INFO* time_stamper
);

__declspec(dllimport) PVOID CiFreePolicyInfo(SOGEN_POLICY_INFO* policy);

// CertChainInfoHeader: the members and their number; a member is 0x78 bytes with its subject, its issuer and its
// certificate.
#define SOGEN_CHAIN_KEY_COUNT    0x10
#define SOGEN_CHAIN_MEMBERS      0x28
#define SOGEN_CHAIN_MEMBER_COUNT 0x30
#define SOGEN_CHAIN_MEMBER_SIZE  0x78
#define SOGEN_MEMBER_SUBJECT     0x48
#define SOGEN_MEMBER_ISSUER      0x58
#define SOGEN_MEMBER_CERTIFICATE 0x68
#define SOGEN_CALG_SHA1          0x8004

static ULONG chain_member_count(const SOGEN_POLICY_INFO* policy)
{
    return policy->ChainInfo ? *(const ULONG*)(policy->ChainInfo + SOGEN_CHAIN_MEMBER_COUNT) : 0;
}

static const UCHAR* chain_member(const SOGEN_POLICY_INFO* policy, ULONG index)
{
    return *(const UCHAR* const*)(policy->ChainInfo + SOGEN_CHAIN_MEMBERS) + (SIZE_T)index * SOGEN_CHAIN_MEMBER_SIZE;
}

// A name of a member: where the text is, and its length.
static USHORT copy_name(const UCHAR* name, CHAR* text, SIZE_T capacity)
{
    const CHAR* source = *(const CHAR* const*)name;
    const USHORT length = *(const USHORT*)(name + 8);

    for (SIZE_T i = 0; source && i < length && i + 1 < capacity; ++i)
    {
        text[i] = source[i];
    }

    return length;
}

static void describe_integrity(SOGEN_INTEGRITY* integrity, const WCHAR* name)
{
    memset(integrity, 0, sizeof(*integrity));

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, name);

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE file = 0;
    PVOID object = 0;

    if (!NT_SUCCESS(IoCreateFileEx(&file, 0x1200A9, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0)))
    {
        return;
    }

    if (!NT_SUCCESS(ObReferenceObjectByHandle(file, 0, 0, 0, &object, 0)))
    {
        ZwClose(file);
        return;
    }

    SOGEN_POLICY_INFO signer = {0};
    SOGEN_POLICY_INFO stamper = {0};
    LONGLONG signing_time = 0;
    int digest_size = sizeof(integrity->Digest);
    int digest_algorithm = 0;

    integrity->ValidateStatus = (ULONG)CiValidateFileObject(
        object, 0, 0, &signer, &stamper, &signing_time, integrity->Digest, &digest_size, &digest_algorithm
    );

    integrity->DigestSize = (ULONG)digest_size;
    integrity->DigestAlgorithm = (ULONG)digest_algorithm;
    integrity->SigningTime = (ULONG_PTR)signing_time;
    integrity->SignerSize = signer.StructSize;
    integrity->SignerStatus = (ULONG)signer.VerificationStatus;
    integrity->NotBefore = (ULONG_PTR)signer.NotBeforeTime;
    integrity->NotAfter = (ULONG_PTR)signer.NotAfterTime;
    integrity->MemberCount = chain_member_count(&signer);
    integrity->StamperMemberCount = chain_member_count(&stamper);

    if (integrity->MemberCount)
    {
        const UCHAR* leaf = chain_member(&signer, 0);
        const UCHAR* root = chain_member(&signer, (ULONG)integrity->MemberCount - 1);
        const UCHAR* certificate = *(const UCHAR* const*)(leaf + SOGEN_MEMBER_CERTIFICATE + 8);
        CHAR issuer[64] = {0};

        integrity->KeyCount = *(const ULONG*)(signer.ChainInfo + SOGEN_CHAIN_KEY_COUNT);
        integrity->LeafDigestAlgorithm = *(const ULONG*)leaf;
        integrity->LeafDigestSize = *(const ULONG*)(leaf + 4);

        integrity->CertificateEncoded = *(const ULONG*)(leaf + SOGEN_MEMBER_CERTIFICATE) > 0x100 && certificate
            && certificate[0] == 0x30;

        copy_name(leaf + SOGEN_MEMBER_SUBJECT, integrity->LeafSubject, sizeof(integrity->LeafSubject));

        const USHORT subject_length = copy_name(
            root + SOGEN_MEMBER_SUBJECT, integrity->RootSubject, sizeof(integrity->RootSubject)
        );

        const USHORT issuer_length = copy_name(root + SOGEN_MEMBER_ISSUER, issuer, sizeof(issuer));

        integrity->RootSelfSigned = subject_length == issuer_length && subject_length < sizeof(issuer)
            && same_bytes((const UCHAR*)integrity->RootSubject, (const UCHAR*)issuer, subject_length);
    }

    CiFreePolicyInfo(&signer);
    CiFreePolicyInfo(&stamper);
    integrity->FreedSize = signer.StructSize;
    integrity->FreedChain = (ULONG_PTR)signer.ChainInfo;

    // The certificate table of the file as it is on disk, which the file's certificate directory names by its offset.
    PVOID data = 0;

    if (NT_SUCCESS(
            MmCreateSection(&data, SOGEN_SECTION_ALL_ACCESS, 0, 0, SOGEN_PAGE_READONLY, SOGEN_SEC_COMMIT, file, 0)
        ))
    {
        PVOID view = 0;
        SIZE_T size = 0;

        if (NT_SUCCESS(MmMapViewInSystemSpace(data, &view, &size)))
        {
            const UCHAR* base = (const UCHAR*)view;
            const UCHAR* headers = base + *(const LONG*)(base + 0x3C);
            const ULONG table = *(const ULONG*)(headers + 0x18 + 112 + 4 * 8);
            const ULONG table_size = *(const ULONG*)(headers + 0x18 + 112 + 4 * 8 + 4);

            if (table && table_size > 0x200 && (SIZE_T)table + table_size <= size)
            {
                LONGLONG time = 0;

                integrity->CheckStatus = (ULONG)CiCheckSignedFile(
                    integrity->Digest,
                    digest_size,
                    digest_algorithm,
                    base + table,
                    (int)table_size,
                    &signer,
                    &time,
                    &stamper
                );

                integrity->CheckTime = (ULONG_PTR)time;
                integrity->CheckMemberCount = chain_member_count(&signer);

                CiFreePolicyInfo(&signer);
                CiFreePolicyInfo(&stamper);

                UCHAR other[64];
                memcpy(other, integrity->Digest, sizeof(other));
                other[0] ^= 1;

                integrity->TamperedDigestStatus = (ULONG)CiCheckSignedFile(
                    other, digest_size, digest_algorithm, base + table, (int)table_size, &signer, &time, &stamper
                );

                CiFreePolicyInfo(&signer);
                CiFreePolicyInfo(&stamper);

                integrity->WrongAlgorithmStatus = (ULONG)CiCheckSignedFile(
                    integrity->Digest, 20, SOGEN_CALG_SHA1, base + table, (int)table_size, &signer, &time, &stamper
                );

                CiFreePolicyInfo(&signer);
                CiFreePolicyInfo(&stamper);

                // One bit of what is signed changed, inside the copy of the table.
                UCHAR* copy = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, table_size, 'gPgS');

                if (copy)
                {
                    memcpy(copy, base + table, table_size);
                    copy[0x108] ^= 1;

                    integrity->TamperedSignatureStatus = (ULONG)CiCheckSignedFile(
                        integrity->Digest,
                        digest_size,
                        digest_algorithm,
                        copy,
                        (int)table_size,
                        &signer,
                        &time,
                        &stamper
                    );

                    CiFreePolicyInfo(&signer);
                    CiFreePolicyInfo(&stamper);
                    ExFreePoolWithTag(copy, 'gPgS');
                }
            }

            MmUnmapViewInSystemSpace(view);
        }

        ObfDereferenceObject(data);
    }

    ObfDereferenceObject(object);
    ZwClose(file);
}

// A file that carries no signature as CI.dll finds it signed: the digest of the file, the catalog that lists it and
// what the catalog's signature tells, and what CiVerifyHashInCatalog answers for that digest, for the SHA-1 digest of
// the file, which the program computed, and for what it refuses.
typedef struct _SOGEN_CATALOG
{
    ULONG_PTR ValidateStatus;
    ULONG_PTR DigestSize;
    ULONG_PTR DigestAlgorithm;
    ULONG_PTR ValidateMemberCount;
    ULONG_PTR ValidateTime;
    ULONG_PTR VerifyStatus;

    ULONG_PTR NameLength;
    ULONG_PTR NameCapacity;
    ULONG_PTR NameFreed;

    ULONG_PTR SigningTime;
    ULONG_PTR NotBefore;
    ULONG_PTR NotAfter;
    ULONG_PTR MemberCount;
    ULONG_PTR StamperMemberCount;
    ULONG_PTR RootSelfSigned;
    ULONG_PTR Sha1Status;
    ULONG_PTR Sha1NameLength;
    ULONG_PTR OtherDigestStatus;
    ULONG_PTR OtherDigestTime;
    ULONG_PTR WeakAlgorithmStatus;
    ULONG_PTR WeakAlgorithmTime;
    ULONG_PTR NoKindStatus;
    UCHAR Digest[64];
    CHAR LeafSubject[64];
    CHAR RootSubject[64];
    WCHAR Name[160];
    WCHAR Sha1Name[160];
} SOGEN_CATALOG;

#define SOGEN_SHA1_SIZE     20
#define SOGEN_CALG_MD5      0x8003

// The kinds of catalog callers of CiVerifyHashInCatalog are known to ask for.
#define SOGEN_CATALOG_KINDS 0x2007F

__declspec(dllimport) NTSTATUS CiVerifyHashInCatalog(
    const UCHAR* digest,
    int digest_size,
    int digest_algorithm,
    int attach,
    int restriction,
    int kinds,
    SOGEN_POLICY_INFO* signer,
    UNICODE_STRING* catalog_name,
    LONGLONG* signing_time,
    SOGEN_POLICY_INFO* time_stamper
);

// The name of a catalog is a copy the caller frees.
static USHORT take_catalog_name(UNICODE_STRING* name, WCHAR* text, SIZE_T capacity)
{
    const USHORT length = name->Length;

    for (SIZE_T i = 0; name->Buffer && i < length / sizeof(WCHAR) && i + 1 < capacity; ++i)
    {
        text[i] = name->Buffer[i];
    }

    RtlFreeUnicodeString(name);

    return length;
}

static void describe_catalog(SOGEN_CATALOG* catalog, const WCHAR* name, const UCHAR* sha1)
{
    memset(catalog, 0, sizeof(*catalog));

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, name);

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE file = 0;
    PVOID object = 0;

    if (!NT_SUCCESS(IoCreateFileEx(&file, 0x1200A9, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0)))
    {
        return;
    }

    if (!NT_SUCCESS(ObReferenceObjectByHandle(file, 0, 0, 0, &object, 0)))
    {
        ZwClose(file);
        return;
    }

    SOGEN_POLICY_INFO signer = {0};
    SOGEN_POLICY_INFO stamper = {0};
    LONGLONG time = 0;
    int digest_size = sizeof(catalog->Digest);
    int digest_algorithm = 0;

    catalog->ValidateStatus = (ULONG)CiValidateFileObject(
        object, 0, 0, &signer, &stamper, &time, catalog->Digest, &digest_size, &digest_algorithm
    );

    catalog->DigestSize = (ULONG)digest_size;
    catalog->DigestAlgorithm = (ULONG)digest_algorithm;
    catalog->ValidateMemberCount = chain_member_count(&signer);
    catalog->ValidateTime = (ULONG_PTR)time;

    CiFreePolicyInfo(&signer);
    CiFreePolicyInfo(&stamper);
    ObfDereferenceObject(object);
    ZwClose(file);

    if (catalog->ValidateStatus != 0)
    {
        return;
    }

    UNICODE_STRING found = {0};

    time = 0;

    catalog->VerifyStatus = (ULONG)CiVerifyHashInCatalog(
        catalog->Digest, digest_size, digest_algorithm, 1, 0, SOGEN_CATALOG_KINDS, &signer, &found, &time, &stamper
    );

    catalog->NameCapacity = found.MaximumLength;
    catalog->NameLength = take_catalog_name(&found, catalog->Name, sizeof(catalog->Name) / sizeof(catalog->Name[0]));
    catalog->NameFreed = found.Buffer == 0;
    catalog->SigningTime = (ULONG_PTR)time;
    catalog->NotBefore = (ULONG_PTR)signer.NotBeforeTime;
    catalog->NotAfter = (ULONG_PTR)signer.NotAfterTime;
    catalog->MemberCount = chain_member_count(&signer);
    catalog->StamperMemberCount = chain_member_count(&stamper);

    if (catalog->MemberCount)
    {
        const UCHAR* root = chain_member(&signer, (ULONG)catalog->MemberCount - 1);
        CHAR issuer[64] = {0};

        copy_name(chain_member(&signer, 0) + SOGEN_MEMBER_SUBJECT, catalog->LeafSubject, sizeof(catalog->LeafSubject));

        const USHORT subject_length = copy_name(
            root + SOGEN_MEMBER_SUBJECT, catalog->RootSubject, sizeof(catalog->RootSubject)
        );

        const USHORT issuer_length = copy_name(root + SOGEN_MEMBER_ISSUER, issuer, sizeof(issuer));

        catalog->RootSelfSigned = subject_length == issuer_length && subject_length < sizeof(issuer)
            && same_bytes((const UCHAR*)catalog->RootSubject, (const UCHAR*)issuer, subject_length);
    }

    CiFreePolicyInfo(&signer);
    CiFreePolicyInfo(&stamper);

    catalog->Sha1Status = (ULONG)CiVerifyHashInCatalog(
        sha1, SOGEN_SHA1_SIZE, SOGEN_CALG_SHA1, 1, 0, SOGEN_CATALOG_KINDS, &signer, &found, &time, &stamper
    );

    catalog->Sha1NameLength = take_catalog_name(
        &found, catalog->Sha1Name, sizeof(catalog->Sha1Name) / sizeof(catalog->Sha1Name[0])
    );

    CiFreePolicyInfo(&signer);
    CiFreePolicyInfo(&stamper);

    // A lookup that is refused for its algorithm leaves the time alone; one that finds nothing has cleared it.
    UCHAR other[64];
    memcpy(other, catalog->Digest, sizeof(other));
    other[0] ^= 1;
    time = 1;

    catalog->OtherDigestStatus = (ULONG)CiVerifyHashInCatalog(
        other, digest_size, digest_algorithm, 1, 0, SOGEN_CATALOG_KINDS, &signer, &found, &time, &stamper
    );

    catalog->OtherDigestTime = (ULONG_PTR)time;
    time = 1;

    catalog->WeakAlgorithmStatus = (ULONG)CiVerifyHashInCatalog(
        catalog->Digest, 16, SOGEN_CALG_MD5, 1, 0, SOGEN_CATALOG_KINDS, &signer, &found, &time, &stamper
    );

    catalog->WeakAlgorithmTime = (ULONG_PTR)time;

    catalog->NoKindStatus = (ULONG)CiVerifyHashInCatalog(
        catalog->Digest, digest_size, digest_algorithm, 1, 0, 0, &signer, &found, &time, &stamper
    );
}

// The handles the program has to files, and the path of the first for an open of the driver's own.
typedef struct _SOGEN_FILES_INPUT
{
    ULONG_PTR File;
    ULONG_PTR Again;
    ULONG_PTR Other;
    ULONG_PTR Device;
    WCHAR Path[128];
} SOGEN_FILES_INPUT;

// The FILE_OBJECT of a file the program opened, as a driver finds it behind the handle: how the file was opened, the
// devices of its volume, what the file system keeps for it, its names, and how long the object lasts.
typedef struct _SOGEN_FILES
{
    ULONG_PTR ReferenceStatus;
    ULONG_PTR Type;
    ULONG_PTR Size;
    ULONG_PTR Flags;
    ULONG_PTR Access;
    ULONG_PTR CurrentByteOffset;
    ULONG_PTR EventsReady;
    ULONG_PTR AgainFlags;
    ULONG_PTR AgainAccess;
    ULONG_PTR SameContext;
    ULONG_PTR OtherContext;
    ULONG_PTR DeviceType;
    ULONG_PTR DeviceIsVolume;
    ULONG_PTR VpbFlags;
    ULONG_PTR VpbSerial;
    ULONG_PTR FileSystemType;
    ULONG_PTR RelatedIsTop;

    ULONG_PTR DiskStatus;
    ULONG_PTR DiskIsVolume;
    ULONG_PTR DiskOfVolumeStatus;

    ULONG_PTR FcbFileSize;
    ULONG_PTR FcbAllocationSize;
    ULONG_PTR FcbFlags;
    ULONG_PTR FcbLocks;

    ULONG_PTR SizeStatus;
    ULONG_PTR FileSize;
    ULONG_PTR ImageSection;
    ULONG_PTR ImageSectionFile;
    ULONG_PTR OtherImageSection;

    ULONG_PTR NameStatus;
    ULONG_PTR NameReturn;
    ULONG_PTR NameTerminated;

    ULONG_PTR ShortNameStatus;
    ULONG_PTR ShortNameReturn;
    ULONG_PTR OverflowStatus;
    ULONG_PTR DosNameStatus;
    ULONG_PTR VolumeNameStatus;
    ULONG_PTR DevicePointerStatus;
    ULONG_PTR DevicePointerMatches;
    ULONG_PTR WrongTypeStatus;

    ULONG_PTR OwnOpenStatus;
    ULONG_PTR OwnFlags;
    ULONG_PTR OwnSameContext;

    ULONG_PTR ClosedHandleStatus;
    ULONG_PTR OutlivesStatus;
    ULONG_PTR OutlivesSize;
    ULONG_PTR ProcessFileStatus;
    ULONG_PTR ProcessFileFlags;
    ULONG_PTR SystemFileStatus;
    ULONG_PTR ImageNameStatus;
    ULONG_PTR OwnDeviceFile;
    ULONG_PTR OwnDeviceFlags;
    WCHAR FileName[128];
    WCHAR Name[160];
    WCHAR DosName[160];
    WCHAR VolumeName[8];
    WCHAR ProcessFileName[160];
    WCHAR ImageName[160];
} SOGEN_FILES;

// FILE_OBJECT, DEVICE_OBJECT, VPB, FSRTL_ADVANCED_FCB_HEADER, SECTION_OBJECT_POINTERS and CONTROL_AREA by the offsets
// of their fields (Windows 11 24H2).
#define SOGEN_FILE_DEVICE_OBJECT        0x08
#define SOGEN_FILE_VPB                  0x10
#define SOGEN_FILE_FS_CONTEXT           0x18
#define SOGEN_FILE_FS_CONTEXT2          0x20
#define SOGEN_FILE_SECTION_POINTER      0x28
#define SOGEN_FILE_ACCESS               0x4A
#define SOGEN_FILE_FLAGS                0x50
#define SOGEN_FILE_NAME                 0x58
#define SOGEN_FILE_OFFSET               0x68
#define SOGEN_FILE_LOCK                 0x80
#define SOGEN_FILE_EVENT                0x98
#define SOGEN_FILE_IRP_LIST             0xC0
#define SOGEN_DEVICE_ATTACHED           0x18
#define SOGEN_DEVICE_VPB                0x38
#define SOGEN_DEVICE_TYPE               0x48
#define SOGEN_VPB_FLAGS                 0x04
#define SOGEN_VPB_DEVICE                0x08
#define SOGEN_VPB_REAL_DEVICE           0x10
#define SOGEN_VPB_SERIAL                0x18
#define SOGEN_FCB_RESOURCE              0x08
#define SOGEN_FCB_PAGING_RESOURCE       0x10
#define SOGEN_FCB_ALLOCATION_SIZE       0x18
#define SOGEN_FCB_FILE_SIZE             0x20
#define SOGEN_FCB_FAST_MUTEX            0x30
#define SOGEN_IMAGE_SECTION_OBJECT      0x10
#define SOGEN_AREA_FILE_POINTER         0x40
#define SOGEN_FIELD(type, base, offset) (*(type const*)((const UCHAR*)(base) + (offset)))

__declspec(dllimport) PVOID* IoFileObjectType;
__declspec(dllimport) PVOID* ExEventObjectType;

__declspec(dllimport) NTSTATUS
ObQueryNameString(PVOID object, PVOID name_information, ULONG length, ULONG* return_length);

__declspec(dllimport) NTSTATUS IoQueryFileDosDeviceName(PVOID file_object, UNICODE_STRING** name_information);
__declspec(dllimport) NTSTATUS IoVolumeDeviceToDosName(PVOID volume_device_object, UNICODE_STRING* dos_name);
__declspec(dllimport) PVOID IoGetRelatedDeviceObject(PVOID file_object);
__declspec(dllimport) PVOID IoGetBaseFileSystemDeviceObject(PVOID file_object);
__declspec(dllimport) NTSTATUS IoGetDiskDeviceObject(PVOID file_system_device_object, PVOID* disk_device_object);

__declspec(dllimport) NTSTATUS
IoGetDeviceObjectPointer(UNICODE_STRING* name, ULONG access, PVOID* file_object, PVOID* device_object);

__declspec(dllimport) NTSTATUS FsRtlGetFileSize(PVOID file_object, LONGLONG* size);
__declspec(dllimport) NTSTATUS PsReferenceProcessFilePointer(PVOID process, PVOID* file_object);
__declspec(dllimport) NTSTATUS SeLocateProcessImageName(PVOID process, UNICODE_STRING** image_file_name);

static void copy_string(const UNICODE_STRING* string, WCHAR* text, SIZE_T capacity)
{
    for (SIZE_T i = 0; string->Buffer && i < string->Length / sizeof(WCHAR) && i + 1 < capacity; ++i)
    {
        text[i] = string->Buffer[i];
    }
}

// ReadAccess, WriteAccess, DeleteAccess, SharedRead, SharedWrite and SharedDelete, a byte each.
static ULONG_PTR file_access(const UCHAR* object)
{
    ULONG_PTR access = 0;

    for (ULONG i = 0; i < 6; ++i)
    {
        access |= (ULONG_PTR)(object[SOGEN_FILE_ACCESS + i] != 0) << (8 * i);
    }

    return access;
}

static void describe_files(SOGEN_FILES* files, const SOGEN_FILES_INPUT* input, PVOID request_file)
{
    memset(files, 0, sizeof(*files));

    PVOID file = 0;
    files->ReferenceStatus = (ULONG)ObReferenceObjectByHandle((HANDLE)input->File, 0, *IoFileObjectType, 0, &file, 0);

    if (!file)
    {
        return;
    }

    const UCHAR* object = (const UCHAR*)file;
    files->Type = SOGEN_FIELD(USHORT, object, 0);
    files->Size = SOGEN_FIELD(USHORT, object, 2);
    files->Flags = SOGEN_FIELD(ULONG, object, SOGEN_FILE_FLAGS);
    files->Access = file_access(object);
    files->CurrentByteOffset = SOGEN_FIELD(ULONG_PTR, object, SOGEN_FILE_OFFSET);

    files->EventsReady = object[SOGEN_FILE_EVENT] == 0 && object[SOGEN_FILE_LOCK] == 1
        && SOGEN_FIELD(const UCHAR*, object, SOGEN_FILE_IRP_LIST) == object + SOGEN_FILE_IRP_LIST;

    copy_string(
        (const UNICODE_STRING*)(object + SOGEN_FILE_NAME), files->FileName, sizeof(files->FileName) / sizeof(WCHAR)
    );

    // What the file system keeps for the file, which the opens of a file share and another file does not.
    const UCHAR* context = SOGEN_FIELD(const UCHAR*, object, SOGEN_FILE_FS_CONTEXT);
    const UCHAR* sections = SOGEN_FIELD(const UCHAR*, object, SOGEN_FILE_SECTION_POINTER);
    const LONG* mutex = SOGEN_FIELD(const LONG*, context, SOGEN_FCB_FAST_MUTEX);

    files->FcbFileSize = SOGEN_FIELD(ULONG_PTR, context, SOGEN_FCB_FILE_SIZE);
    files->FcbAllocationSize = SOGEN_FIELD(ULONG_PTR, context, SOGEN_FCB_ALLOCATION_SIZE);
    files->FcbFlags = context[4] | ((ULONG_PTR)context[6] << 8) | ((ULONG_PTR)(context[7] >> 4) << 16);

    files->FcbLocks = SOGEN_FIELD(PVOID, context, SOGEN_FCB_RESOURCE)
        && SOGEN_FIELD(PVOID, context, SOGEN_FCB_PAGING_RESOURCE) && mutex && *mutex == 1;

    LONGLONG size = 0;
    files->SizeStatus = (ULONG)FsRtlGetFileSize(file, &size);
    files->FileSize = (ULONG_PTR)size;

    const UCHAR* image_area = SOGEN_FIELD(const UCHAR*, sections, SOGEN_IMAGE_SECTION_OBJECT);
    files->ImageSection = image_area != 0;

    if (image_area)
    {
        const UCHAR* mapped = (const UCHAR*)(SOGEN_FIELD(ULONG_PTR, image_area, SOGEN_AREA_FILE_POINTER)
                                             & ~(ULONG_PTR)0xF);

        files->ImageSectionFile = mapped && SOGEN_FIELD(const UCHAR*, mapped, SOGEN_FILE_FS_CONTEXT) == context;
    }

    PVOID again = 0;

    if (NT_SUCCESS(ObReferenceObjectByHandle((HANDLE)input->Again, 0, *IoFileObjectType, 0, &again, 0)) && again)
    {
        const UCHAR* second = (const UCHAR*)again;
        files->AgainFlags = SOGEN_FIELD(ULONG, second, SOGEN_FILE_FLAGS);
        files->AgainAccess = file_access(second);

        files->SameContext = second != object && SOGEN_FIELD(const UCHAR*, second, SOGEN_FILE_FS_CONTEXT) == context
            && SOGEN_FIELD(const UCHAR*, second, SOGEN_FILE_SECTION_POINTER) == sections
            && SOGEN_FIELD(PVOID, second, SOGEN_FILE_FS_CONTEXT2) != SOGEN_FIELD(PVOID, object, SOGEN_FILE_FS_CONTEXT2);

        ObfDereferenceObject(again);
    }

    PVOID other = 0;

    if (NT_SUCCESS(ObReferenceObjectByHandle((HANDLE)input->Other, 0, *IoFileObjectType, 0, &other, 0)) && other)
    {
        const UCHAR* third = (const UCHAR*)other;
        const UCHAR* other_sections = SOGEN_FIELD(const UCHAR*, third, SOGEN_FILE_SECTION_POINTER);

        files->OtherContext = SOGEN_FIELD(const UCHAR*, third, SOGEN_FILE_FS_CONTEXT) != context
            && other_sections != sections;

        files->OtherImageSection = SOGEN_FIELD(PVOID, other_sections, SOGEN_IMAGE_SECTION_OBJECT) != 0;
        ObfDereferenceObject(other);
    }

    // The volume's device, the file system's device over it, and the VPB that joins them.
    const UCHAR* volume = SOGEN_FIELD(const UCHAR*, object, SOGEN_FILE_DEVICE_OBJECT);
    const UCHAR* vpb = SOGEN_FIELD(const UCHAR*, object, SOGEN_FILE_VPB);
    const UCHAR* base = (const UCHAR*)IoGetBaseFileSystemDeviceObject(file);
    const UCHAR* top = base;

    while (top && SOGEN_FIELD(const UCHAR*, top, SOGEN_DEVICE_ATTACHED))
    {
        top = SOGEN_FIELD(const UCHAR*, top, SOGEN_DEVICE_ATTACHED);
    }

    if (volume && vpb && base)
    {
        PVOID disk = 0;

        files->DeviceType = SOGEN_FIELD(ULONG, volume, SOGEN_DEVICE_TYPE);

        files->DeviceIsVolume = SOGEN_FIELD(const UCHAR*, volume, SOGEN_DEVICE_VPB) == vpb
            && SOGEN_FIELD(const UCHAR*, vpb, SOGEN_VPB_REAL_DEVICE) == volume
            && SOGEN_FIELD(const UCHAR*, vpb, SOGEN_VPB_DEVICE) == base;

        files->VpbFlags = SOGEN_FIELD(USHORT, vpb, SOGEN_VPB_FLAGS);
        files->VpbSerial = SOGEN_FIELD(ULONG, vpb, SOGEN_VPB_SERIAL);
        files->FileSystemType = SOGEN_FIELD(ULONG, base, SOGEN_DEVICE_TYPE);
        files->RelatedIsTop = (const UCHAR*)IoGetRelatedDeviceObject(file) == top;
        files->DiskStatus = (ULONG)IoGetDiskDeviceObject((PVOID)base, &disk);
        files->DiskIsVolume = disk == (PVOID)volume;

        if (disk)
        {
            ObfDereferenceObject(disk);
        }

        files->DiskOfVolumeStatus = (ULONG)IoGetDiskDeviceObject((PVOID)volume, &disk);
    }

    // The names: the object manager's, which is the device's and then the file's, and the one programs use.
    UCHAR device_name[sizeof(UNICODE_STRING) + 128];
    UCHAR name[sizeof(UNICODE_STRING) + sizeof(files->Name)];
    ULONG device_length = 0;
    ULONG returned = 0;

    memset(device_name, 0, sizeof(device_name));
    memset(name, 0, sizeof(name));
    files->ShortNameStatus = (ULONG)ObQueryNameString(file, 0, 0, &returned);
    files->ShortNameReturn = returned;

    if (volume && NT_SUCCESS(ObQueryNameString((PVOID)volume, device_name, sizeof(device_name), &device_length)))
    {
        files->OverflowStatus = (ULONG)ObQueryNameString(file, name, device_length, &returned);

        PVOID opened_file = 0;
        PVOID opened_device = 0;

        files->DevicePointerStatus = (ULONG)IoGetDeviceObjectPointer(
            (UNICODE_STRING*)device_name, 0x80, &opened_file, &opened_device
        );

        files->DevicePointerMatches = opened_file
            && SOGEN_FIELD(const UCHAR*, opened_file, SOGEN_FILE_DEVICE_OBJECT) == volume
            && opened_device == IoGetRelatedDeviceObject(file);

        if (opened_file)
        {
            ObfDereferenceObject(opened_file);
        }

        UNICODE_STRING letter = {0};
        files->VolumeNameStatus = (ULONG)IoVolumeDeviceToDosName((PVOID)volume, &letter);
        copy_string(&letter, files->VolumeName, sizeof(files->VolumeName) / sizeof(WCHAR));

        if (letter.Buffer)
        {
            ExFreePoolWithTag(letter.Buffer, 0);
        }
    }

    files->NameStatus = (ULONG)ObQueryNameString(file, name, sizeof(name), &returned);
    files->NameReturn = returned;

    const UNICODE_STRING* named = (const UNICODE_STRING*)name;

    files->NameTerminated = named->Buffer && named->MaximumLength == named->Length + sizeof(WCHAR)
        && named->Buffer[named->Length / sizeof(WCHAR)] == 0;

    copy_string(named, files->Name, sizeof(files->Name) / sizeof(WCHAR));

    UNICODE_STRING* dos_name = 0;
    files->DosNameStatus = (ULONG)IoQueryFileDosDeviceName(file, &dos_name);

    if (dos_name)
    {
        copy_string(dos_name, files->DosName, sizeof(files->DosName) / sizeof(WCHAR));
        ExFreePoolWithTag(dos_name, 0);
    }

    // A handle names an object of one type. A file object lasts while it is held: the driver opens the file, holds
    // the object, closes the handle, and the file still answers.
    PVOID wrong = 0;
    files->WrongTypeStatus = (ULONG)ObReferenceObjectByHandle((HANDLE)input->File, 0, *ExEventObjectType, 0, &wrong, 0);

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, input->Path);

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE own = 0;

    files->OwnOpenStatus = (ULONG)IoCreateFileEx(
        &own, 0x120089, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0
    );

    if (files->OwnOpenStatus == 0)
    {
        PVOID kept = 0;
        PVOID gone = 0;

        if (NT_SUCCESS(ObReferenceObjectByHandle(own, 0, *IoFileObjectType, 0, &kept, 0)) && kept)
        {
            files->OwnFlags = SOGEN_FIELD(ULONG, kept, SOGEN_FILE_FLAGS);
            files->OwnSameContext = kept != file && SOGEN_FIELD(const UCHAR*, kept, SOGEN_FILE_FS_CONTEXT) == context;
        }

        ZwClose(own);
        files->ClosedHandleStatus = (ULONG)ObReferenceObjectByHandle(own, 0, *IoFileObjectType, 0, &gone, 0);

        if (kept)
        {
            SOGEN_FILE_STANDARD_INFORMATION standard = {0};
            ULONG length = 0;

            files->OutlivesStatus = (ULONG)IoQueryFileInformation(
                kept, SOGEN_FILE_STANDARD_INFORMATION_CLASS, sizeof(standard), &standard, &length
            );

            files->OutlivesSize = (ULONG_PTR)standard.EndOfFile;
            ObfDereferenceObject(kept);
        }
    }

    // The file the process runs, which no handle names.
    PVOID image = 0;
    PVOID none = 0;

    files->ProcessFileStatus = (ULONG)PsReferenceProcessFilePointer(IoGetCurrentProcess(), &image);

    if (image)
    {
        memset(name, 0, sizeof(name));
        files->ProcessFileFlags = SOGEN_FIELD(ULONG, image, SOGEN_FILE_FLAGS);

        if (NT_SUCCESS(ObQueryNameString(image, name, sizeof(name), &returned)))
        {
            copy_string(named, files->ProcessFileName, sizeof(files->ProcessFileName) / sizeof(WCHAR));
        }

        ObfDereferenceObject(image);
    }

    files->SystemFileStatus = (ULONG)PsReferenceProcessFilePointer(PsInitialSystemProcess, &none);

    UNICODE_STRING* located = 0;
    files->ImageNameStatus = (ULONG)SeLocateProcessImageName(IoGetCurrentProcess(), &located);

    if (located)
    {
        copy_string(located, files->ImageName, sizeof(files->ImageName) / sizeof(WCHAR));
        ExFreePoolWithTag(located, 0);
    }

    // The handle the request came through names the file object the request carries.
    PVOID through = 0;

    if (NT_SUCCESS(ObReferenceObjectByHandle((HANDLE)input->Device, 0, *IoFileObjectType, 0, &through, 0)) && through)
    {
        files->OwnDeviceFile = through == request_file;
        files->OwnDeviceFlags = SOGEN_FIELD(ULONG, through, SOGEN_FILE_FLAGS);
        ObfDereferenceObject(through);
    }

    ObfDereferenceObject(file);
}

// What the file system answers to the requests a driver sends it for a file: a read the I/O manager builds, reads of
// the driver's own making, queries about the file and its volume, and an entry of a directory.
typedef struct _SOGEN_REQUESTS
{
    ULONG_PTR OpenStatus;

    ULONG_PTR BuiltReadStatus;
    ULONG_PTR BuiltReadInformation;
    ULONG_PTR BuiltReadOffsetAfter;

    ULONG_PTR OwnReadStatus;
    ULONG_PTR OwnReadInformation;
    ULONG_PTR OwnReadCompletions;

    ULONG_PTR PagingReadStatus;
    ULONG_PTR PagingReadInformation;
    ULONG_PTR PagingReadOffsetKept;

    ULONG_PTR UnalignedStatus;
    ULONG_PTR StandardStatus;
    ULONG_PTR StandardInformation;

    ULONG_PTR EndOfFile;
    ULONG_PTR EndOfFileStatus;
    ULONG_PTR EndOfFileInformation;

    ULONG_PTR NameStatus;
    ULONG_PTR VolumeStatus;
    ULONG_PTR VolumeSerial;

    ULONG_PTR DirectoryStatus;
    ULONG_PTR DirectoryEndOfFile;
    ULONG_PTR DirectoryReadStatus;

    ULONG_PTR ClosedReadStatus;
    ULONG_PTR ClosedReadInformation;
    UCHAR BuiltData[0x200];
    UCHAR OwnData[0x100];
    UCHAR PagingData[0x200];
    UCHAR ClosedData[0x40];
    WCHAR FileName[128];
    WCHAR DirectoryName[64];
} SOGEN_REQUESTS;

// Where in the file each read begins, which the program knows too.
#define SOGEN_BUILT_READ_OFFSET           0x400
#define SOGEN_OWN_READ_OFFSET             0x80
#define SOGEN_PAGING_READ_OFFSET          0x1000
#define SOGEN_CLOSED_READ_OFFSET          0x3C

#define STATUS_PENDING                    ((NTSTATUS)0x00000103L)
#define IRP_MJ_QUERY_INFORMATION          0x05
#define IRP_MJ_QUERY_VOLUME_INFORMATION   0x0A
#define IRP_MJ_DIRECTORY_CONTROL          0x0C
#define IRP_MN_QUERY_DIRECTORY            0x01
#define SL_RESTART_SCAN                   0x01
#define SL_RETURN_SINGLE_ENTRY            0x02
#define IRP_NOCACHE                       0x01
#define IRP_PAGING_IO                     0x02
#define SOGEN_FILE_BOTH_DIRECTORY_CLASS   3
#define SOGEN_FILE_NAME_INFORMATION_CLASS 9
#define SOGEN_FS_VOLUME_INFORMATION_CLASS 1

// FILE_BOTH_DIR_INFORMATION and FILE_FS_VOLUME_INFORMATION by the offsets of their fields.
#define SOGEN_BOTH_DIRECTORY_END_OF_FILE  0x28
#define SOGEN_BOTH_DIRECTORY_NAME_LENGTH  0x3C
#define SOGEN_BOTH_DIRECTORY_NAME         0x5E
#define SOGEN_VOLUME_INFORMATION_SERIAL   0x08

__declspec(dllimport) PIRP IoBuildSynchronousFsdRequest(
    ULONG major,
    PDEVICE_OBJECT device,
    PVOID buffer,
    ULONG length,
    LONGLONG* offset,
    KEVENT* event,
    IO_STATUS_BLOCK* status_block
);

typedef struct _SOGEN_REQUEST_DONE
{
    KEVENT Event;
    LONG Count;
    NTSTATUS Status;
    ULONG_PTR Information;
} SOGEN_REQUEST_DONE;

static NTSTATUS request_done(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
    (void)device;

    SOGEN_REQUEST_DONE* done = (SOGEN_REQUEST_DONE*)context;
    ++done->Count;
    done->Status = irp->IoStatus.Status;
    done->Information = irp->IoStatus.Information;

    KeSetEvent(&done->Event, 0, 0);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

// The buffers of a request and what its stack location says, the four parameters after one another as every kind of
// request has them.
typedef struct _SOGEN_REQUEST
{
    UCHAR Major;
    UCHAR Minor;
    UCHAR StackFlags;
    ULONG Flags;
    MDL* Mdl;
    PVOID SystemBuffer;
    PVOID UserBuffer;
    ULONG_PTR Parameters[4];
} SOGEN_REQUEST;

// Sends a device a request of the driver's own making for a file. Its completion routine keeps the request, and the
// driver waits for it and frees it.
static NTSTATUS send_request(PDEVICE_OBJECT device, PVOID file, const SOGEN_REQUEST* request, SOGEN_REQUEST_DONE* done)
{
    memset(done, 0, sizeof(*done));
    KeInitializeEvent(&done->Event, 0, 0);

    PIRP irp = IoAllocateIrp(device->StackSize, 0);

    if (!irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    irp->MdlAddress = request->Mdl;
    irp->Flags = request->Flags;
    irp->AssociatedIrp.SystemBuffer = request->SystemBuffer;
    irp->UserBuffer = request->UserBuffer;
    irp->RequestorMode = 0;
    irp->Tail.Overlay.Thread = PsGetCurrentThread();
    irp->Tail.Overlay.OriginalFileObject = file;

    PIO_STACK_LOCATION next = irp->Tail.Overlay.CurrentStackLocation - 1;
    next->MajorFunction = request->Major;
    next->MinorFunction = request->Minor;
    next->Flags = request->StackFlags;
    next->Parameters.Others.Argument1 = (PVOID)request->Parameters[0];
    next->Parameters.Others.Argument2 = (PVOID)request->Parameters[1];
    next->Parameters.Others.Argument3 = (PVOID)request->Parameters[2];
    next->Parameters.Others.Argument4 = (PVOID)request->Parameters[3];
    next->FileObject = file;
    next->CompletionRoutine = (PVOID)request_done;
    next->Context = done;
    next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;

    const NTSTATUS status = IofCallDriver(device, irp);

    if (status == STATUS_PENDING)
    {
        KeWaitForSingleObject(&done->Event, 0, 0, 0, 0);
    }

    irp->MdlAddress = 0;
    IoFreeIrp(irp);

    return done->Count ? done->Status : status;
}

static NTSTATUS send_read(
    PDEVICE_OBJECT device,
    PVOID file,
    PVOID buffer,
    ULONG length,
    ULONG_PTR offset,
    SOGEN_REQUEST_DONE* done
)
{
    const SOGEN_REQUEST request = {.Major = IRP_MJ_READ, .UserBuffer = buffer, .Parameters = {length, 0, offset}};
    return send_request(device, file, &request, done);
}

static NTSTATUS send_query(
    PDEVICE_OBJECT device,
    PVOID file,
    UCHAR major,
    PVOID information,
    ULONG length,
    ULONG information_class,
    SOGEN_REQUEST_DONE* done
)
{
    const SOGEN_REQUEST request = {
        .Major = major,
        .SystemBuffer = information,
        .Parameters = {length, information_class, 0},
    };

    return send_request(device, file, &request, done);
}

static void describe_requests(SOGEN_REQUESTS* requests)
{
    memset(requests, 0, sizeof(*requests));

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\ntdll.dll");

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE handle = 0;
    PVOID file = 0;

    requests->OpenStatus = (ULONG)IoCreateFileEx(
        &handle, 0x120089, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0
    );

    if (requests->OpenStatus != 0)
    {
        return;
    }

    UCHAR* buffer = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, SOGEN_PAGE_SIZE, 'qRgS');

    if (!buffer || !NT_SUCCESS(ObReferenceObjectByHandle(handle, 0, *IoFileObjectType, 0, &file, 0)) || !file)
    {
        ZwClose(handle);
        return;
    }

    const PDEVICE_OBJECT device = (PDEVICE_OBJECT)IoGetRelatedDeviceObject(file);
    SOGEN_REQUEST_DONE done;

    // A read the I/O manager builds, which it also finishes: the answer is in the block the driver named.
    KEVENT event;
    IO_STATUS_BLOCK answer = {0};
    LONGLONG offset = SOGEN_BUILT_READ_OFFSET;

    KeInitializeEvent(&event, 0, 0);

    PIRP built = IoBuildSynchronousFsdRequest(
        IRP_MJ_READ, device, buffer, sizeof(requests->BuiltData), &offset, &event, &answer
    );

    if (built)
    {
        (built->Tail.Overlay.CurrentStackLocation - 1)->FileObject = file;

        NTSTATUS status = IofCallDriver(device, built);

        if (status == STATUS_PENDING)
        {
            KeWaitForSingleObject(&event, 0, 0, 0, 0);
            status = answer.Status;
        }

        requests->BuiltReadStatus = (ULONG)status;
        requests->BuiltReadInformation = answer.Information;
        requests->BuiltReadOffsetAfter = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET);

        memcpy(requests->BuiltData, buffer, sizeof(requests->BuiltData));
    }

    requests->OwnReadStatus = (ULONG)send_read(
        device, file, buffer, sizeof(requests->OwnData), SOGEN_OWN_READ_OFFSET, &done
    );

    requests->OwnReadInformation = done.Information;
    requests->OwnReadCompletions = (ULONG)done.Count;

    memcpy(requests->OwnData, buffer, sizeof(requests->OwnData));

    // A read that pages the file in, through a memory descriptor list: in whole sectors, and the place the file is
    // read at stays where it was.
    MDL* mdl = IoAllocateMdl(buffer, sizeof(requests->PagingData), 0, 0, 0);

    if (mdl)
    {
        const ULONG_PTR position = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET);

        SOGEN_REQUEST paging = {
            .Major = IRP_MJ_READ,
            .Flags = IRP_NOCACHE | IRP_PAGING_IO,
            .Mdl = mdl,
            .Parameters = {sizeof(requests->PagingData), 0, SOGEN_PAGING_READ_OFFSET},
        };

        MmBuildMdlForNonPagedPool(mdl);

        requests->PagingReadStatus = (ULONG)send_request(device, file, &paging, &done);
        requests->PagingReadInformation = done.Information;
        requests->PagingReadOffsetKept = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET) == position;

        memcpy(requests->PagingData, buffer, sizeof(requests->PagingData));

        paging.Parameters[0] = 0x123;
        requests->UnalignedStatus = (ULONG)send_request(device, file, &paging, &done);
        IoFreeMdl(mdl);
    }

    SOGEN_FILE_STANDARD_INFORMATION standard = {0};

    requests->StandardStatus = (ULONG)send_query(
        device,
        file,
        IRP_MJ_QUERY_INFORMATION,
        &standard,
        sizeof(standard),
        SOGEN_FILE_STANDARD_INFORMATION_CLASS,
        &done
    );

    requests->StandardInformation = done.Information;
    requests->EndOfFile = (ULONG_PTR)standard.EndOfFile;
    requests->EndOfFileStatus = (ULONG)send_read(device, file, buffer, 0x10, (ULONG_PTR)standard.EndOfFile, &done);
    requests->EndOfFileInformation = done.Information;

    // FILE_NAME_INFORMATION: the length of the name, and the name.
    UCHAR name[sizeof(ULONG) + sizeof(requests->FileName)];
    memset(name, 0, sizeof(name));

    requests->NameStatus = (ULONG)send_query(
        device, file, IRP_MJ_QUERY_INFORMATION, name, sizeof(name), SOGEN_FILE_NAME_INFORMATION_CLASS, &done
    );

    const ULONG name_length = *(const ULONG*)name;

    for (ULONG i = 0; i < name_length / sizeof(WCHAR) && i + 1 < sizeof(requests->FileName) / sizeof(WCHAR); ++i)
    {
        requests->FileName[i] = ((const WCHAR*)(name + sizeof(ULONG)))[i];
    }

    UCHAR volume[0x40];
    memset(volume, 0, sizeof(volume));

    requests->VolumeStatus = (ULONG)send_query(
        device, file, IRP_MJ_QUERY_VOLUME_INFORMATION, volume, sizeof(volume), SOGEN_FS_VOLUME_INFORMATION_CLASS, &done
    );

    requests->VolumeSerial = *(const ULONG*)(volume + SOGEN_VOLUME_INFORMATION_SERIAL);

    // The directory the file is in lists it when asked for it by name, and is not read as a file is.
    UNICODE_STRING directory_path;
    RtlInitUnicodeString(&directory_path, L"\\SystemRoot\\System32");

    OBJECT_ATTRIBUTES directory_attributes = {sizeof(directory_attributes), 0, &directory_path, 0x240, 0, 0};
    HANDLE directory = 0;
    PVOID directory_file = 0;

    if (NT_SUCCESS(IoCreateFileEx(
            &directory, 0x100001, &directory_attributes, &status_block, 0, 0, 7, 1, 0x21, 0, 0, 0, 0, 0, 0
        )))
    {
        if (NT_SUCCESS(ObReferenceObjectByHandle(directory, 0, *IoFileObjectType, 0, &directory_file, 0))
            && directory_file)
        {
            const PDEVICE_OBJECT directory_device = (PDEVICE_OBJECT)IoGetRelatedDeviceObject(directory_file);
            UNICODE_STRING wanted;

            RtlInitUnicodeString(&wanted, L"ntdll.dll");

            const SOGEN_REQUEST listing = {
                .Major = IRP_MJ_DIRECTORY_CONTROL,
                .Minor = IRP_MN_QUERY_DIRECTORY,
                .StackFlags = SL_RESTART_SCAN | SL_RETURN_SINGLE_ENTRY,
                .UserBuffer = buffer,
                .Parameters = {0x400, (ULONG_PTR)&wanted, SOGEN_FILE_BOTH_DIRECTORY_CLASS},
            };

            memset(buffer, 0, 0x400);
            requests->DirectoryStatus = (ULONG)send_request(directory_device, directory_file, &listing, &done);
            requests->DirectoryEndOfFile = SOGEN_FIELD(ULONG_PTR, buffer, SOGEN_BOTH_DIRECTORY_END_OF_FILE);

            const ULONG entry_length = SOGEN_FIELD(ULONG, buffer, SOGEN_BOTH_DIRECTORY_NAME_LENGTH);

            for (ULONG i = 0;
                 i < entry_length / sizeof(WCHAR) && i + 1 < sizeof(requests->DirectoryName) / sizeof(WCHAR);
                 ++i)
            {
                requests->DirectoryName[i] = ((const WCHAR*)(buffer + SOGEN_BOTH_DIRECTORY_NAME))[i];
            }

            requests->DirectoryReadStatus = (ULONG)send_read(directory_device, directory_file, buffer, 0x10, 0, &done);
            ObfDereferenceObject(directory_file);
        }

        ZwClose(directory);
    }

    // The file object the driver holds is still read after its handle is closed.
    ZwClose(handle);

    requests->ClosedReadStatus = (ULONG)send_read(
        device, file, buffer, sizeof(requests->ClosedData), SOGEN_CLOSED_READ_OFFSET, &done
    );

    requests->ClosedReadInformation = done.Information;
    memcpy(requests->ClosedData, buffer, sizeof(requests->ClosedData));
    ObfDereferenceObject(file);
    ExFreePoolWithTag(buffer, 'qRgS');
}

// What the file system answers to the requests a driver sends it to change a file: writes the I/O manager builds and
// writes of the driver's own, a new end of the file, a new position, a new name, and the mark that deletes the file.
// The first step leaves the file for the program to read, and the second deletes it.
typedef struct _SOGEN_WRITES_INPUT
{
    ULONG Step;
    WCHAR Directory[124];
} SOGEN_WRITES_INPUT;

typedef struct _SOGEN_WRITES
{
    ULONG_PTR OpenStatus;

    ULONG_PTR BuiltWriteStatus;
    ULONG_PTR BuiltWriteInformation;
    ULONG_PTR BuiltWriteOffsetAfter;

    ULONG_PTR OwnWriteStatus;
    ULONG_PTR OwnWriteInformation;
    ULONG_PTR OwnWriteCompletions;

    ULONG_PTR SizeAfterOwnWrite;

    ULONG_PTR PagingWriteStatus;
    ULONG_PTR PagingWriteInformation;
    ULONG_PTR PagingWriteOffsetKept;
    ULONG_PTR PagingPastEndStatus;
    ULONG_PTR PagingPastEndInformation;

    ULONG_PTR UnalignedStatus;
    ULONG_PTR SizeAfterPaging;
    ULONG_PTR AppendStatus;
    ULONG_PTR AppendInformation;
    ULONG_PTR SizeAfterAppend;
    ULONG_PTR OffsetAfterAppend;
    ULONG_PTR EmptyWriteStatus;
    ULONG_PTR SizeAfterEmptyWrite;
    ULONG_PTR TruncateStatus;
    ULONG_PTR HeaderSizeAfterTruncate;
    ULONG_PTR AdvanceOnlyStatus;
    ULONG_PTR SizeAfterAdvanceOnly;
    ULONG_PTR PositionStatus;
    ULONG_PTR OffsetAfterPosition;
    ULONG_PTR UnknownClassStatus;
    ULONG_PTR DirectoryWriteStatus;
    ULONG_PTR BadNameStatus;
    ULONG_PTR RenameStatus;
    ULONG_PTR DeleteOpenStatus;
    ULONG_PTR PendingBefore;
    ULONG_PTR DeleteStatus;
    ULONG_PTR PendingAfter;
} SOGEN_WRITES;

// Where each write goes and how long it is, which the program knows too. The write that pages begins inside the file
// and would end past it; the one before it leaves the file 0x1180 bytes long.
#define SOGEN_BUILT_WRITE_LENGTH     0x300
#define SOGEN_OWN_WRITE_OFFSET       0xF80
#define SOGEN_OWN_WRITE_LENGTH       0x200
#define SOGEN_PAGING_WRITE_OFFSET    0x1000
#define SOGEN_PAGING_WRITE_LENGTH    0x200
#define SOGEN_APPEND_LENGTH          0x10
#define SOGEN_TRUNCATED_SIZE         0x1100
#define SOGEN_NEW_POSITION           0x40

#define IRP_MJ_SET_INFORMATION       0x06
#define SOGEN_FILE_DISPOSITION_CLASS 13
#define SOGEN_FILE_POSITION_CLASS    14
#define SOGEN_FILE_RENAME_CLASS      10
#define SOGEN_FILE_END_OF_FILE_CLASS 20
#define SOGEN_FILE_NO_SUCH_CLASS     0x70
#define SOGEN_FILE_DELETE_PENDING    0x49
#define SOGEN_FCB_FILE_SIZE_FIELD    0x20
#define SOGEN_WRITE_TO_END_OF_FILE   (~(ULONG_PTR)0)

// FILE_RENAME_INFORMATION with room for a short name.
typedef struct _SOGEN_RENAME
{
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[32];
} SOGEN_RENAME;

static void fill_pattern(UCHAR* data, ULONG length, UCHAR step, UCHAR first)
{
    for (ULONG i = 0; i < length; ++i)
    {
        data[i] = (UCHAR)(i * step + first);
    }
}

static NTSTATUS send_write(
    PDEVICE_OBJECT device,
    PVOID file,
    PVOID buffer,
    ULONG length,
    ULONG_PTR offset,
    SOGEN_REQUEST_DONE* done
)
{
    const SOGEN_REQUEST request = {.Major = IRP_MJ_WRITE, .UserBuffer = buffer, .Parameters = {length, 0, offset}};
    return send_request(device, file, &request, done);
}

// The stack location of a change says how long the information is, its class, the file object of another directory,
// and whether to replace a file or only to move the end forward.
static NTSTATUS send_change(
    PDEVICE_OBJECT device,
    PVOID file,
    PVOID information,
    ULONG length,
    ULONG information_class,
    ULONG_PTR flag,
    SOGEN_REQUEST_DONE* done
)
{
    const SOGEN_REQUEST request = {
        .Major = IRP_MJ_SET_INFORMATION,
        .SystemBuffer = information,
        .Parameters = {length, information_class, 0, flag},
    };

    return send_request(device, file, &request, done);
}

static ULONG_PTR size_through_request(PDEVICE_OBJECT device, PVOID file)
{
    SOGEN_REQUEST_DONE done;
    SOGEN_FILE_STANDARD_INFORMATION standard = {0};

    const NTSTATUS status = send_query(
        device,
        file,
        IRP_MJ_QUERY_INFORMATION,
        &standard,
        sizeof(standard),
        SOGEN_FILE_STANDARD_INFORMATION_CLASS,
        &done
    );

    return NT_SUCCESS(status) ? (ULONG_PTR)standard.EndOfFile : ~(ULONG_PTR)0;
}

static NTSTATUS rename_through_request(PDEVICE_OBJECT device, PVOID file, const WCHAR* name)
{
    SOGEN_REQUEST_DONE done;
    SOGEN_RENAME rename;

    memset(&rename, 0, sizeof(rename));

    while (name[rename.FileNameLength / sizeof(WCHAR)] && rename.FileNameLength / sizeof(WCHAR) < 31)
    {
        rename.FileName[rename.FileNameLength / sizeof(WCHAR)] = name[rename.FileNameLength / sizeof(WCHAR)];
        rename.FileNameLength += sizeof(WCHAR);
    }

    return send_change(device, file, &rename, sizeof(rename), SOGEN_FILE_RENAME_CLASS, 1, &done);
}

static NTSTATUS open_in(
    const WCHAR* directory,
    const WCHAR* name,
    ULONG access,
    ULONG disposition,
    ULONG options,
    HANDLE* handle
)
{
    WCHAR text[192];
    ULONG length = 0;

    for (const WCHAR* part = directory; *part && length + 1 < sizeof(text) / sizeof(WCHAR); ++part)
    {
        text[length++] = *part;
    }

    for (const WCHAR* part = name; *part && length + 1 < sizeof(text) / sizeof(WCHAR); ++part)
    {
        text[length++] = *part;
    }

    text[length] = 0;

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, text);

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};

    return IoCreateFileEx(
        handle, access, &attributes, &status_block, 0, 0x80, 7, disposition, options, 0, 0, 0, 0, 0, 0
    );
}

static void delete_through_request(SOGEN_WRITES* writes, const WCHAR* directory)
{
    HANDLE handle = 0;
    PVOID file = 0;

    writes->DeleteOpenStatus = (ULONG)open_in(directory, L"\\renamed.bin", 0x110000, 1, 0x60, &handle);

    if (writes->DeleteOpenStatus != 0)
    {
        return;
    }

    if (NT_SUCCESS(ObReferenceObjectByHandle(handle, 0, *IoFileObjectType, 0, &file, 0)) && file)
    {
        SOGEN_REQUEST_DONE done;
        BOOLEAN remove = 1;

        writes->PendingBefore = SOGEN_FIELD(UCHAR, file, SOGEN_FILE_DELETE_PENDING);

        writes->DeleteStatus = (ULONG)send_change(
            (PDEVICE_OBJECT)IoGetRelatedDeviceObject(file),
            file,
            &remove,
            sizeof(remove),
            SOGEN_FILE_DISPOSITION_CLASS,
            0,
            &done
        );

        writes->PendingAfter = SOGEN_FIELD(UCHAR, file, SOGEN_FILE_DELETE_PENDING);
    }

    ZwClose(handle);

    if (file)
    {
        ObfDereferenceObject(file);
    }
}

static void describe_writes(SOGEN_WRITES* writes, const SOGEN_WRITES_INPUT* input)
{
    memset(writes, 0, sizeof(*writes));

    if (input->Step == 2)
    {
        delete_through_request(writes, input->Directory);
        return;
    }

    HANDLE handle = 0;
    PVOID file = 0;

    writes->OpenStatus = (ULONG)open_in(input->Directory, L"\\requests.bin", 0x130197, 5, 0x60, &handle);

    if (writes->OpenStatus != 0)
    {
        return;
    }

    UCHAR* buffer = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, SOGEN_PAGE_SIZE, 'wRgS');

    if (!buffer || !NT_SUCCESS(ObReferenceObjectByHandle(handle, 0, *IoFileObjectType, 0, &file, 0)) || !file)
    {
        ZwClose(handle);
        return;
    }

    const PDEVICE_OBJECT device = (PDEVICE_OBJECT)IoGetRelatedDeviceObject(file);
    SOGEN_REQUEST_DONE done;

    // A write the I/O manager builds, from the start of the file.
    KEVENT event;
    IO_STATUS_BLOCK answer = {0};
    LONGLONG offset = 0;

    KeInitializeEvent(&event, 0, 0);
    fill_pattern(buffer, SOGEN_BUILT_WRITE_LENGTH, 7, 1);

    PIRP built = IoBuildSynchronousFsdRequest(
        IRP_MJ_WRITE, device, buffer, SOGEN_BUILT_WRITE_LENGTH, &offset, &event, &answer
    );

    if (built)
    {
        (built->Tail.Overlay.CurrentStackLocation - 1)->FileObject = file;

        NTSTATUS status = IofCallDriver(device, built);

        if (status == STATUS_PENDING)
        {
            KeWaitForSingleObject(&event, 0, 0, 0, 0);
            status = answer.Status;
        }

        writes->BuiltWriteStatus = (ULONG)status;
        writes->BuiltWriteInformation = answer.Information;
        writes->BuiltWriteOffsetAfter = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET);
    }

    // A write of the driver's own past the end of the file, which grows to hold it.
    fill_pattern(buffer, SOGEN_OWN_WRITE_LENGTH, 3, 2);

    writes->OwnWriteStatus = (ULONG)send_write(
        device, file, buffer, SOGEN_OWN_WRITE_LENGTH, SOGEN_OWN_WRITE_OFFSET, &done
    );

    writes->OwnWriteInformation = done.Information;
    writes->OwnWriteCompletions = (ULONG)done.Count;
    writes->SizeAfterOwnWrite = size_through_request(device, file);

    // A write that pages, through a memory descriptor list: it stops at the end of the file, and past the end it
    // writes nothing.
    fill_pattern(buffer, SOGEN_PAGING_WRITE_LENGTH, 13, 5);

    MDL* mdl = IoAllocateMdl(buffer, SOGEN_PAGING_WRITE_LENGTH, 0, 0, 0);

    if (mdl)
    {
        const ULONG_PTR position = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET);

        SOGEN_REQUEST paging = {
            .Major = IRP_MJ_WRITE,
            .Flags = IRP_NOCACHE | IRP_PAGING_IO,
            .Mdl = mdl,
            .Parameters = {SOGEN_PAGING_WRITE_LENGTH, 0, SOGEN_PAGING_WRITE_OFFSET},
        };

        MmBuildMdlForNonPagedPool(mdl);

        writes->PagingWriteStatus = (ULONG)send_request(device, file, &paging, &done);
        writes->PagingWriteInformation = done.Information;
        writes->PagingWriteOffsetKept = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET) == position;

        paging.Parameters[2] = 0x2000;
        writes->PagingPastEndStatus = (ULONG)send_request(device, file, &paging, &done);
        writes->PagingPastEndInformation = done.Information;

        paging.Parameters[0] = 0x123;
        writes->UnalignedStatus = (ULONG)send_request(device, file, &paging, &done);
        IoFreeMdl(mdl);
    }

    writes->SizeAfterPaging = size_through_request(device, file);

    // A write at the end of the file, wherever that is, and one of no bytes far past it.
    fill_pattern(buffer, SOGEN_APPEND_LENGTH, 1, 0xD0);

    writes->AppendStatus = (ULONG)send_write(
        device, file, buffer, SOGEN_APPEND_LENGTH, SOGEN_WRITE_TO_END_OF_FILE, &done
    );

    writes->AppendInformation = done.Information;
    writes->SizeAfterAppend = size_through_request(device, file);
    writes->OffsetAfterAppend = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET);
    writes->EmptyWriteStatus = (ULONG)send_write(device, file, buffer, 0, 0x5000, &done);
    writes->SizeAfterEmptyWrite = size_through_request(device, file);

    // A new end of the file, which the header the file system keeps for the file shows, and the kind of the lazy
    // writer, which never moves the end back.
    LONGLONG end = SOGEN_TRUNCATED_SIZE;

    writes->TruncateStatus = (ULONG)send_change(
        device, file, &end, sizeof(end), SOGEN_FILE_END_OF_FILE_CLASS, 0, &done
    );

    writes->HeaderSizeAfterTruncate = SOGEN_FIELD(
        ULONG_PTR, SOGEN_FIELD(PVOID, file, SOGEN_FILE_FS_CONTEXT), SOGEN_FCB_FILE_SIZE_FIELD
    );

    end = 0x800;

    writes->AdvanceOnlyStatus = (ULONG)send_change(
        device, file, &end, sizeof(end), SOGEN_FILE_END_OF_FILE_CLASS, 1, &done
    );

    writes->SizeAfterAdvanceOnly = size_through_request(device, file);

    LONGLONG position = SOGEN_NEW_POSITION;

    writes->PositionStatus = (ULONG)send_change(
        device, file, &position, sizeof(position), SOGEN_FILE_POSITION_CLASS, 0, &done
    );

    writes->OffsetAfterPosition = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_OFFSET);

    writes->UnknownClassStatus = (ULONG)send_change(
        device, file, &position, sizeof(position), SOGEN_FILE_NO_SUCH_CLASS, 0, &done
    );

    // A directory is not written as a file is.
    HANDLE directory = 0;
    PVOID directory_file = 0;

    if (NT_SUCCESS(open_in(input->Directory, L"", 0x100001, 1, 0x21, &directory)))
    {
        if (NT_SUCCESS(ObReferenceObjectByHandle(directory, 0, *IoFileObjectType, 0, &directory_file, 0))
            && directory_file)
        {
            writes->DirectoryWriteStatus = (ULONG)send_write(
                (PDEVICE_OBJECT)IoGetRelatedDeviceObject(directory_file), directory_file, buffer, 0x10, 0, &done
            );

            ObfDereferenceObject(directory_file);
        }

        ZwClose(directory);
    }

    // A new name in the same directory: the request names the file alone, and a path is no name.
    writes->BadNameStatus = (ULONG)rename_through_request(device, file, L"other\\renamed.bin");
    writes->RenameStatus = (ULONG)rename_through_request(device, file, L"renamed.bin");

    ZwClose(handle);
    ObfDereferenceObject(file);
    ExFreePoolWithTag(buffer, 'wRgS');
}

// The modules of the kernel as a driver finds them in memory, and the driver objects of the file system and the volume
// behind a file and of the file system of pipes, each with the module its image is.
#define SOGEN_MODULE_LIMIT            256
#define SOGEN_MAJOR_FUNCTIONS         28

// KLDR_DATA_TABLE_ENTRY past the fields the driver names: the checksum and the time stamp of the image.
#define SOGEN_KLDR_CHECK_SUM          0x78
#define SOGEN_KLDR_TIME_DATE_STAMP    0x9C
#define SOGEN_FAST_ROUTINES           27
#define SOGEN_FAST_MDL_READ_COMPLETE  16
#define SOGEN_FAST_MDL_WRITE_COMPLETE 18
#define SOGEN_FAST_CHECK_IF_POSSIBLE  0
#define SOGEN_FAST_QUERY_BASIC        3
#define SOGEN_FAST_QUERY_STANDARD     4
#define SOGEN_FAST_QUERY_NETWORK      13
#define SOGEN_FILE_PRIVATE_CACHE_MAP  0x30
#define SOGEN_FCB_IS_FAST_IO_POSSIBLE 0x05
#define IRP_MJ_CREATE_MAILSLOT        0x13
#define SOGEN_EXTENSION_SERVICE       0x18

typedef struct _SOGEN_DRIVER_SHAPE
{
    ULONG_PTR Found;
    ULONG_PTR SectionIsModule;
    ULONG_PTR InitInside;
    ULONG_PTR Flags;
    ULONG_PTR Outside;

    // For each major function 0 where it is the kernel's routine that refuses a request, and otherwise the number of
    // its routine among the driver's own, counted from 1 in the order the functions first name them.
    UCHAR Routines[SOGEN_MAJOR_FUNCTIONS];

    // The driver's FAST_IO_DISPATCH: 0 where it has none, 1 where the table is in the driver's image and 2 where it is
    // elsewhere; its size; whether the two routines that finish a transfer through a memory descriptor list are the
    // ones the kernel exports for it; and for each routine 0 for none, 1 for one in the driver's image, 2 for one in
    // the kernel's and 3 for one elsewhere.
    ULONG_PTR FastTable;
    ULONG_PTR FastSize;
    ULONG_PTR FastCompletesAreKernels;
    UCHAR Fast[SOGEN_FAST_ROUTINES];
    WCHAR Module[24];
    WCHAR Service[24];
    WCHAR Name[40];
} SOGEN_DRIVER_SHAPE;

// What the file system's routines of fast I/O answer for a file: the three that tell of the file, and the one that
// says whether a read can go around a request.
typedef struct _SOGEN_FAST_CALLS
{
    ULONG_PTR Standard;
    ULONG_PTR StandardStatus;
    ULONG_PTR StandardInformation;

    ULONG_PTR EndOfFile;
    ULONG_PTR Basic;
    ULONG_PTR BasicInformation;
    ULONG_PTR Attributes;
    ULONG_PTR LastWriteTime;

    ULONG_PTR Network;
    ULONG_PTR NetworkInformation;
    ULONG_PTR NetworkEndOfFile;
    ULONG_PTR NetworkAttributes;
    ULONG_PTR NetworkLastWriteTime;

    ULONG_PTR ReadPossible;
    ULONG_PTR CacheMap;
    ULONG_PTR HeaderSaysPossible;
} SOGEN_FAST_CALLS;

typedef struct _SOGEN_MODULES
{
    ULONG_PTR Count;
    ULONG_PTR Present;
    ULONG_PTR SizesMatch;
    ULONG_PTR EntriesMatch;
    ULONG_PTR FoundByAddress;
    ULONG_PTR Overlapping;
    ULONG_PTR RefusingInKernel;
    ULONG_PTR OpenStatus;
    ULONG_PTR PipeStatus;
    ULONG_PTR Bases[SOGEN_MODULE_LIMIT];
    ULONG Sizes[SOGEN_MODULE_LIMIT];

    // The time stamp and the checksum in the header of each module, and how many modules other than this driver have
    // both, and have them in their entry of the list as well.
    ULONG Stamps[SOGEN_MODULE_LIMIT];
    ULONG Checksums[SOGEN_MODULE_LIMIT];
    ULONG_PTR Stamped;
    SOGEN_DRIVER_SHAPE FileSystem;
    SOGEN_DRIVER_SHAPE Volume;
    SOGEN_DRIVER_SHAPE Pipes;
    SOGEN_FAST_CALLS FastCalls;
} SOGEN_MODULES;

// FAST_IO_DISPATCH: its size, and the routines after it.
typedef struct _SOGEN_FAST_IO_DISPATCH
{
    ULONG Size;
    PVOID Routines[SOGEN_FAST_ROUTINES];
} SOGEN_FAST_IO_DISPATCH;

typedef BOOLEAN (*SOGEN_FAST_QUERY)(
    PVOID file,
    BOOLEAN wait,
    PVOID buffer,
    IO_STATUS_BLOCK* status,
    PDEVICE_OBJECT device
);

typedef BOOLEAN (*SOGEN_FAST_CHECK)(
    PVOID file,
    LONGLONG* offset,
    ULONG length,
    BOOLEAN wait,
    ULONG key,
    BOOLEAN read,
    IO_STATUS_BLOCK* status,
    PDEVICE_OBJECT device
);

static void describe_fast_calls(SOGEN_FAST_CALLS* calls, PVOID file, PDEVICE_OBJECT device)
{
    const SOGEN_FAST_IO_DISPATCH* table = (const SOGEN_FAST_IO_DISPATCH*)device->DriverObject->FastIoDispatch;

    if (!table || table->Size < sizeof(*table))
    {
        return;
    }

    // FILE_STANDARD_INFORMATION, FILE_BASIC_INFORMATION and FILE_NETWORK_OPEN_INFORMATION, by the offsets of their
    // fields.
    UCHAR information[0x40];
    IO_STATUS_BLOCK status = {0};

    if (table->Routines[SOGEN_FAST_QUERY_STANDARD])
    {
        memset(information, 0, sizeof(information));

        calls->Standard = ((SOGEN_FAST_QUERY)(ULONG_PTR)table->Routines[SOGEN_FAST_QUERY_STANDARD])(
            file, 1, information, &status, device
        );

        calls->StandardStatus = (ULONG)status.Status;
        calls->StandardInformation = status.Information;
        calls->EndOfFile = *(const ULONG_PTR*)(information + 0x08);
    }

    if (table->Routines[SOGEN_FAST_QUERY_BASIC])
    {
        memset(information, 0, sizeof(information));

        calls->Basic = ((SOGEN_FAST_QUERY)(ULONG_PTR)table->Routines[SOGEN_FAST_QUERY_BASIC])(
            file, 1, information, &status, device
        );

        calls->BasicInformation = status.Information;
        calls->LastWriteTime = *(const ULONG_PTR*)(information + 0x10);
        calls->Attributes = *(const ULONG*)(information + 0x20);
    }

    if (table->Routines[SOGEN_FAST_QUERY_NETWORK])
    {
        memset(information, 0, sizeof(information));

        calls->Network = ((SOGEN_FAST_QUERY)(ULONG_PTR)table->Routines[SOGEN_FAST_QUERY_NETWORK])(
            file, 1, information, &status, device
        );

        calls->NetworkInformation = status.Information;
        calls->NetworkLastWriteTime = *(const ULONG_PTR*)(information + 0x10);
        calls->NetworkEndOfFile = *(const ULONG_PTR*)(information + 0x28);
        calls->NetworkAttributes = *(const ULONG*)(information + 0x30);
    }

    if (table->Routines[SOGEN_FAST_CHECK_IF_POSSIBLE])
    {
        LONGLONG offset = 0;

        calls->ReadPossible = ((SOGEN_FAST_CHECK)(ULONG_PTR)table->Routines[SOGEN_FAST_CHECK_IF_POSSIBLE])(
            file, &offset, 0x200, 1, 0, 1, &status, device
        );
    }

    calls->CacheMap = SOGEN_FIELD(ULONG_PTR, file, SOGEN_FILE_PRIVATE_CACHE_MAP) != 0;

    calls->HeaderSaysPossible = SOGEN_FIELD(
        UCHAR, SOGEN_FIELD(PVOID, file, SOGEN_FILE_FS_CONTEXT), SOGEN_FCB_IS_FAST_IO_POSSIBLE
    );
}

// The locks of a file's ranges, as a driver asks the file system for them: by requests (IRP_MJ_LOCK_CONTROL) and by the
// file system's fast I/O routines.
#define IRP_MJ_LOCK_CONTROL          0x11
#define IRP_MN_LOCK                  0x01
#define IRP_MN_UNLOCK_SINGLE         0x02
#define IRP_MN_UNLOCK_ALL            0x03
#define IRP_MN_UNLOCK_ALL_BY_KEY     0x04
#define SL_FAIL_IMMEDIATELY          0x01
#define SL_EXCLUSIVE_LOCK            0x02
#define SL_PENDING_RETURNED          0x01
#define SOGEN_FAST_LOCK              5
#define SOGEN_FAST_UNLOCK_SINGLE     6
#define SOGEN_FAST_UNLOCK_ALL        7
#define SOGEN_FAST_UNLOCK_ALL_BY_KEY 8
#define SOGEN_FILE_LOCK_OPERATION    0x48

// What a status block holds before a routine that may leave it alone is called.
#define SOGEN_UNTOUCHED              0x11223344

typedef struct _SOGEN_LOCKS_INPUT
{
    ULONG Step;
    HANDLE First;
    HANDLE Second;
    HANDLE Directory;
} SOGEN_LOCKS_INPUT;

typedef struct _SOGEN_LOCKS
{
    ULONG_PTR Ready;
    ULONG_PTR FirstLockOperation;
    ULONG_PTR SecondLockOperation;
    ULONG_PTR OwnShared;
    ULONG_PTR OtherExclusive;
    ULONG_PTR SystemSharedAnswer;
    ULONG_PTR SystemShared;
    ULONG_PTR OtherRead;
    ULONG_PTR OwnRead;
    ULONG_PTR OwnWrite;
    ULONG_PTR PagingRead;
    ULONG_PTR PagingReadInformation;
    ULONG_PTR UnlockExclusive;
    ULONG_PTR OtherReadShared;
    ULONG_PTR UnlockShared;
    ULONG_PTR UnlockNothing;
    ULONG_PTR KeyLock;
    ULONG_PTR KeyRead;
    ULONG_PTR NoKeyRead;
    ULONG_PTR OtherKeyUnlockAll;

    ULONG_PTR KeyStillLocked;
    ULONG_PTR KeyUnlockAll;
    ULONG_PTR KeyUnlocked;

    ULONG_PTR UnlockAllNothing;

    ULONG_PTR FastLockAnswer;
    ULONG_PTR FastLock;
    ULONG_PTR FastConflictAnswer;
    ULONG_PTR FastConflict;
    ULONG_PTR FastWaitAnswer;
    ULONG_PTR FastWait;

    ULONG_PTR WaitStatus;
    ULONG_PTR WaitMarked;
    ULONG_PTR WaitCompletionsBefore;

    ULONG_PTR FastUnlockAnswer;
    ULONG_PTR FastUnlock;
    ULONG_PTR FastUnlockInformation;

    ULONG_PTR WaitCompletionsAfter;
    ULONG_PTR WaitGranted;
    ULONG_PTR GrantedHolds;
    ULONG_PTR WithdrawnWait;
    ULONG_PTR UnlockAll;
    ULONG_PTR WithdrawnCompletions;
    ULONG_PTR Withdrawn;
    ULONG_PTR FreedByUnlockAll;

    ULONG_PTR FastUnlockAllAnswer;
    ULONG_PTR FastUnlockAll;
    ULONG_PTR FastUnlockAllNothing;
    ULONG_PTR FastKeyUnlockAll;

    ULONG_PTR KeyThreeFree;
    ULONG_PTR KeyFourHeld;
    ULONG_PTR SystemLock;
    ULONG_PTR ProgramOverSystem;
    ULONG_PTR ProgramUnlocksSystem;
    ULONG_PTR SystemUnlock;

    ULONG_PTR DirectoryFastAnswer;
    ULONG_PTR DirectoryFast;
    ULONG_PTR DirectoryFastInformation;
    ULONG_PTR DirectoryRequest;

    ULONG_PTR PastTheEnd;
    ULONG_PTR UnknownMinor;

    // The steps after the first.
    ULONG_PTR ReleaseAnswer;
    ULONG_PTR Release;
    ULONG_PTR HeldStatus;
    ULONG_PTR HeldMarked;
    ULONG_PTR CollectWait;
    ULONG_PTR CollectCompletions;
    ULONG_PTR Collected;
    ULONG_PTR CollectHolds;
    ULONG_PTR CollectUnlock;

    // Cancelling a request that waits.
    ULONG_PTR GrantedRoutineCleared;

    ULONG_PTR CancelRoutineSet;
    ULONG_PTR CancelAnswer;
    ULONG_PTR CancelLevelKept;
    ULONG_PTR CancelCompletions;

    ULONG_PTR Cancelled;

    ULONG_PTR CancelFlag;
    ULONG_PTR CancelRoutineLeft;
    ULONG_PTR CancelAgain;

    ULONG_PTR CancelledGotNothing;

    ULONG_PTR PrecancelledStatus;
    ULONG_PTR PrecancelledCompletions;
    ULONG_PTR Precancelled;
} SOGEN_LOCKS;

__declspec(dllimport) BOOLEAN IoCancelIrp(PIRP irp);
__declspec(dllimport) void IoAcquireCancelSpinLock(UCHAR* level);
__declspec(dllimport) void IoReleaseCancelSpinLock(UCHAR level);

typedef BOOLEAN (*SOGEN_FAST_LOCK_ROUTINE)(
    PVOID file,
    LONGLONG* offset,
    LONGLONG* length,
    PVOID process,
    ULONG key,
    BOOLEAN fail_immediately,
    BOOLEAN exclusive,
    IO_STATUS_BLOCK* status,
    PDEVICE_OBJECT device
);

typedef BOOLEAN (*SOGEN_FAST_UNLOCK_ROUTINE)(
    PVOID file,
    LONGLONG* offset,
    LONGLONG* length,
    PVOID process,
    ULONG key,
    IO_STATUS_BLOCK* status,
    PDEVICE_OBJECT device
);

typedef BOOLEAN (*SOGEN_FAST_UNLOCK_ALL_ROUTINE)(
    PVOID file,
    PVOID process,
    IO_STATUS_BLOCK* status,
    PDEVICE_OBJECT device
);

typedef BOOLEAN (*SOGEN_FAST_UNLOCK_KEY_ROUTINE)(
    PVOID file,
    PVOID process,
    ULONG key,
    IO_STATUS_BLOCK* status,
    PDEVICE_OBJECT device
);

// A lock request of the driver's own making, which the driver does not wait for: it stays here until it is completed.
typedef struct _SOGEN_LOCK_REQUEST
{
    PIRP Irp;
    SOGEN_REQUEST_DONE Done;
    LONGLONG Length;
    NTSTATUS Status;
    ULONG Marked;
} SOGEN_LOCK_REQUEST;

// What a fast I/O routine for locks answered, and what it left in the status block.
typedef struct _SOGEN_FAST_ANSWER
{
    ULONG_PTR Answered;
    ULONG_PTR Status;
    ULONG_PTR Information;
} SOGEN_FAST_ANSWER;

static SOGEN_LOCK_REQUEST g_held_lock;
static PVOID g_held_file;
static PDEVICE_OBJECT g_held_device;

static void send_marked_lock(
    PDEVICE_OBJECT device,
    PVOID file,
    UCHAR minor,
    UCHAR flags,
    ULONG_PTR offset,
    ULONG_PTR length,
    ULONG key,
    BOOLEAN cancelled,
    SOGEN_LOCK_REQUEST* sent
);

static void send_lock(
    PDEVICE_OBJECT device,
    PVOID file,
    UCHAR minor,
    UCHAR flags,
    ULONG_PTR offset,
    ULONG_PTR length,
    ULONG key,
    SOGEN_LOCK_REQUEST* sent
)
{
    send_marked_lock(device, file, minor, flags, offset, length, key, 0, sent);
}

// The request is marked cancelled before it is sent, if its sender says so.
static void send_marked_lock(
    PDEVICE_OBJECT device,
    PVOID file,
    UCHAR minor,
    UCHAR flags,
    ULONG_PTR offset,
    ULONG_PTR length,
    ULONG key,
    BOOLEAN cancelled,
    SOGEN_LOCK_REQUEST* sent
)
{
    memset(sent, 0, sizeof(*sent));
    KeInitializeEvent(&sent->Done.Event, 0, 0);
    sent->Length = (LONGLONG)length;
    sent->Status = STATUS_INSUFFICIENT_RESOURCES;

    PIRP irp = IoAllocateIrp(device->StackSize, 0);

    if (!irp)
    {
        return;
    }

    sent->Irp = irp;

    irp->Cancel = cancelled;
    irp->RequestorMode = 0;
    irp->Tail.Overlay.Thread = PsGetCurrentThread();
    irp->Tail.Overlay.OriginalFileObject = file;

    PIO_STACK_LOCATION next = irp->Tail.Overlay.CurrentStackLocation - 1;
    next->MajorFunction = IRP_MJ_LOCK_CONTROL;
    next->MinorFunction = minor;
    next->Flags = flags;
    next->Parameters.Others.Argument1 = &sent->Length;
    next->Parameters.Others.Argument2 = (PVOID)(ULONG_PTR)key;
    next->Parameters.Others.Argument3 = (PVOID)offset;
    next->FileObject = file;
    next->CompletionRoutine = (PVOID)request_done;
    next->Context = &sent->Done;
    next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;

    sent->Status = IofCallDriver(device, irp);
    sent->Marked = sent->Done.Count == 0 && (next->Control & SL_PENDING_RETURNED) != 0;
}

static NTSTATUS finish_lock(SOGEN_LOCK_REQUEST* sent)
{
    if (sent->Irp)
    {
        IoFreeIrp(sent->Irp);
        sent->Irp = 0;
    }

    return sent->Done.Count ? sent->Done.Status : sent->Status;
}

static ULONG lock_request(
    PDEVICE_OBJECT device,
    PVOID file,
    UCHAR minor,
    UCHAR flags,
    ULONG_PTR offset,
    ULONG_PTR length,
    ULONG key
)
{
    SOGEN_LOCK_REQUEST sent;
    send_lock(device, file, minor, flags, offset, length, key, &sent);

    return (ULONG)finish_lock(&sent);
}

static ULONG keyed_transfer(PDEVICE_OBJECT device, PVOID file, UCHAR major, PVOID buffer, ULONG_PTR offset, ULONG key)
{
    SOGEN_REQUEST_DONE done;
    const SOGEN_REQUEST request = {.Major = major, .UserBuffer = buffer, .Parameters = {0x10, key, offset}};

    return (ULONG)send_request(device, file, &request, &done);
}

static const SOGEN_FAST_IO_DISPATCH* fast_table(PDEVICE_OBJECT device)
{
    const SOGEN_FAST_IO_DISPATCH* table = (const SOGEN_FAST_IO_DISPATCH*)device->DriverObject->FastIoDispatch;

    return table && table->Size >= sizeof(*table) && table->Routines[SOGEN_FAST_LOCK]
            && table->Routines[SOGEN_FAST_UNLOCK_SINGLE] && table->Routines[SOGEN_FAST_UNLOCK_ALL]
            && table->Routines[SOGEN_FAST_UNLOCK_ALL_BY_KEY]
        ? table
        : 0;
}

static SOGEN_FAST_ANSWER fast_lock(
    PDEVICE_OBJECT device,
    PVOID file,
    ULONG_PTR at,
    PVOID process,
    ULONG key,
    BOOLEAN fail_immediately,
    BOOLEAN exclusive
)
{
    LONGLONG offset = (LONGLONG)at;
    LONGLONG length = 0x100;
    IO_STATUS_BLOCK status = {.Status = SOGEN_UNTOUCHED, .Information = SOGEN_UNTOUCHED};
    SOGEN_FAST_ANSWER answer;

    answer.Answered = ((SOGEN_FAST_LOCK_ROUTINE)(ULONG_PTR)fast_table(device)->Routines[SOGEN_FAST_LOCK])(
        file, &offset, &length, process, key, fail_immediately, exclusive, &status, device
    );

    answer.Status = (ULONG)status.Status;
    answer.Information = status.Information;

    return answer;
}

static SOGEN_FAST_ANSWER fast_unlock(PDEVICE_OBJECT device, PVOID file, ULONG_PTR at, PVOID process)
{
    LONGLONG offset = (LONGLONG)at;
    LONGLONG length = 0x100;
    IO_STATUS_BLOCK status = {.Status = SOGEN_UNTOUCHED, .Information = SOGEN_UNTOUCHED};
    SOGEN_FAST_ANSWER answer;

    answer.Answered = ((SOGEN_FAST_UNLOCK_ROUTINE)(ULONG_PTR)fast_table(device)->Routines[SOGEN_FAST_UNLOCK_SINGLE])(
        file, &offset, &length, process, 0, &status, device
    );

    answer.Status = (ULONG)status.Status;
    answer.Information = status.Information;

    return answer;
}

static SOGEN_FAST_ANSWER fast_unlock_all(PDEVICE_OBJECT device, PVOID file, PVOID process)
{
    IO_STATUS_BLOCK status = {.Status = SOGEN_UNTOUCHED, .Information = SOGEN_UNTOUCHED};
    SOGEN_FAST_ANSWER answer;

    answer.Answered = ((SOGEN_FAST_UNLOCK_ALL_ROUTINE)(ULONG_PTR)fast_table(device)->Routines[SOGEN_FAST_UNLOCK_ALL])(
        file, process, &status, device
    );

    answer.Status = (ULONG)status.Status;
    answer.Information = status.Information;

    return answer;
}

static SOGEN_FAST_ANSWER fast_unlock_key(PDEVICE_OBJECT device, PVOID file, PVOID process, ULONG key)
{
    IO_STATUS_BLOCK status = {.Status = SOGEN_UNTOUCHED, .Information = SOGEN_UNTOUCHED};
    SOGEN_FAST_ANSWER answer;

    answer.Answered = ((SOGEN_FAST_UNLOCK_KEY_ROUTINE)(ULONG_PTR)fast_table(device)
                           ->Routines[SOGEN_FAST_UNLOCK_ALL_BY_KEY])(file, process, key, &status, device);

    answer.Status = (ULONG)status.Status;
    answer.Information = status.Information;

    return answer;
}

static PVOID file_of(HANDLE handle)
{
    PVOID file = 0;
    return handle && NT_SUCCESS(ObReferenceObjectByHandle(handle, 0, *IoFileObjectType, 0, &file, 0)) ? file : 0;
}

// The request the driver left with the file system, once somebody else has let it be completed: how it ended, and -
// when the program still has the other open - that the lock it was for is held now.
static void collect_held_lock(SOGEN_LOCKS* locks, const SOGEN_LOCKS_INPUT* input)
{
    if (!g_held_file)
    {
        return;
    }

    LONGLONG timeout = -20000000;
    locks->CollectWait = (ULONG)KeWaitForSingleObject(&g_held_lock.Done.Event, 0, 0, 0, &timeout);
    locks->CollectCompletions = (ULONG)g_held_lock.Done.Count;
    locks->Collected = (ULONG)g_held_lock.Done.Status;

    finish_lock(&g_held_lock);

    PVOID second = file_of(input->Second);

    if (second)
    {
        const PVOID process = IoGetCurrentProcess();
        locks->CollectHolds = fast_lock(g_held_device, second, 0x3800, process, 0, 1, 1).Status;
        locks->CollectUnlock = fast_unlock(g_held_device, g_held_file, 0x3800, process).Status;
        ObfDereferenceObject(second);
    }

    ObfDereferenceObject(g_held_file);
    g_held_file = 0;
}

static void describe_locks(SOGEN_LOCKS* locks, const SOGEN_LOCKS_INPUT* input)
{
    memset(locks, 0, sizeof(*locks));

    if (input->Step == 4)
    {
        collect_held_lock(locks, input);
        return;
    }

    PVOID first = file_of(input->First);
    PVOID second = file_of(input->Second);
    PVOID directory = file_of(input->Directory);
    const PDEVICE_OBJECT device = first ? (PDEVICE_OBJECT)IoGetRelatedDeviceObject(first) : 0;
    const PVOID process = IoGetCurrentProcess();
    UCHAR* buffer = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, SOGEN_PAGE_SIZE, 'kLgS');

    if (!first || !second || !buffer || !fast_table(device))
    {
        goto done;
    }

    locks->Ready = 1;

    if (input->Step == 2)
    {
        // What the program locked through its second open goes, as far as the program's thread that waits for it knows.
        const SOGEN_FAST_ANSWER released = fast_unlock(device, second, 0x3000, process);
        locks->ReleaseAnswer = released.Answered;
        locks->Release = released.Status;

        goto done;
    }

    if (input->Step == 3)
    {
        // A request for what the program has locked through its second open, which the driver leaves to wait.
        send_lock(device, first, IRP_MN_LOCK, SL_EXCLUSIVE_LOCK, 0x3800, 0x100, 0, &g_held_lock);
        locks->HeldStatus = (ULONG)g_held_lock.Status;
        locks->HeldMarked = g_held_lock.Marked;
        g_held_file = first;
        g_held_device = device;
        first = 0;

        goto done;
    }

    memset(buffer, 0x5A, SOGEN_PAGE_SIZE);

    locks->FirstLockOperation = SOGEN_FIELD(UCHAR, first, SOGEN_FILE_LOCK_OPERATION);
    locks->SecondLockOperation = SOGEN_FIELD(UCHAR, second, SOGEN_FILE_LOCK_OPERATION);

    // The program has an exclusive lock of 0x100 bytes at 0x100, which it asked for through its first open. What the
    // driver asks for the program through that open is the program's own.
    locks->OwnShared = lock_request(device, first, IRP_MN_LOCK, SL_FAIL_IMMEDIATELY, 0x100, 0x100, 0);

    locks->OtherExclusive = lock_request(
        device, second, IRP_MN_LOCK, SL_FAIL_IMMEDIATELY | SL_EXCLUSIVE_LOCK, 0x180, 0x100, 0
    );

    const SOGEN_FAST_ANSWER system_shared = fast_lock(device, first, 0x100, PsInitialSystemProcess, 0, 1, 0);
    locks->SystemSharedAnswer = system_shared.Answered;
    locks->SystemShared = system_shared.Status;

    locks->OtherRead = keyed_transfer(device, second, IRP_MJ_READ, buffer, 0x100, 0);
    locks->OwnRead = keyed_transfer(device, first, IRP_MJ_READ, buffer, 0x100, 0);

    memset(buffer, 0x5A, SOGEN_PAGE_SIZE);
    locks->OwnWrite = keyed_transfer(device, first, IRP_MJ_WRITE, buffer, 0x100, 0);

    MDL* mdl = IoAllocateMdl(buffer, 0x200, 0, 0, 0);

    if (mdl)
    {
        SOGEN_REQUEST_DONE done;

        const SOGEN_REQUEST paging = {
            .Major = IRP_MJ_READ,
            .Flags = IRP_NOCACHE | IRP_PAGING_IO,
            .Mdl = mdl,
            .Parameters = {0x200, 0, 0},
        };

        MmBuildMdlForNonPagedPool(mdl);
        locks->PagingRead = (ULONG)send_request(device, second, &paging, &done);
        locks->PagingReadInformation = done.Information;
        IoFreeMdl(mdl);
    }

    locks->UnlockExclusive = lock_request(device, first, IRP_MN_UNLOCK_SINGLE, 0, 0x100, 0x100, 0);
    locks->OtherReadShared = keyed_transfer(device, second, IRP_MJ_READ, buffer, 0x100, 0);
    locks->UnlockShared = lock_request(device, first, IRP_MN_UNLOCK_SINGLE, 0, 0x100, 0x100, 0);
    locks->UnlockNothing = lock_request(device, first, IRP_MN_UNLOCK_SINGLE, 0, 0x100, 0x100, 0);

    // A key is part of who has a lock.
    locks->KeyLock = lock_request(
        device, first, IRP_MN_LOCK, SL_FAIL_IMMEDIATELY | SL_EXCLUSIVE_LOCK, 0x1000, 0x100, 7
    );

    locks->KeyRead = keyed_transfer(device, first, IRP_MJ_READ, buffer, 0x1000, 7);
    locks->NoKeyRead = keyed_transfer(device, first, IRP_MJ_READ, buffer, 0x1000, 0);
    locks->OtherKeyUnlockAll = lock_request(device, first, IRP_MN_UNLOCK_ALL_BY_KEY, 0, 0, 0, 8);
    locks->KeyStillLocked = keyed_transfer(device, first, IRP_MJ_READ, buffer, 0x1000, 0);
    locks->KeyUnlockAll = lock_request(device, first, IRP_MN_UNLOCK_ALL_BY_KEY, 0, 0, 0, 7);
    locks->KeyUnlocked = keyed_transfer(device, first, IRP_MJ_READ, buffer, 0x1000, 0);
    locks->UnlockAllNothing = lock_request(device, first, IRP_MN_UNLOCK_ALL, 0, 0, 0, 0);

    // The fast I/O routine locks or refuses; it does not wait.
    const SOGEN_FAST_ANSWER locked = fast_lock(device, second, 0x2000, process, 0, 1, 1);
    locks->FastLockAnswer = locked.Answered;
    locks->FastLock = locked.Status;

    const SOGEN_FAST_ANSWER conflict = fast_lock(device, first, 0x2000, process, 0, 1, 1);
    locks->FastConflictAnswer = conflict.Answered;
    locks->FastConflict = conflict.Status;

    const SOGEN_FAST_ANSWER would_wait = fast_lock(device, first, 0x2000, process, 0, 0, 1);
    locks->FastWaitAnswer = would_wait.Answered;
    locks->FastWait = would_wait.Status;

    // A request waits, and is completed with the lock by the thread that lets the range go, before the unlock returns.
    SOGEN_LOCK_REQUEST waiting;
    send_lock(device, first, IRP_MN_LOCK, SL_EXCLUSIVE_LOCK, 0x2000, 0x100, 0, &waiting);

    locks->WaitStatus = (ULONG)waiting.Status;
    locks->WaitMarked = waiting.Marked;
    locks->WaitCompletionsBefore = (ULONG)waiting.Done.Count;

    const SOGEN_FAST_ANSWER unlocked = fast_unlock(device, second, 0x2000, process);
    locks->FastUnlockAnswer = unlocked.Answered;
    locks->FastUnlock = unlocked.Status;
    locks->FastUnlockInformation = unlocked.Information;
    locks->WaitCompletionsAfter = (ULONG)waiting.Done.Count;
    locks->WaitGranted = (ULONG)waiting.Done.Status;
    locks->GrantedRoutineCleared = waiting.Irp && waiting.Irp->CancelRoutine == 0;

    finish_lock(&waiting);
    locks->GrantedHolds = fast_lock(device, second, 0x2000, process, 0, 1, 1).Status;

    // A request that waits ends when all the locks of who sent it are let go, and those locks go.
    fast_lock(device, second, 0x2800, process, 0, 1, 1);
    send_lock(device, first, IRP_MN_LOCK, SL_EXCLUSIVE_LOCK, 0x2800, 0x100, 0, &waiting);

    locks->WithdrawnWait = (ULONG)waiting.Status;
    locks->UnlockAll = lock_request(device, first, IRP_MN_UNLOCK_ALL, 0, 0, 0, 0);
    locks->WithdrawnCompletions = (ULONG)waiting.Done.Count;
    locks->Withdrawn = (ULONG)waiting.Done.Status;

    finish_lock(&waiting);
    locks->FreedByUnlockAll = fast_lock(device, second, 0x2000, process, 0, 1, 1).Status;

    const SOGEN_FAST_ANSWER all = fast_unlock_all(device, second, process);
    locks->FastUnlockAllAnswer = all.Answered;
    locks->FastUnlockAll = all.Status;
    locks->FastUnlockAllNothing = fast_unlock_all(device, second, process).Status;

    fast_lock(device, second, 0x2000, process, 3, 1, 1);
    fast_lock(device, second, 0x2100, process, 4, 1, 1);

    locks->FastKeyUnlockAll = fast_unlock_key(device, second, process, 3).Status;
    locks->KeyThreeFree = fast_lock(device, first, 0x2000, process, 0, 1, 1).Status;
    locks->KeyFourHeld = fast_lock(device, first, 0x2100, process, 0, 1, 1).Status;

    fast_unlock_all(device, first, process);
    fast_unlock_all(device, second, process);

    // The process a lock is asked for is part of who has it, whatever the open.
    locks->SystemLock = fast_lock(device, first, 0x2400, PsInitialSystemProcess, 0, 1, 1).Status;
    locks->ProgramOverSystem = fast_lock(device, first, 0x2400, process, 0, 1, 0).Status;
    locks->ProgramUnlocksSystem = fast_unlock(device, first, 0x2400, process).Status;
    locks->SystemUnlock = fast_unlock(device, first, 0x2400, PsInitialSystemProcess).Status;

    if (directory)
    {
        const PDEVICE_OBJECT directory_device = (PDEVICE_OBJECT)IoGetRelatedDeviceObject(directory);
        const SOGEN_FAST_ANSWER refused = fast_lock(directory_device, directory, 0, process, 0, 1, 1);

        locks->DirectoryFastAnswer = refused.Answered;
        locks->DirectoryFast = refused.Status;
        locks->DirectoryFastInformation = refused.Information;

        locks->DirectoryRequest = lock_request(
            directory_device, directory, IRP_MN_LOCK, SL_FAIL_IMMEDIATELY | SL_EXCLUSIVE_LOCK, 0, 0x100, 0
        );
    }

    locks->PastTheEnd = lock_request(
        device, first, IRP_MN_LOCK, SL_FAIL_IMMEDIATELY | SL_EXCLUSIVE_LOCK, 0xFFFFFFFFFFFFFF00ULL, 0x101, 0
    );

    locks->UnknownMinor = lock_request(device, first, 9, 0, 0, 0, 0);

    // A request that waits has the file system's cancel routine, and IoCancelIrp ends it without the lock.
    fast_lock(device, second, 0x2C00, process, 0, 1, 1);
    send_lock(device, first, IRP_MN_LOCK, SL_EXCLUSIVE_LOCK, 0x2C00, 0x100, 0, &waiting);

    if (waiting.Irp)
    {
        const ULONG_PTR level = __readcr8();

        locks->CancelRoutineSet = waiting.Irp->CancelRoutine != 0;
        locks->CancelAnswer = IoCancelIrp(waiting.Irp);
        locks->CancelLevelKept = __readcr8() == level;
        locks->CancelCompletions = (ULONG)waiting.Done.Count;
        locks->Cancelled = (ULONG)waiting.Done.Status;
        locks->CancelFlag = waiting.Irp->Cancel;
        locks->CancelRoutineLeft = waiting.Irp->CancelRoutine != 0;
        locks->CancelAgain = IoCancelIrp(waiting.Irp);
    }

    finish_lock(&waiting);
    fast_unlock(device, second, 0x2C00, process);
    locks->CancelledGotNothing = fast_lock(device, first, 0x2C00, process, 0, 1, 1).Status;
    fast_unlock(device, first, 0x2C00, process);

    // One that is cancelled before it comes to wait ends at once, though the file system answers that it is pending.
    fast_lock(device, second, 0x2C00, process, 0, 1, 1);
    send_marked_lock(device, first, IRP_MN_LOCK, SL_EXCLUSIVE_LOCK, 0x2C00, 0x100, 0, 1, &waiting);

    locks->PrecancelledStatus = (ULONG)waiting.Status;
    locks->PrecancelledCompletions = (ULONG)waiting.Done.Count;
    locks->Precancelled = (ULONG)waiting.Done.Status;

    finish_lock(&waiting);
    fast_unlock(device, second, 0x2C00, process);

done:
    if (buffer)
    {
        ExFreePoolWithTag(buffer, 'kLgS');
    }

    if (directory)
    {
        ObfDereferenceObject(directory);
    }

    if (second)
    {
        ObfDereferenceObject(second);
    }

    if (first)
    {
        ObfDereferenceObject(first);
    }
}

static void describe_driver(SOGEN_DRIVER_SHAPE* shape, const DRIVER_OBJECT* driver, PVOID refusing)
{
    if (!driver)
    {
        return;
    }

    const ULONG_PTR start = (ULONG_PTR)driver->DriverStart;

    shape->Found = 1;
    shape->Flags = driver->Flags;
    shape->InitInside = (ULONG_PTR)driver->DriverInit - start < driver->DriverSize;

    for (const LIST_ENTRY* link = PsLoadedModuleList.Flink; link != &PsLoadedModuleList; link = link->Flink)
    {
        const KLDR_DATA_TABLE_ENTRY* entry = (const KLDR_DATA_TABLE_ENTRY*)link;

        if (entry->DllBase == driver->DriverStart && entry->SizeOfImage == driver->DriverSize)
        {
            shape->SectionIsModule = driver->DriverSection == (PVOID)entry;
            copy_string(&entry->BaseDllName, shape->Module, sizeof(shape->Module) / sizeof(WCHAR));
        }
    }

    PVOID seen[SOGEN_MAJOR_FUNCTIONS];
    UCHAR distinct = 0;

    for (ULONG major = 0; major < SOGEN_MAJOR_FUNCTIONS; ++major)
    {
        const PVOID routine = (PVOID)(ULONG_PTR)driver->MajorFunction[major];

        if (routine == refusing)
        {
            continue;
        }

        if ((ULONG_PTR)routine - start >= driver->DriverSize)
        {
            ++shape->Outside;
        }

        UCHAR number = 0;

        while (number < distinct && seen[number] != routine)
        {
            ++number;
        }

        if (number == distinct)
        {
            seen[distinct++] = routine;
        }

        shape->Routines[major] = (UCHAR)(number + 1);
    }

    const SOGEN_FAST_IO_DISPATCH* table = (const SOGEN_FAST_IO_DISPATCH*)driver->FastIoDispatch;
    const KLDR_DATA_TABLE_ENTRY* kernel = (const KLDR_DATA_TABLE_ENTRY*)PsLoadedModuleList.Flink;

    if (table)
    {
        UNICODE_STRING read_complete;
        UNICODE_STRING write_complete;

        RtlInitUnicodeString(&read_complete, L"FsRtlMdlReadCompleteDev");
        RtlInitUnicodeString(&write_complete, L"FsRtlMdlWriteCompleteDev");

        shape->FastTable = (ULONG_PTR)table - start < driver->DriverSize ? 1 : 2;
        shape->FastSize = table->Size;

        shape->FastCompletesAreKernels = table->Routines[SOGEN_FAST_MDL_READ_COMPLETE]
                == MmGetSystemRoutineAddress(&read_complete)
            && table->Routines[SOGEN_FAST_MDL_WRITE_COMPLETE] == MmGetSystemRoutineAddress(&write_complete);

        for (ULONG i = 0; i < SOGEN_FAST_ROUTINES && table->Size >= sizeof(*table); ++i)
        {
            const ULONG_PTR routine = (ULONG_PTR)table->Routines[i];

            if (routine)
            {
                shape->Fast[i] = routine - start < driver->DriverSize            ? 1
                    : routine - (ULONG_PTR)kernel->DllBase < kernel->SizeOfImage ? 2
                                                                                 : 3;
            }
        }
    }

    copy_string(&driver->DriverName, shape->Name, sizeof(shape->Name) / sizeof(WCHAR));

    if (driver->DriverExtension)
    {
        copy_string(
            &SOGEN_FIELD(UNICODE_STRING, driver->DriverExtension, SOGEN_EXTENSION_SERVICE),
            shape->Service,
            sizeof(shape->Service) / sizeof(WCHAR)
        );
    }
}

static void describe_modules(SOGEN_MODULES* modules, const DRIVER_OBJECT* own)
{
    memset(modules, 0, sizeof(*modules));

    for (const LIST_ENTRY* link = PsLoadedModuleList.Flink;
         link != &PsLoadedModuleList && modules->Count < SOGEN_MODULE_LIMIT;
         link = link->Flink)
    {
        const KLDR_DATA_TABLE_ENTRY* entry = (const KLDR_DATA_TABLE_ENTRY*)link;
        const UCHAR* base = (const UCHAR*)entry->DllBase;
        const ULONG_PTR start = (ULONG_PTR)base;

        for (ULONG_PTR earlier = 0; earlier < modules->Count; ++earlier)
        {
            if (start < modules->Bases[earlier] + modules->Sizes[earlier]
                && modules->Bases[earlier] < start + entry->SizeOfImage)
            {
                ++modules->Overlapping;
            }
        }

        modules->Bases[modules->Count] = start;
        modules->Sizes[modules->Count] = entry->SizeOfImage;
        ++modules->Count;

        // The image's header: "MZ", the offset of "PE", and in the optional header the entry point and the size.
        if (!MmIsAddressValid((PVOID)base) || *(const USHORT*)base != 0x5A4D)
        {
            continue;
        }

        const UCHAR* headers = base + *(const ULONG*)(base + 0x3C);

        if (!MmIsAddressValid((PVOID)headers) || *(const ULONG*)headers != 0x4550)
        {
            continue;
        }

        const ULONG stamp = *(const ULONG*)(headers + 0x08);
        const ULONG checksum = *(const ULONG*)(headers + 0x18 + 0x40);

        modules->Stamps[modules->Count - 1] = stamp;
        modules->Checksums[modules->Count - 1] = checksum;

        modules->Stamped += entry->DllBase != own->DriverStart && stamp != 0 && checksum != 0
            && SOGEN_FIELD(ULONG, entry, SOGEN_KLDR_TIME_DATE_STAMP) == stamp
            && SOGEN_FIELD(ULONG, entry, SOGEN_KLDR_CHECK_SUM) == checksum;

        ++modules->Present;
        modules->SizesMatch += *(const ULONG*)(headers + 0x18 + 0x38) == entry->SizeOfImage;

        modules->EntriesMatch += (ULONG_PTR)entry->EntryPoint == start + *(const ULONG*)(headers + 0x18 + 0x10)
            && (ULONG_PTR)entry->EntryPoint - start < entry->SizeOfImage;

        PVOID found = 0;

        modules->FoundByAddress += RtlPcToFileHeader((PVOID)(start + entry->SizeOfImage / 2), &found) == (PVOID)base
            && found == (PVOID)base;
    }

    // A function this driver left alone is the kernel's routine that refuses a request.
    const PVOID refusing = (PVOID)(ULONG_PTR)own->MajorFunction[IRP_MJ_CREATE_MAILSLOT];
    modules->RefusingInKernel = modules->Count && (ULONG_PTR)refusing - modules->Bases[0] < modules->Sizes[0];

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\ntdll.dll");

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE handle = 0;
    PVOID file = 0;

    modules->OpenStatus = (ULONG)IoCreateFileEx(
        &handle, 0x120089, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0
    );

    if (modules->OpenStatus == 0)
    {
        if (NT_SUCCESS(ObReferenceObjectByHandle(handle, 0, *IoFileObjectType, 0, &file, 0)) && file)
        {
            const PDEVICE_OBJECT file_system = (PDEVICE_OBJECT)IoGetBaseFileSystemDeviceObject(file);
            PVOID volume = 0;

            describe_driver(&modules->FileSystem, file_system ? file_system->DriverObject : 0, refusing);

            if (file_system)
            {
                describe_fast_calls(&modules->FastCalls, file, file_system);
            }

            if (file_system && NT_SUCCESS(IoGetDiskDeviceObject(file_system, &volume)) && volume)
            {
                describe_driver(&modules->Volume, ((PDEVICE_OBJECT)volume)->DriverObject, refusing);
                ObfDereferenceObject(volume);
            }

            ObfDereferenceObject(file);
        }

        ZwClose(handle);
    }

    UNICODE_STRING pipes;
    PVOID pipe_file = 0;
    PVOID pipe_device = 0;

    RtlInitUnicodeString(&pipes, L"\\Device\\NamedPipe");
    modules->PipeStatus = (ULONG)IoGetDeviceObjectPointer(&pipes, 0x80, &pipe_file, &pipe_device);

    if (modules->PipeStatus == 0 && pipe_file)
    {
        const PDEVICE_OBJECT file_system = (PDEVICE_OBJECT)IoGetBaseFileSystemDeviceObject(pipe_file);
        describe_driver(&modules->Pipes, file_system ? file_system->DriverObject : 0, refusing);
        ObfDereferenceObject(pipe_file);
    }
}

// PspCidTable, the kernel's table of the ids of processes and threads, as a driver that walks it finds it: through the
// variable the debugger data names, level by level as the kernel looks an id up, with each entry naming the object
// itself. The program names threads of its own to look for.
typedef struct _SOGEN_CID_INPUT
{
    ULONG Count;
    ULONG Threads[15];
} SOGEN_CID_INPUT;

typedef struct _SOGEN_CID
{
    ULONG_PTR TableFound;
    ULONG_PTR Levels;
    ULONG_PTR OwnProcess;
    ULONG_PTR OwnThread;
    ULONG_PTR SystemProcess;
    ULONG_PTR Processes;
    ULONG_PTR Threads;
    ULONG_PTR Others;
    ULONG_PTR IdsMatch;
    ULONG_PTR ListedProcesses;
    ULONG_PTR ListedFound;
    ULONG_PTR GivenFound;

    ULONG_PTR LookupProcess;
    ULONG_PTR LookupThread;
    ULONG_PTR LookupBoth;

    ULONG_PTR ThreadAsProcessStatus;
    ULONG_PTR ProcessAsThreadStatus;
    ULONG_PTR UnusedStatus;
    ULONG_PTR OtherProcessStatus;
} SOGEN_CID;

#define SOGEN_KDBG_PSP_CID_TABLE     0x58
#define SOGEN_ETHREAD_UNIQUE_PROCESS 0x508
#define SOGEN_DISPATCHER_PROCESS     3
#define SOGEN_DISPATCHER_THREAD      6

__declspec(dllimport) NTSTATUS PsLookupProcessByProcessId(HANDLE id, PVOID* process);
__declspec(dllimport) NTSTATUS PsLookupThreadByThreadId(HANDLE id, PVOID* thread);
__declspec(dllimport) NTSTATUS PsLookupProcessThreadByCid(const ULONG_PTR* client_id, PVOID* process, PVOID* thread);

// ExpLookupHandleTableEntry: the entries, a directory of pages of entries, or a directory of directories, by the low
// bits of the table's code. An id counts in fours and an entry is 16 bytes.
static const ULONG_PTR* cid_entry(const UCHAR* table, ULONG_PTR id)
{
    const ULONG_PTR code = *(const ULONG_PTR*)(table + 8);
    const ULONG_PTR base = code & ~(ULONG_PTR)3;

    id &= ~(ULONG_PTR)3;

    if (id >= *(const ULONG*)table)
    {
        return 0;
    }

    if ((code & 3) == 0)
    {
        return (const ULONG_PTR*)(base + id * 4);
    }

    if ((code & 3) == 1)
    {
        return (const ULONG_PTR*)(((const ULONG_PTR*)base)[id >> 10] + (id & 0x3FF) * 4);
    }

    return (const ULONG_PTR*)(((const ULONG_PTR*)((const ULONG_PTR*)base)[id >> 19])[(id >> 10) & 0x1FF]
                              + (id & 0x3FF) * 4);
}

// ExGetHandlePointer, for an entry that is in use: one with references.
static const UCHAR* cid_object(const UCHAR* table, ULONG_PTR id)
{
    const ULONG_PTR* entry = cid_entry(table, id);

    if (!entry || (entry[0] & 0x1FFFE) == 0)
    {
        return 0;
    }

    return (const UCHAR*)(((LONGLONG)entry[0] >> 16) & ~(LONGLONG)0xF);
}

// A field of the kernel's debugger data, which a driver finds in the header of a dump the kernel writes for it: most
// fields are the addresses of the kernel's variables.
static ULONG_PTR debugger_data(const ULONG field)
{
    ULONG_PTR value = 0;
    UCHAR* dump = (UCHAR*)ExAllocatePoolWithTag(SOGEN_NON_PAGED_POOL_NX, SOGEN_DUMP_SIZE, 'dCgS');

    if (dump)
    {
        SOGEN_CONTEXT_RECORD context;
        RtlCaptureContext(&context);

        if (KeCapturePersistentThreadState(&context, 0, 0, 0, 0, 0, 0, dump) == SOGEN_DUMP_SIZE)
        {
            value = dump_pointer(dump, dump_ulong(dump, 0x2070) + field);
        }

        ExFreePoolWithTag(dump, 'dCgS');
    }

    return value;
}

static const UCHAR* find_cid_table(void)
{
    const ULONG_PTR variable = debugger_data(SOGEN_KDBG_PSP_CID_TABLE);
    return variable ? *(const UCHAR* const*)variable : 0;
}

static void describe_cid(SOGEN_CID* cid, const SOGEN_CID_INPUT* input)
{
    memset(cid, 0, sizeof(*cid));

    const UCHAR* table = find_cid_table();

    if (!table)
    {
        return;
    }

    const ULONG_PTR process_id = (ULONG_PTR)PsGetCurrentProcessId();
    const ULONG_PTR thread_id = (ULONG_PTR)PsGetCurrentThreadId();

    cid->TableFound = 1;
    cid->Levels = *(const ULONG_PTR*)(table + 8) & 3;
    cid->OwnProcess = cid_object(table, process_id) == (const UCHAR*)IoGetCurrentProcess();
    cid->OwnThread = cid_object(table, thread_id) == (const UCHAR*)PsGetCurrentThread();
    cid->SystemProcess = cid_object(table, 4) == (const UCHAR*)PsInitialSystemProcess;

    for (ULONG_PTR id = 4; id < *(const ULONG*)table; id += 4)
    {
        const UCHAR* object = cid_object(table, id);

        if (!object)
        {
            continue;
        }

        const UCHAR type = *object & 0x7F;

        if (type == SOGEN_DISPATCHER_PROCESS)
        {
            ++cid->Processes;
            cid->IdsMatch += SOGEN_FIELD(ULONG_PTR, object, SOGEN_EPROCESS_PROCESS_ID) == id;
        }
        else if (type == SOGEN_DISPATCHER_THREAD)
        {
            ++cid->Threads;
            cid->IdsMatch += SOGEN_FIELD(ULONG_PTR, object, ETHREAD_UNIQUE_THREAD) == id;
        }
        else
        {
            ++cid->Others;
        }
    }

    // Every process of the list of active processes is in the table at its id.
    const LIST_ENTRY* first = (const LIST_ENTRY*)((const UCHAR*)IoGetCurrentProcess() + SOGEN_EPROCESS_PROCESS_LINKS);
    const LIST_ENTRY* link = first;

    do
    {
        const UCHAR* process = (const UCHAR*)link - SOGEN_EPROCESS_PROCESS_LINKS;
        const ULONG_PTR id = SOGEN_FIELD(ULONG_PTR, process, SOGEN_EPROCESS_PROCESS_ID);

        if ((*process & 0x7F) == SOGEN_DISPATCHER_PROCESS && id != 0)
        {
            ++cid->ListedProcesses;
            cid->ListedFound += cid_object(table, id) == process;
        }

        link = link->Flink;
    } while (link != first && cid->ListedProcesses < 4096);

    for (ULONG i = 0; i < input->Count && i < sizeof(input->Threads) / sizeof(input->Threads[0]); ++i)
    {
        const UCHAR* thread = cid_object(table, input->Threads[i]);

        cid->GivenFound += thread && (*thread & 0x7F) == SOGEN_DISPATCHER_THREAD
            && SOGEN_FIELD(ULONG_PTR, thread, ETHREAD_UNIQUE_THREAD) == input->Threads[i]
            && SOGEN_FIELD(ULONG_PTR, thread, SOGEN_ETHREAD_UNIQUE_PROCESS) == process_id;
    }

    // The kernel's own lookups find what the table names, and hold it until the driver lets go.
    PVOID process = 0;
    PVOID thread = 0;

    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)process_id, &process)))
    {
        cid->LookupProcess = process == (PVOID)cid_object(table, process_id);
        ObfDereferenceObject(process);
    }

    if (NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)thread_id, &thread)))
    {
        cid->LookupThread = thread == (PVOID)cid_object(table, thread_id);
        ObfDereferenceObject(thread);
    }

    ULONG_PTR client_id[2] = {process_id, thread_id};

    process = 0;
    thread = 0;

    if (NT_SUCCESS(PsLookupProcessThreadByCid(client_id, &process, &thread)))
    {
        cid->LookupBoth = process == IoGetCurrentProcess() && thread == PsGetCurrentThread();
        ObfDereferenceObject(thread);
        ObfDereferenceObject(process);
    }

    // An id of the other kind, an id nobody has, and a thread asked for as another process's.
    cid->ThreadAsProcessStatus = (ULONG)PsLookupProcessByProcessId((HANDLE)thread_id, &process);
    cid->ProcessAsThreadStatus = (ULONG)PsLookupThreadByThreadId((HANDLE)process_id, &thread);
    cid->UnusedStatus = (ULONG)PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)0x3FFFFFC, &process);

    client_id[0] = 4;
    cid->OtherProcessStatus = (ULONG)PsLookupProcessThreadByCid(client_id, &process, &thread);
}

// The threads of the processes as the kernel has them: each process has two lists of its threads, the one of its
// EPROCESS that a thread leaves when its object is deleted and the one of its KPROCESS that it leaves when it ends, and
// counts those that have not ended. The program names threads of its own - the second of them waits for an event -,
// one that has ended and that it still has a handle to, one that sleeps, one that is suspended, and threads of other
// processes it was told of.
typedef struct _SOGEN_THREADS_INPUT
{
    ULONG Count;
    ULONG Threads[8];
    ULONG Ended;
    ULONG Sleeping;
    ULONG Suspended;

    ULONG OtherCount;
    ULONG OtherProcess[8];
    ULONG OtherThread[8];
} SOGEN_THREADS_INPUT;

typedef struct _SOGEN_THREAD_LISTS
{
    ULONG_PTR Listed;
    ULONG_PTR Running;
    ULONG_PTR KernelListed;
    ULONG_PTR Active;
    ULONG_PTR System;
    ULONG_PTR Sound;

    // KPROCESS.StackCount: how many stacks of its threads the process counts as in memory, and its own state.
    ULONG_PTR Stacks;
    ULONG_PTR ProcessState;

    // The threads whose stack is in memory, and those that wait in user mode with their stack taken out.
    ULONG_PTR Resident;
    ULONG_PTR Away;
} SOGEN_THREAD_LISTS;

typedef struct _SOGEN_THREADS
{
    ULONG_PTR TableFound;
    SOGEN_THREAD_LISTS Own;
    ULONG_PTR CurrentListed;
    ULONG_PTR GivenListed;

    ULONG_PTR EndedListed;
    ULONG_PTR EndedKernelListed;
    ULONG_PTR EndedInTable;
    ULONG_PTR EndedTerminated;
    ULONG_PTR EndedExitStatus;
    ULONG_PTR EndedLookupStatus;

    ULONG_PTR OthersFound;

    // What a thread the driver starts for this finds.
    ULONG_PTR ThreadStatus;
    ULONG_PTR ClientProcess;
    ULONG_PTR ClientThread;
    ULONG_PTR ThreadId;
    SOGEN_THREAD_LISTS System;
    ULONG_PTR InSystemProcess;
    ULONG_PTR ProcessId;
    ULONG_PTR IsSystemThread;
    ULONG_PTR SelfListed;
    ULONG_PTR StartsAtRoutine;
    ULONG_PTR SystemDirectory;

    ULONG_PTR Processes;
    ULONG_PTR ProcessesSound;
    ULONG_PTR ProcessesCounted;
    ULONG_PTR ProcessesEmpty;

    ULONG_PTR ThreadsListed;

    ULONG_PTR Attached;
    ULONG_PTR AttachedProcessId;
    ULONG_PTR AttachedDirectory;

    ULONG_PTR Nested;
    ULONG_PTR NestedBack;
    ULONG_PTR Detached;
    ULONG_PTR SameProcess;

    // KTHREAD.State, and for a thread that waits WaitReason and WaitMode.
    ULONG_PTR CurrentState;
    ULONG_PTR CurrentRunning;

    ULONG_PTR WaitingState;
    ULONG_PTR WaitingReason;
    ULONG_PTR WaitingMode;

    ULONG_PTR SleepingState;
    ULONG_PTR SleepingReason;
    ULONG_PTR SleepingMode;
    ULONG_PTR SleepingAlertable;

    ULONG_PTR SuspendedState;
    ULONG_PTR SuspendedReason;
    ULONG_PTR EndedState;
    ULONG_PTR EndedInitialStack;
    ULONG_PTR SelfState;
    ULONG_PTR SelfRunning;

    ULONG_PTR CallerState;
    ULONG_PTR CallerReason;
    ULONG_PTR CallerMode;

    ULONG_PTR ProcessesStacked;
} SOGEN_THREADS;

#define SOGEN_KPROCESS_DIRECTORY      0x28
#define SOGEN_KPROCESS_THREAD_LIST    0x30
#define SOGEN_KPROCESS_STACK_COUNT    0x108
#define SOGEN_KTHREAD_INITIAL_STACK   0x28
#define SOGEN_KTHREAD_RUNNING         0x71
#define SOGEN_KTHREAD_THREAD_FLAGS    0x78
#define SOGEN_KTHREAD_STATE           0x184
#define SOGEN_KTHREAD_WAIT_MODE       0x187
#define SOGEN_KTHREAD_WAIT_REASON     0x283
#define SOGEN_THREAD_RUNNING          2
#define SOGEN_THREAD_WAITING          5
#define SOGEN_WAIT_USER_REQUEST       6
#define SOGEN_EPROCESS_THREAD_LIST    0x370
#define SOGEN_EPROCESS_ACTIVE_THREADS 0x380
#define SOGEN_KTHREAD_MISC_FLAGS      0x74
#define SOGEN_KTHREAD_PROCESS         0x220
#define SOGEN_KTHREAD_LIST_ENTRY      0x2F8
#define SOGEN_ETHREAD_START           0x4E0
#define SOGEN_ETHREAD_WIN32_START     0x560
#define SOGEN_ETHREAD_LIST_ENTRY      0x578
#define SOGEN_ETHREAD_CROSS_FLAGS     0x5A0
#define SOGEN_ETHREAD_EXIT_STATUS     0x5D8
#define SOGEN_THREAD_LIST_LIMIT       0x4000

typedef struct _SOGEN_APC_STATE
{
    LIST_ENTRY ApcListHead[2];
    PVOID Process;
    UCHAR InProgressFlags;
    UCHAR KernelApcPending;
    UCHAR UserApcPendingAll;
} SOGEN_APC_STATE;

__declspec(dllimport) void KeStackAttachProcess(PVOID process, SOGEN_APC_STATE* state);
__declspec(dllimport) void KeUnstackDetachProcess(SOGEN_APC_STATE* state);
__declspec(dllimport) BOOLEAN KeIsAttachedProcess(void);
__declspec(dllimport) PVOID PsGetCurrentThreadProcess(void);
__declspec(dllimport) BOOLEAN PsIsSystemThread(PVOID thread);

static BOOLEAN sound_link(const LIST_ENTRY* link)
{
    return link->Flink->Blink == link && link->Blink->Flink == link;
}

static void describe_thread_lists(SOGEN_THREAD_LISTS* lists, const UCHAR* process, const UCHAR* table)
{
    memset(lists, 0, sizeof(*lists));

    const ULONG_PTR process_id = SOGEN_FIELD(ULONG_PTR, process, SOGEN_EPROCESS_PROCESS_ID);
    BOOLEAN sound = 1;
    const LIST_ENTRY* head = (const LIST_ENTRY*)(process + SOGEN_EPROCESS_THREAD_LIST);

    for (const LIST_ENTRY* link = head->Flink; link != head && lists->Listed < SOGEN_THREAD_LIST_LIMIT;
         link = link->Flink)
    {
        const UCHAR* thread = (const UCHAR*)link - SOGEN_ETHREAD_LIST_ENTRY;
        const ULONG_PTR id = SOGEN_FIELD(ULONG_PTR, thread, ETHREAD_UNIQUE_THREAD);

        ++lists->Listed;
        lists->Running += (SOGEN_FIELD(ULONG, thread, SOGEN_ETHREAD_CROSS_FLAGS) & 1) == 0;
        lists->System += (SOGEN_FIELD(ULONG, thread, SOGEN_KTHREAD_MISC_FLAGS) >> 10) & 1;

        sound = sound && sound_link(link) && (*thread & 0x7F) == SOGEN_DISPATCHER_THREAD
            && SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_PROCESS) == process
            && SOGEN_FIELD(ULONG_PTR, thread, SOGEN_ETHREAD_UNIQUE_PROCESS) == process_id && table
            && (id == 0 || cid_object(table, id) == thread);
    }

    const LIST_ENTRY* kernel_head = (const LIST_ENTRY*)(process + SOGEN_KPROCESS_THREAD_LIST);

    for (const LIST_ENTRY* link = kernel_head->Flink;
         link != kernel_head && lists->KernelListed < SOGEN_THREAD_LIST_LIMIT;
         link = link->Flink)
    {
        const UCHAR* thread = (const UCHAR*)link - SOGEN_KTHREAD_LIST_ENTRY;
        const ULONG flags = SOGEN_FIELD(ULONG, thread, SOGEN_KTHREAD_THREAD_FLAGS);

        ++lists->KernelListed;

        // KernelStackResident, or else ProcessStackCountDecremented on a thread that waits in user mode.
        lists->Resident += (flags >> 17) & 1;

        lists->Away += ((flags >> 17) & 1) == 0 && ((flags >> 20) & 1) != 0
            && SOGEN_FIELD(UCHAR, thread, SOGEN_KTHREAD_STATE) == SOGEN_THREAD_WAITING
            && SOGEN_FIELD(CHAR, thread, SOGEN_KTHREAD_WAIT_MODE) == 1;

        sound = sound && sound_link(link) && SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_PROCESS) == process
            && (SOGEN_FIELD(ULONG, thread, SOGEN_ETHREAD_CROSS_FLAGS) & 1) == 0;
    }

    lists->Active = SOGEN_FIELD(ULONG, process, SOGEN_EPROCESS_ACTIVE_THREADS);
    lists->Stacks = SOGEN_FIELD(ULONG, process, SOGEN_KPROCESS_STACK_COUNT) >> 3;
    lists->ProcessState = SOGEN_FIELD(ULONG, process, SOGEN_KPROCESS_STACK_COUNT) & 7;
    lists->Sound = sound && sound_link(head) && sound_link(kernel_head);
}

// The thread of the id in one of the two lists of the process.
static const UCHAR* listed_thread(const UCHAR* process, const ULONG_PTR id, const BOOLEAN kernel_list)
{
    const LIST_ENTRY* head =
        (const LIST_ENTRY*)(process + (kernel_list ? SOGEN_KPROCESS_THREAD_LIST : SOGEN_EPROCESS_THREAD_LIST));

    ULONG count = 0;

    for (const LIST_ENTRY* link = head->Flink; link != head && count < SOGEN_THREAD_LIST_LIMIT;
         link = link->Flink, ++count)
    {
        const UCHAR* thread = (const UCHAR*)link - (kernel_list ? SOGEN_KTHREAD_LIST_ENTRY : SOGEN_ETHREAD_LIST_ENTRY);

        if (SOGEN_FIELD(ULONG_PTR, thread, ETHREAD_UNIQUE_THREAD) == id)
        {
            return thread;
        }
    }

    return 0;
}

typedef struct _SOGEN_THREAD_WORK
{
    SOGEN_THREADS* Threads;
    const UCHAR* Program;
    const UCHAR* Caller;
    const UCHAR* Table;
    KEVENT Done;
} SOGEN_THREAD_WORK;

static BOOLEAN directory_is_of(const UCHAR* process)
{
    const ULONG_PTR mask = ~(ULONG_PTR)0xFFF;
    return (__readcr3() & mask) == (SOGEN_FIELD(ULONG_PTR, process, SOGEN_KPROCESS_DIRECTORY) & mask);
}

// A thread the driver starts is a thread of the System process, and runs in that process until it attaches itself
// to another.
static void thread_work_routine(PVOID context)
{
    SOGEN_THREAD_WORK* work = (SOGEN_THREAD_WORK*)context;
    SOGEN_THREADS* threads = work->Threads;
    const UCHAR* system = (const UCHAR*)PsInitialSystemProcess;
    const UCHAR* self = (const UCHAR*)PsGetCurrentThread();
    const ULONG_PTR id = (ULONG_PTR)PsGetCurrentThreadId();

    threads->ThreadId = id;
    describe_thread_lists(&threads->System, system, work->Table);

    threads->InSystemProcess = (const UCHAR*)IoGetCurrentProcess() == system
        && (const UCHAR*)PsGetCurrentThreadProcess() == system
        && SOGEN_FIELD(const UCHAR*, self, SOGEN_KTHREAD_PROCESS) == system;

    threads->ProcessId = (ULONG_PTR)PsGetCurrentProcessId();
    threads->IsSystemThread = PsIsSystemThread((PVOID)self) != 0;
    threads->SelfListed = listed_thread(system, id, 0) == self && listed_thread(system, id, 1) == self;

    threads->StartsAtRoutine = SOGEN_FIELD(ULONG_PTR, self, SOGEN_ETHREAD_START) == (ULONG_PTR)thread_work_routine
        && SOGEN_FIELD(ULONG_PTR, self, SOGEN_ETHREAD_WIN32_START) == (ULONG_PTR)thread_work_routine;

    threads->SystemDirectory = directory_is_of(system);

    // This thread runs, and the one that started it waits for it in the kernel, for the reason it gave.
    threads->SelfState = SOGEN_FIELD(UCHAR, self, SOGEN_KTHREAD_STATE);
    threads->SelfRunning = SOGEN_FIELD(UCHAR, self, SOGEN_KTHREAD_RUNNING);
    threads->CallerState = SOGEN_FIELD(UCHAR, work->Caller, SOGEN_KTHREAD_STATE);
    threads->CallerReason = SOGEN_FIELD(UCHAR, work->Caller, SOGEN_KTHREAD_WAIT_REASON);
    threads->CallerMode = (ULONG_PTR)(LONGLONG)SOGEN_FIELD(CHAR, work->Caller, SOGEN_KTHREAD_WAIT_MODE);

    // Every process of the list of active processes, now that the System process has a thread for certain.
    const LIST_ENTRY* first = (const LIST_ENTRY*)(system + SOGEN_EPROCESS_PROCESS_LINKS);
    const LIST_ENTRY* link = first;

    do
    {
        const UCHAR* process = (const UCHAR*)link - SOGEN_EPROCESS_PROCESS_LINKS;

        if ((*process & 0x7F) == SOGEN_DISPATCHER_PROCESS
            && SOGEN_FIELD(ULONG_PTR, process, SOGEN_EPROCESS_PROCESS_ID) != 0)
        {
            SOGEN_THREAD_LISTS lists;
            describe_thread_lists(&lists, process, work->Table);

            ++threads->Processes;
            threads->ProcessesSound += lists.Sound;
            threads->ProcessesCounted += lists.Active == lists.Running && lists.Active == lists.KernelListed;
            threads->ProcessesEmpty += lists.Listed == 0;

            // A process counts the stacks that are in memory, and one that has threads and none of their stacks is
            // out of memory itself (1).
            threads->ProcessesStacked += lists.Stacks == lists.Resident
                && lists.Resident + lists.Away == lists.KernelListed
                && lists.ProcessState == (lists.Resident == 0 && lists.KernelListed != 0 ? 1u : 0u);

            threads->ThreadsListed += lists.Listed;
        }

        link = link->Flink;
    } while (link != first && threads->Processes < 4096);

    // Attached to the program the thread runs in the program, with the program's page directory, and is still a thread
    // of the System process. Attached again from there it runs in the other process until it lets go of that.
    SOGEN_APC_STATE state;
    SOGEN_APC_STATE inner;

    memset(&state, 0xCC, sizeof(state));
    memset(&inner, 0xCC, sizeof(inner));
    KeStackAttachProcess((PVOID)work->Program, &state);

    threads->Attached = (const UCHAR*)IoGetCurrentProcess() == work->Program
        && (const UCHAR*)PsGetCurrentThreadProcess() == system && KeIsAttachedProcess() && state.Process == 0;

    threads->AttachedProcessId = (ULONG_PTR)PsGetCurrentProcessId();
    threads->AttachedDirectory = directory_is_of(work->Program);

    KeStackAttachProcess((PVOID)system, &inner);

    threads->Nested = (const UCHAR*)IoGetCurrentProcess() == system && KeIsAttachedProcess()
        && (const UCHAR*)inner.Process == work->Program && directory_is_of(system);

    KeUnstackDetachProcess(&inner);

    threads->NestedBack = (const UCHAR*)IoGetCurrentProcess() == work->Program && KeIsAttachedProcess()
        && directory_is_of(work->Program);

    KeUnstackDetachProcess(&state);

    threads->Detached = (const UCHAR*)IoGetCurrentProcess() == system && !KeIsAttachedProcess()
        && directory_is_of(system);

    // A thread that is in the process already is not attached to it, and its state says so.
    memset(&state, 0xCC, sizeof(state));
    KeStackAttachProcess((PVOID)system, &state);
    threads->SameProcess = state.Process == (PVOID)(ULONG_PTR)1 && !KeIsAttachedProcess();
    KeUnstackDetachProcess(&state);

    threads->SameProcess = threads->SameProcess && (const UCHAR*)IoGetCurrentProcess() == system
        && !KeIsAttachedProcess();

    KeSetEvent(&work->Done, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void describe_threads(SOGEN_THREADS* threads, const SOGEN_THREADS_INPUT* input)
{
    memset(threads, 0, sizeof(*threads));

    const UCHAR* table = find_cid_table();
    const UCHAR* own = (const UCHAR*)IoGetCurrentProcess();
    const UCHAR* current = (const UCHAR*)PsGetCurrentThread();
    const ULONG_PTR current_id = (ULONG_PTR)PsGetCurrentThreadId();

    threads->TableFound = table != 0;
    describe_thread_lists(&threads->Own, own, table);

    threads->CurrentListed = listed_thread(own, current_id, 0) == current
        && listed_thread(own, current_id, 1) == current;

    for (ULONG i = 0; i < input->Count && i < sizeof(input->Threads) / sizeof(input->Threads[0]); ++i)
    {
        const UCHAR* thread = listed_thread(own, input->Threads[i], 0);
        threads->GivenListed += thread && listed_thread(own, input->Threads[i], 1) == thread;
    }

    threads->CurrentState = SOGEN_FIELD(UCHAR, current, SOGEN_KTHREAD_STATE);
    threads->CurrentRunning = SOGEN_FIELD(UCHAR, current, SOGEN_KTHREAD_RUNNING);

    const UCHAR* waiting = input->Count > 1 ? listed_thread(own, input->Threads[1], 1) : 0;

    if (waiting)
    {
        threads->WaitingState = SOGEN_FIELD(UCHAR, waiting, SOGEN_KTHREAD_STATE);
        threads->WaitingReason = SOGEN_FIELD(UCHAR, waiting, SOGEN_KTHREAD_WAIT_REASON);
        threads->WaitingMode = (ULONG_PTR)(LONGLONG)SOGEN_FIELD(CHAR, waiting, SOGEN_KTHREAD_WAIT_MODE);
    }

    const UCHAR* sleeping = input->Sleeping ? listed_thread(own, input->Sleeping, 1) : 0;

    if (sleeping)
    {
        threads->SleepingState = SOGEN_FIELD(UCHAR, sleeping, SOGEN_KTHREAD_STATE);
        threads->SleepingReason = SOGEN_FIELD(UCHAR, sleeping, SOGEN_KTHREAD_WAIT_REASON);
        threads->SleepingMode = (ULONG_PTR)(LONGLONG)SOGEN_FIELD(CHAR, sleeping, SOGEN_KTHREAD_WAIT_MODE);
        threads->SleepingAlertable = (SOGEN_FIELD(ULONG, sleeping, SOGEN_KTHREAD_MISC_FLAGS) >> 4) & 1;
    }

    const UCHAR* suspended = input->Suspended ? listed_thread(own, input->Suspended, 1) : 0;

    if (suspended)
    {
        threads->SuspendedState = SOGEN_FIELD(UCHAR, suspended, SOGEN_KTHREAD_STATE);
        threads->SuspendedReason = SOGEN_FIELD(UCHAR, suspended, SOGEN_KTHREAD_WAIT_REASON);
    }

    if (input->Ended)
    {
        const UCHAR* ended = listed_thread(own, input->Ended, 0);
        PVOID found = 0;

        threads->EndedListed = ended != 0;
        threads->EndedKernelListed = listed_thread(own, input->Ended, 1) != 0;
        threads->EndedInTable = ended && table && cid_object(table, input->Ended) == ended;
        threads->EndedTerminated = ended ? SOGEN_FIELD(ULONG, ended, SOGEN_ETHREAD_CROSS_FLAGS) & 1 : 0;
        threads->EndedExitStatus = ended ? SOGEN_FIELD(ULONG, ended, SOGEN_ETHREAD_EXIT_STATUS) : 0;
        threads->EndedState = ended ? SOGEN_FIELD(UCHAR, ended, SOGEN_KTHREAD_STATE) : 0;
        threads->EndedInitialStack = ended ? SOGEN_FIELD(ULONG_PTR, ended, SOGEN_KTHREAD_INITIAL_STACK) : 1;
        threads->EndedLookupStatus = (ULONG)PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)input->Ended, &found);
    }

    for (ULONG i = 0; table && i < input->OtherCount && i < sizeof(input->OtherThread) / sizeof(input->OtherThread[0]);
         ++i)
    {
        const UCHAR* thread = cid_object(table, input->OtherThread[i]);

        if (thread && (*thread & 0x7F) == SOGEN_DISPATCHER_THREAD
            && SOGEN_FIELD(ULONG_PTR, thread, SOGEN_ETHREAD_UNIQUE_PROCESS) == input->OtherProcess[i])
        {
            const UCHAR* process = SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_PROCESS);

            threads->OthersFound += process && cid_object(table, input->OtherProcess[i]) == process
                && listed_thread(process, input->OtherThread[i], 0) == thread;
        }
    }

    SOGEN_THREAD_WORK work;
    HANDLE handle = 0;
    ULONG_PTR client_id[2] = {0, 0};

    work.Threads = threads;
    work.Program = own;
    work.Caller = current;
    work.Table = table;

    KeInitializeEvent(&work.Done, 0, 0);
    threads->ThreadStatus = (ULONG)PsCreateSystemThread(&handle, 0x1FFFFF, 0, 0, client_id, thread_work_routine, &work);

    if (NT_SUCCESS((NTSTATUS)threads->ThreadStatus))
    {
        KeWaitForSingleObject(&work.Done, SOGEN_WAIT_USER_REQUEST, 0, 0, 0);
        threads->ClientProcess = client_id[0];
        threads->ClientThread = client_id[1];
        ZwClose(handle);
    }
}

// The idle process and the threads each processor has in it (Windows 11 24H2): the idle thread, whose id is 0, a thread
// that takes over long DPCs and one for the isolation of a core's two threads, which have ids. The processor's control
// block names all three. The program names the threads it was shown for the idle process.
typedef struct _SOGEN_IDLE_INPUT
{
    ULONG Count;
    ULONG Threads[16];
} SOGEN_IDLE_INPUT;

typedef struct _SOGEN_IDLE
{
    ULONG_PTR Processors;
    ULONG_PTR BlocksFound;

    ULONG_PTR ProcessIsOne;
    ULONG_PTR ProcessIsNotSystem;
    ULONG_PTR ProcessListed;

    ULONG_PTR NameIsIdle;
    ULONG_PTR SystemDirectory;

    ULONG_PTR IdleThreads;
    ULONG_PTR IdleRunning;
    ULONG_PTR IdleStandby;

    ULONG_PTR CurrentIsIdle;
    ULONG_PTR CurrentIsOwn;
    ULONG_PTR Delegates;
    ULONG_PTR Isolations;
    SOGEN_THREAD_LISTS Lists;
    ULONG_PTR ShownFound;

    // Whether the process and the first processor's idle thread are inside the kernel's image, as KiInitialProcess
    // and KiInitialThread are.
    ULONG_PTR ProcessInKernel;
    ULONG_PTR FirstThreadInKernel;
} SOGEN_IDLE;

#define SOGEN_KDBG_KI_PROCESSOR_BLOCK  0x218
#define SOGEN_KPRCB_IDLE_THREAD        0x18
#define SOGEN_KPRCB_DPC_DELEGATE       0x3838
#define SOGEN_KPRCB_SMT_ISOLATION      0x8E80
#define SOGEN_KTHREAD_APC_PROCESS      0xB8
#define SOGEN_KTHREAD_IDEAL_PROCESSOR  0x24C
#define SOGEN_ETHREAD_THREAD_NAME      0x6A0
#define SOGEN_EPROCESS_IMAGE_FILE_NAME 0x338

static BOOLEAN thread_is_named(const UCHAR* thread, const WCHAR* name)
{
    const UNICODE_STRING* text = SOGEN_FIELD(const UNICODE_STRING*, thread, SOGEN_ETHREAD_THREAD_NAME);
    USHORT length = 0;

    while (name[length])
    {
        ++length;
    }

    if (!text || !text->Buffer || text->Length != length * sizeof(WCHAR))
    {
        return 0;
    }

    for (USHORT i = 0; i < length; ++i)
    {
        if (text->Buffer[i] != name[i])
        {
            return 0;
        }
    }

    return 1;
}

// A thread a processor has in the idle process: a thread of that process and of no other, bound to the processor, with
// the name its kind has and the state it is expected in.
static BOOLEAN is_processor_thread(const UCHAR* thread, const UCHAR* process, const ULONG processor, const WCHAR* name)
{
    return thread && (*thread & 0x7F) == SOGEN_DISPATCHER_THREAD
        && SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_PROCESS) == process
        && SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_APC_PROCESS) == process
        && SOGEN_FIELD(ULONG_PTR, thread, SOGEN_ETHREAD_UNIQUE_PROCESS) == 0
        && SOGEN_FIELD(ULONG, thread, SOGEN_KTHREAD_IDEAL_PROCESSOR) == processor
        && ((SOGEN_FIELD(ULONG, thread, SOGEN_KTHREAD_MISC_FLAGS) >> 10) & 1) != 0 && thread_is_named(thread, name);
}

static void describe_idle(SOGEN_IDLE* idle, const SOGEN_IDLE_INPUT* input)
{
    memset(idle, 0, sizeof(*idle));

    const UCHAR* table = find_cid_table();
    const ULONG_PTR* blocks = (const ULONG_PTR*)debugger_data(SOGEN_KDBG_KI_PROCESSOR_BLOCK);

    idle->Processors = KeQueryActiveProcessorCount(0);
    idle->BlocksFound = blocks != 0;

    if (!blocks || !table)
    {
        return;
    }

    const ULONG own_processor = KeGetCurrentProcessorNumberEx(0);
    const UCHAR* process = 0;
    BOOLEAN one = 1;

    for (ULONG i = 0; i < idle->Processors && i < 256; ++i)
    {
        const UCHAR* block = (const UCHAR*)blocks[i];
        const UCHAR* thread = block ? SOGEN_FIELD(const UCHAR*, block, SOGEN_KPRCB_IDLE_THREAD) : 0;
        const UCHAR* current = block ? SOGEN_FIELD(const UCHAR*, block, KPRCB_THREAD) : 0;

        if (!thread)
        {
            one = 0;
            continue;
        }

        const UCHAR* of = SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_PROCESS);
        one = one && of && (!process || process == of);
        process = process ? process : of;

        const UCHAR state = SOGEN_FIELD(UCHAR, thread, SOGEN_KTHREAD_STATE);

        const BOOLEAN is_idle = is_processor_thread(thread, of, i, L"Idle Thread")
            && SOGEN_FIELD(ULONG_PTR, thread, ETHREAD_UNIQUE_THREAD) == 0;

        idle->IdleThreads += is_idle;

        idle->IdleRunning += is_idle && state == SOGEN_THREAD_RUNNING
            && SOGEN_FIELD(UCHAR, thread, SOGEN_KTHREAD_RUNNING) == 1;

        idle->IdleStandby += is_idle && state == 3;
        idle->CurrentIsIdle += current == thread && state == SOGEN_THREAD_RUNNING;

        if (i == own_processor)
        {
            idle->CurrentIsOwn = current == (const UCHAR*)PsGetCurrentThread() && state == 3;
        }

        // The two threads that have ids: each is filed in the table of ids under its own.
        const UCHAR* delegate = SOGEN_FIELD(const UCHAR*, block, SOGEN_KPRCB_DPC_DELEGATE);
        const UCHAR* isolation = SOGEN_FIELD(const UCHAR*, block, SOGEN_KPRCB_SMT_ISOLATION);

        if (delegate && is_processor_thread(delegate, of, i, L"DPC Delegate Thread"))
        {
            const ULONG_PTR id = SOGEN_FIELD(ULONG_PTR, delegate, ETHREAD_UNIQUE_THREAD);

            idle->Delegates += id != 0 && cid_object(table, id) == delegate
                && SOGEN_FIELD(UCHAR, delegate, SOGEN_KTHREAD_STATE) == 3;
        }

        if (isolation && is_processor_thread(isolation, of, i, L"SMT Isolation Thread"))
        {
            const ULONG_PTR id = SOGEN_FIELD(ULONG_PTR, isolation, ETHREAD_UNIQUE_THREAD);

            idle->Isolations += id != 0 && cid_object(table, id) == isolation
                && SOGEN_FIELD(UCHAR, isolation, SOGEN_KTHREAD_STATE) == 0;
        }
    }

    if (!process)
    {
        return;
    }

    // The idle process: a process with the id 0 and the page directory of the System process, in no list of processes.
    const UCHAR* system = (const UCHAR*)PsInitialSystemProcess;
    const CHAR* name = (const CHAR*)(process + SOGEN_EPROCESS_IMAGE_FILE_NAME);

    idle->ProcessIsOne = one && (*process & 0x7F) == SOGEN_DISPATCHER_PROCESS
        && SOGEN_FIELD(ULONG_PTR, process, SOGEN_EPROCESS_PROCESS_ID) == 0;

    idle->ProcessIsNotSystem = process != system;
    idle->NameIsIdle = name[0] == 'I' && name[1] == 'd' && name[2] == 'l' && name[3] == 'e' && name[4] == 0;

    idle->SystemDirectory = SOGEN_FIELD(ULONG_PTR, process, SOGEN_KPROCESS_DIRECTORY)
        == SOGEN_FIELD(ULONG_PTR, system, SOGEN_KPROCESS_DIRECTORY);

    const LIST_ENTRY* first = (const LIST_ENTRY*)(system + SOGEN_EPROCESS_PROCESS_LINKS);
    const LIST_ENTRY* link = first;
    ULONG walked = 0;

    do
    {
        idle->ProcessListed += (const UCHAR*)link - SOGEN_EPROCESS_PROCESS_LINKS == process;
        link = link->Flink;
    } while (link != first && ++walked < 4096);

    const UCHAR* kernel_entry = (const UCHAR*)PsLoadedModuleList.Flink;
    const ULONG_PTR kernel_base = SOGEN_FIELD(ULONG_PTR, kernel_entry, 0x30);
    const ULONG_PTR kernel_size = SOGEN_FIELD(ULONG, kernel_entry, 0x40);
    const UCHAR* first_block = (const UCHAR*)blocks[0];

    idle->ProcessInKernel = (ULONG_PTR)process - kernel_base < kernel_size;

    idle->FirstThreadInKernel = SOGEN_FIELD(ULONG_PTR, first_block, SOGEN_KPRCB_IDLE_THREAD) - kernel_base
        < kernel_size;

    describe_thread_lists(&idle->Lists, process, table);

    for (ULONG i = 0; i < input->Count && i < sizeof(input->Threads) / sizeof(input->Threads[0]); ++i)
    {
        const UCHAR* thread = cid_object(table, input->Threads[i]);

        idle->ShownFound += thread && (*thread & 0x7F) == SOGEN_DISPATCHER_THREAD
            && SOGEN_FIELD(const UCHAR*, thread, SOGEN_KTHREAD_PROCESS) == process
            && listed_thread(process, input->Threads[i], 0) == thread
            && listed_thread(process, input->Threads[i], 1) == thread;
    }
}

// How the waits of a driver end. A thread that waits does not run: it is woken by what it waits for - an event another
// thread or the routine of a timer sets - or by its timeout, and the time that has passed then is the time it asked to
// wait for. Times are interrupt times, in units of 100 ns.
typedef struct _SOGEN_WAITS
{
    ULONG_PTR TimeoutStatus;
    ULONG_PTR TimeoutElapsed;
    ULONG_PTR ZeroStatus;
    ULONG_PTR ZeroElapsed;
    ULONG_PTR DelayStatus;
    ULONG_PTR DelayElapsed;

    ULONG_PTR TimerStatus;
    ULONG_PTR TimerElapsed;
    ULONG_PTR TimerRoutineRan;

    ULONG_PTR ThreadStatus;
    ULONG_PTR AnyStatus;
    ULONG_PTR AllStatus;
    ULONG_PTR AllElapsed;
} SOGEN_WAITS;

__declspec(dllimport) NTSTATUS KeDelayExecutionThread(CHAR mode, BOOLEAN alertable, LONGLONG* interval);
__declspec(dllimport) void KeInitializeDpc(KDPC* dpc, PVOID routine, PVOID context);

__declspec(dllimport) NTSTATUS KeWaitForMultipleObjects(
    ULONG count,
    PVOID* objects,
    int wait_type,
    int reason,
    CHAR mode,
    BOOLEAN alertable,
    LONGLONG* timeout,
    PVOID wait_blocks
);

#define SOGEN_WAIT_ALL 0
#define SOGEN_WAIT_ANY 1

// KUSER_SHARED_DATA.InterruptTime
static ULONG_PTR interrupt_time(void)
{
    return *(volatile const ULONG_PTR*)0xFFFFF78000000008ULL;
}

static volatile LONG g_timer_routine_ran;

static void set_event_routine(KDPC* dpc, PVOID context, PVOID argument1, PVOID argument2)
{
    (void)dpc;
    (void)argument1;
    (void)argument2;
    g_timer_routine_ran = 1;
    KeSetEvent((KEVENT*)context, 0, 0);
}

typedef struct _SOGEN_EVENT_PAIR
{
    KEVENT First;
    KEVENT Second;
} SOGEN_EVENT_PAIR;

// Sets the second event after 10 ms and the first 10 ms later.
static void set_pair_routine(PVOID context)
{
    SOGEN_EVENT_PAIR* pair = (SOGEN_EVENT_PAIR*)context;
    LONGLONG delay = -100000;

    KeDelayExecutionThread(0, 0, &delay);
    KeSetEvent(&pair->Second, 0, 0);
    delay = -100000;
    KeDelayExecutionThread(0, 0, &delay);
    KeSetEvent(&pair->First, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void describe_waits(SOGEN_WAITS* waits)
{
    memset(waits, 0, sizeof(*waits));

    // An event nobody sets: the wait lasts its 20 ms, and one that may not wait at all does not.
    KEVENT never;
    KeInitializeEvent(&never, 0, 0);

    LONGLONG timeout = -200000;
    ULONG_PTR start = interrupt_time();

    waits->TimeoutStatus = (ULONG)KeWaitForSingleObject(&never, 0, 0, 0, &timeout);
    waits->TimeoutElapsed = interrupt_time() - start;
    timeout = 0;
    start = interrupt_time();
    waits->ZeroStatus = (ULONG)KeWaitForSingleObject(&never, 0, 0, 0, &timeout);
    waits->ZeroElapsed = interrupt_time() - start;

    LONGLONG delay = -300000;

    start = interrupt_time();
    waits->DelayStatus = (ULONG)KeDelayExecutionThread(0, 0, &delay);
    waits->DelayElapsed = interrupt_time() - start;

    // A timer that is due in 10 ms, whose routine sets the event this thread waits for with no thread running.
    KEVENT fired;
    KTIMER timer;
    KDPC dpc;

    KeInitializeEvent(&fired, 0, 0);
    KeInitializeTimer(&timer);
    KeInitializeDpc(&dpc, (PVOID)(ULONG_PTR)set_event_routine, &fired);
    g_timer_routine_ran = 0;
    timeout = -50000000;
    start = interrupt_time();
    KeSetTimer(&timer, -100000, &dpc);

    waits->TimerStatus = (ULONG)KeWaitForSingleObject(&fired, 0, 0, 0, &timeout);
    waits->TimerElapsed = interrupt_time() - start;
    waits->TimerRoutineRan = (ULONG_PTR)g_timer_routine_ran;

    KeCancelTimer(&timer);

    // Two events another thread sets one after the other: a wait for any of them ends with the one that is set first,
    // a wait for both when both are.
    SOGEN_EVENT_PAIR pair;
    HANDLE handle = 0;
    PVOID objects[2] = {&pair.First, &pair.Second};

    KeInitializeEvent(&pair.First, 0, 0);
    KeInitializeEvent(&pair.Second, 0, 0);
    start = interrupt_time();
    waits->ThreadStatus = (ULONG)PsCreateSystemThread(&handle, 0x1FFFFF, 0, 0, 0, set_pair_routine, &pair);

    if (NT_SUCCESS((NTSTATUS)waits->ThreadStatus))
    {
        timeout = -50000000;
        waits->AnyStatus = (ULONG)KeWaitForMultipleObjects(2, objects, SOGEN_WAIT_ANY, 0, 0, 0, &timeout, 0);
        timeout = -50000000;
        waits->AllStatus = (ULONG)KeWaitForMultipleObjects(2, objects, SOGEN_WAIT_ALL, 0, 0, 0, &timeout, 0);
        waits->AllElapsed = interrupt_time() - start;
        ZwClose(handle);
    }
}

static void describe_machine(const PDRIVER_OBJECT driver, SOGEN_MACHINE* machine)
{
    memset(machine, 0, sizeof(*machine));

    machine->PcrSelf = __readgsqword(KPCR_SELF);
    machine->PcrPrcb = __readgsqword(KPCR_CURRENT_PRCB);
    machine->PcrTeb = __readgsqword(KPCR_USED_SELF);
    machine->PcrIdt = __readgsqword(KPCR_IDT_BASE);
    machine->PcrGdt = __readgsqword(KPCR_GDT_BASE);
    machine->PcrThread = __readgsqword(KPCR_PRCB + KPRCB_THREAD);
    machine->CurrentThread = (ULONG_PTR)PsGetCurrentThread();
    machine->PrcbNumber = *(const ULONG*)(machine->PcrPrcb + KPRCB_NUMBER);
    machine->ProcessorNumber = KeGetCurrentProcessorNumberEx(0);

    DESCRIPTOR_TABLE idt = {0};
    DESCRIPTOR_TABLE gdt = {0};

    __sidt(&idt);
    _sgdt(&gdt);
    machine->Idt = idt.Base;
    machine->Gdt = gdt.Base;

    // Each processor's entry for a queued spin lock names the lock, which is a variable of the kernel.
    const ULONG_PTR* locks = (const ULONG_PTR*)__readgsqword(KPCR_LOCK_ARRAY);
    PVOID base = 0;

    machine->LockImage = (ULONG_PTR)RtlPcToFileHeader((PVOID)locks[QUEUED_LOCK * 2 + 1], &base);
    machine->KernelImage = (ULONG_PTR)RtlPcToFileHeader((PVOID)(ULONG_PTR)ExAllocatePoolWithTag, &base);
    machine->OwnImage = (ULONG_PTR)RtlPcToFileHeader((PVOID)(ULONG_PTR)describe_machine, &base);
    machine->OwnBase = (ULONG_PTR)driver->DriverStart;
    machine->UserImage = (ULONG_PTR)RtlPcToFileHeader((PVOID)machine->PcrTeb, &base);

    const KLDR_DATA_TABLE_ENTRY* kernel = (const KLDR_DATA_TABLE_ENTRY*)PsLoadedModuleList.Flink;
    machine->KernelBase = (ULONG_PTR)kernel->DllBase;

    const UCHAR* exported = find_image_export(
        (const UCHAR*)kernel->DllBase, "RtlInitUnicodeString", &machine->KernelExports
    );

    machine->ExportInsideImage = exported
        && (ULONG_PTR)(exported - (const UCHAR*)kernel->DllBase) < kernel->SizeOfImage;

    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"KeCapturePersistentThreadState");
    machine->KernelRoutine = (ULONG_PTR)MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"LdrLoadDll");
    machine->ForeignRoutine = (ULONG_PTR)MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"SogenNoSuchRoutine");
    machine->MissingRoutine = (ULONG_PTR)MmGetSystemRoutineAddress(&name);

    const KLDR_DATA_TABLE_ENTRY* code_integrity = FIND_LOADED_MODULE(L"CI.dll");

    machine->CodeIntegrityExport = code_integrity
        && find_image_export((const UCHAR*)code_integrity->DllBase, "CiValidateFileObject", 0) != 0;

    const KLDR_DATA_TABLE_ENTRY* cng = FIND_LOADED_MODULE(L"cng.sys");
    machine->CngExport = cng && find_image_export((const UCHAR*)cng->DllBase, "BCryptOpenAlgorithmProvider", 0) != 0;

    ULONG_PTR rundown = 0;
    machine->Rundown = try_rundown(&rundown);
    machine->CacheAwareRundown = try_cache_aware_rundown();

    KMUTANT mutant;
    LONGLONG no_wait = 0;

    KeInitializeMutant(&mutant, 0);

    machine->MutantFirst = KeWaitForSingleObject(&mutant, 0, 0, 0, &no_wait);
    machine->MutantSecond = KeWaitForSingleObject(&mutant, 0, 0, 0, &no_wait);
    machine->MutantFirstRelease = KeReleaseMutant(&mutant, 0, 0, 0);
    machine->MutantSecondRelease = KeReleaseMutant(&mutant, 0, 0, 0);
    machine->MutantState = mutant.Header.SignalState;
    machine->MutantOwner = (ULONG_PTR)mutant.OwnerThread;

    // FILE_OPEN of a file that is there, to read it: FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE.
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\SystemRoot\\System32\\ntdll.dll");

    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &path, 0x240, 0, 0};
    IO_STATUS_BLOCK status_block = {0};
    HANDLE file = 0;

    machine->FileStatus = IoCreateFileEx(
        &file, 0x80100000, &attributes, &status_block, 0, 0x80, 1, 1, 0x60, 0, 0, 0, 0, 0, 0
    );

    if (NT_SUCCESS(machine->FileStatus))
    {
        ZwClose(file);
    }

    MDL* pages = MmAllocatePagesForMdl(0, -1, 0, 0x3000);

    if (pages)
    {
        machine->PageBytes = pages->ByteCount;

        volatile UCHAR* mapped = (volatile UCHAR*)MmMapLockedPagesSpecifyCache(pages, 0, 1, 0, 0, 16);

        if (mapped)
        {
            mapped[0] = 0x5A;
            mapped[0x2FFF] = 0xA5;
            machine->PagesKeep = mapped[0] == 0x5A && mapped[0x2FFF] == 0xA5;
            MmUnmapLockedPages((PVOID)mapped, pages);
        }

        MmFreePagesFromMdl(pages);
        ExFreePoolWithTag(pages, 0);
    }

    const KLDR_DATA_TABLE_ENTRY* own = (const KLDR_DATA_TABLE_ENTRY*)driver->DriverSection;

    if (own && own->FullDllName.Buffer && own->FullDllName.Length < sizeof(machine->ImagePath))
    {
        machine->ImagePathLength = own->FullDllName.Length / sizeof(WCHAR);
        memcpy(machine->ImagePath, own->FullDllName.Buffer, own->FullDllName.Length);
    }
}

// A system thread that stays until it is released: 1 while it waits, 2 once it has gone on.
static KEVENT g_hold;
static volatile LONG g_held;
static ULONG_PTR g_held_thread;

static void hold_routine(PVOID context)
{
    (void)context;
    g_held_thread = (ULONG_PTR)PsGetCurrentThreadId();
    g_held = 1;
    KeWaitForSingleObject(&g_hold, 0, 0, 0, 0);
    g_held = 2;
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static SOGEN_NOTIFY g_notify;
static WCHAR g_image_suffix[30];
static BOOLEAN g_notifying;

static WCHAR lower(const WCHAR ch)
{
    return ch >= L'A' && ch <= L'Z' ? (WCHAR)(ch + 32) : ch;
}

static void thread_notify_routine(HANDLE process_id, HANDLE thread_id, BOOLEAN create)
{
    if (create)
    {
        ++g_notify.ThreadsCreated;
        g_notify.CreatedThread = (ULONG_PTR)thread_id;
        g_notify.CreatedThreadProcess = (ULONG_PTR)process_id;
        g_notify.CreatingThread = (ULONG_PTR)PsGetCurrentThreadId();
    }
    else
    {
        ++g_notify.ThreadsExited;
        g_notify.ExitedThread = (ULONG_PTR)thread_id;
        g_notify.ExitingThread = (ULONG_PTR)PsGetCurrentThreadId();
    }
}

static void image_notify_routine(PUNICODE_STRING name, HANDLE process_id, IMAGE_INFO* info)
{
    ++g_notify.Images;

    if (!name || !name->Buffer || !info)
    {
        return;
    }

    USHORT suffix_length = 0;

    while (suffix_length < 29 && g_image_suffix[suffix_length])
    {
        ++suffix_length;
    }

    const USHORT length = name->Length / sizeof(WCHAR);

    if (!suffix_length || length < suffix_length)
    {
        return;
    }

    for (USHORT i = 0; i < suffix_length; ++i)
    {
        if (lower(name->Buffer[length - suffix_length + i]) != lower(g_image_suffix[i]))
        {
            return;
        }
    }

    g_notify.ImageMatched = 1;
    g_notify.ImageProperties = info->Properties;
    g_notify.ImageBase = (ULONG_PTR)info->ImageBase;
    g_notify.ImageSize = info->ImageSize;
    g_notify.ImageProcess = (ULONG_PTR)process_id;

    USHORT copied = 0;

    for (; copied < length && copied < 95; ++copied)
    {
        g_notify.ImageName[copied] = name->Buffer[copied];
    }

    g_notify.ImageName[copied] = 0;
}

static void process_notify_routine(HANDLE parent_id, HANDLE process_id, BOOLEAN create)
{
    DbgPrint(
        "sogen test driver: process %llu (parent %llu) %s\n",
        (unsigned long long)(ULONG_PTR)process_id,
        (unsigned long long)(ULONG_PTR)parent_id,
        create ? "was created" : "ends"
    );
}

static void stop_notifications(void)
{
    if (!g_notifying)
    {
        return;
    }

    g_notifying = 0;
    PsRemoveCreateThreadNotifyRoutine(thread_notify_routine);
    PsRemoveLoadImageNotifyRoutine(image_notify_routine);
    PsSetCreateProcessNotifyRoutine(process_notify_routine, 1);
}

// What the kernel shows of the process, the thread, the modules and the processor.
static void describe_objects(const PDEVICE_OBJECT device, SOGEN_OBJECTS* objects)
{
    memset(objects, 0, sizeof(*objects));

    const UCHAR* process = (const UCHAR*)IoGetCurrentProcess();
    objects->Process = (ULONG_PTR)process;
    objects->ProcessId = (ULONG_PTR)PsGetProcessId((PVOID)process);
    objects->RawProcessId = *(const ULONG_PTR*)(process + EPROCESS_UNIQUE_PROCESS_ID);
    objects->DirectoryTableBase = *(const ULONG_PTR*)(process + EPROCESS_DIRECTORY_TABLE_BASE);

    memcpy(objects->ImageName, process + EPROCESS_IMAGE_FILE_NAME, 15);

    objects->InitialSystemProcessId = *(const ULONG_PTR*)((const UCHAR*)PsInitialSystemProcess
                                                          + EPROCESS_UNIQUE_PROCESS_ID);

    // The list of processes, from this one around to it again. One of the entries is the head of the list.
    const LIST_ENTRY* own_links = (const LIST_ENTRY*)(process + EPROCESS_ACTIVE_PROCESS_LINKS);
    const LIST_ENTRY* entry = own_links;

    do
    {
        const UCHAR* candidate = (const UCHAR*)entry - EPROCESS_ACTIVE_PROCESS_LINKS;
        const ULONG_PTR id = *(const ULONG_PTR*)(candidate + EPROCESS_UNIQUE_PROCESS_ID);
        const CHAR* name = (const CHAR*)(candidate + EPROCESS_IMAGE_FILE_NAME);

        ++objects->ProcessesInList;

        if (id == 4 && candidate == (const UCHAR*)PsInitialSystemProcess && name[0] == 'S' && name[1] == 'y'
            && name[5] == 'm')
        {
            objects->SystemInList = 1;
        }

        if (candidate == process)
        {
            ++objects->SelfInList;
        }

        entry = entry->Flink;
    } while (entry != own_links && objects->ProcessesInList < 4096 && entry->Blink->Flink == entry);

    const UCHAR* thread = (const UCHAR*)__readgsqword(0x188);

    objects->ThreadId = (ULONG_PTR)PsGetCurrentThreadId();
    objects->RawThreadId = *(const ULONG_PTR*)(thread + ETHREAD_UNIQUE_THREAD);
    objects->ThreadProcess = *(const ULONG_PTR*)(thread + ETHREAD_PROCESS);
    objects->PreviousMode = *(thread + ETHREAD_PREVIOUS_MODE);

    for (const LIST_ENTRY* module = PsLoadedModuleList.Flink;
         module != &PsLoadedModuleList && objects->ModulesInList < 4096;
         module = module->Flink)
    {
        const KLDR_DATA_TABLE_ENTRY* loaded = (const KLDR_DATA_TABLE_ENTRY*)module;

        if (objects->ModulesInList == 0)
        {
            objects->KernelBase = (ULONG_PTR)loaded->DllBase;
            objects->KernelSize = loaded->SizeOfImage;

            for (USHORT i = 0; i < 15 && i < loaded->BaseDllName.Length / sizeof(WCHAR); ++i)
            {
                objects->FirstModule[i] = loaded->BaseDllName.Buffer[i];
            }
        }

        if (loaded->DllBase == device->DriverObject->DriverStart)
        {
            ++objects->OwnModuleInList;
        }

        ++objects->ModulesInList;
    }

    const KLDR_DATA_TABLE_ENTRY* own = (const KLDR_DATA_TABLE_ENTRY*)device->DriverObject->DriverSection;
    objects->OwnSectionBase = own ? (ULONG_PTR)own->DllBase : 0;

    objects->Cr3 = __readcr3();
    objects->Cr4 = __readcr4();
    objects->Efer = __readmsr(0xC0000080);
    objects->Star = __readmsr(0xC0000081);
    objects->Lstar = __readmsr(0xC0000082);
    objects->SyscallMask = __readmsr(0xC0000084);

    objects->NumberProcessors = (ULONG)KeNumberProcessors;
    objects->ActiveProcessors = KeQueryActiveProcessorCount(&objects->ActiveMask);
}

static PIO_STACK_LOCATION current_stack(const PIRP irp)
{
    return irp->Tail.Overlay.CurrentStackLocation;
}

static NTSTATUS complete(const PIRP irp, const NTSTATUS status, const ULONG_PTR information)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IofCompleteRequest(irp, 0);

    return status;
}

static void work_routine(PDEVICE_OBJECT device, PVOID context)
{
    DEVICE_EXTENSION* extension = (DEVICE_EXTENSION*)context;

    (void)device;
    extension->WorkValue = 0x5A5A;
    KeSetEvent(&extension->WorkDone, 0, 0);
}

static NTSTATUS dispatch_create(PDEVICE_OBJECT device, PIRP irp)
{
    _InterlockedIncrement(&((DEVICE_EXTENSION*)device->DeviceExtension)->OpenCount);
    return complete(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS dispatch_close(PDEVICE_OBJECT device, PIRP irp)
{
    _InterlockedDecrement(&((DEVICE_EXTENSION*)device->DeviceExtension)->OpenCount);
    return complete(irp, STATUS_SUCCESS, 0);
}

// Requests the driver keeps so that they can be cancelled: one with a cancel routine, one without.
#define SOGEN_CANCEL_HOLD      1
#define SOGEN_CANCEL_HOLD_BARE 2
#define SOGEN_CANCEL_REPORT    3
#define STATUS_CANCELLED       ((NTSTATUS)0xC0000120L)

typedef struct _SOGEN_CANCEL
{
    ULONG_PTR RoutineCalls;
    ULONG_PTR DeviceMatched;
    ULONG_PTR LevelInRoutine;
    ULONG_PTR CancelIrql;
    ULONG_PTR CancelFlag;
    ULONG_PTR RoutineCleared;
    ULONG_PTR LevelAfterRelease;
    ULONG_PTR HeldLeft;
    ULONG_PTR BareHeld;
    ULONG_PTR BareCancelFlag;

    ULONG_PTR LevelBefore;
    ULONG_PTR LevelHeld;
    ULONG_PTR LevelSaved;
    ULONG_PTR LevelAfter;

    ULONG_PTR OwnCancelAnswer;
    ULONG_PTR OwnCancelFlag;
    ULONG_PTR BroadcastResult;
    ULONG_PTR BroadcastLevel;
    ULONG_PTR LevelAfterBroadcast;
    ULONG_PTR StartSeen;
    ULONG_PTR StartLevel;
    ULONG_PTR LevelAfterStart;
    ULONG_PTR BroadcastCalls;
    ULONG_PTR BroadcastProcessors;
} SOGEN_CANCEL;

__declspec(dllimport) ULONG_PTR KeIpiGenericCall(PVOID broadcast_function, ULONG_PTR context);

static ULONG_PTR g_broadcast_level;
static ULONG_PTR g_broadcast_calls;
static ULONG_PTR g_broadcast_processors;

// Tells the level it runs at and leaves the highest: the kernel, not the routine, gives the caller's level back. It
// also tells how often it ran, and on which processors.
static ULONG_PTR raised_broadcast(ULONG_PTR context)
{
    g_broadcast_level = __readcr8();
    ++g_broadcast_calls;
    g_broadcast_processors |= (ULONG_PTR)1 << KeGetCurrentProcessorNumberEx(0);
    __writecr8(15);

    return context + 1;
}

__declspec(dllimport) void IoStartPacket(PDEVICE_OBJECT device, PIRP irp, ULONG* key, PVOID cancel_function);
__declspec(dllimport) void IoStartNextPacket(PDEVICE_OBJECT device, BOOLEAN cancelable);

static ULONG_PTR g_start_level;
static PIRP g_start_request;

// DriverStartIo: tells the level it runs at and the request it is handed if that is the device's current one, and
// leaves the highest level.
static void raised_start_io(PDEVICE_OBJECT device, PIRP irp)
{
    g_start_level = __readcr8();
    g_start_request = device->CurrentIrp == irp ? irp : 0;
    __writecr8(15);
}

static SOGEN_CANCEL g_cancel_seen;
static PDEVICE_OBJECT g_cancel_device;
static PIRP g_cancel_held;
static PIRP g_cancel_bare;

static void held_cancel_routine(PDEVICE_OBJECT device, PIRP irp)
{
    ++g_cancel_seen.RoutineCalls;
    g_cancel_seen.DeviceMatched = device == g_cancel_device;
    g_cancel_seen.LevelInRoutine = __readcr8();
    g_cancel_seen.CancelIrql = irp->CancelIrql;
    g_cancel_seen.CancelFlag = irp->Cancel;
    g_cancel_seen.RoutineCleared = irp->CancelRoutine == 0;

    IoReleaseCancelSpinLock(irp->CancelIrql);
    g_cancel_seen.LevelAfterRelease = __readcr8();

    if (g_cancel_held == irp)
    {
        g_cancel_held = 0;
    }

    complete(irp, STATUS_CANCELLED, 0);
}

// What the cancel routine saw since the last report, and what the kernel's own routines for cancelling do. The request
// that has no cancel routine is completed here: nothing else ends it.
static void describe_cancel(SOGEN_CANCEL* cancel, PDEVICE_OBJECT device)
{
    *cancel = g_cancel_seen;
    memset(&g_cancel_seen, 0, sizeof(g_cancel_seen));
    cancel->HeldLeft = g_cancel_held != 0;
    cancel->BareHeld = g_cancel_bare != 0;

    if (g_cancel_bare)
    {
        const PIRP bare = g_cancel_bare;

        g_cancel_bare = 0;
        cancel->BareCancelFlag = bare->Cancel;
        complete(bare, STATUS_SUCCESS, 0);
    }

    UCHAR saved = 0xFF;

    cancel->LevelBefore = __readcr8();
    IoAcquireCancelSpinLock(&saved);
    cancel->LevelHeld = __readcr8();
    cancel->LevelSaved = saved;
    IoReleaseCancelSpinLock(saved);
    cancel->LevelAfter = __readcr8();

    const PIRP own = IoAllocateIrp(1, 0);

    if (own)
    {
        cancel->OwnCancelAnswer = IoCancelIrp(own);
        cancel->OwnCancelFlag = own->Cancel;
        IoFreeIrp(own);
    }

    g_broadcast_calls = 0;
    g_broadcast_processors = 0;

    cancel->BroadcastResult = KeIpiGenericCall((PVOID)(ULONG_PTR)raised_broadcast, 0x40);
    cancel->BroadcastLevel = g_broadcast_level;
    cancel->BroadcastCalls = g_broadcast_calls;
    cancel->BroadcastProcessors = g_broadcast_processors;
    cancel->LevelAfterBroadcast = __readcr8();

    const PIRP started = IoAllocateIrp(1, 0);

    if (started)
    {
        const PDRIVER_OBJECT driver = device->DriverObject;
        const PVOID start_io = driver->DriverStartIo;

        driver->DriverStartIo = (PVOID)(ULONG_PTR)raised_start_io;
        IoStartPacket(device, started, 0, 0);

        cancel->StartSeen = g_start_request == started;
        cancel->StartLevel = g_start_level;
        cancel->LevelAfterStart = __readcr8();

        IoStartNextPacket(device, 0);
        driver->DriverStartIo = start_io;
        IoFreeIrp(started);
    }
}

// A cancel-safe queue of the driver's own: a list and a spin lock, which the kernel reaches through the six routines
// the driver gives it. Each routine notes that it ran, so that the program can tell the order.
#define SOGEN_QUEUE_INSERT          1
#define SOGEN_QUEUE_INSERT_CONTEXT  2
#define SOGEN_QUEUE_TAKE_NEXT       3
#define SOGEN_QUEUE_TAKE_CONTEXT    4
#define SOGEN_QUEUE_REPORT          5
#define SOGEN_QUEUE_REFUSE          6
#define SOGEN_QUEUE_INSERT_EXTENDED 7
#define SOGEN_QUEUE_CANCELLED       8
#define SOGEN_QUEUE_ACQUIRED        1
#define SOGEN_QUEUE_INSERTED        2
#define SOGEN_QUEUE_REMOVED         3
#define SOGEN_QUEUE_PEEKED          4
#define SOGEN_QUEUE_RELEASED        5
#define SOGEN_QUEUE_COMPLETED       6
#define SOGEN_QUEUE_EVENTS          24
#define SOGEN_QUEUE_TAKEN_BYTES     0x51
#define STATUS_UNSUCCESSFUL         ((NTSTATUS)0xC0000001L)

typedef struct _IO_CSQ
{
    ULONG Type;

    PVOID CsqInsertIrp;
    PVOID CsqRemoveIrp;
    PVOID CsqPeekNextIrp;
    PVOID CsqAcquireLock;
    PVOID CsqReleaseLock;
    PVOID CsqCompleteCanceledIrp;

    PVOID ReservePointer;
} IO_CSQ;

typedef struct _IO_CSQ_IRP_CONTEXT
{
    ULONG Type;
    PIRP Irp;
    IO_CSQ* Csq;
} IO_CSQ_IRP_CONTEXT;

__declspec(dllimport) NTSTATUS IoCsqInitialize(
    IO_CSQ* csq,
    PVOID insert,
    PVOID remove,
    PVOID peek,
    PVOID acquire,
    PVOID release,
    PVOID complete_cancelled
);

__declspec(dllimport) NTSTATUS IoCsqInitializeEx(
    IO_CSQ* csq,
    PVOID insert,
    PVOID remove,
    PVOID peek,
    PVOID acquire,
    PVOID release,
    PVOID complete_cancelled
);

__declspec(dllimport) void IoCsqInsertIrp(IO_CSQ* csq, PIRP irp, IO_CSQ_IRP_CONTEXT* context);

__declspec(dllimport) NTSTATUS
IoCsqInsertIrpEx(IO_CSQ* csq, PIRP irp, IO_CSQ_IRP_CONTEXT* context, PVOID insert_context);

__declspec(dllimport) PIRP IoCsqRemoveIrp(IO_CSQ* csq, IO_CSQ_IRP_CONTEXT* context);
__declspec(dllimport) PIRP IoCsqRemoveNextIrp(IO_CSQ* csq, PVOID peek_context);
__declspec(dllimport) UCHAR KeAcquireSpinLockRaiseToDpc(ULONG_PTR* lock);
__declspec(dllimport) void KeReleaseSpinLock(ULONG_PTR* lock, UCHAR level);

typedef struct _SOGEN_QUEUE
{
    ULONG_PTR Events[SOGEN_QUEUE_EVENTS];
    ULONG_PTR EventCount;
    ULONG_PTR InsertLevel;
    ULONG_PTR RemoveLevel;
    ULONG_PTR CompleteLevel;
    ULONG_PTR LevelSaved;
    ULONG_PTR RoutineInRemove;

    ULONG_PTR CancelledFlag;
    ULONG_PTR CancelledNames;
    ULONG_PTR CancelledRoutineCleared;

    // The request that was queued last, as the kernel left it.
    ULONG_PTR Inserted;
    ULONG_PTR RoutineSet;
    ULONG_PTR MarkedPending;
    ULONG_PTR Names;
    ULONG_PTR ContextType;
    ULONG_PTR ContextNamesRequest;
    ULONG_PTR ContextNamesQueue;

    // The request the kernel handed back last.
    ULONG_PTR Taken;
    ULONG_PTR TakenRoutineCleared;
    ULONG_PTR TakenNames;
    ULONG_PTR ContextForgot;
    ULONG_PTR QueueType;
    ULONG_PTR ExtendedType;
    ULONG_PTR Reserved;
} SOGEN_QUEUE;

static SOGEN_QUEUE g_queue_seen;
static IO_CSQ g_queue;
static IO_CSQ g_queue_extended;
static IO_CSQ_IRP_CONTEXT g_queue_context;
static LIST_ENTRY g_queue_list;
static LIST_ENTRY g_queue_extended_list;
static ULONG_PTR g_queue_lock;
static PIRP g_queue_own;
static BOOLEAN g_queue_ready;

static void queue_event(const ULONG_PTR event)
{
    if (g_queue_seen.EventCount < SOGEN_QUEUE_EVENTS)
    {
        g_queue_seen.Events[g_queue_seen.EventCount] = event;
    }

    ++g_queue_seen.EventCount;
}

// What a request's DriverContext names: 1 for the queue, 2 for the context, 0 for nothing, 3 for anything else.
static ULONG_PTR queue_names(const PIRP irp)
{
    const PVOID named = irp->Tail.Overlay.DriverContext[3];

    if (!named)
    {
        return 0;
    }

    if (named == &g_queue || named == &g_queue_extended)
    {
        return 1;
    }

    return named == &g_queue_context ? 2 : 3;
}

static LIST_ENTRY* queue_list(const IO_CSQ* csq)
{
    return csq == &g_queue ? &g_queue_list : &g_queue_extended_list;
}

static void queue_link(const IO_CSQ* csq, PIRP irp)
{
    LIST_ENTRY* head = queue_list(csq);
    LIST_ENTRY* entry = &irp->Tail.Overlay.ListEntry;

    entry->Flink = head;
    entry->Blink = head->Blink;
    head->Blink->Flink = entry;
    head->Blink = entry;
}

static void queue_insert(IO_CSQ* csq, PIRP irp)
{
    queue_event(SOGEN_QUEUE_INSERTED);
    g_queue_seen.InsertLevel = __readcr8();
    queue_link(csq, irp);
}

// The extended kind may refuse: it does when the insert context says so.
static NTSTATUS queue_insert_extended(IO_CSQ* csq, PIRP irp, PVOID insert_context)
{
    queue_event(SOGEN_QUEUE_INSERTED);
    g_queue_seen.InsertLevel = __readcr8();

    if (insert_context)
    {
        return STATUS_UNSUCCESSFUL;
    }

    queue_link(csq, irp);

    return STATUS_SUCCESS;
}

static void queue_remove(IO_CSQ* csq, PIRP irp)
{
    (void)csq;
    queue_event(SOGEN_QUEUE_REMOVED);
    g_queue_seen.RemoveLevel = __readcr8();
    g_queue_seen.RoutineInRemove = irp->CancelRoutine != 0;

    LIST_ENTRY* entry = &irp->Tail.Overlay.ListEntry;
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
}

// The request after the one given, or the first; with a peek context, the next of the file the context is.
static PIRP queue_peek(IO_CSQ* csq, PIRP irp, PVOID peek_context)
{
    queue_event(SOGEN_QUEUE_PEEKED);

    LIST_ENTRY* head = queue_list(csq);

    for (LIST_ENTRY* entry = irp ? irp->Tail.Overlay.ListEntry.Flink : head->Flink; entry != head; entry = entry->Flink)
    {
        const PIRP candidate = (PIRP)((UCHAR*)entry - (ULONG_PTR) & ((PIRP)0)->Tail.Overlay.ListEntry);

        if (!peek_context || current_stack(candidate)->FileObject == peek_context)
        {
            return candidate;
        }
    }

    return 0;
}

static void queue_acquire(IO_CSQ* csq, UCHAR* level)
{
    (void)csq;
    queue_event(SOGEN_QUEUE_ACQUIRED);
    *level = KeAcquireSpinLockRaiseToDpc(&g_queue_lock);
    g_queue_seen.LevelSaved = *level;
}

static void queue_release(IO_CSQ* csq, UCHAR level)
{
    (void)csq;
    queue_event(SOGEN_QUEUE_RELEASED);
    KeReleaseSpinLock(&g_queue_lock, level);
}

static void queue_complete_cancelled(IO_CSQ* csq, PIRP irp)
{
    (void)csq;
    queue_event(SOGEN_QUEUE_COMPLETED);

    g_queue_seen.CompleteLevel = __readcr8();
    g_queue_seen.CancelledFlag = irp->Cancel;
    g_queue_seen.CancelledNames = queue_names(irp);
    g_queue_seen.CancelledRoutineCleared = irp->CancelRoutine == 0;

    if (irp != g_queue_own)
    {
        complete(irp, STATUS_CANCELLED, 0);
    }
}

static void prepare_queues(void)
{
    if (g_queue_ready)
    {
        return;
    }

    g_queue_list.Flink = g_queue_list.Blink = &g_queue_list;
    g_queue_extended_list.Flink = g_queue_extended_list.Blink = &g_queue_extended_list;
    g_queue_lock = 0;
    g_queue.ReservePointer = (PVOID)(ULONG_PTR)1;

    IoCsqInitialize(
        &g_queue,
        (PVOID)(ULONG_PTR)queue_insert,
        (PVOID)(ULONG_PTR)queue_remove,
        (PVOID)(ULONG_PTR)queue_peek,
        (PVOID)(ULONG_PTR)queue_acquire,
        (PVOID)(ULONG_PTR)queue_release,
        (PVOID)(ULONG_PTR)queue_complete_cancelled
    );

    IoCsqInitializeEx(
        &g_queue_extended,
        (PVOID)(ULONG_PTR)queue_insert_extended,
        (PVOID)(ULONG_PTR)queue_remove,
        (PVOID)(ULONG_PTR)queue_peek,
        (PVOID)(ULONG_PTR)queue_acquire,
        (PVOID)(ULONG_PTR)queue_release,
        (PVOID)(ULONG_PTR)queue_complete_cancelled
    );

    g_queue_ready = 1;
}

// How the kernel left a request it has just been given for the queue.
static void note_queued(const PIRP irp, const NTSTATUS inserted)
{
    g_queue_seen.Inserted = (ULONG)inserted;
    g_queue_seen.RoutineSet = irp->CancelRoutine != 0;
    g_queue_seen.MarkedPending = (current_stack(irp)->Control & SL_PENDING_RETURNED) != 0;
    g_queue_seen.Names = queue_names(irp);
    g_queue_seen.ContextType = g_queue_context.Type;
    g_queue_seen.ContextNamesRequest = g_queue_context.Irp == irp;
    g_queue_seen.ContextNamesQueue = g_queue_context.Csq == &g_queue;
}

// What the routines of the queue noted since the last report, and the request the kernel handed back, which is
// completed with a number of bytes the program knows.
static void report_queue(SOGEN_QUEUE* report, const PIRP taken)
{
    g_queue_seen.Taken = taken != 0;

    if (taken)
    {
        g_queue_seen.TakenRoutineCleared = taken->CancelRoutine == 0;
        g_queue_seen.TakenNames = queue_names(taken);
        complete(taken, STATUS_SUCCESS, SOGEN_QUEUE_TAKEN_BYTES);
    }

    g_queue_seen.ContextForgot = g_queue_context.Irp == 0;
    g_queue_seen.QueueType = g_queue.Type;
    g_queue_seen.ExtendedType = g_queue_extended.Type;
    g_queue_seen.Reserved = (ULONG_PTR)g_queue.ReservePointer;

    *report = g_queue_seen;
    memset(&g_queue_seen, 0, sizeof(g_queue_seen));
}

// A request of the driver's own that is cancelled before it is queued: the kernel takes it out again at once and
// hands it to the routine for cancelled requests.
static void queue_cancelled_request(void)
{
    const PIRP own = IoAllocateIrp(2, 0);

    if (!own)
    {
        return;
    }

    --own->Tail.Overlay.CurrentStackLocation;
    --own->CurrentLocation;
    own->Cancel = 1;

    g_queue_own = own;
    IoCsqInsertIrp(&g_queue, own, 0);
    note_queued(own, STATUS_SUCCESS);
    g_queue_own = 0;
    IoFreeIrp(own);
}

// The requests of a file that is being closed leave the queue: nobody is left to cancel them.
static void drop_queued_requests(PVOID file)
{
    if (!g_queue_ready)
    {
        return;
    }

    for (PIRP irp = IoCsqRemoveNextIrp(&g_queue, file); irp; irp = IoCsqRemoveNextIrp(&g_queue, file))
    {
        complete(irp, STATUS_CANCELLED, 0);
    }

    for (PIRP irp = IoCsqRemoveNextIrp(&g_queue_extended, file); irp; irp = IoCsqRemoveNextIrp(&g_queue_extended, file))
    {
        complete(irp, STATUS_CANCELLED, 0);
    }
}

// A request the driver still keeps for a file that is being closed is completed: nobody is left to cancel it.
static void drop_kept_requests(PVOID file)
{
    if (g_cancel_held && current_stack(g_cancel_held)->FileObject == file)
    {
        const PIRP held = g_cancel_held;

        g_cancel_held = 0;
        held->CancelRoutine = 0;
        complete(held, STATUS_CANCELLED, 0);
    }

    if (g_cancel_bare && current_stack(g_cancel_bare)->FileObject == file)
    {
        const PIRP bare = g_cancel_bare;

        g_cancel_bare = 0;
        complete(bare, STATUS_CANCELLED, 0);
    }
}

static NTSTATUS dispatch_cleanup(PDEVICE_OBJECT device, PIRP irp)
{
    (void)device;
    drop_kept_requests(current_stack(irp)->FileObject);
    drop_queued_requests(current_stack(irp)->FileObject);

    return complete(irp, STATUS_SUCCESS, 0);
}

// Parameters.Read.Length and Parameters.Write.Length are where DeviceIoControl.OutputBufferLength is.
static NTSTATUS dispatch_write(PDEVICE_OBJECT device, PIRP irp)
{
    DEVICE_EXTENSION* extension = (DEVICE_EXTENSION*)device->DeviceExtension;
    const ULONG length = current_stack(irp)->Parameters.DeviceIoControl.OutputBufferLength;
    const UCHAR* data = (const UCHAR*)irp->AssociatedIrp.SystemBuffer;

    if (length > sizeof(extension->Stored) || (length && !data))
    {
        return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    for (ULONG i = 0; i < length; ++i)
    {
        extension->Stored[i] = data[i];
    }

    extension->StoredLength = length;

    return complete(irp, STATUS_SUCCESS, length);
}

static NTSTATUS dispatch_read(PDEVICE_OBJECT device, PIRP irp)
{
    DEVICE_EXTENSION* extension = (DEVICE_EXTENSION*)device->DeviceExtension;
    const ULONG length = current_stack(irp)->Parameters.DeviceIoControl.OutputBufferLength;
    UCHAR* data = (UCHAR*)irp->AssociatedIrp.SystemBuffer;

    if (length < extension->StoredLength || !data)
    {
        return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
    }

    for (ULONG i = 0; i < extension->StoredLength; ++i)
    {
        data[i] = extension->Stored[i];
    }

    return complete(irp, STATUS_SUCCESS, extension->StoredLength);
}

// Keeps the request, as a driver does that waits for a lower driver and then goes on with the request itself.
static NTSTATUS completion_routine(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
    (void)device;
    *(ULONG_PTR*)context = irp->IoStatus.Information + 1;

    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS dispatch_internal(PDEVICE_OBJECT device, PIRP irp)
{
    (void)device;

    if (current_stack(irp)->Parameters.DeviceIoControl.IoControlCode != IOCTL_SOGEN_INTERNAL)
    {
        return complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }

    return complete(irp, STATUS_SUCCESS, 0x1234);
}

static NTSTATUS dispatch_device_control(PDEVICE_OBJECT device, PIRP irp)
{
    DEVICE_EXTENSION* extension = (DEVICE_EXTENSION*)device->DeviceExtension;
    const PIO_STACK_LOCATION stack = current_stack(irp);
    const ULONG input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
    const ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    UCHAR* system_buffer = (UCHAR*)irp->AssociatedIrp.SystemBuffer;

    switch (stack->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_SOGEN_ECHO: {
        // Input and output share the system buffer: return the input as it is.
        return complete(irp, STATUS_SUCCESS, input_length < output_length ? input_length : output_length);
    }

    case IOCTL_SOGEN_INFO: {
        if (output_length < sizeof(SOGEN_INFO))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        SOGEN_INFO* info = (SOGEN_INFO*)system_buffer;
        info->Magic = 0x4B4E4753; // "SGNK"
        info->OpenCount = (ULONG)extension->OpenCount;
        info->ProcessId = (ULONG_PTR)PsGetCurrentProcessId();
        info->Irql = (ULONG)__readcr8();
        info->EntryChecks = extension->EntryChecks;

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_INFO));
    }

    case IOCTL_SOGEN_DIRECT: {
        MDL* mdl = irp->MdlAddress;

        if (!mdl)
        {
            return complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
        }

        UCHAR* output = (mdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL))
            ? (UCHAR*)mdl->MappedSystemVa
            : (UCHAR*)MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 16);

        for (ULONG i = 0; i < output_length; ++i)
        {
            output[i] = (UCHAR)(i * 3);
        }

        return complete(irp, STATUS_SUCCESS, output_length);
    }

    case IOCTL_SOGEN_NEITHER: {
        const UCHAR* input = (const UCHAR*)stack->Parameters.DeviceIoControl.Type3InputBuffer;
        UCHAR* output = (UCHAR*)irp->UserBuffer;
        const ULONG length = input_length < output_length ? input_length : output_length;

        for (ULONG i = 0; i < length; ++i)
        {
            output[i] = input[length - 1 - i];
        }

        return complete(irp, STATUS_SUCCESS, length);
    }

    case IOCTL_SOGEN_WORK_ITEM: {
        if (output_length < sizeof(LONG))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        PVOID item = IoAllocateWorkItem(device);

        if (!item)
        {
            return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        }

        extension->WorkValue = 0;
        KeInitializeEvent(&extension->WorkDone, 0, 0);
        IoQueueWorkItem(item, work_routine, 1, extension);
        KeWaitForSingleObject(&extension->WorkDone, 0, 0, 0, 0);
        IoFreeWorkItem(item);
        *(LONG*)system_buffer = extension->WorkValue;

        return complete(irp, STATUS_SUCCESS, sizeof(LONG));
    }

    case IOCTL_SOGEN_CALL_DRIVER: {
        if (output_length < sizeof(ULONG_PTR))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        PIRP inner = IoAllocateIrp(device->StackSize, 0);

        if (!inner)
        {
            return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        }

        PIO_STACK_LOCATION next = inner->Tail.Overlay.CurrentStackLocation - 1;
        next->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
        next->Parameters.DeviceIoControl.IoControlCode = IOCTL_SOGEN_INTERNAL;

        const NTSTATUS status = IofCallDriver(device, inner);
        *(ULONG_PTR*)system_buffer = NT_SUCCESS(status) ? inner->IoStatus.Information : 0;
        IoFreeIrp(inner);

        return complete(irp, status, sizeof(ULONG_PTR));
    }

    case IOCTL_SOGEN_COMPLETION: {
        if (output_length < sizeof(ULONG_PTR))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        PIRP inner = IoAllocateIrp(device->StackSize, 0);

        if (!inner)
        {
            return complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
        }

        ULONG_PTR seen = 0;
        PIO_STACK_LOCATION next = inner->Tail.Overlay.CurrentStackLocation - 1;

        next->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
        next->Parameters.DeviceIoControl.IoControlCode = IOCTL_SOGEN_INTERNAL;
        next->CompletionRoutine = (PVOID)completion_routine;
        next->Context = &seen;
        next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;

        IofCallDriver(device, inner);
        *(ULONG_PTR*)system_buffer = seen;
        IoFreeIrp(inner);

        return complete(irp, STATUS_SUCCESS, sizeof(ULONG_PTR));
    }

    case IOCTL_SOGEN_RING0: {
        // Instructions that only ring 0 may run.
        if (output_length < 2 * sizeof(ULONG))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        ULONG* values = (ULONG*)system_buffer;
        values[0] = (ULONG)(__readcr0() & 1);
        values[1] = (ULONG)__readmsr(0xC0000080);

        return complete(irp, STATUS_SUCCESS, 2 * sizeof(ULONG));
    }

    case IOCTL_SOGEN_KERNEL_SPACE: {
        if (output_length < sizeof(SOGEN_KERNEL_SPACE))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        // The input is an address in the calling process. The driver runs in that process and reads it directly.
        const volatile ULONG* user_pointer = input_length >= sizeof(ULONG_PTR) ? *(const volatile ULONG**)system_buffer
                                                                               : 0;

        const ULONG user_value = user_pointer ? *user_pointer : 0;

        DESCRIPTOR_TABLE idt = {0};
        DESCRIPTOR_TABLE gdt = {0};

        __sidt(&idt);
        _sgdt(&gdt);

        // The gate of the page fault: offset bits 0-15, 16-31 and 32-63.
        const UCHAR* gate = (const UCHAR*)(idt.Base + 14 * 16);

        const ULONG_PTR handler = (ULONG_PTR) * (const USHORT*)gate | ((ULONG_PTR) * (const USHORT*)(gate + 6) << 16)
            | ((ULONG_PTR) * (const ULONG*)(gate + 8) << 32);

        void* pool = ExAllocatePoolWithTag(0, 0x40, 'tgoS');
        SOGEN_KERNEL_SPACE* space = (SOGEN_KERNEL_SPACE*)system_buffer;

        space->ImageBase = (ULONG_PTR)device->DriverObject->DriverStart;
        space->DriverObject = (ULONG_PTR)device->DriverObject;
        space->DeviceObject = (ULONG_PTR)device;
        space->Pool = (ULONG_PTR)pool;
        space->Stack = (ULONG_PTR)&idt;
        space->Routine = (ULONG_PTR)PsGetCurrentProcessId;
        space->IdtBase = idt.Base;
        space->PageFaultHandler = handler;
        space->GdtBase = gdt.Base;

        // KI_USER_SHARED_DATA: NtMajorVersion and NtBuildNumber.
        space->SharedMajorVersion = *(const volatile ULONG*)0xFFFFF7800000026CULL;
        space->SharedBuildNumber = *(const volatile ULONG*)0xFFFFF78000000260ULL;
        space->UserValue = user_value;
        space->Reserved = 0;

        if (pool)
        {
            ExFreePoolWithTag(pool, 'tgoS');
        }

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_KERNEL_SPACE));
    }

    case IOCTL_SOGEN_OBJECTS: {
        if (output_length < sizeof(SOGEN_OBJECTS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_objects(device, (SOGEN_OBJECTS*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_OBJECTS));
    }

    case IOCTL_SOGEN_PLATFORM: {
        if (output_length < sizeof(SOGEN_PLATFORM))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_platform((SOGEN_PLATFORM*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_PLATFORM));
    }

    case IOCTL_SOGEN_MACHINE: {
        if (output_length < sizeof(SOGEN_MACHINE))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_machine(device->DriverObject, (SOGEN_MACHINE*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_MACHINE));
    }

    case IOCTL_SOGEN_CAPTURE: {
        if (output_length < sizeof(SOGEN_CAPTURE))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_capture((SOGEN_CAPTURE*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_CAPTURE));
    }

    case IOCTL_SOGEN_PAGING: {
        if (output_length < sizeof(SOGEN_PAGING))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_paging((SOGEN_PAGING*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_PAGING));
    }

    case IOCTL_SOGEN_SECTIONS: {
        if (input_length < sizeof(ULONG) || output_length < sizeof(SOGEN_SECTIONS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_sections((SOGEN_SECTIONS*)system_buffer, *(const ULONG*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_SECTIONS));
    }

    case IOCTL_SOGEN_CRYPTO: {
        if (output_length < sizeof(SOGEN_CRYPTO))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_crypto((SOGEN_CRYPTO*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_CRYPTO));
    }

    case IOCTL_SOGEN_HANDLES: {
        if (input_length < 2 * sizeof(ULONG_PTR) || output_length < sizeof(SOGEN_HANDLES))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        const ULONG_PTR* input = (const ULONG_PTR*)system_buffer;
        describe_handles((SOGEN_HANDLES*)system_buffer, input[0], input[1]);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_HANDLES));
    }

    case IOCTL_SOGEN_INTEGRITY: {
        // The path of the file comes in the buffer the answer goes out in.
        WCHAR path[128];
        const ULONG characters = input_length / sizeof(WCHAR);

        if (!characters || characters >= sizeof(path) / sizeof(path[0]) || output_length < sizeof(SOGEN_INTEGRITY))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        memcpy(path, system_buffer, characters * sizeof(WCHAR));
        path[characters] = 0;
        describe_integrity((SOGEN_INTEGRITY*)system_buffer, path);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_INTEGRITY));
    }

    case IOCTL_SOGEN_CATALOG: {
        // The SHA-1 digest of the file and its path come in the buffer the answer goes out in.
        WCHAR path[128];
        UCHAR sha1[SOGEN_SHA1_SIZE];
        const ULONG characters = input_length > sizeof(sha1) ? (input_length - sizeof(sha1)) / sizeof(WCHAR) : 0;

        if (!characters || characters >= sizeof(path) / sizeof(path[0]) || output_length < sizeof(SOGEN_CATALOG))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        memcpy(sha1, system_buffer, sizeof(sha1));
        memcpy(path, (const UCHAR*)system_buffer + sizeof(sha1), characters * sizeof(WCHAR));
        path[characters] = 0;
        describe_catalog((SOGEN_CATALOG*)system_buffer, path, sha1);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_CATALOG));
    }

    case IOCTL_SOGEN_FILES: {
        if (input_length < sizeof(SOGEN_FILES_INPUT) || output_length < sizeof(SOGEN_FILES))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        // The handles and the path come in the buffer the answer goes out in.
        SOGEN_FILES_INPUT input;
        memcpy(&input, system_buffer, sizeof(input));
        input.Path[sizeof(input.Path) / sizeof(input.Path[0]) - 1] = 0;
        describe_files((SOGEN_FILES*)system_buffer, &input, stack->FileObject);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_FILES));
    }

    case IOCTL_SOGEN_REQUESTS: {
        if (output_length < sizeof(SOGEN_REQUESTS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_requests((SOGEN_REQUESTS*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_REQUESTS));
    }

    case IOCTL_SOGEN_MODULES: {
        if (output_length < sizeof(SOGEN_MODULES))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_modules((SOGEN_MODULES*)system_buffer, device->DriverObject);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_MODULES));
    }

    case IOCTL_SOGEN_IDS: {
        if (input_length < sizeof(SOGEN_CID_INPUT) || output_length < sizeof(SOGEN_CID))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        // The ids come in the buffer the answer goes out in.
        SOGEN_CID_INPUT input;
        memcpy(&input, system_buffer, sizeof(input));
        describe_cid((SOGEN_CID*)system_buffer, &input);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_CID));
    }

    case IOCTL_SOGEN_THREADS: {
        if (input_length < sizeof(SOGEN_THREADS_INPUT) || output_length < sizeof(SOGEN_THREADS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        SOGEN_THREADS_INPUT input;
        memcpy(&input, system_buffer, sizeof(input));
        describe_threads((SOGEN_THREADS*)system_buffer, &input);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_THREADS));
    }

    case IOCTL_SOGEN_IDLE: {
        if (input_length < sizeof(SOGEN_IDLE_INPUT) || output_length < sizeof(SOGEN_IDLE))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        SOGEN_IDLE_INPUT input;
        memcpy(&input, system_buffer, sizeof(input));
        describe_idle((SOGEN_IDLE*)system_buffer, &input);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_IDLE));
    }

    case IOCTL_SOGEN_WAITS: {
        if (output_length < sizeof(SOGEN_WAITS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_waits((SOGEN_WAITS*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_WAITS));
    }

    case IOCTL_SOGEN_QUEUE: {
        if (input_length < sizeof(ULONG) || output_length < sizeof(SOGEN_QUEUE))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        prepare_queues();

        PIRP taken = 0;

        switch (*(const ULONG*)system_buffer)
        {
        case SOGEN_QUEUE_INSERT:
            IoCsqInsertIrp(&g_queue, irp, 0);
            note_queued(irp, STATUS_SUCCESS);

            return STATUS_PENDING;

        case SOGEN_QUEUE_INSERT_CONTEXT:
            IoCsqInsertIrp(&g_queue, irp, &g_queue_context);
            note_queued(irp, STATUS_SUCCESS);

            return STATUS_PENDING;

        case SOGEN_QUEUE_INSERT_EXTENDED:
            note_queued(irp, IoCsqInsertIrpEx(&g_queue_extended, irp, 0, 0));
            return STATUS_PENDING;

        case SOGEN_QUEUE_REFUSE:
            // The queue does not take the request, so the driver still has it and answers it.
            note_queued(irp, IoCsqInsertIrpEx(&g_queue_extended, irp, 0, (PVOID)(ULONG_PTR)1));
            break;

        case SOGEN_QUEUE_TAKE_NEXT:
            taken = IoCsqRemoveNextIrp(&g_queue, 0);
            break;

        case SOGEN_QUEUE_TAKE_CONTEXT:
            taken = IoCsqRemoveIrp(&g_queue, &g_queue_context);
            break;

        case SOGEN_QUEUE_CANCELLED:
            queue_cancelled_request();
            break;

        default:
            break;
        }

        report_queue((SOGEN_QUEUE*)system_buffer, taken);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_QUEUE));
    }

    case IOCTL_SOGEN_CANCEL: {
        if (input_length < sizeof(ULONG) || output_length < sizeof(SOGEN_CANCEL))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        const ULONG step = *(const ULONG*)system_buffer;

        if (step == SOGEN_CANCEL_HOLD || step == SOGEN_CANCEL_HOLD_BARE)
        {
            // IoMarkIrpPending, and for one of the two IoSetCancelRoutine.
            stack->Control |= SL_PENDING_RETURNED;
            g_cancel_device = device;

            if (step == SOGEN_CANCEL_HOLD)
            {
                g_cancel_held = irp;
                irp->CancelRoutine = (PVOID)(ULONG_PTR)held_cancel_routine;
            }
            else
            {
                g_cancel_bare = irp;
            }

            return STATUS_PENDING;
        }

        describe_cancel((SOGEN_CANCEL*)system_buffer, device);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_CANCEL));
    }

    case IOCTL_SOGEN_LOCKS: {
        if (input_length < sizeof(SOGEN_LOCKS_INPUT) || output_length < sizeof(SOGEN_LOCKS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        // The handles come in the buffer the answer goes out in.
        SOGEN_LOCKS_INPUT input;
        memcpy(&input, system_buffer, sizeof(input));
        describe_locks((SOGEN_LOCKS*)system_buffer, &input);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_LOCKS));
    }

    case IOCTL_SOGEN_WRITES: {
        if (input_length < sizeof(SOGEN_WRITES_INPUT) || output_length < sizeof(SOGEN_WRITES))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        // The directory comes in the buffer the answer goes out in.
        SOGEN_WRITES_INPUT input;
        memcpy(&input, system_buffer, sizeof(input));
        input.Directory[sizeof(input.Directory) / sizeof(input.Directory[0]) - 1] = 0;
        describe_writes((SOGEN_WRITES*)system_buffer, &input);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_WRITES));
    }

    case IOCTL_SOGEN_DISPATCH: {
        if (output_length < sizeof(SOGEN_DISPATCH))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        describe_dispatch((SOGEN_DISPATCH*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_DISPATCH));
    }

    case IOCTL_SOGEN_REGISTERS: {
        if (input_length < sizeof(SOGEN_REGISTERS) || output_length < sizeof(SOGEN_REGISTERS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        access_registers(device->DriverObject, (SOGEN_REGISTERS*)system_buffer);

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_REGISTERS));
    }

    case IOCTL_SOGEN_CALLBACKS: {
        if (input_length < sizeof(ULONG) || output_length < sizeof(SOGEN_CALLBACKS))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        run_callback_command(*(const ULONG*)system_buffer, device->DriverObject);
        memcpy(system_buffer, &g_callbacks, sizeof(g_callbacks));

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_CALLBACKS));
    }

    case IOCTL_SOGEN_NOTIFY: {
        if (input_length < sizeof(ULONG) || output_length < sizeof(SOGEN_NOTIFY))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        const SOGEN_NOTIFY_REQUEST* request = (const SOGEN_NOTIFY_REQUEST*)system_buffer;

        if (request->Command == NOTIFY_START && !g_notifying)
        {
            memset(&g_notify, 0, sizeof(g_notify));
            memset(g_image_suffix, 0, sizeof(g_image_suffix));

            if (input_length >= sizeof(SOGEN_NOTIFY_REQUEST))
            {
                memcpy(g_image_suffix, request->ImageSuffix, sizeof(request->ImageSuffix) - sizeof(WCHAR));
            }

            g_notifying = 1;

            g_notify.ThreadStatus = PsSetCreateThreadNotifyRoutine(thread_notify_routine);
            g_notify.ImageStatus = PsSetLoadImageNotifyRoutine(image_notify_routine);
            g_notify.ProcessStatus = PsSetCreateProcessNotifyRoutine(process_notify_routine, 0);

            // The same routine a second time, and the routine for images that are checked on every load, which this
            // image is not.
            g_notify.DuplicateStatus = PsSetCreateProcessNotifyRoutine(process_notify_routine, 0);
            g_notify.ProcessExStatus = PsSetCreateProcessNotifyRoutineEx(process_notify_routine, 0);
        }
        else if (request->Command == NOTIFY_STOP && g_notifying)
        {
            stop_notifications();
            g_notify.RemoveAgainStatus = PsRemoveCreateThreadNotifyRoutine(thread_notify_routine);
        }

        memcpy(system_buffer, &g_notify, sizeof(g_notify));

        return complete(irp, STATUS_SUCCESS, sizeof(SOGEN_NOTIFY));
    }

    case IOCTL_SOGEN_SYSTEM_THREAD: {
        if (input_length < sizeof(ULONG) || output_length < 3 * sizeof(ULONG_PTR))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        const ULONG command = *(const ULONG*)system_buffer;
        ULONG_PTR* result = (ULONG_PTR*)system_buffer;
        NTSTATUS status = STATUS_SUCCESS;

        if (command == SYSTEM_THREAD_START)
        {
            HANDLE thread = 0;
            ULONG_PTR client_id[2] = {0, 0};

            g_held = 0;
            g_held_thread = 0;
            KeInitializeEvent(&g_hold, 0, 0);
            status = PsCreateSystemThread(&thread, 0, 0, 0, client_id, hold_routine, 0);

            if (NT_SUCCESS(status))
            {
                ZwClose(thread);
            }
        }
        else if (command == SYSTEM_THREAD_RELEASE)
        {
            KeSetEvent(&g_hold, 0, 0);
        }

        result[0] = (ULONG_PTR)(ULONG)status;
        result[1] = (ULONG_PTR)g_held;
        result[2] = g_held_thread;

        return complete(irp, STATUS_SUCCESS, 3 * sizeof(ULONG_PTR));
    }

    case IOCTL_SOGEN_GUARDED_READ: {
        // Reads the address it is given the way a driver reads what a program hands it: ready for it to be wrong.
        if (input_length < sizeof(ULONG_PTR) || output_length < 3 * sizeof(ULONG))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        const volatile ULONG* pointer = *(const volatile ULONG**)system_buffer;
        ULONG* result = (ULONG*)system_buffer;
        ULONG value = 0;
        ULONG code = 0;
        ULONG faulted = 0;

        __try
        {
            value = *pointer;
        }
        __except (code = _exception_code(), 1)
        {
            faulted = 1;
        }

        result[0] = faulted;
        result[1] = code;
        result[2] = value;

        return complete(irp, STATUS_SUCCESS, 3 * sizeof(ULONG));
    }

    case IOCTL_SOGEN_HYPERVISOR: {
        // The driver as a hypervisor (hypervisor.c).
        if (input_length < sizeof(ULONG) || output_length < sizeof(SOGEN_HYPERVISOR))
        {
            return complete(irp, STATUS_BUFFER_TOO_SMALL, 0);
        }

        return complete(
            irp,
            sogen_hypervisor(*(const ULONG*)system_buffer, (SOGEN_HYPERVISOR*)system_buffer),
            sizeof(SOGEN_HYPERVISOR)
        );
    }

    default:
        return complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

static void driver_unload(PDRIVER_OBJECT driver)
{
    sogen_hypervisor_unload();
    stop_notifications();
    leave_handles();
    leave_registry();
    IoDeleteSymbolicLink(&g_link_name);
    IoDeleteDevice(driver->DeviceObject);
    DbgPrint("sogen test driver: unloaded\n");
}

// The thread DriverEntry starts and waits for, which only says that it runs.
static KEVENT g_entry_thread_runs;

static void entry_thread_routine(PVOID context)
{
    (void)context;
    KeSetEvent(&g_entry_thread_runs, 0, 0);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static ULONG run_entry_checks(const PDRIVER_OBJECT driver, const PUNICODE_STRING registry_path)
{
    ULONG checks = 0;

    // A driver waits in DriverEntry for a thread of its own: five seconds are far more than the thread needs.
    HANDLE thread = 0;

    KeInitializeEvent(&g_entry_thread_runs, 0, 0);

    if (NT_SUCCESS(PsCreateSystemThread(&thread, 0, 0, 0, 0, entry_thread_routine, 0)))
    {
        LONGLONG five_seconds = -50000000LL;

        if (KeWaitForSingleObject(&g_entry_thread_runs, 0, 0, 0, &five_seconds) == STATUS_SUCCESS)
        {
            checks |= CHECK_SYSTEM_THREAD;
        }

        ZwClose(thread);
    }

    void* pool = ExAllocatePoolWithTag(0, 0x100, 'tgoS');

    if (pool)
    {
        ((volatile UCHAR*)pool)[0xFF] = 1;
        ExFreePoolWithTag(pool, 'tgoS');
        checks |= CHECK_POOL;
    }

    UNICODE_STRING routine;
    RtlInitUnicodeString(&routine, L"PsGetCurrentProcessId");

    if (routine.Length == sizeof(L"PsGetCurrentProcessId") - 2)
    {
        checks |= CHECK_NTDLL_RTL;
    }

    if (MmGetSystemRoutineAddress(&routine) == (PVOID)PsGetCurrentProcessId)
    {
        checks |= CHECK_ROUTINE_ADDRESS;
    }

    PROCESS_BASIC_INFORMATION basic = {0};
    ULONG returned = 0;

    if (NT_SUCCESS(ZwQueryInformationProcess((HANDLE)-1, 0, &basic, sizeof(basic), &returned))
        && basic.UniqueProcessId == (ULONG_PTR)PsGetCurrentProcessId())
    {
        checks |= CHECK_ZW_CALL;
    }

    if (__readcr8() == 0)
    {
        checks |= CHECK_IRQL;
    }

    for (USHORT i = 0; registry_path && registry_path->Buffer && i + 9 <= registry_path->Length / 2; ++i)
    {
        const WCHAR* text = registry_path->Buffer + i;

        if (text[0] == L'S' && text[1] == L'e' && text[2] == L'r' && text[3] == L'v' && text[4] == L'i'
            && text[5] == L'c' && text[6] == L'e' && text[7] == L's' && text[8] == L'\\')
        {
            checks |= CHECK_REGISTRY_PATH;
            break;
        }
    }

    if (driver->DriverStart && driver->DriverSize && driver->DeviceObject == 0)
    {
        checks |= CHECK_DRIVER_OBJECT;
    }

    return checks;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    const ULONG checks = run_entry_checks(driver, registry_path);

    PDEVICE_OBJECT device = 0;

    NTSTATUS status = IoCreateDevice(
        driver, sizeof(DEVICE_EXTENSION), &g_device_name, FILE_DEVICE_UNKNOWN, 0, 0, &device
    );

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    status = IoCreateSymbolicLink(&g_link_name, &g_device_name);

    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(device);
        return status;
    }

    DEVICE_EXTENSION* extension = (DEVICE_EXTENSION*)device->DeviceExtension;
    extension->OpenCount = 0;
    extension->EntryChecks = checks;

    driver->MajorFunction[IRP_MJ_CREATE] = dispatch_create;
    driver->MajorFunction[IRP_MJ_CLOSE] = dispatch_close;
    driver->MajorFunction[IRP_MJ_CLEANUP] = dispatch_cleanup;
    driver->MajorFunction[IRP_MJ_READ] = dispatch_read;
    driver->MajorFunction[IRP_MJ_WRITE] = dispatch_write;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch_device_control;
    driver->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL] = dispatch_internal;
    driver->DriverUnload = driver_unload;

    device->Flags |= DO_BUFFERED_IO;
    device->Flags &= ~DO_DEVICE_INITIALIZING;

    DbgPrint("sogen test driver: entry checks 0x%02X, registry path %wZ\n", checks, registry_path);

    return STATUS_SUCCESS;
}
