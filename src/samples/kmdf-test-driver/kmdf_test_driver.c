// A small driver for the Kernel-Mode Driver Framework, for the kernel driver tests. It is built without the WDK: what
// the framework's headers declare is declared below, as wdf.h declares it for version 1.11, and the driver binds to the
// framework itself, the way the stub that the WDK links into every such driver does. It has no hardware. Loaded as a
// service whose name ends in "Pnp" it is a plug and play driver: it waits to be handed a device, makes its own on top
// of it, registers a device interface and counts what the framework tells it of the device's start. Loaded under any
// other name it is not: it creates a control device. Either way the device has a queue for its requests and answers
// them.
#include <intrin.h>
#include <stddef.h>

typedef long NTSTATUS;
typedef long LONG;
typedef unsigned long ULONG;
typedef unsigned short USHORT;
typedef char CHAR;
typedef unsigned char UCHAR;
typedef UCHAR BOOLEAN;
typedef unsigned long long ULONG_PTR;
typedef void* PVOID;
typedef void* HANDLE;
typedef wchar_t WCHAR;

#define NT_SUCCESS(status)                       ((NTSTATUS)(status) >= 0)
#define STATUS_SUCCESS                           ((NTSTATUS)0)
#define STATUS_INVALID_DEVICE_REQUEST            ((NTSTATUS)0xC0000010L)
#define STATUS_INSUFFICIENT_RESOURCES            ((NTSTATUS)0xC000009AL)

#define FILE_DEVICE_UNKNOWN                      0x00000022
#define METHOD_BUFFERED                          0
#define CTL_CODE(type, function, method, access) (((type) << 16) | ((access) << 14) | ((function) << 2) | (method))

#define IOCTL_KMDF_ECHO                          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, 0)
#define IOCTL_KMDF_INFO                          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, 0)

typedef struct _UNICODE_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

// The driver object is the kernel's. Only its unload routine is touched here.
typedef struct _DRIVER_OBJECT
{
    UCHAR Reserved[0x68];

    void (*DriverUnload)(struct _DRIVER_OBJECT* driver);
} DRIVER_OBJECT, *PDRIVER_OBJECT;

_Static_assert(offsetof(DRIVER_OBJECT, DriverUnload) == 0x68, "DRIVER_OBJECT.DriverUnload");

// --- the framework's declarations (KMDF 1.11) -----------------------------------------------------------------------

typedef HANDLE WDFDRIVER, WDFDEVICE, WDFQUEUE, WDFREQUEST, WDFFILEOBJECT, WDFOBJECT, WDFCMRESLIST;
typedef struct WDFDEVICE_INIT* PWDFDEVICE_INIT;
typedef void (*WDFFUNC)(void);

typedef struct _WDF_VERSION
{
    ULONG Major;
    ULONG Minor;
    ULONG Build;
} WDF_VERSION;

typedef struct _WDF_BIND_INFO
{
    ULONG Size;
    const WCHAR* Component;
    WDF_VERSION Version;
    ULONG FuncCount;
    WDFFUNC* FuncTable;
    PVOID Module;
} WDF_BIND_INFO;

_Static_assert(sizeof(WDF_BIND_INFO) == 0x30, "WDF_BIND_INFO");

typedef struct _GUID
{
    ULONG Data1;
    USHORT Data2;
    USHORT Data3;
    UCHAR Data4[8];
} GUID;

typedef struct _WDF_DRIVER_CONFIG
{
    ULONG Size;

    NTSTATUS (*EvtDriverDeviceAdd)(WDFDRIVER driver, PWDFDEVICE_INIT init);
    void (*EvtDriverUnload)(WDFDRIVER driver);

    ULONG DriverInitFlags;
    ULONG DriverPoolTag;
} WDF_DRIVER_CONFIG;

_Static_assert(sizeof(WDF_DRIVER_CONFIG) == 0x20, "WDF_DRIVER_CONFIG");

typedef struct _WDF_FILEOBJECT_CONFIG
{
    ULONG Size;

    void (*EvtDeviceFileCreate)(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file);
    void (*EvtFileClose)(WDFFILEOBJECT file);
    void (*EvtFileCleanup)(WDFFILEOBJECT file);

    ULONG AutoForwardCleanupClose;
    ULONG FileObjectClass;
} WDF_FILEOBJECT_CONFIG;

_Static_assert(sizeof(WDF_FILEOBJECT_CONFIG) == 0x28, "WDF_FILEOBJECT_CONFIG");

typedef void (*PFN_WDF_IO_QUEUE_IO_DEVICE_CONTROL)(
    WDFQUEUE queue,
    WDFREQUEST request,
    size_t output_length,
    size_t input_length,
    ULONG control_code
);

typedef struct _WDF_IO_QUEUE_CONFIG
{
    ULONG Size;
    ULONG DispatchType;
    ULONG PowerManaged;
    BOOLEAN AllowZeroLengthRequests;
    BOOLEAN DefaultQueue;

    PVOID EvtIoDefault;
    PVOID EvtIoRead;
    PVOID EvtIoWrite;
    PFN_WDF_IO_QUEUE_IO_DEVICE_CONTROL EvtIoDeviceControl;
    PVOID EvtIoInternalDeviceControl;
    PVOID EvtIoStop;
    PVOID EvtIoResume;
    PVOID EvtIoCanceledOnQueue;

    ULONG NumberOfPresentedRequests;
    WDFDRIVER Driver;
} WDF_IO_QUEUE_CONFIG;

_Static_assert(sizeof(WDF_IO_QUEUE_CONFIG) == 0x60, "WDF_IO_QUEUE_CONFIG");
_Static_assert(offsetof(WDF_IO_QUEUE_CONFIG, EvtIoDeviceControl) == 0x28, "WDF_IO_QUEUE_CONFIG.EvtIoDeviceControl");

// The device's plug and play and power events a driver can be told of. Only some are used here.
typedef struct _WDF_PNPPOWER_EVENT_CALLBACKS
{
    ULONG Size;

    NTSTATUS (*EvtDeviceD0Entry)(WDFDEVICE device, ULONG previous_state);

    PVOID EvtDeviceD0EntryPostInterruptsEnabled;

    NTSTATUS (*EvtDeviceD0Exit)(WDFDEVICE device, ULONG target_state);

    PVOID EvtDeviceD0ExitPreInterruptsDisabled;

    NTSTATUS (*EvtDevicePrepareHardware)(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated);
    NTSTATUS (*EvtDeviceReleaseHardware)(WDFDEVICE device, WDFCMRESLIST translated);

    PVOID EvtDeviceSelfManagedIoCleanup;
    PVOID EvtDeviceSelfManagedIoFlush;

    NTSTATUS (*EvtDeviceSelfManagedIoInit)(WDFDEVICE device);

    PVOID EvtDeviceSelfManagedIoSuspend;
    PVOID EvtDeviceSelfManagedIoRestart;
    PVOID EvtDeviceSurpriseRemoval;
    PVOID EvtDeviceQueryRemove;
    PVOID EvtDeviceQueryStop;
    PVOID EvtDeviceUsageNotification;
    PVOID EvtDeviceRelationsQuery;
    PVOID EvtDeviceUsageNotificationEx;
} WDF_PNPPOWER_EVENT_CALLBACKS;

_Static_assert(sizeof(WDF_PNPPOWER_EVENT_CALLBACKS) == 0x90, "WDF_PNPPOWER_EVENT_CALLBACKS");

#define WdfDriverInitNonPnpDriver                   0x00000001
#define WdfIoQueueDispatchSequential                1
#define WdfUseDefault                               2
#define WdfFileObjectWdfCannotUseFsContexts         4

// The framework's functions are reached through a table the framework fills in when the driver binds. These are the
// places of the ones used here (wdffuncenum.h), and their number in version 1.11.
#define WDF_FUNCTION_COUNT                          432
#define WdfControlDeviceInitAllocateIndex           25
#define WdfControlFinishInitializingIndex           27
#define WdfDeviceWdmGetPhysicalDeviceIndex          33
#define WdfDeviceInitFreeIndex                      54
#define WdfDeviceInitSetPnpPowerEventCallbacksIndex 55
#define WdfDeviceInitAssignNameIndex                67
#define WdfDeviceInitSetFileObjectConfigIndex       71
#define WdfDeviceCreateIndex                        75
#define WdfDeviceCreateDeviceInterfaceIndex         77
#define WdfDeviceCreateSymbolicLinkIndex            80
#define WdfDriverCreateIndex                        116
#define WdfIoQueueCreateIndex                       152
#define WdfObjectDeleteIndex                        208
#define WdfRequestCompleteIndex                     263
#define WdfRequestCompleteWithInformationIndex      265
#define WdfRequestRetrieveInputBufferIndex          269
#define WdfRequestRetrieveOutputBufferIndex         270

typedef NTSTATUS (*PFN_WDFDRIVERCREATE)(
    PVOID globals,
    PDRIVER_OBJECT driver_object,
    PUNICODE_STRING registry_path,
    PVOID attributes,
    WDF_DRIVER_CONFIG* config,
    WDFDRIVER* driver
);

typedef PWDFDEVICE_INIT (*PFN_WDFCONTROLDEVICEINITALLOCATE)(
    PVOID globals,
    WDFDRIVER driver,
    const UNICODE_STRING* sddl
);

typedef void (*PFN_WDFDEVICEINITFREE)(PVOID globals, PWDFDEVICE_INIT init);
typedef NTSTATUS (*PFN_WDFDEVICEINITASSIGNNAME)(PVOID globals, PWDFDEVICE_INIT init, const UNICODE_STRING* name);

typedef void (*PFN_WDFDEVICEINITSETFILEOBJECTCONFIG)(
    PVOID globals,
    PWDFDEVICE_INIT init,
    WDF_FILEOBJECT_CONFIG* config,
    PVOID attributes
);

typedef NTSTATUS (*PFN_WDFDEVICECREATE)(PVOID globals, PWDFDEVICE_INIT* init, PVOID attributes, WDFDEVICE* device);

typedef void (*PFN_WDFDEVICEINITSETPNPPOWEREVENTCALLBACKS)(
    PVOID globals,
    PWDFDEVICE_INIT init,
    WDF_PNPPOWER_EVENT_CALLBACKS* callbacks
);

typedef NTSTATUS (*PFN_WDFDEVICECREATEDEVICEINTERFACE)(
    PVOID globals,
    WDFDEVICE device,
    const GUID* interface_class,
    const UNICODE_STRING* reference
);

typedef PVOID (*PFN_WDFDEVICEWDMGETPHYSICALDEVICE)(PVOID globals, WDFDEVICE device);
typedef NTSTATUS (*PFN_WDFDEVICECREATESYMBOLICLINK)(PVOID globals, WDFDEVICE device, const UNICODE_STRING* name);

typedef NTSTATUS (*PFN_WDFIOQUEUECREATE)(
    PVOID globals,
    WDFDEVICE device,
    WDF_IO_QUEUE_CONFIG* config,
    PVOID attributes,
    WDFQUEUE* queue
);

typedef void (*PFN_WDFCONTROLFINISHINITIALIZING)(PVOID globals, WDFDEVICE device);
typedef void (*PFN_WDFOBJECTDELETE)(PVOID globals, WDFOBJECT object);
typedef void (*PFN_WDFREQUESTCOMPLETE)(PVOID globals, WDFREQUEST request, NTSTATUS status);

typedef void (*PFN_WDFREQUESTCOMPLETEWITHINFORMATION)(
    PVOID globals,
    WDFREQUEST request,
    NTSTATUS status,
    ULONG_PTR information
);

typedef NTSTATUS (*PFN_WDFREQUESTRETRIEVEBUFFER)(
    PVOID globals,
    WDFREQUEST request,
    size_t minimum_length,
    PVOID* buffer,
    size_t* length
);

__declspec(dllimport) NTSTATUS
WdfVersionBind(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path, WDF_BIND_INFO* bind_info, PVOID* globals);

__declspec(dllimport) NTSTATUS WdfVersionUnbind(PUNICODE_STRING registry_path, WDF_BIND_INFO* bind_info, PVOID globals);
__declspec(dllimport) ULONG DbgPrint(const char* format, ...);

__declspec(dllimport) NTSTATUS
IoOpenDeviceRegistryKey(PVOID physical_device, ULONG key_type, ULONG access, HANDLE* key);

__declspec(dllimport) NTSTATUS
IoGetDeviceProperty(PVOID physical_device, ULONG property, ULONG length, PVOID buffer, ULONG* result_length);

__declspec(dllimport) NTSTATUS
ZwSetValueKey(HANDLE key, PUNICODE_STRING name, ULONG title_index, ULONG type, PVOID data, ULONG size);

__declspec(dllimport) NTSTATUS ZwQueryValueKey(
    HANDLE key,
    PUNICODE_STRING name,
    ULONG information_class,
    PVOID information,
    ULONG length,
    ULONG* result_length
);

__declspec(dllimport) NTSTATUS ZwClose(HANDLE handle);
__declspec(dllimport) HANDLE PsGetCurrentProcessId(void);
__declspec(dllimport) void* memcpy(void* destination, const void* source, size_t size);

#define WDF_FUNCTION(name, type) ((type)g_functions[name##Index])

// --- the driver
// ---------------------------------------------------------------------------------------------------------

typedef struct _KMDF_INFO
{
    ULONG Magic;
    ULONG Requests;
    ULONG Opens;
    ULONG Closes;
    ULONG_PTR ProcessId;
    ULONG Irql;

    // What the framework told the driver of its device, in the order it came, one hexadecimal digit each: 1 prepare
    // the hardware, 2 the device is in D0, 3 start the I/O the driver manages itself, 4 the device leaves D0, 5 release
    // the hardware.
    ULONG Events;

    // The power state the framework said the device came from when it entered D0.
    ULONG PreviousState;

    // What the driver found of its device with the plug and play manager: bit 0 the name of the bus that enumerated it
    // is "ROOT", bit 1 the device's key in the registry opened, bit 2 a value written to the key was read back.
    ULONG Device;
} KMDF_INFO;

static WDFFUNC g_functions[WDF_FUNCTION_COUNT];
static PVOID g_globals;

static WDF_BIND_INFO g_bind_info =
    {sizeof(WDF_BIND_INFO), L"KmdfLibrary", {1, 11, 0}, WDF_FUNCTION_COUNT, g_functions, 0};

static WCHAR g_registry_path_buffer[260];
static UNICODE_STRING g_registry_path = {0, sizeof(g_registry_path_buffer), g_registry_path_buffer};

static void (*g_framework_unload)(PDRIVER_OBJECT driver);

static WDFDEVICE g_device;
static volatile LONG g_events;
static volatile LONG g_previous_state;
static volatile LONG g_device_checks;
static volatile LONG g_requests;
static volatile LONG g_opens;
static volatile LONG g_closes;

static UNICODE_STRING g_device_name =
    {sizeof(L"\\Device\\SogenKmdf") - 2, sizeof(L"\\Device\\SogenKmdf"), L"\\Device\\SogenKmdf"};

static UNICODE_STRING g_link_name =
    {sizeof(L"\\DosDevices\\SogenKmdf") - 2, sizeof(L"\\DosDevices\\SogenKmdf"), L"\\DosDevices\\SogenKmdf"};

// The interface the plug and play device is found by: {5C0D1F6E-3A7B-4E52-9D41-6B8E2F7A9C13}.
static const GUID g_interface = {0x5C0D1F6E, 0x3A7B, 0x4E52, {0x9D, 0x41, 0x6B, 0x8E, 0x2F, 0x7A, 0x9C, 0x13}};

// SDDL_DEVOBJ_SYS_ALL_ADM_RWX_WORLD_RW_RES_R: the system all, administrators and everyone read and write.
#define DEVICE_SDDL L"D:P(A;;GA;;;SY)(A;;GRGWGX;;;BA)(A;;GRGW;;;WD)(A;;GR;;;RC)"

static UNICODE_STRING g_sddl = {sizeof(DEVICE_SDDL) - 2, sizeof(DEVICE_SDDL), DEVICE_SDDL};

static void evt_file_create(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file)
{
    (void)device;
    (void)file;
    ++g_opens;
    WDF_FUNCTION(WdfRequestComplete, PFN_WDFREQUESTCOMPLETE)(g_globals, request, STATUS_SUCCESS);
}

static void evt_file_close(WDFFILEOBJECT file)
{
    (void)file;
    ++g_closes;
}

static void evt_io_device_control(
    WDFQUEUE queue,
    WDFREQUEST request,
    size_t output_length,
    size_t input_length,
    ULONG control_code
)
{
    (void)queue;
    (void)output_length;
    (void)input_length;
    ++g_requests;

    const PFN_WDFREQUESTCOMPLETEWITHINFORMATION complete = WDF_FUNCTION(
        WdfRequestCompleteWithInformation, PFN_WDFREQUESTCOMPLETEWITHINFORMATION
    );

    switch (control_code)
    {
    case IOCTL_KMDF_ECHO: {
        PVOID input = 0;
        PVOID output = 0;
        size_t input_size = 0;
        size_t output_size = 0;

        NTSTATUS status = WDF_FUNCTION(WdfRequestRetrieveInputBuffer, PFN_WDFREQUESTRETRIEVEBUFFER)(
            g_globals, request, 1, &input, &input_size
        );

        if (NT_SUCCESS(status))
        {
            status = WDF_FUNCTION(WdfRequestRetrieveOutputBuffer, PFN_WDFREQUESTRETRIEVEBUFFER)(
                g_globals, request, 1, &output, &output_size
            );
        }

        if (!NT_SUCCESS(status))
        {
            complete(g_globals, request, status, 0);
            return;
        }

        // The buffer is one for both directions, so the bytes are there already. They come back turned around.
        const size_t size = input_size < output_size ? input_size : output_size;
        UCHAR* bytes = (UCHAR*)output;

        (void)input;

        for (size_t i = 0; i < size / 2; ++i)
        {
            const UCHAR first = bytes[i];

            bytes[i] = bytes[size - 1 - i];
            bytes[size - 1 - i] = first;
        }

        complete(g_globals, request, STATUS_SUCCESS, size);

        return;
    }

    case IOCTL_KMDF_INFO: {
        PVOID output = 0;
        size_t output_size = 0;

        const NTSTATUS status = WDF_FUNCTION(WdfRequestRetrieveOutputBuffer, PFN_WDFREQUESTRETRIEVEBUFFER)(
            g_globals, request, sizeof(KMDF_INFO), &output, &output_size
        );

        if (!NT_SUCCESS(status))
        {
            complete(g_globals, request, status, 0);
            return;
        }

        KMDF_INFO info = {0};
        info.Magic = 0x46444D4B;
        info.Requests = (ULONG)g_requests;
        info.Opens = (ULONG)g_opens;
        info.Closes = (ULONG)g_closes;
        info.ProcessId = (ULONG_PTR)PsGetCurrentProcessId();
        info.Irql = (ULONG)__readcr8();
        info.Events = (ULONG)g_events;
        info.PreviousState = (ULONG)g_previous_state;
        info.Device = (ULONG)g_device_checks;

        memcpy(output, &info, sizeof(info));
        complete(g_globals, request, STATUS_SUCCESS, sizeof(info));

        return;
    }

    default:
        complete(g_globals, request, STATUS_INVALID_DEVICE_REQUEST, 0);
        return;
    }
}

static void evt_driver_unload(WDFDRIVER driver)
{
    (void)driver;

    // A control device is the driver's to delete.
    if (g_device)
    {
        WDF_FUNCTION(WdfObjectDelete, PFN_WDFOBJECTDELETE)(g_globals, g_device);
        g_device = 0;
    }

    DbgPrint("sogen kmdf test driver: unloaded after %d requests\n", (int)g_requests);
}

static void set_file_callbacks(const PWDFDEVICE_INIT init)
{
    WDF_FILEOBJECT_CONFIG files = {0};
    files.Size = sizeof(files);
    files.EvtDeviceFileCreate = evt_file_create;
    files.EvtFileClose = evt_file_close;
    files.AutoForwardCleanupClose = WdfUseDefault;
    files.FileObjectClass = WdfFileObjectWdfCannotUseFsContexts;

    WDF_FUNCTION(WdfDeviceInitSetFileObjectConfig, PFN_WDFDEVICEINITSETFILEOBJECTCONFIG)(g_globals, init, &files, 0);
}

static NTSTATUS create_queue(const WDFDEVICE device)
{
    WDF_IO_QUEUE_CONFIG queue = {0};
    queue.Size = sizeof(queue);
    queue.DispatchType = WdfIoQueueDispatchSequential;
    queue.PowerManaged = WdfUseDefault;
    queue.DefaultQueue = 1;
    queue.EvtIoDeviceControl = evt_io_device_control;

    WDFQUEUE handle = 0;

    return WDF_FUNCTION(WdfIoQueueCreate, PFN_WDFIOQUEUECREATE)(g_globals, device, &queue, 0, &handle);
}

// --- the plug and play driver ---------------------------------------------------------------------------------------

static void note_event(const LONG event)
{
    g_events = (g_events << 4) | event;
}

// What the plug and play manager knows of the device, and the device's own place in the registry.
static void check_device(const WDFDEVICE device)
{
    const PVOID physical_device = WDF_FUNCTION(WdfDeviceWdmGetPhysicalDevice, PFN_WDFDEVICEWDMGETPHYSICALDEVICE)(
        g_globals, device
    );

    WCHAR enumerator[16] = {0};
    ULONG length = 0;

    // DevicePropertyEnumeratorName
    if (NT_SUCCESS(IoGetDeviceProperty(physical_device, 15, sizeof(enumerator), enumerator, &length))
        && length == 5 * sizeof(WCHAR) && enumerator[0] == L'R' && enumerator[1] == L'O' && enumerator[2] == L'O'
        && enumerator[3] == L'T' && enumerator[4] == 0)
    {
        g_device_checks |= 1;
    }

    HANDLE key = 0;

    // PLUGPLAY_REGKEY_DEVICE, KEY_ALL_ACCESS
    if (!NT_SUCCESS(IoOpenDeviceRegistryKey(physical_device, 1, 0xF003F, &key)))
    {
        return;
    }

    g_device_checks |= 2;

    static WCHAR value_name_buffer[] = L"Starts";
    UNICODE_STRING value_name = {sizeof(value_name_buffer) - 2, sizeof(value_name_buffer), value_name_buffer};
    ULONG starts = 0x5347;

    // KEY_VALUE_PARTIAL_INFORMATION: TitleIndex, Type, DataLength, Data
    struct
    {
        ULONG TitleIndex;
        ULONG Type;
        ULONG DataLength;
        ULONG Data;
    } stored = {0};

    // REG_DWORD, KeyValuePartialInformation
    if (NT_SUCCESS(ZwSetValueKey(key, &value_name, 0, 4, &starts, sizeof(starts)))
        && NT_SUCCESS(ZwQueryValueKey(key, &value_name, 2, &stored, sizeof(stored), &length)) && stored.Type == 4
        && stored.DataLength == sizeof(ULONG) && stored.Data == 0x5347)
    {
        g_device_checks |= 4;
    }

    ZwClose(key);
}

static NTSTATUS evt_prepare_hardware(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    (void)raw;
    (void)translated;
    note_event(1);
    check_device(device);

    return STATUS_SUCCESS;
}

static NTSTATUS evt_d0_entry(WDFDEVICE device, ULONG previous_state)
{
    (void)device;
    g_previous_state = (LONG)previous_state;
    note_event(2);

    return STATUS_SUCCESS;
}

static NTSTATUS evt_self_managed_io_init(WDFDEVICE device)
{
    (void)device;
    note_event(3);

    return STATUS_SUCCESS;
}

static NTSTATUS evt_d0_exit(WDFDEVICE device, ULONG target_state)
{
    (void)device;
    (void)target_state;
    note_event(4);

    return STATUS_SUCCESS;
}

static NTSTATUS evt_release_hardware(WDFDEVICE device, WDFCMRESLIST translated)
{
    (void)device;
    (void)translated;
    note_event(5);

    return STATUS_SUCCESS;
}

// The system has a device for the driver. The driver makes its own on top of it; the framework starts it later.
static NTSTATUS evt_device_add(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    (void)driver;

    WDF_PNPPOWER_EVENT_CALLBACKS callbacks = {0};
    callbacks.Size = sizeof(callbacks);
    callbacks.EvtDevicePrepareHardware = evt_prepare_hardware;
    callbacks.EvtDeviceReleaseHardware = evt_release_hardware;
    callbacks.EvtDeviceD0Entry = evt_d0_entry;
    callbacks.EvtDeviceD0Exit = evt_d0_exit;
    callbacks.EvtDeviceSelfManagedIoInit = evt_self_managed_io_init;

    WDF_FUNCTION(WdfDeviceInitSetPnpPowerEventCallbacks, PFN_WDFDEVICEINITSETPNPPOWEREVENTCALLBACKS)(
        g_globals, init, &callbacks
    );

    set_file_callbacks(init);

    // The framework frees the initialization structure itself when this routine fails.
    NTSTATUS status = WDF_FUNCTION(WdfDeviceCreate, PFN_WDFDEVICECREATE)(g_globals, &init, 0, &g_device);

    if (NT_SUCCESS(status))
    {
        status = WDF_FUNCTION(WdfDeviceCreateDeviceInterface, PFN_WDFDEVICECREATEDEVICEINTERFACE)(
            g_globals, g_device, &g_interface, 0
        );
    }

    if (NT_SUCCESS(status))
    {
        status = create_queue(g_device);
    }

    DbgPrint("sogen kmdf test driver: device added with 0x%08X\n", (unsigned int)status);

    return status;
}

static void evt_pnp_driver_unload(WDFDRIVER driver)
{
    (void)driver;
    DbgPrint("sogen kmdf test driver: plug and play driver unloaded, events 0x%X\n", (unsigned int)g_events);
}

// --- the driver with a control device -------------------------------------------------------------------------------

static NTSTATUS create_device(const WDFDRIVER driver)
{
    PWDFDEVICE_INIT init = WDF_FUNCTION(WdfControlDeviceInitAllocate, PFN_WDFCONTROLDEVICEINITALLOCATE)(
        g_globals, driver, &g_sddl
    );

    if (!init)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS status = WDF_FUNCTION(WdfDeviceInitAssignName, PFN_WDFDEVICEINITASSIGNNAME)(
        g_globals, init, &g_device_name
    );

    if (NT_SUCCESS(status))
    {
        set_file_callbacks(init);
        status = WDF_FUNCTION(WdfDeviceCreate, PFN_WDFDEVICECREATE)(g_globals, &init, 0, &g_device);
    }

    if (!NT_SUCCESS(status))
    {
        // The framework keeps the initialization structure only when it has made the device from it.
        if (init)
        {
            WDF_FUNCTION(WdfDeviceInitFree, PFN_WDFDEVICEINITFREE)(g_globals, init);
        }

        return status;
    }

    status = WDF_FUNCTION(WdfDeviceCreateSymbolicLink, PFN_WDFDEVICECREATESYMBOLICLINK)(
        g_globals, g_device, &g_link_name
    );

    if (NT_SUCCESS(status))
    {
        status = create_queue(g_device);
    }

    if (!NT_SUCCESS(status))
    {
        WDF_FUNCTION(WdfObjectDelete, PFN_WDFOBJECTDELETE)(g_globals, g_device);
        g_device = 0;

        return status;
    }

    WDF_FUNCTION(WdfControlFinishInitializing, PFN_WDFCONTROLFINISHINITIALIZING)(g_globals, g_device);

    return STATUS_SUCCESS;
}

// What the framework's stub does around a driver's unload routine: the framework's own runs first, then the driver
// lets go of the framework.
static void stub_driver_unload(PDRIVER_OBJECT driver)
{
    if (g_framework_unload)
    {
        g_framework_unload(driver);
    }

    WdfVersionUnbind(&g_registry_path, &g_bind_info, g_globals);
}

// The entry point is the stub's: bind to the framework, then start the driver.
NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path)
{
    USHORT length = registry_path->Length;

    if (length > sizeof(g_registry_path_buffer) - sizeof(WCHAR))
    {
        length = sizeof(g_registry_path_buffer) - sizeof(WCHAR);
    }

    memcpy(g_registry_path_buffer, registry_path->Buffer, length);
    g_registry_path.Length = length;

    NTSTATUS status = WdfVersionBind(driver_object, &g_registry_path, &g_bind_info, &g_globals);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    // The service's name says which driver this is.
    const USHORT characters = length / sizeof(WCHAR);

    const BOOLEAN plug_and_play = characters >= 3 && g_registry_path_buffer[characters - 3] == L'P'
        && g_registry_path_buffer[characters - 2] == L'n' && g_registry_path_buffer[characters - 1] == L'p';

    WDF_DRIVER_CONFIG config = {0};
    config.Size = sizeof(config);
    config.EvtDriverUnload = plug_and_play ? evt_pnp_driver_unload : evt_driver_unload;
    config.EvtDriverDeviceAdd = plug_and_play ? evt_device_add : 0;
    config.DriverInitFlags = plug_and_play ? 0 : WdfDriverInitNonPnpDriver;

    WDFDRIVER driver = 0;

    status = WDF_FUNCTION(WdfDriverCreate, PFN_WDFDRIVERCREATE)(
        g_globals, driver_object, registry_path, 0, &config, &driver
    );

    if (NT_SUCCESS(status) && !plug_and_play)
    {
        status = create_device(driver);
    }

    DbgPrint("sogen kmdf test driver: started with 0x%08X\n", (unsigned int)status);

    if (!NT_SUCCESS(status))
    {
        WdfVersionUnbind(&g_registry_path, &g_bind_info, g_globals);
        return status;
    }

    if (driver_object->DriverUnload)
    {
        g_framework_unload = driver_object->DriverUnload;
        driver_object->DriverUnload = stub_driver_unload;
    }

    return STATUS_SUCCESS;
}
