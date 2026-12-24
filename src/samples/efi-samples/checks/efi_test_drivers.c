#include "efi_checks.h"

// The driver model: who has a protocol open, and drivers that are brought to the controllers they support. The program
// has a controller, which is a handle with a protocol of its own, and two drivers for it.

typedef struct
{
    EFI_STATUS(EFIAPI* GetDriver)(VOID* This, EFI_HANDLE* driver);
} BUS_OVERRIDE;

typedef struct
{
    EFI_STATUS(EFIAPI* GetDriver)(VOID* This, EFI_HANDLE controller, EFI_HANDLE* driver);

    VOID* GetDriverPath;
    VOID* DriverLoaded;
} PLATFORM_OVERRIDE;

typedef struct FAMILY_OVERRIDE FAMILY_OVERRIDE;

struct FAMILY_OVERRIDE
{
    UINT32(EFIAPI* GetVersion)(FAMILY_OVERRIDE* This);

    UINT32 Version;
};

#define ACCESS_DENIED   (EFI_ERROR_BIT | 15)
#define ALREADY_STARTED (EFI_ERROR_BIT | 20)
#define DEVICE_ERROR    (EFI_ERROR_BIT | 7)

static EFI_GUID g_bus_id = {0x3BC1B285, 0x8A15, 0x4A82, {0xAA, 0xBF, 0x4D, 0x7D, 0x13, 0xFB, 0x32, 0x65}};
static EFI_GUID g_platform_id = {0x6B30C738, 0xA391, 0x11D4, {0x9A, 0x3B, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static EFI_GUID g_family_id = {0xB1EE129E, 0xDA36, 0x4181, {0x91, 0xF8, 0x04, 0xA4, 0x92, 0x37, 0x66, 0xA7}};
static EFI_GUID g_device_id = {0x7B1D6A01, 0x1111, 0x4222, {0x83, 0x33, 1, 2, 3, 4, 5, 6}};
static EFI_GUID g_child_id = {0x7B1D6A02, 0x1111, 0x4222, {0x83, 0x33, 1, 2, 3, 4, 5, 6}};
static EFI_GUID g_other_id = {0x7B1D6A03, 0x1111, 0x4222, {0x83, 0x33, 1, 2, 3, 4, 5, 6}};

static OPEN g_open;
static CLOSE g_close;
static EFI_HANDLE g_child;
static BOOLEAN g_refuses;
static UINTN g_device;

// What the drivers were asked: S for Supported, B for a begin that Start is, E and c for a Stop of the controller and
// of a child, each with the number of the driver.
static CHAR16 g_story[64];
static UINTN g_length;

static VOID tell(CHAR16 what, const DRIVER_BINDING* who)
{
    if (g_length < 62)
    {
        g_story[g_length++] = what;
        g_story[g_length++] = (CHAR16)(L'0' + who->Version);
        g_story[g_length] = 0;
    }
}

static BOOLEAN story_is(const CHAR16* expected)
{
    UINTN i = 0;

    for (; expected[i] != 0 && expected[i] == g_story[i]; ++i)
    {
    }

    const BOOLEAN same = expected[i] == g_story[i];

    if (!same)
    {
        print(L"  the story is ");
        print(g_story);
        print(L"\r\n");
    }

    g_length = 0;
    g_story[0] = 0;

    return same;
}

// The driver of the device makes a child of it, which is what the other driver is for.
static EFI_STATUS EFIAPI bus_supported(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    VOID* device = NULL;

    tell(L'S', This);

    const EFI_STATUS status = g_open(
        controller, &g_device_id, &device, This->DriverBindingHandle, controller, BY_DRIVER
    );

    if (status == EFI_SUCCESS)
    {
        g_close(controller, &g_device_id, This->DriverBindingHandle, controller);
    }

    return status;
}

static EFI_STATUS EFIAPI bus_start(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    VOID* device = NULL;

    tell(L'B', This);

    const EFI_STATUS status = g_open(
        controller, &g_device_id, &device, This->DriverBindingHandle, controller, BY_DRIVER
    );

    if (status != EFI_SUCCESS)
    {
        return status;
    }

    g_child = NULL;
    g_system->BootServices->InstallProtocolInterface(&g_child, &g_child_id, 0, &g_child);

    return g_open(controller, &g_device_id, &device, This->DriverBindingHandle, g_child, BY_CHILD);
}

static EFI_STATUS EFIAPI bus_stop(DRIVER_BINDING* This, EFI_HANDLE controller, UINTN count, EFI_HANDLE* children)
{
    tell(count != 0 ? L'c' : L'E', This);

    if (g_refuses)
    {
        return DEVICE_ERROR;
    }

    if (count == 0)
    {
        return g_close(controller, &g_device_id, This->DriverBindingHandle, controller);
    }

    const EFI_STATUS closed = g_close(controller, &g_device_id, This->DriverBindingHandle, children[0]);

    return closed == EFI_SUCCESS && count == 1 && children[0] == g_child
        ? g_system->BootServices->UninstallProtocolInterface(children[0], &g_child_id, &g_child)
        : DEVICE_ERROR;
}

static EFI_STATUS EFIAPI child_supported(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    VOID* child = NULL;
    const EFI_STATUS status = g_open(controller, &g_child_id, &child, This->DriverBindingHandle, controller, BY_DRIVER);

    if (status == EFI_SUCCESS)
    {
        tell(L'S', This);
        g_close(controller, &g_child_id, This->DriverBindingHandle, controller);
    }

    return status;
}

static EFI_STATUS EFIAPI child_start(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    VOID* child = NULL;

    tell(L'B', This);

    return g_open(controller, &g_child_id, &child, This->DriverBindingHandle, controller, BY_DRIVER);
}

static EFI_STATUS EFIAPI child_stop(DRIVER_BINDING* This, EFI_HANDLE controller, UINTN count, EFI_HANDLE* children)
{
    (VOID) count;
    (VOID) children;
    tell(L'E', This);

    return g_close(controller, &g_child_id, This->DriverBindingHandle, controller);
}

static DRIVER_BINDING g_bus_driver = {bus_supported, bus_start, bus_stop, 1, NULL, NULL};
static DRIVER_BINDING g_child_driver = {child_supported, child_start, child_stop, 2, NULL, NULL};
static EFI_HANDLE g_named_driver;

static EFI_STATUS EFIAPI name_driver(VOID* This, EFI_HANDLE* driver)
{
    (VOID) This;

    if (*driver == NULL)
    {
        *driver = g_named_driver;
        return EFI_SUCCESS;
    }

    return EFI_NOT_FOUND;
}

static EFI_HANDLE g_platforms_driver;

static EFI_STATUS EFIAPI name_for_controller(VOID* This, EFI_HANDLE controller, EFI_HANDLE* driver)
{
    (VOID) This;

    if (controller != NULL && *driver == NULL)
    {
        *driver = g_platforms_driver;
        return EFI_SUCCESS;
    }

    return EFI_NOT_FOUND;
}

static UINT32 EFIAPI version_in_family(FAMILY_OVERRIDE* This)
{
    return This->Version;
}

// --[ Drivers that go another way
// ]-------------------------------------------------------------------------------------

#define LEFT_IN_START (EFI_ERROR_BIT | 0x123)

static EFI_HANDLE g_lone;
static UINTN g_lone_device;

static EFI_STATUS EFIAPI not_supported(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) This;
    (VOID) controller;
    (VOID) path;

    return EFI_UNSUPPORTED;
}

static EFI_STATUS EFIAPI
take_away_in_stop(DRIVER_BINDING* This, EFI_HANDLE controller, UINTN count, EFI_HANDLE* children)
{
    (VOID) count;
    (VOID) children;
    g_close(controller, &g_other_id, This->DriverBindingHandle, controller);

    return g_system->BootServices->UninstallProtocolInterface(controller, &g_other_id, &g_lone_device);
}

static EFI_STATUS EFIAPI supported(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) This;
    (VOID) path;

    return controller == g_lone ? EFI_SUCCESS : EFI_UNSUPPORTED;
}

static EFI_STATUS EFIAPI leave_in_start(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) path;

    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    boot->UninstallProtocolInterface(This->DriverBindingHandle, &g_binding_id, This);
    boot->UninstallProtocolInterface(controller, &g_other_id, &g_lone_device);

    return boot->Exit(This->ImageHandle, LEFT_IN_START, 0, NULL);
}

static VOID make_lone_controller(VOID)
{
    g_lone = NULL;
    g_system->BootServices->InstallProtocolInterface(&g_lone, &g_other_id, 0, &g_lone_device);
}

static VOID check_vanishing(EFI_HANDLE image)
{
    static DRIVER_BINDING driver = {not_supported, not_supported, take_away_in_stop, 1, NULL, NULL};
    static UINTN other;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    VOID* interface = NULL;

    boot->InstallProtocolInterface(&driver.DriverBindingHandle, &g_binding_id, 0, &driver);
    driver.ImageHandle = image;
    make_lone_controller();
    g_open(g_lone, &g_other_id, &interface, driver.DriverBindingHandle, g_lone, BY_DRIVER);

    const EFI_STATUS uninstalled = boot->UninstallProtocolInterface(g_lone, &g_other_id, &g_lone_device);

    make_lone_controller();
    g_open(g_lone, &g_other_id, &interface, driver.DriverBindingHandle, g_lone, BY_DRIVER);

    const EFI_STATUS reinstalled = ((REINSTALL)boot->ReinstallProtocolInterface)(
        g_lone, &g_other_id, &g_lone_device, &other
    );

    const EFI_STATUS still = boot->HandleProtocol(g_lone, &g_other_id, &interface);

    boot->UninstallProtocolInterface(driver.DriverBindingHandle, &g_binding_id, &driver);

    check(
        uninstalled == EFI_NOT_FOUND && reinstalled == EFI_NOT_FOUND && still == EFI_INVALID_PARAMETER,
        L"a protocol that its driver takes away itself when it is stopped is not found anymore"
    );
}

static VOID be_an_image_that_leaves(EFI_HANDLE image)
{
    static DRIVER_BINDING driver = {supported, leave_in_start, NULL, 1, NULL, NULL};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    driver.ImageHandle = image;
    boot->InstallProtocolInterface(&driver.DriverBindingHandle, &g_binding_id, 0, &driver);
    make_lone_controller();

    EFI_HANDLE wanted[] = {driver.DriverBindingHandle, NULL};
    ((CONNECT)boot->ConnectController)(g_lone, wanted, NULL, FALSE);
}

// A driver that asks for a protocol nobody has asked for before while it lets go of its controller.
static EFI_STATUS EFIAPI ask_in_stop(DRIVER_BINDING* This, EFI_HANDLE controller, UINTN count, EFI_HANDLE* children)
{
    (VOID) count;
    (VOID) children;

    VOID* found = NULL;
    g_system->BootServices->HandleProtocol(controller, &g_child_id, &found);

    return g_close(controller, &g_other_id, This->DriverBindingHandle, controller);
}

static VOID check_letting_go(DRIVER_BINDING* driver, EFI_HANDLE image)
{
    enum
    {
        SERVICES = 4,
    };

    static UINTN other;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    VOID* interface = NULL;
    BOOLEAN gone = TRUE;

    driver->Stop = ask_in_stop;

    for (UINTN service = 0; service < SERVICES; ++service)
    {
        make_lone_controller();
        boot->InstallProtocolInterface(&g_lone, &g_child_id, 0, &g_child);
        g_open(g_lone, &g_other_id, &interface, driver->DriverBindingHandle, g_lone, BY_DRIVER);

        switch (service)
        {
        case 0:
            gone &= boot->UninstallProtocolInterface(g_lone, &g_other_id, &g_lone_device) == EFI_SUCCESS;
            break;

        case 1:
            gone &= boot->UninstallMultipleProtocolInterfaces(g_lone, &g_other_id, &g_lone_device, NULL) == EFI_SUCCESS;
            break;

        case 2:
            gone &= ((REINSTALL)boot->ReinstallProtocolInterface)(g_lone, &g_other_id, &g_lone_device, &other)
                == EFI_SUCCESS;

            boot->UninstallProtocolInterface(g_lone, &g_other_id, &other);
            break;

        default:
            gone &= g_open(g_lone, &g_other_id, &interface, image, NULL, EXCLUSIVE) == EFI_SUCCESS;
            g_close(g_lone, &g_other_id, image, NULL);
            boot->UninstallProtocolInterface(g_lone, &g_other_id, &g_lone_device);
        }

        boot->UninstallProtocolInterface(g_lone, &g_child_id, &g_child);
    }

    check(gone, L"a driver lets go whatever else it asks for on the way");

    driver->Stop = take_away_in_stop;
    make_lone_controller();
    boot->InstallProtocolInterface(&g_lone, &g_child_id, 0, &g_child);
    g_open(g_lone, &g_other_id, &interface, driver->DriverBindingHandle, g_lone, BY_DRIVER);

    const EFI_STATUS alone = g_open(g_lone, &g_other_id, &interface, image, NULL, EXCLUSIVE);
    const BOOLEAN nothing = interface == NULL;

    boot->InstallProtocolInterface(&g_lone, &g_other_id, 0, &g_lone_device);

    const EFI_STATUS managed = g_open(g_lone, &g_other_id, &interface, driver->DriverBindingHandle, g_lone, BY_DRIVER);

    check(
        alone == EFI_UNSUPPORTED && nothing && managed == EFI_SUCCESS,
        L"nobody has a protocol open alone that its driver takes away when it is stopped"
    );

    boot->UninstallProtocolInterface(g_lone, &g_other_id, &g_lone_device);
    boot->UninstallProtocolInterface(g_lone, &g_child_id, &g_child);
}

static UINTN g_asked;

static EFI_STATUS EFIAPI count_asking(DRIVER_BINDING* This, EFI_HANDLE controller, const UINT8* path)
{
    (VOID) This;
    (VOID) controller;
    (VOID) path;

    ++g_asked;

    return EFI_UNSUPPORTED;
}

static VOID check_circle(DRIVER_BINDING* driver)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    VOID* interface = NULL;

    driver->Supported = count_asking;
    make_lone_controller();

    const EFI_HANDLE first = g_lone;

    make_lone_controller();

    const EFI_HANDLE second = g_lone;
    g_open(first, &g_other_id, &interface, driver->DriverBindingHandle, second, BY_CHILD);
    g_open(second, &g_other_id, &interface, driver->DriverBindingHandle, first, BY_CHILD);

    const EFI_STATUS status = ((CONNECT)boot->ConnectController)(first, NULL, NULL, TRUE);

    check(
        status == EFI_NOT_FOUND && g_asked == 2,
        L"two controllers that are each the other's child are connected once each"
    );

    g_close(first, &g_other_id, driver->DriverBindingHandle, second);
    g_close(second, &g_other_id, driver->DriverBindingHandle, first);
    boot->UninstallProtocolInterface(first, &g_other_id, &g_lone_device);
    boot->UninstallProtocolInterface(second, &g_other_id, &g_lone_device);
}

static VOID check_ways(EFI_HANDLE image)
{
    static DRIVER_BINDING driver = {not_supported, not_supported, NULL, 1, NULL, NULL};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;

    boot->InstallProtocolInterface(&driver.DriverBindingHandle, &g_binding_id, 0, &driver);
    driver.ImageHandle = image;
    check_letting_go(&driver, image);
    check_circle(&driver);
    boot->UninstallProtocolInterface(driver.DriverBindingHandle, &g_binding_id, &driver);
}

static VOID check_opens(EFI_HANDLE image, EFI_HANDLE controller, EFI_HANDLE other)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const INFORMATION information = (INFORMATION)boot->OpenProtocolInformation;
    VOID* interface = NULL;
    const EFI_STATUS first = g_open(controller, &g_device_id, &interface, image, controller, BY_DRIVER);
    const BOOLEAN handed_out = interface == &g_device;
    const EFI_STATUS again = g_open(controller, &g_device_id, &interface, image, controller, BY_DRIVER);

    interface = &interface;

    const EFI_STATUS stranger = g_open(controller, &g_device_id, &interface, other, controller, BY_DRIVER);
    const BOOLEAN untouched = interface == &interface;

    check(
        first == EFI_SUCCESS && handed_out && again == ALREADY_STARTED && stranger == ACCESS_DENIED && untouched,
        L"one driver at a time manages a controller"
    );

    check(
        g_open(controller, &g_device_id, &interface, image, controller, 0x77) == EFI_INVALID_PARAMETER
            && g_open(controller, &g_device_id, &interface, NULL, controller, BY_DRIVER) == EFI_INVALID_PARAMETER
            && g_open(controller, &g_device_id, &interface, image, controller, BY_CHILD) == EFI_INVALID_PARAMETER
            && g_open(controller, &g_child_id, NULL, image, NULL, BY_TEST) == EFI_UNSUPPORTED,
        L"an open says who it is for, and in a way there is"
    );

    g_open(controller, &g_device_id, &interface, image, NULL, BY_GET);
    g_open(controller, &g_device_id, &interface, image, NULL, BY_GET);

    OPEN_ENTRY* entries = NULL;
    UINTN count = 0;
    const EFI_STATUS told = information(controller, &g_device_id, &entries, &count);

    check(
        told == EFI_SUCCESS && count == 2 && entries[0].Agent == image && entries[0].Controller == controller
            && entries[0].Attributes == BY_DRIVER && entries[0].Count == 1 && entries[1].Attributes == BY_GET
            && entries[1].Count == 2 && entries[1].Controller == NULL && boot->FreePool(entries) == EFI_SUCCESS,
        L"the firmware tells who has a protocol open, and how often"
    );

    check(
        g_close(controller, &g_device_id, other, controller) == EFI_NOT_FOUND
            && g_close(controller, &g_device_id, &count, controller) == EFI_INVALID_PARAMETER
            && g_close(controller, &g_device_id, image, controller) == EFI_SUCCESS
            && g_close(controller, &g_device_id, image, controller) == EFI_NOT_FOUND
            && g_close(controller, &g_device_id, image, NULL) == EFI_SUCCESS,
        L"what was opened is closed once, by whoever opened it"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    g_open = (OPEN)boot->OpenProtocol;
    g_close = (CLOSE)boot->CloseProtocol;

    if (loaded->LoadOptionsSize != 0 && loaded->LoadOptions == NULL)
    {
        be_an_image_that_leaves(image);
        return;
    }

    if (loaded->LoadOptionsSize != 0)
    {
        // As a child: leaves a new controller behind.
        EFI_HANDLE made = NULL;
        boot->InstallProtocolInterface(&made, &g_device_id, 0, loaded->LoadOptions);
        boot->Exit(image, EFI_SUCCESS, 0, NULL);
    }

    const CONNECT connect = (CONNECT)boot->ConnectController;
    const DISCONNECT disconnect = (DISCONNECT)boot->DisconnectController;
    EFI_HANDLE controller = NULL;
    EFI_HANDLE bus_driver = NULL;
    EFI_HANDLE child_driver = NULL;

    boot->InstallProtocolInterface(&controller, &g_device_id, 0, &g_device);
    check_opens(image, controller, loaded->DeviceHandle);

    check(
        connect(controller, NULL, NULL, TRUE) == EFI_NOT_FOUND
            && connect(&g_story, NULL, NULL, TRUE) == EFI_INVALID_PARAMETER,
        L"nothing is connected where there is no driver"
    );

    check_ways(image);

    boot->InstallProtocolInterface(&bus_driver, &g_binding_id, 0, &g_bus_driver);
    boot->InstallProtocolInterface(&child_driver, &g_binding_id, 0, &g_child_driver);
    g_bus_driver.DriverBindingHandle = bus_driver;
    g_bus_driver.ImageHandle = image;
    g_child_driver.DriverBindingHandle = child_driver;
    g_child_driver.ImageHandle = child_driver;

    const EFI_STATUS alone = connect(controller, NULL, NULL, FALSE);

    check(
        alone == EFI_SUCCESS && story_is(L"S1B1") && g_child != NULL,
        L"a driver that supports the controller is started on it"
    );

    const EFI_STATUS all = connect(controller, NULL, NULL, TRUE);
    check(all == EFI_NOT_FOUND && story_is(L"S1S2B2S1"), L"and the children it made get theirs, if that is asked for");

    static const UINT8 end[] = {0x7F, 0xFF, 4, 0};

    check(
        connect(controller, NULL, end, FALSE) == EFI_SUCCESS && story_is(L"S1"),
        L"with nothing left of the path, that is no failure"
    );

    VOID* interface = NULL;
    const EFI_STATUS exclusive = g_open(controller, &g_device_id, &interface, image, NULL, EXCLUSIVE);
    const EFI_STATUS second = g_open(controller, &g_device_id, &interface, loaded->DeviceHandle, NULL, EXCLUSIVE);

    check(
        exclusive == EFI_SUCCESS && interface == &g_device && second == ACCESS_DENIED && story_is(L"c1E2E1"),
        L"who wants a protocol alone has its driver stopped"
    );

    const EFI_STATUS shut_out = connect(controller, NULL, NULL, FALSE);

    g_close(controller, &g_device_id, image, NULL);
    check(shut_out == EFI_NOT_FOUND && story_is(L"S1"), L"and no driver gets it meanwhile");

    // Both drivers are for the controller now. By its version the second is asked first; the bus names the first.
    static BUS_OVERRIDE bus = {name_driver};

    g_child_driver.Supported = bus_supported;
    g_child_driver.Start = bus_start;
    g_child_driver.Stop = bus_stop;

    connect(controller, NULL, NULL, FALSE);
    disconnect(controller, NULL, NULL);
    check(story_is(L"S2B2S1c2E2"), L"the driver with the highest version is asked first");

    g_named_driver = image;
    boot->InstallProtocolInterface(&controller, &g_bus_id, 0, &bus);
    connect(controller, NULL, NULL, FALSE);
    disconnect(controller, NULL, NULL);

    const BOOLEAN by_bus = story_is(L"S1B1S2c1E1");
    EFI_HANDLE wanted[] = {child_driver, NULL};

    connect(controller, wanted, NULL, FALSE);
    disconnect(controller, child_driver, NULL);
    check(by_bus && story_is(L"S2B2S1c2E2"), L"unless the bus or the caller names another");

    // In front of the bus comes the driver whose family has the highest version, and in front of that the platform's.
    static FAMILY_OVERRIDE of_bus_driver = {version_in_family, 5};
    static FAMILY_OVERRIDE of_child_driver = {version_in_family, 0x80000000U};
    static PLATFORM_OVERRIDE platform = {name_for_controller, NULL, NULL};

    boot->InstallProtocolInterface(&bus_driver, &g_family_id, 0, &of_bus_driver);
    boot->InstallProtocolInterface(&child_driver, &g_family_id, 0, &of_child_driver);
    connect(controller, NULL, NULL, FALSE);
    disconnect(controller, NULL, NULL);

    const BOOLEAN by_family = story_is(L"S2B2S1c2E2");
    EFI_HANDLE maker_of_choice = NULL;

    g_platforms_driver = image;
    boot->InstallProtocolInterface(&maker_of_choice, &g_platform_id, 0, &platform);
    connect(controller, NULL, NULL, FALSE);
    disconnect(controller, NULL, NULL);

    check(
        by_family && story_is(L"S1B1S2c1E1"), L"a family of drivers goes before the bus, and the platform before both"
    );

    boot->UninstallProtocolInterface(maker_of_choice, &g_platform_id, &platform);
    boot->UninstallProtocolInterface(bus_driver, &g_family_id, &of_bus_driver);
    boot->UninstallProtocolInterface(child_driver, &g_family_id, &of_child_driver);
    boot->UninstallProtocolInterface(controller, &g_bus_id, &bus);

    g_child_driver.Supported = child_supported;
    g_child_driver.Start = child_start;
    g_child_driver.Stop = child_stop;

    connect(controller, NULL, NULL, FALSE);
    story_is(L"S1B1");

    const EFI_STATUS no_child = disconnect(controller, NULL, controller);
    const EFI_STATUS off = disconnect(controller, NULL, g_child);
    const EFI_STATUS off_already = disconnect(controller, NULL, NULL);
    const EFI_STATUS not_its = disconnect(controller, bus_driver, NULL);

    check(
        no_child == EFI_NOT_FOUND && off == EFI_SUCCESS && off_already == EFI_SUCCESS && not_its == EFI_SUCCESS
            && story_is(L"c1E1"),
        L"a driver is stopped with its last child, and once, and one that is not there is no failure"
    );

    connect(controller, NULL, NULL, FALSE);
    story_is(L"S1B1");

    static UINTN replacement;

    const EFI_STATUS replaced = ((REINSTALL)boot->ReinstallProtocolInterface)(
        controller, &g_device_id, &g_device, &replacement
    );

    check(
        replaced == EFI_SUCCESS && story_is(L"c1E1S1B1S2B2S1"),
        L"a protocol that is replaced has its drivers stopped and started again"
    );

    g_refuses = TRUE;

    check(
        disconnect(controller, NULL, NULL) == DEVICE_ERROR,
        L"a driver that cannot stop its controller is a failure of the device"
    );

    const EFI_STATUS kept = boot->UninstallProtocolInterface(controller, &g_device_id, &replacement);

    const BOOLEAN still_there = boot->HandleProtocol(controller, &g_device_id, &interface) == EFI_SUCCESS
        && interface == &replacement;

    static UINTN second_device;
    boot->InstallProtocolInterface(&controller, &g_other_id, 0, &second_device);

    const EFI_STATUS both_kept = boot->UninstallMultipleProtocolInterfaces(
        controller, &g_other_id, &second_device, &g_device_id, &replacement, NULL
    );

    const EFI_STATUS none_gone = boot->UninstallProtocolInterface(controller, &g_other_id, &second_device);

    g_refuses = FALSE;
    g_length = 0;

    const EFI_STATUS gone = boot->UninstallProtocolInterface(controller, &g_device_id, &replacement);

    check(
        kept == ACCESS_DENIED && still_there && gone == EFI_SUCCESS && story_is(L"c1E2E1")
            && boot->HandleProtocol(controller, &g_device_id, &interface) == EFI_INVALID_PARAMETER,
        L"a protocol in use goes only if its driver lets go of it"
    );

    check(
        both_kept == EFI_INVALID_PARAMETER && none_gone == EFI_SUCCESS,
        L"of several that are to go together none goes then, and the status is one for whatever is in the way"
    );

    check_vanishing(image);

    const EFI_STATUS left = boot->StartImage(load_again(image, NULL, 1), NULL, NULL);
    check(left == LEFT_IN_START, L"an image can leave while the firmware is in its driver");

    // Long enough for a machine to be saved that is not in the middle of anything.
    for (volatile UINTN i = 0; i < 1500; ++i)
    {
    }

    const EFI_STATUS ran = boot->StartImage(load_again(image, &g_device, 1), NULL, NULL);

    check(
        ran == EFI_SUCCESS && story_is(L"S1B1S2B2S1"),
        L"the controllers an image leaves behind are connected when it is over"
    );
}
