#include "efi_checks.h"

// The network as a program has it above the card's driver: datagrams (UEFI 2.10, 30.1), connections (28.1), names
// (29.3), pages of the web (29.6) and the settings of the address (28.5). The files behind the pages are those the test
// puts beside the program.

enum
{
    EVENT_NOTIFY = 0x200,
    LEVEL_CALLBACK = 8,
    NAME_PORT = 53,
    WEB_PORT = 80,
    BIG = 200000,
    TCP_CLOSED = 0,
    TCP_LISTEN = 1,
    TCP_ESTABLISHED = 4,
    TCP_CLOSE_WAIT = 9,
    WEB_OK = 3,
    WEB_NOT_FOUND = 21,
    GET = 0,
    HEAD = 5,
    INTERFACE = 0,
    POLICY = 1,
    MANUAL_ADDRESS = 2,
    GATEWAY = 3,
    NAME_SERVER = 4,
};

#define EFI_NO_MAPPING         (EFI_ERROR_BIT | 17)
#define EFI_HTTP_ERROR         (EFI_ERROR_BIT | 35)
#define EFI_PORT_UNREACHABLE   (EFI_ERROR_BIT | 103)
#define EFI_CONNECTION_FIN     (EFI_ERROR_BIT | 104)
#define EFI_CONNECTION_REFUSED (EFI_ERROR_BIT | 106)

typedef struct
{
    UINT8 Bytes[4];
} IP4;

typedef struct BINDING BINDING;

struct BINDING
{
    EFI_STATUS(EFIAPI* CreateChild)(BINDING* This, EFI_HANDLE* child);
    EFI_STATUS(EFIAPI* DestroyChild)(BINDING* This, EFI_HANDLE child);
};

typedef struct
{
    EFI_EVENT Event;
    EFI_STATUS Status;
    VOID* Packet;
    VOID* More;
} TOKEN;

typedef struct
{
    UINT32 Length;
    VOID* Buffer;
} FRAGMENT;

typedef struct
{
    UINT8 IsStarted;
    UINT32 MaxPacketSize;
    UINT8 ConfigData[28];
    BOOLEAN IsConfigured;
    UINT32 GroupCount;
    IP4* GroupTable;
    UINT32 RouteCount;
    IP4* RouteTable;
    UINT32 IcmpTypeCount;
    VOID* IcmpTypeList;
} IP_MODE;

typedef struct
{
    BOOLEAN AcceptBroadcast;
    BOOLEAN AcceptPromiscuous;
    BOOLEAN AcceptAnyPort;

    BOOLEAN AllowDuplicatePort;
    UINT8 TypeOfService;
    UINT8 TimeToLive;
    BOOLEAN DoNotFragment;
    UINT32 ReceiveTimeout;
    UINT32 TransmitTimeout;
    BOOLEAN UseDefaultAddress;
    IP4 StationAddress;
    IP4 SubnetMask;
    UINT16 StationPort;
    IP4 RemoteAddress;
    UINT16 RemotePort;
} UDP_CONFIG;

typedef struct
{
    IP4 Source;
    UINT16 SourcePort;
    IP4 Destination;
    UINT16 DestinationPort;
} UDP_SESSION;

typedef struct
{
    UDP_SESSION* Session;
    IP4* Gateway;
    UINT32 DataLength;
    UINT32 FragmentCount;
    FRAGMENT Fragments[2];
} UDP_SENDS;

typedef struct
{
    UINT8 Time[16];
    EFI_EVENT Recycle;
    UDP_SESSION Session;
    UINT32 DataLength;
    UINT32 FragmentCount;
    FRAGMENT Fragments[1];
} UDP_TAKES;

typedef struct UDP UDP;

struct UDP
{
    EFI_STATUS(EFIAPI* GetModeData)(UDP* This, UDP_CONFIG* config, IP_MODE* ip, VOID* managed, VOID* card);
    EFI_STATUS(EFIAPI* Configure)(UDP* This, UDP_CONFIG* config);
    EFI_STATUS(EFIAPI* Groups)(UDP* This, BOOLEAN join, IP4* group);
    EFI_STATUS(EFIAPI* Routes)(UDP* This, BOOLEAN deletes, IP4* subnet, IP4* mask, IP4* gateway);
    EFI_STATUS(EFIAPI* Transmit)(UDP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Receive)(UDP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Cancel)(UDP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Poll)(UDP* This);
};

typedef struct
{
    UINT8 TypeOfService;
    UINT8 TimeToLive;
    BOOLEAN UseDefaultAddress;
    IP4 StationAddress;
    IP4 SubnetMask;
    UINT16 StationPort;
    IP4 RemoteAddress;
    UINT16 RemotePort;
    BOOLEAN ActiveFlag;
    VOID* ControlOption;
} TCP_CONFIG;

typedef struct
{
    BOOLEAN Push;
    BOOLEAN Urgent;
    UINT32 DataLength;
    UINT32 FragmentCount;
    FRAGMENT Fragments[2];
} TCP_DATA;

typedef struct TCP TCP;

struct TCP
{
    EFI_STATUS(EFIAPI* GetModeData)(
        TCP* This,
        UINT32* state,
        TCP_CONFIG* config,
        IP_MODE* ip,
        VOID* managed,
        VOID* card
    );

    EFI_STATUS(EFIAPI* Configure)(TCP* This, TCP_CONFIG* config);
    EFI_STATUS(EFIAPI* Routes)(TCP* This, BOOLEAN deletes, IP4* subnet, IP4* mask, IP4* gateway);
    EFI_STATUS(EFIAPI* Connect)(TCP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Accept)(TCP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Transmit)(TCP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Receive)(TCP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Close)(TCP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Cancel)(TCP* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Poll)(TCP* This);
};

typedef struct
{
    UINTN ServerCount;
    IP4* Servers;
    BOOLEAN UseDefaultSetting;
    BOOLEAN EnableDnsCache;
    UINT8 Protocol;
    IP4 StationIp;
    IP4 SubnetMask;
    UINT16 LocalPort;
    UINT32 RetryCount;
    UINT32 RetryInterval;
} DNS_CONFIG;

typedef struct
{
    DNS_CONFIG Config;
    UINT32 ServerCount;
    IP4* Servers;
    UINT32 CacheCount;
    VOID* Cache;
} DNS_MODE;

typedef struct
{
    UINT32 Count;
    IP4* List;
} DNS_ADDRESSES;

typedef struct
{
    EFI_EVENT Event;
    EFI_STATUS Status;
    UINT32 RetryCount;
    UINT32 RetryInterval;
    DNS_ADDRESSES* Answer;
} DNS_TOKEN;

typedef struct DNS DNS;

struct DNS
{
    EFI_STATUS(EFIAPI* GetModeData)(DNS* This, DNS_MODE* mode);
    EFI_STATUS(EFIAPI* Configure)(DNS* This, DNS_CONFIG* config);
    EFI_STATUS(EFIAPI* HostNameToIp)(DNS* This, CHAR16* name, DNS_TOKEN* token);

    VOID* IpToHostName;
    VOID* GeneralLookUp;
    VOID* UpdateDnsCache;

    EFI_STATUS(EFIAPI* Poll)(DNS* This);
    EFI_STATUS(EFIAPI* Cancel)(DNS* This, DNS_TOKEN* token);
};

typedef struct
{
    BOOLEAN UseDefaultAddress;
    IP4 LocalAddress;
    IP4 LocalSubnet;
    UINT16 LocalPort;
} WEB_ACCESS;

typedef struct
{
    UINT32 Version;
    UINT32 TimeOut;
    BOOLEAN IsIpv6;
    WEB_ACCESS* Access;
} WEB_CONFIG;

typedef struct
{
    UINT32 Method;
    CHAR16* Url;
} WEB_REQUEST;

typedef struct
{
    char* Name;
    char* Value;
} WEB_HEADER;

typedef struct
{
    VOID* Data;
    UINTN HeaderCount;
    WEB_HEADER* Headers;
    UINTN BodyLength;
    VOID* Body;
} WEB_MESSAGE;

typedef struct WEB WEB;

struct WEB
{
    EFI_STATUS(EFIAPI* GetModeData)(WEB* This, WEB_CONFIG* config);
    EFI_STATUS(EFIAPI* Configure)(WEB* This, WEB_CONFIG* config);
    EFI_STATUS(EFIAPI* Request)(WEB* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Cancel)(WEB* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Response)(WEB* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Poll)(WEB* This);
};

typedef struct SETTINGS SETTINGS;

struct SETTINGS
{
    EFI_STATUS(EFIAPI* SetData)(SETTINGS* This, UINT32 type, UINTN size, VOID* data);
    EFI_STATUS(EFIAPI* GetData)(SETTINGS* This, UINT32 type, UINTN* size, VOID* data);
    EFI_STATUS(EFIAPI* RegisterDataNotify)(SETTINGS* This, UINT32 type, EFI_EVENT event);
    EFI_STATUS(EFIAPI* UnregisterDataNotify)(SETTINGS* This, UINT32 type, EFI_EVENT event);
};

static EFI_GUID g_udp_binding_id = {0x83F01464, 0x99BD, 0x45E5, {0xB3, 0x83, 0xAF, 0x63, 0x05, 0xD8, 0xE9, 0xE6}};
static EFI_GUID g_udp_id = {0x3AD9DF29, 0x4501, 0x478D, {0xB1, 0xF8, 0x7F, 0x7F, 0xE7, 0x0E, 0x50, 0xF3}};
static EFI_GUID g_tcp_binding_id = {0x00720665, 0x67EB, 0x4A99, {0xBA, 0xF7, 0xD3, 0xC3, 0x3A, 0x1C, 0x7C, 0xC9}};
static EFI_GUID g_tcp_id = {0x65530BC7, 0xA359, 0x410F, {0xB0, 0x10, 0x5A, 0xAD, 0xC7, 0xEC, 0x2B, 0x62}};
static EFI_GUID g_dns_binding_id = {0xB625B186, 0xE063, 0x44F7, {0x89, 0x05, 0x6A, 0x74, 0xDC, 0x6F, 0x52, 0xB4}};
static EFI_GUID g_dns_id = {0xAE3D28CC, 0xE05B, 0x4FA1, {0xA0, 0x11, 0x7E, 0xB5, 0x5A, 0x3F, 0x14, 0x01}};
static EFI_GUID g_web_binding_id = {0xBDC8E6AF, 0xD9BC, 0x4379, {0xA7, 0x2A, 0xE0, 0xC4, 0xE7, 0x5D, 0xAE, 0x1C}};
static EFI_GUID g_web_id = {0x7A59B29B, 0x910B, 0x4171, {0x82, 0x42, 0xA8, 0x5A, 0x0D, 0xF2, 0x5B, 0x5B}};
static EFI_GUID g_settings_id = {0x5B446ED1, 0xE30B, 0x4FAA, {0x87, 0x1A, 0x36, 0x54, 0xEC, 0xA3, 0x60, 0x80}};

static const IP4 g_own = {{10, 0, 2, 15}};
static const IP4 g_mask = {{255, 255, 255, 0}};
static const IP4 g_router = {{10, 0, 2, 2}};
static const IP4 g_name_server = {{10, 0, 2, 3}};

static UINT8 g_body[BIG + 0x1000];
static volatile UINTN g_told;

static BOOLEAN same(const VOID* a, const VOID* b, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        if (((const UINT8*)a)[i] != ((const UINT8*)b)[i])
        {
            return FALSE;
        }
    }

    return TRUE;
}

static UINTN length_of(const char* text)
{
    UINTN length = 0;

    while (text[length] != 0)
    {
        ++length;
    }

    return length;
}

static VOID EFIAPI count_it(EFI_EVENT event, VOID* context)
{
    (VOID) event;
    (VOID) context;
    ++g_told;
}

static EFI_EVENT new_event(VOID)
{
    EFI_EVENT event = NULL;
    g_system->BootServices->CreateEvent(0, 0, NULL, NULL, &event);

    return event;
}

// Waits as a program does that has nothing else to do.
static EFI_STATUS outcome(TOKEN* token)
{
    UINTN index = 0;
    g_system->BootServices->WaitForEvent(1, &token->Event, &index);

    return token->Status;
}

static VOID* find(EFI_GUID* id)
{
    VOID* found = NULL;
    return g_system->BootServices->LocateProtocol(id, NULL, &found) == EFI_SUCCESS ? found : NULL;
}

static VOID* child_of(EFI_GUID* binding_id, EFI_GUID* id, EFI_HANDLE* handle)
{
    BINDING* binding = (BINDING*)find(binding_id);
    VOID* protocol = NULL;

    *handle = NULL;

    if (binding != NULL && binding->CreateChild(binding, handle) == EFI_SUCCESS)
    {
        g_system->BootServices->HandleProtocol(*handle, id, &protocol);
    }

    return protocol;
}

static BOOLEAN destroy(EFI_GUID* binding_id, EFI_GUID* id, EFI_HANDLE handle)
{
    BINDING* binding = (BINDING*)find(binding_id);
    VOID* protocol = NULL;

    return binding->DestroyChild(binding, handle) == EFI_SUCCESS
        && g_system->BootServices->HandleProtocol(handle, id, &protocol) != EFI_SUCCESS;
}

static VOID check_bindings(VOID)
{
    BINDING* binding = (BINDING*)find(&g_udp_binding_id);

    check(
        binding != NULL && find(&g_tcp_binding_id) != NULL && find(&g_dns_binding_id) != NULL
            && find(&g_web_binding_id) != NULL && find(&g_settings_id) != NULL,
        L"the card has what makes children for datagrams, connections, names and pages"
    );

    EFI_HANDLE first = NULL;
    EFI_HANDLE second = NULL;

    const BOOLEAN made = child_of(&g_udp_binding_id, &g_udp_id, &first) != NULL
        && child_of(&g_udp_binding_id, &g_udp_id, &second) != NULL;

    check(made && first != second, L"each child is a handle of its own with the protocol");

    check(
        binding->CreateChild(binding, NULL) == EFI_INVALID_PARAMETER
            && binding->DestroyChild(binding, NULL) == EFI_INVALID_PARAMETER,
        L"without a handle there is no child"
    );

    EFI_HANDLE added = first;
    TCP* tcp = NULL;
    BINDING* connections = (BINDING*)find(&g_tcp_binding_id);

    check(
        connections->DestroyChild(connections, first) == EFI_UNSUPPORTED
            && connections->CreateChild(connections, &added) == EFI_SUCCESS && added == first
            && g_system->BootServices->HandleProtocol(first, &g_tcp_id, (VOID**)&tcp) == EFI_SUCCESS,
        L"a handle can be the child of two of them"
    );

    check(
        connections->DestroyChild(connections, first) == EFI_SUCCESS && destroy(&g_udp_binding_id, &g_udp_id, first)
            && destroy(&g_udp_binding_id, &g_udp_id, second),
        L"and a child goes with its protocol"
    );
}

static VOID check_first_address(VOID)
{
    EFI_HANDLE handle = NULL;
    UDP* udp = (UDP*)child_of(&g_udp_binding_id, &g_udp_id, &handle);
    UDP_CONFIG config = {.TimeToLive = 64, .UseDefaultAddress = TRUE};
    UDP_CONFIG told;
    TOKEN token = {.Event = new_event()};

    check(
        udp->GetModeData(udp, &told, NULL, NULL, NULL) == EFI_NOT_STARTED
            && udp->Receive(udp, &token) == EFI_NOT_STARTED,
        L"a child that is not configured does nothing"
    );

    IP_MODE mode;
    const EFI_STATUS status = udp->Configure(udp, &config);

    udp->GetModeData(udp, NULL, &mode, NULL, NULL);

    const BOOLEAN had_none = !mode.IsConfigured;

    for (UINTN i = 0; i < 1000000 && !mode.IsConfigured; ++i)
    {
        udp->GetModeData(udp, NULL, &mode, NULL, NULL);
    }

    check(
        status == EFI_NO_MAPPING && had_none && mode.IsConfigured,
        L"the default address is asked for when it is first wanted"
    );

    check(
        mode.MaxPacketSize == 1480 && same(mode.ConfigData + 6, &g_own, 4) && same(mode.ConfigData + 10, &g_mask, 4)
            && mode.RouteCount == 2 && same(&mode.RouteTable[5], &g_router, 4),
        L"and the state of IPv4 tells it, with the ways to the others"
    );

    check(
        udp->Configure(udp, &config) == EFI_SUCCESS && udp->GetModeData(udp, &told, NULL, NULL, NULL) == EFI_SUCCESS
            && told.StationPort != 0 && told.TimeToLive == 64,
        L"then a child is configured, and has a port"
    );

    g_system->BootServices->CloseEvent(token.Event);
    destroy(&g_udp_binding_id, &g_udp_id, handle);
}

static const UINT8 g_question[] = {
    0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
};

static UDP_SENDS question_in_two(VOID)
{
    UDP_SENDS sends = {.DataLength = sizeof(g_question), .FragmentCount = 2};
    sends.Fragments[0].Length = 12;
    sends.Fragments[0].Buffer = (VOID*)g_question;
    sends.Fragments[1].Length = sizeof(g_question) - 12;
    sends.Fragments[1].Buffer = (VOID*)(g_question + 12);

    return sends;
}

static VOID check_datagrams(VOID)
{
    EFI_HANDLE handle = NULL;
    EFI_HANDLE other_handle = NULL;
    UDP* udp = (UDP*)child_of(&g_udp_binding_id, &g_udp_id, &handle);
    UDP* other = (UDP*)child_of(&g_udp_binding_id, &g_udp_id, &other_handle);

    UDP_CONFIG config = {
        .TimeToLive = 64,
        .UseDefaultAddress = TRUE,
        .StationPort = 4000,
        .RemoteAddress = g_name_server,
    };

    check(udp->Configure(udp, &config) == EFI_INVALID_PARAMETER, L"another side without a port is none");
    config.RemotePort = NAME_PORT;

    const BOOLEAN configured = udp->Configure(udp, &config) == EFI_SUCCESS;
    check(configured && other->Configure(other, &config) == EFI_ACCESS_DENIED, L"a port is one child's");
    config.StationPort = 4001;

    const BOOLEAN refused = udp->Configure(udp, &config) == EFI_ALREADY_STARTED;

    config.StationPort = 4000;
    config.TimeToLive = 32;
    check(refused && udp->Configure(udp, &config) == EFI_SUCCESS, L"at work it changes its header and not its place");

    UDP_SENDS sends = question_in_two();
    TOKEN sent = {.Event = new_event(), .Packet = &sends};
    TOKEN taken = {.Event = new_event()};
    const BOOLEAN waits = udp->Receive(udp, &taken) == EFI_SUCCESS && taken.Status == EFI_NOT_READY;

    check(waits && udp->Receive(udp, &taken) == EFI_ACCESS_DENIED, L"a token is under way once");
    check(udp->Transmit(udp, &sent) == EFI_SUCCESS && outcome(&sent) == EFI_SUCCESS, L"a datagram goes out in pieces");

    const EFI_STATUS status = outcome(&taken);
    const UDP_TAKES* came = (const UDP_TAKES*)taken.Packet;

    check(
        status == EFI_SUCCESS && same(&came->Session.Source, &g_name_server, 4) && came->Session.SourcePort == NAME_PORT
            && same(&came->Session.Destination, &g_own, 4) && came->Session.DestinationPort == 4000,
        L"the answer says who it is from"
    );

    const UINT8* answer = (const UINT8*)came->Fragments[0].Buffer;

    check(
        came->FragmentCount == 1 && came->DataLength == came->Fragments[0].Length
            && came->DataLength > sizeof(g_question) && answer[0] == 0x12 && answer[1] == 0x34
            && (answer[2] & 0x80) != 0,
        L"and has what was asked for"
    );

    check(
        g_system->BootServices->SignalEvent(came->Recycle) == EFI_SUCCESS
            && g_system->BootServices->SignalEvent(came->Recycle) == EFI_INVALID_PARAMETER,
        L"its memory is given back once"
    );

    udp->Receive(udp, &taken);

    check(
        udp->Cancel(udp, &sent) == EFI_NOT_FOUND && udp->Cancel(udp, &taken) == EFI_SUCCESS
            && outcome(&taken) == EFI_ABORTED,
        L"what is under way can be given up"
    );

    sends.DataLength = 5;
    check(udp->Transmit(udp, &sent) == EFI_INVALID_PARAMETER, L"pieces that are not as long as is said are refused");

    UDP_SESSION session = {.Destination = g_router, .DestinationPort = 7777};

    sends = question_in_two();
    sends.Session = &session;
    udp->Receive(udp, &taken);
    udp->Transmit(udp, &sent);
    check(outcome(&sent) == EFI_SUCCESS && outcome(&taken) == EFI_PORT_UNREACHABLE, L"who has no such port says so");

    udp->Receive(udp, &taken);

    check(
        udp->Configure(udp, NULL) == EFI_SUCCESS && outcome(&taken) == EFI_ABORTED
            && udp->Receive(udp, &taken) == EFI_NOT_STARTED,
        L"a reset ends it all"
    );

    config.AllowDuplicatePort = TRUE;

    TOKEN second = {.Event = new_event()};
    const BOOLEAN both = udp->Configure(udp, &config) == EFI_SUCCESS && other->Configure(other, &config) == EFI_SUCCESS;

    udp->Receive(udp, &taken);
    other->Receive(other, &second);
    sends = question_in_two();
    udp->Transmit(udp, &sent);

    check(
        both && outcome(&sent) == EFI_SUCCESS && outcome(&taken) == EFI_SUCCESS && outcome(&second) == EFI_SUCCESS
            && taken.Packet != second.Packet,
        L"two that share a port both get what comes to it"
    );

    IP4 nowhere = {{0, 0, 0, 0}};
    IP4 far_away = {{10, 0, 3, 1}};
    IP4 near_by = g_router;

    check(
        udp->Routes(udp, FALSE, &nowhere, &nowhere, &near_by) == EFI_ACCESS_DENIED
            && udp->Routes(udp, FALSE, &nowhere, &nowhere, &far_away) == EFI_INVALID_PARAMETER
            && udp->Routes(udp, TRUE, &nowhere, &nowhere, &near_by) == EFI_SUCCESS
            && udp->Routes(udp, TRUE, &nowhere, &nowhere, &near_by) == EFI_NOT_FOUND
            && udp->Routes(udp, FALSE, &nowhere, &nowhere, &near_by) == EFI_SUCCESS,
        L"the way to everybody else can be taken away and given back"
    );

    g_system->BootServices->CloseEvent(sent.Event);
    g_system->BootServices->CloseEvent(taken.Event);
    g_system->BootServices->CloseEvent(second.Event);

    destroy(&g_udp_binding_id, &g_udp_id, handle);
    destroy(&g_udp_binding_id, &g_udp_id, other_handle);
}

static VOID check_names(IP4* server)
{
    EFI_HANDLE handle = NULL;
    DNS* dns = (DNS*)child_of(&g_dns_binding_id, &g_dns_id, &handle);
    DNS_CONFIG config = {.UseDefaultSetting = TRUE};
    DNS_MODE mode;
    DNS_TOKEN token = {.Event = new_event()};

    check(
        dns->HostNameToIp(dns, L"example.com", &token) == EFI_NOT_STARTED && dns->Configure(dns, &config) == EFI_SUCCESS
            && dns->Configure(dns, &config) == EFI_ALREADY_STARTED,
        L"a child for names is configured once"
    );

    check(
        dns->GetModeData(dns, &mode) == EFI_SUCCESS && mode.ServerCount == 1 && same(mode.Servers, &g_name_server, 4),
        L"it asks the server that came with the address"
    );

    const BOOLEAN asked = dns->HostNameToIp(dns, L"example.com", &token) == EFI_SUCCESS
        && outcome((TOKEN*)&token) == EFI_SUCCESS;

    check(asked && token.Answer->Count == 1 && token.Answer->List[0].Bytes[0] == 198, L"a name has an address");
    *server = token.Answer->List[0];

    check(
        g_system->BootServices->FreePool(token.Answer->List) == EFI_SUCCESS
            && g_system->BootServices->FreePool(token.Answer) == EFI_SUCCESS,
        L"which is the program's to free"
    );

    check(
        dns->HostNameToIp(dns, L"nobody.local", &token) == EFI_SUCCESS && outcome((TOKEN*)&token) == EFI_NOT_FOUND
            && dns->HostNameToIp(dns, L"", &token) == EFI_INVALID_PARAMETER,
        L"a name that nobody has has none"
    );

    static const CHAR16 name[] = L"example.com";
    enter_elsewhere(name, sizeof(name));

    const EFI_STATUS elsewhere = dns->HostNameToIp(dns, (CHAR16*)ADDRESS_ELSEWHERE, &token);

    leave_elsewhere();

    check(
        elsewhere == EFI_SUCCESS && outcome((TOKEN*)&token) == EFI_SUCCESS && same(&token.Answer->List[0], server, 4),
        L"a name is read where the caller's page tables have it"
    );

    dns->Configure(dns, NULL);

    IP4 silent = {{10, 0, 2, 77}};

    config.ServerCount = 1;
    config.Servers = &silent;
    dns->Configure(dns, &config);

    check(
        dns->HostNameToIp(dns, L"example.com", &token) == EFI_SUCCESS && outcome((TOKEN*)&token) == EFI_TIMEOUT,
        L"and a server that is not there does not answer"
    );

    g_system->BootServices->CloseEvent(token.Event);
    destroy(&g_dns_binding_id, &g_dns_id, handle);
}

static UINT32 state_of(TCP* tcp)
{
    UINT32 state = 0xFF;
    tcp->GetModeData(tcp, &state, NULL, NULL, NULL, NULL);

    return state;
}

static VOID check_connections(IP4 server)
{
    static const char request[] = "GET /small.txt HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    EFI_HANDLE handle = NULL;
    TCP* tcp = (TCP*)child_of(&g_tcp_binding_id, &g_tcp_id, &handle);
    TCP_CONFIG config = {.TimeToLive = 64, .UseDefaultAddress = TRUE, .RemoteAddress = server, .ActiveFlag = TRUE};
    TOKEN token = {.Event = new_event()};

    check(
        tcp->Configure(tcp, &config) == EFI_INVALID_PARAMETER && tcp->Connect(tcp, &token) == EFI_NOT_STARTED,
        L"a connection has two ends"
    );

    config.RemotePort = WEB_PORT;

    check(
        tcp->Configure(tcp, &config) == EFI_SUCCESS && tcp->Configure(tcp, &config) == EFI_ACCESS_DENIED
            && state_of(tcp) == TCP_CLOSED,
        L"a child for connections is configured once, and begins closed"
    );

    TCP_DATA sends = {.Push = TRUE, .DataLength = sizeof(request) - 1, .FragmentCount = 1};
    sends.Fragments[0].Length = sizeof(request) - 1;
    sends.Fragments[0].Buffer = (VOID*)request;

    TOKEN sent = {.Event = new_event(), .Packet = &sends};

    check(
        tcp->Transmit(tcp, &sent) == EFI_ACCESS_DENIED && tcp->Accept(tcp, &token) == EFI_ACCESS_DENIED,
        L"nothing is said before there is a connection"
    );

    check(
        tcp->Connect(tcp, &token) == EFI_SUCCESS && outcome(&token) == EFI_SUCCESS && state_of(tcp) == TCP_ESTABLISHED
            && tcp->Connect(tcp, &token) == EFI_ACCESS_DENIED,
        L"a server is reached"
    );

    TCP_CONFIG told = {0};
    IP_MODE mode;

    check(
        tcp->GetModeData(tcp, NULL, &told, &mode, NULL, NULL) == EFI_SUCCESS && same(&told.StationAddress, &g_own, 4)
            && told.StationPort != 0 && same(&told.RemoteAddress, &server, 4) && told.RemotePort == WEB_PORT
            && mode.IsConfigured,
        L"both ends are told"
    );

    TCP_DATA takes = {.DataLength = 0x1000, .FragmentCount = 2};
    takes.Fragments[0].Length = 8;
    takes.Fragments[0].Buffer = g_body;
    takes.Fragments[1].Length = 0xFF8;
    takes.Fragments[1].Buffer = g_body + 8;

    TOKEN taken = {.Event = new_event(), .Packet = &takes};
    tcp->Receive(tcp, &taken);
    check(tcp->Transmit(tcp, &sent) == EFI_SUCCESS && outcome(&sent) == EFI_SUCCESS, L"what is said arrives");

    check(
        outcome(&taken) == EFI_SUCCESS && takes.Fragments[0].Length == 8
            && takes.DataLength == 8 + takes.Fragments[1].Length && same(g_body, "HTTP/1.1 200 OK", 15),
        L"and is answered, into the pieces that are there for it"
    );

    EFI_STATUS end = EFI_SUCCESS;

    for (UINTN i = 0; i < 10 && end == EFI_SUCCESS; ++i)
    {
        takes.DataLength = 0x1000;
        takes.Fragments[1].Length = 0xFF8;
        end = tcp->Receive(tcp, &taken);
        end = end == EFI_SUCCESS ? outcome(&taken) : end;
    }

    check(end == EFI_CONNECTION_FIN && state_of(tcp) == TCP_CLOSE_WAIT, L"the end of what the server says is told");

    TOKEN closed = {.Event = new_event()};

    check(
        tcp->Close(tcp, &closed) == EFI_SUCCESS && outcome(&closed) == EFI_SUCCESS && state_of(tcp) == TCP_CLOSED
            && tcp->Close(tcp, &closed) == EFI_ACCESS_DENIED,
        L"and the connection is closed once"
    );

    check(tcp->Connect(tcp, &token) == EFI_SUCCESS && outcome(&token) == EFI_SUCCESS, L"the same child connects again");
    takes.DataLength = 0x1000;
    tcp->Receive(tcp, &taken);
    closed.More = NULL;
    *(BOOLEAN*)&closed.Packet = TRUE;

    check(
        tcp->Close(tcp, &closed) == EFI_SUCCESS && outcome(&closed) == EFI_SUCCESS && outcome(&taken) == EFI_ABORTED,
        L"and can break off, with what was under way"
    );

    tcp->Configure(tcp, NULL);
    config.RemotePort = 81;
    tcp->Configure(tcp, &config);

    check(
        tcp->Connect(tcp, &token) == EFI_SUCCESS && outcome(&token) == EFI_CONNECTION_REFUSED,
        L"a port that is not open refuses"
    );

    tcp->Configure(tcp, NULL);
    config.ActiveFlag = FALSE;
    config.StationPort = 8080;

    check(
        tcp->Configure(tcp, &config) == EFI_SUCCESS && state_of(tcp) == TCP_LISTEN
            && tcp->Accept(tcp, &token) == EFI_SUCCESS && tcp->Connect(tcp, &taken) == EFI_ACCESS_DENIED
            && tcp->Cancel(tcp, NULL) == EFI_SUCCESS && outcome(&token) == EFI_ABORTED,
        L"a child that listens waits until it is told not to"
    );

    g_system->BootServices->CloseEvent(token.Event);
    g_system->BootServices->CloseEvent(sent.Event);
    g_system->BootServices->CloseEvent(taken.Event);
    g_system->BootServices->CloseEvent(closed.Event);

    check(destroy(&g_tcp_binding_id, &g_tcp_id, handle), L"and goes");
}

static BOOLEAN is_pattern(const UINT8* data, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        if (data[i] != (UINT8)(i * 7 + (i >> 8) * 13 + (i >> 16)))
        {
            return FALSE;
        }
    }

    return TRUE;
}

static EFI_STATUS ask(WEB* web, TOKEN* token, UINT32 method, CHAR16* url)
{
    WEB_REQUEST request = {.Method = method, .Url = url};
    WEB_HEADER host = {.Name = "Host", .Value = "example.com"};
    WEB_MESSAGE message = {.Data = &request, .HeaderCount = 1, .Headers = &host};

    token->Packet = &message;

    const EFI_STATUS status = web->Request(web, token);

    return status == EFI_SUCCESS ? outcome(token) : status;
}

static EFI_STATUS answer_of(WEB* web, TOKEN* token, WEB_MESSAGE* message, UINT32* code, UINTN room)
{
    message->Data = code;
    message->HeaderCount = 0;
    message->Headers = NULL;
    message->BodyLength = room;
    message->Body = room != 0 ? g_body : NULL;

    token->Packet = message;

    const EFI_STATUS status = web->Response(web, token);

    return status == EFI_SUCCESS ? outcome(token) : status;
}

static BOOLEAN has_length(const WEB_MESSAGE* message, const char* value)
{
    for (UINTN i = 0; i < message->HeaderCount; ++i)
    {
        if (same(message->Headers[i].Name, "Content-Length", 15))
        {
            return same(message->Headers[i].Value, value, length_of(value) + 1);
        }
    }

    return FALSE;
}

static VOID check_pages(VOID)
{
    EFI_HANDLE handle = NULL;
    WEB* web = (WEB*)child_of(&g_web_binding_id, &g_web_id, &handle);
    WEB_ACCESS access = {.UseDefaultAddress = TRUE};
    WEB_CONFIG config = {.Version = 1, .TimeOut = 5000, .Access = &access};
    TOKEN token = {.Event = new_event()};
    WEB_MESSAGE message;
    UINT32 code = 0;

    check(
        ask(web, &token, GET, L"http://example.com/small.txt") == EFI_NOT_STARTED
            && web->Configure(web, &config) == EFI_SUCCESS && web->Configure(web, &config) == EFI_ALREADY_STARTED,
        L"a child for pages is configured once"
    );

    WEB_ACCESS told_access = {0};
    WEB_CONFIG told = {.Access = &told_access};

    check(
        web->GetModeData(web, &told) == EFI_SUCCESS && told.Version == 1 && told.TimeOut == 5000
            && told_access.UseDefaultAddress,
        L"and tells how"
    );

    check(
        ask(web, &token, GET, L"https://example.com/") == EFI_UNSUPPORTED
            && ask(web, &token, 77, L"http://example.com/") == EFI_INVALID_PARAMETER,
        L"it speaks HTTP, and only that"
    );

    check(answer_of(web, &token, &message, &code, 0) == EFI_ACCESS_DENIED, L"nothing is answered that was not asked");

    check(ask(web, &token, GET, L"http://example.com/small.txt") == EFI_SUCCESS, L"a page is asked for by its address");

    check(
        answer_of(web, &token, &message, &code, 0x1000) == EFI_SUCCESS && code == WEB_OK && has_length(&message, "29"),
        L"the answer has its number and its fields"
    );

    check(message.BodyLength == 29 && same(g_body, "A small file of the network.\n", 29), L"and the page");

    BOOLEAN freed = message.HeaderCount != 0;

    for (UINTN i = 0; i < message.HeaderCount; ++i)
    {
        freed = freed && g_system->BootServices->FreePool(message.Headers[i].Name) == EFI_SUCCESS
            && g_system->BootServices->FreePool(message.Headers[i].Value) == EFI_SUCCESS;
    }

    check(
        freed && g_system->BootServices->FreePool(message.Headers) == EFI_SUCCESS,
        L"the fields are the program's to free"
    );

    check(
        ask(web, &token, HEAD, L"http://example.com/deep/big.bin") == EFI_SUCCESS
            && answer_of(web, &token, &message, &code, 0x1000) == EFI_SUCCESS && has_length(&message, "200000")
            && message.BodyLength == 0,
        L"the head of a page comes without it"
    );

    const EFI_STATUS asked = ask(web, &token, GET, L"HTTP://example.com:80/deep/big.bin#part");
    EFI_STATUS status = answer_of(web, &token, &message, &code, 0);
    UINTN size = 0;
    UINTN parts = 0;

    while (status == EFI_SUCCESS && size < BIG && parts < 1000)
    {
        message = (WEB_MESSAGE){.BodyLength = 0x1000, .Body = g_body + size};
        status = web->Response(web, &token);
        status = status == EFI_SUCCESS ? outcome(&token) : status;
        size += status == EFI_SUCCESS ? message.BodyLength : 0;
        ++parts;
    }

    check(
        asked == EFI_SUCCESS && status == EFI_SUCCESS && size == BIG && is_pattern(g_body, BIG) && parts > 40,
        L"a big page comes in parts"
    );

    check(
        ask(web, &token, GET, L"http://example.com/nothing") == EFI_SUCCESS
            && answer_of(web, &token, &message, &code, 0x1000) == EFI_HTTP_ERROR && code == WEB_NOT_FOUND,
        L"a page that is not there is an error, and its number is told"
    );

    check(ask(web, &token, GET, L"http://nobody.local/") == EFI_NOT_FOUND, L"so is a server that is not");
    check(ask(web, &token, GET, L"http://10.0.2.2:81/") == EFI_CONNECTION_REFUSED, L"and one that does not speak HTTP");

    ask(web, &token, GET, L"http://example.com/small.txt");
    answer_of(web, &token, &message, &code, 0x1000);

    const EFI_STATUS nothing = answer_of(web, &token, &message, &code, 0x1000);
    check(nothing == EFI_TIMEOUT, L"who waits for a second answer waits as long as the settings say");
    message = (WEB_MESSAGE){.Data = &code};
    web->Response(web, &token);

    check(
        web->Cancel(web, &token) == EFI_SUCCESS && outcome(&token) == EFI_ABORTED
            && web->Configure(web, NULL) == EFI_SUCCESS && web->Poll(web) == EFI_NOT_STARTED,
        L"what is asked can be given up"
    );

    g_system->BootServices->CloseEvent(token.Event);
    destroy(&g_web_binding_id, &g_web_id, handle);
}

static EFI_STATUS setting(SETTINGS* settings, UINT32 type, VOID* data, UINTN size)
{
    const UINTN wanted = size;
    const EFI_STATUS status = settings->GetData(settings, type, &size, data);

    return status == EFI_SUCCESS && size != wanted ? EFI_BAD_BUFFER_SIZE : status;
}

static VOID check_settings(VOID)
{
    SETTINGS* settings = (SETTINGS*)find(&g_settings_id);
    UINT32 policy = 0;
    IP4 pair[2];
    IP4 one;

    check(
        setting(settings, POLICY, &policy, sizeof(policy)) == EFI_SUCCESS && policy == 1, L"the address comes by DHCP"
    );

    settings->SetData(settings, POLICY, sizeof(policy), &policy);

    EFI_STATUS status = EFI_NOT_FOUND;

    for (UINTN i = 0; i < 1000000 && status == EFI_NOT_FOUND; ++i)
    {
        status = setting(settings, MANUAL_ADDRESS, pair, sizeof(pair));
    }

    check(
        status == EFI_SUCCESS && same(&pair[0], &g_own, 4) && same(&pair[1], &g_mask, 4),
        L"and is told once it is there"
    );

    check(
        setting(settings, GATEWAY, &one, 4) == EFI_SUCCESS && same(&one, &g_router, 4)
            && setting(settings, NAME_SERVER, &one, 4) == EFI_SUCCESS && same(&one, &g_name_server, 4),
        L"so are the router and the server for names"
    );

    UINTN size = 0;
    UINT64 information[32];
    const EFI_STATUS small = settings->GetData(settings, INTERFACE, &size, NULL);

    const BOOLEAN fits = size == 128 + 2 * 12
        && settings->GetData(settings, INTERFACE, &size, information) == EFI_SUCCESS;

    const UINT8* told = (const UINT8*)information;

    check(
        small == EFI_BUFFER_TOO_SMALL && fits && same(told, L"eth0", 10) && *(const UINT32*)(told + 68) == 6
            && same(told + 104, &g_own, 4) && information[15] == (UINT64)(information + 16),
        L"the interface has a name, a card and its ways"
    );

    check(
        settings->SetData(settings, MANUAL_ADDRESS, sizeof(pair), pair) == EFI_WRITE_PROTECTED
            && settings->SetData(settings, INTERFACE, size, information) == EFI_WRITE_PROTECTED
            && settings->SetData(settings, POLICY, 1, &policy) == EFI_BAD_BUFFER_SIZE
            && settings->SetData(settings, 9, 4, &policy) == EFI_UNSUPPORTED,
        L"what comes by DHCP is not set by hand"
    );

    EFI_EVENT event = NULL;
    g_system->BootServices->CreateEvent(EVENT_NOTIFY, LEVEL_CALLBACK, count_it, NULL, &event);

    check(
        settings->RegisterDataNotify(settings, MANUAL_ADDRESS, event) == EFI_SUCCESS
            && settings->RegisterDataNotify(settings, MANUAL_ADDRESS, event) == EFI_ACCESS_DENIED,
        L"a program can ask to hear of a change"
    );

    policy = 0;

    IP4 own[2] = {{{10, 0, 2, 40}}, {{255, 255, 255, 0}}};
    const BOOLEAN by_hand = settings->SetData(settings, POLICY, sizeof(policy), &policy) == EFI_SUCCESS;
    const EFI_STATUS none = setting(settings, MANUAL_ADDRESS, pair, sizeof(pair));

    check(
        by_hand && none == EFI_NOT_FOUND && settings->SetData(settings, MANUAL_ADDRESS, sizeof(own), own) == EFI_SUCCESS
            && g_told == 1 && setting(settings, MANUAL_ADDRESS, pair, sizeof(pair)) == EFI_SUCCESS
            && same(pair, own, 8),
        L"by hand it has the address it is given, and the program hears of it"
    );

    check(
        settings->UnregisterDataNotify(settings, MANUAL_ADDRESS, event) == EFI_SUCCESS
            && settings->UnregisterDataNotify(settings, MANUAL_ADDRESS, event) == EFI_NOT_FOUND,
        L"until it wants to no more"
    );

    g_system->BootServices->CloseEvent(event);

    EFI_HANDLE handle = NULL;
    UDP* udp = (UDP*)child_of(&g_udp_binding_id, &g_udp_id, &handle);

    UDP_CONFIG config = {
        .TimeToLive = 64,
        .UseDefaultAddress = TRUE,
        .RemoteAddress = g_name_server,
        .RemotePort = NAME_PORT,
    };

    UDP_SENDS sends = question_in_two();
    TOKEN sent = {.Event = new_event(), .Packet = &sends};
    TOKEN taken = {.Event = new_event()};
    const BOOLEAN configured = udp->Configure(udp, &config) == EFI_SUCCESS;

    udp->Receive(udp, &taken);
    udp->Transmit(udp, &sent);

    check(
        configured && outcome(&taken) == EFI_SUCCESS
            && same(&((UDP_TAKES*)taken.Packet)->Session.Destination, &own[0], 4),
        L"and is answered there"
    );

    destroy(&g_udp_binding_id, &g_udp_id, handle);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    if (find(&g_udp_binding_id) == NULL)
    {
        check(
            find(&g_web_binding_id) == NULL && find(&g_settings_id) == NULL,
            L"without a network card there is no network"
        );

        return;
    }

    IP4 server = {{0, 0, 0, 0}};

    check_bindings();
    check_first_address();
    check_datagrams();
    check_names(&server);
    check_connections(server);
    check_pages();
    check_settings();
}
