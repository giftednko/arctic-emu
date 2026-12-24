#include "efi_checks.h"

#include <intrin.h>

// Starting from the network as a program sees it (UEFI 2.10, 24.3): an address, files by TFTP and datagrams. The files
// are those the test puts beside the program: each byte of a big one says where it is. With the option "reset" the
// program resets the machine, which starts again by its boot option.

enum
{
    CARD_DEVICE = 3,
    TFTP_SIZE = 1,
    TFTP_READ = 2,
    TFTP_WRITE = 3,
    ANY_SOURCE = 0x01,
    ANY_SOURCE_PORT = 0x02,
    ANY_DESTINATION = 0x04,
    ANY_DESTINATION_PORT = 0x08,
    USE_FILTER = 0x10,
    FOR_STATION = 0x01,
    FOR_ALL = 0x02,
    PROMISCUOUS = 0x04,
    ON_DHCP = 1,
    ON_TFTP = 3,
    ON_UDP_WRITE = 4,
    ON_UDP_READ = 5,
    GOES_ON = 1,
    ENDS = 2,
    NAME_PORT = 53,
    BIG = 200000,
    BLOCK = 512,
    FILE_NOT_FOUND = 1,
};

#define EFI_NO_RESPONSE (EFI_ERROR_BIT | 16)
#define EFI_TFTP_ERROR  (EFI_ERROR_BIT | 23)
#define DHCP_MAGIC      0x63825363U

typedef struct
{
    UINT8 Bytes[16];
} IP_ADDRESS;

typedef struct
{
    UINT8 Bytes[32];
} MAC_ADDRESS;

typedef struct
{
    UINT8 Bytes[1472];
} PACKET;

typedef struct
{
    UINT8 Filters;
    UINT8 IpCnt;
    UINT16 Reserved;
    IP_ADDRESS IpList[8];
} IP_FILTER;

typedef struct
{
    IP_ADDRESS IpAddr;
    MAC_ADDRESS MacAddr;
} ARP_ENTRY;

typedef struct
{
    IP_ADDRESS IpAddr;
    IP_ADDRESS SubnetMask;
    IP_ADDRESS GwAddr;
} ROUTE_ENTRY;

typedef struct
{
    BOOLEAN Started;
    BOOLEAN Ipv6Available;
    BOOLEAN Ipv6Supported;
    BOOLEAN UsingIpv6;
    BOOLEAN BisSupported;
    BOOLEAN BisDetected;
    BOOLEAN AutoArp;
    BOOLEAN SendGUID;
    BOOLEAN DhcpDiscoverValid;
    BOOLEAN DhcpAckReceived;
    BOOLEAN ProxyOfferReceived;

    BOOLEAN PxeDiscoverValid;
    BOOLEAN PxeReplyReceived;
    BOOLEAN PxeBisReplyReceived;

    BOOLEAN IcmpErrorReceived;
    BOOLEAN TftpErrorReceived;
    BOOLEAN MakeCallbacks;
    UINT8 TTL;
    UINT8 ToS;
    UINT8 Padding;
    IP_ADDRESS StationIp;
    IP_ADDRESS SubnetMask;
    PACKET DhcpDiscover;
    PACKET DhcpAck;
    PACKET ProxyOffer;

    PACKET PxeDiscover;
    PACKET PxeReply;
    PACKET PxeBisReply;

    IP_FILTER IpFilter;
    UINT32 ArpCacheEntries;
    ARP_ENTRY ArpCache[8];
    UINT32 RouteTableEntries;
    ROUTE_ENTRY RouteTable[8];
    UINT8 IcmpError[504];
    UINT8 TftpErrorCode;
    char TftpErrorString[127];
} PXE_MODE;

typedef struct PXE PXE;

struct PXE
{
    UINT64 Revision;

    EFI_STATUS(EFIAPI* Start)(PXE* This, BOOLEAN UseIpv6);
    EFI_STATUS(EFIAPI* Stop)(PXE* This);
    EFI_STATUS(EFIAPI* Dhcp)(PXE* This, BOOLEAN SortOffers);
    EFI_STATUS(EFIAPI* Discover)(PXE* This, UINT16 Type, UINT16* Layer, BOOLEAN UseBis, VOID* Info);

    EFI_STATUS(EFIAPI* Mtftp)(
        PXE* This,
        UINT32 Operation,
        VOID* Buffer,
        BOOLEAN Overwrite,
        UINT64* BufferSize,
        UINTN* BlockSize,
        IP_ADDRESS* ServerIp,
        const char* Filename,
        VOID* Info,
        BOOLEAN DontUseBuffer
    );

    EFI_STATUS(EFIAPI* UdpWrite)(
        PXE* This,
        UINT16 OpFlags,
        IP_ADDRESS* DestIp,
        UINT16* DestPort,
        IP_ADDRESS* GatewayIp,
        IP_ADDRESS* SrcIp,
        UINT16* SrcPort,
        UINTN* HeaderSize,
        VOID* Header,
        UINTN* BufferSize,
        VOID* Buffer
    );

    EFI_STATUS(EFIAPI* UdpRead)(
        PXE* This,
        UINT16 OpFlags,
        IP_ADDRESS* DestIp,
        UINT16* DestPort,
        IP_ADDRESS* SrcIp,
        UINT16* SrcPort,
        UINTN* HeaderSize,
        VOID* Header,
        UINTN* BufferSize,
        VOID* Buffer
    );

    EFI_STATUS(EFIAPI* SetIpFilter)(PXE* This, IP_FILTER* NewFilter);
    EFI_STATUS(EFIAPI* Arp)(PXE* This, IP_ADDRESS* IpAddr, MAC_ADDRESS* MacAddr);

    EFI_STATUS(EFIAPI* SetParameters)(
        PXE* This,
        BOOLEAN* NewAutoArp,
        BOOLEAN* NewSendGUID,
        UINT8* NewTTL,
        UINT8* NewToS,
        BOOLEAN* NewMakeCallback
    );

    EFI_STATUS(EFIAPI* SetStationIp)(PXE* This, IP_ADDRESS* NewStationIp, IP_ADDRESS* NewSubnetMask);

    EFI_STATUS(EFIAPI* SetPackets)(
        PXE* This,
        BOOLEAN* NewDhcpDiscoverValid,
        BOOLEAN* NewDhcpAckReceived,
        BOOLEAN* NewProxyOfferReceived,
        BOOLEAN* NewPxeDiscoverValid,
        BOOLEAN* NewPxeReplyReceived,
        BOOLEAN* NewPxeBisReplyReceived,
        PACKET* NewDhcpDiscover,
        PACKET* NewDhcpAck,
        PACKET* NewProxyOffer,
        PACKET* NewPxeDiscover,
        PACKET* NewPxeReply,
        PACKET* NewPxeBisReply
    );

    PXE_MODE* Mode;
};

typedef struct PXE_CALLBACK PXE_CALLBACK;

struct PXE_CALLBACK
{
    UINT64 Revision;

    UINT32(EFIAPI* Callback)(PXE_CALLBACK* This, UINT32 Function, BOOLEAN Received, UINT32 PacketLen, PACKET* Packet);
};

typedef struct LOAD_FILE LOAD_FILE;

struct LOAD_FILE
{
    EFI_STATUS(EFIAPI* LoadFile)(
        LOAD_FILE* This,
        const UINT8* FilePath,
        BOOLEAN BootPolicy,
        UINTN* BufferSize,
        VOID* Buffer
    );
};

static EFI_GUID g_pxe_id = {0x03C4E603, 0xAC28, 0x11D3, {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static EFI_GUID g_callback_id = {0x245DCA21, 0xFB7B, 0x11D3, {0x8F, 0x01, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_load_file_id = {0x56EC3091, 0x954C, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
static EFI_GUID g_snp_id = {0xA19832B9, 0xAC25, 0x11D3, {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static EFI_GUID g_path_id = EFI_DEVICE_PATH_PROTOCOL_GUID;

static EFI_HANDLE g_handle;
static PXE* g_pxe;
static UINT32* g_card_state;
static UINT8 g_buffer[BIG + 16];
static UINT32 g_calls[8];
static UINT32 g_received;
static UINT32 g_ends_at;

static const IP_ADDRESS g_router = {{10, 0, 2, 2}};
static const IP_ADDRESS g_name_server = {{10, 0, 2, 3}};
static const IP_ADDRESS g_machine = {{10, 0, 2, 15}};
static const IP_ADDRESS g_mask = {{255, 255, 255, 0}};
static const IP_ADDRESS g_nowhere = {{0}};

static BOOLEAN same(const VOID* left, const VOID* right, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        if (((const UINT8*)left)[i] != ((const UINT8*)right)[i])
        {
            return FALSE;
        }
    }

    return TRUE;
}

static BOOLEAN has_card(VOID)
{
    __outdword(0xCF8, 0x80000000 | (CARD_DEVICE << 11));
    return __indword(0xCFC) != 0xFFFFFFFF;
}

static UINT8 byte_at(UINTN place)
{
    return (UINT8)(place * 7 + (place >> 8) * 13 + (place >> 16));
}

static BOOLEAN is_big_file(UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        if (g_buffer[i] != byte_at(i))
        {
            return FALSE;
        }
    }

    return TRUE;
}

static UINTN option_of(const PACKET* packet, UINT8 wanted, const UINT8** value)
{
    for (UINTN at = 240; at + 2 < sizeof(packet->Bytes) && packet->Bytes[at] != 255;
         at += packet->Bytes[at] == 0 ? 1 : 2 + packet->Bytes[at + 1])
    {
        if (packet->Bytes[at] == wanted)
        {
            *value = &packet->Bytes[at + 2];
            return packet->Bytes[at + 1];
        }
    }

    return 0;
}

static EFI_STATUS size_of(const char* name, UINT64* size)
{
    IP_ADDRESS server = g_router;
    return g_pxe->Mtftp(g_pxe, TFTP_SIZE, NULL, FALSE, size, NULL, &server, name, NULL, FALSE);
}

static EFI_STATUS read(const char* name, UINT64* size, UINTN* block)
{
    IP_ADDRESS server = g_router;
    return g_pxe->Mtftp(g_pxe, TFTP_READ, g_buffer, FALSE, size, block, &server, name, NULL, FALSE);
}

static EFI_STATUS ask_for_name_from(UINT16 flags, UINT16* from_port)
{
    static UINT8 question[] = {
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'p', 'x', 'e', 's', 3, 'o', 'r', 'g', 0, 0, 1, 0, 1,
    };

    IP_ADDRESS server = g_name_server;
    UINT16 port = NAME_PORT;
    UINTN header = 12;
    UINTN rest = sizeof(question) - 12;

    return g_pxe->UdpWrite(
        g_pxe, flags, &server, &port, NULL, NULL, from_port, &header, question, &rest, question + 12
    );
}

static EFI_STATUS ask_for_name(UINT16* from_port)
{
    return ask_for_name_from(0, from_port);
}

static VOID check_start_from_network(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    const PXE_MODE* mode = g_pxe->Mode;

    if (loaded->DeviceHandle != g_handle)
    {
        check(
            !mode->Started && *g_card_state == 0,
            L"the firmware leaves the card alone that nobody asked it to start from"
        );

        return;
    }

    check(
        mode->Started && mode->DhcpAckReceived && same(&mode->StationIp, &g_machine, 4),
        L"a program from the network finds the protocol as the firmware used it"
    );

    check(
        mode->DhcpAck.Bytes[0] == 2 && same(&mode->DhcpAck.Bytes[16], &g_machine, 4)
            && same(&mode->DhcpAck.Bytes[20], &g_router, 4),
        L"the answer that named its file is there to read, with the server"
    );

    UINT64 size = 0;

    check(
        size_of((const char*)&mode->DhcpAck.Bytes[108], &size) == EFI_SUCCESS && size > 0x1000,
        L"the file it names is the program's"
    );

    check(
        loaded->FilePath != NULL && *(const UINT32*)loaded->FilePath == 0x0004FF7F,
        L"the program has no path behind its device"
    );

    check(
        g_pxe->Stop(g_pxe) == EFI_SUCCESS && !mode->Started && *g_card_state == 0,
        L"it can stop what the firmware began"
    );
}

static VOID check_handle(VOID)
{
    const UINT8* path = NULL;
    VOID* loader = NULL;

    g_system->BootServices->HandleProtocol(g_handle, &g_path_id, (VOID**)&path);

    const UINT8* before = NULL;

    while (path != NULL && path[0] != 0x7F && !(path[0] == 3 && path[1] == 12))
    {
        before = path;
        path += path[2] | path[3] << 8;
    }

    check(
        path != NULL && before != NULL && before[0] == 3 && before[1] == 11 && path[0] == 3 && path[2] == 27
            && path[27] == 0x7F,
        L"the path of the protocol's handle is that of the card, with a node for IPv4"
    );

    check(
        g_system->BootServices->HandleProtocol(g_handle, &g_load_file_id, &loader) == EFI_SUCCESS
            && g_pxe->Revision == 0x00010000,
        L"it loads files as well"
    );
}

static BOOLEAN all_answer(EFI_STATUS status)
{
    IP_ADDRESS address = g_router;
    IP_FILTER filter = {0};
    UINT64 size = 0;
    UINT16 port = 1;
    UINTN length = 1;
    UINT8 time_to_live = 1;

    return g_pxe->Dhcp(g_pxe, FALSE) == status && size_of("small.txt", &size) == status
        && g_pxe->Arp(g_pxe, &address, NULL) == status
        && g_pxe->UdpWrite(g_pxe, 0, &address, &port, NULL, NULL, NULL, NULL, NULL, &length, g_buffer) == status
        && g_pxe->UdpRead(g_pxe, 0, NULL, &port, &address, &port, NULL, NULL, &length, g_buffer) == status
        && g_pxe->SetIpFilter(g_pxe, &filter) == status && g_pxe->SetStationIp(g_pxe, &address, NULL) == status
        && g_pxe->SetParameters(g_pxe, NULL, NULL, &time_to_live, NULL, NULL) == status && g_pxe->Stop(g_pxe) == status;
}

static VOID check_start(VOID)
{
    const PXE_MODE* mode = g_pxe->Mode;

    check(all_answer(EFI_NOT_STARTED), L"nothing works before it is started");
    check(!mode->Ipv6Supported && g_pxe->Start(g_pxe, TRUE) == EFI_UNSUPPORTED && !mode->Started, L"there is no IPv6");

    check(
        g_pxe->Start(g_pxe, FALSE) == EFI_SUCCESS && mode->Started && !mode->UsingIpv6 && mode->AutoArp
            && !mode->SendGUID && mode->TTL == 64 && mode->ToS == 0 && !mode->DhcpAckReceived
            && !mode->DhcpDiscoverValid && !mode->MakeCallbacks && mode->RouteTableEntries == 0
            && mode->ArpCacheEntries == 0 && same(&mode->StationIp, &g_nowhere, 16) && *g_card_state == 2,
        L"it is started with the values it has to have, and the card is on"
    );

    check(g_pxe->Start(g_pxe, FALSE) == EFI_ALREADY_STARTED, L"it is started once");
}

static VOID check_address(VOID)
{
    const PXE_MODE* mode = g_pxe->Mode;
    const UINT8* value = NULL;
    const EFI_STATUS status = g_pxe->Dhcp(g_pxe, FALSE);

    check(
        status == EFI_SUCCESS && mode->DhcpAckReceived && mode->DhcpDiscoverValid && !mode->ProxyOfferReceived
            && same(&mode->StationIp, &g_machine, 4) && same(&mode->SubnetMask, &g_mask, 4),
        L"the network gives the machine an address"
    );

    check(
        mode->DhcpDiscover.Bytes[0] == 1 && mode->DhcpAck.Bytes[0] == 2
            && same(&mode->DhcpDiscover.Bytes[4], &mode->DhcpAck.Bytes[4], 4)
            && _byteswap_ulong(*(const UINT32*)&mode->DhcpAck.Bytes[236]) == DHCP_MAGIC
            && option_of(&mode->DhcpDiscover, 53, &value) == 1 && *value == 1
            && option_of(&mode->DhcpAck, 53, &value) == 1 && *value == 5,
        L"its question and the answer are kept"
    );

    check(
        option_of(&mode->DhcpDiscover, 60, &value) == 32 && same(value, "PXEClient:Arch:00007:UNDI:003016", 32)
            && option_of(&mode->DhcpDiscover, 93, &value) == 2 && value[0] == 0 && value[1] == 7
            && option_of(&mode->DhcpDiscover, 97, &value) == 17 && value[0] == 0,
        L"the question says that a PC of 64 bits wants to start from the network"
    );

    check(
        mode->RouteTableEntries == 1 && same(&mode->RouteTable[0].IpAddr, &g_nowhere, 16)
            && same(&mode->RouteTable[0].GwAddr, &g_router, 4) && mode->IpFilter.Filters == FOR_STATION
            && mode->IpFilter.IpCnt == 0,
        L"the way out is by the router, and what is for others does not come in"
    );
}

static VOID check_neighbours(VOID)
{
    const PXE_MODE* mode = g_pxe->Mode;
    static const UINT8 router_card[6] = {0x02, 0x00, 0x0A, 0x00, 0x02, 0x02};
    IP_ADDRESS address = g_router;
    MAC_ADDRESS card = {0};
    BOOLEAN listed = FALSE;
    const EFI_STATUS status = g_pxe->Arp(g_pxe, &address, &card);

    for (UINT32 i = 0; i < mode->ArpCacheEntries && i < 8; ++i)
    {
        listed = listed
            || (same(&mode->ArpCache[i].IpAddr, &g_router, 4) && same(&mode->ArpCache[i].MacAddr, router_card, 6));
    }

    check(
        status == EFI_SUCCESS && same(&card, router_card, 6) && listed,
        L"the card of the router is known by its address"
    );

    address.Bytes[3] = 77;

    check(
        g_pxe->Arp(g_pxe, &address, &card) == EFI_TIMEOUT && g_pxe->Arp(g_pxe, NULL, NULL) == EFI_INVALID_PARAMETER,
        L"that of nobody is not"
    );
}

static VOID check_files(VOID)
{
    const PXE_MODE* mode = g_pxe->Mode;
    static const char text[] = "A small file of the network.\n";
    UINT64 size = 0;
    UINTN block = BLOCK;

    check(size_of("small.txt", &size) == EFI_SUCCESS && size == sizeof(text) - 1, L"the size of a file is told");
    enter_elsewhere("small.txt", 10);
    size = 0;

    const EFI_STATUS elsewhere = size_of((const char*)ADDRESS_ELSEWHERE, &size);

    leave_elsewhere();

    check(
        elsewhere == EFI_SUCCESS && size == sizeof(text) - 1, L"its name is read where the caller's page tables have it"
    );

    size = sizeof(g_buffer);

    check(
        read("small.txt", &size, NULL) == EFI_SUCCESS && size == sizeof(text) - 1
            && same(g_buffer, text, sizeof(text) - 1),
        L"a small file comes"
    );

    size = sizeof(g_buffer);

    check(
        read("deep/big.bin", &size, NULL) == EFI_SUCCESS && size == BIG && is_big_file(BIG),
        L"a big one comes, out of a directory"
    );

    size = BIG;
    g_buffer[BIG] = 0x5A;

    check(
        read("deep/big.bin", &size, &block) == EFI_SUCCESS && size == BIG && is_big_file(BIG) && g_buffer[BIG] == 0x5A,
        L"it comes in the blocks that are asked for, and into no more than the buffer"
    );

    size = sizeof(g_buffer);

    check(
        read("blocks.bin", &size, &block) == EFI_SUCCESS && size == 4 * BLOCK && is_big_file(4 * BLOCK),
        L"a file of whole blocks has an end"
    );

    size = sizeof(g_buffer);
    check(read("empty.bin", &size, NULL) == EFI_SUCCESS && size == 0, L"an empty file has one as well");
    size = 100;
    g_buffer[100] = 0x5A;

    check(
        read("deep/big.bin", &size, NULL) == EFI_BUFFER_TOO_SMALL && size == BIG && g_buffer[100] == 0x5A,
        L"a buffer that is too small hears of the size"
    );

    size = sizeof(g_buffer);

    check(
        read("none.bin", &size, NULL) == EFI_TFTP_ERROR && mode->TftpErrorReceived
            && mode->TftpErrorCode == FILE_NOT_FOUND && mode->TftpErrorString[0] != 0,
        L"a file that is not there is an error, and the server's words are kept"
    );

    check(read("../outside.txt", &size, NULL) == EFI_TFTP_ERROR, L"no path leads out of the server's directory");
}

static VOID check_refused_files(VOID)
{
    IP_ADDRESS server = g_router;
    IP_ADDRESS nobody = g_nowhere;
    UINT64 size = sizeof(g_buffer);
    UINTN tiny = 4;

    check(
        g_pxe->Mtftp(g_pxe, 0, g_buffer, FALSE, &size, NULL, &server, "small.txt", NULL, FALSE) == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, 8, g_buffer, FALSE, &size, NULL, &server, "small.txt", NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, NULL, FALSE, &size, NULL, &server, "small.txt", NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, g_buffer, FALSE, NULL, NULL, &server, "small.txt", NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, g_buffer, FALSE, &size, NULL, NULL, "small.txt", NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, g_buffer, FALSE, &size, NULL, &nobody, "small.txt", NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, g_buffer, FALSE, &size, NULL, &server, NULL, NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, g_buffer, FALSE, &size, &tiny, &server, "small.txt", NULL, FALSE)
                == EFI_INVALID_PARAMETER
            && g_pxe->Mtftp(g_pxe, TFTP_READ, NULL, FALSE, &size, NULL, &server, "small.txt", NULL, TRUE)
                == EFI_INVALID_PARAMETER,
        L"what makes no sense is refused"
    );

    server.Bytes[3] = 77;

    check(
        g_pxe->Mtftp(g_pxe, TFTP_SIZE, NULL, FALSE, &size, NULL, &server, "small.txt", NULL, FALSE) == EFI_TIMEOUT,
        L"a server that is not there does not answer"
    );
}

static VOID check_datagrams(VOID)
{
    IP_ADDRESS from = {0};
    IP_ADDRESS to = {0};
    UINT16 own = 5353;
    UINT16 other = 0;
    UINTN header = 12;
    UINTN size = sizeof(g_buffer);
    UINT8 start[12] = {0};
    BOOLEAN sent = ask_for_name(&own) == EFI_SUCCESS;

    EFI_STATUS status = g_pxe->UdpRead(
        g_pxe, ANY_SOURCE | ANY_SOURCE_PORT, NULL, &own, &from, &other, &header, start, &size, g_buffer
    );

    check(
        sent && status == EFI_SUCCESS && same(&from, &g_name_server, 4) && other == NAME_PORT && header == 12
            && start[0] == 0x12 && start[1] == 0x34 && (start[2] & 0x80) != 0 && start[7] == 1 && size > 16,
        L"a question goes out in two pieces, and the answer comes in two"
    );

    size = sizeof(g_buffer);
    sent = ask_for_name(&own) == EFI_SUCCESS;

    status = g_pxe->UdpRead(
        g_pxe,
        ANY_SOURCE | ANY_SOURCE_PORT | ANY_DESTINATION | ANY_DESTINATION_PORT,
        &to,
        &other,
        NULL,
        NULL,
        NULL,
        NULL,
        &size,
        g_buffer
    );

    check(
        sent && status == EFI_SUCCESS && same(&to, &g_machine, 4) && other == own && g_buffer[0] == 0x12,
        L"who takes everything hears where it was sent to"
    );

    size = 8;
    sent = ask_for_name(&own) == EFI_SUCCESS;
    status = g_pxe->UdpRead(g_pxe, ANY_SOURCE | ANY_SOURCE_PORT, NULL, &own, NULL, NULL, NULL, NULL, &size, g_buffer);

    check(
        sent && status == EFI_BUFFER_TOO_SMALL && size > 28,
        L"a buffer that is too small for a datagram hears of its size"
    );

    own = 0;
    sent = ask_for_name_from(ANY_SOURCE_PORT, &own) == EFI_SUCCESS && own >= 1024;
    size = sizeof(g_buffer);
    from = g_router;
    other = NAME_PORT;
    status = g_pxe->UdpRead(g_pxe, 0, NULL, &own, &from, &other, NULL, NULL, &size, g_buffer);
    check(status == EFI_TIMEOUT, L"what another one sends is not taken for the answer");
    from = g_name_server;
    size = sizeof(g_buffer);

    check(
        sent && ask_for_name(&own) == EFI_SUCCESS
            && g_pxe->UdpRead(g_pxe, 0, NULL, &own, &from, &other, NULL, NULL, &size, g_buffer) == EFI_SUCCESS,
        L"and what the right one sends is, to a port that was picked"
    );
}

static VOID check_refused_datagrams(VOID)
{
    IP_ADDRESS server = g_router;
    UINT16 port = 9;
    UINTN zero = 0;
    UINTN size = 16;
    UINTN huge = 1473;

    check(
        g_pxe->UdpWrite(g_pxe, 0, NULL, &port, NULL, NULL, NULL, NULL, NULL, &size, g_buffer) == EFI_INVALID_PARAMETER
            && g_pxe->UdpWrite(g_pxe, 0, &server, NULL, NULL, NULL, NULL, NULL, NULL, &size, g_buffer)
                == EFI_INVALID_PARAMETER
            && g_pxe->UdpWrite(g_pxe, 0, &server, &port, NULL, NULL, NULL, &zero, g_buffer, &size, g_buffer)
                == EFI_INVALID_PARAMETER
            && g_pxe->UdpWrite(g_pxe, 0, &server, &port, NULL, NULL, NULL, NULL, NULL, NULL, g_buffer)
                == EFI_INVALID_PARAMETER
            && g_pxe->UdpWrite(g_pxe, 0, &server, &port, NULL, NULL, NULL, NULL, NULL, &huge, g_buffer)
                == EFI_BAD_BUFFER_SIZE,
        L"a datagram that cannot be is not sent"
    );

    check(
        g_pxe->UdpRead(g_pxe, 0, NULL, NULL, &server, &port, NULL, NULL, &size, g_buffer) == EFI_INVALID_PARAMETER
            && g_pxe->UdpRead(g_pxe, 0, NULL, &port, NULL, &port, NULL, NULL, &size, g_buffer) == EFI_INVALID_PARAMETER
            && g_pxe->UdpRead(g_pxe, 0, NULL, &port, &server, NULL, NULL, NULL, &size, g_buffer)
                == EFI_INVALID_PARAMETER
            && g_pxe->UdpRead(g_pxe, 0, NULL, &port, &server, &port, NULL, NULL, NULL, g_buffer)
                == EFI_INVALID_PARAMETER,
        L"and none is waited for that nothing tells from others"
    );
}

static VOID check_settings(VOID)
{
    const PXE_MODE* mode = g_pxe->Mode;
    IP_FILTER filter = {0};

    filter.Filters = PROMISCUOUS | FOR_ALL;

    check(
        g_pxe->SetIpFilter(g_pxe, NULL) == EFI_INVALID_PARAMETER
            && g_pxe->SetIpFilter(g_pxe, &filter) == EFI_INVALID_PARAMETER,
        L"who takes everything takes nothing else"
    );

    filter.Filters = FOR_STATION | FOR_ALL;
    filter.IpCnt = 1;
    filter.IpList[0].Bytes[0] = 224;
    filter.IpList[0].Bytes[3] = 1;

    check(
        g_pxe->SetIpFilter(g_pxe, &filter) == EFI_SUCCESS && same(&mode->IpFilter, &filter, sizeof(filter)),
        L"the filters are changed"
    );

    UINT16 own = 5353;
    UINT16 other = 0;
    UINTN size = sizeof(g_buffer);

    check(
        ask_for_name(&own) == EFI_SUCCESS
            && g_pxe->UdpRead(
                   g_pxe,
                   USE_FILTER | ANY_SOURCE | ANY_SOURCE_PORT,
                   NULL,
                   &own,
                   NULL,
                   &other,
                   NULL,
                   NULL,
                   &size,
                   g_buffer
               ) == EFI_SUCCESS,
        L"what they let in comes"
    );

    filter.Filters = FOR_ALL;
    filter.IpCnt = 0;
    size = sizeof(g_buffer);

    check(
        g_pxe->SetIpFilter(g_pxe, &filter) == EFI_SUCCESS && ask_for_name(&own) == EFI_SUCCESS
            && g_pxe->UdpRead(
                   g_pxe, USE_FILTER | ANY_SOURCE | ANY_SOURCE_PORT, NULL, &own, NULL, NULL, NULL, NULL, &size, g_buffer
               ) == EFI_TIMEOUT,
        L"and nothing else does"
    );

    UINT8 none = 0;
    UINT8 time_to_live = 32;
    UINT8 service = 0x10;
    BOOLEAN yes = TRUE;

    check(
        g_pxe->SetParameters(g_pxe, NULL, NULL, &none, NULL, NULL) == EFI_INVALID_PARAMETER
            && g_pxe->SetParameters(g_pxe, NULL, NULL, NULL, NULL, &yes) == EFI_INVALID_PARAMETER && mode->TTL == 64
            && !mode->MakeCallbacks,
        L"a packet lives for a moment at least, and nobody is called who is not there"
    );

    check(
        g_pxe->SetParameters(g_pxe, NULL, &yes, &time_to_live, &service, NULL) == EFI_SUCCESS && mode->AutoArp
            && mode->SendGUID && mode->TTL == 32 && mode->ToS == 0x10
            && size_of("small.txt", &(UINT64){0}) == EFI_SUCCESS,
        L"the headers of the packets are the program's"
    );

    IP_ADDRESS address = g_machine;
    IP_ADDRESS mask = g_mask;
    IP_ADDRESS broken = {{255, 0, 255, 0}};

    address.Bytes[3] = 15;

    check(
        g_pxe->SetStationIp(g_pxe, NULL, &broken) == EFI_INVALID_PARAMETER
            && g_pxe->SetStationIp(g_pxe, &filter.IpList[0], NULL) == EFI_INVALID_PARAMETER
            && g_pxe->SetStationIp(g_pxe, &address, &mask) == EFI_SUCCESS && same(&mode->StationIp, &address, 4),
        L"an address and a mask have to be such"
    );

    static PACKET packet;
    packet.Bytes[0] = 0xAB;
    packet.Bytes[1471] = 0xCD;

    check(
        g_pxe->SetPackets(g_pxe, NULL, NULL, NULL, NULL, &yes, NULL, NULL, NULL, NULL, NULL, &packet, NULL)
                == EFI_SUCCESS
            && mode->PxeReplyReceived && !mode->PxeBisReplyReceived && same(&mode->PxeReply, &packet, sizeof(packet))
            && mode->DhcpAck.Bytes[0] == 2 && mode->PxeBisReply.Bytes[0] == 0,
        L"a program puts packets of its own in the place of those the firmware kept"
    );
}

static UINT32 EFIAPI
count_packet(PXE_CALLBACK* callback, UINT32 function, BOOLEAN received, UINT32 length, PACKET* packet)
{
    (VOID) callback;

    if (function < 8 && packet != NULL && length != 0)
    {
        ++g_calls[function];
        g_received += received ? 1 : 0;
    }

    return function == g_ends_at ? ENDS : GOES_ON;
}

static VOID check_callback(VOID)
{
    static PXE_CALLBACK callback = {0x00010000, count_packet};
    BOOLEAN yes = TRUE;
    UINT64 size = sizeof(g_buffer);
    UINTN block = BLOCK;
    UINT16 own = 5353;

    g_system->BootServices->InstallProtocolInterface(&g_handle, &g_callback_id, 0, &callback);

    check(
        g_pxe->SetParameters(g_pxe, NULL, NULL, NULL, NULL, &yes) == EFI_SUCCESS && g_pxe->Mode->MakeCallbacks,
        L"a program can be told of every packet"
    );

    check(
        read("blocks.bin", &size, &block) == EFI_SUCCESS && g_calls[ON_TFTP] >= 5 && g_received == g_calls[ON_TFTP],
        L"it hears of each block of a file"
    );

    check(
        g_pxe->Dhcp(g_pxe, FALSE) == EFI_SUCCESS && g_calls[ON_DHCP] == 3,
        L"of the questions for an address and the answers"
    );

    UINTN length = sizeof(g_buffer);

    check(
        ask_for_name(&own) == EFI_SUCCESS && g_calls[ON_UDP_WRITE] == 1
            && g_pxe->UdpRead(
                   g_pxe, ANY_SOURCE | ANY_SOURCE_PORT, NULL, &own, NULL, NULL, NULL, NULL, &length, g_buffer
               ) == EFI_SUCCESS
            && g_calls[ON_UDP_READ] == 1,
        L"and of a datagram"
    );

    IP_ADDRESS server = g_router;

    size = 0;

    check(
        g_pxe->Mtftp(g_pxe, TFTP_READ, NULL, FALSE, &size, NULL, &server, "deep/big.bin", NULL, TRUE) == EFI_SUCCESS
            && size == BIG,
        L"who only wants to hear of the blocks needs no buffer"
    );

    g_ends_at = ON_TFTP;
    size = sizeof(g_buffer);

    const EFI_STATUS file = read("deep/big.bin", &size, NULL);

    g_ends_at = ON_DHCP;

    const EFI_STATUS address = g_pxe->Dhcp(g_pxe, FALSE);

    g_ends_at = ON_UDP_WRITE;

    check(
        file == EFI_ABORTED && address == EFI_ABORTED && ask_for_name(&own) == EFI_ABORTED,
        L"and it can end what is under way"
    );

    g_ends_at = 0;
    g_system->BootServices->UninstallProtocolInterface(g_handle, &g_callback_id, &callback);
    size = sizeof(g_buffer);
    check(read("small.txt", &size, NULL) == EFI_SUCCESS, L"what it began goes on without it");
}

static VOID check_loader(EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    static const UINT8 end[] = {0x7F, 0xFF, 4, 0};
    LOAD_FILE* loader = NULL;
    UINTN size = 0;

    g_system->BootServices->HandleProtocol(g_handle, &g_load_file_id, (VOID**)&loader);

    check(
        loader->LoadFile(loader, end, FALSE, &size, NULL) == EFI_UNSUPPORTED
            && loader->LoadFile(loader, NULL, TRUE, &size, NULL) == EFI_INVALID_PARAMETER
            && loader->LoadFile(loader, end, TRUE, NULL, NULL) == EFI_INVALID_PARAMETER,
        L"what is loaded from here is what a machine starts with"
    );

    if (loaded->DeviceHandle != g_handle)
    {
        check(
            loader->LoadFile(loader, end, TRUE, &size, NULL) == EFI_NOT_FOUND && !g_pxe->Mode->Started
                && *g_card_state == 0,
            L"a network that names no file to start with has none"
        );

        return;
    }

    UINT8* file = NULL;
    const EFI_STATUS asked = loader->LoadFile(loader, end, TRUE, &size, NULL);
    const UINTN told = size;

    g_system->BootServices->AllocatePool(EfiLoaderData, size + 1, (VOID**)&file);

    check(
        asked == EFI_BUFFER_TOO_SMALL && told > 0x1000
            && loader->LoadFile(loader, end, TRUE, &size, file) == EFI_SUCCESS && size == told && file[0] == 'M'
            && file[1] == 'Z' && g_pxe->Mode->Started,
        L"the file the network names is loaded"
    );

    g_system->BootServices->FreePool(file);
    g_pxe->Stop(g_pxe);
}

static VOID check_stop(VOID)
{
    check(
        g_pxe->Stop(g_pxe) == EFI_SUCCESS && !g_pxe->Mode->Started && *g_card_state == 0 && all_answer(EFI_NOT_STARTED),
        L"it is stopped, and the card is off again"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;

    if (loaded->LoadOptionsSize != 0 && *(const CHAR16*)loaded->LoadOptions == L'r')
    {
        g_system->RuntimeServices->ResetSystem(0, EFI_SUCCESS, 0, NULL);
    }

    UINTN count = 0;
    EFI_HANDLE* handles = NULL;
    const EFI_STATUS status = g_system->BootServices->LocateHandleBuffer(2, &g_pxe_id, NULL, &count, &handles);

    if (!has_card())
    {
        check(status == EFI_NOT_FOUND, L"without a network card a machine does not start from the network");
        return;
    }

    check(status == EFI_SUCCESS && count == 1, L"the card has a protocol to start from the network by");

    if (status != EFI_SUCCESS)
    {
        return;
    }

    g_handle = handles[0];
    g_system->BootServices->FreePool(handles);
    g_system->BootServices->HandleProtocol(g_handle, &g_pxe_id, (VOID**)&g_pxe);

    VOID* card = NULL;
    g_system->BootServices->LocateProtocol(&g_snp_id, NULL, &card);
    g_card_state = *(UINT32**)((UINT8*)card + 0x78);

    check_handle();
    check_start_from_network(loaded);
    check_start();
    check_address();
    check_neighbours();
    check_files();
    check_refused_files();
    check_datagrams();
    check_refused_datagrams();
    check_settings();
    check_callback();
    check_stop();
    check_loader(loaded);
}
