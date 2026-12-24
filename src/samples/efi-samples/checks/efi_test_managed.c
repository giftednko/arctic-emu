#include "efi_checks.h"

// The frames of the network card as programs share them (ManagedNetwork; UEFI 2.10, 25.1). The questions are those of
// ARP (RFC 826), which the router of the emulator's own network answers.

enum
{
    ARP = 0x0806,
    IPV4 = 0x0800,
    HEADER = 14,
};

typedef struct
{
    UINT8 Bytes[32];
} CARD;

typedef struct
{
    UINT32 ReceivedQueueTimeoutValue;
    UINT32 TransmitQueueTimeoutValue;
    UINT16 ProtocolTypeFilter;

    BOOLEAN EnableUnicastReceive;
    BOOLEAN EnableMulticastReceive;
    BOOLEAN EnableBroadcastReceive;
    BOOLEAN EnablePromiscuousReceive;

    BOOLEAN FlushQueuesOnReset;
    BOOLEAN EnableReceiveTimestamps;
    BOOLEAN DisableBackgroundPolling;
} CONFIG;

typedef struct
{
    UINT8 Time[16];
    EFI_EVENT Recycle;
    UINT32 PacketLength;
    UINT32 HeaderLength;
    UINT32 AddressLength;
    UINT32 DataLength;
    BOOLEAN BroadcastFlag;
    BOOLEAN MulticastFlag;
    BOOLEAN PromiscuousFlag;
    UINT16 ProtocolType;
    UINT8* DestinationAddress;
    UINT8* SourceAddress;
    UINT8* MediaHeader;
    UINT8* PacketData;
} TAKES;

typedef struct
{
    UINT32 Length;
    VOID* Buffer;
} FRAGMENT;

typedef struct
{
    CARD* DestinationAddress;
    CARD* SourceAddress;
    UINT16 ProtocolType;
    UINT32 DataLength;
    UINT16 HeaderLength;
    UINT16 FragmentCount;
    FRAGMENT Fragments[2];
} SENDS;

typedef struct
{
    EFI_EVENT Event;
    EFI_STATUS Status;
    VOID* Packet;
} TOKEN;

// EFI_SIMPLE_NETWORK_MODE (UEFI 2.10, 24.1) up to the card's address.
typedef struct
{
    UINT32 State;
    UINT32 HwAddressSize;
    UINT32 Limits[8];
    CARD Groups[16];
    CARD CurrentAddress;
    UINT8 Rest[0x100];
} CARD_MODE;

typedef struct NETWORK NETWORK;

struct NETWORK
{
    EFI_STATUS(EFIAPI* GetModeData)(NETWORK* This, CONFIG* config, CARD_MODE* card);
    EFI_STATUS(EFIAPI* Configure)(NETWORK* This, CONFIG* config);
    EFI_STATUS(EFIAPI* McastIpToMac)(NETWORK* This, BOOLEAN ipv6, VOID* ip, CARD* card);
    EFI_STATUS(EFIAPI* Groups)(NETWORK* This, BOOLEAN join, CARD* card);
    EFI_STATUS(EFIAPI* Transmit)(NETWORK* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Receive)(NETWORK* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Cancel)(NETWORK* This, TOKEN* token);
    EFI_STATUS(EFIAPI* Poll)(NETWORK* This);
};

typedef struct BINDING BINDING;

struct BINDING
{
    EFI_STATUS(EFIAPI* CreateChild)(BINDING* This, EFI_HANDLE* child);
    EFI_STATUS(EFIAPI* DestroyChild)(BINDING* This, EFI_HANDLE child);
};

static CARD_MODE g_mode;
static UINT8 g_own[6];

static EFI_GUID g_sharing_id = {0xF36FF770, 0xA7E1, 0x42CF, {0x9E, 0xD2, 0x56, 0xF0, 0xF2, 0x71, 0xF4, 0x4C}};
static EFI_GUID g_network_id = {0x7AB33A91, 0xACE5, 0x4326, {0xB5, 0x72, 0xE7, 0xEE, 0x33, 0xD3, 0x9F, 0x16}};

static UINT8 g_question[] = {0, 1, 8, 0, 6, 4, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 10, 0, 2, 2};
static CARD g_everybody = {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};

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

static EFI_EVENT new_event(VOID)
{
    EFI_EVENT event = NULL;
    g_system->BootServices->CreateEvent(0, 0, NULL, NULL, &event);

    return event;
}

static EFI_STATUS outcome(TOKEN* token)
{
    UINTN index = 0;
    g_system->BootServices->WaitForEvent(1, &token->Event, &index);

    return token->Status;
}

static NETWORK* child_of(BINDING* binding, EFI_HANDLE* handle)
{
    NETWORK* network = NULL;

    *handle = NULL;

    if (binding->CreateChild(binding, handle) == EFI_SUCCESS)
    {
        g_system->BootServices->HandleProtocol(*handle, &g_network_id, (VOID**)&network);
    }

    return network;
}

static VOID check_settings(NETWORK* network)
{
    CONFIG config = {.ProtocolTypeFilter = ARP, .EnableUnicastReceive = TRUE, .EnableBroadcastReceive = TRUE};
    CONFIG told = {0};
    TOKEN token = {.Event = new_event()};

    check(
        network->Receive(network, &token) == EFI_NOT_STARTED && network->Poll(network) == EFI_NOT_STARTED
            && network->GetModeData(network, &told, &g_mode) == EFI_NOT_STARTED,
        L"a child that is not configured does nothing"
    );

    check(
        network->Configure(network, &config) == EFI_SUCCESS
            && network->GetModeData(network, &told, &g_mode) == EFI_SUCCESS && same(&told, &config, sizeof(config)),
        L"it tells how it is configured"
    );

    for (UINTN i = 0; i < sizeof(g_own); ++i)
    {
        g_own[i] = g_mode.CurrentAddress.Bytes[i];
        g_question[8 + i] = g_own[i];
    }

    check(g_mode.State == 2 && g_mode.HwAddressSize == 6 && (g_own[0] & 1) == 0, L"and what the card is");
    g_system->BootServices->CloseEvent(token.Event);
}

static VOID check_groups(NETWORK* network)
{
    UINT8 group[4] = {239, 129, 2, 3};
    UINT8 nobody[4] = {10, 0, 2, 2};
    const UINT8 wanted[6] = {0x01, 0x00, 0x5E, 0x01, 0x02, 0x03};
    CARD card = {{0}};

    check(
        network->McastIpToMac(network, FALSE, group, &card) == EFI_SUCCESS && same(&card, wanted, 6)
            && network->McastIpToMac(network, FALSE, nobody, &card) == EFI_INVALID_PARAMETER,
        L"a group has an address of the card's kind"
    );

    check(
        network->Groups(network, TRUE, &card) == EFI_SUCCESS
            && network->Groups(network, TRUE, &card) == EFI_ALREADY_STARTED
            && network->Groups(network, FALSE, &card) == EFI_SUCCESS
            && network->Groups(network, FALSE, &card) == EFI_NOT_FOUND,
        L"which is joined once and left once"
    );

    card.Bytes[0] = 0;

    check(
        network->Groups(network, TRUE, &card) == EFI_INVALID_PARAMETER
            && network->Groups(network, TRUE, NULL) == EFI_INVALID_PARAMETER
            && network->Groups(network, FALSE, NULL) == EFI_SUCCESS,
        L"and one's own is none"
    );
}

static SENDS question(VOID)
{
    SENDS sends = {
        .DestinationAddress = &g_everybody,
        .ProtocolType = ARP,
        .DataLength = sizeof(g_question),
        .FragmentCount = 2,
    };

    sends.Fragments[0].Length = 8;
    sends.Fragments[0].Buffer = g_question;
    sends.Fragments[1].Length = sizeof(g_question) - 8;
    sends.Fragments[1].Buffer = g_question + 8;

    return sends;
}

static BOOLEAN is_answer(const TAKES* came)
{
    static const UINT8 router[4] = {10, 0, 2, 2};

    return came->ProtocolType == ARP && same(came->DestinationAddress, g_own, 6) && came->PacketData[7] == 2
        && same(came->PacketData + 8, came->SourceAddress, 6) && same(came->PacketData + 14, router, 4);
}

static VOID check_frames(NETWORK* network, NETWORK* other)
{
    CONFIG config = {.ProtocolTypeFilter = IPV4, .EnableUnicastReceive = TRUE};
    other->Configure(other, &config);

    SENDS sends = question();
    TOKEN sent = {.Event = new_event(), .Packet = &sends};
    TOKEN taken = {.Event = new_event()};
    TOKEN second = {.Event = new_event()};

    check(
        network->Receive(network, &taken) == EFI_SUCCESS && taken.Status == EFI_NOT_READY
            && network->Receive(network, &taken) == EFI_ACCESS_DENIED && other->Receive(other, &second) == EFI_SUCCESS,
        L"a token is under way once"
    );

    check(
        network->Transmit(network, &sent) == EFI_SUCCESS && outcome(&sent) == EFI_SUCCESS,
        L"a packet goes out in pieces"
    );

    const EFI_STATUS status = outcome(&taken);
    const TAKES* came = (const TAKES*)taken.Packet;

    check(status == EFI_SUCCESS && is_answer(came), L"and is answered");

    check(
        came->HeaderLength == HEADER && came->AddressLength == 6 && came->PacketLength == came->DataLength + HEADER
            && came->DataLength >= sizeof(g_question) && came->MediaHeader == came->DestinationAddress
            && came->SourceAddress == came->MediaHeader + 6 && came->PacketData == came->MediaHeader + HEADER
            && !came->BroadcastFlag && !came->MulticastFlag && !came->PromiscuousFlag,
        L"the frame is taken apart as it came"
    );

    check(g_system->BootServices->SignalEvent(came->Recycle) == EFI_SUCCESS, L"and given back");

    check(
        second.Status == EFI_NOT_READY && other->Cancel(other, &second) == EFI_SUCCESS
            && outcome(&second) == EFI_ABORTED && other->Cancel(other, &second) == EFI_NOT_FOUND,
        L"who wants packets of another kind did not get it"
    );

    static UINT8 frame[HEADER + sizeof(g_question)];

    for (UINTN i = 0; i < sizeof(frame); ++i)
    {
        frame[i] = i < 6 ? 0xFF : i < 12 ? g_own[i - 6] : i == 12 ? 0x08 : i == 13 ? 0x06 : g_question[i - HEADER];
    }

    config.ProtocolTypeFilter = 0;
    config.EnablePromiscuousReceive = TRUE;
    other->Configure(other, &config);
    other->Receive(other, &second);
    network->Receive(network, &taken);

    sends = (SENDS){.DataLength = sizeof(g_question), .HeaderLength = HEADER, .FragmentCount = 1};
    sends.Fragments[0].Length = sizeof(frame);
    sends.Fragments[0].Buffer = frame;

    check(
        network->Transmit(network, &sent) == EFI_SUCCESS && outcome(&taken) == EFI_SUCCESS
            && is_answer((const TAKES*)taken.Packet),
        L"a frame may have its header with it"
    );

    check(
        outcome(&second) == EFI_SUCCESS && is_answer((const TAKES*)second.Packet)
            && ((const TAKES*)second.Packet)->PromiscuousFlag && second.Packet != taken.Packet,
        L"who wants all gets it too"
    );

    sends = question();
    sends.HeaderLength = HEADER;

    const BOOLEAN header_twice = network->Transmit(network, &sent) == EFI_INVALID_PARAMETER;

    sends = question();
    sends.DataLength = 5;

    const BOOLEAN wrong_length = network->Transmit(network, &sent) == EFI_INVALID_PARAMETER;

    sends = question();
    sends.FragmentCount = 0;

    check(
        header_twice && wrong_length && network->Transmit(network, &sent) == EFI_INVALID_PARAMETER
            && network->Transmit(network, NULL) == EFI_INVALID_PARAMETER,
        L"what is no frame is not sent"
    );

    network->Receive(network, &taken);

    check(
        network->Configure(network, NULL) == EFI_SUCCESS && outcome(&taken) == EFI_ABORTED
            && network->Transmit(network, &sent) == EFI_NOT_STARTED,
        L"a reset ends it all"
    );

    g_system->BootServices->CloseEvent(sent.Event);
    g_system->BootServices->CloseEvent(taken.Event);
    g_system->BootServices->CloseEvent(second.Event);
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    BINDING* binding = NULL;
    const EFI_STATUS status = g_system->BootServices->LocateProtocol(&g_sharing_id, NULL, (VOID**)&binding);

    if (status != EFI_SUCCESS)
    {
        check(status == EFI_NOT_FOUND, L"without a network card nothing shares one");
        return;
    }

    EFI_HANDLE first = NULL;
    EFI_HANDLE second = NULL;
    NETWORK* network = child_of(binding, &first);
    NETWORK* other = child_of(binding, &second);

    check(network != NULL && other != NULL && first != second, L"each who shares the card is a handle of its own");
    check_settings(network);
    check_groups(network);
    check_frames(network, other);

    VOID* gone = NULL;

    check(
        binding->DestroyChild(binding, first) == EFI_SUCCESS && binding->DestroyChild(binding, second) == EFI_SUCCESS
            && g_system->BootServices->HandleProtocol(first, &g_network_id, &gone) != EFI_SUCCESS,
        L"and goes"
    );
}
