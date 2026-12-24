#include "efi_checks.h"

#include <intrin.h>

// The firmware's driver of the network card, by the protocol a program has it as (UEFI 2.10, 24.1). A machine that was
// not given a card has one answer, that there is none.

enum
{
    CARD_DEVICE = 3,
    STOPPED = 0,
    STARTED = 1,
    INITIALIZED = 2,
    UNICAST = 0x01,
    MULTICAST = 0x02,
    BROADCAST = 0x04,
    PROMISCUOUS = 0x08,
    PROMISCUOUS_MULTICAST = 0x10,
    RECEIVE_INTERRUPT = 1,
    TRANSMIT_INTERRUPT = 2,
    ETHERNET = 14,
    LARGEST = 1514,
    QUESTION = 28,
    ADDRESS_QUESTIONS = 0x0806,
    RECEIVE_CONTROL = 0x0100,
    LOOPS_BACK = 0xC0,
    RECEIVED_GOOD = 1,
    RECEIVED_UNICAST = 5,
    SENT_TOTAL = 10,
    SENT_UNICAST = 15,
    SENT_BROADCAST = 16,
    SENT_MULTICAST = 17,
    SENT_BYTES = 19,
    STATISTICS = 26,
};

#define ROUTER  0x0A000202U
#define MACHINE 0x0A00020FU

typedef struct
{
    UINT8 Bytes[32];
} MAC_ADDRESS;

typedef struct
{
    UINT32 State;
    UINT32 HwAddressSize;
    UINT32 MediaHeaderSize;
    UINT32 MaxPacketSize;
    UINT32 NvRamSize;
    UINT32 NvRamAccessSize;
    UINT32 ReceiveFilterMask;
    UINT32 ReceiveFilterSetting;
    UINT32 MaxMCastFilterCount;
    UINT32 MCastFilterCount;
    MAC_ADDRESS MCastFilter[16];
    MAC_ADDRESS CurrentAddress;
    MAC_ADDRESS BroadcastAddress;
    MAC_ADDRESS PermanentAddress;
    UINT8 IfType;
    BOOLEAN MacAddressChangeable;
    BOOLEAN MultipleTxSupported;
    BOOLEAN MediaPresentSupported;
    BOOLEAN MediaPresent;
} SNP_MODE;

typedef struct SNP SNP;

struct SNP
{
    UINT64 Revision;

    EFI_STATUS(EFIAPI* Start)(SNP* This);
    EFI_STATUS(EFIAPI* Stop)(SNP* This);
    EFI_STATUS(EFIAPI* Initialize)(SNP* This, UINTN ExtraRxBufferSize, UINTN ExtraTxBufferSize);
    EFI_STATUS(EFIAPI* Reset)(SNP* This, BOOLEAN ExtendedVerification);
    EFI_STATUS(EFIAPI* Shutdown)(SNP* This);

    EFI_STATUS(EFIAPI* ReceiveFilters)(
        SNP* This,
        UINT32 Enable,
        UINT32 Disable,
        BOOLEAN ResetMCastFilter,
        UINTN MCastFilterCnt,
        MAC_ADDRESS* MCastFilter
    );

    EFI_STATUS(EFIAPI* StationAddress)(SNP* This, BOOLEAN Reset, MAC_ADDRESS* New);
    EFI_STATUS(EFIAPI* Statistics)(SNP* This, BOOLEAN Reset, UINTN* StatisticsSize, UINT64* StatisticsTable);
    EFI_STATUS(EFIAPI* MCastIpToMac)(SNP* This, BOOLEAN IPv6, UINT8* IP, MAC_ADDRESS* MAC);
    EFI_STATUS(EFIAPI* NvData)(SNP* This, BOOLEAN ReadWrite, UINTN Offset, UINTN BufferSize, VOID* Buffer);
    EFI_STATUS(EFIAPI* GetStatus)(SNP* This, UINT32* InterruptStatus, VOID** TxBuf);

    EFI_STATUS(EFIAPI* Transmit)(
        SNP* This,
        UINTN HeaderSize,
        UINTN BufferSize,
        VOID* Buffer,
        MAC_ADDRESS* SrcAddr,
        MAC_ADDRESS* DestAddr,
        UINT16* Protocol
    );

    EFI_STATUS(EFIAPI* Receive)(
        SNP* This,
        UINTN* HeaderSize,
        UINTN* BufferSize,
        VOID* Buffer,
        MAC_ADDRESS* SrcAddr,
        MAC_ADDRESS* DestAddr,
        UINT16* Protocol
    );

    EFI_EVENT WaitForPacket;
    SNP_MODE* Mode;
};

static EFI_GUID g_snp_id = {0xA19832B9, 0xAC25, 0x11D3, {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
static SNP* g_snp;
static UINT8 g_out[2048];
static UINT8 g_in[2048];
static UINT8 g_map[0x8000];
static MAC_ADDRESS g_router;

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

static VOID copy(VOID* to, const VOID* from, UINTN size)
{
    for (UINTN i = 0; i < size; ++i)
    {
        ((UINT8*)to)[i] = ((const UINT8*)from)[i];
    }
}

static VOID put32(UINT8* at, UINT32 value)
{
    at[0] = (UINT8)(value >> 24);
    at[1] = (UINT8)(value >> 16);
    at[2] = (UINT8)(value >> 8);
    at[3] = (UINT8)value;
}

static UINT32 configuration(UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (CARD_DEVICE << 11) | offset);
    return __indword(0xCFC);
}

static UINTN free_memory(VOID)
{
    UINTN size = sizeof(g_map);
    UINTN key = 0;
    UINTN step = 0;
    UINT32 version = 0;
    UINTN pages = 0;

    if (g_system->BootServices->GetMemoryMap(&size, (EFI_MEMORY_DESCRIPTOR*)g_map, &key, &step, &version)
        != EFI_SUCCESS)
    {
        return 0;
    }

    for (UINTN at = 0; at < size; at += step)
    {
        const EFI_MEMORY_DESCRIPTOR* entry = (const EFI_MEMORY_DESCRIPTOR*)(g_map + at);
        pages += entry->Type == EfiConventionalMemory ? (UINTN)entry->NumberOfPages : 0;
    }

    return pages;
}

static VOID check_handle(VOID)
{
    EFI_GUID path_id = EFI_DEVICE_PATH_PROTOCOL_GUID;
    EFI_HANDLE* handles = NULL;
    UINTN count = 0;

    g_system->BootServices->LocateHandleBuffer(ByProtocol, &g_snp_id, NULL, &count, &handles);

    UINT8* path = NULL;

    if (count != 0)
    {
        g_system->BootServices->HandleProtocol(handles[0], &path_id, (VOID**)&path);
    }

    // PciRoot(0x0)/Pci(0x3,0x0)/MAC(...,0x1), as 10.3.2.1, 10.3.3.2 and 10.3.4.11 have the nodes.
    static const UINT8 bus[] = {
        2, 1, 12, 0, 0xD0, 0x41, 0x03, 0x0A, 0, 0, 0, 0, 1, 1, 6, 0, 0, CARD_DEVICE, 3, 11, 37, 0,
    };

    static const UINT8 end[] = {1, 0x7F, 0xFF, 4, 0};

    check(
        path != NULL && same(path, bus, sizeof(bus)) && same(path + sizeof(bus), &g_snp->Mode->PermanentAddress, 32)
            && same(path + sizeof(bus) + 32, end, sizeof(end)),
        L"the path of the first handle that has the protocol ends with the card's address"
    );

    g_system->BootServices->FreePool(handles);
}

static VOID check_mode(VOID)
{
    const SNP_MODE* mode = g_snp->Mode;
    BOOLEAN zero = TRUE;
    BOOLEAN everybody = TRUE;

    for (UINTN i = 0; i < 32; ++i)
    {
        zero = zero && (i < 6 || mode->CurrentAddress.Bytes[i] == 0);
        everybody = everybody && mode->BroadcastAddress.Bytes[i] == (i < 6 ? 0xFF : 0);
    }

    check(
        g_snp->Revision == 0x00010000 && mode->State == STOPPED && mode->HwAddressSize == 6
            && mode->MediaHeaderSize == ETHERNET && mode->MaxPacketSize == 1500 && mode->IfType == 1
            && mode->ReceiveFilterSetting == 0 && mode->MCastFilterCount == 0 && mode->MaxMCastFilterCount == 16,
        L"the mode is that of an Ethernet card nobody has started"
    );

    check(
        zero && everybody && (mode->CurrentAddress.Bytes[0] & 1) == 0
            && same(&mode->CurrentAddress, &mode->PermanentAddress, 32),
        L"the mode has the card's address and everybody's"
    );

    check(
        mode->ReceiveFilterMask == 0x1F && mode->MacAddressChangeable && mode->MultipleTxSupported
            && mode->MediaPresentSupported && mode->MediaPresent,
        L"the mode says what the card can do, and that its cable is in"
    );
}

// Every service but the two that change the state, with arguments that are right.
static BOOLEAN all_answer(EFI_STATUS wanted)
{
    UINT32 interrupts = 0;
    VOID* buffer = NULL;
    UINTN size = sizeof(g_in);
    UINTN header = 0;
    UINT64 statistics[STATISTICS];
    UINTN statistics_size = sizeof(statistics);
    UINT8 group[4] = {224, 0, 0, 1};
    MAC_ADDRESS address = {0};

    return g_snp->Reset(g_snp, FALSE) == wanted && g_snp->Shutdown(g_snp) == wanted
        && g_snp->ReceiveFilters(g_snp, UNICAST, 0, FALSE, 0, NULL) == wanted
        && g_snp->StationAddress(g_snp, TRUE, NULL) == wanted
        && g_snp->Statistics(g_snp, FALSE, &statistics_size, statistics) == wanted
        && g_snp->MCastIpToMac(g_snp, FALSE, group, &address) == wanted
        && g_snp->NvData(g_snp, TRUE, 0, 2, g_in) == wanted && g_snp->GetStatus(g_snp, &interrupts, &buffer) == wanted
        && g_snp->Transmit(g_snp, 0, 60, g_out, NULL, NULL, NULL) == wanted
        && g_snp->Receive(g_snp, &header, &size, g_in, NULL, NULL, NULL) == wanted;
}

static VOID check_states(VOID)
{
    SNP other = *g_snp;

    check(
        g_snp->Start(NULL) == EFI_INVALID_PARAMETER && g_snp->Start(&other) == EFI_INVALID_PARAMETER
            && g_snp->Receive(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == EFI_INVALID_PARAMETER,
        L"a pointer that is not the protocol's is an invalid parameter"
    );

    check(
        all_answer(EFI_NOT_STARTED) && g_snp->Stop(g_snp) == EFI_NOT_STARTED
            && g_snp->Initialize(g_snp, 0, 0) == EFI_NOT_STARTED,
        L"nothing can be done with an interface that is not started"
    );

    check(
        g_snp->Start(g_snp) == EFI_SUCCESS && g_snp->Mode->State == STARTED
            && g_snp->Start(g_snp) == EFI_ALREADY_STARTED,
        L"an interface is started once"
    );

    check(
        all_answer(EFI_DEVICE_ERROR) && g_snp->Mode->State == STARTED,
        L"an interface that is started has to be initialized"
    );

    check(
        g_snp->Initialize(g_snp, 0x1000, 0) == EFI_UNSUPPORTED && g_snp->Initialize(g_snp, 0, 0x1000) == EFI_UNSUPPORTED
            && g_snp->Mode->State == STARTED,
        L"there are no buffers beyond those the driver has"
    );

    check(
        g_snp->Initialize(g_snp, 0, 0) == EFI_SUCCESS && g_snp->Mode->State == INITIALIZED
            && g_snp->Initialize(g_snp, 0, 0) == EFI_DEVICE_ERROR && g_snp->Start(g_snp) == EFI_ALREADY_STARTED
            && g_snp->Stop(g_snp) == EFI_DEVICE_ERROR && g_snp->Mode->State == INITIALIZED,
        L"an interface is initialized once, and has to be shut down before it is stopped"
    );
}

// Whether a buffer comes back that was sent, within some milliseconds.
static VOID* sent_buffer(VOID)
{
    for (UINTN i = 0; i < 50; ++i)
    {
        VOID* buffer = NULL;

        if (g_snp->GetStatus(g_snp, NULL, &buffer) != EFI_SUCCESS || buffer != NULL)
        {
            return buffer;
        }
    }

    return NULL;
}

// The next packet that comes within so many milliseconds, and its size.
static UINTN receive(UINTN milliseconds, MAC_ADDRESS* from, MAC_ADDRESS* to, UINT16* type)
{
    for (UINTN i = 0; i < milliseconds; ++i)
    {
        UINTN size = sizeof(g_in);
        const EFI_STATUS status = g_snp->Receive(g_snp, NULL, &size, g_in, from, to, type);

        if (status != EFI_NOT_READY)
        {
            return status == EFI_SUCCESS ? size : 0;
        }
    }

    return 0;
}

// Asks everybody for the card of the router, as RFC 826 has it. The driver writes the header.
static EFI_STATUS ask_for_router(MAC_ADDRESS* own)
{
    static const UINT8 question[8] = {0, 1, 8, 0, 6, 4, 0, 1};
    UINT8* body = g_out + ETHERNET;

    g_system->BootServices->SetMem(g_out, sizeof(g_out), 0);
    copy(body, question, sizeof(question));
    copy(body + 8, own, 6);
    put32(body + 14, MACHINE);
    put32(body + 24, ROUTER);

    UINT16 type = ADDRESS_QUESTIONS;

    return g_snp->Transmit(g_snp, ETHERNET, ETHERNET + QUESTION, g_out, NULL, &g_snp->Mode->BroadcastAddress, &type);
}

static BOOLEAN is_answer(UINTN size, const MAC_ADDRESS* own)
{
    const UINT8* body = g_in + ETHERNET;
    UINT8 router[4];

    put32(router, ROUTER);

    return size >= ETHERNET + QUESTION && same(g_in, own, 6) && body[7] == 2 && same(body + 14, router, 4)
        && same(body + 18, own, 6);
}

static VOID check_filters(VOID)
{
    const SNP_MODE* mode = g_snp->Mode;
    MAC_ADDRESS list[17] = {0};

    for (UINTN i = 0; i < 17; ++i)
    {
        list[i].Bytes[0] = 0x01;
        list[i].Bytes[5] = (UINT8)i;
    }

    check(
        g_snp->ReceiveFilters(g_snp, 0x20, 0, FALSE, 0, NULL) == EFI_INVALID_PARAMETER
            && g_snp->ReceiveFilters(g_snp, 0, 0x20, FALSE, 0, NULL) == EFI_INVALID_PARAMETER
            && g_snp->ReceiveFilters(g_snp, MULTICAST, 0, FALSE, 0, list) == EFI_INVALID_PARAMETER
            && g_snp->ReceiveFilters(g_snp, MULTICAST, 0, FALSE, 17, list) == EFI_INVALID_PARAMETER
            && g_snp->ReceiveFilters(g_snp, MULTICAST, 0, FALSE, 1, NULL) == EFI_INVALID_PARAMETER,
        L"filters that are not there, and lists that cannot be, are invalid parameters"
    );

    list[1].Bytes[0] = 0x02;

    check(
        g_snp->ReceiveFilters(g_snp, MULTICAST, 0, FALSE, 2, list) == EFI_INVALID_PARAMETER
            && mode->ReceiveFilterSetting == 0 && mode->MCastFilterCount == 0,
        L"the address of one card is not one of a group, and nothing is changed by what is refused"
    );

    list[1].Bytes[0] = 0x01;

    check(
        g_snp->ReceiveFilters(g_snp, UNICAST | BROADCAST | MULTICAST, BROADCAST, FALSE, 16, list) == EFI_SUCCESS
            && mode->ReceiveFilterSetting == (UNICAST | MULTICAST) && mode->MCastFilterCount == 16
            && same(mode->MCastFilter, list, 16 * sizeof(list[0])),
        L"what is to be turned on and off is off, and the mode has the list"
    );

    check(
        g_snp->ReceiveFilters(g_snp, BROADCAST, MULTICAST, TRUE, 0, NULL) == EFI_SUCCESS
            && mode->ReceiveFilterSetting == (UNICAST | BROADCAST) && mode->MCastFilterCount == 0,
        L"the list is forgotten"
    );
}

static VOID check_conversation(VOID)
{
    MAC_ADDRESS* own = &g_snp->Mode->CurrentAddress;
    MAC_ADDRESS to = {0};
    UINT16 type = 0;
    UINT32 interrupts = 0;

    check(
        g_snp->GetStatus(g_snp, NULL, NULL) == EFI_INVALID_PARAMETER,
        L"who asks for the state of nothing gives an invalid parameter"
    );

    g_snp->GetStatus(g_snp, &interrupts, NULL);

    check(
        ask_for_router(own) == EFI_SUCCESS && same(g_out, &g_snp->Mode->BroadcastAddress, 6) && same(g_out + 6, own, 6)
            && g_out[12] == 0x08 && g_out[13] == 0x06,
        L"the driver writes the header into the program's buffer"
    );

    check(sent_buffer() == g_out && sent_buffer() == NULL, L"a buffer that was sent comes back, once");

    EFI_EVENT events[2] = {g_snp->WaitForPacket, NULL};
    UINTN which = 9;

    g_system->BootServices->CreateEvent(EVT_TIMER, 0, NULL, NULL, &events[1]);
    g_system->BootServices->SetTimer(events[1], TimerRelative, 10000000);
    g_system->BootServices->WaitForEvent(2, events, &which);

    check(which == 0, L"the event of the protocol is signaled when a packet has come");

    UINTN size = ETHERNET;
    const EFI_STATUS small = g_snp->Receive(g_snp, NULL, &size, g_in, NULL, NULL, NULL);

    check(
        small == EFI_BUFFER_TOO_SMALL && size >= ETHERNET + QUESTION,
        L"a buffer that is too small hears of the size and leaves the packet"
    );

    UINTN header = 0;
    const UINTN wanted = size;
    const EFI_STATUS status = g_snp->Receive(g_snp, &header, &size, g_in, &g_router, &to, &type);

    check(
        status == EFI_SUCCESS && size == wanted && header == ETHERNET && type == ADDRESS_QUESTIONS && same(&to, own, 6)
            && same(&g_router, g_in + 6, 6) && is_answer(size, own),
        L"the router answers, and the driver takes the header apart"
    );

    check(receive(5, NULL, NULL, NULL) == 0, L"it answers once");
    interrupts = 0;
    g_snp->GetStatus(g_snp, &interrupts, NULL);

    UINT32 after = 9;
    g_snp->GetStatus(g_snp, &after, NULL);
    check(interrupts == (RECEIVE_INTERRUPT | TRANSMIT_INTERRUPT) && after == 0, L"the interrupts are told, once");

    g_system->BootServices->SetTimer(events[1], TimerRelative, 100000);
    g_system->BootServices->WaitForEvent(2, events, &which);

    check(
        which == 1 && g_system->BootServices->CheckEvent(g_snp->WaitForPacket) == EFI_NOT_READY,
        L"without a packet the event is not signaled"
    );

    g_system->BootServices->CloseEvent(events[1]);
}

static VOID check_sending(VOID)
{
    UINT16 type = ADDRESS_QUESTIONS;
    MAC_ADDRESS* own = &g_snp->Mode->CurrentAddress;

    check(
        g_snp->Transmit(g_snp, 0, 60, NULL, NULL, NULL, NULL) == EFI_INVALID_PARAMETER
            && g_snp->Transmit(g_snp, 0, ETHERNET - 1, g_out, NULL, NULL, NULL) == EFI_BUFFER_TOO_SMALL
            && g_snp->Transmit(g_snp, 0, LARGEST + 1, g_out, NULL, NULL, NULL) == EFI_INVALID_PARAMETER
            && g_snp->Transmit(g_snp, 12, 60, g_out, NULL, own, &type) == EFI_INVALID_PARAMETER
            && g_snp->Transmit(g_snp, ETHERNET, 60, g_out, NULL, NULL, &type) == EFI_INVALID_PARAMETER
            && g_snp->Transmit(g_snp, ETHERNET, 60, g_out, NULL, own, NULL) == EFI_INVALID_PARAMETER,
        L"what cannot be sent is refused"
    );

    // To the router and of no kind it knows, so that nothing comes back but the buffers.
    static UINT8 frames[64][64];
    UINTN queued = 0;
    EFI_STATUS status = EFI_SUCCESS;

    while (queued < 64 && status == EFI_SUCCESS)
    {
        copy(frames[queued], &g_router, 6);
        copy(frames[queued] + 6, own, 6);
        frames[queued][12] = 0x88;
        frames[queued][13] = 0xB5;
        status = g_snp->Transmit(g_snp, 0, 60, frames[queued], NULL, NULL, NULL);
        queued += status == EFI_SUCCESS ? 1 : 0;
    }

    check(status == EFI_NOT_READY && queued > 1, L"a queue is full at some time");

    UINTN back = 0;

    while (back < queued && sent_buffer() == frames[back])
    {
        ++back;
    }

    check(
        back == queued && g_snp->Transmit(g_snp, 0, 60, frames[0], NULL, NULL, NULL) == EFI_SUCCESS
            && sent_buffer() == frames[0],
        L"the buffers come back in their order, and there is room again"
    );
}

static VOID check_addresses(VOID)
{
    const SNP_MODE* mode = g_snp->Mode;
    MAC_ADDRESS other = {{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
    MAC_ADDRESS group = {{0x03, 0x11, 0x22, 0x33, 0x44, 0x55}};

    check(
        g_snp->StationAddress(g_snp, FALSE, NULL) == EFI_INVALID_PARAMETER
            && g_snp->StationAddress(g_snp, FALSE, &group) == EFI_INVALID_PARAMETER,
        L"a card has an address, and not that of a group"
    );

    BOOLEAN answered = g_snp->StationAddress(g_snp, FALSE, &other) == EFI_SUCCESS
        && same(&mode->CurrentAddress, &other, 32) && ask_for_router(&other) == EFI_SUCCESS && sent_buffer() == g_out;

    check(
        answered && is_answer(receive(100, NULL, NULL, NULL), &other), L"a card is known by the address it was given"
    );

    MAC_ADDRESS own = mode->PermanentAddress;
    answered = ask_for_router(&own) == EFI_SUCCESS && sent_buffer() == g_out;
    copy(g_out + 6, &own, 6);

    answered = answered && g_snp->Transmit(g_snp, 0, 60, g_out, NULL, NULL, NULL) == EFI_SUCCESS
        && sent_buffer() == g_out;

    const UINTN size = receive(100, NULL, NULL, NULL);
    check(answered && (size == 0 || !same(g_in, &own, 6)), L"and by no other");

    while (receive(5, NULL, NULL, NULL) != 0)
    {
    }

    check(
        g_snp->StationAddress(g_snp, TRUE, NULL) == EFI_SUCCESS
            && same(&mode->CurrentAddress, &mode->PermanentAddress, 32) && ask_for_router(&own) == EFI_SUCCESS
            && sent_buffer() == g_out && is_answer(receive(100, NULL, NULL, NULL), &own),
        L"it can have its own again"
    );

    g_snp->ReceiveFilters(g_snp, 0, UNICAST, FALSE, 0, NULL);
    answered = ask_for_router(&own) == EFI_SUCCESS && sent_buffer() == g_out && receive(100, NULL, NULL, NULL) != 0;
    check(!answered, L"what is for the card alone does not come where nobody wants it");
    g_snp->ReceiveFilters(g_snp, UNICAST, 0, FALSE, 0, NULL);
}

// The card's own loop, with which its frames come back to it: the network has none for a group.
static VOID loop_back(VOID)
{
    volatile UINT32* control = (volatile UINT32*)((UINT64)(configuration(0x10) & ~0xFU) + RECEIVE_CONTROL);
    *control |= LOOPS_BACK;
}

static BOOLEAN comes_back(const UINT8* to)
{
    g_system->BootServices->SetMem(g_out, 60, 0x5A);
    copy(g_out, to, 6);
    copy(g_out + 6, &g_snp->Mode->CurrentAddress, 6);

    return g_snp->Transmit(g_snp, 0, 60, g_out, NULL, NULL, NULL) == EFI_SUCCESS && sent_buffer() == g_out
        && receive(5, NULL, NULL, NULL) == 60 && same(g_in, g_out, 60);
}

static VOID check_groups(VOID)
{
    // The card knows a group by 12 bits of its address, which the second of these has too.
    MAC_ADDRESS wanted = {{0x01, 0x00, 0x5E, 0x01, 0x02, 0x03}};
    static const UINT8 alike[6] = {0x01, 0x00, 0x5E, 0x7F, 0x02, 0x03};
    static const UINT8 other[6] = {0x01, 0x00, 0x5E, 0x01, 0x02, 0x99};
    static const UINT8 everybody[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    static const UINT8 stranger[6] = {0x02, 0x77, 0x77, 0x77, 0x77, 0x77};

    g_snp->ReceiveFilters(g_snp, MULTICAST, BROADCAST, FALSE, 1, &wanted);
    loop_back();

    check(
        comes_back(wanted.Bytes) && !comes_back(other) && !comes_back(everybody),
        L"a group is heard that is in the list"
    );

    check(!comes_back(alike) && comes_back(wanted.Bytes), L"a group the card takes for one of the list is not");
    g_snp->ReceiveFilters(g_snp, PROMISCUOUS_MULTICAST, MULTICAST, TRUE, 0, NULL);
    loop_back();

    check(
        comes_back(alike) && comes_back(other) && !comes_back(stranger), L"every group is heard where that is asked for"
    );

    g_snp->ReceiveFilters(g_snp, PROMISCUOUS, PROMISCUOUS_MULTICAST, FALSE, 0, NULL);
    loop_back();

    check(
        comes_back(stranger) && comes_back(everybody) && comes_back(other),
        L"and everything where everything is asked for"
    );

    check(
        g_snp->Reset(g_snp, TRUE) == EFI_SUCCESS && g_snp->Mode->ReceiveFilterSetting == (UNICAST | PROMISCUOUS)
            && g_snp->Mode->State == INITIALIZED,
        L"a reset leaves the filters"
    );

    g_snp->ReceiveFilters(g_snp, UNICAST | BROADCAST, PROMISCUOUS, FALSE, 0, NULL);
}

static VOID check_statistics(VOID)
{
    UINT64 before[STATISTICS];
    UINT64 after[STATISTICS];
    UINTN size = 0;

    check(
        g_snp->Statistics(g_snp, FALSE, NULL, NULL) == EFI_INVALID_PARAMETER
            && g_snp->Statistics(g_snp, FALSE, &size, NULL) == EFI_BUFFER_TOO_SMALL && size == sizeof(before),
        L"who has no room for the statistics hears of their size"
    );

    check(g_snp->Statistics(g_snp, FALSE, &size, NULL) == EFI_INVALID_PARAMETER, L"room is somewhere");
    size = 2 * sizeof(UINT64);
    before[0] = before[1] = before[2] = 0x1234;

    check(
        g_snp->Statistics(g_snp, TRUE, &size, before) == EFI_BUFFER_TOO_SMALL && size == sizeof(before)
            && before[1] != 0x1234 && before[1] != 0 && before[2] == 0x1234,
        L"those there is room for are told"
    );

    size = sizeof(before);
    g_snp->Statistics(g_snp, FALSE, &size, before);
    ask_for_router(&g_snp->Mode->CurrentAddress);
    sent_buffer();

    const UINTN received = receive(100, NULL, NULL, NULL);

    copy(g_out, &g_router, 6);
    g_out[12] = 0x88;
    g_out[13] = 0xB5;
    g_snp->Transmit(g_snp, 0, 100, g_out, NULL, NULL, NULL);
    sent_buffer();
    g_snp->Reset(g_snp, FALSE);
    size = sizeof(after);
    g_snp->Statistics(g_snp, FALSE, &size, after);

    // A frame is counted with its check sequence, and has 64 bytes at least.
    check(
        received != 0 && before[RECEIVED_GOOD] == 0 && before[SENT_TOTAL] == 0 && after[RECEIVED_GOOD] == 1
            && after[RECEIVED_UNICAST] == 1 && after[SENT_TOTAL] == 2 && after[SENT_BROADCAST] == 1
            && after[SENT_MULTICAST] == 0 && after[SENT_UNICAST] == 1 && after[SENT_BYTES] == 64 + 104,
        L"the statistics count from their reset on, and the reset of the card is none of theirs"
    );
}

static VOID check_group_addresses(VOID)
{
    MAC_ADDRESS address = {0};
    static const UINT8 of_four[6] = {0x01, 0x00, 0x5E, 0x01, 0x02, 0x03};
    static const UINT8 of_six[6] = {0x33, 0x33, 0x0C, 0x0D, 0x0E, 0x0F};
    UINT8 four[4] = {239, 129, 2, 3};
    UINT8 single[4] = {10, 0, 2, 2};
    UINT8 six[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0C, 0x0D, 0x0E, 0x0F};

    check(
        g_snp->MCastIpToMac(g_snp, FALSE, four, &address) == EFI_SUCCESS && same(&address, of_four, 6)
            && g_snp->MCastIpToMac(g_snp, TRUE, six, &address) == EFI_SUCCESS && same(&address, of_six, 6),
        L"the groups of IPv4 and IPv6 have their addresses on Ethernet"
    );

    six[0] = 0xFE;

    check(
        g_snp->MCastIpToMac(g_snp, FALSE, NULL, &address) == EFI_INVALID_PARAMETER
            && g_snp->MCastIpToMac(g_snp, FALSE, four, NULL) == EFI_INVALID_PARAMETER
            && g_snp->MCastIpToMac(g_snp, FALSE, single, &address) == EFI_INVALID_PARAMETER
            && g_snp->MCastIpToMac(g_snp, TRUE, six, &address) == EFI_INVALID_PARAMETER,
        L"what is no group has none"
    );
}

static VOID check_settings(VOID)
{
    const SNP_MODE* mode = g_snp->Mode;
    UINT16 words[64];
    UINT16 sum = 0;

    const BOOLEAN read = mode->NvRamSize == sizeof(words) && mode->NvRamAccessSize == 2
        && g_snp->NvData(g_snp, TRUE, 0, sizeof(words), words) == EFI_SUCCESS;

    for (UINTN i = 0; i < 64; ++i)
    {
        sum = (UINT16)(sum + words[i]);
    }

    check(
        read && same(words, &mode->PermanentAddress, 6) && sum == 0xBABA,
        L"the card's memory has its address, and the sum it has to have"
    );

    check(
        g_snp->NvData(g_snp, TRUE, 1, 2, words) == EFI_INVALID_PARAMETER
            && g_snp->NvData(g_snp, TRUE, 0, 3, words) == EFI_INVALID_PARAMETER
            && g_snp->NvData(g_snp, TRUE, 126, 4, words) == EFI_INVALID_PARAMETER
            && g_snp->NvData(g_snp, TRUE, ~(UINTN)1, 4, words) == EFI_INVALID_PARAMETER
            && g_snp->NvData(g_snp, TRUE, 0, 2, NULL) == EFI_INVALID_PARAMETER,
        L"what is not in it cannot be read"
    );

    check(g_snp->NvData(g_snp, FALSE, 0, 2, words) == EFI_UNSUPPORTED, L"it is not written");
}

static VOID check_end(UINTN before)
{
    const SNP_MODE* mode = g_snp->Mode;
    MAC_ADDRESS other = {{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};

    g_snp->StationAddress(g_snp, FALSE, &other);

    check(
        g_snp->Shutdown(g_snp) == EFI_SUCCESS && mode->State == STARTED && mode->ReceiveFilterSetting == 0
            && same(&mode->CurrentAddress, &mode->PermanentAddress, 32),
        L"an interface that is shut down has forgotten its filters and its address"
    );

    check(free_memory() == before, L"and has given back its memory");

    check(
        all_answer(EFI_DEVICE_ERROR) && g_snp->Stop(g_snp) == EFI_SUCCESS && mode->State == STOPPED
            && all_answer(EFI_NOT_STARTED),
        L"it can be stopped then"
    );

    MAC_ADDRESS* own = &g_snp->Mode->CurrentAddress;

    check(
        g_snp->Start(g_snp) == EFI_SUCCESS && g_snp->Initialize(g_snp, 0, 0) == EFI_SUCCESS
            && g_snp->ReceiveFilters(g_snp, UNICAST, 0, FALSE, 0, NULL) == EFI_SUCCESS
            && ask_for_router(own) == EFI_SUCCESS && sent_buffer() == g_out
            && is_answer(receive(100, NULL, NULL, NULL), own) && g_snp->Shutdown(g_snp) == EFI_SUCCESS
            && g_snp->Stop(g_snp) == EFI_SUCCESS,
        L"and be started again"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    if (configuration(0) == 0xFFFFFFFF)
    {
        check(
            g_system->BootServices->LocateProtocol(&g_snp_id, NULL, (VOID**)&g_snp) == EFI_NOT_FOUND,
            L"without a network card there is no protocol for one"
        );

        return;
    }

    check(
        g_system->BootServices->LocateProtocol(&g_snp_id, NULL, (VOID**)&g_snp) == EFI_SUCCESS,
        L"the network card has a protocol"
    );

    if (g_snp == NULL)
    {
        return;
    }

    check_handle();
    check_mode();

    const UINTN before = free_memory();

    check_states();
    check_filters();
    check_conversation();
    check_sending();
    check_addresses();
    check_groups();
    check_statistics();
    check_group_addresses();
    check_settings();
    check_end(before);
}
