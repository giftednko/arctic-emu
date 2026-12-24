#include "efi_checks.h"

#include <intrin.h>

// The network card, by its registers as a driver has them (Intel's manual of the 8254x), and the network behind it, by
// frames that are made and read here byte by byte. A machine that was not given a card has one answer, that there is
// none.

enum
{
    CARD_DEVICE = 3,
    CONTROL = 0x0000,
    STATUS = 0x0008,
    SERIAL = 0x0010,
    SERIAL_READ = 0x0014,
    PHY_ACCESS = 0x0020,
    FLOW_TIME = 0x0170,
    CAUSES = 0x00C0,
    THROTTLE = 0x00C4,
    CAUSES_SET = 0x00C8,
    MASK_SET = 0x00D0,
    MASK_CLEAR = 0x00D8,
    RECEIVE_CONTROL = 0x0100,
    TRANSMIT_CONTROL = 0x0400,
    VLAN_TYPE = 0x0038,
    RECEIVE_RING = 0x2800,
    RECEIVE_DELAY = 0x2820,
    TRANSMIT_RING = 0x3800,
    RING_LENGTH = 0x08,
    RING_HEAD = 0x10,
    RING_TAIL = 0x18,
    GOOD_RECEIVED = 0x4074,
    GOOD_SENT = 0x4080,
    RECEIVE_SUMS = 0x5000,
    MULTICAST_TABLE = 0x5200,
    ADDRESSES = 0x5400,
    CONTROL_RESET = 0x04000000,
    CONTROL_VLAN = 0x40000000,
    LINK_UP = 0x2,
    CAUSE_SENT = 0x1,
    CAUSE_LINK = 0x4,
    CAUSE_RECEIVED = 0x80,
    RECEIVES = 0x2,
    RECEIVES_ALL = 0x8,
    LOOPS_BACK = 0xC0,
    BROADCASTS = 0x8000,
    BUFFERS_OF_256 = 0x30000,
    STRIPS_CRC = 0x04000000,
    DESCRIPTORS = 16,
    BUFFER = 2048,
    ETHERNET = 14,
    PACKET = 20,
    DATAGRAM = 8,
    SEGMENT = 20,
    ICMP = 1,
    TCP = 6,
    UDP = 17,
    FIN = 1,
    SYN = 2,
    RST = 4,
    ACK = 16,
    CARD_LINE = 17,
    CARD_LINE_OF_OLD_CONTROLLERS = 10,
};

#define COMMAND_END      0x01000000U
#define COMMAND_CRC      0x02000000U
#define COMMAND_SUM      0x04000000U
#define COMMAND_SEGMENTS 0x04000000U
#define COMMAND_REPORT   0x08000000U
#define COMMAND_EXTENDED 0x20000000U
#define COMMAND_VLAN     0x40000000U
#define DATA_DESCRIPTOR  0x00100000U

#define ROUTER           0x0A000202U
#define NAME_SERVER      0x0A000203U
#define MACHINE          0x0A00020FU
#define LOCAL_APIC       0xFEE00000ULL
#define IO_APIC          0xFEC00000ULL

typedef struct
{
    UINT32 Words[4];
} DESCRIPTOR;

static volatile UINT8* g_registers;
static UINT16 g_ports;
static volatile DESCRIPTOR* g_sending;
static volatile DESCRIPTOR* g_receiving;
static UINT8* g_buffers;
static UINT8* g_out;
static UINT32 g_sent;
static UINT32 g_received;
static UINT8 g_in[4096];
static UINT8 g_card[6];
static UINT8 g_router_card[6];
static volatile UINTN g_interrupts;
static volatile UINT32 g_causes;

static UINT32 card_read(UINTN offset)
{
    return *(volatile UINT32*)(g_registers + offset);
}

static VOID card_write(UINTN offset, UINT32 value)
{
    *(volatile UINT32*)(g_registers + offset) = value;
}

static UINT32 configuration(UINT32 offset)
{
    __outdword(0xCF8, 0x80000000 | (CARD_DEVICE << 11) | offset);
    return __indword(0xCFC);
}

static VOID configure(UINT32 offset, UINT32 value)
{
    __outdword(0xCF8, 0x80000000 | (CARD_DEVICE << 11) | offset);
    __outdword(0xCFC, value);
}

static VOID wait(UINTN microseconds)
{
    g_system->BootServices->Stall(microseconds);
}

static UINT32 get16(const UINT8* at)
{
    return ((UINT32)at[0] << 8) | at[1];
}

static UINT32 get32(const UINT8* at)
{
    return (get16(at) << 16) | get16(at + 2);
}

static VOID put16(UINT8* at, UINT32 value)
{
    at[0] = (UINT8)(value >> 8);
    at[1] = (UINT8)value;
}

static VOID put32(UINT8* at, UINT32 value)
{
    put16(at, value >> 16);
    put16(at + 2, value);
}

static UINT32 sum_of(const UINT8* at, UINTN size, UINT32 sum)
{
    for (UINTN i = 0; i < size; ++i)
    {
        sum += (i & 1) != 0 ? at[i] : (UINT32)at[i] << 8;
    }

    while (sum >> 16 != 0)
    {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return sum;
}

// The sum of what a datagram and a segment take from their packet's header.
static UINT32 sum_of_ends(const UINT8* packet, UINTN length)
{
    return sum_of(packet + 12, 8, packet[9] + (UINT32)length);
}

// --[ The card by itself
// ]--------------------------------------------------------------------------------------------------

static VOID check_configuration(VOID)
{
    const UINT32 memory = configuration(0x10);
    const UINT32 ports = configuration(0x18);

    configure(0x10, 0xFFFFFFFF);

    const UINT32 memory_size = configuration(0x10);

    configure(0x10, memory);
    configure(0x18, 0xFFFFFFFF);

    const UINT32 port_size = configuration(0x18);

    configure(0x18, ports);

    check(
        configuration(0x08) >> 16 == 0x0200 && configuration(0x2C) == 0x001E8086
            && (configuration(0x3C) & 0xFFFF) == 0x0100 + CARD_LINE_OF_OLD_CONTROLLERS
            && (configuration(0x04) & 7) == 7,
        L"the card is an Ethernet controller that is turned on, with an interrupt pin and its line"
    );

    check(
        memory_size == 0xFFFE0000 && port_size == 0xFFFFFFC1 && configuration(0x10) == memory
            && configuration(0x18) == ports,
        L"it has 128 KiB of registers in memory and 64 ports"
    );
}

static VOID check_windows(VOID)
{
    const UINT32 memory = configuration(0x10);
    const UINT32 command = configuration(0x04) & 0xFFFF;

    __outdword(g_ports, STATUS);

    const UINT32 status = __indword(g_ports + 4);

    __outdword(g_ports, FLOW_TIME);
    __outdword(g_ports + 4, 0x1234);

    check(
        status == card_read(STATUS) && __indword(g_ports) == FLOW_TIME && card_read(FLOW_TIME) == 0x1234,
        L"a register is the same one through the ports as in memory"
    );

    configure(0x10, 0xFD000000);

    volatile UINT8* moved = (volatile UINT8*)0xFD000000ULL;
    const BOOLEAN there = *(volatile UINT32*)(moved + FLOW_TIME) == 0x1234 && card_read(FLOW_TIME) == 0xFFFFFFFF;

    configure(0x04, command & ~2U);

    const BOOLEAN off = *(volatile UINT32*)(moved + FLOW_TIME) == 0xFFFFFFFF;

    configure(0x10, memory);
    configure(0x04, command);

    check(
        there && off && card_read(FLOW_TIME) == 0x1234,
        L"the registers move with their base address, and go when they are turned off"
    );
}

// The card's memory is read bit by bit: a one, the two bits of a reading, and six of the address.
static VOID clock_serial(UINT32 input)
{
    card_write(SERIAL, 0x42 | input);
    card_write(SERIAL, 0x43 | input);
    card_write(SERIAL, 0x42 | input);
}

static UINT32 read_serial(UINT32 index)
{
    const UINT32 command = (6 << 6) | index;
    UINT32 word = 0;

    card_write(SERIAL, 0x42);

    for (UINTN i = 0; i < 9; ++i)
    {
        clock_serial(((command >> (8 - i)) & 1) << 2);
    }

    for (UINTN i = 0; i < 16; ++i)
    {
        clock_serial(0);
        word = (word << 1) | ((card_read(SERIAL) >> 3) & 1);
    }

    card_write(SERIAL, 0);

    return word;
}

static VOID check_settings(VOID)
{
    UINT32 sum = 0;
    BOOLEAN same = TRUE;

    for (UINT32 i = 0; i < 64; ++i)
    {
        card_write(SERIAL_READ, (i << 8) | 1);

        while ((card_read(SERIAL_READ) & 0x10) == 0)
        {
        }

        const UINT32 word = card_read(SERIAL_READ) >> 16;
        same = same && read_serial(i) == word;
        sum += word;

        if (i < 3)
        {
            g_card[2 * i] = (UINT8)word;
            g_card[2 * i + 1] = (UINT8)(word >> 8);
        }
    }

    check(
        same && (sum & 0xFFFF) == 0xBABA,
        L"the words of its memory are the same both ways of reading them, and have the right sum"
    );

    check(
        card_read(ADDRESSES) == *(const UINT32*)g_card
            && card_read(ADDRESSES + 4) == (0x80000000 | *(const UINT16*)(g_card + 4)) && (g_card[0] & 1) == 0,
        L"the first of them are the address the card receives at"
    );
}

static UINT32 phy(UINT32 operation, UINT32 number, UINT32 index, UINT32 value)
{
    card_write(PHY_ACCESS, (operation << 26) | (number << 21) | (index << 16) | value);

    UINT32 result = card_read(PHY_ACCESS);

    while ((result & 0x10000000) == 0)
    {
        result = card_read(PHY_ACCESS);
    }

    return result;
}

static BOOLEAN wait_for_link(VOID)
{
    for (UINTN i = 0; i < 1000 && (card_read(STATUS) & LINK_UP) == 0; ++i)
    {
        wait(1000);
    }

    return (card_read(STATUS) & LINK_UP) != 0;
}

static VOID check_link(VOID)
{
    const BOOLEAN connected = (card_read(STATUS) & LINK_UP) != 0 && (phy(2, 1, 1, 0) & 0x24) == 0x24;

    check(
        connected && (phy(2, 1, 2, 0) & 0xFFFF) == 0x0141 && (phy(2, 1, 3, 0) & 0xFFF0) == 0x0C20
            && (phy(2, 5, 2, 0) & 0x40000000) != 0,
        L"its PHY tells what it is and that it is connected, and there is none under another number"
    );

    (VOID) card_read(CAUSES);
    phy(1, 1, 0, 0x1340);

    const BOOLEAN lost = (card_read(STATUS) & LINK_UP) == 0 && (phy(2, 1, 1, 0) & 0x24) == 0
        && (card_read(CAUSES) & CAUSE_LINK) != 0;

    check(
        lost && wait_for_link() && (phy(2, 1, 0, 0) & 0xFFFF) == 0x1140 && (card_read(CAUSES) & CAUSE_LINK) != 0,
        L"a new negotiation takes the link away for a while, and the card says both times that it changed"
    );
}

// --[ Sending and receiving
// ]-----------------------------------------------------------------------------------------------

static VOID start_card(UINT32 receive_control)
{
    card_write(CONTROL, card_read(CONTROL) | CONTROL_RESET);
    wait(10);

    for (UINTN i = 0; i < 128; ++i)
    {
        card_write(MULTICAST_TABLE + 4 * i, 0);
    }

    g_system->BootServices->SetMem((VOID*)g_sending, DESCRIPTORS * sizeof(DESCRIPTOR), 0);
    g_system->BootServices->SetMem((VOID*)g_receiving, DESCRIPTORS * sizeof(DESCRIPTOR), 0);

    const UINT32 size = (receive_control & BUFFERS_OF_256) != 0 ? 256 : BUFFER;

    for (UINT32 i = 0; i < DESCRIPTORS; ++i)
    {
        g_receiving[i].Words[0] = (UINT32)(UINT64)g_buffers + i * size;
    }

    g_sent = 0;
    g_received = 0;

    card_write(TRANSMIT_RING, (UINT32)(UINT64)g_sending);
    card_write(TRANSMIT_RING + RING_LENGTH, DESCRIPTORS * sizeof(DESCRIPTOR));
    card_write(TRANSMIT_CONTROL, 0x0004010A);
    card_write(RECEIVE_RING, (UINT32)(UINT64)g_receiving);
    card_write(RECEIVE_RING + RING_LENGTH, DESCRIPTORS * sizeof(DESCRIPTOR));
    card_write(RECEIVE_CONTROL, receive_control);
    card_write(RECEIVE_RING + RING_TAIL, DESCRIPTORS - 1);
}

static VOID queue(UINT32 length, UINT32 command, UINT32 options)
{
    volatile DESCRIPTOR* next = &g_sending[g_sent];
    next->Words[0] = (UINT32)(UINT64)g_out;
    next->Words[1] = 0;
    next->Words[2] = length | command;
    next->Words[3] = options;

    g_sent = (g_sent + 1) % DESCRIPTORS;
}

static BOOLEAN flush(VOID)
{
    const volatile DESCRIPTOR* last = &g_sending[(g_sent + DESCRIPTORS - 1) % DESCRIPTORS];

    card_write(TRANSMIT_RING + RING_TAIL, g_sent);

    for (UINTN i = 0; i < 1000; ++i)
    {
        if ((last->Words[3] & 1) != 0)
        {
            return card_read(TRANSMIT_RING + RING_HEAD) == g_sent;
        }

        wait(10);
    }

    return FALSE;
}

static BOOLEAN send(UINT32 length)
{
    queue(length, COMMAND_END | COMMAND_CRC | COMMAND_REPORT, 0);
    return flush();
}

// The next frame that comes within some milliseconds, put together from its descriptors, or 0 bytes.
static UINT32 receive(VOID)
{
    UINT32 length = 0;

    for (UINTN i = 0; i < 100; ++i)
    {
        volatile DESCRIPTOR* next = &g_receiving[g_received];
        const UINT32 status = next->Words[3] & 0xFF;

        if ((status & 1) == 0)
        {
            wait(100);
            continue;
        }

        const UINT32 part = next->Words[2] & 0xFFFF;
        g_system->BootServices->CopyMem(g_in + length, (VOID*)(UINT64)next->Words[0], part);
        length += part;
        next->Words[3] = 0;
        card_write(RECEIVE_RING + RING_TAIL, g_received);
        g_received = (g_received + 1) % DESCRIPTORS;

        if ((status & 2) != 0)
        {
            return length;
        }
    }

    return 0;
}

static UINT8* begin_frame(const UINT8* to, UINT32 type)
{
    g_system->BootServices->SetMem(g_out, 4096, 0);
    g_system->BootServices->CopyMem(g_out, (VOID*)to, 6);
    g_system->BootServices->CopyMem(g_out + 6, g_card, 6);

    put16(g_out + 12, type);

    return g_out + ETHERNET;
}

static const UINT8 g_everybody[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static BOOLEAN ask_for_card(UINT32 address)
{
    static const UINT8 head[] = {0, 1, 8, 0, 6, 4, 0, 1};
    UINT8* question = begin_frame(g_everybody, 0x0806);

    g_system->BootServices->CopyMem(question, (VOID*)head, sizeof(head));
    g_system->BootServices->CopyMem(question + 8, g_card, 6);
    put32(question + 14, MACHINE);
    put32(question + 24, address);

    if (!send(ETHERNET + 28) || receive() != 60)
    {
        return FALSE;
    }

    const UINT8* answer = g_in + ETHERNET;
    g_system->BootServices->CopyMem(g_router_card, (VOID*)(answer + 8), 6);

    return same_bytes(g_in, g_card, 6) && get16(g_in + 12) == 0x0806 && get16(answer + 6) == 2
        && get32(answer + 14) == address && same_bytes(answer + 18, g_card, 6) && get32(answer + 24) == MACHINE;
}

static UINT8* begin_packet(UINT32 protocol, UINT32 from, UINT32 to, UINT32 length)
{
    UINT8* packet = begin_frame(to == 0xFFFFFFFF ? g_everybody : g_router_card, 0x0800);
    packet[0] = 0x45;
    put16(packet + 2, PACKET + length);
    packet[8] = 64;
    packet[9] = (UINT8)protocol;
    put32(packet + 12, from);
    put32(packet + 16, to);
    put16(packet + 10, ~sum_of(packet, PACKET, 0));

    return packet + PACKET;
}

// Whether a packet came that is one of a protocol from there and whose sums are right.
static const UINT8* receive_packet(UINT32 protocol, UINT32 from)
{
    const UINT32 length = receive();
    const UINT8* packet = g_in + ETHERNET;
    const UINT32 body = get16(packet + 2) - PACKET;

    if (length < ETHERNET + PACKET || get16(g_in + 12) != 0x0800 || packet[0] != 0x45 || packet[9] != protocol
        || get32(packet + 12) != from || get16(packet + 2) > length - ETHERNET || sum_of(packet, PACKET, 0) != 0xFFFF)
    {
        return NULL;
    }

    const UINT32 ends = protocol == ICMP ? 0 : sum_of_ends(packet, body);

    return sum_of(packet + PACKET, body, ends) == 0xFFFF ? packet + PACKET : NULL;
}

static const UINT8* ask_by_datagram(UINT32 from, UINT32 to, UINT32 port, UINT32 own_port, UINT32 length)
{
    UINT8* datagram = begin_packet(UDP, from, to, DATAGRAM + length);
    put16(datagram, own_port);
    put16(datagram + 2, port);
    put16(datagram + 4, DATAGRAM + length);

    // The card puts the sum in: over everything from the datagram on, and what is in the field already.
    put16(datagram + 6, sum_of_ends(g_out + ETHERNET, DATAGRAM + length));

    g_system->BootServices->CopyMem(datagram + DATAGRAM, g_in, length);

    const UINT32 start = ETHERNET + PACKET;

    queue(
        start + DATAGRAM + length,
        COMMAND_END | COMMAND_CRC | COMMAND_SUM | COMMAND_REPORT | ((start + 6) << 16),
        start << 8
    );

    if (!flush())
    {
        return NULL;
    }

    const UINT8* answer = receive_packet(UDP, to == 0xFFFFFFFF ? ROUTER : to);

    return answer != NULL && get16(answer) == port && get16(answer + 2) == own_port ? answer + DATAGRAM : NULL;
}

// --[ What is on the network
// ]----------------------------------------------------------------------------------------------

static const UINT8* ask_for_address(UINT32 kind, UINT32 wanted)
{
    static const UINT8 head[] = {1, 1, 6, 0, 0x12, 0x34, 0x56, 0x78};

    g_system->BootServices->SetMem(g_in, 300, 0);
    g_system->BootServices->CopyMem(g_in, (VOID*)head, sizeof(head));
    g_system->BootServices->CopyMem(g_in + 28, g_card, 6);

    put32(g_in + 236, 0x63825363);

    UINT8* option = g_in + 240;
    option[0] = 53;
    option[1] = 1;
    option[2] = (UINT8)kind;
    option[3] = 50;
    option[4] = 4;

    put32(option + 5, wanted);
    option[9] = 255;

    const UINT8* answer = ask_by_datagram(0, 0xFFFFFFFF, 67, 68, 300);

    return answer != NULL && answer[0] == 2 && get32(answer + 4) == 0x12345678 && get32(answer + 236) == 0x63825363
        ? answer
        : NULL;
}

static UINT32 option_of(const UINT8* message, UINT32 which)
{
    for (const UINT8* option = message + 240; option[0] != 255; option += 2 + option[1])
    {
        if (option[0] == which)
        {
            return option[1] == 1 ? option[2] : get32(option + 2);
        }
    }

    return 0;
}

static VOID check_addresses(VOID)
{
    check(
        ask_for_card(ROUTER) && ask_for_card(NAME_SERVER) && !ask_for_card(MACHINE) && !ask_for_card(0x0A000299),
        L"the router and the name server have a card, and nobody has the machine's own address"
    );

    const UINT8* offer = ask_for_address(1, 0);
    const BOOLEAN offered = offer != NULL && option_of(offer, 53) == 2 && get32(offer + 16) == MACHINE;
    const UINT8* refusal = ask_for_address(3, 0xC0A80005);
    const BOOLEAN refused = refusal != NULL && option_of(refusal, 53) == 6 && get32(refusal + 16) == 0;
    const UINT8* given = ask_for_address(3, MACHINE);

    check(
        offered && refused && given != NULL && option_of(given, 53) == 5 && get32(given + 16) == MACHINE
            && option_of(given, 1) == 0xFFFFFF00 && option_of(given, 3) == ROUTER && option_of(given, 6) == NAME_SERVER
            && option_of(given, 51) != 0 && option_of(given, 54) == ROUTER,
        L"the machine is given its address with the router and the name server, and no other address"
    );
}

static VOID check_echo(VOID)
{
    const UINT32 length = 61;
    UINT8* message = begin_packet(ICMP, MACHINE, ROUTER, length);

    message[0] = 8;
    put32(message + 4, 0x00010002);

    for (UINT32 i = 8; i < length; ++i)
    {
        message[i] = (UINT8)(i * 7);
    }

    put16(message + 2, ~sum_of(message, length, 0));

    const BOOLEAN sent = send(ETHERNET + PACKET + length);
    const UINT8* answer = receive_packet(ICMP, ROUTER);

    const BOOLEAN answered = sent && answer != NULL && answer[0] == 0
        && same_bytes(answer + 4, message + 4, length - 4);

    message[8] ^= 1;

    check(
        answered && send(ETHERNET + PACKET + length) && receive() == 0,
        L"an echo comes back as it was sent, and a broken one does not"
    );
}

static UINT32 name_question(const char* name)
{
    static const UINT8 head[] = {0x55, 0xAA, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    g_system->BootServices->CopyMem(g_in, (VOID*)head, sizeof(head));

    UINT32 at = sizeof(head);

    while (*name != 0)
    {
        const UINT32 length_at = at++;

        while (*name != 0 && *name != '.')
        {
            g_in[at++] = (UINT8)*name++;
        }

        g_in[length_at] = (UINT8)(at - length_at - 1);
        name += *name == '.' ? 1 : 0;
    }

    g_in[at++] = 0;
    put32(g_in + at, 0x00010001);

    return at + 4;
}

// The address of a name, 0 for a name that is not there, and 1 for an answer that is wrong or none.
static UINT32 address_of(const char* name)
{
    const UINT32 length = name_question(name);
    const UINT8* answer = ask_by_datagram(MACHINE, NAME_SERVER, 53, 5000, length);

    if (answer == NULL || get16(answer) != 0x55AA || (answer[2] & 0x80) == 0 || get16(answer + 4) != 1)
    {
        return 1;
    }

    if ((answer[3] & 0xF) == 3)
    {
        return get16(answer + 6) == 0 ? 0 : 1;
    }

    const UINT8* record = answer + length;

    return (answer[3] & 0xF) == 0 && get16(answer + 6) == 1 && get16(record) == 0xC00C
            && get32(record + 2) == 0x00010001 && get16(record + 10) == 4
        ? get32(record + 12)
        : 1;
}

static UINT32 check_names(VOID)
{
    const UINT32 first = address_of("www.msftconnecttest.com");
    const UINT32 second = address_of("another.example");

    check(
        first > 1 && second > 1 && first != second && address_of("WWW.msftconnecttest.COM") == first
            && address_of("wpad") == 0,
        L"every name has an address of its own, but for one without a domain"
    );

    return first;
}

static UINT64 seconds_now(VOID)
{
    EFI_TIME now;
    g_system->RuntimeServices->GetTime(&now, NULL);

    const UINT64 year = now.Month <= 2 ? now.Year - 1 : now.Year;
    const UINT64 month = now.Month <= 2 ? now.Month + 9 : now.Month - 3;
    const UINT64 days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + now.Day - 1;

    // From the first of March of the year 0 to the year 1900.
    return (days - 693901) * 86400 + now.Hour * 3600ULL + now.Minute * 60ULL + now.Second;
}

static VOID check_time(VOID)
{
    g_system->BootServices->SetMem(g_in, 48, 0);
    g_in[0] = 0x23;
    put32(g_in + 40, 0x11223344);

    const UINT8* answer = ask_by_datagram(MACHINE, ROUTER, 123, 123, 48);
    const UINT64 now = seconds_now();

    check(
        answer != NULL && answer[0] == 0x24 && get32(answer + 24) == 0x11223344 && get32(answer + 40) + 2ULL >= now
            && get32(answer + 40) <= now + 2,
        L"the time the network tells is the machine's"
    );
}

// --[ Connections, with the card doing the sums and the dividing
// ]------------------------------------------------------------

typedef struct
{
    UINT32 To;
    UINT32 Port;
    UINT32 OwnPort;
    UINT32 Sent;
    UINT32 Received;

    // The bytes of the server's answers.
    UINT8 Text[2048];
    UINT32 Length;
    UINT32 Flags;
} CONNECTION;

static VOID send_segment(CONNECTION* peer, UINT32 flags, const UINT8* data, UINT32 length, UINT32 divided)
{
    const UINT32 start = ETHERNET + PACKET;
    UINT8* segment = begin_packet(TCP, MACHINE, peer->To, SEGMENT + length);
    UINT8* packet = g_out + ETHERNET;

    put16(segment, peer->OwnPort);
    put16(segment + 2, peer->Port);
    put32(segment + 4, peer->Sent);
    put32(segment + 8, (flags & ACK) != 0 ? peer->Received : 0);
    segment[12] = 0x50;
    segment[13] = (UINT8)flags;
    put16(segment + 14, 8192);
    g_system->BootServices->CopyMem(segment + SEGMENT, (VOID*)data, length);
    peer->Sent += length + ((flags & (SYN | FIN)) != 0 ? 1 : 0);

    // The sum of the ends is the driver's to put in; of a packet that is divided without the length.
    put16(packet + 10, 0);
    put16(segment + 16, sum_of_ends(packet, divided != 0 ? 0 : SEGMENT + length));

    volatile DESCRIPTOR* context = &g_sending[g_sent];
    context->Words[0] = ETHERNET | ((ETHERNET + 10) << 8) | ((start - 1) << 16);
    context->Words[1] = start | ((start + 16) << 8);

    context->Words[2] = (divided != 0 ? length : 0) | COMMAND_EXTENDED | COMMAND_REPORT | 0x03000000
        | (divided != 0 ? COMMAND_SEGMENTS : 0);

    context->Words[3] = ((start + SEGMENT) << 8) | (divided << 16);

    g_sent = (g_sent + 1) % DESCRIPTORS;

    queue(
        start + SEGMENT + length,
        DATA_DESCRIPTOR | COMMAND_EXTENDED | COMMAND_END | COMMAND_CRC | COMMAND_REPORT
            | (divided != 0 ? COMMAND_SEGMENTS : 0),
        0x300
    );

    flush();
}

// Takes what the server sends, and tells it so, until nothing comes any more.
static VOID listen(CONNECTION* peer)
{
    const UINT8* segment = receive_packet(TCP, peer->To);

    while (segment != NULL)
    {
        const UINT32 length = get16(g_in + ETHERNET + 2) - PACKET - (segment[12] >> 4) * 4;
        const UINT32 flags = segment[13];
        const UINT32 sequence = get32(segment + 4);

        peer->Flags |= flags;

        if ((flags & SYN) != 0)
        {
            peer->Received = sequence + 1;
        }
        else if (sequence == peer->Received && length <= sizeof(peer->Text) - peer->Length)
        {
            g_system->BootServices->CopyMem(
                peer->Text + peer->Length, (VOID*)(segment + (segment[12] >> 4) * 4), length
            );

            peer->Length += length;
            peer->Received += length + (flags & FIN);
        }

        if ((flags & RST) == 0 && (length != 0 || (flags & (SYN | FIN)) != 0))
        {
            send_segment(peer, ACK, NULL, 0, 0);
        }

        segment = receive_packet(TCP, peer->To);
    }
}

static BOOLEAN connect(CONNECTION* peer, UINT32 to, UINT32 port, UINT32 own_port)
{
    g_system->BootServices->SetMem(peer, sizeof(*peer), 0);

    peer->To = to;
    peer->Port = port;
    peer->OwnPort = own_port;
    peer->Sent = 0xFFFFFFF0;

    send_segment(peer, SYN, NULL, 0, 0);
    listen(peer);

    return (peer->Flags & (SYN | ACK | RST)) == (SYN | ACK);
}

static BOOLEAN ends_with(const CONNECTION* peer, const char* text, UINT32 length)
{
    return peer->Length >= length && same_bytes(peer->Text + peer->Length - length, text, length);
}

static VOID check_connections(UINT32 server)
{
    static CONNECTION peer;

    static const char page[] =
        "GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: Close\r\n\r\n";

    const BOOLEAN connected = connect(&peer, server, 80, 6000);

    send_segment(&peer, ACK, (const UINT8*)page, sizeof(page) - 1, 0);
    listen(&peer);

    check(
        connected && same_bytes(peer.Text, "HTTP/1.1 200 OK\r\n", 17)
            && ends_with(&peer, "\r\n\r\nMicrosoft Connect Test", 26) && (peer.Flags & FIN) != 0,
        L"a page comes through a connection whose sums the card puts in, and the server ends it when it was asked to"
    );

    send_segment(&peer, FIN | ACK, NULL, 0, 0);
    listen(&peer);

    const BOOLEAN ended = (peer.Flags & RST) == 0;

    send_segment(&peer, ACK, (const UINT8*)page, 1, 0);
    listen(&peer);
    check(ended && (peer.Flags & RST) != 0, L"which is over when both have ended it");

    // A request of some thousand bytes, which the card divides: the server only answers when it has all of it, in
    // order.
    static UINT8 request[3500];
    static const char head[] = "GET /nothing HTTP/1.1\r\nHost: another.example\r\nX-Long: ";

    g_system->BootServices->SetMem(request, sizeof(request), 'x');
    g_system->BootServices->CopyMem(request, (VOID*)head, sizeof(head) - 1);
    g_system->BootServices->CopyMem(request + sizeof(request) - 4, (VOID*)"\r\n\r\n", 4);

    const BOOLEAN again = connect(&peer, server, 80, 6001);

    (VOID) card_read(0x40F8);
    (VOID) card_read(GOOD_SENT);
    send_segment(&peer, ACK, request, sizeof(request), 1000);

    const BOOLEAN divided = card_read(0x40F8) == 1 && card_read(GOOD_SENT) == 4;

    listen(&peer);

    check(
        again && divided && same_bytes(peer.Text, "HTTP/1.1 404 Not Found\r\n", 24) && ends_with(&peer, "\r\n\r\n", 4)
            && (peer.Flags & (FIN | RST)) == 0,
        L"a packet of 3500 bytes goes out as four segments that are one request to the server"
    );

    const UINT32 before = peer.Length;

    send_segment(&peer, ACK, (const UINT8*)page, sizeof(page) - 1, 0);
    listen(&peer);

    check(
        peer.Length > before && ends_with(&peer, "Microsoft Connect Test", 22),
        L"and the same connection takes a second one"
    );

    check(
        !connect(&peer, server, 443, 6002) && peer.Flags == (RST | ACK), L"at another port nobody takes a connection"
    );
}

// --[ The ways the card hands over what came
// ]--------------------------------------------------------------------------------

static VOID check_loopback(VOID)
{
    // Buffers of 256 bytes, the checksum of the frame left on, and every frame that is sent comes back.
    start_card(RECEIVES | RECEIVES_ALL | LOOPS_BACK | BROADCASTS | BUFFERS_OF_256);

    static const UINT8 other[6] = {0x02, 1, 2, 3, 4, 5};
    UINT8* body = begin_frame(other, 0x88B5);

    for (UINT32 i = 0; i < 986; ++i)
    {
        body[i] = (UINT8)(i ^ (i >> 8));
    }

    const BOOLEAN sent = send(1000);
    const UINT32 length = receive();

    // The sum of a frame with its own behind it is the same for every frame (IEEE 802.3, 3.2.9).
    UINT32 crc = 0xFFFFFFFF;

    for (UINT32 i = 0; i < length; ++i)
    {
        crc ^= g_in[i];

        for (UINTN bit = 0; bit < 8; ++bit)
        {
            crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xEDB88320 : 0);
        }
    }

    check(
        sent && length == 1004 && g_received == 4 && same_bytes(g_in, g_out, 1000) && crc == 0xDEBB20E3,
        L"a frame longer than a buffer fills several, and ends with its checksum"
    );

    start_card(RECEIVES | LOOPS_BACK | STRIPS_CRC);

    const BOOLEAN dropped = send(1000) && receive() == 0;
    static const UINT8 many[6] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB};

    g_system->BootServices->CopyMem(g_out, (VOID*)many, 6);

    const BOOLEAN unknown = send(100) && receive() == 0;

    // Bits 47 to 36 of the address: 0xFB0.
    card_write(MULTICAST_TABLE + (0xFB0 >> 5) * 4, 1U << (0xFB0 & 0x1F));

    const BOOLEAN known = send(100) && receive() == 100;

    g_system->BootServices->CopyMem(g_out, g_card, 6);

    check(
        dropped && unknown && known && send(100) && receive() == 100,
        L"the card takes what is for its address and for the groups it was told of, and nothing else"
    );

    card_write(VLAN_TYPE, 0x8100);
    card_write(CONTROL, card_read(CONTROL) & ~(UINT32)CONTROL_VLAN);
    put16(g_out + 12, 0x8100);
    put16(g_out + 14, 0x2005);

    const BOOLEAN kept = send(100) && receive() == 100 && get16(g_in + 12) == 0x8100;

    card_write(CONTROL, card_read(CONTROL) | CONTROL_VLAN);
    put16(g_out + 12, 0x88B5);

    const UINT32 at = g_received;

    queue(100, COMMAND_END | COMMAND_CRC | COMMAND_REPORT | COMMAND_VLAN, 0x20070000);
    flush();
    wait(100);

    const UINT32 status = g_receiving[at].Words[3];

    check(
        kept && (status & 0x08) != 0 && status >> 16 == 0x2007 && receive() == 100 && same_bytes(g_in, g_out, 100),
        L"the tag of a virtual network is put in and taken out by the card when it is told to"
    );
}

static VOID check_sums(VOID)
{
    start_card(RECEIVES | LOOPS_BACK | STRIPS_CRC);
    card_write(RECEIVE_SUMS, 0x300 | ETHERNET);

    const UINT8 router[6] = {
        g_router_card[0],
        g_router_card[1],
        g_router_card[2],
        g_router_card[3],
        g_router_card[4],
        g_router_card[5],
    };

    g_system->BootServices->CopyMem(g_router_card, g_card, 6);

    const UINT32 length = DATAGRAM + 33;
    UINT32 words[3][2];

    for (UINTN round = 0; round < 3; ++round)
    {
        UINT8* datagram = begin_packet(UDP, MACHINE, MACHINE, length);
        put16(datagram, 1);
        put16(datagram + 2, 2);
        put16(datagram + 4, length);
        put16(datagram + 6, ~sum_of(datagram, length, sum_of_ends(g_out + ETHERNET, length)));

        datagram[12] ^= round == 1 ? 1 : 0;
        g_out[ETHERNET + 1] ^= round == 2 ? 1 : 0;

        const UINT32 at = g_received;

        send(ETHERNET + PACKET + length);
        wait(100);
        words[round][0] = g_receiving[at].Words[3] & 0xFFFF;

        const UINT32 sum = g_receiving[at].Words[2] >> 16;
        words[round][1] = (((sum & 0xFF) << 8) | (sum >> 8)) == sum_of(g_out + ETHERNET, PACKET + length, 0);
        receive();
    }

    g_system->BootServices->CopyMem(g_router_card, (VOID*)router, 6);

    check(
        words[0][0] == 0x0063 && words[1][0] == 0x2063 && words[2][0] == 0x4063 && words[0][1] && words[1][1]
            && words[2][1],
        L"of what comes the card says whether the sums of the packet and of the datagram are right, and gives the sum "
        L"it has"
    );
}

static VOID EFIAPI on_interrupt(UINT64* frame)
{
    (VOID) frame;
    ++g_interrupts;
    g_causes |= card_read(CAUSES);
    *(volatile UINT32*)(LOCAL_APIC + 0xB0) = 0;
}

static UINT32 io_apic(UINT32 index, BOOLEAN writes, UINT32 value)
{
    *(volatile UINT32*)IO_APIC = index;

    if (writes)
    {
        *(volatile UINT32*)(IO_APIC + 0x10) = value;
    }

    return *(volatile UINT32*)(IO_APIC + 0x10);
}

static UINTN interrupts_in(UINTN microseconds)
{
    g_interrupts = 0;
    g_causes = 0;
    _enable();

    for (UINTN i = 0; i < microseconds; i += 10)
    {
        g_system->BootServices->Stall(10);
    }

    _disable();

    return g_interrupts;
}

static VOID check_interrupts(VOID)
{
#pragma pack(push, 1)

    struct
    {
        UINT16 Limit;
        UINT8* Base;
    } table;

#pragma pack(pop)

    // mov ax, cs; ret
    static const UINT8 reads_segment[] = {0x66, 0x8C, 0xC8, 0xC3};
    const UINT32 vector = 0x51;
    const UINT32 entry = 0x10 + 2 * CARD_LINE;
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    EFI_PHYSICAL_ADDRESS page = 0;

    boot->AllocatePages(AllocateAnyPages, EfiLoaderCode, 1, &page);
    boot->CopyMem((VOID*)page, (VOID*)reads_segment, sizeof(reads_segment));
    make_handler((UINT8*)page + 16, on_interrupt, FALSE);
    __sidt(&table);
    set_gate(table.Base, vector, (UINT8*)page + 16, ((UINT16(EFIAPI*)(void))page)());

    const UINT32 spurious = *(volatile UINT32*)(LOCAL_APIC + 0xF0);
    *(volatile UINT32*)(LOCAL_APIC + 0xF0) = spurious | 0x100;
    io_apic(entry + 1, TRUE, (*(volatile UINT32*)(LOCAL_APIC + 0x20) >> 24) << 24);

    // A level, as the lines of the PCI bus are.
    io_apic(entry, TRUE, vector | 0x8000);

    start_card(RECEIVES | LOOPS_BACK | STRIPS_CRC);
    begin_frame(g_card, 0x88B5);
    (VOID) card_read(CAUSES);
    send(100);
    wait(100);

    const BOOLEAN silent = interrupts_in(50) == 0;

    card_write(MASK_SET, CAUSE_SENT | CAUSE_RECEIVED);

    const BOOLEAN once = interrupts_in(50) == 1
        && (g_causes & (CAUSE_SENT | CAUSE_RECEIVED)) == (CAUSE_SENT | CAUSE_RECEIVED);

    receive();

    check(
        silent && once && interrupts_in(50) == 0 && (configuration(0x04) & 0x00080000) == 0,
        L"what the card has to say interrupts the processor when it is let, and once when the handler reads it"
    );

    // Waiting for more: the interrupt comes 200 microseconds after the frame. And not twice in a millisecond.
    card_write(RECEIVE_DELAY, 195);
    card_write(MASK_CLEAR, CAUSE_SENT);
    send(100);

    const BOOLEAN early = interrupts_in(100) == 0;

    const BOOLEAN later = interrupts_in(200) == 1
        && g_causes == (CAUSE_RECEIVED | (g_causes & ~(UINT32)CAUSE_RECEIVED));

    card_write(THROTTLE, 3906);
    interrupts_in(1100);
    card_write(CAUSES_SET, CAUSE_RECEIVED);

    const BOOLEAN first = interrupts_in(50) == 1;

    card_write(CAUSES_SET, CAUSE_RECEIVED);

    check(
        early && later && first && interrupts_in(500) == 0 && interrupts_in(1000) == 1,
        L"it waits for more frames as long as it was told, and between two interrupts"
    );

    card_write(THROTTLE, 0);

    const UINT32 command = configuration(0x04) & 0xFFFF;
    configure(0x04, command | 0x400);
    card_write(CAUSES_SET, CAUSE_RECEIVED);

    const BOOLEAN held = interrupts_in(50) == 0 && (configuration(0x04) & 0x00080000) != 0;

    configure(0x04, command);
    check(held && interrupts_in(50) == 1, L"with its pin turned off the card has it only in its status");

    card_write(MASK_CLEAR, 0xFFFFFFFF);
    io_apic(entry, TRUE, 0x10000);
    *(volatile UINT32*)(LOCAL_APIC + 0xF0) = spurious;
    set_gate(table.Base, vector, NULL, 0);
    boot->FreePages(page, 1);
}

static VOID check_master(VOID)
{
    start_card(RECEIVES | LOOPS_BACK | STRIPS_CRC);
    begin_frame(g_card, 0x88B5);

    const UINT32 command = configuration(0x04) & 0xFFFF;
    configure(0x04, command & ~4U);
    queue(100, COMMAND_END | COMMAND_CRC | COMMAND_REPORT, 0);

    const BOOLEAN stands = !flush() && card_read(TRANSMIT_RING + RING_HEAD) == 0;

    configure(0x04, command);
    check(stands && flush() && receive() == 100, L"without the right to the bus the card reads no descriptor");
    (VOID) card_read(GOOD_RECEIVED);

    check(
        send(100) && receive() == 100 && card_read(GOOD_RECEIVED) == 1 && card_read(GOOD_RECEIVED) == 0,
        L"the card counts what came, from nothing again after every reading"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    if (configuration(0) != 0x100E8086)
    {
        check(configuration(0) == 0xFFFFFFFF, L"this machine has no network card");
        return;
    }

    g_registers = (volatile UINT8*)(UINT64)(configuration(0x10) & ~0xFU);
    g_ports = (UINT16)(configuration(0x18) & ~3U);
    check_configuration();
    check_windows();
    check_settings();
    check_link();

    EFI_PHYSICAL_ADDRESS memory = 0xFFFFFFFF;
    const UINTN pages = 2 + DESCRIPTORS * BUFFER / 4096;

    g_system->BootServices->AllocatePages(AllocateMaxAddress, EfiBootServicesData, pages, &memory);
    g_sending = (volatile DESCRIPTOR*)memory;
    g_receiving = g_sending + DESCRIPTORS;
    g_out = (UINT8*)memory + 4096;
    g_buffers = g_out + 4096;
    start_card(RECEIVES | BROADCASTS | STRIPS_CRC);
    check_addresses();
    check_echo();

    const UINT32 server = check_names();

    check_time();
    check_connections(server);
    check_loopback();
    check_sums();
    check_interrupts();
    check_master();
    card_write(CONTROL, card_read(CONTROL) | CONTROL_RESET);
    g_system->BootServices->FreePages(memory, pages);
}
