#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// EFI_PXE_BASE_CODE_PROTOCOL (UEFI 2.10, 24.3) and its callback (24.4).
namespace sogen::uefi::pxe
{
    constexpr uint64_t revision_value = 0x00010000;
    constexpr uint64_t first_service = 0x08;

    constexpr std::array<std::string_view, 12> names{
        "Start",
        "Stop",
        "Dhcp",
        "Discover",
        "Mtftp",
        "UdpWrite",
        "UdpRead",
        "SetIpFilter",
        "Arp",
        "SetParameters",
        "SetStationIp",
        "SetPackets",
    };

    constexpr uint64_t mode = 0x68;
    constexpr uint64_t size = 0x70;

    // An address with its highest byte first, in as much room as one of IPv6 takes.
    using address = std::array<uint8_t, 16>;
    using card_address = std::array<uint8_t, 32>;
    using packet = std::array<uint8_t, 1472>;

    constexpr size_t most_filters = 8;
    constexpr size_t most_neighbours = 8;
    constexpr size_t most_routes = 8;

    struct ip_filter
    {
        uint8_t filters{};
        uint8_t count{};
        uint16_t reserved{};
        std::array<address, most_filters> list{};
    };

    struct neighbour
    {
        address ip{};
        card_address card{};
    };

    struct route
    {
        address ip{};
        address mask{};
        address gateway{};
    };

    struct icmp_error
    {
        uint8_t type{};
        uint8_t code{};
        uint16_t checksum{};
        uint32_t rest{};
        std::array<uint8_t, 494> data{};
        std::array<uint8_t, 2> padding{};
    };

    struct tftp_error
    {
        uint8_t code{};
        std::array<char, 127> text{};
    };

    struct mode_data
    {
        uint8_t started{};
        uint8_t ipv6_available{};
        uint8_t ipv6_supported{};
        uint8_t using_ipv6{};
        uint8_t bis_supported{};
        uint8_t bis_detected{};
        uint8_t auto_arp{};
        uint8_t send_guid{};
        uint8_t discover_valid{};
        uint8_t ack_received{};
        uint8_t proxy_offer_received{};

        uint8_t pxe_discover_valid{};
        uint8_t pxe_reply_received{};
        uint8_t pxe_bis_reply_received{};

        uint8_t icmp_error_received{};
        uint8_t tftp_error_received{};
        uint8_t make_callbacks{};
        uint8_t time_to_live{};
        uint8_t type_of_service{};
        uint8_t padding{};
        address station{};
        address mask{};

        // The discover, the ack, the proxy's offer, the discover and the reply of PXE, and the reply with credentials.
        std::array<packet, 6> packets{};
        ip_filter filter{};
        uint32_t neighbour_count{};
        std::array<neighbour, most_neighbours> neighbours{};
        uint32_t route_count{};
        std::array<route, most_routes> routes{};
        icmp_error icmp{};
        tftp_error tftp{};
    };

    static_assert(
        offsetof(mode_data, station) == 20 && offsetof(mode_data, packets) == 52 && offsetof(mode_data, filter) == 8884
        && offsetof(mode_data, neighbour_count) == 9016 && offsetof(mode_data, route_count) == 9404
        && offsetof(mode_data, icmp) == 9792 && offsetof(mode_data, tftp) == 10296 && sizeof(mode_data) == 10424
    );

    constexpr uint64_t validity_flags = offsetof(mode_data, discover_valid);

    constexpr uint8_t default_time_to_live = 64;

    enum operation : uint32_t
    {
        tftp_size = 1,
        tftp_read = 2,
        tftp_write = 3,
        tftp_directory = 4,
        mtftp_directory = 7,
    };

    constexpr uint16_t any_source = 0x01;
    constexpr uint16_t any_source_port = 0x02;
    constexpr uint16_t any_destination = 0x04;
    constexpr uint16_t any_destination_port = 0x08;
    constexpr uint16_t use_filter = 0x10;
    constexpr uint16_t may_be_in_parts = 0x20;

    constexpr uint8_t takes_station = 0x01;
    constexpr uint8_t takes_broadcast = 0x02;
    constexpr uint8_t takes_all = 0x04;
    constexpr uint8_t takes_all_multicast = 0x08;
    constexpr uint8_t all_filters = 0x0F;

    // EFI_PXE_BASE_CODE_CALLBACK_PROTOCOL: what is under way, and whether it is to go on.
    constexpr uint64_t callback_function = 0x08;
    constexpr uint64_t on_dhcp = 1;
    constexpr uint64_t on_tftp = 3;
    constexpr uint64_t on_udp_write = 4;
    constexpr uint64_t on_udp_read = 5;
    constexpr uint64_t on_arp = 6;
    constexpr uint32_t goes_on = 1;

    constexpr size_t largest_datagram = 1472;
}
