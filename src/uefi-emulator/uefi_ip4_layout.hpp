#pragma once

#include "uefi_layout.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// Tcp4 (UEFI 2.10, 28.1) and Udp4 (30.1), and what they tell of the IPv4 below them (28.3).
namespace sogen::uefi::ip4
{
    using address = std::array<uint8_t, 4>;

    // EFI_SERVICE_BINDING_PROTOCOL (11.6).
    namespace binding
    {
        constexpr std::array<std::string_view, 2> names{"CreateChild", "DestroyChild"};
        constexpr uint64_t size = 0x10;
    }

    constexpr std::array<std::string_view, 8> udp_names{"GetModeData", "Configure", "Groups", "Routes",
                                                        "Transmit",    "Receive",   "Cancel", "Poll"};
    constexpr std::array<std::string_view, 10> tcp_names{"GetModeData", "Configure", "Routes", "Connect", "Accept",
                                                         "Transmit",    "Receive",   "Close",  "Cancel",  "Poll"};

    struct managed_config
    {
        uint32_t received_queue_timeout{};
        uint32_t transmit_queue_timeout{};
        uint16_t protocol_filter{};
        uint8_t unicast{};
        uint8_t multicast{};
        uint8_t broadcast{};
        uint8_t promiscuous{};
        uint8_t flush_on_reset{};
        uint8_t timestamps{};
        uint8_t no_background_polling{};
        std::array<uint8_t, 3> padding{};
    };

    static_assert(sizeof(managed_config) == 20);

    struct ip_config
    {
        uint8_t default_protocol{};
        uint8_t any_protocol{};
        uint8_t icmp_errors{};
        uint8_t broadcast{};
        uint8_t promiscuous{};
        uint8_t default_address{};
        address station{};
        address mask{};
        uint8_t type_of_service{};
        uint8_t time_to_live{};
        uint8_t do_not_fragment{};
        uint8_t raw_data{};
        std::array<uint8_t, 2> padding{};
        uint32_t receive_timeout{};
        uint32_t transmit_timeout{};
    };

    static_assert(sizeof(ip_config) == 28);

    struct route
    {
        address subnet{};
        address mask{};
        address gateway{};
    };

    struct ip_mode
    {
        uint8_t is_started{};
        std::array<uint8_t, 3> padding_1{};
        uint32_t most_packet_size{};
        ip_config config{};
        uint8_t is_configured{};
        std::array<uint8_t, 3> padding_2{};
        uint32_t group_count{};
        uint32_t padding_3{};
        uint64_t group_table{};
        uint32_t route_count{};
        uint32_t padding_4{};
        uint64_t route_table{};
        uint32_t icmp_type_count{};
        uint32_t padding_5{};
        uint64_t icmp_type_list{};
    };

    static_assert(sizeof(ip_mode) == 88);

    // The data of a token: a table of pieces behind a header.
    struct fragment
    {
        uint32_t length{};
        uint32_t padding{};
        uint64_t buffer{};
    };

    static_assert(sizeof(fragment) == 16);

    // The token of Udp4, of Ip4 and of ManagedNetwork; the ones of Tcp4 begin the same way.
    struct token
    {
        uint64_t event{};
        uint64_t status{};
        uint64_t packet{};
    };

    struct udp_session
    {
        address source{};
        uint16_t source_port{};
        address destination{};
        uint16_t destination_port{};
    };

    static_assert(sizeof(udp_session) == 12);

    struct udp_config
    {
        uint8_t broadcast{};
        uint8_t promiscuous{};
        uint8_t any_port{};
        uint8_t duplicate_port{};
        uint8_t type_of_service{};
        uint8_t time_to_live{};
        uint8_t do_not_fragment{};
        uint8_t padding_1{};
        uint32_t receive_timeout{};
        uint32_t transmit_timeout{};
        uint8_t default_address{};
        address station{};
        address mask{};
        uint8_t padding_2{};
        uint16_t station_port{};
        address remote{};
        uint16_t remote_port{};
        uint16_t padding_3{};
    };

    static_assert(sizeof(udp_config) == 36);

    struct udp_transmission
    {
        uint64_t session{};
        uint64_t gateway{};
        uint32_t length{};
        uint32_t count{};
    };

    struct tcp_access_point
    {
        uint8_t default_address{};
        address station{};
        address mask{};
        uint8_t padding{};
        uint16_t station_port{};
        address remote{};
        uint16_t remote_port{};
        uint8_t active{};
        uint8_t padding_2{};
    };

    static_assert(sizeof(tcp_access_point) == 20);

    struct tcp_options
    {
        uint32_t receive_buffer{};
        uint32_t send_buffer{};
        uint32_t most_waiting{};
        uint32_t connection_timeout{};
        uint32_t data_retries{};
        uint32_t fin_timeout{};
        uint32_t time_wait_timeout{};
        uint32_t keep_alive_probes{};
        uint32_t keep_alive_time{};
        uint32_t keep_alive_interval{};
        uint8_t nagle{};
        uint8_t time_stamps{};
        uint8_t window_scaling{};
        uint8_t selective_acknowledgment{};
        uint8_t path_discovery{};
        std::array<uint8_t, 3> padding{};
    };

    static_assert(sizeof(tcp_options) == 48);

    struct tcp_config
    {
        uint8_t type_of_service{};
        uint8_t time_to_live{};
        tcp_access_point access{};
        std::array<uint8_t, 2> padding{};
        uint64_t options{};
    };

    static_assert(sizeof(tcp_config) == 32);

    enum class tcp_state : uint32_t
    {
        closed = 0,
        listen = 1,
        syn_sent = 2,
        syn_received = 3,
        established = 4,
        fin_wait_1 = 5,
        fin_wait_2 = 6,
        closing = 7,
        time_wait = 8,
        close_wait = 9,
        last_ack = 10,
    };

    // The data of a token of Tcp4 that sends ("push", "urgent") or takes ("urgent").
    struct tcp_data
    {
        std::array<uint8_t, 4> flags{};
        uint32_t length{};
        uint32_t count{};
        uint32_t padding{};
    };

    static_assert(sizeof(tcp_data) == 16);

    // Where a token of Tcp4 has more than an event and a status.
    constexpr uint64_t token_new_child = 0x10;
    constexpr uint64_t token_data = 0x10;
    constexpr uint64_t token_abort = 0x10;
}

// ManagedNetwork (UEFI 2.10, 25.1).
namespace sogen::uefi::managed_network
{
    constexpr std::array<std::string_view, 8> names{"GetModeData", "Configure", "McastIpToMac", "Groups",
                                                    "Transmit",    "Receive",   "Cancel",       "Poll"};

    struct reception
    {
        uefi::time time{};
        uint64_t recycle{};
        uint32_t packet_length{};
        uint32_t header_length{};
        uint32_t address_length{};
        uint32_t data_length{};
        uint8_t is_broadcast{};
        uint8_t is_multicast{};
        uint8_t is_promiscuous{};
        uint8_t padding_1{};
        uint16_t protocol{};
        uint16_t padding_2{};
        uint64_t destination{};
        uint64_t source{};
        uint64_t header{};
        uint64_t data{};
    };

    static_assert(sizeof(reception) == 0x50);

    // The table of its pieces is behind it.
    struct transmission
    {
        uint64_t destination{};
        uint64_t source{};
        uint16_t protocol{};
        uint16_t padding{};
        uint32_t data_length{};
        uint16_t header_length{};
        uint16_t count{};
        uint32_t padding_2{};
    };

    static_assert(sizeof(transmission) == 0x20);
}
