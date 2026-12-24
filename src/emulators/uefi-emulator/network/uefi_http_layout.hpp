#pragma once

#include "../uefi_layout.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// EFI_HTTP_PROTOCOL (UEFI 2.10, 29.6).
namespace sogen::uefi::http
{
    constexpr std::array<std::string_view, 6>
        names{"GetModeData", "Configure", "Request", "Cancel", "Response", "Poll"};

    constexpr uint32_t version_1_0 = 0;
    constexpr uint32_t version_1_1 = 1;

    constexpr std::array<std::string_view, 9>
        methods{"GET", "POST", "PATCH", "OPTIONS", "CONNECT", "HEAD", "PUT", "DELETE", "TRACE"};

    constexpr uint32_t method_connect = 4;
    constexpr uint32_t method_head = 5;

    // The number of an answer as EFI_HTTP_STATUS_CODE counts it is its place here; the first stands for every other.
    constexpr std::array<uint16_t, 43> status_codes{0,   100, 101, 200, 201, 202, 203, 204, 205, 206, 300,
                                                    301, 302, 303, 304, 305, 307, 400, 401, 402, 403, 404,
                                                    405, 406, 407, 408, 409, 410, 411, 412, 413, 414, 415,
                                                    416, 417, 500, 501, 502, 503, 504, 505, 308, 429};

    struct config
    {
        uint32_t version{};
        uint32_t timeout_milliseconds{};
        uint8_t local_is_ipv6{};
        std::array<uint8_t, 7> padding{};
        uint64_t access_point{};
    };

    static_assert(sizeof(config) == 24);

    struct access_point
    {
        uint8_t default_address{};
        std::array<uint8_t, 4> address{};
        std::array<uint8_t, 4> mask{};
        uint8_t padding{};
        uint16_t port{};
    };

    static_assert(sizeof(access_point) == 12);

    struct request
    {
        uint32_t method{};
        uint32_t padding{};
        uint64_t url{};
    };

    struct header
    {
        uint64_t name{};
        uint64_t value{};
    };

    struct message
    {
        uint64_t data{};
        uint64_t header_count{};
        uint64_t headers{};
        uint64_t body_length{};
        uint64_t body{};
    };

    static_assert(sizeof(message) == 40);
}

// EFI_IP4_CONFIG2_PROTOCOL (UEFI 2.10, 28.5).
namespace sogen::uefi::ip4_config
{
    constexpr std::array<std::string_view, 4> names{"SetData", "GetData", "RegisterDataNotify", "UnregisterDataNotify"};

    enum class data_type : uint32_t
    {
        interface_info = 0,
        policy = 1,
        manual_address = 2,
        gateway = 3,
        name_server = 4,
        count = 5,
    };

    constexpr uint32_t policy_static = 0;
    constexpr uint32_t policy_dhcp = 1;

    struct interface_info
    {
        std::array<char16_t, 32> name{};
        uint8_t type{};
        std::array<uint8_t, 3> padding_1{};
        uint32_t address_size{};
        std::array<uint8_t, 32> card{};
        std::array<uint8_t, 4> station{};
        std::array<uint8_t, 4> mask{};
        uint32_t route_table_size{};
        uint32_t padding_2{};
        uint64_t route_table{};
    };

    static_assert(sizeof(interface_info) == 128);

    struct manual_address
    {
        std::array<uint8_t, 4> address{};
        std::array<uint8_t, 4> mask{};
    };
}
