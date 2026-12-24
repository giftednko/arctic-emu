#pragma once

#include "../uefi_layout.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// EFI_DNS4_PROTOCOL (UEFI 2.10, 29.3).
namespace sogen::uefi::dns
{
    constexpr std::array<std::string_view, 8> names{
        "GetModeData",
        "Configure",
        "HostNameToIp",
        "IpToHostName",
        "GeneralLookUp",
        "UpdateDnsCache",
        "Poll",
        "Cancel",
    };

    struct config
    {
        uint64_t server_count{};
        uint64_t servers{};
        uint8_t default_setting{};
        uint8_t cache{};
        uint8_t protocol{};
        std::array<uint8_t, 4> station{};
        std::array<uint8_t, 4> mask{};
        uint8_t padding_1{};
        uint16_t local_port{};
        uint16_t padding_2{};
        uint32_t retry_count{};
        uint32_t retry_interval{};
    };

    static_assert(sizeof(config) == 40);

    struct cache_entry
    {
        uint64_t name{};
        uint64_t address{};
        uint32_t timeout{};
        uint32_t padding{};
    };

    struct mode
    {
        config configured{};
        uint32_t server_count{};
        uint32_t padding_1{};
        uint64_t servers{};
        uint32_t cache_count{};
        uint32_t padding_2{};
        uint64_t cache{};
    };

    static_assert(sizeof(mode) == 72);

    struct token
    {
        uint64_t event{};
        uint64_t status{};
        uint32_t retry_count{};
        uint32_t retry_interval{};
        uint64_t answer{};
    };

    static_assert(sizeof(token) == 32);

    struct addresses
    {
        uint32_t count{};
        uint32_t padding{};
        uint64_t list{};
    };
}
