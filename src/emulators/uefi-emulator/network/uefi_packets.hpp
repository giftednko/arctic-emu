#pragma once

#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// The numbers of packets, which have their highest byte first, and the sums over them (RFC 1071).
namespace sogen::uefi::packets
{
    using bytes = std::vector<uint8_t>;

    constexpr size_t frame_header = 14;
    constexpr size_t smallest_frame = 60;
    constexpr size_t packet_header = 20;
    constexpr size_t datagram_header = 8;
    constexpr size_t segment_header = 20;
    constexpr size_t largest_packet = 1500;
    constexpr size_t largest_segment = largest_packet - packet_header - segment_header;

    constexpr uint16_t type_ipv4 = 0x0800;
    constexpr uint16_t type_arp = 0x0806;

    constexpr uint8_t protocol_icmp = 1;
    constexpr uint8_t protocol_tcp = 6;
    constexpr uint8_t protocol_udp = 17;

    // Not put together from its two bytes: MSVC 19.51 takes the highest bit of such a number for 0 where it is asked
    // for alone and the number is used again behind that.
    inline uint16_t get16(const std::span<const uint8_t> data, const size_t offset)
    {
        static_assert(std::endian::native == std::endian::little);

        uint16_t value{};
        std::memcpy(&value, data.subspan(offset, sizeof(value)).data(), sizeof(value));

        return static_cast<uint16_t>((value << 8) | (value >> 8));
    }

    inline uint32_t get32(const std::span<const uint8_t> data, const size_t offset)
    {
        return (uint32_t{get16(data, offset)} << 16) | get16(data, offset + 2);
    }

    inline void add16(bytes& data, const uint16_t value)
    {
        data.push_back(static_cast<uint8_t>(value >> 8));
        data.push_back(static_cast<uint8_t>(value));
    }

    inline void add32(bytes& data, const uint32_t value)
    {
        add16(data, static_cast<uint16_t>(value >> 16));
        add16(data, static_cast<uint16_t>(value));
    }

    inline void add(bytes& data, const std::span<const uint8_t> more)
    {
        data.insert(data.end(), more.begin(), more.end());
    }

    inline void add(bytes& data, const std::string_view text)
    {
        data.insert(data.end(), text.begin(), text.end());
    }

    inline void set16(bytes& data, const size_t offset, const uint16_t value)
    {
        data[offset] = static_cast<uint8_t>(value >> 8);
        data[offset + 1] = static_cast<uint8_t>(value);
    }

    inline uint32_t sum_of(const std::span<const uint8_t> data)
    {
        uint32_t sum{};

        for (size_t i = 0; i < data.size(); ++i)
        {
            sum += (i & 1) != 0 ? data[i] : uint32_t{data[i]} << 8;
        }

        return sum;
    }

    inline uint16_t folded(uint32_t sum)
    {
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return static_cast<uint16_t>(sum);
    }

    // The sum over what a datagram and a segment take from their packet's header.
    inline uint32_t sum_of_ends(const uint32_t from, const uint32_t to, const uint8_t protocol, const size_t length)
    {
        return (from >> 16) + (from & 0xFFFF) + (to >> 16) + (to & 0xFFFF) + protocol + static_cast<uint32_t>(length);
    }

    inline std::string address_text(const uint32_t address)
    {
        return std::to_string(address >> 24) + "." + std::to_string((address >> 16) & 0xFF) + "."
            + std::to_string((address >> 8) & 0xFF) + "." + std::to_string(address & 0xFF);
    }

    // What a program asked for goes into the log, where only what can be read of it belongs.
    inline std::string readable(const std::string_view text)
    {
        constexpr size_t most = 200;
        std::string result{};

        for (const auto c : text.substr(0, most))
        {
            result.push_back(c > 0x20 && c < 0x7F ? c : '?');
        }

        return result;
    }
}
