#pragma once

#include <cstdint>
#include <cstring>
#include <string_view>
#include <vector>

namespace sogen::test
{
    using bytes = std::vector<uint8_t>;

    template <typename T>
    void put(bytes& data, const size_t offset, const T value)
    {
        std::memcpy(data.data() + offset, &value, sizeof(T));
    }

    // With the highest byte first.
    template <typename T>
    void put_swapped(bytes& data, const size_t offset, const T value)
    {
        for (size_t i = 0; i < sizeof(T); ++i)
        {
            data[offset + i] = static_cast<uint8_t>(value >> (8 * (sizeof(T) - 1 - i)));
        }
    }

    inline void put_text(bytes& data, const size_t offset, const std::string_view text)
    {
        std::memcpy(data.data() + offset, text.data(), text.size());
    }

    // The CRC-32 with the lowest bit first, by its polynomial.
    inline uint32_t checksum(
        const bytes& data,
        const size_t offset,
        const size_t size,
        const uint32_t polynomial = 0xEDB88320
    )
    {
        uint32_t value = 0xFFFFFFFF;

        for (size_t i = 0; i < size; ++i)
        {
            value ^= data[offset + i];

            for (int bit = 0; bit < 8; ++bit)
            {
                value = (value >> 1) ^ ((value & 1) != 0 ? polynomial : 0);
            }
        }

        return ~value;
    }
}
