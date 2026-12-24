#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace sogen::code_signing
{
    using bytes = std::span<const uint8_t>;

    // A field of a structure, as the memory has it. What lies behind the data reads as zero.
    template <typename T>
    T read_field(const bytes data, const size_t offset)
    {
        T value{};

        if (offset <= data.size() && sizeof(T) <= data.size() - offset)
        {
            std::memcpy(&value, data.data() + offset, sizeof(T));
        }

        return value;
    }
}
