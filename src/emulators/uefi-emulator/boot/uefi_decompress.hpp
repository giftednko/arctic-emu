#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace sogen::uefi
{
    // What the specification's compression (UEFI 2.10, 19.2) says in front of its bits: how long they are, and what
    // comes out.
    struct compressed_sizes
    {
        static constexpr size_t size = 8;

        uint32_t compressed{};
        uint32_t original{};
    };

    std::optional<compressed_sizes> compressed_sizes_of(std::span<const uint8_t> source);

    // Nothing for a stream that is broken.
    std::optional<std::vector<uint8_t>> decompress(std::span<const uint8_t> source);
}
