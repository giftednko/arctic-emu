#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace sogen::uefi
{
    // A character of the console: EFI_NARROW_GLYPH's 8 by 19 pixels, the leftmost one in the highest bit
    // (UEFI 2.10, 33.3.1).
    struct glyph
    {
        static constexpr uint32_t width = 8;
        static constexpr uint32_t height = 19;

        std::array<uint8_t, height> rows{};
    };

    // Latin and its supplement, and the lines, blocks, triangles and arrows of the text output protocol (12.4.1).
    std::optional<glyph> glyph_of(char16_t character);
}
