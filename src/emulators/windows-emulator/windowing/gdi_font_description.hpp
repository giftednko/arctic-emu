#pragma once

#include "gdi_character_set.hpp"
#include <platform/platform.hpp>

#include <ft2build.h>
#include FT_FREETYPE_H

#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace sogen
{
    using gdi_font_keys = std::set<std::u16string, std::less<>>;

    // What a font says of itself: its names, what GDI lists of it, and what GDI chooses it by.
    struct gdi_font_description
    {
        std::u16string family{};
        std::u16string full_name{};
        std::u16string style{};

        // As gdi_font_key gives them, the last two in every language.
        std::u16string family_key{};
        gdi_font_keys family_keys{};
        gdi_font_keys full_name_keys{};

        int32_t weight{};
        bool is_bold{};
        bool is_italic{};
        bool is_symbol{};
        bool is_monospaced{};

        gdi_character_set characters{};

        // What GDI says of them. It takes a font of symbols for one that has all of them.
        std::vector<gdi_character_range> listed_characters{};

        // In the order in which GDI lists them.
        std::vector<uint8_t> charsets{};
        bool has_oem_charset{};

        // What GDI lists: the font at a size of 24 points.
        uint32_t type{};
        int32_t listed_width{};
        EMU_NEWTEXTMETRICEXW listed_metrics{};

        bool has_charset(uint8_t charset) const;

        // Whether there is a second font with an @ before its name, whose letters lie on their side for lines that run
        // down. GDI makes one of every font for the scripts of East Asia.
        bool has_vertical_form() const;
    };

    // A name as GDI compares it: without the case of its letters, and as long as a LOGFONT can hold.
    std::u16string gdi_font_key(std::u16string_view name);

    // Chooses the characters of the font as well. Throws std::invalid_argument if GDI could not use it.
    gdi_font_description describe_font(FT_Face face);
}
