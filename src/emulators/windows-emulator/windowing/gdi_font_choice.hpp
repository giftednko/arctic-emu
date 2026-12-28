#pragma once

#include "gdi_font_catalog.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace sogen
{
    // A font that a program can use. It is one of the system's, or lies in a file that the program has added.
    struct gdi_available_font
    {
        const gdi_font_description* description{};

        // Set for a font of the system.
        const windows_path* path{};

        // The number of the file that the program has added.
        uint32_t file{};
        uint32_t face{};

        bool is_listed{true};
        bool is_private{};
    };

    struct gdi_font_choice
    {
        gdi_available_font font{};

        // What GetTextFace gives for it.
        std::u16string name{};

        // The character set that is asked for if the font has it, else DEFAULT_CHARSET.
        uint8_t charset{DEFAULT_CHARSET};
    };

    // Whether a font has the letters of a character set, either itself or in a font that the registry links to it.
    bool offers_charset(
        const gdi_font_description& font,
        uint8_t charset,
        std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog
    );

    // Whether GDI makes the letters of a font bolder, because the font is too light for what is asked for.
    bool makes_bolder(const EMU_LOGFONTW& request, const gdi_font_description& font);

    // The font that GDI takes for a request. The fonts have to be in the order in which they were loaded.
    std::optional<gdi_font_choice> choose_font(
        std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog,
        const EMU_LOGFONTW& request
    );

    // The font that lends a character to the one that GDI takes for a request.
    std::optional<gdi_font_choice> choose_font_with(
        char32_t character,
        std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog,
        const EMU_LOGFONTW& request
    );
}
