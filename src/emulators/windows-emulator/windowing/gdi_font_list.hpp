#pragma once

#include <platform/platform.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace sogen
{
    struct gdi_available_font;
    struct gdi_font_catalog;

    // The three ways to ask for fonts, as win32k numbers them.
    enum class gdi_font_list_kind : uint32_t
    {
        fonts = 1,            // EnumFonts
        families = 2,         // EnumFontFamilies
        extended_families = 3 // EnumFontFamiliesEx
    };

    struct gdi_font_list_request
    {
        gdi_font_list_kind kind{};

        // Without a name every family is listed once.
        std::optional<std::u16string> name{};
        uint8_t charset{DEFAULT_CHARSET};
    };

    struct gdi_font_list_entry
    {
        uint32_t type{};
        EMU_ENUMLOGFONTEXW font{};
        EMU_NEWTEXTMETRICEXW metrics{};
    };

    // The fonts have to be in the order in which they were loaded.
    std::vector<gdi_font_list_entry> list_fonts(
        std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog,
        const gdi_font_list_request& request
    );
}
