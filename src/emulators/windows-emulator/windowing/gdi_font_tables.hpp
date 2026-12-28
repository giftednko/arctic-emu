#pragma once

#include <platform/platform.hpp>

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_SFNT_NAMES_H

#include <cstdint>
#include <string>

// What the tables of a font say, read as GDI reads them.
namespace sogen::gdi_font_tables
{
    // A line of text in the units of the font.
    struct design_line
    {
        int64_t ascent{};
        int64_t descent{};
        int64_t external_leading{};

        int64_t height() const
        {
            return this->ascent + this->descent;
        }
    };

    struct character_range
    {
        char16_t first{};
        char16_t last{};
    };

    // Units of the font as whole pixels, with the scale that FreeType has for a size.
    int32_t to_pixels(int64_t units, FT_Fixed scale);

    design_line line_of(FT_Face face);
    int64_t average_width(FT_Face face);
    int32_t weight_of(FT_Face face);
    uint8_t pitch_and_family(FT_Face face);

    character_range characters_of(FT_Face face);

    // The character at which GDI breaks a line. The one before it stands for a character that the font lacks.
    char16_t break_character(FT_Face face);

    // The name of a kind (TT_NAME_ID_*), in English if there is one.
    std::u16string name_of(FT_Face face, FT_UShort kind);
    std::u16string text_of(const FT_SfntName& name);

    // What GetOutlineTextMetrics tells of a font at the size it has been given, without the text metrics and the names.
    EMU_OUTLINETEXTMETRICW outline_metrics(FT_Face face);
}
