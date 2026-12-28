#pragma once

#include <platform/platform.hpp>

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_TRUETYPE_TABLES_H

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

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

    // Units of the font as whole pixels, with the scale that FreeType has for a size.
    int32_t to_pixels(int64_t units, FT_Fixed scale);

    // The table that Windows asks for first, or null if the font has none.
    const TT_OS2* windows_table(FT_Face face);

    bool has_postscript_outlines(FT_Face face);
    bool has_signature(FT_Face face);

    // Whether all letters are equally wide and none of them reaches over the edge of its cell.
    bool stays_in_cells(FT_Face face);

    // Fills the buffer with what lies in a table from an offset on, or without a buffer only gives its size. The table
    // is named as in GetFontData: 0 is the font itself and "ttcf" the collection that it is one of.
    std::optional<uint32_t> read_data(FT_Face face, uint32_t table, uint32_t offset, std::span<std::byte> buffer);

    // Chooses the table of characters that GDI reads. A font of symbols has one of its own, in which they lie from
    // U+F020 on.
    bool select_characters(FT_Face face);
    bool has_symbols(FT_Face face);

    // The last character with a code in the western code page. By these codes symbols are found as well.
    constexpr char32_t last_western_character = 0x2122;

    std::optional<uint8_t> western_code_of(char32_t character);

    // The glyph of a character, or 0.
    FT_UInt glyph_of(FT_Face face, char32_t character);

    design_line line_of(FT_Face face);
    int64_t average_width(FT_Face face);
    int32_t weight_of(FT_Face face);
    uint8_t pitch_and_family(FT_Face face);

    // The character at which GDI breaks a line, and the one that stands for a character that the font lacks.
    char16_t break_character(FT_Face face);
    char16_t default_character(FT_Face face);

    // The name of a kind (TT_NAME_ID_*), in English if there is one, and the same in every language.
    std::u16string name_of(FT_Face face, FT_UShort kind);
    std::vector<std::u16string> names_of(FT_Face face, FT_UShort kind);

    // What GetOutlineTextMetrics tells of a font at the size it has been given, without the text metrics and the names.
    EMU_OUTLINETEXTMETRICW outline_metrics(FT_Face face);
}
