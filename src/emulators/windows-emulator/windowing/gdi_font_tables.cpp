#include "../std_include.hpp"
#include "gdi_font_tables.hpp"

#include FT_ADVANCES_H
#include FT_SFNT_NAMES_H
#include FT_TRUETYPE_IDS_H
#include FT_TRUETYPE_TAGS_H

namespace sogen::gdi_font_tables
{
    namespace
    {
        template <typename Table>
        const Table* table_of(FT_Face face, const FT_Sfnt_Tag tag)
        {
            return static_cast<const Table*>(FT_Get_Sfnt_Table(face, tag));
        }

        bool has_table(FT_Face face, const FT_ULong tag)
        {
            FT_ULong length{};
            return FT_Load_Sfnt_Table(face, tag, 0, nullptr, &length) == 0 && length != 0;
        }

        constexpr FT_ULong whole_file = 0;

        // The four bytes at a place of the file, or 0 if it ends before them.
        FT_ULong read_file(FT_Face face, const FT_ULong offset)
        {
            std::array<FT_Byte, 4> bytes{};
            auto length = static_cast<FT_ULong>(bytes.size());

            if (FT_Load_Sfnt_Table(face, whole_file, static_cast<FT_Long>(offset), bytes.data(), &length) != 0)
            {
                return 0;
            }

            return FT_MAKE_TAG(bytes[0], bytes[1], bytes[2], bytes[3]);
        }

        // A collection begins with the places of its fonts.
        constexpr FT_ULong collection_header = 12;

        bool is_collection(FT_Face face)
        {
            return read_file(face, 0) == TTAG_ttcf;
        }

        FT_ULong place_in_file(FT_Face face)
        {
            const auto index = static_cast<FT_ULong>(face->face_index) & 0xFFFF;
            return is_collection(face) ? read_file(face, collection_header + index * 4) : 0;
        }

        // A collection has one signature for all its fonts, which it names behind their places.
        bool is_signed_collection(FT_Face face)
        {
            const auto count = static_cast<FT_ULong>(face->num_faces);
            return is_collection(face) && read_file(face, collection_header + count * 4) == TTAG_DSIG;
        }

        std::u16string text_of(const FT_SfntName& name)
        {
            constexpr FT_UInt maximum_length = 1024;

            const auto is_unicode = name.encoding_id == TT_MS_ID_SYMBOL_CS || name.encoding_id == TT_MS_ID_UNICODE_CS
                || name.encoding_id == TT_MS_ID_UCS_4;

            if (!is_unicode || name.string_len > maximum_length || name.string_len % 2 != 0)
            {
                return {};
            }

            std::u16string result{};

            for (FT_UInt i = 0; i < name.string_len; i += 2)
            {
                result.push_back(static_cast<char16_t>((name.string[i] << 8) | name.string[i + 1]));
            }

            return result;
        }

        struct font_name
        {
            FT_UShort language{};
            std::u16string text{};
        };

        // GDI goes only by the names that are meant for Windows.
        std::vector<font_name> read_names(FT_Face face, const FT_UShort kind)
        {
            constexpr FT_UInt maximum_names = 4096;

            std::vector<font_name> result{};

            for (FT_UInt i = 0; i < std::min(FT_Get_Sfnt_Name_Count(face), maximum_names); ++i)
            {
                FT_SfntName record{};

                if (FT_Get_Sfnt_Name(face, i, &record) != 0 || record.platform_id != TT_PLATFORM_MICROSOFT
                    || record.name_id != kind)
                {
                    continue;
                }

                if (auto text = text_of(record); !text.empty())
                {
                    result.push_back({.language = record.language_id, .text = std::move(text)});
                }
            }

            return result;
        }

        uint8_t family_of(const TT_OS2& windows, const bool is_monospaced)
        {
            constexpr uint8_t kind_script = 3;
            constexpr uint8_t kind_decorative = 4;

            constexpr uint8_t serif_unknown = 1;
            constexpr uint8_t first_without_serif = 11;
            constexpr uint8_t last_without_serif = 15;

            const auto kind = windows.panose[0];
            const auto serif = windows.panose[1];

            if (kind == kind_script)
            {
                return FF_SCRIPT;
            }

            if (kind == kind_decorative)
            {
                return FF_DECORATIVE;
            }

            if (is_monospaced)
            {
                return FF_MODERN;
            }

            if (serif <= serif_unknown)
            {
                return FF_DONTCARE;
            }

            return serif >= first_without_serif && serif <= last_without_serif ? FF_SWISS : FF_ROMAN;
        }
    }

    const TT_OS2* windows_table(FT_Face face)
    {
        const auto* table = table_of<TT_OS2>(face, FT_SFNT_OS2);
        return table && table->version != 0xFFFF ? table : nullptr;
    }

    bool has_postscript_outlines(FT_Face face)
    {
        return has_table(face, TTAG_CFF) || has_table(face, TTAG_CFF2);
    }

    bool has_signature(FT_Face face)
    {
        return has_table(face, TTAG_DSIG) || is_signed_collection(face);
    }

    bool stays_in_cells(FT_Face face)
    {
        FT_Fixed width{};

        return FT_IS_FIXED_WIDTH(face) && FT_Get_Advance(face, 0, FT_LOAD_NO_SCALE, &width) == 0 && face->bbox.xMin >= 0
            && face->bbox.xMax <= width;
    }

    std::optional<uint32_t> read_data(
        FT_Face face,
        const uint32_t table,
        const uint32_t offset,
        const std::span<std::byte> buffer
    )
    {
        // A program names a table by its letters, as they lie in memory.
        const auto name = FT_MAKE_TAG(table & 0xFF, (table >> 8) & 0xFF, (table >> 16) & 0xFF, table >> 24);

        if (name == TTAG_ttcf && !is_collection(face))
        {
            return std::nullopt;
        }

        const auto tag = name == TTAG_ttcf ? whole_file : name;
        const auto start = uint64_t{name == whole_file ? place_in_file(face) : 0} + offset;

        FT_ULong length{};

        if (FT_Load_Sfnt_Table(face, tag, 0, nullptr, &length) != 0 || start >= length)
        {
            return std::nullopt;
        }

        const auto rest = static_cast<uint32_t>(length - start);

        if (buffer.empty())
        {
            return rest;
        }

        auto count = static_cast<FT_ULong>(std::min<size_t>(rest, buffer.size()));
        auto* const target = reinterpret_cast<FT_Byte*>(buffer.data());

        if (FT_Load_Sfnt_Table(face, tag, static_cast<FT_Long>(start), target, &count) != 0)
        {
            return std::nullopt;
        }

        return static_cast<uint32_t>(count);
    }

    bool select_characters(FT_Face face)
    {
        FT_CharMap symbols{};

        for (auto* const map : std::span{face->charmaps, static_cast<size_t>(face->num_charmaps)})
        {
            // For a font without letters FreeType makes a table from the names of the glyphs. It has no format.
            if (FT_Get_CMap_Format(map) < 0)
            {
                continue;
            }

            if (map->encoding == FT_ENCODING_UNICODE)
            {
                return FT_Select_Charmap(face, FT_ENCODING_UNICODE) == 0;
            }

            if (map->encoding == FT_ENCODING_MS_SYMBOL)
            {
                symbols = map;
            }
        }

        return symbols ? FT_Set_Charmap(face, symbols) == 0 : FT_Select_Charmap(face, FT_ENCODING_UNICODE) == 0;
    }

    bool has_symbols(FT_Face face)
    {
        return face->charmap != nullptr && face->charmap->encoding == FT_ENCODING_MS_SYMBOL;
    }

    std::optional<uint8_t> western_code_of(const char32_t character)
    {
        constexpr uint8_t first_special = 0x80;

        constexpr std::array<char32_t, 32> specials{
            0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
            0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
            0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
        };

        if (const auto special = std::ranges::find(specials, character); special != specials.end())
        {
            return static_cast<uint8_t>(first_special + std::distance(specials.begin(), special));
        }

        if (character > 0xFF || (character >= first_special && character < first_special + specials.size()))
        {
            return std::nullopt;
        }

        return static_cast<uint8_t>(character);
    }

    FT_UInt glyph_of(FT_Face face, const char32_t character)
    {
        constexpr FT_ULong first_symbol = 0xF000;

        const auto code = has_symbols(face) ? western_code_of(character) : std::nullopt;

        return FT_Get_Char_Index(face, code ? first_symbol + *code : character);
    }

    int32_t to_pixels(const int64_t units, const FT_Fixed scale)
    {
        // The scale leads to 64ths of a pixel and is itself in 65536ths.
        constexpr int bits = 6 + 16;
        constexpr int64_t half = int64_t{1} << (bits - 1);

        return static_cast<int32_t>((units * scale + half) >> bits);
    }

    design_line line_of(FT_Face face)
    {
        const auto* windows = windows_table(face);

        if (!windows || windows->usWinAscent + windows->usWinDescent == 0)
        {
            design_line line{.ascent = face->ascender, .descent = -face->descender};
            line.external_leading = std::max<int64_t>(0, face->height - line.height());

            return line;
        }

        design_line line{.ascent = windows->usWinAscent, .descent = windows->usWinDescent};

        if (const auto* header = table_of<TT_HoriHeader>(face, FT_SFNT_HHEA))
        {
            const auto added = line.height() - (header->Ascender - header->Descender);
            line.external_leading = std::max<int64_t>(0, header->Line_Gap - added);
        }

        return line;
    }

    int64_t average_width(FT_Face face)
    {
        const auto* windows = windows_table(face);
        return windows && windows->xAvgCharWidth > 0 ? windows->xAvgCharWidth : face->max_advance_width;
    }

    int32_t weight_of(FT_Face face)
    {
        constexpr int32_t steps = 10;
        constexpr int32_t weight_of_a_step = 100;

        if (const auto* windows = windows_table(face))
        {
            const int32_t weight = windows->usWeightClass;
            return weight < steps ? weight * weight_of_a_step : weight;
        }

        return (face->style_flags & FT_STYLE_FLAG_BOLD) != 0 ? FW_BOLD : FW_NORMAL;
    }

    uint8_t pitch_and_family(FT_Face face)
    {
        const auto is_monospaced = FT_IS_FIXED_WIDTH(face) != 0;
        const auto* windows = windows_table(face);

        const auto family = windows ? family_of(*windows, is_monospaced) : static_cast<uint8_t>(FF_DONTCARE);

        // The bit named for a fixed pitch is set for the fonts that have none.
        const auto pitch = is_monospaced ? 0 : TMPF_FIXED_PITCH;

        return static_cast<uint8_t>(family | TMPF_VECTOR | TMPF_TRUETYPE | pitch);
    }

    char16_t break_character(FT_Face face)
    {
        const auto* windows = windows_table(face);
        const auto first = windows ? windows->usFirstCharIndex : u' ';

        if (first <= 1)
        {
            return static_cast<char16_t>(first + 2);
        }

        return first > 0xFF ? u' ' : static_cast<char16_t>(first);
    }

    char16_t default_character(FT_Face face)
    {
        return has_postscript_outlines(face) ? u'\0' : static_cast<char16_t>(break_character(face) - 1);
    }

    std::vector<std::u16string> names_of(FT_Face face, const FT_UShort kind)
    {
        std::vector<std::u16string> result{};

        for (auto& name : read_names(face, kind))
        {
            result.push_back(std::move(name.text));
        }

        return result;
    }

    std::u16string name_of(FT_Face face, const FT_UShort kind)
    {
        const auto names = read_names(face, kind);

        if (names.empty())
        {
            return {};
        }

        const auto english = std::ranges::find(names, TT_MS_LANGID_ENGLISH_UNITED_STATES, &font_name::language);

        return english != names.end() ? english->text : names.front().text;
    }

    EMU_OUTLINETEXTMETRICW outline_metrics(FT_Face face)
    {
        const auto scale_x = [face](const int64_t units) {
            return to_pixels(units, face->size->metrics.x_scale);
        };

        const auto scale_y = [face](const int64_t units) {
            return to_pixels(units, face->size->metrics.y_scale);
        };

        EMU_OUTLINETEXTMETRICW result{};
        result.otmSize = sizeof(result);

        result.otmEMSquare = face->units_per_EM;
        result.otmsCapEmHeight = static_cast<UINT>(scale_y(face->units_per_EM / 2));
        result.otmsXHeight = static_cast<UINT>(scale_y(face->units_per_EM / 4));

        result.otmrcFontBox = {
            .left = scale_x(face->bbox.xMin),
            .top = scale_y(face->bbox.yMax),
            .right = scale_x(face->bbox.xMax),
            .bottom = scale_y(face->bbox.yMin),
        };

        if (const auto* header = table_of<TT_Header>(face, FT_SFNT_HEAD))
        {
            result.otmusMinimumPPEM = header->Lowest_Rec_PPEM;
        }

        if (const auto* header = table_of<TT_HoriHeader>(face, FT_SFNT_HHEA))
        {
            result.otmsCharSlopeRise = header->caret_Slope_Rise;
            result.otmsCharSlopeRun = header->caret_Slope_Run;

            result.otmMacAscent = scale_y(header->Ascender);
            result.otmMacDescent = scale_y(header->Descender);
            result.otmMacLineGap = static_cast<UINT>(scale_y(header->Line_Gap));
        }

        if (const auto* postscript = table_of<TT_Postscript>(face, FT_SFNT_POST))
        {
            constexpr int64_t tenths_of_a_degree = 10;

            result.otmItalicAngle = static_cast<int>((postscript->italicAngle * tenths_of_a_degree) >> 16);

            result.otmsUnderscoreSize = scale_y(postscript->underlineThickness);
            result.otmsUnderscorePosition = scale_y(postscript->underlinePosition);
        }

        if (const auto* windows = windows_table(face))
        {
            std::ranges::copy(windows->panose, result.otmPanoseNumber);

            result.otmfsSelection = windows->fsSelection;
            result.otmfsType = windows->fsType;

            result.otmAscent = scale_y(windows->sTypoAscender);
            result.otmDescent = scale_y(windows->sTypoDescender);
            result.otmLineGap = static_cast<UINT>(scale_y(windows->sTypoLineGap));

            result.otmptSubscriptSize = {scale_x(windows->ySubscriptXSize), scale_y(windows->ySubscriptYSize)};
            result.otmptSubscriptOffset = {scale_x(windows->ySubscriptXOffset), scale_y(windows->ySubscriptYOffset)};
            result.otmptSuperscriptSize = {scale_x(windows->ySuperscriptXSize), scale_y(windows->ySuperscriptYSize)};

            result.otmptSuperscriptOffset = {
                scale_x(windows->ySuperscriptXOffset),
                scale_y(windows->ySuperscriptYOffset),
            };

            result.otmsStrikeoutSize = static_cast<UINT>(scale_y(windows->yStrikeoutSize));
            result.otmsStrikeoutPosition = scale_y(windows->yStrikeoutPosition);
        }

        return result;
    }
}
