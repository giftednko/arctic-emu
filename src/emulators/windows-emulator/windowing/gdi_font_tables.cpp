#include "../std_include.hpp"
#include "gdi_font_tables.hpp"

#include FT_TRUETYPE_IDS_H
#include FT_TRUETYPE_TABLES_H

namespace sogen::gdi_font_tables
{
    namespace
    {
        template <typename Table>
        const Table* table_of(FT_Face face, const FT_Sfnt_Tag tag)
        {
            return static_cast<const Table*>(FT_Get_Sfnt_Table(face, tag));
        }

        const TT_OS2* windows_table(FT_Face face)
        {
            const auto* table = table_of<TT_OS2>(face, FT_SFNT_OS2);
            return table && table->version != 0xFFFF ? table : nullptr;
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
        if (const auto* windows = windows_table(face); windows && windows->usWeightClass != 0)
        {
            return windows->usWeightClass;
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

    character_range characters_of(FT_Face face)
    {
        FT_UInt glyph{};
        auto character = FT_Get_First_Char(face, &glyph);

        character_range result{};
        result.first = static_cast<char16_t>(std::min<FT_ULong>(character, 0xFFFF));

        while (glyph != 0 && character <= 0xFFFF)
        {
            result.last = static_cast<char16_t>(character);
            character = FT_Get_Next_Char(face, character, &glyph);
        }

        return result;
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

    std::u16string text_of(const FT_SfntName& name)
    {
        std::u16string result{};

        if (name.string_len > 1024)
        {
            return result;
        }

        if (name.platform_id == 0
            || (name.platform_id == 3 && (name.encoding_id == 0 || name.encoding_id == 1 || name.encoding_id == 10)))
        {
            if (name.string_len % 2 != 0)
            {
                return result;
            }

            for (FT_UInt i = 0; i < name.string_len; i += 2)
            {
                result.push_back(
                    static_cast<char16_t>((static_cast<uint16_t>(name.string[i]) << 8) | name.string[i + 1])
                );
            }
        }
        else if (name.platform_id == 1 && name.encoding_id == 0)
        {
            for (FT_UInt i = 0; i < name.string_len; ++i)
            {
                if (name.string[i] >= 128)
                {
                    return {};
                }

                result.push_back(static_cast<char16_t>(name.string[i]));
            }
        }

        return result;
    }

    std::u16string name_of(FT_Face face, const FT_UShort kind)
    {
        std::u16string other_name{};

        for (FT_UInt i = 0; i < std::min<FT_UInt>(FT_Get_Sfnt_Name_Count(face), 4096); ++i)
        {
            FT_SfntName record{};

            if (FT_Get_Sfnt_Name(face, i, &record) != 0 || record.name_id != kind)
            {
                continue;
            }

            auto text = text_of(record);

            if (record.platform_id == TT_PLATFORM_MICROSOFT && record.language_id == TT_MS_LANGID_ENGLISH_UNITED_STATES
                && !text.empty())
            {
                return text;
            }

            if (other_name.empty())
            {
                other_name = std::move(text);
            }
        }

        return other_name;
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
