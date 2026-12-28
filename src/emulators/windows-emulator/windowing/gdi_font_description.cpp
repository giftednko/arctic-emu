#include "../std_include.hpp"
#include "gdi_font_description.hpp"
#include "gdi_font_tables.hpp"

#include FT_TRUETYPE_IDS_H

#include <utils/string.hpp>

namespace sogen
{
    namespace
    {
        // A code page that the tables of a font can name, and the character set that a program asks for.
        struct code_page_charset
        {
            uint8_t bit{};
            uint8_t charset{};
        };

        // In the order in which GDI lists them.
        constexpr std::array<code_page_charset, 16> code_page_charsets{
            {
                {.bit = 0, .charset = ANSI_CHARSET},
                {.bit = 17, .charset = SHIFTJIS_CHARSET},
                {.bit = 19, .charset = HANGEUL_CHARSET},
                {.bit = 21, .charset = JOHAB_CHARSET},
                {.bit = 18, .charset = GB2312_CHARSET},
                {.bit = 20, .charset = CHINESEBIG5_CHARSET},
                {.bit = 5, .charset = HEBREW_CHARSET},
                {.bit = 6, .charset = ARABIC_CHARSET},
                {.bit = 3, .charset = GREEK_CHARSET},
                {.bit = 4, .charset = TURKISH_CHARSET},
                {.bit = 7, .charset = BALTIC_CHARSET},
                {.bit = 1, .charset = EASTEUROPE_CHARSET},
                {.bit = 2, .charset = RUSSIAN_CHARSET},
                {.bit = 16, .charset = THAI_CHARSET},
                {.bit = 8, .charset = VIETNAMESE_CHARSET},
                {.bit = 31, .charset = SYMBOL_CHARSET},
            },
        };

        // An old font names no code pages. It has a character set if it has one of these letters.
        struct letter_charset
        {
            uint8_t charset{};
            std::array<char32_t, 2> letters{};
        };

        constexpr std::array<letter_charset, 7> letter_charsets{
            {
                {.charset = MAC_CHARSET, .letters = {U'\x2206', U'\x2206'}},
                {.charset = GREEK_CHARSET, .letters = {U'\x03A9', U'\x03CB'}},
                {.charset = TURKISH_CHARSET, .letters = {U'\x0130', U'\x0130'}},
                {.charset = HEBREW_CHARSET, .letters = {U'\x05D0', U'\x05D0'}},
                {.charset = RUSSIAN_CHARSET, .letters = {U'\x042F', U'\x0451'}},
                {.charset = EASTEUROPE_CHARSET, .letters = {U'\x010C', U'\x0148'}},
                {.charset = BALTIC_CHARSET, .letters = {U'\x0173', U'\x0173'}},
            },
        };

        gdi_character_set read_symbols(FT_Face face)
        {
            gdi_character_set result{};

            for (char32_t character = 0; character <= gdi_font_tables::last_western_character; ++character)
            {
                if (gdi_font_tables::glyph_of(face, character) != 0)
                {
                    result.add(character);
                }
            }

            return result;
        }

        gdi_character_set read_characters(FT_Face face)
        {
            const auto is_symbol = gdi_font_tables::has_symbols(face);
            auto result = is_symbol ? read_symbols(face) : gdi_character_set{};

            FT_UInt glyph{};

            auto character = is_symbol ? FT_Get_Next_Char(face, gdi_font_tables::last_western_character, &glyph)
                                       : FT_Get_First_Char(face, &glyph);

            while (glyph != 0)
            {
                result.add(static_cast<char32_t>(character));
                character = FT_Get_Next_Char(face, character, &glyph);
            }

            return result;
        }

        std::vector<gdi_character_range> all_symbols()
        {
            constexpr gdi_character_range symbols{.first = 0xF020, .last = 0xF0FF};

            gdi_character_set codes{};

            for (char32_t character = 0; character <= gdi_font_tables::last_western_character; ++character)
            {
                if (gdi_font_tables::western_code_of(character))
                {
                    codes.add(character);
                }
            }

            auto result = codes.units();
            result.push_back(symbols);

            return result;
        }

        void read_names(FT_Face face, gdi_font_description& font)
        {
            // A font with PostScript outlines goes by its PostScript name.
            const FT_UShort full_name = gdi_font_tables::has_postscript_outlines(face) ? TT_NAME_ID_PS_NAME
                                                                                       : TT_NAME_ID_FULL_NAME;

            font.family = gdi_font_tables::name_of(face, TT_NAME_ID_FONT_FAMILY);
            font.full_name = gdi_font_tables::name_of(face, full_name);
            font.style = gdi_font_tables::name_of(face, TT_NAME_ID_FONT_SUBFAMILY);

            if (font.family.empty())
            {
                throw std::invalid_argument("The font has no name");
            }

            font.family_key = gdi_font_key(font.family);
            font.family_keys.insert(font.family_key);

            for (const auto& name : gdi_font_tables::names_of(face, TT_NAME_ID_FONT_FAMILY))
            {
                font.family_keys.insert(gdi_font_key(name));
            }

            for (const auto& name : gdi_font_tables::names_of(face, full_name))
            {
                font.full_name_keys.insert(gdi_font_key(name));
            }
        }

        std::vector<uint8_t> charsets_of_code_pages(const uint32_t code_pages, const bool has_postscript_outlines)
        {
            auto order = code_page_charsets;

            if (has_postscript_outlines)
            {
                std::ranges::sort(order, {}, &code_page_charset::bit);
            }

            std::vector<uint8_t> result{};

            for (const auto& [bit, charset] : order)
            {
                if ((code_pages & (uint32_t{1} << bit)) != 0)
                {
                    result.push_back(charset);
                }
            }

            if (result.empty())
            {
                result.push_back(DEFAULT_CHARSET);
            }

            return result;
        }

        std::vector<uint8_t> charsets_of_letters(const gdi_character_set& characters)
        {
            std::vector<uint8_t> result{ANSI_CHARSET};

            for (const auto& [charset, letters] : letter_charsets)
            {
                if (std::ranges::any_of(letters, [&](const char32_t letter) { return characters.contains(letter); }))
                {
                    result.push_back(charset);
                }
            }

            return result;
        }

        void read_charsets(FT_Face face, gdi_font_description& font)
        {
            const auto* windows = gdi_font_tables::windows_table(face);

            if (windows && windows->version != 0)
            {
                const auto code_pages = static_cast<uint32_t>(windows->ulCodePageRange1);
                const auto has_postscript_outlines = gdi_font_tables::has_postscript_outlines(face);

                font.charsets = charsets_of_code_pages(code_pages, has_postscript_outlines);
                font.has_oem_charset = windows->ulCodePageRange2 != 0;

                return;
            }

            if (font.is_symbol)
            {
                font.charsets = {SYMBOL_CHARSET};
                return;
            }

            font.charsets = charsets_of_letters(font.characters);
            font.has_oem_charset = true;
        }

        int32_t divide_rounded(const int64_t dividend, const int64_t divisor)
        {
            return static_cast<int32_t>((dividend + divisor / 2) / divisor);
        }

        void read_sizes(FT_Face face, gdi_font_description& font)
        {
            constexpr int64_t listed_size = 32;

            const auto line = gdi_font_tables::line_of(face);
            const auto average_width = gdi_font_tables::average_width(face);

            if (line.height() <= 0 || face->units_per_EM == 0)
            {
                throw std::invalid_argument("The font has no height");
            }

            const auto height = divide_rounded(line.height() * listed_size, face->units_per_EM);

            // GDI rounds the height first. Everything else follows from the rounded one.
            const auto scale = [&](const int64_t units) {
                return divide_rounded(std::max<int64_t>(0, units) * height, line.height());
            };

            font.listed_width = divide_rounded(average_width * listed_size, face->units_per_EM);

            auto& text = font.listed_metrics.ntmTm;
            text.tmHeight = height;
            text.tmAscent = scale(line.ascent);
            text.tmDescent = height - text.tmAscent;
            text.tmInternalLeading = height - static_cast<int32_t>(listed_size);
            text.tmExternalLeading = scale(line.external_leading);
            text.tmAveCharWidth = scale(average_width);
            text.tmMaxCharWidth = scale(face->bbox.xMax - face->bbox.xMin);

            text.ntmSizeEM = face->units_per_EM;
            text.ntmCellHeight = static_cast<UINT>(line.height());
            text.ntmAvgWidth = static_cast<UINT>(average_width);
        }

        DWORD flags_of(FT_Face face, const gdi_font_description& font)
        {
            DWORD result = font.is_bold || font.is_italic ? 0 : NTM_REGULAR;
            result |= font.is_bold ? NTM_BOLD : 0;
            result |= font.is_italic ? NTM_ITALIC : 0;
            result |= gdi_font_tables::stays_in_cells(face) ? NTM_NONNEGATIVE_AC : 0;

            const auto is_signed = gdi_font_tables::has_signature(face);

            if (gdi_font_tables::has_postscript_outlines(face))
            {
                return result | NTM_PS_OPENTYPE | (is_signed ? NTM_DSIG : 0);
            }

            return is_signed ? result | NTM_TT_OPENTYPE | NTM_DSIG : result;
        }

        void read_listed_metrics(FT_Face face, gdi_font_description& font)
        {
            constexpr LONG dots_per_inch = 96;

            read_sizes(face, font);

            auto& text = font.listed_metrics.ntmTm;
            text.tmWeight = font.weight;
            text.tmItalic = font.is_italic ? UINT8_MAX : 0;
            text.tmPitchAndFamily = gdi_font_tables::pitch_and_family(face);
            text.tmDigitizedAspectX = dots_per_inch;
            text.tmDigitizedAspectY = dots_per_inch;

            if (!font.listed_characters.empty())
            {
                text.tmFirstChar = static_cast<char16_t>(font.listed_characters.front().first);
                text.tmLastChar = static_cast<char16_t>(font.listed_characters.back().last);
            }

            text.tmDefaultChar = gdi_font_tables::default_character(face);
            text.tmBreakChar = gdi_font_tables::break_character(face);

            text.ntmFlags = flags_of(face, font);

            if (const auto* windows = gdi_font_tables::windows_table(face))
            {
                font.listed_metrics.fsUsb[0] = static_cast<DWORD>(windows->ulUnicodeRange1);
                font.listed_metrics.fsUsb[1] = static_cast<DWORD>(windows->ulUnicodeRange2);
                font.listed_metrics.fsUsb[2] = static_cast<DWORD>(windows->ulUnicodeRange3);
                font.listed_metrics.fsUsb[3] = static_cast<DWORD>(windows->ulUnicodeRange4);

                font.listed_metrics.fsCsb[0] = static_cast<DWORD>(windows->ulCodePageRange1);
                font.listed_metrics.fsCsb[1] = static_cast<DWORD>(windows->ulCodePageRange2);
            }
        }
    }

    bool gdi_font_description::has_charset(const uint8_t charset) const
    {
        if (charset == DEFAULT_CHARSET)
        {
            return true;
        }

        if (charset == OEM_CHARSET)
        {
            return this->has_oem_charset;
        }

        return std::ranges::find(this->charsets, charset) != this->charsets.end();
    }

    bool gdi_font_description::has_vertical_form() const
    {
        return std::ranges::any_of(this->charsets, [](const uint8_t charset) {
            return charset == SHIFTJIS_CHARSET || charset == HANGEUL_CHARSET || charset == JOHAB_CHARSET
                || charset == GB2312_CHARSET || charset == CHINESEBIG5_CHARSET;
        });
    }

    std::u16string gdi_font_key(const std::u16string_view name)
    {
        constexpr auto maximum_length = std::size(EMU_LOGFONTW{}.lfFaceName) - 1;

        return utils::string::to_lower(std::u16string{name.substr(0, maximum_length)});
    }

    gdi_font_description describe_font(FT_Face face)
    {
        constexpr FT_Long maximum_glyphs = 0xFFFF;

        if (!FT_IS_SFNT(face) || !FT_IS_SCALABLE(face) || face->num_glyphs <= 0 || face->num_glyphs > maximum_glyphs
            || !gdi_font_tables::select_characters(face))
        {
            throw std::invalid_argument("GDI has no use for the font");
        }

        gdi_font_description result{};

        result.weight = gdi_font_tables::weight_of(face);
        result.is_bold = (face->style_flags & FT_STYLE_FLAG_BOLD) != 0;
        result.is_italic = (face->style_flags & FT_STYLE_FLAG_ITALIC) != 0;
        result.is_symbol = gdi_font_tables::has_symbols(face);
        result.is_monospaced = FT_IS_FIXED_WIDTH(face) != 0;
        result.type = gdi_font_tables::has_postscript_outlines(face) ? DEVICE_FONTTYPE : TRUETYPE_FONTTYPE;

        result.characters = read_characters(face);
        result.listed_characters = result.is_symbol ? all_symbols() : result.characters.units();

        read_names(face, result);
        read_charsets(face, result);
        read_listed_metrics(face, result);

        return result;
    }
}
