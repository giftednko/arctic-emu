#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sogen::test::font_fixture
{
    using bytes = std::vector<std::byte>;

    inline void word(bytes& data, const size_t offset, const uint16_t value)
    {
        data.at(offset) = static_cast<std::byte>(value >> 8);
        data.at(offset + 1) = static_cast<std::byte>(value & 255);
    }

    inline void dword(bytes& data, const size_t offset, const uint32_t value)
    {
        word(data, offset, static_cast<uint16_t>(value >> 16));
        word(data, offset + 2, static_cast<uint16_t>(value));
    }

    inline uint32_t read_dword(const bytes& data, const size_t offset)
    {
        uint32_t result{};

        for (size_t i = 0; i < 4; ++i)
        {
            result = (result << 8) | std::to_integer<uint32_t>(data.at(offset + i));
        }

        return result;
    }

    inline void append_word(bytes& data, const uint16_t value)
    {
        const auto offset = data.size();
        data.resize(offset + 2);
        word(data, offset, value);
    }

    inline void align(bytes& data)
    {
        while (data.size() % 4 != 0)
        {
            data.push_back(std::byte{});
        }
    }

    inline uint32_t checksum(const bytes& data)
    {
        uint32_t result{};

        for (size_t i = 0; i < data.size(); i += 4)
        {
            result += read_dword(data, i);
        }

        return result;
    }

    inline bytes outline(const std::vector<std::pair<int16_t, int16_t>>& points)
    {
        bytes data(10);
        word(data, 0, 1);

        int16_t left = points.front().first;
        int16_t right = left;
        int16_t bottom = points.front().second;
        int16_t top = bottom;

        for (const auto& [x, y] : points)
        {
            left = std::min(left, x);
            right = std::max(right, x);
            bottom = std::min(bottom, y);
            top = std::max(top, y);
        }

        word(data, 2, static_cast<uint16_t>(left));
        word(data, 4, static_cast<uint16_t>(bottom));
        word(data, 6, static_cast<uint16_t>(right));
        word(data, 8, static_cast<uint16_t>(top));

        append_word(data, static_cast<uint16_t>(points.size() - 1));
        append_word(data, 0);
        data.insert(data.end(), points.size(), std::byte{1});

        for (const auto axis : {false, true})
        {
            int16_t previous{};

            for (const auto& point : points)
            {
                const auto value = axis ? point.second : point.first;
                append_word(data, static_cast<uint16_t>(value - previous));
                previous = value;
            }
        }

        align(data);

        return data;
    }

    // A name of a font. The kinds are 1 for the family, 2 for the style, 4 for the full name and 6 for the PostScript
    // one.
    struct font_name
    {
        uint16_t kind{};
        std::u16string text{};

        // US English, for Windows.
        uint16_t language = 0x409;
        uint16_t platform = 3;
    };

    inline bytes make_names(const std::vector<font_name>& names)
    {
        constexpr size_t header_size = 6;
        constexpr size_t record_size = 12;

        const auto string_offset = header_size + record_size * names.size();
        bytes result(string_offset);

        word(result, 2, static_cast<uint16_t>(names.size()));
        word(result, 4, static_cast<uint16_t>(string_offset));

        for (size_t i = 0; i < names.size(); ++i)
        {
            const auto record = header_size + i * record_size;

            word(result, record, names[i].platform);
            word(result, record + 2, 1);
            word(result, record + 4, names[i].language);
            word(result, record + 6, names[i].kind);
            word(result, record + 8, static_cast<uint16_t>(names[i].text.size() * 2));
            word(result, record + 10, static_cast<uint16_t>(result.size() - string_offset));

            for (const auto unit : names[i].text)
            {
                append_word(result, static_cast<uint16_t>(unit));
            }
        }

        return result;
    }

    // Characters in rising order, with their glyphs.
    using character_map = std::vector<std::pair<uint16_t, uint16_t>>;

    enum class character_encoding : uint16_t
    {
        symbols = 0,
        unicode = 1,
    };

    inline bytes make_characters(character_map mapping, const character_encoding encoding = character_encoding::unicode)
    {
        // The last segment has to end in this character.
        mapping.emplace_back(uint16_t{0xFFFF}, uint16_t{0});

        const auto segments = mapping.size();
        const auto search_range = std::bit_floor(segments) * 2;

        bytes result(12 + 16 + segments * 8);

        word(result, 2, 1);
        word(result, 4, 3);
        word(result, 6, static_cast<uint16_t>(encoding));

        dword(result, 8, 12);

        word(result, 12, 4);
        word(result, 14, static_cast<uint16_t>(16 + segments * 8));
        word(result, 18, static_cast<uint16_t>(segments * 2));
        word(result, 20, static_cast<uint16_t>(search_range));
        word(result, 22, static_cast<uint16_t>(std::bit_width(segments) - 1));
        word(result, 24, static_cast<uint16_t>(segments * 2 - search_range));

        for (size_t i = 0; i < segments; ++i)
        {
            const auto [character, glyph] = mapping[i];

            word(result, 26 + i * 2, character);
            word(result, 28 + segments * 2 + i * 2, character);
            word(result, 28 + segments * 4 + i * 2, static_cast<uint16_t>(glyph - character));
        }

        return result;
    }

    // This synthetic OpenType fixture contains no bytes from a published font. A table of names or of characters that
    // is given is taken as it is. A longer OS/2 table keeps its version and what lies behind the fields of the first
    // one.
    inline bytes make_font(
        const std::u16string& family = u"Sogen Fixture",
        const bool chinese = true,
        const bool bold = false,
        std::map<std::string, bytes> tables = {}
    )
    {
        auto& head = tables["head"];
        head.resize(54);

        dword(head, 0, 0x10000);
        dword(head, 4, 0x10000);
        dword(head, 12, 0x5F0F3CF5);

        if (tables.contains("hdmx"))
        {
            word(head, 16, 0x10);
        }

        word(head, 18, 1024);
        word(head, 40, 1024);
        word(head, 42, 768);
        word(head, 44, bold ? 1 : 0);
        word(head, 46, 8);
        word(head, 48, 2);
        word(head, 50, 1);

        auto& hhea = tables["hhea"];
        hhea.resize(36);
        dword(hhea, 0, 0x10000);

        word(hhea, 4, 1024);
        word(hhea, 6, static_cast<uint16_t>(-256));
        word(hhea, 10, 1024);
        word(hhea, 16, 1024);
        word(hhea, 18, 1);
        word(hhea, 34, 4);

        auto& maxp = tables["maxp"];
        maxp.resize(32);
        dword(maxp, 0, 0x10000);

        word(maxp, 4, 4);
        word(maxp, 6, 4);
        word(maxp, 8, 1);
        word(maxp, 14, 2);

        const std::array outlines{
            outline({{0, 0}, {0, 768}, {512, 768}, {512, 0}}),
            outline({{0, 0}, {256, 768}, {512, 0}}),
            outline({{64, 0}, {64, 768}, {960, 768}, {960, 0}}),
            outline({{64, 0}, {512, 768}, {960, 0}}),
        };

        auto& glyf = tables["glyf"];
        auto& loca = tables["loca"];

        loca.resize(20);

        auto& hmtx = tables["hmtx"];
        hmtx.resize(16);

        for (size_t i = 0; i < outlines.size(); ++i)
        {
            dword(loca, i * 4, static_cast<uint32_t>(glyf.size()));
            glyf.insert(glyf.end(), outlines[i].begin(), outlines[i].end());
            word(hmtx, i * 4, static_cast<uint16_t>(i < 2 ? 512 : 1024));
            word(hmtx, i * 4 + 2, static_cast<uint16_t>(i < 2 ? 0 : 64));
        }

        dword(loca, 16, static_cast<uint32_t>(glyf.size()));

        tables.try_emplace(
            "cmap",
            make_characters(chinese ? character_map{{0x41, 1}, {0x4E2D, 2}, {0x6587, 3}} : character_map{{0x41, 1}})
        );

        auto& os2 = tables["OS/2"];
        os2.resize(std::max<size_t>(os2.size(), 78));

        word(os2, 2, 512);
        word(os2, 4, bold ? 700 : 400);
        word(os2, 6, 5);

        dword(os2, 42, 1);
        dword(os2, 46, chinese ? 1u << 27 : 0);

        word(os2, 62, bold ? 0x20 : 0x40);
        word(os2, 64, 0x41);
        word(os2, 66, chinese ? 0x6587 : 0x41);
        word(os2, 68, 832);
        word(os2, 70, static_cast<uint16_t>(-192));
        word(os2, 72, 128);
        word(os2, 74, 1024);
        word(os2, 76, 256);

        auto& post = tables["post"];
        post.resize(32);
        dword(post, 0, 0x30000);

        tables.try_emplace(
            "name",
            make_names({
                {.kind = 1, .text = family},
                {.kind = 2, .text = bold ? u"Bold" : u"Regular"},
                {.kind = 4, .text = bold ? family + u" Bold" : family},
                {.kind = 6, .text = u"SogenFixture"},
            })
        );

        bytes result(12 + 16 * tables.size());
        dword(result, 0, 0x10000);

        word(result, 4, static_cast<uint16_t>(tables.size()));
        word(result, 6, 128);
        word(result, 8, 3);
        word(result, 10, static_cast<uint16_t>(tables.size() * 16 - 128));

        size_t record = 12;
        size_t head_offset = 0;

        for (auto& [tag, data] : tables)
        {
            const auto length = data.size();

            align(data);

            for (size_t i = 0; i < 4; ++i)
            {
                result[record + i] = static_cast<std::byte>(tag[i]);
            }

            dword(result, record + 4, checksum(data));
            dword(result, record + 8, static_cast<uint32_t>(result.size()));
            dword(result, record + 12, static_cast<uint32_t>(length));

            if (tag == "head")
            {
                head_offset = result.size();
            }

            result.insert(result.end(), data.begin(), data.end());
            record += 16;
        }

        dword(result, head_offset + 8, 0xB1B0AFBAu - checksum(result));

        return result;
    }

    inline size_t table_offset(const bytes& font, const std::string_view tag)
    {
        constexpr size_t first_record = 12;
        constexpr size_t record_size = 16;

        for (auto record = first_record; record + record_size <= font.size(); record += record_size)
        {
            const auto* name = reinterpret_cast<const char*>(&font[record]);

            if (std::string_view{name, tag.size()} == tag)
            {
                return read_dword(font, record + 8);
            }
        }

        throw std::runtime_error("The font has no such table");
    }

    inline void store_words(
        bytes& font,
        const std::string_view table,
        size_t offset,
        const std::initializer_list<int> values
    )
    {
        offset += table_offset(font, table);

        for (const auto value : values)
        {
            word(font, offset, static_cast<uint16_t>(value));
            offset += sizeof(uint16_t);
        }
    }

    // A font as a test wants it. What it leaves out is the same for all of them.
    struct font_traits
    {
        std::u16string family = u"Sogen Fixture";
        std::u16string style = u"Regular";

        // By default the family with its style, or the family alone for a regular one.
        std::u16string full_name{};

        int weight = 400;
        bool is_bold{};
        bool is_italic{};
        bool is_monospaced{};

        // An old font does not name its code pages.
        std::optional<std::array<uint32_t, 2>> code_pages{};

        // Every one of them looks like an A.
        std::vector<uint16_t> characters{u'A'};
        character_encoding encoding = character_encoding::unicode;

        // To be added, or taken instead of those that are made here.
        std::map<std::string, bytes> tables{};
    };

    inline bytes make_font(const font_traits& traits)
    {
        auto tables = traits.tables;

        if (traits.code_pages)
        {
            constexpr size_t windows_table_size = 96;
            constexpr uint16_t version = 4;

            auto& windows = tables["OS/2"];
            windows.resize(windows_table_size);

            word(windows, 0, version);
            dword(windows, 78, traits.code_pages->front());
            dword(windows, 82, traits.code_pages->back());
        }

        character_map mapping{};

        for (const auto character : traits.characters)
        {
            mapping.emplace_back(character, uint16_t{1});
        }

        tables.try_emplace("cmap", make_characters(std::move(mapping), traits.encoding));

        const auto is_regular = traits.style == u"Regular";
        const auto usual_name = is_regular ? traits.family : traits.family + u" " + traits.style;

        tables.try_emplace(
            "name",
            make_names({
                {.kind = 1, .text = traits.family},
                {.kind = 2, .text = traits.style},
                {.kind = 4, .text = traits.full_name.empty() ? usual_name : traits.full_name},
                {.kind = 6, .text = u"SogenFixture"},
            })
        );

        auto font = make_font(traits.family, false, false, std::move(tables));

        const auto slant = traits.is_italic ? 0x01 : 0;
        const auto style = traits.is_bold ? 0x20 : (traits.is_italic ? 0 : 0x40);

        store_words(font, "OS/2", 4, {traits.weight});
        store_words(font, "OS/2", 62, {style | slant, traits.characters.front(), traits.characters.back()});
        store_words(font, "post", 12, {0, traits.is_monospaced ? 1 : 0});

        return font;
    }

    // One that is signed says so behind the places of its fonts.
    inline bytes make_collection(std::vector<bytes> fonts, const bool is_signed = false)
    {
        constexpr uint32_t signature_tag = 0x44534947;

        const auto places_end = 12 + fonts.size() * 4;
        bytes result(places_end + (is_signed ? 12 : 0));

        if (is_signed)
        {
            dword(result, places_end, signature_tag);
        }

        dword(result, 0, 0x74746366);
        dword(result, 4, 0x10000);
        dword(result, 8, static_cast<uint32_t>(fonts.size()));

        for (size_t i = 0; i < fonts.size(); ++i)
        {
            align(result);

            const auto base = static_cast<uint32_t>(result.size());
            dword(result, 12 + i * 4, base);

            auto& font = fonts[i];
            const auto count = (std::to_integer<uint16_t>(font[4]) << 8) | std::to_integer<uint16_t>(font[5]);

            for (size_t record = 12; record < 12 + static_cast<size_t>(count) * 16; record += 16)
            {
                const auto offset = read_dword(font, record + 8);

                if (font[record] == std::byte{'h'} && font[record + 1] == std::byte{'e'}
                    && font[record + 2] == std::byte{'a'} && font[record + 3] == std::byte{'d'})
                {
                    dword(font, offset + 8, 0);
                }

                dword(font, record + 8, base + offset);
            }

            result.insert(result.end(), font.begin(), font.end());
        }

        return result;
    }
}
