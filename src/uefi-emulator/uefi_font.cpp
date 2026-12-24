#include "uefi_font.hpp"

#include <algorithm>
#include <utility>

namespace sogen::uefi
{
    namespace
    {
        // The public domain VGA font of 8 by 8 pixels, U+0021 to U+007E and U+00A1 to U+00FF: a character's rows from
        // the highest byte down.
        constexpr std::array<uint64_t, 189> latin{
            0x183C3C1818001800, 0x6C6C000000000000, 0x6C6CFE6CFE6C6C00, 0x307CC0780CF83000, 0x00C6CC183066C600,
            0x386C3876DCCC7600, 0x6060C00000000000, 0x1830606060301800, 0x6030181818306000, 0x00663CFF3C660000,
            0x003030FC30300000, 0x0000000000303060, 0x000000FC00000000, 0x0000000000303000, 0x060C183060C08000,
            0x7CC6CEDEF6E67C00, 0x307030303030FC00, 0x78CC0C3860CCFC00, 0x78CC0C380CCC7800, 0x1C3C6CCCFE0C1E00,
            0xFCC0F80C0CCC7800, 0x3860C0F8CCCC7800, 0xFCCC0C1830303000, 0x78CCCC78CCCC7800, 0x78CCCC7C0C187000,
            0x0030300000303000, 0x0030300000303060, 0x183060C060301800, 0x0000FC0000FC0000, 0x6030180C18306000,
            0x78CC0C1830003000, 0x7CC6DEDEDEC07800, 0x3078CCCCFCCCCC00, 0xFC66667C6666FC00, 0x3C66C0C0C0663C00,
            0xF86C6666666CF800, 0xFE6268786862FE00, 0xFE6268786860F000, 0x3C66C0C0CE663E00, 0xCCCCCCFCCCCCCC00,
            0x7830303030307800, 0x1E0C0C0CCCCC7800, 0xE6666C786C66E600, 0xF06060606266FE00, 0xC6EEFEFED6C6C600,
            0xC6E6F6DECEC6C600, 0x386CC6C6C66C3800, 0xFC66667C6060F000, 0x78CCCCCCDC781C00, 0xFC66667C6C66E600,
            0x78CCE0701CCC7800, 0xFCB4303030307800, 0xCCCCCCCCCCCCFC00, 0xCCCCCCCCCC783000, 0xC6C6C6D6FEEEC600,
            0xC6C66C38386CC600, 0xCCCCCC7830307800, 0xFEC68C183266FE00, 0x7860606060607800, 0xC06030180C060200,
            0x7818181818187800, 0x10386CC600000000, 0x00000000000000FF, 0x3030180000000000, 0x0000780C7CCC7600,
            0xE060607C6666DC00, 0x000078CCC0CC7800, 0x1C0C0C7CCCCC7600, 0x000078CCFCC07800, 0x386C60F06060F000,
            0x000076CCCC7C0CF8, 0xE0606C766666E600, 0x3000703030307800, 0x0C000C0C0CCCCC78, 0xE060666C786CE600,
            0x7030303030307800, 0x0000CCFEFED6C600, 0x0000F8CCCCCCCC00, 0x000078CCCCCC7800, 0x0000DC66667C60F0,
            0x000076CCCC7C0C1E, 0x0000DC766660F000, 0x00007CC0780CF800, 0x10307C3030341800, 0x0000CCCCCCCC7600,
            0x0000CCCCCC783000, 0x0000C6D6FEFE6C00, 0x0000C66C386CC600, 0x0000CCCCCC7C0CF8, 0x0000FC983064FC00,
            0x1C3030E030301C00, 0x1818180018181800, 0xE030301C3030E000, 0x76DC000000000000, 0x1818001818181800,
            0x18187EC0C07E1818, 0x386C64F060E6FC00, 0x0000C67C6C7CC600, 0xCCCC78FC30FC3030, 0x1818180018181800,
            0x3E63386C6C38CC78, 0xCC00000000000000, 0x3C4299A1A199423C, 0x3C6C6C3E00000000, 0x003366CC66330000,
            0x000000FC0C0C0000, 0x0000000000000000, 0x3C42B9A5B9A5423C, 0x7E00000000000000, 0x386C6C3800000000,
            0x18187E1818007E00, 0x380C18303C000000, 0x380C180C38000000, 0x1830000000000000, 0x00006666667C60C0,
            0x7FDBDB7B1B1B1B00, 0x0000001818000000, 0x0000000000180C78, 0x1030103800000000, 0x386C6C3800000000,
            0x00CC663366CC0000, 0xC3C6CCBD376FCFC0, 0xC3C6CCDE3366CC0F, 0xC023C62DDB356701, 0x30003060C0CC7800,
            0xE000386CC6FEC600, 0x0E00386CC6FEC600, 0x386C007CC6FEC600, 0x76DC007CC6FEC600, 0xC6386CC6FEC6C600,
            0x30300078CCFCCC00, 0x3E6CCCFECCCCCE00, 0x78CCC0CC78180C78, 0xE000FC607860FC00, 0x1C00FC607860FC00,
            0x3048FC607860FC00, 0x6C00FC607860FC00, 0xE000783030307800, 0x1C00783030307800, 0x3048007830307800,
            0xCC00783030307800, 0xFC66F6F66666FC00, 0xFC00CCECFCDCCC00, 0x7000183C663C1800, 0x0E00183C663C1800,
            0x3C66183C663C1800, 0x76DC007CC6C67C00, 0xC3183C66663C1800, 0x006C3810386C0000, 0x3A6CCEDEF66CB800,
            0x7000666666663C00, 0x0E00666666663C00, 0x3C66006666663C00, 0xCC00CCCCCCCC7800, 0x0E0066663C181800,
            0xF0607C66667C60F0, 0x0078CCF8CCF8C0C0, 0xE000780C7CCC7E00, 0x1C00780C7CCC7E00, 0x7EC33C063E663F00,
            0x76DC780C7CCC7E00, 0xCC00780C7CCC7E00, 0x3030780C7CCC7E00, 0x00007F0C7FCC7F00, 0x000078C0C0780C38,
            0xE00078CCFCC07800, 0x1C0078CCFCC07800, 0x7EC33C667E603C00, 0xCC0078CCFCC07800, 0xE000703030307800,
            0x3800703030307800, 0x7CC6381818183C00, 0xCC00703030307800, 0xD870D80C7CCC7800, 0x00F800F8CCCCCC00,
            0x00E00078CCCC7800, 0x001C0078CCCC7800, 0x78CC0078CCCC7800, 0x76DC0078CCCC7800, 0x00CC0078CCCC7800,
            0x1818007E00181800, 0x00063C6E7E763C60, 0x00E000CCCCCC7E00, 0x001C00CCCCCC7E00, 0x78CC00CCCCCC7E00,
            0x00CC00CCCCCC7E00, 0x001C00CCCC7C0CF8, 0x0000607C667C6000, 0x00CC00CCCC7C0CF8,
        };

        constexpr uint64_t arrow_left = 0x0010307F7F301000;
        constexpr uint64_t arrow_up = 0x00183C7E18181818;
        constexpr uint64_t arrow_right = 0x00080CFEFE0C0800;
        constexpr uint64_t arrow_down = 0x181818187E3C1800;

        // A pixel of the font is two of the console's high.
        glyph from_square(const uint64_t square)
        {
            glyph result{};
            constexpr uint32_t top = 1;

            for (uint32_t row = 0; row < 16; ++row)
            {
                result.rows.at(top + row) = static_cast<uint8_t>(square >> (56 - row / 2 * 8));
            }

            return result;
        }

        // The lines that leave the middle of a cell to its sides: none, one or two.
        struct box
        {
            char16_t character{};
            uint8_t left{};
            uint8_t right{};
            uint8_t up{};
            uint8_t down{};
        };

        constexpr std::array<box, 40> boxes{
            {
                {u'\x2500', 1, 1, 0, 0}, {u'\x2502', 0, 0, 1, 1}, {u'\x250C', 0, 1, 0, 1}, {u'\x2510', 1, 0, 0, 1},
                {u'\x2514', 0, 1, 1, 0}, {u'\x2518', 1, 0, 1, 0}, {u'\x251C', 0, 1, 1, 1}, {u'\x2524', 1, 0, 1, 1},
                {u'\x252C', 1, 1, 0, 1}, {u'\x2534', 1, 1, 1, 0}, {u'\x253C', 1, 1, 1, 1}, {u'\x2550', 2, 2, 0, 0},
                {u'\x2551', 0, 0, 2, 2}, {u'\x2552', 0, 2, 0, 1}, {u'\x2553', 0, 1, 0, 2}, {u'\x2554', 0, 2, 0, 2},
                {u'\x2555', 2, 0, 0, 1}, {u'\x2556', 1, 0, 0, 2}, {u'\x2557', 2, 0, 0, 2}, {u'\x2558', 0, 2, 1, 0},
                {u'\x2559', 0, 1, 2, 0}, {u'\x255A', 0, 2, 2, 0}, {u'\x255B', 2, 0, 1, 0}, {u'\x255C', 1, 0, 2, 0},
                {u'\x255D', 2, 0, 2, 0}, {u'\x255E', 0, 2, 1, 1}, {u'\x255F', 0, 1, 2, 2}, {u'\x2560', 0, 2, 2, 2},
                {u'\x2561', 2, 0, 1, 1}, {u'\x2562', 1, 0, 2, 2}, {u'\x2563', 2, 0, 2, 2}, {u'\x2564', 2, 2, 0, 1},
                {u'\x2565', 1, 1, 0, 2}, {u'\x2566', 2, 2, 0, 2}, {u'\x2567', 2, 2, 1, 0}, {u'\x2568', 1, 1, 2, 0},
                {u'\x2569', 2, 2, 2, 0}, {u'\x256A', 2, 2, 1, 1}, {u'\x256B', 1, 1, 2, 2}, {u'\x256C', 2, 2, 2, 2},
            },
        };

        // Where the lines that run along a direction lie across it: a single one is two pixels wide.
        struct lanes
        {
            uint32_t single{};
            uint32_t first{};
            uint32_t second{};
            uint32_t length{};

            uint32_t first_of(const uint8_t lines) const
            {
                return lines == 2 ? this->first : this->single;
            }

            uint32_t last_of(const uint8_t lines) const
            {
                return lines == 2 ? this->second : this->single + 1;
            }
        };

        constexpr lanes columns{.single = 3, .first = 2, .second = 5, .length = glyph::width};
        constexpr lanes rows{.single = 8, .first = 7, .second = 11, .length = glyph::height};

        // The two arms of a direction, each from its edge of the cell to the lines across it: to the first of them
        // where the arm stops there, and else over all of them. `before` and `after` are the lines that go to the two
        // sides.
        template <typename Set>
        void draw_arms(
            const lanes& along,
            const lanes& across,
            const uint8_t low,
            const uint8_t high,
            const uint8_t before,
            const uint8_t after,
            const Set& set
        )
        {
            const auto crossing = std::max(before, after);

            const auto draw = [&](const uint32_t lane, const bool stops) {
                const auto first = along.first_of(crossing);
                const auto last = along.last_of(crossing);

                for (uint32_t at = 0; low != 0 && at <= (stops ? first : last); ++at)
                {
                    set(at, lane);
                }

                for (uint32_t at = stops ? last : first; high != 0 && at < along.length; ++at)
                {
                    set(at, lane);
                }
            };

            if (std::max(low, high) == 2)
            {
                draw(across.first, before != 0);
                draw(across.second, after != 0);
            }
            else
            {
                const auto ends_at_a_wall = (low == 0 || high == 0) && before != 0 && after != 0;
                draw(across.single, ends_at_a_wall);
                draw(across.single + 1, ends_at_a_wall);
            }
        }

        glyph draw_box(const box& lines)
        {
            glyph result{};

            const auto set = [&](const uint32_t column, const uint32_t row) {
                result.rows.at(row) |= static_cast<uint8_t>(0x80 >> column);
            };

            draw_arms(columns, rows, lines.left, lines.right, lines.up, lines.down, set);

            draw_arms(
                rows,
                columns,
                lines.up,
                lines.down,
                lines.left,
                lines.right,
                [&](const uint32_t row, const uint32_t column) { set(column, row); }
            );

            return result;
        }

        template <typename Row>
        glyph draw_rows(const Row& row)
        {
            glyph result{};

            for (uint32_t i = 0; i < glyph::height; ++i)
            {
                result.rows.at(i) = static_cast<uint8_t>(row(i));
            }

            return result;
        }

        std::optional<glyph> draw_shape(const char16_t character)
        {
            constexpr uint32_t middle = glyph::height / 2;

            const auto from_middle = [](const uint32_t row) {
                return row > middle ? row - middle : middle - row;
            };

            const auto pyramid = [](const uint32_t row) {
                return row < 4 || row > 15 ? 0U : (0xFF >> (3 - (row - 4) / 3)) & (0xFF << (3 - (row - 4) / 3));
            };

            switch (character)
            {
            case u'\x2190':
                return from_square(arrow_left);

            case u'\x2191':
                return from_square(arrow_up);

            case u'\x2192':
                return from_square(arrow_right);

            case u'\x2193':
                return from_square(arrow_down);

            case u'\x2580':
                return draw_rows([](const uint32_t row) { return row <= middle ? 0xFFU : 0U; });

            case u'\x2584':
                return draw_rows([](const uint32_t row) { return row > middle ? 0xFFU : 0U; });

            case u'\x2588':
                return draw_rows([](uint32_t) { return 0xFFU; });

            case u'\x258C':
                return draw_rows([](uint32_t) { return 0xF0U; });

            case u'\x2590':
                return draw_rows([](uint32_t) { return 0x0FU; });

            case u'\x2591':
                return draw_rows([](const uint32_t row) { return row % 2 == 0 ? 0x22U : 0x88U; });

            case u'\x2592':
                return draw_rows([](const uint32_t row) { return row % 2 == 0 ? 0x55U : 0xAAU; });

            case u'\x2593':
                return draw_rows([](const uint32_t row) { return row % 2 == 0 ? 0xDDU : 0x77U; });

            case u'\x25B2':
                return draw_rows(pyramid);

            case u'\x25BC':
                return draw_rows([&](const uint32_t row) { return pyramid(glyph::height - row); });

            case u'\x25BA':
                return draw_rows([&](const uint32_t row) {
                    return from_middle(row) > 7 ? 0U : 0xFFU << from_middle(row);
                });

            case u'\x25C4':
                return draw_rows([&](const uint32_t row) {
                    return from_middle(row) > 7 ? 0U : 0xFFU >> from_middle(row);
                });

            default:
                return std::nullopt;
            }
        }
    }

    std::optional<glyph> glyph_of(const char16_t character)
    {
        constexpr char16_t no_break_space = 0xA0;
        constexpr size_t basic = u'~' - u'!' + 1;

        if (character == u' ' || character == no_break_space)
        {
            return glyph{};
        }

        if (character > u' ' && character <= u'~')
        {
            return from_square(latin.at(character - u'!'));
        }

        if (character > no_break_space && character <= 0xFF)
        {
            return from_square(latin.at(basic + character - no_break_space - 1));
        }

        const auto lines = std::ranges::find(boxes, character, &box::character);

        return lines != boxes.end() ? draw_box(*lines) : draw_shape(character);
    }
}
