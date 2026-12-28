#include "../std_include.hpp"
#include "../gdi_font_test_utils.hpp"

#include <filesystem/file_system.hpp>
#include <windowing/gdi_font_manager.hpp>
#include <registry/registry_manager.hpp>

#include <fstream>

namespace sogen::test
{
    namespace
    {
        // What a font says of its sizes, in its own units.
        struct font_numbers
        {
            int units_per_em{};
            int left{};
            int right{};

            int ascender{};
            int descender{};
            int line_gap{};

            int windows_ascent{};
            int windows_descent{};
            int average_width{};
        };

        // What GDI makes of them for a height and a width.
        struct measured_size
        {
            LONG height{};
            LONG width{};

            int32_t ascent{};
            int32_t descent{};
            int32_t internal_leading{};
            int32_t external_leading{};
            int32_t average_width{};
            int32_t maximum_width{};
        };

        std::u16string numbered_family(const size_t number)
        {
            return u"Family " + std::u16string(1, static_cast<char16_t>(u'A' + number));
        }

        // How wide and how high the rectangle of a glyph is, from the ink in its middle row and in its middle column.
        std::pair<double, double> rectangle_size(const gdi_glyph_bitmap& glyph)
        {
            constexpr double full = 255.0;

            double width{};
            double height{};

            for (size_t x = 0; x < glyph.width; ++x)
            {
                width += glyph.coverage.at(glyph.height / 2 * glyph.width + x) / full;
            }

            for (size_t y = 0; y < glyph.height; ++y)
            {
                height += glyph.coverage.at(y * glyph.width + glyph.width / 2) / full;
            }

            return {width, height};
        }

        size_t table_offset(const font_fixture::bytes& font, const std::string_view tag)
        {
            constexpr size_t first_record = 12;
            constexpr size_t record_size = 16;

            for (auto record = first_record; record + record_size <= font.size(); record += record_size)
            {
                const auto* name = reinterpret_cast<const char*>(&font[record]);

                if (std::string_view{name, tag.size()} == tag)
                {
                    return font_fixture::read_dword(font, record + 8);
                }
            }

            throw std::runtime_error("The font has no such table");
        }

        void store_words(
            font_fixture::bytes& font,
            const std::string_view table,
            size_t offset,
            const std::initializer_list<int> values
        )
        {
            offset += table_offset(font, table);

            for (const auto value : values)
            {
                font_fixture::word(font, offset, static_cast<uint16_t>(value));
                offset += sizeof(uint16_t);
            }
        }

        font_fixture::bytes make_font_with(const std::u16string& family, const font_numbers& numbers)
        {
            auto font = font_fixture::make_font(family);

            store_words(font, "head", 18, {numbers.units_per_em});
            store_words(font, "head", 36, {numbers.left});
            store_words(font, "head", 40, {numbers.right});

            store_words(font, "hhea", 4, {numbers.ascender, numbers.descender, numbers.line_gap});

            store_words(font, "OS/2", 2, {numbers.average_width});
            store_words(font, "OS/2", 74, {numbers.windows_ascent, numbers.windows_descent});

            return font;
        }

        class GdiFontTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                static std::atomic_uint64_t counter{};

                const auto path = std::filesystem::temp_directory_path()
                    / ("sogen-font-test-" + std::to_string(getpid()) + "-" + std::to_string(counter++));

                ASSERT_TRUE(std::filesystem::create_directory(path));

                this->directory = path;
                this->font_directory = path / "filesys" / "c" / "windows" / "Fonts";

                ASSERT_TRUE(std::filesystem::create_directories(this->font_directory));

                this->files = std::make_unique<file_system>(path / "filesys");
            }

            void TearDown() override
            {
                this->fonts.clear();
                this->files.reset();

                if (!this->directory.empty())
                {
                    std::error_code error{};
                    std::filesystem::remove_all(this->directory, error);
                }
            }

            void store(const std::string_view name, const font_fixture::bytes& bytes)
            {
                std::ofstream output(this->font_directory / name, std::ios::binary);
                output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));

                ASSERT_TRUE(output.good());
            }

            static EMU_LOGFONTW request(const std::u16string_view family = u"Sogen Fixture", const LONG height = -16)
            {
                EMU_LOGFONTW result{};
                result.lfHeight = height;
                result.lfWeight = FW_NORMAL;
                result.lfCharSet = DEFAULT_CHARSET;

                utils::string::copy(result.lfFaceName, family);

                return result;
            }

            std::optional<gdi_font_reference> resolve(const EMU_LOGFONTW& font, const char32_t character = 0)
            {
                return this->fonts.resolve(*this->files, this->registry, windows_path{"C:\\Windows"}, font, character);
            }

            void expect_sizes(const std::u16string& family, const std::span<const measured_size> sizes)
            {
                for (const auto& size : sizes)
                {
                    SCOPED_TRACE(testing::Message() << "height " << size.height << ", width " << size.width);

                    auto wanted = request(family, size.height);
                    wanted.lfWidth = size.width;

                    const auto font = this->resolve(wanted);
                    ASSERT_TRUE(font);

                    const auto metrics = this->fonts.metrics(*font);
                    const auto line = metrics.ascent + metrics.descent;

                    EXPECT_EQ(metrics.ascent, size.ascent);
                    EXPECT_EQ(metrics.descent, size.descent);
                    EXPECT_EQ(line - static_cast<int32_t>(font->pixel_height), size.internal_leading);
                    EXPECT_EQ(metrics.height - line, size.external_leading);
                    EXPECT_EQ(metrics.average_width, size.average_width);
                    EXPECT_EQ(metrics.maximum_width, size.maximum_width);
                }
            }

            std::filesystem::path directory{};
            std::filesystem::path font_directory{};
            std::unique_ptr<file_system> files{};
            registry_manager registry{};
            gdi_font_manager fonts{};
        };
    }

    TEST_F(GdiFontTest, MemoryFontsOverrideInstalledFacesUntilRemoved)
    {
        this->store("fixture.ttf", font_fixture::make_font(u"Sogen Fixture", false));

        const auto request = GdiFontTest::request();
        const auto installed = this->resolve(request);

        ASSERT_TRUE(installed);
        EXPECT_EQ(this->fonts.glyph_index(*installed, U'\x4E2D'), 0u);

        uint32_t count{};

        const auto handle = this->fonts.add_memory_font(
            font_fixture::make_collection({font_fixture::make_font(), font_fixture::make_font(u"Second Face")}), count
        );

        ASSERT_NE(handle, 0u);
        EXPECT_EQ(count, 2u);

        const auto selected = this->resolve(request);
        ASSERT_TRUE(selected);
        EXPECT_EQ(this->fonts.glyph_index(*selected, U'\x4E2D'), 2u);

        utils::buffer_serializer saved{};
        this->fonts.serialize(saved);

        utils::buffer_deserializer input{saved};
        this->fonts.deserialize(input);

        EXPECT_EQ(this->resolve(request), selected);
        EXPECT_TRUE(this->fonts.remove_memory_font(handle));
        EXPECT_FALSE(this->fonts.remove_memory_font(handle));
        EXPECT_EQ(this->resolve(request), installed);
    }

    TEST_F(GdiFontTest, ReadsCmapMetricsAndDistinctOwnedBitmaps)
    {
        this->store("fixture.ttf", font_fixture::make_font());

        const auto font = this->resolve(request());
        ASSERT_TRUE(font);
        EXPECT_EQ(this->fonts.family_name(*font), u"Sogen Fixture");
        EXPECT_EQ(this->fonts.glyph_index(*font, U'A'), 1u);
        EXPECT_EQ(this->fonts.glyph_index(*font, U'\x4E2D'), 2u);
        EXPECT_EQ(this->fonts.glyph_index(*font, U'\x6587'), 3u);
        EXPECT_EQ(this->fonts.glyph_index(*font, U'Z'), 0u);
        EXPECT_EQ(this->fonts.glyph_index(*font, char32_t{0xD800}), 0u);
        EXPECT_EQ(this->fonts.glyph_metrics(*font, 1).advance_x_26_6, 8 * 64);
        EXPECT_EQ(this->fonts.glyph_metrics(*font, 2).advance_x_26_6, 16 * 64);

        const auto metrics = this->fonts.metrics(*font);
        EXPECT_EQ(metrics.ascent, 16);
        EXPECT_EQ(metrics.descent, 4);
        EXPECT_EQ(metrics.height, 20);
        EXPECT_EQ(metrics.average_width, 8);

        const auto square = this->fonts.rasterize(*font, 2);
        const auto triangle = this->fonts.rasterize(*font, 3);

        EXPECT_EQ(square->width, 14u);
        EXPECT_EQ(square->height, 12u);
        ASSERT_FALSE(square->coverage.empty());
        EXPECT_TRUE(std::ranges::all_of(square->coverage, [](const uint8_t value) { return value == 255; }));
        EXPECT_NE(square->coverage, triangle->coverage);

        const auto saved = square->coverage;

        this->fonts.clear();
        EXPECT_EQ(square->coverage, saved);
    }

    TEST_F(GdiFontTest, UsesDeviceMetricsForMatchingPixelSizes)
    {
        font_fixture::bytes vdmx;

        for (const uint16_t value :
             std::array<uint16_t, 14>{1, 1, 1, 0x0101, 0x0101, 12, 2, 0x0b0c, 11, 11, 0xfffe, 12, 12, 0xfffd})
        {
            font_fixture::append_word(vdmx, value);
        }

        font_fixture::bytes hdmx(16);
        font_fixture::word(hdmx, 2, 1);
        font_fixture::dword(hdmx, 4, 8);
        font_fixture::dword(hdmx, 8, 0x0b0b0607);
        font_fixture::word(hdmx, 12, 0x0b0b);

        this->store("device.ttf", font_fixture::make_font(u"Device", true, false, {{"VDMX", vdmx}, {"hdmx", hdmx}}));

        const auto font = this->resolve(request(u"Device", -11));
        ASSERT_TRUE(font);

        const auto metrics = this->fonts.metrics(*font);
        EXPECT_EQ(metrics.ascent, 11);
        EXPECT_EQ(metrics.descent, 2);
        EXPECT_EQ(metrics.height, 13);
        EXPECT_EQ(this->fonts.glyph_metrics(*font, 1).advance_x_26_6, 7 * 64);
        EXPECT_EQ(this->fonts.rasterize(*font, 1)->metrics.advance_x_26_6, 7 * 64);

        EXPECT_EQ(this->resolve(request(u"Device", 13)), font);
        EXPECT_EQ(this->resolve(request(u"Device", 14)), font);

        const auto other = this->resolve(request(u"Device", -16));
        ASSERT_TRUE(other);
        EXPECT_EQ(this->fonts.metrics(*other).height, 20);
        EXPECT_EQ(this->fonts.glyph_metrics(*other, 1).advance_x_26_6, 8 * 64);
    }

    // The numbers of Consolas. The sizes are those that GetTextMetrics gives for it on Windows 11.
    TEST_F(GdiFontTest, ALineIsAsHighAsTheFontWantsItOnWindows)
    {
        constexpr font_numbers numbers{
            .units_per_em = 2048,
            .left = -885,
            .right = 1387,
            .ascender = 1521,
            .descender = -527,
            .line_gap = 350,
            .windows_ascent = 1884,
            .windows_descent = 514,
            .average_width = 1126,
        };

        constexpr std::array<measured_size, 14> sizes{
            {
                {-9, 0, 8, 2, 1, 0, 5, 10},
                {-12, 0, 11, 3, 2, 0, 7, 13},
                {-15, 0, 14, 4, 3, 0, 8, 17},
                {-20, 0, 18, 5, 3, 0, 11, 22},
                {-48, 0, 44, 12, 8, 0, 26, 53},
                {12, 0, 9, 3, 2, 0, 6, 11},
                {15, 0, 12, 3, 2, 0, 7, 14},
                {16, 0, 13, 3, 2, 0, 8, 15},
                {20, 0, 16, 4, 3, 0, 9, 19},
                {27, 0, 21, 6, 4, 0, 13, 26},
                {32, 0, 25, 7, 5, 0, 15, 30},
                {-16, 5, 15, 4, 3, 0, 5, 10},
                {-16, 11, 15, 4, 3, 0, 11, 22},
                {20, 13, 16, 4, 3, 0, 13, 26},
            },
        };

        this->store("lines.ttf", make_font_with(u"Lines", numbers));
        this->expect_sizes(u"Lines", sizes);
    }

    // The numbers of Yu Gothic, which wants room between its lines.
    TEST_F(GdiFontTest, RoomBetweenLinesIsWhatWindowsLeavesOfTheGap)
    {
        constexpr font_numbers numbers{
            .units_per_em = 2048,
            .left = -2048,
            .right = 2378,
            .ascender = 1802,
            .descender = -455,
            .line_gap = 1024,
            .windows_ascent = 2017,
            .windows_descent = 619,
            .average_width = 1972,
        };

        constexpr std::array<measured_size, 14> sizes{
            {
                {-9, 0, 9, 3, 3, 3, 9, 19},
                {-12, 0, 12, 4, 4, 4, 12, 26},
                {-15, 0, 15, 5, 5, 5, 14, 32},
                {-20, 0, 20, 6, 6, 6, 19, 43},
                {-48, 0, 47, 15, 14, 15, 46, 104},
                {12, 0, 9, 3, 3, 3, 9, 20},
                {15, 0, 11, 4, 3, 4, 11, 25},
                {16, 0, 12, 4, 4, 4, 12, 27},
                {20, 0, 15, 5, 4, 5, 15, 34},
                {27, 0, 21, 6, 6, 7, 20, 45},
                {32, 0, 24, 8, 7, 8, 24, 54},
                {-16, 5, 16, 5, 5, 5, 5, 11},
                {-16, 11, 16, 5, 5, 5, 11, 25},
                {20, 13, 15, 5, 4, 5, 13, 29},
            },
        };

        this->store("room.ttf", make_font_with(u"Room", numbers));
        this->expect_sizes(u"Room", sizes);
    }

    // The numbers of Consolas again, with what GetOutlineTextMetrics gives for it.
    TEST_F(GdiFontTest, TheOutlineOfAFontHasTheNumbersThatWindowsGives)
    {
        auto font = font_fixture::make_font(u"Outline");

        store_words(font, "head", 18, {2048});
        store_words(font, "head", 36, {-885, -619, 1387, 2071});
        store_words(font, "hhea", 4, {1521, -527, 350});
        store_words(font, "hhea", 18, {1, 0});
        store_words(font, "post", 8, {-266, 144});
        store_words(font, "OS/2", 8, {8, 1434, 1331, 0, 287, 1434, 1331, 0, 977, 102, 512});
        store_words(font, "OS/2", 68, {1521, -527, 350});

        this->store("outline.ttf", font);

        const auto reference = this->resolve(request(u"Outline", -20));
        ASSERT_TRUE(reference);

        const auto outline = this->fonts.outline_metrics(*reference);

        EXPECT_EQ(outline.otmEMSquare, 2048u);
        EXPECT_EQ(outline.otmusMinimumPPEM, 8u);
        EXPECT_EQ(outline.otmfsType, 8u);
        EXPECT_EQ(outline.otmfsSelection, 0x40u);
        EXPECT_EQ(outline.otmsCharSlopeRise, 1);
        EXPECT_EQ(outline.otmsCharSlopeRun, 0);
        EXPECT_EQ(outline.otmItalicAngle, 0);

        EXPECT_EQ(outline.otmAscent, 15);
        EXPECT_EQ(outline.otmDescent, -5);
        EXPECT_EQ(outline.otmLineGap, 3u);
        EXPECT_EQ(outline.otmMacAscent, 15);
        EXPECT_EQ(outline.otmMacDescent, -5);
        EXPECT_EQ(outline.otmMacLineGap, 3u);

        EXPECT_EQ(outline.otmsCapEmHeight, 10u);
        EXPECT_EQ(outline.otmsXHeight, 5u);

        EXPECT_EQ(outline.otmrcFontBox.left, -9);
        EXPECT_EQ(outline.otmrcFontBox.top, 20);
        EXPECT_EQ(outline.otmrcFontBox.right, 14);
        EXPECT_EQ(outline.otmrcFontBox.bottom, -6);

        EXPECT_EQ(outline.otmptSubscriptSize.x, 14);
        EXPECT_EQ(outline.otmptSubscriptSize.y, 13);
        EXPECT_EQ(outline.otmptSubscriptOffset.x, 0);
        EXPECT_EQ(outline.otmptSubscriptOffset.y, 3);
        EXPECT_EQ(outline.otmptSuperscriptSize.x, 14);
        EXPECT_EQ(outline.otmptSuperscriptSize.y, 13);
        EXPECT_EQ(outline.otmptSuperscriptOffset.x, 0);
        EXPECT_EQ(outline.otmptSuperscriptOffset.y, 10);

        EXPECT_EQ(outline.otmsStrikeoutSize, 1u);
        EXPECT_EQ(outline.otmsStrikeoutPosition, 5);
        EXPECT_EQ(outline.otmsUnderscoreSize, 1);
        EXPECT_EQ(outline.otmsUnderscorePosition, -3);
    }

    // What Windows 11 says of Segoe UI, Consolas, Courier New, Times New Roman, Gabriola, Segoe Script and Webdings.
    TEST_F(GdiFontTest, TheKindOfAFontIsReadFromItsPanoseNumber)
    {
        struct kind_of_font
        {
            uint8_t kind{};
            uint8_t serif{};
            bool is_monospaced{};
            uint8_t pitch_and_family{};
        };

        constexpr std::array<kind_of_font, 7> kinds{
            {
                {2, 11, false, 0x27},
                {2, 11, true, 0x36},
                {2, 7, true, 0x36},
                {2, 2, false, 0x17},
                {4, 4, false, 0x57},
                {3, 11, false, 0x47},
                {5, 3, false, 0x17},
            },
        };

        for (size_t i = 0; i < kinds.size(); ++i)
        {
            const auto& [kind, serif, is_monospaced, pitch_and_family] = kinds[i];
            auto font = font_fixture::make_font(numbered_family(i));

            store_words(font, "OS/2", 32, {kind << 8 | serif});
            store_words(font, "post", 12, {0, is_monospaced ? 1 : 0});

            this->store("kind" + std::to_string(i) + ".ttf", font);
        }

        for (size_t i = 0; i < kinds.size(); ++i)
        {
            const auto reference = this->resolve(request(numbered_family(i)));
            ASSERT_TRUE(reference) << "font " << i;
            EXPECT_EQ(this->fonts.metrics(*reference).pitch_and_family, kinds[i].pitch_and_family) << "font " << i;
        }
    }

    // Consolas says that its first character is 0, Segoe UI says 13 and Courier New 32.
    TEST_F(GdiFontTest, ALineBreaksAtTheCharacterThatWindowsNames)
    {
        constexpr std::array<std::pair<int, char16_t>, 4> characters{{{0, 2}, {13, 13}, {32, 32}, {0x4E00, 32}}};

        for (size_t i = 0; i < characters.size(); ++i)
        {
            auto font = font_fixture::make_font(numbered_family(i));
            store_words(font, "OS/2", 64, {characters[i].first});

            this->store("first" + std::to_string(i) + ".ttf", font);
        }

        for (size_t i = 0; i < characters.size(); ++i)
        {
            const auto& [first, expected] = characters[i];
            const auto reference = this->resolve(request(numbered_family(i)));

            ASSERT_TRUE(reference) << "first character " << first;

            const auto metrics = this->fonts.metrics(*reference);
            EXPECT_EQ(metrics.break_character, expected) << "first character " << first;
            EXPECT_EQ(metrics.first_character, u'A');
            EXPECT_EQ(metrics.last_character, u'\x6587');
        }
    }

    // On Windows 11 the regular Consolas is itself up to a weight of 550, made bolder from 551 on, and gives way to the
    // bold one at 612.
    TEST_F(GdiFontTest, ARegularFontIsMadeBolderBetweenItsWeightAndTheBoldOne)
    {
        this->store("a.ttf", font_fixture::make_font());
        this->store("b.ttf", font_fixture::make_font(u"Sogen Fixture", true, true));

        const auto resolve_weight = [&](const LONG weight) {
            auto wanted = request();
            wanted.lfWeight = weight;

            return this->resolve(wanted).value();
        };

        const auto regular = resolve_weight(400);
        EXPECT_FALSE(regular.embolden);
        EXPECT_EQ(resolve_weight(0), regular);
        EXPECT_EQ(resolve_weight(550), regular);

        const auto bolder = resolve_weight(551);
        EXPECT_EQ(bolder.file, regular.file);
        EXPECT_TRUE(bolder.embolden);
        EXPECT_EQ(resolve_weight(611), bolder);

        const auto bold = resolve_weight(612);
        EXPECT_NE(bold.file, regular.file);
        EXPECT_FALSE(bold.embolden);
        EXPECT_EQ(resolve_weight(900), bold);

        const auto regular_metrics = this->fonts.metrics(regular);
        const auto bolder_metrics = this->fonts.metrics(bolder);

        EXPECT_EQ(regular_metrics.weight, 400);
        EXPECT_EQ(bolder_metrics.weight, 700);
        EXPECT_EQ(this->fonts.metrics(bold).weight, 700);

        EXPECT_EQ(bolder_metrics.average_width, regular_metrics.average_width + 1);
        EXPECT_EQ(bolder_metrics.maximum_width, regular_metrics.maximum_width + 1);
        EXPECT_EQ(bolder_metrics.height, regular_metrics.height);
    }

    // Segoe UI Semibold on Windows 11: a weight of 600 that no flag calls bold.
    TEST_F(GdiFontTest, AHeavierFontIsMadeBolderFromAHeavierWeightOn)
    {
        auto font = font_fixture::make_font();
        store_words(font, "OS/2", 4, {600});
        this->store("fixture.ttf", font);

        auto wanted = request();
        wanted.lfWeight = 750;

        const auto itself = this->resolve(wanted);

        wanted.lfWeight = 751;

        const auto bolder = this->resolve(wanted);
        ASSERT_TRUE(itself && bolder);

        EXPECT_EQ(this->fonts.metrics(*itself).weight, 600);
        EXPECT_EQ(this->fonts.metrics(*bolder).weight, 700);
    }

    // What Windows 11 adds to a letter of a font that it makes bolder, as a mean over the letters of seven fonts: to
    // the right a pixel up to a size of 50, 1.47 up to 100 and 1.96 up to 150; to the top 0, 0.35 and 0.73. The next
    // letter is always a single pixel further away.
    TEST_F(GdiFontTest, ABolderLetterGrowsAsOnWindows)
    {
        this->store("fixture.ttf", font_fixture::make_font());

        struct growth
        {
            LONG size{};
            double width{};
            double height{};
        };

        for (const auto& [size, added_width, added_height] : {
                 growth{16, 1.0, 0.0},
                 growth{48, 1.0, 0.0},
                 growth{64, 1.47, 0.35},
                 growth{128, 1.96, 0.73},
             })
        {
            SCOPED_TRACE(testing::Message() << "size " << size);

            auto wanted = request(u"Sogen Fixture", -size);
            const auto regular = this->resolve(wanted);

            wanted.lfWeight = FW_BOLD;

            const auto bolder = this->resolve(wanted);
            ASSERT_TRUE(regular && bolder);

            const auto letter = this->fonts.rasterize(*regular, 2);
            const auto bolder_letter = this->fonts.rasterize(*bolder, 2);

            const auto [width, height] = rectangle_size(*letter);
            const auto [bolder_width, bolder_height] = rectangle_size(*bolder_letter);

            EXPECT_NEAR(bolder_width - width, added_width, 0.05);
            EXPECT_NEAR(bolder_height - height, added_height, 0.05);

            EXPECT_EQ(bolder_letter->left, letter->left);
            EXPECT_EQ(bolder_letter->metrics.advance_x_26_6, letter->metrics.advance_x_26_6 + 64);
        }
    }

    TEST_F(GdiFontTest, SeparatesSizesStylesAndCellHeightFromEmHeight)
    {
        this->store("fixture.ttf", font_fixture::make_font());

        const auto small = this->resolve(request());
        const auto large = this->resolve(request(u"Sogen Fixture", -32));
        const auto cell = this->resolve(request(u"Sogen Fixture", 20));
        const auto em = this->resolve(request(u"Sogen Fixture", -20));

        ASSERT_TRUE(small && large && cell && em);
        EXPECT_EQ(cell->pixel_height, 16u);
        EXPECT_EQ(em->pixel_height, 20u);
        EXPECT_EQ(this->fonts.glyph_metrics(*large, 2).advance_x_26_6, 32 * 64);
        EXPECT_EQ(this->fonts.glyph_metrics(*small, 2).advance_x_26_6, 16 * 64);

        const auto cached = this->fonts.rasterize(*small, 2);
        EXPECT_EQ(cached, this->fonts.rasterize(*small, 2));
        EXPECT_NE(cached, this->fonts.rasterize(*large, 2));

        auto bold_request = request();
        bold_request.lfWeight = FW_BOLD;
        bold_request.lfItalic = 1;

        const auto bold = this->resolve(bold_request);
        ASSERT_TRUE(bold);
        EXPECT_TRUE(bold->embolden);
        EXPECT_TRUE(bold->oblique);
        EXPECT_NE(cached, this->fonts.rasterize(*bold, 2));
        EXPECT_EQ(cached, this->fonts.rasterize(*small, 2));
    }

    TEST_F(GdiFontTest, PrefersPhysicalBoldFaceAfterRegularFaceIsCached)
    {
        this->store("a.ttf", font_fixture::make_font());
        this->store("b.ttf", font_fixture::make_font(u"Sogen Fixture", true, true));

        const auto regular = this->resolve(request());
        auto bold_request = request();

        bold_request.lfWeight = FW_BOLD;

        const auto bold = this->resolve(bold_request);
        ASSERT_TRUE(regular && bold);
        EXPECT_NE(regular->file, bold->file);
        EXPECT_FALSE(bold->embolden);
    }

    TEST_F(GdiFontTest, SelectsCollectionFaceAndFallsBackForMissingChineseGlyph)
    {
        const std::u16string chinese_name = u"\x4E2D\x6587\x5B57\x4F53";

        this->store(
            "msyh.ttc",
            font_fixture::make_collection(
                {font_fixture::make_font(u"Fixture Latin", false), font_fixture::make_font(chinese_name)}
            )
        );

        const auto latin = this->resolve(request(u"Fixture Latin"));
        const auto chinese = this->resolve(request(chinese_name));

        ASSERT_TRUE(latin && chinese);
        EXPECT_EQ(latin->face, 0u);
        EXPECT_EQ(chinese->face, 1u);
        EXPECT_EQ(latin->file, chinese->file);
        EXPECT_EQ(this->fonts.glyph_index(*latin, U'\x4E2D'), 0u);
        EXPECT_EQ(this->fonts.glyph_index(*chinese, U'\x4E2D'), 2u);

        const auto fallback = this->resolve(request(u"Fixture Latin"), U'\x4E2D');
        ASSERT_TRUE(fallback);
        EXPECT_EQ(fallback->file, chinese->file);
        EXPECT_EQ(fallback->face, 1u);
        EXPECT_EQ(this->fonts.family_name(*fallback), chinese_name);
    }

    TEST_F(GdiFontTest, UnmatchedFontsAreNotFrozenIntoSnapshots)
    {
        this->store("fixture.ttf", font_fixture::make_font(u"Sogen Fixture", false));

        utils::buffer_serializer before{};
        this->fonts.serialize(before);

        EXPECT_FALSE(this->resolve(request(), U'\U0010FFFF'));
        EXPECT_FALSE(this->resolve(request(), U'\U0010FFFE'));

        utils::buffer_serializer after{};
        this->fonts.serialize(after);

        EXPECT_EQ(before.get_buffer(), after.get_buffer());

        const auto font = this->resolve(request(), U'A');
        ASSERT_TRUE(font);
        EXPECT_NE(this->fonts.glyph_index(*font, U'A'), 0u);
    }

    TEST_F(GdiFontTest, RestoresFrozenCollectionAndSelectionWithoutOriginalFiles)
    {
        this->store(
            "fixture.ttc",
            font_fixture::make_collection(
                {font_fixture::make_font(u"First", false), font_fixture::make_font(u"Second")}
            )
        );

        const auto request = GdiFontTest::request(u"Second");
        const auto font = this->resolve(request);

        ASSERT_TRUE(font);

        const auto original = this->fonts.rasterize(*font, 2);
        utils::buffer_serializer saved{};

        this->fonts.serialize(saved);
        this->fonts.clear();

        ASSERT_TRUE(std::filesystem::remove(this->font_directory / "fixture.ttc"));

        utils::buffer_deserializer input{saved};
        this->fonts.deserialize(input);

        const auto restored = this->resolve(request);
        ASSERT_TRUE(restored);
        EXPECT_EQ(*font, *restored);
        EXPECT_EQ(this->fonts.glyph_index(*restored, U'\x4E2D'), 2u);

        const auto bitmap = this->fonts.rasterize(*restored, 2);
        EXPECT_EQ(bitmap->coverage, original->coverage);
        EXPECT_EQ(bitmap->metrics.advance_x_26_6, original->metrics.advance_x_26_6);
    }

    TEST_F(GdiFontTest, RejectsCorruptFontFile)
    {
        this->store("broken.ttf", font_fixture::bytes(32));
        EXPECT_FALSE(this->resolve(request()));
    }

    TEST_F(GdiFontTest, RejectsInvalidReferencesAndPreservesStateOnFailedRestore)
    {
        this->store("fixture.ttf", font_fixture::make_font());

        const auto font = this->resolve(request());
        ASSERT_TRUE(font);

        auto invalid = *font;
        invalid.face = 99;

        EXPECT_THROW(this->fonts.metrics(invalid), std::invalid_argument);
        EXPECT_THROW(this->fonts.rasterize(*font, 65535), std::invalid_argument);
        EXPECT_THROW(this->resolve(request(u"Sogen Fixture", std::numeric_limits<LONG>::min())), std::invalid_argument);

        utils::buffer_serializer corrupt{};
        corrupt.write(uint32_t{129});

        utils::buffer_deserializer input{corrupt};
        EXPECT_THROW(this->fonts.deserialize(input), std::length_error);
        EXPECT_EQ(this->fonts.glyph_index(*font, U'\x4E2D'), 2u);

        gdi_font_manager empty{};
        utils::buffer_serializer saved{};

        empty.serialize(saved);

        utils::buffer_deserializer empty_input{saved};
        this->fonts.deserialize(empty_input);

        EXPECT_THROW(this->fonts.metrics(*font), std::invalid_argument);
    }
}
