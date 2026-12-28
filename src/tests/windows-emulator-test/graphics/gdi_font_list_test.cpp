#include "../std_include.hpp"
#include "../gdi_font_system_test_utils.hpp"

namespace sogen::test
{
    using font_fixture::character_encoding;
    using font_fixture::font_traits;
    using font_fixture::store_words;

    namespace
    {
        using lines = std::vector<std::string>;

        // Code pages as the OS/2 table of a font numbers them.
        constexpr uint32_t western = 1u << 0;
        constexpr uint32_t central_european = 1u << 1;
        constexpr uint32_t cyrillic = 1u << 2;
        constexpr uint32_t greek = 1u << 3;
        constexpr uint32_t turkish = 1u << 4;
        constexpr uint32_t japanese = 1u << 17;
        constexpr uint32_t macintosh = 1u << 29;
        constexpr uint32_t oem = 1u << 30;
        constexpr uint32_t symbols = 1u << 31;

        const font_traits symbol_font{
            .family = u"Signs",
            .characters = {0xF041},
            .encoding = character_encoding::symbols,
        };

        // What a font says of its sizes in its own units, and what GDI lists for it.
        struct listed_numbers
        {
            const char* name{};

            int units_per_em{};
            int average_width{};
            int windows_ascent{};
            int windows_descent{};
            int ascender{};
            int descender{};
            int line_gap{};
            int left{};
            int right{};

            std::array<int, 2> log_font{};
            std::array<int, 7> text_metrics{};
        };

        font_fixture::bytes make_font_with(const listed_numbers& numbers)
        {
            auto font = font_fixture::make_font();

            store_words(font, "head", 18, {numbers.units_per_em});
            store_words(font, "head", 36, {numbers.left});
            store_words(font, "head", 40, {numbers.right});

            store_words(font, "hhea", 4, {numbers.ascender, numbers.descender, numbers.line_gap});

            store_words(font, "OS/2", 2, {numbers.average_width});
            store_words(font, "OS/2", 74, {numbers.windows_ascent, numbers.windows_descent});

            return font;
        }

        class GdiFontListTest : public GdiFontSystemTest
        {
          protected:
            std::vector<gdi_font_list_entry> list(
                const std::optional<std::u16string>& name = std::nullopt,
                const uint8_t charset = DEFAULT_CHARSET,
                const gdi_font_list_kind kind = gdi_font_list_kind::extended_families
            )
            {
                const gdi_font_list_request request{.kind = kind, .name = name, .charset = charset};

                return this->fonts.list(*this->files, this->registry, this->system_root, request);
            }

            // The only font of a system, as it is listed.
            gdi_font_list_entry list_single(const font_fixture::bytes& font)
            {
                this->fonts.clear();
                this->store("single.ttf", font);

                const auto entries = this->list();
                EXPECT_EQ(entries.size(), 1u);

                return entries.empty() ? gdi_font_list_entry{} : entries.front();
            }

            // Every entry as "family / full name / script and character set".
            template <typename... Arguments>
            lines describe(const Arguments&... arguments)
            {
                lines result{};

                for (const auto& [type, font, metrics] : this->list(arguments...))
                {
                    result.push_back(
                        text_of(font.elfLogFont.lfFaceName) + " / " + text_of(font.elfFullName) + " / "
                        + text_of(font.elfScript) + " " + std::to_string(font.elfLogFont.lfCharSet)
                    );

                    EXPECT_EQ(font.elfLogFont.lfCharSet, metrics.ntmTm.tmCharSet);
                }

                return result;
            }

            template <typename... Arguments>
            lines scripts(const Arguments&... arguments)
            {
                lines result{};

                for (const auto& [type, font, metrics] : this->list(arguments...))
                {
                    result.push_back(text_of(font.elfScript) + " " + std::to_string(font.elfLogFont.lfCharSet));
                }

                return result;
            }

            // The families in their order, however many scripts each has.
            lines families()
            {
                lines result{};

                for (const auto& entry : this->list())
                {
                    auto family = text_of(entry.font.elfLogFont.lfFaceName);

                    if (result.empty() || result.back() != family || text_of(entry.font.elfScript) == "Western")
                    {
                        result.push_back(std::move(family));
                    }
                }

                return result;
            }

            template <size_t Length>
            static std::string text_of(const char16_t (&text)[Length])
            {
                return u16_to_u8(utils::string::to_string_view(std::span<const char16_t>{text}));
            }
        };
    }

    TEST_F(GdiFontListTest, FontsComeInTheOrderInWhichTheRegistryNamesThem)
    {
        this->store("marlett.ttf", font_fixture::make_font(font_traits{.family = u"Marlett"}));
        this->store("first.ttf", font_fixture::make_font(font_traits{.family = u"First"}));
        this->store("second.ttf", font_fixture::make_font(font_traits{.family = u"Second"}));
        this->store("unnamed.ttf", font_fixture::make_font(font_traits{.family = u"Unnamed"}));

        this->set_registry({.fonts = {{"Second (TrueType)", u"second.ttf"}, {"First (TrueType)", u"first.ttf"}}});

        EXPECT_EQ(this->families(), (lines{"Marlett", "Second", "First", "Unnamed"}));
    }

    TEST_F(GdiFontListTest, TheRegistryNamesAFileWithOrWithoutItsFolder)
    {
        this->store("inside.ttf", font_fixture::make_font(font_traits{.family = u"Inside"}));
        this->store("spelled.ttf", font_fixture::make_font(font_traits{.family = u"Spelled Out"}));
        this->store_for_program("outside.ttf", font_fixture::make_font(font_traits{.family = u"Outside"}));

        this->set_registry({
            .fonts = {
                {"Outside", uR"(C:\program\outside.ttf)"},
                {"Spelled Out", uR"(%SystemRoot%\Fonts\spelled.ttf)"},
                {"Inside", u"inside.ttf"},
            },
        });

        EXPECT_EQ(this->families(), (lines{"Outside", "Spelled Out", "Inside"}));
    }

    TEST_F(GdiFontListTest, ASystemCanHaveMoreFontsThanAProgramCanAdd)
    {
        constexpr size_t count = 200;

        std::vector<font_traits> installed{};
        lines expected{};

        for (size_t i = 0; i < count; ++i)
        {
            const auto family = "Family " + std::to_string(i);

            installed.push_back({.family = u8_to_u16(family)});
            expected.push_back(family);
        }

        this->install(installed);

        EXPECT_EQ(this->families(), expected);
        EXPECT_EQ(this->select(request(u"Family 199"))->face_name, u"Family 199");
    }

    TEST_F(GdiFontListTest, AFileThatIsNoFontIsLeftOut)
    {
        this->store("fixture.ttf", font_fixture::make_font());
        this->store("broken.ttf", font_fixture::bytes(32));

        this->set_registry({
            .fonts = {{"Broken", u"broken.ttf"}, {"Missing", u"missing.ttf"}, {"Fixture", u"fixture.ttf"}},
        });

        EXPECT_EQ(this->families(), (lines{"Sogen Fixture"}));
    }

    // The orders in which Windows 11 lists the Regular, the Bold, the Italic and the bold italic (X) of a family, for
    // the order in which it has loaded them.
    TEST_F(GdiFontListTest, ARegularStyleComesBeforeTheOthers)
    {
        const std::map<char, font_traits> styles{
            {'R', {.style = u"R"}},
            {'B', {.style = u"B", .weight = 700, .is_bold = true}},
            {'I', {.style = u"I", .is_italic = true}},
            {'X', {.style = u"X", .weight = 700, .is_bold = true, .is_italic = true}},
        };

        const std::map<std::string, lines> orders{
            {"RBIX", {"R", "B", "I", "X"}},
            {"BIRX", {"R", "B", "I", "X"}},
            {"XBIR", {"R", "X", "B", "I"}},
            {"IXRB", {"R", "I", "X", "B"}},
        };

        const auto list_styles = [&](const std::optional<std::u16string>& name) {
            lines result{};

            for (const auto& entry : this->list(name))
            {
                result.push_back(text_of(entry.font.elfStyle));
            }

            return result;
        };

        for (const auto& [loaded, listed] : orders)
        {
            std::vector<font_traits> installed{};

            for (const auto style : loaded)
            {
                installed.push_back(styles.at(style));
            }

            this->install(installed);

            EXPECT_EQ(list_styles(u"Sogen Fixture"), listed) << loaded;
            EXPECT_EQ(list_styles(std::nullopt), lines{"R"}) << loaded;
        }
    }

    TEST_F(GdiFontListTest, AFontIsListedForEveryCharacterSetOfItsTables)
    {
        constexpr uint32_t every_code_page = 0x803F01FF;

        this->install({{.code_pages = {{every_code_page, 0}}}});

        const lines expected{
            "Western 0",
            "Japanese 128",
            "Hangul 129",
            "Hangul(Johab) 130",
            "CHINESE_GB2312 134",
            "CHINESE_BIG5 136",
            "Hebrew 177",
            "Arabic 178",
            "Greek 161",
            "Turkish 162",
            "Baltic 186",
            "Central European 238",
            "Cyrillic 204",
            "Thai 222",
            "Vietnamese 163",
            "Symbol 2",
        };

        EXPECT_EQ(this->scripts(u"Sogen Fixture"), expected);
    }

    TEST_F(GdiFontListTest, AFontWithoutAWindowsCodePageIsListedOnce)
    {
        for (const auto code_pages : {uint32_t{0}, macintosh, oem})
        {
            this->install({{.code_pages = {{code_pages, 0}}}});

            EXPECT_EQ(this->scripts(), lines{"Other 1"}) << code_pages;
            EXPECT_EQ(this->scripts(std::nullopt, uint8_t{ANSI_CHARSET}), lines{}) << code_pages;
        }
    }

    // A font whose OS/2 table is of the first version does not name its code pages.
    TEST_F(GdiFontListTest, AnOldFontHasTheCharacterSetsOfItsLetters)
    {
        const std::vector<std::pair<uint16_t, lines>> letters{
            {u'A', {"Western 0"}},
            {u'\x2206', {"Western 0", "Mac 77"}},
            {u'\x03A9', {"Western 0", "Greek 161"}},
            {u'\x03CB', {"Western 0", "Greek 161"}},
            {u'\x0130', {"Western 0", "Turkish 162"}},
            {u'\x05D0', {"Western 0", "Hebrew 177"}},
            {u'\x042F', {"Western 0", "Cyrillic 204"}},
            {u'\x0451', {"Western 0", "Cyrillic 204"}},
            {u'\x010C', {"Western 0", "Central European 238"}},
            {u'\x0148', {"Western 0", "Central European 238"}},
            {u'\x0173', {"Western 0", "Baltic 186"}},
            {u'\x0410', {"Western 0"}},
            {u'\x3042', {"Western 0"}},
        };

        for (const auto& [letter, expected] : letters)
        {
            this->install({{.characters = {letter}}});
            EXPECT_EQ(this->scripts(), expected) << letter;
        }

        this->install({{.characters = {0x010C, 0x0130, 0x0173, 0x03A9, 0x042F, 0x05D0, 0x2206}}});

        const lines all{
            "Western 0",
            "Mac 77",
            "Greek 161",
            "Turkish 162",
            "Hebrew 177",
            "Cyrillic 204",
            "Central European 238",
            "Baltic 186",
        };

        EXPECT_EQ(this->scripts(), all);
    }

    TEST_F(GdiFontListTest, AFontOfSymbolsHasTheirCharacterSetUnlessItNamesCodePages)
    {
        this->install({symbol_font});
        EXPECT_EQ(this->scripts(), lines{"Symbol 2"});

        auto newer_font = symbol_font;
        newer_font.code_pages = {{western, 0}};

        this->install({newer_font});
        EXPECT_EQ(this->scripts(), lines{"Western 0"});

        newer_font.code_pages = {{symbols, 0}};

        this->install({newer_font});
        EXPECT_EQ(this->scripts(), lines{"Symbol 2"});
    }

    TEST_F(GdiFontListTest, ACharacterSetThatIsAskedForIsTheOnlyOneListed)
    {
        this->install({{.code_pages = {{western | greek, 0}}}});

        EXPECT_EQ(this->scripts(std::nullopt, uint8_t{GREEK_CHARSET}), lines{"Greek 161"});
        EXPECT_EQ(this->scripts(u"Sogen Fixture", uint8_t{ANSI_CHARSET}), lines{"Western 0"});
        EXPECT_EQ(this->scripts(u"Sogen Fixture", uint8_t{TURKISH_CHARSET}), lines{});
        EXPECT_EQ(this->scripts(u"Sogen Fixture", uint8_t{OEM_CHARSET}), lines{});
    }

    // Windows lists the character set of the console only if it is asked for.
    TEST_F(GdiFontListTest, AFontForTheConsoleIsListedWhenItsCharacterSetIsAskedFor)
    {
        const lines western_only{"Western 0"};
        const lines console{"OEM/DOS 255"};

        this->install({{.code_pages = {{western, 1}}}});
        EXPECT_EQ(this->scripts(), western_only);
        EXPECT_EQ(this->scripts(std::nullopt, uint8_t{OEM_CHARSET}), console);

        this->install({font_traits{}});
        EXPECT_EQ(this->scripts(), western_only);
        EXPECT_EQ(this->scripts(std::nullopt, uint8_t{OEM_CHARSET}), console);
    }

    TEST_F(GdiFontListTest, ALinkedFontLendsItsCharacterSets)
    {
        const std::vector<font_traits> installed{
            {.family = u"Borrower", .code_pages = {{western, 0}}},
            {.family = u"Lender", .code_pages = {{western | japanese, 0}}},
        };

        const lines borrowed{"Borrower / Borrower / Japanese 128"};

        this->install(installed);
        EXPECT_EQ(this->describe(u"Borrower", uint8_t{SHIFTJIS_CHARSET}), lines{});

        // The second name is a file, the third one a file with a family and with factors for its size.
        for (const std::u16string_view link :
             {u"FONT1.TTF,Lender\0"sv, u"font1.ttf\0"sv, u"FONT1.TTF,Lender,128,96\0"sv})
        {
            this->install(installed, {.links = {{"Borrower", std::u16string{link}}}});

            EXPECT_EQ(this->describe(u"Borrower", uint8_t{SHIFTJIS_CHARSET}), borrowed) << u16_to_u8(link);
            EXPECT_EQ(this->describe(u"Borrower"), lines{"Borrower / Borrower / Western 0"}) << u16_to_u8(link);
        }
    }

    TEST_F(GdiFontListTest, AFontForEastAsiaIsListedAgainWithItsLettersOnTheirSide)
    {
        this->install({
            {.family = u"East", .full_name = u"East Whole", .code_pages = {{western | japanese, 0}}},
            {.family = u"West", .code_pages = {{western, 0}}},
        });

        EXPECT_EQ(this->families(), (lines{"East", "@East", "West"}));

        const lines upright{"East / East Whole / Western 0", "East / East Whole / Japanese 128"};
        const lines on_their_side{"@East / @East Whole / Western 0", "@East / @East Whole / Japanese 128"};

        EXPECT_EQ(this->describe(u"East"), upright);
        EXPECT_EQ(this->describe(u"@East"), on_their_side);
        EXPECT_EQ(this->describe(u"@West"), lines{});
    }

    TEST_F(GdiFontListTest, FiveCharacterSetsAreThoseOfEastAsia)
    {
        constexpr std::array<uint32_t, 5> east_asian_bits{17, 18, 19, 20, 21};

        for (uint32_t bit = 0; bit < 32; ++bit)
        {
            this->install({{.code_pages = {{uint32_t{1} << bit, 0}}}});

            const auto is_east_asian = std::ranges::find(east_asian_bits, bit) != east_asian_bits.end();
            EXPECT_EQ(this->list(u"@Sogen Fixture").empty(), !is_east_asian) << bit;
        }
    }

    TEST_F(GdiFontListTest, AFamilyIsFoundInEveryLanguageAndListedInEnglish)
    {
        const auto names = font_fixture::make_names({
            {.kind = 1, .text = u"\x4E2D\x6587", .language = 0x804},
            {.kind = 1, .text = u"Middle"},
            {.kind = 2, .text = u"Regular"},
            {.kind = 4, .text = u"\x4E2D\x6587\x5B57", .language = 0x804},
            {.kind = 4, .text = u"Middle Whole"},
        });

        this->install({{.tables = {{"name", names}}}});

        const lines expected{"Middle / Middle Whole / Western 0"};

        EXPECT_EQ(this->describe(), expected);
        EXPECT_EQ(this->describe(u"middle"), expected);
        EXPECT_EQ(this->describe(u"\x4E2D\x6587"), expected);
        EXPECT_EQ(this->describe(u"\x4E2D\x6587\x5B57"), expected);
        EXPECT_EQ(this->describe(u"Middl"), lines{});
        EXPECT_EQ(this->describe(u""), lines{});
    }

    TEST_F(GdiFontListTest, WithoutAnEnglishNameTheFirstOneIsListed)
    {
        const auto names = font_fixture::make_names({
            {.kind = 1, .text = u"Erste", .language = 0x407},
            {.kind = 1, .text = u"Premier", .language = 0x40C},
            {.kind = 4, .text = u"Ganzer", .language = 0x407},
        });

        this->install({{.tables = {{"name", names}}}});

        EXPECT_EQ(this->describe(u"premier"), lines{"Erste / Ganzer / Western 0"});
    }

    // Candara Light has the family "Candara" for the Macintosh. On Windows it is no style of Candara.
    TEST_F(GdiFontListTest, OnlyTheNamesForWindowsCount)
    {
        constexpr uint16_t unicode_platform = 0;

        const font_fixture::font_name foreign{.kind = 1, .text = u"Elsewhere", .platform = unicode_platform};

        const auto names = font_fixture::make_names({
            foreign,
            {.kind = 1, .text = u"Here"},
            {.kind = 4, .text = u"Here"},
        });

        this->install({{.tables = {{"name", names}}}, {.tables = {{"name", font_fixture::make_names({foreign})}}}});

        EXPECT_EQ(this->describe(), lines{"Here / Here / Western 0"});
        EXPECT_EQ(this->describe(u"Elsewhere"), lines{});
    }

    TEST_F(GdiFontListTest, AFamilyNameIsCutToWhatALogFontHolds)
    {
        const std::u16string family = u"A Family Whose Name Is Longer Than That";
        this->install({{.family = family}});

        const lines expected{"A Family Whose Name Is Longer T / A Family Whose Name Is Longer Than That / Western 0"};

        EXPECT_EQ(this->describe(), expected);
        EXPECT_EQ(this->describe(family), expected);
        EXPECT_EQ(this->describe(family.substr(0, 31)), expected);
        EXPECT_EQ(this->describe(family.substr(0, 30)), lines{});
    }

    TEST_F(GdiFontListTest, AFullNameLeadsToASingleFont)
    {
        this->install({{}, {.style = u"Bold", .weight = 700, .is_bold = true}});

        const std::string regular = "Sogen Fixture / Sogen Fixture / Western 0";
        const std::string bold = "Sogen Fixture / Sogen Fixture Bold / Western 0";

        EXPECT_EQ(this->describe(u"Sogen Fixture"), (lines{regular, bold}));
        EXPECT_EQ(this->describe(u"sogen fixture bold"), lines{bold});
    }

    TEST_F(GdiFontListTest, ASubstituteListsTheFontItStandsForUnderItsOwnName)
    {
        this->install(
            {
                {.family = u"Real", .code_pages = {{western | turkish, 0}}},
                {.family = u"Taken", .code_pages = {{western, 0}}},
            },
            {
                .substitutes = {
                    {"Other", u"Real"},
                    {"Real TUR,162", u"Real,162"},
                    {"Taken", u"Real"},
                    {"Lost", u"Nowhere"},
                },
            }
        );

        EXPECT_EQ(this->describe(u"OTHER"), (lines{"OTHER / Real / Western 0", "OTHER / Real / Turkish 162"}));

        EXPECT_EQ(this->describe(u"Real TUR"), (lines{"Real TUR / Real / Western 0", "Real TUR / Real / Turkish 162"}));

        EXPECT_EQ(this->describe(u"Other", uint8_t{TURKISH_CHARSET}), lines{"Other / Real / Turkish 162"});
        EXPECT_EQ(this->describe(u"Taken"), lines{"Taken / Taken / Western 0"});
        EXPECT_EQ(this->describe(u"Lost"), lines{});
    }

    TEST_F(GdiFontListTest, SubstitutesThatStandForEachOtherLeadNowhere)
    {
        this->install({font_traits{}}, {.substitutes = {{"One", u"Two"}, {"Two", u"One"}}});

        EXPECT_EQ(this->describe(u"One"), lines{});
        EXPECT_TRUE(this->select(request(u"One")));
    }

    // EnumFonts and EnumFontFamilies, which are older than the character sets, list the substitutes that name one.
    TEST_F(GdiFontListTest, OlderProgramsAreShownASubstituteForEveryCharacterSet)
    {
        const font_registry contents{
            .substitutes = {
                {"Courier New CE,238", u"Courier New,238"},
                {"Helvetica", u"Courier New"},
                {"Courier New Greek,161", u"Courier New,161"},
                {"Arial Greek,161", u"Arial,161"},
            },
        };

        this->install({{.family = u"Courier New", .code_pages = {{western | central_european | greek, 0}}}}, contents);

        const lines all{
            "Courier New / Courier New /  0",
            "Courier New CE / Courier New / Central European 238",
            "Courier New Greek / Courier New / Greek 161",
        };

        const lines under_a_substitute{
            "Helvetica / Courier New /  0",
            "Helvetica / Courier New / Central European 238",
            "Helvetica / Courier New / Greek 161",
        };

        const lines under_one_with_a_character_set{
            "Courier New Greek / Courier New / Greek 161",
            "Courier New Greek / Courier New / Central European 238",
            "Courier New Greek / Courier New / Greek 161",
        };

        for (const auto kind : {gdi_font_list_kind::fonts, gdi_font_list_kind::families})
        {
            constexpr uint8_t charset = DEFAULT_CHARSET;

            EXPECT_EQ(this->describe(std::nullopt, charset, kind), all);
            EXPECT_EQ(this->describe(u"Courier New", charset, kind), all);
            EXPECT_EQ(this->describe(u"Helvetica", charset, kind), under_a_substitute);
            EXPECT_EQ(this->describe(u"Courier New Greek", charset, kind), under_one_with_a_character_set);
        }
    }

    // The numbers are those of the fonts of Windows 11 with these names, and what it lists for them.
    TEST_F(GdiFontListTest, AFontIsMeasuredAtASizeOfTwentyFourPoints)
    {
        const std::array measured_fonts{
            listed_numbers{
                .name = "Consolas",
                .units_per_em = 2048,
                .average_width = 1126,
                .windows_ascent = 1884,
                .windows_descent = 514,
                .ascender = 1521,
                .descender = -527,
                .line_gap = 350,
                .left = -885,
                .right = 1387,
                .log_font = {37, 18},
                .text_metrics = {37, 29, 8, 5, 0, 17, 35},
            },
            listed_numbers{
                .name = "Arial",
                .units_per_em = 2048,
                .average_width = 904,
                .windows_ascent = 1854,
                .windows_descent = 434,
                .ascender = 1854,
                .descender = -434,
                .line_gap = 67,
                .left = -1361,
                .right = 4096,
                .log_font = {36, 14},
                .text_metrics = {36, 29, 7, 4, 1, 14, 86},
            },
            listed_numbers{
                .name = "Comic Sans MS",
                .units_per_em = 2048,
                .average_width = 959,
                .windows_ascent = 2257,
                .windows_descent = 597,
                .ascender = 2257,
                .descender = -597,
                .line_gap = 0,
                .left = -692,
                .right = 5872,
                .log_font = {45, 15},
                .text_metrics = {45, 36, 9, 13, 0, 15, 103},
            },
            listed_numbers{
                .name = "Gabriola",
                .units_per_em = 4096,
                .average_width = 2017,
                .windows_ascent = 4880,
                .windows_descent = 2660,
                .ascender = 2800,
                .descender = -1296,
                .line_gap = 2867,
                .left = -6863,
                .right = 11546,
                .log_font = {59, 16},
                .text_metrics = {59, 38, 21, 27, 0, 16, 144},
            },
            listed_numbers{
                .name = "MS Gothic",
                .units_per_em = 256,
                .average_width = 128,
                .windows_ascent = 220,
                .windows_descent = 36,
                .ascender = 220,
                .descender = -36,
                .line_gap = 0,
                .left = -250,
                .right = 255,
                .log_font = {32, 16},
                .text_metrics = {32, 28, 4, 0, 0, 16, 63},
            },
        };

        for (const auto& numbers : measured_fonts)
        {
            SCOPED_TRACE(numbers.name);

            const auto entry = this->list_single(make_font_with(numbers));
            const auto& log_font = entry.font.elfLogFont;
            const auto& text = entry.metrics.ntmTm;

            EXPECT_EQ((std::array<int, 2>{log_font.lfHeight, log_font.lfWidth}), numbers.log_font);

            const std::array<int, 7> text_metrics{
                text.tmHeight,
                text.tmAscent,
                text.tmDescent,
                text.tmInternalLeading,
                text.tmExternalLeading,
                text.tmAveCharWidth,
                text.tmMaxCharWidth,
            };

            EXPECT_EQ(text_metrics, numbers.text_metrics);

            EXPECT_EQ(static_cast<int>(text.ntmSizeEM), numbers.units_per_em);
            EXPECT_EQ(static_cast<int>(text.ntmCellHeight), numbers.windows_ascent + numbers.windows_descent);
            EXPECT_EQ(static_cast<int>(text.ntmAvgWidth), numbers.average_width);
        }
    }

    TEST_F(GdiFontListTest, AnEntrySaysWhatWindowsSaysOfAFontWithOutlines)
    {
        auto font = font_fixture::make_font(
            font_traits{
                .style = u"Bold Italic",
                .weight = 700,
                .is_bold = true,
                .is_italic = true,
                .is_monospaced = true,
                .code_pages = {{western, 5}},
            }
        );

        store_words(font, "OS/2", 32, {0x020B});
        store_words(font, "OS/2", 42, {0, 1, 0, 2, 0, 3, 0, 4});

        const auto entry = this->list_single(font);
        const auto& log_font = entry.font.elfLogFont;
        const auto& text = entry.metrics.ntmTm;

        EXPECT_EQ(entry.type, static_cast<uint32_t>(TRUETYPE_FONTTYPE));
        EXPECT_EQ(text_of(entry.font.elfStyle), "Bold Italic");

        EXPECT_EQ(log_font.lfWeight, 700);
        EXPECT_EQ(log_font.lfItalic, 0xFF);
        EXPECT_EQ(log_font.lfOutPrecision, 3);
        EXPECT_EQ(log_font.lfClipPrecision, 2);
        EXPECT_EQ(log_font.lfQuality, 1);
        EXPECT_EQ(log_font.lfPitchAndFamily, 0x31);

        EXPECT_EQ(text.tmWeight, 700);
        EXPECT_EQ(text.tmItalic, 0xFF);
        EXPECT_EQ(text.tmPitchAndFamily, 0x36);
        EXPECT_EQ(text.tmDigitizedAspectX, 96);
        EXPECT_EQ(text.tmDigitizedAspectY, 96);
        EXPECT_EQ(text.tmFirstChar, u'A');
        EXPECT_EQ(text.tmLastChar, u'A');

        EXPECT_TRUE(std::ranges::equal(entry.metrics.fsUsb, std::array<DWORD, 4>{1, 2, 3, 4}));
        EXPECT_TRUE(std::ranges::equal(entry.metrics.fsCsb, std::array<DWORD, 2>{western, 5}));
    }

    TEST_F(GdiFontListTest, AWeightIsTheOneThatTheFontNames)
    {
        // A weight in the file, and what Windows 11 lists for it.
        const std::map<int, LONG> weights{{0, 0}, {1, 100}, {9, 900}, {10, 10}, {99, 99}, {1200, 1200}};

        for (const auto& [weight, listed] : weights)
        {
            const auto entry = this->list_single(font_fixture::make_font(font_traits{.weight = weight}));

            EXPECT_EQ(entry.font.elfLogFont.lfWeight, listed) << weight;
            EXPECT_EQ(entry.metrics.ntmTm.tmWeight, listed) << weight;
        }
    }

    TEST_F(GdiFontListTest, AFontOfSymbolsHasTheCharactersThatWindowsGivesAllOfThem)
    {
        const auto text = this->list_single(font_fixture::make_font(symbol_font)).metrics.ntmTm;

        EXPECT_EQ(text.tmFirstChar, 0);
        EXPECT_EQ(text.tmLastChar, 0xF0FF);
        EXPECT_EQ(text.tmDefaultChar, 0x1F);
        EXPECT_EQ(text.tmBreakChar, 0x20);
    }

    TEST_F(GdiFontListTest, AFontWithPostScriptOutlinesGoesByItsPostScriptName)
    {
        constexpr uint32_t code_pages = 0x19F;

        this->install({{.code_pages = {{code_pages, 0}}, .tables = {{"CFF ", font_fixture::bytes(4)}}}});

        // The order is that of the code pages, unlike for the other fonts.
        const lines expected{
            "Western 0",
            "Central European 238",
            "Cyrillic 204",
            "Greek 161",
            "Turkish 162",
            "Baltic 186",
            "Vietnamese 163",
        };

        EXPECT_EQ(this->scripts(u"SogenFixture"), expected);

        const auto entry = this->list().front();
        EXPECT_EQ(entry.type, static_cast<uint32_t>(DEVICE_FONTTYPE));
        EXPECT_EQ(text_of(entry.font.elfFullName), "SogenFixture");
        EXPECT_EQ(entry.metrics.ntmTm.ntmFlags, static_cast<DWORD>(NTM_PS_OPENTYPE | NTM_REGULAR));
        EXPECT_EQ(entry.metrics.ntmTm.tmDefaultChar, 0);
    }

    TEST_F(GdiFontListTest, TheFlagsNameTheStyleAndTheSignature)
    {
        const auto flags_of = [&](const font_fixture::bytes& font) {
            return this->list_single(font).metrics.ntmTm.ntmFlags;
        };

        constexpr DWORD signed_font = NTM_TT_OPENTYPE | NTM_DSIG;

        const font_traits bold_italic{.style = u"Bold Italic", .is_bold = true, .is_italic = true};
        const font_traits with_signature{.tables = {{"DSIG", font_fixture::bytes(8)}}};

        EXPECT_EQ(flags_of(font_fixture::make_font()), DWORD{NTM_REGULAR});
        EXPECT_EQ(flags_of(font_fixture::make_font(bold_italic)), DWORD{NTM_BOLD | NTM_ITALIC});
        EXPECT_EQ(flags_of(font_fixture::make_font(with_signature)), DWORD{NTM_REGULAR | signed_font});

        const auto font = font_fixture::make_font();

        EXPECT_EQ(flags_of(font_fixture::make_collection({font})), DWORD{NTM_REGULAR});
        EXPECT_EQ(flags_of(font_fixture::make_collection({font}, true)), DWORD{NTM_REGULAR | signed_font});
    }

    TEST_F(GdiFontListTest, AFlagTellsThatNoLetterLeavesItsCell)
    {
        constexpr int width_of_a_letter = 512;

        struct extent
        {
            bool is_monospaced{};
            int left{};
            int right{};
            bool stays_inside{};
        };

        for (const auto& [is_monospaced, left, right, stays_inside] : {
                 extent{true, 0, width_of_a_letter, true},
                 extent{true, 0, width_of_a_letter + 1, false},
                 extent{true, -1, width_of_a_letter, false},
                 extent{false, 0, width_of_a_letter, false},
             })
        {
            auto font = font_fixture::make_font(font_traits{.is_monospaced = is_monospaced});
            store_words(font, "head", 36, {left});
            store_words(font, "head", 40, {right});

            const auto flags = this->list_single(font).metrics.ntmTm.ntmFlags;

            EXPECT_EQ((flags & NTM_NONNEGATIVE_AC) != 0, stays_inside)
                << is_monospaced << ", " << left << " to " << right;
        }
    }

    // Those that only the program may see come last.
    TEST_F(GdiFontListTest, TheFontsThatAProgramAddsFollowThoseOfTheSystem)
    {
        constexpr uint32_t for_everyone = 0;

        const auto store_font = [&](const std::string& name, const std::u16string& family) {
            return this->store_for_program(name, font_fixture::make_font(font_traits{.family = family}));
        };

        this->install({{.family = u"Installed"}});

        const auto twin = store_font("twin.ttf", u"Installed");
        const auto added = store_font("added.ttf", u"Added");
        const auto shared = store_font("shared.ttf", u"Shared");

        EXPECT_EQ(this->families(), lines{"Installed"});

        EXPECT_EQ(this->fonts.add_font_file(*this->files, added, FR_PRIVATE), 1u);
        EXPECT_EQ(this->fonts.add_font_file(*this->files, twin, FR_PRIVATE), 1u);
        EXPECT_EQ(this->fonts.add_font_file(*this->files, shared, for_everyone), 1u);

        EXPECT_EQ(this->families(), (lines{"Installed", "Shared", "Added", "Installed"}));

        EXPECT_TRUE(this->fonts.remove_font_file(added, FR_PRIVATE));
        EXPECT_TRUE(this->fonts.remove_font_file(twin, FR_PRIVATE));
        EXPECT_TRUE(this->fonts.remove_font_file(shared, for_everyone));

        EXPECT_EQ(this->families(), lines{"Installed"});
    }

    TEST_F(GdiFontListTest, AFontCanBeAddedWithoutBeingListed)
    {
        const auto font = font_fixture::make_font(font_traits{.family = u"Added"});
        const auto path = this->store_for_program("added.ttf", font);

        ASSERT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE | FR_NOT_ENUM), 1u);
        EXPECT_EQ(this->families(), lines{});
        EXPECT_EQ(this->select(request(u"Added"))->face_name, u"Added");

        // It has to be removed with the flags with which it was added.
        EXPECT_FALSE(this->fonts.remove_font_file(path, FR_PRIVATE));
        EXPECT_TRUE(this->fonts.remove_font_file(path, FR_PRIVATE | FR_NOT_ENUM));
        EXPECT_FALSE(this->select(request(u"Added")));

        uint32_t count{};
        ASSERT_NE(this->fonts.add_memory_font(font, count), 0u);
        EXPECT_EQ(this->families(), lines{});
        EXPECT_EQ(this->select(request(u"Added"))->face_name, u"Added");
    }
}
