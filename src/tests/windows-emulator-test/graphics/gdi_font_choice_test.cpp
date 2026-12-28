#include "../std_include.hpp"
#include "../gdi_font_system_test_utils.hpp"

#include <sstream>

namespace sogen::test
{
    using font_fixture::character_encoding;
    using font_fixture::font_traits;

    namespace
    {
        using code_pages = std::optional<std::array<uint32_t, 2>>;

        constexpr uint32_t western = 1u << 0;
        constexpr uint32_t greek = 1u << 3;
        constexpr uint32_t turkish = 1u << 4;
        constexpr uint32_t hebrew = 1u << 5;
        constexpr uint32_t japanese = 1u << 17;

        const font_traits arial{.family = u"Arial", .code_pages = {{western | greek | turkish | hebrew, 0}}};

        // A family of which Windows 11 has been asked for every weight up to 1000. A font is named by its weight, with
        // a b if its flags call it bold and an i if it is italic. "612:700b" says that the font 700b is taken from the
        // weight 612 on.
        struct measured_family
        {
            std::string_view fonts{};
            std::string_view upright{};
            std::string_view italic{};
        };

        constexpr std::array measured_families{
            measured_family{
                .fonts = "400 700b",
                .upright = "0:400 612:700b",
                .italic = "0:400 612:700b",
            },
            measured_family{
                .fonts = "700b 400",
                .upright = "0:400 550:700b 551:400 609:700b",
                .italic = "0:400 550:700b 551:400 609:700b",
            },
            measured_family{
                .fonts = "400 500",
                .upright = "0:400 451:500 551:400 651:500",
                .italic = "0:400 451:500 551:400 651:500",
            },
            measured_family{
                .fonts = "100 600",
                .upright = "0:600 1:100 411:600",
                .italic = "0:600 1:100 411:600",
            },
            measured_family{
                .fonts = "300 900",
                .upright = "0:300 662:900",
                .italic = "0:300 662:900",
            },
            measured_family{
                .fonts = "600 900b",
                .upright = "0:600 812:900b",
                .italic = "0:600 812:900b",
            },
            measured_family{
                .fonts = "400b 700",
                .upright = "0:400b 551:700",
                .italic = "0:400b 551:700",
            },
            measured_family{
                .fonts = "300 500i",
                .upright = "0:300 409:500i 451:300 469:500i",
                .italic = "0:500i 1:300 399:500i 451:300 459:500i",
            },
            measured_family{
                .fonts = "300i 400",
                .upright = "0:400 1:300i 344:400 451:300i 551:400",
                .italic = "0:400 1:300i 353:400 451:300i 551:400",
            },
            measured_family{
                .fonts = "400i 400b",
                .upright = "0:400b 551:400i",
                .italic = "0:400i",
            },
            measured_family{
                .fonts = "400 700b 400i",
                .upright = "0:400 612:700b",
                .italic = "0:400i 612:700b",
            },
            measured_family{
                .fonts = "400 700b 400i 700bi",
                .upright = "0:400 612:700b",
                .italic = "0:400i 612:700bi",
            },
            measured_family{
                .fonts = "700bi 700b 400i 400",
                .upright = "0:400 550:700b 551:400 609:700b",
                .italic = "0:400i 550:700bi 551:400i 609:700bi",
            },
            measured_family{
                .fonts = "300 400 500 600 700b 900",
                .upright = "0:400 1:300 351:400 451:300 462:500 551:400 562:600 651:500 662:700b 751:600 812:900",
                .italic = "0:400 1:300 351:400 451:300 462:500 551:400 562:600 651:500 662:700b 751:600 812:900",
            },
        };

        std::vector<std::string> split_words(const std::string_view text)
        {
            std::istringstream stream{std::string{text}};
            return {std::istream_iterator<std::string>{stream}, std::istream_iterator<std::string>{}};
        }

        font_traits measured_font(const std::string& name)
        {
            return {
                .full_name = u8_to_u16(name),
                .weight = std::stoi(name),
                .is_bold = name.find('b') != std::string::npos,
                .is_italic = name.find('i') != std::string::npos,
            };
        }

        class GdiFontChoiceTest : public GdiFontSystemTest
        {
          protected:
            std::string full_name_of(const EMU_LOGFONTW& font)
            {
                const auto reference = this->resolve(font);
                return reference ? u16_to_u8(this->fonts.names(*reference).face) : "nothing";
            }

            std::string family_of(const EMU_LOGFONTW& font)
            {
                const auto reference = this->resolve(font);
                return reference ? u16_to_u8(this->fonts.family_name(*reference)) : "nothing";
            }

            std::string name_of(const EMU_LOGFONTW& font)
            {
                const auto selection = this->select(font);
                return selection ? u16_to_u8(selection->face_name) : "nothing";
            }

            void expect_switches(const std::string_view switches, const bool is_italic)
            {
                std::map<LONG, std::string> taken_from{};

                for (const auto& word : split_words(switches))
                {
                    const auto separator = word.find(':');
                    taken_from[std::stoi(word.substr(0, separator))] = word.substr(separator + 1);
                }

                auto wanted = request();
                wanted.lfItalic = is_italic ? 1 : 0;

                for (LONG weight = 0; weight <= 1000; ++weight)
                {
                    wanted.lfWeight = weight;

                    const auto& expected = std::prev(taken_from.upper_bound(weight))->second;
                    ASSERT_EQ(this->full_name_of(wanted), expected) << "weight " << weight << ", italic " << is_italic;
                }
            }

            static EMU_LOGFONTW request_for(const std::u16string_view family, const int charset, const int pitch = 0)
            {
                auto result = request(family);
                result.lfCharSet = static_cast<BYTE>(charset);
                result.lfPitchAndFamily = static_cast<BYTE>(pitch);

                return result;
            }
        };
    }

    TEST_F(GdiFontChoiceTest, TheNearestWeightAndSlantIsTakenAsOnWindows)
    {
        for (const auto& [names, upright, italic] : measured_families)
        {
            SCOPED_TRACE(names);

            std::vector<font_traits> installed{};
            std::ranges::transform(split_words(names), std::back_inserter(installed), measured_font);

            this->install(installed);
            this->expect_switches(upright, false);
            this->expect_switches(italic, true);
        }
    }

    TEST_F(GdiFontChoiceTest, OfFontsThatSuitEquallyTheFirstOneIsTaken)
    {
        const auto make = [](const std::u16string& name) {
            return font_fixture::make_font(font_traits{.full_name = name});
        };

        const auto path = this->store_for_program("added.ttf", make(u"from a file"));
        const auto from_memory = make(u"from memory");
        uint32_t count{};

        const auto first_handle = this->fonts.add_memory_font(from_memory, count);
        ASSERT_NE(first_handle, 0u);
        ASSERT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE), 1u);
        EXPECT_EQ(this->full_name_of(request()), "from memory");

        ASSERT_TRUE(this->fonts.remove_memory_font(first_handle));
        ASSERT_NE(this->fonts.add_memory_font(from_memory, count), 0u);
        EXPECT_EQ(this->full_name_of(request()), "from a file");

        // One of the system was there before a program could add any.
        this->install({{.full_name = u"of the system"}});
        ASSERT_NE(this->fonts.add_memory_font(from_memory, count), 0u);
        EXPECT_EQ(this->full_name_of(request()), "of the system");
    }

    TEST_F(GdiFontChoiceTest, TheCharacterSetCountsMoreThanTheName)
    {
        this->install({arial, {.family = u"Western", .code_pages = {{western, 0}}}});

        EXPECT_EQ(this->family_of(request_for(u"Western", DEFAULT_CHARSET)), "Western");
        EXPECT_EQ(this->family_of(request_for(u"Western", ANSI_CHARSET)), "Western");
        EXPECT_EQ(this->family_of(request_for(u"Western", GREEK_CHARSET)), "Arial");
        EXPECT_EQ(this->name_of(request_for(u"Western", GREEK_CHARSET)), "Arial");

        constexpr int unknown_charset = 50;

        EXPECT_EQ(this->family_of(request_for(u"Western", unknown_charset)), "Arial");
    }

    TEST_F(GdiFontChoiceTest, ALinkedFontLendsItsCharacterSets)
    {
        const std::vector<font_traits> installed{
            arial,
            {.family = u"Borrower", .code_pages = {{western, 0}}},
            {.family = u"MS PGothic", .code_pages = {{western | japanese, 0}}},
        };

        const auto wanted = request_for(u"Borrower", SHIFTJIS_CHARSET);

        this->install(installed);
        EXPECT_EQ(this->family_of(wanted), "MS PGothic");

        this->install(installed, {.links = {{"Borrower", u"FONT2.TTF,MS PGothic\0"s}}});
        EXPECT_EQ(this->family_of(wanted), "Borrower");
        EXPECT_EQ(this->select(wanted)->charset, SHIFTJIS_CHARSET);
    }

    // Programs ask for Symbol and for MS Shell Dlg with any character set.
    TEST_F(GdiFontChoiceTest, TwoNamesAreGoodForEveryCharacterSet)
    {
        const font_traits symbol{
            .family = u"Symbol",
            .characters = {0xF041},
            .encoding = character_encoding::symbols,
        };

        auto wingdings = symbol;
        wingdings.family = u"Wingdings";

        this->install(
            {arial, symbol, wingdings, {.family = u"Dialog", .code_pages = {{western, 0}}}},
            {.substitutes = {{"MS Shell Dlg", u"Dialog"}, {"Other Dlg", u"Dialog"}}}
        );

        for (const auto charset : {DEFAULT_CHARSET, ANSI_CHARSET, SYMBOL_CHARSET, GREEK_CHARSET})
        {
            EXPECT_EQ(this->family_of(request_for(u"Symbol", charset)), "Symbol") << charset;
            EXPECT_EQ(this->family_of(request_for(u"MS Shell Dlg", charset)), "Dialog") << charset;
        }

        EXPECT_EQ(this->family_of(request_for(u"Wingdings", ANSI_CHARSET)), "Arial");
        EXPECT_EQ(this->family_of(request_for(u"Other Dlg", GREEK_CHARSET)), "Arial");
        EXPECT_EQ(this->family_of(request_for(u"Dialog", SYMBOL_CHARSET)), "Wingdings");
    }

    TEST_F(GdiFontChoiceTest, WithoutTheNameThePitchAndTheFamilyLeadToAReplacement)
    {
        const font_traits typewriter{
            .family = u"Courier New",
            .is_monospaced = true,
            .code_pages = arial.code_pages,
        };

        const font_traits signs{.characters = {0xF041}, .encoding = character_encoding::symbols};

        auto consolas = typewriter;
        auto times = arial;
        auto symbol = signs;
        auto wingdings = signs;

        consolas.family = u"Consolas";
        times.family = u"Times New Roman";
        symbol.family = u"Symbol";
        wingdings.family = u"Wingdings";

        this->install({wingdings, symbol, consolas, times, typewriter, arial});

        struct replacement
        {
            int charset{};
            int pitch_and_family{};
            const char* family{};
        };

        // What Windows 11 takes.
        const std::vector<replacement> replacements{
            {ANSI_CHARSET, DEFAULT_PITCH, "Arial"},
            {ANSI_CHARSET, FIXED_PITCH, "Courier New"},
            {ANSI_CHARSET, FF_ROMAN | VARIABLE_PITCH, "Times New Roman"},
            {ANSI_CHARSET, FF_ROMAN | FIXED_PITCH, "Consolas"},
            {ANSI_CHARSET, FF_SWISS | VARIABLE_PITCH, "Arial"},
            {ANSI_CHARSET, FF_MODERN, "Courier New"},
            {ANSI_CHARSET, FF_MODERN | VARIABLE_PITCH, "Arial"},

            {DEFAULT_CHARSET, DEFAULT_PITCH, "Arial"},
            {DEFAULT_CHARSET, FIXED_PITCH, "Courier New"},
            {DEFAULT_CHARSET, FF_ROMAN, "Times New Roman"},

            {GREEK_CHARSET, DEFAULT_PITCH, "Arial"},
            {GREEK_CHARSET, FIXED_PITCH, "Consolas"},
            {GREEK_CHARSET, FF_ROMAN, "Times New Roman"},
            {GREEK_CHARSET, FF_MODERN | FIXED_PITCH, "Courier New"},
            {GREEK_CHARSET, FF_MODERN | VARIABLE_PITCH, "Courier New"},

            {HEBREW_CHARSET, FIXED_PITCH, "Courier New"},

            {SYMBOL_CHARSET, DEFAULT_PITCH, "Wingdings"},
            {SYMBOL_CHARSET, FIXED_PITCH, "Symbol"},
            {SYMBOL_CHARSET, FF_ROMAN, "Symbol"},
            {SYMBOL_CHARSET, FF_MODERN | FIXED_PITCH, "Wingdings"},
        };

        for (const auto& [charset, pitch_and_family, family] : replacements)
        {
            const auto wanted = request_for(u"Nothing Like It", charset, pitch_and_family);

            EXPECT_EQ(this->family_of(wanted), family) << charset << ", " << pitch_and_family;
            EXPECT_EQ(this->name_of(wanted), family) << charset << ", " << pitch_and_family;
        }
    }

    // Every Windows has these fonts, made of pixels or of single lines. Here others stand in for them.
    TEST_F(GdiFontChoiceTest, AFontThatEveryWindowsHasKeepsItsNameForItsCharacterSet)
    {
        auto sans_serif = arial;
        sans_serif.code_pages->back() = 1;

        auto serif = sans_serif;
        serif.family = u"Times New Roman";

        auto typewriter = sans_serif;
        typewriter.family = u"Courier New";
        typewriter.is_monospaced = true;

        this->install({serif, typewriter, sans_serif}, {.substitutes = {{"Helv", u"MS Sans Serif"}}});

        struct built_in_font
        {
            std::u16string_view name{};
            int charset{};
            const char* stand_in{};
        };

        const std::vector<built_in_font> built_in_fonts{
            {u"Courier", ANSI_CHARSET, "Courier New"},
            {u"Fixedsys", ANSI_CHARSET, "Courier New"},
            {u"Helv", ANSI_CHARSET, "Arial"},
            {u"MS Sans Serif", ANSI_CHARSET, "Arial"},
            {u"MS Serif", ANSI_CHARSET, "Times New Roman"},
            {u"Small Fonts", ANSI_CHARSET, "Arial"},
            {u"System", ANSI_CHARSET, "Arial"},

            {u"Modern", OEM_CHARSET, "Arial"},
            {u"Roman", OEM_CHARSET, "Times New Roman"},
            {u"Script", OEM_CHARSET, "Arial"},
            {u"Terminal", OEM_CHARSET, "Courier New"},
        };

        for (const auto& [name, own_charset, stand_in] : built_in_fonts)
        {
            for (const auto charset : {ANSI_CHARSET, DEFAULT_CHARSET, GREEK_CHARSET, OEM_CHARSET})
            {
                const auto is_there = charset == own_charset || charset == DEFAULT_CHARSET;
                const auto wanted = request_for(name, charset);

                SCOPED_TRACE(u16_to_u8(name) + ", " + std::to_string(charset));

                EXPECT_EQ(this->name_of(wanted), is_there ? u16_to_u8(name) : "Arial");
                EXPECT_EQ(this->family_of(wanted), is_there ? stand_in : "Arial");
                EXPECT_EQ(this->select(wanted)->charset, is_there ? own_charset : charset);
            }
        }
    }

    TEST_F(GdiFontChoiceTest, AFontIsNamedAsWindowsNamesIt)
    {
        const font_traits bold{.style = u"Bold", .weight = 700, .is_bold = true};

        const font_traits wingdings{
            .family = u"Wingdings",
            .characters = {0xF041},
            .encoding = character_encoding::symbols,
        };

        this->install(
            {arial, font_traits{}, bold, wingdings},
            {.substitutes = {{"Helvetica", u"Arial"}, {"Arial TUR,162", u"Arial,162"}}}
        );

        // By its family it has its own spelling. By a full name or a substitute it has the name that is asked for.
        EXPECT_EQ(this->name_of(request(u"SOGEN FIXTURE")), "Sogen Fixture");
        EXPECT_EQ(this->name_of(request(u"sogen fixture BOLD")), "sogen fixture BOLD");
        EXPECT_EQ(this->name_of(request(u"helvetica")), "helvetica");
        EXPECT_EQ(this->name_of(request(u"Nothing Like It")), "Arial");
        EXPECT_EQ(this->name_of(request(u"")), "Arial");

        // A name is worth nothing if its font lacks the character set.
        EXPECT_EQ(this->name_of(request_for(u"Helvetica", GREEK_CHARSET)), "Helvetica");
        EXPECT_EQ(this->name_of(request_for(u"Helvetica", SYMBOL_CHARSET)), "Wingdings");
        EXPECT_EQ(this->name_of(request_for(u"Sogen Fixture Bold", SYMBOL_CHARSET)), "Wingdings");

        // This one stands for a font only together with its character set.
        EXPECT_EQ(this->name_of(request_for(u"Arial TUR", TURKISH_CHARSET)), "Arial TUR");
        EXPECT_EQ(this->name_of(request_for(u"Arial TUR", ANSI_CHARSET)), "Arial");
        EXPECT_EQ(this->name_of(request_for(u"Arial TUR", DEFAULT_CHARSET)), "Arial");
    }

    TEST_F(GdiFontChoiceTest, ALongNameIsGivenWhole)
    {
        const std::u16string family = u"A Family Whose Name Is Longer Than That";
        this->install({{.family = family}});

        EXPECT_EQ(this->name_of(request(family.substr(0, 31))), u16_to_u8(family));
    }

    TEST_F(GdiFontChoiceTest, AnAtSignLeadsToAFontForEastAsia)
    {
        this->install({
            arial,
            {.family = u"First", .code_pages = {{western | japanese, 0}}},
            {.family = u"Second", .code_pages = {{western | japanese, 0}}},
        });

        EXPECT_EQ(this->name_of(request(u"@Second")), "@Second");
        EXPECT_EQ(this->name_of(request(u"@second")), "@Second");
        EXPECT_EQ(this->name_of(request(u"@Arial")), "@First");
        EXPECT_EQ(this->name_of(request(u"Second")), "Second");

        // A real Windows always has such a font. A system without one does best with the name alone.
        this->install({arial});
        EXPECT_EQ(this->name_of(request(u"@Arial")), "Arial");
    }

    TEST_F(GdiFontChoiceTest, ACharacterSetThatTheFontHasIsKept)
    {
        this->install({arial, {.family = u"Old", .characters = {u'A', u'\x2206'}}});

        EXPECT_EQ(this->select(request_for(u"Arial", GREEK_CHARSET))->charset, GREEK_CHARSET);
        EXPECT_EQ(this->select(request_for(u"Arial", DEFAULT_CHARSET))->charset, DEFAULT_CHARSET);
        EXPECT_EQ(this->select(request_for(u"Old", OEM_CHARSET))->charset, OEM_CHARSET);
        EXPECT_EQ(this->select(request_for(u"Old", MAC_CHARSET))->charset, MAC_CHARSET);
        EXPECT_EQ(this->select(request_for(u"Old", SYMBOL_CHARSET))->charset, DEFAULT_CHARSET);
    }

    TEST_F(GdiFontChoiceTest, AnAddedFontIsThereUntilItIsRemovedAsOftenAsItWasAdded)
    {
        this->install({arial});

        const auto path = this->store_for_program("added.ttf", font_fixture::make_font());

        EXPECT_THROW(this->fonts.add_font_file(*this->files, path / "missing", FR_PRIVATE), std::exception);
        EXPECT_EQ(this->family_of(request()), "Arial");

        EXPECT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE), 1u);
        EXPECT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE), 1u);
        EXPECT_EQ(this->family_of(request()), "Sogen Fixture");

        EXPECT_TRUE(this->fonts.remove_font_file(path, FR_PRIVATE));
        EXPECT_EQ(this->family_of(request()), "Sogen Fixture");

        EXPECT_TRUE(this->fonts.remove_font_file(path, FR_PRIVATE));
        EXPECT_EQ(this->family_of(request()), "Arial");
        EXPECT_FALSE(this->fonts.remove_font_file(path, FR_PRIVATE));
    }

    TEST_F(GdiFontChoiceTest, AnAddedCollectionCountsAllItsFonts)
    {
        const auto collection = font_fixture::make_collection(
            {font_fixture::make_font(u"First"), font_fixture::make_font(u"Second")}
        );

        const auto path = this->store_for_program("both.ttc", collection);

        EXPECT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE), 2u);
        EXPECT_EQ(this->family_of(request(u"Second")), "Second");
    }

    TEST_F(GdiFontChoiceTest, ASnapshotKeepsTheFontsThatAProgramHasAdded)
    {
        const auto path = this->store_for_program("added.ttf", font_fixture::make_font());

        ASSERT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE), 1u);
        ASSERT_EQ(this->fonts.add_font_file(*this->files, path, FR_PRIVATE), 1u);

        utils::buffer_serializer saved{};
        this->fonts.serialize(saved);
        this->fonts.clear();

        ASSERT_TRUE(std::filesystem::remove(this->directory / "filesys" / "c" / "program" / "added.ttf"));

        utils::buffer_deserializer input{saved};
        this->fonts.deserialize(input);

        EXPECT_EQ(this->family_of(request()), "Sogen Fixture");
        EXPECT_FALSE(this->fonts.remove_font_file(path, FR_PRIVATE | FR_NOT_ENUM));
        EXPECT_TRUE(this->fonts.remove_font_file(path, FR_PRIVATE));
        EXPECT_TRUE(this->fonts.remove_font_file(path, FR_PRIVATE));
        EXPECT_FALSE(this->fonts.remove_font_file(path, FR_PRIVATE));
    }

    TEST_F(GdiFontChoiceTest, AProgramCannotAddFontsWithoutEnd)
    {
        constexpr size_t maximum_added_files = 128;

        const auto font = font_fixture::make_font();
        uint32_t count{};

        for (size_t i = 0; i < maximum_added_files; ++i)
        {
            ASSERT_NE(this->fonts.add_memory_font(font, count), 0u);
        }

        EXPECT_THROW(this->fonts.add_memory_font(font, count), std::length_error);

        this->store("system.ttf", font_fixture::make_font(u"System Font"));
        EXPECT_EQ(this->family_of(request(u"System Font")), "System Font");
    }
}
