#include "../std_include.hpp"
#include "../gdi_font_test_utils.hpp"
#include "../gdi_test_utils.hpp"

#include <windowing/gdi_font_manager.hpp>

#include <fstream>

namespace sogen::syscalls
{
    uint64_t handle_NtGdiHfontCreate(const syscall_context& c, emulator_pointer logfont, uint32_t angle);
    uint64_t handle_NtGdiSelectFont(const syscall_context& c, hdc dc, uint64_t font);

    BOOL handle_NtGdiEnumFonts(
        const syscall_context& c,
        hdc dc,
        ULONG type,
        ULONG win32_compat,
        ULONG face_name_len,
        emulator_pointer face_name,
        ULONG charset,
        emulator_object<uint32_t> size,
        emulator_pointer buffer
    );

    int32_t handle_NtGdiAddFontResourceW(
        const syscall_context& c,
        emulator_pointer files,
        uint32_t character_count,
        uint32_t file_count,
        uint32_t flags,
        uint32_t thread_id,
        emulator_pointer design_vector
    );

    BOOL handle_NtGdiRemoveFontResourceW(
        const syscall_context& c,
        emulator_pointer files,
        uint32_t character_count,
        uint32_t file_count,
        uint32_t flags,
        uint32_t thread_id,
        emulator_pointer design_vector
    );

    int32_t handle_NtGdiGetTextFaceW(
        const syscall_context& c,
        hdc dc,
        int32_t count,
        emulator_pointer face_name,
        BOOL alias_name
    );

    uint32_t handle_NtGdiGetTextCharsetInfo(
        const syscall_context& c,
        hdc dc,
        emulator_object<gdi_font_signature> signature,
        uint32_t flags
    );

    uint32_t handle_NtGdiGetOutlineTextMetricsInternalW(
        const syscall_context& c,
        hdc dc,
        uint32_t size,
        emulator_pointer metrics,
        emulator_pointer ansi_size
    );

    uint32_t handle_NtGdiGetFontData(
        const syscall_context& c,
        hdc dc,
        uint32_t table,
        uint32_t offset,
        emulator_pointer buffer,
        uint32_t size
    );

    uint32_t handle_NtGdiGetFontUnicodeRanges(const syscall_context& c, hdc dc, emulator_pointer glyph_set);
}

namespace sogen::test
{
    using font_fixture::character_encoding;
    using font_fixture::font_traits;

    namespace
    {
        constexpr uint32_t gdi_error = 0xFFFFFFFF;
        constexpr size_t page_size = 0x1000;
        constexpr std::byte untouched{0xCC};

        // What the kernel gives gdi32 for a font, and where it lies in there.
        constexpr uint32_t entry_size = 0x1E4;
        constexpr uint32_t log_font_offset = 0x0C;
        constexpr uint32_t metrics_offset = 0x178;

        constexpr uint32_t western = 1u << 0;
        constexpr uint32_t greek = 1u << 3;
        constexpr uint32_t japanese = 1u << 17;

        // gdi32 passes this besides the flags of the program.
        constexpr uint32_t added_by_gdi32 = 1;

        // The letters of a table as they lie in memory.
        constexpr uint32_t table_name(const std::string_view letters)
        {
            uint32_t result{};

            for (size_t i = 0; i < letters.size(); ++i)
            {
                result |= static_cast<uint32_t>(letters[i]) << (i * 8);
            }

            return result;
        }

        class GdiFontSyscallTest : public GdiFallbackTest
        {
          protected:
            void SetUp() override
            {
                ASSERT_NO_FATAL_FAILURE(GdiFallbackTest::SetUp());

                this->input = this->emu->memory.allocate_memory(page_size, memory_permission::read_write);
                this->output = this->emu->memory.allocate_memory(page_size, memory_permission::read_write);
                this->size_address = this->emu->memory.allocate_memory(page_size, memory_permission::read_write);

                this->clear_output();
            }

            void store(const std::filesystem::path& path, const font_fixture::bytes& bytes) const
            {
                const auto target = this->directory / "filesys" / "c" / path;
                std::filesystem::create_directories(target.parent_path());

                std::ofstream file(target, std::ios::binary);
                file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));

                ASSERT_TRUE(file.good());
            }

            void install(const std::string& name, const font_traits& font) const
            {
                this->store("windows/Fonts/" + name, font_fixture::make_font(font));
            }

            emulator_pointer write_text(const std::u16string& text)
            {
                this->emu->memory.write_memory(this->input, text.c_str(), (text.size() + 1) * sizeof(char16_t));
                return this->input;
            }

            void clear_output()
            {
                const std::vector fill(page_size, untouched);
                this->emu->memory.write_memory(this->output, fill.data(), fill.size());
            }

            std::vector<std::byte> read_output(const size_t length, const size_t offset = 0)
            {
                std::vector<std::byte> result(length);
                this->emu->memory.read_memory(this->output + offset, result.data(), result.size());

                return result;
            }

            template <typename Value>
            Value read(const uint64_t offset)
            {
                return this->emu->memory.read_memory<Value>(this->output + offset);
            }

            std::string read_name(const uint64_t offset)
            {
                return u16_to_u8(read_string<char16_t>(this->emu->memory, this->output + offset));
            }

            void select_font(const std::u16string_view family, const BYTE charset = DEFAULT_CHARSET)
            {
                EMU_LOGFONTW font{};
                font.lfHeight = -16;
                font.lfCharSet = charset;
                utils::string::copy(font.lfFaceName, family);

                this->emu->memory.write_memory(this->input, &font, sizeof(font));

                const auto handle = syscalls::handle_NtGdiHfontCreate(this->context(), this->input, 0);

                ASSERT_NE(handle, 0u);
                ASSERT_NE(syscalls::handle_NtGdiSelectFont(this->context(), this->dc, handle), 0u);
            }

            uint32_t take_last_error()
            {
                auto& teb = *this->emu->vcpu(0).active_thread->teb64;
                uint32_t result{};

                teb.access([&](TEB64& block) { result = std::exchange(block.LastErrorValue, 0); });

                return result;
            }

            emulator_object<uint32_t> list_size()
            {
                return {this->emu->memory, this->size_address};
            }

            BOOL enumerate(
                const emulator_pointer name,
                const uint32_t name_length,
                const emulator_pointer buffer,
                const uint32_t room
            )
            {
                constexpr ULONG extended_families = 3;

                this->clear_output();
                this->list_size().write(room);

                return syscalls::handle_NtGdiEnumFonts(
                    this->context(),
                    this->dc,
                    extended_families,
                    0,
                    name_length,
                    name,
                    DEFAULT_CHARSET,
                    this->list_size(),
                    buffer
                );
            }

            // The families that a program finds if it has this much room for them.
            std::vector<std::string> families_in(const uint32_t room, const bool fits)
            {
                EXPECT_EQ(this->enumerate(0, 0, this->output, room), fits ? TRUE : FALSE) << room;

                std::vector<std::string> result{};

                for (uint64_t entry = 0; this->read<uint32_t>(entry) == entry_size; entry += entry_size)
                {
                    result.push_back(this->read_name(entry + log_font_offset + offsetof(EMU_LOGFONTW, lfFaceName)));
                }

                const auto written = result.size() * entry_size;
                const auto rest = this->read_output(page_size - written, written);

                EXPECT_EQ(std::ranges::count(rest, untouched), static_cast<std::ptrdiff_t>(rest.size())) << room;

                return result;
            }

            uint32_t read_font(
                const uint32_t table,
                const uint32_t offset,
                const uint32_t length,
                const bool has_buffer = true
            )
            {
                this->clear_output();

                return syscalls::handle_NtGdiGetFontData(
                    this->context(), this->dc, table, offset, has_buffer ? this->output : 0, length
                );
            }

            int32_t add_font(const std::u16string& path, const uint32_t flags = FR_PRIVATE | added_by_gdi32)
            {
                const auto length = static_cast<uint32_t>(path.size() + 1);

                return syscalls::handle_NtGdiAddFontResourceW(
                    this->context(), this->write_text(path), length, 1, flags, 0, 0
                );
            }

            BOOL remove_font(const std::u16string& path, const uint32_t flags = FR_PRIVATE | added_by_gdi32)
            {
                const auto length = static_cast<uint32_t>(path.size() + 1);

                return syscalls::handle_NtGdiRemoveFontResourceW(
                    this->context(), this->write_text(path), length, 1, flags, 0, 0
                );
            }

            std::string selected_face()
            {
                syscalls::handle_NtGdiGetTextFaceW(this->context(), this->dc, 64, this->output, FALSE);
                return this->read_name(0);
            }

            uint32_t selected_charset()
            {
                return syscalls::handle_NtGdiGetTextCharsetInfo(this->context(), this->dc, {this->emu->memory}, 0);
            }

            emulator_pointer input{};
            emulator_pointer output{};
            emulator_pointer size_address{};
        };
    }

    TEST_F(GdiFontSyscallTest, AListOfFontsTellsHowMuchRoomItTakes)
    {
        this->install("first.ttf", {.family = u"First"});
        this->install("second.ttf", {.family = u"Second"});

        using names = std::vector<std::string>;

        constexpr uint32_t error_buffer_overflow = 111;

        EXPECT_EQ(this->enumerate(0, 0, 0, 0), TRUE);
        EXPECT_EQ(this->list_size().read(), 2 * entry_size);
        EXPECT_EQ(this->take_last_error(), 0u);

        for (const auto room : {2 * entry_size, 2 * entry_size + 100})
        {
            EXPECT_EQ(this->families_in(room, true), (names{"First", "Second"}));
            EXPECT_EQ(this->list_size().read(), 2 * entry_size);
            EXPECT_EQ(this->take_last_error(), 0u);
        }

        for (const auto& [room, families] : std::map<uint32_t, names>{
                 {2 * entry_size - 1, {"First"}},
                 {entry_size, {"First"}},
                 {entry_size - 1, {}},
                 {0, {}},
             })
        {
            EXPECT_EQ(this->families_in(room, false), families);
            EXPECT_EQ(this->list_size().read(), 2 * entry_size);
            EXPECT_EQ(this->take_last_error(), error_buffer_overflow);
        }
    }

    TEST_F(GdiFontSyscallTest, AnEntryHoldsTheFontAndItsMetrics)
    {
        this->install("fixture.ttf", {.is_monospaced = true, .code_pages = {{western, 0}}});

        ASSERT_EQ(this->enumerate(0, 0, this->output, entry_size), TRUE);

        const auto font = this->read<EMU_ENUMLOGFONTEXW>(log_font_offset);
        EXPECT_EQ(font.elfLogFont.lfPitchAndFamily & 0x0F, FIXED_PITCH);
        EXPECT_EQ(this->read_name(log_font_offset + offsetof(EMU_ENUMLOGFONTEXW, elfFullName)), "Sogen Fixture");
        EXPECT_EQ(this->read_name(log_font_offset + offsetof(EMU_ENUMLOGFONTEXW, elfStyle)), "Regular");
        EXPECT_EQ(this->read_name(log_font_offset + offsetof(EMU_ENUMLOGFONTEXW, elfScript)), "Western");

        constexpr uint64_t type_offset = 8;

        EXPECT_EQ(this->read<uint32_t>(type_offset), static_cast<uint32_t>(TRUETYPE_FONTTYPE));
        EXPECT_EQ(type_offset + this->read<uint32_t>(4), metrics_offset);

        // The fixture has 1024 units, and a line of 1280 of them.
        const auto metrics = this->read<EMU_NEWTEXTMETRICEXW>(metrics_offset);
        EXPECT_EQ(metrics.ntmTm.ntmSizeEM, 1024u);
        EXPECT_EQ(metrics.ntmTm.tmHeight, 40);
        EXPECT_EQ(metrics.fsCsb[0], western);
    }

    TEST_F(GdiFontSyscallTest, TheLengthOfANameCountsItsZero)
    {
        this->install("first.ttf", {});
        this->install("second.ttf", {.family = u"Second"});

        const std::u16string family = u"Sogen Fixture";
        const auto length = static_cast<uint32_t>(family.size() + 1);
        const auto name = this->write_text(family);

        for (const auto& [name_length, entries] : std::map<uint32_t, uint32_t>{
                 {length, 1},
                 {length + 1, 1},
                 {32, 1},
                 {length - 1, 0},
                 {1, 0},
             })
        {
            EXPECT_EQ(this->enumerate(name, name_length, 0, 0), TRUE) << name_length;
            EXPECT_EQ(this->list_size().read(), entries * entry_size) << name_length;
        }

        constexpr uint32_t anything = 77;

        for (const uint32_t name_length : {0, 33, 1000})
        {
            EXPECT_EQ(this->enumerate(name, name_length, 0, anything), FALSE) << name_length;
            EXPECT_EQ(this->list_size().read(), anything) << name_length;
        }

        // Without a name its length says nothing.
        EXPECT_EQ(this->enumerate(0, length, 0, 0), TRUE);
        EXPECT_EQ(this->list_size().read(), 2 * entry_size);

        const auto unreadable = this->emu->memory.allocate_memory(page_size, memory_permission::read_write, true);
        EXPECT_EQ(this->enumerate(unreadable, length, 0, 0), FALSE);
    }

    TEST_F(GdiFontSyscallTest, FontsAreListedOnlyForADeviceContext)
    {
        this->install("fixture.ttf", {});

        constexpr uint32_t anything = 77;
        constexpr uint32_t error_invalid_handle = 6;

        for (const auto wrong : {hdc{}, hdc{0x1234}})
        {
            this->dc = wrong;

            EXPECT_EQ(this->enumerate(0, 0, 0, anything), FALSE);
            EXPECT_EQ(this->list_size().read(), anything);
            EXPECT_EQ(this->take_last_error(), error_invalid_handle);
        }
    }

    TEST_F(GdiFontSyscallTest, AFontOfTheProgramIsListedUntilItIsRemoved)
    {
        this->store("program/added.ttf", font_fixture::make_font(font_traits{.family = u"Added"}));

        // gdi32 looks for the file and passes its path in the way of the kernel.
        const std::u16string path = uR"(\??\C:\program\added.ttf)";

        const auto count_fonts = [&] {
            EXPECT_EQ(this->enumerate(0, 0, 0, 0), TRUE);
            return this->list_size().read() / entry_size;
        };

        EXPECT_EQ(count_fonts(), 0u);

        EXPECT_EQ(this->add_font(path), 1);
        EXPECT_EQ(count_fonts(), 1u);

        this->select_font(u"Added");
        EXPECT_EQ(this->selected_face(), "Added");

        EXPECT_EQ(this->remove_font(path), TRUE);
        EXPECT_EQ(this->remove_font(path), FALSE);
        EXPECT_EQ(count_fonts(), 0u);
    }

    TEST_F(GdiFontSyscallTest, WhatIsNoFontIsNotAdded)
    {
        this->store("program/broken.ttf", font_fixture::bytes(100));
        this->store("program/added.ttf", font_fixture::make_font());

        EXPECT_EQ(this->add_font(uR"(\??\C:\program\missing.ttf)"), 0);
        EXPECT_EQ(this->add_font(uR"(\??\C:\program\broken.ttf)"), 0);
        EXPECT_EQ(this->add_font(uR"(\??\C:\program)"), 0);
        EXPECT_EQ(this->add_font(u"added.ttf"), 0);
        EXPECT_EQ(this->add_font(u""), 0);
        EXPECT_EQ(this->remove_font(uR"(\??\C:\program\added.ttf)"), FALSE);
    }

    TEST_F(GdiFontSyscallTest, TheNameOfAFontIsCutToTheRoomForIt)
    {
        this->install("fixture.ttf", {});
        this->select_font(u"sogen fixture");

        constexpr int32_t whole_length = 14;

        const auto get_face = [&](const int32_t count, const emulator_pointer buffer) {
            this->clear_output();
            return syscalls::handle_NtGdiGetTextFaceW(this->context(), this->dc, count, buffer, FALSE);
        };

        EXPECT_EQ(get_face(0, 0), whole_length);
        EXPECT_EQ(get_face(4, 0), whole_length);

        EXPECT_EQ(get_face(100, this->output), whole_length);
        EXPECT_EQ(this->read_name(0), "Sogen Fixture");

        EXPECT_EQ(get_face(4, this->output), 4);
        EXPECT_EQ(this->read_name(0), "Sog");
        EXPECT_EQ(this->read_output(1, 8).front(), untouched);

        EXPECT_EQ(get_face(0, this->output), 0);
        EXPECT_EQ(this->read_output(1).front(), untouched);
    }

    TEST_F(GdiFontSyscallTest, AProgramCanReadTheTablesOfAFont)
    {
        const auto font = font_fixture::make_font();
        this->store("windows/Fonts/fixture.ttf", font);
        this->select_font(u"Sogen Fixture");

        constexpr auto head = table_name("head");
        constexpr uint32_t head_size = 54;

        const auto expect_part = [&](const size_t start, const uint32_t length) {
            const auto part = std::span{font}.subspan(start, length);
            const auto written = this->read_output(length + 1);

            EXPECT_TRUE(std::ranges::equal(part, std::span{written}.first(length)));
            EXPECT_EQ(written.back(), untouched);
        };

        const auto head_start = font_fixture::table_offset(font, "head");

        EXPECT_EQ(this->read_font(head, 0, page_size), head_size);

        expect_part(head_start, head_size);

        EXPECT_EQ(this->read_font(head, 10, 8), 8u);

        expect_part(head_start + 10, 8);

        EXPECT_EQ(this->read_font(head, 50, page_size), 4u);

        expect_part(head_start + 50, 4);

        // Without a buffer, or without room in it, a program is told how much there is from that place on.
        EXPECT_EQ(this->read_font(head, 0, 8, false), head_size);
        EXPECT_EQ(this->read_font(head, 50, 8, false), 4u);
        EXPECT_EQ(this->read_font(head, 50, 0), 4u);

        expect_part(head_start, 0);

        constexpr uint32_t whole_file = 0;

        EXPECT_EQ(this->read_font(whole_file, 0, 0), font.size());
        EXPECT_EQ(this->read_font(whole_file, 100, 16), 16u);

        expect_part(100, 16);

        for (const auto offset : {head_size, head_size + 1, 0xFFFFFFFFu})
        {
            EXPECT_EQ(this->read_font(head, offset, 1), gdi_error) << offset;
            EXPECT_EQ(this->read_font(head, offset, 0, false), gdi_error) << offset;
        }

        EXPECT_EQ(this->read_font(table_name("none"), 0, 0), gdi_error);
        EXPECT_EQ(this->read_font(table_name("ttcf"), 0, 0), gdi_error);
    }

    TEST_F(GdiFontSyscallTest, WithoutAFontFileThereAreNoTables)
    {
        EXPECT_EQ(this->read_font(0, 0, 0), gdi_error);

        this->dc = 0;
        EXPECT_EQ(this->read_font(0, 0, 0), gdi_error);
    }

    TEST_F(GdiFontSyscallTest, AFontTellsWhichCharactersItHas)
    {
        using words = std::vector<uint16_t>;

        const auto read_characters = [&](const emulator_pointer buffer) {
            this->clear_output();
            return syscalls::handle_NtGdiGetFontUnicodeRanges(this->context(), this->dc, buffer);
        };

        this->install("fixture.ttf", {.characters = {u'A', u'B', u'C', 0x4E2D}});
        this->select_font(u"Sogen Fixture");

        // Its own size, flags, the number of characters and of ranges, all of 32 bits, and the ranges with their
        // lengths.
        const words expected{24, 0, 0, 0, 4, 0, 2, 0, u'A', 3, 0x4E2D, 1};
        const auto size = static_cast<uint32_t>(expected.size() * sizeof(uint16_t));

        EXPECT_EQ(read_characters(0), size);
        EXPECT_EQ(read_characters(this->output), size);

        words written(expected.size());
        this->emu->memory.read_memory(this->output, written.data(), size);

        EXPECT_EQ(written, expected);
        EXPECT_EQ(this->read_output(1, size).front(), untouched);

        this->dc = 0;
        EXPECT_EQ(read_characters(0), 0u);
    }

    TEST_F(GdiFontSyscallTest, AFontSaysWhatItSupports)
    {
        auto font = font_fixture::make_font(font_traits{.code_pages = {{western | greek, 7}}});
        font_fixture::store_words(font, "OS/2", 42, {0, 1, 0, 2, 0, 3, 0, 4});

        this->store("windows/Fonts/fixture.ttf", font);
        this->select_font(u"Sogen Fixture");

        const emulator_object<gdi_font_signature> signature{this->emu->memory, this->output};
        EXPECT_EQ(syscalls::handle_NtGdiGetTextCharsetInfo(this->context(), this->dc, signature, 0), ANSI_CHARSET);

        const auto written = signature.read();
        EXPECT_EQ(written.unicode_subsets, (std::array<uint32_t, 4>{1, 2, 3, 4}));
        EXPECT_EQ(written.code_pages, (std::array<uint32_t, 2>{western | greek, 7}));
    }

    TEST_F(GdiFontSyscallTest, ADeviceContextHasACharacterSetOfItsFont)
    {
        this->install("a.ttf", {.family = u"Western", .code_pages = {{western | greek, 0}}});
        this->install("b.ttf", {.family = u"Greek", .code_pages = {{greek, 0}}});
        this->install("c.ttf", {.family = u"None", .code_pages = {{0, 0}}});
        this->install("d.ttf", {.family = u"Old", .characters = {u'A', 0x2206}});
        this->install("e.ttf", {.family = u"Symbol", .characters = {0xF041}, .encoding = character_encoding::symbols});

        const std::vector<std::tuple<std::u16string, BYTE, uint32_t>> requests{
            {u"Western", DEFAULT_CHARSET, ANSI_CHARSET},
            {u"Western", ANSI_CHARSET, ANSI_CHARSET},
            {u"Western", GREEK_CHARSET, GREEK_CHARSET},
            {u"Greek", DEFAULT_CHARSET, GREEK_CHARSET},
            {u"None", DEFAULT_CHARSET, DEFAULT_CHARSET},
            {u"Old", MAC_CHARSET, MAC_CHARSET},
            {u"Old", OEM_CHARSET, OEM_CHARSET},
            {u"Symbol", DEFAULT_CHARSET, SYMBOL_CHARSET},
            {u"Symbol", ANSI_CHARSET, SYMBOL_CHARSET},
        };

        for (const auto& [family, charset, expected] : requests)
        {
            this->select_font(family, charset);

            EXPECT_EQ(this->selected_face(), u16_to_u8(family)) << static_cast<int>(charset);
            EXPECT_EQ(this->selected_charset(), expected) << u16_to_u8(family) << ", " << static_cast<int>(charset);
        }
    }

    TEST_F(GdiFontSyscallTest, AFontWithItsLettersOnTheirSideKeepsItsMark)
    {
        this->install("fixture.ttf", {.family = u"East", .code_pages = {{western | japanese, 0}}});

        const auto expect_names = [&](const std::string& family, const std::string& face) {
            const auto length = syscalls::handle_NtGdiGetOutlineTextMetricsInternalW(
                this->context(), this->dc, page_size, this->output, 0
            );

            ASSERT_NE(length, 0u);

            const auto outline = this->read<EMU_OUTLINETEXTMETRICW>(0);
            EXPECT_EQ(this->read_name(outline.otmpFamilyName), family);
            EXPECT_EQ(this->read_name(outline.otmpFaceName), face);
            EXPECT_EQ(this->read_name(outline.otmpStyleName), "Regular");
        };

        this->select_font(u"East");
        expect_names("East", "East");

        this->select_font(u"@East");
        EXPECT_EQ(this->selected_face(), "@East");

        expect_names("@East", "@East");
    }
}
