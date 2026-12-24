#include "../firmware_run.hpp"

#include <gtest/gtest.h>

#include <fstream>

namespace sogen::test
{
    namespace
    {
        struct bitmap
        {
            uint32_t width{50};
            uint32_t height{30};
            uint16_t bits{24};
            uint32_t compression{};
            size_t missing{};
        };

        void put(std::vector<char>& bytes, const uint64_t value, const size_t size)
        {
            for (size_t i = 0; i < size; ++i)
            {
                bytes.push_back(static_cast<char>(value >> (8 * i)));
            }
        }

        // The colours are those the program of checks expects: blue from the column, green from the row, and one red.
        std::filesystem::path write_bitmap(const std::filesystem::path& file, const bitmap& form)
        {
            constexpr size_t headers = 54;
            std::vector<char> bytes{'B', 'M'};

            put(bytes, 0, 8);
            put(bytes, headers, 4);
            put(bytes, 40, 4);
            put(bytes, form.width, 4);
            put(bytes, form.height, 4);
            put(bytes, 1, 2);
            put(bytes, form.bits, 2);
            put(bytes, form.compression, 4);

            bytes.resize(headers);

            for (auto y = form.height; y-- > 0;)
            {
                for (uint32_t x = 0; x < form.width; ++x)
                {
                    put(bytes, 0x5A0000 | (y * 8 & 0xFF) << 8 | (x * 4 & 0xFF), form.bits / 8);
                }

                bytes.resize(headers + (bytes.size() - headers + 3) / 4 * 4);
            }

            bytes.resize(bytes.size() - form.missing);
            std::ofstream{file, std::ios::binary}.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));

            return file;
        }

        uefi_settings settings_with(const std::filesystem::path& logo)
        {
            auto settings = settings_for("efi-test-start.efi");
            settings.load_options = u"logo";
            settings.boot_logo = logo;

            return settings;
        }
    }

    TEST(BootRecordTest, TheTimesOfTheStartAreWrittenDown)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-start.efi"), 6);
    }

    TEST(BootRecordTest, TheLogoIsOnTheDisplayUntilSomethingElseIs)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-boot-logo"};

        for (const uint16_t bits : {uint16_t{24}, uint16_t{32}})
        {
            const auto logo = write_bitmap(directory.path() / "logo.bmp", {.bits = bits});
            expect_all_passed(run_firmware(settings_with(logo)), 9);
        }
    }

    TEST(BootRecordTest, ALogoThatIsNoPictureForTheTableIsRefused)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-boot-logo"};

        const auto refusal_of = [&](const bitmap& form) -> std::string {
            try
            {
                run_firmware(settings_with(write_bitmap(directory.path() / "logo.bmp", form)));
            }
            catch (const std::exception& error)
            {
                return error.what();
            }

            return {};
        };

        const auto top_line_first = static_cast<uint32_t>(-30);

        for (const auto& [form, reason] : {
                 std::pair{bitmap{.bits = 8}, "is no bitmap of 24 or 32 bits"},
                 std::pair{bitmap{.compression = 3}, "is no bitmap of 24 or 32 bits"},
                 std::pair{bitmap{.missing = 1}, "is cut short"},
                 std::pair{bitmap{.width = 1025}, "is larger than the display"},
                 std::pair{bitmap{.width = 1, .height = 769}, "is larger than the display"},
             })
        {
            EXPECT_NE(refusal_of(form).find(reason), std::string::npos) << refusal_of(form);
        }

        auto turned = write_bitmap(directory.path() / "logo.bmp", {});
        std::fstream file{turned, std::ios::binary | std::ios::in | std::ios::out};

        file.seekp(22);
        file.write(reinterpret_cast<const char*>(&top_line_first), sizeof(top_line_first));
        file.close();

        EXPECT_THROW(run_firmware(settings_with(turned)), std::runtime_error);
    }
}
