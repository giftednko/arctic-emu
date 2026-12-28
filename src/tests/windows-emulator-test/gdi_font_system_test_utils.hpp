#pragma once

#include "gdi_font_test_utils.hpp"

#include <filesystem/file_system.hpp>
#include <registry/registry_manager.hpp>
#include <windowing/gdi_font_manager.hpp>

#include <atomic>
#include <filesystem>
#include <fstream>

namespace sogen::test
{
    // What the registry of a system says of its fonts, in this order.
    struct font_registry
    {
        using values = std::vector<std::pair<std::string, std::u16string>>;

        values fonts{};
        values substitutes{};

        // Every font that is linked ends in a zero.
        values links{};
    };

    // A system that has no other fonts than those that a test gives it.
    class GdiFontSystemTest : public testing::Test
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

        static void write_file(const std::filesystem::path& path, const font_fixture::bytes& bytes)
        {
            std::ofstream output(path, std::ios::binary);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));

            ASSERT_TRUE(output.good());
        }

        void store(const std::string_view name, const font_fixture::bytes& bytes) const
        {
            write_file(this->font_directory / name, bytes);
        }

        // Puts a font where a program would keep one of its own.
        windows_path store_for_program(const std::string& name, const font_fixture::bytes& bytes) const
        {
            const auto folder = this->directory / "filesys" / "c" / "program";

            std::filesystem::create_directories(folder);
            write_file(folder / name, bytes);

            return windows_path{"C:\\program\\" + name};
        }

        void set_registry(const font_registry& contents)
        {
            registry_profile profile{.user_sid = "S-1-1-0"};
            profile.keys.push_back(make_key("Fonts", contents.fonts, REG_SZ));
            profile.keys.push_back(make_key("FontSubstitutes", contents.substitutes, REG_SZ));
            profile.keys.push_back(make_key(R"(FontLink\SystemLink)", contents.links, REG_MULTI_SZ));

            this->registry = registry_manager{profile};
            this->fonts.clear();
        }

        // Makes these the only fonts of the system, loaded in this order.
        void install(const std::vector<font_fixture::font_traits>& installed, font_registry contents = {})
        {
            this->fonts.clear();

            std::filesystem::remove_all(this->font_directory);
            std::filesystem::create_directory(this->font_directory);

            for (size_t i = 0; i < installed.size(); ++i)
            {
                const auto number = std::to_string(i);

                this->store("font" + number + ".ttf", font_fixture::make_font(installed[i]));
                contents.fonts.emplace_back("Font " + number, u8_to_u16("font" + number + ".ttf"));
            }

            this->set_registry(contents);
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

        std::optional<gdi_font_selection> select(const EMU_LOGFONTW& font, const char32_t character = 0)
        {
            return this->fonts.select(*this->files, this->registry, this->system_root, font, character);
        }

        std::optional<gdi_font_reference> resolve(const EMU_LOGFONTW& font, const char32_t character = 0)
        {
            return this->fonts.resolve(*this->files, this->registry, this->system_root, font, character);
        }

        std::filesystem::path directory{};
        std::filesystem::path font_directory{};
        std::unique_ptr<file_system> files{};

        registry_manager registry{};
        gdi_font_manager fonts{};
        windows_path system_root{"C:\\Windows"};

      private:
        static registry_profile_key make_key(
            const std::string& name,
            const font_registry::values& values,
            const uint32_t type
        )
        {
            const std::string parent = R"(\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\)";

            registry_profile_key result{.path = parent + name, .complete_values = true};
            result.value_order.emplace();

            for (const auto& [value_name, text] : values)
            {
                const auto bytes = std::as_bytes(std::span{text.c_str(), text.size() + 1});

                result.values.push_back({
                    .name = value_name,
                    .type = type,
                    .data = {bytes.begin(), bytes.end()},
                });

                result.value_order->push_back(value_name);
            }

            return result;
        }
    };
}
