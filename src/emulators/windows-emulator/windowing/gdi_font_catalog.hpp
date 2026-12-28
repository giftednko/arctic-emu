#pragma once

#include "gdi_font_description.hpp"
#include "../filesystem/windows_path.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace sogen
{
    class file_system;
    class registry_manager;

    // A font of the system, known from its tables alone. The rest of its file is read when a program uses it.
    struct gdi_installed_font
    {
        windows_path path{};
        uint32_t face{};
        gdi_font_description description{};
    };

    // A name that stands for another one, as in "Helv" or "Courier New CE,238".
    struct gdi_font_substitute
    {
        std::u16string name{};
        std::optional<uint8_t> charset{};

        std::u16string target{};
        std::optional<uint8_t> target_charset{};
    };

    // What the registry and the font folder of a system say of its fonts.
    struct gdi_font_catalog
    {
        // In the order in which Windows loads them.
        std::vector<gdi_installed_font> fonts{};
        std::vector<gdi_font_substitute> substitutes{};

        // For the key of a family, those of the families that lend it their letters.
        std::map<std::u16string, std::vector<std::u16string>> linked_families{};

        const gdi_font_substitute* find_substitute(const std::u16string& key) const;
        bool has_file(const windows_path& path) const;
    };

    gdi_font_catalog read_font_catalog(
        FT_Library library,
        file_system& files,
        registry_manager& registry,
        const windows_path& system_root
    );
}
