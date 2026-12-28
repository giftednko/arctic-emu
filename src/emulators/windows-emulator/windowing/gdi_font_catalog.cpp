#include "../std_include.hpp"
#include "freetype_handles.hpp"
#include "gdi_font_catalog.hpp"
#include "../emulator_utils.hpp"
#include "../filesystem/file_system.hpp"
#include "../registry/registry_utils.hpp"

namespace sogen
{
    namespace
    {
        constexpr size_t maximum_entries = 4096;
        constexpr size_t maximum_name_length = 256;
        constexpr size_t maximum_path_length = 1024;
        constexpr FT_Long maximum_faces = 64;

        constexpr std::u16string_view fonts_key =
            uR"(\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Fonts)";

        constexpr std::u16string_view substitutes_key =
            uR"(\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\FontSubstitutes)";

        constexpr std::u16string_view links_key =
            uR"(\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\FontLink\SystemLink)";

        // Lets FreeType read a file of the system in pieces. Most fonts are only looked at, and some are very large.
        class font_stream
        {
          public:
            explicit font_stream(i_file& file)
            {
                this->stream_.descriptor.pointer = &file;
                this->stream_.size = static_cast<unsigned long>(std::max<int64_t>(0, file.size()));
                this->stream_.read = &font_stream::read;
            }

            font_stream(const font_stream&) = delete;
            font_stream& operator=(const font_stream&) = delete;

            ~font_stream() = default;

            freetype::face_pointer open_face(FT_Library library, const FT_Long index)
            {
                FT_Open_Args arguments{};
                arguments.flags = FT_OPEN_STREAM;
                arguments.stream = &this->stream_;

                FT_Face face{};
                freetype::require(FT_Open_Face(library, &arguments, index, &face));

                return freetype::face_pointer{face};
            }

          private:
            FT_StreamRec stream_{};

            // Without a buffer FreeType only wants to go to a place, and takes 0 for a success.
            static unsigned long read(
                FT_Stream stream,
                const unsigned long offset,
                unsigned char* const buffer,
                const unsigned long count
            )
            {
                auto& file = *static_cast<i_file*>(stream->descriptor.pointer);

                if (!file.seek(static_cast<int64_t>(offset), SEEK_SET))
                {
                    return count == 0 ? 1 : 0;
                }

                size_t done = 0;

                while (done < count)
                {
                    const auto size = file.read(std::as_writable_bytes(std::span{buffer + done, count - done}));

                    if (size == 0)
                    {
                        break;
                    }

                    done += size;
                }

                return static_cast<unsigned long>(done);
            }
        };

        std::vector<gdi_installed_font> read_fonts(FT_Library library, file_system& files, const windows_path& path)
        {
            const auto input = files.open_read(path);

            if (!input.file)
            {
                return {};
            }

            font_stream stream{*input.file};
            std::vector<gdi_installed_font> result{};

            for (FT_Long index = 0, count = 1; index < count; ++index)
            {
                const auto face = stream.open_face(library, index);
                count = face->num_faces;

                if (count > maximum_faces)
                {
                    return {};
                }

                result.push_back({
                    .path = path,
                    .face = static_cast<uint32_t>(index),
                    .description = describe_font(face.get()),
                });
            }

            return result;
        }

        // The values of a key of the registry that are strings, in their order.
        std::vector<std::pair<std::u16string, std::u16string>> read_strings(
            registry_manager& registry,
            const std::u16string_view key_path
        )
        {
            const auto key = registry.get_key(utils::path_key{std::filesystem::path{key_path}});

            if (!key)
            {
                return {};
            }

            std::vector<std::pair<std::u16string, std::u16string>> result{};

            registry.for_each_value(*key, [&](const registry_value& value) {
                auto text = registry_utils::decode_registry_string(value);

                if (text && !text->empty() && text->size() <= maximum_path_length)
                {
                    result.emplace_back(u8_to_u16(value.name), std::move(*text));
                }

                return result.size() < maximum_entries;
            });

            return result;
        }

        windows_path font_path(std::u16string name, const windows_path& system_root)
        {
            const auto key = utils::string::to_lower(name);

            for (const auto variable : {u"%systemroot%"sv, u"%windir%"sv})
            {
                if (key.starts_with(variable))
                {
                    name = system_root.u16string() + name.substr(variable.size());
                    break;
                }
            }

            return system_root / "Fonts" / windows_path{name};
        }

        std::vector<windows_path> read_folder(file_system& files, const windows_path& folder)
        {
            std::vector<windows_path> result{};

            for (const auto& name : files.list_directory_names(folder))
            {
                auto path = folder / windows_path{name};
                const auto leaf = path.leaf();

                if (leaf.ends_with(u".ttf") || leaf.ends_with(u".ttc") || leaf.ends_with(u".otf"))
                {
                    result.push_back(std::move(path));
                }
            }

            std::ranges::sort(result, {}, &windows_path::leaf);

            if (result.size() > maximum_entries)
            {
                result.resize(maximum_entries);
            }

            return result;
        }

        // Windows loads the font of its own window buttons first, and then what the registry names. A file that only
        // lies in the folder is no font of a real system, but here it is one.
        std::vector<windows_path> font_files(
            file_system& files,
            registry_manager& registry,
            const windows_path& system_root
        )
        {
            const auto folder = system_root / "Fonts";
            std::vector<windows_path> result{folder / "marlett.ttf"};

            for (const auto& [title, name] : read_strings(registry, fonts_key))
            {
                result.push_back(font_path(name, system_root));
            }

            std::ranges::move(read_folder(files, folder), std::back_inserter(result));

            return result;
        }

        std::pair<std::u16string, std::optional<uint8_t>> split_charset(const std::u16string& text)
        {
            const auto separator = text.rfind(u',');

            if (separator == std::u16string::npos)
            {
                return {text, std::nullopt};
            }

            const auto number = u16_to_u8(text.substr(separator + 1));
            uint8_t charset{};

            const auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), charset);

            if (error != std::errc{} || end != number.data() + number.size())
            {
                return {text, std::nullopt};
            }

            return {text.substr(0, separator), charset};
        }

        std::vector<gdi_font_substitute> read_substitutes(registry_manager& registry)
        {
            std::vector<gdi_font_substitute> result{};

            for (const auto& [from, to] : read_strings(registry, substitutes_key))
            {
                auto [name, charset] = split_charset(from);
                auto [target, target_charset] = split_charset(to);

                if (name.size() <= maximum_name_length && target.size() <= maximum_name_length)
                {
                    result.push_back({
                        .name = std::move(name),
                        .charset = charset,
                        .target = std::move(target),
                        .target_charset = target_charset,
                    });
                }
            }

            return result;
        }

        std::vector<std::u16string> split_strings(const registry_value& value)
        {
            std::vector<std::u16string> result{};
            std::u16string text{};

            for (size_t offset = 0; offset + sizeof(char16_t) <= value.data.size(); offset += sizeof(char16_t))
            {
                char16_t unit{};
                std::memcpy(&unit, value.data.data() + offset, sizeof(unit));

                if (unit != u'\0')
                {
                    text.push_back(unit);
                    continue;
                }

                if (!text.empty())
                {
                    result.push_back(std::exchange(text, {}));
                }
            }

            return result;
        }

        // An entry names a file and mostly a family, as in "MEIRYO.TTC,Meiryo UI,128,96".
        std::u16string linked_family(const std::u16string& entry, const std::vector<gdi_installed_font>& fonts)
        {
            const auto separator = entry.find(u',');
            const auto file = utils::string::to_lower(entry.substr(0, separator));

            if (separator != std::u16string::npos)
            {
                const auto family = entry.substr(separator + 1);
                return gdi_font_key(family.substr(0, family.find(u',')));
            }

            const auto font = std::ranges::find_if(fonts, [&](const gdi_installed_font& candidate) {
                return candidate.path.leaf() == file;
            });

            return font != fonts.end() ? font->description.family_key : std::u16string{};
        }

        std::map<std::u16string, std::vector<std::u16string>> read_links(
            registry_manager& registry,
            const std::vector<gdi_installed_font>& fonts
        )
        {
            const auto key = registry.get_key(utils::path_key{std::filesystem::path{links_key}});

            if (!key)
            {
                return {};
            }

            std::map<std::u16string, std::vector<std::u16string>> result{};

            registry.for_each_value(*key, [&](const registry_value& value) {
                auto& families = result[gdi_font_key(u8_to_u16(value.name))];

                for (const auto& entry : split_strings(value))
                {
                    if (auto family = linked_family(entry, fonts); !family.empty())
                    {
                        families.push_back(std::move(family));
                    }
                }

                return result.size() < maximum_entries;
            });

            return result;
        }
    }

    const gdi_font_substitute* gdi_font_catalog::find_substitute(const std::u16string& key) const
    {
        const auto entry = std::ranges::find_if(this->substitutes, [&](const gdi_font_substitute& candidate) {
            return gdi_font_key(candidate.name) == key;
        });

        return entry != this->substitutes.end() ? &*entry : nullptr;
    }

    bool gdi_font_catalog::has_file(const windows_path& path) const
    {
        return std::ranges::find(this->fonts, path, &gdi_installed_font::path) != this->fonts.end();
    }

    gdi_font_catalog read_font_catalog(
        FT_Library library,
        file_system& files,
        registry_manager& registry,
        const windows_path& system_root
    )
    {
        gdi_font_catalog result{};

        for (const auto& path : font_files(files, registry, system_root))
        {
            if (result.has_file(path))
            {
                continue;
            }

            try
            {
                std::ranges::move(read_fonts(library, files, path), std::back_inserter(result.fonts));
            }
            catch (const std::exception&)
            {
                // A file that is no font is left out, as on Windows.
            }
        }

        result.substitutes = read_substitutes(registry);
        result.linked_families = read_links(registry, result.fonts);

        return result;
    }
}
