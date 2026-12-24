#include "uefi_volume.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>

namespace sogen::uefi
{
    namespace
    {
        constexpr char16_t separator = u'\\';

        std::u16string path_below(const volume_file& directory, const std::u16string_view name)
        {
            auto path = directory.is_root() ? std::u16string{} : directory.path;
            path += separator;
            path += name;

            return path;
        }

        // A name as the driver takes it: blanks in front and blanks and dots at the end do not count. Empty for what is
        // no name.
        std::u16string_view clean_name(std::u16string_view name)
        {
            constexpr size_t longest = 255;
            constexpr std::u16string_view never{u"\"*/:<>?\\|"};

            name.remove_prefix(std::min(name.find_first_not_of(u' '), name.size()));

            const auto last = name.find_last_not_of(u" .");
            name = last == std::u16string_view::npos ? std::u16string_view{} : name.substr(0, last + 1);

            const auto wrong = std::ranges::any_of(name, [&](const char16_t unit) {
                return unit < 0x20 || never.find(unit) != std::u16string_view::npos;
            });

            return wrong || name.size() > longest ? std::u16string_view{} : name;
        }

        class host_volume final : public file_volume
        {
          public:
            explicit host_volume(std::filesystem::path directory)
                : directory_(std::move(directory))
            {
            }

            volume_details details() const override
            {
                constexpr uint64_t megabyte = 0x100000;
                return {.label = u"EFI", .size = 100 * megabyte, .free = 0, .block = 0x1000, .read_only = true};
            }

            std::optional<volume_file> find(const volume_file& directory, const std::u16string_view name) const override
            {
                std::error_code error{};

                for (const auto& entry : std::filesystem::directory_iterator(openable(this->host_of(directory)), error))
                {
                    const auto candidate = entry.path().filename().u16string();

                    if (same_name(candidate, name))
                    {
                        std::error_code ignored{};

                        return volume_file{
                            .path = path_below(directory, candidate),
                            .directory = entry.is_directory(ignored),
                        };
                    }
                }

                return std::nullopt;
            }

            std::vector<file_details> list(const volume_file& directory) const override
            {
                std::vector<file_details> files{};
                std::error_code error{};

                for (const auto& entry : std::filesystem::directory_iterator(openable(this->host_of(directory)), error))
                {
                    std::error_code ignored{};

                    files.push_back(this->describe(
                        volume_file{
                            .path = path_below(directory, entry.path().filename().u16string()),
                            .directory = entry.is_directory(ignored),
                        }
                    ));
                }

                std::ranges::sort(files, {}, &file_details::name);

                return files;
            }

            file_details describe(const volume_file& file) const override
            {
                const auto host = openable(this->host_of(file));
                std::error_code error{};
                file_details details{};

                details.name = file.name();
                details.size = file.directory ? 0 : std::filesystem::file_size(host, error);

                if (error)
                {
                    throw volume_error{device_error};
                }

                constexpr uint64_t block = 0x1000;

                details.space = (details.size + block - 1) & ~(block - 1);
                details.attributes = file.directory ? file::attribute_directory : file::attribute_archive;

                const auto written = std::filesystem::last_write_time(host, error);

                // A file whose time the host does not tell has the one that files of the FAT volume have.
                const auto known = error
                    ? std::chrono::system_clock::time_point{std::chrono::sys_days{std::chrono::January / 1 / 2026}}
                    : std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                          std::chrono::clock_cast<std::chrono::system_clock>(written)
                      );

                details.created = details.accessed = details.modified = to_time(known);

                return details;
            }

            void read(const volume_file& file, const uint64_t offset, const std::span<std::byte> data) const override
            {
                std::ifstream stream(openable(this->host_of(file)), std::ios::binary);
                stream.seekg(static_cast<std::streamoff>(offset));
                stream.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));

                if (!stream || stream.gcount() != static_cast<std::streamsize>(data.size()))
                {
                    throw volume_error{device_error};
                }
            }

          private:
            std::filesystem::path directory_{};

            std::filesystem::path host_of(const volume_file& file) const
            {
                auto below = file.path.substr(1);
                std::ranges::replace(below, separator, u'/');

                return below.empty() ? this->directory_ : this->directory_ / std::filesystem::path{below};
            }
        };
    }

    // --[ What a volume to read from does not do
    // ]----------------------------------------------------------------------

    volume_file file_volume::create(
        const volume_file& /*directory*/,
        const std::u16string_view /*name*/,
        const uint64_t /*attributes*/,
        const time& /*now*/
    )
    {
        throw volume_error{write_protected};
    }

    void file_volume::write(
        const volume_file& /*file*/,
        const uint64_t /*offset*/,
        const std::span<const std::byte> /*data*/,
        const time& /*now*/
    )
    {
        throw volume_error{write_protected};
    }

    void file_volume::resize(const volume_file& /*file*/, const uint64_t /*size*/, const time& /*now*/)
    {
        throw volume_error{write_protected};
    }

    void file_volume::change(const volume_file& /*file*/, const file_details& /*wanted*/)
    {
        throw volume_error{write_protected};
    }

    volume_file file_volume::
        move(const volume_file& /*file*/, const volume_file& /*directory*/, const std::u16string_view /*name*/)
    {
        throw volume_error{write_protected};
    }

    void file_volume::remove(const volume_file& /*file*/)
    {
        throw volume_error{write_protected};
    }

    void file_volume::set_label(const std::u16string_view /*label*/)
    {
        throw volume_error{write_protected};
    }

    std::unique_ptr<file_volume> make_host_volume(std::filesystem::path directory)
    {
        return std::make_unique<host_volume>(std::move(directory));
    }

    // --[ Paths ]-----------------------------------------------------------------------------------------------------

    bool same_name(const std::u16string_view a, const std::u16string_view b)
    {
        return std::ranges::equal(a, b, {}, to_capital, to_capital);
    }

    located_file locate(const file_volume& volume, const volume_file& from, std::u16string_view path)
    {
        located_file found{.result = invalid_parameter, .file = from};

        if (path.empty())
        {
            return found;
        }

        found.names_directory = path.back() == separator;

        if (path.front() == separator)
        {
            found.file = {};
        }

        for (;;)
        {
            path.remove_prefix(std::min(path.find_first_not_of(separator), path.size()));

            if (path.empty())
            {
                break;
            }

            const auto part = path.substr(0, path.find(separator));
            path.remove_prefix(part.size());

            if (part == u".")
            {
                continue;
            }

            if (part == u"..")
            {
                if (found.file.is_root())
                {
                    return found;
                }

                // The way to the directory above is the path without its last name.
                const auto above = found.file.path.substr(0, found.file.path.rfind(separator));
                auto parent = above.empty() ? located_file{.file = {}} : locate(volume, {}, above);

                if (parent.result != success)
                {
                    return parent;
                }

                found.file = std::move(parent.file);

                continue;
            }

            const auto name = clean_name(part);

            if (name.empty())
            {
                return found;
            }

            found.result = not_found;

            if (!found.file.directory)
            {
                return found;
            }

            auto next = volume.find(found.file, name);

            if (!next)
            {
                if (path.find_first_not_of(separator) == std::u16string_view::npos)
                {
                    found.missing = name;
                }

                return found;
            }

            found.file = std::move(*next);
            found.result = invalid_parameter;
        }

        found.result = found.names_directory && !found.file.directory ? not_found : success;

        return found;
    }
}
