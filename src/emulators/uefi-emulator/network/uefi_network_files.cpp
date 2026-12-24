#include "uefi_network_files.hpp"
#include "../state/uefi_fingerprint.hpp"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <map>
#include <ranges>
#include <string>
#include <utility>

namespace sogen::uefi
{
    std::optional<std::vector<uint8_t>> read_shared_file(
        const std::filesystem::path& directory,
        const std::string_view path
    )
    {
        auto file = directory;
        std::string slashes{path};

        std::ranges::replace(slashes, '\\', '/');

        for (const auto part : slashes | std::views::split('/'))
        {
            const std::string_view name{part.begin(), part.end()};

            // A colon would name a drive or a stream of a file of the host.
            if (name == ".." || name.find_first_of(std::string_view{":\0", 2}) != std::string_view::npos)
            {
                return std::nullopt;
            }

            file /= std::u8string{name.begin(), name.end()};
        }

        std::error_code error{};
        std::ifstream stream{};

        if (is_regular_file(file, error))
        {
            stream.open(file, std::ios::binary);
        }

        return stream.is_open() ? std::optional{std::vector<uint8_t>{std::istreambuf_iterator<char>{stream}, {}}}
                                : std::nullopt;
    }

    std::optional<std::vector<uint8_t>> page_of(
        const std::filesystem::path& directory,
        const std::string_view server,
        const std::string_view request
    )
    {
        if (directory.empty())
        {
            return std::nullopt;
        }

        std::string path{request.substr(0, request.find('?'))};

        if (path.empty() || path.ends_with('/'))
        {
            path += "index.html";
        }

        const auto name = server.substr(0, server.find(':'));
        auto page = name.empty() ? std::nullopt : read_shared_file(directory, std::string{name} + '/' + path);

        return page ? page : read_shared_file(directory, path);
    }

    uint64_t fingerprint_of_files(const std::filesystem::path& directory)
    {
        if (directory.empty())
        {
            return 0;
        }

        // A file system hands out what is in a directory in an order of its own.
        std::map<std::u8string, std::pair<uint64_t, int64_t>> files{};
        std::error_code error{};
        const std::filesystem::recursive_directory_iterator end{};

        for (std::filesystem::recursive_directory_iterator entry{
                 directory,
                 std::filesystem::directory_options::skip_permission_denied,
                 error,
             };
             !error && entry != end;
             entry.increment(error))
        {
            std::error_code unknown{};

            if (entry->is_regular_file(unknown))
            {
                files.emplace(
                    entry->path().lexically_relative(directory).generic_u8string(),
                    std::pair{entry->file_size(unknown), entry->last_write_time(unknown).time_since_epoch().count()}
                );
            }
        }

        fingerprint result{};

        for (const auto& [path, details] : files)
        {
            result.add(uint64_t{path.size()});
            result.add(std::as_bytes(std::span{path}));
            result.add(details.first);
            result.add(details.second);
        }

        return result.value();
    }
}
