#include "uefi_network_files.hpp"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <ranges>
#include <string>

namespace sogen::uefi
{
    std::optional<std::vector<uint8_t>> read_shared_file(const std::filesystem::path& directory, const std::string_view path)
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
        return stream.is_open() ? std::optional{std::vector<uint8_t>{std::istreambuf_iterator<char>{stream}, {}}} : std::nullopt;
    }

    std::optional<std::vector<uint8_t>> page_of(const std::filesystem::path& directory, const std::string_view server,
                                                const std::string_view request)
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
}
