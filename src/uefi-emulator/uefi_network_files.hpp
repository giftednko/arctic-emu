#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string_view>
#include <vector>

namespace sogen::uefi
{
    // A file of a directory that a server of the emulated network hands out, by its path from there as it was asked
    // for, or nothing for one that is not there or would lead out of the directory.
    std::optional<std::vector<uint8_t>> read_shared_file(const std::filesystem::path& directory, std::string_view path);

    // The page a server has for the path of a request: of the directory with the server's name in the shared one, or
    // else of that itself, and index.html for a path that names a directory. An empty path of the directory shares
    // nothing.
    std::optional<std::vector<uint8_t>> page_of(
        const std::filesystem::path& directory,
        std::string_view server,
        std::string_view request
    );

    // What tells the files of such a directory from others, and from the same ones after a change: where they are in
    // it, their sizes, and when each was written. What a link in it leads to is not looked at. 0 for no directory.
    uint64_t fingerprint_of_files(const std::filesystem::path& directory);
}
