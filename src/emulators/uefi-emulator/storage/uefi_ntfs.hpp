#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace sogen::uefi::ntfs
{
    // An NTFS volume that holds the files of a directory of the host, as what makes it up: by the sector of the volume
    // each begins at, the structures of the file system, the stretches that are one byte over and over, the files of
    // the host that the rest is read from when it is asked for, and whose sectors are whose.
    struct volume
    {
        uint64_t sectors{};
        std::map<uint64_t, std::vector<std::byte>> made{};
        std::map<uint64_t, std::pair<uint64_t, std::byte>> filled{};
        std::map<uint64_t, std::pair<std::filesystem::path, uint64_t>> files{};
        std::map<uint64_t, std::pair<uint64_t, std::string>> owners{};
    };

    // The volume of a partition that begins `hidden_sectors` into its disk, with so many MiB free beyond the eighth
    // of the files' size that it has anyway. No more than `most_files` files and directories are taken.
    volume make_volume(
        const std::filesystem::path& directory,
        uint64_t hidden_sectors,
        uint64_t free_megabytes,
        size_t most_files
    );
}
