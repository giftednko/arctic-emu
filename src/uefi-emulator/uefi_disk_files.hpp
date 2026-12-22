#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

namespace sogen::uefi
{
    // Sectors of a disk that lie one behind the other in a file of the host.
    struct disk_stretch
    {
        uint64_t sector{};
        uint64_t offset{};
        uint64_t size{};
    };

    struct disk_layout
    {
        uint64_t sectors{};
        // In the order of the sectors. The disk has zeros between them.
        std::vector<disk_stretch> stretches{};
    };

    // Whether a file is one a virtual machine keeps its disk in: a VHD or a VHDX.
    bool is_virtual_disk_file(const std::filesystem::path& file);

    // Where such a file has the sectors of the disk. Throws when it cannot be used, with the reason.
    disk_layout read_virtual_disk_file(const std::filesystem::path& file);
}
