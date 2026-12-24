#pragma once

#include <cstdint>
#include <filesystem>
#include <vector>

namespace sogen::uefi
{
    // Sectors of a disk that lie one behind the other in a file of the host.
    struct disk_stretch
    {
        uint64_t sector{};

        // In which of the layout's files, and where in it.
        size_t file{};
        uint64_t offset{};
        uint64_t size{};
    };

    struct disk_layout
    {
        uint64_t sectors{};
        std::vector<std::filesystem::path> files{};

        // In the order of the sectors. The disk has zeros between them.
        std::vector<disk_stretch> stretches{};
    };

    // Whether a file is one a virtual machine keeps its disk in: a VHD, a VHDX, a VMDK, a VDI or a QCOW2.
    bool is_virtual_disk_file(const std::filesystem::path& file);

    // Where such a file, or those it names, have the sectors of the disk. Throws when it cannot be used, with the
    // reason.
    disk_layout read_virtual_disk_file(const std::filesystem::path& file);
}
