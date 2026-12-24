#pragma once

#include "../state/uefi_archive.hpp"
#include "../uefi_layout.hpp"

#include <cstddef>
#include <functional>
#include <span>
#include <vector>

namespace sogen::uefi
{
    // A part of a disk that has a place of its own on it, as the disk itself says where they are.
    struct partition
    {
        enum class table : uint8_t
        {
            // A GUID partition table (UEFI 2.10, 5.3).
            gpt,
            // A master boot record (5.2.1).
            mbr,
            // The boot catalog of a CD (El Torito), whose entries are images of disks.
            cd,
        };

        table kind{};

        // From one on, and for a CD from zero: the place of its entry in the table.
        uint32_t number{};
        uint64_t first_sector{};
        uint64_t sectors{};

        // Of a GUID partition table.
        guid type{};

        // Of a master boot record: the type, and what tells the disk from another.
        uint8_t mbr_type{};
        uint32_t disk_signature{};

        // What tells it from another partition: of a GUID partition table.
        guid id{};

        // The entry as it stands in the table.
        std::vector<std::byte> entry{};

        // Whether a firmware looks for what it starts here.
        bool is_system() const;

        friend auto fields_of(archive::is<partition> auto& value)
        {
            auto& [kind, number, first_sector, sectors, type, mbr_type, disk_signature, id, entry] = value;
            return std::tie(kind, number, first_sector, sectors, type, mbr_type, disk_signature, id, entry);
        }
    };

    // Whole sectors of 512 bytes, from a sector of the disk on. False where they are not all on the disk.
    using sector_reader = std::function<bool(uint64_t sector, std::span<std::byte> data)>;

    // The partitions of a disk with so many sectors. None when it has no table, or one in which something is wrong.
    std::vector<partition> read_partitions(uint64_t sectors, const sector_reader& read);

    // The images of the boot catalog of a CD (El Torito) that are for a machine with this firmware.
    std::vector<partition> read_boot_catalog(uint64_t sectors, const sector_reader& read);
}
