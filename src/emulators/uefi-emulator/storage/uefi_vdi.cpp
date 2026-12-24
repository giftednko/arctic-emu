#include "uefi_disk_source.hpp"

#include <algorithm>

// The disk of a VirtualBox (VDI 1.1).

namespace sogen::uefi::vdi
{
    bool is_one(disk_source& file)
    {
        constexpr size_t signature_at = 64;
        constexpr uint32_t signature = 0xBEDA107F;

        const auto head = file.read(signature_at, sizeof(signature));

        return !head.empty() && get_field<uint32_t>(head, 0) == signature;
    }

    disk_layout read(disk_source& file)
    {
        constexpr uint64_t header_bytes = 0x190;
        constexpr size_t version_at = 0x44;
        constexpr size_t kind_at = 0x4C;
        constexpr size_t table_at = 0x154;
        constexpr size_t data_at = 0x158;
        constexpr size_t disk_bytes_at = 0x170;
        constexpr size_t block_bytes_at = 0x178;
        constexpr size_t extra_bytes_at = 0x17C;
        constexpr size_t blocks_at = 0x180;
        constexpr uint16_t major_version = 1;
        constexpr uint32_t dynamic = 1;
        constexpr uint32_t fixed = 2;
        constexpr uint32_t differencing = 4;

        // The entries of blocks that were never written, or are zeros.
        constexpr uint32_t least_empty = 0xFFFFFFFE;

        const auto header = file.need(0, header_bytes);
        const auto kind = get_field<uint32_t>(header, kind_at);

        file.require(kind != differencing, differs_from_another);

        file.require(
            get_field<uint32_t>(header, version_at) >> 16 == major_version && (kind == dynamic || kind == fixed),
            "is of a kind that is not known"
        );

        const auto disk_bytes = get_field<uint64_t>(header, disk_bytes_at);
        auto layout = file.make_disk(disk_bytes);
        const auto block_bytes = uint64_t{get_field<uint32_t>(header, block_bytes_at)};
        const auto extra_bytes = uint64_t{get_field<uint32_t>(header, extra_bytes_at)};
        const auto blocks = uint64_t{get_field<uint32_t>(header, blocks_at)};

        file.require(
            block_bytes != 0 && block_bytes % disk_sector_bytes == 0
                && blocks >= (disk_bytes + block_bytes - 1) / block_bytes,
            "is damaged: its table has no place for the whole disk"
        );

        const auto table = file.need(get_field<uint32_t>(header, table_at), blocks * sizeof(uint32_t));

        for (uint64_t block = 0; block * block_bytes < disk_bytes; ++block)
        {
            const auto place = get_field<uint32_t>(table, static_cast<size_t>(block * sizeof(uint32_t)));

            if (place < least_empty)
            {
                file.add(
                    layout,
                    block * block_bytes / disk_sector_bytes,
                    get_field<uint32_t>(header, data_at) + place * (extra_bytes + block_bytes) + extra_bytes,
                    std::min(block_bytes, disk_bytes - block * block_bytes)
                );
            }
        }

        return layout;
    }
}
