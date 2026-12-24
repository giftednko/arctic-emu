#include "uefi_disk_source.hpp"

#include <algorithm>

// The disk of a QEMU (docs/interop/qcow2.rst there), versions 2 and 3.

namespace sogen::uefi::qcow2
{
    namespace
    {
        constexpr std::string_view signature{"QFI\xFB"};

        // The bits of an entry that say where in the file a cluster is.
        constexpr uint64_t place_mask = 0x00FFFFFFFFFFFE00;

        // Refuses what the header says of the file that the firmware cannot follow.
        void check(disk_source& file, const file_view header)
        {
            constexpr size_t version_at = 4;
            constexpr size_t backing_file_at = 8;
            constexpr size_t encryption_at = 32;
            constexpr size_t features_at = 72;

            // Two that change nothing for whoever only reads: the counts of the references are not up to date, and
            // compressed clusters are so by another method.
            constexpr uint64_t harmless_features = 0x1 | 0x8;
            constexpr uint64_t has_other_file = 0x4;

            const auto version = get_swapped_field<uint32_t>(header, version_at);
            file.require(version == 2 || version == 3, "is of a version that is not known");
            file.require(get_swapped_field<uint64_t>(header, backing_file_at) == 0, differs_from_another);
            file.require(get_swapped_field<uint32_t>(header, encryption_at) == 0, "is encrypted");

            const auto features = version == 2 ? 0 : get_swapped_field<uint64_t>(header, features_at);

            file.require(
                (features & has_other_file) == 0,
                "has its sectors in another file, which the firmware does not look for"
            );

            file.require((features & ~harmless_features) == 0, "is damaged, or has features that are not known");
        }
    }

    bool is_one(disk_source& file)
    {
        return has_text(file.read(0, signature.size()), 0, signature);
    }

    disk_layout read(disk_source& file)
    {
        constexpr uint64_t header_bytes = 80;
        constexpr size_t cluster_bits_at = 20;
        constexpr size_t disk_bytes_at = 24;
        constexpr size_t tables_at = 36;
        constexpr size_t first_table_at = 40;
        constexpr uint32_t least_cluster_bits = 9;
        constexpr uint32_t most_cluster_bits = 21;
        constexpr uint64_t compressed = uint64_t{1} << 62;
        constexpr uint64_t is_zero = 1;

        const auto header = file.need(0, header_bytes);
        check(file, header);

        const auto disk_bytes = get_swapped_field<uint64_t>(header, disk_bytes_at);
        const auto cluster_bits = get_swapped_field<uint32_t>(header, cluster_bits_at);

        file.require(
            cluster_bits >= least_cluster_bits && cluster_bits <= most_cluster_bits,
            "is damaged: its clusters have no size they can have"
        );

        const auto cluster_bytes = uint64_t{1} << cluster_bits;

        // A disk may end within a sector here, and is a whole one longer for the machine.
        auto layout = file.make_disk((disk_bytes + disk_sector_bytes - 1) / disk_sector_bytes * disk_sector_bytes);

        // The first table leads to those that lead to the clusters, each a cluster itself.
        const auto entries = cluster_bytes / sizeof(uint64_t);
        const auto tables = uint64_t{get_swapped_field<uint32_t>(header, tables_at)};
        const auto bytes_of_a_table = entries * cluster_bytes;

        file.require(
            tables >= (disk_bytes + bytes_of_a_table - 1) / bytes_of_a_table,
            "is damaged: its table has no place for the whole disk"
        );

        const auto first_table = file.need(
            get_swapped_field<uint64_t>(header, first_table_at), tables * sizeof(uint64_t)
        );

        for (uint64_t index = 0; index * bytes_of_a_table < disk_bytes; ++index)
        {
            const auto where = get_swapped_field<uint64_t>(first_table, static_cast<size_t>(index * sizeof(uint64_t)))
                & place_mask;

            if (where == 0)
            {
                continue;
            }

            const auto table = file.need(where, cluster_bytes);

            for (uint64_t i = 0; i < entries && index * bytes_of_a_table + i * cluster_bytes < disk_bytes; ++i)
            {
                const auto entry = get_swapped_field<uint64_t>(table, static_cast<size_t>(i * sizeof(uint64_t)));
                file.require((entry & compressed) == 0, is_compressed);

                const auto offset = entry & place_mask;

                if (offset == 0 || (entry & is_zero) != 0)
                {
                    continue;
                }

                // The last cluster of the file may be cut off behind what was written to it.
                file.require(offset < file.size(), "is damaged: a block of it is cut off");

                const auto first = index * bytes_of_a_table + i * cluster_bytes;

                file.add(
                    layout,
                    first / disk_sector_bytes,
                    offset,
                    std::min({cluster_bytes, layout.sectors * disk_sector_bytes - first, file.size() - offset})
                );
            }
        }

        return layout;
    }
}
