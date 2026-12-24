#include "uefi_disk_source.hpp"

#include <algorithm>
#include <bit>

// The Virtual Hard Disk Image Format Specification 1.0.

namespace sogen::uefi::vhd
{
    namespace
    {
        constexpr std::string_view cookie{"conectix"};
        constexpr size_t footer_bytes = 512;
        constexpr size_t header_bytes = 1024;
        constexpr uint32_t not_there = 0xFFFFFFFF;

        enum class kind : uint32_t
        {
            fixed = 2,
            dynamic = 3,
            differencing = 4,
        };

        // The complement of the sum of all bytes but those of the sum itself.
        bool is_whole(const file_view data, const size_t sum_at)
        {
            uint32_t sum{};

            for (size_t i = 0; i < data.size(); ++i)
            {
                sum += i - sum_at < sizeof(sum) ? 0 : std::to_integer<uint32_t>(data[i]);
            }

            return ~sum == get_swapped_field<uint32_t>(data, sum_at);
        }

        // It is the last sector of the file. A disk that grows has a copy in the first, for when the last is damaged.
        file_bytes read_footer(disk_source& file)
        {
            constexpr size_t sum_at = 64;

            for (const auto offset : {file.size() - footer_bytes, uint64_t{}})
            {
                auto footer = file.read(offset, footer_bytes);

                if (has_text(footer, 0, cookie) && is_whole(footer, sum_at))
                {
                    return footer;
                }
            }

            return {};
        }

        // The sectors of a block are there where the bits in front of it say so, the highest bit of a byte first.
        void add_block(
            disk_layout& layout,
            disk_source& file,
            const uint64_t first,
            const uint64_t offset,
            const uint64_t sectors,
            const uint64_t bitmap_bytes
        )
        {
            const auto bitmap = file.need(offset, bitmap_bytes);

            for (uint64_t i = 0; i < sectors; ++i)
            {
                if ((std::to_integer<uint32_t>(bitmap[static_cast<size_t>(i / 8)]) & (0x80U >> (i % 8))) != 0)
                {
                    file.add(layout, first + i, offset + bitmap_bytes + i * disk_sector_bytes, disk_sector_bytes);
                }
            }
        }
    }

    bool is_one(disk_source& file)
    {
        return file.size() >= 2 * footer_bytes
            && (has_text(file.read(file.size() - footer_bytes, cookie.size()), 0, cookie)
                || has_text(file.read(0, cookie.size()), 0, cookie));
    }

    disk_layout read(disk_source& file)
    {
        constexpr size_t header_at = 16;
        constexpr size_t size_at = 48;
        constexpr size_t kind_at = 60;

        const auto footer = read_footer(file);
        file.require(!footer.empty(), "is damaged: neither copy of its footer is whole");

        const auto disk_bytes = get_swapped_field<uint64_t>(footer, size_at);
        const auto how = static_cast<kind>(get_swapped_field<uint32_t>(footer, kind_at));

        file.require(how != kind::differencing, differs_from_another);
        file.require(how == kind::fixed || how == kind::dynamic, "is of a kind that is not known");

        auto layout = file.make_disk(disk_bytes);

        if (how == kind::fixed)
        {
            file.require(disk_bytes <= file.size() - footer_bytes, "is damaged: it is shorter than its disk");
            file.add(layout, 0, 0, disk_bytes);

            return layout;
        }

        constexpr size_t table_at = 16;
        constexpr size_t entries_at = 28;
        constexpr size_t block_at = 32;
        constexpr size_t sum_at = 36;

        const auto header = file.need(get_swapped_field<uint64_t>(footer, header_at), header_bytes);

        file.require(
            has_text(header, 0, "cxsparse") && is_whole(header, sum_at),
            "is damaged: the header of its table is not whole"
        );

        const auto block_sectors = uint64_t{get_swapped_field<uint32_t>(header, block_at)} / disk_sector_bytes;
        const auto entries = uint64_t{get_swapped_field<uint32_t>(header, entries_at)};

        file.require(
            block_sectors != 0 && entries >= (layout.sectors + block_sectors - 1) / block_sectors,
            "is damaged: its table has no place for the whole disk"
        );

        const auto bitmap_bytes = (block_sectors + 8 * disk_sector_bytes - 1) / (8 * disk_sector_bytes)
            * disk_sector_bytes;

        const auto table = file.need(get_swapped_field<uint64_t>(header, table_at), entries * sizeof(uint32_t));

        for (uint64_t first = 0, index = 0; first < layout.sectors; first += block_sectors, ++index)
        {
            const auto place = get_swapped_field<uint32_t>(table, static_cast<size_t>(index * sizeof(uint32_t)));

            if (place != not_there)
            {
                add_block(
                    layout,
                    file,
                    first,
                    place * disk_sector_bytes,
                    std::min(block_sectors, layout.sectors - first),
                    bitmap_bytes
                );
            }
        }

        return layout;
    }
}
