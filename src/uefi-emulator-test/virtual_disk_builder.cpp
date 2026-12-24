#include "virtual_disk_builder.hpp"

#include <algorithm>
#include <array>

namespace sogen::test
{
    namespace
    {
        constexpr size_t kilobyte = 0x400;
        constexpr size_t megabyte = 0x100000;

        bool is_empty(const std::span<const uint8_t> data)
        {
            return std::ranges::all_of(data, [](const uint8_t value) { return value == 0; });
        }

        // The bytes of a block of the disk, the last of which may be shorter.
        std::span<const uint8_t> block_of(const bytes& disk, const size_t index, const size_t size)
        {
            return std::span{disk}.subspan(index * size, std::min(size, disk.size() - index * size));
        }

        // The bytes, and behind them what fills the block up and is not the disk's.
        void append(bytes& file, const std::span<const uint8_t> content, const size_t size)
        {
            const auto at = file.size();
            file.resize(at + size, uint8_t{0xDB});
            std::ranges::copy(content, file.begin() + static_cast<ptrdiff_t>(at));
        }

        // --[ VHD
        // ]---------------------------------------------------------------------------------------------------------

        void put_sum(bytes& data, const size_t first, const size_t size, const size_t sum_at)
        {
            uint32_t sum{};

            for (size_t i = 0; i < size; ++i)
            {
                sum += data[first + i];
            }

            put_swapped<uint32_t>(data, first + sum_at, ~sum);
        }

        constexpr uint32_t fixed = 2;
        constexpr uint32_t dynamic = 3;
        constexpr uint32_t differencing = 4;

        bytes make_footer(const bytes& disk, const uint32_t kind)
        {
            bytes footer(512);
            put_text(footer, 0, "conectix");

            put_swapped<uint32_t>(footer, 8, 2);
            put_swapped<uint32_t>(footer, 12, 0x00010000);
            put_swapped<uint64_t>(footer, 16, kind == fixed ? ~uint64_t{} : 512);
            put_swapped<uint64_t>(footer, 40, disk.size());
            put_swapped<uint64_t>(footer, 48, disk.size());
            put_swapped<uint32_t>(footer, 60, kind);

            put_sum(footer, 0, footer.size(), 64);

            return footer;
        }

        // --[ VHDX
        // ]--------------------------------------------------------------------------------------------------------

        using id = std::array<uint8_t, 16>;

        constexpr id
            block_table{0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};

        constexpr id
            metadata{0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};

        constexpr id file_parameters{
            0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
        };

        constexpr id
            disk_size{0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};

        constexpr id logical_sector{
            0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
        };

        void put_crc32c(bytes& data, const size_t first, const size_t size)
        {
            put<uint32_t>(data, first + 4, 0);
            put<uint32_t>(data, first + 4, checksum(data, first, size, 0x82F63B78));
        }
    }

    bytes make_fixed_vhd(const bytes& disk)
    {
        auto file = disk;
        const auto footer = make_footer(disk, fixed);

        file.insert(file.end(), footer.begin(), footer.end());

        return file;
    }

    bytes make_dynamic_vhd(const bytes& disk, const bool has_parent)
    {
        constexpr size_t block_bytes = 512 * kilobyte;
        constexpr size_t table_at = 3 * 512;
        constexpr size_t data_at = 4 * 512;

        const auto blocks = (disk.size() + block_bytes - 1) / block_bytes;
        const auto footer = make_footer(disk, has_parent ? differencing : dynamic);
        bytes file(data_at);

        std::ranges::copy(footer, file.begin());
        put_text(file, 512, "cxsparse");

        put_swapped<uint64_t>(file, 512 + 8, ~uint64_t{});
        put_swapped<uint64_t>(file, 512 + 16, table_at);
        put_swapped<uint32_t>(file, 512 + 24, 0x00010000);
        put_swapped<uint32_t>(file, 512 + 28, static_cast<uint32_t>(blocks));
        put_swapped<uint32_t>(file, 512 + 32, block_bytes);

        put_sum(file, 512, 1024, 36);
        std::fill_n(file.begin() + table_at, 512, uint8_t{0xFF});

        for (auto index = blocks; index-- > 0;)
        {
            const auto content = block_of(disk, index, block_bytes);

            if (is_empty(content))
            {
                continue;
            }

            const auto at = file.size();
            put_swapped<uint32_t>(file, table_at + index * 4, static_cast<uint32_t>(at / 512));
            file.resize(at + 512 + block_bytes, uint8_t{0xDB});
            std::fill_n(file.begin() + static_cast<ptrdiff_t>(at), 512, uint8_t{});

            for (size_t sector = 0; sector < content.size() / 512; ++sector)
            {
                const auto data = content.subspan(sector * 512, 512);

                if (!is_empty(data))
                {
                    file[at + sector / 8] |= static_cast<uint8_t>(0x80 >> (sector % 8));
                    std::ranges::copy(data, file.begin() + static_cast<ptrdiff_t>(at + 512 + sector * 512));
                }
            }
        }

        file.insert(file.end(), footer.begin(), footer.end());

        return file;
    }

    bytes make_vhdx(const bytes& disk, const vhdx_options& options)
    {
        constexpr size_t metadata_at = 2 * megabyte;
        constexpr size_t table_at = 3 * megabyte;
        constexpr size_t data_at = 4 * megabyte;

        bytes file(data_at);
        put_text(file, 0, "vhdxfile");

        // The first header is the older one, and its log is not that of the disk any more.
        const auto put_header = [&](const size_t at, const uint64_t number, const bool has_log, const bool damaged) {
            put_text(file, at, "head");
            put<uint64_t>(file, at + 8, number);
            file[at + 48] = has_log ? 1 : 0;

            put<uint16_t>(file, at + 66, 1);
            put<uint32_t>(file, at + 68, megabyte);
            put<uint64_t>(file, at + 72, megabyte);

            put_crc32c(file, at, 4 * kilobyte);
            file[at + 100] = damaged ? 1 : 0;
        };

        put_header(64 * kilobyte, 7, !options.second_header_damaged, options.first_header_damaged);
        put_header(128 * kilobyte, 8, options.has_log, options.second_header_damaged);

        const auto put_id = [&](const size_t at, const id& value) {
            std::ranges::copy(value, file.begin() + static_cast<ptrdiff_t>(at));
        };

        for (const auto at : {192 * kilobyte, 256 * kilobyte})
        {
            put_text(file, at, "regi");
            put<uint32_t>(file, at + 8, 2);
            put_id(at + 16, block_table);
            put<uint64_t>(file, at + 32, table_at);
            put<uint32_t>(file, at + 40, megabyte);
            put_id(at + 48, metadata);
            put<uint64_t>(file, at + 64, metadata_at);
            put<uint32_t>(file, at + 72, megabyte);
            put_crc32c(file, at, 64 * kilobyte);
        }

        put_text(file, metadata_at, "metadata");
        put<uint16_t>(file, metadata_at + 10, 3);

        const auto put_item = [&](const size_t index, const id& name, const uint32_t size) {
            const auto at = metadata_at + index * 32;
            put_id(at, name);
            put<uint32_t>(file, at + 16, static_cast<uint32_t>(64 * kilobyte + index * 8));
            put<uint32_t>(file, at + 20, size);

            return metadata_at + 64 * kilobyte + index * 8;
        };

        const auto parameters = put_item(1, file_parameters, 8);
        put<uint32_t>(file, parameters, megabyte);
        put<uint32_t>(file, parameters + 4, options.flags);
        put<uint64_t>(file, put_item(2, disk_size, 8), disk.size());
        put<uint32_t>(file, put_item(3, logical_sector, 4), options.sector_size);

        constexpr uint64_t is_zero = 2;
        constexpr uint64_t is_there = 6;

        for (auto index = (disk.size() + megabyte - 1) / megabyte; index-- > 0;)
        {
            const auto content = block_of(disk, index, megabyte);
            const auto at = file.size();

            put<uint64_t>(file, table_at + index * 8, is_empty(content) ? index % 2 * is_zero : at | is_there);

            if (!is_empty(content))
            {
                file.resize(at + megabyte, uint8_t{0xDB});
                std::ranges::copy(content, file.begin() + static_cast<ptrdiff_t>(at));
            }
        }

        return file;
    }

    bytes make_vdi(const bytes& disk, const bool has_parent)
    {
        constexpr size_t block_bytes = 256 * kilobyte;
        constexpr size_t table_at = 512;
        constexpr size_t data_at = 1024;
        constexpr uint32_t never_written = 0xFFFFFFFF;
        constexpr uint32_t is_zero = 0xFFFFFFFE;

        const auto blocks = (disk.size() + block_bytes - 1) / block_bytes;
        bytes file(data_at);

        put_text(file, 0, "<<< Oracle VM VirtualBox Disk Image >>>\n");

        put<uint32_t>(file, 0x40, 0xBEDA107F);
        put<uint32_t>(file, 0x44, 0x00010001);
        put<uint32_t>(file, 0x48, 0x190);
        put<uint32_t>(file, 0x4C, has_parent ? 4 : 1);
        put<uint32_t>(file, 0x154, table_at);
        put<uint32_t>(file, 0x158, data_at);
        put<uint32_t>(file, 0x168, 512);
        put<uint64_t>(file, 0x170, disk.size());
        put<uint32_t>(file, 0x178, block_bytes);
        put<uint32_t>(file, 0x180, static_cast<uint32_t>(blocks));

        uint32_t written{};

        for (auto index = blocks; index-- > 0;)
        {
            const auto content = block_of(disk, index, block_bytes);

            if (is_empty(content))
            {
                put<uint32_t>(file, table_at + index * 4, index % 2 != 0 ? is_zero : never_written);
                continue;
            }

            put<uint32_t>(file, table_at + index * 4, written++);
            append(file, content, block_bytes);
        }

        put<uint32_t>(file, 0x184, written);

        return file;
    }

    bytes make_qcow2(const bytes& disk, const qcow2_options& options)
    {
        constexpr size_t cluster = 4 * kilobyte;
        constexpr size_t entries = cluster / 8;
        constexpr size_t first_table = cluster;
        constexpr uint64_t is_used = uint64_t{1} << 63;
        constexpr uint64_t is_compressed = uint64_t{1} << 62;
        constexpr uint64_t is_zero = 1;

        const auto tables = (disk.size() + entries * cluster - 1) / (entries * cluster);
        bytes file(2 * cluster);

        put_text(file, 0, "QFI\xFB");

        put_swapped<uint32_t>(file, 4, 3);
        put_swapped<uint64_t>(file, 8, options.has_parent ? 104 : 0);
        put_swapped<uint32_t>(file, 20, 12);
        put_swapped<uint64_t>(file, 24, disk.size());
        put_swapped<uint32_t>(file, 32, options.is_encrypted ? 1 : 0);
        put_swapped<uint32_t>(file, 36, static_cast<uint32_t>(tables));
        put_swapped<uint64_t>(file, 40, first_table);
        put_swapped<uint64_t>(file, 72, options.features);
        put_swapped<uint32_t>(file, 96, 4);
        put_swapped<uint32_t>(file, 100, 104);

        for (auto table = tables; table-- > 0;)
        {
            bytes own(cluster);

            for (auto index = entries; index-- > 0;)
            {
                const auto place = table * entries + index;

                if (place * cluster >= disk.size())
                {
                    continue;
                }

                const auto content = block_of(disk, place, cluster);

                if (is_empty(content))
                {
                    // It may have a place in the file all the same.
                    put_swapped<uint64_t>(own, index * 8, index % 2 * (cluster | is_zero));
                    continue;
                }

                put_swapped<uint64_t>(own, index * 8, file.size() | is_used);
                append(file, content, cluster);
            }

            if (options.is_compressed)
            {
                put_swapped<uint64_t>(own, 0, cluster | is_compressed);
            }

            put_swapped<uint64_t>(file, first_table + table * 8, file.size() | is_used);
            append(file, own, cluster);
        }

        return file;
    }

    std::string make_vmdk_text(const std::string_view parts, const bool has_parent)
    {
        return "# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID="
            + std::string{has_parent ? "87654321" : "ffffffff"} + "\ncreateType=\"custom\"\n\n# Extent description\n"
            + std::string{parts} + "\n# The Disk Data Base\n#DDB\n\nddb.adapterType = \"lsilogic\"\n";
    }

    // The places in the file are numbers of sectors.
    bytes make_sparse_vmdk(const std::span<const uint8_t> part, const std::string_view text, const bool is_compressed)
    {
        constexpr size_t grain = 16;
        constexpr size_t grain_bytes = grain * 512;
        constexpr size_t grains_of_a_table = 512;
        constexpr size_t table_sectors = grains_of_a_table * 4 / 512;
        constexpr size_t text_sectors = 4;
        constexpr size_t directory_at = 1 + text_sectors;
        constexpr uint32_t has_zero_grains = 4;
        constexpr uint32_t has_compressed_grains = 0x10000;

        const auto grains = (part.size() + grain_bytes - 1) / grain_bytes;
        const auto tables = (grains + grains_of_a_table - 1) / grains_of_a_table;
        const auto data_at = (directory_at + 1 + tables * table_sectors + grain - 1) / grain * grain;
        bytes file(data_at * 512);

        put_text(file, 0, "KDMV");

        put<uint32_t>(file, 4, 1);
        put<uint32_t>(file, 8, 1 | has_zero_grains | (is_compressed ? has_compressed_grains : 0));
        put<uint64_t>(file, 12, part.size() / 512);
        put<uint64_t>(file, 20, grain);
        put<uint64_t>(file, 28, text.empty() ? 0 : 1);
        put<uint64_t>(file, 36, text.empty() ? 0 : text_sectors);
        put<uint32_t>(file, 44, grains_of_a_table);
        put<uint64_t>(file, 56, directory_at);
        put<uint64_t>(file, 64, data_at);

        put_text(file, 512, text);

        for (size_t table = 0; table < tables; ++table)
        {
            put<uint32_t>(
                file, directory_at * 512 + table * 4, static_cast<uint32_t>(directory_at + 1 + table * table_sectors)
            );
        }

        for (auto index = grains; index-- > 0;)
        {
            const auto entry = (directory_at + 1) * 512 + index * 4;

            const auto content = part.subspan(
                index * grain_bytes, std::min(grain_bytes, part.size() - index * grain_bytes)
            );

            if (is_empty(content))
            {
                put<uint32_t>(file, entry, static_cast<uint32_t>(index % 2));
                continue;
            }

            put<uint32_t>(file, entry, static_cast<uint32_t>(file.size() / 512));
            append(file, content, grain_bytes);
        }

        return file;
    }
}
