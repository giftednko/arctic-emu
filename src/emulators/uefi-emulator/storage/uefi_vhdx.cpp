#include "uefi_disk_source.hpp"
#include "../uefi_layout.hpp"

#include <algorithm>
#include <bit>

// MS-VHDX, the file of a virtual disk of Hyper-V.

namespace sogen::uefi::vhdx
{
    namespace
    {
        constexpr std::string_view signature{"vhdxfile"};
        constexpr guid block_table{0x2DC27766, 0xF623, 0x4200, {0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08}};
        constexpr guid metadata{0x8B7CA206, 0x4790, 0x4B9A, {0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E}};
        constexpr guid file_parameters{0xCAA16737, 0xFA36, 0x4D43, {0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B}};
        constexpr guid disk_size{0x2FA54224, 0xCD1B, 0x4876, {0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8}};
        constexpr guid logical_sector{0x8141BF1D, 0xA96F, 0x4709, {0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F}};

        struct region
        {
            uint64_t offset{};
            uint64_t size{};
        };

        // CRC-32C, with the four bytes of the checksum itself taken as zeros.
        bool is_whole(const file_view data)
        {
            constexpr size_t sum_at = 4;
            constexpr uint32_t polynomial = 0x82F63B78;

            uint32_t sum = 0xFFFFFFFF;

            for (size_t i = 0; i < data.size(); ++i)
            {
                sum ^= i - sum_at < sizeof(sum) ? 0 : std::to_integer<uint32_t>(data[i]);

                for (int bit = 0; bit < 8; ++bit)
                {
                    sum = (sum >> 1) ^ ((sum & 1) != 0 ? polynomial : 0);
                }
            }

            return ~sum == get_field<uint32_t>(data, sum_at);
        }

        // Of the two headers the one that was written last and is whole counts.
        file_bytes read_header(disk_source& file)
        {
            constexpr size_t number_at = 8;
            constexpr uint64_t header_bytes = 0x1000;

            file_bytes current{};

            for (const uint64_t offset : {0x10000, 0x20000})
            {
                auto header = file.read(offset, header_bytes);

                if (has_text(header, 0, "head") && is_whole(header)
                    && (current.empty()
                        || get_field<uint64_t>(header, number_at) > get_field<uint64_t>(current, number_at)))
                {
                    current = std::move(header);
                }
            }

            return current;
        }

        region find_region(disk_source& file, const guid& id)
        {
            constexpr uint64_t table_bytes = 0x10000;
            constexpr size_t first_entry = 16;
            constexpr size_t entry_bytes = 32;

            for (const uint64_t offset : {0x30000, 0x40000})
            {
                const auto table = file.read(offset, table_bytes);

                if (!has_text(table, 0, "regi") || !is_whole(table))
                {
                    continue;
                }

                for (size_t i = 0;
                     i < get_field<uint32_t>(table, 8) && first_entry + (i + 1) * entry_bytes <= table.size();
                     ++i)
                {
                    const auto entry = file_view{table}.subspan(first_entry + i * entry_bytes, entry_bytes);

                    if (get_field<guid>(entry, 0) == id)
                    {
                        return {.offset = get_field<uint64_t>(entry, 16), .size = get_field<uint32_t>(entry, 24)};
                    }
                }
            }

            file.require(false, "is damaged: it does not say where its tables are");

            return {};
        }

        class items
        {
          public:
            explicit items(disk_source& file)
                : file_(&file),
                  region_(find_region(file, metadata)),
                  table_(file.need(region_.offset, 0x10000))
            {
                file.require(
                    has_text(this->table_, 0, "metadata"), "is damaged: the table of its properties is not one"
                );
            }

            template <typename T>
            T get(const guid& id) const
            {
                constexpr size_t count_at = 10;
                constexpr size_t entry_bytes = 32;

                for (size_t i = 1;
                     i <= get_field<uint16_t>(this->table_, count_at) && (i + 1) * entry_bytes <= this->table_.size();
                     ++i)
                {
                    const auto entry = file_view{this->table_}.subspan(i * entry_bytes, entry_bytes);

                    if (get_field<guid>(entry, 0) == id)
                    {
                        return get_field<T>(
                            this->file_->need(this->region_.offset + get_field<uint32_t>(entry, 16), sizeof(T)), 0
                        );
                    }
                }

                this->file_->require(false, "is damaged: a property every disk has is missing");

                return {};
            }

          private:
            disk_source* file_{};
            region region_{};
            file_bytes table_{};
        };
    }

    bool is_one(disk_source& file)
    {
        return has_text(file.read(0, signature.size()), 0, signature);
    }

    disk_layout read(disk_source& file)
    {
        constexpr size_t log_at = 48;
        constexpr uint64_t has_parent = uint64_t{2} << 32;
        constexpr uint64_t megabyte = 0x100000;

        const auto header = read_header(file);
        file.require(!header.empty(), "is damaged: neither copy of its header is whole");

        file.require(
            get_field<guid>(header, log_at) == guid{},
            "is in use, or was not closed in order: changes to it are still in its log. Attach it once where it was "
            "made"
        );

        const items properties{file};
        const auto parameters = properties.get<uint64_t>(file_parameters);
        const auto disk_bytes = properties.get<uint64_t>(disk_size);

        file.require((parameters & has_parent) == 0, differs_from_another);

        file.require(
            properties.get<uint32_t>(logical_sector) == disk_sector_bytes,
            "has sectors of 4096 bytes, and the machine's disk has sectors of 512"
        );

        const auto block_bytes = parameters & 0xFFFFFFFF;

        file.require(
            block_bytes >= megabyte && std::has_single_bit(block_bytes),
            "is damaged: its blocks have no size they can have"
        );

        // Behind the entries of so many blocks comes one for the bits of their sectors, which a disk without a parent
        // has no use for.
        const auto blocks_of_a_chunk = (uint64_t{1} << 23) * disk_sector_bytes / block_bytes;
        const auto blocks = (disk_bytes + block_bytes - 1) / block_bytes;
        const auto entries = blocks + (blocks - 1) / blocks_of_a_chunk;
        const auto where = find_region(file, block_table);

        file.require(entries * sizeof(uint64_t) <= where.size, "is damaged: its table has no place for the whole disk");

        const auto table = file.need(where.offset, entries * sizeof(uint64_t));

        auto layout = file.make_disk(disk_bytes);

        for (uint64_t block = 0; block < blocks; ++block)
        {
            constexpr uint64_t state_mask = 7;
            constexpr uint64_t is_there = 6;

            const auto entry = get_field<uint64_t>(
                table, static_cast<size_t>((block + block / blocks_of_a_chunk) * sizeof(uint64_t))
            );

            if ((entry & state_mask) != is_there)
            {
                continue;
            }

            const auto offset = entry & ~(megabyte - 1);
            const auto size = std::min(block_bytes, disk_bytes - block * block_bytes);

            file.add(layout, block * block_bytes / disk_sector_bytes, offset, size);
        }

        return layout;
    }
}
