#include "uefi_partitions.hpp"
#include "uefi_internal.hpp"

#include <algorithm>
#include <cstring>
#include <optional>
#include <string_view>

namespace sogen::uefi
{
    namespace
    {
        constexpr size_t sector_bytes = 512;
        constexpr uint8_t mbr_type_protective = 0xEE;
        constexpr uint8_t mbr_type_system = 0xEF;

        using bytes_view = std::span<const std::byte>;

        template <typename T>
        T get(const bytes_view bytes, const size_t offset)
        {
            T value{};
            std::memcpy(&value, bytes.data() + offset, sizeof(T));
            return value;
        }

        bool has_text(const bytes_view bytes, const size_t offset, const std::string_view text)
        {
            return std::memcmp(bytes.data() + offset, text.data(), text.size()) == 0;
        }

        bool is_on_disk(const uint64_t first, const uint64_t count, const uint64_t sectors)
        {
            return count != 0 && first < sectors && count <= sectors - first;
        }

        // --[ The master boot record ]------------------------------------------------------------------------------------

        struct boot_record
        {
            std::vector<partition> partitions{};
            bool is_protective{};
        };

        std::optional<boot_record> read_boot_record(const uint64_t sectors, const sector_reader& read)
        {
            constexpr size_t signature_at = 440;
            constexpr size_t entries_at = 446;
            constexpr size_t entry_bytes = 16;
            constexpr uint32_t entry_count = 4;
            std::vector<std::byte> sector(sector_bytes);
            if (!read(0, sector) || get<uint16_t>(sector, 510) != 0xAA55)
            {
                return std::nullopt;
            }

            boot_record record{};
            for (uint32_t i = 0; i < entry_count; ++i)
            {
                const auto entry = bytes_view{sector}.subspan(entries_at + i * entry_bytes, entry_bytes);
                const auto type = get<uint8_t>(entry, 4);
                const auto first = get<uint32_t>(entry, 8);
                const auto count = get<uint32_t>(entry, 12);
                record.is_protective |= type == mbr_type_protective && first == 1;
                if (type == 0 || count == 0)
                {
                    continue;
                }
                // The first sector of a disk begins like that of a volume without partitions, where other things stand.
                if (!is_on_disk(first, count, sectors) && type != mbr_type_protective)
                {
                    return std::nullopt;
                }
                record.partitions.push_back({.kind = partition::table::mbr,
                                             .number = i + 1,
                                             .first_sector = first,
                                             .sectors = count,
                                             .mbr_type = type,
                                             .disk_signature = get<uint32_t>(sector, signature_at),
                                             .entry = {entry.begin(), entry.end()}});
            }
            return record;
        }

        // --[ The GUID partition table ]----------------------------------------------------------------------------------

        // The partitions of the table whose header is in a sector. Nothing when the table is not whole.
        std::optional<std::vector<partition>> read_table(const uint64_t header_sector, const uint64_t sectors, const sector_reader& read)
        {
            constexpr size_t header_size_at = 12;
            constexpr size_t header_crc_at = 16;
            constexpr size_t own_sector_at = 24;
            constexpr size_t entries_at = 72;
            constexpr size_t entry_count_at = 80;
            constexpr size_t entry_size_at = 84;
            constexpr size_t entries_crc_at = 88;
            constexpr uint32_t least_header = 92;
            constexpr uint32_t least_entry = 128;
            constexpr uint64_t largest_table = 0x100000;

            std::vector<std::byte> header(sector_bytes);
            if (!read(header_sector, header) || !has_text(header, 0, "EFI PART") || get<uint64_t>(header, own_sector_at) != header_sector)
            {
                return std::nullopt;
            }
            const auto header_size = get<uint32_t>(header, header_size_at);
            const auto header_crc = get<uint32_t>(header, header_crc_at);
            const auto count = get<uint32_t>(header, entry_count_at);
            const auto size = get<uint32_t>(header, entry_size_at);
            const auto table_bytes = uint64_t{count} * size;
            std::memset(header.data() + header_crc_at, 0, sizeof(header_crc));
            if (header_size < least_header || header_size > sector_bytes || crc32(bytes_view{header}.first(header_size)) != header_crc ||
                size < least_entry || table_bytes == 0 || table_bytes > largest_table)
            {
                return std::nullopt;
            }
            std::vector<std::byte> table(static_cast<size_t>((table_bytes + sector_bytes - 1) / sector_bytes * sector_bytes));
            if (!read(get<uint64_t>(header, entries_at), table) ||
                crc32(bytes_view{table}.first(static_cast<size_t>(table_bytes))) != get<uint32_t>(header, entries_crc_at))
            {
                return std::nullopt;
            }

            std::vector<partition> partitions{};
            for (uint32_t i = 0; i < count; ++i)
            {
                const auto entry = bytes_view{table}.subspan(size_t{i} * size, size);
                const auto type = get<guid>(entry, 0);
                const auto first = get<uint64_t>(entry, 32);
                const auto last = get<uint64_t>(entry, 40);
                if (type == guid{} || last < first || !is_on_disk(first, last - first + 1, sectors))
                {
                    continue;
                }
                partitions.push_back({.kind = partition::table::gpt,
                                      .number = i + 1,
                                      .first_sector = first,
                                      .sectors = last - first + 1,
                                      .type = type,
                                      .id = get<guid>(entry, 16),
                                      .entry = {entry.begin(), entry.end()}});
            }
            return partitions;
        }

        // --[ The boot catalog of a CD ]----------------------------------------------------------------------------------

        constexpr uint64_t sectors_of_a_block = 4;

        // The images of the catalog that are for a machine with this firmware.
        std::vector<partition> read_catalog(const uint64_t sectors, const sector_reader& read)
        {
            constexpr uint64_t boot_descriptor = 17;
            constexpr size_t catalog_at = 0x47;
            constexpr size_t entry_bytes = 32;
            constexpr uint8_t platform_efi = 0xEF;
            constexpr uint8_t bootable = 0x88;
            constexpr uint8_t header_more = 0x90;
            constexpr uint8_t header_last = 0x91;

            std::vector<std::byte> block(static_cast<size_t>(sectors_of_a_block * sector_bytes));
            if (!read(boot_descriptor * sectors_of_a_block, block) || get<uint8_t>(block, 0) != 0 || !has_text(block, 1, "CD001") ||
                !has_text(block, 7, "EL TORITO SPECIFICATION") ||
                !read(uint64_t{get<uint32_t>(block, catalog_at)} * sectors_of_a_block, block) || get<uint8_t>(block, 0) != 1 ||
                get<uint16_t>(block, 30) != 0xAA55)
            {
                return {};
            }

            std::vector<partition> images{};
            uint32_t number{};
            const auto take = [&](const bytes_view entry, const uint8_t platform) {
                const auto own = number++;
                const auto first = uint64_t{get<uint32_t>(entry, 8)} * sectors_of_a_block;
                if (platform != platform_efi || get<uint8_t>(entry, 0) != bootable || first >= sectors)
                {
                    return;
                }
                // The field has 16 bits. An image that is longer has 0 or 1 there, and goes on to the end of the disk.
                const auto told = uint64_t{get<uint16_t>(entry, 6)};
                const auto left = sectors - first;
                images.push_back({.kind = partition::table::cd,
                                  .number = own,
                                  .first_sector = first,
                                  .sectors = told < 2 ? left : std::min(told, left),
                                  .entry = {entry.begin(), entry.end()}});
            };
            const auto entry_at = [&](const size_t index) { return bytes_view{block}.subspan(index * entry_bytes, entry_bytes); };
            take(entry_at(1), get<uint8_t>(block, 1));
            for (size_t index = 2, more = 1; more != 0 && (index + 1) * entry_bytes <= block.size();)
            {
                const auto header = entry_at(index++);
                const auto kind = get<uint8_t>(header, 0);
                if (kind != header_more && kind != header_last)
                {
                    break;
                }
                more = kind == header_more ? 1 : 0;
                for (uint16_t i = 0; i < get<uint16_t>(header, 2) && (index + 1) * entry_bytes <= block.size(); ++i)
                {
                    take(entry_at(index++), get<uint8_t>(header, 1));
                }
            }
            return images;
        }
    }

    bool partition::is_system() const
    {
        return this->kind == table::cd || (this->kind == table::gpt && this->type == guids::system_partition_type) ||
               (this->kind == table::mbr && this->mbr_type == mbr_type_system);
    }

    std::vector<partition> read_partitions(const uint64_t sectors, const sector_reader& read)
    {
        auto record = read_boot_record(sectors, read);
        // A GUID partition table counts where the boot record says that there is one (UEFI 2.10, 5.2.3). Of its two copies the
        // second is for when the first is damaged.
        if (record && record->is_protective)
        {
            auto table = read_table(1, sectors, read);
            table = table ? std::move(table) : read_table(sectors - 1, sectors, read);
            return table.value_or(std::vector<partition>{});
        }
        return record && !record->partitions.empty() ? std::move(record->partitions) : read_catalog(sectors, read);
    }
}
