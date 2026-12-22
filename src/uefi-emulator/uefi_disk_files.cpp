#include "uefi_disk_files.hpp"
#include "uefi_internal.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <span>
#include <string_view>

namespace sogen::uefi
{
    namespace
    {
        constexpr uint64_t sector_bytes = 512;
        // No disk of these files is larger: a VHD has 2040 GiB at most, and a VHDX 64 TiB.
        constexpr uint64_t largest_disk = 0x400000000000;

        using bytes = std::vector<std::byte>;
        using bytes_view = std::span<const std::byte>;

        template <typename T>
        T get(const bytes_view data, const size_t offset)
        {
            T value{};
            std::memcpy(&value, data.data() + offset, sizeof(T));
            return value;
        }

        // The fields of a VHD have their highest byte first.
        template <typename T>
        T get_swapped(const bytes_view data, const size_t offset)
        {
            T value{};
            for (size_t i = 0; i < sizeof(T); ++i)
            {
                value = static_cast<T>((value << 8) | std::to_integer<T>(data[offset + i]));
            }
            return value;
        }

        bool has_text(const bytes_view data, const size_t offset, const std::string_view text)
        {
            return data.size() >= offset + text.size() && std::memcmp(data.data() + offset, text.data(), text.size()) == 0;
        }

        class source
        {
          public:
            explicit source(const std::filesystem::path& file)
                : name_(utf8_path_string(file)),
                  stream_(openable(file), std::ios::binary)
            {
                std::error_code error{};
                const auto size = std::filesystem::file_size(openable(file), error);
                this->size_ = error ? 0 : size;
            }

            uint64_t size() const
            {
                return this->size_;
            }

            // Nothing where the file has not all of the bytes.
            bytes read(const uint64_t offset, const uint64_t size)
            {
                if (offset > this->size_ || size > this->size_ - offset)
                {
                    return {};
                }
                bytes data(static_cast<size_t>(size));
                this->stream_.clear();
                this->stream_.seekg(static_cast<std::streamoff>(offset));
                this->stream_.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
                return this->stream_.good() ? std::move(data) : bytes{};
            }

            bytes need(const uint64_t offset, const uint64_t size)
            {
                auto data = this->read(offset, size);
                this->require(data.size() == size, "is damaged: it ends before what it says is in it");
                return data;
            }

            void require(const bool condition, const std::string_view otherwise) const
            {
                if (!condition)
                {
                    throw std::runtime_error("The virtual disk " + this->name_ + " " + std::string{otherwise});
                }
            }

          private:
            std::string name_{};
            std::ifstream stream_{};
            uint64_t size_{};
        };

        void add(disk_layout& layout, const uint64_t sector, const uint64_t offset, const uint64_t size)
        {
            if (!layout.stretches.empty())
            {
                auto& last = layout.stretches.back();
                if (last.sector * sector_bytes + last.size == sector * sector_bytes && last.offset + last.size == offset)
                {
                    last.size += size;
                    return;
                }
            }
            layout.stretches.push_back({.sector = sector, .offset = offset, .size = size});
        }

        // --[ VHD: Virtual Hard Disk Image Format Specification 1.0 ]-----------------------------------------------------

        namespace vhd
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
            bool is_whole(const bytes_view data, const size_t sum_at)
            {
                uint32_t sum{};
                for (size_t i = 0; i < data.size(); ++i)
                {
                    sum += i - sum_at < sizeof(sum) ? 0 : std::to_integer<uint32_t>(data[i]);
                }
                return ~sum == get_swapped<uint32_t>(data, sum_at);
            }

            // It is the last sector of the file. A disk that grows has a copy in the first, for when the last is damaged.
            bytes read_footer(source& file)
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
            void add_block(disk_layout& layout, source& file, const uint64_t first, const uint64_t offset, const uint64_t sectors,
                           const uint64_t bitmap_bytes)
            {
                const auto bitmap = file.need(offset, bitmap_bytes);
                file.require(sectors * sector_bytes <= file.size() - offset - bitmap_bytes, "is damaged: a block of it is cut off");
                for (uint64_t i = 0; i < sectors; ++i)
                {
                    if ((std::to_integer<uint32_t>(bitmap[static_cast<size_t>(i / 8)]) & (0x80U >> (i % 8))) != 0)
                    {
                        add(layout, first + i, offset + bitmap_bytes + i * sector_bytes, sector_bytes);
                    }
                }
            }

            disk_layout read(source& file)
            {
                constexpr size_t header_at = 16;
                constexpr size_t size_at = 48;
                constexpr size_t kind_at = 60;
                const auto footer = read_footer(file);
                file.require(!footer.empty(), "is damaged: neither copy of its footer is whole");
                const auto disk_bytes = get_swapped<uint64_t>(footer, size_at);
                const auto how = static_cast<kind>(get_swapped<uint32_t>(footer, kind_at));
                file.require(how != kind::differencing, "has only what differs from another one, which the firmware does not look for");
                file.require(how == kind::fixed || how == kind::dynamic, "is of a kind that is not known");
                file.require(disk_bytes != 0 && disk_bytes <= largest_disk && disk_bytes % sector_bytes == 0,
                             "has no size a disk can have");

                disk_layout layout{.sectors = disk_bytes / sector_bytes};
                if (how == kind::fixed)
                {
                    file.require(disk_bytes <= file.size() - footer_bytes, "is damaged: it is shorter than its disk");
                    add(layout, 0, 0, disk_bytes);
                    return layout;
                }

                constexpr size_t table_at = 16;
                constexpr size_t entries_at = 28;
                constexpr size_t block_at = 32;
                constexpr size_t sum_at = 36;
                const auto header = file.need(get_swapped<uint64_t>(footer, header_at), header_bytes);
                file.require(has_text(header, 0, "cxsparse") && is_whole(header, sum_at),
                             "is damaged: the header of its table is not whole");
                const auto block_sectors = uint64_t{get_swapped<uint32_t>(header, block_at)} / sector_bytes;
                const auto entries = uint64_t{get_swapped<uint32_t>(header, entries_at)};
                file.require(block_sectors != 0 && entries >= (layout.sectors + block_sectors - 1) / block_sectors,
                             "is damaged: its table has no place for the whole disk");
                const auto bitmap_bytes = (block_sectors + 8 * sector_bytes - 1) / (8 * sector_bytes) * sector_bytes;
                const auto table = file.need(get_swapped<uint64_t>(header, table_at), entries * sizeof(uint32_t));
                for (uint64_t first = 0, index = 0; first < layout.sectors; first += block_sectors, ++index)
                {
                    const auto place = get_swapped<uint32_t>(table, static_cast<size_t>(index * sizeof(uint32_t)));
                    if (place != not_there)
                    {
                        add_block(layout, file, first, place * sector_bytes, std::min(block_sectors, layout.sectors - first), bitmap_bytes);
                    }
                }
                return layout;
            }
        }

        // --[ VHDX: MS-VHDX ]---------------------------------------------------------------------------------------------

        namespace vhdx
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
            bool is_whole(const bytes_view data)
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
                return ~sum == get<uint32_t>(data, sum_at);
            }

            // Of the two headers the one that was written last and is whole counts.
            bytes read_header(source& file)
            {
                constexpr size_t number_at = 8;
                constexpr uint64_t header_bytes = 0x1000;
                bytes current{};
                for (const uint64_t offset : {0x10000, 0x20000})
                {
                    auto header = file.read(offset, header_bytes);
                    if (has_text(header, 0, "head") && is_whole(header) &&
                        (current.empty() || get<uint64_t>(header, number_at) > get<uint64_t>(current, number_at)))
                    {
                        current = std::move(header);
                    }
                }
                return current;
            }

            region find_region(source& file, const guid& id)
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
                    for (size_t i = 0; i < get<uint32_t>(table, 8) && first_entry + (i + 1) * entry_bytes <= table.size(); ++i)
                    {
                        const auto entry = bytes_view{table}.subspan(first_entry + i * entry_bytes, entry_bytes);
                        if (get<guid>(entry, 0) == id)
                        {
                            return {.offset = get<uint64_t>(entry, 16), .size = get<uint32_t>(entry, 24)};
                        }
                    }
                }
                file.require(false, "is damaged: it does not say where its tables are");
                return {};
            }

            class items
            {
              public:
                explicit items(source& file)
                    : file_(&file),
                      region_(find_region(file, metadata)),
                      table_(file.need(region_.offset, 0x10000))
                {
                    file.require(has_text(this->table_, 0, "metadata"), "is damaged: the table of its properties is not one");
                }

                template <typename T>
                T get(const guid& id) const
                {
                    constexpr size_t count_at = 10;
                    constexpr size_t entry_bytes = 32;
                    for (size_t i = 1; i <= uefi::get<uint16_t>(this->table_, count_at) && (i + 1) * entry_bytes <= this->table_.size();
                         ++i)
                    {
                        const auto entry = bytes_view{this->table_}.subspan(i * entry_bytes, entry_bytes);
                        if (uefi::get<guid>(entry, 0) == id)
                        {
                            return uefi::get<T>(this->file_->need(this->region_.offset + uefi::get<uint32_t>(entry, 16), sizeof(T)), 0);
                        }
                    }
                    this->file_->require(false, "is damaged: a property every disk has is missing");
                    return {};
                }

              private:
                source* file_{};
                region region_{};
                bytes table_{};
            };

            disk_layout read(source& file)
            {
                constexpr size_t log_at = 48;
                constexpr uint64_t has_parent = uint64_t{2} << 32;
                constexpr uint64_t megabyte = 0x100000;
                const auto header = read_header(file);
                file.require(!header.empty(), "is damaged: neither copy of its header is whole");
                file.require(get<guid>(header, log_at) == guid{},
                             "is in use, or was not closed in order: changes to it are still in its log. Attach it once where it was made");

                const items properties{file};
                const auto parameters = properties.get<uint64_t>(file_parameters);
                const auto disk_bytes = properties.get<uint64_t>(disk_size);
                file.require((parameters & has_parent) == 0,
                             "has only what differs from another one, which the firmware does not look for");
                file.require(properties.get<uint32_t>(logical_sector) == sector_bytes,
                             "has sectors of 4096 bytes, and the machine's disk has sectors of 512");
                file.require(disk_bytes != 0 && disk_bytes <= largest_disk && disk_bytes % sector_bytes == 0,
                             "has no size a disk can have");
                const auto block_bytes = parameters & 0xFFFFFFFF;
                file.require(block_bytes >= megabyte && std::has_single_bit(block_bytes),
                             "is damaged: its blocks have no size they can have");

                // Behind the entries of so many blocks comes one for the bits of their sectors, which a disk without a parent has no use
                // for.
                const auto blocks_of_a_chunk = (uint64_t{1} << 23) * sector_bytes / block_bytes;
                const auto blocks = (disk_bytes + block_bytes - 1) / block_bytes;
                const auto entries = blocks + (blocks - 1) / blocks_of_a_chunk;
                const auto where = find_region(file, block_table);
                file.require(entries * sizeof(uint64_t) <= where.size, "is damaged: its table has no place for the whole disk");
                const auto table = file.need(where.offset, entries * sizeof(uint64_t));

                disk_layout layout{.sectors = disk_bytes / sector_bytes};
                for (uint64_t block = 0; block < blocks; ++block)
                {
                    constexpr uint64_t state_mask = 7;
                    constexpr uint64_t is_there = 6;
                    const auto entry = get<uint64_t>(table, static_cast<size_t>((block + block / blocks_of_a_chunk) * sizeof(uint64_t)));
                    if ((entry & state_mask) != is_there)
                    {
                        continue;
                    }
                    const auto offset = entry & ~(megabyte - 1);
                    const auto size = std::min(block_bytes, disk_bytes - block * block_bytes);
                    file.require(offset <= file.size() && size <= file.size() - offset, "is damaged: a block of it is cut off");
                    add(layout, block * block_bytes / sector_bytes, offset, size);
                }
                return layout;
            }
        }

        bool is_vhdx(source& file)
        {
            return has_text(file.read(0, vhdx::signature.size()), 0, vhdx::signature);
        }

        bool is_vhd(source& file)
        {
            return file.size() >= 2 * vhd::footer_bytes &&
                   (has_text(file.read(file.size() - vhd::footer_bytes, vhd::cookie.size()), 0, vhd::cookie) ||
                    has_text(file.read(0, vhd::cookie.size()), 0, vhd::cookie));
        }
    }

    bool is_virtual_disk_file(const std::filesystem::path& file)
    {
        source from{file};
        return is_vhdx(from) || is_vhd(from);
    }

    disk_layout read_virtual_disk_file(const std::filesystem::path& file)
    {
        source from{file};
        return is_vhdx(from) ? vhdx::read(from) : vhd::read(from);
    }
}
