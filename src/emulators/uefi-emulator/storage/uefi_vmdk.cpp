#include "uefi_disk_source.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <bit>
#include <charconv>
#include <optional>

// The disk of a VMware (Virtual Disk Format 5.0): a text that names the files with its sectors, or one file with that
// text in it.

namespace sogen::uefi::vmdk
{
    namespace
    {
        constexpr std::string_view signature{"KDMV"};
        constexpr std::string_view first_line{"# Disk DescriptorFile"};
        constexpr uint64_t largest_text = 0x100000;

        // --[ The text
        // ]--------------------------------------------------------------------------------------------------

        struct extent
        {
            uint64_t sectors{};
            std::string_view kind{};
            std::string_view file{};

            // Of a flat one: the sector of the file it begins at.
            uint64_t start{};
        };

        std::string_view take_word(std::string_view& line)
        {
            line.remove_prefix(std::min(line.find_first_not_of(' '), line.size()));

            const auto word = line.substr(0, line.find(' '));
            line.remove_prefix(word.size());

            return word;
        }

        uint64_t number(const std::string_view text)
        {
            uint64_t value{};
            std::from_chars(text.data(), text.data() + text.size(), value);

            return value;
        }

        // RW 4192256 SPARSE "disk-s001.vmdk", or RW 41943040 FLAT "disk-flat.vmdk" 0.
        std::optional<extent> read_extent(std::string_view line)
        {
            const auto access = take_word(line);

            if (access != "RW" && access != "RDONLY" && access != "NOACCESS")
            {
                return std::nullopt;
            }

            extent result{.sectors = number(take_word(line))};
            result.kind = take_word(line);

            const auto open = line.find('"');
            const auto close = line.rfind('"');

            if (open < close)
            {
                result.file = line.substr(open + 1, close - open - 1);
                line.remove_prefix(close + 1);
                result.start = number(take_word(line));
            }

            return result;
        }

        std::vector<extent> read_text(const disk_source& file, const std::string_view text)
        {
            constexpr std::string_view parent{"parentCID="};
            constexpr std::string_view without_parent{"ffffffff"};

            std::vector<extent> extents{};

            for (size_t at = 0; at < text.size();)
            {
                const auto end = std::min(text.find_first_of(std::string_view{"\r\n\0", 3}, at), text.size());
                const auto line = text.substr(at, end - at);

                at = end + 1;

                file.require(
                    !line.starts_with(parent) || line.substr(parent.size()).starts_with(without_parent),
                    differs_from_another
                );

                if (const auto found = read_extent(line))
                {
                    extents.push_back(*found);
                }
            }

            return extents;
        }

        std::string text_of(const file_bytes& data)
        {
            return {reinterpret_cast<const char*>(data.data()), data.size()};
        }

        // --[ A file that grows
        // ]-----------------------------------------------------------------------------------------

        struct sparse_header
        {
            uint64_t sectors{};
            uint64_t text_at{};
            uint64_t text_size{};
            uint64_t grain{};
            uint64_t grains_of_a_table{};
            uint64_t directory_at{};
            bool has_zero_grains{};
        };

        // Its places are numbers of sectors.
        sparse_header read_header(disk_source& file)
        {
            constexpr size_t flags_at = 8;
            constexpr size_t compression_at = 77;
            constexpr uint32_t takes_second_tables = 0x2;
            constexpr uint32_t zero_grains = 0x4;
            constexpr uint32_t compressed_grains = 0x10000;

            const auto data = file.need(0, disk_sector_bytes);
            const auto flags = get_field<uint32_t>(data, flags_at);

            file.require(
                (flags & compressed_grains) == 0 && get_field<uint16_t>(data, compression_at) == 0, is_compressed
            );

            const sparse_header header{
                .sectors = get_field<uint64_t>(data, 12),
                .text_at = get_field<uint64_t>(data, 28),
                .text_size = get_field<uint64_t>(data, 36),
                .grain = get_field<uint64_t>(data, 20),
                .grains_of_a_table = get_field<uint32_t>(data, 44),
                .directory_at = get_field<uint64_t>(data, (flags & takes_second_tables) != 0 ? 48 : 56),
                .has_zero_grains = (flags & zero_grains) != 0,
            };

            constexpr uint64_t largest_grain = 0x10000;
            constexpr uint64_t largest_table = 0x10000;

            file.require(
                header.sectors <= largest_disk_bytes / disk_sector_bytes && std::has_single_bit(header.grain)
                    && header.grain <= largest_grain && header.grains_of_a_table != 0
                    && header.grains_of_a_table <= largest_table
                    && header.directory_at < file.size() / disk_sector_bytes,
                "is damaged: its header has no sizes it can have"
            );

            return header;
        }

        void add_sparse(disk_layout& layout, disk_source& file, const uint64_t first, const uint64_t sectors)
        {
            const auto header = read_header(file);
            file.require(sectors <= header.sectors, "is damaged: it is shorter than its part of the disk");

            const auto table_sectors = header.grain * header.grains_of_a_table;

            const auto directory = file.need(
                header.directory_at * disk_sector_bytes,
                (sectors + table_sectors - 1) / table_sectors * sizeof(uint32_t)
            );

            for (uint64_t sector = 0; sector < sectors; sector += table_sectors)
            {
                const auto table_at = get_field<uint32_t>(
                    directory, static_cast<size_t>(sector / table_sectors * sizeof(uint32_t))
                );

                if (table_at == 0)
                {
                    continue;
                }

                const auto table = file.need(
                    uint64_t{table_at} * disk_sector_bytes, header.grains_of_a_table * sizeof(uint32_t)
                );

                for (uint64_t i = 0; i < header.grains_of_a_table && sector + i * header.grain < sectors; ++i)
                {
                    const auto place = get_field<uint32_t>(table, static_cast<size_t>(i * sizeof(uint32_t)));

                    if (place > (header.has_zero_grains ? 1U : 0U))
                    {
                        const auto at = sector + i * header.grain;

                        file.add(
                            layout,
                            first + at,
                            uint64_t{place} * disk_sector_bytes,
                            std::min(header.grain, sectors - at) * disk_sector_bytes
                        );
                    }
                }
            }
        }

        // --[ The files the text names
        // ]----------------------------------------------------------------------------------

        void add_extent(disk_layout& layout, const disk_source& text, const extent& part, const uint64_t first)
        {
            if (part.kind == "ZERO")
            {
                return;
            }

            const auto is_flat = part.kind == "FLAT" || part.kind == "VMFS";
            text.require(is_flat || part.kind == "SPARSE", "has a part of a kind that is not known");

            // The text may come from anywhere: it does not get to other files of the host.
            text.require(
                !part.file.empty() && part.file.find_first_of("/\\:") == std::string_view::npos && part.file != "..",
                "names a file outside of its own directory, which it is not given"
            );

            disk_source file{text.path().parent_path() / path_from_utf8(part.file)};
            file.require(file.size() != 0, "is a part of " + utf8_path_string(text.path()) + " and is not there");
            layout.files.push_back(file.path());

            if (is_flat)
            {
                file.add(layout, first, part.start * disk_sector_bytes, part.sectors * disk_sector_bytes);
                return;
            }

            add_sparse(layout, file, first, part.sectors);
        }
    }

    bool is_one(disk_source& file)
    {
        return has_text(file.read(0, signature.size()), 0, signature)
            || has_text(file.read(0, first_line.size()), 0, first_line);
    }

    disk_layout read(disk_source& file)
    {
        if (has_text(file.need(0, signature.size()), 0, signature))
        {
            const auto header = read_header(file);
            file.require(header.text_at != 0, "is one part of a disk: name the file that lists the parts");

            file.require(
                header.text_size <= largest_text / disk_sector_bytes, "is damaged: its header has no sizes it can have"
            );

            const auto text = text_of(
                file.need(header.text_at * disk_sector_bytes, header.text_size * disk_sector_bytes)
            );

            // The text names the file itself, by the name it had where it was made.
            file.require(
                read_text(file, text).size() == 1, "is one part of a disk: name the file that lists the parts"
            );

            auto layout = file.make_disk(header.sectors * disk_sector_bytes);
            add_sparse(layout, file, 0, header.sectors);

            return layout;
        }

        file.require(file.size() <= largest_text, "is damaged: the text with its parts is too long");

        const auto text = text_of(file.need(0, file.size()));
        const auto extents = read_text(file, text);
        uint64_t sectors{};

        for (const auto& part : extents)
        {
            file.require(part.sectors <= largest_disk_bytes / disk_sector_bytes, "has a part of a size it cannot have");
            sectors += part.sectors;
        }

        auto layout = file.make_disk(sectors * disk_sector_bytes);
        uint64_t first{};

        for (const auto& part : extents)
        {
            add_extent(layout, file, part, first);
            first += part.sectors;
        }

        return layout;
    }
}
