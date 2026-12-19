#include "uefi_disk.hpp"
#include "uefi_internal.hpp"
#include "uefi_ntfs.hpp"

#include <algorithm>
#include <fstream>
#include <set>

namespace sogen::uefi
{
    namespace
    {
        constexpr uint64_t sector_bytes = virtual_disk::sector_size;
        constexpr uint32_t reserved_sectors = 32;
        constexpr uint32_t backup_boot_sector = 6;
        constexpr uint32_t first_data_cluster = 2;
        constexpr uint32_t end_of_chain = 0x0FFFFFFF;
        // A FAT32 volume has at least 65525 clusters. With clusters of one sector this is a partition of 100 MiB,
        // the size Windows gives an EFI system partition.
        constexpr uint32_t minimum_clusters = 200000;
        constexpr uint64_t table_entries_sectors = 32;
        constexpr uint64_t free_sectors_at_the_end = 0x800;
        constexpr size_t entry_bytes = 32;
        constexpr size_t long_name_characters = 13;
        constexpr size_t most_files = 200000;

        constexpr uint8_t attribute_volume = 0x08;
        constexpr uint8_t attribute_directory = 0x10;
        constexpr uint8_t attribute_archive = 0x20;
        constexpr uint8_t attribute_long_name = 0x0F;
        constexpr uint8_t lower_case_base = 0x08;
        constexpr uint8_t lower_case_extension = 0x10;
        // 1 January 2026, as FAT writes a date.
        constexpr uint16_t made_on = ((2026 - 1980) << 9) | (1 << 5) | 1;

        constexpr guid system_partition_type{0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};
        constexpr guid data_partition_type{0xEBD0A0A2, 0xB9E5, 0x4433, {0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7}};
        constexpr guid disk_id{0x5D2E8F10, 0x3A4B, 0x4C6D, {0x9E, 0x7F, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65}};

        using short_name = std::array<uint8_t, 11>;

        struct node
        {
            std::u16string name{};
            std::filesystem::path host{};
            bool directory{};
            uint64_t size{};
            uint32_t cluster{};
            uint32_t clusters{};
            short_name alias{};
            uint8_t case_flags{};
            bool long_name{};
            std::vector<node> children{};
        };

        template <typename T>
        void put(std::vector<std::byte>& bytes, const size_t offset, const T& value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(T));
        }

        void put_text(std::vector<std::byte>& bytes, const size_t offset, const std::string_view text)
        {
            std::memcpy(bytes.data() + offset, text.data(), text.size());
        }

        // The bytes of a file of the host from an offset on: all of them, or the read has failed.
        bool read_host(const std::filesystem::path& file, const uint64_t offset, const std::span<std::byte> data)
        {
            std::ifstream stream(openable(file), std::ios::binary);
            stream.seekg(static_cast<std::streamoff>(offset));
            stream.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
            return stream.good() && stream.gcount() == static_cast<std::streamsize>(data.size());
        }

        std::vector<node> scan(const std::filesystem::path& directory, size_t& count)
        {
            std::vector<node> nodes{};
            std::error_code error{};
            const std::filesystem::directory_iterator end{};
            for (std::filesystem::directory_iterator entry{openable(directory), std::filesystem::directory_options::skip_permission_denied,
                                                           error};
                 !error && entry != end && count < most_files; entry.increment(error))
            {
                std::error_code ignored{};
                node current{};
                current.name = entry->path().filename().u16string();
                current.host = directory / entry->path().filename();
                if (current.name.empty() || current.name.size() > 255 || entry->is_symlink(ignored))
                {
                    continue;
                }

                if (entry->is_directory(ignored))
                {
                    current.directory = true;
                    ++count;
                    current.children = scan(current.host, count);
                }
                else if (entry->is_regular_file(ignored))
                {
                    current.size = entry->file_size(ignored);
                    // FAT32 has no file of 4 GiB.
                    if (ignored || current.size > 0xFFFFFFFFULL)
                    {
                        continue;
                    }
                    ++count;
                }
                else
                {
                    continue;
                }
                nodes.push_back(std::move(current));
            }

            std::ranges::sort(nodes, {}, &node::name);
            return nodes;
        }

        bool is_short_name_character(const char16_t c)
        {
            constexpr std::u16string_view others{u"$%'-_@~`!(){}^#&"};
            return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') ||
                   others.find(c) != std::u16string_view::npos;
        }

        uint8_t upper(const char16_t c)
        {
            return static_cast<uint8_t>(c >= u'a' && c <= u'z' ? c - u'a' + u'A' : c);
        }

        // 0 for no letters, 1 for upper case only, 2 for lower case only, 3 for both.
        int letter_case(const std::u16string_view text)
        {
            int result{};
            for (const auto c : text)
            {
                result |= c >= u'A' && c <= u'Z' ? 1 : 0;
                result |= c >= u'a' && c <= u'z' ? 2 : 0;
            }
            return result;
        }

        // The 8.3 name of each file of a directory. A name that is one already, in one case per part, needs no long
        // name; any other gets an alias that ends in ~ and a number.
        void name_files(std::vector<node>& nodes)
        {
            std::set<short_name> taken{};
            for (auto& current : nodes)
            {
                const std::u16string_view name{current.name};
                const auto dot = name.rfind(u'.');
                const auto has_extension = dot != std::u16string_view::npos && dot != 0;
                const auto base = has_extension ? name.substr(0, dot) : name;
                const auto extension = has_extension ? name.substr(dot + 1) : std::u16string_view{};

                short_name alias{};
                alias.fill(' ');
                const auto fits =
                    !base.empty() && base.size() <= 8 && extension.size() <= 3 && std::ranges::all_of(base, is_short_name_character) &&
                    std::ranges::all_of(extension, is_short_name_character) && letter_case(base) != 3 && letter_case(extension) != 3;
                if (fits)
                {
                    std::ranges::transform(base, alias.begin(), upper);
                    std::ranges::transform(extension, alias.begin() + 8, upper);
                    current.case_flags = static_cast<uint8_t>((letter_case(base) == 2 ? lower_case_base : 0) |
                                                              (letter_case(extension) == 2 ? lower_case_extension : 0));
                }

                if (!fits || taken.contains(alias))
                {
                    current.long_name = true;
                    current.case_flags = 0;
                    std::array<uint8_t, 6> stem{};
                    size_t stem_size{};
                    for (const auto c : base)
                    {
                        if (stem_size < stem.size() && is_short_name_character(c))
                        {
                            stem[stem_size++] = upper(c);
                        }
                    }

                    for (uint32_t number = 1;; ++number)
                    {
                        const auto digits = std::to_string(number);
                        const auto kept = std::min(stem_size, 7 - digits.size());
                        alias.fill(' ');
                        std::copy_n(stem.begin(), kept, alias.begin());
                        alias[kept] = '~';
                        std::ranges::copy(digits, alias.begin() + static_cast<ptrdiff_t>(kept) + 1);
                        size_t extension_size{};
                        for (const auto c : extension)
                        {
                            if (extension_size < 3 && is_short_name_character(c))
                            {
                                alias[8 + extension_size++] = upper(c);
                            }
                        }
                        if (!taken.contains(alias))
                        {
                            break;
                        }
                    }
                }

                current.alias = alias;
                taken.insert(alias);
                name_files(current.children);
            }
        }

        size_t long_name_entries(const node& current)
        {
            return current.long_name ? (current.name.size() + long_name_characters - 1) / long_name_characters : 0;
        }

        // A directory is the entries of its files, each with the entries of its long name before it, behind the
        // volume's label in the root and the two dot entries anywhere else, and an entry of zeros at the end.
        uint32_t directory_clusters(const std::vector<node>& nodes, const bool root)
        {
            size_t entries = root ? 1 : 2;
            for (const auto& current : nodes)
            {
                entries += long_name_entries(current) + 1;
            }
            return static_cast<uint32_t>(((entries + 1) * entry_bytes + sector_bytes - 1) / sector_bytes);
        }

        void place(std::vector<node>& nodes, uint32_t& next)
        {
            for (auto& current : nodes)
            {
                current.clusters = current.directory ? directory_clusters(current.children, false)
                                                     : static_cast<uint32_t>((current.size + sector_bytes - 1) / sector_bytes);
                current.cluster = current.clusters == 0 ? 0 : next;
                next += current.clusters;
            }
            for (auto& current : nodes)
            {
                place(current.children, next);
            }
        }

        void put_entry(std::vector<std::byte>& directory, const size_t index, const short_name& alias, const uint8_t attributes,
                       const uint8_t case_flags, const uint32_t cluster, const uint32_t size)
        {
            const auto offset = index * entry_bytes;
            std::memcpy(directory.data() + offset, alias.data(), alias.size());
            put<uint8_t>(directory, offset + 11, attributes);
            put<uint8_t>(directory, offset + 12, case_flags);
            put<uint16_t>(directory, offset + 16, made_on);
            put<uint16_t>(directory, offset + 18, made_on);
            put<uint16_t>(directory, offset + 20, static_cast<uint16_t>(cluster >> 16));
            put<uint16_t>(directory, offset + 24, made_on);
            put<uint16_t>(directory, offset + 26, static_cast<uint16_t>(cluster & 0xFFFF));
            put<uint32_t>(directory, offset + 28, size);
        }

        std::vector<std::byte> make_directory(const std::vector<node>& nodes, const uint32_t own_cluster, const uint32_t parent_cluster,
                                              const bool root)
        {
            std::vector<std::byte> directory(static_cast<size_t>(directory_clusters(nodes, root)) * sector_bytes);
            size_t index{};
            if (root)
            {
                put_entry(directory, index++, short_name{'E', 'F', 'I', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}, attribute_volume, 0, 0, 0);
            }
            else
            {
                put_entry(directory, index++, short_name{'.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}, attribute_directory, 0,
                          own_cluster, 0);
                put_entry(directory, index++, short_name{'.', '.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}, attribute_directory, 0,
                          parent_cluster, 0);
            }

            for (const auto& current : nodes)
            {
                uint8_t checksum{};
                for (const auto c : current.alias)
                {
                    checksum = static_cast<uint8_t>(((checksum & 1) << 7) + (checksum >> 1) + c);
                }

                // The entries of a long name come last part first; each holds 13 characters, and what is left of the
                // last one behind the name's end is filled with FFFF.
                const auto parts = long_name_entries(current);
                for (auto part = parts; part > 0; --part)
                {
                    const auto offset = index++ * entry_bytes;
                    put<uint8_t>(directory, offset, static_cast<uint8_t>(part | (part == parts ? 0x40 : 0)));
                    put<uint8_t>(directory, offset + 11, attribute_long_name);
                    put<uint8_t>(directory, offset + 13, checksum);
                    constexpr std::array<size_t, long_name_characters> places{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
                    for (size_t i = 0; i < places.size(); ++i)
                    {
                        const auto position = (part - 1) * long_name_characters + i;
                        char16_t character = 0xFFFF;
                        if (position <= current.name.size())
                        {
                            character = position < current.name.size() ? current.name[position] : u'\0';
                        }
                        put(directory, offset + places[i], character);
                    }
                }

                put_entry(directory, index++, current.alias, current.directory ? attribute_directory : attribute_archive,
                          current.case_flags, current.cluster, current.directory ? 0 : static_cast<uint32_t>(current.size));
            }
            return directory;
        }
    }

    std::filesystem::path openable(const std::filesystem::path& file)
    {
#ifdef _WIN32
        // Whole, with the separators of Windows and nothing left in it to work out, which is how the long form is
        // taken. A path that is short enough stays as it is.
        constexpr size_t longest = 240;
        constexpr std::wstring_view as_it_is{LR"(\\?\)"};
        constexpr std::wstring_view of_a_server{LR"(\\)"};
        std::error_code error{};
        auto whole = std::filesystem::absolute(file, error).lexically_normal();
        whole.make_preferred();
        const auto& text = whole.native();
        if (!error && text.size() >= longest && !text.starts_with(as_it_is))
        {
            return text.starts_with(of_a_server) ? std::filesystem::path{std::wstring{LR"(\\?\UNC\)"} + text.substr(of_a_server.size())}
                                                 : std::filesystem::path{std::wstring{as_it_is} + text};
        }
#endif
        return file;
    }

    virtual_disk::virtual_disk(const std::filesystem::path& directory, const guid& partition_id, const bool data_partition,
                               const uint64_t free_megabytes, const bool ntfs)
    {
        if (ntfs)
        {
            this->take_volume(ntfs::make_volume(directory, partition_start, free_megabytes, most_files));
        }
        else
        {
            this->make_fat_volume(directory, partition_id, free_megabytes);
        }
        this->sectors_ = partition_start + this->partition_sectors_ + free_sectors_at_the_end;

        // The partition table: a protective MBR, the GPT header and its entries, and their copies at the end.
        const auto last = this->sectors_ - 1;
        std::vector<std::byte> protective(sector_bytes);
        put<uint8_t>(protective, 447, 0x00);
        put<uint8_t>(protective, 448, 0x02);
        put<uint8_t>(protective, 450, 0xEE);
        put<uint8_t>(protective, 451, 0xFF);
        put<uint8_t>(protective, 452, 0xFF);
        put<uint8_t>(protective, 453, 0xFF);
        put<uint32_t>(protective, 454, 1);
        put<uint32_t>(protective, 458, static_cast<uint32_t>(std::min<uint64_t>(last, 0xFFFFFFFFULL)));
        put<uint16_t>(protective, 510, 0xAA55);
        this->made_[0] = std::move(protective);

        // A partition of NTFS is one of basic data: an EFI system partition is FAT.
        const auto of_data = data_partition || ntfs;
        constexpr uint32_t entry_count = 128;
        constexpr uint32_t entry_size = 128;
        std::vector<std::byte> entries(table_entries_sectors * sector_bytes);
        put(entries, 0, of_data ? data_partition_type : system_partition_type);
        put(entries, 16, partition_id);
        put<uint64_t>(entries, 32, partition_start);
        put<uint64_t>(entries, 40, partition_start + this->partition_sectors_ - 1);
        const std::u16string_view label{of_data ? u"Basic data partition" : u"EFI system partition"};
        std::memcpy(entries.data() + 56, label.data(), label.size() * sizeof(char16_t));
        const auto entries_crc = crc32(entries);

        const auto header = [&](const uint64_t own, const uint64_t other, const uint64_t entries_at) {
            constexpr uint32_t header_bytes = 92;
            std::vector<std::byte> bytes(sector_bytes);
            put_text(bytes, 0, "EFI PART");
            put<uint32_t>(bytes, 8, 0x00010000);
            put<uint32_t>(bytes, 12, header_bytes);
            put<uint64_t>(bytes, 24, own);
            put<uint64_t>(bytes, 32, other);
            put<uint64_t>(bytes, 40, 2 + table_entries_sectors);
            put<uint64_t>(bytes, 48, last - table_entries_sectors - 1);
            put(bytes, 56, disk_id);
            put<uint64_t>(bytes, 72, entries_at);
            put<uint32_t>(bytes, 80, entry_count);
            put<uint32_t>(bytes, 84, entry_size);
            put<uint32_t>(bytes, 88, entries_crc);
            put<uint32_t>(bytes, 16, crc32(std::span{bytes}.first(header_bytes)));
            return bytes;
        };

        this->made_[1] = header(1, last, 2);
        this->made_[2] = entries;
        this->made_[last - table_entries_sectors] = std::move(entries);
        this->made_[last] = header(last, 1, last - table_entries_sectors);
    }

    void virtual_disk::take_volume(ntfs::volume volume)
    {
        this->partition_sectors_ = volume.sectors;
        for (auto& [sector, made] : volume.made)
        {
            this->made_[partition_start + sector] = std::move(made);
        }
        for (const auto& [sector, stretch] : volume.filled)
        {
            this->filled_[partition_start + sector] = stretch;
        }
        for (auto& [sector, file] : volume.files)
        {
            this->files_[partition_start + sector] = file_extent{.host = std::move(file.first), .size = file.second};
        }
        for (auto& [sector, owner] : volume.owners)
        {
            this->owners_[partition_start + sector] = std::move(owner);
        }
    }

    void virtual_disk::make_fat_volume(const std::filesystem::path& directory, const guid& partition_id, const uint64_t free_megabytes)
    {
        size_t count{};
        auto tree = scan(directory, count);
        name_files(tree);

        const auto root_clusters = directory_clusters(tree, true);
        auto next = first_data_cluster + root_clusters;
        place(tree, next);

        const auto used = next - first_data_cluster;
        constexpr uint64_t megabyte = 0x100000;
        const auto asked_free = static_cast<uint32_t>(free_megabytes * megabyte / sector_bytes);
        const auto clusters = std::max(minimum_clusters, used + used / 8 + 1024 + asked_free);
        const auto table_sectors =
            static_cast<uint32_t>((uint64_t{clusters + first_data_cluster} * sizeof(uint32_t) + sector_bytes - 1) / sector_bytes);
        const auto data_start = reserved_sectors + 2 * table_sectors;
        this->partition_sectors_ = uint64_t{data_start} + clusters;
        const auto sector_of = [&](const uint32_t cluster) { return partition_start + data_start + cluster - first_data_cluster; };

        // The allocation table: every file and directory is one run of clusters.
        std::vector<uint32_t> table(clusters + first_data_cluster);
        table[0] = 0x0FFFFFF8;
        table[1] = end_of_chain;
        const auto chain = [&](const uint32_t first, const uint32_t run) {
            for (uint32_t i = 0; i < run; ++i)
            {
                table[first + i] = i + 1 < run ? first + i + 1 : end_of_chain;
            }
        };

        chain(first_data_cluster, root_clusters);
        this->made_[sector_of(first_data_cluster)] = make_directory(tree, first_data_cluster, 0, true);
        this->owners_[sector_of(first_data_cluster)] = {uint64_t{root_clusters}, "\\"};
        const auto lay_out = [&](const auto& self, const std::vector<node>& nodes, const uint32_t parent,
                                 const std::string& directory) -> void {
            for (const auto& current : nodes)
            {
                chain(current.cluster, current.clusters);
                auto path = directory + to_utf8(current.name);
                if (current.directory)
                {
                    path += "\\";
                    this->made_[sector_of(current.cluster)] = make_directory(current.children, current.cluster, parent, false);
                    this->owners_[sector_of(current.cluster)] = {uint64_t{current.clusters}, path};
                    self(self, current.children, current.cluster, path);
                }
                else if (current.clusters != 0)
                {
                    this->files_[sector_of(current.cluster)] = file_extent{.host = current.host, .size = current.size};
                    this->owners_[sector_of(current.cluster)] = {uint64_t{current.clusters}, std::move(path)};
                }
            }
        };
        // The parent of a directory of the root is written as cluster 0.
        lay_out(lay_out, tree, 0, "\\");

        std::vector<std::byte> table_bytes(static_cast<size_t>(table_sectors) * sector_bytes);
        std::memcpy(table_bytes.data(), table.data(), table.size() * sizeof(uint32_t));
        this->made_[partition_start + reserved_sectors] = table_bytes;
        this->made_[partition_start + reserved_sectors + table_sectors] = std::move(table_bytes);

        std::vector<std::byte> boot(sector_bytes);
        constexpr std::array<uint8_t, 3> jump{0xEB, 0x58, 0x90};
        std::memcpy(boot.data(), jump.data(), jump.size());
        put_text(boot, 3, "MSDOS5.0");
        put<uint16_t>(boot, 11, static_cast<uint16_t>(sector_bytes));
        put<uint8_t>(boot, 13, 1);
        put<uint16_t>(boot, 14, static_cast<uint16_t>(reserved_sectors));
        put<uint8_t>(boot, 16, 2);
        put<uint8_t>(boot, 21, 0xF8);
        put<uint16_t>(boot, 24, 63);
        put<uint16_t>(boot, 26, 255);
        put<uint32_t>(boot, 28, static_cast<uint32_t>(partition_start));
        put<uint32_t>(boot, 32, static_cast<uint32_t>(this->partition_sectors_));
        put<uint32_t>(boot, 36, table_sectors);
        put<uint32_t>(boot, 44, first_data_cluster);
        put<uint16_t>(boot, 48, 1);
        put<uint16_t>(boot, 50, static_cast<uint16_t>(backup_boot_sector));
        put<uint8_t>(boot, 64, 0x80);
        put<uint8_t>(boot, 66, 0x29);
        put<uint32_t>(boot, 67, partition_id.data1);
        put_text(boot, 71, "EFI        ");
        put_text(boot, 82, "FAT32   ");
        put<uint16_t>(boot, 510, 0xAA55);

        std::vector<std::byte> information(sector_bytes);
        put<uint32_t>(information, 0, 0x41615252);
        put<uint32_t>(information, 484, 0x61417272);
        put<uint32_t>(information, 488, clusters - used);
        put<uint32_t>(information, 492, next);
        put<uint32_t>(information, 508, 0xAA550000);

        this->made_[partition_start] = boot;
        this->made_[partition_start + 1] = information;
        this->made_[partition_start + backup_boot_sector] = std::move(boot);
        this->made_[partition_start + backup_boot_sector + 1] = std::move(information);
    }

    virtual_disk::virtual_disk(const std::filesystem::path& image)
    {
        std::error_code error{};
        const auto size = std::filesystem::file_size(image, error);
        if (error || size % sector_bytes != 0 || size / sector_bytes <= partition_start)
        {
            throw std::runtime_error("The disk image " + image.string() + " is no disk the firmware wrote");
        }
        this->sectors_ = size / sector_bytes;
        this->files_.emplace(0, file_extent{.host = openable(image), .size = size});

        // The partition is the first entry of the table that the header in the second sector points at.
        constexpr size_t entries_at = 72;
        constexpr size_t first_at = 32;
        constexpr size_t last_at = 40;
        std::vector<std::byte> sector(sector_bytes);
        uint64_t entries{};
        uint64_t first{};
        uint64_t last{};
        if (this->read(1, sector))
        {
            std::memcpy(&entries, sector.data() + entries_at, sizeof(entries));
        }
        if (entries != 0 && this->read(entries, sector))
        {
            std::memcpy(&first, sector.data() + first_at, sizeof(first));
            std::memcpy(&last, sector.data() + last_at, sizeof(last));
        }
        if (first != partition_start || last < first || last >= this->sectors_)
        {
            throw std::runtime_error("The disk image " + image.string() + " is no disk the firmware wrote");
        }
        this->partition_sectors_ = last - first + 1;
    }

    bool virtual_disk::read_sector(const uint64_t sector, const std::span<std::byte> data) const
    {
        if (const auto written = this->written_.find(sector); written != this->written_.end())
        {
            std::ranges::copy(written->second, data.begin());
            return true;
        }

        std::ranges::fill(data, std::byte{});
        if (auto made = this->made_.upper_bound(sector); made != this->made_.begin())
        {
            --made;
            const auto offset = (sector - made->first) * sector_bytes;
            if (offset < made->second.size())
            {
                std::copy_n(made->second.begin() + static_cast<ptrdiff_t>(offset), sector_bytes, data.begin());
                return true;
            }
        }

        if (auto filled = this->filled_.upper_bound(sector); filled != this->filled_.begin())
        {
            --filled;
            if (sector - filled->first < filled->second.first)
            {
                std::ranges::fill(data, filled->second.second);
                return true;
            }
        }

        if (auto file = this->files_.upper_bound(sector); file != this->files_.begin())
        {
            --file;
            const auto offset = (sector - file->first) * sector_bytes;
            if (offset < file->second.size &&
                !read_host(file->second.host, offset,
                           data.first(static_cast<size_t>(std::min<uint64_t>(sector_bytes, file->second.size - offset)))))
            {
                this->unreadable_ = file->second.host;
                return false;
            }
        }
        return true;
    }

    bool virtual_disk::read(const uint64_t sector, const std::span<std::byte> data) const
    {
        const auto count = data.size() / sector_bytes;
        this->unreadable_.clear();
        if (data.size() % sector_bytes != 0 || sector > this->sectors_ || count > this->sectors_ - sector)
        {
            return false;
        }

        for (uint64_t i = 0; i < count;)
        {
            // The sectors of a file are read from the host in one go, up to the next one that was written to.
            const auto current = sector + i;
            auto file = this->files_.upper_bound(current);
            const auto written = this->written_.lower_bound(current);
            const auto unwritten = written == this->written_.end() ? count - i : std::min(count - i, written->first - current);
            if (unwritten != 0 && file != this->files_.begin())
            {
                --file;
                const auto offset = (current - file->first) * sector_bytes;
                if (offset < file->second.size)
                {
                    const auto file_sectors = (file->second.size - offset + sector_bytes - 1) / sector_bytes;
                    const auto run = std::min(unwritten, file_sectors);
                    const auto target = data.subspan(static_cast<size_t>(i * sector_bytes), static_cast<size_t>(run * sector_bytes));
                    std::ranges::fill(target, std::byte{});
                    if (!read_host(file->second.host, offset,
                                   target.first(static_cast<size_t>(std::min<uint64_t>(target.size(), file->second.size - offset)))))
                    {
                        this->unreadable_ = file->second.host;
                        return false;
                    }
                    i += run;
                    continue;
                }
            }

            if (!this->read_sector(current, data.subspan(static_cast<size_t>(i * sector_bytes), sector_bytes)))
            {
                return false;
            }
            ++i;
        }
        return true;
    }

    std::vector<std::string_view> virtual_disk::owners_of(const uint64_t sector, const uint64_t count) const
    {
        std::vector<std::string_view> owners{};
        auto next = this->owners_.upper_bound(sector);
        if (next != this->owners_.begin())
        {
            const auto& [first, owner] = *std::prev(next);
            if (sector - first < owner.first)
            {
                owners.emplace_back(owner.second);
            }
        }
        for (; next != this->owners_.end() && next->first - sector < count; ++next)
        {
            owners.emplace_back(next->second.second);
        }
        return owners;
    }

    bool virtual_disk::write(const uint64_t sector, const std::span<const std::byte> data)
    {
        const auto count = data.size() / sector_bytes;
        if (data.size() % sector_bytes != 0 || sector > this->sectors_ || count > this->sectors_ - sector)
        {
            return false;
        }

        for (uint64_t i = 0; i < count; ++i)
        {
            const auto part = data.subspan(static_cast<size_t>(i * sector_bytes), sector_bytes);
            this->written_[sector + i].assign(part.begin(), part.end());
        }
        return true;
    }
}
