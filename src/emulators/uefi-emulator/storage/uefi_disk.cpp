#include "uefi_disk.hpp"
#include "../state/uefi_archive.hpp"
#include "uefi_disk_files.hpp"
#include "../state/uefi_fingerprint.hpp"
#include "../uefi_internal.hpp"
#include "uefi_ntfs.hpp"
#include "uefi_volume.hpp"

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
        constexpr size_t most_files = 200000;

        // 1 January 2026, as FAT writes a date.
        constexpr uint16_t made_on = ((2026 - 1980) << 9) | (1 << 5) | 1;

        constexpr guid
            data_partition_type{0xEBD0A0A2, 0xB9E5, 0x4433, {0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7}};

        constexpr guid disk_id{0x5D2E8F10, 0x3A4B, 0x4C6D, {0x9E, 0x7F, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65}};

        struct node
        {
            std::u16string name{};
            std::filesystem::path host{};
            bool directory{};
            uint64_t size{};
            uint32_t cluster{};
            uint32_t clusters{};
            fat::file_names names{};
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

        std::shared_ptr<const std::filesystem::path> shared(std::filesystem::path file)
        {
            return std::make_shared<const std::filesystem::path>(std::move(file));
        }

        // A file that is the disk, sector for sector.
        disk_layout layout_of_sectors(const std::filesystem::path& file)
        {
            std::error_code error{};
            const auto size = std::filesystem::file_size(openable(file), error);

            if (error || size == 0 || size % sector_bytes != 0)
            {
                throw std::runtime_error(utf8_path_string(file) + " is no image of a disk");
            }

            return {.sectors = size / sector_bytes, .files = {file}, .stretches = {{.size = size}}};
        }

        std::vector<node> scan(const std::filesystem::path& directory, size_t& count)
        {
            std::vector<node> nodes{};
            std::error_code error{};
            const std::filesystem::directory_iterator end{};

            for (std::filesystem::directory_iterator entry{
                     openable(directory),
                     std::filesystem::directory_options::skip_permission_denied,
                     error,
                 };
                 !error && entry != end && count < most_files;
                 entry.increment(error))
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

        void name_files(std::vector<node>& nodes)
        {
            std::set<fat::short_name> taken{};

            for (auto& current : nodes)
            {
                current.names = fat::name_file(current.name, taken);
                taken.insert(current.names.alias);
                name_files(current.children);
            }
        }

        // A directory is the entries of its files, each with the entries of its long name before it, behind the
        // volume's label in the root and the two dot entries anywhere else, and an entry of zeros at the end.
        uint32_t directory_clusters(const std::vector<node>& nodes, const bool root)
        {
            size_t entries = root ? 1 : 2;

            for (const auto& current : nodes)
            {
                entries += fat::entries_of(current.name, current.names);
            }

            return static_cast<uint32_t>(((entries + 1) * fat::entry_bytes + sector_bytes - 1) / sector_bytes);
        }

        void place(std::vector<node>& nodes, uint32_t& next)
        {
            for (auto& current : nodes)
            {
                current.clusters = current.directory
                    ? directory_clusters(current.children, false)
                    : static_cast<uint32_t>((current.size + sector_bytes - 1) / sector_bytes);

                current.cluster = current.clusters == 0 ? 0 : next;
                next += current.clusters;
            }

            for (auto& current : nodes)
            {
                place(current.children, next);
            }
        }

        std::vector<std::byte> make_directory(
            const std::vector<node>& nodes,
            const uint32_t own_cluster,
            const uint32_t parent_cluster,
            const bool root
        )
        {
            std::vector<std::byte> directory(static_cast<size_t>(directory_clusters(nodes, root)) * sector_bytes);
            auto rest = std::span{directory};

            const auto add = [&](const std::span<const std::byte> entries) {
                std::ranges::copy(entries, rest.begin());
                rest = rest.subspan(entries.size());
            };

            const auto record = [](const uint8_t attributes, const uint32_t cluster, const uint64_t size) {
                return fat::file_record{
                    .attributes = attributes,
                    .cluster = cluster,
                    .size = static_cast<uint32_t>(size),
                    .created_on = made_on,
                    .accessed_on = made_on,
                    .modified_on = made_on,
                };
            };

            const auto add_plain = [&](const fat::short_name& alias, const uint8_t attributes, const uint32_t cluster) {
                std::array<std::byte, fat::entry_bytes> entry{};
                fat::put_entry(entry, alias, 0, record(attributes, cluster, 0));
                add(entry);
            };

            if (root)
            {
                add_plain({'E', 'F', 'I', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}, fat::attribute_volume, 0);
            }
            else
            {
                add_plain(
                    {'.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}, fat::attribute_directory, own_cluster
                );

                add_plain(
                    {'.', '.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '}, fat::attribute_directory, parent_cluster
                );
            }

            for (const auto& current : nodes)
            {
                add(fat::make_entries(
                    current.name,
                    current.names,
                    record(
                        current.directory ? fat::attribute_directory : fat::attribute_archive,
                        current.cluster,
                        current.directory ? 0 : current.size
                    )
                ));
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
            return text.starts_with(of_a_server)
                ? std::filesystem::path{std::wstring{LR"(\\?\UNC\)"} + text.substr(of_a_server.size())}
                : std::filesystem::path{std::wstring{as_it_is} + text};
        }
#endif

        return file;
    }

    bool replace_file(const std::filesystem::path& file, const std::span<const uint8_t> contents)
    {
        auto unfinished = file;
        unfinished += ".new";

        {
            std::ofstream stream(openable(unfinished), std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(contents.data()), static_cast<std::streamsize>(contents.size()));
            stream.close();

            if (!stream)
            {
                return false;
            }
        }

        std::error_code error{};
        std::filesystem::rename(openable(unfinished), openable(file), error);

        return !error;
    }

    bool is_below(const std::filesystem::path& directory, const std::filesystem::path& file)
    {
        const auto own_path = [](const std::filesystem::path& given) {
            std::error_code error{};
            const auto whole = std::filesystem::absolute(given).lexically_normal();
            const auto path = std::filesystem::weakly_canonical(whole, error);

            return error ? whole : path;
        };

        const auto top = own_path(directory);
        const auto place = own_path(std::filesystem::absolute(file).parent_path());

        return std::ranges::mismatch(top, place).in1 == top.end();
    }

    virtual_disk::virtual_disk(
        const std::filesystem::path& directory,
        const guid& partition_id,
        const bool data_partition,
        const uint64_t free_megabytes,
        const bool ntfs
    )
    {
        const auto partition_sectors = ntfs
            ? this->take_volume(ntfs::make_volume(directory, partition_start, free_megabytes, most_files))
            : this->make_fat_volume(directory, partition_id, free_megabytes);

        this->sectors_ = partition_start + partition_sectors + free_sectors_at_the_end;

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
        put(entries, 0, of_data ? data_partition_type : guids::system_partition_type);
        put(entries, 16, partition_id);
        put<uint64_t>(entries, 32, partition_start);
        put<uint64_t>(entries, 40, partition_start + partition_sectors - 1);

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

        this->find_partitions();
    }

    void virtual_disk::find_partitions()
    {
        const auto read = [this](const uint64_t sector, const std::span<std::byte> data) {
            return this->read(sector, data);
        };

        this->partitions_ = this->is_cd() ? read_boot_catalog(this->sectors_, read)
                                          : read_partitions(this->sectors_, read);

        const auto system = std::ranges::find_if(this->partitions_, &partition::is_system);
        this->system_ = system != this->partitions_.end() ? static_cast<size_t>(system - this->partitions_.begin()) : 0;
    }

    uint64_t virtual_disk::take_volume(ntfs::volume volume)
    {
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
            this->files_[partition_start + sector] = file_extent{
                .host = shared(std::move(file.first)),
                .size = file.second,
            };
        }

        for (auto& [sector, owner] : volume.owners)
        {
            this->owners_[partition_start + sector] = std::move(owner);
        }

        return volume.sectors;
    }

    uint64_t virtual_disk::make_fat_volume(
        const std::filesystem::path& directory,
        const guid& partition_id,
        const uint64_t free_megabytes
    )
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

        const auto table_sectors = static_cast<uint32_t>(
            (uint64_t{clusters + first_data_cluster} * sizeof(uint32_t) + sector_bytes - 1) / sector_bytes
        );

        const auto data_start = reserved_sectors + 2 * table_sectors;
        const auto partition_sectors = uint64_t{data_start} + clusters;

        const auto sector_of = [&](const uint32_t cluster) {
            return partition_start + data_start + cluster - first_data_cluster;
        };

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

        const auto lay_out = [&](const auto& self,
                                 const std::vector<node>& nodes,
                                 const uint32_t parent,
                                 const std::string& directory) -> void {
            for (const auto& current : nodes)
            {
                chain(current.cluster, current.clusters);

                auto path = directory + to_utf8(current.name);

                if (current.directory)
                {
                    path += "\\";

                    this->made_[sector_of(current.cluster)] = make_directory(
                        current.children, current.cluster, parent, false
                    );

                    this->owners_[sector_of(current.cluster)] = {uint64_t{current.clusters}, path};
                    self(self, current.children, current.cluster, path);
                }
                else if (current.clusters != 0)
                {
                    this->files_[sector_of(current.cluster)] = file_extent{
                        .host = shared(current.host),
                        .size = current.size,
                    };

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
        put<uint32_t>(boot, 32, static_cast<uint32_t>(partition_sectors));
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

        return partition_sectors;
    }

    virtual_disk::virtual_disk(const uint64_t sectors)
        : sectors_(sectors)
    {
    }

    virtual_disk::virtual_disk(const std::filesystem::path& image, const medium kind)
        : kind_(kind)
    {
        const auto layout = is_virtual_disk_file(image) ? read_virtual_disk_file(image) : layout_of_sectors(image);
        this->sectors_ = layout.sectors;

        std::vector<std::shared_ptr<const std::filesystem::path>> hosts{};

        for (const auto& file : layout.files)
        {
            hosts.push_back(shared(openable(file)));
        }

        for (const auto& [sector, file, offset, size] : layout.stretches)
        {
            this->files_.emplace_hint(
                this->files_.end(), sector, file_extent{.host = hosts.at(file), .size = size, .offset = offset}
            );
        }

        this->find_partitions();
    }

    bool virtual_disk::read_sector(const uint64_t sector, const std::span<std::byte> data) const
    {
        if (const auto written = this->written_.find(sector); written != this->written_.end())
        {
            std::ranges::copy(written->second, data.begin());
            return true;
        }

        std::ranges::fill(data, std::byte{});

        if (this->is_discarded(sector))
        {
            return true;
        }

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

            if (offset < file->second.size
                && !read_host(
                    *file->second.host,
                    file->second.offset + offset,
                    data.first(static_cast<size_t>(std::min<uint64_t>(sector_bytes, file->second.size - offset)))
                ))
            {
                this->unreadable_ = *file->second.host;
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
            // The sectors of a file are read from the host in one go, up to the next one that is no longer the file's.
            const auto current = sector + i;
            auto file = this->files_.upper_bound(current);
            const auto untouched = this->untouched_from(current, count - i);

            if (untouched != 0 && file != this->files_.begin())
            {
                --file;

                const auto offset = (current - file->first) * sector_bytes;

                if (offset < file->second.size)
                {
                    const auto file_sectors = (file->second.size - offset + sector_bytes - 1) / sector_bytes;
                    const auto run = std::min(untouched, file_sectors);

                    const auto target = data.subspan(
                        static_cast<size_t>(i * sector_bytes), static_cast<size_t>(run * sector_bytes)
                    );

                    std::ranges::fill(target, std::byte{});

                    if (!read_host(
                            *file->second.host,
                            file->second.offset + offset,
                            target.first(
                                static_cast<size_t>(std::min<uint64_t>(target.size(), file->second.size - offset))
                            )
                        ))
                    {
                        this->unreadable_ = *file->second.host;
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

    uint64_t virtual_disk::fingerprint() const
    {
        class fingerprint result{};

        result.add(static_cast<uint8_t>(this->kind_));
        result.add(this->sectors_);

        for (const auto& [sector, made] : this->made_)
        {
            result.add(sector);
            result.add(std::span<const std::byte>{made});
        }

        std::shared_ptr<const std::filesystem::path> last{};

        for (const auto& [sector, file] : this->files_)
        {
            result.add(sector);
            result.add(file.size);

            if (last != file.host)
            {
                std::error_code error{};

                result.add(
                    static_cast<int64_t>(
                        std::filesystem::last_write_time(openable(*file.host), error).time_since_epoch().count()
                    )
                );

                last = file.host;
            }
        }

        // A disk image is a single file, and too large to be read whole.
        if (this->made_.empty() && last)
        {
            constexpr uint64_t samples = 64;

            std::error_code error{};
            const auto sectors = std::filesystem::file_size(openable(*last), error) / sector_bytes;
            std::vector<std::byte> content(static_cast<size_t>(std::min<uint64_t>(0x10000, sectors * sector_bytes)));
            const auto furthest = sectors - content.size() / sector_bytes;

            for (uint64_t i = 0; i < samples; ++i)
            {
                if (error || !read_host(*last, furthest * i / (samples - 1) * sector_bytes, content))
                {
                    throw std::runtime_error("The disk image " + utf8_path_string(*last) + " cannot be read");
                }

                result.add(std::span<const std::byte>{content});
            }
        }

        return result.value();
    }

    void virtual_disk::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write<uint64_t>(this->written_.size());

        for (auto entry = this->written_.begin(); entry != this->written_.end();)
        {
            // Sectors one behind the other, together.
            const auto first = entry->first;
            std::vector<std::byte> run{};

            for (auto next = first; entry != this->written_.end() && entry->first == next; ++entry, ++next)
            {
                run.insert(run.end(), entry->second.begin(), entry->second.end());
            }

            buffer.write(first);
            buffer.write_vector(run);
        }

        archive::write(buffer, this->discarded_);
        archive::write(buffer, this->partitions_);
        archive::write(buffer, this->system_);
    }

    void virtual_disk::deserialize(utils::buffer_deserializer& buffer)
    {
        this->written_.clear();

        const auto count = buffer.read<uint64_t>();

        while (this->written_.size() < count)
        {
            const auto first = buffer.read<uint64_t>();
            const auto run = buffer.read_vector<std::byte>();

            if (run.empty() || !this->write(first, run))
            {
                throw std::runtime_error("The disk has no such sectors as were written to it");
            }
        }

        archive::read(buffer, this->discarded_);
        archive::read(buffer, this->partitions_);
        archive::read(buffer, this->system_);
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

        if (this->is_cd() || data.size() % sector_bytes != 0 || sector > this->sectors_
            || count > this->sectors_ - sector)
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

    void virtual_disk::discard(const uint64_t sector, const uint64_t count)
    {
        auto first = sector;
        auto end = sector + count;

        this->written_.erase(this->written_.lower_bound(first), this->written_.lower_bound(end));

        // Those it touches become one with it.
        auto next = this->discarded_.upper_bound(end);

        while (next != this->discarded_.begin() && std::prev(next)->second >= first)
        {
            const auto touched = std::prev(next);
            first = std::min(first, touched->first);
            end = std::max(end, touched->second);
            next = this->discarded_.erase(touched);
        }

        this->discarded_[first] = end;
    }

    bool virtual_disk::is_discarded(const uint64_t sector) const
    {
        const auto behind = this->discarded_.upper_bound(sector);
        return behind != this->discarded_.begin() && sector < std::prev(behind)->second;
    }

    uint64_t virtual_disk::untouched_from(const uint64_t sector, const uint64_t most) const
    {
        if (this->is_discarded(sector))
        {
            return 0;
        }

        auto end = sector + most;

        if (const auto written = this->written_.lower_bound(sector); written != this->written_.end())
        {
            end = std::min(end, written->first);
        }

        if (const auto discarded = this->discarded_.upper_bound(sector); discarded != this->discarded_.end())
        {
            end = std::min(end, discarded->first);
        }

        return end - sector;
    }
}

namespace sogen
{
    bool is_disk_image(const std::filesystem::path& file)
    {
        // One of a virtual machine that cannot be used is a disk all the same, and whoever starts from it is told why.
        if (uefi::is_virtual_disk_file(file))
        {
            return true;
        }

        std::array<std::byte, 2> head{};

        if (!uefi::read_host(file, 0, head) || std::memcmp(head.data(), "MZ", head.size()) == 0)
        {
            return false;
        }

        try
        {
            return !uefi::virtual_disk{file}.partitions().empty();
        }
        catch (const std::runtime_error&)
        {
            return false;
        }
    }
}
