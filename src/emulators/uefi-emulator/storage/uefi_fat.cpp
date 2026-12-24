#include "../uefi_internal.hpp"
#include "uefi_volume.hpp"

#include <algorithm>
#include <bit>
#include <ranges>

namespace sogen::uefi
{
    namespace
    {
        constexpr uint64_t sector_bytes = virtual_disk::sector_size;
        constexpr uint32_t first_data_cluster = 2;

        // The root directory of a volume of FAT12 or FAT16, which has a place of its own before the first cluster.
        constexpr uint32_t fixed_root = 0xFFFFFFFF;

        // The table of a volume with fewer clusters than this has entries of 12 bits, and of one with fewer than
        // that, 16.
        constexpr uint32_t clusters_of_fat16 = 4085;
        constexpr size_t long_name_characters = 13;

        constexpr std::array<size_t, long_name_characters>
            character_places{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};

        constexpr uint8_t last_part = 0x40;
        constexpr uint8_t lower_case_base = 0x08;
        constexpr uint8_t lower_case_extension = 0x10;
        constexpr uint8_t deleted = 0xE5;

        // The first letter E5 of a name, which would say that the entry is deleted.
        constexpr uint8_t letter_e5 = 0x05;
        constexpr int16_t no_time_zone = 0x7FF;

        // A directory entry.
        constexpr size_t attributes_at = 11;
        constexpr size_t case_flags_at = 12;
        constexpr size_t checksum_at = 13;
        constexpr size_t created_at_at = 14;
        constexpr size_t created_on_at = 16;
        constexpr size_t accessed_on_at = 18;
        constexpr size_t cluster_high_at = 20;
        constexpr size_t modified_at_at = 22;
        constexpr size_t modified_on_at = 24;
        constexpr size_t cluster_low_at = 26;
        constexpr size_t size_at = 28;

        using bytes_view = std::span<const std::byte>;

        template <typename T>
        T get(const bytes_view bytes, const size_t offset)
        {
            T value{};
            std::memcpy(&value, bytes.data() + offset, sizeof(T));

            return value;
        }

        template <typename T>
        void put(const std::span<std::byte> bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(T));
        }

        bool is_short_name_character(const char16_t c)
        {
            constexpr std::u16string_view others{u"$%'-_@~`!(){}^#&"};

            return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9')
                || others.find(c) != std::u16string_view::npos;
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

        uint8_t checksum_of(const fat::short_name& alias)
        {
            uint8_t checksum{};

            for (const auto c : alias)
            {
                checksum = static_cast<uint8_t>(((checksum & 1) << 7) + (checksum >> 1) + c);
            }

            return checksum;
        }

        fat::short_name alias_of(const bytes_view entry)
        {
            auto alias = get<fat::short_name>(entry, 0);
            alias[0] = alias[0] == letter_e5 ? deleted : alias[0];

            return alias;
        }

        std::u16string name_of(const fat::short_name& alias, const uint8_t case_flags)
        {
            const auto part = [&](const size_t first, const size_t length, const uint8_t lower_case) {
                std::u16string text{};

                for (const auto c : std::span{alias}.subspan(first, length))
                {
                    text += static_cast<char16_t>(
                        (case_flags & lower_case) != 0 && c >= 'A' && c <= 'Z' ? c + 0x20 : c
                    );
                }

                text.erase(text.find_last_not_of(u' ') + 1);

                return text;
            };

            const auto extension = part(8, 3, lower_case_extension);

            return part(0, 8, lower_case_base) + (extension.empty() ? u"" : u".") + extension;
        }

        bool is_long_name_entry(const bytes_view entry)
        {
            return (get<uint8_t>(entry, attributes_at) & 0x3F) == fat::attribute_long_name;
        }

        bool is_free(const bytes_view entry)
        {
            const auto first = get<uint8_t>(entry, 0);
            return first == 0 || first == deleted;
        }

        time to_time(const uint16_t date, const uint16_t clock)
        {
            time result{};
            result.year = static_cast<uint16_t>(1980 + (date >> 9));
            result.month = static_cast<uint8_t>((date >> 5) & 0xF);
            result.day = static_cast<uint8_t>(date & 0x1F);
            result.hour = static_cast<uint8_t>(clock >> 11);
            result.minute = static_cast<uint8_t>((clock >> 5) & 0x3F);
            result.second = static_cast<uint8_t>((clock & 0x1F) * 2);
            result.time_zone = no_time_zone;

            return result;
        }

        uint16_t date_of(const time& point)
        {
            const auto year = std::clamp<uint16_t>(point.year, 1980, 2107) - 1980;
            return static_cast<uint16_t>((year << 9) | (point.month << 5) | point.day);
        }

        uint16_t clock_of(const time& point)
        {
            return static_cast<uint16_t>((point.hour << 11) | (point.minute << 5) | (point.second / 2));
        }

        // A stretch of clusters that lie one behind the other.
        struct run
        {
            uint32_t first{};
            uint32_t count{};
        };

        // One file as a directory has it.
        struct listed_file
        {
            std::u16string name{};
            fat::short_name alias{};
            uint32_t entry{};
            std::array<std::byte, fat::entry_bytes> record{};
        };

        class fat_volume final : public file_volume
        {
          public:
            fat_volume(
                virtual_disk& disk,
                const uint64_t first_sector,
                const uint64_t most_sectors,
                const bytes_view boot
            )
                : disk_(&disk),
                  first_sector_(first_sector),
                  sectors_per_cluster_(get<uint8_t>(boot, 13)),
                  reserved_(get<uint16_t>(boot, 14)),
                  tables_(get<uint8_t>(boot, 16)),
                  table_sectors_(is_fat32(boot) ? get<uint32_t>(boot, 36) : get<uint16_t>(boot, 22)),
                  root_(is_fat32(boot) ? get<uint32_t>(boot, 44) : fixed_root),
                  root_sectors_(
                      is_fat32(boot) ? 0
                                     : (get<uint16_t>(boot, 17) * fat::entry_bytes + sector_bytes - 1) / sector_bytes
                  ),
                  information_(is_fat32(boot) ? get<uint16_t>(boot, 48) : 0),
                  data_start_(uint64_t{reserved_} + uint64_t{tables_} * table_sectors_ + root_sectors_)
            {
                const auto short_count = get<uint16_t>(boot, 19);
                const auto told = short_count != 0 ? short_count : get<uint32_t>(boot, 32);
                const auto sectors = std::min<uint64_t>(told, most_sectors);

                const auto by_data = sectors > this->data_start_
                    ? (sectors - this->data_start_) / this->sectors_per_cluster_
                    : 0;

                this->entry_bits_ = is_fat32(boot) ? 32 : (by_data < clusters_of_fat16 ? 12 : 16);

                const auto by_table = uint64_t{this->table_sectors_} * sector_bytes * 8 / this->entry_bits_;
                this->end_ = static_cast<uint32_t>(std::min<uint64_t>(by_data + first_data_cluster, by_table));
            }

            // A volume of FAT32 has the size of its tables in another place, and none in this one.
            static bool is_fat32(const bytes_view boot)
            {
                return get<uint16_t>(boot, 22) == 0;
            }

            volume_details details() const override
            {
                volume_details details{};

                for (const auto& entry : this->label_entry())
                {
                    details.label = name_of(alias_of(entry.record), 0);
                }

                std::erase(details.label, u'.');

                details.size = uint64_t{this->end_ - first_data_cluster} * this->cluster_bytes();
                details.free = uint64_t{this->free_clusters()} * this->cluster_bytes();
                details.block = static_cast<uint32_t>(this->cluster_bytes());
                details.read_only = this->disk_->is_cd();

                return details;
            }

            std::optional<volume_file> find(const volume_file& directory, const std::u16string_view name) const override
            {
                const auto cluster = this->directory_cluster(directory);

                for (auto& candidate : this->files_of(cluster))
                {
                    if (is_dot(candidate)
                        || (!same_name(candidate.name, name) && !same_name(name_of(candidate.alias, 0), name)))
                    {
                        continue;
                    }

                    auto path = directory.is_root() ? std::u16string{u"\\"} : directory.path + u"\\";
                    path += candidate.name;

                    return volume_file{
                        .path = std::move(path),
                        .directory = (get<uint8_t>(candidate.record, attributes_at) & fat::attribute_directory) != 0,
                        .entry_directory = cluster,
                        .entry = candidate.entry,
                    };
                }

                return std::nullopt;
            }

            std::vector<file_details> list(const volume_file& directory) const override
            {
                std::vector<file_details> files{};

                for (const auto& file : this->files_of(this->directory_cluster(directory)))
                {
                    files.push_back(this->describe(file.name, file.record));
                }

                return files;
            }

            file_details describe(const volume_file& file) const override
            {
                if (file.is_root())
                {
                    file_details details{.attributes = file::attribute_directory};
                    details.size = details.space = this->space_of(this->root_);
                    details.created = details.accessed = details.modified = to_time((1 << 5) | 1, 0);

                    return details;
                }

                return this->describe(std::u16string{file.name()}, this->record_of(file));
            }

            void read(const volume_file& file, const uint64_t offset, const std::span<std::byte> data) const override
            {
                this->read_chain(cluster_of(this->record_of(file)), offset, data);
            }

            volume_file create(
                const volume_file& directory,
                const std::u16string_view name,
                const uint64_t attributes,
                const time& now
            ) override
            {
                fat::file_record record{.attributes = static_cast<uint8_t>(attributes)};
                record.created_on = record.accessed_on = record.modified_on = date_of(now);
                record.created_at = record.modified_at = clock_of(now);

                const auto is_directory = (attributes & file::attribute_directory) != 0;
                const auto parent = this->directory_cluster(directory);

                if (!is_directory)
                {
                    record.attributes |= fat::attribute_archive;
                    return this->enter(directory, name, record);
                }

                record.cluster = this->allocate(1, 0);
                this->clear(record.cluster, 0, this->cluster_bytes());

                std::array<std::byte, 2 * fat::entry_bytes> dots{};
                auto above = record;

                above.cluster = parent == this->root_ ? 0 : parent;

                constexpr fat::short_name dot{'.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '};
                constexpr fat::short_name dot_dot{'.', '.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '};

                fat::put_entry(std::span{dots}.first(fat::entry_bytes), dot, 0, record);
                fat::put_entry(std::span{dots}.subspan(fat::entry_bytes), dot_dot, 0, above);
                this->write_chain(record.cluster, 0, dots);

                try
                {
                    return this->enter(directory, name, record);
                }
                catch (const volume_error&)
                {
                    this->release(record.cluster);
                    throw;
                }
            }

            void write(const volume_file& file, const uint64_t offset, const bytes_view data, const time& now) override
            {
                auto record = this->record_of(file);

                if (offset + data.size() > get<uint32_t>(record, size_at))
                {
                    this->resize(file, offset + data.size(), now);
                    record = this->record_of(file);
                }

                this->write_chain(cluster_of(record), offset, data);
                this->touch(file, record, now);
            }

            void resize(const volume_file& file, const uint64_t size, const time& now) override
            {
                if (size > 0xFFFFFFFFULL)
                {
                    throw volume_error{volume_full};
                }

                auto record = this->record_of(file);
                auto first = cluster_of(record);
                const auto old_size = get<uint32_t>(record, size_at);

                const auto clusters_for = [this](const uint64_t bytes) {
                    return static_cast<uint32_t>((bytes + this->cluster_bytes() - 1) / this->cluster_bytes());
                };

                const auto runs = this->chain(first);
                const auto has = count_of(runs);
                const auto needs = clusters_for(size);

                if (needs > has)
                {
                    const auto added = this->allocate(
                        needs - has, runs.empty() ? 0 : runs.back().first + runs.back().count - 1
                    );

                    first = first == 0 ? added : first;
                }
                else if (needs < has)
                {
                    this->shorten(runs, needs);
                    first = needs == 0 ? 0 : first;
                }

                if (size > old_size)
                {
                    this->clear(first, old_size, size - old_size);
                }

                put(std::span{record}, cluster_high_at, static_cast<uint16_t>(first >> 16));
                put(std::span{record}, cluster_low_at, static_cast<uint16_t>(first));
                put(std::span{record}, size_at, static_cast<uint32_t>(size));

                this->touch(file, record, now);
            }

            void change(const volume_file& file, const file_details& wanted) override
            {
                auto record = this->record_of(file);
                constexpr auto changeable = file::valid_attributes & ~file::attribute_directory;

                const auto kept = get<uint8_t>(record, attributes_at) & ~changeable;
                put(std::span{record}, attributes_at, static_cast<uint8_t>(kept | (wanted.attributes & changeable)));

                if (wanted.created.year != 0)
                {
                    put(std::span{record}, created_on_at, date_of(wanted.created));
                    put(std::span{record}, created_at_at, clock_of(wanted.created));
                }

                if (wanted.accessed.year != 0)
                {
                    put(std::span{record}, accessed_on_at, date_of(wanted.accessed));
                }

                if (wanted.modified.year != 0)
                {
                    put(std::span{record}, modified_on_at, date_of(wanted.modified));
                    put(std::span{record}, modified_at_at, clock_of(wanted.modified));
                }

                this->put_record(file, record);
            }

            volume_file move(
                const volume_file& file,
                const volume_file& directory,
                const std::u16string_view name
            ) override
            {
                const auto bytes = this->record_of(file);

                const fat::file_record record{
                    .attributes = get<uint8_t>(bytes, attributes_at),
                    .cluster = cluster_of(bytes),
                    .size = get<uint32_t>(bytes, size_at),
                    .created_on = get<uint16_t>(bytes, created_on_at),
                    .created_at = get<uint16_t>(bytes, created_at_at),
                    .accessed_on = get<uint16_t>(bytes, accessed_on_at),
                    .modified_on = get<uint16_t>(bytes, modified_on_at),
                    .modified_at = get<uint16_t>(bytes, modified_at_at),
                };

                const auto moved = this->enter(directory, name, record, &file);

                this->remove_entries(file);

                if (file.directory && moved.entry_directory != file.entry_directory)
                {
                    const auto above = moved.entry_directory == this->root_ ? 0 : moved.entry_directory;
                    std::array<std::byte, fat::entry_bytes> dot_dot{};

                    this->read_chain(record.cluster, fat::entry_bytes, dot_dot);
                    put(std::span{dot_dot}, cluster_high_at, static_cast<uint16_t>(above >> 16));
                    put(std::span{dot_dot}, cluster_low_at, static_cast<uint16_t>(above));
                    this->write_chain(record.cluster, fat::entry_bytes, dot_dot);
                }

                return moved;
            }

            void remove(const volume_file& file) override
            {
                const auto first = cluster_of(this->record_of(file));

                if (file.directory && std::ranges::any_of(this->files_of(first), [](const listed_file& entry) {
                        return !is_dot(entry);
                    }))
                {
                    throw volume_error{access_denied};
                }

                this->remove_entries(file);
                this->release(first);
            }

            void set_label(const std::u16string_view label) override
            {
                fat::short_name alias{};
                alias.fill(' ');

                const auto wrong = [](const char16_t c) {
                    return c != u' ' && !is_short_name_character(c);
                };

                if (label.size() > alias.size() || std::ranges::any_of(label, wrong))
                {
                    throw volume_error{invalid_parameter};
                }

                std::ranges::transform(label, alias.begin(), upper);

                const auto present = this->label_entry();

                if (label.empty())
                {
                    if (!present.empty())
                    {
                        this->remove_entries(
                            {.path = u"\\?", .entry_directory = this->root_, .entry = present.front().entry}
                        );
                    }

                    return;
                }

                std::array<std::byte, fat::entry_bytes> entry{};
                fat::put_entry(entry, alias, 0, {.attributes = fat::attribute_volume});

                const auto place = present.empty() ? this->make_room(this->root_, 1) : present.front().entry;
                this->write_chain(this->root_, uint64_t{place} * fat::entry_bytes, entry);
            }

          private:
            using record_bytes = std::array<std::byte, fat::entry_bytes>;

            virtual_disk* disk_{};
            uint64_t first_sector_{};
            uint32_t sectors_per_cluster_{};
            uint32_t reserved_{};
            uint32_t tables_{};
            uint32_t table_sectors_{};
            uint32_t root_{};
            uint32_t root_sectors_{};
            uint32_t information_{};
            uint32_t entry_bits_{};
            uint64_t data_start_{};

            // The cluster behind the last.
            uint32_t end_{};

            // The bits of a table's entry that are the number of a cluster, and all of them set: the end of a chain.
            uint32_t end_of_chain() const
            {
                return this->entry_bits_ == 32 ? 0x0FFFFFFF : (1U << this->entry_bits_) - 1;
            }

            uint64_t cluster_bytes() const
            {
                return uint64_t{this->sectors_per_cluster_} * sector_bytes;
            }

            // --[ Sectors
            // ]-----------------------------------------------------------------------------------------------

            void read_sectors(const uint64_t sector, const std::span<std::byte> data) const
            {
                if (!this->disk_->read(this->first_sector_ + sector, data))
                {
                    throw volume_error{device_error};
                }
            }

            void write_sectors(const uint64_t sector, const bytes_view data) const
            {
                if (!this->disk_->write(this->first_sector_ + sector, data))
                {
                    throw volume_error{device_error};
                }
            }

            uint64_t sector_of(const uint32_t cluster) const
            {
                return this->data_start_ + uint64_t{cluster - first_data_cluster} * this->sectors_per_cluster_;
            }

            // --[ The allocation table
            // ]----------------------------------------------------------------------------------

            // The table, a piece of it at a time: what is asked and changed lies close together. It is written when the
            // next piece is needed and at the end. A piece is a sector, and three where an entry of 12 bits can lie in
            // two.
            class table_window
            {
              public:
                explicit table_window(const fat_volume& volume)
                    : volume_(&volume),
                      sectors_(volume.entry_bits_ == 12 ? 3 : 1),
                      entries_(static_cast<uint32_t>(sectors_ * sector_bytes * 8 / volume.entry_bits_))
                {
                }

                ~table_window() = default;
                table_window(const table_window&) = delete;
                table_window& operator=(const table_window&) = delete;
                table_window(table_window&&) = delete;
                table_window& operator=(table_window&&) = delete;

                uint32_t get(const uint32_t cluster)
                {
                    this->show(cluster);
                    return (this->unit_of(cluster) >> this->shift_of(cluster)) & this->volume_->end_of_chain();
                }

                void set(const uint32_t cluster, const uint32_t value)
                {
                    this->show(cluster);

                    const auto shift = this->shift_of(cluster);

                    const auto changed = (this->unit_of(cluster) & ~(this->volume_->end_of_chain() << shift))
                        | (value << shift);

                    if (this->volume_->entry_bits_ == 32)
                    {
                        uefi::put(std::span{this->bytes_}, this->place_of(cluster), changed);
                    }
                    else
                    {
                        uefi::put(std::span{this->bytes_}, this->place_of(cluster), static_cast<uint16_t>(changed));
                    }

                    this->changed_ = true;
                }

                void write()
                {
                    for (uint32_t table = 0; this->changed_ && table < this->volume_->tables_; ++table)
                    {
                        this->volume_->write_sectors(
                            this->volume_->reserved_ + uint64_t{table} * this->volume_->table_sectors_ + *this->sector_,
                            this->shown()
                        );
                    }

                    this->changed_ = false;
                }

              private:
                const fat_volume* volume_{};
                uint32_t sectors_{};
                uint32_t entries_{};
                std::optional<uint32_t> sector_{};
                std::array<std::byte, 3 * sector_bytes> bytes_{};
                bool changed_{};

                size_t place_of(const uint32_t cluster) const
                {
                    return size_t{cluster % this->entries_} * this->volume_->entry_bits_ / 8;
                }

                // Of two entries of 12 bits the second begins in the middle of a byte.
                uint32_t shift_of(const uint32_t cluster) const
                {
                    return this->volume_->entry_bits_ == 12 && cluster % 2 != 0 ? 4 : 0;
                }

                // The bytes an entry is in, as a number.
                uint32_t unit_of(const uint32_t cluster) const
                {
                    const auto place = this->place_of(cluster);

                    return this->volume_->entry_bits_ == 32 ? uefi::get<uint32_t>(this->bytes_, place)
                                                            : uefi::get<uint16_t>(this->bytes_, place);
                }

                std::span<std::byte> shown()
                {
                    const auto sectors = std::min(this->sectors_, this->volume_->table_sectors_ - *this->sector_);
                    return std::span{this->bytes_}.first(static_cast<size_t>(sectors * sector_bytes));
                }

                void show(const uint32_t cluster)
                {
                    const auto sector = cluster / this->entries_ * this->sectors_;

                    if (this->sector_ != sector)
                    {
                        this->write();
                        this->sector_ = sector;
                        this->volume_->read_sectors(uint64_t{this->volume_->reserved_} + sector, this->shown());
                    }
                }
            };

            // The clusters of a file from its first one on.
            std::vector<run> chain(const uint32_t first) const
            {
                std::vector<run> runs{};
                table_window table{*this};
                uint32_t count{};

                for (auto cluster = first; cluster != 0 && cluster < this->end_of_chain() - 7;
                     cluster = table.get(cluster))
                {
                    if (cluster < first_data_cluster || cluster >= this->end_ || ++count > this->end_)
                    {
                        throw volume_error{volume_corrupted};
                    }

                    if (!runs.empty() && runs.back().first + runs.back().count == cluster)
                    {
                        ++runs.back().count;
                        continue;
                    }

                    runs.push_back({.first = cluster, .count = 1});
                }

                return runs;
            }

            static uint32_t count_of(const std::vector<run>& runs)
            {
                uint32_t count{};
                std::ranges::for_each(runs, [&](const run& r) { count += r.count; });

                return count;
            }

            uint64_t space_of(const uint32_t first) const
            {
                if (first == fixed_root)
                {
                    return uint64_t{this->root_sectors_} * sector_bytes;
                }

                return uint64_t{count_of(this->chain(first))} * this->cluster_bytes();
            }

            // What the volume's information sector says of the free clusters: a number that may be missing, and the
            // cluster to look from. FAT32 alone has that sector.
            struct information
            {
                std::array<std::byte, sector_bytes> bytes{};
                bool valid{};
                uint32_t free{};
                uint32_t next{};
            };

            information read_information() const
            {
                constexpr uint32_t signature = 0x61417272;
                information info{.next = first_data_cluster};

                if (this->information_ == 0)
                {
                    return info;
                }

                this->read_sectors(this->information_, info.bytes);

                info.free = get<uint32_t>(info.bytes, 488);
                info.next = get<uint32_t>(info.bytes, 492);
                info.valid = get<uint32_t>(info.bytes, 484) == signature;

                info.next = info.valid && info.next >= first_data_cluster && info.next < this->end_
                    ? info.next
                    : first_data_cluster;

                return info;
            }

            void note_free(const int64_t change, const uint32_t next) const
            {
                auto info = this->read_information();

                if (!info.valid)
                {
                    return;
                }

                const auto known = info.free <= this->end_ - first_data_cluster;
                put(std::span{info.bytes}, 488, known ? static_cast<uint32_t>(info.free + change) : 0xFFFFFFFFU);
                put(std::span{info.bytes}, 492, next);
                this->write_sectors(this->information_, info.bytes);
            }

            uint32_t free_clusters() const
            {
                const auto info = this->read_information();

                if (info.valid && info.free <= this->end_ - first_data_cluster)
                {
                    return info.free;
                }

                table_window table{*this};
                uint32_t count{};

                for (auto cluster = first_data_cluster; cluster < this->end_; ++cluster)
                {
                    count += table.get(cluster) == 0 ? 1 : 0;
                }

                return count;
            }

            // New clusters behind the last one of a file, or a chain of their own. All of them or none.
            uint32_t allocate(const uint32_t count, const uint32_t behind)
            {
                std::vector<uint32_t> found{};
                table_window table{*this};
                auto cluster = this->read_information().next;

                for (auto looked = first_data_cluster; looked < this->end_ && found.size() < count; ++looked)
                {
                    if (table.get(cluster) == 0)
                    {
                        found.push_back(cluster);
                    }

                    cluster = cluster + 1 < this->end_ ? cluster + 1 : first_data_cluster;
                }

                if (found.size() < count)
                {
                    throw volume_error{volume_full};
                }

                for (size_t i = 0; i < found.size(); ++i)
                {
                    table.set(found[i], i + 1 < found.size() ? found[i + 1] : this->end_of_chain());
                }

                if (behind != 0)
                {
                    table.set(behind, found.front());
                }

                table.write();
                this->note_free(-static_cast<int64_t>(count), cluster);

                return found.front();
            }

            // Leaves a file the first of its clusters.
            void shorten(const std::vector<run>& runs, uint32_t kept)
            {
                table_window table{*this};
                uint32_t gone{};

                for (const auto& r : runs)
                {
                    for (auto cluster = r.first; cluster < r.first + r.count; ++cluster)
                    {
                        if (kept > 1)
                        {
                            --kept;
                            continue;
                        }

                        table.set(cluster, kept == 1 ? this->end_of_chain() : 0);
                        gone += kept == 1 ? 0 : 1;
                        kept = 0;
                    }
                }

                table.write();
                this->note_free(gone, this->read_information().next);
            }

            void release(const uint32_t first)
            {
                if (first != 0)
                {
                    this->shorten(this->chain(first), 0);
                }
            }

            // --[ Bytes
            // ]-------------------------------------------------------------------------------------------------

            // Calls a function for each stretch of sectors that bytes of a chain lie in, with the first sector, where
            // in it the bytes begin, and how many of them there are.
            template <typename Function>
            void for_each_stretch(const uint32_t first, uint64_t offset, uint64_t size, const Function& function) const
            {
                if (first == fixed_root)
                {
                    const auto root_bytes = this->space_of(first);

                    if (offset > root_bytes || size > root_bytes - offset)
                    {
                        throw volume_error{volume_corrupted};
                    }

                    if (size != 0)
                    {
                        function(
                            this->data_start_ - this->root_sectors_ + offset / sector_bytes, offset % sector_bytes, size
                        );
                    }

                    return;
                }

                for (const auto& r : this->chain(first))
                {
                    const auto run_bytes = uint64_t{r.count} * this->cluster_bytes();

                    if (offset >= run_bytes)
                    {
                        offset -= run_bytes;
                        continue;
                    }

                    const auto here = std::min(size, run_bytes - offset);

                    if (here != 0)
                    {
                        function(this->sector_of(r.first) + offset / sector_bytes, offset % sector_bytes, here);
                    }

                    size -= here;
                    offset = 0;
                }

                if (size != 0)
                {
                    throw volume_error{volume_corrupted};
                }
            }

            void read_chain(const uint32_t first, const uint64_t offset, std::span<std::byte> data) const
            {
                this->for_each_stretch(
                    first, offset, data.size(), [&](const uint64_t sector, const uint64_t within, const uint64_t size) {
                        std::vector<std::byte> sectors(static_cast<size_t>(whole_sectors(within + size)));
                        this->read_sectors(sector, sectors);
                        std::copy_n(sectors.begin() + static_cast<ptrdiff_t>(within), size, data.begin());
                        data = data.subspan(static_cast<size_t>(size));
                    }
                );
            }

            void write_chain(const uint32_t first, const uint64_t offset, bytes_view data)
            {
                this->for_each_stretch(
                    first, offset, data.size(), [&](const uint64_t sector, const uint64_t within, const uint64_t size) {
                        std::vector<std::byte> sectors(static_cast<size_t>(whole_sectors(within + size)));

                        if (within != 0 || size % sector_bytes != 0)
                        {
                            this->read_sectors(sector, sectors);
                        }

                        std::copy_n(data.begin(), size, sectors.begin() + static_cast<ptrdiff_t>(within));
                        this->write_sectors(sector, sectors);
                        data = data.subspan(static_cast<size_t>(size));
                    }
                );
            }

            // Zeros, written only where there is something else: free space is zeros already, and what is written stays
            // in memory.
            void clear(const uint32_t first, const uint64_t offset, const uint64_t bytes)
            {
                this->for_each_stretch(first, offset, bytes, [&](uint64_t sector, uint64_t within, uint64_t size) {
                    std::array<std::byte, sector_bytes> present{};

                    for (; size != 0; ++sector, within = 0)
                    {
                        const auto here = std::min(size, sector_bytes - within);
                        size -= here;
                        this->read_sectors(sector, present);

                        const auto part = std::span{present}.subspan(
                            static_cast<size_t>(within), static_cast<size_t>(here)
                        );

                        if (std::ranges::any_of(part, [](const std::byte b) { return b != std::byte{}; }))
                        {
                            std::ranges::fill(part, std::byte{});
                            this->write_sectors(sector, present);
                        }
                    }
                });
            }

            static uint64_t whole_sectors(const uint64_t bytes)
            {
                return (bytes + sector_bytes - 1) / sector_bytes * sector_bytes;
            }

            // --[ Directories
            // ]-------------------------------------------------------------------------------------------

            static bool is_dot(const listed_file& file)
            {
                return file.alias[0] == '.';
            }

            uint32_t cluster_of(const bytes_view record) const
            {
                // The upper half is of FAT32 alone.
                const auto high = this->entry_bits_ == 32 ? get<uint16_t>(record, cluster_high_at) : uint16_t{};
                return ((uint32_t{high} << 16) | get<uint16_t>(record, cluster_low_at)) & 0x0FFFFFFF;
            }

            uint32_t directory_cluster(const volume_file& directory) const
            {
                return directory.is_root() ? this->root_ : cluster_of(this->record_of(directory));
            }

            std::vector<std::byte> read_directory(const uint32_t cluster) const
            {
                std::vector<std::byte> bytes(static_cast<size_t>(this->space_of(cluster)));
                this->read_chain(cluster, 0, bytes);

                return bytes;
            }

            // Every entry in use that is no part of a long name, with the long name in front of it.
            template <typename Function>
            void for_each_entry(const uint32_t directory, const Function& function) const
            {
                const auto bytes = this->read_directory(directory);
                std::u16string long_name{};
                uint8_t next_part{};
                uint8_t checksum{};

                for (size_t offset = 0; offset < bytes.size(); offset += fat::entry_bytes)
                {
                    const auto entry = bytes_view{bytes}.subspan(offset, fat::entry_bytes);

                    if (get<uint8_t>(entry, 0) == 0)
                    {
                        break;
                    }

                    if (is_free(entry))
                    {
                        next_part = 0;
                        long_name.clear();

                        continue;
                    }

                    if (is_long_name_entry(entry))
                    {
                        const auto order = get<uint8_t>(entry, 0);
                        const auto part = static_cast<uint8_t>(order & (last_part - 1));

                        if ((order & last_part) != 0)
                        {
                            long_name.assign(size_t{part} * long_name_characters, u'\0');
                            checksum = get<uint8_t>(entry, checksum_at);
                            next_part = part;
                        }

                        if (part == 0 || part != next_part || get<uint8_t>(entry, checksum_at) != checksum)
                        {
                            next_part = 0;
                            long_name.clear();

                            continue;
                        }

                        --next_part;

                        for (size_t i = 0; i < long_name_characters; ++i)
                        {
                            long_name[size_t{next_part} * long_name_characters + i] = get<char16_t>(
                                entry, character_places[i]
                            );
                        }

                        // The part of the number 1 is the last of them.
                        continue;
                    }

                    listed_file file{
                        .alias = alias_of(entry),
                        .entry = static_cast<uint32_t>(offset / fat::entry_bytes),
                    };

                    std::ranges::copy(entry, file.record.begin());

                    if (!long_name.empty() && next_part == 0 && checksum_of(get<fat::short_name>(entry, 0)) == checksum)
                    {
                        file.name = long_name.substr(0, long_name.find(u'\0'));
                    }
                    else
                    {
                        file.name = name_of(file.alias, get<uint8_t>(entry, case_flags_at));
                    }

                    long_name.clear();
                    function(std::move(file));
                }
            }

            static bool is_label(const listed_file& file)
            {
                return (get<uint8_t>(file.record, attributes_at) & fat::attribute_volume) != 0;
            }

            std::vector<listed_file> files_of(const uint32_t directory) const
            {
                std::vector<listed_file> files{};

                this->for_each_entry(directory, [&](listed_file file) {
                    if (!is_label(file))
                    {
                        files.push_back(std::move(file));
                    }
                });

                return files;
            }

            // One entry or none.
            std::vector<listed_file> label_entry() const
            {
                std::vector<listed_file> labels{};

                this->for_each_entry(this->root_, [&](listed_file file) {
                    if (is_label(file) && labels.empty())
                    {
                        labels.push_back(std::move(file));
                    }
                });

                return labels;
            }

            record_bytes record_of(const volume_file& file) const
            {
                record_bytes record{};
                this->read_chain(file.entry_directory, uint64_t{file.entry} * fat::entry_bytes, record);

                if (is_free(record) || is_long_name_entry(record))
                {
                    throw volume_error{device_error};
                }

                return record;
            }

            void put_record(const volume_file& file, const record_bytes& record)
            {
                this->write_chain(file.entry_directory, uint64_t{file.entry} * fat::entry_bytes, record);
            }

            // Written to now.
            void touch(const volume_file& file, record_bytes record, const time& now)
            {
                put(std::span{record},
                    attributes_at,
                    static_cast<uint8_t>(get<uint8_t>(record, attributes_at) | fat::attribute_archive));

                put(std::span{record}, accessed_on_at, date_of(now));
                put(std::span{record}, modified_on_at, date_of(now));
                put(std::span{record}, modified_at_at, clock_of(now));

                this->put_record(file, record);
            }

            file_details describe(std::u16string name, const bytes_view record) const
            {
                file_details details{};
                details.name = std::move(name);
                details.attributes = get<uint8_t>(record, attributes_at) & file::valid_attributes;
                details.created = to_time(get<uint16_t>(record, created_on_at), get<uint16_t>(record, created_at_at));
                details.accessed = to_time(get<uint16_t>(record, accessed_on_at), 0);

                details.modified = to_time(
                    get<uint16_t>(record, modified_on_at), get<uint16_t>(record, modified_at_at)
                );

                if ((details.attributes & file::attribute_directory) != 0)
                {
                    const auto first = cluster_of(record);
                    details.size = details.space = this->space_of(first == 0 ? this->root_ : first);

                    return details;
                }

                details.size = get<uint32_t>(record, size_at);

                details.space = (details.size + this->cluster_bytes() - 1) / this->cluster_bytes()
                    * this->cluster_bytes();

                return details;
            }

            // The place of so many free entries, one behind the other. A directory without them gets longer.
            uint32_t make_room(const uint32_t directory, const size_t entries)
            {
                constexpr size_t longest = 0x10000;

                const auto bytes = this->read_directory(directory);
                const auto there = bytes.size() / fat::entry_bytes;
                size_t free{};
                auto ended = false;

                for (size_t i = 0; i < there; ++i)
                {
                    const auto entry = bytes_view{bytes}.subspan(i * fat::entry_bytes, fat::entry_bytes);
                    ended = ended || get<uint8_t>(entry, 0) == 0;
                    free = ended || is_free(entry) ? free + 1 : 0;

                    if (free == entries)
                    {
                        // What is behind the end of a directory counts for nothing, and becomes its end.
                        if (ended)
                        {
                            this->clear(
                                directory, (i + 1) * fat::entry_bytes, bytes.size() - (i + 1) * fat::entry_bytes
                            );
                        }

                        return static_cast<uint32_t>(i + 1 - entries);
                    }
                }

                const auto total = there + entries - free;

                if (total > longest || directory == fixed_root)
                {
                    throw volume_error{volume_full};
                }

                const auto runs = this->chain(directory);
                const auto added_bytes = (entries - free) * fat::entry_bytes;

                const auto clusters = static_cast<uint32_t>(
                    (added_bytes + this->cluster_bytes() - 1) / this->cluster_bytes()
                );

                const auto added = this->allocate(clusters, runs.back().first + runs.back().count - 1);
                this->clear(added, 0, uint64_t{clusters} * this->cluster_bytes());

                if (ended)
                {
                    this->clear(directory, bytes.size() - free * fat::entry_bytes, free * fat::entry_bytes);
                }

                return static_cast<uint32_t>(there - free);
            }

            // A file with this name in a directory. Where it is the new name of a file, the old one is about to go.
            volume_file enter(
                const volume_file& directory,
                const std::u16string_view name,
                const fat::file_record& record,
                const volume_file* renamed = nullptr
            )
            {
                const auto cluster = this->directory_cluster(directory);
                std::set<fat::short_name> taken{};

                for (const auto& file : this->files_of(cluster))
                {
                    if (!renamed || renamed->entry_directory != cluster || renamed->entry != file.entry)
                    {
                        taken.insert(file.alias);
                    }
                }

                const auto names = fat::name_file(name, taken);
                const auto entries = fat::make_entries(name, names, record);
                const auto count = entries.size() / fat::entry_bytes;
                const auto place = this->make_room(cluster, count);

                this->write_chain(cluster, uint64_t{place} * fat::entry_bytes, entries);

                auto path = directory.is_root() ? std::u16string{u"\\"} : directory.path + u"\\";
                path += name;

                return {
                    .path = std::move(path),
                    .directory = (record.attributes & fat::attribute_directory) != 0,
                    .entry_directory = cluster,
                    .entry = static_cast<uint32_t>(place + count - 1),
                };
            }

            void remove_entries(const volume_file& file)
            {
                auto bytes = this->read_directory(file.entry_directory);

                const auto entry_at = [&](const size_t index) {
                    return std::span{bytes}.subspan(index * fat::entry_bytes, fat::entry_bytes);
                };

                size_t index = file.entry;
                const auto checksum = checksum_of(get<fat::short_name>(entry_at(index), 0));

                put(entry_at(index), 0, deleted);

                while (index != 0 && !is_free(entry_at(index - 1)) && is_long_name_entry(entry_at(index - 1))
                       && get<uint8_t>(entry_at(index - 1), checksum_at) == checksum)
                {
                    --index;

                    const auto last = (get<uint8_t>(entry_at(index), 0) & last_part) != 0;

                    put(entry_at(index), 0, deleted);

                    if (last)
                    {
                        break;
                    }
                }

                const auto first = index * fat::entry_bytes;

                this->write_chain(
                    file.entry_directory,
                    first,
                    bytes_view{bytes}.subspan(first, (file.entry + 1) * fat::entry_bytes - first)
                );
            }
        };
    }

    // --[ Names and entries ]-----------------------------------------------------------------------------------------

    fat::file_names fat::name_file(const std::u16string_view name, const std::set<short_name>& taken)
    {
        const auto dot = name.rfind(u'.');
        const auto has_extension = dot != std::u16string_view::npos && dot != 0;
        const auto base = has_extension ? name.substr(0, dot) : name;
        const auto extension = has_extension ? name.substr(dot + 1) : std::u16string_view{};

        file_names names{};
        names.alias.fill(' ');

        const auto fits = !base.empty() && base.size() <= 8 && extension.size() <= 3
            && std::ranges::all_of(base, is_short_name_character)
            && std::ranges::all_of(extension, is_short_name_character) && letter_case(base) != 3
            && letter_case(extension) != 3 && (!has_extension || !extension.empty());

        if (fits)
        {
            std::ranges::transform(base, names.alias.begin(), upper);
            std::ranges::transform(extension, names.alias.begin() + 8, upper);

            names.case_flags = static_cast<uint8_t>(
                (letter_case(base) == 2 ? lower_case_base : 0)
                | (letter_case(extension) == 2 ? lower_case_extension : 0)
            );

            if (!taken.contains(names.alias))
            {
                return names;
            }
        }

        names.has_long_name = true;
        names.case_flags = 0;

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

            names.alias.fill(' ');
            std::copy_n(stem.begin(), kept, names.alias.begin());
            names.alias[kept] = '~';
            std::ranges::copy(digits, names.alias.begin() + static_cast<ptrdiff_t>(kept) + 1);

            size_t extension_size{};

            for (const auto c : extension)
            {
                if (extension_size < 3 && is_short_name_character(c))
                {
                    names.alias[8 + extension_size++] = upper(c);
                }
            }

            if (!taken.contains(names.alias))
            {
                return names;
            }
        }
    }

    size_t fat::entries_of(const std::u16string_view name, const file_names& names)
    {
        return 1 + (names.has_long_name ? (name.size() + long_name_characters - 1) / long_name_characters : 0);
    }

    void fat::put_entry(
        const std::span<std::byte> entry,
        const short_name& alias,
        const uint8_t case_flags,
        const file_record& record
    )
    {
        std::ranges::fill(entry, std::byte{});

        put(entry, 0, alias);
        put(entry, attributes_at, record.attributes);
        put(entry, case_flags_at, case_flags);
        put(entry, created_at_at, record.created_at);
        put(entry, created_on_at, record.created_on);
        put(entry, accessed_on_at, record.accessed_on);
        put(entry, cluster_high_at, static_cast<uint16_t>(record.cluster >> 16));
        put(entry, modified_at_at, record.modified_at);
        put(entry, modified_on_at, record.modified_on);
        put(entry, cluster_low_at, static_cast<uint16_t>(record.cluster));
        put(entry, size_at, record.size);
    }

    std::vector<std::byte> fat::make_entries(
        const std::u16string_view name,
        const file_names& names,
        const file_record& record
    )
    {
        // The entries of a long name come last part first; each holds 13 characters, and what is left of the last one
        // behind the name's end is filled with FFFF.
        const auto count = entries_of(name, names);
        std::vector<std::byte> bytes(count * entry_bytes);
        const auto parts = count - 1;

        for (auto part = parts; part > 0; --part)
        {
            const auto entry = std::span{bytes}.subspan((parts - part) * entry_bytes, entry_bytes);
            put(entry, 0, static_cast<uint8_t>(part | (part == parts ? last_part : 0)));
            put(entry, attributes_at, attribute_long_name);
            put(entry, checksum_at, checksum_of(names.alias));

            for (size_t i = 0; i < long_name_characters; ++i)
            {
                const auto position = (part - 1) * long_name_characters + i;

                put(entry,
                    character_places[i],
                    position < name.size() ? name[position] : (position == name.size() ? u'\0' : u'\xFFFF'));
            }
        }

        put_entry(std::span{bytes}.last(entry_bytes), names.alias, names.case_flags, record);

        return bytes;
    }

    bool is_fat_volume(const std::span<const std::byte> boot_sector)
    {
        if (boot_sector.size() < sector_bytes || get<uint16_t>(boot_sector, 510) != 0xAA55
            || get<uint16_t>(boot_sector, 11) != sector_bytes || !std::has_single_bit(get<uint8_t>(boot_sector, 13))
            || get<uint16_t>(boot_sector, 14) == 0 || get<uint8_t>(boot_sector, 16) == 0)
        {
            return false;
        }

        // NTFS begins alike, and has zeros where FAT has the size of its tables, or the entries of its root directory.
        return fat_volume::is_fat32(boot_sector) ? get<uint32_t>(boot_sector, 36) != 0
                && get<uint16_t>(boot_sector, 17) == 0 && get<uint32_t>(boot_sector, 44) >= first_data_cluster
                                                 : get<uint16_t>(boot_sector, 17) != 0;
    }

    std::unique_ptr<file_volume> make_fat_volume(
        virtual_disk& disk,
        const uint64_t first_sector,
        const uint64_t sectors,
        const std::span<const std::byte> boot_sector
    )
    {
        return std::make_unique<fat_volume>(disk, first_sector, sectors, boot_sector);
    }
}
