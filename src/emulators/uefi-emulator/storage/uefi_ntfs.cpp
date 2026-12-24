#include "uefi_ntfs.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <array>
#include <numeric>
#include <optional>
#include <type_traits>

// An NTFS volume of version 3.1 as a format of it leaves one, with the files of a directory of the host in it. What
// is made here is what the file system keeps about the files - the master file table, the indexes of the
// directories, the tables of the volume; what is in the files stays on the host and is read when its clusters are.
// Every file and every index is one run of clusters, and the log file is all 0xFF, which the file system takes for
// a log that was never written to.
namespace sogen::uefi::ntfs
{
    namespace
    {
        constexpr uint64_t sector_bytes = 512;
        constexpr uint64_t cluster_bytes = 4096;
        constexpr uint64_t cluster_sectors = cluster_bytes / sector_bytes;
        constexpr size_t record_bytes = 1024;
        constexpr size_t index_bytes = 4096;
        constexpr size_t index_entries_at = 0x40;
        constexpr uint64_t megabyte = 0x100000;

        // 1 January 2026, in the hundreds of nanoseconds since 1601 that NTFS writes a time in.
        constexpr uint64_t made_at = 134116992000000000ULL;

        constexpr uint32_t standard_information = 0x10;
        constexpr uint32_t file_name = 0x30;
        constexpr uint32_t volume_name = 0x60;
        constexpr uint32_t volume_information = 0x70;
        constexpr uint32_t data = 0x80;
        constexpr uint32_t index_root = 0x90;
        constexpr uint32_t index_allocation = 0xA0;
        constexpr uint32_t bitmap = 0xB0;

        // The records of the master file table that the file system's own files have.
        constexpr uint64_t record_of_table = 0;
        constexpr uint64_t record_of_mirror = 1;
        constexpr uint64_t record_of_log = 2;
        constexpr uint64_t record_of_volume = 3;
        constexpr uint64_t record_of_definitions = 4;
        constexpr uint64_t record_of_root = 5;
        constexpr uint64_t record_of_bitmap = 6;
        constexpr uint64_t record_of_boot = 7;
        constexpr uint64_t record_of_bad_clusters = 8;
        constexpr uint64_t record_of_security = 9;
        constexpr uint64_t record_of_upper_case = 10;
        constexpr uint64_t record_of_extend = 11;

        constexpr uint64_t first_reserved_record = 12;
        constexpr uint64_t first_unused_record = 16;

        constexpr uint64_t record_of_quota = 24;
        constexpr uint64_t record_of_object_ids = 25;
        constexpr uint64_t record_of_reparse = 26;

        constexpr uint64_t first_record_of_a_file = 27;

        constexpr uint16_t in_use = 0x0001;
        constexpr uint16_t is_directory = 0x0002;
        constexpr uint16_t is_an_extension = 0x0004;
        constexpr uint16_t is_view_index = 0x0008;

        constexpr uint32_t hidden_and_system = 0x06;
        constexpr uint32_t archive = 0x20;
        constexpr uint32_t has_file_name_index = 0x10000000;
        constexpr uint32_t has_view_index = 0x20000000;

        // A name that MS-DOS could have is its own short form. Any other would be a long name with a short one
        // beside it; without the short one it is a name of no kind, as a system writes it that makes no short names.
        constexpr uint8_t plain_name = 0;
        constexpr uint8_t win32_and_dos_name = 3;

        constexpr uint32_t collation_file_name = 0x01;
        constexpr uint32_t collation_number = 0x10;
        constexpr uint32_t collation_identifier = 0x11;
        constexpr uint32_t collation_security_hash = 0x12;
        constexpr uint32_t collation_numbers = 0x13;

        constexpr uint32_t security_of_files = 0x100;
        constexpr uint32_t security_of_directories = 0x101;

        // The stream of the security descriptors has every one of them a second time, this far behind the first.
        constexpr uint64_t security_mirror = 0x40000;

        using bytes = std::vector<std::byte>;

        template <typename T>
            requires std::is_arithmetic_v<T>
        void put(bytes& target, const size_t offset, const T& value)
        {
            std::memcpy(target.data() + offset, &value, sizeof(T));
        }

        template <typename T>
            requires std::is_arithmetic_v<T>
        void append(bytes& target, const T& value)
        {
            const auto at = target.size();
            target.resize(at + sizeof(T));
            std::memcpy(target.data() + at, &value, sizeof(T));
        }

        void append(bytes& target, const bytes& more)
        {
            target.insert(target.end(), more.begin(), more.end());
        }

        constexpr size_t aligned(const size_t size, const size_t to = 8)
        {
            return (size + to - 1) / to * to;
        }

        bytes text(const std::u16string_view characters)
        {
            bytes result(characters.size() * sizeof(char16_t));
            std::memcpy(result.data(), characters.data(), result.size());

            return result;
        }

        // The characters that have another one as their upper case, as Windows has them: `count` characters from
        // `first` on, every `step`-th, each `delta` away from its upper case. The volume's own table is made of
        // these, and by that table the names of a directory are in order.
        struct upper_case_run
        {
            uint16_t first;
            uint16_t count;
            uint16_t step;
            int32_t delta;
        };

        constexpr std::array<upper_case_run, 134> upper_case_runs{
            {
                {0x0061, 26, 1, -32},   {0x00E0, 23, 1, -32},  {0x00F8, 7, 1, -32},    {0x00FF, 1, 1, 121},
                {0x0101, 24, 2, -1},    {0x0133, 3, 2, -1},    {0x013A, 8, 2, -1},     {0x014B, 23, 2, -1},
                {0x017A, 3, 2, -1},     {0x0180, 1, 1, 195},   {0x0183, 2, 2, -1},     {0x0188, 1, 1, -1},
                {0x018C, 1, 1, -1},     {0x0192, 1, 1, -1},    {0x0195, 1, 1, 97},     {0x0199, 1, 1, -1},
                {0x019A, 1, 1, 163},    {0x019E, 1, 1, 130},   {0x01A1, 3, 2, -1},     {0x01A8, 1, 1, -1},
                {0x01AD, 1, 1, -1},     {0x01B0, 1, 1, -1},    {0x01B4, 2, 2, -1},     {0x01B9, 1, 1, -1},
                {0x01BD, 1, 1, -1},     {0x01BF, 1, 1, 56},    {0x01C6, 1, 1, -2},     {0x01C9, 1, 1, -2},
                {0x01CC, 1, 1, -2},     {0x01CE, 8, 2, -1},    {0x01DD, 1, 1, -79},    {0x01DF, 9, 2, -1},
                {0x01F3, 1, 1, -2},     {0x01F5, 1, 1, -1},    {0x01F9, 20, 2, -1},    {0x0223, 9, 2, -1},
                {0x023C, 1, 1, -1},     {0x0242, 1, 1, -1},    {0x0247, 5, 2, -1},     {0x0250, 1, 1, 10783},
                {0x0251, 1, 1, 10780},  {0x0253, 1, 1, -210},  {0x0254, 1, 1, -206},   {0x0256, 2, 1, -205},
                {0x0259, 1, 1, -202},   {0x025B, 1, 1, -203},  {0x0260, 1, 1, -205},   {0x0263, 1, 1, -207},
                {0x0268, 1, 1, -209},   {0x0269, 1, 1, -211},  {0x026B, 1, 1, 10743},  {0x026F, 1, 1, -211},
                {0x0271, 1, 1, 10749},  {0x0272, 1, 1, -213},  {0x0275, 1, 1, -214},   {0x027D, 1, 1, 10727},
                {0x0280, 1, 1, -218},   {0x0283, 1, 1, -218},  {0x0288, 1, 1, -218},   {0x0289, 1, 1, -69},
                {0x028A, 2, 1, -217},   {0x028C, 1, 1, -71},   {0x0292, 1, 1, -219},   {0x0371, 2, 2, -1},
                {0x0377, 1, 1, -1},     {0x037B, 3, 1, 130},   {0x03AC, 1, 1, -38},    {0x03AD, 3, 1, -37},
                {0x03B1, 17, 1, -32},   {0x03C3, 9, 1, -32},   {0x03CC, 1, 1, -64},    {0x03CD, 2, 1, -63},
                {0x03D7, 1, 1, -8},     {0x03D9, 12, 2, -1},   {0x03F2, 1, 1, 7},      {0x03F8, 1, 1, -1},
                {0x03FB, 1, 1, -1},     {0x0430, 32, 1, -32},  {0x0450, 16, 1, -80},   {0x0461, 17, 2, -1},
                {0x048B, 27, 2, -1},    {0x04C2, 7, 2, -1},    {0x04CF, 1, 1, -15},    {0x04D1, 42, 2, -1},
                {0x0561, 38, 1, -48},   {0x1D79, 1, 1, 35332}, {0x1D7D, 1, 1, 3814},   {0x1E01, 75, 2, -1},
                {0x1EA1, 48, 2, -1},    {0x1F00, 8, 1, 8},     {0x1F10, 6, 1, 8},      {0x1F20, 8, 1, 8},
                {0x1F30, 8, 1, 8},      {0x1F40, 6, 1, 8},     {0x1F51, 4, 2, 8},      {0x1F60, 8, 1, 8},
                {0x1F70, 2, 1, 74},     {0x1F72, 4, 1, 86},    {0x1F76, 2, 1, 100},    {0x1F78, 2, 1, 128},
                {0x1F7A, 2, 1, 112},    {0x1F7C, 2, 1, 126},   {0x1F80, 8, 1, 8},      {0x1F90, 8, 1, 8},
                {0x1FA0, 8, 1, 8},      {0x1FB0, 2, 1, 8},     {0x1FB3, 1, 1, 9},      {0x1FC3, 1, 1, 9},
                {0x1FD0, 2, 1, 8},      {0x1FE0, 2, 1, 8},     {0x1FE5, 1, 1, 7},      {0x1FF3, 1, 1, 9},
                {0x214E, 1, 1, -28},    {0x2170, 16, 1, -16},  {0x2184, 1, 1, -1},     {0x24D0, 26, 1, -26},
                {0x2C30, 47, 1, -48},   {0x2C61, 1, 1, -1},    {0x2C65, 1, 1, -10795}, {0x2C66, 1, 1, -10792},
                {0x2C68, 3, 2, -1},     {0x2C73, 1, 1, -1},    {0x2C76, 1, 1, -1},     {0x2C81, 50, 2, -1},
                {0x2D00, 38, 1, -7264}, {0xA641, 16, 2, -1},   {0xA663, 6, 2, -1},     {0xA681, 12, 2, -1},
                {0xA723, 7, 2, -1},     {0xA733, 31, 2, -1},   {0xA77A, 2, 2, -1},     {0xA77F, 5, 2, -1},
                {0xA78C, 1, 1, -1},     {0xFF41, 26, 1, -32},
            },
        };

        const std::array<char16_t, 0x10000>& upper_case()
        {
            static const auto table = [] {
                std::array<char16_t, 0x10000> made{};
                std::iota(made.begin(), made.end(), char16_t{0});

                for (const auto& run : upper_case_runs)
                {
                    for (uint32_t i = 0; i < run.count; ++i)
                    {
                        const auto character = static_cast<uint32_t>(run.first + i * run.step);
                        made[character] = static_cast<char16_t>(static_cast<int32_t>(character) + run.delta);
                    }
                }

                return made;
            }();

            return table;
        }

        std::u16string in_upper_case(const std::u16string_view name)
        {
            std::u16string result{name};
            std::ranges::transform(result, result.begin(), [](const char16_t c) { return upper_case()[c]; });

            return result;
        }

        uint64_t reference(const uint64_t record, const uint16_t sequence)
        {
            constexpr uint64_t sequence_shift = 48;
            return record | (uint64_t{sequence} << sequence_shift);
        }

        // The file system's own files have the number of their record as its sequence number, but for the first.
        uint16_t sequence_of(const uint64_t record)
        {
            return static_cast<uint16_t>(record == 0 || record >= record_of_quota ? 1 : record);
        }

        // --[ Attributes ]--------------------------------------------------------------------------------------------

        bytes resident(
            const uint32_t type,
            const std::u16string_view name,
            const std::span<const std::byte> value,
            const bool indexed = false
        )
        {
            constexpr size_t header = 0x18;

            const auto value_at = aligned(header + name.size() * sizeof(char16_t));
            bytes attribute(aligned(value_at + value.size()));

            put<uint32_t>(attribute, 0x00, type);
            put<uint32_t>(attribute, 0x04, static_cast<uint32_t>(attribute.size()));
            put<uint8_t>(attribute, 0x09, static_cast<uint8_t>(name.size()));
            put<uint16_t>(attribute, 0x0A, static_cast<uint16_t>(header));
            put<uint32_t>(attribute, 0x10, static_cast<uint32_t>(value.size()));
            put<uint16_t>(attribute, 0x14, static_cast<uint16_t>(value_at));
            put<uint8_t>(attribute, 0x16, indexed ? 1 : 0);

            std::memcpy(attribute.data() + header, name.data(), name.size() * sizeof(char16_t));
            std::memcpy(attribute.data() + value_at, value.data(), value.size());

            return attribute;
        }

        // A run of clusters as the mapping of an attribute has it: how many, and how far from the run before. A run
        // without a place is one of clusters that are not there.
        void put_run(bytes& runs, const uint64_t clusters, const std::optional<int64_t> offset)
        {
            const auto size_of = [](int64_t value) {
                size_t size = 1;

                while (value < -128 || value > 127)
                {
                    value >>= 8;
                    ++size;
                }

                return size;
            };

            const auto length_size = size_of(static_cast<int64_t>(clusters));
            const auto offset_size = offset ? size_of(*offset) : 0;

            runs.push_back(static_cast<std::byte>(length_size | (offset_size << 4)));

            for (size_t i = 0; i < length_size; ++i)
            {
                runs.push_back(static_cast<std::byte>(clusters >> (8 * i)));
            }

            for (size_t i = 0; i < offset_size; ++i)
            {
                runs.push_back(static_cast<std::byte>(static_cast<uint64_t>(*offset) >> (8 * i)));
            }
        }

        bytes one_run(const uint64_t first_cluster, const uint64_t clusters)
        {
            bytes runs{};
            put_run(runs, clusters, static_cast<int64_t>(first_cluster));
            runs.push_back(std::byte{});

            return runs;
        }

        bytes non_resident(
            const uint32_t type,
            const std::u16string_view name,
            const bytes& runs,
            const uint64_t clusters,
            const uint64_t size
        )
        {
            constexpr size_t header = 0x40;

            const auto runs_at = aligned(header + name.size() * sizeof(char16_t));
            bytes attribute(aligned(runs_at + runs.size()));

            put<uint32_t>(attribute, 0x00, type);
            put<uint32_t>(attribute, 0x04, static_cast<uint32_t>(attribute.size()));
            put<uint8_t>(attribute, 0x08, 1);
            put<uint8_t>(attribute, 0x09, static_cast<uint8_t>(name.size()));
            put<uint16_t>(attribute, 0x0A, static_cast<uint16_t>(header));
            put<uint64_t>(attribute, 0x18, clusters - 1);
            put<uint16_t>(attribute, 0x20, static_cast<uint16_t>(runs_at));
            put<uint64_t>(attribute, 0x28, clusters * cluster_bytes);
            put<uint64_t>(attribute, 0x30, size);
            put<uint64_t>(attribute, 0x38, size);

            std::memcpy(attribute.data() + header, name.data(), name.size() * sizeof(char16_t));
            std::memcpy(attribute.data() + runs_at, runs.data(), runs.size());

            return attribute;
        }

        bytes standard_information_of(const uint32_t attributes, const uint32_t security)
        {
            bytes value(0x48);

            for (size_t time = 0; time < 4; ++time)
            {
                put(value, time * 8, made_at);
            }

            put(value, 0x20, attributes);
            put(value, 0x34, security);

            return resident(standard_information, {}, value);
        }

        // A file's name as the file has it and as the index of its directory has it, which are the same bytes.
        bytes name_of(
            const uint64_t parent,
            const std::u16string_view name,
            const uint64_t allocated,
            const uint64_t size,
            const uint32_t attributes,
            const uint8_t name_space
        )
        {
            constexpr size_t fixed = 0x42;
            bytes value(fixed + name.size() * sizeof(char16_t));

            put(value, 0x00, parent);

            for (size_t time = 0; time < 4; ++time)
            {
                put(value, 0x08 + time * 8, made_at);
            }

            put(value, 0x28, allocated);
            put(value, 0x30, size);
            put(value, 0x38, attributes);
            put<uint8_t>(value, 0x40, static_cast<uint8_t>(name.size()));
            put<uint8_t>(value, 0x41, name_space);

            std::memcpy(value.data() + fixed, name.data(), name.size() * sizeof(char16_t));

            return value;
        }

        // A name that MS-DOS could have: eight characters and three, of its own set.
        bool is_short_name(const std::u16string_view name)
        {
            const auto dot = name.find(u'.');
            const auto base = name.substr(0, dot);
            const auto extension = dot == std::u16string_view::npos ? std::u16string_view{} : name.substr(dot + 1);

            const auto fits = [](const char16_t c) {
                constexpr std::u16string_view others{u"$%'-_@~`!(){}^#&"};

                return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9')
                    || others.find(c) != std::u16string_view::npos;
            };

            return !base.empty() && base.size() <= 8 && extension.size() <= 3 && std::ranges::all_of(base, fits)
                && std::ranges::all_of(extension, fits);
        }

        // The words at the ends of the sectors of a record or an index block are kept in its header, and the count
        // of its writes is there in their place: a block that was only half written is known by that.
        void protect_sectors(const std::span<std::byte> block, const size_t kept_at)
        {
            constexpr uint16_t writes = 1;

            std::memcpy(block.data() + kept_at, &writes, sizeof(writes));

            for (size_t sector = 0; sector < block.size() / sector_bytes; ++sector)
            {
                const auto end = block.data() + (sector + 1) * sector_bytes - sizeof(writes);
                std::memcpy(block.data() + kept_at + (sector + 1) * sizeof(writes), end, sizeof(writes));
                std::memcpy(end, &writes, sizeof(writes));
            }
        }

        bytes make_record(
            const uint64_t number,
            const uint16_t flags,
            const std::vector<bytes>& attributes,
            const uint16_t links = 1
        )
        {
            constexpr size_t kept_at = 0x30;
            constexpr size_t attributes_at = 0x38;
            constexpr uint32_t no_more = 0xFFFFFFFF;

            bytes record(record_bytes);
            std::memcpy(record.data(), "FILE", 4);

            put<uint16_t>(record, 0x04, static_cast<uint16_t>(kept_at));
            put<uint16_t>(record, 0x06, static_cast<uint16_t>(1 + record_bytes / sector_bytes));
            put<uint16_t>(record, 0x10, sequence_of(number));
            put<uint16_t>(record, 0x12, links);
            put<uint16_t>(record, 0x14, static_cast<uint16_t>(attributes_at));
            put<uint16_t>(record, 0x16, flags);
            put<uint32_t>(record, 0x1C, static_cast<uint32_t>(record_bytes));
            put<uint32_t>(record, 0x2C, static_cast<uint32_t>(number));

            auto at = attributes_at;
            uint16_t id{};

            for (const auto& attribute : attributes)
            {
                if (at + attribute.size() + 2 * sizeof(no_more) > record_bytes)
                {
                    throw std::runtime_error("A file's record of the NTFS volume has no room for its attributes");
                }

                std::memcpy(record.data() + at, attribute.data(), attribute.size());
                put<uint16_t>(record, at + 0x0E, id++);
                at += attribute.size();
            }

            put(record, at, no_more);
            put<uint32_t>(record, 0x18, static_cast<uint32_t>(at + 2 * sizeof(no_more)));
            put<uint16_t>(record, 0x28, id);

            protect_sectors(record, kept_at);

            return record;
        }

        // --[ Indexes ]-----------------------------------------------------------------------------------------------

        // An entry of an index of file names: the file, and its name as the key.
        bytes name_entry(const uint64_t file, const bytes& name)
        {
            bytes entry(aligned(0x10 + name.size()));
            put(entry, 0x00, file);
            put<uint16_t>(entry, 0x08, static_cast<uint16_t>(entry.size()));
            put<uint16_t>(entry, 0x0A, static_cast<uint16_t>(name.size()));

            std::memcpy(entry.data() + 0x10, name.data(), name.size());

            return entry;
        }

        // An entry of any other index: a key and what is kept under it.
        bytes view_entry(const std::span<const std::byte> key, const std::span<const std::byte> kept, const size_t size)
        {
            bytes entry(size);
            put<uint16_t>(entry, 0x00, static_cast<uint16_t>(0x10 + key.size()));
            put<uint16_t>(entry, 0x02, static_cast<uint16_t>(kept.size()));
            put<uint16_t>(entry, 0x08, static_cast<uint16_t>(size));
            put<uint16_t>(entry, 0x0A, static_cast<uint16_t>(key.size()));

            std::memcpy(entry.data() + 0x10, key.data(), key.size());
            std::memcpy(entry.data() + 0x10 + key.size(), kept.data(), kept.size());

            return entry;
        }

        constexpr uint16_t has_a_block_below = 1;
        constexpr uint16_t is_the_last = 2;

        // An entry with the block of the entries that come before it; without an entry, the one that ends a block.
        bytes with_block_below(bytes entry, const std::optional<uint64_t> block)
        {
            if (entry.empty())
            {
                entry.resize(0x10);
                put<uint16_t>(entry, 0x08, 0x10);
                put<uint16_t>(entry, 0x0C, is_the_last);
            }

            if (block)
            {
                uint16_t flags{};
                std::memcpy(&flags, entry.data() + 0x0C, sizeof(flags));
                put<uint16_t>(entry, 0x0C, static_cast<uint16_t>(flags | has_a_block_below));
                put<uint16_t>(entry, 0x08, static_cast<uint16_t>(entry.size() + sizeof(uint64_t)));
                append(entry, *block);
            }

            return entry;
        }

        struct index
        {
            // The entries of the root, which is in the file's record, and the blocks below it in their order.
            bytes root{};
            bool has_blocks{};
            std::vector<bytes> blocks{};
        };

        // The tree of an index over entries that are in order. Where they fit in the file's record they are the
        // root; where not: as many as fit in a block, then one that goes a level up with the block below it, and so
        // on, level over level, until a level is one block.
        index make_index(const std::vector<bytes>& entries, const size_t room_in_root)
        {
            index result{};

            const auto total = std::accumulate(
                entries.begin(), entries.end(), size_t{0x10}, [](const size_t sum, const bytes& entry) {
                    return sum + entry.size();
                }
            );

            if (total <= room_in_root)
            {
                for (const auto& entry : entries)
                {
                    append(result.root, entry);
                }

                append(result.root, with_block_below({}, std::nullopt));

                return result;
            }

            struct placed
            {
                bytes entry{};
                std::optional<uint64_t> below{};
            };

            std::vector<placed> level{};
            level.reserve(entries.size());

            for (const auto& entry : entries)
            {
                level.push_back({entry, std::nullopt});
            }

            std::optional<uint64_t> behind_all{};

            result.has_blocks = true;

            constexpr size_t room_in_block = index_bytes - index_entries_at;

            while (true)
            {
                std::vector<placed> above{};
                uint64_t last_block{};

                for (size_t i = 0;;)
                {
                    const auto first = i;

                    const auto size_of = [](const placed& item) {
                        return item.entry.size() + (item.below ? sizeof(uint64_t) : 0);
                    };

                    auto used = size_t{0x10} + sizeof(uint64_t);

                    while (i < level.size() && used + size_of(level[i]) <= room_in_block)
                    {
                        used += size_of(level[i++]);
                    }

                    // One entry left over would go up with no block behind it: the block gives one of its own back.
                    if (level.size() - i == 1 && i - first > 1)
                    {
                        --i;
                    }

                    const auto all_placed = i == level.size();
                    bytes block(index_bytes);
                    auto at = index_entries_at;

                    const auto place = [&](const bytes& entry) {
                        std::memcpy(block.data() + at, entry.data(), entry.size());
                        at += entry.size();
                    };

                    auto has_blocks_below = false;

                    for (auto j = first; j < i; ++j)
                    {
                        has_blocks_below = has_blocks_below || level[j].below.has_value();
                        place(with_block_below(level[j].entry, level[j].below));
                    }

                    const auto below_the_end = all_placed ? behind_all : level[i].below;
                    has_blocks_below = has_blocks_below || below_the_end.has_value();
                    place(with_block_below({}, below_the_end));

                    constexpr size_t node_at = 0x18;
                    constexpr size_t kept_at = 0x28;

                    last_block = result.blocks.size();
                    std::memcpy(block.data(), "INDX", 4);

                    put<uint16_t>(block, 0x04, static_cast<uint16_t>(kept_at));
                    put<uint16_t>(block, 0x06, static_cast<uint16_t>(1 + index_bytes / sector_bytes));
                    put<uint64_t>(block, 0x10, last_block);
                    put<uint32_t>(block, node_at + 0x00, static_cast<uint32_t>(index_entries_at - node_at));
                    put<uint32_t>(block, node_at + 0x04, static_cast<uint32_t>(at - node_at));
                    put<uint32_t>(block, node_at + 0x08, static_cast<uint32_t>(index_bytes - node_at));
                    put<uint8_t>(block, node_at + 0x0C, has_blocks_below ? 1 : 0);

                    protect_sectors(block, kept_at);
                    result.blocks.push_back(std::move(block));

                    if (all_placed)
                    {
                        break;
                    }

                    above.push_back({std::move(level[i].entry), last_block});
                    ++i;
                }

                // The root of an index with blocks is the one entry that ends it, with the topmost block below.
                if (above.empty())
                {
                    append(result.root, with_block_below({}, last_block));
                    return result;
                }

                level = std::move(above);
                behind_all = last_block;
            }
        }

        // The value of an index's root attribute: what is indexed and how it is ordered, and the entries.
        bytes root_of(const uint32_t indexed, const uint32_t collation, const index& made)
        {
            constexpr size_t node_at = 0x10;
            constexpr size_t entries_at = 0x20;

            bytes value(entries_at + made.root.size());
            put(value, 0x00, indexed);
            put(value, 0x04, collation);
            put<uint32_t>(value, 0x08, static_cast<uint32_t>(index_bytes));
            put<uint8_t>(value, 0x0C, static_cast<uint8_t>(index_bytes / cluster_bytes));
            put<uint32_t>(value, node_at + 0x00, static_cast<uint32_t>(entries_at - node_at));
            put<uint32_t>(value, node_at + 0x04, static_cast<uint32_t>(value.size() - node_at));
            put<uint32_t>(value, node_at + 0x08, static_cast<uint32_t>(value.size() - node_at));
            put<uint8_t>(value, node_at + 0x0C, made.has_blocks ? 1 : 0);

            std::memcpy(value.data() + entries_at, made.root.data(), made.root.size());

            return value;
        }

        bytes empty_root(const std::u16string_view name, const uint32_t collation)
        {
            return resident(index_root, name, root_of(0, collation, make_index({}, record_bytes)));
        }

        // --[ Security ]----------------------------------------------------------------------------------------------

        bytes identifier(const uint8_t authority, const std::initializer_list<uint32_t> parts)
        {
            bytes sid{
                std::byte{1},
                static_cast<std::byte>(parts.size()),
                {},
                {},
                {},
                {},
                {},
                static_cast<std::byte>(authority),
            };

            for (const auto part : parts)
            {
                append(sid, part);
            }

            return sid;
        }

        // Everyone, the system and the administrators may do everything, and so, for a directory, with what is made
        // in it later: which is what a volume without security, as the firmware's other one is, comes to. A program in
        // an app container is not of everyone: it is let in as one of all packages, or of all the restricted ones.
        bytes descriptor(const bool of_a_directory)
        {
            constexpr uint8_t nt_authority = 5;
            constexpr uint8_t package_authority = 15;

            const auto administrators = identifier(nt_authority, {32, 544});

            const std::array<bytes, 5> allowed{
                identifier(1, {0}),
                identifier(nt_authority, {18}),
                administrators,
                identifier(package_authority, {2, 1}),
                identifier(package_authority, {2, 2}),
            };

            constexpr uint32_t everything = 0x001F01FF;
            constexpr uint8_t files_and_directories_inherit = 0x03;

            bytes entries{};

            for (const auto& who : allowed)
            {
                append<uint8_t>(entries, 0);
                append<uint8_t>(entries, of_a_directory ? files_and_directories_inherit : 0);
                append<uint16_t>(entries, static_cast<uint16_t>(8 + who.size()));
                append(entries, everything);
                append(entries, who);
            }

            constexpr size_t header = 20;
            constexpr size_t list_header = 8;
            constexpr uint16_t self_relative_with_access_list = 0x8004;

            bytes result(header);
            put<uint8_t>(result, 0, 1);
            put(result, 2, self_relative_with_access_list);
            put<uint32_t>(result, 4, static_cast<uint32_t>(header));
            put<uint32_t>(result, 8, static_cast<uint32_t>(header + administrators.size()));
            put<uint32_t>(result, 16, static_cast<uint32_t>(header + 2 * administrators.size()));

            append(result, administrators);
            append(result, administrators);
            append<uint8_t>(result, 2);
            append<uint8_t>(result, 0);
            append<uint16_t>(result, static_cast<uint16_t>(list_header + entries.size()));
            append<uint16_t>(result, static_cast<uint16_t>(allowed.size()));
            append<uint16_t>(result, 0);
            append(result, entries);

            return result;
        }

        uint32_t hash_of(const bytes& descriptor)
        {
            uint32_t hash{};

            for (size_t at = 0; at + sizeof(uint32_t) <= descriptor.size(); at += sizeof(uint32_t))
            {
                uint32_t word{};
                std::memcpy(&word, descriptor.data() + at, sizeof(word));
                hash = word + ((hash << 3) | (hash >> 29));
            }

            return hash;
        }

        struct security
        {
            bytes stream{};
            bytes by_hash{};
            bytes by_number{};
        };

        security make_security()
        {
            struct kept
            {
                uint32_t hash{};
                uint32_t number{};
                uint64_t offset{};
                uint32_t size{};
            };

            constexpr size_t kept_bytes = 0x14;

            security result{};
            std::vector<kept> all{};
            bytes first{};

            for (const auto number : {security_of_files, security_of_directories})
            {
                const auto one = descriptor(number == security_of_directories);
                const kept header{hash_of(one), number, first.size(), static_cast<uint32_t>(kept_bytes + one.size())};

                all.push_back(header);

                append(first, header.hash);
                append(first, header.number);
                append(first, header.offset);
                append(first, header.size);
                append(first, one);

                first.resize(aligned(first.size(), 16));
            }

            result.stream.resize(security_mirror + first.size());
            std::memcpy(result.stream.data(), first.data(), first.size());
            std::memcpy(result.stream.data() + security_mirror, first.data(), first.size());

            const auto value_of = [](const kept& header) {
                bytes value{};
                append(value, header.hash);
                append(value, header.number);
                append(value, header.offset);
                append(value, header.size);

                return value;
            };

            std::vector<bytes> hashed{};
            std::vector<bytes> numbered{};
            auto in_hash_order = all;

            std::ranges::sort(in_hash_order, {}, [](const kept& header) {
                return std::pair{header.hash, header.number};
            });

            for (const auto& header : in_hash_order)
            {
                bytes key{};
                append(key, header.hash);
                append(key, header.number);

                // Behind what is kept there are two letters I where the entry is rounded up, as a format leaves them.
                auto entry = view_entry(key, value_of(header), 0x30);
                put<uint32_t>(entry, 0x2C, 0x00490049);
                hashed.push_back(std::move(entry));
            }

            for (const auto& header : all)
            {
                bytes key{};
                append(key, header.number);
                numbered.push_back(view_entry(key, value_of(header), 0x28));
            }

            result.by_hash = root_of(0, collation_security_hash, make_index(hashed, record_bytes));
            result.by_number = root_of(0, collation_number, make_index(numbered, record_bytes));

            return result;
        }

        // --[ The tables of the volume ]------------------------------------------------------------------------------

        // What attributes there are, and how large one may be: the table every volume of this version has.
        bytes make_definitions()
        {
            struct definition
            {
                std::u16string_view name;
                uint32_t type;
                uint32_t flags;
                uint64_t least;
                uint64_t most;
            };

            constexpr uint32_t is_indexed = 0x02;
            constexpr uint32_t stays_resident = 0x40;
            constexpr uint32_t is_logged = 0x80;
            constexpr uint64_t any = ~uint64_t{0};

            constexpr std::array<definition, 15> definitions{
                {
                    {u"$STANDARD_INFORMATION", 0x10, stays_resident, 0x30, 0x48},
                    {u"$ATTRIBUTE_LIST", 0x20, is_logged, 0, any},
                    {u"$FILE_NAME", 0x30, stays_resident | is_indexed, 0x44, 0x242},
                    {u"$OBJECT_ID", 0x40, stays_resident, 0, 0x100},
                    {u"$SECURITY_DESCRIPTOR", 0x50, is_logged, 0, any},
                    {u"$VOLUME_NAME", 0x60, stays_resident, 2, 0x100},
                    {u"$VOLUME_INFORMATION", 0x70, stays_resident, 0xC, 0xC},
                    {u"$DATA", 0x80, 0, 0, any},
                    {u"$INDEX_ROOT", 0x90, stays_resident, 0, any},
                    {u"$INDEX_ALLOCATION", 0xA0, is_logged, 0, any},
                    {u"$BITMAP", 0xB0, is_logged, 0, any},
                    {u"$REPARSE_POINT", 0xC0, is_logged, 0, 0x4000},
                    {u"$EA_INFORMATION", 0xD0, stays_resident, 8, 8},
                    {u"$EA", 0xE0, 0, 0, 0x10000},
                    {u"$LOGGED_UTILITY_STREAM", 0x100, is_logged, 0, 0x10000},
                },
            };

            constexpr size_t entry_bytes = 0xA0;
            bytes table((definitions.size() + 1) * entry_bytes);

            for (size_t i = 0; i < definitions.size(); ++i)
            {
                const auto at = i * entry_bytes;
                const auto& one = definitions[i];

                std::memcpy(table.data() + at, one.name.data(), one.name.size() * sizeof(char16_t));

                put(table, at + 0x80, one.type);
                put(table, at + 0x8C, one.flags);
                put(table, at + 0x90, one.least);
                put(table, at + 0x98, one.most);
            }

            return table;
        }

        // --[ The files of the host ]---------------------------------------------------------------------------------

        struct node
        {
            std::u16string name{};
            std::filesystem::path host{};
            bool directory{};
            uint64_t size{};
            std::vector<node> children{};

            uint64_t record{};
            uint64_t first_cluster{};
            uint64_t clusters{};
            index entries{};
        };

        std::vector<node> scan(const std::filesystem::path& directory, size_t& count, const size_t most_files)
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
                    current.children = scan(current.host, count, most_files);
                }
                else if (entry->is_regular_file(ignored))
                {
                    current.size = entry->file_size(ignored);

                    if (ignored)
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

            // The order of an index: by the names in upper case.
            std::ranges::sort(nodes, {}, [](const node& one) { return in_upper_case(one.name); });

            return nodes;
        }

        void number(std::vector<node>& nodes, uint64_t& next)
        {
            for (auto& current : nodes)
            {
                current.record = next++;
            }

            for (auto& current : nodes)
            {
                number(current.children, next);
            }
        }

        uint32_t attributes_in_name(const node& current)
        {
            return current.directory ? has_file_name_index : archive;
        }

        bytes name_of(const node& current, const uint64_t parent)
        {
            const auto clusters = (current.size + cluster_bytes - 1) / cluster_bytes;

            return name_of(
                reference(parent, sequence_of(parent)),
                current.name,
                current.directory ? 0 : clusters * cluster_bytes,
                current.directory ? 0 : current.size,
                attributes_in_name(current),
                is_short_name(current.name) ? win32_and_dos_name : plain_name
            );
        }

        // What of a directory's record is left for the entries of its index, the other attributes taken off: the
        // two every file has, and the headers of the index's root.
        size_t room_for_entries(const size_t name_characters)
        {
            constexpr size_t record_header = 0x38;
            constexpr size_t information = 0x60;
            constexpr size_t root_headers = 0x40;
            constexpr size_t end = 0x10;

            const auto taken = record_header + information + aligned(0x18 + 0x42 + name_characters * sizeof(char16_t))
                + root_headers + end;

            return record_bytes > taken ? record_bytes - taken : 0;
        }

        void index_directories(std::vector<node>& nodes)
        {
            for (auto& current : nodes)
            {
                if (!current.directory)
                {
                    continue;
                }

                index_directories(current.children);

                std::vector<bytes> entries{};
                entries.reserve(current.children.size());

                for (const auto& child : current.children)
                {
                    entries.push_back(name_entry(reference(child.record, 1), name_of(child, current.record)));
                }

                current.entries = make_index(entries, room_for_entries(current.name.size()));
            }
        }

        // The attributes of a directory's index: its root and, where there are blocks, their clusters and which of
        // them are taken.
        void add_index(std::vector<bytes>& attributes, const index& made, const uint64_t first_cluster)
        {
            constexpr std::u16string_view of_names{u"$I30"};

            attributes.push_back(resident(index_root, of_names, root_of(file_name, collation_file_name, made)));

            if (!made.has_blocks)
            {
                return;
            }

            const auto blocks = made.blocks.size();

            attributes.push_back(
                non_resident(index_allocation, of_names, one_run(first_cluster, blocks), blocks, blocks * index_bytes)
            );

            bytes taken(aligned((blocks + 7) / 8));

            for (size_t block = 0; block < blocks; ++block)
            {
                taken[block / 8] |= static_cast<std::byte>(1 << (block % 8));
            }

            attributes.push_back(resident(bitmap, of_names, taken));
        }
    }

    volume make_volume(
        const std::filesystem::path& directory,
        const uint64_t hidden_sectors,
        const uint64_t free_megabytes,
        const size_t most_files
    )
    {
        volume result{};
        size_t count{};
        auto tree = scan(directory, count, most_files);
        auto records = first_record_of_a_file;

        number(tree, records);
        index_directories(tree);

        // Where everything is, in clusters from the start of the volume and one thing behind the other.
        uint64_t next{};

        const auto take = [&next](const uint64_t clusters) {
            const auto first = next;

            next += clusters;

            return first;
        };

        const auto clusters_of = [](const uint64_t size) {
            return (size + cluster_bytes - 1) / cluster_bytes;
        };

        constexpr uint64_t boot_clusters = 2;
        constexpr uint64_t upper_case_bytes = 0x20000;
        constexpr uint64_t small_volume = 0x40000000;

        const auto protection = make_security();
        const auto definitions = make_definitions();

        const auto table_clusters = clusters_of(records * record_bytes);
        const auto table_records = table_clusters * cluster_bytes / record_bytes;
        const auto records_taken_bytes = aligned(static_cast<size_t>((table_records + 7) / 8));

        take(boot_clusters);

        const auto mirror_at = take(1);
        const auto definitions_at = take(clusters_of(definitions.size()));
        const auto upper_case_at = take(clusters_of(upper_case_bytes));
        const auto protection_at = take(clusters_of(protection.stream.size()));
        const auto records_taken_at = take(clusters_of(records_taken_bytes));
        const auto table_at = take(table_clusters);

        std::vector<bytes> root_entries{};
        uint64_t data_bytes{};

        const auto place = [&](const auto& self, std::vector<node>& nodes) -> void {
            for (auto& current : nodes)
            {
                current.clusters = current.directory ? current.entries.blocks.size() : clusters_of(current.size);
                current.first_cluster = current.clusters == 0 ? 0 : take(current.clusters);
                data_bytes += current.directory ? 0 : current.size;
            }

            for (auto& current : nodes)
            {
                self(self, current.children);
            }
        };

        place(place, tree);

        // The log is 64 MiB on a volume of a size a system lives on, and 4 MiB on a small one.
        const auto log_clusters = clusters_of((data_bytes >= small_volume ? 64 : 4) * megabyte);
        const auto log_at = take(log_clusters);

        // The directory of the root, with the file system's own files in it beside the host's.
        struct own_file
        {
            std::u16string_view name;
            uint64_t record;
            uint32_t attributes;
        };

        constexpr std::array<own_file, 12> own_files{
            {
                {u"$MFT", record_of_table, hidden_and_system},
                {u"$MFTMirr", record_of_mirror, hidden_and_system},
                {u"$LogFile", record_of_log, hidden_and_system},
                {u"$Volume", record_of_volume, hidden_and_system},
                {u"$AttrDef", record_of_definitions, hidden_and_system},
                {u".", record_of_root, hidden_and_system | has_file_name_index},
                {u"$Bitmap", record_of_bitmap, hidden_and_system},
                {u"$Boot", record_of_boot, hidden_and_system},
                {u"$BadClus", record_of_bad_clusters, hidden_and_system},
                {u"$Secure", record_of_security, hidden_and_system | has_view_index},
                {u"$UpCase", record_of_upper_case, hidden_and_system},
                {u"$Extend", record_of_extend, hidden_and_system | has_file_name_index},
            },
        };

        const auto own_name = [&](const own_file& file, const uint64_t parent = record_of_root) {
            return name_of(
                reference(parent, sequence_of(parent)), file.name, 0, 0, file.attributes, win32_and_dos_name
            );
        };

        {
            std::vector<std::pair<std::u16string, bytes>> in_root{};

            for (const auto& file : own_files)
            {
                in_root.emplace_back(
                    in_upper_case(file.name),
                    name_entry(reference(file.record, sequence_of(file.record)), own_name(file))
                );
            }

            for (const auto& current : tree)
            {
                in_root.emplace_back(
                    in_upper_case(current.name),
                    name_entry(reference(current.record, 1), name_of(current, record_of_root))
                );
            }

            std::ranges::sort(in_root, {}, [](const auto& entry) -> const std::u16string& { return entry.first; });

            for (auto& entry : in_root)
            {
                root_entries.push_back(std::move(entry.second));
            }
        }

        const auto root = make_index(root_entries, room_for_entries(1));
        const auto root_at = root.has_blocks ? take(root.blocks.size()) : 0;

        // The map of the clusters is the last thing placed: how long it is depends on how many clusters there are.
        const auto used = next;
        const auto spare = used / 8 + 1024 + free_megabytes * megabyte / cluster_bytes;
        uint64_t map_clusters = 1;
        uint64_t clusters{};

        while (true)
        {
            clusters = used + map_clusters + spare;

            const auto needed = clusters_of(aligned(static_cast<size_t>((clusters + 7) / 8)));

            if (needed == map_clusters)
            {
                break;
            }

            map_clusters = needed;
        }

        const auto map_bytes = aligned(static_cast<size_t>((clusters + 7) / 8));
        const auto map_at = take(map_clusters);

        // The copy of the boot sector is the sector behind the last cluster.
        result.sectors = clusters * cluster_sectors + 1;

        const auto sector_of = [](const uint64_t cluster) {
            return cluster * cluster_sectors;
        };

        const auto owned = [&](const uint64_t cluster, const uint64_t count_of_clusters, std::string name) {
            result.owners[sector_of(cluster)] = {count_of_clusters * cluster_sectors, std::move(name)};
        };

        // --[ The master file table ]---------------------------------------------------------------------------------

        bytes table(static_cast<size_t>(table_records * record_bytes));

        const auto put_record = [&](const uint64_t record, const bytes& made) {
            std::memcpy(table.data() + record * record_bytes, made.data(), made.size());
        };

        const auto own_record = [&](const own_file& file,
                                    const uint16_t flags,
                                    std::vector<bytes> attributes,
                                    const uint64_t parent = record_of_root) {
            std::vector<bytes> all{
                standard_information_of(file.attributes & ~has_file_name_index, security_of_files),
                resident(file_name, {}, own_name(file, parent), true),
            };

            std::ranges::move(attributes, std::back_inserter(all));
            put_record(file.record, make_record(file.record, static_cast<uint16_t>(in_use | flags), all));
        };

        const auto stream = [](const uint64_t first,
                               const uint64_t count_of_clusters,
                               const uint64_t size,
                               const std::u16string_view name = {},
                               const uint32_t type = data) {
            return non_resident(type, name, one_run(first, count_of_clusters), count_of_clusters, size);
        };

        own_record(
            own_files[record_of_table],
            0,
            {
                stream(table_at, table_clusters, table.size()),
                stream(records_taken_at, clusters_of(records_taken_bytes), records_taken_bytes, {}, bitmap),
            }
        );

        own_record(own_files[record_of_mirror], 0, {stream(mirror_at, 1, cluster_bytes)});
        own_record(own_files[record_of_log], 0, {stream(log_at, log_clusters, log_clusters * cluster_bytes)});

        {
            constexpr uint8_t major = 3;
            constexpr uint8_t minor = 1;

            bytes version(0xC);
            put(version, 8, major);
            put(version, 9, minor);

            own_record(
                own_files[record_of_volume],
                0,
                {
                    resident(volume_name, {}, text(u"Arctic")),
                    resident(volume_information, {}, version),
                    resident(data, {}, {}),
                }
            );
        }

        own_record(
            own_files[record_of_definitions],
            0,
            {stream(definitions_at, clusters_of(definitions.size()), definitions.size())}
        );

        {
            std::vector<bytes> attributes{};
            add_index(attributes, root, root_at);
            own_record(own_files[record_of_root], is_directory, std::move(attributes));
        }

        own_record(own_files[record_of_bitmap], 0, {stream(map_at, map_clusters, map_bytes)});
        own_record(own_files[record_of_boot], 0, {stream(0, boot_clusters, boot_clusters * cluster_bytes)});

        {
            // The clusters that are bad: a stream as long as the volume, of clusters that are not there.
            bytes none{};
            put_run(none, clusters, std::nullopt);
            none.push_back(std::byte{});

            own_record(
                own_files[record_of_bad_clusters],
                0,
                {resident(data, {}, {}), non_resident(data, u"$Bad", none, clusters, clusters * cluster_bytes)}
            );
        }

        own_record(
            own_files[record_of_security],
            is_view_index,
            {
                stream(protection_at, clusters_of(protection.stream.size()), protection.stream.size(), u"$SDS"),
                resident(index_root, u"$SDH", protection.by_hash),
                resident(index_root, u"$SII", protection.by_number),
            }
        );

        own_record(
            own_files[record_of_upper_case], 0, {stream(upper_case_at, clusters_of(upper_case_bytes), upper_case_bytes)}
        );

        // What the later versions added lives in a directory of its own: the quotas, the object identifiers and the
        // reparse points, each an index that is empty.
        constexpr std::array<own_file, 3> extensions{
            {
                {u"$ObjId", record_of_object_ids, hidden_and_system | archive | has_view_index},
                {u"$Quota", record_of_quota, hidden_and_system | archive | has_view_index},
                {u"$Reparse", record_of_reparse, hidden_and_system | archive | has_view_index},
            },
        };

        {
            std::vector<bytes> entries{};

            for (const auto& file : extensions)
            {
                entries.push_back(
                    name_entry(reference(file.record, sequence_of(file.record)), own_name(file, record_of_extend))
                );
            }

            std::vector<bytes> attributes{};
            add_index(attributes, make_index(entries, room_for_entries(7)), 0);
            own_record(own_files[record_of_extend], is_directory, std::move(attributes));
        }

        constexpr auto extension_with_an_index = static_cast<uint16_t>(is_an_extension | is_view_index);

        own_record(extensions[0], extension_with_an_index, {empty_root(u"$O", collation_numbers)}, record_of_extend);

        own_record(
            extensions[1],
            extension_with_an_index,
            {empty_root(u"$O", collation_identifier), empty_root(u"$Q", collation_number)},
            record_of_extend
        );

        own_record(extensions[2], extension_with_an_index, {empty_root(u"$R", collation_numbers)}, record_of_extend);

        for (auto record = first_reserved_record; record < record_of_quota; ++record)
        {
            put_record(
                record,
                make_record(
                    record,
                    record < first_unused_record ? in_use : 0,
                    {standard_information_of(hidden_and_system, security_of_files), resident(data, {}, {})},
                    record < first_unused_record ? 1 : 0
                )
            );
        }

        for (auto record = records; record < table_records; ++record)
        {
            put_record(record, make_record(record, 0, {}, 0));
        }

        const auto lay_out = [&](const auto& self,
                                 const std::vector<node>& nodes,
                                 const uint64_t parent,
                                 const std::string& path_of_parent) -> void {
            for (const auto& current : nodes)
            {
                auto path = path_of_parent + to_utf8(current.name);

                std::vector<bytes> attributes{
                    standard_information_of(
                        current.directory ? 0 : archive, current.directory ? security_of_directories : security_of_files
                    ),
                    resident(file_name, {}, name_of(current, parent), true),
                };

                if (current.directory)
                {
                    path += "\\";
                    add_index(attributes, current.entries, current.first_cluster);

                    for (size_t block = 0; block < current.entries.blocks.size(); ++block)
                    {
                        result.made[sector_of(current.first_cluster + block)] = current.entries.blocks[block];
                    }

                    if (current.clusters != 0)
                    {
                        owned(current.first_cluster, current.clusters, path);
                    }
                }
                else if (current.clusters == 0)
                {
                    attributes.push_back(resident(data, {}, {}));
                }
                else
                {
                    attributes.push_back(stream(current.first_cluster, current.clusters, current.size));
                    result.files[sector_of(current.first_cluster)] = {current.host, current.size};
                    owned(current.first_cluster, current.clusters, path);
                }

                put_record(
                    current.record,
                    make_record(
                        current.record,
                        static_cast<uint16_t>(in_use | (current.directory ? is_directory : 0)),
                        attributes
                    )
                );

                self(self, current.children, current.record, path);
            }
        };

        lay_out(lay_out, tree, record_of_root, "\\");

        // --[ What is not the table ]---------------------------------------------------------------------------------

        // The records between the file system's own files and its extensions are kept free.
        bytes records_taken(static_cast<size_t>(clusters_of(records_taken_bytes) * cluster_bytes));

        for (uint64_t record = 0; record < records; ++record)
        {
            if (record < first_unused_record || record >= record_of_quota)
            {
                records_taken[record / 8] |= static_cast<std::byte>(1 << (record % 8));
            }
        }

        // Every cluster up to here is taken, and so the map has those that are behind the volume's end.
        bytes map(static_cast<size_t>(map_clusters * cluster_bytes));

        for (uint64_t cluster = 0; cluster < map_bytes * 8; ++cluster)
        {
            if (cluster < next || cluster >= clusters)
            {
                map[cluster / 8] |= static_cast<std::byte>(1 << (cluster % 8));
            }
        }

        bytes upper(upper_case_bytes);
        std::memcpy(upper.data(), upper_case().data(), upper.size());

        constexpr uint64_t mirrored_records = 4;
        bytes mirror(cluster_bytes);

        std::memcpy(mirror.data(), table.data(), mirrored_records * record_bytes);

        bytes boot(sector_bytes);

        constexpr std::array<uint8_t, 3> jump{0xEB, 0x52, 0x90};
        constexpr int8_t record_size_as_a_power = -10;

        std::memcpy(boot.data(), jump.data(), jump.size());
        std::memcpy(boot.data() + 3, "NTFS    ", 8);

        put<uint16_t>(boot, 0x0B, static_cast<uint16_t>(sector_bytes));
        put<uint8_t>(boot, 0x0D, static_cast<uint8_t>(cluster_sectors));
        put<uint8_t>(boot, 0x15, 0xF8);
        put<uint16_t>(boot, 0x18, 63);
        put<uint16_t>(boot, 0x1A, 255);
        put<uint32_t>(boot, 0x1C, static_cast<uint32_t>(hidden_sectors));
        put<uint32_t>(boot, 0x24, 0x00800080);
        put<uint64_t>(boot, 0x28, clusters * cluster_sectors);
        put<uint64_t>(boot, 0x30, table_at);
        put<uint64_t>(boot, 0x38, mirror_at);
        put(boot, 0x40, record_size_as_a_power);
        put<uint8_t>(boot, 0x44, static_cast<uint8_t>(index_bytes / cluster_bytes));
        put<uint64_t>(boot, 0x48, 0x41C7A1C0D5E2F301ULL);
        put<uint16_t>(boot, 0x1FE, 0xAA55);

        result.made[0] = boot;
        result.made[result.sectors - 1] = std::move(boot);
        result.made[sector_of(mirror_at)] = std::move(mirror);
        result.made[sector_of(definitions_at)] = definitions;
        result.made[sector_of(upper_case_at)] = std::move(upper);
        result.made[sector_of(protection_at)] = protection.stream;
        result.made[sector_of(records_taken_at)] = std::move(records_taken);
        result.made[sector_of(table_at)] = std::move(table);
        result.made[sector_of(map_at)] = std::move(map);

        for (size_t block = 0; block < root.blocks.size(); ++block)
        {
            result.made[sector_of(root_at + block)] = root.blocks[block];
        }

        result.filled[sector_of(log_at)] = {log_clusters * cluster_sectors, std::byte{0xFF}};

        owned(table_at, table_clusters, "\\$MFT");
        owned(log_at, log_clusters, "\\$LogFile");
        owned(map_at, map_clusters, "\\$Bitmap");

        if (root.has_blocks)
        {
            owned(root_at, root.blocks.size(), "\\");
        }

        return result;
    }
}
