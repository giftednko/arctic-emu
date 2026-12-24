#pragma once

#include "uefi_disk.hpp"

#include <array>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::uefi
{
    // A file or a directory of a volume, by its path - "\" for the root - and, where the volume is FAT, by the
    // directory its entry is in and the number of the entry there.
    struct volume_file
    {
        std::u16string path{u"\\"};
        bool directory{true};
        uint32_t entry_directory{};
        uint32_t entry{};

        bool is_root() const
        {
            return this->path.size() == 1;
        }

        std::u16string_view name() const
        {
            return std::u16string_view{this->path}.substr(this->path.rfind(u'\\') + 1);
        }
    };

    struct file_details
    {
        std::u16string name{};
        uint64_t size{};

        // What it takes of the volume.
        uint64_t space{};
        uint64_t attributes{};
        time created{};
        time accessed{};
        time modified{};
    };

    struct volume_details
    {
        std::u16string label{};
        uint64_t size{};
        uint64_t free{};
        uint32_t block{};
        bool read_only{};
    };

    // Why a volume could not do what it was asked.
    struct volume_error
    {
        status reason{};
    };

    // The files of a partition. What cannot be done is thrown as a volume_error.
    class file_volume
    {
      public:
        file_volume() = default;
        virtual ~file_volume() = default;
        file_volume(const file_volume&) = delete;
        file_volume& operator=(const file_volume&) = delete;
        file_volume(file_volume&&) = delete;
        file_volume& operator=(file_volume&&) = delete;

        virtual volume_details details() const = 0;

        // A file of a directory by its name, whatever the case of the letters.
        virtual std::optional<volume_file> find(const volume_file& directory, std::u16string_view name) const = 0;
        virtual std::vector<file_details> list(const volume_file& directory) const = 0;
        virtual file_details describe(const volume_file& file) const = 0;

        // Bytes that are all in the file.
        virtual void read(const volume_file& file, uint64_t offset, std::span<std::byte> data) const = 0;

        virtual volume_file create(
            const volume_file& directory,
            std::u16string_view name,
            uint64_t attributes,
            const time& now
        );

        // What is written behind the end makes the file longer, and what is between is zeros.
        virtual void write(const volume_file& file, uint64_t offset, std::span<const std::byte> data, const time& now);
        virtual void resize(const volume_file& file, uint64_t size, const time& now);

        // The attributes and the times; a time of zeros stays what it is.
        virtual void change(const volume_file& file, const file_details& wanted);
        virtual volume_file move(const volume_file& file, const volume_file& directory, std::u16string_view name);
        virtual void remove(const volume_file& file);
        virtual void set_label(std::u16string_view label);
    };

    // The directory of the host itself, to read from: for a partition whose file system the firmware has no driver of.
    std::unique_ptr<file_volume> make_host_volume(std::filesystem::path directory);

    // Whether a partition that begins with this sector has a FAT file system.
    bool is_fat_volume(std::span<const std::byte> boot_sector);

    // That of the sectors of a disk from one on, as its boot sector describes it.
    std::unique_ptr<file_volume> make_fat_volume(
        virtual_disk& disk,
        uint64_t first_sector,
        uint64_t sectors,
        std::span<const std::byte> boot_sector
    );

    // Where a path leads from a file or directory on, by the rules of the firmware's driver: the file, or where only
    // its last name is not there, not_found with the directory and the name it would have.
    struct located_file
    {
        status result{};
        volume_file file{};
        std::u16string missing{};

        // The path ends in a backslash: what it names is to be a directory.
        bool names_directory{};
    };

    located_file locate(const file_volume& volume, const volume_file& from, std::u16string_view path);

    bool same_name(std::u16string_view a, std::u16string_view b);

    // --[ Names and entries of a FAT directory ]---------------------------------------------------------------------

    namespace fat
    {
        constexpr size_t entry_bytes = 32;
        constexpr uint8_t attribute_read_only = 0x01;
        constexpr uint8_t attribute_volume = 0x08;
        constexpr uint8_t attribute_directory = 0x10;
        constexpr uint8_t attribute_archive = 0x20;
        constexpr uint8_t attribute_long_name = 0x0F;

        using short_name = std::array<uint8_t, 11>;

        // The 8.3 name of a file. A name that is one already, in one case per part, needs no long name; any other gets
        // an alias that ends in ~ and a number and that no other file of the directory has.
        struct file_names
        {
            short_name alias{};
            uint8_t case_flags{};
            bool has_long_name{};
        };

        file_names name_file(std::u16string_view name, const std::set<short_name>& taken);

        // How many entries a file has in its directory: those of the long name and the one that says where it is.
        size_t entries_of(std::u16string_view name, const file_names& names);

        struct file_record
        {
            uint8_t attributes{};
            uint32_t cluster{};
            uint32_t size{};

            // Two bytes of a date and two of a time.
            uint16_t created_on{};
            uint16_t created_at{};
            uint16_t accessed_on{};
            uint16_t modified_on{};
            uint16_t modified_at{};
        };

        void put_entry(
            std::span<std::byte> entry,
            const short_name& alias,
            uint8_t case_flags,
            const file_record& record
        );

        // All the entries of a file, one behind the other.
        std::vector<std::byte> make_entries(
            std::u16string_view name,
            const file_names& names,
            const file_record& record
        );
    }
}
