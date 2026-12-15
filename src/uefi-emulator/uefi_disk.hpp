#pragma once

#include "uefi_layout.hpp"

#include <cstddef>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::uefi
{
    // The path a file or a directory of the host is opened by. Windows opens a path of 260 characters or more only in
    // the form that tells it to take the path as it is.
    std::filesystem::path openable(const std::filesystem::path& file);

    // The disk a boot program was started from, made from a directory of the host: a GUID partition table with one
    // EFI system partition, formatted FAT32, that holds the files of the directory. The files are read from the
    // host when their sectors are; what is written to the disk is kept in memory and the host is left as it is.
    class virtual_disk
    {
      public:
        static constexpr uint64_t sector_size = 512;
        static constexpr uint64_t partition_start = 0x800;

        virtual_disk(const std::filesystem::path& directory, const guid& partition_id, bool data_partition = false);

        uint64_t sectors() const
        {
            return this->sectors_;
        }

        uint64_t partition_sectors() const
        {
            return this->partition_sectors_;
        }

        // Whole sectors, from a sector of the disk on. False when they are not all on the disk, or when the host does
        // not hand out the bytes of a file they belong to.
        bool read(uint64_t sector, std::span<std::byte> data) const;
        bool write(uint64_t sector, std::span<const std::byte> data);

        // The file of the host that the last read could not get the bytes of. Empty when the read did not fail by
        // that.
        const std::filesystem::path& unreadable() const
        {
            return this->unreadable_;
        }

        // The files and the directories of the partition that sectors of the disk belong to, by their paths on the
        // partition and in the order of the sectors; a directory's path ends with a backslash.
        std::vector<std::string_view> owners_of(uint64_t sector, uint64_t count) const;

      private:
        struct file_extent
        {
            std::filesystem::path host{};
            uint64_t size{};
        };

        uint64_t sectors_{};
        uint64_t partition_sectors_{};
        // What the firmware made itself - the partition tables, the boot sector, the allocation tables, the
        // directories - by the sector it begins at.
        std::map<uint64_t, std::vector<std::byte>> made_{};
        std::map<uint64_t, file_extent> files_{};
        std::map<uint64_t, std::vector<std::byte>> written_{};
        // The sectors and the path of every file and directory, by the sector it begins at.
        std::map<uint64_t, std::pair<uint64_t, std::string>> owners_{};

        mutable std::filesystem::path unreadable_{};

        bool read_sector(uint64_t sector, std::span<std::byte> data) const;
    };
}
