#pragma once

#include "uefi_layout.hpp"
#include "uefi_ntfs.hpp"
#include "uefi_partitions.hpp"

#include <utils/serialization.hpp>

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
    // Whether a file of the host is in the directory or in one below it, or would be if it were made, whatever way the two
    // paths are written and lead there.
    bool is_below(const std::filesystem::path& directory, const std::filesystem::path& file);

    // The disk a boot program was started from, made from a directory of the host: a GUID partition table with one
    // partition that holds the files of the directory - an EFI system partition formatted FAT32, or where it is
    // asked for a partition of basic data formatted NTFS, which is what a Windows lives on. The files are read from
    // the host when their sectors are; what is written to the disk is kept in memory and the host is left as it is.
    class virtual_disk
    {
      public:
        static constexpr uint64_t sector_size = 512;
        // Where the partition of a disk begins that is made here.
        static constexpr uint64_t partition_start = 0x800;

        virtual_disk(const std::filesystem::path& directory, const guid& partition_id, bool data_partition = false,
                     uint64_t free_megabytes = 0, bool ntfs = false);

        // A disk that is in a file, the whole of it, sector for sector or as a virtual machine keeps it: one that was written
        // out here, so that what a system wrote to its disk in one run is there in the next, or that of another machine, a
        // drive or a CD. The file is left as it is; what is written is kept in memory here too.
        explicit virtual_disk(const std::filesystem::path& image);

        uint64_t sectors() const
        {
            return this->sectors_;
        }

        const std::vector<partition>& partitions() const
        {
            return this->partitions_;
        }

        // The one the firmware looks for what it starts on.
        const partition& system_partition() const
        {
            return this->partitions_[this->system_];
        }

        // Whole sectors, from a sector of the disk on. False when they are not all on the disk, or when the host does
        // not hand out the bytes of a file they belong to.
        bool read(uint64_t sector, std::span<std::byte> data) const;
        bool write(uint64_t sector, std::span<const std::byte> data);

        // What tells this disk from another, but for what was written to it: what the firmware made, and when the files of
        // the host were written that the rest is read from; and of a disk image some of its content.
        uint64_t fingerprint() const;

        // The sectors that were written, for a machine that goes on later with the same disk.
        void serialize(utils::buffer_serializer& buffer) const;
        void deserialize(utils::buffer_deserializer& buffer);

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
            // Shared, since the disk of a virtual machine is in many pieces of one file.
            std::shared_ptr<const std::filesystem::path> host{};
            uint64_t size{};
            // Where in the file it begins.
            uint64_t offset{};
        };

        uint64_t sectors_{};
        std::vector<partition> partitions_{};
        size_t system_{};
        // What the firmware made itself - the partition tables, the boot sector, the allocation tables, the
        // directories - by the sector it begins at.
        std::map<uint64_t, std::vector<std::byte>> made_{};
        std::map<uint64_t, file_extent> files_{};
        // Stretches that are one byte over and over, by the sector they begin at: how many sectors, and the byte.
        std::map<uint64_t, std::pair<uint64_t, std::byte>> filled_{};
        std::map<uint64_t, std::vector<std::byte>> written_{};
        // The sectors and the path of every file and directory, by the sector it begins at.
        std::map<uint64_t, std::pair<uint64_t, std::string>> owners_{};

        mutable std::filesystem::path unreadable_{};

        bool read_sector(uint64_t sector, std::span<std::byte> data) const;
        // Each makes the volume and says how many sectors it has.
        uint64_t make_fat_volume(const std::filesystem::path& directory, const guid& partition_id, uint64_t free_megabytes);
        uint64_t take_volume(ntfs::volume volume);
        void find_partitions();
    };
}
