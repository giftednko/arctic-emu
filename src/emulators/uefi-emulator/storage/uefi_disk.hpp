#pragma once

#include "../uefi_layout.hpp"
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

    // The new contents take the place of the old at once: a run that is ended meanwhile leaves one of the two. False
    // where the file cannot be written.
    bool replace_file(const std::filesystem::path& file, std::span<const uint8_t> contents);

    // Whether a file of the host is in the directory or in one below it, or would be if it were made, whatever way the
    // two paths are written and lead there.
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

        virtual_disk(
            const std::filesystem::path& directory,
            const guid& partition_id,
            bool data_partition = false,
            uint64_t free_megabytes = 0,
            bool ntfs = false
        );

        // What the sectors are on. A CD has blocks of four of them, is not written to, and is started from by its boot
        // catalog alone.
        enum class medium : uint8_t
        {
            disk,
            cd,
        };

        // A disk that is in a file, the whole of it, sector for sector or as a virtual machine keeps it: one that was
        // written out here, so that what a system wrote to its disk in one run is there in the next, or that of another
        // machine, a drive or a CD. The file is left as it is; what is written is kept in memory here too.
        explicit virtual_disk(const std::filesystem::path& image, medium kind = medium::disk);

        // An empty disk.
        explicit virtual_disk(uint64_t sectors);

        uint64_t sectors() const
        {
            return this->sectors_;
        }

        bool is_cd() const
        {
            return this->kind_ == medium::cd;
        }

        // The bytes a program reads at a time at least.
        uint32_t block_size() const
        {
            constexpr uint32_t of_cd = 2048;
            return this->is_cd() ? of_cd : static_cast<uint32_t>(sector_size);
        }

        // Reads the table of partitions, as it is now.
        void find_partitions();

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

        // Sectors nobody needs any more: they read as zeros until they are written again.
        void discard(uint64_t sector, uint64_t count);

        // What tells this disk from another, but for what was written to it: what the firmware made, and when the files
        // of the host were written that the rest is read from; and of a disk image some of its content.
        uint64_t fingerprint() const;

        // The sectors that were written and discarded, and the partitions as they were found, for a machine that goes
        // on later with the same disk.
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

        medium kind_{};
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

        // Stretches that were discarded: the sector behind each, by the one it begins at. None touches another one.
        std::map<uint64_t, uint64_t> discarded_{};

        // The sectors and the path of every file and directory, by the sector it begins at.
        std::map<uint64_t, std::pair<uint64_t, std::string>> owners_{};

        mutable std::filesystem::path unreadable_{};

        bool read_sector(uint64_t sector, std::span<std::byte> data) const;
        bool is_discarded(uint64_t sector) const;

        // How many sectors in a row, and no more than so many, were neither written nor discarded.
        uint64_t untouched_from(uint64_t sector, uint64_t most) const;

        // Each makes the volume and says how many sectors it has.
        uint64_t make_fat_volume(
            const std::filesystem::path& directory,
            const guid& partition_id,
            uint64_t free_megabytes
        );

        uint64_t take_volume(ntfs::volume volume);
    };
}
