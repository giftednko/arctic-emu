#pragma once

#include "uefi_disk_files.hpp"

#include <cstddef>
#include <cstring>
#include <fstream>
#include <span>
#include <string>
#include <string_view>

// What the readers of the files of virtual machines share (uefi_vhd.cpp, uefi_vhdx.cpp, uefi_vmdk.cpp, uefi_vdi.cpp,
// uefi_qcow2.cpp).

namespace sogen::uefi
{
    constexpr uint64_t disk_sector_bytes = 512;

    // As large as a disk is at most in any of these files, the 64 TiB of a VHDX.
    constexpr uint64_t largest_disk_bytes = 0x400000000000;

    using file_bytes = std::vector<std::byte>;
    using file_view = std::span<const std::byte>;

    template <typename T>
    T get_field(const file_view data, const size_t offset)
    {
        T value{};
        std::memcpy(&value, data.data() + offset, sizeof(T));

        return value;
    }

    // A field with its highest byte first.
    template <typename T>
    T get_swapped_field(const file_view data, const size_t offset)
    {
        T value{};

        for (size_t i = 0; i < sizeof(T); ++i)
        {
            value = static_cast<T>((value << 8) | std::to_integer<T>(data[offset + i]));
        }

        return value;
    }

    bool has_text(file_view data, size_t offset, std::string_view text);

    class disk_source
    {
      public:
        explicit disk_source(std::filesystem::path file);

        const std::filesystem::path& path() const
        {
            return this->path_;
        }

        uint64_t size() const
        {
            return this->size_;
        }

        // Nothing where the file has not all of the bytes.
        file_bytes read(uint64_t offset, uint64_t size);

        // The same where it has to have them.
        file_bytes need(uint64_t offset, uint64_t size);

        // Throws with the name of the file and the words behind it where the condition does not hold.
        void require(bool condition, std::string_view otherwise) const;

        // A disk of so many bytes out of this file, and what the file has of it.
        disk_layout make_disk(uint64_t bytes) const;
        void add(disk_layout& layout, uint64_t sector, uint64_t offset, uint64_t size) const;

      private:
        std::filesystem::path path_{};
        std::ifstream stream_{};
        uint64_t size_{};
    };

    inline constexpr std::string_view differs_from_another{
        "has only what differs from another one, which the firmware does not look for",
    };

    inline constexpr std::string_view is_compressed{"keeps its sectors compressed, which the firmware does not undo"};

    namespace vhd
    {
        bool is_one(disk_source& file);
        disk_layout read(disk_source& file);
    }

    namespace vhdx
    {
        bool is_one(disk_source& file);
        disk_layout read(disk_source& file);
    }

    namespace vmdk
    {
        bool is_one(disk_source& file);
        disk_layout read(disk_source& file);
    }

    namespace vdi
    {
        bool is_one(disk_source& file);
        disk_layout read(disk_source& file);
    }

    namespace qcow2
    {
        bool is_one(disk_source& file);
        disk_layout read(disk_source& file);
    }
}
