#pragma once

#include "../bytes_builder.hpp"

#include <uefi_emulator.hpp>

#include <filesystem>

// Disks as other machines write them, made by the specifications of the tables a disk has of its partitions and of the
// FAT volumes on them.

namespace sogen::test
{
    // A FAT volume of 12 or 16 bits with a program in \EFI\BOOT, on clusters of one sector each.
    bytes make_volume(uint32_t bits, const bytes& program, std::string_view name = "BOOTX64 EFI");

    enum class table
    {
        boot_record,
        guid,
        // The same with its first copy damaged.
        guid_second_copy,
        // A CD, and one that is a drive as well, with a boot record in the sectors a CD leaves free.
        catalog,
        catalog_and_boot_record,
    };

    // A disk with other data first and then the volume, which is the partition a machine starts from.
    bytes make_disk(table kind, const bytes& volume);

    // The drives efi-test-drives.efi asks about, out of files made in a directory: a disk with a boot record, an empty
    // one of 8 MiB, and a CD.
    std::vector<uefi_drive> make_drives(const std::filesystem::path& directory, const bytes& program);
}
