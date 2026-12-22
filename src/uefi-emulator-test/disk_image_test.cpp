#include "firmware_run.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <iterator>

// The machine starts from the image of a disk another machine has written: made here, by the specifications of the tables a disk has
// of its partitions and of the FAT volumes on them.

namespace sogen::test
{
    namespace
    {
        using bytes = std::vector<uint8_t>;

        constexpr size_t sector_bytes = 512;

        template <typename T>
        void put(bytes& data, const size_t offset, const T value)
        {
            std::memcpy(data.data() + offset, &value, sizeof(T));
        }

        void put_text(bytes& data, const size_t offset, const std::string_view text)
        {
            std::memcpy(data.data() + offset, text.data(), text.size());
        }

        void place(bytes& disk, const uint64_t sector, const bytes& data)
        {
            std::ranges::copy(data, disk.begin() + static_cast<ptrdiff_t>(sector * sector_bytes));
        }

        bytes read_whole(const std::filesystem::path& file)
        {
            std::ifstream stream{file, std::ios::binary};
            return {std::istreambuf_iterator{stream}, {}};
        }

        uint32_t checksum(const bytes& data, const size_t offset, const size_t size)
        {
            uint32_t value = 0xFFFFFFFF;
            for (size_t i = 0; i < size; ++i)
            {
                value ^= data[offset + i];
                for (int bit = 0; bit < 8; ++bit)
                {
                    value = (value >> 1) ^ ((value & 1) != 0 ? 0xEDB88320 : 0);
                }
            }
            return ~value;
        }

        // --[ A volume ]----------------------------------------------------------------------------------------------------

        // A FAT volume of 12 or 16 bits with a program in \EFI\BOOT\BOOTX64.EFI, on a cluster of one sector each.
        bytes make_volume(const uint32_t bits, const bytes& program, const std::string_view name = "BOOTX64 EFI")
        {
            const uint32_t sectors = bits == 12 ? 4000 : 12000;
            constexpr uint32_t tables = 2;
            constexpr uint32_t root_entries = 512;
            constexpr uint32_t root_sectors = root_entries * 32 / sector_bytes;
            const auto table_sectors = static_cast<uint32_t>((sectors * bits / 8 + sector_bytes - 1) / sector_bytes);
            const auto root = 1 + tables * table_sectors;
            const auto data_start = root + root_sectors;

            bytes volume(sectors * sector_bytes);
            put_text(volume, 3, "MSDOS5.0");
            put<uint16_t>(volume, 11, sector_bytes);
            volume[13] = 1;
            put<uint16_t>(volume, 14, 1);
            volume[16] = tables;
            put<uint16_t>(volume, 17, root_entries);
            put<uint16_t>(volume, 19, static_cast<uint16_t>(sectors));
            volume[21] = 0xF8;
            put<uint16_t>(volume, 22, static_cast<uint16_t>(table_sectors));
            volume[38] = 0x29;
            put_text(volume, 43, "NO NAME    ");
            put_text(volume, 54, bits == 12 ? "FAT12   " : "FAT16   ");
            put<uint16_t>(volume, 510, 0xAA55);

            const auto link = [&](const uint32_t cluster, const uint32_t next) {
                for (uint32_t table = 0; table < tables; ++table)
                {
                    const auto at = (1 + table * table_sectors) * sector_bytes + cluster * bits / 8;
                    uint16_t entry{};
                    std::memcpy(&entry, volume.data() + at, sizeof(entry));
                    const auto shift = bits == 12 && cluster % 2 != 0 ? 4 : 0;
                    put<uint16_t>(volume, at, static_cast<uint16_t>(entry | (next << shift)));
                }
            };
            const auto end = (1U << bits) - 1;
            link(0, end - 7);
            link(1, end);

            const auto at_cluster = [&](const uint32_t cluster) { return (data_start + cluster - 2) * sector_bytes; };
            const auto enter = [&](const size_t at, const std::string_view short_name, const uint8_t attributes, const uint32_t cluster,
                                   const uint32_t size) {
                put_text(volume, at, short_name);
                volume[at + 11] = attributes;
                put<uint16_t>(volume, at + 24, (45 << 9) | (6 << 5) | 1);
                put<uint16_t>(volume, at + 26, static_cast<uint16_t>(cluster));
                put<uint32_t>(volume, at + 28, size);
            };
            constexpr uint8_t directory = 0x10;
            constexpr uint8_t archive = 0x20;
            enter(root * sector_bytes, "EFI        ", directory, 2, 0);
            enter(at_cluster(2), ".          ", directory, 2, 0);
            enter(at_cluster(2) + 32, "..         ", directory, 0, 0);
            enter(at_cluster(2) + 64, "BOOT       ", directory, 3, 0);
            enter(at_cluster(3), ".          ", directory, 3, 0);
            enter(at_cluster(3) + 32, "..         ", directory, 2, 0);
            enter(at_cluster(3) + 64, name, archive, 4, static_cast<uint32_t>(program.size()));
            link(2, end);
            link(3, end);
            const auto clusters = static_cast<uint32_t>((program.size() + sector_bytes - 1) / sector_bytes);
            for (uint32_t i = 0; i < clusters; ++i)
            {
                link(4 + i, i + 1 == clusters ? end : 5 + i);
            }
            std::ranges::copy(program, volume.begin() + static_cast<ptrdiff_t>(at_cluster(4)));
            return volume;
        }

        // --[ The disks ]---------------------------------------------------------------------------------------------------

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

        void put_record_entry(bytes& disk, const size_t index, const uint8_t type, const uint32_t first, const uint32_t count)
        {
            const auto at = 446 + index * 16;
            disk[at + 4] = type;
            put<uint32_t>(disk, at + 8, first);
            put<uint32_t>(disk, at + 12, count);
            put<uint32_t>(disk, 440, 0xA1C71C00);
            put<uint16_t>(disk, 510, 0xAA55);
        }

        // Other data comes first, and then the volume the machine starts from.
        constexpr uint32_t other_start = 2048;
        constexpr uint32_t volume_start = 4096;

        bytes make_record_disk(const bytes& volume)
        {
            bytes disk((volume_start + 100) * sector_bytes + volume.size());
            put_record_entry(disk, 0, 0x83, other_start, volume_start - other_start);
            put_record_entry(disk, 2, 0xEF, volume_start, static_cast<uint32_t>(volume.size() / sector_bytes));
            place(disk, volume_start, volume);
            return disk;
        }

        bytes make_guid_disk(const bytes& volume, const bool damaged)
        {
            constexpr uint32_t entries = 128;
            constexpr uint32_t entry_bytes = 128;
            constexpr uint32_t table_sectors = entries * entry_bytes / sector_bytes;
            bytes disk((volume_start + 100) * sector_bytes + volume.size());
            const auto last = disk.size() / sector_bytes - 1;
            put_record_entry(disk, 0, 0xEE, 1, static_cast<uint32_t>(last));

            bytes list(size_t{entries} * entry_bytes);
            const auto enter = [&](const size_t index, const std::array<uint8_t, 16>& type, const uint64_t first, const uint64_t count) {
                const auto at = index * entry_bytes;
                std::ranges::copy(type, list.begin() + static_cast<ptrdiff_t>(at));
                std::fill_n(list.begin() + static_cast<ptrdiff_t>(at + 16), 16, static_cast<uint8_t>(0x50 + index));
                put<uint64_t>(list, at + 32, first);
                put<uint64_t>(list, at + 40, first + count - 1);
            };
            constexpr std::array<uint8_t, 16> linux_data{0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
                                                         0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4};
            constexpr std::array<uint8_t, 16> efi_system{0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                                                         0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
            enter(0, linux_data, other_start, volume_start - other_start);
            enter(4, efi_system, volume_start, volume.size() / sector_bytes);

            const auto put_header = [&](const uint64_t own, const uint64_t other, const uint64_t at) {
                bytes header(sector_bytes);
                put_text(header, 0, "EFI PART");
                put<uint32_t>(header, 8, 0x00010000);
                put<uint32_t>(header, 12, 92);
                put<uint64_t>(header, 24, own);
                put<uint64_t>(header, 32, other);
                put<uint64_t>(header, 40, 2 + table_sectors);
                put<uint64_t>(header, 48, last - table_sectors - 1);
                std::fill_n(header.begin() + 56, 16, uint8_t{0xD1});
                put<uint64_t>(header, 72, at);
                put<uint32_t>(header, 80, entries);
                put<uint32_t>(header, 84, entry_bytes);
                put<uint32_t>(header, 88, checksum(list, 0, list.size()));
                put<uint32_t>(header, 16, checksum(header, 0, 92));
                place(disk, own, header);
                place(disk, at, list);
            };
            put_header(1, last, 2);
            put_header(last, 1, last - table_sectors);
            place(disk, volume_start, volume);
            if (damaged)
            {
                put_text(disk, sector_bytes, "EFI RUIN");
            }
            return disk;
        }

        bytes make_cd(const bytes& volume, const bool is_drive)
        {
            constexpr size_t block_bytes = 2048;
            constexpr uint32_t catalog = 19;
            bytes disk((volume_start + 100) * sector_bytes + volume.size());
            put_text(disk, 16 * block_bytes,
                     "\x01"
                     "CD001\x01");
            put_text(disk, 17 * block_bytes + 1,
                     "CD001\x01"
                     "EL TORITO SPECIFICATION");
            put<uint32_t>(disk, 17 * block_bytes + 0x47, catalog);
            put_text(disk, 18 * block_bytes,
                     "\xFF"
                     "CD001\x01");

            const auto entry = catalog * block_bytes;
            disk[entry] = 1;
            put<uint16_t>(disk, entry + 28, 0x55AA);
            put<uint16_t>(disk, entry + 30, 0xAA55);
            disk[entry + 32] = 0x88;
            put<uint16_t>(disk, entry + 32 + 6, 4);
            put<uint32_t>(disk, entry + 32 + 8, 20);
            disk[entry + 64] = 0x91;
            disk[entry + 65] = 0xEF;
            put<uint16_t>(disk, entry + 66, 1);
            disk[entry + 96] = 0x88;
            put<uint16_t>(disk, entry + 96 + 6, static_cast<uint16_t>(volume.size() / sector_bytes));
            put<uint32_t>(disk, entry + 96 + 8, volume_start * sector_bytes / block_bytes);
            place(disk, volume_start, volume);
            if (is_drive)
            {
                put_record_entry(disk, 0, 0x17, 64, volume_start - 64);
                put_record_entry(disk, 1, 0xEF, volume_start, static_cast<uint32_t>(volume.size() / sector_bytes));
            }
            return disk;
        }

        bytes make_disk(const table kind, const bytes& volume)
        {
            switch (kind)
            {
            case table::boot_record:
                return make_record_disk(volume);
            case table::guid:
            case table::guid_second_copy:
                return make_guid_disk(volume, kind == table::guid_second_copy);
            case table::catalog:
            case table::catalog_and_boot_record:
                return make_cd(volume, kind == table::catalog_and_boot_record);
            }
            return {};
        }

        uefi_settings settings_for_disk(const std::filesystem::path& disk)
        {
            uefi_settings settings{};
            settings.disk_image = disk;
            settings.instruction_limit = 2'000'000'000;
            return settings;
        }

        std::string failure_of(const std::filesystem::path& disk)
        {
            try
            {
                run_firmware(settings_for_disk(disk));
            }
            catch (const std::exception& e)
            {
                return e.what();
            }
            return {};
        }

        struct started_disk
        {
            table kind{};
            uint32_t bits{};
        };

        class DiskImageTest : public testing::TestWithParam<started_disk>
        {
        };
    }

    TEST_P(DiskImageTest, TheMachineStartsWhatADiskIsStartedBy)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk-image"};
        const auto file = directory.path() / "machine.img";
        const auto [kind, bits] = GetParam();
        for (const auto& [program, answers] : {std::pair{"efi-test-disk.efi", 5U}, std::pair{"efi-test-files.efi", 19U}})
        {
            SCOPED_TRACE(program);
            const auto disk = make_disk(kind, make_volume(bits, read_whole(get_partition() / program)));
            write_file(file, disk);
            EXPECT_TRUE(is_disk_image(file));
            expect_all_passed(run_firmware(settings_for_disk(file)), answers);
            EXPECT_TRUE(read_whole(file) == disk) << "the machine writes to its own copy of the sectors";
        }
    }

    INSTANTIATE_TEST_SUITE_P(Tables, DiskImageTest,
                             testing::Values(started_disk{table::boot_record, 12}, started_disk{table::boot_record, 16},
                                             started_disk{table::guid, 16}, started_disk{table::guid_second_copy, 12},
                                             started_disk{table::catalog, 12}, started_disk{table::catalog_and_boot_record, 16}));

    TEST(DiskImageTest, WhatADiskOfTheFirmwaresOwnHasIsWhatItsTableSays)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        expect_all_passed(run_image("efi-test-disk.efi"), 5);
    }

    TEST(DiskImageTest, ADiskThatStartsNothingIsRefusedWithItsReason)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk-image"};
        const auto file = directory.path() / "machine.img";
        const auto program = read_whole(get_partition() / "efi-test-disk.efi");

        write_file(file, make_record_disk(make_volume(12, program, "OTHER   EFI")));
        EXPECT_TRUE(is_disk_image(file));
        EXPECT_NE(failure_of(file).find("BOOTX64.EFI is not on it"), std::string::npos) << failure_of(file);

        write_file(file, make_record_disk(bytes(sector_bytes * 100)));
        EXPECT_TRUE(is_disk_image(file));
        EXPECT_NE(failure_of(file).find("no FAT file system"), std::string::npos) << failure_of(file);

        write_file(file, make_record_disk(make_volume(12, bytes(5000, 0x5A))));
        EXPECT_NE(failure_of(file).find("not an EFI image"), std::string::npos) << failure_of(file);

        // A volume alone begins like a disk, without a table, and a program not even like that.
        for (const auto& other : {make_volume(12, program), program, bytes(100, 0x20), bytes{}})
        {
            write_file(file, other);
            EXPECT_FALSE(is_disk_image(file)) << other.size();
        }
        EXPECT_FALSE(is_disk_image(directory.path()));
        EXPECT_FALSE(is_disk_image(directory.path() / "nothing.img"));
    }

    TEST(DiskImageTest, AMachineThatStartedFromADiskGoesOnFromItsState)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk-image"};
        const auto file = directory.path() / "machine.img";
        const auto state = directory.path() / "machine.state";
        write_file(file, make_record_disk(make_volume(16, read_whole(get_partition() / "efi-test-files.efi"))));
        auto settings = settings_for_disk(file);
        settings.state_at = {20'000};
        settings.poll_interval = 1;

        std::string whole{};
        uefi_emulator* running{};
        uefi_emulator machine{create_x86_64_emulator(x86_processor::intel), settings,
                              uefi_callbacks{.on_console = [&](const std::string_view text) { whole += text; },
                                             .on_state = [&](uint64_t) { running->save_state(state); }}};
        running = &machine;
        machine.log.disable_output(true);
        machine.start();
        EXPECT_NE(whole.find("ALL PASSED"), std::string::npos) << whole;
        EXPECT_EQ(read_uefi_state_info(state).image, "machine.img");

        std::string rest{};
        uefi_emulator next{create_x86_64_emulator(x86_processor::intel), settings_for_disk(file),
                           uefi_callbacks{.on_console = [&](const std::string_view text) { rest += text; }}};
        next.log.disable_output(true);
        next.load_state(state);
        next.start();
        EXPECT_EQ(next.exit_status(), uefi::status{uefi::success}) << rest;
        EXPECT_FALSE(rest.empty());
        EXPECT_TRUE(whole.ends_with(rest)) << rest;
    }

    TEST(DiskImageTest, AMachineIsGivenSomethingToStart)
    {
        EXPECT_THROW(run_firmware({}), std::runtime_error);
    }
}
