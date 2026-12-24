#include "disk_builder.hpp"
#include "../firmware_run.hpp"

#include <gtest/gtest.h>

#include <fstream>
#include <iterator>

// The machine starts from the image of a disk another machine has written.

namespace sogen::test
{
    namespace
    {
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

        for (const auto& [program, answers] :
             {std::pair{"efi-test-disk.efi", 5U}, std::pair{"efi-test-files.efi", 19U}})
        {
            SCOPED_TRACE(program);

            const auto disk = make_disk(kind, make_volume(bits, read_whole(get_partition() / program)));
            write_file(file, disk);

            EXPECT_TRUE(is_disk_image(file));

            expect_all_passed(run_firmware(settings_for_disk(file)), answers);
            EXPECT_TRUE(read_whole(file) == disk) << "the machine writes to its own copy of the sectors";
        }
    }

    INSTANTIATE_TEST_SUITE_P(
        Tables,
        DiskImageTest,
        testing::Values(
            started_disk{table::boot_record, 12},
            started_disk{table::boot_record, 16},
            started_disk{table::guid, 16},
            started_disk{table::guid_second_copy, 12},
            started_disk{table::catalog, 12},
            started_disk{table::catalog_and_boot_record, 16}
        )
    );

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

        write_file(file, make_disk(table::boot_record, make_volume(12, program, "OTHER   EFI")));
        EXPECT_TRUE(is_disk_image(file));
        EXPECT_NE(failure_of(file).find("BOOTX64.EFI is not on it"), std::string::npos) << failure_of(file);

        write_file(file, make_disk(table::boot_record, bytes(51200)));
        EXPECT_TRUE(is_disk_image(file));
        EXPECT_NE(failure_of(file).find("no FAT file system"), std::string::npos) << failure_of(file);

        write_file(file, make_disk(table::boot_record, make_volume(12, bytes(5000, 0x5A))));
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

        write_file(
            file, make_disk(table::boot_record, make_volume(16, read_whole(get_partition() / "efi-test-files.efi")))
        );

        auto settings = settings_for_disk(file);
        settings.state_at = {20'000};
        settings.poll_interval = 1;

        std::string whole{};
        uefi_emulator* running{};

        uefi_emulator machine{
            create_x86_64_emulator(x86_processor::intel),
            settings,
            uefi_callbacks{
                .on_console = [&](const std::string_view text) { whole += text; },
                .on_state = [&](uint64_t) { running->save_state(state); },
            },
        };

        running = &machine;
        machine.log.disable_output(true);
        machine.start();

        EXPECT_NE(whole.find("ALL PASSED"), std::string::npos) << whole;
        EXPECT_EQ(read_uefi_state_info(state).image, "machine.img");

        std::string rest{};

        uefi_emulator next{
            create_x86_64_emulator(x86_processor::intel),
            settings_for_disk(file),
            uefi_callbacks{.on_console = [&](const std::string_view text) { rest += text; }},
        };

        next.log.disable_output(true);
        next.load_state(state);
        next.start();

        EXPECT_EQ(next.exit_status(), uefi::status{uefi::success}) << rest;
        EXPECT_FALSE(rest.empty());
        EXPECT_TRUE(whole.ends_with(rest)) << rest;
    }

    TEST(DiskImageTest, AMachineHasFurtherDisksAndACdBesideItsOwn)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk-image"};
        auto settings = settings_for("efi-test-drives.efi");

        settings.drives = make_drives(directory.path(), read_whole(get_partition() / "efi-test-disk.efi"));

        const auto run = run_firmware_and_keep_all(settings);
        expect_all_passed(run, 9);

        ASSERT_EQ(run.more_disks.size(), 3U);

        bytes expected(size_t{8} * 1024 * 1024);
        std::fill_n(expected.begin() + 5 * 512, 512, uint8_t{0xC5});
        std::fill_n(expected.begin() + 6 * 512, 512, uint8_t{0xC6});

        EXPECT_EQ(run.more_disks[1].size(), expected.size());
        EXPECT_TRUE(std::ranges::equal(std::as_bytes(std::span{expected}), run.more_disks[1]));

        for (const auto& [place, name] : {std::pair{size_t{0}, "other.img"}, std::pair{size_t{2}, "other.iso"}})
        {
            const auto file = read_whole(directory.path() / name);
            EXPECT_TRUE(std::ranges::equal(std::as_bytes(std::span{file}), run.more_disks[place])) << name;
        }
    }

    TEST(DiskImageTest, AMachineStartsFromTheCdInItsDrive)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk-image"};
        const auto file = directory.path() / "machine.iso";

        // In a CD drive the boot record that makes the same file a drive is not looked at.
        for (const auto kind : {table::catalog, table::catalog_and_boot_record})
        {
            write_file(file, make_disk(kind, make_volume(12, read_whole(get_partition() / "efi-test-files.efi"))));

            auto settings = settings_for_disk(file);
            settings.disk_is_cd = true;
            settings.drives = {{.megabytes = 1}};
            expect_all_passed(run_firmware(settings), 2);
        }

        write_file(
            file, make_disk(table::boot_record, make_volume(12, read_whole(get_partition() / "efi-test-files.efi")))
        );

        auto settings = settings_for_disk(file);
        settings.disk_is_cd = true;

        EXPECT_THROW(run_firmware(settings), std::runtime_error);

        settings.disk_is_cd = false;
        settings.drives.assign(6, {.megabytes = 1});

        EXPECT_THROW(run_firmware(settings), std::runtime_error);
    }

    // The program is on a further disk as well. It copies that one onto the empty one, starts the machine again from
    // the copy, and once more when the copy has no partitions any longer.
    TEST(DiskImageTest, AMachineStartsFromAFurtherDiskThatAProgramFilled)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-disk-image"};
        auto settings = settings_for("efi-test-install.efi");

        settings.drives = make_drives(directory.path(), read_whole(settings.image));
        settings.drives.pop_back();

        const auto runs = run_firmware_with_restarts(std::move(settings), 3);
        ASSERT_EQ(runs.size(), 3U) << describe(runs.back());
        EXPECT_EQ(count_of(runs[0].console, "PASS: "), 5U) << describe(runs[0]);
        EXPECT_EQ(count_of(runs[1].console, "PASS: "), 3U) << describe(runs[1]);

        expect_all_passed(runs[2], 3);
    }

    TEST(DiskImageTest, AMachineIsGivenSomethingToStart)
    {
        EXPECT_THROW(run_firmware({}), std::runtime_error);
    }
}
