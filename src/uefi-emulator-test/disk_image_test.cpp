#include "disk_builder.hpp"
#include "firmware_run.hpp"

#include <gtest/gtest.h>

#include <fstream>
#include <iterator>

// The machine starts from the image of a disk another machine has written.

namespace sogen::test
{
    namespace
    {
        bytes read_whole(const std::filesystem::path& file)
        {
            std::ifstream stream{file, std::ios::binary};
            return {std::istreambuf_iterator{stream}, {}};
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
        write_file(file, make_disk(table::boot_record, make_volume(16, read_whole(get_partition() / "efi-test-files.efi"))));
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
