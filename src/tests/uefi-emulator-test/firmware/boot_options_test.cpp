#include "../firmware_run.hpp"

#include <gtest/gtest.h>

#include <fstream>

namespace sogen::test
{
    TEST(BootOptionsTest, TheVariablesLeadToTheImageAndTheConsoles)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-boot.efi"), 6);
    }

    TEST(BootOptionsTest, AnOptionAProgramLeavesIsTheOneOfTheNextStart)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-boot-options"};
        auto settings = settings_for("efi-test-boot.efi");

        settings.variable_file = directory.path() / "machine.variables";

        auto first = settings;
        first.load_options = u"leave";
        expect_all_passed(run_firmware(std::move(first)), 7);
        expect_all_passed(run_firmware(std::move(settings)), 3);
    }

    namespace
    {
        constexpr std::string_view boot_manager = "efi-test-boot-manager.efi";

        // The program writes to the partition it is started from.
        uefi_settings settings_in(const temporary_directory& directory, const std::string_view image)
        {
            auto settings = settings_for(image);
            settings.system_partition = directory.path();
            settings.image = directory.path() / image;

            std::filesystem::copy_file(
                get_partition() / image, settings.image, std::filesystem::copy_options::overwrite_existing
            );

            return settings;
        }
    }

    TEST(BootOptionsTest, DriversAndWhatPreparesTheSystemComeBeforeTheBootOption)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-boot-manager"};
        auto settings = settings_in(directory, boot_manager);

        settings.load_options = u"-boots";

        const auto runs = run_firmware_with_restarts(std::move(settings), 3);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());
        EXPECT_EQ(count_of(runs[0].console, "PASS: "), 1U) << describe(runs[0]);

        expect_all_passed(runs[1], 5);
        EXPECT_EQ(count_of(runs[0].console, "FAIL: "), 0U) << describe(runs[0]);
    }

    TEST(BootOptionsTest, TheSystemOfTheDriveIsTheRecovery)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // The answers of the driver, of what prepares the system, of the option that fails, and of the recovery.
        for (const auto& [way, answers, text] : {
                 std::tuple{u"-recovers", size_t{4}, "behind the last option that fails"},
                 std::tuple{u"-indicates", size_t{3}, "where it is asked for, once"},
             })
        {
            const temporary_directory directory{"arctic-boot-manager"};
            auto settings = settings_in(directory, boot_manager);

            settings.load_options = way;

            const auto runs = run_firmware_with_restarts(settings, 3);
            ASSERT_EQ(runs.size(), 2U) << describe(runs.back());
            EXPECT_EQ(count_of(runs[0].console, "PASS: "), 4U) << describe(runs[0]);
            EXPECT_EQ(count_of(runs[0].console, "FAIL: "), 0U) << describe(runs[0]);

            expect_all_passed(runs[1], answers);
            EXPECT_NE(runs[1].console.find(text), std::string::npos) << describe(runs[1]);
        }
    }

    TEST(BootOptionsTest, TheRunEndsWithTheLastOptionWhereEachOneFails)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-boot-manager"};
        auto settings = settings_in(directory, boot_manager);

        settings.load_options = u"-fails";

        const auto failing = run_firmware_with_restarts(settings, 3);
        ASSERT_EQ(failing.size(), 2U) << describe(failing.back());

        constexpr uefi::status load_error = uefi::error_bit | 1;

        EXPECT_EQ(failing[1].status, load_error) << describe(failing[1]);
        EXPECT_EQ(count_of(failing[1].console, "PASS: "), 3U) << describe(failing[1]);

        settings.load_options = u"-nothing";

        const auto without = run_firmware_with_restarts(settings, 3);
        ASSERT_EQ(without.size(), 2U) << describe(without.back());
        EXPECT_FALSE(without[1].status.has_value()) << describe(without[1]);
        EXPECT_NE(without[1].stop_reason.find("No boot option"), std::string::npos) << describe(without[1]);
    }

    TEST(BootOptionsTest, TheImageAMachineIsGivenIsStartedBehindTheDrivers)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-boot-manager"};
        const temporary_directory kept{"arctic-boot-manager-kept"};
        auto settings = settings_in(directory, boot_manager);

        settings.variable_file = kept.path() / "machine.variables";

        const auto first = run_firmware_and_keep_all(settings);
        expect_all_passed(first, 1);

        settings.disk_image = kept.path() / "machine.disk";

        std::ofstream{settings.disk_image, std::ios::binary}.write(
            reinterpret_cast<const char*>(first.disk.data()), static_cast<std::streamsize>(first.disk.size())
        );

        settings.load_options = u"given";
        expect_all_passed(run_firmware(std::move(settings)), 4);
    }

    TEST(BootOptionsTest, AMachineThatIsResetStartsAgainFromWhatIsLeft)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-restart"};

        for (const auto keeps_file : {false, true})
        {
            auto settings = settings_in(directory, "efi-test-boot.efi");
            settings.load_options = u"reset";

            if (keeps_file)
            {
                settings.variable_file = directory.path().parent_path() / "arctic-restart.variables";
                std::filesystem::remove(settings.variable_file);
            }

            const auto runs = run_firmware_with_restarts(settings, 5);
            ASSERT_EQ(runs.size(), 3U) << describe(runs.back());
            EXPECT_EQ(count_of(runs[0].console, "PASS"), 1U) << describe(runs[0]);
            EXPECT_EQ(count_of(runs[1].console, "PASS"), 4U) << describe(runs[1]);
            EXPECT_EQ(count_of(runs[0].console + runs[1].console, "FAIL"), 0U) << runs[0].console << runs[1].console;

            expect_all_passed(runs[2], 6);

            if (keeps_file)
            {
                std::filesystem::remove(settings.variable_file);
            }
        }
    }
}
