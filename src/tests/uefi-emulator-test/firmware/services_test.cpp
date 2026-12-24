#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(ServicesTest, TheBootServicesAreWhatADriverCountsOn)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-services.efi", false, {}, processor), 24);
        }
    }

    TEST(ServicesTest, TheServicesAreRightInTheCasesFewProgramsMeet)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-corners.efi");
        expect_all_passed(run, 16);

        // It writes to the console after the exit, which a PC would not have anymore.
        EXPECT_LT(
            place_of(run, uefi_observation::kind::boot_service_called_late, "ConOut.OutputString"),
            run.observations.size()
        ) << describe(run);
    }

    TEST(ServicesTest, AProgramCanNameMoreMemoryThanThereIs)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto& [service, option] :
             {std::pair{"SetMem", u"1."}, std::pair{"CopyMem", u"2."}, std::pair{"CalculateCrc32", u"3."}})
        {
            const auto run = run_image("efi-test-corners.efi", false, {}, x86_processor::intel, {}, option);

            const auto expected = "BootServices." + std::string{service}
                + " was called with an address that no page is mapped at";

            EXPECT_NE(run.stop_reason.find(expected), std::string::npos) << describe(run);
        }
    }

    TEST(ServicesTest, WhatAProgramAsksWithoutAnEndHasOne)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-excess.efi");
        settings.memory_size = 0x4000000;
        expect_all_passed(run_firmware(std::move(settings)), 7);
    }

    TEST(ServicesTest, AServiceHasTheStatusesOfTheSpecification)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-statuses.efi");
        expect_all_passed(run, 23);

        // What was appended to it was nothing, and it was not there before.
        EXPECT_EQ(place_of(run, uefi_observation::kind::variable_written, "Missing"), run.observations.size())
            << describe(run);
    }

    TEST(ServicesTest, AServiceIsThereForCallersOfEveryKind)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-callers.efi", false, {}, x86_processor::intel), 14);

        // The guest of a hypervisor is one of SVM's; the one of VMX is in efi-test-vmx-memory.efi.
        expect_all_passed(run_image("efi-test-callers.efi", false, {}, x86_processor::amd), 15);
    }

    TEST(ServicesTest, TimersInterruptWhateverTheProgramDoes)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-timer.efi", false, {}, processor), 21);
        }

        const auto still = run_image("efi-test-timer.efi", false, {}, x86_processor::intel, {}, u"still");
        EXPECT_FALSE(still.status.has_value()) << describe(still);
        EXPECT_NE(still.stop_reason.find("no device will wake it"), std::string::npos) << describe(still);
    }

    TEST(ServicesTest, TheTablesOfTheFirmwareFollowWhatTheProgramDoes)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-tables.efi"), 8);
    }

    TEST(ServicesTest, TheFirmwareDescribesTheMachineAsItIs)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings_for("efi-test-smbios.efi"), processor), 9);
        }
    }

    TEST(ServicesTest, WhoAskedToHearOfAResetHearsOfItFirst)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-reset-notification.efi"), 5);

        for (const auto& [way, reason, answers] :
             {std::tuple{u"reset", "cold reset", 7U}, std::tuple{u"nested", "warm reset", 6U}})
        {
            auto settings = settings_for("efi-test-reset-notification.efi");
            settings.load_options = way;

            const auto run = run_firmware(std::move(settings));
            EXPECT_NE(run.stop_reason.find(reason), std::string::npos) << describe(run);
            EXPECT_EQ(count_of(run.console, "FAIL"), 0U) << run.console;
            EXPECT_EQ(count_of(run.console, "PASS: "), answers) << run.console;
        }
    }

    TEST(ServicesTest, ThePlatformsTablesNameOneProcessor)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-platform.efi"), 4);
    }

    TEST(ServicesTest, OnlyCapsulesForTheSystemAreTaken)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-capsule.efi"), 4);
    }

    TEST(ServicesTest, CapsulesArePassedOnOverAWarmResetAndNoOther)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto& [way, reason, passed] : {
                 std::tuple{u"warm", "warm reset", 4U},
                 std::tuple{u"initiates", "a capsule that resets", 3U},
                 std::tuple{u"cold", "cold reset", 3U},
             })
        {
            auto settings = settings_for("efi-test-capsule.efi");
            settings.load_options = way;

            const auto runs = run_firmware_with_restarts(std::move(settings), 3);
            ASSERT_EQ(runs.size(), 3U) << describe(runs.back());
            EXPECT_NE(runs[0].stop_reason.find(reason), std::string::npos) << describe(runs[0]);

            size_t answers{};

            for (const auto& run : runs)
            {
                EXPECT_EQ(count_of(run.console, "FAIL"), 0U) << run.console;

                answers += count_of(run.console, "PASS: ");
            }

            EXPECT_EQ(answers, passed) << describe(runs.back());
        }
    }

    TEST(ServicesTest, AResetSaysWhatTheProgramSaidOfIt)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-corners.efi", false, {}, x86_processor::intel, {}, u"reset");
        EXPECT_FALSE(run.status.has_value()) << describe(run);
        EXPECT_EQ(count_of(run.console, "told of the reset"), 1U) << describe(run);

        for (const auto* part : {"warm reset", "0x8000000000000015", "it has seen enough"})
        {
            EXPECT_NE(run.stop_reason.find(part), std::string::npos) << part << " in " << run.stop_reason;
        }
    }

    TEST(ServicesTest, AWatchdogResetsAMachineThatNobodyStopsItOn)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto slow = run_image("efi-test-corners.efi", false, {}, x86_processor::intel, {}, u"slow");
        EXPECT_NE(slow.stop_reason.find("watchdog"), std::string::npos) << describe(slow);
        EXPECT_NE(slow.stop_reason.find("0x12345, the disk does not answer"), std::string::npos) << describe(slow);
        EXPECT_EQ(count_of(slow.console, "."), 6U) << describe(slow);

        // A boot option has five minutes.
        const auto asleep = run_image("efi-test-corners.efi", false, {}, x86_processor::intel, {}, u"asleep");
        EXPECT_NE(asleep.stop_reason.find("watchdog"), std::string::npos) << describe(asleep);
        EXPECT_EQ(count_of(asleep.console, "."), 299U) << describe(asleep);
    }
}
