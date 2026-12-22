#include "firmware_run.hpp"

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
        expect_all_passed(run, 15);
        // It writes to the console after the exit, which a PC would not have anymore.
        EXPECT_LT(place_of(run, uefi_observation::kind::boot_service_called_late, "ConOut.OutputString"), run.observations.size())
            << describe(run);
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
