#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(ClockTest, TheClockIsTheOneOfAPcAndTheFirmwares)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // Most of the program is waiting for the seconds of the machine.
        auto settings = settings_for("efi-test-clock.efi");
        settings.instruction_limit = 20'000'000'000;
        expect_all_passed(run_firmware(std::move(settings)), 15);
    }

    TEST(ClockTest, TheBatteryKeepsTheClockAndItsMemoryOverAReset)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-clock.efi");
        settings.load_options = u"keep";

        const auto runs = run_firmware_with_restarts(std::move(settings), 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 1);
    }

    TEST(ClockTest, TheClockBeginsWithTheTimeItIsGiven)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        // 31 December 2027, 23:59:59.75: the time is not the host's, and what is below a second counts.
        auto settings = settings_for("efi-test-clock.efi");
        settings.load_options = u"show";
        settings.clock_start = 1'830'297'599;

        const auto run = run_firmware(std::move(settings));
        EXPECT_NE(run.console.find("20271231235959"), std::string::npos) << run.console;
    }
}
