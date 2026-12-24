#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    namespace
    {
        constexpr auto power_checks = 4;

        uefi_settings settings_to_end(const std::u16string_view way)
        {
            auto settings = settings_for("efi-test-power.efi");
            settings.load_options = way;

            return settings;
        }
    }

    TEST(PowerTest, TheTimersEventComesAsTheInterruptTheTablesName)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-power.efi", false, {}, processor), power_checks);
        }
    }

    TEST(PowerTest, AMachineThatIsSwitchedOffOrPutToSleepIsAtItsEnd)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto& [way, end] : {
                 std::pair{u"off", "switched the machine off"},
                 std::pair{u"down", "asked for a shutdown of the machine"},
                 std::pair{u"z", "put the machine to sleep, with the type 6"},
             })
        {
            const auto runs = run_firmware_with_restarts(settings_to_end(way), 1);
            ASSERT_EQ(runs.size(), 1U) << describe(runs.back());
            EXPECT_NE(runs[0].stop_reason.find(end), std::string::npos) << describe(runs[0]);
            EXPECT_EQ(count_of(runs[0].console, "FAIL"), 0U) << runs[0].console;
        }
    }

    TEST(PowerTest, ThePowerButtonWakesAHaltedMachine)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_to_end(u"button");
        settings.input = {parse_uefi_input("5000000 power")};

        const auto run = run_firmware(std::move(settings));
        EXPECT_EQ(count_of(run.console, "PASS"), 1U) << describe(run);
        EXPECT_EQ(count_of(run.console, "FAIL"), 0U) << run.console;
        EXPECT_NE(run.stop_reason.find("switched the machine off"), std::string::npos) << describe(run);
    }

    TEST(PowerTest, EveryWayToResetStartsTheMachineAgain)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto& [way, reason] : {
                 std::pair{u"soft", "a soft reset"},
                 std::pair{u"hard", "a hard reset"},
                 std::pair{u"keyboard", "keyboard controller"},
                 std::pair{u"line", "keyboard controller"},
             })
        {
            const auto runs = run_firmware_with_restarts(settings_to_end(way), 1);
            ASSERT_EQ(runs.size(), 2U) << describe(runs.back());
            EXPECT_NE(runs[0].stop_reason.find(reason), std::string::npos) << describe(runs[0]);
            EXPECT_EQ(count_of(runs[0].console, "FAIL"), 0U) << runs[0].console;
        }
    }
}
