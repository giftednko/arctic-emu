#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(InterruptsTest, InterruptsComeWhenAndAsTheManualsSay)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-interrupts.efi", false, {}, processor), 17);
        }
    }

    TEST(InterruptsTest, AProcessorThatSendsItselfAnInitStartsAgain)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-interrupts.efi");
        settings.load_options = u"init";

        const auto runs = run_firmware_with_restarts(std::move(settings), 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());
        EXPECT_NE(runs[0].stop_reason.find("INIT"), std::string::npos) << describe(runs[0]);
        EXPECT_EQ(count_of(runs[0].console, "FAIL"), 0U) << runs[0].console;
    }
}
