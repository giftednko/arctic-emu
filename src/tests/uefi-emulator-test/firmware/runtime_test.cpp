#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(RuntimeTest, ASystemCallsTheRuntimeServicesWhereItHasThem)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-runtime.efi", false, {}, processor), 10);
        }
    }

    TEST(RuntimeTest, ADriverOfTheRuntimeGoesWithTheServices)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-runtime-driver.efi"), 5);
    }
}
