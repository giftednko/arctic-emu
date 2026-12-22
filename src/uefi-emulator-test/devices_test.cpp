#include "firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(DevicesTest, TheMachinesDevicesAnswerAsTheirDataSheetsSay)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        expect_all_passed(run_image("efi-test-devices.efi"), 7);
    }
}
