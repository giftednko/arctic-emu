#include "../firmware_run.hpp"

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

    TEST(DevicesTest, TheRegistersOfPciDevicesAreWhereTheyAreMovedTo)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            auto settings = settings_for("efi-test-moves.efi");
            expect_all_passed(run_firmware(settings, processor), 4);
            settings.network = true;
            expect_all_passed(run_firmware(settings, processor), 5);
        }
    }
}
