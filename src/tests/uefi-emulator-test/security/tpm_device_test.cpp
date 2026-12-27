#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    namespace
    {
        uefi_settings settings_with_tpm(std::u16string options = {})
        {
            auto settings = settings_for("efi-test-tpm.efi");
            settings.tpm = true;
            settings.load_options = std::move(options);

            return settings;
        }
    }

    TEST(TpmDeviceTest, AMachineHasNoTpmUnlessItIsAskedFor)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-tpm.efi"), 1);
    }

    TEST(TpmDeviceTest, TheFifoIsTheOneOfTheProfile)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings_with_tpm(), processor), 20);
        }
    }

    TEST(TpmDeviceTest, TheBufferIsThereAfterAReset)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto runs = run_firmware_with_restarts(settings_with_tpm(u"crb"), 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 11);
    }

    TEST(TpmDeviceTest, AResetLeavesTheTpmItsMemory)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto runs = run_firmware_with_restarts(settings_with_tpm(u"keep"), 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 1);
    }
}
