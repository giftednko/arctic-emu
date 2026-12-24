#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    namespace
    {
        // A program of checks about VMX, which has nothing to ask on the other make of processor.
        void expect_vmx_checks(const std::string_view image, const size_t answers)
        {
            if (!has_samples())
            {
                GTEST_SKIP() << "The EFI samples are not built";
            }

            expect_all_passed(run_image(image, false, {}, x86_processor::intel), answers);
            expect_all_passed(run_image(image, false, {}, x86_processor::amd), 0);
        }
    }

    TEST(VmxTest, AnEntryChecksWhatTheManualNames)
    {
        expect_vmx_checks("efi-test-vmx-entry.efi", 15);
    }

    TEST(VmxTest, AnExitSaysWhatTheManualNames)
    {
        expect_vmx_checks("efi-test-vmx-exits.efi", 22);
    }

    TEST(VmxTest, AGuestThatWaitsIsWokenByWhatTheManualNames)
    {
        expect_vmx_checks("efi-test-vmx-waiting.efi", 16);
    }

    TEST(VmxTest, AGuestsMemoryIsWhatItsHostAllows)
    {
        expect_vmx_checks("efi-test-vmx-memory.efi", 20);
    }

    TEST(VmxTest, TheInstructionsOfAHostRefuseWhatTheManualNames)
    {
        expect_vmx_checks("efi-test-vmx-instructions.efi", 21);
    }

    TEST(VmxTest, AGuestRunsInEveryModeOfTheProcessor)
    {
        expect_vmx_checks("efi-test-vmx-modes.efi", 12);
    }
}
