#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(ProcessorTest, TheProcessorIsAProcessorWhereASystemLeansOnIt)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-processor.efi", false, {}, processor), 6);
        }
    }

    TEST(ProcessorTest, TheInstructionsCpuidNamesDoWhatTheManualSays)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-instructions.efi", false, {}, x86_processor::intel), 16);
        expect_all_passed(run_image("efi-test-instructions.efi", false, {}, x86_processor::amd), 13);
    }

    TEST(ProcessorTest, CodeThatIsWrittenOverRunsAsItIsThen)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_image("efi-test-own-code.efi", false, {}, processor), 2);
        }
    }
}
