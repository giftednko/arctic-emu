#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    // Hypervisors for an AMD processor that hold its virtualization to the manual. An Intel processor has none of it,
    // and is asked for that.
    TEST(SvmTest, AHypervisorFindsWhatTheManualSays)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        struct program
        {
            std::string_view name{};
            size_t answers{};
        };

        for (const auto& program : {
                 program{.name = "efi-test-svm.efi", .answers = 24},
                 program{.name = "efi-test-svm-events.efi", .answers = 30},
                 program{.name = "efi-test-svm-memory.efi", .answers = 15},
                 program{.name = "efi-test-svm-avic.efi", .answers = 12},
             })
        {
            SCOPED_TRACE(program.name);
            expect_all_passed(run_image(program.name, false, {}, x86_processor::amd), program.answers);
            expect_all_passed(run_image(program.name), 1);
        }
    }
}
