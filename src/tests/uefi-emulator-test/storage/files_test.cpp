#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(FilesTest, RequestsToTheDiskAndToFilesTellAnEventOfTheirEnd)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        expect_all_passed(run_image("efi-test-tokens.efi"), 10);
    }

    TEST(FilesTest, TheFilesOfThePartitionAreWrittenAndAreTheDisks)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-files.efi");
        expect_all_passed(run, 19);

        using kind = uefi_observation::kind;

        EXPECT_LT(
            place_of(run, kind::file_changed, "\\made.txt"), place_of(run, kind::file_changed, "\\folder\\Moved.txt")
        );

        EXPECT_LT(place_of(run, kind::file_changed, "deleted \\holder"), run.observations.size());
    }
}
