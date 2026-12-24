#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(ImagesTest, AnImageThatIsOverLeavesNothingButItsStatus)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-images.efi");
        expect_all_passed(run, 13);

        // The images that are gone from the machine are still told of, in the order they were loaded in.
        ASSERT_EQ(run.images.size(), 12U);
        EXPECT_EQ(run.images[1].exit_status, uefi::status{0x51});
        EXPECT_EQ(run.images[2].exit_status, uefi::status{0x51});
        EXPECT_EQ(run.images[3].exit_status, uefi::status{0x52});
        EXPECT_EQ(run.images[4].exit_status, uefi::status{0x53});
        EXPECT_FALSE(run.images[5].started);
    }
}
