#include "firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(LimitsTest, AProgramStaysInItsPartitionHoweverThatIsNamed)
    {
        const auto artifacts = get_artifacts_directory();
        const std::string program = "efi-test-limits.efi";
        if (!std::filesystem::exists(artifacts / program))
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto partition = std::filesystem::temp_directory_path() / "arctic-limits-test" / "outer" / "partition";
        std::filesystem::create_directories(partition / "inner");
        std::filesystem::copy_file(artifacts / program, partition / program, std::filesystem::copy_options::overwrite_existing);

        for (const auto& name : {partition, partition / "", partition / "inner" / ".."})
        {
            auto settings = settings_for(program);
            settings.image = partition / program;
            settings.system_partition = name;
            expect_all_passed(run_firmware(std::move(settings)), 2);
        }
        std::filesystem::remove_all(partition.parent_path().parent_path());
    }
}
