#include "../firmware_run.hpp"

#include <gtest/gtest.h>

namespace sogen::test
{
    TEST(LimitsTest, AProgramStaysInItsPartitionHoweverThatIsNamed)
    {
        const std::string program = "efi-test-limits.efi";

        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory directory{"arctic-limits"};
        const auto partition = directory.path() / "outer" / "partition";

        std::filesystem::create_directories(partition / "inner");
        std::filesystem::copy_file(get_partition() / program, partition / program);

        for (const auto& name : {partition, partition / "", partition / "inner" / ".."})
        {
            auto settings = settings_for(program);
            settings.image = partition / program;
            settings.system_partition = name;
            expect_all_passed(run_firmware(std::move(settings)), 2);
        }
    }
}
