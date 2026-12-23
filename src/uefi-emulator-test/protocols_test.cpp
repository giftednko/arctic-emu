#include "firmware_run.hpp"

#include <gtest/gtest.h>

#include <algorithm>

namespace sogen::test
{
    TEST(ProtocolsTest, ADriverReachesItsDeviceThroughTheBus)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        expect_all_passed(run_image("efi-test-pci.efi"), 14);
    }

    TEST(ProtocolsTest, TheBusAnswersInMemoryAndItsDevicesSendMessages)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        expect_all_passed(run_image("efi-test-pci-bus.efi"), 8);
    }

    TEST(ProtocolsTest, TheFirmwareKeepsPackagesAndStrings)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        expect_all_passed(run_image("efi-test-hii.efi"), 16);
    }

    TEST(ProtocolsTest, TheFirmwareHasTheLibraryProgramsCountOn)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        expect_all_passed(run_image("efi-test-protocols.efi"), 16);
    }

    TEST(ProtocolsTest, TheFirmwareUnpacksDriversTakesTablesAndProtectsMemory)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }
        const auto run = run_image("efi-test-library.efi");
        expect_all_passed(run, 14);
        const auto of_tables = [](const uefi_observation& seen) { return seen.what == uefi_observation::kind::acpi_table_installed; };
        EXPECT_EQ(std::ranges::count_if(run.observations, of_tables), 4);
    }
}
