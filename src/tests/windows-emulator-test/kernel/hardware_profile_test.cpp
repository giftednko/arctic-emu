#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include <hardware/cpu_profile.hpp>
#include <hardware/hardware_profile.hpp>

namespace sogen::test
{
    namespace
    {
        constexpr uint32_t provider_acpi = 0x41435049;
        constexpr uint32_t provider_smbios = 0x52534D42;
        constexpr uint32_t provider_firmware = 0x4649524D;
        constexpr uint32_t action_enumerate = 0;
        constexpr uint32_t action_get = 1;
        constexpr uint64_t memory = 48ULL * 1024 * 1024 * 1024 - 250ULL * 1024 * 1024;

        constexpr uint32_t table_id(const char a, const char b, const char c, const char d)
        {
            return static_cast<uint32_t>(static_cast<uint8_t>(a))
                | (static_cast<uint32_t>(static_cast<uint8_t>(b)) << 8)
                | (static_cast<uint32_t>(static_cast<uint8_t>(c)) << 16)
                | (static_cast<uint32_t>(static_cast<uint8_t>(d)) << 24);
        }

        struct smbios_structure
        {
            uint8_t type{};
            std::vector<uint8_t> data{};
            std::vector<std::string> strings{};
        };

        // The structures of a RawSMBIOSData block. Nothing if it is not well formed.
        std::optional<std::vector<smbios_structure>> parse_smbios(const std::vector<uint8_t>& raw)
        {
            std::vector<smbios_structure> structures{};
            uint32_t length{};

            if (raw.size() < 8)
            {
                return std::nullopt;
            }

            memcpy(&length, raw.data() + 4, sizeof(length));

            if (length != raw.size() - 8)
            {
                return std::nullopt;
            }

            size_t offset = 8;

            while (offset + 4 <= raw.size())
            {
                const auto size = raw[offset + 1];

                if (size < 4 || offset + size + 2 > raw.size())
                {
                    return std::nullopt;
                }

                smbios_structure structure{.type = raw[offset]};

                structure.data.assign(
                    raw.begin() + static_cast<ptrdiff_t>(offset), raw.begin() + static_cast<ptrdiff_t>(offset + size)
                );

                auto cursor = offset + size;

                while (cursor < raw.size() && raw[cursor])
                {
                    const auto end = std::find(raw.begin() + static_cast<ptrdiff_t>(cursor), raw.end(), uint8_t{0});

                    if (end == raw.end())
                    {
                        return std::nullopt;
                    }

                    structure.strings.emplace_back(raw.begin() + static_cast<ptrdiff_t>(cursor), end);
                    cursor = static_cast<size_t>(end - raw.begin()) + 1;
                }

                offset = structure.strings.empty() ? cursor + 2 : cursor + 1;

                const auto last = structure.type == 127;

                structures.push_back(std::move(structure));

                if (last)
                {
                    return offset == raw.size() ? std::optional{std::move(structures)} : std::nullopt;
                }
            }

            return std::nullopt;
        }

        bool sums_to_zero(const std::vector<uint8_t>& table)
        {
            uint8_t sum = 0;

            for (const auto byte : table)
            {
                sum = static_cast<uint8_t>(sum + byte);
            }

            return sum == 0;
        }
    }

    TEST(HardwareProfileTest, TheSeedMakesTheMachine)
    {
        const auto first = hardware_profile::make_identity(1);
        const auto again = hardware_profile::make_identity(1);
        const auto other = hardware_profile::make_identity(2);

        EXPECT_EQ(first.system_uuid, again.system_uuid);
        EXPECT_EQ(first.disk_serial, again.disk_serial);
        EXPECT_EQ(first.network_address, again.network_address);
        EXPECT_EQ(first.volume_serial, again.volume_serial);

        EXPECT_NE(first.system_uuid, other.system_uuid);
        EXPECT_NE(first.board_serial, other.board_serial);
        EXPECT_NE(first.disk_serial, other.disk_serial);
        EXPECT_NE(first.network_address, other.network_address);
        EXPECT_NE(first.volume_serial, other.volume_serial);

        // The adapter is one of the board maker's, and the machine is on the router's network.
        EXPECT_EQ(first.network_address[0], 0x04);
        EXPECT_EQ(first.network_address[1], 0xD4);
        EXPECT_EQ(first.network_address[2], 0xC4);
        EXPECT_EQ(first.local_address[0], hardware_profile::gateway_address[0]);
        EXPECT_NE(first.local_address, hardware_profile::gateway_address);
        EXPECT_NE(first.volume_serial, 0U);
        EXPECT_EQ(static_cast<uint32_t>(hardware_profile::volume_long_serial(first, 'c')), first.volume_serial);
        EXPECT_NE(hardware_profile::volume_serial(first, 'd'), first.volume_serial);
    }

    TEST(HardwareProfileTest, SmbiosDescribesTheProcessorAndTheMemory)
    {
        const auto identity = hardware_profile::make_identity(1);

        const auto reply = hardware_profile::query_firmware(
            identity, {.provider = provider_smbios, .action = action_get, .table_id = 0}, 4, memory
        );

        ASSERT_EQ(reply.status, STATUS_SUCCESS);

        const auto structures = parse_smbios(reply.data);
        ASSERT_TRUE(structures.has_value());

        uint64_t installed{};
        bool has_processor = false;
        bool has_board = false;

        for (const auto& structure : *structures)
        {
            if (structure.type == 4)
            {
                // The processor's identifier is the signature of CPUID leaf 1, and its version is the name CPUID
                // spells.
                uint32_t signature{};
                memcpy(&signature, structure.data.data() + 8, sizeof(signature));

                EXPECT_EQ(signature, cpu_profile::cpuid({.leaf = 1, .processor_count = 4}).eax);
                ASSERT_GE(structure.strings.size(), structure.data[0x10]);
                EXPECT_EQ(structure.strings[structure.data[0x10] - 1], hardware_profile::processor_brand(4));
                EXPECT_EQ(structure.data[0x25], 4);

                has_processor = true;
            }
            else if (structure.type == 2)
            {
                EXPECT_EQ(structure.strings[structure.data[5] - 1], hardware_profile::strings().board_product);
                EXPECT_EQ(structure.strings[structure.data[7] - 1], identity.board_serial);

                has_board = true;
            }
            else if (structure.type == 17)
            {
                uint16_t size{};
                memcpy(&size, structure.data.data() + 0x0C, sizeof(size));
                installed += size;
            }
        }

        EXPECT_TRUE(has_processor);
        EXPECT_TRUE(has_board);

        // The modules hold what the system has, and not much more.
        EXPECT_GE(installed * 1024 * 1024, memory);
        EXPECT_LE(installed * 1024 * 1024, memory + 8ULL * 1024 * 1024 * 1024);

        // One table, whatever is asked for, and the list says so.
        const auto list = hardware_profile::query_firmware(
            identity, {.provider = provider_smbios, .action = action_enumerate, .table_id = 0}, 4, memory
        );

        EXPECT_EQ(list.status, STATUS_SUCCESS);
        EXPECT_EQ(list.data, std::vector<uint8_t>(4));
    }

    TEST(HardwareProfileTest, AcpiTablesAreSound)
    {
        const auto identity = hardware_profile::make_identity(1);

        const auto list = hardware_profile::query_firmware(
            identity, {.provider = provider_acpi, .action = action_enumerate, .table_id = 0}, 4, memory
        );

        ASSERT_EQ(list.status, STATUS_SUCCESS);
        ASSERT_EQ(list.data.size() % 4, 0U);
        ASSERT_GE(list.data.size(), 16U);

        for (size_t i = 0; i < list.data.size(); i += 4)
        {
            uint32_t id{};
            memcpy(&id, list.data.data() + i, sizeof(id));

            const auto table = hardware_profile::query_firmware(
                identity, {.provider = provider_acpi, .action = action_get, .table_id = id}, 4, memory
            );

            ASSERT_EQ(table.status, STATUS_SUCCESS);
            ASSERT_GE(table.data.size(), 36U);

            uint32_t length{};
            memcpy(&length, table.data.data() + 4, sizeof(length));

            EXPECT_EQ(length, table.data.size());
            EXPECT_EQ(memcmp(table.data.data(), &id, sizeof(id)), 0);
            EXPECT_TRUE(sums_to_zero(table.data));
        }

        // The tables the list leaves out are there all the same; a virtual machine's table is not.
        for (const auto id : {table_id('D', 'S', 'D', 'T'), table_id('X', 'S', 'D', 'T')})
        {
            const auto table = hardware_profile::query_firmware(
                identity, {.provider = provider_acpi, .action = action_get, .table_id = id}, 4, memory
            );

            EXPECT_EQ(table.status, STATUS_SUCCESS);
            EXPECT_TRUE(sums_to_zero(table.data));
        }

        EXPECT_EQ(
            hardware_profile::query_firmware(
                identity,
                {.provider = provider_acpi, .action = action_get, .table_id = table_id('W', 'A', 'E', 'T')},
                4,
                memory
            )
                .status,
            STATUS_NOT_FOUND
        );

        // One local APIC per logical processor, each with the APIC id CPUID gives the processor.
        const auto madt = hardware_profile::acpi_table("APIC", 4);
        std::vector<uint8_t> apic_ids{};

        for (size_t offset = 44; offset + 2 <= madt.size() && madt[offset + 1] >= 2; offset += madt[offset + 1])
        {
            if (madt[offset] == 0)
            {
                EXPECT_EQ(madt[offset + 4] & 1, 1);

                apic_ids.push_back(madt[offset + 3]);
            }
        }

        std::ranges::sort(apic_ids);

        std::vector<uint8_t> expected{};

        for (uint32_t i = 0; i < 4; ++i)
        {
            expected.push_back(static_cast<uint8_t>(cpu_profile::apic_id(i, 4)));
        }

        std::ranges::sort(expected);
        EXPECT_EQ(apic_ids, expected);
    }

    TEST(HardwareProfileTest, FirmwareRequestsFailAsOnWindows)
    {
        const auto identity = hardware_profile::make_identity(1);
        constexpr auto status_not_implemented = static_cast<NTSTATUS>(0xC0000002);

        // A firmware without a compatibility module has no 'FIRM' provider, and nobody has an 'XXXX' one.
        for (const auto provider : {provider_firmware, table_id('X', 'X', 'X', 'X')})
        {
            EXPECT_EQ(
                hardware_profile::query_firmware(
                    identity, {.provider = provider, .action = action_enumerate, .table_id = 0}, 4, memory
                )
                    .status,
                status_not_implemented
            );
        }

        EXPECT_EQ(
            hardware_profile::query_firmware(
                identity, {.provider = provider_smbios, .action = 2, .table_id = 0}, 4, memory
            )
                .status,
            STATUS_INVALID_PARAMETER_1
        );
    }

    // As Windows 11 (26100) has them on this processor. It enables the state of MPX too, which nothing uses.
    TEST(HardwareProfileTest, TheSharedDataDescribesTheStateOfTheProcessor)
    {
        KUSER_SHARED_DATA64 shared{};
        cpu_profile::apply(shared);

        const auto& state = shared.XState;
        EXPECT_EQ(0x1Bu, state.EnabledFeatures);
        EXPECT_EQ(0x0Bu, state.EnabledVolatileFeatures);
        EXPECT_EQ(0x2C0u, state.Size);
        EXPECT_EQ(3u, state.ControlFlags) << "saved by XSAVEOPT and in the compacted format";

        const std::vector<std::pair<ULONG, ULONG>> expected{
            {0x000, 0xA0},
            {0x0A0, 0x100},
            {0, 0},
            {0x240, 0x40},
            {0x280, 0x40},
            {0, 0},
        };

        for (size_t i = 0; i < expected.size(); ++i)
        {
            EXPECT_EQ(expected[i], std::pair(state.Features[i].Offset, state.Features[i].Size)) << i;
        }
    }

    TEST(HardwareProfileTest, TheProcessorReportsTheStateWindowsEnables)
    {
        const auto standard = cpu_profile::cpuid({.leaf = 0xD, .subleaf = 0});
        EXPECT_EQ(0x1Bu, standard.eax);
        EXPECT_EQ(0x440u, standard.ebx);
        EXPECT_EQ(0x440u, standard.ecx);

        const auto compacted = cpu_profile::cpuid({.leaf = 0xD, .subleaf = 1});
        EXPECT_EQ(0xFu, compacted.eax);
        EXPECT_EQ(0x2C0u, compacted.ebx);
    }

    TEST(HardwareProfileTest, TheDiskIsReadByAdministratorsOnly)
    {
        constexpr ACCESS_MASK generic_read = 0x80000000;
        constexpr ACCESS_MASK read_attributes = 0x00100080;

        // Everyone may ask the disk about itself; reading it takes an administrator.
        EXPECT_TRUE(hardware_profile::storage_access(0, false).has_value());
        EXPECT_TRUE(hardware_profile::storage_access(read_attributes, false).has_value());
        EXPECT_FALSE(hardware_profile::storage_access(generic_read, false).has_value());

        const auto elevated = hardware_profile::storage_access(generic_read, true);
        ASSERT_TRUE(elevated.has_value());
        EXPECT_NE(*elevated & 1, 0U);

        EXPECT_TRUE(hardware_profile::is_volume_device(u"HarddiskVolume3"));
        EXPECT_FALSE(hardware_profile::is_volume_device(u"HarddiskVolume"));
        EXPECT_FALSE(hardware_profile::is_volume_device(u"HarddiskVolume3x"));
        EXPECT_TRUE(hardware_profile::is_storage_device(hardware_profile::disk_device_name));
    }
}
