#include "../emulation_test_utils.hpp"

#include <devices/io_device.hpp>
#include <devices/nsi_snapshot.hpp>

namespace sogen::test
{
    namespace
    {
        nsi_snapshot_entry table(const uint32_t operation)
        {
            nsi_snapshot_entry entry{};
            entry.operation = operation;
            entry.module[0] = 24;
            entry.module[4] = 1;
            entry.table = 8;
            entry.first_arg = 1;
            entry.second_arg = operation == 0x12001b ? 1 : 0;
            entry.count = operation == 0x12001b ? 3 : 1;
            entry.row_sizes = {1, 2, 1, 0};
            entry.columns = {std::vector<uint8_t>{11, 22, 33}, {1, 2, 3, 4, 5, 6}, {7, 8, 9}, {}};

            if (entry.count == 1)
            {
                entry.columns[0].resize(1);
                entry.columns[1].resize(2);
                entry.columns[2].resize(1);
            }

            return entry;
        }

        struct fixture
        {
            windows_emulator emu = create_empty_emulator();
            uint64_t memory = emu.memory.allocate_memory(0x5000, memory_permission::read_write);
            io_device_context context{emu.emu()};
            std::unique_ptr<io_device> device = create_device(u"Nsi", {});

            explicit fixture(const uint32_t operation, const uint64_t capacity = 1)
            {
                const auto entry = table(operation);

                emu.process.nsi_snapshot_enabled = true;
                emu.process.nsi_snapshot = {entry};
                validate_nsi_snapshot(emu.process.nsi_snapshot);

                context.io_control_code = operation;
                context.input_buffer = context.output_buffer = memory;
                context.input_buffer_length = context.output_buffer_length = operation == 0x12001b ? 0x70 : 0x68;
                context.io_status_block = {emu.emu(), memory + 0x100};

                emu.emu().write_memory(memory + 0x10, memory + 0x200);
                emu.emu().write_memory(memory + 0x200, entry.module);
                emu.emu().write_memory(memory + 0x18, entry.table);
                emu.emu().write_memory(memory + 0x20, entry.first_arg);
                emu.emu().write_memory(memory + 0x24, entry.second_arg);

                for (size_t index = 0; index < 4; ++index)
                {
                    emu.emu().write_memory(memory + 0x28 + index * 16, memory + 0x1000 + index * 0x1000);
                    emu.emu().write_memory(memory + 0x30 + index * 16, entry.row_sizes[index]);
                }

                emu.emu().write_memory(memory + 0x68, capacity);
                emu.emu().write_memory<uint8_t>(memory + 0x1000, 11);
                emu.emu().write_memory<uint32_t>(memory + 0x2000, 0xa5a5a5a5);
            }

            NTSTATUS issue()
            {
                return device->execute_ioctl(emu, context);
            }
        };

        struct parameter_fixture : fixture
        {
            parameter_fixture()
                : fixture(0x12000f)
            {
                context.io_control_code = 0x120007;
                context.input_buffer_length = 0x50;
                select(0, 1, 1);
            }

            void select(const uint64_t type, const uint32_t size, const uint32_t offset)
            {
                context.output_buffer_length = size;

                emu.emu().write_memory(memory + 0x38, type);
                emu.emu().write_memory(memory + 0x40, memory + 0x2000);
                emu.emu().write_memory(memory + 0x48, size);
                emu.emu().write_memory(memory + 0x4c, offset);
                emu.emu().write_memory<uint32_t>(memory + 0x2000, 0xa5a5a5a5);
            }
        };
    }

    TEST(NsiSnapshotTest, GetAllCopiesSelectedBuffersAndCompletes)
    {
        fixture test{0x12000f};
        event completion{};

        test.context.event = test.emu.process.reference_of(test.emu.process.events.store(std::move(completion)));
        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a50201u);
        EXPECT_EQ(test.emu.emu().read_memory<uint8_t>(test.memory + 0x3000), 7u);
        EXPECT_EQ(test.context.io_status_block.read().Information, 104u);
        EXPECT_EQ(test.context.io_status_block.read().Status, STATUS_SUCCESS);
        EXPECT_TRUE(test.emu.process.get_object_as<event>(test.context.event)->is_signaled());
    }

    TEST(NsiSnapshotTest, EnumerationSizesAndCopiesOnlyCapacity)
    {
        for (const uint64_t capacity : {0, 1, 2, 8})
        {
            fixture test{0x12001b, capacity};

            if (!capacity)
            {
                for (size_t index = 0; index < 4; ++index)
                {
                    test.emu.emu().write_memory<uint64_t>(test.memory + 0x28 + index * 16, 0);
                    test.emu.emu().write_memory<uint32_t>(test.memory + 0x30 + index * 16, 0);
                }
            }

            ASSERT_EQ(test.issue(), STATUS_SUCCESS);
            EXPECT_EQ(test.emu.emu().read_memory<uint64_t>(test.memory + 0x68), 3u);
            EXPECT_EQ(test.context.io_status_block.read().Information, 112u);

            if (capacity == 1)
            {
                EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a50201u);
            }

            if (capacity >= 2)
            {
                EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0x04030201u);
            }
        }
    }

    TEST(NsiSnapshotTest, MissingSelectorKeyAndLayoutPreserveData)
    {
        fixture test{0x12000f};

        for (const uint64_t offset : {0x18, 0x20, 0x24, 0x40})
        {
            const auto prior = test.emu.emu().read_memory<uint32_t>(test.memory + offset);

            test.emu.emu().write_memory<uint32_t>(test.memory + offset, 123);
            EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
            EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a5a5u);

            test.emu.emu().write_memory(test.memory + offset, prior);
        }

        test.emu.emu().write_memory<uint8_t>(test.memory + 0x1000, 99);
        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);

        test.emu.process.nsi_snapshot.clear();
        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(test.context.io_status_block.read().Information, 0u);
    }

    TEST(NsiSnapshotTest, AllDestinationsAreCheckedBeforeAnyWrite)
    {
        fixture test{0x12000f};
        ASSERT_TRUE(test.emu.memory.protect_memory(test.memory + 0x3000, 0x1000, memory_permission::read));
        EXPECT_EQ(test.issue(), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a5a5u);

        test.emu.emu().write_memory<uint64_t>(test.memory + 0x48, 0x7fff12340000);
        EXPECT_EQ(test.issue(), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a5a5u);

        test.emu.emu().write_memory<uint64_t>(test.memory + 0x48, test.memory);
        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
    }

    TEST(NsiSnapshotTest, PageCrossingOutputUsesTheWholeSpan)
    {
        fixture test{0x12000f};
        test.emu.emu().write_memory(test.memory + 0x38, test.memory + 0x2fff);
        test.emu.emu().write_memory(test.memory + 0x48, test.memory + 0x4000);

        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint16_t>(test.memory + 0x2fff), 0x0201u);
    }

    TEST(NsiSnapshotTest, SnapshotRestoresProfileAndRejectsAmbiguity)
    {
        fixture test{0x12000f};
        utils::buffer_serializer buffer{};

        test.emu.serialize(buffer);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{buffer};

        restored.deserialize(reader);
        ASSERT_TRUE(restored.process.nsi_snapshot_enabled);
        ASSERT_EQ(restored.process.nsi_snapshot.size(), 1u);
        EXPECT_EQ(restored.process.nsi_snapshot[0].columns, test.emu.process.nsi_snapshot[0].columns);

        auto entries = test.emu.process.nsi_snapshot;
        entries.push_back(entries[0]);

        EXPECT_THROW(validate_nsi_snapshot(entries), std::invalid_argument);

        entries.pop_back();
        entries[0].columns[1].clear();

        EXPECT_THROW(validate_nsi_snapshot(entries), std::invalid_argument);
    }

    TEST(NsiSnapshotTest, ParameterSelectsColumnsAndOffsetsAndCompletes)
    {
        parameter_fixture test{};
        auto& entry = test.emu.process.nsi_snapshot[0];

        entry.row_sizes[3] = 2;
        entry.columns[3] = {31, 32};
        validate_nsi_snapshot(test.emu.process.nsi_snapshot);

        event completion{};
        test.context.event = test.emu.process.reference_of(test.emu.process.events.store(std::move(completion)));

        for (const auto type : {0u, 1u, 2u})
        {
            test.select(type, 1, 0);
            test.emu.process.get_object_as<event>(test.context.event)->set_signaled(false);

            ASSERT_EQ(test.issue(), STATUS_SUCCESS);

            EXPECT_EQ(
                test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a500u | entry.columns[type + 1][0]
            );

            EXPECT_EQ(test.context.io_status_block.read().Information, 80u);
            EXPECT_TRUE(test.emu.process.get_object_as<event>(test.context.event)->is_signaled());
        }

        test.select(0, 1, 1);
        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a502u);

        test.select(0, 2, 0);
        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a50201u);
    }

    TEST(NsiSnapshotTest, ParameterRejectsMissingSelectorsAndUnsupportedAbi)
    {
        parameter_fixture test{};

        for (const uint64_t offset : {0, 0x18, 0x20, 0x24, 0x30, 0x34, 0x38, 0x48, 0x4c})
        {
            const auto before = test.emu.emu().read_memory<uint32_t>(test.memory + offset);

            test.emu.emu().write_memory<uint32_t>(test.memory + offset, 0xffffffff);
            EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
            EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a5a5u);

            test.emu.emu().write_memory(test.memory + offset, before);
        }

        test.emu.emu().write_memory<uint8_t>(test.memory + 0x1000, 99);
        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);

        test.emu.emu().write_memory<uint8_t>(test.memory + 0x1000, 11);
        test.emu.process.is_wow64_process = true;

        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);

        test.emu.process.is_wow64_process = false;
        test.context.input_buffer_length = 79;

        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);

        test.context.input_buffer_length = 80;
        test.emu.process.nsi_snapshot.clear();

        EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(test.context.io_status_block.read().Information, 0u);
    }

    TEST(NsiSnapshotTest, ParameterValidatesWholeOutputBeforeWriting)
    {
        parameter_fixture test{};
        test.select(0, 2, 0);
        test.emu.emu().write_memory(test.memory + 0x40, test.memory + 0x2fff);
        test.emu.emu().write_memory<uint16_t>(test.memory + 0x2fff, 0xa5a5);

        ASSERT_TRUE(test.emu.memory.protect_memory(test.memory + 0x3000, 0x1000, memory_permission::read));
        EXPECT_EQ(test.issue(), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(test.emu.emu().read_memory<uint16_t>(test.memory + 0x2fff), 0xa5a5u);
        ASSERT_TRUE(test.emu.memory.protect_memory(test.memory + 0x3000, 0x1000, memory_permission::read_write));
        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint16_t>(test.memory + 0x2fff), 0x0201u);

        for (const uint64_t address : {0ull, 0x7fff12340000ull, UINT64_MAX})
        {
            test.emu.emu().write_memory(test.memory + 0x40, address);
            EXPECT_EQ(test.issue(), STATUS_ACCESS_VIOLATION);
        }
    }

    TEST(NsiSnapshotTest, ParameterRejectsAliasedInputsAndStatus)
    {
        parameter_fixture test{};

        for (const uint64_t offset : {0, 0x100, 0x200, 0x1000})
        {
            test.emu.emu().write_memory(test.memory + 0x40, test.memory + offset);
            EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
        }

        EXPECT_EQ(test.emu.emu().read_memory<uint8_t>(test.memory + 0x1000), 11u);
        EXPECT_EQ(test.emu.emu().read_memory<uint8_t>(test.memory + 0x200), 24u);
    }

    TEST(NsiSnapshotTest, ParameterSupportsEmptyAndDistinctRecordedKeys)
    {
        parameter_fixture test{};
        auto second = test.emu.process.nsi_snapshot[0];

        second.columns[0][0] = 12;
        second.columns[1][1] = 77;
        test.emu.process.nsi_snapshot.push_back(second);
        validate_nsi_snapshot(test.emu.process.nsi_snapshot);
        test.emu.emu().write_memory<uint8_t>(test.memory + 0x1000, 12);

        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint8_t>(test.memory + 0x2000), 77u);

        test.emu.process.nsi_snapshot.resize(1);
        test.emu.process.nsi_snapshot[0].row_sizes[0] = 0;
        test.emu.process.nsi_snapshot[0].columns[0].clear();
        test.emu.emu().write_memory<uint64_t>(test.memory + 0x28, 0);
        test.emu.emu().write_memory<uint32_t>(test.memory + 0x30, 0);

        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint8_t>(test.memory + 0x2000), 2u);
    }

    TEST(NsiSnapshotTest, ExactParameterDoesNotInventUncapturedBytes)
    {
        parameter_fixture test{};
        auto entry = test.emu.process.nsi_snapshot[0];

        entry.operation = 0x120007;
        entry.parameter_offset = 1620;
        entry.row_sizes = {1, 2, 0, 0};
        entry.columns = {std::vector<uint8_t>{11}, {101, 102}, {}, {}};

        test.emu.process.nsi_snapshot.push_back(entry);
        validate_nsi_snapshot(test.emu.process.nsi_snapshot);
        test.select(0, 2, 1620);

        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a56665u);
        EXPECT_EQ(test.context.io_status_block.read().Information, 80u);

        for (const auto shape : {std::array<uint32_t, 3>{0, 1, 1620}, {0, 2, 1621}, {1, 2, 1620}})
        {
            test.select(shape[0], shape[1], shape[2]);
            EXPECT_EQ(test.issue(), STATUS_NOT_SUPPORTED);
            EXPECT_EQ(test.emu.emu().read_memory<uint32_t>(test.memory + 0x2000), 0xa5a5a5a5u);
        }

        test.emu.process.nsi_snapshot.push_back(entry);
        EXPECT_THROW(validate_nsi_snapshot(test.emu.process.nsi_snapshot), std::invalid_argument);

        test.emu.process.nsi_snapshot.back().parameter_offset++;
        EXPECT_NO_THROW(validate_nsi_snapshot(test.emu.process.nsi_snapshot));
    }

    TEST(NsiSnapshotTest, ParameterProfileAndResultsSurviveSnapshot)
    {
        parameter_fixture test{};
        auto& entry = test.emu.process.nsi_snapshot[0];

        entry.operation = 0x120007;
        entry.parameter_type = 2;
        entry.parameter_offset = 1620;
        entry.row_sizes = {1, 0, 0, 1};
        entry.columns = {std::vector<uint8_t>{11}, {}, {}, {77}};

        test.select(2, 1, 1620);
        validate_nsi_snapshot(test.emu.process.nsi_snapshot);

        utils::buffer_serializer buffer{};
        test.emu.serialize(buffer);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{buffer};

        restored.deserialize(reader);

        io_device_context context{restored.emu()};
        context.io_control_code = 0x120007;
        context.input_buffer = context.output_buffer = test.memory;
        context.input_buffer_length = 80;
        context.output_buffer_length = 1;
        context.io_status_block = {restored.emu(), test.memory + 0x100};

        ASSERT_EQ(test.issue(), STATUS_SUCCESS);
        ASSERT_EQ(test.device->execute_ioctl(restored, context), STATUS_SUCCESS);
        EXPECT_EQ(test.emu.emu().read_memory(test.memory, 0x3000), restored.emu().read_memory(test.memory, 0x3000));
    }
}
