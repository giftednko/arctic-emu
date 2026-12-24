#include "../emulation_test_utils.hpp"

#include <devices/io_device.hpp>

namespace sogen::test
{
    TEST(CngEntropyTest, CompletionReturnsExactBytesAcrossPages)
    {
        auto emu = create_empty_emulator();
        const auto memory = emu.memory.allocate_memory(8192, memory_permission::read_write);

        emu.process.cng_entropy = {1, 2, 3, 4, 5, 6};

        io_device_context context{emu.emu()};
        context.io_control_code = 0x390008;
        context.output_buffer = memory + 4094;
        context.output_buffer_length = 4;
        context.io_status_block = {emu.emu(), memory};

        event completion{};
        completion.type = SynchronizationEvent;
        context.event = emu.process.reference_of(emu.process.events.store(std::move(completion)));

        auto device = create_device(u"CNG", {});

        ASSERT_EQ(device->execute_ioctl(emu, context), STATUS_SUCCESS);
        EXPECT_EQ(emu.emu().read_memory<uint32_t>(memory + 4094), 0x04030201u);
        EXPECT_EQ(context.io_status_block.read().Information, 4u);
        EXPECT_EQ(context.io_status_block.read().Status, STATUS_SUCCESS);
        EXPECT_TRUE(emu.process.get_object_as<event>(context.event)->is_signaled());
        EXPECT_EQ(emu.process.cng_entropy_offset, 4u);

        context.output_buffer_length = 2;
        ASSERT_EQ(device->execute_ioctl(emu, context), STATUS_SUCCESS);
        EXPECT_EQ(emu.emu().read_memory<uint16_t>(memory + 4094), 0x0605u);
        EXPECT_EQ(emu.process.cng_entropy_offset, 6u);
    }

    TEST(CngEntropyTest, InvalidAndUnmappedInputsDoNotConsumeEntropy)
    {
        auto emu = create_empty_emulator();
        const auto memory = emu.memory.allocate_memory(4096, memory_permission::read_write);
        io_device_context context{emu.emu()};

        context.output_buffer = memory + 128;
        context.output_buffer_length = 4;
        context.io_status_block = {emu.emu(), memory};

        auto device = create_device(u"CNG", {});

        emu.process.cng_entropy = {1, 2, 3, 4};
        context.io_control_code = 0x390004;

        EXPECT_EQ(device->execute_ioctl(emu, context), STATUS_NOT_SUPPORTED);

        context.io_control_code = 0x390008;
        context.input_buffer_length = 1;

        EXPECT_EQ(device->execute_ioctl(emu, context), STATUS_NOT_SUPPORTED);

        context.input_buffer_length = 0;
        context.output_buffer = 0;

        EXPECT_EQ(device->execute_ioctl(emu, context), STATUS_INVALID_PARAMETER);

        context.output_buffer = 0x7fff12345000;
        EXPECT_ANY_THROW(device->execute_ioctl(emu, context));
        EXPECT_EQ(emu.process.cng_entropy_offset, 0u);
    }

    TEST(CngEntropyTest, SnapshotRestoresEntropyAndCursor)
    {
        auto emu = create_empty_emulator();
        emu.process.cng_entropy = {11, 22, 33, 44};
        emu.process.cng_entropy_offset = 2;

        utils::buffer_serializer state{};
        emu.serialize(state);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{state};

        restored.deserialize(reader);
        EXPECT_EQ(restored.process.cng_entropy, emu.process.cng_entropy);
        EXPECT_EQ(restored.process.cng_entropy_offset, 2u);
    }
}
