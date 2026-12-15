#include "emulation_test_utils.hpp"

#include <io_device.hpp>

namespace sogen::test
{
    namespace
    {
        struct notification_request
        {
            uint32_t magic{0x1a2b3c4d};
            uint32_t command{0x10500};
            std::array<uint64_t, 11> selectors{0, UINT64_MAX, 0,          UINT64_MAX, UINT64_MAX, UINT64_MAX,
                                               0, UINT64_MAX, UINT64_MAX, 0,          UINT64_MAX};
            uint64_t event_handle{};
        };

        static_assert(sizeof(notification_request) == 0x68);

        handle add_event(windows_emulator& emu)
        {
            event value{};
            value.type = SynchronizationEvent;
            return emu.process.events.store(std::move(value));
        }

        NTSTATUS issue(windows_emulator& emu, const notification_request& request, const ULONG size = sizeof(notification_request))
        {
            const auto memory = emu.memory.allocate_memory(4096, memory_permission::read_write);
            emu.emu().write_memory(memory, request);
            constexpr uint64_t sentinel = 0x1122334455667788;
            emu.emu().write_memory(memory + 0x80, sentinel);
            io_device_context context{emu.emu()};
            context.io_control_code = 0x390400;
            context.input_buffer = memory;
            context.input_buffer_length = size;
            context.output_buffer = memory + 0x80;
            context.output_buffer_length = 8;
            context.io_status_block = {emu.emu(), memory + 0x100};
            auto device = create_device(u"KsecDD", {});
            const auto result = device->execute_ioctl(emu, context);
            EXPECT_EQ(context.io_status_block.read().Status, result);
            EXPECT_EQ(context.io_status_block.read().Information, 0u);
            EXPECT_EQ(emu.emu().read_memory<uint64_t>(memory + 0x80), sentinel);
            emu.memory.release_memory(memory, 4096);
            return result;
        }
    }

    TEST(CngNotificationTest, RegistrationSignalAndRemovalPreserveOwnership)
    {
        auto emu = create_empty_emulator();
        const auto event_handle = add_event(emu);
        notification_request request{};
        request.event_handle = event_handle.bits;
        ASSERT_EQ(issue(emu, request), STATUS_SUCCESS);
        ASSERT_EQ(emu.process.events.get(event_handle)->ref_count, 2u);
        EXPECT_FALSE(emu.process.events.get(event_handle)->signaled);
        emu.process.signal_cng_configuration_change();
        EXPECT_TRUE(emu.process.events.get(event_handle)->signaled);

        request.command = 0x10501;
        ASSERT_EQ(issue(emu, request), STATUS_SUCCESS);
        EXPECT_EQ(emu.process.events.get(event_handle)->ref_count, 1u);
        EXPECT_TRUE(emu.process.cng_notification_events.empty());
        emu.process.events.get(event_handle)->signaled = false;
        emu.process.signal_cng_configuration_change();
        EXPECT_FALSE(emu.process.events.get(event_handle)->signaled);
        ASSERT_TRUE(emu.process.events.erase(event_handle));
        EXPECT_EQ(emu.process.events.get(event_handle), nullptr);
    }

    TEST(CngNotificationTest, UnqualifiedRequestsDoNotAcquireReferences)
    {
        auto emu = create_empty_emulator();
        notification_request request{};
        EXPECT_EQ(issue(emu, request), STATUS_INVALID_HANDLE);
        const auto event_handle = add_event(emu);
        request.event_handle = event_handle.bits;
        EXPECT_EQ(issue(emu, request, 0x60), STATUS_NOT_SUPPORTED);
        request.magic = 0;
        EXPECT_EQ(issue(emu, request), STATUS_INVALID_PARAMETER);
        request.magic = 0x1a2b3c4d;
        request.selectors[0] = 1;
        EXPECT_EQ(issue(emu, request), STATUS_NOT_SUPPORTED);
        request.selectors[0] = 0;
        request.command = 0x10400;
        EXPECT_EQ(issue(emu, request), STATUS_NOT_SUPPORTED);
        request.command = 0x10501;
        EXPECT_EQ(issue(emu, request), STATUS_INVALID_PARAMETER);
        EXPECT_EQ(emu.process.events.get(event_handle)->ref_count, 1u);
        EXPECT_TRUE(emu.process.cng_notification_events.empty());
    }

    TEST(CngNotificationTest, DuplicateRegistrationIsExplicitlyUnsupported)
    {
        auto emu = create_empty_emulator();
        const auto event_handle = add_event(emu);
        notification_request request{};
        request.event_handle = event_handle.bits;
        ASSERT_EQ(issue(emu, request), STATUS_SUCCESS);
        EXPECT_EQ(issue(emu, request), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(emu.process.events.get(event_handle)->ref_count, 2u);
        EXPECT_EQ(emu.process.cng_notification_events.size(), 1u);
    }

    TEST(CngNotificationTest, RegistrationKeepsEventObjectUntilRemoval)
    {
        auto emu = create_empty_emulator();
        const auto event_handle = add_event(emu);
        ASSERT_EQ(emu.process.register_cng_notification(event_handle), STATUS_SUCCESS);
        ASSERT_TRUE(emu.process.events.erase(event_handle));
        ASSERT_NE(emu.process.events.get(event_handle), nullptr);
        EXPECT_EQ(emu.process.events.get(event_handle)->ref_count, 1u);
        emu.process.signal_cng_configuration_change();
        EXPECT_TRUE(emu.process.events.get(event_handle)->signaled);
        ASSERT_EQ(emu.process.unregister_cng_notification(event_handle), STATUS_SUCCESS);
        EXPECT_EQ(emu.process.events.get(event_handle), nullptr);
    }

    TEST(CngNotificationTest, SerializationRetainsRegistrationsAndEventState)
    {
        auto emu = create_empty_emulator();
        const auto first = add_event(emu);
        const auto second = add_event(emu);
        ASSERT_EQ(emu.process.register_cng_notification(first), STATUS_SUCCESS);
        ASSERT_EQ(emu.process.register_cng_notification(second), STATUS_SUCCESS);
        utils::buffer_serializer before{};
        emu.serialize(before);
        emu.process.signal_cng_configuration_change();
        ASSERT_EQ(emu.process.unregister_cng_notification(first), STATUS_SUCCESS);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{before};
        restored.deserialize(reader);
        ASSERT_EQ(restored.process.cng_notification_events.size(), 2u);
        EXPECT_FALSE(restored.process.events.get(first)->signaled);
        EXPECT_EQ(restored.process.events.get(first)->ref_count, 2u);
        restored.process.signal_cng_configuration_change();
        EXPECT_TRUE(restored.process.events.get(first)->signaled);
        EXPECT_TRUE(restored.process.events.get(second)->signaled);
        EXPECT_EQ(restored.process.unregister_cng_notification(first), STATUS_SUCCESS);
        EXPECT_EQ(restored.process.unregister_cng_notification(second), STATUS_SUCCESS);
    }
}
