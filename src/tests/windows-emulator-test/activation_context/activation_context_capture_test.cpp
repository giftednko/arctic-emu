#include "../emulation_test_utils.hpp"
#include <ports/api_port.hpp>
#include <syscalls/syscall_utils.hpp>
#include <fstream>

namespace sogen::syscalls
{
    NTSTATUS handle_NtUnmapViewOfSection(const syscall_context&, handle, uint64_t);
}

namespace sogen::test
{
    TEST(ActivationContext, CapturedServiceResponseAndViewLifetime)
    {
        const auto* directory = std::getenv("SOGEN_ACTCTX_CAPTURE");

        if (!directory)
        {
            GTEST_SKIP() << "SOGEN_ACTCTX_CAPTURE does not point to a native activation-context capture";
        }

        const auto read = [directory](const char* name) {
            std::ifstream stream{std::filesystem::path{directory} / name, std::ios::binary};

            if (!stream)
            {
                throw std::runtime_error("Missing native activation-context capture");
            }

            return std::vector<uint8_t>{std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
        };

        auto native_request = read("request.bin");
        auto native_reply = read("reply.bin");

        ASSERT_EQ(native_request.size(), 0x238);
        ASSERT_EQ(native_reply.size(), 0x238);

        activation_context_snapshot capture{};
        capture.request = {native_request.begin() + 0x40, native_request.end()};
        capture.reply = {native_reply.begin() + 0x40, native_reply.end()};
        capture.strings = {read("directory.bin"), read("source.bin"), read("manifest-path.bin"), read("languages.bin")};
        capture.manifest = read("manifest.bin");
        capture.context = read("context.bin");

        for (auto* body : {&capture.request, &capture.reply})
        {
            for (const size_t offset : {0x10, 0x28, 0x30, 0x40, 0x60, 0x90, 0xb8})
            {
                std::fill_n(body->data() + offset, 8, uint8_t{});
            }

            for (const size_t offset : {0x08, 0x20, 0x58, 0x88})
            {
                std::fill_n(body->data() + offset + 2, 6, uint8_t{});
            }
        }

        ASSERT_NO_THROW(validate_activation_context_snapshots({capture}));

        auto damaged = capture;
        damaged.context[0] ^= 1;

        EXPECT_THROW(validate_activation_context_snapshots({damaged}), std::invalid_argument);

        auto emu = create_emulator(emulator_settings{.use_relative_time = true, .load_registry = false});

        auto& thread = *emu.process.threads
                            .store_and_get(emulator_thread{emu.memory, emu.process, 0, 0, 0x100000, 0, 8, true})
                            .second;

        emu.vcpu(0).active_thread = &thread;

        const auto memory = emu.memory.allocate_memory(0x40000, memory_permission::read_write);
        ASSERT_NE(memory, 0);

        emu.memory.write_memory(memory, native_request.data(), native_request.size());

        const auto put = [&](const size_t offset, const auto value) {
            emu.emu().write_memory(memory + offset, value);
        };

        put(0, uint16_t{0x210});
        put(2, uint16_t{0x238});
        put(4, uint32_t{});
        put(0x30, uint32_t{0x1001e});
        put(0x34, uint32_t{});

        constexpr std::array<size_t, 4> string_offsets{0x48, 0x60, 0x98, 0xc8};

        for (size_t index = 0; index < string_offsets.size(); ++index)
        {
            const auto address = memory + 0x1000 * (index + 1);
            put(string_offsets[index] + 8, address);
            emu.memory.write_memory(address, capture.strings[index].data(), capture.strings[index].size());
        }

        put(0x70, uint64_t{});
        put(0x80, memory + 0x10000);
        put(0xf8, memory + 0x3f000);

        emu.memory.write_memory(memory + 0x10000, capture.manifest.data(), capture.manifest.size());

        auto port = create_api_port();
        lpc_message_context request{emu.emu()};

        request.send_message = {emu.emu(), memory};
        request.receive_message = {emu.emu(), memory};
        request.receive_buffer_length = 952;

        EXPECT_THROW(port->handle_message(emu, request), std::runtime_error);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(memory + 0x3f000), 0);

        emu.process.activation_contexts = {capture};
        put(0x10000, uint8_t{0});

        EXPECT_THROW(port->handle_message(emu, request), std::runtime_error);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(memory + 0x3f000), 0);

        put(0x10000, capture.manifest[0]);

        const auto reply = port->handle_message(emu, request);
        ASSERT_EQ(reply.status, STATUS_SUCCESS);
        EXPECT_EQ(reply.message.total_length(), 568);
        EXPECT_EQ(reply.message.data_length(), 528);
        EXPECT_EQ(reply.payload.size(), 528);

        const auto data = emu.emu().read_memory<uint64_t>(memory + 0x3f000);
        ASSERT_NE(data, 0);

        std::vector<uint8_t> actual(capture.context.size());
        emu.memory.read_memory(data, actual.data(), actual.size());

        EXPECT_EQ(actual, capture.context);

        const auto region = emu.memory.get_region_info(data);
        EXPECT_TRUE(region.is_committed);
        EXPECT_EQ(region.permissions.common, memory_permission::read);
        EXPECT_EQ(region.initial_permissions.common, memory_permission::read);
        EXPECT_EQ(region.allocation_length, 12288);
        EXPECT_EQ(memory_region_policy::to_memory_basic_information_type(region.kind), MEM_MAPPED);

        EXPECT_EQ(
            memory_region_policy::nt_free_virtual_memory_denied_status(region.kind), STATUS_UNABLE_TO_DELETE_SECTION
        );

        utils::buffer_serializer serialized{};
        emu.serialize(serialized);

        auto restored = create_emulator(emulator_settings{.use_relative_time = true, .load_registry = false});
        utils::buffer_deserializer deserializer{serialized};

        restored.deserialize(deserializer);
        ASSERT_EQ(restored.process.activation_contexts.size(), 1);
        EXPECT_EQ(restored.process.activation_contexts.front().context, capture.context);
        EXPECT_EQ(restored.memory.get_region_info(data).kind, memory_region_kind::server_section_view);

        restored.memory.read_memory(data, actual.data(), actual.size());
        EXPECT_EQ(actual, capture.context);

        const syscall_context restored_context{
            .win_emu = restored,
            .emu = restored.vcpu(0).cpu,
            .vcpu = restored.vcpu(0),
            .proc = restored.process,
        };

        EXPECT_EQ(syscalls::handle_NtUnmapViewOfSection(restored_context, CURRENT_PROCESS, data), STATUS_SUCCESS);
        EXPECT_FALSE(restored.memory.get_region_info(data).is_reserved);
        EXPECT_TRUE(emu.memory.get_region_info(data).is_reserved);

        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtUnmapViewOfSection(context, CURRENT_PROCESS, data), STATUS_SUCCESS);
        EXPECT_FALSE(emu.memory.get_region_info(data).is_reserved);
        EXPECT_EQ(syscalls::handle_NtUnmapViewOfSection(context, CURRENT_PROCESS, data), STATUS_NOT_MAPPED_VIEW);
    }
}
