#include "../emulation_test_utils.hpp"
#include <ports/service_control.hpp>
#include <process/service_snapshot.hpp>

namespace sogen::test
{
    namespace
    {
        using bytes = std::vector<uint8_t>;

        uint32_t word(const bytes& data, const size_t offset)
        {
            uint32_t value{};
            std::memcpy(&value, data.data() + offset, sizeof(value));

            return value;
        }

        void append(bytes& data, const uint32_t value)
        {
            const auto offset = data.size();
            data.resize(offset + sizeof(value));
            std::memcpy(data.data() + offset, &value, sizeof(value));
        }

        bytes open_request(const bytes& manager, const std::u16string& name, const uint32_t access = 4)
        {
            bytes result = manager;
            append(result, static_cast<uint32_t>(name.size() + 1));
            append(result, 0);
            append(result, static_cast<uint32_t>(name.size() + 1));

            const auto offset = result.size();
            result.resize(offset + (name.size() + 1) * 2);
            std::memcpy(result.data() + offset, name.c_str(), (name.size() + 1) * 2);
            result.resize((result.size() + 3) & ~size_t(3));
            append(result, access);

            return result;
        }

        struct fixture
        {
            windows_emulator emu = create_empty_emulator();
            uint64_t memory = emu.memory.allocate_memory(0x4000, memory_permission::read_write);
            std::unique_ptr<port> endpoint = create_service_control_port();

            fixture()
            {
                emu.process.service_snapshot_enabled = true;

                emu.process.service_snapshot = {
                    {.name = u"Stopped", .present = true, .status = {0x10, 1, 0, 0, 0, 0, 0}},
                    {.name = u"Running", .present = true, .status = {0x20, 4, 5, 6, 7, 8, 9}},
                    {.name = u"Absent", .present = false, .status = {}},
                };

                validate_service_snapshot(emu.process.service_snapshot);
                bind();
            }

            static constexpr std::array<uint8_t, 16> svcctl_interface =
                {0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0, 0x10, 3};

            void bind(const std::array<uint8_t, 16>& interface_id = svcctl_interface)
            {
                constexpr size_t handshake_size = 72;
                constexpr size_t syntax_offset = 32;
                constexpr uint8_t ndr_syntax = 1;

                bytes handshake(handshake_size);
                handshake[0] = 1;
                std::ranges::copy(interface_id, handshake.begin() + 12);
                handshake[syntax_offset] = ndr_syntax;
                emu.emu().write_memory(memory, handshake.data(), handshake.size());

                EXPECT_EQ(
                    endpoint
                        ->handle_request(
                            emu,
                            {
                                .send_buffer = memory,
                                .send_buffer_length = handshake_size,
                                .recv_buffer = memory + 0x1000,
                                .recv_buffer_length = 0x1000,
                            }
                        )
                        .status,
                    STATUS_SUCCESS
                );
            }

            lpc_request_result issue(const uint32_t procedure, const bytes& args, const ULONG capacity = 0x1000)
            {
                bytes request(64);
                std::memcpy(request.data() + 20, &procedure, sizeof(procedure));
                request.insert(request.end(), args.begin(), args.end());
                emu.emu().write_memory(memory, request.data(), request.size());

                return endpoint->handle_request(
                    emu,
                    {
                        .send_buffer = memory,
                        .send_buffer_length = static_cast<ULONG>(request.size()),
                        .recv_buffer = memory + 0x1000,
                        .recv_buffer_length = capacity,
                    }
                );
            }

            bytes reply(const uint32_t procedure, const bytes& args)
            {
                auto result = issue(procedure, args);
                EXPECT_EQ(result.status, STATUS_SUCCESS);

                if (result.status != STATUS_SUCCESS || !result.payload || result.payload->size() < 24)
                {
                    throw std::runtime_error("Missing service RPC reply");
                }

                return {result.payload->begin() + 24, result.payload->end()};
            }

            bytes manager(const uint32_t access = 1)
            {
                bytes args(4);
                append(args, access);

                const auto value = reply(64, args);
                EXPECT_EQ(word(value, 20), 0u);

                return {value.begin(), value.begin() + 20};
            }

            bytes open(const bytes& manager_handle, const std::u16string& name, const uint32_t access = 4)
            {
                const auto value = reply(16, open_request(manager_handle, name, access));
                EXPECT_EQ(word(value, 20), 0u);

                return {value.begin(), value.begin() + 20};
            }
        };
    }

    TEST(ServiceSnapshotTest, ReturnsEachDeclaredStatusAndKeepsHandlesDistinct)
    {
        fixture test;
        const auto manager = test.manager();
        const auto stopped = test.open(manager, u"sToPpEd");
        const auto running = test.open(manager, u"Running");
        const auto second = test.open(manager, u"Running");

        EXPECT_NE(stopped, running);
        EXPECT_NE(running, second);
        EXPECT_EQ(word(test.reply(6, stopped), 4), 1u);

        const auto status = test.reply(6, running);
        const auto& expected = test.emu.process.service_snapshot[1].status;

        EXPECT_EQ(status.size(), 32u);
        EXPECT_EQ(std::memcmp(status.data(), expected.data(), sizeof(expected)), 0);
        EXPECT_EQ(word(status, 28), 0u);
        EXPECT_EQ(word(test.reply(0, running), 20), 0u);
        EXPECT_EQ(word(test.reply(6, running), 28), 6u);
        EXPECT_EQ(word(test.reply(0, running), 20), 6u);
        EXPECT_EQ(word(test.reply(6, second), 4), 4u);
        EXPECT_EQ(word(test.reply(0, manager), 20), 0u);
        EXPECT_EQ(word(test.reply(6, stopped), 4), 1u);
    }

    TEST(ServiceSnapshotTest, DistinguishesAbsentUnknownAndAccessErrors)
    {
        fixture test;
        const auto manager = test.manager();

        EXPECT_EQ(word(test.reply(16, open_request(manager, u"Absent")), 20), 1060u);
        EXPECT_EQ(test.issue(16, open_request(manager, u"Uncaptured")).status, STATUS_NOT_SUPPORTED);
        EXPECT_EQ(word(test.reply(6, manager), 28), 6u);

        const auto denied = test.open(manager, u"Stopped", 0);
        EXPECT_EQ(word(test.reply(6, denied), 28), 5u);
        EXPECT_EQ(word(test.reply(16, open_request(denied, u"Stopped")), 20), 6u);

        const auto no_access = test.manager(0);
        EXPECT_EQ(word(test.reply(16, open_request(no_access, u"Stopped")), 20), 5u);
        EXPECT_EQ(test.issue(16, open_request(manager, u"Stopped", 0x20)).status, STATUS_NOT_SUPPORTED);
    }

    TEST(ServiceSnapshotTest, RejectsMalformedRequestsWithoutConsumingHandles)
    {
        fixture test;
        const auto manager = test.manager();
        auto args = open_request(manager, u"Stopped");
        const auto serial = test.emu.process.service_handle_serial;

        for (size_t length = 0; length < args.size(); ++length)
        {
            EXPECT_EQ(test.issue(16, bytes(args.begin(), args.begin() + length)).status, STATUS_INVALID_PARAMETER);
        }

        auto altered = args;
        altered[24] = 1; // Unsupported conformant-string offset.

        EXPECT_EQ(test.issue(16, altered).status, STATUS_INVALID_PARAMETER);

        altered = args;
        altered[32] = altered[33] = 0; // Embedded terminator.

        EXPECT_EQ(test.issue(16, altered).status, STATUS_INVALID_PARAMETER);
        EXPECT_EQ(test.emu.process.service_handle_serial, serial);
        EXPECT_EQ(test.issue(16, args, 47).status, STATUS_BUFFER_TOO_SMALL);
        EXPECT_EQ(test.emu.process.service_handle_serial, serial);
        EXPECT_EQ(test.issue(0, manager, 47).status, STATUS_BUFFER_TOO_SMALL);
        EXPECT_EQ(word(test.reply(16, args), 20), 0u);
    }

    TEST(ServiceSnapshotTest, ForeignContextsUnknownMethodsAndWow64StayUnsupported)
    {
        fixture test;
        const auto first = test.manager();

        test.endpoint = create_service_control_port();
        test.bind();

        const auto second = test.manager();
        EXPECT_NE(first, second);
        EXPECT_EQ(word(test.reply(0, first), 20), 6u);
        EXPECT_EQ(test.issue(55, second).status, STATUS_NOT_SUPPORTED);

        test.emu.process.is_wow64_process = true;
        EXPECT_EQ(test.issue(6, second).status, STATUS_NOT_SUPPORTED);

        test.emu.process.is_wow64_process = false;
        test.bind({});

        EXPECT_EQ(test.issue(6, second).status, STATUS_NOT_SUPPORTED);
    }

    TEST(ServiceSnapshotTest, SnapshotPreservesProfileAndOpenContextLifetime)
    {
        fixture test;
        const auto manager = test.manager();
        const auto service = test.open(manager, u"Running");
        utils::buffer_serializer state;

        test.emu.serialize(state);

        utils::buffer_serializer handles;
        test.endpoint->serialize_object(handles);

        EXPECT_EQ(word(test.reply(0, service), 20), 0u);

        utils::buffer_deserializer reader(state);
        test.emu.deserialize(reader);
        test.endpoint = create_service_control_port();

        utils::buffer_deserializer handle_reader(handles);
        test.endpoint->deserialize_object(handle_reader);

        EXPECT_EQ(word(test.reply(6, service), 4), 4u);
        EXPECT_NE(test.open(manager, u"Running"), service);

        test.emu.process.service_snapshot.clear();
        EXPECT_EQ(test.issue(6, service).status, STATUS_NOT_SUPPORTED);
        EXPECT_EQ(word(test.reply(0, service), 20), 0u);
    }

    TEST(ServiceSnapshotTest, ProfileValidationRejectsAmbiguousInputs)
    {
        fixture test;
        auto entries = test.emu.process.service_snapshot;

        entries.push_back({.name = u"RUNNING", .present = true, .status = {0, 4}});
        EXPECT_THROW(validate_service_snapshot(entries), std::invalid_argument);

        entries.resize(1);
        entries[0].status[1] = 0;

        EXPECT_THROW(validate_service_snapshot(entries), std::invalid_argument);

        entries[0].status[1] = 1;
        entries[0].present = false;

        EXPECT_THROW(validate_service_snapshot(entries), std::invalid_argument);

        entries[0].status = {};
        EXPECT_NO_THROW(validate_service_snapshot(entries));

        entries[0].name.clear();
        EXPECT_THROW(validate_service_snapshot(entries), std::invalid_argument);
    }

    TEST(ServiceSnapshotTest, BoundsContextCountAndDoesNotReuseClosedIdentity)
    {
        fixture test;
        const auto first = test.manager();

        for (size_t index = 1; index < 256; ++index)
        {
            test.manager();
        }

        bytes args(4);
        append(args, 1);

        EXPECT_EQ(test.issue(64, args).status, STATUS_INSUFFICIENT_RESOURCES);
        EXPECT_EQ(word(test.reply(0, first), 20), 0u);
        EXPECT_NE(test.manager(), first);
        EXPECT_EQ(word(test.reply(0, first), 20), 6u);
    }

    TEST(ServiceSnapshotTest, ExplicitAccessGrantsDoNotImplementMissingOperations)
    {
        fixture test;
        const auto manager = test.manager();

        EXPECT_EQ(test.issue(16, open_request(manager, u"Running", 0x15)).status, STATUS_NOT_SUPPORTED);

        test.emu.process.service_snapshot[1].allowed_access = 0x15;

        const auto service = test.open(manager, u"Running", 0x15);
        EXPECT_EQ(word(test.reply(6, service), 4), 4u);
        EXPECT_EQ(test.issue(17, service).status, STATUS_NOT_SUPPORTED); // QueryServiceConfigW
        EXPECT_EQ(test.issue(19, service).status, STATUS_NOT_SUPPORTED); // StartServiceW
        EXPECT_EQ(word(test.reply(0, service), 20), 0u);
    }
}
