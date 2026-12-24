#include "../emulation_test_utils.hpp"
#include <devices/device_endpoint.hpp>
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtCreateFile(
        const syscall_context&,
        emulator_object<handle>,
        ACCESS_MASK,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>,
        emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>>,
        emulator_object<LARGE_INTEGER>,
        ULONG,
        ULONG,
        ULONG,
        ULONG,
        uint64_t,
        ULONG
    );

    NTSTATUS handle_NtClose(const syscall_context&, handle);

    NTSTATUS handle_NtSetInformationFile(
        const syscall_context&,
        handle,
        emulator_object<IO_STATUS_BLOCK<EmulatorTraits<Emu64>>>,
        uint64_t,
        ULONG,
        FILE_INFORMATION_CLASS
    );

    NTSTATUS handle_NtTerminateProcess(const syscall_context&, handle, NTSTATUS);

    NTSTATUS handle_NtRaiseHardError(
        const syscall_context&,
        NTSTATUS,
        ULONG,
        ULONG,
        uint64_t,
        HARDERROR_RESPONSE_OPTION,
        emulator_object<HARDERROR_RESPONSE>
    );

    NTSTATUS handle_NtRaiseException(
        const syscall_context&,
        emulator_object<EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>>,
        emulator_object<CONTEXT64>,
        BOOLEAN
    );
}

namespace sogen::test
{
    namespace
    {
        using traits = EmulatorTraits<Emu64>;

        struct endpoint_fixture
        {
            windows_emulator emu;
            emulator_thread& thread;
            uint64_t memory = emu.memory.allocate_memory(0x3000, memory_permission::read_write);

            std::shared_ptr<device_endpoint_registration> registration =
                std::make_shared<device_endpoint_registration>();

            std::vector<device_endpoint_request> requests;
            NTSTATUS create_status{STATUS_SUCCESS};
            NTSTATUS cleanup_status{STATUS_SUCCESS};
            bool throw_close{};

            explicit endpoint_fixture(const uint32_t process_id = 4)
                : emu(create_emulator(emulator_settings{.process_id = process_id, .use_relative_time = true})),
                  thread(*emu.process.threads
                              .store_and_get(emulator_thread{emu.memory, emu.process, 0, 0, 0x100000, 0, 8, true})
                              .second)
            {
                // This fixture has no desktop/PEB setup, but lifecycle exit still
                // requires the test actor to belong to the process handle store.
                for (const auto& [index, owned] : emu.process.threads)
                {
                    emu.process.thread_handles_by_id[owned.id] = emu.process.threads.make_handle(index);
                }

                emu.process.spawned_thread_count = 1;
                emu.vcpu(0).active_thread = &thread;

                registration->dispatch = [&](const device_endpoint_request& request) {
                    requests.push_back(request);

                    if (request.operation == device_endpoint_operation::create)
                    {
                        return device_endpoint_reply{.status = create_status, .information = 1, .context = 17};
                    }

                    if (request.operation == device_endpoint_operation::cleanup)
                    {
                        return device_endpoint_reply{.status = cleanup_status, .context = request.context};
                    }

                    if (request.operation == device_endpoint_operation::close && throw_close)
                    {
                        throw std::runtime_error("Missing close input");
                    }

                    return device_endpoint_reply{
                        .status = STATUS_SUCCESS,
                        .information = 7,
                        .context = request.context,
                    };
                };

                emu.device_endpoints.emplace(u"\\??\\Fixture", registration);
                set_name(u"\\??\\Fixture");
            }

            syscall_context context()
            {
                return {.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
            }

            void set_name(const std::u16string& name)
            {
                emu.emu().write_memory(memory + 0x400, name.data(), name.size() * 2);

                UNICODE_STRING<traits> string{};
                string.Buffer = memory + 0x400;
                string.Length = static_cast<USHORT>(name.size() * 2);
                string.MaximumLength = string.Length;

                emu.emu().write_memory(memory + 0x300, string);

                OBJECT_ATTRIBUTES<traits> attributes{};
                attributes.Length = sizeof(attributes);
                attributes.ObjectName = memory + 0x300;
                attributes.Attributes = endpoint_case_insensitive;

                emu.emu().write_memory(memory + 0x200, attributes);
            }

            NTSTATUS open(const uint64_t output = 0)
            {
                return syscalls::handle_NtCreateFile(
                    context(),
                    {emu.emu(), output ? output : memory},
                    0xC0100080,
                    {emu.emu(), memory + 0x200},
                    {emu.emu(), memory + 0x100},
                    {emu.emu()},
                    0,
                    3,
                    1,
                    0x60,
                    0,
                    0
                );
            }

            handle opened_handle()
            {
                return emu.emu().read_memory<handle>(memory);
            }

            NTSTATUS close()
            {
                return syscalls::handle_NtClose(context(), opened_handle());
            }
        };
    }

    namespace
    {
        struct pcw_fixture : endpoint_fixture
        {
            handle file = emu.process.devices.store(io_device_container{u"PcwDrv", emu, {}});
            handle control = emu.process.devices.store(io_device_container{u"PcwDrv", emu, {}});
            handle port = emu.process.io_completions.store(io_completion{});
            std::u16string name = u"{8c1845aa-3e09-4409-903e-bd08df03dd5a}";

            pcw_fixture()
            {
                emu.emu().write_memory(memory + 0x800, name.data(), name.size() * 2);
                emu.emu().write_memory<uint16_t>(memory + 0x700, 76);
                emu.emu().write_memory<uint64_t>(memory + 0x708, memory + 0x800);
                emu.emu().write_memory(memory + 0x710, file);
            }

            NTSTATUS associate()
            {
                emu.emu().write_memory(memory + 0x600, std::array<uint64_t, 2>{port.bits, 0x12345678});

                return syscalls::handle_NtSetInformationFile(
                    context(), file, {emu.emu(), memory + 0x100}, memory + 0x600, 16, FileCompletionInformation
                );
            }

            NTSTATUS request(
                const ULONG code = 0x224023,
                const ULONG input_length = 24,
                const ULONG output_length = 8,
                const uint64_t output = 0
            )
            {
                emu.emu().write_memory<uint64_t>(memory + 0x900, 0x7171717171717171);

                io_device_context request{emu.emu()};
                request.vcpu = &emu.vcpu(0);
                request.io_status_block = {emu.emu(), memory + 0x100};
                request.io_control_code = code;
                request.input_buffer = memory + 0x700;
                request.input_buffer_length = input_length;
                request.output_buffer = output ? output : memory + 0x900;
                request.output_buffer_length = output_length;

                return emu.process.devices.get(control)->execute_ioctl(emu, request);
            }

            uint64_t information()
            {
                return emu.emu().read_memory<IO_STATUS_BLOCK<traits>>(memory + 0x100).Information;
            }

            handle result()
            {
                return emu.emu().read_memory<handle>(memory + 0x900);
            }
        };
    }

    TEST(DeviceEndpointTest, PcwRegistrationMatchesNativeErrors)
    {
        pcw_fixture f;
        EXPECT_EQ(f.request(), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.information(), 8u);
        EXPECT_EQ(f.result().bits, 0x7171717171717171u);
        EXPECT_EQ(f.request(0x224023, 23), static_cast<NTSTATUS>(0xC0000206));
        EXPECT_EQ(f.information(), 0u);
        EXPECT_EQ(f.request(0x224023, 24, 7), static_cast<NTSTATUS>(0xC0000206));
        EXPECT_EQ(f.information(), 0u);
        EXPECT_EQ(f.request(0x22407F), static_cast<NTSTATUS>(0xC0000010));
        EXPECT_EQ(f.information(), 0u);
        ASSERT_EQ(f.associate(), STATUS_SUCCESS);

        f.emu.emu().write_memory<uint16_t>(f.memory + 0x700, 0);
        EXPECT_EQ(f.request(), static_cast<NTSTATUS>(0xC0000206));
        EXPECT_EQ(f.information(), 8u);

        f.emu.emu().write_memory<uint16_t>(f.memory + 0x700, 76);
        f.emu.emu().write_memory<uint64_t>(f.memory + 0x710, 0x12345678);

        EXPECT_EQ(f.request(), STATUS_INVALID_HANDLE);

        f.emu.emu().write_memory(f.memory + 0x710, f.port);
        EXPECT_EQ(f.request(), STATUS_OBJECT_TYPE_MISMATCH);
        EXPECT_EQ(f.information(), 8u);
        EXPECT_EQ(f.result().bits, 0x7171717171717171u);
        EXPECT_EQ(f.emu.process.pcw_registrations.size(), 0u);
        EXPECT_EQ(f.emu.process.io_completions.get(f.port)->ref_count, 2u);
    }

    TEST(DeviceEndpointTest, PcwRegistrationOwnsNameAndCompletionUntilFinalClose)
    {
        pcw_fixture f;
        ASSERT_EQ(f.associate(), STATUS_SUCCESS);
        ASSERT_EQ(f.request(), STATUS_SUCCESS);
        EXPECT_EQ(f.information(), 8u);

        const auto registration = f.result();
        const auto* value = f.emu.process.pcw_registrations.get(registration);

        ASSERT_NE(value, nullptr);
        EXPECT_EQ(value->completion_key, 0x12345678u);
        ASSERT_EQ(value->counter_name.size(), 76u);
        EXPECT_EQ(value->counter_name.front(), '{');

        f.emu.emu().write_memory<uint16_t>(f.memory + 0x800, u'!');
        EXPECT_EQ(value->counter_name.front(), '{');

        // The port outlives its handle through the registration, so it is looked at as the object it is.
        const auto port_reference = f.emu.process.reference_of(f.port);

        const auto port = [&] {
            return f.emu.process.io_completions.get_by_index(port_reference.index);
        };

        ASSERT_NE(port(), nullptr);
        EXPECT_TRUE(port()->queue.empty());
        EXPECT_EQ(port()->ref_count, 3u);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.file), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.port), STATUS_SUCCESS);
        ASSERT_NE(port(), nullptr);
        EXPECT_EQ(port()->ref_count, 1u);

        const auto second = f.emu.process.pcw_registrations.duplicate(registration);
        ASSERT_TRUE(second);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), registration), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.io_completions.size(), 1u);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), *second), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.io_completions.size(), 0u);
        EXPECT_EQ(f.emu.process.pcw_registrations.size(), 0u);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), registration), STATUS_INVALID_HANDLE);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.control), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.devices.size(), 0u);
    }

    TEST(DeviceEndpointTest, PcwRegistrationSnapshotPreservesLifetimeAndRejectsOldLayout)
    {
        pcw_fixture f;
        ASSERT_EQ(f.associate(), STATUS_SUCCESS);
        ASSERT_EQ(f.request(), STATUS_SUCCESS);

        const auto registration = f.result();

        f.emu.device_endpoints.clear();

        utils::buffer_serializer state;
        f.emu.serialize(state);

        auto restored = create_emulator(emulator_settings{.use_relative_time = true});
        utils::buffer_deserializer reader{state};

        restored.deserialize(reader);

        const auto* value = restored.process.pcw_registrations.get(registration);
        ASSERT_NE(value, nullptr);
        EXPECT_EQ(value->counter_name, f.emu.process.pcw_registrations.get(registration)->counter_name);
        EXPECT_EQ(value->completion_key, 0x12345678u);

        const syscall_context context{
            .win_emu = restored,
            .emu = restored.vcpu(0).cpu,
            .vcpu = restored.vcpu(0),
            .proc = restored.process,
        };

        EXPECT_EQ(syscalls::handle_NtClose(context, f.file), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(context, f.port), STATUS_SUCCESS);
        EXPECT_EQ(restored.process.io_completions.size(), 1u);
        EXPECT_EQ(syscalls::handle_NtClose(context, registration), STATUS_SUCCESS);
        EXPECT_EQ(restored.process.io_completions.size(), 0u);
        EXPECT_EQ(restored.process.pcw_registrations.size(), 0u);

        auto old = state.get_buffer();

        // Locate the model family independently of later version increments.
        // Version 0x17 predates PCW registrations and must remain rejected.
        const uint32_t family = 0x4b434e47;
        const auto* first = reinterpret_cast<const std::byte*>(&family);
        const auto marker = std::search(old.begin(), old.end(), first, first + sizeof(family));

        ASSERT_NE(marker, old.end());
        ASSERT_GE(std::distance(old.begin(), marker), 4);
        ASSERT_EQ(std::search(marker + sizeof(family), old.end(), first, first + sizeof(family)), old.end());

        *(marker - 4) = std::byte{0x17};

        utils::buffer_deserializer old_reader{old};
        EXPECT_THROW(restored.deserialize(old_reader), std::runtime_error);
    }

    TEST(DeviceEndpointTest, PcwRegistrationRejectsInvalidMemoryAndUnknownOperations)
    {
        pcw_fixture f;
        ASSERT_EQ(f.associate(), STATUS_SUCCESS);
        EXPECT_EQ(f.request(0x224023, 24, 8, 0x7FFF00000000), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(f.information(), 0u);

        f.emu.memory.protect_memory(f.memory + 0x2000, 0x1000, memory_permission::read);
        EXPECT_EQ(f.request(0x224023, 24, 8, f.memory + 0x2000), STATUS_ACCESS_VIOLATION);

        f.emu.emu().write_memory<uint64_t>(f.memory + 0x708, 0x7FFF00000000);
        EXPECT_EQ(f.request(), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(f.information(), 8u);
        EXPECT_EQ(f.emu.process.io_completions.get(f.port)->ref_count, 2u);
        EXPECT_EQ(f.emu.process.pcw_registrations.size(), 0u);
        EXPECT_THROW(f.request(0x224027), std::runtime_error);

        f.emu.process.is_wow64_process = true;
        EXPECT_THROW(f.request(), std::runtime_error);
    }

    TEST(DeviceEndpointTest, CreatePreservesArgumentsAndStatus)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 1u);

        const auto& request = f.requests.front();
        EXPECT_EQ(request.desired_access, 0xC0100080u);
        EXPECT_EQ(request.share_access, 3u);
        EXPECT_EQ(request.options, 0x60u);
        EXPECT_EQ(request.disposition, 1u);
        EXPECT_EQ(request.thread_id, 8u);
        EXPECT_EQ(request.process_id, f.emu.process.process_id);
        EXPECT_EQ(request.requestor_mode, 1u);
        EXPECT_EQ(request.io_status_block, f.memory + 0x100);
        EXPECT_EQ(f.registration->active_files, 1u);

        const auto status = f.emu.emu().read_memory<IO_STATUS_BLOCK<traits>>(f.memory + 0x100);
        EXPECT_EQ(status.Status, STATUS_SUCCESS);
        EXPECT_EQ(status.Information, 1u);
        EXPECT_EQ(f.close(), STATUS_SUCCESS);
        EXPECT_EQ(f.registration->active_files, 0u);
        EXPECT_EQ(f.registration->abandoned_files, 0u);
    }

    TEST(DeviceEndpointTest, ConfiguredProcessOwnsCreateCleanupAndClose)
    {
        endpoint_fixture f{500};
        EXPECT_EQ(f.thread.teb64->read().ClientId.UniqueProcess, 500u);
        ASSERT_EQ(f.open(), STATUS_SUCCESS);
        ASSERT_EQ(f.close(), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 3u);

        for (const auto& request : f.requests)
        {
            EXPECT_EQ(request.process_id, 500u);
            EXPECT_EQ(request.thread_id, 8u);
        }
    }

    TEST(DeviceEndpointTest, FailedCreateDoesNotPublishHandle)
    {
        endpoint_fixture f;
        f.create_status = STATUS_ACCESS_DENIED;
        f.emu.emu().write_memory<uint64_t>(f.memory, 0x12345678);

        EXPECT_EQ(f.open(), STATUS_ACCESS_DENIED);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory), 0x12345678u);
        EXPECT_EQ(f.registration->active_files, 0u);
    }

    TEST(DeviceEndpointTest, InvalidOutputStopsBeforeBackend)
    {
        endpoint_fixture f;
        EXPECT_EQ(f.open(0x7FFF00000000), STATUS_ACCESS_VIOLATION);
        EXPECT_TRUE(f.requests.empty());

        f.emu.memory.protect_memory(f.memory + 0x2000, 0x1000, memory_permission::read);
        EXPECT_EQ(f.open(f.memory + 0x2000), STATUS_ACCESS_VIOLATION);
        EXPECT_TRUE(f.requests.empty());
    }

    TEST(DeviceEndpointTest, CaseInsensitiveAliasAndWow64Boundary)
    {
        endpoint_fixture f;
        f.set_name(u"\\??\\fIxTuRe");

        EXPECT_EQ(f.open(), STATUS_SUCCESS);
        EXPECT_EQ(f.close(), STATUS_SUCCESS);

        f.emu.process.is_wow64_process = true;
        EXPECT_EQ(f.open(), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(f.requests.size(), 3u);
    }

    TEST(DeviceEndpointTest, FinalReferenceRunsCleanupThenClose)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        const auto second = f.emu.process.devices.duplicate(f.opened_handle());
        ASSERT_TRUE(second.has_value());
        EXPECT_EQ(f.close(), STATUS_SUCCESS);
        EXPECT_EQ(f.requests.size(), 1u);
        EXPECT_EQ(f.registration->active_files, 1u);

        f.cleanup_status = STATUS_ACCESS_DENIED;
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), *second), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 3u);
        EXPECT_EQ(f.requests[1].operation, device_endpoint_operation::cleanup);
        EXPECT_EQ(f.requests[2].operation, device_endpoint_operation::close);
        EXPECT_EQ(f.close(), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.requests.size(), 3u);
    }

    TEST(DeviceEndpointTest, CloseFailureRetainsOwnershipWithoutRepeatingCleanup)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        f.throw_close = true;
        EXPECT_THROW(f.close(), std::runtime_error);
        EXPECT_EQ(f.registration->active_files, 1u);
        ASSERT_NE(f.emu.process.devices.get(f.opened_handle()), nullptr);

        f.throw_close = false;
        EXPECT_EQ(f.close(), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 4u);
        EXPECT_EQ(f.requests[3].operation, device_endpoint_operation::close);
    }

    TEST(DeviceEndpointTest, ControlRetainsNeitherPointersAndSignalsCompletion)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        event e{};
        e.type = NotificationEvent;

        const auto notification = f.emu.process.events.store(std::move(e));
        io_device_context request{f.emu.emu()};

        request.vcpu = &f.emu.vcpu(0);
        request.io_control_code = 0x222003;
        request.input_buffer = f.memory + 0x700;
        request.input_buffer_length = 37;
        request.output_buffer = f.memory + 0x900;
        request.output_buffer_length = 53;
        request.io_status_block = {f.emu.emu(), f.memory + 0x100};
        request.event = f.emu.process.reference_of(notification);

        auto* device = f.emu.process.devices.get(f.opened_handle());
        ASSERT_EQ(device->execute_ioctl(f.emu, request), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 2u);
        EXPECT_EQ(f.requests[1].input_buffer, request.input_buffer);
        EXPECT_EQ(f.requests[1].output_buffer, request.output_buffer);
        EXPECT_EQ(f.requests[1].context, 17u);
        EXPECT_EQ(request.io_status_block.read().Information, 7u);
        EXPECT_TRUE(f.emu.process.events.get(notification)->is_signaled());
        EXPECT_EQ(f.close(), STATUS_SUCCESS);
    }

    TEST(DeviceEndpointTest, PendingAndUnownedSuccessAreRejected)
    {
        auto registration = std::make_shared<device_endpoint_registration>();

        registration->dispatch = [](const auto&) {
            return device_endpoint_reply{.status = STATUS_PENDING};
        };

        EXPECT_THROW(open_device_endpoint(registration, {}), std::runtime_error);

        registration->dispatch = [](const auto&) {
            return device_endpoint_reply{.status = STATUS_SUCCESS};
        };

        EXPECT_THROW(open_device_endpoint(registration, {}), std::runtime_error);
        EXPECT_EQ(registration->active_files, 0u);
    }

    TEST(DeviceEndpointTest, SnapshotRefusesToLoseExternalState)
    {
        endpoint_fixture f;
        utils::buffer_serializer data;

        EXPECT_THROW(f.emu.serialize(data), std::runtime_error);
        EXPECT_THROW(f.emu.save_snapshot(), std::runtime_error);
        EXPECT_THROW(f.emu.restore_snapshot(), std::runtime_error);

        utils::buffer_deserializer reader{data};
        EXPECT_THROW(f.emu.deserialize(reader), std::runtime_error);
    }

    TEST(DeviceEndpointTest, ChangedContextDoesNotCompleteControlOrClose)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        f.registration->dispatch = [](const auto& request) {
            return device_endpoint_reply{.status = STATUS_SUCCESS, .context = request.context + 1};
        };

        io_device_context request{f.emu.emu()};
        request.vcpu = &f.emu.vcpu(0);
        request.io_control_code = 0x222003;
        request.io_status_block = {f.emu.emu(), f.memory + 0x100};
        request.io_status_block.write({.Status = STATUS_NOT_SUPPORTED, .Information = 73});

        auto* device = f.emu.process.devices.get(f.opened_handle());
        EXPECT_THROW(device->io_control(f.emu, request), std::runtime_error);
        EXPECT_EQ(request.io_status_block.read().Status, STATUS_NOT_SUPPORTED);
        EXPECT_EQ(request.io_status_block.read().Information, 73u);
        EXPECT_THROW(f.close(), std::runtime_error);
        EXPECT_EQ(f.registration->active_files, 1u);
        ASSERT_NE(f.emu.process.devices.get(f.opened_handle()), nullptr);

        f.registration->dispatch = [](const auto& request) {
            return device_endpoint_reply{.status = STATUS_SUCCESS, .context = request.context};
        };

        EXPECT_EQ(f.close(), STATUS_SUCCESS);
        EXPECT_EQ(f.registration->active_files, 0u);
    }

    TEST(DeviceEndpointTest, UnclosedFileIsAccountedAsAbandoned)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);
        EXPECT_TRUE(f.emu.process.devices.erase(f.opened_handle()));
        EXPECT_EQ(f.registration->active_files, 0u);
        EXPECT_EQ(f.registration->abandoned_files, 1u);
    }

    TEST(DeviceEndpointTest, FatalSyscallsCloseEndpointAndNotifyBeforeCommittingExit)
    {
        for (const bool hard_error : {false, true})
        {
            endpoint_fixture f;
            ASSERT_EQ(f.open(), STATUS_SUCCESS);
            ASSERT_TRUE(f.emu.process.devices.duplicate(f.opened_handle()).has_value());

            unsigned observed = 0;

            f.emu.callbacks.on_process_exit_request = [&](emulator_thread& caller, NTSTATUS status) {
                EXPECT_EQ(&caller, &f.thread);
                EXPECT_EQ(status, STATUS_FAIL_FAST_EXCEPTION);
                EXPECT_FALSE(f.emu.process.exit_status.has_value());
                EXPECT_EQ(f.registration->active_files, 0u);
                EXPECT_EQ(f.registration->abandoned_files, 0u);

                ++observed;
            };

            if (hard_error)
            {
                EXPECT_EQ(
                    syscalls::handle_NtRaiseHardError(
                        f.context(), STATUS_FAIL_FAST_EXCEPTION, 0, 0, 0, OptionOk, {f.emu.emu(), nullptr}
                    ),
                    STATUS_SUCCESS
                );
            }
            else
            {
                const emulator_object<EMU_EXCEPTION_RECORD<traits>> record{f.emu.emu(), f.memory + 0x1000};
                EMU_EXCEPTION_RECORD<traits> value{};

                value.ExceptionCode = STATUS_FAIL_FAST_EXCEPTION;
                record.write(value);

                // The raising context is read before the first-chance decision, so it has to be mapped.
                const emulator_object<CONTEXT64> raising_context{f.emu.emu(), f.memory + 0x1800};
                raising_context.write(CONTEXT64{});

                EXPECT_EQ(
                    syscalls::handle_NtRaiseException(f.context(), record, raising_context, false), STATUS_SUCCESS
                );
            }

            EXPECT_EQ(observed, 1u);
            EXPECT_EQ(f.thread.exit_status, STATUS_FAIL_FAST_EXCEPTION);
            EXPECT_EQ(f.emu.process.exit_status, STATUS_FAIL_FAST_EXCEPTION);
        }
    }

    TEST(DeviceEndpointTest, FatalExitRetainsFailureUntilEndpointCloseCanComplete)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        f.throw_close = true;

        unsigned observed = 0;

        f.emu.callbacks.on_process_exit_request = [&](emulator_thread&, NTSTATUS status) {
            EXPECT_EQ(status, STATUS_FAIL_FAST_EXCEPTION);

            ++observed;
        };

        EXPECT_THROW(f.emu.terminate_current_process(f.emu.vcpu(0), STATUS_FAIL_FAST_EXCEPTION), std::runtime_error);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_FALSE(f.thread.exit_status.has_value());
        EXPECT_EQ(f.registration->active_files, 1u);
        EXPECT_EQ(observed, 0u);

        f.throw_close = false;
        f.emu.terminate_current_process(f.emu.vcpu(0), STATUS_FAIL_FAST_EXCEPTION);

        EXPECT_EQ(observed, 1u);
        EXPECT_EQ(f.registration->active_files, 0u);
        EXPECT_EQ(f.registration->abandoned_files, 0u);
        EXPECT_EQ(f.emu.process.exit_status, STATUS_FAIL_FAST_EXCEPTION);
    }

    TEST(DeviceEndpointTest, ProcessExitClosesDuplicatedEndpointBeforeObserver)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);
        ASSERT_TRUE(f.emu.process.devices.duplicate(f.opened_handle()).has_value());

        unsigned observed = 0;

        f.emu.callbacks.on_process_exit_request = [&](emulator_thread& caller, NTSTATUS status) {
            EXPECT_EQ(&caller, &f.thread);
            EXPECT_EQ(status, 120);
            EXPECT_FALSE(f.emu.process.exit_status.has_value());
            EXPECT_EQ(f.registration->active_files, 0u);
            EXPECT_EQ(f.registration->abandoned_files, 0u);
            EXPECT_EQ(f.emu.process.devices.get(f.opened_handle()), nullptr);
            EXPECT_EQ(f.requests.size(), 3u);

            ++observed;
        };

        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 120), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.exit_status, 120);
        EXPECT_EQ(observed, 1u);
    }

    TEST(DeviceEndpointTest, ProcessExitCloseFailureRetainsReferenceAndCleanupProgress)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);
        ASSERT_TRUE(f.emu.process.devices.duplicate(f.opened_handle()).has_value());

        f.throw_close = true;

        unsigned observed = 0;

        f.emu.callbacks.on_process_exit_request = [&](emulator_thread&, NTSTATUS) {
            ++observed;
        };

        EXPECT_THROW(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 120), std::runtime_error);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_EQ(observed, 0u);
        ASSERT_NE(f.emu.process.devices.get(f.opened_handle()), nullptr);
        EXPECT_EQ(f.emu.process.devices.get(f.opened_handle())->ref_count, 2u);
        EXPECT_EQ(f.registration->active_files, 1u);
        ASSERT_EQ(f.requests.size(), 3u);

        f.throw_close = false;
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 120), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 4u);
        EXPECT_EQ(f.requests.back().operation, device_endpoint_operation::close);
        EXPECT_EQ(observed, 1u);
        EXPECT_EQ(f.registration->active_files, 0u);
        EXPECT_EQ(f.registration->abandoned_files, 0u);
    }

    TEST(DeviceEndpointTest, ProcessExitPendingCleanupStopsBeforeCloseOrExit)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        f.cleanup_status = STATUS_PENDING;

        f.emu.callbacks.on_process_exit_request = [](emulator_thread&, NTSTATUS) {
            FAIL() << "Pending cleanup committed exit";
        };

        EXPECT_THROW(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), std::runtime_error);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_EQ(f.registration->active_files, 1u);
        ASSERT_EQ(f.requests.size(), 2u);
        EXPECT_EQ(f.requests.back().operation, device_endpoint_operation::cleanup);

        f.cleanup_status = STATUS_SUCCESS;

        f.emu.callbacks.on_process_exit_request = [](emulator_thread&, NTSTATUS) {
        };

        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), STATUS_SUCCESS);
        ASSERT_EQ(f.requests.size(), 4u);
        EXPECT_EQ(f.requests[2].operation, device_endpoint_operation::cleanup);
        EXPECT_EQ(f.requests[3].operation, device_endpoint_operation::close);
    }

    TEST(DeviceEndpointTest, NullOrForeignProcessDoesNotCloseEndpoint)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), handle{}, 7), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), make_handle(0x12345678), 7), STATUS_NOT_SUPPORTED);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_EQ(f.requests.size(), 1u);
        EXPECT_EQ(f.registration->active_files, 1u);
        EXPECT_EQ(f.close(), STATUS_SUCCESS);
    }

    TEST(DeviceEndpointTest, ProcessExitObserverFailureDoesNotRepeatClosedFile)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        f.emu.callbacks.on_process_exit_request = [](emulator_thread&, NTSTATUS) {
            throw std::runtime_error("observer failure");
        };

        EXPECT_THROW(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), std::runtime_error);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_EQ(f.registration->active_files, 0u);
        EXPECT_EQ(f.requests.size(), 3u);

        f.emu.callbacks.on_process_exit_request = [](emulator_thread&, NTSTATUS) {
        };

        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), STATUS_SUCCESS);
        EXPECT_EQ(f.requests.size(), 3u);
    }

    TEST(DeviceEndpointTest, ProcessExitRejectsWow64BeforeChangingFileOwnership)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        f.emu.process.is_wow64_process = true;
        EXPECT_THROW(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), std::runtime_error);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_EQ(f.requests.size(), 1u);
        EXPECT_EQ(f.registration->active_files, 1u);

        f.emu.process.is_wow64_process = false;
        EXPECT_EQ(f.close(), STATUS_SUCCESS);
    }

    TEST(DeviceEndpointTest, ProcessExitRejectsReentrantCloseAndReleasesGuard)
    {
        endpoint_fixture f;
        ASSERT_EQ(f.open(), STATUS_SUCCESS);

        const auto dispatch = f.registration->dispatch;

        f.registration->dispatch = [&](const auto& request) {
            if (request.operation == device_endpoint_operation::cleanup)
            {
                f.close();
            }

            return dispatch(request);
        };

        EXPECT_THROW(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), std::runtime_error);
        EXPECT_FALSE(f.emu.process.exit_status.has_value());
        EXPECT_EQ(f.registration->active_files, 1u);

        f.registration->dispatch = dispatch;
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(f.context(), CURRENT_PROCESS, 7), STATUS_SUCCESS);
        EXPECT_EQ(f.requests.size(), 3u);
        EXPECT_EQ(f.registration->abandoned_files, 0u);
    }
}
