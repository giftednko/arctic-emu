#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>
#include <devices/device_endpoint.hpp>
#include <algorithm>

namespace sogen::syscalls
{
    NTSTATUS handle_NtTerminateThread(const syscall_context&, handle, NTSTATUS);
    NTSTATUS handle_NtTerminateProcess(const syscall_context&, handle, NTSTATUS);
}

namespace sogen::test
{
    TEST(LifecycleObservationTest, ExecutedFastFailRetiresEveryThreadThroughLifecycle)
    {
        for (const bool with_sibling : {false, true})
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            auto* caller = emu.vcpu(0).active_thread;
            emulator_thread* sibling = nullptr;

            if (with_sibling)
            {
                const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, true);
                sibling = emu.process.threads.get(h);

                ASSERT_NE(sibling, nullptr);
            }

            const auto code = emu.memory.allocate_memory(4096, memory_permission::all);

            // mov ecx, 7; int 29h; int 3. The breakpoint must never execute.
            constexpr std::array<uint8_t, 8> bytes{0xB9, 7, 0, 0, 0, 0xCD, 0x29, 0xCC};

            emu.emu().write_memory(code, bytes.data(), bytes.size());
            emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);

            unsigned fast_fails = 0;
            unsigned process_exits = 0;
            unsigned thread_exits = 0;

            emu.callbacks.on_fast_fail = [&](uint32_t reason) {
                EXPECT_EQ(reason, 7u);
                EXPECT_FALSE(emu.process.exit_status.has_value());

                ++fast_fails;
            };

            emu.callbacks.on_process_exit_request = [&](emulator_thread& actor, NTSTATUS status) {
                EXPECT_EQ(&actor, caller);
                EXPECT_EQ(status, STATUS_FAIL_FAST_EXCEPTION);
                EXPECT_FALSE(emu.process.exit_status.has_value());
                EXPECT_EQ(emu.process.get_live_thread_count(), 1u);

                if (sibling)
                {
                    EXPECT_EQ(sibling->exit_status, STATUS_FAIL_FAST_EXCEPTION);
                }

                ++process_exits;
            };

            emu.callbacks.on_thread_terminated = [&](handle, emulator_thread& thread) {
                EXPECT_EQ(thread.exit_status, STATUS_FAIL_FAST_EXCEPTION);

                ++thread_exits;
            };

            emu.start(10);
            EXPECT_EQ(fast_fails, 1u);
            EXPECT_EQ(process_exits, 1u);
            EXPECT_EQ(thread_exits, with_sibling ? 2u : 1u);
            EXPECT_EQ(emu.process.get_live_thread_count(), 0u);
            EXPECT_EQ(emu.process.exit_status, STATUS_FAIL_FAST_EXCEPTION);
            EXPECT_EQ(caller->exit_status, STATUS_FAIL_FAST_EXCEPTION);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), code + 7);
        }
    }

    TEST(LifecycleObservationTest, PrepareInactiveThreadPreservesCallerWithoutExecutionOrCallbacks)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0x10000, 0x1234, 0x100000, 0, false);
        auto* target = emu.process.threads.get(h);

        ASSERT_NE(target, nullptr);

        auto* caller = emu.vcpu(0).active_thread;
        const auto caller_setup = caller->setup_done;
        const auto registers = emu.vcpu(0).x64_cpu().save_registers();
        const auto instructions = emu.get_executed_instructions();

        emu.callbacks.on_thread_resume = [](uint32_t) {
            FAIL() << "Preparation scheduled a thread";
        };

        emu.callbacks.on_thread_switch = [](emulator_thread&, emulator_thread&) {
            FAIL() << "Preparation switched a thread";
        };

        emu.prepare_external_thread_context(h.bits, target->id);
        EXPECT_TRUE(target->setup_done);
        EXPECT_EQ(target->executed_instructions, 0u);
        EXPECT_EQ(emu.get_executed_instructions(), instructions);
        EXPECT_EQ(emu.vcpu(0).active_thread, caller);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), registers);
        EXPECT_EQ(caller->setup_done, caller_setup);
    }

    TEST(LifecycleObservationTest, PrepareThreadReusesOwnedSchedulerLockAndRetainsFirstResume)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0x10000, 0x1234, 0x100000, 0, false);
        auto* target = emu.process.threads.get(h);

        ASSERT_NE(target, nullptr);

        unsigned resumed = 0;

        emu.callbacks.on_thread_resume = [&](uint32_t id) {
            EXPECT_EQ(id, target->id);
            EXPECT_TRUE(target->setup_done);
            EXPECT_EQ(target->executed_instructions, 0u);

            ++resumed;
        };

        emu.with_external_apc_queue([&]() { emu.prepare_external_thread_context(h.bits, target->id); });
        EXPECT_EQ(resumed, 0u);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), target->id));
        EXPECT_EQ(resumed, 1u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), emu.process.ldr_initialize_thunk);
    }

    TEST(LifecycleObservationTest, PrepareThreadRejectsStaleIdentityActiveAndIneligibleTargets)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0x10000, 0, 0x100000, 0, false);
        auto* target = emu.process.threads.get(h);

        ASSERT_NE(target, nullptr);

        const auto registers = emu.vcpu(0).x64_cpu().save_registers();

        EXPECT_THROW(emu.prepare_external_thread_context(0, target->id), std::invalid_argument);
        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id + 4), std::invalid_argument);

        const auto* caller = emu.vcpu(0).active_thread;
        const auto caller_h = emu.process.thread_handles_by_id.at(caller->id);

        EXPECT_THROW(emu.prepare_external_thread_context(caller_h.bits, caller->id), std::invalid_argument);

        target->suspended = 1;
        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id), std::invalid_argument);

        target->suspended = 0;
        target->exit_status = 42;

        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id), std::invalid_argument);

        target->exit_status.reset();
        target->pending_status = STATUS_SUCCESS;

        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id), std::invalid_argument);

        target->pending_status.reset();
        target->executed_instructions = 1;

        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id), std::invalid_argument);
        EXPECT_FALSE(target->setup_done);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), registers);
    }

    TEST(LifecycleObservationTest, PreparationFailureRestoresCallerAndCannotBeRetried)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0x10000, 0, 0x100000, 0, false);
        auto* target = emu.process.threads.get(h);

        ASSERT_NE(target, nullptr);

        auto* caller = emu.vcpu(0).active_thread;
        const auto registers = emu.vcpu(0).x64_cpu().save_registers();

        target->gs_segment.reset();
        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id), std::runtime_error);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), registers);
        EXPECT_EQ(emu.vcpu(0).active_thread, caller);
        EXPECT_EQ(target->executed_instructions, 0u);
        EXPECT_THROW(emu.prepare_external_thread_context(h.bits, target->id), std::invalid_argument);
    }

    TEST(LifecycleObservationTest, ResumeObservesSelectedInitializedUnexecutedThread)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0x10000, 0x1234, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(h);

        ASSERT_NE(thread, nullptr);

        unsigned calls = 0;

        emu.callbacks.on_thread_resume = [&](uint32_t id) {
            EXPECT_EQ(id, thread->id);
            EXPECT_EQ(emu.vcpu(0).active_thread, thread);
            EXPECT_TRUE(thread->setup_done);
            EXPECT_EQ(thread->executed_instructions, 0u);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), emu.process.ldr_initialize_thunk);

            ++calls;
        };

        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(calls, 1u);
        EXPECT_EQ(thread->executed_instructions, 0u);
    }

    TEST(LifecycleObservationTest, SuspendedAndTerminatedThreadsCannotResume)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(h);

        ASSERT_NE(thread, nullptr);

        emu.callbacks.on_thread_resume = [](uint32_t) {
            FAIL() << "Ineligible target resumed";
        };

        thread->suspended = 1;
        EXPECT_FALSE(emu.activate_thread(emu.vcpu(0), thread->id));

        thread->suspended = 0;
        thread->exit_status = 42;

        EXPECT_FALSE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_FALSE(thread->setup_done);
        EXPECT_EQ(thread->executed_instructions, 0u);
    }

    TEST(LifecycleObservationTest, ResumeFailurePreventsInitialInstructionAndRetryBypass)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        const auto before = emu.get_executed_instructions();
        unsigned calls = 0;

        emu.callbacks.on_thread_resume = [&](uint32_t id) {
            EXPECT_EQ(id, thread->id);

            ++calls;

            throw std::runtime_error("Owned startup boundary");
        };

        EXPECT_THROW(emu.start(1), std::runtime_error);
        EXPECT_THROW(emu.start(1), std::runtime_error);
        EXPECT_EQ(calls, 2u);
        EXPECT_EQ(emu.get_executed_instructions(), before);
        EXPECT_EQ(thread->executed_instructions, 0u);
    }

    TEST(LifecycleObservationTest, CreationExposesInitializedTebBeforeThreadRuns)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        unsigned observed = 0;

        emu.callbacks.on_thread_create = [&](handle h, emulator_thread& thread) {
            EXPECT_EQ(emu.process.threads.get(h), &thread);
            EXPECT_FALSE(thread.setup_done);
            ASSERT_TRUE(thread.teb64.has_value());
            EXPECT_EQ(thread.teb64->read().ClientId.UniqueProcess, emu.process.process_id);
            EXPECT_EQ(thread.teb64->read().ClientId.UniqueThread, thread.id);

            ++observed;
        };

        emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        EXPECT_EQ(observed, 1u);
    }

    TEST(LifecycleObservationTest, ExplicitExitPreservesHandleAndReportsOnce)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(h);

        ASSERT_NE(thread, nullptr);

        std::vector<unsigned> events;

        emu.callbacks.on_thread_terminate_request = [&](handle value, emulator_thread& subject, NTSTATUS status) {
            EXPECT_EQ(value, h);
            EXPECT_EQ(&subject, thread);
            EXPECT_FALSE(subject.exit_status.has_value());
            EXPECT_EQ(status, 42);

            events.push_back(1);
        };

        emu.callbacks.on_thread_terminated = [&](handle value, emulator_thread& subject) {
            EXPECT_EQ(value, h);
            EXPECT_EQ(subject.exit_status, 42);

            events.push_back(2);
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtTerminateThread(c, h, 42), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtTerminateThread(c, h, 99), STATUS_SUCCESS);
        EXPECT_EQ(thread->exit_status, 42);
        EXPECT_EQ(events, (std::vector<unsigned>{1, 2}));
    }

    TEST(LifecycleObservationTest, BulkExitReportsEachOtherLiveThread)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto first = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        const auto second = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        std::vector<handle> before;
        std::vector<handle> after;

        emu.callbacks.on_thread_terminate_request = [&](handle h, emulator_thread& thread, NTSTATUS status) {
            EXPECT_EQ(emu.process.threads.get(h), &thread);
            EXPECT_FALSE(thread.exit_status.has_value());
            EXPECT_EQ(status, 7);

            before.push_back(h);
        };

        emu.callbacks.on_thread_terminated = [&](handle h, emulator_thread& thread) {
            EXPECT_EQ(thread.exit_status, 7);

            after.push_back(h);
        };

        emu.callbacks.on_process_exit_request = [&](emulator_thread&, NTSTATUS) {
            FAIL() << "Bulk thread exit is not process exit";
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, handle{}, 7), STATUS_SUCCESS);
        EXPECT_EQ(emu.process.termination_status, 7);
        EXPECT_EQ(before, (std::vector<handle>{first, second}));
        EXPECT_EQ(after, before);
        EXPECT_FALSE(emu.vcpu(0).active_thread->exit_status.has_value());
        EXPECT_FALSE(emu.process.exit_status.has_value());
        EXPECT_EQ(emu.process.get_live_thread_count(), 1u);
    }

    TEST(LifecycleObservationTest, RepeatedNullTerminationUsesFirstStatus)
    {
        for (const NTSTATUS first_status : {0, 7})
        {
            auto emu = create_sample_emulator();
            emu.setup_process_if_necessary();

            unsigned observed = 0;

            emu.callbacks.on_process_exit_request = [&](emulator_thread&, NTSTATUS status) {
                EXPECT_EQ(status, first_status);
                EXPECT_FALSE(emu.process.exit_status.has_value());

                ++observed;
            };

            const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
            EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, handle{}, first_status), STATUS_SUCCESS);
            EXPECT_FALSE(emu.process.exit_status.has_value());
            EXPECT_EQ(observed, 0u);
            EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, handle{}, 9), STATUS_SUCCESS);
            EXPECT_EQ(emu.process.exit_status, first_status);
            EXPECT_EQ(observed, 1u);
        }
    }

    TEST(LifecycleObservationTest, ExplicitCurrentProcessRequestUsesItsOwnStatus)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, handle{}, 7), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, CURRENT_PROCESS, 11), STATUS_SUCCESS);
        EXPECT_EQ(emu.process.exit_status, 11);
    }

    TEST(LifecycleObservationTest, TerminationStatusSurvivesStateRoundTrip)
    {
        for (const NTSTATUS status : {0, 7})
        {
            auto emu = create_empty_emulator();
            emu.process.termination_status = status;

            utils::buffer_serializer saved{};
            emu.serialize(saved);

            auto restored = create_empty_emulator();
            utils::buffer_deserializer reader{saved};

            restored.deserialize(reader);
            EXPECT_EQ(restored.process.termination_status, status);
            EXPECT_FALSE(restored.process.exit_status.has_value());
        }
    }

    TEST(LifecycleObservationTest, SnapshotWithoutTerminationModelIsRejected)
    {
        auto emu = create_empty_emulator();
        utils::buffer_serializer saved{};

        emu.serialize(saved);

        auto bytes = saved.get_buffer();

        // Locate the model family independently of later version increments.
        // Version 8 predates the termination model and must remain rejected.
        const uint32_t family = 0x4b434e47;
        const auto* first = reinterpret_cast<const std::byte*>(&family);
        const auto marker = std::search(bytes.begin(), bytes.end(), first, first + sizeof(family));

        ASSERT_NE(marker, bytes.end());
        ASSERT_GE(std::distance(bytes.begin(), marker), 4);
        ASSERT_EQ(std::search(marker + sizeof(family), bytes.end(), first, first + sizeof(family)), bytes.end());

        *(marker - 4) = std::byte{8};

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{bytes};

        EXPECT_THROW(restored.deserialize(reader), std::runtime_error);
    }

    TEST(LifecycleObservationTest, RejectedThreadRequestLeavesSelectedThreadAlive)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);

        emu.callbacks.on_thread_terminate_request = [](handle, emulator_thread&, NTSTATUS) {
            throw std::runtime_error("blocked");
        };

        emu.callbacks.on_thread_terminated = [](handle, emulator_thread&) {
            FAIL() << "Unexpected committed exit";
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_THROW(syscalls::handle_NtTerminateThread(c, h, 5), std::runtime_error);
        EXPECT_FALSE(emu.process.threads.get(h)->exit_status.has_value());
        EXPECT_EQ(emu.process.get_live_thread_count(), 2u);
    }

    TEST(LifecycleObservationTest, CurrentThreadExitRetainsNullSyscallHandle)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* initial = emu.vcpu(0).active_thread;
        unsigned observed = 0;

        emu.callbacks.on_thread_terminated = [&](handle h, emulator_thread& thread) {
            EXPECT_EQ(h.bits, 0u);
            EXPECT_EQ(&thread, initial);
            EXPECT_EQ(thread.exit_status, 3);

            ++observed;
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        const auto status = emu.dispatch_on_cpu(emu.vcpu(0).cpu, [&] {
            return syscalls::handle_NtTerminateThread(c, handle{}, 3);
        });

        EXPECT_EQ(status, STATUS_SUCCESS);
        EXPECT_EQ(observed, 1u);
    }

    TEST(LifecycleObservationTest, ProcessRequestIsObservedBeforeExitStatus)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        unsigned observed = 0;

        emu.callbacks.on_process_exit_request = [&](emulator_thread& caller, NTSTATUS status) {
            EXPECT_EQ(&caller, emu.vcpu(0).active_thread);
            EXPECT_EQ(status, 17);
            EXPECT_FALSE(emu.process.exit_status.has_value());
            EXPECT_FALSE(caller.exit_status.has_value());

            ++observed;
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, CURRENT_PROCESS, 17), STATUS_SUCCESS);
        EXPECT_EQ(emu.process.exit_status, 17);
        EXPECT_EQ(observed, 1u);
        EXPECT_EQ(emu.vcpu(0).active_thread->exit_status, 17);
    }

    TEST(LifecycleObservationTest, RejectedProcessRequestDoesNotCommitExit)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        emu.callbacks.on_process_exit_request = [](emulator_thread&, NTSTATUS) {
            throw std::runtime_error("pending cleanup");
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_THROW(syscalls::handle_NtTerminateProcess(c, GUEST_PROCESS_HANDLE, 4), std::runtime_error);
        EXPECT_FALSE(emu.process.exit_status.has_value());
        EXPECT_FALSE(emu.vcpu(0).active_thread->exit_status.has_value());
    }

    TEST(LifecycleObservationTest, UnsupportedTargetsDoNotNotify)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        emu.callbacks.on_thread_terminate_request = [](handle, emulator_thread&, NTSTATUS) {
            FAIL() << "Invalid thread notified";
        };

        emu.callbacks.on_process_exit_request = [](emulator_thread&, NTSTATUS) {
            FAIL() << "Invalid process notified";
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtTerminateThread(c, make_handle(0x12345678), 1), STATUS_INVALID_HANDLE);
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, make_handle(0x12345678), 1), STATUS_NOT_SUPPORTED);
        EXPECT_FALSE(emu.process.exit_status.has_value());
        EXPECT_FALSE(emu.process.termination_status.has_value());
    }

    TEST(LifecycleObservationTest, EndpointExitTerminatesOtherThreadsBeforeFileAndProcess)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto first = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        const auto second = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        std::vector<unsigned> order;
        auto registration = std::make_shared<device_endpoint_registration>();

        registration->dispatch = [&](const device_endpoint_request& request) {
            if (request.operation == device_endpoint_operation::cleanup)
            {
                EXPECT_EQ(emu.process.get_live_thread_count(), 1u);
                EXPECT_EQ(request.thread_id, emu.vcpu(0).thread().id);

                order.push_back(3);
            }

            if (request.operation == device_endpoint_operation::close)
            {
                order.push_back(4);
            }

            return device_endpoint_reply{.status = STATUS_SUCCESS, .context = 17};
        };

        emu.device_endpoints.emplace(u"\\??\\ExitFixture", registration);

        device_endpoint_request request{};
        request.operation = device_endpoint_operation::create;
        request.process_id = emu.process.process_id;
        request.thread_id = emu.vcpu(0).thread().id;

        auto opened = open_device_endpoint(registration, request);
        emu.process.devices.store(io_device_container(u"\\??\\ExitFixture", std::move(opened.device)));

        emu.callbacks.on_thread_terminated = [&](handle h, emulator_thread& target) {
            EXPECT_EQ(target.exit_status, 120);

            if (h == first)
            {
                order.push_back(1);
            }
            else
            {
                order.push_back(h == second ? 2 : 6);
            }
        };

        emu.callbacks.on_process_exit_request = [&](emulator_thread&, NTSTATUS status) {
            EXPECT_EQ(status, 120);
            EXPECT_EQ(emu.process.threads.get(first)->exit_status, 120);
            EXPECT_EQ(emu.process.threads.get(second)->exit_status, 120);
            EXPECT_EQ(registration->active_files, 0u);

            order.push_back(5);
        };

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, CURRENT_PROCESS, 120), STATUS_SUCCESS);
        EXPECT_EQ(order, (std::vector<unsigned>{1, 2, 3, 4, 5, 6}));
        EXPECT_EQ(emu.vcpu(0).thread().exit_status, 120);
        EXPECT_EQ(registration->abandoned_files, 0u);
    }
}
