#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtQueryInformationProcess(
        const syscall_context&,
        handle,
        uint32_t,
        uint64_t,
        uint32_t,
        emulator_object<uint32_t>
    );

    NTSTATUS handle_NtOpenProcess(
        const syscall_context&,
        emulator_object<handle>,
        ACCESS_MASK,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>,
        emulator_object<CLIENT_ID64>
    );
}

namespace sogen::test
{
    TEST(ProcessIdentityTest, ConfiguredProcessSurvivesSnapshotAndThreadsSkipItsId)
    {
        auto emu = create_sample_emulator(
            emulator_settings{
                .process_id = 332,
                .first_thread_id = 328,
                .disable_logging = true,
                .use_relative_time = true,
            }
        );

        emu.setup_process_if_necessary();

        auto* initial = emu.vcpu(0).active_thread;
        ASSERT_NE(initial, nullptr);
        EXPECT_EQ(initial->teb64->read().ClientId.UniqueProcess, 332u);
        EXPECT_EQ(initial->id, 328u);

        auto* desktop = emu.process.windows.get(emu.process.default_desktop_window_handle);
        ASSERT_NE(desktop, nullptr);
        EXPECT_EQ(desktop->guest.read().processId, 332u);

        utils::buffer_serializer data{};
        emu.serialize(data);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{data};

        restored.deserialize(reader);
        EXPECT_EQ(restored.process.process_id, 332u);
        EXPECT_EQ(restored.vcpu(0).active_thread->teb64->read().ClientId.UniqueProcess, 332u);

        for (const auto id : {336u, 340u})
        {
            const auto handle = restored.process.create_thread(restored.memory, 0, 0, 0x100000, 0, false);
            auto* thread = restored.process.threads.get(handle);

            ASSERT_NE(thread, nullptr);
            EXPECT_EQ(thread->id, id);
            EXPECT_EQ(thread->teb64->read().ClientId.UniqueProcess, 332u);
        }

        EXPECT_EQ(restored.process.spawned_thread_count, 3u);
    }

    TEST(ProcessIdentityTest, InvalidConfigurationAndReservedFinalIdPreserveAllocationState)
    {
        for (const uint32_t id : {0u, 1u, 3u, 5u, 8u, 0xffffffffu, STEAM_FAKE_PROCESS_ID})
        {
            EXPECT_THROW(create_emulator(emulator_settings{.process_id = id}), std::invalid_argument);
        }

        auto emu = create_sample_emulator(
            emulator_settings{
                .process_id = 0xfffffffcu,
                .first_thread_id = 0xfffffff8u,
                .disable_logging = true,
                .use_relative_time = true,
            }
        );

        emu.setup_process_if_necessary();
        ASSERT_NE(emu.vcpu(0).active_thread, nullptr);
        EXPECT_EQ(emu.vcpu(0).active_thread->id, 0xfffffff8u);
        EXPECT_THROW(emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false), std::runtime_error);
        EXPECT_EQ(emu.process.spawned_thread_count, 1u);
        EXPECT_EQ(emu.process.get_live_thread_count(), 1u);

        utils::buffer_serializer data{};
        emu.serialize(data);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{data};

        restored.deserialize(reader);
        EXPECT_EQ(restored.process.process_id, 0xfffffffcu);
        EXPECT_THROW(restored.process.create_thread(restored.memory, 0, 0, 0x100000, 0, false), std::runtime_error);
    }

    // On Windows no thread has the id of a process, and no id is a multiple of 0x400, where a page of the kernel's
    // table of ids begins. A program on a populated system has ids past those of the processes that are listed.
    TEST(ProcessIdentityTest, ThreadsTakeNoIdOfAnotherProcessNorOneWindowsNeverHandsOut)
    {
        auto emu = create_sample_emulator(
            emulator_settings{
                .process_id = 9412,
                .first_thread_id = 160,
                .disable_logging = true,
                .use_relative_time = true,
                .populated_system = true,
            }
        );

        emu.setup_process_if_necessary();

        std::set<uint32_t> ids{};
        uint32_t last = 0;

        for (size_t i = 0; i < 250; ++i)
        {
            const auto created = emu.process.create_thread(emu.memory, 0, 0, 0x10000, 0, false);
            const auto id = emu.process.threads.get(created)->id;

            EXPECT_GT(id, last);
            EXPECT_NE(id & 0x3FF, 0u) << id;
            EXPECT_NE(id, emu.process.process_id);

            EXPECT_TRUE(std::ranges::none_of(system_population::processes, [&](const auto& listed) {
                return listed.id == id;
            })) << id;

            EXPECT_TRUE(std::ranges::none_of(system_population::threads, [&](const auto& listed) {
                return listed.id == id;
            })) << id;

            EXPECT_TRUE(ids.insert(id).second);

            last = id;
        }

        // The ids went past those of processes of the list, and past a multiple of 0x400.
        EXPECT_GT(last, 1084u);

        auto own = create_sample_emulator(
            emulator_settings{.disable_logging = true, .use_relative_time = true, .populated_system = true}
        );

        own.setup_process_if_necessary();
        ASSERT_NE(own.vcpu(0).active_thread, nullptr);
        EXPECT_EQ(own.process.process_id, system_population::program_process_id);
        EXPECT_EQ(own.vcpu(0).active_thread->id, system_population::program_first_thread_id);
    }

    TEST(ProcessIdentityTest, ListedThreadsHaveIdsNothingElseHas)
    {
        std::set<uint32_t> ids{};

        for (const auto& process : system_population::processes)
        {
            ids.insert(process.id);
        }

        // The threads each processor has in the idle process have the first ids after the first threads of the system.
        uint32_t last = system_population::first_processor_thread_id - 4;

        for (const auto id : system_population::processor_thread_ids)
        {
            EXPECT_GT(id, last);
            EXPECT_EQ(id & 3, 0u) << id;
            EXPECT_NE(id & 0x3FF, 0u) << id;
            EXPECT_TRUE(ids.insert(id).second) << id;

            last = id;
        }

        size_t count = 0;

        for (const auto& process : system_population::processes)
        {
            const auto threads = system_population::threads_of(process.id);
            EXPECT_EQ(threads.size(), process.id == 0 ? 0u : process.thread_count) << process.id;

            count += threads.size();

            for (const auto& thread : threads)
            {
                EXPECT_EQ(thread.process_id, process.id);
                EXPECT_GT(thread.id, process.id);
                EXPECT_EQ(thread.id & 3, 0u) << thread.id;
                EXPECT_NE(thread.id & 0x3FF, 0u) << thread.id;
                EXPECT_LT(thread.id, system_population::program_process_id);
                EXPECT_TRUE(ids.insert(thread.id).second) << thread.id;
            }
        }

        EXPECT_EQ(count, system_population::threads.size());
    }

    // KTHREAD_STATE and KWAIT_REASON as Windows tells them for such threads (detection-sample measures the same on a
    // real one): running 2, ready 1, terminated 4, waiting 5 - suspended 5, for a time to pass 4, for an object 6.
    TEST(ProcessIdentityTest, ThreadsTellWhatTheyDo)
    {
        auto emu = create_sample_emulator(emulator_settings{.disable_logging = true, .use_relative_time = true});
        emu.setup_process_if_necessary();

        ASSERT_NE(emu.vcpu(0).active_thread, nullptr);
        EXPECT_EQ(emu.drivers.condition_of(*emu.vcpu(0).active_thread), (thread_condition{.state = 2}));

        const auto created = emu.process.create_thread(emu.memory, 0, 0, 0x10000, 0, false);
        auto& thread = *emu.process.threads.get(created);

        EXPECT_EQ(emu.drivers.condition_of(thread), (thread_condition{.state = 1}));

        thread.await_time = std::chrono::steady_clock::time_point::max();
        thread.apc_alertable = true;

        EXPECT_EQ(
            emu.drivers.condition_of(thread),
            (thread_condition{.state = 5, .wait_reason = 4, .wait_mode = 1, .alertable = true})
        );

        thread.apc_alertable = false;
        thread.await_objects.push_back(emu.process.reference_of(created));

        EXPECT_EQ(emu.drivers.condition_of(thread), (thread_condition{.state = 5, .wait_reason = 6, .wait_mode = 1}));

        thread.suspended = 1;
        EXPECT_EQ(emu.drivers.condition_of(thread), (thread_condition{.state = 5, .wait_reason = 5}));

        thread.exit_status = STATUS_SUCCESS;
        EXPECT_EQ(emu.drivers.condition_of(thread), (thread_condition{.state = 4}));
    }

    TEST(ProcessIdentityTest, InvalidSnapshotIdentityIsRejected)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        emu.process.process_id = emu.process.first_thread_id;

        utils::buffer_serializer data{};
        emu.serialize(data);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{data};

        EXPECT_THROW(restored.deserialize(reader), std::runtime_error);
    }

    TEST(ProcessIdentityTest, Wow64TebViewsAgree)
    {
        auto emu = create_emulator(emulator_settings{.process_id = 500});
        emu.process.is_wow64_process = true;

        emulator_thread thread{emu.memory, emu.process, 0, 0, 0x100000, 0, 8, false};
        ASSERT_TRUE(thread.teb32.has_value());
        EXPECT_EQ(thread.teb64->read().ClientId.UniqueProcess, 500u);
        EXPECT_EQ(thread.teb32->read().ClientId.UniqueProcess, 500u);
    }

    TEST(ProcessIdentityTest, ProcessQueryAndSelfOpenUseConfiguredOwner)
    {
        auto emu = create_sample_emulator(
            emulator_settings{.process_id = 500, .disable_logging = true, .use_relative_time = true}
        );

        emu.setup_process_if_necessary();

        auto& cpu = emu.emu();
        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const auto memory = emu.memory.allocate_memory(4096, memory_permission::read_write);

        ASSERT_NE(memory, 0u);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                context,
                GUEST_PROCESS_HANDLE,
                ProcessBasicInformation,
                memory,
                sizeof(PROCESS_BASIC_INFORMATION64),
                {cpu, memory + 0x100}
            ),
            STATUS_SUCCESS
        );

        EXPECT_EQ(cpu.read_memory<PROCESS_BASIC_INFORMATION64>(memory).UniqueProcessId, 500u);

        cpu.write_memory(memory + 0x200, CLIENT_ID64{.UniqueProcess = 500});

        EXPECT_EQ(
            syscalls::handle_NtOpenProcess(context, {cpu, memory + 0x300}, 0, {cpu}, {cpu, memory + 0x200}),
            STATUS_SUCCESS
        );

        EXPECT_EQ(cpu.read_memory<handle>(memory + 0x300), GUEST_PROCESS_HANDLE);

        cpu.write_memory(memory + 0x200, CLIENT_ID64{.UniqueProcess = 4});

        EXPECT_EQ(
            syscalls::handle_NtOpenProcess(context, {cpu, memory + 0x300}, 0, {cpu}, {cpu, memory + 0x200}),
            STATUS_INVALID_CID
        );
    }

    TEST(ThreadIdentityTest, ConfiguredIdentitySurvivesSnapshotAndAllocatesDistinctThreads)
    {
        auto emu = create_sample_emulator(
            emulator_settings{.first_thread_id = 328, .disable_logging = true, .use_relative_time = true}
        );

        emu.setup_process_if_necessary();

        auto* initial = emu.vcpu(0).active_thread;
        ASSERT_NE(initial, nullptr);
        EXPECT_EQ(initial->id, 328u);
        EXPECT_EQ(initial->teb64->read().ClientId.UniqueThread, 328u);
        EXPECT_EQ(emu.process.spawned_thread_count, 1u);
        EXPECT_EQ(emu.process.find_thread_by_id(328), initial);

        utils::buffer_serializer data{};
        emu.serialize(data);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{data};

        restored.deserialize(reader);
        ASSERT_NE(restored.vcpu(0).active_thread, nullptr);
        EXPECT_EQ(restored.vcpu(0).active_thread->id, 328u);

        const auto next = restored.process.create_thread(restored.memory, 0, 0, 0x100000, 0, false);
        EXPECT_EQ(restored.process.threads.get(next)->id, 332u);
        EXPECT_EQ(restored.process.threads.get(next)->teb64->read().ClientId.UniqueThread, 332u);
        EXPECT_EQ(restored.process.spawned_thread_count, 2u);
    }

    TEST(ThreadIdentityTest, InvalidConfigurationAndExhaustionPreserveAllocationState)
    {
        for (const uint32_t id : {0u, 4u, 9u, 0xffffffffu})
        {
            EXPECT_THROW(create_emulator(emulator_settings{.first_thread_id = id}), std::invalid_argument);
        }

        auto emu = create_sample_emulator(
            emulator_settings{.first_thread_id = 0xfffffffcu, .disable_logging = true, .use_relative_time = true}
        );

        emu.setup_process_if_necessary();
        ASSERT_NE(emu.vcpu(0).active_thread, nullptr);
        EXPECT_EQ(emu.vcpu(0).active_thread->id, 0xfffffffcu);
        EXPECT_THROW(emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false), std::runtime_error);
        EXPECT_EQ(emu.process.spawned_thread_count, 1u);
        EXPECT_EQ(emu.process.get_live_thread_count(), 1u);
    }

    TEST(ThreadStackTest, NativeGuaranteeIsIndependentOfReservation)
    {
        auto emu = create_empty_emulator();

        for (const uint64_t reserve : {0x100000, 0x400000})
        {
            emulator_thread thread{emu.memory, emu.process, 0, 0, reserve, 0, 8, true};
            const auto teb = thread.teb64->read();

            EXPECT_EQ(teb.GuaranteedStackBytes, 0u);

            // The limit is the end of what is committed, which is within the reservation.
            EXPECT_GT(teb.NtTib.StackBase, teb.NtTib.StackLimit);
            EXPECT_LE(teb.NtTib.StackBase - teb.NtTib.StackLimit, thread.stack_size);
            EXPECT_GE(thread.stack_size, reserve);
        }
    }

    TEST(ThreadStackTest, Wow64GuaranteesStartEmptyInBothViews)
    {
        auto emu = create_empty_emulator();
        emu.process.is_wow64_process = true;

        emulator_thread thread{emu.memory, emu.process, 0, 0, 0x100000, 0, 8, false};
        ASSERT_TRUE(thread.teb32.has_value());
        EXPECT_EQ(thread.teb64->read().GuaranteedStackBytes, 0u);
        EXPECT_EQ(thread.teb32->read().GuaranteedStackBytes, 0u);
        EXPECT_GE(thread.wow64_stack_size.value(), 0x100000u);
    }

    TEST(ThreadStackTest, ExplicitGuaranteeSurvivesSnapshotAndNewThreadStartsEmpty)
    {
        auto emu = create_sample_emulator();
        const auto handle = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(handle);

        ASSERT_NE(thread, nullptr);
        EXPECT_EQ(thread->teb64->read().GuaranteedStackBytes, 0u);

        thread->teb64->access([](auto& teb) { teb.GuaranteedStackBytes = 0x10000; });

        utils::buffer_serializer data{};
        emu.serialize(data);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{data};

        restored.deserialize(reader);

        auto* saved = restored.process.threads.get(handle);
        ASSERT_NE(saved, nullptr);
        EXPECT_EQ(saved->teb64->read().GuaranteedStackBytes, 0x10000u);

        const auto next = restored.process.create_thread(restored.memory, 0, 0, 0x100000, 0, false);
        EXPECT_EQ(restored.process.threads.get(next)->teb64->read().GuaranteedStackBytes, 0u);
    }
}
