#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtSetInformationProcess(const syscall_context&, handle, uint32_t, uint64_t, uint32_t);

    NTSTATUS handle_NtQueryInformationProcess(
        const syscall_context&,
        handle,
        uint32_t,
        uint64_t,
        uint32_t,
        emulator_object<uint32_t>
    );
}

namespace sogen::test
{
    TEST(WorkingSetWatchTest, ExtendedNativeContract)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const auto output = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const emulator_object<uint32_t> length{emu.emu(), output};

        length.write(0xBADFACE);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 1024, length
            ),
            STATUS_UNSUCCESSFUL
        );

        ASSERT_EQ(
            syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatch, 0, 0), STATUS_SUCCESS
        );

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 1024, length
            ),
            STATUS_NO_MORE_ENTRIES
        );

        EXPECT_EQ(length.read(), 0xBADFACEu);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, handle{}, ProcessWorkingSetWatchEx, output + 32, 1024, length
            ),
            STATUS_INVALID_HANDLE
        );
    }

    TEST(WorkingSetWatchTest, NativeEnableAndEmptyQueryContract)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const auto data = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const emulator_object<uint32_t> length{emu.emu(), data};

        length.write(0xBADFACE);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, data + 16, 1024, length
            ),
            STATUS_UNSUCCESSFUL
        );

        EXPECT_EQ(
            syscalls::handle_NtSetInformationProcess(c, handle{}, ProcessWorkingSetWatch, 0, 0), STATUS_INVALID_HANDLE
        );

        EXPECT_EQ(
            syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatch, 0, 0), STATUS_SUCCESS
        );

        EXPECT_EQ(
            syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatch, 0, 0),
            static_cast<NTSTATUS>(0xC0000048)
        );

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatch, 0, 0, length),
            STATUS_NO_MORE_ENTRIES
        );

        EXPECT_EQ(length.read(), 0xBADFACEu);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(c, handle{}, ProcessWorkingSetWatch, data + 16, 1024, length),
            STATUS_INVALID_HANDLE
        );
    }

    TEST(WorkingSetWatchTest, ExtendedGuestFaultsKeepThreadIdentityAndShareDrain)
    {
        auto emu = create_sample_emulator();
        emu.start(200000);

        ASSERT_NOT_TERMINATED(emu);

        auto& memory = emu.memory;
        const auto code = memory.allocate_memory(4096, memory_permission::all);
        const std::array<uint8_t, 4> stub{0xc6, 0x01, 0x5a, 0x90};

        memory.write_memory(code, stub.data(), stub.size());

        const auto output = memory.allocate_memory(4096, memory_permission::read_write);
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const auto thread_id = c.thread().id;

        ASSERT_NE(thread_id, 0u);

        ASSERT_EQ(
            syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatch, 0, 0), STATUS_SUCCESS
        );

        const auto pages = memory.allocate_memory(3 * 4096, memory_permission::read_write);

        for (uint64_t i = 0; i < 2; ++i)
        {
            emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
            emu.vcpu(0).x64_cpu().reg(x86_register::rcx, pages + i * 4096 + 123);
            emu.start(2);
        }

        ASSERT_EQ(memory.working_set_changes().size(), 2u);

        const emulator_object<uint32_t> length{emu.emu(), output};

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 32, length
            ),
            STATUS_BUFFER_TOO_SMALL
        );

        EXPECT_EQ(length.read(), 96u);
        EXPECT_EQ(memory.working_set_changes().size(), 2u);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, 0, 1024, length),
            STATUS_ACCESS_VIOLATION
        );

        EXPECT_EQ(memory.working_set_changes().size(), 2u);

        ASSERT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 1024, length
            ),
            STATUS_SUCCESS
        );

        for (uint64_t i = 0; i < 2; ++i)
        {
            const auto record = memory.read_memory<std::array<uint64_t, 4>>(output + 32 + i * 32);
            EXPECT_EQ(record[0], code);
            EXPECT_EQ(record[1], pages + i * 4096 + 123);
            EXPECT_EQ(record[2], thread_id);
            EXPECT_EQ(record[3], 0u);
        }

        EXPECT_EQ((memory.read_memory<std::array<uint64_t, 4>>(output + 96)), (std::array<uint64_t, 4>{}));
        EXPECT_TRUE(memory.working_set_changes().empty());

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, output + 32, 1024, length
            ),
            STATUS_NO_MORE_ENTRIES
        );

        emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
        emu.vcpu(0).x64_cpu().reg(x86_register::rcx, pages + 2 * 4096 + 123);
        emu.start(2);

        ASSERT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, output + 32, 1024, length
            ),
            STATUS_SUCCESS
        );

        EXPECT_EQ(length.read(), 32u);
        EXPECT_EQ(memory.read_memory<uint64_t>(output + 40), pages + 2 * 4096 + 123);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 1024, length
            ),
            STATUS_NO_MORE_ENTRIES
        );
    }

    TEST(WorkingSetWatchTest, GuestFaultsProduceActualPcAndVaAndDrainOnce)
    {
        auto emu = create_sample_emulator();
        emu.start(200000);

        ASSERT_NOT_TERMINATED(emu);

        auto& memory = emu.memory;
        const auto code = memory.allocate_memory(4096, memory_permission::all);
        const std::array<uint8_t, 4> stub{0xc6, 0x01, 0x5a, 0x90};

        memory.write_memory(code, stub.data(), stub.size());

        const auto output = memory.allocate_memory(4096, memory_permission::read_write);
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        ASSERT_EQ(
            syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessWorkingSetWatch, 0, 0), STATUS_SUCCESS
        );

        const auto pages = memory.allocate_memory(3 * 4096, memory_permission::read_write);

        for (uint64_t i = 0; i < 3; ++i)
        {
            emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
            emu.vcpu(0).x64_cpu().reg(x86_register::rcx, pages + i * 4096 + 123);
            emu.start(2);

            EXPECT_EQ(memory.read_memory<uint8_t>(pages + i * 4096 + 123), 0x5a);
            ASSERT_NOT_TERMINATED(emu);
        }

        ASSERT_EQ(memory.working_set_changes().size(), 3u);

        const emulator_object<uint32_t> length{emu.emu(), output};

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, output + 16, 16, length
            ),
            STATUS_BUFFER_TOO_SMALL
        );

        EXPECT_EQ(length.read(), 64u);
        EXPECT_EQ(memory.working_set_changes().size(), 3u);

        ASSERT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, output + 16, 1024, length
            ),
            STATUS_SUCCESS
        );

        for (uint64_t i = 0; i < 3; ++i)
        {
            const auto record = memory.read_memory<std::array<uint64_t, 2>>(output + 16 + i * 16);
            EXPECT_EQ(record[0], code);
            EXPECT_EQ(record[1], pages + i * 4096 + 123);
        }

        EXPECT_EQ(memory.read_memory<uint64_t>(output + 64), 0u);
        EXPECT_EQ(memory.read_memory<uint64_t>(output + 72), 0u);
        EXPECT_TRUE(memory.working_set_changes().empty());

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, output + 16, 1024, length
            ),
            STATUS_NO_MORE_ENTRIES
        );

        emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
        emu.vcpu(0).x64_cpu().reg(x86_register::rcx, pages + 123);
        emu.start(2);

        EXPECT_TRUE(memory.working_set_changes().empty());
    }

    TEST(WorkingSetWatchTest, ProtectionDecommitReuseAndSnapshotPreserveResidency)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;

        ASSERT_TRUE(memory.enable_working_set_watch());

        const auto pages = memory.allocate_memory(8192, memory_permission::read_write);
        ASSERT_TRUE(memory.protect_memory(pages, 4096, memory_permission::read));
        EXPECT_FALSE(memory.resolve_working_set_fault(pages, 1, 0x1234, memory_permission::write));
        EXPECT_TRUE(memory.working_set_changes().empty());
        ASSERT_TRUE(memory.resolve_working_set_fault(pages, 1, 0x1234, memory_permission::read, 1600));

        emu.save_snapshot();
        ASSERT_TRUE(memory.resolve_working_set_fault(pages + 4096, 1, 0x5678, memory_permission::read));

        emu.restore_snapshot();
        ASSERT_EQ(memory.working_set_changes().size(), 1u);
        EXPECT_EQ(memory.working_set_changes()[0].faulting_thread_id, 1600u);
        EXPECT_FALSE(memory.resolve_working_set_fault(pages, 1, 0x9876, memory_permission::read));
        EXPECT_TRUE(memory.resolve_working_set_fault(pages + 4096, 1, 0x5678, memory_permission::read));
        ASSERT_TRUE(memory.decommit_memory(pages + 4096, 4096));
        EXPECT_FALSE(memory.resolve_working_set_fault(pages + 4096, 1, 0x5678, memory_permission::read));
        ASSERT_TRUE(memory.commit_memory(pages + 4096, 4096, memory_permission::read_write));
        EXPECT_TRUE(memory.resolve_working_set_fault(pages + 4096, 1, 0x5678, memory_permission::read));

        const auto cold = memory.allocate_memory(4096, memory_permission::read_write);
        utils::buffer_serializer serialized{};

        emu.serialize(serialized);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer deserializer{serialized};

        restored.deserialize(deserializer);
        EXPECT_TRUE(restored.memory.working_set_watch_enabled());
        EXPECT_EQ(restored.memory.working_set_changes().size(), memory.working_set_changes().size());
        EXPECT_EQ(restored.memory.working_set_changes()[0].faulting_thread_id, 1600u);
        EXPECT_FALSE(restored.memory.resolve_working_set_fault(pages, 1, 0x9876, memory_permission::read));
        EXPECT_TRUE(restored.memory.resolve_working_set_fault(cold, 1, 0x9876, memory_permission::read));

        memory.unmap_all_memory();
        EXPECT_FALSE(memory.working_set_watch_enabled());
        EXPECT_TRUE(memory.working_set_changes().empty());
    }

    TEST(WorkingSetWatchTest, FullQueueReportsLostRecordsWithoutLosingPageProgress)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        auto& memory = emu.memory;
        const auto output = memory.allocate_memory(0x9000, memory_permission::read_write);
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const emulator_object<uint32_t> length{emu.emu(), output};

        ASSERT_TRUE(memory.enable_working_set_watch());

        const auto page = memory.allocate_memory(4096, memory_permission::read_write);

        for (uint64_t i = 0; i < 1025; ++i)
        {
            // Queue capacity is independent of Unicorn's memory-section limit.
            // Recommit one page so each access is a new residency transition.
            if (i)
            {
                ASSERT_TRUE(memory.decommit_memory(page, 4096));
                ASSERT_TRUE(memory.commit_memory(page, 4096, memory_permission::read_write));
            }

            ASSERT_TRUE(memory.resolve_working_set_fault(page, 1, 0x1234, memory_permission::read, 1600));
        }

        EXPECT_EQ(memory.working_set_changes().size(), 1024u);
        EXPECT_EQ(memory.lost_working_set_changes(), 1u);
        EXPECT_FALSE(memory.resolve_working_set_fault(page, 1, 0x1234, memory_permission::read));

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 0x8000, length
            ),
            STATUS_BUFFER_TOO_SMALL
        );

        EXPECT_EQ(length.read(), 0x8020u);
        EXPECT_EQ(memory.working_set_changes().size(), 1024u);
        EXPECT_EQ(memory.lost_working_set_changes(), 1u);

        ASSERT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatchEx, output + 32, 0x8020, length
            ),
            STATUS_SUCCESS
        );

        EXPECT_EQ(length.read(), 0x8020u);

        EXPECT_EQ(
            (memory.read_memory<std::array<uint64_t, 4>>(output + 32)), (std::array<uint64_t, 4>{0x1234, page, 1600, 0})
        );

        EXPECT_EQ(
            (memory.read_memory<std::array<uint64_t, 4>>(output + 32 + 0x8000)), (std::array<uint64_t, 4>{0, 1, 0, 0})
        );

        EXPECT_TRUE(memory.working_set_changes().empty());
        EXPECT_EQ(memory.lost_working_set_changes(), 0u);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationProcess(
                c, CURRENT_PROCESS, ProcessWorkingSetWatch, output + 32, 0x8020, length
            ),
            STATUS_NO_MORE_ENTRIES
        );
    }

    TEST(WorkingSetWatchTest, RejectsOldMemoryFormatBeforeChangingWatchState)
    {
        auto emu = create_sample_emulator();
        ASSERT_TRUE(emu.memory.enable_working_set_watch());

        const auto page = emu.memory.allocate_memory(4096, memory_permission::read_write);
        ASSERT_TRUE(emu.memory.resolve_working_set_fault(page, 1, 0x1234, memory_permission::read, 1600));

        for (const uint64_t format : {uint64_t{}, uint64_t{0x32535752414C564B}})
        {
            utils::buffer_serializer old_state{};
            old_state.write(format);

            utils::buffer_deserializer input{old_state};
            EXPECT_THROW(emu.memory.deserialize_memory_state(input, true), std::runtime_error);
            ASSERT_TRUE(emu.memory.working_set_watch_enabled());
            ASSERT_EQ(emu.memory.working_set_changes().size(), 1u);
            EXPECT_EQ(emu.memory.working_set_changes()[0].faulting_thread_id, 1600u);
        }
    }

    TEST(WorkingSetGuardPageTest, GuestFaultClearsOnlyTheTouchedPage)
    {
        for (const bool watched : {false, true})
        {
            for (uint64_t target = 1; target <= 2; ++target)
            {
                SCOPED_TRACE(::testing::Message() << "watched=" << watched << " target=" << target);

                auto emu = create_sample_emulator();
                emu.start(200000);

                ASSERT_NOT_TERMINATED(emu);

                auto& memory = emu.memory;
                const auto code = memory.allocate_memory(4096, memory_permission::all);
                const std::array<uint8_t, 4> stub{0xc6, 0x01, 0x5a, 0x90};

                memory.write_memory(code, stub.data(), stub.size());

                if (watched)
                {
                    ASSERT_TRUE(memory.enable_working_set_watch());
                }

                const auto pages = memory.allocate_memory(3 * 4096, memory_permission::read_write);
                ASSERT_TRUE(memory.protect_memory(pages, 4096, memory_permission::read));

                ASSERT_TRUE(memory.protect_memory(
                    pages + 4096,
                    8192,
                    nt_memory_permission{memory_permission::read_write} | memory_permission_ext::guard
                ));

                emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
                emu.vcpu(0).x64_cpu().reg(x86_register::rcx, pages + target * 4096 + 123);
                emu.start(2);

                EXPECT_EQ(memory.get_region_info(pages).permissions, nt_memory_permission{memory_permission::read});
                EXPECT_FALSE(memory.get_region_info(pages + target * 4096).permissions.is_guarded());
                EXPECT_TRUE(memory.get_region_info(pages + (3 - target) * 4096).permissions.is_guarded());
                EXPECT_TRUE(memory.working_set_changes().empty());

                if (!memory.get_region_info(pages + target * 4096).permissions.is_guarded())
                {
                    emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
                    emu.vcpu(0).x64_cpu().reg(x86_register::rcx, pages + target * 4096 + 123);
                    emu.start(2);

                    EXPECT_EQ(memory.read_memory<uint8_t>(pages + target * 4096 + 123), 0x5a);
                    ASSERT_NOT_TERMINATED(emu);

                    if (watched)
                    {
                        ASSERT_EQ(memory.working_set_changes().size(), 1u);
                        EXPECT_EQ(memory.working_set_changes()[0].faulting_pc, code);
                        EXPECT_EQ(memory.working_set_changes()[0].faulting_va, pages + target * 4096 + 123);
                    }
                }
            }
        }
    }
}
