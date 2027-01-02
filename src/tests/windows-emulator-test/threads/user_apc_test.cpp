#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtQueueApcThreadEx2(
        const syscall_context&,
        handle,
        handle,
        uint32_t,
        uint64_t,
        uint64_t,
        uint64_t,
        uint64_t
    );

    NTSTATUS handle_NtQueueApcThreadEx(const syscall_context&, handle, handle, uint64_t, uint64_t, uint64_t, uint64_t);
    NTSTATUS handle_NtQueueApcThread(const syscall_context&, handle, uint64_t, uint64_t, uint64_t, uint64_t);
    NTSTATUS handle_NtContinue(const syscall_context&, uint64_t, BOOLEAN);
    NTSTATUS handle_NtContinueEx(const syscall_context&, uint64_t, uint64_t);
    NTSTATUS handle_NtGetContextThread(const syscall_context&, handle, emulator_object<CONTEXT64>);
    NTSTATUS handle_NtSetContextThread(const syscall_context&, handle, emulator_object<CONTEXT64>);
}

namespace sogen::test
{
    TEST(UserContextTest, FreshInitialAndSecondaryThreadsEnableInterrupts)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        for (unsigned index = 0; index < 2; ++index)
        {
            if (index)
            {
                const auto handle = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
                ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), emu.process.threads.get(handle)->id));
            }

            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rflags) & 0x3202u, 0x202u);

            // The context a new thread starts from holds IF only (KiInitializeContextThread); bit 1 is the processor's.
            const auto startup = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rcx));
            EXPECT_EQ(startup.EFlags & 0x3202u, 0x200u);
            EXPECT_EQ(emu.vcpu(0).active_thread->executed_instructions, 0u);
        }
    }

    TEST(UserContextTest, ContinuationFiltersFlagsAndPreservesOrdinaryApc)
    {
        // Captured native Set/GetContext observations exclude architectural fixed bit 1.
        constexpr std::array<std::pair<uint32_t, uint32_t>, 12> native_cases{
            {
                {0, 512},
                {2, 512},
                {514, 512},
                {12290, 512},
                {16384, 512},
                {65536, 66048},
                {524288, 512},
                {1048576, 512},
                {2166229, 2166741},
                {4294967295u, 2166741},
                {3145685, 2166741},
                {512, 512},
            },
        };

        for (const auto& [input, native] : native_cases)
        {
            SCOPED_TRACE(input);

            auto emu = create_sample_emulator();
            emu.setup_process_if_necessary();

            auto* thread = emu.vcpu(0).active_thread;
            const auto pointer = emu.vcpu(0).x64_cpu().reg(x86_register::rcx);
            auto continuation = emu.emu().read_memory<CONTEXT64>(pointer);

            continuation.ContextFlags = CONTEXT_CONTROL_64;
            continuation.EFlags = input;
            emu.emu().write_memory(pointer, continuation);
            emu.vcpu(0).x64_cpu().reg(x86_register::rax, uint64_t{0x44556677});

            ASSERT_EQ(thread->queue_user_apc({.apc_routine = 0x10000, .apc_argument1 = 0x902}), STATUS_SUCCESS);

            const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
            ASSERT_EQ(syscalls::handle_NtContinue(c, pointer, 0), STATUS_SUCCESS);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rflags), native | 2u);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), continuation.Rip);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rsp), continuation.Rsp);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rax), 0x44556677u);
            EXPECT_EQ(thread->pending_apcs.size(), 1u);
            EXPECT_FALSE(thread->apc_alertable);
        }
    }

    TEST(UserContextTest, SettingAnotherThreadPersistsWithoutChangingCaller)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* caller = emu.vcpu(0).active_thread;
        const auto target_handle = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* target = emu.process.threads.get(target_handle);

        ASSERT_NE(target, nullptr);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), target->id));

        target->suspended = 1;
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), caller->id));

        const auto memory = emu.memory.allocate_memory(4096, memory_permission::read_write);
        ASSERT_NE(memory, 0u);

        const auto caller_before = emu.vcpu(0).x64_cpu().save_registers();
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        CONTEXT64 request{};

        // Both Windows context flags include the architecture bit.
        request.ContextFlags = CONTEXT_CONTROL_64 | CONTEXT_INTEGER_64; // NOLINT(misc-redundant-expression)
        emu.emu().write_memory(memory, request);

        ASSERT_EQ(syscalls::handle_NtGetContextThread(c, target_handle, {emu.emu(), memory}), STATUS_SUCCESS);

        request = emu.emu().read_memory<CONTEXT64>(memory);
        request.Rax = 0x123456789ABC;
        request.EFlags = 0x3002;

        emu.emu().write_memory(memory, request);
        ASSERT_EQ(syscalls::handle_NtSetContextThread(c, target_handle, {emu.emu(), memory}), STATUS_SUCCESS);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), caller_before);

        request.Rax = 0;
        emu.emu().write_memory(memory, request);

        ASSERT_EQ(syscalls::handle_NtGetContextThread(c, target_handle, {emu.emu(), memory}), STATUS_SUCCESS);

        const auto observed = emu.emu().read_memory<CONTEXT64>(memory);
        EXPECT_EQ(observed.Rax, 0x123456789ABCu);

        // What the kernel keeps of the flags a context sets: the ones a program may set, and IF.
        EXPECT_EQ(observed.EFlags, 0x200u);
        EXPECT_EQ(observed.Rip, request.Rip);
        EXPECT_EQ(observed.Rsp, request.Rsp);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), caller_before);
        EXPECT_EQ(target->suspended, 1u);
        EXPECT_EQ(target->executed_instructions, 0u);
    }

    TEST(UserContextTest, IntegerOnlyContextPreservesFlags)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto memory = emu.memory.allocate_memory(4096, memory_permission::read_write);
        ASSERT_NE(memory, 0u);

        CONTEXT64 request{};
        request.ContextFlags = CONTEXT_INTEGER_64;
        request.EFlags = 0x3000;
        request.Rax = 0x778899;

        emu.emu().write_memory(memory, request);
        emu.vcpu(0).x64_cpu().reg(x86_register::rflags, uint64_t{0x246});

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        ASSERT_EQ(syscalls::handle_NtSetContextThread(c, CURRENT_THREAD, {emu.emu(), memory}), STATUS_SUCCESS);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rflags), 0x246u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rax), 0x778899u);
    }

    TEST(UserApcTest, KernelPendingDeliveryPreservesCompletedResult)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        thread->executed_instructions = 1;
        thread->pending_status.reset();
        emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax, 0x44556677);

        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x902}), STATUS_SUCCESS);

        emu.callbacks.on_external_apc_prepare = [&](uint32_t id, uint64_t cookie) {
            EXPECT_EQ(id, thread->id);
            EXPECT_EQ(cookie, 0x902u);

            return std::array<uint64_t, 4>{0x10000, 1, 2, 3};
        };

        emu.set_external_user_apc_pending(thread->id, 0x902);
        EXPECT_FALSE(thread->apc_alertable);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
        EXPECT_EQ(frame.Rax, 0x44556677u);
        EXPECT_EQ(frame.P4Home, 0x10000u);
        EXPECT_EQ(thread->kernel_apc_pending_cookie, 0u);
        EXPECT_FALSE(thread->pending_status.has_value());
    }

    TEST(UserApcTest, KernelPendingDeliveryDoesNotInterruptNonalertableWait)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        thread->executed_instructions = 1;
        thread->pending_status.reset();
        thread->await_time = std::chrono::steady_clock::time_point::min();

        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x902}), STATUS_SUCCESS);

        emu.callbacks.on_external_apc_prepare = [](uint32_t, uint64_t) -> std::array<uint64_t, 4> {
            throw std::runtime_error("Nonalertable wait must not prepare the user APC");
        };

        emu.set_external_user_apc_pending(thread->id, 0x902);

        // A memory-actor activation does not grant delivery or a wait completion.
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(thread->kernel_apc_pending_cookie, 0x902u);
        EXPECT_EQ(thread->pending_apcs.size(), 1u);
        EXPECT_TRUE(thread->await_time.has_value());
        EXPECT_FALSE(thread->pending_status.has_value());
    }

    TEST(UserApcTest, KernelPendingRejectsStaleAndReorderedMarks)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x902}), STATUS_SUCCESS);
        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x903}), STATUS_SUCCESS);

        thread->executed_instructions = 1;
        EXPECT_THROW(emu.set_external_user_apc_pending(thread->id, 0x903), std::invalid_argument);
        EXPECT_THROW(emu.set_external_user_apc_pending(thread->id, 0x904), std::invalid_argument);
        EXPECT_EQ(thread->kernel_apc_pending_cookie, 0u);
        EXPECT_EQ(thread->pending_apcs.size(), 2u);
    }

    TEST(UserApcTest, ExplicitPrestartKernelMarkPreparesBeforeUserLoader)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        ASSERT_EQ(thread->executed_instructions, 0u);

        const auto original_rip = emu.vcpu(0).x64_cpu().reg(x86_register::rip);
        const auto context_pointer = emu.vcpu(0).x64_cpu().reg(x86_register::rcx);

        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x902}), STATUS_SUCCESS);

        unsigned prepared = 0;

        emu.callbacks.on_external_apc_prepare = [&](uint32_t id, uint64_t cookie) {
            EXPECT_EQ(id, thread->id);
            EXPECT_EQ(cookie, 0x902u);

            ++prepared;

            return std::array<uint64_t, 4>{0x10000, 1, 2, 3};
        };

        // An ordinary queued APC without a kernel delivery mark still waits.
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(prepared, 0u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), original_rip);

        // Original KiStartUserThread/KiInitiateUserApc honor this explicit mark
        // before the first user instruction. Preserve the loader continuation.
        emu.set_external_user_apc_pending(thread->id, 0x902);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(prepared, 1u);
        EXPECT_EQ(thread->executed_instructions, 0u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), emu.process.ki_user_apc_dispatcher);
        EXPECT_EQ(thread->kernel_apc_pending_cookie, 0u);

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
        EXPECT_EQ(frame.Rip, original_rip);
        EXPECT_EQ(frame.Rcx, context_pointer);
        EXPECT_EQ(frame.P4Home, 0x10000u);
    }

    TEST(UserApcTest, ContinuationBooleanControlsMatchNative)
    {
        // Same six scalar cases as the owned native NtContinue/NtContinueEx probe.
        constexpr std::array<uint64_t, 6> arguments{0, 1, 0, 1, 2, 0xFF};

        for (size_t index = 0; index < arguments.size(); ++index)
        {
            SCOPED_TRACE(index);

            auto emu = create_sample_emulator();
            emu.setup_process_if_necessary();

            auto* thread = emu.vcpu(0).active_thread;
            ASSERT_EQ(thread->executed_instructions, 0u);

            const auto context_pointer = emu.vcpu(0).x64_cpu().reg(x86_register::rcx);

            ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x902}), STATUS_SUCCESS);

            unsigned prepared = 0;

            emu.callbacks.on_external_apc_prepare = [&](uint32_t id, uint64_t cookie) {
                EXPECT_EQ(id, thread->id);
                EXPECT_EQ(cookie, 0x902u);

                ++prepared;

                return std::array<uint64_t, 4>{0x10000, 1, 2, 3};
            };

            // The native continuation oracle queues an ordinary APC without
            // an already-established kernel pending mark.
            thread->executed_instructions = 1;

            auto continuation = emu.emu().read_memory<CONTEXT64>(context_pointer);
            continuation.Rax = 0x44556677;
            emu.emu().write_memory(context_pointer, continuation);

            const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

            EXPECT_EQ(
                emu.with_external_apc_queue([&]() {
                    return index < 2
                        ? syscalls::handle_NtContinue(c, context_pointer, static_cast<BOOLEAN>(arguments[index]))
                        : syscalls::handle_NtContinueEx(c, context_pointer, arguments[index]);
                }),
                STATUS_SUCCESS
            );

            ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));

            const bool alert = arguments[index] != 0;
            EXPECT_EQ(prepared, alert ? 1u : 0u);
            EXPECT_EQ(thread->kernel_apc_pending_cookie, 0u);
            EXPECT_EQ(thread->pending_apcs.size(), alert ? 0u : 1u);

            if (!alert)
            {
                EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rax), continuation.Rax);
                EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), continuation.Rip);
                EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rsp), continuation.Rsp);

                EXPECT_EQ(
                    emu.with_external_apc_queue([&]() { return syscalls::handle_NtContinue(c, context_pointer, 1); }),
                    STATUS_SUCCESS
                );

                ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
            }

            EXPECT_EQ(prepared, 1u);
            EXPECT_EQ(thread->kernel_apc_pending_cookie, 0u);

            const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
            EXPECT_EQ(frame.Rax, continuation.Rax);
            EXPECT_EQ(frame.Rip, continuation.Rip);
            EXPECT_EQ(frame.P4Home, 0x10000u);
        }
    }

    TEST(UserApcTest, PrestartMarkRespectsSuspensionAndNonalertableWait)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(h);

        ASSERT_NE(thread, nullptr);
        ASSERT_FALSE(thread->setup_done);
        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x902}), STATUS_SUCCESS);

        unsigned prepared = 0;

        emu.callbacks.on_external_apc_prepare = [&](uint32_t id, uint64_t cookie) -> std::array<uint64_t, 4> {
            EXPECT_EQ(id, thread->id);
            EXPECT_EQ(cookie, 0x902u);

            ++prepared;

            return {0x10000, 1, 2, 3};
        };

        emu.set_external_user_apc_pending(thread->id, 0x902);
        thread->suspended = 1;

        EXPECT_FALSE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_FALSE(thread->setup_done);

        thread->suspended = 0;
        thread->await_time = std::chrono::steady_clock::time_point::min();

        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_TRUE(thread->setup_done);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), emu.process.ldr_initialize_thunk);
        EXPECT_EQ(thread->pending_apcs.size(), 1u);
        EXPECT_TRUE(thread->await_time.has_value());
        EXPECT_EQ(thread->kernel_apc_pending_cookie, 0x902u);
        EXPECT_EQ(prepared, 0u);

        emu.set_external_user_apc_pending(thread->id, 0);
        EXPECT_EQ(thread->kernel_apc_pending_cookie, 0u);
        EXPECT_EQ(thread->pending_apcs.size(), 1u);

        thread->await_time.reset();
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(prepared, 0u);

        emu.set_external_user_apc_pending(thread->id, 0x902);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(prepared, 1u);
        EXPECT_EQ(thread->executed_instructions, 0u);
        EXPECT_TRUE(thread->pending_apcs.empty());

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
        EXPECT_EQ(frame.Rip, emu.process.ldr_initialize_thunk);
    }

    TEST(UserApcTest, NativeQueuePreservesOrderAndAllArguments)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        EXPECT_EQ(
            syscalls::handle_NtQueueApcThread(c, CURRENT_THREAD, 0x10000, 0x11000, 0x12000, 0x13000), STATUS_SUCCESS
        );

        EXPECT_EQ(
            syscalls::handle_NtQueueApcThreadEx2(c, CURRENT_THREAD, {}, 0, 0x20000, 0x21000, 0x22000, 0x23000),
            STATUS_SUCCESS
        );

        ASSERT_EQ(thread->pending_apcs.size(), 2u);

        for (size_t i = 0; i < 2; ++i)
        {
            const auto& apc = thread->pending_apcs[i];
            const uint64_t base = (i + 1) * 0x10000;

            EXPECT_EQ(apc.flags, 0u);
            EXPECT_EQ(apc.apc_routine, base);
            EXPECT_EQ(apc.apc_argument1, base + 0x1000);
            EXPECT_EQ(apc.apc_argument2, base + 0x2000);
            EXPECT_EQ(apc.apc_argument3, base + 0x3000);
        }

        EXPECT_FALSE(thread->apc_alertable);
    }

    TEST(UserApcTest, RefusedRequestsLeaveTheQueueUnchanged)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        ASSERT_EQ(syscalls::handle_NtQueueApcThread(c, CURRENT_THREAD, 0x10000, 1, 2, 3), STATUS_SUCCESS);

        for (const uint32_t flags : {0x2u, 0x4u, 0x8000u, 0x20000u, 0x10003u, 0xFFFFFFFFu})
        {
            EXPECT_EQ(
                syscalls::handle_NtQueueApcThreadEx2(c, CURRENT_THREAD, {}, flags, 0x20000, 4, 5, 6),
                STATUS_INVALID_PARAMETER
            );
        }

        EXPECT_EQ(
            syscalls::handle_NtQueueApcThreadEx2(
                c, CURRENT_THREAD, make_handle(0x42), pending_apc::special_flag, 0x20000, 4, 5, 6
            ),
            STATUS_INVALID_PARAMETER
        );

        EXPECT_EQ(
            syscalls::handle_NtQueueApcThreadEx2(c, CURRENT_THREAD, make_handle(0x42), 0, 0x20000, 4, 5, 6),
            STATUS_NOT_SUPPORTED
        );

        ASSERT_EQ(thread->pending_apcs.size(), 1u);
        EXPECT_EQ(thread->pending_apcs.front().apc_routine, 0x10000u);
        EXPECT_EQ(thread->pending_apcs.front().apc_argument1, 1u);
        EXPECT_FALSE(thread->apc_alertable);
    }

    TEST(UserApcTest, ASpecialApcGoesInFrontOfAllOthers)
    {
        // What NtQueueApcThreadEx takes for a special APC in place of a reserve object.
        const auto special_reserve = make_handle(1);

        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        ASSERT_EQ(syscalls::handle_NtQueueApcThread(c, CURRENT_THREAD, 0x10000, 1, 2, 3), STATUS_SUCCESS);

        ASSERT_EQ(
            syscalls::handle_NtQueueApcThreadEx2(c, CURRENT_THREAD, {}, pending_apc::special_flag, 0x20000, 4, 5, 6),
            STATUS_SUCCESS
        );

        ASSERT_EQ(
            syscalls::handle_NtQueueApcThreadEx(c, CURRENT_THREAD, special_reserve, 0x30000, 7, 8, 9), STATUS_SUCCESS
        );

        std::vector<std::pair<uint64_t, bool>> queue{};

        for (const auto& apc : emu.vcpu(0).thread().pending_apcs)
        {
            queue.emplace_back(apc.apc_routine, apc.is_special());
        }

        const std::vector<std::pair<uint64_t, bool>> expected{{0x30000, true}, {0x20000, true}, {0x10000, false}};
        EXPECT_EQ(expected, queue);
    }

    TEST(UserApcTest, InvalidAndTerminatedTargetsDoNotOwnNewCallbacks)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(h);

        ASSERT_NE(thread, nullptr);

        thread->exit_status = 42;

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        EXPECT_EQ(
            syscalls::handle_NtQueueApcThread(c, make_handle(0x1FFFFF, handle_types::thread, false), 0x10000, 1, 2, 3),
            STATUS_INVALID_HANDLE
        );

        EXPECT_EQ(syscalls::handle_NtQueueApcThread(c, h, 0x10000, 1, 2, 3), STATUS_UNSUCCESSFUL);
        EXPECT_TRUE(thread->pending_apcs.empty());
        EXPECT_TRUE(emu.vcpu(0).active_thread->pending_apcs.empty());
        EXPECT_EQ(thread->exit_status, 42);
    }

    TEST(UserApcTest, SuspendedAlertableThreadRetainsItsPendingCallback)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto h = emu.process.create_thread(emu.memory, 0, 0, 0x100000, 0, false);
        auto* thread = emu.process.threads.get(h);

        ASSERT_NE(thread, nullptr);

        thread->suspended = 1;
        thread->apc_alertable = true;

        ASSERT_EQ(thread->queue_user_apc({.apc_routine = 0x10000}), STATUS_SUCCESS);

        const auto* before = emu.vcpu(0).active_thread;

        EXPECT_FALSE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(emu.vcpu(0).active_thread, before);
        EXPECT_EQ(thread->pending_apcs.size(), 1u);
        EXPECT_TRUE(thread->apc_alertable);
        EXPECT_EQ(thread->suspended, 1u);
    }

    TEST(UserApcTest, ExternalPreparationWaitsForEligibleTarget)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        unsigned calls = 0;

        emu.callbacks.on_external_apc_prepare = [&](uint32_t id, uint64_t cookie) {
            EXPECT_EQ(id, thread->id);
            EXPECT_EQ(cookie, 0x602u);
            EXPECT_EQ(emu.vcpu(0).active_thread, thread);

            ++calls;

            return std::array<uint64_t, 4>{0x10000, 0x1122334455667788, 0x8877665544332211, 0x123456789ABCDEF0};
        };

        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x602}), STATUS_SUCCESS);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(calls, 0u);
        EXPECT_EQ(thread->pending_apcs.size(), 1u);

        thread->apc_alertable = true;
        thread->suspended = 1;

        EXPECT_FALSE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(calls, 0u);

        thread->suspended = 0;
        thread->pending_status.reset();

        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(calls, 1u);
        EXPECT_TRUE(thread->pending_apcs.empty());

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
        EXPECT_EQ(frame.P1Home, 0x1122334455667788u);
        EXPECT_EQ(frame.P2Home, 0x8877665544332211u);
        EXPECT_EQ(frame.P3Home, 0x123456789ABCDEF0u);
        EXPECT_EQ(frame.P4Home, 0x10000u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), emu.process.ki_user_apc_dispatcher);
    }

    TEST(UserApcTest, ExternalFailureDoesNotPrepareTwice)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        unsigned calls = 0;

        emu.callbacks.on_external_apc_prepare = [&](uint32_t, uint64_t) -> std::array<uint64_t, 4> {
            ++calls;
            throw std::runtime_error("declared owner failure");
        };

        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x602}), STATUS_SUCCESS);

        thread->apc_alertable = true;
        thread->pending_status.reset();

        EXPECT_THROW(emu.activate_thread(emu.vcpu(0), thread->id), std::runtime_error);
        EXPECT_THROW(emu.activate_thread(emu.vcpu(0), thread->id), std::runtime_error);
        EXPECT_THROW(emu.start(1), std::runtime_error);
        EXPECT_EQ(calls, 1u);
        ASSERT_EQ(thread->pending_apcs.size(), 1u);
        EXPECT_EQ(thread->pending_apcs.front().external_cookie, 0x602u);
        EXPECT_TRUE(thread->pending_apcs.front().external_preparation_started);
    }

    TEST(UserApcTest, SuppressedExternalApcPreservesFollowingOrdinaryCall)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;
        unsigned calls = 0;

        emu.callbacks.on_external_apc_prepare = [&](uint32_t, uint64_t) {
            ++calls;
            return std::array<uint64_t, 4>{};
        };

        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x602}), STATUS_SUCCESS);
        ASSERT_EQ(thread->queue_user_apc({.apc_routine = 0x10000, .apc_argument1 = 0xABC}), STATUS_SUCCESS);

        thread->apc_alertable = true;
        thread->pending_status.reset();

        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(calls, 1u);
        EXPECT_TRUE(thread->pending_apcs.empty());

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
        EXPECT_EQ(frame.P1Home, 0xABCu);
        EXPECT_EQ(frame.P4Home, 0x10000u);
    }

    TEST(UserApcTest, ExternalPreparationCanAppendWithoutInvalidatingItsToken)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto* thread = emu.vcpu(0).active_thread;

        emu.callbacks.on_external_apc_prepare = [&](uint32_t, uint64_t) {
            for (uint64_t i = 0; i < 32; ++i)
            {
                EXPECT_EQ(
                    emu.with_external_apc_queue([&] {
                        return thread->queue_user_apc({.apc_routine = 0x20000, .apc_argument1 = i});
                    }),
                    STATUS_SUCCESS
                );
            }

            return std::array<uint64_t, 4>{0x10000, 1, 2, 3};
        };

        ASSERT_EQ(
            emu.with_external_apc_queue([&] { return thread->queue_user_apc({.external_cookie = 0x602}); }),
            STATUS_SUCCESS
        );

        thread->apc_alertable = true;
        thread->pending_status.reset();

        // activate_thread owns the scheduler lock before it invokes preparation.
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), thread->id));
        EXPECT_EQ(thread->pending_apcs.size(), 32u);

        const auto frame = emu.emu().read_memory<CONTEXT64>(emu.vcpu(0).x64_cpu().reg(x86_register::rsp));
        EXPECT_EQ(frame.P1Home, 1u);
        EXPECT_EQ(frame.P4Home, 0x10000u);
    }

    TEST(UserApcTest, ExternalOwnerCannotBeDiscardedBySnapshot)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        emu.save_snapshot();

        auto* thread = emu.vcpu(0).active_thread;
        ASSERT_EQ(thread->queue_user_apc({.external_cookie = 0x602}), STATUS_SUCCESS);
        EXPECT_THROW(emu.save_snapshot(), std::runtime_error);
        EXPECT_THROW(emu.restore_snapshot(), std::runtime_error);
        EXPECT_EQ(thread->pending_apcs.size(), 1u);
        EXPECT_EQ(thread->pending_apcs.front().external_cookie, 0x602u);

        thread->pending_apcs.clear();
        EXPECT_NO_THROW(emu.restore_snapshot());
        EXPECT_TRUE(emu.vcpu(0).active_thread->pending_apcs.empty());
    }
}
