#include "../std_include.hpp"
#include "../self_debugging_program.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    BOOL handle_NtUserGetMessage(const syscall_context&, emulator_object<msg>, hwnd, UINT, UINT);
}

namespace sogen::test
{
    namespace
    {
        emulator_settings idle_settings()
        {
            return {
                .disable_logging = true,
                .use_relative_time = true,
                .clock_profile = utils::execution_clock_profile{
                    .epoch_100ns = 134332051788372852ULL,
                    .initial_elapsed_100ns = 0,
                    .tsc_frequency_hz = 3'000'000'000,
                    .ticks_per_instruction = 50,
                },
            };
        }

        void install_loop(windows_emulator& emu)
        {
            emu.start(1);

            const auto code = emu.memory.allocate_memory(4096, memory_permission::all);
            const std::array<uint8_t, 3> bytes{0x90, 0xEB, 0xFD};

            emu.emu().write_memory(code, bytes.data(), bytes.size());
            emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
        }

        // A thread that gives its processor up again and again.
        void add_yielding_thread(self_debugging_program& program)
        {
            constexpr uint64_t place = code_address + 0x100;
            constexpr uint64_t stack_size = 0x10000;

            const code_bytes back_to_begin{0xEB, 0xF4};

            const auto loop = joined({program.load_service("NtYieldExecution"), system_call, back_to_begin});
            program.emu.memory.write_memory(place, loop.data(), loop.size());

            auto& process = program.emu.process;

            const auto thread = process.create_thread(
                program.emu.memory, process.rtl_user_thread_start, 0, stack_size, THREAD_CREATE_FLAGS_SKIP_LOADER_INIT
            );

            auto context = program.context_of(thread);
            context.Rip = place;
            program.set_context_of(thread, context);
        }
    }

    TEST(IdleYieldTest, AThreadThatGivesItsProcessorUpIsToldWhetherAnotherTookIt)
    {
        constexpr NTSTATUS no_yield_performed = 0x40000024;
        constexpr LONGLONG no_time = 0;

        for (const auto* service : {"NtYieldExecution", "NtDelayExecution"})
        {
            self_debugging_program program{};
            const auto call = joined({program.load_service(service), system_call});

            const auto run_call = [&] {
                program.emu.memory.write_memory(program.data, no_time);
                program.begin(call);
                program.cpu().reg(x86_register::rcx, uint64_t{FALSE});
                program.cpu().reg(x86_register::rdx, program.data);

                return static_cast<NTSTATUS>(program.run_to(code_address + call.size()).Rax);
            };

            EXPECT_EQ(no_yield_performed, run_call()) << service << " without another thread";

            add_yielding_thread(program);
            EXPECT_EQ(STATUS_SUCCESS, run_call()) << service << " with another thread";
        }
    }

    TEST(IdleYieldTest, MessageFilterWaitRetainsBytesUntilMatchingInput)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        auto& thread = *emu.vcpu(0).active_thread;
        const auto output = emu.memory.allocate_memory(4096, memory_permission::read_write);
        std::array<uint8_t, sizeof(msg)> sentinel{};

        sentinel.fill(0xA5);
        emu.emu().write_memory(output, sentinel.data(), sentinel.size());

        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        emu.dispatch_on_cpu(emu.vcpu(0).cpu, [&] {
            EXPECT_EQ(syscalls::handle_NtUserGetMessage(c, {emu.emu(), output}, 0, WM_APP + 2, WM_APP + 2), FALSE);
        });

        ASSERT_TRUE(thread.await_msg.has_value());

        const auto instructions = emu.get_executed_instructions();
        const auto time = emu.configured_clock()->elapsed_100ns();

        for (int attempt = 0; attempt < 2; ++attempt)
        {
            emu.start_until_idle(10);
            EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
            EXPECT_EQ(emu.get_executed_instructions(), instructions);
            EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), time);
            EXPECT_EQ((emu.emu().read_memory<std::array<uint8_t, sizeof(msg)>>(output)), sentinel);
            EXPECT_TRUE(thread.await_msg.has_value());
        }

        thread.post_message(emu, {.message = WM_APP + 1, .wParam = 11, .lParam = 22});
        emu.start_until_idle(10);

        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(emu.get_executed_instructions(), instructions);
        EXPECT_EQ(thread.message_queue.size(), 1u);

        thread.post_message(emu, {.message = WM_APP + 2, .wParam = 0x1122334455667788, .lParam = 0x2233445566778899});
        emu.start_until_idle(10);

        EXPECT_EQ(emu.get_executed_instructions(), instructions + 10);
        EXPECT_NE(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_FALSE(thread.await_msg.has_value());

        const auto actual = emu.emu().read_memory<msg>(output);
        EXPECT_EQ(actual.message, WM_APP + 2);
        EXPECT_EQ(actual.wParam, 0x1122334455667788u);
        EXPECT_EQ(actual.lParam, 0x2233445566778899u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rax), TRUE);
        ASSERT_EQ(thread.message_queue.size(), 1u);
        EXPECT_EQ(thread.message_queue.front().message, WM_APP + 1);
    }

    TEST(IdleYieldTest, OwnerAdvancesTimedWaitWithoutInventedInstructions)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        auto& thread = *emu.vcpu(0).active_thread;
        thread.await_time = emu.clock().steady_now() + std::chrono::seconds(2);

        const auto deadline = thread.await_time;
        const auto before = emu.get_executed_instructions();

        emu.start_until_idle(10);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(thread.await_time, deadline);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), 0u);
        EXPECT_EQ(emu.get_executed_instructions(), before);

        emu.configured_clock()->advance_to(20'000'001);
        emu.start_until_idle(10);

        EXPECT_FALSE(thread.await_time.has_value());
        EXPECT_EQ(emu.get_executed_instructions(), before + 10);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), 20'000'002u);
    }

    TEST(IdleYieldTest, StandaloneStartRetainsItsAutomaticClockAdvance)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        auto& thread = *emu.vcpu(0).active_thread;
        thread.await_time = emu.clock().steady_now() + std::chrono::seconds(2);
        emu.start_until_idle(10);

        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);

        const auto before = emu.get_executed_instructions();

        emu.start(10);
        EXPECT_EQ(emu.get_executed_instructions(), before + 10);
        EXPECT_FALSE(thread.await_time.has_value());
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), 20'000'002u);
    }

    TEST(IdleYieldTest, StandaloneCompletionTimeoutMatchesConnectedDeadline)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        auto& thread = *emu.vcpu(0).active_thread;
        const auto port = emu.process.io_completions.store(io_completion{});
        const auto output = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const std::array<uint64_t, 4> sentinel{0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00};

        emu.emu().write_memory(output, sentinel);

        thread.await_io_completion = pending_io_completion_wait{
            .io_completion = emu.process.reference_of(port),
            .key_context_ptr = output,
            .apc_context_ptr = output + 8,
            .io_status_block_ptr = output + 16,
            .timeout = emu.clock().steady_now() + std::chrono::seconds(2),
        };

        const auto before = emu.get_executed_instructions();
        const auto wake = emu.next_idle_wakeup();

        ASSERT_EQ(wake.deadline_100ns, 20'000'001u);

        emu.start_until_idle(10);
        ASSERT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(emu.get_executed_instructions(), before);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), 0u);
        ASSERT_TRUE(thread.await_io_completion.has_value());

        emu.start(10);
        EXPECT_FALSE(thread.await_io_completion.has_value());
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rax), uint64_t{STATUS_TIMEOUT});
        EXPECT_EQ(emu.get_executed_instructions(), before + 10);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), *wake.deadline_100ns + 1);
        EXPECT_EQ((emu.emu().read_memory<std::array<uint64_t, 4>>(output)), sentinel);
    }

    TEST(IdleYieldTest, SuspendedAndHostWaitsRetainOwnership)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        auto& thread = *emu.vcpu(0).active_thread;
        thread.suspended = 1;
        emu.start_until_idle(10);

        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(thread.suspended, 1u);

        thread.suspended = 0;

        bool ready = false;

        thread.await_host_condition = [&] {
            return ready;
        };

        emu.start_until_idle(10);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(emu.get_executed_instructions(), 1u);
        EXPECT_TRUE(thread.await_host_condition);

        ready = true;
        emu.start_until_idle(10);

        EXPECT_FALSE(thread.await_host_condition);
        EXPECT_EQ(emu.get_executed_instructions(), 11u);
    }

    TEST(IdleYieldTest, LegacyRelativeClockDoesNotCountIdleAsExecution)
    {
        auto emu = create_sample_emulator();
        install_loop(emu);
        emu.vcpu(0).active_thread->suspended = 1;

        const auto time = emu.clock().timestamp_counter();

        emu.start_until_idle(10);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(emu.get_executed_instructions(), 1u);
        EXPECT_EQ(emu.clock().timestamp_counter(), time);
    }

    TEST(IdleYieldTest, RunnableExecutionMatchesStandaloneGuestState)
    {
        auto ordinary = create_sample_emulator();
        auto yielding = create_sample_emulator();

        ordinary.start(200000);
        yielding.start_until_idle(200000);

        EXPECT_EQ(ordinary.get_executed_instructions(), yielding.get_executed_instructions());

        utils::buffer_serializer a{};
        utils::buffer_serializer b{};

        ordinary.serialize(a);
        yielding.serialize(b);

        EXPECT_FALSE(a.get_diff(b).has_value());
    }

    TEST(IdleYieldTest, InvalidBudgetDoesNotMutateGuestOrKeepExecutionOwnership)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        const auto ip = emu.vcpu(0).x64_cpu().reg(x86_register::rip);

        EXPECT_THROW(emu.start_until_idle(0), std::invalid_argument);
        EXPECT_THROW(emu.start_until_idle(std::numeric_limits<size_t>::max()), std::overflow_error);
        EXPECT_EQ(emu.get_executed_instructions(), 1u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg(x86_register::rip), ip);

        emu.start_until_idle(10);
        EXPECT_EQ(emu.get_executed_instructions(), 11u);
    }

    TEST(IdleYieldTest, ImpreciseExecutionRejectsBeforeSetup)
    {
        emulator_settings settings{
            .disable_logging = true,
            .use_relative_time = true,
            .use_instruction_precision = false,
        };

        auto imprecise = create_sample_emulator(settings);
        EXPECT_THROW(imprecise.start_until_idle(10), std::invalid_argument);
        EXPECT_EQ(imprecise.get_executed_instructions(), 0u);

        auto wow64 = create_sample_emulator(idle_settings());
        install_loop(wow64);
        wow64.process.is_wow64_process = true;

        EXPECT_FALSE(wow64.mod_manager.is_wow64_process());
        EXPECT_THROW(wow64.start_until_idle(10), std::invalid_argument);
        EXPECT_EQ(wow64.get_executed_instructions(), 1u);

        wow64.process.is_wow64_process = false;
        wow64.start_until_idle(10);

        EXPECT_EQ(wow64.get_executed_instructions(), 11u);
    }

    TEST(IdleYieldTest, ReentrantAndConcurrentExecutionRejectWithoutChangingOwner)
    {
        auto emu = create_sample_emulator(idle_settings());
        install_loop(emu);

        bool observed = false;

        emu.callbacks.on_instruction = [&](uint64_t) {
            if (observed)
            {
                return;
            }

            observed = true;
            EXPECT_THROW(emu.start(1), std::runtime_error);
            EXPECT_THROW(emu.start_until_idle(1), std::runtime_error);

            std::thread competing([&] {
                EXPECT_THROW(emu.start(1), std::runtime_error);
                EXPECT_THROW(emu.start_until_idle(1), std::runtime_error);
            });

            competing.join();
        };

        emu.start_until_idle(10);
        EXPECT_TRUE(observed);
        EXPECT_EQ(emu.get_executed_instructions(), 11u);

        emu.start(10);
        EXPECT_EQ(emu.get_executed_instructions(), 21u);
    }
}
