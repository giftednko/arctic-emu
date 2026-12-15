#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtSetInformationProcess(const syscall_context&, handle, uint32_t, uint64_t, uint32_t);
    NTSTATUS handle_NtQueryInformationProcess(const syscall_context&, handle, uint32_t, uint64_t, uint32_t, emulator_object<uint32_t>);
    NTSTATUS handle_NtTerminateProcess(const syscall_context&, handle, NTSTATUS);
}

namespace sogen::test
{
    namespace
    {
        emulator_settings boundary_settings()
        {
            return {.disable_logging = true,
                    .use_relative_time = true,
                    .clock_profile = utils::execution_clock_profile{.epoch_100ns = 134332051788372852ULL,
                                                                    .initial_elapsed_100ns = 0,
                                                                    .tsc_frequency_hz = 500'000'000,
                                                                    .ticks_per_instruction = 50}};
        }

        uint64_t install_boundary_fixture(windows_emulator& emu)
        {
            emu.start(1);
            const auto code = emu.memory.allocate_memory(4096, memory_permission::all);
            const std::array<uint8_t, 12> bytes{0x48, 0xFF, 0xC0, 0x66, 0x0F, 0xEF, 0xC0, 0x48, 0x89, 0x07, 0xEB, 0xF4};
            emu.emu().write_memory(code, bytes.data(), bytes.size());
            emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
            emu.vcpu(0).x64_cpu().reg(x86_register::rdi, code + 128);
            const std::array<uint64_t, 4> vector{1, 2, 3, 4};
            emu.vcpu(0).x64_cpu().reg<std::array<uint64_t, 4>>(x86_register::ymm0, vector);
            return code;
        }

        struct boundary_state
        {
            std::vector<uint64_t> scalar{};
            std::vector<std::array<uint64_t, 4>> vector{};
            std::array<uint8_t, 4096> memory{};
            bool operator==(const boundary_state&) const = default;
        };

        boundary_state read_boundary_state(windows_emulator& emu, const uint64_t code)
        {
            boundary_state state{};
            for (const auto reg :
                 {x86_register::rax, x86_register::rbx, x86_register::rcx, x86_register::rdx, x86_register::rsi, x86_register::rdi,
                  x86_register::rbp, x86_register::rsp, x86_register::rip, x86_register::r8, x86_register::r9, x86_register::r10,
                  x86_register::r11, x86_register::r12, x86_register::r13, x86_register::r14, x86_register::r15, x86_register::rflags})
            {
                state.scalar.push_back(emu.vcpu(0).x64_cpu().reg<uint64_t>(reg));
            }
            state.scalar.push_back(emu.vcpu(0).x64_cpu().reg<uint32_t>(x86_register::mxcsr));
            for (int index = 0; index < 16; ++index)
            {
                state.vector.push_back(emu.vcpu(0).x64_cpu().reg<std::array<uint64_t, 4>>(
                    static_cast<x86_register>(static_cast<int>(x86_register::ymm0) + index)));
            }
            state.memory = emu.emu().read_memory<std::array<uint8_t, 4096>>(code);
            const auto& thread = *emu.vcpu(0).active_thread;
            state.scalar.insert(state.scalar.end(),
                                {emu.get_executed_instructions(), thread.executed_instructions, thread.previous_ip, thread.current_ip,
                                 emu.configured_clock()->elapsed_100ns(), emu.configured_clock()->timestamp_counter()});
            return state;
        }
    }

    TEST(ExternalProcessTerminationTest, SelfRequestRetainsHeldNotifierUntilActualReturn)
    {
        for (const auto status : {NTSTATUS{0}, static_cast<NTSTATUS>(0xeeac000a)})
        {
            auto emu = create_sample_emulator(boundary_settings());
            const auto code = install_boundary_fixture(emu);
            auto* notifier = emu.vcpu(0).active_thread;
            const auto token = emu.park_external_callback();
            const auto saved = read_boundary_state(emu, code);
            const auto h = emu.process.create_thread(emu.memory, code, 0, 0x40000, 0);
            auto* caller = emu.process.threads.get(h);
            ASSERT_NE(caller, nullptr);
            ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), caller->id));
            unsigned requests = 0;
            emu.callbacks.on_process_terminate_request = [&](emulator_thread& thread, NTSTATUS value) {
                EXPECT_EQ(&thread, caller);
                EXPECT_EQ(value, status);
                EXPECT_TRUE(emu.is_external_callback_pending(token));
                EXPECT_EQ(emu.process.get_live_thread_count(), 2u);
                ++requests;
                return true;
            };
            const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
            EXPECT_EQ(syscalls::handle_NtTerminateProcess(c, CURRENT_PROCESS, status), STATUS_SUCCESS);
            EXPECT_EQ(requests, 1u);
            EXPECT_EQ(emu.process.external_termination_status, status);
            EXPECT_FALSE(emu.process.exit_status);
            EXPECT_FALSE(caller->is_thread_ready(emu));
            EXPECT_FALSE(notifier->is_thread_ready(emu));
            const auto before = emu.get_executed_instructions();
            emu.start_until_idle(10);
            EXPECT_EQ(emu.get_executed_instructions(), before);
            EXPECT_TRUE(emu.is_external_callback_pending(token));
            utils::buffer_serializer snapshot{};
            EXPECT_THROW(emu.serialize(snapshot), std::runtime_error);
            emu.restore_external_callback(token);
            std::vector<uint32_t> live{notifier->id, caller->id};
            std::ranges::sort(live);
            EXPECT_THROW(emu.terminate_external_threads(live, {caller->id}, status ^ 1), std::invalid_argument);
            EXPECT_EQ(emu.process.get_live_thread_count(), 2u);
            emu.terminate_external_threads(live, {caller->id}, status);
            EXPECT_TRUE(caller->is_terminated());
            EXPECT_FALSE(notifier->is_terminated());
            EXPECT_EQ(read_boundary_state(emu, code), saved);
            EXPECT_THROW(emu.complete_external_process_termination(notifier->id, status), std::invalid_argument);
            emu.complete_external_callback(token);
            EXPECT_THROW(emu.complete_external_process_termination(notifier->id, status ^ 1), std::invalid_argument);
            emu.complete_external_process_termination(notifier->id, status);
            EXPECT_EQ(emu.process.exit_status, status);
            EXPECT_EQ(notifier->exit_status, status);
            EXPECT_EQ(caller->exit_status, status);
            EXPECT_FALSE(emu.process.external_termination_status);
        }
    }

    TEST(ExternalProcessTerminationTest, RejectedSelfRequestLeavesAllOwnedThreadsAlive)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        emu.process.create_thread(emu.memory, code, 0, 0x40000, 0);
        emu.callbacks.on_process_terminate_request = [](emulator_thread&, NTSTATUS) -> bool {
            throw std::runtime_error("Owner rejected the request");
        };
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_THROW(syscalls::handle_NtTerminateProcess(c, CURRENT_PROCESS, 7), std::runtime_error);
        EXPECT_EQ(emu.process.get_live_thread_count(), 2u);
        EXPECT_FALSE(emu.process.external_termination_status);
        EXPECT_FALSE(emu.process.exit_status);
    }

    TEST(ExternalProcessTerminationTest, NonalertableSiblingExitsWhileNotifierRetainsItsCpuAndHandle)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        auto* actor = emu.vcpu(0).active_thread;
        const auto handle = emu.process.create_thread(emu.memory, code, 0, 0x40000, 0);
        auto* sibling = emu.process.threads.get(handle);
        ASSERT_NE(sibling, nullptr);
        sibling->await_objects = {emu.process.thread_handles_by_id.at(actor->id)};
        sibling->pending_apcs.push_back({.apc_routine = code, .external_cookie = 29});
        ASSERT_FALSE(sibling->apc_alertable);
        ASSERT_FALSE(sibling->is_thread_ready(emu));
        const auto token = emu.park_external_callback();
        const auto before = read_boundary_state(emu, code);
        std::vector<uint32_t> requested;
        std::vector<uint32_t> terminated;
        emu.callbacks.on_thread_resume = [](uint32_t) { FAIL() << "Termination executed a scheduling handoff"; };
        emu.process.callbacks_->on_thread_terminate_request = [&](sogen::handle observed, emulator_thread& target, NTSTATUS status) {
            EXPECT_EQ(observed, handle);
            EXPECT_EQ(emu.vcpu(0).active_thread, actor);
            EXPECT_FALSE(target.is_terminated());
            EXPECT_TRUE(emu.is_external_callback_pending(token));
            EXPECT_EQ(static_cast<uint32_t>(status), 0xeeac102bu);
            requested.push_back(target.id);
        };
        emu.process.callbacks_->on_thread_terminated = [&](sogen::handle, emulator_thread& target) {
            EXPECT_TRUE(target.is_terminated());
            EXPECT_TRUE(target.pending_apcs.empty());
            terminated.push_back(target.id);
        };
        std::vector<uint32_t> live{actor->id, sibling->id};
        std::ranges::sort(live);
        emu.terminate_external_threads(live, {sibling->id}, static_cast<NTSTATUS>(0xeeac102b));
        EXPECT_EQ(requested, (std::vector<uint32_t>{sibling->id}));
        EXPECT_EQ(terminated, requested);
        EXPECT_EQ(emu.process.threads.get(handle), sibling); // An open handle retains the object.
        EXPECT_EQ(sibling->exit_status, static_cast<NTSTATUS>(0xeeac102b));
        EXPECT_FALSE(actor->is_terminated());
        EXPECT_TRUE(emu.is_external_callback_pending(token));
        EXPECT_EQ(read_boundary_state(emu, code), before);
        EXPECT_THROW(emu.complete_external_process_termination(actor->id, 7), std::invalid_argument);
        emu.complete_external_callback(token);
        unsigned exits = 0;
        emu.process.callbacks_->on_process_exit_request = [&](emulator_thread& target, NTSTATUS status) {
            EXPECT_EQ(&target, actor);
            EXPECT_FALSE(target.is_terminated());
            EXPECT_FALSE(emu.process.exit_status);
            EXPECT_EQ(status, static_cast<NTSTATUS>(0xeeac102b));
            ++exits;
        };
        emu.complete_external_process_termination(actor->id, static_cast<NTSTATUS>(0xeeac102b));
        EXPECT_EQ(exits, 1);
        EXPECT_EQ(emu.process.exit_status, static_cast<NTSTATUS>(0xeeac102b));
        EXPECT_EQ(actor->exit_status, emu.process.exit_status);
        EXPECT_EQ(requested, (std::vector<uint32_t>{sibling->id})); // Final process exit owns the last thread.
        EXPECT_EQ(terminated, (std::vector<uint32_t>{sibling->id, actor->id}));
        EXPECT_EQ(read_boundary_state(emu, code), before);
    }

    TEST(ExternalProcessTerminationTest, EveryBatchSubjectIsValidatedBeforeAnyThreadIsRetired)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        auto* actor = emu.vcpu(0).active_thread;
        const auto h = emu.process.create_thread(emu.memory, code, 0, 0x40000, 0);
        auto* sibling = emu.process.threads.get(h);
        ASSERT_NE(sibling, nullptr);
        const auto before = read_boundary_state(emu, code);
        emu.process.callbacks_->on_thread_terminate_request = [](sogen::handle, emulator_thread&, NTSTATUS) {
            FAIL() << "A rejected batch retired a thread";
        };
        std::vector<uint32_t> live{actor->id, sibling->id};
        std::ranges::sort(live);
        EXPECT_THROW(emu.terminate_external_threads(live, {sibling->id, UINT32_MAX}, 7), std::invalid_argument);
        EXPECT_THROW(emu.terminate_external_threads(live, {actor->id}, 7), std::invalid_argument);
        EXPECT_THROW(emu.terminate_external_threads({actor->id}, {sibling->id}, 7), std::invalid_argument);
        EXPECT_THROW(emu.terminate_external_threads(live, {sibling->id, sibling->id}, 7), std::invalid_argument);
        sibling->external_wait_token = 80;
        EXPECT_THROW(emu.terminate_external_threads(live, {sibling->id}, 7), std::invalid_argument);
        sibling->external_wait_token.reset();
        EXPECT_FALSE(sibling->is_terminated());
        EXPECT_FALSE(actor->is_terminated());
        EXPECT_EQ(read_boundary_state(emu, code), before);
    }

    TEST(ExternalProcessTerminationTest, FinalExitRejectsRemainingThreadsAndRetainsTheActualFinalStatus)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        auto* actor = emu.vcpu(0).active_thread;
        const auto h = emu.process.create_thread(emu.memory, code, 0, 0x40000, 1);
        auto* sibling = emu.process.threads.get(h);
        ASSERT_NE(sibling, nullptr);
        EXPECT_THROW(emu.complete_external_process_termination(actor->id, 0), std::invalid_argument);
        EXPECT_FALSE(emu.process.exit_status);
        std::vector<uint32_t> live{actor->id, sibling->id};
        std::ranges::sort(live);
        emu.terminate_external_threads(live, {sibling->id}, 0);
        emu.complete_external_process_termination(actor->id, 0);
        EXPECT_EQ(emu.process.exit_status, 0);
        EXPECT_EQ(actor->exit_status, 0);
        EXPECT_EQ(sibling->exit_status, 0);
        EXPECT_THROW(emu.complete_external_process_termination(actor->id, 9), std::invalid_argument);
        EXPECT_EQ(emu.process.exit_status, 0);
    }

    TEST(ExternalCallbackTest, ParkAndReleasePreserveTheOriginalReturnAndAccounting)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        emu.vcpu(0).x64_cpu().reg(x86_register::rax, 0x1234567812345678ULL);
        const auto before = read_boundary_state(emu, code);
        const auto token = emu.park_external_callback();
        EXPECT_THROW(emu.park_external_callback(), std::invalid_argument);
        EXPECT_FALSE(emu.activate_thread(emu.vcpu(0), emu.vcpu(0).thread().id));
        EXPECT_THROW(emu.complete_external_wait(token, STATUS_TIMEOUT), std::invalid_argument);
        EXPECT_THROW(emu.restore_external_callback(token + 1), std::invalid_argument);
        EXPECT_THROW(emu.complete_external_callback(token + 1), std::invalid_argument);
        for (int attempt = 0; attempt < 3; ++attempt)
        {
            emu.start_until_idle(10);
            EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
            EXPECT_EQ(read_boundary_state(emu, code), before);
        }
        emu.restore_external_callback(token);
        EXPECT_EQ(read_boundary_state(emu, code), before);
        emu.complete_external_callback(token);
        EXPECT_EQ(read_boundary_state(emu, code), before);
        EXPECT_THROW(emu.restore_external_callback(token), std::invalid_argument);
        EXPECT_THROW(emu.complete_external_callback(token), std::invalid_argument);
        emu.start(1);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), 0x1234567812345679ULL);
        EXPECT_EQ(emu.get_executed_instructions(), before.scalar[19] + 1);
    }

    TEST(ExternalCallbackTest, SiblingExecutesWhileTheNotifierRemainsHeldAndRestoresItsFullCpu)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        auto* notifier = emu.vcpu(0).active_thread;
        const auto notifier_count = notifier->executed_instructions;
        const auto original_cpu = emu.vcpu(0).x64_cpu().save_registers();
        const auto token = emu.park_external_callback();
        const auto h = emu.process.create_thread(emu.memory, code + 256, 0, 0x100000, 0, false);
        auto* sibling = emu.process.threads.get(h);
        ASSERT_NE(sibling, nullptr);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), sibling->id));
        const std::array<uint8_t, 8> bytes{0x48, 0xFF, 0xC0, 0x48, 0x89, 0x07, 0xEB, 0xF8};
        emu.emu().write_memory(code + 256, bytes.data(), bytes.size());
        emu.vcpu(0).x64_cpu().reg(x86_register::rip, code + 256);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdi, code + 384);
        emu.vcpu(0).x64_cpu().reg(x86_register::rax, 0);
        emu.start(3);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(code + 384), 1u);
        EXPECT_EQ(sibling->executed_instructions, 3u);
        EXPECT_EQ(notifier->executed_instructions, notifier_count);
        EXPECT_FALSE(notifier->is_thread_ready(emu));
        const auto instructions = emu.get_executed_instructions();
        const auto clock = emu.configured_clock()->elapsed_100ns();
        emu.callbacks.on_thread_resume = [](uint32_t) { FAIL() << "Restoration scheduled a held notifier"; };
        emu.callbacks.on_thread_switch = [](emulator_thread&, emulator_thread&) {
            FAIL() << "Restoration notified a scheduling transition";
        };
        emu.restore_external_callback(token);
        EXPECT_EQ(emu.vcpu(0).active_thread, notifier);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), original_cpu);
        EXPECT_EQ(emu.get_executed_instructions(), instructions);
        EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), clock);
        EXPECT_FALSE(notifier->is_thread_ready(emu));
        EXPECT_FALSE(notifier->pending_status);
        EXPECT_FALSE(notifier->apc_alertable);
        emu.complete_external_callback(token);
        EXPECT_TRUE(notifier->is_thread_ready(emu));
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), original_cpu);
    }

    TEST(ExternalCallbackTest, IndependentNotifiersRequireTheCorrectRestoredGeneration)
    {
        auto emu = create_sample_emulator(boundary_settings());
        install_boundary_fixture(emu);
        auto* first = emu.vcpu(0).active_thread;
        const auto first_token = emu.park_external_callback();
        const auto h = emu.process.create_thread(emu.memory, 0x10000, 0, 0x100000, 0, false);
        auto* second = emu.process.threads.get(h);
        ASSERT_NE(second, nullptr);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), second->id));
        const auto second_token = emu.park_external_callback();
        EXPECT_NE(first_token, second_token);
        const auto instructions = emu.get_executed_instructions();
        emu.start_until_idle(10);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
        EXPECT_EQ(emu.get_executed_instructions(), instructions);
        emu.restore_external_callback(first_token);
        EXPECT_EQ(emu.vcpu(0).active_thread, first);
        EXPECT_THROW(emu.complete_external_callback(second_token), std::invalid_argument);
        EXPECT_FALSE(first->is_thread_ready(emu));
        EXPECT_FALSE(second->is_thread_ready(emu));
        emu.complete_external_callback(first_token);
        emu.restore_external_callback(second_token);
        EXPECT_EQ(emu.vcpu(0).active_thread, second);
        EXPECT_TRUE(first->is_thread_ready(emu));
        EXPECT_FALSE(second->is_thread_ready(emu));
        emu.complete_external_callback(second_token);
        EXPECT_EQ(emu.get_executed_instructions(), instructions);
    }

    TEST(ExternalCallbackTest, RejectsLiveCpuOrdinaryWaitAndLostOwnerBeforeRelease)
    {
        auto plain = create_sample_emulator();
        plain.setup_process_if_necessary();
        EXPECT_THROW(plain.park_external_callback(), std::invalid_argument);
        auto emu = create_sample_emulator(boundary_settings());
        install_boundary_fixture(emu);
        unsigned observed = 0;
        emu.callbacks.on_instruction = [&](uint64_t) {
            ++observed;
            EXPECT_THROW(emu.park_external_callback(), std::runtime_error);
            EXPECT_THROW(emu.restore_external_callback(1), std::runtime_error);
            EXPECT_THROW(emu.complete_external_callback(1), std::runtime_error);
        };
        emu.start(1);
        EXPECT_EQ(observed, 1u);
        const auto wait = emu.park_current_thread();
        EXPECT_THROW(emu.park_external_callback(), std::invalid_argument);
        EXPECT_THROW(emu.restore_external_callback(wait), std::invalid_argument);
        EXPECT_THROW(emu.complete_external_callback(wait), std::invalid_argument);
        emu.complete_external_wait(wait, STATUS_SUCCESS);
        emu.callbacks.on_instruction = {};
        emu.start(1);
        const auto token = emu.park_external_callback();
        const auto cpu = emu.vcpu(0).x64_cpu().save_registers();
        emu.vcpu(0).active_thread->exit_status = 42;
        EXPECT_THROW(emu.restore_external_callback(token), std::invalid_argument);
        EXPECT_THROW(emu.complete_external_callback(token), std::invalid_argument);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().save_registers(), cpu);
    }

    TEST(ExternalCallbackTest, PendingContinuationCannotBeSerialized)
    {
        auto emu = create_sample_emulator(boundary_settings());
        install_boundary_fixture(emu);
        const auto token = emu.park_external_callback();
        EXPECT_THROW(emu.save_snapshot(), std::runtime_error);
        EXPECT_THROW(emu.restore_snapshot(), std::runtime_error);
        utils::buffer_serializer buffer{};
        EXPECT_THROW(emu.serialize(buffer), std::runtime_error);
        EXPECT_TRUE(buffer.get_buffer().empty());
        emu.complete_external_callback(token);
        EXPECT_NO_THROW(emu.save_snapshot());
    }

    TEST(ExternalThreadWaitTest, ParkCompleteAndStaleTokenPreserveAccounting)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        const auto before = read_boundary_state(emu, code);
        const auto token = emu.park_current_thread();
        EXPECT_THROW(emu.park_current_thread(), std::invalid_argument);
        EXPECT_THROW(emu.save_snapshot(), std::runtime_error);
        EXPECT_THROW(emu.restore_snapshot(), std::runtime_error);
        utils::buffer_serializer buffer{};
        EXPECT_THROW(emu.serialize(buffer), std::runtime_error);
        EXPECT_TRUE(buffer.get_buffer().empty());
        for (int attempt = 0; attempt < 3; ++attempt)
        {
            emu.start_until_idle(10);
            EXPECT_EQ(emu.last_stop_reason(), stop_reason::no_runnable_thread);
            EXPECT_EQ(read_boundary_state(emu, code), before);
        }
        EXPECT_THROW(emu.complete_external_wait(token + 1, STATUS_SUCCESS), std::invalid_argument);
        emu.complete_external_wait(token, STATUS_TIMEOUT);
        EXPECT_THROW(emu.complete_external_wait(token, STATUS_SUCCESS), std::invalid_argument);
        emu.start(1);
        EXPECT_EQ(emu.get_executed_instructions(), before.scalar[19] + 1);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), static_cast<uint64_t>(STATUS_TIMEOUT) + 1);
        EXPECT_FALSE(emu.vcpu(0).active_thread->external_wait_token);
    }

    TEST(ExternalThreadWaitTest, UnsupportedModesAndLiveMutationFailBeforeChanges)
    {
        auto plain = create_sample_emulator();
        EXPECT_THROW(plain.park_current_thread(), std::invalid_argument);
        auto emu = create_sample_emulator(boundary_settings());
        install_boundary_fixture(emu);
        emu.process.is_wow64_process = true;
        EXPECT_THROW(emu.park_current_thread(), std::invalid_argument);
        emu.process.is_wow64_process = false;
        emu.vcpu(0).active_thread->suspended = 1;
        EXPECT_THROW(emu.park_current_thread(), std::invalid_argument);
        emu.vcpu(0).active_thread->suspended = 0;
        bool called = false;
        emu.callbacks.on_instruction = [&](uint64_t) {
            called = true;
            EXPECT_THROW(emu.park_current_thread(), std::runtime_error);
            EXPECT_THROW(emu.complete_external_wait(1, STATUS_SUCCESS), std::runtime_error);
        };
        emu.start(1);
        EXPECT_TRUE(called);
        const auto token = emu.park_current_thread();
        emu.vcpu(0).active_thread->exit_status = STATUS_SUCCESS;
        EXPECT_THROW(emu.complete_external_wait(token, STATUS_SUCCESS), std::invalid_argument);
        EXPECT_TRUE(emu.vcpu(0).active_thread->external_wait_token);
    }

    TEST(ProcessHardErrorModeTest, NativeValuesAndFailedWritesPreservePerProcessState)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        const auto address = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        EXPECT_EQ(emu.process.hard_error_mode, 1u);
        for (const ULONG value : {0u, 1u, 3u, 0x8001u, 0xFFFFFFFFu})
        {
            emu.emu().write_memory(address, value);
            EXPECT_EQ(syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessDefaultHardErrorMode, address, 4),
                      STATUS_SUCCESS);
            EXPECT_EQ(syscalls::handle_NtQueryInformationProcess(c, CURRENT_PROCESS, ProcessDefaultHardErrorMode, address + 8, 4,
                                                                 {emu.emu(), address + 16}),
                      STATUS_SUCCESS);
            EXPECT_EQ(emu.emu().read_memory<ULONG>(address + 8), value);
            EXPECT_EQ(emu.emu().read_memory<ULONG>(address + 16), 4u);
        }
        for (const ULONG length : {0u, 8u})
        {
            EXPECT_EQ(syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessDefaultHardErrorMode, address, length),
                      STATUS_INFO_LENGTH_MISMATCH);
        }
        EXPECT_EQ(syscalls::handle_NtSetInformationProcess(c, CURRENT_PROCESS, ProcessDefaultHardErrorMode, 0, 4), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(emu.process.hard_error_mode, 0xFFFFFFFFu);
        emu.save_snapshot();
        emu.process.hard_error_mode = 3;
        emu.restore_snapshot();
        EXPECT_EQ(emu.process.hard_error_mode, 0xFFFFFFFFu);
        auto second = create_sample_emulator();
        EXPECT_EQ(second.process.hard_error_mode, 1u);
    }

    TEST(ExternalThreadWaitTest, OtherThreadRunsWhileOwnerIsParked)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        auto* parent = emu.vcpu(0).active_thread;
        const auto child_handle = emu.process.create_thread(emu.memory, code, 0, 0x100000, 0, false);
        auto* child = emu.process.threads.get(child_handle);
        ASSERT_NE(child, nullptr);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), child->id));
        emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdi, code + 128);
        ASSERT_TRUE(emu.activate_thread(emu.vcpu(0), parent->id));
        const auto before = parent->executed_instructions;
        const auto token = emu.park_current_thread();
        emu.start_until_idle(10);
        EXPECT_EQ(parent->executed_instructions, before);
        EXPECT_EQ(child->executed_instructions, 10u);
        EXPECT_TRUE(parent->external_wait_token);
        emu.complete_external_wait(token, STATUS_SUCCESS);
        EXPECT_FALSE(parent->external_wait_token);
    }

    TEST(InstructionBreakpointTest, RepeatedPauseContinueAndLocalRestoreMatchUninterruptedState)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        emu.save_snapshot();
        emu.start(12);
        const auto uninterrupted = read_boundary_state(emu, code);
        emu.restore_snapshot();
        const auto token = emu.add_instruction_breakpoint(code + 3);
        emu.start(12);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::breakpoint);
        EXPECT_EQ(emu.instruction_breakpoint_hit(), token);
        EXPECT_EQ(emu.get_executed_instructions(), 2u);
        const auto paused = read_boundary_state(emu, code);
        for (int attempt = 0; attempt < 3; ++attempt)
        {
            emu.start(12);
            EXPECT_EQ(read_boundary_state(emu, code), paused);
            EXPECT_EQ(emu.instruction_breakpoint_hit(), token);
        }
        emu.save_snapshot();
        emu.remove_instruction_breakpoint(token);
        emu.start(11);
        EXPECT_EQ(emu.instruction_breakpoint_hit(), 0u);
        EXPECT_EQ(read_boundary_state(emu, code), uninterrupted);
        emu.restore_snapshot();
        EXPECT_EQ(emu.instruction_breakpoint_hit(), 0u);
        EXPECT_EQ(read_boundary_state(emu, code), paused);
        emu.start(11);
        EXPECT_EQ(read_boundary_state(emu, code), uninterrupted);
        EXPECT_THROW(emu.remove_instruction_breakpoint(token), std::invalid_argument);
        EXPECT_GT(emu.add_instruction_breakpoint(code), token);
    }

    TEST(InstructionBreakpointTest, PauseBeforeQuantumDoesNotAdvanceThreadAccounting)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        emu.vcpu(0).active_thread->executed_instructions = 0x1FFFF;
        const auto before = read_boundary_state(emu, code);
        const auto token = emu.add_instruction_breakpoint(code);
        emu.start(1);
        EXPECT_EQ(read_boundary_state(emu, code), before);
        emu.remove_instruction_breakpoint(token);
        emu.start(1);
        EXPECT_EQ(emu.get_executed_instructions(), 2u);
        EXPECT_EQ(emu.vcpu(0).active_thread->executed_instructions, 0x20000u);
    }

    TEST(InstructionBreakpointTest, AdmissionCapacityAndStaleTokensAreExplicit)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        EXPECT_THROW(emu.add_instruction_breakpoint(0), std::invalid_argument);
        EXPECT_THROW(emu.add_instruction_breakpoint(0x800000000000ULL), std::invalid_argument);
        const auto token = emu.add_instruction_breakpoint(code);
        EXPECT_THROW(emu.add_instruction_breakpoint(code), std::invalid_argument);
        std::vector<uint64_t> tokens{token};
        for (uint64_t index = 1; index < 64; ++index)
        {
            tokens.push_back(emu.add_instruction_breakpoint(code + index));
        }
        EXPECT_THROW(emu.add_instruction_breakpoint(code + 64), std::invalid_argument);
        for (const auto item : tokens)
        {
            emu.remove_instruction_breakpoint(item);
        }
        EXPECT_THROW(emu.remove_instruction_breakpoint(token), std::invalid_argument);
        emu.process.is_wow64_process = true;
        EXPECT_THROW(emu.add_instruction_breakpoint(code), std::invalid_argument);
        emu.process.is_wow64_process = false;
        emu.process.exit_status = 0;
        EXPECT_THROW(emu.add_instruction_breakpoint(code), std::invalid_argument);
        EXPECT_EQ(emu.get_executed_instructions(), 1u);
        emulator_settings settings{.disable_logging = true, .use_relative_time = true, .use_instruction_precision = false};
        auto imprecise = create_sample_emulator(settings);
        EXPECT_THROW(imprecise.add_instruction_breakpoint(code), std::invalid_argument);
        EXPECT_EQ(imprecise.get_executed_instructions(), 0u);
    }

    TEST(InstructionBreakpointTest, MutationDuringExecutionCannotChangeOwnership)
    {
        auto emu = create_sample_emulator(boundary_settings());
        const auto code = install_boundary_fixture(emu);
        const auto token = emu.add_instruction_breakpoint(code + 3);
        bool observed = false;
        emu.callbacks.on_instruction = [&](uint64_t) {
            observed = true;
            EXPECT_THROW(emu.add_instruction_breakpoint(code), std::runtime_error);
            EXPECT_THROW(emu.remove_instruction_breakpoint(token), std::runtime_error);
            std::thread competing([&] {
                EXPECT_THROW(emu.add_instruction_breakpoint(code), std::runtime_error);
                EXPECT_THROW(emu.remove_instruction_breakpoint(token), std::runtime_error);
            });
            competing.join();
        };
        emu.start(12);
        EXPECT_TRUE(observed);
        EXPECT_EQ(emu.instruction_breakpoint_hit(), token);
        emu.remove_instruction_breakpoint(token);
    }

    TEST(InstructionBreakpointTest, DurableRestoreRejectsLiveObserversWithoutChangingGuestState)
    {
        auto emu = create_sample_emulator();
        const auto code = install_boundary_fixture(emu);
        utils::buffer_serializer saved{};
        emu.serialize(saved);
        const auto token = emu.add_instruction_breakpoint(code);
        utils::buffer_serializer rejected{};
        EXPECT_THROW(emu.serialize(rejected), std::runtime_error);
        EXPECT_TRUE(rejected.get_buffer().empty());
        utils::buffer_deserializer input{saved};
        EXPECT_THROW(emu.deserialize(input), std::runtime_error);
        EXPECT_EQ(emu.get_executed_instructions(), 1u);
        emu.start(1);
        EXPECT_EQ(emu.instruction_breakpoint_hit(), token);
        emu.remove_instruction_breakpoint(token);
        utils::buffer_deserializer valid{saved};
        emu.deserialize(valid);
        EXPECT_EQ(emu.instruction_breakpoint_hit(), 0u);
        emu.start(1);
        EXPECT_EQ(emu.get_executed_instructions(), 2u);
    }

    TEST(CallbackStopTest, UnknownCompletionRetainsAStopReason)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        const auto result = emu.dispatcher.dispatch_completion(emu, emu.vcpu(0), static_cast<callback_id>(0xFFFF), nullptr, {});
        EXPECT_EQ(result, dispatch_result::error);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::unimplemented_syscall);
        EXPECT_EQ(emu.last_stop_detail(), "Unknown callback 65535");
        EXPECT_FALSE(emu.process.exit_status.has_value());
    }

    TEST(CallbackStopTest, CompletionExceptionRetainsItsCause)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10, 0);
        emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rdx, 0);
        emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r8, 0);
        emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r9, WM_CTLCOLORBTN);
        const auto result = emu.dispatcher.dispatch_completion(emu, emu.vcpu(0), callback_id::NtUserGetControlColor, nullptr, {});
        EXPECT_EQ(result, dispatch_result::error);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::syscall_exception);
        EXPECT_EQ(emu.last_stop_detail(), "Callback " + std::to_string(static_cast<uint32_t>(callback_id::NtUserGetControlColor)) +
                                              ": Control-color objects changed during the callback");
        EXPECT_FALSE(emu.process.exit_status.has_value());
    }

    TEST(CallbackStopTest, ReturnedBrushDoesNotBecomeAStop)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();
        const auto result =
            emu.dispatcher.dispatch_completion(emu, emu.vcpu(0), callback_id::NtUserGetControlColor, nullptr, {.value = 0x123456});
        EXPECT_EQ(result, dispatch_result::completed);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), 0x123456u);
        EXPECT_EQ(emu.last_stop_reason(), stop_reason::none);
        EXPECT_TRUE(emu.last_stop_detail().empty());
        EXPECT_FALSE(emu.process.exit_status.has_value());
    }

    TEST(IdleWakeupTest, ReadOnlyEarliestAndExpiredDeadlines)
    {
        auto emu = create_sample_emulator(boundary_settings());
        emu.start(1);
        auto* thread = emu.vcpu(0).active_thread;
        const auto now = emu.configured_clock()->elapsed_100ns();
        const auto steady = emu.configured_clock()->steady_now();
        const auto instructions = emu.get_executed_instructions();
        ASSERT_FALSE(emu.next_idle_wakeup().deadline_100ns);
        thread->await_time = steady + std::chrono::nanoseconds(1000);
        thread->await_io_completion.emplace();
        thread->await_io_completion->timeout = steady + std::chrono::nanoseconds(500);
        for (int count = 0; count != 3; ++count)
        {
            EXPECT_EQ(emu.next_idle_wakeup().deadline_100ns, now + 6);
            EXPECT_EQ(emu.configured_clock()->elapsed_100ns(), now);
            EXPECT_EQ(emu.get_executed_instructions(), instructions);
        }
        thread->await_io_completion->timeout = std::chrono::steady_clock::time_point::min();
        EXPECT_EQ(emu.next_idle_wakeup().deadline_100ns, now + 11);
        thread->user_timers[{}].due_time = steady + std::chrono::nanoseconds(200);
        EXPECT_EQ(emu.next_idle_wakeup().deadline_100ns, now + 3);
        thread->user_timers.clear();
        EXPECT_EQ(emu.next_idle_wakeup().deadline_100ns, now + 11);
        thread->await_time = steady;
        EXPECT_EQ(emu.next_idle_wakeup().deadline_100ns, now + 1);
        emu.configured_clock()->advance_to(now + 2);
        EXPECT_EQ(emu.next_idle_wakeup().deadline_100ns, now + 3);
        thread->suspended = 1;
        EXPECT_FALSE(emu.next_idle_wakeup().deadline_100ns);
        thread->suspended = 0;
        thread->exit_status = STATUS_SUCCESS;
        EXPECT_FALSE(emu.next_idle_wakeup().deadline_100ns);
    }

    TEST(IdleWakeupTest, UnknownHostConditionAndOverflowFailClosed)
    {
        auto emu = create_sample_emulator(boundary_settings());
        emu.start(1);
        auto* thread = emu.vcpu(0).active_thread;
        bool called = false;
        thread->await_host_condition = [&] {
            called = true;
            return true;
        };
        EXPECT_TRUE(emu.next_idle_wakeup().unknown_host_input);
        EXPECT_FALSE(called);
        thread->await_time = std::chrono::steady_clock::time_point::max() - std::chrono::nanoseconds(1);
        EXPECT_THROW(emu.next_idle_wakeup(), std::overflow_error);
        thread->await_time.reset();
        emu.process.is_wow64_process = true;
        EXPECT_THROW(emu.next_idle_wakeup(), std::invalid_argument);
    }

    TEST(IdleWakeupTest, ExecutingQueryCannotMutateOrReenter)
    {
        auto emu = create_sample_emulator(boundary_settings());
        install_boundary_fixture(emu);
        bool observed = false;
        emu.callbacks.on_instruction = [&](uint64_t) {
            observed = true;
            EXPECT_THROW(emu.next_idle_wakeup(), std::runtime_error);
        };
        emu.start(2);
        EXPECT_TRUE(observed);
    }

}
