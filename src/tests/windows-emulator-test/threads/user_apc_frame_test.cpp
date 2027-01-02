#include "../std_include.hpp"
#include "../dispatcher_frame_test_utils.hpp"

namespace sogen::syscalls
{
    NTSTATUS handle_NtRemoveIoCompletionEx(
        const syscall_context& c,
        handle io_completion_handle,
        emulator_object<FILE_IO_COMPLETION_INFORMATION<EmulatorTraits<Emu64>>> io_completion_information,
        ULONG count,
        emulator_object<ULONG> num_entries_removed,
        emulator_object<LARGE_INTEGER> timeout,
        BOOLEAN alertable
    );
}

// The places and the values are those of Windows 11 (26100), whose kernel was run on the processor the emulator has.

namespace sogen::test
{
    namespace
    {
        // KiUserApcDispatcher's unwind data: UWOP_ALLOC_LARGE 0x530, then UWOP_PUSH_MACHFRAME.
        constexpr uint64_t apc_machine_frame_offset = 0x530;
        constexpr uint64_t stack_alignment = 0x10;
        constexpr uint64_t apc_routine = 0x1000;

        constexpr uint64_t continue_argument_offset = 0x4F0;
        constexpr uint64_t callback_data_offset = 0x510;
        constexpr uint64_t state_header_offset = 0x560;

        // What KiUserApcDispatcher is told in P5Home.
        constexpr uint64_t was_let_in = 1;
        constexpr uint64_t is_special = 2;
        constexpr uint64_t takes_callback_data = 4;

        constexpr uint64_t interrupted_stack = aligned_stack_pointer + 0x28;

        pending_apc make_apc(const uint32_t flags = 0, const uint64_t routine = apc_routine)
        {
            return {
                .flags = flags,
                .apc_routine = routine,
                .apc_argument1 = 0x1111,
                .apc_argument2 = 0x2222,
                .apc_argument3 = 0x3333,
            };
        }

        // Stops in front of the dispatcher of an APC that comes at the end of a system call, and gives the context the
        // thread goes on with.
        CONTEXT64 interrupt_call(self_debugging_program& program, const char* service, const pending_apc& apc)
        {
            fill_low_stack(program);

            program.begin(joined({program.load_service(service), system_call}));
            program.cpu().reg(x86_register::rsp, interrupted_stack);

            EXPECT_EQ(STATUS_SUCCESS, program.thread().queue_user_apc(apc));

            program.run_to(program.emu.process.ki_user_apc_dispatcher);

            return program.emu.memory.read_memory<CONTEXT64>(program.cpu().reg(x86_register::rsp));
        }

        std::array<uint64_t, 5> homes_of(const CONTEXT64& context)
        {
            return {context.P1Home, context.P2Home, context.P3Home, context.P4Home, context.P5Home};
        }

        struct called_apc
        {
            uint64_t routine{};
            uint64_t flags{};

            bool operator==(const called_apc&) const = default;

            friend std::ostream& operator<<(std::ostream& stream, const called_apc& called)
            {
                return stream << std::hex << called.routine << " with flags " << called.flags << std::dec;
            }
        };

        struct apc_arrivals
        {
            std::vector<called_apc> called{};
            std::vector<uint64_t> frames{};
        };

        // Runs the program to the INT3 behind it, and notes what goes through the dispatcher on the way.
        apc_arrivals apcs_until_end(self_debugging_program& program)
        {
            apc_arrivals arrivals{};
            auto& emu = program.emu;

            auto* hook = emu.emu().hook_memory_execution(
                emu.process.ki_user_apc_dispatcher, [&](cpu_interface&, uint64_t) {
                    const auto frame = program.cpu().reg(x86_register::rsp);
                    const auto context = emu.memory.read_memory<CONTEXT64>(frame);

                    arrivals.called.push_back({.routine = context.P4Home, .flags = context.P5Home});
                    arrivals.frames.push_back(frame);
                }
            );

            const auto _ = utils::finally([&] { emu.emu().delete_hook(hook); });

            program.run_to_exception();

            EXPECT_EQ(STATUS_BREAKPOINT, program.exception_status());

            return arrivals;
        }
    }

    // KiInitializeUserApc leaves a MACHINE_FRAME with the interrupted RIP and RSP right under the interrupted stack, at
    // (Rsp - 0x28) & ~0xF, the frame KiUserApcDispatcher starts on 0x530 below it.
    TEST(UserApcFrameTest, TheApcFrameHoldsWhereTheThreadWasInterrupted)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto& vcpu = emu.vcpu(0);

        pending_apc apc{};
        apc.apc_routine = apc_routine;
        vcpu.active_thread->pending_apcs.push_back(apc);
        vcpu.active_thread->apc_alertable = true;

        ASSERT_TRUE(emu.perform_thread_switch(vcpu));

        auto& cpu = vcpu.x64_cpu();
        ASSERT_EQ(emu.process.ki_user_apc_dispatcher, cpu.read_instruction_pointer());

        const auto rsp = cpu.read_stack_pointer();
        const auto interrupted = emu.memory.read_memory<CONTEXT64>(rsp);
        const auto machine_frame = emu.memory.read_memory<MACHINE_FRAME>(rsp + apc_machine_frame_offset);

        EXPECT_EQ((interrupted.Rsp - sizeof(MACHINE_FRAME)) & ~(stack_alignment - 1), rsp + apc_machine_frame_offset);
        EXPECT_EQ(0x1u, interrupted.P5Home);
        EXPECT_EQ(interrupted.Rip, machine_frame.Rip);
        EXPECT_EQ(interrupted.Rsp, machine_frame.Rsp);
    }

    TEST(UserApcFrameTest, CallbackDataCarriesTheParameterAndInterruptedContext)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto& vcpu = emu.vcpu(0);

        vcpu.active_thread->pending_apcs.push_back({
            .flags = 0x10000,
            .apc_routine = apc_routine,
            .apc_argument1 = 0x111,
            .apc_argument2 = 0x222,
            .apc_argument3 = 0x333,
        });

        vcpu.active_thread->apc_alertable = true;
        ASSERT_TRUE(emu.perform_thread_switch(vcpu));

        const auto rsp = vcpu.x64_cpu().read_stack_pointer();
        const auto context = emu.memory.read_memory<CONTEXT64>(rsp);

        EXPECT_EQ(0x111u, context.P1Home);
        EXPECT_EQ(0x333u, context.P3Home);
        EXPECT_EQ(apc_routine, context.P4Home);
        EXPECT_EQ(0x5u, context.P5Home);

        const auto continuation = emu.memory.read_memory<KCONTINUE_ARGUMENT>(rsp + 0x4F0);
        EXPECT_EQ(KCONTINUE_RESUME, continuation.ContinueType);
        EXPECT_EQ(KCONTINUE_FLAG_DELIVER_APC | KCONTINUE_FLAG_TEST_ALERT, continuation.ContinueFlags);
        ASSERT_EQ(rsp + 0x510, context.P2Home);

        const auto data = emu.memory.read_memory<std::array<uint64_t, 4>>(context.P2Home);
        EXPECT_EQ((std::array<uint64_t, 4>{0x222, rsp, 0, 0}), data);
    }

    TEST(UserApcFrameTest, ATestAlertLetsAPlainApcIn)
    {
        constexpr uint64_t length_of_frame = 0x558;

        self_debugging_program program{};
        const auto context = interrupt_call(program, "NtTestAlert", make_apc());
        const auto frame = program.cpu().reg(x86_register::rsp);

        EXPECT_EQ(interrupted_stack - length_of_frame, frame);
        EXPECT_EQ(0x10001Bu, context.ContextFlags);
        EXPECT_EQ((std::array<uint64_t, 5>{0x1111, 0x2222, 0x3333, apc_routine, was_let_in}), homes_of(context));

        const auto argument = program.emu.memory.read_memory<KCONTINUE_ARGUMENT>(frame + continue_argument_offset);
        EXPECT_EQ(KCONTINUE_RESUME, argument.ContinueType);
        EXPECT_EQ(3u, argument.ContinueFlags) << "test alert and deliver";

        const stack_parts expected{
            {0x000, 0x028}, // the homes: what the dispatcher is told
            {0x030, 0x2A0}, // the context, without the registers of AVX
            {0x4B0, 0x4D0}, // its debug controls
            {0x4F0, 0x508}, // the KCONTINUE_ARGUMENT
            {0x510, 0x538}, // the callback data, and RIP of the machine frame
            {0x548, 0x550}, // and RSP
        };

        EXPECT_EQ(expected, written_parts(program, frame, length_of_frame));
    }

    TEST(UserApcFrameTest, EveryCallLetsASpecialApcIn)
    {
        constexpr uint64_t length_of_frame = 0x648;

        self_debugging_program program{};
        const auto context = interrupt_call(program, "NtFlushProcessWriteBuffers", make_apc(pending_apc::special_flag));
        const auto frame = program.cpu().reg(x86_register::rsp);

        EXPECT_EQ(interrupted_stack - length_of_frame, frame);
        EXPECT_EQ(0x10005Bu, context.ContextFlags);
        EXPECT_EQ((std::array<uint64_t, 5>{0x1111, 0x2222, 0x3333, apc_routine, is_special}), homes_of(context));

        const auto argument = program.emu.memory.read_memory<KCONTINUE_ARGUMENT>(frame + continue_argument_offset);
        EXPECT_EQ(KCONTINUE_RESUME, argument.ContinueType);
        EXPECT_EQ(2u, argument.ContinueFlags) << "deliver";

        // The kernel does not fill the last one.
        const std::array<context_chunk, 4> chunks{
            {
                {-0x4D0, 0x648},
                {-0x4D0, 0x4D0},
                {0x90, 0xE8},
                std::bit_cast<context_chunk>(stack_pattern),
            },
        };

        EXPECT_EQ(chunks, read_chunks(program, frame + context_ex_offset));

        const auto header = program.emu.memory.read_memory<state_header>(frame + state_header_offset);
        EXPECT_EQ(unused_extended_state, header);

        const stack_parts expected{
            {0x000, 0x028}, // the homes: what the dispatcher is told
            {0x030, 0x2A0}, // the context, without the registers of AVX
            {0x4B0, 0x4E8}, // its debug controls, and the CONTEXT_EX
            {0x4F0, 0x508}, // the KCONTINUE_ARGUMENT
            {0x510, 0x538}, // the callback data, and RIP of the machine frame
            {0x548, 0x550}, // and RSP
            {0x560, 0x620}, // the extended state
        };

        EXPECT_EQ(expected, written_parts(program, frame, length_of_frame));
    }

    TEST(UserApcFrameTest, CallbackDataComesWithTheContext)
    {
        self_debugging_program program{};
        const auto context = interrupt_call(program, "NtTestAlert", make_apc(pending_apc::callback_data_flag));

        const auto frame = program.cpu().reg(x86_register::rsp);
        const auto place = frame + callback_data_offset;
        const auto flags = was_let_in | takes_callback_data;

        EXPECT_EQ((std::array<uint64_t, 5>{0x1111, place, 0x3333, apc_routine, flags}), homes_of(context));

        const auto callback_data = program.emu.memory.read_memory<std::array<uint64_t, 4>>(place);
        EXPECT_EQ((std::array<uint64_t, 4>{0x2222, frame, 0, 0}), callback_data);
    }

    TEST(UserApcFrameTest, AtTheEndOfACallTheVolatileRegistersAreGone)
    {
        self_debugging_program program{};
        const auto call = joined({program.load_service("NtTestAlert"), system_call});
        const auto dispatcher = program.emu.process.ki_user_apc_dispatcher;

        program.begin(call);

        auto registers = program.registers();
        fill_registers(registers);
        program.load_registers(registers);

        ASSERT_EQ(STATUS_SUCCESS, program.thread().queue_user_apc(make_apc()));

        const auto at_dispatcher = program.run_to(dispatcher);
        const auto context = program.emu.memory.read_memory<CONTEXT64>(at_dispatcher.Rsp);

        auto interrupted = behind_system_call(registers, code_address + call.size(), STATUS_SUCCESS);
        interrupted.Rcx = 0;
        interrupted.R8 = 0;
        interrupted.R9 = 0;
        interrupted.R11 = 0;

        EXPECT_EQ(interrupted.Rip, context.Rip);

        expect_same_registers(interrupted, context, "in the context");

        // The thread gets to the dispatcher as it gets back from a call.
        auto entering = registers;
        entering.Rsp = at_dispatcher.Rsp;

        expect_same_registers(
            behind_system_call(entering, dispatcher, STATUS_SUCCESS), at_dispatcher, "at the dispatcher"
        );
    }

    TEST(UserApcFrameTest, InTheMiddleOfTheProgramEveryRegisterStays)
    {
        self_debugging_program program{};
        program.begin(nops);

        auto registers = program.registers();
        fill_registers(registers);
        program.load_registers(registers);
        program.run_to(code_address + 2);

        auto& thread = program.thread();
        ASSERT_EQ(STATUS_SUCCESS, thread.queue_user_apc(make_apc(pending_apc::special_flag)));
        ASSERT_TRUE(program.emu.activate_thread(program.emu.vcpu(0), thread.id));

        auto at_dispatcher = program.registers();
        const auto context = program.emu.memory.read_memory<CONTEXT64>(at_dispatcher.Rsp);

        EXPECT_EQ(program.emu.process.ki_user_apc_dispatcher, at_dispatcher.Rip);
        EXPECT_EQ(code_address + 2, context.Rip);
        EXPECT_EQ(is_special, context.P5Home);

        expect_same_registers(registers, context, "in the context");

        at_dispatcher.Rsp = registers.Rsp;
        expect_same_registers(registers, at_dispatcher, "at the dispatcher");
    }

    // The thread gets to all special APCs at once, each on top of the one before, so they go to the front of the list.
    // The others come one by one, each in place of the one before.
    TEST(UserApcFrameTest, SpecialApcsComeFirstAndEachInItsTurn)
    {
        const code_bytes returns{0xC3, 0xC3, 0xC3, 0xC3};
        constexpr uint32_t special = pending_apc::special_flag;

        self_debugging_program program{};
        const auto call = joined({program.load_service("NtDelayExecution"), system_call});
        const auto first_routine = code_address + call.size() + end_of_program.size();

        program.begin(joined({call, end_of_program, returns}));
        program.emu.memory.write_memory(program.data, one_millisecond);
        program.cpu().reg(x86_register::rcx, uint64_t{TRUE});
        program.cpu().reg(x86_register::rdx, program.data);

        for (const uint32_t flags : {uint32_t{0}, special, uint32_t{0}, special})
        {
            const auto index = program.thread().pending_apcs.size();
            ASSERT_EQ(STATUS_SUCCESS, program.thread().queue_user_apc(make_apc(flags, first_routine + index)));
        }

        const auto [called, frames] = apcs_until_end(program);

        const std::vector<called_apc> expected{
            {first_routine + 1, is_special},
            {first_routine + 3, is_special | was_let_in},
            {first_routine + 0, was_let_in},
            {first_routine + 2, was_let_in},
        };

        ASSERT_EQ(expected, called);
        EXPECT_LT(frames[0], frames[1]);
        EXPECT_EQ(frames[1], frames[2]);
        EXPECT_EQ(frames[1], frames[3]);

        const auto context = program.emu.memory.read_memory<CONTEXT64>(program.cpu().reg(x86_register::rsp));
        EXPECT_EQ(STATUS_USER_APC, static_cast<NTSTATUS>(context.Rax)) << "what the wait was ended by";
    }

    // The thread fails where the APC would have interrupted it, and the APC is lost.
    TEST(UserApcFrameTest, AStackThatEndsUnderTheFrameIsAnExceptionOfTheProgram)
    {
        self_debugging_program program{};
        const auto stack_pointer = find_end_of_stack(program) + 0x400;
        const auto call = joined({program.load_service("NtTestAlert"), system_call});

        program.begin(call);
        program.cpu().reg(x86_register::rsp, stack_pointer);

        ASSERT_EQ(STATUS_SUCCESS, program.thread().queue_user_apc(make_apc()));

        const auto context = program.run_to_exception();
        const auto record = program.exception();

        EXPECT_EQ(STATUS_STACK_OVERFLOW, static_cast<NTSTATUS>(record.ExceptionCode));
        EXPECT_EQ(code_address + call.size(), record.ExceptionAddress);
        EXPECT_EQ(code_address + call.size(), context.Rip);
        EXPECT_EQ(stack_pointer, context.Rsp);
        EXPECT_TRUE(program.thread().pending_apcs.empty());
    }

    // An APC ends NtRemoveIoCompletionEx's alertable wait with KeRemoveQueueEx's one entry, STATUS_USER_APC, and the
    // call stores that count of 1; nothing is written when the wait starts (19041 on the host).
    TEST(UserApcFrameTest, AnApcEndingAnAlertableRemoveIoCompletionExStoresACountOfOne)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        auto& vcpu = emu.vcpu(0);
        auto& thread = *vcpu.active_thread;
        const auto port = emu.process.io_completions.store(io_completion{});
        const auto buffer = emu.memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<ULONG> removed{emu.memory, buffer};

        removed.write(0xDEADBEEF);

        const syscall_context context{.win_emu = emu, .emu = vcpu.cpu, .vcpu = vcpu, .proc = emu.process};

        ASSERT_EQ(STATUS_SUCCESS, emu.synchronize([&] {
            return syscalls::handle_NtRemoveIoCompletionEx(
                context, port, {emu.memory, buffer + 0x100}, 2, removed, {emu.memory}, TRUE
            );
        }));

        EXPECT_EQ(0xDEADBEEFu, removed.read());

        pending_apc apc{};
        apc.apc_routine = apc_routine;
        thread.pending_apcs.push_back(apc);

        ASSERT_TRUE(emu.perform_thread_switch(vcpu));
        EXPECT_EQ(1u, removed.read());
    }
}
