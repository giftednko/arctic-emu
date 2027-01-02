#include "../std_include.hpp"
#include "../dispatcher_frame_test_utils.hpp"

// The places and the values are those of Windows 11 (26100).

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t stack_size = 0x100000;
        constexpr uint64_t any_function = 0x1234;
        constexpr uint64_t any_argument = 0x5678;

        // What the thread's first function finds in place of a return address and the homes of its arguments.
        constexpr uint64_t empty_call_frame = 0x28;

        struct new_thread
        {
            handle id{};
            uint64_t stack_base{};
        };

        new_thread create_thread(self_debugging_program& program)
        {
            auto& process = program.emu.process;
            const auto id = process.create_thread(program.emu.memory, any_function, any_argument, stack_size, 0);
            const auto& thread = *process.threads.get(id);

            return {.id = id, .stack_base = thread.stack_base + thread.stack_size};
        }

        void activate(self_debugging_program& program, const new_thread& thread)
        {
            const auto id = program.emu.process.threads.get(thread.id)->id;
            ASSERT_TRUE(program.emu.activate_thread(program.emu.vcpu(0), id));
        }
    }

    TEST(ThreadStartRegistersTest, TheLoaderIsToldTheContextAndNothingElse)
    {
        self_debugging_program program{};
        const auto thread = create_thread(program);

        activate(program, thread);

        const auto registers = program.registers();

        CONTEXT64 expected{};
        expected.Rcx = registers.Rcx;
        expected.Rdx = program.emu.mod_manager.ntdll->image_base;
        expected.Rsp = registers.Rcx - empty_call_frame;

        EXPECT_EQ(program.emu.process.ldr_initialize_thunk, registers.Rip);
        EXPECT_EQ(interrupt_flag | always_one_flag, registers.EFlags);
        EXPECT_EQ(0x1F80u, registers.MxCsr);

        expect_same_registers(expected, registers, "at the first instruction");
    }

    TEST(ThreadStartRegistersTest, TheContextGoesOnInRtlUserThreadStart)
    {
        self_debugging_program program{};
        const auto thread = create_thread(program);

        activate(program, thread);

        const auto place = program.registers().Rcx;
        const auto context = program.emu.memory.read_memory<CONTEXT64>(place);

        CONTEXT64 expected{};
        expected.Rcx = any_function;
        expected.Rdx = any_argument;
        expected.Rsp = place + 0x508;

        EXPECT_EQ(0x10001Bu, context.ContextFlags);
        EXPECT_EQ(program.emu.process.rtl_user_thread_start, context.Rip);
        EXPECT_EQ(interrupt_flag, context.EFlags);
        EXPECT_EQ(0x1F80u, context.MxCsr);

        expect_same_registers(expected, context, "in the context");

        EXPECT_EQ(0x33, context.SegCs);
        EXPECT_EQ(0x2B, context.SegSs);
        EXPECT_EQ(0, context.SegDs | context.SegEs | context.SegFs | context.SegGs) << "the flags do not name them";

        // Windows leaves a random number of 16 bytes free in front of it.
        ASSERT_LE(context.Rsp, thread.stack_base - empty_call_frame);
        EXPECT_EQ(0u, (thread.stack_base - empty_call_frame - context.Rsp) % 16);

        const std::array<context_chunk, 4> chunks{{{-0x4D0, 0x4F0}, {-0x4D0, 0x4D0}, {0x21, 0}, {0, 0}}};
        EXPECT_EQ(chunks, read_chunks(program, place + context_ex_offset));
    }

    TEST(ThreadStartRegistersTest, ABreakpointSetBeforehandStopsAtTheFirstInstruction)
    {
        constexpr uint64_t executions_of_first = 1;

        self_debugging_program program{};
        const auto thread = create_thread(program);
        const auto first_instruction = program.emu.process.ldr_initialize_thunk;

        auto context = program.context_of(thread.id);
        context.ContextFlags = CONTEXT_DEBUG_REGISTERS_64;
        context.Dr0 = first_instruction;
        context.Dr7 = executions_of_first;

        program.set_context_of(thread.id, context);

        activate(program, thread);

        const auto stopped = program.run_to_exception();

        EXPECT_EQ(STATUS_SINGLE_STEP, program.exception_status());
        EXPECT_EQ(first_instruction, stopped.Rip);

        const auto initial = program.emu.memory.read_memory<CONTEXT64>(stopped.Rcx);
        EXPECT_EQ(first_instruction, initial.Dr0);
        EXPECT_EQ(executions_of_first, initial.Dr7);
    }
}
