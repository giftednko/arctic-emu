#include "../std_include.hpp"
#include "../dispatcher_frame_test_utils.hpp"

// The places and the values are those of Windows 11 (26100), whose kernel was run on the processor the emulator has.

namespace sogen::test
{
    namespace
    {
        // From the stack pointer, rounded down to the alignment of the extended state, to the context.
        constexpr uint64_t length_of_frame = 0x680;

        constexpr uint64_t machine_frame_offset = 0x590;
        constexpr uint64_t state_header_offset = 0x5C0;

        CONTEXT64 fail_at(self_debugging_program& program, const uint64_t stack_pointer)
        {
            program.begin(undefined_instruction);
            program.cpu().reg(x86_register::rsp, stack_pointer);

            return program.run_to_exception();
        }
    }

    TEST(ExceptionFrameTest, TheContextLiesBelowTheStateOfTheProcessor)
    {
        self_debugging_program program{};

        for (uint64_t rest = 0; rest < state_alignment; rest += sizeof(uint64_t))
        {
            const auto stack_pointer = aligned_stack_pointer + rest;
            const auto context = fail_at(program, stack_pointer);
            const auto frame = program.cpu().reg(x86_register::rsp);

            EXPECT_EQ(aligned_stack_pointer - length_of_frame, frame) << rest;
            EXPECT_EQ(0x10005Fu, context.ContextFlags) << rest;
            EXPECT_EQ(stack_pointer, context.Rsp) << rest;

            const std::array<context_chunk, 4> chunks{
                {
                    {-0x4D0, static_cast<ULONG>(0x680 + rest)},
                    {-0x4D0, 0x4D0},
                    {0xF0, static_cast<ULONG>(0xC0 + rest)},
                    {0, 0},
                },
            };

            EXPECT_EQ(chunks, read_chunks(program, frame + context_ex_offset)) << rest;

            const auto header = program.emu.memory.read_memory<state_header>(frame + state_header_offset);
            EXPECT_EQ(unused_extended_state, header) << rest;
        }
    }

    TEST(ExceptionFrameTest, TheMachineFrameHasTheFailedInstructionAndItsStackPointer)
    {
        constexpr auto stack_pointer = aligned_stack_pointer + 0x28;

        self_debugging_program program{};
        fail_at(program, stack_pointer);

        const auto place = program.cpu().reg(x86_register::rsp) + machine_frame_offset;
        const auto machine_frame = program.emu.memory.read_memory<MACHINE_FRAME>(place);

        EXPECT_EQ(code_address, machine_frame.Rip);
        EXPECT_EQ(stack_pointer, machine_frame.Rsp);
    }

    TEST(ExceptionFrameTest, WhatTheKernelDoesNotFillKeepsTheBytesOfTheProgram)
    {
        self_debugging_program program{};
        fill_low_stack(program);
        fail_at(program, aligned_stack_pointer);

        const stack_parts expected{
            {0x30, 0x2A0},  // the context, without the homes of arguments and the registers of AVX
            {0x4B0, 0x588}, // its debug controls, the CONTEXT_EX and the record
            {0x590, 0x598}, // the machine frame: RIP
            {0x5A8, 0x5B0}, // and RSP
            {0x5C0, 0x600}, // the header of the extended state
        };

        EXPECT_EQ(expected, written_parts(program, program.cpu().reg(x86_register::rsp), length_of_frame));
    }

    // The guard page is met while the kernel writes the frame. The handlers are told of the overflow, in the context
    // and at the address of the exception that could not be told.
    TEST(ExceptionFrameTest, AStackThatEndsUnderTheFrameIsTheExceptionThatCounts)
    {
        self_debugging_program program{};
        const auto stack_pointer = find_end_of_stack(program) + 0x400;

        const auto context = fail_at(program, stack_pointer);
        const auto record = program.exception();
        const auto frame = program.cpu().reg(x86_register::rsp);

        EXPECT_EQ(stack_pointer - length_of_frame, frame);
        EXPECT_EQ(STATUS_STACK_OVERFLOW, static_cast<NTSTATUS>(record.ExceptionCode));
        EXPECT_EQ(code_address, record.ExceptionAddress);
        EXPECT_EQ(2u, record.NumberParameters);
        EXPECT_EQ(0u, record.ExceptionInformation[0]) << "the kernel reads the stack before it writes there";
        EXPECT_EQ(frame, record.ExceptionInformation[1]);

        EXPECT_EQ(code_address, context.Rip);
        EXPECT_EQ(stack_pointer, context.Rsp);
    }

    // The record a program raises is the program's own word, but for what the kernel keeps for itself: bit 28 of the
    // code. A record it is chained to stays where it is.
    TEST(ExceptionFrameTest, ARaisedExceptionHasTheRecordOfTheProgram)
    {
        constexpr DWORD kernel_bit = 0x10000000;
        constexpr DWORD code = 0xE0000002;
        constexpr uint64_t unused = 0x7777;

        self_debugging_program program{};
        const auto call = joined({program.load_service("NtRaiseException"), system_call});
        const auto context_place = program.data + 0x100;

        exception_record raised{};
        raised.ExceptionCode = code | kernel_bit;
        raised.ExceptionFlags = 0x40;
        raised.ExceptionRecord = 0x1234'5678;
        raised.ExceptionAddress = 0x1234;
        raised.NumberParameters = 2;

        std::ranges::fill(raised.ExceptionInformation, unused);

        const auto raise = [&] {
            program.emu.memory.write_memory(program.data, &raised, sizeof(raised));
            program.begin(call);

            const auto context = program.registers();
            program.emu.memory.write_memory(context_place, &context, sizeof(context));

            program.cpu().reg(x86_register::rcx, program.data);
            program.cpu().reg(x86_register::rdx, context_place);
            program.cpu().reg(x86_register::r8, uint64_t{TRUE});
        };

        raise();
        program.run_to_exception();

        const auto record = program.exception();

        EXPECT_EQ(code, record.ExceptionCode);
        EXPECT_EQ(raised.ExceptionFlags, record.ExceptionFlags);
        EXPECT_EQ(raised.ExceptionRecord, record.ExceptionRecord);
        EXPECT_EQ(raised.ExceptionAddress, record.ExceptionAddress);
        EXPECT_EQ(raised.NumberParameters, record.NumberParameters);
        EXPECT_EQ(unused, record.ExceptionInformation[1]);
        EXPECT_EQ(0u, record.ExceptionInformation[2]) << "one that the record does not count";

        raised.NumberParameters = std::size(raised.ExceptionInformation) + 1;
        raise();

        const auto refused = program.run_to(code_address + call.size());
        EXPECT_EQ(STATUS_INVALID_PARAMETER, static_cast<NTSTATUS>(refused.Rax));
    }

    TEST(ExceptionFrameTest, TheDispatcherBeginsWithTheRegistersOfTheProgram)
    {
        self_debugging_program program{};
        program.begin(joined({set_trap_flag, undefined_instruction}));

        auto registers = program.registers();
        fill_registers(registers);
        program.load_registers(registers);

        const auto context = program.run_to_exception();
        auto at_dispatcher = program.registers();

        EXPECT_EQ(trap_flag | resume_flag, context.EFlags & (trap_flag | resume_flag));
        EXPECT_EQ(resume_flag, at_dispatcher.EFlags & (trap_flag | resume_flag));

        expect_same_registers(registers, context, "in the context");

        at_dispatcher.Rsp = context.Rsp;
        expect_same_registers(registers, at_dispatcher, "at the dispatcher");
    }
}
