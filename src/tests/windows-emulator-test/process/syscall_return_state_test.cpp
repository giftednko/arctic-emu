#include "../std_include.hpp"
#include "../self_debugging_program.hpp"

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t no_handle = 0x7FFF'FFF0;

        uint64_t select_syscall(windows_emulator& emu, const char* name)
        {
            const auto address = emu.mod_manager.ntdll->find_export(name);
            const auto bytes = emu.emu().read_memory<std::array<uint8_t, 32>>(address);
            uint32_t id{};

            std::memcpy(&id, bytes.data() + 4, sizeof(id));
            emu.vcpu(0).x64_cpu().reg(x86_register::eax, id);

            for (size_t i = 0; i + 1 < bytes.size(); ++i)
            {
                if (bytes[i] == 0x0f && bytes[i + 1] == 0x05)
                {
                    emu.vcpu(0).x64_cpu().reg(x86_register::rip, address + i);
                    return address + i;
                }
            }

            throw std::runtime_error("Selected NTDLL has no bounded x64 syscall stub");
        }

        uint32_t service_number(const code_bytes& load_service)
        {
            uint32_t number{};
            std::memcpy(&number, load_service.data() + 4, sizeof(number));

            return number;
        }

        handle main_thread(self_debugging_program& program)
        {
            return program.emu.process.threads.find_handle(program.thread());
        }

        // Runs to the wait of a call that ends by itself a millisecond later.
        void wait_in_call(self_debugging_program& program, const code_bytes& call, const CONTEXT64& registers)
        {
            constexpr size_t instructions = 3;

            program.emu.memory.write_memory(program.data, one_millisecond);
            program.begin(call);
            program.load_registers(registers);
            program.emu.start(instructions);

            ASSERT_TRUE(program.thread().await_time.has_value());
        }
    }

    TEST(SyscallReturnStateTest, OrdinaryReturnSavesContinuationAndFlags)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::read_write);
        const auto site = select_syscall(emu, "NtQueryPerformanceCounter");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 8);
        emu.vcpu(0).x64_cpu().reg(x86_register::rcx, uint64_t{0x1122334455667788});
        emu.vcpu(0).x64_cpu().reg(x86_register::r11, uint64_t{0x7766554433221100});
        emu.vcpu(0).x64_cpu().reg(x86_register::eflags, uint32_t{0x246});
        emu.start(1);

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), site + 2);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), site + 2);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r11), 0x246u);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rax), STATUS_SUCCESS);
    }

    TEST(SyscallReturnStateTest, DirectAndScheduledInstrumentationReturnsUseCallbackInRcx)
    {
        for (const bool yields : {false, true})
        {
            auto emu = create_sample_emulator();
            emu.start(1);

            const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
            const auto callback = data + 256;

            emu.emu().write_memory<uint8_t>(callback, 0x90);
            emu.process.instrumentation_callback = callback;

            const auto site = select_syscall(emu, yields ? "NtYieldExecution" : "NtQueryPerformanceCounter");

            emu.vcpu(0).x64_cpu().reg(x86_register::r10, data);
            emu.vcpu(0).x64_cpu().reg(x86_register::rdx, data + 8);
            emu.vcpu(0).x64_cpu().reg(x86_register::rcx, uint64_t{0x1122334455667788});
            emu.vcpu(0).x64_cpu().reg(x86_register::r11, uint64_t{0x7766554433221100});
            emu.vcpu(0).x64_cpu().reg(x86_register::eflags, uint32_t{0x246});
            emu.start(yields ? 2 : 1);

            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), callback + (yields ? 1 : 0));
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), callback);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r10), site + 2);
            EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r11), 0x246u);
        }
    }

    TEST(SyscallReturnStateTest, ContinueRestoredContextTakesPrecedenceOverSyscallState)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        const auto data = emu.memory.allocate_memory(4096, memory_permission::all);
        CONTEXT64 context{};

        context.ContextFlags = CONTEXT_AMD64_MAIN | 3;
        cpu_context::save(emu.vcpu(0).x64_cpu(), context);

        context.Rip = data + 2048;
        context.Rcx = 0x1122334455667788;
        context.R11 = 0x7766554433221100;

        emu.emu().write_memory(data, context);
        emu.process.instrumentation_callback = data + 3072;
        select_syscall(emu, "NtContinue");

        emu.vcpu(0).x64_cpu().reg(x86_register::r10, data);
        emu.vcpu(0).x64_cpu().reg(x86_register::rdx, uint64_t{0});
        emu.start(1);

        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rip), context.Rip);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::rcx), context.Rcx);
        EXPECT_EQ(emu.vcpu(0).x64_cpu().reg<uint64_t>(x86_register::r11), context.R11);
    }

    TEST(SyscallReturnStateTest, EveryCallLeavesTheSameInTheVolatileRegisters)
    {
        const code_bytes load_no_service{0x49, 0x89, 0xCA, 0xB8, 0xFF, 0x0F, 0x00, 0x00}; // as the stubs: 0FFFh

        self_debugging_program program{};
        program.emu.memory.write_memory(program.data, one_millisecond);

        struct call
        {
            const char* name{};
            code_bytes instructions{};
            uint64_t first_argument{};
            uint32_t result{};
        };

        const auto test_alert = program.load_service("NtTestAlert");
        const auto close = program.load_service("NtClose");
        const auto delay = program.load_service("NtDelayExecution");

        const std::vector<call> calls{
            {"a call", joined({test_alert, system_call}), 0, STATUS_SUCCESS},
            {"a call that fails", joined({close, system_call}), no_handle, 0xC0000008},
            {"a call that waits", joined({delay, system_call}), FALSE, STATUS_SUCCESS},
            {"a call of no service", joined({load_no_service, system_call}), 0, 0xC000001C},
            {"int 2Eh", joined({test_alert, system_interrupt}), 0, STATUS_SUCCESS},
            {"an int 2Eh that fails", joined({close, system_interrupt}), no_handle, 0xC0000008},
            {"an int 2Eh that waits", joined({delay, system_interrupt}), FALSE, STATUS_SUCCESS},
        };

        for (const auto& [name, instructions, first_argument, result] : calls)
        {
            program.begin(instructions);

            auto registers = program.registers();
            fill_registers(registers);
            registers.Rcx = first_argument;
            registers.Rdx = program.data;
            program.load_registers(registers);

            const auto behind = code_address + instructions.size();
            const auto actual = program.run_to(behind);

            EXPECT_EQ(registers.EFlags, actual.EFlags) << name;

            expect_same_registers(behind_system_call(registers, behind, result), actual, name);
        }
    }

    // A thread can be asked to give its processor up before it runs, and the processor does not stop for that.
    TEST(SyscallReturnStateTest, ACallReturnsItsResultToAThreadThatWasAskedForItsProcessor)
    {
        self_debugging_program program{};
        const auto call = joined({program.load_service("NtClose"), system_call});

        program.begin(call);
        program.cpu().reg(x86_register::rcx, no_handle);

        program.emu.callbacks.on_thread_resume = [&](uint32_t) {
            program.emu.vcpu(0).switch_thread = true;
        };

        const auto behind = program.run_to(code_address + call.size());
        EXPECT_EQ(STATUS_INVALID_HANDLE, static_cast<NTSTATUS>(behind.Rax));
    }

    TEST(SyscallReturnStateTest, TheContextOfAWaitingThreadHasItsCall)
    {
        self_debugging_program program{};
        const auto load_service = program.load_service("NtDelayExecution");
        const auto call = joined({load_service, system_call});

        program.begin(call);

        auto registers = program.registers();
        fill_registers(registers);
        registers.Rcx = FALSE;
        registers.Rdx = program.data;

        wait_in_call(program, call, registers);

        const auto context = program.context_of(main_thread(program));

        EXPECT_EQ(code_address + call.size(), context.Rip);
        EXPECT_EQ(service_number(load_service), context.Rax);
        EXPECT_EQ(FALSE, context.Rcx);
        EXPECT_EQ(program.data, context.Rdx);
        EXPECT_EQ(registers.Rbx, context.Rbx);
        EXPECT_EQ(registers.R15, context.R15);
    }

    // What the kernel has saved of the thread is written, and the way back to the program takes some of it from
    // elsewhere.
    TEST(SyscallReturnStateTest, TheVolatileRegistersWrittenDuringAWaitAreLost)
    {
        constexpr uint32_t carry_and_parity = 0x5;

        self_debugging_program program{};
        const auto call = joined({program.load_service("NtDelayExecution"), system_call});
        const auto behind = code_address + call.size();

        program.begin(call);

        auto registers = program.registers();
        registers.Rcx = FALSE;
        registers.Rdx = program.data;

        wait_in_call(program, call, registers);

        const auto thread = main_thread(program);
        auto written = program.context_of(thread);

        fill_registers(written);
        written.EFlags |= carry_and_parity;
        program.set_context_of(thread, written);

        const auto seen = program.context_of(thread);
        expect_same_registers(written, seen, "while the thread waits");

        auto expected = behind_system_call(written, behind, STATUS_SUCCESS);
        expected.R11 = written.EFlags & ~always_one_flag;

        const auto actual = program.run_to(behind);
        expect_same_registers(expected, actual, "behind the wait");

        EXPECT_EQ(interrupt_flag | always_one_flag | carry_and_parity, actual.EFlags);
    }
}
