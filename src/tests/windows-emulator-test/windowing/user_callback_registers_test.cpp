#include "../std_include.hpp"
#include "../self_debugging_program.hpp"

// What a program finds in its registers where the kernel calls one of its functions, and behind the system call that
// made the kernel do so. The values are those of Windows 11 (26100).

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t any_function = 0x1234;
        constexpr uint64_t callback_offset = 0x100;

        constexpr uint32_t default_mxcsr = 0x1F80;
        constexpr uint32_t rounds_down = 0x3F80;
        constexpr uint16_t x87_rounds_up = 0xB7F;

        // The program enumerates the monitors. Its own function takes the place of ntdll's dispatcher of callbacks,
        // changes what it can, and ends by NtCallbackReturn.
        class enumerating_program : public self_debugging_program
        {
          public:
            uint64_t behind_call{};

            enumerating_program()
            {
                auto* win32u = this->emu.mod_manager.map_module(R"(C:\Windows\System32\win32u.dll)", this->emu.log);

                if (!win32u)
                {
                    throw std::runtime_error("win32u.dll is missing");
                }

                const auto call = joined({this->load_service(*win32u, "NtUserEnumDisplayMonitors"), system_call});
                this->behind_call = code_address + call.size();
                this->begin(call);

                auto registers = this->registers();
                fill_registers(registers);

                registers.Rcx = 0;
                registers.Rdx = 0;
                registers.R8 = any_function;
                registers.R9 = 0;

                this->load_registers(registers);
            }

            CONTEXT64 run_to_callback()
            {
                return this->run_to(this->emu.process.ki_user_callback_dispatcher);
            }

            void return_from_callback()
            {
                const auto place = code_address + callback_offset;
                const auto instructions = joined({this->load_service("NtCallbackReturn"), system_call});

                this->emu.memory.write_memory(place, instructions.data(), instructions.size());

                auto registers = this->registers();
                const auto stack_pointer = registers.Rsp;

                fill_registers(registers);

                registers.Rip = place;
                registers.Rsp = stack_pointer;
                registers.Rcx = 0;
                registers.Rdx = 0;
                registers.R8 = 0;
                registers.EFlags |= 0x8D5; // each of the flags that an instruction sets by its result
                registers.MxCsr = rounds_down;
                registers.FltSave.MxCsr = rounds_down;
                registers.FltSave.ControlWord = x87_rounds_up;

                this->load_registers(registers);
            }
        };
    }

    TEST(UserCallbackRegistersTest, ACallbackBeginsWithNothingButTheFramePointer)
    {
        enumerating_program program{};
        const auto registers = program.registers();
        const auto at_callback = program.run_to_callback();

        CONTEXT64 expected{};
        expected.Rsp = at_callback.Rsp;
        expected.Rbp = registers.Rbp;
        expected.EFlags = registers.EFlags;

        expected = behind_system_call(expected, program.emu.process.ki_user_callback_dispatcher, 0);

        EXPECT_EQ(registers.EFlags, at_callback.EFlags);
        EXPECT_EQ(default_mxcsr, at_callback.MxCsr);

        expect_same_registers(expected, at_callback, "at the callback");
    }

    // Only the x87 state is nobody's: the kernel does not touch it.
    TEST(UserCallbackRegistersTest, ACallbackChangesNoRegisterOfItsCaller)
    {
        enumerating_program program{};
        const auto registers = program.registers();

        program.run_to_callback();
        program.return_from_callback();

        const auto behind = program.run_to(program.behind_call);

        EXPECT_EQ(registers.EFlags, behind.EFlags);
        EXPECT_EQ(default_mxcsr, behind.MxCsr);
        EXPECT_EQ(x87_rounds_up, behind.FltSave.ControlWord);

        expect_same_registers(
            behind_system_call(registers, program.behind_call, behind.Rax), behind, "behind the call"
        );
    }
}
