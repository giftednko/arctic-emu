#include "../emulation_test_utils.hpp"
#include <memory/memory_manager.hpp>

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t code_base = 0x10000;
        constexpr uint64_t page_size = 0x1000;
        constexpr uint64_t straddling_instruction = code_base + page_size - 2;
        constexpr std::array<uint8_t, 4> four_byte_nop{0x0F, 0x1F, 0x40, 0x00};

        // nop (4 times); rdtsc, where the run stops; jmp to itself
        constexpr std::array<uint8_t, 8> instructions{0x90, 0x90, 0x90, 0x90, 0x0F, 0x31, 0xEB, 0xFE};
    }

    TEST(ExecutionHookTest, FiresOnceAtEachHookedInstructionAlsoWhenItStraddlesTwoHookedPages)
    {
        auto emu = create_x86_64_emulator_from_environment();
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 2 * page_size, memory_permission::all));

        std::vector<uint8_t> code(2 * page_size, 0x90);
        std::ranges::copy(four_byte_nop, code.begin() + static_cast<ptrdiff_t>(straddling_instruction - code_base));
        emu->write_memory(code_base, code.data(), code.size());

        const std::array<uint64_t, 5> hooked{
            straddling_instruction - 6,
            straddling_instruction - 1,
            straddling_instruction,
            straddling_instruction + 4,
            straddling_instruction + 8,
        };

        std::vector<uint64_t> hits{};
        std::vector<emulator_hook*> hooks{};

        for (const auto address : hooked)
        {
            hooks.push_back(emu->hook_memory_execution(address, [&](cpu_interface& cpu, const uint64_t executed) {
                hits.push_back(executed);

                if (executed == hooked.back())
                {
                    cpu.stop();
                }
            }));
        }

        emu->reg<uint64_t>(x86_register::rip, hooked.front());
        emu->start();

        EXPECT_EQ(hits, std::vector<uint64_t>(hooked.begin(), hooked.end()));

        for (auto* hook : hooks)
        {
            emu->delete_hook(hook);
        }
    }

    TEST(ExecutionHookTest, RunsOnceForEachHookedInstructionOfAPage)
    {
        const auto machine = create_x86_64_emulator_from_environment();
        memory_manager memory{*machine};
        const auto code = memory.allocate_memory(0x1000, memory_permission::all);

        machine->write_memory(code, instructions.data(), instructions.size());

        std::vector<emulator_hook*> hooks{};

        hooks.push_back(machine->hook_instruction(x86_hookable_instructions::rdtsc, [](cpu_interface& cpu, uint64_t) {
            cpu.stop();
            return instruction_hook_continuation::skip_instruction;
        }));

        const std::vector<uint64_t> hooked{code, code + 1, code + 3};
        std::vector<uint64_t> executed{};

        for (const auto address : hooked)
        {
            hooks.push_back(machine->hook_memory_execution(address, [&](cpu_interface&, const uint64_t instruction) {
                executed.push_back(instruction);
            }));
        }

        auto& cpu = machine->get_cpu(0);
        cpu.reg(x86_register::rip, code);
        cpu.start();

        EXPECT_EQ(hooked, executed);

        for (auto* hook : hooks)
        {
            machine->delete_hook(hook);
        }
    }
}
