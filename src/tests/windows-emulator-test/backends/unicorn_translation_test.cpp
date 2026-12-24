#include <gtest/gtest.h>
#include <backend_selection.hpp>
#include <memory/memory_manager.hpp>

#include <array>

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t code_base = 0x10000;
        constexpr std::array<uint8_t, 5> loads_one{0xB8, 0x01, 0, 0, 0};
        constexpr std::array<uint8_t, 5> loads_two{0xB8, 0x02, 0, 0, 0};

        uint64_t run(x86_64_emulator& emu)
        {
            emu.reg<uint64_t>(x86_register::rax, 0);
            emu.reg<uint64_t>(x86_register::rip, code_base);
            emu.start(1);

            return emu.reg<uint64_t>(x86_register::rax);
        }
    }

    TEST(UnicornTranslationTest, CodeTheHostWritesReplacesCodeThatRan)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::all));

        emu->write_memory(code_base, loads_one.data(), loads_one.size());
        EXPECT_EQ(run(*emu), 1U);

        emu->write_memory(code_base, loads_two.data(), loads_two.size());
        EXPECT_EQ(run(*emu), 2U);
        ASSERT_TRUE(emu->try_write_memory(code_base, loads_one.data(), loads_one.size()));
        EXPECT_EQ(run(*emu), 1U);
    }

    TEST(UnicornTranslationTest, CodeThatRanDoesNotRunOnceItMayNot)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x2000, memory_permission::all));

        emu->write_memory(code_base, loads_one.data(), loads_one.size());

        size_t refused{};

        emu->hook_memory_violation(
            [&](cpu_interface&, uint64_t, size_t, const memory_operation operation, const memory_violation_type type) {
                refused += operation == memory_operation::exec && type == memory_violation_type::protection ? 1 : 0;
                return memory_violation_continuation::stop;
            }
        );

        EXPECT_EQ(run(*emu), 1U);
        ASSERT_TRUE(memory.protect_memory(code_base, 0x1000, memory_permission::read_write));
        EXPECT_THROW(run(*emu), std::exception);
        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 0U);
        EXPECT_EQ(refused, 1U);
        ASSERT_TRUE(memory.protect_memory(code_base, 0x1000, memory_permission::all));
        EXPECT_EQ(run(*emu), 1U);
    }
}
