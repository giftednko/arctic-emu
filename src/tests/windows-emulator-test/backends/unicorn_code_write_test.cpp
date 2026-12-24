#include <gtest/gtest.h>
#include <backend_selection.hpp>
#include <memory/memory_manager.hpp>
#include <array>

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t code_base = 0x10000;

        std::array<uint8_t, 10> load_rax(const uint8_t value)
        {
            return {0x48, 0xb8, value, 0, 0, 0, 0, 0, 0, 0};
        }

        uint64_t execute(x86_64_emulator& emu, const uint64_t address)
        {
            emu.reg<uint64_t>(x86_register::rip, address);
            emu.reg<uint64_t>(x86_register::rax, 0);
            emu.start(1);

            return emu.reg<uint64_t>(x86_register::rax);
        }
    }

    TEST(UnicornCodeWriteTest, BothHostWriteMethodsReplaceCachedInstructions)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::read_exec));

        const auto one = load_rax(1);
        emu->write_memory(code_base, one.data(), one.size());

        ASSERT_EQ(execute(*emu, code_base), 1u);

        const auto two = load_rax(2);
        emu->write_memory(code_base, two.data(), two.size());

        EXPECT_EQ(execute(*emu, code_base), 2u);

        const auto three = load_rax(3);
        ASSERT_TRUE(emu->try_write_memory(code_base, three.data(), three.size()));
        EXPECT_EQ(execute(*emu, code_base), 3u);
    }

    TEST(UnicornCodeWriteTest, WritesAcrossSeparatelyMappedPagesReplaceSecondPageCode)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::read_exec));
        ASSERT_TRUE(memory.allocate_memory(0x30000, 0x1000, memory_permission::read_write));
        ASSERT_TRUE(memory.allocate_memory(code_base + 0x1000, 0x1000, memory_permission::read_exec));

        const auto one = load_rax(1);
        emu->write_memory(code_base + 0x1000, one.data(), one.size());

        ASSERT_EQ(execute(*emu, code_base + 0x1000), 1u);

        const std::array<uint8_t, 12> replacement{0x90, 0x90, 0x48, 0xb8, 2, 0, 0, 0, 0, 0, 0, 0};
        emu->write_memory(code_base + 0xffe, replacement.data(), replacement.size());

        EXPECT_EQ(execute(*emu, code_base + 0x1000), 2u);
    }

    TEST(UnicornCodeWriteTest, EmptyAndFailedWritesPreserveCachedInstructions)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::read_exec));

        const auto one = load_rax(1);
        emu->write_memory(code_base, one.data(), one.size());

        ASSERT_EQ(execute(*emu, code_base), 1u);
        EXPECT_NO_THROW(emu->write_memory(code_base, one.data(), 0));
        EXPECT_TRUE(emu->try_write_memory(code_base, one.data(), 0));
        EXPECT_FALSE(emu->try_write_memory(0x50000, one.data(), one.size()));
        EXPECT_EQ(execute(*emu, code_base), 1u);
    }
}
