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

        constexpr uint64_t large_code = 0x100000;
        constexpr uint64_t larger_data = 0x200000;

        // The larger the memory, the further in front it stands in the processor's list, and the smallest is the last
        // one.
        void map_memory_of_different_sizes(memory_manager& memory)
        {
            ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::read_write));
            ASSERT_TRUE(memory.allocate_memory(large_code, 0x4000, memory_permission::all));
            ASSERT_TRUE(memory.allocate_memory(larger_data, 0x8000, memory_permission::read_write));
        }

        void expect_a_write_to_run_once(x86_64_emulator& emu, const uint64_t code, const uint64_t written)
        {
            const std::array<uint8_t, 5> program{
                0x48,
                0x89,
                0x03, // mov [rbx], rax
                0x90, // nop
                0x90, // nop
            };

            std::vector<uint64_t> begun{};

            emu.write_memory(code, program.data(), program.size());

            auto* hook = emu.hook_memory_execution([&](cpu_interface&, const uint64_t address) {
                begun.push_back(address); //
            });

            emu.reg<uint64_t>(x86_register::rbx, written);
            emu.reg<uint64_t>(x86_register::rip, code);
            emu.start(3);
            emu.delete_hook(hook);

            EXPECT_EQ(begun, (std::vector<uint64_t>{code, code + 3, code + 4}));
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

    TEST(UnicornCodeWriteTest, AWriteToMemoryOfAnotherSizeIsNoneToTheRunningCode)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        map_memory_of_different_sizes(memory);

        expect_a_write_to_run_once(*emu, large_code, larger_data);
    }

    TEST(UnicornCodeWriteTest, AWriteToMemoryThatTookAFreePlaceIsNoneToTheRunningCode)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        constexpr uint64_t given_back = 0x300000;
        constexpr uint64_t behind = 0x400000;

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::read_write));
        ASSERT_TRUE(memory.allocate_memory(large_code, 0x100000, memory_permission::all));
        ASSERT_TRUE(memory.allocate_memory(behind, 0x1000, memory_permission::read_write));
        ASSERT_TRUE(memory.allocate_memory(given_back, 0x1000, memory_permission::read_write));

        ASSERT_TRUE(memory.release_memory(given_back, 0));
        ASSERT_TRUE(memory.allocate_memory(larger_data, 0x1000, memory_permission::read_write));

        for (uint64_t page = 0; page < 0x100000; page += 0x1000)
        {
            expect_a_write_to_run_once(*emu, large_code + page, larger_data);
        }
    }

    TEST(UnicornCodeWriteTest, AProgramThatWritesItsCodeAnewRunsTheNewOneBesideMemoryOfAnotherSize)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        map_memory_of_different_sizes(memory);

        // The run ends well behind the second call: the blocks at its end are made for it alone.
        const std::array<uint8_t, 26> program{
            0xc7, 0x07, 0xb0, 0x01, 0xc3, 0x00,             // mov dword [rdi], (mov al, 1; ret)
            0xff, 0xd7,                                     // call rdi
            0x88, 0xc3,                                     // mov bl, al
            0xc7, 0x07, 0xb0, 0x02, 0xc3, 0x00,             // mov dword [rdi], (mov al, 2; ret)
            0xff, 0xd7,                                     // call rdi
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // nop
        };

        emu->write_memory(large_code, program.data(), program.size());

        emu->reg<uint64_t>(x86_register::rdi, large_code + 0x1000);

        // The stack has a place of its own in the TLB, so that the entry of the page with the code stays.
        emu->reg<uint64_t>(x86_register::rsp, larger_data + 0x4000);
        emu->reg<uint64_t>(x86_register::rip, large_code);
        emu->start(17);

        EXPECT_EQ(emu->read_instruction_pointer(), large_code + program.size());
        EXPECT_EQ(emu->reg<uint8_t>(x86_register::bl), 1u);
        EXPECT_EQ(emu->reg<uint8_t>(x86_register::al), 2u);
    }
}
