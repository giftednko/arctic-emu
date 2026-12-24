#include <gtest/gtest.h>
#include <backend_selection.hpp>
#include <memory/memory_manager.hpp>
#include <array>
#include <stdexcept>

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t code_base = 0x10000;
        constexpr uint64_t data_base = 0x20000;

        std::unique_ptr<x86_64_emulator> machine()
        {
            auto emu = create_x86_64_emulator(backend_type::unicorn);
            emu->reg<uint64_t>(x86_register::rip, code_base);

            return emu;
        }

        template <size_t N>
        void code(x86_64_emulator& emu, const std::array<uint8_t, N>& bytes)
        {
            emu.write_memory(code_base, bytes.data(), bytes.size());
        }
    }

    TEST(UnicornHookExceptionTest, InteriorCodeHookPreservesFailureAndCanResume)
    {
        auto emu = machine();
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::all));

        code(*emu, std::array<uint8_t, 7>{0x90, 0x90, 0xb8, 0x2a, 0, 0, 0});

        auto* hook = emu->hook_memory_execution(code_base + 1, [](cpu_interface&, uint64_t) {
            throw std::logic_error("interior hook marker");
        });

        try
        {
            emu->start(3);
            FAIL() << "Hook failure was not propagated";
        }
        catch (const std::logic_error& error)
        {
            EXPECT_STREQ(error.what(), "interior hook marker");
        }

        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rip), code_base + 1);

        emu->delete_hook(hook);
        EXPECT_NO_THROW(emu->start(2));
        EXPECT_EQ(emu->reg<uint64_t>(x86_register::rax), 42u);
    }

    TEST(UnicornHookExceptionTest, ViolationFailureTakesPrecedenceOverUnmappedResult)
    {
        auto emu = machine();
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::all));

        code(*emu, std::array<uint8_t, 4>{0x90, 0x48, 0x8b, 0x00});
        emu->reg<uint64_t>(x86_register::rax, 0);

        emu->hook_memory_violation(
            [](
                cpu_interface&, uint64_t, size_t, memory_operation, memory_violation_type
            ) -> memory_violation_continuation { throw std::domain_error("violation marker"); }
        );

        EXPECT_THROW(emu->start(2), std::domain_error);
    }

    TEST(UnicornHookExceptionTest, DirectMmioReadAndWritePropagateTheirFailures)
    {
        auto emu = machine();
        memory_manager memory{*emu};

        memory.allocate_mmio(
            data_base,
            0x1000,
            [](uint64_t, void*, size_t) { throw std::domain_error("mmio read"); },
            [](uint64_t, const void*, size_t) { throw std::logic_error("mmio write"); }
        );

        uint64_t value{};
        EXPECT_THROW(emu->read_memory(data_base, &value, sizeof(value)), std::domain_error);
        EXPECT_THROW(emu->write_memory(data_base, &value, sizeof(value)), std::logic_error);
        EXPECT_THROW(emu->try_read_memory(data_base, &value, sizeof(value)), std::domain_error);
        EXPECT_THROW(emu->try_write_memory(data_base, &value, sizeof(value)), std::logic_error);
    }

    class UnicornThrowingHookTest : public testing::TestWithParam<int>
    {
    };

    TEST_P(UnicornThrowingHookTest, ReportsCallbackFailureAtTheRunBoundary)
    {
        auto emu = machine();
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(code_base, 0x1000, memory_permission::all));

        const auto kind = GetParam();

        ASSERT_TRUE(memory.allocate_memory(data_base, 0x1000, memory_permission::read_write));

        emu->reg<uint64_t>(x86_register::rax, data_base);

        if (kind == 0)
        {
            code(*emu, std::array<uint8_t, 2>{0x90, 0x90});
            emu->hook_basic_block([](cpu_interface&, const basic_block&) { throw std::domain_error("block"); });
        }
        else if (kind == 1)
        {
            code(*emu, std::array<uint8_t, 4>{0x90, 0x48, 0x8b, 0x08});

            emu->hook_memory_read(data_base, 8, [](cpu_interface&, uint64_t, const void*, size_t) {
                throw std::domain_error("read");
            });
        }
        else if (kind == 2)
        {
            code(*emu, std::array<uint8_t, 4>{0x90, 0x48, 0x89, 0x18});

            emu->hook_memory_write(data_base, 8, [](cpu_interface&, uint64_t, const void*, size_t) {
                throw std::domain_error("write");
            });
        }
        else if (kind == 3)
        {
            code(*emu, std::array<uint8_t, 2>{0x90, 0xcc});
            emu->hook_interrupt([](cpu_interface&, int) { throw std::domain_error("interrupt"); });
        }
        else
        {
            const auto instruction = kind == 4 ? x86_hookable_instructions::syscall : x86_hookable_instructions::cpuid;

            code(*emu, std::array<uint8_t, 3>{0x90, 0x0f, static_cast<uint8_t>(kind == 4 ? 0x05 : 0xa2)});

            emu->hook_instruction(instruction, [](cpu_interface&, uint64_t) -> instruction_hook_continuation {
                throw std::domain_error("instruction");
            });
        }

        EXPECT_THROW(emu->start(2), std::domain_error);
    }

    INSTANTIATE_TEST_SUITE_P(UnicornCallbackKinds, UnicornThrowingHookTest, testing::Values(0, 1, 2, 3, 4, 5));
}
