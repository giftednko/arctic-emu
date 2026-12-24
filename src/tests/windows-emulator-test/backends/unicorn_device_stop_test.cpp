#include "../std_include.hpp"

#include <cstring>
#include <vector>

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t code_address = 0x10000;
        constexpr uint64_t data_address = 0x40000;
        constexpr uint64_t device_address = 0x50000;
        constexpr size_t enough = 1'000'000;

        // A machine with a device that stops the run at each of its accesses, or at every so manieth.
        class UnicornDeviceStopTest : public testing::Test
        {
          protected:
            std::unique_ptr<x86_64_emulator> machine{};
            std::unique_ptr<memory_manager> memory{};
            size_t reads{};
            size_t writes{};
            size_t stops_every{1};
            uint64_t end{};

            void SetUp() override
            {
#ifdef _M_ARM64
                GTEST_SKIP() << "Unicorn backend is not available on Windows ARM64";
#else
                machine = create_x86_64_emulator(backend_type::unicorn);
                memory = std::make_unique<memory_manager>(*machine);

                ASSERT_TRUE(memory->allocate_memory(code_address, 0x10000, memory_permission::all));
                ASSERT_TRUE(memory->allocate_memory(data_address, 0x1000, memory_permission::read_write));

                ASSERT_TRUE(memory->allocate_mmio(
                    device_address,
                    0x1000,
                    [this](const uint64_t, void* data, const size_t size) {
                        const auto value = static_cast<uint64_t>(++this->reads);
                        memcpy(data, &value, size);
                        this->stop_if_due();
                    },
                    [this](const uint64_t, const void*, const size_t) {
                        ++this->writes;
                        this->stop_if_due();
                    }
                ));

                machine->reg(x86_register::rdi, device_address);
                machine->reg(x86_register::rsi, data_address);
#endif
            }

            void stop_if_due()
            {
                if ((this->reads + this->writes) % this->stops_every == 0)
                {
                    this->machine->stop();
                }
            }

            void write_code(const std::vector<uint8_t>& code)
            {
                machine->write_memory(code_address, code.data(), code.size());
                end = code_address + code.size();
                machine->write_memory(end, std::array<uint8_t, 2>{0xEB, 0xFE});
                machine->reg(x86_register::rip, code_address);
            }

            // Runs so many instructions in as many pieces as the device makes of them.
            void run_to_the_end(size_t instructions)
            {
                while (instructions != 0)
                {
                    machine->start(instructions);

                    const auto run = std::min(machine->counted_instructions(), instructions);
                    ASSERT_NE(run, 0u) << "at " << std::hex << machine->read_instruction_pointer();

                    instructions -= run;
                }

                EXPECT_EQ(machine->read_instruction_pointer(), end);
            }
        };

        std::vector<uint8_t> repeated(const std::vector<uint8_t>& instruction, const size_t count)
        {
            std::vector<uint8_t> code{};

            for (size_t i = 0; i < count; ++i)
            {
                code.insert(code.end(), instruction.begin(), instruction.end());
            }

            return code;
        }
    }

    TEST_F(UnicornDeviceStopTest, AWriteThatStopsTheRunIsMadeOnce)
    {
        write_code(
            {0x89,
             0x07, // mov [rdi], eax
             0x48,
             0xFF,
             0xC1}
        ); // inc rcx

        machine->reg(x86_register::rcx, 0);

        machine->start(enough);
        EXPECT_EQ(writes, 1u);
        EXPECT_EQ(machine->counted_instructions(), 1u);
        EXPECT_EQ(machine->read_instruction_pointer(), code_address + 2);
        EXPECT_EQ(machine->reg(x86_register::rcx), 0u);

        machine->start(1);
        EXPECT_EQ(writes, 1u);
        EXPECT_EQ(machine->reg(x86_register::rcx), 1u);
    }

    TEST_F(UnicornDeviceStopTest, AReadThatStopsTheRunIsMadeOnce)
    {
        write_code(
            {0x8B,
             0x07, // mov eax, [rdi]
             0x48,
             0xFF,
             0xC1}
        ); // inc rcx

        machine->reg(x86_register::rcx, 0);

        machine->start(enough);
        EXPECT_EQ(reads, 1u);
        EXPECT_EQ(machine->reg(x86_register::rax), 1u);
        EXPECT_EQ(machine->counted_instructions(), 1u);
        EXPECT_EQ(machine->read_instruction_pointer(), code_address + 2);
    }

    // The translator cuts a long row of instructions into blocks and joins them when it comes from one to the next, so
    // a stop is tried behind each instruction of three pages, before the blocks are joined and after.
    TEST_F(UnicornDeviceStopTest, AStopAtTheEndOfABlockLeavesTheNextInstructionToCome)
    {
        constexpr std::array<uint8_t, 2> write_eax{0x89, 0x07};
        constexpr size_t count = 3 * 0x1000 / write_eax.size();

        write_code(repeated({write_eax.begin(), write_eax.end()}, count + 1));

        for (size_t round = 0; round < 2; ++round)
        {
            for (size_t stop = 1; stop <= count; ++stop)
            {
                writes = 0;
                stops_every = stop;
                machine->reg(x86_register::rip, code_address);
                machine->start(enough);

                ASSERT_EQ(writes, stop);
                ASSERT_EQ(machine->counted_instructions(), stop);
                ASSERT_EQ(machine->read_instruction_pointer(), code_address + stop * write_eax.size());
            }
        }
    }

    TEST_F(UnicornDeviceStopTest, AStopInFrontOfABlockThatIsJumpedToIsAtThatBlock)
    {
        write_code(
            {0xB9,
             0x64,
             0x00,
             0x00,
             0x00, // mov ecx, 100
             0x89,
             0x07, // again: mov [rdi], eax
             0xEB,
             0x00, // jmp next
             0x01,
             0x0E, // next: add [rsi], ecx
             0xFF,
             0xC9, // dec ecx
             0x75,
             0xF6}
        ); // jnz again

        for (const size_t every : {enough, size_t{1}, size_t{3}, size_t{1}})
        {
            SCOPED_TRACE(every);
            stops_every = every;
            writes = 0;
            machine->write_memory(data_address, std::array<uint8_t, 4>{});
            machine->reg(x86_register::rip, code_address);
            run_to_the_end(501);

            EXPECT_EQ(writes, 100u);
            EXPECT_EQ(machine->read_memory<uint32_t>(data_address), 5050u);
        }
    }

    TEST_F(UnicornDeviceStopTest, AnInstructionWithTwoAccessesIsStoppedBehindBoth)
    {
        write_code(
            {0x01,
             0x07, // add [rdi], eax
             0x66,
             0xFF,
             0x37, // push word [rdi]
             0x66,
             0x8F,
             0x07, // pop word [rdi]
             0xF0,
             0x0F,
             0xC1,
             0x07}
        ); // lock xadd [rdi], eax

        const auto stack = data_address + 0x800;
        machine->reg(x86_register::rsp, stack);

        machine->start(enough);
        EXPECT_EQ(reads, 1u);
        EXPECT_EQ(writes, 1u);
        EXPECT_EQ(machine->read_instruction_pointer(), code_address + 2);

        machine->start(enough);
        EXPECT_EQ(reads, 2u);
        EXPECT_EQ(machine->reg(x86_register::rsp), stack - 2);
        EXPECT_EQ(machine->read_memory<uint16_t>(stack - 2), 2u);

        machine->start(enough);
        EXPECT_EQ(writes, 2u);
        EXPECT_EQ(machine->reg(x86_register::rsp), stack);
        EXPECT_EQ(machine->read_instruction_pointer(), code_address + 8);

        machine->start(enough);
        EXPECT_EQ(reads, 3u);
        EXPECT_EQ(writes, 3u);
        EXPECT_EQ(machine->reg<uint32_t>(x86_register::eax), 3u);
        EXPECT_EQ(machine->read_instruction_pointer(), end);
    }

    TEST_F(UnicornDeviceStopTest, ARepeatedInstructionGoesOnWhereItWasStopped)
    {
        write_code({0xF3, 0xAB}); // rep stosd
        machine->reg(x86_register::rcx, 100);
        machine->start(enough);

        EXPECT_EQ(writes, 1u);
        EXPECT_EQ(machine->reg(x86_register::rcx), 99u);
        EXPECT_EQ(machine->reg(x86_register::rdi), device_address + 4);

        // The engine counts each round, and the one that finds nothing left.
        run_to_the_end(100);
        EXPECT_EQ(writes, 100u);
        EXPECT_EQ(machine->reg(x86_register::rcx), 0u);
        EXPECT_EQ(machine->reg(x86_register::rdi), device_address + 400);
    }
}
