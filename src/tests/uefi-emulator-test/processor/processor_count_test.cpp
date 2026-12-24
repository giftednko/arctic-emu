#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "engine.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <vector>

// How far the engine goes with a number of instructions, and that nothing but the program leaves a trace in its page
// tables.

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t memory_size = 0x200000;
        constexpr uint64_t code = 0x7000;
        constexpr uint64_t level_4 = 0x10000;
        constexpr uint64_t level_3 = 0x11000;
        constexpr uint64_t level_2 = 0x12000;

        // Memory of the machine that its page tables do not have.
        constexpr uint64_t device_memory = 0x40000000;
        constexpr uint64_t page_size = 0x1000;
        constexpr uint64_t last_entry = level_4 + 511 * 8;
        constexpr uint64_t present = 0x3;
        constexpr uint64_t accessed = 0x20;
        constexpr uint64_t large_page = 0x80;

        class machine_with_paging
        {
          public:
            explicit machine_with_paging(const std::span<const uint8_t> program)
            {
                constexpr uint32_t msr_efer = 0xC0000080;

                must(uc_open(UC_ARCH_X86, UC_MODE_64, &this->uc_));
                must(uc_mem_map(this->uc_, 0, memory_size, UC_PROT_ALL));
                must(uc_mem_map(this->uc_, device_memory, page_size, UC_PROT_ALL));

                const std::vector<uint8_t> nops(page_size, 0x90);
                must(uc_mem_write(this->uc_, code, nops.data(), nops.size()));
                must(uc_mem_write(this->uc_, code, program.data(), program.size()));

                this->put(level_4, level_3 | present);
                this->put(last_entry, level_3 | present);
                this->put(level_3, level_2 | present);
                this->put(level_2, present | large_page);

                this->set(UC_X86_REG_CR3, level_4);
                this->set(UC_X86_REG_CR4, 0x20);

                uc_x86_msr efer{.rid = msr_efer, .value = 0x500};
                must(uc_reg_write(this->uc_, UC_X86_REG_MSR, &efer));
                this->set(UC_X86_REG_CR0, 0x80010033);

                uc_hook hook{};

                must(uc_hook_add(
                    this->uc_,
                    &hook,
                    UC_HOOK_INSN,
                    reinterpret_cast<void*>(&remove_device_memory),
                    nullptr,
                    1,
                    0,
                    UC_X86_INS_OUT
                ));
            }

            ~machine_with_paging()
            {
                uc_close(this->uc_);
            }

            machine_with_paging(const machine_with_paging&) = delete;
            machine_with_paging& operator=(const machine_with_paging&) = delete;
            machine_with_paging(machine_with_paging&&) = delete;
            machine_with_paging& operator=(machine_with_paging&&) = delete;

            uint64_t run(const size_t instructions)
            {
                must(uc_emu_start(this->uc_, code, UINT64_MAX, 0, instructions));

                uint64_t place{};
                must(uc_reg_read(this->uc_, UC_X86_REG_RIP, &place));

                return place - code;
            }

            uint64_t get(const uint64_t address)
            {
                uint64_t value{};
                must(uc_mem_read(this->uc_, address, &value, sizeof(value)));

                return value;
            }

          private:
            uc_engine* uc_{};

            static void remove_device_memory(uc_engine* uc, uint32_t, int, uint32_t, void*)
            {
                must(uc_mem_unmap(uc, device_memory, page_size));
            }

            void put(const uint64_t address, const uint64_t value)
            {
                must(uc_mem_write(this->uc_, address, &value, sizeof(value)));
            }

            void set(const int id, const uint64_t value)
            {
                must(uc_reg_write(this->uc_, id, &value));
            }
        };
    }

    TEST(ProcessorCountTest, MemoryThatGoesAwayIsNoInstruction)
    {
        // out 0x80, al
        machine_with_paging machine{std::array<uint8_t, 2>{0xE6, 0x80}};
        EXPECT_EQ(machine.run(10), 2U + 9U);
    }

    TEST(ProcessorCountTest, ARunUsesNoPageTablesButThoseOfItsProgram)
    {
        machine_with_paging machine{{}};
        EXPECT_EQ(machine.run(10), 10U);
        EXPECT_NE(machine.get(level_4) & accessed, 0U);
        EXPECT_EQ(machine.get(last_entry) & accessed, 0U);
    }
}

#endif
