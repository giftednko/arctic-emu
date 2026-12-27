#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "long_mode_machine.hpp"

#include <cstdint>
#include <optional>
#include <vector>

// What the processor has no meaning for, and refuses: encodings that are no instructions, bits that its registers do
// not have, and what the error code says of an exception that comes on the way to a handler (Intel 64 and IA-32
// Architectures Software Developer's Manual, volume 2, the opcode maps and the exceptions of each instruction, and
// volume 3, 2.5 and chapter 7).

namespace sogen::test
{
    namespace
    {
        using namespace long_mode;

        using instruction = std::vector<uint8_t>;

        struct encoding
        {
            const char* name{};
            instruction bytes{};
        };

        constexpr uint64_t bit(const uint32_t number)
        {
            return uint64_t{1} << number;
        }

        constexpr exception refused{general_protection, 0, code};
    }

    TEST(ProcessorFaultsTest, AnEncodingWithoutAMeaningIsNoInstruction)
    {
        const std::vector<encoding> encodings{
            // They have a register where they need memory.
            {"movlpd xmm0, xmm1", {0x66, 0x0F, 0x12, 0xC1}},
            {"movhpd xmm0, xmm1", {0x66, 0x0F, 0x16, 0xC1}},
            {"movntps xmm1, xmm0", {0x0F, 0x2B, 0xC1}},
            {"movnti ecx, eax", {0x0F, 0xC3, 0xC1}},
            {"movbe eax, ecx", {0x0F, 0x38, 0xF0, 0xC1}},
            {"movntdqa xmm0, xmm1", {0x66, 0x0F, 0x38, 0x2A, 0xC1}},
            {"lddqu xmm0, xmm1", {0xF2, 0x0F, 0xF0, 0xC1}},

            // They have memory where they need a register.
            {"movmskps eax, [rdi]", {0x0F, 0x50, 0x07}},
            {"movmskpd eax, [rdi]", {0x66, 0x0F, 0x50, 0x07}},
            {"pmovmskb eax, [rdi]", {0x66, 0x0F, 0xD7, 0x07}},
            {"movq2dq xmm0, [rdi]", {0xF3, 0x0F, 0xD6, 0x07}},
            {"movdq2q mm0, [rdi]", {0xF2, 0x0F, 0xD6, 0x07}},
            {"pextrw eax, [rdi], 0", {0x66, 0x0F, 0xC5, 0x07, 0x00}},
            {"maskmovdqu xmm0, [rdi]", {0x66, 0x0F, 0xF7, 0x07}},

            // They have a prefix that makes another instruction of others.
            {"movnti [rdi], eax with 66", {0x66, 0x0F, 0xC3, 0x07}},
            {"movnti [rdi], eax with F2", {0xF2, 0x0F, 0xC3, 0x07}},
            {"movnti [rdi], eax with F3", {0xF3, 0x0F, 0xC3, 0x07}},
            {"movmskps eax, xmm1 with F3", {0xF3, 0x0F, 0x50, 0xC1}},

            // They belong to SSE4A, which this processor says it does not have.
            {"extrq xmm0, 0, 0", {0x66, 0x0F, 0x78, 0xC0, 0x00, 0x00}},
            {"extrq xmm0, xmm1", {0x66, 0x0F, 0x79, 0xC1}},
            {"insertq xmm0, xmm1, 0, 0", {0xF2, 0x0F, 0x78, 0xC1, 0x00, 0x00}},
            {"insertq xmm0, xmm1", {0xF2, 0x0F, 0x79, 0xC1}},
            {"movntss [rdi], xmm0", {0xF3, 0x0F, 0x2B, 0x07}},
            {"movntsd [rdi], xmm0", {0xF2, 0x0F, 0x2B, 0x07}},
        };

        machine system{{}, UC_CPU_X86_ICELAKE_CLIENT};
        system.set(UC_X86_REG_RDI, data);

        for (const auto& [name, bytes] : encodings)
        {
            EXPECT_EQ(system.attempt(bytes), (exception{invalid_opcode, 0, code})) << name;
        }
    }

    TEST(ProcessorFaultsTest, APrefetchOfARegisterDoesNothing)
    {
        constexpr uint64_t before = 5;

        machine system{};
        system.set(UC_X86_REG_RAX, before);

        for (const auto hint : instruction{0xC0, 0xC8, 0xD0, 0xD8})
        {
            EXPECT_EQ(system.attempt(instruction{0x0F, 0x18, hint}), std::nullopt);
            EXPECT_EQ(system.get(UC_X86_REG_RAX), before);
        }
    }

    TEST(ProcessorFaultsTest, BitsThatASystemRegisterDoesNotHaveAreRefused)
    {
        constexpr uint64_t cr0_protection = bit(0);
        constexpr uint64_t cr0_not_write_through = bit(29);
        constexpr uint64_t cr0_cache_disable = bit(30);
        constexpr uint64_t cr0_paging = bit(31);
        constexpr uint64_t cr4_address_extension = bit(5);

        struct system_register
        {
            const char* name{};
            int id{};
            instruction load{};
            std::vector<uint64_t> refused_values{};
        };

        machine system{};
        const auto cr0 = system.get(UC_X86_REG_CR0);
        const auto cr3 = system.get(UC_X86_REG_CR3);
        const auto cr4 = system.get(UC_X86_REG_CR4);
        const auto dr6 = system.get(UC_X86_REG_DR6);
        const auto dr7 = system.get(UC_X86_REG_DR7);

        const std::vector<system_register> registers{
            {
                "CR0",
                UC_X86_REG_CR0,
                {0x0F, 0x22, 0xC0},
                {
                    cr0 | bit(32),
                    cr0 | bit(63),
                    (cr0 | cr0_not_write_through) & ~cr0_cache_disable,
                    cr0 & ~cr0_protection,
                    cr0 & ~cr0_paging,
                },
            },
            {"CR3", UC_X86_REG_CR3, {0x0F, 0x22, 0xD8}, {cr3 | bit(62)}},
            {"CR4", UC_X86_REG_CR4, {0x0F, 0x22, 0xE0}, {cr4 | bit(31), cr4 | bit(63), cr4 & ~cr4_address_extension}},
            {"CR8", UC_X86_REG_CR8, {0x44, 0x0F, 0x22, 0xC0}, {bit(4), bit(63)}},
            {"DR6", UC_X86_REG_DR6, {0x0F, 0x23, 0xF0}, {dr6 | bit(32), dr6 | bit(63)}},
            {"DR7", UC_X86_REG_DR7, {0x0F, 0x23, 0xF8}, {dr7 | bit(32), dr7 | bit(63)}},
        };

        for (const auto& [name, id, load, refused_values] : registers)
        {
            const auto before = system.get(id);

            for (const auto value : refused_values)
            {
                system.set(UC_X86_REG_RAX, value);
                EXPECT_EQ(system.attempt(load), refused) << name << " = " << std::hex << value;
                EXPECT_EQ(system.get(id), before) << name << " = " << std::hex << value;
            }

            system.set(UC_X86_REG_RAX, before);
            EXPECT_EQ(system.attempt(load), std::nullopt) << name;
        }
    }

    // Those of the lower half of CR0 are the exception: they stay as they are, and nobody is told.
    TEST(ProcessorFaultsTest, BitsThatCr0DoesNotHaveStayAsTheyAre)
    {
        constexpr uint64_t reserved = 0x1FFAFFC0;
        constexpr uint64_t extension_type = bit(4);

        const instruction load{0x0F, 0x22, 0xC0};  // mov cr0, rax
        const instruction store{0x0F, 0x20, 0xC0}; // mov rax, cr0

        machine system{};
        ASSERT_EQ(system.attempt(store), std::nullopt);

        const auto cr0 = system.get(UC_X86_REG_RAX);
        EXPECT_EQ(cr0 & reserved, 0U);
        EXPECT_EQ(cr0 & extension_type, extension_type);

        system.set(UC_X86_REG_RAX, (cr0 | reserved) & ~extension_type);
        EXPECT_EQ(system.attempt(load), std::nullopt);
        EXPECT_EQ(system.attempt(store), std::nullopt);
        EXPECT_EQ(system.get(UC_X86_REG_RAX), cr0);
    }

    TEST(ProcessorFaultsTest, BitsThatEferDoesNotHaveAreRefused)
    {
        constexpr uint64_t efer = 0xC0000080;
        constexpr uint64_t long_mode_enable = bit(8);

        const instruction rdmsr{0x0F, 0x32};
        const instruction wrmsr{0x0F, 0x30};

        machine system{};
        system.set(UC_X86_REG_RCX, efer);

        const auto read = [&] {
            EXPECT_EQ(system.attempt(rdmsr), std::nullopt);
            return system.get(UC_X86_REG_RDX) << 32 | system.get(UC_X86_REG_RAX);
        };

        const auto write = [&](const uint64_t value) {
            system.set(UC_X86_REG_RAX, low(value));
            system.set(UC_X86_REG_RDX, value >> 32);

            return system.attempt(wrmsr);
        };

        const auto before = read();

        // Long mode cannot be left while the processor pages.
        for (const auto value : {before | bit(9), before | bit(63), before & ~long_mode_enable})
        {
            EXPECT_EQ(write(value), refused) << std::hex << value;
            EXPECT_EQ(read(), before) << std::hex << value;
        }

        EXPECT_EQ(write(before), std::nullopt);
    }

    TEST(ProcessorFaultsTest, BitsThatMxcsrDoesNotHaveAreRefused)
    {
        struct mxcsr_load
        {
            const char* name{};
            instruction bytes{};
            uint64_t place{};
        };

        const std::vector<mxcsr_load> loads{
            {"ldmxcsr [rdi]", {0x0F, 0xAE, 0x17}, 0},
            {"fxrstor [rdi]", {0x0F, 0xAE, 0x0F}, 24},
        };

        constexpr uint64_t flush_to_zero = bit(15);
        constexpr uint64_t accepted = 0x1F80 | flush_to_zero;

        machine system{};
        system.set(UC_X86_REG_RDI, data);

        for (const auto& [name, bytes, place] : loads)
        {
            system.set(UC_X86_REG_MXCSR, 0x1F80);

            for (const auto value : {accepted | bit(16), accepted | bit(31)})
            {
                system.put(data + place, value);
                EXPECT_EQ(system.attempt(bytes), refused) << name << " with " << std::hex << value;
                EXPECT_EQ(system.get(UC_X86_REG_MXCSR), 0x1F80U) << name << " with " << std::hex << value;
            }

            system.put(data + place, accepted);
            EXPECT_EQ(system.attempt(bytes), std::nullopt) << name;
            EXPECT_EQ(system.get(UC_X86_REG_MXCSR), accepted) << name;
        }
    }

    // The error code names the gate that was on the way to the handler, and has bit 0 where the program has not asked
    // for the handler itself (volume 3, 7.13).
    TEST(ProcessorFaultsTest, AnErrorCodeTellsWhetherTheProgramAskedForTheHandler)
    {
        constexpr uint64_t external = 1;
        constexpr uint64_t in_interrupt_table = 2;
        constexpr uint8_t breakpoint = 3;
        constexpr uint8_t of_the_program = 0x30;

        machine system{};

        for (const auto vector : {breakpoint, invalid_opcode, of_the_program, device_vector})
        {
            system.leave_out_handler(vector);
        }

        const auto absent = [](const uint64_t vector, const uint64_t bits) {
            return exception{segment_not_present, vector * 8 | in_interrupt_table | bits, code};
        };

        const instruction int3{0xCC};
        const instruction int_n{0xCD, of_the_program};
        const instruction ud2{0x0F, 0x0B};
        const instruction nop{0x90};

        EXPECT_EQ(system.attempt(int3), absent(breakpoint, 0));
        EXPECT_EQ(system.attempt(int_n), absent(of_the_program, 0));
        EXPECT_EQ(system.attempt(ud2), absent(invalid_opcode, external));

        system.set(UC_X86_REG_RFLAGS, flag_interrupt);
        system.interrupt();

        EXPECT_EQ(system.attempt(nop), absent(device_vector, external));
    }
}

#endif
