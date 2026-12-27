#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "long_mode_machine.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

// What an instruction does with its operand in memory: how many bytes of it there are, how they have to be aligned, and
// what is left of the instruction where they may not be read or written (Intel 64 and IA-32 Architectures Software
// Developer's Manual, volume 2, the operands and exceptions of each instruction, and volume 3, chapter 7).

namespace sogen::test
{
    namespace
    {
        using namespace long_mode;

        using instruction = std::vector<uint8_t>;

        constexpr uint64_t second_page = data + page;

        // The error code of a page fault.
        constexpr uint64_t error_present = 1;
        constexpr uint64_t error_write = 2;

        constexpr uint64_t cr0_alignment_mask = 0x40000;
        constexpr uint64_t flag_alignment_check = 0x40000;

        // An instruction with its operand at RDI, and the size or the alignment of this operand.
        struct operand
        {
            const char* name{};
            instruction bytes{};
            uint64_t size{};
        };

        const std::vector<operand>& operands_of_any_alignment()
        {
            static const std::vector<operand> operands{
                {"movss xmm0, [rdi]", {0xF3, 0x0F, 0x10, 0x07}, 4},
                {"movups xmm0, [rdi]", {0x0F, 0x10, 0x07}, 16},
                {"movlps xmm0, [rdi]", {0x0F, 0x12, 0x07}, 8},
                {"movddup xmm0, [rdi]", {0xF2, 0x0F, 0x12, 0x07}, 8},
                {"movhps xmm0, [rdi]", {0x0F, 0x16, 0x07}, 8},
                {"cvtpi2ps xmm0, [rdi]", {0x0F, 0x2A, 0x07}, 8},
                {"cvtps2pi mm0, [rdi]", {0x0F, 0x2D, 0x07}, 8},
                {"comiss xmm0, [rdi]", {0x0F, 0x2F, 0x07}, 4},
                {"comisd xmm0, [rdi]", {0x66, 0x0F, 0x2F, 0x07}, 8},
                {"cvtps2pd xmm0, [rdi]", {0x0F, 0x5A, 0x07}, 8},
                {"cvtss2sd xmm0, [rdi]", {0xF3, 0x0F, 0x5A, 0x07}, 4},
                {"punpcklbw mm0, [rdi]", {0x0F, 0x60, 0x07}, 4},
                {"movdqu xmm0, [rdi]", {0xF3, 0x0F, 0x6F, 0x07}, 16},
                {"cvtdq2pd xmm0, [rdi]", {0xF3, 0x0F, 0xE6, 0x07}, 8},
                {"pinsrw xmm0, [rdi], 0", {0x66, 0x0F, 0xC4, 0x07, 0x00}, 2},
                {"lddqu xmm0, [rdi]", {0xF2, 0x0F, 0xF0, 0x07}, 16},

                {"pshufb mm0, [rdi]", {0x0F, 0x38, 0x00, 0x07}, 8},
                {"pmovsxbw xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x20, 0x07}, 8},
                {"pmovsxbd xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x21, 0x07}, 4},
                {"pmovsxbq xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x22, 0x07}, 2},
                {"pmovzxwq xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x34, 0x07}, 4},
                {"pmovzxdq xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x35, 0x07}, 8},

                {"roundss xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x0A, 0x07, 0x00}, 4},
                {"roundsd xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x0B, 0x07, 0x00}, 8},
                {"pinsrb xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x20, 0x07, 0x00}, 1},
                {"insertps xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x21, 0x07, 0x00}, 4},
                {"pcmpistri xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x63, 0x07, 0x00}, 16},
            };

            return operands;
        }

        std::vector<uint8_t> filled(const size_t size)
        {
            constexpr uint8_t fill = 0xCC;
            return std::vector<uint8_t>(size, fill);
        }
    }

    // An operand that ends with its page needs nothing of the next one. One that begins a byte later does.
    TEST(ProcessorOperandsTest, AnInstructionReadsTheBytesOfItsOperandAndNoMore)
    {
        machine system{{}, UC_CPU_X86_ICELAKE_CLIENT};
        system.map(second_page, 0);

        for (const auto& [name, bytes, size] : operands_of_any_alignment())
        {
            system.set(UC_X86_REG_RDI, second_page - size);
            EXPECT_EQ(system.attempt(bytes), std::nullopt) << name;

            system.set(UC_X86_REG_RDI, second_page - size + 1);
            EXPECT_EQ(system.attempt(bytes), (exception{page_fault, 0, code})) << name;
            EXPECT_EQ(system.get(UC_X86_REG_CR2), second_page) << name;
        }
    }

    TEST(ProcessorOperandsTest, TheOtherOperandsOfSixteenBytesHaveToBeAligned)
    {
        const std::vector<operand> operands{
            {"unpcklps xmm0, [rdi]", {0x0F, 0x14, 0x07}},
            {"movshdup xmm0, [rdi]", {0xF3, 0x0F, 0x16, 0x07}},
            {"movaps xmm0, [rdi]", {0x0F, 0x28, 0x07}},
            {"movaps [rdi], xmm0", {0x0F, 0x29, 0x07}},
            {"movntps [rdi], xmm0", {0x0F, 0x2B, 0x07}},
            {"sqrtps xmm0, [rdi]", {0x0F, 0x51, 0x07}},
            {"addps xmm0, [rdi]", {0x0F, 0x58, 0x07}},
            {"punpcklbw xmm0, [rdi]", {0x66, 0x0F, 0x60, 0x07}},
            {"pshufd xmm0, [rdi], 0", {0x66, 0x0F, 0x70, 0x07, 0x00}},
            {"cmpps xmm0, [rdi], 0", {0x0F, 0xC2, 0x07, 0x00}},
            {"cvtpd2dq xmm0, [rdi]", {0xF2, 0x0F, 0xE6, 0x07}},
            {"pshufb xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x00, 0x07}},
            {"ptest xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x17, 0x07}},
            {"movntdqa xmm0, [rdi]", {0x66, 0x0F, 0x38, 0x2A, 0x07}},
            {"aesenc xmm0, [rdi]", {0x66, 0x0F, 0x38, 0xDC, 0x07}},
            {"palignr xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x0F, 0x07, 0x00}},
            {"pclmulqdq xmm0, [rdi], 0", {0x66, 0x0F, 0x3A, 0x44, 0x07, 0x00}},
            {"cmpxchg16b [rdi]", {0x48, 0x0F, 0xC7, 0x0F}},
        };

        machine system{{}, UC_CPU_X86_ICELAKE_CLIENT};

        for (const auto& [name, bytes, size] : operands)
        {
            system.set(UC_X86_REG_RDI, data);
            EXPECT_EQ(system.attempt(bytes), std::nullopt) << name;

            system.set(UC_X86_REG_RDI, data + 8);
            EXPECT_EQ(system.attempt(bytes), (exception{general_protection, 0, code})) << name;
        }
    }

    TEST(ProcessorOperandsTest, TheX87SavesAsManyBytesAsItsOperandSizeSays)
    {
        const std::vector<operand> areas{
            {"fnstenv [rdi]", {0xD9, 0x37}, 28},
            {"fnstenv [rdi] with REX.W", {0x48, 0xD9, 0x37}, 28},
            {"fnstenv [rdi] of 16 bits", {0x66, 0xD9, 0x37}, 14},
            {"fnsave [rdi]", {0xDD, 0x37}, 108},
            {"fnsave [rdi] with REX.W", {0x48, 0xDD, 0x37}, 108},
            {"fnsave [rdi] of 16 bits", {0x66, 0xDD, 0x37}, 94},
        };

        machine system{};
        system.set(UC_X86_REG_RDI, data);

        const auto untouched = filled(1);

        for (const auto& [name, bytes, size] : areas)
        {
            system.write(data, filled(page));
            ASSERT_EQ(system.attempt(bytes), std::nullopt) << name;

            EXPECT_NE(system.read(data + size - 1, 1), untouched) << name;
            EXPECT_EQ(system.read(data + size, page - size), filled(page - size)) << name;
        }
    }

    // Where one of the two pages of an operand forbids the access, the fault is at the first byte of the operand in
    // this page, and no part of the access has been made, however many parts the processor makes of it.
    TEST(ProcessorOperandsTest, AStoreThatTheSecondPageForbidsWritesNothing)
    {
        const std::vector<operand> stores{
            {"mov [rdi], ax", {0x66, 0x89, 0x07}, 2},
            {"mov [rdi], eax", {0x89, 0x07}, 4},
            {"mov [rdi], rax", {0x48, 0x89, 0x07}, 8},
            {"movups [rdi], xmm0", {0x0F, 0x11, 0x07}, 16},
            {"movdqu [rdi], xmm0", {0xF3, 0x0F, 0x7F, 0x07}, 16},
            {"maskmovdqu xmm0, xmm1", {0x66, 0x0F, 0xF7, 0xC1}, 16},
            {"fstp tword [rdi]", {0xDB, 0x3F}, 10},
            {"fbstp tword [rdi]", {0xDF, 0x37}, 10},
            {"fnstenv [rdi]", {0xD9, 0x37}, 28},
            {"fnsave [rdi]", {0xDD, 0x37}, 108},
            {"fxsave [rdi]", {0x0F, 0xAE, 0x07}, 512},
        };

        constexpr xmm all_bytes{~0U, ~0U, ~0U, ~0U};

        for (const auto permission : {uint64_t{0}, present})
        {
            machine system{};
            system.map(second_page, permission);
            system.write(data, filled(page));
            system.set_xmm(1, all_bytes);

            const exception expected{page_fault, permission | error_write, code};

            for (const auto& [name, bytes, size] : stores)
            {
                const uint64_t step = size > 16 ? 16 : 1;

                for (auto in_first_page = step; in_first_page < size; in_first_page += step)
                {
                    system.set(UC_X86_REG_RDI, second_page - in_first_page);

                    EXPECT_EQ(system.attempt(bytes), expected) << name;
                    EXPECT_EQ(system.get(UC_X86_REG_CR2), second_page) << name;
                    EXPECT_EQ(system.read(data, page), filled(page)) << name << ", " << in_first_page << " bytes";
                }
            }
        }
    }

    TEST(ProcessorOperandsTest, ALoadThatTheSecondPageForbidsChangesNoRegister)
    {
        constexpr uint64_t rax_before = 0x1122334455667788;
        constexpr uint64_t fpcw_before = 0x37F;
        constexpr xmm xmm_before{1, 2, 3, 4};

        const instruction fninit{0xDB, 0xE3};

        const std::vector<operand> loads{
            {"mov ax, [rdi]", {0x66, 0x8B, 0x07}, 2},
            {"mov eax, [rdi]", {0x8B, 0x07}, 4},
            {"mov rax, [rdi]", {0x48, 0x8B, 0x07}, 8},
            {"movups xmm0, [rdi]", {0x0F, 0x10, 0x07}, 16},
            {"fldenv [rdi]", {0xD9, 0x27}, 28},
            {"frstor [rdi]", {0xDD, 0x27}, 108},
            {"fxrstor [rdi]", {0x0F, 0xAE, 0x0F}, 512},
        };

        machine system{};
        system.map(second_page, 0);
        system.set(UC_X86_REG_RAX, rax_before);
        system.set_xmm(0, xmm_before);

        ASSERT_EQ(system.attempt(fninit), std::nullopt);
        ASSERT_EQ(system.get(UC_X86_REG_FPCW), fpcw_before);

        for (const auto& [name, bytes, size] : loads)
        {
            system.set(UC_X86_REG_RDI, second_page - size / 2);

            EXPECT_EQ(system.attempt(bytes), (exception{page_fault, 0, code})) << name;
            EXPECT_EQ(system.get(UC_X86_REG_CR2), second_page) << name;

            EXPECT_EQ(system.get(UC_X86_REG_RAX), rax_before) << name;
            EXPECT_EQ(system.get(UC_X86_REG_FPCW), fpcw_before) << name;
            EXPECT_EQ(system.get_xmm(0), xmm_before) << name;
        }
    }

    // An instruction that writes its operand back needs a page that may be written, and says so from its first access
    // on.
    TEST(ProcessorOperandsTest, AnInstructionThatChangesItsOperandFaultsAsAWrite)
    {
        const std::vector<operand> changes{
            {"add [rdi], eax", {0x01, 0x07}},
            {"add dword [rdi], 0", {0x83, 0x07, 0x00}},
            {"lock add [rdi], eax", {0xF0, 0x01, 0x07}},
            {"adc [rdi], eax", {0x11, 0x07}},
            {"inc dword [rdi]", {0xFF, 0x07}},
            {"not dword [rdi]", {0xF7, 0x17}},
            {"neg dword [rdi]", {0xF7, 0x1F}},
            {"shl dword [rdi], 1", {0xD1, 0x27}},
            {"rcl dword [rdi], 1", {0xD1, 0x17}},
            {"shld [rdi], eax, 1", {0x0F, 0xA4, 0x07, 0x01}},
            {"bts [rdi], eax", {0x0F, 0xAB, 0x07}},
            {"btr dword [rdi], 0", {0x0F, 0xBA, 0x37, 0x00}},
            {"xchg [rdi], eax", {0x87, 0x07}},
            {"xadd [rdi], eax", {0x0F, 0xC1, 0x07}},
            {"cmpxchg [rdi], ecx", {0x0F, 0xB1, 0x0F}},
            {"cmpxchg8b [rdi]", {0x0F, 0xC7, 0x0F}},
            {"cmpxchg16b [rdi]", {0x48, 0x0F, 0xC7, 0x0F}},
        };

        const std::vector<operand> looks{
            {"cmp [rdi], eax", {0x39, 0x07}},
            {"test [rdi], eax", {0x85, 0x07}},
            {"bt [rdi], eax", {0x0F, 0xA3, 0x07}},
        };

        for (const auto permission : {uint64_t{0}, present})
        {
            machine system{};
            system.map(data, permission);
            system.set(UC_X86_REG_RDI, data);
            system.set(UC_X86_REG_RAX, 0);

            for (const auto& [name, bytes, size] : changes)
            {
                EXPECT_EQ(system.attempt(bytes), (exception{page_fault, permission | error_write, code})) << name;
                EXPECT_EQ(system.get(UC_X86_REG_CR2), data) << name;
            }

            const auto allowed = (permission & error_present) != 0;
            const auto expected = allowed ? std::nullopt : std::optional{exception{page_fault, 0, code}};

            for (const auto& [name, bytes, size] : looks)
            {
                EXPECT_EQ(system.attempt(bytes), expected) << name;
            }
        }
    }

    // The alignment that volume 3, 7.15, lists for interrupt 17, and AMD's manual, volume 2, 8.2.18, with it.
    TEST(ProcessorOperandsTest, AProgramThatAsksForItIsToldOfUnalignedOperands)
    {
        const std::vector<operand> operands{
            {"mov ax, [rdi]", {0x66, 0x8B, 0x07}, 2},
            {"mov eax, [rdi]", {0x8B, 0x07}, 4},
            {"mov [rdi], eax", {0x89, 0x07}, 4},
            {"mov rax, [rdi]", {0x48, 0x8B, 0x07}, 8},
            {"mov ds, [rdi]", {0x8E, 0x1F}, 2},
            {"add [rdi], eax", {0x01, 0x07}, 4},
            {"lock add [rdi], eax", {0xF0, 0x01, 0x07}, 4},
            {"bt [rdi], ax", {0x66, 0x0F, 0xA3, 0x07}, 2},
            {"bt [rdi], eax", {0x0F, 0xA3, 0x07}, 4},
            {"cmpxchg8b [rdi]", {0x0F, 0xC7, 0x0F}, 8},
            {"fld dword [rdi]", {0xD9, 0x07}, 4},
            {"fld qword [rdi]", {0xDD, 0x07}, 8},
            {"fld tword [rdi]", {0xDB, 0x2F}, 8},
            {"fnstenv [rdi]", {0xD9, 0x37}, 4},
            {"fnstenv [rdi] of 16 bits", {0x66, 0xD9, 0x37}, 2},
            {"movss xmm0, [rdi]", {0xF3, 0x0F, 0x10, 0x07}, 4},
            {"movsd xmm0, [rdi]", {0xF2, 0x0F, 0x10, 0x07}, 8},
        };

        for (const auto processor : {UC_CPU_X86_ICELAKE_CLIENT, UC_CPU_X86_EPYC_ROME})
        {
            machine system{{}, processor};
            system.enter_ring_3();
            system.set(UC_X86_REG_CR0, system.get(UC_X86_REG_CR0) | cr0_alignment_mask);
            system.set(UC_X86_REG_RAX, 0);

            for (const auto& [name, bytes, alignment] : operands)
            {
                for (uint64_t offset = 0; offset < 16; ++offset)
                {
                    system.write(data, std::array<uint8_t, 64>{});
                    system.set(UC_X86_REG_RDI, data + offset);
                    system.set(UC_X86_REG_RFLAGS, flag_alignment_check);

                    const auto is_aligned = offset % alignment == 0;

                    const auto expected = is_aligned ? std::nullopt
                                                     : std::optional{exception{alignment_check, 0, code}};

                    EXPECT_EQ(system.attempt(bytes), expected) << name << ", " << offset << " bytes behind the page";
                }
            }
        }
    }

    TEST(ProcessorOperandsTest, NobodyElseIsToldOfUnalignedOperands)
    {
        const instruction load{0x8B, 0x07}; // mov eax, [rdi]

        const auto attempt_unaligned = [&](const bool in_ring_3, const uint64_t cr0, const uint64_t flags) {
            machine system{};

            if (in_ring_3)
            {
                system.enter_ring_3();
            }

            system.set(UC_X86_REG_CR0, system.get(UC_X86_REG_CR0) | cr0);
            system.set(UC_X86_REG_RFLAGS, flags);
            system.set(UC_X86_REG_RDI, data + 1);

            return system.attempt(load);
        };

        ASSERT_EQ(
            attempt_unaligned(true, cr0_alignment_mask, flag_alignment_check), (exception{alignment_check, 0, code})
        );

        EXPECT_EQ(attempt_unaligned(false, cr0_alignment_mask, flag_alignment_check), std::nullopt);
        EXPECT_EQ(attempt_unaligned(true, 0, flag_alignment_check), std::nullopt);
        EXPECT_EQ(attempt_unaligned(true, cr0_alignment_mask, 0), std::nullopt);
    }

    TEST(ProcessorOperandsTest, TheAlignmentIsLookedAtBetweenTheAddressAndThePage)
    {
        constexpr uint64_t not_canonical = 0x8000000000000001;

        const instruction load{0x8B, 0x07}; // mov eax, [rdi]

        machine system{};
        system.enter_ring_3();
        system.map(data, 0);
        system.set(UC_X86_REG_CR0, system.get(UC_X86_REG_CR0) | cr0_alignment_mask);
        system.set(UC_X86_REG_RFLAGS, flag_alignment_check);

        system.set(UC_X86_REG_RDI, data + 1);
        EXPECT_EQ(system.attempt(load), (exception{alignment_check, 0, code}));

        system.set(UC_X86_REG_RDI, not_canonical);
        EXPECT_EQ(system.attempt(load), (exception{general_protection, 0, code}));
    }

    // Memory that the embedder has made unwritable or unreadable ends the run in front of the instruction. It hears of
    // it once, however many parts the access has.
    TEST(ProcessorOperandsTest, AnAccessTheEmbedderRefusesIsRefusedAsAWhole)
    {
        struct refusal
        {
            const char* name{};
            instruction bytes{};
            uint64_t size{};
            uc_mem_type type{};
            uc_err error{};
        };

        const std::vector<refusal> refusals{
            {"mov rax, [rdi]", {0x48, 0x8B, 0x07}, 8, UC_MEM_READ_PROT, UC_ERR_READ_PROT},
            {"mov [rdi], rax", {0x48, 0x89, 0x07}, 8, UC_MEM_WRITE_PROT, UC_ERR_WRITE_PROT},
            {"add [rdi], rax", {0x48, 0x01, 0x07}, 8, UC_MEM_WRITE_PROT, UC_ERR_WRITE_PROT},
            {"movups [rdi], xmm0", {0x0F, 0x11, 0x07}, 16, UC_MEM_WRITE_PROT, UC_ERR_WRITE_PROT},
            {"maskmovdqu xmm0, xmm0", {0x66, 0x0F, 0xF7, 0xC0}, 16, UC_MEM_WRITE_PROT, UC_ERR_WRITE_PROT},
        };

        constexpr uint64_t rax_before = 5;
        constexpr xmm all_bytes{~0U, ~0U, ~0U, ~0U};

        for (const auto& [name, bytes, size, type, error] : refusals)
        {
            for (const auto in_first_page : {uint64_t{0}, uint64_t{3}, size - 1})
            {
                machine system{bytes};
                system.write(data, filled(2 * page));
                system.protect(second_page, type == UC_MEM_READ_PROT ? UC_PROT_NONE : UC_PROT_READ);
                system.note_refusals();
                system.set(UC_X86_REG_RDI, second_page - in_first_page);
                system.set(UC_X86_REG_RAX, rax_before);
                system.set_xmm(0, all_bytes);

                EXPECT_EQ(system.run(), error) << name;
                EXPECT_EQ(system.refusals, std::vector{type}) << name;
                EXPECT_EQ(system.get(UC_X86_REG_RIP), code) << name;
                EXPECT_EQ(system.get(UC_X86_REG_RAX), rax_before) << name;

                system.protect(second_page, UC_PROT_ALL);
                EXPECT_EQ(system.read(data, 2 * page), filled(2 * page)) << name << ", " << in_first_page << " bytes";
            }
        }
    }
}

#endif
