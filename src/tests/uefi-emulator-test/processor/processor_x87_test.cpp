#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "x87_machine.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

// The state of the x87 unit: its exceptions, with a mask and without one, the stack of its registers, what a handler
// finds in memory, and the registers it shares with MMX (Intel 64 and IA-32 Architectures Software Developer's Manual,
// volume 1, 8.1, 8.5 and 9.6, and volume 3, table 10-1).

namespace sogen::test
{
    namespace
    {
        using namespace x87;
        using long_mode::exception;
        using long_mode::program;

        constexpr uint64_t operand = x87_machine::operands + 0x80;
        constexpr uint64_t forbidden_page = long_mode::data + long_mode::page;

        constexpr extended quiet{0x7FFF, 0xC000000000000001};
        constexpr extended signaling{0x7FFF, 0x8000000000000001};
        constexpr extended without_value{0x3FFF, 0x4000000000000000};

        const instruction adds{0xD8, 0xC1};              // fadd st0, st1
        const instruction multiplies{0xD8, 0xC9};        // fmul st0, st1
        const instruction divides{0xD8, 0xF1};           // fdiv st0, st1
        const instruction takes_root{0xD9, 0xFA};        // fsqrt
        const instruction loads_one{0xD9, 0xE8};         // fld1
        const instruction stores_status{0xDF, 0xE0};     // fnstsw ax
        const instruction clears_exceptions{0xDB, 0xE2}; // fnclex

        constexpr uint16_t without_mask_of(const uint16_t exceptions)
        {
            return static_cast<uint16_t>(all_masked & ~exceptions);
        }

        // An instruction with a 32-bit address behind its opcode.
        instruction with_address(const std::initializer_list<uint8_t> opcode, const uint64_t address)
        {
            const program bytes = program{}(opcode)(long_mode::low(address));
            const std::span<const uint8_t> view = bytes;

            return {view.begin(), view.end()};
        }

        // The tags of the registers from the top of the stack on, two bits for each.
        std::vector<int> tags_from_top(const unit_state& state)
        {
            std::vector<int> tags{};

            for (int i = 0; i < 8; ++i)
            {
                tags.push_back((state.tags >> (2 * ((state.top() + i) & 7))) & 3);
            }

            return tags;
        }
    }

    TEST(ProcessorX87Test, AResetLeavesAnotherStateThanFninit)
    {
        x87_machine system{};

        EXPECT_EQ(system.get(UC_X86_REG_FPCW), 0x0040U);
        EXPECT_EQ(system.get(UC_X86_REG_FPSW), 0x0000U);
        EXPECT_EQ(system.get(UC_X86_REG_FPTAG), 0x5555U);

        system.prepare({});

        EXPECT_EQ(system.get(UC_X86_REG_FPCW), 0x037FU);
        EXPECT_EQ(system.get(UC_X86_REG_FPSW), 0x0000U);
        EXPECT_EQ(system.get(UC_X86_REG_FPTAG), 0xFFFFU);
    }

    TEST(ProcessorX87Test, AnExceptionWithAMaskGivesTheResultOfTheManual)
    {
        struct operation
        {
            const char* name{};
            instruction bytes{};
            std::vector<extended> numbers{};
            extended expected{};
            uint16_t flags{};
        };

        const instruction subtracts{0xD8, 0xE1}; // fsub st0, st1

        const std::vector<operation> operations{
            {"0 / 0", divides, {zero, zero}, indefinite, invalid},
            {"infinity - infinity", subtracts, {infinite, infinite}, indefinite, invalid},
            {"0 * infinity", multiplies, {infinite, zero}, indefinite, invalid},
            {"the root of -1", takes_root, {minus(one)}, indefinite, invalid},
            {"the root of -0", takes_root, {minus(zero)}, minus(zero), 0},
            {"1 + an encoding without a value", adds, {without_value, one}, indefinite, invalid},
            {"1 + a signaling NaN", adds, {signaling, one}, quiet, invalid},
            {"1 + a quiet NaN", adds, {quiet, one}, quiet, 0},
            {"1 + a denormal number", adds, {smallest_denormal, one}, one, denormal | inexact},
            {"-1 / 0", divides, {zero, minus(one)}, minus(infinite), divided_by_zero},
            {"the largest * 2", multiplies, {two, largest}, infinite, overflow | inexact | c1},
            {"the smallest / 2, which is exact", divides, {two, smallest_normal}, {0, integer_bit >> 1}, 0},
            {"the smallest / 3", divides, {three, smallest_normal}, {0, 0x2AAAAAAAAAAAAAAB}, underflow | inexact | c1},
            {"1 - 1", subtracts, {one, one}, zero, 0},
        };

        x87_machine system{};

        for (const auto& [name, bytes, numbers, expected, flags] : operations)
        {
            const auto state = system.after(bytes, numbers);

            EXPECT_EQ(state.stack[0], expected) << name;
            EXPECT_EQ(state.flags(), flags) << name;
        }
    }

    // An invalid operation, a denormal operand and a division by zero leave the operands. An overflow and an underflow
    // give the result with its exponent moved by 24576, and an inexact result stays.
    TEST(ProcessorX87Test, AnExceptionWithoutAMaskLeavesWhatAHandlerNeeds)
    {
        struct operation
        {
            const char* name{};
            instruction bytes{};
            std::vector<extended> numbers{};
            uint16_t exception{};
            extended expected{};
            uint16_t flags{};
        };

        constexpr uint16_t moved = 24576;

        const std::vector<operation> operations{
            {"0 / 0", divides, {zero, zero}, invalid, zero, invalid},
            {"the root of -1", takes_root, {minus(one)}, invalid, minus(one), invalid},
            {"1 + a denormal number", adds, {smallest_denormal, one}, denormal, one, denormal},
            {"1 / 0", divides, {zero, one}, divided_by_zero, one, divided_by_zero},
            {"the largest * 2", multiplies, {two, largest}, overflow, {0x7FFF - moved, largest.significand}, overflow},
            {"the smallest / 2", divides, {two, smallest_normal}, underflow, {moved, integer_bit}, underflow},
            {"1 / 3", divides, {three, one}, inexact, {0x3FFD, 0xAAAAAAAAAAAAAAAB}, inexact | c1},
        };

        x87_machine system{};

        for (const auto& [name, bytes, numbers, exception, expected, flags] : operations)
        {
            const auto state = system.after(bytes, numbers, without_mask_of(exception));

            EXPECT_EQ(state.stack[0], expected) << name;
            EXPECT_EQ(state.flags(), flags | summary) << name;
        }
    }

    TEST(ProcessorX87Test, AnExceptionWithoutAMaskKeepsAResultOutOfMemory)
    {
        struct store
        {
            const char* name{};
            instruction bytes{};
            extended number{};
            uint16_t exception{};
        };

        constexpr uint64_t before = 0x1111111111111111;

        const std::vector<store> stores{
            {"fstp dword, too large", with_address({0xD9, 0x1C, 0x25}, operand), largest, overflow},
            {"fstp dword, too small", with_address({0xD9, 0x1C, 0x25}, operand), smallest_normal, underflow},
            {"fstp dword, a signaling NaN", with_address({0xD9, 0x1C, 0x25}, operand), signaling, invalid},
            {"fstp qword, too large", with_address({0xDD, 0x1C, 0x25}, operand), largest, overflow},
            {"fistp dword, infinity", with_address({0xDB, 0x1C, 0x25}, operand), infinite, invalid},
            {"fbstp, infinity", with_address({0xDF, 0x34, 0x25}, operand), infinite, invalid},
        };

        x87_machine system{};

        for (const auto& [name, bytes, number, exception] : stores)
        {
            system.put(operand, before);

            const auto state = system.after(bytes, {number}, without_mask_of(exception));

            EXPECT_EQ(system.at(operand), before) << name;
            EXPECT_EQ(state.stack[0], number) << name;
            EXPECT_EQ(state.top(), 7) << name;
            EXPECT_EQ(state.flags(), exception | summary) << name;
        }
    }

    // The next instruction that waits raises the exception, and names itself as the place. The ones a handler begins
    // with do not wait.
    TEST(ProcessorX87Test, AnExceptionWaitsForTheNextInstructionThatLooks)
    {
        const std::vector<instruction> waiting{
            {0x9B},                                                      // fwait
            loads_one,                                                   // fld1
            {0xD9, 0xD0},                                                // fnop
            {0xD9, 0xC9},                                                // fxch
            {0x0F, 0xEF, 0xC0},                                          // pxor mm0, mm0
            {0x0F, 0x77},                                                // emms
            with_address({0xD9, 0x2C, 0x25}, x87_machine::control_word), // fldcw
        };

        const std::vector<instruction> looking{
            stores_status,
            clears_exceptions,
            {0xDB, 0xE3},                                    // fninit
            with_address({0xD9, 0x3C, 0x25}, operand),       // fnstcw
            with_address({0xD9, 0x34, 0x25}, operand),       // fnstenv
            with_address({0x0F, 0xAE, 0x04, 0x25}, operand), // fxsave
            {0x0F, 0x57, 0xC0},                              // xorps xmm0, xmm0
        };

        x87_machine system{};

        const auto divide_by_zero = [&] {
            system.prepare({zero, one}, without_mask_of(divided_by_zero));
            EXPECT_EQ(system.attempt(divides), std::nullopt);
        };

        for (const auto& bytes : waiting)
        {
            divide_by_zero();

            EXPECT_EQ(system.attempt(bytes), (exception{x87_exception, 0, long_mode::code}));
            EXPECT_EQ(system.state().stack[0], one);
        }

        for (const auto& bytes : looking)
        {
            divide_by_zero();
            EXPECT_EQ(system.attempt(bytes), std::nullopt);
        }

        // Nothing waits once the flags are gone.
        divide_by_zero();
        EXPECT_EQ(system.attempt(clears_exceptions), std::nullopt);
        EXPECT_EQ(system.attempt(loads_one), std::nullopt);
    }

    // An encoding that is no instruction is told before the exception that waits.
    TEST(ProcessorX87Test, WhatIsNoInstructionIsInvalidWhateverWaits)
    {
        const std::vector<instruction> encodings{
            {0xD9, 0xD1},
            {0xD9, 0xE2},
            {0xD9, 0xEF},
            {0xDA, 0xE8},
            {0xDB, 0xE5},
            {0xDB, 0xF8},
            {0xDD, 0xF0},
            {0xDE, 0xD8},
            {0xDF, 0xE1},
            {0xDF, 0xF8},
            {0xD9, 0x09},       // D9 /1 in memory
            {0xF0, 0xD8, 0xC1}, // lock fadd
        };

        x87_machine system{};

        for (const auto& bytes : encodings)
        {
            system.prepare({zero, one}, without_mask_of(divided_by_zero));
            ASSERT_EQ(system.attempt(divides), std::nullopt);

            EXPECT_EQ(system.attempt(bytes), (exception{long_mode::invalid_opcode, 0, long_mode::code}));
        }
    }

    // A flag that was there before its mask went is an exception from then on (volume 2, FLDCW).
    TEST(ProcessorX87Test, TheSummaryFollowsFromTheFlagsAndTheMasks)
    {
        x87_machine system{};

        EXPECT_EQ(system.after(divides, {zero, one}).flags(), divided_by_zero);

        system.put(x87_machine::control_word, without_mask_of(divided_by_zero));
        system.run_to_end(with_address({0xD9, 0x2C, 0x25}, x87_machine::control_word));

        EXPECT_EQ(system.state().flags(), divided_by_zero | summary);
        EXPECT_EQ(system.attempt(loads_one), (exception{x87_exception, 0, long_mode::code}));

        // The summary is nothing a program can write.
        system.prepare({});
        system.set(UC_X86_REG_FPSW, summary);

        EXPECT_EQ(system.state().flags(), 0);
    }

    TEST(ProcessorX87Test, TheStackHasNoRoomForANinthNumberAndNothingWhereItIsEmpty)
    {
        const std::vector<extended> full(8, two);
        const instruction exchanges{0xD9, 0xC9}; // fxch st1

        x87_machine system{};

        const auto above = system.after(loads_one, full);
        EXPECT_EQ(above.flags(), invalid | of_the_stack | c1);
        EXPECT_EQ(above.stack[0], indefinite);
        EXPECT_EQ(above.stack[1], two);
        EXPECT_EQ(above.top(), 7);

        const auto below = system.after(adds, {one});
        EXPECT_EQ(below.flags(), invalid | of_the_stack);
        EXPECT_EQ(below.stack[0], indefinite);

        const auto exchanged = system.after(exchanges, {one});
        EXPECT_EQ(exchanged.flags(), invalid | of_the_stack);
        EXPECT_EQ(exchanged.stack[0], indefinite);
        EXPECT_EQ(exchanged.stack[1], one);

        const auto kept = system.after(loads_one, full, without_mask_of(invalid));
        EXPECT_EQ(kept.flags(), invalid | of_the_stack | c1 | summary);
        EXPECT_EQ(kept.stack[0], two);
        EXPECT_EQ(kept.top(), 0);
    }

    TEST(ProcessorX87Test, TheTagsSayWhatIsInTheRegisters)
    {
        constexpr int valid = 0;
        constexpr int of_zero = 1;
        constexpr int special = 2;
        constexpr int empty = 3;

        x87_machine system{};
        system.prepare({without_value, quiet, infinite, smallest_denormal, zero, one});

        const std::vector expected{valid, of_zero, special, special, special, special, empty, empty};
        EXPECT_EQ(tags_from_top(system.state()), expected);
    }

    // The place of the last instruction that was not one of control, and of the last operand. An Intel processor has no
    // selectors for them any more (CPUID.07H:EBX bit 13), and keeps the opcode only of an instruction that leaves an
    // exception without a mask (8.1.8 and 8.1.9). An AMD one has the selectors, and every opcode (AMD64 Architecture
    // Programmer's Manual, volume 1, 6.2.5 and 6.2.6).
    TEST(ProcessorX87Test, AHandlerFindsTheLastInstructionAndItsOperand)
    {
        constexpr uint16_t opcode_of_the_load = 0x504;     // DD 04
        constexpr uint16_t opcode_of_the_division = 0x0F1; // D8 F1

        // mov edx, 10h; mov ds, edx; fld qword [operand]; fdiv st0, st1; fnstsw ax
        const auto loads_and_divides = [](const bool with_division) {
            instruction bytes{0xBA, 0x10, 0x00, 0x00, 0x00, 0x8E, 0xDA};
            const auto load = with_address({0xDD, 0x04, 0x25}, operand);

            bytes.insert(bytes.end(), load.begin(), load.end());

            if (with_division)
            {
                bytes.insert(bytes.end(), divides.begin(), divides.end());
            }

            bytes.insert(bytes.end(), stores_status.begin(), stores_status.end());

            return bytes;
        };

        constexpr uint32_t place_of_the_load = long_mode::code + 7;
        constexpr uint32_t place_of_the_division = long_mode::code + 14;

        for (const auto processor : {UC_CPU_X86_PENTIUM_GOLD_G5400, UC_CPU_X86_EPYC_GENOA})
        {
            const auto is_intel = processor == UC_CPU_X86_PENTIUM_GOLD_G5400;

            x87_machine system{processor};
            system.put(operand, 0x3FF0000000000000);

            const auto loaded = system.after(loads_and_divides(false), {zero});
            EXPECT_EQ(loaded.instruction, place_of_the_load);
            EXPECT_EQ(loaded.operand, operand);
            EXPECT_EQ(loaded.code_selector, is_intel ? 0 : long_mode::system_code);
            EXPECT_EQ(loaded.data_selector, is_intel ? 0 : long_mode::system_data);
            EXPECT_EQ(loaded.opcode, is_intel ? 0 : opcode_of_the_load);

            const auto divided = system.after(loads_and_divides(true), {zero}, without_mask_of(divided_by_zero));
            EXPECT_EQ(divided.instruction, place_of_the_division);
            EXPECT_EQ(divided.operand, operand);
            EXPECT_EQ(divided.opcode, opcode_of_the_division);
        }
    }

    TEST(ProcessorX87Test, TheEnvironmentIsSavedMaskedAndRestored)
    {
        constexpr uint64_t place = x87_machine::image + 0x100;

        const auto saves = with_address({0xD9, 0x34, 0x25}, place);    // fnstenv
        const auto restores = with_address({0xD9, 0x24, 0x25}, place); // fldenv

        x87_machine system{};
        const auto control = without_mask_of(divided_by_zero);

        // A handler is not disturbed by what it finds: from here on nothing waits.
        const auto saved = system.after(divides, {zero, one}, control);

        system.run_to_end(saves);

        EXPECT_EQ(system.at(place) & 0xFFFF, control);
        EXPECT_EQ(system.at(place + 4) & 0xFFFF, saved.status);
        EXPECT_EQ(system.at(place + 8) & 0xFFFF, saved.tags);
        EXPECT_EQ(system.state().control, all_masked);
        EXPECT_EQ(system.state().flags(), divided_by_zero);

        system.run_to_end(clears_exceptions);
        system.run_to_end(restores);

        const auto restored = system.state();
        EXPECT_EQ(restored.control, control);
        EXPECT_EQ(restored.status, saved.status);
        EXPECT_EQ(restored.instruction, saved.instruction);
        EXPECT_EQ(restored.opcode, saved.opcode);
        EXPECT_EQ(system.attempt(loads_one), (exception{x87_exception, 0, long_mode::code}));
    }

    // With REX.W the two pointers have 64 bits, and without it 32 and a selector behind them. An AMD processor saves
    // them only while an exception waits (AMD64 Architecture Programmer's Manual, volume 2, 11.4.4).
    TEST(ProcessorX87Test, FxsaveHasAWideFormatAndANarrowOne)
    {
        constexpr uint64_t source = x87_machine::image + 0x400;
        constexpr uint64_t target = x87_machine::image + 0x800;
        constexpr uint64_t pointer = 0x1122334455667788;
        constexpr uint64_t offset = 8;

        const auto saves = with_address({0x0F, 0xAE, 0x04, 0x25}, target);
        const auto saves_wide = with_address({0x48, 0x0F, 0xAE, 0x04, 0x25}, target);
        const auto restores_wide = with_address({0x48, 0x0F, 0xAE, 0x0C, 0x25}, source);

        struct processor
        {
            uc_cpu_x86 model{};
            uint16_t status{};
            bool has_pointers{};
        };

        constexpr std::array processors{
            processor{UC_CPU_X86_PENTIUM_GOLD_G5400, 0, true},
            processor{UC_CPU_X86_EPYC_GENOA, 0, false},
            processor{UC_CPU_X86_EPYC_GENOA, divided_by_zero | summary, true},
        };

        for (const auto& [model, status, has_pointers] : processors)
        {
            x87_machine system{model};
            system.prepare({one});

            system.run_to_end(with_address({0x48, 0x0F, 0xAE, 0x04, 0x25}, source));
            system.put(source, without_mask_of(divided_by_zero) | uint64_t{status} << 16);
            system.put(source + offset, pointer);
            system.run_to_end(restores_wide);

            system.run_to_end(saves_wide);
            EXPECT_EQ(system.at(target + offset), has_pointers ? pointer : 0);

            system.run_to_end(saves);
            EXPECT_EQ(system.at(target + offset), has_pointers ? pointer & 0xFFFFFFFF : 0);
        }
    }

    // Neither the stack nor the status word tells of an instruction whose operand is in a page it may not have.
    TEST(ProcessorX87Test, AFaultInMemoryLeavesTheUnitAsItWas)
    {
        const std::vector<instruction> instructions{
            with_address({0xD9, 0x04, 0x25}, forbidden_page),       // fld dword
            with_address({0xDB, 0x2C, 0x25}, forbidden_page - 9),   // fld tbyte, whose last byte is in the page
            with_address({0xD8, 0x34, 0x25}, forbidden_page),       // fdiv dword
            with_address({0xD9, 0x1C, 0x25}, forbidden_page),       // fstp dword
            with_address({0xDD, 0x1C, 0x25}, forbidden_page),       // fstp qword
            with_address({0xDB, 0x3C, 0x25}, forbidden_page - 9),   // fstp tbyte
            with_address({0xDB, 0x1C, 0x25}, forbidden_page),       // fistp dword
            with_address({0xDF, 0x34, 0x25}, forbidden_page - 9),   // fbstp
            with_address({0x0F, 0x6F, 0x04, 0x25}, forbidden_page), // movq mm0, [page]
            with_address({0x0F, 0x7F, 0x04, 0x25}, forbidden_page), // movq [page], mm0
        };

        // A number that has to be rounded wherever it goes.
        constexpr extended third{0x3FFD, 0xAAAAAAAAAAAAAAAB};

        x87_machine system{};
        system.map(forbidden_page, 0);

        for (const auto& bytes : instructions)
        {
            system.prepare({two, third});

            const auto before = system.state();

            const auto met = system.attempt(bytes);
            ASSERT_TRUE(met.has_value());
            EXPECT_EQ(met->vector, long_mode::page_fault);

            const auto after = system.state();
            EXPECT_EQ(after.status, before.status);
            EXPECT_EQ(after.tags, before.tags);
            EXPECT_EQ(after.stack, before.stack);
        }
    }

    // An instruction of MMX makes the whole stack full, from register 0 on, and what it writes is no number to the x87
    // unit: its sign and its exponent are ones (9.6.2). EMMS makes the stack empty.
    TEST(ProcessorX87Test, MmxTakesTheWholeStackAndEmmsGivesItBack)
    {
        const instruction moves{0x0F, 0x6E, 0xD0};      // movd mm2, eax
        const instruction only_reads{0x0F, 0x7E, 0xD0}; // movd eax, mm2
        const instruction empties{0x0F, 0x77};          // emms

        x87_machine system{};
        system.set(UC_X86_REG_RAX, 0x12345678);

        const auto written = system.after(moves, {one, two, three});
        EXPECT_EQ(written.top(), 0);
        EXPECT_EQ(written.stack[2], (extended{0xFFFF, 0x12345678}));
        EXPECT_EQ(written.stack[7], one);
        EXPECT_EQ(std::ranges::count(tags_from_top(written), 3), 0);

        const auto read = system.after(only_reads, {one, two, three});
        EXPECT_EQ(read.top(), 0);
        EXPECT_EQ(read.stack[7], one);
        EXPECT_EQ(std::ranges::count(tags_from_top(read), 3), 0);

        system.run_to_end(empties);
        EXPECT_EQ(system.state().tags, 0xFFFF);
    }

    // They share their first opcode bytes with instructions of MMX, but have general registers: neither the stack nor
    // CR0.TS has to do with them.
    TEST(ProcessorX87Test, MovbeAndCrc32AreNoInstructionsOfMmx)
    {
        constexpr uint64_t cr0_task_switched = 8;

        const std::vector<instruction> instructions{
            with_address({0x0F, 0x38, 0xF0, 0x04, 0x25}, operand), // movbe eax, [operand]
            {0xF2, 0x0F, 0x38, 0xF1, 0xC1},                        // crc32 eax, ecx
        };

        x87_machine system{};

        for (const auto& bytes : instructions)
        {
            system.prepare({one});

            const auto before = system.state();

            system.set(UC_X86_REG_CR0, system.get(UC_X86_REG_CR0) | cr0_task_switched);
            EXPECT_EQ(system.attempt(bytes), std::nullopt);

            system.set(UC_X86_REG_CR0, system.get(UC_X86_REG_CR0) & ~cr0_task_switched);

            const auto after = system.state();
            EXPECT_EQ(after.status, before.status);
            EXPECT_EQ(after.tags, before.tags);
        }
    }

    // There are eight registers of MMX, and REX.R does not reach beyond them (volume 2, 2.2.1.2).
    TEST(ProcessorX87Test, RexDoesNotReachBehindTheRegistersOfMmx)
    {
        // movd mm2, eax; pabsb mm1, mm2 with REX.R
        const instruction makes_positive{0x0F, 0x6E, 0xD0, 0x44, 0x0F, 0x38, 0x1C, 0xCA};

        x87_machine system{};
        system.set(UC_X86_REG_RAX, 0xFF02FE04);

        EXPECT_EQ(system.after(makes_positive, {}).stack[1].significand, 0x01020204U);
    }

    // The translation of so many instructions does not fit into one block.
    TEST(ProcessorX87Test, AsManyInstructionsInARowAsAProgramLikes)
    {
        constexpr int count = 900;
        instruction bytes{};

        for (int i = 0; i < count; ++i)
        {
            bytes.insert(bytes.end(), adds.begin(), adds.end());
        }

        x87_machine system{};

        // 900 = 2^9 * 1.7578125
        EXPECT_EQ(system.after(bytes, {one, zero}).stack[0], (extended{0x3FFF + 9, 0xE100000000000000}));
    }
}

#endif
