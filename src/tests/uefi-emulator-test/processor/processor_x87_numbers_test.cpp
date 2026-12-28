#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "x87_machine.hpp"

#include <array>
#include <cstdint>
#include <vector>

// The numbers of the x87 unit. What comes out of the four operations and of the conversions follows from the rules of
// rounding (Intel 64 and IA-32 Architectures Software Developer's Manual, volume 1, 4.8.4, 4.9.1 and 8.5), and what
// comes out of the functions from mathematics: the constants here have been calculated with 400 bits and rounded.

namespace sogen::test
{
    namespace
    {
        using namespace x87;

        constexpr uint64_t operand = x87_machine::operands + 0x80;

        // An instruction with the 32-bit address of the operand behind its opcode.
        instruction with_operand(const std::initializer_list<uint8_t> opcode)
        {
            const long_mode::program bytes = long_mode::program{}(opcode)(long_mode::low(operand));
            const std::span<const uint8_t> view = bytes;

            return {view.begin(), view.end()};
        }

        const instruction divides{0xD8, 0xF1}; // fdiv st0, st1

        constexpr extended half{0x3FFE, integer_bit};
        constexpr extended ten{0x4002, 0xA000000000000000};
    }

    // One divided by three, whose bits go on for ever: a one and a zero in turn.
    TEST(ProcessorX87NumbersTest, AQuotientIsRoundedToThePrecisionAndInTheDirectionOfTheControlWord)
    {
        struct precision
        {
            uint16_t field{};
            uint64_t cut{};
            uint64_t last_bit{};
            bool nearest_is_above{};
        };

        constexpr std::array precisions{
            precision{single_precision, 0xAAAAAA0000000000, uint64_t{1} << 40, true},
            precision{double_precision, 0xAAAAAAAAAAAAA800, uint64_t{1} << 11, false},
            precision{extended_precision, 0xAAAAAAAAAAAAAAAA, 1, true},
        };

        constexpr uint16_t exponent = 0x3FFD;
        constexpr uint16_t masks = 0x7F;

        x87_machine system{};

        for (const auto& [field, cut, last_bit, nearest_is_above] : precisions)
        {
            for (const auto rounding : {to_nearest, down, up, towards_zero})
            {
                for (const auto negative : {false, true})
                {
                    const auto away_from_zero = rounding == to_nearest ? nearest_is_above
                                                                       : rounding == (negative ? down : up);

                    const extended size{exponent, away_from_zero ? cut + last_bit : cut};
                    const auto expected = negative ? minus(size) : size;

                    const auto state = system.after(
                        divides, {three, negative ? minus(one) : one}, static_cast<uint16_t>(masks | field | rounding)
                    );

                    EXPECT_EQ(state.stack[0], expected) << "control " << state.control;
                    EXPECT_EQ(state.flags(), inexact | (away_from_zero ? c1 : 0)) << "control " << state.control;
                }
            }
        }
    }

    // The precision shortens a result, but its exponent keeps the range of the registers.
    TEST(ProcessorX87NumbersTest, APrecisionThatIsLowerDoesNotMakeTheRangeSmaller)
    {
        constexpr extended far_below_a_single{0x0100, integer_bit};

        const instruction multiplies{0xD8, 0xC9}; // fmul st0, st1

        x87_machine system{};
        const auto state = system.after(multiplies, {two, far_below_a_single}, 0x007F);

        EXPECT_EQ(state.stack[0], (extended{0x0101, integer_bit}));
        EXPECT_EQ(state.flags(), 0);
    }

    TEST(ProcessorX87NumbersTest, TheFunctionsGiveTheNearestNumber)
    {
        struct value
        {
            const char* name{};
            instruction bytes{};
            std::vector<extended> numbers{};
            extended expected{};
        };

        constexpr extended eighth{0x3FFC, integer_bit};
        constexpr extended five{0x4001, 0xA000000000000000};
        constexpr extended three_quarters{0x3FFE, 0xC000000000000000};

        const std::vector<value> values{
            {"sin 1", {0xD9, 0xFE}, {one}, {0x3FFE, 0xD76AA47848677021}},
            {"sin -1/2", {0xD9, 0xFE}, {minus(half)}, {0xBFFD, 0xF57743A2582F7F44}},
            {"cos 1", {0xD9, 0xFF}, {one}, {0x3FFE, 0x8A51407DA8345C92}},
            {"cos 3", {0xD9, 0xFF}, {three}, {0xBFFE, 0xFD7025F42F2E9308}},
            {"arctan (1 / 1)", {0xD9, 0xF3}, {one, one}, {0x3FFE, 0xC90FDAA22168C235}},
            {"arctan (1 / 2)", {0xD9, 0xF3}, {one, two}, {0x3FFD, 0xED63382B0DDA7B45}},
            {"arctan (1 / -2)", {0xD9, 0xF3}, {one, minus(two)}, {0x4000, 0xAB63739CBFAD72CC}},
            {"arctan (-3 / 2)", {0xD9, 0xF3}, {minus(three), two}, {0xBFFE, 0xFB985E940FB4D900}},
            {"1 * log2 10", {0xD9, 0xF1}, {one, ten}, {0x4000, 0xD49A784BCD1B8AFE}},
            {"3 * log2 5", {0xD9, 0xF1}, {three, five}, {0x4001, 0xDEE7B471B3A9507D}},
            {"1 * log2 3/4", {0xD9, 0xF1}, {one, three_quarters}, {0xBFFD, 0xD47FCB8C0852F0C1}},
            {"3 * log2 (1/8 + 1)", {0xD9, 0xF9}, {three, eighth}, {0x3FFE, 0x82809D5BE7072DBE}},
            {"1 * log2 (2^-20 + 1)", {0xD9, 0xF9}, {one, {0x3FEB, integer_bit}}, {0x3FEB, 0xB8AA35640A7C33EC}},
            {"2^1/2 - 1", {0xD9, 0xF0}, {half}, {0x3FFD, 0xD413CCCFE7799211}},
            {"2^-1/2 - 1", {0xD9, 0xF0}, {minus(half)}, {0xBFFD, 0x95F619980C4336F7}},
            {"2^1/8 - 1", {0xD9, 0xF0}, {eighth}, {0x3FFB, 0xB95C1E3EA8BD6E70}},
            {"2^(2^-30) - 1", {0xD9, 0xF0}, {{0x3FE1, integer_bit}}, {0x3FE0, 0xB17217F8C7CD69A9}},
            {"the root of 2", {0xD9, 0xFA}, {two}, {0x3FFF, 0xB504F333F9DE6484}},
            {"the root of 10", {0xD9, 0xFA}, {ten}, {0x4000, 0xCA62C1D6D2DA9490}},
        };

        x87_machine system{};

        for (const auto& [name, bytes, numbers, expected] : values)
        {
            const auto state = system.after(bytes, numbers);

            EXPECT_EQ(state.stack[0], expected) << name;
            EXPECT_EQ(state.flags() & ~c1, inexact) << name;
        }
    }

    // The tangent and the one to divide it by, and the cosine above the sine.
    TEST(ProcessorX87NumbersTest, TwoOfTheFunctionsGiveTwoNumbers)
    {
        const instruction tangent{0xD9, 0xF2};
        const instruction sine_and_cosine{0xD9, 0xFB};

        x87_machine system{};

        const auto quotient = system.after(tangent, {one});
        EXPECT_EQ(quotient.stack[0], one);
        EXPECT_EQ(quotient.stack[1], (extended{0x3FFF, 0xC75922E5F71D2DC5}));

        const auto both = system.after(sine_and_cosine, {one});
        EXPECT_EQ(both.stack[0], (extended{0x3FFE, 0x8A51407DA8345C92}));
        EXPECT_EQ(both.stack[1], (extended{0x3FFE, 0xD76AA47848677021}));
    }

    // The unit measures angles with a pi of 66 bits, 0.C90FDAA22168C234C * 2^2 (8.3.8). The number of 64 bits next to
    // pi is 2^-64 above that one, and the sine of 10 is not the nearest number to the true one.
    TEST(ProcessorX87NumbersTest, AnglesAreMeasuredWithThePiOfTheManual)
    {
        constexpr extended next_to_pi{0x4000, 0xC90FDAA22168C235};
        constexpr extended next_to_half_pi{0x3FFF, 0xC90FDAA22168C235};

        const instruction sine{0xD9, 0xFE};
        const instruction cosine{0xD9, 0xFF};

        x87_machine system{};

        EXPECT_EQ(system.after(sine, {next_to_pi}).stack[0], (extended{0xBFBF, integer_bit}));
        EXPECT_EQ(system.after(cosine, {next_to_half_pi}).stack[0], (extended{0xBFBE, integer_bit}));
        EXPECT_EQ(system.after(sine, {ten}).stack[0], (extended{0xBFFE, 0x8B44F7AF9A7A92CF}));
    }

    TEST(ProcessorX87NumbersTest, AnAngleOf2To63OrMoreStaysForTheProgramToReduce)
    {
        constexpr extended too_large{0x403E, integer_bit};
        constexpr extended just_below{0x403D, 0xFFFFFFFFFFFFFFFF};

        const std::vector<instruction> functions{
            {0xD9, 0xFE}, // fsin
            {0xD9, 0xFF}, // fcos
            {0xD9, 0xF2}, // fptan
            {0xD9, 0xFB}, // fsincos
        };

        x87_machine system{};

        for (const auto& function : functions)
        {
            const auto state = system.after(function, {too_large});

            EXPECT_EQ(state.stack[0], too_large);
            EXPECT_EQ(state.flags(), c2);
            EXPECT_EQ(state.top(), 7);

            EXPECT_EQ(system.after(function, {just_below}).flags() & c2, 0);
        }
    }

    // The three lowest bits of the quotient are in C0, C3 and C1.
    TEST(ProcessorX87NumbersTest, ARemainderComesWithTheEndOfItsQuotient)
    {
        struct division
        {
            const char* name{};
            instruction bytes{};
            extended dividend{};
            extended expected{};
            int quotient{};
        };

        const instruction cut{0xD9, 0xF8};     // fprem
        const instruction rounded{0xD9, 0xF5}; // fprem1

        constexpr extended five{0x4001, 0xA000000000000000};
        constexpr extended seventeen{0x4003, 0x8800000000000000};
        constexpr extended eighteen{0x4003, 0x9000000000000000};

        const std::vector<division> divisions{
            {"17 = 3 * 5 + 2", cut, seventeen, two, 3},
            {"17 = 3 * 5 + 2, to the nearest", rounded, seventeen, two, 3},
            {"18 = 3 * 5 + 3", cut, eighteen, three, 3},
            {"18 = 4 * 5 - 2, to the nearest", rounded, eighteen, minus(two), 4},
            {"-17 = -3 * 5 - 2", cut, minus(seventeen), minus(two), 3},
        };

        x87_machine system{};

        for (const auto& [name, bytes, dividend, expected, quotient] : divisions)
        {
            const auto state = system.after(bytes, {five, dividend});

            const auto bits = ((quotient & 4) != 0 ? c0 : 0) | ((quotient & 2) != 0 ? c3 : 0)
                | ((quotient & 1) != 0 ? c1 : 0);

            EXPECT_EQ(state.stack[0], expected) << name;
            EXPECT_EQ(state.flags(), bits) << name;
        }
    }

    // 2^100 divided by 3 leaves 1, as every even power of 2 does. C2 says that it is not over yet.
    TEST(ProcessorX87NumbersTest, ARemainderOfNumbersFarFromEachOtherTakesMoreThanOneInstruction)
    {
        constexpr extended two_to_100{0x3FFF + 100, integer_bit};

        const instruction once{0xD9, 0xF8};

        // again: fprem; fnstsw ax; test ah, 4; jnz again
        const instruction to_the_end{0xD9, 0xF8, 0xDF, 0xE0, 0xF6, 0xC4, 0x04, 0x75, 0xF7};

        x87_machine system{};

        const auto part = system.after(once, {three, two_to_100});
        EXPECT_NE(part.flags() & c2, 0);
        EXPECT_LE(part.stack[0].head, two_to_100.head - 32);

        EXPECT_EQ(system.after(to_the_end, {three, two_to_100}).stack[0], one);
    }

    TEST(ProcessorX87NumbersTest, AnIntegerInMemoryIsRoundedAndHasItsLimits)
    {
        struct conversion
        {
            const char* name{};
            instruction bytes{};
            extended number{};
            uint16_t rounding{};
            uint64_t expected{};
            uint16_t flags{};
        };

        constexpr extended two_and_a_half{0x4000, 0xA000000000000000};
        constexpr extended two_to_31{0x401E, integer_bit};
        constexpr extended two_to_63{0x403E, integer_bit};

        const auto fistp_m16 = with_operand({0xDF, 0x1C, 0x25});
        const auto fistp_m32 = with_operand({0xDB, 0x1C, 0x25});
        const auto fistp_m64 = with_operand({0xDF, 0x3C, 0x25});
        const auto fisttp_m32 = with_operand({0xDB, 0x0C, 0x25});

        // The bytes behind the integer stay what they are.
        constexpr uint64_t before = 0x1111111111111111;
        constexpr uint64_t behind_32 = before & 0xFFFFFFFF00000000;
        constexpr uint64_t behind_16 = before & 0xFFFFFFFFFFFF0000;

        const std::vector<conversion> conversions{
            {"2.5 to the even one", fistp_m32, two_and_a_half, to_nearest, behind_32 | 2, inexact},
            {"2.5 down", fistp_m32, two_and_a_half, down, behind_32 | 2, inexact},
            {"2.5 up", fistp_m32, two_and_a_half, up, behind_32 | 3, inexact | c1},
            {"2.5 cut", fistp_m32, two_and_a_half, towards_zero, behind_32 | 2, inexact},
            {"-2.5 down", fistp_m32, minus(two_and_a_half), down, behind_32 | 0xFFFFFFFD, inexact | c1},
            {"-2.5 up", fistp_m32, minus(two_and_a_half), up, behind_32 | 0xFFFFFFFE, inexact},
            {"FISTTP of 2.5 with the rounding up", fisttp_m32, two_and_a_half, up, behind_32 | 2, inexact},
            {"-2^31", fistp_m32, minus(two_to_31), to_nearest, behind_32 | 0x80000000, 0},
            {"2^31", fistp_m32, two_to_31, to_nearest, behind_32 | 0x80000000, invalid},
            {"2^31 in 64 bits", fistp_m64, two_to_31, to_nearest, 0x80000000, 0},
            {"-2^63", fistp_m64, minus(two_to_63), to_nearest, integer_bit, 0},
            {"2^63", fistp_m64, two_to_63, to_nearest, integer_bit, invalid},
            {"2^31 in 16 bits", fistp_m16, two_to_31, to_nearest, behind_16 | 0x8000, invalid},
            {"infinity in 16 bits", fistp_m16, infinite, to_nearest, behind_16 | 0x8000, invalid},
        };

        x87_machine system{};

        for (const auto& [name, bytes, number, rounding, expected, flags] : conversions)
        {
            system.put(operand, before);

            const auto state = system.after(bytes, {number}, static_cast<uint16_t>(all_masked | rounding));

            EXPECT_EQ(system.at(operand), expected) << name;
            EXPECT_EQ(state.flags(), flags) << name;
            EXPECT_EQ(state.top(), 0) << name;
        }
    }

    TEST(ProcessorX87NumbersTest, ASingleInMemoryIsRoundedAndHasItsLimits)
    {
        struct conversion
        {
            const char* name{};
            extended number{};
            uint32_t expected{};
            uint16_t flags{};
        };

        // The largest single number, and one that is half of its last bit above it: the first one that goes to
        // infinity.
        constexpr extended largest_single{0x3FFF + 127, 0xFFFFFF0000000000};
        constexpr extended rounded_to_infinity{0x3FFF + 127, 0xFFFFFF8000000000};

        // The smallest normal one, half of it, and the numbers around half of the smallest denormal one.
        constexpr extended smallest_single{0x3FFF - 126, integer_bit};
        constexpr extended half_of_that{0x3FFF - 127, integer_bit};
        constexpr extended half_of_the_last_bit{0x3FFF - 150, integer_bit};
        constexpr extended a_little_more{0x3FFF - 150, integer_bit + 1};
        constexpr extended signaling{0x7FFF, 0xA000000000000000};

        const std::vector<conversion> conversions{
            {"the largest", largest_single, 0x7F7FFFFF, 0},
            {"above it", rounded_to_infinity, 0x7F800000, overflow | inexact | c1},
            {"the smallest normal one", smallest_single, 0x00800000, 0},
            {"half of it, which is exact", half_of_that, 0x00400000, 0},
            {"half of the last bit, to the even one", half_of_the_last_bit, 0, underflow | inexact},
            {"more than half of the last bit", a_little_more, 1, underflow | inexact | c1},
            {"a signaling NaN", signaling, 0x7FE00000, invalid},
            {"minus zero", minus(zero), 0x80000000, 0},
        };

        const auto fstp_m32 = with_operand({0xD9, 0x1C, 0x25});
        x87_machine system{};

        for (const auto& [name, number, expected, flags] : conversions)
        {
            const auto state = system.after(fstp_m32, {number});

            EXPECT_EQ(static_cast<uint32_t>(system.at(operand)), expected) << name;
            EXPECT_EQ(state.flags(), flags) << name;
        }
    }

    // A denormal number in memory is a normal one in a register, and the unit tells of it.
    TEST(ProcessorX87NumbersTest, ADenormalNumberInMemoryIsNormalInARegister)
    {
        struct load
        {
            instruction bytes{};
            uint64_t number{};
            extended expected{};
        };

        const std::vector<load> loads{
            {with_operand({0xD9, 0x04, 0x25}), 1, {0x3FFF - 149, integer_bit}},  // fld dword
            {with_operand({0xDD, 0x04, 0x25}), 1, {0x3FFF - 1074, integer_bit}}, // fld qword
        };

        x87_machine system{};

        for (const auto& [bytes, number, expected] : loads)
        {
            system.put(operand, number);

            const auto state = system.after(bytes, {});

            EXPECT_EQ(state.stack[0], expected);
            EXPECT_EQ(state.flags(), denormal);
        }
    }

    TEST(ProcessorX87NumbersTest, DecimalDigitsGoBothWays)
    {
        constexpr uint64_t digits = 0x3456789012345678;
        constexpr uint64_t sign_and_first_digits = 0x8012;

        const auto fbld = with_operand({0xDF, 0x24, 0x25});
        const auto fbstp = with_operand({0xDF, 0x34, 0x25});

        x87_machine system{};
        system.put(operand, digits);
        system.put(operand + 8, sign_and_first_digits);

        // -123456789012345678
        const auto loaded = system.after(fbld, {});
        EXPECT_EQ(loaded.stack[0], (extended{0xC037, 123456789012345678ULL << 7}));

        system.put(operand, 0);
        system.put(operand + 8, 0);
        system.run_to_end(fbstp);

        EXPECT_EQ(system.at(operand), digits);
        EXPECT_EQ(system.at(operand + 8), sign_and_first_digits);

        // 10^18 has one digit too many.
        const auto state = system.after(fbstp, {{0x403A, 1000000000000000000ULL << 4}});

        EXPECT_EQ(system.at(operand), 0xC000000000000000);
        EXPECT_EQ(system.at(operand + 8), 0xFFFFU);
        EXPECT_EQ(state.flags(), invalid);
    }

    // C3, C2 and C0 as after the comparison of the top with the number below it, and the flags of the processor, of
    // which the other three are cleared (AMD64 Architecture Programmer's Manual, volume 5, FCOMI).
    TEST(ProcessorX87NumbersTest, AComparisonTellsOfOrderAndOfNumbersThatHaveNone)
    {
        struct comparison
        {
            const char* name{};
            extended top{};
            extended below{};
            uint16_t conditions{};
            uint64_t flags{};
            uint16_t ordered_exception{};
            uint16_t quiet_exception{};
        };

        constexpr uint64_t carry = 0x01;
        constexpr uint64_t parity = 0x04;
        constexpr uint64_t equal = 0x40;
        constexpr uint64_t arithmetic_flags = 0x8D5;

        constexpr extended quiet{0x7FFF, 0xC000000000000001};
        constexpr extended signaling{0x7FFF, 0x8000000000000001};
        constexpr extended without_value{0x3FFF, 0x4000000000000000};
        constexpr uint16_t all_conditions = c0 | c2 | c3;
        constexpr uint64_t all_flags = carry | parity | equal;

        const std::vector<comparison> comparisons{
            {"2 above 1", two, one, 0, 0, 0, 0},
            {"1 below 2", one, two, c0, carry, 0, 0},
            {"-2 below -1", minus(two), minus(one), c0, carry, 0, 0},
            {"the two zeros", minus(zero), zero, c3, equal, 0, 0},
            {"infinity above the largest", infinite, largest, 0, 0, 0, 0},
            {"a denormal above zero", smallest_denormal, zero, 0, 0, denormal, denormal},
            {"a quiet NaN", quiet, one, all_conditions, all_flags, invalid, 0},
            {"a signaling NaN", one, signaling, all_conditions, all_flags, invalid, invalid},
            {"an encoding without a value", without_value, one, all_conditions, all_flags, invalid, invalid},
        };

        const instruction fcom{0xD8, 0xD1};
        const instruction fucom{0xDD, 0xE1};
        const instruction fcomi{0xDB, 0xF1};
        const instruction fucomi{0xDB, 0xE9};

        x87_machine system{};

        for (const auto& [name, top, below, conditions, flags, ordered_exception, quiet_exception] : comparisons)
        {
            const std::vector numbers{below, top};

            EXPECT_EQ(system.after(fcom, numbers).flags(), conditions | ordered_exception) << name;
            EXPECT_EQ(system.after(fucom, numbers).flags(), conditions | quiet_exception) << name;

            system.set(UC_X86_REG_EFLAGS, system.get(UC_X86_REG_EFLAGS) | arithmetic_flags);
            EXPECT_EQ(system.after(fcomi, numbers).flags(), ordered_exception) << name;
            EXPECT_EQ(system.get(UC_X86_REG_EFLAGS) & arithmetic_flags, flags) << name;

            system.set(UC_X86_REG_EFLAGS, system.get(UC_X86_REG_EFLAGS) | arithmetic_flags);
            EXPECT_EQ(system.after(fucomi, numbers).flags(), quiet_exception) << name;
            EXPECT_EQ(system.get(UC_X86_REG_EFLAGS) & arithmetic_flags, flags) << name;
        }
    }

    TEST(ProcessorX87NumbersTest, ANumberIsTakenApartAndScaled)
    {
        const instruction fxtract{0xD9, 0xF4};
        const instruction fscale{0xD9, 0xFD};

        constexpr extended minus_24{0xC003, 0xC000000000000000};
        constexpr extended four{0x4001, integer_bit};
        constexpr extended one_and_a_half{0x3FFF, 0xC000000000000000};

        x87_machine system{};

        // -24 = -1.5 * 2^4
        const auto parts = system.after(fxtract, {minus_24});
        EXPECT_EQ(parts.stack[0], minus(one_and_a_half));
        EXPECT_EQ(parts.stack[1], four);

        // Zero has the exponent minus infinity (volume 2, FXTRACT).
        const auto of_zero = system.after(fxtract, {minus(zero)});
        EXPECT_EQ(of_zero.stack[0], minus(zero));
        EXPECT_EQ(of_zero.stack[1], minus(infinite));
        EXPECT_EQ(of_zero.flags(), divided_by_zero);

        // A power that is no integer is cut: 3 * 2^-1.
        const auto scaled = system.after(fscale, {minus(one_and_a_half), three});
        EXPECT_EQ(scaled.stack[0], one_and_a_half);
        EXPECT_EQ(scaled.flags(), 0);
    }
}

#endif
