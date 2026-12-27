#include <gtest/gtest.h>

#if __has_include(<unicorn/unicorn.h>)

#include "long_mode_machine.hpp"

#include <cstdint>
#include <optional>
#include <vector>

// The floating-point numbers of SSE: which results their instructions have, which flags they leave in MXCSR, and that
// an exception the program wants to handle leaves no result at all (Intel 64 and IA-32 Architectures Software
// Developer's Manual, volume 1, 4.8.3.5, 4.9 and 11.5).

namespace sogen::test
{
    namespace
    {
        using namespace long_mode;

        using instruction = std::vector<uint8_t>;

        constexpr uint64_t mxcsr_at_reset = 0x1F80;
        constexpr uint64_t flush_to_zero = 0x8000;

        // The flags of MXCSR. The mask of each is seven bits further up.
        constexpr uint64_t invalid = 0x01;
        constexpr uint64_t denormal = 0x02;
        constexpr uint64_t divided_by_zero = 0x04;
        constexpr uint64_t overflow = 0x08;
        constexpr uint64_t underflow = 0x10;
        constexpr uint64_t inexact = 0x20;
        constexpr uint64_t all_flags = 0x3F;

        constexpr uint64_t mask_of(const uint64_t flag)
        {
            return flag << 7;
        }

        // Single-precision numbers.
        constexpr uint32_t one = 0x3F800000;
        constexpr uint32_t two = 0x40000000;
        constexpr uint32_t three = 0x40400000;
        constexpr uint32_t minus_one = 0xBF800000;
        constexpr uint32_t one_and_a_half = 0x3FC00000;
        constexpr uint32_t infinite = 0x7F800000;
        constexpr uint32_t largest = 0x7F7FFFFF;
        constexpr uint32_t smallest_normal = 0x00800000;
        constexpr uint32_t smallest_denormal = 0x00000001;
        constexpr uint32_t signaling = 0x7F800002;

        // Runs instructions on XMM0 and XMM1 that have to come to their end, and gives the lowest number of XMM0.
        uint32_t result_of(
            machine& system,
            const instruction& bytes,
            const uint32_t first,
            const uint32_t second,
            const uint64_t mxcsr = mxcsr_at_reset
        )
        {
            system.set(UC_X86_REG_MXCSR, mxcsr);
            system.set_xmm(0, {first});
            system.set_xmm(1, {second});

            EXPECT_EQ(system.attempt(bytes), std::nullopt);

            return system.get_xmm(0).front();
        }

        uint64_t flags_of(const machine& system)
        {
            return system.get(UC_X86_REG_MXCSR) & all_flags;
        }
    }

    TEST(ProcessorSseTest, AfterAResetEveryExceptionIsMasked)
    {
        const machine system{};
        EXPECT_EQ(system.get(UC_X86_REG_MXCSR), mxcsr_at_reset);
    }

    TEST(ProcessorSseTest, AnExceptionThatIsNotMaskedLeavesItsFlagAndNoResult)
    {
        struct calculation
        {
            const char* name{};
            instruction bytes{};
            xmm first{};
            xmm second{};
            uint64_t flag{};
        };

        // In those of four numbers, only one of them has the exception.
        const std::vector<calculation> calculations{
            {"divps", {0x0F, 0x5E, 0xC1}, {one, one, one, one}, {two, two, 0, two}, divided_by_zero},
            {"sqrtps", {0x0F, 0x51, 0xC1}, {one, one, one, one}, {two, two, two, minus_one}, invalid},
            {"addps", {0x0F, 0x58, 0xC1}, {one, one, one, one}, {two, smallest_denormal, two, two}, denormal},
            {"mulps", {0x0F, 0x59, 0xC1}, {largest, one, one, one}, {two, two, two, two}, overflow},
            {"mulss", {0xF3, 0x0F, 0x59, 0xC1}, {smallest_normal}, {smallest_normal}, underflow},
            {"divss", {0xF3, 0x0F, 0x5E, 0xC1}, {one}, {three}, inexact},
            {"cmpltps", {0x0F, 0xC2, 0xC1, 0x01}, {one, one, one, one}, {two, signaling, two, two}, invalid},
            {"cvtps2dq", {0x66, 0x0F, 0x5B, 0xC1}, {one, one, one, one}, {two, two, infinite, two}, invalid},
            {"cvttss2si rax", {0xF3, 0x48, 0x0F, 0x2C, 0xC1}, {}, {infinite}, invalid},
            {"comiss", {0x0F, 0x2F, 0xC1}, {one}, {signaling}, invalid},
        };

        constexpr uint64_t rax_before = 5;
        constexpr uint64_t arithmetic_flags = 0x8D5;

        machine system{};

        for (const auto& [name, bytes, first, second, flag] : calculations)
        {
            system.set(UC_X86_REG_MXCSR, mxcsr_at_reset & ~mask_of(flag));
            system.set(UC_X86_REG_RAX, rax_before);
            system.set(UC_X86_REG_RFLAGS, arithmetic_flags);
            system.set_xmm(0, first);
            system.set_xmm(1, second);

            EXPECT_EQ(system.attempt(bytes), (exception{simd_exception, 0, code})) << name;

            EXPECT_EQ(flags_of(system) & flag, flag) << name;
            EXPECT_EQ(system.get_xmm(0), first) << name;
            EXPECT_EQ(system.get(UC_X86_REG_RAX), rax_before) << name;
            EXPECT_EQ(system.get(UC_X86_REG_RFLAGS) & arithmetic_flags, arithmetic_flags) << name;
        }
    }

    TEST(ProcessorSseTest, ASystemThatHandlesNoExceptionsOfSseHasAnInvalidOpcode)
    {
        constexpr uint64_t cr4_handles_exceptions = 0x400;

        const instruction divide{0x0F, 0x5E, 0xC1}; // divps xmm0, xmm1

        machine system{};
        system.set(UC_X86_REG_CR4, system.get(UC_X86_REG_CR4) & ~cr4_handles_exceptions);
        system.set(UC_X86_REG_MXCSR, mxcsr_at_reset & ~mask_of(divided_by_zero));
        system.set_xmm(0, {one, one, one, one});
        system.set_xmm(1, {});

        EXPECT_EQ(system.attempt(divide), (exception{invalid_opcode, 0, code}));
    }

    // A flag that an earlier instruction has left is no exception of the next one, and hides none of its own.
    TEST(ProcessorSseTest, AFlagThatIsThereAlreadyChangesNothing)
    {
        const instruction add{0xF3, 0x0F, 0x58, 0xC1};    // addss xmm0, xmm1
        const instruction divide{0xF3, 0x0F, 0x5E, 0xC1}; // divss xmm0, xmm1
        const auto mxcsr = (mxcsr_at_reset & ~mask_of(divided_by_zero)) | divided_by_zero;

        machine system{};
        EXPECT_EQ(result_of(system, add, one, one, mxcsr), two);
        EXPECT_EQ(flags_of(system), divided_by_zero);

        system.set_xmm(1, {});
        EXPECT_EQ(system.attempt(divide), (exception{simd_exception, 0, code}));
        EXPECT_EQ(system.get_xmm(0).front(), two);
    }

    TEST(ProcessorSseTest, OfTwoNotANumbersTheFirstOneIsTheResult)
    {
        constexpr uint32_t quiet = 0x7FC00001;
        constexpr uint32_t signaling_made_quiet = signaling | 0x00400000;

        const instruction add{0xF3, 0x0F, 0x58, 0xC1}; // addss xmm0, xmm1

        machine system{};
        EXPECT_EQ(result_of(system, add, quiet, signaling), quiet);
        EXPECT_EQ(flags_of(system), invalid);

        EXPECT_EQ(result_of(system, add, signaling, quiet), signaling_made_quiet);
        EXPECT_EQ(flags_of(system), invalid);
    }

    TEST(ProcessorSseTest, AComparisonLooksAtThreeBitsOfItsImmediate)
    {
        machine system{};

        for (uint8_t predicate = 0; predicate < 8; ++predicate)
        {
            const auto compare = [&](const uint8_t immediate) {
                return result_of(system, {0xF3, 0x0F, 0xC2, 0xC1, immediate}, one, two); // cmpss xmm0, xmm1, immediate
            };

            const auto expected = compare(predicate);

            EXPECT_EQ(compare(predicate | 0x08), expected) << static_cast<uint32_t>(predicate);
            EXPECT_EQ(compare(predicate | 0xF8), expected) << static_cast<uint32_t>(predicate);
        }
    }

    TEST(ProcessorSseTest, ARoundingCanKeepItsInexactResultToItself)
    {
        machine system{{}, UC_CPU_X86_ICELAKE_CLIENT};

        const auto round = [&](const uint8_t immediate) {
            // roundss xmm0, xmm1, immediate
            return result_of(system, {0x66, 0x0F, 0x3A, 0x0A, 0xC1, immediate}, 0, one_and_a_half);
        };

        constexpr uint8_t to_nearest = 0;
        constexpr uint8_t keep_to_itself = 8;

        EXPECT_EQ(round(to_nearest), two);
        EXPECT_EQ(flags_of(system), inexact);

        EXPECT_EQ(round(to_nearest | keep_to_itself), two);
        EXPECT_EQ(flags_of(system), 0U);
    }

    // A number is too small only where it is so after rounding: this product is not, and stays.
    TEST(ProcessorSseTest, AResultRoundedUpToANormalNumberIsNotFlushedToZero)
    {
        constexpr uint32_t second_smallest_normal = smallest_normal + 1;
        constexpr uint32_t just_below_one = one - 2;

        const instruction multiply{0xF3, 0x0F, 0x59, 0xC1}; // mulss xmm0, xmm1

        machine system{};
        const auto mxcsr = mxcsr_at_reset | flush_to_zero;

        EXPECT_EQ(result_of(system, multiply, second_smallest_normal, just_below_one, mxcsr), smallest_normal);
        EXPECT_EQ(flags_of(system), inexact);

        EXPECT_EQ(result_of(system, multiply, smallest_normal, just_below_one, mxcsr), 0U);
        EXPECT_EQ(flags_of(system), underflow | inexact);
    }

    // A division by zero comes before a denormal number among the exceptions of the operands, and hides it.
    TEST(ProcessorSseTest, ADenormalNumberIsReportedUnlessItIsDividedByZero)
    {
        const instruction divide{0xF3, 0x0F, 0x5E, 0xC1}; // divss xmm0, xmm1

        machine system{};
        EXPECT_EQ(result_of(system, divide, smallest_denormal, one), smallest_denormal);
        EXPECT_EQ(flags_of(system), denormal);

        EXPECT_EQ(result_of(system, divide, smallest_denormal, 0), infinite);
        EXPECT_EQ(flags_of(system), divided_by_zero);
    }

    TEST(ProcessorSseTest, ADotProductAddsItsPairsFirst)
    {
        constexpr uint32_t two_to_the_24th = 0x4B800000;
        constexpr uint32_t with_the_second_pair = two_to_the_24th + 1;

        const instruction dot_product{0x66, 0x0F, 0x3A, 0x40, 0xC1, 0xF1}; // dpps xmm0, xmm1, 0xF1

        machine system{{}, UC_CPU_X86_ICELAKE_CLIENT};
        system.set_xmm(0, {two_to_the_24th, one, one, one});
        system.set_xmm(1, {one, one, one, one});

        ASSERT_EQ(system.attempt(dot_product), std::nullopt);
        EXPECT_EQ(system.get_xmm(0), (xmm{with_the_second_pair, 0, 0, 0}));
    }
}

#endif
