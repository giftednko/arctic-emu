/*
 * Sogen: the steps of the x87 unit that most of its instructions take. The
 * compiler makes them a part of each one: a call would pass the numbers through
 * memory, written in pieces and read as a whole, and the host waits longer for
 * that than for the arithmetic.
 */

#ifndef I386_X87_ARITHMETIC_H
#define I386_X87_ARITHMETIC_H

#include "x87_number.h"
#include "x87_wide.h"

#define X87_STEP static inline QEMU_ALWAYS_INLINE

/* What is cut off a significand is seen as a fraction of the last bit that
   stays; this is one half of it. */
#define X87_HALF (1ULL << 63)

X87_STEP X87Number x87_take_apart(floatx80 value)
{
    X87Number number = {
        .high = value.low,
        .exponent = value.high & X87_SPECIAL_EXPONENT,
        .negative = value.high >> 15,
    };

    if (unlikely(number.exponent == 0)) {
        number.exponent = 1;
        x87_normalize(&number);
    }

    return number;
}

/* The larger one minus the smaller one, with the sign of the larger one. */
X87_STEP X87Number x87_difference(X87Number large, X87Number small)
{
    sub128(large.high, large.low, small.high, small.low, &large.high,
           &large.low);
    x87_normalize(&large);

    return large;
}

/* The significands of the operands of these three have 64 bits, but those of a
   sum may have 128. The results are exact, or have a rest in low. */
X87_STEP X87Number x87_add(X87Number a, X87Number b)
{
    uint64_t carry;

    if (!a.high) {
        return b;
    }

    if (!b.high) {
        return a;
    }

    if (a.exponent < b.exponent ||
        (a.exponent == b.exponent && lt128(a.high, a.low, b.high, b.low))) {
        const X87Number other = a;

        a = b;
        b = other;
    }

    shift128RightJamming(b.high, b.low, a.exponent - b.exponent, &b.high,
                         &b.low);

    if (a.negative != b.negative) {
        return x87_difference(a, b);
    }

    add192(0, a.high, a.low, 0, b.high, b.low, &carry, &a.high, &a.low);

    if (carry) {
        shift128RightJamming(a.high, a.low, 1, &a.high, &a.low);
        a.high |= X87_INTEGER_BIT;
        a.exponent++;
    }

    return a;
}

X87_STEP X87Number x87_multiply(X87Number a, X87Number b)
{
    X87Number product = {
        .exponent = a.exponent + b.exponent - X87_BIAS + 1,
        .negative = a.negative != b.negative,
    };

    product.high = x87_multiply_64(a.high, b.high, &product.low);

    if (!(product.high & X87_INTEGER_BIT)) {
        shortShift128Left(product.high, product.low, 1, &product.high,
                          &product.low);
        product.exponent--;
    }

    return product;
}

X87_STEP X87Number x87_divide(X87Number a, X87Number b)
{
    const bool below_one = a.high < b.high;
    uint64_t rest;

    X87Number quotient = {
        .exponent = a.exponent - b.exponent + X87_BIAS - below_one,
        .negative = a.negative != b.negative,
    };

    if (below_one) {
        quotient.high = x87_divide_128(a.high, 0, b.high, &rest);
    } else {
        quotient.high = x87_divide_128(a.high >> 1, a.high << 63, b.high,
                                       &rest);
    }

    /* Of what comes behind the 64 bits only its side of one half counts. */
    if (rest) {
        const uint64_t other_half = b.high - rest;

        quotient.low = rest < other_half ? 1 : X87_HALF | (rest > other_half);
    }

    return quotient;
}

/* A significand that was cut to its bits and rounded. */
typedef struct X87Rounded {
    uint64_t high;
    bool carry;         /* it went up to the next power of two */
    bool inexact;
    bool up;
} X87Rounded;

X87_STEP bool x87_rounds_up(X87Rounding rounding, bool negative, bool odd,
                            uint64_t rest)
{
    switch (rounding) {
    case X87_TO_NEAREST:
        return rest > X87_HALF || (rest == X87_HALF && odd);

    case X87_DOWN:
        return negative;

    case X87_UP:
        return !negative;

    default:
        return false;
    }
}

X87_STEP X87Rounded x87_round_significand(X87Rounding rounding, bool negative,
                                          uint64_t high, uint64_t low,
                                          int bits)
{
    const int cut = 64 - bits;
    const uint64_t last_bit = 1ULL << cut;
    X87Rounded rounded = {.high = high & (0 - last_bit)};
    uint64_t rest = low;

    if (cut) {
        rest = (high << bits) | (low >> cut) | ((low << bits) != 0);
    }

    if (!rest) {
        return rounded;
    }

    rounded.inexact = true;
    rounded.up = x87_rounds_up(rounding, negative, high & last_bit, rest);

    if (rounded.up) {
        rounded.high += last_bit;

        if (!rounded.high) {
            rounded.high = X87_INTEGER_BIT;
            rounded.carry = true;
        }
    }

    return rounded;
}

X87_STEP void x87_tell_rounding(X87Operation *operation, X87Rounded rounded)
{
    if (rounded.inexact) {
        operation->raised |= FPUS_PE;
        operation->rounded_up = rounded.up;
    }
}

X87_STEP floatx80 x87_put_together(bool negative, int32_t exponent,
                                   uint64_t significand)
{
    return make_floatx80(negative ? exponent | X87_SIGN : exponent,
                         significand);
}

/* The result when its exponent is too large or too small. */
floatx80 x87_round_out_of_range(X87Operation *operation, X87Number number,
                                int bits, X87Rounded rounded);

/* What a register holds after it: with this many bits, in its range. */
X87_STEP floatx80 x87_round(X87Operation *operation, X87Number number,
                            int bits)
{
    X87Rounded rounded;
    int32_t exponent;

    if (unlikely(!number.high)) {
        return x87_put_together(number.negative, 0, 0);
    }

    rounded = x87_round_significand(operation->rounding, number.negative,
                                    number.high, number.low, bits);
    exponent = number.exponent + rounded.carry;

    if (unlikely(exponent < 1 || exponent > X87_LARGEST_EXPONENT)) {
        return x87_round_out_of_range(operation, number, bits, rounded);
    }

    x87_tell_rounding(operation, rounded);

    return x87_put_together(number.negative, exponent, rounded.high);
}

/* The same for memory. An exception that is not masked keeps the result out of
   it, and then there is no rounding to tell of. */
uint64_t x87_store_out_of_range(X87Operation *operation, X87Number number,
                                int bits, int smallest, int largest,
                                bool too_large);

/* The exponent and the significand of a number in memory, whose exponents have
   this bias; the bit before the point is not stored there. */
X87_STEP uint64_t x87_round_to_memory(X87Operation *operation, X87Number number,
                                      int bits, int bias)
{
    const int smallest = X87_BIAS + 1 - bias;
    const int largest = X87_BIAS + bias;
    const X87Rounded rounded = x87_round_significand(operation->rounding,
                                                     number.negative,
                                                     number.high, number.low,
                                                     bits);
    const int32_t exponent = number.exponent + rounded.carry;

    if (unlikely(exponent < smallest || exponent > largest)) {
        return x87_store_out_of_range(operation, number, bits, smallest,
                                      largest, exponent > largest);
    }

    x87_tell_rounding(operation, rounded);

    return ((uint64_t)(exponent - smallest) << (bits - 1)) +
           (rounded.high >> (64 - bits));
}

X87_STEP uint32_t x87_round_to_single(X87Operation *operation, X87Number number)
{
    const uint32_t size = x87_round_to_memory(operation, number,
                                              X87_SINGLE_BITS, X87_SINGLE_BIAS);

    return (uint32_t)number.negative << 31 | size;
}

X87_STEP uint64_t x87_round_to_double(X87Operation *operation, X87Number number)
{
    const uint64_t size = x87_round_to_memory(operation, number,
                                              X87_DOUBLE_BITS, X87_DOUBLE_BIAS);

    return (uint64_t)number.negative << 63 | size;
}

#endif /* I386_X87_ARITHMETIC_H */
