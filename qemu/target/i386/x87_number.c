/*
 * Sogen: what is left of the x87 unit's arithmetic: the steps that only some
 * instructions take, or only some numbers.
 */

#include "qemu/osdep.h"
#include <math.h>
#include "fpu/softfloat-macros.h"
#include "x87_arithmetic.h"

/* An overflow or an underflow that is not masked leaves the result with its
   exponent moved this far, so that a handler still has the number. */
#define EXPONENT_ADJUSTMENT 24576

X87Kind x87_kind(floatx80 value)
{
    const int exponent = value.high & X87_SPECIAL_EXPONENT;

    if (exponent == 0) {
        return value.low ? X87_DENORMAL : X87_ZERO;
    }

    if (!(value.low & X87_INTEGER_BIT)) {
        return X87_UNSUPPORTED;
    }

    if (exponent != X87_SPECIAL_EXPONENT) {
        return X87_NORMAL;
    }

    if (value.low == X87_INTEGER_BIT) {
        return X87_INFINITY;
    }

    return (value.low & X87_QUIET_BIT) ? X87_QUIET_NAN : X87_SIGNALING_NAN;
}

X87Number x87_from_integer(int64_t value)
{
    X87Number number = {
        .high = value < 0 ? 0 - (uint64_t)value : (uint64_t)value,
        .exponent = X87_BIAS + 63,
        .negative = value < 0,
    };

    x87_normalize(&number);

    return number;
}

/* The largest integer whose square is not above this one, which has its first
   bit in one of the first two places. */
static uint64_t integer_square_root(uint64_t high, uint64_t low)
{
    const double two_to_64 = 18446744073709551616.0;
    const double estimate = sqrt((double)high * two_to_64);
    uint64_t root = estimate >= two_to_64 ? UINT64_MAX : (uint64_t)estimate;
    uint64_t square_high, square_low, rest_high, rest_low;
    double correction;

    /* The estimate has 53 bits, and one step of Newton's gives all of them but
       for one unit. */
    square_high = x87_multiply_64(root, root, &square_low);
    sub128(high, low, square_high, square_low, &rest_high, &rest_low);
    correction = ((double)(int64_t)rest_high * two_to_64 + (double)rest_low) /
                 (2.0 * (double)root);

    if (correction < 0.0) {
        root -= (uint64_t)-correction + 1;
    } else if (root + (uint64_t)correction < root) {
        root = UINT64_MAX;
    } else {
        root += (uint64_t)correction;
    }

    for (;;) {
        square_high = x87_multiply_64(root, root, &square_low);

        if (lt128(high, low, square_high, square_low)) {
            root--;
            continue;
        }

        /* The next square is above it when the rest is not above twice the
           root. */
        sub128(high, low, square_high, square_low, &rest_high, &rest_low);

        if (le128(rest_high, rest_low, root >> 63, root << 1)) {
            return root;
        }

        root++;
    }
}

X87Number x87_square_root(X87Number number)
{
    const int32_t exponent = number.exponent - X87_BIAS;
    const bool odd = exponent & 1;
    const uint64_t high = odd ? number.high : number.high >> 1;
    const uint64_t low = odd ? 0 : number.high << 63;
    uint64_t square_high, square_low, rest_high, rest_low;

    X87Number root = {
        .high = integer_square_root(high, low),
        .exponent = (exponent - odd) / 2 + X87_BIAS,
    };

    square_high = x87_multiply_64(root.high, root.high, &square_low);
    sub128(high, low, square_high, square_low, &rest_high, &rest_low);

    /* It is above the root and one half when the rest is larger than the root.
       No root lies on the half. */
    if (rest_high || rest_low > root.high) {
        root.low = X87_HALF | 1;
    } else if (rest_low) {
        root.low = 1;
    }

    return root;
}

/* The remainder of a / (b * 2^distance), both with this exponent for b. */
static X87Remainder cut_remainder(X87Number a, X87Number b, int distance)
{
    X87Remainder remainder = {.number = a};
    const uint64_t high = distance ? a.high >> (64 - distance) : 0;
    uint64_t rest;

    remainder.quotient = x87_divide_128(high, a.high << distance, b.high,
                                        &rest) & 7;
    remainder.number.high = rest;
    remainder.number.exponent = b.exponent;

    return remainder;
}

X87Remainder x87_remainder(X87Number a, X87Number b, bool to_nearest)
{
    const int32_t distance = a.exponent - b.exponent;
    X87Remainder remainder = {.number = a};
    uint64_t rest;

    if (distance >= 64) {
        /* What AMD's manual says and the processors do: this many bits of the
           quotient at a time. */
        const int bits = 32 + distance % 32;

        remainder = cut_remainder(a, b, bits);
        remainder.number.exponent += distance - bits;
        remainder.partial = true;
        x87_normalize(&remainder.number);

        return remainder;
    }

    if (distance < -1) {
        return remainder;
    }

    if (distance == -1) {
        /* a is below b, and nearer to it than to zero when it is above the
           half. */
        if (to_nearest && a.high > b.high) {
            remainder.number.high = b.high - (a.high - b.high);
            remainder.number.negative = !a.negative;
            remainder.quotient = 1;
            x87_normalize(&remainder.number);
        }

        return remainder;
    }

    remainder = cut_remainder(a, b, distance);
    rest = remainder.number.high;

    if (to_nearest && (rest > b.high - rest ||
                       (rest == b.high - rest && (remainder.quotient & 1)))) {
        remainder.number.high = b.high - rest;
        remainder.number.negative = !a.negative;
        remainder.quotient = (remainder.quotient + 1) & 7;
    }

    x87_normalize(&remainder.number);

    return remainder;
}

/* A number below the smallest exponent keeps that exponent, and has fewer
   bits instead. */
static X87Rounded round_denormal(const X87Operation *operation,
                                 X87Number number, int bits, int smallest)
{
    shift128RightJamming(number.high, number.low, smallest - number.exponent,
                         &number.high, &number.low);

    return x87_round_significand(operation->rounding, number.negative,
                                 number.high, number.low, bits);
}

/* Whether a number too large becomes infinity rather than the largest one. */
static bool overflows_to_infinity(const X87Operation *operation, bool negative)
{
    return x87_rounds_up(operation->rounding, negative, true, X87_HALF);
}

/* An exception without a mask gives a number whose exponent is moved into the
   range, for a handler to move it back. FSCALE can make one that is still not
   in it then (SDM 1, 8.5.4 and 8.5.5). */
static floatx80 round_adjusted(X87Operation *operation, X87Number number,
                               bool too_large, X87Rounded rounded)
{
    const int32_t exponent = number.exponent + rounded.carry;
    const int32_t adjusted = too_large ? exponent - EXPONENT_ADJUSTMENT
                                       : exponent + EXPONENT_ADJUSTMENT;

    operation->raised |= too_large ? FPUS_OE : FPUS_UE;

    if (adjusted >= 1 && adjusted <= X87_LARGEST_EXPONENT) {
        x87_tell_rounding(operation, rounded);

        return x87_put_together(number.negative, adjusted, rounded.high);
    }

    operation->raised |= FPUS_PE;
    operation->rounded_up = too_large;

    return too_large ? x87_put_together(number.negative, X87_SPECIAL_EXPONENT,
                                        X87_INTEGER_BIT)
                     : x87_put_together(number.negative, 0, 0);
}

floatx80 x87_round_out_of_range(X87Operation *operation, X87Number number,
                                int bits, X87Rounded rounded)
{
    const bool too_large = number.exponent + rounded.carry >
                           X87_LARGEST_EXPONENT;

    if (operation->unmasked & (too_large ? FPUS_OE : FPUS_UE)) {
        return round_adjusted(operation, number, too_large, rounded);
    }

    if (too_large) {
        operation->raised |= FPUS_OE | FPUS_PE;
        operation->rounded_up = overflows_to_infinity(operation,
                                                      number.negative);

        if (operation->rounded_up) {
            return x87_put_together(number.negative, X87_SPECIAL_EXPONENT,
                                    X87_INTEGER_BIT);
        }

        return x87_put_together(number.negative, X87_LARGEST_EXPONENT,
                                0 - (1ULL << (64 - bits)));
    }

    rounded = round_denormal(operation, number, bits, 1);

    if (rounded.inexact) {
        operation->raised |= FPUS_UE;
    }

    x87_tell_rounding(operation, rounded);

    return x87_put_together(number.negative, rounded.high >> 63, rounded.high);
}

uint64_t x87_store_out_of_range(X87Operation *operation, X87Number number,
                                int bits, int smallest, int largest,
                                bool too_large)
{
    X87Rounded rounded;

    if (too_large) {
        operation->raised |= FPUS_OE;

        if (operation->unmasked & FPUS_OE) {
            return 0;
        }

        operation->raised |= FPUS_PE;
        operation->rounded_up = overflows_to_infinity(operation,
                                                      number.negative);

        /* The largest number is the one before infinity. */
        return ((uint64_t)(largest - smallest + 2) << (bits - 1)) -
               !operation->rounded_up;
    }

    if (operation->unmasked & FPUS_UE) {
        operation->raised |= FPUS_UE;

        return 0;
    }

    rounded = round_denormal(operation, number, bits, smallest);

    if (rounded.inexact) {
        operation->raised |= FPUS_UE;
    }

    x87_tell_rounding(operation, rounded);

    return rounded.high >> (64 - bits);
}

bool x87_round_to_integer(X87Operation *operation, X87Number number,
                          uint64_t *size)
{
    const int32_t integer_bits = number.exponent - X87_BIAS + 1;
    uint64_t rest;

    if (integer_bits > 64) {
        return false;
    }

    /* The bits before the point go to size, those behind it to the rest. */
    shift128RightJamming(number.high, number.low, 64 - MAX(integer_bits, -64),
                         size, &rest);

    if (rest) {
        operation->raised |= FPUS_PE;
        operation->rounded_up = x87_rounds_up(operation->rounding,
                                              number.negative, *size & 1,
                                              rest);
        *size += operation->rounded_up;
    }

    return true;
}
