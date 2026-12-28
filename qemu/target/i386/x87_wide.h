/*
 * Sogen: the steps of the x87 unit's arithmetic that need more than 64 bits
 * (x87_number.c, x87_functions.c), with the instructions the host has for them.
 */

#ifndef I386_X87_WIDE_H
#define I386_X87_WIDE_H

#include "fpu/softfloat-macros.h"
#include "qemu/host-utils.h"
#include "x87_number.h"

/* Clang does not have all of them, though it takes itself for Microsoft's. */
#if defined(_MSC_VER) && defined(_M_X64) && !defined(__clang__)
#include <intrin.h>
#define X87_HOST_INTRINSICS
#endif

static inline int x87_leading_zeros(uint64_t value)
{
#ifdef X87_HOST_INTRINSICS
    unsigned long first;

    return _BitScanReverse64(&first, value) ? 63 - (int)first : 64;
#else
    return clz64(value);
#endif
}

/* The upper half of the product; the lower one goes to low. */
static inline uint64_t x87_multiply_64(uint64_t a, uint64_t b, uint64_t *low)
{
#if defined(X87_HOST_INTRINSICS)
    uint64_t high;

    *low = _umul128(a, b, &high);

    return high;
#elif defined(__SIZEOF_INT128__)
    const unsigned __int128 product = (unsigned __int128)a * b;

    *low = (uint64_t)product;

    return (uint64_t)(product >> 64);
#else
    uint64_t high;

    mul64To128(a, b, &high, low);

    return high;
#endif
}

/* The divisor has its first bit set and is larger than high. */
static inline uint64_t x87_divide_128(uint64_t high, uint64_t low,
                                      uint64_t divisor, uint64_t *rest)
{
#ifdef X87_HOST_INTRINSICS
    return _udiv128(high, low, divisor, rest);
#else
    uint64_t quotient = estimateDiv128To64(high, low, divisor);
    uint64_t product_low;
    uint64_t product_high = x87_multiply_64(quotient, divisor, &product_low);

    /* The estimate is up to two too large. */
    sub128(high, low, product_high, product_low, &high, &low);

    while (high) {
        quotient--;
        add128(high, low, 0, divisor, &high, &low);
    }

    *rest = low;

    return quotient;
#endif
}

/* Moves the first bit of a significand to its place. Zero stays zero. */
static inline void x87_normalize(X87Number *number)
{
    int shift;

    if (!number->high) {
        number->high = number->low;
        number->low = 0;
        number->exponent -= 64;
    }

    if (number->high) {
        shift = x87_leading_zeros(number->high);
        shortShift128Left(number->high, number->low, shift, &number->high,
                          &number->low);
        number->exponent -= shift;
    }
}

#endif /* I386_X87_WIDE_H */
