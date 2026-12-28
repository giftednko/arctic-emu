/*
 * Sogen: the numbers of the x87 unit.
 *
 * The four operations and the square root are calculated exactly, the
 * functions with about 120 bits, and each is rounded once: to the precision
 * and into the range the instruction has. The exceptions and the direction of
 * the rounding come out of that step. The rules are those of the Intel 64 and
 * IA-32 Architectures Software Developer's Manual, volume 1, chapters 4 and 8.
 */

#ifndef I386_X87_NUMBER_H
#define I386_X87_NUMBER_H

#include "fpu/softfloat-types.h"

/* The status word. Its first six bits are the exceptions, and the first six
   of the control word their masks. */
#define FPUS_IE (1 << 0)
#define FPUS_DE (1 << 1)
#define FPUS_ZE (1 << 2)
#define FPUS_OE (1 << 3)
#define FPUS_UE (1 << 4)
#define FPUS_PE (1 << 5)
#define FPUS_SF (1 << 6)
#define FPUS_SE (1 << 7)
#define FPUS_C0 (1 << 8)
#define FPUS_C1 (1 << 9)
#define FPUS_C2 (1 << 10)
#define FPUS_C3 (1 << 14)
#define FPUS_B  (1 << 15)

#define FPUS_EXCEPTIONS 0x3f

/* What is kept of an instruction's opcode. */
#define X87_OPCODE_MASK 0x7ff

/* An 80-bit number stores the bit before the point of its significand. */
#define X87_INTEGER_BIT (1ULL << 63)
#define X87_QUIET_BIT   (1ULL << 62)

#define X87_SIGN              0x8000
#define X87_BIAS              0x3fff
#define X87_LARGEST_EXPONENT  0x7ffe
#define X87_SPECIAL_EXPONENT  0x7fff

/* The same of a number in memory. */
#define X87_SINGLE_BIAS 127
#define X87_DOUBLE_BIAS 1023

/* The bits of a significand that single, double and extended precision have. */
#define X87_SINGLE_BITS   24
#define X87_DOUBLE_BITS   53
#define X87_EXTENDED_BITS 64

/* The field of the control word. */
typedef enum X87Rounding {
    X87_TO_NEAREST,
    X87_DOWN,
    X87_UP,
    X87_TOWARDS_ZERO,
} X87Rounding;

/* What an instruction is asked for, and what it has to tell. */
typedef struct X87Operation {
    X87Rounding rounding;
    int bits;           /* the precision of the four operations and the root */
    int unmasked;       /* the exceptions that have no mask */
    int raised;         /* those that occurred, as bits of the status word */
    bool rounded_up;    /* the result is further from zero than the exact one */
} X87Operation;

/*
 * A number taken apart. The first bit of its significand is bit 63 of high,
 * and bit 0 of low stands for everything below it, too. The exponent is that
 * of an 80-bit number, but has no limits. Zero has nothing in high.
 */
typedef struct X87Number {
    uint64_t high;
    uint64_t low;
    int32_t exponent;
    bool negative;
} X87Number;

typedef enum X87Kind {
    X87_ZERO,
    X87_NORMAL,
    X87_DENORMAL,
    X87_INFINITY,
    X87_QUIET_NAN,
    X87_SIGNALING_NAN,
    X87_UNSUPPORTED,
} X87Kind;

X87Kind x87_kind(floatx80 value);

/* Neither zero nor denormal, nor anything without a value: the common case. */
static inline bool x87_is_normal(floatx80 value)
{
    const unsigned int exponent = value.high & X87_SPECIAL_EXPONENT;

    return exponent - 1 < X87_LARGEST_EXPONENT &&
           (value.low & X87_INTEGER_BIT);
}

X87Number x87_from_integer(int64_t value);

/* Exact, or with a rest in low. */
X87Number x87_square_root(X87Number number);

/*
 * The remainder of a division whose quotient is cut, or rounded to the nearest
 * integer. The low three bits of the quotient are given with it. A quotient of
 * more than 64 bits is made in parts, and the remainder of the first is a
 * number to go on with.
 */
typedef struct X87Remainder {
    X87Number number;
    int quotient;
    bool partial;
} X87Remainder;

X87Remainder x87_remainder(X87Number a, X87Number b, bool to_nearest);

/* The size of the integer nearest in the direction of the rounding; false when
   it has more than 64 bits. */
bool x87_round_to_integer(X87Operation *operation, X87Number number,
                          uint64_t *size);

/* The functions (x87_functions.c). None of their operands is zero. */
X87Number x87_sine(X87Number angle);
X87Number x87_cosine(X87Number angle);
X87Number x87_tangent(X87Number angle);

/* The angle of the point with these coordinates. */
X87Number x87_arctangent(X87Number y, X87Number x);

/* 2^exponent - 1, for an exponent between -1 and 1. */
X87Number x87_exponential(X87Number exponent);

/* factor * log2(number), and factor * log2(number + 1); zero when the number
   whose logarithm is taken is one. */
X87Number x87_logarithm(X87Number number, X87Number factor);
X87Number x87_logarithm_plus_one(X87Number number, X87Number factor);

#endif /* I386_X87_NUMBER_H */
