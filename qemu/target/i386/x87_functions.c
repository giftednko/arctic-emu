/*
 * Sogen: the functions of the x87 unit, calculated with about 120 bits, so
 * that rounding gives the nearest number in all but one case of many millions.
 * Processors promise less, an error below one unit in the last place, and are
 * right in 97 to 99 cases of 100.
 */

#include "qemu/osdep.h"
#include "x87_arithmetic.h"

/* A number from zero to one, in units of 2^-128. */
typedef struct Fraction {
    uint64_t high;
    uint64_t low;
} Fraction;

/* The significand of the square root of two, and of that of one half. */
#define ROOT_OF_2 0xb504f333f9de6484ULL

/* The processors measure angles with a pi that is cut to 66 bits (Intel SDM 1,
   8.3.8): what is left of a large one is that of this pi. Half of it is in
   units of 2^-65. */
#define CUT_HALF_PI_HIGH    0x3ULL
#define CUT_HALF_PI_LOW     0x243f6a8885a308d3ULL
#define CUT_HALF_PI_FIRST   0xc90fdaa22168c234ULL     /* its first 64 bits */

static const X87Number ONE = {.high = X87_INTEGER_BIT, .exponent = X87_BIAS};

static const X87Number TWO = {
    .high = X87_INTEGER_BIT,
    .exponent = X87_BIAS + 1,
};

static const X87Number PI = {
    .high = 0xc90fdaa22168c234,
    .low = 0xc4c6628b80dc1cd1,
    .exponent = X87_BIAS + 1,
};

static const X87Number HALF_PI = {
    .high = 0xc90fdaa22168c234,
    .low = 0xc4c6628b80dc1cd1,
    .exponent = X87_BIAS,
};

static const X87Number NATURAL_LOGARITHM_OF_2 = {
    .high = 0xb17217f7d1cf79ab,
    .low = 0xc9e3b39803f2f6af,
    .exponent = X87_BIAS - 1,
};

static const X87Number TWO_BY_ITS_LOGARITHM = {
    .high = 0xb8aa3b295c17f0bb,
    .low = 0xbe87fed0691d3e89,
    .exponent = X87_BIAS + 1,
};

/* 1 / 3!, 1 / 5!, 1 / 7! ... */
static const Fraction SINE_TERMS[] = {
    {0x2aaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaab},
    {0x0222222222222222, 0x2222222222222222},
    {0x000d00d00d00d00d, 0x00d00d00d00d00d0},
    {0x00002e3bc74aad8e, 0x671f5583911ca003},
    {0x0000006b99159fd5, 0x138e3f9d1f92e0df},
    {0x00000000b092309d, 0x43684be51c198e92},
    {0x0000000000d73f9f, 0x399dc0f88ec32b58},
    {0x000000000000ca96, 0x3b81856a53593029},
    {0x0000000000000097, 0xa4da340a0ab92651},
    {0x0000000000000000, 0x5c6e3bdb73d5c630},
    {0x0000000000000000, 0x002ec368262c7034},
    {0x0000000000000000, 0x000013f3ccdd1660},
    {0x0000000000000000, 0x0000000746ac70b7},
    {0x0000000000000000, 0x00000000024b3f31},
    {0x0000000000000000, 0x000000000000a1a7},
    {0x0000000000000000, 0x0000000000000027},
};

/* 1 / 2!, 1 / 4!, 1 / 6! ... */
static const Fraction COSINE_TERMS[] = {
    {0x8000000000000000, 0x0000000000000000},
    {0x0aaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaab},
    {0x005b05b05b05b05b, 0x05b05b05b05b05b0},
    {0x0001a01a01a01a01, 0xa01a01a01a01a01a},
    {0x0000049f93edde27, 0xd71cbbc05b4fa99a},
    {0x00000008f76c77fc, 0x6c4bdaa26d4c3d68},
    {0x000000000c9cba54, 0x603e4e905d6f8a2f},
    {0x00000000000d73f9, 0xf399dc0f88ec32b6},
    {0x0000000000000b41, 0x3c31dcbecbbdd802},
    {0x0000000000000007, 0x950ae900808941ea},
    {0x0000000000000000, 0x04338e5b6dfe14a5},
    {0x0000000000000000, 0x0001f2cf01972f57},
    {0x0000000000000000, 0x000000c4742fe352},
    {0x0000000000000000, 0x0000000042862899},
    {0x0000000000000000, 0x000000000013932c},
    {0x0000000000000000, 0x000000000000050d},
    {0x0000000000000000, 0x0000000000000001},
};

/* Half of 1 / 1!, 1 / 2!, 1 / 3! ... */
static const Fraction EXPONENTIAL_TERMS[] = {
    {0x8000000000000000, 0x0000000000000000},
    {0x4000000000000000, 0x0000000000000000},
    {0x1555555555555555, 0x5555555555555555},
    {0x0555555555555555, 0x5555555555555555},
    {0x0111111111111111, 0x1111111111111111},
    {0x002d82d82d82d82d, 0x82d82d82d82d82d8},
    {0x0006806806806806, 0x8068068068068068},
    {0x0000d00d00d00d00, 0xd00d00d00d00d00d},
    {0x0000171de3a556c7, 0x338faac1c88e5001},
    {0x0000024fc9f6ef13, 0xeb8e5de02da7d4cd},
    {0x00000035cc8acfea, 0x89c71fce8fc97070},
    {0x000000047bb63bfe, 0x3625ed5136a61eb4},
    {0x000000005849184e, 0xa1b425f28e0cc749},
    {0x00000000064e5d2a, 0x301f27482eb7c517},
    {0x00000000006b9fcf, 0x9ccee07c476195ac},
    {0x000000000006b9fc, 0xf9ccee07c476195b},
    {0x000000000000654b, 0x1dc0c2b529ac9814},
    {0x00000000000005a0, 0x9e18ee5f65deec01},
    {0x000000000000004b, 0xd26d1a05055c9328},
    {0x0000000000000003, 0xca8574804044a0f5},
    {0x0000000000000000, 0x2e371dedb9eae318},
    {0x0000000000000000, 0x0219c72db6ff0a53},
    {0x0000000000000000, 0x001761b41316381a},
    {0x0000000000000000, 0x0000f96780cb97ac},
    {0x0000000000000000, 0x000009f9e66e8b30},
    {0x0000000000000000, 0x000000623a17f1a9},
    {0x0000000000000000, 0x00000003a356385c},
    {0x0000000000000000, 0x000000002143144c},
    {0x0000000000000000, 0x0000000001259f99},
    {0x0000000000000000, 0x000000000009c996},
    {0x0000000000000000, 0x00000000000050d3},
    {0x0000000000000000, 0x0000000000000287},
};

/* Half of 1, 1 / 3, 1 / 5 ... */
static const Fraction LOGARITHM_TERMS[] = {
    {0x8000000000000000, 0x0000000000000000},
    {0x2aaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaab},
    {0x1999999999999999, 0x999999999999999a},
    {0x1249249249249249, 0x2492492492492492},
    {0x0e38e38e38e38e38, 0xe38e38e38e38e38e},
    {0x0ba2e8ba2e8ba2e8, 0xba2e8ba2e8ba2e8c},
    {0x09d89d89d89d89d8, 0x9d89d89d89d89d8a},
    {0x0888888888888888, 0x8888888888888889},
    {0x0787878787878787, 0x8787878787878788},
    {0x06bca1af286bca1a, 0xf286bca1af286bca},
    {0x0618618618618618, 0x6186186186186186},
    {0x0590b21642c8590b, 0x21642c8590b21643},
    {0x051eb851eb851eb8, 0x51eb851eb851eb85},
    {0x04bda12f684bda12, 0xf684bda12f684bda},
    {0x0469ee58469ee584, 0x69ee58469ee5846a},
    {0x0421084210842108, 0x4210842108421084},
    {0x03e0f83e0f83e0f8, 0x3e0f83e0f83e0f84},
    {0x03a83a83a83a83a8, 0x3a83a83a83a83a84},
    {0x03759f22983759f2, 0x2983759f2298375a},
    {0x0348348348348348, 0x3483483483483483},
    {0x031f3831f3831f38, 0x31f3831f3831f383},
    {0x02fa0be82fa0be82, 0xfa0be82fa0be82fa},
    {0x02d82d82d82d82d8, 0x2d82d82d82d82d83},
    {0x02b9310572620ae4, 0xc415c9882b931057},
    {0x029cbc14e5e0a72f, 0x05397829cbc14e5e},
    {0x0282828282828282, 0x8282828282828283},
};

/* 1 / 3, 1 / 5, 1 / 7 ... */
static const Fraction ARCTANGENT_TERMS[] = {
    {0x5555555555555555, 0x5555555555555555},
    {0x3333333333333333, 0x3333333333333333},
    {0x2492492492492492, 0x4924924924924925},
    {0x1c71c71c71c71c71, 0xc71c71c71c71c71c},
    {0x1745d1745d1745d1, 0x745d1745d1745d17},
    {0x13b13b13b13b13b1, 0x3b13b13b13b13b14},
    {0x1111111111111111, 0x1111111111111111},
    {0x0f0f0f0f0f0f0f0f, 0x0f0f0f0f0f0f0f0f},
    {0x0d79435e50d79435, 0xe50d79435e50d794},
    {0x0c30c30c30c30c30, 0xc30c30c30c30c30c},
    {0x0b21642c8590b216, 0x42c8590b21642c86},
    {0x0a3d70a3d70a3d70, 0xa3d70a3d70a3d70a},
    {0x097b425ed097b425, 0xed097b425ed097b4},
    {0x08d3dcb08d3dcb08, 0xd3dcb08d3dcb08d4},
    {0x0842108421084210, 0x8421084210842108},
};

/* The arctangents of the eighths from zero to one. */
static const X87Number ARCTANGENTS[] = {
    {0},
    {0xfeadd4d5617b6e32, 0xc897989f3e888ef8, X87_BIAS - 4},
    {0xfadbafc96406eb15, 0x6dc79ef5f7a217e6, X87_BIAS - 3},
    {0xb7b0ca0f26f78473, 0x8aa32122dcfe4483, X87_BIAS - 2},
    {0xed63382b0dda7b45, 0x6fe445ecbc3a8d03, X87_BIAS - 2},
    {0x8f005d5ef7f59f9b, 0x5c835e1665c43748, X87_BIAS - 1},
    {0xa4bc7d1934f70924, 0x19a87f2a457dac9f, X87_BIAS - 1},
    {0xb8053e2bc2319e73, 0xcb2da55210a4443d, X87_BIAS - 1},
    {0xc90fdaa22168c234, 0xc4c6628b80dc1cd1, X87_BIAS - 1},
};

/* The product, not more than four units too small. */
static inline Fraction multiply_fractions(Fraction a, Fraction b)
{
    Fraction product;
    uint64_t unused;
    const uint64_t first = x87_multiply_64(a.high, b.low, &unused);
    const uint64_t second = x87_multiply_64(a.low, b.high, &unused);

    product.high = x87_multiply_64(a.high, b.high, &product.low);
    add128(product.high, product.low, 0, first, &product.high, &product.low);
    add128(product.high, product.low, 0, second, &product.high, &product.low);

    return product;
}

/* One minus the fraction, and never more than one minus one unit. */
static inline Fraction rest_to_one(Fraction fraction)
{
    fraction.high = ~fraction.high;
    fraction.low = ~fraction.low;

    return fraction;
}

/* first + second * x + third * x^2 ..., or first - second * x + ... */
static Fraction sum_series(const Fraction *terms, int count, Fraction x,
                           bool alternating)
{
    Fraction sum = terms[count - 1];
    int i;

    for (i = count - 2; i >= 0; i--) {
        const Fraction product = multiply_fractions(sum, x);

        if (alternating) {
            sub128(terms[i].high, terms[i].low, product.high, product.low,
                   &sum.high, &sum.low);
        } else {
            add128(terms[i].high, terms[i].low, product.high, product.low,
                   &sum.high, &sum.low);
        }
    }

    return sum;
}

/* The size of a number below one. */
static Fraction fraction_of(X87Number number)
{
    Fraction fraction;

    shift128Right(number.high, number.low, X87_BIAS - 1 - number.exponent,
                  &fraction.high, &fraction.low);

    return fraction;
}

/* A fraction times 2^power. */
static X87Number number_of(Fraction fraction, int power)
{
    X87Number number = {
        .high = fraction.high,
        .low = fraction.low,
        .exponent = X87_BIAS - 1 + power,
    };

    x87_normalize(&number);

    return number;
}

/* The product of two numbers with 128 bits; exact when they have 64. */
static X87Number multiply_wide(X87Number a, X87Number b)
{
    const Fraction product = multiply_fractions((Fraction){a.high, a.low},
                                                (Fraction){b.high, b.low});
    X87Number number = number_of(product, 0);

    number.exponent += a.exponent + b.exponent - 2 * X87_BIAS + 2;
    number.negative = a.negative != b.negative;

    return number;
}

/* The next 64 bits of a quotient, or a little more than them. */
static uint64_t quotient_digit(uint64_t high, uint64_t low, uint64_t divisor)
{
    uint64_t unused;

    return high >= divisor ? UINT64_MAX
                           : x87_divide_128(high, low, divisor, &unused);
}

/* The quotient of two numbers with 128 bits, to about 126 of them. */
static X87Number divide_wide(X87Number a, X87Number b)
{
    const bool below_one = lt128(a.high, a.low, b.high, b.low);
    uint64_t rest_high, rest_middle, rest_low;
    uint64_t product_high, product_middle, product_low;

    X87Number quotient = {
        .exponent = a.exponent - b.exponent + X87_BIAS - below_one,
        .negative = a.negative != b.negative,
    };

    if (!below_one) {
        shift128Right(a.high, a.low, 1, &a.high, &a.low);
    }

    quotient.high = quotient_digit(a.high, a.low, b.high);
    mul128By64To192(b.high, b.low, quotient.high, &product_high,
                    &product_middle, &product_low);
    sub192(a.high, a.low, 0, product_high, product_middle, product_low,
           &rest_high, &rest_middle, &rest_low);

    while (rest_high >> 63) {
        quotient.high--;
        add192(rest_high, rest_middle, rest_low, 0, b.high, b.low, &rest_high,
               &rest_middle, &rest_low);
    }

    quotient.low = quotient_digit(rest_middle, rest_low, b.high);

    return quotient;
}

static X87Number size_of(X87Number number)
{
    number.negative = false;

    return number;
}

static X87Number opposite_of(X87Number number)
{
    number.negative = !number.negative;

    return number;
}

/* How far an angle, which is below 2^63 and seen as positive, is from the
   nearest multiple of pi / 2, and which of the four that is. The distance is
   exact and never zero: no number of 64 bits is a multiple of one of 66. */
static X87Number nearest_quadrant(X87Number angle, int *quadrant)
{
    const int shift = angle.exponent - X87_BIAS + 2;
    uint64_t count, unused;
    uint64_t product_high, product_low;
    X87Number rest = {.exponent = X87_BIAS + 62};

    if (angle.exponent < X87_BIAS - 1) {
        *quadrant = 0;
        return size_of(angle);
    }

    /* The angle in units of 2^-65, as the half of pi. */
    shift128Left(0, angle.high, shift, &angle.high, &angle.low);

    /* The first 64 bits of the divisor give a count that is right or one too
       large. */
    count = x87_divide_128(angle.high >> 2, angle.high << 62 | angle.low >> 2,
                           CUT_HALF_PI_FIRST, &unused);
    product_high = x87_multiply_64(count, CUT_HALF_PI_LOW, &product_low);
    product_high += count * CUT_HALF_PI_HIGH;
    sub128(angle.high, angle.low, product_high, product_low, &rest.high,
           &rest.low);

    if (rest.high >> 63) {
        count--;
        add128(rest.high, rest.low, CUT_HALF_PI_HIGH, CUT_HALF_PI_LOW,
               &rest.high, &rest.low);
    }

    /* A rest of more than half goes to the next multiple. */
    sub128(CUT_HALF_PI_HIGH, CUT_HALF_PI_LOW, rest.high, rest.low,
           &product_high, &product_low);

    if (lt128(product_high, product_low, rest.high, rest.low)) {
        count++;
        rest.high = product_high;
        rest.low = product_low;
        rest.negative = true;
    }

    *quadrant = count & 3;
    x87_normalize(&rest);

    return rest;
}

/* The sine and the cosine of an angle up to pi / 4. As both are below what they
   start from, the angle and one, they are kept below it: the direction of the
   rounding is right however small the angle is. */
static X87Number sine_near_zero(X87Number angle)
{
    const Fraction size = fraction_of(angle);
    const Fraction square = multiply_fractions(size, size);
    const Fraction sum = sum_series(SINE_TERMS, ARRAY_SIZE(SINE_TERMS), square,
                                    true);
    const Fraction ratio = rest_to_one(multiply_fractions(sum, square));

    return multiply_wide(angle, number_of(ratio, 0));
}

static X87Number cosine_near_zero(X87Number angle)
{
    const Fraction size = fraction_of(angle);
    const Fraction square = multiply_fractions(size, size);
    const Fraction sum = sum_series(COSINE_TERMS, ARRAY_SIZE(COSINE_TERMS),
                                    square, true);

    return number_of(rest_to_one(multiply_fractions(sum, square)), 0);
}

/* The bit that says that there is more behind the last one. */
static X87Number inexact(X87Number number)
{
    number.low |= 1;

    return number;
}

X87Number x87_sine(X87Number angle)
{
    int quadrant;
    const X87Number rest = nearest_quadrant(angle, &quadrant);
    X87Number sine = (quadrant & 1) ? cosine_near_zero(rest)
                                    : sine_near_zero(rest);

    sine.negative ^= angle.negative ^ (quadrant >= 2);

    return inexact(sine);
}

X87Number x87_cosine(X87Number angle)
{
    int quadrant;
    const X87Number rest = nearest_quadrant(angle, &quadrant);
    X87Number cosine = (quadrant & 1) ? sine_near_zero(rest)
                                      : cosine_near_zero(rest);

    cosine.negative ^= quadrant == 1 || quadrant == 2;

    return inexact(cosine);
}

X87Number x87_tangent(X87Number angle)
{
    int quadrant;
    const X87Number rest = nearest_quadrant(angle, &quadrant);
    X87Number tangent = rest;

    if (quadrant & 1) {
        tangent = opposite_of(divide_wide(cosine_near_zero(rest),
                                          sine_near_zero(rest)));
    } else if (rest.exponent >= X87_BIAS - 62) {
        tangent = divide_wide(sine_near_zero(rest), cosine_near_zero(rest));
    }

    tangent.negative ^= angle.negative;

    /* Below 2^-62 a tangent is its angle and less than this bit more. */
    return inexact(tangent);
}

/* The arctangent of the quotient, which is not above one. */
static X87Number arctangent_of_ratio(X87Number small, X87Number large)
{
    const int distance = large.exponent - small.exponent;
    X87Number ratio;
    Fraction size, square, sum;
    int eighths = 0;

    if (distance <= 4) {
        const double quotient = (double)small.high / (double)large.high;

        eighths = (int)(quotient * 8.0 / (1 << distance) + 0.5);
    }

    if (eighths) {
        /* tan(a - b) = (tan a - tan b) / (1 + tan a * tan b) */
        const X87Number eight = x87_from_integer(8);
        const X87Number part = x87_from_integer(eighths);

        ratio = divide_wide(x87_add(x87_multiply(small, eight),
                                    opposite_of(x87_multiply(large, part))),
                            x87_add(x87_multiply(large, eight),
                                    x87_multiply(small, part)));
    } else {
        ratio = divide_wide(small, large);
    }

    size = fraction_of(ratio);
    square = multiply_fractions(size, size);
    sum = sum_series(ARCTANGENT_TERMS, ARRAY_SIZE(ARCTANGENT_TERMS), square,
                     true);
    sum = rest_to_one(multiply_fractions(sum, square));

    return x87_add(ARCTANGENTS[eighths],
                   multiply_wide(ratio, number_of(sum, 0)));
}

X87Number x87_arctangent(X87Number y, X87Number x)
{
    const X87Number height = size_of(y);
    const X87Number width = size_of(x);
    const bool steep = height.exponent > width.exponent ||
                       (height.exponent == width.exponent &&
                        height.high > width.high);
    X87Number angle = steep ? arctangent_of_ratio(width, height)
                            : arctangent_of_ratio(height, width);

    if (steep) {
        angle = x87_add(HALF_PI, opposite_of(angle));
    }

    if (x.negative) {
        angle = x87_add(PI, opposite_of(angle));
    }

    angle.negative = y.negative;

    return inexact(angle);
}

X87Number x87_exponential(X87Number exponent)
{
    X87Number power, result;
    Fraction sum;

    if (exponent.exponent == X87_BIAS) {
        /* What processors have here is one half less than nothing for the one,
           and exactly one half for the other. */
        const X87Number below_one = {UINT64_MAX, UINT64_MAX, X87_BIAS - 1};
        const X87Number minus_half = {X87_INTEGER_BIT, 0, X87_BIAS - 1, true};

        return exponent.negative ? minus_half : below_one;
    }

    /* (e^x - 1) / x, whose sum of 1 / 1! + x / 2! + x^2 / 3! ... is up to 1.45
       and is halved therefore. */
    power = multiply_wide(size_of(exponent), NATURAL_LOGARITHM_OF_2);
    sum = sum_series(EXPONENTIAL_TERMS, ARRAY_SIZE(EXPONENTIAL_TERMS),
                     fraction_of(power), exponent.negative);

    result = multiply_wide(power, number_of(sum, 1));
    result.negative = exponent.negative;

    return inexact(result);
}

/* log2((1 + ratio) / (1 - ratio)), which is 2 / ln 2 * (ratio + ratio^3 / 3 +
   ratio^5 / 5 ...); the sum, divided by the ratio, is halved. */
static X87Number logarithm_of_ratio(X87Number ratio)
{
    const Fraction size = fraction_of(ratio);
    const Fraction square = multiply_fractions(size, size);
    const Fraction sum = sum_series(LOGARITHM_TERMS,
                                    ARRAY_SIZE(LOGARITHM_TERMS), square, false);

    return multiply_wide(multiply_wide(ratio, TWO_BY_ITS_LOGARITHM),
                         number_of(sum, 1));
}

/* The binary logarithm: exact for a power of two, and zero for one. */
static X87Number binary_logarithm(X87Number number)
{
    int32_t exponent = number.exponent - X87_BIAS;
    X87Number logarithm, distance;

    /* A number between the roots of one half and of two is left. */
    number.exponent = X87_BIAS;

    if (number.high > ROOT_OF_2) {
        number.exponent--;
        exponent++;
    }

    logarithm = x87_from_integer(exponent);
    distance = x87_add(number, opposite_of(ONE));

    if (!distance.high) {
        return logarithm;
    }

    distance = divide_wide(distance, x87_add(number, ONE));

    return inexact(x87_add(logarithm, logarithm_of_ratio(distance)));
}

/* A product that is as exact as its first factor. */
static X87Number scaled(X87Number number, X87Number factor)
{
    X87Number product = multiply_wide(number, factor);

    product.low |= number.low & 1;

    return product;
}

X87Number x87_logarithm(X87Number number, X87Number factor)
{
    return scaled(binary_logarithm(number), factor);
}

X87Number x87_logarithm_plus_one(X87Number number, X87Number factor)
{
    const X87Number sum = x87_add(ONE, number);
    const bool above = sum.exponent == X87_BIAS && sum.high <= ROOT_OF_2;
    const bool below = sum.exponent == X87_BIAS - 1 && sum.high > ROOT_OF_2;

    /* Near one the number itself has more bits than the sum. */
    if (above || below) {
        const X87Number ratio = divide_wide(number, x87_add(TWO, number));

        return scaled(inexact(logarithm_of_ratio(ratio)), factor);
    }

    return scaled(binary_logarithm(sum), factor);
}
