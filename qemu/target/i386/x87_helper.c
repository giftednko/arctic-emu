/*
 * Sogen: the x87 unit: its registers and its words, and what each of its
 * instructions does with them (Intel SDM 1, chapter 8). Every instruction is
 * one helper, because an exception decides about all of it: the result, the
 * memory and the register stack.
 *
 * An exception that has a mask gives a result of its own. Without a mask the
 * operands stay, the status word tells of it, and the next instruction that
 * waits raises it (helper_fwait).
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "x87_arithmetic.h"

/* The bits of the control word a program can set, and the one that is set. */
#define FPUC_WRITABLE 0x1f3f
#define FPUC_ALWAYS   0x0040

/* The bits of the status word that are kept. The top of the stack has a field
   of its own, and the summary follows from the exceptions and their masks. */
#define FPUS_CONDITIONS (FPUS_C0 | FPUS_C1 | FPUS_C2 | FPUS_C3)
#define FPUS_KEPT       (FPUS_EXCEPTIONS | FPUS_SF | FPUS_CONDITIONS)

/* The bytes of an 80-bit number in memory. */
#define EXTENDED_SIZE 10

/* What an invalid operation gives. */
static const floatx80 INDEFINITE = {.low = 3ULL << 62, .high = 0xffff};

static const floatx80 ONE = {.low = X87_INTEGER_BIT, .high = X87_BIAS};

/* ---- The state ---- */

static inline bool is_empty(const CPUX86State *env, int index)
{
    return env->fptags[(env->fpstt + index) & 7];
}

static inline void push(CPUX86State *env, floatx80 value)
{
    env->fpstt = (env->fpstt - 1) & 7;
    env->fptags[env->fpstt] = 0;
    ST0 = value;
}

static inline void pop(CPUX86State *env)
{
    env->fptags[env->fpstt] = 1;
    env->fpstt = (env->fpstt + 1) & 7;
}

static inline void set_register(CPUX86State *env, int index, floatx80 value)
{
    ST(index) = value;
    env->fptags[(env->fpstt + index) & 7] = 0;
}

static inline bool exception_waits(const CPUX86State *env)
{
    return env->fpus & ~env->fpuc & FPUS_EXCEPTIONS;
}

void cpu_set_ignne(CPUX86State *env)
{
    env->hflags2 |= HF2_IGNNE_MASK;
    /*
     * We get here in response to a write to port F0h.  The chipset should
     * deassert FP_IRQ and FERR# instead should stay signaled until FPSW_SE is
     * cleared, because FERR# and FP_IRQ are two separate pins on real
     * hardware.  However, we don't model FERR# as a qemu_irq, so we just
     * do directly what the chipset would do, i.e. deassert FP_IRQ.
     */
    // qemu_irq_lower(ferr_irq);
}

/* Once no exception waits, the processor deasserts FERR#; in response, the
   chipset deasserts IGNNE#. */
static void update_ignne(CPUX86State *env)
{
    if (!exception_waits(env)) {
        env->hflags2 &= ~HF2_IGNNE_MASK;
    }
}

void x87_set_control_word(CPUX86State *env, uint16_t control)
{
    env->fpuc = (control & FPUC_WRITABLE) | FPUC_ALWAYS;
    update_ignne(env);
}

uint16_t x87_status_word(const CPUX86State *env)
{
    const uint16_t status = env->fpus | (env->fpstt & 7) << 11;

    return exception_waits(env) ? status | FPUS_SE | FPUS_B : status;
}

void x87_set_status_word(CPUX86State *env, uint16_t status)
{
    env->fpus = status & FPUS_KEPT;
    env->fpstt = (status >> 11) & 7;
    update_ignne(env);
}

/* Two bits for each register: a number, zero, anything special, empty. */
uint16_t x87_tag_word(const CPUX86State *env)
{
    uint16_t tags = 0;
    int i;

    for (i = 7; i >= 0; i--) {
        const X87Kind kind = x87_kind(env->fpregs[i].d);
        const int tag = kind == X87_NORMAL ? 0 : kind == X87_ZERO ? 1 : 2;

        tags = tags << 2 | (env->fptags[i] ? 3 : tag);
    }

    return tags;
}

/* Only an empty register is told from the others: what is in them says the
   rest. */
void x87_set_tag_word(CPUX86State *env, uint16_t tags)
{
    int i;

    for (i = 0; i < 8; i++) {
        env->fptags[i] = ((tags >> (2 * i)) & 3) == 3;
    }
}

void x87_init(CPUX86State *env)
{
    x87_set_control_word(env, 0x37f);
    x87_set_status_word(env, 0);
    x87_set_tag_word(env, 0xffff);
    env->fpop = 0;
    env->fpcs = 0;
    env->fpds = 0;
    env->fpip = 0;
    env->fpdp = 0;
}

/* A processor that has given up the selectors of the two pointers has zeros
   there (CPUID.07H:EBX bit 13). */
void x87_set_pointer_selectors(CPUX86State *env, uint16_t code, uint16_t data)
{
    const bool gone = env->features[FEAT_7_0_EBX] &
                      CPUID_7_0_EBX_ZERO_FCS_FDS;

    env->fpcs = gone ? 0 : code;
    env->fpds = gone ? 0 : data;
}

floatx80 x87_load_extended(CPUX86State *env, target_ulong ptr, uintptr_t ra)
{
    const uint64_t significand = cpu_ldq_data_ra(env, ptr, ra);

    return make_floatx80(cpu_lduw_data_ra(env, ptr + 8, ra), significand);
}

void x87_store_extended(CPUX86State *env, floatx80 value, target_ulong ptr,
                        uintptr_t ra)
{
    cpu_stq_data_ra(env, ptr, value.low, ra);
    cpu_stw_data_ra(env, ptr + 8, value.high, ra);
}

/* ---- One instruction ---- */

static inline X87Operation begin(const CPUX86State *env)
{
    /* The value nobody uses is that of extended precision here. */
    static const uint8_t precisions[] = {
        X87_SINGLE_BITS,
        X87_EXTENDED_BITS,
        X87_DOUBLE_BITS,
        X87_EXTENDED_BITS,
    };

    return (X87Operation){
        .rounding = (env->fpuc >> 10) & 3,
        .bits = precisions[(env->fpuc >> 8) & 3],
        .unmasked = ~env->fpuc & FPUS_EXCEPTIONS,
    };
}

/* An Intel processor keeps the opcode of an instruction that leaves an
   exception without a mask. An AMD one keeps every opcode, and the translator
   sees to that. */
static inline void finish(CPUX86State *env, const X87Operation *operation)
{
    env->fpus = (env->fpus & ~FPUS_C1) | operation->raised |
                (operation->rounded_up ? FPUS_C1 : 0);

    if (unlikely(exception_waits(env))) {
        env->fpop = env->fpop_running;
    }
}

/* Whether the operands stay as they are, for an exception found in them. */
static inline bool is_withheld(const X87Operation *operation)
{
    return operation->raised & operation->unmasked &
           (FPUS_IE | FPUS_DE | FPUS_ZE);
}

/* An operand is in an empty register, or a load finds a full one. */
static void stack_fault(X87Operation *operation, bool overflow)
{
    operation->raised |= FPUS_IE | FPUS_SF;
    operation->rounded_up = overflow;
}

/* The end of an instruction with a result for a register. */
X87_STEP void put(CPUX86State *env, const X87Operation *operation, int index,
                  floatx80 result, bool pops)
{
    if (likely(!is_withheld(operation))) {
        set_register(env, index, result);

        if (pops) {
            pop(env);
        }
    }

    finish(env, operation);
}

/* ---- Operands and results ---- */

/* What a number is, is decided where it comes from: a denormal one in memory
   is a normal one in a register. */
typedef struct Operand {
    floatx80 value;
    X87Kind kind;
} Operand;

X87_STEP Operand operand(floatx80 value)
{
    return (Operand){
        .value = value,
        .kind = likely(x87_is_normal(value)) ? X87_NORMAL : x87_kind(value),
    };
}

static inline bool is_negative(floatx80 value)
{
    return value.high & X87_SIGN;
}

static inline floatx80 with_sign(bool negative, floatx80 value)
{
    value.high |= negative ? X87_SIGN : 0;

    return value;
}

static inline floatx80 zero(bool negative)
{
    return with_sign(negative, make_floatx80(0, 0));
}

static inline floatx80 infinity(bool negative)
{
    return with_sign(negative,
                     make_floatx80(X87_SPECIAL_EXPONENT, X87_INTEGER_BIT));
}

static floatx80 from_size(bool negative, uint64_t size)
{
    const int shift = x87_leading_zeros(size);

    if (!size) {
        return zero(negative);
    }

    return with_sign(negative,
                     make_floatx80(X87_BIAS + 63 - shift, size << shift));
}

static inline floatx80 from_integer(int64_t value)
{
    const bool negative = value < 0;

    return from_size(negative, negative ? 0 - (uint64_t)value : value);
}

/* A number of memory, whose fraction is where that of an 80-bit number is, and
   whose exponents have this bias. */
X87_STEP Operand extended(bool negative, int exponent, uint64_t fraction,
                          int bias)
{
    const int wide = exponent - bias + X87_BIAS;
    Operand number = {.kind = X87_NORMAL};
    int shift;

    if (likely(exponent && exponent <= 2 * bias)) {
        number.value = make_floatx80(wide, X87_INTEGER_BIT | fraction);
    } else if (exponent) {
        number = operand(make_floatx80(X87_SPECIAL_EXPONENT,
                                       X87_INTEGER_BIT | fraction));
    } else if (fraction) {
        shift = x87_leading_zeros(fraction);
        number.value = make_floatx80(wide + 1 - shift, fraction << shift);
        number.kind = X87_DENORMAL;
    } else {
        number.kind = X87_ZERO;
    }

    number.value = with_sign(negative, number.value);

    return number;
}

X87_STEP Operand from_single(uint32_t value)
{
    return extended(value >> 31, (value >> 23) & 0xff,
                    (uint64_t)(value & 0x7fffff) << 40, X87_SINGLE_BIAS);
}

X87_STEP Operand from_double(uint64_t value)
{
    return extended(value >> 63, (value >> 52) & 0x7ff,
                    (value & 0xfffffffffffffULL) << 11, X87_DOUBLE_BIAS);
}

static inline bool any_is(Operand a, Operand b, X87Kind kind)
{
    return a.kind == kind || b.kind == kind;
}

/* Neither a NaN nor an encoding without a value. */
static inline bool are_numbers(Operand a, Operand b)
{
    return a.kind < X87_QUIET_NAN && b.kind < X87_QUIET_NAN;
}

static inline bool signs_differ(Operand a, Operand b)
{
    return is_negative(a.value) != is_negative(b.value);
}

static floatx80 invalid(X87Operation *operation)
{
    operation->raised |= FPUS_IE;

    return INDEFINITE;
}

static floatx80 divided_by_zero(X87Operation *operation, bool negative)
{
    operation->raised |= FPUS_ZE;

    return infinity(negative);
}

/* A denormal operand is told once nothing worse was found. True when that ends
   the instruction. */
static bool stops_for_denormal(X87Operation *operation, Operand a, Operand b)
{
    if (any_is(a, b, X87_DENORMAL)) {
        operation->raised |= FPUS_DE;
    }

    return is_withheld(operation);
}

static floatx80 as_quiet(floatx80 value)
{
    value.low |= X87_QUIET_BIT;

    return value;
}

/* The result when the operand has no value. */
static floatx80 not_a_number(X87Operation *operation, Operand number)
{
    if (number.kind == X87_UNSUPPORTED) {
        return invalid(operation);
    }

    if (number.kind == X87_SIGNALING_NAN) {
        operation->raised |= FPUS_IE;
    }

    return as_quiet(number.value);
}

/* The same for two operands. Of two NaNs a quiet one goes first, then the one
   with the larger significand, and then the positive one. */
static floatx80 neither_a_number(X87Operation *operation, Operand a, Operand b)
{
    if (any_is(a, b, X87_UNSUPPORTED)) {
        return invalid(operation);
    }

    if (any_is(a, b, X87_SIGNALING_NAN)) {
        operation->raised |= FPUS_IE;
    }

    if (a.kind < X87_QUIET_NAN) {
        return as_quiet(b.value);
    }

    if (b.kind < X87_QUIET_NAN) {
        return as_quiet(a.value);
    }

    if (a.kind != b.kind) {
        return a.kind == X87_QUIET_NAN ? a.value : b.value;
    }

    if (a.value.low != b.value.low) {
        return as_quiet(a.value.low > b.value.low ? a.value : b.value);
    }

    return as_quiet(is_negative(a.value) ? b.value : a.value);
}

/* ---- Control ---- */

void helper_fwait(CPUX86State *env)
{
    if (!exception_waits(env)) {
        return;
    }

    if (env->cr[0] & CR0_NE_MASK) {
        raise_exception_ra(env, EXCP10_COPR, GETPC());
    }

    /* FERR goes out, and without IGNNE the processor stands still until an
       interrupt comes, which an SVM host can ask for (AMD64 APM 2, 15.14.2). */
    if (!(env->hflags2 & HF2_IGNNE_MASK)) {
        cpu_svm_check_intercept_param(env, SVM_EXIT_FERR_FREEZE, 0, GETPC());
    }
}

void helper_fninit(CPUX86State *env)
{
    x87_init(env);
}

void helper_fnclex(CPUX86State *env)
{
    env->fpus &= FPUS_CONDITIONS;
    update_ignne(env);
}

uint32_t helper_fnstsw(CPUX86State *env)
{
    return x87_status_word(env);
}

void helper_fldcw(CPUX86State *env, uint32_t control)
{
    x87_set_control_word(env, control);
}

/* ---- The environment ---- */

/* What FNSTENV stores, and FNSAVE before the registers: seven fields of two or
   of four bytes. */
static inline int environment_size(uint32_t wide)
{
    return wide ? 28 : 14;
}

static void store_field(CPUX86State *env, target_ulong ptr, uint32_t wide,
                        int index, uint32_t value, uintptr_t ra)
{
    if (wide) {
        cpu_stl_data_ra(env, ptr + 4 * index, value, ra);
    } else {
        cpu_stw_data_ra(env, ptr + 2 * index, value, ra);
    }
}

static uint32_t load_field(CPUX86State *env, target_ulong ptr, uint32_t wide,
                           int index, uintptr_t ra)
{
    return wide ? cpu_ldl_data_ra(env, ptr + 4 * index, ra)
                : cpu_lduw_data_ra(env, ptr + 2 * index, ra);
}

/* In real and virtual-8086 mode the pointers are linear addresses, and what is
   above their first 16 bits begins at bit 12 of the field behind it. */
static bool has_linear_pointers(const CPUX86State *env)
{
    return !(env->cr[0] & CR0_PE_MASK) || (env->eflags & VM_MASK);
}

static void store_environment(CPUX86State *env, target_ulong ptr, uint32_t wide,
                              uintptr_t ra)
{
    /* The halves nobody uses are all ones. */
    const uint32_t unused = 0xffff0000;
    uint32_t fields[7] = {
        unused | env->fpuc,
        unused | x87_status_word(env),
        unused | x87_tag_word(env),
        env->fpip,
        (uint32_t)env->fpop << 16 | env->fpcs,
        env->fpdp,
        unused | env->fpds,
    };
    int i;

    if (has_linear_pointers(env)) {
        const uint32_t instruction = env->fpip + (env->fpcs << 4);
        const uint32_t data = env->fpdp + (env->fpds << 4);

        fields[3] = unused | instruction;
        fields[4] = (instruction & unused) >> 4 | env->fpop;
        fields[5] = unused | data;
        fields[6] = (data & unused) >> 4;
    }

    for (i = 0; i < ARRAY_SIZE(fields); i++) {
        store_field(env, ptr, wide, i, fields[i], ra);
    }
}

static void load_environment(CPUX86State *env, target_ulong ptr, uint32_t wide,
                             uintptr_t ra)
{
    uint32_t fields[7];
    int i;

    for (i = 0; i < ARRAY_SIZE(fields); i++) {
        fields[i] = load_field(env, ptr, wide, i, ra);
    }

    x87_set_control_word(env, fields[0]);
    x87_set_status_word(env, fields[1]);
    x87_set_tag_word(env, fields[2]);

    if (has_linear_pointers(env)) {
        env->fpip = (fields[3] & 0xffff) | (fields[4] << 4 & 0xffff0000);
        env->fpdp = (fields[5] & 0xffff) | (fields[6] << 4 & 0xffff0000);
        env->fpop = fields[4] & X87_OPCODE_MASK;
        x87_set_pointer_selectors(env, 0, 0);

        return;
    }

    env->fpip = fields[3];
    env->fpdp = fields[5];
    x87_set_pointer_selectors(env, fields[4], fields[6]);

    /* The narrow one has no room for the opcode. */
    env->fpop = wide ? (fields[4] >> 16) & X87_OPCODE_MASK : 0;
}

void helper_fnstenv(CPUX86State *env, target_ulong ptr, uint32_t wide)
{
    x86_check_alignment(env, ptr, wide ? 4 : 2, GETPC());
    x86_probe_store(env, ptr, environment_size(wide), GETPC());
    store_environment(env, ptr, wide, GETPC());

    /* A handler that saves the environment is not disturbed by what it finds
       there. */
    x87_set_control_word(env, env->fpuc | FPUS_EXCEPTIONS);
}

void helper_fldenv(CPUX86State *env, target_ulong ptr, uint32_t wide)
{
    x86_check_alignment(env, ptr, wide ? 4 : 2, GETPC());
    x86_probe_load(env, ptr, environment_size(wide), GETPC());
    load_environment(env, ptr, wide, GETPC());
}

void helper_fnsave(CPUX86State *env, target_ulong ptr, uint32_t wide)
{
    const target_ulong registers = ptr + environment_size(wide);
    int i;

    x86_check_alignment(env, ptr, wide ? 4 : 2, GETPC());
    x86_probe_store(env, ptr, environment_size(wide) + 8 * EXTENDED_SIZE,
                    GETPC());
    store_environment(env, ptr, wide, GETPC());

    for (i = 0; i < 8; i++) {
        x87_store_extended(env, ST(i), registers + i * EXTENDED_SIZE, GETPC());
    }

    x87_init(env);
}

void helper_frstor(CPUX86State *env, target_ulong ptr, uint32_t wide)
{
    const target_ulong registers = ptr + environment_size(wide);
    int i;

    x86_check_alignment(env, ptr, wide ? 4 : 2, GETPC());
    x86_probe_load(env, ptr, environment_size(wide) + 8 * EXTENDED_SIZE,
                   GETPC());
    load_environment(env, ptr, wide, GETPC());

    for (i = 0; i < 8; i++) {
        ST(i) = x87_load_extended(env, registers + i * EXTENDED_SIZE, GETPC());
    }
}

/* ---- Loads ---- */

/* A denormal is loaded even when that is an exception without a mask. */
X87_STEP void load(CPUX86State *env, Operand number)
{
    X87Operation operation = begin(env);
    floatx80 value = number.value;

    if (unlikely(!is_empty(env, -1))) {
        stack_fault(&operation, true);
        value = INDEFINITE;
    } else if (unlikely(number.kind == X87_DENORMAL)) {
        operation.raised |= FPUS_DE;
    } else if (unlikely(number.kind >= X87_QUIET_NAN)) {
        value = not_a_number(&operation, number);
    }

    if (likely(!(operation.raised & operation.unmasked & FPUS_IE))) {
        push(env, value);
    }

    finish(env, &operation);
}

/* A number that is loaded as it is, whatever it is. */
static void load_exact(CPUX86State *env, floatx80 value)
{
    load(env, (Operand){.value = value, .kind = X87_NORMAL});
}

void helper_fld_m32(CPUX86State *env, uint32_t value)
{
    load(env, from_single(value));
}

void helper_fld_m64(CPUX86State *env, uint64_t value)
{
    load(env, from_double(value));
}

void helper_fld_m80(CPUX86State *env, target_ulong ptr)
{
    x86_check_alignment(env, ptr, 8, GETPC());
    load_exact(env, x87_load_extended(env, ptr, GETPC()));
}

void helper_fild(CPUX86State *env, int64_t value)
{
    load_exact(env, from_integer(value));
}

/* Eighteen decimal digits, two in a byte, and a sign behind them. A digit above
   nine counts for what it is. */
void helper_fbld(CPUX86State *env, target_ulong ptr)
{
    uint64_t digits, size;
    uint16_t head;
    int i;

    x86_check_alignment(env, ptr, 8, GETPC());
    digits = cpu_ldq_data_ra(env, ptr, GETPC());
    head = cpu_lduw_data_ra(env, ptr + 8, GETPC());

    size = ((head >> 4) & 15) * 10 + (head & 15);

    for (i = 60; i >= 0; i -= 4) {
        size = size * 10 + ((digits >> i) & 15);
    }

    load_exact(env, from_size(head & X87_SIGN, size));
}

void helper_fld_sti(CPUX86State *env, uint32_t index)
{
    X87Operation operation = begin(env);
    const bool nothing_there = is_empty(env, index);
    floatx80 value = ST(index);

    if (nothing_there || !is_empty(env, -1)) {
        stack_fault(&operation, !nothing_there);
        value = INDEFINITE;
    }

    if (!is_withheld(&operation)) {
        push(env, value);
    }

    finish(env, &operation);
}

/* FLD1, FLDL2T, FLDL2E, FLDPI, FLDLG2, FLDLN2 and FLDZ, as they are numbered.
   The rounding decides about the last bit, and nothing tells of it. */
void helper_fld_constant(CPUX86State *env, uint32_t which)
{
    static const X87Number constants[] = {
        {0x8000000000000000, 0, X87_BIAS},
        {0xd49a784bcd1b8afe, 0x492bf6ff4dafdb4d, X87_BIAS + 1},
        {0xb8aa3b295c17f0bb, 0xbe87fed0691d3e89, X87_BIAS},
        {0xc90fdaa22168c234, 0xc4c6628b80dc1cd1, X87_BIAS + 1},
        {0x9a209a84fbcff798, 0x8f8959ac0b7c9178, X87_BIAS - 2},
        {0xb17217f7d1cf79ab, 0xc9e3b39803f2f6af, X87_BIAS - 1},
        {0},
    };
    X87Operation operation = begin(env);

    load_exact(env, x87_round(&operation, constants[which], X87_EXTENDED_BITS));
}

/* ---- Stores ---- */

/* Whether an exception without a mask keeps the number out of memory. */
static inline bool keeps_memory(const X87Operation *operation)
{
    return operation->raised & operation->unmasked &
           (FPUS_IE | FPUS_OE | FPUS_UE);
}

/* The memory is written, or stays: now the rest of the instruction. */
static inline void end_store(CPUX86State *env, const X87Operation *operation,
                             bool pops)
{
    if (pops && !keeps_memory(operation)) {
        pop(env);
    }

    finish(env, operation);
}

/* What a store finds: with the kind of a number that needs no rounding when it
   is none, or when the register is empty. */
X87_STEP Operand stored_operand(const CPUX86State *env, X87Operation *operation)
{
    Operand number = operand(ST0);

    if (unlikely(is_empty(env, 0))) {
        stack_fault(operation, false);
        number = (Operand){.value = INDEFINITE, .kind = X87_QUIET_NAN};
    } else if (unlikely(number.kind >= X87_QUIET_NAN)) {
        number.value = not_a_number(operation, number);
    }

    return number;
}

static inline bool needs_rounding(Operand number)
{
    return number.kind == X87_NORMAL || number.kind == X87_DENORMAL;
}

void helper_fst_m32(CPUX86State *env, target_ulong ptr, uint32_t pops)
{
    X87Operation operation = begin(env);
    const Operand number = stored_operand(env, &operation);
    const floatx80 value = number.value;
    uint32_t single;

    if (likely(needs_rounding(number))) {
        single = x87_round_to_single(&operation, x87_take_apart(value));
    } else {
        single = (uint32_t)(value.high & X87_SIGN) << 16 |
                 (value.high & 0xff) << 23 |
                 ((value.low >> 40) & 0x7fffff);
    }

    if (likely(!keeps_memory(&operation))) {
        x86_check_alignment(env, ptr, 4, GETPC());
        cpu_stl_data_ra(env, ptr, single, GETPC());
    }

    end_store(env, &operation, pops);
}

void helper_fst_m64(CPUX86State *env, target_ulong ptr, uint32_t pops)
{
    X87Operation operation = begin(env);
    const Operand number = stored_operand(env, &operation);
    const floatx80 value = number.value;
    uint64_t wide;

    if (likely(needs_rounding(number))) {
        wide = x87_round_to_double(&operation, x87_take_apart(value));
    } else {
        wide = (uint64_t)(value.high & X87_SIGN) << 48 |
               (uint64_t)(value.high & 0x7ff) << 52 |
               ((value.low >> 11) & 0xfffffffffffffULL);
    }

    if (likely(!keeps_memory(&operation))) {
        x86_check_alignment(env, ptr, 8, GETPC());
        cpu_stq_data_ra(env, ptr, wide, GETPC());
    }

    end_store(env, &operation, pops);
}

static void store_ten_bytes(CPUX86State *env, const X87Operation *operation,
                            target_ulong ptr, floatx80 value, uintptr_t ra)
{
    if (!keeps_memory(operation)) {
        x86_check_alignment(env, ptr, 8, ra);
        x86_probe_store(env, ptr, EXTENDED_SIZE, ra);
        x87_store_extended(env, value, ptr, ra);
    }

    end_store(env, operation, true);
}

/* An 80-bit number is stored as it is, whatever it is. */
void helper_fstp_m80(CPUX86State *env, target_ulong ptr)
{
    X87Operation operation = begin(env);
    floatx80 value = ST0;

    if (is_empty(env, 0)) {
        stack_fault(&operation, false);
        value = INDEFINITE;
    }

    store_ten_bytes(env, &operation, ptr, value, GETPC());
}

/* The size of the register as an integer; false when it is above the limit. */
static bool take_integer(const CPUX86State *env, X87Operation *operation,
                         uint64_t limit, uint64_t *size)
{
    const Operand number = operand(ST0);

    *size = 0;

    if (is_empty(env, 0)) {
        stack_fault(operation, false);
        return false;
    }

    if (number.kind == X87_ZERO) {
        return true;
    }

    if (number.kind < X87_INFINITY &&
        x87_round_to_integer(operation, x87_take_apart(number.value), size) &&
        *size <= limit) {
        return true;
    }

    operation->raised = FPUS_IE;
    operation->rounded_up = false;

    return false;
}

static void store_integer(CPUX86State *env, X87Operation *operation,
                          target_ulong ptr, uint32_t bytes, bool pops,
                          uintptr_t ra)
{
    const uint64_t smallest = 1ULL << (8 * bytes - 1);
    bool negative = is_negative(ST0);
    uint64_t number;

    if (!take_integer(env, operation, smallest - !negative, &number)) {
        number = smallest;
        negative = true;
    }

    if (negative) {
        number = 0 - number;
    }

    if (!keeps_memory(operation)) {
        x86_check_alignment(env, ptr, bytes, ra);

        if (bytes == 2) {
            cpu_stw_data_ra(env, ptr, number, ra);
        } else if (bytes == 4) {
            cpu_stl_data_ra(env, ptr, number, ra);
        } else {
            cpu_stq_data_ra(env, ptr, number, ra);
        }
    }

    end_store(env, operation, pops);
}

void helper_fist(CPUX86State *env, target_ulong ptr, uint32_t bytes,
                 uint32_t pops)
{
    X87Operation operation = begin(env);

    store_integer(env, &operation, ptr, bytes, pops, GETPC());
}

void helper_fisttp(CPUX86State *env, target_ulong ptr, uint32_t bytes)
{
    X87Operation operation = begin(env);

    operation.rounding = X87_TOWARDS_ZERO;
    store_integer(env, &operation, ptr, bytes, true, GETPC());
}

void helper_fbstp(CPUX86State *env, target_ulong ptr)
{
    X87Operation operation = begin(env);
    floatx80 digits = INDEFINITE;
    uint64_t number;
    int i;

    if (take_integer(env, &operation, 999999999999999999ULL, &number)) {
        digits = zero(is_negative(ST0));

        for (i = 0; i < 64; i += 4) {
            digits.low |= number % 10 << i;
            number /= 10;
        }

        digits.high |= number / 10 << 4 | number % 10;
    }

    store_ten_bytes(env, &operation, ptr, digits, GETPC());
}

/* ---- Moves between registers ---- */

void helper_fst_sti(CPUX86State *env, uint32_t index, uint32_t pops)
{
    X87Operation operation = begin(env);
    floatx80 value = ST0;

    if (is_empty(env, 0)) {
        stack_fault(&operation, false);
        value = INDEFINITE;
    }

    put(env, &operation, index, value, pops);
}

/* D9 D8+i, which nobody documents: it has no stack fault. */
void helper_fstp1_sti(CPUX86State *env, uint32_t index)
{
    X87Operation operation = begin(env);

    if (!is_empty(env, 0)) {
        set_register(env, index, ST0);
    }

    pop(env);
    finish(env, &operation);
}

void helper_fxch(CPUX86State *env, uint32_t index)
{
    X87Operation operation = begin(env);
    floatx80 value = ST0;
    floatx80 other = ST(index);

    if (is_empty(env, 0)) {
        stack_fault(&operation, false);
        value = INDEFINITE;
    }

    if (is_empty(env, index)) {
        stack_fault(&operation, false);
        other = INDEFINITE;
    }

    if (!is_withheld(&operation)) {
        set_register(env, index, value);
        set_register(env, 0, other);
    }

    finish(env, &operation);
}

/* An instruction that only looks at registers leaves C1 alone, unless one of
   them is empty. */
static void finish_look(CPUX86State *env, const X87Operation *operation)
{
    const uint16_t before = env->fpus & FPUS_C1;

    finish(env, operation);

    if (!(operation->raised & FPUS_SF)) {
        env->fpus |= before;
    }
}

void helper_fcmov(CPUX86State *env, uint32_t index, uint32_t moves)
{
    X87Operation operation = begin(env);

    if (is_empty(env, 0) || is_empty(env, index)) {
        stack_fault(&operation, false);

        if (!is_withheld(&operation)) {
            set_register(env, 0, INDEFINITE);
        }
    } else if (moves) {
        ST0 = ST(index);
    }

    finish_look(env, &operation);
}

void helper_ffree(CPUX86State *env, uint32_t index, uint32_t pops)
{
    X87Operation operation = begin(env);

    env->fptags[(env->fpstt + index) & 7] = 1;

    if (pops) {
        pop(env);
    }

    finish(env, &operation);
}

/* FINCSTP and FDECSTP: the registers stay as they are. */
void helper_fmove_top(CPUX86State *env, uint32_t distance)
{
    X87Operation operation = begin(env);

    env->fpstt = (env->fpstt + distance) & 7;
    finish(env, &operation);
}

/* ---- The four operations ---- */

/* As the instructions number them. Of the reversed ones the second operand is
   what the first is taken from, or what is divided by it. */
typedef enum Arithmetic {
    ADD = 0,
    MULTIPLY = 1,
    SUBTRACT = 4,
    SUBTRACT_REVERSED = 5,
    DIVIDE = 6,
    DIVIDE_REVERSED = 7,
} Arithmetic;

X87_STEP floatx80 rounded_sum(X87Operation *operation, X87Number a, X87Number b)
{
    X87Number sum = x87_add(a, b);

    /* A number and its opposite give the positive zero, or the negative one
       when all is rounded down. */
    if (unlikely(!sum.high && a.negative != b.negative)) {
        sum.negative = operation->rounding == X87_DOWN;
    }

    return x87_round(operation, sum, operation->bits);
}

static floatx80 special_sum(X87Operation *operation, Operand a, Operand b)
{
    if (a.kind == X87_INFINITY && b.kind == X87_INFINITY &&
        signs_differ(a, b)) {
        return invalid(operation);
    }

    if (stops_for_denormal(operation, a, b)) {
        return INDEFINITE;
    }

    if (any_is(a, b, X87_INFINITY)) {
        return a.kind == X87_INFINITY ? a.value : b.value;
    }

    return rounded_sum(operation, x87_take_apart(a.value),
                       x87_take_apart(b.value));
}

X87_STEP floatx80 rounded_product(X87Operation *operation, X87Number a,
                                  X87Number b)
{
    return x87_round(operation, x87_multiply(a, b), operation->bits);
}

static floatx80 special_product(X87Operation *operation, Operand a, Operand b)
{
    if (any_is(a, b, X87_ZERO) && any_is(a, b, X87_INFINITY)) {
        return invalid(operation);
    }

    if (stops_for_denormal(operation, a, b)) {
        return INDEFINITE;
    }

    if (any_is(a, b, X87_INFINITY)) {
        return infinity(signs_differ(a, b));
    }

    if (any_is(a, b, X87_ZERO)) {
        return zero(signs_differ(a, b));
    }

    return rounded_product(operation, x87_take_apart(a.value),
                           x87_take_apart(b.value));
}

X87_STEP floatx80 rounded_quotient(X87Operation *operation, X87Number a,
                                   X87Number b)
{
    return x87_round(operation, x87_divide(a, b), operation->bits);
}

static floatx80 special_quotient(X87Operation *operation, Operand a, Operand b)
{
    if (a.kind == b.kind && (a.kind == X87_ZERO || a.kind == X87_INFINITY)) {
        return invalid(operation);
    }

    if (b.kind == X87_ZERO && a.kind != X87_INFINITY) {
        return divided_by_zero(operation, signs_differ(a, b));
    }

    if (stops_for_denormal(operation, a, b)) {
        return INDEFINITE;
    }

    if (a.kind == X87_INFINITY) {
        return infinity(signs_differ(a, b));
    }

    if (a.kind == X87_ZERO || b.kind == X87_INFINITY) {
        return zero(signs_differ(a, b));
    }

    return rounded_quotient(operation, x87_take_apart(a.value),
                            x87_take_apart(b.value));
}

static floatx80 calculate_special(X87Operation *operation, Arithmetic which,
                                  Operand a, Operand b)
{
    if (!are_numbers(a, b)) {
        return neither_a_number(operation, a, b);
    }

    switch (which) {
    case MULTIPLY:
        return special_product(operation, a, b);

    case DIVIDE:
        return special_quotient(operation, a, b);

    case SUBTRACT:
        b.value.high ^= X87_SIGN;
        /* fall through */

    default:
        return special_sum(operation, a, b);
    }
}

X87_STEP floatx80 calculate(X87Operation *operation, Arithmetic which,
                            Operand a, Operand b)
{
    X87Number first, second;

    if (which == SUBTRACT_REVERSED || which == DIVIDE_REVERSED) {
        const Operand other = a;

        a = b;
        b = other;
        which = which == DIVIDE_REVERSED ? DIVIDE : SUBTRACT;
    }

    if (unlikely(a.kind != X87_NORMAL || b.kind != X87_NORMAL)) {
        return calculate_special(operation, which, a, b);
    }

    first = x87_take_apart(a.value);
    second = x87_take_apart(b.value);

    switch (which) {
    case MULTIPLY:
        return rounded_product(operation, first, second);

    case DIVIDE:
        return rounded_quotient(operation, first, second);

    case SUBTRACT:
        second.negative = !second.negative;
        /* fall through */

    default:
        return rounded_sum(operation, first, second);
    }
}

/* The first operand is the top of the stack, wherever the result goes. */
void helper_farith_sti(CPUX86State *env, uint32_t which, uint32_t index,
                       uint32_t to_sti, uint32_t pops)
{
    X87Operation operation = begin(env);
    floatx80 result = INDEFINITE;

    if (unlikely(is_empty(env, 0) || is_empty(env, index))) {
        stack_fault(&operation, false);
    } else {
        result = calculate(&operation, which, operand(ST0), operand(ST(index)));
    }

    put(env, &operation, to_sti ? index : 0, result, pops);
}

X87_STEP void calculate_with_memory(CPUX86State *env, Arithmetic which,
                                    Operand number)
{
    X87Operation operation = begin(env);
    floatx80 result = INDEFINITE;

    if (unlikely(is_empty(env, 0))) {
        stack_fault(&operation, false);
    } else {
        result = calculate(&operation, which, operand(ST0), number);
    }

    put(env, &operation, 0, result, false);
}

void helper_farith_m32(CPUX86State *env, uint32_t which, uint32_t value)
{
    calculate_with_memory(env, which, from_single(value));
}

void helper_farith_m64(CPUX86State *env, uint32_t which, uint64_t value)
{
    calculate_with_memory(env, which, from_double(value));
}

void helper_farith_integer(CPUX86State *env, uint32_t which, int32_t value)
{
    calculate_with_memory(env, which, operand(from_integer(value)));
}

/* ---- Comparisons ---- */

/* C3, C2 and C0 say that a is above b with nothing, below it with C0, and equal
   to it with C3. */
static uint16_t compare_numbers(floatx80 a, floatx80 b)
{
    const int exponent_a = MAX(a.high & X87_SPECIAL_EXPONENT, 1);
    const int exponent_b = MAX(b.high & X87_SPECIAL_EXPONENT, 1);
    bool larger;

    if (!a.low && !b.low) {
        return FPUS_C3;
    }

    if (is_negative(a) != is_negative(b)) {
        return is_negative(a) ? FPUS_C0 : 0;
    }

    if (exponent_a == exponent_b && a.low == b.low) {
        return FPUS_C3;
    }

    larger = exponent_a == exponent_b ? a.low > b.low : exponent_a > exponent_b;

    return larger == is_negative(a) ? FPUS_C0 : 0;
}

/* What cannot be compared has all three of them. Only a quiet comparison takes
   a quiet NaN without an exception. */
static uint16_t compare(X87Operation *operation, Operand a, Operand b,
                        bool quiet)
{
    if (!are_numbers(a, b)) {
        if (!quiet || a.kind > X87_QUIET_NAN || b.kind > X87_QUIET_NAN) {
            operation->raised |= FPUS_IE;
        }

        return FPUS_C0 | FPUS_C2 | FPUS_C3;
    }

    if (any_is(a, b, X87_DENORMAL)) {
        operation->raised |= FPUS_DE;
    }

    return compare_numbers(a.value, b.value);
}

/* An exception without a mask only keeps the operands on the stack. */
static void end_comparison(CPUX86State *env, const X87Operation *operation,
                           uint32_t pops)
{
    if (is_withheld(operation)) {
        return;
    }

    for (; pops; pops--) {
        pop(env);
    }
}

static void compare_with(CPUX86State *env, Operand number, bool empty,
                         uint32_t quiet, uint32_t pops)
{
    X87Operation operation = begin(env);
    uint16_t conditions = FPUS_C0 | FPUS_C2 | FPUS_C3;

    if (unlikely(empty || is_empty(env, 0))) {
        stack_fault(&operation, false);
    } else {
        conditions = compare(&operation, operand(ST0), number, quiet);
    }

    end_comparison(env, &operation, pops);
    env->fpus = (env->fpus & ~FPUS_CONDITIONS) | conditions;
    finish(env, &operation);
}

void helper_fcom_sti(CPUX86State *env, uint32_t index, uint32_t quiet,
                     uint32_t pops)
{
    compare_with(env, operand(ST(index)), is_empty(env, index), quiet, pops);
}

void helper_fcom_m32(CPUX86State *env, uint32_t value, uint32_t pops)
{
    compare_with(env, from_single(value), false, false, pops);
}

void helper_fcom_m64(CPUX86State *env, uint64_t value, uint32_t pops)
{
    compare_with(env, from_double(value), false, false, pops);
}

void helper_ficom(CPUX86State *env, int32_t value, uint32_t pops)
{
    compare_with(env, operand(from_integer(value)), false, false, pops);
}

void helper_ftst(CPUX86State *env)
{
    compare_with(env, operand(zero(false)), false, false, 0);
}

/* The same with the flags of the processor, all six of which are written. */
uint32_t helper_fcomi(CPUX86State *env, uint32_t index, uint32_t quiet,
                      uint32_t pops)
{
    X87Operation operation = begin(env);
    uint16_t conditions = FPUS_C0 | FPUS_C2 | FPUS_C3;

    if (unlikely(is_empty(env, 0) || is_empty(env, index))) {
        stack_fault(&operation, false);
    } else {
        conditions = compare(&operation, operand(ST0), operand(ST(index)),
                             quiet);
    }

    end_comparison(env, &operation, pops);
    finish_look(env, &operation);

    return ((conditions & FPUS_C0) ? CC_C : 0) |
           ((conditions & FPUS_C2) ? CC_P : 0) |
           ((conditions & FPUS_C3) ? CC_Z : 0);
}

void helper_fxam(CPUX86State *env)
{
    static const uint16_t conditions[] = {
        [X87_ZERO] = FPUS_C3,
        [X87_NORMAL] = FPUS_C2,
        [X87_DENORMAL] = FPUS_C3 | FPUS_C2,
        [X87_INFINITY] = FPUS_C2 | FPUS_C0,
        [X87_QUIET_NAN] = FPUS_C0,
        [X87_SIGNALING_NAN] = FPUS_C0,
        [X87_UNSUPPORTED] = 0,
    };
    const uint16_t found = is_empty(env, 0) ? FPUS_C3 | FPUS_C0
                                            : conditions[x87_kind(ST0)];
    X87Operation operation = begin(env);

    operation.rounded_up = is_negative(ST0);
    env->fpus = (env->fpus & ~FPUS_CONDITIONS) | found;
    finish(env, &operation);
}

/* ---- Instructions with one operand ---- */

typedef floatx80 Unary(X87Operation *operation, Operand number);

/* The result takes the place of the operand. */
static void replace_top(CPUX86State *env, Unary *function)
{
    X87Operation operation = begin(env);
    floatx80 result = INDEFINITE;

    if (is_empty(env, 0)) {
        stack_fault(&operation, false);
    } else {
        result = function(&operation, operand(ST0));
    }

    put(env, &operation, 0, result, false);
}

static floatx80 opposite(X87Operation *operation, Operand number)
{
    number.value.high ^= X87_SIGN;

    return number.value;
}

static floatx80 absolute(X87Operation *operation, Operand number)
{
    number.value.high &= ~X87_SIGN;

    return number.value;
}

static floatx80 square_root(X87Operation *operation, Operand number)
{
    if (number.kind >= X87_QUIET_NAN) {
        return not_a_number(operation, number);
    }

    if (number.kind == X87_ZERO) {
        return number.value;
    }

    if (is_negative(number.value)) {
        return invalid(operation);
    }

    if (number.kind == X87_INFINITY ||
        stops_for_denormal(operation, number, number)) {
        return number.value;
    }

    return x87_round(operation, x87_square_root(x87_take_apart(number.value)),
                     operation->bits);
}

static floatx80 nearest_integer(X87Operation *operation, Operand number)
{
    X87Number parts;
    uint64_t size;

    if (number.kind >= X87_QUIET_NAN) {
        return not_a_number(operation, number);
    }

    if (number.kind == X87_ZERO || number.kind == X87_INFINITY ||
        stops_for_denormal(operation, number, number)) {
        return number.value;
    }

    parts = x87_take_apart(number.value);

    /* From here on there is nothing behind the point. */
    if (parts.exponent >= X87_BIAS + 63) {
        return number.value;
    }

    x87_round_to_integer(operation, parts, &size);

    return from_size(parts.negative, size);
}

void helper_fchs(CPUX86State *env)
{
    replace_top(env, opposite);
}

void helper_fabs(CPUX86State *env)
{
    replace_top(env, absolute);
}

void helper_fsqrt(CPUX86State *env)
{
    replace_top(env, square_root);
}

void helper_frndint(CPUX86State *env)
{
    replace_top(env, nearest_integer);
}

/* ---- Instructions with one operand and two results ---- */

/* The first result takes the place of the operand, the second is pushed. */
typedef struct Pair {
    floatx80 first;
    floatx80 second;
} Pair;

/* An empty operand goes before a stack without room. */
static bool finds_fault(const CPUX86State *env, X87Operation *operation)
{
    const bool empty = is_empty(env, 0);

    if (!empty && is_empty(env, -1)) {
        return false;
    }

    stack_fault(operation, !empty);

    return true;
}

static void put_pair(CPUX86State *env, const X87Operation *operation,
                     Pair results)
{
    if (!is_withheld(operation)) {
        set_register(env, 0, results.first);
        push(env, results.second);
    }

    finish(env, operation);
}

static Pair twice(floatx80 value)
{
    return (Pair){.first = value, .second = value};
}

/* The exponent and the significand of a number. */
static Pair taken_apart(X87Operation *operation, Operand number)
{
    const bool negative = is_negative(number.value);
    X87Number parts;

    if (number.kind >= X87_QUIET_NAN) {
        return twice(not_a_number(operation, number));
    }

    if (number.kind == X87_ZERO) {
        return (Pair){divided_by_zero(operation, true), number.value};
    }

    if (number.kind == X87_INFINITY) {
        return (Pair){infinity(false), number.value};
    }

    stops_for_denormal(operation, number, number);
    parts = x87_take_apart(number.value);

    return (Pair){
        .first = from_integer(parts.exponent - X87_BIAS),
        .second = with_sign(negative, make_floatx80(X87_BIAS, parts.high)),
    };
}

void helper_fxtract(CPUX86State *env)
{
    X87Operation operation = begin(env);
    Pair results = twice(INDEFINITE);

    if (!finds_fault(env, &operation)) {
        results = taken_apart(&operation, operand(ST0));
    }

    put_pair(env, &operation, results);
}

/* ---- Angles ---- */

typedef X87Number Function(X87Number number);

/* The value of a function, which is never exact. */
static floatx80 rounded_value(X87Operation *operation, X87Number number)
{
    const floatx80 value = x87_round(operation, number, X87_EXTENDED_BITS);
    const bool is_denormal = !(value.high & X87_SPECIAL_EXPONENT);

    operation->raised |= is_denormal ? FPUS_PE | FPUS_UE : FPUS_PE;

    return value;
}

/* The function of an angle, and what it is of zero. */
static floatx80 value_at(X87Operation *operation, Operand angle,
                         Function *function, floatx80 at_zero)
{
    if (angle.kind >= X87_QUIET_NAN) {
        return not_a_number(operation, angle);
    }

    if (angle.kind == X87_INFINITY) {
        return invalid(operation);
    }

    if (angle.kind == X87_ZERO) {
        return at_zero;
    }

    if (stops_for_denormal(operation, angle, angle)) {
        return INDEFINITE;
    }

    return rounded_value(operation, function(x87_take_apart(angle.value)));
}

/* C2 says that the angle is 2^63 or more. Such a one stays as it is, for the
   program to reduce it. */
static bool is_too_large(CPUX86State *env)
{
    const Operand angle = operand(ST0);
    const X87Operation nothing = {0};
    const bool too_large = !is_empty(env, 0) && angle.kind == X87_NORMAL &&
                           (angle.value.high & X87_SPECIAL_EXPONENT) >=
                               X87_BIAS + 63;

    env->fpus &= ~FPUS_C2;

    if (too_large) {
        env->fpus |= FPUS_C2;
        finish(env, &nothing);
    }

    return too_large;
}

static floatx80 sine(X87Operation *operation, Operand angle)
{
    return value_at(operation, angle, x87_sine, angle.value);
}

static floatx80 cosine(X87Operation *operation, Operand angle)
{
    return value_at(operation, angle, x87_cosine, ONE);
}

void helper_fsin(CPUX86State *env)
{
    if (!is_too_large(env)) {
        replace_top(env, sine);
    }
}

void helper_fcos(CPUX86State *env)
{
    if (!is_too_large(env)) {
        replace_top(env, cosine);
    }
}

void helper_fsincos(CPUX86State *env)
{
    X87Operation operation = begin(env);
    Pair results = twice(INDEFINITE);

    if (is_too_large(env)) {
        return;
    }

    /* The sine comes last, for C1 to tell how it was rounded. */
    if (!finds_fault(env, &operation)) {
        results.second = cosine(&operation, operand(ST0));
        results.first = sine(&operation, operand(ST0));
    }

    put_pair(env, &operation, results);
}

/* The tangent, and the one to divide it by. */
void helper_fptan(CPUX86State *env)
{
    X87Operation operation = begin(env);
    Pair results = twice(INDEFINITE);
    Operand angle;

    if (is_too_large(env)) {
        return;
    }

    if (!finds_fault(env, &operation)) {
        angle = operand(ST0);
        results = twice(value_at(&operation, angle, x87_tangent, angle.value));

        if (angle.kind < X87_INFINITY) {
            results.second = ONE;
        }
    }

    put_pair(env, &operation, results);
}

/* ---- Instructions with two operands ---- */

typedef floatx80 Binary(X87Operation *operation, Operand top, Operand next);

/* The result takes the place of the top, or of the number below it when the top
   is popped. */
static void combine(CPUX86State *env, Binary *function, bool pops)
{
    X87Operation operation = begin(env);
    floatx80 result = INDEFINITE;

    if (is_empty(env, 0) || is_empty(env, 1)) {
        stack_fault(&operation, false);
    } else {
        result = function(&operation, operand(ST0), operand(ST1));
    }

    put(env, &operation, pops ? 1 : 0, result, pops);
}

/* The number times two to the power of the other, which is cut to an
   integer. */
static floatx80 scaled(X87Operation *operation, Operand number, Operand power)
{
    /* This much moves every number out of the range, and an exponent that is
       adjusted for a handler, too. */
    const uint64_t far_away = 0x10000;
    const bool negative = is_negative(number.value);
    const bool down = is_negative(power.value);
    X87Operation cut = {.rounding = X87_TOWARDS_ZERO};
    X87Number parts;
    uint64_t distance;

    if (!are_numbers(number, power)) {
        return neither_a_number(operation, number, power);
    }

    if (power.kind == X87_INFINITY &&
        number.kind == (down ? X87_INFINITY : X87_ZERO)) {
        return invalid(operation);
    }

    if (stops_for_denormal(operation, number, power) ||
        number.kind == X87_ZERO || number.kind == X87_INFINITY) {
        return number.value;
    }

    if (power.kind == X87_INFINITY) {
        return down ? zero(negative) : infinity(negative);
    }

    if (!x87_round_to_integer(&cut, x87_take_apart(power.value), &distance) ||
        distance > far_away) {
        distance = far_away;
    }

    parts = x87_take_apart(number.value);
    parts.exponent += down ? -(int32_t)distance : (int32_t)distance;

    return x87_round(operation, parts, X87_EXTENDED_BITS);
}

void helper_fscale(CPUX86State *env)
{
    combine(env, scaled, false);
}

/* The bits of the quotient are in C0, C3 and C1; C2 says that the program has
   to go on with what is left. */
static uint16_t quotient_conditions(X87Remainder remainder)
{
    if (remainder.partial) {
        return FPUS_C2;
    }

    return ((remainder.quotient & 4) ? FPUS_C0 : 0) |
           ((remainder.quotient & 2) ? FPUS_C3 : 0) |
           ((remainder.quotient & 1) ? FPUS_C1 : 0);
}

static floatx80 remainder_of(X87Operation *operation, Operand a, Operand b,
                             bool to_nearest, uint16_t *conditions)
{
    X87Remainder remainder;

    if (!are_numbers(a, b)) {
        return neither_a_number(operation, a, b);
    }

    if (a.kind == X87_INFINITY || b.kind == X87_ZERO) {
        return invalid(operation);
    }

    if (stops_for_denormal(operation, a, b)) {
        return INDEFINITE;
    }

    if (a.kind == X87_ZERO || b.kind == X87_INFINITY) {
        remainder = (X87Remainder){.number = x87_take_apart(a.value)};
    } else {
        remainder = x87_remainder(x87_take_apart(a.value),
                                  x87_take_apart(b.value), to_nearest);
    }

    *conditions = quotient_conditions(remainder);

    return x87_round(operation, remainder.number, X87_EXTENDED_BITS);
}

/* FPREM cuts the quotient, FPREM1 rounds it to the nearest integer. Where there
   is no quotient, two of its three bits stay what they were. */
void helper_fprem(CPUX86State *env, uint32_t to_nearest)
{
    X87Operation operation = begin(env);
    floatx80 result = INDEFINITE;
    uint16_t conditions = env->fpus & (FPUS_C0 | FPUS_C3);

    if (is_empty(env, 0) || is_empty(env, 1)) {
        stack_fault(&operation, false);
    } else {
        result = remainder_of(&operation, operand(ST0), operand(ST1),
                              to_nearest, &conditions);
    }

    put(env, &operation, 0, result, false);
    env->fpus = (env->fpus & ~FPUS_CONDITIONS) | conditions;
}

/* 2^x - 1. The manual leaves open what comes out above one and below minus one:
   it is the operand itself. */
static floatx80 power_minus_one(X87Operation *operation, Operand number)
{
    const bool negative = is_negative(number.value);
    X87Number exponent;

    if (number.kind >= X87_QUIET_NAN) {
        return not_a_number(operation, number);
    }

    if (number.kind == X87_INFINITY) {
        return negative ? with_sign(true, ONE) : number.value;
    }

    if (number.kind == X87_ZERO ||
        stops_for_denormal(operation, number, number)) {
        return number.value;
    }

    exponent = x87_take_apart(number.value);

    if (exponent.exponent > X87_BIAS ||
        (exponent.exponent == X87_BIAS && exponent.high > X87_INTEGER_BIT)) {
        operation->raised |= FPUS_PE;
        return number.value;
    }

    return rounded_value(operation, x87_exponential(exponent));
}

void helper_f2xm1(CPUX86State *env)
{
    replace_top(env, power_minus_one);
}

/* The logarithm of the top, times the number below it. */
static floatx80 logarithm(X87Operation *operation, Operand number,
                          Operand factor)
{
    const bool negative = is_negative(factor.value);
    X87Number parts, product;
    bool below_one;

    if (!are_numbers(number, factor)) {
        return neither_a_number(operation, number, factor);
    }

    if (number.kind == X87_ZERO) {
        if (factor.kind == X87_ZERO) {
            return invalid(operation);
        }

        return factor.kind == X87_INFINITY
                   ? infinity(!negative)
                   : divided_by_zero(operation, !negative);
    }

    if (is_negative(number.value) ||
        (number.kind == X87_INFINITY && factor.kind == X87_ZERO)) {
        return invalid(operation);
    }

    parts = x87_take_apart(number.value);
    below_one = parts.exponent < X87_BIAS;

    if (factor.kind == X87_INFINITY && parts.exponent == X87_BIAS &&
        parts.high == X87_INTEGER_BIT) {
        return invalid(operation);
    }

    if (stops_for_denormal(operation, number, factor)) {
        return INDEFINITE;
    }

    if (number.kind == X87_INFINITY || factor.kind == X87_INFINITY) {
        return infinity(negative != below_one);
    }

    if (factor.kind == X87_ZERO) {
        return zero(negative != below_one);
    }

    product = x87_logarithm(parts, x87_take_apart(factor.value));

    return product.high ? rounded_value(operation, product) : zero(negative);
}

void helper_fyl2x(CPUX86State *env)
{
    combine(env, logarithm, true);
}

/* The same of the top and one. The manual leaves open what comes out below what
   has a logarithm: it is the operand itself. */
static floatx80 logarithm_plus_one(X87Operation *operation, Operand number,
                                   Operand factor)
{
    const bool below_zero = is_negative(number.value);
    const bool negative = below_zero != is_negative(factor.value);
    X87Number parts;

    if (!are_numbers(number, factor)) {
        return neither_a_number(operation, number, factor);
    }

    if ((number.kind == X87_ZERO && factor.kind == X87_INFINITY) ||
        (number.kind == X87_INFINITY &&
         (below_zero || factor.kind == X87_ZERO))) {
        return invalid(operation);
    }

    if (stops_for_denormal(operation, number, factor)) {
        return INDEFINITE;
    }

    if (any_is(number, factor, X87_INFINITY)) {
        return infinity(negative);
    }

    if (any_is(number, factor, X87_ZERO)) {
        return zero(negative);
    }

    parts = x87_take_apart(number.value);

    if (below_zero && parts.exponent >= X87_BIAS) {
        operation->raised |= FPUS_PE;
        return number.value;
    }

    return rounded_value(operation,
                         x87_logarithm_plus_one(parts,
                                                x87_take_apart(factor.value)));
}

void helper_fyl2xp1(CPUX86State *env)
{
    combine(env, logarithm_plus_one, true);
}

/* The angle of the point whose coordinates are x, the top, and y. Where one of
   them is nothing or everything, it is a multiple of pi / 4. */
static floatx80 angle_of_point(X87Operation *operation, Operand x, Operand y)
{
    static const X87Number quarters[] = {
        {0},
        {0xc90fdaa22168c234, 0xc4c6628b80dc1cd1, X87_BIAS - 1},
        {0xc90fdaa22168c234, 0xc4c6628b80dc1cd1, X87_BIAS},
        {0x96cbe3f9990e91a7, 0x9394c9e8a0a5159d, X87_BIAS + 1},
        {0xc90fdaa22168c234, 0xc4c6628b80dc1cd1, X87_BIAS + 1},
    };
    const bool to_the_left = is_negative(x.value);
    X87Number angle;
    int quarter = -1;

    if (!are_numbers(x, y)) {
        return neither_a_number(operation, x, y);
    }

    if (stops_for_denormal(operation, x, y)) {
        return INDEFINITE;
    }

    if (x.kind == X87_INFINITY && y.kind == X87_INFINITY) {
        quarter = to_the_left ? 3 : 1;
    } else if (y.kind == X87_ZERO || x.kind == X87_INFINITY) {
        quarter = to_the_left ? 4 : 0;
    } else if (x.kind == X87_ZERO || y.kind == X87_INFINITY) {
        quarter = 2;
    }

    if (quarter == 0) {
        return zero(is_negative(y.value));
    }

    if (quarter > 0) {
        angle = quarters[quarter];
        angle.negative = is_negative(y.value);
    } else {
        angle = x87_arctangent(x87_take_apart(y.value),
                               x87_take_apart(x.value));
    }

    return rounded_value(operation, angle);
}

void helper_fpatan(CPUX86State *env)
{
    combine(env, angle_of_point, true);
}
