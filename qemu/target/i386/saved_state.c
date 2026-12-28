/*
 * Sogen: the whole of the emulated x86 processor as bytes, for a machine
 * that is written to a file and goes on in another process.
 *
 * A context (uc_context_save) has the registers of what runs. This has what
 * is the processor's as well: its virtualization, the interrupts and the
 * exceptions that wait, the interrupts that are held back, and the lazy
 * flags. What the host made for the processor is left out, and so is its
 * model, which has to be the same. The translations of the TLB are in it:
 * they decide when the page tables are walked, and marked.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "uc_priv.h"

/* To be raised when a field gets another meaning in the same place. */
#define SAVED_STATE_VERSION 6

struct piece {
    size_t offset;
    size_t size;
};

#define START_OF(field) offsetof(CPUX86State, field)
#define END_OF(field) (START_OF(field) + sizeof(((CPUX86State *)0)->field))
#define BETWEEN(start, end)                                                                                            \
    {                                                                                                                  \
        start, (end) - (start)                                                                                         \
    }

/* Everything but the breakpoints the debug registers have set, which are
   objects of the host and are set again; the host's return address of a
   helper; the features and the caches of the processor's model; and the
   engine. A new field is in a state unless it is put among those. */
static const struct piece pieces[] = {
    BETWEEN(0, START_OF(cpu_breakpoint)),
    BETWEEN(END_OF(cpu_breakpoint), START_OF(retaddr)),
    BETWEEN(END_OF(retaddr), START_OF(cpuid_level_func7)),
    BETWEEN(END_OF(cache_info_amd), START_OF(uc)),
    BETWEEN(END_OF(uc), sizeof(CPUX86State)),
};

struct saved_header {
    uint32_t version;
    uint32_t state_size;
    uint32_t vmx_size;
    uint32_t cpuid_version;
    uint32_t cpuid_vendor[3];
    uint32_t interrupt_request;
    FeatureWordArray features;
    /* What the processor is told and asked from outside. */
    uint32_t next_block_flags;
    int32_t interrupt_priority;
    uint8_t interrupt_wake;
    uint8_t deliver_exception;
    uint8_t run_syscall;
    uint8_t skip_syscall_trap;
    uint8_t halted;
    /* The debug registers that have a breakpoint or a watchpoint set. */
    uint8_t breakpoints;
    /* What the processor has run, which times a guest's loop of PAUSE. */
    uint64_t instructions;
    struct tlb_shape tlb;
    uint32_t translations;
};

static size_t saved_size(size_t translations)
{
    size_t size = sizeof(struct saved_header) + translations * sizeof(struct tlb_translation);
    size_t i;

    for (i = 0; i < ARRAY_SIZE(pieces); ++i) {
        size += pieces[i].size;
    }
    return size;
}

static void describe(struct uc_struct *uc, struct saved_header *header)
{
    CPUX86State *env = uc->cpu->env_ptr;

    memset(header, 0, sizeof(*header));
    header->version = SAVED_STATE_VERSION;
    header->state_size = sizeof(CPUX86State);
    header->vmx_size = sizeof(env->vmx);
    header->cpuid_version = env->cpuid_version;
    header->cpuid_vendor[0] = env->cpuid_vendor1;
    header->cpuid_vendor[1] = env->cpuid_vendor2;
    header->cpuid_vendor[2] = env->cpuid_vendor3;
    memcpy(header->features, env->features, sizeof(header->features));
}

static bool is_this_processor(struct uc_struct *uc, const struct saved_header *header)
{
    struct saved_header own;

    describe(uc, &own);
    return header->version == own.version && header->state_size == own.state_size && header->vmx_size == own.vmx_size &&
           header->cpuid_version == own.cpuid_version &&
           !memcmp(header->cpuid_vendor, own.cpuid_vendor, sizeof(own.cpuid_vendor)) &&
           !memcmp(header->features, own.features, sizeof(own.features));
}

/* A number of 80 bits has a hole behind it, with whatever the host left there:
 * the same processor is always the same bytes. */
static void clear_hole(floatx80 *number)
{
    uint8_t *bytes = (uint8_t *)number;
    size_t end = offsetof(floatx80, high) + sizeof(number->high);

    memset(bytes + end, 0, sizeof(*number) - end);
}

/* The flags are kept as what the last instruction that changed them has left
 * for them to be made of, and a run that begins makes them. Where one began
 * is not to be seen: the same flags are always the same bytes. */
static void keep_flags_as_bits(CPUX86State *env)
{
    CC_SRC = cpu_cc_compute_all(env, CC_OP);
    CC_SRC2 = 0;
    CC_DST = 0;
    CC_OP = CC_OP_EFLAGS;
}

size_t x86_save_state(struct uc_struct *uc, void *state)
{
    CPUState *cs = uc->cpu;
    CPUX86State *env = cs->env_ptr;
    uint8_t *target = state;
    struct saved_header header;
    size_t translations = tlb_save_translations(cs, NULL);
    size_t i;

    if (!state) {
        return saved_size(translations);
    }

    describe(uc, &header);
    header.interrupt_request = cs->interrupt_request;
    header.next_block_flags = cs->cflags_next_tb;
    header.halted = cs->halted != 0;
    header.interrupt_priority = uc->x86_interrupt_priority;
    header.interrupt_wake = uc->x86_interrupt_wake;
    header.deliver_exception = uc->x86_deliver_exception;
    header.run_syscall = uc->x86_run_syscall;
    header.skip_syscall_trap = uc->x86_skip_syscall_trap;
    header.breakpoints = x86_breakpoints(env);
    header.instructions = uc->emu_counted + uc_insns_begun(uc);
    tlb_save_shape(cs, &header.tlb);
    header.translations = translations;
    memcpy(target, &header, sizeof(header));
    target += sizeof(header);
    tlb_save_translations(cs, (struct tlb_translation *)target);
    target += translations * sizeof(struct tlb_translation);

    keep_flags_as_bits(env);
    for (i = 0; i < ARRAY_SIZE(env->fpregs); ++i) {
        clear_hole(&env->fpregs[i].d);
    }
    for (i = 0; i < ARRAY_SIZE(pieces); ++i) {
        memcpy(target, (const uint8_t *)env + pieces[i].offset, pieces[i].size);
        target += pieces[i].size;
    }
    return saved_size(translations);
}

bool x86_load_state(struct uc_struct *uc, const void *state, size_t size)
{
    CPUState *cs = uc->cpu;
    CPUX86State *env = cs->env_ptr;
    const uint8_t *source = state;
    const struct tlb_translation *translations;
    struct saved_header header;
    size_t i;

    if (size < sizeof(header)) {
        return false;
    }
    memcpy(&header, source, sizeof(header));
    source += sizeof(header);
    if (!is_this_processor(uc, &header) || size != saved_size(header.translations)) {
        return false;
    }
    translations = (const struct tlb_translation *)source;
    source += header.translations * sizeof(struct tlb_translation);

    x86_set_breakpoints(env, 0);
    for (i = 0; i < ARRAY_SIZE(pieces); ++i) {
        memcpy((uint8_t *)env + pieces[i].offset, source, pieces[i].size);
        source += pieces[i].size;
    }
    env->retaddr = 0;
    x86_apply_mxcsr(env);

    cs->interrupt_request = header.interrupt_request;
    cs->cflags_next_tb = header.next_block_flags;
    cs->halted = header.halted;
    uc->x86_interrupt_priority = header.interrupt_priority;
    uc->x86_interrupt_wake = header.interrupt_wake;
    cs->icount_decr_ptr->u16.high = header.interrupt_wake ? -1 : 0;
    uc->x86_deliver_exception = header.deliver_exception;
    uc->x86_run_syscall = header.run_syscall;
    uc->x86_skip_syscall_trap = header.skip_syscall_trap;
    /* The next run adds the count of the last one. */
    uc->emu_counted = header.instructions - uc->emu_counter;

    /* The memory is another one than the code and the translations are of. */
    tb_flush(cs);
    cpu_tb_jmp_cache_clear(cs);
    x86_set_breakpoints(env, header.breakpoints);
    return tlb_load(cs, &header.tlb, translations, header.translations);
}
