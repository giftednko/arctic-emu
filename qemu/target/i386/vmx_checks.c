/*
 * Sogen: what the emulated x86 processor has of Intel's VMX, and the checks a
 * virtual machine control structure has to pass before a guest is entered
 * (vmx_helper.c). The capability registers, the fields that can be read and
 * written, and the checks all go by the same few functions here, so that a
 * control the registers do not name is one no guest can be entered with.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "uc_priv.h"
#include "vmx_internal.h"

/* --- The capability registers --------------------------------------------- */

/*
 * Some controls are for what a processor may or may not have: the exits for
 * RDRAND and RDSEED, and for a processor with MPX the bounds configuration
 * register, loaded on the way into the guest and cleared on the way out.
 */
bool vmx_has_mpx(CPUX86State *env)
{
    return (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_MPX) != 0;
}

static uint32_t pin_allowed(CPUX86State *env)
{
    return PIN_ALLOWED | (vmx_flat(env) ? 0 : PIN_POSTED_INTERRUPTS);
}

static uint32_t proc2_allowed(CPUX86State *env)
{
    return PROC2_ALLOWED | (vmx_flat(env) ? 0 : (PROC2_PAGED | PROC2_INTERRUPTS)) |
           ((env->features[FEAT_1_ECX] & CPUID_EXT_RDRAND) ? PROC2_RDRAND : 0) |
           ((env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_RDSEED) ? PROC2_RDSEED : 0) |
           ((env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_INVPCID) ? PROC2_INVPCID : 0) |
           ((env->features[FEAT_XSAVE] & CPUID_XSAVE_XSAVES) ? PROC2_XSAVES : 0);
}

static uint32_t exit_allowed(CPUX86State *env)
{
    return EXIT_ALLOWED | (vmx_has_mpx(env) ? EXIT_CLEAR_BNDCFGS : 0);
}

static uint32_t entry_allowed(CPUX86State *env)
{
    return ENTRY_ALLOWED | (vmx_has_mpx(env) ? ENTRY_LOAD_BNDCFGS : 0);
}

/* A bit of CR4 can be set on a processor that has what it is for. */
uint64_t vmx_possible_cr4(CPUX86State *env)
{
    static const struct {
        FeatureWord word;
        uint32_t feature;
        uint32_t bits;
    } features[] = {
        {FEAT_1_EDX, CPUID_VME, CR4_VME_MASK | CR4_PVI_MASK},
        {FEAT_1_EDX, CPUID_TSC, CR4_TSD_MASK},
        {FEAT_1_EDX, CPUID_DE, CR4_DE_MASK},
        {FEAT_1_EDX, CPUID_PSE, CR4_PSE_MASK},
        {FEAT_1_EDX, CPUID_PAE, CR4_PAE_MASK},
        {FEAT_1_EDX, CPUID_MCE, CR4_MCE_MASK},
        {FEAT_1_EDX, CPUID_PGE, CR4_PGE_MASK},
        {FEAT_1_EDX, CPUID_FXSR, CR4_OSFXSR_MASK},
        {FEAT_1_EDX, CPUID_SSE, CR4_OSXMMEXCPT_MASK},
        {FEAT_7_0_ECX, CPUID_7_0_ECX_LA57, CR4_LA57_MASK},
        {FEAT_7_0_EBX, CPUID_7_0_EBX_FSGSBASE, CR4_FSGSBASE_MASK},
        {FEAT_1_ECX, CPUID_EXT_PCID, CR4_PCIDE_MASK},
        {FEAT_1_ECX, CPUID_EXT_XSAVE, CR4_OSXSAVE_MASK},
        {FEAT_7_0_EBX, CPUID_7_0_EBX_SMEP, CR4_SMEP_MASK},
        {FEAT_7_0_EBX, CPUID_7_0_EBX_SMAP, CR4_SMAP_MASK},
        {FEAT_7_0_ECX, CPUID_7_0_ECX_PKU, CR4_PKE_MASK},
    };
    uint64_t possible = CR4_PCE_MASK | CR4_VMXE_MASK;
    unsigned i;

    for (i = 0; i < ARRAY_SIZE(features); ++i) {
        if (env->features[features[i].word] & features[i].feature) {
            possible |= features[i].bits;
        }
    }
    return possible;
}

/* The highest index of a field: the multiplier of the time stamp counter's. */
#define HIGHEST_FIELD_INDEX (F_TSC_MULTIPLIER & 0x3FEU)

bool vmx_read_capability(CPUX86State *env, uint32_t index, uint64_t *value)
{
    if (!(env->features[FEAT_1_ECX] & CPUID_EXT_VMX)) {
        return false;
    }

    switch (index) {
    case 0x480: /* basic: revision, a region of one page, write-back memory,
                   information on INS and OUTS, the "true" controls */
        *value = VMCS_REVISION | (0x1000ULL << 32) | (6ULL << 50) | (1ULL << 54) | (1ULL << 55);
        return true;
    case 0x481:
    case 0x48D:
        *value = PIN_FIXED | ((uint64_t)pin_allowed(env) << 32);
        return true;
    case 0x482:
        *value = PROC_FIXED | ((uint64_t)PROC_ALLOWED << 32);
        return true;
    case 0x48E:
        *value = PROC_TRUE_FIXED | ((uint64_t)PROC_ALLOWED << 32);
        return true;
    case 0x483:
        *value = EXIT_FIXED | ((uint64_t)exit_allowed(env) << 32);
        return true;
    case 0x48F:
        *value = EXIT_TRUE_FIXED | ((uint64_t)exit_allowed(env) << 32);
        return true;
    case 0x484:
        *value = ENTRY_FIXED | ((uint64_t)entry_allowed(env) << 32);
        return true;
    case 0x490:
        *value = ENTRY_TRUE_FIXED | ((uint64_t)entry_allowed(env) << 32);
        return true;
    case 0x485: /* miscellaneous: the rate of the preemption timer, four CR3
                   targets, any field can be written, and an event of an
                   instruction may have a length of 0 */
        *value = PREEMPTION_TIMER_RATE | (4ULL << 16) | (1ULL << 29) | (1ULL << 30);
        if (!vmx_flat(env)) {
            /* An exit leaves the guest's mode in the entry control for it, as
               a processor does that can run a guest without paging, and a
               guest may be entered halted, shut down or waiting for its
               start. */
            *value |= (1ULL << 5) | (7ULL << 6);
        }
        return true;
    case 0x486:
        *value = CR0_REQUIRED;
        return true;
    case 0x487:
        *value = 0xFFFFFFFFULL;
        return true;
    case 0x488:
        *value = CR4_REQUIRED;
        return true;
    case 0x489:
        *value = vmx_possible_cr4(env);
        return true;
    case 0x48A:
        *value = HIGHEST_FIELD_INDEX;
        return true;
    case 0x48B:
        *value = (uint64_t)proc2_allowed(env) << 32;
        return true;
    case 0x48C: /* EPT and VPID: pages that can only be executed, walks of four
                   levels, tables in memory that is not cached or written
                   back, pages of 2 MiB and 1 GiB, accessed and dirty flags,
                   INVEPT and INVVPID of every kind */
        *value = (1ULL << 0) | (1ULL << 6) | (1ULL << 8) | (1ULL << 14) | (1ULL << 16) | (1ULL << 17) |
                 (1ULL << 20) | (1ULL << 21) | (1ULL << 25) | (1ULL << 26) | (1ULL << 32) | (0xFULL << 40);
        if (!vmx_flat(env)) {
            /* A violation tells of the guest's own page tables as well. */
            *value |= 1ULL << 22;
        }
        return true;
    case 0x491:
        *value = FUNCTION_EPTP_SWITCHING;
        return true;
    default:
        return false;
    }
}

/* --- The fields ------------------------------------------------------------ */

/* A field that belongs to a control is there on a processor that has the
   control (24.3 and appendix B). */
static bool field_of_control(CPUX86State *env, uint32_t field, bool *present)
{
    uint32_t proc2 = proc2_allowed(env);

    switch (field) {
    case F_POSTED_VECTOR:
    case F_POSTED_DESCRIPTOR:
        *present = pin_allowed(env) & PIN_POSTED_INTERRUPTS;
        return true;
    case F_EPTP_INDEX:
    case F_VE_INFORMATION:
        *present = proc2 & PROC2_EPT_VE;
        return true;
    case F_APIC_ACCESS:
        *present = proc2 & PROC2_APIC_ACCESSES;
        return true;
    case F_XSS_EXIT_BITMAP:
        *present = proc2 & PROC2_XSAVES;
        return true;
    case F_PLE_GAP:
    case F_PLE_WINDOW:
        *present = proc2 & PROC2_PAUSE_LOOP;
        return true;
    case F_GUEST_INTERRUPT_STATUS:
        *present = proc2 & PROC2_VIRTUAL_INTERRUPTS;
        return true;
    case F_GUEST_BNDCFGS:
        *present = vmx_has_mpx(env);
        return true;
    default:
        break;
    }
    if (field >= F_EOI_EXIT && field <= F_EOI_EXIT_LAST) {
        *present = proc2 & PROC2_VIRTUAL_INTERRUPTS;
        return true;
    }
    return false;
}

/* The fields every processor of this model has, by the last of each run of
   them in a width and a kind. */
static bool field_in_general(uint32_t field)
{
    static const struct {
        uint16_t first;
        uint16_t last;
    } runs[] = {
        {F_VPID, F_EPTP_INDEX},
        {F_GUEST_ES_SELECTOR, F_GUEST_PML_INDEX},
        {F_HOST_ES_SELECTOR, F_HOST_TR_SELECTOR},
        {F_IO_BITMAP_A, F_XSS_EXIT_BITMAP},
        {F_TSC_MULTIPLIER, F_TSC_MULTIPLIER},
        {F_GUEST_PHYSICAL, F_GUEST_PHYSICAL},
        {F_VMCS_LINK, F_GUEST_EFER},
        {F_GUEST_PDPTE, F_GUEST_BNDCFGS},
        {F_HOST_PAT, F_HOST_EFER},
        {F_PIN_CONTROLS, F_PLE_WINDOW},
        {F_INSTRUCTION_ERROR, F_EXIT_INSN_INFO},
        {F_GUEST_ES_LIMIT, F_GUEST_SYSENTER_CS},
        {F_PREEMPTION_TIMER, F_PREEMPTION_TIMER},
        {F_HOST_SYSENTER_CS, F_HOST_SYSENTER_CS},
        {F_CR0_MASK, F_CR3_TARGET_LAST},
        {F_EXIT_QUALIFICATION, F_GUEST_LINEAR},
        {F_GUEST_CR0, F_GUEST_SYSENTER_EIP},
        {F_HOST_CR0, F_HOST_RIP},
    };
    unsigned i;

    for (i = 0; i < ARRAY_SIZE(runs); ++i) {
        if (field >= runs[i].first && field <= runs[i].last) {
            return true;
        }
    }
    return false;
}

/* Bit 0 of an encoding names the high half of a field of 64 bits, and of no
   other width (24.11.2). */
bool vmcs_has_field(CPUX86State *env, uint32_t field)
{
    uint32_t whole = field & ~1U;
    bool present;

    if ((field & 1) && ((field >> 13) & 3) != 1) {
        return false;
    }
    return field_of_control(env, whole, &present) ? present : field_in_general(whole);
}

/* --- The controls (26.2.1) -------------------------------------------------- */

static bool controls_allowed(uint32_t value, uint32_t fixed, uint32_t allowed)
{
    return (value & fixed) == fixed && !(value & ~allowed);
}

/* The page of the virtual APIC and the threshold a host gives with the
   shadow of the task priority: the threshold is a priority class, and not
   above the one the page has. A host that names a page for the APIC may
   set it above, and gets the processor back before the guest's first
   instruction then; one that has virtual interrupts delivered has no use
   for the threshold (26.2.1.1 and 26.6.7). */
static bool tpr_shadow_fits(CPUX86State *env, uint32_t proc2)
{
    uint64_t page = vmcs_get(env, F_VIRTUAL_APIC);
    uint32_t threshold = (uint32_t)vmcs_get(env, F_TPR_THRESHOLD);

    if (!vmx_page_address(page)) {
        return false;
    }
    if (proc2 & PROC2_VIRTUAL_INTERRUPTS) {
        return true;
    }
    if (threshold & ~0xFU) {
        return false;
    }
    return (proc2 & PROC2_APIC_ACCESSES) || threshold <= ((x86_ldl_phys(env_cpu(env), page + VIRTUAL_TPR) >> 4) & 0xF);
}

/* Interrupts are posted to a guest whose virtual interrupts the processor
   delivers, by a host that has its own acknowledged when the guest is left;
   the descriptor is 64 bytes at an address of that alignment. */
static bool posted_fits(CPUX86State *env, uint32_t proc2, uint32_t exit_controls)
{
    uint64_t descriptor = vmcs_get(env, F_POSTED_DESCRIPTOR);

    return (proc2 & PROC2_VIRTUAL_INTERRUPTS) && (exit_controls & EXIT_ACKNOWLEDGE) &&
           !(vmcs_get(env, F_POSTED_VECTOR) & 0xFF00) && !(descriptor & 0x3F) && !PHYSICAL_RESERVED(descriptor);
}

static bool functions_fit(CPUX86State *env, uint32_t proc2)
{
    uint64_t functions = vmcs_get(env, F_VM_FUNCTIONS);

    if (functions & ~FUNCTION_EPTP_SWITCHING) {
        return false;
    }
    return !functions || ((proc2 & PROC2_EPT) && vmx_page_address(vmcs_get(env, F_EPTP_LIST)));
}

bool vmx_ept_pointer_fits(uint64_t pointer)
{
    return ((pointer & 7) == 6 || (pointer & 7) == 0) && ((pointer >> 3) & 7) == EPT_LEVELS - 1 &&
           !(pointer & EPTP_RESERVED) && !PHYSICAL_RESERVED(pointer);
}

static bool secondary_controls_fit(CPUX86State *env, const VMXControls *controls)
{
    uint32_t proc2 = controls->proc2;

    if (!controls_allowed(proc2, 0, proc2_allowed(env))) {
        return false;
    }
    if ((proc2 & (PROC2_X2APIC | PROC2_INTERRUPTS)) && !(controls->proc & PROC_TPR_SHADOW)) {
        return false;
    }
    if ((proc2 & PROC2_X2APIC) && (proc2 & PROC2_APIC_ACCESSES)) {
        return false;
    }
    if ((proc2 & PROC2_VIRTUAL_INTERRUPTS) && !(controls->pin & PIN_EXTERNAL_INTERRUPT)) {
        return false;
    }
    if ((proc2 & PROC2_APIC_ACCESSES) && !vmx_page_address(vmcs_get(env, F_APIC_ACCESS))) {
        return false;
    }
    if ((proc2 & PROC2_VPID) && !vmcs_get(env, F_VPID)) {
        return false;
    }
    if ((proc2 & PROC2_EPT) && !vmx_ept_pointer_fits(vmcs_get(env, F_EPT_POINTER))) {
        return false;
    }
    if ((proc2 & (PROC2_PML | PROC2_UNRESTRICTED | PROC2_MODE_EXECUTE)) && !(proc2 & PROC2_EPT)) {
        return false;
    }
    if ((proc2 & PROC2_PML) && !vmx_page_address(vmcs_get(env, F_PML_ADDRESS))) {
        return false;
    }
    if ((proc2 & PROC2_VM_FUNCTIONS) && !functions_fit(env, proc2)) {
        return false;
    }
    if ((proc2 & PROC2_SHADOW_VMCS) &&
        (!vmx_page_address(vmcs_get(env, F_VMREAD_BITMAP)) || !vmx_page_address(vmcs_get(env, F_VMWRITE_BITMAP)))) {
        return false;
    }
    return !(proc2 & PROC2_EPT_VE) || vmx_page_address(vmcs_get(env, F_VE_INFORMATION));
}

static bool execution_controls_fit(CPUX86State *env, const VMXControls *controls)
{
    uint32_t pin = controls->pin;
    uint32_t proc = controls->proc;

    if (!controls_allowed(pin, PIN_FIXED, pin_allowed(env)) || !controls_allowed(proc, PROC_TRUE_FIXED, PROC_ALLOWED) ||
        !secondary_controls_fit(env, controls) || vmcs_get(env, F_CR3_TARGET_COUNT) > 4) {
        return false;
    }
    if ((proc & PROC_IO_BITMAPS) &&
        (!vmx_page_address(vmcs_get(env, F_IO_BITMAP_A)) || !vmx_page_address(vmcs_get(env, F_IO_BITMAP_B)))) {
        return false;
    }
    if ((proc & PROC_MSR_BITMAPS) && !vmx_page_address(vmcs_get(env, F_MSR_BITMAP))) {
        return false;
    }
    if ((proc & PROC_TPR_SHADOW) && !tpr_shadow_fits(env, controls->proc2)) {
        return false;
    }
    /* Virtual NMIs are for a host that takes the NMIs, and their window for
       one that has them. */
    if (((pin & PIN_VIRTUAL_NMI) && !(pin & PIN_NMI)) || ((proc & PROC_NMI_WINDOW) && !(pin & PIN_VIRTUAL_NMI))) {
        return false;
    }
    return !(pin & PIN_POSTED_INTERRUPTS) || posted_fits(env, controls->proc2, controls->exit);
}

static bool msr_area_fits(CPUX86State *env, uint32_t address_field, uint32_t count_field)
{
    uint64_t address = vmcs_get(env, address_field);
    uint64_t count = vmcs_get(env, count_field);

    return !count || (count <= MSR_AREA_ENTRIES && !(address & 0xF) && !PHYSICAL_RESERVED(address) &&
                      !PHYSICAL_RESERVED(address + count * 16 - 1));
}

static bool has_error_code(uint32_t vector)
{
    return vector == 8 || (vector >= 10 && vector <= 14) || vector == 17;
}

/* The event the guest is to be handed (26.2.1.3). Whether it has an error
   code follows from what it is, but for a guest without protection, whose
   exceptions have none. */
static bool injection_fits(CPUX86State *env, uint32_t proc2)
{
    uint32_t event = (uint32_t)vmcs_get(env, F_ENTRY_INTR_INFO);
    uint32_t kind = EVENT_KIND(event);
    uint32_t vector = event & 0xFF;
    bool with_error;

    if (!(event & EVENT_VALID)) {
        return true;
    }
    with_error = kind == KIND_EXCEPTION && has_error_code(vector) &&
                 (!(proc2 & PROC2_UNRESTRICTED) || (vmcs_get(env, F_GUEST_CR0) & CR0_PE_MASK));
    if (kind == 1 || (kind == KIND_NMI && vector != EXCP02_NMI) || (kind == KIND_EXCEPTION && vector > 31) ||
        (kind == KIND_OTHER && vector) || (event & EVENT_RESERVED) || !(event & EVENT_ERROR_CODE) == with_error) {
        return false;
    }
    if (with_error && (vmcs_get(env, F_ENTRY_EXCEPTION_ERROR) & 0xFFFF8000U)) {
        return false;
    }
    return kind < KIND_SOFTWARE_INTERRUPT || kind == KIND_OTHER || vmcs_get(env, F_ENTRY_INSN_LENGTH) <= 15;
}

bool vmx_controls_fit(CPUX86State *env, const VMXControls *controls)
{
    if (!execution_controls_fit(env, controls)) {
        return false;
    }
    if (!controls_allowed(controls->exit, EXIT_TRUE_FIXED, exit_allowed(env)) ||
        ((controls->exit & EXIT_SAVE_PREEMPTION_TIMER) && !(controls->pin & PIN_PREEMPTION_TIMER)) ||
        !msr_area_fits(env, F_EXIT_MSR_STORE, F_EXIT_MSR_STORE_COUNT) ||
        !msr_area_fits(env, F_EXIT_MSR_LOAD, F_EXIT_MSR_LOAD_COUNT)) {
        return false;
    }
    return controls_allowed(controls->entry, ENTRY_TRUE_FIXED, entry_allowed(env)) &&
           injection_fits(env, controls->proc2) && msr_area_fits(env, F_ENTRY_MSR_LOAD, F_ENTRY_MSR_LOAD_COUNT);
}

/* --- The host (26.2.2 to 26.2.4) --------------------------------------------- */

static bool cr3_fits(uint64_t cr3)
{
    return !PHYSICAL_RESERVED(cr3);
}

static bool host_segments_fit(CPUX86State *env, bool long_mode)
{
    uint32_t field;

    for (field = F_HOST_ES_SELECTOR; field <= F_HOST_TR_SELECTOR; field += 2) {
        if (vmcs_get(env, field) & 7) {
            return false;
        }
    }
    for (field = F_HOST_FS_BASE; field <= F_HOST_IDTR_BASE; field += 2) {
        if (!x86_canonical(vmcs_get(env, field))) {
            return false;
        }
    }
    return vmcs_get(env, F_HOST_CS_SELECTOR) && vmcs_get(env, F_HOST_TR_SELECTOR) &&
           (long_mode || vmcs_get(env, F_HOST_SS_SELECTOR));
}

/* A host goes on in the mode it enters its guest from (26.2.4). */
static bool address_space_fits(CPUX86State *env, const VMXControls *controls)
{
    bool long_mode = controls->exit & EXIT_HOST_LONG_MODE;
    uint64_t cr4 = vmcs_get(env, F_HOST_CR4);
    uint64_t rip = vmcs_get(env, F_HOST_RIP);

    if (long_mode != ((env->hflags & HF_LMA_MASK) != 0)) {
        return false;
    }
    if (long_mode) {
        return (cr4 & CR4_PAE_MASK) && x86_canonical(rip);
    }
    return !(controls->entry & ENTRY_GUEST_LONG_MODE) && !(cr4 & CR4_PCIDE_MASK) && !(rip >> 32);
}

bool vmx_host_state_fits(CPUX86State *env, const VMXControls *controls)
{
    bool long_mode = controls->exit & EXIT_HOST_LONG_MODE;
    uint64_t cr0 = vmcs_get(env, F_HOST_CR0);
    uint64_t cr4 = vmcs_get(env, F_HOST_CR4);

    if ((cr0 & CR0_REQUIRED) != CR0_REQUIRED || (cr0 >> 32) || (cr4 & CR4_REQUIRED) != CR4_REQUIRED ||
        (cr4 & ~vmx_possible_cr4(env)) || !cr3_fits(vmcs_get(env, F_HOST_CR3)) ||
        !x86_canonical(vmcs_get(env, F_HOST_SYSENTER_ESP)) || !x86_canonical(vmcs_get(env, F_HOST_SYSENTER_EIP))) {
        return false;
    }
    if ((controls->exit & EXIT_LOAD_PAT) && !cpu_x86_pat_valid(vmcs_get(env, F_HOST_PAT))) {
        return false;
    }
    if (controls->exit & EXIT_LOAD_EFER) {
        uint64_t efer = vmcs_get(env, F_HOST_EFER);

        if ((efer & ~cpu_x86_efer_bits(env)) || !(efer & MSR_EFER_LMA) == long_mode || !(efer & MSR_EFER_LME) == long_mode) {
            return false;
        }
    }
    return host_segments_fit(env, long_mode) && address_space_fits(env, controls);
}

/* --- The guest (26.3.1) ------------------------------------------------------- */

typedef struct GuestMode {
    uint64_t cr0;
    uint64_t cr4;
    uint64_t rflags;
    bool long_mode;
    bool unrestricted;
} GuestMode;

static bool guest_registers_fit(CPUX86State *env, const VMXControls *controls, const GuestMode *guest)
{
    /* An unrestricted guest may be without paging, and then without
       protection as well: in real mode. */
    uint64_t required = guest->unrestricted ? CR0_REQUIRED & ~(uint64_t)(CR0_PE_MASK | CR0_PG_MASK) : CR0_REQUIRED;

    if ((guest->cr0 & required) != required || (guest->cr0 >> 32) ||
        ((guest->cr0 & CR0_PG_MASK) && !(guest->cr0 & CR0_PE_MASK)) || (guest->cr4 & CR4_REQUIRED) != CR4_REQUIRED ||
        (guest->cr4 & ~vmx_possible_cr4(env)) || !cr3_fits(vmcs_get(env, F_GUEST_CR3)) ||
        !x86_canonical(vmcs_get(env, F_GUEST_SYSENTER_ESP)) || !x86_canonical(vmcs_get(env, F_GUEST_SYSENTER_EIP))) {
        return false;
    }
    if (guest->long_mode ? !(guest->cr0 & CR0_PG_MASK) || !(guest->cr4 & CR4_PAE_MASK) : (guest->cr4 & CR4_PCIDE_MASK) != 0) {
        return false;
    }
    if ((controls->entry & ENTRY_LOAD_DEBUG) &&
        ((vmcs_get(env, F_GUEST_DEBUGCTL) & ~cpu_x86_debugctl_bits(env)) || (vmcs_get(env, F_GUEST_DR7) >> 32))) {
        return false;
    }
    if ((controls->entry & ENTRY_LOAD_PAT) && !cpu_x86_pat_valid(vmcs_get(env, F_GUEST_PAT))) {
        return false;
    }
    if (controls->entry & ENTRY_LOAD_EFER) {
        uint64_t efer = vmcs_get(env, F_GUEST_EFER);

        if ((efer & ~cpu_x86_efer_bits(env)) || !(efer & MSR_EFER_LMA) == guest->long_mode ||
            ((guest->cr0 & CR0_PG_MASK) && !(efer & MSR_EFER_LME) == guest->long_mode)) {
            return false;
        }
    }
    return !(controls->entry & ENTRY_LOAD_BNDCFGS) || cpu_x86_bndcfgs_valid(vmcs_get(env, F_GUEST_BNDCFGS));
}

/* The segment registers in the order the control structure has them. */
enum { ES, CS, SS, DS, FS, GS, LDTR, TR, SEGMENTS };

typedef struct GuestSegment {
    uint32_t selector;
    uint64_t base;
    uint32_t limit;
    uint32_t rights;
} GuestSegment;

#define RIGHTS_TYPE(rights) ((rights) & 0xF)
#define RIGHTS_S (1U << 4)
#define RIGHTS_DPL(rights) (((rights) >> 5) & 3)
#define RIGHTS_P (1U << 7)
#define RIGHTS_L (1U << 13)
#define RIGHTS_DB (1U << 14)
#define RIGHTS_G (1U << 15)
#define RIGHTS_UNUSABLE (1U << 16)
#define RIGHTS_RESERVED 0xFFFE0F00U
#define RIGHTS_VIRTUAL_8086 0xF3U
#define SELECTOR_TI 4U

static bool usable(const GuestSegment *segment)
{
    return !(segment->rights & RIGHTS_UNUSABLE);
}

/* What holds for every usable segment: it is present, no reserved bit is
   set, and the granularity is one the limit can have. */
static bool rights_fit(const GuestSegment *segment, bool system)
{
    bool pages = segment->rights & RIGHTS_G;

    if (!(segment->rights & RIGHTS_P) || (segment->rights & RIGHTS_RESERVED) || !(segment->rights & RIGHTS_S) != system) {
        return false;
    }
    return !(pages && (segment->limit & 0xFFF) != 0xFFF) && !(!pages && (segment->limit & 0xFFF00000U));
}

static bool code_segment_fits(const GuestSegment *segments, const GuestMode *guest)
{
    const GuestSegment *code = &segments[CS];
    uint32_t type = RIGHTS_TYPE(code->rights);
    uint32_t privilege = RIGHTS_DPL(code->rights);
    uint32_t stack_privilege = RIGHTS_DPL(segments[SS].rights);

    if (!rights_fit(code, false) || (code->base >> 32) ||
        (guest->long_mode && (code->rights & RIGHTS_L) && (code->rights & RIGHTS_DB))) {
        return false;
    }
    switch (type) {
    case 3:
        return guest->unrestricted && privilege == 0;
    case 9:
    case 11:
        return privilege == stack_privilege;
    case 13:
    case 15:
        return privilege <= stack_privilege;
    default:
        return false;
    }
}

static bool stack_segment_fits(const GuestSegment *segments, const GuestMode *guest)
{
    const GuestSegment *stack = &segments[SS];
    uint32_t type = RIGHTS_TYPE(stack->rights);
    uint32_t privilege = RIGHTS_DPL(stack->rights);

    if (!guest->unrestricted &&
        ((stack->selector & 3) != (segments[CS].selector & 3) || privilege != (stack->selector & 3))) {
        return false;
    }
    if (privilege && (RIGHTS_TYPE(segments[CS].rights) == 3 || !(guest->cr0 & CR0_PE_MASK))) {
        return false;
    }
    return !usable(stack) || (rights_fit(stack, false) && (type == 3 || type == 7) && !(stack->base >> 32));
}

static bool data_segment_fits(const GuestSegment *segment, bool wide_base, const GuestMode *guest)
{
    uint32_t type = RIGHTS_TYPE(segment->rights);

    if (wide_base && !x86_canonical(segment->base)) {
        return false;
    }
    if (!usable(segment)) {
        return true;
    }
    if (!rights_fit(segment, false) || !(type & 1) || ((type & 8) && !(type & 2)) || (!wide_base && (segment->base >> 32))) {
        return false;
    }
    return guest->unrestricted || type > 11 || RIGHTS_DPL(segment->rights) >= (segment->selector & 3);
}

static bool system_segments_fit(const GuestSegment *segments, const GuestMode *guest)
{
    const GuestSegment *task = &segments[TR];
    const GuestSegment *table = &segments[LDTR];
    uint32_t type = RIGHTS_TYPE(task->rights);

    if (!usable(task) || !rights_fit(task, true) || (task->selector & SELECTOR_TI) || !x86_canonical(task->base) ||
        (type != 11 && (type != 3 || guest->long_mode))) {
        return false;
    }
    return !usable(table) || (rights_fit(table, true) && !(table->selector & SELECTOR_TI) && x86_canonical(table->base) &&
                              RIGHTS_TYPE(table->rights) == 2);
}

static bool guest_segments_fit(const GuestSegment *segments, const GuestMode *guest)
{
    int i;

    if (!system_segments_fit(segments, guest)) {
        return false;
    }
    if (guest->rflags & VM_MASK) {
        for (i = ES; i <= GS; ++i) {
            if (segments[i].rights != RIGHTS_VIRTUAL_8086 || segments[i].limit != 0xFFFF ||
                segments[i].base != (uint64_t)segments[i].selector << 4) {
                return false;
            }
        }
        return true;
    }
    for (i = DS; i <= GS; ++i) {
        if (!data_segment_fits(&segments[i], i >= FS, guest)) {
            return false;
        }
    }
    return data_segment_fits(&segments[ES], false, guest) && code_segment_fits(segments, guest) &&
           stack_segment_fits(segments, guest);
}

static bool guest_tables_fit(CPUX86State *env)
{
    return x86_canonical(vmcs_get(env, F_GUEST_GDTR_BASE)) && x86_canonical(vmcs_get(env, F_GUEST_IDTR_BASE)) &&
           !(vmcs_get(env, F_GUEST_GDTR_LIMIT) >> 16) && !(vmcs_get(env, F_GUEST_IDTR_LIMIT) >> 16);
}

#define RFLAGS_RESERVED (~(uint64_t)0x3FFFFF | (1U << 15) | (1U << 5) | (1U << 3))
#define RFLAGS_ONE 2U

/* RIP is one a guest can have come to by running over the end of the lower
   half: it need not be canonical (26.3.1.4). */
static bool guest_rip_fits(uint64_t rip, bool code64)
{
    uint64_t upper = rip >> 48;

    return code64 ? upper == 0 || upper == 0xFFFF : (rip >> 32) == 0;
}

static bool guest_position_fits(CPUX86State *env, const GuestSegment *segments, const GuestMode *guest)
{
    uint32_t event = (uint32_t)vmcs_get(env, F_ENTRY_INTR_INFO);

    if (!guest_rip_fits(vmcs_get(env, F_GUEST_RIP), guest->long_mode && (segments[CS].rights & RIGHTS_L))) {
        return false;
    }
    if ((guest->rflags & RFLAGS_RESERVED) || !(guest->rflags & RFLAGS_ONE) ||
        ((guest->rflags & VM_MASK) && (guest->long_mode || !(guest->cr0 & CR0_PE_MASK)))) {
        return false;
    }
    return !(event & EVENT_VALID) || EVENT_KIND(event) != KIND_INTERRUPT || (guest->rflags & IF_MASK);
}

/* The events a guest that waits may be handed: those that would end its
   waiting (26.3.1.5). */
static bool event_reaches(uint32_t event, uint32_t activity)
{
    uint32_t kind = EVENT_KIND(event);
    uint32_t vector = event & 0xFF;

    switch (activity) {
    case ACTIVITY_ACTIVE:
        return true;
    case ACTIVITY_HLT:
        return kind == KIND_INTERRUPT || kind == KIND_NMI || kind == KIND_OTHER ||
               (kind == KIND_EXCEPTION && (vector == EXCP01_DB || vector == EXCP12_MCHK));
    case ACTIVITY_SHUTDOWN:
        return kind == KIND_NMI || (kind == KIND_EXCEPTION && vector == EXCP12_MCHK);
    default:
        return false;
    }
}

static bool guest_activity_fits(CPUX86State *env, const GuestSegment *segments, uint32_t interruptibility)
{
    uint32_t activity = (uint32_t)vmcs_get(env, F_GUEST_ACTIVITY);
    uint32_t event = (uint32_t)vmcs_get(env, F_ENTRY_INTR_INFO);

    if (activity > (vmx_flat(env) ? ACTIVITY_ACTIVE : ACTIVITY_WAIT_FOR_SIPI)) {
        return false;
    }
    if ((activity == ACTIVITY_HLT && RIGHTS_DPL(segments[SS].rights)) ||
        (activity != ACTIVITY_ACTIVE && (interruptibility & (BLOCKING_BY_STI | BLOCKING_BY_MOV_SS)))) {
        return false;
    }
    return !(event & EVENT_VALID) || event_reaches(event, activity);
}

static bool guest_interruptibility_fits(CPUX86State *env, const VMXControls *controls, const GuestMode *guest,
                                        uint32_t interruptibility)
{
    uint32_t event = (uint32_t)vmcs_get(env, F_ENTRY_INTR_INFO);
    uint32_t shadow = interruptibility & (BLOCKING_BY_STI | BLOCKING_BY_MOV_SS);

    /* No processor here is ever in system-management mode, and none has
       enclaves, so the bits for those have to be clear as well. */
    if ((interruptibility & ~(BLOCKING_BY_STI | BLOCKING_BY_MOV_SS | BLOCKING_BY_NMI)) ||
        shadow == (BLOCKING_BY_STI | BLOCKING_BY_MOV_SS) || ((shadow & BLOCKING_BY_STI) && !(guest->rflags & IF_MASK))) {
        return false;
    }
    if (!(event & EVENT_VALID)) {
        return true;
    }
    if (EVENT_KIND(event) == KIND_INTERRUPT) {
        return !shadow;
    }
    return EVENT_KIND(event) != KIND_NMI ||
           (!(shadow & BLOCKING_BY_MOV_SS) &&
            !((controls->pin & PIN_VIRTUAL_NMI) && (interruptibility & BLOCKING_BY_NMI)));
}

/* A single step that is held back behind STI or MOV SS, or while the guest is
   halted, is one the trap flag asks for, and the trap flag then waits for
   one. */
static bool pending_debug_fits(CPUX86State *env, const VMXControls *controls, const GuestMode *guest,
                               uint32_t interruptibility)
{
    uint64_t pending = vmcs_get(env, F_GUEST_PENDING_DEBUG);
    uint64_t debugctl = (controls->entry & ENTRY_LOAD_DEBUG) ? vmcs_get(env, F_GUEST_DEBUGCTL) : env->debugctl;
    bool stepped = (guest->rflags & TF_MASK) && !(debugctl & DEBUGCTL_BTF);

    if (pending & ~(uint64_t)PENDING_POSSIBLE) {
        return false;
    }
    if (!(interruptibility & (BLOCKING_BY_STI | BLOCKING_BY_MOV_SS)) && vmcs_get(env, F_GUEST_ACTIVITY) != ACTIVITY_HLT) {
        return true;
    }
    return stepped == ((pending & PENDING_SINGLE_STEP) != 0);
}

/* The link of a structure is to nothing, or to another structure that is a
   shadow exactly when the host shadows. */
static bool link_fits(CPUX86State *env, uint32_t proc2)
{
    uint64_t link = vmcs_get(env, F_VMCS_LINK);
    uint32_t revision;

    if (link == VMCS_NONE) {
        return true;
    }
    if (!vmx_page_address(link) || link == env->vmx.vmcs) {
        return false;
    }
    revision = x86_ldl_phys(env_cpu(env), link);
    return (revision & ~VMCS_SHADOW) == VMCS_REVISION && !(revision & VMCS_SHADOW) == !(proc2 & PROC2_SHADOW_VMCS);
}

bool vmx_uses_pae(uint64_t cr0, uint64_t cr4, bool long_mode)
{
    return (cr0 & CR0_PG_MASK) && (cr4 & CR4_PAE_MASK) && !long_mode;
}

bool vmx_pdpte_fits(uint64_t entry)
{
    return !(entry & PG_PRESENT_MASK) || (!(entry & 0x1E6) && !PHYSICAL_RESERVED(entry));
}

static bool guest_pdptes_fit(CPUX86State *env, uint32_t proc2, const GuestMode *guest)
{
    uint64_t table = vmcs_get(env, F_GUEST_CR3) & 0xFFFFFFE0ULL;
    uint32_t i;

    if (!vmx_uses_pae(guest->cr0, guest->cr4, guest->long_mode)) {
        return true;
    }
    for (i = 0; i < 4; ++i) {
        uint64_t entry = (proc2 & PROC2_EPT) ? vmcs_get(env, F_GUEST_PDPTE + i * 2) : x86_ldq_phys(env_cpu(env), table + i * 8);

        if (!vmx_pdpte_fits(entry)) {
            return false;
        }
    }
    return true;
}

bool vmx_guest_state_fits(CPUX86State *env, const VMXControls *controls, uint64_t *qualification)
{
    uint32_t interruptibility = (uint32_t)vmcs_get(env, F_GUEST_INTERRUPTIBILITY);
    GuestSegment segments[SEGMENTS];
    GuestMode guest;
    uint32_t i;

    guest.cr0 = vmcs_get(env, F_GUEST_CR0);
    guest.cr4 = vmcs_get(env, F_GUEST_CR4);
    guest.rflags = vmcs_get(env, F_GUEST_RFLAGS);
    guest.long_mode = controls->entry & ENTRY_GUEST_LONG_MODE;
    guest.unrestricted = controls->proc2 & PROC2_UNRESTRICTED;
    for (i = 0; i < SEGMENTS; ++i) {
        segments[i].selector = (uint32_t)vmcs_get(env, F_GUEST_ES_SELECTOR + i * 2);
        segments[i].base = vmcs_get(env, F_GUEST_ES_BASE + i * 2);
        segments[i].limit = (uint32_t)vmcs_get(env, F_GUEST_ES_LIMIT + i * 2);
        segments[i].rights = (uint32_t)vmcs_get(env, F_GUEST_ES_ACCESS + i * 2);
    }

    *qualification = 0;
    if (!guest_registers_fit(env, controls, &guest) || !guest_segments_fit(segments, &guest) || !guest_tables_fit(env) ||
        !guest_position_fits(env, segments, &guest) || !guest_activity_fits(env, segments, interruptibility) ||
        !guest_interruptibility_fits(env, controls, &guest, interruptibility) ||
        !pending_debug_fits(env, controls, &guest, interruptibility)) {
        return false;
    }
    if (!link_fits(env, controls->proc2)) {
        *qualification = FAILURE_LINK_POINTER;
        return false;
    }
    if (!guest_pdptes_fit(env, controls->proc2, &guest)) {
        *qualification = FAILURE_PDPTE;
        return false;
    }
    return true;
}
