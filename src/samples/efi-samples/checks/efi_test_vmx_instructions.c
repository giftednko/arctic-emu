#include "efi_faults.h"
#include "efi_vmx.h"

// The instructions of VMX as a hypervisor executes them, with what each refuses and in which order, the registers that
// say what the processor has of it, and what a guest has of the time stamp counter and of the instructions its host can
// take away (Intel 64 and IA-32 Architectures Software Developer's Manual, volume 3, sections 25.1.3, 25.3, 25.5.1 and
// 29.5, chapter 30 and appendix A).

#define COUNT(array)  (sizeof(array) / sizeof((array)[0]))

// An address the firmware has nothing at, and one that is none.
#define ELSEWHERE     0x0000100000000000ULL
#define NOT_CANONICAL 0x0000800000000000ULL
#define NO_POINTER    (~0ULL)

// The bit of a field's number that means the upper half of its 64 bits.
#define HIGH_HALF     1ULL

// What becomes of an instruction: done, refused without and with a control structure to say why, or an exception.
enum
{
    DONE = 0,
    REFUSED_WITHOUT = 0x01,
    REFUSED_WITH = 0x40,
    FAULTS = 0x1000,
    INVALID_OPCODE = FAULTS | 6,
    GENERAL_PROTECTION = FAULTS | 13,
    PAGE_FAULT = FAULTS | 14,

    ARITHMETIC_FLAGS = 0x8D5,
};

#define REFUSES(number) (REFUSED_WITH | ((number) << 16))

// The numbers of the errors.
enum
{
    VMCALL_IN_ROOT = 1,
    CLEAR_ADDRESS = 2,
    CLEAR_REGION = 3,
    LOAD_ADDRESS = 9,
    LOAD_REGION = 10,
    LOAD_REVISION = 11,
    NO_SUCH_FIELD = 12,
    READ_ONLY_FIELD = 13,
    ON_ALREADY = 15,
    INVALIDATION_OPERAND = 28,
};

typedef struct
{
    UINT8 bytes[5];
    UINT8 size;
} INSTRUCTION;

// Those with an operand have it at [rcx], VMREAD and VMWRITE the field in rcx and the value at [rdx], and the two that
// invalidate their type in rcx and the descriptor at [rdx].
static const INSTRUCTION VMXON = {{0xF3, 0x0F, 0xC7, 0x31}, 4};
static const INSTRUCTION VMXON_REGISTER = {{0xF3, 0x0F, 0xC7, 0xF1}, 4};
static const INSTRUCTION VMXOFF = {{0x0F, 0x01, 0xC4}, 3};
static const INSTRUCTION VMCLEAR = {{0x66, 0x0F, 0xC7, 0x31}, 4};
static const INSTRUCTION VMPTRLD = {{0x0F, 0xC7, 0x31}, 3};
static const INSTRUCTION VMPTRST = {{0x0F, 0xC7, 0x39}, 3};
static const INSTRUCTION VMLAUNCH = {{0x0F, 0x01, 0xC2}, 3};
static const INSTRUCTION VMRESUME = {{0x0F, 0x01, 0xC3}, 3};
static const INSTRUCTION VMCALL = {{0x0F, 0x01, 0xC1}, 3};
static const INSTRUCTION VMFUNC = {{0x0F, 0x01, 0xD4}, 3};
static const INSTRUCTION VMREAD = {{0x0F, 0x78, 0x0A}, 3};
static const INSTRUCTION VMWRITE = {{0x0F, 0x79, 0x0A}, 3};
static const INSTRUCTION INVEPT = {{0x66, 0x0F, 0x38, 0x80, 0x0A}, 5};
static const INSTRUCTION INVVPID = {{0x66, 0x0F, 0x38, 0x81, 0x0A}, 5};

static FAULT_CATCHER g_catcher;
static UINT8* g_code;

// The instruction with every arithmetic flag but overflow set in front of it.
static UINT64 outcome(const INSTRUCTION* instruction, UINT64 rcx, UINT64 rdx)
{
    // mov rdx, [rcx + 8]; mov rcx, [rcx]; mov eax, 0xD500; sahf
    static const UINT8 before[] = {0x48, 0x8B, 0x51, 0x08, 0x48, 0x8B, 0x09, 0xB8, 0x00, 0xD5, 0x00, 0x00, 0x9E};

    // pushfq; pop rax; ret
    static const UINT8 after[] = {0x9C, 0x58, 0xC3};
    EFI_BOOT_SERVICES* boot = g_system->BootServices;
    const UINT64 operands[2] = {rcx, rdx};
    FAULT fault;

    boot->CopyMem(g_code, (VOID*)before, sizeof(before));
    boot->CopyMem(g_code + sizeof(before), (VOID*)instruction->bytes, instruction->size);
    boot->CopyMem(g_code + sizeof(before) + instruction->size, (VOID*)after, sizeof(after));

    if (fault_of(&g_catcher, (UINT64(EFIAPI*)(UINT64))g_code, (UINT64)operands, &fault) != NO_FAULT)
    {
        return FAULTS | fault.vector;
    }

    const UINT64 flags = fault.result & ARITHMETIC_FLAGS;

    return flags == REFUSED_WITH ? REFUSES(field(VMCS_INSTRUCTION_ERROR)) : flags;
}

static UINT64 with_pointer(const INSTRUCTION* instruction, UINT64 pointer)
{
    return outcome(instruction, (UINT64)&pointer, 0);
}

static UINT64 beyond_memory(VOID)
{
    int widths[4];
    __cpuid(widths, 0x80000008);

    return 1ULL << (widths[0] & 0xFF);
}

static VOID check_outside(UINT8* region)
{
    static const INSTRUCTION* const others[] = {
        &VMXOFF,
        &VMCLEAR,
        &VMPTRLD,
        &VMPTRST,
        &VMLAUNCH,
        &VMRESUME,
        &VMCALL,
        &VMFUNC,
        &VMREAD,
        &VMWRITE,
        &INVEPT,
        &INVVPID,
    };

    enum
    {
        CR0_NUMERIC = 0x20,
        CR4_VMX = 0x2000,
    };

    const UINT64 cr0 = __readcr0() | CR0_NUMERIC;
    const UINT64 cr4 = __readcr4() & ~(UINT64)CR4_VMX;
    const UINT32 revision = (UINT32)__readmsr(CAPABILITY_BASIC) & 0x7FFFFFFF;

    __writecr0(cr0);

    BOOLEAN right = TRUE;

    for (UINTN enabled = 0; enabled < 2; ++enabled)
    {
        __writecr4(cr4 | (enabled ? CR4_VMX : 0));

        for (UINTN i = 0; i < COUNT(others); ++i)
        {
            right = right && outcome(others[i], ELSEWHERE, ELSEWHERE) == INVALID_OPCODE;
        }
    }

    __writecr4(cr4);
    right = right && outcome(&VMXON, ELSEWHERE, 0) == INVALID_OPCODE;

    check(
        right,
        L"outside VMX operation its instructions are none, whatever their operands, and VMXON is none without its bit "
        L"in CR4"
    );

    *(UINT32*)region = revision;
    __writecr4(cr4 | CR4_VMX);

    right = outcome(&VMXON_REGISTER, 0, 0) == INVALID_OPCODE && outcome(&VMXON, ELSEWHERE, 0) == PAGE_FAULT
        && outcome(&VMXON, NOT_CANONICAL, 0) == GENERAL_PROTECTION;

    __writecr0(cr0 & ~(UINT64)CR0_NUMERIC);

    // The control register is asked about before the operand is read.
    right = right && outcome(&VMXON, ELSEWHERE, 0) == GENERAL_PROTECTION;
    __writecr0(cr0);

    right = right && with_pointer(&VMXON, (UINT64)region + 8) == REFUSED_WITHOUT
        && with_pointer(&VMXON, beyond_memory() | (UINT64)region) == REFUSED_WITHOUT;

    *(UINT32*)region = revision + 1;
    right = right && with_pointer(&VMXON, (UINT64)region) == REFUSED_WITHOUT;
    *(UINT32*)region = revision | 0x80000000U;
    right = right && with_pointer(&VMXON, (UINT64)region) == REFUSED_WITHOUT;
    *(UINT32*)region = revision;

    right = right && with_pointer(&VMXON, (UINT64)region) == DONE && outcome(&VMXOFF, 0, 0) == DONE
        && outcome(&VMXOFF, 0, 0) == INVALID_OPCODE;

    check(
        right,
        L"VMXON refuses a control register that does not fit, and a region that is not aligned, is beyond the "
        L"machine's addresses or has another revision"
    );
}

static VOID check_pointers(VMX_HOST* host, UINT8* spare)
{
    const UINT64 structure = (UINT64)host->structure;
    const UINT64 region = host->pages;
    UINT64 pointer = 0;
    UINT64 other = (UINT64)spare;

    // Without a structure that is current.
    BOOLEAN right = with_pointer(&VMXON, region) == REFUSED_WITHOUT
        && outcome(&VMREAD, VMCS_GUEST_RIP, (UINT64)&pointer) == REFUSED_WITHOUT
        && outcome(&VMWRITE, VMCS_GUEST_RIP, (UINT64)&pointer) == REFUSED_WITHOUT
        && outcome(&VMCALL, 0, 0) == REFUSED_WITHOUT && outcome(&VMLAUNCH, 0, 0) == REFUSED_WITHOUT
        && outcome(&VMRESUME, 0, 0) == REFUSED_WITHOUT && outcome(&INVVPID, 9, ELSEWHERE) == REFUSED_WITHOUT
        && outcome(&VMPTRST, (UINT64)&pointer, 0) == DONE && pointer == NO_POINTER;

    *(UINT32*)host->structure = host->revision;

    right = right && with_pointer(&VMCLEAR, structure) == DONE && with_pointer(&VMPTRLD, structure) == DONE
        && outcome(&VMPTRST, (UINT64)&pointer, 0) == DONE && pointer == structure;

    check(
        right,
        L"without a current structure the instructions fail without a number, VMPTRST stores that there is none, and "
        L"VMPTRLD makes one current"
    );

    right = with_pointer(&VMXON, region) == REFUSES(ON_ALREADY) && outcome(&VMCALL, 0, 0) == REFUSES(VMCALL_IN_ROOT)
        && outcome(&VMFUNC, 0, 0) == INVALID_OPCODE && with_pointer(&VMCLEAR, structure + 8) == REFUSES(CLEAR_ADDRESS)
        && with_pointer(&VMCLEAR, beyond_memory() | structure) == REFUSES(CLEAR_ADDRESS)
        && with_pointer(&VMCLEAR, region) == REFUSES(CLEAR_REGION)
        && with_pointer(&VMPTRLD, structure + 8) == REFUSES(LOAD_ADDRESS)
        && with_pointer(&VMPTRLD, beyond_memory() | structure) == REFUSES(LOAD_ADDRESS)
        && with_pointer(&VMPTRLD, region) == REFUSES(LOAD_REGION);

    *(UINT32*)spare = host->revision + 1;

    right = right && with_pointer(&VMPTRLD, other) == REFUSES(LOAD_REVISION)
        && outcome(&VMPTRST, (UINT64)&pointer, 0) == DONE && pointer == structure;

    check(
        right,
        L"with one they say why: VMXON and VMCALL of the hypervisor itself, and regions that are not aligned, too "
        L"high, that of VMXON, or of another revision, which leave the current one as it is"
    );

    right = outcome(&VMCLEAR, ELSEWHERE, 0) == PAGE_FAULT && outcome(&VMPTRLD, NOT_CANONICAL, 0) == GENERAL_PROTECTION
        && outcome(&VMPTRST, ELSEWHERE, 0) == PAGE_FAULT && outcome(&VMREAD, VMCS_GUEST_RIP, ELSEWHERE) == PAGE_FAULT
        && outcome(&VMWRITE, VMCS_GUEST_RIP, NOT_CANONICAL) == GENERAL_PROTECTION
        && outcome(&INVEPT, 1, ELSEWHERE) == PAGE_FAULT && outcome(&INVVPID, 1, NOT_CANONICAL) == GENERAL_PROTECTION;

    check(right, L"an operand that is not in memory, or at no address, is the fault it is for any instruction");

    // What VMCLEAR writes back is what VMPTRLD finds, and it makes a current structure one no longer.
    __vmx_vmwrite(VMCS_GUEST_RSP, 0x1122334455667788ULL);

    right = with_pointer(&VMCLEAR, structure) == DONE && outcome(&VMPTRST, (UINT64)&pointer, 0) == DONE
        && pointer == NO_POINTER && outcome(&VMREAD, VMCS_GUEST_RSP, (UINT64)&pointer) == REFUSED_WITHOUT
        && with_pointer(&VMPTRLD, structure) == DONE && field(VMCS_GUEST_RSP) == 0x1122334455667788ULL;

    *(UINT32*)spare = host->revision;

    right = right && with_pointer(&VMCLEAR, other) == DONE && outcome(&VMPTRST, (UINT64)&pointer, 0) == DONE
        && pointer == structure;

    check(
        right,
        L"VMCLEAR of the current structure leaves none that is current, and its fields are there when it is loaded "
        L"again"
    );
}

static VOID check_fields(VMX_HOST* host)
{
    enum
    {
        ANY_FIELD_WRITTEN = 1U << 29,
    };

    prepare_vmx_guest(host, host->guest, 0, 0, 0, 0);

    UINT64 memory[2] = {0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};
    const UINT64 source = (UINT64)&memory[0];
    const UINT64 target = (UINT64)&memory[1];

    BOOLEAN right = outcome(&VMWRITE, VMCS_TSC_OFFSET, source) == DONE
        && outcome(&VMREAD, VMCS_TSC_OFFSET, target) == DONE && memory[1] == memory[0]
        && outcome(&VMREAD, VMCS_TSC_OFFSET | HIGH_HALF, target) == DONE && memory[1] == 0x11223344
        && outcome(&VMWRITE, VMCS_TSC_OFFSET | HIGH_HALF, source) == DONE
        && field(VMCS_TSC_OFFSET) == 0x5566778855667788ULL;

    right = right && outcome(&VMWRITE, VMCS_EXCEPTIONS, source) == DONE
        && outcome(&VMREAD, VMCS_EXCEPTIONS, target) == DONE && memory[1] == 0x55667788
        && outcome(&VMWRITE, VMCS_GUEST_SELECTOR, source) == DONE
        && outcome(&VMREAD, VMCS_GUEST_SELECTOR, target) == DONE && memory[1] == 0x7788;

    check(right, L"a field is written and read in its width, one of 64 bits in halves too");

    static const UINT64 none[] = {
        VMCS_NO_SUCH_FIELD,
        VMCS_EXCEPTIONS | HIGH_HALF,
        VMCS_GUEST_RIP | HIGH_HALF,
        VMCS_GUEST_SELECTOR | HIGH_HALF,
        VMCS_GUEST_RIP | (1U << 15),
        VMCS_GUEST_RIP | (1ULL << 32),
        VMCS_GUEST_RIP | (1ULL << 63),
    };

    right = TRUE;

    for (UINTN i = 0; i < COUNT(none); ++i)
    {
        right = right && outcome(&VMREAD, none[i], target) == REFUSES(NO_SUCH_FIELD)
            && outcome(&VMWRITE, none[i], source) == REFUSES(NO_SUCH_FIELD);
    }

    // The field is asked about before the value is stored.
    right = right && outcome(&VMREAD, VMCS_NO_SUCH_FIELD, ELSEWHERE) == REFUSES(NO_SUCH_FIELD);
    check(right, L"a number that names no field is refused, also where only a reserved bit makes it one");

    const BOOLEAN any = (__readmsr(CAPABILITY_MISCELLANEOUS) & ANY_FIELD_WRITTEN) != 0;

    right = outcome(&VMWRITE, VMCS_EXIT_QUALIFICATION, source) == (any ? DONE : REFUSES(READ_ONLY_FIELD))
        && (!any || field(VMCS_EXIT_QUALIFICATION) == memory[0]);

    check(right, L"the fields that say what an exit was are written where the processor says that they can be");
}

static VOID check_invalidations(VMX_HOST* host, UINT64 pointer)
{
    enum
    {
        ONE_CONTEXT = 1,
        ALL_CONTEXTS = 2,
        ONE_ADDRESS = 0,
        ONE_BUT_GLOBAL = 3,
    };

    prepare_vmx_guest(host, host->guest, 0, 0, 0, 0);

    UINT64 descriptor[2] = {pointer, 0};
    const UINT64 at = (UINT64)descriptor;

    BOOLEAN right = outcome(&INVEPT, ONE_CONTEXT, at) == DONE && outcome(&INVEPT, ALL_CONTEXTS, at) == DONE
        && outcome(&INVEPT, 0, at) == REFUSES(INVALIDATION_OPERAND)
        && outcome(&INVEPT, 3, at) == REFUSES(INVALIDATION_OPERAND)
        && outcome(&INVEPT, 0, ELSEWHERE) == REFUSES(INVALIDATION_OPERAND);

    descriptor[0] = pointer | (1 << 7);

    right = right && outcome(&INVEPT, ONE_CONTEXT, at) == REFUSES(INVALIDATION_OPERAND)
        && outcome(&INVEPT, ALL_CONTEXTS, at) == DONE;

    check(
        right,
        L"INVEPT takes one context and all of them, and refuses another type before it reads its operand, and a "
        L"pointer no guest could be entered with"
    );

    static const struct
    {
        UINT64 type;
        UINT64 identifier;
        UINT64 address;
        BOOLEAN done;
    } cases[] = {
        {ONE_ADDRESS, 5, 0x1000, TRUE},
        {ONE_ADDRESS, 0, 0x1000, FALSE},
        {ONE_ADDRESS, 5, NOT_CANONICAL, FALSE},
        {ONE_CONTEXT, 5, 0, TRUE},
        {ONE_CONTEXT, 0, 0, FALSE},
        {ONE_CONTEXT, 5, NOT_CANONICAL, TRUE},
        {ALL_CONTEXTS, 0, 0, TRUE},
        {ONE_BUT_GLOBAL, 5, 0, TRUE},
        {ONE_BUT_GLOBAL, 0, 0, FALSE},
        {ONE_CONTEXT, 0x10005, 0, FALSE},
        {ALL_CONTEXTS, 1ULL << 63, 0, FALSE},
        {4, 5, 0, FALSE},
    };

    right = TRUE;

    for (UINTN i = 0; i < COUNT(cases); ++i)
    {
        descriptor[0] = cases[i].identifier;
        descriptor[1] = cases[i].address;
        right = right && outcome(&INVVPID, cases[i].type, at) == (cases[i].done ? DONE : REFUSES(INVALIDATION_OPERAND));
    }

    check(
        right,
        L"INVVPID takes its four types, and refuses an identifier of zero or with reserved bits and an address that is "
        L"none where it is asked for one"
    );
}

static UINT64 EFIAPI write_cr0(UINT64 value)
{
    __writecr0(value);
    return 0;
}

static UINT64 EFIAPI write_cr4(UINT64 value)
{
    __writecr4(value);
    return 0;
}

static UINT32 g_register;

static UINT64 EFIAPI read_register(UINT64 index)
{
    return __readmsr((UINT32)index);
}

static UINT64 EFIAPI write_register(UINT64 value)
{
    __writemsr(g_register, value);
    return 0;
}

static VOID check_registers(VMX_HOST* host)
{
    enum
    {
        FEATURE_CONTROL = 0x3A,
        FIRST = 0x480,
        TRUE_CONTROLS = 0x48D,
        FUNCTIONS = 0x491,
        TERTIARY = 0x492,
        LAST = 0x493,

        HAS_TERTIARY = 1U << 17,
        HAS_SECONDARY_EXIT = 1U << 31,
        WRITE_BACK_TYPE = 6,
    };

    FAULT fault;
    const UINT64 cr0 = __readcr0();
    const UINT64 cr4 = __readcr4();

    BOOLEAN right = fault_of(&g_catcher, write_cr0, cr0 & ~0x20ULL, &fault) == 13
        && fault_of(&g_catcher, write_cr0, cr0 & ~1ULL, &fault) == 13
        && fault_of(&g_catcher, write_cr4, cr4 & ~0x2000ULL, &fault) == 13 && __readcr0() == cr0 && __readcr4() == cr4;

    check(right, L"in VMX operation the control registers keep the bits that have to be set there");

    // The bits that are 1 for a hypervisor that does not know them, in the registers for the pins, the processor, the
    // exit and the entry.
    static const UINT32 defaults[] = {0x16, 0x0401E172, 0x36DFF, 0x11FF};
    const UINT64 basic = __readmsr(CAPABILITY_BASIC);

    right = (basic >> 31 & 1) == 0 && (basic >> 32 & 0x1FFF) != 0 && (basic >> 32 & 0x1FFF) <= 0x1000
        && (basic >> 48 & 1) == 0 && (basic >> 50 & 0xF) == WRITE_BACK_TYPE && (basic >> 32 & 0x1FFF) > 8;

    for (UINT32 i = 0; i < COUNT(defaults); ++i)
    {
        const UINT64 plain = __readmsr(FIRST + 1 + i);
        const UINT32 must = (UINT32)plain;
        const UINT32 may = (UINT32)(plain >> 32);

        right = right && (must & ~may) == 0 && (must & defaults[i]) == defaults[i];

        if (host->true_controls)
        {
            const UINT64 exact = __readmsr(TRUE_CONTROLS + i);
            right = right && ((UINT32)exact & ~must) == 0 && (UINT32)(exact >> 32) == may;
        }
    }

    right = right && (UINT32)__readmsr(CAPABILITY_SECONDARY) == 0;

    // The control registers this processor is in VMX operation with.
    right = right && (__readmsr(0x486) & ~cr0) == 0 && (cr0 & ~__readmsr(0x487)) == 0 && (__readmsr(0x488) & ~cr4) == 0
        && (cr4 & ~__readmsr(0x489)) == 0;

    check(
        right,
        L"the capability registers fit each other: what has to be set may be set, and the exact ones ask for no more "
        L"than the plain ones"
    );

    const UINT64 highest = __readmsr(0x48A) >> 1 & 0x1FF;
    UINT64 found = 0;

    prepare_vmx_guest(host, host->guest, 0, 0, 0, 0);

    for (UINT64 kind = 0; kind < 16; ++kind)
    {
        for (UINT64 index = 0; index < 0x200; ++index)
        {
            UINT64 value;

            if (__vmx_vmread((kind >> 2 << 13) | ((kind & 3) << 10) | (index << 1), &value) == 0 && index > found)
            {
                found = index;
            }
        }
    }

    check(found == highest, L"the highest number a field has is the one the processor names");

    const UINT32 processor = (UINT32)(__readmsr(0x482) >> 32);
    const UINT32 exits = (UINT32)(__readmsr(0x483) >> 32);
    const BOOLEAN there[] = {(BOOLEAN)((processor & HAS_TERTIARY) != 0), (BOOLEAN)((exits & HAS_SECONDARY_EXIT) != 0)};

    right = TRUE;

    for (UINT32 i = 0; i < COUNT(there); ++i)
    {
        right = right && (fault_of(&g_catcher, read_register, TERTIARY + i, &fault) == NO_FAULT) == there[i];
    }

    for (g_register = FIRST; g_register <= FUNCTIONS; ++g_register)
    {
        right = right && fault_of(&g_catcher, read_register, g_register, &fault) == NO_FAULT
            && fault_of(&g_catcher, write_register, fault.result, &fault) == 13;
    }

    g_register = FEATURE_CONTROL;
    right = right && fault_of(&g_catcher, write_register, __readmsr(FEATURE_CONTROL), &fault) == 13;

    check(
        right,
        L"they are read only, as is the one the firmware has locked, and those of controls the processor does not have "
        L"are not there"
    );
}

// The controls that make an instruction one the guest has.
static VOID check_enabled(VMX_HOST* host)
{
    // rdtscp; vmcall - invpcid rcx, [rdx]; vmcall - xsaves [rdx]; vmcall - xrstors [rdx]; vmcall
    static const struct
    {
        UINT8 code[8];
        UINT32 control;
        UINT32 leaf;
        UINT32 subleaf;
        UINT32 word;
        UINT32 bit;
    } instructions[] = {
        {{0x0F, 0x01, 0xF9, 0x0F, 0x01, 0xC1}, SECONDARY_RDTSCP, 0x80000001, 0, 3, 27},
        {{0x66, 0x0F, 0x38, 0x82, 0x0A, 0x0F, 0x01, 0xC1}, SECONDARY_INVPCID, 7, 0, 1, 10},
        {{0x0F, 0xC7, 0x2A, 0x0F, 0x01, 0xC1}, SECONDARY_XSAVES, 0xD, 1, 0, 3},
        {{0x0F, 0xC7, 0x1A, 0x0F, 0x01, 0xC1}, SECONDARY_XSAVES, 0xD, 1, 0, 3},
    };

    enum
    {
        CR4_XSAVE = 1U << 18,
        NO_STATES = 0,
        ALL_IDENTIFIERS = 2,
    };

    __declspec(align(64)) UINT8 area[1024];
    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(instructions); ++i)
    {
        int features[4];
        __cpuidex(features, (int)instructions[i].leaf, (int)instructions[i].subleaf);

        const BOOLEAN there = ((UINT32)features[instructions[i].word] >> instructions[i].bit) & 1;
        const BOOLEAN given = (__readmsr(CAPABILITY_SECONDARY) >> 32 & instructions[i].control) != 0;

        right = right && there == given;

        for (UINTN enabled = 0; there && enabled < 2; ++enabled)
        {
            g_system->BootServices->SetMem(area, sizeof(area), 0);

            // The compacted format, for the instruction that reads it.
            area[527] = 0x80;

            new_guest(
                host,
                instructions[i].code,
                sizeof(instructions[i].code),
                0,
                0,
                enabled ? instructions[i].control : SECONDARY_WBINVD,
                0
            );

            __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 6);
            __vmx_vmwrite(VMCS_GUEST_CR4, field(VMCS_GUEST_CR4) | CR4_XSAVE);
            __vmx_vmwrite(VMCS_XSS_EXIT_BITMAP, ~0ULL);

            host->state[STATE_RAX] = NO_STATES;
            host->state[STATE_RCX] = ALL_IDENTIFIERS;
            host->state[STATE_RDX] = (UINT64)area;

            const UINT32 reason = enter_guest(host);

            right = right
                && (enabled ? reason == REASON_VMCALL
                            : reason == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == 0x80000306U
                            && field(VMCS_GUEST_RIP) == (UINT64)host->guest);
        }
    }

    check(
        right,
        L"RDTSCP, INVPCID, XSAVES and XRSTORS are a guest's where the hypervisor gives them to it, and else invalid "
        L"opcodes"
    );
}

static VOID check_counter(VMX_HOST* host, UINT8* bitmaps)
{
    // The guest's time stamp counter, three times: rdtsc into r8, rdtscp into r9, rdmsr into r10; vmcall
    static const UINT8 reads[] = {0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2, 0x4C, 0x8B, 0xC0,
                                  0x0F, 0x01, 0xF9, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2, 0x4C, 0x8B,
                                  0xC8, 0xB9, 0x10, 0x00, 0x00, 0x00, 0x0F, 0x32, 0x48, 0xC1, 0xE2, 0x20,
                                  0x48, 0x0B, 0xC2, 0x4C, 0x8B, 0xD0, 0x0F, 0x01, 0xC1};

    // jmp $
    static const UINT8 spins[] = {0xEB, 0xFE};

    enum
    {
        // The multiplier has 48 bits behind the point.
        ONE_AND_A_HALF_SHIFT = 47,
        PROCESSOR_ID = 0x103,
    };

    const UINT64 offset = 0x123456789ABCULL;

    static const struct
    {
        BOOLEAN offsets;
        BOOLEAN scales;
    } cases[] = {{TRUE, FALSE}, {TRUE, TRUE}, {FALSE, TRUE}, {FALSE, FALSE}};

    const BOOLEAN scaling = (__readmsr(CAPABILITY_SECONDARY) >> 32 & SECONDARY_TSC_SCALING) != 0;
    const UINT64 identifier = __readmsr(PROCESSOR_ID);

    __writemsr(PROCESSOR_ID, 0x77);

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < COUNT(cases); ++i)
    {
        if (cases[i].scales && !scaling)
        {
            continue;
        }

        new_guest(
            host,
            reads,
            sizeof(reads),
            0,
            PROCESSOR_MSR_BITMAPS | (cases[i].offsets ? PROCESSOR_TSC_OFFSET : 0),
            SECONDARY_RDTSCP | (cases[i].scales ? SECONDARY_TSC_SCALING : 0),
            0
        );

        __vmx_vmwrite(VMCS_MSR_BITMAP, (UINT64)bitmaps);
        __vmx_vmwrite(VMCS_TSC_OFFSET, offset);
        __vmx_vmwrite(VMCS_TSC_MULTIPLIER, 3ULL << ONE_AND_A_HALF_SHIFT);

        UINT64 before = __rdtsc();

        right = right && enter_guest(host) == REASON_VMCALL;

        UINT64 after = __rdtsc();

        if (cases[i].offsets)
        {
            before = (cases[i].scales ? before + before / 2 : before) + offset;
            after = (cases[i].scales ? after + after / 2 : after) + offset;
        }

        const UINT64* counts = &host->state[STATE_R8];
        right = right && before <= counts[0] && counts[0] <= counts[1] && counts[1] <= counts[2] && counts[2] <= after;
    }

    __writemsr(PROCESSOR_ID, identifier);

    check(
        right,
        L"the guest's time stamp counter has the hypervisor's offset and multiplier however it is read, and neither "
        L"where the offset is not asked for"
    );

    const UINT32 rate = (UINT32)__readmsr(CAPABILITY_MISCELLANEOUS) & 0x1F;
    const UINT64 count = 2000;

    new_guest(host, spins, sizeof(spins), PIN_TIMER, PROCESSOR_TSC_OFFSET, scaling ? SECONDARY_TSC_SCALING : 0, 0);

    __vmx_vmwrite(VMCS_TSC_OFFSET, offset);

    // A counter that goes 65536 times as fast.
    __vmx_vmwrite(VMCS_TSC_MULTIPLIER, 1ULL << 63);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, count);

    const UINT64 begun = __rdtsc();

    right = enter_guest(host) == REASON_PREEMPTION_TIMER;

    const UINT64 passed = __rdtsc() - begun;

    check(
        right && passed >= (count - 1) << rate && passed < (count << rate) * 4,
        L"the preemption timer counts by the processor's own counter all the same"
    );
}

static VOID check_pause_loop(VMX_HOST* host)
{
    // inc rcx; pause; jmp back
    static const UINT8 tight[] = {0x48, 0xFF, 0xC1, 0xF3, 0x90, 0xEB, 0xF9};

    // pause; mov ecx, 200; dec ecx; jnz; jmp back
    static const UINT8 loose[] = {0xF3, 0x90, 0xB9, 0xC8, 0x00, 0x00, 0x00, 0xFF, 0xC9, 0x75, 0xFC, 0xEB, 0xF3};

    enum
    {
        GAP = 1000,
        WINDOW = 20000,
        TIMER = 20000,
    };

    if ((__readmsr(CAPABILITY_SECONDARY) >> 32 & SECONDARY_PAUSE_LOOP) == 0)
    {
        return;
    }

    UINT64 rounds[2] = {0, 0};
    BOOLEAN right = TRUE;

    for (UINT64 i = 0; i < COUNT(rounds); ++i)
    {
        new_guest(host, tight, sizeof(tight), PIN_TIMER, 0, SECONDARY_PAUSE_LOOP, 0);

        __vmx_vmwrite(VMCS_PAUSE_GAP, GAP);
        __vmx_vmwrite(VMCS_PAUSE_WINDOW, WINDOW << i);
        __vmx_vmwrite(VMCS_PREEMPTION_TIMER, TIMER);

        right = right && enter_guest(host) == REASON_PAUSE && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 3
            && field(VMCS_EXIT_INSTRUCTION_LENGTH) == 2;

        rounds[i] = host->state[STATE_RCX];
    }

    check(
        right && rounds[0] > 1 && rounds[1] > rounds[0] + rounds[0] / 2,
        L"a guest that spins on PAUSE for longer than the hypervisor's window is left at one, and later where the "
        L"window is longer"
    );

    new_guest(host, loose, sizeof(loose), PIN_TIMER, 0, SECONDARY_PAUSE_LOOP, 0);

    __vmx_vmwrite(VMCS_PAUSE_GAP, 1);
    __vmx_vmwrite(VMCS_PAUSE_WINDOW, WINDOW);
    __vmx_vmwrite(VMCS_PREEMPTION_TIMER, TIMER);

    right = enter_guest(host) == REASON_PREEMPTION_TIMER;
    check(right, L"and one that pauses less often than the gap is not");
}

static VOID check_self_interrupt(VMX_HOST* host, UINT8* bitmaps, UINT8* virtual_apic)
{
    // mov ecx, 0x83F; xor edx, edx; wrmsr; vmcall
    static const UINT8 sends[] = {0xB9, 0x3F, 0x08, 0x00, 0x00, 0x33, 0xD2, 0x0F, 0x30, 0x0F, 0x01, 0xC1};

    enum
    {
        VIRTUALIZES = SECONDARY_X2APIC | SECONDARY_APIC_REGISTERS | SECONDARY_VIRTUAL_INTERRUPTS,
        SELF_INTERRUPT = 0x3F0,
        REQUESTED = 0x200,
        SOME_VECTOR = 0x45,
        NO_VECTOR = 5,
    };

    if (((UINT32)(__readmsr(CAPABILITY_SECONDARY) >> 32) & VIRTUALIZES) != VIRTUALIZES)
    {
        return;
    }

    BOOLEAN right = TRUE;

    for (UINTN i = 0; i < 3; ++i)
    {
        static const UINT64 values[] = {SOME_VECTOR, NO_VECTOR, 0x100 | SOME_VECTOR};

        g_system->BootServices->SetMem(virtual_apic, 0x1000, 0);

        new_guest(
            host,
            sends,
            sizeof(sends),
            PIN_INTERRUPTS,
            PROCESSOR_TPR_SHADOW | PROCESSOR_MSR_BITMAPS,
            VIRTUALIZES,
            EXIT_ACKNOWLEDGE
        );

        __vmx_vmwrite(VMCS_MSR_BITMAP, (UINT64)bitmaps);
        __vmx_vmwrite(VMCS_VIRTUAL_APIC, (UINT64)virtual_apic);
        __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 13);

        host->state[STATE_RAX] = values[i];

        const UINT32 reason = enter_guest(host);
        const UINT64 at = field(VMCS_GUEST_RIP) - (UINT64)host->guest;

        switch (i)
        {
        case 0:
            right = right && reason == REASON_VMCALL && field(VMCS_GUEST_INTERRUPT_STATUS) == SOME_VECTOR
                && *(UINT32*)(virtual_apic + REQUESTED + SOME_VECTOR / 32 * 16) == 1U << SOME_VECTOR % 32;

            break;

        case 1:
            right = right && reason == REASON_APIC_WRITE && field(VMCS_EXIT_QUALIFICATION) == SELF_INTERRUPT && at == 9
                && *(UINT32*)(virtual_apic + SELF_INTERRUPT) == NO_VECTOR;

            break;

        default:
            right = right && reason == REASON_EXCEPTION && at == 7;
            break;
        }
    }

    check(
        right,
        L"an interrupt the guest sends itself is requested in its virtual APIC, one with a vector there is none of "
        L"comes out, and reserved bits are a fault"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    VMX_HOST host;
    EFI_PHYSICAL_ADDRESS pages = 0;

    if (!vmx_is_there())
    {
        return;
    }

    enum
    {
        PAGES = 5,
    };

    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, PAGES, &pages);
    g_system->BootServices->SetMem((VOID*)pages, PAGES * 0x1000, 0);

    UINT8* region = (UINT8*)pages;
    UINT8* bitmaps = region + 0x2000;
    UINT8* virtual_apic = region + 0x3000;
    UINT8* tables = region + 0x4000;

    g_code = region + 0x1000;

    _disable();
    start_catching(&g_catcher);
    check_outside(region);

    if (start_vmx(&host))
    {
        check_pointers(&host, region);
        check_fields(&host);

        // Write-back tables of four levels.
        check_invalidations(&host, (UINT64)tables | (3 << 3) | 6);
        check_registers(&host);
        check_enabled(&host);
        check_counter(&host, bitmaps);
        check_pause_loop(&host);
        check_self_interrupt(&host, bitmaps, virtual_apic);
        stop_vmx(&host);
    }

    stop_catching(&g_catcher);
    _enable();
    g_system->BootServices->FreePages(pages, PAGES);
}
