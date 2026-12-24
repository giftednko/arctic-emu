#include "efi_vmx.h"

// The way out of a guest: the reason of each exit and what goes with it, what is saved of the guest and what the host
// comes back to (Intel 64 and IA-32 Architectures Software Developer's Manual, volume 3, chapters 25 and 27).

#define VALID          0x80000000U
#define ERROR_CODE     0x800U

#define EFER           0xC0000080U
#define KERNEL_GS_BASE 0xC0000102U
#define AUXILIARY      0xC0000103U

enum
{
    KIND_NMI = 2 << 8,
    KIND_EXCEPTION = 3 << 8,
    KIND_SOFTWARE_INTERRUPT = 4 << 8,
    KIND_PRIVILEGED_SOFTWARE = 5 << 8,
    KIND_SOFTWARE_EXCEPTION = 6 << 8,

    FLAG_TRAP = 1U << 8,
    FLAG_INTERRUPT = 1U << 9,
    FLAG_RESUME = 1U << 16,
};

// The information on an instruction (tables 27-8 to 27-14).
#define SCALE_BY_2       1U
#define SCALE_BY_4       2U
#define SCALE_BY_8       3U
#define REGISTER_1(n)    ((UINT32)(n) << 3)
#define ADDRESS_32       (1U << 7)
#define ADDRESS_64       (2U << 7)
#define IN_REGISTER      (1U << 10)
#define OPERAND_32       (1U << 11)
#define OPERAND_64       (2U << 11)
#define SEGMENT(n)       ((UINT32)(n) << 15)
#define INDEX(n)         ((UINT32)(n) << 18)
#define NO_INDEX         (1U << 22)
#define BASE(n)          ((UINT32)(n) << 23)
#define IDENTITY(n)      ((UINT32)(n) << 28)
#define REGISTER_2(n)    ((UINT32)(n) << 28)

// What of it is defined: of an operand in memory without an index register the scale and the register are not.
#define KNOWN_ADDRESS    (0x380U | IN_REGISTER | SEGMENT(7) | NO_INDEX | BASE(31))
#define KNOWN_INDEX      (KNOWN_ADDRESS | 3U | INDEX(15))
#define KNOWN_REGISTER   (REGISTER_1(15) | IN_REGISTER)
#define KNOWN_REGISTER_2 REGISTER_2(15)
#define KNOWN_IDENTITY   (0xFU << 28 & ~(3U << 30))

enum
{
    SEGMENT_SS = 2,
    SEGMENT_DS = 3,
    SEGMENT_FS = 4,
    SEGMENT_GS = 5,
};

typedef struct
{
    UINT8 code[20];

    // Where in the code the instruction is that is to leave the guest, and the bytes it has.
    UINT8 place;
    UINT8 length;
    UINT32 processor;
    UINT32 processor_2;
    UINT32 field;
    UINT64 value;
    UINT32 reason;
    UINT64 qualification;
    UINT32 information;
    UINT32 known;
} INSTRUCTION;

static UINT64 g_page;

static BOOLEAN leaves_as_told(VMX_HOST* host, const INSTRUCTION* one)
{
    new_guest(host, one->code, sizeof(one->code), 0, one->processor, one->processor_2, 0);

    // The flag that a fault leaves for the instruction it comes back to: an exit for an instruction has it clear.
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_RESUME);

    if (one->field != 0)
    {
        __vmx_vmwrite(one->field, one->value);
    }

    const UINT32 reason = enter_guest(host);

    return reason == one->reason && field(VMCS_EXIT_QUALIFICATION) == one->qualification
        && field(VMCS_GUEST_RIP) == (UINT64)host->guest + one->place
        && field(VMCS_EXIT_INSTRUCTION_LENGTH) == one->length
        && (field(VMCS_EXIT_INSTRUCTION_INFORMATION) & one->known) == one->information
        && (field(VMCS_VECTORING) & VALID) == 0 && (field(VMCS_EXIT_INTERRUPTION) & VALID) == 0
        && (field(VMCS_GUEST_RFLAGS) & FLAG_RESUME) == 0;
}

static BOOLEAN all_leave_as_told(VMX_HOST* host, const INSTRUCTION* cases, UINTN count)
{
    BOOLEAN all = TRUE;

    for (UINTN i = 0; i < count; ++i)
    {
        if (!leaves_as_told(host, &cases[i]))
        {
            print(L"  not so: case ");
            print_hex(i);
            print(L", the exit reason ");
            print_hex(field(VMCS_EXIT_REASON));
            print(L", the qualification ");
            print_hex(field(VMCS_EXIT_QUALIFICATION));
            print(L", the information ");
            print_hex(field(VMCS_EXIT_INSTRUCTION_INFORMATION));
            print(L", the length ");
            print_hex(field(VMCS_EXIT_INSTRUCTION_LENGTH));
            print(L"\r\n");
            all = FALSE;
        }
    }

    return all;
}

#define COUNT(cases) (sizeof(cases) / sizeof((cases)[0]))

static VOID check_plain_instructions(VMX_HOST* host)
{
    static const INSTRUCTION always[] = {
        {{0x0F, 0xA2}, 0, 2, 0, 0, 0, 0, REASON_CPUID},
        {{0x0F, 0x08}, 0, 2, 0, 0, 0, 0, REASON_INVD},
        {{0x0F, 0x01, 0xC1}, 0, 3, 0, 0, 0, 0, REASON_VMCALL},
        {{0x0F, 0x01, 0xC2}, 0, 3, 0, 0, 0, 0, REASON_VMLAUNCH},
        {{0x0F, 0x01, 0xC3}, 0, 3, 0, 0, 0, 0, REASON_VMRESUME},
        {{0x0F, 0x01, 0xC4}, 0, 3, 0, 0, 0, 0, REASON_VMXOFF},
        // xor ecx, ecx; mov eax, 1; xor edx, edx; xsetbv
        {{0x33, 0xC9, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x33, 0xD2, 0x0F, 0x01, 0xD1}, 9, 3, 0, 0, 0, 0, REASON_XSETBV},
        // rdmsr and wrmsr, without a bitmap
        {{0xB9, 0x74, 0x01, 0x00, 0x00, 0x0F, 0x32}, 5, 2, 0, 0, 0, 0, REASON_RDMSR},
        {{0xB9, 0x82, 0x00, 0x00, 0xC0, 0x0F, 0x30}, 5, 2, 0, 0, 0, 0, REASON_WRMSR},
    };

    check(
        all_leave_as_told(host, always, COUNT(always)),
        L"the instructions a guest never runs itself leave it, in front of them, with their length and RFLAGS.RF clear"
    );

    static const INSTRUCTION asked[] = {
        {{0xF4}, 0, 1, PROCESSOR_HLT, 0, 0, 0, REASON_HLT},
        // mov ebx, 0x1000; invlpg [rbx + rbx * 2 + 0x10]
        {
            {0xBB, 0x00, 0x10, 0x00, 0x00, 0x0F, 0x01, 0x7C, 0x5B, 0x10},
            5,
            5,
            PROCESSOR_INVLPG,
            0,
            0,
            0,
            REASON_INVLPG,
            0x3010,
        },
        {{0x0F, 0x33}, 0, 2, PROCESSOR_RDPMC, 0, 0, 0, REASON_RDPMC},
        {{0x0F, 0x31}, 0, 2, PROCESSOR_RDTSC, 0, 0, 0, REASON_RDTSC},
        {{0x0F, 0x01, 0xF9}, 0, 3, PROCESSOR_RDTSC, SECONDARY_RDTSCP, 0, 0, REASON_RDTSCP},
        {{0xF3, 0x90}, 0, 2, PROCESSOR_PAUSE, 0, 0, 0, REASON_PAUSE},
        // mov rax, rsp; xor ecx, ecx; xor edx, edx; monitor - and mwait without one, and behind one
        {
            {0x48, 0x8B, 0xC4, 0x33, 0xC9, 0x33, 0xD2, 0x0F, 0x01, 0xC8},
            7,
            3,
            PROCESSOR_MONITOR,
            0,
            0,
            0,
            REASON_MONITOR,
        },
        {{0x33, 0xC9, 0x33, 0xD2, 0x0F, 0x01, 0xC9}, 4, 3, PROCESSOR_MWAIT, 0, 0, 0, REASON_MWAIT, 0},
        {
            {0x48, 0x8B, 0xC4, 0x33, 0xC9, 0x33, 0xD2, 0x0F, 0x01, 0xC8, 0x0F, 0x01, 0xC9},
            10,
            3,
            PROCESSOR_MWAIT,
            0,
            0,
            0,
            REASON_MWAIT,
            1,
        },
        {{0x0F, 0x09}, 0, 2, 0, SECONDARY_WBINVD, 0, 0, REASON_WBINVD},
        // wbnoinvd, which a processor without it takes for wbinvd
        {{0xF3, 0x0F, 0x09}, 0, 3, 0, SECONDARY_WBINVD, 0, 0, REASON_WBINVD},
    };

    check(all_leave_as_told(host, asked, COUNT(asked)), L"and so do those the host has asked for");
}

static VOID check_operands(VMX_HOST* host)
{
    static const INSTRUCTION structures[] = {
        // vmclear [r9 + r10 * 8 + 0x12345678]
        {
            {0x66, 0x43, 0x0F, 0xC7, 0xB4, 0xD1, 0x78, 0x56, 0x34, 0x12},
            0,
            10,
            0,
            0,
            0,
            0,
            REASON_VMCLEAR,
            0x12345678,
            SCALE_BY_8 | ADDRESS_64 | SEGMENT(SEGMENT_DS) | INDEX(10) | BASE(9),
            KNOWN_INDEX,
        },
        // vmptrld fs:[rsp - 8]
        {
            {0x64, 0x0F, 0xC7, 0x74, 0x24, 0xF8},
            0,
            6,
            0,
            0,
            0,
            0,
            REASON_VMPTRLD,
            (UINT64)-8,
            ADDRESS_64 | SEGMENT(SEGMENT_FS) | NO_INDEX | BASE(4),
            KNOWN_ADDRESS,
        },
        // vmptrst [ebx + 4]
        {
            {0x67, 0x0F, 0xC7, 0x7B, 0x04},
            0,
            5,
            0,
            0,
            0,
            0,
            REASON_VMPTRST,
            4,
            ADDRESS_32 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(3),
            KNOWN_ADDRESS,
        },
        // vmxon gs:[r13]
        {
            {0x65, 0xF3, 0x41, 0x0F, 0xC7, 0x75, 0x00},
            0,
            7,
            0,
            0,
            0,
            0,
            REASON_VMXON,
            0,
            ADDRESS_64 | SEGMENT(SEGMENT_GS) | NO_INDEX | BASE(13),
            KNOWN_ADDRESS,
        },
        // vmread [rax + rcx * 4], r11 - the register that names the field is the second
        {
            {0x44, 0x0F, 0x78, 0x1C, 0x88},
            0,
            5,
            0,
            0,
            0,
            0,
            REASON_VMREAD,
            0,
            SCALE_BY_4 | ADDRESS_64 | SEGMENT(SEGMENT_DS) | INDEX(1) | BASE(0) | REGISTER_2(11),
            KNOWN_INDEX | KNOWN_REGISTER_2,
        },
        // vmread r14, rdi; vmwrite r9, rbp
        {
            {0x41, 0x0F, 0x78, 0xFE},
            0,
            4,
            0,
            0,
            0,
            0,
            REASON_VMREAD,
            0,
            REGISTER_1(14) | IN_REGISTER | REGISTER_2(7),
            KNOWN_REGISTER | KNOWN_REGISTER_2,
        },
        {
            {0x44, 0x0F, 0x79, 0xCD},
            0,
            4,
            0,
            0,
            0,
            0,
            REASON_VMWRITE,
            0,
            REGISTER_1(5) | IN_REGISTER | REGISTER_2(9),
            KNOWN_REGISTER | KNOWN_REGISTER_2,
        },
        // invept rcx, [rdx]; invvpid r8, [rdx + 0x20]
        {
            {0x66, 0x0F, 0x38, 0x80, 0x0A},
            0,
            5,
            0,
            0,
            0,
            0,
            REASON_INVEPT,
            0,
            ADDRESS_64 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(2) | REGISTER_2(1),
            KNOWN_ADDRESS | KNOWN_REGISTER_2,
        },
        {
            {0x66, 0x44, 0x0F, 0x38, 0x81, 0x42, 0x20},
            0,
            7,
            0,
            0,
            0,
            0,
            REASON_INVVPID,
            0x20,
            ADDRESS_64 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(2) | REGISTER_2(8),
            KNOWN_ADDRESS | KNOWN_REGISTER_2,
        },
        // invpcid rsi, [rbp - 0x10], where invlpg leaves the guest
        {
            {0x66, 0x0F, 0x38, 0x82, 0x75, 0xF0},
            0,
            6,
            PROCESSOR_INVLPG,
            SECONDARY_INVPCID,
            0,
            0,
            REASON_INVPCID,
            (UINT64)-0x10,
            ADDRESS_64 | SEGMENT(SEGMENT_SS) | NO_INDEX | BASE(5) | REGISTER_2(6),
            KNOWN_ADDRESS | KNOWN_REGISTER_2,
        },
    };

    check(
        all_leave_as_told(host, structures, COUNT(structures)),
        L"the instructions of VMX in a guest come with their operand: the displacement, the segment, the registers and "
        L"the sizes"
    );

    static const INSTRUCTION tables[] = {
        // sgdt [rbx + 8]; sidt [r12]; lgdt [rbp - 16]; lidt [rax + rax * 2]
        {
            {0x0F, 0x01, 0x43, 0x08},
            0,
            4,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_DESCRIPTOR_TABLE,
            8,
            ADDRESS_64 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(3) | IDENTITY(0),
            KNOWN_ADDRESS | KNOWN_IDENTITY,
        },
        {
            {0x41, 0x0F, 0x01, 0x0C, 0x24},
            0,
            5,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_DESCRIPTOR_TABLE,
            0,
            ADDRESS_64 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(12) | IDENTITY(1),
            KNOWN_ADDRESS | KNOWN_IDENTITY,
        },
        {
            {0x0F, 0x01, 0x55, 0xF0},
            0,
            4,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_DESCRIPTOR_TABLE,
            (UINT64)-16,
            ADDRESS_64 | SEGMENT(SEGMENT_SS) | NO_INDEX | BASE(5) | IDENTITY(2),
            KNOWN_ADDRESS | KNOWN_IDENTITY,
        },
        {
            {0x0F, 0x01, 0x1C, 0x40},
            0,
            4,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_DESCRIPTOR_TABLE,
            0,
            SCALE_BY_2 | ADDRESS_64 | SEGMENT(SEGMENT_DS) | INDEX(0) | BASE(0) | IDENTITY(3),
            KNOWN_INDEX | KNOWN_IDENTITY,
        },
        // sldt r15d; str [rsi]; lldt r8w; ltr [rdi + 2]
        {
            {0x41, 0x0F, 0x00, 0xC7},
            0,
            4,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_TASK_REGISTER,
            0,
            REGISTER_1(15) | IN_REGISTER | IDENTITY(0),
            KNOWN_REGISTER | KNOWN_IDENTITY,
        },
        {
            {0x0F, 0x00, 0x0E},
            0,
            3,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_TASK_REGISTER,
            0,
            ADDRESS_64 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(6) | IDENTITY(1),
            KNOWN_ADDRESS | KNOWN_IDENTITY,
        },
        {
            {0x41, 0x0F, 0x00, 0xD0},
            0,
            4,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_TASK_REGISTER,
            0,
            REGISTER_1(8) | IN_REGISTER | IDENTITY(2),
            KNOWN_REGISTER | KNOWN_IDENTITY,
        },
        {
            {0x0F, 0x00, 0x5F, 0x02},
            0,
            4,
            0,
            SECONDARY_DESCRIPTOR_TABLES,
            0,
            0,
            REASON_TASK_REGISTER,
            2,
            ADDRESS_64 | SEGMENT(SEGMENT_DS) | NO_INDEX | BASE(7) | IDENTITY(3),
            KNOWN_ADDRESS | KNOWN_IDENTITY,
        },
        // rdrand r13; rdrand cx; rdseed esi
        {
            {0x49, 0x0F, 0xC7, 0xF5},
            0,
            4,
            0,
            SECONDARY_RDRAND,
            0,
            0,
            REASON_RDRAND,
            0,
            REGISTER_1(13) | OPERAND_64,
            REGISTER_1(15) | 0x1800,
        },
        {
            {0x66, 0x0F, 0xC7, 0xF1},
            0,
            4,
            0,
            SECONDARY_RDRAND,
            0,
            0,
            REASON_RDRAND,
            0,
            REGISTER_1(1),
            REGISTER_1(15) | 0x1800,
        },
        {
            {0x0F, 0xC7, 0xFE},
            0,
            3,
            0,
            SECONDARY_RDSEED,
            0,
            0,
            REASON_RDSEED,
            0,
            REGISTER_1(6) | OPERAND_32,
            REGISTER_1(15) | 0x1800,
        },
    };

    check(
        all_leave_as_told(host, tables, COUNT(tables)),
        L"and so do those of the descriptor tables, which say which of the four they are, and those of the random "
        L"numbers"
    );
}

static VOID check_registers(VMX_HOST* host)
{
    static const INSTRUCTION moves[] = {
        // mov cr3, r9; mov rdi, cr3; mov cr8, r12; mov rsi, cr8
        {{0x41, 0x0F, 0x22, 0xD9}, 0, 4, PROCESSOR_CR3_LOAD, 0, 0, 0, REASON_CONTROL_REGISTER, 0x903},
        {{0x0F, 0x20, 0xDF}, 0, 3, PROCESSOR_CR3_STORE, 0, 0, 0, REASON_CONTROL_REGISTER, 0x713},
        {{0x45, 0x0F, 0x22, 0xC4}, 0, 4, PROCESSOR_CR8_LOAD, 0, 0, 0, REASON_CONTROL_REGISTER, 0xC08},
        {{0x44, 0x0F, 0x20, 0xC6}, 0, 4, PROCESSOR_CR8_STORE, 0, 0, 0, REASON_CONTROL_REGISTER, 0x618},
        // mov dr3, r10; mov rbx, dr7
        {{0x41, 0x0F, 0x23, 0xDA}, 0, 4, PROCESSOR_MOV_DR, 0, 0, 0, REASON_DEBUG_REGISTER, 0xA03},
        {{0x0F, 0x21, 0xFB}, 0, 3, PROCESSOR_MOV_DR, 0, 0, 0, REASON_DEBUG_REGISTER, 0x317},
        // mov rax, cr0; xor eax, 0x20; mov cr0, rax - of a bit the host has
        {
            {0x0F, 0x20, 0xC0, 0x83, 0xF0, 0x20, 0x0F, 0x22, 0xC0},
            6,
            3,
            0,
            0,
            VMCS_CR0_MASK,
            0x20,
            REASON_CONTROL_REGISTER,
            0,
        },
        // mov rbx, cr4; xor ebx, 0x2000; mov cr4, rbx
        {
            {0x0F, 0x20, 0xE3, 0x81, 0xF3, 0x00, 0x20, 0x00, 0x00, 0x0F, 0x22, 0xE3},
            9,
            3,
            0,
            0,
            VMCS_CR4_MASK,
            0x2000,
            REASON_CONTROL_REGISTER,
            0x304,
        },
        // mov ax, 0xB; lmsw ax - with a bit set that the shadow has clear
        {{0x66, 0xB8, 0x0B, 0x00, 0x0F, 0x01, 0xF0}, 4, 3, 0, 0, VMCS_CR0_MASK, 2, REASON_CONTROL_REGISTER, 0xB0030},
    };

    BOOLEAN right = all_leave_as_told(host, moves, COUNT(moves));

    // lmsw [rsp], where the stack begins behind which the code is; clts of a bit the host shows set
    static const INSTRUCTION from_memory = {
        {0x0F, 0x01, 0x34, 0x24},
        0,
        4,
        0,
        0,
        VMCS_CR0_MASK,
        2,
        REASON_CONTROL_REGISTER,
        0x010F0070,
    };

    right = right && leaves_as_told(host, &from_memory) && field(VMCS_GUEST_LINEAR) == (UINT64)host->stack;

    // clts; vmcall
    static const UINT8 clears[] = {0x0F, 0x06, 0x0F, 0x01, 0xC1};
    new_guest(host, clears, sizeof(clears), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_CR0_MASK, 8);
    __vmx_vmwrite(VMCS_CR0_SHADOW, 8);
    right = right && enter_guest(host) == REASON_CONTROL_REGISTER && field(VMCS_EXIT_QUALIFICATION) == 0x20;
    __vmx_vmwrite(VMCS_CR0_SHADOW, 0);
    right = right && enter_guest(host) == REASON_VMCALL;

    check(
        right,
        L"a move to or from a control or debug register names the register, the direction and the other operand, LMSW "
        L"its value and CLTS nothing"
    );

    // mov cr3, rax; mov rax, cr4; vmcall
    static const UINT8 loads[] = {0x0F, 0x22, 0xD8, 0x0F, 0x20, 0xE0, 0x0F, 0x01, 0xC1};
    new_guest(host, loads, sizeof(loads), 0, PROCESSOR_CR3_LOAD, 0, 0);
    host->state[0] = __readcr3();

    __vmx_vmwrite(VMCS_CR3_TARGET_COUNT, 3);
    __vmx_vmwrite(VMCS_CR3_TARGET + 4, __readcr3());
    __vmx_vmwrite(VMCS_CR4_MASK, 0x2000);

    check(
        enter_guest(host) == REASON_VMCALL && host->state[0] == (__readcr4() & ~0x2000ULL),
        L"CR3 takes a value the host has listed without an exit, and the guest reads the shadow of a bit that is its "
        L"host's"
    );
}

static VOID check_ports(VMX_HOST* host)
{
    static const INSTRUCTION ports[] = {
        // mov edx, 0x1234; in eax, dx - out 0x80, al
        {{0xBA, 0x34, 0x12, 0x00, 0x00, 0xED}, 5, 1, PROCESSOR_IO, 0, 0, 0, REASON_IO, 0x1234000B},
        {{0xE6, 0x80}, 0, 2, PROCESSOR_IO, 0, 0, 0, REASON_IO, 0x00800040},
        // mov edx, 0x3F8; mov esi, 0x5000; mov ecx, 3; rep outsw
        {
            {0xBA,
             0xF8,
             0x03,
             0x00,
             0x00,
             0xBE,
             0x00,
             0x50,
             0x00,
             0x00,
             0xB9,
             0x03,
             0x00,
             0x00,
             0x00,
             0xF3,
             0x66,
             0x6F},
            15,
            3,
            PROCESSOR_IO,
            0,
            0,
            0,
            REASON_IO,
            0x03F80031,
            ADDRESS_64 | SEGMENT(SEGMENT_DS),
            0x380 | SEGMENT(7),
        },
    };

    BOOLEAN right = all_leave_as_told(host, ports, COUNT(ports)) && field(VMCS_GUEST_LINEAR) == 0x5000;

    // mov edx, 0x3F8; mov edi, 0x6000; insb
    static const INSTRUCTION into_memory = {
        {0xBA, 0xF8, 0x03, 0x00, 0x00, 0xBF, 0x00, 0x60, 0x00, 0x00, 0x6C},
        10,
        1,
        PROCESSOR_IO,
        0,
        0,
        0,
        REASON_IO,
        0x03F80018,
        ADDRESS_64,
        0x380,
    };

    right = right && leaves_as_told(host, &into_memory) && field(VMCS_GUEST_LINEAR) == 0x6000;
    check(right, L"an access to a port comes with the port, its size and direction, and a string with its address");

    // mov dx, ax; in eax, dx; vmcall
    static const UINT8 reads[] = {0x66, 0x8B, 0xD0, 0xED, 0x0F, 0x01, 0xC1};

    // The port, the bit set in the two bitmaps, or none, and whether the read leaves the guest.
    static const UINT32 places[][3] = {
        {0x70, 0xFFFFFFFF, FALSE},
        {0x70, 0x73, TRUE},
        {0x70, 0x74, FALSE},
        {0x8070, 0x8071, TRUE},
        {0xFFFE, 0xFFFFFFFF, TRUE},
    };

    UINT8* maps = (UINT8*)g_page;
    BOOLEAN each = TRUE;

    for (UINTN i = 0; i < COUNT(places); ++i)
    {
        g_system->BootServices->SetMem(maps, 0x2000, 0);

        if (places[i][1] != 0xFFFFFFFF)
        {
            maps[places[i][1] / 8] = (UINT8)(1U << (places[i][1] % 8));
        }

        new_guest(host, reads, sizeof(reads), 0, PROCESSOR_IO_BITMAPS, 0, 0);
        host->state[0] = places[i][0];
        __vmx_vmwrite(VMCS_IO_BITMAP_A, g_page);
        __vmx_vmwrite(VMCS_IO_BITMAP_B, g_page + 0x1000);
        each = each && enter_guest(host) == (UINT32)(places[i][2] ? REASON_IO : REASON_VMCALL);
    }

    check(
        each,
        L"with the two bitmaps an access leaves the guest for any port of it that is marked, and where it runs over "
        L"the last one"
    );

    // mov ecx, eax; rdmsr; vmcall - and with wrmsr behind the read
    static const UINT8 reads_register[] = {0x8B, 0xC8, 0x0F, 0x32, 0x0F, 0x01, 0xC1};
    static const UINT8 writes_register[] = {0x8B, 0xC8, 0x33, 0xC0, 0x33, 0xD2, 0x0F, 0x30, 0x0F, 0x01, 0xC1};

    enum
    {
        SYSENTER_CS = 0x174,
        READS_LOW = 0,
        READS_HIGH = 0x400,
        WRITES_LOW = 0x800,
        WRITES_HIGH = 0xC00,
    };

    static const struct
    {
        UINT32 number;
        UINT32 part;
        BOOLEAN write;
    } registers[] = {
        {SYSENTER_CS, READS_LOW, FALSE},
        {KERNEL_GS_BASE, READS_HIGH, FALSE},
        {SYSENTER_CS, WRITES_LOW, TRUE},
        {KERNEL_GS_BASE, WRITES_HIGH, TRUE},
    };

    each = TRUE;

    for (UINTN i = 0; i < COUNT(registers); ++i)
    {
        const UINT32 bit = registers[i].number & 0x1FFF;
        const UINT8* code = registers[i].write ? writes_register : reads_register;
        const UINTN size = registers[i].write ? sizeof(writes_register) : sizeof(reads_register);

        for (UINTN marked = 0; marked < 2; ++marked)
        {
            // Every register is marked but this one, or this one alone.
            g_system->BootServices->SetMem(maps, 0x1000, marked ? 0 : 0xFF);
            maps[registers[i].part + bit / 8] ^= (UINT8)(1U << (bit % 8));
            new_guest(host, code, size, 0, PROCESSOR_MSR_BITMAPS, 0, 0);
            host->state[0] = registers[i].number;
            __vmx_vmwrite(VMCS_MSR_BITMAP, g_page);

            each = each
                && enter_guest(host)
                    == (UINT32)(!marked                  ? REASON_VMCALL
                                    : registers[i].write ? REASON_WRMSR
                                                         : REASON_RDMSR);
        }
    }

    g_system->BootServices->SetMem(maps, 0x1000, 0);
    new_guest(host, reads_register, sizeof(reads_register), 0, PROCESSOR_MSR_BITMAPS, 0, 0);
    host->state[0] = 0x2000;
    __vmx_vmwrite(VMCS_MSR_BITMAP, g_page);

    check(
        each && enter_guest(host) == REASON_RDMSR,
        L"with the bitmap of the registers RDMSR and WRMSR leave the guest for those that are marked, and for those it "
        L"has no place for"
    );
}

static UINT32 run_with_exceptions(VMX_HOST* host, const UINT8* code, UINTN size, UINT32 exceptions)
{
    new_guest(host, code, size, 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, exceptions);

    return enter_guest(host);
}

static BOOLEAN is_exception(UINT32 reason, UINT32 information, UINT64 place)
{
    return reason == REASON_EXCEPTION && field(VMCS_EXIT_INTERRUPTION) == (VALID | information)
        && field(VMCS_GUEST_RIP) == place && (field(VMCS_VECTORING) & VALID) == 0;
}

static VOID check_exceptions(VMX_HOST* host)
{
    const UINT64 guest = (UINT64)host->guest;

    // ud2; xor ecx, ecx and div ecx; mov ax, 0x1238 and mov ds, ax
    static const UINT8 invalid[] = {0x0F, 0x0B};
    static const UINT8 divides[] = {0x33, 0xC9, 0xF7, 0xF1};
    static const UINT8 selects[] = {0x66, 0xB8, 0x38, 0x12, 0x66, 0x8E, 0xD8};

    BOOLEAN right = is_exception(
                        run_with_exceptions(host, invalid, sizeof(invalid), 1U << 6), KIND_EXCEPTION | 6, guest
                    )
        && (field(VMCS_GUEST_RFLAGS) & FLAG_RESUME) != 0;

    right = right
        && is_exception(run_with_exceptions(host, divides, sizeof(divides), 1U << 0), KIND_EXCEPTION | 0, guest + 2);

    right = right
        && is_exception(
                run_with_exceptions(host, selects, sizeof(selects), 1U << 13),
                KIND_EXCEPTION | ERROR_CODE | 13,
                guest + 4
        )
        && field(VMCS_EXIT_INTERRUPTION_ERROR) == 0x1238;

    check(
        right,
        L"an exception the host asked for comes with its vector, its kind and its error code, and with RFLAGS.RF as a "
        L"fault has it"
    );

    // mov rbx, 0x100000001234; mov byte [rbx], 1
    static const UINT8 writes[] = {0x48, 0xBB, 0x34, 0x12, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0xC6, 0x03, 0x01};
    const UINT64 kept = __readcr2();

    right = is_exception(
                run_with_exceptions(host, writes, sizeof(writes), 1U << 14),
                KIND_EXCEPTION | ERROR_CODE | 14,
                guest + 10
            )
        && field(VMCS_EXIT_INTERRUPTION_ERROR) == 2 && field(VMCS_EXIT_QUALIFICATION) == 0x100000001234ULL
        && __readcr2() == kept;

    // The bit of the bitmap, the mask and the match, and whether a write to a missing page leaves the guest.
    static const UINT32 filters[][4] = {
        {1, 2, 2, TRUE},
        {1, 1, 1, FALSE},
        {0, 1, 1, TRUE},
        {0, 2, 2, FALSE},
        {0, 0, 0, FALSE},
    };

    for (UINTN i = 0; i < COUNT(filters); ++i)
    {
        new_guest(host, writes, sizeof(writes), 0, 0, 0, 0);

        // Without the exit the guest's own fault finds no table to be delivered through.
        __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, 0);
        __vmx_vmwrite(VMCS_EXCEPTIONS, filters[i][0] << 14);
        __vmx_vmwrite(VMCS_PAGE_FAULT_MASK, filters[i][1]);
        __vmx_vmwrite(VMCS_PAGE_FAULT_MATCH, filters[i][2]);

        right = right && enter_guest(host) == (UINT32)(filters[i][3] ? REASON_EXCEPTION : REASON_TRIPLE_FAULT);
    }

    check(right, L"a page fault has its address for a qualification and leaves CR2, and is chosen by its error code");

    // int3, rep int3, data16 int3; int1, data16 int1; int 3
    static const struct
    {
        UINT8 code[2];
        UINT32 length;
        UINT32 information;
    } breaks[] = {
        {{0xCC}, 1, KIND_SOFTWARE_EXCEPTION | 3},
        {{0xF3, 0xCC}, 2, KIND_SOFTWARE_EXCEPTION | 3},
        {{0x66, 0xCC}, 2, KIND_SOFTWARE_EXCEPTION | 3},
        {{0xF1}, 1, KIND_PRIVILEGED_SOFTWARE | 1},
        {{0x66, 0xF1}, 2, KIND_PRIVILEGED_SOFTWARE | 1},
    };

    static const UINT8 interrupts[] = {0xCD, 3};

    right = TRUE;

    for (UINTN i = 0; i < COUNT(breaks); ++i)
    {
        const UINT32 reason = run_with_exceptions(host, breaks[i].code, breaks[i].length, (1U << 3) | (1U << 1));

        right = right && is_exception(reason, breaks[i].information, guest)
            && field(VMCS_EXIT_INSTRUCTION_LENGTH) == breaks[i].length;
    }

    new_guest(host, interrupts, sizeof(interrupts), 0, 0, 0, 0);
    handle_with_calls(host, (UINT8*)g_page);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 3);
    right = right && is_handling(host, enter_guest(host), 3);

    check(
        right,
        L"INT3 is an exception of software and INT1 a privileged one, as long as they are with their prefixes and with "
        L"the place of the instruction, and INT 3 is an interrupt the host is not asked about"
    );

    // nop; nop - with the trap flag; and one with a breakpoint on the second
    static const UINT8 steps[] = {0x90, 0x90, 0x90};
    const UINT64 debug_status = __readdr(6);

    new_guest(host, steps, sizeof(steps), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_TRAP);

    right = is_exception(enter_guest(host), KIND_EXCEPTION | 1, guest + 1)
        && field(VMCS_EXIT_QUALIFICATION) == 1U << 14;

    new_guest(host, steps, sizeof(steps), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_DEBUG);
    __writedr(2, guest + 1);
    __vmx_vmwrite(VMCS_GUEST_DR7, 0x400 | (1U << 4));

    right = right && is_exception(enter_guest(host), KIND_EXCEPTION | 1, guest + 1)
        && (field(VMCS_EXIT_QUALIFICATION) & 0x600F) == 4 && (field(VMCS_GUEST_RFLAGS) & FLAG_RESUME) == 0;

    __writedr(2, 0);

    // mov rax, dr0; vmcall - with the debug registers guarded
    static const UINT8 guarded[] = {0x0F, 0x21, 0xC0, 0x0F, 0x01, 0xC1};
    new_guest(host, guarded, sizeof(guarded), 0, 0, 0, 0);

    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 1);
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_DEBUG);
    __vmx_vmwrite(VMCS_GUEST_DR7, 0x400 | (1U << 13));

    right = right && is_exception(enter_guest(host), KIND_EXCEPTION | 1, guest)
        && field(VMCS_EXIT_QUALIFICATION) == 1U << 13;

    check(
        right && __readdr(6) == debug_status,
        L"a debug exception has for a qualification what DR6 would have said, which stays as it was: a step, a "
        L"breakpoint, a guarded register"
    );
}

typedef struct
{
    UINT8 code[4];

    // An event of the entry instead, or 0.
    UINT32 event;
    UINT32 vector;
    UINT32 vectoring;
    UINT32 length;

    // Whether the event is one of the program's making, and the error code of the fault has the bit for the others
    // clear.
    BOOLEAN of_program;
} DELIVERY;

static VOID check_delivery(VMX_HOST* host)
{
    static const DELIVERY deliveries[] = {
        // int 0x40; int 3; int3; rep int3; int1; ud2
        {{0xCD, 0x40}, 0, 0x40, KIND_SOFTWARE_INTERRUPT | 0x40, 2, TRUE},
        {{0xCD, 3}, 0, 3, KIND_SOFTWARE_INTERRUPT | 3, 2, TRUE},
        {{0xCC}, 0, 3, KIND_SOFTWARE_EXCEPTION | 3, 1, TRUE},
        {{0xF3, 0xCC}, 0, 3, KIND_SOFTWARE_EXCEPTION | 3, 2, TRUE},
        {{0xF1}, 0, 1, KIND_PRIVILEGED_SOFTWARE | 1, 1, FALSE},
        {{0x0F, 0x0B}, 0, 6, KIND_EXCEPTION | 6, 0, FALSE},
        // The same of the entry: an interrupt, an NMI, a software interrupt.
        {{0x90}, VALID | 0x41, 0x41, 0x41, 0, FALSE},
        {{0x90}, VALID | KIND_NMI | 2, 2, KIND_NMI | 2, 0, FALSE},
        {{0x90}, VALID | KIND_SOFTWARE_INTERRUPT | 0x42, 0x42, KIND_SOFTWARE_INTERRUPT | 0x42, 2, TRUE},
    };

    DESCRIPTOR_TABLE firmware;
    UINT8* table = (UINT8*)g_page;
    BOOLEAN each = TRUE;
    BOOLEAN each_missing = TRUE;

    __sidt(&firmware);

    for (UINTN i = 0; i < COUNT(deliveries); ++i)
    {
        const DELIVERY* one = &deliveries[i];

        // A gate that is not present: the fault for it leaves the guest.
        g_system->BootServices->CopyMem(table, (VOID*)firmware.Base, 0x1000);
        set_gate(table, one->vector, host->guest, host->code_segment);
        table[one->vector * 16 + 5] &= 0x7F;

        for (UINTN missing = 0; missing < 2; ++missing)
        {
            new_guest(host, one->code, sizeof(one->code), 0, 0, 0, 0);

            __vmx_vmwrite(VMCS_EXCEPTIONS, (1U << 11) | (1U << 14));
            __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, missing ? 0x100000000000ULL : (UINT64)table);
            __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, 0xFFF);
            __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
            __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, one->event);
            __vmx_vmwrite(VMCS_ENTRY_INSTRUCTION_LENGTH, 2);

            const BOOLEAN left = enter_guest(host) == REASON_EXCEPTION
                && field(VMCS_VECTORING) == (VALID | one->vectoring)
                && (one->length == 0 || field(VMCS_EXIT_INSTRUCTION_LENGTH) == one->length)
                && field(VMCS_GUEST_RIP) == (UINT64)host->guest && (field(VMCS_ENTRY_INTERRUPTION) & VALID) == 0;

            if (missing)
            {
                each_missing = each_missing && left
                    && field(VMCS_EXIT_INTERRUPTION) == (VALID | ERROR_CODE | KIND_EXCEPTION | 14)
                    && field(VMCS_EXIT_QUALIFICATION) == 0x100000000000ULL + one->vector * 16;
            }
            else
            {
                each = each && left && field(VMCS_EXIT_INTERRUPTION) == (VALID | ERROR_CODE | KIND_EXCEPTION | 11)
                    && field(VMCS_EXIT_INTERRUPTION_ERROR) == one->vector * 8 + 2 + (one->of_program ? 0U : 1U);
            }
        }
    }

    check(
        each && each_missing,
        L"an exit while an event is delivered says which one it was, of every kind, of the guest's own or of the "
        L"entry, and how long the instruction was that asked for it"
    );

    // The frame of a handler begins at a multiple of 16 and has five words, or six with an error code.
    static const UINT32 with_error_code = (1U << 8) | (1U << 10) | (1U << 11) | (1U << 12) | (1U << 13) | (1U << 14)
        | (1U << 17);

    static const UINT8 nothing[] = {0x90};
    BOOLEAN every_exception = TRUE;

    for (UINT32 vector = 0; vector < 32; ++vector)
    {
        const UINT32 error_code = (with_error_code >> vector) & 1 ? ERROR_CODE : 0;

        new_guest(host, nothing, sizeof(nothing), 0, 0, 0, 0);
        handle_with_calls(host, table);
        __vmx_vmwrite(VMCS_ENTRY_INTERRUPTION, VALID | error_code | KIND_EXCEPTION | vector);
        __vmx_vmwrite(VMCS_ENTRY_ERROR_CODE, 0x5A50);
        every_exception = every_exception && is_handling(host, enter_guest(host), vector);

        const UINT64* frame = (const UINT64*)field(VMCS_GUEST_RSP);

        every_exception = every_exception && (UINT64)frame % 16 == (error_code ? 0U : 8U)
            && (error_code ? frame[0] == 0x5A50 && frame[1] == (UINT64)host->guest : frame[0] == (UINT64)host->guest);
    }

    check(
        every_exception,
        L"an exception of the entry comes to the guest's handler, with an error code where the exception has one"
    );

    // A page fault whose gate is not present is a double fault, which is no delivery of the first; and without a table
    // there is nothing left but the third.
    static const UINT8 writes[] = {0x48, 0xBB, 0x34, 0x12, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0xC6, 0x03, 0x01};

    g_system->BootServices->CopyMem(table, (VOID*)firmware.Base, 0x1000);
    set_gate(table, 14, host->guest, host->code_segment);
    table[14 * 16 + 5] &= 0x7F;
    new_guest(host, writes, sizeof(writes), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 8);
    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, (UINT64)table);

    const BOOLEAN twice = is_exception(enter_guest(host), KIND_EXCEPTION | ERROR_CODE | 8, (UINT64)host->guest + 10)
        && field(VMCS_EXIT_INTERRUPTION_ERROR) == 0;

    new_guest(host, writes, sizeof(writes), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_IDTR_LIMIT, 0);

    check(
        twice && enter_guest(host) == REASON_TRIPLE_FAULT && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 10
            && (field(VMCS_VECTORING) & VALID) == 0 && field(VMCS_GUEST_ACTIVITY) == 0,
        L"a double fault is an exit of its own, and a fault in the delivery of one ends the guest with a triple fault"
    );

    // The error code says that the page fault is not of the program's own making (volume 2A, INT n).
    const UINT8* no_address = (const UINT8*)(1ULL << 47);
    set_gate(table, 8, no_address, host->code_segment);
    set_gate(table, 13, no_address, host->code_segment);
    set_gate(table, 14, no_address, host->code_segment);

    new_guest(host, writes, sizeof(writes), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_EXCEPTIONS, 1U << 13);
    __vmx_vmwrite(VMCS_GUEST_IDTR_BASE, (UINT64)table);

    const BOOLEAN refused = enter_guest(host) == REASON_EXCEPTION && field(VMCS_GUEST_RIP) == (UINT64)host->guest + 10
        && field(VMCS_EXIT_INTERRUPTION) == (VALID | KIND_EXCEPTION | ERROR_CODE | 13)
        && field(VMCS_EXIT_INTERRUPTION_ERROR) == 1
        && field(VMCS_VECTORING) == (VALID | KIND_EXCEPTION | ERROR_CODE | 14);

    __vmx_vmwrite(VMCS_EXCEPTIONS, 0);

    check(
        refused && enter_guest(host) == REASON_TRIPLE_FAULT,
        L"a gate that leads to no canonical address is a general protection fault of the delivery"
    );
}

static VOID check_saved_state(VMX_HOST* host)
{
    // sti; vmcall - and mov eax, ss; mov ss, eax; vmcall
    static const UINT8 behind_sti[] = {0xFB, 0x0F, 0x01, 0xC1};
    static const UINT8 behind_mov_ss[] = {0x8C, 0xD0, 0x8E, 0xD0, 0x0F, 0x01, 0xC1};

    new_guest(host, behind_sti, sizeof(behind_sti), 0, 0, 0, 0);

    BOOLEAN right = enter_guest(host) == REASON_VMCALL && field(VMCS_GUEST_INTERRUPTIBILITY) == 1
        && (field(VMCS_GUEST_RFLAGS) & FLAG_INTERRUPT) != 0;

    new_guest(host, behind_sti, sizeof(behind_sti), 0, 0, 0, 0);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | FLAG_INTERRUPT);
    right = right && enter_guest(host) == REASON_VMCALL && field(VMCS_GUEST_INTERRUPTIBILITY) == 0;
    new_guest(host, behind_mov_ss, sizeof(behind_mov_ss), 0, 0, 0, 0);
    right = right && enter_guest(host) == REASON_VMCALL && field(VMCS_GUEST_INTERRUPTIBILITY) == 2;

    check(
        right,
        L"an exit behind STI or a MOV to SS says what holds events back, and STI holds none back where they were let "
        L"in before"
    );

    // xor eax, eax; mov ds, eax; mov es, eax; mov fs, eax; vmcall
    static const UINT8 clears[] = {0x33, 0xC0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xE0, 0x0F, 0x01, 0xC1};

    enum
    {
        UNUSABLE = 1U << 16,
    };

    new_guest(host, clears, sizeof(clears), 0, 0, 0, 0);
    right = enter_guest(host) == REASON_VMCALL;

    // ES, CS, SS, DS, FS, GS, LDTR, TR
    static const UINT32 unusable[] = {TRUE, FALSE, FALSE, TRUE, TRUE, FALSE, TRUE, FALSE};
    static const UINT32 rights[] = {0, 0xA09B, 0xC093, 0, 0, 0xC093, 0, 0x8B};

    for (UINT64 i = 0; i < 8; ++i)
    {
        const UINT64 access = field(VMCS_GUEST_ACCESS + i * 2);

        right = right && (access & ~0xF0FFULL) == (UINT64)(unusable[i] ? UNUSABLE : 0)
            && (unusable[i] || access == rights[i]);

        right = right && (!unusable[i] || field(VMCS_GUEST_SELECTOR + i * 2) == 0);
    }

    check(
        right && enter_guest(host) == REASON_VMCALL,
        L"a segment that cannot be used is saved as one, the others with their rights, and the guest can be entered "
        L"with them again"
    );

    static const UINT8 calls[] = {0x0F, 0x01, 0xC1};

    enum
    {
        DEBUG_CONTROL = 0x1D9,
        BRANCH_STEPS = 2,
    };

    new_guest(host, calls, sizeof(calls), 0, 0, 0, EXIT_SAVE_DEBUG);

    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_DEBUG);
    __vmx_vmwrite(VMCS_GUEST_DR7, 0x402);
    __vmx_vmwrite(VMCS_GUEST_DEBUG_CONTROL, BRANCH_STEPS);
    __vmx_vmwrite(VMCS_GUEST_RFLAGS, 2 | 0x8D5 | FLAG_INTERRUPT);

    right = enter_guest(host) == REASON_VMCALL && field(VMCS_GUEST_DR7) == 0x402
        && field(VMCS_GUEST_DEBUG_CONTROL) == BRANCH_STEPS && field(VMCS_GUEST_RFLAGS) == (2 | 0x8D5 | FLAG_INTERRUPT);

    DESCRIPTOR_TABLE descriptors;
    DESCRIPTOR_TABLE interrupts;

    _sgdt(&descriptors);
    __sidt(&interrupts);

    right = right && __readdr(7) == 0x400 && __readmsr(DEBUG_CONTROL) == 0 && descriptors.Limit == 0xFFFF
        && interrupts.Limit == 0xFFFF && (__readeflags() & FLAG_INTERRUPT) == 0
        && descriptors.Base == field(VMCS_HOST_GDTR_BASE) && interrupts.Base == field(VMCS_HOST_IDTR_BASE);

    check(
        right,
        L"the guest's debug registers and flags are saved, and the host has none of them: DR7, IA32_DEBUGCTL and "
        L"RFLAGS are as a processor leaves them, and the limits of its two tables the largest"
    );
}

static VOID check_loaded_registers(VMX_HOST* host)
{
    enum
    {
        PAT = 0x277,
        BOUNDS = 0xD90,
        SYSTEM_CALL = 1,
    };

    // mov ecx, 0x277; rdmsr; shl rdx, 32; or rax, rdx; vmcall; mov ecx, 0xC0000080; rdmsr; vmcall
    static const UINT8 reads[] = {0xB9, 0x77, 0x02, 0x00, 0x00, 0x0F, 0x32, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x0B, 0xC2,
                                  0x0F, 0x01, 0xC1, 0xB9, 0x80, 0x00, 0x00, 0xC0, 0x0F, 0x32, 0x0F, 0x01, 0xC1};

    const UINT64 pat = __readmsr(PAT);
    const UINT64 efer = __readmsr(EFER);
    UINT8* map = (UINT8*)g_page;

    g_system->BootServices->SetMem(map, 0x1000, 0);

    new_guest(
        host,
        reads,
        sizeof(reads),
        0,
        PROCESSOR_MSR_BITMAPS,
        0,
        EXIT_SAVE_PAT | EXIT_LOAD_PAT | EXIT_SAVE_EFER | EXIT_LOAD_EFER
    );

    __vmx_vmwrite(VMCS_MSR_BITMAP, g_page);
    __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_PAT | ENTRY_LOAD_EFER);
    __vmx_vmwrite(VMCS_GUEST_PAT, 0x0007010600070106ULL);
    __vmx_vmwrite(VMCS_HOST_PAT, 0x0007040600070406ULL);
    __vmx_vmwrite(VMCS_GUEST_EFER, efer ^ SYSTEM_CALL);
    __vmx_vmwrite(VMCS_HOST_EFER, efer);

    BOOLEAN right = enter_guest(host) == REASON_VMCALL && host->state[0] == 0x0007010600070106ULL
        && __readmsr(PAT) == 0x0007040600070406ULL && field(VMCS_GUEST_PAT) == 0x0007010600070106ULL;

    right = right && go_on(host) == REASON_VMCALL && host->state[0] == (efer ^ SYSTEM_CALL) && __readmsr(EFER) == efer
        && field(VMCS_GUEST_EFER) == (efer ^ SYSTEM_CALL);

    __writemsr(PAT, pat);
    __writemsr(EFER, efer);

    // mov ecx, 0xD90; rdmsr; vmcall
    static const UINT8 reads_bounds[] = {0xB9, 0x90, 0x0D, 0x00, 0x00, 0x0F, 0x32, 0x0F, 0x01, 0xC1};

    if ((__readmsr(host->true_controls ? 0x490 : 0x484) >> 32 & ENTRY_LOAD_BOUNDS) != 0)
    {
        new_guest(host, reads_bounds, sizeof(reads_bounds), 0, PROCESSOR_MSR_BITMAPS, 0, EXIT_CLEAR_BOUNDS);

        __vmx_vmwrite(VMCS_MSR_BITMAP, g_page);
        __vmx_vmwrite(VMCS_ENTRY_CONTROLS, field(VMCS_ENTRY_CONTROLS) | ENTRY_LOAD_BOUNDS);
        __vmx_vmwrite(VMCS_GUEST_BOUNDS, 0x5001);

        right = right && enter_guest(host) == REASON_VMCALL && host->state[0] == 0x5001 && __readmsr(BOUNDS) == 0
            && field(VMCS_GUEST_BOUNDS) == 0x5001;
    }

    check(
        right,
        L"the guest has the PAT, EFER and BNDCFGS of its structure, the exit saves them, and the host has its own again"
    );

    // Of the areas the first is loaded for the guest, the second stored of it, and the third loaded for the host.
    UINT64* areas = (UINT64*)(g_page + 0x1000);
    static const UINT8 swaps[] = {0x0F, 0x01, 0xF8, 0x0F, 0x01, 0xC1};
    const UINT64 kernel_base = __readmsr(KERNEL_GS_BASE);
    const UINT64 processor_number = __readmsr(AUXILIARY);

    areas[0] = KERNEL_GS_BASE;
    areas[1] = 0x1111000;
    areas[2] = AUXILIARY;
    areas[3] = 0x33;
    areas[4] = KERNEL_GS_BASE;
    areas[5] = 0;
    areas[6] = AUXILIARY;
    areas[7] = 0;
    areas[8] = KERNEL_GS_BASE;
    areas[9] = 0x2222000;
    areas[10] = AUXILIARY;
    areas[11] = 0x44;

    // swapgs; vmcall
    new_guest(host, swaps, sizeof(swaps), 0, 0, 0, 0);

    __vmx_vmwrite(VMCS_GUEST_BASE + 10, 0x3333000);
    __vmx_vmwrite(VMCS_ENTRY_MSR_LOAD, (UINT64)areas);
    __vmx_vmwrite(VMCS_ENTRY_MSR_LOAD_COUNT, 2);
    __vmx_vmwrite(VMCS_EXIT_MSR_STORE, (UINT64)(areas + 4));
    __vmx_vmwrite(VMCS_EXIT_MSR_STORE_COUNT, 2);
    __vmx_vmwrite(VMCS_EXIT_MSR_LOAD, (UINT64)(areas + 8));
    __vmx_vmwrite(VMCS_EXIT_MSR_LOAD_COUNT, 2);

    right = enter_guest(host) == REASON_VMCALL && field(VMCS_GUEST_BASE + 10) == 0x1111000 && areas[5] == 0x3333000
        && areas[7] == 0x33 && __readmsr(KERNEL_GS_BASE) == 0x2222000 && __readmsr(AUXILIARY) == 0x44;

    __writemsr(KERNEL_GS_BASE, kernel_base);
    __writemsr(AUXILIARY, processor_number);

    check(
        right,
        L"the registers of the three areas are loaded for the guest, stored of it, and loaded for the host, in this "
        L"order"
    );
}

VOID run_checks(EFI_HANDLE image, EFI_LOADED_IMAGE_PROTOCOL* loaded)
{
    (VOID) image;
    (VOID) loaded;

    VMX_HOST host;
    EFI_PHYSICAL_ADDRESS pages = 0;

    enum
    {
        CR4_XSAVE = 1U << 18,
    };

    const UINT64 cr4 = __readcr4();

    if (!vmx_is_there())
    {
        return;
    }

    __writecr4(cr4 | CR4_XSAVE);

    if (!start_vmx(&host))
    {
        __writecr4(cr4);
        return;
    }

    g_system->BootServices->AllocatePages(AllocateAnyPages, EfiLoaderCode, 4, &pages);
    g_system->BootServices->SetMem((VOID*)pages, 4 * 0x1000, 0);
    g_page = pages;

    check_plain_instructions(&host);
    check_operands(&host);
    check_registers(&host);
    check_ports(&host);
    check_exceptions(&host);
    check_delivery(&host);
    check_saved_state(&host);
    check_loaded_registers(&host);

    stop_vmx(&host);
    __writecr4(cr4);
    g_system->BootServices->FreePages(pages, 4);
}
