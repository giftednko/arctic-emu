#pragma once

#include "../std_include.hpp"

namespace sogen::cpu_profile
{
    // The processor of the emulated machine, on a backend that interprets instructions for a processor model of its
    // own (x86_cpu::has_emulated_processor). It is an Intel Pentium Gold G5400: Coffee Lake, 2 cores and 4 threads at
    // 3.7 GHz, and no AVX, like every Pentium and Celeron of that family. That is the instruction set the Unicorn
    // backend implements, so everything that describes the processor can agree with what its instructions do:
    //
    // - CPUID, every leaf of it, with the topology and the APIC id of the logical processor a thread runs on;
    // - the processor features Windows publishes in KUSER_SHARED_DATA (IsProcessorFeaturePresent);
    // - the extended state Windows enables (XCR0, GetEnabledXStateFeatures).
    //
    // The backend's own CPUID is not shown to the program: it names an emulator's processor model and has neither
    // caches nor a topology.

    struct cpuid_result
    {
        uint32_t eax{};
        uint32_t ebx{};
        uint32_t ecx{};
        uint32_t edx{};
    };

    struct cpuid_query
    {
        uint32_t leaf{};
        uint32_t subleaf{};

        // The logical processor the thread runs on, and how many of them the machine has.
        uint32_t processor{};
        uint32_t processor_count{1};

        // Whether the machine runs under Hyper-V, as most Windows installations do. Bare metal otherwise.
        bool hypervisor{};
    };

    cpuid_result cpuid(const cpuid_query& query);

    // A model-specific register (RDMSR and WRMSR in ring 0) as the processor has it. The instruction translator keeps
    // the ones that belong to its processor state: the registers of the system call instructions, the segment bases,
    // the memory types and the machine checks. An index the processor does not have faults with #GP(0), on a read and
    // on a write, as do a read of a register that can only be written and a write of one that can only be read.
    enum class msr_kind : uint8_t
    {
        absent,
        translator,
        // Reads give the value last written, the initial value before that.
        read_write,
        read_only,
        write_only,
        // Reads give the count; writes are taken and change nothing.
        counter,
    };

    struct msr_query
    {
        uint32_t index{};
        uint32_t processor{};

        // The time stamp counter, which some of the registers count with.
        uint64_t timestamp_counter{};

        // Whether the machine runs under Hyper-V, whose partition has the synthetic registers of the hypervisor and
        // not the ones of the virtual machine extensions.
        bool hypervisor{};
    };

    struct msr_description
    {
        msr_kind kind{};
        uint64_t value{};
    };

    msr_description describe_msr(const msr_query& query);

    // The initial APIC id of a logical processor. Two threads of a core differ in the lowest bit.
    uint32_t apic_id(uint32_t processor, uint32_t processor_count);
    uint32_t threads_per_core(uint32_t processor_count);

    // How the logical processors make up the machine: one package of cores with two threads each (or one, when the
    // number of processors is odd), numbered so that the threads of a core follow one another.
    uint32_t core_count(uint32_t processor_count);
    uint64_t core_mask(uint32_t core, uint32_t processor_count);
    uint64_t processor_mask(uint32_t processor_count);

    // The processor the n-th thread of a process starts on: the cores first, their second threads after.
    uint32_t spread_processor(uint32_t index, uint32_t processor_count);

    // The caches, as GetLogicalProcessorInformation describes them and as CPUID leaf 4 does.
    struct cache_description
    {
        uint8_t level{};
        uint8_t associativity{};
        uint16_t line_size{};
        uint32_t size{};

        // PROCESSOR_CACHE_TYPE: unified, instruction or data
        uint8_t type{};

        // One for the whole package instead of one per core.
        bool shared{};
    };

    constexpr std::array<cache_description, 4> caches{
        {
            {.level = 1, .associativity = 8, .line_size = 64, .size = 32 * 1024, .type = 2, .shared = false},
            {.level = 1, .associativity = 8, .line_size = 64, .size = 32 * 1024, .type = 1, .shared = false},
            {.level = 2, .associativity = 4, .line_size = 64, .size = 256 * 1024, .type = 0, .shared = false},
            {.level = 3, .associativity = 16, .line_size = 64, .size = 4 * 1024 * 1024, .type = 0, .shared = true},
        },
    };

    // Family, and model and stepping, as SYSTEM_INFO has them (wProcessorLevel and wProcessorRevision).
    constexpr uint16_t processor_level = 6;
    constexpr uint16_t processor_revision = 0x9E0A;

    // How many bits a physical address has (CPUID 0x80000008), which bounds the physical memory the kernel lets
    // drivers name.
    constexpr uint32_t physical_address_bits = 39;

    // The speed of the processor in MHz, as the registry and the processor's control block have it.
    constexpr uint32_t processor_megahertz = 3696;

    // XCR0: Windows enables all the state the processor has, that of the x87, SSE and MPX (its bound registers, and
    // their configuration and status). Nothing uses MPX, so its state stays the initial one.
    constexpr uint64_t enabled_state_components = 0x1B;

    // The area of that state in the compacted format: the legacy area, the header and 64 bytes for each part of MPX.
    constexpr uint32_t compacted_state_size = 0x2C0;

    // CR0 as Windows sets it: protected mode, paging, write protection, alignment mask and native x87 errors. The
    // backend runs without paging and reports the bit itself.
    constexpr uint64_t control_register_0 = 0x80050033;

    // CR4 as Windows sets it on this processor: debugging extensions, page size extensions, physical address
    // extension, machine checks and global pages; FXSAVE, SSE exceptions and XSAVE; and of what CPUID leaf 7 names,
    // FSGSBASE, SMEP and SMAP. The processor has no UMIP.
    constexpr uint64_t control_register_4 = 0x003506F8;

    // SYSTEM_KERNEL_VA_SHADOW_INFORMATION. Speculation on this processor reads what the page tables forbid, so programs
    // run on page tables that leave the kernel out. A backend that runs on the machine's own processor is taken to have
    // one that does not need them.
    constexpr uint32_t kernel_shadow_flags = 0x2B7D;
    constexpr uint32_t no_kernel_shadow_flags = 0x2020;

    // The registers of the system call instructions, and EFER: system calls, long mode and no-execute.
    constexpr uint32_t msr_feature_control = 0x3A;
    constexpr uint32_t msr_efer = 0xC0000080;
    constexpr uint32_t msr_star = 0xC0000081;
    constexpr uint32_t msr_lstar = 0xC0000082;
    constexpr uint32_t msr_cstar = 0xC0000083;
    constexpr uint32_t msr_syscall_mask = 0xC0000084;
    constexpr uint64_t extended_features = 0xD01;

    // Ring 0 code at selector 0x10 on the way in, ring 3 code from 0x23 on the way out.
    constexpr uint64_t syscall_selectors = 0x0023001000000000ULL;

    // What a system call clears in RFLAGS: trap, interrupt, direction and alignment check.
    constexpr uint64_t syscall_flag_mask = 0x4700;

    // The processor features, and the layout of the extended state, that the kernel publishes for this processor.
    void apply(KUSER_SHARED_DATA64& kusd);
}
