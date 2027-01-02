#include "../std_include.hpp"
#include "cpu_profile.hpp"

namespace sogen::cpu_profile
{
    namespace
    {
        constexpr uint32_t highest_basic_leaf = 0x16;
        constexpr uint32_t highest_extended_leaf = 0x80000008;
        constexpr uint32_t first_hypervisor_leaf = 0x40000000;
        constexpr uint32_t highest_hypervisor_leaf = 0x4000000C;

        // The hypervisor keeps the virtual machine extensions for itself.
        constexpr uint32_t vmx = 0x00000020;

        // Family 6, model 0x9E, stepping 0xA: Coffee Lake.
        constexpr uint32_t signature = 0x000906EA;
        constexpr std::string_view brand_string = "Intel(R) Pentium(R) Gold G5400 CPU @ 3.70GHz";

        // Leaf 1 ECX: SSE3, PCLMULQDQ, DTES64, MONITOR, DS-CPL, VMX, EIST, TM2, SSSE3, SDBG, CMPXCHG16B, xTPR, PDCM,
        // PCID, SSE4.1, SSE4.2, x2APIC, MOVBE, POPCNT, TSC deadline, AES, XSAVE, OSXSAVE and RDRAND. No FMA, AVX or
        // F16C.
        constexpr uint32_t leaf_1_ecx = 0x4FFAEBBF;
        constexpr uint32_t leaf_1_edx = 0xBFEBFBFF;
        constexpr uint32_t hypervisor_present = 0x80000000;

        // Leaf 7 EBX: FSGSBASE, TSC_ADJUST, SMEP, ERMS, INVPCID, no FPU CS and DS, MPX, RDSEED, ADX, SMAP, CLFLUSHOPT
        // and processor trace. No BMI1, BMI2, AVX2 or TSX; SGX is off in the firmware.
        constexpr uint32_t leaf_7_ebx = 0x029C6683;

        // Leaf 7 EDX: what current microcode adds (SRBDS_CTRL, MD_CLEAR, IBRS, STIBP, L1D_FLUSH, ARCH_CAPABILITIES,
        // SSBD).
        constexpr uint32_t leaf_7_edx = 0xBC000600;

        // The four registers of a leaf, in the order the tables below are written in.
        constexpr cpuid_result registers(const uint32_t eax, const uint32_t ebx, const uint32_t ecx, const uint32_t edx)
        {
            return {.eax = eax, .ebx = ebx, .ecx = ecx, .edx = edx};
        }

        cpuid_result brand_leaf(const uint32_t index)
        {
            std::array<char, 48> text{};
            std::ranges::copy(brand_string, text.begin());

            cpuid_result result{};
            memcpy(&result, text.data() + static_cast<size_t>(index) * 16, sizeof(result));

            return result;
        }

        cpuid_result cache_leaf(const uint32_t subleaf)
        {
            switch (subleaf)
            {
            case 0: // 32 KB of level 1 data, 8 ways, per core
                return registers(0x1C004121, 0x01C0003F, 0x0000003F, 0);
            case 1: // 32 KB of level 1 code, 8 ways, per core
                return registers(0x1C004122, 0x01C0003F, 0x0000003F, 0);
            case 2: // 256 KB of level 2, 4 ways, per core
                return registers(0x1C004143, 0x00C0003F, 0x000003FF, 0);
            case 3: // 4 MB of level 3, 16 ways, shared and inclusive
                return registers(0x1C03C163, 0x03C0003F, 0x00000FFF, 6);
            default:
                return {};
            }
        }

        cpuid_result state_leaf(const uint32_t subleaf)
        {
            switch (subleaf)
            {
            case 0: // x87, SSE and the two MPX components, all of them enabled: 0x440 bytes
                return registers(0x1B, 0x440, 0x440, 0);
            case 1: // XSAVEOPT, XSAVEC, XGETBV with ECX = 1 and XSAVES, which needs 0x2C0 bytes for what is enabled
                return registers(0xF, compacted_state_size, 0, 0);
            case 3: // the MPX bound registers
                return registers(0x40, 0x3C0, 0, 0);
            case 4: // the MPX configuration and status
                return registers(0x40, 0x400, 0, 0);
            default:
                return {};
            }
        }

        cpuid_result basic_leaf(const cpuid_query& query)
        {
            const auto apic = apic_id(query.processor, query.processor_count);

            switch (query.leaf)
            {
            case 0x0: // "GenuineIntel"
                return registers(highest_basic_leaf, 0x756E6547, 0x6C65746E, 0x49656E69);

            case 0x1: // 16 logical processor ids per package, 64 byte cache lines
                return registers(
                    signature,
                    0x00100800 | (apic << 24),
                    query.hypervisor ? (leaf_1_ecx & ~vmx) | hypervisor_present : leaf_1_ecx,
                    leaf_1_edx
                );

            case 0x2:
                return registers(0x76036301, 0x00F0B5FF, 0x00000000, 0x00C30000);

            case 0x4:
                return cache_leaf(query.subleaf);

            case 0x5: // MONITOR and MWAIT: 64 byte lines, the C-states of the platform
                return registers(0x00000040, 0x00000040, 0x00000003, 0x11142120);

            case 0x6: // thermal and power management, with hardware P-states and without Turbo Boost
                return registers(0x000027F5, 0x00000002, 0x00000009, 0);

            case 0x7:
                return query.subleaf == 0 ? registers(0, leaf_7_ebx, 0, leaf_7_edx) : cpuid_result{};

            case 0xA: // performance monitoring version 4: 4 counters of 48 bits, 3 fixed ones
                return registers(0x07300404, 0, 0, 0x00000603);

            case 0xB:
                if (query.subleaf == 0)
                {
                    return registers(1, threads_per_core(query.processor_count), 0x100, apic);
                }

                if (query.subleaf == 1)
                {
                    return registers(4, query.processor_count, 0x201, apic);
                }

                return registers(0, 0, query.subleaf & 0xFF, apic);

            case 0xD:
                return state_leaf(query.subleaf);

            case 0x14: // processor trace
                if (query.subleaf == 0)
                {
                    return registers(1, 0x0000000F, 0x00000007, 0);
                }

                return query.subleaf == 1 ? registers(0x02490002, 0x003F3FFF, 0, 0) : cpuid_result{};

            case 0x15: // the time stamp counter runs at 308/2 times the 24 MHz crystal: 3696 MHz
                return registers(2, 308, 0, 0);

            case 0x16: // 3700 MHz base and maximum, 100 MHz bus
                return registers(3700, 3700, 100, 0);

            default:
                return {};
            }
        }

        cpuid_result extended_leaf(const uint32_t leaf)
        {
            switch (leaf)
            {
            case 0x80000000:
                return registers(highest_extended_leaf, 0, 0, 0);

            case 0x80000001: // LAHF, LZCNT and PREFETCHW; SYSCALL, NX, 1 GB pages, RDTSCP and long mode
                return registers(0, 0, 0x00000121, 0x2C100800);

            case 0x80000002:
            case 0x80000003:
            case 0x80000004:
                return brand_leaf(leaf - 0x80000002);

            case 0x80000006:
                return registers(0, 0, 0x01006040, 0);

            case 0x80000007: // invariant time stamp counter
                return registers(0, 0, 0, 0x00000100);

            case 0x80000008: // 48 virtual address bits
                return registers(0x00003000 | physical_address_bits, 0, 0, 0);

            default:
                return {};
            }
        }

        cpuid_result hypervisor_leaf(const uint32_t leaf)
        {
            switch (leaf)
            {
            // What Microsoft's hypervisor tells the partition that Windows itself runs in on a machine with
            // virtualization-based security: its name and interface, its version, what the partition may do and what
            // the hypervisor recommends, as read on such a machine.
            case 0x40000000: // "Microsoft Hv"
                return registers(highest_hypervisor_leaf, 0x7263694D, 0x666F736F, 0x76482074);

            case 0x40000001: // "Hv#1"
                return registers(0x31237648, 0, 0, 0);

            case 0x40000002:
                return registers(0x000065F4, 0x000A0000, 0x00000009, 0x000025EF);

            case 0x40000003:
                return registers(0x00003FFF, 0x002BB9FF, 0x00000662, 0x77FFFBF6);

            case 0x40000004:
                return registers(0x00940D1C, 0, 0, 0);

            case 0x40000005:
                return registers(0x00000800, 0x00000800, 0x00000BA0, 0);

            case 0x40000006:
                return registers(0x083E00AE, 0x00000030, 0, 0);

            case 0x40000007:
                return registers(0x80000007, 0x0000000B, 0, 0);

            case 0x40000008:
                return registers(0x00100003, 0x00010000, 0, 0);

            default:
                return {};
            }
        }
    }

    uint32_t threads_per_core(const uint32_t processor_count)
    {
        return processor_count % 2 == 0 ? 2 : 1;
    }

    uint32_t apic_id(const uint32_t processor, const uint32_t processor_count)
    {
        // The lowest bit tells the two threads of a core apart, whether the cores have two threads or one.
        return threads_per_core(processor_count) == 2 ? processor : processor * 2;
    }

    uint32_t core_count(const uint32_t processor_count)
    {
        return processor_count / threads_per_core(processor_count);
    }

    uint64_t core_mask(const uint32_t core, const uint32_t processor_count)
    {
        return threads_per_core(processor_count) == 2 ? uint64_t{3} << (core * 2) : uint64_t{1} << core;
    }

    uint64_t processor_mask(const uint32_t processor_count)
    {
        return processor_count >= 64 ? ~uint64_t{0} : (uint64_t{1} << processor_count) - 1;
    }

    uint32_t spread_processor(const uint32_t index, const uint32_t processor_count)
    {
        const auto place = index % processor_count;

        if (threads_per_core(processor_count) != 2)
        {
            return place;
        }

        // 0, 2, 4, ... are the first threads of the cores; 1, 3, 5, ... their second ones.
        const auto first_threads = place * 2;

        return first_threads < processor_count ? first_threads : first_threads - processor_count + 1;
    }

    namespace
    {
        constexpr uint64_t timestamp_megahertz = 3696;

        msr_description fixed(const uint64_t value)
        {
            return {.kind = msr_kind::read_only, .value = value};
        }

        msr_description variable(const uint64_t value = 0)
        {
            return {.kind = msr_kind::read_write, .value = value};
        }

        constexpr msr_description translator{.kind = msr_kind::translator};
        constexpr msr_description write_only{.kind = msr_kind::write_only};
        constexpr msr_description absent{};

        // The synthetic registers of Microsoft's hypervisor that leaf 0x40000003 lets the partition use.
        msr_description hypervisor_msr(const msr_query& query)
        {
            const auto reference_time = query.timestamp_counter * 10 / timestamp_megahertz;

            switch (query.index)
            {
            case 0x40000000: // HV_X64_MSR_GUEST_OS_ID: Windows NT 10.0, build 26100
                return variable(0x0001040A000065F4);

            case 0x40000001: // HV_X64_MSR_HYPERCALL: the hypercall page, enabled
                return variable(0x00000000001FF001);

            case 0x40000002: // HV_X64_MSR_VP_INDEX
                return fixed(query.processor);

            case 0x40000003: // HV_X64_MSR_RESET
                return variable();

            case 0x40000010: // HV_X64_MSR_VP_RUNTIME
            case 0x40000020: // HV_X64_MSR_TIME_REF_COUNT
                return fixed(reference_time);

            case 0x40000021: // HV_X64_MSR_REFERENCE_TSC: the reference page, enabled
                return variable(0x00000000001FE001);

            case 0x40000022: // HV_X64_MSR_TSC_FREQUENCY
                return fixed(timestamp_megahertz * 1000000);

            case 0x40000023: // HV_X64_MSR_APIC_FREQUENCY
                return fixed(200000000);

            case 0x40000070: // HV_X64_MSR_EOI
            case 0x40000084: // HV_X64_MSR_EOM
                return write_only;

            case 0x40000071: // HV_X64_MSR_ICR
            case 0x40000072: // HV_X64_MSR_TPR
            case 0x40000073: // HV_X64_MSR_VP_ASSIST_PAGE
            case 0x40000082: // HV_X64_MSR_SIEFP
            case 0x40000083: // HV_X64_MSR_SIMP
            case 0x40000100: // HV_X64_MSR_CRASH_P0 to P4
            case 0x40000101:
            case 0x40000102:
            case 0x40000103:
            case 0x40000104:
            case 0x40000106: // HV_X64_MSR_REENLIGHTENMENT_CONTROL
            case 0x40000107: // HV_X64_MSR_TSC_EMULATION_CONTROL
            case 0x40000108: // HV_X64_MSR_TSC_EMULATION_STATUS
                return variable();

            case 0x40000080: // HV_X64_MSR_SCONTROL: the synthetic interrupt controller is on
                return variable(1);

            case 0x40000081: // HV_X64_MSR_SVERSION
                return fixed(1);

            case 0x40000105: // HV_X64_MSR_CRASH_CTL: a crash can be reported
                return variable(0x8000000000000000);

            case 0x400000F0: // HV_X64_MSR_GUEST_IDLE
                return fixed(0);

            default:
                break;
            }

            if (query.index >= 0x40000090 && query.index <= 0x4000009F) // HV_X64_MSR_SINT0 to 15, masked
            {
                return variable(0x10000);
            }

            if (query.index >= 0x400000B0 && query.index <= 0x400000B7) // the synthetic timers
            {
                return variable();
            }

            return absent;
        }
    }

    msr_description describe_msr(const msr_query& query)
    {
        const auto index = query.index;

        // The translator's memory types, its machine-check banks (IA32_MCG_CAP has ten), and the bases and the
        // registers of the system call instructions.
        if ((index >= 0x200 && index <= 0x20F) || (index >= 0x268 && index <= 0x26F)
            || (index >= 0x400 && index < 0x400 + 4 * 10) || (index >= 0xC0000080 && index <= 0xC0000084)
            || (index >= 0xC0000100 && index <= 0xC0000103))
        {
            return translator;
        }

        // The last branch records: 32 of them, and what the processor tells of each.
        if ((index >= 0x680 && index <= 0x69F) || (index >= 0x6C0 && index <= 0x6DF)
            || (index >= 0xDC0 && index <= 0xDDF))
        {
            return fixed(0);
        }

        // The registers of the virtual machine extensions, which leaf 1 announces: the processor's own, so that a
        // hypervisor is told what the processor does for it.
        if (index >= 0x480 && index <= 0x491)
        {
            return query.hypervisor ? absent : translator;
        }

        if (index >= 0x40000000 && index <= 0x400001FF)
        {
            return query.hypervisor ? hypervisor_msr(query) : absent;
        }

        const auto energy = query.timestamp_counter >> 15;

        switch (index)
        {
        case 0x00: // IA32_P5_MC_ADDR
        case 0x01: // IA32_P5_MC_TYPE
            return fixed(0);

        case 0x06: // IA32_MONITOR_FILTER_SIZE
            return variable(0x40);

        case 0x10:  // IA32_TIME_STAMP_COUNTER
        case 0xE7:  // IA32_MPERF
        case 0xE8:  // IA32_APERF
        case 0x64E: // MSR_PPERF
            return {.kind = msr_kind::counter, .value = query.timestamp_counter};

        case 0x17: // IA32_PLATFORM_ID: platform 1
            return fixed(uint64_t{1} << 50);

        case 0x1B: // IA32_APIC_BASE: the local APIC at its default address, in xAPIC mode
            return variable(0xFEE00800 | (query.processor == 0 ? 0x100 : 0));

        case 0x34:  // MSR_SMI_COUNT
        case 0x8B:  // IA32_BIOS_SIGN_ID
        case 0xFE:  // IA32_MTRRCAP
        case 0x174: // IA32_SYSENTER_CS, ESP and EIP
        case 0x175:
        case 0x176:
        case 0x179: // IA32_MCG_CAP, STATUS and CTL
        case 0x17A:
        case 0x17B:
        case 0x1A0: // IA32_MISC_ENABLE
        case 0x250: // the fixed-range memory types
        case 0x258:
        case 0x259:
        case 0x277: // IA32_PAT
        case 0x2FF: // IA32_MTRR_DEF_TYPE
        case 0xD90: // IA32_BNDCFGS
        case 0xDA0: // IA32_XSS
            return translator;

        case 0x3A: // IA32_FEATURE_CONTROL: locked, with the virtual machine extensions outside SMX
            return fixed(0x5);

        case 0x3B:  // IA32_TSC_ADJUST
        case 0x48:  // IA32_SPEC_CTRL
        case 0x123: // IA32_MCU_OPT_CTRL
        case 0xC1:  // IA32_PMC0 to 3
        case 0xC2:
        case 0xC3:
        case 0xC4:
        case 0x4C1: // IA32_A_PMC0 to 3
        case 0x4C2:
        case 0x4C3:
        case 0x4C4:
        case 0x186: // IA32_PERFEVTSEL0 to 3
        case 0x187:
        case 0x188:
        case 0x189:
        case 0x19A: // IA32_CLOCK_MODULATION
        case 0x19B: // IA32_THERM_INTERRUPT
        case 0x1AA: // MSR_MISC_PWR_MGMT
        case 0x1B2: // IA32_PACKAGE_THERM_INTERRUPT
        case 0x1C8: // MSR_LBR_SELECT
        case 0x1C9: // MSR_LASTBRANCH_TOS
        case 0x1D9: // IA32_DEBUGCTL
        case 0x1FC: // MSR_POWER_CTL
        case 0x309: // IA32_FIXED_CTR0 to 2
        case 0x30A:
        case 0x30B:
        case 0x38D: // IA32_FIXED_CTR_CTRL
        case 0x38F: // IA32_PERF_GLOBAL_CTRL
        case 0x3F1: // IA32_PEBS_ENABLE
        case 0x3F7: // MSR_PEBS_FRONTEND
        case 0x560: // IA32_RTIT_OUTPUT_BASE
        case 0x561: // IA32_RTIT_OUTPUT_MASK_PTRS
        case 0x570: // IA32_RTIT_CTL
        case 0x571: // IA32_RTIT_STATUS
        case 0x572: // IA32_RTIT_CR3_MATCH
        case 0x580: // IA32_RTIT_ADDR0_A to ADDR1_B
        case 0x581:
        case 0x582:
        case 0x583:
        case 0x600: // IA32_DS_AREA
        case 0x60A: // MSR_PKGC3_IRTL, PKGC6 and PKGC7
        case 0x60B:
        case 0x60C:
        case 0x638: // MSR_PP0_POWER_LIMIT and POLICY
        case 0x63A:
        case 0x640: // MSR_PP1_POWER_LIMIT and POLICY
        case 0x642:
        case 0x6E0: // IA32_TSC_DEADLINE
        case 0x773: // IA32_HWP_INTERRUPT
        case 0xDB0: // IA32_PKG_HDC_CTL, IA32_PM_CTL1 and IA32_THREAD_STALL
        case 0xDB1:
        case 0xDB2:
            return variable();

        case 0x49:  // IA32_PRED_CMD
        case 0x79:  // IA32_BIOS_UPDT_TRIG
        case 0x10B: // IA32_FLUSH_CMD
        case 0x390: // IA32_PERF_GLOBAL_STATUS_RESET
        case 0x391: // IA32_PERF_GLOBAL_STATUS_SET
            return write_only;

        case 0x9B:  // IA32_SMM_MONITOR_CTL
        case 0x10A: // IA32_ARCH_CAPABILITIES
        case 0x1DD: // MSR_LER_FROM_LIP and TO_LIP
        case 0x1DE:
        case 0x38E: // IA32_PERF_GLOBAL_STATUS
        case 0x392: // IA32_PERF_GLOBAL_INUSE
        case 0x3F8: // MSR_PKG_C3_RESIDENCY, C6 and C7
        case 0x3F9:
        case 0x3FA:
        case 0x3FC: // MSR_CORE_C3_RESIDENCY, C6 and C7
        case 0x3FD:
        case 0x3FE:
        case 0x60D: // MSR_PKG_C2_RESIDENCY
        case 0x630: // MSR_PKG_C8_RESIDENCY, C9 and C10
        case 0x631:
        case 0x632:
        case 0x64D: // MSR_PLATFORM_ENERGY_COUNTER
        case 0x64F: // MSR_CORE_PERF_LIMIT_REASONS
        case 0x777: // IA32_HWP_STATUS
            return fixed(0);

        case 0xCE: // MSR_PLATFORM_INFO: 37 times the 100 MHz bus, 8 at the least
            return fixed(0x0008080000002500);

        case 0xE2: // MSR_PKG_CST_CONFIG_CONTROL
            return variable(0x1E000008);

        case 0xE4: // MSR_PMG_IO_CAPTURE_BASE
            return variable(0x00010414);

        case 0x198: // IA32_PERF_STATUS: ratio 37
            return fixed(0x2500);

        case 0x199: // IA32_PERF_CTL
            return variable(0x2500);

        case 0x19C: // IA32_THERM_STATUS and IA32_PACKAGE_THERM_STATUS: valid, 52 degrees below the target
        case 0x1B1:
            return fixed(0x88340000);

        case 0x1A2: // MSR_TEMPERATURE_TARGET: 100 degrees
            return fixed(0x00640000);

        case 0x1B0: // IA32_ENERGY_PERF_BIAS
            return variable(6);

        case 0x345: // IA32_PERF_CAPABILITIES, with full-width counter writes
            return fixed(0x33C5);

        case 0x3F6: // MSR_PEBS_LD_LAT
            return variable(0xFFFF);

        case 0x606: // MSR_RAPL_POWER_UNIT: 1/8 W, 1/16384 J, 1/1024 s
            return fixed(0x000A0E03);

        case 0x610: // MSR_PKG_POWER_LIMIT: 54 W
            return variable(0x000081B0);

        case 0x611: // MSR_PKG_ENERGY_STATUS, PP0 and PP1
        case 0x639:
        case 0x641:
            return fixed(energy & 0xFFFFFFFF);

        case 0x614: // MSR_PKG_POWER_INFO: 54 W
            return fixed(0x000001B0);

        case 0x770: // IA32_PM_ENABLE: hardware P-states on
            return variable(1);

        case 0x771: // IA32_HWP_CAPABILITIES: ratios 37, 37, 8 and 1
            return fixed(0x01082525);

        case 0x774: // IA32_HWP_REQUEST
            return variable(0x80002508);

        case 0xC80: // IA32_DEBUG_INTERFACE: locked
            return fixed(0x40000000);

        default:
            return absent;
        }
    }

    cpuid_result cpuid(const cpuid_query& query)
    {
        if (query.leaf <= highest_basic_leaf)
        {
            return basic_leaf(query);
        }

        if (query.leaf >= 0x80000000 && query.leaf <= highest_extended_leaf)
        {
            return extended_leaf(query.leaf);
        }

        if (query.hypervisor && query.leaf >= first_hypervisor_leaf && query.leaf <= highest_hypervisor_leaf)
        {
            return hypervisor_leaf(query.leaf);
        }

        // An Intel processor answers a leaf it does not have with its highest basic leaf.
        auto highest = query;
        highest.leaf = highest_basic_leaf;

        return basic_leaf(highest);
    }

    void apply(KUSER_SHARED_DATA64& kusd)
    {
        auto& features = kusd.ProcessorFeatures.arr;
        std::ranges::fill(features, std::remove_cvref_t<decltype(features[0])>{});

        for (const auto feature : {
                 PF_COMPARE_EXCHANGE_DOUBLE,
                 PF_MMX_INSTRUCTIONS_AVAILABLE,
                 PF_XMMI_INSTRUCTIONS_AVAILABLE,
                 PF_RDTSC_INSTRUCTION_AVAILABLE,
                 PF_PAE_ENABLED,
                 PF_XMMI64_INSTRUCTIONS_AVAILABLE,
                 PF_SSE_DAZ_MODE_AVAILABLE,
                 PF_NX_ENABLED,
                 PF_SSE3_INSTRUCTIONS_AVAILABLE,
                 PF_COMPARE_EXCHANGE128,
                 PF_XSAVE_ENABLED,
                 PF_SECOND_LEVEL_ADDRESS_TRANSLATION,
                 PF_VIRT_FIRMWARE_ENABLED,
                 PF_RDWRFSGSBASE_AVAILABLE,
                 PF_FASTFAIL_AVAILABLE,
                 PF_RDRAND_INSTRUCTION_AVAILABLE,
                 PF_RDTSCP_INSTRUCTION_AVAILABLE,
                 PF_SSSE3_INSTRUCTIONS_AVAILABLE,
                 PF_SSE4_1_INSTRUCTIONS_AVAILABLE,
                 PF_SSE4_2_INSTRUCTIONS_AVAILABLE,
                 PF_ERMS_AVAILABLE,
             })
        {
            features[feature] = 1;
        }

        // KeInitializeXStateConfiguration on this processor. The configuration of MPX is no volatile state: a system
        // call keeps it. The places are those of the compacted format, which the kernel saves in.
        constexpr uint64_t bound_configuration = 0x10;

        auto& state = kusd.XState;
        state = {};
        state.EnabledFeatures = enabled_state_components;
        state.EnabledVolatileFeatures = enabled_state_components & ~bound_configuration;
        state.Size = compacted_state_size;
        state.OptimizedSave = 1;
        state.CompactionEnabled = 1;
        state.Features[0] = {.Offset = 0, .Size = 0xA0};
        state.Features[1] = {.Offset = 0xA0, .Size = 0x100};
        state.Features[3] = {.Offset = 0x240, .Size = 0x40};
        state.Features[4] = {.Offset = 0x280, .Size = 0x40};
        state.AllFeatureSize = compacted_state_size;
        state.AllNonLargeFeatureSize = compacted_state_size;

        for (size_t i = 0; i < std::size(state.Features); ++i)
        {
            state.AllFeatures[i] = state.Features[i].Size;
        }
    }
}
