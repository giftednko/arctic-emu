// Checks that tell an emulator or a virtual machine from a real Windows machine. Each check prints PASS or FAIL with
// what it saw; the exit code is the number of failed checks. On real hardware every check passes, except the ones
// marked "bare metal" when the host itself runs under a hypervisor (Hyper-V with VBS, for example).

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <intrin.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

extern "C"
{
    NTSYSAPI NTSTATUS NTAPI NtDelayExecution(BOOLEAN, PLARGE_INTEGER);
    NTSYSAPI NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW);
    NTSYSAPI NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE, PVOID, int, PVOID, SIZE_T, PSIZE_T);
}

namespace
{
    struct shared_time
    {
        ULONG low;
        LONG high1;
        LONG high2;
    };

    int failures = 0;
    int total_checks = 0;

    void report(const bool ok, const char* name, const char* format, ...)
    {
        std::array<char, 512> detail{};
        va_list arguments;

        va_start(arguments, format);
        vsnprintf(detail.data(), detail.size(), format, arguments);
        va_end(arguments);

        ++total_checks;

        if (!ok)
        {
            ++failures;
        }

        printf("[%s] %s - %s\n", ok ? "PASS" : "FAIL", name, detail.data());
        fflush(stdout);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Running raw instructions

    struct fault
    {
        DWORD code{};
        uint64_t address{};
        uint64_t info0{};
        uint64_t info1{};
        ULONG parameters{};

        // Where the kernel put the program's registers, and the stack pointer they have.
        uint64_t context{};
        uint64_t stack_pointer{};
    };

    uint8_t* code_page = nullptr;
    uint8_t* data_page = nullptr;

    int capture(const EXCEPTION_POINTERS* pointers, fault* out)
    {
        const auto& record = *pointers->ExceptionRecord;
        out->code = record.ExceptionCode;
        out->address = reinterpret_cast<uint64_t>(record.ExceptionAddress);
        out->parameters = record.NumberParameters;
        out->info0 = record.NumberParameters > 0 ? record.ExceptionInformation[0] : 0;
        out->info1 = record.NumberParameters > 1 ? record.ExceptionInformation[1] : 0;
        out->context = reinterpret_cast<uint64_t>(pointers->ContextRecord);
        out->stack_pointer = pointers->ContextRecord->Rsp;

        return EXCEPTION_EXECUTE_HANDLER;
    }

    bool call_guarded(const void* function, const uint64_t a, const uint64_t b, uint64_t* result, fault* out)
    {
        __try
        {
            *result = reinterpret_cast<uint64_t (*)(uint64_t, uint64_t)>(function)(a, b);
            return true;
        }
        __except (capture(GetExceptionInformation(), out))
        {
            return false;
        }
    }

    struct run_result
    {
        bool returned{};
        uint64_t value{};
        fault f{};

        uint64_t offset() const
        {
            return this->f.address - reinterpret_cast<uint64_t>(code_page);
        }
    };

    // Runs the bytes as a leaf function (rcx = a, rdx = b), followed by a ret.
    run_result run(const std::vector<uint8_t>& bytes, const uint64_t a = 0, const uint64_t b = 0)
    {
        memset(code_page, 0xCC, 0x1000);
        memcpy(code_page, bytes.data(), bytes.size());
        code_page[bytes.size()] = 0xC3;
        FlushInstructionCache(GetCurrentProcess(), code_page, 0x1000);

        run_result result{};
        result.returned = call_guarded(code_page, a, b, &result.value, &result.f);

        return result;
    }

    // mov eax, ds; shl eax, 16; mov ax, es
    uint32_t data_selectors()
    {
        return static_cast<uint32_t>(run({0x8C, 0xD8, 0xC1, 0xE0, 0x10, 0x66, 0x8C, 0xC0}).value);
    }

    void expect_fault(const char* name, const std::vector<uint8_t>& bytes, const DWORD code, const uint64_t a = 0)
    {
        const auto result = run(bytes, a, reinterpret_cast<uint64_t>(data_page));

        if (result.returned)
        {
            report(false, name, "ran without a fault (rax=0x%llx), expected 0x%08lX", result.value, code);
            return;
        }

        report(result.f.code == code, name, "exception 0x%08lX, expected 0x%08lX", result.f.code, code);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // CPUID

    struct cpuid_leaf
    {
        uint32_t eax, ebx, ecx, edx;
    };

    cpuid_leaf cpuid(const uint32_t leaf, const uint32_t subleaf = 0)
    {
        std::array<int, 4> regs{};
        __cpuidex(regs.data(), static_cast<int>(leaf), static_cast<int>(subleaf));

        return {
            static_cast<uint32_t>(regs[0]),
            static_cast<uint32_t>(regs[1]),
            static_cast<uint32_t>(regs[2]),
            static_cast<uint32_t>(regs[3]),
        };
    }

    bool contains_any(std::string text, const std::initializer_list<const char*> needles)
    {
        std::transform(text.begin(), text.end(), text.begin(), [](const char c) {
            return static_cast<char>(tolower(c));
        });

        return std::any_of(needles.begin(), needles.end(), [&](const char* needle) {
            return text.find(needle) != std::string::npos;
        });
    }

    const std::initializer_list<const char*> vm_words = {
        "qemu",
        "virtual",
        "vbox",
        "vmware",
        "bochs",
        "xen",
        "kvm",
        "parallels",
        "sogen",
        "unicorn",
        "emulat",
        "sandbox",
    };

    void check_cpuid()
    {
        const auto leaf0 = cpuid(0);
        std::array<char, 13> vendor{};

        memcpy(vendor.data(), &leaf0.ebx, 4);
        memcpy(vendor.data() + 4, &leaf0.edx, 4);
        memcpy(vendor.data() + 8, &leaf0.ecx, 4);

        const std::string vendor_name = vendor.data();
        report(vendor_name == "GenuineIntel" || vendor_name == "AuthenticAMD", "cpuid vendor", "\"%s\"", vendor.data());
        report(leaf0.eax >= 0xD, "cpuid basic leaves", "highest basic leaf 0x%X", leaf0.eax);

        std::array<char, 49> brand{};
        const auto extended = cpuid(0x80000000).eax;

        if (extended >= 0x80000004)
        {
            for (uint32_t i = 0; i < 3; ++i)
            {
                const auto leaf = cpuid(0x80000002 + i);
                memcpy(brand.data() + i * 16, &leaf, 16);
            }
        }

        report(brand[0] != 0 && !contains_any(brand.data(), vm_words), "cpuid brand string", "\"%s\"", brand.data());

        const auto leaf1 = cpuid(1);
        report((leaf1.ecx & (1u << 31)) == 0, "cpuid hypervisor bit (bare metal)", "leaf 1 ecx = 0x%08X", leaf1.ecx);

        const auto hypervisor = cpuid(0x40000000);
        std::array<char, 13> hypervisor_vendor{};

        memcpy(hypervisor_vendor.data(), &hypervisor.ebx, 12);

        const auto known_hypervisor = contains_any(
            hypervisor_vendor.data(),
            {
                "kvmkvmkvm",
                "microsoft hv",
                "vmwarevmware",
                "xenvmmxenvmm",
                "vboxvboxvbox",
                "tcgtcgtcg",
                "prl hyperv",
                "bhyve",
            }
        );

        report(
            !known_hypervisor,
            "cpuid hypervisor vendor leaf (bare metal)",
            "leaf 0x40000000 = \"%.12s\"",
            hypervisor_vendor.data()
        );

        const auto family = ((leaf1.eax >> 8) & 0xF) + ((leaf1.eax >> 20) & 0xFF);
        report(family >= 6, "cpuid family", "family 0x%X, signature 0x%08X", family, leaf1.eax);

        report(
            (leaf1.edx & (1u << 4)) != 0 && (leaf1.edx & (1u << 26)) != 0 && (leaf1.ecx & (1u << 13)) != 0,
            "cpuid baseline features",
            "TSC, SSE2 and CMPXCHG16B: edx=0x%08X ecx=0x%08X",
            leaf1.edx,
            leaf1.ecx
        );

        // Every processor builds its extensions on one another: the ones encoded with VEX need AVX, which needs XSAVE.
        const auto leaf7 = cpuid(7);

        const auto has = [](const uint32_t value, const int bit) {
            return (value & (1u << bit)) != 0;
        };

        const auto avx = has(leaf1.ecx, 28);

        const auto vex_needs_avx = (!has(leaf1.ecx, 12) || avx) && (!has(leaf1.ecx, 29) || avx)
            && (!has(leaf7.ebx, 5) || avx) && (!has(leaf7.ebx, 3) || avx) && (!has(leaf7.ebx, 8) || avx);

        const auto sse_chain = (!has(leaf1.ecx, 20) || has(leaf1.ecx, 19)) && (!has(leaf1.ecx, 19) || has(leaf1.ecx, 9))
            && (!has(leaf1.ecx, 9) || has(leaf1.ecx, 0));

        report(
            vex_needs_avx && sse_chain && (!avx || has(leaf1.ecx, 26)),
            "cpuid feature dependencies",
            "FMA=%d F16C=%d AVX2=%d BMI1=%d BMI2=%d with AVX=%d, SSE4.2=%d SSE4.1=%d SSSE3=%d SSE3=%d",
            has(leaf1.ecx, 12),
            has(leaf1.ecx, 29),
            has(leaf7.ebx, 5),
            has(leaf7.ebx, 3),
            has(leaf7.ebx, 8),
            avx,
            has(leaf1.ecx, 20),
            has(leaf1.ecx, 19),
            has(leaf1.ecx, 9),
            has(leaf1.ecx, 0)
        );

        // A processor describes its caches: Intel in leaf 4, AMD in leaf 0x8000001D.
        const auto is_intel = vendor_name == "GenuineIntel";
        const auto cache = cpuid(is_intel ? 4 : 0x8000001D, 0);

        report(
            (cache.eax & 0x1F) != 0,
            "cpuid cache description",
            "the first cache has type %u and level %u",
            cache.eax & 0x1F,
            (cache.eax >> 5) & 7
        );

        const auto sizes = cpuid(0x80000008);
        const auto physical_bits = sizes.eax & 0xFF;
        const auto virtual_bits = (sizes.eax >> 8) & 0xFF;

        report(
            extended >= 0x80000008 && physical_bits >= 36 && physical_bits <= 52
                && (virtual_bits == 48 || virtual_bits == 57),
            "cpuid address sizes",
            "%u physical and %u virtual address bits",
            physical_bits,
            virtual_bits
        );

        report(
            (cpuid(0x80000007).edx & 0x100) != 0,
            "cpuid invariant time stamp counter",
            "leaf 0x80000007 edx = 0x%08X",
            cpuid(0x80000007).edx
        );

        // A leaf past the highest one: an Intel processor repeats its highest basic leaf, an AMD processor answers
        // zeros.
        const auto highest = cpuid(leaf0.eax);
        const auto beyond = cpuid(leaf0.eax + 0x100);

        const auto repeats = beyond.eax == highest.eax && beyond.ebx == highest.ebx && beyond.ecx == highest.ecx
            && beyond.edx == highest.edx;

        const auto zeros = (beyond.eax | beyond.ebx | beyond.ecx | beyond.edx) == 0;

        report(
            is_intel ? repeats : zeros,
            "cpuid leaf beyond the highest",
            "%08X %08X %08X %08X, the highest leaf has %08X %08X %08X %08X",
            beyond.eax,
            beyond.ebx,
            beyond.ecx,
            beyond.edx,
            highest.eax,
            highest.ebx,
            highest.ecx,
            highest.edx
        );

        // The APIC id is the same wherever CPUID gives it, as long as the thread stays on its processor.
        const auto affinity = SetThreadAffinityMask(GetCurrentThread(), 1);
        const auto initial_id = cpuid(1).ebx >> 24;
        const auto topology = cpuid(0xB, 0);

        if (affinity)
        {
            SetThreadAffinityMask(GetCurrentThread(), affinity);
        }

        report(
            leaf0.eax >= 0xB && (topology.edx & 0xFF) == initial_id && (topology.ebx & 0xFFFF) >= 1
                && ((topology.ecx >> 8) & 0xFF) == 1,
            "cpuid processor topology",
            "APIC id %u in leaf 1 and %u in leaf 0xB, %u threads per core",
            initial_id,
            topology.edx,
            topology.ebx & 0xFFFF
        );
    }

    // An instruction either runs or raises #UD, and that has to agree with what CPUID says.
    void check_feature(const char* name, const bool advertised, const std::vector<uint8_t>& bytes)
    {
        const auto result = run(bytes, reinterpret_cast<uint64_t>(data_page), 0);
        const auto runs = result.returned;
        const auto undefined = !result.returned && result.f.code == STATUS_ILLEGAL_INSTRUCTION;
        const auto consistent = advertised ? runs : undefined;

        report(
            consistent,
            name,
            "CPUID says %s, the instruction %s (0x%08lX)",
            advertised ? "supported" : "unsupported",
            runs ? "runs" : "faults",
            result.returned ? 0 : result.f.code
        );
    }

    void check_features()
    {
        const auto leaf1 = cpuid(1);
        const auto leaf7 = cpuid(7);
        const auto extended1 = cpuid(0x80000001);

        const auto bit = [](const uint32_t value, const int index) {
            return (value & (1u << index)) != 0;
        };

        const auto osxsave = bit(leaf1.ecx, 27);
        const auto xcr0 = osxsave ? _xgetbv(0) : 0;
        const auto ymm_state = (xcr0 & 6) == 6;
        const auto zmm_state = (xcr0 & 0xE6) == 0xE6;

        report(osxsave && (xcr0 & 3) == 3, "xgetbv", "OSXSAVE=%d XCR0=0x%llx", osxsave, xcr0);

        check_feature("feature SSE4.2 (crc32)", bit(leaf1.ecx, 20), {0xF2, 0x0F, 0x38, 0xF1, 0xC1});
        check_feature("feature POPCNT", bit(leaf1.ecx, 23), {0xF3, 0x48, 0x0F, 0xB8, 0xC1});
        check_feature("feature AES-NI", bit(leaf1.ecx, 25), {0x66, 0x0F, 0x38, 0xDC, 0xC0});
        check_feature("feature PCLMULQDQ", bit(leaf1.ecx, 1), {0x66, 0x0F, 0x3A, 0x44, 0xC0, 0x00});
        check_feature("feature MOVBE", bit(leaf1.ecx, 22), {0x0F, 0x38, 0xF0, 0x01});
        check_feature("feature RDRAND", bit(leaf1.ecx, 30), {0x0F, 0xC7, 0xF0});
        check_feature("feature CMPXCHG16B", bit(leaf1.ecx, 13), {0xF0, 0x48, 0x0F, 0xC7, 0x09});
        check_feature("feature AVX", bit(leaf1.ecx, 28) && ymm_state, {0xC5, 0xFC, 0x58, 0xC0, 0xC5, 0xF8, 0x77});
        check_feature("feature F16C", bit(leaf1.ecx, 29) && ymm_state, {0xC4, 0xE2, 0x79, 0x13, 0xC0});
        check_feature("feature FMA", bit(leaf1.ecx, 12) && ymm_state, {0xC4, 0xE2, 0x79, 0x98, 0xC0});
        check_feature("feature AVX2", bit(leaf7.ebx, 5) && ymm_state, {0xC5, 0xFD, 0xFE, 0xC0, 0xC5, 0xF8, 0x77});
        check_feature("feature BMI1 (andn)", bit(leaf7.ebx, 3), {0xC4, 0xE2, 0x78, 0xF2, 0xC1});
        check_feature("feature BMI2 (pdep)", bit(leaf7.ebx, 8), {0xC4, 0xE2, 0x7B, 0xF5, 0xC1});
        check_feature("feature ADX", bit(leaf7.ebx, 19), {0x66, 0x0F, 0x38, 0xF6, 0xC1});
        check_feature("feature SHA", bit(leaf7.ebx, 29), {0x0F, 0x38, 0xC9, 0xC0});
        check_feature("feature RDSEED", bit(leaf7.ebx, 18), {0x0F, 0xC7, 0xF8});
        check_feature("feature CLFLUSHOPT", bit(leaf7.ebx, 23), {0x66, 0x0F, 0xAE, 0x39});
        check_feature("feature RTM/HLE (xtest)", bit(leaf7.ebx, 11) || bit(leaf7.ebx, 4), {0x0F, 0x01, 0xD6});

        check_feature(
            "feature AVX-512F", bit(leaf7.ebx, 16) && zmm_state, {0x62, 0xF1, 0x7D, 0x48, 0xFE, 0xC0, 0xC5, 0xF8, 0x77}
        );

        check_feature("feature RDPID", bit(leaf7.ecx, 22), {0xF3, 0x0F, 0xC7, 0xF8});
        check_feature("feature SERIALIZE", bit(leaf7.edx, 14), {0x0F, 0x01, 0xE8});
        check_feature("feature RDTSCP", bit(extended1.edx, 27), {0x0F, 0x01, 0xF9});
        check_feature("feature FSGSBASE (rdfsbase)", bit(leaf7.ebx, 0), {0xF3, 0x48, 0x0F, 0xAE, 0xC0});

        // lzcnt and tzcnt decode as bsr and bsf on processors without them, and give other results.
        const auto lzcnt = run({0xB9, 0x01, 0x00, 0x00, 0x00, 0xF3, 0x0F, 0xBD, 0xC1});
        const auto has_lzcnt = bit(extended1.ecx, 5);

        report(
            lzcnt.returned && (static_cast<uint32_t>(lzcnt.value) == 31) == has_lzcnt,
            "feature LZCNT",
            "CPUID says %s, lzcnt(1) = %u",
            has_lzcnt ? "supported" : "unsupported",
            static_cast<uint32_t>(lzcnt.value)
        );

        const auto tzcnt = run({0xB8, 0x55, 0x00, 0x00, 0x00, 0x31, 0xC9, 0xF3, 0x0F, 0xBC, 0xC1});
        const auto has_bmi1 = bit(leaf7.ebx, 3);

        report(
            tzcnt.returned && (static_cast<uint32_t>(tzcnt.value) == 32) == has_bmi1,
            "feature TZCNT",
            "CPUID says %s, tzcnt(0) = %u",
            has_bmi1 ? "supported" : "unsupported",
            static_cast<uint32_t>(tzcnt.value)
        );

        // The processor features Windows publishes come from the same CPUID.
        report(
            (IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE) != FALSE) == (bit(leaf7.ebx, 5) && ymm_state),
            "IsProcessorFeaturePresent(AVX2)",
            "matches CPUID: %d",
            bit(leaf7.ebx, 5)
        );

        report(
            (IsProcessorFeaturePresent(PF_SSE4_2_INSTRUCTIONS_AVAILABLE) != FALSE) == bit(leaf1.ecx, 20),
            "IsProcessorFeaturePresent(SSE4.2)",
            "matches CPUID: %d",
            bit(leaf1.ecx, 20)
        );

        report(
            (IsProcessorFeaturePresent(PF_RDTSCP_INSTRUCTION_AVAILABLE) != FALSE) == bit(extended1.edx, 27),
            "IsProcessorFeaturePresent(RDTSCP)",
            "matches CPUID: %d",
            bit(extended1.edx, 27)
        );

        struct published_feature
        {
            const char* name;
            DWORD feature;
            bool expected;
        };

        const std::array<published_feature, 10> published{
            {
                {"SSE3", 13, bit(leaf1.ecx, 0)},
                {"CMPXCHG16B", 14, bit(leaf1.ecx, 13)},
                {"XSAVE", 17, osxsave},
                {"RDRAND", 28, bit(leaf1.ecx, 30)},
                {"RDPID", 33, bit(leaf7.ecx, 22)},
                {"SSSE3", 36, bit(leaf1.ecx, 9)},
                {"SSE4.1", 37, bit(leaf1.ecx, 19)},
                {"AVX", 39, bit(leaf1.ecx, 28) && ymm_state},
                {"AVX-512F", 41, bit(leaf7.ebx, 16) && zmm_state},
                {"ERMS", 42, bit(leaf7.ebx, 9)},
            },
        };

        std::string mismatches{};

        for (const auto& entry : published)
        {
            if ((IsProcessorFeaturePresent(entry.feature) != FALSE) != entry.expected)
            {
                mismatches += std::string(mismatches.empty() ? "" : ", ") + entry.name;
            }
        }

        report(
            mismatches.empty(),
            "processor features Windows publishes",
            "%s",
            mismatches.empty() ? "all ten match CPUID" : mismatches.c_str()
        );

        // The state components Windows enabled are the ones in XCR0, and CPUID has room for them.
        const auto enabled_state = GetEnabledXStateFeatures();
        const auto state_leaf = cpuid(0xD, 0);
        const auto supported_state = (static_cast<uint64_t>(state_leaf.edx) << 32) | state_leaf.eax;

        report(
            (enabled_state & 0xE7) == (xcr0 & 0xE7) && (xcr0 & ~supported_state) == 0 && state_leaf.ebx >= 0x240
                && state_leaf.ebx <= state_leaf.ecx,
            "extended state",
            "GetEnabledXStateFeatures 0x%llx, XCR0 0x%llx, CPUID supports 0x%llx in %u of %u bytes",
            enabled_state,
            xcr0,
            supported_state,
            state_leaf.ebx,
            state_leaf.ecx
        );

        // rdrand rax, twice: a generator, not a constant.
        if (bit(leaf1.ecx, 30))
        {
            const auto first = run({0x48, 0x0F, 0xC7, 0xF0});
            const auto second = run({0x48, 0x0F, 0xC7, 0xF0});

            report(
                first.returned && second.returned && first.value != second.value && first.value != 0,
                "rdrand values",
                "0x%llx and 0x%llx",
                first.value,
                second.value
            );
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Exceptions the processor and the kernel raise

    void check_privileged_instructions()
    {
        constexpr DWORD privileged = STATUS_PRIVILEGED_INSTRUCTION;

        expect_fault("privileged hlt", {0xF4}, privileged);
        expect_fault("privileged cli", {0xFA}, privileged);
        expect_fault("privileged sti", {0xFB}, privileged);
        expect_fault("privileged in al, dx", {0x31, 0xD2, 0xEC}, privileged);
        expect_fault("privileged out dx, al", {0x31, 0xD2, 0xEE}, privileged);
        expect_fault("privileged rdmsr", {0xB9, 0x1B, 0x00, 0x00, 0x00, 0x0F, 0x32}, privileged);

        expect_fault(
            "privileged wrmsr", {0xB9, 0x03, 0x01, 0x00, 0xC0, 0x31, 0xC0, 0x31, 0xD2, 0x0F, 0x30}, privileged
        );

        expect_fault("privileged mov rax, cr0", {0x0F, 0x20, 0xC0}, privileged);
        expect_fault("privileged mov rax, cr3", {0x0F, 0x20, 0xD8}, privileged);
        expect_fault("privileged mov rax, cr8", {0x44, 0x0F, 0x20, 0xC0}, privileged);
        expect_fault("privileged mov cr0, rax", {0x0F, 0x22, 0xC0}, privileged);
        expect_fault("privileged mov rax, dr7", {0x0F, 0x21, 0xF8}, privileged);
        expect_fault("privileged mov dr0, rax", {0x0F, 0x23, 0xC0}, privileged);
        expect_fault("privileged invlpg", {0x0F, 0x01, 0x3A}, privileged);
        expect_fault("privileged clts", {0x0F, 0x06}, privileged);
        expect_fault("privileged wbinvd", {0x0F, 0x09}, privileged);

        // A general protection fault that Windows does not recognize as a privileged instruction.
        expect_fault(
            "privileged xsetbv", {0x31, 0xC9, 0x31, 0xC0, 0x31, 0xD2, 0x0F, 0x01, 0xD1}, STATUS_ACCESS_VIOLATION
        );

        expect_fault("privileged swapgs", {0x0F, 0x01, 0xF8}, privileged);
        expect_fault("privileged lidt", {0x0F, 0x01, 0x1A}, privileged);
        expect_fault("privileged lgdt", {0x0F, 0x01, 0x12}, privileged);
        expect_fault("privileged ltr", {0x31, 0xC0, 0x0F, 0x00, 0xD8}, privileged);
        expect_fault("privileged lldt", {0x31, 0xC0, 0x0F, 0x00, 0xD0}, privileged);
        expect_fault("privileged sysret", {0x48, 0x0F, 0x07}, privileged);
        expect_fault("privileged invd", {0x0F, 0x08}, privileged);
        expect_fault("privileged lmsw", {0x31, 0xC0, 0x0F, 0x01, 0xF0}, privileged);

        // Windows keeps the performance counters to itself (CR4.PCE is clear).
        expect_fault("privileged rdpmc", {0x31, 0xC9, 0x0F, 0x33}, privileged);

        // An instruction of ring 0 that the processor has raises a general protection fault, which Windows reports as
        // an access violation when the instruction is not one it knows as privileged. One the processor does not
        // have is undefined. CPUID says which it is.
        constexpr DWORD protection = STATUS_ACCESS_VIOLATION;
        constexpr DWORD undefined = STATUS_ILLEGAL_INSTRUCTION;

        const auto structured = cpuid(7);

        expect_fault(
            "privileged invpcid",
            {0x31, 0xC0, 0x66, 0x0F, 0x38, 0x82, 0x02},
            (structured.ebx & (1u << 10)) != 0 ? protection : undefined
        );

        const auto supervisor_state = (cpuid(0xD, 1).eax & (1u << 3)) != 0;

        expect_fault(
            "privileged xsaves",
            {0x31, 0xC0, 0x31, 0xD2, 0x0F, 0xC7, 0x29},
            supervisor_state ? protection : undefined,
            reinterpret_cast<uint64_t>(data_page)
        );

        expect_fault(
            "privileged xrstors",
            {0x31, 0xC0, 0x31, 0xD2, 0x0F, 0xC7, 0x19},
            supervisor_state ? protection : undefined,
            reinterpret_cast<uint64_t>(data_page)
        );

        // A fault changes nothing but the instruction pointer: the data selectors are what they were.
        const auto selectors = data_selectors();

        report(
            selectors == 0x002B002B,
            "data selectors after the faults",
            "ds = 0x%04X, es = 0x%04X, expected 0x002B",
            selectors >> 16,
            selectors & 0xFFFF
        );
    }

    void check_descriptor_tables()
    {
        // With UMIP these fault. Without it they show where the kernel keeps its tables.
        const auto descriptor = [](const char* name, const std::vector<uint8_t>& bytes) {
            memset(data_page, 0, 16);

            const auto result = run(bytes, 0, reinterpret_cast<uint64_t>(data_page));
            uint64_t base{};

            memcpy(&base, data_page + 2, sizeof(base));

            const auto ok = result.returned ? base >= 0xFFFF800000000000ULL
                                            : result.f.code == STATUS_PRIVILEGED_INSTRUCTION;

            report(
                ok, name, result.returned ? "base 0x%llx" : "exception 0x%08llX", result.returned ? base : result.f.code
            );
        };

        descriptor("sidt", {0x0F, 0x01, 0x0A});
        descriptor("sgdt", {0x0F, 0x01, 0x02});

        const auto selector = [](const char* name, const std::vector<uint8_t>& bytes, const uint16_t expected) {
            const auto result = run(bytes);

            const auto ok = result.returned ? static_cast<uint16_t>(result.value) == expected
                                            : result.f.code == STATUS_PRIVILEGED_INSTRUCTION;

            report(
                ok,
                name,
                result.returned ? "0x%04llX, expected 0x%04X" : "exception 0x%08llX",
                result.returned ? result.value & 0xFFFF : result.f.code,
                expected
            );
        };

        selector("str", {0x31, 0xC0, 0x0F, 0x00, 0xC8}, 0x40);
        selector("sldt", {0xB8, 0x55, 0x00, 0x00, 0x00, 0x0F, 0x00, 0xC0}, 0);

        const auto segment = [](const char* name, const uint8_t opcode, const uint16_t expected) {
            const auto result = run({0x31, 0xC0, 0x8C, opcode});

            report(
                result.returned && static_cast<uint16_t>(result.value) == expected,
                name,
                "0x%04X, expected 0x%04X",
                static_cast<uint16_t>(result.value),
                expected
            );
        };

        // LAR and LSL read the descriptors themselves. Windows gives every machine the same ones: flat 64-bit code and
        // data for both rings, 32-bit code for WOW64, and a data segment whose limit holds the processor number.
        // mov eax, 0xBAD0BAD0; lar eax, ecx (or lsl): the register keeps its value when the selector is refused.
        const auto descriptor_of = [](const uint8_t opcode, const uint16_t selector) {
            return static_cast<uint32_t>(run({0xB8, 0xD0, 0xBA, 0xD0, 0xBA, 0x0F, opcode, 0xC1}, selector).value);
        };

        constexpr uint32_t refused = 0xBAD0BAD0;

        const auto rights = [&](const char* name, const uint16_t selector, const uint32_t expected) {
            const auto value = descriptor_of(0x02, selector);

            // Bits 16 to 19 are undefined: processors differ in what they leave there.
            const auto defined = value == refused ? value : (value & 0x00F0FF00);
            report(defined == expected, name, "0x%08X, expected 0x%08X", defined, expected);
        };

        rights("lar 0x33 (64-bit user code)", 0x33, 0x0020FB00);
        rights("lar 0x2B (user data)", 0x2B, 0x00C0F300);
        rights("lar 0x23 (32-bit user code)", 0x23, 0x00C0FB00);
        rights("lar 0x53 (32-bit TEB)", 0x53, 0x0040F300);
        rights("lar 0x10 (kernel code)", 0x10, refused);
        rights("lar 0x18 (kernel data)", 0x18, refused);
        rights("lar 0x40 (task state)", 0x40, refused);

        const auto code_limit = descriptor_of(0x03, 0x33);
        const auto data_limit = descriptor_of(0x03, 0x2B);

        report(
            code_limit == 0 && data_limit == 0xFFFFFFFF,
            "lsl of the user segments",
            "code 0x%08X, data 0x%08X, expected 0 and 0xFFFFFFFF",
            code_limit,
            data_limit
        );

        // The limit of the 32-bit TEB segment: the size of the TEB below, the processor number above. It is how
        // GetCurrentProcessorNumber worked before RDTSCP.
        SYSTEM_INFO system{};
        GetSystemInfo(&system);

        const auto original_affinity = SetThreadAffinityMask(
            GetCurrentThread(), system.dwNumberOfProcessors > 1 ? 2 : 1
        );

        const auto teb_limit = descriptor_of(0x03, 0x53);
        const auto processor = GetCurrentProcessorNumber();

        if (original_affinity)
        {
            SetThreadAffinityMask(GetCurrentThread(), original_affinity);
        }

        report(
            (teb_limit >> 14) == processor && (teb_limit & 0x3FFF) == 0x3C00,
            "lsl 0x53 (processor number)",
            "0x%08X on processor %lu, expected the number above bit 14 and 0x3C00 below",
            teb_limit,
            processor
        );

        segment("selector cs", 0xC8, 0x33);
        segment("selector ss", 0xD0, 0x2B);
        segment("selector ds", 0xD8, 0x2B);
        segment("selector es", 0xC0, 0x2B);
        segment("selector fs", 0xE0, 0x53);
        segment("selector gs", 0xE8, 0x2B);
    }

    // From the program's stack downwards the kernel puts what the processor has beyond SSE, as XSAVEC writes it, then
    // the machine frame, the exception record, the CONTEXT_EX and the context.
    uint64_t place_of_exception_context(const uint64_t stack_pointer)
    {
        constexpr uint64_t state_header_size = 0x40;
        constexpr uint64_t machine_frame_size = 0x28;
        constexpr uint64_t record_size = 0xA0;
        constexpr uint64_t context_ex_size = 0x20;
        constexpr DWORD first_extended_component = 2;

        // KUSER_SHARED_DATA.XState
        const auto& state = *reinterpret_cast<const XSTATE_CONFIGURATION*>(0x7FFE03D8);
        uint64_t state_size = state_header_size;

        for (DWORD i = first_extended_component; i < MAXIMUM_XSTATE_FEATURES; ++i)
        {
            if ((state.EnabledFeatures & (uint64_t{1} << i)) != 0)
            {
                state_size += state.Features[i].Size;
            }
        }

        const auto state_place = (stack_pointer - state_size) & ~uint64_t{0x3F};
        const auto machine_frame = (state_place - machine_frame_size) & ~uint64_t{0xF};

        return machine_frame - record_size - context_ex_size - sizeof(CONTEXT);
    }

    void check_exceptions()
    {
        expect_fault("ud2", {0x0F, 0x0B}, STATUS_ILLEGAL_INSTRUCTION);

        const auto invalid = run({0x0F, 0x0B});
        const auto expected_place = place_of_exception_context(invalid.f.stack_pointer);

        report(
            invalid.f.context == expected_place,
            "where the context of an exception is",
            "0x%llx bytes below the program's stack, expected 0x%llx",
            invalid.f.stack_pointer - invalid.f.context,
            invalid.f.stack_pointer - expected_place
        );

        expect_fault("int 2d", {0xCD, 0x2D, 0x90}, STATUS_BREAKPOINT);

        // mov eax, 2 (BREAKPOINT_PROMPT); int 2d; int3: no debugger answers the prompt, so the breakpoint reaches the
        // handler, with the service as its only parameter and the address past the int3.
        const auto prompt = run({0xB8, 0x02, 0x00, 0x00, 0x00, 0xCD, 0x2D, 0xCC});

        report(
            !prompt.returned && prompt.f.code == STATUS_BREAKPOINT && prompt.f.parameters == 1 && prompt.f.info0 == 2
                && prompt.offset() == 8,
            "int 2d record",
            "code 0x%08lX, %lu parameter(s), service %llu, address +%llu; expected 0x80000003, 1, 2, +8",
            prompt.f.code,
            prompt.f.parameters,
            prompt.f.info0,
            prompt.offset()
        );

        expect_fault("icebp", {0xF1}, STATUS_SINGLE_STEP);
        expect_fault("int 1 (no gate for user mode)", {0xCD, 0x01}, STATUS_ACCESS_VIOLATION);
        expect_fault("int 0x80 (no gate)", {0xCD, 0x80}, STATUS_ACCESS_VIOLATION);
        expect_fault("int 2c (assertion)", {0xCD, 0x2C}, static_cast<DWORD>(0xC0000420));

        expect_fault(
            "divide by zero",
            {0x31, 0xC9, 0x31, 0xD2, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xF7, 0xF1},
            STATUS_INTEGER_DIVIDE_BY_ZERO
        );

        expect_fault(
            "idiv overflow",
            {0xB8, 0x00, 0x00, 0x00, 0x80, 0x99, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xF7, 0xF9},
            STATUS_INTEGER_OVERFLOW
        );

        const auto breakpoint = run({0x90, 0xCC, 0x90});

        report(
            !breakpoint.returned && breakpoint.f.code == STATUS_BREAKPOINT && breakpoint.offset() == 1,
            "int3 address",
            "exception 0x%08lX at +%lld, expected the int3 itself (+1)",
            breakpoint.f.code,
            breakpoint.offset()
        );

        // pushfq; or qword [rsp], 0x100; popfq; nop: the trap arrives after the instruction that follows popfq.
        const auto trap = run({0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9D, 0x90, 0x90});

        report(
            !trap.returned && trap.f.code == STATUS_SINGLE_STEP && trap.offset() == 11,
            "trap flag",
            "exception 0x%08lX at +%lld, expected single step at +11",
            trap.f.code,
            trap.offset()
        );

        const auto read = run({0x48, 0x8B, 0x01}, 0x10);

        report(
            !read.returned && read.f.code == STATUS_ACCESS_VIOLATION && read.f.info0 == 0 && read.f.info1 == 0x10,
            "read fault",
            "0x%08lX type %llu address 0x%llx",
            read.f.code,
            read.f.info0,
            read.f.info1
        );

        const auto write = run({0x48, 0x89, 0x01}, 0x20);

        report(
            !write.returned && write.f.code == STATUS_ACCESS_VIOLATION && write.f.info0 == 1 && write.f.info1 == 0x20,
            "write fault",
            "0x%08lX type %llu address 0x%llx",
            write.f.code,
            write.f.info0,
            write.f.info1
        );

        const auto non_canonical = run({0x48, 0x8B, 0x01}, 0x8000000000000000ULL);

        report(
            !non_canonical.returned && non_canonical.f.code == STATUS_ACCESS_VIOLATION
                && non_canonical.f.info1 == ~0ULL,
            "non-canonical address",
            "0x%08lX type %llu address 0x%llx, expected address -1",
            non_canonical.f.code,
            non_canonical.f.info0,
            non_canonical.f.info1
        );

        const auto kernel_address = run({0x48, 0x8B, 0x01}, 0xFFFFF78000000000ULL);

        report(
            !kernel_address.returned && kernel_address.f.code == STATUS_ACCESS_VIOLATION
                && kernel_address.f.info1 == 0xFFFFF78000000000ULL,
            "kernel address from user mode",
            "0x%08lX type %llu address 0x%llx",
            kernel_address.f.code,
            kernel_address.f.info0,
            kernel_address.f.info1
        );

        uint64_t value{};
        fault f{};

        data_page[0] = 0xC3;

        const auto executed = call_guarded(data_page, 0, 0, &value, &f);

        report(
            !executed && f.code == STATUS_ACCESS_VIOLATION && f.info0 == 8
                && f.info1 == reinterpret_cast<uint64_t>(data_page),
            "execute a data page",
            "0x%08lX type %llu address 0x%llx, expected type 8",
            f.code,
            f.info0,
            f.info1
        );

        // An SSE division by zero with that exception unmasked.
        // stmxcsr [rdx]; mov eax, [rdx]; and eax, ~0x200; mov [rdx+4], eax; ldmxcsr [rdx+4]; pxor xmm1, xmm1;
        // mov eax, 1.0f; movd xmm0, eax; divss xmm0, xmm1; ldmxcsr [rdx]
        const auto sse_divide = run(
            {0x0F, 0xAE, 0x1A, 0x8B, 0x02, 0x25, 0xFF, 0xFD, 0xFF, 0xFF, 0x89, 0x42, 0x04,
             0x0F, 0xAE, 0x52, 0x04, 0x66, 0x0F, 0xEF, 0xC9, 0xB8, 0x00, 0x00, 0x80, 0x3F,
             0x66, 0x0F, 0x6E, 0xC0, 0xF3, 0x0F, 0x5E, 0xC1, 0x0F, 0xAE, 0x12},
            0,
            reinterpret_cast<uint64_t>(data_page)
        );

        _mm_setcsr(0x1F80);

        report(
            !sse_divide.returned && sse_divide.f.code == static_cast<DWORD>(STATUS_FLOAT_DIVIDE_BY_ZERO)
                && sse_divide.offset() == 30 && sse_divide.f.parameters == 2 && sse_divide.f.info0 == 0
                && (sse_divide.f.info1 & 0xFFFF) == 0x1D84,
            "unmasked SSE division by zero",
            "%s 0x%08lX at +%lld with %lu parameters (0x%llx, 0x%llx), expected 0x%08lX at +30 with 0 and MXCSR 0x1D84",
            sse_divide.returned ? "no exception," : "exception",
            sse_divide.f.code,
            sse_divide.offset(),
            sse_divide.f.parameters,
            sse_divide.f.info0,
            sse_divide.f.info1,
            static_cast<DWORD>(STATUS_FLOAT_DIVIDE_BY_ZERO)
        );

        // An inexact SSE result with that exception unmasked: 1.0f / 3.0f.
        // stmxcsr [rdx]; mov eax, [rdx]; and eax, ~0x1000; mov [rdx+4], eax; ldmxcsr [rdx+4]; mov eax, 3.0f; movd xmm1,
        // eax; mov eax, 1.0f; movd xmm0, eax; divss xmm0, xmm1; ldmxcsr [rdx]
        const auto sse_inexact = run(
            {0x0F, 0xAE, 0x1A, 0x8B, 0x02, 0x25, 0xFF, 0xEF, 0xFF, 0xFF, 0x89, 0x42, 0x04, 0x0F,
             0xAE, 0x52, 0x04, 0xB8, 0x00, 0x00, 0x40, 0x40, 0x66, 0x0F, 0x6E, 0xC8, 0xB8, 0x00,
             0x00, 0x80, 0x3F, 0x66, 0x0F, 0x6E, 0xC0, 0xF3, 0x0F, 0x5E, 0xC1, 0x0F, 0xAE, 0x12},
            0,
            reinterpret_cast<uint64_t>(data_page)
        );

        _mm_setcsr(0x1F80);

        report(
            !sse_inexact.returned && sse_inexact.f.code == static_cast<DWORD>(STATUS_FLOAT_INEXACT_RESULT)
                && sse_inexact.offset() == 35 && sse_inexact.f.parameters == 2 && sse_inexact.f.info0 == 0
                && (sse_inexact.f.info1 & 0xFFFF) == 0x0FA0,
            "unmasked SSE inexact result",
            "%s 0x%08lX at +%lld with %lu parameters (0x%llx, 0x%llx), expected 0x%08lX at +35",
            sse_inexact.returned ? "no exception," : "exception",
            sse_inexact.f.code,
            sse_inexact.offset(),
            sse_inexact.f.parameters,
            sse_inexact.f.info0,
            sse_inexact.f.info1,
            static_cast<DWORD>(STATUS_FLOAT_INEXACT_RESULT)
        );

        // An x87 division by zero with that exception unmasked. The exception waits for the next x87 instruction.
        // fnstcw [rdx]; mov ax, [rdx]; and ax, 0xFFFB; mov [rdx+4], ax; fnclex; fldcw [rdx+4]; fld1; fldz; fdivp;
        // fwait; fstp st(0); fnclex; fldcw [rdx]
        const auto x87_divide = run(
            {0xD9, 0x3A, 0x66, 0x8B, 0x02, 0x66, 0x25, 0xFB, 0xFF, 0x66, 0x89, 0x42, 0x04, 0xDB, 0xE2, 0xD9,
             0x6A, 0x04, 0xD9, 0xE8, 0xD9, 0xEE, 0xDE, 0xF9, 0x9B, 0xDD, 0xD8, 0xDB, 0xE2, 0xD9, 0x2A},
            0,
            reinterpret_cast<uint64_t>(data_page)
        );

        // fninit; fldcw [rdx]: the state as it was, with nothing pending.
        run({0xDB, 0xE3, 0xD9, 0x2A}, 0, reinterpret_cast<uint64_t>(data_page));

        report(
            !x87_divide.returned && x87_divide.f.code == static_cast<DWORD>(STATUS_FLOAT_DIVIDE_BY_ZERO)
                && x87_divide.offset() == 24 && x87_divide.f.parameters == 1 && x87_divide.f.info0 == 0,
            "unmasked x87 division by zero",
            "%s 0x%08lX at +%lld with %lu parameters (0x%llx, 0x%llx), expected 0x%08lX at the fwait (+24)",
            x87_divide.returned ? "no exception," : "exception",
            x87_divide.f.code,
            x87_divide.offset(),
            x87_divide.f.parameters,
            x87_divide.f.info0,
            x87_divide.f.info1,
            static_cast<DWORD>(STATUS_FLOAT_DIVIDE_BY_ZERO)
        );

        const auto guard = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD)
        );

        const auto first = run({0x8A, 0x01}, reinterpret_cast<uint64_t>(guard));
        const auto second = run({0x8A, 0x01}, reinterpret_cast<uint64_t>(guard));

        report(
            !first.returned && first.f.code == STATUS_GUARD_PAGE_VIOLATION && second.returned,
            "guard page",
            "first access 0x%08lX, second access %s",
            first.f.code,
            second.returned ? "succeeds" : "faults"
        );

        VirtualFree(guard, 0, MEM_RELEASE);
    }

    // What a program finds in the registers behind a system call.
    struct returned_registers
    {
        uint64_t rcx;
        uint64_t r11;
        uint64_t rdx;
        uint64_t r8;
        uint64_t r9;
        uint64_t r10;
        uint64_t rsp;
        uint64_t rbp;
        uint64_t xmm0[2];
        uint64_t xmm5[2];

        // The stack pointer is in R8 as well, and the frame pointer in R9 where the kernel hides itself from programs
        // (KVA shadow). Nothing else of the kernel's is left.
        bool tell_nothing() const
        {
            const auto cleared = (this->rdx | this->r10) == 0 && (this->xmm0[0] | this->xmm0[1]) == 0
                && (this->xmm5[0] | this->xmm5[1]) == 0;

            return cleared && this->r8 == this->rsp && (this->r9 == 0 || this->r9 == this->rbp);
        }
    };

    constexpr uint64_t length_up_to_system_call = 22;

    run_result call_service(const uint32_t number, const uint64_t argument, returned_registers& registers)
    {
        // push rbx; mov rbx, rdx; pcmpeqd xmm0, xmm0; pcmpeqd xmm5, xmm5; mov r10, rcx; mov eax, number; syscall
        // The kernel does not preserve rdx, so the pointer is kept in rbx.
        std::vector<uint8_t> code{0x53, 0x48, 0x89, 0xD3, 0x66, 0x0F, 0x76, 0xC0, 0x66, 0x0F, 0x76,
                                  0xED, 0x4C, 0x8B, 0xD1, 0xB8, 0,    0,    0,    0,    0x0F, 0x05};

        memcpy(code.data() + 16, &number, sizeof(number));

        // rcx, r11, rdx, r8, r9, r10, rsp, rbp, xmm0 and xmm5 to [rbx]; pop rbx
        constexpr uint8_t store[] = {
            0x48, 0x89, 0x0B, 0x4C, 0x89, 0x5B, 0x08, 0x48, 0x89, 0x53, 0x10, 0x4C, 0x89, 0x43,
            0x18, 0x4C, 0x89, 0x4B, 0x20, 0x4C, 0x89, 0x53, 0x28, 0x48, 0x89, 0x63, 0x30, 0x48,
            0x89, 0x6B, 0x38, 0xF3, 0x0F, 0x7F, 0x43, 0x40, 0xF3, 0x0F, 0x7F, 0x6B, 0x50, 0x5B,
        };

        code.insert(code.end(), std::begin(store), std::end(store));

        return run(code, argument, reinterpret_cast<uint64_t>(&registers));
    }

    void report_returned_registers(const char* name, const returned_registers& registers)
    {
        report(
            registers.tell_nothing(),
            name,
            "rdx 0x%llx, r8 rsp%+lld, r9 0x%llx, r10 0x%llx, xmm0 0x%llx, xmm5 0x%llx",
            registers.rdx,
            static_cast<int64_t>(registers.r8 - registers.rsp),
            registers.r9,
            registers.r10,
            registers.xmm0[0],
            registers.xmm5[0]
        );
    }

    void check_syscall_instruction()
    {
        const auto* stub = reinterpret_cast<const uint8_t*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtClose"));
        const auto is_stub = stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8;

        report(
            is_stub, "ntdll syscall stub", "NtClose starts with %02X %02X %02X %02X", stub[0], stub[1], stub[2], stub[3]
        );

        if (!is_stub)
        {
            return;
        }

        uint32_t number{};
        memcpy(&number, stub + 4, sizeof(number));

        returned_registers registers{};
        const auto result = call_service(number, 0x123454, registers);

        report(
            result.returned && static_cast<uint32_t>(result.value) == 0xC0000008,
            "direct syscall",
            "NtClose(bad handle) = 0x%08X",
            static_cast<uint32_t>(result.value)
        );

        report(
            registers.rcx == reinterpret_cast<uint64_t>(code_page) + length_up_to_system_call,
            "syscall leaves the return address in rcx",
            "rcx = code+%lld, expected code+%lld",
            registers.rcx - reinterpret_cast<uint64_t>(code_page),
            length_up_to_system_call
        );

        report(
            (registers.r11 & 0x202) == 0x202 && registers.r11 < 0x10000,
            "syscall leaves rflags in r11",
            "r11 = 0x%llx",
            registers.r11
        );

        report_returned_registers("syscall leaves nothing of the kernel's", registers);

        constexpr uint32_t unknown_number = 0xFFE;

        returned_registers unknown_registers{};
        const auto invalid = call_service(unknown_number, 0, unknown_registers);

        report(
            invalid.returned && static_cast<uint32_t>(invalid.value) == 0xC000001C,
            "unknown system service",
            "%s 0x%08X, expected STATUS_INVALID_SYSTEM_SERVICE",
            invalid.returned ? "returned" : "raised",
            invalid.returned ? static_cast<uint32_t>(invalid.value) : invalid.f.code
        );

        report_returned_registers("and neither does an unknown one", unknown_registers);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // What instructions compute
    //
    // An emulator implements every instruction a second time, and the vector extensions are where the details go
    // wrong. Each form below runs over a fixed set of operands and immediates. Its results are hashed and compared
    // with what a real processor gives. The expected values are the same on Intel and AMD processors: only results
    // the manuals define are part of them.

    enum class operand_set
    {
        integers,
        strings,
        singles,
        doubles,
        finite_singles,
        finite_doubles,
    };

    struct semantic_form
    {
        const char* name;
        std::vector<uint8_t> code;

        // How many immediate values are tried, counting from 0; none for an instruction without an immediate byte.
        uint32_t immediates;
        operand_set operands;

        // CF, PF, AF, ZF, SF and OF unless the instruction leaves some of them undefined.
        uint64_t flags;
    };

    struct semantic_input
    {
        uint8_t a[16]; // xmm0
        uint8_t b[16]; // xmm1
        uint64_t rax;
        uint64_t rdx;
        uint8_t c[16]; // xmm2
    };

    struct semantic_output
    {
        uint8_t a[16];
        uint64_t rcx;
        uint64_t rax;
        uint64_t flags;
        uint8_t c[16];
    };

    static_assert(offsetof(semantic_input, rax) == 32 && offsetof(semantic_input, c) == 48);
    static_assert(offsetof(semantic_output, rcx) == 16 && offsetof(semantic_output, c) == 40);

    struct semantic_expectation
    {
        const char* name;
        uint64_t hash;
    };

    constexpr uint64_t all_flags = 0x8D5;
    constexpr uint64_t fnv_offset = 0xCBF29CE484222325ULL;

    void hash_bytes(uint64_t& hash, const void* data, const size_t size)
    {
        const auto* bytes = static_cast<const uint8_t*>(data);

        for (size_t i = 0; i < size; ++i)
        {
            hash ^= bytes[i];
            hash *= 0x100000001B3ULL;
        }
    }

    uint64_t next_random(uint64_t& state)
    {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;

        return state * 0x2545F4914F6CDD1DULL;
    }

    std::vector<semantic_input> make_semantic_inputs(const operand_set set)
    {
        // Lengths for the string instructions that take them in eax and edx, and values for everything else.
        constexpr std::array<uint64_t, 21> lengths{
            0, 1, 2, 7, 8, 15, 16, 17, 32, 33, 100, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFF8u,
            0xFFFFFFF0u, 0xFFFFFFEFu, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFF8ULL, 0x8000000000000000ULL,
        };

        constexpr std::array<uint8_t, 12> alphabet{0, 'a', 'b', 'c', 'd', 'e', 'z', ' ', 0x7F, 0x80, 0xFF, 'a'};

        constexpr std::array<uint32_t, 22> single_values{0x00000000, 0x80000000, 0x3F000000, 0xBF000000, 0x3FC00000,
                                                         0xBFC00000, 0x40200000, 0xC0200000, 0x501502F9, 0xD01502F9,
                                                         0x4AFFFFFF, 0x4B000000, 0x7F7FFFFF, 0x407FFFFF, 0x3EFFFFFF,
                                                         0x00000001, 0x80000001, 0x3F800000, 0x7F800000, 0xFF800000,
                                                         0x7FC00000, 0x7FA00000};

        constexpr std::array<uint64_t, 22> double_values{
            0x0000000000000000ULL, 0x8000000000000000ULL, 0x3FE0000000000000ULL, 0xBFE0000000000000ULL,
            0x3FF8000000000000ULL, 0xBFF8000000000000ULL, 0x4004000000000000ULL, 0xC004000000000000ULL,
            0x4202A05F20000000ULL, 0xC202A05F20000000ULL, 0x432FFFFFFFFFFFFFULL, 0x4330000000000000ULL,
            0x7FEFFFFFFFFFFFFFULL, 0x400FFFFFFFFFFFFFULL, 0x3FDFFFFFFFFFFFFFULL, 0x0000000000000001ULL,
            0x8000000000000001ULL, 0x3FF0000000000000ULL, 0x7FF0000000000000ULL, 0xFFF0000000000000ULL,
            0x7FF8000000000000ULL, 0x7FF4000000000000ULL
        };

        // The last four values of each list are the infinities and the NaNs.
        constexpr size_t special_values = 4;

        std::vector<semantic_input> inputs{};
        uint64_t state = 0x9E3779B97F4A7C15ULL + static_cast<uint64_t>(set) * 0x1234567ULL;

        const auto count = set == operand_set::strings ? 48 : 28;

        for (int index = 0; index < count; ++index)
        {
            semantic_input input{};
            input.rax = lengths[next_random(state) % lengths.size()];
            input.rdx = lengths[next_random(state) % lengths.size()];

            const auto fill = [&](uint8_t* bytes) {
                for (size_t i = 0; i < 16; ++i)
                {
                    switch (set)
                    {
                    case operand_set::integers:
                        bytes[i] = static_cast<uint8_t>(next_random(state) >> 24);
                        break;

                    case operand_set::strings:
                        bytes[i] = alphabet[next_random(state) % alphabet.size()];
                        break;

                    case operand_set::singles:
                    case operand_set::finite_singles:
                        if ((i % 4) == 0)
                        {
                            const auto limit = single_values.size()
                                - (set == operand_set::finite_singles ? special_values : 0);

                            const auto value = single_values[next_random(state) % limit];
                            memcpy(bytes + i, &value, sizeof(value));
                        }

                        break;

                    case operand_set::doubles:
                    case operand_set::finite_doubles:
                        if ((i % 8) == 0)
                        {
                            const auto limit = double_values.size()
                                - (set == operand_set::finite_doubles ? special_values : 0);

                            const auto value = double_values[next_random(state) % limit];
                            memcpy(bytes + i, &value, sizeof(value));
                        }

                        break;
                    }
                }
            };

            fill(input.a);
            fill(input.b);
            fill(input.c);

            if (set == operand_set::integers)
            {
                // The values at the edges of every element size.
                constexpr std::array<uint8_t, 4> edges{0x00, 0xFF, 0x80, 0x7F};

                if (index < 4)
                {
                    memset(input.a, edges[static_cast<size_t>(index)], sizeof(input.a));
                }
                else if (index < 8)
                {
                    memset(input.b, edges[static_cast<size_t>(index - 4)], sizeof(input.b));
                }

                input.rax = next_random(state);
                input.rdx = index % 5 == 0 ? 0 : next_random(state);
            }
            else if (set == operand_set::strings && (index % 3) == 0)
            {
                // The second string shares a part with the first, so that the comparisons find something.
                const auto offset = next_random(state) % 8;
                const auto size = 1 + next_random(state) % 8;

                memcpy(input.b + offset, input.a + (next_random(state) % 8), size);
            }

            inputs.push_back(input);
        }

        return inputs;
    }

    using semantic_function = void (*)(const semantic_input*, semantic_output*);

    // push rbx; mov rbx, rdx; mov r8, rcx; movdqu xmm0, [r8]; movdqu xmm1, [r8+16]; movdqu xmm2, [r8+48];
    // mov rax, [r8+32]; mov rdx, [r8+40]; xor ecx, ecx; xor r9d, r9d
    constexpr std::array<uint8_t, 37> semantic_prologue{0x53, 0x48, 0x89, 0xD3, 0x49, 0x89, 0xC8, 0xF3, 0x41, 0x0F,
                                                        0x6F, 0x00, 0xF3, 0x41, 0x0F, 0x6F, 0x48, 0x10, 0xF3, 0x41,
                                                        0x0F, 0x6F, 0x50, 0x30, 0x49, 0x8B, 0x40, 0x20, 0x49, 0x8B,
                                                        0x50, 0x28, 0x31, 0xC9, 0x45, 0x31, 0xC9};

    // pushfq; pop r9; movdqu [rbx], xmm0; mov [rbx+16], rcx; mov [rbx+24], rax; mov [rbx+32], r9; movdqu [rbx+40],
    // xmm2; pop rbx; ret
    constexpr std::array<uint8_t, 26> semantic_epilogue{0x9C, 0x41, 0x59, 0xF3, 0x0F, 0x7F, 0x03, 0x48, 0x89,
                                                        0x4B, 0x10, 0x48, 0x89, 0x43, 0x18, 0x4C, 0x89, 0x4B,
                                                        0x20, 0xF3, 0x0F, 0x7F, 0x53, 0x28, 0x5B, 0xC3};

    // The code page holds the function. False when the instruction faults.
    bool call_semantic_function(
        const semantic_input* inputs,
        const size_t count,
        const uint64_t flags,
        uint64_t* hash,
        DWORD* code
    )
    {
        __try
        {
            const auto function = reinterpret_cast<semantic_function>(code_page);

            for (size_t i = 0; i < count; ++i)
            {
                semantic_output output{};
                function(&inputs[i], &output);
                output.flags &= flags;
                hash_bytes(*hash, &output, sizeof(output));
            }

            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            *code = GetExceptionCode();
            return false;
        }
    }

    bool run_semantic_form(
        const semantic_form& form,
        const std::vector<semantic_input>& inputs,
        uint64_t& hash,
        DWORD& code,
        const bool print_details
    )
    {
        const auto rounds = form.immediates ? form.immediates : 1;

        for (uint32_t immediate = 0; immediate < rounds; ++immediate)
        {
            auto* cursor = code_page;

            memset(code_page, 0xCC, 0x1000);
            memcpy(cursor, semantic_prologue.data(), semantic_prologue.size());
            cursor += semantic_prologue.size();
            memcpy(cursor, form.code.data(), form.code.size());
            cursor += form.code.size();

            if (form.immediates)
            {
                *cursor++ = static_cast<uint8_t>(immediate);
            }

            memcpy(cursor, semantic_epilogue.data(), semantic_epilogue.size());
            FlushInstructionCache(GetCurrentProcess(), code_page, 0x1000);

            uint64_t round_hash = fnv_offset;

            if (!call_semantic_function(inputs.data(), inputs.size(), form.flags, &round_hash, &code))
            {
                return false;
            }

            if (print_details)
            {
                printf("    %s %02X %016llX\n", form.name, immediate, round_hash);
            }

            hash_bytes(hash, &round_hash, sizeof(round_hash));
        }

        return true;
    }

    std::vector<semantic_form> make_semantic_forms()
    {
        using set = operand_set;

        std::vector<semantic_form> forms{};

        const auto add = [&](const char* name,
                             std::vector<uint8_t> code,
                             const uint32_t immediates = 0,
                             const set operands = set::integers,
                             const uint64_t flags = all_flags) {
            forms.push_back(semantic_form{name, std::move(code), immediates, operands, flags});
        };

        // xmm0 = op(xmm0, xmm1) with a three-byte opcode 66 0F 38 xx
        const auto vector = [&](const char* name, const uint8_t opcode, const set operands = set::integers) {
            add(name, {0x66, 0x0F, 0x38, opcode, 0xC1}, 0, operands);
        };

        // xmm0 = op(xmm0, xmm1, imm8) with a three-byte opcode 66 0F 3A xx
        const auto vector_immediate =
            [&](const char* name, const uint8_t opcode, const uint32_t immediates, const set operands = set::integers) {
                add(name, {0x66, 0x0F, 0x3A, opcode, 0xC1}, immediates, operands);
            };

        // SSSE3
        vector("pshufb", 0x00);
        vector("phaddw", 0x01);
        vector("phaddd", 0x02);
        vector("phaddsw", 0x03);
        vector("pmaddubsw", 0x04);
        vector("phsubw", 0x05);
        vector("phsubd", 0x06);
        vector("phsubsw", 0x07);
        vector("psignb", 0x08);
        vector("psignw", 0x09);
        vector("psignd", 0x0A);
        vector("pmulhrsw", 0x0B);
        vector("pabsb", 0x1C);
        vector("pabsw", 0x1D);
        vector("pabsd", 0x1E);

        vector_immediate("palignr", 0x0F, 34);

        // SSE4.1. The variable blends take their mask in xmm0, so they blend into xmm2.
        add("pblendvb", {0x66, 0x0F, 0x38, 0x10, 0xD1});
        add("blendvps", {0x66, 0x0F, 0x38, 0x14, 0xD1}, 0, set::singles);
        add("blendvpd", {0x66, 0x0F, 0x38, 0x15, 0xD1}, 0, set::doubles);

        vector("ptest", 0x17);
        vector("pmovsxbw", 0x20);
        vector("pmovsxbd", 0x21);
        vector("pmovsxbq", 0x22);
        vector("pmovsxwd", 0x23);
        vector("pmovsxwq", 0x24);
        vector("pmovsxdq", 0x25);
        vector("pmuldq", 0x28);
        vector("pcmpeqq", 0x29);
        vector("packusdw", 0x2B);
        vector("pmovzxbw", 0x30);
        vector("pmovzxbd", 0x31);
        vector("pmovzxbq", 0x32);
        vector("pmovzxwd", 0x33);
        vector("pmovzxwq", 0x34);
        vector("pmovzxdq", 0x35);
        vector("pminsb", 0x38);
        vector("pminsd", 0x39);
        vector("pminuw", 0x3A);
        vector("pminud", 0x3B);
        vector("pmaxsb", 0x3C);
        vector("pmaxsd", 0x3D);
        vector("pmaxuw", 0x3E);
        vector("pmaxud", 0x3F);
        vector("pmulld", 0x40);
        vector("phminposuw", 0x41);

        vector_immediate("roundps", 0x08, 16, set::singles);
        vector_immediate("roundpd", 0x09, 16, set::doubles);
        vector_immediate("roundss", 0x0A, 16, set::singles);
        vector_immediate("roundsd", 0x0B, 16, set::doubles);
        vector_immediate("blendps", 0x0C, 16, set::singles);
        vector_immediate("blendpd", 0x0D, 4, set::doubles);
        vector_immediate("pblendw", 0x0E, 256);

        add("pextrb", {0x66, 0x0F, 0x3A, 0x14, 0xC0}, 16);
        add("pextrw", {0x66, 0x0F, 0x3A, 0x15, 0xC0}, 8);
        add("pextrd", {0x66, 0x0F, 0x3A, 0x16, 0xC0}, 4);
        add("pextrq", {0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC0}, 2);
        add("extractps", {0x66, 0x0F, 0x3A, 0x17, 0xC0}, 4, set::singles);
        add("pinsrb", {0x66, 0x0F, 0x3A, 0x20, 0xC2}, 16);

        vector_immediate("insertps", 0x21, 256, set::singles);
        add("pinsrd", {0x66, 0x0F, 0x3A, 0x22, 0xC2}, 4);
        add("pinsrq", {0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC2}, 2);

        vector_immediate("dpps", 0x40, 256, set::finite_singles);
        vector_immediate("dppd", 0x41, 64, set::finite_doubles);
        vector_immediate("mpsadbw", 0x42, 8);

        // SSE4.2
        vector("pcmpgtq", 0x37);

        vector_immediate("pcmpestrm", 0x60, 128, set::strings);
        vector_immediate("pcmpestri", 0x61, 128, set::strings);
        vector_immediate("pcmpistrm", 0x62, 128, set::strings);
        vector_immediate("pcmpistri", 0x63, 128, set::strings);

        // With REX.W the lengths are 64 bits wide.
        add("pcmpestrm with 64-bit lengths", {0x66, 0x48, 0x0F, 0x3A, 0x60, 0xC1}, 128, set::strings);
        add("pcmpestri with 64-bit lengths", {0x66, 0x48, 0x0F, 0x3A, 0x61, 0xC1}, 128, set::strings);
        add("crc32 r32, r8", {0xF2, 0x0F, 0x38, 0xF0, 0xC2});
        add("crc32 r32, r16", {0x66, 0xF2, 0x0F, 0x38, 0xF1, 0xC2});
        add("crc32 r32, r32", {0xF2, 0x0F, 0x38, 0xF1, 0xC2});
        add("crc32 r64, r64", {0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC2});
        add("popcnt r32", {0xF3, 0x0F, 0xB8, 0xC2});
        add("popcnt r64", {0xF3, 0x48, 0x0F, 0xB8, 0xC2});

        // AES and carry-less multiplication
        vector("aesimc", 0xDB);
        vector("aesenc", 0xDC);
        vector("aesenclast", 0xDD);
        vector("aesdec", 0xDE);
        vector("aesdeclast", 0xDF);

        vector_immediate("aeskeygenassist", 0xDF, 256);
        vector_immediate("pclmulqdq", 0x44, 32);

        // General purpose extensions. lzcnt defines CF and ZF, adcx only CF and adox only OF.
        add("lzcnt r32", {0xF3, 0x0F, 0xBD, 0xC2}, 0, set::integers, 0x41);
        add("lzcnt r64", {0xF3, 0x48, 0x0F, 0xBD, 0xC2}, 0, set::integers, 0x41);
        add("movbe r32, m32", {0x41, 0x0F, 0x38, 0xF0, 0x00});
        add("movbe r64, m64", {0x49, 0x0F, 0x38, 0xF0, 0x00});

        return forms;
    }

    // What a real processor computes (see print_semantics).
    constexpr std::array<semantic_expectation, 88> semantic_expectations{
        {
            {"pshufb", 0x761F2442F9271CC4ULL},
            {"phaddw", 0x0B581CE54045D0C3ULL},
            {"phaddd", 0x7B0BA73A6439E3F1ULL},
            {"phaddsw", 0xFA4816BD341E0EF6ULL},
            {"pmaddubsw", 0x59FB067E2EE3B7D6ULL},
            {"phsubw", 0xAEDC5E5E9108A37BULL},
            {"phsubd", 0xB438F1D057B207EAULL},
            {"phsubsw", 0xB6D5FD2EB9D95805ULL},
            {"psignb", 0xE237841BEFB26593ULL},
            {"psignw", 0x4B44E5608C3433F7ULL},
            {"psignd", 0x77111F688949CABCULL},
            {"pmulhrsw", 0x467CA11552774E64ULL},
            {"pabsb", 0x75C6965701CA7840ULL},
            {"pabsw", 0xB288C22DEE82111CULL},
            {"pabsd", 0x5894197B47436541ULL},
            {"palignr", 0xCC49BD423F3838D0ULL},
            {"pblendvb", 0x5F4D957F88821BDBULL},
            {"blendvps", 0x7B3588F747B47A81ULL},
            {"blendvpd", 0xB88041B001F943AEULL},
            {"ptest", 0x1C83063F4E1B1977ULL},
            {"pmovsxbw", 0x7A2E2AEF5981DD2DULL},
            {"pmovsxbd", 0x7FD81850B7F4E8D0ULL},
            {"pmovsxbq", 0x13DE116D43ED08C8ULL},
            {"pmovsxwd", 0xD3DBFA765CF5A280ULL},
            {"pmovsxwq", 0x175785797DDE4717ULL},
            {"pmovsxdq", 0x3665EA76FF704D76ULL},
            {"pmuldq", 0x3438C66F266A9B61ULL},
            {"pcmpeqq", 0xF342FADCE656D8A7ULL},
            {"packusdw", 0x7B2AD8D33689E8E1ULL},
            {"pmovzxbw", 0x9C6D65662DC9FF1BULL},
            {"pmovzxbd", 0x11E095E282492F7BULL},
            {"pmovzxbq", 0xEB3EEABDC2B24EDBULL},
            {"pmovzxwd", 0x6D67581E2003ECC7ULL},
            {"pmovzxwq", 0x900F6E3E6291EA66ULL},
            {"pmovzxdq", 0x0807ACF28758F520ULL},
            {"pminsb", 0x1BAA144CB981BC37ULL},
            {"pminsd", 0x8B3378D0666C5729ULL},
            {"pminuw", 0x7C50100724DDA6C3ULL},
            {"pminud", 0x02F4EB9EE307B545ULL},
            {"pmaxsb", 0xA227674EE1E33BB5ULL},
            {"pmaxsd", 0x0D6DC257D5A612F3ULL},
            {"pmaxuw", 0x997D83725021F4D9ULL},
            {"pmaxud", 0x2A1544691C51CB3EULL},
            {"pmulld", 0x2B61959DD7A3B75BULL},
            {"phminposuw", 0x5C9C320446673310ULL},
            {"roundps", 0xCFC23CB71C2CF301ULL},
            {"roundpd", 0x4941CDD626AC0A39ULL},
            {"roundss", 0x8ED9B86A8F6ED8E1ULL},
            {"roundsd", 0xC21A9E02FF2FF7D5ULL},
            {"blendps", 0x6413AB1B91AD7FFEULL},
            {"blendpd", 0x102D78FADEF11F7EULL},
            {"pblendw", 0x635A8EAE575BA50AULL},
            {"pextrb", 0x948D4EDDCE97E239ULL},
            {"pextrw", 0x7801A32AD519EAFBULL},
            {"pextrd", 0x9485C32184D3D2FEULL},
            {"pextrq", 0x0B229C4AD3411A35ULL},
            {"extractps", 0x09EC562A43CC827EULL},
            {"pinsrb", 0x3A84D286E1213BD8ULL},
            {"insertps", 0x1622E1BF9DA3273EULL},
            {"pinsrd", 0x9799D9885623F3E6ULL},
            {"pinsrq", 0x59E507461C798E95ULL},
            {"dpps", 0x1D6C6BE5A1406B1CULL},
            {"dppd", 0x331D9D470AB93ABDULL},
            {"mpsadbw", 0x7AF98635CFDF863BULL},
            {"pcmpgtq", 0x97007F519515B4FEULL},
            {"pcmpestrm", 0x0857F1F8F6FBF89FULL},
            {"pcmpestri", 0xB395DFD62DB1AED9ULL},
            {"pcmpistrm", 0x5063E26F13A9122EULL},
            {"pcmpistri", 0x05E25997AFD9B82FULL},
            {"pcmpestrm with 64-bit lengths", 0xA079F4B43EE0B705ULL},
            {"pcmpestri with 64-bit lengths", 0x936F3E9C433517ADULL},
            {"crc32 r32, r8", 0x80BC138C5A7D6609ULL},
            {"crc32 r32, r16", 0x6B0F05F93408950BULL},
            {"crc32 r32, r32", 0xC385BF0D309D0919ULL},
            {"crc32 r64, r64", 0xB7CCE47C88928358ULL},
            {"popcnt r32", 0x9EC7FA45CE967DF1ULL},
            {"popcnt r64", 0x594CBFD8CD3B9C90ULL},
            {"aesimc", 0x62BF92C5387E625AULL},
            {"aesenc", 0x244D6EB3879CCD4EULL},
            {"aesenclast", 0x734BC2857186B4F0ULL},
            {"aesdec", 0x1AD5D9A7C125967CULL},
            {"aesdeclast", 0xEA599083951F383DULL},
            {"aeskeygenassist", 0xF4A77AACE11A616EULL},
            {"pclmulqdq", 0x4320255C3C25EFD5ULL},
            {"lzcnt r32", 0x0388AF16A43924C7ULL},
            {"lzcnt r64", 0x20441664233639F2ULL},
            {"movbe r32, m32", 0x5D66A5D58B7AC30EULL},
            {"movbe r64, m64", 0x3D809C72E8B2E3EDULL},
        },
    };

    void check_semantics_with(const bool print, const bool print_details)
    {
        std::array<std::vector<semantic_input>, 6> inputs{};

        for (size_t i = 0; i < inputs.size(); ++i)
        {
            inputs[i] = make_semantic_inputs(static_cast<operand_set>(i));
        }

        for (const auto& form : make_semantic_forms())
        {
            uint64_t hash = fnv_offset;
            DWORD code{};

            const auto ran = run_semantic_form(
                form, inputs[static_cast<size_t>(form.operands)], hash, code, print_details
            );

            if (print)
            {
                printf("        {\"%s\", 0x%016llXULL},\n", form.name, ran ? hash : 0);
                continue;
            }

            uint64_t expected{};

            for (const auto& entry : semantic_expectations)
            {
                if (strcmp(entry.name, form.name) == 0)
                {
                    expected = entry.hash;
                }
            }

            std::array<char, 64> name{};
            snprintf(name.data(), name.size(), "result of %s", form.name);

            if (!ran)
            {
                report(false, name.data(), "raised 0x%08lX", code);
            }
            else
            {
                report(hash == expected, name.data(), "hash %016llX, a real processor gives %016llX", hash, expected);
            }
        }
    }

    void check_semantics()
    {
        check_semantics_with(false, false);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Processor state

    void check_processor_state()
    {
        // Every exception masked, rounding to nearest. The exception flags are whatever the program computed so far.
        report((_mm_getcsr() & ~0x3Fu) == 0x1F80, "MXCSR", "0x%04X, expected 0x1F80 and exception flags", _mm_getcsr());

        // fnstcw [rdx]
        memset(data_page, 0, 64);
        run({0xD9, 0x3A}, 0, reinterpret_cast<uint64_t>(data_page));

        uint16_t control_word{};
        memcpy(&control_word, data_page, sizeof(control_word));
        report(control_word == 0x27F, "x87 control word", "0x%04X, expected 0x027F", control_word);

        // fldz; fnstenv [rdx]; fstp st(0): the environment holds the address of the last x87 instruction.
        memset(data_page, 0, 64);
        run({0xD9, 0xEE, 0xD9, 0x32, 0xDD, 0xD8}, 0, reinterpret_cast<uint64_t>(data_page));

        uint32_t instruction_pointer{};
        memcpy(&instruction_pointer, data_page + 12, sizeof(instruction_pointer));

        report(
            instruction_pointer == static_cast<uint32_t>(reinterpret_cast<uint64_t>(code_page)),
            "fnstenv instruction pointer",
            "0x%08X, expected 0x%08X",
            instruction_pointer,
            static_cast<uint32_t>(reinterpret_cast<uint64_t>(code_page))
        );

        // pushfq; pop rax
        const auto flags = run({0x9C, 0x58});

        report(
            (flags.value & 0x200) != 0 && (flags.value & 0x100) == 0,
            "rflags",
            "0x%llx, expected IF set and TF clear",
            flags.value
        );

        CONTEXT context{};
        context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        const auto got = GetThreadContext(GetCurrentThread(), &context);

        report(
            got && context.Dr0 == 0 && context.Dr7 == 0,
            "debug registers",
            "Dr0=0x%llx Dr7=0x%llx",
            context.Dr0,
            context.Dr7
        );

        // The exceptions of a computation stay in the status registers until the program clears them. 1/3 is inexact.
        // mov dword [rdx], 0x1F80; ldmxcsr [rdx]; mov eax, 3.0f; movd xmm1, eax; mov eax, 1.0f; movd xmm0, eax;
        // divss xmm0, xmm1; stmxcsr [rdx+4]; mov eax, [rdx+4]; ldmxcsr [rdx]
        const auto sse_flags = run(
            {0xC7, 0x02, 0x80, 0x1F, 0x00, 0x00, 0x0F, 0xAE, 0x12, 0xB8, 0x00, 0x00, 0x40, 0x40,
             0x66, 0x0F, 0x6E, 0xC8, 0xB8, 0x00, 0x00, 0x80, 0x3F, 0x66, 0x0F, 0x6E, 0xC0, 0xF3,
             0x0F, 0x5E, 0xC1, 0x0F, 0xAE, 0x5A, 0x04, 0x8B, 0x42, 0x04, 0x0F, 0xAE, 0x12},
            0,
            reinterpret_cast<uint64_t>(data_page)
        );

        report(
            sse_flags.returned && static_cast<uint32_t>(sse_flags.value) == 0x1FA0,
            "MXCSR after an inexact division",
            "0x%04X, expected 0x1FA0 (the precision flag)",
            static_cast<uint32_t>(sse_flags.value)
        );

        // fnclex; fld1; mov dword [rdx], 3; fidiv dword [rdx]; fnstsw ax; fstp st(0); fnclex
        const auto x87_flags = run(
            {0xDB,
             0xE2,
             0xD9,
             0xE8,
             0xC7,
             0x02,
             0x03,
             0x00,
             0x00,
             0x00,
             0xDA,
             0x32,
             0xDF,
             0xE0,
             0xDD,
             0xD8,
             0xDB,
             0xE2},
            0,
            reinterpret_cast<uint64_t>(data_page)
        );

        report(
            x87_flags.returned && (x87_flags.value & 0x3F) == 0x20,
            "x87 status word after an inexact division",
            "0x%04X, expected the precision flag (0x20) alone",
            static_cast<uint32_t>(x87_flags.value & 0xFFFF)
        );

        // smsw eax: the low half of CR0, unless the processor keeps it from ring 3 (UMIP). Windows runs with protected
        // mode, paging, write protection, the alignment mask and native x87 errors; the task switched bit comes and
        // goes.
        const auto machine_status = run({0x0F, 0x01, 0xE0});

        report(
            machine_status.returned ? (machine_status.value & 0xFFFFFFF7) == 0x80050033
                                    : machine_status.f.code == static_cast<DWORD>(STATUS_PRIVILEGED_INSTRUCTION),
            "smsw",
            machine_status.returned ? "CR0 = 0x%08llX, expected 0x80050033" : "exception 0x%08llX",
            machine_status.returned ? machine_status.value : machine_status.f.code
        );

        // pushfq; or qword [rsp], 0x3000; popfq; pushfq; pop rax: ring 3 cannot raise its I/O privilege level.
        const auto io_level = run({0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x30, 0x00, 0x00, 0x9D, 0x9C, 0x58});

        report(
            io_level.returned && (io_level.value & 0x3000) == 0,
            "popfq leaves the I/O privilege level",
            "rflags 0x%llx",
            io_level.value
        );

        // pushfq; xor qword [rsp], 0x200000; popfq; pushfq; pop rax; push rax; and qword [rsp], ~0x200000; popfq:
        // the ID flag can be changed, which is how a program finds out that there is a CPUID instruction.
        const auto id_flag = run({0x9C, 0x48, 0x81, 0x34, 0x24, 0x00, 0x00, 0x20, 0x00, 0x9D, 0x9C,
                                  0x58, 0x50, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFF, 0xDF, 0xFF, 0x9D});

        report(
            id_flag.returned && (id_flag.value & 0x200000) != 0,
            "ID flag",
            "rflags 0x%llx after setting it",
            id_flag.value
        );
    }

    volatile LONG hardware_breakpoint_hits = 0;
    void* hardware_breakpoint_target = nullptr;

    LONG CALLBACK hardware_breakpoint_handler(EXCEPTION_POINTERS* pointers)
    {
        if (pointers->ExceptionRecord->ExceptionCode == STATUS_SINGLE_STEP
            && pointers->ExceptionRecord->ExceptionAddress == hardware_breakpoint_target)
        {
            InterlockedIncrement(&hardware_breakpoint_hits);
            pointers->ContextRecord->Dr0 = 0;
            pointers->ContextRecord->Dr7 = 0;

            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    void check_hardware_breakpoint()
    {
        memset(code_page, 0xCC, 0x1000);

        const std::array<uint8_t, 6> function{0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3};
        memcpy(code_page + 0x800, function.data(), function.size());
        FlushInstructionCache(GetCurrentProcess(), code_page, 0x1000);
        hardware_breakpoint_target = code_page + 0x800;

        const auto handler = AddVectoredExceptionHandler(1, hardware_breakpoint_handler);
        CONTEXT context{};

        context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        context.Dr0 = reinterpret_cast<uint64_t>(hardware_breakpoint_target);
        context.Dr7 = 1;

        const auto set = SetThreadContext(GetCurrentThread(), &context);
        const auto value = reinterpret_cast<int (*)()>(hardware_breakpoint_target)();

        RemoveVectoredExceptionHandler(handler);

        context = {};
        context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        SetThreadContext(GetCurrentThread(), &context);

        report(
            set && hardware_breakpoint_hits == 1 && value == 42,
            "hardware breakpoint",
            "%ld single-step exceptions, expected 1",
            hardware_breakpoint_hits
        );
    }

    // The pages of a 16 page region GetWriteWatch reports, a bit for each.
    uint32_t written_pages(uint8_t* base, const DWORD flags = 0)
    {
        std::array<void*, 16> addresses{};
        ULONG_PTR count = addresses.size();
        ULONG granularity{};

        if (GetWriteWatch(flags, base, 16 * 0x1000, addresses.data(), &count, &granularity) != 0
            || granularity != 0x1000)
        {
            return 0x80000000;
        }

        uint32_t mask{};

        for (ULONG_PTR i = 0; i < count; ++i)
        {
            mask |= 1U << ((static_cast<uint8_t*>(addresses[i]) - base) / 0x1000);
        }

        return mask;
    }

    // Which pages count as written. A tool that only notes the writes of the program's own instructions, or that
    // marks whatever an API was handed, answers differently from Windows here.
    void check_write_watch()
    {
        auto* watched = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 16 * 0x1000, MEM_COMMIT | MEM_RESERVE | MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        if (!watched)
        {
            report(false, "write watch: first access", "MEM_WRITE_WATCH allocation failed with %lu", GetLastError());
            return;
        }

        // A page counts from its first access on, also one that only reads it: that is what brings the page in.
        const auto fresh = written_pages(watched);
        volatile uint8_t sink = watched[3 * 0x1000];
        const auto after_read = written_pages(watched);

        report(
            fresh == 0 && after_read == 0x8,
            "write watch: first access",
            "fresh 0x%X, after a read of page 3 0x%X",
            fresh,
            after_read
        );

        // After a reset only writes count, and a reset takes exactly the pages it returns.
        watched[5 * 0x1000] = 1;
        *reinterpret_cast<volatile uint16_t*>(watched + 2 * 0x1000 - 1) = 0x0101;

        const auto reset = written_pages(watched, WRITE_WATCH_FLAG_RESET);

        sink = watched[5 * 0x1000];

        const auto after_reset = written_pages(watched);

        watched[5 * 0x1000] = 2;

        const auto rewritten = written_pages(watched);

        report(
            reset == 0x2E && after_reset == 0 && rewritten == 0x20,
            "write watch: reset",
            "the reset returned 0x%X, then 0x%X, after a write to page 5 0x%X",
            reset,
            after_reset,
            rewritten
        );

        // What the system writes for the program counts, and what it does not write does not.
        ResetWriteWatch(watched, 16 * 0x1000);

        const auto missing = GetEnvironmentVariableA(
            "ThisVariableDoesNotExist-7f3a", reinterpret_cast<char*>(watched), 0x1000
        );

        const auto not_written = written_pages(watched);
        std::array<char, 32> source{};
        SIZE_T copied{};

        const auto read = ReadProcessMemory(
            GetCurrentProcess(), source.data(), watched + 6 * 0x1000 + 0xFF0, source.size(), &copied
        );

        const auto by_system = written_pages(watched, WRITE_WATCH_FLAG_RESET);

        report(
            missing == 0 && not_written == 0 && read && by_system == 0xC0,
            "write watch: writes by the system",
            "after a call that writes nothing 0x%X, after a copy into pages 6 and 7 0x%X",
            not_written,
            by_system
        );

        // A change of protection is not a write, and a page that is decommitted is forgotten.
        DWORD old{};
        VirtualProtect(watched + 12 * 0x1000, 0x1000, PAGE_READONLY, &old);
        VirtualProtect(watched + 12 * 0x1000, 0x1000, PAGE_READWRITE, &old);

        const auto protected_page = written_pages(watched);

        watched[14 * 0x1000] = 1;
        VirtualFree(watched + 14 * 0x1000, 0x1000, MEM_DECOMMIT);

        const auto decommitted = written_pages(watched);

        VirtualAlloc(watched + 14 * 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE);

        const auto committed_again = written_pages(watched);

        report(
            protected_page == 0 && decommitted == 0 && committed_again == 0,
            "write watch: protection and decommit",
            "after protecting page 12 0x%X, after decommitting page 14 0x%X, committed again 0x%X",
            protected_page,
            decommitted,
            committed_again
        );

        // Only what was reserved to be watched is.
        std::array<void*, 4> addresses{};
        ULONG_PTR count = addresses.size();
        ULONG granularity{};

        SetLastError(0);

        const auto* unreserved = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        const auto unreserved_error = GetLastError();
        auto* plain = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

        SetLastError(0);

        const auto unwatched = GetWriteWatch(0, plain, 0x1000, addresses.data(), &count, &granularity);
        const auto unwatched_error = GetLastError();

        VirtualFree(plain, 0, MEM_RELEASE);
        VirtualFree(watched, 0, MEM_RELEASE);
        SetLastError(0);

        const auto released = GetWriteWatch(0, watched, 0x1000, addresses.data(), &count, &granularity);
        const auto released_error = GetLastError();

        report(
            !unreserved && unreserved_error == ERROR_INVALID_PARAMETER && unwatched != 0
                && unwatched_error == ERROR_INVALID_PARAMETER && released != 0
                && released_error == ERROR_INVALID_PARAMETER,
            "write watch: what is not watched",
            "without MEM_RESERVE error %lu, plain memory error %lu, released memory error %lu",
            unreserved_error,
            unwatched_error,
            released_error
        );

        (void)sink;
    }

    void check_memory()
    {
        // Code that changes after it ran once.
        const auto first = run({0xB8, 0x01, 0x00, 0x00, 0x00});

        code_page[1] = 2;

        uint64_t second{};
        fault f{};

        call_guarded(code_page, 0, 0, &second, &f);

        report(
            first.value == 1 && second == 2,
            "self-modifying code",
            "first call %llu, after the patch %llu",
            first.value,
            second
        );

        const auto watched = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, 0x4000, MEM_COMMIT | MEM_RESERVE | MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        if (watched)
        {
            watched[0x2000] = 1;

            std::array<void*, 4> addresses{};
            ULONG_PTR count = addresses.size();
            ULONG granularity{};
            const auto status = GetWriteWatch(0, watched, 0x4000, addresses.data(), &count, &granularity);

            report(
                status == 0 && count == 1 && addresses[0] == watched + 0x2000,
                "write watch",
                "%llu written pages reported",
                count
            );

            VirtualFree(watched, 0, MEM_RELEASE);
        }
        else
        {
            report(false, "write watch", "MEM_WRITE_WATCH allocation failed with %lu", GetLastError());
        }

        check_write_watch();

        MEMORY_BASIC_INFORMATION information{};
        const auto size = VirtualQuery(reinterpret_cast<void*>(0x7FFE0000), &information, sizeof(information));

        report(
            size != 0 && information.State == MEM_COMMIT && information.Protect == PAGE_READONLY
                && information.Type == MEM_PRIVATE,
            "KUSER_SHARED_DATA mapping",
            "state 0x%lX protect 0x%lX type 0x%lX",
            information.State,
            information.Protect,
            information.Type
        );

        const auto shared_write = run({0x48, 0x89, 0x01}, 0x7FFE0008);

        report(
            !shared_write.returned && shared_write.f.code == STATUS_ACCESS_VIOLATION && shared_write.f.info0 == 1
                && shared_write.f.info1 == 0x7FFE0008,
            "KUSER_SHARED_DATA is read-only",
            "%s 0x%08lX type %llu address 0x%llx",
            shared_write.returned ? "written" : "exception",
            shared_write.f.code,
            shared_write.f.info0,
            shared_write.f.info1
        );

        // The legacy system call gate still works on x64.
        const auto* stub = reinterpret_cast<const uint8_t*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtClose"));
        uint32_t number{};

        memcpy(&number, stub + 4, sizeof(number));

        std::vector<uint8_t> legacy{0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xCD, 0x2E};
        memcpy(legacy.data() + 4, &number, sizeof(number));

        const auto legacy_call = run(legacy, 0x123454);

        report(
            legacy_call.returned && static_cast<uint32_t>(legacy_call.value) == 0xC0000008,
            "int 2e system call",
            "%s 0x%08X, expected 0xC0000008",
            legacy_call.returned ? "returned" : "raised",
            legacy_call.returned ? static_cast<uint32_t>(legacy_call.value) : legacy_call.f.code
        );
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The kernel half of the address space, seen from user mode

    volatile LONG kernel_context_armed = 0;

    LONG CALLBACK kernel_context_handler(EXCEPTION_POINTERS* pointers)
    {
        if (pointers->ExceptionRecord->ExceptionCode == STATUS_ILLEGAL_INSTRUCTION
            && InterlockedExchange(&kernel_context_armed, 0))
        {
            // Go on after the ud2, with the selectors of the kernel.
            pointers->ContextRecord->Rip += 2;
            pointers->ContextRecord->SegCs = 0x10;
            pointers->ContextRecord->SegSs = 0x18;

            return EXCEPTION_CONTINUE_EXECUTION;
        }

        return EXCEPTION_CONTINUE_SEARCH;
    }

    void check_kernel_boundary()
    {
        constexpr uint64_t shared_page = 0xFFFFF78000000000ULL;

        // What SIDT and SGDT name is kernel memory. Reading it faults, and the fault names the address.
        const auto table = [](const char* name, const std::vector<uint8_t>& bytes) {
            memset(data_page, 0, 16);

            const auto stored = run(bytes, 0, reinterpret_cast<uint64_t>(data_page));
            uint64_t base{};

            memcpy(&base, data_page + 2, sizeof(base));

            if (!stored.returned)
            {
                report(stored.f.code == STATUS_PRIVILEGED_INSTRUCTION, name, "exception 0x%08lX", stored.f.code);
                return;
            }

            const auto read = run({0x48, 0x8B, 0x01}, base);

            report(
                !read.returned && read.f.code == STATUS_ACCESS_VIOLATION && read.f.info0 == 0 && read.f.info1 == base,
                name,
                "%s 0x%08lX type %llu address 0x%llx, the table is at 0x%llx",
                read.returned ? "read" : "exception",
                read.f.code,
                read.f.info0,
                read.f.info1,
                base
            );
        };

        table("read of the IDT", {0x0F, 0x01, 0x0A});
        table("read of the GDT", {0x0F, 0x01, 0x02});

        const auto write = run({0x48, 0x89, 0x01}, shared_page);

        report(
            !write.returned && write.f.code == STATUS_ACCESS_VIOLATION && write.f.info0 == 1
                && write.f.info1 == shared_page,
            "write to a kernel address",
            "%s 0x%08lX type %llu address 0x%llx",
            write.returned ? "written" : "exception",
            write.f.code,
            write.f.info0,
            write.f.info1
        );

        uint64_t value{};
        fault f{};
        const auto executed = call_guarded(reinterpret_cast<void*>(shared_page), 0, 0, &value, &f);

        report(
            !executed && f.code == STATUS_ACCESS_VIOLATION && f.info0 == 8 && f.info1 == shared_page,
            "call of a kernel address",
            "%s 0x%08lX type %llu address 0x%llx, expected type 8",
            executed ? "ran" : "exception",
            f.code,
            f.info0,
            f.info1
        );

        MEMORY_BASIC_INFORMATION information{};
        SIZE_T returned{};

        auto status = NtQueryVirtualMemory(
            GetCurrentProcess(), reinterpret_cast<void*>(shared_page), 0, &information, sizeof(information), &returned
        );

        report(
            static_cast<ULONG>(status) == 0xC000000D,
            "NtQueryVirtualMemory on a kernel address",
            "0x%08lX, expected STATUS_INVALID_PARAMETER",
            status
        );

        SetLastError(0);

        auto* allocated = VirtualAlloc(
            reinterpret_cast<void*>(0xFFFFA00000000000ULL), 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
        );

        report(
            !allocated && GetLastError() == ERROR_INVALID_PARAMETER,
            "VirtualAlloc at a kernel address",
            "returned %p, error %lu",
            allocated,
            GetLastError()
        );

        DWORD old_protection{};

        SetLastError(0);

        const auto changed = VirtualProtect(
            reinterpret_cast<void*>(shared_page), 0x1000, PAGE_READWRITE, &old_protection
        );

        report(
            !changed && GetLastError() == ERROR_INVALID_PARAMETER,
            "VirtualProtect on a kernel address",
            "returned %d, error %lu",
            changed,
            GetLastError()
        );

        uint64_t copied{};
        SIZE_T copied_size{};

        SetLastError(0);

        const auto copied_ok = ReadProcessMemory(
            GetCurrentProcess(), reinterpret_cast<void*>(shared_page), &copied, sizeof(copied), &copied_size
        );

        report(
            !copied_ok && GetLastError() == ERROR_NOACCESS,
            "ReadProcessMemory of a kernel address",
            "returned %d, error %lu",
            copied_ok,
            GetLastError()
        );

        // A pointer argument that names kernel memory, and one that names nothing. The kernel fails the call.
        status = NtQuerySystemInformation(SystemBasicInformation, reinterpret_cast<void*>(shared_page), 0x40, nullptr);

        report(
            static_cast<ULONG>(status) == 0xC0000005,
            "system call with a kernel pointer",
            "0x%08lX, expected STATUS_ACCESS_VIOLATION",
            status
        );

        status = NtQuerySystemInformation(SystemBasicInformation, reinterpret_cast<void*>(0x8), 0x40, nullptr);

        report(
            static_cast<ULONG>(status) == 0xC0000005,
            "system call with an unmapped pointer",
            "0x%08lX, expected STATUS_ACCESS_VIOLATION",
            status
        );

        status = NtDelayExecution(FALSE, reinterpret_cast<PLARGE_INTEGER>(shared_page));

        report(
            static_cast<ULONG>(status) == 0xC0000005,
            "system call that reads a kernel pointer",
            "0x%08lX, expected STATUS_ACCESS_VIOLATION",
            status
        );

        std::array<wchar_t, MAX_PATH> path{};
        GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));

        const auto file = CreateFileW(path.data(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        DWORD read_bytes{};

        SetLastError(0);

        const auto read_ok = file != INVALID_HANDLE_VALUE
            && ReadFile(file, reinterpret_cast<void*>(shared_page), 16, &read_bytes, nullptr);

        report(
            file != INVALID_HANDLE_VALUE && !read_ok && GetLastError() == ERROR_NOACCESS,
            "ReadFile into a kernel address",
            "returned %d, error %lu",
            read_ok,
            GetLastError()
        );

        if (file != INVALID_HANDLE_VALUE)
        {
            CloseHandle(file);
        }

        // A thread context that names the kernel's selectors does not make the thread run in ring 0.
        // ud2; mov eax, cs
        const auto handler = AddVectoredExceptionHandler(1, kernel_context_handler);

        InterlockedExchange(&kernel_context_armed, 1);

        const auto selector = run({0x0F, 0x0B, 0x8C, 0xC8});

        RemoveVectoredExceptionHandler(handler);

        report(
            selector.returned && static_cast<uint16_t>(selector.value) == 0x33,
            "context with the kernel's selectors",
            "%s, cs = 0x%04X, expected 0x0033",
            selector.returned ? "continued" : "faulted",
            static_cast<uint16_t>(selector.value)
        );

        expect_fault("privileged hlt after that context", {0xF4}, STATUS_PRIVILEGED_INSTRUCTION);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Time

    uint64_t read_kuser_time(const uint64_t offset)
    {
        const auto* time = reinterpret_cast<const volatile shared_time*>(0x7FFE0000 + offset);

        for (;;)
        {
            const LONG high = time->high1;
            const ULONG low = time->low;

            if (high == time->high2)
            {
                return (static_cast<uint64_t>(static_cast<uint32_t>(high)) << 32) | low;
            }
        }
    }

    uint64_t to_quad(const FILETIME& time)
    {
        return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    }

    // The times Windows keeps of a process and its threads: when they were created, and the processor time they
    // used. A process that was never created, or that works without using any processor, is not on Windows.
    void check_process_times()
    {
        FILETIME created{};
        FILETIME exited{};
        FILETIME kernel{};
        FILETIME user{};
        FILETIME current{};
        const auto have_process = GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user);

        GetSystemTimeAsFileTime(&current);

        const auto now = to_quad(current);
        const auto boot = now - GetTickCount64() * 10'000;
        const auto process_created = to_quad(created);

        report(
            have_process && process_created != 0 && process_created <= now && process_created + 20'000'000 >= boot,
            "process creation time",
            "created %lld ms ago, %lld ms after the machine started",
            static_cast<long long>(now - process_created) / 10'000,
            static_cast<long long>(process_created - boot) / 10'000
        );

        FILETIME thread_created{};
        const auto have_thread = GetThreadTimes(GetCurrentThread(), &thread_created, &exited, &kernel, &user);
        const auto thread_time = to_quad(thread_created);

        report(
            have_thread && thread_time != 0 && thread_time <= now && thread_time + 10'000 >= process_created,
            "thread creation time",
            "created %lld ms after the process",
            static_cast<long long>(thread_time - process_created) / 10'000
        );

        // 40 ms of work are at least a tick of the clock interrupt of processor time, and a process cannot have used
        // more processor than it has lived - on all its processors together.
        GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user);

        const auto used_before = to_quad(kernel) + to_quad(user);
        LARGE_INTEGER frequency{};
        LARGE_INTEGER start{};
        LARGE_INTEGER counter{};

        QueryPerformanceFrequency(&frequency);
        QueryPerformanceCounter(&start);

        volatile uint64_t work = 0;

        do
        {
            for (int i = 0; i < 1000; ++i)
            {
                work = work + i;
            }

            QueryPerformanceCounter(&counter);
        } while ((counter.QuadPart - start.QuadPart) * 1000 / frequency.QuadPart < 40);

        GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user);
        GetSystemTimeAsFileTime(&current);

        const auto used = to_quad(kernel) + to_quad(user);
        const auto lived = to_quad(current) - process_created;
        SYSTEM_INFO system{};

        GetSystemInfo(&system);

        report(
            used >= used_before + 156'250 && used <= lived * system.dwNumberOfProcessors + 10'000'000,
            "processor time follows the work",
            "%llu ms more after 40 ms of work, %llu ms of processor in %llu ms of life",
            (used - used_before) / 10'000,
            used / 10'000,
            lived / 10'000
        );
    }

    void check_time()
    {
        check_process_times();

        const auto first = __rdtsc();
        const auto second = __rdtsc();

        report(second > first, "rdtsc advances", "delta %llu", second - first);

        // push rbx; rdtsc; shl rdx, 32; or rax, rdx; mov r8, rax; xor eax, eax; cpuid; rdtsc; shl rdx, 32; or rax, rdx;
        // sub rax, r8; pop rbx
        run({0x53, 0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0x49, 0x89, 0xC0, 0x31, 0xC0,
             0x0F, 0xA2, 0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0x4C, 0x29, 0xC0, 0x5B});

        uint64_t sum{};
        constexpr int rounds = 200;

        for (int i = 0; i < rounds; ++i)
        {
            sum += reinterpret_cast<uint64_t (*)()>(code_page)();
        }

        const auto average = sum / rounds;

        report(
            average > 0 && average < 1000,
            "rdtsc around cpuid (bare metal)",
            "%llu cycles on average, a trapped cpuid costs over 1000",
            average
        );

        LARGE_INTEGER frequency{};
        LARGE_INTEGER counter_before{};
        LARGE_INTEGER counter_after{};

        QueryPerformanceFrequency(&frequency);
        QueryPerformanceCounter(&counter_before);

        const auto tsc_before = __rdtsc();
        const auto tick_before = GetTickCount64();
        const auto interrupt_before = read_kuser_time(0x08);

        Sleep(500);

        const auto interrupt_after = read_kuser_time(0x08);
        const auto tick_after = GetTickCount64();
        const auto tsc_after = __rdtsc();

        QueryPerformanceCounter(&counter_after);

        const auto ticks = tick_after - tick_before;
        const auto counter_ms = (counter_after.QuadPart - counter_before.QuadPart) * 1000 / frequency.QuadPart;
        const auto interrupt_ms = (interrupt_after - interrupt_before) / 10000;

        report(ticks >= 450 && ticks <= 1500, "Sleep(500) on GetTickCount64", "%llu ms", ticks);
        report(counter_ms >= 450 && counter_ms <= 1500, "Sleep(500) on QueryPerformanceCounter", "%lld ms", counter_ms);

        report(
            interrupt_ms >= 450 && interrupt_ms <= 1500,
            "Sleep(500) on the shared interrupt time",
            "%llu ms",
            interrupt_ms
        );

        const auto tsc_mhz = counter_ms > 0 ? (tsc_after - tsc_before) / 1000 / static_cast<uint64_t>(counter_ms) : 0;

        report(
            tsc_mhz >= 800 && tsc_mhz <= 6500,
            "rdtsc frequency",
            "%llu MHz measured against the performance counter",
            tsc_mhz
        );

        report(
            frequency.QuadPart == 10000000,
            "QueryPerformanceFrequency",
            "%lld, Windows 10 and later report 10000000",
            frequency.QuadPart
        );

        const auto uptime_minutes = GetTickCount64() / 60000;

        report(
            uptime_minutes >= 10, "uptime", "%llu minutes, a freshly booted sandbox has less than 10", uptime_minutes
        );

        FILETIME now{};
        GetSystemTimeAsFileTime(&now);

        const auto now_value = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        const auto shared_time = read_kuser_time(0x14);

        constexpr uint64_t year_2025 = 133800000000000000ULL;
        const auto difference = now_value > shared_time ? now_value - shared_time : shared_time - now_value;

        report(
            now_value > year_2025 && difference < 10000000,
            "system time",
            "FILETIME 0x%llx, %llu ms from the shared page",
            now_value,
            difference / 10000
        );

        LARGE_INTEGER interval{};
        interval.QuadPart = -200000; // 20 ms
        QueryPerformanceCounter(&counter_before);
        NtDelayExecution(FALSE, &interval);
        QueryPerformanceCounter(&counter_after);

        const auto delay_us = (counter_after.QuadPart - counter_before.QuadPart) * 1000000 / frequency.QuadPart;
        report(delay_us >= 19000 && delay_us <= 100000, "NtDelayExecution(20 ms)", "%lld us", delay_us);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Threads

    volatile LONG64 counters[2] = {0, 0};
    volatile LONG stop_counting = 0;

    DWORD WINAPI count_thread(void* parameter)
    {
        const auto index = reinterpret_cast<uintptr_t>(parameter);

        while (!stop_counting)
        {
            InterlockedIncrement64(&counters[index]);
        }

        return 0;
    }

    volatile LONG apc_ran = 0;

    void CALLBACK apc_routine(ULONG_PTR parameter)
    {
        InterlockedExchange(&apc_ran, static_cast<LONG>(parameter));
    }

    // A special user APC asks for no alertable wait: the system call that queues it does not come back before it ran.
    void check_special_user_apc()
    {
        using queue_function = BOOL(WINAPI*)(PAPCFUNC, HANDLE, ULONG_PTR, int);

        constexpr int special_user_apc = 1;
        constexpr LONG parameter = 9;

        const auto queue = reinterpret_cast<queue_function>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "QueueUserAPC2")
        );

        InterlockedExchange(&apc_ran, 0);

        const auto queued = queue && queue(apc_routine, GetCurrentThread(), parameter, special_user_apc);

        report(
            queued && apc_ran == parameter,
            "special user APC",
            "%s, the APC %s before the call came back",
            queued ? "queued" : "not queued",
            apc_ran == parameter ? "ran" : "did not run"
        );
    }

    DWORD WINAPI wait_for_wake(const LPVOID wake)
    {
        WaitForSingleObject(wake, INFINITE);
        return 0;
    }

    void CALLBACK wake_sleeper(ULONG_PTR)
    {
    }

    DWORD WINAPI sleep_until_woken(LPVOID)
    {
        SleepEx(INFINITE, TRUE);
        return 0;
    }

    // SYSTEM_THREAD_INFORMATION.ThreadState and WaitReason of the threads of this process, by thread id.
    std::map<DWORD, std::pair<ULONG, ULONG>> own_thread_states()
    {
        ULONG size = 0x100000;
        std::vector<uint8_t> buffer(size);
        auto status = NtQuerySystemInformation(SystemProcessInformation, buffer.data(), size, &size);

        if (static_cast<ULONG>(status) == 0xC0000004)
        {
            buffer.resize(size + 0x10000);

            status = NtQuerySystemInformation(
                SystemProcessInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &size
            );
        }

        std::map<DWORD, std::pair<ULONG, ULONG>> states{};
        const auto* entry = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buffer.data());

        while (status == 0)
        {
            if (reinterpret_cast<uint64_t>(entry->UniqueProcessId) == GetCurrentProcessId())
            {
                // The threads follow the 0x100 bytes of the process, 0x50 bytes each: the id at 0x30, the state at
                // 0x44 and the reason of a wait at 0x48.
                for (ULONG i = 0; i < entry->NumberOfThreads; ++i)
                {
                    const auto* thread = reinterpret_cast<const uint8_t*>(entry) + 0x100 + uint64_t{i} * 0x50;

                    states[static_cast<DWORD>(*reinterpret_cast<const uint64_t*>(thread + 0x30))] = {
                        *reinterpret_cast<const ULONG*>(thread + 0x44),
                        *reinterpret_cast<const ULONG*>(thread + 0x48),
                    };
                }
            }

            if (!entry->NextEntryOffset)
            {
                break;
            }

            entry = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(
                reinterpret_cast<const uint8_t*>(entry) + entry->NextEntryOffset
            );
        }

        return states;
    }

    void check_threads()
    {
        const auto first = CreateThread(nullptr, 0, count_thread, reinterpret_cast<void*>(0), 0, nullptr);
        const auto second = CreateThread(nullptr, 0, count_thread, reinterpret_cast<void*>(1), 0, nullptr);

        Sleep(100);
        InterlockedExchange(&stop_counting, 1);

        const HANDLE both[] = {first, second};
        const auto waited = WaitForMultipleObjects(2, both, TRUE, 5000);

        report(
            waited == WAIT_OBJECT_0 && counters[0] > 1000 && counters[1] > 1000,
            "two busy threads both run",
            "%lld and %lld iterations",
            counters[0],
            counters[1]
        );

        CloseHandle(first);
        CloseHandle(second);

        QueueUserAPC(apc_routine, GetCurrentThread(), 7);

        const auto sleep_result = SleepEx(0, TRUE);

        report(
            apc_ran == 7 && sleep_result == WAIT_IO_COMPLETION,
            "user APC",
            "APC %s, SleepEx returned %lu",
            apc_ran ? "ran" : "did not run",
            sleep_result
        );

        check_special_user_apc();

        report(
            (GetCurrentProcessId() % 4) == 0 && (GetCurrentThreadId() % 4) == 0 && GetCurrentProcessId() > 4,
            "process and thread ids",
            "pid %lu tid %lu",
            GetCurrentProcessId(),
            GetCurrentThreadId()
        );

        // The ids of processes and threads are the handles of one table of the kernel. Windows hands out none whose
        // bits 2 to 9 are all zero, where a page of that table begins, and no thread has the id of a process.
        const auto handed_out = [](const DWORD id) {
            return (id & 0x3FC) != 0;
        };

        bool thread_is_no_process = true;

        if (const auto processes = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); processes != INVALID_HANDLE_VALUE)
        {
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);

            for (auto more = Process32FirstW(processes, &entry); more; more = Process32NextW(processes, &entry))
            {
                thread_is_no_process = thread_is_no_process && entry.th32ProcessID != GetCurrentThreadId();
            }

            CloseHandle(processes);
        }

        report(
            handed_out(GetCurrentProcessId()) && handed_out(GetCurrentThreadId()) && thread_is_no_process,
            "ids Windows hands out",
            "pid 0x%lX and tid 0x%lX %s at the start of a page of ids, the thread %s the id of a process",
            GetCurrentProcessId(),
            GetCurrentThreadId(),
            handed_out(GetCurrentProcessId()) && handed_out(GetCurrentThreadId()) ? "are not" : "are",
            thread_is_no_process ? "has not" : "has"
        );

        // The system's list says what each thread does: the one that asks is running (2), and one that waits (5)
        // says for what - for an object it asked to wait for (UserRequest, 6), for a time to pass (DelayExecution, 4),
        // or to be resumed (Suspended, 5).
        const auto wake = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        DWORD waiter_id{};
        DWORD sleeper_id{};
        DWORD held_id{};
        const auto waiter = CreateThread(nullptr, 0, wait_for_wake, wake, 0, &waiter_id);
        const auto sleeper = CreateThread(nullptr, 0, sleep_until_woken, nullptr, 0, &sleeper_id);
        const auto held = CreateThread(nullptr, 0, wait_for_wake, wake, CREATE_SUSPENDED, &held_id);

        Sleep(200);

        auto states = own_thread_states();
        const auto self_state = states[GetCurrentThreadId()];
        const auto waiter_state = states[waiter_id];
        const auto sleeper_state = states[sleeper_id];
        const auto held_state = states[held_id];

        report(
            self_state.first == 2 && waiter_state == std::pair<ULONG, ULONG>{5, 6}
                && sleeper_state == std::pair<ULONG, ULONG>{5, 4} && held_state == std::pair<ULONG, ULONG>{5, 5},
            "states of the threads in the system's list",
            "asking %lu, waiting for an event %lu/%lu, sleeping %lu/%lu, suspended %lu/%lu (state/wait reason)",
            self_state.first,
            waiter_state.first,
            waiter_state.second,
            sleeper_state.first,
            sleeper_state.second,
            held_state.first,
            held_state.second
        );

        SetEvent(wake);
        QueueUserAPC(wake_sleeper, sleeper, 0);
        ResumeThread(held);

        const HANDLE started[] = {waiter, sleeper, held};
        WaitForMultipleObjects(3, started, TRUE, 5000);

        for (const auto thread : started)
        {
            CloseHandle(thread);
        }

        CloseHandle(wake);

        const auto timer = CreateWaitableTimerW(nullptr, TRUE, nullptr);
        LARGE_INTEGER due{};

        due.QuadPart = -1000000; // 100 ms

        const auto before = GetTickCount64();

        SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE);

        const auto timer_wait = WaitForSingleObject(timer, 5000);
        const auto elapsed = GetTickCount64() - before;

        report(
            timer_wait == WAIT_OBJECT_0 && elapsed >= 80 && elapsed <= 600,
            "waitable timer (100 ms)",
            "fired after %llu ms",
            elapsed
        );

        CloseHandle(timer);
    }

    // A thread of the idle process in the system's list: SYSTEM_THREAD_INFORMATION's id, priority, state and reason of
    // a wait, and whether it has a start address.
    struct idle_thread
    {
        uint64_t id{};
        LONG priority{};
        LONG base_priority{};
        ULONG state{};
        ULONG wait_reason{};
        bool has_start{};
    };

    std::vector<idle_thread> idle_process_threads()
    {
        ULONG size = 0x100000;
        std::vector<uint8_t> buffer(size);
        auto status = NtQuerySystemInformation(SystemProcessInformation, buffer.data(), size, &size);

        if (static_cast<ULONG>(status) == 0xC0000004)
        {
            buffer.resize(size + 0x10000);

            status = NtQuerySystemInformation(
                SystemProcessInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &size
            );
        }

        std::vector<idle_thread> threads{};
        const auto* entry = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buffer.data());

        while (status == 0)
        {
            if (reinterpret_cast<uint64_t>(entry->UniqueProcessId) == 0)
            {
                for (ULONG i = 0; i < entry->NumberOfThreads; ++i)
                {
                    const auto* thread = reinterpret_cast<const uint8_t*>(entry) + 0x100 + uint64_t{i} * 0x50;

                    threads.push_back({
                        .id = *reinterpret_cast<const uint64_t*>(thread + 0x30),
                        .priority = *reinterpret_cast<const LONG*>(thread + 0x38),
                        .base_priority = *reinterpret_cast<const LONG*>(thread + 0x3C),
                        .state = *reinterpret_cast<const ULONG*>(thread + 0x44),
                        .wait_reason = *reinterpret_cast<const ULONG*>(thread + 0x48),
                        .has_start = *reinterpret_cast<const uint64_t*>(thread + 0x20) != 0,
                    });
                }

                break;
            }

            if (!entry->NextEntryOffset)
            {
                break;
            }

            entry = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(
                reinterpret_cast<const uint8_t*>(entry) + entry->NextEntryOffset
            );
        }

        return threads;
    }

    void check_processors()
    {
        SYSTEM_INFO system{};
        GetSystemInfo(&system);

        const auto shared_count = *reinterpret_cast<const uint32_t*>(0x7FFE03C0);

        report(
            system.dwNumberOfProcessors >= 2 && system.dwNumberOfProcessors == shared_count,
            "processor count",
            "%lu processors (shared page: %u), a sandbox often has 1",
            system.dwNumberOfProcessors,
            shared_count
        );

        const auto count = std::min<DWORD>(system.dwNumberOfProcessors, 64);
        std::set<uint32_t> apic_ids{};
        bool aux_matches = true;
        const auto original = SetThreadAffinityMask(GetCurrentThread(), 1);

        for (DWORD i = 0; i < count; ++i)
        {
            if (!SetThreadAffinityMask(GetCurrentThread(), DWORD_PTR{1} << i))
            {
                continue;
            }

            Sleep(0);
            apic_ids.insert(cpuid(1).ebx >> 24);

            unsigned int aux{};
            __rdtscp(&aux);
            aux_matches = aux_matches && (aux & 0xFFF) == GetCurrentProcessorNumber();
        }

        SetThreadAffinityMask(GetCurrentThread(), original ? original : system.dwActiveProcessorMask);

        report(
            apic_ids.size() == count,
            "APIC id per processor",
            "%zu distinct ids on %lu processors",
            apic_ids.size(),
            count
        );

        report(
            aux_matches,
            "rdtscp processor number",
            "IA32_TSC_AUX %s the current processor number",
            aux_matches ? "matches" : "differs from"
        );
    }

    // ---------------------------------------------------------------------------------------------------------------
    // What the system says about itself

    void check_debugger_traces()
    {
        const auto* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
        const auto global_flag = *reinterpret_cast<const uint32_t*>(peb + 0xBC);

        report(
            peb[2] == 0 && global_flag == 0,
            "PEB debugger fields",
            "BeingDebugged=%u NtGlobalFlag=0x%X",
            peb[2],
            global_flag
        );

        const auto* heap = *reinterpret_cast<const uint8_t* const*>(peb + 0x30);
        const auto heap_flags = *reinterpret_cast<const uint32_t*>(heap + 0x70);
        const auto force_flags = *reinterpret_cast<const uint32_t*>(heap + 0x74);

        report(
            (heap_flags & ~0x2u) == 0 && force_flags == 0,
            "process heap flags",
            "Flags=0x%X ForceFlags=0x%X",
            heap_flags,
            force_flags
        );

        DWORD_PTR port{};

        auto status = NtQueryInformationProcess(
            GetCurrentProcess(), static_cast<PROCESSINFOCLASS>(7), &port, sizeof(port), nullptr
        );

        report(
            status == 0 && port == 0,
            "ProcessDebugPort",
            "status 0x%08lX port 0x%llx",
            status,
            static_cast<uint64_t>(port)
        );

        ULONG debug_flags{};

        status = NtQueryInformationProcess(
            GetCurrentProcess(), static_cast<PROCESSINFOCLASS>(0x1F), &debug_flags, sizeof(debug_flags), nullptr
        );

        report(
            status == 0 && debug_flags == 1,
            "ProcessDebugFlags",
            "status 0x%08lX flags %lu, expected 1",
            status,
            debug_flags
        );

        HANDLE debug_object{};

        status = NtQueryInformationProcess(
            GetCurrentProcess(), static_cast<PROCESSINFOCLASS>(0x1E), &debug_object, sizeof(debug_object), nullptr
        );

        report(
            static_cast<ULONG>(status) == 0xC0000353,
            "ProcessDebugObjectHandle",
            "status 0x%08lX, expected STATUS_PORT_NOT_SET",
            status
        );

        status = NtSetInformationThread(GetCurrentThread(), static_cast<THREADINFOCLASS>(0x11), nullptr, 0);

        const auto bad_length = NtSetInformationThread(
            GetCurrentThread(), static_cast<THREADINFOCLASS>(0x11), &debug_flags, sizeof(debug_flags)
        );

        report(
            status == 0 && static_cast<ULONG>(bad_length) == 0xC0000004,
            "ThreadHideFromDebugger",
            "0x%08lX, with a buffer 0x%08lX",
            status,
            bad_length
        );

        struct
        {
            BOOLEAN enabled;
            BOOLEAN not_present;
        } kernel_debugger{};

        status = NtQuerySystemInformation(
            static_cast<SYSTEM_INFORMATION_CLASS>(0x23), &kernel_debugger, sizeof(kernel_debugger), nullptr
        );

        const auto shared_debugger = *reinterpret_cast<const uint8_t*>(0x7FFE02D4);

        report(
            status == 0 && !kernel_debugger.enabled && kernel_debugger.not_present && shared_debugger == 0,
            "kernel debugger",
            "status 0x%08lX enabled=%u notPresent=%u shared=%u",
            status,
            kernel_debugger.enabled,
            kernel_debugger.not_present,
            shared_debugger
        );

        SetLastError(0);

        const auto closed = CloseHandle(reinterpret_cast<HANDLE>(0x123454));

        report(
            !closed && GetLastError() == ERROR_INVALID_HANDLE,
            "CloseHandle(bad handle)",
            "returned %d, error %lu",
            closed,
            GetLastError()
        );

        report(!IsDebuggerPresent(), "IsDebuggerPresent", "%d", IsDebuggerPresent());

        BOOL remote{};
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
        report(!remote, "CheckRemoteDebuggerPresent", "%d", remote);

        // The devices emulators and their tools are known by, which a program opens to find out where it runs.
        size_t opened = 0;

        for (const auto* name : {
                 L"\\\\.\\SogenGpu",
                 L"\\\\.\\SogenSteam",
                 L"\\\\.\\Global\\SogenGpu",
                 L"\\\\.\\Global\\SogenSteam",
                 L"\\\\.\\GLOBALROOT\\Device\\SogenGpu",
                 L"\\\\.\\GLOBALROOT\\Device\\SogenSteam",
             })
        {
            const auto device = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);

            if (device != INVALID_HANDLE_VALUE)
            {
                ++opened;
                CloseHandle(device);
            }
        }

        report(opened == 0, "no device of an emulator opens by name", "%zu of the names opened", opened);
    }

    void check_version()
    {
        RTL_OSVERSIONINFOW version{};
        version.dwOSVersionInfoSize = sizeof(version);
        RtlGetVersion(&version);

        const auto shared_major = *reinterpret_cast<const uint32_t*>(0x7FFE026C);
        const auto shared_build = *reinterpret_cast<const uint32_t*>(0x7FFE0260);
        const auto* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
        const auto peb_build = *reinterpret_cast<const uint16_t*>(peb + 0x120);

        report(
            version.dwMajorVersion == 10 && shared_major == 10 && version.dwBuildNumber == shared_build
                && peb_build == shared_build,
            "Windows version",
            "RtlGetVersion %lu.%lu.%lu, shared page build %u, PEB build %u",
            version.dwMajorVersion,
            version.dwMinorVersion,
            version.dwBuildNumber,
            shared_build,
            peb_build
        );
    }

    void check_processes()
    {
        ULONG size = 0x100000;
        std::vector<uint8_t> buffer(size);
        auto status = NtQuerySystemInformation(SystemProcessInformation, buffer.data(), size, &size);

        if (static_cast<ULONG>(status) == 0xC0000004)
        {
            buffer.resize(size + 0x10000);

            status = NtQuerySystemInformation(
                SystemProcessInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &size
            );
        }

        size_t count = 0;

        bool has_system = false;
        bool has_self = false;
        bool has_session_manager = false;
        bool has_explorer = false;

        uint64_t parent{};
        int64_t own_created{};
        int64_t system_created{};
        size_t never_created = 0;
        std::set<uint64_t> process_ids{};
        std::vector<uint64_t> thread_ids{};

        if (status == 0)
        {
            const auto* entry = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buffer.data());

            for (;;)
            {
                ++count;

                const std::wstring name = entry->ImageName.Buffer
                    ? std::wstring(entry->ImageName.Buffer, entry->ImageName.Length / 2)
                    : L"";

                const auto pid = reinterpret_cast<uint64_t>(entry->UniqueProcessId);
                has_system = has_system || (pid == 4 && name == L"System");

                has_session_manager = has_session_manager || _wcsicmp(name.c_str(), L"smss.exe") == 0
                    || _wcsicmp(name.c_str(), L"csrss.exe") == 0;

                has_explorer = has_explorer || _wcsicmp(name.c_str(), L"explorer.exe") == 0;

                // SYSTEM_PROCESS_INFORMATION.CreateTime
                const auto created = *reinterpret_cast<const int64_t*>(reinterpret_cast<const uint8_t*>(entry) + 0x20);
                never_created += pid != 0 && created == 0 ? 1 : 0;
                system_created = pid == 4 ? created : system_created;

                // A SYSTEM_THREAD_INFORMATION of 0x50 bytes for each thread follows the 0x100 bytes of the process,
                // with the thread's id at 0x30. The threads of the idle process all have the id 0.
                process_ids.insert(pid);

                for (ULONG i = 0; pid != 0 && i < entry->NumberOfThreads; ++i)
                {
                    thread_ids.push_back(*reinterpret_cast<const uint64_t*>(
                        reinterpret_cast<const uint8_t*>(entry) + 0x100 + uint64_t{i} * 0x50 + 0x30
                    ));
                }

                if (pid == GetCurrentProcessId())
                {
                    has_self = true;
                    parent = reinterpret_cast<uint64_t>(entry->Reserved2);
                    own_created = created;
                }

                if (!entry->NextEntryOffset)
                {
                    break;
                }

                entry = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(
                    reinterpret_cast<const uint8_t*>(entry) + entry->NextEntryOffset
                );
            }
        }

        report(
            status == 0 && count >= 25 && has_system && has_self && has_session_manager && has_explorer,
            "process list",
            "status 0x%08lX, %zu processes, System=%d self=%d csrss/smss=%d explorer=%d",
            status,
            count,
            has_system,
            has_self,
            has_session_manager,
            has_explorer
        );

        // Windows takes the ids of processes and threads from one table: no thread has the id of a process or of
        // another thread, and none has an id where a page of that table begins.
        size_t shared_ids = 0;
        size_t impossible_ids = 0;
        std::set<uint64_t> seen_threads{};

        for (const auto id : thread_ids)
        {
            shared_ids += process_ids.contains(id) || !seen_threads.insert(id).second ? 1 : 0;
            impossible_ids += (id & 3) != 0 || (id & 0x3FC) == 0 ? 1 : 0;
        }

        report(
            status == 0 && thread_ids.size() >= count && shared_ids == 0 && impossible_ids == 0,
            "ids of the threads of all processes",
            "%zu threads of %zu processes: %zu share an id with a process or a thread, %zu have an id Windows hands "
            "out to none",
            thread_ids.size(),
            count,
            shared_ids,
            impossible_ids
        );

        // Windows 11 24H2 has three threads of the idle process for each processor: the idle thread, whose id is 0,
        // and two of the processor's own that have ids like any thread - one that takes over long DPCs, which is the
        // next to run there (standby, 3), and one for the isolation of a core's two threads, which has never run
        // (initialized, 0). An idle thread runs (2) or is the next to run. None of them waits.
        const auto idle = idle_process_threads();
        const auto processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
        size_t idle_threads = 0;
        size_t standby = 0;
        size_t never_run = 0;
        size_t odd = 0;
        std::set<uint64_t> idle_ids{};

        for (const auto& thread : idle)
        {
            if (thread.id == 0)
            {
                idle_threads += thread.state == 2 || thread.state == 3 ? 1 : 0;
                continue;
            }

            odd += (thread.id & 3) != 0 || (thread.id & 0x3FC) == 0 || !idle_ids.insert(thread.id).second ? 1 : 0;
            standby += thread.state == 3 || thread.state == 2 ? 1 : 0;
            never_run += thread.state == 0 ? 1 : 0;
        }

        const auto first = idle.size() >= 3 ? idle.data() : nullptr;

        report(
            idle.size() == size_t{processors} * 3 && idle_threads == processors && standby == processors
                && never_run == processors && odd == 0,
            "threads of the idle process",
            "%zu threads for %lu processors: %zu idle threads, %zu standby, %zu never run, %zu with an odd id; the "
            "first three: id %llu state %lu priority %ld/%ld, id %llu state %lu reason %lu priority %ld/%ld start %d, "
            "id %llu state %lu reason %lu priority %ld/%ld start %d",
            idle.size(),
            processors,
            idle_threads,
            standby,
            never_run,
            odd,
            first ? first[0].id : 0,
            first ? first[0].state : 0,
            first ? first[0].priority : 0,
            first ? first[0].base_priority : 0,
            first ? first[1].id : 0,
            first ? first[1].state : 0,
            first ? first[1].wait_reason : 0,
            first ? first[1].priority : 0,
            first ? first[1].base_priority : 0,
            first ? first[1].has_start : 0,
            first ? first[2].id : 0,
            first ? first[2].state : 0,
            first ? first[2].wait_reason : 0,
            first ? first[2].priority : 0,
            first ? first[2].base_priority : 0,
            first ? first[2].has_start : 0
        );

        const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        bool parent_listed = false;

        if (snapshot != INVALID_HANDLE_VALUE)
        {
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);

            DWORD parent_id{};
            std::set<DWORD> ids{};

            for (auto more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry))
            {
                ids.insert(entry.th32ProcessID);

                if (entry.th32ProcessID == GetCurrentProcessId())
                {
                    parent_id = entry.th32ParentProcessID;
                }
            }

            parent_listed = parent_id != 0 && ids.contains(parent_id);
            CloseHandle(snapshot);
        }

        report(parent_listed, "parent process", "the parent %s in the process list", parent_listed ? "is" : "is not");
        (void)parent;

        // Every process was created at some time, and the list says the same of this one as the process itself is told.
        FILETIME created{};
        FILETIME other{};

        GetProcessTimes(GetCurrentProcess(), &created, &other, &other, &other);

        const auto told = static_cast<int64_t>(
            (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime
        );

        report(
            own_created != 0 && own_created == told && system_created != 0 && never_created * 10 <= count,
            "creation times in the process list",
            "own %s, System %s, %zu of %zu processes without one",
            own_created == told ? "as GetProcessTimes says" : "differs",
            system_created ? "has one" : "has none",
            never_created,
            count
        );

        std::array<void*, 1024> drivers{};
        DWORD needed{};
        const auto enumerated = EnumDeviceDrivers(drivers.data(), sizeof(drivers), &needed);
        std::array<char, MAX_PATH> first_driver{};

        if (enumerated && needed >= sizeof(void*))
        {
            GetDeviceDriverBaseNameA(drivers[0], first_driver.data(), static_cast<DWORD>(first_driver.size()));
        }

        report(
            enumerated && needed / sizeof(void*) >= 50 && _stricmp(first_driver.data(), "ntoskrnl.exe") == 0,
            "kernel module list",
            "%zu modules, the first is \"%s\"",
            needed / sizeof(void*),
            first_driver.data()
        );

        // The kernel tells the checksum each module has in its header (SystemModuleInformationEx): a module is a file
        // that was linked, and the kernel's own always has one.
        struct module_entry
        {
            USHORT next_offset;
            HANDLE section;
            void* mapped_base;
            void* image_base;
            ULONG image_size;
            ULONG flags;
            USHORT load_order_index;
            USHORT init_order_index;
            USHORT load_count;
            USHORT offset_to_file_name;
            char full_path_name[256];
            ULONG image_checksum;
            ULONG time_date_stamp;
            void* default_base;
        };

        ULONG list_size{};
        NtQuerySystemInformation(static_cast<SYSTEM_INFORMATION_CLASS>(77), nullptr, 0, &list_size);

        std::vector<uint8_t> list(list_size + sizeof(module_entry));
        size_t modules{};
        size_t with_checksum{};
        ULONG first_checksum{};

        if (NtQuerySystemInformation(
                static_cast<SYSTEM_INFORMATION_CLASS>(77), list.data(), static_cast<ULONG>(list.size()), &list_size
            )
            >= 0)
        {
            for (size_t offset = 0; offset + sizeof(module_entry) <= list_size;)
            {
                module_entry entry{};
                memcpy(&entry, list.data() + offset, sizeof(entry));

                if (!entry.next_offset)
                {
                    break;
                }

                first_checksum = modules == 0 ? entry.image_checksum : first_checksum;
                with_checksum += entry.image_checksum != 0;
                ++modules;
                offset += entry.next_offset;
            }
        }

        report(
            first_checksum != 0 && modules >= 50 && with_checksum * 10 >= modules * 9,
            "checksums of the kernel modules",
            "%zu of %zu modules have one, the kernel's is 0x%lX",
            with_checksum,
            modules,
            first_checksum
        );
    }

    std::string read_registry_string(const HKEY root, const wchar_t* key, const wchar_t* value)
    {
        std::array<wchar_t, 512> buffer{};
        DWORD size = sizeof(buffer) - sizeof(wchar_t);

        if (RegGetValueW(root, key, value, RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ, nullptr, buffer.data(), &size)
            != ERROR_SUCCESS)
        {
            return {};
        }

        std::string text{};

        for (const auto c : std::wstring(buffer.data()))
        {
            text.push_back(static_cast<char>(c));
        }

        return text;
    }

    // A structure of the SMBIOS table: its formatted part and its strings.
    struct smbios_structure
    {
        uint8_t type{};
        std::vector<uint8_t> data{};
        std::vector<std::string> strings{};

        std::string text(const size_t offset) const
        {
            if (offset >= this->data.size() || !this->data[offset] || this->data[offset] > this->strings.size())
            {
                return {};
            }

            return this->strings[this->data[offset] - 1];
        }

        template <typename T>
        T value(const size_t offset) const
        {
            T result{};

            if (offset + sizeof(T) <= this->data.size())
            {
                memcpy(&result, this->data.data() + offset, sizeof(T));
            }

            return result;
        }
    };

    std::vector<smbios_structure> read_smbios()
    {
        std::vector<smbios_structure> structures{};
        const auto size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
        std::vector<uint8_t> raw(size);

        if (size < 8 || GetSystemFirmwareTable('RSMB', 0, raw.data(), size) != size)
        {
            return structures;
        }

        size_t offset = 8;

        while (offset + 4 <= raw.size())
        {
            const auto length = raw[offset + 1];

            if (length < 4 || offset + length + 2 > raw.size())
            {
                break;
            }

            smbios_structure structure{};
            structure.type = raw[offset];

            structure.data.assign(
                raw.begin() + static_cast<ptrdiff_t>(offset), raw.begin() + static_cast<ptrdiff_t>(offset + length)
            );

            auto cursor = offset + length;

            while (cursor < raw.size() && raw[cursor])
            {
                const auto end = std::find(raw.begin() + static_cast<ptrdiff_t>(cursor), raw.end(), uint8_t{0});
                structure.strings.emplace_back(raw.begin() + static_cast<ptrdiff_t>(cursor), end);
                cursor = static_cast<size_t>(end - raw.begin()) + 1;
            }

            offset = structure.strings.empty() ? cursor + 2 : cursor + 1;

            const auto last = structure.type == 127;

            structures.push_back(std::move(structure));

            if (last)
            {
                break;
            }
        }

        return structures;
    }

    std::vector<uint8_t> read_acpi_table(const DWORD id)
    {
        const auto size = GetSystemFirmwareTable('ACPI', id, nullptr, 0);
        std::vector<uint8_t> table(size);

        if (size)
        {
            table.resize(GetSystemFirmwareTable('ACPI', id, table.data(), size));
        }

        return table;
    }

    std::string trimmed(std::string text)
    {
        while (!text.empty() && (text.back() == ' ' || text.back() == 0))
        {
            text.pop_back();
        }

        const auto first = text.find_first_not_of(' ');

        return first == std::string::npos ? std::string{} : text.substr(first);
    }

    std::vector<std::wstring> registry_children(const wchar_t* path)
    {
        std::vector<std::wstring> children{};
        HKEY key{};

        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key) != ERROR_SUCCESS)
        {
            return children;
        }

        for (DWORD index = 0;; ++index)
        {
            std::array<wchar_t, 512> name{};
            auto size = static_cast<DWORD>(name.size());

            if (RegEnumKeyExW(key, index, name.data(), &size, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            {
                break;
            }

            children.emplace_back(name.data());
        }

        RegCloseKey(key);

        return children;
    }

    std::string narrow(const std::wstring& text)
    {
        std::string result{};

        for (const auto c : text)
        {
            result.push_back(c < 0x80 ? static_cast<char>(c) : '?');
        }

        return result;
    }

    // A value that is text, whether the registry holds it as a string or as bytes.
    std::string read_registry_text(const wchar_t* key_path, const wchar_t* value)
    {
        HKEY key{};

        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, KEY_READ, &key) != ERROR_SUCCESS)
        {
            return {};
        }

        std::array<wchar_t, 512> buffer{};
        DWORD size = sizeof(buffer) - sizeof(wchar_t);
        DWORD type{};
        const auto result = RegQueryValueExW(key, value, nullptr, &type, reinterpret_cast<BYTE*>(buffer.data()), &size);

        RegCloseKey(key);

        return result == ERROR_SUCCESS ? narrow(buffer.data()) : std::string{};
    }

    bool is_elevated()
    {
        HANDLE token{};

        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        {
            return false;
        }

        TOKEN_ELEVATION elevation{};
        DWORD size{};
        const auto ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);

        CloseHandle(token);

        return ok && elevation.TokenIsElevated;
    }

    // What the firmware, the processor and the registry say about the machine has to be one machine.
    void check_hardware_agreement()
    {
        const std::initializer_list<const char*> firmware_vm_words = {
            "vbox",
            "bochs",
            "vrtual",
            "qemu",
            "ptltd",
            "vmware",
            "xen",
            "prls",
        };

        const auto structures = read_smbios();

        const auto find = [&](const uint8_t type) -> const smbios_structure* {
            for (const auto& structure : structures)
            {
                if (structure.type == type)
                {
                    return &structure;
                }
            }

            return nullptr;
        };

        const auto* firmware = find(0);
        const auto* system = find(1);
        const auto* board = find(2);
        const auto* processor = find(4);

        report(
            firmware && system && processor && find(16) && find(17) && find(127) && !firmware->text(4).empty(),
            "SMBIOS structures",
            "%zu structures, firmware by \"%s\"",
            structures.size(),
            firmware ? firmware->text(4).c_str() : ""
        );

        const auto leaf1 = cpuid(1);
        std::array<char, 49> brand{};

        for (uint32_t i = 0; i < 3; ++i)
        {
            const auto leaf = cpuid(0x80000002 + i);
            memcpy(brand.data() + i * 16, &leaf, 16);
        }

        const auto smbios_brand = processor ? trimmed(processor->text(0x10)) : std::string{};

        report(
            processor && processor->value<uint32_t>(8) == leaf1.eax && smbios_brand == trimmed(brand.data()),
            "SMBIOS processor is CPUID's",
            "signature %08X and \"%s\", CPUID has %08X and \"%s\"",
            processor ? processor->value<uint32_t>(8) : 0,
            smbios_brand.c_str(),
            leaf1.eax,
            trimmed(brand.data()).c_str()
        );

        uint64_t installed{};

        for (const auto& structure : structures)
        {
            if (structure.type == 17)
            {
                const auto size = structure.value<uint16_t>(0x0C);

                if (size == 0x7FFF)
                {
                    installed += structure.value<uint32_t>(0x1C) & 0x7FFFFFFF;
                }
                else if (size != 0xFFFF)
                {
                    installed += (size & 0x8000) ? (size & 0x7FFF) / 1024 : size;
                }
            }
        }

        MEMORYSTATUSEX memory{};
        memory.dwLength = sizeof(memory);
        GlobalMemoryStatusEx(&memory);

        const auto visible = memory.ullTotalPhys / (1024 * 1024);

        report(
            installed >= visible && installed <= visible + visible / 4 + 1024,
            "SMBIOS memory modules hold the memory",
            "%llu MB in the modules, %llu MB in the system",
            installed,
            visible
        );

        const auto registry_processor = trimmed(read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString"
        ));

        const auto registry_vendor = read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"VendorIdentifier"
        );

        const auto leaf0 = cpuid(0);
        std::array<char, 13> vendor{};

        memcpy(vendor.data(), &leaf0.ebx, 4);
        memcpy(vendor.data() + 4, &leaf0.edx, 4);
        memcpy(vendor.data() + 8, &leaf0.ecx, 4);

        report(
            registry_processor == trimmed(brand.data()) && registry_vendor == vendor.data(),
            "registry processor is CPUID's",
            "\"%s\" by \"%s\"",
            registry_processor.c_str(),
            registry_vendor.c_str()
        );

        const auto processor_keys = registry_children(L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor");
        const auto processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);

        report(
            processor_keys.size() == processors,
            "registry processor count",
            "%zu keys, %lu processors",
            processor_keys.size(),
            processors
        );

        const auto registry_manufacturer = read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer"
        );

        const auto registry_board = read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardProduct"
        );

        report(
            system && board && registry_manufacturer == system->text(4) && registry_board == board->text(5),
            "registry BIOS key is SMBIOS's",
            "\"%s\" / \"%s\", SMBIOS has \"%s\" / \"%s\"",
            registry_manufacturer.c_str(),
            registry_board.c_str(),
            system ? system->text(4).c_str() : "",
            board ? board->text(5).c_str() : ""
        );

        // The ACPI tables
        const auto ids_size = EnumSystemFirmwareTables('ACPI', nullptr, 0);
        std::vector<uint8_t> ids(ids_size);

        if (ids_size)
        {
            EnumSystemFirmwareTables('ACPI', ids.data(), ids_size);
        }

        bool has_fadt = false;
        bool has_madt = false;

        for (size_t i = 0; i + 4 <= ids.size(); i += 4)
        {
            has_fadt = has_fadt || memcmp(ids.data() + i, "FACP", 4) == 0;
            has_madt = has_madt || memcmp(ids.data() + i, "APIC", 4) == 0;
        }

        const auto fadt = read_acpi_table('PCAF');
        const auto madt = read_acpi_table('CIPA');
        const auto dsdt = read_acpi_table('TDSD');

        const auto valid = [](const std::vector<uint8_t>& table) {
            uint8_t sum = 0;

            for (const auto byte : table)
            {
                sum = static_cast<uint8_t>(sum + byte);
            }

            return table.size() >= 36 && sum == 0
                && *reinterpret_cast<const uint32_t*>(table.data() + 4) == table.size();
        };

        const std::string oem = fadt.size() >= 36 ? std::string(reinterpret_cast<const char*>(fadt.data() + 10), 6)
                                                  : std::string{};

        report(
            has_fadt && has_madt && valid(fadt) && valid(madt) && valid(dsdt) && !contains_any(oem, firmware_vm_words),
            "ACPI tables are sound",
            "FACP %zu bytes, APIC %zu, DSDT %zu, OEM \"%s\"",
            fadt.size(),
            madt.size(),
            dsdt.size(),
            oem.c_str()
        );

        DWORD enabled{};

        for (size_t offset = 44; offset + 2 <= madt.size() && madt[offset + 1] >= 2; offset += madt[offset + 1])
        {
            const auto type = madt[offset];
            const auto length = madt[offset + 1];

            if (type == 0 && length >= 8)
            {
                enabled += madt[offset + 4] & 1;
            }
            else if (type == 9 && length >= 16)
            {
                enabled += madt[offset + 8] & 1;
            }
        }

        report(
            enabled == processors,
            "ACPI lists the processors",
            "%lu enabled in the MADT, %lu processors",
            enabled,
            processors
        );

        SetLastError(0);

        const auto unknown_provider = EnumSystemFirmwareTables('XXXX', nullptr, 0);
        const auto unknown_provider_error = GetLastError();

        SetLastError(0);

        const auto unknown_table = GetSystemFirmwareTable('ACPI', 'XXXX', nullptr, 0);
        const auto unknown_table_error = GetLastError();

        report(
            unknown_provider == 0 && unknown_provider_error == ERROR_INVALID_FUNCTION && unknown_table == 0
                && unknown_table_error == ERROR_NOT_FOUND,
            "firmware table errors",
            "an unknown provider gives error %lu, an unknown ACPI table %lu",
            unknown_provider_error,
            unknown_table_error
        );

        const auto acpi_keys = registry_children(L"HARDWARE\\ACPI\\DSDT");
        const auto registry_oem = acpi_keys.empty() ? std::string{} : narrow(acpi_keys.front());

        report(
            !registry_oem.empty() && trimmed(oem).starts_with(trimmed(registry_oem))
                && !contains_any(registry_oem, firmware_vm_words),
            "registry ACPI key is the firmware's",
            "\"%s\", the table has \"%s\"",
            registry_oem.c_str(),
            oem.c_str()
        );

        // The device tree
        size_t pci_devices = 0;
        bool guest_device = false;

        for (const auto& device : registry_children(L"SYSTEM\\CurrentControlSet\\Enum\\PCI"))
        {
            ++pci_devices;

            const auto name = narrow(device);

            guest_device = guest_device
                || contains_any(
                               name,
                               {"ven_15ad", "ven_80ee", "ven_1af4", "ven_1414", "ven_1234", "ven_5853", "ven_1b36"}
                );
        }

        report(
            pci_devices >= 5 && !guest_device,
            "PCI devices in the registry",
            "%zu devices, a hypervisor's among them: %d",
            pci_devices,
            guest_device
        );

        bool guest_bus = RegOpenKeyExW(
                             HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\VMBUS", 0, KEY_READ, nullptr
                         )
            != ERROR_INVALID_PARAMETER;

        {
            HKEY key{};

            guest_bus = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\VMBUS", 0, KEY_READ, &key)
                == ERROR_SUCCESS;

            if (guest_bus)
            {
                RegCloseKey(key);
            }
        }

        std::string guest_name{};

        for (const auto* bus : {
                 L"SYSTEM\\CurrentControlSet\\Enum\\ACPI",
                 L"SYSTEM\\CurrentControlSet\\Enum\\SCSI",
                 L"SYSTEM\\CurrentControlSet\\Enum\\IDE",
             })
        {
            for (const auto& device : registry_children(bus))
            {
                const auto name = narrow(device);

                if (contains_any(
                        name,
                        {
                            "vmbus",
                            "hyper_v",
                            "vbox",
                            "vmware",
                            "qemu",
                            "virtual_disk",
                            "virtual_dvd",
                            "virtio",
                            "msft&prod",
                        }
                    ))
                {
                    guest_name = name;
                }
            }
        }

        report(
            !guest_bus && guest_name.empty(),
            "no hypervisor devices in the registry",
            "VMBUS key: %d, \"%s\"",
            guest_bus,
            guest_name.c_str()
        );

        const auto guest_parameters = registry_children(L"SOFTWARE\\Microsoft\\Virtual Machine\\Guest");

        report(
            guest_parameters.empty(),
            "no guest services key",
            "%zu keys under \"Virtual Machine\\Guest\"",
            guest_parameters.size()
        );

        std::string scsi_identifier{};

        for (const auto& port : registry_children(L"HARDWARE\\DEVICEMAP\\Scsi"))
        {
            const auto port_path = L"HARDWARE\\DEVICEMAP\\Scsi\\" + port;

            for (const auto& bus : registry_children(port_path.c_str()))
            {
                const auto bus_path = port_path + L"\\" + bus;

                for (const auto& target : registry_children(bus_path.c_str()))
                {
                    const auto target_path = bus_path + L"\\" + target;

                    for (const auto& unit : registry_children(target_path.c_str()))
                    {
                        const auto identifier = read_registry_text((target_path + L"\\" + unit).c_str(), L"Identifier");

                        if (!identifier.empty() && scsi_identifier.empty())
                        {
                            scsi_identifier = identifier;
                        }
                    }
                }
            }
        }

        report(
            !scsi_identifier.empty() && !contains_any(scsi_identifier, vm_words)
                && !contains_any(scsi_identifier, {"msft", "vbox", "vmware"}),
            "SCSI device map",
            "\"%s\"",
            scsi_identifier.c_str()
        );

        auto video_key = read_registry_text(L"HARDWARE\\DEVICEMAP\\VIDEO", L"\\Device\\Video0");
        constexpr std::string_view machine_prefix = "\\Registry\\Machine\\";

        std::string adapter{};

        if (video_key.size() > machine_prefix.size())
        {
            const std::wstring path(video_key.begin() + static_cast<ptrdiff_t>(machine_prefix.size()), video_key.end());
            adapter = read_registry_text(path.c_str(), L"HardwareInformation.AdapterString");

            if (adapter.empty())
            {
                adapter = read_registry_text(path.c_str(), L"DriverDesc");
            }
        }

        report(
            !adapter.empty() && !contains_any(adapter, vm_words)
                && !contains_any(adapter, {"hyper-v", "basic display", "svga"}),
            "display adapter in the registry",
            "\"%s\"",
            adapter.c_str()
        );

        std::string card{};
        size_t cards = 0;
        bool guest_card = false;

        for (const auto& entry : registry_children(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards"))
        {
            ++cards;

            card = read_registry_text(
                (L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\" + entry).c_str(), L"Description"
            );

            guest_card = guest_card
                || contains_any(card, {"hyper-v", "vmware", "virtualbox", "virtio", "vmxnet", "virtual ethernet"});
        }

        report(
            cards >= 1 && !guest_card,
            "network cards in the registry",
            "%zu cards, the last is \"%s\"",
            cards,
            card.c_str()
        );
    }

    // The disk, the volume on it and the file system have to agree too.
    void check_storage_agreement()
    {
        const auto share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        const auto volume = CreateFileW(L"\\\\.\\C:", 0, share, nullptr, OPEN_EXISTING, 0, nullptr);

        // Where the volume is: which disk, and which part of it.
        DWORD disk_number = 0;
        uint64_t extent_offset{};
        uint64_t extent_length{};
        DWORD returned{};
        std::array<uint8_t, 256> buffer{};

        const auto has_extent = volume != INVALID_HANDLE_VALUE
            && DeviceIoControl(volume,
                               IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                               nullptr,
                               0,
                               buffer.data(),
                               static_cast<DWORD>(buffer.size()),
                               &returned,
                               nullptr);

        if (has_extent)
        {
            const auto* extents = reinterpret_cast<const VOLUME_DISK_EXTENTS*>(buffer.data());
            disk_number = extents->Extents[0].DiskNumber;
            extent_offset = static_cast<uint64_t>(extents->Extents[0].StartingOffset.QuadPart);
            extent_length = static_cast<uint64_t>(extents->Extents[0].ExtentLength.QuadPart);
        }

        const auto disk_path = L"\\\\.\\PhysicalDrive" + std::to_wstring(disk_number);
        const auto disk = CreateFileW(disk_path.c_str(), 0, share, nullptr, OPEN_EXISTING, 0, nullptr);

        uint64_t disk_size{};
        DWORD sector_size{};

        if (disk != INVALID_HANDLE_VALUE
            && DeviceIoControl(
                disk,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                nullptr,
                0,
                buffer.data(),
                static_cast<DWORD>(buffer.size()),
                &returned,
                nullptr
            ))
        {
            const auto* geometry = reinterpret_cast<const DISK_GEOMETRY_EX*>(buffer.data());
            disk_size = static_cast<uint64_t>(geometry->DiskSize.QuadPart);
            sector_size = geometry->Geometry.BytesPerSector;
        }

        report(
            has_extent && disk_size && extent_offset > 0 && extent_offset + extent_length <= disk_size,
            "the volume lies on its disk",
            "disk %lu of %llu bytes, the volume at %llu for %llu",
            disk_number,
            disk_size,
            extent_offset,
            extent_length
        );

        ULARGE_INTEGER total{};
        GetDiskFreeSpaceExW(L"C:\\", nullptr, &total, nullptr);

        DWORD sectors_per_cluster{};
        DWORD bytes_per_sector{};
        DWORD free_clusters{};
        DWORD clusters{};

        GetDiskFreeSpaceW(L"C:\\", &sectors_per_cluster, &bytes_per_sector, &free_clusters, &clusters);

        report(
            total.QuadPart && total.QuadPart <= extent_length && extent_length - total.QuadPart < 64 * 1024 * 1024
                && bytes_per_sector == sector_size && sectors_per_cluster * bytes_per_sector == 4096,
            "the file system fills the volume",
            "%llu bytes of %llu, %lu-byte sectors (the disk has %lu), %lu per cluster",
            total.QuadPart,
            extent_length,
            bytes_per_sector,
            sector_size,
            sectors_per_cluster
        );

        // The descriptor of the disk
        STORAGE_PROPERTY_QUERY query{};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;

        std::array<uint8_t, 1024> descriptor_buffer{};
        std::string serial{};
        DWORD bus = 0;
        DWORD descriptor_size = 0;

        if (disk != INVALID_HANDLE_VALUE
            && DeviceIoControl(
                disk,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query,
                sizeof(query),
                descriptor_buffer.data(),
                static_cast<DWORD>(descriptor_buffer.size()),
                &returned,
                nullptr
            ))
        {
            const auto* descriptor = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(descriptor_buffer.data());
            bus = descriptor->BusType;
            descriptor_size = descriptor->Size;

            if (descriptor->SerialNumberOffset && descriptor->SerialNumberOffset < returned)
            {
                serial = trimmed(
                    reinterpret_cast<const char*>(descriptor_buffer.data() + descriptor->SerialNumberOffset)
                );
            }
        }

        // 14 and 15 are the buses of virtual disks.
        report(
            bus != 0 && bus != 14 && bus != 15 && !serial.empty() && descriptor_size == returned,
            "disk bus and serial number",
            "bus type %lu, a serial number of %zu characters, descriptor of %lu bytes (%lu returned)",
            bus,
            serial.size(),
            descriptor_size,
            returned
        );

        // A request for four bytes gets four bytes, and a file is not a disk.
        DWORD short_returned{};
        std::array<uint8_t, 8> short_buffer{};

        const auto short_ok = disk != INVALID_HANDLE_VALUE
            && DeviceIoControl(disk,
                               IOCTL_STORAGE_QUERY_PROPERTY,
                               &query,
                               sizeof(query),
                               short_buffer.data(),
                               4,
                               &short_returned,
                               nullptr);

        const auto directory = CreateFileW(
            L"C:\\", 0, share, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr
        );

        SetLastError(0);

        const auto on_directory = directory != INVALID_HANDLE_VALUE
            && DeviceIoControl(directory,
                               IOCTL_STORAGE_QUERY_PROPERTY,
                               &query,
                               sizeof(query),
                               descriptor_buffer.data(),
                               static_cast<DWORD>(descriptor_buffer.size()),
                               &returned,
                               nullptr);

        const auto directory_error = GetLastError();

        SetLastError(0);

        std::array<uint8_t, 8> tiny{};

        const auto small_geometry = disk != INVALID_HANDLE_VALUE
            && DeviceIoControl(disk, IOCTL_DISK_GET_DRIVE_GEOMETRY, nullptr, 0, tiny.data(), 8, &returned, nullptr);

        const auto geometry_error = GetLastError();

        report(
            short_ok && short_returned == 4 && !on_directory && directory_error == ERROR_INVALID_PARAMETER
                && !small_geometry && geometry_error == ERROR_INSUFFICIENT_BUFFER,
            "storage requests answer as the drivers do",
            "4 bytes asked: %d, %lu returned; on a directory: error %lu; small buffer: error %lu",
            short_ok,
            short_returned,
            directory_error,
            geometry_error
        );

        // Reading the disk is for administrators.
        SetLastError(0);

        const auto raw = CreateFileW(disk_path.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, 0, nullptr);
        const auto raw_error = GetLastError();
        const auto elevated = is_elevated();

        report(
            elevated ? raw != INVALID_HANDLE_VALUE : (raw == INVALID_HANDLE_VALUE && raw_error == ERROR_ACCESS_DENIED),
            "the disk opens for reading only when elevated",
            "elevated: %d, opened: %d, error %lu",
            elevated,
            raw != INVALID_HANDLE_VALUE,
            raw_error
        );

        if (raw != INVALID_HANDLE_VALUE)
        {
            CloseHandle(raw);
        }

        std::array<wchar_t, 128> target{};

        const auto link = QueryDosDeviceW(
            (L"PhysicalDrive" + std::to_wstring(disk_number)).c_str(), target.data(), static_cast<DWORD>(target.size())
        );

        report(
            link && wcsstr(target.data(), L"\\Device\\Harddisk") == target.data(),
            "the disk's device name",
            "\"%ls\"",
            target.data()
        );

        // The volume's serial number is the lower half of the one the file system keeps, which every file shows.
        DWORD volume_serial{};
        std::array<wchar_t, 64> file_system{};

        GetVolumeInformationW(
            L"C:\\",
            nullptr,
            0,
            &volume_serial,
            nullptr,
            nullptr,
            file_system.data(),
            static_cast<DWORD>(file_system.size())
        );

        FILE_ID_INFO id{};

        const auto has_id = directory != INVALID_HANDLE_VALUE
            && GetFileInformationByHandleEx(directory, FileIdInfo, &id, sizeof(id));

        report(
            volume_serial != 0 && has_id && static_cast<DWORD>(id.VolumeSerialNumber) == volume_serial
                && (id.VolumeSerialNumber >> 32) != 0,
            "volume serial number",
            "%08lX on \"%ls\", the file system has %016llX",
            volume_serial,
            file_system.data(),
            id.VolumeSerialNumber
        );

        std::array<wchar_t, 128> volume_name{};

        const auto named = GetVolumeNameForVolumeMountPointW(
            L"C:\\", volume_name.data(), static_cast<DWORD>(volume_name.size())
        );

        std::set<wchar_t> digits{};

        for (const auto c : std::wstring(volume_name.data()))
        {
            if (iswxdigit(c))
            {
                digits.insert(c);
            }
        }

        report(
            named && wcsncmp(volume_name.data(), L"\\\\?\\Volume{", 11) == 0 && digits.size() >= 8,
            "volume name",
            "\"%ls\"",
            volume_name.data()
        );

        for (const auto handle : {volume, disk, directory})
        {
            if (handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(handle);
            }
        }
    }

    void check_hardware()
    {
        MEMORYSTATUSEX memory{};
        memory.dwLength = sizeof(memory);
        GlobalMemoryStatusEx(&memory);

        report(
            memory.ullTotalPhys >= 3ULL * 1024 * 1024 * 1024,
            "physical memory",
            "%llu MB, a sandbox often has under 4 GB",
            memory.ullTotalPhys / (1024 * 1024)
        );

        ULARGE_INTEGER total{};
        const auto disk = GetDiskFreeSpaceExW(L"C:\\", nullptr, &total, nullptr);

        report(
            disk && total.QuadPart >= 60ULL * 1024 * 1024 * 1024,
            "system disk size",
            "%llu GB, a sandbox often has under 60 GB",
            total.QuadPart / (1024ULL * 1024 * 1024)
        );

        const auto drive = CreateFileW(
            L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr
        );

        std::string model{};

        if (drive != INVALID_HANDLE_VALUE)
        {
            STORAGE_PROPERTY_QUERY query{};
            query.PropertyId = StorageDeviceProperty;
            query.QueryType = PropertyStandardQuery;

            std::array<uint8_t, 1024> buffer{};
            DWORD returned{};

            if (DeviceIoControl(
                    drive,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    &query,
                    sizeof(query),
                    buffer.data(),
                    static_cast<DWORD>(buffer.size()),
                    &returned,
                    nullptr
                ))
            {
                const auto* descriptor = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buffer.data());

                if (descriptor->ProductIdOffset && descriptor->ProductIdOffset < returned)
                {
                    model = reinterpret_cast<const char*>(buffer.data() + descriptor->ProductIdOffset);
                }
            }

            CloseHandle(drive);
        }

        report(!model.empty() && !contains_any(model, vm_words), "disk model", "\"%s\"", model.c_str());

        const auto firmware_size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
        std::vector<uint8_t> firmware(firmware_size);

        const auto firmware_read = firmware_size ? GetSystemFirmwareTable('RSMB', 0, firmware.data(), firmware_size)
                                                 : 0;

        const std::string firmware_text(firmware.begin(), firmware.end());

        report(
            firmware_read > 64 && !contains_any(firmware_text, vm_words),
            "SMBIOS firmware table",
            "%u bytes",
            firmware_read
        );

        const auto acpi_size = EnumSystemFirmwareTables('ACPI', nullptr, 0);
        report(acpi_size >= 8, "ACPI firmware tables", "%u tables", acpi_size / 4);

        const auto manufacturer = read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer"
        );

        const auto product = read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName"
        );

        report(
            !manufacturer.empty() && !contains_any(manufacturer + " " + product, vm_words),
            "BIOS registry key",
            "\"%s\" \"%s\"",
            manufacturer.c_str(),
            product.c_str()
        );

        const auto processor = read_registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString"
        );

        report(
            !processor.empty() && !contains_any(processor, vm_words),
            "processor registry key",
            "\"%s\"",
            processor.c_str()
        );

        const auto disk_enum = read_registry_string(
            HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\disk\\Enum", L"0"
        );

        report(
            !disk_enum.empty() && !contains_any(disk_enum, vm_words),
            "disk enumeration key",
            "\"%s\"",
            disk_enum.c_str()
        );

        ULONG adapters_size = 0;
        GetAdaptersInfo(nullptr, &adapters_size);

        std::vector<uint8_t> adapters(adapters_size ? adapters_size : 1);
        size_t adapter_count = 0;
        bool vm_adapter = false;

        if (adapters_size
            && GetAdaptersInfo(reinterpret_cast<IP_ADAPTER_INFO*>(adapters.data()), &adapters_size) == NO_ERROR)
        {
            for (const auto* adapter = reinterpret_cast<const IP_ADAPTER_INFO*>(adapters.data()); adapter;
                 adapter = adapter->Next)
            {
                ++adapter_count;

                const uint32_t oui = (adapter->Address[0] << 16) | (adapter->Address[1] << 8) | adapter->Address[2];

                vm_adapter = vm_adapter || oui == 0x080027 || oui == 0x000569 || oui == 0x000C29 || oui == 0x001C14
                    || oui == 0x005056 || oui == 0x525400 || oui == 0x00163E;
            }
        }

        report(
            adapter_count >= 1 && !vm_adapter,
            "network adapters",
            "%zu adapters, virtual machine MAC prefix: %d",
            adapter_count,
            vm_adapter
        );

        const auto width = GetSystemMetrics(SM_CXSCREEN);
        const auto height = GetSystemMetrics(SM_CYSCREEN);

        report(width >= 1024 && height >= 720, "screen size", "%dx%d", width, height);

        POINT cursor{};
        report(GetCursorPos(&cursor) != FALSE, "cursor position", "%ld,%ld", cursor.x, cursor.y);

        std::array<wchar_t, 256> name{};
        DWORD name_size = static_cast<DWORD>(name.size());
        const auto has_user = GetUserNameW(name.data(), &name_size) && name[0] != 0;
        std::array<wchar_t, 256> computer{};

        name_size = static_cast<DWORD>(computer.size());

        const auto has_computer = GetComputerNameW(computer.data(), &name_size) && computer[0] != 0;
        report(has_user && has_computer, "user and computer name", "\"%ls\" on \"%ls\"", name.data(), computer.data());

        report(
            GetFileAttributesW(L"C:\\Windows\\System32\\drivers\\ntfs.sys") != INVALID_FILE_ATTRIBUTES
                && GetFileAttributesW(L"C:\\Windows\\System32\\ntoskrnl.exe") != INVALID_FILE_ATTRIBUTES,
            "kernel files on disk",
            "ntoskrnl.exe and ntfs.sys %s",
            "looked up"
        );

        check_hardware_agreement();
        check_storage_agreement();

        // The system volume is an NTFS volume, and says what NTFS can do.
        DWORD volume_flags = 0;
        std::array<wchar_t, 32> file_system{};

        const auto have_volume = GetVolumeInformationW(
            L"C:\\",
            nullptr,
            0,
            nullptr,
            nullptr,
            &volume_flags,
            file_system.data(),
            static_cast<DWORD>(file_system.size())
        );

        constexpr DWORD ntfs_features = FILE_PERSISTENT_ACLS | FILE_SUPPORTS_SPARSE_FILES | FILE_SUPPORTS_REPARSE_POINTS
            | FILE_SUPPORTS_HARD_LINKS | FILE_SUPPORTS_USN_JOURNAL;

        report(
            have_volume && wcscmp(file_system.data(), L"NTFS") == 0 && (volume_flags & ntfs_features) == ntfs_features,
            "the system volume has the features of NTFS",
            "%ls, flags 0x%08lX",
            file_system.data(),
            volume_flags
        );
    }
}

// Without arguments every group runs. With arguments, only the named groups do.
int main(const int argc, char** argv)
{
    code_page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    data_page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));

    if (!code_page || !data_page)
    {
        puts("cannot allocate the test pages");
        return 1000;
    }

    // The values a real processor gives for the "semantics" group, in the form its table has them, and the hash of
    // every single immediate.
    if (argc > 1 && (strcmp(argv[1], "semantics-print") == 0 || strcmp(argv[1], "semantics-detail") == 0))
    {
        check_semantics_with(true, strcmp(argv[1], "semantics-detail") == 0);
        return 0;
    }

    struct group
    {
        const char* name;

        void (*run)();
    };

    const std::array<group, 18> groups{
        {
            {"cpuid", check_cpuid},
            {"features", check_features},
            {"privileged", check_privileged_instructions},
            {"descriptors", check_descriptor_tables},
            {"exceptions", check_exceptions},
            {"syscall", check_syscall_instruction},
            {"semantics", check_semantics},
            {"state", check_processor_state},
            {"breakpoint", check_hardware_breakpoint},
            {"memory", check_memory},
            {"kernel", check_kernel_boundary},
            {"time", check_time},
            {"threads", check_threads},
            {"processors", check_processors},
            {"debugger", check_debugger_traces},
            {"version", check_version},
            {"processes", check_processes},
            {"hardware", check_hardware},
        },
    };

    for (const auto& entry : groups)
    {
        const auto selected = argc < 2
            || std::any_of(argv + 1, argv + argc, [&](const char* name) { return strcmp(name, entry.name) == 0; });

        if (selected)
        {
            printf("== %s\n", entry.name);
            fflush(stdout);
            entry.run();
        }
    }

    printf("\n%d of %d checks failed\n", failures, total_checks);

    return failures;
}
