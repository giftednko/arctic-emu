#pragma once

#include <cstdint>

namespace sogen::kernel_space
{
    // Where the emulated kernel keeps things in the kernel half of the address space. The addresses are of the kind a
    // Windows 11 machine has: the shared page is where every Windows has it, and the rest follows the regions the
    // kernel's address space layout randomization picks from.

    // KI_USER_SHARED_DATA: the kernel's view of the page that user mode reads at 0x7FFE0000.
    constexpr uint64_t shared_user_data = 0xFFFFF78000000000ULL;

    // One interrupt descriptor table per processor, this far apart.
    constexpr uint64_t idt_base = 0xFFFFF80000001000ULL;
    constexpr uint64_t idt_stride = 0x10000;

    // The global descriptor tables of all processors, one page each.
    constexpr uint64_t gdt_base = 0xFFFFF8046A2D0000ULL;

    // The processor control regions (KPCR, each with its KPRCB): one per processor, this far apart.
    constexpr uint64_t processor_block_base = 0xFFFFF8046A400000ULL;
    constexpr uint64_t processor_block_stride = 0x10000;

    // ntoskrnl.exe, with hal.dll and the drivers after it. The emulator's own kernel image is as large as the real
    // one: the interrupt handlers and the system call entry that the processor's tables name are inside it. The sizes
    // of these images are those of the files they stand for (system_population.hpp), and each has more room than that.
    constexpr uint64_t kernel_image_base = 0xFFFFF8046B600000ULL;
    constexpr uint32_t kernel_image_reserve = 0x02000000;
    constexpr uint64_t hal_image_base = kernel_image_base + kernel_image_reserve;

    // The loader of the Windows Driver Frameworks and the trace recorder, which drivers import next to the kernel.
    constexpr uint64_t wdfldr_image_base = 0xFFFFF8046D610000ULL;
    constexpr uint64_t wpp_recorder_image_base = 0xFFFFF8046D630000ULL;

    // The kernel's interface to the TPM (tbs.sys), which drivers import its functions from.
    constexpr uint64_t tbs_image_base = 0xFFFFF8046D650000ULL;

    // Code integrity (CI.dll) and the kernel's cryptography (cng.sys), which a driver that checks signatures looks
    // for among the loaded modules.
    constexpr uint64_t code_integrity_image_base = 0xFFFFF8046D700000ULL;
    constexpr uint64_t cng_image_base = 0xFFFFF8046D900000ULL;
    constexpr uint64_t driver_image_base = 0xFFFFF8046F000000ULL;

    // The other modules a Windows has loaded (see system_population.hpp), one after another. What a driver reserves
    // stays below them, or goes on above them (listed_driver_reserve is more room than they take).
    constexpr uint64_t listed_driver_base = 0xFFFFF80471000000ULL;
    constexpr uint64_t listed_driver_reserve = 0x06000000;

    // Nonpaged pool, and the stacks that threads run kernel code on.
    constexpr uint64_t pool_base = 0xFFFFA28F1C000000ULL;
    constexpr uint64_t stack_base = 0xFFFFD08E21000000ULL;
    constexpr uint64_t stack_size = 0x6000;

    // Memory mapped below a stack, outside the bounds a driver sees. ntdll's routines stand in for some of the
    // kernel's, and they may need more stack than the kernel's own code does.
    constexpr uint64_t stack_slack = 0x6000;
    constexpr uint64_t stack_stride = 0x10000;

    // Where the interrupt handlers and the system call entry of the kernel are, relative to its image. Nothing runs
    // there: the interrupt descriptor table and the system call registers point to them, as they do on Windows.
    constexpr uint64_t interrupt_handler_offset = 0x420000;
    constexpr uint64_t system_call_entry_offset = 0x428000;
    constexpr uint64_t compatibility_system_call_entry_offset = 0x428400;

    // The page directory of a process: what CR3 holds while it runs, and what its EPROCESS names. A page of physical
    // memory between 4 and 8 GB, the same every time for the same process id.
    constexpr uint64_t directory_table_base(const uint32_t process_id)
    {
        return 0x100000000ULL + (uint64_t{(process_id * 0x9E3779B1U) >> 12} << 12);
    }
}
