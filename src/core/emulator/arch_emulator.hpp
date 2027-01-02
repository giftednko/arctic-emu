/*
Design notes:

1. emulator:               the machine interface (provides memory and hook interfaces).
2. typed_emulator<Traits>: a template that adapts to architecture/bitness via the Traits struct.
3. arch_emulator<Traits>:  a thin layer for architecture-specific logic, things that are shared by all x86 (32/64), or
                           all ARM (32/64), etc.
X. x86_emulator<Traits>:   x86_emulator<Traits> are specialisations for
                           x86 and ARM, parameterised by their respective traits (e.g., x86_64_traits) and stuff :)

Virtual CPUs are modelled separately (typed_cpu<Traits> -> x86_cpu<Traits>): a CPU owns register
and run state and delegates memory access to the machine. The machine exposes its CPUs via
get_cpu()/vcpu_count() and currently acts as its own single CPU (index 0) until backends grow
real per-vCPU objects (docs/multi-vcpu-design.md).

1. emulator (memory_interface, hook_interface)          typed_cpu<Traits> (cpu_interface)
2.  └── typed_emulator<address_t, register_t, ...>       └── x86_cpu<x86_64_traits>
3.         └── arch_emulator<arch_traits>                        │
              └── x86_emulator<x86_64_traits> ───────────────────┘ (implements its own CPU 0)
*/

#pragma once

#include "interface.hpp"
#include "typed_emulator.hpp"
#include "typed_cpu.hpp"
#include "x86_register.hpp"
#include "arm64_register.hpp"

#include <array>
#include <cstddef>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace sogen
{
    // The physical memory of a machine that keeps it, and its page tables, itself, while the backend's processor runs
    // without paging: what a hypervisor names by a physical address is read and written through the first two, and
    // the other two lead from a linear address of the address space that is current to the physical address under it,
    // and from a physical address to a linear one it is mapped at.
    struct x86_physical_memory
    {
        std::function<void(uint64_t address, void* data, size_t size)> read{};
        std::function<void(uint64_t address, const void* data, size_t size)> write{};
        std::function<std::optional<uint64_t>(uint64_t linear)> physical_of{};
        std::function<std::optional<uint64_t>(uint64_t physical)> linear_of{};
    };

    // The ports of a machine around the processor: what IN reads at a port, in 1, 2 or 4 bytes, and what OUT writes
    // to it, where the backend's processor leaves its ports to the machine.
    struct x86_ports
    {
        std::function<uint32_t(uint16_t port, size_t size)> read{};
        std::function<void(uint16_t port, size_t size, uint32_t value)> write{};
    };

    // --[Core]--------------------------------------------------------------------------

    template <typename Traits, typename CpuType>
    struct EMULATOR_INTERFACE arch_emulator : typed_emulator<Traits>, CpuType
    {
        using registers = Traits::register_type;
        using register_type = Traits::register_type;
        using pointer_type = Traits::pointer_type;
        using hookable_instructions = Traits::hookable_instructions;
        using cpu_type = CpuType;

        // Both bases expose a memory surface (the machine's own and the CPU's
        // delegating one); they resolve to the same backend implementation.
        using typed_emulator<Traits>::read_memory;
        using typed_emulator<Traits>::try_read_memory;
        using typed_emulator<Traits>::write_memory;
        using typed_emulator<Traits>::try_write_memory;
        using typed_emulator<Traits>::move_memory;
        using typed_emulator<Traits>::set_memory;

        size_t vcpu_count() const override
        {
            return 1;
        }

        virtual CpuType& get_cpu(const size_t index)
        {
            if (index >= this->vcpu_count())
            {
                throw std::out_of_range("Invalid vCPU index");
            }

            return *this;
        }

        guest_cpu& get_guest_cpu(size_t index) final
        {
            return this->get_cpu(index);
        }

        size_t index() const override
        {
            return 0;
        }

        memory_interface& memory() override
        {
            return *this;
        }

        const memory_interface& memory() const override
        {
            return *this;
        }
    };

    // The make of the processor a backend with a model of its own plays, which decides what the processor has of
    // virtualization: VMX on Intel's, SVM on AMD's.
    enum class x86_processor
    {
        intel,
        amd,
    };

    template <typename Traits>
    struct EMULATOR_INTERFACE x86_cpu : typed_cpu<Traits>
    {
        using register_type = Traits::register_type;
        using pointer_type = Traits::pointer_type;

        struct descriptor_table_register
        {
            uint64_t base{};
            uint32_t limit{};
        };

        virtual bool read_descriptor_table(int reg, descriptor_table_register& table) = 0;

        virtual void set_segment_base(register_type base, pointer_type value) = 0;
        virtual pointer_type get_segment_base(register_type base) = 0;
        virtual void load_gdt(pointer_type address, uint32_t limit) = 0;

        // What SIDT and STR show the guest. Nothing is read through them, so a backend may ignore both.
        virtual void load_idt(pointer_type /*address*/, uint32_t /*limit*/)
        {
        }

        virtual void load_task_register(uint16_t /*selector*/, pointer_type /*base*/)
        {
        }

        // A model specific register that only ring 0 reads, where the backend has such registers of its own.
        virtual void write_system_register(uint32_t /*id*/, uint64_t /*value*/)
        {
        }

        // A machine around the processor - an interrupt controller, the guest of a hypervisor - has the processor take
        // its interrupts and deliver its exceptions, where the backend's processor can. One that cannot says so.
        virtual bool has_interrupt_line() const
        {
            return false;
        }

        // An interrupt that no task priority holds back, as one whose vector comes from an 8259A.
        static constexpr int interrupt_without_priority = 16;

        // The INTR line: asserted with the priority class (0..15) of the interrupt that waits, taken back with a
        // negative one. The processor takes the interrupt when its interrupt flag, its task priority and a
        // hypervisor's settings let it, asks for the vector, and delivers through its interrupt descriptor table.
        virtual void set_interrupt_line(int /*priority*/)
        {
        }

        // Answers the processor's acknowledge with the vector, or with a negative number when nothing waits any more.
        // The line is taken back with the acknowledge; the callback asserts it again for what waits next.
        virtual void set_interrupt_acknowledge(const std::function<int()>& /*callback*/)
        {
        }

        // The machine's time as the processor's time stamp counter, for what the processor itself counts by it: the
        // VMX-preemption timer of a hypervisor's guest.
        virtual void set_time_stamp_source(const std::function<uint64_t()>& /*source*/)
        {
        }

        // The time stamp at which a timer of the processor's own runs out. Whoever runs the processor in slices of the
        // machine's time ends a slice there.
        virtual std::optional<uint64_t> processor_deadline()
        {
            return std::nullopt;
        }

        // The NMI pin: the processor takes the non-maskable interrupt when it would take one - not while it handles
        // another, and with a hypervisor as that has set its guest up.
        virtual void raise_non_maskable_interrupt()
        {
        }

        // From an interrupt hook: the processor delivers the exception it has raised through the interrupt descriptor
        // table the program has loaded, as it would with no hook.
        virtual void deliver_exception()
        {
        }

        // From a hook of the system call instruction: the processor runs the instruction itself, as one without a
        // hook does - into the kernel the guest has named in its registers, or into the invalid opcode of a processor
        // whose system calls are off.
        virtual void run_system_call()
        {
        }

        // From a hook of the system call instruction: the trap flag does not trap right behind the instruction. It
        // does when the call returns as SYSRET does. One that returns as IRET does, to a frame with a trap flag of its
        // own, traps behind the instruction it goes on with, and one that is made again, or that waits, is not over.
        virtual void skip_system_call_trap()
        {
        }

        // Loads CS as the kernel's return to 64-bit code does. Behind a write of the register alone, a processor of the
        // translator that has run 32-bit code goes on with it.
        virtual void enter_64bit_code(const uint16_t selector)
        {
            this->reg<uint16_t>(x86_register::cs, selector);
        }

        // Where an access of the processor to a linear address ends up in memory, by the page tables it has loaded and
        // by those of a hypervisor under them. None where the access is a fault.
        virtual std::optional<uint64_t> translate_access(uint64_t /*address*/, memory_operation /*operation*/)
        {
            return std::nullopt;
        }

        // Whether the processor runs the guest of a hypervisor, between the hypervisor's entry and the exit to it.
        virtual bool in_guest_mode()
        {
            return false;
        }

        // Whether the processor is a hypervisor's that has left its guest and not gone back into it: the registers are
        // the hypervisor's own while it serves the guest. What else ran in the guest - another thread - must not be
        // put on the processor until it is the guest's again.
        virtual bool serves_guest()
        {
            return false;
        }

        // See x86_physical_memory.
        virtual void set_physical_memory(const x86_physical_memory& /*memory*/)
        {
        }

        // See x86_ports.
        virtual void set_ports(const x86_ports& /*ports*/)
        {
        }

        // The backend's processor is one of several the machine shows. What is a processor's own and not a thread's -
        // the operation a hypervisor puts it in, and its guest - is kept apart for each of them.
        virtual void select_processor(uint32_t /*index*/)
        {
        }

        // Whether the backend interprets instructions for a processor model of its own, instead of running them on the
        // host's processor. CPUID and everything else that describes the processor then follows that model (see
        // cpu_profile.hpp in the Windows emulator), and the instructions do what the model says.
        virtual bool has_emulated_processor() const
        {
            return false;
        }

        // The make of the processor, where the backend interprets instructions for a model of its own.
        virtual std::optional<x86_processor> processor_make() const
        {
            return std::nullopt;
        }

        // The whole of the backend's processor between two runs, for a machine that is written to a file and goes on in
        // another process: what save_registers has, and what is the processor's and not of the code that runs - its
        // virtualization, the interrupts that wait, and what holds them back.
        virtual std::vector<std::byte> save_processor() const
        {
            throw std::runtime_error("This backend cannot save its processor");
        }

        // False for the state of another processor, or one that another build of the backend has saved.
        virtual bool restore_processor(std::span<const std::byte> /*state*/)
        {
            return false;
        }

        // The processor looks every page up again. What it still knows of the page tables decides when a page counts as
        // accessed: runs in which it forgets that at the same places are the same, wherever one of them was begun.
        virtual void forget_translations()
        {
        }

        // How many instructions a counted run has come to, the one it was stopped in front of among them.
        virtual size_t counted_instructions() const
        {
            return 0;
        }

        // Seeds what RDRAND and RDSEED return, on a backend that generates it.
        virtual void seed_random_instructions(uint64_t /*seed*/)
        {
        }

        // Called once before any module is mapped, so a backend that cannot host a WoW64 process
        // can reject it up front instead of failing once compatibility-mode code runs.
        virtual void notify_process_bitness(bool /*is_wow64_process*/)
        {
        }

        // Whether reg() reaches the x87 registers: ST0-ST7 and the control, status and tag words. A backend without
        // them reads them as 0 and drops a write.
        virtual bool supports_x87_registers() const
        {
            return true;
        }

        // A general register, whose value is the first quadword, or a vector register.
        struct register_write
        {
            register_type name{};
            size_t size{sizeof(uint64_t)};
            std::array<uint64_t, 2> value{};
        };

        // Several registers in one call, for backends that pay for each register access on its own.
        virtual void write_registers(const std::span<const register_write> writes)
        {
            for (const auto& write : writes)
            {
                this->write_register(write.name, write.value.data(), write.size);
            }
        }

        // The x87 and SSE state a context's floating-point part holds, with FXSAVE's abridged tag word and ST0-ST7 in
        // stack order.
        struct floating_point_state
        {
            uint16_t control_word{};
            uint16_t status_word{};
            uint16_t tag_word{};
            uint32_t mxcsr{};
            std::array<std::array<std::byte, 16>, 8> st{};
            std::array<std::array<std::byte, 16>, 16> xmm{};
        };

        // The state in one call, for backends that pay for each register access on its own.
        virtual void read_floating_point_state(floating_point_state& state)
        {
            this->read_register(register_type::fpcw, &state.control_word, sizeof(state.control_word));
            this->read_register(register_type::fpsw, &state.status_word, sizeof(state.status_word));
            this->read_register(register_type::fptag, &state.tag_word, sizeof(state.tag_word));
            this->read_register(register_type::mxcsr, &state.mxcsr, sizeof(state.mxcsr));

            for (size_t i = 0; i < state.st.size(); ++i)
            {
                this->read_register(
                    static_cast<register_type>(static_cast<size_t>(register_type::st0) + i),
                    state.st[i].data(),
                    state.st[i].size()
                );
            }

            for (size_t i = 0; i < state.xmm.size(); ++i)
            {
                this->read_register(
                    static_cast<register_type>(static_cast<size_t>(register_type::xmm0) + i),
                    state.xmm[i].data(),
                    state.xmm[i].size()
                );
            }
        }

        // The status word goes before ST0-ST7: its TOP field decides which physical registers they are. The tag word
        // goes after them: a backend that keeps FSAVE's full tag word classifies the values they now hold.
        virtual void write_floating_point_state(const floating_point_state& state)
        {
            this->write_register(register_type::fpcw, &state.control_word, sizeof(state.control_word));
            this->write_register(register_type::fpsw, &state.status_word, sizeof(state.status_word));
            this->write_register(register_type::mxcsr, &state.mxcsr, sizeof(state.mxcsr));

            for (size_t i = 0; i < state.st.size(); ++i)
            {
                this->write_register(
                    static_cast<register_type>(static_cast<size_t>(register_type::st0) + i),
                    state.st[i].data(),
                    state.st[i].size()
                );
            }

            this->write_register(register_type::fptag, &state.tag_word, sizeof(state.tag_word));

            for (size_t i = 0; i < state.xmm.size(); ++i)
            {
                this->write_register(
                    static_cast<register_type>(static_cast<size_t>(register_type::xmm0) + i),
                    state.xmm[i].data(),
                    state.xmm[i].size()
                );
            }
        }
    };

    template <typename Traits>
    struct EMULATOR_INTERFACE x86_emulator : arch_emulator<Traits, x86_cpu<Traits>>
    {
    };

    template <typename Traits>
    struct EMULATOR_INTERFACE arm_cpu : typed_cpu<Traits>
    {
        using register_type = Traits::register_type;
        using pointer_type = Traits::pointer_type;
    };

    template <typename Traits>
    struct EMULATOR_INTERFACE arm_emulator : arch_emulator<Traits, arm_cpu<Traits>>
    {
    };

    enum class x86_hookable_instructions
    {
        invalid, // TODO: Get rid of that
        syscall,
        cpuid,
        rdtsc,
        rdtscp,
        // RDMSR and WRMSR in ring 0, on a backend that interprets instructions for a processor model of its own.
        rdmsr,
        wrmsr,
        // HLT in ring 0, behind the instruction: the run ends with it, and the hook is how a machine learns that its
        // processor waits for an interrupt. What the hook answers is not used.
        hlt,
    };

    // --[x86_64]-------------------------------------------------------------------------

    struct EMULATOR_INTERFACE x86_64_traits
    {
        using pointer_type = uint64_t;
        using register_type = x86_register;

        static constexpr register_type instruction_pointer = x86_register::rip;
        static constexpr register_type stack_pointer = x86_register::rsp;

        using hookable_instructions = x86_hookable_instructions;
    };

    using x86_64_cpu = x86_cpu<x86_64_traits>;
    using x86_64_emulator = x86_emulator<x86_64_traits>;

    enum class arm64_hookable_instructions
    {
        svc,
        // MRS of CNTVCT_EL0, CNTVCTSS_EL0 or PMCCNTR_EL0, which Windows exposes to EL0. The hook receives the
        // destination arm64_register and writes the result itself.
        read_counter,
    };

    // ARM64 interrupt hooks receive the ESR_ELx exception class of a synchronous guest exception,
    // with PC at the faulting instruction.
    enum class arm64_exception_class : int
    {
        undefined_instruction = 0x00,
        // A user PSTATE.SS lets exactly one instruction run; the step is reported with PC at the next one and
        // SS cleared. A step whose instruction raises another exception is dropped.
        software_step = 0x32,
        breakpoint_instruction = 0x3C,
    };

    struct EMULATOR_INTERFACE arm64_traits
    {
        using pointer_type = uint64_t;
        using register_type = arm64_register;

        static constexpr register_type instruction_pointer = arm64_register::pc;
        static constexpr register_type stack_pointer = arm64_register::sp;

        using hookable_instructions = arm64_hookable_instructions;
    };

    using arm64_cpu = arm_cpu<arm64_traits>;
    using arm64_emulator = arm_emulator<arm64_traits>;

} // namespace sogen
