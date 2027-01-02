#include "../std_include.hpp"
#include "windows_abi.hpp"

#include "../threads/cpu_context.hpp"
#include "../emulator_utils.hpp"

namespace sogen
{
    namespace
    {
        template <typename Cpu>
        Cpu& require_cpu(cpu_interface& cpu)
        {
            auto* typed = dynamic_cast<Cpu*>(&cpu);

            if (!typed)
            {
                throw std::invalid_argument("Windows ABI does not match the guest CPU architecture");
            }

            return *typed;
        }

        uint64_t initial_stack_top(const native_thread_bootstrap& bootstrap, const uint64_t required)
        {
            if (bootstrap.stack_size < required || bootstrap.stack_base > UINT64_MAX - bootstrap.stack_size
                || !bootstrap.teb)
            {
                throw std::invalid_argument("Invalid native Windows thread bootstrap");
            }

            return bootstrap.stack_base + bootstrap.stack_size;
        }

        // What PspInitializeThunkContext puts on the stack of a new thread: the context that LdrInitializeThunk, where
        // the thread begins, goes on with. It has no extended state.
        struct initial_thread_frame
        {
            CONTEXT64 context{};
            CONTEXT_EX context_ex{};
        };

        CONTEXT_EX describe_initial_context()
        {
            constexpr auto to_context = -static_cast<LONG>(sizeof(CONTEXT64));
            CONTEXT_EX result{};

            result.All.Offset = to_context;
            result.All.Length = sizeof(initial_thread_frame);
            result.Legacy.Offset = to_context;
            result.Legacy.Length = sizeof(CONTEXT64);
            result.XState.Offset = sizeof(CONTEXT_EX) + 1;

            return result;
        }

        struct x86_64_windows_abi final : windows_arch_abi
        {
            windows_guest_architecture architecture() const override
            {
                return windows_guest_architecture::x86_64;
            }

            const arch_syscall_abi& syscall_abi() const override
            {
                return x86_64_syscall_abi_instance();
            }

            uint64_t instruction_pointer(cpu_interface& cpu) const override
            {
                return require_cpu<x86_64_cpu>(cpu).read_instruction_pointer();
            }

            void instruction_pointer(cpu_interface& cpu, const uint64_t address) const override
            {
                require_cpu<x86_64_cpu>(cpu).reg(x86_register::rip, address);
            }

            uint64_t stack_pointer(cpu_interface& cpu) const override
            {
                return require_cpu<x86_64_cpu>(cpu).read_stack_pointer();
            }

            void stack_pointer(cpu_interface& cpu, const uint64_t address) const override
            {
                require_cpu<x86_64_cpu>(cpu).reg(x86_register::rsp, address);
            }

            uint64_t return_value(cpu_interface& cpu) const override
            {
                return require_cpu<x86_64_cpu>(cpu).reg(x86_register::rax);
            }

            void return_value(cpu_interface& cpu, const uint64_t value) const override
            {
                require_cpu<x86_64_cpu>(cpu).reg(x86_register::rax, value);
            }

            uint32_t raw_syscall_id(cpu_interface& cpu) const override
            {
                return require_cpu<x86_64_cpu>(cpu).reg<uint32_t>(x86_register::eax);
            }

            uint32_t syscall_id(const uint32_t raw_id) const override
            {
                return raw_id & 0x3FFF;
            }

            uint64_t syscall_argument(
                cpu_interface& cpu,
                const size_t index,
                const std::optional<uint64_t> argument_stack_pointer
            ) const override
            {
                return get_function_argument_x64_syscall(require_cpu<x86_64_cpu>(cpu), index, argument_stack_pointer);
            }

            uint64_t function_argument(cpu_interface& cpu, const size_t index) const override
            {
                return get_function_argument(require_cpu<x86_64_cpu>(cpu), index);
            }

            void install_thread_environment(cpu_interface& cpu, const uint64_t teb) const override
            {
                require_cpu<x86_64_cpu>(cpu).set_segment_base(x86_register::gs, teb);
            }

            uint64_t initialize_native_thread(
                cpu_interface& cpu,
                const native_thread_bootstrap& bootstrap
            ) const override
            {
                // A function has the place of its return address at the stack pointer and that of four arguments above.
                constexpr uint64_t call_frame = 0x28;
                constexpr uint64_t alignment = 0x10;
                constexpr uint64_t length_of_frame = sizeof(initial_thread_frame) + alignment - 1;

                auto& native = require_cpu<x86_64_cpu>(cpu);
                const auto top = initial_stack_top(bootstrap, length_of_frame + 4 * call_frame);
                const auto initial_sp = align_down(top, alignment) - call_frame;
                const auto context_address = align_down(initial_sp - length_of_frame, alignment);
                const auto loader_sp = context_address - call_frame;

                install_thread_environment(cpu, bootstrap.teb);

                native.reg<uint16_t>(x86_register::fpcw, cpu_context::initial_x87_control);
                native.reg<uint32_t>(x86_register::mxcsr, cpu_context::initial_mxcsr);
                native.reg<uint16_t>(x86_register::fptag, cpu_context::x87_stack_empty);

                // Windows starts native user threads with interrupts enabled. The backend's reset flags must not reach
                // the live loader state or the saved start context.
                native.reg<uint32_t>(x86_register::eflags, 0x202u);
                native.reg(x86_register::rsp, initial_sp);

                // KiInitializeContextThread puts a new thread's context, whose EFlags is 0, through KxContextToKframes:
                // its trap frame's EFlags holds IF only. PspInitializeThunkContext hands LdrInitializeThunk that frame
                // as its CONTEXT.
                native.reg<uint32_t>(
                    x86_register::eflags, cpu_context::eflags_interrupt | cpu_context::eflags_always_one
                );

                initial_thread_frame frame{};
                auto& context = frame.context;

                context.ContextFlags = CONTEXT_CONTROL_64 | CONTEXT_INTEGER_64 | CONTEXT_FLOATING_POINT_64
                    | CONTEXT_DEBUG_REGISTERS_64;

                cpu_context::save(native, context);

                context.EFlags = cpu_context::eflags_interrupt;
                context.Rip = bootstrap.rtl_user_thread_start;
                context.Rcx = bootstrap.start_address;
                context.Rdx = bootstrap.argument;

                frame.context_ex = describe_initial_context();

                native.write_memory(context_address, frame);
                native.reg(x86_register::rsp, loader_sp);
                native.reg(x86_register::rcx, context_address);
                native.reg(x86_register::rdx, bootstrap.ntdll_image_base);
                native.reg(x86_register::rip, bootstrap.ldr_initialize_thunk);

                return context_address;
            }

            // Windows enters the callback with the syscall's return address (after the SYSCALL) in R10.
            void redirect_instrumentation_callback(cpu_interface& cpu, const uint64_t callback) const override
            {
                const auto return_address = instruction_pointer(cpu) + syscall_abi().syscall_instruction_size();

                rewind_syscall(cpu, callback);

                auto& x64 = require_cpu<x86_64_cpu>(cpu);
                x64.reg(x86_register::rcx, callback);
                x64.reg(x86_register::r10, return_address);
            }
        };

        struct arm64_windows_abi final : windows_arch_abi
        {
            windows_guest_architecture architecture() const override
            {
                return windows_guest_architecture::arm64;
            }

            const arch_syscall_abi& syscall_abi() const override
            {
                return arm64_syscall_abi_instance();
            }

            uint64_t instruction_pointer(cpu_interface& cpu) const override
            {
                return require_cpu<arm64_cpu>(cpu).read_instruction_pointer();
            }

            void instruction_pointer(cpu_interface& cpu, const uint64_t address) const override
            {
                require_cpu<arm64_cpu>(cpu).reg(arm64_register::pc, address);
            }

            uint64_t stack_pointer(cpu_interface& cpu) const override
            {
                return require_cpu<arm64_cpu>(cpu).read_stack_pointer();
            }

            void stack_pointer(cpu_interface& cpu, const uint64_t address) const override
            {
                require_cpu<arm64_cpu>(cpu).reg(arm64_register::sp, address);
            }

            uint64_t return_value(cpu_interface& cpu) const override
            {
                return require_cpu<arm64_cpu>(cpu).reg(arm64_register::x0);
            }

            void return_value(cpu_interface& cpu, const uint64_t value) const override
            {
                require_cpu<arm64_cpu>(cpu).reg(arm64_register::x0, value);
            }

            uint32_t raw_syscall_id(cpu_interface& cpu) const override
            {
                auto& native = require_cpu<arm64_cpu>(cpu);
                const auto instruction = native.read_memory<uint32_t>(native.read_instruction_pointer());

                if ((instruction & 0xFFE0001F) != 0xD4000001)
                {
                    throw std::runtime_error("ARM64 syscall PC does not address an SVC instruction");
                }

                return (instruction >> 5) & 0xFFFF;
            }

            uint32_t syscall_id(const uint32_t raw_id) const override
            {
                return raw_id;
            }

            uint64_t syscall_argument(
                cpu_interface& cpu,
                const size_t index,
                const std::optional<uint64_t> argument_stack_pointer
            ) const override
            {
                auto& native = require_cpu<arm64_cpu>(cpu);

                if (index < 8)
                {
                    return native.reg(static_cast<arm64_register>(static_cast<int>(arm64_register::x0) + index));
                }

                const auto stack = argument_stack_pointer ? *argument_stack_pointer : native.read_stack_pointer();
                const auto offset = index - 8;

                if (offset > (UINT64_MAX - stack) / sizeof(uint64_t))
                {
                    throw std::out_of_range("ARM64 argument index exceeds the guest address space");
                }

                return native.read_memory<uint64_t>(stack + offset * sizeof(uint64_t));
            }

            uint64_t function_argument(cpu_interface& cpu, const size_t index) const override
            {
                return syscall_argument(cpu, index, std::nullopt);
            }

            void install_thread_environment(cpu_interface& cpu, const uint64_t teb) const override
            {
                require_cpu<arm64_cpu>(cpu).reg(arm64_register::x18, teb);
            }

            uint64_t initialize_native_thread(
                cpu_interface& cpu,
                const native_thread_bootstrap& bootstrap
            ) const override
            {
                auto& native = require_cpu<arm64_cpu>(cpu);
                const auto top = initial_stack_top(bootstrap, sizeof(arm64_context) + 0x30);

                // The RtlUserThreadStart establisher frame must lie strictly below StackBase for exception dispatch.
                const auto initial_sp = align_down(top - 0x10, 0x10);
                const auto context_address = align_down(initial_sp - sizeof(arm64_context), alignof(arm64_context));

                install_thread_environment(cpu, bootstrap.teb);

                native.reg<uint32_t>(arm64_register::fpcr, 0);
                native.reg<uint32_t>(arm64_register::fpsr, 0);
                native.reg(arm64_register::sp, initial_sp);

                arm64_context context{};
                context.ContextFlags = arm64_context_all;
                cpu_context::save(native, context);

                context.Pc = bootstrap.rtl_user_thread_start;
                context.X[0] = bootstrap.start_address;
                context.X[1] = bootstrap.argument;

                native.write_memory(context_address, context);
                native.reg(arm64_register::sp, context_address);
                native.reg(arm64_register::x0, context_address);
                native.reg(arm64_register::x1, bootstrap.ntdll_image_base);
                native.reg(arm64_register::pc, bootstrap.ldr_initialize_thunk);

                return context_address;
            }

            // Windows on ARM enters the callback with the syscall's return address (after the SVC) in X16.
            void redirect_instrumentation_callback(cpu_interface& cpu, const uint64_t callback) const override
            {
                const auto return_address = instruction_pointer(cpu) + syscall_abi().syscall_instruction_size();

                rewind_syscall(cpu, callback);
                require_cpu<arm64_cpu>(cpu).reg(arm64_register::x16, return_address);
            }
        };
    }

    void windows_arch_abi::rewind_syscall(cpu_interface& cpu, const uint64_t address) const
    {
        const auto size = syscall_abi().syscall_instruction_size();

        if (address < size)
        {
            throw std::out_of_range("Syscall instruction rewind underflows the guest address");
        }

        instruction_pointer(cpu, address - size);
    }

    const windows_arch_abi& windows_abi_for(const windows_guest_architecture architecture)
    {
        static const x86_64_windows_abi x64{};
        static const arm64_windows_abi arm64{};

        switch (architecture)
        {
        case windows_guest_architecture::x86_64:
            return x64;
        case windows_guest_architecture::arm64:
            return arm64;
        default:
            throw std::invalid_argument("Unsupported Windows guest architecture");
        }
    }

    windows_guest_architecture guest_architecture_of(const guest_machine& machine)
    {
        if (dynamic_cast<const x86_64_emulator*>(&machine))
        {
            return windows_guest_architecture::x86_64;
        }

        if (dynamic_cast<const arm64_emulator*>(&machine))
        {
            return windows_guest_architecture::arm64;
        }

        throw std::invalid_argument("Unsupported Windows guest machine: " + machine.get_name());
    }
}
