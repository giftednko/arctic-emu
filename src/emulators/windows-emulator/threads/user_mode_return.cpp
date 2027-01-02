#include "../std_include.hpp"
#include "user_mode_return.hpp"
#include "../windows_emulator.hpp"
#include "cpu_context.hpp"
#include "instrumentation_callback.hpp"

namespace sogen
{

    namespace user_mode_return
    {
        namespace
        {
            // A context that was written meanwhile is in the trap frame, which holds bit 1 of EFlags clear.
            uint32_t flags_to_return(x86_64_cpu& cpu, const emulator_thread& thread)
            {
                return thread.trap_frame ? thread.trap_frame->eflags : cpu.reg<uint32_t>(x86_register::eflags);
            }

            // SYSRET takes the address from RCX.
            void enter_callback_by_sysret(x86_64_cpu& cpu, const uint64_t instrumentation_callback)
            {
                enter_instrumentation_callback(cpu, instrumentation_callback);
                cpu.reg(x86_register::rcx, instrumentation_callback);
            }
        }

        void finish_system_call(vcpu_context& vcpu, const uint64_t return_address, const uint32_t service_number)
        {
            auto* cpu = vcpu.x64;

            if (!cpu)
            {
                return;
            }

            auto& thread = vcpu.thread();

            if (vcpu.switch_thread)
            {
                thread.system_call_result = cpu->reg(x86_register::rax);
                cpu->reg(x86_register::rax, uint64_t{service_number});

                // The stop that came with the request is lost if the processor did not run yet, and the program would
                // go on behind the call without its result.
                cpu->stop();

                return;
            }

            cpu_context::load_system_call_return(*cpu, return_address, flags_to_return(*cpu, thread));
            thread.trap_frame.reset();
        }

        void instrument_return(windows_emulator& win_emu, vcpu_context& vcpu)
        {
            const auto callback = win_emu.process.instrumentation_callback;

            if (callback == 0)
            {
                return;
            }

            auto& thread = vcpu.thread();

            if (vcpu.switch_thread)
            {
                thread.instrumentation_return_pending = true;
                return;
            }

            const auto& abi = win_emu.abi();

            if (vcpu.x64)
            {
                const auto length = abi.syscall_abi().syscall_instruction_size();

                thread.unentered_instrumentation_return = instrumentation_return_context{
                    .continuation = vcpu.cpu.read_instruction_pointer() + length,
                    .callback = callback,
                };
            }

            abi.redirect_instrumentation_callback(vcpu.cpu, callback);
        }

        void leave_system_call(windows_emulator& win_emu, vcpu_context& vcpu, emulator_thread& thread)
        {
            const auto result = std::exchange(thread.system_call_result, std::nullopt);
            const auto goes_through_callback = std::exchange(thread.instrumentation_return_pending, false);
            const auto callback = win_emu.process.instrumentation_callback;

            auto* cpu = vcpu.x64;

            if (!cpu)
            {
                return;
            }

            if (result)
            {
                const auto return_address = cpu->read_instruction_pointer();

                cpu->reg(x86_register::rax, *result);
                cpu_context::load_system_call_return(*cpu, return_address, flags_to_return(*cpu, thread));
            }

            if (goes_through_callback && callback != 0)
            {
                enter_callback_by_sysret(*cpu, callback);
            }
        }

        void repeat_system_call(emulator_thread& thread)
        {
            thread.system_call_result.reset();
            thread.instrumentation_return_pending = false;
        }

        void take_special_apcs(windows_emulator& win_emu, vcpu_context& vcpu)
        {
            if (vcpu.thread().has_special_apc() && !vcpu.switch_thread)
            {
                win_emu.yield_thread(vcpu, false);
            }
        }

        void enter_callback(windows_emulator& win_emu, vcpu_context& vcpu)
        {
            auto& cpu = vcpu.x64_cpu();
            const auto& thread = vcpu.thread();
            const auto dispatcher = win_emu.process.ki_user_callback_dispatcher;
            const auto instrumentation_callback = win_emu.process.instrumentation_callback;

            cpu_context::load_callback_entry(cpu, dispatcher, flags_to_return(cpu, thread));
            cpu.reg(x86_register::rip, dispatcher);

            // An APC that comes first goes through the instrumentation callback in its place.
            if (instrumentation_callback != 0 && !thread.has_special_apc())
            {
                enter_callback_by_sysret(cpu, instrumentation_callback);
            }
        }

        void enter_new_thread(windows_emulator& win_emu, vcpu_context& vcpu, const emulator_thread& thread)
        {
            auto* cpu = vcpu.x64;
            const auto instrumentation_callback = win_emu.process.instrumentation_callback;

            if (!cpu || instrumentation_callback == 0 || !thread.trap_frame)
            {
                return;
            }

            if (cpu->read_instruction_pointer() == win_emu.process.ldr_initialize_thunk)
            {
                enter_instrumentation_callback(*cpu, instrumentation_callback);
            }
        }
    }

} // namespace sogen
