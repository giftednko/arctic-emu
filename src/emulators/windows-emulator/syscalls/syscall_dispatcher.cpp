#include "../std_include.hpp"
#include "syscall_dispatcher.hpp"
#include "syscall_utils.hpp"
#include "../threads/cpu_context.hpp"
#include "../threads/user_mode_return.hpp"

#include <utils/string.hpp>

namespace sogen
{
    namespace syscalls
    {
        void flush_gdi_batch(const syscall_context& c);
    }

    namespace
    {
        // A pointer the program passes cannot name kernel memory: with the kernel half closed, a handler's access to
        // it fails like one to unmapped memory. Code in ring 0 keeps its access.
        class user_mode_probe
        {
          public:
            user_mode_probe(windows_emulator& win_emu, vcpu_context& vcpu)
            {
                if (vcpu.x64 && (vcpu.x64->reg<uint16_t>(x86_register::cs) & 3) == 3)
                {
                    this->access_.emplace(win_emu.memory, false);
                }
            }

          private:
            std::optional<scoped_kernel_access> access_{};
        };

        bool is_in_driver(const vcpu_context& vcpu)
        {
            return vcpu.x64 && (vcpu.x64->reg<uint16_t>(x86_register::cs) & 3) != 3;
        }

        // False for a thread that does not go on behind the call: it makes the call again, goes on with a context or
        // with a callback of the program's, or a driver has to do its part first.
        bool finish_system_call(const syscall_context& c)
        {
            if (c.retrigger_syscall || c.returns_to_context || c.run_callback || is_in_driver(c.vcpu))
            {
                return false;
            }

            const auto length = c.win_emu.abi().syscall_abi().syscall_instruction_size();
            const auto return_address = c.emu.read_instruction_pointer() + length;

            user_mode_return::finish_system_call(c.vcpu, return_address, c.service_number);

            return true;
        }

        // The way out of the kernel is the same for a call that it refuses.
        void refuse_system_call(const syscall_context& c, const NTSTATUS status, const bool instrumented)
        {
            c.win_emu.abi().return_value(c.emu, static_cast<uint64_t>(status));
            user_mode_return::take_special_apcs(c.win_emu, c.vcpu);

            if (finish_system_call(c) && instrumented)
            {
                user_mode_return::instrument_return(c.win_emu, c.vcpu);
            }
        }

        // The trap flag traps right behind a system call that returns as SYSRET does. NtContinue goes on as IRET does,
        // and its trap comes behind the next instruction. A call that is made again is not over, and one that waits is
        // over when the thread goes on.
        void place_step_trap(const syscall_context& c)
        {
            auto* cpu = c.vcpu.x64;

            if (!cpu || (cpu->reg<uint32_t>(x86_register::eflags) & cpu_context::eflags_trap) == 0)
            {
                return;
            }

            const bool returns_right_away = !c.retrigger_syscall && !c.returns_to_context;

            if (returns_right_away && !c.vcpu.switch_thread)
            {
                return;
            }

            cpu->skip_system_call_trap();

            if (returns_right_away)
            {
                const auto length = c.win_emu.abi().syscall_abi().syscall_instruction_size();
                c.thread().stepped_system_call_end = cpu->read_instruction_pointer() + length;
            }
        }
    }

    static void serialize(utils::buffer_serializer& buffer, const syscall_handler_entry& obj)
    {
        buffer.write(obj.name);
    }

    static void deserialize(utils::buffer_deserializer& buffer, syscall_handler_entry& obj)
    {
        buffer.read(obj.name);
        obj.handler = nullptr;
    }

    void syscall_dispatcher::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write_map(this->handlers_);
    }

    void syscall_dispatcher::deserialize(utils::buffer_deserializer& buffer)
    {
        buffer.read_map(this->handlers_);
        this->add_handlers();
        this->add_callbacks();
    }

    void syscall_dispatcher::setup(
        const exported_symbols& ntdll_exports,
        const std::span<const std::byte> ntdll_data,
        const exported_symbols& win32u_exports,
        const std::span<const std::byte> win32u_data,
        const arch_syscall_abi& abi
    )
    {
        this->handlers_ = {};

        const auto ntdll_syscalls = find_syscalls(ntdll_exports, ntdll_data, abi);
        const auto win32u_syscalls = find_syscalls(win32u_exports, win32u_data, abi);

        map_syscalls(this->handlers_, ntdll_syscalls);
        map_syscalls(this->handlers_, win32u_syscalls);

        this->add_handlers();
        this->add_callbacks();
    }

    void syscall_dispatcher::add_handlers()
    {
        std::map<std::string, syscall_handler> handler_mapping{};
        syscall_dispatcher::add_handlers(handler_mapping);

        for (auto& entry : this->handlers_ | std::views::values)
        {
            const auto handler = handler_mapping.find(entry.name);

            if (handler == handler_mapping.end())
            {
                continue;
            }

            entry.handler = handler->second;

#ifndef NDEBUG
            handler_mapping.erase(handler);
#endif
        }
    }

    void syscall_dispatcher::dispatch(windows_emulator& win_emu, vcpu_context& vcpu)
    {
        constexpr uint32_t k_win32k_service_table = 0x1000;

        const scheduler_clock::scope time_scope{win_emu.scheduling_clock()};
        auto& emu = vcpu.cpu;
        auto& context = win_emu.process;

        // Like a scheduling decision, a system call lets the vCPU bring the KUSD's time up to date
        // (perform_thread_switch).
        context.kusd.refresh(context.current_timer_resolution());

        const auto address = emu.read_instruction_pointer();
        const bool instrumented_entry = context.instrumentation_callback != 0;
        const auto& abi = win_emu.abi();
        const auto syscall_length = abi.syscall_abi().syscall_instruction_size();
        const auto raw_syscall_id = abi.raw_syscall_id(emu);

        // Stubs of the emulated kernel trap through syscall too; a pending DriverEntry runs before the guest's syscall.
        // Only the stubs themselves may trap: the same number from anywhere else is an unknown service.
        if (win_emu.drivers.is_kernel_trap(raw_syscall_id, address))
        {
            win_emu.drivers.dispatch_trap(vcpu, raw_syscall_id);
            return;
        }

        if (win_emu.drivers.start_pending_initialization(vcpu))
        {
            return;
        }

        const auto syscall_id = abi.syscall_id(raw_syscall_id);

        const auto entry = this->handlers_.find(syscall_id);
        const auto* syscall_name = (entry != this->handlers_.end()) ? entry->second.name.c_str() : "<unknown>";

        const syscall_context c{
            .win_emu = win_emu,
            .emu = emu,
            .vcpu = vcpu,
            .proc = context,
            .write_status = true,
            .trap_stack_pointer = emu.read_stack_pointer(),
            .service_number = raw_syscall_id,
        };

        try
        {
            if (entry == this->handlers_.end())
            {
                // No service table has this number. Windows refuses it and the caller goes on.
                win_emu.log.warn("Unknown syscall: 0x%X (raw: 0x%X)\n", syscall_id, raw_syscall_id);
                win_emu.callbacks.on_suspicious_activity("Unknown system service");

                constexpr auto invalid_system_service = static_cast<NTSTATUS>(0xC000001C);

                refuse_system_call(c, invalid_system_service, instrumented_entry);

                return;
            }

            auto& thread = vcpu.thread();

            if (std::exchange(thread.retriggered_syscall_ip, std::nullopt) != address)
            {
                const auto res = win_emu.callbacks.on_syscall(syscall_id, entry->second.name);

                if (res == instruction_hook_continuation::skip_instruction)
                {
                    return;
                }
            }

            if (!entry->second.handler)
            {
                win_emu.log.error(
                    "Unimplemented syscall: %s - 0x%X (raw: 0x%X)\n",
                    entry->second.name.c_str(),
                    syscall_id,
                    raw_syscall_id
                );

                win_emu.record_stop(stop_reason::unimplemented_syscall, entry->second.name);
                abi.return_value(c.emu, STATUS_NOT_SUPPORTED);
                win_emu.stop();

                return;
            }

            if (win_emu.drivers.intercepts_syscalls())
            {
                // Drivers watch some system calls and filter them (ObRegisterCallbacks, CmRegisterCallback).
                const auto verdict = win_emu.drivers.before_syscall(c, entry->second.name, address);

                if (verdict.deferred)
                {
                    return;
                }

                if (verdict.status)
                {
                    refuse_system_call(c, static_cast<NTSTATUS>(*verdict.status), instrumented_entry);
                    return;
                }
            }

            // Like KiSystemCall64, a win32k service first runs the GDI calls gdi32 batched in the TEB, so their output
            // is in place before anything the service does. Apps rely on this to read DIB sections they just drew to.
            if ((syscall_id & k_win32k_service_table) != 0)
            {
                syscalls::flush_gdi_batch(c);
            }

            if (auto* x64 = vcpu.x64)
            {
                // SYSCALL has overwritten RCX and R11, and the trap frame of a system call has its first argument in
                // both. A context that is read during the call shows them.
                const auto first_argument = x64->reg(x86_register::r10);

                x64->reg(x86_register::rcx, first_argument);
                x64->reg(x86_register::r11, first_argument);
            }

            {
                const user_mode_probe probe{win_emu, vcpu};

                entry->second.handler(c);
            }

            if (!c.retrigger_syscall)
            {
                user_mode_return::take_special_apcs(win_emu, vcpu);
            }

            place_step_trap(c);

            if (!c.retrigger_syscall && c.write_status && !c.run_callback && emu.read_instruction_pointer() == address
                && win_emu.drivers.intercepts_syscalls())
            {
                // The call is done: the callbacks that come after the operation are due.
                win_emu.drivers.after_syscall(c, entry->second.name, address);
            }

            const auto goes_on_behind_call = finish_system_call(c);

            if (c.retrigger_syscall)
            {
                thread.retriggered_syscall_ip = address;
            }

            if (!goes_on_behind_call || context.exit_status)
            {
                return;
            }

            if (win_emu.drivers.has_notifications() && !vcpu.switch_thread)
            {
                // What the system call did - a thread it created, an image it mapped - is something drivers asked to
                // be told of. Their routines run on this thread, in the kernel, before the call returns.
                win_emu.drivers.run_notifications(vcpu, emu.read_instruction_pointer() + syscall_length);
                return;
            }

            if (instrumented_entry && !context.external_termination_status)
            {
                user_mode_return::instrument_return(win_emu, vcpu);
            }
        }
        catch (const guest_memory_fault& fault)
        {
            // A pointer the program passed names memory that is not there, or kernel memory. The kernel catches the
            // fault of its own access and fails the call; the program goes on.
            win_emu.log.warn(
                "Syscall %s was given an invalid pointer: %s of 0x%" PRIx64 " (0x%" PRIx64 ")\n",
                syscall_name,
                fault.write ? "write" : "read",
                fault.address,
                address
            );

            win_emu.callbacks.on_suspicious_activity("System call with an invalid pointer");
            refuse_system_call(c, STATUS_ACCESS_VIOLATION, instrumented_entry);
        }
        catch (std::exception& e)
        {
            win_emu.log.error(
                "Syscall %s threw an exception: 0x%X (raw: 0x%X) (0x%" PRIx64 ") - %s\n",
                syscall_name,
                syscall_id,
                raw_syscall_id,
                address,
                e.what()
            );

            win_emu.record_stop(stop_reason::syscall_exception, std::string(syscall_name) + ": " + e.what());
            abi.return_value(emu, STATUS_UNSUCCESSFUL);
            win_emu.stop();
        }
        catch (...)
        {
            win_emu.log.error(
                "Syscall %s threw an unknown exception: 0x%X (raw: 0x%X) (0x%" PRIx64 ")\n",
                syscall_name,
                syscall_id,
                raw_syscall_id,
                address
            );

            win_emu.record_stop(stop_reason::syscall_exception, std::string(syscall_name) + ": <unknown exception>");
            abi.return_value(emu, STATUS_UNSUCCESSFUL);
            win_emu.stop();
        }
    }

    dispatch_result syscall_dispatcher::dispatch_completion(
        windows_emulator& win_emu,
        vcpu_context& vcpu,
        callback_id callback_id,
        completion_state* completion_state,
        const user_callback_result& callback_result,
        const uint64_t trap_stack_pointer
    )
    {
        auto& emu = vcpu.cpu;

        const syscall_context c{
            .win_emu = win_emu,
            .emu = emu,
            .vcpu = vcpu,
            .proc = win_emu.process,
            .write_status = true,
            .is_callback_completion = true,
            .current_completion_state = completion_state,
            .previous_callback_result = callback_result,
            .trap_stack_pointer = trap_stack_pointer,
        };

        const auto entry = this->completion_handlers_.find(callback_id);

        if (entry == this->completion_handlers_.end())
        {
            win_emu.log.error("Unknown callback: 0x%X\n", static_cast<uint32_t>(callback_id));

            win_emu.record_stop(
                stop_reason::unimplemented_syscall,
                "Unknown callback " + std::to_string(static_cast<uint32_t>(callback_id))
            );

            win_emu.stop();

            return dispatch_result::error;
        }

        try
        {
            const user_mode_probe probe{win_emu, vcpu};

            entry->second(c);

            return c.run_callback ? dispatch_result::new_callback : dispatch_result::completed;
        }
        catch (std::exception& e)
        {
            win_emu.log.error(
                "Completion for callback 0x%X threw an exception - %s\n", static_cast<int>(callback_id), e.what()
            );

            win_emu.record_stop(
                stop_reason::syscall_exception,
                "Callback " + std::to_string(static_cast<uint32_t>(callback_id)) + ": " + e.what()
            );

            win_emu.stop();

            return dispatch_result::error;
        }
        catch (...)
        {
            win_emu.log.error(
                "Completion for callback 0x%X threw an unknown exception\n", static_cast<int>(callback_id)
            );

            win_emu.record_stop(
                stop_reason::syscall_exception,
                "Callback " + std::to_string(static_cast<uint32_t>(callback_id)) + ": <unknown exception>"
            );

            win_emu.stop();

            return dispatch_result::error;
        }
    }

    syscall_dispatcher::syscall_dispatcher(
        const exported_symbols& ntdll_exports,
        const std::span<const std::byte> ntdll_data,
        const exported_symbols& win32u_exports,
        const std::span<const std::byte> win32u_data
    )
    {
        this->setup(ntdll_exports, ntdll_data, win32u_exports, win32u_data);
    }

} // namespace sogen
