#include "../std_include.hpp"
#include "../emulator_utils.hpp"
#include "syscall_utils.hpp"
#include "../threads/cpu_context.hpp"
#include "../threads/exception_dispatch.hpp"

namespace sogen
{

    namespace syscalls
    {
        namespace
        {
            using exception_record = EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>;

            std::optional<std::u16string> try_read_hard_error_string(const syscall_context& c, const uint64_t address)
            {
                UNICODE_STRING<EmulatorTraits<Emu64>> string{};

                if (!c.emu.try_read_memory(address, &string, sizeof(string)) || string.Length % sizeof(char16_t) != 0
                    || string.Length > string.MaximumLength)
                {
                    return std::nullopt;
                }

                std::u16string text(string.Length / sizeof(char16_t), u'\0');

                if (!text.empty() && !c.emu.try_read_memory(string.Buffer, text.data(), string.Length))
                {
                    return std::nullopt;
                }

                return text;
            }

            void log_hard_error(
                const syscall_context& c,
                const NTSTATUS error_status,
                const ULONG number_of_parameters,
                const ULONG unicode_string_parameter_mask,
                const uint64_t parameters
            )
            {
                c.win_emu.log.error("Hard error 0x%08X\n", static_cast<uint32_t>(error_status));

                std::array<uint64_t, MAXIMUM_HARDERROR_PARAMETERS> values{};

                if (!c.emu.try_read_memory(parameters, values.data(), number_of_parameters * sizeof(uint64_t)))
                {
                    return;
                }

                for (ULONG i = 0; i < number_of_parameters; ++i)
                {
                    const auto is_string = (unicode_string_parameter_mask & (1u << i)) != 0;
                    const auto text = is_string ? try_read_hard_error_string(c, values.at(i)) : std::nullopt;

                    if (text)
                    {
                        c.win_emu.log.error(
                            "  Parameter %u: %s\n", static_cast<unsigned int>(i), u16_to_u8(*text).c_str()
                        );
                    }
                    else
                    {
                        c.win_emu.log.error(
                            "  Parameter %u: 0x%llX\n",
                            static_cast<unsigned int>(i),
                            static_cast<unsigned long long>(values.at(i))
                        );
                    }
                }
            }
        }

        NTSTATUS handle_NtRaiseHardError(
            const syscall_context& c,
            const NTSTATUS error_status,
            const ULONG number_of_parameters,
            const ULONG unicode_string_parameter_mask,
            const uint64_t parameters,
            const HARDERROR_RESPONSE_OPTION /*valid_response_option*/,
            const emulator_object<HARDERROR_RESPONSE> response
        )
        {
            if (number_of_parameters > MAXIMUM_HARDERROR_PARAMETERS)
            {
                return STATUS_INVALID_PARAMETER_2;
            }

            if (response)
            {
                response.try_write(ResponseAbort);
            }

            log_hard_error(c, error_status, number_of_parameters, unicode_string_parameter_mask, parameters);

            c.win_emu.callbacks.on_exception();
            c.win_emu.terminate_current_process(c.vcpu, error_status);

            return STATUS_SUCCESS;
        }

        namespace
        {
            // KiRaiseException reads no more parameters than the record counts, and takes the bit that is the system's
            // own out of the code. None: the record counts more of them than it has room for.
            std::optional<exception_record> read_raised_record(const syscall_context& c, const uint64_t address)
            {
                constexpr auto parameters_offset = offsetof(exception_record, ExceptionInformation);
                constexpr DWORD system_bit = 0x10000000;

                exception_record record{};
                c.emu.read_memory(address, &record, parameters_offset);

                if (record.NumberParameters > std::size(record.ExceptionInformation))
                {
                    return std::nullopt;
                }

                if (record.NumberParameters != 0)
                {
                    const auto size = record.NumberParameters * sizeof(record.ExceptionInformation[0]);
                    c.emu.read_memory(address + parameters_offset, record.ExceptionInformation, size);
                }

                record.ExceptionCode &= ~system_bit;

                return record;
            }

            // KyRaiseException puts the raising context into the thread's trap frame, where KiDispatchException takes
            // the whole context from: a part that the flags do not name is as the system call found it.
            NTSTATUS load_raising_context(const syscall_context& c, CONTEXT64& context)
            {
                auto& cpu = c.x64_cpu();
                constexpr auto verification = cpu_context::context_verification::unverified;

                if (const auto status = cpu_context::sanitize_flags(context.ContextFlags); status != STATUS_SUCCESS)
                {
                    return status;
                }

                const auto has_control = (context.ContextFlags & CONTEXT_CONTROL_64) == CONTEXT_CONTROL_64;

                const auto behind_call = cpu.reg(x86_register::rip)
                    + c.win_emu.abi().syscall_abi().syscall_instruction_size();

                cpu_context::restore(cpu, context, c.proc.is_wow64_process, verification);

                if (!has_control)
                {
                    cpu.reg(x86_register::rip, behind_call);
                }

                cpu_context::sanitize_control(context, c.proc.is_wow64_process, verification);

                const auto raising_flags = context.EFlags;

                context.ContextFlags = CONTEXT64_ALL;
                cpu_context::save(cpu, context);

                if (has_control)
                {
                    context.EFlags = raising_flags;
                }

                return STATUS_SUCCESS;
            }

            // A debugger sees the exception first; when it handles it, the thread continues from the raising context,
            // as after NtContinue. A first chance it does not handle goes to the guest's handlers.
            template <typename Context>
            NTSTATUS raise_from_context(
                const syscall_context& c,
                const exception_record& record,
                const Context& context,
                const bool first_chance
            )
            {
                c.write_status = false;
                c.returns_to_context = true;

                if (report_exception_to_debugger(c.win_emu, c.vcpu, record, first_chance))
                {
                    return STATUS_SUCCESS;
                }

                if (first_chance)
                {
                    dispatch_exception_record(c.win_emu, c.vcpu, record, context);
                    return STATUS_SUCCESS;
                }

                c.win_emu.callbacks.on_exception();
                c.win_emu.terminate_current_process(c.vcpu, static_cast<NTSTATUS>(record.ExceptionCode));

                return STATUS_SUCCESS;
            }
        }

        // The raising context becomes the thread's state before the debugger is told, as it already is on the hardware
        // exception path. Otherwise the debugger's GetThreadContext shows this syscall's stub registers, and a
        // SetThreadContext it makes before DBG_CONTINUE is overwritten afterwards.
        NTSTATUS handle_NtRaiseException(
            const syscall_context& c,
            const emulator_object<EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>> exception_record,
            const emulator_object<CONTEXT64> thread_context,
            const BOOLEAN first_chance
        )
        {
            const auto record = read_raised_record(c, exception_record.value());

            if (!record)
            {
                return STATUS_INVALID_PARAMETER;
            }

            // The guest passes the context of its own architecture, so the read has to match it: an ARM64 context is
            // smaller than a CONTEXT64 and reading the larger one can run off the end of its mapping.
            if (auto* arm64 = dynamic_cast<arm64_cpu*>(&c.emu))
            {
                const auto context = c.emu.read_memory<arm64_context>(thread_context.value());

                if (c.win_emu.debugger().is_attached())
                {
                    cpu_context::restore(*arm64, context);
                }

                return raise_from_context(c, *record, context, first_chance != FALSE);
            }

            auto context = thread_context.read();

            if (const auto status = load_raising_context(c, context); status != STATUS_SUCCESS)
            {
                return status;
            }

            if (c.win_emu.debugger().is_attached())
            {
                remember_branch_step(c.win_emu, c.thread(), c.x64_cpu(), c.x64_cpu().read_instruction_pointer());
            }

            return raise_from_context(c, *record, context, first_chance != FALSE);
        }
    }

} // namespace sogen
