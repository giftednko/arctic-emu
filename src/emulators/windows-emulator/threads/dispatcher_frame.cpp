#include "../std_include.hpp"
#include "dispatcher_frame.hpp"
#include "../emulator_utils.hpp"
#include "../syscalls/syscall_utils.hpp"
#include "../windows_emulator.hpp"
#include "cpu_context.hpp"
#include "exception_dispatch.hpp"
#include "wow64_heaven_gate.hpp"

namespace sogen
{

    namespace dispatcher_frame
    {
        namespace
        {
            using exception_record = EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>;

            // KiDispatchException's frame.
            struct exception_frame
            {
                CONTEXT64 context{};
                CONTEXT_EX context_ex{};
                exception_record record{};
                uint64_t padding{};
                MACHINE_FRAME machine_frame{};
            };

            static_assert(sizeof(exception_record) == 0x98);
            static_assert(offsetof(exception_frame, record) == 0x4F0);
            static_assert(offsetof(exception_frame, machine_frame) == 0x590);

            // KiInitializeUserApc's frame.
            struct apc_frame
            {
                CONTEXT64 context{};
                CONTEXT_EX context_ex{};
                KCONTINUE_ARGUMENT continue_argument{};
                uint64_t padding{};
                std::array<uint64_t, 4> callback_data{};
                MACHINE_FRAME machine_frame{};
            };

            static_assert(offsetof(apc_frame, continue_argument) == 0x4F0);
            static_assert(offsetof(apc_frame, callback_data) == 0x510);
            static_assert(offsetof(apc_frame, machine_frame) == 0x530);

            constexpr uint64_t frame_alignment = 16;
            constexpr uint64_t state_alignment = 64;

            // XSAVE_AREA_HEADER, where the extended state of a frame begins.
            struct state_header
            {
                uint64_t components_in_use{};
                uint64_t compaction{};
                std::array<uint64_t, 6> reserved{};
            };

            static_assert(sizeof(state_header) == 64);

            struct extended_state
            {
                uint64_t components{};
                uint64_t size{};
            };

            bool runs_in_kernel(windows_emulator& win_emu, vcpu_context& vcpu)
            {
                const auto selector = vcpu.x64_cpu().reg<uint16_t>(x86_register::cs);
                const auto has_kernel_selector = selector != 0 && (selector & 3) == 0;

                return has_kernel_selector || win_emu.drivers.in_kernel(vcpu.thread().id);
            }

            // The state a frame holds behind the context. Of what the emulated processor has beyond the x87 and SSE
            // state, which the context itself takes, nothing leaves its initial state: the area says so in its header.
            // A processor with more state than that gets frames without it.
            extended_state find_extended_state(windows_emulator& win_emu)
            {
                constexpr uint64_t legacy_components = 0x3;
                constexpr uint64_t bound_components = 0x18;
                constexpr size_t first_extended_component = 2;

                return win_emu.process.kusd.access([&](const KUSER_SHARED_DATA64& kusd) {
                    const auto& state = kusd.XState;
                    const auto unknown = state.EnabledFeatures & ~(legacy_components | bound_components);

                    if (!state.CompactionEnabled || state.EnabledFeatures == 0 || unknown != 0)
                    {
                        return extended_state{};
                    }

                    extended_state result{
                        .components = state.EnabledFeatures & ~legacy_components,
                        .size = sizeof(state_header),
                    };

                    for (auto i = first_extended_component; i < std::size(state.AllFeatures); ++i)
                    {
                        if ((result.components & (uint64_t{1} << i)) != 0)
                        {
                            result.size += state.AllFeatures[i];
                        }
                    }

                    return result;
                });
            }

            state_header make_state_header(const extended_state& state)
            {
                constexpr uint64_t is_compacted = uint64_t{1} << 63;
                return {.compaction = state.components | is_compacted};
            }

            // From the top down: the stack as it was, the extended state, and the frame, whose machine frame is its
            // highest part and starts on 16 bytes.
            struct frame_place
            {
                uint64_t stack_end{};
                uint64_t state{};
                uint64_t frame{};
            };

            frame_place place_frame(
                const uint64_t stack_end,
                const extended_state& state,
                const uint64_t machine_frame_offset
            )
            {
                const auto state_place = state.size != 0 ? align_down(stack_end - state.size, state_alignment)
                                                         : stack_end;

                const auto machine_frame = align_down(state_place - sizeof(MACHINE_FRAME), frame_alignment);

                return {
                    .stack_end = stack_end,
                    .state = state_place,
                    .frame = machine_frame - machine_frame_offset,
                };
            }

            // The kernel probes the whole place for writing before it lays anything there. A driver's stack is its own.
            std::optional<stack_fault> probe_stack(
                windows_emulator& win_emu,
                const vcpu_context& vcpu,
                const uint64_t address,
                const uint64_t end
            )
            {
                const auto& thread = vcpu.thread();

                if (win_emu.drivers.in_kernel(thread.id))
                {
                    return std::nullopt;
                }

                if (end < address || end > MAX_ALLOCATION_END_EXCL)
                {
                    return stack_fault{.status = STATUS_ACCESS_VIOLATION};
                }

                const auto fault = find_access_fault(
                    win_emu.memory, &thread, address, end - address, memory_permission::read, memory_permission::write
                );

                if (!fault)
                {
                    return std::nullopt;
                }

                return stack_fault{
                    .status = fault->status,
                    .parameters = memory_fault_parameters(fault->operation, fault->address),
                };
            }

            // KeContextFromKframes fills a context from its flags on. It leaves out the places for arguments in front
            // of them, the vector registers, and the data segments where the flags do not name them.
            void write_context(x86_64_cpu& emu, const uint64_t address, const CONTEXT64& context)
            {
                constexpr auto flags = offsetof(CONTEXT64, ContextFlags);
                constexpr auto data_segments = offsetof(CONTEXT64, SegDs);
                constexpr auto stack_segment = offsetof(CONTEXT64, SegSs);
                constexpr auto end_of_registers = offsetof(CONTEXT64, FltSave) + offsetof(XMM_SAVE_AREA32, Reserved4);
                constexpr auto last_branches = offsetof(CONTEXT64, LastBranchToRip);

                const auto write_part = [&](const size_t begin, const size_t end) {
                    const auto* bytes = reinterpret_cast<const uint8_t*>(&context);
                    emu.write_memory(address + begin, bytes + begin, end - begin);
                };

                if ((context.ContextFlags & CONTEXT_SEGMENTS_64) == CONTEXT_SEGMENTS_64)
                {
                    write_part(flags, end_of_registers);
                }
                else
                {
                    write_part(flags, data_segments);
                    write_part(stack_segment, end_of_registers);
                }

                write_part(last_branches, sizeof(CONTEXT64));
            }

            // The unwind data of the dispatchers reads where the thread was interrupted from the machine frame. The
            // kernel fills nothing else of it.
            void write_machine_frame(
                x86_64_cpu& emu,
                const uint64_t address,
                const uint64_t instruction_pointer,
                const uint64_t stack_pointer
            )
            {
                emu.write_memory(address + offsetof(MACHINE_FRAME, Rip), instruction_pointer);
                emu.write_memory(address + offsetof(MACHINE_FRAME, Rsp), stack_pointer);
            }

            // The parts of a context and where they are, from the CONTEXT_EX, which is right behind the CONTEXT.
            CONTEXT_EX describe_context(const frame_place& place)
            {
                constexpr auto to_context = -static_cast<LONG>(sizeof(CONTEXT64));

                const auto description = place.frame + sizeof(CONTEXT64);

                CONTEXT_EX result{};

                result.All.Offset = to_context;
                result.All.Length = static_cast<ULONG>(place.stack_end - place.frame);
                result.Legacy.Offset = to_context;
                result.Legacy.Length = sizeof(CONTEXT64);
                result.XState.Offset = static_cast<LONG>(place.state - description);
                result.XState.Length = static_cast<ULONG>(place.stack_end - place.state);

                return result;
            }

            // KeCopyExceptionRecord: what the record does not use is zero.
            exception_record copy_record(const exception_record& record)
            {
                exception_record copy{};
                memset(&copy, 0, sizeof(copy));

                copy.ExceptionCode = record.ExceptionCode;
                copy.ExceptionFlags = record.ExceptionFlags;
                copy.ExceptionRecord = record.ExceptionRecord;
                copy.ExceptionAddress = record.ExceptionAddress;
                copy.NumberParameters = record.NumberParameters;

                const auto parameters = std::min<size_t>(
                    record.NumberParameters, std::size(record.ExceptionInformation)
                );

                std::copy_n(record.ExceptionInformation, parameters, copy.ExceptionInformation);

                return copy;
            }

            // For an exception of 32-bit code the kernel takes the low half of the stack pointer, on 16 bytes.
            uint64_t end_of_interrupted_stack(const CONTEXT64& context)
            {
                constexpr uint16_t requested_privilege = 3;
                constexpr uint16_t code_of_32_bits = cpu_context::wow64_code_selector & ~requested_privilege;
                constexpr uint64_t low_half_on_16_bytes = 0xFFFFFFF0;

                const auto runs_32bit_code = (context.SegCs & ~requested_privilege) == code_of_32_bits;

                return runs_32bit_code ? context.Rsp & low_half_on_16_bytes : context.Rsp;
            }

            void write_apc_call(x86_64_cpu& emu, const uint64_t frame, const user_apc_call& call)
            {
                const auto callback_data_place = frame + offsetof(apc_frame, callback_data);
                std::array<uint64_t, 4> callback_data{};
                auto second_argument = call.arguments[1];

                if ((call.flags & apc_takes_callback_data) != 0)
                {
                    callback_data[0] = second_argument;
                    callback_data[1] = frame;
                    second_argument = callback_data_place;
                }

                const std::array<uint64_t, 5> homes{
                    call.arguments[0],
                    second_argument,
                    call.arguments[2],
                    call.routine,
                    call.flags,
                };

                emu.write_memory(callback_data_place, callback_data);
                emu.write_memory(frame + offsetof(apc_frame, context), homes);
            }

            KCONTINUE_ARGUMENT make_continue_argument(const user_apc_call& call)
            {
                KCONTINUE_ARGUMENT argument{};
                argument.ContinueType = KCONTINUE_RESUME;
                argument.ContinueFlags = KCONTINUE_FLAG_DELIVER_APC;

                if ((call.flags & apc_was_let_in) != 0)
                {
                    argument.ContinueFlags |= KCONTINUE_FLAG_TEST_ALERT;
                }

                return argument;
            }

            void enter_from_wow64_code(x86_64_cpu& emu, const uint64_t dispatcher, const uint64_t stack_pointer)
            {
                using namespace wow64;

                emu.reg(x86_register::rax, dispatcher);
                emu.reg(x86_register::rbx, stack_pointer);
                emu.reg(x86_register::rcx, uint64_t{heaven_gate::kUserCodeSelector});
                emu.reg(x86_register::rdx, uint64_t{heaven_gate::kUserStackSelector});
                emu.reg(x86_register::rsp, heaven_gate::kStackTop);
                emu.reg(x86_register::rip, heaven_gate::kCodeBase);
            }

            // The dispatchers are 64-bit code, also when a 64-bit program has gone to 32-bit code of its own.
            void enter_dispatcher(
                windows_emulator& win_emu,
                x86_64_cpu& emu,
                const uint64_t dispatcher,
                const uint64_t stack_pointer
            )
            {
                if (is_32bit_code_segment(emu))
                {
                    if (win_emu.process.is_wow64_process)
                    {
                        enter_from_wow64_code(emu, dispatcher, stack_pointer);
                        return;
                    }

                    emu.enter_64bit_code(cpu_context::user_code_selector);
                }

                emu.reg(x86_register::rsp, stack_pointer);
                emu.reg(x86_register::rip, dispatcher);
            }
        }

        std::optional<stack_fault> enter_for_exception(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            const CONTEXT64& context,
            const EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>>& record
        )
        {
            const auto state = runs_in_kernel(win_emu, vcpu) ? extended_state{} : find_extended_state(win_emu);

            const auto place = place_frame(
                end_of_interrupted_stack(context), state, offsetof(exception_frame, machine_frame)
            );

            if (auto fault = probe_stack(win_emu, vcpu, place.frame, place.stack_end))
            {
                return fault;
            }

            auto& emu = vcpu.x64_cpu();
            auto laid_context = context;

            laid_context.ContextFlags = CONTEXT64_ALL;

            if (state.size != 0)
            {
                laid_context.ContextFlags |= CONTEXT_XSTATE_64;
                emu.write_memory(place.state, make_state_header(state));
            }

            write_machine_frame(
                emu, place.frame + offsetof(exception_frame, machine_frame), context.Rip, place.stack_end
            );

            emu.write_memory(place.frame + offsetof(exception_frame, record), copy_record(record));
            write_context(emu, place.frame, laid_context);
            emu.write_memory(place.frame + offsetof(exception_frame, context_ex), describe_context(place));

            enter_dispatcher(win_emu, emu, win_emu.process.ki_user_exception_dispatcher, place.frame);

            return std::nullopt;
        }

        std::optional<stack_fault> enter_for_apc(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            CONTEXT64 context,
            const user_apc_call& call
        )
        {
            const auto is_special = (call.flags & apc_is_special) != 0;
            const auto state = is_special ? find_extended_state(win_emu) : extended_state{};
            const auto place = place_frame(context.Rsp, state, offsetof(apc_frame, machine_frame));

            if (auto fault = probe_stack(win_emu, vcpu, place.frame, place.stack_end))
            {
                return fault;
            }

            auto& emu = vcpu.x64_cpu();

            context.ContextFlags = CONTEXT_CONTROL_64 | CONTEXT_INTEGER_64 | CONTEXT_FLOATING_POINT_64
                | CONTEXT_DEBUG_REGISTERS_64;

            if (state.size != 0)
            {
                context.ContextFlags |= CONTEXT_XSTATE_64;

                const std::vector<uint8_t> initial_state(static_cast<size_t>(state.size), 0);
                emu.write_memory(place.state, initial_state.data(), initial_state.size());
                emu.write_memory(place.state, make_state_header(state));

                const auto description = describe_context(place);
                const auto description_place = place.frame + offsetof(apc_frame, context_ex);

                emu.write_memory(description_place, &description, offsetof(CONTEXT_EX, KernelCet));
            }

            emu.write_memory(place.frame + offsetof(apc_frame, continue_argument), make_continue_argument(call));
            write_context(emu, place.frame, context);
            write_machine_frame(emu, place.frame + offsetof(apc_frame, machine_frame), context.Rip, context.Rsp);
            write_apc_call(emu, place.frame, call);

            enter_dispatcher(win_emu, emu, win_emu.process.ki_user_apc_dispatcher, place.frame);

            return std::nullopt;
        }

        std::optional<stack_fault> enter_for_next_apc(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            const uint64_t context_address,
            const user_apc_call& call
        )
        {
            const auto end = context_address + offsetof(apc_frame, machine_frame);

            if (auto fault = probe_stack(win_emu, vcpu, context_address, end))
            {
                return fault;
            }

            auto& emu = vcpu.x64_cpu();
            write_apc_call(emu, context_address, call);
            enter_dispatcher(win_emu, emu, win_emu.process.ki_user_apc_dispatcher, context_address);

            return std::nullopt;
        }
    }

} // namespace sogen
