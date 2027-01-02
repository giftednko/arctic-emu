#include "../std_include.hpp"
#include "user_apc_delivery.hpp"
#include "../windows_emulator.hpp"
#include "cpu_context.hpp"
#include "dispatcher_frame.hpp"
#include "exception_dispatch.hpp"
#include "instrumentation_callback.hpp"

namespace sogen
{

    namespace
    {
        // The owner of an external APC says what it calls only now, or that it calls nothing.
        void prepare_external_apc(windows_emulator& win_emu, emulator_thread& thread)
        {
            auto& apcs = thread.pending_apcs;
            const auto cookie = apcs.front().external_cookie;

            if (apcs.front().external_preparation_started)
            {
                throw std::runtime_error("External APC preparation already started; owner recovery is required");
            }

            apcs.front().external_preparation_started = true;

            if (!win_emu.callbacks.on_external_apc_prepare)
            {
                throw std::runtime_error("External APC preparation handler is unavailable");
            }

            const auto slots = win_emu.callbacks.on_external_apc_prepare(thread.id, cookie);

            // The handler may queue another APC, which reallocates the vector and may go in front.
            // It may not retire or replace the current ownership token.
            const auto prepared = std::ranges::find(apcs, cookie, &pending_apc::external_cookie);

            if (prepared == apcs.end() || !prepared->external_preparation_started)
            {
                throw std::runtime_error("External APC ownership changed during preparation");
            }

            *prepared = pending_apc{
                .apc_routine = slots[0],
                .apc_argument1 = slots[1],
                .apc_argument2 = slots[2],
                .apc_argument3 = slots[3],
            };

            if (!slots[0])
            {
                apcs.erase(prepared);
            }
        }

        std::optional<pending_apc> take_next_apc(windows_emulator& win_emu, emulator_thread& thread)
        {
            auto& apcs = thread.pending_apcs;

            while (!apcs.empty() && apcs.front().external_cookie)
            {
                prepare_external_apc(win_emu, thread);
            }

            if (apcs.empty())
            {
                return std::nullopt;
            }

            const auto next = apcs.front();

            apcs.erase(apcs.begin());

            return next;
        }

        // Stamp the WoW64 32-bit I/O status block (Status @0, Information @4) here, immediately before the completion
        // routine runs. This mirrors the real kernel, which writes the IO_STATUS_BLOCK as it dispatches the completion
        // APC rather than when the I/O is first queued -- so any value the guest left in that buffer while the async
        // request was pending (e.g. reusing it for an intervening synchronous call) is correctly superseded.
        void restamp_io_status_block(guest_cpu& cpu, const pending_apc& apc)
        {
            if (!apc.restamp_io_status_block || !apc.apc_argument2)
            {
                return;
            }

            const auto status = static_cast<uint32_t>(apc.io_status);
            cpu.write_memory(apc.apc_argument2, &status, sizeof(status));
            cpu.write_memory(apc.apc_argument2 + sizeof(status), &apc.io_information, sizeof(apc.io_information));
        }

        void enter_arm64_apc(
            const windows_emulator& win_emu,
            arm64_cpu& cpu,
            const emulator_thread& thread,
            const pending_apc& apc
        )
        {
            // KiUserApcDispatcher frame: routine, three arguments, flags (bit 0: test alert), then CONTEXT at +0x30.
            struct
            {
                uint64_t routine{};
                std::array<uint64_t, 3> arguments{};
                uint32_t flags{};
                uint32_t reserved{};
                uint64_t padding{};
                arm64_context context{};
            } layout;

            static_assert(offsetof(decltype(layout), context) == 0x30);

            layout.routine = apc.apc_routine;
            layout.arguments = {apc.apc_argument1, apc.apc_argument2, apc.apc_argument3};
            layout.flags = 1;
            layout.context.ContextFlags = arm64_context_all;

            cpu_context::save(cpu, layout.context);

            const auto initial_sp = cpu.read_stack_pointer();
            const auto new_sp = align_down(initial_sp - sizeof(layout), 0x10);

            thread.grow_stack_for_frame(new_sp, initial_sp);

            cpu.write_memory(new_sp, layout);
            cpu.reg(arm64_register::sp, new_sp);
            cpu.reg(arm64_register::pc, win_emu.process.ki_user_apc_dispatcher);
        }

        // Where the thread goes on behind the APC.
        CONTEXT64 take_interrupted_context(windows_emulator& win_emu, x86_64_cpu& cpu, emulator_thread& thread)
        {
            CONTEXT64 context{};
            context.ContextFlags = CONTEXT64_ALL;
            cpu_context::save(cpu, context);

            const auto unentered_return = std::exchange(thread.unentered_instrumentation_return, std::nullopt);
            const auto callback = win_emu.process.instrumentation_callback;

            const auto comes_before_callback = unentered_return && unentered_return->callback == callback
                && context.Rip == callback && context.Rcx == callback && context.R10 == unentered_return->continuation;

            if (comes_before_callback)
            {
                // Deferred kernel marks belong to the same return until its first user instruction entry.
                context.Rip = unentered_return->continuation;
            }

            if (comes_before_callback || thread.system_call_result)
            {
                cpu_context::clear_volatile_registers(context);
            }

            context.Rax = thread.system_call_result.value_or(context.Rax);

            if (thread.trap_frame)
            {
                thread.trap_frame->show_in(context);
            }

            return context;
        }

        // KiInitializeUserApc's handler: a stack that cannot take the frame is the thread's own failure, where it was
        // interrupted, and the APC is lost.
        void raise_stack_fault(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            const CONTEXT64& context,
            const dispatcher_frame::stack_fault& fault
        )
        {
            EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>> record{};
            record.ExceptionCode = static_cast<DWORD>(fault.status);
            record.ExceptionAddress = context.Rip;
            record.NumberParameters = static_cast<DWORD>(fault.parameters.size());

            std::ranges::copy(fault.parameters, record.ExceptionInformation);

            const windows_emulator::scoped_dispatch dispatch{win_emu, vcpu};

            if (!report_exception_to_debugger(win_emu, vcpu, record, true))
            {
                dispatch_exception_record(win_emu, vcpu, record, context);
            }
        }

        uint64_t describe_to_dispatcher(const pending_apc& apc, const bool was_let_in)
        {
            uint64_t flags = 0;

            if (was_let_in)
            {
                flags |= dispatcher_frame::apc_was_let_in;
            }

            if (apc.is_special())
            {
                flags |= dispatcher_frame::apc_is_special;
            }

            if ((apc.flags & pending_apc::callback_data_flag) != 0)
            {
                flags |= dispatcher_frame::apc_takes_callback_data;
            }

            return flags;
        }

        // False if the thread is at a failure of its own instead.
        bool enter_apc(
            windows_emulator& win_emu,
            vcpu_context& vcpu,
            emulator_thread& thread,
            const pending_apc& apc,
            const bool was_let_in
        )
        {
            const dispatcher_frame::user_apc_call call{
                .routine = apc.apc_routine,
                .arguments = {apc.apc_argument1, apc.apc_argument2, apc.apc_argument3},
                .flags = describe_to_dispatcher(apc, was_let_in),
            };

            const auto context = take_interrupted_context(win_emu, vcpu.x64_cpu(), thread);
            const auto used_context = std::exchange(thread.continued_context, std::nullopt);

            const auto fault = used_context ? dispatcher_frame::enter_for_next_apc(win_emu, vcpu, *used_context, call)
                                            : dispatcher_frame::enter_for_apc(win_emu, vcpu, context, call);

            if (fault)
            {
                raise_stack_fault(win_emu, vcpu, context, *fault);
            }

            return !fault;
        }
    }

    void deliver_user_apcs(
        windows_emulator& win_emu,
        vcpu_context& vcpu,
        emulator_thread& thread,
        const bool lets_apcs_in
    )
    {
        assert(vcpu.active_thread == &thread);

        // The status of a wait that an APC ends is written first.
        thread.setup_if_necessary(vcpu.cpu, win_emu.process);

        const auto callback = win_emu.process.instrumentation_callback;
        auto was_let_in = lets_apcs_in;

        while (thread.has_special_apc() || (was_let_in && !thread.pending_apcs.empty()))
        {
            win_emu.callbacks.on_generic_activity("APC Dispatch");

            const auto apc = take_next_apc(win_emu, thread);

            if (!apc)
            {
                break;
            }

            restamp_io_status_block(vcpu.cpu, *apc);

            if (auto* arm64 = dynamic_cast<arm64_cpu*>(&vcpu.cpu))
            {
                enter_arm64_apc(win_emu, *arm64, thread, *apc);
                return;
            }

            const auto has_entered = enter_apc(win_emu, vcpu, thread, *apc, was_let_in);

            was_let_in = false;

            // The end of a system call goes through the callback once, however many APCs come there.
            if (thread.system_call_result)
            {
                thread.instrumentation_return_pending = has_entered && callback != 0;
            }
            else if (has_entered && callback != 0)
            {
                enter_instrumentation_callback(vcpu.x64_cpu(), callback);
            }
        }
    }

} // namespace sogen
