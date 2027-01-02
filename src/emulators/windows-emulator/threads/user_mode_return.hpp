#pragma once

#include "../process/process_context.hpp"

namespace sogen
{
    class windows_emulator;
    struct vcpu_context;

    // How the kernel lets a thread go on in its program: behind a system call (KiSystemServiceExit), in a callback of
    // the program's (KiCallUserMode), or where a new thread begins (PspInitializeThunkContext).
    namespace user_mode_return
    {
        // The call has done its work. A thread that gives its processor up is only at the end of its call when it goes
        // on: until then its context has the service number in RAX.
        void finish_system_call(vcpu_context& vcpu, uint64_t return_address, uint32_t service_number);

        // Behind a system call the program's instrumentation callback comes first.
        void instrument_return(windows_emulator& win_emu, vcpu_context& vcpu);

        // The end of the call of a thread that has given its processor up in it.
        void leave_system_call(windows_emulator& win_emu, vcpu_context& vcpu, emulator_thread& thread);

        // The thread makes the call again that it waited in, so the call does not end here.
        void repeat_system_call(emulator_thread& thread);

        // A special user APC comes where the thread returns to user mode: the scheduler delivers it.
        void take_special_apcs(windows_emulator& win_emu, vcpu_context& vcpu);

        void enter_callback(windows_emulator& win_emu, vcpu_context& vcpu);
        void enter_new_thread(windows_emulator& win_emu, vcpu_context& vcpu, const emulator_thread& thread);
    }

} // namespace sogen
