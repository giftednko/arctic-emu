#pragma once

namespace sogen
{

    class windows_emulator;
    class emulator_thread;
    struct vcpu_context;

    // Sends the thread to its user APCs, as the kernel does where the thread returns to user mode: to every special one
    // and, if it lets APCs in, to the first of the others when no special one has come.
    void deliver_user_apcs(windows_emulator& win_emu, vcpu_context& vcpu, emulator_thread& thread, bool lets_apcs_in);

} // namespace sogen
