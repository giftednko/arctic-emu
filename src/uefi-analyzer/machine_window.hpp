#pragma once

#include <uefi_emulator.hpp>

#include <memory>
#include <string>

namespace sogen
{
    // A window of the host for the machine of the firmware: it shows what the machine's display shows, and what is
    // done in it with the keyboard and the mouse is done at the machine's. The machine's mouse says how far it was
    // moved, not where it is, so a click in the window takes the host's mouse for the machine, and the right Ctrl key
    // gives it back; that key is the one the machine's keyboard does not get, and held with Delete it is
    // Ctrl+Alt+Delete for the machine.
    class machine_window
    {
      public:
        // Throws where the host has no windows, or this build none.
        explicit machine_window(std::string title);
        ~machine_window();

        machine_window(const machine_window&) = delete;
        machine_window& operator=(const machine_window&) = delete;

        // From uefi_callbacks::on_poll: what was done in the window since the last time goes to the machine, and,
        // some thirty times a second, the machine's display to the window. Closing the window ends the run.
        void update(uefi_emulator& machine);

      private:
        struct state;

        std::unique_ptr<state> state_;
    };
}
