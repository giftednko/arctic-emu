#pragma once

#include "uefi_device.hpp"
#include "uefi_legacy_layout.hpp"

#include <functional>

namespace sogen
{
    // What a device on the old bus of a PC has around it.
    struct uefi_legacy_bus
    {
        // The machine's time in nanoseconds.
        std::function<uint64_t()> now{};

        // The device holds one of the sixteen lines to the interrupt controllers, or lets go of it.
        std::function<void(uint32_t line, bool held)> hold_line{};

        // Whether any interrupt controller lets an interrupt of the line through.
        std::function<bool(uint32_t line)> line_is_heard{};

        // Has the lines as they are now, for whoever is to look at them or to let them through: what happens on a line
        // nobody hears is put off.
        std::function<void()> settle_lines{};

        // The device resets the processor; the text says how.
        std::function<void(std::string_view how)> reset{};
    };

    // A device whose ports are a byte wide. The bus makes one access of each byte of a wider one, at the port of its
    // own.
    class uefi_legacy_device : public uefi_device
    {
      public:
        explicit uefi_legacy_device(uefi_legacy_bus bus);

        uint32_t read_port(uint16_t port, size_t size) final;
        void write_port(uint16_t port, size_t size, uint32_t value) final;

      protected:
        uefi_legacy_bus bus{};

        virtual uint8_t read_byte(uint16_t port) = 0;
        virtual void write_byte(uint16_t port, uint8_t value) = 0;

      private:
        bool answers_at(uint32_t port) const;
    };

    // How often something of a frequency has happened by a time in nanoseconds, and when it has happened so often.
    uint64_t ticks_at(uint64_t nanoseconds, uint64_t frequency);
    uint64_t time_of_tick(uint64_t tick, uint64_t frequency);
}
