#pragma once

#include "../state/uefi_archive.hpp"
#include "uefi_legacy_device.hpp"
#include "uefi_serial_line.hpp"

#include <deque>

namespace sogen
{
    // The first serial port of a PC, a 16550A at its ports from 0x3F8 on and on line 4. A character takes the time on
    // the line that the divisor and the format give it. What it sends leaves the machine through the line's other end
    // on the host, where there is one, and what comes from there waits for as long as the receiver has no room.
    class uefi_serial_port final : public uefi_legacy_device
    {
      public:
        uefi_serial_port(uefi_legacy_bus bus, std::shared_ptr<uefi_serial_line> line);

        std::string_view name() const override;
        std::vector<port_range> ports() const override;
        std::optional<uint64_t> next_event() const override;
        void service(uint64_t now) override;
        uefi::aml::code namespace_entry() const override;
        std::vector<uefi::acpi::table> description_tables() const override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

        // A program that waits can still be woken by what the host sends: the port interrupts for it.
        bool can_wake() const;

        // The time a character takes on the line, in nanoseconds.
        uint64_t character_time() const;

      protected:
        uint8_t read_byte(uint16_t port) override;
        void write_byte(uint16_t port, uint8_t value) override;

      private:
        struct character
        {
            uint8_t byte{};
            uint8_t errors{};

            friend auto fields_of(uefi::archive::is<character> auto& value)
            {
                auto& [byte, errors] = value;
                return std::tie(byte, errors);
            }
        };

        // The registers, and the times of what goes on by itself.
        struct state
        {
            uint8_t interrupt_enable{};
            uint8_t line_control{};
            uint8_t modem_control{};
            uint8_t scratch{};
            uint16_t divisor{};
            bool fifos{};
            uint8_t trigger_level{1};
            bool overrun{};

            // The transmitter has become empty, and the interrupt for that was not taken notice of.
            bool transmitter_emptied{};

            // Characters have waited in the receiver for so long that the interrupt comes below the trigger level.
            bool timed_out{};
            uint8_t modem_lines{};
            uint8_t modem_changes{};

            // The character on its way out, and when it is out.
            std::optional<uint8_t> shifted{};
            uint64_t shifted_until{};

            // When the next character from the host can have arrived.
            uint64_t arrives_at{};

            // The transmitter holds the line, in loopback, and when it has done so for the length of a character.
            bool breaks{};
            std::optional<uint64_t> breaks_at{};

            // When the receiver was last given a character, or one was read from it.
            uint64_t receiver_used_at{};
            uint64_t looked_after{};

            friend auto fields_of(uefi::archive::is<state> auto& value)
            {
                auto& [interrupt_enable, line_control, modem_control, scratch, divisor, fifos, trigger_level, overrun, transmitter_emptied, timed_out, modem_lines, modem_changes, shifted, shifted_until, arrives_at, breaks, breaks_at, receiver_used_at, looked_after] =
                    value;

                return std::tie(
                    interrupt_enable,
                    line_control,
                    modem_control,
                    scratch,
                    divisor,
                    fifos,
                    trigger_level,
                    overrun,
                    transmitter_emptied,
                    timed_out,
                    modem_lines,
                    modem_changes,
                    shifted,
                    shifted_until,
                    arrives_at,
                    breaks,
                    breaks_at,
                    receiver_used_at,
                    looked_after
                );
            }
        };

        std::shared_ptr<uefi_serial_line> line{};
        state unit{};
        std::deque<character> receiver{};
        std::deque<uint8_t> transmitter{};
        std::deque<uint8_t> from_host{};
        std::vector<uint8_t> to_host{};

        bool loops() const;
        size_t capacity() const;
        bool takes_from_host() const;
        std::optional<uint64_t> receiver_times_out_at() const;
        std::optional<uint64_t> next_change() const;
        void bring_up(uint64_t now);
        void change(uint64_t time);
        void listen(uint64_t now);
        void send_next(uint64_t time);
        void receive(character received, uint64_t time);
        void look_at_modem();
        uint8_t line_status() const;
        uint8_t pending_interrupt() const;
        void settle_line();

        uint8_t read_register(uint16_t offset);
        void write_register(uint16_t offset, uint8_t value);
        void control_fifos(uint8_t value);
        void look_for_break();

        template <typename Device>
        static auto parts(Device& device);
    };
}
