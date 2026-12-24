#pragma once

#include "../state/uefi_archive.hpp"
#include "uefi_legacy_device.hpp"

#include <array>

namespace sogen
{
    // The interval timer of a PC, an 8254 with three counters: counter 0 ticks on line 0, counter 1 asks for the
    // refresh of the memory, and counter 2 makes the tone of the speaker, with its gate and its output in a register
    // beside the keyboard controller.
    class uefi_interval_timer final : public uefi_legacy_device
    {
      public:
        explicit uefi_interval_timer(uefi_legacy_bus bus);

        std::string_view name() const override;
        std::vector<port_range> ports() const override;
        std::optional<uint64_t> next_event() const override;
        void service(uint64_t now) override;
        uefi::aml::code namespace_entry() const override;

        // The output of counter 0.
        bool holds_line() const;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      protected:
        uint8_t read_byte(uint16_t port) override;
        void write_byte(uint16_t port, uint8_t value) override;

      private:
        // A counter as it was at one of its clock pulses. What it does from there on follows from this alone.
        struct counter
        {
            uint64_t clock{};

            // The control word it was programmed with, without the number of the counter.
            uint8_t control{};
            bool gate{true};
            bool output{};

            // The count that was written, the one that is counted down from - 1 to 65536, or to 10000 in decimal, and 0
            // for none - and the counting element.
            uint32_t count{};
            uint32_t loaded{};
            uint32_t element{};

            // The count goes into the counting element with the next clock pulse.
            bool loads{};
            bool counts{};

            // The end of the count changes the output; and in the modes 4 and 5 it has changed it, for one clock pulse.
            bool armed{};
            bool strobes{};

            // The counting element does not have the count that was written yet.
            bool null_count{true};

            uint8_t low_written{};
            bool writes_high{};
            bool reads_high{};
            std::optional<uint16_t> kept_count{};
            std::optional<uint8_t> kept_status{};

            void program(uint8_t word);
            void write(uint8_t value);
            uint8_t read();
            void keep_count();
            void keep_status();
            void set_gate(bool open);

            // Goes on to a later clock pulse, and says how often the output rose on the way.
            uint64_t advance(uint64_t to);

            // The clock pulse at which the output changes next, or the count is loaded.
            std::optional<uint64_t> next_change() const;

            friend auto fields_of(uefi::archive::is<counter> auto& value)
            {
                auto& [clock, control, gate, output, count, loaded, element, loads, counts, armed, strobes, null_count, low_written, writes_high, reads_high, kept_count, kept_status] =
                    value;

                return std::tie(
                    clock,
                    control,
                    gate,
                    output,
                    count,
                    loaded,
                    element,
                    loads,
                    counts,
                    armed,
                    strobes,
                    null_count,
                    low_written,
                    writes_high,
                    reads_high,
                    kept_count,
                    kept_status
                );
            }

          private:
            uint8_t mode() const;
            uint8_t access() const;
            bool is_decimal() const;
            uint32_t modulus() const;
            bool is_periodic() const;
            bool runs() const;
            uint32_t clocks_to_change() const;
            void load();
            void take_count(uint16_t written);
            uint16_t shown_count() const;
        };

        std::array<counter, 3> counters{};
        uint8_t control{};
        bool refresh_toggle{};

        // Brings a counter up to a time, and what hangs on its output with it.
        counter& bring_up(size_t index, uint64_t now);
        void drive_line(uint64_t rises);
        void command(uint8_t value);

        template <typename Device>
        static auto parts(Device& device);
    };
}
