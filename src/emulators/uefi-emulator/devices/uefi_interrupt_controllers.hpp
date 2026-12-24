#pragma once

#include "../state/uefi_archive.hpp"
#include "uefi_legacy_device.hpp"

#include <array>

namespace sogen
{
    // The pair of 8259A interrupt controllers of a PC. The first has the lines 0 to 7 and on its line 2 the output of
    // the second, which has the lines 8 to 15; the output of the first is the machine's old interrupt line.
    class uefi_interrupt_controllers final : public uefi_legacy_device
    {
      public:
        // `ask` is told of each change of the output: an interrupt waits, or none does.
        uefi_interrupt_controllers(uefi_legacy_bus bus, std::function<void(bool asks)> ask);

        std::string_view name() const override;
        std::vector<port_range> ports() const override;
        uefi::aml::code namespace_entry() const override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

        void hold_line(uint32_t line, bool held);

        // An edge too short for the line to be seen held: it is latched all the same.
        void pulse_line(uint32_t line);
        bool hears(uint32_t line) const;
        bool asks() const;

        // The processor's acknowledge: the vector of the most urgent interrupt, which is in service from now on. When
        // the one that asked is gone by now, it is the vector of line 7 and nothing is in service.
        uint8_t acknowledge();

      protected:
        uint8_t read_byte(uint16_t port) override;
        void write_byte(uint16_t port, uint8_t value) override;

      private:
        struct controller
        {
            uint8_t lines{};
            uint8_t requested{};
            uint8_t in_service{};
            uint8_t mask{};
            uint8_t levels{};
            uint8_t base{};

            // The least urgent line; the one behind it is the most urgent.
            uint8_t last{7};
            uint8_t cascade{};

            // The initialization command word that is awaited, or 0.
            uint8_t expects{};
            bool needs_fourth_word{};
            bool alone{};
            bool automatic_end{};
            bool rotates_at_end{};
            bool special_mask{};
            bool special_nesting{};
            bool reads_in_service{};
            bool polled{};

            void hold(uint8_t line, bool held);
            std::optional<uint8_t> waiting(bool has_slaves) const;
            std::optional<uint8_t> serviced() const;

            // What waits is in service now. The line is gone from the requests unless it is a level.
            void take(uint8_t line);
            void command(uint8_t value);
            void initialize(uint8_t value);

            friend auto fields_of(uefi::archive::is<controller> auto& value)
            {
                auto& [lines, requested, in_service, mask, levels, base, last, cascade, expects, needs_fourth_word, alone, automatic_end, rotates_at_end, special_mask, special_nesting, reads_in_service, polled] =
                    value;

                return std::tie(
                    lines,
                    requested,
                    in_service,
                    mask,
                    levels,
                    base,
                    last,
                    cascade,
                    expects,
                    needs_fourth_word,
                    alone,
                    automatic_end,
                    rotates_at_end,
                    special_mask,
                    special_nesting,
                    reads_in_service,
                    polled
                );
            }
        };

        std::array<controller, 2> controllers{};
        bool asked{};

        std::function<void(bool asks)> ask{};

        void write_register(uint16_t port, uint8_t value);
        std::optional<uint8_t> waiting(size_t index) const;
        uint8_t poll(size_t index);
        void take_from_slave();
        void settle();

        template <typename Device>
        static auto parts(Device& device);
    };
}
