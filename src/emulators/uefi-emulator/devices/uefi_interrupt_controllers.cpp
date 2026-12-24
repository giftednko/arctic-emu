#include "uefi_interrupt_controllers.hpp"

#include <numeric>

namespace sogen
{
    namespace reg = uefi::pic;

    namespace
    {
        constexpr uint8_t bit_of(const uint32_t line)
        {
            return static_cast<uint8_t>(1U << (line & 7));
        }

        constexpr size_t master = 0;
        constexpr size_t slave = 1;
        constexpr uint8_t cascade = uefi::legacy::cascade_line;

        // The vector a controller answers with when nothing waits is that of its line 7.
        constexpr uint8_t spurious_line = 7;
    }

    void uefi_interrupt_controllers::controller::hold(const uint8_t line, const bool held)
    {
        const auto bit = bit_of(line);
        const auto was_held = (this->lines & bit) != 0;

        this->lines = static_cast<uint8_t>(held ? this->lines | bit : this->lines & ~bit);

        if (held && (!was_held || (this->levels & bit) != 0))
        {
            this->requested |= bit;
        }
        // A line that is let go of before the processor has acknowledged it asks for nothing any more, whether it is an
        // edge or a level (8259A data sheet, "Edge and level triggered modes").
        else if (!held && was_held)
        {
            this->requested &= static_cast<uint8_t>(~bit);
        }
    }

    std::optional<uint8_t> uefi_interrupt_controllers::controller::waiting(const bool has_slaves) const
    {
        if (this->expects != 0)
        {
            return std::nullopt;
        }

        // From the most urgent line on: a line that is in service holds back itself and those behind it. In the special
        // mask mode one that is masked holds back none, and in the special nesting a slave's line does not hold back
        // the slave's more urgent interrupts.
        const auto held_back_by = static_cast<uint8_t>(this->in_service & ~(this->special_mask ? this->mask : 0));
        const auto nested = static_cast<uint8_t>(this->special_nesting && has_slaves ? this->cascade : 0);

        for (uint8_t i = 1; i <= 8; ++i)
        {
            const auto line = static_cast<uint8_t>((this->last + i) & reg::line_bits);
            const auto bit = bit_of(line);
            const auto busy = (held_back_by & bit) != 0;

            if ((this->requested & ~this->mask & bit) != 0 && (!busy || (nested & bit) != 0))
            {
                return line;
            }

            if (busy)
            {
                return std::nullopt;
            }
        }

        return std::nullopt;
    }

    std::optional<uint8_t> uefi_interrupt_controllers::controller::serviced() const
    {
        // An end that names no line leaves one alone that the special mask mode has masked.
        const auto candidates = this->in_service & ~(this->special_mask ? this->mask : 0);

        for (uint8_t i = 1; i <= 8; ++i)
        {
            const auto line = static_cast<uint8_t>((this->last + i) & reg::line_bits);

            if ((candidates & bit_of(line)) != 0)
            {
                return line;
            }
        }

        return std::nullopt;
    }

    void uefi_interrupt_controllers::controller::take(const uint8_t line)
    {
        const auto bit = bit_of(line);

        if ((this->levels & bit) == 0)
        {
            this->requested &= static_cast<uint8_t>(~bit);
        }

        if (!this->automatic_end)
        {
            this->in_service |= bit;
        }
        else if (this->rotates_at_end)
        {
            this->last = line;
        }
    }

    void uefi_interrupt_controllers::controller::initialize(const uint8_t value)
    {
        const controller fresh{
            .lines = this->lines,
            .requested = static_cast<uint8_t>(this->lines & this->levels),
            .levels = this->levels,
            .base = this->base,
            .cascade = this->cascade,
            .expects = 2,
            .needs_fourth_word = (value & reg::needs_fourth_word) != 0,
            .alone = (value & reg::alone) != 0,
        };

        *this = fresh;
    }

    void uefi_interrupt_controllers::controller::command(const uint8_t value)
    {
        if ((value & reg::third_word) != 0)
        {
            if ((value & reg::sets_special_mask) != 0)
            {
                this->special_mask = (value & reg::special_mask) != 0;
            }

            if ((value & reg::poll) != 0)
            {
                this->polled = true;
            }
            else if ((value & reg::selects_register) != 0)
            {
                this->reads_in_service = (value & reg::in_service_register) != 0;
            }

            return;
        }

        const auto rotates = (value & reg::rotate) != 0;
        const auto names_line = (value & reg::specific) != 0;

        if ((value & reg::end_of_interrupt) != 0)
        {
            const auto line = names_line ? std::optional{static_cast<uint8_t>(value & reg::line_bits)}
                                         : this->serviced();

            if (line)
            {
                this->in_service &= static_cast<uint8_t>(~bit_of(*line));
                this->last = rotates ? *line : this->last;
            }
        }
        else if (!names_line)
        {
            this->rotates_at_end = rotates;
        }
        else if (rotates)
        {
            this->last = value & reg::line_bits;
        }
    }

    uefi_interrupt_controllers::uefi_interrupt_controllers(uefi_legacy_bus bus, std::function<void(bool asks)> ask)
        : uefi_legacy_device(std::move(bus)),
          ask(std::move(ask))
    {
        // As a firmware leaves them that has a use for none of their lines: set up, with everything masked. The line of
        // ACPI's interrupt and those of the PCI bus are levels.
        const auto set_up = [this](const uint16_t port, const uint8_t base, const uint8_t cascaded) {
            this->write_register(port, reg::initialize | reg::needs_fourth_word);
            this->write_register(port + 1, base);
            this->write_register(port + 1, cascaded);
            this->write_register(port + 1, reg::of_8086);
            this->write_register(port + 1, 0xFF);
        };

        set_up(reg::master_port, reg::firmware_master_base, bit_of(cascade));
        set_up(reg::slave_port, reg::firmware_slave_base, cascade);

        constexpr auto lines_of_pins = std::accumulate(
            uefi::pin_routes::firmware_lines.begin(),
            uefi::pin_routes::firmware_lines.end(),
            0U,
            [](const uint32_t bits, const uint8_t line) { return bits | bit_of(line); }
        );

        this->write_register(
            reg::trigger_port + slave, static_cast<uint8_t>(bit_of(uefi::power::interrupt_line) | lines_of_pins)
        );
    }

    std::string_view uefi_interrupt_controllers::name() const
    {
        return "the old interrupt controllers";
    }

    std::vector<uefi_device::port_range> uefi_interrupt_controllers::ports() const
    {
        return {{reg::master_port, 2}, {reg::slave_port, 2}, {reg::trigger_port, 2}};
    }

    uefi::aml::code uefi_interrupt_controllers::namespace_entry() const
    {
        namespace aml = uefi::aml;

        return aml::device(
            "PIC",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0000"))),
                aml::named(
                    "_CRS",
                    aml::resources({
                        aml::ports_at(reg::master_port, 2),
                        aml::ports_at(reg::slave_port, 2),
                        aml::ports_at(reg::trigger_port, 2),
                        aml::interrupt_line(cascade),
                    })
                ),
            })
        );
    }

    template <typename Device>
    auto uefi_interrupt_controllers::parts(Device& device)
    {
        return std::tie(device.controllers, device.asked);
    }

    void uefi_interrupt_controllers::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void uefi_interrupt_controllers::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }

    void uefi_interrupt_controllers::hold_line(const uint32_t line, const bool held)
    {
        if (line >= uefi::legacy::lines || line == uefi::legacy::cascade_line)
        {
            return;
        }

        this->controllers.at(line / 8).hold(line & 7, held);
        this->settle();
    }

    void uefi_interrupt_controllers::pulse_line(const uint32_t line)
    {
        if (line < uefi::legacy::lines && line != uefi::legacy::cascade_line)
        {
            this->controllers.at(line / 8).requested |= bit_of(line);
            this->settle();
        }
    }

    bool uefi_interrupt_controllers::hears(const uint32_t line) const
    {
        const auto open = [this](const size_t index, const uint32_t input) {
            return (this->controllers.at(index).mask & bit_of(input)) == 0;
        };

        return line < 8 ? open(master, line) : line < uefi::legacy::lines && open(slave, line) && open(master, cascade);
    }

    bool uefi_interrupt_controllers::asks() const
    {
        return this->asked;
    }

    std::optional<uint8_t> uefi_interrupt_controllers::waiting(const size_t index) const
    {
        return this->controllers.at(index).waiting(index == master);
    }

    void uefi_interrupt_controllers::settle()
    {
        this->controllers[master].hold(cascade, this->waiting(slave).has_value());

        const auto asks = this->waiting(master).has_value();

        if (asks != this->asked)
        {
            this->asked = asks;
            this->ask(asks);
        }
    }

    void uefi_interrupt_controllers::take_from_slave()
    {
        // The slave's output falls with the acknowledge, so that what else waits there is an edge for the master.
        this->controllers[master].hold(cascade, false);
    }

    uint8_t uefi_interrupt_controllers::acknowledge()
    {
        auto& first = this->controllers[master];
        auto& second = this->controllers[slave];
        auto line = this->waiting(master);
        auto vector = static_cast<uint8_t>(first.base + line.value_or(spurious_line));

        if (line)
        {
            first.take(*line);

            if (*line == cascade && !first.alone && (first.cascade & bit_of(cascade)) != 0)
            {
                line = this->waiting(slave);
                vector = static_cast<uint8_t>(second.base + line.value_or(spurious_line));

                if (line)
                {
                    second.take(*line);
                }

                this->take_from_slave();
            }
        }

        // The output falls with the acknowledge too.
        if (std::exchange(this->asked, false))
        {
            this->ask(false);
        }

        this->settle();

        return vector;
    }

    uint8_t uefi_interrupt_controllers::poll(const size_t index)
    {
        auto& unit = this->controllers.at(index);
        unit.polled = false;

        const auto line = this->waiting(index);

        if (!line)
        {
            return 0;
        }

        unit.take(*line);

        if (index == slave)
        {
            this->take_from_slave();
        }

        this->settle();

        return static_cast<uint8_t>(reg::poll_found_one | *line);
    }

    uint8_t uefi_interrupt_controllers::read_byte(const uint16_t port)
    {
        this->bus.settle_lines();

        if (port >= reg::trigger_port)
        {
            return this->controllers.at(port - reg::trigger_port).levels;
        }

        const size_t index = port >= reg::slave_port ? slave : master;
        const auto& unit = this->controllers.at(index);

        if (unit.polled)
        {
            return this->poll(index);
        }

        if ((port & 1) != 0)
        {
            return unit.mask;
        }

        return unit.reads_in_service ? unit.in_service : unit.requested;
    }

    void uefi_interrupt_controllers::write_byte(const uint16_t port, const uint8_t value)
    {
        this->bus.settle_lines();
        this->write_register(port, value);
    }

    void uefi_interrupt_controllers::write_register(const uint16_t port, const uint8_t value)
    {
        if (port >= reg::trigger_port)
        {
            const size_t index = port - reg::trigger_port;
            auto& unit = this->controllers.at(index);

            unit.levels = value & reg::trigger_bits.at(index);
            unit.requested = static_cast<uint8_t>((unit.requested & ~unit.levels) | (unit.lines & unit.levels));
            this->settle();

            return;
        }

        auto& unit = this->controllers.at(port >= reg::slave_port ? slave : master);

        if ((port & 1) == 0)
        {
            if ((value & reg::initialize) != 0)
            {
                unit.initialize(value);
            }
            else
            {
                unit.command(value);
            }

            this->settle();

            return;
        }

        const auto fourth_or_none = static_cast<uint8_t>(unit.needs_fourth_word ? 4 : 0);

        switch (unit.expects)
        {
        case 2:
            unit.base = value & reg::base_bits;
            unit.expects = unit.alone ? fourth_or_none : uint8_t{3};
            break;

        case 3:
            unit.cascade = value;
            unit.expects = fourth_or_none;
            break;

        case 4:
            unit.automatic_end = (value & reg::automatic_end) != 0;
            unit.special_nesting = (value & reg::special_nesting) != 0;
            unit.expects = 0;
            break;

        default:
            unit.mask = value;
            break;
        }

        this->settle();
    }
}
