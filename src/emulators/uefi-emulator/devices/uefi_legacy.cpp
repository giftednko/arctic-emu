#include "../uefi_internal.hpp"
#include "uefi_interval_timer.hpp"
#include "uefi_motherboard.hpp"

// The old bus of the machine: the devices on it, each in a file of its own, and the way of their interrupts to the
// processor. A line of the old bus leads to the pair of old controllers and to the I/O APIC at the same time. What the
// pair asks for reaches the processor through the first local interrupt of its APIC, as a firmware leaves that
// ("virtual wire"), or through line 0 of the I/O APIC.

namespace sogen
{
    namespace
    {
        // The delivery modes of an interrupt, in an entry of the local vector table and of the I/O APIC alike.
        constexpr uint32_t delivery_fixed = 0;
        constexpr uint32_t delivery_nmi = 4;
        constexpr uint32_t delivery_external = 7;
        constexpr uint32_t masked = 0x10000;

        constexpr uint32_t delivery_of(const uint32_t entry)
        {
            return (entry >> 8) & 7;
        }

        // The line of the old bus that a line of the I/O APIC is, if it is one.
        std::optional<uint32_t> legacy_line_of(const uint32_t line)
        {
            namespace legacy = uefi::legacy;

            if (line == legacy::timer_line_of_io_apic)
            {
                return legacy::timer_line;
            }

            return line != legacy::controllers_line_of_io_apic && line < legacy::lines ? std::optional{line}
                                                                                       : std::nullopt;
        }

        uint32_t io_apic_line_of(const uint32_t legacy_line)
        {
            return legacy_line == uefi::legacy::timer_line ? uefi::legacy::timer_line_of_io_apic : legacy_line;
        }
    }

    uefi_legacy_bus uefi_emulator::impl::connect_to_legacy_bus()
    {
        return uefi_legacy_bus{
            .now = [this] { return this->machine_time(); },
            .hold_line = [this](const uint32_t line, const bool held) { this->hold_legacy_line(line, held); },
            .line_is_heard = [this](const uint32_t line) { return this->legacy_line_is_heard(line); },
            .settle_lines = [this] { this->settle_unheard_lines(); },
            .reset =
                [this](const std::string_view how) {
                    this->reset_machine(
                        "The program reset the machine at "
                        + this->describe_address(this->emu.read_instruction_pointer()) + ": " + std::string{how}
                    );
                },
        };
    }

    void uefi_emulator::impl::add_legacy_devices()
    {
        const auto bus = this->connect_to_legacy_bus();

        auto controllers = std::make_unique<uefi_interrupt_controllers>(bus, [this](const bool asks) {
            this->on_legacy_request(asks);
        });

        this->legacy_controllers = controllers.get();
        this->add_device(std::move(controllers));

        auto timer = std::make_unique<uefi_interval_timer>(bus);
        this->interval_timer = timer.get();
        this->add_device(std::move(timer));

        auto clock_device = std::make_unique<uefi_clock>(bus, this->started, this->ram_top);
        this->real_time_clock = clock_device.get();
        this->add_device(std::move(clock_device));

        auto port = std::make_unique<uefi_serial_port>(bus, this->settings.serial);
        this->serial_port = port.get();
        this->add_device(std::move(port));
        this->add_device(std::make_unique<uefi_motherboard>(bus));
    }

    void uefi_emulator::impl::hold_legacy_line(const uint32_t line, const bool held)
    {
        const auto replaced = (line == uefi::legacy::timer_line || line == uefi::legacy::clock_line)
            && this->event_timer_replaces_legacy();

        this->set_interrupt_level(io_apic_line_of(line), held && !replaced);

        // The clock tells of a change of its line, so that this is its rise: one event, whatever becomes of the line
        // behind it (ACPI 6.5, 4.8.3.1.1).
        if (line == uefi::legacy::clock_line && held)
        {
            this->power.status |= uefi::power::clock_event;
            this->settle_power_events(this->machine_time());
        }
    }

    bool uefi_emulator::impl::event_timer_replaces_legacy() const
    {
        constexpr auto both = uefi::hpet::enabled | uefi::hpet::legacy_routes;
        return (this->event_timer_block.configuration & both) == both;
    }

    void uefi_emulator::impl::route_timer_lines()
    {
        const auto replaced = this->event_timer_replaces_legacy();
        this->set_interrupt_level(uefi::legacy::timer_line_of_io_apic, !replaced && this->interval_timer->holds_line());
        this->set_interrupt_level(uefi::legacy::clock_line, !replaced && this->real_time_clock->holds_line());
    }

    bool uefi_emulator::impl::legacy_line_is_heard(const uint32_t line) const
    {
        const auto entry = this->io_apic.redirection.at(io_apic_line_of(line));
        return (entry & masked) == 0 || this->legacy_controllers->hears(line);
    }

    void uefi_emulator::impl::settle_unheard_lines()
    {
        this->interval_timer->service(this->machine_time());
    }

    void uefi_emulator::impl::hold_line_of_legacy_controllers(const uint32_t line, const bool held)
    {
        if (const auto legacy_line = legacy_line_of(line))
        {
            this->legacy_controllers->hold_line(*legacy_line, held || this->is_held_by_pin(*legacy_line));
        }
    }

    void uefi_emulator::impl::pulse_line_of_legacy_controllers(const uint32_t line)
    {
        if (const auto legacy_line = legacy_line_of(line))
        {
            this->legacy_controllers->pulse_line(*legacy_line);
        }
    }

    void uefi_emulator::impl::on_legacy_request(const bool asks)
    {
        this->set_interrupt_level(uefi::legacy::controllers_line_of_io_apic, asks);

        const auto entry = this->apic.lvt_lint0;

        if (asks && (entry & masked) == 0)
        {
            if (delivery_of(entry) == delivery_fixed)
            {
                (void)this->request_interrupt(entry & 0xFF);
            }
            else if (delivery_of(entry) == delivery_nmi)
            {
                this->raise_non_maskable_interrupt();
            }
        }

        this->update_interrupt_line();
    }

    bool uefi_emulator::impl::external_interrupt_waits() const
    {
        const auto entry = this->apic.lvt_lint0;
        const auto through_apic = (entry & masked) == 0 && delivery_of(entry) == delivery_external;

        return this->apic.external_requested || (through_apic && this->legacy_controllers->asks());
    }
}
