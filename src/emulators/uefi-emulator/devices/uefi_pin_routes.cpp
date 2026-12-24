#include "../uefi_internal.hpp"
#include "uefi_interrupt_controllers.hpp"

#include <algorithm>

// The ways of the PCI functions' interrupt pins to the processor. The board wires each to one of the eight pins of the
// chipset, which is a line of the I/O APIC, and which a register of the bridge to the old devices leads to a line of
// the old interrupt controllers as well. A system uses the one way or the other, and the namespace has both for it: the
// method _PIC is told which controllers it uses, and the bus's routing (_PRT) answers with lines of the I/O APIC, or
// with devices that move the registers of the bridge (ACPI 6.5, 5.8.1, 6.2.13 and 6.2.8).

namespace sogen
{
    namespace reg = uefi::pin_routes;
    namespace aml = uefi::aml;

    namespace
    {
        constexpr std::string_view interrupt_model{"\\PICM"};
        constexpr std::string_view bridge_name{"LPCB"};

        constexpr uint32_t bit_of(const uint32_t line)
        {
            return uint32_t{1} << line;
        }

        std::string name_with_letter(const std::string_view text, const size_t pin)
        {
            return std::string{text} + static_cast<char>('A' + pin);
        }

        std::string name_of_register(const size_t pin)
        {
            return name_with_letter("PRQ", pin);
        }

        std::string name_of_link(const size_t pin)
        {
            return name_with_letter("LNK", pin);
        }

        // The device that stands for a pin, PNP0C0F: what it is connected to, where it can be connected to, and the
        // methods that connect it and cut it off.
        aml::code describe_link(const size_t pin)
        {
            namespace opcode = aml::opcode;

            constexpr uint64_t present = 0x9;
            constexpr uint64_t present_and_enabled = 0xB;

            // The lines of a descriptor are its second and third byte.
            constexpr uint64_t lines_of_descriptor = 1;

            const auto route = aml::name(name_of_register(pin));
            const auto connection = aml::name("CONN");
            const auto lines = aml::name("LINS");
            const auto wanted = aml::name("WANT");
            const aml::code argument{opcode::first_argument};
            const aml::code number{opcode::first_local};

            const auto leads_nowhere = aml::operation(
                opcode::bits_of_both, {route, aml::integer(reg::leads_nowhere), {opcode::kept_nowhere}}
            );

            const auto line = aml::operation(
                opcode::bits_of_both, {route, aml::integer(reg::line), {opcode::kept_nowhere}}
            );

            return aml::device(
                name_of_link(pin),
                aml::join({
                    aml::named("_HID", aml::integer(aml::eisa_id("PNP0C0F"))),
                    aml::named("_UID", aml::integer(pin + 1)),
                    aml::named("_PRS", aml::resources({aml::shared_lines(reg::free_lines)})),
                    aml::named("CONN", aml::resources({aml::shared_lines(0)})),
                    aml::operation(opcode::create_word_field, {connection, aml::integer(lines_of_descriptor), lines}),
                    aml::method(
                        "_STA",
                        0,
                        false,
                        aml::join({
                            aml::when(leads_nowhere, aml::returned(aml::integer(present))),
                            aml::returned(aml::integer(present_and_enabled)),
                        })
                    ),
                    aml::method(
                        "_DIS", 0, false, aml::operation(opcode::store, {aml::integer(reg::leads_nowhere), route})
                    ),
                    aml::method(
                        "_CRS",
                        0,
                        true,
                        aml::join({
                            aml::operation(opcode::store, {aml::integer(0), lines}),
                            aml::when(leads_nowhere, aml::returned(connection)),
                            aml::operation(opcode::shift_left, {aml::integer(1), line, lines}),
                            aml::returned(connection),
                        })
                    ),
                    aml::method(
                        "_SRS",
                        1,
                        true,
                        aml::join({
                            aml::operation(
                                opcode::create_word_field, {argument, aml::integer(lines_of_descriptor), wanted}
                            ),
                            aml::operation(opcode::find_lowest_bit, {wanted, number}),
                            aml::operation(opcode::decrement, {number}),
                            aml::operation(opcode::store, {number, route}),
                        })
                    ),
                })
            );
        }

        // The registers of the bridge as a field of bytes, with a gap of four of them in the middle.
        aml::code describe_routes()
        {
            constexpr uint8_t configuration_space = 0x02;
            constexpr uint8_t by_bytes = 0x01;
            constexpr uint8_t gap = 0x00;
            constexpr uint8_t bits = 8;

            const auto region = aml::name("PRTS");
            aml::code fields{};
            auto next = reg::registers.front();

            for (size_t pin = 0; pin < reg::registers.size(); ++pin)
            {
                const auto place = reg::registers[pin];

                if (place != next)
                {
                    fields = aml::join({fields, {gap, static_cast<uint8_t>((place - next) * bits)}});
                }

                fields = aml::join({fields, aml::name(name_of_register(pin)), {bits}});
                next = place + 1;
            }

            return aml::join({
                {0x5B, 0x80},
                region,
                {configuration_space},
                aml::integer(reg::registers.front()),
                aml::integer(next - reg::registers.front()),
                aml::block({0x5B, 0x81}, aml::join({region, {by_bytes}, fields})),
            });
        }
    }

    uint32_t uefi_emulator::impl::line_of_pin(const pci_function& function) const
    {
        const auto device = std::ranges::find_if(this->pci_devices, [&](const pci_device& entry) {
            return entry.identity.device == function.device && entry.identity.function == function.function;
        });

        return device != this->pci_devices.end() ? device->identity.interrupt_line : uefi::pci::storage_interrupt_line;
    }

    void uefi_emulator::impl::build_pin_routes()
    {
        auto& bridge = *this->find_pci_function(uefi::pci::chipset_device, 0);

        const auto firmware_line = [](const size_t pin) {
            return reg::firmware_lines[pin % reg::firmware_lines.size()];
        };

        for (size_t pin = 0; pin < reg::registers.size(); ++pin)
        {
            bridge.space[reg::registers[pin]] = firmware_line(pin);
            bridge.writable[reg::registers[pin]] = reg::writable;
        }

        // The line a function's configuration space names is one of the old controllers (PCI Local Bus
        // Specification 3.0, 6.2.4).
        for (auto& function : this->pci_functions)
        {
            if (function.space[uefi::pci::interrupt_pin] != 0)
            {
                function.space[uefi::pci::interrupt_line] = firmware_line(
                    this->line_of_pin(function) - reg::first_line_of_io_apic
                );
            }
        }
    }

    bool uefi_emulator::impl::is_held_by_pin(const uint32_t legacy_line)
    {
        if ((reg::possible_lines & bit_of(legacy_line)) == 0)
        {
            return false;
        }

        const auto& bridge = *this->find_pci_function(uefi::pci::chipset_device, 0);

        for (size_t pin = 0; pin < reg::registers.size(); ++pin)
        {
            const uint32_t route = bridge.space[reg::registers[pin]];

            if (this->held_lines.test(reg::first_line_of_io_apic + pin) && (route & reg::leads_nowhere) == 0
                && (route & reg::line) == legacy_line)
            {
                return true;
            }
        }

        return false;
    }

    void uefi_emulator::impl::lead_pins_to_legacy_controllers()
    {
        const auto held_by_device = this->held_lines | this->event_timer_levels();

        for (uint32_t line = 0; line < uefi::legacy::lines; ++line)
        {
            if ((reg::possible_lines & bit_of(line)) != 0)
            {
                this->legacy_controllers->hold_line(line, held_by_device.test(line) || this->is_held_by_pin(line));
            }
        }
    }

    uefi_emulator::impl::pin_description uefi_emulator::impl::describe_pins() const
    {
        const auto model = aml::name(interrupt_model);

        const auto way_of = [](const pci_function& function, const aml::code& source, const uint64_t index) {
            constexpr uint64_t any_function = 0xFFFF;

            return aml::package({
                aml::integer((uint64_t{function.device} << 16) | any_function),
                aml::integer(function.space[uefi::pci::interrupt_pin] - uint64_t{1}),
                source,
                aml::integer(index),
            });
        };

        std::vector<aml::code> to_io_apic{};
        std::vector<aml::code> to_links{};

        for (const auto& function : this->pci_functions)
        {
            if (function.space[uefi::pci::interrupt_pin] != 0)
            {
                const auto line = this->line_of_pin(function);

                const auto link = "\\_SB.PCI0." + std::string{bridge_name} + "."
                    + name_of_link(line - reg::first_line_of_io_apic);

                to_io_apic.push_back(way_of(function, aml::integer(0), line));
                to_links.push_back(way_of(function, aml::name(link), 0));
            }
        }

        const auto routing = aml::method(
            "_PRT",
            0,
            false,
            aml::join({
                aml::when(model, aml::returned(aml::package(to_io_apic))),
                aml::returned(aml::package(to_links)),
            })
        );

        auto bridge = aml::join(
            {aml::named("_ADR", aml::integer(uint64_t{uefi::pci::chipset_device} << 16)), describe_routes()}
        );

        for (size_t pin = 0; pin < reg::registers.size(); ++pin)
        {
            bridge = aml::join({bridge, describe_link(pin)});
        }

        // A system that does not call _PIC uses the old controllers.
        const auto told = aml::method(
            "\\_PIC", 1, false, aml::operation(aml::opcode::store, {{aml::opcode::first_argument}, model})
        );

        return {
            .at_the_root = aml::join({aml::named(interrupt_model, aml::integer(0)), told}),
            .on_the_bus = aml::join({routing, aml::device(bridge_name, bridge)}),
        };
    }
}
