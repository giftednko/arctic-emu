#include "uefi_internal.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cinttypes>
#include <cstring>
#include <thread>
#include <utility>

// The interrupt hardware of the machine: the local APIC of its processor with the APIC's timer, an I/O APIC, and a
// high precision event timer, each at the address a PC has it at; and at ports the power management registers of
// ACPI with their timer. Their time is the machine's, which passes with
// the instructions the processor runs. Interrupts and exceptions go to the handlers the program has put into its
// interrupt descriptor table, as the processor takes them there in long mode.

namespace sogen
{
    namespace
    {
        using uefi::hex;

        constexpr uint32_t lvt_masked = 0x10000;
        constexpr uint32_t lvt_periodic = 0x20000;
        constexpr uint32_t lvt_deadline = 0x40000;

        constexpr uint64_t redirection_masked = 0x10000;
        constexpr uint64_t redirection_logical = 0x800;
        // An entry for a level, and the mark that its vector was sent and not yet ended.
        constexpr uint64_t redirection_level = 0x8000;
        constexpr uint64_t redirection_sent = 0x4000;
        constexpr uint64_t redirection_read_only = 0x5000;

        // The delivery mode of an interrupt command and of a redirection entry that asks for a non-maskable interrupt.
        constexpr uint32_t delivery_nmi = 4;

        constexpr uint64_t hpet_enabled = 1;
        constexpr uint64_t hpet_legacy_routes = 2;
        constexpr uint64_t hpet_timer_level = 0x2;
        constexpr uint64_t hpet_timer_interrupts = 0x4;
        constexpr uint64_t hpet_timer_periodic = 0x8;
        constexpr uint64_t hpet_timer_set_value = 0x40;
        constexpr uint64_t hpet_timer_of_32_bits = 0x100;

        // The exceptions that push an error code.
        bool has_error_code(const int vector)
        {
            constexpr std::array<int, 10> vectors{8, 10, 11, 12, 13, 14, 17, 21, 29, 30};
            return std::ranges::find(vectors, vector) != vectors.end();
        }

        int highest_of(const std::bitset<256>& vectors)
        {
            for (int vector = 255; vector >= 0; --vector)
            {
                if (vectors.test(static_cast<size_t>(vector)))
                {
                    return vector;
                }
            }
            return -1;
        }

        // What the power management timer has counted at a time of the machine, and when it has counted so much.
        constexpr uint64_t nanoseconds_per_second = 1'000'000'000;

        uint64_t power_ticks(const uint64_t now)
        {
            constexpr auto frequency = uefi::power::timer_frequency;
            return now / nanoseconds_per_second * frequency + now % nanoseconds_per_second * frequency / nanoseconds_per_second;
        }

        uint64_t time_of_power_ticks(const uint64_t ticks)
        {
            constexpr auto frequency = uefi::power::timer_frequency;
            return ticks / frequency * nanoseconds_per_second + ticks % frequency * nanoseconds_per_second / frequency + 1;
        }

        uint32_t word_of(const std::bitset<256>& vectors, const uint64_t index)
        {
            uint32_t word{};
            for (uint32_t bit = 0; bit < 32; ++bit)
            {
                word |= static_cast<uint32_t>(vectors.test(static_cast<size_t>(index * 32 + bit))) << bit;
            }
            return word;
        }
    }

    uint64_t uefi_emulator::impl::machine_time() const
    {
        constexpr uint64_t nanoseconds_per_clock_unit = 100;
        const auto counts = this->unfinished && this->unfinished->counts_time && !this->exited_boot_services;
        return this->clock * nanoseconds_per_clock_unit + this->run_time + this->idled + this->read_time +
               (counts ? this->run_of_stretch() : 0);
    }

    // --[ The local APIC ]--------------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::local_apic::timer_period() const
    {
        // The divide configuration: bits 0, 1 and 3 give the power of two, and 7 means one.
        const auto encoded = ((this->divide & 8) >> 1) | (this->divide & 3);
        return encoded == 7 ? 1 : uint64_t{2} << encoded;
    }

    uint32_t uefi_emulator::impl::local_apic::current_count(const uint64_t now) const
    {
        if (!this->timer_armed || this->initial_count == 0)
        {
            return 0;
        }

        const auto elapsed = (now - this->timer_started) / this->timer_period();
        if ((this->lvt_timer & lvt_periodic) != 0)
        {
            return this->initial_count - static_cast<uint32_t>(elapsed % this->initial_count);
        }
        return elapsed >= this->initial_count ? 0 : this->initial_count - static_cast<uint32_t>(elapsed);
    }

    uint32_t uefi_emulator::impl::read_local_apic(const uint64_t offset)
    {
        namespace reg = uefi::apic;
        auto& unit = this->apic;
        if (offset >= reg::in_service && offset < reg::in_service + 0x80)
        {
            return word_of(unit.in_service, (offset - reg::in_service) / 0x10);
        }
        if (offset >= reg::requested && offset < reg::requested + 0x80)
        {
            return word_of(unit.requested, (offset - reg::requested) / 0x10);
        }

        switch (offset)
        {
        case reg::id:
            return unit.id << 24;
        case reg::version:
            return reg::version_value;
        case reg::task_priority:
            return static_cast<uint32_t>(this->emu.reg<uint64_t>(x86_register::cr8) << 4) | (unit.task_priority_low & 0xF);
        case reg::processor_priority: {
            const auto task = static_cast<int>(this->emu.reg<uint64_t>(x86_register::cr8));
            const auto serviced = highest_of(unit.in_service) >> 4;
            return static_cast<uint32_t>(std::max(task, serviced)) << 4;
        }
        case reg::logical_destination:
            return unit.logical_destination;
        case reg::destination_format:
            return unit.destination_format;
        case reg::spurious:
            return unit.spurious;
        case reg::error_status:
            return 0;
        case reg::command_low:
            return unit.command_low;
        case reg::command_high:
            return unit.command_high;
        case reg::lvt_timer:
            return unit.lvt_timer;
        case reg::lvt_thermal:
            return unit.lvt_thermal;
        case reg::lvt_performance:
            return unit.lvt_performance;
        case reg::lvt_lint0:
            return unit.lvt_lint0;
        case reg::lvt_lint1:
            return unit.lvt_lint1;
        case reg::lvt_error:
            return unit.lvt_error;
        case reg::lvt_machine_check:
            return unit.lvt_machine_check;
        case reg::initial_count:
            return unit.initial_count;
        case reg::current_count:
            return unit.current_count(this->time_at_a_reading());
        case reg::divide:
            return unit.divide;
        default:
            return 0;
        }
    }

    void uefi_emulator::impl::write_local_apic(const uint64_t offset, const uint32_t value)
    {
        namespace reg = uefi::apic;
        auto& unit = this->apic;
        switch (offset)
        {
        case reg::task_priority:
            unit.task_priority_low = value & 0xF;
            this->emu.reg<uint64_t>(x86_register::cr8, (value >> 4) & 0xF);
            break;
        case reg::end_of_interrupt:
            if (const auto serviced = highest_of(unit.in_service); serviced >= 0)
            {
                unit.in_service.reset(static_cast<size_t>(serviced));
                // The I/O APIC hears of the end, and sends the vector of a level again that is still held.
                for (auto& entry : this->io_apic.redirection)
                {
                    if ((entry & redirection_level) != 0 && (entry & 0xFF) == static_cast<uint64_t>(serviced))
                    {
                        entry &= ~redirection_sent;
                    }
                }
                this->deliver_levels();
            }
            break;
        case reg::logical_destination:
            unit.logical_destination = value & 0xFF000000;
            break;
        case reg::destination_format:
            unit.destination_format = value | 0x0FFFFFFF;
            break;
        case reg::spurious:
            unit.spurious = value & 0x1FF;
            break;
        case reg::command_high:
            unit.command_high = value;
            break;
        case reg::command_low: {
            unit.command_low = value & ~uint32_t{0x1000};
            // A fixed interrupt that reaches this processor - by its number, by the broadcast, or by a shorthand that
            // includes the sender - is requested here. There is no other processor for anything else to go to.
            constexpr uint32_t logical_destination = 1U << 11;
            const auto mode = (value >> 8) & 7;
            const auto shorthand = (value >> 18) & 3;
            const auto to_self = shorthand == 1 || shorthand == 2 ||
                                 (shorthand == 0 && this->reaches_processor(unit.command_high >> 24, (value & logical_destination) != 0));
            if (mode <= 1 && to_self)
            {
                unit.requested.set(value & 0xFF);
            }
            // A non-maskable interrupt has no vector and no shorthand that includes the sender.
            else if (mode == delivery_nmi && shorthand == 0 && to_self)
            {
                this->emu.raise_non_maskable_interrupt();
            }
            break;
        }
        case reg::lvt_timer:
            unit.lvt_timer = value;
            break;
        case reg::lvt_thermal:
            unit.lvt_thermal = value;
            break;
        case reg::lvt_performance:
            unit.lvt_performance = value;
            break;
        case reg::lvt_lint0:
            unit.lvt_lint0 = value;
            break;
        case reg::lvt_lint1:
            unit.lvt_lint1 = value;
            break;
        case reg::lvt_error:
            unit.lvt_error = value;
            break;
        case reg::lvt_machine_check:
            unit.lvt_machine_check = value;
            break;
        case reg::initial_count:
            unit.initial_count = value;
            unit.timer_started = this->machine_time();
            unit.timer_armed = value != 0;
            break;
        case reg::divide:
            unit.divide = value & 0xB;
            break;
        default:
            break;
        }
    }

    // --[ The I/O APIC ]----------------------------------------------------------------------------------------------

    uint32_t uefi_emulator::impl::read_io_apic(const uint64_t offset) const
    {
        namespace reg = uefi::io_apic;
        const auto& io = this->io_apic;
        if (offset == reg::select)
        {
            return io.selected;
        }
        if (offset != reg::window)
        {
            return 0;
        }

        if (io.selected == reg::id)
        {
            return io.id << 24;
        }
        if (io.selected == reg::version)
        {
            return reg::version_value;
        }
        if (io.selected >= reg::first_redirection && io.selected < reg::first_redirection + 2 * io.redirection.size())
        {
            const auto entry = io.redirection[(io.selected - reg::first_redirection) / 2];
            return static_cast<uint32_t>((io.selected & 1) != 0 ? entry >> 32 : entry);
        }
        return 0;
    }

    void uefi_emulator::impl::write_io_apic(const uint64_t offset, const uint32_t value)
    {
        namespace reg = uefi::io_apic;
        auto& io = this->io_apic;
        if (offset == reg::select)
        {
            io.selected = value & 0xFF;
            return;
        }
        if (offset != reg::window)
        {
            return;
        }

        if (io.selected == reg::id)
        {
            io.id = (value >> 24) & 0xF;
        }
        else if (io.selected >= reg::first_redirection && io.selected < reg::first_redirection + 2 * io.redirection.size())
        {
            auto& entry = io.redirection[(io.selected - reg::first_redirection) / 2];
            const auto sent = (entry & redirection_sent) != 0 && (value & redirection_level) != 0 ? redirection_sent : 0;
            entry = (io.selected & 1) != 0 ? (entry & 0xFFFFFFFF) | (uint64_t{value} << 32)
                                           : (entry & ~uint64_t{0xFFFFFFFF}) | (value & ~redirection_read_only) | sent;
            this->deliver_levels();
        }
    }

    bool uefi_emulator::impl::reaches_processor(const uint32_t destination, const bool logical) const
    {
        constexpr uint32_t everybody = 0xFF;
        const auto& unit = this->apic;
        if (destination == everybody)
        {
            return true;
        }
        if (!logical)
        {
            return destination == unit.id;
        }

        const auto own = unit.logical_destination >> 24;
        const auto flat = unit.destination_format >> 28 == 0xF;
        return flat ? (own & destination) != 0 : own >> 4 == destination >> 4 && (own & destination & 0xF) != 0;
    }

    void uefi_emulator::impl::set_interrupt_level(const uint32_t line, const bool held)
    {
        if (line >= this->held_lines.size() || this->held_lines.test(line) == held)
        {
            return;
        }
        this->held_lines.set(line, held);
        if (!held)
        {
            return;
        }

        // An entry that takes edges takes the rise of the line for one.
        if ((this->io_apic.redirection[line] & redirection_level) == 0)
        {
            this->raise_interrupt_line(line);
            this->update_interrupt_line();
            return;
        }
        this->deliver_levels();
    }

    void uefi_emulator::impl::deliver_levels()
    {
        for (size_t line = 0; line < this->io_apic.redirection.size(); ++line)
        {
            auto& entry = this->io_apic.redirection[line];
            if (this->held_lines.test(line) && (entry & redirection_level) != 0 && (entry & (redirection_masked | redirection_sent)) == 0 &&
                ((entry >> 8) & 7) <= 1 && this->reaches_processor(static_cast<uint32_t>(entry >> 56), (entry & redirection_logical) != 0))
            {
                entry |= redirection_sent;
                this->apic.requested.set(entry & 0xFF);
            }
        }
        this->update_interrupt_line();
    }

    void uefi_emulator::impl::raise_interrupt_line(const uint32_t line)
    {
        if (line >= this->io_apic.redirection.size())
        {
            return;
        }

        // A line that is masked loses its edge. An unmasked one asks the local APIC for the entry's vector, or is the
        // processor's non-maskable interrupt; only the delivery to the one processor there is has a meaning here.
        const auto entry = this->io_apic.redirection[line];
        const auto mode = (entry >> 8) & 7;
        if ((entry & redirection_masked) != 0 ||
            !this->reaches_processor(static_cast<uint32_t>(entry >> 56), (entry & redirection_logical) != 0))
        {
            return;
        }
        if (mode <= 1)
        {
            this->apic.requested.set(entry & 0xFF);
        }
        else if (mode == delivery_nmi)
        {
            this->emu.raise_non_maskable_interrupt();
        }
    }

    // --[ The power management registers ]----------------------------------------------------------------------------

    std::optional<uint8_t> uefi_emulator::impl::read_power_register(const uint16_t offset, const uint64_t now) const
    {
        namespace reg = uefi::power;
        const auto& unit = this->power;
        const auto byte_of = [](const uint64_t value, const int index) { return static_cast<uint8_t>(value >> (8 * index)); };
        if (offset < reg::enable)
        {
            return byte_of(unit.status, offset - reg::status);
        }
        if (offset < reg::control)
        {
            return byte_of(unit.enable, offset - reg::enable);
        }
        if (offset < reg::control + sizeof(uint16_t))
        {
            return byte_of(unit.control | reg::interrupt_enabled, offset - reg::control);
        }
        if (offset >= reg::timer && offset < reg::timer + sizeof(uint32_t))
        {
            return byte_of(power_ticks(now), offset - reg::timer);
        }
        return std::nullopt;
    }

    void uefi_emulator::impl::write_power_register(const uint16_t offset, const uint8_t value)
    {
        namespace reg = uefi::power;
        auto& unit = this->power;
        const auto placed = [value](const int index) { return static_cast<uint16_t>(uint16_t{value} << (8 * index)); };
        const auto without = [](const int index) { return static_cast<uint16_t>(~(0xFFU << (8 * index))); };
        if (offset < reg::enable)
        {
            // An event is taken back by writing its bit.
            unit.status &= static_cast<uint16_t>(~placed(offset - reg::status));
        }
        else if (offset < reg::control)
        {
            const auto index = offset - reg::enable;
            unit.enable = static_cast<uint16_t>(((unit.enable & without(index)) | placed(index)) & reg::enable_bits);
        }
        else if (offset < reg::control + sizeof(uint16_t))
        {
            const auto index = offset - reg::control;
            unit.control = static_cast<uint16_t>((unit.control & without(index)) | placed(index));
        }
    }

    void uefi_emulator::impl::settle_power_events(const uint64_t now)
    {
        namespace reg = uefi::power;
        auto& unit = this->power;
        const auto turns = power_ticks(now) >> 31;
        if (unit.timer_turns && *unit.timer_turns != turns)
        {
            unit.status |= reg::timer_event;
        }
        unit.timer_turns = turns;

        this->set_interrupt_level(reg::interrupt_line, (unit.status & unit.enable) != 0);
    }

    void uefi_emulator::impl::press_power_button()
    {
        this->power.status |= uefi::power::power_button_event;
        this->settle_power_events(this->machine_time());
        this->log.info("UEFI: the power button is pressed, after %" PRIu64 " instructions\n", this->executed);
    }

    uint32_t uefi_emulator::impl::read_port(const uint16_t port, const size_t size)
    {
        namespace reg = uefi::power;
        if (port + size > uefi::pci::address_port && port < uefi::pci::data_port + sizeof(uint32_t))
        {
            return this->read_pci_port(port, size);
        }
        if (port == uefi::input::data_port || port == uefi::input::command_port)
        {
            const auto value = this->read_input_port(port);
            this->note_device_access("the keyboard controller", port - uefi::input::data_port, false, value);
            // A read of more than the one byte finds the rest as where no device answers.
            return value | static_cast<uint32_t>((~uint64_t{0} >> (64 - 8 * size)) & ~uint64_t{0xFF});
        }
        const auto first = static_cast<int>(port) - reg::base;
        const auto last = first + static_cast<int>(size) - 1;
        if (last < 0 || first >= reg::size)
        {
            if (const auto [device, offset] = this->device_at(port); device != nullptr)
            {
                const auto value = device->read_port(port, size);
                this->note_device_access(device->name(), offset, false, value);
                return value;
            }
            if (const auto [device, window, offset] = this->pci_window_at(port); device != nullptr)
            {
                const auto value = device->read_window(window, offset, size);
                this->note_device_access(device->name(), port, false, value);
                return value;
            }
            if (this->seen_ports.insert(port).second)
            {
                this->log.print(color::dark_gray, "UEFI: %s read port 0x%X, which no device answers\n",
                                this->describe_address(this->emu.read_instruction_pointer()).c_str(), port);
            }
            return static_cast<uint32_t>(~uint64_t{0} >> (64 - 8 * size));
        }

        // A reading of the timer takes its time, as one of any counter does.
        const auto now = last >= reg::timer ? this->time_at_a_reading() : this->machine_time();
        this->settle_power_events(now);
        uint32_t value{};
        for (size_t i = 0; i < size; ++i)
        {
            const auto offset = first + static_cast<int>(i);
            const auto byte =
                offset >= 0 && offset < reg::size ? this->read_power_register(static_cast<uint16_t>(offset), now) : std::nullopt;
            value |= uint32_t{byte.value_or(0xFF)} << (8 * i);
        }
        this->note_device_access("the power management registers", static_cast<uint64_t>(std::max(first, 0)), false, value);
        return value;
    }

    void uefi_emulator::impl::write_port(const uint16_t port, const size_t size, const uint32_t value)
    {
        namespace reg = uefi::power;
        if (port + size > uefi::pci::address_port && port < uefi::pci::data_port + sizeof(uint32_t))
        {
            this->write_pci_port(port, size, value);
            return;
        }
        if (port == uefi::input::data_port || port == uefi::input::command_port)
        {
            this->note_device_access("the keyboard controller", port - uefi::input::data_port, true, value & 0xFF);
            this->write_input_port(port, static_cast<uint8_t>(value));
            return;
        }
        const auto first = static_cast<int>(port) - reg::base;
        const auto last = first + static_cast<int>(size) - 1;
        if (last < 0 || first >= reg::size)
        {
            if (const auto [device, offset] = this->device_at(port); device != nullptr)
            {
                this->note_device_access(device->name(), offset, true, value);
                device->write_port(port, size, value);
                this->update_interrupt_line();
                return;
            }
            if (const auto [device, window, offset] = this->pci_window_at(port); device != nullptr)
            {
                this->note_device_access(device->name(), port, true, value);
                device->write_window(window, offset, size, value);
                this->update_interrupt_line();
                return;
            }
            if (this->seen_ports.insert(port | 0x10000U).second)
            {
                this->log.print(color::dark_gray, "UEFI: %s wrote 0x%X to port 0x%X, which no device takes\n",
                                this->describe_address(this->emu.read_instruction_pointer()).c_str(), value, port);
            }
            return;
        }

        this->note_device_access("the power management registers", static_cast<uint64_t>(std::max(first, 0)), true, value);
        for (size_t i = 0; i < size; ++i)
        {
            const auto offset = first + static_cast<int>(i);
            if (offset >= 0 && offset < reg::size)
            {
                this->write_power_register(static_cast<uint16_t>(offset), static_cast<uint8_t>(value >> (8 * i)));
            }
        }

        // The sleep the system asks for is one this machine does not come back from.
        auto& control = this->power.control;
        if ((control & reg::sleep_enable) != 0 && ((control >> reg::sleep_type_shift) & 7) == reg::off_type)
        {
            this->fail("The program switched the machine off, at " + this->describe_address(this->emu.read_instruction_pointer()));
        }
        else if ((control & reg::sleep_enable) != 0)
        {
            this->fail("The program put the machine to sleep, with the type " + std::to_string((control >> reg::sleep_type_shift) & 7) +
                       " in the power management control register, at " + this->describe_address(this->emu.read_instruction_pointer()));
        }
        control &= reg::control_bits;
        this->settle_power_events(this->machine_time());
        this->update_interrupt_line();
    }

    // --[ The high precision event timer ]----------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::event_timer::counter(const uint64_t now) const
    {
        return (this->configuration & hpet_enabled) != 0
                   ? this->counter_base + (now - this->counted_from) / uefi::hpet::nanoseconds_per_tick
                   : this->counter_base;
    }

    uint64_t uefi_emulator::impl::read_event_timer(const uint64_t offset)
    {
        namespace reg = uefi::hpet;
        const auto& timer = this->event_timer_block;
        switch (offset)
        {
        case reg::capabilities:
            return reg::capabilities_value;
        case reg::configuration:
            return timer.configuration;
        case reg::interrupt_status:
            return timer.interrupt_status;
        case reg::main_counter:
            return timer.counter(this->time_at_a_reading());
        default:
            break;
        }

        if (offset >= reg::first_timer && offset < reg::first_timer + reg::timer_size * timer.timers.size())
        {
            const auto& comparator = timer.timers[(offset - reg::first_timer) / reg::timer_size];
            switch ((offset - reg::first_timer) % reg::timer_size)
            {
            case reg::timer_configuration:
                return comparator.configuration | reg::timer_capabilities;
            case reg::timer_comparator:
                return (comparator.configuration & hpet_timer_of_32_bits) != 0 ? comparator.comparator & 0xFFFFFFFF : comparator.comparator;
            default:
                break;
            }
        }
        return 0;
    }

    void uefi_emulator::impl::write_event_timer(const uint64_t offset, const uint64_t value)
    {
        namespace reg = uefi::hpet;
        auto& timer = this->event_timer_block;
        const auto now = this->machine_time();
        switch (offset)
        {
        case reg::configuration:
            timer.counter_base = timer.counter(now);
            timer.counted_from = now;
            timer.configuration = value & (hpet_enabled | hpet_legacy_routes);
            return;
        case reg::interrupt_status:
            timer.interrupt_status &= ~value;
            return;
        case reg::main_counter:
            timer.counter_base = value;
            timer.counted_from = now;
            return;
        default:
            break;
        }

        if (offset < reg::first_timer || offset >= reg::first_timer + reg::timer_size * timer.timers.size())
        {
            return;
        }

        auto& comparator = timer.timers[(offset - reg::first_timer) / reg::timer_size];
        switch ((offset - reg::first_timer) % reg::timer_size)
        {
        case reg::timer_configuration:
            comparator.configuration = value & reg::timer_writable;
            break;
        case reg::timer_comparator: {
            // A periodic timer has its next match set where the program says so first. Any other write is the period, which
            // counts from the next match on (IA-PC HPET 1.0a, 2.3.9.2.2).
            const auto periodic = (comparator.configuration & hpet_timer_periodic) != 0;
            if (periodic)
            {
                comparator.period = value;
            }
            if (!periodic || (comparator.configuration & hpet_timer_set_value) != 0)
            {
                // Of 32 bits only the lower half of the counter is compared: the next time it comes to the value.
                const auto counter = timer.counter(now);
                comparator.comparator =
                    (comparator.configuration & hpet_timer_of_32_bits) != 0 ? counter + static_cast<uint32_t>(value - counter) : value;
                comparator.configuration &= ~hpet_timer_set_value;
            }
            comparator.passed = false;
            break;
        }
        default:
            break;
        }
    }

    void uefi_emulator::impl::write_event_timer_part(const uint64_t offset, const uint32_t value)
    {
        namespace reg = uefi::hpet;
        const auto from = this->emu.read_instruction_pointer();
        const auto whole = offset & ~uint64_t{7};
        if ((offset & 4) != 0 && this->event_timer_half && this->event_timer_half->offset == whole && this->event_timer_half->from == from)
        {
            this->event_timer_block = this->event_timer_half->before;
            const auto lower = this->event_timer_half->value;
            this->event_timer_half.reset();
            this->write_event_timer(whole, (uint64_t{value} << 32) | lower);
            return;
        }

        this->event_timer_half.reset();
        if ((offset & 4) == 0)
        {
            this->event_timer_half = half_write{.offset = whole, .from = from, .value = value, .before = this->event_timer_block};
        }
        // The other half stays what it is; of a periodic timer that is the half of what was written, not of the next match.
        auto kept = this->read_event_timer(whole);
        if (whole >= reg::first_timer && (whole - reg::first_timer) % reg::timer_size == reg::timer_comparator)
        {
            const auto index = (whole - reg::first_timer) / reg::timer_size;
            if (index < reg::timers && (this->event_timer_block.timers[index].configuration & hpet_timer_periodic) != 0)
            {
                kept = this->event_timer_block.timers[index].period;
            }
        }
        this->write_event_timer(whole,
                                (offset & 4) != 0 ? (kept & 0xFFFFFFFF) | (uint64_t{value} << 32) : (kept & ~uint64_t{0xFFFFFFFF}) | value);
    }

    // --[ Time and delivery ]-----------------------------------------------------------------------------------------

    std::optional<uint64_t> uefi_emulator::impl::next_device_event() const
    {
        auto next = this->next_interrupt_event();
        const auto sooner = [&](const uint64_t time) { next = std::min(next.value_or(time), time); };
        if (const auto stroke = this->next_input_event())
        {
            sooner(*stroke);
        }
        // One that waits is on the processor's line, and nothing has to happen for it.
        if (const auto tick = this->next_timer_interrupt(); tick && *tick > this->machine_time())
        {
            sooner(*tick);
        }
        return next;
    }

    std::optional<uint64_t> uefi_emulator::impl::next_interrupt_event() const
    {
        std::optional<uint64_t> next{};
        const auto sooner = [&](const uint64_t time) {
            if (!next || time < *next)
            {
                next = time;
            }
        };

        const auto& unit = this->apic;
        if ((unit.lvt_timer & lvt_deadline) != 0)
        {
            if (unit.deadline != 0)
            {
                sooner(unit.deadline / uefi::timestamp_ticks_per_nanosecond);
            }
        }
        else if (unit.timer_armed)
        {
            sooner(unit.timer_started + uint64_t{unit.initial_count} * unit.timer_period());
        }

        // The power management timer interrupts when the highest bit of its counter changes.
        if ((this->power.enable & uefi::power::timer_event) != 0)
        {
            sooner(time_of_power_ticks(((power_ticks(this->machine_time()) >> 31) + 1) << 31));
        }

        if (const auto deadline = this->emu.processor_deadline())
        {
            constexpr auto ticks = uefi::timestamp_ticks_per_nanosecond;
            sooner((*deadline + ticks - 1) / ticks);
        }

        const auto& timer = this->event_timer_block;
        if ((timer.configuration & hpet_enabled) != 0)
        {
            for (const auto& comparator : timer.timers)
            {
                if ((comparator.configuration & hpet_timer_interrupts) != 0 && !comparator.passed &&
                    comparator.comparator >= timer.counter_base)
                {
                    sooner(timer.counted_from + (comparator.comparator - timer.counter_base) * uefi::hpet::nanoseconds_per_tick);
                }
            }
        }

        for (const auto& device : this->devices)
        {
            if (const auto event = device->next_event())
            {
                sooner(*event);
            }
        }
        return next;
    }

    bool uefi_emulator::impl::devices_are_awake() const
    {
        return this->exited_boot_services || this->apic.requested.any() || this->apic.timer_armed || this->apic.deadline != 0 ||
               (this->event_timer_block.configuration & hpet_enabled) != 0 || (this->power.enable & uefi::power::timer_event) != 0 ||
               this->emu.processor_deadline().has_value() || this->next_input_event().has_value() || this->next_timer().has_value() ||
               std::ranges::any_of(this->devices, [](const auto& device) { return device->next_event().has_value(); });
    }

    size_t uefi_emulator::impl::next_slice() const
    {
        constexpr size_t shortest = 1'000;
        const auto asked = this->settings.poll_interval;
        auto longest = asked == 0 ? size_t{10'000'000} : static_cast<size_t>(std::clamp<uint64_t>(asked, shortest, 10'000'000));
        const auto inputs = this->inputs_by_count();
        if (this->next_input < inputs.size() && inputs[this->next_input].at > this->executed)
        {
            longest = static_cast<size_t>(std::clamp<uint64_t>(inputs[this->next_input].at - this->executed, shortest, longest));
        }
        const auto next = this->next_device_event();
        if (!next)
        {
            return longest;
        }

        const auto now = this->machine_time();
        return *next <= now ? shortest : static_cast<size_t>(std::clamp<uint64_t>(*next - now, shortest, longest));
    }

    bool uefi_emulator::impl::deliver_exception(const int raw_interrupt)
    {
        const auto vector = raw_interrupt & interrupt_vector_mask;
        const auto software = (raw_interrupt & software_interrupt_flag) != 0;
        std::optional<uint32_t> error_code{};
        if (!software && has_error_code(vector))
        {
            error_code = static_cast<uint32_t>(raw_interrupt) >> interrupt_error_shift;
        }

        // A system of the NT kind tells its debugger of every image it loads: INT 0x2D with the service "load
        // symbols" in EAX and, behind RDX, where the image is. The firmware listens, and so knows the image before
        // code of it has run.
        constexpr int debug_service = 0x2D;
        constexpr uint32_t load_symbols = 3;
        if (software && vector == debug_service && static_cast<uint32_t>(this->emu.reg<uint64_t>(x86_register::rax)) == load_symbols)
        {
            uint64_t base{};
            if (this->try_read_virtual(this->emu.reg<uint64_t>(x86_register::rdx), base) && base != 0)
            {
                (void)this->describe_address(base);
            }
        }

        // The guest of a hypervisor has tables of its own behind the hypervisor's paging, and what becomes of its
        // exceptions is between the two of them.
        const auto guest = this->emu.in_guest_mode();
        const auto handler = guest ? std::nullopt : this->handler_of(static_cast<uint8_t>(vector));
        if (!guest && !handler)
        {
            // A vector without a gate is the processor's general protection fault, and that without a gate its double
            // fault. The run ends where the program has a handler for neither.
            constexpr uint8_t double_fault = 8;
            constexpr uint8_t general_protection = 13;
            const auto faults_on = vector != double_fault && ((vector != general_protection && this->handler_of(general_protection)) ||
                                                              this->handler_of(double_fault));
            if (!faults_on)
            {
                return false;
            }
        }

        const auto from = this->emu.read_instruction_pointer();
        if (!software)
        {
            this->note_fault(vector, from, error_code);
        }
        this->emu.deliver_exception();

        // The first exceptions of a vector that the program handles itself are logged each, and then every time their
        // number doubles. The place of an INT n is the instruction behind it: the processor has run the INT.
        // The error code of a fault at a selector has a bit for the interrupt table, and then names a gate of it: these
        // are counted by the gate.
        constexpr int page_fault = 14;
        constexpr uint32_t names_interrupt_table = 2;
        const auto names_gate = !software && error_code && vector != page_fault && (*error_code & names_interrupt_table) != 0;
        constexpr uint64_t logged_each = 16;
        auto* counter = &this->handled_exceptions[static_cast<size_t>(vector)];
        if (names_gate)
        {
            counter = &this->gate_faults[(*error_code >> 3) & 0xFF];
        }
        else if (software)
        {
            counter = &this->handled_software_interrupts[static_cast<size_t>(vector)];
        }
        const auto count = ++*counter;
        if (count <= logged_each || (count & (count - 1)) == 0)
        {
            std::string details{};
            if (!software && vector == page_fault)
            {
                details += " for the address " + hex(this->emu.reg<uint64_t>(x86_register::cr2));
            }
            if (error_code)
            {
                details += " with the error code " + hex(*error_code);
                x86_64_emulator::descriptor_table_register table{};
                if (names_gate && this->emu.read_descriptor_table(static_cast<int>(x86_register::idtr), table))
                {
                    details += " (the gate of vector " + hex(uint64_t{*error_code >> 3}) + ", in an interrupt table of " +
                               std::to_string(uint64_t{table.limit} + 1) + " bytes)";
                }
            }
            if (count > logged_each)
            {
                details += ", the " + std::to_string(count) + "th";
            }
            const auto what =
                software ? "INT " + hex(static_cast<uint64_t>(vector)) + " in front of" : "exception " + std::to_string(vector) + " at";
            std::string target{"the guest of the program's hypervisor"};
            if (!guest)
            {
                target = handler ? "the program's handler at " + this->describe_address(*handler)
                                 : std::string{"no gate of the program's interrupt table, which is a fault of its own"};
            }
            this->log.print(color::dark_gray, "UEFI: %s %s%s goes to %s\n", what.c_str(),
                            guest ? hex(from).c_str() : this->describe_address(from).c_str(), details.c_str(), target.c_str());
        }
        return true;
    }

    void uefi_emulator::impl::note_fault(const int vector, const uint64_t from, const std::optional<uint32_t> error_code)
    {
        constexpr int page_fault = 14;
        const auto address = vector == page_fault ? this->emu.reg<uint64_t>(x86_register::cr2) : 0;
        auto& last = this->last_fault;
        if (last.vector != vector || last.from != from || last.address != address)
        {
            last = repeated_fault{.vector = vector, .from = from, .address = address, .count = 1};
            return;
        }

        // A fault whose handler comes back to the same instruction a thousand times in a row, for the same address,
        // is one the handler does not settle: what the processor makes of the instruction and what the system makes
        // of it are not the same. The processor's state is logged once, as it is in front of the fault.
        constexpr uint64_t unsettled = 1024;
        if (++last.count != unsettled)
        {
            return;
        }

        std::array<uint8_t, 16> code{};
        std::string bytes{};
        if (this->read_virtual(from, code))
        {
            for (const auto byte : code)
            {
                std::array<char, 4> text{};
                (void)snprintf(text.data(), text.size(), " %02x", byte);
                bytes += text.data();
            }
        }
        this->log.info("UEFI: exception %d comes for the %" PRIu64 "th time in a row at %s%s: its handler does not settle it\n", vector,
                       last.count, this->describe_address(from).c_str(),
                       error_code ? (" with the error code " + hex(*error_code)).c_str() : "");
        this->log.info("UEFI: the instruction's bytes are%s; cs=%s rflags=%s cr0=%s cr3=%s cr4=%s;%s\n",
                       bytes.empty() ? " not to be read" : bytes.c_str(), hex(this->emu.reg<uint64_t>(x86_register::cs)).c_str(),
                       hex(this->emu.reg<uint64_t>(x86_register::rflags)).c_str(), hex(this->emu.reg<uint64_t>(x86_register::cr0)).c_str(),
                       hex(this->emu.reg<uint64_t>(x86_register::cr3)).c_str(), hex(this->emu.reg<uint64_t>(x86_register::cr4)).c_str(),
                       this->describe_registers().c_str());
        if (vector == page_fault)
        {
            this->log.info("UEFI: the entries of the page tables for %s are %s\n", hex(address).c_str(),
                           this->describe_translation(address).c_str());
        }
    }

    void uefi_emulator::impl::wait_if_halted()
    {
        if (!this->halted)
        {
            return;
        }
        const auto place = this->emu.read_instruction_pointer();

        // The guest of a hypervisor is woken by what the hypervisor lets through, whatever its own interrupt flag.
        if (!this->emu.in_guest_mode() && (this->emu.reg<uint64_t>(x86_register::rflags) & uefi::interrupt_flag) == 0)
        {
            this->fail("The processor was halted with its interrupts off at " + this->describe_address(place - 1));
            this->log.info("UEFI: it was called from: %s\n", this->describe_stack().c_str());
            return;
        }

        // Where the run is stopped meanwhile the processor stays halted, for a run that goes on from here.
        while (!this->apic.requested.any() && !this->timer_interrupt_waits())
        {
            this->start_due_inputs();
            auto next = this->next_device_event();
            const auto now = this->machine_time();
            if (next && *next <= now)
            {
                break;
            }
            if (!next && this->await_input())
            {
                continue;
            }
            if (const auto tick = this->next_tick_for_halted(); tick && (!next || *tick < *next))
            {
                next = tick;
                ++this->idle_ticks;
            }
            if (!next)
            {
                if (!this->should_stop)
                {
                    this->pause("The processor was halted at " + this->describe_address(place - 1) + ", and no device will wake it" +
                                (this->idle_ticks != 0 ? ": for a minute it was only the firmware's clock that did" : ""));
                    this->log.info("UEFI: it was called from: %s\n", this->describe_stack().c_str());
                }
                return;
            }
            this->idled += this->wait_on_host(*next - now);
            if (!this->settings.real_time)
            {
                break;
            }
            if (this->should_stop)
            {
                return;
            }
        }
        this->halted = false;
    }

    uint64_t uefi_emulator::impl::wait_on_host(const uint64_t time)
    {
        if (!this->settings.real_time)
        {
            return time;
        }

        // A little at a time, so that a person at the host is looked after meanwhile. The host sleeps as long as it likes,
        // but the waits together take the time they say.
        using std::chrono::nanoseconds;
        constexpr nanoseconds longest = std::chrono::milliseconds{5};
        const auto step = std::min<uint64_t>(time, longest.count());
        this->owed_to_host += nanoseconds{step};
        if (this->owed_to_host >= longest)
        {
            const auto before = std::chrono::steady_clock::now();
            std::this_thread::sleep_for(this->owed_to_host);
            this->owed_to_host = std::max(this->owed_to_host - nanoseconds{std::chrono::steady_clock::now() - before}, -4 * longest);
            if (this->callbacks.on_poll)
            {
                this->callbacks.on_poll();
            }
        }
        return step;
    }

    void uefi_emulator::impl::advance_clock_to_next_work(const uint64_t until)
    {
        constexpr uint64_t nanoseconds_per_clock_unit = 100;
        if (until <= this->clock)
        {
            return;
        }

        const auto now = this->machine_time();
        auto units = until - this->clock;
        for (const auto& device : this->devices)
        {
            if (const auto next = device->next_event())
            {
                const auto away = *next <= now ? 1 : (*next - now + nanoseconds_per_clock_unit - 1) / nanoseconds_per_clock_unit;
                units = std::min(units, away);
            }
        }
        if (this->settings.real_time)
        {
            constexpr uint64_t second = 10'000'000;
            this->clock += this->wait_on_host(std::min(units, second) * nanoseconds_per_clock_unit) / nanoseconds_per_clock_unit;
        }
        else
        {
            this->clock += units;
        }
        for (const auto& device : this->devices)
        {
            device->service(this->machine_time());
        }
        this->update_interrupt_line();
    }

    void uefi_emulator::impl::advance_clock(const uint64_t until)
    {
        // A device that is never done would keep a wait of years from its end.
        constexpr size_t most_steps = 1'000'000;
        for (size_t i = 0; i < most_steps && this->clock < until; ++i)
        {
            this->advance_clock_to_next_work(until);
            if (this->settings.real_time)
            {
                return;
            }
        }
        this->clock = std::max(until, this->clock);
    }

    void uefi_emulator::impl::service_devices()
    {
        const auto now = this->machine_time();
        auto& unit = this->apic;

        if ((unit.lvt_timer & lvt_deadline) != 0)
        {
            if (unit.deadline != 0 && now * uefi::timestamp_ticks_per_nanosecond >= unit.deadline)
            {
                unit.deadline = 0;
                if ((unit.lvt_timer & lvt_masked) == 0)
                {
                    unit.requested.set(unit.lvt_timer & 0xFF);
                }
            }
        }
        else if (unit.timer_armed)
        {
            const auto length = uint64_t{unit.initial_count} * unit.timer_period();
            if (now - unit.timer_started >= length)
            {
                if ((unit.lvt_timer & lvt_masked) == 0)
                {
                    unit.requested.set(unit.lvt_timer & 0xFF);
                }
                if ((unit.lvt_timer & lvt_periodic) != 0)
                {
                    unit.timer_started += (now - unit.timer_started) / length * length;
                }
                else
                {
                    unit.timer_armed = false;
                }
            }
        }

        auto& timer = this->event_timer_block;
        if ((timer.configuration & hpet_enabled) != 0)
        {
            const auto counter = timer.counter(now);
            for (size_t i = 0; i < timer.timers.size(); ++i)
            {
                auto& comparator = timer.timers[i];
                if (comparator.passed || counter < comparator.comparator)
                {
                    continue;
                }

                if ((comparator.configuration & hpet_timer_periodic) != 0 && comparator.period != 0)
                {
                    comparator.comparator += ((counter - comparator.comparator) / comparator.period + 1) * comparator.period;
                }
                else if ((comparator.configuration & hpet_timer_of_32_bits) != 0)
                {
                    comparator.comparator += uint64_t{1} << 32;
                }
                else
                {
                    comparator.passed = true;
                }

                if ((comparator.configuration & hpet_timer_interrupts) == 0)
                {
                    continue;
                }
                if ((comparator.configuration & hpet_timer_level) != 0)
                {
                    timer.interrupt_status |= uint64_t{1} << i;
                }

                // With the legacy routes the first two timers take the lines of the PC's timer and clock.
                auto line = static_cast<uint32_t>((comparator.configuration >> 9) & 0x1F);
                if ((timer.configuration & hpet_legacy_routes) != 0 && i < 2)
                {
                    line = i == 0 ? 2 : 8;
                }
                this->raise_interrupt_line(line);
            }
        }

        this->service_input(now);
        for (const auto& device : this->devices)
        {
            device->service(now);
        }
        this->settle_power_events(now);
        this->place_registers();
        this->update_interrupt_line();
    }

    void uefi_emulator::impl::update_interrupt_line()
    {
        // An interrupt waits for the processor when its priority class is above that of the one in service. Whether
        // the processor takes it now - its interrupt flag, its task priority, what a hypervisor set up for its
        // guest - is the processor's to say.
        const auto vector = highest_of(this->apic.requested);
        const auto waits = vector >= 0 && (vector >> 4) > (highest_of(this->apic.in_service) >> 4);
        // The firmware's clock is wired past the APIC, as the interrupt controller of the first PCs is, and no task priority
        // keeps it out.
        constexpr int above_every_task = 16;
        this->emu.set_interrupt_line(this->timer_interrupt_waits() ? above_every_task : waits ? vector >> 4 : -1);
    }

    bool uefi_emulator::impl::has_interrupt_for_processor() const
    {
        const auto vector = highest_of(this->apic.requested);
        const auto task = static_cast<int>(this->emu.reg<uint64_t>(x86_register::cr8));
        return vector >= 0 && (vector >> 4) > std::max(task, highest_of(this->apic.in_service) >> 4);
    }

    int uefi_emulator::impl::acknowledge_interrupt()
    {
        this->idle_ticks = 0;
        if (this->timer_interrupt_waits())
        {
            this->timer_in_service = true;
            this->note_interrupt(uefi::firmware_timer::vector);
            this->update_interrupt_line();
            return uefi::firmware_timer::vector;
        }

        auto& unit = this->apic;
        const auto vector = highest_of(unit.requested);
        if (vector < 0 && this->next_timer())
        {
            // The line was the firmware's clock's, for a table the processor has left since.
            this->update_interrupt_line();
            return -1;
        }
        // What waited when the line was asserted may be gone or masked by now. The APIC then answers with its
        // spurious vector, which is in service for no one.
        if (!this->has_interrupt_for_processor())
        {
            this->update_interrupt_line();
            return static_cast<int>(unit.spurious & 0xFF);
        }

        unit.requested.reset(static_cast<size_t>(vector));
        unit.in_service.set(static_cast<size_t>(vector));
        this->note_interrupt(vector);
        this->update_interrupt_line();
        return vector;
    }

    void uefi_emulator::impl::note_interrupt(const int vector)
    {
        // The first interrupts of a vector are logged each, and then every time their number doubles.
        constexpr uint64_t logged_each = 4;
        const auto count = ++this->interrupts_taken[static_cast<size_t>(vector)];
        if (count <= logged_each || (count & (count - 1)) == 0)
        {
            const auto guest = this->emu.in_guest_mode();
            const auto handler = guest ? std::nullopt : this->handler_of(static_cast<uint8_t>(vector));
            const auto from = this->emu.read_instruction_pointer();
            // Whether the guest of a hypervisor gets the interrupt, or the hypervisor takes the processor back for it,
            // is between the two of them.
            this->log.print(
                color::dark_gray, "UEFI: an interrupt of vector 0x%X at %s %s%s\n", vector,
                guest ? hex(from).c_str() : this->describe_address(from).c_str(),
                guest ? "comes while the processor runs the guest of the program's hypervisor"
                      : ("goes to the program's handler at " + (handler ? this->describe_address(*handler) : std::string{"no address"}))
                            .c_str(),
                count > logged_each ? (", the " + std::to_string(count) + "th").c_str() : "");
        }
    }

    std::optional<uint64_t> uefi_emulator::impl::handler_of(const uint8_t vector) const
    {
        x86_64_emulator::descriptor_table_register table{};
        std::array<uint8_t, 16> gate{};
        if (!this->emu.read_descriptor_table(static_cast<int>(x86_register::idtr), table) || uint64_t{vector} * 16 + 15 > table.limit ||
            !this->read_virtual(table.base + uint64_t{vector} * 16, gate))
        {
            return std::nullopt;
        }

        constexpr uint8_t present = 0x80;
        constexpr uint8_t interrupt_gate = 0xE;
        constexpr uint8_t trap_gate = 0xF;
        const auto type = gate[5] & 0xF;
        if ((gate[5] & present) == 0 || (type != interrupt_gate && type != trap_gate))
        {
            return std::nullopt;
        }

        uint16_t offset_low{};
        uint16_t offset_middle{};
        uint32_t offset_high{};
        std::memcpy(&offset_low, gate.data(), sizeof(offset_low));
        std::memcpy(&offset_middle, gate.data() + 6, sizeof(offset_middle));
        std::memcpy(&offset_high, gate.data() + 8, sizeof(offset_high));
        return uint64_t{offset_low} | (uint64_t{offset_middle} << 16) | (uint64_t{offset_high} << 32);
    }

    // --[ The model specific registers of the devices ]---------------------------------------------------------------

    instruction_hook_continuation uefi_emulator::impl::read_model_specific_register()
    {
        const auto index = this->emu.reg<uint32_t>(x86_register::ecx);
        uint64_t value{};
        switch (index)
        {
        case uefi::msr::apic_base:
            value = uefi::apic::address | uefi::msr::apic_enabled | uefi::msr::apic_boot_processor;
            break;
        case uefi::msr::timestamp_counter:
            value = this->timestamp_counter();
            break;
        case uefi::msr::timestamp_deadline:
            value = this->apic.deadline;
            break;
        default:
            if (this->seen_registers.insert(index).second)
            {
                this->log.print(color::dark_gray, "UEFI: %s read the model specific register 0x%X\n",
                                this->describe_address(this->emu.read_instruction_pointer()).c_str(), index);
            }
            return instruction_hook_continuation::run_instruction;
        }

        this->emu.reg<uint64_t>(x86_register::rax, value & 0xFFFFFFFF);
        this->emu.reg<uint64_t>(x86_register::rdx, value >> 32);
        return instruction_hook_continuation::skip_instruction;
    }

    instruction_hook_continuation uefi_emulator::impl::write_model_specific_register()
    {
        const auto index = this->emu.reg<uint32_t>(x86_register::ecx);
        const auto value = (this->emu.reg<uint64_t>(x86_register::rdx) << 32) | (this->emu.reg<uint64_t>(x86_register::rax) & 0xFFFFFFFF);
        switch (index)
        {
        case uefi::msr::apic_base:
        case uefi::msr::timestamp_counter:
            return instruction_hook_continuation::skip_instruction;
        case uefi::msr::timestamp_deadline:
            this->apic.deadline = value;
            this->end_stretch_for_devices();
            return instruction_hook_continuation::skip_instruction;
        default:
            if (this->seen_registers.insert(index | 0x100000000ULL).second)
            {
                this->log.print(color::dark_gray, "UEFI: %s wrote 0x%" PRIx64 " to the model specific register 0x%X\n",
                                this->describe_address(this->emu.read_instruction_pointer()).c_str(), value, index);
            }
            return instruction_hook_continuation::run_instruction;
        }
    }

    void uefi_emulator::impl::note_device_access(const std::string_view device, const uint64_t offset, const bool write,
                                                 const uint64_t value)
    {
        constexpr uint64_t logged_each = 8;
        const auto count = ++this->device_accesses[{device, offset, write}];
        if (count > logged_each && (count & (count - 1)) != 0)
        {
            return;
        }

        const auto place = this->describe_address(this->emu.read_instruction_pointer());
        const auto times = count > logged_each ? ", for the " + std::to_string(count) + "th time" : std::string{};
        this->log.print(color::dark_gray, "UEFI: %s %s 0x%" PRIx64 " %s register 0x%" PRIx64 " of %.*s%s\n", place.c_str(),
                        write ? "wrote" : "read", value, write ? "to" : "from", offset, static_cast<int>(device.size()), device.data(),
                        times.c_str());
    }

    void uefi_emulator::impl::build_devices()
    {
        // The registers of the two APICs are 32 bits wide.
        const auto registers_of = [this](const uint64_t address, const std::string_view device, std::function<uint32_t(uint64_t)> read,
                                         std::function<void(uint64_t, uint32_t)> write) {
            this->map_registers(
                address, uefi::page_size,
                [this, device, read = std::move(read)](const uint64_t offset, void* data, const size_t length) {
                    const auto value = uint64_t{read(offset & ~uint64_t{3})} >> ((offset & 3) * 8);
                    std::memcpy(data, &value, std::min(length, sizeof(value)));
                    this->note_device_access(device, offset, false, value);
                },
                [this, device, write = std::move(write)](const uint64_t offset, const void* data, const size_t length) {
                    uint32_t value{};
                    std::memcpy(&value, data, std::min(length, sizeof(value)));
                    this->note_device_access(device, offset, true, value);
                    write(offset & ~uint64_t{3}, value);
                    this->update_interrupt_line();
                    this->end_stretch_for_devices();
                });
        };

        registers_of(
            uefi::apic::address, "the local APIC", [this](const uint64_t offset) { return this->read_local_apic(offset); },
            [this](const uint64_t offset, const uint32_t value) { this->write_local_apic(offset, value); });
        registers_of(
            uefi::io_apic::address, "the I/O APIC", [this](const uint64_t offset) { return this->read_io_apic(offset); },
            [this](const uint64_t offset, const uint32_t value) { this->write_io_apic(offset, value); });

        // The event timer's registers are 64 bits wide and may be used in halves of 32.
        this->map_registers(
            uefi::hpet::address, uefi::page_size,
            [this](const uint64_t offset, void* data, const size_t length) {
                const auto value = this->read_event_timer(offset & ~uint64_t{7}) >> ((offset & 7) * 8);
                std::memcpy(data, &value, std::min(length, sizeof(value)));
                this->note_device_access("the event timer", offset, false, length < sizeof(value) ? value & 0xFFFFFFFF : value);
            },
            [this](const uint64_t offset, const void* data, const size_t length) {
                uint64_t value{};
                std::memcpy(&value, data, std::min(length, sizeof(value)));
                this->note_device_access("the event timer", offset, true, value);
                if (length < sizeof(uint64_t))
                {
                    this->write_event_timer_part(offset & ~uint64_t{3}, static_cast<uint32_t>(value));
                }
                else
                {
                    this->write_event_timer(offset, value);
                }
                this->end_stretch_for_devices();
            });

        for (auto& entry : this->io_apic.redirection)
        {
            entry = redirection_masked;
        }

        // Between 640 KiB and 1 MiB a PC has the memory of its display adapter and its ROMs. This machine has
        // neither, and where nothing answers a read finds every bit set and a write is lost.
        this->map_registers(
            low_memory_top, high_memory_base - low_memory_top,
            [](const uint64_t, void* data, const size_t length) { std::memset(data, 0xFF, length); },
            [](const uint64_t, const void*, const size_t) {});

        this->emu.hook_instruction(x86_hookable_instructions::rdmsr,
                                   [this](cpu_interface&, uint64_t) { return this->read_model_specific_register(); });
        this->emu.hook_instruction(x86_hookable_instructions::wrmsr,
                                   [this](cpu_interface&, uint64_t) { return this->write_model_specific_register(); });
        this->emu.set_interrupt_acknowledge([this] { return this->acknowledge_interrupt(); });
        this->emu.set_time_stamp_source([this] { return this->machine_time() * uefi::timestamp_ticks_per_nanosecond; });
        this->emu.set_ports({
            .read = [this](const uint16_t port, const size_t size) { return this->read_port(port, size); },
            .write = [this](const uint16_t port, const size_t size, const uint32_t value) { this->write_port(port, size, value); },
        });
        this->emu.hook_instruction(x86_hookable_instructions::hlt, [this](cpu_interface&, uint64_t) {
            this->halted = true;
            return instruction_hook_continuation::run_instruction;
        });
        this->build_pci_bus();
        this->add_devices();
    }
}
