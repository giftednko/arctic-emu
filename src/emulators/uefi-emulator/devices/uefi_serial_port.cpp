#include "uefi_serial_port.hpp"

#include <algorithm>
#include <utility>

namespace sogen
{
    namespace reg = uefi::uart;

    namespace
    {
        constexpr std::string_view place_in_namespace{"\\_SB.PCI0.COM1"};

        // Four characters without anything happening are what the receiver waits before it asks below its trigger
        // level.
        constexpr uint64_t characters_of_timeout = 4;

        // With so much of the host's bytes waiting here, the rest waits there.
        constexpr size_t enough_from_host = 0x1000;
    }

    uefi_serial_port::uefi_serial_port(uefi_legacy_bus bus, std::shared_ptr<uefi_serial_line> line)
        : uefi_legacy_device(std::move(bus)),
          line(std::move(line))
    {
        // As the firmware's driver sets it up: 115200 bits a second, eight bits, no parity, one stop bit.
        this->unit.divisor = 1;
        this->unit.line_control = reg::eight_bits;
        this->unit.modem_control = reg::terminal_ready | reg::request_to_send;
        this->unit.fifos = true;

        this->look_at_modem();
        this->unit.modem_changes = 0;
    }

    std::string_view uefi_serial_port::name() const
    {
        return "the serial port";
    }

    std::vector<uefi_device::port_range> uefi_serial_port::ports() const
    {
        return {{reg::first_port, reg::ports}};
    }

    uefi::aml::code uefi_serial_port::namespace_entry() const
    {
        namespace aml = uefi::aml;

        return aml::device(
            "COM1",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0501"))),
                aml::named("_UID", aml::integer(1)),
                aml::named(
                    "_CRS", aml::resources({aml::ports_at(reg::first_port, reg::ports), aml::interrupt_line(reg::line)})
                ),
            })
        );
    }

    std::vector<uefi::acpi::table> uefi_serial_port::description_tables() const
    {
        namespace acpi = uefi::acpi;
        using acpi::put;

        // A name ends with a zero, which is counted.
        constexpr auto name_size = place_in_namespace.size() + 1;

        const auto put_address = [](acpi::table& table, const size_t offset) {
            table[offset + acpi::generic_address::space] = acpi::generic_address::ports;
            table[offset + acpi::generic_address::bit_width] = 8;
            table[offset + acpi::generic_address::access_size] = acpi::generic_address::bytes;

            put(table, offset + acpi::generic_address::address, uint64_t{reg::first_port});
        };

        auto console = acpi::description_table("SPCR", acpi::spcr::size + name_size, acpi::spcr::revision);
        put_address(console, acpi::spcr::base_address);
        console[acpi::spcr::interrupt_type] = acpi::spcr::both_controllers;
        console[acpi::spcr::line] = static_cast<uint8_t>(reg::line);
        put(console, acpi::spcr::global_interrupt, reg::line);

        console[acpi::spcr::baud_rate] = acpi::spcr::rate_115200;
        console[acpi::spcr::stop_bits] = 1;
        console[acpi::spcr::terminal_type] = acpi::spcr::vt_utf8;

        put(console, acpi::spcr::pci_device_id, uint16_t{0xFFFF});
        put(console, acpi::spcr::pci_vendor_id, uint16_t{0xFFFF});
        put(console, acpi::spcr::clock_frequency, static_cast<uint32_t>(reg::clock_frequency));
        put(console, acpi::spcr::name_length, static_cast<uint16_t>(name_size));
        put(console, acpi::spcr::name_offset, static_cast<uint16_t>(acpi::spcr::size));

        acpi::put_text(console, acpi::spcr::size, place_in_namespace);

        namespace device = acpi::dbg2::device;

        constexpr auto addresses = device::size;
        constexpr auto address_sizes = addresses + acpi::generic_address::size;
        constexpr auto name = address_sizes + sizeof(uint32_t);
        constexpr auto device_size = name + name_size;

        auto debugger = acpi::description_table("DBG2", acpi::dbg2::size + device_size, acpi::dbg2::revision);
        put(debugger, acpi::dbg2::first_device, static_cast<uint32_t>(acpi::dbg2::size));
        put(debugger, acpi::dbg2::devices, uint32_t{1});

        const auto put_in_device = [&debugger](const size_t offset, const auto value) {
            put(debugger, acpi::dbg2::size + offset, value);
        };

        put_in_device(device::length, static_cast<uint16_t>(device_size));
        put_in_device(device::addresses, uint8_t{1});
        put_in_device(device::name_length, static_cast<uint16_t>(name_size));
        put_in_device(device::name_offset, static_cast<uint16_t>(name));
        put_in_device(device::port_type, device::serial);
        put_in_device(device::port_subtype, device::full_16550);
        put_in_device(device::address_offset, static_cast<uint16_t>(addresses));
        put_in_device(device::address_size_offset, static_cast<uint16_t>(address_sizes));

        put_address(debugger, acpi::dbg2::size + addresses);
        put_in_device(address_sizes, uint32_t{reg::ports});
        acpi::put_text(debugger, acpi::dbg2::size + name, place_in_namespace);

        return {std::move(console), std::move(debugger)};
    }

    template <typename Device>
    auto uefi_serial_port::parts(Device& device)
    {
        return std::tie(device.unit, device.receiver, device.transmitter, device.from_host);
    }

    void uefi_serial_port::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void uefi_serial_port::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }

    // --[ The line ]--------------------------------------------------------------------------------------------------

    bool uefi_serial_port::loops() const
    {
        return (this->unit.modem_control & reg::loopback) != 0;
    }

    size_t uefi_serial_port::capacity() const
    {
        return this->unit.fifos ? reg::fifo_size : 1;
    }

    uint64_t uefi_serial_port::character_time() const
    {
        const auto control = this->unit.line_control;
        const auto data_bits = 5 + (control & reg::character_length);

        // Counted in halves of a bit: five data bits have one and a half stop bits where the others have two.
        const auto stop_halves = (control & reg::more_stop_bits) == 0 ? 2 : (data_bits == 5 ? 3 : 4);

        const auto halves = static_cast<uint64_t>(
            2 * (1 + data_bits + ((control & reg::parity) != 0 ? 1 : 0)) + stop_halves
        );

        const auto divisor = this->unit.divisor == 0 ? uint64_t{0x10000} : uint64_t{this->unit.divisor};

        return time_of_tick(halves * reg::clocks_per_bit / 2 * divisor, reg::clock_frequency);
    }

    bool uefi_serial_port::takes_from_host() const
    {
        return !this->from_host.empty() && !this->loops() && this->receiver.size() < this->capacity();
    }

    std::optional<uint64_t> uefi_serial_port::receiver_times_out_at() const
    {
        if (!this->unit.fifos || this->receiver.empty() || this->unit.timed_out)
        {
            return std::nullopt;
        }

        return this->unit.receiver_used_at + characters_of_timeout * this->character_time();
    }

    std::optional<uint64_t> uefi_serial_port::next_change() const
    {
        std::optional<uint64_t> next = this->receiver_times_out_at();

        const auto sooner = [&next](const uint64_t time) {
            next = std::min(next.value_or(time), time);
        };

        if (this->unit.shifted)
        {
            sooner(this->unit.shifted_until);
        }

        if (this->takes_from_host())
        {
            sooner(this->unit.arrives_at);
        }

        if (this->unit.breaks_at)
        {
            sooner(*this->unit.breaks_at);
        }

        return next;
    }

    std::optional<uint64_t> uefi_serial_port::next_event() const
    {
        return this->next_change();
    }

    bool uefi_serial_port::can_wake() const
    {
        return this->line && this->line->may_send() && (this->unit.interrupt_enable & reg::data_interrupt) != 0
            && (this->unit.modem_control & reg::second_output) != 0;
    }

    void uefi_serial_port::send_next(const uint64_t time)
    {
        if (this->unit.shifted || this->transmitter.empty())
        {
            return;
        }

        this->unit.shifted = this->transmitter.front();
        this->unit.shifted_until = time + this->character_time();
        this->transmitter.pop_front();
        this->unit.transmitter_emptied = this->unit.transmitter_emptied || this->transmitter.empty();
    }

    void uefi_serial_port::receive(const character received, const uint64_t time)
    {
        this->unit.receiver_used_at = time;

        if (this->receiver.size() < this->capacity())
        {
            this->receiver.push_back(received);
            return;
        }

        // The character that finds no room is lost behind full FIFOs, and without them takes the place of the last one.
        this->unit.overrun = true;

        if (!this->unit.fifos)
        {
            this->receiver.back() = received;
        }
    }

    void uefi_serial_port::change(const uint64_t time)
    {
        if (this->unit.shifted && this->unit.shifted_until <= time)
        {
            const auto byte = *std::exchange(this->unit.shifted, std::nullopt);
            const auto held = (this->unit.line_control & reg::sends_break) != 0;

            if (this->loops() && !held)
            {
                this->receive({.byte = byte}, time);
            }
            else if (!held)
            {
                this->to_host.push_back(byte);
            }

            this->send_next(time);
        }

        if (this->takes_from_host() && this->unit.arrives_at <= time)
        {
            this->receive({.byte = this->from_host.front()}, time);
            this->from_host.pop_front();
            this->unit.arrives_at = time + this->character_time();
        }

        if (this->unit.breaks_at && *this->unit.breaks_at <= time)
        {
            this->unit.breaks_at.reset();
            this->receive({.byte = 0, .errors = reg::break_received | reg::framing_error}, time);
        }

        if (const auto times_out_at = this->receiver_times_out_at(); times_out_at && *times_out_at <= time)
        {
            this->unit.timed_out = true;
        }
    }

    void uefi_serial_port::bring_up(const uint64_t now)
    {
        for (auto next = this->next_change(); next && *next <= now; next = this->next_change())
        {
            this->change(std::max(*next, this->unit.looked_after));
        }

        this->unit.looked_after = std::max(this->unit.looked_after, now);

        if (!this->to_host.empty())
        {
            if (this->line)
            {
                this->line->take(this->to_host);
            }

            this->to_host.clear();
        }

        this->look_at_modem();
        this->settle_line();
    }

    void uefi_serial_port::listen(const uint64_t now)
    {
        if (!this->line || this->from_host.size() >= enough_from_host)
        {
            return;
        }

        const auto bytes = this->line->received();

        if (bytes.empty())
        {
            return;
        }

        if (this->from_host.empty())
        {
            this->unit.arrives_at = std::max(this->unit.arrives_at, now + this->character_time());
        }

        this->from_host.insert(this->from_host.end(), bytes.begin(), bytes.end());
    }

    void uefi_serial_port::service(const uint64_t now)
    {
        this->bring_up(now);
        this->listen(now);
    }

    void uefi_serial_port::look_at_modem()
    {
        const auto control = this->unit.modem_control;
        uint8_t lines{};

        if (this->loops())
        {
            lines = static_cast<uint8_t>(
                ((control & reg::request_to_send) != 0 ? reg::clear_to_send : 0)
                | ((control & reg::terminal_ready) != 0 ? reg::data_set_ready : 0)
                | ((control & reg::first_output) != 0 ? reg::ring : 0)
                | ((control & reg::second_output) != 0 ? reg::carrier : 0)
            );
        }
        else if (this->line && this->line->is_connected())
        {
            lines = reg::clear_to_send | reg::data_set_ready | reg::carrier;
        }

        const auto was = std::exchange(this->unit.modem_lines, lines);
        const auto changed = static_cast<uint8_t>(((was ^ lines) & ~reg::ring) >> reg::changed_shift);
        const auto ring_ended = (was & ~lines & reg::ring) != 0 ? reg::ring_ended : uint8_t{0};

        this->unit.modem_changes |= static_cast<uint8_t>(changed | ring_ended);
    }

    uint8_t uefi_serial_port::line_status() const
    {
        const auto any_error = std::ranges::any_of(this->receiver, [](const character& one) {
            return one.errors != 0;
        });

        return static_cast<uint8_t>(
            (this->receiver.empty() ? 0 : reg::data_ready | this->receiver.front().errors)
            | (this->unit.overrun ? reg::overrun : 0) | (this->transmitter.empty() ? reg::transmitter_empty : 0)
            | (this->transmitter.empty() && !this->unit.shifted ? reg::transmitter_idle : 0)
            | (this->unit.fifos && any_error ? reg::error_in_fifo : 0)
        );
    }

    uint8_t uefi_serial_port::pending_interrupt() const
    {
        const auto enabled = this->unit.interrupt_enable;
        const auto trigger = this->unit.fifos ? size_t{this->unit.trigger_level} : 1;

        if ((enabled & reg::line_interrupt) != 0 && (this->line_status() & (reg::overrun | reg::character_errors)) != 0)
        {
            return reg::says_line_status;
        }

        if ((enabled & reg::data_interrupt) != 0 && this->receiver.size() >= trigger)
        {
            return reg::says_data;
        }

        if ((enabled & reg::data_interrupt) != 0 && this->unit.timed_out)
        {
            return reg::says_timeout;
        }

        if ((enabled & reg::transmitter_interrupt) != 0 && this->unit.transmitter_emptied)
        {
            return reg::says_transmitter_empty;
        }

        return (enabled & reg::modem_interrupt) != 0 && this->unit.modem_changes != 0 ? reg::says_modem_status
                                                                                      : reg::says_nothing;
    }

    void uefi_serial_port::settle_line()
    {
        this->bus.hold_line(
            reg::line,
            this->pending_interrupt() != reg::says_nothing && (this->unit.modem_control & reg::second_output) != 0
        );
    }

    // --[ The registers ]---------------------------------------------------------------------------------------------

    uint8_t uefi_serial_port::read_byte(const uint16_t port)
    {
        this->bring_up(this->bus.now());

        const auto value = this->read_register(port - reg::first_port);

        this->settle_line();

        return value;
    }

    void uefi_serial_port::write_byte(const uint16_t port, const uint8_t value)
    {
        this->bring_up(this->bus.now());
        this->write_register(port - reg::first_port, value);
        this->look_for_break();
        this->look_at_modem();
        this->settle_line();
    }

    uint8_t uefi_serial_port::read_register(const uint16_t offset)
    {
        const auto shows_divisor = (this->unit.line_control & reg::divisor_access) != 0;

        switch (offset)
        {
        case reg::data: {
            if (shows_divisor)
            {
                return static_cast<uint8_t>(this->unit.divisor);
            }

            if (this->receiver.empty())
            {
                return 0;
            }

            const auto byte = this->receiver.front().byte;

            this->receiver.pop_front();
            this->unit.timed_out = false;
            this->unit.receiver_used_at = this->unit.looked_after;

            return byte;
        }

        case reg::interrupt_enable:
            return shows_divisor ? static_cast<uint8_t>(this->unit.divisor >> 8) : this->unit.interrupt_enable;

        case reg::interrupt_identification: {
            const auto pending = this->pending_interrupt();

            if (pending == reg::says_transmitter_empty)
            {
                this->unit.transmitter_emptied = false;
            }

            return static_cast<uint8_t>(pending | (this->unit.fifos ? reg::says_fifos : 0));
        }

        case reg::line_control:
            return this->unit.line_control;

        case reg::modem_control:
            return this->unit.modem_control;

        case reg::line_status: {
            // A program that polls looks here, so here is where the host is listened to between the stretches of the
            // run.
            if (this->receiver.empty() && this->from_host.empty())
            {
                this->listen(this->unit.looked_after);
            }

            const auto status = this->line_status();

            this->unit.overrun = false;

            if (!this->receiver.empty())
            {
                this->receiver.front().errors = 0;
            }

            return status;
        }

        case reg::modem_status:
            return static_cast<uint8_t>(this->unit.modem_lines | std::exchange(this->unit.modem_changes, uint8_t{0}));

        default:
            return this->unit.scratch;
        }
    }

    void uefi_serial_port::control_fifos(const uint8_t value)
    {
        const auto enabled = (value & reg::fifos_enabled) != 0;
        const auto switched = std::exchange(this->unit.fifos, enabled) != enabled;

        if (switched || (enabled && (value & reg::clear_receiver) != 0))
        {
            this->receiver.clear();
            this->unit.timed_out = false;
        }

        if ((switched || (enabled && (value & reg::clear_transmitter) != 0)) && !this->transmitter.empty())
        {
            this->transmitter.clear();
            this->unit.transmitter_emptied = true;
        }

        if (enabled)
        {
            this->unit.trigger_level = reg::trigger_levels.at(value >> reg::trigger_shift);
        }
    }

    void uefi_serial_port::write_register(const uint16_t offset, const uint8_t value)
    {
        const auto writes_divisor = (this->unit.line_control & reg::divisor_access) != 0;
        const auto now = this->unit.looked_after;

        switch (offset)
        {
        case reg::data: {
            if (writes_divisor)
            {
                this->unit.divisor = static_cast<uint16_t>((this->unit.divisor & 0xFF00) | value);
                break;
            }

            const auto bits = 5U + (this->unit.line_control & reg::character_length);
            const auto byte = static_cast<uint8_t>(value & ((1U << bits) - 1));

            this->unit.transmitter_emptied = false;

            if (this->transmitter.size() < this->capacity())
            {
                this->transmitter.push_back(byte);
            }
            else if (!this->unit.fifos)
            {
                this->transmitter.back() = byte;
            }

            this->send_next(now);
            break;
        }

        case reg::interrupt_enable: {
            if (writes_divisor)
            {
                this->unit.divisor = static_cast<uint16_t>((this->unit.divisor & 0x00FF) | (value << 8));
                break;
            }

            const auto was = std::exchange(
                this->unit.interrupt_enable, static_cast<uint8_t>(value & reg::interrupt_enable_bits)
            );

            if ((value & ~was & reg::transmitter_interrupt) != 0 && this->transmitter.empty())
            {
                this->unit.transmitter_emptied = true;
            }

            break;
        }

        case reg::fifo_control:
            this->control_fifos(value);
            break;

        case reg::line_control:
            this->unit.line_control = value;
            break;

        case reg::modem_control:
            this->unit.modem_control = value & reg::modem_control_bits;
            break;

        case reg::scratch:
            this->unit.scratch = value;
            break;

        default:
            break;
        }
    }

    void uefi_serial_port::look_for_break()
    {
        const auto breaks = this->loops() && (this->unit.line_control & reg::sends_break) != 0;

        if (std::exchange(this->unit.breaks, breaks) == breaks)
        {
            return;
        }

        this->unit.breaks_at = breaks ? std::optional{this->unit.looked_after + this->character_time()} : std::nullopt;
    }
}
