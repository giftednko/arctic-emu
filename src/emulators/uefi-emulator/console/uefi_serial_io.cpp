#include "../boot/uefi_device_path.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>

// The firmware's driver of the serial port: EFI_SERIAL_IO_PROTOCOL (UEFI 2.10, 12.8). It works on the registers of the
// port as a program would that has it for itself, and the machine's time passes while a character is on the line or is
// waited for.

namespace sogen
{
    namespace
    {
        namespace io = uefi::serial_io;
        namespace reg = uefi::uart;

        constexpr uint64_t clock_unit = 100;
        constexpr uint64_t microsecond = 1'000;
        constexpr uint64_t millisecond = 1'000'000;
        constexpr uint8_t receive_errors = reg::overrun | reg::character_errors;

        // The attributes as the port can have them, or none. What is 0 is as a serial port is by default.
        std::optional<io::mode_data> fit_attributes(io::mode_data asked)
        {
            const io::mode_data usual{};

            const auto settle = [](auto& value, const auto otherwise) {
                value = value == 0 ? otherwise : value;
            };

            settle(asked.timeout, usual.timeout);
            settle(asked.baud_rate, usual.baud_rate);
            settle(asked.receive_fifo_depth, usual.receive_fifo_depth);
            settle(asked.data_bits, usual.data_bits);
            settle(asked.parity, usual.parity);
            settle(asked.stop_bits, usual.stop_bits);

            constexpr uint64_t highest_divisor = 0xFFFF;

            const auto divisor = asked.baud_rate >= reg::fastest
                ? 1
                : (reg::fastest + asked.baud_rate - 1) / asked.baud_rate;

            // The part makes one and a half stop bits of two where a character has five bits.
            const auto wrong_stop_bits = asked.data_bits == 5 ? io::two_stop_bits : io::one_and_a_half_stop_bits;

            if (divisor > highest_divisor || asked.data_bits < 5 || asked.data_bits > 8
                || asked.parity > io::space_parity || asked.stop_bits > io::two_stop_bits
                || asked.stop_bits == wrong_stop_bits)
            {
                return std::nullopt;
            }

            asked.baud_rate = reg::fastest / divisor;

            asked.receive_fifo_depth = asked.receive_fifo_depth >= reg::fifo_size
                ? static_cast<uint32_t>(reg::fifo_size)
                : 1;

            return asked;
        }

        uint8_t line_control_of(const io::mode_data& mode)
        {
            constexpr std::array<uint8_t, 6> parities{
                0,
                0,
                reg::parity | reg::parity_even,
                reg::parity,
                reg::parity | reg::parity_stuck,
                reg::parity | reg::parity_even | reg::parity_stuck,
            };

            return static_cast<uint8_t>(
                (mode.data_bits - 5) | (mode.stop_bits != io::one_stop_bit ? reg::more_stop_bits : 0)
                | parities.at(mode.parity)
            );
        }
    }

    uint8_t uefi_emulator::impl::read_serial_port(const uint16_t offset)
    {
        return static_cast<uint8_t>(this->serial_port->read_port(reg::first_port + offset, 1));
    }

    void uefi_emulator::impl::write_serial_port(const uint16_t offset, const uint8_t value)
    {
        this->serial_port->write_port(reg::first_port + offset, 1, value);
    }

    uint8_t uefi_emulator::impl::await_serial_port(const uint16_t offset, const uint8_t bits, const uint64_t longest)
    {
        const auto end = this->machine_time() + longest;

        while (true)
        {
            // The errors in the line status are gone once it is read, so it is handed on.
            const auto status = this->read_serial_port(offset);
            const auto now = this->machine_time();

            if ((status & bits) != 0 || now >= end || this->should_stop)
            {
                return status;
            }

            // The host can send at any time.
            const auto next = std::min(this->serial_port->next_event().value_or(end), now + millisecond);
            this->advance_time(std::min(std::max(next, now + clock_unit), std::max(end, now + clock_unit)));
        }
    }

    uefi::status uefi_emulator::impl::send_to_serial_port(const std::span<const uint8_t> bytes, size_t& sent)
    {
        auto& driver = this->port_driver;
        const auto longest = this->read<io::mode_data>(driver.mode).timeout * microsecond;

        for (const auto byte : bytes)
        {
            if (driver.software_loopback)
            {
                if (driver.looped.size() >= reg::fifo_size)
                {
                    this->advance_time(this->machine_time() + longest);
                    return uefi::timeout;
                }

                driver.looped.push_back(byte);
            }
            else
            {
                if ((this->await_serial_port(reg::line_status, reg::transmitter_empty, longest)
                     & reg::transmitter_empty)
                        == 0
                    || (driver.flow_control
                        && (this->await_serial_port(reg::modem_status, reg::clear_to_send, longest)
                            & reg::clear_to_send)
                            == 0))
                {
                    return uefi::timeout;
                }

                this->write_serial_port(reg::data, byte);
            }

            ++sent;
        }

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::receive_from_serial_port(const std::span<uint8_t> bytes, size_t& received)
    {
        auto& driver = this->port_driver;
        const auto longest = this->read<io::mode_data>(driver.mode).timeout * microsecond;

        for (auto& byte : bytes)
        {
            if (driver.software_loopback)
            {
                if (driver.looped.empty())
                {
                    this->advance_time(this->machine_time() + longest);
                    return uefi::timeout;
                }

                byte = driver.looped.front();
                driver.looped.pop_front();
            }
            else
            {
                const auto status = this->await_serial_port(reg::line_status, reg::data_ready, longest);

                if ((status & reg::data_ready) == 0)
                {
                    return uefi::timeout;
                }

                byte = this->read_serial_port(reg::data);

                if ((status & receive_errors) != 0)
                {
                    return uefi::device_error;
                }
            }

            ++received;
        }

        return uefi::success;
    }

    void uefi_emulator::impl::set_up_serial_port(const uefi::serial_io::mode_data& mode)
    {
        // What is on its way out leaves with the attributes it was sent with.
        (void)this->await_serial_port(reg::line_status, reg::transmitter_idle, millisecond * 10);

        const auto divisor = reg::fastest / mode.baud_rate;

        this->write_serial_port(reg::line_control, reg::divisor_access);
        this->write_serial_port(reg::data, static_cast<uint8_t>(divisor));
        this->write_serial_port(reg::interrupt_enable, static_cast<uint8_t>(divisor >> 8));
        this->write_serial_port(reg::line_control, line_control_of(mode));

        const auto& driver = this->port_driver;
        this->write(driver.mode, mode);
        this->write<uint64_t>(driver.node + io::node_baud_rate, mode.baud_rate);
        this->write<uint8_t>(driver.node + io::node_data_bits, static_cast<uint8_t>(mode.data_bits));
        this->write<uint8_t>(driver.node + io::node_parity, static_cast<uint8_t>(mode.parity));
        this->write<uint8_t>(driver.node + io::node_stop_bits, static_cast<uint8_t>(mode.stop_bits));
    }

    void uefi_emulator::impl::register_serial_port_services(std::map<std::string_view, handler>& handlers)
    {
        handlers["Reset"] = [this](call&) {
            auto& driver = this->port_driver;
            driver.software_loopback = false;
            driver.flow_control = false;
            driver.looped.clear();

            this->write_serial_port(reg::modem_control, reg::terminal_ready | reg::request_to_send);
            this->write_serial_port(reg::interrupt_enable, 0);

            this->write_serial_port(
                reg::fifo_control, reg::fifos_enabled | reg::clear_receiver | reg::clear_transmitter
            );

            // The mode lies in the program's memory, and is what the program has made of it.
            this->set_up_serial_port(fit_attributes(this->read<io::mode_data>(driver.mode)).value_or(io::mode_data{}));

            return uefi::success;
        };

        // SetAttributes(This, BaudRate, ReceiveFifoDepth, Timeout, Parity, DataBits, StopBits)
        handlers["SetAttributes"] = [this](call& c) {
            const auto mode = fit_attributes({
                .timeout = c.arg<uint32_t>(3),
                .baud_rate = c.arg(1),
                .receive_fifo_depth = c.arg<uint32_t>(2),
                .data_bits = c.arg<uint8_t>(5),
                .parity = c.arg<uint32_t>(4),
                .stop_bits = c.arg<uint32_t>(6),
            });

            if (!mode)
            {
                return uefi::invalid_parameter;
            }

            this->set_up_serial_port(*mode);

            return uefi::success;
        };

        handlers["SetControl"] = [this](call& c) {
            const auto control = c.arg<uint32_t>(1);

            if ((control & ~io::settable) != 0)
            {
                return uefi::unsupported;
            }

            // The two lines have the same bits in the register.
            const auto lines = control & (io::terminal_ready | io::request_to_send);

            this->write_serial_port(
                reg::modem_control,
                static_cast<uint8_t>(lines | ((control & io::hardware_loopback) != 0 ? reg::loopback : 0))
            );

            this->port_driver.software_loopback = (control & io::software_loopback) != 0;
            this->port_driver.flow_control = (control & io::flow_control) != 0;

            return uefi::success;
        };

        handlers["GetControl"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            // The lines of the modem have the same bits in the register as well.
            constexpr uint32_t modem_lines = io::clear_to_send | io::data_set_ready | io::ring | io::carrier;

            const auto& driver = this->port_driver;
            const auto line = this->read_serial_port(reg::line_status);
            const auto modem = this->read_serial_port(reg::modem_control);
            const auto has_input = driver.software_loopback ? !driver.looped.empty() : (line & reg::data_ready) != 0;

            const auto when = [](const bool is_so, const uint32_t bit) {
                return is_so ? bit : 0;
            };

            this->write<uint32_t>(
                c.arg(1),
                (this->read_serial_port(reg::modem_status) & modem_lines)
                    | (modem & (io::terminal_ready | io::request_to_send))
                    | when((modem & reg::loopback) != 0, io::hardware_loopback)
                    | when(driver.software_loopback, io::software_loopback)
                    | when(driver.flow_control, io::flow_control) | when(!has_input, io::input_empty)
                    | when((line & reg::transmitter_idle) != 0, io::output_empty)
            );

            return uefi::success;
        };

        // Write(This, BufferSize, Buffer) and Read(This, BufferSize, Buffer)
        handlers["Write"] = [this](call& c) {
            const auto size = c.arg(1) != 0 ? this->read<uint64_t>(c.arg(1)) : 0;

            if (c.arg(1) == 0 || (size != 0 && c.arg(2) == 0))
            {
                return uefi::device_error;
            }

            size_t sent{};
            auto result = uefi::success;

            // A piece at a time: how much there is, is for the program to say.
            std::array<uint8_t, 0x1000> piece{};

            for (uint64_t at = 0; at < size && result == uefi::success; at = sent)
            {
                const auto part = std::span{piece}.first(
                    static_cast<size_t>(std::min<uint64_t>(size - at, piece.size()))
                );

                this->read_memory(c.arg(2) + at, part.data(), part.size());
                result = this->send_to_serial_port(part, sent);
            }

            this->write<uint64_t>(c.arg(1), sent);

            return result;
        };

        handlers["Read"] = [this](call& c) {
            const auto size = c.arg(1) != 0 ? this->read<uint64_t>(c.arg(1)) : 0;

            if (c.arg(1) == 0 || (size != 0 && c.arg(2) == 0))
            {
                return uefi::device_error;
            }

            size_t received{};
            auto result = uefi::success;
            std::array<uint8_t, 0x1000> piece{};

            for (uint64_t at = 0; at < size && result == uefi::success; at = received)
            {
                const auto part = std::span{piece}.first(
                    static_cast<size_t>(std::min<uint64_t>(size - at, piece.size()))
                );

                result = this->receive_from_serial_port(part, received);
                this->write_memory(c.arg(2) + at, part.data(), static_cast<size_t>(received - at));
            }

            this->write<uint64_t>(c.arg(1), received);

            return result;
        };
    }

    void uefi_emulator::impl::build_serial_port()
    {
        auto& driver = this->port_driver;
        const auto path = uefi::text_to_device_path(u"PciRoot(0x0)/Pci(0x1F,0x0)/Serial(0x0)/Uart(115200,8,N,1)");
        uint64_t port{};
        const auto path_place = this->install_device_path(port, path);

        driver.node = path_place + path.size() - io::node_size;
        driver.mode = this->allocate_firmware(sizeof(io::mode_data));
        this->write(driver.mode, io::mode_data{});

        const auto protocol = this->allocate_firmware(io::size);
        std::map<std::string_view, handler> handlers{};

        this->register_serial_port_services(handlers);
        this->write<uint32_t>(protocol, io::revision_value);
        this->fill_table(protocol, io::first_service, "SerialIo", io::names, handlers);
        this->write<uint64_t>(protocol + io::mode, driver.mode);

        if (this->settings.serial_console)
        {
            const auto type = this->allocate_firmware(sizeof(uefi::guid));
            this->write(type, uefi::guids::serial_terminal);
            this->write<uint64_t>(protocol + io::device_type, type);
        }

        this->install_protocol(port, uefi::guids::serial_io, protocol);
    }

    uint64_t uefi_emulator::impl::install_device_path(uint64_t& handle, const std::span<const std::byte> nodes)
    {
        constexpr std::array<uint8_t, 4> end{uefi::device_path::type_end, uefi::device_path::subtype_end_entire, 4, 0};
        const auto place = this->allocate_firmware(nodes.size() + end.size());

        this->emu.write_memory(place, nodes.data(), nodes.size());
        this->emu.write_memory(place + nodes.size(), end.data(), end.size());
        this->install_protocol(handle, uefi::guids::device_path, place);

        return place;
    }
}
