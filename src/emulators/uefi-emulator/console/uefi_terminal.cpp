#include "../boot/uefi_device_path.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>

// The firmware's console on a terminal at the other end of the serial port: what is written to the console goes there
// too, with the sequences of a VT100 that knows colours and UTF-8, and the keys that are pressed there are keys of the
// console.

namespace sogen
{
    namespace
    {
        namespace reg = uefi::uart;

        constexpr uint64_t clock_unit = 100;
        constexpr uint64_t millisecond = 1'000'000;

        // A sequence that stands for a key arrives in one go. An escape with nothing behind it for so long is the key
        // itself.
        constexpr uint64_t longest_pause = 50 * millisecond;

        constexpr char escape = '\033';
        constexpr char deletes = '\x7F';
        constexpr uint16_t delete_scan = 0x08;
        constexpr uint16_t escape_scan = 0x17;

        // What follows the escape.
        struct key_sequence
        {
            std::string_view bytes{};
            uint16_t scan{};
        };

        // Those of the VT220 and of xterm, and the short ones of VT-UTF8 (SPCR's terminal type 2), with their scan
        // codes (UEFI 2.10, table 12.2).
        constexpr std::array key_sequences{
            key_sequence{"[A", 0x01},   key_sequence{"[B", 0x02},   key_sequence{"[C", 0x03},
            key_sequence{"[D", 0x04},   key_sequence{"OA", 0x01},   key_sequence{"OB", 0x02},
            key_sequence{"OC", 0x03},   key_sequence{"OD", 0x04},   key_sequence{"[H", 0x05},
            key_sequence{"[F", 0x06},   key_sequence{"OH", 0x05},   key_sequence{"OF", 0x06},
            key_sequence{"[1~", 0x05},  key_sequence{"[4~", 0x06},  key_sequence{"[2~", 0x07},
            key_sequence{"[3~", 0x08},  key_sequence{"[5~", 0x09},  key_sequence{"[6~", 0x0A},
            key_sequence{"OP", 0x0B},   key_sequence{"OQ", 0x0C},   key_sequence{"OR", 0x0D},
            key_sequence{"OS", 0x0E},   key_sequence{"[11~", 0x0B}, key_sequence{"[12~", 0x0C},
            key_sequence{"[13~", 0x0D}, key_sequence{"[14~", 0x0E}, key_sequence{"[15~", 0x0F},
            key_sequence{"[17~", 0x10}, key_sequence{"[18~", 0x11}, key_sequence{"[19~", 0x12},
            key_sequence{"[20~", 0x13}, key_sequence{"[21~", 0x14}, key_sequence{"[23~", 0x15},
            key_sequence{"[24~", 0x16}, key_sequence{"h", 0x05},    key_sequence{"k", 0x06},
            key_sequence{"+", 0x07},    key_sequence{"-", 0x08},    key_sequence{"?", 0x09},
            key_sequence{"/", 0x0A},    key_sequence{"1", 0x0B},    key_sequence{"2", 0x0C},
            key_sequence{"3", 0x0D},    key_sequence{"4", 0x0E},    key_sequence{"5", 0x0F},
            key_sequence{"6", 0x10},    key_sequence{"7", 0x11},    key_sequence{"8", 0x12},
            key_sequence{"9", 0x13},    key_sequence{"0", 0x14},    key_sequence{"!", 0x15},
            key_sequence{"@", 0x16},
        };

        struct terminal_key
        {
            uint16_t scan{};
            char16_t character{};
        };

        // How many bytes a character of UTF-8 has by its first one, or 0 for what is none.
        size_t length_of_character(const char first)
        {
            const auto byte = static_cast<uint8_t>(first);

            if (byte < 0x80)
            {
                return 1;
            }

            return byte >= 0xC2 && byte < 0xE0 ? 2 : (byte >= 0xE0 && byte < 0xF0 ? 3 : 0);
        }

        char16_t character_of(const std::string_view bytes)
        {
            if (bytes.size() == 1)
            {
                return static_cast<char16_t>(bytes.front());
            }

            uint32_t value = static_cast<uint8_t>(bytes.front()) & (bytes.size() == 2 ? 0x1F : 0x0F);

            for (const auto byte : bytes.substr(1))
            {
                value = value << 6 | (static_cast<uint8_t>(byte) & 0x3F);
            }

            return static_cast<char16_t>(value);
        }

        // Takes the next key off the front of what has come. Nothing when more of it is still to come, which is over
        // when `ended` says so.
        std::optional<terminal_key> take_key_of_terminal(std::string& bytes, const bool ended)
        {
            while (!bytes.empty())
            {
                if (bytes.front() == escape)
                {
                    const auto rest = std::string_view{bytes}.substr(1);

                    const auto whole = std::ranges::find_if(key_sequences, [&](const key_sequence& one) {
                        return rest.starts_with(one.bytes);
                    });

                    if (whole != key_sequences.end())
                    {
                        bytes.erase(0, 1 + whole->bytes.size());
                        return terminal_key{.scan = whole->scan};
                    }

                    if (!ended && std::ranges::any_of(key_sequences, [&](const key_sequence& one) {
                            return one.bytes.starts_with(rest);
                        }))
                    {
                        return std::nullopt;
                    }

                    bytes.erase(0, 1);

                    return terminal_key{.scan = escape_scan};
                }

                const auto length = length_of_character(bytes.front());

                if (length > bytes.size() && !ended)
                {
                    return std::nullopt;
                }

                if (length == 0 || length > bytes.size())
                {
                    bytes.erase(0, 1);
                    continue;
                }

                const auto character = character_of(std::string_view{bytes}.substr(0, length));
                const auto is_delete = bytes.front() == deletes;

                bytes.erase(0, length);

                if (is_delete)
                {
                    return terminal_key{.scan = delete_scan};
                }

                if (character != 0)
                {
                    return terminal_key{.character = character};
                }
            }

            return std::nullopt;
        }

        // The colours of a console are numbered blue, green, red, and those of a terminal red, green, blue.
        constexpr std::array<char, 8> terminal_colors{'0', '4', '2', '6', '1', '5', '3', '7'};
    }

    void uefi_emulator::impl::build_terminal(const uint64_t extended_in)
    {
        if (!this->settings.serial_console)
        {
            return;
        }

        this->install_device_path(
            this->terminal_handle,
            uefi::text_to_device_path(u"PciRoot(0x0)/Pci(0x1F,0x0)/Serial(0x0)/Uart(115200,8,N,1)/VenUtf8()")
        );

        this->install_protocol(this->terminal_handle, uefi::guids::simple_text_input, this->console_in);
        this->install_protocol(this->terminal_handle, uefi::guids::simple_text_input_ex, extended_in);
        this->install_protocol(this->terminal_handle, uefi::guids::simple_text_output, this->console_out);
    }

    // --[ What the console shows ]------------------------------------------------------------------------------------

    void uefi_emulator::impl::show_on_terminal(const std::string_view bytes)
    {
        if (!this->settings.serial_console || this->exited_boot_services)
        {
            return;
        }

        size_t sent{};
        (void)this->send_to_serial_port({reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()}, sent);
    }

    void uefi_emulator::impl::clear_terminal()
    {
        this->show_on_terminal("\033[2J\033[H");
    }

    void uefi_emulator::impl::color_terminal(const uint32_t attribute)
    {
        constexpr uint32_t bright = 0x08;
        std::string sequence{"\033[0;"};

        sequence += (attribute & bright) != 0 ? "1;3" : "3";
        sequence += terminal_colors.at(attribute & 7);
        sequence += ";4";
        sequence += terminal_colors.at((attribute >> 4) & 7);

        this->show_on_terminal(sequence + "m");
    }

    void uefi_emulator::impl::move_on_terminal(const uint64_t column, const uint64_t row)
    {
        this->show_on_terminal("\033[" + std::to_string(row + 1) + ";" + std::to_string(column + 1) + "H");
    }

    // --[ What is typed there ]---------------------------------------------------------------------------------------

    bool uefi_emulator::impl::terminal_can_type() const
    {
        return this->settings.serial_console && !this->exited_boot_services && this->settings.serial
            && this->settings.serial->may_send();
    }

    void uefi_emulator::impl::read_terminal_keys()
    {
        if (!this->settings.serial_console || this->exited_boot_services)
        {
            return;
        }

        auto& typed = this->terminal;
        const auto now = this->machine_time();

        for (auto status = this->read_serial_port(reg::line_status); (status & reg::data_ready) != 0;
             status = this->read_serial_port(reg::line_status))
        {
            typed.bytes.push_back(static_cast<char>(this->read_serial_port(reg::data)));
            typed.last_at = now;
        }

        const auto ended = now >= typed.last_at + longest_pause;

        while (const auto pressed = take_key_of_terminal(typed.bytes, ended))
        {
            auto key = this->console_keys.state();
            key.scan = pressed->scan;
            key.character = pressed->character;
            this->take_key(key);
        }
    }

    std::optional<uint64_t> uefi_emulator::impl::next_terminal_event() const
    {
        if (!this->settings.serial_console || this->exited_boot_services)
        {
            return std::nullopt;
        }

        auto next = this->serial_port->next_event();

        if (!this->terminal.bytes.empty())
        {
            const auto ends = this->terminal.last_at + longest_pause;
            next = std::min(next.value_or(ends), ends);
        }

        return next ? std::optional{std::max(*next, this->machine_time() + clock_unit)} : std::nullopt;
    }
}
