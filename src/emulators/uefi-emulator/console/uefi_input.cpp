#include "../uefi_internal.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <ranges>
#include <thread>

// The keyboard and the mouse of the machine: the keyboard controller of a PC behind its two ports, on its first port
// a keyboard that sends the codes of its keys in the second set, as a PS/2 keyboard does, and on its second a PS/2
// mouse, which is one with a wheel once a driver has asked it to be. What is done at them comes from the run's
// settings, each input when the program has run for its number of instructions, or from the host while the run goes
// on. While the boot services are there, the firmware reads the keyboard for its console.

namespace sogen
{
    namespace
    {
        namespace reg = uefi::input;

        constexpr uint64_t millisecond = 1'000'000;

        struct key
        {
            std::string_view name{};
            uint8_t first_set{};
            uint8_t second_set{};

            // The code comes behind 0xE0.
            bool extended{};
            char16_t plain{};
            char16_t shifted{};

            // The scan code EFI has for a key that is no character.
            uint16_t scan{};
        };

        constexpr std::array keys{
            key{"esc", 0x01, 0x76, false, 0, 0, 0x17},
            key{"1", 0x02, 0x16, false, u'1', u'!'},
            key{"2", 0x03, 0x1E, false, u'2', u'@'},
            key{"3", 0x04, 0x26, false, u'3', u'#'},
            key{"4", 0x05, 0x25, false, u'4', u'$'},
            key{"5", 0x06, 0x2E, false, u'5', u'%'},
            key{"6", 0x07, 0x36, false, u'6', u'^'},
            key{"7", 0x08, 0x3D, false, u'7', u'&'},
            key{"8", 0x09, 0x3E, false, u'8', u'*'},
            key{"9", 0x0A, 0x46, false, u'9', u'('},
            key{"0", 0x0B, 0x45, false, u'0', u')'},
            key{"minus", 0x0C, 0x4E, false, u'-', u'_'},
            key{"equals", 0x0D, 0x55, false, u'=', u'+'},
            key{"backspace", 0x0E, 0x66, false, u'\b', u'\b'},
            key{"tab", 0x0F, 0x0D, false, u'\t', u'\t'},
            key{"q", 0x10, 0x15, false, u'q', u'Q'},
            key{"w", 0x11, 0x1D, false, u'w', u'W'},
            key{"e", 0x12, 0x24, false, u'e', u'E'},
            key{"r", 0x13, 0x2D, false, u'r', u'R'},
            key{"t", 0x14, 0x2C, false, u't', u'T'},
            key{"y", 0x15, 0x35, false, u'y', u'Y'},
            key{"u", 0x16, 0x3C, false, u'u', u'U'},
            key{"i", 0x17, 0x43, false, u'i', u'I'},
            key{"o", 0x18, 0x44, false, u'o', u'O'},
            key{"p", 0x19, 0x4D, false, u'p', u'P'},
            key{"lbracket", 0x1A, 0x54, false, u'[', u'{'},
            key{"rbracket", 0x1B, 0x5B, false, u']', u'}'},
            key{"enter", 0x1C, 0x5A, false, u'\r', u'\r'},
            key{"lctrl", 0x1D, 0x14, false},
            key{"a", 0x1E, 0x1C, false, u'a', u'A'},
            key{"s", 0x1F, 0x1B, false, u's', u'S'},
            key{"d", 0x20, 0x23, false, u'd', u'D'},
            key{"f", 0x21, 0x2B, false, u'f', u'F'},
            key{"g", 0x22, 0x34, false, u'g', u'G'},
            key{"h", 0x23, 0x33, false, u'h', u'H'},
            key{"j", 0x24, 0x3B, false, u'j', u'J'},
            key{"k", 0x25, 0x42, false, u'k', u'K'},
            key{"l", 0x26, 0x4B, false, u'l', u'L'},
            key{"semicolon", 0x27, 0x4C, false, u';', u':'},
            key{"quote", 0x28, 0x52, false, u'\'', u'"'},
            key{"grave", 0x29, 0x0E, false, u'`', u'~'},
            key{"lshift", 0x2A, 0x12, false},
            key{"backslash", 0x2B, 0x5D, false, u'\\', u'|'},
            key{"z", 0x2C, 0x1A, false, u'z', u'Z'},
            key{"x", 0x2D, 0x22, false, u'x', u'X'},
            key{"c", 0x2E, 0x21, false, u'c', u'C'},
            key{"v", 0x2F, 0x2A, false, u'v', u'V'},
            key{"b", 0x30, 0x32, false, u'b', u'B'},
            key{"n", 0x31, 0x31, false, u'n', u'N'},
            key{"m", 0x32, 0x3A, false, u'm', u'M'},
            key{"comma", 0x33, 0x41, false, u',', u'<'},
            key{"period", 0x34, 0x49, false, u'.', u'>'},
            key{"slash", 0x35, 0x4A, false, u'/', u'?'},
            key{"rshift", 0x36, 0x59, false},
            key{"kpstar", 0x37, 0x7C, false, u'*', u'*'},
            key{"lalt", 0x38, 0x11, false},
            key{"space", 0x39, 0x29, false, u' ', u' '},
            key{"capslock", 0x3A, 0x58, false},
            key{"f1", 0x3B, 0x05, false, 0, 0, 0x0B},
            key{"f2", 0x3C, 0x06, false, 0, 0, 0x0C},
            key{"f3", 0x3D, 0x04, false, 0, 0, 0x0D},
            key{"f4", 0x3E, 0x0C, false, 0, 0, 0x0E},
            key{"f5", 0x3F, 0x03, false, 0, 0, 0x0F},
            key{"f6", 0x40, 0x0B, false, 0, 0, 0x10},
            key{"f7", 0x41, 0x83, false, 0, 0, 0x11},
            key{"f8", 0x42, 0x0A, false, 0, 0, 0x12},
            key{"f9", 0x43, 0x01, false, 0, 0, 0x13},
            key{"f10", 0x44, 0x09, false, 0, 0, 0x14},
            key{"numlock", 0x45, 0x77, false},
            key{"scrolllock", 0x46, 0x7E, false},
            key{"kp7", 0x47, 0x6C, false, u'7', u'7', 0x05},
            key{"kp8", 0x48, 0x75, false, u'8', u'8', 0x01},
            key{"kp9", 0x49, 0x7D, false, u'9', u'9', 0x09},
            key{"kpminus", 0x4A, 0x7B, false, u'-', u'-'},
            key{"kp4", 0x4B, 0x6B, false, u'4', u'4', 0x04},
            key{"kp5", 0x4C, 0x73, false, u'5', u'5'},
            key{"kp6", 0x4D, 0x74, false, u'6', u'6', 0x03},
            key{"kpplus", 0x4E, 0x79, false, u'+', u'+'},
            key{"kp1", 0x4F, 0x69, false, u'1', u'1', 0x06},
            key{"kp2", 0x50, 0x72, false, u'2', u'2', 0x02},
            key{"kp3", 0x51, 0x7A, false, u'3', u'3', 0x0A},
            key{"kp0", 0x52, 0x70, false, u'0', u'0', 0x07},
            key{"kpperiod", 0x53, 0x71, false, u'.', u'.', 0x08},
            key{"f11", 0x57, 0x78, false, 0, 0, 0x15},
            key{"f12", 0x58, 0x07, false, 0, 0, 0x16},
            key{"kpenter", 0x1C, 0x5A, true, u'\r', u'\r'},
            key{"rctrl", 0x1D, 0x14, true},
            key{"kpslash", 0x35, 0x4A, true, u'/', u'/'},
            key{"printscreen", 0x37, 0x7C, true},
            key{"ralt", 0x38, 0x11, true},
            key{"home", 0x47, 0x6C, true, 0, 0, 0x05},
            key{"up", 0x48, 0x75, true, 0, 0, 0x01},
            key{"pgup", 0x49, 0x7D, true, 0, 0, 0x09},
            key{"left", 0x4B, 0x6B, true, 0, 0, 0x04},
            key{"right", 0x4D, 0x74, true, 0, 0, 0x03},
            key{"end", 0x4F, 0x69, true, 0, 0, 0x06},
            key{"down", 0x50, 0x72, true, 0, 0, 0x02},
            key{"pgdn", 0x51, 0x7A, true, 0, 0, 0x0A},
            key{"insert", 0x52, 0x70, true, 0, 0, 0x07},
            key{"delete", 0x53, 0x71, true, 0, 0, 0x08},
            key{"lwin", 0x5B, 0x1F, true},
            key{"rwin", 0x5C, 0x27, true},
            key{"menu", 0x5D, 0x2F, true},
        };

        constexpr std::array<std::pair<std::string_view, std::string_view>, 10> other_names{
            {
                {"ctrl", "lctrl"},
                {"shift", "lshift"},
                {"alt", "lalt"},
                {"win", "lwin"},
                {"escape", "esc"},
                {"return", "enter"},
                {"del", "delete"},
                {"ins", "insert"},
                {"pageup", "pgup"},
                {"pagedown", "pgdn"},
            },
        };

        // What the controller makes of a code of the second set where it translates: the code of the first set (IBM
        // Personal Computer AT Technical Reference, the keyboard controller's translation).
        constexpr std::array<uint8_t, 0x80> first_set_of{
            0xFF, 0x43, 0x41, 0x3F, 0x3D, 0x3B, 0x3C, 0x58, 0x64, 0x44, 0x42, 0x40, 0x3E, 0x0F, 0x29, 0x59,
            0x65, 0x38, 0x2A, 0x70, 0x1D, 0x10, 0x02, 0x5A, 0x66, 0x71, 0x2C, 0x1F, 0x1E, 0x11, 0x03, 0x5B,
            0x67, 0x2E, 0x2D, 0x20, 0x12, 0x05, 0x04, 0x5C, 0x68, 0x39, 0x2F, 0x21, 0x14, 0x13, 0x06, 0x5D,
            0x69, 0x31, 0x30, 0x23, 0x22, 0x15, 0x07, 0x5E, 0x6A, 0x72, 0x32, 0x24, 0x16, 0x08, 0x09, 0x5F,
            0x6B, 0x33, 0x25, 0x17, 0x18, 0x0B, 0x0A, 0x60, 0x6C, 0x34, 0x35, 0x26, 0x27, 0x19, 0x0C, 0x61,
            0x6D, 0x73, 0x28, 0x74, 0x1A, 0x0D, 0x62, 0x6E, 0x3A, 0x36, 0x1C, 0x1B, 0x75, 0x2B, 0x63, 0x76,
            0x55, 0x56, 0x77, 0x78, 0x79, 0x7A, 0x0E, 0x7B, 0x7C, 0x4F, 0x7D, 0x4B, 0x47, 0x7E, 0x7F, 0x6F,
            0x52, 0x53, 0x50, 0x4C, 0x4D, 0x48, 0x01, 0x45, 0x57, 0x4E, 0x51, 0x4A, 0x37, 0x49, 0x46, 0x54,
        };

        constexpr uint8_t translated(const uint8_t code)
        {
            constexpr uint8_t seventh_function_key = 0x83;
            constexpr uint8_t system_request = 0x84;

            if (code < first_set_of.size())
            {
                return first_set_of[code];
            }

            return code == seventh_function_key ? uint8_t{0x41} : code == system_request ? uint8_t{0x54} : code;
        }

        // The table of the keys and the table of the controller say the same of every key.
        static_assert(std::ranges::all_of(keys, [](const key& entry) {
            return translated(entry.second_set) == entry.first_set;
        }));

        constexpr std::optional<size_t> find_key(std::string_view name)
        {
            for (const auto& [other, own] : other_names)
            {
                if (name == other)
                {
                    name = own;
                }
            }

            const auto found = std::ranges::find(keys, name, &key::name);

            return found == keys.end() ? std::nullopt
                                       : std::optional<size_t>{static_cast<size_t>(found - keys.begin())};
        }

        constexpr auto left_shift_key = *find_key("lshift");

        namespace ex = uefi::text_input_ex;

        constexpr std::array<std::pair<size_t, uint32_t>, 9> shift_keys{
            {
                {*find_key("lshift"), ex::left_shift},
                {*find_key("rshift"), ex::right_shift},
                {*find_key("lctrl"), ex::left_control},
                {*find_key("rctrl"), ex::right_control},
                {*find_key("lalt"), ex::left_alt},
                {*find_key("ralt"), ex::right_alt},
                {*find_key("lwin"), ex::left_logo},
                {*find_key("rwin"), ex::right_logo},
                {*find_key("menu"), ex::menu},
            },
        };

        constexpr std::array<std::pair<size_t, uint8_t>, 3> lock_keys_of_the_board{
            {
                {*find_key("scrolllock"), ex::scroll_lock},
                {*find_key("numlock"), ex::num_lock},
                {*find_key("capslock"), ex::caps_lock},
            },
        };

        // The codes of the number pad in the first set, from 7 to the period.
        constexpr uint8_t first_pad_key = 0x47;
        constexpr uint8_t last_pad_key = 0x53;

        // The keys a chord names, with a plus between them.
        std::vector<size_t> keys_of(std::string_view chord)
        {
            std::vector<size_t> result{};

            while (!chord.empty())
            {
                const auto plus = chord.find('+', 1);
                const auto name = chord.substr(0, plus);
                const auto found = find_key(name);

                if (!found)
                {
                    throw std::runtime_error("The keyboard has no key \"" + std::string{name} + "\"");
                }

                result.push_back(*found);
                chord.remove_prefix(plus == std::string_view::npos ? chord.size() : plus + 1);
            }

            if (result.empty())
            {
                throw std::runtime_error("An input of keys names no key");
            }

            return result;
        }

        // The key that types a character, and whether shift is held for it.
        std::optional<std::pair<size_t, bool>> key_for(const char character)
        {
            const auto wanted = character == '\n' ? u'\r'
                                                  : static_cast<char16_t>(static_cast<unsigned char>(character));

            for (size_t i = 0; i < keys.size(); ++i)
            {
                if (!keys[i].extended && keys[i].plain != 0 && (keys[i].plain == wanted || keys[i].shifted == wanted))
                {
                    return std::pair{i, keys[i].plain != wanted};
                }
            }

            return std::nullopt;
        }

        std::optional<uint8_t> button_of(const std::string_view name)
        {
            if (name == "left")
            {
                return reg::left_button;
            }

            if (name == "right")
            {
                return reg::right_button;
            }

            return name == "middle" ? std::optional<uint8_t>{reg::middle_button} : std::nullopt;
        }

        void check_input(const uefi_input& action)
        {
            using kind = uefi_input::kind;

            switch (action.what)
            {
            case kind::chord:
            case kind::key_down:
            case kind::key_up:
                keys_of(action.keys);
                break;

            case kind::text:
                for (const auto character : action.keys)
                {
                    if (!key_for(character))
                    {
                        throw std::runtime_error(
                            "No key of the keyboard types the character with the code "
                            + std::to_string(static_cast<unsigned char>(character))
                        );
                    }
                }

                break;

            case kind::click:
            case kind::button_down:
            case kind::button_up:
                if (!button_of(action.keys))
                {
                    throw std::runtime_error(
                        "The mouse has no button \"" + action.keys + "\": it has left, right and middle"
                    );
                }

                break;

            case kind::move:
            case kind::wheel:
                break;

            case kind::power:
                if (!action.keys.empty())
                {
                    throw std::runtime_error(
                        "The power button is pressed, and with nothing: \"" + action.keys + "\" is too much"
                    );
                }

                break;
            }
        }

        // The delay and the period of a held key, as the keyboard's command for them counts: a quarter of a second
        // and its multiples, and 1/240 of a second times a number of two parts.
        uint64_t repeat_delay(const uint8_t rate)
        {
            return (uint64_t{(rate >> 5) & 3U} + 1) * 250 * millisecond;
        }

        uint64_t repeat_period(const uint8_t rate)
        {
            constexpr uint64_t unit = 4'166'667;
            return (8 + (rate & 7U)) * (uint64_t{1} << ((rate >> 3) & 3U)) * unit;
        }

        // What a mouse says of itself: the buttons with the signs, the two movements, and the wheel where it has one.
        // A movement of more than a byte holds goes into what it says next.
        std::vector<uint8_t> take_report(uefi_emulator::impl::mouse_device& mouse)
        {
            constexpr int32_t furthest = 255;

            const auto right = std::clamp(mouse.right, -furthest, furthest);
            const auto up = std::clamp(mouse.up, -furthest, furthest);

            mouse.right -= right;
            mouse.up -= up;

            std::vector<uint8_t> report{
                static_cast<uint8_t>(
                    reg::report_mark | mouse.buttons | (right < 0 ? reg::moved_left : 0)
                    | (up < 0 ? reg::moved_down : 0)
                ),
                static_cast<uint8_t>(right),
                static_cast<uint8_t>(up),
            };

            if (mouse.identity == reg::wheel_mouse)
            {
                const auto turned = std::clamp(mouse.turned, -8, 7);
                mouse.turned -= turned;
                report.push_back(static_cast<uint8_t>(turned));
            }
            else
            {
                mouse.turned = 0;
            }

            return report;
        }

        template <typename T>
        std::optional<T> number_of(const std::string_view text)
        {
            T value{};
            const auto* end = text.data() + text.size();
            const auto [last, error] = std::from_chars(text.data(), end, value);

            return error == std::errc{} && last == end ? std::optional<T>{value} : std::nullopt;
        }

        std::string_view take_word(std::string_view& text)
        {
            text.remove_prefix(std::min(text.find_first_not_of(' '), text.size()));

            const auto word = text.substr(0, text.find(' '));
            text.remove_prefix(word.size());

            return word;
        }
    }

    uefi_input parse_uefi_input(const std::string_view text)
    {
        using kind = uefi_input::kind;

        static constexpr std::array<std::pair<std::string_view, kind>, 10> verbs{
            {
                {"key", kind::chord},
                {"press", kind::key_down},
                {"release", kind::key_up},
                {"type", kind::text},
                {"move", kind::move},
                {"click", kind::click},
                {"button-down", kind::button_down},
                {"button-up", kind::button_up},
                {"wheel", kind::wheel},
                {"power", kind::power},
            },
        };

        const auto refuse = [text](const std::string_view why) {
            throw std::runtime_error(
                "The input \"" + std::string{text} + "\" " + std::string{why}
                + ": an input is a number of instructions or a time, what is done, and with what, as in \"80000000000 "
                  "key win+r\", \"3s key f8\" or \"82000000000 move 40 -12\""
            );
        };

        auto rest = text;
        auto when = take_word(rest);
        const auto unit = when.ends_with("ms") ? millisecond : 1000 * millisecond;
        const auto is_time = when.ends_with("s");

        when.remove_suffix(is_time ? (unit == millisecond ? 2 : 1) : 0);

        const auto at = number_of<uint64_t>(when);
        const auto verb = take_word(rest);
        const auto named = std::ranges::find(verbs, verb, &std::pair<std::string_view, kind>::first);

        if (!at || named == verbs.end())
        {
            refuse(at ? "names nothing that can be done" : "does not begin with a number");
        }

        uefi_input action{.what = named->second};

        if (is_time)
        {
            constexpr uint64_t longest = uint64_t{1} << 32;

            if (*at > longest)
            {
                refuse("is for a time no run comes to");
            }

            action.time = *at * unit;
        }
        else
        {
            action.at = *at;
        }

        if (action.what == kind::text)
        {
            // The text is all that follows the one space behind the word.
            action.keys = rest.substr(std::min<size_t>(1, rest.size()));
        }
        else if (action.what == kind::move || action.what == kind::wheel)
        {
            const auto first = number_of<int32_t>(take_word(rest));

            const auto second = action.what == kind::move ? number_of<int32_t>(take_word(rest))
                                                          : std::optional<int32_t>{0};

            if (!first || !second || !take_word(rest).empty())
            {
                refuse(
                    action.what == kind::move ? "does not say how far to the right and how far down"
                                              : "does not say how many notches"
                );
            }

            action.x = *first;
            action.y = *second;
        }
        else
        {
            action.keys = take_word(rest);

            if (!take_word(rest).empty())
            {
                refuse("has more behind it than it takes");
            }
        }

        check_input(action);

        return action;
    }

    // --[ The controller ]--------------------------------------------------------------------------------------------

    void uefi_emulator::impl::pass_input_on()
    {
        auto& unit = this->input;

        if (unit.mouse.bytes.empty())
        {
            this->report_mouse(false);
        }

        while (!unit.output)
        {
            if (!unit.keyboard.bytes.empty() && (unit.configuration & reg::keyboard_disabled) == 0)
            {
                auto byte = unit.keyboard.bytes.front();

                unit.keyboard.bytes.pop_front();

                if ((unit.configuration & reg::translation) != 0)
                {
                    // The code that says a key was let go becomes the highest bit of the key's code.
                    if (byte == reg::release_code)
                    {
                        unit.release_seen = true;
                        continue;
                    }

                    byte = static_cast<uint8_t>(
                        translated(byte) | (std::exchange(unit.release_seen, false) ? 0x80 : 0)
                    );
                }

                unit.output = byte;
                unit.output_is_mouse = false;
            }
            else if (!unit.mouse.bytes.empty() && (unit.configuration & reg::mouse_disabled) == 0)
            {
                unit.output = unit.mouse.bytes.front();
                unit.mouse.bytes.pop_front();
                unit.output_is_mouse = true;
            }
            else
            {
                break;
            }
        }

        const auto waits = unit.output.has_value();

        this->set_interrupt_level(
            reg::keyboard_line, waits && !unit.output_is_mouse && (unit.configuration & reg::keyboard_interrupts) != 0
        );

        this->set_interrupt_level(
            reg::mouse_line, waits && unit.output_is_mouse && (unit.configuration & reg::mouse_interrupts) != 0
        );
    }

    uint8_t uefi_emulator::impl::read_input_port(const uint16_t port)
    {
        auto& unit = this->input;

        if (port == reg::command_port)
        {
            return static_cast<uint8_t>(
                reg::keyboard_unlocked | (unit.output ? reg::output_full : 0)
                | (unit.output && unit.output_is_mouse ? reg::output_from_mouse : 0)
                | ((unit.configuration & reg::passed_self_test) != 0 ? reg::system_flag : 0)
                | (unit.command_written ? reg::command_written : 0)
            );
        }

        // With nothing waiting, the byte that was read last is read again.
        unit.last_output = unit.output.value_or(unit.last_output);
        unit.output.reset();
        this->set_interrupt_level(reg::keyboard_line, false);
        this->set_interrupt_level(reg::mouse_line, false);
        this->pass_input_on();

        return unit.last_output;
    }

    void uefi_emulator::impl::write_input_port(const uint16_t port, const uint8_t value)
    {
        auto& unit = this->input;

        // What the controller says itself takes the place of what waited to be read.
        const auto answer = [&](const uint8_t byte, const bool as_mouse = false) {
            this->set_interrupt_level(reg::keyboard_line, false);
            this->set_interrupt_level(reg::mouse_line, false);
            unit.output = byte;
            unit.output_is_mouse = as_mouse;
        };

        const auto pull_reset_line = [this] {
            this->reset_machine(
                "The program reset the machine at " + this->describe_address(this->emu.read_instruction_pointer())
                + ": through the reset line of the keyboard controller"
            );
        };

        if (port == reg::command_port)
        {
            unit.command_written = true;
            unit.expects = 0;

            switch (value)
            {
            case reg::read_configuration:
                answer(unit.configuration);
                break;

            case reg::write_configuration:
            case reg::write_output_lines:
            case reg::write_keyboard_output:
            case reg::write_mouse_output:
            case reg::write_to_mouse:
                unit.expects = value;
                break;

            case reg::disable_mouse:
                unit.configuration |= reg::mouse_disabled;
                break;

            case reg::enable_mouse:
                unit.configuration &= static_cast<uint8_t>(~reg::mouse_disabled);
                break;

            case reg::test_mouse_port:
            case reg::test_keyboard_port:
                answer(0);
                break;

            case reg::self_test:
                unit.configuration |= reg::passed_self_test;
                answer(reg::self_test_passed);
                break;

            case reg::disable_keyboard:
                unit.configuration |= reg::keyboard_disabled;
                break;

            case reg::enable_keyboard:
                unit.configuration &= static_cast<uint8_t>(~reg::keyboard_disabled);
                break;

            case reg::read_input_lines:
                answer(reg::keyboard_not_inhibited);
                break;

            case reg::read_output_lines:
                answer(
                    static_cast<uint8_t>(
                        reg::reset_line | reg::address_line_20 | (unit.output && !unit.output_is_mouse ? 0x10 : 0)
                        | (unit.output && unit.output_is_mouse ? 0x20 : 0)
                    )
                );

                break;

            case reg::pulse_reset:
                pull_reset_line();
                break;

            default:
                // The other pulses of the output lines leave the reset line alone.
                if (value < 0xF0 && unit.unknown_commands.insert(value).second)
                {
                    this->log.print(
                        color::dark_gray,
                        "UEFI: %s gave the keyboard controller the command 0x%X, which it does not have\n",
                        this->describe_address(this->emu.read_instruction_pointer()).c_str(),
                        value
                    );
                }

                break;
            }

            this->pass_input_on();

            return;
        }

        unit.command_written = false;

        switch (std::exchange(unit.expects, uint8_t{0}))
        {
        case reg::write_configuration:
            unit.configuration = value & reg::configuration_bits;
            break;

        case reg::write_output_lines:
            if ((value & reg::reset_line) == 0)
            {
                pull_reset_line();
            }

            break;

        case reg::write_keyboard_output:
            answer(value);
            break;

        case reg::write_mouse_output:
            answer(value, true);
            break;

        case reg::write_to_mouse:
            this->command_mouse(value);
            break;

        default:
            this->command_keyboard(value);
            break;
        }

        this->pass_input_on();
    }

    // --[ The keyboard ]----------------------------------------------------------------------------------------------

    void uefi_emulator::impl::command_keyboard(const uint8_t value)
    {
        auto& board = this->input.keyboard;

        // An answer goes out before the codes of keys that still wait.
        const auto answer = [&board](const std::initializer_list<uint8_t> bytes) {
            board.bytes.insert(board.bytes.begin(), bytes);
        };

        const auto defaults = [&board] {
            board.bytes.clear();
            board.code_set = 2;
            board.rate = keyboard_device{}.rate;
            board.held.reset();
        };

        switch (std::exchange(board.expects, uint8_t{0}))
        {
        case reg::set_lights:
            board.lights = value & 7;
            answer({reg::acknowledge});

            return;

        case reg::select_code_set:
            if (value == 0)
            {
                answer({reg::acknowledge, board.code_set});
            }
            else if (value <= 2)
            {
                board.code_set = value;
                answer({reg::acknowledge});
            }
            else
            {
                answer({reg::resend});
            }

            return;

        case reg::set_rate:
            board.rate = value & 0x7F;
            answer({reg::acknowledge});

            return;

        default:
            break;
        }

        switch (value)
        {
        case reg::set_lights:
        case reg::select_code_set:
        case reg::set_rate:
            board.expects = value;
            answer({reg::acknowledge});
            break;

        case reg::echo:
            answer({reg::echo});
            break;

        case reg::identify:
            answer({reg::acknowledge, reg::keyboard_identity[0], reg::keyboard_identity[1]});
            break;

        case reg::enable:
            board.scanning = true;
            answer({reg::acknowledge});

            this->log.info(
                "UEFI: %s has the keyboard send its keys\n",
                this->describe_address(this->emu.read_instruction_pointer()).c_str()
            );

            break;

        case reg::disable:
            defaults();
            board.scanning = false;
            answer({reg::acknowledge});
            break;

        case reg::set_defaults:
            defaults();
            answer({reg::acknowledge});
            break;

        case reg::reset:
            defaults();
            board.scanning = true;
            board.lights = 0;
            answer({reg::acknowledge, reg::test_passed});

            this->log.info(
                "UEFI: %s reset the keyboard\n", this->describe_address(this->emu.read_instruction_pointer()).c_str()
            );

            break;

        case reg::resend:
            answer({this->input.last_output});
            break;

        default:
            answer({reg::resend});
            break;
        }
    }

    void uefi_emulator::impl::press_key(const size_t key, const bool down, const bool repeated)
    {
        auto& board = this->input.keyboard;

        if (!repeated)
        {
            if (down)
            {
                board.held = key;
                board.repeats_at = this->machine_time() + repeat_delay(board.rate);
            }
            else if (board.held == key)
            {
                board.held.reset();
            }
        }

        if (!board.scanning)
        {
            return;
        }

        const auto& pressed = keys.at(key);
        std::array<uint8_t, 3> code{};
        size_t length{};

        if (pressed.extended)
        {
            code[length++] = reg::extended_code;
        }

        if (board.code_set == 1)
        {
            code[length++] = static_cast<uint8_t>(pressed.first_set | (down ? 0 : 0x80));
        }
        else
        {
            if (!down)
            {
                code[length++] = reg::release_code;
            }

            code[length++] = pressed.second_set;
        }

        // A keyboard holds sixteen bytes; a key that does not fit is lost.
        constexpr size_t room = 16;

        if (board.bytes.size() + length <= room)
        {
            board.bytes.insert(board.bytes.end(), code.begin(), code.begin() + static_cast<std::ptrdiff_t>(length));
            this->pass_input_on();
        }
    }

    // --[ The mouse ]-------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::command_mouse(const uint8_t value)
    {
        auto& mouse = this->input.mouse;

        const auto answer = [&mouse](const std::initializer_list<uint8_t> bytes) {
            mouse.bytes.insert(mouse.bytes.begin(), bytes);
        };

        const auto defaults = [&mouse] {
            const mouse_device fresh{};

            mouse.reporting = false;
            mouse.remote = false;
            mouse.wraps = false;
            mouse.scales = false;
            mouse.rate = fresh.rate;
            mouse.resolution = fresh.resolution;
            mouse.right = 0;
            mouse.up = 0;
            mouse.turned = 0;
        };

        const auto place = [this] {
            return this->describe_address(this->emu.read_instruction_pointer());
        };

        // A mouse that wraps sends back what it is sent, until it is told to stop or is reset.
        if (mouse.wraps && value != reg::reset && value != reg::end_wrap_mode)
        {
            answer({value});
            return;
        }

        switch (std::exchange(mouse.expects, uint8_t{0}))
        {
        case reg::set_rate:
            mouse.rate = value;
            mouse.last_rates = {mouse.last_rates[1], mouse.last_rates[2], value};

            if (mouse.last_rates == reg::wheel_knock && mouse.identity != reg::wheel_mouse)
            {
                mouse.identity = reg::wheel_mouse;
                this->log.info("UEFI: %s asked the mouse for its wheel\n", place().c_str());
            }

            answer({reg::acknowledge});

            return;

        case reg::set_resolution:
            mouse.resolution = value & 3;
            answer({reg::acknowledge});

            return;

        default:
            break;
        }

        switch (value)
        {
        case reg::scale_one_to_one:
        case reg::scale_two_to_one:
            mouse.scales = value == reg::scale_two_to_one;
            answer({reg::acknowledge});
            break;

        case reg::set_resolution:
        case reg::set_rate:
            mouse.expects = value;
            answer({reg::acknowledge});
            break;

        case reg::request_status:
            answer({
                reg::acknowledge,
                static_cast<uint8_t>(
                    (mouse.remote ? reg::status_remote : 0) | (mouse.reporting ? reg::status_reporting : 0)
                    | (mouse.scales ? reg::status_scaling : 0) | ((mouse.buttons & reg::left_button) != 0 ? 4 : 0)
                    | ((mouse.buttons & reg::middle_button) != 0 ? 2 : 0)
                    | ((mouse.buttons & reg::right_button) != 0 ? 1 : 0)
                ),
                mouse.resolution,
                mouse.rate,
            });

            break;

        case reg::stream_mode:
        case reg::remote_mode:
            mouse.remote = value == reg::remote_mode;
            answer({reg::acknowledge});
            break;

        case reg::read_data: {
            const auto report = take_report(mouse);
            mouse.bytes.insert(mouse.bytes.begin(), report.begin(), report.end());
            answer({reg::acknowledge});
            break;
        }

        case reg::end_wrap_mode:
        case reg::wrap_mode:
            mouse.wraps = value == reg::wrap_mode;
            answer({reg::acknowledge});
            break;

        case reg::identify:
            answer({reg::acknowledge, mouse.identity});
            break;

        case reg::enable:
            mouse.reporting = true;
            answer({reg::acknowledge});
            this->log.info("UEFI: %s has the mouse report what is done with it\n", place().c_str());
            break;

        case reg::disable:
            mouse.reporting = false;
            answer({reg::acknowledge});
            break;

        case reg::set_defaults:
            defaults();
            answer({reg::acknowledge});
            break;

        case reg::reset:
            defaults();

            mouse.bytes.clear();
            mouse.identity = reg::plain_mouse;
            mouse.last_rates = {};

            answer({reg::acknowledge, reg::test_passed, reg::plain_mouse});
            this->log.info("UEFI: %s reset the mouse\n", place().c_str());
            break;

        case reg::resend:
            answer({this->input.last_output});
            break;

        default:
            answer({reg::resend});
            break;
        }
    }

    void uefi_emulator::impl::report_mouse(const bool button_changed)
    {
        auto& mouse = this->input.mouse;

        if (!mouse.reporting)
        {
            mouse.right = 0;
            mouse.up = 0;
            mouse.turned = 0;

            return;
        }

        if (mouse.remote)
        {
            return;
        }

        // A movement waits while two reports still do, and is then one movement; a button waits for nothing.
        constexpr size_t fresh = 8;
        constexpr size_t room = 64;

        const auto moved = mouse.right != 0 || mouse.up != 0 || mouse.turned != 0;

        if (button_changed ? mouse.bytes.size() >= room : (!moved || mouse.bytes.size() >= fresh))
        {
            return;
        }

        const auto report = take_report(mouse);
        mouse.bytes.insert(mouse.bytes.end(), report.begin(), report.end());
    }

    void uefi_emulator::impl::move_mouse(const int32_t right, const int32_t down)
    {
        this->input.mouse.right += right;
        this->input.mouse.up -= down;
        this->report_mouse(false);
        this->pass_input_on();
    }

    void uefi_emulator::impl::press_mouse_button(const uint8_t button, const bool down)
    {
        auto& mouse = this->input.mouse;
        const auto buttons = static_cast<uint8_t>(down ? mouse.buttons | button : mouse.buttons & ~button);

        if (buttons != mouse.buttons)
        {
            mouse.buttons = buttons;
            this->report_mouse(true);
            this->pass_input_on();
        }
    }

    void uefi_emulator::impl::turn_wheel(const int32_t notches)
    {
        // A wheel turned away from the hand counts down.
        this->input.mouse.turned -= notches;
        this->report_mouse(false);
        this->pass_input_on();
    }

    // --[ What is done at them ]--------------------------------------------------------------------------------------

    void uefi_emulator::impl::schedule_input(const uefi_input& action)
    {
        using kind = uefi_input::kind;
        using stroke = timed_input::kind;

        constexpr uint64_t between = 20 * millisecond;
        constexpr uint64_t held_for = 60 * millisecond;

        // The clock may be past an input's own time by now: what is done begins then all the same.
        const auto begins = action.time.value_or(this->machine_time());

        auto time = std::max(begins, this->timed_inputs.empty() ? uint64_t{0} : this->timed_inputs.back().time)
            + between;

        const auto add = [&](const stroke what,
                             const size_t which,
                             const bool down,
                             const int32_t x = 0,
                             const int32_t y = 0) {
            this->timed_inputs.push_back({.time = time, .what = what, .which = which, .down = down, .x = x, .y = y});
        };

        switch (action.what)
        {
        case kind::chord: {
            const auto chord = keys_of(action.keys);

            for (const auto pressed : chord)
            {
                add(stroke::key, pressed, true);
                time += between;
            }

            time += held_for;

            for (const auto pressed : chord | std::views::reverse)
            {
                add(stroke::key, pressed, false);
                time += between;
            }

            break;
        }

        case kind::key_down:
        case kind::key_up:
            for (const auto pressed : keys_of(action.keys))
            {
                add(stroke::key, pressed, action.what == kind::key_down);
                time += between;
            }

            break;

        case kind::text:
            for (const auto character : action.keys)
            {
                const auto [typed, shifted] = key_for(character).value();

                if (shifted)
                {
                    add(stroke::key, left_shift_key, true);
                    time += between;
                }

                add(stroke::key, typed, true);
                time += held_for;
                add(stroke::key, typed, false);
                time += between;

                if (shifted)
                {
                    add(stroke::key, left_shift_key, false);
                    time += between;
                }
            }

            break;

        case kind::move: {
            // A hand moves a mouse a few counts between two of its reports, a hundred of which it makes a second.
            constexpr int32_t counts = 4;
            constexpr uint64_t report = 10 * millisecond;

            const auto steps = std::max(1, (std::max(std::abs(action.x), std::abs(action.y)) + counts - 1) / counts);

            for (int32_t step = 1; step <= steps; ++step)
            {
                add(stroke::move,
                    0,
                    false,
                    action.x * step / steps - action.x * (step - 1) / steps,
                    action.y * step / steps - action.y * (step - 1) / steps);

                time += report;
            }

            break;
        }

        case kind::click:
            add(stroke::button, button_of(action.keys).value(), true);
            time += held_for;
            add(stroke::button, button_of(action.keys).value(), false);
            break;

        case kind::button_down:
        case kind::button_up:
            add(stroke::button, button_of(action.keys).value(), action.what == kind::button_down);
            break;

        case kind::wheel:
            for (int32_t notch = 0; notch < std::abs(action.x); ++notch)
            {
                add(stroke::wheel, 0, false, action.x < 0 ? -1 : 1);
                time += between;
            }

            break;

        case kind::power:
            add(stroke::power, 0, true);
            break;
        }
    }

    void uefi_emulator::impl::start_due_inputs()
    {
        const auto counted = this->inputs_by_count();

        while (this->next_input < counted.size() && counted[this->next_input].at <= this->executed)
        {
            this->schedule_input(counted[this->next_input++]);
        }

        const auto timed = this->inputs_by_time();

        while (this->next_input_by_time < timed.size() && *timed[this->next_input_by_time].time <= this->machine_time())
        {
            this->schedule_input(timed[this->next_input_by_time++]);
        }
    }

    std::vector<uefi_input> uefi_emulator::impl::inputs_that_are_late() const
    {
        const auto counted = this->inputs_by_count().subspan(this->next_input);
        const auto timed = this->inputs_by_time().subspan(this->next_input_by_time);

        const auto still_to_come = [place = this->executed_instructions()](const uefi_input& action) {
            return action.at > place;
        };

        const auto later = [now = this->machine_time()](const uefi_input& action) {
            return *action.time > now;
        };

        std::vector<uefi_input> late{counted.begin(), std::ranges::find_if(counted, still_to_come)};
        late.insert(late.end(), timed.begin(), std::ranges::find_if(timed, later));

        return late;
    }

    void uefi_emulator::impl::sort_inputs()
    {
        std::ranges::stable_sort(this->settings.input, {}, [](const uefi_input& input) {
            return std::pair{input.time, input.at};
        });
    }

    void uefi_emulator::impl::leave_out_past_inputs()
    {
        const auto place = this->executed_instructions();
        const auto now = this->machine_time();
        auto late = this->late_inputs;
        auto early = this->begun_early;

        // Of two equal inputs one is another one's.
        const auto is_among = [](std::vector<uefi_input>& others, const uefi_input& input) {
            const auto same = std::ranges::find(others, input);
            const auto found = same != others.end();

            if (found)
            {
                others.erase(same);
            }

            return found;
        };

        size_t before{};
        auto left = this->late_inputs;

        for (const auto& given : this->settings.input)
        {
            const auto is_past = place != 0 && (given.time ? *given.time <= now : given.at <= place);

            if (is_past ? !is_among(late, given) : is_among(early, given))
            {
                ++before;
            }
            else if (!is_past)
            {
                left.push_back(given);
            }
        }

        if (before != 0)
        {
            this->log.warn(
                "UEFI: %zu of the inputs lie before the %" PRIu64
                " instructions the machine goes on from, and are not done\n",
                before,
                place
            );
        }

        this->settings.input = std::move(left);
        this->sort_inputs();
        this->next_input = 0;
        this->next_input_by_time = 0;

        if (this->unfinished)
        {
            // It ends where that of a run does that had these inputs all along.
            this->measure_stretch();
        }
    }

    std::span<const uefi_input> uefi_emulator::impl::inputs_by_count() const
    {
        const auto& inputs = this->settings.input;

        return {
            inputs.begin(),
            std::ranges::find_if(inputs, [](const uefi_input& input) { return input.time.has_value(); }),
        };
    }

    std::span<const uefi_input> uefi_emulator::impl::inputs_by_time() const
    {
        return std::span{this->settings.input}.subspan(this->inputs_by_count().size());
    }

    bool uefi_emulator::impl::start_next_input()
    {
        const auto inputs = this->inputs_by_count();

        if (this->next_input >= inputs.size())
        {
            return false;
        }

        const auto& next = inputs[this->next_input++];
        this->begun_early.push_back(next);
        this->schedule_input(next);

        return true;
    }

    std::optional<uint64_t> uefi_emulator::impl::next_stroke() const
    {
        std::optional<uint64_t> next{};

        if (!this->timed_inputs.empty())
        {
            next = this->timed_inputs.front().time;
        }

        const auto& board = this->input.keyboard;

        if (board.held && board.scanning && (!next || board.repeats_at < *next))
        {
            next = board.repeats_at;
        }

        return next;
    }

    std::optional<uint64_t> uefi_emulator::impl::next_timed_input() const
    {
        const auto timed = this->inputs_by_time();
        return this->next_input_by_time < timed.size() ? timed[this->next_input_by_time].time : std::nullopt;
    }

    void uefi_emulator::impl::service_input(const uint64_t now)
    {
        while (!this->timed_inputs.empty() && this->timed_inputs.front().time <= now)
        {
            const auto stroke = this->timed_inputs.front();

            this->timed_inputs.pop_front();

            switch (stroke.what)
            {
            case timed_input::kind::key:
                this->press_key(stroke.which, stroke.down);
                break;

            case timed_input::kind::button:
                this->press_mouse_button(static_cast<uint8_t>(stroke.which), stroke.down);
                break;

            case timed_input::kind::move:
                this->move_mouse(stroke.x, stroke.y);
                break;

            case timed_input::kind::wheel:
                this->turn_wheel(stroke.x);
                break;

            case timed_input::kind::power:
                this->press_power_button();
                break;
            }
        }

        auto& board = this->input.keyboard;

        if (board.held && board.scanning && now >= board.repeats_at)
        {
            board.repeats_at = now + repeat_period(board.rate);
            this->press_key(*board.held, true, true);
        }
    }

    bool uefi_emulator::impl::await_input()
    {
        if (this->start_next_input())
        {
            return true;
        }

        const auto line_can_send = this->serial_port->can_wake() || this->terminal_can_type();

        if ((!this->callbacks.on_poll && !line_can_send) || this->should_stop)
        {
            return false;
        }

        constexpr std::chrono::milliseconds moment{5};

        std::this_thread::sleep_for(moment);
        this->idled += static_cast<uint64_t>(moment.count()) * millisecond;

        if (this->callbacks.on_poll)
        {
            this->waits_for_input = true;
            this->callbacks.on_poll();
            this->waits_for_input = false;
        }

        return !this->should_stop;
    }

    // --[ The console's keys ]----------------------------------------------------------------------------------------

    void uefi_emulator::impl::read_console_keys()
    {
        if (this->exited_boot_services)
        {
            return;
        }

        auto& unit = this->input;
        auto& console = this->console_keys;

        while (unit.output)
        {
            const auto from_mouse = unit.output_is_mouse;
            const auto first_set = (unit.configuration & reg::translation) != 0 || unit.keyboard.code_set == 1;
            const auto byte = this->read_input_port(reg::data_port);

            if (from_mouse)
            {
                this->take_mouse_byte(byte);
                continue;
            }

            if (byte == reg::extended_code)
            {
                console.extended = true;
                continue;
            }

            if (!first_set && byte == reg::release_code)
            {
                console.released = true;
                continue;
            }

            const auto released = first_set ? (byte & 0x80) != 0 : std::exchange(console.released, false);
            const auto code = static_cast<uint8_t>(first_set ? byte & 0x7F : byte);
            const auto extended = std::exchange(console.extended, false);

            const auto found = std::ranges::find_if(keys, [&](const key& entry) {
                return (first_set ? entry.first_set : entry.second_set) == code && entry.extended == extended;
            });

            if (found == keys.end())
            {
                continue;
            }

            const auto pressed = static_cast<size_t>(found - keys.begin());
            const auto shift = std::ranges::find(shift_keys, pressed, &std::pair<size_t, uint32_t>::first);

            if (shift != shift_keys.end())
            {
                const auto before = std::exchange(
                    console.shifts, released ? console.shifts & ~shift->second : console.shifts | shift->second
                );

                if (released || before == console.shifts || !console.exposes_shifts)
                {
                    continue;
                }
            }

            if (released)
            {
                continue;
            }

            const auto lock = std::ranges::find(lock_keys_of_the_board, pressed, &std::pair<size_t, uint8_t>::first);

            if (lock != lock_keys_of_the_board.end())
            {
                this->lock_keys(console.locks ^ lock->second);

                if (!console.exposes_shifts)
                {
                    continue;
                }
            }

            constexpr uint16_t delete_scan = 0x08;

            const auto holds = [&](const uint32_t either) {
                return (console.shifts & either) != 0;
            };

            if (found->scan == delete_scan && holds(ex::left_control | ex::right_control)
                && holds(ex::left_alt | ex::right_alt))
            {
                this->reset_machine("Ctrl+Alt+Delete was pressed, which the firmware resets the machine for");
                return;
            }

            // The number pad has digits while its lock is on and no shift is held, and is a second set of the keys that
            // move otherwise; its signs are the same always.
            const auto shifted = (console.shifts & (ex::left_shift | ex::right_shift)) != 0;
            const auto letter = found->plain >= u'a' && found->plain <= u'z';
            const auto upper = shifted != (letter && (console.locks & ex::caps_lock) != 0);

            const auto on_pad = !found->extended && found->first_set >= first_pad_key
                && found->first_set <= last_pad_key && found->plain != u'-' && found->plain != u'+';

            const auto digits = (console.locks & ex::num_lock) != 0 && !shifted;

            auto key = console.state();
            key.character = upper ? found->shifted : found->plain;
            key.scan = found->scan;

            if (on_pad && digits)
            {
                key.scan = 0;
            }
            else if (on_pad)
            {
                key.character = 0;
            }

            if (found->plain != found->shifted && key.character != 0)
            {
                // The shift is in the character already.
                key.shift_state &= ~(ex::left_shift | ex::right_shift);
            }

            const auto is_state = shift != shift_keys.end() || lock != lock_keys_of_the_board.end();

            if (!key.is_partial() || is_state)
            {
                this->take_key(key);
            }
        }

        this->read_terminal_keys();

        if (!console.keys.empty() || this->console_pointer.changed)
        {
            this->signal_keys();
        }
    }

    void uefi_emulator::impl::take_key(const ex::key_data& key)
    {
        constexpr size_t room = 32;
        auto& waiting = this->console_keys.keys;

        if (waiting.size() < room)
        {
            waiting.push_back(key);
        }

        for (auto& [handle, entry] : this->events)
        {
            const auto& wanted = entry.wanted_key;

            if (wanted && wanted->scan == key.scan && wanted->character == key.character
                && (wanted->shift_state == 0 || wanted->shift_state == key.shift_state)
                && (wanted->toggle_state == 0 || wanted->toggle_state == key.toggle_state))
            {
                entry.keys.push_back(key);
                this->queue_notification(handle);
            }
        }
    }

    void uefi_emulator::impl::signal_keys()
    {
        if (this->key_event == 0)
        {
            return;
        }

        // A program may have closed one of them.
        const auto show = [this](const uint64_t handle, const bool signaled) {
            if (const auto entry = this->events.find(handle); entry != this->events.end())
            {
                entry->second.signaled = signaled;
            }
        };

        const auto& waiting = this->console_keys.keys;

        show(this->pointer_event, this->console_pointer.changed);
        show(this->key_event, std::ranges::any_of(waiting, [](const auto& key) { return !key.is_partial(); }));
        show(this->extended_key_event, !waiting.empty());
    }

    void uefi_emulator::impl::start_pointer()
    {
        if (this->exited_boot_services || std::exchange(this->console_pointer.in_use, true))
        {
            return;
        }

        auto& mouse = this->input.mouse;
        mouse = {.reporting = true, .identity = reg::wheel_mouse, .buttons = mouse.buttons};
        this->input.configuration &= static_cast<uint8_t>(~reg::mouse_disabled);
    }

    void uefi_emulator::impl::take_mouse_byte(const uint8_t byte)
    {
        auto& pointer = this->console_pointer;

        if (!pointer.in_use || (pointer.report.empty() && (byte & reg::report_mark) == 0))
        {
            return;
        }

        pointer.report.push_back(byte);

        const auto has_wheel = this->input.mouse.identity == reg::wheel_mouse;

        if (pointer.report.size() < (has_wheel ? 4U : 3U))
        {
            return;
        }

        const auto report = std::exchange(pointer.report, {});

        const auto moved = [&](const size_t place, const uint8_t sign) {
            return report[place] - ((report[0] & sign) != 0 ? 0x100 : 0);
        };

        const auto before = pointer.state;

        // What the mouse counts away from the person is up on the screen, and the wheel counts the other way around.
        pointer.state.right += moved(1, reg::moved_left);
        pointer.state.down -= moved(2, reg::moved_down);
        pointer.state.turned -= has_wheel ? static_cast<int8_t>(report[3]) : 0;
        pointer.state.left_button = (report[0] & reg::left_button) != 0 ? 1 : 0;
        pointer.state.right_button = (report[0] & reg::right_button) != 0 ? 1 : 0;
        pointer.changed = pointer.changed || std::memcmp(&before, &pointer.state, sizeof(before)) != 0;
    }

    void uefi_emulator::impl::lock_keys(const uint8_t locks)
    {
        this->console_keys.locks = locks;
        this->input.keyboard.lights = locks;
    }

    uefi::text_input_ex::key_data uefi_emulator::impl::console_keyboard::state() const
    {
        const auto exposed = this->exposes_shifts ? ex::state_exposed : uint8_t{0};

        return {
            .shift_state = this->shifts | ex::shift_state_valid,
            .toggle_state = static_cast<uint8_t>(this->locks | exposed | ex::toggle_state_valid),
        };
    }

    // --[ From the host ]---------------------------------------------------------------------------------------------

    void uefi_emulator::stop(std::string reason)
    {
        this->impl_->pause(std::move(reason));
    }

    bool uefi_emulator::set_key(const std::string_view key, const bool down)
    {
        const auto found = find_key(key);

        if (found)
        {
            this->impl_->press_key(*found, down);
        }

        return found.has_value();
    }

    void uefi_emulator::move_mouse(const int32_t right, const int32_t down)
    {
        this->impl_->move_mouse(right, down);
    }

    bool uefi_emulator::set_mouse_button(const std::string_view button, const bool down)
    {
        const auto found = button_of(button);

        if (found)
        {
            this->impl_->press_mouse_button(*found, down);
        }

        return found.has_value();
    }

    void uefi_emulator::turn_wheel(const int32_t notches)
    {
        this->impl_->turn_wheel(notches);
    }

    bool uefi_emulator::waits_for_input() const
    {
        return this->impl_->waits_for_input;
    }

    namespace uefi
    {
        void check_inputs(const std::span<const uefi_input> inputs)
        {
            for (const auto& action : inputs)
            {
                check_input(action);
            }
        }
    }
}
