#include "uefi_device_path.hpp"
#include "../uefi_layout.hpp"

#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <ranges>

namespace sogen::uefi
{
    namespace
    {
        using bytes = std::vector<std::byte>;

        constexpr size_t header_size = 4;
        constexpr uint8_t hardware = 1;
        constexpr uint8_t acpi = 2;
        constexpr uint8_t messaging = 3;
        constexpr uint8_t media = 4;
        constexpr uint8_t bios_boot = 5;
        constexpr uint8_t end = 0x7F;
        constexpr uint8_t end_instance = 1;

        constexpr uint8_t acpi_device = 1;
        constexpr uint8_t ata = 1;
        constexpr uint8_t vendor_message = 10;
        constexpr uint8_t mac_address = 11;
        constexpr uint8_t uart = 14;
        constexpr uint8_t nvme = 23;
        constexpr uint8_t uri = 24;
        constexpr uint8_t hard_drive = 1;
        constexpr uint8_t file_path = 4;

        enum class format : uint8_t
        {
            number,
            id,
            // All there is behind it: bytes, which may be left out, or numbers of 32 bits.
            data,
            numbers,
        };

        struct field
        {
            uint8_t offset{};
            uint8_t size{};
            format as{format::number};
        };

        // The nodes whose text is their fields one after the other.
        struct layout
        {
            std::string_view name{};
            uint8_t type{};
            uint8_t subtype{};
            uint8_t size{};
            std::array<field, 3> fields{};
        };

        constexpr std::array layouts{
            layout{"Pci", hardware, 1, 6, {{{5, 1}, {4, 1}}}},
            layout{"PcCard", hardware, 2, 5, {{{4, 1}}}},
            layout{"MemoryMapped", hardware, 3, 24, {{{4, 4}, {8, 8}, {16, 8}}}},
            layout{"VenHw", hardware, 4, 20, {{{4, 16, format::id}, {20, 1, format::data}}}},
            layout{"Ctrl", hardware, 5, 8, {{{4, 4}}}},
            layout{"AcpiAdr", acpi, 3, 8, {{{4, 4, format::numbers}}}},
            layout{"Scsi", messaging, 2, 8, {{{4, 2}, {6, 2}}}},
            layout{"USB", messaging, 5, 6, {{{4, 1}, {5, 1}}}},
            layout{"VenMsg", messaging, 10, 20, {{{4, 16, format::id}, {20, 1, format::data}}}},
            layout{"Unit", messaging, 17, 5, {{{4, 1}}}},
            layout{"Sata", messaging, 18, 10, {{{4, 2}, {6, 2}, {8, 2}}}},
            layout{"SD", messaging, 26, 5, {{{4, 1}}}},
            layout{"eMMC", messaging, 29, 5, {{{4, 1}}}},
            layout{"CDROM", media, 2, 24, {{{4, 4}, {8, 8}, {16, 8}}}},
            layout{"VenMedia", media, 3, 20, {{{4, 16, format::id}, {20, 1, format::data}}}},
            layout{"Media", media, 5, 20, {{{4, 16, format::id}}}},
            layout{"FvFile", media, 6, 20, {{{4, 16, format::id}}}},
            layout{"Fv", media, 7, 20, {{{4, 16, format::id}}}},
            layout{"Offset", media, 8, 24, {{{8, 8}, {16, 8}}}},
        };

        struct named_number
        {
            std::string_view name{};
            uint16_t number{};
        };

        // Nodes of a type whose kind has no name of its own: the kind and the bytes.
        constexpr std::array<named_number, 5> unnamed{
            {
                {"HardwarePath", hardware},
                {"AcpiPath", acpi},
                {"Msg", messaging},
                {"MediaPath", media},
                {"BbsPath", bios_boot},
            },
        };

        // The devices of the ACPI namespace that have a name in a path: the number behind "PNP".
        constexpr std::array<named_number, 6> acpi_names{
            {
                {"PciRoot", 0x0A03},
                {"PcieRoot", 0x0A08},
                {"Floppy", 0x0604},
                {"Keyboard", 0x0301},
                {"Serial", 0x0501},
                {"ParallelPort", 0x0401},
            },
        };

        constexpr uint32_t plug_and_play = 0x41D0;

        // The terminals at the end of a serial line, which are messages of a vendor (UEFI 2.10, 10.3.4.5).
        struct terminal
        {
            std::string_view name{};
            std::string_view id{};
        };

        constexpr std::array<terminal, 4> terminals{
            {
                {"VenPcAnsi", "E0C14753-F9BE-11D2-9A0C-0090273FC14D"},
                {"VenVt100", "DFA66065-B419-11D3-9A2D-0090273FC14D"},
                {"VenVt100Plus", "7BAEC70B-57E0-4C76-8E87-2F9E28088343"},
                {"VenUtf8", "AD15A0D6-8BEC-4ACF-A073-D01DE77E2D88"},
            },
        };

        // How the text of a serial line names its parity and its stop bits, by their numbers in the node.
        constexpr std::array<std::string_view, 6> parities{"D", "N", "E", "O", "M", "S"};
        constexpr std::array<std::string_view, 4> stop_bits{"D", "1", "1.5", "2"};
        constexpr std::string_view as_default{"DEFAULT"};

        uint64_t number_at(const std::span<const std::byte> node, const size_t offset, const size_t size)
        {
            uint64_t value{};
            std::memcpy(&value, node.data() + offset, size);

            return value;
        }

        void put_number(bytes& node, const size_t offset, const size_t size, const uint64_t value)
        {
            std::memcpy(node.data() + offset, &value, size);
        }

        std::string hex(const uint64_t value)
        {
            std::array<char, 24> text{};
            snprintf(text.data(), text.size(), "0x%" PRIx64, value);

            return text.data();
        }

        std::string digits(const std::span<const std::byte> data)
        {
            std::string text{};

            for (const auto byte : data)
            {
                std::array<char, 4> pair{};
                snprintf(pair.data(), pair.size(), "%02x", std::to_integer<unsigned>(byte));
                text += pair.data();
            }

            return text;
        }

        // The first three parts of an id are numbers, with the lowest byte first in memory.
        constexpr std::array<uint8_t, 16> places_of_id{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};

        std::string id_text(const std::span<const std::byte> id)
        {
            std::string text{};

            for (size_t i = 0; i < places_of_id.size(); ++i)
            {
                if (i == 4 || i == 6 || i == 8 || i == 10)
                {
                    text += '-';
                }

                text += digits(id.subspan(places_of_id[i], 1));
            }

            std::ranges::transform(text, text.begin(), [](const char c) {
                return c >= 'a' && c <= 'f' ? static_cast<char>(c - 0x20) : c;
            });

            return text;
        }

        const layout* layout_of(const std::span<const std::byte> node)
        {
            const auto found = std::ranges::find_if(layouts, [&](const layout& entry) {
                const auto open = std::ranges::any_of(entry.fields, [](const field& part) {
                    return part.as >= format::data;
                });

                return entry.type == number_at(node, 0, 1) && entry.subtype == number_at(node, 1, 1)
                    && (open ? node.size() >= entry.size : node.size() == entry.size);
            });

            return found == layouts.end() ? nullptr : &*found;
        }

        std::string fields_text(const layout& kind, const std::span<const std::byte> node)
        {
            std::string text{};

            const auto add = [&text](const std::string& part) {
                text += (text.empty() ? "" : ",") + part;
            };

            for (const auto& part :
                 kind.fields | std::views::filter([](const field& entry) { return entry.size != 0; }))
            {
                switch (part.as)
                {
                case format::number:
                    add(hex(number_at(node, part.offset, part.size)));
                    break;

                case format::id:
                    add(id_text(node.subspan(part.offset, part.size)));
                    break;

                case format::data:
                    if (node.size() > part.offset)
                    {
                        add(digits(node.subspan(part.offset)));
                    }

                    break;

                case format::numbers:
                    for (size_t offset = part.offset; offset + part.size <= node.size(); offset += part.size)
                    {
                        add(hex(number_at(node, offset, part.size)));
                    }

                    break;
                }
            }

            return std::string{kind.name} + "(" + text + ")";
        }

        std::string acpi_text(const std::span<const std::byte> node)
        {
            const auto id = static_cast<uint32_t>(number_at(node, 4, 4));
            const auto unit = hex(number_at(node, 8, 4));
            std::array<char, 16> text{};

            if ((id & 0xFFFF) != plug_and_play)
            {
                snprintf(text.data(), text.size(), "0x%08x", id);
                return "Acpi(" + std::string{text.data()} + "," + unit + ")";
            }

            const auto named = std::ranges::find(acpi_names, id >> 16, &named_number::number);

            if (named != acpi_names.end())
            {
                return std::string{named->name} + "(" + unit + ")";
            }

            snprintf(text.data(), text.size(), "PNP%04X", id >> 16);

            return "Acpi(" + std::string{text.data()} + "," + unit + ")";
        }

        std::string hard_drive_text(const std::span<const std::byte> node)
        {
            constexpr uint64_t by_number = 1;
            constexpr uint64_t by_id = 2;

            const auto kind = number_at(node, 41, 1);
            auto text = "HD(" + std::to_string(number_at(node, 4, 4)) + ",";

            if (kind == by_id)
            {
                text += "GPT," + id_text(node.subspan(24, 16));
            }
            else if (kind == by_number)
            {
                std::array<char, 16> signature{};
                snprintf(signature.data(), signature.size(), "0x%08x", static_cast<uint32_t>(number_at(node, 24, 4)));
                text += "MBR," + std::string{signature.data()};
            }
            else
            {
                text += std::to_string(kind) + ",0";
            }

            return text + "," + hex(number_at(node, 8, 8)) + "," + hex(number_at(node, 16, 8)) + ")";
        }

        std::string uart_text(const std::span<const std::byte> node)
        {
            const auto number_or_default = [&](const size_t offset, const size_t size) {
                const auto value = number_at(node, offset, size);
                return value == 0 ? std::string{as_default} : std::to_string(value);
            };

            const auto name_in = [&](const auto& names, const size_t offset) {
                const auto value = number_at(node, offset, 1);
                return std::string{value < names.size() ? names[value] : std::string_view{"x"}};
            };

            return "Uart(" + number_or_default(8, 8) + "," + number_or_default(16, 1) + "," + name_in(parities, 17)
                + "," + name_in(stop_bits, 18) + ")";
        }

        std::string special_text(const std::span<const std::byte> node)
        {
            const auto is = [&](const uint8_t type, const uint8_t subtype, const size_t size) {
                return number_at(node, 0, 1) == type && number_at(node, 1, 1) == subtype && node.size() == size;
            };

            if (is(acpi, acpi_device, 12))
            {
                return acpi_text(node);
            }

            if (is(messaging, ata, 8))
            {
                return std::string{"Ata("} + (number_at(node, 4, 1) == 1 ? "Secondary," : "Primary,")
                    + (number_at(node, 5, 1) == 1 ? "Slave," : "Master,") + hex(number_at(node, 6, 2)) + ")";
            }

            if (is(messaging, mac_address, 37))
            {
                const auto kind = number_at(node, 36, 1);
                return "MAC(" + digits(node.subspan(4, kind <= 1 ? 6 : 32)) + "," + hex(kind) + ")";
            }

            if (is(messaging, nvme, 16))
            {
                auto text = "NVMe(" + hex(number_at(node, 4, 4)) + ",";

                for (size_t i = 0; i < 8; ++i)
                {
                    text += digits(node.subspan(15 - i, 1)) + (i == 7 ? ")" : "-");
                }

                std::ranges::transform(text.begin() + 5, text.end(), text.begin() + 5, [](const char c) {
                    return c >= 'a' && c <= 'f' ? static_cast<char>(c - 0x20) : c;
                });

                return text;
            }

            if (is(messaging, uart, 19))
            {
                return uart_text(node);
            }

            if (is(messaging, vendor_message, 20))
            {
                const auto named = std::ranges::find(terminals, id_text(node.subspan(header_size)), &terminal::id);
                return named == terminals.end() ? std::string{} : std::string{named->name} + "()";
            }

            if (is(messaging, uri, node.size()))
            {
                const auto address = node.subspan(header_size);
                return "Uri(" + std::string{reinterpret_cast<const char*>(address.data()), address.size()} + ")";
            }

            if (is(media, hard_drive, 42))
            {
                return hard_drive_text(node);
            }

            return {};
        }

        // --[ From a text ]-------------------------------------------------------------------------------------------

        bytes make_node(const uint8_t type, const uint8_t subtype, const size_t size)
        {
            bytes node(size);
            node[0] = std::byte{type};
            node[1] = std::byte{subtype};
            put_number(node, 2, 2, size);

            return node;
        }

        uint64_t to_number(std::string_view text)
        {
            const auto hexadecimal = text.starts_with("0x") || text.starts_with("0X");
            uint64_t value{};

            for (const auto c : text.substr(hexadecimal ? 2 : 0))
            {
                const auto digit = c >= '0' && c <= '9'                     ? c - '0'
                    : hexadecimal && (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10
                                                                            : -1;

                if (digit < 0)
                {
                    break;
                }

                value = value * (hexadecimal ? 16 : 10) + static_cast<uint64_t>(digit);
            }

            return value;
        }

        bytes to_bytes(const std::string_view text)
        {
            std::string plain{};
            std::ranges::copy_if(text, std::back_inserter(plain), [](const char c) { return c != '-'; });

            bytes data(plain.size() / 2);

            for (size_t i = 0; i < data.size(); ++i)
            {
                data[i] = static_cast<std::byte>(to_number("0x" + plain.substr(i * 2, 2)));
            }

            return data;
        }

        void put_id(bytes& node, const size_t offset, const std::string_view text)
        {
            auto id = to_bytes(text);
            id.resize(places_of_id.size());

            for (size_t i = 0; i < id.size(); ++i)
            {
                node[offset + places_of_id[i]] = id[i];
            }
        }

        using arguments = std::vector<std::string>;

        std::string argument(const arguments& given, const size_t index)
        {
            return index < given.size() ? given[index] : std::string{};
        }

        bytes node_of(const layout& kind, const arguments& given)
        {
            auto node = make_node(kind.type, kind.subtype, kind.size);
            size_t next = 0;

            for (const auto& part :
                 kind.fields | std::views::filter([](const field& entry) { return entry.size != 0; }))
            {
                const auto text = argument(given, next++);

                switch (part.as)
                {
                case format::number:
                    put_number(node, part.offset, part.size, to_number(text));
                    break;

                case format::id:
                    put_id(node, part.offset, text);
                    break;

                case format::data:
                    std::ranges::copy(to_bytes(text), std::back_inserter(node));
                    break;

                case format::numbers:
                    node.resize(part.offset + part.size * std::max<size_t>(given.size(), 1));

                    for (size_t i = 0; i < given.size(); ++i)
                    {
                        put_number(node, part.offset + i * part.size, part.size, to_number(given[i]));
                    }

                    break;
                }
            }

            put_number(node, 2, 2, node.size());

            return node;
        }

        // An id of three letters and four digits, as ACPI packs it, or a number.
        uint32_t to_acpi_id(const std::string_view text)
        {
            if (text.size() != 7 || text.starts_with("0x"))
            {
                return static_cast<uint32_t>(to_number(text));
            }

            uint32_t letters{};

            for (const auto c : text.substr(0, 3))
            {
                letters = letters << 5 | (static_cast<uint32_t>(c) & 0x1F);
            }

            return static_cast<uint32_t>(to_number("0x" + std::string{text.substr(3)})) << 16 | letters;
        }

        bytes acpi_node(const uint32_t id, const std::string_view unit)
        {
            auto node = make_node(acpi, acpi_device, 12);
            put_number(node, 4, 4, id);
            put_number(node, 8, 4, to_number(unit));

            return node;
        }

        bytes hard_drive_node(const arguments& given)
        {
            auto node = make_node(media, hard_drive, 42);
            const auto by_id = argument(given, 1) == "GPT";

            put_number(node, 4, 4, to_number(argument(given, 0)));
            put_number(node, 8, 8, to_number(argument(given, 3)));
            put_number(node, 16, 8, to_number(argument(given, 4)));

            if (by_id)
            {
                put_id(node, 24, argument(given, 2));
            }
            else
            {
                put_number(node, 24, 4, to_number(argument(given, 2)));
            }

            put_number(node, 40, 1, by_id ? 2 : 1);
            put_number(node, 41, 1, by_id ? 2 : 1);

            return node;
        }

        bytes uart_node(const arguments& given)
        {
            const auto place_in = [](const auto& names, const std::string_view name) {
                const auto found = std::ranges::find(names, name);
                return found == names.end() ? uint64_t{0} : static_cast<uint64_t>(found - names.begin());
            };

            // DEFAULT is a zero, as is all that is no number.
            auto node = make_node(messaging, uart, 19);
            put_number(node, 8, 8, to_number(argument(given, 0)));
            put_number(node, 16, 1, to_number(argument(given, 1)));
            put_number(node, 17, 1, place_in(parities, argument(given, 2)));
            put_number(node, 18, 1, place_in(stop_bits, argument(given, 3)));

            return node;
        }

        std::optional<bytes> special_node(const std::string_view name, const arguments& given)
        {
            const auto named = std::ranges::find(acpi_names, name, &named_number::name);

            if (named != acpi_names.end())
            {
                return acpi_node(uint32_t{named->number} << 16 | plug_and_play, argument(given, 0));
            }

            if (name == "Acpi")
            {
                return acpi_node(to_acpi_id(argument(given, 0)), argument(given, 1));
            }

            if (name == "HD")
            {
                return hard_drive_node(given);
            }

            if (name == "Uart")
            {
                return uart_node(given);
            }

            if (const auto of_terminal = std::ranges::find(terminals, name, &terminal::name);
                of_terminal != terminals.end())
            {
                auto node = make_node(messaging, vendor_message, 20);
                put_id(node, header_size, of_terminal->id);

                return node;
            }

            if (name == "Ata")
            {
                auto node = make_node(messaging, ata, 8);
                put_number(node, 4, 1, argument(given, 0) == "Secondary" ? 1 : 0);
                put_number(node, 5, 1, argument(given, 1) == "Slave" ? 1 : 0);
                put_number(node, 6, 2, to_number(argument(given, 2)));

                return node;
            }

            if (name == "MAC")
            {
                auto node = make_node(messaging, mac_address, 37);
                auto address = to_bytes(argument(given, 0));

                address.resize(32);
                std::ranges::copy(address, node.begin() + header_size);
                put_number(node, 36, 1, to_number(argument(given, 1)));

                return node;
            }

            if (name == "NVMe")
            {
                auto node = make_node(messaging, nvme, 16);
                put_number(node, 4, 4, to_number(argument(given, 0)));

                auto id = to_bytes(argument(given, 1));
                id.resize(8);
                std::ranges::reverse_copy(id, node.begin() + 8);

                return node;
            }

            const auto of_type = std::ranges::find(unnamed, name, &named_number::name);
            const auto any_type = name == "Path";

            if (of_type == unnamed.end() && !any_type)
            {
                return std::nullopt;
            }

            const auto type = any_type ? static_cast<uint8_t>(to_number(argument(given, 0)))
                                       : static_cast<uint8_t>(of_type->number);

            const size_t first = any_type ? 1 : 0;
            auto node = make_node(type, static_cast<uint8_t>(to_number(argument(given, first))), header_size);

            std::ranges::copy(to_bytes(argument(given, first + 1)), std::back_inserter(node));
            put_number(node, 2, 2, node.size());

            return node;
        }

        // The parts of a text between separators that are in no brackets and no quotes.
        template <typename Visitor>
        void split(const std::u16string_view text, const std::u16string_view separators, const Visitor& visit)
        {
            size_t start{};
            size_t depth{};
            bool quoted{};

            for (size_t i = 0; i < text.size(); ++i)
            {
                quoted = quoted != (text[i] == u'"');
                depth += !quoted && text[i] == u'(' ? 1 : 0;
                depth -= !quoted && text[i] == u')' && depth != 0 ? 1 : 0;

                if (!quoted && depth == 0 && separators.find(text[i]) != std::u16string_view::npos)
                {
                    visit(text.substr(start, i - start), text[i]);
                    start = i + 1;
                }
            }

            visit(text.substr(start), u'\0');
        }
    }

    std::u16string device_node_to_text(const std::span<const std::byte> node)
    {
        const auto type = number_at(node, 0, 1);
        const auto subtype = number_at(node, 1, 1);

        if (type == end)
        {
            return subtype == end_instance ? u"," : u"";
        }

        if (type == media && subtype == file_path)
        {
            std::u16string name((node.size() - header_size) / sizeof(char16_t), u'\0');
            std::memcpy(name.data(), node.data() + header_size, name.size() * sizeof(char16_t));

            return name.substr(0, name.find(u'\0'));
        }

        auto text = special_text(node);
        const auto* kind = layout_of(node);

        if (text.empty() && kind)
        {
            text = fields_text(*kind, node);
        }
        else if (text.empty())
        {
            const auto of_type = std::ranges::find(unnamed, type, &named_number::number);
            text = of_type != unnamed.end() ? std::string{of_type->name} + "(" : "Path(" + std::to_string(type) + ",";
            text += std::to_string(subtype);
            text += node.size() > header_size ? "," + digits(node.subspan(header_size)) + ")" : ")";
        }

        return {text.begin(), text.end()};
    }

    std::u16string device_path_to_text(std::span<const std::byte> path)
    {
        std::u16string text{};

        while (path.size() >= header_size)
        {
            const auto length = number_at(path, 2, 2);

            if (length < header_size || length > path.size())
            {
                break;
            }

            const auto part = device_node_to_text(path.first(length));

            if (!text.empty() && !text.ends_with(u',') && part != u",")
            {
                text += u'/';
            }

            text += part;
            path = path.subspan(length);
        }

        return text;
    }

    std::vector<std::byte> text_to_device_node(const std::u16string_view text)
    {
        const auto bracket = text.find(u'(');

        if (bracket != std::u16string_view::npos && text.ends_with(u')')
            && std::ranges::all_of(text, [](const char16_t unit) { return unit < 0x80; }))
        {
            std::string plain{};

            std::ranges::transform(text, std::back_inserter(plain), [](const char16_t unit) {
                return static_cast<char>(unit);
            });

            const auto name = std::string_view{plain}.substr(0, bracket);
            const auto inner = text.substr(bracket + 1, text.size() - bracket - 2);

            if (name == "Uri")
            {
                auto node = make_node(messaging, uri, header_size + inner.size());
                std::memcpy(node.data() + header_size, plain.data() + bracket + 1, inner.size());

                return node;
            }

            arguments given{};

            split(inner, u",", [&](const std::u16string_view part, char16_t) {
                auto& argument = given.emplace_back();

                std::ranges::for_each(part, [&](const char16_t unit) {
                    if (unit != u' ')
                    {
                        argument += static_cast<char>(unit);
                    }
                });
            });

            const auto kind = std::ranges::find(layouts, name, &layout::name);

            if (kind != layouts.end())
            {
                return node_of(*kind, given);
            }

            if (auto node = special_node(name, given))
            {
                return *node;
            }
        }

        auto node = make_node(media, file_path, header_size + (text.size() + 1) * sizeof(char16_t));
        std::memcpy(node.data() + header_size, text.data(), text.size() * sizeof(char16_t));

        return node;
    }

    bool is_device_path(std::span<const std::byte> data)
    {
        while (data.size() >= header_size)
        {
            const auto length = std::to_integer<size_t>(data[2]) | std::to_integer<size_t>(data[3]) << 8;

            if (length < header_size || length > data.size())
            {
                return false;
            }

            if (data[0] == std::byte{device_path::type_end} && data[1] == std::byte{device_path::subtype_end_entire})
            {
                return true;
            }

            data = data.subspan(length);
        }

        return false;
    }

    std::vector<std::byte> text_to_device_path(const std::u16string_view text)
    {
        bytes path{};

        split(text, u"/,", [&path](const std::u16string_view part, const char16_t separator) {
            if (!part.empty())
            {
                std::ranges::copy(text_to_device_node(part), std::back_inserter(path));
            }

            if (separator == u',')
            {
                std::ranges::copy(make_node(end, end_instance, header_size), std::back_inserter(path));
            }
        });

        return path;
    }
}
