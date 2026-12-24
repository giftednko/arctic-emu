#include "../uefi_internal.hpp"
#include "../boot/uefi_device_path.hpp"

#include <algorithm>
#include <ranges>

// The protocols that are no device of the machine: a firmware's library for the programs it starts.

namespace sogen
{
    namespace
    {
        constexpr std::array<uint8_t, 4>
            end_of_path{uefi::device_path::type_end, uefi::device_path::subtype_end_entire, 4, 0};

        constexpr std::array<uint8_t, 4> end_of_instance{uefi::device_path::type_end, 0x01, 4, 0};
        constexpr size_t node_header = 4;

        // SplitMix64.
        uint64_t next_random(uint64_t& state)
        {
            state += 0x9E3779B97F4A7C15;

            auto number = state;
            number = (number ^ (number >> 30)) * 0xBF58476D1CE4E5B9;
            number = (number ^ (number >> 27)) * 0x94D049BB133111EB;

            return number ^ (number >> 31);
        }

        // The nodes of a path up to its end, those between two of its instances among them.
        std::optional<std::vector<std::byte>> whole_path(const uefi_emulator::impl& firmware, const uint64_t path)
        {
            constexpr size_t longest = 0x10000;
            std::vector<std::byte> nodes{};

            for (auto node = path; path != 0 && nodes.size() < longest;)
            {
                const auto header = firmware.read<std::array<uint8_t, 4>>(node);
                const size_t length = header[2] | header[3] << 8;

                if (header[0] == end_of_path[0] && header[1] == end_of_path[1])
                {
                    return nodes;
                }

                if (length < node_header)
                {
                    return std::nullopt;
                }

                const auto start = nodes.size();
                nodes.resize(start + length);

                if (!firmware.try_read_memory(node, nodes.data() + start, length))
                {
                    return std::nullopt;
                }

                node += length;
            }

            return std::nullopt;
        }

        // Where the first instance of a path is over.
        size_t end_of_first(const std::span<const std::byte> path)
        {
            size_t offset{};

            while (offset + node_header <= path.size()
                   && !std::ranges::equal(path.subspan(offset, 2), std::as_bytes(std::span{end_of_instance}).first(2)))
            {
                offset += std::to_integer<size_t>(path[offset + 2]) | std::to_integer<size_t>(path[offset + 3]) << 8;
            }

            return offset;
        }

        void append(std::vector<std::byte>& path, const auto& more)
        {
            const auto bytes = std::as_bytes(std::span{more});
            path.insert(path.end(), bytes.begin(), bytes.end());
        }

        uint64_t give(uefi_emulator::impl& firmware, const std::span<const std::byte> data)
        {
            const auto place = firmware.allocate_pool(uefi::boot_services_data, data.size());

            if (place != 0)
            {
                firmware.write_memory(place, data.data(), data.size());
            }

            return place;
        }

        uint64_t give_path(uefi_emulator::impl& firmware, std::vector<std::byte> nodes)
        {
            append(nodes, end_of_path);
            return give(firmware, nodes);
        }

        uint64_t give_text(uefi_emulator::impl& firmware, const std::u16string& text)
        {
            return give(firmware, std::as_bytes(std::span{text.c_str(), text.size() + 1}));
        }

        constexpr char16_t to_small(const char16_t unit)
        {
            return uefi::is_small(static_cast<char16_t>(unit + 0x20)) ? static_cast<char16_t>(unit + 0x20) : unit;
        }

        constexpr bool is_of_short_name(const char16_t unit)
        {
            constexpr std::u16string_view others{u"0123456789\\._^$~!#%&-{}()@`'"};

            return unit != 0 && unit < 0x100
                && (uefi::is_small(unit) || to_small(unit) != unit || others.find(unit) != std::u16string_view::npos);
        }

        // Whether a text is what a pattern with '*', '?' and sets as in "[a-z]" describes, whatever the case.
        bool matches(const std::u16string_view text, std::u16string_view pattern)
        {
            if (pattern.empty())
            {
                return text.empty();
            }

            const auto kind = pattern.front();

            pattern.remove_prefix(1);

            if (kind == u'*')
            {
                return matches(text, pattern)
                    || (!text.empty() && matches(text.substr(1), std::u16string{u'*'} + std::u16string{pattern}));
            }

            if (text.empty())
            {
                return false;
            }

            const auto unit = uefi::to_capital(text.front());

            if (kind == u'[')
            {
                const auto close = std::min(pattern.find(u']'), pattern.size());
                const auto set = pattern.substr(0, close);
                bool found{};

                for (size_t i = 0; i < set.size() && !found; ++i)
                {
                    const auto range = i + 2 < set.size() && set[i + 1] == u'-';
                    found = unit >= uefi::to_capital(set[i]) && unit <= uefi::to_capital(set[range ? i + 2 : i]);
                    i += range ? 2 : 0;
                }

                return found && matches(text.substr(1), pattern.substr(std::min(close + 1, pattern.size())));
            }

            return (kind == u'?' || uefi::to_capital(kind) == unit) && matches(text.substr(1), pattern);
        }
    }

    void uefi_emulator::impl::build_utilities()
    {
        uint64_t library{};

        const auto install = [&](const uefi::guid& id,
                                 const std::string_view name,
                                 const std::span<const std::string_view> services,
                                 const std::map<std::string_view, handler>& handlers,
                                 const uint64_t further = 0) {
            const auto table = this->allocate_firmware(services.size() * 8 + further);
            this->fill_table(table, 0, name, services, handlers);
            this->install_protocol(library, id, table);

            return table;
        };

        // --[ Device paths ]--------------------------------------------------------------------------------------

        std::map<std::string_view, handler> paths{};

        paths["GetDevicePathSize"] = [this](call& c) {
            const auto path = whole_path(*this, c.arg(0));
            return path ? path->size() + end_of_path.size() : 0;
        };

        paths["DuplicateDevicePath"] = [this](call& c) {
            auto path = whole_path(*this, c.arg(0));
            return path ? give_path(*this, std::move(*path)) : 0;
        };

        // What is not there counts as empty.
        paths["AppendDevicePath"] = [this](call& c) {
            auto path = whole_path(*this, c.arg(0));
            const auto more = whole_path(*this, c.arg(1));

            if ((c.arg(0) != 0 && !path) || (c.arg(1) != 0 && !more))
            {
                return uint64_t{0};
            }

            auto nodes = std::move(path).value_or(std::vector<std::byte>{});
            append(nodes, more.value_or(std::vector<std::byte>{}));

            return give_path(*this, std::move(nodes));
        };

        paths["AppendDeviceNode"] = [this](call& c) {
            auto path = whole_path(*this, c.arg(0));

            if (c.arg(0) != 0 && !path)
            {
                return uint64_t{0};
            }

            auto nodes = std::move(path).value_or(std::vector<std::byte>{});

            if (c.arg(1) != 0)
            {
                std::vector<std::byte> node(this->read<uint16_t>(c.arg(1) + 2));
                this->read_memory(c.arg(1), node.data(), node.size());
                append(nodes, node);
            }

            return give_path(*this, std::move(nodes));
        };

        paths["AppendDevicePathInstance"] = [this](call& c) {
            auto path = whole_path(*this, c.arg(0));
            const auto more = whole_path(*this, c.arg(1));

            if (!more || (c.arg(0) != 0 && !path))
            {
                return uint64_t{0};
            }

            auto nodes = std::move(path).value_or(std::vector<std::byte>{});

            if (c.arg(0) != 0)
            {
                append(nodes, end_of_instance);
            }

            append(nodes, *more);

            return give_path(*this, std::move(nodes));
        };

        paths["GetNextDevicePathInstance"] = [this](call& c) {
            const auto place = c.arg(0) != 0 ? this->read<uint64_t>(c.arg(0)) : 0;
            const auto path = whole_path(*this, place);

            if (c.arg(1) != 0)
            {
                this->write<uint64_t>(c.arg(1), 0);
            }

            if (!path)
            {
                return uint64_t{0};
            }

            const auto length = std::min(end_of_first(*path), path->size());
            const auto instance = give_path(*this, {path->begin(), path->begin() + static_cast<ptrdiff_t>(length)});

            if (c.arg(1) != 0)
            {
                this->write<uint64_t>(c.arg(1), length + end_of_path.size());
            }

            this->write<uint64_t>(c.arg(0), length < path->size() ? place + length + end_of_instance.size() : 0);

            return instance;
        };

        paths["IsDevicePathMultiInstance"] = [this](call& c) {
            const auto path = whole_path(*this, c.arg(0));
            return uint64_t{path && end_of_first(*path) < path->size() ? 1U : 0U};
        };

        paths["CreateDeviceNode"] = [this](call& c) {
            const auto length = c.arg<uint16_t>(2);

            if (length < node_header)
            {
                return uint64_t{0};
            }

            std::vector<std::byte> node(length);
            node[0] = c.arg<std::byte>(0);
            node[1] = c.arg<std::byte>(1);
            node[2] = static_cast<std::byte>(length);
            node[3] = static_cast<std::byte>(length >> 8);

            return give(*this, node);
        };

        constexpr std::array<std::string_view, 8> path_services{
            "GetDevicePathSize",
            "DuplicateDevicePath",
            "AppendDevicePath",
            "AppendDeviceNode",
            "AppendDevicePathInstance",
            "GetNextDevicePathInstance",
            "IsDevicePathMultiInstance",
            "CreateDeviceNode",
        };

        install(uefi::guids::device_path_utilities, "DevicePathUtilities", path_services, paths);

        std::map<std::string_view, handler> texts{};

        texts["ConvertDeviceNodeToText"] = [this](call& c) {
            const auto length = c.arg(0) != 0 ? this->read<uint16_t>(c.arg(0) + 2) : uint16_t{0};

            if (length < node_header)
            {
                return uint64_t{0};
            }

            std::vector<std::byte> node(length);
            this->read_memory(c.arg(0), node.data(), node.size());

            return give_text(*this, uefi::device_node_to_text(node));
        };

        texts["ConvertDevicePathToText"] = [this](call& c) {
            const auto path = whole_path(*this, c.arg(0));
            return path ? give_text(*this, uefi::device_path_to_text(*path)) : 0;
        };

        texts["ConvertTextToDeviceNode"] = [this](call& c) {
            return c.arg(0) != 0 ? give(*this, uefi::text_to_device_node(this->read_string(c.arg(0)))) : 0;
        };

        texts["ConvertTextToDevicePath"] = [this](call& c) {
            return c.arg(0) != 0 ? give_path(*this, uefi::text_to_device_path(this->read_string(c.arg(0)))) : 0;
        };

        constexpr std::array<std::string_view, 2> to_text{"ConvertDeviceNodeToText", "ConvertDevicePathToText"};
        constexpr std::array<std::string_view, 2> from_text{"ConvertTextToDeviceNode", "ConvertTextToDevicePath"};

        install(uefi::guids::device_path_to_text, "DevicePathToText", to_text, texts);
        install(uefi::guids::device_path_from_text, "DevicePathFromText", from_text, texts);

        // --[ The processors (UEFI Platform Initialization, volume 2, 13.4) ]----------------------------------------

        constexpr uint64_t processors = 1;
        std::map<std::string_view, handler> multi{};

        multi["GetNumberOfProcessors"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write(c.arg(1), uint64_t{processors});
            this->write(c.arg(2), uint64_t{processors});

            return uefi::success;
        };

        multi["GetProcessorInfo"] = [this](call& c) {
            // The number may ask for the place of the processor in the longer form as well.
            constexpr uint64_t with_topology = uint64_t{1} << 24;

            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            if ((c.arg(1) & ~with_topology) >= processors)
            {
                return uefi::not_found;
            }

            constexpr uint32_t starts_the_machine = 1;
            constexpr uint32_t enabled = 2;
            constexpr uint32_t healthy = 4;

            this->write<uint64_t>(c.arg(2), 0);
            this->write<std::array<uint32_t, 4>>(c.arg(2) + 8, {starts_the_machine | enabled | healthy, 0, 0, 0});

            if ((c.arg(1) & with_topology) != 0)
            {
                this->write(c.arg(2) + 24, std::array<uint32_t, 6>{});
            }

            return uefi::success;
        };

        multi["StartupAllAPs"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (c.arg(6) != 0)
            {
                this->write<uint64_t>(c.arg(6), 0);
            }

            return uefi::not_started;
        };

        // The only processor is the one that asks, and it is none of those the others are about.
        const auto of_another = [](const size_t number) {
            return [number](call& c) {
                return c.arg(number) >= processors ? uefi::not_found : uefi::invalid_parameter;
            };
        };

        multi["StartupThisAP"] = of_another(2);
        multi["SwitchBSP"] = of_another(1);
        multi["EnableDisableAP"] = of_another(1);

        multi["WhoAmI"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(1), 0);

            return uefi::success;
        };

        constexpr std::array<std::string_view, 7> processor_services{
            "GetNumberOfProcessors",
            "GetProcessorInfo",
            "StartupAllAPs",
            "StartupThisAP",
            "SwitchBSP",
            "EnableDisableAP",
            "WhoAmI",
        };

        install(uefi::guids::mp_services, "MpServices", processor_services, multi);

        // --[ Random numbers ]---------------------------------------------------------------------------------------

        constexpr std::array algorithms{uefi::guids::rng_ctr_256, uefi::guids::rng_raw};
        std::map<std::string_view, handler> random{};

        random["GetInfo"] = [this, algorithms](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto room = this->read<uint64_t>(c.arg(1));

            this->write<uint64_t>(c.arg(1), sizeof(algorithms));

            if (room < sizeof(algorithms))
            {
                return uefi::buffer_too_small;
            }

            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write(c.arg(2), algorithms);

            return uefi::success;
        };

        // A run whose clock is given is the same each time, and so are its random numbers.
        this->random_state = static_cast<uint64_t>(this->started.time_since_epoch().count());

        random["GetRNG"] = [this](call& c) {
            constexpr uint64_t least_raw = 32;
            const auto length = c.arg(2);

            if (length == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto algorithm = c.arg(1) != 0 ? this->read<uefi::guid>(c.arg(1)) : uefi::guids::rng_ctr_256;

            if (algorithm != uefi::guids::rng_ctr_256 && algorithm != uefi::guids::rng_raw)
            {
                return uefi::unsupported;
            }

            if ((algorithm == uefi::guids::rng_raw && length < least_raw) || length > this->ram_top)
            {
                return uefi::invalid_parameter;
            }

            std::vector<uint64_t> numbers((length + 7) / 8);
            std::ranges::generate(numbers, [this] { return next_random(this->random_state); });
            this->write_memory(c.arg(3), numbers.data(), length);

            return uefi::success;
        };

        constexpr std::array<std::string_view, 2> random_services{"GetInfo", "GetRNG"};

        install(uefi::guids::rng, "RandomNumbers", random_services, random);

        // --[ The timestamp ]-------------------------------------------------------------------------------------

        // It counts nanoseconds of the machine, all 64 bits of them.
        std::map<std::string_view, handler> timestamp{};

        timestamp["GetTimestamp"] = [this](call&) {
            return this->time_at_a_reading();
        };

        timestamp["GetProperties"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            constexpr uint64_t nanoseconds_in_a_second = 1'000'000'000;

            this->write<uint64_t>(c.arg(0) + uefi::timestamp_properties::frequency, nanoseconds_in_a_second);
            this->write<uint64_t>(c.arg(0) + uefi::timestamp_properties::end_value, ~uint64_t{0});

            return uefi::success;
        };

        constexpr std::array<std::string_view, 2> timestamp_services{"GetTimestamp", "GetProperties"};

        install(uefi::guids::timestamp, "Timestamp", timestamp_services, timestamp);

        // --[ Names and their case ]---------------------------------------------------------------------------------

        std::map<std::string_view, handler> names{};

        names["StriColl"] = [this](call& c) {
            const auto first = this->read_string(c.arg(1));
            const auto second = this->read_string(c.arg(2));

            for (size_t i = 0;; ++i)
            {
                const auto a = i < first.size() ? uefi::to_capital(first[i]) : u'\0';
                const auto b = i < second.size() ? uefi::to_capital(second[i]) : u'\0';

                if (a != b || a == 0)
                {
                    return static_cast<uint64_t>(static_cast<int64_t>(a) - static_cast<int64_t>(b));
                }
            }
        };

        names["MetaiMatch"] = [this](call& c) {
            return uint64_t{matches(this->read_string(c.arg(1)), this->read_string(c.arg(2))) ? 1U : 0U};
        };

        const auto change = [this](char16_t (*to)(char16_t)) {
            return [this, to](call& c) {
                auto text = this->read_string(c.arg(1));
                std::ranges::transform(text, text.begin(), to);
                this->write_memory(c.arg(1), text.data(), text.size() * sizeof(char16_t));

                return uefi::success;
            };
        };

        names["StrLwr"] = change(to_small);
        names["StrUpr"] = change(uefi::to_capital);

        names["FatToStr"] = [this](call& c) {
            uint64_t length{};

            for (; length < c.arg(1); ++length)
            {
                const auto byte = this->read<uint8_t>(c.arg(2) + length);

                if (byte == 0)
                {
                    break;
                }

                this->write<char16_t>(c.arg(3) + length * sizeof(char16_t), byte);
            }

            this->write<char16_t>(c.arg(3) + length * sizeof(char16_t), 0);

            return uefi::success;
        };

        // Tells whether a character had to be replaced, so that the name needs its long form.
        names["StrToFat"] = [this](call& c) {
            uint64_t used{};
            bool replaced{};

            for (const auto unit : this->read_string(c.arg(1)))
            {
                if (used >= c.arg(2))
                {
                    break;
                }

                if (unit == u'.' || unit == u' ')
                {
                    continue;
                }

                const auto fits = is_of_short_name(unit);
                replaced = replaced || !fits;

                this->write<uint8_t>(
                    c.arg(3) + used++, fits ? static_cast<uint8_t>(uefi::to_capital(unit)) : uint8_t{'_'}
                );
            }

            return uint64_t{replaced ? 1U : 0U};
        };

        constexpr std::array<std::string_view, 6> name_services{
            "StriColl",
            "MetaiMatch",
            "StrLwr",
            "StrUpr",
            "FatToStr",
            "StrToFat",
        };

        const auto speak = [&](const uefi::guid& id, const std::string_view name, const std::string_view language) {
            const auto table = install(id, name, name_services, names, sizeof(uint64_t));
            const auto text = this->allocate_firmware(language.size() + 1);

            this->write_memory(text, language.data(), language.size());
            this->write<uint64_t>(table + name_services.size() * 8, text);
        };

        speak(uefi::guids::unicode_collation2, "UnicodeCollation2", "en");
        speak(uefi::guids::unicode_collation, "UnicodeCollation", "eng");
    }
}
