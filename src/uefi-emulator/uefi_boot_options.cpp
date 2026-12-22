#include "uefi_internal.hpp"
#include "uefi_boot_options.hpp"

#include <algorithm>
#include <limits>

// The boot options (UEFI 2.10, 3.1) and the consoles among the firmware's variables.

namespace sogen
{
    namespace
    {
        constexpr uint32_t for_boot_and_runtime = uefi::variable_bootservice_access | uefi::variable_runtime_access;
        constexpr uint32_t stored = for_boot_and_runtime | uefi::variable_non_volatile;
        constexpr std::array end_of_path{std::byte{uefi::device_path::type_end}, std::byte{uefi::device_path::subtype_end_entire},
                                         std::byte{4}, std::byte{0}};

        uefi::variable_key key_of(const std::u16string_view name)
        {
            return {uefi::guids::global_variable, std::u16string{name}};
        }

        uefi::variable_key key_of_option(const uint32_t number, const std::u16string_view kind = u"Boot")
        {
            constexpr std::u16string_view digits = u"0123456789ABCDEF";
            std::u16string name{kind};
            for (int shift = 12; shift >= 0; shift -= 4)
            {
                name += digits[(number >> shift) & 0xF];
            }
            return key_of(name);
        }

        // The nodes of a path that somebody stored, without its end, or nothing for what is no path.
        std::optional<std::span<const std::byte>> nodes_of(const std::span<const std::byte> path)
        {
            constexpr size_t header = 4;
            for (size_t place = 0; place + header <= path.size();)
            {
                if (path[place] == std::byte{uefi::device_path::type_end})
                {
                    return path.first(place);
                }
                const auto length = std::to_integer<size_t>(path[place + 2]) | std::to_integer<size_t>(path[place + 3]) << 8;
                if (length < header)
                {
                    break;
                }
                place += length;
            }
            return std::nullopt;
        }

        struct option_names
        {
            std::u16string_view option{};
            std::u16string_view order{};
        };

        option_names names_of(const uefi_emulator::impl::option_kind kind)
        {
            switch (kind)
            {
            case uefi_emulator::impl::option_kind::driver:
                return {.option = u"Driver", .order = u"DriverOrder"};
            case uefi_emulator::impl::option_kind::preparation:
                return {.option = u"SysPrep", .order = u"SysPrepOrder"};
            case uefi_emulator::impl::option_kind::recovery:
                return {.option = u"PlatformRecovery"};
            default:
                return {.option = u"Boot", .order = u"BootOrder"};
            }
        }

        template <typename T>
        void append(std::vector<std::byte>& data, const T& value)
        {
            const auto bytes = std::as_bytes(std::span{&value, 1});
            data.insert(data.end(), bytes.begin(), bytes.end());
        }
    }

    std::optional<uefi::load_option> uefi::read_load_option(const std::span<const std::byte> data)
    {
        constexpr size_t name_place = sizeof(uint32_t) + sizeof(uint16_t);
        if (data.size() < name_place)
        {
            return std::nullopt;
        }

        load_option option{};
        uint16_t path_size{};
        std::memcpy(&option.attributes, data.data(), sizeof(option.attributes));
        std::memcpy(&path_size, data.data() + sizeof(option.attributes), sizeof(path_size));
        for (auto place = name_place; place + sizeof(char16_t) <= data.size(); place += sizeof(char16_t))
        {
            char16_t letter{};
            std::memcpy(&letter, data.data() + place, sizeof(letter));
            if (letter != 0)
            {
                option.description += letter;
                continue;
            }

            const auto rest = data.subspan(place + sizeof(letter));
            if (rest.size() < path_size)
            {
                return std::nullopt;
            }
            option.path.assign(rest.begin(), rest.begin() + path_size);
            option.data.assign(rest.begin() + path_size, rest.end());
            return option;
        }
        return std::nullopt;
    }

    std::vector<std::byte> uefi::write_load_option(const load_option& option)
    {
        std::vector<std::byte> data{};
        append(data, option.attributes);
        append(data, static_cast<uint16_t>(option.path.size()));
        for (const auto letter : option.description)
        {
            append(data, letter);
        }
        append(data, char16_t{});
        data.insert(data.end(), option.path.begin(), option.path.end());
        data.insert(data.end(), option.data.begin(), option.data.end());
        return data;
    }

    std::optional<uefi_emulator::impl::image_origin> uefi_emulator::impl::origin_of(const std::span<const std::byte> path) const
    {
        const auto nodes = nodes_of(path);
        if (!nodes || nodes->empty())
        {
            return std::nullopt;
        }

        const auto device = this->read_device_path(*this->find_protocol(this->boot_device, uefi::guids::device_path));
        image_origin origin{.device = this->boot_device, .device_part = device.size()};
        const auto put = [&](std::span<const std::byte> file) {
            const auto of_the_drive = uefi::file_path_node(uefi::file_of_a_drive);
            if (file.empty())
            {
                file = of_the_drive;
            }
            origin.path = device;
            origin.path->insert(origin.path->end(), file.begin(), file.end());
            return file_of(origin).empty() ? std::nullopt : std::optional{origin};
        };
        constexpr std::array file_node{std::byte{4}, std::byte{4}};
        if (std::ranges::equal(nodes->first(file_node.size()), file_node))
        {
            return put(*nodes);
        }
        if (nodes->size() >= device.size() && std::ranges::equal(nodes->first(device.size()), device))
        {
            return put(nodes->subspan(device.size()));
        }

        // The node of a partition has its signature and the kinds of the table and of the signature at its end.
        constexpr size_t partition_node_size = 42;
        constexpr size_t signature_place = 24;
        const auto own_node = std::span{device}.last(partition_node_size);
        if (nodes->size() >= partition_node_size && std::ranges::equal(nodes->first(4), own_node.first(4)) &&
            std::ranges::equal(nodes->first(partition_node_size).subspan(signature_place), own_node.subspan(signature_place)))
        {
            return put(nodes->subspan(partition_node_size));
        }
        return std::nullopt;
    }

    // What loads the image of a machine that starts from the network.
    uint64_t uefi_emulator::impl::network_loader() const
    {
        return this->settings.http_boot ? this->web_loader.handle : this->base_code.handle;
    }

    uint16_t uefi_emulator::impl::option_of_given_image()
    {
        const auto from_network = this->settings.network_boot;
        const auto given =
            from_network
                ? image_origin{.path = this->read_device_path(*this->find_protocol(this->network_loader(), uefi::guids::device_path))}
                : this->first_image_origin();
        const auto file = file_of(given);
        const auto leads_there = [&](const uefi::load_option& option) {
            const auto nodes = nodes_of(option.path);
            const auto origin = from_network ? std::nullopt : this->origin_of(option.path);
            return from_network ? nodes && std::ranges::equal(*nodes, *given.path) : origin && uefi::same_name(file_of(*origin), file);
        };

        std::optional<uint16_t> number{};
        std::optional<uint16_t> free{};
        for (uint32_t i = 0; i <= std::numeric_limits<uint16_t>::max() && !number; ++i)
        {
            const auto candidate = static_cast<uint16_t>(i);
            const auto found = this->variables.find(key_of_option(candidate));
            if (found == this->variables.end())
            {
                free = free.value_or(candidate);
                continue;
            }
            const auto option = uefi::read_load_option(found->second.data);
            if (option && leads_there(*option))
            {
                number = candidate;
            }
        }
        if (!number)
        {
            // A firmware makes an option of every device it can start from, and puts it behind the others.
            number = free.value();
            auto path = *given.path;
            path.insert(path.end(), end_of_path.begin(), end_of_path.end());
            this->variables[key_of_option(*number)] = {
                .attributes = stored,
                .data = uefi::write_load_option({.attributes = uefi::load_option::active,
                                                 .description = from_network ? u"The network" : file.substr(file.rfind(u'\\') + 1),
                                                 .path = std::move(path)}),
            };
            append(this->variables.try_emplace(key_of(u"BootOrder"), uefi::variable{.attributes = stored}).first->second.data, *number);
        }
        return *number;
    }

    void uefi_emulator::impl::start_given_image()
    {
        if (!this->starts_from_disk() && is_windows_boot_application(this->settings.image))
        {
            throw std::runtime_error(utf8_path_string(this->settings.image) +
                                     " is a Windows boot application: the Windows Boot Manager starts it, with parameters of its "
                                     "own, and the firmware cannot");
        }

        const auto option = this->option_at(this->manager.given.value(), option_kind::boot);
        const auto path = this->path_of_given_image();
        boot_entry entry{.name = uefi::to_utf8(path.substr(path.find_last_of(u'\\') + 1))};
        if (const auto& given = this->settings.load_options; !given.empty())
        {
            const auto text = std::as_bytes(std::span{given.c_str(), given.size() + 1});
            entry.load_options.assign(text.begin(), text.end());
        }
        else if (option)
        {
            entry.load_options = option->data;
        }

        const auto name = entry.name;
        const auto is_let_in = [this, name](const uefi::status status) {
            const auto refused = status == uefi::security_violation || status == uefi::access_denied;
            if (refused)
            {
                this->fail("The firmware did not start " + name + ": secure boot does not let it");
            }
            return !refused;
        };
        if (this->settings.network_boot)
        {
            entry.origin.path = this->read_device_path(*this->find_protocol(this->network_loader(), uefi::guids::device_path));
            this->start_from_loader(std::move(entry), [this, name, is_let_in](const uefi::status status) {
                if (is_let_in(status) && status != uefi::success)
                {
                    this->fail("The network does not lead the machine to " + name + " as an EFI image for x64 (status " +
                               uefi::hex(status) + ")");
                }
            });
            return;
        }

        entry.origin = this->first_image_origin();
        const auto status = this->start_boot_entry(entry, this->read_given_image());
        if (is_let_in(status) && status != uefi::success)
        {
            const auto file = utf8_path_string(this->given_file());
            throw std::runtime_error((this->starts_from_disk() ? "What the disk in " + file + " is started by" : file) +
                                     " is not an EFI image for x64 (status " + uefi::hex(status) + ")");
        }
    }

    bool uefi_emulator::impl::start_from_loader(boot_entry entry, std::function<void(uefi::status)> then)
    {
        auto path = entry.origin.path.value();
        if (!this->locate_device(uefi::guids::load_file, path))
        {
            return false;
        }
        path.insert(path.end(), end_of_path.begin(), end_of_path.end());
        const auto place = this->allocate_pool(uefi::boot_services_data, path.size());
        if (place == 0)
        {
            return false;
        }
        this->write_memory(place, path.data(), path.size());
        const auto origin = entry.origin;
        this->fetch_image(origin, place, true,
                          [this, place, entry = std::move(entry), then = std::move(then)](const std::optional<std::vector<std::byte>>& data,
                                                                                          const image_origin& found) mutable {
                              this->free_pool(place);
                              entry.origin = found;
                              then(data ? this->start_boot_entry(entry, *data) : uefi::not_found);
                          });
        return true;
    }

    void uefi_emulator::impl::set_current_option(const uint16_t number)
    {
        std::vector<std::byte> current{};
        append(current, number);
        this->variables[key_of(u"BootCurrent")] = {.attributes = for_boot_and_runtime, .data = std::move(current)};
    }

    std::vector<uint16_t> uefi_emulator::impl::numbers_in(const std::u16string_view name) const
    {
        const auto found = this->variables.find(key_of(name));
        std::vector<uint16_t> numbers(found != this->variables.end() ? found->second.data.size() / sizeof(uint16_t) : 0);
        if (!numbers.empty())
        {
            std::memcpy(numbers.data(), found->second.data.data(), numbers.size() * sizeof(uint16_t));
        }
        return numbers;
    }

    std::optional<uefi::load_option> uefi_emulator::impl::option_at(const uint16_t number, const option_kind kind) const
    {
        const auto found = this->variables.find(key_of_option(number, names_of(kind).option));
        return found != this->variables.end() ? uefi::read_load_option(found->second.data) : std::nullopt;
    }

    bool uefi_emulator::impl::start_option(const uint16_t number)
    {
        const auto name = uefi::to_utf8(key_of_option(number, names_of(this->manager.kind).option).second);
        const auto option = this->option_at(number, this->manager.kind);
        if (!option)
        {
            this->log.info("UEFI: there is no %s\n", name.c_str());
            return false;
        }

        const auto description = uefi::to_utf8(option->description);
        const auto reconnects = this->manager.kind == option_kind::driver && (option->attributes & uefi::load_option::force_reconnect) != 0;
        const auto origin = this->origin_of(option->path);
        const auto nodes = nodes_of(option->path);
        if (!origin && nodes)
        {
            boot_entry entry{.name = description,
                             .origin = {.path = std::vector<std::byte>{nodes->begin(), nodes->end()}},
                             .load_options = option->data,
                             .reconnects = reconnects};
            const auto tell = [this, name, description](const uefi::status status) {
                this->log.info("UEFI: the machine starts %s, %s, from a device that loads it itself%s\n", name.c_str(), description.c_str(),
                               status == uefi::success ? "" : (", which fails with " + uefi::hex(status)).c_str());
                if (status != uefi::success)
                {
                    this->start_next_option();
                }
            };
            if (this->start_from_loader(std::move(entry), tell))
            {
                return true;
            }
        }
        const auto file = origin ? file_of(*origin) : std::u16string{};
        const auto data = origin ? this->read_boot_file(file.starts_with(u'\\') ? file : u"\\" + file) : std::nullopt;
        if (!data)
        {
            this->log.info("UEFI: %s, %s, does not lead to an image on the partition the machine starts from\n", name.c_str(),
                           description.c_str());
            return false;
        }

        const auto status = this->start_boot_entry({.name = uefi::to_utf8(file.substr(file.rfind(u'\\') + 1)),
                                                    .origin = *origin,
                                                    .load_options = option->data,
                                                    .reconnects = reconnects},
                                                   *data);
        this->log.info("UEFI: the machine starts %s, %s: %s%s\n", name.c_str(), description.c_str(), uefi::to_utf8(file).c_str(),
                       status == uefi::success ? "" : (", which fails with " + uefi::hex(status)).c_str());
        return status == uefi::success;
    }

    void uefi_emulator::impl::begin_boot(const std::optional<uint16_t> given)
    {
        // What a driver writes to BootNext is for the start after this one.
        const auto next = this->numbers_in(u"BootNext");
        this->manager = {.given = given};
        if (!given)
        {
            this->manager.next = next.empty() ? std::nullopt : std::optional{next.front()};
            this->manager.recovers = this->take_recovery_indication();
        }
        this->line_up_options();
        this->start_next_option();
    }

    // The options of a kind are looked for when their turn comes: the images before them may have changed them.
    void uefi_emulator::impl::line_up_options()
    {
        const auto boots = this->manager.kind == option_kind::boot;
        if (boots && this->manager.given)
        {
            this->manager.options = {*this->manager.given};
            return;
        }
        if (this->manager.kind == option_kind::recovery)
        {
            this->manager.options = {0};
            return;
        }
        if (boots && this->manager.recovers)
        {
            return;
        }

        const auto wanted = boots ? this->manager.next : std::nullopt;
        if (wanted)
        {
            this->variable_rules.write(key_of(u"BootNext"), stored, {}, false);
        }
        auto numbers = this->numbers_in(names_of(this->manager.kind).order);
        if (wanted)
        {
            std::erase(numbers, *wanted);
            numbers.insert(numbers.begin(), *wanted);
        }
        for (const auto number : numbers)
        {
            const auto option = this->option_at(number, this->manager.kind);
            const auto takes_part = option && (option->attributes & uefi::load_option::active) != 0 &&
                                    (!boots || (option->attributes & uefi::load_option::category) == 0);
            if (takes_part || (option && wanted == number))
            {
                this->manager.options.push_back(number);
            }
        }
    }

    void uefi_emulator::impl::start_next_option()
    {
        while (true)
        {
            const auto kind = this->manager.kind;
            const auto boots = kind == option_kind::boot || kind == option_kind::recovery;
            if (!this->manager.options.empty())
            {
                const auto number = this->manager.options.front();
                this->manager.options.pop_front();
                if (boots)
                {
                    if (kind == option_kind::boot)
                    {
                        this->set_current_option(number);
                    }
                    this->signal_group(uefi::guids::event_ready_to_boot);
                    this->run_notifications({boot_announced{.option = number}});
                    return;
                }
                if (this->start_option(number))
                {
                    return;
                }
                continue;
            }
            if (kind == option_kind::recovery || (kind == option_kind::boot && this->manager.given))
            {
                break;
            }

            const auto has_drivers = std::exchange(this->manager.has_drivers, false);
            this->manager.kind = static_cast<option_kind>(static_cast<uint8_t>(kind) + 1);
            this->line_up_options();
            if (has_drivers)
            {
                this->tasks.push_back(this->connect_devices());
                this->tasks.back().start();
                this->end_tasks();
                return;
            }
        }

        if (this->manager.last_status)
        {
            this->end_boot(*this->manager.last_status);
        }
        else
        {
            this->fail("No boot option leads to an image the firmware can start");
        }
    }

    void uefi_emulator::impl::end_boot(const uefi::status status)
    {
        this->exit_status = status;
        this->should_stop = true;
        this->emu.stop();
    }

    // The devices are offered to the drivers that have come, and if one of them asks for it, those that have a driver as well.
    guest_task<uefi::status> uefi_emulator::impl::connect_devices()
    {
        const auto there = this->handle_order;
        if (std::exchange(this->manager.reconnects, false))
        {
            for (const auto device : there)
            {
                co_await this->disconnect_controller(device, 0, 0);
            }
        }
        for (const auto device : there)
        {
            co_await this->connect_controller(device, {}, 0, true);
        }
        this->start_next_option();
        co_return uefi::success;
    }

    // What is started where no boot option could be: the file a drive has that brings its own system.
    void uefi_emulator::impl::seed_recovery()
    {
        auto path = uefi::file_path_node(uefi::file_of_a_drive);
        path.insert(path.end(), end_of_path.begin(), end_of_path.end());
        this->variables[key_of_option(0, names_of(option_kind::recovery).option)] = {
            .attributes = for_boot_and_runtime,
            .data = uefi::write_load_option(
                {.attributes = uefi::load_option::active, .description = u"The system of the drive", .path = std::move(path)}),
        };
    }

    // The wish is for one start.
    bool uefi_emulator::impl::take_recovery_indication()
    {
        const auto key = key_of(u"OsIndications");
        const auto found = this->variables.find(key);
        if (found == this->variables.end() || found->second.data.empty() ||
            (found->second.data.front() & std::byte{uefi::start_platform_recovery}) == std::byte{})
        {
            return false;
        }
        std::vector<uint8_t> left(found->second.data.size());
        std::memcpy(left.data(), found->second.data.data(), left.size());
        left.front() &= static_cast<uint8_t>(~uefi::start_platform_recovery);
        this->variable_rules.write(key, found->second.attributes, left, false);
        return true;
    }

    void uefi_emulator::impl::seed_console_variables()
    {
        const auto set = [this](const std::u16string_view name, const uint64_t device) {
            auto path = this->read_device_path(this->find_protocol(device, uefi::guids::device_path).value());
            if (this->terminal_handle != 0)
            {
                // The terminal at the serial port is the console's second device.
                constexpr std::array next_path{std::byte{uefi::device_path::type_end}, std::byte{uefi::device_path::subtype_end_instance},
                                               std::byte{4}, std::byte{0}};
                const auto other = this->read_device_path(this->find_protocol(this->terminal_handle, uefi::guids::device_path).value());
                path.insert(path.end(), next_path.begin(), next_path.end());
                path.insert(path.end(), other.begin(), other.end());
            }
            path.insert(path.end(), end_of_path.begin(), end_of_path.end());
            // The consoles that are used are kept, and those there are to choose from are found again at every start.
            this->variables.try_emplace(key_of(name), uefi::variable{.attributes = stored, .data = path});
            this->variables[key_of(std::u16string{name} + u"Dev")] = {.attributes = for_boot_and_runtime, .data = std::move(path)};
        };
        set(u"ConIn", this->keyboard_handle);
        set(u"ConOut", this->display_handle);
        set(u"ErrOut", this->display_handle);
    }
}
