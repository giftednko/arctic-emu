#include "uefi_internal.hpp"

#include <algorithm>
#include <cinttypes>
#include <fstream>

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;

        constexpr uint64_t descriptor_size = uefi::memory_descriptor::reported_size;

        bool is_known_memory_type(const uint64_t type)
        {
            // The types above 0x70000000 are an OEM's or an operating system's own.
            return type < uefi::memory_type_count || type >= 0x70000000;
        }

        bool outlives_boot_services(const uefi::memory_type type)
        {
            return type == uefi::runtime_services_code || type == uefi::runtime_services_data || type == uefi::acpi_memory_nvs ||
                   type == uefi::reserved_memory;
        }

        std::string_view memory_type_name(const uefi::memory_type type)
        {
            switch (type)
            {
            case uefi::runtime_services_code:
                return "RuntimeServicesCode";
            case uefi::runtime_services_data:
                return "RuntimeServicesData";
            case uefi::acpi_memory_nvs:
                return "ACPIMemoryNVS";
            default:
                return "ReservedMemoryType";
            }
        }

        struct descriptor
        {
            uint64_t start{};
            uint64_t pages{};
            uefi::memory_type type{};
        };

        std::vector<descriptor> memory_map(const impl& firmware)
        {
            std::vector<descriptor> map{};
            const auto add = [&](const uint64_t start, const uint64_t pages, const uefi::memory_type type) {
                if (pages == 0)
                {
                    return;
                }
                if (!map.empty() && map.back().type == type && map.back().start + map.back().pages * uefi::page_size == start)
                {
                    map.back().pages += pages;
                    return;
                }
                map.push_back(descriptor{.start = start, .pages = pages, .type = type});
            };

            auto cursor = firmware.ram_base;
            for (const auto& [start, region] : firmware.regions)
            {
                add(cursor, (start - cursor) / uefi::page_size, uefi::conventional_memory);
                add(start, region.pages, region.type);
                cursor = start + region.pages * uefi::page_size;
            }
            add(cursor, (firmware.ram_top - cursor) / uefi::page_size, uefi::conventional_memory);
            return map;
        }

        std::vector<std::byte> read_bytes(const impl& firmware, const uint64_t address, const uint64_t size)
        {
            std::vector<std::byte> bytes(static_cast<size_t>(size));
            if (size != 0)
            {
                firmware.emu.read_memory(address, bytes.data(), bytes.size());
            }
            return bytes;
        }

        // The bytes of a device path up to its end node, which is not among them.
        std::vector<std::byte> device_path_bytes(const impl& firmware, const uint64_t path)
        {
            std::vector<std::byte> bytes{};
            for (auto node = path; node != 0 && bytes.size() < 0x10000;)
            {
                const auto type = firmware.read<uint8_t>(node);
                const auto length = firmware.read<uint16_t>(node + 2);
                if (type == uefi::device_path::type_end || length < 4)
                {
                    break;
                }
                const auto bytes_of_node = read_bytes(firmware, node, length);
                bytes.insert(bytes.end(), bytes_of_node.begin(), bytes_of_node.end());
                node += length;
            }
            return bytes;
        }

        // The file a device path names on the boot device: the text of its file path nodes, joined.
        std::u16string file_of_device_path(const impl& firmware, const uint64_t path)
        {
            std::u16string file{};
            for (auto node = path; node != 0;)
            {
                const auto type = firmware.read<uint8_t>(node);
                const auto subtype = firmware.read<uint8_t>(node + 1);
                const auto length = firmware.read<uint16_t>(node + 2);
                if (type == uefi::device_path::type_end || length < 4)
                {
                    break;
                }
                if (type == uefi::device_path::type_media && subtype == uefi::device_path::subtype_file_path)
                {
                    const auto text = firmware.read_string(node + 4, (length - 4) / sizeof(char16_t));
                    if (!file.empty() && !file.ends_with(u'\\') && !text.starts_with(u'\\'))
                    {
                        file.push_back(u'\\');
                    }
                    file += text;
                }
                node += length;
            }
            return file;
        }

        // A file of the system partition by the path a program gives it, whatever the case of the letters.
        std::optional<std::filesystem::path> find_on_partition(const impl& firmware, const std::u16string_view guest_path)
        {
            auto current = firmware.partition;
            for (size_t start = 0; start < guest_path.size();)
            {
                auto end = guest_path.find(u'\\', start);
                end = end == std::u16string_view::npos ? guest_path.size() : end;
                const auto part = guest_path.substr(start, end - start);
                start = end + 1;
                if (part.empty() || part == u".")
                {
                    continue;
                }
                if (part == u"..")
                {
                    if (current != firmware.partition)
                    {
                        current = current.parent_path();
                    }
                    continue;
                }

                const auto wanted = uefi::to_utf8(part);
                std::optional<std::filesystem::path> match{};
                std::error_code error{};
                for (const auto& entry : std::filesystem::directory_iterator(uefi::openable(current), error))
                {
                    const auto name = entry.path().filename().string();
                    if (std::ranges::equal(name, wanted, [](const char a, const char b) {
                            return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                        }))
                    {
                        match = current / entry.path().filename();
                        break;
                    }
                }
                if (!match)
                {
                    return std::nullopt;
                }
                current = *match;
            }
            return current;
        }

        uefi::status write_handles(impl& firmware, const std::vector<uint64_t>& handles, const uint64_t size_pointer, const uint64_t buffer)
        {
            const auto needed = handles.size() * sizeof(uint64_t);
            const auto available = firmware.read<uint64_t>(size_pointer);
            firmware.write<uint64_t>(size_pointer, needed);
            if (available < needed || buffer == 0)
            {
                return uefi::buffer_too_small;
            }

            firmware.emu.write_memory(buffer, handles.data(), needed);
            return uefi::success;
        }

        std::vector<uint64_t> search_handles(const impl& firmware, const uint64_t search_type, const uint64_t protocol)
        {
            if (search_type == uefi::locate_all_handles)
            {
                return firmware.handle_order;
            }
            if (search_type == uefi::locate_by_protocol && protocol != 0)
            {
                return firmware.handles_with(firmware.read<uefi::guid>(protocol));
            }
            return {};
        }

        bool is_secure_boot_variable(const impl::variable_key& key)
        {
            return (key.first == uefi::guids::global_variable &&
                    (key.second == u"SecureBoot" || key.second == u"SetupMode" || key.second == u"PK" || key.second == u"KEK")) ||
                   key.first == uefi::guids::image_security_database;
        }
    }

    // --[ Events ]----------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::signal_event(const uint64_t handle)
    {
        const auto entry = this->events.find(handle);
        if (entry == this->events.end())
        {
            return;
        }

        entry->second.signaled = true;
        if ((entry->second.type & uefi::evt_notify_signal) != 0 && entry->second.notify_function != 0)
        {
            this->pending_notifications.push_back(handle);
        }
    }

    void uefi_emulator::impl::signal_group(const uefi::guid& group)
    {
        for (const auto& [handle, entry] : this->events)
        {
            if (entry.group == group)
            {
                this->signal_event(handle);
            }
        }
    }

    void uefi_emulator::impl::fire_due_timers()
    {
        for (auto& [handle, entry] : this->events)
        {
            if (entry.due == 0 || entry.due > this->clock)
            {
                continue;
            }

            entry.due = entry.period == 0 ? 0 : std::max(entry.due + entry.period, this->clock + 1);
            this->signal_event(handle);
        }
    }

    void uefi_emulator::impl::run_notifications(std::function<void()> then)
    {
        while (!this->pending_notifications.empty())
        {
            const auto handle = this->pending_notifications.front();
            this->pending_notifications.pop_front();
            const auto entry = this->events.find(handle);
            if (entry == this->events.end() || entry->second.notify_function == 0)
            {
                continue;
            }

            const std::array<uint64_t, 2> arguments{handle, entry->second.notify_context};
            this->call_guest(entry->second.notify_function, arguments,
                             [this, then = std::move(then)](uint64_t) mutable { this->run_notifications(std::move(then)); });
            return;
        }
        then();
    }

    // --[ Boot services ]---------------------------------------------------------------------------------------------

    void uefi_emulator::impl::register_boot_services(std::map<std::string_view, handler>& handlers)
    {
        // A service that may call the program's notification functions ends through this.
        const auto after_notifications = [this](call& c, const uefi::status result) {
            c.deferred = true;
            this->run_notifications([this, result] { this->finish_service(result); });
            return result;
        };

        handlers["RaiseTPL"] = [](call&) { return uefi::status{uefi::tpl_application}; };
        handlers["RestoreTPL"] = [](call&) { return uefi::success; };

        handlers["AllocatePages"] = [this](call& c) {
            const auto type = c.arg(1);
            const auto pages = c.arg(2);
            const auto result = c.arg(3);
            if (result == 0 || !is_known_memory_type(type) || c.arg(0) > uefi::allocate_address)
            {
                return uefi::invalid_parameter;
            }

            const auto memory_type = static_cast<uefi::memory_type>(type);
            const auto allocated = this->allocate_pages(memory_type, pages, static_cast<uint32_t>(c.arg(0)), this->read<uint64_t>(result));
            if (allocated == 0)
            {
                return c.arg(0) == uefi::allocate_address ? uefi::not_found : uefi::out_of_resources;
            }

            this->write<uint64_t>(result, allocated);
            if (outlives_boot_services(memory_type))
            {
                this->observe(uefi_observation{.what = uefi_observation::kind::runtime_memory_allocated,
                                               .actor = c.caller(),
                                               .target = std::string{memory_type_name(memory_type)},
                                               .address = allocated,
                                               .size = pages * uefi::page_size});
            }
            return uefi::success;
        };

        handlers["FreePages"] = [this](call& c) {
            if ((c.arg(0) & (uefi::page_size - 1)) != 0 || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }
            return this->free_pages(c.arg(0), c.arg(1)) ? uefi::success : uefi::not_found;
        };

        handlers["GetMemoryMap"] = [this](call& c) {
            const auto size_pointer = c.arg(0);
            const auto buffer = c.arg(1);
            if (size_pointer == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto map = memory_map(*this);
            const auto needed = map.size() * descriptor_size;
            const auto available = this->read<uint64_t>(size_pointer);
            this->write<uint64_t>(size_pointer, needed);
            if (c.arg(3) != 0)
            {
                this->write<uint64_t>(c.arg(3), descriptor_size);
            }
            if (c.arg(4) != 0)
            {
                this->write<uint32_t>(c.arg(4), uefi::memory_descriptor::version);
            }
            if (available < needed)
            {
                return uefi::buffer_too_small;
            }
            if (buffer == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            for (size_t i = 0; i < map.size(); ++i)
            {
                const auto entry = buffer + i * descriptor_size;
                const std::array<std::byte, descriptor_size> zeros{};
                this->emu.write_memory(entry, zeros.data(), zeros.size());
                this->write<uint32_t>(entry + uefi::memory_descriptor::type, static_cast<uint32_t>(map[i].type));
                this->write<uint64_t>(entry + uefi::memory_descriptor::physical_start, map[i].start);
                this->write<uint64_t>(entry + uefi::memory_descriptor::number_of_pages, map[i].pages);
                const auto runtime = map[i].type == uefi::runtime_services_code || map[i].type == uefi::runtime_services_data;
                this->write<uint64_t>(entry + uefi::memory_descriptor::attribute, uefi::memory_wb | (runtime ? uefi::memory_runtime : 0));
            }
            this->write<uint64_t>(c.arg(2), this->map_key);
            return uefi::success;
        };

        handlers["AllocatePool"] = [this](call& c) {
            if (c.arg(2) == 0 || !is_known_memory_type(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }

            const auto type = static_cast<uefi::memory_type>(c.arg(0));
            const auto address = this->allocate_pool(type, c.arg(1));
            if (address == 0)
            {
                return uefi::out_of_resources;
            }

            this->write<uint64_t>(c.arg(2), address);
            if (outlives_boot_services(type))
            {
                this->observe(uefi_observation{.what = uefi_observation::kind::runtime_memory_allocated,
                                               .actor = c.caller(),
                                               .target = std::string{memory_type_name(type)},
                                               .address = address,
                                               .size = c.arg(1)});
            }
            return uefi::success;
        };

        handlers["FreePool"] = [this](call& c) { return this->free_pool(c.arg(0)) ? uefi::success : uefi::invalid_parameter; };

        const auto create_event = [this](const uint64_t type, const uint64_t function, const uint64_t context, const uint64_t group,
                                         const uint64_t result) {
            const auto notifies = (type & (uefi::evt_notify_signal | uefi::evt_notify_wait)) != 0;
            if (result == 0 || (notifies && function == 0) ||
                (type & (uefi::evt_notify_signal | uefi::evt_notify_wait)) == (uefi::evt_notify_signal | uefi::evt_notify_wait))
            {
                return uefi::invalid_parameter;
            }

            event created{.type = static_cast<uint32_t>(type), .notify_function = function, .notify_context = context};
            if (group != 0)
            {
                created.group = this->read<uefi::guid>(group);
            }
            else if (type == uefi::evt_signal_exit_boot_services)
            {
                created.group = uefi::guids::event_exit_boot_services;
            }
            else if (type == uefi::evt_signal_virtual_address_change)
            {
                created.group = uefi::guids::event_virtual_address_change;
            }

            const auto handle = this->allocate_firmware(0x10);
            this->events[handle] = created;
            this->write<uint64_t>(result, handle);
            return uefi::success;
        };

        handlers["CreateEvent"] = [create_event](call& c) { return create_event(c.arg(0), c.arg(2), c.arg(3), 0, c.arg(4)); };
        handlers["CreateEventEx"] = [create_event](call& c) { return create_event(c.arg(0), c.arg(2), c.arg(3), c.arg(4), c.arg(5)); };

        handlers["SetTimer"] = [this](call& c) {
            const auto entry = this->events.find(c.arg(0));
            if (entry == this->events.end() || (entry->second.type & uefi::evt_timer) == 0 || c.arg(1) > uefi::timer_relative)
            {
                return uefi::invalid_parameter;
            }

            const auto trigger = std::max<uint64_t>(c.arg(2), 1);
            entry->second.due = c.arg(1) == uefi::timer_cancel ? 0 : this->clock + trigger;
            entry->second.period = c.arg(1) == uefi::timer_periodic ? trigger : 0;
            return uefi::success;
        };

        handlers["SignalEvent"] = [this, after_notifications](call& c) {
            const auto entry = this->events.find(c.arg(0));
            if (entry == this->events.end())
            {
                return uefi::invalid_parameter;
            }

            if (entry->second.group)
            {
                this->signal_group(*entry->second.group);
            }
            else
            {
                this->signal_event(c.arg(0));
            }
            return after_notifications(c, uefi::success);
        };

        handlers["CloseEvent"] = [this](call& c) {
            std::erase_if(this->protocol_notifies, [&](const protocol_notify& notify) { return notify.event == c.arg(0); });
            return this->events.erase(c.arg(0)) != 0 ? uefi::success : uefi::invalid_parameter;
        };

        handlers["CheckEvent"] = [this](call& c) {
            this->pass_a_moment();
            this->fire_due_timers();
            this->service_input(this->machine_time());
            this->read_console_keys();
            const auto entry = this->events.find(c.arg(0));
            if (entry == this->events.end() || (entry->second.type & uefi::evt_notify_signal) != 0)
            {
                return uefi::invalid_parameter;
            }

            const auto signaled = entry->second.signaled;
            entry->second.signaled = false;
            c.deferred = true;
            const auto result = signaled ? uefi::success : uefi::not_ready;
            this->run_notifications([this, result] { this->finish_service(result); });
            return result;
        };

        handlers["WaitForEvent"] = [this](call& c) {
            const auto count = c.arg(0);
            const auto list = c.arg(1);
            const auto index = c.arg(2);
            if (count == 0 || list == 0 || index == 0)
            {
                return uefi::invalid_parameter;
            }

            for (int jumps = 0;;)
            {
                this->fire_due_timers();
                this->service_input(this->machine_time());
                this->read_console_keys();
                uint64_t earliest{};
                for (uint64_t i = 0; i < count; ++i)
                {
                    const auto entry = this->events.find(this->read<uint64_t>(list + i * 8));
                    if (entry == this->events.end() || (entry->second.type & uefi::evt_notify_signal) != 0)
                    {
                        this->write<uint64_t>(index, i);
                        return uefi::invalid_parameter;
                    }
                    if (entry->second.signaled)
                    {
                        entry->second.signaled = false;
                        this->write<uint64_t>(index, i);
                        c.deferred = true;
                        this->run_notifications([this] { this->finish_service(uefi::success); });
                        return uefi::success;
                    }
                    if (entry->second.due != 0 && (earliest == 0 || entry->second.due < earliest))
                    {
                        earliest = entry->second.due;
                    }
                }

                // Nothing else runs while the program waits: the time of the wait passes at once, to the next stroke
                // of the keyboard or to the next timer, whichever is first. With neither, a key can still come.
                constexpr uint64_t nanoseconds_per_clock_unit = 100;
                const auto now = this->machine_time();
                const auto timer = earliest == 0 ? std::optional<uint64_t>{} : now + (earliest - this->clock) * nanoseconds_per_clock_unit;
                const auto stroke = this->timed_inputs.empty() ? std::optional<uint64_t>{} : this->timed_inputs.front().time;
                if (stroke && (!timer || *stroke <= *timer))
                {
                    this->clock += (std::max(*stroke, now) - now + nanoseconds_per_clock_unit - 1) / nanoseconds_per_clock_unit;
                }
                else if (timer && jumps < 2)
                {
                    ++jumps;
                    this->clock = earliest;
                }
                else if (timer || !this->await_input())
                {
                    break;
                }
            }

            this->fail("The program waits for an event that nothing signals, such as a key, at " + c.caller());
            return uefi::not_ready;
        };

        handlers["InstallProtocolInterface"] = [this, after_notifications](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto handle = this->read<uint64_t>(c.arg(0));
            const auto protocol = this->read<uefi::guid>(c.arg(1));
            const auto result = this->install_protocol(handle, protocol, c.arg(3));
            if (result != uefi::success)
            {
                return result;
            }

            this->write<uint64_t>(c.arg(0), handle);
            this->log.info("UEFI: %s installed the protocol %s\n", c.caller().c_str(), uefi::name_of(protocol).c_str());
            return after_notifications(c, uefi::success);
        };

        handlers["ReinstallProtocolInterface"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(1));
            const auto entry = this->handles.find(c.arg(0));
            if (entry == this->handles.end())
            {
                return uefi::invalid_parameter;
            }

            const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) { return item.first == protocol; });
            if (installed == entry->second.end() || installed->second != c.arg(2))
            {
                return uefi::not_found;
            }
            installed->second = c.arg(3);
            return uefi::success;
        };

        handlers["UninstallProtocolInterface"] = [this](call& c) {
            return c.arg(1) == 0 ? uefi::invalid_parameter : this->uninstall_protocol(c.arg(0), this->read<uefi::guid>(c.arg(1)), c.arg(2));
        };

        const auto open_protocol = [this](call& c, const bool test) {
            if (c.arg(1) == 0 || (c.arg(2) == 0 && !test) || !this->handles.contains(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(1));
            const auto found = this->find_protocol(c.arg(0), protocol);
            if (c.arg(2) != 0)
            {
                this->write<uint64_t>(c.arg(2), found.value_or(0));
            }
            if (!found)
            {
                this->log.info("UEFI: %s asked a handle for the protocol %s, which it does not have\n", c.caller().c_str(),
                               uefi::name_of(protocol).c_str());
                return uefi::unsupported;
            }
            if (c.arg(2) != 0)
            {
                this->note_display_user(protocol, c.caller());
            }
            return uefi::success;
        };

        handlers["HandleProtocol"] = [open_protocol](call& c) { return open_protocol(c, false); };
        handlers["OpenProtocol"] = [open_protocol](call& c) {
            return open_protocol(c, (c.arg(5) & uefi::open_protocol_test_protocol) != 0);
        };

        handlers["CloseProtocol"] = [this](call& c) {
            if (c.arg(1) == 0 || !this->handles.contains(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }
            return this->find_protocol(c.arg(0), this->read<uefi::guid>(c.arg(1))) ? uefi::success : uefi::not_found;
        };

        handlers["OpenProtocolInformation"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0 || !this->find_protocol(c.arg(0), this->read<uefi::guid>(c.arg(1))))
            {
                return uefi::not_found;
            }
            this->write<uint64_t>(c.arg(2), 0);
            this->write<uint64_t>(c.arg(3), 0);
            return uefi::success;
        };

        handlers["ProtocolsPerHandle"] = [this](call& c) {
            const auto entry = this->handles.find(c.arg(0));
            if (entry == this->handles.end() || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto count = entry->second.size();
            const auto list = this->allocate_firmware(count * (sizeof(uint64_t) + sizeof(uefi::guid)));
            for (size_t i = 0; i < count; ++i)
            {
                const auto copy = list + count * sizeof(uint64_t) + i * sizeof(uefi::guid);
                this->write(copy, entry->second[i].first);
                this->write<uint64_t>(list + i * sizeof(uint64_t), copy);
            }
            this->write<uint64_t>(c.arg(1), list);
            this->write<uint64_t>(c.arg(2), count);
            return uefi::success;
        };

        handlers["RegisterProtocolNotify"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(2) == 0 || !this->events.contains(c.arg(1)))
            {
                return uefi::invalid_parameter;
            }

            this->protocol_notifies.push_back(protocol_notify{.protocol = this->read<uefi::guid>(c.arg(0)), .event = c.arg(1)});
            this->write<uint64_t>(c.arg(2), c.arg(1));
            return uefi::success;
        };

        handlers["LocateHandle"] = [this](call& c) {
            if (c.arg(3) == 0 || c.arg(0) > uefi::locate_by_protocol || (c.arg(0) == uefi::locate_by_protocol && c.arg(1) == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto found = search_handles(*this, c.arg(0), c.arg(1));
            if (found.empty() && c.arg(1) != 0)
            {
                this->log.info("UEFI: %s looked for handles with the protocol %s, and there are none\n", c.caller().c_str(),
                               uefi::name_of(this->read<uefi::guid>(c.arg(1))).c_str());
            }
            return found.empty() ? uefi::not_found : write_handles(*this, found, c.arg(3), c.arg(4));
        };

        handlers["LocateHandleBuffer"] = [this](call& c) {
            if (c.arg(3) == 0 || c.arg(4) == 0 || c.arg(0) > uefi::locate_by_protocol ||
                (c.arg(0) == uefi::locate_by_protocol && c.arg(1) == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto found = search_handles(*this, c.arg(0), c.arg(1));
            this->write<uint64_t>(c.arg(3), found.size());
            this->write<uint64_t>(c.arg(4), 0);
            if (found.empty())
            {
                if (c.arg(1) != 0)
                {
                    this->log.info("UEFI: %s looked for handles with the protocol %s, and there are none\n", c.caller().c_str(),
                                   uefi::name_of(this->read<uefi::guid>(c.arg(1))).c_str());
                }
                return uefi::not_found;
            }

            const auto buffer = this->allocate_pool(uefi::boot_services_data, found.size() * sizeof(uint64_t));
            if (buffer == 0)
            {
                return uefi::out_of_resources;
            }
            this->emu.write_memory(buffer, found.data(), found.size() * sizeof(uint64_t));
            this->write<uint64_t>(c.arg(4), buffer);
            return uefi::success;
        };

        handlers["LocateProtocol"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(0));
            const auto found = this->handles_with(protocol);
            this->write<uint64_t>(c.arg(2), found.empty() ? 0 : *this->find_protocol(found.front(), protocol));
            if (found.empty())
            {
                this->log.info("UEFI: %s looked for the protocol %s, which the firmware does not have\n", c.caller().c_str(),
                               uefi::name_of(protocol).c_str());
                return uefi::not_found;
            }
            this->note_display_user(protocol, c.caller());
            return uefi::success;
        };

        handlers["LocateDevicePath"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || this->read<uint64_t>(c.arg(1)) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto protocol = this->read<uefi::guid>(c.arg(0));
            const auto path = this->read<uint64_t>(c.arg(1));
            const auto wanted = device_path_bytes(*this, path);
            uint64_t best{};
            size_t best_length{};
            for (const auto handle : this->handles_with(protocol))
            {
                const auto device = this->find_protocol(handle, uefi::guids::device_path);
                if (!device)
                {
                    continue;
                }
                const auto own = device_path_bytes(*this, *device);
                if (own.size() <= wanted.size() && own.size() >= best_length && std::equal(own.begin(), own.end(), wanted.begin()))
                {
                    best = handle;
                    best_length = own.size();
                }
            }

            if (best == 0)
            {
                return uefi::not_found;
            }
            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint64_t>(c.arg(2), best);
            this->write<uint64_t>(c.arg(1), path + best_length);
            return uefi::success;
        };

        handlers["InstallConfigurationTable"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto id = this->read<uefi::guid>(c.arg(0));
            if (c.arg(1) == 0 && !this->has_configuration_table(id))
            {
                return uefi::not_found;
            }

            this->set_configuration_table(id, c.arg(1));
            this->log.info("UEFI: %s %s the configuration table %s\n", c.caller().c_str(), c.arg(1) == 0 ? "removed" : "installed",
                           uefi::name_of(id).c_str());
            return uefi::success;
        };

        handlers["LoadImage"] = [this](call& c) {
            const auto parent = c.arg(1);
            const auto path = c.arg(2);
            const auto source = c.arg(3);
            const auto result = c.arg(5);
            if (result == 0 || !this->handles.contains(parent) || (source == 0 && path == 0))
            {
                return uefi::invalid_parameter;
            }

            std::vector<std::byte> data{};
            std::string name{};
            uint64_t device{};
            if (source != 0)
            {
                if (c.arg(4) == 0)
                {
                    return uefi::load_error;
                }
                data = read_bytes(*this, source, c.arg(4));
                name = "image from memory at " + this->describe_address(source);
            }
            else
            {
                const auto file = file_of_device_path(*this, path);
                const auto host = find_on_partition(*this, file);
                if (file.empty() || !host || !std::filesystem::is_regular_file(uefi::openable(*host)))
                {
                    this->log.info("UEFI: %s asked to load %s, which is not on the system partition\n", c.caller().c_str(),
                                   uefi::to_utf8(file).c_str());
                    return uefi::not_found;
                }

                std::ifstream stream(uefi::openable(*host), std::ios::binary);
                const std::vector<char> bytes{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
                data.resize(bytes.size());
                std::memcpy(data.data(), bytes.data(), bytes.size());
                name = host->filename().string();
                device = this->boot_device;
            }

            if (source != 0 && path != 0)
            {
                const auto file = file_of_device_path(*this, path);
                if (!file.empty())
                {
                    name = uefi::to_utf8(file.substr(file.rfind(u'\\') == std::u16string::npos ? 0 : file.rfind(u'\\') + 1));
                    device = this->boot_device;
                }
            }

            uint64_t handle{};
            const auto status = this->load_image(data, name, parent, device, path, handle);
            if (status != uefi::success)
            {
                return status;
            }

            this->write<uint64_t>(result, handle);
            const auto* loaded = this->find_image(handle);
            this->observe(uefi_observation{.what = uefi_observation::kind::image_loaded,
                                           .actor = c.caller(),
                                           .target = name,
                                           .address = loaded->base,
                                           .size = loaded->size});
            return uefi::success;
        };

        handlers["StartImage"] = [this](call& c) {
            auto* target = this->find_image(c.arg(0));
            if (!target || target->started)
            {
                return uefi::invalid_parameter;
            }

            const auto exit_data_size = c.arg(1);
            c.deferred = true;
            this->start_image(*target, 0, [this, exit_data_size](const uefi::status result) {
                if (exit_data_size != 0)
                {
                    this->write<uint64_t>(exit_data_size, 0);
                }
                this->finish_service(result);
            });
            return uefi::success;
        };

        handlers["Exit"] = [this](call& c) {
            const auto entry = std::ranges::find_if(this->frames.rbegin(), this->frames.rend(),
                                                    [&](const frame& current) { return current.image == c.arg(0) && current.image != 0; });
            if (entry == this->frames.rend())
            {
                return uefi::invalid_parameter;
            }

            // The image's entry point comes to its end here, whatever it had called.
            const auto index = static_cast<size_t>(std::distance(entry, this->frames.rend())) - 1;
            const auto status = c.arg(1);
            auto ended = std::move(this->frames[index]);
            this->frames.erase(this->frames.begin() + static_cast<ptrdiff_t>(index), this->frames.end());
            this->emu.restore_registers(ended.registers);
            c.deferred = true;
            ended.on_return(status);
            return uefi::success;
        };

        handlers["UnloadImage"] = [this](call& c) {
            auto* target = this->find_image(c.arg(0));
            if (!target)
            {
                return uefi::invalid_parameter;
            }

            const auto unload = this->read<uint64_t>(target->loaded_image + uefi::loaded_image::unload);
            if (target->started && unload == 0)
            {
                return uefi::unsupported;
            }

            const auto release = [this, handle = target->handle] {
                const auto entry = std::ranges::find_if(this->images, [&](const auto& loaded) { return loaded->handle == handle; });
                if (entry == this->images.end())
                {
                    return;
                }
                this->handles.erase(handle);
                std::erase(this->handle_order, handle);
                this->free_pages((*entry)->base, (*entry)->size / uefi::page_size);
                this->images.erase(entry);
            };

            if (!target->started)
            {
                release();
                return uefi::success;
            }

            c.deferred = true;
            const std::array<uint64_t, 1> arguments{target->handle};
            this->call_guest(unload, arguments, [this, release](const uint64_t result) {
                if (result == uefi::success)
                {
                    release();
                }
                this->finish_service(result);
            });
            return uefi::success;
        };

        handlers["ExitBootServices"] = [this](call& c) {
            if (c.arg(1) != this->map_key)
            {
                return uefi::invalid_parameter;
            }

            this->signal_group(uefi::guids::event_exit_boot_services);
            const auto actor = c.caller();
            c.deferred = true;
            this->run_notifications([this, actor] {
                this->exited_boot_services = true;
                this->observe(uefi_observation{.what = uefi_observation::kind::boot_services_exited, .actor = actor});
                this->finish_service(uefi::success);
            });
            return uefi::success;
        };

        handlers["GetNextMonotonicCount"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint64_t>(c.arg(0), ++this->monotonic_count);
            return uefi::success;
        };

        handlers["Stall"] = [this, after_notifications](call& c) {
            this->clock += c.arg(0) * 10;
            this->fire_due_timers();
            return after_notifications(c, uefi::success);
        };

        handlers["SetWatchdogTimer"] = [](call&) { return uefi::success; };
        handlers["ConnectController"] = [this](call& c) {
            return this->handles.contains(c.arg(0)) ? uefi::success : uefi::invalid_parameter;
        };
        handlers["DisconnectController"] = [this](call& c) {
            return this->handles.contains(c.arg(0)) ? uefi::success : uefi::invalid_parameter;
        };

        const auto install_multiple = [this](call& c, const bool install) {
            if (install && c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }
            auto handle = install ? this->read<uint64_t>(c.arg(0)) : c.arg(0);

            for (size_t index = 1;; index += 2)
            {
                const auto protocol = c.arg(index);
                if (protocol == 0)
                {
                    break;
                }

                const auto id = this->read<uefi::guid>(protocol);
                const auto result =
                    install ? this->install_protocol(handle, id, c.arg(index + 1)) : this->uninstall_protocol(handle, id, c.arg(index + 1));
                if (result != uefi::success)
                {
                    return result;
                }
                if (install)
                {
                    this->log.info("UEFI: %s installed the protocol %s\n", c.caller().c_str(), uefi::name_of(id).c_str());
                }
            }

            if (install)
            {
                this->write<uint64_t>(c.arg(0), handle);
            }
            return uefi::success;
        };

        handlers["InstallMultipleProtocolInterfaces"] = [install_multiple, after_notifications](call& c) {
            const auto result = install_multiple(c, true);
            return result == uefi::success ? after_notifications(c, result) : result;
        };
        handlers["UninstallMultipleProtocolInterfaces"] = [install_multiple](call& c) { return install_multiple(c, false); };

        handlers["CalculateCrc32"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint32_t>(c.arg(2), uefi::crc32(read_bytes(*this, c.arg(0), c.arg(1))));
            return uefi::success;
        };

        handlers["CopyMem"] = [this](call& c) {
            const auto bytes = read_bytes(*this, c.arg(1), c.arg(2));
            if (!bytes.empty())
            {
                this->emu.write_memory(c.arg(0), bytes.data(), bytes.size());
            }
            return uefi::success;
        };

        handlers["SetMem"] = [this](call& c) {
            const std::vector<std::byte> bytes(static_cast<size_t>(c.arg(1)), static_cast<std::byte>(c.arg(2) & 0xFF));
            if (!bytes.empty())
            {
                this->emu.write_memory(c.arg(0), bytes.data(), bytes.size());
            }
            return uefi::success;
        };
    }

    // --[ Runtime services ]------------------------------------------------------------------------------------------

    void uefi_emulator::impl::seed_variables()
    {
        const auto set = [this](const std::u16string_view name, const uint32_t attributes, const std::span<const uint8_t> data) {
            variable value{.attributes = attributes};
            value.data.resize(data.size());
            std::memcpy(value.data.data(), data.data(), data.size());
            this->variables[variable_key{uefi::guids::global_variable, std::u16string{name}}] = std::move(value);
        };

        constexpr auto boot = uefi::variable_bootservice_access | uefi::variable_runtime_access;
        constexpr auto stored = boot | uefi::variable_non_volatile;
        const std::array<uint8_t, 1> secure_boot{static_cast<uint8_t>(this->settings.secure_boot ? 1 : 0)};
        constexpr std::array<uint8_t, 1> user_mode{0};
        constexpr std::array<uint8_t, 2> first_entry{0, 0};
        constexpr std::array<uint8_t, 6> language{'e', 'n', '-', 'U', 'S', 0};
        constexpr std::array<uint8_t, 8> no_indications{};

        set(u"SecureBoot", boot, secure_boot);
        set(u"SetupMode", boot, user_mode);
        set(u"BootCurrent", boot, first_entry);
        set(u"BootOrder", stored, first_entry);
        set(u"Timeout", stored, first_entry);
        set(u"PlatformLang", stored, language);
        set(u"PlatformLangCodes", boot, language);
        set(u"OsIndicationsSupported", boot, no_indications);
    }

    void uefi_emulator::impl::register_runtime_services(std::map<std::string_view, handler>& handlers)
    {
        handlers["GetTime"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->pass_a_moment();
            auto now = uefi::to_time(this->started + std::chrono::duration_cast<std::chrono::system_clock::duration>(
                                                         std::chrono::nanoseconds{this->clock * 100}));
            now.nanosecond = static_cast<uint32_t>(this->clock % 10'000'000 * 100);
            this->write(c.arg(0), now);
            if (c.arg(1) != 0)
            {
                // EFI_TIME_CAPABILITIES: a clock that counts seconds, to 50 parts in a million.
                this->write<uint32_t>(c.arg(1), 1);
                this->write<uint32_t>(c.arg(1) + 4, 50'000'000);
                this->write<uint8_t>(c.arg(1) + 8, 0);
            }
            return uefi::success;
        };

        handlers["SetTime"] = [](call&) { return uefi::success; };

        handlers["SetVirtualAddressMap"] = [this](call& c) {
            if (!this->exited_boot_services)
            {
                return uefi::unsupported;
            }

            this->signal_group(uefi::guids::event_virtual_address_change);
            this->log.info("UEFI: %s set the virtual address map\n", c.caller().c_str());
            c.deferred = true;
            this->run_notifications([this] { this->finish_service(uefi::success); });
            return uefi::success;
        };

        handlers["ConvertPointer"] = [](call& c) { return c.arg(1) == 0 ? uefi::invalid_parameter : uefi::success; };

        const auto read_key = [this](const uint64_t name, const uint64_t vendor) {
            return variable_key{this->read<uefi::guid>(vendor), this->read_string(name)};
        };

        handlers["GetVariable"] = [this, read_key](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(0), c.arg(1));
            const auto entry = this->variables.find(key);
            const auto visible = entry != this->variables.end() &&
                                 (!this->exited_boot_services || (entry->second.attributes & uefi::variable_runtime_access) != 0);
            this->log.info("UEFI: %s read the variable %s (%s)%s\n", c.caller().c_str(), uefi::to_utf8(key.second).c_str(),
                           uefi::name_of(key.first).c_str(), visible ? "" : ", which there is not");
            if (!visible)
            {
                return uefi::not_found;
            }

            const auto available = this->read<uint64_t>(c.arg(3));
            this->write<uint64_t>(c.arg(3), entry->second.data.size());
            if (c.arg(2) != 0)
            {
                this->write<uint32_t>(c.arg(2), entry->second.attributes);
            }
            if (available < entry->second.data.size())
            {
                return uefi::buffer_too_small;
            }
            if (c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->emu.write_memory(c.arg(4), entry->second.data.data(), entry->second.data.size());
            return uefi::success;
        };

        handlers["GetNextVariableName"] = [this, read_key](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(1), c.arg(2));
            auto next = this->variables.begin();
            if (!key.second.empty())
            {
                next = this->variables.find(key);
                if (next == this->variables.end())
                {
                    return uefi::invalid_parameter;
                }
                ++next;
            }
            if (next == this->variables.end())
            {
                return uefi::not_found;
            }

            const auto needed = (next->first.second.size() + 1) * sizeof(char16_t);
            const auto available = this->read<uint64_t>(c.arg(0));
            this->write<uint64_t>(c.arg(0), needed);
            if (available < needed)
            {
                return uefi::buffer_too_small;
            }

            this->emu.write_memory(c.arg(1), next->first.second.c_str(), needed);
            this->write(c.arg(2), next->first.first);
            return uefi::success;
        };

        handlers["SetVariable"] = [this, read_key](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || (c.arg(3) != 0 && c.arg(4) == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto key = read_key(c.arg(0), c.arg(1));
            const auto attributes = static_cast<uint32_t>(c.arg(2));
            if (key.second.empty())
            {
                return uefi::invalid_parameter;
            }

            const auto name = uefi::to_utf8(key.second) + " (" + uefi::name_of(key.first) + ")";
            // The variables of secure boot take a signed write only, and the firmware here has no keys to check one with.
            if (this->settings.secure_boot && is_secure_boot_variable(key))
            {
                this->observe(uefi_observation{.what = uefi_observation::kind::variable_written,
                                               .actor = c.caller(),
                                               .target = name + ", which the firmware refused",
                                               .size = c.arg(3)});
                return uefi::security_violation;
            }

            const auto entry = this->variables.find(key);
            const auto remove = c.arg(3) == 0 || (attributes & (uefi::variable_bootservice_access | uefi::variable_runtime_access)) == 0;
            if (remove)
            {
                if (entry == this->variables.end())
                {
                    this->log.info("UEFI: %s deleted the variable %s, which there is not (attributes 0x%X, %" PRIu64 " bytes)\n",
                                   c.caller().c_str(), name.c_str(), attributes, c.arg(3));
                    return uefi::not_found;
                }
                this->variables.erase(entry);
                this->observe(uefi_observation{.what = uefi_observation::kind::variable_written, .actor = c.caller(), .target = name});
                return uefi::success;
            }

            auto data = read_bytes(*this, c.arg(4), c.arg(3));
            if ((attributes & uefi::variable_append_write) != 0 && entry != this->variables.end())
            {
                data.insert(data.begin(), entry->second.data.begin(), entry->second.data.end());
            }
            this->variables[key] = variable{.attributes = attributes & ~uefi::variable_append_write, .data = std::move(data)};
            this->observe(
                uefi_observation{.what = uefi_observation::kind::variable_written, .actor = c.caller(), .target = name, .size = c.arg(3)});
            return uefi::success;
        };

        handlers["GetNextHighMonotonicCount"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint32_t>(c.arg(0), static_cast<uint32_t>(++this->monotonic_count >> 32) + 1);
            return uefi::success;
        };

        handlers["ResetSystem"] = [this](call& c) {
            constexpr std::array<std::string_view, 4> kinds{"cold reset", "warm reset", "shutdown", "platform-specific reset"};
            this->fail("The program asked for a " + std::string{c.arg(0) < kinds.size() ? kinds[c.arg(0)] : "reset"} +
                       " of the machine at " + c.caller());
            return uefi::success;
        };

        handlers["QueryVariableInfo"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            uint64_t used{};
            for (const auto& [key, value] : this->variables)
            {
                used += value.data.size() + (key.second.size() + 1) * sizeof(char16_t);
            }
            constexpr uint64_t storage = 0x40000;
            this->write<uint64_t>(c.arg(1), storage);
            this->write<uint64_t>(c.arg(2), storage - std::min(used, storage));
            this->write<uint64_t>(c.arg(3), 0x8000);
            return uefi::success;
        };
    }
}
