#include "../uefi_internal.hpp"
#include "../tables/uefi_acpi.hpp"
#include "../boot/uefi_device_path.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;

        using uefi::put_node;

        template <typename T>
        void put_value(std::vector<uint8_t>& body, const T value)
        {
            const auto* bytes = reinterpret_cast<const uint8_t*>(&value);
            body.insert(body.end(), bytes, bytes + sizeof(T));
        }
    }

    void uefi::put_node(
        std::vector<uint8_t>& path,
        const uint8_t type,
        const uint8_t subtype,
        const std::span<const uint8_t> body
    )
    {
        const auto length = static_cast<uint16_t>(4 + body.size());

        path.push_back(type);
        path.push_back(subtype);
        path.push_back(static_cast<uint8_t>(length & 0xFF));
        path.push_back(static_cast<uint8_t>(length >> 8));
        path.insert(path.end(), body.begin(), body.end());
    }

    std::vector<std::byte> uefi::file_path_node(const std::u16string_view file)
    {
        const std::u16string name{file};
        std::vector<uint8_t> node{};

        put_node(
            node,
            device_path::type_media,
            device_path::subtype_file_path,
            {reinterpret_cast<const uint8_t*>(name.c_str()), (name.size() + 1) * sizeof(char16_t)}
        );

        const auto bytes = std::as_bytes(std::span{node});

        return {bytes.begin(), bytes.end()};
    }

    void uefi_emulator::impl::build_console()
    {
        this->build_text_output();

        // The keys are those the firmware's driver reads from the machine's keyboard.
        this->console_in = this->allocate_firmware(uefi::text_input::size);

        namespace ex = uefi::text_input_ex;

        const auto look = [this] {
            this->start_due_inputs();
            this->service_input(this->machine_time());
            this->read_console_keys();
        };

        // The functions a program registered for a key run before the service that saw the key is over.
        const auto after_notifications = [this](call& c, const uefi::status status) {
            c.deferred = true;
            this->run_notifications({answer{status}});

            return status;
        };

        std::map<std::string_view, handler> reading{};

        reading["Reset"] = [this](call&) {
            this->read_console_keys();
            this->console_keys = {};
            this->lock_keys(0);
            this->signal_keys();

            return uefi::success;
        };

        reading["ReadKeyStroke"] = [this, look, after_notifications](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            look();

            auto& waiting = this->console_keys.keys;

            while (!waiting.empty() && waiting.front().is_partial())
            {
                waiting.pop_front();
            }

            if (waiting.empty())
            {
                this->signal_keys();
                this->pass_a_moment();

                return after_notifications(c, uefi::not_ready);
            }

            const auto key = waiting.front();

            waiting.pop_front();
            this->signal_keys();

            const auto letter = static_cast<char16_t>(key.character | 0x20);

            const auto controls = (key.shift_state & (ex::left_control | ex::right_control)) != 0 && letter >= u'a'
                && letter <= u'z';

            this->write<uint16_t>(c.arg(1), key.scan);

            this->write<char16_t>(
                c.arg(1) + sizeof(uint16_t), controls ? static_cast<char16_t>(letter - u'a' + 1) : key.character
            );

            return after_notifications(c, uefi::success);
        };

        this->fill_table(this->console_in, 0, "ConIn", uefi::text_input::names, reading);

        const auto new_key_event = [this] {
            const auto handle = this->allocate_firmware(0x10);
            this->events[handle] = event{};

            return handle;
        };

        this->key_event = new_key_event();
        this->extended_key_event = new_key_event();
        this->pointer_event = new_key_event();
        this->write<uint64_t>(this->console_in + uefi::text_input::wait_for_key, this->key_event);

        const auto extended_in = this->allocate_firmware(ex::size);

        reading["ReadKeyStrokeEx"] = [this, look, after_notifications](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            look();

            auto& waiting = this->console_keys.keys;

            if (waiting.empty())
            {
                this->write(c.arg(1), this->console_keys.state());
                this->pass_a_moment();

                return after_notifications(c, uefi::not_ready);
            }

            this->write(c.arg(1), waiting.front());
            waiting.pop_front();
            this->signal_keys();

            return after_notifications(c, uefi::success);
        };

        reading["SetState"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto state = this->read<uint8_t>(c.arg(1));

            if ((state & ex::toggle_state_valid) == 0)
            {
                return uefi::unsupported;
            }

            this->console_keys.exposes_shifts = (state & ex::state_exposed) != 0;
            this->lock_keys(state & ex::locks);

            return uefi::success;
        };

        reading["RegisterKeyNotify"] = [this](call& c) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto wanted = this->read<ex::key_data>(c.arg(1));
            wanted.padding = {};

            const auto same = std::ranges::find_if(this->events, [&](const auto& entry) {
                return entry.second.wanted_key == wanted && entry.second.notify_function == c.arg(2);
            });

            if (same != this->events.end())
            {
                this->write<uint64_t>(c.arg(3), same->first);
                return uefi::success;
            }

            const auto handle = this->allocate_pool(uefi::boot_services_data, sizeof(ex::key_data));

            if (handle == 0)
            {
                return uefi::out_of_resources;
            }

            constexpr uint64_t callback_level = 8;

            this->events[handle] = event{
                .type = uefi::evt_notify_signal,
                .notify_level = callback_level,
                .notify_function = c.arg(2),
                .wanted_key = wanted,
            };

            this->write<uint64_t>(c.arg(3), handle);

            return uefi::success;
        };

        reading["UnregisterKeyNotify"] = [this](call& c) {
            const auto entry = this->events.find(c.arg(1));

            if (entry == this->events.end() || !entry->second.wanted_key)
            {
                return uefi::invalid_parameter;
            }

            this->events.erase(entry);
            this->free_pool(c.arg(1));

            return uefi::success;
        };

        this->fill_table(extended_in, 0, "ConInEx", ex::first_names, reading);
        this->fill_table(extended_in, ex::second_services, "ConInEx", ex::second_names, reading);
        this->write<uint64_t>(extended_in + ex::wait_for_key, this->extended_key_event);

        namespace pointer = uefi::simple_pointer;

        const auto pointer_mode = this->allocate_firmware(sizeof(pointer::pointer_mode));
        this->write(pointer_mode, pointer::pointer_mode{.resolution = {4, 4, 1}, .left_button = 1, .right_button = 1});

        const auto pointer_in = this->allocate_firmware(pointer::size);
        std::map<std::string_view, handler> pointing{};

        pointing["Reset"] = [this, look](call&) {
            look();

            this->console_pointer.report.clear();
            this->console_pointer.state = {};
            this->console_pointer.changed = false;

            this->signal_keys();

            return uefi::success;
        };

        pointing["GetState"] = [this, look, after_notifications](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            look();

            auto& mouse = this->console_pointer;

            if (!std::exchange(mouse.changed, false))
            {
                this->pass_a_moment();
                return after_notifications(c, uefi::not_ready);
            }

            this->write(c.arg(1), mouse.state);
            mouse.state = {.left_button = mouse.state.left_button, .right_button = mouse.state.right_button};
            this->signal_keys();

            return after_notifications(c, uefi::success);
        };

        this->fill_table(pointer_in, 0, "SimplePointer", pointer::names, pointing);
        this->write<uint64_t>(pointer_in + pointer::wait_for_input, this->pointer_event);
        this->write<uint64_t>(pointer_in + pointer::mode, pointer_mode);

        uint64_t out_handle{};
        this->install_protocol(out_handle, uefi::guids::simple_text_output, this->console_out);

        uint64_t in_handle{};
        this->install_protocol(in_handle, uefi::guids::simple_text_input, this->console_in);
        this->install_protocol(in_handle, uefi::guids::simple_text_input_ex, extended_in);
        this->install_protocol(in_handle, uefi::guids::simple_pointer, pointer_in);

        // The keyboard and the mouse are devices of their own beside the console that is made of them, on the bridge to
        // the legacy devices: PciRoot(0x0)/Pci(0x1F,0x0)/Acpi(PNP0303,0x0) and Acpi(PNP0F13,0x0).
        this->install_device_path(
            this->keyboard_handle, uefi::text_to_device_path(u"PciRoot(0x0)/Pci(0x1F,0x0)/Acpi(PNP0303,0x0)")
        );

        this->install_protocol(this->keyboard_handle, uefi::guids::simple_text_input, this->console_in);
        this->install_protocol(this->keyboard_handle, uefi::guids::simple_text_input_ex, extended_in);

        uint64_t mouse_handle{};

        this->install_device_path(
            mouse_handle, uefi::text_to_device_path(u"PciRoot(0x0)/Pci(0x1F,0x0)/Acpi(PNP0F13,0x0)")
        );

        this->install_protocol(mouse_handle, uefi::guids::simple_pointer, pointer_in);
        this->build_serial_port();
        this->build_terminal(extended_in);

        this->write<uint64_t>(this->system_table + uefi::system_table::console_in_handle, in_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::con_in, this->console_in);
        this->write<uint64_t>(this->system_table + uefi::system_table::console_out_handle, out_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::con_out, this->console_out);
        this->write<uint64_t>(this->system_table + uefi::system_table::standard_error_handle, out_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::std_err, this->console_out);
    }

    namespace
    {
        // Where a partition is on its disk, and what tells it from another (UEFI 2.10, 10.3.5.1 and 10.3.5.2).
        // It is counted in the blocks of the disk.
        void put_partition_node(
            std::vector<uint8_t>& path,
            const uefi::partition& partition,
            const uint64_t sectors_of_a_block
        )
        {
            std::vector<uint8_t> body{};
            put_value<uint32_t>(body, partition.number);
            put_value<uint64_t>(body, partition.first_sector / sectors_of_a_block);
            put_value<uint64_t>(body, partition.sectors / sectors_of_a_block);

            if (partition.kind == uefi::partition::table::cd)
            {
                put_node(path, uefi::device_path::type_media, uefi::device_path::subtype_cd_rom, body);
                return;
            }

            constexpr uint8_t of_boot_record = 1;
            constexpr uint8_t of_guid_table = 2;

            const auto kind = partition.kind == uefi::partition::table::gpt ? of_guid_table : of_boot_record;
            put_value(body, kind == of_guid_table ? partition.id : uefi::guid{partition.disk_signature, 0, 0, {}});

            // The kind of the table and the kind of the signature have the same numbers.
            body.push_back(kind);
            body.push_back(kind);
            put_node(path, uefi::device_path::type_media, uefi::device_path::subtype_hard_drive, body);
        }

        // One way to write the path of a directory.
        std::filesystem::path whole_path(const std::filesystem::path& directory)
        {
            const auto path = std::filesystem::absolute(directory).lexically_normal();
            return path.has_filename() ? path : path.parent_path();
        }
    }

    std::filesystem::path uefi::served_directory(const uefi_settings& settings)
    {
        auto directory = settings.system_partition;

        if (directory.empty())
        {
            const auto own = std::filesystem::absolute(settings.image).parent_path();
            directory = own;

            for (auto above = own; above.has_relative_path(); above = above.parent_path())
            {
                if (uefi::same_name(above.filename().u16string(), u"EFI"))
                {
                    directory = above.parent_path();
                    break;
                }
            }
        }

        // A path from the partition goes up as far as the partition, which is known by its path.
        return whole_path(directory);
    }

    std::filesystem::path uefi::shared_directory(const uefi_settings& settings)
    {
        if (!settings.network_files.empty())
        {
            return whole_path(settings.network_files);
        }

        const auto starts_from_there = settings.network_boot || settings.http_boot;

        return starts_from_there ? whole_path(std::filesystem::absolute(settings.image).parent_path())
                                 : std::filesystem::path{};
    }

    namespace
    {
        // PciRoot(0x0)/Pci(0x1F,0x2)/Sata(0x0,0xFFFF,0x0): what is on a port of the chipset's SATA controller.
        std::vector<uint8_t> path_of_drive(const size_t port)
        {
            std::vector<uint8_t> path{};
            std::vector<uint8_t> body{};

            put_value<uint32_t>(body, 0x0A0341D0);
            put_value<uint32_t>(body, 0);
            put_node(path, uefi::device_path::type_acpi, uefi::device_path::subtype_acpi, body);

            body = {0x02, 0x1F};
            put_node(path, uefi::device_path::type_hardware, uefi::device_path::subtype_pci, body);

            body.clear();

            put_value<uint16_t>(body, static_cast<uint16_t>(port));
            put_value<uint16_t>(body, 0xFFFF);
            put_value<uint16_t>(body, 0);

            put_node(path, uefi::device_path::type_messaging, uefi::device_path::subtype_sata, body);

            return path;
        }

        void install_path(uefi_emulator::impl& firmware, uint64_t& handle, std::vector<uint8_t> path)
        {
            put_node(path, uefi::device_path::type_end, uefi::device_path::subtype_end_entire, {});

            const auto place = firmware.allocate_firmware(path.size());
            firmware.write_memory(place, path.data(), path.size());
            firmware.install_protocol(handle, uefi::guids::device_path, place);
        }
    }

    void uefi_emulator::impl::build_drives()
    {
        this->partition = this->starts_from_disk() ? this->settings.disk_image : uefi::served_directory(this->settings);

        if (!this->starts_from_disk())
        {
            this->settings.image = std::filesystem::absolute(this->settings.image).lexically_normal();
        }

        if (!this->disk)
        {
            this->make_disks();
        }

        this->build_disk_services();
        this->build_file_services();

        for (size_t port = 0; port <= this->more_disks.size(); ++port)
        {
            this->add_drive(port);
        }

        this->log.info("UEFI: the system partition is %s\n", utf8_path_string(this->partition).c_str());
    }

    void uefi_emulator::impl::add_drive(const size_t port)
    {
        uint64_t handle{};
        this->describe_disk(handle, port);
        install_path(*this, handle, path_of_drive(port));
        this->add_block_device(handle, {.port = port, .sectors = this->disk_on(port)->sectors()}, false);
    }

    uint64_t uefi_emulator::impl::add_partition(
        const size_t port,
        const uefi::partition& described,
        const bool is_started_from
    )
    {
        auto path = path_of_drive(port);
        put_partition_node(path, described, this->disk_on(port)->block_size() / uefi::virtual_disk::sector_size);

        uint64_t handle{};
        install_path(*this, handle, std::move(path));

        const block_device place{.port = port, .first_sector = described.first_sector, .sectors = described.sectors};
        this->add_file_system(handle, place, is_started_from);
        this->add_block_device(handle, place, true);
        this->describe_partition(handle, described);

        if (described.kind == uefi::partition::table::gpt)
        {
            // For who looks for partitions of its kind.
            this->install_protocol(handle, described.type, 0);
        }

        return handle;
    }

    void uefi_emulator::impl::add_partitions()
    {
        for (size_t port = 0; port <= this->more_disks.size(); ++port)
        {
            const auto& own_disk = *this->disk_on(port);

            if (own_disk.partitions().empty())
            {
                continue;
            }

            const auto& system = own_disk.system_partition();
            const auto first = this->add_partition(port, system, port == 0);

            if (port == 0)
            {
                this->boot_device = first;
            }

            for (const auto& other : own_disk.partitions())
            {
                if (&other != &system)
                {
                    this->add_partition(port, other, false);
                }
            }
        }
    }
}
