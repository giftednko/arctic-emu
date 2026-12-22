#include "uefi_internal.hpp"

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

    void uefi::put_node(std::vector<uint8_t>& path, const uint8_t type, const uint8_t subtype, const std::span<const uint8_t> body)
    {
        const auto length = static_cast<uint16_t>(4 + body.size());
        path.push_back(type);
        path.push_back(subtype);
        path.push_back(static_cast<uint8_t>(length & 0xFF));
        path.push_back(static_cast<uint8_t>(length >> 8));
        path.insert(path.end(), body.begin(), body.end());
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
            this->run_notifications([this, status] { this->finish_service(status); });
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
            const auto controls = (key.shift_state & (ex::left_control | ex::right_control)) != 0 && letter >= u'a' && letter <= u'z';
            this->write<uint16_t>(c.arg(1), key.scan);
            this->write<char16_t>(c.arg(1) + sizeof(uint16_t), controls ? static_cast<char16_t>(letter - u'a' + 1) : key.character);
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
            this->events[handle] =
                event{.type = uefi::evt_notify_signal, .notify_level = callback_level, .notify_function = c.arg(2), .wanted_key = wanted};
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

        this->write<uint64_t>(this->system_table + uefi::system_table::console_in_handle, in_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::con_in, this->console_in);
        this->write<uint64_t>(this->system_table + uefi::system_table::console_out_handle, out_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::con_out, this->console_out);
        this->write<uint64_t>(this->system_table + uefi::system_table::standard_error_handle, out_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::std_err, this->console_out);
    }

    void uefi_emulator::impl::build_boot_device()
    {
        // The system partition is the directory given, or the one above the EFI directory the image lies in, or the
        // image's own.
        this->partition = this->settings.system_partition;
        if (this->partition.empty())
        {
            const auto image = std::filesystem::absolute(this->settings.image);
            this->partition = image.parent_path();
            for (auto directory = image.parent_path(); directory.has_relative_path(); directory = directory.parent_path())
            {
                auto name = directory.filename().string();
                std::ranges::transform(name, name.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (name == "efi")
                {
                    this->partition = directory.parent_path();
                    break;
                }
            }
        }
        // A path from the partition goes up as far as the partition, which is known by its path: one way to write it.
        this->partition = std::filesystem::absolute(this->partition).lexically_normal();
        if (!this->partition.has_filename())
        {
            this->partition = this->partition.parent_path();
        }
        this->settings.image = std::filesystem::absolute(this->settings.image).lexically_normal();

        constexpr uefi::guid partition_id{0x6A1B3C2D, 0x4E5F, 0x4A6B, {0x8C, 0x7D, 0x9E, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D}};
        this->disk = this->settings.disk_image.empty()
                         ? std::make_unique<uefi::virtual_disk>(this->partition, partition_id, this->settings.data_partition,
                                                                this->settings.disk_free_megabytes, this->settings.ntfs)
                         : std::make_unique<uefi::virtual_disk>(this->settings.disk_image);

        // PciRoot(0x0)/Pci(0x1F,0x2)/Sata(0x0,0xFFFF,0x0)/HD(1,GPT,...): the first partition of a disk on the chipset's
        // SATA controller.
        std::vector<uint8_t> path{};
        std::vector<uint8_t> body{};
        put_value<uint32_t>(body, 0x0A0341D0);
        put_value<uint32_t>(body, 0);
        put_node(path, uefi::device_path::type_acpi, uefi::device_path::subtype_acpi, body);

        body = {0x02, 0x1F};
        put_node(path, uefi::device_path::type_hardware, uefi::device_path::subtype_pci, body);

        body.clear();
        put_value<uint16_t>(body, 0);
        put_value<uint16_t>(body, 0xFFFF);
        put_value<uint16_t>(body, 0);
        put_node(path, uefi::device_path::type_messaging, uefi::device_path::subtype_sata, body);

        // The disk itself is a device, with the path up to here.
        auto disk_path = path;
        put_node(disk_path, uefi::device_path::type_end, uefi::device_path::subtype_end_entire, {});
        const auto disk_device_path = this->allocate_firmware(disk_path.size());
        this->emu.write_memory(disk_device_path, disk_path.data(), disk_path.size());
        this->build_disk_services();
        uint64_t disk_handle{};
        this->describe_disk(disk_handle);
        this->install_protocol(disk_handle, uefi::guids::device_path, disk_device_path);
        this->add_block_device(disk_handle, 0, this->disk->sectors(), false);

        body.clear();
        put_value<uint32_t>(body, 1);
        put_value<uint64_t>(body, uefi::virtual_disk::partition_start);
        put_value<uint64_t>(body, this->disk->partition_sectors());
        put_value(body, partition_id);
        body.push_back(2);
        body.push_back(2);
        put_node(path, uefi::device_path::type_media, uefi::device_path::subtype_hard_drive, body);
        put_node(path, uefi::device_path::type_end, uefi::device_path::subtype_end_entire, {});

        const auto device_path = this->allocate_firmware(path.size());
        this->emu.write_memory(device_path, path.data(), path.size());

        this->build_file_system();
        this->boot_device = 0;
        this->install_protocol(this->boot_device, uefi::guids::device_path, device_path);
        this->install_protocol(this->boot_device, uefi::guids::simple_file_system, this->boot_file_system);
        this->add_block_device(this->boot_device, uefi::virtual_disk::partition_start, this->disk->partition_sectors(), true);
        this->describe_partition();
        this->log.info("UEFI: the system partition is %s\n", this->partition.string().c_str());
    }
}
